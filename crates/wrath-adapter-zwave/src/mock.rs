//! Deterministic in-process Z-Wave JS Server for end-to-end tests.
//!
//! Binds a real local TCP socket on `127.0.0.1:0` and speaks the same JSON WebSocket
//! protocol as a real Z-Wave JS Server: it pushes the `version` frame on connect, answers
//! `initialize` and `start_listening` (including a full node/value snapshot), pushes live
//! `value updated` / `notification` events, records every `node.set_value` command, mirrors
//! the written value back into its snapshot, and can force-drop connections so reconnect
//! and resync behaviour is exercised for real.
//!
//! It also answers the controller-management commands (`controller.begin_inclusion`,
//! `controller.grant_security_classes`, `controller.validate_dsk_and_enter_pin`, exclusion
//! and route rebuilding), records each frame exactly as received, and lets a test push the
//! controller events a real server sends during inclusion, exclusion and route rebuilding.
//!
//! The mock never panics on malformed input: unknown frames are ignored.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use parking_lot::RwLock;
use serde_json::{json, Map, Value};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

use crate::protocol::{
    ClientCommand, EventMessage, ResultMessage, ServerMessage, VersionMessage, ZwaveEvent,
    ZwaveNode, ZwaveState, ZwaveValue, ZwaveValueId,
};

/// One `node.set_value` command observed by [`MockZwaveServer`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedSetValue {
    pub message_id: u64,
    pub node_id: u16,
    pub command_class: u16,
    pub endpoint: u16,
    pub property: String,
    pub property_key: Option<Value>,
    pub value: Value,
}

/// One controller-management command observed by [`MockZwaveServer`], as received.
///
/// This is test tooling: `frame` holds the raw frame, including a DSK PIN when the command
/// carries one, so a test can check exactly what reached the server. `Debug` leaves the
/// PIN out, so a failed assertion or a log line never prints it.
#[derive(Clone, PartialEq)]
pub struct RecordedControllerCommand {
    pub message_id: u64,
    /// Command name, e.g. `controller.begin_inclusion`.
    pub command: String,
    /// The whole frame.
    pub frame: Value,
}

impl std::fmt::Debug for RecordedControllerCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut frame = self.frame.clone();
        if let Some(pin) = frame.get_mut("pin") {
            *pin = Value::from("<redacted>");
        }
        f.debug_struct("RecordedControllerCommand")
            .field("message_id", &self.message_id)
            .field("command", &self.command)
            .field("frame", &frame)
            .finish()
    }
}

#[derive(Debug)]
struct MockState {
    driver_version: String,
    server_version: String,
    home_id: u64,
    min_schema_version: u32,
    max_schema_version: u32,
    nodes: Vec<ZwaveNode>,
    /// Raw `state` payload override, used to exercise exotic wire shapes.
    raw_state: Option<Value>,
    set_values: Vec<RecordedSetValue>,
    /// Result payload returned for `node.set_value` (default: `null`).
    set_value_result: Option<Value>,
    listen_delay: Duration,
    reject_initialize: bool,
    /// Whether a write to a `targetValue` is followed by a `value updated` event for the
    /// matching `currentValue`, the way a node reports the state it reached.
    echo_current_value: bool,
    /// Every controller-management command, in arrival order.
    controller_commands: Vec<RecordedControllerCommand>,
    /// Controller commands answered with `errorCode: "unknown_command"`.
    unknown_commands: BTreeSet<String>,
    /// Result payload for controller commands (default `{ "success": true }`).
    controller_result: Option<Value>,
    /// `state.controller` sent with the `start_listening` snapshot, when set.
    controller_state: Option<Value>,
}

/// Controllable handle to a running [`MockZwaveServer`].
#[derive(Clone)]
pub struct MockZwaveServer {
    addr: SocketAddr,
    state: Arc<RwLock<MockState>>,
    connections: Arc<AtomicUsize>,
    syncs: Arc<AtomicUsize>,
    event_tx: broadcast::Sender<Value>,
    drop_tx: broadcast::Sender<()>,
    shutdown_tx: watch::Sender<bool>,
}

impl MockZwaveServer {
    /// Starts a mock Z-Wave JS Server on an ephemeral loopback port.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind an ephemeral loopback port");
        let addr = listener.local_addr().expect("read the loopback address");

        let state = Arc::new(RwLock::new(MockState {
            driver_version: "14.0.0-mock".to_string(),
            server_version: "3.0.0-mock".to_string(),
            home_id: 0x00AB_CDEF,
            min_schema_version: 0,
            max_schema_version: 40,
            nodes: Vec::new(),
            raw_state: None,
            set_values: Vec::new(),
            set_value_result: None,
            echo_current_value: false,
            listen_delay: Duration::ZERO,
            reject_initialize: false,
            controller_commands: Vec::new(),
            unknown_commands: BTreeSet::new(),
            controller_result: None,
            controller_state: None,
        }));
        let connections = Arc::new(AtomicUsize::new(0));
        let syncs = Arc::new(AtomicUsize::new(0));
        let (event_tx, _) = broadcast::channel(256);
        let (drop_tx, _) = broadcast::channel(16);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task_state = Arc::clone(&state);
        let task_connections = Arc::clone(&connections);
        let task_syncs = Arc::clone(&syncs);
        let task_events = event_tx.clone();
        let task_drop = drop_tx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let conn_state = Arc::clone(&task_state);
                        let conn_connections = Arc::clone(&task_connections);
                        let conn_syncs = Arc::clone(&task_syncs);
                        let conn_events = task_events.subscribe();
                        let conn_drop = task_drop.subscribe();
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_connection(
                                stream,
                                conn_state,
                                conn_connections,
                                conn_syncs,
                                conn_events,
                                conn_drop,
                                conn_shutdown,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            connections,
            syncs,
            event_tx,
            drop_tx,
            shutdown_tx,
        }
    }

    /// Returns the WebSocket URL of the mock server (`ws://127.0.0.1:<port>`).
    pub fn ws_url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    /// Replaces the node/value snapshot returned by `start_listening`.
    pub fn set_nodes(&self, nodes: Vec<ZwaveNode>) {
        let mut state = self.state.write();
        state.nodes = nodes;
        state.raw_state = None;
    }

    /// Replaces the whole raw `state` payload returned by `start_listening`.
    ///
    /// Lets tests exercise wire shapes the typed fixtures cannot express (numeric value
    /// properties, unusual node status codes, partially malformed nodes, ...).
    pub fn set_state_json(&self, state: Value) {
        self.state.write().raw_state = Some(state);
    }

    /// Makes the mock follow every write to a `targetValue` with a `value updated` event for
    /// the matching `currentValue`, after the command's result, on the same connection.
    pub fn set_echo_current_value(&self, echo: bool) {
        self.state.write().echo_current_value = echo;
    }

    /// Makes the mock answer every `node.set_value` with this `result` payload.
    pub fn set_set_value_result(&self, result: Option<Value>) {
        self.state.write().set_value_result = result;
    }

    /// Delays the `start_listening` reply by `delay` so handshake windows are observable.
    pub fn set_listen_delay(&self, delay: Duration) {
        self.state.write().listen_delay = delay;
    }

    /// Replaces the negotiated schema window advertised in the `version` frame.
    pub fn set_schema_versions(&self, min_schema_version: u32, max_schema_version: u32) {
        let mut state = self.state.write();
        state.min_schema_version = min_schema_version;
        state.max_schema_version = max_schema_version;
    }

    /// Makes the mock answer `initialize` with a correlated failure.
    pub fn set_reject_initialize(&self, reject: bool) {
        self.state.write().reject_initialize = reject;
    }

    /// Makes the mock answer controller command `command` (e.g.
    /// `controller.begin_rebuilding_routes`) as an unknown command, like an older server.
    pub fn set_unknown_command(&self, command: &str) {
        self.state
            .write()
            .unknown_commands
            .insert(command.to_string());
    }

    /// Makes the mock answer every controller command with this `result` payload
    /// (`None` restores the default `{ "success": true }`).
    pub fn set_controller_result(&self, result: Option<Value>) {
        self.state.write().controller_result = result;
    }

    /// Sets the `state.controller` object sent with every later `start_listening` snapshot
    /// (for example `{ "inclusionState": 2 }`), or removes it with `None`.
    pub fn set_controller_state(&self, controller: Option<Value>) {
        self.state.write().controller_state = controller;
    }

    /// Every controller-management command observed so far, in arrival order.
    pub fn recorded_controller_commands(&self) -> Vec<RecordedControllerCommand> {
        self.state.read().controller_commands.clone()
    }

    /// Pushes a controller event (`source: "controller"`) the way a real server sends it:
    /// the keys of `fields` (an object) sit at the event's top level, not inside `args`.
    pub fn push_controller_event(&self, event: &str, fields: Value) {
        let fields = match fields {
            Value::Object(fields) => fields,
            _ => Map::new(),
        };
        let frame = ServerMessage::Event(EventMessage {
            event: ZwaveEvent {
                source: Some("controller".to_string()),
                event: event.to_string(),
                node_id: None,
                args: None,
                fields,
            },
        });
        self.broadcast(frame);
    }

    /// Adds `node` to the snapshot and pushes `node added` the way a real server does.
    pub fn push_node_added(&self, node: ZwaveNode, low_security: bool) {
        let raw = serde_json::to_value(&node).unwrap_or(Value::Null);
        self.upsert_node(node);
        self.push_controller_event(
            "node added",
            json!({ "node": raw, "result": { "lowSecurity": low_security } }),
        );
    }

    /// Replaces `node` in the snapshot and pushes its `ready` event (interview finished).
    pub fn push_node_ready(&self, node: ZwaveNode) {
        let node_id = node.node_id;
        let raw = serde_json::to_value(&node).unwrap_or(Value::Null);
        self.upsert_node(node);
        let frame = ServerMessage::Event(EventMessage {
            event: ZwaveEvent {
                source: Some("node".to_string()),
                event: "ready".to_string(),
                node_id: Some(node_id),
                args: None,
                fields: Map::from_iter([("nodeState".to_string(), raw)]),
            },
        });
        self.broadcast(frame);
    }

    /// Drops a node and pushes `node removed` in the real server's shape
    /// (`{ "node": { "nodeId": .. }, "reason": 0 }`).
    pub fn push_node_excluded(&self, node_id: u16) {
        self.state
            .write()
            .nodes
            .retain(|node| node.node_id != node_id);
        self.push_controller_event(
            "node removed",
            json!({ "node": { "nodeId": node_id }, "reason": 0 }),
        );
    }

    fn upsert_node(&self, node: ZwaveNode) {
        let mut state = self.state.write();
        state
            .nodes
            .retain(|existing| existing.node_id != node.node_id);
        state.nodes.push(node);
    }

    /// Number of accepted WebSocket connections so far.
    pub fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Number of completed `start_listening` handshakes so far.
    pub fn sync_count(&self) -> usize {
        self.syncs.load(Ordering::SeqCst)
    }

    /// Every `node.set_value` command observed so far, in arrival order.
    pub fn recorded_set_values(&self) -> Vec<RecordedSetValue> {
        self.state.read().set_values.clone()
    }

    /// Pushes a live `value updated` event and mirrors the value into the mock snapshot.
    pub fn push_value_updated(&self, node_id: u16, value_id: &ZwaveValueId, new_value: Value) {
        {
            let mut state = self.state.write();
            if let Some(node) = state.nodes.iter_mut().find(|node| node.node_id == node_id) {
                let existing = node.values.iter_mut().find(|value| {
                    value.command_class == Some(value_id.command_class)
                        && value.endpoint_or_root() == value_id.endpoint
                        && value.property.as_ref() == Some(&value_id.property)
                        && value.property_key == value_id.property_key
                });
                match existing {
                    Some(value) => value.value = Some(new_value.clone()),
                    None => node.values.push(
                        ZwaveValue::new(
                            value_id.command_class,
                            value_id.endpoint,
                            value_id.property.clone(),
                        )
                        .with_value(new_value.clone()),
                    ),
                }
            }
        }

        let frame = ServerMessage::Event(EventMessage {
            event: ZwaveEvent {
                source: Some("node".to_string()),
                event: "value updated".to_string(),
                node_id: Some(node_id),
                fields: Map::new(),
                args: Some(json!({
                    "commandClass": value_id.command_class,
                    "endpoint": value_id.endpoint,
                    "property": value_id.property,
                    "propertyKey": value_id.property_key,
                    "newValue": new_value,
                })),
            },
        });
        self.broadcast(frame);
    }

    /// Drops every value a node exposed and pushes a controller `node removed` event.
    pub fn push_node_removed(&self, node_id: u16) {
        self.state
            .write()
            .nodes
            .retain(|node| node.node_id != node_id);
        let frame = ServerMessage::Event(EventMessage {
            event: ZwaveEvent {
                source: Some("controller".to_string()),
                event: "node removed".to_string(),
                node_id: None,
                fields: Map::new(),
                args: Some(json!({ "nodeId": node_id, "reason": 1 })),
            },
        });
        self.broadcast(frame);
    }

    /// Pushes a live `notification` event.
    pub fn push_notification(
        &self,
        node_id: u16,
        notification_type: u32,
        event: u32,
        label: &str,
        event_label: &str,
    ) {
        let frame = ServerMessage::Event(EventMessage {
            event: ZwaveEvent {
                source: Some("node".to_string()),
                event: "notification".to_string(),
                node_id: Some(node_id),
                fields: Map::new(),
                args: Some(json!({
                    "commandClass": 113,
                    "endpoint": 0,
                    "type": notification_type,
                    "event": event,
                    "label": label,
                    "eventLabel": event_label,
                })),
            },
        });
        self.broadcast(frame);
    }

    /// Force-closes every active connection so the Adapter must reconnect and resync.
    pub fn drop_active_connections(&self) {
        let _ = self.drop_tx.send(());
    }

    /// Stops the mock server and closes every active connection.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.drop_tx.send(());
    }

    fn broadcast(&self, frame: ServerMessage) {
        let _ = self.event_tx.send(json!(frame));
    }
}

async fn handle_connection(
    stream: tokio::net::TcpStream,
    state: Arc<RwLock<MockState>>,
    connections: Arc<AtomicUsize>,
    syncs: Arc<AtomicUsize>,
    mut event_rx: broadcast::Receiver<Value>,
    mut drop_rx: broadcast::Receiver<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(mut ws) = accept_async(stream).await else {
        return;
    };
    connections.fetch_add(1, Ordering::SeqCst);

    let version = {
        let state = state.read();
        VersionMessage {
            driver_version: Some(state.driver_version.clone()),
            server_version: Some(state.server_version.clone()),
            home_id: Some(state.home_id),
            min_schema_version: state.min_schema_version,
            max_schema_version: state.max_schema_version,
        }
    };
    if send_frame(&mut ws, ServerMessage::Version(version))
        .await
        .is_err()
    {
        return;
    }

    let mut listening = false;

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    let _ = ws.close(None).await;
                    break;
                }
            }
            _ = drop_rx.recv() => {
                let _ = ws.close(None).await;
                break;
            }
            pushed = event_rx.recv() => {
                if let Ok(frame) = pushed {
                    if listening && send_frame(&mut ws, json_to_message(frame)).await.is_err() {
                        break;
                    }
                }
            }
            incoming = ws.next() => {
                let Some(Ok(message)) = incoming else {
                    break;
                };
                match message {
                    Message::Text(text) => {
                        let Ok(command) = serde_json::from_str::<ClientCommand>(&text) else {
                            continue;
                        };
                        let delay = if matches!(command, ClientCommand::StartListening { .. }) {
                            state.read().listen_delay
                        } else {
                            Duration::ZERO
                        };
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let echo = match &command {
                            ClientCommand::SetValue { node_id, value_id, value, .. }
                                if state.read().echo_current_value
                                    && value_id.property.text() == "targetValue" =>
                            {
                                Some(ServerMessage::Event(EventMessage {
                                    event: ZwaveEvent {
                                        source: Some("node".to_string()),
                                        event: "value updated".to_string(),
                                        node_id: Some(*node_id),
                                        fields: Map::new(),
                                        args: Some(json!({
                                            "commandClass": value_id.command_class,
                                            "endpoint": value_id.endpoint,
                                            "property": "currentValue",
                                            "newValue": value,
                                        })),
                                    },
                                }))
                            }
                            _ => None,
                        };
                        let reply = process_command(command, &state, &syncs, &mut listening);
                        if send_frame(&mut ws, reply).await.is_err() {
                            break;
                        }
                        if let Some(echo) = echo {
                            if listening && send_frame(&mut ws, echo).await.is_err() {
                                break;
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }
}

fn process_command(
    command: ClientCommand,
    state: &Arc<RwLock<MockState>>,
    syncs: &Arc<AtomicUsize>,
    listening: &mut bool,
) -> ServerMessage {
    match command {
        ClientCommand::Initialize { message_id, .. } => {
            let reject = state.read().reject_initialize;
            if reject {
                return ServerMessage::Result(ResultMessage {
                    message_id,
                    success: false,
                    result: None,
                    error_code: Some("initialize_failed".to_string()),
                    message: Some("mock server rejected initialize".to_string()),
                });
            }
            let (server_version, home_id) = {
                let state = state.read();
                (state.server_version.clone(), state.home_id)
            };
            ServerMessage::Result(ResultMessage {
                message_id,
                success: true,
                result: Some(json!({
                    "serverVersion": server_version,
                    "homeId": home_id,
                })),
                error_code: None,
                message: None,
            })
        }
        ClientCommand::StartListening { message_id } => {
            let (nodes, raw_state, controller) = {
                let state = state.read();
                (
                    state.nodes.clone(),
                    state.raw_state.clone(),
                    state.controller_state.clone(),
                )
            };
            *listening = true;
            syncs.fetch_add(1, Ordering::SeqCst);
            let payload = match raw_state {
                Some(raw) => json!({ "state": raw }),
                None => {
                    let mut snapshot = json!({ "state": ZwaveState { nodes } });
                    if let (Some(controller), Some(state)) = (
                        controller,
                        snapshot.get_mut("state").and_then(Value::as_object_mut),
                    ) {
                        state.insert("controller".to_string(), controller);
                    }
                    snapshot
                }
            };
            ServerMessage::Result(ResultMessage {
                message_id,
                success: true,
                result: Some(payload),
                error_code: None,
                message: None,
            })
        }
        ClientCommand::SetValue {
            message_id,
            node_id,
            value_id,
            value,
        } => {
            let result = {
                let mut state = state.write();
                state.set_values.push(RecordedSetValue {
                    message_id,
                    node_id,
                    command_class: value_id.command_class,
                    endpoint: value_id.endpoint,
                    property: value_id.property.text(),
                    property_key: value_id.property_key.clone(),
                    value: value.clone(),
                });
                if let Some(node) = state.nodes.iter_mut().find(|node| node.node_id == node_id) {
                    let existing = node.values.iter_mut().find(|candidate| {
                        candidate.command_class == Some(value_id.command_class)
                            && candidate.endpoint_or_root() == value_id.endpoint
                            && candidate.property.as_ref() == Some(&value_id.property)
                            && candidate.property_key == value_id.property_key
                    });
                    match existing {
                        Some(candidate) => candidate.value = Some(value),
                        None => node.values.push(
                            ZwaveValue::new(
                                value_id.command_class,
                                value_id.endpoint,
                                value_id.property.clone(),
                            )
                            .with_value(value),
                        ),
                    }
                }
                state.set_value_result.clone()
            };

            ServerMessage::Result(ResultMessage {
                message_id,
                success: true,
                result,
                error_code: None,
                message: None,
            })
        }
        controller => {
            let message_id = controller.message_id();
            let frame = serde_json::to_value(&controller).unwrap_or(Value::Null);
            let command = frame
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let (unknown, result) = {
                let mut state = state.write();
                state.controller_commands.push(RecordedControllerCommand {
                    message_id,
                    command: command.clone(),
                    frame,
                });
                (
                    state.unknown_commands.contains(&command),
                    state.controller_result.clone(),
                )
            };
            if unknown {
                return ServerMessage::Result(ResultMessage {
                    message_id,
                    success: false,
                    result: None,
                    error_code: Some("unknown_command".to_string()),
                    message: Some(format!("unknown command {command}")),
                });
            }
            ServerMessage::Result(ResultMessage {
                message_id,
                success: true,
                result: Some(result.unwrap_or_else(|| json!({ "success": true }))),
                error_code: None,
                message: None,
            })
        }
    }
}

fn json_to_message(value: Value) -> ServerMessage {
    serde_json::from_value(value).unwrap_or(ServerMessage::Unsupported)
}

async fn send_frame(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    message: ServerMessage,
) -> Result<(), tokio_tungstenite::tungstenite::Error> {
    let text = serde_json::to_string(&message).map_err(|err| {
        tokio_tungstenite::tungstenite::Error::Io(std::io::Error::other(err.to_string()))
    })?;
    ws.send(Message::Text(text.into())).await
}
