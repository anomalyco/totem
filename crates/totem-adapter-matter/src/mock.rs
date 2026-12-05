//! In-process Matter Controller Sidecar mock for deterministic end-to-end tests.
//!
//! The mock binds a real `127.0.0.1:0` TCP listener, speaks the same JSON WebSocket
//! frames as `matterjs-server` (initial `server_info`, `start_listening`, correlated
//! `device_command` / `write_attribute` results, `attribute_updated` pushes), validates
//! outbound commands against the real per-cluster command allowlist, records every frame
//! it receives, and can force a disconnect or stall replies so reconnection, timeouts and
//! resync can be tested.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, Notify};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

use crate::protocol::{
    is_allowed_device_command, json_scalar_to_string, json_u64, AttributePath, MatterNode,
    ServerInfoMessage, ATTR_COLOR_TEMPERATURE_MIREDS, ATTR_CURRENT_LEVEL, ATTR_LOCK_STATE,
    CLUSTER_COLOR_CONTROL, CLUSTER_DOOR_LOCK, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
    COMMAND_LOCK_DOOR, COMMAND_OFF, COMMAND_ON, COMMAND_UNLOCK_DOOR, LOCK_STATE_LOCKED,
    LOCK_STATE_UNLOCKED,
};

/// One `device_command` received by the mock sidecar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapturedCommand {
    pub message_id: String,
    pub node_id: u64,
    pub endpoint_id: u16,
    pub cluster_id: u32,
    pub command_name: String,
    pub payload: Value,
    /// Matter timed-interaction timeout, required for DoorLock lock/unlock.
    pub timed_request_timeout_ms: Option<u32>,
}

impl CapturedCommand {
    /// Returns the payload field `key` as a `u64`.
    pub fn payload_u64(&self, key: &str) -> Option<u64> {
        json_u64(self.payload.get(key))
    }
}

/// One `write_attribute` received by the mock sidecar, in real wire shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapturedWrite {
    pub message_id: String,
    pub node_id: u64,
    pub attribute_path: String,
    pub value: Value,
}

impl CapturedWrite {
    /// Parsed `<endpoint>/<cluster>/<attribute>` components of `attribute_path`.
    pub fn path(&self) -> Option<AttributePath> {
        AttributePath::parse(&self.attribute_path)
    }
}

struct MockState {
    nodes: BTreeMap<u64, MatterNode>,
    commands: Vec<CapturedCommand>,
    writes: Vec<CapturedWrite>,
    senders: BTreeMap<u64, mpsc::UnboundedSender<Message>>,
    next_connection_id: u64,
    connection_count: u64,
    start_listening_count: u64,
    fabric_id: u64,
    ignore_commands: bool,
    /// Attribute updates pushed right after the result of the next `device_command`: what
    /// happens next at the device, for example someone pressing its button.
    after_command: std::collections::VecDeque<(String, Value)>,
}

struct MockInner {
    state: Mutex<MockState>,
    notify: Notify,
    close_tx: broadcast::Sender<()>,
}

/// Bound local Matter sidecar mock.
pub struct MatterMockServer {
    inner: Arc<MockInner>,
    url: String,
    addr: SocketAddr,
    accept_task: Option<JoinHandle<()>>,
}

impl MatterMockServer {
    /// Binds `127.0.0.1:0` and starts accepting WebSocket connections.
    pub async fn spawn(nodes: Vec<MatterNode>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (close_tx, _) = broadcast::channel(16);
        let inner = Arc::new(MockInner {
            state: Mutex::new(MockState {
                nodes: nodes.into_iter().map(|node| (node.node_id, node)).collect(),
                commands: Vec::new(),
                writes: Vec::new(),
                senders: BTreeMap::new(),
                next_connection_id: 1,
                connection_count: 0,
                start_listening_count: 0,
                fabric_id: 1,
                ignore_commands: false,
                after_command: std::collections::VecDeque::new(),
            }),
            notify: Notify::new(),
            close_tx,
        });

        let accept_inner = Arc::clone(&inner);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let connection_inner = Arc::clone(&accept_inner);
                let connection_id = {
                    let mut state = connection_inner.state.lock();
                    let id = state.next_connection_id;
                    state.next_connection_id = state.next_connection_id.saturating_add(1);
                    id
                };
                tokio::spawn(async move {
                    handle_connection(stream, connection_inner, connection_id).await;
                });
            }
        });

        Ok(Self {
            inner,
            url: format!("ws://{addr}/ws"),
            addr,
            accept_task: Some(accept_task),
        })
    }

    /// Returns the bound socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the `ws://127.0.0.1:<port>/ws` URL to give the Adapter.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// Sets the fabric identity reported by the next `server_info` frame.
    pub fn set_fabric_id(&self, fabric_id: u64) {
        self.inner.state.lock().fabric_id = fabric_id;
    }

    /// When `true`, `device_command` / `write_attribute` frames are recorded but never
    /// answered, simulating a sidecar whose replies stop arriving.
    pub fn set_ignore_commands(&self, ignore: bool) {
        self.inner.state.lock().ignore_commands = ignore;
    }

    /// Updates a node attribute snapshot without pushing an event.
    pub fn set_attribute(&self, node_id: u64, path: impl Into<String>, value: Value) {
        let path = path.into();
        let mut state = self.inner.state.lock();
        if let Some(node) = state.nodes.get_mut(&node_id) {
            node.attributes.insert(path, value);
        }
    }

    /// Makes the result of the next `device_command` be followed, on the same connection, by
    /// an `attribute_updated` event setting `path` to `value`.
    pub fn push_after_next_command(&self, path: impl Into<String>, value: Value) {
        self.inner
            .state
            .lock()
            .after_command
            .push_back((path.into(), value));
    }

    /// Pushes an `attribute_updated` event to every connected client.
    pub fn push_attribute(&self, node_id: u64, path: impl Into<String>, value: Value) {
        let path = path.into();
        {
            let mut state = self.inner.state.lock();
            if let Some(node) = state.nodes.get_mut(&node_id) {
                node.attributes.insert(path.clone(), value.clone());
            }
        }
        let frame = json!({
            "event": "attribute_updated",
            "data": [node_id, path, value],
        });
        let message = text_message(frame);
        let senders: Vec<mpsc::UnboundedSender<Message>> = {
            let state = self.inner.state.lock();
            state.senders.values().cloned().collect()
        };
        for sender in senders {
            let _ = sender.send(message.clone());
        }
        self.inner.notify.notify_waiters();
    }

    /// Pushes a `node_removed` event to every connected client.
    pub fn push_node_removed(&self, node_id: u64) {
        let frame = json!({ "event": "node_removed", "data": [node_id] });
        let message = text_message(frame);
        let senders: Vec<mpsc::UnboundedSender<Message>> = {
            let state = self.inner.state.lock();
            state.senders.values().cloned().collect()
        };
        for sender in senders {
            let _ = sender.send(message.clone());
        }
        self.inner.notify.notify_waiters();
    }

    /// Forces every active connection to close, exercising the Adapter reconnect path.
    pub fn disconnect_all(&self) {
        let _ = self.inner.close_tx.send(());
        self.inner.notify.notify_waiters();
    }

    /// Returns a snapshot of every `device_command` captured so far.
    pub fn commands(&self) -> Vec<CapturedCommand> {
        self.inner.state.lock().commands.clone()
    }

    /// Returns a snapshot of every `write_attribute` captured so far.
    pub fn writes(&self) -> Vec<CapturedWrite> {
        self.inner.state.lock().writes.clone()
    }

    /// Returns the number of captured `device_command` frames.
    pub fn command_count(&self) -> usize {
        self.inner.state.lock().commands.len()
    }

    /// Returns the number of captured `write_attribute` frames.
    pub fn write_count(&self) -> usize {
        self.inner.state.lock().writes.len()
    }

    /// Returns the number of completed `start_listening` handshakes.
    pub fn start_listening_count(&self) -> u64 {
        self.inner.state.lock().start_listening_count
    }

    /// Returns the number of accepted WebSocket connections.
    pub fn connection_count(&self) -> u64 {
        self.inner.state.lock().connection_count
    }

    /// Waits until at least `count` commands have been captured.
    pub async fn wait_for_commands(&self, count: usize, timeout: Duration) -> bool {
        self.wait_until(timeout, || self.command_count() >= count)
            .await
    }

    /// Waits until at least `count` `start_listening` handshakes have completed.
    pub async fn wait_for_start_listening(&self, count: u64, timeout: Duration) -> bool {
        self.wait_until(timeout, || self.start_listening_count() >= count)
            .await
    }

    async fn wait_until<F: Fn() -> bool>(&self, timeout: Duration, predicate: F) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.notify.notified();
            if predicate() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return predicate();
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep_until(deadline) => return predicate(),
            }
        }
    }
}

impl Drop for MatterMockServer {
    fn drop(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        let _ = self.inner.close_tx.send(());
    }
}

async fn handle_connection(stream: TcpStream, inner: Arc<MockInner>, connection_id: u64) {
    let Ok(mut websocket) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };

    let (sender, mut receiver) = mpsc::unbounded_channel::<Message>();
    {
        let mut state = inner.state.lock();
        state.senders.insert(connection_id, sender);
        state.connection_count = state.connection_count.saturating_add(1);
    }
    inner.notify.notify_waiters();

    let mut close_rx = inner.close_tx.subscribe();
    let fabric_id = inner.state.lock().fabric_id;
    let server_info = ServerInfoMessage {
        fabric_id,
        compressed_fabric_id: fabric_id,
        schema_version: 11,
        min_supported_schema_version: 11,
        sdk_version: "totem-matter-mock".to_string(),
        wifi_credentials_set: false,
        thread_credentials_set: false,
    };
    if let Ok(text) = serde_json::to_string(&server_info) {
        let _ = websocket.send(Message::Text(text.into())).await;
    }

    loop {
        tokio::select! {
            _ = close_rx.recv() => {
                let _ = websocket.close(None).await;
                break;
            }
            message = receiver.recv() => {
                match message {
                    Some(message) => {
                        if websocket.send(message).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = websocket.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        for reply in handle_text(&inner, text.as_str()) {
                            if websocket.send(reply).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = websocket.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    inner.state.lock().senders.remove(&connection_id);
}

fn handle_text(inner: &MockInner, text: &str) -> Vec<Message> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let command = value
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let message_id = value
        .get("message_id")
        .and_then(json_scalar_to_string)
        .unwrap_or_default();

    match command {
        "start_listening" => {
            let nodes = {
                let mut state = inner.state.lock();
                state.start_listening_count = state.start_listening_count.saturating_add(1);
                state.nodes.values().cloned().collect::<Vec<MatterNode>>()
            };
            inner.notify.notify_waiters();
            vec![text_message(json!({
                "message_id": message_id,
                "result": nodes,
            }))]
        }
        "device_command" => handle_device_command(inner, &message_id, value.get("args")),
        "write_attribute" => handle_write_attribute(inner, &message_id, value.get("args")),
        other => vec![error_message(
            &message_id,
            "unknown_command",
            &format!("unsupported mock command '{other}'"),
        )],
    }
}

fn handle_device_command(
    inner: &MockInner,
    message_id: &str,
    args: Option<&Value>,
) -> Vec<Message> {
    let Some(args) = args else {
        return vec![error_message(message_id, "invalid_args", "missing args")];
    };
    let node_id = json_u64(args.get("node_id")).unwrap_or_default();
    let endpoint_id = json_u64(args.get("endpoint_id"))
        .and_then(|id| u16::try_from(id).ok())
        .unwrap_or_default();
    let cluster_id = json_u64(args.get("cluster_id"))
        .and_then(|id| u32::try_from(id).ok())
        .unwrap_or_default();
    let command_name = args
        .get("command_name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let timed_request_timeout_ms =
        json_u64(args.get("timed_request_timeout_ms")).and_then(|ms| u32::try_from(ms).ok());
    let captured = CapturedCommand {
        message_id: message_id.to_string(),
        node_id,
        endpoint_id,
        cluster_id,
        command_name,
        payload: args.get("payload").cloned().unwrap_or(Value::Null),
        timed_request_timeout_ms,
    };

    let ignore = {
        let mut state = inner.state.lock();
        state.commands.push(captured.clone());
        state.ignore_commands
    };
    inner.notify.notify_waiters();
    if ignore {
        return Vec::new();
    }

    // Validate against the real Matter per-cluster command allowlist: unknown names must
    // fail loudly with an `error_code` rather than being silently ignored.
    if !is_allowed_device_command(captured.cluster_id, &captured.command_name) {
        return vec![error_message(
            message_id,
            "unknown_command",
            &format!(
                "cluster {} has no command '{}'",
                captured.cluster_id, captured.command_name
            ),
        )];
    }

    // DoorLock lock/unlock are Matter timed interactions: they must carry a timeout.
    if captured.cluster_id == CLUSTER_DOOR_LOCK && captured.timed_request_timeout_ms.is_none() {
        return vec![error_message(
            message_id,
            "timed_request_required",
            "DoorLock LockDoor/UnlockDoor require timed_request_timeout_ms",
        )];
    }

    let (event, after) = {
        let mut state = inner.state.lock();
        let event = apply_command(&mut state, &captured);
        (event, state.after_command.pop_front())
    };
    inner.notify.notify_waiters();

    let mut replies = vec![text_message(json!({
        "message_id": message_id,
        "result": Value::Null,
    }))];
    if let Some((path, value)) = event {
        replies.push(text_message(json!({
            "event": "attribute_updated",
            "data": [node_id, path, value],
        })));
    }
    if let Some((path, value)) = after {
        replies.push(text_message(json!({
            "event": "attribute_updated",
            "data": [node_id, path, value],
        })));
    }
    replies
}

fn handle_write_attribute(
    inner: &MockInner,
    message_id: &str,
    args: Option<&Value>,
) -> Vec<Message> {
    let Some(args) = args else {
        return vec![error_message(message_id, "invalid_args", "missing args")];
    };
    let node_id = json_u64(args.get("node_id")).unwrap_or_default();
    let Some(attribute_path) = args.get("attribute_path").and_then(Value::as_str) else {
        return vec![error_message(
            message_id,
            "invalid_args",
            "write_attribute requires attribute_path",
        )];
    };
    let Some(path) = AttributePath::parse(attribute_path) else {
        return vec![error_message(
            message_id,
            "invalid_args",
            "attribute_path must be <endpoint>/<cluster>/<attribute>",
        )];
    };
    let attribute_value = args.get("value").cloned().unwrap_or(Value::Null);
    let captured = CapturedWrite {
        message_id: message_id.to_string(),
        node_id,
        attribute_path: path.to_string(),
        value: attribute_value.clone(),
    };

    let ignore = {
        let mut state = inner.state.lock();
        state.writes.push(captured);
        let ignore = state.ignore_commands;
        if !ignore {
            if let Some(node) = state.nodes.get_mut(&node_id) {
                node.attributes
                    .insert(path.to_string(), attribute_value.clone());
            }
        }
        ignore
    };
    inner.notify.notify_waiters();
    if ignore {
        return Vec::new();
    }

    vec![
        text_message(json!({
            "message_id": message_id,
            "result": Value::Null,
        })),
        text_message(json!({
            "event": "attribute_updated",
            "data": [node_id, path, attribute_value],
        })),
    ]
}

fn apply_command(state: &mut MockState, command: &CapturedCommand) -> Option<(String, Value)> {
    let endpoint = command.endpoint_id;
    let (cluster_id, attribute_id, value) = match command.cluster_id {
        CLUSTER_ON_OFF => {
            let value = match command.command_name.as_str() {
                COMMAND_ON => json!(true),
                COMMAND_OFF => json!(false),
                _ => return None,
            };
            (CLUSTER_ON_OFF, 0, value)
        }
        CLUSTER_LEVEL_CONTROL => {
            let level = command.payload_u64("level").unwrap_or(0).min(254);
            (CLUSTER_LEVEL_CONTROL, ATTR_CURRENT_LEVEL, json!(level))
        }
        CLUSTER_COLOR_CONTROL => {
            let mireds = command.payload_u64("colorTemperatureMireds")?;
            (
                CLUSTER_COLOR_CONTROL,
                ATTR_COLOR_TEMPERATURE_MIREDS,
                json!(mireds),
            )
        }
        CLUSTER_DOOR_LOCK => {
            let value = match command.command_name.as_str() {
                COMMAND_LOCK_DOOR => json!(LOCK_STATE_LOCKED),
                COMMAND_UNLOCK_DOOR => json!(LOCK_STATE_UNLOCKED),
                _ => return None,
            };
            (CLUSTER_DOOR_LOCK, ATTR_LOCK_STATE, value)
        }
        _ => return None,
    };

    let node = state.nodes.get_mut(&command.node_id)?;
    let path = format!("{endpoint}/{cluster_id}/{attribute_id}");
    node.attributes.insert(path.clone(), value.clone());

    // A LevelControl move to a non-zero level also turns the light on.
    if cluster_id == CLUSTER_LEVEL_CONTROL {
        let on = value.as_u64().unwrap_or(0) > 0;
        node.attributes
            .insert(format!("{endpoint}/{CLUSTER_ON_OFF}/0"), json!(on));
    }

    Some((path, value))
}

fn text_message(value: Value) -> Message {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    Message::Text(text.into())
}

fn error_message(message_id: &str, code: &str, details: &str) -> Message {
    text_message(json!({
        "message_id": message_id,
        "error_code": code,
        "details": details,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_state() -> MockInner {
        MockInner {
            state: Mutex::new(MockState {
                nodes: BTreeMap::new(),
                commands: Vec::new(),
                writes: Vec::new(),
                senders: BTreeMap::new(),
                next_connection_id: 1,
                connection_count: 0,
                start_listening_count: 0,
                fabric_id: 1,
                ignore_commands: false,
                after_command: std::collections::VecDeque::new(),
            }),
            notify: Notify::new(),
            close_tx: broadcast::channel(4).0,
        }
    }

    fn reply_json(message: &Message) -> Value {
        match message {
            Message::Text(text) => serde_json::from_str(text.as_str()).expect("json reply"),
            other => panic!("expected a text reply, got {other:?}"),
        }
    }

    #[test]
    fn mock_rejects_invented_device_commands_with_error_code() {
        let inner = mock_state();
        let frame = json!({
            "message_id": "m1",
            "command": "device_command",
            "args": {
                "node_id": 1,
                "endpoint_id": 1,
                "cluster_id": 0x0201,
                "command_name": "SetSystemMode",
                "payload": { "systemMode": 4 },
            }
        });
        let replies = handle_text(&inner, &frame.to_string());
        assert_eq!(replies.len(), 1);
        let reply = reply_json(&replies[0]);
        assert_eq!(reply["message_id"], "m1");
        assert_eq!(reply["error_code"], "unknown_command");
        // The command is recorded so tests can prove it was attempted.
        assert_eq!(inner.state.lock().commands.len(), 1);
    }

    #[test]
    fn mock_requires_timed_interaction_for_door_lock() {
        let inner = mock_state();
        inner.state.lock().nodes.insert(2, MatterNode::new(2));
        let frame = json!({
            "message_id": "m2",
            "command": "device_command",
            "args": {
                "node_id": 2,
                "endpoint_id": 1,
                "cluster_id": 0x0101,
                "command_name": "UnlockDoor",
                "payload": {},
            }
        });
        let replies = handle_text(&inner, &frame.to_string());
        assert_eq!(replies.len(), 1);
        assert_eq!(
            reply_json(&replies[0])["error_code"],
            "timed_request_required"
        );

        let frame = json!({
            "message_id": "m3",
            "command": "device_command",
            "args": {
                "node_id": 2,
                "endpoint_id": 1,
                "cluster_id": 0x0101,
                "command_name": "UnlockDoor",
                "payload": {},
                "timed_request_timeout_ms": 1000,
            }
        });
        let replies = handle_text(&inner, &frame.to_string());
        assert_eq!(replies.len(), 2);
        assert!(reply_json(&replies[0]).get("error_code").is_none());
        let commands = inner.state.lock().commands.clone();
        assert_eq!(commands[1].timed_request_timeout_ms, Some(1000));
    }

    #[test]
    fn mock_accepts_real_write_attribute_shape_and_records_it() {
        let inner = mock_state();
        {
            let mut state = inner.state.lock();
            state.nodes.insert(7, MatterNode::new(7));
        }
        let frame = json!({
            "message_id": "w1",
            "command": "write_attribute",
            "args": { "node_id": 7, "attribute_path": "1/513/28", "value": 4 }
        });
        let replies = handle_text(&inner, &frame.to_string());
        assert_eq!(replies.len(), 2);
        let writes = inner.state.lock().writes.clone();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].node_id, 7);
        assert_eq!(writes[0].attribute_path, "1/513/28");
        assert_eq!(writes[0].value, json!(4));
        assert_eq!(
            inner.state.lock().nodes[&7].attributes["1/513/28"],
            json!(4)
        );
    }

    #[test]
    fn mock_ignores_replies_when_instructed() {
        let inner = mock_state();
        inner.state.lock().ignore_commands = true;
        let frame = json!({
            "message_id": "w2",
            "command": "write_attribute",
            "args": { "node_id": 7, "attribute_path": "1/513/28", "value": 4 }
        });
        assert!(handle_text(&inner, &frame.to_string()).is_empty());
        assert_eq!(inner.state.lock().writes.len(), 1);
    }
}
