//! End-to-end tests for SEP-3415 MCP push events and MCP resource subscriptions in `wrath-mcp`.
//!
//! Exercises:
//! - `initialize` and `server/discover` (2026-07-28) capability negotiation
//! - `events/list` returning all 9 push event types with strict OpenCode-compatible schemas
//! - `events/stream` filtering (`device.changed`, `button.pressed`, `motion.detected`,
//!   `approval.requested`, `approval.resolved`, `routine.ran`, `integration.status`)
//! - `notifications/cancelled` stopping delivery cleanly
//! - Two consecutive identical `button@1` presses both delivered
//! - `resources/subscribe` & `resources/unsubscribe` emitting `notifications/resources/updated`
//! - Clean `-32023` / `-32602` errors for unknown event names, bad filters, and invalid resource URIs
//! - Hub SSE drop reconnect without stalling stdio + `notifications/events/terminated` on revoke
//! - Periodic `notifications/events/heartbeat` on a quiet stream

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};
use tokio::net::{TcpListener, TcpSocket};
use wrath_core::household::PrincipalRole;
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, Grant, GrantApprovalPayload, GrantAskPayload,
    GrantEffect, GrantEpoch, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    Route, RouteFilter, SafetyClass, Schema, SchemaName, SchemaPattern, SubscriberClass,
    Supervisor, ThingId,
};
use wrath_mcp::events::{
    EVENTS_EXTENSION_ID, EVENT_TYPE_NAMES, MAX_EVENT_SUBSCRIPTIONS, SUBSCRIPTION_ID_META_KEY,
};
use wrath_mcp::McpServer;
use wrath_protocol::{EventFrame, StreamControl};
use wrath_server::ServerAdapter;

#[path = "mcp_events_e2e/layout.rs"]
mod layout;
#[path = "mcp_events_e2e/reconnect.rs"]
mod reconnect;
#[path = "mcp_events_e2e/replay.rs"]
mod replay;
use reconnect::{check_reconnect, Interruption};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const QUIET_WINDOW: Duration = Duration::from_millis(250);

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

/// An in-process stdio session driving `McpServer::serve` over duplex pipes.
struct Session {
    input: DuplexStream,
    output: Lines<BufReader<DuplexStream>>,
    buffered: std::collections::VecDeque<Value>,
    served: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Session {
    fn start(server: McpServer) -> Self {
        let server = Arc::new(server);
        let (input, server_in) = tokio::io::duplex(1 << 20);
        let (server_out, output) = tokio::io::duplex(1 << 20);
        let served = tokio::spawn(server.serve(BufReader::new(server_in), server_out));
        Self {
            input,
            output: BufReader::new(output).lines(),
            buffered: std::collections::VecDeque::new(),
            served,
        }
    }

    async fn send(&mut self, msg: &Value) {
        let line = msg.to_string();
        self.input.write_all(line.as_bytes()).await.unwrap();
        self.input.write_all(b"\n").await.unwrap();
        self.input.flush().await.unwrap();
    }

    async fn read_wire_msg(&mut self) -> Value {
        let line = tokio::time::timeout(IO_TIMEOUT, self.output.next_line())
            .await
            .expect("timed out waiting for MCP output frame")
            .expect("stdout read error")
            .expect("MCP server closed stdout unexpectedly");
        serde_json::from_str(&line).unwrap_or_else(|err| panic!("invalid JSON ({err}): {line}"))
    }

    async fn try_next_msg(&mut self, wait: Duration) -> Option<Value> {
        if let Some(msg) = self.buffered.pop_front() {
            return Some(msg);
        }
        match tokio::time::timeout(wait, self.output.next_line()).await {
            Ok(Ok(Some(line))) => Some(
                serde_json::from_str(&line)
                    .unwrap_or_else(|err| panic!("invalid JSON ({err}): {line}")),
            ),
            Ok(Ok(None)) => None,
            Ok(Err(err)) => panic!("stdout read error: {err}"),
            Err(_) => None,
        }
    }

    async fn wait_for<F>(&mut self, what: &str, mut predicate: F) -> Value
    where
        F: FnMut(&Value) -> bool,
    {
        if let Some(idx) = self.buffered.iter().position(&mut predicate) {
            return self.buffered.remove(idx).unwrap();
        }
        tokio::time::timeout(IO_TIMEOUT, async {
            loop {
                let msg = self.read_wire_msg().await;
                if predicate(&msg) {
                    return msg;
                }
                self.buffered.push_back(msg);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
    }

    async fn ask(&mut self, msg: Value) -> Value {
        let id = msg["id"].clone();
        self.send(&msg).await;
        self.wait_for(&format!("response for id {id}"), |frame| frame.get("id") == Some(&id)).await
    }

    async fn finish(mut self) {
        let _ = self.input.shutdown().await;
        drop(self.input);
        tokio::time::timeout(IO_TIMEOUT, self.served)
            .await
            .expect("server did not shut down cleanly on EOF")
            .expect("server task panicked")
            .expect("server returned io error");
    }
}

struct TestHub {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    url: String,
    agent_token: String,
    adapter: PrincipalId,
}

impl TestHub {
    async fn start() -> Self {
        let (hub, socket) = Self::bound(PrincipalRole::Agent);
        hub.listen(socket);
        hub
    }

    // Keep the port reserved even when the hub is offline.
    fn bound(role: PrincipalRole) -> (Self, TcpSocket) {
        let bus = EventBus::new("bus-mcp-events-e2e");
        for descriptor in [
            Schema::new(schema("switch@1"), json!({ "type": "object" })).with_retained(true),
            Schema::new(schema("name@1"), json!({ "type": "object" })).with_retained(true),
            Schema::new(schema("button@1"), json!({ "type": "object" })).with_retained(false),
            Schema::new(schema("motion@1"), json!({ "type": "object" })).with_retained(true),
            Schema::new(schema("occupancy@1"), json!({ "type": "object" })).with_retained(true),
            Schema::new(schema("lock@1"), json!({ "type": "object" }))
                .with_retained(true)
                .with_safety(SafetyClass::Critical),
            Schema::new(schema("routine.run@1"), json!({ "type": "object" })).with_retained(false),
            Schema::new(schema("integration.status@1"), json!({ "type": "object" }))
                .with_retained(true),
        ] {
            bus.schemas().register(descriptor).unwrap();
        }

        let adapter = principal("/adapters/sim-home");
        bus.grants().register_principal(
            adapter.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );
        for act in [BusAction::Emit, BusAction::Receive] {
            bus.grants()
                .add_grant(Grant::new(
                    adapter.clone(),
                    act,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .unwrap();
        }

        let agent = principal("/principals/assistant");
        bus.grants().register_household(agent.clone(), role);
        bus.grants()
            .add_grant(Grant::new(
                agent.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();


        bus.grants().add_grant(Grant::new(
            agent.clone(), BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/system/integrations/**").unwrap()),
            SchemaPattern::Exact(schema("integration.status@1")),
            GrantEffect::Allow, PrincipalId::root(),
        )).unwrap();

        let agent_token = bus
            .grants()
            .mint_stream_token(
                &agent,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                3600,
            )
            .unwrap()
            .encode_bearer()
            .unwrap();

        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let supervisor = Supervisor::new(Arc::clone(&bus));
        (Self {
            bus,
            supervisor,
            url: format!("http://{addr}"),
            agent_token,
            adapter,
        }, socket)
    }

    fn listen(&self, socket: TcpSocket) {
        let listener = socket.listen(128).unwrap();
        let rooms = layout::Rooms(tokio::sync::watch::channel(Default::default()).0);
        let server = Arc::new(ServerAdapter::with_listener(listener).unwrap().with_rooms(Arc::new(rooms)));
        self.supervisor.start_root_adapter(server).unwrap();
    }

    fn register_device(&self, path: &str, schemas: &[&str], name: &str) -> ThingId {
        let emitted: Vec<SchemaName> = schemas
            .iter()
            .copied()
            .chain(std::iter::once("name@1"))
            .map(schema)
            .collect();
        let thing = self
            .bus
            .paths()
            .register(p(path), emitted.clone(), emitted)
            .unwrap();
        self.emit_fact(thing, path, "name@1", json!({ "name": name }));
        thing
    }

    fn emit_fact(&self, thing: ThingId, path: &str, schema_name: &str, payload: Value) {
        self.bus
            .emit(Event::fact(
                thing,
                p(path),
                schema(schema_name),
                payload,
                self.adapter.clone(),
                Origin::Adapter,
            ))
            .unwrap();
    }

    async fn shutdown(self) {
        self.supervisor.shutdown_all();
    }
}

fn assert_plain_sentence(error: &Value, context: &str) {
    let msg = error["message"]
        .as_str()
        .unwrap_or_else(|| panic!("{context}: missing error message: {error}"));
    let first = msg.chars().next().unwrap_or(' ');
    assert!(
        first.is_uppercase() || first == '"',
        "{context}: not a sentence: {msg:?}"
    );
    assert!(msg.ends_with('.'), "{context}: not a sentence: {msg:?}");
}

fn list_devices() -> Value {
    json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_devices","arguments":{}}})
}

fn subscribe() -> Value {
    json!({"jsonrpc":"2.0","id":4,"method":"events/stream","params":{"name":"device.changed"}})
}

#[tokio::test(start_paused = true)]
async fn offline_start_recovers_on_the_next_call_and_streams() {
    let (hub, socket) = TestHub::bound(PrincipalRole::Agent);
    let mut session = Session::start(McpServer::new(&hub.url, &hub.agent_token));
    let init = session.ask(json!({"jsonrpc":"2.0","id":1,"method":"initialize"})).await;
    assert_eq!(init["result"]["serverInfo"]["name"], "wrath-mcp");
    let catalog = session.ask(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
    assert_eq!(catalog["result"]["tools"].as_array().unwrap().len(), 13);
    assert!(serde_json::to_vec(&catalog).unwrap().len().div_ceil(4) < 1300);

    let reply = session.ask(list_devices()).await;
    assert_eq!(reply["result"]["isError"], true, "{reply}");
    let body: Value = serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["status"], "hub_unreachable");
    assert_eq!(body["code"], "hub_unavailable");
    // A bound socket without listen refuses connections on Linux and
    // silently drops them on macOS.
    let message = body["message"].as_str().unwrap();
    match body["cause"]["kind"].as_str() {
        Some("connection_refused") => assert!(message.contains("Connection refused")),
        Some("timeout") => assert!(message.contains("did not answer in time")),
        _ => panic!("unexpected failure: {body}"),
    }
    assert!(!reply.to_string().contains(&hub.agent_token));
    let stream = session.ask(subscribe()).await;
    assert_eq!(stream["error"]["data"]["code"], "hub_unavailable");
    assert_eq!(stream["error"]["data"]["cause"], body["cause"]);
    assert_eq!(stream["error"]["message"], body["message"]);

    tokio::time::resume();
    hub.listen(socket);
    let reply = session.ask(list_devices()).await;
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    session.send(&subscribe()).await;
    session.wait_for("active", |m| m["method"] == "notifications/events/active").await;
    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn an_invalid_token_stops_stdio_before_discovery_when_online() {
    let hub = TestHub::start().await;
    let server = Arc::new(McpServer::new(&hub.url, "invalid"));
    let err = server.serve(tokio::io::empty(), tokio::io::sink()).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!err.to_string().contains("invalid"));
    hub.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn offline_start_never_admits_human_or_invalid_tokens() {
    for role in [PrincipalRole::Family, PrincipalRole::Admin, PrincipalRole::Guest, PrincipalRole::Agent] {
        let (hub, socket) = TestHub::bound(role);
        let token = if role == PrincipalRole::Agent { "invalid" } else { &hub.agent_token };
        let mut session = Session::start(McpServer::new(&hub.url, token));
        let init = session.ask(json!({"jsonrpc":"2.0","id":1,"method":"initialize"})).await;
        assert!(init["result"].is_object());
        tokio::time::resume();
        hub.listen(socket);
        let refusal = match role {
            PrincipalRole::Family | PrincipalRole::Admin => "Privileged token rejected. Use an agent token.",
            _ => "The hub could not verify an agent token. Use an agent token.",
        };
        for call in [list_devices(), subscribe(), list_devices()] {
            let reply = session.ask(call).await;
            assert_eq!(reply["error"]["code"], -32001, "{reply}");
            assert_eq!(reply["error"]["message"], refusal);
            assert!(reply.get("result").is_none());
        }
        session.finish().await;
        hub.shutdown().await;
        tokio::time::pause();
    }
}

#[tokio::test]
async fn initialize_and_discover_advertise_events_and_resource_subscriptions() {
    let hub = TestHub::start().await;

    // 1. Legacy initialize (2025-03-26)
    {
        let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());
        let init = session
            .ask(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1.0" }
                }
            }))
            .await;
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(init["result"]["capabilities"]["resources"]["subscribe"], true);
        assert_eq!(
            init["result"]["capabilities"]["extensions"][EVENTS_EXTENSION_ID],
            json!({})
        );
        assert!(init["result"].get("resultType").is_none());

        let listed = session
            .ask(json!({ "jsonrpc": "2.0", "id": 2, "method": "events/list", "params": {} }))
            .await;
        let events = listed["result"]["events"].as_array().expect("events array");
        assert_eq!(events.len(), 9);
        let names: Vec<&str> = events.iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert_eq!(names, EVENT_TYPE_NAMES);
        for ev in events {
            assert_eq!(ev["delivery"], json!(["push"]));
            assert!(ev["description"].is_string());
            assert_eq!(ev["inputSchema"]["type"], "object");
            assert_eq!(ev["payloadSchema"]["type"], "object");
        }
        assert!(listed["result"].get("nextCursor").is_none());

        let bad_cursor = session
            .ask(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "events/list",
                "params": { "cursor": "page-2" }
            }))
            .await;
        assert_eq!(bad_cursor["error"]["code"], -32602);
        assert_plain_sentence(&bad_cursor["error"], "events/list cursor");

        session.finish().await;
    }

    // 2. Modern 2026-07-28 server/discover handshake (OpenCode wire contract)
    {
        let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());
        let discover = session
            .ask(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {
                            "extensions": { "io.modelcontextprotocol/events": {} }
                        }
                    }
                }
            }))
            .await;
        assert_eq!(discover["result"]["resultType"], "complete");
        assert_eq!(discover["result"]["ttlMs"], 0);
        assert_eq!(discover["result"]["cacheScope"], "private");
        assert_eq!(discover["result"]["supportedVersions"], json!(["2026-07-28"]));
        assert_eq!(
            discover["result"]["capabilities"]["extensions"][EVENTS_EXTENSION_ID],
            json!({})
        );
        assert_eq!(
            discover["result"]["capabilities"]["resources"]["subscribe"],
            true
        );
        assert_eq!(
            discover["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "wrath-mcp"
        );

        let listed = session
            .ask(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "events/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }))
            .await;
        assert_eq!(listed["result"]["resultType"], "complete");
        assert_eq!(listed["result"]["events"].as_array().unwrap().len(), 9);
        let catalog = session.ask(json!({"jsonrpc":"2.0","id":3,"method":"tools/list"})).await;
        assert_eq!(catalog["result"]["resultType"],"complete");
        assert_eq!(catalog["result"]["tools"].as_array().unwrap().len(),13);
        let bytes = serde_json::to_vec(&catalog).unwrap().len();
        eprintln!("Modern catalog: {bytes} bytes ({} estimated tokens)",bytes.div_ceil(4));
        assert!(bytes.div_ceil(4) < 1300);

        session.finish().await;
    }

    hub.shutdown().await;
}

#[tokio::test]
async fn device_changed_filters_correctly_and_stops_on_cancel() {
    let hub = TestHub::start().await;
    let kitchen_lamp = hub.register_device("/home/kitchen/lamp", &["switch@1"], "Kitchen Lamp");
    let bedroom_fan = hub.register_device("/home/bedroom/fan", &["switch@1"], "Bedroom Fan");
    hub.emit_fact(kitchen_lamp, "/home/kitchen/lamp", "switch@1", json!({ "on": false }));
    hub.emit_fact(bedroom_fan, "/home/bedroom/fan", "switch@1", json!({ "on": false }));

    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());

    // Subscribe to device.changed for Kitchen Lamp only.
    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "events/stream",
            "params": {
                "name": "device.changed",
                "arguments": { "device": "Kitchen Lamp", "schema": "switch@1" }
            }
        }))
        .await;

    let active = session
        .wait_for("notifications/events/active", |m| {
            m["method"] == "notifications/events/active"
        })
        .await;
    assert_eq!(active["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 10);
    assert_eq!(active["params"]["truncated"], false);
    assert!(active["params"]["heartbeatMs"].as_u64().unwrap_or(0) > 0);

    // Flip Bedroom Fan (should NOT match) and Kitchen Lamp (SHOULD match).
    hub.emit_fact(bedroom_fan, "/home/bedroom/fan", "switch@1", json!({ "on": true }));
    hub.emit_fact(kitchen_lamp, "/home/kitchen/lamp", "switch@1", json!({ "on": true }));

    let ev = session
        .wait_for("Kitchen Lamp device.changed", |m| {
            m["method"] == "notifications/events/event"
        })
        .await;
    assert_eq!(ev["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 10);
    assert_eq!(ev["params"]["name"], "device.changed");
    assert!(ev["params"]["eventId"].is_string());
    assert!(ev["params"]["timestamp"].is_string());
    assert!(ev["params"]["cursor"].is_string());
    assert_ne!(ev["params"]["cursor"], active["params"]["cursor"]);
    assert_eq!(ev["params"]["data"]["path"], "/home/kitchen/lamp");
    assert_eq!(ev["params"]["data"]["device"], "Kitchen Lamp");
    assert_eq!(ev["params"]["data"]["schema"], "switch@1");
    assert_eq!(ev["params"]["data"]["state"], json!({ "on": true }));
    assert_eq!(ev["params"]["data"]["summary"], "On");

    // Verify no stray event arrived for Bedroom Fan.
    assert!(
        session.try_next_msg(QUIET_WINDOW).await.is_none(),
        "unexpected event for non-matching device"
    );

    // Cancel the stream via MCP notifications/cancelled.
    session
        .send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": 10 }
        }))
        .await;
    // Sync with a ping so cancellation has definitely been processed.
    let pong = session
        .ask(json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }))
        .await;
    assert_eq!(pong["result"], json!({}));

    // Flip Kitchen Lamp again: MUST emit nothing.
    hub.emit_fact(kitchen_lamp, "/home/kitchen/lamp", "switch@1", json!({ "on": false }));
    assert!(
        session.try_next_msg(QUIET_WINDOW).await.is_none(),
        "cancelled stream must stop receiving events"
    );

    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn button_pressed_fires_on_two_consecutive_identical_presses() {
    let hub = TestHub::start().await;
    let button = hub.register_device("/home/entry/doorbell", &["button@1"], "Doorbell");

    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());
    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": "btn-1",
            "method": "events/stream",
            "params": {
                "name": "button.pressed",
                "arguments": { "device": "/home/entry/doorbell" }
            }
        }))
        .await;

    let active = session
        .wait_for("active", |m| m["method"] == "notifications/events/active")
        .await;
    assert_eq!(active["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], "btn-1");

    // Emit TWO identical button presses back to back.
    hub.emit_fact(
        button,
        "/home/entry/doorbell",
        "button@1",
        json!({ "action": "single", "button": 1 }),
    );
    hub.emit_fact(
        button,
        "/home/entry/doorbell",
        "button@1",
        json!({ "action": "single", "button": 1 }),
    );

    let first = session
        .wait_for("first button press", |m| m["method"] == "notifications/events/event")
        .await;
    let second = session
        .wait_for("second button press", |m| m["method"] == "notifications/events/event")
        .await;

    assert_eq!(first["params"]["name"], "button.pressed");
    assert_eq!(second["params"]["name"], "button.pressed");
    assert_ne!(
        first["params"]["eventId"], second["params"]["eventId"],
        "two presses must have distinct eventIds"
    );
    assert_eq!(first["params"]["data"]["payload"], json!({ "action": "single", "button": 1 }));
    assert_eq!(second["params"]["data"]["payload"], json!({ "action": "single", "button": 1 }));

    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn motion_approval_routine_and_integration_events_deliver_end_to_end() {
    let hub = TestHub::start().await;
    let motion = hub.register_device("/home/hall/motion", &["motion@1"], "Hall Motion");
    let lock = hub.register_device("/home/entry/front-door", &["lock@1"], "Front Door");
    hub.bus
        .grants()
        .add_grant(Grant::new(
            hub.adapter.clone(),
            BusAction::Emit,
            GrantTarget::Thing(lock),
            SchemaPattern::Exact(schema("lock@1")),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    hub.emit_fact(lock, "/home/entry/front-door", "lock@1", json!({ "locked": true }));
    let flow_thing = hub
        .bus
        .paths()
        .register(p("/adapters/flow"), vec![schema("routine.run@1")], vec![])
        .unwrap();
    let hue_thing = hub
        .bus
        .paths()
        .register(
            p("/system/integrations/hue"),
            vec![schema("integration.status@1")],
            vec![],
        )
        .unwrap();

    // Configure an Ask grant on Front Door so a real approval request + resolution happen on the bus!
    hub.bus.grants().set_policy_active(true);
    let approver = principal("/principals/owner");
    hub.bus.grants().register_principal(
        approver.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    for act in [BusAction::Receive, BusAction::Approve] {
        hub.bus
            .grants()
            .add_grant(Grant::new(
                approver.clone(),
                act,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    // The assistant observes a household member's Ask. It cannot raise its
    // own Critical ticket, even with a pinned grant.
    let member = principal("/principals/member");
    hub.bus.grants().register_principal(member.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    hub.bus
        .grants()
        .add_grant(Grant::new(
            principal("/principals/assistant"),
            BusAction::Receive,
            GrantTarget::Thing(lock),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    hub.bus
        .grants()
        .add_grant(Grant::new(
            member.clone(),
            BusAction::Request,
            GrantTarget::Thing(lock),
            SchemaPattern::Exact(schema("lock@1")),
            GrantEffect::Ask,
            PrincipalId::root(),
        ))
        .unwrap();
    // Subscribe a fake lock adapter so the approved request can finish cleanly.
    let lock_sub = hub.bus.subscribe(Route::new(
        hub.adapter.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/home/entry/front-door")),
            SchemaPattern::Exact(schema("lock@1")),
        )
        .with_retained(false),
        DeliveryClass::Reliable { capacity: 16 },
    ));
    let lock_bus = Arc::clone(&hub.bus);
    let lock_adapter = hub.adapter.clone();
    let lock_task = tokio::spawn(async move {
        if let Some(delivery) = lock_sub.recv().await {
            let _ = lock_bus.emit(Event::response_to(
                &delivery.event,
                schema("lock@1"),
                json!({ "locked": false }),
                lock_adapter,
                Origin::Adapter,
            ));
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
        }
    });

    // Also watch grant.ask@1 on the bus so the owner can approve it with the real binding fields.
    let ask_sub = hub.bus.subscribe(Route::new(
        approver.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());

    for (id, name, args) in [
        (20, "motion.detected", json!({ "device": "Hall Motion" })),
        (21, "approval.requested", json!({ "device": "Front Door" })),
        (22, "approval.resolved", json!({ "device": "Front Door" })),
        (23, "routine.ran", json!({ "routine": "Evening Lights" })),
        (24, "integration.status", json!({ "integration": "hue" })),
    ] {
        session
            .send(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "events/stream",
                "params": { "name": name, "arguments": args }
            }))
            .await;
    }

    // Wait for all 5 streams to report active.
    let mut active_ids = std::collections::HashSet::new();
    while active_ids.len() < 5 {
        let msg = session
            .wait_for("active for 5 streams", |m| {
                m["method"] == "notifications/events/active"
            })
            .await;
        active_ids.insert(msg["params"]["_meta"][SUBSCRIPTION_ID_META_KEY].as_u64().unwrap());
    }
    assert_eq!(active_ids.len(), 5);

    // 1. Trigger motion.detected
    hub.emit_fact(motion, "/home/hall/motion", "motion@1", json!({ "detected": true }));
    let ev = session
        .wait_for("motion.detected", |m| {
            m["method"] == "notifications/events/event" && m["params"]["name"] == "motion.detected"
        })
        .await;
    assert_eq!(ev["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 20);
    assert_eq!(ev["params"]["data"]["detected"], true);
    assert_eq!(ev["params"]["data"]["schema"], "motion@1");

    // 2. Trigger routine.ran
    hub.emit_fact(
        flow_thing,
        "/adapters/flow",
        "routine.run@1",
        json!({
            "routine_id": "flow-evening-lights",
            "routine_name": "Evening Lights",
            "outcome": "ran",
            "summary": "Turned on Porch Light.",
            "at": "2026-12-08T19:00:00Z"
        }),
    );
    let ev = session
        .wait_for("routine.ran", |m| {
            m["method"] == "notifications/events/event" && m["params"]["name"] == "routine.ran"
        })
        .await;
    assert_eq!(ev["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 23);
    assert_eq!(ev["params"]["data"]["routine"], "Evening Lights");
    assert_eq!(ev["params"]["data"]["outcome"], "ran");

    assert_eq!(ev["params"]["data"]["mode"], "active");
    hub.emit_fact(flow_thing, "/adapters/flow", "routine.run@1", json!({
        "routine_id":"shadow-evening", "routine_name":"Evening Lights",
        "mode":"shadow", "outcome":"ran", "summary":"Shadow match. No changes were sent.",
        "at":"2026-12-08T19:00:01Z"
    }));
    let shadow = session.wait_for("shadow routine", |m| {
        m["method"] == "notifications/events/event" && m["params"]["name"] == "routine.ran"
    }).await;
    assert_eq!(shadow["params"]["data"]["mode"], "shadow");

    let resume = replay::open(&mut session, 29, json!({"name":"routine.ran","cursor":ev["params"]["cursor"],"arguments":{"routine":"shadow-evening"}})).await;
    assert_eq!(resume["replayed"], 1);
    let replayed = replay::next(&mut session, 29).await;
    assert_eq!(replayed["data"], shadow["params"]["data"]);
    assert_eq!(replayed["cursor"], shadow["params"]["cursor"]);

    // 3. Trigger integration.status
    hub.emit_fact(
        hue_thing,
        "/system/integrations/hue",
        "integration.status@1",
        json!({
            "id": "hue",
            "name": "Philips Hue",
            "state": "failed",
            "message": "Bridge unreachable at 192.0.2.10.",
            "since_ms": 1765200000000i64
        }),
    );
    let ev = session
        .wait_for("integration.status", |m| {
            m["method"] == "notifications/events/event"
                && m["params"]["name"] == "integration.status"
        })
        .await;
    assert_eq!(ev["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 24);
    assert_eq!(ev["params"]["data"]["integration"], "hue");
    assert_eq!(ev["params"]["data"]["name"], "Philips Hue");
    assert_eq!(ev["params"]["data"]["state"], "failed");
    assert!(ev["params"]["data"]["message"].is_null(), "{ev}");
    let statuses = reqwest::Client::new().get(format!("{}/v1/integrations",hub.url))
        .bearer_auth(&hub.agent_token).send().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(statuses["integrations"][0]["name"],"Philips Hue");
    assert!(!statuses.to_string().contains("192.0.2.10"),"{statuses}");

    // 4. Trigger real approval.requested and approval.resolved on the bus!
    let req_bus = Arc::clone(&hub.bus);
    let req_task = tokio::spawn(async move {
        let req = Event::request(
            lock,
            p("/home/entry/front-door"),
            schema("lock@1"),
            json!({ "locked": false }),
            5_000,
            member,
            Origin::Human,
        );
        let _ = req_bus.request(req).await;
    });

    let ask_delivery = tokio::time::timeout(IO_TIMEOUT, ask_sub.recv())
        .await
        .expect("timed out waiting for grant.ask@1")
        .expect("ask stream closed");
    let ask: GrantAskPayload = serde_json::from_value(ask_delivery.event.payload).unwrap();

    let ask_ev = session
        .wait_for("approval.requested", |m| {
            m["method"] == "notifications/events/event"
                && m["params"]["name"] == "approval.requested"
        })
        .await;
    assert_eq!(ask_ev["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 21);
    assert_eq!(ask_ev["params"]["data"]["approval_id"], ask.approval_id.to_string());
    assert_eq!(ask_ev["params"]["data"]["device"], "Front Door");
    assert_eq!(ask_ev["params"]["data"]["path"], "/home/entry/front-door");
    // Security check: correlation_id and payload_hash are NEVER exposed.
    assert!(ask_ev["params"]["data"].get("correlation_id").is_none());
    assert!(ask_ev["params"]["data"].get("payload_hash").is_none());

    // Owner approves the pending Ask.
    hub.bus
        .submit_approval(
            &approver,
            GrantApprovalPayload {
                approval_id: ask.approval_id,
                correlation_id: ask.correlation_id,
                payload_hash: ask.payload_hash,
                expires_at: ask.expires_at,
                approved: true,
                reason: None,
            },
        )
        .unwrap();

    let resolved_ev = session
        .wait_for("approval.resolved", |m| {
            m["method"] == "notifications/events/event"
                && m["params"]["name"] == "approval.resolved"
        })
        .await;
    assert_eq!(resolved_ev["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 22);
    assert_eq!(resolved_ev["params"]["data"]["approval_id"], ask.approval_id.to_string());
    assert_eq!(resolved_ev["params"]["data"]["device"], "Front Door");
    assert_eq!(resolved_ev["params"]["data"]["decision"], "approved");

    let _ = tokio::time::timeout(IO_TIMEOUT, req_task).await;
    lock_task.abort();
    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn resource_subscribe_emits_updates_and_unsubscribe_stops_them() {
    let hub = TestHub::start().await;
    let lamp = hub.register_device("/home/kitchen/lamp", &["switch@1"], "Kitchen Lamp");

    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());

    let sub1 = session
        .ask(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/subscribe",
            "params": { "uri": "wrath://devices" }
        }))
        .await;
    assert_eq!(sub1["result"], json!({}));

    let sub2 = session
        .ask(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/subscribe",
            "params": { "uri": "wrath://device/home/kitchen/lamp" }
        }))
        .await;
    assert_eq!(sub2["result"], json!({}));

    let detail = format!("wrath://device/{}", lamp.id);
    let extra = ["wrath://home/status","wrath://home/devices",detail.as_str(),"wrath://room/kitchen"];
    for (n,uri) in extra.iter().enumerate() {
        let reply = session.ask(json!({"jsonrpc":"2.0","id":10+n,"method":"resources/subscribe","params":{"uri":uri}})).await;
        assert_eq!(reply["result"],json!({}));
    }
    let templates = session.ask(json!({"jsonrpc":"2.0","id":20,"method":"resources/templates/list"})).await;
    assert_eq!(templates["result"]["resourceTemplates"].as_array().unwrap().len(),3);
    // A directory read synchronizes with the shared SSE pump.
    let reply = session.ask(json!({"jsonrpc":"2.0","id":21,"method":"resources/read","params":{"uri":"wrath://home/devices"}})).await;
    let directory:Value = serde_json::from_str(reply["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(directory["items"][0]["id"],json!(lamp.id));

    let access = "wrath://home/access";
    session.ask(json!({"jsonrpc":"2.0","id":22,"method":"resources/subscribe","params":{"uri":access}})).await;
    hub.bus.protect_load(lamp,true).unwrap();
    let mut expected = vec![detail.as_str(),"wrath://home/status","wrath://home/devices",access,
        "wrath://devices","wrath://device/home/kitchen/lamp","wrath://room/kitchen"];
    while !expected.is_empty() {
        let msg = session.wait_for("load protection", |m| m["method"] == "notifications/resources/updated").await;
        let uri = msg["params"]["uri"].as_str().unwrap();
        let at = expected.iter().position(|&target| target == uri).expect("one update per subscribed resource");
        expected.remove(at);
    }
    let reply = session.ask(json!({"jsonrpc":"2.0","id":23,"method":"resources/read","params":{"uri":detail}})).await;
    let state:Value = serde_json::from_str(reply["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(state["hazard"],"protected_load","{state}");
    session.ask(json!({"jsonrpc":"2.0","id":24,"method":"resources/unsubscribe","params":{"uri":access}})).await;

    hub.emit_fact(lamp, "/home/kitchen/lamp", "switch@1", json!({ "on": true }));

    let mut updated_uris = Vec::new();
    for _ in 0..6 {
        let msg = session
            .wait_for("notifications/resources/updated", |m| {
                m["method"] == "notifications/resources/updated"
            })
            .await;
        updated_uris.push(msg["params"]["uri"].as_str().unwrap().to_owned());
    }
    updated_uris.sort();
    let mut wanted = vec!["wrath://device/home/kitchen/lamp","wrath://devices"];
    wanted.extend(extra);
    wanted.sort();
    assert_eq!(updated_uris,wanted);
    for (n,uri) in extra.iter().enumerate() {
        let reply = session.ask(json!({"jsonrpc":"2.0","id":30+n,"method":"resources/unsubscribe","params":{"uri":uri}})).await;
        assert_eq!(reply["result"],json!({}));
    }
    let reply = session.ask(json!({"jsonrpc":"2.0","id":40,"method":"resources/read","params":{"uri":detail}})).await;
    let state:Value = serde_json::from_str(reply["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(state["attributes"]["on"],true);

    // Unsubscribe from both resources.
    let unsub1 = session
        .ask(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/unsubscribe",
            "params": { "uri": "wrath://device/home/kitchen/lamp" }
        }))
        .await;
    assert_eq!(unsub1["result"], json!({}));

    let unsub2 = session
        .ask(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/unsubscribe",
            "params": { "uri": "wrath://devices" }
        }))
        .await;
    assert_eq!(unsub2["result"], json!({}));

    // Further state changes MUST emit nothing.
    hub.emit_fact(lamp, "/home/kitchen/lamp", "switch@1", json!({ "on": false }));
    assert!(
        session.try_next_msg(QUIET_WINDOW).await.is_none(),
        "unsubscribed resources must not emit updates"
    );

    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn invalid_event_and_resource_params_return_expected_error_codes() {
    let hub = TestHub::start().await;
    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());

    let cases = vec![
        (
            "unknown event name",
            -32023,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "events/stream", "params": { "name": "nope.unknown" } }),
        ),
        (
            "missing events/stream params",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "events/stream" }),
        ),
        (
            "unknown filter argument",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "events/stream", "params": { "name": "device.changed", "arguments": { "hack": "x" } } }),
        ),
        (
            "non-string filter value",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 4, "method": "events/stream", "params": { "name": "device.changed", "arguments": { "room": 42 } } }),
        ),
        (
            "unknown resource subscribe uri",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 5, "method": "resources/subscribe", "params": { "uri": "wrath://nothing" } }),
        ),
        (
            "empty device path subscribe uri",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 6, "method": "resources/subscribe", "params": { "uri": "wrath://device/" } }),
        ),
        (
            "unknown resource unsubscribe uri",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 7, "method": "resources/unsubscribe", "params": { "uri": "http://evil" } }),
        ),
        (
            "missing resources/subscribe params",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 8, "method": "resources/subscribe" }),
        ),
    ];

    for (label, expected_code, req) in cases {
        let resp = session.ask(req).await;
        assert_eq!(resp["error"]["code"], expected_code, "{label}: {resp}");
        assert_plain_sentence(&resp["error"], label);
    }

    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn sse_drop_reconnects_without_stalling_stdio_and_revocation_terminates() {
    check_reconnect(Interruption::Revoke).await;
}

#[tokio::test]
async fn replacements_refresh_once_and_revocation_during_lag_terminates() {
    check_reconnect(Interruption::Replace).await;
}

#[tokio::test]
async fn a_second_disconnect_during_seed_unblocks_directory_readers() {
    check_reconnect(Interruption::Outage).await;
}

#[tokio::test]
async fn quiet_stream_emits_periodic_heartbeat() {
    let hub = TestHub::start().await;
    let server = McpServer::try_new(&hub.url, &hub.agent_token)
        .unwrap()
        .with_heartbeat_ms(80);
    let mut session = Session::start(server);

    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 33,
            "method": "events/stream",
            "params": { "name": "device.changed" }
        }))
        .await;

    let active = session
        .wait_for("active", |m| m["method"] == "notifications/events/active")
        .await;
    assert_eq!(active["params"]["heartbeatMs"], 80);

    let hb = session
        .wait_for("heartbeat", |m| m["method"] == "notifications/events/heartbeat")
        .await;
    assert_eq!(hb["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 33);
    assert!(hb["params"]["cursor"].is_string());
    assert_eq!(hb["params"]["cursor"], active["params"]["cursor"]);

    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn subscription_cap_enforced_without_stalling_normal_requests() {
    let hub = TestHub::start().await;
    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());

    for i in 1..=(MAX_EVENT_SUBSCRIPTIONS as u64) {
        session
            .send(&json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "events/stream",
                "params": { "name": "device.changed" }
            }))
            .await;
    }

    // Wait for all 64 active notifications.
    for _ in 0..MAX_EVENT_SUBSCRIPTIONS {
        session
            .wait_for("active", |m| m["method"] == "notifications/events/active")
            .await;
    }

    // 65th stream is cleanly rejected.
    let overflow = session
        .ask(json!({
            "jsonrpc": "2.0",
            "id": 999,
            "method": "events/stream",
            "params": { "name": "device.changed" }
        }))
        .await;
    assert!(overflow["error"].is_object(), "expected cap error: {overflow}");
    assert_plain_sentence(&overflow["error"], "subscription cap");

    // Normal JSON-RPC requests still answer immediately even with 64 open streams!
    let pong = session
        .ask(json!({ "jsonrpc": "2.0", "id": 1000, "method": "ping" }))
        .await;
    assert_eq!(pong["result"], json!({}));

    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn event_stream_respects_caller_grants_and_room_filter() {
    let hub = TestHub::start().await;
    let public_lamp = hub.register_device("/home/kitchen/lamp", &["switch@1"], "Kitchen Lamp");
    let secret_switch = hub.register_device("/private/vault/relay", &["switch@1"], "Vault Relay");
    hub.emit_fact(public_lamp, "/home/kitchen/lamp", "switch@1", json!({ "on": false }));
    hub.emit_fact(secret_switch, "/private/vault/relay", "switch@1", json!({ "on": false }));

    // Mint a restricted agent that may ONLY receive under /home/**, never /private/**.
    let limited = principal("/principals/limited-agent");
    hub.bus.grants().register_household(limited.clone(), wrath_core::household::PrincipalRole::Agent);
    let home_glob = PathGlob::new("/home/**").unwrap();
    hub.bus
        .grants()
        .add_grant(Grant::new(
            limited.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(home_glob.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let limited_token = hub
        .bus
        .grants()
        .mint_stream_token(
            &limited,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            3600,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    let mut session = Session::start(McpServer::try_new(&hub.url, &limited_token).unwrap());
    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "events/stream",
            "params": { "name": "device.changed" }
        }))
        .await;
    session
        .wait_for("active", |m| m["method"] == "notifications/events/active")
        .await;

    // Emit on the forbidden path FIRST, then the permitted path.
    hub.emit_fact(secret_switch, "/private/vault/relay", "switch@1", json!({ "on": true }));
    hub.emit_fact(public_lamp, "/home/kitchen/lamp", "switch@1", json!({ "on": true }));

    let ev = session
        .wait_for("permitted device event", |m| {
            m["method"] == "notifications/events/event"
        })
        .await;
    assert_eq!(ev["params"]["data"]["path"], "/home/kitchen/lamp");
    assert!(
        session.try_next_msg(QUIET_WINDOW).await.is_none(),
        "forbidden /private/vault/relay event must never leak to limited agent"
    );

    session.finish().await;
    hub.shutdown().await;
}

#[tokio::test]
async fn cancel_last_stream_and_immediately_resubscribe_does_not_wedge() {
    let hub = TestHub::start().await;
    let lamp = hub.register_device("/home/study/lamp", &["switch@1"], "Study Lamp");
    hub.emit_fact(lamp, "/home/study/lamp", "switch@1", json!({ "on": false }));

    let mut session = Session::start(McpServer::try_new(&hub.url, &hub.agent_token).unwrap());

    // Open stream 1 and wait for its pump to become active.
    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "events/stream",
            "params": { "name": "device.changed", "arguments": { "device": "Study Lamp" } }
        }))
        .await;
    let active1 = session
        .wait_for("active for stream 1", |m| {
            m["method"] == "notifications/events/active"
                && m["params"]["_meta"][SUBSCRIPTION_ID_META_KEY] == 1
        })
        .await;
    assert_eq!(active1["params"]["truncated"], false);

    // Hammer the idle-stop / immediate-restart transition back-to-back without sleeping between
    // cancel and re-subscribe: an exiting pump generation must never kill the next generation.
    for next_id in 2..=6u64 {
        let prev_id = next_id - 1;
        session
            .send(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": { "requestId": prev_id }
            }))
            .await;
        session
            .send(&json!({
                "jsonrpc": "2.0",
                "id": next_id,
                "method": "events/stream",
                "params": { "name": "device.changed", "arguments": { "device": "Study Lamp" } }
            }))
            .await;
        session
            .wait_for(&format!("active for stream {next_id}"), |m| {
                m["method"] == "notifications/events/active"
                    && m["params"]["_meta"][SUBSCRIPTION_ID_META_KEY] == next_id
            })
            .await;
    }

    // Confirm live event delivery works on the final restarted pump.
    hub.emit_fact(lamp, "/home/study/lamp", "switch@1", json!({ "on": true }));
    let ev = session
        .wait_for("Study Lamp event on stream 6", |m| {
            m["method"] == "notifications/events/event"
                && m["params"]["_meta"][SUBSCRIPTION_ID_META_KEY] == 6
        })
        .await;
    assert_eq!(ev["params"]["data"]["path"], "/home/study/lamp");
    assert_eq!(ev["params"]["data"]["summary"], "On");

    session.finish().await;
    hub.shutdown().await;
}
