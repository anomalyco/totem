//! End-to-end tests for SEP-3415 MCP push events and MCP resource subscriptions in `totem-mcp`.
//!
//! Exercises:
//! - `initialize` and `server/discover` (2026-07-28) capability negotiation
//! - `events/list` returning all 7 push event types with strict OpenCode-compatible schemas
//! - `events/stream` filtering (`device.changed`, `button.pressed`, `motion.detected`,
//!   `approval.requested`, `approval.resolved`, `routine.ran`, `integration.status`)
//! - `notifications/cancelled` stopping delivery cleanly
//! - Two consecutive identical `button@1` presses both delivered
//! - `resources/subscribe` & `resources/unsubscribe` emitting `notifications/resources/updated`
//! - Clean `-32023` / `-32602` errors for unknown event names, bad filters, and invalid resource URIs
//! - Hub SSE drop reconnect without stalling stdio + `notifications/events/terminated` on revoke
//! - Periodic `notifications/events/heartbeat` on a quiet stream

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};
use tokio::net::TcpListener;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, Grant, GrantApprovalPayload, GrantAskPayload,
    GrantEffect, GrantEpoch, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    Route, RouteFilter, SafetyClass, Schema, SchemaName, SchemaPattern, SubscriberClass,
    Supervisor, ThingId,
};
use totem_mcp::events::{
    EVENTS_EXTENSION_ID, EVENT_TYPE_NAMES, MAX_EVENT_SUBSCRIPTIONS, SUBSCRIPTION_ID_META_KEY,
};
use totem_mcp::McpServer;
use totem_protocol::{EventFrame, StreamControl};
use totem_server::ServerAdapter;

#[path = "mcp_events_e2e/layout.rs"]
mod layout;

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
        bus.grants().register_household(agent.clone(), totem_core::household::PrincipalRole::Agent);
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

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rooms = layout::Rooms(tokio::sync::watch::channel(Default::default()).0);
        let server = Arc::new(ServerAdapter::with_listener(listener).unwrap().with_rooms(Arc::new(rooms)));
        let supervisor = Supervisor::new(Arc::clone(&bus));
        supervisor.start_root_adapter(server).unwrap();

        Self {
            bus,
            supervisor,
            url: format!("http://{addr}"),
            agent_token,
            adapter,
        }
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
        assert_eq!(events.len(), 7);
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
            "totem-mcp"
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
        assert_eq!(listed["result"]["events"].as_array().unwrap().len(), 7);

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
    assert_eq!(ev["params"]["cursor"], Value::Null);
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
            "params": { "uri": "totem://devices" }
        }))
        .await;
    assert_eq!(sub1["result"], json!({}));

    let sub2 = session
        .ask(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/subscribe",
            "params": { "uri": "totem://device/home/kitchen/lamp" }
        }))
        .await;
    assert_eq!(sub2["result"], json!({}));

    let detail = format!("totem://device/{}", lamp.id);
    let extra = ["totem://home/status","totem://home/devices",detail.as_str(),"totem://room/kitchen"];
    for (n,uri) in extra.iter().enumerate() {
        let reply = session.ask(json!({"jsonrpc":"2.0","id":10+n,"method":"resources/subscribe","params":{"uri":uri}})).await;
        assert_eq!(reply["result"],json!({}));
    }
    let templates = session.ask(json!({"jsonrpc":"2.0","id":20,"method":"resources/templates/list"})).await;
    assert_eq!(templates["result"]["resourceTemplates"].as_array().unwrap().len(),3);
    // A directory read synchronizes with the shared SSE pump.
    let reply = session.ask(json!({"jsonrpc":"2.0","id":21,"method":"resources/read","params":{"uri":"totem://home/devices"}})).await;
    let directory:Value = serde_json::from_str(reply["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(directory["items"][0]["id"],json!(lamp.id));

    let access = "totem://home/access";
    session.ask(json!({"jsonrpc":"2.0","id":22,"method":"resources/subscribe","params":{"uri":access}})).await;
    hub.bus.protect_load(lamp,true).unwrap();
    let mut expected = vec![detail.as_str(),"totem://home/status","totem://home/devices",access,
        "totem://devices","totem://device/home/kitchen/lamp","totem://room/kitchen"];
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
    let mut wanted = vec!["totem://device/home/kitchen/lamp","totem://devices"];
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
            "params": { "uri": "totem://device/home/kitchen/lamp" }
        }))
        .await;
    assert_eq!(unsub1["result"], json!({}));

    let unsub2 = session
        .ask(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/unsubscribe",
            "params": { "uri": "totem://devices" }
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
            json!({ "jsonrpc": "2.0", "id": 5, "method": "resources/subscribe", "params": { "uri": "totem://nothing" } }),
        ),
        (
            "empty device path subscribe uri",
            -32602,
            json!({ "jsonrpc": "2.0", "id": 6, "method": "resources/subscribe", "params": { "uri": "totem://device/" } }),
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
    check_reconnect(false).await;
}

#[tokio::test]
async fn replacements_refresh_once_and_revocation_during_lag_terminates() {
    check_reconnect(true).await;
}

async fn check_reconnect(revoke_on_refresh: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let sse_connections = Arc::new(AtomicUsize::new(0));
    let sse_counter = Arc::clone(&sse_connections);

    let drop_first = Arc::new(tokio::sync::Notify::new());
    let revoke = Arc::new(tokio::sync::Notify::new());
    let device_reads = Arc::new(AtomicUsize::new(0));
    let submit_count = Arc::new(AtomicUsize::new(0));
    let lamp = ThingId::mint();
    let (directory, current) = tokio::sync::watch::channel(Some(lamp));
    let replace = Arc::new(tokio::sync::Notify::new());
    let emit = Arc::new(tokio::sync::Notify::new());
    let fetching = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let gates = (emit.clone(),fetching.clone(),release.clone(),drop_first.clone(), revoke.clone(), device_reads.clone(), submit_count.clone(),
        replace.clone(), current);
    let mock_hub = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let sse_counter = Arc::clone(&sse_counter);
            let (emit,fetching,release,drop_first, revoke, device_reads, submit_count, replace, current) = gates.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /v1/devices") || first_line.starts_with("GET /v1/grants")
                    || first_line.starts_with("POST /v1/requests ") {
                    let mut status = "200 OK";
                    let identity = *current.borrow();
                    let lamp = identity.unwrap_or(lamp);
                    let body = if first_line.starts_with("GET /v1/grants") {
                        json!({"role":"agent","kind":"llm_agent","subscriber_class":"agent","critical_rule":"never",
                            "principal":"/principals/assistant","grant_epoch":1,"grants":[]})
                    } else if identity.is_none() {
                        status = "401 Unauthorized";
                        json!({"error":{"code":"invalid_token","message":"Access was revoked."}})
                    } else if first_line.starts_with("POST") && !req.to_ascii_lowercase().contains(
                        &format!("{}: {}", totem_protocol::EXPECTED_DEVICE, lamp.id))
                    {
                        status = "409 Conflict";
                        json!({"error":{"code":"device_replaced","message":"This device changed."}})
                    } else if first_line.starts_with("POST") {
                        submit_count.fetch_add(1,Ordering::SeqCst);
                        let req = Event::request(lamp,p("/home/den/lamp"),schema("switch@1"),json!({"on":true}),5000,
                            principal("/principals/assistant"),Origin::LlmDerived);
                        let response = Event::response_to(&req,schema("switch@1"),json!({"on":true}),
                            principal("/adapters/sim"),Origin::Adapter);
                        json!({"correlation_id":req.correlation_id(),"outcome":response})
                    } else {
                        let before = device_reads.fetch_add(1,Ordering::SeqCst);
                        if before == 2 && revoke_on_refresh {
                            fetching.notify_one();
                            release.notified().await;
                        }
                        json!({"devices":[{"id":lamp.id,"path":"/home/den/lamp","name":"Lamp","room":"Den",
                            "integration":"sim","kind":"switch","available":true,"summary":"On","state":{"on":true},
                            "capabilities":["switch@1"]}],
                            "policies":[{"id":lamp.id,"hazard":"normal","commands":[{"schema":"switch@1","plan":{
                                "revision":{"thing_id":lamp,"state_rev":1},"hazard":"normal","gate":{"gate":"allow"},
                                "rate_remaining":null,"active_override":null,"now_ms":1,"clamps":[]}}]}]})
                    }.to_string();
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    return;
                }
                if first_line.starts_with("GET /v1/events") {
                    let conn_num = sse_counter.fetch_add(1, Ordering::SeqCst) + 1;
                    let header = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\nconnection: close\r\n\r\n";
                    if socket.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    let connected = StreamControl::Connected {
                        principal: principal("/principals/assistant"),
                        grant_epoch: GrantEpoch(1),
                    };
                    let connected_frame = format!(
                        "event: control\ndata: {}\n\n",
                        serde_json::to_string(&connected).unwrap()
                    );
                    let _ = socket.write_all(connected_frame.as_bytes()).await;
                    let _ = socket.flush().await;

                    if conn_num == 1 {
                        // Drop the first SSE connection abruptly after sending Connected.
                        drop_first.notified().await;
                        let _ = socket.shutdown().await;
                        return;
                    }

                    // Send the live fact only after reconnect has seeded the index.
                    emit.notified().await;
                    let ev = Event::fact(
                        lamp,
                        p("/home/den/lamp"),
                        schema("switch@1"),
                        json!({ "on": true }),
                        principal("/adapters/sim"),
                        Origin::Adapter,
                    );
                    let frame = EventFrame { id: ev.id, event: ev };
                    let sse_ev = format!(
                        "id: {}\nevent: totem\ndata: {}\n\n",
                        frame.id.0,
                        serde_json::to_string(&frame).unwrap()
                    );
                    let _ = socket.write_all(sse_ev.as_bytes()).await;
                    let _ = socket.flush().await;

                    if revoke_on_refresh {
                        replace.notified().await;
                        let replacement = current.borrow().unwrap();
                        let event = Event::fact(replacement, p("/home/den/lamp"), schema("switch@1"),
                            json!({"on":false}), principal("/adapters/sim"), Origin::Adapter);
                        let data = serde_json::to_string(&EventFrame { id: event.id, event }).unwrap();
                        socket.write_all(format!("event: totem\ndata: {data}\n\n").as_bytes()).await.unwrap();
                    }
                    revoke.notified().await;
                    let revoked = if revoke_on_refresh {
                        StreamControl::Lagged { dropped: 1 }
                    } else {
                        StreamControl::Revoked { reason: "grant epoch invalidated".to_owned() }
                    };
                    let revoked_frame = format!(
                        "event: control\ndata: {}\n\n",
                        serde_json::to_string(&revoked).unwrap()
                    );
                    let _ = socket.write_all(revoked_frame.as_bytes()).await;
                    let _ = socket.flush().await;
                }
            });
        }
    });

    let url = format!("http://{addr}");
    let mut session = Session::start(McpServer::try_new(&url, "totem_mock_token_123").unwrap());

    session
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "events/stream",
            "params": { "name": "device.changed" }
        }))
        .await;

    // 1. First active notification.
    let first_active = session
        .wait_for("first active", |m| m["method"] == "notifications/events/active")
        .await;
    assert_eq!(first_active["params"]["truncated"], false);

    let discovery = |id, name, arguments| json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
        "params":{"name":name,"arguments":arguments}});
    let list = session.ask(discovery(91,"list_devices",json!({}))).await;
    assert_eq!(list["result"]["isError"],false,"{list}");
    let warm = device_reads.load(Ordering::SeqCst);
    for request in [discovery(92,"list_devices",json!({})), discovery(93,"get_device",json!({"device":"Lamp"}))] {
        let result = session.ask(request).await;
        assert_eq!(result["result"]["isError"],false,"{result}");
    }
    assert_eq!(device_reads.load(Ordering::SeqCst),warm,"warm discovery fetched the directory");
    for id in 11..14 {
        let reply = session.ask(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":"control_device","arguments":{"device":lamp.id,"action":"turn_on"}}})).await;
        assert_eq!(reply["result"]["isError"],false,"{reply}");
    }
    assert_eq!(submit_count.load(Ordering::SeqCst),3);
    assert_eq!(device_reads.load(Ordering::SeqCst), warm,"control fetched the directory");
    eprintln!("warm reads=2 controls=3 preflight directory requests={}",device_reads.load(Ordering::SeqCst)-warm);
    drop_first.notify_one();

    // 2. While the first SSE drops and reconnects, stdio ping still answers immediately!
    let pong = session
        .ask(json!({ "jsonrpc": "2.0", "id": 50, "method": "ping" }))
        .await;
    assert_eq!(pong["result"], json!({}));

    // 3. Transient disconnect emits notifications/events/error, then reconnect emits active
    //    with truncated: true and delivers the event on connection #2.
    let transient_err = session
        .wait_for("transient error", |m| m["method"] == "notifications/events/error")
        .await;
    assert_eq!(transient_err["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 7);
    assert_eq!(transient_err["params"]["error"]["code"], -32603);

    let reconnected_active = session
        .wait_for("reconnected active", |m| {
            m["method"] == "notifications/events/active" && m["params"]["truncated"] == true
        })
        .await;
    assert_eq!(reconnected_active["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 7);

    assert_eq!(device_reads.load(Ordering::SeqCst),warm+1,"reconnect needs a fresh inventory");
    emit.notify_one();
    let ev = session
        .wait_for("reconnected event", |m| m["method"] == "notifications/events/event")
        .await;
    assert_eq!(ev["params"]["data"]["path"], "/home/den/lamp");

    if revoke_on_refresh {
        // Hold a pre-replacement GET. A second frame must still be drained,
        // and the old response cannot release the next reader.
        tokio::time::timeout(IO_TIMEOUT, fetching.notified()).await.unwrap();
        let replacement = lamp.mint_replacement();
        directory.send_replace(Some(replacement));
        replace.notify_one();
        session.wait_for("replacement", |m| m["method"] == "notifications/events/event"
            && m["params"]["data"]["state"]["on"] == false).await;
        assert_eq!(device_reads.load(Ordering::SeqCst), warm + 2);
        release.notify_one();
        let control = |id| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":"control_device","arguments":{"device":"Lamp","action":"turn_on"}}});
        let reply = session.ask(control(41)).await;
        assert_eq!(reply["result"]["isError"], false, "{reply}");

        assert_eq!(device_reads.load(Ordering::SeqCst), warm + 3);
        // Another replacement, this time before any SSE report. The failed
        // change must not be replayed automatically against new hardware.
        directory.send_replace(Some(replacement.mint_replacement()));
        let conflict = session.ask(control(42)).await;
        assert!(conflict.to_string().contains("device_replaced"), "{conflict}");
        assert_eq!(submit_count.load(Ordering::SeqCst), 4);
        let reply = session.ask(control(43)).await;
        assert_eq!(reply["result"]["isError"], false, "{reply}");
        assert_eq!(device_reads.load(Ordering::SeqCst), warm + 4);
        directory.send_replace(None);
    }
    revoke.notify_one();
    // 4. Revocation sends notifications/events/terminated with SEP-3415 -32024 Forbidden.
    let term = session
        .wait_for("terminated", |m| matches!(m["method"].as_str(),
            Some("notifications/events/terminated" | "notifications/events/active")))
        .await;
    assert_eq!(term["params"]["_meta"][SUBSCRIPTION_ID_META_KEY], 7);
    assert_eq!(term["params"]["error"]["code"], -32024);
    assert!(sse_connections.load(Ordering::SeqCst) >= 2);

    let denied = session.ask(json!({"jsonrpc":"2.0","id":51,"method":"tools/call","params":{
        "name":"get_device","arguments":{"device":lamp.id}}})).await;
    assert_eq!(denied["error"]["code"],-32001,"{denied}");
    assert!(!denied.to_string().contains("Lamp"));
    session.finish().await;
    mock_hub.abort();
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
    assert_eq!(hb["params"]["cursor"], Value::Null);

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
    hub.bus.grants().register_household(limited.clone(), totem_core::household::PrincipalRole::Agent);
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
