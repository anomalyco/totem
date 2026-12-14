//! Tests for `control_device` with `action: "identify"` and optional `seconds` parameter.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};
use wrath_mcp::McpServer;
use wrath_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

const LAMP: &str = "/home/kitchen/ceiling-lamp";
const HEATER: &str = "/home/garage/heater";

struct Home {
    supervisor: Arc<Supervisor>,
    url: String,
    agent_token: String,
    received: mpsc::UnboundedReceiver<(String, String, Value)>,
}

impl Drop for Home {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

fn grant(who: &PrincipalId, action: BusAction, target: GrantTarget, effect: GrantEffect) -> Grant {
    Grant::new(who.clone(), action, target, SchemaPattern::Any, effect, PrincipalId::root())
}

async fn start_home() -> Home {
    let bus = EventBus::new("home");
    bus.grants().set_policy_active(true);
    let agent = PrincipalId::new("/principals/assistant").unwrap();
    bus.grants().register_household(agent.clone(), wrath_core::household::PrincipalRole::Agent);
    let owner = PrincipalId::new("/adapters/demo").unwrap();

    bus.schemas()
        .register(Schema::new(schema("switch@1"), json!({})).with_retained(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(schema("identify.request@1"), json!({})))
        .unwrap();

    let lamp = bus
        .paths()
        .register_owned(
            p(LAMP),
            vec![schema("switch@1")],
            vec![schema("switch@1"), schema("identify.request@1")],
            owner.clone(),
        )
        .unwrap();
    let heater = bus
        .paths()
        .register_owned(
            p(HEATER),
            vec![schema("switch@1")],
            vec![schema("switch@1")],
            owner.clone(),
        )
        .unwrap();

    for thing in [lamp, heater] {
        for action in [BusAction::Emit, BusAction::Receive] {
            bus.grants()
                .add_grant(grant(&owner, action, GrantTarget::Thing(thing), GrantEffect::Allow))
                .unwrap();
        }
        for action in [BusAction::Emit, BusAction::Receive, BusAction::Request, BusAction::Approve] {
            bus.grants()
                .add_grant(grant(&agent, action, GrantTarget::Thing(thing), GrantEffect::Allow))
                .unwrap();
        }
    }
    for action in [BusAction::Receive, BusAction::Emit] {
        bus.grants()
            .add_grant(grant(&agent, action, GrantTarget::PathGlob(PathGlob::any()), GrantEffect::Allow))
            .unwrap();
    }

    bus.emit(Event::fact(lamp, p(LAMP), schema("switch@1"), json!({"on": false}), owner.clone(), Origin::Adapter))
        .unwrap();
    bus.emit(Event::fact(heater, p(HEATER), schema("switch@1"), json!({"on": false}), owner.clone(), Origin::Adapter))
        .unwrap();

    let (tx, received) = mpsc::unbounded_channel();
    let requests = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 64 },
    ));
    let integration_bus = Arc::clone(&bus);
    tokio::spawn(async move {
        while let Some(delivery) = requests.recv().await {
            let event = &delivery.event;
            if !matches!(event.kind, EventKind::Request { .. }) {
                continue;
            }
            let _ = tx.send((
                event.path.as_str().to_owned(),
                event.schema.as_str().to_owned(),
                event.payload.clone(),
            ));
            let _ = integration_bus.emit(Event::response_to(
                event,
                event.schema.clone(),
                json!({"ok": true}),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });

    let agent_token = bus
        .grants()
        .mint_stream_token(&agent, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(server).unwrap();

    Home {
        supervisor,
        url: format!("http://{addr}"),
        agent_token,
        received,
    }
}

async fn call_tool(server: &McpServer, name: &str, arguments: Value) -> (bool, Value) {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    })
    .to_string();
    let resp = server.handle_raw_message(&raw).await.unwrap();
    if let Some(err) = resp.error {
        return (true, json!({ "rpc_error": err.code, "message": err.message }));
    }
    let result = resp.result.unwrap();
    let is_error = result["isError"].as_bool().unwrap_or(false);
    let body: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    (is_error, body)
}

#[tokio::test]
async fn control_device_identify_works_and_rejects_out_of_range_seconds() {
    let mut home = start_home().await;
    let server = McpServer::try_new(home.url.clone(), home.agent_token.clone()).unwrap();

    // tools/list advertises identify and seconds cleanly
    let list_resp = server
        .handle_raw_message(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string())
        .await
        .unwrap()
        .result
        .unwrap();
    let control_tool = list_resp["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "control_device")
        .expect("control_device tool listed");
    let actions = control_tool["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .unwrap();
    assert!(actions.iter().any(|a| a == "identify"), "actions={actions:?}");
    let seconds_schema = &control_tool["inputSchema"]["properties"]["seconds"];
    assert_eq!(seconds_schema["type"], "integer", "{seconds_schema}");
    assert_eq!(seconds_schema["minimum"], 1, "{seconds_schema}");
    assert_eq!(seconds_schema["maximum"], 60, "{seconds_schema}");
    assert_eq!(seconds_schema["default"], 10, "{seconds_schema}");
    let serialized_tool = control_tool.to_string();
    assert!(!serialized_tool.contains('\u{2014}'), "no em dash in tool schema");
    assert!(!serialized_tool.contains('\u{00b7}'), "no middle dot in tool schema");

    // list_devices advertises identify on lamp, not on heater
    let (is_err, listed) = call_tool(&server, "list_devices", json!({"include_actions":true})).await;
    assert!(!is_err, "{listed}");
    let devices = listed["items"].as_array().unwrap();
    let lamp = devices.iter().find(|d| d["name"] == "Ceiling Lamp").unwrap();
    let heater = devices.iter().find(|d| d["name"] == "Heater").unwrap();
    assert!(lamp["can"].as_array().unwrap().iter().any(|a| a == "identify"), "{lamp}");
    assert!(!heater["can"].as_array().unwrap().iter().any(|a| a == "identify"), "{heater}");

    // Default duration (10 s)
    let (is_err, body) = call_tool(
        &server,
        "control_device",
        json!({ "device": "Ceiling Lamp", "action": "identify" }),
    )
    .await;
    assert!(!is_err, "{body}");
    assert_eq!(body["status"], "ok", "{body}");
    assert_eq!(body["message"], "Ceiling Lamp is identifying for 10 s", "{body}");
    let (path, req_schema, payload) = tokio::time::timeout(Duration::from_secs(2), home.received.recv())
        .await
        .expect("request received")
        .expect("channel open");
    assert_eq!(path, LAMP);
    assert_eq!(req_schema, "identify.request@1");
    assert_eq!(payload, json!({ "duration_s": 10 }));

    // Explicit duration (25 s)
    let (is_err, body) = call_tool(
        &server,
        "control_device",
        json!({ "device": "Ceiling Lamp", "action": "identify", "seconds": 25 }),
    )
    .await;
    assert!(!is_err, "{body}");
    assert_eq!(body["status"], "ok", "{body}");
    assert_eq!(body["message"], "Ceiling Lamp is identifying for 25 s", "{body}");
    let (path, req_schema, payload) = tokio::time::timeout(Duration::from_secs(2), home.received.recv())
        .await
        .expect("request received")
        .expect("channel open");
    assert_eq!(path, LAMP);
    assert_eq!(req_schema, "identify.request@1");
    assert_eq!(payload, json!({ "duration_s": 25 }));

    // Out-of-range seconds rejected cleanly with no bus request dispatched
    for bad in [0, 61, -5] {
        let (is_err, body) = call_tool(
            &server,
            "control_device",
            json!({ "device": "Ceiling Lamp", "action": "identify", "seconds": bad }),
        )
        .await;
        assert!(is_err, "seconds={bad} should fail: {body}");
        assert_eq!(body["status"], "invalid_action", "seconds={bad}: {body}");
        assert!(
            body["message"].as_str().unwrap_or_default().contains("1 and 60"),
            "seconds={bad}: {body}"
        );
    }

    // Wrong type for seconds rejected cleanly in plain words
    for bad in [json!("10"), json!(10.5)] {
        let (is_err, body) = call_tool(
            &server,
            "control_device",
            json!({ "device": "Ceiling Lamp", "action": "identify", "seconds": bad }),
        )
        .await;
        assert!(is_err, "seconds={bad} should fail: {body}");
        assert!(
            body["message"].as_str().unwrap_or_default().contains("1 to 60"),
            "seconds={bad}: {body}"
        );
    }

    assert!(
        home.received.try_recv().is_err(),
        "invalid seconds must not dispatch any bus request"
    );

    // Device that does not support identify returns not_supported
    let (is_err, body) = call_tool(
        &server,
        "control_device",
        json!({ "device": "Heater", "action": "identify" }),
    )
    .await;
    assert!(is_err, "{body}");
    assert_eq!(body["status"], "not_supported", "{body}");
    assert!(body["message"].as_str().unwrap_or_default().contains("can't be identified"), "{body}");
}