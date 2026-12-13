//! End-to-end tests for `control_device` with `action: "set_color"` (`color` and `option`).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};
use totem_mcp::McpServer;
use totem_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

const OFFICE_LIGHT: &str = "/home/office/office-1";
const WHITE_BULB: &str = "/home/hall/hall-bulb";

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
    Grant::new(
        who.clone(),
        action,
        target,
        SchemaPattern::Any,
        effect,
        PrincipalId::root(),
    )
}

async fn start_home() -> Home {
    let bus = EventBus::new("home-color");
    totem_adapter_state::policy::install(&bus);
    bus.grants().set_policy_active(true);
    let agent = PrincipalId::new("/principals/assistant").unwrap();
    bus.grants().register_household(agent.clone(), totem_core::household::PrincipalRole::Agent);
    let owner = PrincipalId::new("/adapters/demo").unwrap();

    for name in ["switch@1", "brightness@1", "color@1", "color_temp@1"] {
        bus.schemas()
            .register(Schema::new(schema(name), json!({})).with_retained(true))
            .unwrap();
    }

    let office = bus
        .paths()
        .register_owned(
            p(OFFICE_LIGHT),
            vec![
                schema("switch@1"),
                schema("brightness@1"),
                schema("color@1"),
                schema("color_temp@1"),
            ],
            vec![
                schema("switch@1"),
                schema("brightness@1"),
                schema("color@1"),
                schema("color_temp@1"),
            ],
            owner.clone(),
        )
        .unwrap();
    let white = bus
        .paths()
        .register_owned(
            p(WHITE_BULB),
            vec![schema("switch@1"), schema("brightness@1"), schema("color_temp@1")],
            vec![schema("switch@1"), schema("brightness@1"), schema("color_temp@1")],
            owner.clone(),
        )
        .unwrap();

    for thing in [office, white] {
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
            .add_grant(grant(
                &agent,
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                GrantEffect::Allow,
            ))
            .unwrap();
    }

    bus.emit(Event::fact(
        office,
        p(OFFICE_LIGHT),
        schema("switch@1"),
        json!({"on": true}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    bus.emit(Event::fact(
        white,
        p(WHITE_BULB),
        schema("switch@1"),
        json!({"on": true}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();

    bus.emit(Event::fact(
        office, p(OFFICE_LIGHT), schema("brightness@1"),
        json!({"level":0.4,"min":0.2,"max":0.8}), owner.clone(), Origin::Adapter,
    )).unwrap();

    let (tx, received) = mpsc::unbounded_channel();
    let requests = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()),
            SchemaPattern::Any,
        ),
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
                event.payload.clone(),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });

    let agent_token = bus
        .grants()
        .mint_stream_token(
            &agent,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            600,
        )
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
async fn control_device_set_color_accepts_hex_rgb_names_and_option_fallback() {
    let mut home = start_home().await;
    let server = McpServer::try_new(home.url.clone(), home.agent_token.clone()).unwrap();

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
    assert!(actions.iter().any(|a| a == "set_color"), "actions={actions:?}");
    assert_eq!(control_tool["inputSchema"]["properties"]["color"]["type"], "string");
    let serialized = control_tool.to_string();
    assert!(!serialized.contains('\u{2014}'), "no em dash in tool schema");
    assert!(!serialized.contains('\u{00b7}'), "no middle dot in tool schema");

    // list_devices advertises set_color on Office 1, not on Hall Bulb.
    let (is_err, listed) = call_tool(&server, "list_devices", json!({"include_actions":true})).await;
    assert!(!is_err, "{listed}");
    let devices = listed["items"].as_array().unwrap();
    let office = devices.iter().find(|d| d["name"] == "Office 1").unwrap();
    let white = devices.iter().find(|d| d["name"] == "Hall Bulb").unwrap();
    assert!(office["can"].as_array().unwrap().iter().any(|a| a == "set_color"));
    assert!(!white["can"].as_array().unwrap().iter().any(|a| a == "set_color"));

    // Set Office/Office 1 color to #FF6A00 via "color".
    let (is_err, resp) = call_tool(
        &server,
        "control_device",
        json!({ "device": "Office/Office 1", "action": "set_color", "color": "#FF6A00" }),
    )
    .await;
    assert!(!is_err, "{resp}");
    assert_eq!(resp["status"], "ok", "{resp}");
    let (path, req_schema, payload) = tokio::time::timeout(Duration::from_secs(2), home.received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(path, OFFICE_LIGHT);
    assert_eq!(req_schema, "color@1");
    assert!((payload["hue"].as_f64().unwrap() - 24.94).abs() < 0.01, "{payload}");
    assert!((payload["saturation"].as_f64().unwrap() - 1.0).abs() < 1e-6, "{payload}");

    // Also accept color in "option" for callers that pass "#FF6A00" or "orange" in option.
    let (is_err, resp) = call_tool(
        &server,
        "control_device",
        json!({ "device": "Office 1", "action": "set_color", "option": "#FF6A00" }),
    )
    .await;
    assert!(!is_err, "{resp}");
    assert_eq!(resp["status"], "ok", "{resp}");
    let (_, req_schema, payload) = tokio::time::timeout(Duration::from_secs(2), home.received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(req_schema, "color@1");
    assert!((payload["hue"].as_f64().unwrap() - 24.94).abs() < 0.01, "{payload}");

    // Invalid color string returns invalid_action cleanly.
    let (is_err, bad) = call_tool(
        &server,
        "control_device",
        json!({ "device": "Office 1", "action": "set_color", "color": "not-a-color" }),
    )
    .await;
    assert!(is_err, "{bad}");
    assert_eq!(bad["status"], "invalid_action", "{bad}");

    // Non-color white bulb rejects with not_supported.
    let (is_err, refused) = call_tool(
        &server,
        "control_device",
        json!({ "device": "Hall Bulb", "action": "set_color", "color": "#FF6A00" }),
    )
    .await;
    assert!(is_err, "{refused}");
    assert_eq!(refused["status"], "not_supported", "{refused}");
}
#[tokio::test]
async fn brightness_limits_and_refusals_use_the_same_percent_as_control() {
    let mut home = start_home().await;
    let server = McpServer::try_new(&home.url, &home.agent_token).unwrap();
    let (_, detail) = call_tool(&server, "get_device", json!({"device":OFFICE_LIGHT})).await;
    let limits = &detail["capabilities"].as_array().unwrap().iter()
        .find(|c| c["action"] == "set_brightness").unwrap()["clamps"];
    assert_eq!(limits, &json!([{"field":"value","min":20.0,"max":80.0,"integral":false}]));
    for dry_run in [true,false] {
        for value in [90,101] {
            let (failed, answer) = call_tool(&server, "control_device", json!({
                "device":OFFICE_LIGHT,"action":"set_brightness","value":value,"dry_run":dry_run
            })).await;
            assert!(failed,"{answer}");
            assert_eq!(answer["clamps"],*limits,"{answer}");
        }
    }
    assert!(home.received.try_recv().is_err());
    let command = |dry_run| json!({"device":OFFICE_LIGHT,"action":"set_brightness","value":60,"dry_run":dry_run});
    let (_, preview) = call_tool(&server,"control_device",command(true)).await;
    assert_eq!(preview["would_apply"][0]["payload"],json!({"level":0.6}));
    assert!(home.received.try_recv().is_err());
    let (failed, answer) = call_tool(&server,"control_device",command(false)).await;
    assert!(!failed,"{answer}");
    assert_eq!(home.received.try_recv().unwrap().2,preview["would_apply"][0]["payload"]);
}
