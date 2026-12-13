//! What `control_device` tells an assistant when a garage door or lock it changed does not
//! confirm it: never that it failed and nothing changed, because the door may still be moving;
//! a door's own codes in plain words; and a protected change gets long enough to be confirmed.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::net::TcpListener;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use totem_mcp::McpServer;
use totem_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

struct Home {
    supervisor: Arc<Supervisor>,
    server: McpServer,
    deadlines: Arc<Mutex<BTreeMap<String, u64>>>,
}

impl Drop for Home {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

async fn start_home() -> Home {
    let bus = EventBus::new("home");
    bus.grants().set_policy_active(true);
    let agent = PrincipalId::new("/principals/assistant").unwrap();
    bus.grants().register_household(agent.clone(), totem_core::household::PrincipalRole::Agent);
    let owner = PrincipalId::new("/adapters/doors").unwrap();
    let allow = |who: &PrincipalId, action| {
        bus.grants()
            .add_grant(Grant::new(
                who.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    };
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve, BusAction::Request] {
        allow(&agent, action);
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        allow(&owner, action);
    }
    for family in ["cover@1", "blind@1", "lock@1", "valve@1", "security_system@1", "switch@1", "doorbell.ring@1"] {
        bus.schemas().register(Schema::new(schema(family), json!({})).with_retained(true)).unwrap();
    }
    bus.schemas().register(Schema::new(schema("adapter.error@1"), json!({}))).unwrap();
    for (path, family, state) in [
        ("/home/garage/garage-door", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/garage/left-garage", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/garage/right-garage", "cover@1", json!({"state": "open", "position": 1.0})),
        ("/home/garage/slow-garage", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/garage/quiet-garage", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/hall/hall-blind", "blind@1", json!({"state": "closed", "position": 0.0})),
        ("/home/hall/front-door", "lock@1", json!({"locked": true})),
        ("/home/hall/back-door", "lock@1", json!({"locked": true})),
        ("/home/garden/garden-valve", "valve@1", json!({"active": false})),
        ("/home/hall/alarm", "security_system@1", json!({"state": "disarmed"})),
        ("/home/hall/lamp", "switch@1", json!({"on": false})),
    ] {
        bus.paths().register_owned(p(path), vec![schema(family)], vec![schema(family)], owner.clone()).unwrap();
        let thing = bus.paths().resolve(&p(path)).unwrap();
        bus.emit(Event::fact(thing, p(path), schema(family), state, owner.clone(), Origin::Adapter)).unwrap();
    }
    // Multi-trait camera-doorbell with lock@1: derived DeviceKind is Camera, not Lock.
    bus.paths()
        .register_owned(
            p("/home/entry/doorbell-lock"),
            vec![schema("doorbell.ring@1"), schema("lock@1")],
            vec![schema("lock@1")],
            owner.clone(),
        )
        .unwrap();
    let doorbell = bus.paths().resolve(&p("/home/entry/doorbell-lock")).unwrap();
    bus.emit(Event::fact(
        doorbell,
        p("/home/entry/doorbell-lock"),
        schema("lock@1"),
        json!({"locked": true}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    let deadlines = Arc::new(Mutex::new(BTreeMap::new()));
    let seen = Arc::clone(&deadlines);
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
            let EventKind::Request { deadline_ms, .. } = event.kind else {
                continue;
            };
            seen.lock().unwrap().insert(event.path.as_str().to_owned(), deadline_ms);
            if event.path.as_str() == "/home/garage/quiet-garage" {
                continue;
            }
            let code = match event.path.as_str() {
                "/home/garage/garage-door" => Some("confirmation_timeout"),
                "/home/garage/left-garage" => Some("obstruction"),
                "/home/garage/right-garage" => Some("closed_timeout"),
                "/home/garage/slow-garage" => Some("device_unreachable"),
                "/home/hall/hall-blind" => Some("not_confirmed"),
                "/home/hall/front-door" => Some("device_timeout"),
                "/home/hall/back-door" => Some("not_confirmed"),
                "/home/entry/doorbell-lock" => Some("not_confirmed"),
                "/home/garden/garden-valve" => Some("device_unreachable"),
                "/home/hall/alarm" => Some("device_unreachable"),
                _ => None,
            };
            let (schema_name, payload) = match code {
                Some(code) => (schema("adapter.error@1"), json!({"ok": false, "code": code, "message": "x"})),
                None => (event.schema.clone(), event.payload.clone()),
            };
            let _ = integration_bus.emit(Event::response_to(event, schema_name, payload, owner.clone(), Origin::Adapter));
        }
    });
    let token = bus
        .grants()
        .mint_stream_token(&agent, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(hub).unwrap();
    let server = McpServer::stdio(format!("http://{addr}"), token, false, true).unwrap();
    Home { supervisor, server, deadlines }
}

async fn control(home: &Home, device: &str, action: &str) -> (bool, Value) {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "control_device", "arguments": { "device": device, "action": action } },
    })
    .to_string();
    let response = home.server.handle_raw_message(&raw).await.expect("a response");
    let result = response.result.unwrap();
    let text = result["content"][0]["text"].as_str().unwrap();
    (result["isError"].as_bool().unwrap_or(false), serde_json::from_str(text).unwrap())
}

#[tokio::test]
async fn a_door_that_did_not_confirm_may_still_be_moving() {
    let home = start_home().await;
    let (is_error, answer) = control(&home, "garage door", "open").await;
    assert!(is_error, "{answer}");
    assert_eq!(answer["status"], json!("not_confirmed"), "{answer}");
    assert_eq!(answer["message"], json!("Garage Door may still be moving. Check it before trying again."));
    assert_eq!(answer["outcome"],"in_flight");
    assert_eq!(answer["settlement"]["state"],"in_flight_slow_change");
    assert!(answer["settlement"]["idempotency_key"].as_str().is_some_and(totem_protocol::valid_change_key));

    let (_, answer) = control(&home, "front door", "unlock").await;
    assert_eq!(answer["status"], json!("not_confirmed"), "{answer}");
    assert_eq!(answer["message"], json!("Front Door may still be changing. Check it before trying again."));
}

#[tokio::test]
async fn a_doors_own_codes_are_said_plainly() {
    let home = start_home().await;
    let (_, answer) = control(&home, "left garage", "open").await;
    assert_eq!(answer["status"], json!("obstruction"), "{answer}");
    assert_eq!(
        answer["message"],
        json!("Left Garage stopped because something is in the way. Check it before trying again.")
    );
    let (_, answer) = control(&home, "right garage", "close").await;
    assert_eq!(answer["status"], json!("closed_timeout"), "{answer}");
    assert_eq!(answer["message"], json!("Right Garage didn't finish closing. Check it before trying again."));
}

async fn send_raw(home: &Home, args: Value) -> (bool, Value) {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "send_device_request", "arguments": args },
    })
    .to_string();
    let response = home.server.handle_raw_message(&raw).await.expect("a response");
    let result = response.result.unwrap();
    let text = result["content"][0]["text"].as_str().unwrap();
    (result["isError"].as_bool().unwrap_or(false), serde_json::from_str(text).unwrap())
}

#[tokio::test]
async fn plugin_unreachable_and_not_confirmed_on_protected_devices_say_may_still_be_going() {
    let home = start_home().await;
    for (device, action, expected) in [
        ("slow garage", "open", "Slow Garage may still be moving. Check it before trying again."),
        ("hall blind", "open", "Hall Blind may still be moving. Check it before trying again."),
        ("back door", "unlock", "Back Door may still be changing. Check it before trying again."),
        ("garden valve", "open", "Garden Valve may still be changing. Check it before trying again."),
        ("alarm", "arm_away", "Alarm may still be changing. Check it before trying again."),
    ] {
        let (is_error, answer) = control(&home, device, action).await;
        assert!(is_error, "{device}: {answer}");
        assert_eq!(answer["status"], json!("not_confirmed"), "{device}: {answer}");
        assert_eq!(answer["message"], json!(expected), "{device}: {answer}");
        assert!(
            !answer["message"].as_str().unwrap().contains("off or unreachable"),
            "{device}: {answer}"
        );
    }
}

#[tokio::test]
async fn send_device_request_on_timed_out_or_unconfirmed_protected_device_says_may_still_be_going() {
    let home = start_home().await;
    // Hub timeout on a cover request: must say may still be moving, never generic timeout.
    let (is_error, answer) = send_raw(
        &home,
        json!({
            "path": "/home/garage/quiet-garage",
            "schema": "cover@1",
            "payload": { "action": "open" },
            "deadline_ms": 200
        }),
    )
    .await;
    assert!(is_error, "{answer}");
    assert_eq!(answer["status"], json!("not_confirmed"), "{answer}");
    assert_eq!(
        answer["message"],
        json!("Quiet Garage may still be moving. Check it before trying again."),
        "{answer}"
    );

    // Adapter returns device_unreachable on cover@1 via send_device_request.
    let (is_error, answer) = send_raw(
        &home,
        json!({
            "path": "/home/garage/slow-garage",
            "schema": "cover@1",
            "payload": { "action": "open" }
        }),
    )
    .await;
    assert!(is_error, "{answer}");
    assert_eq!(answer["status"], json!("not_confirmed"), "{answer}");
    assert_eq!(
        answer["message"],
        json!("Slow Garage may still be moving. Check it before trying again."),
        "{answer}"
    );

    // Adapter returns not_confirmed on lock@1 via send_device_request.
    let (is_error, answer) = send_raw(
        &home,
        json!({
            "path": "/home/hall/back-door",
            "schema": "lock@1",
            "payload": { "locked": false }
        }),
    )
    .await;
    assert!(is_error, "{answer}");
    assert_eq!(answer["status"], json!("not_confirmed"), "{answer}");
    assert_eq!(
        answer["message"],
        json!("Back Door may still be changing. Check it before trying again."),
        "{answer}"
    );
}

#[tokio::test]
async fn a_protected_change_waits_long_enough_for_approval_and_the_door_to_confirm() {
    let home = start_home().await;
    let _ = control(&home, "garage door", "open").await;
    let _ = control(&home, "lamp", "turn_on").await;
    let deadlines = home.deadlines.lock().unwrap().clone();
    assert_eq!(
        deadlines.get("/home/garage/garage-door"),
        Some(&totem_protocol::deadlines::approval_and_confirm_ms())
    );
    assert_eq!(deadlines.get("/home/hall/lamp"), Some(&60_000));
}

#[tokio::test]
async fn multi_trait_camera_with_lock_schema_uses_lock_safety_wording_in_control_and_raw_request() {
    let home = start_home().await;
    let (is_error, answer) = control(&home, "doorbell lock", "unlock").await;
    assert!(is_error, "{answer}");
    assert_eq!(answer["status"], json!("not_confirmed"), "{answer}");
    assert_eq!(
        answer["message"],
        json!("Doorbell Lock may still be changing. Check it before trying again."),
        "{answer}"
    );

    let (is_error, answer) = send_raw(
        &home,
        json!({
            "path": "/home/entry/doorbell-lock",
            "schema": "lock@1",
            "payload": { "locked": false }
        }),
    )
    .await;
    assert!(is_error, "{answer}");
    assert_eq!(answer["status"], json!("not_confirmed"), "{answer}");
    assert_eq!(
        answer["message"],
        json!("Doorbell Lock may still be changing. Check it before trying again."),
        "{answer}"
    );
}
