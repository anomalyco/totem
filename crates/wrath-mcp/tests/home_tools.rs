//! The home tools (`list_devices`, `control_device`, `list_approvals`, ...) against a real
//! hub API. An assistant cannot act on a Critical target, even with an Ask.
//! An ordinary Ask still needs a person and never exposes approval bindings.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wrath_adapter_flow::{FlowEngineAdapter, FlowEngineConfig, SceneEntry, SceneSpec};
use wrath_client::WrathClient;
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, Provenance, Route, RouteFilter, SafetyClass, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
};
use wrath_mcp::McpServer;
use wrath_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

const DOOR: &str = "/home/hall/front-door";
const LAMP: &str = "/home/living-room/ceiling-lamp";

struct Home {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    url: String,
    root_token: String,
    door: ThingId,
    lamp: ThingId,
    /// Every request the integration received, with its provenance origin.
    received: mpsc::UnboundedReceiver<(String, Value, Origin)>,
}

impl Drop for Home {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

fn grant(who: &PrincipalId, action: BusAction, target: GrantTarget, effect: GrantEffect) -> Grant {
    Grant::new(who.clone(), action, target, SchemaPattern::Any, effect, PrincipalId::root())
}

/// A home with a critical front door lock and an ordinary lamp, owned by an integration
/// that answers every request it receives.
async fn start_home() -> Home {
    let bus = EventBus::new("home");
    bus.grants().set_policy_active(true);
    let root = PrincipalId::root();
    let owner = PrincipalId::new("/adapters/demo").unwrap();
    bus.schemas()
        .register(
            Schema::new(schema("lock@1"), json!({}))
                .with_retained(true)
                .with_safety(SafetyClass::Critical),
        )
        .unwrap();
    bus.schemas()
        .register(Schema::new(schema("switch@1"), json!({})).with_retained(true))
        .unwrap();
    let door = bus
        .paths()
        .register_owned(p(DOOR), vec![schema("lock@1")], vec![schema("lock@1")], owner.clone())
        .unwrap();
    let lamp = bus
        .paths()
        .register_owned(p(LAMP), vec![schema("switch@1")], vec![schema("switch@1")], owner.clone())
        .unwrap();
    // Grants pinned to each Thing, as the hub gives an integration its own devices.
    for thing in [door, lamp] {
        for action in [BusAction::Emit, BusAction::Receive] {
            bus.grants()
                .add_grant(grant(&owner, action, GrantTarget::Thing(thing), GrantEffect::Allow))
                .unwrap();
        }
        for action in [BusAction::Emit, BusAction::Receive, BusAction::Request, BusAction::Approve] {
            bus.grants()
                .add_grant(grant(&root, action, GrantTarget::Thing(thing), GrantEffect::Allow))
                .unwrap();
        }
    }
    for action in [BusAction::Receive, BusAction::Emit] {
        bus.grants()
            .add_grant(grant(&root, action, GrantTarget::PathGlob(PathGlob::any()), GrantEffect::Allow))
            .unwrap();
    }
    bus.emit(Event::fact(door, p(DOOR), schema("lock@1"), json!({"locked": true}), owner.clone(), Origin::Adapter))
        .unwrap();
    bus.emit(Event::fact(lamp, p(LAMP), schema("switch@1"), json!({"on": false}), owner.clone(), Origin::Adapter))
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
                event.payload.clone(),
                event.provenance().origin,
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

    let root_token = bus
        .grants()
        .mint_stream_token(&root, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(server).unwrap();
    Home {
        bus,
        supervisor,
        url: format!("http://{addr}"),
        root_token,
        door,
        lamp,
        received,
    }
}

impl Home {
    /// Even a pinned grant on the door cannot override the assistant ceiling.
    fn assistant(&self, door_effect: GrantEffect) -> McpServer {
        let agent = PrincipalId::new("/principals/assistant").unwrap();
        let grants = self.bus.grants();
        grants.register_household(agent.clone(), wrath_core::household::PrincipalRole::Agent);
        grants
            .add_grant(grant(&agent, BusAction::Receive, GrantTarget::PathGlob(PathGlob::any()), GrantEffect::Allow))
            .unwrap();
        grants
            .add_grant(grant(&agent, BusAction::Request, GrantTarget::Thing(self.lamp), GrantEffect::Allow))
            .unwrap();
        grants
            .add_grant(grant(&agent, BusAction::Request, GrantTarget::Thing(self.door), door_effect))
            .unwrap();
        let token = grants
            .mint_stream_token(&agent, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
            .unwrap()
            .encode_bearer()
            .unwrap();
        McpServer::try_new(self.url.as_str(), token.as_str()).unwrap()
    }

    fn person(&self) -> WrathClient {
        WrathClient::new(&self.url, Some(self.root_token.clone())).unwrap()
    }
}

/// Calls a tool and returns `(is_error, body)`.
async fn call(server: &McpServer, name: &str, arguments: Value) -> (bool, Value) {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    })
    .to_string();
    let response = server.handle_raw_message(&raw).await.expect("a response");
    assert!(response.error.is_none(), "{:?}", response.error);
    let result = response.result.unwrap();
    let text = result["content"][0]["text"].as_str().unwrap();
    (
        result["isError"].as_bool().unwrap_or(false),
        serde_json::from_str(text).unwrap(),
    )
}

async fn next_request(home: &mut Home) -> (String, Value, Origin) {
    tokio::time::timeout(Duration::from_secs(5), home.received.recv())
        .await
        .expect("the integration receives the request")
        .unwrap()
}

#[tokio::test]
async fn scene_activation_reports_each_timeout_and_refusal_when_nothing_changed() {
    let home = start_home().await;
    let assistant = home.assistant(GrantEffect::Deny);
    let heater = "/garage/heater";
    let owner = PrincipalId::new("/adapters/demo").unwrap();
    let switch = vec![schema("switch@1")];
    let thing = home.bus.paths().register_owned(p(heater), switch.clone(), switch, owner.clone()).unwrap();
    let target = GrantTarget::Thing(thing);
    home.bus.grants().add_grant(grant(&owner, BusAction::Receive, target.clone(), GrantEffect::Allow)).unwrap();
    // Keep a route open without answering the heater's request.
    let _silent = home.bus.subscribe(Route::new(
        owner, SubscriberClass::Standard, RouteFilter::new(target.clone(), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 4 },
    ));
    let agent = PrincipalId::new("/principals/assistant").unwrap();
    home.bus.grants().add_grant(grant(&agent, BusAction::Request, target, GrantEffect::Allow)).unwrap();
    install_scene(&home, &[(DOOR, "lock@1", json!({"locked":false})), (heater, "switch@1", json!({"on":true}))]).await;
    let (failed, body) = call(&assistant, "activate_scene", json!({"scene":"Evening"})).await;
    assert!(failed, "{body}");
    assert_eq!(body["status"], "nothing_changed", "{body}");
    assert_eq!(body["settings"]["no_answer"], 1, "{body}");
    assert_eq!(body["settings"]["rejected"], 1);
    let excluded = body["excluded"].as_array().unwrap();
    assert!(excluded.iter().any(|e| e["device"] == "Front Door" && e["reason"].as_str().is_some_and(|r| !r.is_empty())), "{body}");
    assert!(excluded.iter().any(|e| e["device"] == "Heater" && e["reason"].as_str().unwrap().contains("did not answer in time")), "{body}");
}

#[tokio::test]
async fn scene_activation_waiting_for_approval_does_not_claim_the_lamp_was_set() {
    let home = start_home().await;
    let assistant = home.assistant(GrantEffect::Deny);
    home.bus.grants().add_grant(grant(
        &PrincipalId::new("/principals/assistant").unwrap(), BusAction::Request,
        GrantTarget::Thing(home.lamp), GrantEffect::Ask,
    )).unwrap();
    install_scene(&home, &[(LAMP, "switch@1", json!({"on":true}))]).await;
    let (failed, body) = call(&assistant, "activate_scene", json!({"scene":"Evening"})).await;
    assert!(!failed, "{body}");
    assert_eq!(body["status"], "pending_approval", "{body}");
    assert_eq!(body["outcome"], "approval_required");
    assert_eq!(body["waiting_for_approval"], json!(["Ceiling Lamp"]));
    assert_eq!(body["settings"]["waiting_approval"], 1);
    assert_eq!(body["devices_not_confirmed"], 1);
    assert_eq!(body["settings"]["confirmed"], 0);
    assert_eq!(body["applied"], json!([]));
    assert!(!body["message"].as_str().unwrap().contains("device set"), "{body}");
}

async fn install_scene(home: &Home, settings: &[(&str, &str, Value)]) {
    let scene = SceneSpec {
        id: "scene-evening".into(),
        name: "Evening".into(),
        entries: settings.iter().map(|(path, kind, payload)| SceneEntry {
            target_path: p(path),
            schema: schema(kind),
            payload: payload.clone(),
            provenance: Provenance::from_origin(Origin::Human),
        }).collect(),
        captured_at: None,
        captured_by: None,
        capture_provenance: Provenance::from_origin(Origin::Human),
    };
    let config = FlowEngineConfig::new()
        .with_household(Arc::clone(home.bus.grants()))
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
        .with_scene_activate_total_ms(500)
        .with_initial_scenes(vec![scene]);
    let engine = Arc::new(FlowEngineAdapter::new(config).unwrap());
    let grants = home.bus.grants();
    grants.allow_acting_for_callers(PrincipalId::new("/adapters/flow").unwrap());
    home.supervisor.start_root_adapter(engine.clone()).unwrap();
    engine.wait_ready().await.unwrap();
    grants.add_grant(grant(
        &PrincipalId::new("/principals/assistant").unwrap(), BusAction::Request,
        GrantTarget::ExactPath(p("/adapters/flow")), GrantEffect::Allow,
    )).unwrap();
}

#[tokio::test]
async fn garage_control_narrows_the_name_before_checking_permission() {
    for two_doors in [false, true] {
        let mut home = start_home().await;
        let owner = PrincipalId::new("/adapters/demo").unwrap();
        let bus = &home.bus;
        for (family, safety) in [
            ("cover@1", SafetyClass::Critical),
            ("occupancy@1", SafetyClass::Standard),
            ("brightness@1", SafetyClass::Standard),
        ] {
            bus.schemas().register(Schema::new(schema(family), json!({})).with_safety(safety)).unwrap();
        }
        let mount = |name: &str, family: &str| {
            let path = p(&format!("/home/garage/{name}"));
            let commands = if family == "occupancy@1" { vec![] } else { vec![schema(family)] };
            bus.paths().register_owned(path, vec![schema(family)], commands, owner.clone()).unwrap()
        };
        let door = mount("garage-door", "cover@1");
        mount("garage-occupancy", "occupancy@1");
        mount("garage-overheads", "brightness@1");
        if two_doors {
            mount("second-door", "cover@1");
        }
        let assistant = home.assistant(GrantEffect::Allow);
        let (failed, reply) = call(&assistant, "control_device", json!({
            "device": "Garage", "action": "close", "dry_run": true,
        })).await;
        assert!(failed, "{reply}");
        if two_doors {
            assert_eq!(reply["code"], "ambiguous_device", "{reply}");
            let choices = reply["did_you_mean"].as_array().unwrap();
            assert_eq!(choices.len(), 2, "{reply}");
            for label in ["Garage/Garage Door", "Garage/Second Door"] {
                assert!(choices.iter().any(|c| c["label"] == label), "{reply}");
            }
        } else {
            assert_eq!(reply["target"]["id"], json!(door.id), "{reply}");
            assert_eq!(reply["status"], "denied", "{reply}");
        }
        let (failed, reply) = call(&assistant, "control_device", json!({
            "device": "Garage", "action": "lock",
        })).await;
        assert_eq!(reply["code"], "unsupported_action_for_device", "{reply}");
        assert!(failed && reply["message"].as_str().unwrap().contains("can be locked"), "{reply}");
        assert!(reply.get("did_you_mean").is_none());
        assert!(home.received.try_recv().is_err());
    }
}

#[tokio::test]
async fn the_hub_refuses_a_critical_ask_and_holds_an_ordinary_one_for_the_owner() {
    let mut home = start_home().await;
    let assistant = home.assistant(GrantEffect::Ask);

    // The assistant finds the door by the name people use.
    let (is_error, devices) = call(&assistant, "list_devices", json!({"include_actions":true})).await;
    assert!(!is_error, "{devices}");
    let door = devices["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == json!("Front Door"))
        .expect("the door is listed")
        .clone();
    assert_eq!(door["state"], json!("Locked"));
    assert_eq!(door["can"], json!([]));

    let (is_error, asked) = call(
        &assistant,
        "control_device",
        json!({ "device": "front door", "action": "unlock" }),
    )
    .await;
    assert!(is_error, "{asked}");
    assert_eq!(asked["status"], "denied");
    assert_eq!(home.bus.pending_ask_count(), 0);
    assert!(home.received.try_recv().is_err());

    home.bus.grants().add_grant(grant(
        &PrincipalId::new("/principals/assistant").unwrap(), BusAction::Request,
        GrantTarget::Thing(home.lamp), GrantEffect::Ask,
    )).unwrap();
    let (is_error, asked) = call(&assistant, "control_device",
        json!({"device": "ceiling lamp", "action":"turn_on"})).await;
    assert!(!is_error, "{asked}");
    assert_eq!(asked["status"], json!("pending_approval"));
    let approval_id = asked["approval_id"].as_str().unwrap().to_owned();
    let summary = asked["summary"].as_str().unwrap();
    assert!(summary.starts_with("Turning on Ceiling Lamp needs a person's approval"), "{summary}");
    for secret in ["correlation_id", "payload_hash", "approve_command"] {
        assert!(asked.get(secret).is_none(), "{secret} must never reach the assistant: {asked}");
    }

    // Nothing happened yet.
    assert!(home.received.try_recv().is_err(), "the lamp must not change before approval");

    // The assistant can see that it is waiting, in words, without what answering needs.
    let (_, waiting) = call(&assistant, "home_status", json!({})).await;
    let entry = &waiting["pending_approvals"][0];
    assert_eq!(entry["approval_id"], json!(approval_id));
    assert_eq!(entry["change"], json!("Turn on"));
    assert_eq!(entry["device"], json!("Ceiling Lamp"));
    let raw = waiting.to_string();
    for secret in ["correlation_id", "payload_hash", "expires_at", "\"payload\""] {
        assert!(!raw.contains(secret), "{secret} leaked: {raw}");
    }

    // The assistant has no way to approve: no tool answers approvals.
    let tools = assistant
        .handle_raw_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await
        .unwrap()
        .result
        .unwrap();
    for tool in tools["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        assert!(
            !name.contains("approve") && !name.contains("allow") && !name.contains("deny"),
            "{name}"
        );
    }

    // A person allows it, from the hub's list (what an app sees after reconnecting).
    let person = home.person();
    let pending = person.list_approvals().await.unwrap().approvals;
    let pending = pending
        .iter()
        .find(|a| a.id.to_string() == approval_id)
        .expect("the person sees the approval");
    assert_eq!(pending.change.as_deref(), Some("Turn on"));
    assert_eq!(pending.payload, Some(json!({"on": true})));
    person.answer_approval(pending, true, None).await.unwrap();

    // Only now does the lamp get the request, marked as coming from an assistant.
    let (path, payload, origin) = next_request(&mut home).await;
    assert_eq!(path, LAMP);
    assert_eq!(payload, json!({"on": true}));
    assert_eq!(origin, Origin::LlmDerived);
}

#[tokio::test]
async fn a_denied_critical_change_never_reaches_the_device() {
    let mut home = start_home().await;
    let assistant = home.assistant(GrantEffect::Deny);
    let (is_error, refused) = call(
        &assistant,
        "control_device",
        json!({ "device": "Hall/Front Door", "action": "unlock" }),
    )
    .await;
    assert!(is_error, "{refused}");
    assert_eq!(refused["status"], json!("denied"));
    assert!(refused["message"].as_str().unwrap().starts_with("Unlocking Front Door was refused"));
    // The hub refused before dispatching, so nothing can still be on its way.
    assert!(home.received.try_recv().is_err(), "a denied change must not reach the door");
}

#[tokio::test]
async fn ordinary_changes_go_straight_through_and_mistakes_read_as_words() {
    let mut home = start_home().await;
    let assistant = home.assistant(GrantEffect::Ask);

    let (is_error, done) = call(
        &assistant,
        "control_device",
        json!({ "device": "ceiling lamp", "action": "turn_on" }),
    )
    .await;
    assert!(!is_error, "{done}");
    assert_eq!(done["status"], json!("ok"));
    assert_eq!(done["message"], json!("Ceiling Lamp is on"));
    let (path, payload, origin) = next_request(&mut home).await;
    assert_eq!((path.as_str(), payload), (LAMP, json!({"on": true})));
    assert_eq!(origin, Origin::LlmDerived);

    let (is_error, unknown) = call(&assistant, "control_device", json!({ "device": "sofa", "action": "turn_on" })).await;
    assert!(is_error);
    assert_eq!(unknown["status"], json!("unknown_device"));
    let (is_error, wrong) = call(&assistant, "control_device", json!({ "device": "front door", "action": "set_brightness", "value": 40 })).await;
    assert!(is_error);
    assert_eq!(wrong["message"], json!("Front Door can't change brightness."));

    let (is_error, rooms) = call(&assistant, "home_status", json!({})).await;
    assert!(!is_error);
    assert_eq!(rooms["rooms"].as_array().unwrap().len(), 2, "{rooms}");
    let (_, status) = call(&assistant, "home_status", json!({})).await;
    assert_eq!(status["hub"]["name"], json!("Wrath"));
}

#[tokio::test]
async fn instructions_and_tool_list_speak_the_homes_language() {
    let home = start_home().await;
    let assistant = home.assistant(GrantEffect::Ask);
    for name in ["hub_status","list_rooms","list_approvals"] {
        let raw = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}}).to_string();
        assert_eq!(assistant.handle_raw_message(&raw).await.unwrap().error.unwrap().code,-32602);
    }
    let init = assistant
        .handle_raw_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .await
        .unwrap()
        .result
        .unwrap();
    let instructions = init["instructions"].as_str().unwrap();
    assert!(instructions.contains("need a person's approval"), "{instructions}");
    let tools = assistant
        .handle_raw_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await
        .unwrap()
        .result
        .unwrap();
    let catalog = tools["tools"].as_array().unwrap();
    assert_eq!(catalog.len(), 13);
    assert_eq!(catalog.iter().map(|t|t["name"].as_str().unwrap()).collect::<Vec<_>>(), [
        "home_status","list_devices","get_device","control_device","list_scenes","activate_scene",
        "undo_action","request_approval","list_routines","get_routine","simulate_routine",
        "propose_routine","explain_causality"
    ]);
    let properties = &catalog[2]["inputSchema"]["properties"];
    assert_eq!(properties["history"]["enum"], json!(["5m", "1h", "1d"]));
    assert_eq!(properties["from"]["format"], "date-time");
    assert!(catalog[12]["inputSchema"]["properties"]["at_or_window"].is_object());
    for name in ["request_approval", "undo_action"] {
        assert!(catalog.iter().any(|t|t["name"]==name));
    }
    let all = format!("{instructions}{tools}");
    for word in ["EventBus", "Grant", "principal", "Thing", "Fact", "taint", "\u{2014}", "\u{00B7}"] {
        assert!(!all.contains(word), "{word} in: {all}");
    }
}

#[tokio::test]
async fn privileged_and_unknown_sessions_fail_closed_and_raw_dispatch_requires_opt_in() {
    let home = start_home().await;
    let unclassified = McpServer::new(&home.url, &home.root_token);
    for method in ["initialize", "server/discover", "tools/list", "resources/list"] {
        let raw = json!({"jsonrpc":"2.0","id":1,"method":method}).to_string();
        assert!(unclassified.handle_raw_message(&raw).await.unwrap().error.is_some());
    }
    let assistant = home.assistant(GrantEffect::Allow);
    for name in ["send_device_request", "wrath_send_request", "publish_event", "wrath_emit_event",
        "list_technical_paths", "show_my_access", "wrath_get_grants"] {
        let raw = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":name,"arguments":{"path":LAMP,"schema":"switch@1","payload":{"on":true}}}}).to_string();
        assert_eq!(assistant.handle_raw_message(&raw).await.unwrap().error.unwrap().code, -32602);
    }
}

#[test]
fn developer_modes_require_literal_loopback() {
    for url in ["http://localhost:8787", "https://192.0.2.1", "http://127.0.0.1.example"] {
        for (privileged, raw) in [(true,false), (false,true), (true,true)] {
            assert!(McpServer::stdio(url.into(), "test".into(), privileged, raw).is_err());
        }
    }
    assert!(McpServer::stdio("http://[::1]:8787".into(), "test".into(), true, true).is_ok());
}

/// Count the serialized JSON-RPC frame, including escaped text, at four UTF-8
/// bytes per estimated token (rounded up). No network tokenizer or wall clock.
fn estimate(frame: &wrath_mcp::JsonRpcResponse) -> usize {
    serde_json::to_vec(frame).unwrap().len().div_ceil(4)
}

#[tokio::test]
async fn compact_discovery_budget_and_stable_pages() {
    let home = start_home().await;
    let owner = PrincipalId::new("/adapters/demo").unwrap();
    home.bus.schemas().register(Schema::new(schema("scene@1"), json!({})).with_retained(true)).unwrap();
    home.bus.paths().register_owned(
        p("/home/den/scenes/reading"), vec![schema("scene@1")], vec![schema("scene@1")], owner.clone(),
    ).unwrap();
    for i in 0..198 {
        let path = p(&format!("/home/room-{}/lamp-{i}", i % 16));
        home.bus.paths().register_owned(path, vec![schema("switch@1")], vec![schema("switch@1")], owner.clone()).unwrap();
    }
    let assistant = home.assistant(GrantEffect::Deny);
    let catalog = assistant.handle_raw_message(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).await.unwrap();
    let page = assistant.handle_raw_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}"#).await.unwrap();
    eprintln!("catalog={} bytes ({} estimated tokens), 200 devices={} bytes ({} estimated tokens)",
        serde_json::to_vec(&catalog).unwrap().len(), estimate(&catalog), serde_json::to_vec(&page).unwrap().len(), estimate(&page));
    assert!(estimate(&catalog) < 1350 && estimate(&page) < 1500);
    assert!(estimate(&catalog) < 1300);
    let mut body: Value = serde_json::from_str(page.result.unwrap()["content"][0]["text"].as_str().unwrap()).unwrap();
    let mut ids = std::collections::BTreeSet::new();
    loop {
        assert_eq!(body["total_matched"], 200);
        for row in body["items"].as_array().unwrap() {
            assert!(row.get("can").is_none() && row.get("details").is_none());
            assert!(ids.insert(row["id"].as_str().unwrap().to_owned()));
        }
        let Some(cursor) = body.get("next_cursor") else {break};
        body = call(&assistant, "list_devices", json!({"cursor":cursor})).await.1;
    }
    assert_eq!(ids.len(),200);
    // This hub has no routines engine. The integration is visible, but the
    // assistant's lamp grant does not authorize recalling the scene.
    let (failed, scenes) = call(&assistant, "list_scenes", json!({})).await;
    assert!(!failed, "{scenes}");
    assert_eq!(scenes["scenes"][0]["name"], "Reading", "{scenes}");
    let (failed, refused) = call(&assistant, "activate_scene", json!({"scene":"Reading"})).await;
    assert!(failed, "{refused}");
    assert_eq!(refused["status"], "denied", "{refused}");
    assert_eq!(call(&assistant, "list_devices", json!({"cursor":"not-a-page"})).await.1["code"],"invalid_cursor");
    let one = call(&assistant,"list_devices",json!({"query":"ceiling","kind":"switch","room":"Living Room",
        "has_issue":false,"overridden":false,"available":true,"hazard":"normal","limit":0,"include_actions":true})).await.1;
    assert_eq!(one["total_matched"],1,"{one}");
    assert_eq!(one["items"][0]["id"],json!(home.lamp.id));
    let device = call(&assistant,"get_device",json!({"device":home.lamp.id})).await.1;
    assert_eq!(device["attributes"]["on"],false);
    assert!(device["capabilities"].as_array().unwrap().iter().any(|c|c["action"]=="turn_on" && c["gate"]=="allow"));
}
#[tokio::test]
async fn preview_is_pure_and_the_hub_coalesces_retries() {
    let mut home = start_home().await;
    let agent = home.assistant(GrantEffect::Allow);
    let args = json!({"device":"ceiling lamp","action":"turn_on","idempotency_key":"one-change"});
    let mut preview = args.clone();
    preview["dry_run"] = json!(true);
    let (bad,body) = call(&agent,"control_device",preview).await;
    assert!(!bad,"{body}");
    assert_eq!(body["outcome"],"dry_run_preview");
    assert!(home.received.try_recv().is_err());
    let (first,second) = tokio::join!(call(&agent,"control_device",args.clone()),call(&agent,"control_device",args.clone()));
    for (bad, result) in [first,second] {
        assert!(!bad,"{result}");
        assert!(matches!(result["outcome"].as_str(),Some("applied"|"in_flight")),"{result}");
    }
    let (_, payload, origin) = next_request(&mut home).await;
    assert_eq!(origin,Origin::LlmDerived);
    assert_eq!(payload, body["would_apply"][0]["payload"]);
    let mut conflict = args;
    conflict["action"] = json!("turn_off");
    let (failed,problem) = call(&agent,"control_device",conflict).await;
    assert!(failed,"{problem}");
    assert_eq!(problem["status"],"idempotency_conflict");
    assert!(home.received.try_recv().is_err());
    let replay = call(&agent,"control_device",json!({"device":"ceiling lamp","action":"turn_on","idempotency_key":"one-change"})).await;
    assert_eq!(replay.1["outcome"],"applied");
    assert!(home.received.try_recv().is_err());
    home.bus.protect_load(home.lamp,true).unwrap();
    for dry_run in [true,false] {
        let (_,refusal) = call(&agent,"control_device",json!({"device":"ceiling lamp","action":"turn_off","dry_run":dry_run})).await;
        assert_eq!(refusal["reason"],"protected_load_requires_approval","{refusal}");
    }
    let (_,detail) = call(&agent,"get_device",json!({"device":LAMP})).await;
    assert_eq!(detail["hazard"],"protected_load");
    assert_eq!(detail["can"],json!([]));
    assert!(detail["capabilities"].as_array().is_some_and(|caps|!caps.is_empty() && caps.iter().all(|c| c["gate"]=="ask")));
    let (_,critical) = call(&agent,"get_device",json!({"device":DOOR})).await;
    assert_eq!(critical["capabilities"],json!([]));
    assert_eq!(home.bus.pending_ask_count(),0);
    assert!(home.received.try_recv().is_err());
}
#[tokio::test]
async fn health_digest_and_issues_use_only_visible_telemetry() {
    let home = start_home().await;
    let owner = PrincipalId::new("/adapters/demo").unwrap();
    home.bus.schemas().register(Schema::new(schema("battery@1"),json!({})).with_retained(true)).unwrap();
    for (path,level,signal) in [("/home/den/meter",14,100),("/home/hall/relay",80,24)] {
        let thing = home.bus.paths().register_owned(p(path), vec![schema("battery@1")],vec![],owner.clone()).unwrap();
        home.bus.grants().add_grant(grant(&owner,BusAction::Emit,GrantTarget::Thing(thing),GrantEffect::Allow)).unwrap();
        home.bus.emit(Event::fact(thing,p(path),schema("battery@1"),json!({"level":level,"lqi":signal}),owner.clone(),Origin::Adapter)).unwrap();
    }
    let assistant = home.assistant(GrantEffect::Deny);
    let (_,status) = call(&assistant,"home_status",json!({})).await;
    assert_eq!(status["issues"]["low_battery"][0]["battery_percent"].as_f64(),Some(14.0),"{status}");
    assert_eq!(status["issues"]["weak_links"][0]["lqi"],24);
    let (_,page) = call(&assistant,"list_devices",json!({"has_issue":true})).await;
    assert_eq!(page["total_matched"],2);
    let (_,detail) = call(&assistant,"get_device",json!({"device":"/home/hall/relay"})).await;
    assert_eq!(detail["health"]["lqi"],24);
}

#[tokio::test]
async fn explicit_ticket_survives_disconnect_and_rechecks_the_change_for_an_admin() {
    let mut home = start_home().await;
    let agent = home.assistant(GrantEffect::Allow);
    let person = home.person();
    let args = json!({"device":LAMP,"action":"turn_on","reason":"Defrost finished"});
    assert!(call(&agent,"request_approval",args.clone()).await.0);
    home.bus.protect_load(home.lamp,true).unwrap();
    for invalid in [
        json!({"device":LAMP,"action":"turn_on"}),
        json!({"device":LAMP,"action":"turn_on","reason":"  "}),
        json!({"device":LAMP,"action":"turn_on","reason":"a\nb"}),
        json!({"device":LAMP,"action":"turn_on","reason":"a","caused_by":[uuid::Uuid::now_v7()]}),
        json!({"device":DOOR,"action":"unlock","reason":"a"}),
    ] {
        assert!(call(&agent,"request_approval",invalid).await.0);
    }
    assert_eq!(home.bus.pending_ask_count(),0);
    let (failed, ticket) = call(&agent,"request_approval",args.clone()).await;
    assert!(!failed,"{ticket}");
    assert_eq!(ticket["status"],"pending");
    assert_eq!(ticket["device_id"],json!(home.lamp.id));
    assert_eq!(ticket["reason"],args["reason"]);
    for secret in ["correlation_id","payload_hash","\"payload\""] {
        assert!(!ticket.to_string().contains(secret));
    }
    assert!(call(&agent,"request_approval",args.clone()).await.0);
    assert_eq!(home.bus.pending_ask_count(),1);
    let waiting = person.list_approvals().await.unwrap().approvals.remove(0);
    assert_eq!(ticket["approval_id"],json!(waiting.id));
    assert_eq!(waiting.reason,"Defrost finished");
    assert!((299_000..=300_000).contains(&(waiting.expires_ms-waiting.created_ms)));
    let grants = home.bus.grants();
    let other = PrincipalId::new("/principals/other").unwrap();
    grants.register_principal(other.clone(),wrath_core::PrincipalKind::Human,SubscriberClass::Standard);
    grants.set_critical_rule(other.clone(),wrath_core::CriticalRule::Owner);
    grants.add_grant(grant(&other,BusAction::Approve,GrantTarget::Thing(home.lamp),GrantEffect::Allow)).unwrap();
    let token = grants.mint_stream_token(&other,GrantTarget::PathGlob(PathGlob::any()),SchemaPattern::Any,600).unwrap();
    let other = WrathClient::new(&home.url,Some(token.encode_bearer().unwrap())).unwrap();
    assert!(other.answer_approval(&waiting,true,None).await.is_err());
    assert!(home.received.try_recv().is_err());
    person.answer_approval(&waiting,false,None).await.unwrap();
    assert!(person.answer_approval(&waiting,true,None).await.is_err());
    let (failed,ticket) = call(&agent,"request_approval",args).await;
    assert!(!failed,"{ticket}");
    drop(agent);
    let waiting = person.list_approvals().await.unwrap().approvals.remove(0);
    person.answer_approval(&waiting,true,None).await.unwrap();
    assert_eq!(next_request(&mut home).await,(LAMP.into(),json!({"on":true}),Origin::LlmDerived));
    assert!(person.answer_approval(&waiting,true,None).await.is_err());
    assert!(home.received.try_recv().is_err());
}

#[tokio::test]
async fn late_device_confirmation_upgrades_a_retry_without_resending() {
    let home = start_home().await;
    let owner = PrincipalId::new("/adapters/thermostat").unwrap();
    let path = p("/home/hall/climate");
    let kind = schema("thermostat@1");
    let bus = &home.bus;
    bus.install_safety(&[],&[],&[("thermostat@1","target_celsius")]);
    bus.schemas().register(Schema::new(kind.clone(),json!({})).with_retained(true)).unwrap();
    let id = bus.paths().register_owned(path.clone(),vec![kind.clone()],vec![kind.clone()],owner.clone()).unwrap();
    for action in [BusAction::Emit,BusAction::Receive] {
        bus.grants().add_grant(grant(&owner,action,GrantTarget::Thing(id),GrantEffect::Allow)).unwrap();
    }
    bus.emit(Event::fact(id,path.clone(),kind.clone(),json!({"target_celsius":18}),owner.clone(),Origin::Adapter)).unwrap();
    let agent = home.assistant(GrantEffect::Allow);
    bus.grants().add_grant(grant(&PrincipalId::new("/principals/assistant").unwrap(),BusAction::Request,
        GrantTarget::Thing(id),GrantEffect::Allow)).unwrap();
    let sink = bus.subscribe(Route::new(owner.clone(),SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(id),SchemaPattern::Any).with_retained(false),
        DeliveryClass::Reliable {capacity:16}));
    let args = json!({"device":id.id,"action":"set_temperature","value":21,"idempotency_key":"motor"});
    let mut first = std::pin::pin!(call(&agent,"control_device",args.clone()));
    let request = tokio::select! {
        result = &mut first => panic!("not dispatched: {result:?}"),
        delivery = sink.recv() => delivery.unwrap().event,
    };
    let (_,pending) = call(&agent,"control_device",args.clone()).await;
    assert_eq!(pending["settlement"]["state"],"in_flight_slow_change","{pending}");
    let answer = |request: &Event| bus.emit(Event::response_to(request,kind.clone(),json!({"ok":true}),
        owner.clone(),Origin::Adapter)).unwrap();
    let confirm = |request: &Event| bus.emit(Event::derived_from(request,id,path.clone(),kind.clone(),
        request.payload.clone(),EventKind::Fact,owner.clone(),Origin::Adapter)).unwrap();
    answer(&request);
    let (_,early) = first.await;
    assert!(early.get("undo").is_none(),"{early}");
    assert_eq!(early["settlement"]["state"],"in_flight_slow_change","{early}");
    confirm(&request);
    let (_,settled) = call(&agent,"control_device",args.clone()).await;
    assert_eq!(settled["settlement"]["state"],"confirmed","{settled}");
    assert!(settled["undo"]["undo_token"].is_string(),"{settled}");
    assert_eq!(call(&agent,"control_device",args).await.1["undo"],settled["undo"]);
    while let Some(d) = sink.try_recv() { assert!(!matches!(d.event.kind,EventKind::Request{..})); }
    let undo = json!({"undo_token":settled["undo"]["undo_token"]});
    let mut revert = std::pin::pin!(call(&agent,"undo_action",undo.clone()));
    let sent = tokio::select! {
        result = &mut revert => panic!("restore not dispatched: {result:?}"),
        delivery = sink.recv() => delivery.unwrap().event,
    };
    assert_eq!(sent.payload["target_celsius"],18);
    confirm(&sent);
    answer(&sent);
    let (failed,report) = revert.await;
    assert!(!failed,"{report}");
    assert_eq!(report["reverted"][0]["id"],json!(id.id));
    assert!(call(&agent,"undo_action",undo).await.0);
}

#[tokio::test]
async fn scoped_statistics_are_optional_when_recording_is_off() {
    let home = start_home().await;
    let agent = home.assistant(GrantEffect::Allow);
    let (failed, detail) = call(&agent, "get_device", json!({"device":LAMP,"history":"1h"})).await;
    assert!(!failed, "{detail}");
    assert!(detail["history"]["note"]
        .as_str()
        .unwrap()
        .contains("disabled"));
    assert!(call(&agent, "get_device", json!({"device":LAMP}))
        .await
        .1
        .get("history")
        .is_none());
}
