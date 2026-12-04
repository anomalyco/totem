//! `totem routines run`, `totem scenes save` and `totem scenes rename` against a real hub API with the routines
//! engine running: the requests the CLI sends are the ones the app sends.

use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::process::Command;
use totem_adapter_flow::{
    EmitAction, FilterPredicate, FlowEngineAdapter, FlowEngineConfig, FlowSpec, StateCondition,
    TransformSpec, TriggerRoute,
};
use totem_core::{
    Adapter, BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};
use totem_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Hub {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    url: String,
    token: String,
    scratch: Scratch,
    received: Arc<std::sync::Mutex<Vec<Event>>>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

const OWNER: &str = "/adapters/demo";

fn allow(bus: &EventBus, who: &PrincipalId, action: BusAction) {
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
}

/// A lamp, the sun, and a routine that turns the lamp on only when it's dark.
async fn start_hub() -> Hub {
    let bus = EventBus::new("routines-home");
    bus.grants().set_policy_active(true);
    let root = PrincipalId::root();
    let owner = PrincipalId::new(OWNER).unwrap();
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve, BusAction::Request] {
        allow(&bus, &root, action);
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        allow(&bus, &owner, action);
    }
    for name in ["switch@1", "sun@1", "clock.tick@1"] {
        bus.schemas()
            .register(Schema::new(schema(name), json!({})).with_retained(true))
            .unwrap();
    }
    for (path, family, state) in [
        ("/home/den/lamp", "switch@1", json!({ "on": false })),
        ("/home/sky/sun", "sun@1", json!({ "above_horizon": true })),
        ("/home/clock", "clock.tick@1", json!({})),
    ] {
        bus.paths()
            .register_owned(p(path), vec![schema(family)], vec![schema(family)], owner.clone())
            .unwrap();
        let thing = bus.paths().resolve(&p(path)).unwrap();
        bus.emit(Event::fact(thing, p(path), schema(family), state, owner.clone(), Origin::Adapter))
            .unwrap();
    }
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let requests = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 64 },
    ));
    let integration_bus = Arc::clone(&bus);
    let log = Arc::clone(&received);
    tokio::spawn(async move {
        while let Some(delivery) = requests.recv().await {
            let event = delivery.event;
            if !matches!(event.kind, EventKind::Request { .. }) {
                continue;
            }
            log.lock().unwrap().push(event.clone());
            let _ = integration_bus.emit(Event::response_to(
                &event,
                event.schema.clone(),
                event.payload.clone(),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let routine = FlowSpec {
        id: "flow-evening-lamp-1".to_string(),
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/home/clock")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: vec![FilterPredicate::at_time_utc(3, 33)],
        transform: TransformSpec::Identity,
        conditions: vec![StateCondition::Sun { daytime: false }],
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p("/home/den/lamp"),
            schema: schema("switch@1"),
            deadline_ms: 5_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    };
    let engine = Arc::new(
        FlowEngineAdapter::new(
            FlowEngineConfig::new()
                .with_initial_flows(vec![routine])
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_manager(PrincipalId::root()),
        )
        .unwrap(),
    );
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();

    let token = bus
        .grants()
        .mint_stream_token(&root, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    supervisor.start_root_adapter(server).unwrap();
    let dir = std::env::temp_dir().join(format!("totem-cli-routines-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    Hub {
        bus,
        supervisor,
        url: format!("http://{addr}"),
        token,
        scratch: Scratch(dir),
        received,
    }
}

impl Hub {
    async fn totem(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_totem"))
            .env_remove("TOTEM_URL")
            .env_remove("TOTEM_TOKEN")
            .env_remove("TOTEM_CONFIG")
            .env("HOME", &self.scratch.0)
            .current_dir(&self.scratch.0)
            .args(["--url", &self.url, "--token", &self.token])
            .args(args)
            .kill_on_drop(true)
            .output()
            .await
            .unwrap()
    }

    fn lamp_requests(&self) -> usize {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.path.as_str() == "/home/den/lamp")
            .count()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn routines_run_respects_conditions_only_when_asked() {
    let hub = start_hub().await;

    // The sun is up, so a checked run says why it didn't run. The engine may not have
    // seen the sun yet either; both read the same.
    let checked = hub.totem(&["routines", "run", "evening", "lamp", "--check-conditions"]).await;
    assert!(checked.status.success(), "{}", text(&checked.stderr));
    assert_eq!(
        text(&checked.stdout),
        "Evening Lamp 1 didn't run: it only runs when it's dark, and right now that isn't so.\n"
    );
    assert_eq!(hub.lamp_requests(), 0);

    let ran = hub.totem(&["--json", "routines", "run", "Evening Lamp 1"]).await;
    assert!(ran.status.success(), "{}", text(&ran.stderr));
    let ran: Value = serde_json::from_slice(&ran.stdout).unwrap();
    assert_eq!(ran["ran"], json!(true));
    assert_eq!(ran["routine"]["id"], json!("flow-evening-lamp-1"));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while hub.lamp_requests() == 0 {
        assert!(std::time::Instant::now() < deadline, "the lamp was never asked");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let plain = hub.totem(&["routines", "run", "evening lamp 1"]).await;
    assert_eq!(text(&plain.stdout), "Ran Evening Lamp 1.\n");

    let unknown = hub.totem(&["routines", "run", "porch"]).await;
    assert_eq!(unknown.status.code(), Some(5));
    assert!(text(&unknown.stderr).contains("No routine is called \"porch\""), "{}", text(&unknown.stderr));
    let _ = &hub.bus;
}

#[tokio::test]
async fn scenes_rename_keeps_the_settings() {
    let hub = start_hub().await;
    let root = PrincipalId::root();
    let flow = hub.bus.paths().resolve(&p("/adapters/flow")).unwrap();
    let mut entries = 0;
    for _ in 0..100 {
        let response = hub
            .bus
            .request(Event::request(
                flow,
                p("/adapters/flow"),
                schema("scene.capture.request@1"),
                json!({
                    "id": "scene-movie",
                    "name": "Movie night",
                    "target": { "kind": "exact_path", "value": "/home/den/lamp" }
                }),
                5_000,
                root.clone(),
                Origin::Human,
            ))
            .await
            .unwrap();
        entries = response.payload["entries"].as_u64().unwrap_or(0);
        if entries == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(entries, 1);

    let renamed = hub.totem(&["scenes", "rename", "movie", "night", "--to", "Film night"]).await;
    assert!(renamed.status.success(), "{}", text(&renamed.stderr));
    assert_eq!(text(&renamed.stdout), "Renamed Movie night to Film night. Its settings are unchanged.\n");

    let listed = hub.totem(&["--json", "scenes"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["scenes"][0]["name"], json!("Film night"));
    assert_eq!(listed["scenes"][0]["devices"], json!(1));

    let empty = hub.totem(&["scenes", "rename", "film night", "--to", "  "]).await;
    assert_eq!(empty.status.code(), Some(2));
}

#[tokio::test]
async fn scenes_save_captures_the_home_as_it_is_now() {
    let hub = start_hub().await;
    // The engine learns device states as they arrive; wait until it knows the lamp.
    let mut saved = None;
    for attempt in 0..100 {
        let name = format!("Evening {attempt}");
        let out = hub.totem(&["--json", "scenes", "save", &name]).await;
        assert!(out.status.success(), "{}", text(&out.stderr));
        let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
        if answer["devices"].as_u64().unwrap_or(0) >= 1 {
            saved = Some((name, answer));
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (name, answer) = saved.expect("the scene captured the lamp");
    assert_eq!(answer["ok"], json!(true));
    assert!(answer["scene"]["id"].as_str().unwrap().starts_with("scene-"));

    let listed = hub.totem(&["--json", "scenes"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert!(listed["scenes"].as_array().unwrap().iter().any(|s| s["name"] == json!(name.clone())), "{listed}");

    let again = hub.totem(&["scenes", "save", &name.to_lowercase()]).await;
    assert_eq!(again.status.code(), Some(2));
    assert!(text(&again.stderr).contains("already called"), "{}", text(&again.stderr));

    let human = hub.totem(&["scenes", "save", "Film", "night"]).await;
    assert!(human.status.success(), "{}", text(&human.stderr));
    assert!(text(&human.stdout).starts_with("Saved Film night: "), "{}", text(&human.stdout));
    assert!(text(&human.stdout).contains("totem scenes activate \"Film night\""), "{}", text(&human.stdout));
}
