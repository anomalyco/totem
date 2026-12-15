//! `wrath routines run`, `add`, `on`, `off` and `remove`, `wrath scenes save` and `wrath scenes rename` against a real hub API with the routines
//! engine running: the requests the CLI sends are the ones the app sends.

use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::process::Command;
use wrath_adapter_flow::{
    EmitAction, FilterPredicate, FlowEngineAdapter, FlowEngineConfig, FlowSpec, StateCondition,
    TransformSpec, TriggerRoute,
};
use wrath_core::{
    Adapter, BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};
use wrath_server::ServerAdapter;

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
    start_hub_with(Vec::new()).await
}

/// The same home with `more` routines.
async fn start_hub_with(more: Vec<FlowSpec>) -> Hub {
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
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/home/clock")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: vec![FilterPredicate::at_time_utc(3, 33)],
        transform: TransformSpec::Identity,
        conditions: vec![StateCondition::Sun { daytime: false }],
        condition_mode: Default::default(),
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
                .with_initial_flows(std::iter::once(routine).chain(more).collect())
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_manager(PrincipalId::root()),
        )
        .unwrap(),
    );
    // As the hub does: what the engine does because someone asked, it does as them.
    supervisor.bus().grants().allow_acting_for_callers(engine.manifest().principal.clone());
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
    let dir = std::env::temp_dir().join(format!("wrath-cli-routines-{}", uuid::Uuid::now_v7()));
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
    async fn wrath(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_wrath"))
            .env_remove("WRATH_URL")
            .env_remove("WRATH_TOKEN")
            .env_remove("WRATH_CONFIG")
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
    let checked = hub.wrath(&["routines", "run", "evening", "lamp", "--check-conditions"]).await;
    assert!(checked.status.success(), "{}", text(&checked.stderr));
    assert_eq!(
        text(&checked.stdout),
        "Evening lamp didn't run: it only runs when it's dark, and right now that isn't so.\n"
    );
    assert_eq!(hub.lamp_requests(), 0);

    let ran = hub.wrath(&["--json", "routines", "run", "Evening Lamp 1"]).await;
    assert!(ran.status.success(), "{}", text(&ran.stderr));
    let ran: Value = serde_json::from_slice(&ran.stdout).unwrap();
    assert_eq!(ran["ran"], json!(true));
    assert_eq!(ran["routine"]["id"], json!("flow-evening-lamp-1"));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while hub.lamp_requests() == 0 {
        assert!(std::time::Instant::now() < deadline, "the lamp was never asked");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let plain = hub.wrath(&["routines", "run", "evening lamp 1"]).await;
    assert_eq!(text(&plain.stdout), "Ran Evening lamp.\n");

    let unknown = hub.wrath(&["routines", "run", "porch"]).await;
    assert_eq!(unknown.status.code(), Some(5));
    assert!(text(&unknown.stderr).contains("No routine is called \"porch\""), "{}", text(&unknown.stderr));
    let _ = &hub.bus;
}

/// A routine whose device was removed from the hub.
fn attic_fan() -> FlowSpec {
    FlowSpec {
        id: "flow-attic-fan-1".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/home/clock")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: vec![FilterPredicate::at_time_utc(4, 44)],
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p("/home/attic/fan"),
            schema: schema("switch@1"),
            deadline_ms: 5_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    }
}

#[tokio::test]
async fn a_routine_whose_device_is_gone_is_never_reported_as_run() {
    let hub = start_hub_with(vec![attic_fan()]).await;
    let plain = hub.wrath(&["routines", "run", "attic fan 1"]).await;
    assert_eq!(plain.status.code(), Some(1), "{}", text(&plain.stdout));
    assert_eq!(text(&plain.stdout), "");
    assert_eq!(
        text(&plain.stderr),
        "Attic fan didn't run: a device it changes is no longer in the hub (/home/attic/fan). \
         Change the routine in the app, or add the device back.\n"
    );
    let as_json = hub.wrath(&["--json", "routines", "run", "attic fan 1"]).await;
    assert_eq!(as_json.status.code(), Some(1));
    let refused: Value = serde_json::from_slice(&as_json.stdout).unwrap();
    assert_eq!(refused["error"]["code"], json!("device_gone"));
    assert_eq!(hub.lamp_requests(), 0);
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

    let renamed = hub.wrath(&["scenes", "rename", "movie", "night", "--to", "Film night"]).await;
    assert!(renamed.status.success(), "{}", text(&renamed.stderr));
    assert_eq!(text(&renamed.stdout), "Renamed Movie night to Film night. Its settings are unchanged.\n");

    let listed = hub.wrath(&["--json", "scenes"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["scenes"][0]["name"], json!("Film night"));
    assert_eq!(listed["scenes"][0]["devices"], json!(1));

    let empty = hub.wrath(&["scenes", "rename", "film night", "--to", "  "]).await;
    assert_eq!(empty.status.code(), Some(2));
}

#[tokio::test]
async fn scenes_save_captures_the_home_as_it_is_now() {
    let hub = start_hub().await;
    // The engine learns device states as they arrive; wait until it knows the lamp.
    let mut saved = None;
    for attempt in 0..100 {
        let name = format!("Evening {attempt}");
        let out = hub.wrath(&["--json", "scenes", "save", &name]).await;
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

    let listed = hub.wrath(&["--json", "scenes"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert!(listed["scenes"].as_array().unwrap().iter().any(|s| s["name"] == json!(name.clone())), "{listed}");

    let again = hub.wrath(&["scenes", "save", &name.to_lowercase()]).await;
    assert_eq!(again.status.code(), Some(2));
    assert!(
        text(&again.stderr).contains(&format!("There is already a scene called {name}.")),
        "{}",
        text(&again.stderr)
    );

    let human = hub.wrath(&["scenes", "save", "Film", "night"]).await;
    assert!(human.status.success(), "{}", text(&human.stderr));
    assert!(text(&human.stdout).starts_with("Saved Film night: "), "{}", text(&human.stdout));
    assert!(text(&human.stdout).contains("wrath scenes activate \"Film night\""), "{}", text(&human.stdout));
}

#[tokio::test]
async fn a_routine_keeps_the_name_it_was_given_as_typed() {
    let hub = start_hub().await;
    let saved = hub
        .wrath(&["routines", "add", "At 10:30 pm, turn on the den lamp", "--name", "Anna's lamp", "--yes"])
        .await;
    assert!(saved.status.success(), "{}", text(&saved.stderr));
    assert!(
        text(&saved.stdout).ends_with("Saved the routine Anna's lamp. It is on. See it with: wrath routines\n"),
        "{}",
        text(&saved.stdout)
    );

    // The hub keeps the name as typed: the apostrophe and the capital come back.
    let listed = hub.wrath(&["--json", "routines"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    let added = listed["routines"].as_array().unwrap().iter().find(|r| r["id"] == json!("flow-anna-s-lamp")).cloned();
    assert_eq!(added.map(|r| r["name"].clone()), Some(json!("Anna's lamp")), "{listed}");
    let human = hub.wrath(&["routines"]).await;
    assert!(text(&human.stdout).contains("Anna's lamp"), "{}", text(&human.stdout));

    // And it is found by that name.
    let off = hub.wrath(&["routines", "off", "Anna's lamp"]).await;
    assert!(off.status.success(), "{}", text(&off.stderr));
    let listed = hub.wrath(&["--json", "routines"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    let kept = listed["routines"].as_array().unwrap().iter().find(|r| r["id"] == json!("flow-anna-s-lamp")).cloned();
    assert_eq!(kept.map(|r| r["name"].clone()), Some(json!("Anna's lamp")), "turning it off keeps its name");
}

#[tokio::test]
async fn routines_add_reads_a_sentence_saves_it_and_on_off_and_remove_change_it() {
    let hub = start_hub().await;

    // Without --yes and with no one to ask, the reading is shown and nothing is saved.
    let asked = hub.wrath(&["routines", "add", "At 10:30 pm, turn on the den lamp"]).await;
    assert_eq!(asked.status.code(), Some(2), "{}", text(&asked.stderr));
    assert_eq!(
        text(&asked.stdout),
        "Wrath read this as:\n  When     Every day at 10:30 PM\n  Then     Turn on Den Lamp\n"
    );
    assert!(text(&asked.stderr).contains("Nothing was saved. To save this routine, run the same command with --yes."));

    let saved = hub.wrath(&["routines", "add", "At 10:30 pm, turn on the den lamp", "--yes"]).await;
    assert!(saved.status.success(), "{}", text(&saved.stderr));
    let said = text(&saved.stdout);
    assert!(said.starts_with("Wrath read this as:\n"), "{said}");
    assert!(
        said.ends_with("Saved the routine Den lamp at 10:30 PM. It is on. See it with: wrath routines\n"),
        "{said}"
    );

    let listed = hub.wrath(&["--json", "routines"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    let routines = listed["routines"].as_array().unwrap();
    assert_eq!(routines.len(), 2, "{listed}");
    let added = routines.iter().find(|r| r["id"] != json!("flow-evening-lamp-1")).unwrap();
    let id = added["id"].as_str().unwrap().to_owned();
    let name = added["name"].as_str().unwrap().to_owned();
    assert_eq!(id, "flow-den-lamp-at-10-30-pm");
    assert_eq!(name, "Den lamp at 10:30 PM");
    assert_eq!(added["enabled"], json!(true));

    // The hub runs it: run it now and the lamp is asked to turn on.
    let ran = hub.wrath(&["routines", "run", &name]).await;
    assert!(ran.status.success(), "{}", text(&ran.stderr));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !hub.received.lock().unwrap().iter().any(|e| e.path.as_str() == "/home/den/lamp" && e.payload == json!({ "on": true })) {
        assert!(std::time::Instant::now() < deadline, "the lamp was never asked to turn on");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let off = hub.wrath(&["routines", "off", &name]).await;
    assert!(off.status.success(), "{}", text(&off.stderr));
    assert!(text(&off.stdout).starts_with(&format!("Turned off {name}.")), "{}", text(&off.stdout));
    let listed = hub.wrath(&["--json", "routines"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    let state = listed["routines"].as_array().unwrap().iter().find(|r| r["id"] == json!(id.clone())).unwrap()["enabled"].clone();
    assert_eq!(state, json!(false));
    let again = hub.wrath(&["routines", "off", &name]).await;
    assert_eq!(text(&again.stdout), format!("{name} is already off.\n"));
    let on = hub.wrath(&["--json", "routines", "on", &name]).await;
    let on: Value = serde_json::from_slice(&on.stdout).unwrap();
    assert_eq!(on["enabled"], json!(true));

    let refused = hub.wrath(&["routines", "remove", &name]).await;
    assert_eq!(refused.status.code(), Some(2));
    let removed = hub.wrath(&["routines", "remove", &name, "--yes"]).await;
    assert!(removed.status.success(), "{}", text(&removed.stderr));
    assert_eq!(text(&removed.stdout), format!("Removed the routine {name}.\n"));
    let listed = hub.wrath(&["--json", "routines"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["routines"].as_array().unwrap().len(), 1, "{listed}");
}

#[tokio::test]
async fn routines_add_says_in_one_sentence_what_it_did_not_understand() {
    let hub = start_hub().await;
    for (sentence, expected) in [
        ("At sunset, turn on the patio light", "patio light"),
        ("make it nice", "Wrath couldn't turn that into a routine."),
        ("turn on the den lamp", "Say when the routine should run"),
    ] {
        let out = hub.wrath(&["routines", "add", sentence, "--yes"]).await;
        assert_eq!(out.status.code(), Some(2), "{sentence}: {}", text(&out.stderr));
        let said = text(&out.stderr);
        assert!(said.contains(expected) && said.contains("Nothing was saved."), "{sentence}: {said}");
        assert_eq!(said.trim_end().lines().count(), 1, "{sentence}: {said}");
        assert!(text(&out.stdout).is_empty());
    }
    let json = hub.wrath(&["--json", "routines", "add", "make it nice", "--yes"]).await;
    assert_eq!(json.status.code(), Some(2));
    let listed = hub.wrath(&["--json", "routines"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["routines"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn routines_rename_keeps_the_routine_its_id_and_its_settings() {
    let hub = start_hub().await;
    let off = hub.wrath(&["routines", "off", "evening lamp"]).await;
    assert!(off.status.success(), "{}", text(&off.stderr));

    let renamed = hub.wrath(&["routines", "rename", "evening", "lamp", "--to", "Night  lamp"]).await;
    assert!(renamed.status.success(), "{}", text(&renamed.stderr));
    assert_eq!(
        text(&renamed.stdout),
        "Renamed Evening lamp to Night lamp. It is the same routine: what it does and its history are unchanged.\n"
    );

    let listed = hub.wrath(&["--json", "routines"]).await;
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    let routines = listed["routines"].as_array().unwrap();
    assert_eq!(routines.len(), 1, "{listed}");
    assert_eq!(routines[0]["id"], json!("flow-evening-lamp-1"), "the id, and so its history, is kept");
    assert_eq!(routines[0]["name"], json!("Night lamp"));
    assert_eq!(routines[0]["enabled"], json!(false), "still off, as it was");

    // Found by its new name, and the old one is gone.
    let ran = hub.wrath(&["routines", "run", "night lamp"]).await;
    assert!(ran.status.success(), "{}", text(&ran.stderr));
    let old = hub.wrath(&["routines", "run", "evening lamp"]).await;
    assert_eq!(old.status.code(), Some(5), "{}", text(&old.stderr));

    // A name another routine has, a blank one, or the same one are said plainly.
    let saved = hub.wrath(&["routines", "add", "At 10:30 pm, turn on the den lamp", "--name", "Den lamp", "--yes"]).await;
    assert!(saved.status.success(), "{}", text(&saved.stderr));
    let taken = hub.wrath(&["routines", "rename", "night lamp", "--to", "den LAMP"]).await;
    assert_eq!(taken.status.code(), Some(2));
    assert_eq!(
        text(&taken.stderr),
        "There is already a routine called Den lamp. Choose another name. Nothing was changed.\n"
    );
    let blank = hub.wrath(&["routines", "rename", "night lamp", "--to", "  "]).await;
    assert_eq!(blank.status.code(), Some(2));
    let same = hub.wrath(&["routines", "rename", "night lamp", "--to", "Night lamp"]).await;
    assert!(same.status.success(), "{}", text(&same.stderr));
    assert_eq!(text(&same.stdout), "Night lamp is already called that.\n");

    let as_json = hub.wrath(&["--json", "routines", "rename", "night lamp", "--to", "Late lamp"]).await;
    assert!(as_json.status.success(), "{}", text(&as_json.stderr));
    let answer: Value = serde_json::from_slice(&as_json.stdout).unwrap();
    assert_eq!(
        answer,
        json!({ "ok": true, "routine": { "id": "flow-evening-lamp-1", "name": "Late lamp", "previous_name": "Night lamp" } })
    );
}

#[tokio::test]
async fn routines_say_how_their_last_run_went() {
    let hub = start_hub_with(vec![attic_fan()]).await;
    // 4:44 comes and the attic fan is not in the hub: the run is kept, with why.
    let clock = hub.bus.paths().resolve(&p("/home/clock")).unwrap();
    hub.bus
        .emit(Event::fact(
            clock,
            p("/home/clock"),
            schema("clock.tick@1"),
            json!({ "schedule": "minute", "interval_ms": 60_000, "sequence": 1, "emitted_at": "2026-12-05T04:44:09Z" }),
            PrincipalId::new(OWNER).unwrap(),
            Origin::Adapter,
        ))
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let listed = loop {
        let listed = hub.wrath(&["--json", "routines"]).await;
        let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
        let fan = listed["routines"].as_array().unwrap().iter().find(|r| r["id"] == json!("flow-attic-fan-1")).cloned().unwrap();
        if fan.get("last_run").is_some() {
            break fan;
        }
        assert!(std::time::Instant::now() < deadline, "the run was never kept: {listed}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(listed["last_run"]["outcome"], json!("failed"));
    let human = hub.wrath(&["routines"]).await;
    let table = text(&human.stdout);
    assert!(table.lines().next().unwrap().contains("Last run"), "{table}");
    let fan = table.lines().find(|line| line.starts_with("Attic fan")).unwrap_or_else(|| panic!("{table}"));
    assert!(
        fan.contains("a device it changes is not in the hub (/home/attic/fan), so that step was not done."),
        "{table}"
    );
}
