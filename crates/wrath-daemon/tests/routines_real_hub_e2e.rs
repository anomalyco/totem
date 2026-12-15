//! Routines on a real hub: they read locks, garage doors and the other protected devices,
//! and the scenes they set survive a restart.
//!
//! The hub starts its routines engine before any integration mounts a device, so every lock
//! is "newly mounted" compared with the engine's grants. Reading its state must still work
//! ("when the front door unlocks", "only if the front door is locked"), while acting on it
//! keeps needing a person: the engine's unlock is never let through on its own.
//!
//! Everything here runs against `DaemonRuntime` booted from a `wrath.toml`, with routines
//! installed over `POST /v1/requests` exactly as the app installs them.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{
    ScriptStep, EmitAction, FilterPredicate, FlowSpec, FlowUpsertRequest, StateCondition, TransformSpec,
    TriggerRoute,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantCheck, GrantDecision, GrantEffect, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, PrincipalKind, Provenance, RouteFilter, SafetyClass, SandboxCapability,
    Schema, SchemaName, SchemaPattern, SubscriberClass,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_routines_0123456789";
const HOME_PRINCIPAL: &str = "/adapters/sim-lock";
const FRONT_DOOR: &str = "/home/entry/front-door";
const MOTION: &str = "/home/hall/motion";
const HALL_LIGHT: &str = "/home/hall/light";
const PORCH_LIGHT: &str = "/home/porch/light";
const CONFIRMED: &str = "home.confirmed@1";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-routines-e2e-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }

    fn path(&self) -> &FsPath {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn p(raw: &str) -> Path {
    Path::new(raw).expect("valid test path")
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("valid test schema")
}

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-routines-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration")
}

/// A small simulated home: a lock (`lock@1`, Critical), a motion sensor and two lights.
/// Every device reports its own state and answers each request it receives, recording it.
struct SimHome {
    manifest: AdapterManifest,
    received: Arc<Mutex<Vec<Event>>>,
    ctx: Mutex<Option<AdapterContext>>,
    ready_tx: watch::Sender<bool>,
}

fn things() -> Vec<(&'static str, &'static str)> {
    vec![
        (FRONT_DOOR, "lock@1"),
        (MOTION, "motion@1"),
        (HALL_LIGHT, "switch@1"),
        (PORCH_LIGHT, "switch@1"),
    ]
}

impl SimHome {
    fn new() -> (Arc<Self>, watch::Receiver<bool>) {
        let me = PrincipalId::new(HOME_PRINCIPAL).unwrap();
        let own = GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap());
        let mut bus_grants = Vec::new();
        for name in ["lock@1", "motion@1", "switch@1", CONFIRMED] {
            for action in [BusAction::Receive, BusAction::Emit] {
                bus_grants.push(Grant::new(
                    me.clone(),
                    action,
                    own.clone(),
                    SchemaPattern::Exact(schema(name)),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ));
            }
        }
        let names = vec![schema("lock@1"), schema("motion@1"), schema("switch@1")];
        let manifest = AdapterManifest {
            name: "sim-lock".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/home"),
            is_policy_adapter: false,
            schemas_emitted: names.iter().cloned().chain([schema(CONFIRMED)]).collect(),
            schemas_accepted: names,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        let (ready_tx, ready_rx) = watch::channel(false);
        (
            Arc::new(Self {
                manifest,
                received: Arc::new(Mutex::new(Vec::new())),
                ctx: Mutex::new(None),
                ready_tx,
            }),
            ready_rx,
        )
    }

    fn report(&self, path: &str, name: &str, payload: Value) {
        let ctx = self
            .ctx
            .lock()
            .unwrap()
            .clone()
            .expect("the home is running");
        let tid = ctx
            .resolve_thing_for_test(path)
            .expect("a device of this home");
        ctx.emit(Event::fact(
            tid,
            p(path),
            schema(name),
            payload,
            ctx.principal().clone(),
            Origin::Adapter,
        ))
        .unwrap_or_else(|err| panic!("{path} could not report its state: {err}"));
    }

    fn received_at(&self, path: &str) -> Vec<Event> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.path.as_str() == path)
            .cloned()
            .collect()
    }
}

/// Resolves a path through a short-lived session, the public way an adapter looks itself up.
trait ResolveForTest {
    fn resolve_thing_for_test(&self, path: &str) -> Option<wrath_core::ThingId>;
}

impl ResolveForTest for AdapterContext {
    fn resolve_thing_for_test(&self, path: &str) -> Option<wrath_core::ThingId> {
        let token = self
            .mint_stream_token(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                60,
            )
            .ok()?;
        self.open_session(&token).ok()?.resolve_path(&p(path))
    }
}

#[async_trait]
impl Adapter for SimHome {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let mut subs = Vec::new();
        for (path, name) in things() {
            ctx.register_thing(p(path), vec![schema(name)], vec![schema(name)])?;
            subs.push(
                ctx.subscribe(
                    RouteFilter::new(
                        GrantTarget::ExactPath(p(path)),
                        SchemaPattern::Exact(schema(name)),
                    )
                    .with_retained(false),
                    DeliveryClass::Reliable { capacity: 32 },
                ),
            );
        }
        *self.ctx.lock().unwrap() = Some(ctx.clone());
        let _ = self.ready_tx.send(true);

        let mut tasks = Vec::new();
        for sub in subs {
            let ctx = ctx.clone();
            let received = Arc::clone(&self.received);
            let mut stop = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        delivery = sub.recv() => {
                            let Some(delivery) = delivery else { break };
                            let request = delivery.event;
                            if matches!(request.kind, EventKind::Request { .. }) {
                                received.lock().unwrap().push(request.clone());
                                let _ = ctx.emit(Event::response_to(
                                    &request,
                                    schema(CONFIRMED),
                                    json!({ "applied": true }),
                                    ctx.principal().clone(),
                                    Origin::Adapter,
                                ));
                            }
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                        }
                    }
                }
            }));
        }
        let _ = shutdown.changed().await;
        for task in tasks {
            task.abort();
        }
        Ok(())
    }
}

/// Registers the home's schemas and starts its integration on a running hub, returning once
/// every device is mounted.
async fn start_home(daemon: &RunningDaemon) -> Arc<SimHome> {
    let bus = daemon.bus();
    bus.schemas()
        .register(
            Schema::new(schema("lock@1"), json!({ "type": "object" }))
                .with_retained(true)
                .with_safety(SafetyClass::Critical),
        )
        .expect("lock@1");
    for name in ["motion@1", "switch@1", CONFIRMED] {
        bus.schemas()
            .register(
                Schema::new(schema(name), json!({ "type": "object" }))
                    .with_retained(name != CONFIRMED),
            )
            .expect("standard schema");
    }
    let (home, mut ready) = SimHome::new();
    daemon
        .start_adapter(Arc::clone(&home) as Arc<dyn Adapter>)
        .expect("the home's integration starts");
    while !*ready.borrow() {
        ready.changed().await.expect("the home starts");
    }
    home
}

async fn wait_for<F: FnMut() -> bool>(what: &str, mut done: F) {
    let deadline = Instant::now() + Duration::from_secs(8);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// `POST /v1/requests` as the owner, the way the app manages routines. Returns the
/// answer's payload.
async fn ask_hub(
    client: &reqwest::Client,
    addr: SocketAddr,
    schema_name: &str,
    payload: Value,
) -> Value {
    let response = client
        .post(format!("http://{addr}/v1/requests"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({
            "path": "/adapters/flow",
            "schema": schema_name,
            "payload": payload,
            "deadline_ms": 5_000,
        }))
        .send()
        .await
        .expect("POST /v1/requests");
    assert_eq!(response.status(), 200, "{schema_name} was refused");
    let body: Value = response.json().await.expect("JSON body");
    assert_eq!(
        body.pointer("/outcome/kind/type").and_then(Value::as_str),
        Some("response"),
        "{schema_name}: {body}"
    );
    body.pointer("/outcome/payload")
        .cloned()
        .unwrap_or(Value::Null)
}

async fn save_routine(client: &reqwest::Client, addr: SocketAddr, spec: FlowSpec) {
    let id = spec.id.clone();
    let answer = ask_hub(
        client,
        addr,
        "flow.upsert.request@1",
        serde_json::to_value(FlowUpsertRequest { spec }).unwrap(),
    )
    .await;
    assert_eq!(
        answer["ok"],
        json!(true),
        "routine {id} was not saved: {answer}"
    );
}

async fn run_now(
    client: &reqwest::Client,
    addr: SocketAddr,
    id: &str,
    check_conditions: bool,
) -> Value {
    ask_hub(
        client,
        addr,
        "flow.run.request@1",
        json!({ "id": id, "check_conditions": check_conditions }),
    )
    .await
}

fn switch_on(path: &str) -> EmitAction {
    EmitAction::EmitRequest {
        target_path: p(path),
        schema: schema("switch@1"),
        deadline_ms: 3_000,
        payload_override: Some(json!({ "on": true })),
        idempotency_key_template: None,
    }
}

fn trigger_on(path: &str, name: &str) -> TriggerRoute {
    TriggerRoute::new(
        RouteFilter::new(
            GrantTarget::ExactPath(p(path)),
            SchemaPattern::Exact(schema(name)),
        )
        .with_retained(false),
    )
}

/// "When the front door unlocks, turn on the hall light."
fn when_unlocked() -> FlowSpec {
    FlowSpec {
        id: "front-door-unlocks".to_string(),
        name: None,
        enabled: true,
        trigger_route: trigger_on(FRONT_DOOR, "lock@1"),
        filter_predicates: vec![FilterPredicate::FieldEquals {
            pointer: "locked".into(),
            value: json!(false),
        }],
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![switch_on(HALL_LIGHT)],
    }
}

/// "When there is motion in the hall, only if the front door is locked, turn on the porch light."
fn motion_if_locked() -> FlowSpec {
    FlowSpec {
        id: "motion-if-locked".to_string(),
        name: None,
        enabled: true,
        trigger_route: trigger_on(MOTION, "motion@1"),
        filter_predicates: vec![FilterPredicate::FieldEquals {
            pointer: "detected".into(),
            value: json!(true),
        }],
        transform: TransformSpec::Identity,
        conditions: vec![StateCondition::State {
            path: p(FRONT_DOOR),
            schema: schema("lock@1"),
            predicate: FilterPredicate::FieldEquals {
                pointer: "locked".into(),
                value: json!(true),
            },
        }],
        condition_mode: Default::default(),
        emit_actions: vec![switch_on(PORCH_LIGHT)],
    }
}

/// A routine that unlocks the front door when run by hand.
fn unlock_by_hand() -> FlowSpec {
    FlowSpec {
        id: "unlock-front-door".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/home/never")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p(FRONT_DOOR),
            schema: schema("lock@1"),
            deadline_ms: 3_000,
            payload_override: Some(json!({ "locked": false })),
            idempotency_key_template: None,
        }],
    }
}

/// The decision the core takes for the routines engine acting on the lock.
fn engine_request_decision(daemon: &RunningDaemon) -> GrantDecision {
    let bus = daemon.bus();
    let lock = bus
        .paths()
        .resolve(&p(FRONT_DOOR))
        .expect("the lock is mounted");
    bus.grants().evaluate(&GrantCheck {
        principal: &PrincipalId::new("/adapters/flow").unwrap(),
        subscriber_class: SubscriberClass::Standard,
        action: BusAction::Request,
        thing_id: lock,
        path: &p(FRONT_DOOR),
        schema: &schema("lock@1"),
        schema_ephemeral: false,
        schema_safety: SafetyClass::Critical,
        thing_mounted_at: bus.paths().mounted_at(lock, &p(FRONT_DOOR)),
        provenance: Provenance::from_origin(Origin::Adapter),
        hop_count: 4,
        now: Utc::now(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_reads_a_lock_that_appears_after_it_started_but_cannot_unlock_it_alone() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(dir.path()))
        .await
        .expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();

    // Routines are saved before the lock exists, as on a hub whose lock is added later.
    for spec in [when_unlocked(), motion_if_locked(), unlock_by_hand()] {
        save_routine(&client, addr, spec).await;
    }

    // The lock's integration arrives after the routines engine, with only the broad grants
    // over its own devices that any integration has: nothing is pinned to the lock.
    let home = start_home(&daemon).await;
    // 1. "When the front door unlocks": the trigger fires.
    home.report(FRONT_DOOR, "lock@1", json!({ "locked": false }));
    wait_for("the unlock trigger to turn the hall light on", || {
        !home.received_at(HALL_LIGHT).is_empty()
    })
    .await;
    assert_eq!(
        home.received_at(HALL_LIGHT)[0].payload,
        json!({ "on": true })
    );

    // 2. "Only if the front door is locked": not while it is unlocked...
    let declined = run_now(&client, addr, "motion-if-locked", true).await;
    assert_eq!(declined["ran"], json!(false), "{declined}");
    assert_eq!(
        declined["not_run"]["reason"],
        json!("condition_not_met"),
        "{declined}"
    );

    // ...and it holds once the lock reports locked. The engine's view of the home is
    // updated by its own subscription, so ask again until it has seen the new state.
    home.report(FRONT_DOOR, "lock@1", json!({ "locked": true }));
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let answer = run_now(&client, addr, "motion-if-locked", true).await;
        if answer["ran"] == json!(true) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the locked condition never held: {answer}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    wait_for("the porch light to be turned on", || {
        home.received_at(PORCH_LIGHT).len() == 1
    })
    .await;

    // The triggered run holds the same condition now that the state is known.
    home.report(MOTION, "motion@1", json!({ "detected": true }));
    wait_for("motion to turn the porch light on", || {
        home.received_at(PORCH_LIGHT).len() == 2
    })
    .await;

    // The app reads the lock too.
    let devices: Value = client
        .get(format!("http://{addr}/v1/devices"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/devices")
        .json()
        .await
        .expect("devices JSON");
    let front = devices["devices"]
        .as_array()
        .expect("device list")
        .iter()
        .find(|device| device["path"] == json!(FRONT_DOOR))
        .unwrap_or_else(|| panic!("the lock is listed: {devices}"));
    assert_eq!(front["state"]["locked"], json!(true), "{front}");

    // 3. Acting is unchanged: on its own the engine's unlock still needs a person.
    assert!(
        !matches!(
            engine_request_decision(&daemon),
            GrantDecision::Allow { .. }
        ),
        "a routine must never be allowed to unlock on its own"
    );
    // Run by hand, the routine acts for the one who ran it (decision 0008): the owner's run
    // unlocks as the owner, never as the routines engine.
    let ran = run_now(&client, addr, "unlock-front-door", false).await;
    assert_eq!(ran["ran"], json!(true), "{ran}");
    wait_for("the owner's run to reach the lock", || {
        home.received_at(FRONT_DOOR).len() == 1
    })
    .await;
    assert_eq!(
        home.received_at(FRONT_DOOR)[0].emitter,
        wrath_core::PrincipalId::root(),
        "the run by hand is the owner's"
    );

    daemon.shutdown().await.expect("the hub stops");
}

/// "Set the scene Hall light on", run by hand.
fn set_hall_scene() -> FlowSpec {
    FlowSpec {
        id: "evening".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/home/never")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Script {
            steps: vec![ScriptStep::ActivateScene {
                scene_id: "scene-hall".into(),
                deadline_ms: 3_000,
            }],
        },
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: Vec::new(),
    }
}

fn stored_scene_names(daemon: &RunningDaemon) -> Vec<String> {
    daemon
        .state_store()
        .list_scenes()
        .expect("read stored scenes")
        .into_iter()
        .map(|scene| scene.name)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_sets_a_scene_saved_before_the_hub_restarted() {
    let dir = TempDir::new();
    let client = reqwest::Client::new();

    // ---- First run: save a scene of the hall light, rename it, and a routine that sets it.
    let daemon = DaemonRuntime::start(hub_config(dir.path()))
        .await
        .expect("the hub starts");
    let addr = daemon.http_addr();
    let home = start_home(&daemon).await;
    save_routine(&client, addr, set_hall_scene()).await;
    home.report(HALL_LIGHT, "switch@1", json!({ "on": true }));
    // The engine learns the light's state from its own subscription; capture until it has.
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let captured = ask_hub(
            &client,
            addr,
            "scene.capture.request@1",
            json!({
                "id": "scene-hall",
                "name": "Hall",
                "target": serde_json::to_value(GrantTarget::ExactPath(p(HALL_LIGHT))).unwrap(),
            }),
        )
        .await;
        assert_eq!(captured["ok"], json!(true), "{captured}");
        if captured["entries"] == json!(1) {
            break;
        }
        assert!(Instant::now() < deadline, "the light's state never reached the engine");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let renamed = ask_hub(
        &client,
        addr,
        "scene.rename.request@1",
        json!({ "id": "scene-hall", "name": "Hall light on" }),
    )
    .await;
    assert_eq!(renamed["renamed"], json!(true), "{renamed}");
    wait_for("the renamed scene to be stored", || {
        stored_scene_names(&daemon) == vec!["Hall light on".to_string()]
    })
    .await;
    daemon.shutdown().await.expect("the hub stops");

    // ---- Second run over the same data folder: the scene was never saved again.
    let daemon = DaemonRuntime::start(hub_config(dir.path()))
        .await
        .expect("the hub starts again");
    let addr = daemon.http_addr();
    let home = start_home(&daemon).await;
    let listed = ask_hub(&client, addr, "scene.list.request@1", json!({})).await;
    assert_eq!(listed["scenes"][0]["name"], json!("Hall light on"), "{listed}");
    assert_eq!(
        listed["scenes"][0]["entries"][0]["payload"],
        json!({ "on": true }),
        "{listed}"
    );

    let ran = run_now(&client, addr, "evening", false).await;
    assert_eq!(ran["ran"], json!(true), "{ran}");
    wait_for("the scene to turn the hall light on", || {
        !home.received_at(HALL_LIGHT).is_empty()
    })
    .await;
    assert_eq!(home.received_at(HALL_LIGHT)[0].payload, json!({ "on": true }));

    // Removing it is kept too.
    let removed = ask_hub(&client, addr, "scene.remove.request@1", json!({ "id": "scene-hall" })).await;
    assert_eq!(removed["removed"], json!(true), "{removed}");
    wait_for("the scene to be forgotten", || stored_scene_names(&daemon).is_empty()).await;
    daemon.shutdown().await.expect("the hub stops");
}

/// "Saved" means written: the state database has a routine the moment the hub answers, and a
/// database that can't be written to is answered as a failure, never as saved and then lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_is_saved_only_once_it_is_written() {
    let dir = TempDir::new();
    let client = reqwest::Client::new();
    let daemon = DaemonRuntime::start(hub_config(dir.path()))
        .await
        .expect("the hub starts");
    let addr = daemon.http_addr();
    let _home = start_home(&daemon).await;

    save_routine(&client, addr, when_unlocked()).await;
    let written = daemon
        .state_store()
        .get_flow(&when_unlocked().id)
        .expect("the state database reads");
    assert!(written.is_some(), "the hub said saved before writing it");

    // Another program holds the database, so nothing can be written to it.
    let holder = rusqlite::Connection::open(dir.path().join("state.db")).expect("open the database");
    holder.execute_batch("BEGIN EXCLUSIVE").expect("hold the database");
    let mut routine = when_unlocked();
    routine.id = "not-written".to_string();
    let answer: Value = client
        .post(format!("http://{addr}/v1/requests"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({
            "path": "/adapters/flow",
            "schema": "flow.upsert.request@1",
            "payload": serde_json::to_value(FlowUpsertRequest { spec: routine }).unwrap(),
            "deadline_ms": 20_000,
        }))
        .send()
        .await
        .expect("POST /v1/requests")
        .json()
        .await
        .expect("JSON body");
    holder.execute_batch("ROLLBACK").expect("let the database go");
    assert_eq!(
        answer.pointer("/outcome/payload/ok"),
        Some(&json!(false)),
        "a routine that was not written was answered as saved: {answer}"
    );
    assert!(
        answer.pointer("/outcome/payload/error").and_then(Value::as_str).is_some_and(|e| e.contains("nothing was saved")),
        "{answer}"
    );
    let listed = ask_hub(&client, addr, "flow.list.request@1", json!({})).await;
    let ids: Vec<&str> = listed["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .filter_map(|flow| flow["id"].as_str())
        .collect();
    assert!(!ids.contains(&"not-written"), "the hub runs a routine it could not keep: {ids:?}");
    daemon.shutdown().await.expect("the hub stops");
}
