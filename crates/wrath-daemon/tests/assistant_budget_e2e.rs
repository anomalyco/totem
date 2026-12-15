//! An assistant's day on a real hub, with switches held in the hub, a scene and a routine the
//! owner set up:
//!
//! - "at most 30 actions a minute" is one budget for everything the assistant changes, not 30
//!   of each kind: once 30 switch changes are used, a scene is refused too, with when to try
//!   again;
//! - a scene the assistant activates sets off the home's routines (two in a row here) exactly
//!   as the owner's activation does: they act for the home, not with the assistant's shorter
//!   reach;
//! - a routine an assistant's change sets off stays marked as following from the assistant, so
//!   it never reaches a protected device (not even by asking for an approval), and the refusal
//!   is in the activity the owner sees.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{
    EmitAction, FilterPredicate, FlowSpec, FlowUpsertRequest, TransformSpec, TriggerRoute,
};
use wrath_adapter_state::PrincipalRole;
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_assistant_budget_0123";
const PORCH: &str = "/helpers/porch-light";
const DESK_FAN: &str = "/helpers/desk-fan";
const LAMP: &str = "/helpers/hallway-lamp";
const PUMP: &str = "/helpers/garden-pump";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-assistant-budget-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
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
bus_id = "wrath-assistant-budget-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "{PORCH}"
name = "Porch light"
initial = false

[[helpers.input_booleans]]
path = "{DESK_FAN}"
name = "Desk fan"
initial = false

[[helpers.input_booleans]]
path = "{LAMP}"
name = "Hallway lamp"
initial = false

[[helpers.input_booleans]]
path = "{PUMP}"
name = "Garden pump"
initial = false
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration")
}

fn mint(daemon: &RunningDaemon, name: &str, role: PrincipalRole) -> String {
    daemon
        .state_store()
        .mint_principal(PrincipalId::new(format!("/principals/{name}")).unwrap(), role, name)
        .expect("token minted")
        .bearer_token
}

/// `POST /v1/requests`; the outcome's kind (`response`, `rejection` or the HTTP status) and body.
async fn request(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    path: &str,
    schema_name: &str,
    payload: Value,
) -> (String, Value) {
    let response = client
        .post(format!("http://{addr}/v1/requests"))
        .bearer_auth(token)
        .json(&json!({ "path": path, "schema": schema_name, "payload": payload, "deadline_ms": 10_000 }))
        .send()
        .await
        .expect("POST /v1/requests");
    let status = response.status();
    let body: Value = response.json().await.expect("JSON body");
    let kind = body
        .pointer("/outcome/kind/type")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("http {status}"));
    (kind, body)
}

/// A request that must be answered; returns the answer's payload.
async fn answered(client: &reqwest::Client, addr: SocketAddr, token: &str, path: &str, schema_name: &str, payload: Value) -> Value {
    let (kind, body) = request(client, addr, token, path, schema_name, payload).await;
    assert_eq!(kind, "response", "{schema_name} at {path}: {body}");
    body.pointer("/outcome/payload").cloned().unwrap_or(Value::Null)
}

fn is_on(daemon: &RunningDaemon, path: &str) -> bool {
    let bus = daemon.bus();
    let Some(thing) = bus.paths().resolve(&p(path)) else { return false };
    bus.retained_event(thing, &schema("switch@1"))
        .is_some_and(|event| event.payload["on"] == json!(true))
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn set(client: &reqwest::Client, addr: SocketAddr, daemon: &RunningDaemon, path: &str, on: bool) {
    answered(client, addr, ROOT_TOKEN, path, "switch@1", json!({ "on": on })).await;
    wait_for(&format!("{path} to be {on}"), || is_on(daemon, path) == on).await;
}

/// "When `when` turns on, turn on `then`."
fn when_on_turn_on(id: &str, when: &str, then: &str) -> FlowSpec {
    FlowSpec {
        id: id.to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(
            RouteFilter::new(GrantTarget::ExactPath(p(when)), SchemaPattern::Exact(schema("switch@1")))
                .with_retained(false),
        ),
        filter_predicates: vec![FilterPredicate::FieldEquals { pointer: "on".into(), value: json!(true) }],
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p(then),
            schema: schema("switch@1"),
            deadline_ms: 5_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    }
}

/// The owner saves a scene "Evening" of the porch light on.
async fn save_evening(client: &reqwest::Client, addr: SocketAddr, daemon: &RunningDaemon) {
    set(client, addr, daemon, PORCH, true).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let captured = answered(
            client,
            addr,
            ROOT_TOKEN,
            "/adapters/flow",
            "scene.capture.request@1",
            json!({
                "id": "evening",
                "name": "Evening",
                "target": serde_json::to_value(GrantTarget::ExactPath(p(PORCH))).unwrap(),
            }),
        )
        .await;
        if captured["entries"].as_u64().unwrap_or(0) >= 1 {
            break;
        }
        assert!(Instant::now() < deadline, "the porch light's state never reached the engine: {captured}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thirty_actions_a_minute_is_one_budget_for_every_kind_of_change() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    save_evening(&client, addr, &daemon).await;
    let assistant = mint(&daemon, "assistant", PrincipalRole::Agent);

    for attempt in 1..=30 {
        let (kind, body) =
            request(&client, addr, &assistant, LAMP, "switch@1", json!({ "on": attempt % 2 == 0 })).await;
        assert_eq!(kind, "response", "switch change {attempt}: {body}");
    }
    // Another kind of change in the same minute is refused too, with when to try again.
    let (kind, body) = request(&client, addr, &assistant, "/adapters/flow", "scene.activate.request@1", json!({ "id": "evening" })).await;
    assert_eq!(kind, "rejection", "a scene after 30 changes: {body}");
    assert_eq!(body.pointer("/outcome/kind/reason/code").and_then(Value::as_str), Some("rate_limited"), "{body}");
    let retry = body
        .pointer("/outcome/kind/reason/retry_after_ms")
        .and_then(Value::as_u64)
        .expect("the refusal says when to try again");
    assert!(retry > 0 && retry <= 60_000, "{body}");

    // Reading routines and scenes is not a change, and still works.
    let listed = answered(&client, addr, &assistant, "/adapters/flow", "scene.list.request@1", json!({})).await;
    assert_eq!(listed["scenes"][0]["name"], json!("Evening"), "{listed}");
    answered(&client, addr, &assistant, "/adapters/flow", "flow.list.request@1", json!({})).await;

    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scene_the_assistant_activates_sets_off_routines_as_the_owners_does() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    // Two routines in a row: the porch light turns on the desk fan, which turns on the pump.
    for spec in [
        when_on_turn_on("office-desk-fan", PORCH, DESK_FAN),
        when_on_turn_on("garden-pump", DESK_FAN, PUMP),
    ] {
        let saved = answered(
            &client,
            addr,
            ROOT_TOKEN,
            "/adapters/flow",
            "flow.upsert.request@1",
            serde_json::to_value(FlowUpsertRequest { spec }).unwrap(),
        )
        .await;
        assert_eq!(saved["ok"], json!(true), "{saved}");
    }
    save_evening(&client, addr, &daemon).await;
    let assistant = mint(&daemon, "assistant", PrincipalRole::Agent);


    for (who, token) in [("the owner", ROOT_TOKEN), ("the assistant", assistant.as_str())] {
        set(&client, addr, &daemon, PORCH, false).await;
        set(&client, addr, &daemon, DESK_FAN, false).await;
        set(&client, addr, &daemon, PUMP, false).await;
        let activated = answered(&client, addr, token, "/adapters/flow", "scene.activate.request@1", json!({ "id": "evening" })).await;
        assert!(activated["confirmed"].as_u64().unwrap_or(0) >= 1, "{who}: {activated}");
        wait_for(&format!("{who}'s scene to turn the porch light on"), || is_on(&daemon, PORCH)).await;
        wait_for(&format!("the routine to turn the desk fan on after {who}'s scene"), || is_on(&daemon, DESK_FAN)).await;
        wait_for(&format!("the next routine to turn the pump on after {who}'s scene"), || is_on(&daemon, PUMP)).await;
    }

    daemon.shutdown().await.expect("the hub stops");
}

const VALVE: &str = "/yard/valve";
const CONFIRMED: &str = "yard.confirmed@1";

/// A yard valve that records every request it hears and answers it.
struct SimValve {
    manifest: AdapterManifest,
    heard: Arc<Mutex<usize>>,
    ready: watch::Sender<bool>,
}

#[async_trait]
impl Adapter for SimValve {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        ctx.register_thing(p(VALVE), vec![schema("valve@1")], vec![schema("valve@1")])?;
        let sub = ctx.subscribe(
            RouteFilter::new(GrantTarget::ExactPath(p(VALVE)), SchemaPattern::Exact(schema("valve@1"))).with_retained(false),
            DeliveryClass::Reliable { capacity: 16 },
        );
        let _ = self.ready.send(true);
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                delivery = sub.recv() => {
                    let Some(delivery) = delivery else { break };
                    if matches!(delivery.event.kind, EventKind::Request { .. }) {
                        *self.heard.lock().unwrap() += 1;
                        let _ = ctx.emit(Event::response_to(&delivery.event, schema(CONFIRMED), json!({}), ctx.principal().clone(), Origin::Adapter));
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
        Ok(())
    }
}

async fn start_valve(daemon: &RunningDaemon) -> Arc<SimValve> {
    for descriptor in [wrath_adapter_sdk::schemas::valve_schema(), Schema::new(schema(CONFIRMED), json!({ "type": "object" }))] {
        let _ = daemon.bus().schemas().register(descriptor);
    }
    let me = PrincipalId::new("/adapters/sim-yard").unwrap();
    let own = GrantTarget::PathGlob(PathGlob::new("/yard/**").unwrap());
    let bus_grants = [BusAction::Receive, BusAction::Emit]
        .into_iter()
        .map(|action| Grant::new(me.clone(), action, own.clone(), SchemaPattern::Any, GrantEffect::Allow, PrincipalId::root()))
        .collect();
    let (ready, mut ready_rx) = watch::channel(false);
    let valve = Arc::new(SimValve {
        manifest: AdapterManifest {
            name: "sim-yard".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/yard"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("valve@1"), schema(CONFIRMED)],
            schemas_accepted: vec![schema("valve@1")],
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        },
        heard: Arc::new(Mutex::new(0)),
        ready,
    });
    daemon.start_adapter(Arc::clone(&valve) as Arc<dyn Adapter>).expect("the yard starts");
    while !*ready_rx.borrow() {
        ready_rx.changed().await.expect("the yard starts");
    }
    valve
}

async fn approvals(client: &reqwest::Client, addr: SocketAddr) -> Vec<Value> {
    let body: Value = client
        .get(format!("http://{addr}/v1/approvals"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/approvals")
        .json()
        .await
        .expect("approvals JSON");
    body["approvals"].as_array().cloned().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_an_assistant_sets_off_never_reaches_a_protected_device_and_activity_says_so() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let valve = start_valve(&daemon).await;
    // "When the porch light turns on, turn on the desk fan and open the yard valve."
    let mut spec = when_on_turn_on("evening-watering", PORCH, DESK_FAN);
    spec.emit_actions.push(EmitAction::EmitRequest {
        target_path: p(VALVE),
        schema: schema("valve@1"),
        deadline_ms: 5_000,
        payload_override: Some(json!({ "active": true })),
        idempotency_key_template: None,
    });
    let saved = answered(&client, addr, ROOT_TOKEN, "/adapters/flow", "flow.upsert.request@1", serde_json::to_value(FlowUpsertRequest { spec }).unwrap()).await;
    assert_eq!(saved["ok"], json!(true), "{saved}");
    let assistant = mint(&daemon, "assistant", PrincipalRole::Agent);

    // The owner watches activity.
    let mut activity = client
        .get(format!("http://{addr}/v1/events"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/events");
    assert!(activity.status().is_success());

    // The assistant turns the porch light on: the routine runs for the home and turns the
    // desk fan on, but the valve is refused outright, with nothing waiting for an approval.
    let (kind, body) = request(&client, addr, &assistant, PORCH, "switch@1", json!({ "on": true })).await;
    assert_eq!(kind, "response", "{body}");
    wait_for("the routine to turn the desk fan on", || is_on(&daemon, DESK_FAN)).await;

    let mut seen = String::new();
    let found = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(chunk) = activity.chunk().await.expect("activity readable") {
            seen.push_str(&String::from_utf8_lossy(&chunk));
            if seen.lines().any(|line| line.contains("request.rejected@1") && line.contains(VALVE)) {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(found, Ok(true), "activity never said the valve was refused: {seen}");
    let refusal: Value = seen
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|data| serde_json::from_str::<Value>(data.trim()).ok())
        .find(|frame| frame["event"]["schema"] == "request.rejected@1" && frame["event"]["path"] == VALVE)
        .expect("the refusal frame");
    let reason = &refusal["event"]["payload"]["reason"];
    assert_eq!(reason["code"], json!("denied"), "refused outright, not left to time out: {refusal}");
    let words = reason["detail"].as_str().unwrap_or_default();
    assert!(words.contains("assistant") && words.contains("only a person"), "the refusal says why in words: {refusal}");
    assert!(!seen.contains("grant.ask@1"), "the assistant's routine asked for an approval: {seen}");
    assert!(approvals(&client, addr).await.is_empty(), "the assistant's routine asked for an approval");
    assert_eq!(*valve.heard.lock().unwrap(), 0, "the valve heard a change that followed from the assistant");

    // The routine's last run says it did not finish, and why: never just that it ran.
    let deadline = Instant::now() + Duration::from_secs(10);
    let last_run = loop {
        let listed = answered(&client, addr, ROOT_TOKEN, "/adapters/flow", "flow.list.request@1", json!({})).await;
        let run = listed["runs"]["evening-watering"].clone();
        if run["outcome"] == json!("failed") {
            break run;
        }
        assert!(Instant::now() < deadline, "the routine's last run never said it did not finish: {run}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let summary = last_run["summary"].as_str().unwrap_or_default();
    assert!(summary.starts_with("Didn't finish") && summary.contains("assistant") && summary.contains("the change to Valve"), "{last_run}");

    // The owner's own change sets off the same routine, whose valve waits for a person as ever.
    set(&client, addr, &daemon, PORCH, false).await;
    set(&client, addr, &daemon, PORCH, true).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while approvals(&client, addr).await.is_empty() {
        assert!(Instant::now() < deadline, "the owner's routine never asked to open the valve");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test]
async fn owner_protection_survives_restart_and_preview_never_spends_or_asks() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let assistant = mint(&daemon, "assistant", PrincipalRole::Agent);
    let member = mint(&daemon, "member", PrincipalRole::Family);
    let id = daemon.bus().paths().resolve(&p(PUMP)).unwrap();
    let path = format!("http://{addr}/v1/devices/{}/protected-load", id.id);
    for (name,commandable,status) in [("fan@1",true,204),("thermostat@1",true,204),
        ("valve@1",true,422),("temperature@1",false,422)] {
        let schema = schema(name);
        let target = p(&format!("/home/{}",schema.family()));
        let accepted = commandable.then_some(schema.clone()).into_iter().collect();
        let thing = daemon.bus().paths().register(target,vec![schema],accepted).unwrap();
        let result = client.put(format!("http://{addr}/v1/devices/{}/protected-load",thing.id))
            .bearer_auth(ROOT_TOKEN).json(&json!({"protected":true})).send().await.unwrap();
        assert_eq!(result.status().as_u16(),status,"{name}: {}",result.text().await.unwrap());
    }
    let preview = json!({"path": PUMP, "schema":"switch@1","payload":{"on":true}});
    let before = daemon.bus().state_revision(id);
    for _ in 0..2 {
        let plan: Value = client.post(format!("http://{addr}/v1/requests/preview"))
            .bearer_auth(&assistant).json(&preview).send().await.unwrap().json().await.unwrap();
        assert_eq!(plan["gate"]["gate"], "allow", "{plan}");
        assert_eq!(plan["rate_remaining"], 30);
        assert_eq!(plan["revision"]["state_rev"], before.state_rev);
    }
    for (token, status) in [(&assistant[..], 403), (&member[..], 403), (ROOT_TOKEN, 204)] {
        let response = client.put(&path).bearer_auth(token).json(&json!({"protected":true}))
            .send().await.unwrap();
        assert_eq!(response.status().as_u16(), status, "{}", response.text().await.unwrap());
    }
    let inventory: Value = client.get(format!("http://{addr}/v1/devices?policy=true"))
        .bearer_auth(&assistant).send().await.unwrap().json().await.unwrap();
    let policy = inventory["policies"].as_array().unwrap().iter()
        .find(|entry| entry["id"] == id.id.to_string()).unwrap();
    let command = policy["commands"].as_array().unwrap().iter()
        .find(|entry| entry["schema"] == "switch@1").unwrap();
    assert_eq!(command["plan"]["gate"]["gate"], "ask");
    assert_eq!(command["plan"]["gate"]["explicit"], true);
    assert_eq!(command["plan"]["hazard"], "protected_load");
    let (kind, _) = request(&client, addr, &assistant, PUMP, "switch@1", json!({"on":true})).await;
    assert!(kind.starts_with("http 403"), "{kind}");
    assert_eq!(daemon.bus().pending_ask_count(), 0);
    assert!(!is_on(&daemon, PUMP));
    daemon.shutdown().await.unwrap();

    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    let addr = daemon.http_addr();
    let plan: Value = client.post(format!("http://{addr}/v1/requests/preview"))
        .bearer_auth(&assistant).json(&preview).send().await.unwrap().json().await.unwrap();
    assert_eq!(plan["hazard"], "protected_load", "{plan}");
    assert_eq!(plan["gate"]["gate"], "ask");
    assert_eq!(daemon.bus().pending_ask_count(), 0);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn local_stdio_inherits_family_denials_and_rebinds_after_revocation() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    let addr = daemon.http_addr();
    let token = mint(&daemon, "member", PrincipalRole::Family);
    let member = PrincipalId::new("/principals/member").unwrap();
    let denied = |action, target| Grant::new(member.clone(), action, target, SchemaPattern::Any,
        GrantEffect::Deny, PrincipalId::root());
    let office = "/home/office/lamp";
    let switch = schema("switch@1");
    daemon.bus().paths().register(p(office), vec![switch.clone()], vec![switch]).unwrap();
    for action in [BusAction::Receive, BusAction::Request] {
        daemon.state_store().upsert_grant(&denied(action,
            GrantTarget::PathGlob(PathGlob::new("/home/office/**").unwrap()))).unwrap();
    }
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(wrath_protocol::AGENT_SESSION_HEADER, wrath_protocol::AGENT_DEV_SESSION.parse().unwrap());
    let client = reqwest::Client::builder().default_headers(headers).build().unwrap();
    let get = |route: &str| client.get(format!("http://{addr}/v1/{route}")).bearer_auth(&token);
    let access: Value = get("grants").send().await.unwrap().json().await.unwrap();
    assert_eq!(access["role"], "agent", "{access}");
    let directory: Value = get("devices").send().await.unwrap().json().await.unwrap();
    let paths = directory["devices"].as_array().unwrap();
    assert!(paths.iter().any(|device| device["path"] == LAMP));
    assert!(paths.iter().all(|device| device["path"] != office));
    let (kind, _) = request(&client, addr, &token, office, "switch@1", json!({"on":true})).await;
    assert!(kind.starts_with("http 403"), "{kind}");
    answered(&client, addr, &token, LAMP, "switch@1", json!({"on":true})).await;
    daemon.bus().grants().add_revoking_deny(denied(BusAction::Request, GrantTarget::ExactPath(p(LAMP)))).unwrap();
    let rebound: Value = get("grants").send().await.unwrap().json().await.unwrap();
    assert_eq!(rebound["role"], "agent", "{rebound}");
    assert_ne!(rebound["grant_epoch"], access["grant_epoch"]);
    let (kind, _) = request(&client, addr, &token, LAMP, "switch@1", json!({"on":false})).await;
    assert!(kind.starts_with("http 403"), "{kind}");
    assert!(is_on(&daemon, LAMP));

    // Remove the broad request grant. Only one explicitly pinned switch
    // remains available to the human, and therefore to their local agent.
    let grants = daemon.bus().grants();
    let blanket = grants.list_for_principal(&member).into_iter().find(|grant| {
        grant.action == BusAction::Request && grant.effect == GrantEffect::Allow
            && grant.target == GrantTarget::PathGlob(PathGlob::any())
            && grant.schema == SchemaPattern::Any
    }).unwrap();
    let fan = daemon.bus().paths().resolve(&p(DESK_FAN)).unwrap();
    grants.add_grant(Grant::new(member.clone(), BusAction::Request, GrantTarget::Thing(fan),
        SchemaPattern::Exact(schema("switch@1")), GrantEffect::Allow, PrincipalId::root())).unwrap();
    grants.revoke_grant(blanket.id, &PrincipalId::root()).unwrap();
    let (kind, _) = request(&client, addr, &token, PUMP, "switch@1", json!({"on":true})).await;
    assert!(kind.starts_with("http 403"), "{kind}");
    answered(&client, addr, &token, DESK_FAN, "switch@1", json!({"on":true})).await;
    daemon.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scoped_weekly_drafts_never_act_before_owner_promotion() {
    let dir = TempDir::new();
    let mut config = hub_config(&dir.0);
    config.recorder = Some(wrath_daemon::config::RecorderSection {
        enabled: true,
        ..Default::default()
    });
    let daemon = DaemonRuntime::start(config).await.unwrap();
    let addr = daemon.http_addr();
    let client = reqwest::Client::new();
    let agent = mint(&daemon, "compiler", PrincipalRole::Agent);
    let flow = "/adapters/flow";
    let store = daemon.recorder_handle().unwrap().recorder().store();
    let now = chrono::Utc::now();
    let mut past = Vec::new();
    for (path, hours) in [(PUMP, 180), (PORCH, 48), (PORCH, 2)] {
        let mut e = Event::fact(
            daemon.bus().paths().resolve(&p(path)).unwrap(),
            p(path),
            schema("switch@1"),
            json!({"on":true}),
            PrincipalId::root(),
            Origin::Human,
        );
        e.timestamp = now - chrono::Duration::hours(hours);
        store.record(&e, &Default::default(), now).unwrap();
        past.push(e);
    }
    let mut spec = when_on_turn_on("test-night", PORCH, LAMP);
    spec.conditions
        .push(wrath_adapter_flow::StateCondition::State {
            path: p(PUMP),
            schema: schema("switch@1"),
            predicate: FilterPredicate::FieldEquals {
                pointer: "on".into(),
                value: json!(true),
            },
        });
    for (window, fires) in [("24h", 1), ("7d", 2)] {
        let report = answered(
            &client,
            addr,
            &agent,
            flow,
            "flow.simulate.request@1",
            json!({"spec":spec,"window":window}),
        )
        .await;
        assert_eq!(report["fire_count"], fires, "{report}");
        assert_eq!(report["source"], "recorder");
        assert_eq!(report["history_gap"], true);
    }
    let trace = answered(
        &client,
        addr,
        &agent,
        flow,
        "causality.query@1",
        json!({"device": PORCH, "event_id":past[1].id}),
    )
    .await;
    assert_eq!(
        trace["root_cause"]["event_id"],
        json!(past[1].id),
        "{trace}"
    );
    spec.conditions.clear();
    let synthetic = answered(
        &client,
        addr,
        &agent,
        flow,
        "flow.simulate.request@1",
        json!({"spec":spec, "window":"24h","synthetic_events":past}),
    )
    .await;
    assert_eq!(synthetic["fire_count"], 1, "{synthetic}");
    assert_eq!(synthetic["source"], "synthetic");
    let bad = answered(
        &client,
        addr,
        &agent,
        flow,
        "flow.propose.request@1",
        json!({"spec":spec,"reason":"test","window":"24h","synthetic_events":[]}),
    )
    .await;
    assert_eq!(bad["ok"], false);
    let shadow = answered(
        &client,
        addr,
        &agent,
        flow,
        "flow.propose.request@1",
        json!({"spec":spec,"reason":"Test shadow","mode":"shadow"}),
    )
    .await;
    assert_eq!(shadow["simulation"]["window"], "7d", "{shadow}");
    assert_eq!(shadow["simulation"]["source"], "recorder");
    let mut pending = spec.clone();
    pending.id = "pending".into();
    let draft = answered(
        &client,
        addr,
        &agent,
        flow,
        "flow.propose.request@1",
        json!({"spec":pending,"reason":"Test pending"}),
    )
    .await;
    assert_eq!(draft["mode"], "pending_approval", "{draft}");
    for (name, payload) in [
        (
            "flow.promote.request@1",
            json!({"proposal_id":draft["proposal_id"]}),
        ),
        ("flow.upsert.request@1", json!({"spec":spec})),
        ("flow.remove.request@1", json!({"id":spec.id})),
        ("flow.run.request@1", json!({"id":spec.id})),
    ] {
        let (kind, body) = request(&client, addr, &agent, flow, name, payload).await;
        assert_ne!(kind, "response", "{name}: {body}");
    }
    set(&client, addr, &daemon, PORCH, true).await;
    let runs = wrath_adapter_recorder::RecorderQueryRequest {
        schema: Some(schema("routine.run@1")),
        ..Default::default()
    };
    wait_for("shadow observation", || {
        store
            .query(&runs)
            .unwrap()
            .events
            .iter()
            .any(|e| e.payload["mode"] == "shadow" && e.payload["routine_id"] == spec.id)
    })
    .await;
    assert!(!is_on(&daemon, LAMP));
    assert!(!store
        .query(&runs)
        .unwrap()
        .events
        .iter()
        .any(|e| e.payload["routine_id"] == pending.id));
    let review = json!({"proposal_id":draft["proposal_id"]});
    let promoted = answered(
        &client,
        addr,
        ROOT_TOKEN,
        flow,
        "flow.promote.request@1",
        review.clone(),
    )
    .await;
    assert_eq!(promoted["ok"], true, "{promoted}");
    let again = answered(
        &client,
        addr,
        ROOT_TOKEN,
        flow,
        "flow.promote.request@1",
        review,
    )
    .await;
    assert_eq!(again["ok"], false);
    set(&client, addr, &daemon, PORCH, false).await;
    set(&client, addr, &daemon, PORCH, true).await;
    wait_for("approved routine", || is_on(&daemon, LAMP)).await;
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_proposal_cannot_substitute_an_empty_history_when_recording_is_off() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    let client = reqwest::Client::new();
    let agent = mint(&daemon, "author", PrincipalRole::Agent);
    let spec = when_on_turn_on("night", PORCH, LAMP);
    let draft = answered(
        &client,
        daemon.http_addr(),
        &agent,
        "/adapters/flow",
        "flow.propose.request@1",
        json!({"spec":spec,"reason":"After sunset"}),
    )
    .await;
    assert_eq!(draft["ok"], false, "{draft}");
    let list = answered(
        &client,
        daemon.http_addr(),
        &agent,
        "/adapters/flow",
        "flow.list.request@1",
        json!({}),
    )
    .await;
    assert_eq!(list["proposals"], json!([]));
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn replay_never_promotes_a_denied_parent_to_a_root_or_exposes_it_as_a_coincidence() {
    let dir = TempDir::new();
    let mut config = hub_config(&dir.0);
    config.recorder = Some(wrath_daemon::config::RecorderSection {
        enabled: true,
        ..Default::default()
    });
    let daemon = DaemonRuntime::start(config).await.unwrap();
    let client = reqwest::Client::new();
    let agent = mint(&daemon, "scoped", PrincipalRole::Agent);
    let who = PrincipalId::new("/principals/scoped").unwrap();
    daemon
        .state_store()
        .upsert_grant(&Grant::new(
            who.clone(),
            BusAction::Receive,
            GrantTarget::ExactPath(p(PUMP)),
            SchemaPattern::Any,
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
        .unwrap();
    let store = daemon.recorder_handle().unwrap().recorder().store();
    let bus = daemon.bus();
    let now = chrono::Utc::now();
    let mut parent = Event::fact(
        bus.paths().resolve(&p(PUMP)).unwrap(),
        p(PUMP),
        schema("switch@1"),
        json!({"on":true,"secret":"private reading"}),
        PrincipalId::root(),
        Origin::Human,
    );
    parent.timestamp = now - chrono::Duration::minutes(3);
    let mut child = Event::derived_from(
        &parent,
        bus.paths().resolve(&p(LAMP)).unwrap(),
        p(LAMP),
        schema("switch@1"),
        json!({"on":true}),
        EventKind::Fact,
        PrincipalId::root(),
        Origin::Adapter,
    );
    child.timestamp = now - chrono::Duration::minutes(2);
    for event in [&parent, &child] {
        store.record(event, &Default::default(), now).unwrap();
    }
    let stream = bus.subscribe(wrath_core::Route::observer(
        who,
        SubscriberClass::Agent,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/adapters/flow")),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let flow = "/adapters/flow";
    let owner = answered(
        &client,
        daemon.http_addr(),
        ROOT_TOKEN,
        flow,
        "causality.query@1",
        json!({"device":LAMP,"event_id":child.id}),
    )
    .await;
    assert_eq!(owner["root_cause"]["event_id"], json!(parent.id), "{owner}");
    assert!(stream.try_recv().is_none());
    let trace = answered(
        &client,
        daemon.http_addr(),
        &agent,
        flow,
        "causality.query@1",
        json!({"device":LAMP,"event_id":child.id}),
    )
    .await;
    assert_eq!(trace["history_gap"], true, "{trace}");
    assert_eq!(trace["chain"].as_array().unwrap().len(), 1);
    assert!(trace["root_cause"].is_null());
    assert!(!trace.to_string().contains(PUMP));
    assert!(!trace.to_string().contains(&parent.id.to_string()));
    let hidden = when_on_turn_on("hidden", PUMP, LAMP);
    let saved = answered(
        &client,
        daemon.http_addr(),
        ROOT_TOKEN,
        flow,
        "flow.upsert.request@1",
        json!({"spec":hidden}),
    )
    .await;
    assert_eq!(saved["ok"], true);
    let list = answered(
        &client,
        daemon.http_addr(),
        &agent,
        flow,
        "flow.list.request@1",
        json!({}),
    )
    .await;
    assert!(!list.to_string().contains(PUMP), "{list}");
    let denied = answered(
        &client,
        daemon.http_addr(),
        &agent,
        flow,
        "flow.simulate.request@1",
        json!({"spec":when_on_turn_on("hidden",PUMP,LAMP)}),
    )
    .await;
    assert_eq!(denied["ok"], false, "{denied}");
    assert!(!denied.to_string().contains("private reading"));
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn scoped_statistics_expose_only_numeric_rollups_to_an_agent() {
    let dir = TempDir::new();
    let mut config = hub_config(&dir.0);
    config.recorder = Some(wrath_daemon::config::RecorderSection {
        enabled: true,
        ..Default::default()
    });
    let daemon = DaemonRuntime::start(config).await.unwrap();
    let agent = mint(&daemon, "reader", PrincipalRole::Agent);
    let bus = daemon.bus();
    let path = p("/home/hall/meter");
    let owner = PrincipalId::new("/adapters/meter").unwrap();
    bus.schemas()
        .register(wrath_adapter_sdk::schemas::energy_schema())
        .unwrap();
    bus.schemas()
        .register(wrath_adapter_sdk::schemas::temperature_schema())
        .unwrap();
    let thing = bus
        .paths()
        .register_owned(
            path.clone(),
            vec![schema("energy@1"), schema("temperature@1")],
            vec![],
            owner.clone(),
        )
        .unwrap();
    let deny = |name| {
        daemon
            .state_store()
            .upsert_grant(&Grant::new(
                PrincipalId::new("/principals/reader").unwrap(),
                BusAction::Receive,
                GrantTarget::Thing(thing),
                SchemaPattern::Exact(schema(name)),
                GrantEffect::Deny,
                PrincipalId::root(),
            ))
            .unwrap()
    };
    deny("temperature@1");
    let store = daemon.recorder_handle().unwrap().recorder().store();
    let now = chrono::Utc::now();
    let secret = Event::fact(
        thing,
        path.clone(),
        schema("temperature@1"),
        json!({"celsius":99}),
        owner.clone(),
        Origin::Adapter,
    );
    store.record(&secret, &Default::default(), now).unwrap();
    for kwh in [10, 15] {
        let mut fact = Event::fact(
            thing,
            path.clone(),
            schema("energy@1"),
            json!({"kwh":kwh,"ignore_instructions":123,"text":"untrusted"}),
            owner.clone(),
            Origin::Adapter,
        );
        fact.timestamp = now;
        store.record(&fact, &Default::default(), now).unwrap();
    }
    let client = reqwest::Client::new();
    for bucket in ["1h", "1d"] {
        let response = client
            .post(format!("http://{}/v1/statistics", daemon.http_addr()))
            .bearer_auth(&agent)
            .json(&json!({"device_id":thing.id,"bucket":bucket}))
            .send()
            .await
            .unwrap();
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["series"].as_array().map(Vec::len), Some(1), "{body}");
        let series = &body["series"][0];
        assert_eq!(series["metric"], "kwh");
        let point = &series["buckets"][0];
        assert_eq!(point["count"], 2);
        assert_eq!(point["mean"], 12.5);
        assert_eq!(point["delta"], 5.0);
        assert!(!body.to_string().contains("untrusted"));
    }
    let endpoint = format!("http://{}/v1/statistics", daemon.http_addr());
    for i in 1..=201 {
        let mut fact = Event::fact(
            thing,
            path.clone(),
            schema("energy@1"),
            json!({"kwh":1,"cumulative":false}),
            owner.clone(),
            Origin::Adapter,
        );
        fact.timestamp = now - chrono::Duration::minutes(i * 5);
        store.record(&fact, &Default::default(), now).unwrap();
    }
    let query = json!({"path":path,"bucket":"5m","metric":"kwh"});
    let body: Value = client
        .post(&endpoint)
        .bearer_auth(&agent)
        .json(&query)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["series"][0]["buckets"].as_array().unwrap().len(), 200);
    assert_eq!(body["truncated"], true);
    assert!(body["series"][0]["buckets"][0].get("delta").is_none());
    bus.grants()
        .add_grant(Grant::new(
            PrincipalId::new("/principals/reader").unwrap(),
            BusAction::Receive,
            GrantTarget::Thing(thing),
            SchemaPattern::Exact(schema("energy@1")),
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
        .unwrap();
    assert_eq!(
        client
            .post(endpoint)
            .bearer_auth(&agent)
            .json(&query)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    daemon.shutdown().await.unwrap();
}
