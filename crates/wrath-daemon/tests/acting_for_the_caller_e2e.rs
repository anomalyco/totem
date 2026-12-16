//! What the routines engine does for a person, it does as that person, on a real hub.
//!
//! The owner, an admin, a family member, a guest and an assistant each walk an everyday light
//! and a protected valve through every way of changing them: on, off, a toggle, a scene and a
//! routine run by hand. Whatever they may do directly they may do through the hub's
//! conveniences, and nothing more:
//!
//! - the device hears each change from the person who asked, never from the routines engine;
//! - an assistant's change stays marked as an assistant's when the hub makes it for them;
//! - a family member's change of the valve waits for the owner's approval, listed as theirs;
//! - a guest's or an assistant's change of the valve is refused, however it is asked for;
//! - only a routine that runs on its own trigger acts with the routines engine's access, and
//!   its change of the valve still waits for a person.
//!
//! The devices are simulated by a small integration started on the running hub; everything
//! else (tokens, roles, approvals, the routines engine, the HTTP API) is the hub's own.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{EmitAction, FlowSpec, FlowUpsertRequest, SceneCaptureRequest, TransformSpec, TriggerRoute};
use wrath_adapter_state::{PrincipalRole, RoleGrants};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_acting_for_caller_01";
const HOME_PRINCIPAL: &str = "/adapters/sim-yard";
const CONFIRMED: &str = "home.confirmed@1";
const LIGHT: &str = "/yard/light";
const VALVE: &str = "/yard/valve";
/// The switch that sets off the routine on its own (outside the scene's `/yard/*`).
const BUTTON: &str = "/yard/buttons/one";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-acting-for-e2e-{}", Uuid::now_v7()));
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
    hub_config_with(dir, "")
}

fn hub_config_with(dir: &FsPath, more: &str) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-acting-for-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
definitions = []
{more}
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration")
}

/// The devices: `(path, schema, the field that says whether it is on)`.
const DEVICES: [(&str, &str, &str); 3] = [
    (LIGHT, "switch@1", "on"),
    (VALVE, "valve@1", "active"),
    (BUTTON, "switch@1", "on"),
];

/// A change a device heard: who sent it, and whether it was marked as an assistant's.
#[derive(Debug, Clone)]
struct Heard {
    path: String,
    emitter: String,
    llm_derived: bool,
}

/// A yard with an everyday light and a protected valve. Each device applies every request it
/// hears, reports its new state and records who asked.
struct SimYard {
    manifest: AdapterManifest,
    heard: Arc<Mutex<Vec<Heard>>>,
    ready_tx: watch::Sender<bool>,
}

impl SimYard {
    fn new() -> (Arc<Self>, watch::Receiver<bool>) {
        let me = PrincipalId::new(HOME_PRINCIPAL).unwrap();
        let own = GrantTarget::PathGlob(PathGlob::new("/yard/**").unwrap());
        let bus_grants = [BusAction::Receive, BusAction::Emit]
            .into_iter()
            .map(|action| {
                Grant::new(me.clone(), action, own.clone(), SchemaPattern::Any, GrantEffect::Allow, PrincipalId::root())
            })
            .collect();
        let names = vec![schema("switch@1"), schema("valve@1")];
        let manifest = AdapterManifest {
            name: "sim-yard".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/yard"),
            is_policy_adapter: false,
            schemas_emitted: names.iter().cloned().chain([schema(CONFIRMED)]).collect(),
            schemas_accepted: names,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        let (ready_tx, ready_rx) = watch::channel(false);
        let yard = Self { manifest, heard: Arc::new(Mutex::new(Vec::new())), ready_tx };
        (Arc::new(yard), ready_rx)
    }

    fn heard_at(&self, path: &str) -> Vec<Heard> {
        self.heard.lock().unwrap().iter().filter(|heard| heard.path == path).cloned().collect()
    }

    fn count(&self, path: &str) -> usize {
        self.heard_at(path).len()
    }

    fn last(&self, path: &str) -> Heard {
        self.heard_at(path).pop().unwrap_or_else(|| panic!("{path} heard nothing"))
    }
}

#[async_trait]
impl Adapter for SimYard {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        let mut subs = Vec::new();
        for (path, name, key) in DEVICES {
            let thing = ctx.register_thing(p(path), vec![schema(name)], vec![schema(name)])?;
            // The button reports only once it is pressed, so the routine it sets off waits for that.
            if path != BUTTON {
                ctx.emit(Event::fact(thing, p(path), schema(name), json!({ key: false }), ctx.principal().clone(), Origin::Adapter))?;
            }
            let sub = ctx.subscribe(
                RouteFilter::new(GrantTarget::ExactPath(p(path)), SchemaPattern::Exact(schema(name))).with_retained(false),
                DeliveryClass::Reliable { capacity: 64 },
            );
            subs.push((thing, path, name, key, sub));
        }
        let _ = self.ready_tx.send(true);
        let mut tasks = Vec::new();
        for (thing, path, name, key, sub) in subs {
            let ctx = ctx.clone();
            let heard = Arc::clone(&self.heard);
            let mut stop = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        delivery = sub.recv() => {
                            let Some(delivery) = delivery else { break };
                            let request = delivery.event;
                            if matches!(request.kind, EventKind::Request { .. }) {
                                heard.lock().unwrap().push(Heard {
                                    path: path.to_string(),
                                    emitter: request.emitter.as_str().to_string(),
                                    llm_derived: request.provenance().llm_derived,
                                });
                                if let Some(on) = request.payload.get(key).and_then(Value::as_bool) {
                                    let _ = ctx.emit(Event::fact(thing, p(path), schema(name), json!({ key: on }), ctx.principal().clone(), Origin::Adapter));
                                }
                                let _ = ctx.emit(Event::response_to(&request, schema(CONFIRMED), json!({ "applied": true }), ctx.principal().clone(), Origin::Adapter));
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

async fn start_yard(daemon: &RunningDaemon) -> Arc<SimYard> {
    let bus = daemon.bus();
    for descriptor in [
        wrath_adapter_sdk::schemas::valve_schema(),
        wrath_adapter_sdk::schemas::switch_schema(),
        Schema::new(schema(CONFIRMED), json!({ "type": "object" })),
    ] {
        let _ = bus.schemas().register(descriptor);
    }
    let (yard, mut ready) = SimYard::new();
    daemon.start_adapter(Arc::clone(&yard) as Arc<dyn Adapter>).expect("the yard's integration starts");
    while !*ready.borrow() {
        ready.changed().await.expect("the yard starts");
    }
    yard
}

fn mint(daemon: &RunningDaemon, name: &str, role: PrincipalRole) -> String {
    daemon
        .state_store()
        .mint_principal(PrincipalId::new(format!("/principals/{name}")).unwrap(), role, name)
        .expect("token minted")
        .bearer_token
}

/// `POST /v1/requests`; returns the outcome's kind (`response`, `rejection`, or the HTTP
/// status when the hub refused before sending) and the body.
async fn request(client: &reqwest::Client, addr: SocketAddr, token: &str, path: &str, schema_name: &str, payload: Value) -> (String, Value) {
    let response = client
        .post(format!("http://{addr}/v1/requests"))
        .bearer_auth(token)
        .json(&json!({ "path": path, "schema": schema_name, "payload": payload, "deadline_ms": 15_000 }))
        .send()
        .await
        .expect("POST /v1/requests");
    let status = response.status();
    let body: Value = response.json().await.expect("JSON body");
    let kind = body
        .pointer("/outcome/kind/type")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("http {}", status.as_u16()));
    (kind, body)
}

fn answer_of(body: &Value) -> Value {
    body.pointer("/outcome/payload").cloned().unwrap_or(Value::Null)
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

/// Waits for the approval of a change to `path`, and returns it.
async fn waiting_approval(client: &reqwest::Client, addr: SocketAddr, path: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(found) = approvals(client, addr).await.into_iter().find(|approval| approval["device_path"] == json!(path)) {
            return found;
        }
        assert!(Instant::now() < deadline, "no approval for {path} was ever listed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn allow(client: &reqwest::Client, addr: SocketAddr, approval: &Value) {
    let status = client
        .post(format!("http://{addr}/v1/approvals/{}", approval["id"].as_str().expect("approval id")))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({
            "correlation_id": approval["correlation_id"],
            "payload_hash": approval["payload_hash"],
            "expires_at": approval["expires_at"],
            "approved": true,
        }))
        .send()
        .await
        .expect("POST /v1/approvals/{id}")
        .status();
    assert!(status.is_success(), "the owner allows it: {status}");
}

/// Runs `change` for a family member: it waits for the owner's approval, listed as the
/// member's own, reaches the valve only once the owner allows it, and returns its answer.
async fn family_waits<F>(client: &reqwest::Client, addr: SocketAddr, yard: &SimYard, family_id: &str, what: &str, change: F) -> (String, Value)
where
    F: std::future::Future<Output = (String, Value)> + Send + 'static,
{
    let before = yard.count(VALVE);
    let held = tokio::spawn(change);
    let approval = waiting_approval(client, addr, VALVE).await;
    assert_eq!(approval["principal"], json!(family_id), "{what}: the approval is the member's: {approval}");
    assert_eq!(yard.count(VALVE), before, "{what}: the valve moved before anyone allowed it");
    allow(client, addr, &approval).await;
    let outcome = held.await.expect("the change finishes");
    // A scene answers at once that the valve waits for approval; the valve hears it once it
    // is allowed, which may be just after the scene answered.
    tokio::time::timeout(Duration::from_secs(10), async {
        while yard.count(VALVE) == before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: the valve never heard the allowed change"));
    assert_eq!(yard.count(VALVE), before + 1, "{what}: the valve heard it once it was allowed");
    assert_eq!(yard.last(VALVE).emitter, family_id, "{what}: the valve heard it from the member");
    outcome
}

/// Who walks, with the principal the hub knows them by.
struct Person {
    who: &'static str,
    role: Option<PrincipalRole>,
    id: String,
    token: String,
}

impl Person {
    /// Acts on the valve straight through (the owner and admins).
    fn trusted(&self) -> bool {
        matches!(self.role, None | Some(PrincipalRole::Admin))
    }

    fn marked(&self) -> bool {
        self.role == Some(PrincipalRole::Agent)
    }
}

fn save_routine() -> Value {
    let spec = FlowSpec {
        id: "yard-on".to_string(),
        name: Some("Yard on".to_string()),
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p(BUTTON)),
            SchemaPattern::Exact(schema("switch@1")),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![
            EmitAction::EmitRequest {
                target_path: p(LIGHT),
                schema: schema("switch@1"),
                deadline_ms: 15_000,
                payload_override: Some(json!({ "on": true })),
                idempotency_key_template: None,
            },
            EmitAction::EmitRequest {
                target_path: p(VALVE),
                schema: schema("valve@1"),
                deadline_ms: 15_000,
                payload_override: Some(json!({ "active": true })),
                idempotency_key_template: None,
            },
        ],
    };
    serde_json::to_value(FlowUpsertRequest { spec }).unwrap()
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_role_changes_through_the_hub_exactly_what_it_may_change_directly() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let yard = start_yard(&daemon).await;

    let mut people = vec![Person { who: "owner", role: None, id: PrincipalId::root().as_str().to_string(), token: ROOT_TOKEN.to_string() }];
    for (who, role) in [("admin", PrincipalRole::Admin), ("family", PrincipalRole::Family), ("guest", PrincipalRole::Guest), ("assistant", PrincipalRole::Agent)] {
        people.push(Person { who, role: Some(role), id: format!("/principals/{who}"), token: mint(&daemon, who, role) });
    }

    // The owner keeps a scene of the light and the valve both on, and a routine that turns
    // them both on.
    for (path, name, key) in [(LIGHT, "switch@1", "on"), (VALVE, "valve@1", "active")] {
        let (outcome, body) = request(&client, addr, ROOT_TOKEN, path, name, json!({ key: true })).await;
        assert_eq!(outcome, "response", "{body}");
    }
    let (outcome, body) = request(
        &client,
        addr,
        ROOT_TOKEN,
        "/adapters/flow",
        "scene.capture.request@1",
        serde_json::to_value(SceneCaptureRequest {
            id: "yard".to_string(),
            name: "Yard".to_string(),
            target: Some(GrantTarget::PathGlob(PathGlob::new("/yard/*").unwrap())),
            schemas: Some(vec![SchemaPattern::Exact(schema("switch@1")), SchemaPattern::Exact(schema("valve@1"))]),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(outcome, "response", "{body}");
    assert_eq!(answer_of(&body)["ok"], json!(true), "{body}");
    let (outcome, body) = request(&client, addr, ROOT_TOKEN, "/adapters/flow", "flow.upsert.request@1", save_routine()).await;
    assert_eq!(outcome, "response", "{body}");
    assert_eq!(answer_of(&body)["ok"], json!(true), "{body}");

    for person in &people {
        let who = person.who;
        let token = person.token.as_str();

        // The everyday light: on, off and a toggle, each heard from the person, with their mark.
        for (how, path, name, payload) in [
            ("on", LIGHT, "switch@1", json!({ "on": true })),
            ("off", LIGHT, "switch@1", json!({ "on": false })),
            ("toggle", "/adapters/flow", "device.toggle.request@1", json!({ "path": LIGHT })),
        ] {
            let before = yard.count(LIGHT);
            let (outcome, body) = request(&client, addr, token, path, name, payload).await;
            assert_eq!(outcome, "response", "{who} {how} the light: {body}");
            if how == "toggle" {
                assert_eq!(answer_of(&body), json!({ "ok": true, "path": LIGHT, "on": true }), "{who} toggles the light");
            }
            assert_eq!(yard.count(LIGHT), before + 1, "{who} {how} the light");
            let heard = yard.last(LIGHT);
            assert_eq!(heard.emitter, person.id, "{who} {how} the light: the light heard it from them");
            assert_eq!(heard.llm_derived, person.marked(), "{who} {how} the light: the mark is theirs");
        }

        // The protected valve, directly and through a toggle.
        for (how, path, name, payload) in [
            ("off", VALVE, "valve@1", json!({ "active": false })),
            ("toggle", "/adapters/flow", "device.toggle.request@1", json!({ "path": VALVE })),
        ] {
            let before = yard.count(VALVE);
            if person.trusted() {
                let (outcome, body) = request(&client, addr, token, path, name, payload).await;
                assert_eq!(outcome, "response", "{who} {how} the valve: {body}");
                assert_eq!(yard.count(VALVE), before + 1, "{who} {how} the valve");
                assert_eq!(yard.last(VALVE).emitter, person.id, "{who} {how} the valve");
            } else if person.role == Some(PrincipalRole::Family) {
                let (client2, token2) = (client.clone(), token.to_string());
                let (outcome, body) = family_waits(&client, addr, &yard, &person.id, &format!("family {how} the valve"), async move {
                    request(&client2, addr, &token2, path, name, payload).await
                })
                .await;
                assert_eq!(outcome, "response", "family {how} the valve: {body}");
            } else {
                let (outcome, body) = request(&client, addr, token, path, name, payload).await;
                let refused = outcome == "http 403" || answer_of(&body)["ok"] == json!(false);
                assert!(refused, "{who} {how} the valve was not refused: {outcome} {body}");
                if how == "toggle" {
                    assert_eq!(answer_of(&body)["code"], json!("not_allowed"), "{who} toggles the valve: {body}");
                }
                assert_eq!(yard.count(VALVE), before, "{who} {how} moved the valve");
            }
            assert!(approvals(&client, addr).await.is_empty(), "{who} {how} the valve left an approval waiting");
        }
        // Back to off, by the owner, for the next person.
        for (path, name, key) in [(LIGHT, "switch@1", "on"), (VALVE, "valve@1", "active")] {
            let (outcome, body) = request(&client, addr, ROOT_TOKEN, path, name, json!({ key: false })).await;
            assert_eq!(outcome, "response", "{body}");
        }

        // The scene: each of its changes is the person's own.
        let (light_before, valve_before) = (yard.count(LIGHT), yard.count(VALVE));
        let activate = json!({ "id": "yard" });
        match person.role {
            None | Some(PrincipalRole::Admin) => {
                let (outcome, body) = request(&client, addr, token, "/adapters/flow", "scene.activate.request@1", activate).await;
                assert_eq!(outcome, "response", "{who} activates the scene: {body}");
                assert_eq!(answer_of(&body)["confirmed"], json!(2), "{who} activates the scene: {body}");
            }
            Some(PrincipalRole::Family) => {
                let (client2, token2) = (client.clone(), token.to_string());
                let (outcome, body) = family_waits(&client, addr, &yard, &person.id, "family activates the scene", async move {
                    request(&client2, addr, &token2, "/adapters/flow", "scene.activate.request@1", activate).await
                })
                .await;
                assert_eq!(outcome, "response", "{body}");
                let answer = answer_of(&body);
                assert_eq!(answer["confirmed"], json!(1), "family activates the scene: {body}");
                assert_eq!(answer["waiting_approval"], json!(1), "the valve waits for approval: {body}");
                assert_eq!(answer["waiting_approval_paths"], json!([VALVE]), "{body}");
            }
            Some(PrincipalRole::Agent) => {
                let (outcome, body) = request(&client, addr, token, "/adapters/flow", "scene.activate.request@1", activate).await;
                assert_eq!(outcome, "response", "the assistant activates the scene: {body}");
                let answer = answer_of(&body);
                assert_eq!((answer["confirmed"].clone(), answer["rejected"].clone()), (json!(1), json!(1)), "the assistant's scene: {body}");
                assert_eq!(answer["refused_paths"], json!([VALVE]), "{body}");
                assert_eq!(yard.count(VALVE), valve_before, "the assistant's scene moved the valve");
            }
            Some(PrincipalRole::Guest) => {
                let (outcome, body) = request(&client, addr, token, "/adapters/flow", "scene.activate.request@1", activate).await;
                assert_eq!(outcome, "http 403", "a guest activates a scene: {body}");
            }
        }
        if person.role != Some(PrincipalRole::Guest) {
            assert_eq!(yard.count(LIGHT), light_before + 1, "{who}'s scene turned the light on");
            let heard = yard.last(LIGHT);
            assert_eq!(heard.emitter, person.id, "{who}'s scene: the light heard it from them");
            assert_eq!(heard.llm_derived, person.marked(), "{who}'s scene: the mark is theirs");
        }
        if person.trusted() {
            assert_eq!(yard.last(VALVE).emitter, person.id, "{who}'s scene: the valve heard it from them");
        }
        assert!(approvals(&client, addr).await.is_empty(), "{who}'s scene left an approval waiting");

        // A routine run by hand: only the owner and admins may, and its changes are theirs.
        let (light_before, valve_before) = (yard.count(LIGHT), yard.count(VALVE));
        let (outcome, body) = request(&client, addr, token, "/adapters/flow", "flow.run.request@1", json!({ "id": "yard-on", "check_conditions": false })).await;
        if person.trusted() {
            assert_eq!(outcome, "response", "{who} runs the routine: {body}");
            assert_eq!(answer_of(&body)["ran"], json!(true), "{who} runs the routine: {body}");
            wait_for(&format!("{who}'s routine never reached both devices"), || {
                yard.count(LIGHT) > light_before && yard.count(VALVE) > valve_before
            })
            .await;
            assert_eq!(yard.last(LIGHT).emitter, person.id, "{who}'s routine: the light heard it from them");
            assert_eq!(yard.last(VALVE).emitter, person.id, "{who}'s routine: the valve heard it from them");
        } else {
            let refused = outcome == "http 403" || answer_of(&body)["ok"] == json!(false);
            assert!(refused, "{who} ran the routine by hand: {outcome} {body}");
            assert_eq!((yard.count(LIGHT), yard.count(VALVE)), (light_before, valve_before), "{who}'s refused run changed something");
        }
        assert!(approvals(&client, addr).await.is_empty(), "{who}'s run left an approval waiting");
        for (path, name, key) in [(LIGHT, "switch@1", "on"), (VALVE, "valve@1", "active")] {
            let (outcome, body) = request(&client, addr, ROOT_TOKEN, path, name, json!({ key: false })).await;
            assert_eq!(outcome, "response", "{body}");
        }
    }

    // A routine that runs on its own trigger acts with the routines engine's access: the light
    // hears it from the routines engine, and the valve waits for a person.
    let (light_before, valve_before) = (yard.count(LIGHT), yard.count(VALVE));
    let (outcome, body) = request(&client, addr, ROOT_TOKEN, BUTTON, "switch@1", json!({ "on": true })).await;
    assert_eq!(outcome, "response", "{body}");
    wait_for("the triggered routine never turned the light on", || yard.count(LIGHT) > light_before).await;
    assert_eq!(yard.last(LIGHT).emitter, "/adapters/flow", "a triggered routine acts as the routines engine");
    let approval = waiting_approval(&client, addr, VALVE).await;
    assert_eq!(approval["principal"], json!("/adapters/flow"), "{approval}");
    assert_eq!(yard.count(VALVE), valve_before, "the triggered routine opened the valve on its own");
    allow(&client, addr, &approval).await;
    wait_for("the allowed routine never opened the valve", || yard.count(VALVE) > valve_before).await;

    daemon.shutdown().await.expect("the hub stops");
}

/// What a guest's grants say about the routines engine, for every message it answers or sends:
/// a guest asks it for a toggle and hears that answer, and nothing else; an older guest token's
/// blanket refusals are dropped for these when the hub starts.
#[test]
fn a_guest_asks_the_routines_engine_for_a_toggle_and_nothing_else() {
    use chrono::Utc;
    use wrath_core::{GrantCheck, GrantDecision, GrantTable, Provenance};

    let guest = PrincipalId::new("/principals/visitor").unwrap();
    let grants = GrantTable::new();
    for grant in PrincipalRole::Guest.default_grants(&guest) {
        assert!(!PrincipalRole::Guest.retired_grant(&grant), "a guest's own grant is retired: {grant:?}");
        grants.add_grant(grant).unwrap();
    }
    let engine = p("/adapters/flow");
    let decide = |action: BusAction, schema: &Schema| {
        grants.evaluate(&GrantCheck {
            principal: &guest,
            subscriber_class: SubscriberClass::Standard,
            action,
            thing_id: wrath_core::ThingId::mint(),
            path: &engine,
            schema: &schema.name,
            schema_ephemeral: schema.ephemeral,
            schema_safety: schema.safety,
            thing_mounted_at: Some(Utc::now() - chrono::Duration::days(1)),
            provenance: Provenance::from_origin(Origin::Human),
            hop_count: 4,
            now: Utc::now(),
        })
    };
    for schema in wrath_adapter_flow::flow_management_schemas() {
        let name = schema.name.as_str();
        let heard = matches!(decide(BusAction::Receive, &schema), GrantDecision::Allow { .. });
        let asked = matches!(decide(BusAction::Request, &schema), GrantDecision::Allow { .. });
        assert_eq!(heard, name.starts_with("device.toggle."), "a guest hears {name}: {heard}");
        assert_eq!(asked, name == "device.toggle.request@1", "a guest asks for {name}: {asked}");
    }

    // The blanket refusals an older hub gave guests are retired, so their toggles work too.
    for (action, target) in [(BusAction::Request, "/adapters/**"), (BusAction::Receive, "/adapters/flow/**")] {
        let old = Grant::new(
            guest.clone(),
            action,
            GrantTarget::PathGlob(PathGlob::new(target).unwrap()),
            SchemaPattern::Any,
            GrantEffect::Deny,
            PrincipalId::root(),
        );
        assert!(PrincipalRole::Guest.retired_grant(&old), "{action:?} {target}");
    }
}

/// "All the yard lights": a group in the hub that passes a change on to each of its lights.
const YARD_LIGHTS: &str = r#"
[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.groups]]
path = "/helpers/yard-lights"
name = "Yard lights"
kind = "switch"

[[helpers.groups.members]]
path = "/yard/light"
state_schema = "switch@1"

[[helpers.groups.members]]
path = "/yard/buttons/one"
state_schema = "switch@1"
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_passes_a_change_on_as_the_one_who_made_it() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config_with(&dir.0, YARD_LIGHTS)).await.expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let yard = start_yard(&daemon).await;
    let assistant = mint(&daemon, "assistant", PrincipalRole::Agent);
    let guest = mint(&daemon, "guest", PrincipalRole::Guest);

    for (who, id, token, marked) in [
        ("assistant", "/principals/assistant", assistant.as_str(), true),
        ("guest", "/principals/guest", guest.as_str(), false),
        ("owner", PrincipalId::root().as_str(), ROOT_TOKEN, false),
    ] {
        let before = (yard.count(LIGHT), yard.count(BUTTON));
        let (outcome, body) = request(&client, addr, token, "/helpers/yard-lights", "switch@1", json!({ "on": false })).await;
        assert_eq!(outcome, "response", "{who} turns the yard lights off: {body}");
        assert_eq!((yard.count(LIGHT), yard.count(BUTTON)), (before.0 + 1, before.1 + 1), "{who}: {body}");
        for path in [LIGHT, BUTTON] {
            let heard = yard.last(path);
            assert_eq!(heard.emitter, id, "{who}: {path} heard the group's change from them");
            assert_eq!(heard.llm_derived, marked, "{who}: {path} the mark is theirs");
        }
    }
    daemon.shutdown().await.expect("the hub stops");
}
