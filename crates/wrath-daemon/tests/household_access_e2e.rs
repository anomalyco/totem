//! Who may act on which device, on a real hub: the promise in `docs/security.md`, walked as a
//! matrix of every role against every protected kind of device.
//!
//! - The owner and admins act on locks, garage doors, covers, valves and the alarm directly,
//!   including devices that appeared after their token (the clients confirm first).
//! - A family member's request waits for the owner's approval: it is listed
//!   by `GET /v1/approvals` (what `wrath approvals` and the app read), the family member's own
//!   token cannot allow it, and nothing reaches the device until the owner (or an admin) does.
//! - Guests and assistants are refused. An assistant still controls everyday devices, at most
//!   30 actions a minute.
//! - All of it still holds after a restart, when the hub has pinned each person's access to the
//!   devices they could already use.
//! - A revoked token stops working on an event stream it already has open.
//!
//! The devices are simulated by a small integration started on the running hub; everything
//! else (tokens, roles, approvals, the HTTP API) is the hub's own.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{EmitAction, FlowSpec, FlowUpsertRequest, TransformSpec, TriggerRoute};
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

const ROOT_TOKEN: &str = "wrath_e2e_root_token_household_access_0123";
const HOME_PRINCIPAL: &str = "/adapters/sim-home";
const CONFIRMED: &str = "home.confirmed@1";
const LIGHT: &str = "/home/hall/light";

/// The protected kinds, each with the schema its real integration accepts.
const PROTECTED: [(&str, &str, &str); 14] = [
    ("lock", "/home/entry/front-door", "lock@1"),
    ("garage door", "/home/garage/garage-door", "cover@1"),
    ("cover", "/home/living/shutter", "cover@1"),
    ("valve", "/home/yard/valve", "valve@1"),
    // The alarm's own request schema, whose family is `alarm.control`, not `alarm`.
    ("alarm", "/home/security/panel", "alarm.control@1"),
    // The kinds other integrations report them as, each a schema no role's rule named by its
    // family alone: a HomeKit or Tuya blind is `blind@1` (an everyday schema, not Critical),
    // HomeKit doors, windows and garage doors, MQTT's commands, and so on. Each is still a lock,
    // garage door, cover, valve or the alarm (`docs/security.md`).
    ("blind", "/home/bedroom/blinds", "blind@1"),
    ("door", "/home/hall/door", "door@1"),
    ("window", "/home/hall/window", "window@1"),
    ("garage door (HomeKit)", "/home/garage/homekit-door", "garage_door@1"),
    ("lock (MQTT)", "/home/entry/mqtt-lock", "lock.command.request@1"),
    ("cover (MQTT)", "/home/living/mqtt-cover", "cover.command.request@1"),
    ("valve (request)", "/home/yard/valve-2", "valve.request@1"),
    ("irrigation", "/home/yard/sprinkler", "irrigation.control@1"),
    ("alarm (HomeKit)", "/home/security/homekit", "security_system@1"),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-access-e2e-{}", Uuid::now_v7()));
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
bus_id = "wrath-access-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []

[recorder]
enabled = true
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration")
}

fn things() -> Vec<(&'static str, &'static str)> {
    let mut things: Vec<_> = PROTECTED.iter().map(|(_, path, name)| (*path, *name)).collect();
    things.push((LIGHT, "switch@1"));
    things
}

/// A simulated home: one device of each protected kind and an everyday light. Each device
/// answers every request it receives, and records it.
struct SimHome {
    manifest: AdapterManifest,
    received: Arc<Mutex<Vec<Event>>>,
    ready_tx: watch::Sender<bool>,
}

impl SimHome {
    fn new() -> (Arc<Self>, watch::Receiver<bool>) {
        let me = PrincipalId::new(HOME_PRINCIPAL).unwrap();
        let own = GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap());
        let mut bus_grants = Vec::new();
        for action in [BusAction::Receive, BusAction::Emit] {
            bus_grants.push(Grant::new(
                me.clone(),
                action,
                own.clone(),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        let mut names: Vec<SchemaName> = things().iter().map(|(_, name)| schema(name)).collect();
        names.dedup();
        let manifest = AdapterManifest {
            name: "sim-home".to_string(),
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
                ready_tx,
            }),
            ready_rx,
        )
    }

    fn received_at(&self, path: &str) -> usize {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.path.as_str() == path)
            .count()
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
            subs.push(ctx.subscribe(
                RouteFilter::new(
                    GrantTarget::ExactPath(p(path)),
                    SchemaPattern::Exact(schema(name)),
                )
                .with_retained(false),
                DeliveryClass::Reliable { capacity: 64 },
            ));
        }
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

/// Registers the real schemas of each kind and starts the simulated home.
async fn start_home(daemon: &RunningDaemon) -> Arc<SimHome> {
    let bus = daemon.bus();
    for descriptor in [
        wrath_adapter_sdk::schemas::lock_schema(),
        wrath_adapter_sdk::schemas::cover_schema(),
        wrath_adapter_sdk::schemas::valve_schema(),
        wrath_adapter_alarm::schemas::alarm_control_schema(),
        wrath_adapter_sdk::schemas::blind_schema(),
        wrath_adapter_sdk::schemas::switch_schema(),
        Schema::new(schema(CONFIRMED), json!({ "type": "object" })),
    ] {
        // Some are already known to the hub; the hub's own descriptor is the real one.
        let _ = bus.schemas().register(descriptor);
    }
    // The rest as everyday schemas: nothing about them is Critical, only the kind of device.
    for (_, _, name) in PROTECTED {
        let _ = bus.schemas().register(Schema::new(schema(name), json!({ "type": "object" })));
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

fn mint(daemon: &RunningDaemon, name: &str, role: PrincipalRole) -> String {
    daemon
        .state_store()
        .mint_principal(
            PrincipalId::new(format!("/principals/{name}")).unwrap(),
            role,
            name,
        )
        .expect("token minted")
        .bearer_token
}

/// `POST /v1/requests`; returns the outcome's kind (`response` or `rejection`) and body.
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
        .json(&json!({
            "path": path,
            "schema": schema_name,
            "payload": payload,
            "deadline_ms": 15_000,
        }))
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

/// A refused change is a 403 in the error envelope, in plain words.
fn assert_refused(outcome: &str, body: &Value, what: &str) {
    assert_eq!(outcome, "http 403 Forbidden", "{what}: {body}");
    assert_eq!(
        body.pointer("/error/code").and_then(Value::as_str),
        Some("not_allowed"),
        "{what}: {body}"
    );
}

fn payload_for(name: &str) -> Value {
    match name {
        "lock@1" => json!({ "locked": false }),
        "cover@1" => json!({ "position": 1.0 }),
        "blind@1" => json!({ "position": 0.3 }),
        "valve@1" => json!({ "on": true }),
        "alarm.control@1" => json!({ "action": "disarm" }),
        _ => json!({ "on": true }),
    }
}

async fn approvals(client: &reqwest::Client, addr: SocketAddr, token: &str) -> Vec<Value> {
    let body: Value = client
        .get(format!("http://{addr}/v1/approvals"))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /v1/approvals")
        .json()
        .await
        .expect("approvals JSON");
    body["approvals"].as_array().cloned().unwrap_or_default()
}

/// Waits until an approval for `path` is listed for `token`, and returns it.
async fn waiting_approval(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    path: &str,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(found) = approvals(client, addr, token)
            .await
            .into_iter()
            .find(|approval| approval["device_path"] == json!(path))
        {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "no approval for {path} was ever listed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn answer(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    approval: &Value,
    approved: bool,
) -> reqwest::StatusCode {
    client
        .post(format!(
            "http://{addr}/v1/approvals/{}",
            approval["id"].as_str().expect("approval id")
        ))
        .bearer_auth(token)
        .json(&json!({
            "correlation_id": approval["correlation_id"],
            "payload_hash": approval["payload_hash"],
            "expires_at": approval["expires_at"],
            "approved": approved,
        }))
        .send()
        .await
        .expect("POST /v1/approvals/{id}")
        .status()
}

/// A family member's request on `path` waits, cannot be allowed by the member's own token,
/// reaches the device only once `approver` allows it, and never when they deny it.
#[allow(clippy::too_many_arguments)]
async fn family_waits_for_approval(
    client: &reqwest::Client,
    addr: SocketAddr,
    home: &SimHome,
    family: &str,
    other_family: &str,
    approver: &str,
    kind: &str,
    path: &str,
    name: &str,
) {
    let before = home.received_at(path);
    let held = {
        let client = client.clone();
        let (family, path, name) = (family.to_string(), path.to_string(), name.to_string());
        tokio::spawn(async move {
            request(&client, addr, &family, &path, &name, payload_for(&name)).await
        })
    };
    let approval = waiting_approval(client, addr, ROOT_TOKEN, path).await;
    assert_eq!(
        home.received_at(path),
        before,
        "the {kind} moved before anyone approved"
    );
    // The member sees their own request waiting, and cannot allow it.
    let own = waiting_approval(client, addr, family, path).await;
    assert_eq!(own["id"], approval["id"]);
    let refused = answer(client, addr, family, &approval, true).await;
    assert!(
        refused.is_client_error(),
        "a family token allowed its own {kind} request: {refused}"
    );
    // Nor can another member: approvals are the owner's.
    let refused = answer(client, addr, other_family, &approval, true).await;
    assert!(
        refused.is_client_error(),
        "another family token allowed a member's {kind} request: {refused}"
    );
    assert_eq!(home.received_at(path), before);

    assert!(answer(client, addr, approver, &approval, true).await.is_success());
    let (outcome, body) = held.await.expect("the request finishes");
    assert_eq!(outcome, "response", "{kind} after approval: {body}");
    assert_eq!(home.received_at(path), before + 1, "the {kind} got the request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_role_against_every_protected_device_on_a_real_hub() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0))
        .await
        .expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();

    // An admin whose token is older than every device: devices it never saw must not shut it out.
    let admin = mint(&daemon, "admin", PrincipalRole::Admin);
    let home = start_home(&daemon).await;
    let family = mint(&daemon, "family", PrincipalRole::Family);
    let sibling = mint(&daemon, "sibling", PrincipalRole::Family);
    let guest = mint(&daemon, "guest", PrincipalRole::Guest);
    let agent = mint(&daemon, "agent", PrincipalRole::Agent);

    for (kind, path, name) in PROTECTED {
        // The owner and admins: straight through.
        for (who, token) in [("owner", ROOT_TOKEN), ("admin", admin.as_str())] {
            let before = home.received_at(path);
            let (outcome, body) =
                request(&client, addr, token, path, name, payload_for(name)).await;
            assert_eq!(outcome, "response", "{who} on the {kind}: {body}");
            assert_eq!(home.received_at(path), before + 1, "{who} on the {kind}");
        }
        // Guests and assistants: refused, nothing reaches the device, nothing waits.
        for (who, token) in [("guest", guest.as_str()), ("agent", agent.as_str())] {
            let before = home.received_at(path);
            let (outcome, body) =
                request(&client, addr, token, path, name, payload_for(name)).await;
            assert_refused(&outcome, &body, &format!("{who} on the {kind}"));
            assert_eq!(home.received_at(path), before, "{who} moved the {kind}");
        }
        assert!(approvals(&client, addr, ROOT_TOKEN).await.is_empty());
        // Family: waits for the owner.
        family_waits_for_approval(&client, addr, &home, &family, &sibling, ROOT_TOKEN, kind, path, name)
            .await;
    }

    // An admin may answer a family member's approval too.
    let (_, alarm, alarm_schema) = PROTECTED[4];
    family_waits_for_approval(&client, addr, &home, &family, &sibling, &admin, "alarm", alarm, alarm_schema)
        .await;

    // A denied request never reaches the device.
    let (_, lock, lock_schema) = PROTECTED[0];
    let before = home.received_at(lock);
    let held = {
        let client = client.clone();
        let family = family.clone();
        tokio::spawn(async move {
            request(&client, addr, &family, lock, lock_schema, payload_for(lock_schema)).await
        })
    };
    let approval = waiting_approval(&client, addr, ROOT_TOKEN, lock).await;
    assert!(answer(&client, addr, ROOT_TOKEN, &approval, false).await.is_success());
    let (outcome, body) = held.await.unwrap();
    assert_refused(&outcome, &body, "a denied approval");
    assert_eq!(home.received_at(lock), before);

    // A routine's unlock waits for a person too.
    let unlock = FlowSpec {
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
            target_path: p(lock),
            schema: schema(lock_schema),
            deadline_ms: 15_000,
            payload_override: Some(payload_for(lock_schema)),
            idempotency_key_template: None,
        }],
    };
    let (outcome, body) = request(
        &client,
        addr,
        ROOT_TOKEN,
        "/adapters/flow",
        "flow.upsert.request@1",
        serde_json::to_value(FlowUpsertRequest { spec: unlock }).unwrap(),
    )
    .await;
    assert_eq!(outcome, "response", "{body}");
    let (outcome, body) = request(
        &client,
        addr,
        ROOT_TOKEN,
        "/adapters/flow",
        "flow.run.request@1",
        json!({ "id": "unlock-front-door", "check_conditions": false }),
    )
    .await;
    assert_eq!(outcome, "response", "{body}");
    // Run by hand, a routine acts for the one who ran it (decision 0008): the owner's run
    // unlocks as the owner would, with nothing to approve. A routine that runs on its own
    // trigger still waits for a person (`acting_for_the_caller_e2e.rs`). `before` is what the
    // lock had heard before the run.
    let deadline = Instant::now() + Duration::from_secs(10);
    while home.received_at(lock) == before {
        assert!(Instant::now() < deadline, "the owner's run never unlocked");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(approvals(&client, addr, ROOT_TOKEN).await.is_empty(), "the owner's run waited for an approval");

    // An assistant controls everyday devices, at most 30 actions a minute.
    for attempt in 1..=30 {
        let (outcome, body) =
            request(&client, addr, &agent, LIGHT, "switch@1", json!({ "on": true })).await;
        assert_eq!(outcome, "response", "assistant action {attempt}: {body}");
    }
    let (outcome, body) =
        request(&client, addr, &agent, LIGHT, "switch@1", json!({ "on": true })).await;
    assert_eq!(outcome, "rejection", "the 31st action in a minute: {body}");
    assert_eq!(
        body.pointer("/outcome/kind/reason/code").and_then(Value::as_str),
        Some("rate_limited"),
        "{body}"
    );

    daemon.sync_state().expect("state saved");
    daemon.shutdown().await.expect("the hub stops");

    // ---- After a restart every person's access is pinned to the devices they could use.
    let daemon = DaemonRuntime::start(hub_config(&dir.0))
        .await
        .expect("the hub starts again");
    let addr = daemon.http_addr();
    let home = start_home(&daemon).await;
    for (kind, path, name) in PROTECTED {
        let before = home.received_at(path);
        let (outcome, body) = request(&client, addr, &guest, path, name, payload_for(name)).await;
        assert_refused(&outcome, &body, &format!("guest on the {kind} after a restart"));
        assert_eq!(home.received_at(path), before);
        family_waits_for_approval(&client, addr, &home, &family, &sibling, ROOT_TOKEN, kind, path, name)
            .await;
    }
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_token_stops_an_event_stream_it_already_has_open() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0))
        .await
        .expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let _home = start_home(&daemon).await;
    let family = mint(&daemon, "leaving", PrincipalRole::Family);

    let mut stream = client
        .get(format!("http://{addr}/v1/events"))
        .bearer_auth(&family)
        .send()
        .await
        .expect("GET /v1/events");
    assert!(stream.status().is_success());

    daemon
        .state_store()
        .revoke_principal(&PrincipalId::new("/principals/leaving").unwrap())
        .expect("revoked");

    // The open stream ends (after saying why) within a bounded time, without anyone reading it.
    let mut seen = String::new();
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(chunk) = stream.chunk().await.expect("stream readable") {
            seen.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await;
    assert!(ended.is_ok(), "the revoked token's stream stayed open: {seen}");
    assert!(seen.contains("revoked"), "the stream said why it ended: {seen}");

    // And the token opens nothing new.
    let again = client
        .get(format!("http://{addr}/v1/devices"))
        .bearer_auth(&family)
        .send()
        .await
        .expect("GET /v1/devices");
    assert_eq!(again.status(), 401);
    daemon.shutdown().await.expect("the hub stops");
}

/// The routines engine's answer to `schema` for `token`.
async fn ask_routines(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    schema_name: &str,
    payload: Value,
) -> Value {
    let (outcome, body) =
        request(client, addr, token, "/adapters/flow", schema_name, payload).await;
    assert_eq!(outcome, "response", "{schema_name}: {body}");
    body.pointer("/outcome/payload").cloned().unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_does_what_the_owner_does_and_others_see_routines_and_scenes() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0))
        .await
        .expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let _home = start_home(&daemon).await;
    // Minted while the hub runs, as `wrathd access mint` does.
    let admin = mint(&daemon, "admin", PrincipalRole::Admin);
    let family = mint(&daemon, "family", PrincipalRole::Family);
    let agent = mint(&daemon, "agent", PrincipalRole::Agent);

    // Routines and scenes: an admin manages them.
    let saved = ask_routines(
        &client,
        addr,
        &admin,
        "flow.upsert.request@1",
        serde_json::to_value(FlowUpsertRequest {
            spec: FlowSpec {
                id: "hall-on".to_string(),
                name: Some("Hall on".to_string()),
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
                    target_path: p(LIGHT),
                    schema: schema("switch@1"),
                    deadline_ms: 3_000,
                    payload_override: Some(json!({ "on": true })),
                    idempotency_key_template: None,
                }],
            },
        })
        .unwrap(),
    )
    .await;
    assert_eq!(saved["ok"], json!(true), "an admin saves a routine: {saved}");
    for (token, who) in [(admin.as_str(), "admin"), (family.as_str(), "family"), (agent.as_str(), "agent")] {
        let routines = ask_routines(&client, addr, token, "flow.list.request@1", json!({})).await;
        assert_eq!(routines["ok"], json!(true), "{who} lists routines: {routines}");
        assert_eq!(routines["flows"][0]["id"], json!("hall-on"), "{who}: {routines}");
        if who == "agent" {
            assert_eq!(routines["flows"][0]["details_unavailable"], true);
            assert!(!routines.to_string().contains("/home/never"));
        }
        let scenes = ask_routines(&client, addr, token, "scene.list.request@1", json!({})).await;
        assert!(scenes.get("error").is_none_or(Value::is_null), "{who} lists scenes: {scenes}");
    }
    // Only the owner and admins change them; nobody's refusal names an internal id.
    let refused = ask_routines(
        &client,
        addr,
        &family,
        "flow.remove.request@1",
        json!({ "id": "hall-on" }),
    )
    .await;
    assert_eq!(refused["ok"], json!(false), "{refused}");
    assert!(
        !refused.to_string().contains("/principals/"),
        "a refusal names an internal id: {refused}"
    );

    // Activity history.
    let (outcome, body) = request(
        &client,
        addr,
        &admin,
        "/adapters/recorder",
        "recorder.query.request@1",
        json!({ "limit": 3 }),
    )
    .await;
    assert_eq!(outcome, "response", "{body}");
    assert!(
        body.pointer("/outcome/payload/error").is_none_or(Value::is_null),
        "an admin reads activity history: {body}"
    );

    // Integrations.
    let catalog = client
        .get(format!("http://{addr}/v1/integrations/catalog"))
        .bearer_auth(&admin)
        .send()
        .await
        .expect("GET /v1/integrations/catalog");
    assert_eq!(catalog.status(), 200, "an admin opens the integration catalog");
    let catalog = client
        .get(format!("http://{addr}/v1/integrations/catalog"))
        .bearer_auth(&family)
        .send()
        .await
        .expect("GET /v1/integrations/catalog");
    assert_eq!(catalog.status(), 403, "a family member does not manage integrations");

    daemon.shutdown().await.expect("the hub stops");
}


/// An approval says who asked by the name their access was given (`--name "Fam"`), never one
/// made from its id (`Family1`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_names_who_asked_by_the_name_they_were_given() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let home = start_home(&daemon).await;
    let family = daemon
        .state_store()
        .mint_principal(PrincipalId::new("/principals/family1").unwrap(), PrincipalRole::Family, "Fam")
        .expect("token minted")
        .bearer_token;
    let (_, lock, lock_schema) = PROTECTED[0];
    let held = {
        let client = client.clone();
        let family = family.clone();
        tokio::spawn(async move { request(&client, addr, &family, lock, lock_schema, payload_for(lock_schema)).await })
    };
    let approval = waiting_approval(&client, addr, ROOT_TOKEN, lock).await;
    assert_eq!(approval["requested_by"], json!("Fam"), "{approval}");
    assert!(answer(&client, addr, ROOT_TOKEN, &approval, false).await.is_success());
    let _ = held.await;
    assert_eq!(home.received_at(lock), 0);
    daemon.shutdown().await.expect("the hub stops");
}
