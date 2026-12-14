//! A scene never does more than the one who activates it may do directly, and never less.
//!
//! On a real hub with every kind of device a scene can hold (switches, a group, a number, a
//! choice and a counter that live in the hub, a light with its brightness, a thermostat, and a
//! lock, garage door, valve and alarm), the owner, a family member, a guest and an assistant
//! each change every device directly, the way `control_device` does, and then activate one
//! scene that holds them all. For each device, what the scene did for them is what they could
//! do directly: done, waiting for a person's approval, or refused. What a scene leaves out is
//! named, with why.

use std::collections::BTreeMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{SceneEntry, SceneSpec};
use wrath_adapter_state::PrincipalRole;
use wrath_client::{ClientError, WrathClient};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, Provenance, RouteFilter, SafetyClass, SandboxCapability, Schema, SchemaName,
    SchemaPattern, SubscriberClass,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use wrath_mcp::McpServer;
use wrath_protocol::SubmitRequestBody;
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_scene_matrix_00001";
const SCENE: &str = "scene-everything";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-scene-matrix"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
definitions = []

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "/helpers/porch"
name = "Porch"
initial = false

[[helpers.input_booleans]]
path = "/helpers/hall"
name = "Hall"
initial = false

[[helpers.input_numbers]]
path = "/helpers/volume"
name = "Volume"
min = 0.0
max = 100.0
step = 1.0
initial = 20.0

[[helpers.input_selects]]
path = "/helpers/mode"
name = "Mode"
options = ["home", "away", "night"]

[[helpers.counters]]
path = "/helpers/visits"
name = "Visits"
initial = 0
step = 1

[[helpers.groups]]
path = "/helpers/both"
name = "Both"
kind = "switch"

[[helpers.groups.members]]
path = "/helpers/porch"
state_schema = "switch@1"

[[helpers.groups.members]]
path = "/helpers/hall"
state_schema = "switch@1"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .unwrap()
}

/// What changing a device came to for someone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Came {
    Done,
    WaitsForApproval,
    Refused,
}

/// One setting of the scene, and the change `control_device` makes for the same device.
struct Setting {
    path: &'static str,
    schema: &'static str,
    payload: Value,
    action: Value,
}

fn settings() -> Vec<Setting> {
    let s = |path, schema, payload, action| Setting { path, schema, payload, action };
    vec![
        s("/helpers/porch", "switch@1", json!({ "on": true }), json!({ "action": "turn_on" })),
        s("/helpers/both", "switch@1", json!({ "on": true }), json!({ "action": "turn_on" })),
        s(
            "/helpers/volume",
            "helper.number@1",
            json!({ "value": 40.0, "min": 0.0, "max": 100.0, "step": 1.0 }),
            json!({ "action": "set_value", "value": 40 }),
        ),
        s(
            "/helpers/mode",
            "helper.select@1",
            json!({ "option": "away", "options": ["home", "away", "night"] }),
            json!({ "action": "choose_option", "option": "away" }),
        ),
        s("/helpers/visits", "helper.counter@1", json!({ "value": 3, "step": 1 }), json!({ "action": "count_up" })),
        s("/house/lamp", "switch@1", json!({ "on": true }), json!({ "action": "turn_on" })),
        s("/house/lamp", "brightness@1", json!({ "level": 0.5 }), json!({ "action": "set_brightness", "value": 50 })),
        s(
            "/house/thermostat",
            "thermostat@1",
            json!({ "target_celsius": 21.0 }),
            json!({ "action": "set_temperature", "value": 21 }),
        ),
        s("/house/front-door", "lock@1", json!({ "locked": true }), json!({ "action": "lock" })),
        s("/house/garage", "cover@1", json!({ "target_position": 0.0 }), json!({ "action": "close" })),
        s("/house/sprinkler", "valve@1", json!({ "active": false }), json!({ "action": "turn_off" })),
        s(
            "/house/alarm",
            "security_system@1",
            json!({ "target_state": "away_arm" }),
            json!({ "action": "arm_away" }),
        ),
    ]
}

const LIGHTS: [&str; 6] = ["/house/a", "/house/b", "/house/c", "/house/d", "/house/e", "/house/f"];

/// The devices of the simulated house: `(path, the kinds it reports and takes, protected)`.
fn house() -> Vec<(&'static str, Vec<&'static str>, bool)> {
    let mut devices = vec![
        ("/house/rooms/den/scenes/read", vec!["scene@1"], false),
        ("/house/lamp", vec!["switch@1", "brightness@1"], false),
        ("/house/thermostat", vec!["thermostat@1"], false),
        ("/house/front-door", vec!["lock@1"], true),
        ("/house/garage", vec!["cover@1"], true),
        ("/house/sprinkler", vec!["valve@1"], true),
        ("/house/alarm", vec!["security_system@1"], true),
    ];
    devices.extend(LIGHTS.map(|path| (path,vec!["brightness@1","color_temp@1"],false)));
    devices
}

/// A house whose devices take every change they are asked for and say so.
struct SimHouse {
    manifest: AdapterManifest,
    ready: watch::Sender<Option<Arc<AdapterContext>>>,
}

#[async_trait]
impl Adapter for SimHouse {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        let mut subs = Vec::new();
        for (path, kinds, _) in house() {
            let kinds: Vec<SchemaName> = kinds.into_iter().map(schema).collect();
            let thing = ctx.register_thing(p(path), kinds.clone(), kinds)?;
            if LIGHTS.contains(&path) {
                for (name, state) in [("brightness@1",json!({"level":0.75})),("color_temp@1",json!({"kelvin":4500}))] {
                    ctx.emit(Event::fact(thing,p(path),schema(name),state,ctx.principal().clone(),Origin::Adapter))?;
                }
            }
            subs.push((
                thing,
                ctx.subscribe(
                    RouteFilter::new(GrantTarget::Thing(thing), SchemaPattern::Any).with_retained(false),
                    DeliveryClass::Reliable { capacity: 32 },
                ),
            ));
        }
        let _ = self.ready.send(Some(Arc::new(ctx.clone())));
        let mut tasks = Vec::new();
        for (thing, sub) in subs {
            let ctx = ctx.clone();
            tasks.push(tokio::spawn(async move {
                while let Some(delivery) = sub.recv().await {
                    let request = delivery.event;
                    if matches!(request.kind, EventKind::Request { .. }) {
                        if LIGHTS.contains(&request.path.as_str()) {
                            ctx.emit(Event::derived_from(&request,thing,request.path.clone(),request.schema.clone(),
                                request.payload.clone(),EventKind::Fact,ctx.principal().clone(),Origin::Adapter)).unwrap();
                        } else {
                            let _ = ctx.emit(Event::fact(
                                thing,
                                request.path.clone(),
                                request.schema.clone(),
                                request.payload.clone(),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            ));
                        }
                        let _ = ctx.emit(Event::response_to(
                            &request,
                            schema("home.confirmed@1"),
                            json!({ "applied": true }),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        ));
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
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

async fn start_house(daemon: &RunningDaemon) -> Arc<AdapterContext> {
    let bus = daemon.bus();
    for (path, kinds, protected) in house() {
        let _ = path;
        for kind in kinds {
            let descriptor = Schema::new(schema(kind), json!({ "type": "object" })).with_retained(true);
            let descriptor = if protected { descriptor.with_safety(SafetyClass::Critical) } else { descriptor };
            let _ = bus.schemas().register(descriptor);
        }
    }
    let _ = bus.schemas().register(Schema::new(schema("home.confirmed@1"), json!({ "type": "object" })));
    let me = PrincipalId::new("/adapters/sim-house").unwrap();
    let bus_grants = [BusAction::Receive, BusAction::Emit]
        .into_iter()
        .map(|action| {
            Grant::new(
                me.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::new("/house/**").unwrap()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
        })
        .collect();
    let names: Vec<SchemaName> = house().into_iter().flat_map(|(_, kinds, _)| kinds).map(schema).collect();
    let (ready, mut ready_rx) = watch::channel(None);
    let sim = SimHouse {
        manifest: AdapterManifest {
            name: "sim-house".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/house"),
            is_policy_adapter: false,
            schemas_emitted: names.iter().cloned().chain([schema("home.confirmed@1")]).collect(),
            schemas_accepted: names,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        },
        ready,
    };
    daemon.start_adapter(Arc::new(sim)).unwrap();
    ready_rx.changed().await.unwrap();
    let controls = ready_rx.borrow_and_update().clone().unwrap();
    controls
}

fn the_scene() -> SceneSpec {
    SceneSpec {
        id: SCENE.to_string(),
        name: "Everything".to_string(),
        entries: settings()
            .into_iter()
            .map(|setting| SceneEntry {
                target_path: p(setting.path),
                schema: schema(setting.schema),
                payload: setting.payload,
                provenance: Provenance::from_origin(Origin::Human),
            })
            .collect(),
        captured_at: None,
        captured_by: Some(PrincipalId::root()),
        capture_provenance: Provenance::from_origin(Origin::Human),
    }
}

async fn call(server: &McpServer, name: &str, arguments: Value) -> Value {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    })
    .to_string();
    let response = server.handle_raw_message(&raw).await.expect("a response");
    if let Some(error) = response.error {
        return json!({ "status": "protocol_error", "message": error.message });
    }
    let result = response.result.unwrap();
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

/// Turns down every change waiting for approval, as the owner.
async fn deny_everything_waiting(owner: &WrathClient) {
    for waiting in owner.list_approvals().await.unwrap().approvals {
        let _ = owner.answer_approval(&waiting, false, None).await;
    }
}

/// Puts each protected device the other way from the scene, as the owner, so the scene would
/// change it (a scene never asks for a change that would change nothing).
async fn protected_the_other_way(owner: &WrathClient) {
    for (path, kind, payload) in [
        ("/house/front-door", "lock@1", json!({ "locked": false })),
        ("/house/garage", "cover@1", json!({ "target_position": 1.0 })),
        ("/house/sprinkler", "valve@1", json!({ "active": true })),
        ("/house/alarm", "security_system@1", json!({ "target_state": "disarmed" })),
    ] {
        let answer = owner
            .send_request(&SubmitRequestBody { path: p(path), schema: schema(kind), payload, deadline_ms: 15_000, caused_by: None })
            .await
            .unwrap();
        assert!(matches!(answer.outcome.kind, EventKind::Response { .. }), "{path}: {answer:?}");
    }
}

/// What changing each device directly came to, the way `control_device` changes it.
async fn directly(server: &McpServer, owner: &WrathClient, ids: &BTreeMap<String, String>) -> BTreeMap<String, Came> {
    let mut came: BTreeMap<String, Came> = BTreeMap::new();
    for setting in settings() {
        let mut args = setting.action.clone();
        args["device"] = json!(ids[setting.path]);
        let body = call(server, "control_device", args).await;
        let this = match body["status"].as_str() {
            Some("ok") => Came::Done,
            Some("pending_approval") => {
                deny_everything_waiting(owner).await;
                Came::WaitsForApproval
            }
            // A device someone may not even see is one they may not change.
            Some("denied" | "not_allowed" | "unknown_device") => Came::Refused,
            other => panic!("{} {}: unexpected {other:?}: {body}", setting.path, setting.action),
        };
        let worst = came.get(setting.path).copied().map_or(this, |before| before.max(this));
        came.insert(setting.path.to_string(), worst);
    }
    came
}

/// What the scene did for each device, from the routines engine's answer.
fn by_scene(answer: &Value) -> BTreeMap<String, Came> {
    let listed = |key: &str| -> Vec<String> {
        answer[key].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect()
    };
    for key in ["no_answer_paths", "not_sent_paths", "unresolved_paths"] {
        assert!(listed(key).is_empty(), "{key}: {answer}");
    }
    let (refused, waiting) = (listed("refused_paths"), listed("waiting_approval_paths"));
    settings()
        .into_iter()
        .map(|setting| {
            let path = setting.path.to_string();
            let came = if refused.contains(&path) {
                Came::Refused
            } else if waiting.contains(&path) {
                Came::WaitsForApproval
            } else {
                Came::Done
            };
            (path, came)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scene_does_for_each_role_exactly_what_that_role_may_do_directly() {
    let dir = TempDir(std::env::temp_dir().join(format!("wrath-scene-matrix-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();

    // The scene is kept in the hub's store, as a saved scene is.
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    daemon.state_store().upsert_scene(&the_scene()).unwrap();
    daemon.shutdown().await.unwrap();

    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    start_house(&daemon).await;
    // The household, given access once the house is there.
    let mut tokens = vec![("owner", None, ROOT_TOKEN.to_string())];
    for (who, role) in [("family", PrincipalRole::Family), ("guest", PrincipalRole::Guest), ("assistant", PrincipalRole::Agent)] {
        let token = daemon
            .state_store()
            .mint_principal(PrincipalId::new(format!("/principals/{who}")).unwrap(), role, who)
            .unwrap()
            .bearer_token;
        tokens.push((who, Some(role), token));
    }
    let url = format!("http://{}", daemon.http_addr());
    let owner = WrathClient::new(url.as_str(), Some(ROOT_TOKEN.to_string())).unwrap();
    let ids: BTreeMap<String, String> = owner
        .list_devices()
        .await
        .unwrap()
        .devices
        .into_iter()
        .map(|device| (device.path.to_string(), device.id.to_string()))
        .collect();
    let names: BTreeMap<String, String> = owner
        .list_devices()
        .await
        .unwrap()
        .devices
        .into_iter()
        .map(|device| (device.name, device.path.to_string()))
        .collect();
    for setting in settings() {
        assert!(ids.contains_key(setting.path), "{} is not in the hub: {ids:?}", setting.path);
    }
    let protected = |path: &str| house().iter().any(|(at, _, protected)| *at == path && *protected);

    for (who, role, token) in &tokens {
        let server = McpServer::try_new(url.as_str(), token.as_str()).unwrap();
        let direct = if *role == Some(PrincipalRole::Agent) {
            directly(&server, &owner, &ids).await
        } else {
            // Non-agent principals are refused at MCP. Compare their scene
            // against the actual hub's direct plan for each same setting.
            assert!(server.handle_raw_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#).await.unwrap().error.is_some());
            let me = WrathClient::new(&url, Some(token.clone())).unwrap();
            let mut planned = BTreeMap::new();
            for s in settings() {
                use wrath_core::safety::ActionGate;
                let plan = me.preview_request(&SubmitRequestBody {
                    path:p(s.path), schema:schema(s.schema), payload:s.payload,
                    deadline_ms:15000, caused_by:None,
                }).await;
                let came = match plan.map(|p|p.gate) {
                    Ok(ActionGate::Allow) => Came::Done,
                    Ok(ActionGate::Ask {..}) => Came::WaitsForApproval,
                    Ok(ActionGate::Refuse {..}) | Err(ClientError::Api { status:403, .. }) => Came::Refused,
                    other => panic!("{other:?}"),
                };
                planned.insert(s.path.to_string(), came);
            }
            planned
        };
        // What each role may do directly, as `docs/security.md` promises.
        for (path, came) in &direct {
            let expected = match role {
                None => Came::Done,
                Some(PrincipalRole::Family) if protected(path) => Came::WaitsForApproval,
                Some(PrincipalRole::Guest | PrincipalRole::Agent) if protected(path) => Came::Refused,
                Some(PrincipalRole::Guest) if path.starts_with("/helpers/") && !path.ends_with("porch") && !path.ends_with("both") => Came::Refused,
                _ => Came::Done,
            };
            assert_eq!(*came, expected, "{who} changing {path} directly: {direct:?}");
        }

        protected_the_other_way(&owner).await;
        match role {
            // A guest sees no scenes and activates none: a scene does nothing for them.
            Some(PrincipalRole::Guest) => {
                let guest = WrathClient::new(url.as_str(), Some(token.clone())).unwrap();
                let refused = guest
                    .send_request(&SubmitRequestBody {
                        path: p("/adapters/flow"),
                        schema: schema("scene.activate.request@1"),
                        payload: json!({ "id": SCENE }),
                        deadline_ms: 15_000,
                        caused_by: None,
                    })
                    .await;
                assert!(matches!(refused, Err(ClientError::Api { status: 403, .. })), "a guest activated a scene: {refused:?}");
            }
            // The assistant, through its own tool: what was left out is named, with why.
            Some(PrincipalRole::Agent) => {
                let before = owner.list_devices().await.unwrap();
                let preview = call(&server, "activate_scene", json!({"scene":"Everything","dry_run":true})).await;
                assert_eq!(preview["outcome"],"dry_run_preview","{preview}");
                assert_eq!(owner.list_devices().await.unwrap(),before,"preview changed a device");
                assert!(owner.list_approvals().await.unwrap().approvals.is_empty());
                let predicted: BTreeMap<_,_> = [("would_apply",Came::Done),("excluded",Came::Refused)].into_iter()
                    .flat_map(|(key, came)|preview[key].as_array().unwrap().iter()
                        .map(move |entry|(entry["path"].as_str().unwrap().to_string(),came))).collect();
                assert_eq!(predicted,direct,"{preview}");
                let body = call(&server, "activate_scene", json!({ "scene": "Everything" })).await;
                let confirmed: std::collections::BTreeSet<_> = body["applied"].as_array().unwrap()
                    .iter().map(|item|item["path"].as_str().unwrap()).collect();
                let expected: std::collections::BTreeSet<_> = preview["would_apply"].as_array().unwrap()
                    .iter().map(|item|item["path"].as_str().unwrap()).collect();
                assert_eq!(confirmed,expected);
                let left_out: BTreeMap<String, String> = body["left_out"]
                    .as_array()
                    .unwrap_or_else(|| panic!("the scene's answer names nothing it left out: {body}"))
                    .iter()
                    .map(|item| {
                        let name = item["device"].as_str().unwrap_or_else(|| panic!("{body}")).to_owned();
                        let reason = item["reason"].as_str().unwrap_or_else(|| panic!("{body}")).to_owned();
                        assert!(!reason.trim().is_empty(), "{name} was left out with no reason: {body}");
                        (names.get(&name).cloned().unwrap_or_else(|| panic!("{name} is no device: {body}")), reason)
                    })
                    .collect();
                let by_tool: BTreeMap<String, Came> = settings()
                    .into_iter()
                    .map(|s| (s.path.to_string(), if left_out.contains_key(s.path) { Came::Refused } else { Came::Done }))
                    .collect();
                assert_eq!(by_tool, direct, "the assistant's scene did not do what it may do directly: {body}");
                for name in left_out.keys() {
                    let device = names.iter().find(|(_, path)| *path == name).map(|(n, _)| n.clone()).unwrap();
                    assert!(body["message"].as_str().unwrap_or_default().contains(&device), "{device} is not named: {body}");
                }
            }
            _ => {
                let me = WrathClient::new(url.as_str(), Some(token.clone())).unwrap();
                let answer = me
                    .send_request(&SubmitRequestBody {
                        path: p("/adapters/flow"),
                        schema: schema("scene.activate.request@1"),
                        payload: json!({ "id": SCENE }),
                        deadline_ms: 15_000,
                        caused_by: None,
                    })
                    .await
                    .unwrap();
                let scene = by_scene(&answer.outcome.payload);
                deny_everything_waiting(&owner).await;
                assert_eq!(scene, direct, "{who}'s scene did not do what they may do directly: {}", answer.outcome.payload);
                for refused in answer.outcome.payload["refused"].as_array().into_iter().flatten() {
                    assert!(refused["reason"].as_str().is_some_and(|r| !r.is_empty()), "{refused}");
                }
            }
        }
    }
    daemon.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scene_undo_compares_each_light_and_restores_both_settings() {
    let dir = TempDir(std::env::temp_dir().join(format!("scene-undo-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let mut scene = the_scene();
    scene.entries.clear();
    for path in LIGHTS {
        for (name, payload) in [("brightness@1",json!({"level":0.25})),("color_temp@1",json!({"kelvin":2700}))] {
            scene.entries.push(SceneEntry {
                target_path:p(path),schema:schema(name),payload,provenance:Provenance::from_origin(Origin::Human),
            });
        }
    }
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    daemon.state_store().upsert_scene(&scene).unwrap();
    daemon.shutdown().await.unwrap();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    let controls = start_house(&daemon).await;
    let url = format!("http://{}",daemon.http_addr());
    let agent = |who: &str| {
        let token = daemon.state_store().mint_principal(PrincipalId::new(format!("/principals/{who}")).unwrap(),
            PrincipalRole::Agent,who).unwrap().bearer_token;
        McpServer::try_new(&url,&token).unwrap()
    };
    let assistant = agent("assistant");
    let other = agent("other");
    let bus = daemon.bus();
    let id = |path| bus.paths().resolve(&p(path)).unwrap();
    let state = |path,name| bus.retained_event(id(path),&schema(name)).unwrap().payload;
    let integration = "/house/rooms/den/scenes/read";
    let inventory = call(&assistant, "list_devices", json!({"query":"Read"})).await;
    assert_eq!(inventory["total_matched"], 0, "{inventory}");
    let den = call(&assistant, "list_scenes", json!({"room":"Den"})).await;
    let read = &den["scenes"][0];
    assert_eq!(read["name"], "Read", "{den}");
    assert_eq!(read["source"], "integration");
    assert_eq!(call(&assistant, "get_scene", json!({"scene":read["id"]})).await, *read);
    let plan = call(&assistant, "activate_scene", json!({"scene":"Read","dry_run":true})).await;
    assert_eq!(plan["would_apply"][0]["schema"], "scene@1", "{plan}");
    assert!(bus.retained_event(id(integration), &schema("scene@1")).is_none());
    let activated = call(&assistant, "activate_scene", json!({"scene":read["id"]})).await;
    assert_eq!(activated["status"], "ok", "{activated}");
    assert_eq!(activated["outcome"], "applied");
    assert_eq!(activated["applied"], plan["would_apply"]);
    assert_eq!(state(integration, "scene@1"), json!({"active":true}));
    let saved = call(&assistant, "get_scene", json!({"scene":"Everything"})).await;
    let listed = call(&assistant, "list_scenes", json!({"include_members":true})).await;
    assert_eq!(saved["id"], SCENE, "{saved}");
    let scenes = listed["scenes"].as_array().unwrap();
    assert!(scenes.contains(&saved) && scenes.contains(read), "{listed}");
    let contents = assistant
        .handle_raw_message(
            &json!({"jsonrpc":"2.0","id":1,
        "method":"resources/read","params":{"uri":"wrath://home/scenes"}})
            .to_string(),
        )
        .await
        .unwrap()
        .result
        .unwrap();
    assert_eq!(
        listed,
        serde_json::from_str::<Value>(contents["contents"][0]["text"].as_str().unwrap()).unwrap()
    );
    assert_eq!(saved["members"].as_array().unwrap().len(), LIGHTS.len() * 2);
    for entry in &scene.entries {
        assert!(saved["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["target_path"] == entry.target_path.as_str()
                && m["schema"] == entry.schema.as_str()
                && m["settings"] == entry.payload));
    }
    let preview = call(&assistant,"activate_scene",json!({"scene":SCENE,"dry_run":true})).await;
    assert_eq!(preview["outcome"],"dry_run_preview","{preview}");
    assert!(preview.get("undo").is_none());
    let result = call(&assistant,"activate_scene",json!({"scene":SCENE})).await;
    assert_eq!(result["status"],"ok","{result}");
    for path in LIGHTS {
        assert_eq!(state(path,"brightness@1")["level"],0.25);
        assert_eq!(state(path,"color_temp@1")["kelvin"],2700);
    }
    let undo = json!({"undo_token":result["undo"]["undo_token"]});
    assert!(undo["undo_token"].is_string(),"{result}");
    assert_eq!(call(&other,"undo_action",undo.clone()).await["status"],"undo_expired_or_not_found");
    assert_eq!(call(&other,"undo",undo.clone()).await["status"],"undo_expired_or_not_found");
    let changed = LIGHTS[2];
    controls.report_physical_control(Event::fact(id(changed),p(changed),schema("brightness@1"),
        json!({"level":0.9}),controls.principal().clone(),Origin::Adapter)).unwrap();
    let report = call(&assistant,"undo_action",undo.clone()).await;
    assert_eq!(report["skipped_modified"][0]["id"],json!(id(changed).id),"{report}");
    assert_eq!(report["reverted"].as_array().unwrap().len(),5,"{report}");
    for path in LIGHTS {
        assert_eq!(state(path,"brightness@1")["level"],if path==changed {0.9} else {0.75});
        assert_eq!(state(path,"color_temp@1")["kelvin"],if path==changed {2700} else {4500});
    }
    assert_eq!(call(&assistant,"undo_action",undo).await["status"],"undo_expired_or_not_found");
    let change = call(
        &assistant,
        "control_device",
        json!({"device":LIGHTS[0],"action":"set_brightness","value":55}),
    )
    .await;
    let restored = call(
        &assistant,
        "undo",
        json!({"undo_token":change["undo"]["undo_token"]}),
    )
    .await;
    assert_eq!(
        restored["reverted"][0]["id"],
        json!(id(LIGHTS[0]).id),
        "{restored}"
    );
    assert_eq!(state(LIGHTS[0], "brightness@1")["level"], 0.75);
    daemon.shutdown().await.unwrap();
}
