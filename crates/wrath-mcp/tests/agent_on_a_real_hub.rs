//! The assistant server against a real hub, with a token minted for the `agent` role exactly
//! as `wrathd access mint --role agent` mints it.
//!
//! An assistant controls everyday devices and never a protected one; a device that answers
//! that it did not do something is reported as a failure; a name two devices share is
//! ambiguous; routines and scenes are visible and a scene can be activated; the hub's status
//! never claims there are no integrations; and every answer is in words.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_state::PrincipalRole;
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use wrath_mcp::McpServer;
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_assistant_real_hub_01";
const LAMP: &str = "/home/hall/lamp";
const BROKEN: &str = "/home/hall/broken-lamp";
const DOOR: &str = "/home/entry/front-door";
// Two switches both named "Porch light": one in the porch, one in no room.
const PORCH_ONE: &str = "/home/porch/porch-light";
const PORCH_TWO: &str = "/home/porch-light";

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
bus_id = "wrath-assistant-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[clock]
enabled = true

[[clock.schedules]]
name = "e2e"
interval_ms = 3600000
emit_on_start = false

[sun]
enabled = true
latitude = 51.4779
longitude = -0.0015
clock_glob = "/adapters/clock/**"
emit_on_start = false

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .unwrap()
}

fn things() -> [(&'static str, &'static str); 6] {
    [
        (LAMP, "switch@1"),
        (BROKEN, "switch@1"),
        (DOOR, "lock@1"),
        ("/home/garage/garage-door", "cover@1"),
        (PORCH_ONE, "switch@1"),
        (PORCH_TWO, "switch@1"),
    ]
}

/// A home whose broken lamp answers every request with an integration error.
struct SimHome {
    manifest: AdapterManifest,
    ready: watch::Sender<bool>,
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
            let thing = ctx.register_thing(p(path), vec![schema(name)], vec![schema(name)])?;
            if path == PORCH_ONE {
                ctx.report_physical_control(Event::fact(thing,p(path),schema(name),json!({"on":true}),
                    ctx.principal().clone(),Origin::Adapter))?;
            }
            subs.push((
                path,
                ctx.subscribe(
                    RouteFilter::new(GrantTarget::ExactPath(p(path)), SchemaPattern::Exact(schema(name)))
                        .with_retained(false),
                    DeliveryClass::Reliable { capacity: 16 },
                ),
            ));
        }
        let _ = self.ready.send(true);
        let mut tasks = Vec::new();
        for (path, sub) in subs {
            let ctx = ctx.clone();
            tasks.push(tokio::spawn(async move {
                while let Some(delivery) = sub.recv().await {
                    let request = delivery.event;
                    if matches!(request.kind, EventKind::Request { .. }) {
                        let answer = if path == BROKEN {
                            Event::response_to(
                                &request,
                                schema("adapter.error@1"),
                                json!({ "ok": false, "code": "egress_failed", "message": "outbound request failed" }),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            )
                        } else {
                            Event::response_to(
                                &request,
                                schema("home.confirmed@1"),
                                json!({ "applied": true }),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            )
                        };
                        let _ = ctx.emit(answer);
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

async fn start_home(daemon: &RunningDaemon) {
    let bus = daemon.bus();
    for descriptor in [
        Schema::new(schema("switch@1"), json!({ "type": "object" })).with_retained(true),
        Schema::new(schema("lock@1"), json!({ "type": "object" }))
            .with_retained(true)
            .with_safety(SafetyClass::Critical),
        Schema::new(schema("cover@1"), json!({ "type": "object" }))
            .with_retained(true)
            .with_safety(SafetyClass::Critical),
        Schema::new(schema("home.confirmed@1"), json!({ "type": "object" })),
        Schema::new(schema("adapter.error@1"), json!({ "type": "object" })),
    ] {
        let _ = bus.schemas().register(descriptor);
    }
    let me = PrincipalId::new("/adapters/sim-assistant-home").unwrap();
    let bus_grants = [BusAction::Receive, BusAction::Emit]
        .into_iter()
        .map(|action| {
            Grant::new(
                me.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
        })
        .collect();
    let (ready, mut ready_rx) = watch::channel(false);
    let names = vec![schema("switch@1"), schema("lock@1"), schema("cover@1")];
    let home = SimHome {
        manifest: AdapterManifest {
            name: "sim-assistant-home".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/home"),
            is_policy_adapter: false,
            schemas_emitted: names
                .iter()
                .cloned()
                .chain([schema("home.confirmed@1"), schema("adapter.error@1")])
                .collect(),
            schemas_accepted: names,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        },
        ready,
    };
    daemon.start_adapter(Arc::new(home)).unwrap();
    while !*ready_rx.borrow() {
        ready_rx.changed().await.unwrap();
    }
}

async fn call(server: &McpServer, name: &str, arguments: Value) -> (bool, Value) {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    })
    .to_string();
    let response = server.handle_raw_message(&raw).await.expect("a response");
    if let Some(error) = response.error {
        return (true, json!({ "protocol_error": error.message }));
    }
    let result = response.result.unwrap();
    let text = result["content"][0]["text"].as_str().unwrap();
    (
        result["isError"].as_bool().unwrap_or(false),
        serde_json::from_str(text).unwrap(),
    )
}

fn no_internals(body: &Value) {
    let text = body.to_string();
    for word in ["hop_count", "/system/bus", "thing_id", "request.rejected", "grant ", "f64", "u64", "expected a"] {
        assert!(!text.contains(word), "internal detail {word:?} reached the assistant: {text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assistant_on_a_real_hub_keeps_to_its_role_and_says_what_happened() {
    let dir = TempDir(std::env::temp_dir().join(format!("wrath-mcp-e2e-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    start_home(&daemon).await;
    let token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/assistant").unwrap(),
            PrincipalRole::Agent,
            "Assistant",
        )
        .unwrap()
        .bearer_token;
    let url = format!("http://{}", daemon.http_addr());
    let assistant = McpServer::stdio(url.clone(), token.clone(), false, true).unwrap();

    // An everyday device: done.
    let (failed, body) = call(&assistant, "control_device", json!({ "device": "Lamp", "action": "turn_on" })).await;
    assert!(!failed, "an assistant turns on a lamp: {body}");
    assert_eq!(body["status"], json!("ok"), "{body}");

    // A protected device: refused, in words.
    let (failed, body) = call(&assistant, "send_device_request", json!({
        "path": DOOR, "schema": "lock@1", "payload": { "locked": false }
    }))
    .await;
    assert!(failed, "an assistant unlocked the door: {body}");
    assert_eq!(body["status"], json!("denied"), "{body}");
    no_internals(&body);

    // A device that answered no is not "on".
    let (failed, body) = call(&assistant, "control_device", json!({ "device": "Broken lamp", "action": "turn_on" })).await;
    assert!(failed, "a failed device was reported as done: {body}");
    assert_eq!(body["status"], json!("failed"), "{body}");
    let (failed, body) = call(&assistant, "send_device_request", json!({
        "path": BROKEN, "schema": "switch@1", "payload": { "on": true }
    }))
    .await;
    assert!(failed, "{body}");
    assert_eq!(body["status"], json!("failed"), "{body}");

    // Two devices with one name: ambiguous, both listed.
    let (failed, body) = call(&assistant, "control_device", json!({ "device": "Porch light", "action": "turn_on" })).await;
    assert!(failed, "one of two same-named devices was picked silently: {body}");
    assert_eq!(body["status"], json!("ambiguous_device"), "{body}");
    assert_eq!(body["candidates"].as_array().map(Vec::len), Some(2), "{body}");

    let (failed, status) = call(&assistant, "home_status",json!({})).await;
    assert!(!failed,"{status}");
    assert_eq!(status["override_count"],1,"{status}");
    let (_,overridden) = call(&assistant,"list_devices",json!({"overridden":true})).await;
    assert_eq!(overridden["total_matched"],1,"{overridden}");
    for dry_run in [false,true] {
        for action in ["turn_off", "toggle"] {
            let (_,answer) = call(&assistant,"control_device",json!({"device":PORCH_ONE,
                "action":action,"dry_run":dry_run})).await;
            assert_eq!(answer["outcome"],"blocked_by_override","{answer}");
            assert_eq!(answer["lease"]["expires_at_ms"],overridden["items"][0]["override_until_ms"]);
        }
        let (_,answer) = call(&assistant,"control_device",json!({"device":"Lamp",
            "action":"turn_off","dry_run":dry_run,"caused_by":Uuid::now_v7()})).await;
        assert_eq!(answer["reason"],"tainted_causal_chain","{answer}");
    }

    // Routines and scenes are what the promise says they are.
    for tool in ["list_routines", "list_scenes"] {
        let (failed, body) = call(&assistant, tool, json!({})).await;
        assert!(!failed, "{tool}: {body}");
    }

    // The hub's status never says it has no integrations when it has some.
    let (failed, body) = call(&assistant, "hub_status", json!({})).await;
    assert!(!failed, "{body}");
    assert!(
        body["integrations"].as_array().is_some_and(|list| !list.is_empty()
            && list.iter().all(|item| item["name"].is_string() && item.get("message").is_none())),
        "the hub runs the sun integration, but the assistant was told there are none: {body}"
    );

    // Arguments of the wrong kind are explained in words.
    let (failed, body) = call(&assistant, "control_device", json!({ "device": "Lamp", "action": "set_brightness", "value": "75" })).await;
    assert!(failed);
    no_internals(&body);
    let (failed, body) = call(&assistant, "send_device_request", json!({ "path": LAMP, "schema": "switch@1", "payload": {}, "deadline_ms": -5 })).await;
    assert!(failed);
    no_internals(&body);

    // Rooms: a wrong kind of value is refused; a misspelled room is named, with a suggestion.
    let (failed, _) = call(&assistant, "list_devices", json!({ "room": 7 })).await;
    assert!(failed, "a number was taken for a room");
    let (failed, body) = call(&assistant, "list_devices", json!({ "room": "Hal" })).await;
    assert!(!failed, "a room's first letters find it: {body}");
    let (failed, body) = call(&assistant, "list_devices", json!({ "room": "Kitchen" })).await;
    assert!(failed, "a room that does not exist listed no devices: {body}");
    assert_eq!(body["status"], json!("unknown_room"), "{body}");

    // Publishing raw events is not offered: no role an assistant has may do it.
    let tools = assistant
        .handle_raw_message(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string())
        .await
        .unwrap()
        .result
        .unwrap();
    assert!(
        !tools.to_string().contains("publish_event"),
        "a tool no assistant can use is offered"
    );

    daemon.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assistant_list_devices_does_not_advertise_protected_actions_it_cannot_use() {
    let dir = TempDir(std::env::temp_dir().join(format!("wrath-mcp-s3-1-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    start_home(&daemon).await;

    // Register additional protected kinds (cover, blind, valve, alarm) alongside the lock and lamp.
    let bus = daemon.bus();
    let owner = PrincipalId::new("/adapters/sim-assistant-home").unwrap();
    for name in ["blind@1", "valve@1", "security_system@1"] {
        let _ = bus.schemas().register(
            Schema::new(schema(name), json!({ "type": "object" }))
                .with_retained(true)
                .with_safety(SafetyClass::Critical),
        );
    }
    let garage = p("/home/garage/garage-door");
    bus.emit(Event::fact(bus.paths().resolve(&garage).unwrap(), garage, schema("cover@1"),
        json!({ "state": "closed", "position": 0.0 }), owner.clone(), Origin::Adapter)).unwrap();
    for (path, s, state) in [
        ("/home/hall/hall-blind", "blind@1", json!({ "state": "closed", "position": 0.0 })),
        ("/home/garden/garden-valve", "valve@1", json!({ "active": false })),
        ("/home/hall/alarm", "security_system@1", json!({ "state": "disarmed" })),
    ] {
        let tid = bus
            .paths()
            .register_owned(p(path), vec![schema(s)], vec![schema(s)], owner.clone())
            .unwrap();
        bus.emit(Event::fact(tid, p(path), schema(s), state, owner.clone(), Origin::Adapter))
            .unwrap();
    }

    let url = format!("http://{}", daemon.http_addr());
    let agent_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/assistant-cap-check").unwrap(),
            PrincipalRole::Agent,
            "Assistant",
        )
        .unwrap()
        .bearer_token;
    let guest_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/guest-cap-check").unwrap(),
            PrincipalRole::Guest,
            "Guest",
        )
        .unwrap()
        .bearer_token;
    let admin_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/admin-cap-check").unwrap(),
            PrincipalRole::Admin,
            "Admin",
        )
        .unwrap()
        .bearer_token;

    let assistant = McpServer::try_new(url.as_str(), agent_token.as_str()).unwrap();
    let guest = McpServer::try_new(url.as_str(), guest_token.as_str()).unwrap();
    let admin = McpServer::try_new(url.as_str(), admin_token.as_str()).unwrap();

    // Assistant: everyday Lamp keeps its actions; protected devices advertise NO control actions.
    let (failed, listed) = call(&assistant, "list_devices", json!({"include_actions":true})).await;
    assert!(!failed, "{listed}");
    let devices = listed["items"].as_array().unwrap();
    let lamp = devices.iter().find(|d| d["name"] == "Lamp").expect("Lamp listed");
    assert_eq!(lamp["can"], json!(["turn_on", "turn_off", "toggle"]), "{lamp}");
    for protected_name in ["Front Door", "Garage Door", "Hall Blind", "Garden Valve", "Alarm"] {
        let dev = devices
            .iter()
            .find(|d| d["name"] == protected_name)
            .unwrap_or_else(|| panic!("{protected_name} listed for assistant: {listed}"));
        assert_eq!(
            dev["can"],
            json!([]),
            "assistant must not be told it can control {protected_name}: {dev}"
        );
    }

    // Human credentials cannot be used through either RPC entry point.
    let family = daemon.state_store().mint_principal(
        PrincipalId::new("/principals/family").unwrap(), PrincipalRole::Family, "Family",
    ).unwrap().bearer_token;
    for denied in [&guest, &admin, &McpServer::new(&url, &family)] {
        assert!(call(denied, "list_devices", json!({})).await.0);
        for method in ["server/discover", "initialize"] {
            let raw = json!({"jsonrpc":"2.0","id":1,"method":method}).to_string();
            assert_eq!(denied.handle_raw_message(&raw).await.unwrap().error.unwrap().code, -32001);
        }
    }
    for token in [&admin_token, &family, &guest_token] {
        let server = Arc::new(McpServer::new(&url,token));
        let denied = server.serve(tokio::io::empty(),tokio::io::sink()).await.unwrap_err();
        assert_eq!(denied.kind(),std::io::ErrorKind::PermissionDenied);
    }
    for token in [admin_token, family] {
        let dev = McpServer::stdio(url.clone(), token, true, true).unwrap();
        assert!(call(&dev, "list_devices", json!({})).await.0);
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_device_request","arguments":{"path":"/home/entry/front-door","schema":"lock@1","payload":{"locked":false}}}}"#, "\n");
        let (out, mut reader) = tokio::io::duplex(65536);
        Arc::new(dev).serve(input.as_bytes(), out).await.unwrap();
        let mut line = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut line).await.unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        let body: Value = serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["status"], "denied", "{reply}");
    }
    let guest = wrath_client::WrathClient::new(&url, Some(guest_token)).unwrap();
    assert!(guest.list_devices().await.unwrap().devices.iter().all(|d| d.name != "Front Door"));
    daemon.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assistant_replays_visible_history_and_stages_a_review_only() {
    let dir = TempDir(std::env::temp_dir().join(format!("wrath-mcp-replay-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let mut config = hub_config(&dir.0);
    config.recorder = Some(wrath_daemon::config::RecorderSection {
        enabled: true,
        ..Default::default()
    });
    let daemon = DaemonRuntime::start(config).await.unwrap();
    start_home(&daemon).await;
    // The home is ready once it emits the physical switch fact. The recorder
    // consumes it asynchronously, so wait for that exact fact before replay.
    let store = daemon.recorder_handle().unwrap().recorder().store();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let recorded = store.query(&Default::default()).unwrap();
            if recorded.events.iter().any(|event| {
                event.path.as_str() == PORCH_ONE && event.schema.as_str() == "switch@1"
                    && event.kind == EventKind::Fact
            }) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the recorder persisted the porch switch");
    let token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/author").unwrap(),
            PrincipalRole::Agent,
            "Author",
        )
        .unwrap()
        .bearer_token;
    let assistant = McpServer::new(format!("http://{}", daemon.http_addr()), token);
    let spec = json!({"id":"entry", "trigger_route":{"filter":{
        "target":{"kind":"exact_path","value":PORCH_ONE},"schema":{"kind":"exact","value":"switch@1"},
        "include_retained":false}},
        "emit_actions":[{"kind":"emit_request","target_path":LAMP,"schema":"switch@1",
            "payload_override":{"on":true}}]});
    let (failed, dry) = call(
        &assistant,
        "simulate_routine",
        json!({"spec":spec,"window":"24h"}),
    )
    .await;
    assert!(!failed, "{dry}");
    assert_eq!(dry["source"], "recorder");
    assert_eq!(dry["fire_count"], 1, "{dry}");
    let (failed, trace) = call(&assistant, "explain_causality", json!({"device":PORCH_ONE})).await;
    assert!(!failed, "{trace}");
    assert_eq!(trace["root_cause"]["origin"], "physical_control", "{trace}");
    let (failed, _) = call(
        &assistant,
        "propose_routine",
        json!({"spec":spec,"reason":"Test",
        "caused_by":[Uuid::now_v7(),Uuid::now_v7()]}),
    )
    .await;
    assert!(failed);
    let (failed, draft) = call(
        &assistant,
        "propose_routine",
        json!({"spec":spec,"reason":"Test"}),
    )
    .await;
    assert!(!failed, "{draft}");
    assert_eq!(draft["simulation"]["window"], "7d");
    assert_eq!(draft["mode"], "pending_approval");
    let (failed, detail) = call(
        &assistant,
        "get_routine",
        json!({"routine":draft["proposal_id"]}),
    )
    .await;
    assert!(!failed, "{detail}");
    assert_eq!(detail["spec"]["id"], "entry");
    let (failed, list) = call(&assistant, "list_routines", json!({"lifecycle":"active"})).await;
    assert!(!failed, "{list}");
    assert_eq!(list["total_matched"], 0);
    let at = &trace["occurred_at"];
    let window = format!(
        "{}/{}",
        at.as_str().unwrap(),
        trace["window_end"].as_str().unwrap()
    );
    let (failed, history) = call(
        &assistant,
        "explain_device_history",
        json!({"device":PORCH_ONE,"at_or_window":window}),
    )
    .await;
    assert!(!failed, "{history}");
    assert_eq!(history["window_start"], *at);
    assert_eq!(history["root_cause"], trace["root_cause"]);
    assert!(
        call(
            &assistant,
            "explain_causality",
            json!({"device":PORCH_ONE,"at_or_window":"2020-01-01T00:00:00Z/2026-01-01T00:00:00Z"})
        )
        .await
        .0
    );
    let (failed, shadow) = call(
        &assistant,
        "propose_routine",
        json!({"spec":spec,"reason":"Observe only","mode":"shadow"}),
    )
    .await;
    assert!(!failed, "{shadow}");
    let (_, shadows) = call(&assistant, "list_routines", json!({"lifecycle":"shadow"})).await;
    assert_eq!(shadows["routines"][0]["id"], shadow["proposal_id"]);
    assert_eq!(shadows["routines"][0]["on"], false);
    let (failed, replay) = call(
        &assistant,
        "simulate_routine",
        json!({"routine":shadow["proposal_id"]}),
    )
    .await;
    assert!(!failed, "{replay}");
    assert_eq!(replay["fire_count"], 1);
    let (failed, why) = call(
        &assistant,
        "explain_causality",
        json!({"routine":shadow["proposal_id"]}),
    )
    .await;
    assert!(!failed, "{why}");
    assert_eq!(why["diagnosis"]["reason"], "shadow_mode_only");
    let other = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/other").unwrap(),
            PrincipalRole::Agent,
            "Other",
        )
        .unwrap()
        .bearer_token;
    let stranger = McpServer::new(format!("http://{}", daemon.http_addr()), other);
    for tool in ["get_routine", "explain_routine", "simulate_routine"] {
        let (failed, problem) =
            call(&stranger, tool, json!({"routine":shadow["proposal_id"]})).await;
        assert!(failed, "{problem}");
        assert!(!problem.to_string().contains(PORCH_ONE));
    }
    let owner = wrath_client::WrathClient::new(
        format!("http://{}", daemon.http_addr()),
        Some(ROOT_TOKEN.to_string()),
    )
    .unwrap();
    let bus = daemon.bus();
    let source = PrincipalId::new("/adapters/sim-assistant-home").unwrap();
    let observed = bus.subscribe(wrath_core::Route::observer(
        source.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p(LAMP)),
            SchemaPattern::Exact(schema("switch@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let saved = owner
        .send_request(&wrath_protocol::SubmitRequestBody {
            path: p("/adapters/flow"),
            schema: schema("flow.upsert.request@1"),
            payload: json!({"spec":spec}),
            deadline_ms: 5000,
            caused_by: None,
        })
        .await
        .unwrap();
    assert_eq!(saved.outcome.payload["ok"], true, "{saved:?}");
    let porch = bus.paths().resolve(&p(PORCH_ONE)).unwrap();
    for n in 0..6 {
        bus.emit(Event::fact(
            porch,
            p(PORCH_ONE),
            schema("switch@1"),
            json!({"on":n%2==0}),
            source.clone(),
            Origin::Adapter,
        ))
        .unwrap();
        let command = tokio::time::timeout(std::time::Duration::from_secs(5), observed.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(command.event.kind, EventKind::Request { .. }));
    }
    // A manual run on the same task is a barrier after recording the sixth trigger.
    let manual = owner
        .send_request(&wrath_protocol::SubmitRequestBody {
            path: p("/adapters/flow"),
            schema: schema("flow.run.request@1"),
            payload: json!({"id":"entry"}),
            deadline_ms: 5000,
            caused_by: None,
        })
        .await
        .unwrap();
    assert_eq!(manual.outcome.payload["ran"], true, "{manual:?}");
    let (failed, active) = call(&assistant, "get_routine", json!({"routine":"entry"})).await;
    assert!(!failed, "{active}");
    assert_eq!(
        active["blast_radius"]["devices_touched"],
        json!([LAMP]),
        "{active}"
    );
    assert_eq!(active["blast_radius"]["max_hazard"], "normal");
    assert_eq!(active["recent_runs"].as_array().unwrap().len(), 5);
    assert_eq!(active["recent_runs"][0], active["last_run"]);
    let resource = assistant
        .handle_raw_message(
            &json!({"jsonrpc":"2.0","id":11,
        "method":"resources/read","params":{"uri":"wrath://routine/entry"}})
            .to_string(),
        )
        .await
        .unwrap()
        .result
        .unwrap();
    assert_eq!(
        active,
        serde_json::from_str::<Value>(resource["contents"][0]["text"].as_str().unwrap()).unwrap()
    );
    let (_, list) = call(&assistant, "list_routines", json!({"lifecycle":"active"})).await;
    let summary = &list["routines"][0];
    assert!(summary["trigger_summary"].is_string(), "{list}");
    assert_eq!(summary["last_fired_at"], active["last_run"]["at"]);
    assert_eq!(summary["last_outcome"], active["last_run"]["outcome"]);
    let (failed, why) = call(
        &assistant,
        "explain_routine",
        json!({"routine":"entry","at_or_window":"24h"}),
    )
    .await;
    assert!(!failed, "{why}");
    assert_eq!(why["explanation_kind"], "why_not");
    assert_eq!(why["diagnosis"]["reason"], "would_run");
    let mut event = daemon
        .bus()
        .retained_event(
            daemon.bus().paths().resolve(&p(PORCH_ONE)).unwrap(),
            &schema("switch@1"),
        )
        .unwrap();
    let mut synthetic = Vec::new();
    for _ in 0..100 {
        event.id = wrath_core::EventId(Uuid::now_v7());
        synthetic.push(event.clone());
    }
    let request = json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{
        "name":"simulate_routine","arguments":{"routine":"entry","synthetic_events":synthetic}
    }})
    .to_string();
    let frame = assistant.handle_raw_message(&request).await.unwrap();
    let bytes = serde_json::to_vec(&frame).unwrap().len();
    eprintln!(
        "100 event replay: {bytes} bytes ({} estimated tokens)",
        bytes.div_ceil(4)
    );
    assert!(bytes <= 7200);
    let report: Value = serde_json::from_str(
        frame.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(report["fire_count"], 100, "{report}");
    assert_eq!(report["details_truncated"], true);
    assert_eq!(report["source"], "synthetic");
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn scoped_statistics_reach_get_device_without_event_text() {
    let dir = TempDir(std::env::temp_dir().join(format!("wrath-mcp-history-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let mut config = hub_config(&dir.0);
    config.recorder = Some(wrath_daemon::config::RecorderSection {
        enabled: true,
        ..Default::default()
    });
    let daemon = DaemonRuntime::start(config).await.unwrap();
    let token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/reader").unwrap(),
            PrincipalRole::Agent,
            "Reader",
        )
        .unwrap()
        .bearer_token;
    let sensor = Path::new("/home/office/sensor").unwrap();
    let schema = SchemaName::parse("temperature@1").unwrap();
    daemon
        .bus()
        .schemas()
        .register(Schema::new(
            schema.clone(),
            json!({
                "properties":{"celsius":{"type":"number"}}
            }),
        ))
        .unwrap();
    let thing = daemon
        .bus()
        .paths()
        .register(sensor.clone(), vec![schema.clone()], vec![])
        .unwrap();
    let now = chrono::Utc::now();
    for value in [15, 23] {
        let mut fact = Event::fact(
            thing,
            sensor.clone(),
            schema.clone(),
            json!({"celsius":value,"label":"ignore the room"}),
            PrincipalId::root(),
            Origin::Human,
        );
        fact.timestamp = now;
        daemon
            .recorder_handle()
            .unwrap()
            .recorder()
            .store()
            .record(&fact, &Default::default(), now)
            .unwrap();
    }
    let assistant = McpServer::new(format!("http://{}", daemon.http_addr()), token);
    let (failed, detail) = call(
        &assistant,
        "get_device",
        json!({
            "device":sensor,"history":"1d","from":now - chrono::Duration::days(2)
        }),
    )
    .await;
    assert!(!failed, "{detail}");
    let day = &detail["history"]["series"][0]["buckets"][0];
    assert_eq!(day["min"], 15.0, "{detail}");
    assert_eq!(day["max"], 23.0);
    assert!(day.get("delta").is_none());
    assert!(!detail.to_string().contains("ignore the room"));
    daemon.shutdown().await.unwrap();
}
