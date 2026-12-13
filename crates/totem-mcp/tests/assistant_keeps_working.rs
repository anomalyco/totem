//! One assistant token, through the assistant server, keeps working on a real hub: what it
//! read, a refusal and a failed action never stick to it, and no restart is needed.
//!
//! The devices are run by an integration that talks to the network, so everything it reports,
//! and every answer it gives, is untrusted content, as for a real one.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use totem_adapter_state::PrincipalRole;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use totem_mcp::McpServer;
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_assistant_keeps_working";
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
bus_id = "totem-assistant-keeps-working"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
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
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .unwrap()
}

fn things() -> [(&'static str, &'static str); 5] {
    [
        (LAMP, "switch@1"),
        (BROKEN, "switch@1"),
        (DOOR, "lock@1"),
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
            ctx.emit(Event::fact(
                thing,
                p(path),
                schema(name),
                if name == "lock@1" { json!({ "locked": true }) } else { json!({ "on": false }) },
                ctx.principal().clone(),
                Origin::ExternalUntrusted,
            ))?;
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
                                Origin::ExternalUntrusted,
                            )
                        } else {
                            Event::response_to(
                                &request,
                                schema("home.confirmed@1"),
                                json!({ "applied": true }),
                                ctx.principal().clone(),
                                Origin::ExternalUntrusted,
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
    let names = vec![schema("switch@1"), schema("lock@1")];
    let home = SimHome {
        manifest: AdapterManifest {
            name: "sim-assistant-home".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::ExternalUntrusted,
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

async fn start_assistant(dir: &FsPath) -> (RunningDaemon, String) {
    let daemon = DaemonRuntime::start(hub_config(dir)).await.unwrap();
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
    (daemon, token)
}

async fn lamp_on(assistant: &McpServer, what: &str) {
    let (failed, body) = call(assistant, "control_device", json!({ "device": "Lamp", "action": "turn_on" })).await;
    assert!(!failed, "{what}: {body}");
    assert_eq!(body["status"], json!("ok"), "{what}: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assistant_reads_acts_is_refused_and_acts_again_with_one_token() {
    let dir = TempDir(std::env::temp_dir().join(format!("totem-mcp-keeps-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let (daemon, token) = start_assistant(&dir.0).await;
    let url = format!("http://{}", daemon.http_addr());
    let assistant = McpServer::stdio(url.clone(), token.clone(), false, true).unwrap();

    // What every assistant does first: read the home.
    for tool in ["hub_status", "list_devices", "list_rooms", "list_technical_paths"] {
        let (failed, body) = call(&assistant, tool, json!({})).await;
        assert!(!failed, "{tool}: {body}");
    }
    let (_, devices) = call(&assistant, "list_devices", json!({})).await;
    assert!(devices.to_string().contains("Lamp"), "{devices}");

    for attempt in 1..=20 {
        lamp_on(&assistant, &format!("action {attempt} after reading the home")).await;
    }

    // A lock is refused, in words.
    let (failed, body) = call(&assistant, "send_device_request", json!({
        "path": DOOR, "schema": "lock@1", "payload": { "locked": false }
    }))
    .await;
    assert!(failed, "an assistant unlocked the door: {body}");
    assert_eq!(body["status"], json!("denied"), "{body}");
    no_internals(&body);

    lamp_on(&assistant, "after being refused the lock").await;

    // A device that fails says so, and the next action still works.
    let (failed, body) = call(&assistant, "control_device", json!({ "device": "Broken lamp", "action": "turn_on" })).await;
    assert!(failed, "{body}");
    assert_eq!(body["status"], json!("failed"), "{body}");
    lamp_on(&assistant, "after a device failed").await;
    for tool in ["list_scenes", "list_routines"] {
        let (failed, body) = call(&assistant, tool, json!({})).await;
        assert!(!failed, "{tool} after a device failed: {body}");
    }

    // A second assistant process with the same token starts clean too.
    let again = McpServer::stdio(url.clone(), token.clone(), false, true).unwrap();
    lamp_on(&again, "in a new assistant process").await;

    daemon.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_action_first_never_blocks_the_next() {
    let dir = TempDir(std::env::temp_dir().join(format!("totem-mcp-fail-first-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let (daemon, token) = start_assistant(&dir.0).await;
    let url = format!("http://{}", daemon.http_addr());
    let assistant = McpServer::stdio(url.clone(), token.clone(), false, true).unwrap();

    let (failed, body) = call(&assistant, "send_device_request", json!({
        "path": BROKEN, "schema": "switch@1", "payload": { "on": true }
    }))
    .await;
    assert!(failed, "{body}");
    assert_eq!(body["status"], json!("failed"), "{body}");
    let (failed, body) = call(&assistant, "send_device_request", json!({
        "path": LAMP, "schema": "switch@1", "payload": { "on": true }
    }))
    .await;
    assert!(!failed, "the next action after a failure was refused: {body}");
    let (failed, body) = call(&assistant, "list_scenes", json!({})).await;
    assert!(!failed, "the scenes after a failure: {body}");

    daemon.shutdown().await.unwrap();
}
