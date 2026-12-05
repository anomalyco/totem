//! An assistant's day on a real hub, with switches held in the hub and a scene the owner set
//! up:
//!
//! - "at most 30 actions a minute" is one budget for everything the assistant changes, not 30
//!   of each kind: once 30 switch changes are used, a scene is refused too, with when to try
//!   again.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use totem_adapter_state::PrincipalRole;
use totem_core::{GrantTarget, Path, PrincipalId, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_assistant_budget_0123";
const PORCH: &str = "/helpers/porch-light";
const LAMP: &str = "/helpers/hallway-lamp";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-assistant-budget-{}", Uuid::now_v7()));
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
bus_id = "totem-assistant-budget-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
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
path = "{LAMP}"
name = "Hallway lamp"
initial = false
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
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

