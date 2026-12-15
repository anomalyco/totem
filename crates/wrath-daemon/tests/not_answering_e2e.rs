//! A device that does not answer, on a real hub, for one integration of each way the hub reaches
//! its devices: WLED (asked over HTTP on a timer), LIFX (UDP), Tuya (a TCP connection it keeps)
//! and Bambu Lab (MQTT). Each is entered with an address where nothing listens.
//!
//! For each: the device list says "Not answering" and since when, and offers no control; a
//! change sent to it is refused in words that say it did not answer; a routine that acts on it
//! keeps a run that did not finish, naming the device; and a scene with it says it did not
//! answer.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{json, Value};
use wrath_adapter_flow::{
    EmitAction, FlowSpec, FlowUpsertRequest, SceneEntry, SceneSpec, TransformSpec, TriggerRoute,
};
use wrath_adapter_state::{StateStorage, StateStore};
use wrath_core::{GrantTarget, Origin, Path, Provenance, RouteFilter, SchemaName, SchemaPattern};
use wrath_daemon::cert_pin::CertificateLearner;
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonOptions, DaemonRuntime, RunningDaemon};
use wrath_protocol::answer::{Refusal, RefusalWords};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_not_answering_0123456789";
const VAULT_PASSPHRASE: &str = "wrath-e2e-not-answering-vault-passphrase";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-not-answering-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A printer always shows the same certificate.
struct FixedCertificate;

#[async_trait]
impl CertificateLearner for FixedCertificate {
    async fn learn(&self, _host: &str, _port: u16, _allowed_cidrs: &[String]) -> Result<String, String> {
        Ok("ab".repeat(32))
    }
}

/// A local UDP port nothing listens on.
fn silent_udp() -> String {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.local_addr().expect("addr").to_string()
}

fn load(dir: &FsPath, lifx: &str) -> DaemonConfig {
    let dir_text = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "not-answering-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir_text}"
state_db = "{dir_text}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []

[vault]
enabled = true
path = "{dir_text}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[lifx]
enabled = true
bind_addr = "127.0.0.1:0"
broadcast_addr = "{lifx}"
discovery_interval_secs = 1
poll_interval_secs = 1
discovery_wait_secs = 1
request_timeout_ms = 200
max_retries = 0
allowed_cidrs = ["127.0.0.0/8"]
lights = [{{ id = "porch-bulb", target = "{lifx}" }}]
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    })
    .expect("fixture config")
}

async fn call(daemon: &RunningDaemon, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{}{path}", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("request");
    let status = response.status();
    let text = response.text().await.expect("body");
    (status, if text.is_empty() { Value::Null } else { serde_json::from_str(&text).expect("json body") })
}

/// Sends `payload` to the device at `path` and returns what came back.
async fn ask(daemon: &RunningDaemon, path: &str, schema: &str, payload: Value) -> Value {
    let (_, body) = call(
        daemon,
        reqwest::Method::POST,
        "/v1/requests",
        Some(json!({ "path": path, "schema": schema, "payload": payload, "deadline_ms": 15_000 })),
    )
    .await;
    body
}

async fn add(daemon: &RunningDaemon, id: &str, values: Value) {
    let (status, body) =
        call(daemon, reqwest::Method::POST, &format!("/v1/integrations/{id}"), Some(json!({ "values": values }))).await;
    assert_eq!(status, StatusCode::CREATED, "{id} could not be added: {body}");
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("schema")
}

fn p(raw: &str) -> Path {
    Path::new(raw).expect("path")
}

/// Where each device is kept, as its integration makes its path from the name it was given.
const PATHS: [&str; 4] =
    ["/wled/desk-strip/strip", "/lifx/porch-bulb", "/tuya/hall-plug/channel/0", "/bambu/printer/unit1/chamber-light"];

/// A scene "Evening" that turns every one of them on, saved before the hub starts (a scene
/// keeps what was captured while its devices answered).
fn save_evening(dir: &FsPath) {
    let store = StateStore::open(&StateStorage::SqliteFile(dir.join("state.db"))).expect("the hub's store");
    let scene = SceneSpec {
        id: "evening".to_string(),
        name: "Evening".to_string(),
        entries: PATHS
            .iter()
            .map(|path| SceneEntry {
                target_path: p(path),
                schema: schema("switch@1"),
                payload: json!({ "on": true }),
                provenance: Provenance::from_origin(Origin::Human),
            })
            .collect(),
        captured_at: None,
        captured_by: None,
        capture_provenance: Provenance::from_origin(Origin::Human),
    };
    store.upsert_scene(&scene).expect("saved");
}

/// The device each integration lists, by the name it was given (LIFX's from its id).
const DEVICES: [(&str, &str); 4] =
    [("wled", "Desk strip"), ("lifx", "Porch Bulb"), ("tuya", "Hall plug"), ("bambu", "Printer Chamber light")];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_does_not_answer_is_told_as_such_everywhere_for_each_way_the_hub_reaches_devices() {
    let dir = TempDir::new();
    let lifx = silent_udp();
    save_evening(&dir.0);
    let daemon = DaemonRuntime::start_with_options(
        load(&dir.0, &lifx),
        DaemonOptions { certificate_learner: Some(Arc::new(FixedCertificate)), ..DaemonOptions::default() },
    )
    .await
    .expect("hub starts");

    // Nothing listens on these ports of this computer: the HTTP, TCP and MQTT ones are closed.
    add(&daemon, "helpers", json!({ "switches": [{ "name": "Go" }] })).await;
    add(&daemon, "wled", json!({ "devices": [{ "name": "Desk strip", "host": "127.0.0.1" }] })).await;
    add(
        &daemon,
        "tuya",
        json!({ "devices": [{ "name": "Hall plug", "host": "127.0.0.1", "device_id": "unit1", "local_key": "0000000000000001", "version": "3.3" }] }),
    )
    .await;
    add(
        &daemon,
        "bambu",
        json!({ "devices": [{ "name": "Printer", "host": "127.0.0.1", "serial": "unit1", "access_code": "code0001" }] }),
    )
    .await;

    // The device list says each is not answering, since when, and offers none of its controls.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let listed: Vec<Value> = loop {
        let (_, body) = call(&daemon, reqwest::Method::GET, "/v1/devices", None).await;
        let devices = body["devices"].as_array().cloned().unwrap_or_default();
        let found: Vec<Value> = DEVICES
            .iter()
            .filter_map(|(_, name)| devices.iter().find(|device| device["name"] == json!(name)).cloned())
            .filter(|device| device["summary"] == json!("Not answering"))
            .collect();
        if found.len() == DEVICES.len() {
            break found;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "not every device reads as not answering: {}",
            serde_json::to_string_pretty(&devices).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let started = chrono::Utc::now().timestamp_millis();
    for device in &listed {
        let since = device["not_answering_since_ms"].as_i64().unwrap_or_default();
        assert!(since > 0 && since <= started, "since when: {device}");
        assert_eq!(device["available"], json!(false), "its controls are not offered: {device}");
        assert_eq!(device["state"], json!({}), "{device}");
    }
    // Each integration's status names its device as it was typed, and says what to check.
    let (_, body) = call(&daemon, reqwest::Method::GET, "/v1/integrations", None).await;
    for (id, name) in [("wled", "Desk strip"), ("tuya", "Hall plug"), ("bambu", "Printer")] {
        let status = body["integrations"]
            .as_array()
            .and_then(|list| list.iter().find(|item| item["id"] == json!(id)))
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(
            status["message"],
            json!(format!("{name} is not answering: check that it is switched on and connected to the network, and that its address in the integration's settings is right")),
            "{id}: {status}"
        );
    }
    let path_of = |name: &str| {
        listed.iter().find(|device| device["name"] == json!(name)).and_then(|device| device["path"].as_str()).unwrap().to_string()
    };

    // A change sent to it anyway is refused, in words that say it did not answer.
    for (id, name) in DEVICES {
        let body = ask(&daemon, &path_of(name), "switch@1", json!({ "on": true })).await;
        let payload = body.pointer("/outcome/payload").cloned().unwrap_or(Value::Null);
        assert_eq!(Refusal::of(&payload), Some(Refusal::Unreachable), "{id}: {body}");
        let words = Refusal::Unreachable.message(name);
        assert!(words.starts_with(&format!("{name} didn't answer")), "{id}: {words}");
    }

    // A routine that acts on them keeps a run that did not finish, naming a device. A switch in
    // the hub sets it off.
    let (_, body) = call(&daemon, reqwest::Method::GET, "/v1/devices", None).await;
    let button = body["devices"]
        .as_array()
        .and_then(|devices| devices.iter().find(|device| device["name"] == json!("Go")))
        .and_then(|device| device["path"].as_str())
        .expect("the switch that sets the routine off")
        .to_string();
    let spec = FlowSpec {
        id: "all-on".to_string(),
        name: Some("All on".to_string()),
        enabled: true,
        trigger_route: TriggerRoute::new(
            RouteFilter::new(GrantTarget::ExactPath(p(&button)), SchemaPattern::Exact(schema("switch@1"))).with_retained(false),
        ),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: DEVICES
            .iter()
            .map(|(_, name)| EmitAction::EmitRequest {
                target_path: p(&path_of(name)),
                schema: schema("switch@1"),
                deadline_ms: 15_000,
                payload_override: Some(json!({ "on": true })),
                idempotency_key_template: None,
            })
            .collect(),
    };
    let saved = ask(&daemon, "/adapters/flow", "flow.upsert.request@1", serde_json::to_value(FlowUpsertRequest { spec }).unwrap()).await;
    assert_eq!(saved.pointer("/outcome/payload/ok"), Some(&json!(true)), "{saved}");
    let pressed = ask(&daemon, &button, "switch@1", json!({ "on": true })).await;
    assert_eq!(pressed.pointer("/outcome/payload/on"), Some(&json!(true)), "{pressed}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let summary = loop {
        let listed = ask(&daemon, "/adapters/flow", "flow.list.request@1", json!({})).await;
        let run = listed.pointer("/outcome/payload/runs/all-on").cloned().unwrap_or(Value::Null);
        let summary = run["summary"].as_str().unwrap_or_default().to_string();
        if summary.starts_with("Didn't finish") {
            break summary;
        }
        assert!(tokio::time::Instant::now() < deadline, "the run never said it did not finish: {run}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(
        DEVICES.iter().any(|(_, name)| summary == format!("Didn't finish: {name} did not answer.")),
        "the run names a device that did not answer: {summary}"
    );

    // The scene says which devices did not answer, and sets none of them.
    let activated = ask(&daemon, "/adapters/flow", "scene.activate.request@1", json!({ "id": "evening" })).await;
    let answer = activated.pointer("/outcome/payload").cloned().unwrap_or(Value::Null);
    assert_eq!(answer["confirmed"], json!(0), "{activated}");
    let mut unanswered: Vec<String> =
        serde_json::from_value(answer["no_answer_paths"].clone()).unwrap_or_default();
    unanswered.sort();
    let mut expected: Vec<String> = PATHS.iter().map(|path| (*path).to_string()).collect();
    expected.sort();
    assert_eq!(unanswered, expected, "{activated}");
    for (_, name) in DEVICES {
        assert!(PATHS.contains(&path_of(name).as_str()), "{name} is kept at {}", path_of(name));
    }

    daemon.shutdown().await.expect("clean shutdown");
}
