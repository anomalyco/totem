//! Switches, numbers, choices, counters and timers that live in the hub come back after a
//! restart exactly as they were left.
//!
//! The hub is booted from a `totem.toml` with a helpers section, every helper is changed over
//! `POST /v1/requests` the way the app changes it, the hub is stopped, and a second hub over
//! the same data folder must report the changed values, not the starting ones.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};

use serde_json::{json, Value};
use totem_core::{Path, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_helpers_0123456789ab";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-helpers-e2e-{}", Uuid::now_v7()));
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

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "totem-helpers-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "/helpers/porch-light"
name = "Porch light"
initial = false

[[helpers.input_numbers]]
path = "/helpers/target"
name = "Target"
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

[[helpers.timers]]
path = "/helpers/tea"
name = "Tea"
duration_secs = 600.0
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration")
}

/// `POST /v1/requests` as the owner. Returns the answer's payload.
async fn ask(client: &reqwest::Client, addr: SocketAddr, path: &str, schema: &str, payload: Value) -> Value {
    let response = client
        .post(format!("http://{addr}/v1/requests"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "path": path, "schema": schema, "payload": payload, "deadline_ms": 5_000 }))
        .send()
        .await
        .expect("POST /v1/requests");
    assert_eq!(response.status(), 200, "{schema} at {path} was refused");
    let body: Value = response.json().await.expect("JSON body");
    assert_eq!(
        body.pointer("/outcome/kind/type").and_then(Value::as_str),
        Some("response"),
        "{schema} at {path}: {body}"
    );
    body.pointer("/outcome/payload").cloned().unwrap_or(Value::Null)
}

/// The value the hub holds for `path` on `schema` right now.
fn held(daemon: &RunningDaemon, path: &str, schema: &str) -> Value {
    let bus = daemon.bus();
    let thing = bus
        .paths()
        .resolve(&Path::new(path).expect("valid path"))
        .unwrap_or_else(|| panic!("{path} is not mounted"));
    bus.retained_event(thing, &SchemaName::parse(schema).expect("valid schema"))
        .unwrap_or_else(|| panic!("no {schema} is held for {path}"))
        .payload
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helpers_come_back_after_a_restart_as_they_were_left() {
    let dir = TempDir::new();
    let client = reqwest::Client::new();

    // ---- First run: change every helper away from its starting value.
    let daemon = DaemonRuntime::start(hub_config(dir.path())).await.expect("the hub starts");
    let addr = daemon.http_addr();
    assert_eq!(held(&daemon, "/helpers/porch-light", "switch@1"), json!({ "on": false }));

    ask(&client, addr, "/helpers/porch-light", "switch@1", json!({ "on": true })).await;
    ask(&client, addr, "/helpers/target", "helper.number.request@1", json!({ "action": "set", "value": 42.0 })).await;
    ask(&client, addr, "/helpers/mode", "helper.select.request@1", json!({ "action": "select", "option": "night" })).await;
    for _ in 0..3 {
        ask(&client, addr, "/helpers/visits", "helper.counter.request@1", json!({ "action": "increment" })).await;
    }
    ask(&client, addr, "/helpers/tea", "helper.timer.request@1", json!({ "action": "start" })).await;
    let paused = ask(&client, addr, "/helpers/tea", "helper.timer.request@1", json!({ "action": "pause" })).await;
    assert_eq!(paused["state"], json!("paused"), "{paused}");
    let remaining = paused["remaining_secs"].as_f64().expect("remaining_secs");
    daemon.shutdown().await.expect("the hub stops");

    // ---- Second run over the same data folder: nothing was changed again.
    let daemon = DaemonRuntime::start(hub_config(dir.path())).await.expect("the hub starts again");
    assert_eq!(
        held(&daemon, "/helpers/porch-light", "switch@1"),
        json!({ "on": true }),
        "a switch that was on must come back on"
    );
    assert_eq!(held(&daemon, "/helpers/porch-light", "helper.boolean@1"), json!({ "on": true }));
    assert_eq!(held(&daemon, "/helpers/target", "helper.number@1")["value"], json!(42.0));
    assert_eq!(held(&daemon, "/helpers/mode", "helper.select@1")["option"], json!("night"));
    assert_eq!(held(&daemon, "/helpers/visits", "helper.counter@1")["value"], json!(3));
    let tea = held(&daemon, "/helpers/tea", "helper.timer@1");
    assert_eq!(tea["state"], json!("paused"), "{tea}");
    assert_eq!(tea["remaining_secs"].as_f64(), Some(remaining), "{tea}");

    // A change after the restart is kept too, and a reset counter starts from its setting.
    let addr = daemon.http_addr();
    ask(&client, addr, "/helpers/porch-light", "switch@1", json!({ "on": false })).await;
    ask(&client, addr, "/helpers/visits", "helper.counter.request@1", json!({ "action": "reset" })).await;
    daemon.shutdown().await.expect("the hub stops");

    let daemon = DaemonRuntime::start(hub_config(dir.path())).await.expect("the hub starts a third time");
    assert_eq!(held(&daemon, "/helpers/porch-light", "switch@1"), json!({ "on": false }));
    assert_eq!(held(&daemon, "/helpers/visits", "helper.counter@1")["value"], json!(0));
    daemon.shutdown().await.expect("the hub stops");
}
