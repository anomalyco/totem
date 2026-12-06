//! A guest never sees a lock, garage door, cover, valve, the alarm or a 3D printer, whatever
//! its integration calls what it reports (`docs/security.md`).
//!
//! The rule was written by the names the hub's own integrations use (`cover@1`, `lock@1`), but
//! the kind of a device is read from what it reports: HomeKit accessories report blinds as
//! `blind@1` and doors as `door@1`, MQTT reports `cover.state@1`, and a lock that also reports
//! its battery was shown to a guest by its battery. Before, a guest saw the Blinds.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use serde_json::{json, Value};
use totem_adapter_sdk::{AdapterApp, AdapterRuntime};
use totem_adapter_state::PrincipalRole;
use totem_core::{Adapter, PrincipalId, Schema, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_guest_kinds_0123456789ab";
const LAMP: &str = "/home/hall/lamp";

/// Each device: its path, what it reports (state first) and that state, and the kind the
/// device list gives it.
fn devices() -> Vec<(&'static str, Vec<&'static str>, Value, &'static str)> {
    vec![
        ("/home/bedroom/blinds", vec!["blind@1"], json!({ "position": 0.4, "state": "stopped" }), "cover"),
        ("/home/patio/window", vec!["window@1"], json!({ "position": 0.0 }), "cover"),
        ("/home/hall/door", vec!["door@1"], json!({ "position": 0.0, "state": "closed" }), "cover"),
        ("/home/porch/shade", vec!["cover.state@1", "cover.command.request@1"], json!({ "state": "open" }), "cover"),
        ("/home/side/lock", vec!["lock.state@1", "lock.command.request@1"], json!({ "state": "LOCKED" }), "lock"),
        ("/home/front/lock", vec!["lock@1", "battery@1"], json!({ "locked": true }), "lock"),
        ("/home/yard/sprinkler", vec!["irrigation.status@1"], json!({ "running": false }), "valve"),
        (LAMP, vec!["switch@1"], json!({ "on": false }), "switch"),
    ]
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let text = format!(
        r#"
[daemon]
bus_id = "guest-kinds"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("schema")
}

async fn add_devices(daemon: &RunningDaemon) {
    let mut names: Vec<&str> = devices().iter().flat_map(|(_, schemas, _, _)| schemas.clone()).collect();
    names.sort_unstable();
    names.dedup();
    let descriptors: Vec<Schema> = names
        .iter()
        .map(|name| Schema::new(schema(name), json!({ "type": "object" })).with_retained(true))
        .collect();
    let mut builder = AdapterApp::builder("sim-home", "/home").expect("builder").register_schemas(descriptors);
    for (path, schemas, _, _) in devices() {
        let names: Vec<SchemaName> = schemas.iter().map(|name| schema(name)).collect();
        builder = builder.mount_thing(path, names.clone(), names).expect("mount");
    }
    let app = builder
        .on_init(move |runtime: AdapterRuntime<()>| async move {
            for (path, schemas, state, _) in devices() {
                let names: Vec<SchemaName> = schemas.iter().map(|name| schema(name)).collect();
                let thing = runtime.mount_thing(path, names.clone(), names.clone())?;
                thing.emit(names[0].clone(), state)?;
                if schemas.contains(&"battery@1") {
                    thing.emit(schema("battery@1"), json!({ "percent": 80 }))?;
                }
            }
            Ok(())
        })
        .build()
        .expect("app");
    let app = Arc::new(app);
    daemon.start_adapter(Arc::clone(&app) as Arc<dyn Adapter>).expect("starts");
    app.wait_ready().await.expect("ready");
}

async fn listed(daemon: &RunningDaemon, token: &str) -> Vec<Value> {
    let body: Value = reqwest::Client::new()
        .get(format!("http://{}/v1/devices", daemon.http_addr()))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /v1/devices")
        .json()
        .await
        .expect("JSON");
    let list = body.get("devices").unwrap_or(&body);
    list.as_array()
        .expect("a list of devices")
        .iter()
        .filter(|device| device["path"].as_str().is_some_and(|path| path.starts_with("/home/")))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_never_sees_a_protected_kind_whatever_its_integration_reports() {
    let dir = std::env::temp_dir().join(format!("totem-guest-kinds-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("the hub starts");
    let guest = daemon
        .state_store()
        .mint_principal(PrincipalId::new("/principals/visitor").unwrap(), PrincipalRole::Guest, "Visitor")
        .expect("token minted")
        .bearer_token;
    add_devices(&daemon).await;

    // The owner sees every device, each as its kind.
    let owners = listed(&daemon, ROOT_TOKEN).await;
    for (path, _, _, kind) in devices() {
        let device = owners
            .iter()
            .find(|device| device["path"] == path)
            .unwrap_or_else(|| panic!("the owner sees {path}: {owners:?}"));
        assert_eq!(device["kind"], kind, "{path}");
    }

    // The guest sees the lamp only.
    let seen: Vec<String> = listed(&daemon, &guest)
        .await
        .iter()
        .filter_map(|device| device["path"].as_str().map(str::to_string))
        .collect();
    assert_eq!(seen, vec![LAMP.to_string()], "a guest sees no protected kind");
    daemon.shutdown().await.expect("the hub stops");
}
