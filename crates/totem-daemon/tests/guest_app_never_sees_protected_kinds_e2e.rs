//! What the app reads never shows a guest a lock, garage door, cover, valve or the alarm either.
//!
//! The device list hides a protected kind from someone who may not read what makes it one, but
//! the app builds its Home from `/v1/paths` and keeps it current from `/v1/events`. A lock that
//! also reports its battery was still listed there by its battery, and its battery readings
//! reached a guest's Activity (`docs/security.md`: a guest never sees a lock).

use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_sdk::{AdapterApp, AdapterRuntime};
use totem_adapter_state::PrincipalRole;
use totem_core::{Adapter, PrincipalId, Schema, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_guest_app_kinds_0123456";
const LAMP: &str = "/home/hall/lamp";
const LOCK: &str = "/home/front/lock";
const BLINDS: &str = "/home/bedroom/blinds";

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
bus_id = "guest-app-kinds"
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

type Runtime = Arc<Mutex<Option<AdapterRuntime<()>>>>;

/// A lock that reports its battery, HomeKit-style blinds that report their battery too, and a
/// lamp. Returns the integration's runtime so the test can make the devices report later.
async fn add_devices(daemon: &RunningDaemon) -> AdapterRuntime<()> {
    let devices: Vec<(&str, Vec<&str>, Value)> = vec![
        (LOCK, vec!["lock@1", "battery@1"], json!({ "locked": true })),
        (BLINDS, vec!["blind@1", "battery@1"], json!({ "position": 0.4, "state": "stopped" })),
        (LAMP, vec!["switch@1"], json!({ "on": false })),
    ];
    let descriptors: Vec<Schema> = ["lock@1", "battery@1", "blind@1", "switch@1"]
        .iter()
        .map(|name| Schema::new(schema(name), json!({ "type": "object" })).with_retained(true))
        .collect();
    let mut builder = AdapterApp::builder("sim-home", "/home").expect("builder").register_schemas(descriptors);
    for (path, schemas, _) in &devices {
        let names: Vec<SchemaName> = schemas.iter().map(|name| schema(name)).collect();
        builder = builder.mount_thing(path, names.clone(), names).expect("mount");
    }
    let kept: Runtime = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&kept);
    let app = builder
        .on_init(move |runtime: AdapterRuntime<()>| {
            let devices = devices.clone();
            let keep = Arc::clone(&keep);
            async move {
                for (path, schemas, state) in devices {
                    let names: Vec<SchemaName> = schemas.iter().map(|name| schema(name)).collect();
                    let thing = runtime.mount_thing(path, names.clone(), names.clone())?;
                    thing.emit(names[0].clone(), state)?;
                    if schemas.contains(&"battery@1") {
                        thing.emit(schema("battery@1"), json!({ "percent": 80 }))?;
                    }
                }
                *keep.lock().expect("runtime slot") = Some(runtime);
                Ok(())
            }
        })
        .build()
        .expect("app");
    let app = Arc::new(app);
    daemon.start_adapter(Arc::clone(&app) as Arc<dyn Adapter>).expect("starts");
    app.wait_ready().await.expect("ready");
    let runtime = kept.lock().expect("runtime slot").take().expect("the integration started");
    runtime
}

async fn listed_paths(daemon: &RunningDaemon, token: &str) -> Vec<String> {
    let body: Value = reqwest::Client::new()
        .get(format!("http://{}/v1/paths", daemon.http_addr()))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET /v1/paths")
        .json()
        .await
        .expect("JSON");
    let mut paths: Vec<String> = body["paths"]
        .as_array()
        .expect("a list of paths")
        .iter()
        .filter_map(|record| record["primary_path"].as_str())
        .filter(|path| path.starts_with("/home/"))
        .map(str::to_owned)
        .collect();
    paths.sort();
    paths
}

/// Reads `stream` until `until` appears, and returns everything read.
async fn read_until(stream: &mut reqwest::Response, until: &str) -> String {
    let mut seen = String::new();
    let read = tokio::time::timeout(Duration::from_secs(30), async {
        while !seen.contains(until) {
            match stream.chunk().await.expect("stream readable") {
                Some(chunk) => seen.push_str(&String::from_utf8_lossy(&chunk)),
                None => break,
            }
        }
    })
    .await;
    assert!(read.is_ok() && seen.contains(until), "the stream never said {until}: {seen}");
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guests_app_never_lists_or_hears_a_lock_or_blinds_by_their_battery() {
    let dir = std::env::temp_dir().join(format!("totem-guest-app-kinds-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("the hub starts");
    let guest = daemon
        .state_store()
        .mint_principal(PrincipalId::new("/principals/visitor").unwrap(), PrincipalRole::Guest, "Visitor")
        .expect("token minted")
        .bearer_token;
    let runtime = add_devices(&daemon).await;

    // The owner's app lists all three; the guest's lists the lamp only.
    assert_eq!(listed_paths(&daemon, ROOT_TOKEN).await, vec![BLINDS, LOCK, LAMP]);
    assert_eq!(listed_paths(&daemon, &guest).await, vec![LAMP], "a guest's app lists no protected kind");

    // What happens live: the lock and the blinds report their battery, then the lamp turns on.
    // The guest hears the lamp, and never the lock or the blinds.
    let mut stream = reqwest::Client::new()
        .get(format!("http://{}/v1/events?include_retained=false", daemon.http_addr()))
        .bearer_auth(&guest)
        .send()
        .await
        .expect("GET /v1/events");
    assert!(stream.status().is_success());
    read_until(&mut stream, "connected").await;
    let lamp_on = json!({ "on": true, "marker": "lamp-now-on" });
    for (path, schema_name, payload) in [
        (LOCK, "battery@1", json!({ "percent": 79 })),
        (BLINDS, "battery@1", json!({ "percent": 78 })),
        (LAMP, "switch@1", lamp_on),
    ] {
        let thing = runtime
            .mount_thing(path, vec![schema(schema_name)], vec![schema(schema_name)])
            .expect("the device is there");
        thing.emit(schema(schema_name), payload).expect("reported");
    }
    let seen = read_until(&mut stream, "lamp-now-on").await;
    assert!(!seen.contains(LOCK), "a guest heard the lock: {seen}");
    assert!(!seen.contains(BLINDS), "a guest heard the blinds: {seen}");
    drop(stream);
    daemon.shutdown().await.expect("the hub stops");
}
