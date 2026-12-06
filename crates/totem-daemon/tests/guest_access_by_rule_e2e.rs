//! What a guest sees follows the role, never the moment the guest's token was made.
//!
//! Two guests, one whose token was made before a garage door was added and one made after,
//! must see exactly the same devices: before, the older guest did not see the garage door and
//! the newer one did, on the same hub at the same moment, and a restart changed it again. The
//! role's rule (`docs/security.md`) is that a guest never sees or uses locks, garage doors,
//! covers, valves or the alarm, and sees every other device, including those added later.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use serde_json::{json, Value};
use totem_adapter_sdk::{AdapterApp, AdapterRuntime};
use totem_adapter_state::PrincipalRole;
use totem_core::{Adapter, PrincipalId};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_guest_by_rule_0123456789";
const GARAGE: &str = "/home/garage/door";
const VALVE: &str = "/home/yard/valve";
const LAMP: &str = "/home/hall/lamp";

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
bus_id = "guest-by-rule"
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

/// A small integration with a garage door, a valve and a lamp, each reporting its state.
async fn add_devices(daemon: &RunningDaemon) {
    use totem_adapter_sdk::schemas;
    let cover = schemas::cover_schema();
    let valve = schemas::valve_schema();
    let switch = schemas::switch_schema();
    let app = AdapterApp::builder("sim-home", "/home")
        .expect("builder")
        .register_schemas([cover.clone(), valve.clone(), switch.clone()])
        .mount_thing(GARAGE, vec![cover.name.clone()], vec![cover.name.clone()])
        .expect("garage door")
        .mount_thing(VALVE, vec![valve.name.clone()], vec![valve.name.clone()])
        .expect("valve")
        .mount_thing(LAMP, vec![switch.name.clone()], vec![switch.name.clone()])
        .expect("lamp")
        .on_init(move |runtime: AdapterRuntime<()>| {
            let (cover, valve, switch) = (cover.name.clone(), valve.name.clone(), switch.name.clone());
            async move {
                let door = runtime.mount_thing(GARAGE, vec![cover.clone()], vec![cover.clone()])?;
                door.emit(cover, json!({ "position": 0.0, "state": "closed" }))?;
                let tap = runtime.mount_thing(VALVE, vec![valve.clone()], vec![valve.clone()])?;
                tap.emit(valve, json!({ "active": false, "in_use": false }))?;
                let lamp = runtime.mount_thing(LAMP, vec![switch.clone()], vec![switch.clone()])?;
                lamp.emit(switch, json!({ "on": false }))?;
                Ok(())
            }
        })
        .build()
        .expect("app");
    let app = Arc::new(app);
    daemon.start_adapter(Arc::clone(&app) as Arc<dyn Adapter>).expect("starts");
    app.wait_ready().await.expect("ready");
}

fn mint(daemon: &RunningDaemon, name: &str) -> String {
    daemon
        .state_store()
        .mint_principal(PrincipalId::new(format!("/principals/{name}")).unwrap(), PrincipalRole::Guest, name)
        .expect("token minted")
        .bearer_token
}

async fn seen(daemon: &RunningDaemon, token: &str) -> Vec<String> {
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
    let mut paths: Vec<String> = list
        .as_array()
        .expect("a list of devices")
        .iter()
        .filter_map(|device| device["path"].as_str())
        .filter(|path| path.starts_with("/home/"))
        .map(str::to_string)
        .collect();
    paths.sort();
    paths
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guests_made_before_and_after_a_device_see_the_same_devices() {
    let dir = std::env::temp_dir().join(format!("totem-guest-by-rule-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);

    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("the hub starts");
    let earlier = mint(&daemon, "earlier-guest");
    add_devices(&daemon).await;
    let later = mint(&daemon, "later-guest");

    let expected = vec![LAMP.to_string()];
    assert_eq!(seen(&daemon, &earlier).await, expected, "the guest made before the devices");
    assert_eq!(seen(&daemon, &later).await, expected, "the guest made after the devices");
    daemon.sync_state().expect("state saved");
    daemon.shutdown().await.expect("the hub stops");

    // After a restart the hub pins people's access to devices it knew: still the same rule.
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("the hub starts again");
    add_devices(&daemon).await;
    assert_eq!(seen(&daemon, &earlier).await, expected, "the earlier guest after a restart");
    assert_eq!(seen(&daemon, &later).await, expected, "the later guest after a restart");
    daemon.shutdown().await.expect("the hub stops");
}
