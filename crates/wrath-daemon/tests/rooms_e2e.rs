//! End to end: rooms on a real hub.
//!
//! A hub starts with no integrations. Through the HTTP routes only it adds on and off switches
//! that live in the hub (no hardware), sees them in no room, creates a room, moves a switch into
//! it, renames the room and the switch, restarts and finds everything still there, backs up and
//! restores into a fresh hub that has it too, then deletes the room and sees the switch back in
//! no room. The retained `home.layout@1` fact follows every change.

use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use wrath_core::{Path, SchemaName};
use wrath_daemon::backup::{
    create_encrypted_backup, restore_encrypted_backup, BackupCreateRequest, BackupKdfParams,
    BackupRestoreTargets,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{configuration_root, DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_0123456789abcdef";
const VAULT_PASSPHRASE: &str = "wrath-e2e-vault-passphrase";
const BACKUP_PASSPHRASE: &[u8] = b"rooms e2e backup passphrase";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-rooms-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn load(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "rooms-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    })
    .expect("fixture config")
}

async fn start(dir: &FsPath) -> RunningDaemon {
    DaemonRuntime::start(load(dir)).await.expect("hub starts")
}

struct Api {
    client: reqwest::Client,
    base: String,
}

impl Api {
    fn new(daemon: &RunningDaemon) -> Self {
        Self {
            client: reqwest::Client::new(),
            base: format!("http://{}", daemon.http_addr()),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(ROOT_TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        let body = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).expect("json body")
        };
        (status, body)
    }

    async fn devices(&self) -> Vec<Value> {
        let (status, body) = self.call(Method::GET, "/v1/devices", None).await;
        assert_eq!(status, StatusCode::OK);
        body["devices"].as_array().cloned().unwrap_or_default()
    }

    async fn rooms(&self) -> Value {
        let (status, body) = self.call(Method::GET, "/v1/rooms", None).await;
        assert_eq!(status, StatusCode::OK);
        body["rooms"].clone()
    }

    /// The helper switches, once the integration has mounted both.
    async fn switches(&self) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let switches: Vec<Value> = self
                .devices()
                .await
                .into_iter()
                .filter(|device| device["integration"] == "helpers")
                .collect();
            if switches.len() == 2 {
                return switches;
            }
            assert!(tokio::time::Instant::now() < deadline, "the switches never appeared: {switches:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn device(&self, path: &str) -> Value {
        self.devices()
            .await
            .into_iter()
            .find(|device| device["path"] == path)
            .unwrap_or_else(|| panic!("no device at {path}"))
    }
}

/// Waits until the retained `home.layout@1` fact equals `expected`.
async fn layout_fact_becomes(daemon: &RunningDaemon, expected: Value) {
    let path = Path::new("/system/home/layout").unwrap();
    let schema = SchemaName::parse("home.layout@1").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let current = daemon
            .bus()
            .paths()
            .resolve(&path)
            .and_then(|thing| daemon.bus().retained_event(thing, &schema))
            .map(|event| event.payload);
        if current.as_ref() == Some(&expected) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the layout fact is {current:?}, expected {expected}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn rooms_survive_a_restart_and_a_restore_and_deleting_one_frees_its_devices() {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    layout_fact_becomes(&daemon, json!({"rooms": [], "device_rooms": {}, "device_names": {}})).await;

    // Switches that live in the hub: no hardware.
    let (status, added) = api
        .call(
            Method::POST,
            "/v1/integrations/helpers",
            Some(json!({"values": {"switches": [{"name": "Guest mode"}, {"name": "Away"}]}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let switches = api.switches().await;
    for switch in &switches {
        assert_eq!(switch["room"], Value::Null, "{switch}");
        assert_eq!(switch["room_id"], Value::Null, "{switch}");
        assert_eq!(switch["room_source"], Value::Null, "{switch}");
    }
    assert_eq!(api.rooms().await, json!([]), "an integration's name is never a room");
    let guest = switches
        .iter()
        .find(|switch| switch["own_name"].as_str().is_some_and(|name| name.eq_ignore_ascii_case("guest mode")))
        .cloned()
        .unwrap_or_else(|| panic!("no Guest mode switch in {switches:?}"));
    let guest_id = guest["id"].as_str().unwrap().to_owned();
    let guest_path = guest["path"].as_str().unwrap().to_owned();
    let own_name = guest["own_name"].as_str().unwrap().to_owned();

    // Create a room, move a switch into it, rename both.
    let (status, made) = api.call(Method::POST, "/v1/rooms", Some(json!({"name": "Office"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made, json!({"room": {"id": "office", "name": "Office", "device_count": 0}}));
    let (status, moved) = api
        .call(Method::PUT, &format!("/v1/devices/{guest_id}/room"), Some(json!({"room": "office"})))
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["device"]["room"], "Office");
    let (status, renamed) = api.call(Method::PATCH, "/v1/rooms/office", Some(json!({"name": "Study"}))).await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    assert_eq!(renamed["room"], json!({"id": "office", "name": "Study", "device_count": 1}));
    let (status, named) = api
        .call(Method::PATCH, &format!("/v1/devices/{guest_id}"), Some(json!({"name": "Visitors"})))
        .await;
    assert_eq!(status, StatusCode::OK, "{named}");
    assert_eq!((named["device"]["name"].as_str(), named["device"]["own_name"].as_str()), (Some("Visitors"), Some(own_name.as_str())));

    let layout = json!({
        "rooms": [{"id": "office", "name": "Study"}],
        "device_rooms": {guest_path.clone(): "office"},
        "device_names": {guest_path.clone(): "Visitors"}
    });
    layout_fact_becomes(&daemon, layout.clone()).await;
    let rooms_file = configuration_root(&load(&dir.0)).join("rooms.toml");
    let kept = std::fs::read_to_string(&rooms_file).expect("rooms.toml");
    assert!(kept.contains("Study") && kept.contains("Visitors"), "{kept}");

    // Restart: all still there.
    daemon.shutdown().await.expect("clean shutdown");
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    api.switches().await;
    let guest = api.device(&guest_path).await;
    assert_eq!(
        (guest["name"].as_str(), guest["room"].as_str(), guest["room_id"].as_str(), guest["room_source"].as_str()),
        (Some("Visitors"), Some("Study"), Some("office"), Some("assigned"))
    );
    assert_eq!(api.rooms().await, json!([{"id": "office", "name": "Study", "device_count": 1}]));
    layout_fact_becomes(&daemon, layout.clone()).await;

    // Backup, then restore into a fresh hub: the rooms come back with it.
    let archive = dir.0.join("home.wrathbak");
    let backup = BackupCreateRequest {
        config_path: None,
        rooms_path: Some(rooms_file.clone()),
        state_db_path: None,
        active_flows: Vec::new(),
        vault_path: None,
        homekit_pairing_path: None,
        extra_key_files: vec![("integration-helpers.toml".to_string(), dir.0.join("integrations/helpers.toml"))],
        kdf_params: BackupKdfParams::new(1024, 1, 1).expect("cheap parameters"),
    };
    let manifest = create_encrypted_backup(&backup, BACKUP_PASSPHRASE, &archive).expect("backup");
    assert!(manifest.has_rooms);
    let fresh = TempDir::new();
    let unpacked = fresh.0.join("restore");
    std::fs::create_dir_all(&unpacked).expect("restore folder");
    restore_encrypted_backup(
        &archive,
        BACKUP_PASSPHRASE,
        &BackupRestoreTargets {
            rooms_path: Some(unpacked.join("rooms.toml")),
            extra_keys_dir: Some(unpacked.join("keys")),
            ..BackupRestoreTargets::default()
        },
    )
    .expect("restore");
    let fresh_data = fresh.0.join("data");
    std::fs::create_dir_all(fresh_data.join("config")).expect("config folder");
    std::fs::create_dir_all(fresh_data.join("integrations")).expect("integrations folder");
    std::fs::copy(unpacked.join("rooms.toml"), fresh_data.join("config/rooms.toml")).expect("put rooms back");
    std::fs::copy(unpacked.join("keys/integration-helpers.toml"), fresh_data.join("integrations/helpers.toml"))
        .expect("put the integration back");
    let restored = start(&fresh_data).await;
    let restored_api = Api::new(&restored);
    restored_api.switches().await;
    let guest_there = restored_api.device(&guest_path).await;
    assert_eq!((guest_there["name"].as_str(), guest_there["room"].as_str()), (Some("Visitors"), Some("Study")));
    layout_fact_becomes(&restored, layout).await;
    restored.shutdown().await.expect("clean shutdown");

    // Delete the room: the switch is back in no room, and stays there.
    let (status, deleted) = api.call(Method::DELETE, "/v1/rooms/office", None).await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted, json!({"id": "office", "removed": true, "devices_unassigned": 1}));
    let guest = api.device(&guest_path).await;
    assert_eq!((guest["room"].clone(), guest["room_source"].clone()), (Value::Null, json!("assigned")));
    assert_eq!(api.rooms().await, json!([]));
    layout_fact_becomes(
        &daemon,
        json!({"rooms": [], "device_rooms": {guest_path.clone(): null}, "device_names": {guest_path: "Visitors"}}),
    )
    .await;
    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn scoped_rooms_discover_lights_when_assigned_to_a_named_room() {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    let (code, created) = api
        .call(Method::POST, "/v1/rooms", Some(json!({"name":"Gästrum"})))
        .await;
    assert_eq!(code, StatusCode::CREATED, "{created}");
    let bus = daemon.bus();
    bus.schemas()
        .register(wrath_adapter_sdk::schemas::switch_schema())
        .unwrap();
    let status = SchemaName::parse("adaptive_lighting.zone@1").unwrap();
    let zone = Path::new(format!(
        "/adaptive_lighting/{}",
        wrath_routines::rooms::name_id("Gästrum")
    ))
    .unwrap();
    for i in 1..=2 {
        let light = bus
            .paths()
            .register_owned(
                Path::new(format!("/lights/lamp{i}")).unwrap(),
                vec![SchemaName::parse("switch@1").unwrap()],
                vec![SchemaName::parse("brightness@1").unwrap()],
                wrath_core::PrincipalId::new("/adapters/lights").unwrap(),
            )
            .unwrap();
        let (code, body) = api
            .call(
                Method::PUT,
                &format!("/v1/devices/{}/room", light.id),
                Some(json!({"room":created["room"]["id"]})),
            )
            .await;
        assert_eq!(code, StatusCode::OK, "{body}");
        if i == 1 {
            let (code, added) = api
                .call(
                    Method::POST,
                    "/v1/integrations/adaptive_lighting",
                    Some(json!({"values":{"rooms":[{"name":"Gästrum"}]}})),
                )
                .await;
            assert_eq!(code, StatusCode::CREATED, "{added}");
            let (_, settings) = api
                .call(
                    Method::GET,
                    "/v1/integrations/adaptive_lighting/settings",
                    None,
                )
                .await;
            assert_eq!(
                settings["values"]["rooms"][0]["name"], "Gästrum",
                "{settings}"
            );
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while !bus
                .paths()
                .resolve(&zone)
                .and_then(|id| bus.retained_event(id, &status))
                .is_some_and(|e| e.payload["light_count"] == i)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    daemon.shutdown().await.unwrap();
}
