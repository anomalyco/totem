//! End-to-end tests for field hardware wiring and documentation guarantees:
//!
//! 1. Hue adapter state_dir wiring and UTF-8 room display in `totem-daemon`:
//!    `<data_dir>/hue-paths.json` is written on disk and preserves Hue paths and Thing IDs
//!    across daemon restarts even after renaming on the bridge (including UTF-8 names),
//!    while `name@1` updates to the new name and a Hue room named "Gästrum" appears verbatim
//!    as "Gästrum" (never "G Strum") in `GET /v1/devices` and `GET /v1/rooms`.
//! 2. Hub-side Matter commissionable discovery (`GET /v1/admin/matter/discover`):
//!    owner/admin auth enforcement (`401` unauth/invalid, `403` non-owner), query validation
//!    (`discriminator > 4095` -> `400`), `timeout_ms` adherence, and exact JSON response DTO.
//! 3. `docs/configuration.md`: documents `[matter]` `paa_trust_dir` / `cd_trust_dir` and
//!    accurate `[discovery]` defaults (`search = true`, `max_active_candidates = 128`) with
//!    no em dashes or middle dots.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode as AxumStatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use totem_adapter_hue::HUE_APP_KEY_HEADER;
use totem_adapter_state::PrincipalRole;
use totem_core::PrincipalId;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_field_hw_wiring_01234567";
const HUE_APP_KEY: &str = "totem-e2e-hue-application-key-1234";

const DEV_LAMP_ID: &str = "40000000-0000-4000-8000-000000000001";
const LIGHT_LAMP_ID: &str = "40000000-0000-4000-8000-000000000301";

const DEV_GASTRUM_LAMP_ID: &str = "40000000-0000-4000-8000-000000000011";
const ROOM_GASTRUM_ID: &str = "40000000-0000-4000-8000-000000000111";
const GROUPED_GASTRUM_ID: &str = "40000000-0000-4000-8000-000000000211";
const LIGHT_GASTRUM_LAMP_ID: &str = "40000000-0000-4000-8000-000000000311";
const SCENE_GASTRUM_DIMRAD_ID: &str = "40000000-0000-4000-8000-000000000511";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "totem-field-hw-{tag}-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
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

#[derive(Clone)]
struct MockHueBridge {
    collections: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl MockHueBridge {
    fn new(light_name: &str) -> Self {
        let mut collections = BTreeMap::new();
        collections.insert(
            "device".to_string(),
            json!([{
                "id": DEV_LAMP_ID,
                "metadata": { "name": format!("{light_name} Device") },
                "services": [{ "rid": LIGHT_LAMP_ID, "rtype": "light" }]
            }]),
        );
        collections.insert("room".to_string(), json!([]));
        collections.insert("zone".to_string(), json!([]));
        collections.insert(
            "light".to_string(),
            json!([{
                "id": LIGHT_LAMP_ID,
                "type": "light",
                "owner": { "rid": DEV_LAMP_ID, "rtype": "device" },
                "metadata": { "name": light_name, "archetype": "table_shade" },
                "on": { "on": true },
                "dimming": { "brightness": 70.0 }
            }]),
        );
        collections.insert("motion".to_string(), json!([]));
        collections.insert("temperature".to_string(), json!([]));
        collections.insert("light_level".to_string(), json!([]));
        collections.insert("contact".to_string(), json!([]));
        collections.insert("button".to_string(), json!([]));
        collections.insert("device_power".to_string(), json!([]));
        collections.insert("scene".to_string(), json!([]));
        Self {
            collections: Arc::new(Mutex::new(collections)),
        }
    }

    fn with_gastrum_room(light_name: &str) -> Self {
        let mut collections = BTreeMap::new();
        collections.insert(
            "device".to_string(),
            json!([{
                "id": DEV_GASTRUM_LAMP_ID,
                "metadata": { "name": format!("{light_name} Device") },
                "services": [{ "rid": LIGHT_GASTRUM_LAMP_ID, "rtype": "light" }]
            }]),
        );
        collections.insert(
            "room".to_string(),
            json!([{
                "id": ROOM_GASTRUM_ID,
                "metadata": { "name": "Gästrum", "archetype": "bedroom" },
                "children": [{ "rid": DEV_GASTRUM_LAMP_ID, "rtype": "device" }],
                "services": [{ "rid": GROUPED_GASTRUM_ID, "rtype": "grouped_light" }]
            }]),
        );
        collections.insert("zone".to_string(), json!([]));
        collections.insert(
            "light".to_string(),
            json!([{
                "id": LIGHT_GASTRUM_LAMP_ID,
                "type": "light",
                "owner": { "rid": DEV_GASTRUM_LAMP_ID, "rtype": "device" },
                "metadata": { "name": light_name, "archetype": "ceiling_round" },
                "on": { "on": true },
                "dimming": { "brightness": 80.0 }
            }]),
        );
        collections.insert("motion".to_string(), json!([]));
        collections.insert("temperature".to_string(), json!([]));
        collections.insert("light_level".to_string(), json!([]));
        collections.insert("contact".to_string(), json!([]));
        collections.insert("button".to_string(), json!([]));
        collections.insert("device_power".to_string(), json!([]));
        collections.insert(
            "scene".to_string(),
            json!([{
                "id": SCENE_GASTRUM_DIMRAD_ID,
                "type": "scene",
                "metadata": { "name": "Dimrad" },
                "group": { "rid": ROOM_GASTRUM_ID, "rtype": "room" },
                "status": { "active": "inactive" }
            }]),
        );
        Self {
            collections: Arc::new(Mutex::new(collections)),
        }
    }

    fn rename_gastrum_light(&self, new_name: &str) {
        let mut guard = self.collections.lock().expect("lock mock hue collections");
        guard.insert(
            "device".to_string(),
            json!([{
                "id": DEV_GASTRUM_LAMP_ID,
                "metadata": { "name": format!("{new_name} Device") },
                "services": [{ "rid": LIGHT_GASTRUM_LAMP_ID, "rtype": "light" }]
            }]),
        );
        guard.insert(
            "light".to_string(),
            json!([{
                "id": LIGHT_GASTRUM_LAMP_ID,
                "type": "light",
                "owner": { "rid": DEV_GASTRUM_LAMP_ID, "rtype": "device" },
                "metadata": { "name": new_name, "archetype": "ceiling_round" },
                "on": { "on": true },
                "dimming": { "brightness": 80.0 }
            }]),
        );
    }

    fn rename_light(&self, new_name: &str) {
        let mut guard = self.collections.lock().expect("lock mock hue collections");
        guard.insert(
            "device".to_string(),
            json!([{
                "id": DEV_LAMP_ID,
                "metadata": { "name": format!("{new_name} Device") },
                "services": [{ "rid": LIGHT_LAMP_ID, "rtype": "light" }]
            }]),
        );
        guard.insert(
            "light".to_string(),
            json!([{
                "id": LIGHT_LAMP_ID,
                "type": "light",
                "owner": { "rid": DEV_LAMP_ID, "rtype": "device" },
                "metadata": { "name": new_name, "archetype": "table_shade" },
                "on": { "on": true },
                "dimming": { "brightness": 70.0 }
            }]),
        );
    }

    fn authorised(headers: &HeaderMap) -> bool {
        headers
            .get(HUE_APP_KEY_HEADER)
            .and_then(|v| v.to_str().ok())
            == Some(HUE_APP_KEY)
    }
}

async fn start_mock_hue_bridge(light_name: &str) -> (String, MockHueBridge) {
    start_mock_hue_bridge_with(MockHueBridge::new(light_name)).await
}

async fn start_mock_hue_bridge_with(bridge: MockHueBridge) -> (String, MockHueBridge) {
    let router = Router::new()
        .route(
            "/clip/v2/resource/{collection}",
            get(
                |State(st): State<MockHueBridge>,
                 headers: HeaderMap,
                 AxumPath(collection): AxumPath<String>| async move {
                    if !MockHueBridge::authorised(&headers) {
                        return AxumStatusCode::FORBIDDEN.into_response();
                    }
                    let data = st
                        .collections
                        .lock()
                        .expect("lock")
                        .get(&collection)
                        .cloned();
                    match data {
                        Some(data) => Json(json!({ "errors": [], "data": data })).into_response(),
                        None => AxumStatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            "/eventstream/clip/v2",
            get(|headers: HeaderMap| async move {
                if !MockHueBridge::authorised(&headers) {
                    return AxumStatusCode::FORBIDDEN.into_response();
                }
                std::future::pending::<()>().await;
                AxumStatusCode::OK.into_response()
            }),
        )
        .with_state(bridge.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock hue bridge");
    let addr = listener.local_addr().expect("mock hue addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), bridge)
}

fn env_lookup(name: &str) -> Option<String> {
    match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_HUE_KEY" => Some(HUE_APP_KEY.to_string()),
        _ => None,
    }
}

fn daemon_config(data_dir: &FsPath, extra_toml: &str) -> DaemonConfig {
    let dir_str = data_dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "field-hw-wiring-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir_str}"
state_db = "{dir_str}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

{extra_toml}
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, env_lookup).expect("valid fixture config")
}

async fn wait_for_hue_light(daemon: &RunningDaemon, expected_name: &str) -> Value {
    let client = reqwest::Client::new();
    let url = format!("http://{}/v1/devices", daemon.http_addr());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let resp = client
            .get(&url)
            .bearer_auth(ROOT_TOKEN)
            .send()
            .await
            .expect("GET /v1/devices");
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.expect("devices json");
        let devices = body["devices"].as_array().expect("devices array");
        if let Some(dev) = devices.iter().find(|d| {
            d["path"]
                .as_str()
                .is_some_and(|p| p.starts_with("/hue/lights/"))
                && d["own_name"].as_str() == Some(expected_name)
        }) {
            return dev.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Hue light named {expected_name:?}; devices={devices:?}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hue_adapter_persists_path_allocations_across_daemon_restart_and_rename() {
    let dir = TempDir::new("hue-persist");
    let (hue_base_url, bridge) = start_mock_hue_bridge("Kitchen Lamp").await;
    let hue_section = format!(
        r#"
[hue]
enabled = true
base_url = "{hue_base_url}"
application_key = "${{TOTEM_HUE_KEY}}"
allow_insecure_http = true
allowed_cidrs = ["127.0.0.1/32"]
"#
    );
    let config = daemon_config(dir.path(), &hue_section);

    // 1. Start real RunningDaemon against mock Hue bridge with "Kitchen Lamp".
    let first_daemon = DaemonRuntime::start(config.clone())
        .await
        .expect("first daemon starts");
    let first_light = wait_for_hue_light(&first_daemon, "Kitchen Lamp").await;
    let first_path = first_light["path"]
        .as_str()
        .expect("first path")
        .to_string();
    let first_id = first_light["id"]
        .as_str()
        .expect("first id")
        .to_string();
    assert_eq!(first_path, "/hue/lights/kitchen-lamp");
    assert_eq!(first_light["name"], json!("Kitchen Lamp"));
    assert_eq!(first_light["own_name"], json!("Kitchen Lamp"));

    // 2. Verify <data_dir>/hue-paths.json was created on disk with the mapping.
    let paths_file = dir.path().join("hue-paths.json");
    assert!(
        paths_file.exists(),
        "expected {} to be written by totem-daemon Hue wiring",
        paths_file.display()
    );
    let saved_json: Value = serde_json::from_str(
        &std::fs::read_to_string(&paths_file).expect("read hue-paths.json"),
    )
    .expect("valid JSON in hue-paths.json");
    assert_eq!(
        saved_json["paths"][format!("light/{LIGHT_LAMP_ID}")],
        json!("/hue/lights/kitchen-lamp"),
        "hue-paths.json must persist rid -> path mapping: {saved_json}"
    );

    // 3. Stop daemon, rename the light to "Café Lamp" on the mock Hue bridge, and restart.
    first_daemon
        .shutdown()
        .await
        .expect("first daemon shuts down cleanly");
    bridge.rename_light("Café Lamp");

    let second_daemon = DaemonRuntime::start(config)
        .await
        .expect("second daemon starts");
    let second_light = wait_for_hue_light(&second_daemon, "Café Lamp").await;
    let second_path = second_light["path"]
        .as_str()
        .expect("second path")
        .to_string();
    let second_id = second_light["id"]
        .as_str()
        .expect("second id")
        .to_string();

    // 4. Verify exact same path & Thing ID while name@1 updates to "Café Lamp".
    assert_eq!(
        second_path, first_path,
        "renamed Hue light must keep its original Totem path across daemon restart"
    );
    assert_eq!(
        second_id, first_id,
        "renamed Hue light must keep its exact Totem device ID across daemon restart"
    );
    assert_eq!(second_light["name"], json!("Café Lamp"));
    assert_eq!(second_light["own_name"], json!("Café Lamp"));

    // Ensure no duplicate light was created at /hue/lights/caf-lamp.
    let all_devices: Value = reqwest::Client::new()
        .get(format!("http://{}/v1/devices", second_daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/devices")
        .json()
        .await
        .expect("devices json");
    let hue_lights: Vec<&Value> = all_devices["devices"]
        .as_array()
        .expect("devices array")
        .iter()
        .filter(|d| {
            d["path"]
                .as_str()
                .is_some_and(|p| p.starts_with("/hue/lights/"))
        })
        .collect();
    assert_eq!(
        hue_lights.len(),
        1,
        "must not duplicate light on rename: {hue_lights:?}"
    );

    second_daemon
        .shutdown()
        .await
        .expect("second daemon shuts down cleanly");
}

async fn wait_for_gastrum_devices(
    daemon: &RunningDaemon,
    expected_light_name: &str,
) -> (Value, Value, Value, Value) {
    let client = reqwest::Client::new();
    let devices_url = format!("http://{}/v1/devices", daemon.http_addr());
    let rooms_url = format!("http://{}/v1/rooms", daemon.http_addr());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let dev_resp = client
            .get(&devices_url)
            .bearer_auth(ROOT_TOKEN)
            .send()
            .await
            .expect("GET /v1/devices");
        assert_eq!(dev_resp.status(), StatusCode::OK);
        let dev_body: Value = dev_resp.json().await.expect("devices json");
        let devices = dev_body["devices"].as_array().expect("devices array");

        let room_dev = devices
            .iter()
            .find(|d| d["path"].as_str() == Some("/hue/rooms/g-strum"));
        let light_dev = devices
            .iter()
            .find(|d| d["path"].as_str() == Some("/hue/rooms/g-strum/taklampa"));
        let scene_dev = devices
            .iter()
            .find(|d| d["path"].as_str() == Some("/hue/rooms/g-strum/scenes/dimrad"));

        if let (Some(room_dev), Some(light_dev), Some(scene_dev)) = (room_dev, light_dev, scene_dev)
        {
            if room_dev["own_name"].as_str() == Some("Gästrum")
                && light_dev["own_name"].as_str() == Some(expected_light_name)
                && scene_dev["own_name"].as_str() == Some("Dimrad")
            {
                let rooms_resp = client
                    .get(&rooms_url)
                    .bearer_auth(ROOT_TOKEN)
                    .send()
                    .await
                    .expect("GET /v1/rooms");
                assert_eq!(rooms_resp.status(), StatusCode::OK);
                let rooms_body: Value = rooms_resp.json().await.expect("rooms json");
                let room_dev = room_dev.clone();
                let light_dev = light_dev.clone();
                return (dev_body, room_dev, light_dev, rooms_body);
            }
        }

        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Gästrum Hue room/light/scene; devices={devices:?}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hue_utf8_room_gastrum_appears_verbatim_in_daemon_api_and_persists_paths() {
    let dir = TempDir::new("hue-gastrum-e2e");
    let (hue_base_url, bridge) =
        start_mock_hue_bridge_with(MockHueBridge::with_gastrum_room("Taklampa")).await;
    let hue_section = format!(
        r#"
[hue]
enabled = true
base_url = "{hue_base_url}"
application_key = "${{TOTEM_HUE_KEY}}"
allow_insecure_http = true
allowed_cidrs = ["127.0.0.1/32"]
"#
    );
    let config = daemon_config(dir.path(), &hue_section);

    // 1. Start real RunningDaemon against mock Hue bridge containing room "Gästrum".
    let first_daemon = DaemonRuntime::start(config.clone())
        .await
        .expect("first daemon starts");
    let (first_devices_body, first_room_dev, first_light_dev, first_rooms_body) =
        wait_for_gastrum_devices(&first_daemon, "Taklampa").await;

    let first_devices = first_devices_body["devices"]
        .as_array()
        .expect("devices array");
    let first_scene_dev = first_devices
        .iter()
        .find(|d| d["path"].as_str() == Some("/hue/rooms/g-strum/scenes/dimrad"))
        .expect("Gästrum scene present");

    // Verify /v1/devices exposes "Gästrum" verbatim and never leaks "G Strum".
    assert_eq!(first_room_dev["name"], json!("Gästrum"));
    assert_eq!(first_room_dev["own_name"], json!("Gästrum"));
    assert_eq!(first_room_dev["room"], json!("Gästrum"));
    assert_eq!(first_room_dev["room_id"], json!("g-strum"));

    assert_eq!(first_light_dev["name"], json!("Taklampa"));
    assert_eq!(first_light_dev["own_name"], json!("Taklampa"));
    assert_eq!(first_light_dev["room"], json!("Gästrum"));
    assert_eq!(first_light_dev["room_id"], json!("g-strum"));

    assert_eq!(first_scene_dev["name"], json!("Dimrad"));
    assert_eq!(first_scene_dev["own_name"], json!("Dimrad"));
    assert_eq!(first_scene_dev["room"], json!("Gästrum"));
    assert_eq!(first_scene_dev["room_id"], json!("g-strum"));

    for dev in first_devices {
        assert_ne!(dev["name"], json!("G Strum"), "must not leak G Strum: {dev}");
        assert_ne!(
            dev["own_name"],
            json!("G Strum"),
            "must not leak G Strum: {dev}"
        );
        assert_ne!(dev["room"], json!("G Strum"), "must not leak G Strum: {dev}");
    }

    // Verify /v1/rooms exposes "Gästrum" verbatim and never "G Strum".
    let first_rooms = first_rooms_body["rooms"].as_array().expect("rooms array");
    assert!(
        first_rooms.iter().any(|r| {
            r["id"] == json!("g-strum")
                && r["name"] == json!("Gästrum")
                && r["device_count"] == json!(3)
        }),
        "expected Gästrum with 3 devices in GET /v1/rooms, got {first_rooms:?}"
    );
    assert!(
        !first_rooms.iter().any(|r| r["name"] == json!("G Strum")),
        "GET /v1/rooms must not contain G Strum: {first_rooms:?}"
    );

    let first_room_id = first_room_dev["id"].as_str().expect("room id").to_string();
    let first_light_id = first_light_dev["id"]
        .as_str()
        .expect("light id")
        .to_string();
    let first_scene_id = first_scene_dev["id"]
        .as_str()
        .expect("scene id")
        .to_string();

    // 2. Verify <data_dir>/hue-paths.json persists room, light, and scene paths.
    let paths_file = dir.path().join("hue-paths.json");
    assert!(
        paths_file.exists(),
        "expected {} to be written by totem-daemon Hue wiring",
        paths_file.display()
    );
    let saved_json: Value = serde_json::from_str(
        &std::fs::read_to_string(&paths_file).expect("read hue-paths.json"),
    )
    .expect("valid JSON in hue-paths.json");
    assert_eq!(
        saved_json["paths"][format!("room/{ROOM_GASTRUM_ID}")],
        json!("/hue/rooms/g-strum"),
        "hue-paths.json must persist room rid -> path: {saved_json}"
    );
    assert_eq!(
        saved_json["paths"][format!("light/{LIGHT_GASTRUM_LAMP_ID}")],
        json!("/hue/rooms/g-strum/taklampa"),
        "hue-paths.json must persist light rid -> path: {saved_json}"
    );
    assert_eq!(
        saved_json["paths"][format!("scene/{SCENE_GASTRUM_DIMRAD_ID}")],
        json!("/hue/rooms/g-strum/scenes/dimrad"),
        "hue-paths.json must persist scene rid -> path: {saved_json}"
    );

    // 3. Restart daemon after renaming the room's light to "Sänglampa"; verify paths,
    //    Thing IDs, and verbatim "Gästrum" room display are preserved across restart.
    first_daemon
        .shutdown()
        .await
        .expect("first daemon shuts down cleanly");
    bridge.rename_gastrum_light("Sänglampa");

    let second_daemon = DaemonRuntime::start(config)
        .await
        .expect("second daemon starts");
    let (second_devices_body, second_room_dev, second_light_dev, second_rooms_body) =
        wait_for_gastrum_devices(&second_daemon, "Sänglampa").await;

    let second_devices = second_devices_body["devices"]
        .as_array()
        .expect("devices array");
    let second_scene_dev = second_devices
        .iter()
        .find(|d| d["path"].as_str() == Some("/hue/rooms/g-strum/scenes/dimrad"))
        .expect("Gästrum scene preserved across restart");

    assert_eq!(second_room_dev["id"], json!(first_room_id));
    assert_eq!(second_light_dev["id"], json!(first_light_id));
    assert_eq!(second_scene_dev["id"], json!(first_scene_id));
    assert_eq!(second_light_dev["path"], json!("/hue/rooms/g-strum/taklampa"));
    assert_eq!(second_light_dev["name"], json!("Sänglampa"));
    assert_eq!(second_light_dev["room"], json!("Gästrum"));
    assert_eq!(second_light_dev["room_id"], json!("g-strum"));
    assert_eq!(second_room_dev["name"], json!("Gästrum"));
    assert_eq!(second_scene_dev["room"], json!("Gästrum"));

    let second_rooms = second_rooms_body["rooms"].as_array().expect("rooms array");
    assert!(
        second_rooms.iter().any(|r| {
            r["id"] == json!("g-strum")
                && r["name"] == json!("Gästrum")
                && r["device_count"] == json!(3)
        }),
        "expected Gästrum with 3 devices after restart, got {second_rooms:?}"
    );
    assert!(
        !second_rooms.iter().any(|r| r["name"] == json!("G Strum")),
        "GET /v1/rooms must not contain G Strum after restart: {second_rooms:?}"
    );

    second_daemon
        .shutdown()
        .await
        .expect("second daemon shuts down cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_matter_discover_auth_validation_and_dto_e2e() {
    let dir = TempDir::new("matter-discover");
    let config = daemon_config(dir.path(), "");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon starts");
    let base = format!("http://{}", daemon.http_addr());
    let client = reqwest::Client::new();

    // 1. Unauthenticated request -> 401.
    let unauth = client
        .get(format!("{base}/v1/admin/matter/discover?timeout_ms=200"))
        .send()
        .await
        .expect("unauth request");
    assert_eq!(
        unauth.status(),
        StatusCode::UNAUTHORIZED,
        "unauthenticated GET /v1/admin/matter/discover must return 401"
    );

    // 2. Invalid bearer token -> 401.
    let bad_tok = client
        .get(format!("{base}/v1/admin/matter/discover?timeout_ms=200"))
        .bearer_auth("totem_p_not_a_real_token")
        .send()
        .await
        .expect("bad token request");
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // 3. Non-owner member token (Family) -> 403.
    let family_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/alex").expect("principal"),
            PrincipalRole::Family,
            "Alex",
        )
        .expect("mint family token")
        .bearer_token;
    let family_resp = client
        .get(format!("{base}/v1/admin/matter/discover?timeout_ms=200"))
        .bearer_auth(&family_token)
        .send()
        .await
        .expect("family request");
    assert_eq!(
        family_resp.status(),
        StatusCode::FORBIDDEN,
        "non-owner Family member must receive 403"
    );

    // 4. Invalid discriminator (> 4095) -> 400.
    let bad_disc = client
        .get(format!(
            "{base}/v1/admin/matter/discover?discriminator=4096&timeout_ms=200"
        ))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("bad discriminator request");
    assert_eq!(
        bad_disc.status(),
        StatusCode::BAD_REQUEST,
        "discriminator > 4095 must return 400"
    );

    // 5. Authenticated owner request respects short timeout_ms and returns { nodes, warnings }.
    let started = Instant::now();
    let owner_resp = client
        .get(format!("{base}/v1/admin/matter/discover?timeout_ms=200"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("owner request");
    let elapsed = started.elapsed();
    assert_eq!(owner_resp.status(), StatusCode::OK);
    assert!(
        elapsed < Duration::from_millis(2000),
        "short timeout_ms=200 must complete promptly, took {elapsed:?}"
    );
    let body: Value = owner_resp.json().await.expect("discover json");
    assert!(
        body["nodes"].is_array(),
        "response must contain nodes array: {body}"
    );
    assert!(
        body["warnings"].is_array(),
        "response must contain warnings array: {body}"
    );

    // 6. Authenticated Admin principal with valid discriminator filter -> 200.
    let admin_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/pat").expect("principal"),
            PrincipalRole::Admin,
            "Pat",
        )
        .expect("mint admin token")
        .bearer_token;
    let admin_resp = client
        .get(format!(
            "{base}/v1/admin/matter/discover?discriminator=3840&timeout_ms=200"
        ))
        .bearer_auth(&admin_token)
        .send()
        .await
        .expect("admin request");
    assert_eq!(admin_resp.status(), StatusCode::OK);
    let admin_body: Value = admin_resp.json().await.expect("admin discover json");
    assert!(admin_body["nodes"].is_array());
    assert!(admin_body["warnings"].is_array());

    // 7. Non-GET method -> 405.
    let post_resp = client
        .post(format!("{base}/v1/admin/matter/discover"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("post request");
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    daemon.shutdown().await.expect("daemon shuts down cleanly");
}

#[test]
fn configuration_docs_cover_matter_trust_dirs_and_discovery_defaults() {
    let root = FsPath::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let doc = std::fs::read_to_string(root.join("docs/configuration.md"))
        .expect("read docs/configuration.md");

    assert!(
        !doc.contains('\u{2014}'),
        "docs/configuration.md must not contain em dashes"
    );
    assert!(
        !doc.contains('\u{00B7}'),
        "docs/configuration.md must not contain middle dots"
    );

    assert!(
        doc.contains("paa_trust_dir"),
        "docs/configuration.md must document [matter] paa_trust_dir"
    );
    assert!(
        doc.contains("cd_trust_dir"),
        "docs/configuration.md must document [matter] cd_trust_dir"
    );
    assert!(
        doc.contains("`[matter]`"),
        "docs/configuration.md must have a [matter] section"
    );
    assert!(
        doc.contains("`search`"),
        "docs/configuration.md must document [discovery] search"
    );
    assert!(
        doc.contains("`128`"),
        "docs/configuration.md must document max_active_candidates default of 128"
    );
    assert!(
        !doc.contains("| `max_active_candidates` | `64` |"),
        "docs/configuration.md must no longer claim max_active_candidates defaults to 64"
    );
}