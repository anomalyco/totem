//! End to end: removing an integration forgets what the person gave its devices.
//!
//! Before, the name and room given to a device stayed in the home's rooms after its integration
//! was removed, so adding the same integration again later showed the old name instead of the
//! one just typed, and put the device back in the old room. Removing and adding again by
//! mistake is what backups are for, not leftovers.

use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_forgets_0123456789";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-forgets-e2e-{}", uuid::Uuid::now_v7()));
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
bus_id = "forgets-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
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

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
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
        let body = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).expect("json body") };
        (status, body)
    }

}


impl Api {
    /// The one Shelly device listed, once it is.
    async fn one_device(&self) -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let (status, body) = self.call(reqwest::Method::GET, "/v1/devices", None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let shelly: Vec<Value> = body["devices"]
                .as_array()
                .expect("devices")
                .iter()
                .filter(|device| device["path"].as_str().is_some_and(|path| path.starts_with("/shelly/")))
                .cloned()
                .collect();
            if let [only] = shelly.as_slice() {
                return only.clone();
            }
            assert!(tokio::time::Instant::now() < deadline, "listed {shelly:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

#[tokio::test]
async fn removing_an_integration_forgets_the_names_and_rooms_given_to_its_devices() {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    let add = |name: &'static str| {
        let api = &api;
        async move {
            let (status, body) = api
                .call(
                    reqwest::Method::POST,
                    "/v1/integrations/shelly",
                    Some(json!({"values": {"devices": [{"name": name, "host": "127.0.0.1", "family": "switch"}]}})),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
    };
    add("Kitchen plug").await;
    let device = api.one_device().await;
    let id = device["id"].as_str().expect("id").to_owned();

    let (status, room) = api.call(reqwest::Method::POST, "/v1/rooms", Some(json!({"name": "Office"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{room}");
    let room_id = room["id"].as_str().or_else(|| room["room"]["id"].as_str()).expect("room id").to_owned();
    let (status, body) = api
        .call(reqwest::Method::PUT, &format!("/v1/devices/{id}/room"), Some(json!({"room": room_id})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .call(reqwest::Method::PATCH, &format!("/v1/devices/{id}"), Some(json!({"name": "Desk lamp"})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(api.one_device().await["name"], "Desk lamp");

    let (status, body) = api.call(reqwest::Method::DELETE, "/v1/integrations/shelly", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The same device typed in again: it is called what was just typed.
    add("Kitchen plug").await;
    let again = api.one_device().await;
    assert_eq!(again["name"], "Kitchen plug", "the old name came back: {again}");
    assert!(again["room"].is_null(), "the old room came back: {again}");

    let rooms = std::fs::read_to_string(dir.0.join("config/rooms.toml")).unwrap_or_default();
    assert!(!rooms.contains("Desk lamp"), "{rooms}");
    daemon.shutdown().await.expect("clean shutdown");
}
