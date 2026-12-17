//! End to end: a device keeps its id, as the API documents, on a real hub.
//!
//! Helpers switches are added through the app's routes. Their ids must stay the same when the
//! integration is turned off and on, and when the hub restarts over the same data folder; an
//! id saved before the restart must still address the device. Removing the integration
//! forgets the ids, so adding it again makes new devices.

use std::collections::BTreeMap;
use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_identity_0123456789";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-identity-e2e-{}", uuid::Uuid::now_v7()));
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
bus_id = "identity-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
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

    /// `path -> id` of every helpers switch listed.
    async fn helper_ids(&self) -> BTreeMap<String, String> {
        let (status, body) = self.call(reqwest::Method::GET, "/v1/devices", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["devices"]
            .as_array()
            .expect("devices")
            .iter()
            .filter_map(|device| {
                let path = device["path"].as_str()?;
                path.starts_with("/helpers/")
                    .then(|| (path.to_string(), device["id"].as_str().unwrap_or_default().to_string()))
            })
            .collect()
    }

    /// Waits until exactly `paths` are listed as helpers switches, and returns their ids.
    async fn listed(&self, paths: &[&str]) -> BTreeMap<String, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let ids = self.helper_ids().await;
            if ids.keys().map(String::as_str).eq(paths.iter().copied()) {
                return ids;
            }
            assert!(tokio::time::Instant::now() < deadline, "listed {ids:?}, waited for {paths:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

#[tokio::test]
async fn a_device_keeps_its_id_through_off_and_on_and_a_restart_until_its_integration_is_removed() {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    let both = ["/helpers/keep", "/helpers/one"];

    let (status, body) = api
        .call(
            reqwest::Method::POST,
            "/v1/integrations/helpers",
            Some(json!({"values": {"switches": [{"name": "One"}, {"name": "Keep"}]}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let first = api.listed(&both).await;

    for enabled in [false, true] {
        let (status, body) = api
            .call(reqwest::Method::PATCH, "/v1/integrations/helpers", Some(json!({"enabled": enabled})))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(api.listed(&both).await, first, "turning the integration off and on changed ids");

    daemon.shutdown().await.expect("clean shutdown");
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    assert_eq!(api.listed(&both).await, first, "a restart changed ids");

    // An id saved before the restart still addresses the device.
    let (status, body) = api
        .call(
            reqwest::Method::PATCH,
            &format!("/v1/devices/{}", first["/helpers/one"]),
            Some(json!({"name": "Porch"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Removing the integration forgets the ids: added again, it is a new device.
    let (status, body) = api.call(reqwest::Method::DELETE, "/v1/integrations/helpers", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .call(
            reqwest::Method::POST,
            "/v1/integrations/helpers",
            Some(json!({"values": {"switches": [{"name": "One"}]}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let again = api.listed(&["/helpers/one"]).await;
    assert_ne!(again["/helpers/one"], first["/helpers/one"]);
    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn an_integration_removed_while_the_hub_was_down_leaves_no_mounts() {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    let (status, body) = api
        .call(
            reqwest::Method::POST,
            "/v1/integrations/helpers",
            Some(json!({"values": {"switches": [{"name": "Lamp"}]}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    api.listed(&["/helpers/lamp"]).await;
    let lamp = wrath_core::Path::new("/helpers/lamp").unwrap();
    assert!(daemon.state_store().get_thing_by_path(&lamp).unwrap().is_some());
    daemon.shutdown().await.unwrap();

    std::fs::remove_file(dir.0.join("integrations/helpers.toml")).unwrap();
    let daemon = start(&dir.0).await;
    assert!(daemon.bus().paths().resolve(&lamp).is_none());
    assert!(daemon.state_store().get_thing_by_path(&lamp).unwrap().is_none());
    daemon.shutdown().await.unwrap();
}
