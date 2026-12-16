//! A Sony television that does not answer, added in the app with its pre-shared key, on a real
//! hub: the integration's status says the television did not answer, by the name it was given,
//! and what to check, never that its settings are wrong or that a debug log has the details.

use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_tv_not_answering_0123456789";
const VAULT_PASSPHRASE: &str = "wrath-e2e-tv-not-answering-vault-passphrase";

struct TempDir(PathBuf);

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
bus_id = "tv-not-answering-e2e"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sony_tv_that_does_not_answer_is_told_as_not_answering_never_as_bad_settings() {
    let dir = TempDir(std::env::temp_dir().join(format!("wrath-tv-e2e-{}", uuid::Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).expect("temporary directory");
    let daemon = DaemonRuntime::start_with_options(load(&dir.0), wrath_daemon::runtime::DaemonOptions {
        plugin_network: Some(wrath_daemon::plugins::PluginNetwork {
            lan_ranges: vec!["127.0.0.1/32".into()],
            bind: std::net::Ipv4Addr::LOCALHOST,
            broadcast: std::net::Ipv4Addr::LOCALHOST,
        }),
        ..Default::default()
    }).await.expect("hub starts");
    // Nothing listens on this computer's port 80.
    let (status, body) = call(
        &daemon,
        reqwest::Method::POST,
        "/v1/integrations/tv",
        Some(json!({ "values": { "devices": [{ "name": "Bedroom TV", "host": "127.0.0.1", "brand": "bravia", "key": "0000" }] } })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    let message = loop {
        let (_, body) = call(&daemon, reqwest::Method::GET, "/v1/integrations", None).await;
        let tv = body["integrations"]
            .as_array()
            .and_then(|list| list.iter().find(|item| item["id"] == json!("tv")))
            .cloned()
            .unwrap_or(Value::Null);
        if let Some(message) = tv["message"].as_str().filter(|_| tv["state"] != json!("starting")) {
            break message.to_string();
        }
        assert!(tokio::time::Instant::now() < deadline, "the television never read as not answering: {tv}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(!message.contains("Check them") && !message.contains("debug log"), "{message}");
    // It names the television as it was typed, and says what to check, in one sentence.
    assert_eq!(
        message,
        "Bedroom TV is not answering: check that it is switched on and connected to the network, and that its address in the integration's settings is right"
    );
    daemon.shutdown().await.expect("clean shutdown");
}
