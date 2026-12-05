//! Adding Apple Home on a real hub: what the add answers must be true.
//!
//! The bridge's port is chosen in the form. When another program already holds it, the add
//! answers at once that the integration is not working and why, instead of "running" followed
//! by a quiet switch to retrying a few seconds later.

use std::path::{Path as FsPath, PathBuf};

use reqwest::StatusCode;
use serde_json::{json, Value};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "totem_e2e_root_token_apple_home_0123456789";
const VAULT_PASSPHRASE: &str = "totem-e2e-apple-home-vault";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-apple-home-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env(name: &str) -> Option<String> {
    match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    }
}

/// A hub with its own parts only.
fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "apple-home-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{TOTEM_VAULT_KEY}}"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, env).expect("fixture config")
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_apple_home_on_a_port_in_use_says_so_at_once() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(config(&dir.0)).await.expect("hub starts");
    // Another program holds the port the form asks for.
    let holder = std::net::TcpListener::bind("127.0.0.1:0").expect("hold a port");
    let port = holder.local_addr().expect("held port").port();

    let response = reqwest::Client::new()
        .post(format!("http://{}/v1/integrations/homekit", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "values": { "port": port, "listen_address": "127.0.0.1" } }))
        .send()
        .await
        .expect("add request");
    let status = response.status();
    let body: Value = response.json().await.expect("JSON body");
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let integration = &body["integration"];
    assert_eq!(integration["state"], json!("retrying"), "{body}");
    let message = integration["message"].as_str().unwrap_or_default();
    assert!(message.contains("already in use"), "{body}");

    // Nothing was paired or created for a bridge that never listened.
    assert!(
        !dir.0.join("homekit-pairings.json").exists(),
        "no pairing file for a bridge that could not listen"
    );
    drop(holder);
    daemon.shutdown().await.expect("hub stops");
}
