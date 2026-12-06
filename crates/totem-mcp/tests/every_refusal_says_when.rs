//! Every refusal for too many changes says when to try again, in seconds, whatever the
//! change: a toggle (which the hub's routines engine makes for the assistant) as much as
//! setting a value.

use std::path::{Path as FsPath, PathBuf};

use serde_json::{json, Value};
use totem_adapter_state::PrincipalRole;
use totem_core::PrincipalId;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;
use totem_mcp::McpServer;
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_refusal_says_when_01";

struct TempDir(PathBuf);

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
bus_id = "totem-refusal-says-when"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
definitions = []

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "/helpers/porch-light"
name = "Porch light"
initial = false

[[helpers.input_numbers]]
path = "/helpers/volume"
name = "Volume"
min = 0.0
max = 100.0
step = 1.0
initial = 20.0
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .unwrap()
}

async fn call(server: &McpServer, arguments: Value) -> Value {
    let raw = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "control_device", "arguments": arguments },
    })
    .to_string();
    let result = server.handle_raw_message(&raw).await.unwrap().result.unwrap();
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

/// The number of seconds a message says to wait, if it says so as "Try again in N seconds".
fn seconds_to_wait(message: &str) -> Option<u64> {
    let rest = message.split("Try again in ").nth(1)?;
    let (number, unit) = rest.split_once(' ')?;
    (unit.starts_with("second")).then(|| number.parse().ok()).flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_toggle_says_in_seconds_when_to_try_again_like_every_other_change() {
    let dir = TempDir(std::env::temp_dir().join(format!("totem-refusal-when-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    let token = daemon
        .state_store()
        .mint_principal(PrincipalId::new("/principals/assistant").unwrap(), PrincipalRole::Agent, "Assistant")
        .unwrap()
        .bearer_token;
    let assistant = McpServer::try_new(format!("http://{}", daemon.http_addr()), token).unwrap();

    // The one budget: toggles until one is refused.
    let mut refused = None;
    for _ in 0..40 {
        let body = call(&assistant, json!({ "device": "Porch light", "action": "toggle" })).await;
        if body["status"] != "ok" {
            refused = Some(body);
            break;
        }
    }
    let refused = refused.expect("the assistant's budget of changes never ran out");
    let message = refused["message"].as_str().unwrap();
    assert_eq!(refused["status"], "rate_limited", "{refused}");
    let wait = seconds_to_wait(message).unwrap_or_else(|| panic!("the toggle's refusal does not say when: {message}"));
    assert!((1..=60).contains(&wait), "{message}");
    assert!(!message.contains("in a moment"), "{message}");

    // Any other change says the same, the same way.
    let other = call(&assistant, json!({ "device": "Volume", "action": "set_value", "value": 33 })).await;
    assert_eq!(other["status"], "rate_limited", "{other}");
    assert!(seconds_to_wait(other["message"].as_str().unwrap()).is_some(), "{other}");

    daemon.shutdown().await.unwrap();
}
