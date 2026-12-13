//! An assistant's toggles, many at once, on a real hub: the hub decides each one, so the
//! switch flips once per toggle and every answer is the state that toggle left.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value};
use totem_adapter_state::PrincipalRole;
use totem_core::{Path, PrincipalId, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use totem_mcp::McpServer;
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_assistant_toggles_01";
/// Toggles sent at once: odd, and below the hub's cap on one sender's waiting requests (64).
const TOGETHER: usize = 41;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hub_config(dir: &std::path::Path) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "totem-assistant-toggles"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "/helpers/porch-light"
name = "Porch light"
initial = false
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .unwrap()
}

async fn call(server: &McpServer, name: &str, arguments: Value) -> (bool, Value) {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    })
    .to_string();
    let response = server.handle_raw_message(&raw).await.expect("a response");
    let result = response.result.expect("a tool result");
    let text = result["content"][0]["text"].as_str().unwrap();
    (result["isError"].as_bool().unwrap_or(false), serde_json::from_str(text).unwrap())
}

fn porch_light_on(daemon: &RunningDaemon) -> bool {
    let bus = daemon.bus();
    let thing = bus.paths().resolve(&Path::new("/helpers/porch-light").unwrap()).unwrap();
    bus.retained_event(thing, &SchemaName::parse("switch@1").unwrap()).unwrap().payload["on"]
        .as_bool()
        .unwrap()
}

fn assistant(daemon: &RunningDaemon, id: &str, role: PrincipalRole) -> McpServer {
    let token = daemon
        .state_store()
        .mint_principal(PrincipalId::new(id).unwrap(), role, "Assistant")
        .unwrap()
        .bearer_token;
    let url = format!("http://{}", daemon.http_addr());
    McpServer::try_new(url.as_str(), token.as_str()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn toggles_at_once_each_flip_the_switch_and_answer_the_state_they_left() {
    let dir = TempDir(std::env::temp_dir().join(format!("totem-mcp-toggles-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    // Spread the burst across two agents so neither exceeds the household rate ceiling.
    let agents = ["one", "two"].map(|name| Arc::new(assistant(
        &daemon, &format!("/principals/{name}"), PrincipalRole::Agent)));

    let (failed,preview) = call(&agents[0],"control_device",
        json!({"device":"Porch light","action":"toggle","dry_run":true})).await;
    assert!(!failed,"{preview}");
    assert_eq!(preview["would_apply"][0]["schema"],"switch.toggle.request@1","{preview}");
    assert!(!porch_light_on(&daemon));

    let calls: Vec<_> = (0..TOGETHER)
        .map(|i| {
            let agent = Arc::clone(&agents[i % agents.len()]);
            tokio::spawn(async move {
                call(&agent, "control_device", json!({ "device": "Porch light", "action": "toggle" })).await
            })
        })
        .collect();
    let mut on = 0usize;
    for task in calls {
        let (failed, body) = task.await.unwrap();
        assert!(!failed, "a toggle failed: {body}");
        match body["message"].as_str() {
            Some("Porch light is on") => on += 1,
            Some("Porch light is off") => {}
            other => panic!("unexpected answer {other:?}: {body}"),
        }
    }
    assert_eq!(on, TOGETHER.div_ceil(2), "each toggle answers the state it left, one after another");
    assert!(porch_light_on(&daemon), "{TOGETHER} toggles from off end on");

    // An assistant role that may turn the light on and off may toggle it too: the hub toggles
    // it as the assistant (decision 0008).
    let agent = assistant(&daemon, "/principals/kitchen-assistant", PrincipalRole::Agent);
    let (failed, body) = call(&agent, "control_device", json!({ "device": "Porch light", "action": "toggle" })).await;
    assert!(!failed, "{body}");
    assert_eq!(body["message"], json!("Porch light is off"), "{body}");
    assert!(!porch_light_on(&daemon));
    let (failed, body) = call(&agent, "control_device", json!({ "device": "Porch light", "action": "turn_on" })).await;
    assert!(!failed, "{body}");
    assert!(porch_light_on(&daemon));
    let light = daemon.bus().paths().resolve(&Path::new("/helpers/porch-light").unwrap()).unwrap();
    daemon.state_store().set_protected_load(daemon.bus(), light, true).unwrap();
    for dry_run in [true, false] {
        let (_, body) = call(&agent, "control_device", json!({
            "device": "Porch light", "action": "toggle", "dry_run": dry_run
        })).await;
        assert_eq!(body["reason"], "protected_load_requires_approval", "{body}");
        assert!(porch_light_on(&daemon));
        assert_eq!(daemon.bus().pending_ask_count(), 0);
    }
    daemon.shutdown().await.unwrap();
}
