//! What `list_devices` says a device can do is exactly what `control_device` does with it:
//! every action listed is accepted, and every action not listed is refused as not supported.
//! Walked on a real hub for every kind of switch, number, choice, counter, timer and group
//! that lives in the hub.

use std::path::{Path as FsPath, PathBuf};

use serde_json::{json, Value};
use totem_adapter_state::PrincipalRole;
use totem_core::PrincipalId;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;
use totem_mcp::McpServer;
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_what_a_device_can_do";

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
bus_id = "totem-what-a-device-can-do"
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
path = "/helpers/porch"
name = "Porch"
initial = false

[[helpers.input_booleans]]
path = "/helpers/hall"
name = "Hall"
initial = false

[[helpers.input_numbers]]
path = "/helpers/volume"
name = "Volume"
min = 0.0
max = 100.0
step = 1.0
initial = 20.0

[[helpers.input_selects]]
path = "/helpers/mode"
name = "Mode"
options = ["home", "away", "night"]

[[helpers.counters]]
path = "/helpers/visits"
name = "Visits"
initial = 0
step = 1

[[helpers.timers]]
path = "/helpers/tea"
name = "Tea timer"
duration_secs = 600.0

[[helpers.groups]]
path = "/helpers/both"
name = "Both"
kind = "switch"

[[helpers.groups.members]]
path = "/helpers/porch"
state_schema = "switch@1"

[[helpers.groups.members]]
path = "/helpers/hall"
state_schema = "switch@1"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .unwrap()
}

async fn call(server: &McpServer, name: &str, arguments: Value) -> Value {
    let raw = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    })
    .to_string();
    let response = server.handle_raw_message(&raw).await.unwrap();
    let result = response.result.unwrap_or_else(|| panic!("{name}: {:?}", response.error));
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

/// The arguments `control_device` needs for `action`, beyond the device.
fn with_what_it_needs(action: &str) -> Value {
    match action {
        "set_value" => json!({ "action": action, "value": 30 }),
        "choose_option" => json!({ "action": action, "option": "away" }),
        "set_temperature" => json!({ "action": action, "value": 21 }),
        "set_color" => json!({ "action": action, "color": "#FF6A00" }),
        "set_color_temperature" => json!({ "action": action, "value": 3000 }),
        "set_mode" => json!({ "action": action, "option": "heat" }),
        a if a.starts_with("set_") => json!({ "action": action, "value": 50 }),
        _ => json!({ "action": action }),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_action_a_device_lists_works_and_every_other_is_refused() {
    let dir = TempDir(std::env::temp_dir().join(format!("totem-can-do-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    let token = daemon
        .state_store()
        .mint_principal(PrincipalId::new("/principals/assistant").unwrap(), PrincipalRole::Agent, "Assistant")
        .unwrap()
        .bearer_token;
    let assistant = McpServer::try_new(format!("http://{}", daemon.http_addr()), token).unwrap();

    // Every action the tool takes, from its own description.
    let tools = assistant
        .handle_raw_message(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string())
        .await
        .unwrap()
        .result
        .unwrap();
    let every_action: Vec<String> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "control_device")
        .and_then(|tool| tool["inputSchema"]["properties"]["action"]["enum"].as_array())
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect();

    let listed = call(&assistant, "list_devices", json!({"include_actions":true})).await;
    let devices = listed["items"].as_array().unwrap().clone();
    let expected = [
        ("Porch", &["turn_on", "turn_off", "toggle"][..]),
        ("Volume", &["set_value"][..]),
        ("Mode", &["choose_option"][..]),
        ("Visits", &["count_up", "count_down", "reset_count"][..]),
        ("Tea timer", &["start_timer", "pause_timer", "resume_timer", "finish_timer", "cancel_timer"][..]),
        ("Both", &["turn_on", "turn_off", "toggle"][..]),
    ];
    for (name, actions) in expected {
        let device = devices
            .iter()
            .find(|d| d["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not listed: {listed}"));
        let can: Vec<String> = device["can"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_owned()).collect();
        for action in &can {
            assert!(every_action.contains(action), "{name} says it can {action:?}, which control_device does not take");
        }
        let mut wanted: Vec<&str> = actions.to_vec();
        wanted.sort_unstable();
        let mut said: Vec<&str> = can.iter().map(String::as_str).collect();
        said.sort_unstable();
        assert_eq!(said, wanted, "what {name} says it can do");

        // Every action it lists is taken (a timer's in the order a timer runs), and every other
        // is refused.
        let run: Vec<&str> = if name == "Tea timer" {
            vec!["start_timer", "pause_timer", "resume_timer", "finish_timer", "start_timer", "cancel_timer"]
        } else {
            actions.to_vec()
        };
        for action in run {
            let mut args = with_what_it_needs(action);
            args["device"] = device["id"].clone();
            let body = call(&assistant, "control_device", args).await;
            assert_eq!(body["status"], "ok", "{name} {action}: {body}");
        }
        for action in every_action.iter().filter(|a| !can.contains(a)) {
            let mut args = with_what_it_needs(action);
            args["device"] = device["id"].clone();
            let body = call(&assistant, "control_device", args).await;
            assert_eq!(body["status"], "not_supported", "{name} {action}: {body}");
            let message = body["message"].as_str().unwrap();
            for word in &can {
                assert!(message.contains(word.as_str()), "{name} {action}: the refusal does not list {word}: {message}");
            }
        }
    }
    daemon.shutdown().await.unwrap();
}
