//! A number in the hub asked for a value outside its range: the hub's answer says the range,
//! in the hub's words, without the wrapper the integration's refusal travels in.

use std::path::Path;

use serde_json::{json, Value};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "totem_e2e_root_token_range_answer_words_0123";

fn config(dir: &Path) -> DaemonConfig {
    let text = format!(
        r#"
[daemon]
bus_id = "range-answer"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_numbers]]
path = "/helpers/volume"
name = "Volume"
min = 0.0
max = 100.0
step = 1.0
initial = 42.0
"#,
        dir = dir.display()
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_out_of_range_is_answered_with_the_range_in_plain_words() {
    let dir = std::env::temp_dir().join(format!("totem-range-answer-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let daemon = DaemonRuntime::start(config(&dir)).await.expect("the hub starts");
    let answer = reqwest::Client::new()
        .post(format!("http://{}/v1/requests", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({
            "path": "/helpers/volume",
            "schema": "helper.number.request@1",
            "payload": { "action": "set", "value": 101 },
            "deadline_ms": 5_000
        }))
        .send()
        .await
        .expect("POST /v1/requests");
    assert_eq!(answer.status().as_u16(), 422);
    let body: Value = answer.json().await.expect("JSON body");
    daemon.shutdown().await.expect("the hub stops");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(body["error"]["code"], json!("invalid_payload"), "{body}");
    assert_eq!(
        body["error"]["message"],
        json!("The device does not take that value: value 101 is outside the range it takes, 0 to 100."),
        "{body}"
    );
}
