//! End to end: the rooms file edited by hand, on a real hub.
//!
//! Before, a `rooms.toml` the hub could not use (a folder, a file it may not read, broken
//! TOML) made every room vanish while the status read Running, with nothing saying why; and a
//! valid edit made while the hub was stopped was rolled back at start. Now the hub keeps
//! running, the rooms read as not loaded with the reason, every device is in no room, a change
//! to rooms is refused rather than written over the file, and a valid edit is used.

use std::path::{Path as FsPath, PathBuf};

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{configuration_root, DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_hand_rooms_0123456789";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-rooms-hand-{}", uuid::Uuid::now_v7()));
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
bus_id = "rooms-hand"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        _ => None,
    })
    .expect("fixture config")
}

async fn start(dir: &FsPath) -> RunningDaemon {
    DaemonRuntime::start(load(dir)).await.expect("hub starts")
}

async fn call(daemon: &RunningDaemon, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{}{path}", daemon.http_addr()))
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

#[tokio::test(flavor = "multi_thread")]
async fn a_rooms_file_the_hub_cannot_use_reads_as_not_loaded_and_is_never_written_over() {
    let dir = TempDir::new();
    let rooms = configuration_root(&load(&dir.0)).join("rooms.toml");
    std::fs::create_dir_all(rooms.parent().expect("config folder")).expect("config folder");
    let broken = "[[rooms]]\nid = \"living-room\"\nname = \"Living Room\"\nthing_paths = [\n";
    std::fs::write(&rooms, broken).expect("broken rooms");

    let daemon = start(&dir.0).await;
    let (status, body) = call(&daemon, Method::GET, "/v1/rooms", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rooms"], json!([]));
    let why = body["not_loaded"].as_str().unwrap_or_default();
    assert!(why.contains("rooms.toml"), "{body}");
    assert!(why.contains("No room"), "{body}");

    let (status, body) = call(&daemon, Method::POST, "/v1/rooms", Some(json!({"name": "Kitchen"}))).await;
    assert!(!status.is_success(), "{status} {body}");
    // The refusal says why, as the rooms list does, rather than "the hub's log says why".
    assert_eq!(body["error"]["code"], "not_loaded", "{body}");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("rooms.toml"), "{body}");
    assert!(message.contains("Nothing was changed."), "{body}");
    assert_eq!(std::fs::read_to_string(&rooms).expect("rooms"), broken, "nothing is written over the file");
    daemon.shutdown().await.expect("clean shutdown");
    assert_eq!(std::fs::read_to_string(&rooms).expect("rooms"), broken);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_room_added_by_hand_while_the_hub_is_stopped_is_used_and_kept() {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let (status, body) = call(&daemon, Method::POST, "/v1/rooms", Some(json!({"name": "Office"}))).await;
    assert!(status.is_success(), "{status} {body}");
    daemon.shutdown().await.expect("clean shutdown");

    let rooms = configuration_root(&load(&dir.0)).join("rooms.toml");
    let mut text = std::fs::read_to_string(&rooms).expect("rooms");
    text.push_str("\n[[rooms]]\nid = \"notice-room\"\nname = \"Notice Room\"\n");
    std::fs::write(&rooms, &text).expect("hand edit");

    let daemon = start(&dir.0).await;
    let (_, body) = call(&daemon, Method::GET, "/v1/rooms", None).await;
    let names: Vec<&str> = body["rooms"]
        .as_array()
        .expect("rooms")
        .iter()
        .filter_map(|room| room["name"].as_str())
        .collect();
    assert!(names.contains(&"Notice Room"), "{body}");
    assert!(names.contains(&"Office"), "{body}");
    daemon.shutdown().await.expect("clean shutdown");
    assert_eq!(std::fs::read_to_string(&rooms).expect("rooms"), text, "the start did not roll it back");
}
