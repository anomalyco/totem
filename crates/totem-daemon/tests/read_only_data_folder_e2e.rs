//! With its data folder made read-only, a real hub answers no change as done that it could not
//! keep: every change that writes there is refused with a sentence naming the folder, nothing
//! of it is there after a restart, and the integration that could not save says so.
//!
//! The hub is the `totemd` binary. Changes that go into the state database the hub already has
//! open (routines, scenes) are kept, and must still be there after the restart.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::{json, Value};

const TOKEN: &str = "totem_read_only_root_token_0123456789abcdef";

struct Hub {
    child: Child,
    url: String,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Hub {
    fn start(config: &Path, home: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_totemd"))
            .arg("--config")
            .arg(config)
            .env("HOME", home)
            .env("TOTEM_READ_ONLY_TOKEN", TOKEN)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start totemd");
        let stderr = BufReader::new(child.stderr.take().expect("stderr"));
        // Read stderr on a background thread from the start so both startup and later checks
        // have bounded waits and the pipe can never fill and block the hub.
        let (send, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                let _ = send.send(line);
            }
        });
        let mut seen = String::new();
        // Ready once it has said both where it answers and that the helpers work, in either order.
        let mut url = None;
        let mut helpers_ready = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while url.is_none() || !helpers_ready {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                let _ = child.kill();
                panic!("the hub did not become ready within 30s:\n{seen}");
            }
            match lines.recv_timeout(remaining) {
                Ok(line) => {
                    seen.push_str(&line);
                    seen.push('\n');
                    if let Some(at) = line.find("http://127.0.0.1:").filter(|_| url.is_none()) {
                        url = Some(line[at..].trim().to_string());
                    }
                    if line.contains("Helpers is working") {
                        helpers_ready = true;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = child.kill();
                    panic!("the hub stopped before it was running:\n{seen}");
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let _ = child.kill();
                    panic!("the hub did not become ready within 30s:\n{seen}");
                }
            }
        }
        let url = url.expect("an address");
        Self { child, url, lines }
    }

    /// Waits for the hub to say `needle`, returning the line it said it in.
    fn said(&self, needle: &str) -> String {
        loop {
            match self.lines.recv_timeout(std::time::Duration::from_secs(30)) {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => {}
                Err(err) => panic!("the hub never said {needle:?}: {err}"),
            }
        }
    }

    fn stop(mut self) {
        let status = Command::new("kill").arg("-TERM").arg(self.child.id().to_string()).status().expect("kill");
        assert!(status.success());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(exit) = self.child.try_wait().expect("poll hub exit") {
                assert!(exit.success(), "the hub stopped cleanly: {exit:?}");
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the hub did not exit within 30s of SIGTERM"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .expect("http client");
        let mut request = client.request(method, format!("{}{path}", self.url)).bearer_auth(TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("the hub answers");
        let status = response.status().as_u16();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        (status, body)
    }

    async fn change(&self, path: &str, schema: &str, payload: Value) -> (u16, Value) {
        self.send(
            reqwest::Method::POST,
            "/v1/requests",
            Some(json!({ "path": path, "schema": schema, "payload": payload, "deadline_ms": 10_000 })),
        )
        .await
    }

    async fn device_id(&self, name: &str) -> String {
        let (_, devices) = self.send(reqwest::Method::GET, "/v1/devices", None).await;
        devices["devices"]
            .as_array()
            .and_then(|all| all.iter().find(|device| device["name"] == json!(name)))
            .and_then(|device| device["id"].as_str())
            .unwrap_or_else(|| panic!("no device {name}: {devices}"))
            .to_owned()
    }

    async fn state(&self, path: &str) -> Value {
        let (_, paths) = self.send(reqwest::Method::GET, "/v1/devices", None).await;
        let device = paths["devices"]
            .as_array()
            .and_then(|all| all.iter().find(|device| device["path"] == json!(path)))
            .cloned()
            .unwrap_or_else(|| panic!("no device at {path}: {paths}"));
        device["state"].clone()
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn set_tree_mode(dir: &Path, dirs: u32, files: u32) {
    for entry in std::fs::read_dir(dir).expect("list").flatten() {
        let path = entry.path();
        if entry.file_type().expect("kind").is_dir() {
            set_tree_mode(&path, dirs, files);
        } else if entry.file_type().expect("kind").is_file() {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(files)).expect("mode");
        }
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dirs)).expect("mode");
}

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        if self.0.exists() {
            set_tree_mode(&self.0, 0o700, 0o600);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn assert_not_kept(what: &str, (status, body): &(u16, Value), folder: &Path) {
    assert_eq!(*status, 503, "{what}: {body}");
    assert_eq!(body["error"]["code"], json!("not_kept"), "{what}: {body}");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("may not write to its data folder"), "{what}: {message}");
    assert!(message.contains(&folder.display().to_string()), "{what}: names the folder: {message}");
    assert!(message.contains("Nothing was changed"), "{what}: {message}");
    for internal in ["adapter", "Thing", "handler error", "os error"] {
        assert!(!message.contains(internal), "{what}: {internal}: {message}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_only_data_folder_refuses_every_change_it_cannot_keep() {
    let home = Folder(std::env::temp_dir().join(format!("totemd-read-only-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&home.0);
    let data = home.0.join("data");
    std::fs::create_dir_all(&data).expect("data folder");
    let config = home.0.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbus_id = \"read-only\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{0}\"\n\
             state_db = \"{0}/state.db\"\nroot_token = \"${{TOTEM_READ_ONLY_TOKEN}}\"\nlog_level = \"info\"\n\n\
             [vault]\nenabled = false\n\n\
             [helpers]\nenabled = true\nowned_prefix = \"/helpers\"\n\n\
             [[helpers.input_booleans]]\npath = \"/helpers/porch\"\nname = \"Porch light\"\ninitial = true\n\n\
             [[helpers.input_booleans]]\npath = \"/helpers/desk\"\nname = \"Desk lamp\"\ninitial = false\n\n\
             [[helpers.input_numbers]]\npath = \"/helpers/target-temp\"\nname = \"Target temperature\"\n\
             min = 10\nmax = 30\nstep = 1\ninitial = 22\n\n\
             [[helpers.counters]]\npath = \"/helpers/visits\"\nname = \"Visits\"\n\n\
             [[helpers.timers]]\npath = \"/helpers/tea\"\nname = \"Tea timer\"\nduration_secs = 300\n",
            data.display()
        ),
    )
    .expect("write config");

    let hub = Hub::start(&config, &home.0);
    let desk = hub.device_id("Desk lamp").await;
    set_tree_mode(&data, 0o500, 0o400);

    // In-hub switches, numbers, counters and timers.
    assert_not_kept("switch", &hub.change("/helpers/porch", "switch@1", json!({ "on": false })).await, &data);
    assert_not_kept(
        "number",
        &hub.change("/helpers/target-temp", "helper.number.request@1", json!({ "action": "set", "value": 26 })).await,
        &data,
    );
    assert_not_kept(
        "counter",
        &hub.change("/helpers/visits", "helper.counter.request@1", json!({ "action": "increment" })).await,
        &data,
    );
    assert_not_kept(
        "timer",
        &hub.change("/helpers/tea", "helper.timer.request@1", json!({ "action": "start", "duration_secs": 600.0 })).await,
        &data,
    );
    // Rooms and names.
    let rooms = data.join("config");
    assert_not_kept(
        "room",
        &hub.send(reqwest::Method::POST, "/v1/rooms", Some(json!({ "name": "Kitchen" }))).await,
        &rooms,
    );
    assert_not_kept(
        "rename",
        &hub.send(reqwest::Method::PATCH, &format!("/v1/devices/{desk}"), Some(json!({ "name": "Office desk" }))).await,
        &rooms,
    );
    // An integration's settings.
    assert_not_kept(
        "integration",
        &hub.send(
            reqwest::Method::POST,
            "/v1/integrations/sun",
            Some(json!({ "values": { "latitude": "52.37", "longitude": "4.9" } })),
        )
        .await,
        &data,
    );

    // The devices did not move, and the integration that could not save says so.
    assert_eq!(hub.state("/helpers/porch").await["on"], json!(true));
    let said = hub.said("Helpers is not fully working");
    assert!(said.contains("Saving is failing"), "{said}");
    let (_, integrations) = hub.send(reqwest::Method::GET, "/v1/integrations", None).await;
    let helpers = integrations["integrations"]
        .as_array()
        .and_then(|all| all.iter().find(|one| one["id"] == json!("helpers")))
        .cloned()
        .unwrap_or_else(|| panic!("no helpers: {integrations}"));
    let message = helpers["message"].as_str().unwrap_or_default();
    assert!(message.starts_with("Saving is failing"), "{helpers}");
    assert!(message.contains(&data.display().to_string()), "{helpers}");

    hub.stop();
    set_tree_mode(&data, 0o700, 0o600);
    let again = Hub::start(&config, &home.0);
    assert_eq!(again.state("/helpers/porch").await["on"], json!(true));
    assert_eq!(again.state("/helpers/target-temp").await["value"].as_f64(), Some(22.0));
    assert_eq!(again.state("/helpers/visits").await["value"].as_i64(), Some(0));
    let tea = again.state("/helpers/tea").await;
    assert_eq!(tea["timer"], json!("idle"), "{tea}");
    assert_eq!(tea["duration_secs"].as_f64(), Some(300.0), "{tea}");
    let (_, rooms_now) = again.send(reqwest::Method::GET, "/v1/rooms", None).await;
    assert!(!rooms_now.to_string().contains("Kitchen"), "{rooms_now}");
    let (_, devices) = again.send(reqwest::Method::GET, "/v1/devices", None).await;
    assert!(!devices.to_string().contains("Office desk"), "{devices}");
    again.stop();
}
