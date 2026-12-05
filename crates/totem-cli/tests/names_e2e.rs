//! Names people type, end to end against a real hub runtime: kept exactly in any language,
//! refused with the rule when too long or invisible, and kept with the device's room and given
//! name when the device is renamed in its integration's settings.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};

use serde_json::Value;
use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_cli_names_e2e_token_0123456789abcdef";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let text = format!(
        r#"
[daemon]
bus_id = "cli-names-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

struct Hub {
    daemon: Option<RunningDaemon>,
    url: String,
    scratch: Scratch,
}

impl Drop for Hub {
    fn drop(&mut self) {
        drop(self.daemon.take());
    }
}

impl Hub {
    async fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("totem-cli-names-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("home")).unwrap();
        let scratch = Scratch(dir);
        let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts");
        let url = format!("http://{}", daemon.http_addr());
        Self { daemon: Some(daemon), url, scratch }
    }

    async fn totem(&self, args: &[&str]) -> Output {
        let home = self.scratch.0.join("home");
        Command::new(env!("CARGO_BIN_EXE_totem"))
            .args(args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TOTEM_URL", &self.url)
            .env("TOTEM_TOKEN", ROOT_TOKEN)
            .current_dir(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .expect("totem runs")
    }

    async fn ok(&self, args: &[&str]) -> Value {
        let out = self.totem(args).await;
        assert!(out.status.success(), "{args:?}: {}{}", text(&out.stdout), text(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
    }

    /// Each device in the hub's helpers: (name shown, room).
    async fn helpers(&self) -> Vec<(String, Option<String>)> {
        let listed = self.ok(&["--json", "devices"]).await;
        let mut found: Vec<(String, Option<String>)> = listed["devices"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|device| device["path"].as_str().is_some_and(|path| path.starts_with("/helpers/")))
            .map(|device| (device["name"].as_str().unwrap().to_owned(), device["room"].as_str().map(str::to_owned)))
            .collect();
        found.sort();
        found
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Asserts the helpers listed are `want`. `integrations add` and `change` answer once the
/// integration has started with its new settings, so its devices are listed by then.
async fn helpers_become(hub: &Hub, want: &[(&str, Option<&str>)]) {
    let mut want: Vec<(String, Option<String>)> =
        want.iter().map(|(name, room)| ((*name).to_owned(), room.map(str::to_owned))).collect();
    want.sort();
    assert_eq!(hub.helpers().await, want);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_typed_name_is_kept_exactly_and_follows_its_device_through_a_rename() {
    let hub = Hub::start().await;
    hub.ok(&[
        "--json", "integrations", "add", "helpers",
        "--set", "switches.1.name=Bob's lamp",
        "--set", "switches.2.name=Café",
        "--set", "switches.3.name=غرفة النوم",
        "--set", "switches.4.name=客厅",
    ])
    .await;
    helpers_become(&hub, &[("Bob's lamp", None), ("Café", None), ("غرفة النوم", None), ("客厅", None)]).await;
    let settings = hub.ok(&["--json", "integrations", "settings", "helpers"]).await;
    let shown: Vec<&str> = settings["settings"]["values"]["switches"].as_array().unwrap_or_else(|| panic!("{settings}")).iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(shown, ["Bob's lamp", "Café", "غرفة النوم", "客厅"], "{settings}");

    // Too long is refused with the rule; nothing is cut. Invisible is refused.
    let long = format!("switches.5.name={}", "x".repeat(41));
    let out = hub.totem(&["integrations", "change", "helpers", "--set", &long]).await;
    assert_ne!(out.status.code(), Some(0));
    assert!(text(&out.stderr).contains("40 characters or fewer"), "{}", text(&out.stderr));
    let out = hub.totem(&["integrations", "change", "helpers", "--set", "switches.5.name=\u{200b}"]).await;
    assert_ne!(out.status.code(), Some(0));
    assert!(text(&out.stderr).contains("Give the device a name"), "{}", text(&out.stderr));

    // Put Bob's lamp in a room and give Café a name of the person's own; then rename both in
    // the integration's settings. Each keeps its room and the name it was given.
    hub.ok(&["--json", "rooms", "add", "Kitchen"]).await;
    hub.ok(&["--json", "devices", "move", "Bob's lamp", "--to", "Kitchen"]).await;
    hub.ok(&["--json", "devices", "rename", "Café", "--to", "Espresso"]).await;
    hub.ok(&["--json", "on", "Bob's lamp"]).await;
    hub.ok(&[
        "--json", "integrations", "change", "helpers",
        "--set", "switches.1.name=Bob's reading lamp",
        "--set", "switches.2.name=Café bar",
    ])
    .await;
    helpers_become(
        &hub,
        &[("Bob's reading lamp", Some("Kitchen")), ("Espresso", None), ("غرفة النوم", None), ("客厅", None)],
    )
    .await;
    // A switch in the hub keeps its state through the rename: the lamp that was on is on.
    let listed = hub.ok(&["--json", "devices"]).await;
    let lamp = listed["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|device| device["name"] == "Bob's reading lamp")
        .unwrap_or_else(|| panic!("{listed}"));
    assert_eq!(lamp["state"]["on"], Value::Bool(true), "{lamp}");
}
