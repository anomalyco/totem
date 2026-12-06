//! Helpers from the command line: a value out of range says the range, the settings list every
//! helper, and one item of a list is added or removed without typing the whole list again.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};

use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_helpers_one_0123456789";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir() -> TempDir {
    let path = std::env::temp_dir().join(format!("totem-helpers-one-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(path.join("home")).expect("scratch");
    TempDir(path)
}

fn hub_config(dir: &FsPath, helpers: &str) -> DaemonConfig {
    let data = dir.join("hub");
    let data = data.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "totem-helpers-one"
bind_addr = "127.0.0.1:0"
data_dir = "{data}"
state_db = "{data}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
{helpers}
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture configuration")
}

async fn totem(dir: &FsPath, daemon: &RunningDaemon, args: &[&str]) -> Output {
    let home = dir.join("home");
    let url = format!("http://{}", daemon.http_addr());
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .args(["--url", &url, "--token", ROOT_TOKEN])
        .args(args)
        .env_clear()
        .env("HOME", &home)
        .current_dir(&home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("totem runs")
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

const CONFIG_HELPERS: &str = r#"
[helpers]
enabled = true

[[helpers.input_booleans]]
path = "/helpers/guest-mode"
name = "Guest mode"

[[helpers.input_numbers]]
path = "/helpers/volume"
name = "Volume"
min = 0.0
max = 100.0
step = 1.0
initial = 40.0

[[helpers.input_selects]]
path = "/helpers/house-mode"
name = "House mode"
options = ["home", "away"]

[[helpers.counters]]
path = "/helpers/visits"
name = "Visits"

[[helpers.timers]]
path = "/helpers/tea-timer"
name = "Tea timer"
duration_secs = 180.0
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_out_of_range_says_the_range_and_the_settings_list_every_helper() {
    let dir = temp_dir();
    let daemon = DaemonRuntime::start(hub_config(&dir.0, CONFIG_HELPERS)).await.expect("the hub starts");

    // `totem set` checks the range itself; a request sent as it is gets the range from the hub.
    let request = totem(
        &dir.0,
        &daemon,
        &[
            "dev", "request", "--path", "/helpers/volume", "--schema", "helper.number.request@1", "--payload",
            r#"{"action":"set","value":101}"#,
        ],
    )
    .await;
    assert!(said(&request).contains("0 to 100"), "{}", said(&request));

    let settings = totem(&dir.0, &daemon, &["integrations", "settings", "helpers"]).await;
    let text = said(&settings);
    assert!(settings.status.success(), "{text}");
    for name in ["Guest mode", "Volume", "House mode", "Visits", "Tea timer"] {
        assert!(text.contains(name), "{name} is not listed: {text}");
    }
    assert!(text.contains("0 to 100"), "{text}");
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_switch_is_removed_or_added_without_typing_the_list_again() {
    let dir = temp_dir();
    let daemon = DaemonRuntime::start(hub_config(&dir.0, "")).await.expect("the hub starts");
    let added = totem(
        &dir.0,
        &daemon,
        &[
            "integrations", "add", "helpers", "--set", "switches.1.name=Guest mode", "--set",
            "switches.2.name=Porch light", "--set", "switches.3.name=Kettle",
        ],
    )
    .await;
    assert!(added.status.success(), "{}", said(&added));

    let removed = totem(&dir.0, &daemon, &["integrations", "change", "helpers", "--remove", "switches.Kettle"]).await;
    assert!(removed.status.success(), "{}", said(&removed));
    let settings = said(&totem(&dir.0, &daemon, &["integrations", "settings", "helpers"]).await);
    assert!(settings.contains("Guest mode") && settings.contains("Porch light"), "{settings}");
    assert!(!settings.contains("Kettle"), "{settings}");
    let devices = said(&totem(&dir.0, &daemon, &["devices"]).await);
    assert!(!devices.contains("Kettle") && devices.contains("Porch light"), "{devices}");

    let removed = totem(&dir.0, &daemon, &["integrations", "change", "helpers", "--remove", "switches.1"]).await;
    assert!(removed.status.success(), "{}", said(&removed));
    let added = totem(&dir.0, &daemon, &["integrations", "change", "helpers", "--add", "switches.name=Lamp"]).await;
    assert!(added.status.success(), "{}", said(&added));
    let settings = said(&totem(&dir.0, &daemon, &["integrations", "settings", "helpers"]).await);
    assert!(settings.contains("switches.1.name = Porch light"), "{settings}");
    assert!(settings.contains("switches.2.name = Lamp"), "{settings}");
    assert!(!settings.contains("Guest mode"), "{settings}");

    let unknown = totem(&dir.0, &daemon, &["integrations", "change", "helpers", "--remove", "switches.Nope"]).await;
    assert_eq!(unknown.status.code(), Some(2), "{}", said(&unknown));
    assert!(said(&unknown).contains("Nope"), "{}", said(&unknown));
    daemon.shutdown().await.expect("the hub stops");
}
