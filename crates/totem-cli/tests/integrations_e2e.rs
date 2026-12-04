//! `totem integrations ...` end to end, against a real hub runtime on an ephemeral port.
//!
//! The hub starts with no integrations. Through the `totem` binary only, the test searches
//! what the hub can add, adds Sunrise and sunset (a form that needs no hardware), reads and
//! changes its settings, turns it off and on, and removes it, with and without the
//! confirmation. It checks the refusals a person meets on the way (a missing setting, a field
//! the hub refuses, a password typed on the command line) and pairs a simulated Philips Hue
//! bridge the way a script would: start, a missed button press, then continue.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::watch;
use totem_adapter_setup::{HueCredentials, HuePairer};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonOptions, DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_cli_integrations_e2e_token_0123456789";
const VAULT_PASSPHRASE: &str = "totem-cli-e2e-vault-passphrase";
const SECRET: &str = "cli-e2e-broker-password-77";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("totem-cli-integrations-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("home")).unwrap();
        Self(dir)
    }
}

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
bus_id = "cli-integrations-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{TOTEM_VAULT_KEY}}"

[flows]
enabled = true
definitions = []
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    })
    .expect("fixture config")
}

/// A simulated Hue bridge: the first press is missed, the second one pairs.
struct SimulatedBridge {
    calls: AtomicUsize,
}

#[async_trait]
impl HuePairer for SimulatedBridge {
    async fn pair(
        &self,
        _config: totem_adapter_hue::HuePairingConfig,
        _shutdown: watch::Receiver<bool>,
    ) -> Result<HueCredentials, String> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err("Hue bridge link button was not pressed before pairing timeout".into());
        }
        Ok(HueCredentials::new("cli-e2e-hue-key", None))
    }
}

struct Hub {
    daemon: Option<RunningDaemon>,
    url: String,
    scratch: Scratch,
}

impl Hub {
    async fn start() -> Self {
        let scratch = Scratch::new();
        let bridge = Arc::new(SimulatedBridge { calls: AtomicUsize::new(0) });
        let daemon = DaemonRuntime::start_with_options(
            config(&scratch.0),
            DaemonOptions {
                hue_pairer: Some(bridge as Arc<dyn HuePairer>),
                ..DaemonOptions::default()
            },
        )
        .await
        .expect("hub starts");
        let url = format!("http://{}", daemon.http_addr());
        Self {
            daemon: Some(daemon),
            url,
            scratch,
        }
    }

    /// Runs `totem` with the hub's address and token, a scratch home and an empty
    /// environment otherwise, feeding `stdin` when given.
    async fn totem_with(&self, args: &[&str], env: &[(&str, &str)], stdin: Option<&str>) -> Output {
        let home = self.scratch.0.join("home");
        let mut command = Command::new(env!("CARGO_BIN_EXE_totem"));
        command
            .args(args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TOTEM_URL", &self.url)
            .env("TOTEM_TOKEN", ROOT_TOKEN)
            .current_dir(&home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("totem runs");
        let mut input = child.stdin.take().expect("stdin");
        if let Some(text) = stdin {
            input.write_all(text.as_bytes()).await.expect("write stdin");
        }
        drop(input);
        child.wait_with_output().await.expect("totem finishes")
    }

    async fn totem(&self, args: &[&str]) -> Output {
        self.totem_with(args, &[], None).await
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        drop(self.daemon.take());
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}{}", stdout(output), stderr(output)))
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("exit code")
}

#[track_caller]
fn ok(output: &Output) -> String {
    assert_eq!(code(output), 0, "stdout: {}\nstderr: {}", stdout(output), stderr(output));
    stdout(output)
}

async fn sun_state(hub: &Hub) -> Option<String> {
    let listed = json(&hub.totem(&["--json", "integrations"]).await);
    listed["integrations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "sun")
        .map(|i| i["state"].as_str().unwrap().to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_change_turn_off_and_on_and_remove_an_integration_from_the_command_line() {
    let hub = Hub::start().await;

    // What the hub can add, searchable, with what adding one needs.
    let catalog = json(&hub.totem(&["--json", "integrations", "available"]).await);
    let ids: Vec<&str> = catalog["integrations"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"sun") && ids.contains(&"hue") && ids.contains(&"alarm"), "{ids:?}");
    let sunrise = ok(&hub.totem(&["integrations", "available", "sunrise"]).await);
    assert!(sunrise.contains("Sunrise and sunset") && sunrise.contains("Not added"), "{sunrise}");
    assert!(sunrise.contains("latitude") && sunrise.contains("Add it with: totem integrations add sun"), "{sunrise}");

    // Nothing found on this network, said plainly.
    let found = ok(&hub.totem(&["integrations", "found"]).await);
    assert!(found.starts_with("Nothing found on your network yet."), "{found}");

    // A missing setting is named before anything is sent.
    let missing = hub.totem(&["integrations", "add", "sun", "--set", "latitude=52.37"]).await;
    assert_eq!(code(&missing), 2);
    assert_eq!(
        stderr(&missing),
        "Sunrise and sunset needs longitude (Longitude: Where your home is, for example 4.9). Give it with --set longitude=VALUE.\n"
    );
    let missing = json(&hub.totem(&["--json", "integrations", "add", "sun", "--set", "latitude=52.37"]).await);
    assert_eq!(missing["error"]["field"], "longitude");

    // Added by its name, in words.
    let added = ok(&hub
        .totem(&["integrations", "add", "sunrise", "and", "sunset", "--set", "latitude=52.37", "--set", "longitude=4.90"])
        .await);
    assert_eq!(added, "Added Sunrise and sunset. It is running.\n");
    assert_eq!(sun_state(&hub).await.as_deref(), Some("running"));
    let again = hub.totem(&["integrations", "add", "sun", "--set", "latitude=1", "--set", "longitude=2"]).await;
    assert_eq!(code(&again), 1);
    assert!(stderr(&again).contains("already added"), "{}", stderr(&again));

    // Its settings, and a change.
    let settings = json(&hub.totem(&["--json", "integrations", "settings", "sun"]).await);
    assert_eq!(settings["settings"]["values"]["latitude"], 52.37);
    assert_eq!(settings["settings"]["source"], "app");
    let shown = ok(&hub.totem(&["integrations", "settings", "sun"]).await);
    assert!(shown.contains("latitude = 52.37") && shown.contains("Turned       On"), "{shown}");
    let changed = ok(&hub.totem(&["integrations", "change", "sun", "--set", "latitude=48.85"]).await);
    assert_eq!(changed, "Changed Sunrise and sunset. It is running.\n");
    let settings = json(&hub.totem(&["--json", "integrations", "settings", "sun"]).await);
    assert_eq!(settings["settings"]["values"]["latitude"], 48.85);
    assert_eq!(settings["settings"]["values"]["longitude"], 4.9, "a change keeps what it does not name");

    // A setting the hub refuses is shown against its field.
    let refused = hub.totem(&["integrations", "add", "mqtt", "--set", "host=8.8.8.8"]).await;
    assert_eq!(code(&refused), 1);
    assert!(stderr(&refused).starts_with("host (Broker address): Enter an address on your home network"), "{}", stderr(&refused));
    let refused = json(&hub.totem(&["--json", "integrations", "add", "mqtt", "--set", "host=8.8.8.8"]).await);
    assert_eq!(refused["error"]["code"], "host_not_local");
    assert_eq!(refused["error"]["field"], "host");

    // A password is never taken from the command line, and never echoed.
    let typed = hub
        .totem(&["integrations", "add", "mqtt", "--set", "host=192.168.1.20", "--set", &format!("password={SECRET}")])
        .await;
    assert_eq!(code(&typed), 2);
    assert!(stderr(&typed).contains("--secret-env password=VARIABLE"), "{}", stderr(&typed));
    assert!(!stderr(&typed).contains(SECRET) && !stdout(&typed).contains(SECRET));
    let unset = hub
        .totem(&["integrations", "add", "mqtt", "--set", "host=192.168.1.20", "--secret-env", "password=TOTEM_E2E_UNSET"])
        .await;
    assert_eq!(code(&unset), 2);
    assert!(stderr(&unset).contains("TOTEM_E2E_UNSET is not set"), "{}", stderr(&unset));

    // Turned off, then on again.
    let off = ok(&hub.totem(&["integrations", "off", "sun"]).await);
    assert!(off.starts_with("Turned off Sunrise and sunset.\nIts settings are kept."), "{off}");
    assert_eq!(sun_state(&hub).await.as_deref(), Some("stopped"));
    let on = ok(&hub.totem(&["integrations", "on", "sun"]).await);
    assert_eq!(on, "Turned on Sunrise and sunset. It is running.\n");

    // Removing asks first; without a person at the terminal it needs --yes.
    let unconfirmed = hub.totem(&["integrations", "remove", "sun"]).await;
    assert_eq!(code(&unconfirmed), 2);
    assert!(stderr(&unconfirmed).contains("totem integrations remove sun --yes"), "{}", stderr(&unconfirmed));
    assert_eq!(sun_state(&hub).await.as_deref(), Some("running"));
    let removed = ok(&hub.totem(&["integrations", "remove", "sun", "--yes"]).await);
    assert!(removed.starts_with("Removed Sunrise and sunset."), "{removed}");
    assert_eq!(sun_state(&hub).await, None);
    let gone = hub.totem(&["integrations", "settings", "sun"]).await;
    assert_ne!(code(&gone), 0);

    // An integration set up in totem.toml only is refused with its reason.
    let alarm = hub.totem(&["integrations", "add", "alarm"]).await;
    assert_eq!(code(&alarm), 1);
    assert!(stderr(&alarm).contains("An alarm needs its sensors"), "{}", stderr(&alarm));

    // Apple Home before it is added: the next step is named.
    let apple = hub.totem(&["integrations", "apple-home"]).await;
    assert_ne!(code(&apple), 0);
    assert!(stderr(&apple).contains("totem integrations add homekit"), "{}", stderr(&apple));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bridge_pairs_from_a_script_with_a_missed_press_first() {
    let hub = Hub::start().await;

    // Without a person at the terminal, add says what to do and how to go on.
    let started = ok(&hub.totem(&["integrations", "add", "hue", "--set", "host=127.0.0.1"]).await);
    assert!(
        started.contains("Press the link button: Press the round button on top of the bridge, then run the command below."),
        "{started}"
    );
    let next = started
        .lines()
        .find_map(|l| l.strip_prefix("When that is done, run: "))
        .unwrap_or_else(|| panic!("no next command in {started}"))
        .to_owned();
    let pairing_id = next.rsplit(' ').next().unwrap().to_owned();
    assert!(next.starts_with("totem integrations continue "), "{next}");

    // The simulated bridge misses the first press: still waiting, said how to go on.
    let missed = hub.totem(&["integrations", "continue", &pairing_id]).await;
    assert_eq!(code(&missed), 1, "{}{}", stdout(&missed), stderr(&missed));
    assert!(stdout(&missed).contains("The bridge did not see the button press."), "{}", stdout(&missed));
    assert!(stdout(&missed).contains(&next), "{}", stdout(&missed));

    // Second press: added.
    let done = ok(&hub.totem(&["integrations", "continue", &pairing_id]).await);
    assert!(done.starts_with("Added Philips Hue"), "{done}");
    let listed = json(&hub.totem(&["--json", "integrations"]).await);
    assert!(listed["integrations"].as_array().unwrap().iter().any(|i| i["id"] == "hue"), "{listed}");
    let settings = ok(&hub.totem(&["integrations", "settings", "philips", "hue"]).await);
    assert!(settings.contains("host = 127.0.0.1"), "{settings}");
    assert!(!settings.contains("cli-e2e-hue-key"), "{settings}");

    // A password read from standard input or an environment variable is used and never shown.
    let piped = hub
        .totem_with(
            &["--json", "integrations", "add", "mqtt", "--set", "host=127.0.0.1", "--set", "username=totem", "--secret-stdin", "password"],
            &[],
            Some(&format!("{SECRET}\n")),
        )
        .await;
    assert_eq!(json(&piped)["ok"], true, "{}{}", stdout(&piped), stderr(&piped));
    assert!(!stdout(&piped).contains(SECRET) && !stderr(&piped).contains(SECRET));
    let saved = ok(&hub.totem(&["integrations", "settings", "mqtt"]).await);
    assert!(saved.contains("password = Saved, not shown"), "{saved}");
    assert!(!saved.contains(SECRET), "{saved}");
    let renamed = hub
        .totem_with(
            &["integrations", "change", "mqtt", "--set", "username=hub", "--secret-env", "password=TOTEM_E2E_SECRET"],
            &[("TOTEM_E2E_SECRET", "another-password-88")],
            None,
        )
        .await;
    assert!(ok(&renamed).starts_with("Changed MQTT."), "{}", stdout(&renamed));
    assert!(!stdout(&renamed).contains("another-password-88"));
    let settings = json(&hub.totem(&["--json", "integrations", "settings", "mqtt"]).await);
    assert_eq!(settings["settings"]["values"]["username"], "hub");
    assert_eq!(settings["settings"]["secrets"]["password"]["saved"], true);
    let removed = hub.totem(&["integrations", "remove", "hue", "--yes"]).await;
    assert_eq!(ok(&removed), "Removed Philips Hue. Its settings, saved passwords and devices are gone.\n");
}
