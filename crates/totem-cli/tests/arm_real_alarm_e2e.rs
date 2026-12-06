//! `totem arm` and `totem disarm` against the hub's own alarm integration on a real hub.
//!
//! The command line knows two spellings of the armed states: the alarm integration's
//! (`armed_home`, `armed_away`, `armed_night`) and Apple Home's (`stay_armed`, `away_armed`,
//! `night_armed`), which only a HomeKit security system takes. This checks that the alarm
//! integration is sent its own words and ends up in the mode asked for.

use std::path::PathBuf;
use std::process::Output;

use serde_json::Value;
use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "totem_e2e_root_token_arm_real_alarm_0123456789";
const VAULT_PASSPHRASE: &str = "totem-e2e-arm-real-alarm-vault";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-arm-alarm-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("scratch");
        Self(path)
    }
}

impl Drop for Scratch {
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

fn config(dir: &std::path::Path) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "arm-real-alarm-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}/data"
state_db = "{dir}/data/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/data/vault.bin"
passphrase = "${{TOTEM_VAULT_KEY}}"

[flows]
enabled = true

[alarm]
enabled = true
panel_path = "/security/panel"

[alarm.delays]
exit_secs = 0
entry_secs = 0
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, env).expect("fixture config")
}

async fn totem(scratch: &Scratch, url: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .env_remove("TOTEM_URL")
        .env_remove("TOTEM_TOKEN")
        .env_remove("TOTEM_CONFIG")
        .env("HOME", &scratch.0)
        .current_dir(&scratch.0)
        .args(["--url", url, "--token", ROOT_TOKEN])
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .expect("totem runs")
}

fn panel(output: &Output) -> Value {
    let devices: Value = serde_json::from_slice(&output.stdout).expect("device list");
    devices["devices"]
        .as_array()
        .and_then(|all| all.iter().find(|device| device["path"] == "/security/panel"))
        .cloned()
        .unwrap_or_else(|| panic!("no alarm panel: {devices}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totem_arm_sends_the_alarm_its_own_words_and_every_mode_takes() {
    let scratch = Scratch::new();
    // The hub's access for a device it has never seen is settled on the next start, so the
    // panel is mounted once first. (That the first start refuses the owner is a separate,
    // known access problem, not what this test is about.)
    let first = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts");
    first.shutdown().await.expect("clean shutdown");
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts again");
    let url = format!("http://{}", daemon.http_addr());

    for (word, mode) in [("away", "armed_away"), ("home", "armed_home"), ("night", "armed_night")] {
        let armed = totem(&scratch, &url, &["--json", "arm", word, "--yes"]).await;
        assert!(
            armed.status.success(),
            "arm {word}: {}{}",
            String::from_utf8_lossy(&armed.stdout),
            String::from_utf8_lossy(&armed.stderr)
        );
        let listed = totem(&scratch, &url, &["--json", "devices"]).await;
        let state = panel(&listed)["state"].clone();
        assert_eq!(state["state"], mode, "after arm {word}: {state}");

        let disarmed = totem(&scratch, &url, &["--json", "disarm", "--yes"]).await;
        assert!(
            disarmed.status.success(),
            "disarm: {}",
            String::from_utf8_lossy(&disarmed.stderr)
        );
    }
    daemon.shutdown().await.expect("clean shutdown");
}
