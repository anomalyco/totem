//! `totem status` says the home's time zone, the one the hub reads "7 AM", weekdays and day
//! headers in, whatever zone the computer running `totem` is in.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};

use serde_json::{json, Value};
use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "totem_cli_time_zone_token_0123456789abcdef";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("totem-cli-zone-{}", uuid::Uuid::now_v7()));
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
bus_id = "cli-time-zone"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
time_zone = "Asia/Kolkata"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

async fn totem(scratch: &Scratch, url: &str, args: &[&str]) -> Output {
    let home = scratch.0.join("home");
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .args(["--url", url, "--token", ROOT_TOKEN])
        .args(args)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        // The computer running `totem` is somewhere else entirely.
        .env("TZ", "America/Anchorage")
        .current_dir(&home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .expect("totem runs")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_says_the_homes_time_zone() {
    let scratch = Scratch::new();
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts");
    let url = format!("http://{}", daemon.http_addr());

    let human = totem(&scratch, &url, &["status"]).await;
    let said = String::from_utf8_lossy(&human.stdout).into_owned();
    assert!(human.status.success(), "{said}{}", String::from_utf8_lossy(&human.stderr));
    assert!(said.contains("Time zone     Asia/Kolkata (UTC+05:30)\n"), "{said}");

    let as_json = totem(&scratch, &url, &["--json", "status"]).await;
    let status: Value = serde_json::from_slice(&as_json.stdout).unwrap();
    assert_eq!(status["time_zone"], json!({ "name": "Asia/Kolkata", "offset_minutes": 330 }));
    daemon.shutdown().await.expect("the hub stops");
}
