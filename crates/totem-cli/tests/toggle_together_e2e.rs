//! Many `totem toggle` commands at once, against a real hub: every toggle flips the device
//! exactly once, so the device ends on the parity of the number of toggles, and the answers
//! the commands print are the states the device passed through, one each.

use std::path::{Path as FsPath, PathBuf};
use std::process::Stdio;

use serde_json::{json, Value};
use tokio::process::Command;
use totem_core::{Path, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_toggles_0123456789ab";

/// How many toggles run at once.
const TOGETHER: usize = 100;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-toggle-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }

    fn path(&self) -> &FsPath {
        &self.0
    }
}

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
bus_id = "totem-toggle-e2e"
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
    .expect("fixture configuration")
}

fn held_on(daemon: &RunningDaemon) -> bool {
    let bus = daemon.bus();
    let thing = bus
        .paths()
        .resolve(&Path::new("/helpers/porch-light").expect("valid path"))
        .expect("the porch light is mounted");
    let held = bus
        .retained_event(thing, &SchemaName::parse("switch@1").expect("valid schema"))
        .expect("the porch light reports whether it is on")
        .payload;
    held["on"].as_bool().expect("a boolean")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_hundred_toggles_at_once_each_flip_the_device_exactly_once() {
    let dir = TempDir::new();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).expect("a home folder");
    let daemon = DaemonRuntime::start(hub_config(&dir.path().join("hub"))).await.expect("the hub starts");
    let url = format!("http://{}", daemon.http_addr());
    assert!(!held_on(&daemon), "the porch light starts off");

    let mut runs = Vec::new();
    for _ in 0..TOGETHER {
        let mut command = Command::new(env!("CARGO_BIN_EXE_totem"));
        command
            .args(["--url", &url, "--token", ROOT_TOKEN, "--json", "toggle", "Porch light"])
            .env_clear()
            .env("HOME", &home)
            .current_dir(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        runs.push(command.spawn().expect("totem starts"));
    }
    let mut answers_on = 0usize;
    let mut answers_off = 0usize;
    let mut refused_busy = 0usize;
    for run in runs {
        let output = run.wait_with_output().await.expect("totem finishes");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let answer: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
            panic!("one JSON answer: {stdout} {}", String::from_utf8_lossy(&output.stderr))
        });
        if !output.status.success() {
            // The hub's core lets one sender have at most 64 requests waiting; above that it
            // refuses at once and says so. A refused toggle changed nothing.
            assert_eq!(answer["error"]["code"], json!("resource_exhausted"), "a toggle failed: {answer}");
            refused_busy += 1;
            continue;
        }
        match answer["done"].as_str() {
            Some("Porch light is on") => answers_on += 1,
            Some("Porch light is off") => answers_off += 1,
            other => panic!("unexpected answer {other:?}: {answer}"),
        }
    }

    // Each toggle was applied once, one after another: from off, the answers alternate on,
    // off, on, ... so they split evenly (one more "on" for an odd count), and the light ends
    // where the parity of the toggles says.
    let toggled = answers_on + answers_off;
    assert_eq!(toggled + refused_busy, TOGETHER);
    assert!(toggled >= 64, "only {toggled} of {TOGETHER} toggles were taken");
    assert_eq!(held_on(&daemon), !toggled.is_multiple_of(2), "{toggled} toggles from off");
    assert_eq!(
        json!({ "on": answers_on, "off": answers_off }),
        json!({ "on": toggled.div_ceil(2), "off": toggled / 2 }),
        "every toggle must report the state it left the light in"
    );
    daemon.shutdown().await.expect("the hub stops");
}
