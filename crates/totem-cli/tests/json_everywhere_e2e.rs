//! Every `totem` command with `--json` prints exactly one JSON document on standard output,
//! whether it succeeds, is refused, or fails, against a real hub runtime on an ephemeral port.
//!
//! A script reads the whole of standard output with one JSON parser; two documents, a
//! document followed by an error, or plain text are all failures here.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};

use serde_json::Value;
use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_cli_json_everywhere_token_0123456789";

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
bus_id = "cli-json-everywhere"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
definitions = []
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
        let dir = std::env::temp_dir().join(format!("totem-cli-json-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("home")).unwrap();
        let scratch = Scratch(dir);
        let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts");
        let url = format!("http://{}", daemon.http_addr());
        Self { daemon: Some(daemon), url, scratch }
    }

    fn home(&self) -> PathBuf {
        self.scratch.0.join("home")
    }

    async fn totem(&self, args: &[&str]) -> Output {
        let home = self.home();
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
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Why `out` is not one JSON document (an object, with an error code and message when the
/// command failed), or `None` when it is.
fn not_one_document(args: &[&str], out: &Output) -> Option<String> {
    let value: Value = match serde_json::from_slice(&out.stdout) {
        Ok(value) => value,
        Err(err) => {
            return Some(format!(
                "{args:?} (exit {:?}) did not print one JSON document ({err}):\nstdout: {}\nstderr: {}",
                out.status.code(),
                text(&out.stdout),
                text(&out.stderr)
            ))
        }
    };
    if !value.is_object() {
        return Some(format!("{args:?} printed {value}"));
    }
    let error = &value["error"];
    if !out.status.success() && !(error["code"].is_string() && error["message"].is_string()) {
        return Some(format!("{args:?} failed (exit {:?}) without an error code and message: {value}", out.status.code()));
    }
    None
}

#[track_caller]
fn one_document(args: &[&str], out: &Output) {
    if let Some(problem) = not_one_document(args, out) {
        panic!("{problem}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_command_prints_one_json_document() {
    let hub = Hub::start().await;
    let outside = hub.scratch.0.join("out");
    std::fs::create_dir_all(&outside).unwrap();
    let outside = outside.to_string_lossy().into_owned();
    let private_key = format!("{outside}/key.private.json");
    let public_key = format!("{outside}/key.public.json");
    let missing = format!("{outside}/missing.json");

    // A home to work on: two switches in the hub and a room.
    for args in [
        vec!["--json", "integrations", "add", "helpers", "--set", "switches.1.name=Desk lamp", "--set", "switches.2.name=Fan"],
        vec!["--json", "rooms", "add", "Study"],
        vec!["--json", "devices", "move", "Desk lamp", "--to", "Study"],
    ] {
        let out = hub.totem(&args).await;
        assert!(out.status.success(), "{args:?}: {}{}", text(&out.stdout), text(&out.stderr));
        one_document(&args, &out);
    }

    let every: Vec<Vec<&str>> = vec![
        // Reading the home.
        vec!["status"],
        vec!["devices"],
        vec!["devices", "--room", "Study"],
        vec!["devices", "--room", "Attic"],
        vec!["devices", "--room", ""],
        vec!["rooms"],
        vec!["routines"],
        vec!["scenes"],
        vec!["approvals"],
        vec!["integrations"],
        vec!["integrations", "available"],
        vec!["integrations", "available", "light"],
        vec!["integrations", "found"],
        vec!["integrations", "settings", "helpers"],
        vec!["integrations", "settings", "toaster"],
        // Changing devices.
        vec!["on", "desk lamp"],
        vec!["off", "desk lamp"],
        vec!["toggle", "fan"],
        vec!["set", "desk lamp", "brightness", "40"],
        vec!["set", "desk lamp", "colour", "40"],
        vec!["lock", "desk lamp"],
        vec!["unlock", "desk lamp"],
        vec!["open", "desk lamp"],
        vec!["close", "desk lamp"],
        vec!["arm", "home"],
        vec!["disarm"],
        vec!["on", "nothing here"],
        vec!["on", ""],
        vec!["devices", "rename", "fan", "--to", "Ceiling fan"],
        vec!["devices", "rename", "ceiling fan", "--own-name"],
        vec!["devices", "move", "fan", "--to", "Attic"],
        vec!["devices", "move", "fan", "--no-room"],
        // Rooms.
        vec!["rooms", "add", "Den"],
        vec!["rooms", "add", "Den"],
        vec!["rooms", "rename", "den", "--to", "Snug"],
        vec!["rooms", "remove", "snug"],
        vec!["rooms", "remove", "snug", "--yes"],
        vec!["rooms", "remove", ""],
        // Routines and scenes.
        vec!["routines", "add", "At 7am, turn on the desk lamp"],
        vec!["routines", "add", "At 7am, turn on the desk lamp", "--yes"],
        vec!["routines", "add", "Whenever the moon is blue, sing"],
        vec!["routines", "off", "at 7am turn on the desk lamp"],
        vec!["routines", "on", "at 7am turn on the desk lamp"],
        vec!["routines", "run", "at 7am turn on the desk lamp"],
        vec!["routines", "run", "nothing here"],
        vec!["routines", "remove", "at 7am turn on the desk lamp"],
        vec!["routines", "remove", "at 7am turn on the desk lamp", "--yes"],
        vec!["scenes", "save", "Evening"],
        vec!["scenes", "activate", "evening"],
        vec!["scenes", "rename", "evening", "--to", "Night"],
        vec!["scenes", "activate", "nothing here"],
        // Approvals.
        vec!["approvals", "allow", "0190a5c4"],
        vec!["approvals", "deny", "0190a5c4"],
        // Integrations.
        vec!["integrations", "add", "helpers"],
        vec!["integrations", "add", "toaster"],
        vec!["integrations", "change", "helpers", "--set", "switches.3.name=Kettle"],
        vec!["integrations", "change", "helpers", "--set", "nonsense=1"],
        vec!["integrations", "off", "helpers"],
        vec!["integrations", "on", "helpers"],
        vec!["integrations", "continue", "hue"],
        vec!["integrations", "cancel", "hue"],
        vec!["integrations", "apple-home"],
        vec!["integrations", "remove", "helpers"],
        vec!["integrations", "remove", "helpers", "--yes"],
        // The watch with a room it cannot find stops before it streams.
        vec!["watch", "--room", "attic", "--limit", "1"],
        // Shell completions.
        vec!["completions", "bash"],
        vec!["completions", "nope"],
        // Usage mistakes.
        vec!["on"],
        vec!["approvals", "allow"],
        vec!["frobnicate"],
        vec!["dev"],
        // Developer tools.
        vec!["dev", "health"],
        vec!["dev", "openapi"],
        vec!["dev", "paths"],
        vec!["dev", "schemas"],
        vec!["dev", "grants"],
        vec!["dev", "watch", "--limit", "1"],
        vec!["dev", "emit", "--path", "/nope", "--schema", "nope@1", "--payload", "{}"],
        vec!["dev", "request", "--path", "/nope", "--schema", "nope@1", "--payload", "{}"],
        vec!["dev", "request", "--path", "/nope", "--schema", "nope@1", "--payload", "{bad"],
        vec!["dev", "approve", "0190a5c4-7d1e-7b3a-9f00-2c5e8d1a4b6f", "--yes"],
        vec!["dev", "adapter", "new", "demo", "--out", &outside],
        vec!["dev", "adapter", "new", "demo", "--out", &outside],
        vec!["dev", "adapter", "keygen", "--key-id", "ci", "--out-private", &private_key, "--out-public", &public_key, "--role", "package"],
        vec!["dev", "adapter", "search", "lamp", "--index", &missing, "--trusted-keys", &missing],
        vec!["dev", "adapter", "verify", &missing],
    ];
    let mut problems = Vec::new();
    for args in every {
        let mut with_json = vec!["--json"];
        with_json.extend(args.iter().copied());
        let out = hub.totem(&with_json).await;
        problems.extend(not_one_document(&with_json, &out));
        // `--json` placed after the command reads the same.
        let mut after = args.clone();
        after.push("--json");
        let out = hub.totem(&after).await;
        problems.extend(not_one_document(&after, &out));
    }
    assert!(problems.is_empty(), "{} commands:\n\n{}", problems.len(), problems.join("\n\n"));
}
