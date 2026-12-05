//! `totem integrations change` and saved passwords, end to end against a real hub runtime.
//!
//! A saved password or key belongs to the settings it was saved for, and a person can always
//! replace or clear it from the command line: a Frigate source switched from a Reolink camera
//! to a Frigate server drops the camera's sign-in, takes a token of its own, and that token
//! can be cleared again. Addresses are loopback, where nothing answers.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};

use serde_json::Value;
use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_cli_secrets_e2e_token_0123456789abc";
const VAULT_PASSPHRASE: &str = "totem-cli-secrets-e2e-vault-passphrase";
const CAMERA_PASSWORD: &str = "cli-e2e-camera-password-31";
const SERVER_TOKEN: &str = "cli-e2e-frigate-token-58";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("totem-cli-secrets-{}", uuid::Uuid::now_v7()));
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
bus_id = "cli-secrets-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{TOTEM_VAULT_KEY}}"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    })
    .expect("fixture config")
}

struct Hub {
    daemon: Option<RunningDaemon>,
    url: String,
    scratch: Scratch,
}

impl Hub {
    async fn start() -> Self {
        let scratch = Scratch::new();
        let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("hub starts");
        let url = format!("http://{}", daemon.http_addr());
        Self { daemon: Some(daemon), url, scratch }
    }

    async fn totem_with(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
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
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in env {
            command.env(key, value);
        }
        command.output().await.expect("totem runs")
    }

    async fn totem(&self, args: &[&str]) -> Output {
        self.totem_with(args, &[]).await
    }

    async fn secrets(&self) -> Value {
        let output = self.totem(&["--json", "integrations", "settings", "frigate"]).await;
        let settings: Value = serde_json::from_slice(&output.stdout).expect("settings as JSON");
        settings["settings"]["secrets"].clone()
    }

    fn saved_file(&self) -> String {
        std::fs::read_to_string(self.scratch.0.join("integrations/frigate.toml")).expect("saved file")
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

#[track_caller]
fn ok(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(0), "stdout: {}\nstderr: {}", stdout(output), stderr(output));
    stdout(output)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_secret_follows_its_type_and_can_be_replaced_or_cleared_from_the_command_line() {
    let hub = Hub::start().await;

    // A Reolink camera, with its sign-in.
    ok(&hub
        .totem_with(
            &[
                "integrations", "add", "frigate",
                "--set", "devices.1.name=Drive camera",
                "--set", "devices.1.host=127.0.0.1",
                "--set", "devices.1.backend=reolink",
                "--set", "devices.1.username=admin",
                "--secret-env", "devices.1.password=CAMERA_PASSWORD",
            ],
            &[("CAMERA_PASSWORD", CAMERA_PASSWORD)],
        )
        .await);
    assert_eq!(hub.secrets().await["devices.drive-camera.password"]["saved"], true);
    // The user name is kept sealed with the password: it reads as saved, never as missing.
    assert_eq!(hub.secrets().await["devices.drive-camera.username"]["saved"], true);
    let shown = ok(&hub.totem(&["integrations", "settings", "frigate"]).await);
    assert!(shown.contains("devices.1.username = Saved, not shown"), "{shown}");
    // A new user name alone says why the password is needed with it.
    let alone = hub.totem(&["integrations", "change", "frigate", "--set", "devices.1.username=installer"]).await;
    assert_ne!(alone.status.code(), Some(0), "{}", stdout(&alone));
    assert!(stderr(&alone).contains("kept sealed with"), "{}", stderr(&alone));

    // Its password is needed while it is a Reolink camera, so it is replaced, not cleared.
    let refused = hub.totem(&["integrations", "change", "frigate", "--clear", "devices.1.password"]).await;
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("Enter the password"), "{}", stderr(&refused));
    assert_eq!(hub.secrets().await["devices.drive-camera.password"]["saved"], true);

    // Now a Frigate server: the camera's sign-in is not carried over.
    ok(&hub.totem(&["integrations", "change", "frigate", "--set", "devices.1.backend=frigate"]).await);
    let secrets = hub.secrets().await;
    assert_eq!(secrets["devices.drive-camera.token"]["saved"], false, "{secrets}");
    assert!(secrets.get("devices.drive-camera.password").is_none(), "a Frigate server takes no password: {secrets}");
    assert!(!hub.saved_file().contains("secret_handle"), "{}", hub.saved_file());

    // It takes a token of its own, and the token can be cleared again by number or by name.
    ok(&hub
        .totem_with(
            &["integrations", "change", "frigate", "--secret-env", "devices.1.token=SERVER_TOKEN"],
            &[("SERVER_TOKEN", SERVER_TOKEN)],
        )
        .await);
    assert_eq!(hub.secrets().await["devices.drive-camera.token"]["saved"], true);
    assert!(hub.saved_file().contains("secret://frigate-drive-camera-token"));
    ok(&hub.totem(&["integrations", "change", "frigate", "--clear", "devices.1.token"]).await);
    assert_eq!(hub.secrets().await["devices.drive-camera.token"]["saved"], false);
    assert!(!hub.saved_file().contains("secret_handle"), "{}", hub.saved_file());
    ok(&hub
        .totem_with(
            &["integrations", "change", "frigate", "--secret-env", "devices.1.token=SERVER_TOKEN"],
            &[("SERVER_TOKEN", SERVER_TOKEN)],
        )
        .await);
    assert_eq!(hub.secrets().await["devices.drive-camera.token"]["saved"], true);
    ok(&hub.totem(&["integrations", "change", "frigate", "--clear", "devices.drive-camera.token"]).await);
    assert_eq!(hub.secrets().await["devices.drive-camera.token"]["saved"], false);

    // Only a password or key can be cleared.
    let not_secret = hub.totem(&["integrations", "change", "frigate", "--clear", "devices.1.host"]).await;
    assert_eq!(not_secret.status.code(), Some(2), "{}", stderr(&not_secret));
    assert!(stderr(&not_secret).contains("not a password or key"), "{}", stderr(&not_secret));

    for output in [stdout(&refused), stderr(&refused)] {
        assert!(!output.contains(CAMERA_PASSWORD) && !output.contains(SERVER_TOKEN));
    }
}
