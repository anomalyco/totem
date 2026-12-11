//! End-to-end tests for `totem logs` and `totem logs errors` against a real in-process hub.

use std::path::{Path as FsPath, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::process::Command;
use totem_adapter_state::PrincipalRole;
use totem_core::PrincipalId;
use totem_daemon::config::DaemonConfig;
use totem_daemon::error_log::{LocalErrorLogStore, CURRENT_LOG_FILE};
use totem_daemon::runtime::{DaemonOptions, DaemonRuntime};
use tracing_subscriber::layer::SubscriberExt as _;

const ROOT_TOKEN: &str = "totem_cli_error_logs_e2e_token_0123456789";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "totem-cli-error-logs-e2e-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(dir.join("home")).expect("scratch home");
        Self(dir)
    }

    fn path(&self) -> &FsPath {
        &self.0
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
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
bus_id = "cli-error-logs-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[error_logs]
enabled = true
max_file_bytes = 65536
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture config")
}

async fn totem(scratch: &Scratch, url: &str, token: &str, args: &[&str]) -> Output {
    let home = scratch.home();
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .args(["--url", url, "--token", token])
        .args(args)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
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
async fn totem_logs_errors_tail_export_toggle_clear_and_permissions_e2e() {
    let scratch = Scratch::new();
    let cfg = config(scratch.path());
    let store = Arc::new(LocalErrorLogStore::from_config(&cfg));
    let daemon = DaemonRuntime::start_with_options(
        cfg,
        DaemonOptions {
            error_log_store: Some(Arc::clone(&store)),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts");
    let url = format!("http://{}", daemon.http_addr());

    // Emit two redacted log events directly into the hub's local error log store.
    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!(
            token = "Bearer secret_cli_e2e_token_987654321",
            password = "cli_fixture_password",
            "hue bridge failed to connect"
        );
        tracing::warn!(host = "192.0.2.50", "zigbee coordinator retry scheduled");
    });

    // 1. `totem logs` defaults to showing recent local error logs cleanly.
    let default_out = totem(&scratch, &url, ROOT_TOKEN, &["logs"]).await;
    let default_text = String::from_utf8_lossy(&default_out.stdout);
    let default_err = String::from_utf8_lossy(&default_out.stderr);
    assert!(
        default_out.status.success(),
        "totem logs failed:\nstdout:\n{default_text}\nstderr:\n{default_err}"
    );
    assert!(default_text.contains("enabled"), "{default_text}");
    assert!(default_text.contains(CURRENT_LOG_FILE), "{default_text}");
    assert!(default_text.contains("hue bridge failed to connect"), "{default_text}");
    assert!(default_text.contains("zigbee coordinator retry scheduled"), "{default_text}");
    assert!(default_text.contains("[redacted]"), "{default_text}");
    assert!(!default_text.contains("secret_cli_e2e_token_987654321"), "{default_text}");
    assert!(!default_text.contains("cli_fixture_password"), "{default_text}");
    assert!(!default_text.contains('\u{2014}'), "no em dash in CLI output");
    assert!(!default_text.contains('\u{00B7}'), "no middle dot in CLI output");

    // 2. `totem logs errors --tail 1 --json` returns one JSON document with only the newest entry.
    let tail_json = totem(
        &scratch,
        &url,
        ROOT_TOKEN,
        &["logs", "errors", "--tail", "1", "--json"],
    )
    .await;
    assert!(
        tail_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&tail_json.stderr)
    );
    let parsed: Value = serde_json::from_slice(&tail_json.stdout).expect("valid json");
    assert_eq!(parsed["enabled"], json!(true));
    assert_eq!(parsed["total_entries"], json!(2));
    let entries = parsed["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0]["message"],
        json!("zigbee coordinator retry scheduled")
    );

    // 3. `totem logs errors --export <PATH>` writes redacted plain-text export safely.
    let export_path = scratch.home().join("exported-errors.txt");
    let export_str = export_path.display().to_string();
    let export_out = totem(
        &scratch,
        &url,
        ROOT_TOKEN,
        &["logs", "errors", "--export", &export_str],
    )
    .await;
    assert!(
        export_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let export_stdout = String::from_utf8_lossy(&export_out.stdout);
    assert!(!export_stdout.contains('\u{2014}'));
    assert!(!export_stdout.contains('\u{00B7}'));
    assert!(export_path.exists(), "export file must exist");
    let exported = std::fs::read_to_string(&export_path).expect("read exported file");
    assert!(exported.contains("Local log export (never sent automatically)"));
    assert!(exported.contains("hue bridge failed to connect"));
    assert!(exported.contains("zigbee coordinator retry scheduled"));
    assert!(!exported.contains("secret_cli_e2e_token_987654321"));
    assert!(!exported.contains("cli_fixture_password"));
    assert!(!exported.contains('\u{2014}'));
    assert!(!exported.contains('\u{00B7}'));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&export_path)
            .expect("export meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "exported log file must be 0600, got {mode:o}");
    }

    // 4. `--disable` disables local collection and persists on the hub.
    let disable_out = totem(
        &scratch,
        &url,
        ROOT_TOKEN,
        &["logs", "errors", "--disable"],
    )
    .await;
    assert!(
        disable_out.status.success(),
        "disable failed: {}",
        String::from_utf8_lossy(&disable_out.stderr)
    );
    let disable_stdout = String::from_utf8_lossy(&disable_out.stdout);
    assert!(disable_stdout.to_ascii_lowercase().contains("disabled"), "{disable_stdout}");
    assert!(!store.is_enabled());

    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!("ignored while disabled via cli");
    });
    assert_eq!(store.read_recent(50).expect("read").total_entries, 2);

    // 5. `--enable --json` re-enables local collection.
    let enable_out = totem(
        &scratch,
        &url,
        ROOT_TOKEN,
        &["logs", "errors", "--enable", "--json"],
    )
    .await;
    assert!(
        enable_out.status.success(),
        "enable failed: {}",
        String::from_utf8_lossy(&enable_out.stderr)
    );
    let enable_json: Value = serde_json::from_slice(&enable_out.stdout).expect("enable json");
    assert_eq!(enable_json, json!({ "enabled": true }));
    assert!(store.is_enabled());

    // 6. `--clear` removes saved local error log files.
    let clear_out = totem(&scratch, &url, ROOT_TOKEN, &["logs", "errors", "--clear"]).await;
    assert!(
        clear_out.status.success(),
        "clear failed: {}",
        String::from_utf8_lossy(&clear_out.stderr)
    );
    let after_clear = totem(&scratch, &url, ROOT_TOKEN, &["logs", "errors"]).await;
    assert!(after_clear.status.success());
    let after_clear_text = String::from_utf8_lossy(&after_clear.stdout);
    assert!(
        after_clear_text.contains("No errors or warnings recorded"),
        "{after_clear_text}"
    );
    assert_eq!(store.read_recent(50).expect("read").bytes, 0);

    // 7. Non-admin member token gets exit code 4 (NotAllowed).
    let family_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/sam").expect("principal"),
            PrincipalRole::Family,
            "Sam",
        )
        .expect("mint family token")
        .bearer_token;
    let member_out = totem(&scratch, &url, &family_token, &["logs", "errors"]).await;
    assert_eq!(member_out.status.code(), Some(4));

    daemon.shutdown().await.expect("hub stops");
}