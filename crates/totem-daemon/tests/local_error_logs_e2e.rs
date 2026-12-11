//! End-to-end tests for strictly local-only redacted error log collection,
//! runtime setting persistence, file rotation and authenticated hub admin routes.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use totem_adapter_state::PrincipalRole;
use totem_core::PrincipalId;
use totem_daemon::config::DaemonConfig;
use totem_daemon::error_log::{
    LocalErrorLogStore, CURRENT_LOG_FILE, LOGS_DIR_NAME, ROTATED_LOG_FILE, SETTINGS_FILE,
};
use totem_daemon::runtime::{DaemonOptions, DaemonRuntime};
use tracing_subscriber::layer::SubscriberExt as _;

const ROOT_TOKEN: &str = "totem_e2e_root_token_local_error_logs_01234567";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "totem-local-error-logs-{tag}-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&path).expect("temporary directory");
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

fn env_lookup(name: &str) -> Option<String> {
    match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        _ => None,
    }
}

fn config_with_error_logs(dir: &FsPath, error_logs_toml: &str) -> DaemonConfig {
    let dir_str = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "error-logs-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir_str}"
state_db = "{dir_str}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

{error_logs_toml}
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, env_lookup).expect("fixture config")
}

#[test]
fn redacts_secrets_and_sets_private_permissions_at_write_time() {
    let dir = TempDir::new("redact");
    let store = Arc::new(LocalErrorLogStore::new(dir.path(), true, 2 * 1024 * 1024));
    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());

    let pem_secret = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----";
    let api_key = "sk-test-EXAMPLE1234567890ApiKeyValue";

    tracing::subscriber::with_default(subscriber, || {
        tracing::error!(
            token = "Bearer secret_abc1234567890",
            password = "hunter2",
            "hue bridge failed"
        );
        tracing::warn!(
            detail = "connecting to https://admin:superpass@192.0.2.42/api",
            key_blob = pem_secret,
            "bridge warning with api key {}",
            api_key
        );
        // INFO and DEBUG must never be captured into errors.jsonl.
        tracing::info!("ordinary info line must not be written");
        tracing::debug!("ordinary debug line must not be written");
    });

    let log_file = dir.path().join(LOGS_DIR_NAME).join(CURRENT_LOG_FILE);
    assert!(log_file.exists(), "errors.jsonl must exist after error/warn");
    let raw = std::fs::read_to_string(&log_file).expect("read errors.jsonl");

    // Secrets must never appear anywhere on disk.
    for forbidden in [
        "secret_abc1234567890",
        "hunter2",
        "superpass",
        "192.0.2.42",
        "MIIBOgIBAAJBAKj34Gkx",
        api_key,
        "ordinary info line",
        "ordinary debug line",
    ] {
        assert!(
            !raw.contains(forbidden),
            "forbidden text {forbidden:?} leaked to disk:\n{raw}"
        );
    }

    assert!(raw.contains("hue bridge failed"), "message preserved:\n{raw}");
    assert!(raw.contains("[redacted]"), "redaction marker present:\n{raw}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = std::fs::metadata(dir.path().join(LOGS_DIR_NAME))
            .expect("logs dir meta")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&log_file)
            .expect("errors.jsonl meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "logs dir must be 0700, got {dir_mode:o}");
        assert_eq!(file_mode, 0o600, "errors.jsonl must be 0600, got {file_mode:o}");
    }

    let snapshot = store.read_recent(50).expect("read_recent");
    assert_eq!(snapshot.entries.len(), 2);
    assert_eq!(snapshot.total_entries, 2);
    assert_eq!(snapshot.entries[0].level, "ERROR");
    assert_eq!(snapshot.entries[0].message, "hue bridge failed");
    assert_eq!(
        snapshot.entries[0].fields.get("token").map(String::as_str),
        Some("[redacted]")
    );
    assert_eq!(
        snapshot.entries[0].fields.get("password").map(String::as_str),
        Some("[redacted]")
    );
    assert_eq!(snapshot.entries[1].level, "WARN");

    let exported = store.export_text(50).expect("export_text");
    assert!(
        exported.contains("Local log export (never sent automatically)"),
        "export header missing:\n{exported}"
    );
    assert!(
        exported.contains(env!("CARGO_PKG_VERSION")),
        "export version missing:\n{exported}"
    );
    assert!(
        exported.contains(std::env::consts::OS) && exported.contains(std::env::consts::ARCH),
        "export platform missing:\n{exported}"
    );
    assert!(!exported.contains('\u{2014}'), "no em dash in export");
    assert!(!exported.contains('\u{00B7}'), "no middle dot in export");
    assert!(!exported.contains("secret_abc1234567890"));
    assert!(!exported.contains("hunter2"));
}

#[test]
fn rotates_cleanly_past_max_file_bytes_and_caps_total_disk_usage() {
    let dir = TempDir::new("rotate");
    let max_bytes: usize = 2048;
    let store = Arc::new(LocalErrorLogStore::new(dir.path(), true, max_bytes));
    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());

    tracing::subscriber::with_default(subscriber, || {
        for index in 0..80u32 {
            tracing::error!(seq = index, "rotation event number {index} with some payload text");
        }
    });

    let current = dir.path().join(LOGS_DIR_NAME).join(CURRENT_LOG_FILE);
    let rotated = dir.path().join(LOGS_DIR_NAME).join(ROTATED_LOG_FILE);
    assert!(current.exists(), "errors.jsonl must exist");
    assert!(rotated.exists(), "errors.1.jsonl must exist after rotation");

    let current_len = std::fs::metadata(&current).expect("current meta").len();
    let rotated_len = std::fs::metadata(&rotated).expect("rotated meta").len();
    assert!(
        current_len <= max_bytes as u64,
        "current file {current_len} exceeded max_bytes {max_bytes}"
    );
    assert!(
        rotated_len <= max_bytes as u64,
        "rotated file {rotated_len} exceeded max_bytes {max_bytes}"
    );
    assert!(
        current_len + rotated_len <= (max_bytes * 2) as u64,
        "total bytes {} exceeded 2 * max_bytes",
        current_len + rotated_len
    );

    // Ensure no extra rotated files beyond errors.jsonl and errors.1.jsonl exist.
    let file_names: Vec<String> = std::fs::read_dir(dir.path().join(LOGS_DIR_NAME))
        .expect("read logs dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(file_names.len(), 2, "expected only 2 log files, got {file_names:?}");

    // read_recent combines errors.1.jsonl + errors.jsonl in oldest-to-newest order.
    let snapshot = store.read_recent(500).expect("read_recent");
    assert_eq!(snapshot.bytes, current_len + rotated_len);
    assert!(snapshot.entries.len() > 2);
    let last_msg = &snapshot.entries.last().expect("last").message;
    assert!(
        last_msg.contains("rotation event number 79"),
        "newest entry should be last, got {last_msg:?}"
    );
    let first_seq: u32 = snapshot.entries[0]
        .fields
        .get("seq")
        .expect("seq")
        .parse()
        .expect("numeric seq");
    let last_seq: u32 = snapshot
        .entries
        .last()
        .expect("last")
        .fields
        .get("seq")
        .expect("seq")
        .parse()
        .expect("numeric seq");
    assert!(
        first_seq < last_seq,
        "entries must be oldest-to-newest: {first_seq} < {last_seq}"
    );
}

#[test]
fn disabled_store_performs_zero_disk_writes_and_creates_no_files() {
    let dir = TempDir::new("disabled");
    let store = Arc::new(LocalErrorLogStore::new(dir.path(), false, 65_536));
    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());

    tracing::subscriber::with_default(subscriber, || {
        tracing::error!("should not be written while disabled");
        tracing::warn!("warning should not be written while disabled");
    });

    assert!(
        !dir.path().join(LOGS_DIR_NAME).exists(),
        "logs directory must not be created when disabled"
    );
    assert!(
        !dir.path().join(LOGS_DIR_NAME).join(CURRENT_LOG_FILE).exists(),
        "errors.jsonl must not be created when disabled"
    );
    let snapshot = store.read_recent(100).expect("read_recent");
    assert!(!snapshot.enabled);
    assert_eq!(snapshot.bytes, 0);
    assert!(snapshot.entries.is_empty());
}

#[test]
fn suppresses_tight_duplicate_error_loops() {
    let dir = TempDir::new("repeat");
    let store = Arc::new(
        LocalErrorLogStore::new(dir.path(), true, 65_536)
            .with_repeat_window(Duration::from_secs(60)),
    );
    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());

    tracing::subscriber::with_default(subscriber, || {
        for _ in 0..50 {
            tracing::error!(device = "bridge", "tight loop failure");
        }
        tracing::error!(device = "bridge", "a different error");
    });

    let snapshot = store.read_recent(100).expect("read_recent");
    assert_eq!(
        snapshot.entries.len(),
        2,
        "50 identical tight-loop errors must collapse to 1, plus 1 distinct error"
    );
}

#[test]
fn config_section_defaults_and_validates_bounds() {
    let dir = TempDir::new("config");
    let default_cfg = config_with_error_logs(dir.path(), "");
    let effective = default_cfg.error_logs_settings();
    assert!(effective.enabled);
    assert_eq!(effective.max_file_bytes, 2_097_152);

    let custom_cfg = config_with_error_logs(
        dir.path(),
        "[error_logs]\nenabled = false\nmax_file_bytes = 131072\n",
    );
    let custom = custom_cfg.error_logs_settings();
    assert!(!custom.enabled);
    assert_eq!(custom.max_file_bytes, 131_072);

    // Below minimum (65_536) is rejected.
    let dir_str = dir.path().display();
    let too_small = format!(
        r#"
[daemon]
bus_id = "bad-small"
bind_addr = "127.0.0.1:0"
data_dir = "{dir_str}"
state_db = "{dir_str}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"

[error_logs]
max_file_bytes = 1024
"#
    );
    assert!(
        DaemonConfig::from_toml_str_with_env(&too_small, env_lookup).is_err(),
        "max_file_bytes < 65536 must be rejected"
    );

    // Above maximum (52_428_800) is rejected.
    let too_large = format!(
        r#"
[daemon]
bus_id = "bad-large"
bind_addr = "127.0.0.1:0"
data_dir = "{dir_str}"
state_db = "{dir_str}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"

[error_logs]
max_file_bytes = 60000000
"#
    );
    assert!(
        DaemonConfig::from_toml_str_with_env(&too_large, env_lookup).is_err(),
        "max_file_bytes > 52428800 must be rejected"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_http_api_auth_toggle_persist_and_clear_e2e() {
    let dir = TempDir::new("http-e2e");
    let config = config_with_error_logs(
        dir.path(),
        "[error_logs]\nenabled = true\nmax_file_bytes = 65536\n",
    );
    let store = Arc::new(LocalErrorLogStore::from_config(&config));
    let daemon = DaemonRuntime::start_with_options(
        config.clone(),
        DaemonOptions {
            error_log_store: Some(Arc::clone(&store)),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts");

    let base = format!("http://{}", daemon.http_addr());
    let client = reqwest::Client::new();

    // 1. Unauthenticated requests are rejected with 401.
    for (method, path, body) in [
        (reqwest::Method::GET, "/v1/admin/error-logs", None),
        (
            reqwest::Method::PUT,
            "/v1/admin/error-logs/settings",
            Some(json!({ "enabled": false })),
        ),
        (reqwest::Method::DELETE, "/v1/admin/error-logs", None),
    ] {
        let mut req = client.request(method.clone(), format!("{base}{path}"));
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.expect("unauth request");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated {method} {path} must return 401"
        );
    }

    // Wrong token is also rejected with 401.
    let bad_tok = client
        .get(format!("{base}/v1/admin/error-logs"))
        .bearer_auth("totem_p_not_a_real_token")
        .send()
        .await
        .expect("bad token request");
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // Non-owner member token (Family) is rejected with 403.
    let member_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/alex").expect("principal"),
            PrincipalRole::Family,
            "Alex",
        )
        .expect("mint family token")
        .bearer_token;
    let member_resp = client
        .get(format!("{base}/v1/admin/error-logs"))
        .bearer_auth(&member_token)
        .send()
        .await
        .expect("member request");
    assert_eq!(
        member_resp.status(),
        StatusCode::FORBIDDEN,
        "non-admin member must receive 403"
    );

    // Admin principal token is allowed just like the hub owner.
    let admin_token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/pat").expect("principal"),
            PrincipalRole::Admin,
            "Pat",
        )
        .expect("mint admin token")
        .bearer_token;
    let admin_resp = client
        .get(format!("{base}/v1/admin/error-logs"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .expect("admin request");
    assert_eq!(
        admin_resp.status(),
        StatusCode::OK,
        "admin principal must be allowed"
    );

    // 2. Emit a redacted error event through the store's tracing layer.
    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!(
            token = "Bearer secret_abc1234567890",
            password = "hunter2",
            "hue bridge failed"
        );
    });

    // 3. Authenticated owner GET returns structured entries + export text.
    let get_resp = client
        .get(format!("{base}/v1/admin/error-logs?limit=200"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("owner GET");
    assert_eq!(get_resp.status(), StatusCode::OK);
    let body: Value = get_resp.json().await.expect("json");
    assert_eq!(body["enabled"], json!(true));
    assert!(body["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(body["path"]
        .as_str()
        .expect("path")
        .ends_with(CURRENT_LOG_FILE));
    let entries = body["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["message"], json!("hue bridge failed"));
    assert_eq!(entries[0]["fields"]["token"], json!("[redacted]"));
    assert_eq!(entries[0]["fields"]["password"], json!("[redacted]"));
    let text = body["text"].as_str().expect("text");
    assert!(text.contains("Local log export (never sent automatically)"));
    assert!(text.contains("hue bridge failed"));
    assert!(!text.contains("secret_abc1234567890"));
    assert!(!text.contains("hunter2"));

    // 4. Disable via PUT /v1/admin/error-logs/settings -> stops writes immediately & persists.
    let put_off = client
        .put(format!("{base}/v1/admin/error-logs/settings"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .expect("PUT off");
    assert_eq!(put_off.status(), StatusCode::OK);
    let put_off_json: Value = put_off.json().await.expect("json");
    assert_eq!(put_off_json, json!({ "enabled": false }));

    let settings_file = dir.path().join(LOGS_DIR_NAME).join(SETTINGS_FILE);
    assert!(settings_file.exists(), "settings.json must be persisted");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&settings_file)
            .expect("settings meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "settings.json must be 0600, got {mode:o}");
    }

    let bytes_before = store.read_recent(50).expect("read").bytes;
    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!("must be ignored while disabled");
    });
    let after_disabled = store.read_recent(50).expect("read");
    assert_eq!(after_disabled.entries.len(), 1);
    assert_eq!(after_disabled.bytes, bytes_before);

    // 5. Persisted setting survives restart even though config has enabled = true.
    let restarted_store = LocalErrorLogStore::from_config(&config);
    assert!(
        !restarted_store.is_enabled(),
        "persisted enabled=false must survive restart over config default"
    );

    // 6. Re-enable via PUT -> resumes writing immediately.
    let put_on = client
        .put(format!("{base}/v1/admin/error-logs/settings"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .expect("PUT on");
    assert_eq!(put_on.status(), StatusCode::OK);
    assert_eq!(put_on.json::<Value>().await.expect("json"), json!({ "enabled": true }));

    let subscriber = tracing_subscriber::registry().with(store.tracing_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!("captured after re-enabling");
    });
    let after_reenable = store.read_recent(50).expect("read");
    assert_eq!(after_reenable.entries.len(), 2);
    assert_eq!(after_reenable.entries[1].message, "captured after re-enabling");

    // 7. DELETE /v1/admin/error-logs clears log files on disk.
    let del_resp = client
        .delete(format!("{base}/v1/admin/error-logs"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("DELETE");
    assert_eq!(del_resp.status(), StatusCode::OK);
    assert_eq!(
        del_resp.json::<Value>().await.expect("json"),
        json!({ "cleared": true, "bytes": 0 })
    );
    assert!(!dir.path().join(LOGS_DIR_NAME).join(CURRENT_LOG_FILE).exists());
    assert!(!dir.path().join(LOGS_DIR_NAME).join(ROTATED_LOG_FILE).exists());

    let after_clear: Value = client
        .get(format!("{base}/v1/admin/error-logs"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET after clear")
        .json()
        .await
        .expect("json");
    assert_eq!(after_clear["bytes"], json!(0));
    assert_eq!(after_clear["entries"], json!([]));
    assert_eq!(after_clear["enabled"], json!(true));

    // 8. Input validation for authenticated requests, and auth runs before body parsing.
    let bad_query = client
        .get(format!("{base}/v1/admin/error-logs?limit=abc"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("bad query");
    assert_eq!(bad_query.status(), StatusCode::BAD_REQUEST);

    let bad_body = client
        .put(format!("{base}/v1/admin/error-logs/settings"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "enabled": "not-a-bool" }))
        .send()
        .await
        .expect("bad body");
    assert_eq!(bad_body.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let unauth_bad_body = client
        .put(format!("{base}/v1/admin/error-logs/settings"))
        .json(&json!({ "unexpected": 123 }))
        .send()
        .await
        .expect("unauth bad body");
    assert_eq!(
        unauth_bad_body.status(),
        StatusCode::UNAUTHORIZED,
        "auth must reject before parsing request body"
    );

    // 9. Disable, restart the hub cleanly, and confirm persisted enabled=false over HTTP.
    let disable_before_restart = client
        .put(format!("{base}/v1/admin/error-logs/settings"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .expect("disable before restart");
    assert_eq!(disable_before_restart.status(), StatusCode::OK);

    daemon.shutdown().await.expect("hub stops cleanly");

    let restarted = DaemonRuntime::start(config)
        .await
        .expect("hub restarts cleanly");
    let restarted_base = format!("http://{}", restarted.http_addr());
    let restarted_get: Value = client
        .get(format!("{restarted_base}/v1/admin/error-logs"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET after restart")
        .json()
        .await
        .expect("json");
    assert_eq!(
        restarted_get["enabled"],
        json!(false),
        "persisted enabled=false must survive a full hub restart"
    );
    restarted.shutdown().await.expect("restarted hub stops cleanly");
}