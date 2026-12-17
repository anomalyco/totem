//! A running hub says so when its vault key file no longer opens its vault.
//!
//! The hub keeps the key it started with, so it goes on working; but it would not start again
//! with the key file as it is now. Before, `wrath status` read "Running" with no problem while
//! `wrathd check` already refused the key: the person learned of it only at the next restart.

use std::path::Path as FsPath;
use std::time::Duration;

use wrath_daemon::config::DaemonConfig;
use wrath_daemon::integrations::IntegrationState;
use wrath_daemon::runtime::DaemonRuntime;

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &FsPath) -> DaemonConfig {
    let file = dir.join("config").join("wrath.toml");
    std::fs::create_dir_all(file.parent().expect("parent")).expect("config folder");
    std::fs::write(
        &file,
        format!(
            "[daemon]\nbus_id = \"vault-key-changed\"\nbind_addr = \"127.0.0.1:0\"\n\
             data_dir = \"{}\"\nlog_level = \"warn\"\n\n[vault]\nenabled = true\n",
            dir.join("data").display()
        ),
    )
    .expect("write config");
    DaemonConfig::load_with_env(&file, |_| None).expect("fixture configuration")
}

/// A safety net so a broken hub fails the test instead of hanging it; nothing is timed.
const AT_MOST: Duration = Duration::from_secs(120);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_key_file_that_no_longer_opens_the_vault_is_a_problem_until_it_is_put_back() {
    let dir = std::env::temp_dir().join(format!("wrath-vault-key-changed-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let config = config(&scratch.0);
    let daemon = DaemonRuntime::start(config.clone()).await.expect("the hub starts");
    let key_file = wrath_daemon::access::vault_key_file(&config);
    let right_key = std::fs::read(&key_file).expect("the hub made its vault key");
    let mut board = daemon.integration_watcher();
    assert!(board.borrow().get("vault").is_none(), "a vault that opens is not listed");

    std::fs::write(&key_file, "bm90IHRoZSBrZXkgdGhhdCBzZWFsZWQgdGhpcyB2YXVsdA").expect("another key");
    let message = tokio::time::timeout(
        AT_MOST,
        board.wait_for(|board| board.get("vault").is_some_and(|status| status.state() == IntegrationState::Failed)),
    )
    .await
    .expect("the hub says its vault key is wrong")
    .expect("the hub runs")
    .get("vault")
    .and_then(|status| status.message().map(str::to_owned))
    .unwrap_or_default();
    assert!(message.contains("vault key"), "{message}");
    assert!(message.contains("will not start again"), "{message}");
    assert!(message.contains(&key_file.display().to_string()), "{message}");

    let health: serde_json::Value = reqwest::get(format!("http://{}/v1/health", daemon.http_addr()))
        .await
        .expect("GET /v1/health")
        .json()
        .await
        .expect("JSON");
    assert_eq!(health["status"], "degraded", "{health}");

    // Put back, the problem goes away.
    std::fs::write(&key_file, &right_key).expect("the right key again");
    tokio::time::timeout(AT_MOST, board.wait_for(|board| board.get("vault").is_none()))
        .await
        .expect("the problem clears once the key is back")
        .expect("the hub runs");
    daemon.shutdown().await.expect("the hub stops");
}
