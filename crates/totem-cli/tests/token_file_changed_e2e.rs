//! When the hub's token file is deleted or replaced while the hub runs, `totem` says what
//! happened and what to do, instead of sending a token the hub refuses and telling the person
//! to run `totemd token` (which, before, made the same rejected token again).

use std::path::Path;
use std::process::Output;

use tokio::process::Command;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

async fn totem(home: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env("HOME", home)
        .env_remove("TOTEM_URL")
        .env_remove("TOTEM_TOKEN")
        .env_remove("TOTEM_CONFIG")
        .current_dir(home)
        .output()
        .await
        .expect("run totem")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_file_changed_while_the_hub_runs_is_explained() {
    let home = std::env::temp_dir().join(format!("totem-token-changed-{}", uuid::Uuid::now_v7()));
    let data = home.join("data");
    std::fs::create_dir_all(&home).expect("temp home");
    let config_path = home.join("totem.toml");
    std::fs::write(
        &config_path,
        format!(
            "[daemon]\nbus_id = \"token-changed\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nlog_level = \"warn\"\n",
            data.display()
        ),
    )
    .expect("write config");
    let daemon = DaemonRuntime::start(DaemonConfig::load(&config_path).expect("valid config"))
        .await
        .expect("the hub starts");
    // As totemd does once it is running.
    let url = totem_daemon::banner::open_url(daemon.http_addr());
    totem_daemon::locate::record_running_hub(&data, &url, Some(daemon.root_token()))
        .expect("record the hub");
    let text = std::fs::read_to_string(&config_path).expect("read");
    std::fs::write(&config_path, text.replace("127.0.0.1:0", &daemon.http_addr().to_string()))
        .expect("write the address");

    let fine = totem(&home, &config_path, &["status"]).await;
    assert!(fine.status.success(), "{}", String::from_utf8_lossy(&fine.stderr));

    std::fs::remove_file(data.join("access-token")).expect("delete the token file");
    let deleted = totem(&home, &config_path, &["status"]).await;
    let stderr = String::from_utf8_lossy(&deleted.stderr);
    assert_eq!(deleted.status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("is missing") && stderr.contains("Restart the hub"), "{stderr}");

    std::fs::write(data.join("access-token"), format!("totem_root_{}\n", "y".repeat(43)))
        .expect("replace the token file");
    let replaced = totem(&home, &config_path, &["status"]).await;
    let stderr = String::from_utf8_lossy(&replaced.stderr);
    assert_eq!(replaced.status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("was replaced") && stderr.contains("Restart the hub"), "{stderr}");

    daemon.shutdown().await.expect("the hub stops");
    let _ = std::fs::remove_dir_all(&home);
}
