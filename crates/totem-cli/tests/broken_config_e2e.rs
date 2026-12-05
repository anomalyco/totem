//! `totem` with a broken hub configuration file says the file has a problem and where, and
//! still uses a hub that is running when it can find one.
//!
//! Before, the parse error was thrown away: `totem` fell back to the default address and said
//! the hub could not be reached (exit 3) while the hub was running fine on another port.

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
async fn a_broken_config_is_named_and_a_running_hub_is_still_found() {
    let home = std::env::temp_dir().join(format!("totem-broken-config-{}", uuid::Uuid::now_v7()));
    let data = home.join("data");
    std::fs::create_dir_all(&home).expect("temp home");
    let config_path = home.join("totem.toml");
    let good = format!(
        "[daemon]\nbus_id = \"broken-config\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{0}\"\n\
         state_db = \"{0}/state.db\"\nlog_level = \"warn\"\n",
        data.display()
    );
    std::fs::write(&config_path, &good).expect("write config");

    let daemon = DaemonRuntime::start(DaemonConfig::load(&config_path).expect("valid config"))
        .await
        .expect("the hub starts");
    // As totemd does once it is running.
    totem_daemon::locate::record_running_address(
        &data,
        &totem_daemon::banner::open_url(daemon.http_addr()),
    )
    .expect("record the address");

    // A one-character typo in the address, made while the hub runs.
    std::fs::write(&config_path, good.replace("127.0.0.1:0", "127.0.0.1:oops")).expect("break it");

    let running = totem(&home, &config_path, &["status"]).await;
    let stderr = String::from_utf8_lossy(&running.stderr);
    assert!(
        running.status.success(),
        "the running hub is still found and used: exit {:?}\n{stderr}",
        running.status.code()
    );
    assert!(stderr.contains(&config_path.display().to_string()), "it names the file: {stderr}");
    assert!(stderr.contains("bind_addr"), "it names the setting: {stderr}");
    assert!(!stderr.contains("Can't reach"), "{stderr}");

    daemon.shutdown().await.expect("the hub stops");

    let stopped = totem(&home, &config_path, &["status"]).await;
    let stderr = String::from_utf8_lossy(&stopped.stderr);
    assert_eq!(
        stopped.status.code(),
        Some(2),
        "with no hub to find, the configuration problem is the error: {stderr}"
    );
    assert!(stderr.contains(&config_path.display().to_string()), "{stderr}");
    assert!(stderr.contains("bind_addr"), "{stderr}");
    assert!(!stderr.contains("Can't reach the hub at http://127.0.0.1:8787"), "{stderr}");
    let _ = std::fs::remove_dir_all(&home);
}
