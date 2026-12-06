//! A hub that is up at once still starts its routines only once every integration has had its
//! first attempt (or the wait for them ran out), so a routine that came due while the hub was
//! down or starting finds its devices instead of failing on one not registered yet.
//!
//! The MQTT broker here takes the connection and never answers, so its first attempt cannot
//! end while the listener is open. Closing it ends the attempt, and the routines start.

use std::path::Path;
use std::time::Duration;

use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonOptions, DaemonRuntime};

fn config(dir: &Path, port: u16) -> DaemonConfig {
    let text = format!(
        r#"
[daemon]
bus_id = "routines-wait"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
log_level = "warn"

[flows]
enabled = true

[mqtt]
enabled = true
host = "127.0.0.1"
port = {port}
allowed_cidrs = ["127.0.0.1/32"]
"#,
        dir = dir.display()
    );
    DaemonConfig::from_toml_str(&text).expect("fixture config")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_up_at_once_starts_its_routines_after_every_integrations_first_attempt() {
    let dir = std::env::temp_dir().join(format!("totem-routines-wait-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = silent.local_addr().expect("addr").port();

    let options = DaemonOptions { answer_at_once: true, ..DaemonOptions::default() };
    let daemon = DaemonRuntime::start_with_options(config(&dir, port), options).await.expect("the hub starts");
    let mut routines = daemon.routines_started();
    assert!(!*routines.borrow(), "routines started while MQTT was still on its first attempt");

    // The broker goes away: MQTT's first attempt ends, and the routines start.
    drop(silent);
    tokio::time::timeout(Duration::from_secs(30), routines.wait_for(|started| *started))
        .await
        .expect("the routines start once MQTT's first attempt ended")
        .expect("the hub is running");

    daemon.shutdown().await.expect("the hub stops");
    let _ = std::fs::remove_dir_all(&dir);
}
