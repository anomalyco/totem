//! Sunrise and sunset reports where the sun is as soon as the hub starts it, not on the clock's
//! first tick up to a minute later.
//!
//! The hub is booted from a `totem.toml` whose only clock schedule ticks once a minute and does
//! not tick at start. Before the fix the sun showed "No data" for that whole minute.

use std::path::{Path as FsPath, PathBuf};
use std::time::{Duration, Instant};

use totem_core::{Path, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_sun_0123456789abcdef";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-sun-e2e-{}", Uuid::now_v7()));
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
bus_id = "totem-sun-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[clock]
enabled = true

[[clock.schedules]]
name = "minute"
interval_ms = 60000
emit_on_start = false

[sun]
enabled = true
latitude = 52.37
longitude = 4.9
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture configuration")
}

fn sun_reading(daemon: &RunningDaemon) -> Option<serde_json::Value> {
    let bus = daemon.bus();
    let thing = bus.paths().resolve(&Path::new("/astronomy/sun").expect("valid path"))?;
    bus.retained_event(thing, &SchemaName::parse("sun@1").expect("valid schema"))
        .map(|event| event.payload)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sun_reports_as_soon_as_the_hub_starts_it() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(dir.path())).await.expect("the hub starts");
    // The reading is published by the sun's own task once the hub has started it; a few
    // seconds is far inside the minute the clock would otherwise take.
    let deadline = Instant::now() + Duration::from_secs(10);
    let reading = loop {
        if let Some(reading) = sun_reading(&daemon) {
            break reading;
        }
        assert!(Instant::now() < deadline, "the sun showed no data after it started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(reading.get("above_horizon").is_some_and(serde_json::Value::is_boolean), "{reading}");
    daemon.shutdown().await.expect("the hub stops");
}
