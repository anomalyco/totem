//! `totemd` is up at once, whatever its integrations' devices do; each integration says in the
//! log when it knows whether it works.
//!
//! Before, the hub waited for every integration's first attempt before it said it was running:
//! up to 35 seconds when a device did not answer. Here the MQTT broker is a socket that takes
//! the connection and never answers, so its first attempt cannot end on its own: the hub must
//! say it is running while MQTT is still starting.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn the_hub_says_it_is_running_while_a_device_has_not_answered() {
    let dir = std::env::temp_dir().join(format!("totemd-at-once-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    // A broker that takes the connection and never says anything.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = silent.local_addr().expect("addr").port();
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbus_id = \"at-once\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nlog_level = \"info\"\n\n\
             [mqtt]\nenabled = true\nhost = \"127.0.0.1\"\nport = {port}\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
            dir.join("data").display()
        ),
    )
    .expect("config");

    let mut hub = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(&config)
        .env("HOME", &dir)
        .env_remove("TOTEM_CONFIG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("totemd starts");
    let stderr = hub.stderr.take().expect("stderr");
    let mut banner = Vec::new();
    let mut lines = BufReader::new(stderr).lines();
    let mut running = false;
    for line in lines.by_ref() {
        let Ok(line) = line else { break };
        if running && !line.starts_with("  ") {
            break;
        }
        running |= line.contains("is running");
        if running {
            banner.push(line);
        }
    }
    let _ = hub.kill();
    let _ = hub.wait();
    drop(silent);
    let _ = std::fs::remove_dir_all(&dir);

    let banner = banner.join("\n");
    assert!(banner.contains("is running"), "the hub never said it was running: {banner}");
    assert!(!banner.contains("Problem"), "the hub waited for the broker before saying it runs: {banner}");
    assert!(banner.contains("Starting") && banner.contains("MQTT"), "says MQTT is still starting: {banner}");
}
