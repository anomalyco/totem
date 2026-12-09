//! When the access-token file of a hub that has run before is missing, the hub says so in
//! plain words: the file was missing, a new one was made, and every app must sign in again.
//! It never calls a hub with existing data a first start.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Starts the hub, returns what it printed up to its banner, then stops it.
fn run_hub_once(home: &Path, config: &Path) -> String {
    let mut hub = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(config)
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start totemd");
    let stderr = BufReader::new(hub.stderr.take().expect("stderr"));
    let (send, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            let _ = send.send(line);
        }
    });
    let mut seen = String::new();
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = hub.kill();
            let _ = hub.wait();
            panic!("the hub did not become ready within 30s:\n{seen}");
        }
        match lines.recv_timeout(remaining) {
            Ok(line) => {
                seen.push_str(&line);
                seen.push('\n');
                if line.contains("http://127.0.0.1:") {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = hub.kill();
                let _ = hub.wait();
                panic!("the hub stopped before it was running:\n{seen}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = hub.kill();
                let _ = hub.wait();
                panic!("the hub did not become ready within 30s:\n{seen}");
            }
        }
    }
    let killed = Command::new("kill")
        .arg("-TERM")
        .arg(hub.id().to_string())
        .status()
        .expect("send SIGTERM");
    assert!(killed.success());
    let stop_deadline = Instant::now() + WAIT_TIMEOUT;
    let exit = loop {
        while let Ok(line) = lines.try_recv() {
            seen.push_str(&line);
            seen.push('\n');
        }
        if let Some(exit) = hub.try_wait().expect("poll hub exit") {
            break exit;
        }
        if Instant::now() >= stop_deadline {
            let _ = hub.kill();
            let _ = hub.wait();
            while let Ok(line) = lines.try_recv() {
                seen.push_str(&line);
                seen.push('\n');
            }
            panic!("the hub did not exit within 30s of SIGTERM:\n{seen}");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = drain_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match lines.recv_timeout(remaining) {
            Ok(line) => {
                seen.push_str(&line);
                seen.push('\n');
            }
            Err(_) => break,
        }
    }
    assert!(exit.success(), "{seen}");
    seen
}

#[test]
fn a_missing_token_file_on_an_established_hub_is_explained_not_called_a_first_start() {
    let dir = std::env::temp_dir().join(format!("totemd-missing-token-{}", uuid::Uuid::now_v7()));
    let data = dir.join("data");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbus_id = \"missing-token\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{0}\"\n\
             state_db = \"{0}/state.db\"\nlog_level = \"warn\"\n",
            data.display()
        ),
    )
    .expect("write config");

    let first = run_hub_once(&dir, &config);
    assert!(first.contains("First start"), "a real first start says so:\n{first}");
    let token_file = data.join("access-token");
    let old_token = std::fs::read_to_string(&token_file).expect("the hub made its token");

    std::fs::remove_file(&token_file).expect("delete the token file");
    let second = run_hub_once(&dir, &config);
    assert!(
        !second.contains("First start"),
        "a hub with existing data is not starting for the first time:\n{second}"
    );
    assert!(second.contains("access token file"), "{second}");
    assert!(second.contains("was missing"), "{second}");
    assert!(second.contains(&token_file.display().to_string()), "{second}");
    assert!(second.contains("must sign in again"), "{second}");
    let new_token = std::fs::read_to_string(&token_file).expect("a new token was made");
    assert_ne!(old_token, new_token);

    // With the file in place, nothing is said about it.
    let third = run_hub_once(&dir, &config);
    assert!(!third.contains("First start") && !third.contains("was missing"), "{third}");
    let _ = std::fs::remove_dir_all(&dir);
}
