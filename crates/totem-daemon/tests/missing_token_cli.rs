//! When the access-token file of a hub that has run before is missing, the hub says so in
//! plain words: the file was missing, a new one was made, and every app must sign in again.
//! It never calls a hub with existing data a first start.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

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
    let mut stderr = BufReader::new(hub.stderr.take().expect("stderr"));
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).expect("read the hub's output") == 0 {
            let _ = hub.wait();
            panic!("the hub stopped before it was running:\n{seen}");
        }
        seen.push_str(&line);
        if line.contains("http://127.0.0.1:") {
            break;
        }
    }
    let killed = Command::new("kill")
        .arg("-TERM")
        .arg(hub.id().to_string())
        .status()
        .expect("send SIGTERM");
    assert!(killed.success());
    for line in stderr.lines() {
        seen.push_str(&line.expect("read the hub's output"));
        seen.push('\n');
    }
    assert!(hub.wait().expect("the hub exits").success(), "{seen}");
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
