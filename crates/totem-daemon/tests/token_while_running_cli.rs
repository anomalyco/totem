//! `totemd token` only ever prints the token the running hub accepts.
//!
//! Before, deleting `access-token` while the hub ran and then running `totemd token` made a new
//! file with a token the running hub rejected, and `totem status` then said to run
//! `totemd token` again: a loop with no way out but an undocumented restart.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

struct Hub(Child);

impl Drop for Hub {
    fn drop(&mut self) {
        // Stopped by its own process id, never by name.
        let _ = Command::new("kill").arg("-TERM").arg(self.0.id().to_string()).status();
        let _ = self.0.wait();
    }
}

fn start_hub(home: &Path, config: &Path) -> Hub {
    let mut child = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(config)
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start totemd");
    let mut stderr = BufReader::new(child.stderr.take().expect("stderr"));
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).expect("read the hub's output") == 0 {
            let _ = child.wait();
            panic!("the hub stopped before it was running:\n{seen}");
        }
        seen.push_str(&line);
        if line.contains("http://127.0.0.1:") {
            break;
        }
    }
    // Keep reading so the hub never blocks on a full pipe.
    std::thread::spawn(move || for _ in stderr.lines() {});
    Hub(child)
}

fn token(home: &Path, config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(config)
        .args(["token", "--raw"])
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd token")
}

#[test]
fn a_token_file_deleted_or_replaced_while_the_hub_runs_is_explained_not_remade() {
    let dir = std::env::temp_dir().join(format!("totemd-token-running-{}", uuid::Uuid::now_v7()));
    let data = dir.join("data");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbus_id = \"token-running\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nlog_level = \"warn\"\n",
            data.display()
        ),
    )
    .expect("write config");
    let hub = start_hub(&dir, &config);
    let file = data.join("access-token");
    let original = std::fs::read_to_string(&file).expect("the hub made its token");

    // While it runs, the token printed is the one it uses.
    let shown = token(&dir, &config);
    assert!(shown.status.success(), "{}", String::from_utf8_lossy(&shown.stderr));
    assert_eq!(String::from_utf8_lossy(&shown.stdout).trim(), original.trim());

    // Deleted while it runs: no new file, and plain words about the restart.
    std::fs::remove_file(&file).expect("delete the token file");
    let deleted = token(&dir, &config);
    let stderr = String::from_utf8_lossy(&deleted.stderr);
    assert_eq!(deleted.status.code(), Some(1), "{stderr}");
    assert!(deleted.stdout.is_empty(), "no token is printed");
    assert!(!file.exists(), "no token file is made that the running hub would reject");
    assert!(stderr.contains("missing") && stderr.contains("Restart the hub"), "{stderr}");

    // Replaced while it runs (a copy from elsewhere): refused the same way.
    std::fs::write(&file, format!("totem_root_{}\n", "x".repeat(43))).expect("replace");
    let replaced = token(&dir, &config);
    let stderr = String::from_utf8_lossy(&replaced.stderr);
    assert_eq!(replaced.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("not the one the running hub") && stderr.contains("Restart the hub"), "{stderr}");

    drop(hub);
    let _ = std::fs::remove_dir_all(&dir);
}
