//! `totemd token` only ever prints the token the running hub accepts.
//!
//! Before, deleting `access-token` while the hub ran and then running `totemd token` made a new
//! file with a token the running hub rejected, and `totem status` then said to run
//! `totemd token` again: a loop with no way out but an undocumented restart.

#![cfg(unix)]

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

struct Hub(Child);

impl Drop for Hub {
    fn drop(&mut self) {
        // Stopped by its own process id, never by name.
        let _ = Command::new("kill").arg("-TERM").arg(self.0.id().to_string()).status();
        let deadline = Instant::now() + WAIT_TIMEOUT;
        while Instant::now() < deadline {
            match self.0.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            }
        }
        let _ = self.0.kill();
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
    let stderr = BufReader::new(child.stderr.take().expect("stderr"));
    // Read stderr on a background thread from the start so startup has a bounded wait and the
    // pipe can never fill and block the hub.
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
            let _ = child.kill();
            let _ = child.wait();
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
                let _ = child.kill();
                let _ = child.wait();
                panic!("the hub stopped before it was running:\n{seen}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the hub did not become ready within 30s:\n{seen}");
            }
        }
    }
    // Keep draining so the hub never blocks on a full stderr pipe.
    std::thread::spawn(move || while lines.recv().is_ok() {});
    Hub(child)
}

fn token(home: &Path, config: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(config)
        .args(["token", "--raw"])
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn totemd token");
    let mut out_pipe = child.stdout.take().expect("stdout");
    let mut err_pipe = child.stderr.take().expect("stderr");
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        let _ = out_tx.send(buf);
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        let _ = err_tx.send(buf);
    });
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll totemd token") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let stderr = err_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
            panic!(
                "totemd token did not exit within 30s:\n{}",
                String::from_utf8_lossy(&stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let stdout = out_rx.recv_timeout(Duration::from_secs(5)).expect("read stdout");
    let stderr = err_rx.recv_timeout(Duration::from_secs(5)).expect("read stderr");
    Output { status, stdout, stderr }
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
