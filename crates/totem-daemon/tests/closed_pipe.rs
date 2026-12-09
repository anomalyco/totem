//! `totemd check | head -1`: when the reader goes away, totemd stops quietly.

use std::io::Read as _;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn totemd_stops_quietly_when_its_output_is_no_longer_read() {
    let dir = std::env::temp_dir().join(format!("totemd-closed-pipe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbind_addr = \"127.0.0.1:8787\"\ndata_dir = \"{0}/data\"\nstate_db = \"{0}/data/state.db\"\n",
            dir.display()
        ),
    )
    .expect("write config");

    for args in [vec!["check", "--config"], vec!["--help"]] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_totemd"));
        command.args(&args);
        if args.last() == Some(&"--config") {
            command.arg(&config);
        }
        let mut child = command
            .env("HOME", &dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn totemd");
        // Close the reading end before totemd writes anything.
        drop(child.stdout.take());
        let mut err_pipe = child.stderr.take().expect("stderr");
        let (err_tx, err_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = err_pipe.read_to_string(&mut buf);
            let _ = err_tx.send(buf);
        });
        let deadline = Instant::now() + WAIT_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll totemd exit") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let stderr = err_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
                panic!("totemd {args:?} did not exit within 30s:\n{stderr}");
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        let stderr = err_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("read stderr");
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert!(!stderr.contains("Broken pipe"), "{args:?}: {stderr}");
        assert_ne!(status.code(), Some(101), "{args:?} must not panic");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
