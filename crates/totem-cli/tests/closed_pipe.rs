//! `totem ... | head -1`: when the reader goes away, totem stops quietly.

use std::io::Read as _;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const WAIT_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn totem_stops_quietly_when_its_output_is_no_longer_read() {
    for args in [vec!["completions", "zsh"], vec!["--help"]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_totem"))
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn totem");
        // Close the reading end before totem writes anything.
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
            if let Some(status) = child.try_wait().expect("poll totem exit") {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let stderr = err_rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
                panic!("totem {args:?} did not exit within 30s:\n{stderr}");
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        let stderr = err_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("read stderr");
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert!(!stderr.to_lowercase().contains("broken pipe"), "{args:?}: {stderr}");
        assert_ne!(status.code(), Some(101), "{args:?} must not panic");
    }
}
