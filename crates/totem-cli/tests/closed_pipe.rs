//! `totem ... | head -1`: when the reader goes away, totem stops quietly.

use std::io::Read as _;
use std::process::{Command, Stdio};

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
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .expect("stderr")
            .read_to_string(&mut stderr)
            .expect("read stderr");
        let status = child.wait().expect("totem ends");
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert!(!stderr.to_lowercase().contains("broken pipe"), "{args:?}: {stderr}");
        assert_ne!(status.code(), Some(101), "{args:?} must not panic");
    }
}
