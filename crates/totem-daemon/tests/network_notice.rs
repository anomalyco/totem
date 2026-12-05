//! `totemd check` says plainly when the hub is reachable from the network and that it speaks
//! plain HTTP, the same as the start banner; on loopback it says neither.

use std::process::Command;

fn check_output(bind_addr: &str) -> String {
    let dir = std::env::temp_dir().join(format!(
        "totemd-network-notice-{}-{}",
        std::process::id(),
        bind_addr.replace([':', '.', '[', ']'], "-")
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbind_addr = \"{bind_addr}\"\ndata_dir = \"{0}/data\"\nstate_db = \"{0}/data/state.db\"\n",
            dir.display()
        ),
    )
    .expect("write config");
    let output = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .args(["check", "--config"])
        .arg(&config)
        .env("HOME", &dir)
        .output()
        .expect("run totemd check");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn check_warns_when_the_hub_is_reachable_from_the_network() {
    for bind in ["0.0.0.0:8787", "192.168.1.20:8787", "[::]:8787"] {
        let out = check_output(bind);
        assert!(
            out.contains("other devices on your network can reach the hub on port 8787"),
            "{bind}: {out}"
        );
        assert!(out.contains("plain HTTP"), "{bind}: {out}");
    }
    let local = check_output("127.0.0.1:8787");
    assert!(!local.contains("Network"), "{local}");
    assert!(!local.contains("plain HTTP"), "{local}");
}
