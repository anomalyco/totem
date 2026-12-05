//! `totem-mcp` finds the hub the way `totem` does: a configuration file you name is used, or
//! nothing is. It never falls back to another hub.

use std::process::{Command, Stdio};

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("totem-mcp-lookup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch folder");
    dir
}

fn run(args: &[&str], home: &std::path::Path) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_totem-mcp"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("TOTEM_AGENT_TOKEN", "totem_agent_example")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("totem-mcp runs");
    (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn a_named_configuration_that_does_not_load_stops_totem_mcp_with_the_reason() {
    let dir = scratch("broken");
    let broken = dir.join("totem.toml");
    std::fs::write(&broken, "[daemon]\nbind_addr = \"not an address\"\n").expect("write");
    let (code, said) = run(&["--config", broken.to_str().expect("utf-8")], &dir);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("bind_addr"), "the problem is named: {said}");
    assert!(said.contains("Nothing was sent to any hub"), "{said}");

    let missing = dir.join("nowhere.toml");
    let (code, said) = run(&["--config", missing.to_str().expect("utf-8")], &dir);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("nowhere.toml"), "{said}");
    let _ = std::fs::remove_dir_all(&dir);
}
