//! A restore says what the restored folder is and what to do next: its `totem.toml` still
//! names the data folder of the hub the backup was made on, so starting a hub with it as it
//! is does not start the restored home.
//!
//! Before, the restore printed only what it wrote, and a hub started on the restored
//! configuration opened the old data folder or made an empty one.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASSPHRASE: &str = "a restore passphrase of some length";

fn totemd(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(home.join("totem.toml"))
        .args(args)
        .args(["--passphrase-env", "TOTEM_RESTORE_TEST"])
        .env("TOTEM_RESTORE_TEST", PASSPHRASE)
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd")
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

fn home_with_backup() -> (PathBuf, PathBuf) {
    let home = std::env::temp_dir().join(format!("totemd-restore-next-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&home).expect("home");
    let init = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .args(["init", "--output"])
        .arg(home.join("totem.toml"))
        .env("HOME", &home)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd init");
    assert!(init.status.success(), "{}", said(&init));
    // The hub's own files, as a first start leaves them: a backup needs them all.
    for files in [["vault", "list"], ["access", "list"]] {
        let made = Command::new(env!("CARGO_BIN_EXE_totemd"))
            .arg("--config")
            .arg(home.join("totem.toml"))
            .args(files)
            .env("HOME", &home)
            .env_remove("TOTEM_CONFIG")
            .output()
            .expect("run totemd");
        assert!(made.status.success(), "{}", said(&made));
    }
    let archive = home.join("home.totembak");
    let created = totemd(&home, &["backup", "create", "--output", archive.to_str().expect("utf-8")]);
    assert!(created.status.success(), "{}", said(&created));
    (home, archive)
}

#[test]
fn a_restore_says_its_configuration_still_names_the_old_data_folder_and_what_to_do() {
    let (home, archive) = home_with_backup();
    let target = home.join("restored-home");
    let restore = |json: bool| {
        let mut args = vec!["backup", "restore", "--archive", archive.to_str().expect("utf-8")];
        args.extend(["--target-dir", target.to_str().expect("utf-8"), "--replace"]);
        if json {
            args.push("--json");
        }
        totemd(&home, &args)
    };

    let restored = restore(false);
    let words = said(&restored);
    assert!(restored.status.success(), "{words}");
    let config = std::fs::read_to_string(target.join("totem.toml")).expect("the restored configuration");
    let data_dir = config
        .lines()
        .find_map(|line| line.trim().strip_prefix("data_dir = \"").and_then(|rest| rest.strip_suffix('"')))
        .expect("the restored configuration names a data folder");
    assert!(words.contains(&format!("still names {data_dir} as its data folder")), "{words}");
    assert!(words.contains("totemd check"), "{words}");
    assert!(words.contains("Backup and restore"), "names the guide: {words}");

    let as_json = restore(true);
    assert!(as_json.status.success(), "{}", said(&as_json));
    let answer: serde_json::Value = serde_json::from_slice(&as_json.stdout).expect("one JSON document");
    assert_eq!(answer["config_data_dir"], serde_json::json!(data_dir));
    assert!(answer["next"].as_str().is_some_and(|next| next.contains("totemd check")), "{answer}");
    let _ = std::fs::remove_dir_all(&home);
}
