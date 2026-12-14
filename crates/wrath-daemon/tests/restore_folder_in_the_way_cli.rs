//! A restore whose target holds a folder where the backup has a file says so in the target's
//! own words: which place in the target, and how to get it out of the way.
//!
//! Before, the message named the hidden folder the restore stages its work in (with a process
//! id and a clock reading in its name) and told the person to use `--output`, which belongs to
//! `backup create` and means nothing to a restore.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASSPHRASE: &str = "a restore passphrase of some length";

fn wrathd(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wrathd"))
        .arg("--config")
        .arg(home.join("wrath.toml"))
        .args(args)
        .args(["--passphrase-env", "WRATH_RESTORE_TEST"])
        .env("WRATH_RESTORE_TEST", PASSPHRASE)
        .env("HOME", home)
        .env_remove("WRATH_CONFIG")
        .output()
        .expect("run wrathd")
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

fn home_with_backup() -> (PathBuf, PathBuf) {
    let home = std::env::temp_dir().join(format!("wrathd-restore-in-the-way-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&home).expect("home");
    let init = Command::new(env!("CARGO_BIN_EXE_wrathd"))
        .args(["init", "--output"])
        .arg(home.join("wrath.toml"))
        .env("HOME", &home)
        .env_remove("WRATH_CONFIG")
        .output()
        .expect("run wrathd init");
    assert!(init.status.success(), "{}", said(&init));
    // The hub's own files, as a first start leaves them: a backup needs them all.
    for files in [["vault", "list"], ["access", "list"]] {
        let made = Command::new(env!("CARGO_BIN_EXE_wrathd"))
            .arg("--config")
            .arg(home.join("wrath.toml"))
            .args(files)
            .env("HOME", &home)
            .env_remove("WRATH_CONFIG")
            .output()
            .expect("run wrathd");
        assert!(made.status.success(), "{}", said(&made));
    }
    let archive = home.join("home.wrathbak");
    let created = wrathd(&home, &["backup", "create", "--output", archive.to_str().expect("utf-8")]);
    assert!(created.status.success(), "{}", said(&created));
    (home, archive)
}

#[test]
fn a_folder_where_the_backup_has_a_file_is_named_in_the_target_with_a_fix_for_a_restore() {
    let (home, archive) = home_with_backup();
    let target = home.join("old-home");
    // An older home kept a folder where the backup has its configuration file.
    std::fs::create_dir_all(target.join("wrath.toml")).expect("a folder where the configuration goes");
    std::fs::write(target.join("rooms.toml"), "# the old rooms\n").expect("old rooms");

    let restored = wrathd(
        &home,
        &[
            "backup",
            "restore",
            "--archive",
            archive.to_str().expect("utf-8"),
            "--target-dir",
            target.to_str().expect("utf-8"),
            "--replace",
        ],
    );
    let words = said(&restored);
    assert!(!restored.status.success(), "{words}");
    let in_the_way = target.join("wrath.toml");
    assert!(words.contains(&in_the_way.display().to_string()), "names the place in the target: {words}");
    assert!(!words.contains(".restoring."), "names the hidden staging folder: {words}");
    assert!(!words.contains("--output"), "suggests a flag of backup create: {words}");
    assert!(words.contains("move that folder away"), "says how to get it out of the way: {words}");
    assert!(target.join("wrath.toml").is_dir(), "the old home was changed");
    let _ = std::fs::remove_dir_all(&home);
}
