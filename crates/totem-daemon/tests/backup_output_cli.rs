//! `totemd backup create` never writes over a backup that is already there unless it is told
//! to replace it, and a replaced backup is only gone once the new one is complete.
//!
//! Before, a second `backup create --output` to the same file silently replaced the first
//! backup, even with a different passphrase: the only copy could be lost without a word.

use std::path::Path;
use std::process::{Command, Output};

const FIRST: &str = "the first backup passphrase";
const SECOND: &str = "a different passphrase entirely";

fn totemd(home: &Path, config: &Path, passphrase: &str, args: &[&str], output: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(config)
        .args(args)
        .arg(output)
        .args(["--passphrase-env", "TOTEM_BACKUP_OUTPUT_TEST"])
        .env("TOTEM_BACKUP_OUTPUT_TEST", passphrase)
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd")
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn backup_create_refuses_an_existing_file_unless_told_to_replace_it() {
    let home = std::env::temp_dir().join(format!("totemd-backup-output-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&home).expect("home");
    let config = home.join("totem.toml");
    let init = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .args(["init", "--output"])
        .arg(&config)
        .env("HOME", &home)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd init");
    assert!(init.status.success(), "{}", said(&init));
    // The hub's own files, as a first start leaves them: a backup needs them all.
    for files in [["vault", "list"], ["access", "list"]] {
        let made = Command::new(env!("CARGO_BIN_EXE_totemd"))
            .arg("--config")
            .arg(&config)
            .args(files)
            .env("HOME", &home)
            .env_remove("TOTEM_CONFIG")
            .output()
            .expect("run totemd");
        assert!(made.status.success(), "{}", said(&made));
    }
    let archive = home.join("home.totembak");

    let first = totemd(&home, &config, FIRST, &["backup", "create", "--output"], &archive);
    assert!(first.status.success(), "{}", said(&first));
    let before = std::fs::read(&archive).expect("the first backup");

    // The same file again: refused, with the way to replace it, and the first backup untouched.
    let again = totemd(&home, &config, SECOND, &["backup", "create", "--output"], &archive);
    let words = said(&again);
    assert!(!again.status.success(), "an existing backup was written over: {words}");
    assert!(words.contains("already exists"), "{words}");
    assert!(words.contains("--replace"), "{words}");
    assert_eq!(std::fs::read(&archive).expect("still there"), before, "the first backup changed");
    let verify = totemd(&home, &config, FIRST, &["backup", "verify", "--archive"], &archive);
    assert!(verify.status.success(), "the first backup still opens: {}", said(&verify));

    // Told to replace it: the new backup takes its place, and no partial file is left beside it.
    let replaced = totemd(&home, &config, SECOND, &["backup", "create", "--replace", "--output"], &archive);
    assert!(replaced.status.success(), "{}", said(&replaced));
    let verify = totemd(&home, &config, SECOND, &["backup", "verify", "--archive"], &archive);
    assert!(verify.status.success(), "the new backup opens: {}", said(&verify));
    let leftovers: Vec<_> = std::fs::read_dir(&home)
        .expect("list home")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    let _ = std::fs::remove_dir_all(&home);
}
