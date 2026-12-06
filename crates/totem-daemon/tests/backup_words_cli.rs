//! What `totemd backup create` says when it cannot write where it was told: the folder it may
//! not write in, or that the place given is a folder, never a hidden temporary file of its own
//! or that a backup is damaged when none was read.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASSPHRASE: &str = "a backup passphrase of some length";

fn home(label: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("totemd-backup-words-{label}-{}", uuid::Uuid::now_v7()));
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
    home
}

fn create(home: &Path, output: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(home.join("totem.toml"))
        .args(["backup", "create", "--output"])
        .arg(output)
        .args(["--passphrase-env", "TOTEM_BACKUP_WORDS_TEST"])
        .env("TOTEM_BACKUP_WORDS_TEST", PASSPHRASE)
        .env("HOME", home)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd")
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

#[test]
fn a_backup_given_a_folder_says_it_is_a_folder_and_how_to_name_the_file() {
    let home = home("folder");
    let folder = home.join("backups");
    std::fs::create_dir_all(&folder).expect("folder");
    let made = create(&home, &folder);
    let words = said(&made);
    assert!(!made.status.success(), "{words}");
    assert!(words.contains("is a folder"), "{words}");
    assert!(!words.contains("damaged"), "{words}");
    assert!(words.contains("home.totembak"), "{words}");
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn a_backup_into_a_folder_it_may_not_write_in_names_that_folder() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = home("read-only");
    let folder = home.join("read-only");
    std::fs::create_dir_all(&folder).expect("folder");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).expect("chmod");
    if std::fs::write(folder.join("probe"), "x").is_ok() {
        // Running with the power to write anywhere: nothing here can fail.
        let _ = std::fs::remove_dir_all(&home);
        return;
    }
    let made = create(&home, &folder.join("home.totembak"));
    let words = said(&made);
    let _ = std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700));
    assert!(!made.status.success(), "{words}");
    assert!(words.contains(&format!("{}:", folder.display())), "{words}");
    assert!(!words.contains(".tmp."), "{words}");
    let _ = std::fs::remove_dir_all(&home);
}
