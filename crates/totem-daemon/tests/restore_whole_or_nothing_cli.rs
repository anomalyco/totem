//! `totemd backup restore` either completes or leaves the target exactly as it was.
//!
//! Before, `restore --replace` wrote the backup's files over the target one after another, so a
//! write that failed half-way (a folder it may not write in, a full disk) left some files from
//! the backup and some from before: the home's vault no longer opened with its key. A failed
//! restore also created the target folder before it had even opened the backup.

use std::collections::BTreeMap;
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

/// A home with one backup of itself.
fn home_with_backup(label: &str) -> (PathBuf, PathBuf) {
    let home = std::env::temp_dir().join(format!("totemd-restore-{label}-{}", uuid::Uuid::now_v7()));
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
    // The hub's access token is one of the key files a backup carries.
    let config = std::fs::read_to_string(home.join("totem.toml")).expect("config");
    let data_dir = config
        .lines()
        .find_map(|line| line.trim().strip_prefix("data_dir = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .map_or_else(|| home.join(".local/share/totem"), PathBuf::from);
    std::fs::create_dir_all(&data_dir).expect("data folder");
    std::fs::write(data_dir.join("access-token"), "the backed-up token\n").expect("token");
    let archive = home.join("home.totembak");
    let created = totemd(&home, &["backup", "create", "--output", archive.to_str().expect("utf-8")]);
    assert!(created.status.success(), "{}", said(&created));
    (home, archive)
}

/// Every file under `dir`, by its path inside `dir`, with its bytes.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, into: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).expect("list").filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, into);
            } else {
                let bytes = std::fs::read(&path).unwrap_or_default();
                into.insert(path.strip_prefix(root).expect("inside").to_path_buf(), bytes);
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(dir, dir, &mut files);
    files
}

/// Nothing a restore stages or keeps aside is left beside the target.
fn leftovers_beside(target: &Path) -> Vec<String> {
    let name = target.file_name().expect("name").to_string_lossy().into_owned();
    std::fs::read_dir(target.parent().expect("parent"))
        .expect("list parent")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|entry| entry != &name && entry.contains(&name))
        .collect()
}

#[cfg(unix)]
#[test]
fn a_restore_that_cannot_finish_leaves_the_old_home_as_it_was() {
    use std::os::unix::fs::PermissionsExt as _;
    let (home, archive) = home_with_backup("half");
    // An earlier home in the target: its own configuration, vault and key, and a keys folder the
    // restore may not write in.
    let target = home.join("old-home");
    std::fs::create_dir_all(target.join("keys")).expect("keys");
    for (name, bytes) in [
        ("totem.toml", "# the old home\n"),
        ("rooms.toml", "# the old rooms\n"),
        ("vault.bin", "the old sealed vault"),
        ("state.db", "the old state"),
        ("keys/vault.key", "the old key"),
        ("keys/access-token", "the old token"),
        ("notes.txt", "kept by the person"),
    ] {
        std::fs::write(target.join(name), bytes).expect("write old file");
    }
    std::fs::set_permissions(target.join("keys"), std::fs::Permissions::from_mode(0o500)).expect("chmod");
    let before = snapshot(&target);

    let restored = totemd(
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
    let _ = std::fs::set_permissions(target.join("keys"), std::fs::Permissions::from_mode(0o700));
    let after = snapshot(&target);
    if restored.status.success() {
        // Complete: every file the backup holds is the backup's, and the person's own file is kept.
        for (name, bytes) in &before {
            if name == Path::new("notes.txt") {
                assert_eq!(after.get(name), Some(bytes), "{words}");
            }
        }
        assert_ne!(after.get(Path::new("totem.toml")), before.get(Path::new("totem.toml")), "{words}");
        assert_ne!(after.get(Path::new("keys/access-token")), before.get(Path::new("keys/access-token")), "{words}");
    } else {
        assert_eq!(after, before, "a failed restore changed the old home: {words}");
    }
    assert!(leftovers_beside(&target).is_empty(), "{:?}", leftovers_beside(&target));
    let _ = std::fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn a_restore_that_fails_half_way_changes_nothing_and_leaves_nothing_beside() {
    use std::os::unix::fs::PermissionsExt as _;
    let (home, archive) = home_with_backup("unreadable");
    let target = home.join("old-home");
    std::fs::create_dir_all(&target).expect("target");
    std::fs::write(target.join("totem.toml"), "# the old home\n").expect("old config");
    std::fs::write(target.join("vault.bin"), "the old sealed vault").expect("old vault");
    // A file of the person's the restore cannot read, so it cannot be kept in the new folder.
    let private = target.join("private.txt");
    std::fs::write(&private, "unreadable").expect("private");
    let before = snapshot(&target);
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    if std::fs::read(&private).is_ok() {
        // Running with the power to read anything: nothing here can fail.
        let _ = std::fs::remove_dir_all(&home);
        return;
    }

    let restored = totemd(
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
    assert!(words.contains("nothing was changed") || words.contains("Nothing was changed"), "{words}");
    let _ = std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600));
    assert_eq!(snapshot(&target), before, "{words}");
    assert!(leftovers_beside(&target).is_empty(), "{:?}", leftovers_beside(&target));
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_restore_that_cannot_open_the_backup_creates_no_folder() {
    let (home, archive) = home_with_backup("wrong-pass");
    let target = home.join("new-home");
    let restored = Command::new(env!("CARGO_BIN_EXE_totemd"))
        .arg("--config")
        .arg(home.join("totem.toml"))
        .args(["backup", "restore", "--archive"])
        .arg(&archive)
        .arg("--target-dir")
        .arg(&target)
        .args(["--passphrase-env", "TOTEM_RESTORE_TEST"])
        .env("TOTEM_RESTORE_TEST", "not the passphrase at all")
        .env("HOME", &home)
        .env_remove("TOTEM_CONFIG")
        .output()
        .expect("run totemd");
    assert!(!restored.status.success(), "{}", said(&restored));
    assert!(!target.exists(), "a failed restore created {}", target.display());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_restore_into_a_new_folder_makes_it_private_and_complete() {
    let (home, archive) = home_with_backup("fresh");
    let target = home.join("new-home");
    let restored = totemd(
        &home,
        &[
            "backup",
            "restore",
            "--archive",
            archive.to_str().expect("utf-8"),
            "--target-dir",
            target.to_str().expect("utf-8"),
        ],
    );
    assert!(restored.status.success(), "{}", said(&restored));
    assert!(target.join("totem.toml").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&target).expect("target").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the restored home is only its owner's");
    }
    assert!(leftovers_beside(&target).is_empty(), "{:?}", leftovers_beside(&target));
    let _ = std::fs::remove_dir_all(&home);
}
