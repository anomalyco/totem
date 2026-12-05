//! `totemd backup restore` never writes over files that are already in its target folder
//! unless it is told to replace them, and it says what is there.

use std::process::{Command, Output};

use totem_daemon::backup::{create_encrypted_backup, BackupCreateRequest, BackupKdfParams};

const PASSPHRASE: &str = "restore-target-passphrase";

fn restore(home: &std::path::Path, archive: &std::path::Path, target: &std::path::Path, replace: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_totemd"));
    command
        .args(["backup", "restore", "--passphrase-env", "TOTEM_RESTORE_TEST_PASSPHRASE", "--archive"])
        .arg(archive)
        .arg("--target-dir")
        .arg(target)
        .env("HOME", home)
        .env("TOTEM_RESTORE_TEST_PASSPHRASE", PASSPHRASE)
        .env_remove("TOTEM_CONFIG");
    if replace {
        command.arg("--replace");
    }
    command.output().expect("run totemd backup restore")
}

#[test]
fn restore_refuses_a_folder_that_is_not_empty_and_says_what_is_there() {
    let dir = std::env::temp_dir().join(format!("totemd-restore-target-{}", uuid::Uuid::now_v7()));
    let source = dir.join("source");
    std::fs::create_dir_all(&source).expect("source dir");
    let state_db = source.join("state.db");
    rusqlite::Connection::open(&state_db)
        .and_then(|db| db.execute_batch("create table marker(v text); insert into marker values('from-backup');"))
        .expect("state db");
    let archive = dir.join("home.totembak");
    create_encrypted_backup(
        &BackupCreateRequest {
            config_path: None,
            rooms_path: None,
            state_db_path: Some(state_db),
            active_flows: Vec::new(),
            vault_path: None,
            homekit_pairing_path: None,
            extra_key_files: Vec::new(),
            kdf_params: BackupKdfParams::new(1024, 1, 1).expect("cheap test parameters"),
        },
        PASSPHRASE.as_bytes(),
        &archive,
    )
    .expect("create backup");

    let target = dir.join("restore-here");
    std::fs::create_dir_all(&target).expect("target dir");
    std::fs::write(target.join("state.db"), "important existing file\n").expect("existing file");
    std::fs::write(target.join("keepme.txt"), "unrelated\n").expect("unrelated file");

    let refused = restore(&dir, &archive, &target, false);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "a folder with files in it is refused: {stderr}");
    assert!(stderr.contains("not empty"), "{stderr}");
    assert!(stderr.contains("state.db") && stderr.contains("keepme.txt"), "it says what is there: {stderr}");
    assert!(stderr.contains("--replace"), "it says how to write over them: {stderr}");
    assert_eq!(
        std::fs::read_to_string(target.join("state.db")).expect("still there"),
        "important existing file\n",
        "nothing was changed"
    );

    let replaced = restore(&dir, &archive, &target, true);
    assert!(
        replaced.status.success(),
        "--replace writes over them: {}",
        String::from_utf8_lossy(&replaced.stderr)
    );
    assert!(std::fs::read(target.join("state.db")).expect("restored").starts_with(b"SQLite format 3"));

    // A folder that does not exist yet, or is empty, needs nothing.
    let fresh = dir.join("fresh");
    let fresh_run = restore(&dir, &archive, &fresh, false);
    assert!(fresh_run.status.success(), "{}", String::from_utf8_lossy(&fresh_run.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}
