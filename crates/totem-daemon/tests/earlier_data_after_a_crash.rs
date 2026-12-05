//! An older hub that stopped without closing its state database (a crash, a power cut, a
//! `kill -9`) leaves the database's write-ahead log beside it, holding changes it had already
//! saved. The first start of this version moves that database into the data folder with every
//! saved change, instead of refusing to start.

use std::path::{Path, PathBuf};

use totem_daemon::config::DaemonConfig;
use totem_daemon::locate;

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("totem-earlier-crash-{tag}-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Writes the files a hub that crashed while running leaves: a database in WAL mode whose
/// saved rows are still only in its `-wal` file.
fn crashed_database(folder: &Path) {
    let live = folder.join("live");
    std::fs::create_dir_all(&live).expect("live folder");
    let db = live.join("state.db");
    let conn = rusqlite::Connection::open(&db).expect("open");
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
         CREATE TABLE routines (name TEXT); INSERT INTO routines VALUES ('Porch light at 7 AM');",
    )
    .expect("write");
    // The files as they are on disk while the hub runs: what a crash leaves behind.
    let crashed = folder.join("totem-data");
    std::fs::create_dir_all(&crashed).expect("crash folder");
    for name in ["state.db", "state.db-wal", "state.db-shm"] {
        std::fs::copy(live.join(name), crashed.join(name)).expect(name);
    }
    drop(conn);
    std::fs::remove_dir_all(&live).expect("tidy");
}

#[test]
fn a_state_database_a_crash_left_with_its_log_is_moved_with_every_saved_change() {
    let dir = temp("wal");
    let started_in = dir.join("started-here");
    let data = dir.join("data");
    let config_path = dir.join("totem.toml");
    std::fs::write(&config_path, format!("[daemon]\ndata_dir = \"{}\"\n", data.display())).expect("config");
    crashed_database(&started_in);
    assert!(started_in.join("totem-data/state.db-wal").exists());
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");

    let found = locate::earlier_data(&config_path, &config, &started_in);
    let moved = locate::move_earlier_data(&found).expect("a crashed database is moved, not refused");
    assert_eq!(moved.len(), 1, "{moved:?}");
    let conn = rusqlite::Connection::open(data.join("state.db")).expect("moved database opens");
    let name: String = conn
        .query_row("SELECT name FROM routines", [], |row| row.get(0))
        .expect("the routine saved before the crash is there");
    assert_eq!(name, "Porch light at 7 AM");
    assert!(!started_in.join("totem-data/state.db").exists());
    assert!(!started_in.join("totem-data/state.db-wal").exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_state_database_another_program_has_open_is_left_where_it_is() {
    let dir = temp("open");
    let started_in = dir.join("started-here");
    let data = dir.join("data");
    let config_path = dir.join("totem.toml");
    std::fs::write(&config_path, format!("[daemon]\ndata_dir = \"{}\"\n", data.display())).expect("config");
    let old = started_in.join("totem-data");
    std::fs::create_dir_all(&old).expect("folder");
    // Another hub still has it open.
    let conn = rusqlite::Connection::open(old.join("state.db")).expect("open");
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
         CREATE TABLE routines (name TEXT); INSERT INTO routines VALUES ('kept');",
    )
    .expect("write");
    let config = DaemonConfig::load_with_env(&config_path, |_| None).expect("valid");
    let found = locate::earlier_data(&config_path, &config, &started_in);
    let err = locate::move_earlier_data(&found).expect_err("a database in use is not moved");
    assert!(err.contains("Fix:"), "{err}");
    assert!(old.join("state.db").exists() && old.join("state.db-wal").exists());
    assert!(!data.join("state.db").exists());
    drop(conn);
    let _ = std::fs::remove_dir_all(dir);
}
