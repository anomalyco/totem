//! Retention on a real file, accelerated with tiny limits: the history keeps at most the
//! configured number of events and nothing older than the configured age, the database file
//! stops growing once the limits are reached, and the write-ahead file is folded back into the
//! database and shrunk by the periodic sweep instead of staying at its largest size.

use std::path::{Path as FsPath, PathBuf};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::json;
use totem_adapter_recorder::{RecorderStorage, RecorderStore, RetentionPolicy};
use totem_core::{Event, Origin, Path, PrincipalId, SchemaName, ThingId};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir() -> TempDir {
    let dir = std::env::temp_dir().join(format!("totem-recorder-retention-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

fn fact(thing: ThingId, n: usize) -> Event {
    Event::fact(
        thing,
        Path::new("/home/porch/light").unwrap(),
        SchemaName::parse("switch@1").unwrap(),
        // A few hundred bytes, like a real device report.
        json!({ "on": n.is_multiple_of(2), "note": "x".repeat(300), "n": n }),
        PrincipalId::new("/adapters/lights").unwrap(),
        Origin::Adapter,
    )
}

fn rows(file: &FsPath) -> i64 {
    let conn = rusqlite::Connection::open(file).unwrap();
    conn.query_row("SELECT count(*) FROM recorded_events", [], |row| row.get(0)).unwrap()
}

fn size(file: &FsPath) -> u64 {
    std::fs::metadata(file).map(|m| m.len()).unwrap_or(0)
}

fn wal(file: &FsPath) -> PathBuf {
    let mut raw = file.as_os_str().to_os_string();
    raw.push("-wal");
    PathBuf::from(raw)
}

const MAX_EVENTS: usize = 200;

fn record_many(store: &RecorderStore, policy: &RetentionPolicy, thing: ThingId, count: usize, now: DateTime<Utc>) {
    for n in 0..count {
        store.record(&fact(thing, n), policy, now).unwrap();
    }
}

#[test]
fn the_history_stops_growing_at_its_limits_and_the_write_ahead_file_is_shrunk() {
    let dir = temp_dir();
    let file = dir.0.join("recorder.db");
    let store = RecorderStore::open(&RecorderStorage::SqliteFile(file.clone())).unwrap();
    let policy = RetentionPolicy::default()
        .with_max_events(Some(MAX_EVENTS))
        .with_max_age(Some(std::time::Duration::from_secs(3600)));
    let thing = ThingId::mint();
    let now = Utc::now();

    // Fill to the limit and well past it, twice, sweeping in between as the hub does.
    record_many(&store, &policy, thing, MAX_EVENTS * 5, now);
    store.purge(&policy, now).unwrap();
    assert!(rows(&file) <= MAX_EVENTS as i64, "at most {MAX_EVENTS} events are kept: {}", rows(&file));
    let settled = size(&file);
    for _ in 0..5 {
        record_many(&store, &policy, thing, MAX_EVENTS * 5, now);
        store.purge(&policy, now).unwrap();
    }
    assert!(rows(&file) <= MAX_EVENTS as i64, "{}", rows(&file));
    // Freed pages are reused: the file stays where it settled (a few pages of slack).
    assert!(size(&file) <= settled + 16 * 4096, "the database grew from {settled} to {} bytes", size(&file));
    // The sweep folds the write-ahead file back and shrinks it.
    assert!(size(&wal(&file)) <= 64 * 1024, "the write-ahead file is {} bytes after a sweep", size(&wal(&file)));

    // Age: a sweep two hours later removes everything recorded an hour and more ago.
    let later = now + ChronoDuration::hours(2);
    store.purge(&policy, later).unwrap();
    assert_eq!(rows(&file), 0);
}
