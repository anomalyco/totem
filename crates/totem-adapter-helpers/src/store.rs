//! What helpers hold, kept across a hub restart.
//!
//! A switch that was on must come back on. Every helper that holds a value of its own (input
//! boolean, input number, input select, counter and timer) writes that value here each time it
//! changes, and reads it back when the hub starts, instead of its configured starting value.
//!
//! The values live in one small JSON file in the hub's data folder, keyed by helper path:
//!
//! ```json
//! { "version": 1, "helpers": { "/helpers/porch-light": { "on": true } } }
//! ```
//!
//! # Rules
//!
//! - **The configuration still decides what a value may be.** A kept value is only used when
//!   it is still valid for the helper as configured now (inside the bounds, one of the options),
//!   so changing a helper's settings can never start it on a value it would refuse.
//! - **A write is atomic.** The file is written to a private temporary file next to it, synced
//!   and renamed over the old one, so a crash leaves either the old or the new file, never half
//!   of one.
//! - **Writes happen in the order the values changed.** A helper saves while it still holds its
//!   own state guard, and the store keeps values behind its own lock (always taken after a
//!   helper's guard, never before), so two quick changes can never land on disk in the opposite
//!   order: the file only ever moves forward to a newer set of values.
//! - **Nobody waits for the disk.** A change is kept in memory at once and written by the
//!   store's own writer thread, which writes the newest values each time and folds changes made
//!   during a write into the next one. A helper answers without waiting for a sync, and a
//!   thread of the hub's async runtime never blocks on one, so a slow disk can stall neither a
//!   toggle nor the rest of the hub. Dropping the store, or opening the same file again, first
//!   finishes every write already asked for; [`HelperStore::flush`] does the same on demand.
//! - **A store that cannot be read or written never stops a helper.** An unreadable file is
//!   reported and the helpers start from their configured values; a failed write is reported
//!   and the helper keeps working with the value it already published.
//! - **Removed helpers are forgotten.** Values of helpers that are no longer configured are
//!   dropped when the adapter is built, so a helper added again later starts fresh.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Version of the file format this build writes and reads.
const FORMAT_VERSION: u32 = 1;

/// Largest file this store reads back; anything bigger is not one this build wrote.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The file as it is kept on disk.
#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    #[serde(default)]
    helpers: BTreeMap<String, Value>,
}

/// Values helpers hold, kept across a restart.
///
/// [`HelperStore::in_memory`] keeps nothing on disk, for a hub without a data folder and for
/// tests; [`HelperStore::open`] keeps values in a file.
#[derive(Debug)]
pub struct HelperStore {
    saved: Arc<Mutex<BTreeMap<String, Value>>>,
    writer: Option<Writer>,
}

/// Longest a flush waits for the writer before giving up (the value stays in memory).
const FLUSH_WAIT: Duration = Duration::from_secs(10);

/// The store's own writer thread and what it has been asked to do.
#[derive(Debug)]
struct Writer {
    shared: Arc<WriterShared>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[derive(Debug)]
struct WriterShared {
    file: PathBuf,
    progress: std::sync::Mutex<Progress>,
    changed: Condvar,
    /// Closed while a test holds the writer still.
    #[cfg(test)]
    gate: std::sync::Mutex<bool>,
    #[cfg(test)]
    gate_changed: Condvar,
}

#[derive(Debug, Default)]
struct Progress {
    /// Writes asked for so far.
    wanted: u64,
    /// Writes finished so far (a write covers every one asked for before it began).
    written: u64,
    stop: bool,
}

/// Writers alive in this process, by file, so a store opening a file first lets the previous
/// store of that file finish writing it.
fn open_writers() -> &'static Mutex<HashMap<PathBuf, Weak<WriterShared>>> {
    static OPEN: std::sync::OnceLock<Mutex<HashMap<PathBuf, Weak<WriterShared>>>> = std::sync::OnceLock::new();
    OPEN.get_or_init(|| Mutex::new(HashMap::new()))
}

impl WriterShared {
    fn ask(&self) {
        let mut progress = self.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        progress.wanted += 1;
        self.changed.notify_all();
    }

    /// Waits until every write asked for so far has finished, or [`FLUSH_WAIT`] passed.
    fn flush(&self) {
        let until = Instant::now() + FLUSH_WAIT;
        let mut progress = self.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let target = progress.wanted;
        while progress.written < target {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                tracing::warn!(file = %self.file.display(), "the helpers' values are still being written");
                return;
            }
            progress = self
                .changed
                .wait_timeout(progress, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
    }

    /// The writer thread: writes the newest values whenever a write was asked for.
    fn run(&self, saved: &Mutex<BTreeMap<String, Value>>) {
        loop {
            let target = {
                let mut progress = self.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while progress.written == progress.wanted && !progress.stop {
                    progress = self.changed.wait(progress).unwrap_or_else(|poisoned| poisoned.into_inner());
                }
                if progress.written == progress.wanted {
                    return;
                }
                progress.wanted
            };
            #[cfg(test)]
            {
                let mut open = self.gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while !*open {
                    open = self.gate_changed.wait(open).unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
            // Read after the asks it covers, so the file never misses a change it reports.
            let snapshot = saved.lock().clone();
            if let Err(err) = write_file(&self.file, &snapshot) {
                tracing::warn!(
                    file = %self.file.display(),
                    error = %err,
                    "could not keep the helpers' values; they are kept until the hub restarts"
                );
            }
            let mut progress = self.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            progress.written = target;
            self.changed.notify_all();
        }
    }
}

impl Writer {
    fn start(file: PathBuf, saved: &Arc<Mutex<BTreeMap<String, Value>>>) -> Self {
        let shared = Arc::new(WriterShared {
            file: file.clone(),
            progress: std::sync::Mutex::new(Progress::default()),
            changed: Condvar::new(),
            #[cfg(test)]
            gate: std::sync::Mutex::new(true),
            #[cfg(test)]
            gate_changed: Condvar::new(),
        });
        let thread = {
            let shared = Arc::clone(&shared);
            let saved = Arc::clone(saved);
            std::thread::Builder::new()
                .name("helpers-store".to_owned())
                .spawn(move || shared.run(&saved))
                .map_err(|err| tracing::warn!(error = %err, "the helpers' writer could not start"))
                .ok()
        };
        open_writers().lock().insert(file, Arc::downgrade(&shared));
        Self { shared, thread }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.thread.is_none() {
            return;
        }
        {
            let mut progress = self.shared.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            progress.stop = true;
            self.shared.changed.notify_all();
        }
        // Every write asked for is finished before the thread ends.
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let mut open = open_writers().lock();
        if open.get(&self.shared.file).is_some_and(|live| live.as_ptr() == Arc::as_ptr(&self.shared)) {
            open.remove(&self.shared.file);
        }
    }
}

impl HelperStore {
    /// A store that keeps values only while the hub runs.
    pub fn in_memory() -> Self {
        Self {
            saved: Arc::new(Mutex::new(BTreeMap::new())),
            writer: None,
        }
    }

    /// Waits until every change made so far is on disk (or a writer that cannot write gave up).
    pub fn flush(&self) {
        if let Some(writer) = &self.writer {
            writer.shared.flush();
        }
    }

    /// Opens the store kept in `file`, reading back what it holds.
    ///
    /// A missing file is an empty store. A file that cannot be read or is not one this build
    /// wrote is reported and treated as empty, so the helpers start from their configured
    /// values; it is replaced by the next change.
    pub fn open(file: impl Into<PathBuf>) -> Self {
        let file = file.into();
        // A store of the same file still alive in this hub (the helpers before a restart of
        // the integration) finishes its writes first, so nothing it was asked to keep is lost.
        let previous = open_writers().lock().get(&file).and_then(Weak::upgrade);
        if let Some(previous) = previous {
            previous.flush();
        }
        let saved = match read_file(&file) {
            Ok(saved) => saved,
            Err(problem) => {
                tracing::warn!(
                    file = %file.display(),
                    problem = %problem,
                    "the values helpers held before the restart could not be read; they start from their settings"
                );
                BTreeMap::new()
            }
        };
        let saved = Arc::new(Mutex::new(saved));
        let writer = Writer::start(file, &saved);
        Self { saved, writer: Some(writer) }
    }

    /// The value kept for the helper at `path`, if any.
    pub fn saved(&self, path: &str) -> Option<Value> {
        self.saved.lock().get(path).cloned()
    }

    /// Keeps `value` for the helper at `path` and writes the store.
    ///
    /// A failed write is reported, never returned: the helper has already published the value
    /// and keeps working; only a restart before the next successful write would lose it.
    pub fn save(&self, path: &str, value: Value) {
        let mut saved = self.saved.lock();
        if saved.get(path) == Some(&value) {
            return;
        }
        saved.insert(path.to_owned(), value);
        self.write_locked();
    }

    /// Forgets every value whose helper is not in `paths`, writing the store when that changed
    /// anything.
    pub fn keep_only(&self, paths: &BTreeSet<String>) {
        let mut saved = self.saved.lock();
        let before = saved.len();
        saved.retain(|path, _| paths.contains(path));
        if saved.len() != before {
            self.write_locked();
        }
    }

    /// Moves the value kept for each helper renamed from one path to another (`(from, to)`),
    /// writing the store when that changed anything. A helper renamed in its settings is the
    /// same helper: a switch that was on stays on. A value already kept at `to` is not replaced.
    pub fn carry(&self, renamed: &[(String, String)]) {
        let mut saved = self.saved.lock();
        let mut moved = false;
        for (from, to) in renamed {
            if from == to || saved.contains_key(to) {
                continue;
            }
            if let Some(value) = saved.remove(from) {
                saved.insert(to.clone(), value);
                moved = true;
            }
        }
        if moved {
            self.write_locked();
        }
    }

    /// Asks the writer to write the values, while the caller holds the store's lock, so the
    /// ask is ordered with the change it covers. Never waits for the disk.
    fn write_locked(&self) {
        if let Some(writer) = &self.writer {
            writer.shared.ask();
        }
    }
}

/// Reads the values kept in `file`; a missing file holds none.
fn read_file(file: &Path) -> Result<BTreeMap<String, Value>, String> {
    let metadata = match std::fs::metadata(file) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(err.to_string()),
    };
    if metadata.len() > MAX_FILE_BYTES {
        return Err(format!("it is larger than {MAX_FILE_BYTES} bytes"));
    }
    let bytes = std::fs::read(file).map_err(|err| err.to_string())?;
    let parsed: StoreFile = serde_json::from_slice(&bytes).map_err(|err| err.to_string())?;
    if parsed.version != FORMAT_VERSION {
        return Err(format!("it has format version {}, expected {FORMAT_VERSION}", parsed.version));
    }
    Ok(parsed.helpers)
}

/// Distinguishes temporary files written by this process.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Atomically replaces `file` with `saved`: a private temporary file in the same folder is
/// written, synced and renamed over it.
fn write_file(file: &Path, saved: &BTreeMap<String, Value>) -> std::io::Result<()> {
    let parent = file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec_pretty(&StoreFile {
        version: FORMAT_VERSION,
        helpers: saved.clone(),
    })
    .map_err(std::io::Error::other)?;
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("helpers.json");
    let temp = parent.join(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(&temp)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
        std::fs::rename(&temp, file)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "totem-helpers-store-{name}-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("scratch folder");
            Self(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join("helpers.json")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_renamed_helper_keeps_its_value_under_its_new_path() {
        let scratch = Scratch::new("carry");
        let store = HelperStore::open(scratch.file());
        store.save("/helpers/bob-s-lamp", json!({ "on": true }));
        store.save("/helpers/visits", json!({ "value": 3 }));
        store.save("/helpers/taken", json!({ "value": 1 }));
        store.carry(&[
            ("/helpers/bob-s-lamp".to_owned(), "/helpers/bob-s-reading-lamp".to_owned()),
            ("/helpers/visits".to_owned(), "/helpers/taken".to_owned()),
        ]);
        drop(store);

        let again = HelperStore::open(scratch.file());
        assert_eq!(again.saved("/helpers/bob-s-lamp"), None);
        assert_eq!(again.saved("/helpers/bob-s-reading-lamp"), Some(json!({ "on": true })));
        // A value already kept at the new path is never replaced.
        assert_eq!(again.saved("/helpers/taken"), Some(json!({ "value": 1 })));
        assert_eq!(again.saved("/helpers/visits"), Some(json!({ "value": 3 })));
    }

    #[test]
    fn a_saved_value_is_read_back_by_the_next_store() {
        let scratch = Scratch::new("round-trip");
        let store = HelperStore::open(scratch.file());
        assert_eq!(store.saved("/helpers/porch-light"), None);
        store.save("/helpers/porch-light", json!({ "on": true }));
        store.save("/helpers/visits", json!({ "value": 3 }));
        drop(store);

        let again = HelperStore::open(scratch.file());
        assert_eq!(again.saved("/helpers/porch-light"), Some(json!({ "on": true })));
        assert_eq!(again.saved("/helpers/visits"), Some(json!({ "value": 3 })));
    }

    #[test]
    fn the_last_value_saved_wins() {
        let scratch = Scratch::new("last-wins");
        let store = HelperStore::open(scratch.file());
        store.save("/helpers/porch-light", json!({ "on": true }));
        store.save("/helpers/porch-light", json!({ "on": false }));
        drop(store);
        assert_eq!(
            HelperStore::open(scratch.file()).saved("/helpers/porch-light"),
            Some(json!({ "on": false }))
        );
    }

    #[test]
    fn an_unreadable_file_starts_empty_and_is_replaced_by_the_next_change() {
        let scratch = Scratch::new("corrupt");
        std::fs::write(scratch.file(), b"{ not json").expect("write");
        let store = HelperStore::open(scratch.file());
        assert_eq!(store.saved("/helpers/porch-light"), None);
        store.save("/helpers/porch-light", json!({ "on": true }));
        store.flush();
        assert_eq!(
            HelperStore::open(scratch.file()).saved("/helpers/porch-light"),
            Some(json!({ "on": true }))
        );
    }

    #[test]
    fn a_file_of_another_format_version_is_not_used() {
        let scratch = Scratch::new("version");
        std::fs::write(
            scratch.file(),
            br#"{"version": 99, "helpers": {"/helpers/porch-light": {"on": true}}}"#,
        )
        .expect("write");
        assert_eq!(HelperStore::open(scratch.file()).saved("/helpers/porch-light"), None);
    }

    #[test]
    fn values_of_helpers_no_longer_configured_are_forgotten() {
        let scratch = Scratch::new("prune");
        let store = HelperStore::open(scratch.file());
        store.save("/helpers/porch-light", json!({ "on": true }));
        store.save("/helpers/gone", json!({ "on": true }));
        store.keep_only(&BTreeSet::from(["/helpers/porch-light".to_owned()]));
        drop(store);
        let again = HelperStore::open(scratch.file());
        assert_eq!(again.saved("/helpers/gone"), None);
        assert_eq!(again.saved("/helpers/porch-light"), Some(json!({ "on": true })));
    }

    #[test]
    fn writes_leave_no_temporary_files_behind() {
        let scratch = Scratch::new("temp");
        let store = HelperStore::open(scratch.file());
        for on in [true, false, true] {
            store.save("/helpers/porch-light", json!({ "on": on }));
        }
        store.flush();
        let names: Vec<String> = std::fs::read_dir(&scratch.0)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["helpers.json".to_owned()]);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private_to_the_hub() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new("mode");
        HelperStore::open(scratch.file()).save("/helpers/porch-light", json!({ "on": true }));
        // Dropping the store above finished its write.
        let mode = std::fs::metadata(scratch.file()).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    fn set_gate(store: &HelperStore, open: bool) {
        let shared = &store.writer.as_ref().expect("a file store has a writer").shared;
        *shared.gate.lock().unwrap() = open;
        shared.gate_changed.notify_all();
    }

    #[test]
    fn a_change_never_waits_for_the_disk_and_the_newest_value_lands() {
        let scratch = Scratch::new("background");
        let store = HelperStore::open(scratch.file());
        store.save("/helpers/porch-light", json!({ "on": false }));
        store.flush();
        // The disk is stuck: every change still returns at once and is held in memory.
        set_gate(&store, false);
        for i in 0..100_u32 {
            store.save("/helpers/porch-light", json!({ "on": i.is_multiple_of(2) }));
        }
        assert_eq!(store.saved("/helpers/porch-light"), Some(json!({ "on": false })));
        assert_eq!(
            read_file(&scratch.file()).expect("readable")["/helpers/porch-light"],
            json!({ "on": false })
        );
        set_gate(&store, true);
        store.save("/helpers/porch-light", json!({ "on": true }));
        store.flush();
        assert_eq!(
            read_file(&scratch.file()).expect("readable")["/helpers/porch-light"],
            json!({ "on": true })
        );
    }

    #[test]
    fn opening_a_file_again_first_finishes_the_previous_stores_writes() {
        let scratch = Scratch::new("reopen");
        let first = HelperStore::open(scratch.file());
        first.save("/helpers/porch-light", json!({ "on": true }));
        let second = HelperStore::open(scratch.file());
        assert_eq!(second.saved("/helpers/porch-light"), Some(json!({ "on": true })));
        drop(first);
    }

    #[test]
    fn an_in_memory_store_keeps_values_while_it_lives() {
        let store = HelperStore::in_memory();
        store.save("/helpers/porch-light", json!({ "on": true }));
        assert_eq!(store.saved("/helpers/porch-light"), Some(json!({ "on": true })));
    }
}
