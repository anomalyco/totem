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
//! - **A change is answered as done only once it is on disk.** [`HelperStore::keep`] waits for
//!   the write that carries the change and says whether it landed. A helper changes, publishes
//!   and answers only after that; when the write failed the change is refused with a sentence
//!   naming the data folder and why ([`NotKept`]), the helper keeps the value it had, and the
//!   refused value is taken back out before any later write, so it can never come back after a
//!   restart.
//! - **A thread of the hub's async runtime never blocks on the disk.** Writes are made by the
//!   store's own writer thread, which writes the newest values each time and folds changes
//!   asked for during a write into the next one; a change waits for its write without blocking
//!   a thread. Dropping the store, or opening the same file again, first finishes every write
//!   already asked for; [`HelperStore::flush`] does the same on demand.
//! - **Saving that fails is said, and recovers on its own.** While writes fail the store tells
//!   its listener (the integration's status says saving is failing) and tries again every
//!   [`SAVE_RETRY_EVERY`]; the first write that lands clears it.
//! - **An unreadable file never stops a helper.** It is reported and the helpers start from
//!   their configured values; it is replaced by the next change.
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
use totem_adapter_sdk::{SdkError, SdkResult};

/// Version of the file format this build writes and reads.
const FORMAT_VERSION: u32 = 1;

/// Largest file this store reads back; anything bigger is not one this build wrote.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// How often a store whose last write failed tries again on its own.
pub const SAVE_RETRY_EVERY: Duration = Duration::from_secs(30);

/// The code a change that could not be kept is refused with.
pub const NOT_KEPT_CODE: &str = "not_kept";

/// The file as it is kept on disk.
#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    #[serde(default)]
    helpers: BTreeMap<String, Value>,
}

/// Why a change could not be kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotKept {
    folder: PathBuf,
    why: Why,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Why {
    NoPermission,
    Full,
    Stopping,
    Other(String),
}

impl NotKept {
    fn from_io(file: &Path, err: &std::io::Error) -> Self {
        let lower = err.to_string().to_ascii_lowercase();
        let why = if matches!(err.kind(), std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem)
            || lower.contains("permission denied")
            || lower.contains("read-only file system")
            || lower.contains("operation not permitted")
        {
            Why::NoPermission
        } else if matches!(err.kind(), std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded)
            || lower.contains("no space left")
            || lower.contains("quota")
        {
            Why::Full
        } else {
            Why::Other(err.to_string())
        };
        Self { folder: folder_of(file), why }
    }

    fn stopping(file: &Path) -> Self {
        Self { folder: folder_of(file), why: Why::Stopping }
    }

    /// The data folder that could not be written.
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// What went wrong, said of `who` (the hub, or "it").
    fn cause(&self, who: &str) -> String {
        let folder = self.folder.display();
        match &self.why {
            Why::NoPermission => format!("{who} may not write to its data folder {folder}"),
            Why::Full => format!("the disk {who}'s data folder {folder} is on is full"),
            Why::Stopping => format!("{who} is stopping, so nothing more is written to its data folder {folder}"),
            Why::Other(err) => format!("writing to {who}'s data folder {folder} failed ({err})"),
        }
    }

    /// The refusal a person reads: what happened, where, why, and what to do.
    pub fn message(&self) -> String {
        let fix = match &self.why {
            Why::NoPermission => " Let the hub's user write to that folder, then make the change again.",
            Why::Full => " Free some space, then make the change again.",
            Why::Stopping => "",
            Why::Other(_) => " Make the change again once the folder can be written.",
        };
        let cause = match &self.why {
            Why::NoPermission | Why::Stopping => self.cause("it"),
            Why::Full | Why::Other(_) => self.cause("the hub"),
        };
        format!("The hub could not keep that change: {cause}. Nothing was changed.{fix}")
    }

    /// The integration's status while saving fails.
    pub fn status(&self) -> String {
        format!(
            "Saving is failing: {}. Changes to switches, numbers, choices, counters and timers are refused until it can, and it tries again on its own",
            self.cause("the hub")
        )
    }
}

impl std::fmt::Display for NotKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl From<NotKept> for SdkError {
    fn from(err: NotKept) -> Self {
        SdkError::handler(NOT_KEPT_CODE, err.message())
    }
}

fn folder_of(file: &Path) -> PathBuf {
    file.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Told whenever saving starts failing (`Some`) or works again (`None`).
pub type SavingListener = Arc<dyn Fn(Option<&NotKept>) + Send + Sync>;

/// Values helpers hold, kept across a restart.
///
/// [`HelperStore::in_memory`] keeps nothing on disk, for a hub without a data folder and for
/// tests; [`HelperStore::open`] keeps values in a file.
pub struct HelperStore {
    shared: Arc<Shared>,
    writer: Option<Writer>,
}

impl std::fmt::Debug for HelperStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperStore").field("file", &self.shared.file).finish_non_exhaustive()
    }
}

/// Longest a flush waits for the writer before giving up (the value stays in memory).
const FLUSH_WAIT: Duration = Duration::from_secs(10);

/// One change waiting for the write that carries it.
struct Waiting {
    path: String,
    /// What the helper held before; put back when the write fails.
    before: Option<Value>,
    /// What it asked for.
    after: Option<Value>,
    answer: tokio::sync::oneshot::Sender<Result<(), NotKept>>,
}

#[derive(Default)]
struct Values {
    /// What should be on disk: everything kept, plus changes waiting for their write.
    wanted: BTreeMap<String, Value>,
    /// Changes asked for since the writer last took a batch.
    waiting: Vec<Waiting>,
}

struct Shared {
    file: Option<PathBuf>,
    values: Mutex<Values>,
    progress: std::sync::Mutex<Progress>,
    changed: Condvar,
    retry_every: Duration,
    /// The last write's failure, if it failed.
    failing: Mutex<Option<NotKept>>,
    listener: Mutex<Option<SavingListener>>,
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

/// The store's own writer thread.
struct Writer {
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Writers alive in this process, by file, so a store opening a file first lets the previous
/// store of that file finish writing it.
fn open_writers() -> &'static Mutex<HashMap<PathBuf, Weak<Shared>>> {
    static OPEN: std::sync::OnceLock<Mutex<HashMap<PathBuf, Weak<Shared>>>> = std::sync::OnceLock::new();
    OPEN.get_or_init(|| Mutex::new(HashMap::new()))
}

impl Shared {
    fn new(file: Option<PathBuf>, wanted: BTreeMap<String, Value>, retry_every: Duration) -> Self {
        Self {
            file,
            values: Mutex::new(Values { wanted, waiting: Vec::new() }),
            progress: std::sync::Mutex::new(Progress::default()),
            changed: Condvar::new(),
            retry_every,
            failing: Mutex::new(None),
            listener: Mutex::new(None),
            #[cfg(test)]
            gate: std::sync::Mutex::new(true),
            #[cfg(test)]
            gate_changed: Condvar::new(),
        }
    }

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
        while progress.written < target && !progress.stop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                tracing::warn!("the helpers' values are still being written");
                return;
            }
            progress = self
                .changed
                .wait_timeout(progress, left)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
    }

    /// Says whether saving works, when that changed.
    fn report(&self, outcome: Option<NotKept>) {
        let mut failing = self.failing.lock();
        if *failing == outcome {
            return;
        }
        match &outcome {
            Some(err) => tracing::warn!(error = %err.status(), "could not keep the helpers' values"),
            None if failing.is_some() => tracing::info!("the helpers' values are kept again"),
            None => {}
        }
        failing.clone_from(&outcome);
        let listener = self.listener.lock().clone();
        drop(failing);
        if let Some(listener) = listener {
            listener(outcome.as_ref());
        }
    }

    /// The writer thread: writes the newest values whenever a write was asked for, and again
    /// every `retry_every` while the last write failed.
    fn run(&self, file: &Path) {
        loop {
            let target = {
                let mut progress = self.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while progress.written == progress.wanted && !progress.stop {
                    if self.failing.lock().is_some() {
                        let (next, timeout) = self
                            .changed
                            .wait_timeout(progress, self.retry_every)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        progress = next;
                        if timeout.timed_out() && progress.written == progress.wanted && !progress.stop {
                            // Try again on its own: the same values, nobody waiting.
                            progress.wanted += 1;
                        }
                    } else {
                        progress = self.changed.wait(progress).unwrap_or_else(|poisoned| poisoned.into_inner());
                    }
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
            // Taken after the asks it covers, so the file never misses a change it reports.
            let (snapshot, batch) = {
                let mut values = self.values.lock();
                (values.wanted.clone(), std::mem::take(&mut values.waiting))
            };
            match write_file(file, &snapshot) {
                Ok(()) => {
                    self.report(None);
                    for waiting in batch {
                        let _ = waiting.answer.send(Ok(()));
                    }
                }
                Err(err) => {
                    let not_kept = NotKept::from_io(file, &err);
                    {
                        // Taken back out before any later write, newest first, so a refused
                        // change can never reach the disk with someone else's.
                        let mut values = self.values.lock();
                        for waiting in batch.iter().rev() {
                            if values.wanted.get(&waiting.path) == waiting.after.as_ref() {
                                match &waiting.before {
                                    Some(before) => values.wanted.insert(waiting.path.clone(), before.clone()),
                                    None => values.wanted.remove(&waiting.path),
                                };
                            }
                        }
                    }
                    self.report(Some(not_kept.clone()));
                    for waiting in batch {
                        let _ = waiting.answer.send(Err(not_kept.clone()));
                    }
                }
            }
            let mut progress = self.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            progress.written = target;
            self.changed.notify_all();
        }
    }
}

impl Writer {
    fn start(file: PathBuf, shared: &Arc<Shared>) -> Self {
        let thread = {
            let shared = Arc::clone(shared);
            let file = file.clone();
            std::thread::Builder::new()
                .name("helpers-store".to_owned())
                .spawn(move || shared.run(&file))
                .map_err(|err| tracing::warn!(error = %err, "the helpers' writer could not start"))
                .ok()
        };
        open_writers().lock().insert(file, Arc::downgrade(shared));
        Self { thread }
    }
}

impl Drop for HelperStore {
    fn drop(&mut self) {
        let Some(writer) = self.writer.as_mut() else {
            return;
        };
        {
            let mut progress = self.shared.progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            progress.stop = true;
            self.shared.changed.notify_all();
        }
        // Every write asked for is finished before the thread ends.
        if let Some(thread) = writer.thread.take() {
            let _ = thread.join();
        }
        if let Some(file) = &self.shared.file {
            let mut open = open_writers().lock();
            if open.get(file).is_some_and(|live| live.as_ptr() == Arc::as_ptr(&self.shared)) {
                open.remove(file);
            }
        }
    }
}

impl HelperStore {
    /// A store that keeps values only while the hub runs.
    pub fn in_memory() -> Self {
        Self {
            shared: Arc::new(Shared::new(None, BTreeMap::new(), SAVE_RETRY_EVERY)),
            writer: None,
        }
    }

    /// Waits until every change made so far is on disk (or a writer that cannot write gave up).
    pub fn flush(&self) {
        if self.writer.is_some() {
            self.shared.flush();
        }
    }

    /// Opens the store kept in `file`, reading back what it holds.
    ///
    /// A missing file is an empty store. A file that cannot be read or is not one this build
    /// wrote is reported and treated as empty, so the helpers start from their configured
    /// values; it is replaced by the next change.
    pub fn open(file: impl Into<PathBuf>) -> Self {
        Self::open_retrying(file, SAVE_RETRY_EVERY)
    }

    /// [`HelperStore::open`], trying a failed write again every `retry_every`.
    pub fn open_retrying(file: impl Into<PathBuf>, retry_every: Duration) -> Self {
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
        let shared = Arc::new(Shared::new(Some(file.clone()), saved, retry_every.max(Duration::from_millis(1))));
        let writer = Writer::start(file, &shared);
        let writer = writer.thread.is_some().then_some(writer);
        Self { shared, writer }
    }

    /// Tells `listener` whenever saving starts failing or works again, and at once when it is
    /// failing now.
    pub fn on_saving(&self, listener: SavingListener) {
        *self.shared.listener.lock() = Some(Arc::clone(&listener));
        let failing = self.shared.failing.lock().clone();
        if let Some(failing) = failing {
            listener(Some(&failing));
        }
    }

    /// The value kept for the helper at `path`, if any.
    pub fn saved(&self, path: &str) -> Option<Value> {
        self.shared.values.lock().wanted.get(path).cloned()
    }

    /// Keeps `value` for the helper at `path`, answering once it is on disk.
    ///
    /// # Errors
    ///
    /// [`NotKept`] when the write failed; the value is then taken back out, so the helper
    /// must keep the value it had.
    pub async fn keep(&self, path: &str, value: Value) -> Result<(), NotKept> {
        self.keep_option(path, Some(value)).await
    }

    /// Puts back `before`, what [`HelperStore::saved`] said for `path` before a change that
    /// was kept but could then not be made.
    pub async fn put_back(&self, path: &str, before: Option<Value>) {
        if let Err(err) = self.keep_option(path, before).await {
            tracing::warn!(error = %err, "could not put back a helper's kept value");
        }
    }

    async fn keep_option(&self, path: &str, value: Option<Value>) -> Result<(), NotKept> {
        let receiver = {
            let mut values = self.shared.values.lock();
            let before = values.wanted.get(path).cloned();
            if before == value && self.shared.failing.lock().is_none() {
                return Ok(());
            }
            match &value {
                Some(value) => values.wanted.insert(path.to_owned(), value.clone()),
                None => values.wanted.remove(path),
            };
            if self.writer.is_none() {
                return Ok(());
            }
            let (answer, receiver) = tokio::sync::oneshot::channel();
            values.waiting.push(Waiting {
                path: path.to_owned(),
                before,
                after: value,
                answer,
            });
            // Asked for while the values are held, so the ask is ordered with the change.
            self.shared.ask();
            receiver
        };
        match receiver.await {
            Ok(outcome) => outcome,
            Err(_) => Err(NotKept::stopping(self.shared.file.as_deref().unwrap_or(Path::new(".")))),
        }
    }

    /// Keeps `value` for the helper at `path` without waiting for the disk.
    ///
    /// For changes nobody is waiting on an answer for (a timer that finished on its own): a
    /// failed write is reported through the integration's status and tried again.
    pub fn save(&self, path: &str, value: Value) {
        let mut values = self.shared.values.lock();
        if values.wanted.get(path) == Some(&value) {
            return;
        }
        values.wanted.insert(path.to_owned(), value);
        self.write_locked();
    }

    /// Forgets every value whose helper is not in `paths`, writing the store when that changed
    /// anything.
    pub fn keep_only(&self, paths: &BTreeSet<String>) {
        let mut values = self.shared.values.lock();
        let before = values.wanted.len();
        values.wanted.retain(|path, _| paths.contains(path));
        if values.wanted.len() != before {
            self.write_locked();
        }
    }

    /// Moves the value kept for each helper renamed from one path to another (`(from, to)`),
    /// writing the store when that changed anything. A helper renamed in its settings is the
    /// same helper: a switch that was on stays on. A value already kept at `to` is not replaced.
    pub fn carry(&self, renamed: &[(String, String)]) {
        let mut values = self.shared.values.lock();
        let mut moved = false;
        for (from, to) in renamed {
            if from == to || values.wanted.contains_key(to) {
                continue;
            }
            if let Some(value) = values.wanted.remove(from) {
                values.wanted.insert(to.clone(), value);
                moved = true;
            }
        }
        if moved {
            self.write_locked();
        }
    }

    /// Asks the writer to write the values, while the caller holds the values, so the ask is
    /// ordered with the change it covers. Never waits for the disk.
    fn write_locked(&self) {
        if self.writer.is_some() {
            self.shared.ask();
        }
    }
}

/// One change to a helper at a time, kept on disk before it is made.
///
/// `trial` works out, without changing anything, what the helper would keep after the change
/// (`None` when nothing changes); `commit` then makes the change and publishes it, exactly as
/// before. Changes to one helper take turns, so the helper cannot move between the two.
///
/// # Errors
///
/// Whatever `trial` or `commit` refused, or [`NotKept`] (as `not_kept`) when the change could
/// not be kept: the helper then has not changed.
pub async fn kept_change<T>(
    turn: &tokio::sync::Mutex<()>,
    store: &HelperStore,
    path: &str,
    trial: impl FnOnce() -> SdkResult<Option<Value>>,
    commit: impl FnOnce() -> SdkResult<T>,
) -> SdkResult<T> {
    let _turn = turn.lock().await;
    let Some(kept) = trial()? else {
        return commit();
    };
    let before = store.saved(path);
    store.keep(path, kept).await?;
    let made = commit();
    if made.is_err() {
        // Kept, but not made: what is on disk goes back to what the helper still holds.
        store.put_back(path, before).await;
    }
    made
}

/// One helper's share of the store: where its value is kept, and the turn its changes take.
#[derive(Clone)]
pub struct KeptHelper {
    store: Arc<HelperStore>,
    turn: Arc<tokio::sync::Mutex<()>>,
    path: String,
}

impl KeptHelper {
    /// The helper at `path`, keeping its value in `store`.
    pub fn new(store: Arc<HelperStore>, path: impl Into<String>) -> Self {
        Self {
            store,
            turn: Arc::new(tokio::sync::Mutex::new(())),
            path: path.into(),
        }
    }

    /// See [`kept_change`].
    ///
    /// # Errors
    ///
    /// See [`kept_change`].
    pub async fn change<T>(
        &self,
        trial: impl FnOnce() -> SdkResult<Option<Value>>,
        commit: impl FnOnce() -> SdkResult<T>,
    ) -> SdkResult<T> {
        kept_change(&self.turn, &self.store, &self.path, trial, commit).await
    }

    /// Waits for this helper's turn, for a change it makes on its own (a timer finishing).
    pub async fn turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.turn.lock().await
    }

    /// Keeps `value` without waiting for the disk; see [`HelperStore::save`].
    pub fn save(&self, value: Value) {
        self.store.save(&self.path, value);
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
        assert!(store.writer.is_some(), "a file store has a writer");
        let shared = &store.shared;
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

    #[cfg(unix)]
    #[tokio::test]
    async fn a_refused_change_never_reaches_the_disk_with_a_later_one() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new("refused");
        let store = HelperStore::open_retrying(scratch.file(), Duration::from_secs(3600));
        store.keep("/helpers/porch-light", json!({ "on": false })).await.expect("kept");
        std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o500)).expect("read-only");
        let refused = store.keep("/helpers/porch-light", json!({ "on": true })).await.expect_err("refused");
        assert!(refused.message().contains(&scratch.0.display().to_string()), "{}", refused.message());
        assert_eq!(store.saved("/helpers/porch-light"), Some(json!({ "on": false })), "taken back out");
        std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o700)).expect("writable");
        store.keep("/helpers/visits", json!({ "value": 1 })).await.expect("kept");
        let on_disk = read_file(&scratch.file()).expect("readable");
        assert_eq!(on_disk["/helpers/porch-light"], json!({ "on": false }));
        assert_eq!(on_disk["/helpers/visits"], json!({ "value": 1 }));
    }

    #[test]
    fn an_in_memory_store_keeps_values_while_it_lives() {
        let store = HelperStore::in_memory();
        store.save("/helpers/porch-light", json!({ "on": true }));
        assert_eq!(store.saved("/helpers/porch-light"), Some(json!({ "on": true })));
    }
}
