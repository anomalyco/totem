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

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use wrath_adapter_sdk::{SdkError, SdkResult};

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

/// One mailbox per file, including across overlapping integration runs. Only the
/// rendezvous sender is static. The directory owns no values or strong handles.
type Inbox = mpsc::UnboundedSender<Command>;
type Command =
    Box<dyn for<'a> FnOnce(&'a mut HelpersEngine) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> + Send>;
type Values = BTreeMap<String, Value>;
type WriteResult = Result<(), NotKept>;
type Persist = (Values, oneshot::Sender<WriteResult>);

fn connect(file: Option<PathBuf>, retry: Duration) -> Inbox {
    type Open = (Option<PathBuf>, Duration, std::sync::mpsc::SyncSender<Inbox>);
    static DIRECTORY: OnceLock<mpsc::UnboundedSender<Open>> = OnceLock::new();
    let opens = DIRECTORY.get_or_init(|| {
        let (tx, mut rx) = mpsc::unbounded_channel::<Open>();
        // Construction and flush are synchronous SDK boundaries, including outside Tokio.
        std::thread::spawn(move || {
            let runtime =
                tokio::runtime::Builder::new_current_thread().enable_time().build().expect("helpers runtime");
            runtime.block_on(async {
                let mut files = HashMap::<PathBuf, mpsc::WeakUnboundedSender<Command>>::new();
                while let Some((file, retry, reply)) = rx.recv().await {
                    files.retain(|_, tx| tx.strong_count() != 0);
                    let inbox = file.as_ref().and_then(|f| files.get(f)?.upgrade()).unwrap_or_else(|| {
                        let (tx, rx) = mpsc::unbounded_channel();
                        if let Some(path) = &file {
                            files.insert(path.clone(), tx.downgrade());
                        }
                        tokio::spawn(HelpersEngine::run(file, retry, rx));
                        tx
                    });
                    let _ = reply.send(inbox);
                }
            });
        });
        tx
    });
    let (reply, rx) = std::sync::mpsc::sync_channel(1);
    opens.send((file, retry, reply)).expect("helpers runtime");
    rx.recv().expect("helpers inbox")
}

#[derive(Default)]
struct Instance {
    helpers: HashMap<String, Box<dyn Any + Send>>,
    graph: crate::proxy::DependencyGraph,
    listener: Option<std::sync::mpsc::Sender<Option<NotKept>>>,
    timers: HashMap<String, Arc<tokio::sync::Notify>>,
}

pub(crate) struct Turn<'a> {
    pub graph: &'a mut crate::proxy::DependencyGraph,
    pub saved: Option<&'a Value>,
    pub save: Option<Value>,
}

#[derive(Default)]
enum PersistState {
    #[default]
    MemoryOnly,
    Idle {
        writer: mpsc::Sender<Persist>,
        dirty: bool,
    },
    Writing {
        writer: mpsc::Sender<Persist>,
        rx: oneshot::Receiver<WriteResult>,
        dirty_pending: bool,
        // Keep reporting the last failure until a retry actually succeeds.
        previous_failure: Option<NotKept>,
    },
    Retry {
        writer: mpsc::Sender<Persist>,
        at: tokio::time::Instant,
        failing: NotKept,
        dirty: bool,
    },
}

impl PersistState {
    fn mark_dirty(&mut self) {
        match self {
            Self::MemoryOnly => {}
            Self::Idle { dirty, .. } | Self::Retry { dirty, .. } => *dirty = true,
            Self::Writing { dirty_pending, .. } => *dirty_pending = true,
        }
    }

    fn failure(&self) -> Option<&NotKept> {
        match self {
            Self::Retry { failing, .. } => Some(failing),
            Self::Writing { previous_failure, .. } => previous_failure.as_ref(),
            _ => None,
        }
    }

    fn ready(&self) -> bool {
        matches!(self, Self::Idle { dirty: true, .. } | Self::Retry { dirty: true, .. })
    }
}

#[derive(Default)]
struct HelpersEngine {
    instances: HashMap<u64, Instance>,
    values: Values,
    persist: PersistState,
    retry: Duration,
}

impl HelpersEngine {
    async fn run(file: Option<PathBuf>, retry: Duration, mut rx: mpsc::UnboundedReceiver<Command>) {
        let mut engine = Self { retry, ..Self::default() };
        if let Some(file) = file {
            let (writer, mut writes) = mpsc::channel::<Persist>(1);
            let (ready, loaded) = oneshot::channel();
            std::thread::spawn(move || {
                let _ = ready.send(read_file(&file).unwrap_or_else(|problem| {
                    tracing::warn!(file = %file.display(), %problem, "Could not read saved helpers; starting from their settings");
                    Values::new()
                }));
                while let Some((values, answer)) = writes.blocking_recv() {
                    let _ = answer.send(write_file(&file, &values).map_err(|e| NotKept::from_io(&file, &e)));
                }
            });
            engine.values = loaded.await.unwrap_or_default();
            engine.persist = PersistState::Idle { writer, dirty: false };
        }
        loop {
            if engine.persist.ready() {
                engine.start_write();
            }
            let retry_at = match &engine.persist {
                PersistState::Retry { at, .. } if !engine.instances.is_empty() => Some(*at),
                _ => None,
            };
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(cmd) => cmd(&mut engine).await,
                    None => break,
                },
                _ = engine.finish_write(), if matches!(engine.persist, PersistState::Writing { .. }) => {}
                () = async {
                    if let Some(at) = retry_at {
                        tokio::time::sleep_until(at).await;
                    }
                }, if retry_at.is_some() => {
                    engine.start_write();
                }
            }
        }
        let _ = engine.flush().await;
    }

    fn start_write(&mut self) {
        let (writer, previous_failure) = match &self.persist {
            PersistState::Idle { writer, .. } => (writer.clone(), None),
            PersistState::Retry { writer, failing, .. } => (writer.clone(), Some(failing.clone())),
            PersistState::MemoryOnly | PersistState::Writing { .. } => return,
        };
        let (tx, rx) = oneshot::channel();
        // Dropping the reply sender on a closed channel fails the acknowledgement.
        let _ = writer.try_send((self.values.clone(), tx));
        self.persist = PersistState::Writing { writer, rx, dirty_pending: false, previous_failure };
    }

    async fn finish_write(&mut self) -> WriteResult {
        // Selecting a command must leave the receiver in place for the next poll.
        let PersistState::Writing { rx, writer, dirty_pending, previous_failure } = &mut self.persist else {
            return Ok(());
        };
        let result = rx.await.unwrap_or_else(|_| Err(NotKept::stopping(Path::new("."))));
        let failure = result.as_ref().err();
        let changed = failure != previous_failure.as_ref();
        let writer = writer.clone();
        let dirty = *dirty_pending;
        self.persist = match failure {
            None => PersistState::Idle { writer, dirty },
            Some(err) => {
                let now = tokio::time::Instant::now();
                let at = now.checked_add(self.retry).unwrap_or(now + SAVE_RETRY_EVERY);
                PersistState::Retry { writer, at, failing: err.clone(), dirty }
            }
        };
        if changed {
            match failure {
                Some(err) => tracing::warn!(error = %err.status(), "could not keep the helpers' values"),
                None => tracing::info!("the helpers' values are kept again"),
            }
            for listener in self.instances.values().filter_map(|i| i.listener.as_ref()) {
                let _ = listener.send(failure.cloned());
            }
        }
        result
    }

    async fn flush(&mut self) -> WriteResult {
        let result = self.finish_write().await;
        if !self.persist.ready() {
            return result;
        }
        self.start_write();
        self.finish_write().await
    }

    fn wake_timers(&self, path: &str) {
        for timer in self.instances.values().filter_map(|i| i.timers.get(path)) {
            timer.notify_one();
        }
    }

    fn replace(&mut self, path: &str, value: Option<Value>) -> Option<Value> {
        self.persist.mark_dirty();
        match value {
            Some(value) => self.values.insert(path.into(), value),
            None => self.values.remove(path),
        }
    }

    async fn keep(&mut self, path: &str, value: Option<Value>) -> WriteResult {
        if self.values.get(path) == value.as_ref() && self.persist.failure().is_none() {
            return self.flush().await;
        }
        let before = self.replace(path, value);
        if let Err(err) = self.flush().await {
            self.replace(path, before);
            // Retry the rolled-back snapshot on the failure deadline.
            if let PersistState::Retry { dirty, .. } = &mut self.persist {
                *dirty = false;
            }
            return Err(err);
        }
        Ok(())
    }
}

/// A handle to one integration's helpers. A file has one ordered writer and one
/// set of saved values even when the next integration starts before the old one stops.
#[derive(Debug)]
pub struct HelperStore {
    inbox: Inbox,
    id: u64,
}

impl Drop for HelperStore {
    fn drop(&mut self) {
        let id = self.id;
        let (ack, rx) = std::sync::mpsc::sync_channel(1);
        let _ = self.inbox.send(Box::new(move |engine| {
            Box::pin(async move {
                let _ = engine.flush().await;
                engine.instances.remove(&id);
                let _ = ack.send(());
            })
        }));
        let _ = rx.recv();
    }
}

impl HelperStore {
    fn start(file: Option<PathBuf>, retry: Duration) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let inbox = connect(file, retry.max(Duration::from_millis(1)));
        let store = Self { inbox, id: NEXT.fetch_add(1, Ordering::Relaxed) };
        store.send(|e, id| {
            if e.instances.is_empty() && e.persist.failure().is_some() {
                e.persist.mark_dirty();
            }
            e.instances.entry(id).or_default();
        });
        store.flush();
        store
    }

    pub fn in_memory() -> Self {
        Self::start(None, SAVE_RETRY_EVERY)
    }

    pub fn open(file: impl Into<PathBuf>) -> Self {
        Self::open_retrying(file, SAVE_RETRY_EVERY)
    }

    pub fn open_retrying(file: impl Into<PathBuf>, retry_every: Duration) -> Self {
        Self::start(Some(file.into()), retry_every)
    }

    /// Wait for preceding background writes to finish, for at most ten seconds.
    pub fn flush(&self) {
        let (ack, rx) = std::sync::mpsc::sync_channel(1);
        let _ = self.inbox.send(Box::new(move |engine| {
            Box::pin(async move {
                let _ = engine.flush().await;
                let _ = ack.send(());
            })
        }));
        if rx.recv_timeout(Duration::from_secs(10)).is_err() {
            tracing::warn!("the helpers' values are still being written");
        }
    }

    fn send(&self, f: impl FnOnce(&mut HelpersEngine, u64) + Send + 'static) {
        let id = self.id;
        let _ = self.inbox.send(Box::new(move |e| Box::pin(async move { f(e, id) })));
    }

    pub fn on_saving(&self, listener: SavingListener) {
        // A callback may synchronously open or read any store, including this one.
        let (tx, rx) = std::sync::mpsc::channel::<Option<NotKept>>();
        std::thread::spawn(move || {
            for failure in rx {
                listener(failure.as_ref());
            }
        });
        self.send(move |e, id| {
            if let Some(failure) = e.persist.failure() {
                let _ = tx.send(Some(failure.clone()));
            }
            e.instances.entry(id).or_default().listener = Some(tx);
        });
    }

    pub fn saved(&self, path: &str) -> Option<Value> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let path = path.to_owned();
        self.send(move |e, _| {
            let _ = tx.send(e.values.get(&path).cloned());
        });
        rx.recv().ok().flatten()
    }

    /// Acknowledge only after the write carrying this change succeeds.
    pub async fn keep(&self, path: &str, value: Value) -> WriteResult {
        let (tx, rx) = oneshot::channel();
        let path = path.to_owned();
        let _ = self.inbox.send(Box::new(move |e| {
            Box::pin(async move {
                let _ = tx.send(e.keep(&path, Some(value)).await);
            })
        }));
        rx.await.unwrap_or_else(|_| Err(NotKept::stopping(Path::new("."))))
    }

    /// Queue an autonomous change. Failed writes retry without rolling it back.
    pub fn save(&self, path: &str, value: Value) {
        let path = path.to_owned();
        self.send(move |e, _| {
            if e.values.get(&path) != Some(&value) {
                e.replace(&path, Some(value));
            }
        });
    }

    pub fn keep_only(&self, paths: &BTreeSet<String>) {
        let paths = paths.clone();
        self.send(move |e, _| {
            let before = e.values.len();
            e.values.retain(|path, _| paths.contains(path));
            if before != e.values.len() {
                e.persist.mark_dirty();
            }
        });
    }

    /// Move renamed helpers without replacing a value already at the destination.
    pub fn carry(&self, renamed: &[(String, String)]) {
        let renamed = renamed.to_vec();
        self.send(move |e, _| {
            for (from, to) in renamed {
                if !e.values.contains_key(&to) {
                    if let Some(value) = e.values.remove(&from) {
                        e.values.insert(to, value);
                        e.persist.mark_dirty();
                    }
                }
            }
        });
    }

    pub(crate) fn timer_deadline(&self, path: &str) -> Arc<tokio::sync::Notify> {
        let changed = Arc::new(tokio::sync::Notify::new());
        let (key, notify) = (path.to_owned(), changed.clone());
        self.send(move |e, id| {
            e.instances.entry(id).or_default().timers.insert(key, notify);
        });
        changed
    }

    pub(crate) fn graph(&self, graph: crate::proxy::DependencyGraph) {
        self.send(move |e, id| e.instances.entry(id).or_default().graph = graph);
    }

    pub(crate) fn helper<T: Send + 'static>(self: &Arc<Self>, path: &str, state: T) -> Arc<Helper<T>> {
        let key = path.to_owned();
        self.send(move |e, id| {
            e.instances.entry(id).or_default().helpers.insert(key, Box::new(state));
        });
        Arc::new(Helper { store: self.clone(), path: path.into(), kind: std::marker::PhantomData })
    }
}

/// A typed address, never a copy of the live state.
pub(crate) struct Helper<T> {
    store: Arc<HelperStore>,
    path: String,
    kind: std::marker::PhantomData<fn() -> T>,
}

fn stopped() -> SdkError {
    SdkError::handler("stopping", "The helpers are stopping")
}

impl<T: Send + 'static> Helper<T> {
    #[cfg(test)]
    pub(crate) async fn current(&self) -> T
    where
        T: Clone,
    {
        self.update(|v, _| Ok(v.clone())).await.unwrap()
    }

    pub(crate) async fn update<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut T, &mut Turn) -> SdkResult<R> + Send + 'static,
    ) -> SdkResult<R> {
        let (tx, rx) = oneshot::channel();
        let path = self.path.clone();
        self.store.send(move |e, id| {
            if tx.is_closed() {
                return;
            }
            let instance = e.instances.entry(id).or_default();
            if let Some(state) = instance.helpers.get_mut(&path).and_then(|s| s.downcast_mut()) {
                let mut turn = Turn { graph: &mut instance.graph, saved: e.values.get(&path), save: None };
                let answer = f(state, &mut turn);
                if let Some(value) = turn.save {
                    e.replace(&path, Some(value));
                    e.wake_timers(&path);
                }
                let _ = tx.send(answer);
            }
        });
        rx.await.map_err(|_| stopped())?
    }

    /// Compute once on a trial copy. A failed write publishes nothing; a failed
    /// publication restores the previous disk snapshot before the next command.
    /// Scalar steps recheck the file's latest value under their own configuration
    /// because another integration can still be draining during a restart.
    pub(crate) async fn change<R: Send + 'static>(
        &self,
        step: impl FnOnce(&mut T, Option<&Value>) -> SdkResult<(R, Option<Value>)> + Send + 'static,
        emit: impl FnOnce(&R) -> SdkResult<()> + Send + 'static,
    ) -> SdkResult<R>
    where
        T: Clone,
    {
        let (tx, rx) = oneshot::channel();
        let (id, path) = (self.store.id, self.path.clone());
        let _ = self.store.inbox.send(Box::new(move |e| {
            Box::pin(async move {
                if tx.is_closed() {
                    return;
                }
                let result = async {
                    let mut trial = e
                        .instances
                        .get(&id)
                        .and_then(|i| i.helpers.get(&path))
                        .and_then(|s| s.downcast_ref::<T>())
                        .ok_or_else(stopped)?
                        .clone();
                    let (answer, saved) = step(&mut trial, e.values.get(&path))?;
                    if let Some(value) = saved {
                        let before = e.values.get(&path).cloned();
                        e.keep(&path, Some(value)).await?;
                        if let Err(err) = emit(&answer) {
                            e.replace(&path, before);
                            let _ = e.flush().await;
                            return Err(err);
                        }
                        e.wake_timers(&path);
                    }
                    e.instances.entry(id).or_default().helpers.insert(path, Box::new(trial));
                    Ok(answer)
                }
                .await;
                let _ = tx.send(result);
            })
        }));
        rx.await.map_err(|_| stopped())?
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
pub(crate) async fn race<T, F>(
    count: usize,
    job: impl Fn(usize, std::sync::mpsc::SyncSender<T>) -> F,
) -> Vec<T>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (sent, seen) = std::sync::mpsc::sync_channel(count);
    let mut jobs = tokio::task::JoinSet::new();
    for n in 0..count {
        jobs.spawn(job(n, sent.clone()));
    }
    while let Some(result) = jobs.join_next().await {
        result.unwrap();
    }
    seen.try_iter().collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) struct Scratch(PathBuf);

    impl Scratch {
        pub(crate) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "wrath-helpers-store-{name}-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("scratch folder");
            Self(dir)
        }

        pub(crate) fn file(&self) -> PathBuf {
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

    #[tokio::test]
    async fn only_writing_can_queue_a_follow_up_snapshot() {
        let mut engine = HelpersEngine::default();
        engine.replace("a", Some(json!(1)));
        assert!(matches!(engine.persist, PersistState::MemoryOnly));
        let (writer, mut writes) = mpsc::channel(1);
        engine.persist = PersistState::Idle { writer, dirty: true };
        engine.start_write();
        let (_, reply) = writes.try_recv().unwrap();
        engine.replace("a", Some(json!(2)));
        engine.start_write();
        assert!(writes.try_recv().is_err());
        reply.send(Err(NotKept::stopping(Path::new(".")))).unwrap();
        engine.finish_write().await.unwrap_err();
        assert!(matches!(engine.persist, PersistState::Retry { dirty: true, .. }));
        engine.start_write();
        assert!(engine.persist.failure().is_some());
        let (values, reply) = writes.try_recv().unwrap();
        assert_eq!(values["a"], json!(2));
        reply.send(Ok(())).unwrap();
        engine.finish_write().await.unwrap();
        assert!(matches!(engine.persist, PersistState::Idle { dirty: false, .. }));
    }

    #[test]
    fn a_change_never_waits_for_the_disk_and_the_newest_value_lands() {
        let scratch = Scratch::new("background");
        let store = HelperStore::open(scratch.file());
        store.save("/helpers/porch-light", json!({ "on": false }));
        store.flush();
        // The disk is stuck: every change still returns at once and is held in memory.
        let (resume, pending) = oneshot::channel();
        store.send(move |e, _| {
            let PersistState::Idle { writer, .. } = &e.persist else { panic!("expected idle writer") };
            e.persist = PersistState::Writing {
                writer: writer.clone(), rx: pending, dirty_pending: false, previous_failure: None,
            };
        });
        for i in 0..99_u32 {
            store.save("/helpers/porch-light", json!({ "on": i.is_multiple_of(2) }));
        }
        assert_eq!(store.saved("/helpers/porch-light"), Some(json!({ "on": true })));
        assert_eq!(
            read_file(&scratch.file()).expect("readable")["/helpers/porch-light"],
            json!({ "on": false })
        );
        resume.send(Ok(())).unwrap();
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

    #[tokio::test]
    async fn overlapping_stores_cannot_overwrite_each_others_changes() {
        let scratch = Scratch::new("shared");
        let first = HelperStore::open(scratch.file());
        let second = HelperStore::open(scratch.file());
        let (a, b) = tokio::join!(first.keep("a", json!(1)), second.keep("b", json!(2)));
        a.unwrap();
        b.unwrap();
        assert_eq!(first.saved("b"), Some(json!(2)));
        assert_eq!(second.saved("a"), Some(json!(1)));
        drop(first);
        second.keep("b", json!(3)).await.unwrap();
        assert_eq!(
            read_file(&scratch.file()).unwrap(),
            BTreeMap::from([("a".into(), json!(1)), ("b".into(), json!(3))])
        );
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

    #[tokio::test]
    async fn failed_writes_do_not_publish_and_the_last_close_drains_the_writer() {
        let scratch = Scratch::new("drain");
        std::fs::create_dir(scratch.file()).unwrap();
        let store = Arc::new(HelperStore::open_retrying(scratch.file(), Duration::from_secs(3600)));
        let helper = store.helper("count", 0);
        let step = |n: &mut i32, _: Option<&Value>| {
            *n += 1;
            Ok((*n, Some(json!(*n))))
        };
        let (a, b) = tokio::join!(
            helper.change(step, |_| panic!("failed write published")),
            helper.change(step, |_| panic!("failed write published")),
        );
        for result in [a, b] {
            assert_eq!(result.unwrap_err().error_code(), NOT_KEPT_CODE);
        }
        assert_eq!(helper.current().await, 0);
        assert_eq!(store.saved("count"), None);
        std::fs::remove_dir(scratch.file()).unwrap();
        assert_eq!(helper.change(step, |_| Ok(())).await.unwrap(), 1);
        let sentinel = Arc::new(());
        let released = Arc::downgrade(&sentinel);
        drop(store.helper("sentinel", sentinel));
        drop(helper);
        store.save("final", json!(true));
        drop(store);
        assert_eq!(read_file(&scratch.file()).unwrap()["final"], true);
        assert!(released.upgrade().is_none());
    }

    #[tokio::test]
    async fn saving_callbacks_can_reopen_and_read_during_failure_and_recovery() {
        let scratch = Scratch::new("listeners");
        let file = scratch.file();
        std::fs::create_dir(&file).unwrap();
        let store = Arc::new(HelperStore::open_retrying(&file, Duration::from_secs(3600)));
        let weak = Arc::downgrade(&store);
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        store.on_saving(Arc::new(move |failure| {
            let value = weak.upgrade().unwrap().saved("count");
            let reopened = HelperStore::open(&file);
            tx.send((failure.is_some(), value, reopened.saved("count"))).unwrap();
        }));
        store.keep("count", json!(1)).await.unwrap_err();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), (true, None, None));
        std::fs::remove_dir(scratch.file()).unwrap();
        store.keep("count", json!(2)).await.unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), (false, Some(json!(2)), Some(json!(2))));
    }

    #[tokio::test]
    async fn proxy_receives_button_immediately_after_readiness_with_engine_busy() {
        use wrath_adapter_sdk::{AdapterApp, TestHarness, schemas::*};
        let store = Arc::new(HelperStore::in_memory());
        let proxy = crate::proxy::ProxyConfig::new("/helpers/key", "/device/key", ["button@1"]);
        let builder = AdapterApp::builder("helpers", "/helpers").unwrap().egress_none()
            .register_schemas([button_schema(), availability_schema(), crate::schemas::helper_proxy_repoint_schema()]);
        let app = crate::proxy::install(builder, &proxy.parse().unwrap(), &store).unwrap().build().unwrap();
        let harness = TestHarness::new();
        harness.register_thing("/device/key", vec![button()], vec![]).unwrap();
        let (release, gate) = oneshot::channel();
        store.inbox.send(Box::new(move |_| Box::pin(async move { let _ = gate.await; }))).unwrap();
        harness.mount_app(Arc::new(app)).await.unwrap();
        let id = harness.emit("/device/key", button(), json!({"action": "press"})).unwrap();
        release.send(()).unwrap();
        let event = harness.next_fact_matching("/helpers/key", button(), Duration::from_secs(2)).await.unwrap();
        assert_eq!(event.causality.caused_by, Some(id));
    }

    #[test]
    fn an_in_memory_store_keeps_values_while_it_lives() {
        let store = HelperStore::in_memory();
        store.save("/helpers/porch-light", json!({ "on": true }));
        assert_eq!(store.saved("/helpers/porch-light"), Some(json!({ "on": true })));
    }
}
