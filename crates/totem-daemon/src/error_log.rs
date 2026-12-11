//! Strictly local-only, secret-redacted `WARN` and `ERROR` log store.
//!
//! Entries are stored as newline-delimited JSON under `<data_dir>/logs/errors.jsonl`,
//! rotated to `<data_dir>/logs/errors.1.jsonl` once a write would exceed
//! `max_file_bytes` (default 2 MiB per file, at most 2 files = 4 MiB total).
//!
//! Nothing in this module performs network I/O or sends logs anywhere. Users can
//! inspect, export as plain text, clear, or disable local collection at runtime
//! through the authenticated hub admin API.
//!
//! # Setting precedence
//!
//! When `<data_dir>/logs/settings.json` exists and parses cleanly, its `enabled`
//! value takes precedence over the `[error_logs] enabled` value from `totem.toml`
//! so toggles made from the app or CLI survive restarts. When no persisted
//! `settings.json` exists yet, `[error_logs] enabled` (default `true`) is used.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use totem_adapter_diagnostics::redact::{
    contains_secret_like, is_sensitive_key, redact_text, REDACTED,
};
use totem_protocol::ErrorLogSettingsResponse as PersistedSettings;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;

use crate::config::{DaemonConfig, DEFAULT_ERROR_LOG_MAX_FILE_BYTES};
use crate::logging::RepeatFilter;

/// Folder name inside `<data_dir>` where local error logs and settings live.
pub const LOGS_DIR_NAME: &str = "logs";

/// Active JSONL log file inside `<data_dir>/logs/`.
pub const CURRENT_LOG_FILE: &str = "errors.jsonl";

/// Single rotated JSONL log file inside `<data_dir>/logs/`.
pub const ROTATED_LOG_FILE: &str = "errors.1.jsonl";

/// Persisted runtime toggle file inside `<data_dir>/logs/`.
pub const SETTINGS_FILE: &str = "settings.json";

/// Default maximum bytes per log file (2 MiB; 2 files = 4 MiB max total).
pub const DEFAULT_MAX_FILE_BYTES: usize = DEFAULT_ERROR_LOG_MAX_FILE_BYTES;

/// Default maximum entries returned by `GET /v1/admin/error-logs`.
pub const DEFAULT_READ_LIMIT: usize = 200;

/// Hard upper bound on entries returned in a single read/export call.
pub const MAX_READ_LIMIT: usize = 500;

/// Default window for suppressing identical rapid-fire events.
const DEFAULT_REPEAT_WINDOW: Duration = Duration::from_secs(5);

/// Maximum structured fields recorded per event to keep line size bounded.
const MAX_FIELDS_PER_EVENT: usize = 32;

thread_local! {
    static IN_ERROR_LOG_WRITE: Cell<bool> = const { Cell::new(false) };
}

struct ReentrancyGuard;

impl ReentrancyGuard {
    fn enter() -> Option<Self> {
        if IN_ERROR_LOG_WRITE.replace(true) {
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for ReentrancyGuard {
    fn drop(&mut self) {
        IN_ERROR_LOG_WRITE.set(false);
    }
}

/// Errors produced while reading, clearing, or persisting local error log settings.
#[derive(Debug, thiserror::Error)]
pub enum ErrorLogError {
    /// The writer stopped before completing the request.
    #[error("local error log writer stopped")]
    Stopped,
    /// A local filesystem operation failed.
    #[error("local error log I/O failed at {path}: {source}")]
    Io {
        /// File or directory path involved.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Serializing settings to JSON failed.
    #[error("failed to encode local error log settings: {0}")]
    Encode(#[from] serde_json::Error),
}

pub use totem_protocol::{ErrorLogEntry, ErrorLogsResponse as ErrorLogSnapshot};

type Reply<T> = oneshot::Sender<Result<T, ErrorLogError>>;

enum Command {
    Record(ErrorLogEntry, Instant, Duration),
    Read(usize, Reply<ErrorLogSnapshot>),
    SetEnabled(bool, Reply<bool>),
    Clear(Reply<()>),
    Flush(Reply<()>),
}

/// Single FIFO for lossy tracing events and reliable admin requests. The global
/// subscriber only holds a weak sender, so it cannot keep the writer alive.
#[derive(Debug)]
pub struct LocalErrorLogStore {
    logs_dir: PathBuf,
    enabled: watch::Receiver<bool>,
    repeat_window: Duration,
    worker: Option<(mpsc::Sender<Command>, std::thread::JoinHandle<()>)>,
}

impl Drop for LocalErrorLogStore {
    fn drop(&mut self) {
        // Also drain on startup failure, before the normal async flush is reached.
        if let Some((tx, worker)) = self.worker.take() {
            drop(tx);
            let _ = worker.join();
        }
    }
}

impl LocalErrorLogStore {
    /// Opens the store without creating files. A persisted toggle overrides the config.
    pub fn new(data_dir: &Path, config_default_enabled: bool, max_file_bytes: usize) -> Self {
        let actor = ErrorLogActor::open(data_dir, config_default_enabled, max_file_bytes);
        let logs_dir = actor.logs_dir.clone();
        let enabled = actor.enabled.subscribe();
        let (tx, rx) = mpsc::channel(1024);
        let worker = std::thread::spawn(move || actor.run(rx));
        Self {
            logs_dir,
            enabled,
            repeat_window: DEFAULT_REPEAT_WINDOW,
            worker: Some((tx, worker)),
        }
    }

    fn sender(&self) -> &mpsc::Sender<Command> {
        &self.worker.as_ref().expect("worker present until drop").0
    }

    async fn request<T>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T, ErrorLogError> {
        let (reply, result) = oneshot::channel();
        self.sender()
            .send(command(reply))
            .await
            .map_err(|_| ErrorLogError::Stopped)?;
        result.await.map_err(|_| ErrorLogError::Stopped)?
    }

    /// Builds a store from a loaded [`DaemonConfig`].
    pub fn from_config(config: &DaemonConfig) -> Self {
        let settings = config.error_logs_settings();
        Self::new(
            &config.daemon.data_dir,
            settings.enabled,
            settings.max_file_bytes,
        )
    }

    /// Overrides the identical-event repeat suppression window (useful in tests).
    #[must_use]
    pub fn with_repeat_window(mut self, window: Duration) -> Self {
        self.repeat_window = window;
        self
    }

    /// Returns the `<data_dir>/logs` directory path.
    pub fn logs_dir(&self) -> &Path {
        &self.logs_dir
    }

    /// Returns the active `<data_dir>/logs/errors.jsonl` file path.
    pub fn current_log_path(&self) -> PathBuf {
        self.logs_dir.join(CURRENT_LOG_FILE)
    }

    /// Returns the rotated `<data_dir>/logs/errors.1.jsonl` file path.
    pub fn rotated_log_path(&self) -> PathBuf {
        self.logs_dir.join(ROTATED_LOG_FILE)
    }

    /// Returns the persisted `<data_dir>/logs/settings.json` file path.
    pub fn settings_path(&self) -> PathBuf {
        self.logs_dir.join(SETTINGS_FILE)
    }

    /// Returns whether local error log collection is currently enabled.
    pub fn is_enabled(&self) -> bool {
        *self.enabled.borrow()
    }

    /// The subscriber stops collecting when the store is dropped.
    pub fn tracing_layer(&self) -> ErrorLogLayer {
        ErrorLogLayer {
            tx: self.sender().downgrade(),
            enabled: self.enabled.clone(),
            repeat_window: self.repeat_window,
        }
    }

    /// Persist the toggle before publishing it to tracing.
    pub async fn set_enabled(&self, enabled: bool) -> Result<bool, ErrorLogError> {
        self.request(|reply| Command::SetEnabled(enabled, reply))
            .await
    }

    /// Read the newest entries in chronological order after all earlier writes.
    pub async fn read_recent(&self, limit: usize) -> Result<ErrorLogSnapshot, ErrorLogError> {
        self.request(|reply| Command::Read(limit, reply)).await
    }

    /// Export a shareable plain-text snapshot.
    pub async fn export_text(&self, limit: usize) -> Result<String, ErrorLogError> {
        Ok(self.read_recent(limit).await?.text)
    }

    /// Remove both logs and forget repeat suppression, retaining settings.
    pub async fn clear(&self) -> Result<(), ErrorLogError> {
        self.request(Command::Clear).await
    }

    /// Wait for every previously accepted write to finish.
    pub async fn flush(&self) -> Result<(), ErrorLogError> {
        self.request(Command::Flush).await
    }
}

struct ErrorLogActor {
    logs_dir: PathBuf,
    max_file_bytes: usize,
    enabled: watch::Sender<bool>,
    repeats: RepeatFilter,
}

impl ErrorLogActor {
    fn open(data_dir: &Path, default_enabled: bool, max_file_bytes: usize) -> Self {
        let logs_dir = data_dir.join(LOGS_DIR_NAME);
        let initial = read_persisted_settings(&logs_dir.join(SETTINGS_FILE))
            .map_or(default_enabled, |settings| settings.enabled);
        Self {
            logs_dir,
            max_file_bytes: max_file_bytes.max(512),
            enabled: watch::Sender::new(initial),
            repeats: RepeatFilter::default(),
        }
    }

    fn run(mut self, mut rx: mpsc::Receiver<Command>) {
        // Never feed diagnostics from the writer back into its own queue.
        let _guard = ReentrancyGuard::enter();
        while let Some(command) = rx.blocking_recv() {
            match command {
                Command::Record(entry, at, window) => self.record_entry(entry, at, window),
                Command::Read(limit, reply) => {
                    let _ = reply.send(self.read_recent(limit));
                }
                Command::SetEnabled(enabled, reply) => {
                    let _ = reply.send(self.set_enabled(enabled));
                }
                Command::Clear(reply) => {
                    let _ = reply.send(self.clear());
                }
                // Each append flushes and closes its file before the next command.
                Command::Flush(reply) => {
                    let _ = reply.send(Ok(()));
                }
            }
        }
    }

    fn set_enabled(&self, enabled: bool) -> Result<bool, ErrorLogError> {
        ensure_private_logs_dir(&self.logs_dir)?;
        let path = self.logs_dir.join(SETTINGS_FILE);
        let mut bytes = serde_json::to_vec_pretty(&PersistedSettings { enabled })?;
        bytes.push(b'\n');
        crate::managed::write_private(&path, &bytes)
            .map_err(|source| ErrorLogError::Io { path, source })?;
        self.enabled.send_replace(enabled);
        Ok(enabled)
    }

    fn read_recent(&self, limit: usize) -> Result<ErrorLogSnapshot, ErrorLogError> {
        let effective_limit = limit.min(MAX_READ_LIMIT);
        let rotated_path = self.logs_dir.join(ROTATED_LOG_FILE);
        let current_path = self.logs_dir.join(CURRENT_LOG_FILE);
        let bytes = file_len_or_zero(&rotated_path).saturating_add(file_len_or_zero(&current_path));

        let mut total_entries = 0usize;
        let mut recent: VecDeque<ErrorLogEntry> = VecDeque::with_capacity(effective_limit);

        for file_path in [&rotated_path, &current_path] {
            read_jsonl_entries(file_path, effective_limit, &mut total_entries, &mut recent)?;
        }

        let mut snapshot = ErrorLogSnapshot {
            enabled: *self.enabled.borrow(),
            path: current_path.display().to_string(),
            bytes,
            total_entries,
            entries: recent.into_iter().collect(),
            text: String::new(),
        };
        snapshot.text = format_export_text(&snapshot, limit);
        Ok(snapshot)
    }

    fn clear(&mut self) -> Result<(), ErrorLogError> {
        for path in [CURRENT_LOG_FILE, ROTATED_LOG_FILE].map(|name| self.logs_dir.join(name)) {
            if let Err(err) = fs::remove_file(&path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(ErrorLogError::Io { path, source: err });
                }
            }
        }
        self.repeats = RepeatFilter::default();
        Ok(())
    }

    /// Appends one already-redacted entry if collection is enabled and not suppressed.
    fn record_entry(&mut self, entry: ErrorLogEntry, at: Instant, window: Duration) {
        // A disable may already have been queued when the layer sampled the flag.
        if !*self.enabled.borrow() {
            return;
        }
        let Some(json_line) = serialize_fail_closed(&entry) else {
            return;
        };

        let fingerprint = format!(
            "{}|{}|{}|{:?}",
            entry.level, entry.target, entry.message, entry.fields
        );
        if !self.repeats.admit(&fingerprint, at, window) {
            return;
        }

        if ensure_private_logs_dir(&self.logs_dir).is_err() {
            return;
        }

        let current_path = self.logs_dir.join(CURRENT_LOG_FILE);
        let rotated_path = self.logs_dir.join(ROTATED_LOG_FILE);
        let line_bytes = format!("{json_line}\n");
        let current_len = file_len_or_zero(&current_path);

        if current_len > 0
            && current_len.saturating_add(line_bytes.len() as u64) > self.max_file_bytes as u64
        {
            let _ = rotate_log_file(&current_path, &rotated_path);
        }

        let Ok(mut file) = open_private_append(&current_path) else {
            return;
        };
        let _ = file.write_all(line_bytes.as_bytes());
        let _ = file.flush();
    }
}

/// Formats a snapshot as a clean, shareable plain-text log export.
pub fn format_export_text(snapshot: &ErrorLogSnapshot, requested_limit: usize) -> String {
    let effective_limit = requested_limit.min(MAX_READ_LIMIT);
    let mut out = String::new();
    out.push_str("Totem Local Error Log Export\n");
    out.push_str("Local log export (never sent automatically)\n");
    out.push_str(&format!("Totem version: {}\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!(
        "Platform: {}/{}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    out.push_str(&format!(
        "Exported at: {}\n",
        Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
    ));
    out.push_str(&format!(
        "Entries: {} of {} (limit {})\n\n",
        snapshot.entries.len(),
        snapshot.total_entries,
        effective_limit
    ));

    if snapshot.entries.is_empty() {
        out.push_str("(no error or warning entries recorded)\n");
        return out;
    }

    for entry in &snapshot.entries {
        out.push_str(&entry.timestamp);
        out.push(' ');
        out.push_str(&entry.level);
        out.push_str(" [");
        out.push_str(&entry.target);
        out.push(']');
        if !entry.message.is_empty() {
            out.push(' ');
            out.push_str(&entry.message);
        }
        if !entry.fields.is_empty() {
            out.push_str(" (");
            for (index, (key, value)) in entry.fields.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                out.push_str(key);
                out.push('=');
                out.push_str(value);
            }
            out.push(')');
        }
        out.push('\n');
    }
    out
}

/// Tracing [`Layer`] that captures redacted `WARN` and `ERROR` events into a
/// [`LocalErrorLogStore`].
#[derive(Clone, Debug)]
pub struct ErrorLogLayer {
    tx: mpsc::WeakSender<Command>,
    enabled: watch::Receiver<bool>,
    repeat_window: Duration,
}

impl<S: Subscriber> Layer<S> for ErrorLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let level = *event.metadata().level();
        if !matches!(level, Level::ERROR | Level::WARN) {
            return;
        }
        if !*self.enabled.borrow() || self.tx.strong_count() == 0 {
            return;
        }
        let Some(_reentrancy) = ReentrancyGuard::enter() else {
            return;
        };

        let mut visitor = RedactingFieldVisitor::default();
        event.record(&mut visitor);

        let entry = ErrorLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            level: level.to_string(),
            target: redact_target(event.metadata().target()),
            message: redact_text(&visitor.message),
            fields: visitor.fields,
        };

        // Upgrade only after formatting: user Debug implementations may log or drop the store.
        if let Some(tx) = self.tx.upgrade() {
            let _ = tx.try_send(Command::Record(entry, Instant::now(), self.repeat_window));
        }
    }
}

#[derive(Default)]
struct RedactingFieldVisitor {
    message: String,
    fields: BTreeMap<String, String>,
}

impl RedactingFieldVisitor {
    fn record_value(&mut self, name: &str, raw: String) {
        if name == "message" {
            self.message = raw;
            return;
        }
        if self.fields.len() >= MAX_FIELDS_PER_EVENT && !self.fields.contains_key(name) {
            return;
        }
        let safe_key = redact_text(name);
        let safe_value = if is_sensitive_key(name) {
            REDACTED.to_string()
        } else {
            redact_text(&raw)
        };
        self.fields.insert(safe_key, safe_value);
    }
}

impl tracing::field::Visit for RedactingFieldVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.record_value(field.name(), value.to_owned());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.record_value(field.name(), format!("{value:?}"));
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.record_value(field.name(), value.to_string());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.record_value(field.name(), value.to_string());
    }

    fn record_i128(&mut self, field: &tracing::field::Field, value: i128) {
        self.record_value(field.name(), value.to_string());
    }

    fn record_u128(&mut self, field: &tracing::field::Field, value: u128) {
        self.record_value(field.name(), value.to_string());
    }

    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.record_value(field.name(), value.to_string());
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.record_value(field.name(), value.to_string());
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.record_value(field.name(), value.to_string());
    }
}

/// Redacts a tracing target through [`redact_text`].
///
/// Rust module paths use `::` separators (for example `totem_daemon::runtime`), which
/// `redact_text` would otherwise match as the IPv6 `::` shorthand. Only unambiguous Rust
/// module paths (every segment a non-empty identifier, at least one non-hex character so an
/// IPv6 address such as `fe80::abcd` or `::1` is never altered) have `::` normalised to
/// `.` before passing through `redact_text`.
fn redact_target(target: &str) -> String {
    if target.contains("::") && is_rust_module_target(target) {
        let dotted = target.replace("::", ".");
        redact_text(&dotted)
    } else {
        redact_text(target)
    }
}

fn is_rust_module_target(target: &str) -> bool {
    let mut has_non_hex = false;
    for segment in target.split("::") {
        if segment.is_empty() {
            return false;
        }
        let mut chars = segment.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        for ch in segment.chars() {
            if !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-') {
                return false;
            }
            if !ch.is_ascii_hexdigit() {
                has_non_hex = true;
            }
        }
    }
    has_non_hex
}

/// Fail-closed serialization: refuses to emit any JSON line that still matches
/// a secret-like pattern after redaction.
fn serialize_fail_closed(entry: &ErrorLogEntry) -> Option<String> {
    let serialized = serde_json::to_string(entry).ok()?;
    if !contains_secret_like(&serialized) {
        return Some(serialized);
    }
    let fallback = ErrorLogEntry {
        timestamp: entry.timestamp.clone(),
        level: entry.level.clone(),
        target: REDACTED.to_string(),
        message: REDACTED.to_string(),
        fields: BTreeMap::new(),
    };
    let fallback_line = serde_json::to_string(&fallback).ok()?;
    if contains_secret_like(&fallback_line) {
        return None;
    }
    Some(fallback_line)
}

fn read_persisted_settings(path: &Path) -> Option<PersistedSettings> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn file_len_or_zero(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |meta| meta.len())
}

fn read_jsonl_entries(
    path: &Path,
    effective_limit: usize,
    total_entries: &mut usize,
    recent: &mut VecDeque<ErrorLogEntry>,
) -> Result<(), ErrorLogError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(ErrorLogError::Io {
                path: path.to_path_buf(),
                source: err,
            });
        }
    };
    let reader = BufReader::new(file);
    for line_result in reader.lines() {
        let Ok(line) = line_result else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<ErrorLogEntry>(trimmed) else {
            continue;
        };
        *total_entries = total_entries.saturating_add(1);
        if effective_limit == 0 {
            continue;
        }
        if recent.len() == effective_limit {
            recent.pop_front();
        }
        recent.push_back(entry);
    }
    Ok(())
}

fn ensure_private_logs_dir(dir: &Path) -> Result<(), ErrorLogError> {
    fs::create_dir_all(dir).map_err(|source| ErrorLogError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
            ErrorLogError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
}

fn open_private_append(path: &Path) -> Result<File, ErrorLogError> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|source| ErrorLogError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn rotate_log_file(current: &Path, rotated: &Path) -> Result<(), ErrorLogError> {
    #[cfg(not(unix))]
    {
        let _ = fs::remove_file(rotated);
    }
    fs::rename(current, rotated).map_err(|source| ErrorLogError::Io {
        path: current.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn full_queue_drops_new_events_and_honors_a_pending_opt_out() {
        let scratch = tempfile::tempdir().expect("scratch");
        let actor = ErrorLogActor::open(scratch.path(), true, DEFAULT_MAX_FILE_BYTES);
        let (tx, rx) = mpsc::channel(4);
        let layer = ErrorLogLayer {
            tx: tx.downgrade(),
            enabled: actor.enabled.subscribe(),
            repeat_window: Duration::ZERO,
        };
        let (off, mut disabled) = oneshot::channel();
        let (read, mut snapshot) = oneshot::channel();
        // Hold the consumer until the queue is full. The layer still sees enabled.
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
            tracing::warn!("first");
            tx.try_send(Command::SetEnabled(false, off))
                .expect("toggle");
            tracing::warn!("stale");
            tx.try_send(Command::Read(10, read)).expect("read");
            assert_eq!(tx.capacity(), 0);
            tracing::warn!("overflow");
        });
        drop(tx);
        actor.run(rx);
        assert!(!disabled.try_recv().expect("reply").expect("persist"));
        let log = snapshot.try_recv().expect("reply").expect("snapshot");
        assert!(!log.enabled);
        assert_eq!(log.total_entries, 1);
        assert_eq!(log.entries[0].message, "first");
    }

    #[test]
    fn dropping_store_drains_queue_even_if_subscriber_outlives_it() {
        let scratch = tempfile::tempdir().expect("scratch");
        let store = LocalErrorLogStore::new(scratch.path(), true, 65_536);
        let path = store.current_log_path();
        let sub = tracing_subscriber::registry().with(store.tracing_layer());
        tracing::subscriber::with_default(sub, || {
            tracing::warn!("before shutdown");
            drop(store);
            tracing::error!("after shutdown");
        });
        let raw = fs::read_to_string(path).expect("drained log");
        assert!(raw.contains("before shutdown"));
        assert!(!raw.contains("after shutdown"));
    }

    #[tokio::test(start_paused = true)]
    async fn persisted_settings_override_config_default_across_restarts() {
        let scratch = tempfile::tempdir().expect("scratch");
        let store = LocalErrorLogStore::new(scratch.path(), true, DEFAULT_MAX_FILE_BYTES);
        assert!(store.is_enabled());

        store.set_enabled(false).await.expect("persist false");
        assert!(!store.is_enabled());

        let reloaded = LocalErrorLogStore::new(scratch.path(), true, DEFAULT_MAX_FILE_BYTES);
        assert!(!reloaded.is_enabled());

        reloaded.set_enabled(true).await.expect("persist true");
        let reloaded_again = LocalErrorLogStore::new(scratch.path(), false, DEFAULT_MAX_FILE_BYTES);
        assert!(reloaded_again.is_enabled());
    }

    #[tokio::test(start_paused = true)]
    async fn clear_resets_repeat_suppression_so_same_error_records_again() {
        let scratch = tempfile::tempdir().expect("scratch");
        let store = LocalErrorLogStore::new(scratch.path(), true, 65_536)
            .with_repeat_window(Duration::from_secs(60));
        let sub = tracing_subscriber::registry().with(store.tracing_layer());
        tracing::subscriber::with_default(sub, || {
            tracing::error!("repeating error");
            tracing::error!("repeating error");
        });
        assert_eq!(store.read_recent(10).await.expect("read").entries.len(), 1);

        store.clear().await.expect("clear");
        let sub = tracing_subscriber::registry().with(store.tracing_layer());
        tracing::subscriber::with_default(sub, || {
            tracing::error!("repeating error");
        });
        assert_eq!(store.read_recent(10).await.expect("read").entries.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn read_recent_caps_limit_safely_at_max_read_limit() {
        let scratch = tempfile::tempdir().expect("scratch");
        let store = LocalErrorLogStore::new(scratch.path(), true, 2 * 1024 * 1024);
        let sub = tracing_subscriber::registry().with(store.tracing_layer());
        tracing::subscriber::with_default(sub, || {
            for idx in 0..520u32 {
                tracing::warn!(seq = idx, "entry {idx}");
            }
        });
        let snapshot = store.read_recent(10_000).await.expect("read");
        assert_eq!(snapshot.total_entries, 520);
        assert_eq!(snapshot.entries.len(), MAX_READ_LIMIT);
        assert_eq!(snapshot.entries[0].message, "entry 20");
        assert_eq!(snapshot.entries[MAX_READ_LIMIT - 1].message, "entry 519");
    }

    #[test]
    fn redact_target_keeps_rust_module_paths_readable_while_scrubbing_secrets_and_ipv6() {
        assert_eq!(redact_target("totem_daemon::runtime"), "totem_daemon.runtime");
        assert_eq!(redact_target("2001:db8::1"), REDACTED);
        assert_eq!(redact_target("::1"), REDACTED);
        assert_eq!(redact_target("fe80::abcd"), REDACTED);
        assert_eq!(redact_target("hue_192.0.2.99"), "hue_[redacted]");
        let with_key = redact_target("totem_daemon::sk-test-EXAMPLE1234567890");
        assert!(!with_key.contains("EXAMPLE1234567890"), "{with_key}");
        assert!(with_key.contains(REDACTED), "{with_key}");
    }
}
