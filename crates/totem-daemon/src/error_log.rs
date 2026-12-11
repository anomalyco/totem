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
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use totem_adapter_diagnostics::redact::{
    contains_secret_like, is_sensitive_key, redact_text, REDACTED,
};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;
use uuid::Uuid;

use crate::config::{DaemonConfig, DEFAULT_ERROR_LOG_MAX_FILE_BYTES};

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

/// Maximum distinct event fingerprints tracked for repeat suppression.
const REPEAT_MEMORY: usize = 512;

/// Maximum structured fields recorded per event to keep line size bounded.
const MAX_FIELDS_PER_EVENT: usize = 32;

thread_local! {
    static IN_ERROR_LOG_WRITE: Cell<bool> = const { Cell::new(false) };
}

struct ReentrancyGuard;

impl ReentrancyGuard {
    fn enter() -> Option<Self> {
        IN_ERROR_LOG_WRITE.with(|flag| {
            if flag.get() {
                None
            } else {
                flag.set(true);
                Some(Self)
            }
        })
    }
}

impl Drop for ReentrancyGuard {
    fn drop(&mut self) {
        IN_ERROR_LOG_WRITE.with(|flag| flag.set(false));
    }
}

/// Errors produced while reading, clearing, or persisting local error log settings.
#[derive(Debug, thiserror::Error)]
pub enum ErrorLogError {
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

/// One redacted `WARN` or `ERROR` entry stored in `errors.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorLogEntry {
    /// UTC timestamp in RFC 3339 format (millisecond precision, `Z` suffix).
    pub timestamp: String,
    /// Severity level (`"WARN"` or `"ERROR"`).
    pub level: String,
    /// Redacted tracing target.
    pub target: String,
    /// Redacted event message.
    pub message: String,
    /// Redacted structured fields (excluding `message`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

/// Snapshot returned by [`LocalErrorLogStore::read_recent`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorLogSnapshot {
    /// Whether local error log collection is currently enabled.
    pub enabled: bool,
    /// Local path of the active `errors.jsonl` file.
    pub path: String,
    /// Combined size in bytes of `errors.jsonl` and `errors.1.jsonl`.
    pub bytes: u64,
    /// Total valid entries across `errors.1.jsonl` and `errors.jsonl`.
    pub total_entries: usize,
    /// Recent entries in oldest-to-newest order, capped by `limit`.
    pub entries: Vec<ErrorLogEntry>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
struct PersistedSettings {
    enabled: bool,
}

#[derive(Debug, Default)]
struct RepeatState {
    seen: HashMap<String, Instant>,
}

impl RepeatState {
    fn admit(&mut self, fingerprint: &str, now: Instant, window: Duration) -> bool {
        if window.is_zero() {
            return true;
        }
        if let Some(last) = self.seen.get(fingerprint) {
            if now.saturating_duration_since(*last) < window {
                return false;
            }
        }
        if self.seen.len() >= REPEAT_MEMORY {
            self.seen
                .retain(|_, last| now.saturating_duration_since(*last) < window);
            if self.seen.len() >= REPEAT_MEMORY {
                self.seen.clear();
            }
        }
        self.seen.insert(fingerprint.to_string(), now);
        true
    }

    fn clear(&mut self) {
        self.seen.clear();
    }
}

/// Strictly local, redacted `WARN`/`ERROR` log store with live enable toggle and 2-file rotation.
pub struct LocalErrorLogStore {
    logs_dir: PathBuf,
    max_file_bytes: usize,
    enabled: Arc<AtomicBool>,
    repeat_window: Duration,
    state: Mutex<RepeatState>,
}

impl fmt::Debug for LocalErrorLogStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalErrorLogStore")
            .field("logs_dir", &self.logs_dir)
            .field("max_file_bytes", &self.max_file_bytes)
            .field("enabled", &self.is_enabled())
            .finish()
    }
}

impl LocalErrorLogStore {
    /// Creates a store rooted at `<data_dir>/logs`.
    ///
    /// Does not create directories or files on disk. If `<data_dir>/logs/settings.json`
    /// already exists and parses cleanly, its `enabled` value overrides
    /// `config_default_enabled`; otherwise `config_default_enabled` is used.
    pub fn new(data_dir: &Path, config_default_enabled: bool, max_file_bytes: usize) -> Self {
        let logs_dir = data_dir.join(LOGS_DIR_NAME);
        let initial_enabled = read_persisted_settings(&logs_dir.join(SETTINGS_FILE))
            .map_or(config_default_enabled, |persisted| persisted.enabled);
        Self {
            logs_dir,
            max_file_bytes: max_file_bytes.max(512),
            enabled: Arc::new(AtomicBool::new(initial_enabled)),
            repeat_window: DEFAULT_REPEAT_WINDOW,
            state: Mutex::new(RepeatState::default()),
        }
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
        self.enabled.load(Ordering::Acquire)
    }

    /// Returns the shared live toggle flag.
    pub fn enabled_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.enabled)
    }

    /// Returns a [`tracing_subscriber::Layer`] wired to this store.
    pub fn tracing_layer(self: &Arc<Self>) -> ErrorLogLayer {
        ErrorLogLayer {
            store: Arc::clone(self),
        }
    }

    /// Persists `enabled` atomically to `<data_dir>/logs/settings.json` (mode `0600` on Unix)
    /// and updates the live toggle flag immediately.
    pub fn set_enabled(&self, enabled: bool) -> Result<bool, ErrorLogError> {
        let _guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure_private_logs_dir(&self.logs_dir)?;
        let path = self.settings_path();
        let bytes = serde_json::to_vec_pretty(&PersistedSettings { enabled })?;
        write_private_atomic(&path, &bytes)?;
        self.enabled.store(enabled, Ordering::SeqCst);
        Ok(enabled)
    }

    /// Reads up to `limit` most recent entries (capped at [`MAX_READ_LIMIT`]) in
    /// oldest-to-newest order across `errors.1.jsonl` and `errors.jsonl`.
    pub fn read_recent(&self, limit: usize) -> Result<ErrorLogSnapshot, ErrorLogError> {
        let effective_limit = limit.min(MAX_READ_LIMIT);
        let _guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let rotated_path = self.rotated_log_path();
        let current_path = self.current_log_path();
        let bytes = file_len_or_zero(&rotated_path).saturating_add(file_len_or_zero(&current_path));

        let mut total_entries = 0usize;
        let mut recent: VecDeque<ErrorLogEntry> = VecDeque::with_capacity(effective_limit);

        for file_path in [&rotated_path, &current_path] {
            read_jsonl_entries(file_path, effective_limit, &mut total_entries, &mut recent)?;
        }

        Ok(ErrorLogSnapshot {
            enabled: self.is_enabled(),
            path: current_path.display().to_string(),
            bytes,
            total_entries,
            entries: recent.into_iter().collect(),
        })
    }

    /// Formats up to `limit` recent entries as clean shareable plain text.
    pub fn export_text(&self, limit: usize) -> Result<String, ErrorLogError> {
        let snapshot = self.read_recent(limit)?;
        Ok(format_export_text(&snapshot, limit))
    }

    /// Removes `errors.jsonl` and `errors.1.jsonl` safely without removing `settings.json`.
    pub fn clear(&self) -> Result<(), ErrorLogError> {
        let mut repeat = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for path in [self.current_log_path(), self.rotated_log_path()] {
            if let Err(err) = fs::remove_file(&path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(ErrorLogError::Io { path, source: err });
                }
            }
        }
        repeat.clear();
        Ok(())
    }

    /// Appends one already-redacted entry if collection is enabled and not suppressed.
    fn record_entry(&self, entry: ErrorLogEntry) {
        if !self.is_enabled() {
            return;
        }
        let Some(json_line) = serialize_fail_closed(&entry) else {
            return;
        };

        let fingerprint = format!(
            "{}|{}|{}|{:?}",
            entry.level, entry.target, entry.message, entry.fields
        );
        let mut repeat = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Re-check under the lock so a concurrent toggle-off cannot race a write.
        if !self.is_enabled() {
            return;
        }
        if !repeat.admit(&fingerprint, Instant::now(), self.repeat_window) {
            return;
        }

        if ensure_private_logs_dir(&self.logs_dir).is_err() {
            return;
        }

        let current_path = self.current_log_path();
        let rotated_path = self.rotated_log_path();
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
    store: Arc<LocalErrorLogStore>,
}

impl ErrorLogLayer {
    /// Creates a new layer backed by `store`.
    pub fn new(store: Arc<LocalErrorLogStore>) -> Self {
        Self { store }
    }
}

impl<S: Subscriber> Layer<S> for ErrorLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let level = *event.metadata().level();
        if !matches!(level, Level::ERROR | Level::WARN) {
            return;
        }
        if !self.store.is_enabled() {
            return;
        }
        let Some(_reentrancy) = ReentrancyGuard::enter() else {
            return;
        };

        let mut visitor = RedactingFieldVisitor::default();
        event.record(&mut visitor);

        let entry = ErrorLogEntry {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            level: match level {
                Level::ERROR => "ERROR".to_string(),
                _ => "WARN".to_string(),
            },
            target: redact_target(event.metadata().target()),
            message: redact_text(&visitor.message),
            fields: visitor.fields,
        };

        self.store.record_entry(entry);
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

fn write_private_atomic(path: &Path, contents: &[u8]) -> Result<(), ErrorLogError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(SETTINGS_FILE);
    let temp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::now_v7()));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut temp_file = options.open(&temp_path).map_err(|source| ErrorLogError::Io {
        path: temp_path.clone(),
        source,
    })?;
    let write_res = temp_file
        .write_all(contents)
        .and_then(|()| temp_file.write_all(b"\n"))
        .and_then(|()| temp_file.sync_all());
    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(ErrorLogError::Io {
            path: temp_path,
            source,
        });
    }
    drop(temp_file);

    #[cfg(not(unix))]
    {
        let _ = fs::remove_file(path);
    }
    if let Err(source) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(ErrorLogError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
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

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "totem-error-log-unit-{tag}-{}",
                Uuid::now_v7()
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn persisted_settings_override_config_default_across_restarts() {
        let scratch = Scratch::new("persist");
        let store = LocalErrorLogStore::new(&scratch.0, true, DEFAULT_MAX_FILE_BYTES);
        assert!(store.is_enabled());

        store.set_enabled(false).expect("persist false");
        assert!(!store.is_enabled());

        let reloaded = LocalErrorLogStore::new(&scratch.0, true, DEFAULT_MAX_FILE_BYTES);
        assert!(!reloaded.is_enabled());

        reloaded.set_enabled(true).expect("persist true");
        let reloaded_again = LocalErrorLogStore::new(&scratch.0, false, DEFAULT_MAX_FILE_BYTES);
        assert!(reloaded_again.is_enabled());
    }

    #[test]
    fn clear_resets_repeat_suppression_so_same_error_records_again() {
        let scratch = Scratch::new("clear-repeat");
        let store = Arc::new(
            LocalErrorLogStore::new(&scratch.0, true, 65_536)
                .with_repeat_window(Duration::from_secs(60)),
        );
        let sub = tracing_subscriber::registry().with(store.tracing_layer());
        tracing::subscriber::with_default(sub, || {
            tracing::error!("repeating error");
            tracing::error!("repeating error");
        });
        assert_eq!(store.read_recent(10).expect("read").entries.len(), 1);

        store.clear().expect("clear");
        let sub = tracing_subscriber::registry().with(store.tracing_layer());
        tracing::subscriber::with_default(sub, || {
            tracing::error!("repeating error");
        });
        assert_eq!(store.read_recent(10).expect("read").entries.len(), 1);
    }

    #[test]
    fn read_recent_caps_limit_safely_at_max_read_limit() {
        let scratch = Scratch::new("limit");
        let store = Arc::new(LocalErrorLogStore::new(&scratch.0, true, 2 * 1024 * 1024));
        let sub = tracing_subscriber::registry().with(store.tracing_layer());
        tracing::subscriber::with_default(sub, || {
            for idx in 0..520u32 {
                tracing::warn!(seq = idx, "entry {idx}");
            }
        });
        let snapshot = store.read_recent(10_000).expect("read");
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
        let with_key = redact_target("totem_daemon::sk-AbCdEf1234567890Secret");
        assert!(!with_key.contains("AbCdEf1234567890Secret"), "{with_key}");
        assert!(with_key.contains(REDACTED), "{with_key}");
    }
}