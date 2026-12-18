//! Rolling-retention SQLite storage backend for [`crate::RecorderAdapter`].
//!
//! Supports both in-memory SQLite (`:memory:`) and durable file-backed SQLite
//! configured with `PRAGMA journal_mode = WAL`, `PRAGMA secure_delete = ON`,
//! and restrictive `0600` file permissions on Unix.
//!
//! Retention purges (`max_age` and `max_events`) strictly use the recorder-stamped
//! `recorded_at_ns` column — ignoring emitter-supplied `event.timestamp`.
//!
//! On top of raw event history the store maintains three long-term statistics
//! rollup tables aligned to exact UTC bucket boundaries:
//!
//! | Table | Bucket | Retention |
//! | --- | --- | --- |
//! | `statistics_short_term` | 5 minutes | optional `short_term_max_age_ms` |
//! | `statistics_hourly` | 1 hour | optional `hourly_max_age_ms` |
//! | `statistics_daily` | 1 day | optional `daily_max_age_ms` |
//!
//! Rollups are updated transactionally with the raw event insert and only when the
//! `INSERT OR IGNORE` actually stored a new row, so re-recording an `event_id` never
//! double-counts a sample.
//!
//! # Bounded growth (H5, M1, M2, M3, M4)
//!
//! - Rollup buckets are keyed by `(thing_id, path, schema_name, metric_key, bucket_start_ns)`
//!   so renaming a Thing between a private and a public Path never mixes the buckets (M4).
//! - Every rollup row carries the recorder-stamped `recorded_at_ns`, and expiry is evaluated
//!   against it rather than any emitter-supplied timestamp (M3).
//! - Brand-new `(thing_id, path, schema_name, metric_key)` series are admitted through
//!   `statistics_series` under [`MAX_SERIES_PER_THING`] and [`MAX_TOTAL_SERIES`]; once either
//!   cap is reached existing series keep updating while unseen keys are dropped and counted in
//!   [`RecorderStore::series_dropped`], so a dynamic-key flood cannot grow SQLite without
//!   bound (H5).
//! - A Fact whose `event.timestamp` falls outside the configured
//!   [`RetentionPolicy::rollup_max_backfill_ms`] / [`RetentionPolicy::rollup_max_future_skew_ms`]
//!   window is still recorded as a raw event but never touches the rollups, so forged
//!   year-1600 or year-2099 timestamps can neither poison nor bloat them (H5, M2, L1).
//! - Post-filtered scans stop after [`MAX_SCAN_ROWS`] rows and report `truncated` (M1).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::types::Value as SqlValue;
use rusqlite::OptionalExtension;
use rusqlite::{params_from_iter, Connection, Row};
use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::wrath_core::{
    CoreError, Event, EventKind, GrantTarget, Path, PathGlob, SchemaName, SchemaPattern, ThingId,
};

/// Default maximum buckets returned by a single statistics query when `limit` is omitted.
pub const DEFAULT_QUERY_LIMIT: usize = 1_000;

/// Hard upper bound on buckets returned in a single statistics query response.
pub const MAX_QUERY_LIMIT: usize = 10_000;

/// Bucket width of `statistics_short_term` (5 minutes).
pub const SHORT_TERM_BUCKET_SECONDS: i64 = 300;

/// Bucket width of `statistics_hourly` (1 hour).
pub const HOURLY_BUCKET_SECONDS: i64 = 3_600;

/// Bucket width of `statistics_daily` (1 day).
pub const DAILY_BUCKET_SECONDS: i64 = 86_400;

/// Hard cap on numeric metrics extracted from a single Event payload.
pub const MAX_METRICS_PER_EVENT: usize = 64;

/// Hard cap on the byte length of an extracted metric key.
pub const MAX_METRIC_KEY_LEN: usize = 128;

/// Largest magnitude accepted for a single metric sample before rollup.
///
/// Samples above this bound are ignored so an attacker-supplied `1.7e308` can never
/// saturate the accumulated `sum` to `inf` (which would serialize as JSON `null`).
pub const MAX_METRIC_MAGNITUDE: f64 = 1e150;

/// Maximum number of distinct `(thing_id, path, schema_name, metric_key)` series a single
/// Thing may create across all rollup resolutions.
pub const MAX_SERIES_PER_THING: usize = 64;

/// Maximum number of distinct `(thing_id, path, schema_name, metric_key)` series across the
/// whole store, regardless of Thing count.
pub const MAX_TOTAL_SERIES: usize = 4_096;

/// Maximum rows a post-filtered query scans before reporting `truncated`.
///
/// Pushes an explicit `LIMIT` into the SQL scan so an authorized-but-broad query can never
/// walk an unbounded table.
pub const MAX_SCAN_ROWS: usize = 50_000;

const NANOS_PER_SECOND: i64 = 1_000_000_000;

/// Column list shared by every statistics rollup table read.
const STAT_COLUMNS: &str = "thing_id, path, schema_name, metric_key, bucket_start_ns, \
     sample_count, \"sum\", \"min\", \"max\", mean, tainted_by_external, llm_derived, cumulative";

/// Storage location for [`RecorderStore`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RecorderStorage {
    /// Ephemeral in-memory SQLite database (no files on disk).
    #[default]
    InMemory,
    /// Durable SQLite file configured in WAL mode with `0600` permissions on Unix.
    SqliteFile(PathBuf),
}

/// Rolling retention policy enforced by [`RecorderStore`].
///
/// `max_age_ms` and `max_events` apply strictly to raw event history. The hourly and
/// daily rollups are never purged unless `hourly_max_age_ms` / `daily_max_age_ms` are
/// configured; the 5-minute rollup can expire when `short_term_max_age_ms` is configured.
///
/// Rollup expiry and raw-event expiry are both evaluated against the recorder-stamped
/// `recorded_at_ns`, never an emitter-supplied `event.timestamp` (M3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Optional maximum age of retained events in milliseconds (evaluated against `recorded_at_ns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_ms: Option<u64>,
    /// Optional maximum number of retained events (ordered by `recorded_at_ns`, `seq`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events: Option<usize>,
    /// Interval between background retention sweeps in milliseconds.
    #[serde(default = "default_purge_interval_ms")]
    pub purge_interval_ms: u64,
    /// Optional maximum age of `statistics_short_term` buckets in milliseconds,
    /// evaluated against each bucket's recorder-stamped `recorded_at_ns`.
    ///
    /// `None` (the default) keeps short-term buckets forever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_term_max_age_ms: Option<u64>,
    /// Optional maximum age of `statistics_hourly` buckets in milliseconds, evaluated
    /// against `recorded_at_ns`. `None` (the default) keeps them forever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly_max_age_ms: Option<u64>,
    /// Optional maximum age of `statistics_daily` buckets in milliseconds, evaluated
    /// against `recorded_at_ns`. `None` (the default) keeps them forever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_max_age_ms: Option<u64>,
    /// How far into the past an emitter `event.timestamp` may be and still be rolled up.
    ///
    /// A Fact outside this window is still stored as a raw event but skips the rollup
    /// tables, so a forged year-1600 timestamp can never poison or bloat them.
    /// `None` disables the lower bound.
    #[serde(default = "default_rollup_max_backfill_ms")]
    pub rollup_max_backfill_ms: Option<u64>,
    /// How far into the future an emitter `event.timestamp` may be and still be rolled up.
    ///
    /// `None` disables the upper bound.
    #[serde(default = "default_rollup_max_future_skew_ms")]
    pub rollup_max_future_skew_ms: Option<u64>,
}

fn default_purge_interval_ms() -> u64 {
    5_000
}

fn default_rollup_max_backfill_ms() -> Option<u64> {
    Some(365 * 24 * 60 * 60 * 1_000)
}

fn default_rollup_max_future_skew_ms() -> Option<u64> {
    Some(24 * 60 * 60 * 1_000)
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_ms: Some(7 * 24 * 60 * 60 * 1_000),
            max_events: Some(100_000),
            purge_interval_ms: default_purge_interval_ms(),
            short_term_max_age_ms: None,
            hourly_max_age_ms: None,
            daily_max_age_ms: None,
            rollup_max_backfill_ms: default_rollup_max_backfill_ms(),
            rollup_max_future_skew_ms: default_rollup_max_future_skew_ms(),
        }
    }
}

impl RetentionPolicy {
    pub fn with_max_age(mut self, max_age: Option<Duration>) -> Self {
        self.max_age_ms = max_age.map(duration_millis);
        self
    }

    pub fn with_max_events(mut self, max_events: Option<usize>) -> Self {
        self.max_events = max_events;
        self
    }

    pub fn with_purge_interval(mut self, interval: Duration) -> Self {
        self.purge_interval_ms = duration_millis(interval).max(1);
        self
    }

    /// Sets (or clears) the maximum age of 5-minute statistics buckets.
    pub fn with_short_term_max_age(mut self, max_age: Option<Duration>) -> Self {
        self.short_term_max_age_ms = max_age.map(duration_millis);
        self
    }

    /// Sets (or clears) the maximum age of hourly statistics buckets.
    pub fn with_hourly_max_age(mut self, max_age: Option<Duration>) -> Self {
        self.hourly_max_age_ms = max_age.map(duration_millis);
        self
    }

    /// Sets (or clears) the maximum age of daily statistics buckets.
    pub fn with_daily_max_age(mut self, max_age: Option<Duration>) -> Self {
        self.daily_max_age_ms = max_age.map(duration_millis);
        self
    }

    /// Sets the accepted `event.timestamp` window for rollups relative to recorder-local `now`.
    ///
    /// `max_backfill = None` disables the lower bound and `max_future_skew = None` disables
    /// the upper bound. Out-of-window Facts are still stored as raw events.
    pub fn with_rollup_window(
        mut self,
        max_backfill: Option<Duration>,
        max_future_skew: Option<Duration>,
    ) -> Self {
        self.rollup_max_backfill_ms = max_backfill.map(duration_millis);
        self.rollup_max_future_skew_ms = max_future_skew.map(duration_millis);
        self
    }

    pub fn max_age(&self) -> Option<Duration> {
        self.max_age_ms.map(Duration::from_millis)
    }

    pub fn purge_interval(&self) -> Duration {
        Duration::from_millis(self.purge_interval_ms.max(1))
    }

    /// Returns the configured maximum age of 5-minute statistics buckets.
    pub fn short_term_max_age(&self) -> Option<Duration> {
        self.short_term_max_age_ms.map(Duration::from_millis)
    }

    /// Returns the configured maximum age of hourly statistics buckets.
    pub fn hourly_max_age(&self) -> Option<Duration> {
        self.hourly_max_age_ms.map(Duration::from_millis)
    }

    /// Returns the configured maximum age of daily statistics buckets.
    pub fn daily_max_age(&self) -> Option<Duration> {
        self.daily_max_age_ms.map(Duration::from_millis)
    }

    /// Returns the configured rollup backfill window.
    pub fn rollup_max_backfill(&self) -> Option<Duration> {
        self.rollup_max_backfill_ms.map(Duration::from_millis)
    }

    /// Returns the configured rollup future-skew window.
    pub fn rollup_max_future_skew(&self) -> Option<Duration> {
        self.rollup_max_future_skew_ms.map(Duration::from_millis)
    }

    /// Returns `true` when an emitter timestamp `ts_ns` may update the rollup tables at `now`.
    ///
    /// Both bounds are computed with [`DateTime::checked_sub_signed`] /
    /// [`DateTime::checked_add_signed`], so an extreme configured duration can never panic;
    /// an overflowing bound simply counts as unbounded on that side.
    pub fn rollup_accepts(&self, ts_ns: i64, now: DateTime<Utc>) -> bool {
        if let Some(backfill) = self.rollup_max_backfill() {
            let lower = now
                .checked_sub_signed(age_to_chrono(backfill))
                .map(timestamp_to_ns)
                .unwrap_or(i64::MIN);
            if ts_ns < lower {
                return false;
            }
        }
        if let Some(skew) = self.rollup_max_future_skew() {
            let upper = now
                .checked_add_signed(age_to_chrono(skew))
                .map(timestamp_to_ns)
                .unwrap_or(i64::MAX);
            if ts_ns > upper {
                return false;
            }
        }
        true
    }
}

fn duration_millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Ordering direction for query results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryOrder {
    /// Chronological order (oldest first).
    #[default]
    Asc,
    /// Reverse chronological order (newest first).
    Desc,
}

/// Rollup resolution selected by a statistics query.
///
/// Defaults to [`StatsResolution::Hourly`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatsResolution {
    /// 5-minute UTC buckets, stored in `statistics_short_term`.
    ShortTerm,
    /// 1-hour UTC buckets, stored in `statistics_hourly`, kept forever.
    #[default]
    Hourly,
    /// 1-day UTC buckets, stored in `statistics_daily`, kept forever.
    Daily,
}

impl StatsResolution {
    /// Every resolution, shortest bucket first.
    pub const ALL: [StatsResolution; 3] = [
        StatsResolution::ShortTerm,
        StatsResolution::Hourly,
        StatsResolution::Daily,
    ];

    /// Bucket width in whole seconds.
    pub fn bucket_seconds(self) -> i64 {
        match self {
            StatsResolution::ShortTerm => SHORT_TERM_BUCKET_SECONDS,
            StatsResolution::Hourly => HOURLY_BUCKET_SECONDS,
            StatsResolution::Daily => DAILY_BUCKET_SECONDS,
        }
    }

    /// Bucket width in nanoseconds.
    pub fn bucket_ns(self) -> i64 {
        self.bucket_seconds() * NANOS_PER_SECOND
    }

    /// Name of the SQLite rollup table backing this resolution.
    pub fn table_name(self) -> &'static str {
        match self {
            StatsResolution::ShortTerm => "statistics_short_term",
            StatsResolution::Hourly => "statistics_hourly",
            StatsResolution::Daily => "statistics_daily",
        }
    }

    /// Bucket width as a `chrono` duration.
    pub fn bucket_duration(self) -> chrono::Duration {
        chrono::Duration::seconds(self.bucket_seconds())
    }

    /// Aligns `ts_ns` down to the bucket boundary of this resolution, returning `None` when
    /// the alignment itself would overflow `i64` (L1: pre-1677 timestamps such as
    /// `DateTime::from_timestamp(-11_600_000_000, 0)` saturate to `i64::MIN`).
    ///
    /// Uses checked multiplication plus Euclidean floor division so negative (pre-epoch)
    /// timestamps align correctly and can never panic or wrap.
    pub fn align_bucket_ns(self, ts_ns: i64) -> Option<i64> {
        let bucket_ns = self.bucket_seconds().checked_mul(NANOS_PER_SECOND)?;
        if bucket_ns == 0 {
            return None;
        }
        ts_ns.div_euclid(bucket_ns).checked_mul(bucket_ns)
    }
}

/// Filter parameters for `recorder.query.request@1`.
///
/// Uses `deny_unknown_fields` so typos or malformed payloads are explicitly rejected
/// rather than silently degrading into an unfiltered history dump.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecorderQueryRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thing_id: Option<ThingId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Path>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_glob: Option<PathGlob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<SchemaName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_pattern: Option<SchemaPattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<DateTime<Utc>>,
    #[serde(default)]
    pub order: QueryOrder,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Filter parameters for `recorder.stats.query.request@1`.
///
/// Uses `deny_unknown_fields` so a malformed payload is rejected instead of silently
/// falling back to an unfiltered statistics dump.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecorderStatsQueryRequest {
    /// Rollup table to query; defaults to hourly buckets.
    #[serde(default)]
    pub resolution: StatsResolution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thing_id: Option<ThingId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Path>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_glob: Option<PathGlob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<SchemaName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_pattern: Option<SchemaPattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<DateTime<Utc>>,
    #[serde(default)]
    pub order: QueryOrder,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One aggregated statistics bucket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatBucket {
    pub thing_id: ThingId,
    pub path: Path,
    pub schema: SchemaName,
    pub metric_key: String,
    /// Inclusive UTC bucket start boundary.
    pub bucket_start: DateTime<Utc>,
    /// Exclusive UTC bucket end boundary (`bucket_start + resolution`).
    pub bucket_end: DateTime<Utc>,
    pub count: u64,
    pub sum: f64,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    /// Local projection metadata, not part of recorder.stats.query.response@1.
    #[serde(skip)]
    pub is_counter: bool,
}

/// Response payload for `recorder.stats.query.response@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecorderStatsQueryResponse {
    pub ok: bool,
    pub resolution: StatsResolution,
    pub buckets: Vec<StatBucket>,
    pub total_matched: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RecorderStatsQueryResponse {
    /// Builds a failure response that leaks no bucket data.
    pub fn error(resolution: StatsResolution, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            resolution,
            buckets: Vec::new(),
            total_matched: 0,
            truncated: false,
            error: Some(message.into()),
        }
    }
}

/// Scope filter applied to restrict a principal's query visibility.
///
/// A scope is either **unrestricted** (built with [`QueryScope::unrestricted`]) or
/// **restricted** (built with [`QueryScope::restricted`]). Restricted scopes are
/// fail-closed: an empty `allowed_targets` **or** an empty `allowed_schemas` list matches
/// nothing at all, so `RecorderQueryPolicy::scoped(p, vec![], vec![])` can never leak the
/// whole store. [`Default`] is the fail-closed restricted scope.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryScope {
    /// Targets a restricted scope may read; ignored when unrestricted.
    pub allowed_targets: Vec<GrantTarget>,
    /// Schemas a restricted scope may read; ignored when unrestricted.
    pub allowed_schemas: Vec<SchemaPattern>,
    unrestricted: bool,
}

impl QueryScope {
    /// Builds a scope that may read every stored row.
    pub fn unrestricted() -> Self {
        Self {
            allowed_targets: Vec::new(),
            allowed_schemas: Vec::new(),
            unrestricted: true,
        }
    }

    /// Builds a fail-closed restricted scope.
    ///
    /// Rows must match one of `allowed_targets` **and** one of `allowed_schemas`; either
    /// list being empty denies every row.
    pub fn restricted(
        allowed_targets: Vec<GrantTarget>,
        allowed_schemas: Vec<SchemaPattern>,
    ) -> Self {
        Self {
            allowed_targets,
            allowed_schemas,
            unrestricted: false,
        }
    }

    /// Returns `true` only for a scope built with [`QueryScope::unrestricted`].
    pub fn is_unrestricted(&self) -> bool {
        self.unrestricted
    }

    /// Returns `true` when this restricted scope can never match a row.
    pub fn is_fail_closed(&self) -> bool {
        !self.unrestricted && (self.allowed_targets.is_empty() || self.allowed_schemas.is_empty())
    }

    pub fn allows(&self, event: &Event) -> bool {
        self.allows_row(event.thing_id, &event.path, &event.schema)
    }

    /// Returns `true` when a stored row's Thing, Path and Schema all fall inside this scope.
    pub fn allows_row(&self, thing_id: ThingId, path: &Path, schema: &SchemaName) -> bool {
        if self.unrestricted {
            return true;
        }
        // Fail-closed: a restricted scope with a missing dimension denies everything.
        if self.allowed_targets.is_empty() || self.allowed_schemas.is_empty() {
            return false;
        }
        let target_ok = self
            .allowed_targets
            .iter()
            .any(|t| t.matches(thing_id, path));
        let schema_ok = self.allowed_schemas.iter().any(|s| s.matches(schema));
        target_ok && schema_ok
    }
}

/// A host may supply a narrower, live grant check for recorded events. Apply it
/// before counting or limiting results, including when a path has been reused.
pub trait EventScope {
    fn allows_event(&self, event:&Event)->bool;
    fn static_scope(&self)->Option<&QueryScope> { None }
}

impl EventScope for QueryScope {
    fn allows_event(&self, event:&Event)->bool { self.allows(event) }
    fn static_scope(&self)->Option<&QueryScope> { Some(self) }
}

impl<F: Fn(&Event)->bool> EventScope for F {
    fn allows_event(&self, event:&Event)->bool { self(event) }
}

/// Response payload for `recorder.query.response@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecorderQueryResponse {
    pub ok: bool,
    pub events: Vec<Event>,
    pub total_matched: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RecorderQueryResponse {
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            events: Vec::new(),
            total_matched: 0,
            truncated: false,
            error: Some(message.into()),
        }
    }
}

/// Result of a scoped statistics query: matching buckets plus merged provenance flags.
///
/// `tainted_by_external` / `llm_derived` are OR'd across every matched bucket so callers
/// can propagate taint onto their response Event and never launder rollup data.
#[derive(Debug, Clone, PartialEq)]
pub struct StatsQueryResult {
    pub resolution: StatsResolution,
    pub buckets: Vec<StatBucket>,
    pub total_matched: usize,
    pub truncated: bool,
    pub tainted_by_external: bool,
    pub llm_derived: bool,
}

/// Thread-safe SQLite rolling-retention event store.
pub struct RecorderStore {
    conn: Mutex<Connection>,
    series_dropped: AtomicU64,
    /// Raw events held, kept exact with every insert and delete (and recounted by each
    /// sweep), so recording an event below the `max_events` limit never walks the history.
    rows: AtomicU64,
}

/// Largest the write-ahead file is left after SQLite folds it back into the database.
const WAL_SIZE_LIMIT_BYTES: i64 = 1024 * 1024;

impl RecorderStore {
    /// Opens or creates a SQLite store according to `storage`.
    ///
    /// Configures `PRAGMA secure_delete = ON` on all connections and `PRAGMA journal_mode = WAL`
    /// plus `0600` file permissions (on Unix) for file-backed stores.
    pub fn open(storage: &RecorderStorage) -> Result<Self, CoreError> {
        let conn = match storage {
            RecorderStorage::InMemory => Connection::open_in_memory(),
            RecorderStorage::SqliteFile(path) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            CoreError::Adapter(format!("failed to create recorder directory: {e}"))
                        })?;
                    }
                }
                Connection::open(path)
            }
        }
        .map_err(|e| CoreError::Adapter(format!("failed to open recorder sqlite store: {e}")))?;

        conn.execute_batch("PRAGMA secure_delete = ON;")
            .map_err(|e| {
                CoreError::Adapter(format!("failed to enable sqlite secure_delete: {e}"))
            })?;

        if let RecorderStorage::SqliteFile(path) = storage {
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to configure sqlite WAL mode: {e}"))
                })?;
            // Without a limit SQLite reuses the write-ahead file at its largest size forever;
            // with one, every checkpoint shrinks it back.
            conn.query_row(
                &format!("PRAGMA journal_size_limit = {WAL_SIZE_LIMIT_BYTES}"),
                [],
                |_| Ok(()),
            )
            .map_err(|e| CoreError::Adapter(format!("failed to limit the sqlite WAL size: {e}")))?;
            restrict_sqlite_file_permissions(path)?;
        }

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS recorded_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                thing_id TEXT NOT NULL,
                path TEXT NOT NULL,
                schema_name TEXT NOT NULL,
                timestamp_ns INTEGER NOT NULL,
                recorded_at_ns INTEGER NOT NULL,
                event_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts_seq
                ON recorded_events (timestamp_ns, seq);
            CREATE INDEX IF NOT EXISTS idx_events_recorded_seq
                ON recorded_events (recorded_at_ns, seq);
            CREATE INDEX IF NOT EXISTS idx_events_thing_ts
                ON recorded_events (thing_id, timestamp_ns, seq);
            CREATE INDEX IF NOT EXISTS idx_events_path_ts
                ON recorded_events (path, timestamp_ns, seq);
            CREATE INDEX IF NOT EXISTS idx_events_schema_ts
                ON recorded_events (schema_name, timestamp_ns, seq);
            "#,
        )
        .map_err(|e| CoreError::Adapter(format!("failed to initialize recorder schema: {e}")))?;

        Self::create_statistics_tables(&conn)?;

        // Re-apply permissions to WAL/SHM files if SQLite created them during schema init.
        if let RecorderStorage::SqliteFile(path) = storage {
            restrict_sqlite_file_permissions(path)?;
        }

        let rows = count_rows(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            series_dropped: AtomicU64::new(0),
            rows: AtomicU64::new(rows),
        })
    }

    /// Creates the three long-term statistics rollup tables, the series-admission table and
    /// their indexes.
    ///
    /// The table names come from [`StatsResolution::table_name`] (static strings), never
    /// from caller input, so the formatted DDL cannot be injected.
    ///
    /// Tables created by an older recorder build (missing the `recorded_at_ns` column and
    /// thus the recorder-stamped expiry semantics) are dropped and recreated; rollups are
    /// derived data and are rebuilt from newly recorded Facts.
    fn create_statistics_tables(conn: &Connection) -> Result<(), CoreError> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS statistics_series (
                thing_id TEXT NOT NULL,
                path TEXT NOT NULL,
                schema_name TEXT NOT NULL,
                metric_key TEXT NOT NULL,
                first_seen_ns INTEGER NOT NULL,
                PRIMARY KEY (thing_id, path, schema_name, metric_key)
            );
            "#,
        )
        .map_err(|e| CoreError::Adapter(format!("failed to initialize series table: {e}")))?;

        for resolution in StatsResolution::ALL {
            let table = resolution.table_name();
            if table_exists(conn, table)? && !column_exists(conn, table, "recorded_at_ns")? {
                conn.execute_batch(&format!("DROP TABLE {table}"))
                    .map_err(|e| {
                        CoreError::Adapter(format!(
                            "failed to migrate statistics table '{table}': {e}"
                        ))
                    })?;
            }
            let ddl = format!(
                r#"
                CREATE TABLE IF NOT EXISTS {table} (
                    thing_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    schema_name TEXT NOT NULL,
                    metric_key TEXT NOT NULL,
                    bucket_start_ns INTEGER NOT NULL,
                    recorded_at_ns INTEGER NOT NULL,
                    sample_count INTEGER NOT NULL,
                    "sum" REAL NOT NULL,
                    "min" REAL NOT NULL,
                    "max" REAL NOT NULL,
                    mean REAL NOT NULL,
                    tainted_by_external INTEGER NOT NULL DEFAULT 0,
                    llm_derived INTEGER NOT NULL DEFAULT 0,
                    cumulative INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (thing_id, path, schema_name, metric_key, bucket_start_ns)
                );
                CREATE INDEX IF NOT EXISTS idx_{table}_recorded
                    ON {table} (recorded_at_ns);
                CREATE INDEX IF NOT EXISTS idx_{table}_bucket
                    ON {table} (bucket_start_ns);
                CREATE INDEX IF NOT EXISTS idx_{table}_path_bucket
                    ON {table} (path, schema_name, bucket_start_ns);
                CREATE INDEX IF NOT EXISTS idx_{table}_thing_schema_metric_bucket
                    ON {table} (thing_id, schema_name, metric_key, bucket_start_ns);
                "#
            );
            conn.execute_batch(&ddl).map_err(|e| {
                CoreError::Adapter(format!(
                    "failed to initialize statistics table '{table}': {e}"
                ))
            })?;
            // Older energy@1 rows cannot distinguish counters from intervals.
            // Keep those readings, but never infer a delta for them.
            if !column_exists(conn, table, "cumulative")? {
                conn.execute_batch(&format!(
                    "ALTER TABLE {table} ADD COLUMN cumulative INTEGER NOT NULL DEFAULT 0"
                ))
                .map_err(|e| CoreError::Adapter(format!("failed to migrate '{table}': {e}")))?;
            }
        }
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS energy_daily (
                thing_id TEXT NOT NULL,
                path TEXT NOT NULL,
                source TEXT NOT NULL,
                date TEXT NOT NULL,
                timezone TEXT NOT NULL,
                starts_at_ns INTEGER NOT NULL,
                ends_at_ns INTEGER NOT NULL,
                cadence TEXT NOT NULL,
                complete INTEGER NOT NULL DEFAULT 0,
                updated_at_ns INTEGER NOT NULL,
                solar_kwh REAL,
                consumption_kwh REAL,
                grid_import_kwh REAL,
                grid_export_kwh REAL,
                self_consumed_kwh REAL,
                battery_charge_kwh REAL,
                battery_discharge_kwh REAL,
                tainted_by_external INTEGER NOT NULL DEFAULT 0,
                llm_derived INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (thing_id, date)
            );
            CREATE INDEX IF NOT EXISTS idx_energy_daily_path_date
                ON energy_daily (path, date);
            "#,
        )
        .map_err(|e| CoreError::Adapter(format!("failed to create energy_daily table: {e}")))?;
        Ok(())
    }

    /// Inserts an event idempotently stamped with recorder-local `now` (`recorded_at_ns`),
    /// updates every statistics rollup in the same transaction, and enforces `policy`
    /// retention at `now`.
    ///
    /// The rollup upserts run only when the raw insert actually stored a new row, the Event
    /// is a Fact, and its `event.timestamp` lies inside the configured rollup window. An
    /// out-of-window Fact is still retained as a raw event (never skipped), so forged
    /// year-1600 / year-2099 timestamps can never poison the rollups.
    ///
    /// Returns the number of raw events removed by the retention sweep (statistics bucket
    /// expiry is not counted as an event).
    pub fn record(
        &self,
        event: &Event,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Result<usize, CoreError> {
        let event_json = serde_json::to_string(event)
            .map_err(|e| CoreError::Adapter(format!("failed to serialize event: {e}")))?;
        let ts_ns = timestamp_to_ns(event.timestamp);
        let recorded_at_ns = timestamp_to_ns(now);
        let conn = self.conn.lock();

        let tx = conn.unchecked_transaction().map_err(|e| {
            CoreError::Adapter(format!("failed to begin recorder transaction: {e}"))
        })?;

        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO recorded_events
                 (event_id, thing_id, path, schema_name, timestamp_ns, recorded_at_ns, event_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    event.id.to_string(),
                    event.thing_id.to_string(),
                    event.path.as_str(),
                    event.schema.as_str(),
                    ts_ns,
                    recorded_at_ns,
                    event_json,
                ],
            )
            .map_err(|e| CoreError::Adapter(format!("failed to insert recorded event: {e}")))?;

        if inserted > 0 && event.kind == EventKind::Fact {
            self.rollup_locked(&tx, event, ts_ns, recorded_at_ns, policy, now)?;
        }

        tx.commit()
            .map_err(|e| CoreError::Adapter(format!("failed to commit recorder event: {e}")))?;
        self.rows.fetch_add(inserted as u64, Ordering::Relaxed);

        Self::purge_locked(&conn, policy, now, &self.rows)
    }

    /// Applies one event's top-level numeric payload fields to all statistics resolutions.
    ///
    /// - Out-of-window timestamps skip the rollups entirely (H5/M2).
    /// - Samples above [`MAX_METRIC_MAGNITUDE`] are ignored so `sum` can never become `inf` (L2).
    /// - Buckets are keyed including `path`, so a renamed Thing keeps separate buckets (M4).
    /// - Unseen series beyond [`MAX_SERIES_PER_THING`] / [`MAX_TOTAL_SERIES`] are dropped and
    ///   counted in [`RecorderStore::series_dropped`] (H5).
    fn rollup_locked(
        &self,
        conn: &Connection,
        event: &Event,
        ts_ns: i64,
        recorded_at_ns: i64,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Result<(), CoreError> {
        if event.schema.as_str() == "energy_daily@1" {
            return upsert_energy_daily(conn, event, recorded_at_ns, now);
        }
        if event.schema.as_str() == "energy_interval@1" {
            return Ok(());
        }
        if !policy.rollup_accepts(ts_ns, now) {
            return Ok(());
        }

        let mut metrics = extract_numeric_metrics(&event.payload);
        metrics.retain(|(_, value)| value.is_finite() && value.abs() <= MAX_METRIC_MAGNITUDE);
        if metrics.is_empty() {
            return Ok(());
        }

        let thing_id = event.thing_id.to_string();
        let path = event.path.as_str();
        let schema_name = event.schema.as_str();
        let tainted_by_external = i64::from(event.provenance().tainted_by_external);
        let llm_derived = i64::from(event.provenance().llm_derived);
        let cumulative = schema_name == "energy@1"
            && event
                .payload
                .get("cumulative")
                .is_none_or(|flag| flag == true);

        for (metric_key, value) in &metrics {
            if !admit_series(
                conn,
                &thing_id,
                path,
                schema_name,
                metric_key,
                recorded_at_ns,
            )
            .map_err(|e| CoreError::Adapter(format!("failed to admit statistics series: {e}")))?
            {
                self.series_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            for resolution in StatsResolution::ALL {
                let table = resolution.table_name();
                let Some(bucket_start_ns) = resolution.align_bucket_ns(ts_ns) else {
                    // Pre-1677 (or otherwise unalignable) timestamps never reach a bucket.
                    continue;
                };
                let sql = format!(
                    r#"
                    INSERT INTO {table} (
                        thing_id, path, schema_name, metric_key, bucket_start_ns,
                        recorded_at_ns, sample_count, "sum", "min", "max", mean,
                        tainted_by_external, llm_derived, cumulative
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?7, ?7, ?7, ?8, ?9, ?10)
                    ON CONFLICT (thing_id, path, schema_name, metric_key, bucket_start_ns)
                    DO UPDATE SET
                        sample_count = sample_count + 1,
                        "sum" = "sum" + excluded."sum",
                        "min" = MIN("min", excluded."min"),
                        "max" = MAX("max", excluded."max"),
                        mean = ("sum" + excluded."sum") / (sample_count + 1),
                        recorded_at_ns = MAX(recorded_at_ns, excluded.recorded_at_ns),
                        tainted_by_external = MAX(tainted_by_external, excluded.tainted_by_external),
                        llm_derived = MAX(llm_derived, excluded.llm_derived),
                        cumulative = MIN(cumulative, excluded.cumulative)
                    "#
                );
                let mut stmt = conn.prepare_cached(&sql).map_err(|e| {
                    CoreError::Adapter(format!("failed to prepare statistics upsert: {e}"))
                })?;
                stmt.execute(rusqlite::params![
                    thing_id,
                    path,
                    schema_name,
                    metric_key,
                    bucket_start_ns,
                    recorded_at_ns,
                    value,
                    tainted_by_external,
                    llm_derived,
                    cumulative,
                ])
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to upsert statistics bucket: {e}"))
                })?;
            }
        }

        Ok(())
    }

    /// Returns how many metric samples were dropped because their series exceeded
    /// [`MAX_SERIES_PER_THING`] or [`MAX_TOTAL_SERIES`].
    pub fn series_dropped(&self) -> u64 {
        self.series_dropped.load(Ordering::Relaxed)
    }

    /// Runs a retention sweep at `now` strictly against `recorded_at_ns`, returning deleted
    /// raw events.
    ///
    /// Statistics rollup expiry is likewise evaluated against the recorder-stamped
    /// `recorded_at_ns`, so a forged emitter timestamp can neither resurrect nor protect a
    /// bucket. All cutoff arithmetic uses [`DateTime::checked_sub_signed`], so an extreme
    /// configured duration removes nothing instead of panicking (M2/L1).
    ///
    /// The periodic sweep also recounts the events held and folds the write-ahead file back
    /// into the database, truncating it, so it does not stay at its largest size.
    pub fn purge(&self, policy: &RetentionPolicy, now: DateTime<Utc>) -> Result<usize, CoreError> {
        let conn = self.conn.lock();
        let deleted = Self::purge_locked(&conn, policy, now, &self.rows)?;
        self.rows.store(count_rows(&conn)?, Ordering::Relaxed);
        // `busy` when a reader holds the file open is fine: the next sweep finishes it.
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .map_err(|e| CoreError::Adapter(format!("failed to checkpoint the recorder WAL: {e}")))?;
        Ok(deleted)
    }

    fn purge_locked(
        conn: &Connection,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
        rows: &AtomicU64,
    ) -> Result<usize, CoreError> {
        let mut deleted = 0usize;
        let mut forget = |n: usize| {
            deleted = deleted.saturating_add(n);
            // Every writer holds the connection's lock, so this is never raced.
            rows.store(rows.load(Ordering::Relaxed).saturating_sub(n as u64), Ordering::Relaxed);
        };

        if let Some(cutoff_ns) = cutoff_ns(now, policy.max_age()) {
            let n = conn
                .execute(
                    "DELETE FROM recorded_events WHERE recorded_at_ns < ?1",
                    rusqlite::params![cutoff_ns],
                )
                .map_err(|e| CoreError::Adapter(format!("failed to purge expired events: {e}")))?;
            forget(n);
        }

        if let Some(max_events) = policy.max_events {
            // Only the oldest events above the limit are looked at, so recording below the
            // limit costs nothing however long the history is.
            let excess = rows.load(Ordering::Relaxed).saturating_sub(max_events as u64);
            if max_events == 0 || excess > 0 {
                let n = if max_events == 0 {
                    conn.execute("DELETE FROM recorded_events", [])
                } else {
                    conn.execute(
                        "DELETE FROM recorded_events
                         WHERE seq IN (
                             SELECT seq FROM recorded_events
                             ORDER BY recorded_at_ns ASC, seq ASC
                             LIMIT ?1
                         )",
                        rusqlite::params![i64::try_from(excess).unwrap_or(i64::MAX)],
                    )
                }
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to enforce max_events retention: {e}"))
                })?;
                forget(n);
            }
        }

        for (resolution, max_age) in [
            (StatsResolution::ShortTerm, policy.short_term_max_age()),
            (StatsResolution::Hourly, policy.hourly_max_age()),
            (StatsResolution::Daily, policy.daily_max_age()),
        ] {
            let Some(cutoff_ns) = cutoff_ns(now, max_age) else {
                continue;
            };
            let table = resolution.table_name();
            let sql = format!("DELETE FROM {table} WHERE recorded_at_ns < ?1");
            conn.execute(&sql, rusqlite::params![cutoff_ns])
                .map_err(|e| {
                    CoreError::Adapter(format!(
                        "failed to purge statistics buckets from '{table}': {e}"
                    ))
                })?;
        }

        Ok(deleted)
    }

    /// Queries stored events matching `req` with unrestricted scope.
    pub fn query(&self, req: &RecorderQueryRequest) -> Result<RecorderQueryResponse, CoreError> {
        self.query_scoped(req, &QueryScope::unrestricted())
    }

    /// Queries stored events matching `req` within the caller's authorized `scope`.
    ///
    /// Pushes `LIMIT` directly into SQL whenever no post-SQL glob/pattern/scope filter is active.
    pub fn query_scoped(
        &self,
        req: &RecorderQueryRequest,
        scope: &impl EventScope,
    ) -> Result<RecorderQueryResponse, CoreError> {
        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(tid) = req.thing_id {
            params.push(SqlValue::Text(tid.to_string()));
            clauses.push(format!("thing_id = ?{}", params.len()));
        }
        if let Some(path) = &req.path {
            params.push(SqlValue::Text(path.as_str().to_string()));
            clauses.push(format!("path = ?{}", params.len()));
        }
        if let Some(schema) = &req.schema {
            params.push(SqlValue::Text(schema.as_str().to_string()));
            clauses.push(format!("schema_name = ?{}", params.len()));
        }
        if let Some(from) = req.from {
            params.push(SqlValue::Integer(timestamp_to_ns(from)));
            clauses.push(format!("timestamp_ns >= ?{}", params.len()));
        }
        if let Some(to) = req.to {
            params.push(SqlValue::Integer(timestamp_to_ns(to)));
            clauses.push(format!("timestamp_ns <= ?{}", params.len()));
        }

        let order_sql = match req.order {
            QueryOrder::Asc => "ORDER BY timestamp_ns ASC, seq ASC",
            QueryOrder::Desc => "ORDER BY timestamp_ns DESC, seq DESC",
        };

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };

        let limit = req
            .limit
            .unwrap_or(DEFAULT_QUERY_LIMIT)
            .min(MAX_QUERY_LIMIT);

        // M5: a restricted scope missing either dimension matches nothing. Return early so a
        // fail-closed policy can never scan (or leak) the store.
        if scope.static_scope().is_some_and(QueryScope::is_fail_closed) {
            return Ok(RecorderQueryResponse {
                ok: true,
                events: Vec::new(),
                total_matched: 0,
                truncated: false,
                error: None,
            });
        }

        let needs_post_filter =
            req.path_glob.is_some() || req.schema_pattern.is_some() || !scope.static_scope().is_some_and(QueryScope::is_unrestricted);

        let conn = self.conn.lock();

        if !needs_post_filter {
            // Fast path: push LIMIT directly into SQL and compute exact total_matched via COUNT(*).
            let count_sql = format!("SELECT COUNT(*) FROM recorded_events {where_sql}");
            let total_i64: i64 = conn
                .query_row(&count_sql, params_from_iter(params.iter()), |row| {
                    row.get(0)
                })
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to count matching recorder events: {e}"))
                })?;
            let total_matched = usize::try_from(total_i64).unwrap_or(0);

            let mut select_params = params;
            select_params.push(SqlValue::Integer(limit as i64));
            let select_sql = format!(
                "SELECT event_json FROM recorded_events {where_sql} {order_sql} LIMIT ?{}",
                select_params.len()
            );

            let mut stmt = conn.prepare(&select_sql).map_err(|e| {
                CoreError::Adapter(format!("failed to prepare recorder query: {e}"))
            })?;
            let rows = stmt
                .query_map(params_from_iter(select_params.iter()), |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to execute recorder query: {e}"))
                })?;

            let mut events = Vec::with_capacity(limit.min(total_matched));
            for row_res in rows {
                let raw_json = row_res
                    .map_err(|e| CoreError::Adapter(format!("failed to read recorder row: {e}")))?;
                let event: Event = serde_json::from_str(&raw_json).map_err(|e| {
                    CoreError::Adapter(format!("corrupt event JSON in recorder store: {e}"))
                })?;
                events.push(event);
            }

            let truncated = total_matched > events.len();
            return Ok(RecorderQueryResponse {
                ok: true,
                events,
                total_matched,
                truncated,
                error: None,
            });
        }

        // Post-filtered path (glob / schema_pattern / scoped principal):
        // stream rows with an explicit SQL row cap ceiling so queries stay bounded.
        let sql = format!(
            "SELECT event_json FROM recorded_events {where_sql} {order_sql} LIMIT {MAX_SCAN_ROWS}"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| CoreError::Adapter(format!("failed to prepare recorder query: {e}")))?;

        let rows = stmt
            .query_map(params_from_iter(params.iter()), |row| {
                row.get::<_, String>(0)
            })
            .map_err(|e| CoreError::Adapter(format!("failed to execute recorder query: {e}")))?;

        let mut total_matched = 0usize;
        let mut scanned = 0usize;
        let mut events = Vec::new();

        for row_res in rows {
            scanned += 1;
            let raw_json = row_res
                .map_err(|e| CoreError::Adapter(format!("failed to read recorder row: {e}")))?;
            let event: Event = serde_json::from_str(&raw_json).map_err(|e| {
                CoreError::Adapter(format!("corrupt event JSON in recorder store: {e}"))
            })?;

            if !scope.allows_event(&event) {
                continue;
            }
            if let Some(glob) = &req.path_glob {
                if !glob.matches(&event.path) {
                    continue;
                }
            }
            if let Some(pat) = &req.schema_pattern {
                if !pat.matches(&event.schema) {
                    continue;
                }
            }

            total_matched += 1;
            if events.len() < limit {
                events.push(event);
            }
        }

        // M1: hitting the scan cap means the reported totals are a lower bound.
        let scan_capped = scanned >= MAX_SCAN_ROWS;
        let truncated = total_matched > events.len() || scan_capped;
        Ok(RecorderQueryResponse {
            ok: true,
            events,
            total_matched,
            truncated,
            error: None,
        })
    }

    /// Queries statistics rollup buckets matching `req` with unrestricted scope.
    pub fn query_stats(
        &self,
        req: &RecorderStatsQueryRequest,
    ) -> Result<StatsQueryResult, CoreError> {
        self.query_stats_scoped(req, &QueryScope::unrestricted())
    }

    /// Queries statistics rollup buckets matching `req` within the caller's authorized `scope`.
    ///
    /// Every returned bucket is checked against `scope.allowed_targets` / `scope.allowed_schemas`;
    /// the OR of every matched bucket's `tainted_by_external` and `llm_derived` flags is returned
    /// so callers can propagate provenance taint onto the response Event.
    pub fn query_stats_scoped(
        &self,
        req: &RecorderStatsQueryRequest,
        scope: &QueryScope,
    ) -> Result<StatsQueryResult, CoreError> {
        let resolution = req.resolution;
        let table = resolution.table_name();

        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<SqlValue> = Vec::new();

        if let Some(tid) = req.thing_id {
            params.push(SqlValue::Text(tid.to_string()));
            clauses.push(format!("thing_id = ?{}", params.len()));
        }
        if let Some(path) = &req.path {
            params.push(SqlValue::Text(path.as_str().to_string()));
            clauses.push(format!("path = ?{}", params.len()));
        }
        if let Some(schema) = &req.schema {
            params.push(SqlValue::Text(schema.as_str().to_string()));
            clauses.push(format!("schema_name = ?{}", params.len()));
        }
        if let Some(metric_key) = &req.metric_key {
            params.push(SqlValue::Text(metric_key.clone()));
            clauses.push(format!("metric_key = ?{}", params.len()));
        }
        if let Some(from) = req.from {
            params.push(SqlValue::Integer(timestamp_to_ns(from)));
            clauses.push(format!("bucket_start_ns >= ?{}", params.len()));
        }
        if let Some(to) = req.to {
            params.push(SqlValue::Integer(timestamp_to_ns(to)));
            clauses.push(format!("bucket_start_ns <= ?{}", params.len()));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };

        let order_sql = match req.order {
            QueryOrder::Asc => {
                "ORDER BY bucket_start_ns ASC, thing_id ASC, schema_name ASC, metric_key ASC"
            }
            QueryOrder::Desc => {
                "ORDER BY bucket_start_ns DESC, thing_id ASC, schema_name ASC, metric_key ASC"
            }
        };

        let limit = req
            .limit
            .unwrap_or(DEFAULT_QUERY_LIMIT)
            .min(MAX_QUERY_LIMIT);

        // M5: fail-closed restricted scope matches nothing, so never scan the table.
        if scope.is_fail_closed() {
            return Ok(StatsQueryResult {
                resolution,
                buckets: Vec::new(),
                total_matched: 0,
                truncated: false,
                tainted_by_external: false,
                llm_derived: false,
            });
        }

        let needs_post_filter =
            req.path_glob.is_some() || req.schema_pattern.is_some() || !scope.is_unrestricted();

        let mut tainted_by_external = false;
        let mut llm_derived = false;
        let conn = self.conn.lock();

        if !needs_post_filter {
            let count_sql = format!("SELECT COUNT(*) FROM {table} {where_sql}");
            let total_i64: i64 = conn
                .query_row(&count_sql, params_from_iter(params.iter()), |row| {
                    row.get(0)
                })
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to count matching statistics rows: {e}"))
                })?;
            let total_matched = usize::try_from(total_i64).unwrap_or(0);

            let mut select_params = params;
            select_params.push(SqlValue::Integer(limit as i64));
            let select_sql = format!(
                "SELECT {STAT_COLUMNS} FROM {table} {where_sql} {order_sql} LIMIT ?{}",
                select_params.len()
            );
            let mut stmt = conn.prepare(&select_sql).map_err(|e| {
                CoreError::Adapter(format!("failed to prepare statistics query: {e}"))
            })?;
            let rows = stmt
                .query_map(params_from_iter(select_params.iter()), StoredStatRow::read)
                .map_err(|e| {
                    CoreError::Adapter(format!("failed to execute statistics query: {e}"))
                })?;

            let mut buckets = Vec::with_capacity(limit.min(total_matched));
            for row_res in rows {
                let raw = row_res.map_err(|e| {
                    CoreError::Adapter(format!("failed to read statistics row: {e}"))
                })?;
                tainted_by_external |= raw.tainted_by_external;
                llm_derived |= raw.llm_derived;
                buckets.push(raw.into_bucket(resolution)?);
            }

            let truncated = total_matched > buckets.len();
            return Ok(StatsQueryResult {
                resolution,
                buckets,
                total_matched,
                truncated,
                tainted_by_external,
                llm_derived,
            });
        }

        let sql = format!(
            "SELECT {STAT_COLUMNS} FROM {table} {where_sql} {order_sql} LIMIT {MAX_SCAN_ROWS}"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| CoreError::Adapter(format!("failed to prepare statistics query: {e}")))?;
        let rows = stmt
            .query_map(params_from_iter(params.iter()), StoredStatRow::read)
            .map_err(|e| CoreError::Adapter(format!("failed to execute statistics query: {e}")))?;

        let mut total_matched = 0usize;
        let mut scanned = 0usize;
        let mut buckets = Vec::new();

        for row_res in rows {
            scanned += 1;
            let raw = row_res
                .map_err(|e| CoreError::Adapter(format!("failed to read statistics row: {e}")))?;
            let row_tainted = raw.tainted_by_external;
            let row_llm_derived = raw.llm_derived;
            let bucket = raw.into_bucket(resolution)?;

            if !scope.allows_row(bucket.thing_id, &bucket.path, &bucket.schema) {
                continue;
            }
            if let Some(glob) = &req.path_glob {
                if !glob.matches(&bucket.path) {
                    continue;
                }
            }
            if let Some(pat) = &req.schema_pattern {
                if !pat.matches(&bucket.schema) {
                    continue;
                }
            }

            total_matched += 1;
            tainted_by_external |= row_tainted;
            llm_derived |= row_llm_derived;
            if buckets.len() < limit {
                buckets.push(bucket);
            }
        }

        // M1: hitting the scan cap means the reported totals are a lower bound.
        let scan_capped = scanned >= MAX_SCAN_ROWS;
        let truncated = total_matched > buckets.len() || scan_capped;
        Ok(StatsQueryResult {
            resolution,
            buckets,
            total_matched,
            truncated,
            tainted_by_external,
            llm_derived,
        })
    }

    /// Returns the total number of events currently stored.
    pub fn count(&self) -> Result<usize, CoreError> {
        let conn = self.conn.lock();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM recorded_events", [], |row| row.get(0))
            .map_err(|e| CoreError::Adapter(format!("failed to count recorded events: {e}")))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Returns the number of buckets currently stored for `resolution`.
    pub fn statistics_count(&self, resolution: StatsResolution) -> Result<usize, CoreError> {
        let conn = self.conn.lock();
        let table = resolution.table_name();
        let sql = format!("SELECT COUNT(*) FROM {table}");
        let n: i64 = conn
            .query_row(&sql, [], |row| row.get(0))
            .map_err(|e| CoreError::Adapter(format!("failed to count statistics rows: {e}")))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Returns the number of distinct admitted statistics series in the store.
    pub fn series_count(&self) -> Result<usize, CoreError> {
        let conn = self.conn.lock();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM statistics_series", [], |row| {
                row.get(0)
            })
            .map_err(|e| CoreError::Adapter(format!("failed to count statistics series: {e}")))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Returns whether `PRAGMA secure_delete` is active on this connection.
    pub fn is_secure_delete_enabled(&self) -> Result<bool, CoreError> {
        let conn = self.conn.lock();
        let flag: i64 = conn
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .map_err(|e| CoreError::Adapter(format!("failed to read PRAGMA secure_delete: {e}")))?;
        Ok(flag != 0)
    }
}

/// Raw statistics row as stored in SQLite.
struct StoredStatRow {
    thing_id: String,
    path: String,
    schema_name: String,
    metric_key: String,
    bucket_start_ns: i64,
    sample_count: i64,
    sum: f64,
    min: f64,
    max: f64,
    mean: f64,
    tainted_by_external: bool,
    llm_derived: bool,
    cumulative: bool,
}

fn counter(schema: &str, metric: &str, cumulative: bool) -> bool {
    if schema == "energy@1" {
        return metric == "kwh" && cumulative;
    }
    matches!(
        (schema, metric),
        ("energy.kwh@1", "kwh")
            | ("utility.meter@1", "total")
            | (
                "energy.summary@1",
                "grid_import_kwh"
                    | "grid_export_kwh"
                    | "solar_kwh"
                    | "battery_charge_kwh"
                    | "battery_discharge_kwh"
                    | "ev_charge_kwh"
                    | "self_consumed_solar_kwh"
                    | "import_cost"
                    | "export_credit"
            )
    )
}

impl StoredStatRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            thing_id: row.get(0)?,
            path: row.get(1)?,
            schema_name: row.get(2)?,
            metric_key: row.get(3)?,
            bucket_start_ns: row.get(4)?,
            sample_count: row.get(5)?,
            sum: row.get(6)?,
            min: row.get(7)?,
            max: row.get(8)?,
            mean: row.get(9)?,
            tainted_by_external: row.get::<_, i64>(10)? != 0,
            llm_derived: row.get::<_, i64>(11)? != 0,
            cumulative: row.get(12)?,
        })
    }

    fn into_bucket(self, resolution: StatsResolution) -> Result<StatBucket, CoreError> {
        let thing_id = parse_thing_id(&self.thing_id)?;
        let path = Path::new(&self.path).map_err(|e| {
            CoreError::Adapter(format!(
                "corrupt statistics Path '{}' in store: {e}",
                self.path
            ))
        })?;
        let schema = SchemaName::parse(&self.schema_name).map_err(|e| {
            CoreError::Adapter(format!(
                "corrupt statistics Schema '{}' in store: {e}",
                self.schema_name
            ))
        })?;
        let bucket_start = DateTime::from_timestamp_nanos(self.bucket_start_ns);
        Ok(StatBucket {
            thing_id,
            path,
            schema,
            is_counter: counter(&self.schema_name, &self.metric_key, self.cumulative),
            metric_key: self.metric_key,
            bucket_start,
            bucket_end: DateTime::from_timestamp_nanos(
                self.bucket_start_ns.saturating_add(resolution.bucket_ns()),
            ),
            count: u64::try_from(self.sample_count).unwrap_or(0),
            sum: self.sum,
            min: self.min,
            max: self.max,
            mean: self.mean,
        })
    }
}

/// Idempotently upserts an `energy_daily@1` fact keyed by `(thing_id, date)` and mirrors
/// accepted rows into `statistics_daily` at `starts_at_ns` (`cumulative = 0`) so existing
/// 7-day history queries work without double-counting or counter-delta distortion.
fn upsert_energy_daily(
    tx: &Connection,
    event: &Event,
    recorded_at_ns: i64,
    now: DateTime<Utc>,
) -> Result<(), CoreError> {
    let Some(obj) = event.payload.as_object() else {
        return Ok(());
    };
    let str_field = |k: &str| obj.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
    let (Some(date), Some(timezone), Some(starts_raw), Some(ends_raw), Some(cadence), Some(updated_raw)) = (
        str_field("date"),
        str_field("timezone"),
        str_field("starts_at"),
        str_field("ends_at"),
        str_field("cadence"),
        str_field("updated_at"),
    ) else {
        return Ok(());
    };
    let Ok(parsed_date) = chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d") else {
        return Ok(());
    };
    let parse_utc = |raw: &str| {
        DateTime::parse_from_rfc3339(raw)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    };
    let (Some(starts_dt), Some(ends_dt), Some(updated_dt)) = (
        parse_utc(starts_raw),
        parse_utc(ends_raw),
        parse_utc(updated_raw),
    ) else {
        return Ok(());
    };
    let span_secs = (ends_dt - starts_dt).num_seconds();
    if !(79_200..=93_600).contains(&span_secs) {
        return Ok(());
    }
    let utc_today = now.date_naive();
    if parsed_date < utc_today - chrono::Duration::days(370)
        || parsed_date > utc_today + chrono::Duration::days(2)
    {
        return Ok(());
    }
    let utc_midnight = parsed_date.and_hms_opt(0, 0, 0).expect("midnight").and_utc();
    if !(-54_000..=54_000).contains(&(starts_dt - utc_midnight).num_seconds()) {
        return Ok(());
    }
    if updated_dt > now + chrono::Duration::seconds(300) {
        return Ok(());
    }
    let starts_at_ns = timestamp_to_ns(starts_dt);
    let ends_at_ns = timestamp_to_ns(ends_dt);
    let updated_at_ns = timestamp_to_ns(updated_dt);
    let complete = i64::from(obj.get("complete").and_then(|v| v.as_bool()).unwrap_or(false));
    let kwh = |k: &str| -> Option<f64> {
        obj.get(k)
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= MAX_METRIC_MAGNITUDE)
    };
    let metric_pairs: [(&str, Option<f64>); 7] = [
        ("solar_kwh", kwh("solar_kwh")),
        ("consumption_kwh", kwh("consumption_kwh")),
        ("grid_import_kwh", kwh("grid_import_kwh")),
        ("grid_export_kwh", kwh("grid_export_kwh")),
        ("self_consumed_kwh", kwh("self_consumed_kwh")),
        ("battery_charge_kwh", kwh("battery_charge_kwh")),
        ("battery_discharge_kwh", kwh("battery_discharge_kwh")),
    ];
    if !metric_pairs.iter().any(|(_, v)| v.is_some()) {
        return Ok(());
    }
    let thing_id = event.thing_id.to_string();
    let path = event.path.as_str();
    let source = path;
    let tainted = i64::from(event.provenance().tainted_by_external);
    let llm = i64::from(event.provenance().llm_derived);

    let existing: Option<(i64, i64, i64, i64, i64)> = tx
        .query_row(
            "SELECT complete, updated_at_ns, starts_at_ns, tainted_by_external, llm_derived FROM energy_daily WHERE thing_id = ?1 AND date = ?2",
            rusqlite::params![thing_id, date],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| CoreError::Adapter(format!("failed to read energy_daily row: {e}")))?;
    let mut old_starts_to_clear: Option<i64> = None;
    let mut merged_tainted = tainted;
    let mut merged_llm = llm;
    if let Some((old_complete, old_updated, old_starts, old_tainted, old_llm)) = existing {
        if old_complete != 0 && complete == 0 {
            return Ok(());
        }
        // An untainted finalized or provisional row is not overwritten by a tainted/LLM provisional row.
        if old_tainted == 0 && old_llm == 0 && (tainted != 0 || llm != 0) && complete == 0 {
            return Ok(());
        }
        if !(old_complete == 0 && complete != 0) && updated_at_ns < old_updated {
            return Ok(());
        }
        if old_starts != starts_at_ns {
            old_starts_to_clear = Some(old_starts);
        }
        merged_tainted |= old_tainted;
        merged_llm |= old_llm;
    }

    tx.execute(
        r#"
        INSERT INTO energy_daily (
            thing_id, path, source, date, timezone, starts_at_ns, ends_at_ns, cadence,
            complete, updated_at_ns, solar_kwh, consumption_kwh, grid_import_kwh,
            grid_export_kwh, self_consumed_kwh, battery_charge_kwh, battery_discharge_kwh,
            tainted_by_external, llm_derived
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
        ON CONFLICT(thing_id, date) DO UPDATE SET
            path = excluded.path,
            source = excluded.source,
            timezone = excluded.timezone,
            starts_at_ns = excluded.starts_at_ns,
            ends_at_ns = excluded.ends_at_ns,
            cadence = excluded.cadence,
            complete = excluded.complete,
            updated_at_ns = excluded.updated_at_ns,
            solar_kwh = excluded.solar_kwh,
            consumption_kwh = excluded.consumption_kwh,
            grid_import_kwh = excluded.grid_import_kwh,
            grid_export_kwh = excluded.grid_export_kwh,
            self_consumed_kwh = excluded.self_consumed_kwh,
            battery_charge_kwh = excluded.battery_charge_kwh,
            battery_discharge_kwh = excluded.battery_discharge_kwh,
            tainted_by_external = excluded.tainted_by_external,
            llm_derived = excluded.llm_derived
        "#,
        rusqlite::params![
            thing_id, path, source, date, timezone, starts_at_ns, ends_at_ns, cadence,
            complete, updated_at_ns,
            metric_pairs[0].1, metric_pairs[1].1, metric_pairs[2].1, metric_pairs[3].1,
            metric_pairs[4].1, metric_pairs[5].1, metric_pairs[6].1,
            merged_tainted, merged_llm,
        ],
    )
    .map_err(|e| CoreError::Adapter(format!("failed to upsert energy_daily row: {e}")))?;
    if let Some(stale_starts) = old_starts_to_clear {
        tx.execute(
            "DELETE FROM statistics_daily WHERE thing_id = ?1 AND schema_name = 'energy_daily@1' AND bucket_start_ns = ?2",
            rusqlite::params![thing_id, stale_starts],
        )
        .map_err(|e| CoreError::Adapter(format!("failed to clear stale energy_daily stat: {e}")))?;
    }

    for (metric_key, value) in metric_pairs {
        let Some(val) = value else { continue };
        tx.execute(
            r#"
            INSERT OR IGNORE INTO statistics_series (
                thing_id, path, schema_name, metric_key, first_seen_ns
            ) VALUES (?1, ?2, 'energy_daily@1', ?3, ?4)
            "#,
            rusqlite::params![thing_id, path, metric_key, recorded_at_ns],
        )
        .map_err(|e| CoreError::Adapter(format!("failed to register energy_daily series: {e}")))?;
        tx.execute(
            r#"
            INSERT OR REPLACE INTO statistics_daily (
                thing_id, path, schema_name, metric_key, bucket_start_ns, recorded_at_ns,
                sample_count, "sum", "min", "max", mean, tainted_by_external, llm_derived, cumulative
            ) VALUES (?1, ?2, 'energy_daily@1', ?3, ?4, ?5, 1, ?6, ?6, ?6, ?6, ?7, ?8, 0)
            "#,
            rusqlite::params![
                thing_id, path, metric_key, starts_at_ns, recorded_at_ns, val, merged_tainted, merged_llm
            ],
        )
        .map_err(|e| CoreError::Adapter(format!("failed to mirror energy_daily stat: {e}")))?;
    }
    Ok(())
}

/// Extracts at most [`MAX_METRICS_PER_EVENT`] finite top-level numeric payload fields.
///
/// Keys longer than [`MAX_METRIC_KEY_LEN`] bytes are skipped, non-numeric and non-finite
/// values are ignored, and keys are visited in sorted order so the cap is deterministic.
/// The caller additionally drops samples whose magnitude exceeds [`MAX_METRIC_MAGNITUDE`]
/// so an extreme value can never saturate an accumulated `sum` to `inf` (L2).
fn extract_numeric_metrics(payload: &serde_json::Value) -> Vec<(String, f64)> {
    let serde_json::Value::Object(map) = payload else {
        return Vec::new();
    };
    let mut metrics: Vec<(String, f64)> = map
        .iter()
        .filter(|(key, _)| key.len() <= MAX_METRIC_KEY_LEN)
        .filter_map(|(key, value)| {
            value
                .as_f64()
                .filter(|f| f.is_finite())
                .map(|f| (key.clone(), f))
        })
        .collect();
    metrics.sort_by(|a, b| a.0.cmp(&b.0));
    metrics.truncate(MAX_METRICS_PER_EVENT);
    metrics
}

/// Admits a `(thing_id, path, schema_name, metric_key)` series, enforcing the H5 caps.
///
/// Returns `true` when the series already exists (it keeps updating) or was just admitted,
/// and `false` when admitting a brand-new series would exceed [`MAX_SERIES_PER_THING`] or
/// [`MAX_TOTAL_SERIES`].
fn admit_series(
    conn: &Connection,
    thing_id: &str,
    path: &str,
    schema_name: &str,
    metric_key: &str,
    first_seen_ns: i64,
) -> rusqlite::Result<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM statistics_series
             WHERE thing_id = ?1 AND path = ?2 AND schema_name = ?3 AND metric_key = ?4
         )",
        rusqlite::params![thing_id, path, schema_name, metric_key],
        |row| row.get(0),
    )?;
    if exists != 0 {
        return Ok(true);
    }

    let per_thing: i64 = conn.query_row(
        "SELECT COUNT(*) FROM statistics_series WHERE thing_id = ?1",
        rusqlite::params![thing_id],
        |row| row.get(0),
    )?;
    if usize::try_from(per_thing).unwrap_or(usize::MAX) >= MAX_SERIES_PER_THING {
        return Ok(false);
    }

    let total: i64 = conn.query_row("SELECT COUNT(*) FROM statistics_series", [], |row| {
        row.get(0)
    })?;
    if usize::try_from(total).unwrap_or(usize::MAX) >= MAX_TOTAL_SERIES {
        return Ok(false);
    }

    conn.execute(
        "INSERT OR IGNORE INTO statistics_series
         (thing_id, path, schema_name, metric_key, first_seen_ns)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![thing_id, path, schema_name, metric_key, first_seen_ns],
    )?;
    Ok(true)
}

/// Returns whether `table` exists in this SQLite database.
fn table_exists(conn: &Connection, table: &str) -> Result<bool, CoreError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        rusqlite::params![table],
        |row| row.get::<_, i64>(0),
    )
    .map(|found| found != 0)
    .map_err(|e| CoreError::Adapter(format!("failed to inspect recorder schema: {e}")))
}

/// Returns whether `table` already has `column` (used to detect pre-`recorded_at_ns` DDL).
fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, CoreError> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| CoreError::Adapter(format!("failed to inspect table '{table}': {e}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| CoreError::Adapter(format!("failed to inspect table '{table}': {e}")))?;
    while let Some(row) = rows
        .next()
        .map_err(|e| CoreError::Adapter(format!("failed to inspect table '{table}': {e}")))?
    {
        let name: String = row
            .get(1)
            .map_err(|e| CoreError::Adapter(format!("failed to inspect table '{table}': {e}")))?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Parses the recorder's stored `<uuid>#<generation>` representation of a [`ThingId`].
fn parse_thing_id(raw: &str) -> Result<ThingId, CoreError> {
    let (uuid_part, generation_part) = raw.rsplit_once('#').ok_or_else(|| {
        CoreError::Adapter(format!("corrupt statistics ThingId '{raw}' in store"))
    })?;
    let id = uuid::Uuid::parse_str(uuid_part).map_err(|e| {
        CoreError::Adapter(format!("corrupt statistics ThingId '{raw}' in store: {e}"))
    })?;
    let generation = generation_part.parse::<u64>().map_err(|e| {
        CoreError::Adapter(format!("corrupt statistics ThingId '{raw}' in store: {e}"))
    })?;
    Ok(ThingId { id, generation })
}

fn age_to_chrono(age: Duration) -> chrono::Duration {
    chrono::Duration::from_std(age).unwrap_or_else(|_| chrono::Duration::days(365 * 100))
}

/// Returns the recorder-nanosecond cutoff for `now - age`.
///
/// Returns `None` when no `age` is configured or when the subtraction overflows `DateTime`,
/// so an extreme configured duration removes nothing instead of panicking (M2/L1).
/// The raw events `conn` holds.
fn count_rows(conn: &Connection) -> Result<u64, CoreError> {
    conn.query_row("SELECT count(*) FROM recorded_events", [], |row| row.get::<_, i64>(0))
        .map(|n| u64::try_from(n).unwrap_or(0))
        .map_err(|e| CoreError::Adapter(format!("failed to count recorded events: {e}")))
}

fn cutoff_ns(now: DateTime<Utc>, age: Option<Duration>) -> Option<i64> {
    let age = age?;
    now.checked_sub_signed(age_to_chrono(age))
        .map(timestamp_to_ns)
}

#[cfg(unix)]
fn restrict_sqlite_file_permissions(db_path: &std::path::Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::Permissions::from_mode(0o600);
    if db_path.exists() {
        std::fs::set_permissions(db_path, mode.clone()).map_err(|e| {
            CoreError::Adapter(format!("failed to set 0600 permissions on sqlite db: {e}"))
        })?;
    }
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let companion = PathBuf::from(os);
        if companion.exists() {
            let _ = std::fs::set_permissions(&companion, mode.clone());
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_sqlite_file_permissions(_db_path: &std::path::Path) -> Result<(), CoreError> {
    Ok(())
}

fn timestamp_to_ns(ts: DateTime<Utc>) -> i64 {
    ts.timestamp_nanos_opt()
        .unwrap_or_else(|| ts.timestamp_micros().saturating_mul(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use wrath_adapter_sdk::wrath_core::{Origin, Path, PrincipalId, SchemaName};

    fn fact(thing: ThingId, n: usize) -> Event {
        Event::fact(
            thing,
            Path::new("/home/porch/light").unwrap(),
            SchemaName::parse("switch@1").unwrap(),
            serde_json::json!({ "on": n.is_multiple_of(2), "n": n }),
            PrincipalId::new("/adapters/lights").unwrap(),
            Origin::Adapter,
        )
    }

    /// SQLite instructions one `record` runs, counted in steps of 100.
    fn steps_to_record(store: &RecorderStore, event: &Event, policy: &RetentionPolicy) -> u64 {
        let steps = Arc::new(AtomicU64::new(0));
        {
            let counter = Arc::clone(&steps);
            store.conn.lock().progress_handler(
                100,
                Some(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            );
        }
        store.record(event, policy, Utc::now()).unwrap();
        store.conn.lock().progress_handler(100, None::<fn() -> bool>);
        steps.load(Ordering::Relaxed)
    }

    #[test]
    fn recording_below_the_limit_never_walks_the_history() {
        let store = RecorderStore::open(&RecorderStorage::InMemory).unwrap();
        let policy = RetentionPolicy::default().with_max_events(Some(1_000_000)).with_max_age(None);
        let thing = ThingId::mint();
        let small = steps_to_record(&store, &fact(thing, 0), &policy);
        for n in 1..5_000 {
            store.record(&fact(thing, n), &policy, Utc::now()).unwrap();
        }
        let large = steps_to_record(&store, &fact(thing, 5_000), &policy);
        // The same work for one event whether 1 or 5,000 are held (a little slack for the
        // index growing a level).
        assert!(large <= small * 2 + 10, "one event cost {small} steps with 1 held and {large} with 5,000");
        assert_eq!(store.rows.load(Ordering::Relaxed), 5_001);
    }

    #[test]
    fn the_limit_keeps_exactly_the_newest_events() {
        let store = RecorderStore::open(&RecorderStorage::InMemory).unwrap();
        let policy = RetentionPolicy::default().with_max_events(Some(10)).with_max_age(None);
        let thing = ThingId::mint();
        for n in 0..25 {
            store.record(&fact(thing, n), &policy, Utc::now()).unwrap();
            assert_eq!(store.rows.load(Ordering::Relaxed), (n as u64 + 1).min(10));
        }
        let conn = store.conn.lock();
        let kept: Vec<i64> = conn
            .prepare("SELECT json_extract(event_json, '$.payload.n') FROM recorded_events ORDER BY seq")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(kept, (15..25).collect::<Vec<i64>>());
        assert_eq!(count_rows(&conn).unwrap(), 10);
    }
}
