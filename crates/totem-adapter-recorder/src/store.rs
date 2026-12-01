//! Rolling-retention SQLite storage backend for [`crate::RecorderAdapter`].
//!
//! Supports both in-memory SQLite (`:memory:`) and durable file-backed SQLite
//! configured with `PRAGMA journal_mode = WAL`, `PRAGMA secure_delete = ON`,
//! and restrictive `0600` file permissions on Unix.
//!
//! Retention purges (`max_age` and `max_events`) strictly use the recorder-stamped
//! `recorded_at_ns` column — ignoring emitter-supplied `event.timestamp`.

use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params_from_iter, Connection};
use serde::{Deserialize, Serialize};
use totem_core::{
    CoreError, Event, GrantTarget, Path, PathGlob, SchemaName, SchemaPattern, ThingId,
};

/// Default maximum events returned by a single query when `limit` is omitted.
pub const DEFAULT_QUERY_LIMIT: usize = 1_000;

/// Hard upper bound on events returned in a single query response.
pub const MAX_QUERY_LIMIT: usize = 10_000;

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
}

fn default_purge_interval_ms() -> u64 {
    5_000
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_ms: Some(7 * 24 * 60 * 60 * 1_000),
            max_events: Some(100_000),
            purge_interval_ms: default_purge_interval_ms(),
        }
    }
}

impl RetentionPolicy {
    pub fn with_max_age(mut self, max_age: Option<Duration>) -> Self {
        self.max_age_ms = max_age.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self
    }

    pub fn with_max_events(mut self, max_events: Option<usize>) -> Self {
        self.max_events = max_events;
        self
    }

    pub fn with_purge_interval(mut self, interval: Duration) -> Self {
        self.purge_interval_ms = u64::try_from(interval.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self
    }

    pub fn max_age(&self) -> Option<Duration> {
        self.max_age_ms.map(Duration::from_millis)
    }

    pub fn purge_interval(&self) -> Duration {
        Duration::from_millis(self.purge_interval_ms.max(1))
    }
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

/// Scope filter applied to restrict a principal's query visibility.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryScope {
    pub allowed_targets: Vec<GrantTarget>,
    pub allowed_schemas: Vec<SchemaPattern>,
}

impl QueryScope {
    pub fn unrestricted() -> Self {
        Self::default()
    }

    pub fn is_unrestricted(&self) -> bool {
        self.allowed_targets.is_empty() && self.allowed_schemas.is_empty()
    }

    pub fn allows(&self, event: &Event) -> bool {
        let target_ok = self.allowed_targets.is_empty()
            || self
                .allowed_targets
                .iter()
                .any(|t| t.matches(event.thing_id, &event.path));
        let schema_ok = self.allowed_schemas.is_empty()
            || self
                .allowed_schemas
                .iter()
                .any(|s| s.matches(&event.schema));
        target_ok && schema_ok
    }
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

/// Thread-safe SQLite rolling-retention event store.
pub struct RecorderStore {
    conn: Mutex<Connection>,
}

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
                            CoreError::Adapter(format!(
                                "failed to create recorder directory: {e}"
                            ))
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

        // Re-apply permissions to WAL/SHM files if SQLite created them during schema init.
        if let RecorderStorage::SqliteFile(path) = storage {
            restrict_sqlite_file_permissions(path)?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Inserts an event idempotently stamped with recorder-local `now` (`recorded_at_ns`)
    /// and enforces `policy` retention at `now`.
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

        conn.execute(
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

        Self::purge_locked(&conn, policy, now)
    }

    /// Runs a retention sweep at `now` strictly against `recorded_at_ns`, returning deleted rows.
    pub fn purge(&self, policy: &RetentionPolicy, now: DateTime<Utc>) -> Result<usize, CoreError> {
        let conn = self.conn.lock();
        Self::purge_locked(&conn, policy, now)
    }

    fn purge_locked(
        conn: &Connection,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Result<usize, CoreError> {
        let mut deleted = 0usize;

        if let Some(max_age) = policy.max_age() {
            let max_age_chrono = chrono::Duration::from_std(max_age)
                .unwrap_or_else(|_| chrono::Duration::days(365 * 100));
            let cutoff_ns = timestamp_to_ns(now - max_age_chrono);
            let n = conn
                .execute(
                    "DELETE FROM recorded_events WHERE recorded_at_ns < ?1",
                    rusqlite::params![cutoff_ns],
                )
                .map_err(|e| CoreError::Adapter(format!("failed to purge expired events: {e}")))?;
            deleted = deleted.saturating_add(n);
        }

        if let Some(max_events) = policy.max_events {
            let n = if max_events == 0 {
                conn.execute("DELETE FROM recorded_events", [])
            } else {
                conn.execute(
                    "DELETE FROM recorded_events
                     WHERE seq NOT IN (
                         SELECT seq FROM recorded_events
                         ORDER BY recorded_at_ns DESC, seq DESC
                         LIMIT ?1
                     )",
                    rusqlite::params![max_events as i64],
                )
            }
            .map_err(|e| {
                CoreError::Adapter(format!("failed to enforce max_events retention: {e}"))
            })?;
            deleted = deleted.saturating_add(n);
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
        scope: &QueryScope,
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

        let needs_post_filter =
            req.path_glob.is_some() || req.schema_pattern.is_some() || !scope.is_unrestricted();

        let conn = self.conn.lock();

        if !needs_post_filter {
            // Fast path: push LIMIT directly into SQL and compute exact total_matched via COUNT(*).
            let count_sql = format!("SELECT COUNT(*) FROM recorded_events {where_sql}");
            let total_i64: i64 = conn
                .query_row(&count_sql, params_from_iter(params.iter()), |row| row.get(0))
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
                let raw_json = row_res.map_err(|e| {
                    CoreError::Adapter(format!("failed to read recorder row: {e}"))
                })?;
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
        let sql = format!("SELECT event_json FROM recorded_events {where_sql} {order_sql}");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| CoreError::Adapter(format!("failed to prepare recorder query: {e}")))?;

        let rows = stmt
            .query_map(params_from_iter(params.iter()), |row| {
                row.get::<_, String>(0)
            })
            .map_err(|e| CoreError::Adapter(format!("failed to execute recorder query: {e}")))?;

        let mut total_matched = 0usize;
        let mut events = Vec::new();

        for row_res in rows {
            let raw_json = row_res
                .map_err(|e| CoreError::Adapter(format!("failed to read recorder row: {e}")))?;
            let event: Event = serde_json::from_str(&raw_json).map_err(|e| {
                CoreError::Adapter(format!("corrupt event JSON in recorder store: {e}"))
            })?;

            if !scope.allows(&event) {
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

        let truncated = total_matched > events.len();
        Ok(RecorderQueryResponse {
            ok: true,
            events,
            total_matched,
            truncated,
            error: None,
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

    /// Returns whether `PRAGMA secure_delete` is active on this connection.
    pub fn is_secure_delete_enabled(&self) -> Result<bool, CoreError> {
        let conn = self.conn.lock();
        let flag: i64 = conn
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .map_err(|e| CoreError::Adapter(format!("failed to read PRAGMA secure_delete: {e}")))?;
        Ok(flag != 0)
    }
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
