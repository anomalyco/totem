//! Strictly local-only, secret-redacted hub error logs: inspect recent entries, export
//! redacted plain text, clear the files on disk, or toggle collection at runtime.
//!
//! Only the hub owner or an admin may call these routes; other household roles receive
//! `403 root_only`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// One redacted `WARN` or `ERROR` entry stored in `errors.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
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

/// Query parameters for `GET /v1/admin/error-logs`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, IntoParams, ToSchema)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct ErrorLogsQuery {
    /// Maximum number of recent entries to return (default 200, capped at 500).
    pub limit: Option<usize>,
}

/// Response body for `GET /v1/admin/error-logs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ErrorLogsResponse {
    /// Whether local error log collection is currently enabled.
    pub enabled: bool,
    /// Local path of `<data_dir>/logs/errors.jsonl`.
    pub path: String,
    /// Total bytes currently stored across `errors.jsonl` and `errors.1.jsonl`.
    pub bytes: u64,
    /// Total number of valid entries currently stored across both files.
    pub total_entries: usize,
    /// Recent entries in oldest-to-newest order.
    pub entries: Vec<ErrorLogEntry>,
    /// Shareable redacted plain-text export.
    pub text: String,
}

/// Request body for `PUT /v1/admin/error-logs/settings`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErrorLogSettingsRequest {
    /// Whether local error log collection should be enabled.
    pub enabled: bool,
}

/// Response body for `PUT /v1/admin/error-logs/settings`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ErrorLogSettingsResponse {
    /// Updated live setting value.
    pub enabled: bool,
}

/// Response body for `DELETE /v1/admin/error-logs`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ErrorLogsClearResponse {
    /// Always `true` once the log files are cleared.
    pub cleared: bool,
    /// Bytes remaining on disk after clearing (always `0`).
    pub bytes: u64,
}
