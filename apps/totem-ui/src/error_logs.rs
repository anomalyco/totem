//! Settings > General > Local error logs: strictly local-only redacted error log controls.
//!
//! Nothing here uploads or sends logs anywhere. Users can inspect the current status,
//! toggle collection on or off on their hub, copy the redacted plain-text export to their
//! clipboard, or clear saved log files on the hub.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One redacted warning or error entry from `GET /v1/admin/error-logs`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ErrorLogEntry {
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub message: String,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// Response payload from `GET /v1/admin/error-logs`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ErrorLogsSnapshot {
    pub enabled: bool,
    pub path: String,
    pub bytes: u64,
    pub total_entries: usize,
    #[serde(default)]
    pub entries: Vec<ErrorLogEntry>,
    #[serde(default)]
    pub text: String,
}

/// Response payload from `PUT /v1/admin/error-logs/settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct ErrorLogSettingsResponse {
    pub enabled: bool,
}

/// Response payload from `DELETE /v1/admin/error-logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct ErrorLogsClearResponse {
    pub cleared: bool,
    pub bytes: u64,
}

/// Loading and authorization state of the Local error logs section in Settings > General.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ErrorLogsStatus {
    /// Not loaded yet (demo home, offline, or Settings > General has not opened yet).
    #[default]
    Idle,
    /// Fetching `GET /v1/admin/error-logs`.
    Loading,
    /// Endpoint succeeded; owner or admin may view and manage local error logs.
    Ready(ErrorLogsSnapshot),
    /// Unauthorized (401/403) or unsupported by this hub (501); section stays hidden cleanly.
    Unavailable,
    /// Transient load error; shows a quiet retry prompt.
    Failed(String),
}

/// UI state for Settings > General > Local error logs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalErrorLogsUi {
    pub status: ErrorLogsStatus,
    /// `true` while `GET /v1/admin/error-logs` is in flight.
    pub loading: bool,
    /// `true` while a toggle (`PUT`) or clear (`DELETE`) request is in flight.
    pub busy: bool,
    /// Prior `enabled` value so a failed toggle reverts cleanly.
    pub pending_toggle_rollback: Option<bool>,
    /// Quiet inline status note (copy confirmation, clear confirmation, or error sentence).
    pub notice: Option<String>,
}

impl LocalErrorLogsUi {
    /// Clears hub-derived error log state when signing out or switching hubs.
    pub fn clear_hub_state(&mut self) {
        *self = Self::default();
    }

    /// Returns whether local error logging is enabled, once loaded.
    pub fn is_enabled(&self) -> Option<bool> {
        match &self.status {
            ErrorLogsStatus::Ready(snap) => Some(snap.enabled),
            _ => None,
        }
    }

    /// Returns a short human summary of stored entries and size, once loaded.
    pub fn status_summary(&self) -> Option<String> {
        let ErrorLogsStatus::Ready(snap) = &self.status else {
            return None;
        };
        if snap.total_entries == 0 {
            return Some("No errors recorded yet".to_owned());
        }
        let noun = if snap.total_entries == 1 {
            "entry"
        } else {
            "entries"
        };
        Some(format!(
            "{} {noun} ({})",
            snap.total_entries,
            format_bytes(snap.bytes)
        ))
    }

    /// Whether the Clear button should be active.
    pub fn can_clear(&self) -> bool {
        !self.busy
            && matches!(
                &self.status,
                ErrorLogsStatus::Ready(snap) if snap.total_entries > 0 || snap.bytes > 0
            )
    }

    /// Redacted plain-text export ready to copy to the clipboard.
    pub fn export_text_to_copy(&self) -> Option<&str> {
        match &self.status {
            ErrorLogsStatus::Ready(snap) if !snap.text.is_empty() => Some(snap.text.as_str()),
            _ => None,
        }
    }
}

/// Formats a byte count cleanly with no banned punctuation.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}