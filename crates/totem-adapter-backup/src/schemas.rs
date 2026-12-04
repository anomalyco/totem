//! Versioned Totem schema descriptors and typed payloads for `totem-adapter-backup`.
//!
//! Four request schemas and one retained status schema are declared:
//!
//! | Schema | Retained | Safety class |
//! | --- | --- | --- |
//! | `backup.create.request@1` | no | `Standard` |
//! | `backup.list.request@1` | no | `Standard` |
//! | `backup.verify.request@1` | no | `Standard` |
//! | `backup.restore.request@1` | no | `Critical` |
//! | `backup.status@1` | yes | `Standard` |
//!
//! The JSON Schema bodies are deliberately permissive objects: a correlated response reuses the
//! schema name of its request, so both shapes are documented in one body, no
//! `additionalProperties: false` is declared and no `required` list is enforced. Payloads are
//! validated by the typed Rust structs instead.
//!
//! Every **request** struct carries `#[serde(deny_unknown_fields)]`, so a misspelled field is
//! rejected rather than silently ignored. That matters most for `backup.restore.request@1`, where
//! a payload such as `{"dryRun": true, "overwrite": true}` would otherwise deserialise with
//! `dry_run = false` and turn a dry run into a real, overwriting restore on a `Critical` schema.
//! The response structs share the schema name of their request, so they must stay permissive: a
//! client that sends a response back, or a future response field, must never be rejected because
//! of this guard.
//!
//! Secrets never appear in any of these payloads (RULES.md rule 4): a request carries only an
//! opaque `key_id`, never passphrase material.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

use crate::format::ManifestFile;
use crate::store::ArchiveSummary;

/// Canonical schema name for `backup.create.request@1`.
pub fn backup_create_request_name() -> SchemaName {
    SchemaName::parse("backup.create.request@1").expect("static schema name is valid")
}

/// Canonical schema name for `backup.list.request@1`.
pub fn backup_list_request_name() -> SchemaName {
    SchemaName::parse("backup.list.request@1").expect("static schema name is valid")
}

/// Canonical schema name for `backup.verify.request@1`.
pub fn backup_verify_request_name() -> SchemaName {
    SchemaName::parse("backup.verify.request@1").expect("static schema name is valid")
}

/// Canonical schema name for `backup.restore.request@1` (`SafetyClass::Critical`).
pub fn backup_restore_request_name() -> SchemaName {
    SchemaName::parse("backup.restore.request@1").expect("static schema name is valid")
}

/// Canonical schema name for `backup.status@1` (retained).
pub fn backup_status_name() -> SchemaName {
    SchemaName::parse("backup.status@1").expect("static schema name is valid")
}

/// Descriptor for `backup.create.request@1` (non-retained, [`SafetyClass::Standard`]).
///
/// Used for both the create request and its correlated response.
pub fn backup_create_request_schema() -> Schema {
    Schema::new(
        backup_create_request_name(),
        json!({
            "type": "object",
            "properties": {
                "key_id": {
                    "type": "string",
                    "description": "Request: opaque passphrase key id ([a-z0-9_-]{1,64}); never passphrase material."
                },
                "label": {
                    "type": "string",
                    "description": "Request: optional human-readable label stored in the authenticated archive header."
                },
                "include_recorder": {
                    "type": "boolean",
                    "description": "Request: include recorder.db in the bundle; defaults to the adapter configuration."
                },
                "retention_keep": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Request: override the configured retention count for this create; defaults to the adapter configuration."
                },
                "ok": {
                    "type": "boolean",
                    "description": "Response: true when the archive was created and written atomically."
                },
                "archive": {
                    "type": "string",
                    "description": "Response: file name of the created archive inside the backup store."
                },
                "format_version": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Response: .totembak container format version."
                },
                "file_count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Response: number of files recorded in the authenticated manifest."
                },
                "total_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Response: total plaintext bytes of all archived files."
                },
                "archive_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Response: size of the written archive file in bytes."
                },
                "manifest_sha256": {
                    "type": "string",
                    "description": "Response: lowercase hex SHA-256 of the canonical manifest bytes."
                },
                "created_at": {
                    "type": "string",
                    "format": "date-time",
                    "description": "Response: archive creation timestamp in UTC."
                },
                "included": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Response: relative paths included in the archive, sorted."
                },
                "skipped": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Response: requested top-level entries that did not exist, sorted."
                },
                "pruned": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Response: archive names deleted by retention pruning, sorted."
                }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Create an encrypted, passphrase-protected .totembak backup archive")
}

/// Descriptor for `backup.list.request@1` (non-retained, [`SafetyClass::Standard`]).
///
/// Used for both the list request (an empty object) and its correlated response.
pub fn backup_list_request_schema() -> Schema {
    Schema::new(
        backup_list_request_name(),
        json!({
            "type": "object",
            "properties": {
                "ok": {
                    "type": "boolean",
                    "description": "Response: true when the store was listed successfully."
                },
                "count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Response: number of archives in the store."
                },
                "archives": {
                    "type": "array",
                    "description": "Response: archive summaries, newest first.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {
                                "type": "string",
                                "description": "Archive file name inside the backup store."
                            },
                            "size_bytes": {
                                "type": "integer",
                                "minimum": 0,
                                "description": "Archive size in bytes."
                            },
                            "modified_at": {
                                "type": "string",
                                "format": "date-time",
                                "description": "Last modification time of the archive file in UTC."
                            }
                        }
                    }
                }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("List the backup archives currently held in the backup store")
}

/// Descriptor for `backup.verify.request@1` (non-retained, [`SafetyClass::Standard`]).
///
/// Used for both the verify request and its correlated response.
pub fn backup_verify_request_schema() -> Schema {
    Schema::new(
        backup_verify_request_name(),
        json!({
            "type": "object",
            "properties": {
                "key_id": {
                    "type": "string",
                    "description": "Request: opaque passphrase key id ([a-z0-9_-]{1,64}); never passphrase material."
                },
                "archive": {
                    "type": "string",
                    "description": "Request and response: archive file name inside the backup store."
                },
                "ok": {
                    "type": "boolean",
                    "description": "Response: true when every integrity check passed."
                },
                "format_version": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Response: .totembak container format version."
                },
                "file_count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Response: number of files recorded in the authenticated manifest."
                },
                "total_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Response: total plaintext bytes of all archived files."
                },
                "manifest_sha256": {
                    "type": "string",
                    "description": "Response: lowercase hex SHA-256 of the canonical manifest bytes."
                },
                "created_at": {
                    "type": "string",
                    "format": "date-time",
                    "description": "Response: archive creation timestamp in UTC."
                },
                "files": {
                    "type": "array",
                    "description": "Response: authenticated per-file manifest entries in manifest order.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Relative path of the file inside the archive."
                            },
                            "size": {
                                "type": "integer",
                                "minimum": 0,
                                "description": "File size in bytes as recorded in the manifest."
                            },
                            "sha256": {
                                "type": "string",
                                "description": "Lowercase hex SHA-256 of the file contents."
                            }
                        }
                    }
                }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Authenticate and fully integrity-check a backup archive without writing anything")
}

/// Descriptor for `backup.restore.request@1` (non-retained, [`SafetyClass::Critical`]).
///
/// Used for both the restore request and its correlated response. Restore is classified
/// `Critical` because it replaces a live Totem data directory.
pub fn backup_restore_request_schema() -> Schema {
    Schema::new(
        backup_restore_request_name(),
        json!({
            "type": "object",
            "properties": {
                "key_id": {
                    "type": "string",
                    "description": "Request: opaque passphrase key id ([a-z0-9_-]{1,64}); never passphrase material."
                },
                "archive": {
                    "type": "string",
                    "description": "Request and response: archive file name inside the backup store."
                },
                "target_dir": {
                    "type": "string",
                    "description": "Request and response: absolute host directory the archive is restored into."
                },
                "overwrite": {
                    "type": "boolean",
                    "description": "Request: allow replacing an existing target directory; defaults to false."
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "Request: verify and report the file list without touching the filesystem; defaults to false."
                },
                "ok": {
                    "type": "boolean",
                    "description": "Response: true when the restore (or dry run) completed."
                },
                "restored_files": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Response: relative paths restored (or that would be restored), sorted."
                },
                "total_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Response: total plaintext bytes restored."
                },
                "manifest_sha256": {
                    "type": "string",
                    "description": "Response: lowercase hex SHA-256 of the canonical manifest bytes."
                }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Critical)
    .with_description("Restore a verified backup archive into a host directory (SafetyClass::Critical)")
}

/// Descriptor for `backup.status@1` (retained, [`SafetyClass::Standard`]).
pub fn backup_status_schema() -> Schema {
    Schema::new(
        backup_status_name(),
        json!({
            "type": "object",
            "properties": {
                "state": {
                    "type": "string",
                    "enum": ["idle", "busy", "error"],
                    "description": "Adapter state: idle, busy while an operation holds the lock, or error after a failure."
                },
                "archive_count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Number of archives currently in the backup store."
                },
                "total_archive_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Total size in bytes of all archives in the backup store."
                },
                "retention_keep": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Configured number of newest archives retained by pruning."
                },
                "format_version": {
                    "type": "integer",
                    "minimum": 1,
                    "description": ".totembak container format version written by this adapter."
                },
                "last_backup_at": {
                    "type": "string",
                    "format": "date-time",
                    "description": "Creation timestamp of the most recent successful backup, when there is one."
                },
                "last_error": {
                    "type": "string",
                    "description": "Message of the most recent failure, when there is one. Never contains secret material."
                },
                "source_root_present": {
                    "type": "boolean",
                    "description": "True when the configured source root exists on this host."
                }
            }
        }),
    )
    .with_retained(true)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained status of the backup adapter: store inventory, retention and last outcome")
}

/// Payload of a `backup.create.request@1` request.
///
/// Only the opaque `key_id` travels on the bus; the passphrase itself is resolved inside the
/// adapter (RULES.md rule 4).
///
/// Unknown fields are rejected, so a misspelled option fails the request instead of being
/// silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCreateRequest {
    /// Opaque passphrase key id, `[a-z0-9_-]{1,64}`. Never passphrase material.
    pub key_id: String,
    /// Optional human-readable label stored in the authenticated archive header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Include `recorder.db` in the bundle; defaults to the adapter configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_recorder: Option<bool>,
    /// Override the configured retention count for this create; defaults to the configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_keep: Option<u32>,
}

/// Payload of the correlated `backup.create.request@1` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCreateResponse {
    /// `true` when the archive was created and written atomically.
    pub ok: bool,
    /// File name of the created archive inside the backup store.
    pub archive: String,
    /// `.totembak` container format version.
    pub format_version: u32,
    /// Number of files recorded in the authenticated manifest.
    pub file_count: u32,
    /// Total plaintext bytes of all archived files.
    pub total_bytes: u64,
    /// Size of the written archive file in bytes.
    pub archive_bytes: u64,
    /// Lowercase hex SHA-256 of the canonical manifest bytes.
    pub manifest_sha256: String,
    /// Archive creation timestamp in UTC.
    pub created_at: DateTime<Utc>,
    /// Relative paths included in the archive, sorted.
    pub included: Vec<String>,
    /// Requested top-level entries that did not exist, sorted.
    pub skipped: Vec<String>,
    /// Archive names deleted by retention pruning, sorted.
    pub pruned: Vec<String>,
}

/// Payload of a `backup.list.request@1` request (no fields).
///
/// Unknown fields are rejected: the request has no options at all, so anything in the payload is
/// a mistake worth reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupListRequest {}

/// Payload of the correlated `backup.list.request@1` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupListResponse {
    /// `true` when the store was listed successfully.
    pub ok: bool,
    /// Number of archives in the store.
    pub count: usize,
    /// Archive summaries, newest first.
    pub archives: Vec<ArchiveSummary>,
}

/// Payload of a `backup.verify.request@1` request.
///
/// Unknown fields are rejected, so a misspelled field fails the request instead of being silently
/// dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupVerifyRequest {
    /// Opaque passphrase key id, `[a-z0-9_-]{1,64}`. Never passphrase material.
    pub key_id: String,
    /// Archive file name inside the backup store.
    pub archive: String,
}

/// Payload of the correlated `backup.verify.request@1` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupVerifyResponse {
    /// `true` when every integrity check passed.
    pub ok: bool,
    /// Archive file name that was verified.
    pub archive: String,
    /// `.totembak` container format version.
    pub format_version: u32,
    /// Number of files recorded in the authenticated manifest.
    pub file_count: u32,
    /// Total plaintext bytes of all archived files.
    pub total_bytes: u64,
    /// Lowercase hex SHA-256 of the canonical manifest bytes.
    pub manifest_sha256: String,
    /// Archive creation timestamp in UTC.
    pub created_at: DateTime<Utc>,
    /// Authenticated per-file manifest entries in manifest order.
    pub files: Vec<ManifestFile>,
}

/// Payload of a `backup.restore.request@1` request (`SafetyClass::Critical`).
///
/// Unknown fields are rejected. This is the guard that stops a misspelled `dry_run` (for example
/// `dryRun` or `dry-run`) from deserialising as `dry_run = false` and turning a dry run into a
/// real, possibly overwriting, restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRestoreRequest {
    /// Opaque passphrase key id, `[a-z0-9_-]{1,64}`. Never passphrase material.
    pub key_id: String,
    /// Archive file name inside the backup store.
    pub archive: String,
    /// Absolute host directory the archive is restored into.
    pub target_dir: String,
    /// Allow replacing an existing target directory; defaults to `false`.
    #[serde(default)]
    pub overwrite: bool,
    /// Verify and report the file list without touching the filesystem; defaults to `false`.
    #[serde(default)]
    pub dry_run: bool,
}

/// Payload of the correlated `backup.restore.request@1` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRestoreResponse {
    /// `true` when the restore (or dry run) completed.
    pub ok: bool,
    /// Archive file name that was restored.
    pub archive: String,
    /// Absolute host directory that was restored into.
    pub target_dir: String,
    /// `true` when this was a dry run and nothing was written.
    pub dry_run: bool,
    /// Relative paths restored (or that would be restored), sorted.
    pub restored_files: Vec<String>,
    /// Total plaintext bytes restored.
    pub total_bytes: u64,
    /// Lowercase hex SHA-256 of the canonical manifest bytes.
    pub manifest_sha256: String,
}

/// Payload of the retained `backup.status@1` fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStatus {
    /// Adapter state: `idle`, `busy` or `error`.
    pub state: String,
    /// Number of archives currently in the backup store.
    pub archive_count: usize,
    /// Total size in bytes of all archives in the backup store.
    pub total_archive_bytes: u64,
    /// Configured number of newest archives retained by pruning.
    pub retention_keep: usize,
    /// `.totembak` container format version written by this adapter.
    pub format_version: u32,
    /// Creation timestamp of the most recent successful backup, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<DateTime<Utc>>,
    /// Message of the most recent failure, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// `true` when the configured source root exists on this host.
    pub source_root_present: bool,
}

impl TypedSchema for BackupCreateRequest {
    fn schema_name() -> SchemaName {
        backup_create_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_create_request_schema()
    }
}

impl TypedSchema for BackupCreateResponse {
    fn schema_name() -> SchemaName {
        backup_create_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_create_request_schema()
    }
}

impl TypedSchema for BackupListRequest {
    fn schema_name() -> SchemaName {
        backup_list_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_list_request_schema()
    }
}

impl TypedSchema for BackupListResponse {
    fn schema_name() -> SchemaName {
        backup_list_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_list_request_schema()
    }
}

impl TypedSchema for BackupVerifyRequest {
    fn schema_name() -> SchemaName {
        backup_verify_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_verify_request_schema()
    }
}

impl TypedSchema for BackupVerifyResponse {
    fn schema_name() -> SchemaName {
        backup_verify_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_verify_request_schema()
    }
}

impl TypedSchema for BackupRestoreRequest {
    fn schema_name() -> SchemaName {
        backup_restore_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_restore_request_schema()
    }
}

impl TypedSchema for BackupRestoreResponse {
    fn schema_name() -> SchemaName {
        backup_restore_request_name()
    }

    fn schema_descriptor() -> Schema {
        backup_restore_request_schema()
    }
}

impl TypedSchema for BackupStatus {
    fn schema_name() -> SchemaName {
        backup_status_name()
    }

    fn schema_descriptor() -> Schema {
        backup_status_schema()
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests for the request payload guards.

    use super::*;

    /// Asserts that `value` does not deserialise into `T`.
    fn assert_unknown_field_rejected<T>(value: &serde_json::Value)
    where
        T: serde::de::DeserializeOwned + std::fmt::Debug,
    {
        let err = serde_json::from_value::<T>(value.clone())
            .expect_err("an unknown field must be rejected");
        assert!(
            err.to_string().contains("unknown field"),
            "expected an unknown-field rejection, got {err}"
        );
    }

    /// Asserts that `value` round-trips through JSON into `T` and back unchanged.
    fn assert_round_trip<T>(value: &T)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let encoded = serde_json::to_value(value).expect("the payload encodes");
        let decoded: T = serde_json::from_value(encoded).expect("the payload decodes");
        assert_eq!(&decoded, value);
    }

    #[test]
    fn create_request_rejects_an_unknown_field() {
        let good = BackupCreateRequest {
            key_id: "backup-main".to_string(),
            label: Some("fixture".to_string()),
            include_recorder: Some(true),
            retention_keep: None,
        };
        assert_round_trip(&good);
        for hostile in [
            json!({ "key_id": "backup-main", "retentionKeep": 1 }),
            json!({ "key_id": "backup-main", "include-recorder": true }),
            json!({ "key_id": "backup-main", "extra": null }),
        ] {
            assert_unknown_field_rejected::<BackupCreateRequest>(&hostile);
        }
    }

    #[test]
    fn list_request_rejects_an_unknown_field() {
        assert_round_trip(&BackupListRequest {});
        for hostile in [
            json!({ "archive": "totem-backup-x.totembak" }),
            json!({ "limit": 10 }),
        ] {
            assert_unknown_field_rejected::<BackupListRequest>(&hostile);
        }
    }

    #[test]
    fn verify_request_rejects_an_unknown_field() {
        let good = BackupVerifyRequest {
            key_id: "backup-main".to_string(),
            archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
        };
        assert_round_trip(&good);
        for hostile in [
            json!({ "key_id": "backup-main", "archive": "a.totembak", "keyId": "backup-main" }),
            json!({ "key_id": "backup-main", "archive": "a.totembak", "deep": true }),
        ] {
            assert_unknown_field_rejected::<BackupVerifyRequest>(&hostile);
        }
    }

    #[test]
    fn restore_request_rejects_a_misspelled_dry_run_flag() {
        let good = BackupRestoreRequest {
            key_id: "backup-main".to_string(),
            archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
            target_dir: "/test/thing-a".to_string(),
            overwrite: false,
            dry_run: true,
        };
        assert_round_trip(&good);
        for hostile in [
            json!({
                "key_id": "backup-main",
                "archive": "a.totembak",
                "target_dir": "/test/thing-a",
                "overwrite": true,
                "dryRun": true
            }),
            json!({
                "key_id": "backup-main",
                "archive": "a.totembak",
                "target_dir": "/test/thing-a",
                "dry-run": true
            }),
        ] {
            assert_unknown_field_rejected::<BackupRestoreRequest>(&hostile);
        }
    }

    #[test]
    fn response_payloads_stay_permissive_and_round_trip() {
        assert_round_trip(&BackupCreateResponse {
            ok: true,
            archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
            format_version: 1,
            file_count: 1,
            total_bytes: 3,
            archive_bytes: 64,
            manifest_sha256: "0".repeat(64),
            created_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0)
                .expect("the fixed timestamp is valid"),
            included: vec!["state.db".to_string()],
            skipped: Vec::new(),
            pruned: Vec::new(),
        });
        assert_round_trip(&BackupListResponse {
            ok: true,
            count: 0,
            archives: Vec::new(),
        });
        assert_round_trip(&BackupVerifyResponse {
            ok: true,
            archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
            format_version: 1,
            file_count: 0,
            total_bytes: 0,
            manifest_sha256: "0".repeat(64),
            created_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0)
                .expect("the fixed timestamp is valid"),
            files: Vec::new(),
        });
        assert_round_trip(&BackupRestoreResponse {
            ok: true,
            archive: "totem-backup-20260101T000000.000Z-deadbeef.totembak".to_string(),
            target_dir: "/test/thing-a".to_string(),
            dry_run: false,
            restored_files: vec!["state.db".to_string()],
            total_bytes: 3,
            manifest_sha256: "0".repeat(64),
        });
        assert_round_trip(&BackupStatus {
            state: "idle".to_string(),
            archive_count: 0,
            total_archive_bytes: 0,
            retention_keep: 5,
            format_version: 1,
            last_backup_at: None,
            last_error: None,
            source_root_present: true,
        });

        // A response shares its request's schema name, so it must tolerate fields a future build
        // adds: an unknown field on a response is accepted, never rejected.
        let future: BackupListResponse = serde_json::from_value(json!({
            "ok": true,
            "count": 0,
            "archives": [],
            "future_field": 1
        }))
        .expect("a response stays permissive");
        assert!(future.ok);
    }
}
