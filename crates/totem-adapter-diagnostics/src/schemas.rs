//! Versioned schema descriptors and typed payloads owned by the diagnostics adapter.
//!
//! Three schemas are declared:
//!
//! | Schema | Retained | Safety | Purpose |
//! | --- | --- | --- | --- |
//! | `device.health@1` | no | `Standard` | Per-subject liveness fact emitted on state change |
//! | `system.health@1` | yes | `Standard` | Retained bus/system telemetry fact |
//! | `diagnostics.export.request@1` | no | `Standard` | Support-bundle request and its response |
//!
//! # Retention
//!
//! `device.health@1` is deliberately **not** retained. Every subject's fact is emitted on the one
//! health Thing this adapter mounts, and the bus retains the latest event per
//! `(ThingId, SchemaName)`. A retained flag would therefore keep exactly one subject's health -
//! whichever changed state last - and a subscriber that connects later would be handed that one
//! arbitrary subject while never learning the others from the stream. The retained flag would
//! promise a per-subject last-value replay the wiring cannot deliver.
//!
//! The snapshot surfaces are instead:
//!
//! - the retained `system.health@1` fact, which carries the aggregate liveness counts and bus
//!   telemetry, and
//! - `diagnostics.export.request@1`, whose response carries the full, redacted per-subject table.
//!
//! A consumer that needs the current state of a specific subject asks for an export rather than
//! relying on a retained replay.
//!
//! # Naming exception (RULES.md rule 10)
//!
//! RULES.md rule 10 fixes the vocabulary as adapter, flow, thing, event, path, schema, route and
//! grant - explicitly *not* device. The schema name `device.health@1` (and the payload type
//! [`DeviceHealth`]) is a deliberate, brief-mandated exception to that rule: the name was
//! specified for this work and is kept so the mandated wire contract does not change. No other
//! crate in the workspace uses `device` in a schema name, and nothing in the payload depends on
//! the word (it reports `subject_path` and the "observed Thing"). The recommended follow-up is to
//! rename it to `thing.health@1` / `ThingHealth` before the first release, which needs a decision
//! record in `docs/decisions` because it is a public, versioned schema name.
//!
//! Every JSON Schema body is a permissive object: it lists the properties it documents and
//! deliberately omits `additionalProperties: false` and `required`. This is required because
//! the correlated response to `diagnostics.export.request@1` reuses the request's schema name
//! (see [`DiagnosticsExportResponse`]), so one descriptor has to describe both shapes.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

use crate::bundle::DiagnosticsBundle;
use crate::liveness::HealthState;

/// Canonical schema name for `device.health@1`.
///
/// The name is a brief-mandated exception to RULES.md rule 10; see the module documentation for
/// the reasoning and the recommended rename to `thing.health@1` before the first release.
pub fn device_health_name() -> SchemaName {
    SchemaName::parse("device.health@1").expect("static schema valid")
}

/// Canonical schema name for `system.health@1`.
pub fn system_health_name() -> SchemaName {
    SchemaName::parse("system.health@1").expect("static schema valid")
}

/// Canonical schema name for `diagnostics.export.request@1`.
pub fn diagnostics_export_request_name() -> SchemaName {
    SchemaName::parse("diagnostics.export.request@1").expect("static schema valid")
}

/// Descriptor for `device.health@1` (non-retained, [`SafetyClass::Standard`]).
///
/// Emitted on the adapter's health Thing whenever a tracked subject Thing changes liveness
/// state. The body is permissive (no `required`, no `additionalProperties: false`) so later
/// minor additions never invalidate an older consumer.
///
/// Not retained: all subjects share one health Thing and the bus retains per
/// `(ThingId, SchemaName)`, so a retained flag would keep only the last subject that changed
/// state. The retained `system.health@1` fact and the `diagnostics.export.request@1` response are
/// the snapshot surfaces (see the module documentation).
pub fn device_health_schema() -> Schema {
    Schema::new(
        device_health_name(),
        json!({
            "type": "object",
            "properties": {
                "subject_path": { "type": "string" },
                "subject_thing_id": { "type": "string" },
                "state": { "type": "string", "enum": ["online", "stale", "offline"] },
                "last_seen": { "type": "string", "format": "date-time" },
                "missed_intervals": { "type": "integer", "minimum": 0 },
                "observed_events": { "type": "integer", "minimum": 0 },
                "last_schema": { "type": ["string", "null"] },
                "evaluated_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Liveness state of one observed Thing: online, stale or offline")
}

/// Descriptor for `system.health@1` (retained, [`SafetyClass::Standard`]).
///
/// Retained so a late subscriber always sees the current aggregate health and bus telemetry
/// without waiting for the next evaluation tick. Together with the
/// `diagnostics.export.request@1` response this is the snapshot surface for liveness, because
/// `device.health@1` is not retained.
pub fn system_health_schema() -> Schema {
    Schema::new(
        system_health_name(),
        json!({
            "type": "object",
            "properties": {
                "state": { "type": "string", "enum": ["online", "stale", "offline"] },
                "tracked_subjects": { "type": "integer", "minimum": 0 },
                "online": { "type": "integer", "minimum": 0 },
                "stale": { "type": "integer", "minimum": 0 },
                "offline": { "type": "integer", "minimum": 0 },
                "evicted_subjects": { "type": "integer", "minimum": 0 },
                "observed_events": { "type": "integer", "minimum": 0 },
                "uptime_ms": { "type": "integer", "minimum": 0 },
                "evaluated_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Aggregate liveness counts and bus telemetry for the diagnostics adapter")
}

/// Descriptor for `diagnostics.export.request@1` (non-retained, [`SafetyClass::Standard`]).
///
/// The body documents both the request properties (`include_subjects`, `max_subjects`) and the
/// response properties (`ok`, `bundle`), because the correlated response reuses this schema
/// name. It stays permissive for the same reason.
pub fn diagnostics_export_request_schema() -> Schema {
    Schema::new(
        diagnostics_export_request_name(),
        json!({
            "type": "object",
            "properties": {
                "include_subjects": { "type": "boolean" },
                "max_subjects": { "type": ["integer", "null"], "minimum": 0 },
                "ok": { "type": "boolean" },
                "bundle": { "type": "object" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Request for a redacted diagnostics support bundle, and its response")
}

/// Payload for `device.health@1`: the liveness of one observed Thing.
///
/// The type name is part of the brief-mandated `device.health@1` exception to RULES.md rule 10;
/// see the module documentation for the recommended rename to `thing.health@1` / `ThingHealth`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceHealth {
    /// Path of the observed subject Thing.
    pub subject_path: String,
    /// Immutable Thing id of the observed subject Thing.
    pub subject_thing_id: String,
    /// Liveness state at [`DeviceHealth::evaluated_at`].
    pub state: HealthState,
    /// Timestamp of the last fact observed for the subject (monotonic, never moves backwards).
    pub last_seen: DateTime<Utc>,
    /// Whole expected intervals missed since `last_seen`.
    pub missed_intervals: u32,
    /// Number of facts observed for the subject since tracking began.
    pub observed_events: u64,
    /// Schema name of the last observed fact, when any has been observed.
    pub last_schema: Option<String>,
    /// Timestamp of the evaluation that produced this state.
    pub evaluated_at: DateTime<Utc>,
}

impl TypedSchema for DeviceHealth {
    fn schema_name() -> SchemaName {
        device_health_name()
    }

    fn schema_descriptor() -> Schema {
        device_health_schema()
    }
}

/// Payload for `system.health@1`: aggregate liveness plus adapter telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemHealth {
    /// Worst state across all tracked subjects (`online` when nothing is tracked).
    pub state: HealthState,
    /// Number of subjects currently tracked.
    pub tracked_subjects: usize,
    /// Number of tracked subjects in the `online` state.
    pub online: usize,
    /// Number of tracked subjects in the `stale` state.
    pub stale: usize,
    /// Number of tracked subjects in the `offline` state.
    pub offline: usize,
    /// Number of subjects the liveness tracker has evicted to stay within
    /// [`crate::liveness::LivenessPolicy::max_tracked`] since the adapter started.
    ///
    /// Eviction is the only way a subject leaves the watchdog without an explicit removal, so
    /// this counter is what keeps a disappearing subject observable (RULES.md rule 4). It never
    /// decreases and saturates instead of wrapping; the adapter fills it from
    /// [`crate::liveness::LivenessTracker::evicted_total`].
    ///
    /// Deserializes to `0` when a payload omits it, so an `system.health@1` fact produced before
    /// this field existed still parses.
    #[serde(default)]
    pub evicted_subjects: u64,
    /// Total number of events observed on the bus by this adapter.
    pub observed_events: u64,
    /// Milliseconds elapsed since the adapter started.
    pub uptime_ms: u64,
    /// Timestamp of the evaluation that produced this snapshot.
    pub evaluated_at: DateTime<Utc>,
}

impl TypedSchema for SystemHealth {
    fn schema_name() -> SchemaName {
        system_health_name()
    }

    fn schema_descriptor() -> Schema {
        system_health_schema()
    }
}

/// Serde default for [`DiagnosticsExportRequest::include_subjects`] (`true`).
fn default_include_subjects() -> bool {
    true
}

/// Payload for `diagnostics.export.request@1`: what the caller wants in the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsExportRequest {
    /// Include the per-subject liveness rows. Defaults to `true` when absent.
    #[serde(default = "default_include_subjects")]
    pub include_subjects: bool,
    /// Upper bound on the number of subject rows to include. `None` means "no caller limit"
    /// (the adapter's own bounds still apply).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_subjects: Option<u32>,
}

impl TypedSchema for DiagnosticsExportRequest {
    fn schema_name() -> SchemaName {
        diagnostics_export_request_name()
    }

    fn schema_descriptor() -> Schema {
        diagnostics_export_request_schema()
    }
}

/// Correlated response to `diagnostics.export.request@1`.
///
/// It intentionally reuses the request's schema name, which is why
/// [`diagnostics_export_request_schema`] is a permissive object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsExportResponse {
    /// `true` when a bundle was produced. A refusal is reported as `adapter.error@1` instead.
    pub ok: bool,
    /// The redacted, deterministic support bundle.
    pub bundle: DiagnosticsBundle,
}

impl TypedSchema for DiagnosticsExportResponse {
    fn schema_name() -> SchemaName {
        diagnostics_export_request_name()
    }

    fn schema_descriptor() -> Schema {
        diagnostics_export_request_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_health_is_not_retained_and_system_health_is() {
        // Every subject's fact is emitted on one Thing and the bus retains per
        // `(ThingId, SchemaName)`, so retaining `device.health@1` would keep only the last subject
        // that changed state. The snapshot surfaces are the retained `system.health@1` fact and
        // the export response.
        assert!(!device_health_schema().retained);
        assert!(system_health_schema().retained);
        assert!(!diagnostics_export_request_schema().retained);
        assert_eq!(device_health_schema().name, device_health_name());
        assert_eq!(system_health_schema().name, system_health_name());
    }

    #[test]
    fn system_health_schema_documents_the_eviction_counter() {
        let schema = system_health_schema();
        let documented = schema
            .json_schema
            .get("properties")
            .and_then(|properties| properties.get("evicted_subjects"));
        assert!(
            documented.is_some(),
            "the descriptor must document evicted_subjects"
        );
    }

    #[test]
    fn a_system_health_payload_without_the_counter_still_deserialises() {
        let legacy = json!({
            "state": "online",
            "tracked_subjects": 2,
            "online": 2,
            "stale": 0,
            "offline": 0,
            "observed_events": 12,
            "uptime_ms": 3_600_000,
            "evaluated_at": "2026-01-01T00:00:00Z",
        });
        let parsed: SystemHealth =
            serde_json::from_value(legacy).expect("a payload without evicted_subjects parses");
        assert_eq!(parsed.evicted_subjects, 0);
        assert_eq!(parsed.tracked_subjects, 2);
    }

    #[test]
    fn the_eviction_counter_round_trips() {
        let health = SystemHealth {
            state: HealthState::Online,
            tracked_subjects: 1,
            online: 1,
            stale: 0,
            offline: 0,
            evicted_subjects: 7,
            observed_events: 12,
            uptime_ms: 3_600_000,
            evaluated_at: DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
                .expect("static timestamp parses")
                .with_timezone(&Utc),
        };
        let text = serde_json::to_string(&health).expect("the payload serialises");
        let parsed: SystemHealth = serde_json::from_str(&text).expect("the payload parses back");
        assert_eq!(parsed, health);
    }
}
