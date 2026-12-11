//! Versioned schemas and typed payloads owned by the health adapter.
//!
//! | Schema | Retained | Safety | Purpose |
//! | --- | --- | --- | --- |
//! | `battery.summary@1` | yes | `Standard` | Battery inventory, low devices and shopping list |
//! | `battery.alert@1` | no | `Standard` | One low/recovered threshold crossing |
//! | `battery.replaced.request@1` | no | `Standard` | Reset a battery's alert after replacement |
//! | `health.stale@1` | no | `Standard` | One stale/online watchdog transition |
//! | `health.audit@1` | yes | `Standard` | Dangling targets, unroomed and stale Things |
//! | `health.time_in_state@1` | no | `Standard` | State change or elapsed-time milestone |
//!
//! Every schema is [`SafetyClass::Standard`]. This adapter never actuates hardware: replacing
//! a battery is recorded in local metadata and resets a local alert latch, nothing is written
//! to another adapter. A consumer that acts on a battery alert (ordering cells, opening a
//! cover) does so downstream in its own Flow with its own grants.
//!
//! `battery.summary@1` and `health.audit@1` are retained so a late subscriber always sees the
//! latest report. The per-subject schemas are not retained: every subject shares one Thing per
//! schema, and the bus retains only the latest event per `(ThingId, SchemaName)`, so retaining
//! them would promise a per-subject replay the wiring cannot deliver.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

// ---------------------------------------------------------------------------
// Schema names
// ---------------------------------------------------------------------------

/// Canonical schema name for `battery.summary@1`.
pub fn battery_summary_name() -> SchemaName {
    SchemaName::parse("battery.summary@1").expect("static schema valid")
}

/// Canonical schema name for `battery.alert@1`.
pub fn battery_alert_name() -> SchemaName {
    SchemaName::parse("battery.alert@1").expect("static schema valid")
}

/// Canonical schema name for `battery.replaced.request@1`.
pub fn battery_replaced_request_name() -> SchemaName {
    SchemaName::parse("battery.replaced.request@1").expect("static schema valid")
}

/// Canonical schema name for `health.stale@1`.
pub fn health_stale_name() -> SchemaName {
    SchemaName::parse("health.stale@1").expect("static schema valid")
}

/// Canonical schema name for `health.audit@1`.
pub fn health_audit_name() -> SchemaName {
    SchemaName::parse("health.audit@1").expect("static schema valid")
}

/// Canonical schema name for `health.time_in_state@1`.
pub fn health_time_in_state_name() -> SchemaName {
    SchemaName::parse("health.time_in_state@1").expect("static schema valid")
}

/// Canonical schema name for the observed `battery@1` Facts.
///
/// The health adapter only observes this schema; the owning device adapter registers it. The
/// accessor exists so host wiring and tests can name it without duplicating a literal.
pub fn battery_level_name() -> SchemaName {
    SchemaName::parse("battery@1").expect("static schema valid")
}

/// Every schema this adapter registers, emits or accepts.
pub fn all_schemas() -> Vec<Schema> {
    vec![
        battery_summary_schema(),
        battery_alert_schema(),
        battery_replaced_request_schema(),
        health_stale_schema(),
        health_audit_schema(),
        health_time_in_state_schema(),
    ]
}

/// Every schema name this adapter emits.
pub fn emitted_schema_names() -> Vec<SchemaName> {
    vec![
        battery_summary_name(),
        battery_alert_name(),
        battery_replaced_request_name(),
        health_stale_name(),
        health_audit_name(),
        health_time_in_state_name(),
    ]
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

/// Descriptor for `battery.summary@1` (retained, `SafetyClass::Standard`).
pub fn battery_summary_schema() -> Schema {
    Schema::new(
        battery_summary_name(),
        json!({
            "type": "object",
            "required": ["generated_at", "total", "low_total", "low_threshold_percent", "low_devices", "shopping_list", "unseen"],
            "properties": {
                "generated_at": { "type": "string", "format": "date-time" },
                "total": { "type": "integer", "minimum": 0 },
                "low_total": { "type": "integer", "minimum": 0 },
                "low_threshold_percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "low_devices": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["path", "name", "percent", "battery_type", "quantity", "low", "threshold_percent"],
                        "properties": {
                            "path": { "type": "string" },
                            "name": { "type": "string" },
                            "percent": { "type": ["number", "null"], "minimum": 0.0, "maximum": 100.0 },
                            "battery_type": { "type": "string" },
                            "quantity": { "type": "integer", "minimum": 1 },
                            "low": { "type": "boolean" },
                            "threshold_percent": { "type": "number" },
                            "last_replaced": { "type": ["string", "null"], "format": "date-time" },
                            "configured": { "type": "boolean" }
                        }
                    }
                },
                "shopping_list": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["battery_type", "quantity", "devices"],
                        "properties": {
                            "battery_type": { "type": "string" },
                            "quantity": { "type": "integer", "minimum": 0 },
                            "devices": { "type": "array", "items": { "type": "string" } }
                        }
                    }
                },
                "unseen": { "type": "array", "items": { "type": "string" } }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Battery inventory, low devices and a shopping list grouped by battery type")
}

/// Descriptor for `battery.alert@1` (non-retained, `SafetyClass::Standard`).
pub fn battery_alert_schema() -> Schema {
    Schema::new(
        battery_alert_name(),
        json!({
            "type": "object",
            "required": ["path", "name", "percent", "threshold_percent", "battery_type", "quantity", "kind", "at"],
            "properties": {
                "path": { "type": "string" },
                "name": { "type": "string" },
                "percent": { "type": ["number", "null"], "minimum": 0.0, "maximum": 100.0 },
                "threshold_percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "battery_type": { "type": "string" },
                "quantity": { "type": "integer", "minimum": 1 },
                "kind": { "type": "string", "enum": ["low", "recovered"] },
                "at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("One battery low/recovered threshold crossing")
}

/// Descriptor for `battery.replaced.request@1` (non-retained, `SafetyClass::Standard`).
///
/// The correlated Response reuses this schema name, so the descriptor documents both the
/// request and the response properties and stays permissive.
pub fn battery_replaced_request_schema() -> Schema {
    Schema::new(
        battery_replaced_request_name(),
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "ok": { "type": "boolean" },
                "replaced_at": { "type": ["string", "null"], "format": "date-time" },
                "percent": { "type": ["number", "null"] },
                "low": { "type": ["boolean", "null"] },
                "threshold_percent": { "type": ["number", "null"] },
                "message": { "type": ["string", "null"] }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Reset a battery's low-alert latch after the cells were replaced")
}

/// Descriptor for `health.stale@1` (non-retained, `SafetyClass::Standard`).
pub fn health_stale_schema() -> Schema {
    Schema::new(
        health_stale_name(),
        json!({
            "type": "object",
            "required": ["path", "name", "state", "never_seen", "last_seen", "silent_secs", "stale_after_secs", "evaluated_at"],
            "properties": {
                "path": { "type": "string" },
                "name": { "type": "string" },
                "state": { "type": "string", "enum": ["online", "stale"] },
                "never_seen": { "type": "boolean" },
                "last_seen": { "type": ["string", "null"], "format": "date-time" },
                "silent_secs": { "type": "integer", "minimum": 0 },
                "stale_after_secs": { "type": "integer", "minimum": 1 },
                "evaluated_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("A watched Thing became stale or came back online")
}

/// Descriptor for `health.audit@1` (retained, `SafetyClass::Standard`).
pub fn health_audit_schema() -> Schema {
    Schema::new(
        health_audit_name(),
        json!({
            "type": "object",
            "required": ["generated_at", "live_things", "checked_flows", "checked_rooms", "dangling_targets", "unroomed_things", "stale_things"],
            "properties": {
                "generated_at": { "type": "string", "format": "date-time" },
                "live_things": { "type": "integer", "minimum": 0 },
                "checked_flows": { "type": "integer", "minimum": 0 },
                "checked_rooms": { "type": "integer", "minimum": 0 },
                "dangling_targets": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["source_kind", "source_id", "source_name", "path"],
                        "properties": {
                            "source_kind": { "type": "string", "enum": ["flow", "room"] },
                            "source_id": { "type": "string" },
                            "source_name": { "type": "string" },
                            "path": { "type": "string" }
                        }
                    }
                },
                "unroomed_things": { "type": "array", "items": { "type": "string" } },
                "stale_things": { "type": "array", "items": { "type": "string" } }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Latest orphan, dangling-reference and stale-Thing audit")
}

/// Descriptor for `health.time_in_state@1` (non-retained, `SafetyClass::Standard`).
pub fn health_time_in_state_schema() -> Schema {
    Schema::new(
        health_time_in_state_name(),
        json!({
            "type": "object",
            "required": ["path", "name", "state", "since", "elapsed_secs", "changed", "evaluated_at"],
            "properties": {
                "path": { "type": "string" },
                "name": { "type": "string" },
                "state": { "type": "string" },
                "since": { "type": "string", "format": "date-time" },
                "elapsed_secs": { "type": "integer", "minimum": 0 },
                "milestone_secs": { "type": ["integer", "null"], "minimum": 1 },
                "previous_state": { "type": ["string", "null"] },
                "previous_elapsed_secs": { "type": ["integer", "null"], "minimum": 0 },
                "changed": { "type": "boolean" },
                "evaluated_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("A tracked Thing changed state or reached a time-in-state milestone")
}

// ---------------------------------------------------------------------------
// Typed payloads
// ---------------------------------------------------------------------------

/// One low battery entry in a [`BatterySummary`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatterySummaryEntry {
    /// Thing path that published the reading.
    pub path: String,
    /// Display name.
    pub name: String,
    /// Last reported percentage, when the device reports one.
    #[serde(default)]
    pub percent: Option<f64>,
    /// Battery type label used for grouping.
    pub battery_type: String,
    /// Number of cells the device needs.
    pub quantity: u32,
    /// Whether the reading is at or below its threshold.
    pub low: bool,
    /// Threshold applied to this device.
    pub threshold_percent: f64,
    /// Last replacement timestamp, if known.
    pub last_replaced: Option<DateTime<Utc>>,
    /// Whether operator metadata was configured for this device.
    pub configured: bool,
}

/// Shopping-list line: all cells of one battery type needed by low devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryShoppingItem {
    /// Battery type label.
    pub battery_type: String,
    /// Total cells needed.
    pub quantity: u32,
    /// Display names of the devices needing this type.
    pub devices: Vec<String>,
}

/// Retained `battery.summary@1` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatterySummary {
    /// When this summary was produced.
    pub generated_at: DateTime<Utc>,
    /// Number of known batteries, observed or configured.
    pub total: usize,
    /// Number of observed batteries at or below threshold.
    pub low_total: usize,
    /// Global default threshold.
    pub low_threshold_percent: f64,
    /// Every low battery, sorted by path.
    pub low_devices: Vec<BatterySummaryEntry>,
    /// Cells to buy, grouped by battery type.
    pub shopping_list: Vec<BatteryShoppingItem>,
    /// Configured batteries that have not reported yet, sorted by path.
    pub unseen: Vec<String>,
}

/// Which way a battery threshold was crossed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryAlertKind {
    /// The reading fell to or below the threshold.
    Low,
    /// The reading rose above the threshold.
    Recovered,
}

/// Non-retained `battery.alert@1` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryAlert {
    /// Thing path.
    pub path: String,
    /// Display name.
    pub name: String,
    /// Reading that caused the crossing, when the device reports a percentage.
    #[serde(default)]
    pub percent: Option<f64>,
    /// Threshold applied.
    pub threshold_percent: f64,
    /// Battery type.
    pub battery_type: String,
    /// Cells needed.
    pub quantity: u32,
    /// Crossing direction.
    pub kind: BatteryAlertKind,
    /// When the crossing was observed.
    pub at: DateTime<Utc>,
}

/// Request payload for `battery.replaced.request@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatteryReplacedRequest {
    /// Path of the battery that was replaced.
    pub path: String,
}

/// Response payload for `battery.replaced.request@1`, serialized by the handler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryReplacedResponse {
    /// Whether the latch was reset.
    pub ok: bool,
    /// Path that was reset.
    pub path: String,
    /// Replacement timestamp recorded.
    pub replaced_at: Option<DateTime<Utc>>,
    /// Last known percentage, if one had been observed.
    pub percent: Option<f64>,
    /// Low state after the reset.
    pub low: Option<bool>,
    /// Threshold that will apply on the next reading.
    pub threshold_percent: Option<f64>,
    /// Optional human-readable detail.
    pub message: Option<String>,
}

/// Watchdog state reported by `health.stale@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleState {
    /// The Thing has been heard from within its window.
    Online,
    /// The Thing has been silent for at least its window.
    Stale,
}

/// Non-retained `health.stale@1` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthStale {
    /// Thing path.
    pub path: String,
    /// Display name.
    pub name: String,
    /// Current watchdog state.
    pub state: StaleState,
    /// Whether the Thing has never been observed since the adapter started.
    pub never_seen: bool,
    /// Last observation, if any.
    pub last_seen: Option<DateTime<Utc>>,
    /// Seconds of silence at evaluation time.
    pub silent_secs: u64,
    /// Silence threshold that applied.
    pub stale_after_secs: u64,
    /// When the transition was evaluated.
    pub evaluated_at: DateTime<Utc>,
}

/// Which configured object owns a dangling reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditedSourceKind {
    /// A Flow definition.
    Flow,
    /// A Room definition.
    Room,
}

/// One configured path with no live Thing behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DanglingTarget {
    /// Whether the reference came from a Flow or a Room.
    pub source_kind: AuditedSourceKind,
    /// Stable source identifier.
    pub source_id: String,
    /// Source display name.
    pub source_name: String,
    /// Missing target path.
    pub path: String,
}

/// Retained `health.audit@1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAudit {
    /// When this audit was produced.
    pub generated_at: DateTime<Utc>,
    /// Number of live paths considered.
    pub live_things: usize,
    /// Number of audited Flows.
    pub checked_flows: usize,
    /// Number of audited Rooms.
    pub checked_rooms: usize,
    /// Configured targets with no live Thing.
    pub dangling_targets: Vec<DanglingTarget>,
    /// Live Things claimed by no Room, sorted by path.
    pub unroomed_things: Vec<String>,
    /// Watched Things currently stale, sorted by path.
    pub stale_things: Vec<String>,
}

/// Non-retained `health.time_in_state@1` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthTimeInState {
    /// Thing path.
    pub path: String,
    /// Display name.
    pub name: String,
    /// Current state key.
    pub state: String,
    /// When the current state began.
    pub since: DateTime<Utc>,
    /// Seconds in the current state.
    pub elapsed_secs: u64,
    /// Milestone that triggered this report, if any.
    pub milestone_secs: Option<u64>,
    /// State left by a change, if any.
    pub previous_state: Option<String>,
    /// Seconds the previous state lasted, if any.
    pub previous_elapsed_secs: Option<u64>,
    /// Whether this report was caused by a state change.
    pub changed: bool,
    /// When this report was produced.
    pub evaluated_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// TypedSchema implementations
// ---------------------------------------------------------------------------

impl TypedSchema for BatterySummary {
    fn schema_name() -> SchemaName {
        battery_summary_name()
    }

    fn schema_descriptor() -> Schema {
        battery_summary_schema()
    }
}

impl TypedSchema for BatteryAlert {
    fn schema_name() -> SchemaName {
        battery_alert_name()
    }

    fn schema_descriptor() -> Schema {
        battery_alert_schema()
    }
}

impl TypedSchema for BatteryReplacedRequest {
    fn schema_name() -> SchemaName {
        battery_replaced_request_name()
    }

    fn schema_descriptor() -> Schema {
        battery_replaced_request_schema()
    }
}

impl TypedSchema for HealthStale {
    fn schema_name() -> SchemaName {
        health_stale_name()
    }

    fn schema_descriptor() -> Schema {
        health_stale_schema()
    }
}

impl TypedSchema for HealthAudit {
    fn schema_name() -> SchemaName {
        health_audit_name()
    }

    fn schema_descriptor() -> Schema {
        health_audit_schema()
    }
}

impl TypedSchema for HealthTimeInState {
    fn schema_name() -> SchemaName {
        health_time_in_state_name()
    }

    fn schema_descriptor() -> Schema {
        health_time_in_state_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_emitted_schema_is_registered_and_standard() {
        let schemas = all_schemas();
        let names: Vec<String> = schemas.iter().map(|s| s.name.to_string()).collect();
        for expected in emitted_schema_names() {
            assert!(
                names.contains(&expected.to_string()),
                "missing descriptor for {expected}"
            );
        }
        for schema in schemas {
            assert_eq!(schema.safety, SafetyClass::Standard, "{}", schema.name);
        }
    }

    #[test]
    fn summary_and_audit_are_retained_but_subject_events_are_not() {
        assert!(battery_summary_schema().retained);
        assert!(health_audit_schema().retained);
        assert!(!battery_alert_schema().retained);
        assert!(!health_stale_schema().retained);
        assert!(!health_time_in_state_schema().retained);
        assert!(!battery_replaced_request_schema().retained);
    }

    #[test]
    fn payloads_round_trip() {
        let at = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("valid timestamp")
            .with_timezone(&Utc);
        let alert = BatteryAlert {
            path: "/home/hallway/sensor".to_owned(),
            name: "Hallway Sensor".to_owned(),
            percent: Some(12.5),
            threshold_percent: 20.0,
            battery_type: "CR2032".to_owned(),
            quantity: 1,
            kind: BatteryAlertKind::Low,
            at,
        };
        let value = serde_json::to_value(&alert).expect("serialize");
        let back: BatteryAlert = serde_json::from_value(value.clone()).expect("deserialize");
        assert_eq!(back, alert);
        assert_eq!(value["kind"], json!("low"));
        assert_eq!(value["percent"], json!(12.5));

        let flag_only_alert = BatteryAlert {
            percent: None,
            ..alert
        };
        let flag_value = serde_json::to_value(&flag_only_alert).expect("serialize");
        let flag_back: BatteryAlert =
            serde_json::from_value(flag_value.clone()).expect("deserialize");
        assert_eq!(flag_back, flag_only_alert);
        assert_eq!(flag_value["percent"], json!(null));

        let entry = BatterySummaryEntry {
            path: "/home/living/thermostat".to_owned(),
            name: "Living Thermostat".to_owned(),
            percent: None,
            battery_type: "AA".to_owned(),
            quantity: 2,
            low: true,
            threshold_percent: 20.0,
            last_replaced: None,
            configured: true,
        };
        let entry_value = serde_json::to_value(&entry).expect("serialize");
        let entry_back: BatterySummaryEntry =
            serde_json::from_value(entry_value.clone()).expect("deserialize");
        assert_eq!(entry_back, entry);
        assert_eq!(entry_value["percent"], json!(null));
    }

    #[test]
    fn replaced_request_rejects_unknown_fields() {
        assert!(serde_json::from_value::<BatteryReplacedRequest>(
            json!({"path": "/home/x", "extra": true})
        )
        .is_err());
    }
}
