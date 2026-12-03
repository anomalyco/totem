//! Totem schema descriptors the vacuum adapter emits and accepts.
//!
//! Two schemas, both declared here:
//!
//! - `vacuum@1`: the robot's own state - which of the five states it is in, the fan-speed
//!   preset it reports, the segment ids it can be told to clean, and a short error token;
//! - `battery@1`: the canonical battery payload Totem already uses elsewhere (`level` plus the
//!   `low` flag), with one optional addition this adapter emits because a robot always knows
//!   it: `charging`.
//!
//! # Safety class
//!
//! Every schema here is [`SafetyClass::Standard`]. A robot vacuum drives itself around a home,
//! but it is not a lock, a cover, a valve or an alarm: nothing it exposes is a physical barrier
//! or a security boundary, and no schema here grants entry. A deployment that wires a vacuum's
//! motion to something safety-relevant must not use this adapter for it. Adding a Critical
//! schema to this crate later would be a deliberate change, not a default.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::TypedSchema;

use crate::codec::{BATTERY_SCHEMA_TAG, VACUUM_SCHEMA_TAG};

/// Parsed schema name for `vacuum@1`.
#[must_use]
pub fn vacuum() -> SchemaName {
    SchemaName::parse(VACUUM_SCHEMA_TAG).expect("static vacuum@1 schema name is valid")
}

/// Parsed schema name for `battery@1`.
#[must_use]
pub fn battery() -> SchemaName {
    SchemaName::parse(BATTERY_SCHEMA_TAG).expect("static battery@1 schema name is valid")
}

/// Descriptor for `vacuum@1` (retained, [`SafetyClass::Standard`]).
///
/// `state` is the only required field, so a consumer can always tell what the robot is doing.
/// `fan_speed` is nullable because a robot may never have reported one; `segments` is the
/// complete list of segment ids the robot reports, empty when it reports none; `error_code` is
/// a short lowercase token, `none` when the robot reports no error.
#[must_use]
pub fn vacuum_schema() -> Schema {
    Schema::new(
        vacuum(),
        json!({
            "type": "object",
            "required": ["state"],
            "properties": {
                "state": {
                    "type": "string",
                    "enum": ["docked", "cleaning", "paused", "returning", "error"]
                },
                "fan_speed": { "type": ["string", "null"] },
                "segments": { "type": "array", "items": { "type": "string" } },
                "error_code": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Robot vacuum state: one of docked, cleaning, paused, returning or error, with its fan \
         speed preset, cleanable segment ids and a short error token",
    )
}

/// Descriptor for `battery@1` (retained, [`SafetyClass::Standard`]).
///
/// The required set and the `level`/`low` pair are the canonical shape other Totem adapters
/// publish, so a flow written against a sensor's battery works here unchanged. `charging` is an
/// optional field this adapter adds.
#[must_use]
pub fn battery_schema() -> Schema {
    Schema::new(
        battery(),
        json!({
            "type": "object",
            "required": ["level"],
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "low": { "type": "boolean" },
                "charging": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Battery level in percent with its low-battery flag and charging state")
}

/// Payload for `vacuum@1`.
///
/// Every field is produced by the pure codec in [`crate::codec`], which validates the preset
/// name, the segment ids and the error token before they reach this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuumReading {
    /// One of `docked`, `cleaning`, `paused`, `returning` or `error`.
    pub state: String,
    /// The fan-speed preset the robot reports, when it has reported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fan_speed: Option<String>,
    /// The segment ids the robot can be told to clean.
    #[serde(default)]
    pub segments: Vec<String>,
    /// A short lowercase error token, `none` when there is no error.
    #[serde(default)]
    pub error_code: String,
}

impl TypedSchema for VacuumReading {
    fn schema_name() -> SchemaName {
        vacuum()
    }

    fn schema_descriptor() -> Schema {
        vacuum_schema()
    }
}

/// Payload for `battery@1`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BatteryReading {
    /// Charge in percent, `0.0..=100.0`.
    pub level: f64,
    /// Whether the level is at or below this adapter's low-battery threshold.
    #[serde(default)]
    pub low: bool,
    /// Whether the robot is charging, when it has said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charging: Option<bool>,
}

impl TypedSchema for BatteryReading {
    fn schema_name() -> SchemaName {
        battery()
    }

    fn schema_descriptor() -> Schema {
        battery_schema()
    }
}

/// Every schema descriptor this adapter registers.
#[must_use]
pub fn vacuum_schemas() -> Vec<Schema> {
    vec![vacuum_schema(), battery_schema()]
}

/// The schema names this adapter emits.
#[must_use]
pub fn emitted_schema_names() -> Vec<SchemaName> {
    vec![vacuum(), battery()]
}

/// The schema names this adapter accepts commands on.
///
/// `battery@1` is emitted but never accepted: a battery reading is not a thing anyone can
/// command, and accepting a request on it would only create a handler that can never succeed.
#[must_use]
pub fn accepted_schema_names() -> Vec<SchemaName> {
    vec![vacuum()]
}

/// The safety class of every schema this adapter publishes.
///
/// Returned as a value rather than asserted in prose so the shell, the tests and a future
/// reviewer all read the same answer.
pub const VACUUM_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::VacuumStatus;

    #[test]
    fn every_descriptor_is_retained_and_standard() {
        for schema in vacuum_schemas() {
            assert!(schema.retained, "{} must be retained", schema.name);
            assert!(!schema.ephemeral, "{} must not be ephemeral", schema.name);
            assert_eq!(
                schema.safety,
                SafetyClass::Standard,
                "{} must be SafetyClass::Standard: a robot vacuum is not a lock, cover, valve \
                 or alarm",
                schema.name
            );
            assert_eq!(schema.safety, VACUUM_SAFETY_CLASS);
        }
    }

    #[test]
    fn the_vacuum_descriptor_enumerates_exactly_the_states_the_codec_publishes() {
        let schema = vacuum_schema();
        assert_eq!(schema.name.as_str(), "vacuum@1");
        assert_eq!(schema.json_schema["required"], json!(["state"]));
        let declared: Vec<&str> = schema.json_schema["properties"]["state"]["enum"]
            .as_array()
            .expect("an enum array")
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        let published: Vec<&str> = VacuumStatus::ALL
            .iter()
            .map(|status| status.as_str())
            .collect();
        assert_eq!(declared, published);
    }

    #[test]
    fn the_battery_descriptor_keeps_the_canonical_required_field() {
        let schema = battery_schema();
        assert_eq!(schema.name.as_str(), "battery@1");
        assert_eq!(schema.json_schema["required"], json!(["level"]));
        assert_eq!(schema.json_schema["properties"]["level"]["maximum"], json!(100.0));
        assert!(schema.json_schema["properties"].get("charging").is_some());
    }

    #[test]
    fn typed_payloads_round_trip_through_their_schema_names() {
        let reading = VacuumReading {
            state: "cleaning".to_string(),
            fan_speed: Some("max".to_string()),
            segments: vec!["1".to_string(), "2".to_string()],
            error_code: "none".to_string(),
        };
        assert_eq!(VacuumReading::schema_name().as_str(), "vacuum@1");
        let value = serde_json::to_value(reading.clone()).expect("serializes");
        assert_eq!(value["state"], json!("cleaning"));
        let back: VacuumReading = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, reading);

        let battery_reading = BatteryReading {
            level: 42.0,
            low: false,
            charging: Some(true),
        };
        assert_eq!(BatteryReading::schema_name().as_str(), "battery@1");
        let value = serde_json::to_value(battery_reading).expect("serializes");
        assert_eq!(value["level"], json!(42.0));
        assert_eq!(value["charging"], json!(true));
    }

    #[test]
    fn commands_are_accepted_on_the_robot_schema_only() {
        assert_eq!(accepted_schema_names(), vec![vacuum()]);
        assert_eq!(emitted_schema_names(), vec![vacuum(), battery()]);
    }
}
