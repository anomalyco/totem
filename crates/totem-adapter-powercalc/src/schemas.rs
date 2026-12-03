//! The two wire schemas this adapter emits, byte-compatible with `totem-adapter-energy`.
//!
//! `totem-adapter-energy` is the natural consumer of this estimator: it integrates any
//! `power@1` source and promotes a Path to an authoritative counter on the first `energy@1`
//! reading. Both descriptors below are therefore copied exactly (name, JSON Schema, retained
//! flag, safety class and description) so both adapters can register them on the same bus
//! without a conflict. Payloads are strict subsets of the energy adapter's payloads: `role` is
//! omitted, which its `#[serde(default)]` accepts, and `cumulative` is always `true`.
//!
//! Every Schema here is `SafetyClass::Standard`: an estimate describes observed state, it never
//! actuates hardware.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::TypedSchema;

/// Canonical schema name for `power@1`.
pub fn power() -> SchemaName {
    SchemaName::parse("power@1").expect("static schema valid")
}

/// Canonical schema name for `energy@1`.
pub fn energy() -> SchemaName {
    SchemaName::parse("energy@1").expect("static schema valid")
}

fn role_schema() -> serde_json::Value {
    json!({
        "type": "string",
        "enum": [
            "grid_import",
            "grid_export",
            "grid_net",
            "solar",
            "battery_charge",
            "battery_discharge",
            "battery_net",
            "ev_charger"
        ]
    })
}

/// Descriptor for `power@1` (retained, `SafetyClass::Standard`).
///
/// Identical to the descriptor registered by `totem-adapter-energy`.
pub fn power_schema() -> Schema {
    Schema::new(
        power(),
        json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" },
                "role": (role_schema()),
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Instantaneous electrical power reading in watts, with an optional energy role",
    )
}

/// Descriptor for `energy@1` (retained, `SafetyClass::Standard`).
///
/// `cumulative` is documented as defaulting to `true` and this adapter always sets it.
pub fn energy_schema() -> Schema {
    Schema::new(
        energy(),
        json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 },
                "cumulative": { "type": "boolean", "default": true },
                "role": (role_schema()),
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Metered energy in kilowatt-hours, read as a monotonic counter or as a delta")
}

/// Returns every schema descriptor this adapter registers.
pub fn all_schemas() -> Vec<Schema> {
    vec![power_schema(), energy_schema()]
}

/// Payload for `power@1`: instantaneous estimated power in watts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerReading {
    /// Estimated instantaneous power, in watts. Never negative.
    pub watts: f64,
    /// Instant the estimate describes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
}

impl TypedSchema for PowerReading {
    fn schema_name() -> SchemaName {
        power()
    }

    fn schema_descriptor() -> Schema {
        power_schema()
    }
}

/// Payload for `energy@1`: cumulative estimated energy in kilowatt-hours.
///
/// `cumulative` is always `true`, so a consumer reads the value as a monotonic counter and
/// never adds one reading to another.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnergyReading {
    /// Cumulative energy, in kilowatt-hours. Never negative and never decreasing.
    pub kwh: f64,
    /// Whether `kwh` is a cumulative counter (`true`) or a delta.
    pub cumulative: bool,
    /// Instant the estimate describes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
}

impl EnergyReading {
    /// Builds a cumulative reading at `timestamp`.
    pub fn cumulative(kwh: f64, timestamp: DateTime<Utc>) -> Self {
        Self {
            kwh,
            cumulative: true,
            timestamp: Some(timestamp),
        }
    }
}

impl TypedSchema for EnergyReading {
    fn schema_name() -> SchemaName {
        energy()
    }

    fn schema_descriptor() -> Schema {
        energy_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_schemas_are_retained_standard_and_not_ephemeral() {
        for schema in all_schemas() {
            assert_eq!(schema.safety, SafetyClass::Standard, "{}", schema.name);
            assert!(schema.retained, "{} must be retained", schema.name);
            assert!(!schema.ephemeral, "{} must not be ephemeral", schema.name);
        }
    }

    #[test]
    fn power_payload_matches_the_energy_adapter_shape() {
        let reading = PowerReading {
            watts: 12.5,
            timestamp: None,
        };
        let value = serde_json::to_value(&reading).expect("serialisable");
        assert_eq!(value, json!({ "watts": 12.5 }));
        assert!(serde_json::from_value::<PowerReading>(json!({
            "watts": 12.5,
            "role": "solar",
            "timestamp": "2024-01-01T00:00:00Z"
        }))
        .is_err());
    }

    #[test]
    fn energy_payload_is_always_cumulative() {
        let when =
            DateTime::<Utc>::from_timestamp_millis(1_700_000_000_000).expect("valid instant");
        let reading = EnergyReading::cumulative(1.5, when);
        let value = serde_json::to_value(&reading).expect("serialisable");
        assert_eq!(value["kwh"], json!(1.5));
        assert_eq!(value["cumulative"], json!(true));
    }

    #[test]
    fn descriptors_declare_the_same_required_fields_as_the_energy_adapter() {
        let power = power_schema();
        assert_eq!(power.json_schema["required"], json!(["watts"]));
        assert!(power.json_schema["properties"]["role"].is_object());
        let energy = energy_schema();
        assert_eq!(energy.json_schema["required"], json!(["kwh"]));
        assert_eq!(
            energy.json_schema["properties"]["cumulative"]["default"],
            json!(true)
        );
    }
}
