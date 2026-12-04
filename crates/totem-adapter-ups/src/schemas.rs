//! Versioned Totem Schema descriptors and typed payloads owned by `totem-adapter-ups`.
//!
//! A UPS is a *sensor* as far as this adapter is concerned: it reports whether mains is present,
//! how much charge and runtime are left and how much power the load draws. The adapter therefore
//! publishes three read-only schemas and accepts no Request at all.
//!
//! | Schema | Direction | Meaning |
//! | --- | --- | --- |
//! | `ups.status@1` | emits | mains/battery state, the forced-shutdown flag, load, runtime and input voltage |
//! | `battery@1` | emits | charge in percent with its low, charging and replace flags |
//! | `power@1` | emits | real power in watts, with input voltage and load when the driver reports them |
//!
//! # Relationship to the schemas other adapters already publish
//!
//! `battery@1` and `power@1` are declared here with the same required fields the other adapters
//! in this repository use (`level` + `low` for `battery@1`, `watts` for `power@1`) so a Flow that
//! already consumes a Zigbee or BLE battery reading, or an energy meter reading, can consume a
//! UPS reading unchanged. The extra fields this adapter adds — `charging`, `runtime_secs`,
//! `replace` on `battery@1`, and `voltage` / `load_pct` on `power@1` — are optional in the
//! descriptor, so a consumer that ignores them is unaffected.
//!
//! `ups.status@1` is new: no existing schema in this repository describes "the mains is gone and
//! the battery is nearly flat", which is the fact a power-outage automation actually needs.
//!
//! # Safety classification
//!
//! Every schema here is [`SafetyClass::Standard`]. A UPS status reading is telemetry, not a
//! control surface: this adapter never sends `SET`, `INSTCMD` or `FSD`, so it cannot shut a UPS
//! down, cannot open a breaker and cannot actuate anything at all. Graceful hub shutdown is a
//! *Flow* decision made from these facts, and it stays a Flow decision.

use serde::{Deserialize, Serialize};
#[cfg(feature = "host")]
use serde_json::json;
#[cfg(feature = "host")]
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
#[cfg(feature = "host")]
use totem_adapter_sdk::TypedSchema;

/// Canonical schema name for `ups.status@1`.
#[cfg(feature = "host")]
pub fn ups_status() -> SchemaName {
    SchemaName::parse("ups.status@1").expect("static schema valid")
}

/// Canonical schema name for `battery@1`.
#[cfg(feature = "host")]
pub fn battery() -> SchemaName {
    SchemaName::parse("battery@1").expect("static schema valid")
}

/// Canonical schema name for `power@1`.
#[cfg(feature = "host")]
pub fn power() -> SchemaName {
    SchemaName::parse("power@1").expect("static schema valid")
}

/// Descriptor for `ups.status@1` (retained, `SafetyClass::Standard`).
#[cfg(feature = "host")]
pub fn ups_status_schema() -> Schema {
    Schema::new(
        ups_status(),
        json!({
            "type": "object",
            "required": [
                "online",
                "on_battery",
                "low_battery",
                "forced_shutdown",
                "charging",
                "discharging",
                "replace_battery",
                "bypass",
                "overloaded"
            ],
            "properties": {
                "online": { "type": "boolean" },
                "on_battery": { "type": "boolean" },
                "low_battery": { "type": "boolean" },
                "forced_shutdown": { "type": "boolean" },
                "charging": { "type": "boolean" },
                "discharging": { "type": "boolean" },
                "replace_battery": { "type": "boolean" },
                "bypass": { "type": "boolean" },
                "overloaded": { "type": "boolean" },
                "load_pct": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "runtime_secs": { "type": "integer", "minimum": 0 },
                "input_voltage": { "type": "number", "minimum": 0.0 },
                "status": { "type": "string", "maxLength": 512 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Normalized UPS state: mains presence, battery operation, low-battery and forced-shutdown \
         flags, plus load, remaining runtime and input voltage when the driver reports them",
    )
}

/// Descriptor for `battery@1` (retained, `SafetyClass::Standard`).
#[cfg(feature = "host")]
pub fn battery_schema() -> Schema {
    Schema::new(
        battery(),
        json!({
            "type": "object",
            "required": ["level", "low"],
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "low": { "type": "boolean" },
                "charging": { "type": "boolean" },
                "runtime_secs": { "type": "integer", "minimum": 0 },
                "replace": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Battery level in percent with its low-battery flag")
}

/// Descriptor for `power@1` (retained, `SafetyClass::Standard`).
#[cfg(feature = "host")]
pub fn power_schema() -> Schema {
    Schema::new(
        power(),
        json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number", "minimum": 0.0 },
                "voltage": { "type": "number", "minimum": 0.0 },
                "load_pct": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous real power drawn by the UPS load, in watts")
}

/// Payload for `ups.status@1`.
///
/// Every boolean is always present: it is derived from the presence or absence of a token in the
/// unit's status string, so "not reported" and "reported as false" are the same answer and a
/// consumer never has to distinguish them. The numeric fields are optional because a driver may
/// simply not expose the underlying variable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpsStatusState {
    /// Mains is present and the unit is running from it.
    pub online: bool,
    /// The unit is running from its battery.
    pub on_battery: bool,
    /// The battery is below the unit's low-battery threshold.
    pub low_battery: bool,
    /// The unit has been told to shut down and is counting down.
    pub forced_shutdown: bool,
    /// The battery is charging.
    pub charging: bool,
    /// The battery is discharging.
    pub discharging: bool,
    /// The battery needs replacing.
    pub replace_battery: bool,
    /// The unit is on bypass, so the battery is not protecting the load.
    pub bypass: bool,
    /// The load exceeds the unit's rating.
    pub overloaded: bool,
    /// Load on the unit, in percent of its rating.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_pct: Option<f64>,
    /// Remaining battery runtime, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_secs: Option<u64>,
    /// Input voltage, in volts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_voltage: Option<f64>,
    /// The normalized status tokens the flags were derived from, space separated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[cfg(feature = "host")]
impl TypedSchema for UpsStatusState {
    fn schema_name() -> SchemaName {
        ups_status()
    }

    fn schema_descriptor() -> Schema {
        ups_status_schema()
    }
}

/// Payload for `battery@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryState {
    /// Battery charge in percent, `0.0..=100.0`.
    pub level: f64,
    /// Whether the battery is below the unit's low-battery threshold.
    pub low: bool,
    /// Whether the battery is charging, when the unit reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charging: Option<bool>,
    /// Remaining runtime in seconds, when the unit reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_secs: Option<u64>,
    /// Whether the battery needs replacing, when the unit reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace: Option<bool>,
}

#[cfg(feature = "host")]
impl TypedSchema for BatteryState {
    fn schema_name() -> SchemaName {
        battery()
    }

    fn schema_descriptor() -> Schema {
        battery_schema()
    }
}

/// Payload for `power@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerState {
    /// Real power drawn by the load, in watts.
    pub watts: f64,
    /// Input voltage, in volts, when the unit reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voltage: Option<f64>,
    /// Load on the unit, in percent of its rating, when the unit reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_pct: Option<f64>,
}

#[cfg(feature = "host")]
impl TypedSchema for PowerState {
    fn schema_name() -> SchemaName {
        power()
    }

    fn schema_descriptor() -> Schema {
        power_schema()
    }
}

/// Every schema descriptor this adapter registers on startup.
#[cfg(feature = "host")]
pub fn ups_schemas() -> Vec<Schema> {
    vec![ups_status_schema(), battery_schema(), power_schema()]
}

/// Every schema name this adapter emits.
///
/// This adapter is a pure observer, so it declares no accepted schema: it never registers a
/// Request route and never answers one.
#[cfg(feature = "host")]
pub fn ups_schema_names() -> Vec<SchemaName> {
    ups_schemas()
        .into_iter()
        .map(|schema| schema.name)
        .collect()
}

/// The safety class of every schema this adapter publishes.
///
/// Returned as a value rather than asserted in prose so the shell, the tests and a future
/// reviewer all read the same answer.
#[cfg(feature = "host")]
pub const UPS_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_schema_is_retained_and_standard() {
        for schema in ups_schemas() {
            assert!(schema.retained, "{} must be retained", schema.name);
            assert!(!schema.ephemeral, "{} must not be ephemeral", schema.name);
            assert_eq!(schema.safety, SafetyClass::Standard);
            assert_eq!(schema.safety, UPS_SAFETY_CLASS);
        }
    }

    #[test]
    fn registers_exactly_the_three_schemas_this_adapter_owns() {
        let names: Vec<String> = ups_schema_names()
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                "ups.status@1".to_string(),
                "battery@1".to_string(),
                "power@1".to_string(),
            ]
        );
    }

    #[test]
    fn battery_and_power_keep_the_fields_other_adapters_require() {
        let battery = battery_schema();
        let required = battery.json_schema["required"]
            .as_array()
            .expect("required is an array");
        let required: Vec<&str> = required.iter().filter_map(|value| value.as_str()).collect();
        assert_eq!(required, vec!["level", "low"]);

        let power = power_schema();
        assert_eq!(power.json_schema["required"], json!(["watts"]));
    }

    #[test]
    fn typed_payloads_round_trip_and_omit_absent_optionals() {
        let status = UpsStatusState {
            online: false,
            on_battery: true,
            low_battery: true,
            forced_shutdown: false,
            charging: false,
            discharging: true,
            replace_battery: false,
            bypass: false,
            overloaded: false,
            load_pct: Some(41.5),
            runtime_secs: Some(312),
            input_voltage: None,
            status: Some("DISCHRG LB OB".to_string()),
        };
        let value = serde_json::to_value(&status).expect("serializes");
        assert!(value.get("input_voltage").is_none(), "absent stays absent");
        let back: UpsStatusState = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, status);
        assert_eq!(UpsStatusState::schema_name().as_str(), "ups.status@1");

        let battery = BatteryState {
            level: 12.5,
            low: true,
            charging: Some(false),
            runtime_secs: Some(120),
            replace: None,
        };
        let value = serde_json::to_value(&battery).expect("serializes");
        assert!(value.get("replace").is_none());
        let back: BatteryState = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, battery);
        assert_eq!(BatteryState::schema_name().as_str(), "battery@1");

        let power = PowerState {
            watts: 180.0,
            voltage: Some(230.5),
            load_pct: None,
        };
        let value = serde_json::to_value(&power).expect("serializes");
        assert!(value.get("load_pct").is_none());
        let back: PowerState = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, power);
        assert_eq!(PowerState::schema_name().as_str(), "power@1");
    }

    #[test]
    fn a_minimal_battery_payload_still_deserializes() {
        let minimal: BatteryState =
            serde_json::from_value(json!({ "level": 50.0, "low": false })).expect("deserializes");
        assert_eq!(minimal.level, 50.0);
        assert!(!minimal.low);
        assert!(minimal.charging.is_none());
    }
}
