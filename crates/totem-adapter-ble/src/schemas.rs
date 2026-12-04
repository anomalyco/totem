//! Versioned Totem Schema descriptors and typed payloads owned by `totem-adapter-ble`.
//!
//! # Which descriptors are reused and which are rebuilt
//!
//! `totem-core`'s schema registry refuses a second registration of one schema name whose
//! descriptor differs from the first, so a name two Adapters both speak must be described
//! identically by both. This module therefore does three different things:
//!
//! - **Reused outright.** `temperature@1` and `humidity@1` come from
//!   [`totem_adapter_sdk::schemas`], so a Flow written against any other Adapter keeps working
//!   and registration stays idempotent.
//! - **Rebuilt field for field.** `motion@1`, `contact@1`, `battery@1`, `illuminance@1`,
//!   `co2@1` and `button@1` are rebuilt exactly as the other Adapters in this workspace build
//!   them. `tests/pure_codec.rs` proves `motion@1` is byte-identical to
//!   `totem-adapter-camera`'s descriptor, and asserts the exact JSON Schema and description of
//!   the other five so a future drift is caught here rather than at a host's start-up. The
//!   canonical copies live in `totem-adapter-camera`, `totem-adapter-zigbee` and
//!   `totem-adapter-homekit-controller`.
//! - **Owned here.** `pressure@1` and `ble.advertisement@1` have no canonical descriptor in
//!   this workspace.
//!
//! # Safety classification
//!
//! Every schema this Adapter registers is [`SafetyClass::Standard`]. A passive sensor reports;
//! it actuates nothing, so there is no lock, cover, valve or alarm here for
//! [`SafetyClass::Critical`] to protect. Adding a Critical schema to this crate later would be
//! a deliberate change, not a default.
//!
//! # `ble.advertisement@1` is the source contract, not an output
//!
//! This Adapter decodes advertisements; it does not scan for them. Any source — a local HCI or
//! D-Bus scanner, or an ESPHome Bluetooth Proxy bridge — publishes what it saw as
//! `ble.advertisement@1`, and this Adapter subscribes. The schema is non-retained and
//! `ephemeral`: an advertisement is a live radio observation, and replaying a stored one would
//! be a fact about a moment that has passed.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::{
    humidity as sdk_humidity, temperature as sdk_temperature, TypedSchema,
};
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// The canonical `temperature@1` and `humidity@1` descriptors, re-exported so a caller does
/// not need a second path to reach them.
pub use totem_adapter_sdk::schemas::{humidity_schema, temperature_schema};

/// Canonical schema name for `temperature@1`.
pub fn temperature() -> SchemaName {
    sdk_temperature()
}

/// Canonical schema name for `humidity@1`.
pub fn humidity() -> SchemaName {
    sdk_humidity()
}

/// Canonical schema name for `pressure@1`.
pub fn pressure() -> SchemaName {
    SchemaName::parse("pressure@1").expect("static schema valid")
}

/// Canonical schema name for `illuminance@1`.
pub fn illuminance() -> SchemaName {
    SchemaName::parse("illuminance@1").expect("static schema valid")
}

/// Canonical schema name for `contact@1`.
pub fn contact() -> SchemaName {
    SchemaName::parse("contact@1").expect("static schema valid")
}

/// Canonical schema name for `motion@1`.
pub fn motion() -> SchemaName {
    SchemaName::parse("motion@1").expect("static schema valid")
}

/// Canonical schema name for `co2@1`.
pub fn co2() -> SchemaName {
    SchemaName::parse("co2@1").expect("static schema valid")
}

/// Canonical schema name for `battery@1`.
pub fn battery() -> SchemaName {
    SchemaName::parse("battery@1").expect("static schema valid")
}

/// Canonical schema name for `button@1`.
pub fn button() -> SchemaName {
    SchemaName::parse("button@1").expect("static schema valid")
}

/// Canonical schema name for `ble.advertisement@1`.
pub fn ble_advertisement() -> SchemaName {
    SchemaName::parse("ble.advertisement@1").expect("static schema valid")
}

/// Descriptor for `pressure@1` (retained, `SafetyClass::Standard`).
pub fn pressure_schema() -> Schema {
    Schema::new(
        pressure(),
        json!({
            "type": "object",
            "required": ["hectopascal"],
            "properties": {
                "hectopascal": { "type": "number" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized barometric pressure reading in hectopascals")
}

/// Descriptor for `illuminance@1` (retained, `SafetyClass::Standard`).
///
/// Rebuilt exactly as `totem-adapter-zigbee` builds it.
pub fn illuminance_schema() -> Schema {
    Schema::new(
        illuminance(),
        json!({
            "type": "object",
            "required": ["lux"],
            "properties": {
                "lux": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Illuminance reading in lux")
}

/// Descriptor for `contact@1` (retained, `SafetyClass::Standard`).
///
/// Rebuilt exactly as `totem-adapter-zigbee` builds it.
pub fn contact_schema() -> Schema {
    Schema::new(
        contact(),
        json!({
            "type": "object",
            "required": ["open"],
            "properties": {
                "open": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Door or window contact state")
}

/// Descriptor for `motion@1` (retained, `SafetyClass::Standard`).
///
/// Rebuilt exactly as `totem-adapter-camera`, `totem-adapter-ha-bridge` and
/// `totem-adapter-zigbee` build it.
pub fn motion_schema() -> Schema {
    Schema::new(
        motion(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Motion, occupancy, or presence detection reading")
}

/// Descriptor for `co2@1` (retained, `SafetyClass::Standard`).
///
/// Rebuilt exactly as `totem-adapter-homekit-controller` builds it.
pub fn co2_schema() -> Schema {
    Schema::new(
        co2(),
        json!({
            "type": "object",
            "properties": {
                "detected": { "type": "boolean" },
                "level": { "type": "number", "minimum": 0.0 },
                "peak_level": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized carbon-dioxide detection and concentration reading")
}

/// Descriptor for `battery@1` (retained, `SafetyClass::Standard`).
///
/// Rebuilt exactly as `totem-adapter-zigbee` builds it.
pub fn battery_schema() -> Schema {
    Schema::new(
        battery(),
        json!({
            "type": "object",
            "required": ["level"],
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "low": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Battery level in percent with its low-battery flag")
}

/// Descriptor for `button@1` (non-retained, `SafetyClass::Standard`).
///
/// Rebuilt exactly as `totem-adapter-zigbee` builds it. A press is a momentary action, not
/// durable state, so it is neither retained nor replayed to a late subscriber.
pub fn button_schema() -> Schema {
    Schema::new(
        button(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Momentary button action reported by a stateless remote")
}

/// Descriptor for `ble.advertisement@1` (non-retained, `ephemeral`, `SafetyClass::Standard`).
pub fn ble_advertisement_schema() -> Schema {
    Schema::new(
        ble_advertisement(),
        json!({
            "type": "object",
            "required": ["address", "payload_hex"],
            "properties": {
                "address": { "type": "string", "minLength": 12, "maxLength": 17 },
                "payload_hex": { "type": "string", "maxLength": 510 },
                "rssi": { "type": "integer", "minimum": -128, "maximum": 127 },
                "source": { "type": "string", "maxLength": 64 }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "One raw Bluetooth Low Energy advertisement as a source observed it (ephemeral)",
    )
}

/// Payload for `pressure@1`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PressureReading {
    /// Barometric pressure in hectopascals.
    pub hectopascal: f64,
}

impl TypedSchema for PressureReading {
    fn schema_name() -> SchemaName {
        pressure()
    }

    fn schema_descriptor() -> Schema {
        pressure_schema()
    }
}

/// Payload for `illuminance@1`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IlluminanceReading {
    /// Illuminance in lux.
    pub lux: f64,
}

impl TypedSchema for IlluminanceReading {
    fn schema_name() -> SchemaName {
        illuminance()
    }

    fn schema_descriptor() -> Schema {
        illuminance_schema()
    }
}

/// Payload for `contact@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactReading {
    /// Whether the door, window or opening is open.
    pub open: bool,
}

impl TypedSchema for ContactReading {
    fn schema_name() -> SchemaName {
        contact()
    }

    fn schema_descriptor() -> Schema {
        contact_schema()
    }
}

/// Payload for `motion@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MotionReading {
    /// Whether motion is currently detected.
    pub detected: bool,
}

impl TypedSchema for MotionReading {
    fn schema_name() -> SchemaName {
        motion()
    }

    fn schema_descriptor() -> Schema {
        motion_schema()
    }
}

/// Payload for `co2@1`.
///
/// Only `level` is filled by this Adapter: none of the four formats it decodes reports a
/// detection flag or a peak, and both fields are optional in the descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Co2Reading {
    /// Carbon-dioxide concentration in parts per million.
    pub level: u32,
}

impl TypedSchema for Co2Reading {
    fn schema_name() -> SchemaName {
        co2()
    }

    fn schema_descriptor() -> Schema {
        co2_schema()
    }
}

/// Payload for `battery@1`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BatteryReading {
    /// Battery level in percent, `0.0..=100.0`.
    pub level: f64,
    /// Whether the battery is low.
    pub low: bool,
}

impl TypedSchema for BatteryReading {
    fn schema_name() -> SchemaName {
        battery()
    }

    fn schema_descriptor() -> Schema {
        battery_schema()
    }
}

/// Payload for `button@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonPress {
    /// Action word, one of the spellings in [`crate::pure_codec::ButtonAction`].
    pub action: String,
}

impl TypedSchema for ButtonPress {
    fn schema_name() -> SchemaName {
        button()
    }

    fn schema_descriptor() -> Schema {
        button_schema()
    }
}

/// Payload for `ble.advertisement@1`: one advertisement as a source observed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleAdvertisementPayload {
    /// Device address as twelve hexadecimal digits, optionally separated by `:` or `-`.
    pub address: String,
    /// Advertising payload as hexadecimal, at most 510 digits.
    pub payload_hex: String,
    /// Received signal strength in dBm, when the source reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi: Option<i8>,
    /// Free-text name of the source, for a human reading the bus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl TypedSchema for BleAdvertisementPayload {
    fn schema_name() -> SchemaName {
        ble_advertisement()
    }

    fn schema_descriptor() -> Schema {
        ble_advertisement_schema()
    }
}

/// Every schema descriptor this Adapter registers on start-up.
pub fn ble_schemas() -> Vec<Schema> {
    vec![
        temperature_schema(),
        humidity_schema(),
        pressure_schema(),
        illuminance_schema(),
        contact_schema(),
        motion_schema(),
        co2_schema(),
        battery_schema(),
        button_schema(),
        ble_advertisement_schema(),
    ]
}

/// Every schema name this Adapter emits.
///
/// `ble.advertisement@1` is deliberately absent: this Adapter consumes it and never publishes
/// it, so declaring it as emitted would claim a capability it does not have.
pub fn ble_emitted_schema_names() -> Vec<SchemaName> {
    vec![
        temperature(),
        humidity(),
        pressure(),
        illuminance(),
        contact(),
        motion(),
        co2(),
        battery(),
        button(),
    ]
}

/// The safety class of every schema this Adapter publishes.
pub const BLE_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_descriptor_is_standard_and_named() {
        for schema in ble_schemas() {
            assert_eq!(schema.safety, BLE_SAFETY_CLASS, "{}", schema.name);
        }
        let names: Vec<String> = ble_schemas()
            .into_iter()
            .map(|schema| schema.name.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                "temperature@1".to_string(),
                "humidity@1".to_string(),
                "pressure@1".to_string(),
                "illuminance@1".to_string(),
                "contact@1".to_string(),
                "motion@1".to_string(),
                "co2@1".to_string(),
                "battery@1".to_string(),
                "button@1".to_string(),
                "ble.advertisement@1".to_string(),
            ]
        );
    }

    #[test]
    fn retained_and_ephemeral_flags_match_their_meaning() {
        assert!(pressure_schema().retained);
        assert!(illuminance_schema().retained);
        assert!(contact_schema().retained);
        assert!(motion_schema().retained);
        assert!(co2_schema().retained);
        assert!(battery_schema().retained);
        assert!(!button_schema().retained, "a press is an edge, not state");
        let advertisement = ble_advertisement_schema();
        assert!(!advertisement.retained);
        assert!(advertisement.ephemeral, "an advertisement is live-only");
    }

    #[test]
    fn typed_payloads_round_trip() {
        let pressure = PressureReading {
            hectopascal: 1013.25,
        };
        let value = serde_json::to_value(pressure).expect("serializes");
        assert_eq!(value["hectopascal"], 1013.25);
        let back: PressureReading = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, pressure);

        let battery = BatteryReading {
            level: 87.0,
            low: false,
        };
        let value = serde_json::to_value(battery).expect("serializes");
        assert_eq!(value["level"], 87.0);
        assert_eq!(value["low"], false);

        let press = ButtonPress {
            action: "double_press".to_string(),
        };
        let value = serde_json::to_value(press).expect("serializes");
        assert_eq!(value["action"], "double_press");
    }

    #[test]
    fn emitted_names_exclude_the_source_contract() {
        let emitted: Vec<String> = ble_emitted_schema_names()
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        assert!(!emitted.contains(&"ble.advertisement@1".to_string()));
        assert_eq!(emitted.len(), 9);
    }
}
