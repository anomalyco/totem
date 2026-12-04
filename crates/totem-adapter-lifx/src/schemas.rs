//! Versioned Totem Schema descriptors and typed payloads owned by `totem-adapter-lifx`.
//!
//! `switch@1`, `brightness@1` and `color_temp@1` are the shared SDK schemas; this module adds
//! `color@1`, the one piece of data the LIFX LAN protocol carries that the SDK does not already
//! describe: a hue/saturation pair.
//!
//! # Safety classification
//!
//! Every schema this adapter publishes is
//! [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard). A LIFX light is a lamp: the
//! adapter exposes no lock, cover, valve or alarm, so there is nothing here that
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical) exists to protect. Adding a
//! Critical schema to this crate later would be a deliberate change, not a default.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::{brightness_schema, color_temp_schema, switch_schema};
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Canonical schema name for `color@1`.
pub fn color() -> SchemaName {
    SchemaName::parse("color@1").expect("static schema valid")
}

/// Descriptor for `color@1` (retained, `SafetyClass::Standard`).
pub fn color_schema() -> Schema {
    Schema::new(
        color(),
        json!({
            "type": "object",
            "required": ["hue", "saturation"],
            "properties": {
                "hue": { "type": "number", "minimum": 0.0, "maximum": 360.0 },
                "saturation": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized hue in degrees [0.0, 360.0) and saturation in [0.0, 1.0]")
}

/// Payload for `color@1`.
///
/// `hue` is degrees on the colour wheel and `saturation` is a `0.0..=1.0` fraction. Both are
/// produced by the pure conversions in [`crate::pure_codec`], which clamp and wrap every
/// device-supplied value before it reaches this struct.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ColorState {
    /// Hue in degrees, `0.0..360.0`.
    pub hue: f64,
    /// Saturation, `0.0..=1.0`.
    pub saturation: f64,
}

impl TypedSchema for ColorState {
    fn schema_name() -> SchemaName {
        color()
    }

    fn schema_descriptor() -> Schema {
        color_schema()
    }
}

/// Every schema descriptor this adapter registers on startup.
pub fn lifx_schemas() -> Vec<Schema> {
    vec![
        switch_schema(),
        brightness_schema(),
        color_schema(),
        color_temp_schema(),
    ]
}

/// Every schema name this adapter emits and accepts.
pub fn lifx_schema_names() -> Vec<SchemaName> {
    lifx_schemas().into_iter().map(|schema| schema.name).collect()
}

/// The safety class of every schema this adapter publishes.
///
/// Returned as a value rather than asserted in prose so the shell, the tests and a future
/// reviewer all read the same answer.
pub const LIFX_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_schema_is_retained_and_standard() {
        let schema = color_schema();
        assert_eq!(schema.name.as_str(), "color@1");
        assert!(schema.retained);
        assert!(!schema.ephemeral);
        assert_eq!(schema.safety, SafetyClass::Standard);
        assert_eq!(schema.safety, LIFX_SAFETY_CLASS);
    }

    #[test]
    fn typed_payload_matches_its_schema() {
        let payload = ColorState {
            hue: 210.5,
            saturation: 0.75,
        };
        assert_eq!(ColorState::schema_name().as_str(), "color@1");
        let value = serde_json::to_value(payload).expect("serializes");
        assert_eq!(value["hue"], 210.5);
        assert_eq!(value["saturation"], 0.75);
        let back: ColorState = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, payload);
    }

    #[test]
    fn registers_the_four_schemas_this_adapter_owns() {
        let names: Vec<String> = lifx_schema_names()
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                "switch@1".to_string(),
                "brightness@1".to_string(),
                "color@1".to_string(),
                "color_temp@1".to_string()
            ]
        );
        for schema in lifx_schemas() {
            assert_eq!(schema.safety, SafetyClass::Standard);
        }
    }
}
