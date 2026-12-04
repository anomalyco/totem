//! Versioned Totem Schema descriptors and typed payloads owned by `totem-adapter-govee`.
//!
//! `switch@1`, `brightness@1` and `color_temp@1` are the shared SDK schemas; this module adds
//! `color@1`, the one piece of data the Govee LAN protocol carries that the SDK does not already
//! describe: an RGB colour normalized into a hue/saturation pair.
//!
//! # Safety classification
//!
//! Every schema this adapter publishes is
//! [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard). A Govee light is a lamp: the
//! adapter exposes no lock, cover, valve or alarm, so there is nothing here that
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical) exists to protect. The audit in
//! [`validate_schemas`] refuses to register any critical schema tag below that class, so a
//! future barrier surface cannot be mounted as standard by accident.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::{brightness_schema, color_temp_schema, switch_schema};
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";
/// Schema tag of a normalized brightness thing (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";
/// Schema tag of a normalized colour thing (`{"hue": 0..=360, "saturation": 0.0..=1.0}`).
pub const COLOR_SCHEMA_TAG: &str = "color@1";
/// Schema tag of a normalized colour-temperature thing (`{"kelvin": 1000..=20000}`).
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";

/// Schema tags a host must register at `SafetyClass::Critical`.
///
/// A Govee light projects none of these, so this list exists only so [`validate_schemas`] can
/// refuse a downgrade if a future family adds one.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// Canonical schema name for `color@1`.
#[must_use]
pub fn color() -> SchemaName {
    SchemaName::parse(COLOR_SCHEMA_TAG).expect("static color@1 schema name is valid")
}

/// Descriptor for `color@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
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
/// produced by the pure conversions in [`crate::codec`], which clamp and wrap every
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
#[must_use]
pub fn govee_schemas() -> Vec<Schema> {
    vec![
        switch_schema(),
        brightness_schema(),
        color_schema(),
        color_temp_schema(),
    ]
}

/// Every schema name this adapter emits and accepts.
#[must_use]
pub fn govee_schema_names() -> Vec<SchemaName> {
    govee_schemas()
        .into_iter()
        .map(|schema| schema.name)
        .collect()
}

/// Refuses a schema set that would register a barrier surface below [`SafetyClass::Critical`].
///
/// # Errors
///
/// [`SdkError::Protocol`](totem_adapter_sdk::SdkError::Protocol) naming the downgraded schema.
pub fn validate_schemas(registered: &[Schema]) -> totem_adapter_sdk::SdkResult<()> {
    for schema in registered {
        if is_critical_schema_tag(schema.name.as_str()) && schema.safety != SafetyClass::Critical {
            return Err(totem_adapter_sdk::SdkError::Protocol(format!(
                "{} must retain SafetyClass::Critical",
                schema.name.as_str()
            )));
        }
    }
    Ok(())
}

/// The safety class of every schema this adapter publishes.
///
/// Returned as a value rather than asserted in prose so the shell, the tests and a future
/// reviewer all read the same answer.
pub const GOVEE_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_schema_is_retained_and_standard() {
        let schema = color_schema();
        assert_eq!(schema.name.as_str(), COLOR_SCHEMA_TAG);
        assert!(schema.retained);
        assert!(!schema.ephemeral);
        assert_eq!(schema.safety, SafetyClass::Standard);
        assert_eq!(schema.safety, GOVEE_SAFETY_CLASS);
    }

    #[test]
    fn typed_payload_matches_its_schema() {
        let payload = ColorState {
            hue: 210.5,
            saturation: 0.75,
        };
        assert_eq!(ColorState::schema_name().as_str(), COLOR_SCHEMA_TAG);
        let value = serde_json::to_value(payload).expect("serializes");
        assert_eq!(value["hue"], 210.5);
        assert_eq!(value["saturation"], 0.75);
        let back: ColorState = serde_json::from_value(value).expect("deserializes");
        assert_eq!(back, payload);
    }

    #[test]
    fn registers_the_four_schemas_this_adapter_owns() {
        let names: Vec<String> = govee_schema_names()
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                SWITCH_SCHEMA_TAG.to_string(),
                BRIGHTNESS_SCHEMA_TAG.to_string(),
                COLOR_SCHEMA_TAG.to_string(),
                COLOR_TEMP_SCHEMA_TAG.to_string()
            ]
        );
        for schema in govee_schemas() {
            assert_eq!(schema.safety, SafetyClass::Standard);
        }
        validate_schemas(&govee_schemas()).unwrap();
    }

    #[test]
    fn a_downgraded_barrier_schema_is_refused() {
        let downgraded = Schema::new(
            SchemaName::parse("lock@1").unwrap(),
            serde_json::json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard);
        assert!(validate_schemas(&[downgraded]).is_err());
    }
}
