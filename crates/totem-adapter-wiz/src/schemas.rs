//! Versioned Totem Schema descriptors and typed payloads owned by `totem-adapter-wiz`.
//!
//! `switch@1`, `brightness@1` and `color_temp@1` are the shared SDK schemas; this module adds a
//! typed payload for `color@1`, an RGB colour normalized into a hue/saturation pair.
//!
//! # Safety classification
//!
//! Every schema this adapter publishes is
//! [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard). A WiZ device
//! is a lamp or a plug: the adapter exposes no lock, cover, valve or alarm. The audit in
//! [`validate_schemas`] refuses to register any barrier schema below
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical), so a future
//! barrier surface cannot be mounted as standard by accident.

use serde::{Deserialize, Serialize};
use totem_adapter_sdk::schemas::{brightness_schema, color_temp_schema, switch_schema};
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::TypedSchema;

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";
/// Schema tag of a normalized brightness thing (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";
/// Schema tag of a normalized colour thing (`{"hue": 0..=360, "saturation": 0.0..=1.0}`).
pub const COLOR_SCHEMA_TAG: &str = "color@1";
/// Schema tag of a colour-temperature thing (`{"kelvin": 1000..=20000}`).
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";

/// Schema tags a host must register at `SafetyClass::Critical`.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// The safety class of every schema this adapter publishes.
pub const WIZ_SAFETY_CLASS: SafetyClass = SafetyClass::Standard;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// Canonical schema name for `color@1`.
#[must_use]
pub fn color() -> SchemaName {
    totem_adapter_sdk::schemas::color()
}

/// Descriptor for `color@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn color_schema() -> Schema {
    totem_adapter_sdk::schemas::color_schema()
}

/// Payload for `color@1`: hue in degrees and saturation as a `0.0..=1.0` fraction.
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
pub fn wiz_schemas() -> Vec<Schema> {
    vec![
        switch_schema(),
        brightness_schema(),
        color_schema(),
        color_temp_schema(),
    ]
}

/// Every schema name this adapter emits and accepts.
#[must_use]
pub fn wiz_schema_names() -> Vec<SchemaName> {
    wiz_schemas()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_the_four_standard_schemas() {
        let names: Vec<String> = wiz_schema_names()
            .into_iter()
            .map(|name| name.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            [
                SWITCH_SCHEMA_TAG,
                BRIGHTNESS_SCHEMA_TAG,
                COLOR_SCHEMA_TAG,
                COLOR_TEMP_SCHEMA_TAG
            ]
        );
        for schema in wiz_schemas() {
            assert_eq!(schema.safety, WIZ_SAFETY_CLASS);
        }
        validate_schemas(&wiz_schemas()).expect("valid");
    }

    #[test]
    fn the_colour_payload_matches_its_schema() {
        assert_eq!(ColorState::schema_name().as_str(), COLOR_SCHEMA_TAG);
        let value = serde_json::to_value(ColorState {
            hue: 230.0,
            saturation: 0.8,
        })
        .expect("serializes");
        assert_eq!(value["hue"], 230.0);
        assert_eq!(value["saturation"], 0.8);
    }

    #[test]
    fn a_downgraded_barrier_schema_is_refused() {
        let downgraded = Schema::new(
            SchemaName::parse("lock@1").expect("name"),
            serde_json::json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard);
        assert!(validate_schemas(&[downgraded]).is_err());
    }
}
