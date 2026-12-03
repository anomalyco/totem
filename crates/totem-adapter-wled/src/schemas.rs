//! Totem schema descriptors the WLED adapter emits and accepts.
//!
//! Four of the five schemas are the SDK's canonical ones ([`totem_adapter_sdk::schemas`]), so
//! a flow written against `switch@1` or `brightness@1` works with a WLED strip exactly as it
//! does with any other light. The two Totem does not ship canonically are declared here:
//!
//! - `color@1`: an RGB triple plus the same colour as hue, saturation and value, so a consumer
//!   can render or re-command it without converting;
//! - `wled.effect@1`: the effect, palette and preset selection WLED exposes as bare indices.
//!
//! # Safety class
//!
//! Every schema here is [`SafetyClass::Standard`]. A WLED controller drives addressable LEDs:
//! it is a light, not a lock, cover, valve or alarm, and none of its surfaces is a physical
//! barrier. A deployment that wires a WLED output to something safety-relevant must not use
//! this adapter for it.

use serde_json::json;
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

use crate::codec::{COLOR_SCHEMA_TAG, EFFECT_SCHEMA_TAG};

/// Parsed schema name for `color@1`.
#[must_use]
pub fn color() -> SchemaName {
    SchemaName::parse(COLOR_SCHEMA_TAG).expect("static color@1 schema name is valid")
}

/// Parsed schema name for `wled.effect@1`.
#[must_use]
pub fn wled_effect() -> SchemaName {
    SchemaName::parse(EFFECT_SCHEMA_TAG).expect("static wled.effect@1 schema name is valid")
}

/// Descriptor for `color@1` (retained, [`SafetyClass::Standard`]).
///
/// The payload always carries `r`, `g` and `b` as `0..=255` integers plus the same colour as
/// `h` (`0.0..=360.0`), `s` and `v` (`0.0..=1.0`), each rounded to two decimals so one colour
/// always serialises identically.
#[must_use]
pub fn color_schema() -> Schema {
    Schema::new(
        color(),
        json!({
            "type": "object",
            "required": ["r", "g", "b"],
            "properties": {
                "r": { "type": "integer", "minimum": 0, "maximum": 255 },
                "g": { "type": "integer", "minimum": 0, "maximum": 255 },
                "b": { "type": "integer", "minimum": 0, "maximum": 255 },
                "h": { "type": "number", "minimum": 0.0, "maximum": 360.0 },
                "s": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "v": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized RGB colour with its hue, saturation and value")
}

/// Descriptor for `wled.effect@1` (retained, [`SafetyClass::Standard`]).
///
/// Every field is optional because a thing publishes only what the device reported: a segment
/// effect thing carries `effect` and `palette`, a preset thing carries `preset`. All three are
/// bounded indices, never device-supplied names.
#[must_use]
pub fn wled_effect_schema() -> Schema {
    Schema::new(
        wled_effect(),
        json!({
            "type": "object",
            "properties": {
                "effect": { "type": "integer", "minimum": 0, "maximum": 511 },
                "palette": { "type": "integer", "minimum": 0, "maximum": 511 },
                "preset": { "type": "integer", "minimum": -1, "maximum": 250 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("WLED effect, palette and preset selection by index")
}

/// Every schema descriptor this adapter registers, emits and accepts.
#[must_use]
pub fn wled_schemas() -> Vec<Schema> {
    vec![
        schemas::switch_schema(),
        schemas::brightness_schema(),
        color_schema(),
        schemas::color_temp_schema(),
        wled_effect_schema(),
    ]
}

/// The schema names this adapter emits.
#[must_use]
pub fn emitted_schema_names() -> Vec<SchemaName> {
    vec![
        schemas::switch(),
        schemas::brightness(),
        color(),
        schemas::color_temp(),
        wled_effect(),
    ]
}

/// The schema names this adapter accepts commands on.
///
/// Each is accepted on the whole owned prefix; the pure codec then refuses a command whose
/// schema does not match the aspect its key names, so a `brightness@1` request aimed at a
/// `switch@1` thing never reaches the device.
#[must_use]
pub fn accepted_schema_names() -> Vec<SchemaName> {
    emitted_schema_names()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::WledAspect;

    #[test]
    fn every_aspect_schema_is_declared() {
        let declared: Vec<String> = emitted_schema_names()
            .iter()
            .map(|name| name.as_str().to_string())
            .collect();
        for aspect in WledAspect::ALL {
            assert!(
                declared.contains(&aspect.schema_tag().to_string()),
                "{} must be declared",
                aspect.schema_tag()
            );
        }
        assert_eq!(declared.len(), 5, "five distinct schemas are declared");
    }

    #[test]
    fn every_descriptor_is_retained_and_standard() {
        for schema in wled_schemas() {
            assert!(schema.retained, "{} must be retained", schema.name);
            assert_eq!(
                schema.safety,
                SafetyClass::Standard,
                "{} must be SafetyClass::Standard: a WLED controller is a light, never a \
                 lock, cover, valve or alarm",
                schema.name
            );
        }
    }

    #[test]
    fn descriptors_declare_the_payload_bounds_the_codec_enforces() {
        let colour = color_schema();
        assert_eq!(colour.json_schema["required"], json!(["r", "g", "b"]));
        assert_eq!(colour.json_schema["properties"]["r"]["maximum"], json!(255));
        assert_eq!(
            colour.json_schema["properties"]["h"]["maximum"],
            json!(360.0)
        );

        let effect = wled_effect_schema();
        assert_eq!(
            effect.json_schema["properties"]["preset"]["minimum"],
            json!(-1)
        );
        assert_eq!(
            effect.json_schema["properties"]["effect"]["maximum"],
            json!(511)
        );
    }

    #[test]
    fn accepted_and_emitted_schemas_are_the_same_set() {
        assert_eq!(accepted_schema_names(), emitted_schema_names());
    }
}
