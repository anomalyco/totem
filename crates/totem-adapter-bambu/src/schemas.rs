//! Totem schema descriptors this adapter registers and speaks.
//!
//! `temperature@1` and `switch@1` come from [`totem_adapter_sdk::schemas`], so a Flow written
//! against any other adapter keeps working and registration stays idempotent. `printer3d@1` is
//! declared here because no canonical descriptor exists yet.
//!
//! # Safety classes
//!
//! `printer3d@1` is [`SafetyClass::Critical`]: it can pause, resume or stop a machine that heats
//! a nozzle and moves a gantry, so the core downgrades an unpinned path-glob `Allow` on a newly
//! mounted thing to `Ask`. A host that wants the printer thing to emit or accept commands must
//! pin it. The temperature readings and the chamber-light switch are `Standard`: they either
//! only report or control a low-power LED.

use totem_adapter_sdk::schemas as canonical;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

use crate::codec::{BambuThing, GcodeState, SpeedLevel, PRINTER3D_SCHEMA_TAG};

/// Every normalized state word `printer3d@1` may carry.
pub const PRINTER3D_STATE_WORDS: &[&str] = &[
    "idle",
    "preparing",
    "printing",
    "paused",
    "finished",
    "failed",
];

/// Every speed word `printer3d@1` may carry.
pub const SPEED_LEVEL_WORDS: &[&str] = &["silent", "standard", "sport", "ludicrous"];

/// Parses one of this crate's static schema tags.
fn name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static bambu schema tag is valid")
}

/// Schema name for `printer3d@1` ([`SafetyClass::Critical`]).
#[must_use]
pub fn printer3d() -> SchemaName {
    name(PRINTER3D_SCHEMA_TAG)
}

/// Canonical schema name for `temperature@1`.
#[must_use]
pub fn temperature() -> SchemaName {
    canonical::temperature()
}

/// Canonical schema name for `switch@1`.
#[must_use]
pub fn switch() -> SchemaName {
    canonical::switch()
}

/// Descriptor for `printer3d@1` (retained, **`SafetyClass::Critical`**).
///
/// The payload carries the state word plus whichever telemetry the printer last reported. The
/// same descriptor also accepts command actions, so a Flow can address one thing for everything
/// a print job needs:
///
/// ```json
/// {"action":"pause"}
/// {"action":"set_speed","speed":"sport"}
/// {"action":"pushall"}
/// ```
#[must_use]
pub fn printer3d_schema() -> Schema {
    Schema::new(
        printer3d(),
        serde_json::json!({
            "type": "object",
            "required": ["state"],
            "properties": {
                "state": {
                    "type": "string",
                    "enum": PRINTER3D_STATE_WORDS
                },
                "progress_percent": {
                    "type": "number", "minimum": 0, "maximum": 100
                },
                "remaining_minutes": { "type": "integer", "minimum": 0 },
                "layer": { "type": "integer", "minimum": 0 },
                "total_layers": { "type": "integer", "minimum": 0 },
                "nozzle_target_celsius": { "type": "number" },
                "bed_target_celsius": { "type": "number" },
                "speed": {
                    "type": "string",
                    "enum": SPEED_LEVEL_WORDS
                },
                "hms_errors": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["attr", "code"],
                        "properties": {
                            "attr": { "type": "integer", "minimum": 0 },
                            "code": { "type": "integer", "minimum": 0 }
                        }
                    }
                },
                "ams": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["unit", "slot"],
                        "properties": {
                            "unit": { "type": "integer", "minimum": 0, "maximum": 255 },
                            "slot": { "type": "integer", "minimum": 0, "maximum": 255 },
                            "filament": { "type": "string" },
                            "color": { "type": "string" },
                            "remaining_percent": {
                                "type": "integer", "minimum": 0, "maximum": 100
                            },
                            "low": { "type": "boolean" }
                        }
                    }
                },
                "action": {
                    "type": "string",
                    "enum": ["pause", "resume", "stop", "set_speed", "set_chamber_light", "pushall"]
                },
                "on": { "type": "boolean" },
                "level": { "type": "integer", "minimum": 1, "maximum": 4 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("3D printer job state, telemetry and control (SafetyClass::Critical)")
}

/// The descriptor one thing advertises.
#[must_use]
pub fn thing_schema(thing: BambuThing) -> Schema {
    match thing {
        BambuThing::Printer => printer3d_schema(),
        BambuThing::NozzleTemperature
        | BambuThing::BedTemperature
        | BambuThing::ChamberTemperature => canonical::temperature_schema(),
        BambuThing::ChamberLight => canonical::switch_schema(),
    }
}

/// Every descriptor this adapter registers, in a stable order.
#[must_use]
pub fn bambu_schemas() -> Vec<Schema> {
    vec![
        printer3d_schema(),
        canonical::temperature_schema(),
        canonical::switch_schema(),
    ]
}

/// Every schema name this adapter may emit.
#[must_use]
pub fn emitted_schema_names() -> Vec<SchemaName> {
    vec![printer3d(), temperature(), switch()]
}

/// Every schema name this adapter accepts a command on.
#[must_use]
pub fn command_schema_names() -> Vec<SchemaName> {
    vec![printer3d(), switch()]
}

/// The state words as a stable list, for diagnostics and tests.
#[must_use]
pub fn state_words() -> Vec<&'static str> {
    GcodeState::ALL
        .into_iter()
        .map(GcodeState::as_str)
        .collect()
}

/// The speed words as a stable list, for diagnostics and tests.
#[must_use]
pub fn speed_words() -> Vec<&'static str> {
    SpeedLevel::ALL
        .into_iter()
        .map(SpeedLevel::as_str)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_thing_has_a_descriptor_whose_name_matches_its_tag() {
        for thing in BambuThing::ALL {
            assert_eq!(thing_schema(thing).name.as_str(), thing.schema_tag());
        }
    }

    #[test]
    fn the_printer_is_critical_and_the_readings_are_standard() {
        assert_eq!(printer3d_schema().safety, SafetyClass::Critical);
        for thing in [
            BambuThing::NozzleTemperature,
            BambuThing::BedTemperature,
            BambuThing::ChamberTemperature,
            BambuThing::ChamberLight,
        ] {
            assert_eq!(thing_schema(thing).safety, SafetyClass::Standard);
        }
    }

    #[test]
    fn every_descriptor_is_retained_and_unique() {
        let schemas = bambu_schemas();
        assert_eq!(schemas.len(), 3);
        for schema in &schemas {
            assert!(schema.retained);
            assert!(!schema.ephemeral);
        }
        let mut names: Vec<&str> = schemas.iter().map(|schema| schema.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), schemas.len());
        assert_eq!(emitted_schema_names().len(), schemas.len());
        assert_eq!(command_schema_names().len(), 2);
    }

    #[test]
    fn the_declared_words_match_the_codec() {
        assert_eq!(PRINTER3D_STATE_WORDS, state_words());
        assert_eq!(SPEED_LEVEL_WORDS, speed_words());
    }
}
