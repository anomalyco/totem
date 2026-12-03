//! Schema descriptors and typed payloads for the Adaptive Lighting adapter.
//!
//! The zone status is retained so a Flow that attaches later still sees the current target.
//! The command Request is non-retained: a command is an event, not state.

use serde_json::json;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::TypedSchema;

use crate::reducer::{AdaptiveLightingCommand, ZoneStatus, REQUEST_SCHEMA_TAG, ZONE_SCHEMA_TAG};

/// Canonical schema name for `adaptive_lighting.zone@1`.
pub fn zone() -> SchemaName {
    SchemaName::parse(ZONE_SCHEMA_TAG).expect("static adaptive_lighting.zone@1 is valid")
}

/// Canonical schema name for `adaptive_lighting.request@1`.
pub fn request() -> SchemaName {
    SchemaName::parse(REQUEST_SCHEMA_TAG).expect("static adaptive_lighting.request@1 is valid")
}

/// Descriptor for `adaptive_lighting.zone@1` (retained, `SafetyClass::Standard`).
pub fn zone_schema() -> Schema {
    Schema::new(
        zone(),
        json!({
            "type": "object",
            "required": [
                "zone",
                "enabled",
                "sleep_mode",
                "light_count",
                "active_lights",
                "overridden_lights"
            ],
            "properties": {
                "zone": { "type": "string" },
                "enabled": { "type": "boolean" },
                "sleep_mode": { "type": "boolean" },
                "solar_elevation": { "type": ["number", "null"] },
                "solar_progress": { "type": ["number", "null"] },
                "target_brightness": { "type": ["number", "null"] },
                "target_kelvin": { "type": ["integer", "null"] },
                "light_count": { "type": "integer", "minimum": 0 },
                "active_lights": { "type": "integer", "minimum": 0 },
                "overridden_lights": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Circadian adaptive-lighting status for one zone")
}

/// Descriptor for `adaptive_lighting.request@1` (non-retained, `SafetyClass::Standard`).
pub fn request_schema() -> Schema {
    Schema::new(
        request(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["set_sleep_mode", "set_zone_enabled", "reset_override"]
                },
                "sleep": { "type": "boolean" },
                "zone": { "type": "string" },
                "enabled": { "type": "boolean" },
                "path": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Circadian adaptive-lighting command Request")
}

/// Returns every schema descriptor this crate owns.
pub fn all_schemas() -> Vec<Schema> {
    vec![zone_schema(), request_schema()]
}

impl TypedSchema for ZoneStatus {
    fn schema_name() -> SchemaName {
        zone()
    }

    fn schema_descriptor() -> Schema {
        zone_schema()
    }
}

impl TypedSchema for AdaptiveLightingCommand {
    fn schema_name() -> SchemaName {
        request()
    }

    fn schema_descriptor() -> Schema {
        request_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_schema_is_retained_and_standard() {
        let schema = zone_schema();
        assert_eq!(schema.name.as_str(), ZONE_SCHEMA_TAG);
        assert!(schema.retained);
        assert_eq!(schema.safety, SafetyClass::Standard);
    }

    #[test]
    fn request_schema_is_non_retained_and_standard() {
        let schema = request_schema();
        assert_eq!(schema.name.as_str(), REQUEST_SCHEMA_TAG);
        assert!(!schema.retained);
        assert_eq!(schema.safety, SafetyClass::Standard);
    }

    #[test]
    fn both_schemas_are_advertised() {
        let names: Vec<String> = all_schemas()
            .into_iter()
            .map(|schema| schema.name.as_str().to_string())
            .collect();
        assert_eq!(names, vec![ZONE_SCHEMA_TAG, REQUEST_SCHEMA_TAG]);
    }
}
