//! Standard versioned Totem Schemas registered and spoken by the Home Assistant bridge Adapter.
//!
//! Every Schema follows `name@major` versioning and declares its `retained`, `ephemeral`,
//! and [`SafetyClass`] metadata up front so `totem-core`'s `GrantTable` enforces physical
//! safety invariants (for example, [`SafetyClass::Critical`] on `lock@1`) without any
//! protocol-specific logic in core.

use serde_json::json;
use totem_adapter_sdk::totem_core::{AdapterContext, CoreError, SafetyClass, Schema, SchemaName};

/// Standard boolean actuation/state schema (`switch@1`).
pub fn schema_switch() -> SchemaName {
    SchemaName::parse("switch@1").expect("static schema valid")
}

/// Standard normalized luminance schema (`brightness@1`, `0.0..=1.0`).
pub fn schema_brightness() -> SchemaName {
    SchemaName::parse("brightness@1").expect("static schema valid")
}

/// Standard Celsius temperature reading schema (`temperature@1`).
pub fn schema_temperature() -> SchemaName {
    SchemaName::parse("temperature@1").expect("static schema valid")
}

/// Standard relative humidity percentage schema (`humidity@1`).
pub fn schema_humidity() -> SchemaName {
    SchemaName::parse("humidity@1").expect("static schema valid")
}

/// Standard motion/occupancy detection schema (`motion@1`).
pub fn schema_motion() -> SchemaName {
    SchemaName::parse("motion@1").expect("static schema valid")
}

/// Standard physical lock schema (`lock@1`), classified [`SafetyClass::Critical`].
pub fn schema_lock() -> SchemaName {
    SchemaName::parse("lock@1").expect("static schema valid")
}

/// Standard physical barrier/cover schema (`cover@1`), classified [`SafetyClass::Critical`].
pub fn schema_cover() -> SchemaName {
    SchemaName::parse("cover@1").expect("static schema valid")
}

/// Standard climate setpoint/mode schema (`thermostat@1`).
pub fn schema_thermostat() -> SchemaName {
    SchemaName::parse("thermostat@1").expect("static schema valid")
}

/// Generic normalized state schema (`state@1`) carrying domain, state string, and attributes.
pub fn schema_state() -> SchemaName {
    SchemaName::parse("state@1").expect("static schema valid")
}

/// Non-retained actuation confirmation response schema (`ha.confirmation@1`).
pub fn schema_ha_confirmation() -> SchemaName {
    SchemaName::parse("ha.confirmation@1").expect("static schema valid")
}

/// Non-retained adapter-level error response schema (`ha.error@1`).
pub fn schema_ha_error() -> SchemaName {
    SchemaName::parse("ha.error@1").expect("static schema valid")
}

/// Returns all standard Totem Schemas emitted or accepted by the Home Assistant bridge Adapter.
pub fn standard_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            schema_switch(),
            json!({
                "type": "object",
                "required": ["on"],
                "properties": {
                    "on": { "type": "boolean" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("Normalized binary power/switch state and control"),
        Schema::new(
            schema_brightness(),
            json!({
                "type": "object",
                "required": ["level"],
                "properties": {
                    "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("Normalized luminance level in [0.0, 1.0]"),
        Schema::new(
            schema_temperature(),
            json!({
                "type": "object",
                "required": ["celsius"],
                "properties": {
                    "celsius": { "type": "number" },
                    "raw_value": { "type": "number" },
                    "unit": { "type": "string" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("Normalized temperature reading in degrees Celsius"),
        Schema::new(
            schema_humidity(),
            json!({
                "type": "object",
                "required": ["percent"],
                "properties": {
                    "percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("Relative humidity reading in percent"),
        Schema::new(
            schema_motion(),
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
        .with_description("Motion, occupancy, or presence detection reading"),
        Schema::new(
            schema_lock(),
            json!({
                "type": "object",
                "required": ["locked"],
                "properties": {
                    "locked": { "type": "boolean" },
                    "state": { "type": "string" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Critical)
        .with_description("Physical lock state and actuation (SafetyClass::Critical)"),
        Schema::new(
            schema_cover(),
            json!({
                "type": "object",
                "properties": {
                    "position": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "tilt": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "state": { "type": "string" },
                    "action": { "type": "string" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Critical)
        .with_description(
            "Normalized barrier/cover position and actuation (SafetyClass::Critical)",
        ),
        Schema::new(
            schema_thermostat(),
            json!({
                "type": "object",
                "properties": {
                    "mode": { "type": "string" },
                    "target_celsius": { "type": "number" },
                    "current_celsius": { "type": "number" },
                    "hvac_action": { "type": "string" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("Climate mode and Celsius setpoint state and control"),
        Schema::new(
            schema_state(),
            json!({
                "type": "object",
                "required": ["state"],
                "properties": {
                    "state": { "type": "string" },
                    "domain": { "type": "string" },
                    "attributes": { "type": "object" },
                    "source_trust": { "type": "string" }
                }
            }),
        )
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("Normalized generic state projection"),
        Schema::new(
            schema_ha_confirmation(),
            json!({
                "type": "object",
                "required": ["confirmed", "ha_service", "ha_target"],
                "properties": {
                    "confirmed": { "type": "boolean" },
                    "ha_service": { "type": "string" },
                    "ha_target": { "type": "string" }
                }
            }),
        )
        .with_retained(false)
        .with_safety(SafetyClass::Standard)
        .with_description("Non-retained confirmation of an outbound Home Assistant service call"),
        Schema::new(
            schema_ha_error(),
            json!({
                "type": "object",
                "required": ["ok", "rejected", "code", "message"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "rejected": { "type": "boolean" },
                    "code": { "type": "string" },
                    "message": { "type": "string" }
                }
            }),
        )
        .with_retained(false)
        .with_safety(SafetyClass::Standard)
        .with_description("Non-retained adapter error response for a failed or rejected request"),
    ]
}

/// Returns the list of [`SchemaName`]s emitted by the bridge Adapter.
pub fn emitted_schema_names() -> Vec<SchemaName> {
    vec![
        SchemaName::adapter_health(),
        schema_switch(),
        schema_brightness(),
        schema_temperature(),
        schema_humidity(),
        schema_motion(),
        schema_lock(),
        schema_cover(),
        schema_thermostat(),
        schema_state(),
        schema_ha_confirmation(),
        schema_ha_error(),
    ]
}

/// Returns the list of [`SchemaName`]s accepted by the bridge Adapter for outbound Requests.
pub fn accepted_schema_names() -> Vec<SchemaName> {
    vec![
        schema_switch(),
        schema_brightness(),
        schema_lock(),
        schema_cover(),
        schema_thermostat(),
        schema_state(),
    ]
}

/// Registers every standard bridge Schema in `totem-core`'s `SchemaRegistry` via `AdapterContext`.
pub fn register_standard_schemas(ctx: &AdapterContext) -> Result<(), CoreError> {
    for schema in standard_schemas() {
        ctx.register_schema(schema)?;
    }
    Ok(())
}
