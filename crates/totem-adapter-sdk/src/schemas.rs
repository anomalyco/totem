//! Standard reusable Totem Schema descriptors and typed payloads.
//!
//! Sharing canonical versioned schemas across Adapters ensures interoperable Flows
//! and avoids duplicating identical JSON Schema definitions in every Adapter crate.

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_core::{AdapterContext, CoreError, SafetyClass, Schema, SchemaName};

/// Trait associating a strongly typed Rust payload struct with its versioned Totem [`Schema`].
pub trait TypedSchema: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Returns the canonical versioned [`SchemaName`] (e.g. `switch@1`).
    fn schema_name() -> SchemaName;

    /// Returns the full [`Schema`] descriptor registered in `totem-core`.
    fn schema_descriptor() -> Schema;
}

/// Canonical schema name for `switch@1`.
pub fn switch() -> SchemaName {
    SchemaName::parse("switch@1").expect("static schema valid")
}

/// Canonical schema name for `brightness@1`.
pub fn brightness() -> SchemaName {
    SchemaName::parse("brightness@1").expect("static schema valid")
}

/// Canonical schema name for `color_temp@1`.
pub fn color_temp() -> SchemaName {
    SchemaName::parse("color_temp@1").expect("static schema valid")
}

/// Canonical schema name for `temperature@1`.
pub fn temperature() -> SchemaName {
    SchemaName::parse("temperature@1").expect("static schema valid")
}

/// Canonical schema name for `humidity@1`.
pub fn humidity() -> SchemaName {
    SchemaName::parse("humidity@1").expect("static schema valid")
}

/// Canonical schema name for `occupancy@1`.
pub fn occupancy() -> SchemaName {
    SchemaName::parse("occupancy@1").expect("static schema valid")
}

/// Canonical schema name for `cover@1` (`SafetyClass::Critical`).
pub fn cover() -> SchemaName {
    SchemaName::parse("cover@1").expect("static schema valid")
}

/// Canonical schema name for `thermostat@1`.
pub fn thermostat() -> SchemaName {
    SchemaName::parse("thermostat@1").expect("static schema valid")
}

/// Canonical schema name for `sun@1`.
pub fn sun() -> SchemaName {
    SchemaName::parse("sun@1").expect("static schema valid")
}

/// Canonical schema name for `clock.tick@1`.
pub fn clock_tick() -> SchemaName {
    SchemaName::parse("clock.tick@1").expect("static schema valid")
}

/// Canonical schema name for `adapter.error@1` (non-retained handler error response).
pub fn adapter_error() -> SchemaName {
    SchemaName::parse("adapter.error@1").expect("static schema valid")
}

/// Canonical schema name for `energy.kwh@1` (a cumulative energy counter).
pub fn energy_kwh() -> SchemaName {
    SchemaName::parse("energy.kwh@1").expect("static schema valid")
}

/// Canonical schema name for `power.watts@1` (instantaneous active power).
pub fn power_watts() -> SchemaName {
    SchemaName::parse("power.watts@1").expect("static schema valid")
}

/// Descriptor for `switch@1` (retained, `SafetyClass::Standard`).
pub fn switch_schema() -> Schema {
    Schema::new(
        switch(),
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
    .with_description("Normalized binary power/switch state and control")
}

/// Descriptor for `brightness@1` (retained, `SafetyClass::Standard`).
pub fn brightness_schema() -> Schema {
    Schema::new(
        brightness(),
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
    .with_description("Normalized luminance level in [0.0, 1.0]")
}

/// Descriptor for `color_temp@1` (retained, `SafetyClass::Standard`).
pub fn color_temp_schema() -> Schema {
    Schema::new(
        color_temp(),
        json!({
            "type": "object",
            "required": ["kelvin"],
            "properties": {
                "kelvin": { "type": "integer", "minimum": 1000, "maximum": 20000 },
                "mireds": { "type": "integer", "minimum": 50, "maximum": 1000 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized correlated color temperature in Kelvin")
}

/// Descriptor for `temperature@1` (retained, `SafetyClass::Standard`).
pub fn temperature_schema() -> Schema {
    Schema::new(
        temperature(),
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
    .with_description("Normalized temperature reading in degrees Celsius")
}

/// Descriptor for `humidity@1` (retained, `SafetyClass::Standard`).
pub fn humidity_schema() -> Schema {
    Schema::new(
        humidity(),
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
    .with_description("Relative humidity reading in percent")
}

/// Descriptor for `occupancy@1` (retained, `SafetyClass::Standard`).
pub fn occupancy_schema() -> Schema {
    Schema::new(
        occupancy(),
        json!({
            "type": "object",
            "required": ["occupied"],
            "properties": {
                "occupied": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized area occupancy or presence detection reading")
}

/// Descriptor for `cover@1` (retained, **`SafetyClass::Critical`**).
///
/// Classified [`SafetyClass::Critical`] because covers include motorized gates,
/// garage doors, and physical barriers; newly mounted Things matched by a
/// path-glob Grant downgrade to `Ask` until explicitly pinned.
pub fn cover_schema() -> Schema {
    Schema::new(
        cover(),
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
    .with_description("Normalized barrier/cover position and actuation (SafetyClass::Critical)")
}

/// Descriptor for `thermostat@1` (retained, `SafetyClass::Standard`).
pub fn thermostat_schema() -> Schema {
    Schema::new(
        thermostat(),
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
    .with_description("Climate mode and Celsius setpoint state and control")
}

/// Descriptor for `sun@1` (retained, `SafetyClass::Standard`).
pub fn sun_schema() -> Schema {
    Schema::new(
        sun(),
        json!({
            "type": "object",
            "required": ["elevation", "azimuth", "above_horizon"],
            "properties": {
                "elevation": { "type": "number" },
                "azimuth": { "type": "number" },
                "above_horizon": { "type": "boolean" },
                "next_rising": { "type": "string", "format": "date-time" },
                "next_setting": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Solar position and horizon state")
}

/// Descriptor for `clock.tick@1` (non-retained, `SafetyClass::Standard`).
///
/// Matches `totem-adapter-clock`'s schema identically so registration is idempotent.
pub fn clock_tick_schema() -> Schema {
    Schema::new(
        clock_tick(),
        json!({
            "type": "object",
            "required": ["schedule", "interval_ms", "sequence", "emitted_at"],
            "properties": {
                "schedule": { "type": "string" },
                "interval_ms": { "type": "integer", "minimum": 0 },
                "sequence": { "type": "integer", "minimum": 1 },
                "emitted_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Periodic or manually driven clock tick fact event")
}

/// Descriptor for `adapter.error@1` (non-retained, `SafetyClass::Standard`).
pub fn adapter_error_schema() -> Schema {
    Schema::new(
        adapter_error(),
        json!({
            "type": "object",
            "required": ["ok", "code", "message"],
            "properties": {
                "ok": { "type": "boolean" },
                "code": { "type": "string" },
                "message": { "type": "string" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Non-retained correlated error response from an Adapter Request handler")
}

/// Descriptor for `energy.kwh@1` (retained, `SafetyClass::Standard`).
///
/// A cumulative energy counter in kilowatt-hours, as a metering plug or meter reports it. A
/// device can reset its counter (Shelly's `ResetCounters`, a replaced meter), so a consumer
/// reads a drop as a reset, never as negative energy. Every integration that reports or reads
/// this reading registers this one descriptor.
pub fn energy_kwh_schema() -> Schema {
    Schema::new(
        energy_kwh(),
        json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 },
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Cumulative energy counter in kilowatt-hours; a drop means the counter was reset")
}

/// Descriptor for `power.watts@1` (retained, `SafetyClass::Standard`).
///
/// Instantaneous active power in watts. It has no lower bound: a meter on a solar or battery
/// circuit reads negative while power flows back. Every integration that reports or reads
/// this reading registers this one descriptor.
pub fn power_watts_schema() -> Schema {
    Schema::new(
        power_watts(),
        json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" },
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous active power in watts")
}

/// Returns all standard reusable SDK schema descriptors.
pub fn common_schemas() -> Vec<Schema> {
    vec![
        switch_schema(),
        brightness_schema(),
        color_temp_schema(),
        temperature_schema(),
        humidity_schema(),
        occupancy_schema(),
        cover_schema(),
        thermostat_schema(),
        sun_schema(),
        clock_tick_schema(),
        adapter_error_schema(),
        energy_kwh_schema(),
        power_watts_schema(),
    ]
}

/// Registers every standard SDK schema descriptor via [`AdapterContext::register_schema`].
pub fn register_common_schemas(ctx: &AdapterContext) -> Result<(), CoreError> {
    for schema in common_schemas() {
        ctx.register_schema(schema)?;
    }
    Ok(())
}

/// Payload for `switch@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchState {
    pub on: bool,
}

impl TypedSchema for SwitchState {
    fn schema_name() -> SchemaName {
        switch()
    }

    fn schema_descriptor() -> Schema {
        switch_schema()
    }
}

/// Payload for `brightness@1` (`level` normalized to `0.0..=1.0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrightnessState {
    pub level: f64,
}

impl TypedSchema for BrightnessState {
    fn schema_name() -> SchemaName {
        brightness()
    }

    fn schema_descriptor() -> Schema {
        brightness_schema()
    }
}

/// Payload for `color_temp@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColorTempState {
    pub kelvin: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mireds: Option<u32>,
}

impl TypedSchema for ColorTempState {
    fn schema_name() -> SchemaName {
        color_temp()
    }

    fn schema_descriptor() -> Schema {
        color_temp_schema()
    }
}

/// Payload for `temperature@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemperatureReading {
    pub celsius: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

impl TypedSchema for TemperatureReading {
    fn schema_name() -> SchemaName {
        temperature()
    }

    fn schema_descriptor() -> Schema {
        temperature_schema()
    }
}

/// Payload for `humidity@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HumidityReading {
    pub percent: f64,
}

impl TypedSchema for HumidityReading {
    fn schema_name() -> SchemaName {
        humidity()
    }

    fn schema_descriptor() -> Schema {
        humidity_schema()
    }
}

/// Payload for `occupancy@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OccupancyState {
    pub occupied: bool,
}

impl TypedSchema for OccupancyState {
    fn schema_name() -> SchemaName {
        occupancy()
    }

    fn schema_descriptor() -> Schema {
        occupancy_schema()
    }
}

/// Payload for `cover@1` (`SafetyClass::Critical`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CoverState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tilt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

impl TypedSchema for CoverState {
    fn schema_name() -> SchemaName {
        cover()
    }

    fn schema_descriptor() -> Schema {
        cover_schema()
    }
}

/// Payload for `thermostat@1`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ThermostatState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_celsius: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_celsius: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hvac_action: Option<String>,
}

impl TypedSchema for ThermostatState {
    fn schema_name() -> SchemaName {
        thermostat()
    }

    fn schema_descriptor() -> Schema {
        thermostat_schema()
    }
}

/// Payload for `sun@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SunPosition {
    pub elevation: f64,
    pub azimuth: f64,
    pub above_horizon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_rising: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_setting: Option<DateTime<Utc>>,
}

impl TypedSchema for SunPosition {
    fn schema_name() -> SchemaName {
        sun()
    }

    fn schema_descriptor() -> Schema {
        sun_schema()
    }
}

/// Payload for `clock.tick@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockTick {
    pub schedule: String,
    pub interval_ms: u64,
    pub sequence: u64,
    pub emitted_at: DateTime<Utc>,
}

impl TypedSchema for ClockTick {
    fn schema_name() -> SchemaName {
        clock_tick()
    }

    fn schema_descriptor() -> Schema {
        clock_tick_schema()
    }
}

/// Payload for `adapter.error@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterErrorPayload {
    pub ok: bool,
    pub code: String,
    pub message: String,
}

impl AdapterErrorPayload {
    /// Creates a new failure payload with `ok = false`.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: code.into(),
            message: message.into(),
        }
    }
}

impl TypedSchema for AdapterErrorPayload {
    fn schema_name() -> SchemaName {
        adapter_error()
    }

    fn schema_descriptor() -> Schema {
        adapter_error_schema()
    }
}
