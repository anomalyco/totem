//! Versioned Totem schema descriptors emitted and accepted by the simulated house.
//!
//! Every descriptor here follows the agreed Totem <-> HAP contract:
//! state schemas are `retained` so a new subscriber (the HTTP/SSE API, the HomeKit
//! bridge, `totem-ui`) immediately sees the last value, and request schemas are
//! non-retained correlated commands.
//!
//! `lock@1`, `lock.request@1`, `cover@1` and `cover.request@1` are registered with
//! [`SafetyClass::Critical`] because they actuate physical barriers; see
//! `totem_core::grant` for why a newly mounted Thing on a `Critical` schema is never
//! silently auto-allowed under a path-glob grant.

use serde_json::{json, Value};
use totem_core::{SafetyClass, Schema, SchemaName};

/// Parses a static schema name (`name@major`).
pub fn name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

/// Canonical name of `switch@1`.
pub fn switch() -> SchemaName {
    name("switch@1")
}

/// Canonical name of `brightness@1`.
pub fn brightness() -> SchemaName {
    name("brightness@1")
}

/// Canonical name of `color@1`.
pub fn color() -> SchemaName {
    name("color@1")
}

/// Canonical name of `color_temp@1`.
pub fn color_temp() -> SchemaName {
    name("color_temp@1")
}

/// Canonical name of `temperature@1`.
pub fn temperature() -> SchemaName {
    name("temperature@1")
}

/// Canonical name of `humidity@1`.
pub fn humidity() -> SchemaName {
    name("humidity@1")
}

/// Canonical name of `motion@1`.
pub fn motion() -> SchemaName {
    name("motion@1")
}

/// Canonical name of `occupancy@1`.
pub fn occupancy() -> SchemaName {
    name("occupancy@1")
}

/// Canonical name of `contact@1`.
pub fn contact() -> SchemaName {
    name("contact@1")
}

/// Canonical name of `lock@1` (`SafetyClass::Critical`).
pub fn lock() -> SchemaName {
    name("lock@1")
}

/// Canonical name of `thermostat@1`.
pub fn thermostat() -> SchemaName {
    name("thermostat@1")
}

/// Canonical name of `cover@1` (`SafetyClass::Critical`).
pub fn cover() -> SchemaName {
    name("cover@1")
}

/// Canonical name of `blind@1`.
pub fn blind() -> SchemaName {
    name("blind@1")
}

/// Canonical name of `fan@1`.
pub fn fan() -> SchemaName {
    name("fan@1")
}

/// Canonical name of `outlet@1`.
pub fn outlet() -> SchemaName {
    name("outlet@1")
}

/// Canonical name of `smoke@1`.
pub fn smoke() -> SchemaName {
    name("smoke@1")
}

/// Canonical name of `co@1`.
pub fn co() -> SchemaName {
    name("co@1")
}

/// Canonical name of `leak@1`.
pub fn leak() -> SchemaName {
    name("leak@1")
}

/// Canonical name of `security_system@1`.
pub fn security_system() -> SchemaName {
    name("security_system@1")
}

/// Canonical name of `battery@1`.
pub fn battery() -> SchemaName {
    name("battery@1")
}

/// Canonical name of `weather@1` (simulated outdoor conditions; extra Thing).
pub fn weather() -> SchemaName {
    name("weather@1")
}

/// Canonical name of `energy@1` (simulated whole-home power; extra Thing).
pub fn energy() -> SchemaName {
    name("energy@1")
}

/// Canonical name of `adapter.error@1`, used as the correlated error Response schema.
pub fn adapter_error() -> SchemaName {
    name("adapter.error@1")
}

/// Request schema name for a writable state schema (`<family>.request@1`).
pub fn request_for(state: &SchemaName) -> SchemaName {
    name(&format!("{}.request@{}", state.family(), state.major()))
}

/// Returns every schema name registered with [`SafetyClass::Critical`].
pub fn critical_schema_names() -> Vec<SchemaName> {
    vec![
        lock(),
        name("lock.request@1"),
        cover(),
        name("cover.request@1"),
        security_system(),
        name("security_system.request@1"),
    ]
}

/// Returns the names of every request schema the simulated house answers.
pub fn request_schema_names() -> Vec<SchemaName> {
    vec![
        name("switch.request@1"),
        name("brightness.request@1"),
        name("color.request@1"),
        name("color_temp.request@1"),
        name("lock.request@1"),
        name("thermostat.request@1"),
        name("cover.request@1"),
        name("blind.request@1"),
        name("fan.request@1"),
        name("outlet.request@1"),
        name("security_system.request@1"),
    ]
}

/// All command schema names handled by the simulated house: both the HomeKit bridge's
/// `*.request@1` forms and the canonical state-named request forms (`switch@1`,
/// `brightness@1`, etc.) sent by `totem-ui`, `totem-adapter-flow`, and `totem-cli`.
pub fn command_schema_names() -> Vec<SchemaName> {
    let mut out = request_schema_names();
    out.extend([
        name("switch@1"),
        name("brightness@1"),
        name("color@1"),
        name("color_temp@1"),
        name("lock@1"),
        name("thermostat@1"),
        name("cover@1"),
        name("blind@1"),
        name("fan@1"),
        name("outlet@1"),
        name("security_system@1"),
    ]);
    out
}

fn state(name: SchemaName, json_schema: Value, description: &str) -> Schema {
    Schema::new(name, json_schema)
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description(description)
}

fn critical(name: SchemaName, json_schema: Value, description: &str) -> Schema {
    Schema::new(name, json_schema)
        .with_retained(true)
        .with_safety(SafetyClass::Critical)
        .with_description(description)
}

fn request(name: SchemaName, json_schema: Value, description: &str) -> Schema {
    Schema::new(name, json_schema)
        .with_retained(false)
        .with_safety(SafetyClass::Standard)
        .with_description(description)
}

fn critical_request(name: SchemaName, json_schema: Value, description: &str) -> Schema {
    Schema::new(name, json_schema)
        .with_retained(false)
        .with_safety(SafetyClass::Critical)
        .with_description(description)
}

/// Returns every retained state schema descriptor the simulated house emits.
pub fn state_schemas() -> Vec<Schema> {
    vec![
        state(
            switch(),
            json!({ "type": "object", "required": ["on"], "properties": { "on": { "type": "boolean" } } }),
            "Binary power state",
        ),
        state(
            brightness(),
            json!({ "type": "object", "required": ["level"], "properties": { "level": { "type": "number", "minimum": 0, "maximum": 100 } } }),
            "Luminance level in percent (0..=100)",
        ),
        state(
            color(),
            json!({
                "type": "object",
                "required": ["hue", "saturation"],
                "properties": {
                    "hue": { "type": "number", "minimum": 0, "maximum": 360 },
                    "saturation": { "type": "number", "minimum": 0, "maximum": 1 }
                }
            }),
            "Hue in arcdegrees and saturation from 0.0 to 1.0",
        ),
        state(
            color_temp(),
            json!({
                "type": "object",
                "properties": {
                    "kelvin": { "type": "integer", "minimum": 1000, "maximum": 10000 },
                    "mireds": { "type": "integer", "minimum": 100, "maximum": 1000 }
                }
            }),
            "Correlated colour temperature in Kelvin and/or mireds",
        ),
        state(
            temperature(),
            json!({ "type": "object", "required": ["celsius"], "properties": { "celsius": { "type": "number" } } }),
            "Ambient temperature in degrees Celsius",
        ),
        state(
            humidity(),
            json!({ "type": "object", "required": ["percent"], "properties": { "percent": { "type": "number", "minimum": 0, "maximum": 100 } } }),
            "Relative humidity in percent",
        ),
        state(
            motion(),
            json!({ "type": "object", "required": ["detected"], "properties": { "detected": { "type": "boolean" } } }),
            "Motion detection",
        ),
        state(
            occupancy(),
            json!({ "type": "object", "required": ["occupied"], "properties": { "occupied": { "type": "boolean" } } }),
            "Area occupancy (distinct from motion)",
        ),
        state(
            contact(),
            json!({
                "type": "object",
                "properties": {
                    "state": { "type": "integer", "minimum": 0, "maximum": 1 },
                    "open": { "type": "boolean" }
                }
            }),
            "Contact sensor state (0 = closed, 1 = open)",
        ),
        critical(
            lock(),
            json!({
                "type": "object",
                "properties": {
                    "locked": { "type": "boolean" },
                    "current_state": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "target_state": { "type": "integer", "minimum": 0, "maximum": 1 },
                    "state": { "type": "string", "enum": ["locked", "unlocked", "locking", "unlocking"] }
                }
            }),
            "Door lock state (SafetyClass::Critical)",
        ),
        state(
            thermostat(),
            json!({
                "type": "object",
                "properties": {
                    "current_mode": { "type": "integer", "minimum": 0, "maximum": 2 },
                    "target_mode": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "current_temp": { "type": "number" },
                    "target_temp": { "type": "number", "minimum": 10, "maximum": 38 },
                    "display_units": { "type": "integer", "minimum": 0, "maximum": 1 }
                }
            }),
            "Thermostat modes, setpoint and ambient temperature",
        ),
        // Covers, blinds and the alarm follow the shared definitions every integration uses:
        // one scale (0.0 fully closed to 1.0 fully open), the same requests, and the alarm is
        // protected like a lock.
        totem_adapter_sdk::schemas::cover_schema(),
        totem_adapter_sdk::schemas::blind_schema(),
        state(
            fan(),
            json!({
                "type": "object",
                "required": ["on"],
                "properties": {
                    "on": { "type": "boolean" },
                    "speed": { "type": "number", "minimum": 0, "maximum": 100 }
                }
            }),
            "Fan active state and rotation speed in percent",
        ),
        state(
            outlet(),
            json!({
                "type": "object",
                "required": ["on"],
                "properties": {
                    "on": { "type": "boolean" },
                    "in_use": { "type": "boolean" }
                }
            }),
            "Outlet relay state and load detection",
        ),
        state(
            smoke(),
            json!({ "type": "object", "required": ["detected"], "properties": { "detected": { "type": "boolean" } } }),
            "Smoke detection",
        ),
        state(
            co(),
            json!({ "type": "object", "required": ["detected"], "properties": { "detected": { "type": "boolean" } } }),
            "Carbon monoxide detection",
        ),
        state(
            leak(),
            json!({ "type": "object", "required": ["detected"], "properties": { "detected": { "type": "boolean" } } }),
            "Water leak detection",
        ),
        totem_adapter_sdk::schemas::security_system_schema(),
        state(
            battery(),
            json!({
                "type": "object",
                "properties": {
                    "level": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "charging": { "type": "boolean" },
                    "low": { "type": "boolean" }
                }
            }),
            "Battery level, charging state and low-battery flag",
        ),
        state(
            weather(),
            json!({
                "type": "object",
                "properties": {
                    "temperature_celsius": { "type": "number" },
                    "humidity_percent": { "type": "number", "minimum": 0, "maximum": 100 },
                    "wind_kph": { "type": "number", "minimum": 0 },
                    "pressure_hpa": { "type": "number" },
                    "condition": { "type": "string" }
                }
            }),
            "Simulated outdoor weather conditions",
        ),
        state(
            energy(),
            json!({
                "type": "object",
                "properties": {
                    "power_watts": { "type": "number", "minimum": 0 },
                    "energy_kwh": { "type": "number", "minimum": 0 },
                    "voltage_v": { "type": "number", "minimum": 0 }
                }
            }),
            "Simulated whole-home power draw and accumulated energy",
        ),
    ]
}

/// Returns every non-retained request schema descriptor the simulated house accepts.
pub fn request_schemas() -> Vec<Schema> {
    vec![
        request(
            name("switch.request@1"),
            json!({ "type": "object", "required": ["on"], "properties": { "on": { "type": "boolean" } } }),
            "Set binary power state",
        ),
        request(
            name("brightness.request@1"),
            json!({ "type": "object", "required": ["level"], "properties": { "level": { "type": "number", "minimum": 0, "maximum": 100 } } }),
            "Set luminance level in percent",
        ),
        request(
            name("color.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "hue": { "type": "number", "minimum": 0, "maximum": 360 },
                    "saturation": { "type": "number", "minimum": 0, "maximum": 1 }
                }
            }),
            "Set hue and/or saturation",
        ),
        request(
            name("color_temp.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "kelvin": { "type": "integer", "minimum": 1000, "maximum": 10000 },
                    "mireds": { "type": "integer", "minimum": 100, "maximum": 1000 }
                }
            }),
            "Set correlated colour temperature in Kelvin or mireds",
        ),
        critical_request(
            name("lock.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "locked": { "type": "boolean" },
                    "target_state": { "type": "integer", "minimum": 0, "maximum": 1 }
                }
            }),
            "Lock or unlock a door lock (SafetyClass::Critical)",
        ),
        request(
            name("thermostat.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "target_mode": { "type": "integer", "minimum": 0, "maximum": 3 },
                    "target_temp": { "type": "number", "minimum": 10, "maximum": 38 },
                    "display_units": { "type": "integer", "minimum": 0, "maximum": 1 },
                    "cooling_threshold": { "type": "number", "minimum": 10, "maximum": 38 },
                    "heating_threshold": { "type": "number", "minimum": 10, "maximum": 38 },
                    "target_humidity": { "type": "number", "minimum": 0, "maximum": 100 }
                }
            }),
            "Set thermostat mode, setpoint, display units, auto thresholds and/or humidity setpoint",
        ),
        critical_request(
            name("cover.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["open", "close"] },
                    "position": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "target_state": { "type": "string", "enum": ["open", "closed"] }
                }
            }),
            "Open or close a garage door (SafetyClass::Critical)",
        ),
        request(
            name("blind.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "position": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "target_position": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "action": { "type": "string", "enum": ["open", "close", "stop"] },
                    "target_horizontal_tilt": { "type": "number", "minimum": -90, "maximum": 90 },
                    "target_vertical_tilt": { "type": "number", "minimum": -90, "maximum": 90 },
                    "hold_position": { "type": "boolean" }
                }
            }),
            "Move a blind: a position from 0.0 fully closed to 1.0 fully open, or open, close or stop",
        ),
        request(
            name("fan.request@1"),
            json!({
                "type": "object",
                "properties": {
                    "on": { "type": "boolean" },
                    "speed": { "type": "number", "minimum": 0, "maximum": 100 },
                    "target_state": { "type": "integer", "minimum": 0, "maximum": 1 },
                    "rotation_direction": { "type": "integer", "minimum": 0, "maximum": 1 },
                    "swing_mode": { "type": "integer", "minimum": 0, "maximum": 1 },
                    "lock_physical_controls": { "type": "integer", "minimum": 0, "maximum": 1 }
                }
            }),
            "Set fan active state, rotation speed, mode, direction, swing and/or child lock",
        ),
        request(
            name("outlet.request@1"),
            json!({ "type": "object", "required": ["on"], "properties": { "on": { "type": "boolean" } } }),
            "Set outlet relay state",
        ),
        critical_request(
            name("security_system.request@1"),
            json!({
                "type": "object",
                "required": ["target_state"],
                "properties": { "target_state": { "type": "string", "enum": ["disarmed", "armed_home", "armed_away", "armed_night", "alarm"] } }
            }),
            "Set security system target state",
        ),
        request(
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
            "Non-retained correlated error response from a request handler",
        ),
    ]
}

/// Returns every schema descriptor the simulated house registers before mounting.
pub fn all_schemas() -> Vec<Schema> {
    let mut out = state_schemas();
    out.extend(request_schemas());
    out
}
