//! Normalized Wrath Schemas emitted by the ESPHome Adapter.
//!
//! Protocol-agnostic schemas (`switch@1`, `brightness@1`, `color_temp@1`,
//! `temperature@1`, `humidity@1`, `occupancy@1`, `cover@1` with
//! [`wrath_core::SafetyClass::Critical`], `thermostat@1`) come from
//! [`wrath_adapter_sdk::schemas`] so Flows written against one Adapter work with
//! every other one.
//!
//! Only the shapes that have no standard Wrath schema yet live here:
//! - [`SensorReading`] for generic numeric readings (`sensor@1`),
//! - [`BinarySensorReading`] for generic boolean readings (`binary_sensor@1`),
//! - [`ButtonPress`] for momentary actions (`button.press@1`),
//! - [`NodeInfo`] for retained node metadata (`esphome.node_info@1`),
//! - [`NumberValue`] for number entities (`number@1`),
//! - [`SelectOption`] for select entities (`select@1`),
//! - [`TextSensorReading`] for read-only text (`text_sensor@1`).
//!
//! Fans, locks, valves and light colour use the shared definitions (`fan@1`, `lock@1`
//! and `valve@1` with [`wrath_core::SafetyClass::Critical`] for the last two, and
//! `color@1`); [`FanState`], [`LockState`], [`ValveState`] and [`ColorState`] are this
//! Adapter's typed views of them and register the shared descriptors unchanged.

use serde::{Deserialize, Serialize};
use serde_json::json;
use wrath_adapter_sdk::schemas::{self as standard, TypedSchema};
use wrath_adapter_sdk::wrath_core::{SafetyClass, Schema, SchemaName};

/// Canonical schema name for `sensor@1`.
pub fn sensor() -> SchemaName {
    SchemaName::parse("sensor@1").expect("static schema valid")
}

/// Canonical schema name for `binary_sensor@1`.
pub fn binary_sensor() -> SchemaName {
    SchemaName::parse("binary_sensor@1").expect("static schema valid")
}

/// Canonical schema name for `button.press@1`: a press the hub sends to an ESPHome button.
///
/// Not `button.press@1`, which is a press a remote reports to the hub.
pub fn button_press() -> SchemaName {
    SchemaName::parse("button.press@1").expect("static schema valid")
}

/// Canonical schema name for `esphome.node_info@1`.
pub fn node_info() -> SchemaName {
    SchemaName::parse("esphome.node_info@1").expect("static schema valid")
}

/// Descriptor for `sensor@1` (retained, `SafetyClass::Standard`).
pub fn sensor_schema() -> Schema {
    Schema::new(
        sensor(),
        json!({
            "type": "object",
            "required": ["value"],
            "properties": {
                "value": { "type": "number" },
                "unit": { "type": "string" },
                "device_class": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Generic numeric reading with its protocol-reported unit")
}

/// Descriptor for `binary_sensor@1` (retained, `SafetyClass::Standard`).
pub fn binary_sensor_schema() -> Schema {
    Schema::new(
        binary_sensor(),
        json!({
            "type": "object",
            "required": ["active"],
            "properties": {
                "active": { "type": "boolean" },
                "device_class": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Generic boolean reading with its protocol-reported device class")
}

/// Descriptor for `button.press@1` (non-retained, `SafetyClass::Standard`).
///
/// A button press is a momentary action acknowledgement, not durable state, so
/// it is not retained by the bus.
pub fn button_press_schema() -> Schema {
    Schema::new(
        button_press(),
        json!({
            "type": "object",
            "required": ["pressed"],
            "properties": {
                "pressed": { "type": "boolean" }
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Momentary button action and its acceptance acknowledgement")
}

/// Descriptor for `esphome.node_info@1` (retained, `SafetyClass::Standard`).
pub fn node_info_schema() -> Schema {
    Schema::new(
        node_info(),
        json!({
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": { "type": "string" },
                "friendly_name": { "type": "string" },
                "esphome_version": { "type": "string" },
                "model": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Retained ESPHome node metadata reported by DeviceInfoResponse")
}

/// Canonical schema name for `number@1`.
pub fn number() -> SchemaName {
    SchemaName::parse("number@1").expect("static schema valid")
}

/// Canonical schema name for `select@1`.
pub fn select() -> SchemaName {
    SchemaName::parse("select@1").expect("static schema valid")
}

/// Canonical schema name for `text_sensor@1`.
pub fn text_sensor() -> SchemaName {
    SchemaName::parse("text_sensor@1").expect("static schema valid")
}

/// Descriptor for `number@1` (retained, `SafetyClass::Standard`).
///
/// A device setpoint with the bounds the device advertised. A request carries `value`;
/// the Adapter clamps it into `min..=max` and snaps it to `step` before sending.
pub fn number_schema() -> Schema {
    Schema::new(
        number(),
        json!({
            "type": "object",
            "required": ["value"],
            "properties": {
                "value": { "type": "number" },
                "min": { "type": "number" },
                "max": { "type": "number" },
                "step": { "type": "number" },
                "unit": { "type": "string" },
                "device_class": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Numeric device setting, clamped to its min, max and step")
}

/// Descriptor for `select@1` (retained, `SafetyClass::Standard`).
///
/// A request carries `option`, which must be one of the device's advertised `options`.
pub fn select_schema() -> Schema {
    Schema::new(
        select(),
        json!({
            "type": "object",
            "required": ["option"],
            "properties": {
                "option": { "type": "string" },
                "options": { "type": "array", "items": { "type": "string" } }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("One option chosen from the device's advertised list")
}

/// Descriptor for `text_sensor@1` (retained, `SafetyClass::Standard`, read-only).
pub fn text_sensor_schema() -> Schema {
    Schema::new(
        text_sensor(),
        json!({
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": { "type": "string" },
                "device_class": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Read-only text a device reports")
}

/// Returns every non-standard Schema descriptor this Adapter registers.
pub fn esphome_schemas() -> Vec<Schema> {
    vec![
        sensor_schema(),
        binary_sensor_schema(),
        button_press_schema(),
        node_info_schema(),
        number_schema(),
        select_schema(),
        text_sensor_schema(),
    ]
}

/// Returns the shared descriptors (from [`wrath_adapter_sdk::schemas`]) this Adapter
/// registers beyond [`wrath_adapter_sdk::schemas::common_schemas`].
pub fn shared_schemas() -> Vec<Schema> {
    vec![
        standard::power_schema(),
        standard::energy_schema(),
        standard::fan_schema(),
        standard::lock_schema(),
        standard::valve_schema(),
        standard::color_schema(),
    ]
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PowerReading {
    pub watts: f64,
}

impl TypedSchema for PowerReading {
    fn schema_name() -> SchemaName {
        standard::power()
    }

    fn schema_descriptor() -> Schema {
        standard::power_schema()
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct EnergyReading {
    pub kwh: f64,
}

impl TypedSchema for EnergyReading {
    fn schema_name() -> SchemaName {
        standard::energy()
    }

    fn schema_descriptor() -> Schema {
        standard::energy_schema()
    }
}

/// Payload for `number@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumberValue {
    /// The setting's value.
    pub value: f64,
    /// Smallest accepted value, when the device advertised one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    /// Largest accepted value, when the device advertised one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// Step between accepted values, when the device advertised one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<f64>,
    /// Unit, when the device reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Device class hint, when the device reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
}

impl TypedSchema for NumberValue {
    fn schema_name() -> SchemaName {
        number()
    }

    fn schema_descriptor() -> Schema {
        number_schema()
    }
}

/// Payload for `select@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOption {
    /// The chosen option.
    pub option: String,
    /// Every option the device offers (Facts only; ignored in a request).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

impl TypedSchema for SelectOption {
    fn schema_name() -> SchemaName {
        select()
    }

    fn schema_descriptor() -> Schema {
        select_schema()
    }
}

/// Payload for `text_sensor@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextSensorReading {
    /// Text exactly as reported (capped by the codec).
    pub text: String,
    /// Device class hint, when the device reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
}

impl TypedSchema for TextSensorReading {
    fn schema_name() -> SchemaName {
        text_sensor()
    }

    fn schema_descriptor() -> Schema {
        text_sensor_schema()
    }
}

/// Payload for the shared `fan@1`: `speed` is a percentage; `oscillating` and
/// `direction` (`forward` or `reverse`) appear when the fan supports them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FanState {
    /// On or off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    /// Speed in percent `0.0..=100.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<f64>,
    /// Oscillation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oscillating: Option<bool>,
    /// Direction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
}

impl TypedSchema for FanState {
    fn schema_name() -> SchemaName {
        standard::fan()
    }

    fn schema_descriptor() -> Schema {
        standard::fan_schema()
    }
}

/// Payload for the shared `lock@1` (`SafetyClass::Critical`).
///
/// `locked` is `true` only when the lock reports that it is locked; `state` says more
/// (`locked`, `unlocked`, `jammed`, `locking`, `unlocking`). A request sets `locked`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockState {
    /// Whether the lock is locked.
    pub locked: bool,
    /// The lock's own state word (a string here; other integrations may send a number).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<serde_json::Value>,
}

impl TypedSchema for LockState {
    fn schema_name() -> SchemaName {
        standard::lock()
    }

    fn schema_descriptor() -> Schema {
        standard::lock_schema()
    }
}

/// Payload for the shared `valve@1` (`SafetyClass::Critical`).
///
/// `active` and `on` are `true` while the valve is not fully closed. ESPHome valves also
/// report `position` (`0.0` closed to `1.0` open) and `state` (`open`, `closed`,
/// `opening`, `closing`). A request sets `active` or `on`, a `position` when the valve
/// supports one, or `action` (`open`, `close`, `stop`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ValveState {
    /// Open (or opening) rather than closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Same as `active`, for integrations that say `on`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    /// Position from `0.0` closed to `1.0` open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<f64>,
    /// `open`, `closed`, `opening` or `closing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Request only: `open`, `close` or `stop`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

impl TypedSchema for ValveState {
    fn schema_name() -> SchemaName {
        standard::valve()
    }

    fn schema_descriptor() -> Schema {
        standard::valve_schema()
    }
}

/// Payload for the shared `color@1`: hue in degrees and saturation `0.0..=1.0`, plus the
/// RGB triple (`0..=255`) the light reports. A request may carry `hue` and/or
/// `saturation`, or all of `r`, `g` and `b`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ColorState {
    /// Hue in degrees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hue: Option<f64>,
    /// Saturation from `0.0` (white) to `1.0` (full colour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturation: Option<f64>,
    /// Red channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<u32>,
    /// Green channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g: Option<u32>,
    /// Blue channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b: Option<u32>,
}

impl TypedSchema for ColorState {
    fn schema_name() -> SchemaName {
        standard::color()
    }

    fn schema_descriptor() -> Schema {
        standard::color_schema()
    }
}

/// Payload for `sensor@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorReading {
    /// Numeric value exactly as reported by the node.
    pub value: f64,
    /// Unit string reported by the node, when it reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Device class hint reported by the node, when it reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
}

impl TypedSchema for SensorReading {
    fn schema_name() -> SchemaName {
        sensor()
    }

    fn schema_descriptor() -> Schema {
        sensor_schema()
    }
}

/// Payload for `binary_sensor@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinarySensorReading {
    /// `true` when the sensor is active.
    pub active: bool,
    /// Device class hint reported by the node, when it reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
}

impl TypedSchema for BinarySensorReading {
    fn schema_name() -> SchemaName {
        binary_sensor()
    }

    fn schema_descriptor() -> Schema {
        binary_sensor_schema()
    }
}

/// Payload for `button.press@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonPress {
    /// `true` once the node accepted the button command.
    pub pressed: bool,
}

impl TypedSchema for ButtonPress {
    fn schema_name() -> SchemaName {
        button_press()
    }

    fn schema_descriptor() -> Schema {
        button_press_schema()
    }
}

/// Payload for `esphome.node_info@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Node hostname (`App.set_name()`).
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Friendly display name, when the node reports one.
    pub friendly_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// ESPHome firmware version, when the node reports one.
    pub esphome_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Board model, when the node reports one.
    pub model: Option<String>,
}

impl TypedSchema for NodeInfo {
    fn schema_name() -> SchemaName {
        node_info()
    }

    fn schema_descriptor() -> Schema {
        node_info_schema()
    }
}

/// Sanitizes an arbitrary protocol identifier into one valid Wrath [`wrath_adapter_sdk::wrath_core::Path`]
/// segment: lowercase ASCII alphanumerics, `-` and `_` only.
///
/// Empty or fully-removed identifiers become `"unnamed"`. The result is capped at
/// 48 characters so joined paths stay well below any reasonable limit.
pub fn sanitize_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    let mut last_dash = false;
    for ch in raw.chars() {
        let ch = ch.to_ascii_lowercase();
        let keep = if ch.is_ascii_alphanumeric() || ch == '_' {
            Some(ch)
        } else if ch == '-' || ch == '.' || ch == ' ' || ch == '/' {
            Some('-')
        } else {
            None
        };
        let Some(ch) = keep else { continue };
        if ch == '-' {
            if last_dash || out.is_empty() {
                continue;
            }
            last_dash = true;
        } else {
            last_dash = false;
        }
        out.push(ch);
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches(['-', '_']).to_string();
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_produces_valid_path_segments() {
        assert_eq!(
            sanitize_path_segment("Living Room Lamp"),
            "living-room-lamp"
        );
        assert_eq!(sanitize_path_segment("Garage/Door #1"), "garage-door-1");
        assert_eq!(
            sanitize_path_segment("sensor.temperature_2"),
            "sensor-temperature_2"
        );
        assert_eq!(sanitize_path_segment("  "), "unnamed");
        assert_eq!(sanitize_path_segment("---"), "unnamed");
        assert_eq!(sanitize_path_segment("Ünïcode"), "ncode");

        for raw in [
            "",
            " ",
            "a/b",
            "!!!",
            "Mixed CASE name",
            "x".repeat(200).as_str(),
        ] {
            let segment = sanitize_path_segment(raw);
            assert!(!segment.is_empty());
            assert!(segment.len() <= 48);
            assert!(segment.chars().all(|ch| ch.is_ascii_lowercase()
                || ch.is_ascii_digit()
                || ch == '-'
                || ch == '_'));
            // Every sanitized segment must be accepted by wrath-core.
            assert!(
                wrath_adapter_sdk::wrath_core::Path::new(format!("/esphome/sensor/{segment}"))
                    .is_ok()
            );
        }
    }

    #[test]
    fn schemas_are_registered_with_expected_safety() {
        assert_eq!(sensor_schema().name, sensor());
        assert!(sensor_schema().retained);
        assert_eq!(binary_sensor_schema().name, binary_sensor());
        assert!(binary_sensor_schema().retained);
        assert_eq!(button_press_schema().name, button_press());
        assert!(
            !button_press_schema().retained,
            "button.press@1 is a momentary action, not retained state"
        );
        assert_eq!(node_info_schema().name, node_info());
        assert_eq!(node_info_schema().safety, SafetyClass::Standard);
        for schema in [number_schema(), select_schema(), text_sensor_schema()] {
            assert!(schema.retained);
            assert_eq!(schema.safety, SafetyClass::Standard);
        }
        assert_eq!(number_schema().name.as_str(), "number@1");
        assert_eq!(select_schema().name.as_str(), "select@1");
        assert_eq!(text_sensor_schema().name.as_str(), "text_sensor@1");
    }

    #[test]
    fn locks_and_valves_use_the_shared_critical_definitions() {
        assert_eq!(LockState::schema_descriptor(), standard::lock_schema());
        assert_eq!(LockState::schema_descriptor().safety, SafetyClass::Critical);
        assert_eq!(ValveState::schema_descriptor(), standard::valve_schema());
        assert_eq!(
            ValveState::schema_descriptor().safety,
            SafetyClass::Critical
        );
        assert_eq!(FanState::schema_descriptor(), standard::fan_schema());
        assert_eq!(ColorState::schema_descriptor(), standard::color_schema());
        let shared: Vec<_> = shared_schemas().into_iter().map(|s| s.name).collect();
        assert!(shared.contains(&standard::lock()));
        assert!(shared.contains(&standard::valve()));
        // No name is defined twice between this Adapter's own and shared descriptors.
        for own in esphome_schemas() {
            assert!(!shared.contains(&own.name), "{} defined twice", own.name);
        }
    }

    #[test]
    fn typed_payloads_serialize_with_optional_fields_omitted() {
        let reading = SensorReading {
            value: 21.5,
            unit: Some("°C".to_string()),
            device_class: Some("temperature".to_string()),
        };
        let value = serde_json::to_value(&reading).unwrap();
        assert_eq!(value["value"], 21.5);
        assert_eq!(value["unit"], "°C");

        let bare = SensorReading {
            value: 1.0,
            unit: None,
            device_class: None,
        };
        let value = serde_json::to_value(&bare).unwrap();
        assert!(value.get("unit").is_none());
        assert!(value.get("device_class").is_none());

        let info = NodeInfo {
            name: "attic-node".to_string(),
            friendly_name: None,
            esphome_version: Some("2026.11.0".to_string()),
            model: None,
        };
        let value = serde_json::to_value(&info).unwrap();
        assert_eq!(value["name"], "attic-node");
        assert!(value.get("model").is_none());
    }
}
