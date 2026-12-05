//! Normalized Totem Schemas emitted by the ESPHome Adapter.
//!
//! Protocol-agnostic schemas (`switch@1`, `brightness@1`, `color_temp@1`,
//! `temperature@1`, `humidity@1`, `occupancy@1`, `cover@1` with
//! [`totem_core::SafetyClass::Critical`], `thermostat@1`) come from
//! [`totem_adapter_sdk::schemas`] so Flows written against one Adapter work with
//! every other one.
//!
//! Only the shapes that have no standard Totem schema yet live here:
//! - [`SensorReading`] for generic numeric readings (`sensor@1`),
//! - [`BinarySensorReading`] for generic boolean readings (`binary_sensor@1`),
//! - [`ButtonPress`] for momentary actions (`button.press@1`),
//! - [`NodeInfo`] for retained node metadata (`esphome.node_info@1`).

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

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

/// Returns every non-standard Schema descriptor this Adapter registers.
pub fn esphome_schemas() -> Vec<Schema> {
    vec![
        sensor_schema(),
        binary_sensor_schema(),
        button_press_schema(),
        node_info_schema(),
    ]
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

/// Sanitizes an arbitrary protocol identifier into one valid Totem [`totem_adapter_sdk::totem_core::Path`]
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
            // Every sanitized segment must be accepted by totem-core.
            assert!(
                totem_adapter_sdk::totem_core::Path::new(format!("/esphome/sensor/{segment}"))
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
