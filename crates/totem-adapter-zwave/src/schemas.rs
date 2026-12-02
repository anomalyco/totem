//! Normalized Totem Schemas projected from Z-Wave Command Classes.
//!
//! Standard reusable schemas (`switch@1`, `brightness@1`, `temperature@1`, `humidity@1`,
//! `occupancy@1`, `thermostat@1`) come from [`totem_adapter_sdk::schemas`] so Flows written
//! against any other Adapter keep working. Only the three Z-Wave-specific shapes are
//! declared here.
//!
//! `lock@1` is deliberately declared [`SafetyClass::Critical`] — the same descriptor the
//! Home Assistant bridge speaks — so `totem-core` never lets a lock be actuated through a
//! Standard schema or without a pinned grant.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Canonical schema name for `lock@1` ([`SafetyClass::Critical`]).
pub fn lock() -> SchemaName {
    SchemaName::parse("lock@1").expect("static schema valid")
}

/// Canonical schema name for `zwave.sensor@1`.
pub fn zwave_sensor() -> SchemaName {
    SchemaName::parse("zwave.sensor@1").expect("static schema valid")
}

/// Canonical schema name for `zwave.notification@1`.
pub fn zwave_notification() -> SchemaName {
    SchemaName::parse("zwave.notification@1").expect("static schema valid")
}

/// Descriptor for `lock@1` (retained, **`SafetyClass::Critical`**).
pub fn lock_schema() -> Schema {
    Schema::new(
        lock(),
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
    .with_description("Physical lock state and actuation (SafetyClass::Critical)")
}

/// Descriptor for `zwave.sensor@1` (retained, `SafetyClass::Standard`).
pub fn zwave_sensor_schema() -> Schema {
    Schema::new(
        zwave_sensor(),
        json!({
            "type": "object",
            "required": ["value", "property", "command_class"],
            "properties": {
                "value": { "type": "number" },
                "unit": { "type": "string" },
                "property": { "type": "string" },
                "command_class": { "type": "integer", "minimum": 0, "maximum": 65535 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Raw Z-Wave Multilevel Sensor reading with its Command Class and unit")
}

/// Descriptor for `zwave.notification@1` (non-retained, `SafetyClass::Standard`).
pub fn zwave_notification_schema() -> Schema {
    Schema::new(
        zwave_notification(),
        json!({
            "type": "object",
            "required": ["node_id"],
            "properties": {
                "node_id": { "type": "integer", "minimum": 0, "maximum": 65535 },
                "notification_type": { "type": "integer", "minimum": 0 },
                "event": { "type": "integer", "minimum": 0 },
                "label": { "type": "string" },
                "event_label": { "type": "string" },
                "parameters": {}
            }
        }),
    )
    .with_retained(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Z-Wave Notification Command Class push")
}

/// Returns every Z-Wave-specific schema descriptor declared by this Adapter.
pub fn zwave_schemas() -> Vec<Schema> {
    vec![
        lock_schema(),
        zwave_sensor_schema(),
        zwave_notification_schema(),
    ]
}

/// Returns the [`SchemaName`]s of every Z-Wave-specific schema this Adapter speaks.
pub fn zwave_schema_names() -> Vec<SchemaName> {
    vec![lock(), zwave_sensor(), zwave_notification()]
}

/// Payload for `lock@1` (`SafetyClass::Critical`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockState {
    /// `true` when the bolt is fully secured.
    pub locked: bool,
    /// Optional normalized state name (`"locked"`, `"unlocked"`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl LockState {
    /// Builds a confirmed lock state with the canonical state name.
    pub fn confirmed(locked: bool) -> Self {
        Self {
            locked,
            state: Some(if locked { "locked" } else { "unlocked" }.to_string()),
        }
    }
}

impl TypedSchema for LockState {
    fn schema_name() -> SchemaName {
        lock()
    }

    fn schema_descriptor() -> Schema {
        lock_schema()
    }
}

/// Payload for `zwave.sensor@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZwaveSensorReading {
    /// Finite numeric reading exactly as the controller reported it.
    pub value: f64,
    /// Unit string from the value metadata, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Value property name, e.g. `"Illuminance"`.
    pub property: String,
    /// Originating Z-Wave Command Class.
    pub command_class: u16,
}

impl TypedSchema for ZwaveSensorReading {
    fn schema_name() -> SchemaName {
        zwave_sensor()
    }

    fn schema_descriptor() -> Schema {
        zwave_sensor_schema()
    }
}

/// Payload for `zwave.notification@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZwaveNotificationEvent {
    /// Node that raised the notification.
    pub node_id: u16,
    /// Notification type code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_type: Option<u32>,
    /// Notification event code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<u32>,
    /// Notification type label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Notification event label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_label: Option<String>,
    /// Raw notification parameters, forwarded verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<serde_json::Value>,
}

impl TypedSchema for ZwaveNotificationEvent {
    fn schema_name() -> SchemaName {
        zwave_notification()
    }

    fn schema_descriptor() -> Schema {
        zwave_notification_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_is_critical_and_retained() {
        let schema = lock_schema();
        assert_eq!(schema.name, lock());
        assert_eq!(schema.safety, SafetyClass::Critical);
        assert!(schema.retained);
        assert!(!schema.ephemeral);
    }

    #[test]
    fn lock_payload_requires_locked() {
        let payload = serde_json::to_value(LockState::confirmed(false)).unwrap();
        assert_eq!(payload, json!({ "locked": false, "state": "unlocked" }));
    }

    #[test]
    fn notification_schema_is_not_retained() {
        assert!(!zwave_notification_schema().retained);
        assert!(zwave_sensor_schema().retained);
    }
}
