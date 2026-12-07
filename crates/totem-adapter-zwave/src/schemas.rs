//! Normalized Totem Schemas projected from Z-Wave Command Classes.
//!
//! Standard reusable schemas (`switch@1`, `brightness@1`, `temperature@1`, `humidity@1`,
//! `occupancy@1`, `thermostat@1`) come from [`totem_adapter_sdk::schemas`] so Flows written
//! against any other Adapter keep working. Only the Z-Wave-specific shapes are declared
//! here.
//!
//! `lock@1` is deliberately declared [`SafetyClass::Critical`] (the same descriptor the
//! Home Assistant bridge speaks), so `totem-core` never lets a lock be actuated through a
//! Standard schema or without a pinned grant.
//!
//! `zwave.controller@1` (adding and removing devices, rebuilding routes) is also
//! [`SafetyClass::Critical`], and ephemeral because a request can carry a device PIN.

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

/// Canonical schema name for `zwave.controller@1`: requests that add or remove devices and
/// rebuild routes ([`SafetyClass::Critical`], ephemeral).
pub fn zwave_controller() -> SchemaName {
    SchemaName::parse("zwave.controller@1").expect("static schema valid")
}

/// Canonical schema name for `zwave.controller_status@1`: where adding, removing or
/// re-routing devices stands.
pub fn zwave_controller_status() -> SchemaName {
    SchemaName::parse("zwave.controller_status@1").expect("static schema valid")
}
/// Descriptor for `lock@1` (retained, **`SafetyClass::Critical`**).
pub fn lock_schema() -> Schema {
    totem_adapter_sdk::schemas::lock_schema()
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

/// Descriptor for `zwave.controller@1` (**`SafetyClass::Critical`**, ephemeral, not retained).
///
/// Adding a device decides which keys it gets, and removing one can take a door lock off
/// the network, so every request needs a pinned grant or a person's approval, and tainted
/// LLM callers are refused. The request can carry the device PIN, so the schema is
/// ephemeral: Storage and Agent subscribers never receive it.
pub fn zwave_controller_schema() -> Schema {
    Schema::new(
        zwave_controller(),
        json!({
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "enum": [
                        "begin_inclusion", "stop_inclusion", "grant_security_classes",
                        "enter_dsk_pin", "begin_exclusion", "stop_exclusion",
                        "begin_rebuilding_routes", "stop_rebuilding_routes"
                    ]
                },
                "strategy": { "enum": ["default", "security_s2", "security_s0", "insecure"] },
                "allow_weak_security": { "type": "boolean" },
                "classes": {
                    "type": "array",
                    "items": {
                        "enum": ["s2_unauthenticated", "s2_authenticated", "s2_access_control", "s0_legacy"]
                    }
                },
                "allow_downgrade": { "type": "boolean" },
                "pin": { "type": "string", "pattern": "^[0-9]{5}$" },
                "include_sleeping": { "type": "boolean" }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(true)
    .with_safety(SafetyClass::Critical)
    .with_description(
        "Add or remove Z-Wave devices (approving S2 security and entering the device PIN) and rebuild routes",
    )
}

/// Descriptor for `zwave.controller_status@1` (retained, `SafetyClass::Standard`).
///
/// Never carries a PIN or a key: only the phase, the security classes a device asked for,
/// the public part of its DSK, route progress and how the last operation ended.
pub fn zwave_controller_status_schema() -> Schema {
    Schema::new(
        zwave_controller_status(),
        json!({
            "type": "object",
            "required": ["phase"],
            "properties": {
                "phase": {
                    "enum": [
                        "idle", "including", "awaiting_grant", "awaiting_dsk_pin",
                        "bootstrapping", "excluding", "rebuilding_routes"
                    ]
                },
                "strategy": { "type": "string" },
                "requested_classes": { "type": "array", "items": { "type": "string" } },
                "client_side_auth": { "type": "boolean" },
                "partial_dsk": { "type": "string" },
                "route_progress": { "type": "object" },
                "last": { "type": "object" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Where adding, removing or re-routing Z-Wave devices stands")
}

/// Returns every Z-Wave-specific schema descriptor declared by this Adapter.
pub fn zwave_schemas() -> Vec<Schema> {
    vec![
        lock_schema(),
        zwave_sensor_schema(),
        zwave_notification_schema(),
        zwave_controller_schema(),
        zwave_controller_status_schema(),
    ]
}

/// Returns the [`SchemaName`]s of every Z-Wave-specific schema this Adapter speaks.
pub fn zwave_schema_names() -> Vec<SchemaName> {
    vec![
        lock(),
        zwave_sensor(),
        zwave_notification(),
        zwave_controller(),
        zwave_controller_status(),
    ]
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
    fn controller_requests_are_critical_and_never_stored() {
        let schema = zwave_controller_schema();
        assert_eq!(schema.name, zwave_controller());
        assert_eq!(schema.safety, SafetyClass::Critical);
        assert!(schema.ephemeral, "a request can carry the device PIN");
        assert!(!schema.retained);

        let status = zwave_controller_status_schema();
        assert_eq!(status.safety, SafetyClass::Standard);
        assert!(status.retained && !status.ephemeral);
        assert_eq!(zwave_schemas().len(), zwave_schema_names().len());
    }

    #[test]
    fn notification_schema_is_not_retained() {
        assert!(!zwave_notification_schema().retained);
        assert!(zwave_sensor_schema().retained);
    }
}
