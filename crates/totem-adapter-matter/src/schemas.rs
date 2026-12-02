//! Totem Schema descriptors and payloads spoken by the Matter Adapter.
//!
//! The Adapter reuses the canonical `totem-adapter-sdk` schemas for switches,
//! brightness, color temperature, temperature, occupancy and thermostats, and adds
//! `lock@1` here. `lock@1` is [`SafetyClass::Critical`]: physical lock actuation must
//! never be reachable through a Standard schema on a DoorLock endpoint.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::TypedSchema;

use crate::protocol::{LOCK_STATE_LOCKED, LOCK_STATE_NOT_FULLY_LOCKED, LOCK_STATE_UNLOCKED};

/// Canonical schema name for `lock@1`.
pub fn lock() -> SchemaName {
    SchemaName::parse("lock@1").expect("static schema valid")
}

/// Descriptor for `lock@1` (retained, **`SafetyClass::Critical`**).
///
/// The payload matches `totem-adapter-ha-bridge`'s `lock@1` so Flows can drive both
/// Matter and Home Assistant locks with one schema.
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

/// Payload for `lock@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockState {
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl LockState {
    /// Creates a locked confirmation payload.
    pub fn locked() -> Self {
        Self {
            locked: true,
            state: Some("locked".to_string()),
        }
    }

    /// Creates an unlocked confirmation payload.
    pub fn unlocked() -> Self {
        Self {
            locked: false,
            state: Some("unlocked".to_string()),
        }
    }

    /// Projects a Matter DoorLock `LockState` attribute value into `lock@1`.
    ///
    /// `0` (not fully locked) is reported as unlocked plus an explicit state string so
    /// downstream Flows can distinguish a jammed bolt from a clean unlock.
    pub fn from_matter_state(state: u64) -> Option<Self> {
        match state {
            LOCK_STATE_LOCKED => Some(Self::locked()),
            LOCK_STATE_UNLOCKED => Some(Self::unlocked()),
            LOCK_STATE_NOT_FULLY_LOCKED => Some(Self {
                locked: false,
                state: Some("not_fully_locked".to_string()),
            }),
            _ => None,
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

/// Returns every canonical schema descriptor this Adapter registers.
pub fn matter_schemas() -> Vec<Schema> {
    vec![
        schemas::switch_schema(),
        schemas::brightness_schema(),
        schemas::color_temp_schema(),
        schemas::temperature_schema(),
        schemas::occupancy_schema(),
        schemas::thermostat_schema(),
        lock_schema(),
        schemas::adapter_error_schema(),
    ]
}
