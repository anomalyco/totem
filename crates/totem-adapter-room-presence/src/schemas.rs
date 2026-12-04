//! Versioned Totem Schema descriptors and typed payloads owned by the room-presence Adapter.
//!
//! # Schemas
//!
//! | Name | Direction | Meaning |
//! | --- | --- | --- |
//! | `presence.room@1` | emits | one tracked device's current room, distance and confidence |
//! | `presence.room.occupancy@1` | emits | one room's occupancy with a bounded occupant list |
//! | `occupancy@1` | emits | the canonical SDK occupancy reading, byte-compatible |
//! | `ble.advertisement@1` | receives | the advertisement contract published by the BLE Adapter or a proxy |
//!
//! # Byte compatibility with canonical `occupancy@1`
//!
//! The per-room occupancy capability publishes the SDK's own [`OccupancyState`] under the
//! canonical `occupancy@1` descriptor. Its payload is exactly `{"occupied": true|false}`, the
//! same bytes every other Adapter in this workspace publishes, so a Flow written against a
//! motion sensor or a house aggregate reads a room here without special handling.
//!
//! `presence.room.occupancy@1` is a separate, richer companion on the same room Thing. It adds
//! `occupant_count` and the sorted occupant slugs without changing the canonical payload. A
//! consumer that only understands `occupancy@1` ignores it; one that wants the roster reads it.
//!
//! # `ble.advertisement@1` is a source contract
//!
//! This Adapter consumes advertisements and never publishes them. The descriptor belongs to
//! `totem-adapter-ble`, so this module only names the schema for its Receive grant and never
//! registers a competing descriptor.
//!
//! # Safety
//!
//! Every schema here is [`SafetyClass::Standard`]. Room presence is a passive observation: it
//! opens no lock, moves no cover and sounds no alarm, so there is nothing for
//! [`SafetyClass::Critical`] to gate. No schema in this crate carries a credential.

use serde::{Deserialize, Serialize};
use serde_json::json;
use totem_adapter_sdk::schemas::{
    occupancy as sdk_occupancy, occupancy_schema as sdk_occupancy_schema, OccupancyState,
    TypedSchema,
};
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};

/// Every schema descriptor this crate registers itself.
pub use totem_adapter_sdk::schemas::occupancy_schema;

/// Canonical schema name for `presence.room@1`.
pub fn presence_room() -> SchemaName {
    SchemaName::parse("presence.room@1").expect("static presence.room@1 schema name is valid")
}

/// Canonical schema name for `presence.room.occupancy@1`.
pub fn room_occupancy() -> SchemaName {
    SchemaName::parse("presence.room.occupancy@1")
        .expect("static presence.room.occupancy@1 schema name is valid")
}

/// Canonical schema name for `occupancy@1`, re-exported from the SDK.
pub fn occupancy() -> SchemaName {
    sdk_occupancy()
}

/// Canonical schema name for the consumed `ble.advertisement@1` contract.
pub fn ble_advertisement() -> SchemaName {
    SchemaName::parse("ble.advertisement@1")
        .expect("static ble.advertisement@1 schema name is valid")
}

/// Descriptor for `presence.room@1` (retained, `SafetyClass::Standard`).
pub fn presence_room_schema() -> Schema {
    Schema::new(
        presence_room(),
        json!({
            "type": "object",
            "required": ["device", "located", "confidence"],
            "properties": {
                "device": { "type": "string", "maxLength": 32 },
                "located": { "type": "boolean" },
                "room": { "type": "string", "maxLength": 32 },
                "distance_m": { "type": "number", "minimum": 0.0, "maximum": 1000.0 },
                "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "nearest_scanner": { "type": "string", "maxLength": 64 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Room-level BLE trilateration result for one tracked device")
}

/// Descriptor for `presence.room.occupancy@1` (retained, `SafetyClass::Standard`).
pub fn room_occupancy_schema() -> Schema {
    Schema::new(
        room_occupancy(),
        json!({
            "type": "object",
            "required": ["room", "occupied", "occupant_count", "occupants"],
            "properties": {
                "room": { "type": "string", "maxLength": 32 },
                "occupied": { "type": "boolean" },
                "occupant_count": { "type": "integer", "minimum": 0 },
                "occupants": {
                    "type": "array",
                    "maxItems": 64,
                    "items": { "type": "string", "maxLength": 32 }
                }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Occupancy of one room with its sorted tracked-device slugs")
}

/// Every schema descriptor this crate registers itself.
///
/// The canonical `occupancy@1` descriptor is included because a host that mounts this Adapter
/// without the presence Adapter still needs to resolve a room's occupancy payload.
pub fn room_presence_schemas() -> Vec<Schema> {
    vec![
        presence_room_schema(),
        room_occupancy_schema(),
        sdk_occupancy_schema(),
    ]
}

/// Every schema name this Adapter emits.
pub fn room_presence_emitted_schema_names() -> Vec<SchemaName> {
    vec![presence_room(), room_occupancy(), occupancy()]
}

/// Payload for `presence.room@1`.
///
/// When `located` is false the optional fields are absent: a device that stopped being heard has
/// no room to name and no distance to claim. Confidence is still present and is `0.0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PresenceRoomPayload {
    /// Tracked device slug.
    pub device: String,
    /// `true` when a fresh scanner set places the device in `room`.
    pub located: bool,
    /// Current room slug, absent when the device is not located.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// Estimated distance in metres to the closest scanner in `room`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_m: Option<f64>,
    /// Confidence in `0.0..=1.0`.
    pub confidence: f64,
    /// Identifier of the closest scanner that supports `room`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nearest_scanner: Option<String>,
}

impl TypedSchema for PresenceRoomPayload {
    fn schema_name() -> SchemaName {
        presence_room()
    }

    fn schema_descriptor() -> Schema {
        presence_room_schema()
    }
}

/// Payload for `presence.room.occupancy@1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomOccupancyPayload {
    /// Room slug.
    pub room: String,
    /// `true` when at least one tracked device is located in this room.
    pub occupied: bool,
    /// Number of located tracked devices.
    pub occupant_count: u32,
    /// Sorted slugs of located tracked devices.
    pub occupants: Vec<String>,
}

impl TypedSchema for RoomOccupancyPayload {
    fn schema_name() -> SchemaName {
        room_occupancy()
    }

    fn schema_descriptor() -> Schema {
        room_occupancy_schema()
    }
}

/// Re-exported canonical occupancy payload, so a caller does not need a second import path.
pub use totem_adapter_sdk::schemas::OccupancyState as CanonicalOccupancyState;

/// Builds the canonical `occupancy@1` payload for a room.
pub fn canonical_occupancy(occupied: bool) -> OccupancyState {
    OccupancyState { occupied }
}
