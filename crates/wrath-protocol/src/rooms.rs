//! Rooms: create, rename and delete them, move a device into one or out of every room, and give a
//! device a name or restore its own.
//!
//! The owner's token and members with the `admin` or `family` role may change rooms; `guest`
//! and `agent` members get `403 not_allowed`.

use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;

use crate::{Device, Room};

/// The retained home.layout@1 contract and the same placement rules as the directory.
pub mod layout {
    pub use wrath_routines::rooms::{
        check_name, place, HomeLayout, LayoutRoom, Placement, LAYOUT_PATH, LAYOUT_SCHEMA,
    };
    pub use wrath_routines::same_name::same as same_name;
}

/// Where a device's room came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoomSource {
    /// A person put the device in this room, or took it out of every room.
    Assigned,
    /// The device's integration organises its devices by room.
    Suggested,
}

/// Body of `POST /v1/rooms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreateRoomRequest {
    /// 1 to 40 characters on one line.
    pub name: String,
}

/// Body of `PATCH /v1/rooms/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RenameRoomRequest {
    /// 1 to 40 characters on one line. The room keeps its id.
    pub name: String,
}

/// Response of `POST /v1/rooms` and `PATCH /v1/rooms/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoomResponse {
    pub room: Room,
}

/// Response of `DELETE /v1/rooms/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RemovedRoomResponse {
    pub id: String,
    pub removed: bool,
    /// How many devices were in the room and are now in no room.
    pub devices_unassigned: usize,
}

/// Reads a field that must be present but may be `null`: absent is `None`, `null` is
/// `Some(None)`.
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Body of `PUT /v1/devices/{id}/room`: `{"room":"kitchen"}`, or `{"room":null}` for no room.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
pub struct DeviceRoomRequest {
    /// The room's id, or `null` to take the device out of every room. Required.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>, required = true)]
    pub room: Option<Option<String>>,
}

impl DeviceRoomRequest {
    /// Moves the device into the room `id`.
    pub fn to_room(id: impl Into<String>) -> Self {
        Self {
            room: Some(Some(id.into())),
        }
    }

    /// Takes the device out of every room.
    pub fn no_room() -> Self {
        Self { room: Some(None) }
    }
}

/// Body of `PATCH /v1/devices/{id}`: `{"name":"Porch light"}`, or `{"name":null}` to restore
/// the device's own name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
pub struct DeviceNameRequest {
    /// 1 to 40 characters on one line, or `null` for the device's own name. Required.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>, required = true)]
    pub name: Option<Option<String>>,
}

impl DeviceNameRequest {
    /// Gives the device the name `name`.
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: Some(Some(name.into())),
        }
    }

    /// Restores the device's own name.
    pub fn own_name() -> Self {
        Self { name: Some(None) }
    }
}

/// Response of `PUT /v1/devices/{id}/room` and `PATCH /v1/devices/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceResponse {
    pub device: Device,
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_missing_field_and_null_are_told_apart() {
        let missing: DeviceRoomRequest = serde_json::from_value(json!({})).unwrap();
        assert_eq!(missing.room, None);
        let none: DeviceRoomRequest = serde_json::from_value(json!({"room": null})).unwrap();
        assert_eq!(none, DeviceRoomRequest::no_room());
        let kitchen: DeviceRoomRequest =
            serde_json::from_value(json!({"room": "kitchen"})).unwrap();
        assert_eq!(kitchen, DeviceRoomRequest::to_room("kitchen"));
        assert_eq!(serde_json::to_value(DeviceRoomRequest::no_room()).unwrap(), json!({"room": null}));
        assert_eq!(
            serde_json::to_value(DeviceNameRequest::named("Porch light")).unwrap(),
            json!({"name": "Porch light"})
        );
        let restore: DeviceNameRequest = serde_json::from_value(json!({"name": null})).unwrap();
        assert_eq!(restore, DeviceNameRequest::own_name());
    }
}
