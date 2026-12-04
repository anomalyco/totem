//! Rooms: create, rename and delete them, move a device into a room or out of every room, and
//! give a device a name or restore its own.
//!
//! The hub's own token and members with the `admin` or `family` role may make these changes;
//! anyone else gets [`crate::ClientError::Api`] with code `not_allowed`. Failures carry the
//! field the hub named (`name`, `room`) in [`AdminCallError::field`].

use reqwest::Method;
use totem_protocol::{
    CreateRoomRequest, DeviceNameRequest, DeviceResponse, DeviceRoomRequest, RemovedRoomResponse,
    RenameRoomRequest, RoomResponse,
};

use super::integrations_admin::segment;
use super::{AdminCallError, TotemClient};

impl TotemClient {
    /// Calls `POST /v1/rooms`: creates a room named `name`.
    pub async fn create_room(&self, name: &str) -> Result<RoomResponse, AdminCallError> {
        let body = CreateRoomRequest { name: name.to_owned() };
        self.admin_call(Method::POST, "/v1/rooms", Some(&body)).await
    }

    /// Calls `PATCH /v1/rooms/{id}`: renames a room. Its id stays the same.
    pub async fn rename_room(&self, id: &str, name: &str) -> Result<RoomResponse, AdminCallError> {
        let suffix = format!("/v1/rooms/{}", segment(id)?);
        let body = RenameRoomRequest { name: name.to_owned() };
        self.admin_call(Method::PATCH, &suffix, Some(&body)).await
    }

    /// Calls `DELETE /v1/rooms/{id}`: deletes a room; its devices are then in no room.
    pub async fn delete_room(&self, id: &str) -> Result<RemovedRoomResponse, AdminCallError> {
        let suffix = format!("/v1/rooms/{}", segment(id)?);
        self.admin_call::<(), _>(Method::DELETE, &suffix, None).await
    }

    /// Calls `PUT /v1/devices/{id}/room`: moves a device into the room `room`, or out of every
    /// room for `None`.
    pub async fn set_device_room(
        &self,
        device_id: &str,
        room: Option<&str>,
    ) -> Result<DeviceResponse, AdminCallError> {
        let suffix = format!("/v1/devices/{}/room", segment(device_id)?);
        let body = match room {
            Some(room) => DeviceRoomRequest::to_room(room),
            None => DeviceRoomRequest::no_room(),
        };
        self.admin_call(Method::PUT, &suffix, Some(&body)).await
    }

    /// Calls `PATCH /v1/devices/{id}`: gives a device the name `name`, or restores its own name
    /// for `None`.
    pub async fn rename_device(
        &self,
        device_id: &str,
        name: Option<&str>,
    ) -> Result<DeviceResponse, AdminCallError> {
        let suffix = format!("/v1/devices/{}", segment(device_id)?);
        let body = match name {
            Some(name) => DeviceNameRequest::named(name),
            None => DeviceNameRequest::own_name(),
        };
        self.admin_call(Method::PATCH, &suffix, Some(&body)).await
    }
}
