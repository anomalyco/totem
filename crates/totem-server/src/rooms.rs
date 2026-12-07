//! Routes for rooms: create, rename and delete a room, move a device into a room or out of
//! every room, and give a device a name or restore its own.
//!
//! The server owns the routes, the role check, the error envelope and the rule (shared with the
//! app, [`totem_routines::rooms`]); where the layout is kept belongs to the host, behind
//! [`RoomsStore`]. A router built without a store lists rooms its devices suggest and answers
//! every change with `501 not_available`.
//!
//! The hub's own token and members the host allows ([`RoomsStore::may_change`]: the `admin`
//! and `family` roles) may change rooms; everyone else gets `403 not_allowed`. Changes are
//! serialized, so two people renaming at once cannot lose each other's change.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{patch, post, put};
use axum::{Json, Router};
use totem_core::{PrincipalId, PrincipalSession};
use totem_protocol::{
    CreateRoomRequest, Device, DeviceNameRequest, DeviceResponse, DeviceRoomRequest,
    RemovedRoomResponse, RenameRoomRequest, Room, RoomResponse,
};
use totem_routines::rooms::{self, HomeLayout, LayoutError, ListedRoom};
use uuid::Uuid;

use crate::integration_admin::AdminError;
use crate::{authenticate, ApiJson, ApiPath, AppState};

/// Where the host keeps what the person set, and who may change it.
#[async_trait]
pub trait RoomsStore: Send + Sync {
    /// What the person set.
    async fn load(&self) -> Result<HomeLayout, String>;
    /// Keeps `layout` (and tells clients it changed). `by` is who changed it.
    async fn save(&self, layout: HomeLayout, by: &PrincipalId) -> Result<(), String>;
    /// Whether the member `principal` may change rooms. The hub's own token always may.
    async fn may_change(&self, principal: &PrincipalId) -> bool;
    /// The folder the rooms are kept in, named when a change cannot be kept there.
    fn folder(&self) -> Option<std::path::PathBuf> {
        None
    }
    /// Why the rooms the person set are not loaded, when their file cannot be used.
    async fn not_loaded(&self) -> Option<String> {
        None
    }
    /// Sentences about the hub's files that need a person's attention (see
    /// `RoomsResponse::notes`).
    async fn notes(&self) -> Vec<String> {
        Vec::new()
    }
    /// The name the household member `principal` was given when their access was made
    /// (`totemd access mint --name`), to say who asked for a change. `None` when the host
    /// keeps no names or does not know them.
    async fn person_name(&self, _principal: &PrincipalId) -> Option<String> {
        None
    }
}

/// The routes, mounted by every router.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/rooms", post(handle_create_room))
        .route(
            "/v1/rooms/{id}",
            patch(handle_rename_room).delete(handle_delete_room),
        )
        .route("/v1/devices/{id}/room", put(handle_set_device_room))
        .route("/v1/devices/{id}", patch(handle_rename_device))
}

/// What the person set, or nothing when the host keeps no rooms or cannot read them.
pub(crate) async fn current_layout(state: &AppState) -> HomeLayout {
    let Some(store) = state.rooms.as_ref() else {
        return HomeLayout::default();
    };
    match store.load().await {
        Ok(layout) => layout,
        Err(err) => {
            tracing::warn!(error = %err, "could not read the home's rooms; listing devices without them");
            HomeLayout::default()
        }
    }
}

/// What a caller asks to change: the rooms, or a device's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Rooms,
    DeviceNames,
}

fn not_allowed(change: Change) -> AdminError {
    let what = match change {
        Change::Rooms => "changing rooms",
        Change::DeviceNames => "renaming devices",
    };
    AdminError::new(
        StatusCode::FORBIDDEN,
        "not_allowed",
        format!("Your access does not allow {what}. Ask someone in the household with full access."),
    )
}

fn not_available() -> AdminError {
    AdminError::new(
        StatusCode::NOT_IMPLEMENTED,
        "not_available",
        "This hub keeps no rooms, so they cannot be changed here.",
    )
}

fn unknown_room() -> AdminError {
    AdminError::new(
        StatusCode::NOT_FOUND,
        "unknown_room",
        "That room does not exist. It may have been deleted. Reload the rooms and try again.",
    )
}

fn unknown_device() -> AdminError {
    AdminError::new(
        StatusCode::NOT_FOUND,
        "unknown_device",
        "That device is not known to the hub. It may have been removed.",
    )
}

/// Why a change to the rooms was not made: the rooms the person set are not loaded (their file
/// cannot be used, so it is never written over), or the change could not be kept.
async fn refused(detail: &str, store: &dyn RoomsStore) -> AdminError {
    if let Some(why) = store.not_loaded().await {
        tracing::info!(error = %detail, "refused a change to rooms that are not loaded");
        return AdminError::new(
            StatusCode::CONFLICT,
            "not_loaded",
            format!("Nothing was changed. {why}"),
        );
    }
    saving_failed(detail, store)
}

fn saving_failed(detail: &str, store: &dyn RoomsStore) -> AdminError {
    tracing::error!(error = %detail, "could not keep the change to rooms");
    let message = not_kept_message(detail, store.folder().as_deref());
    // A folder the hub may not write to, or a full disk: said in full, nothing more to look up.
    if message.contains("Nothing was changed.") {
        AdminError::new(StatusCode::SERVICE_UNAVAILABLE, "not_kept", message)
    } else {
        AdminError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", message)
    }
}

/// Why a change to the rooms could not be kept, in plain words, with what to do, once, naming
/// the folder when it is known.
fn not_kept_message(detail: &str, folder: Option<&std::path::Path>) -> String {
    let lower = detail.to_ascii_lowercase();
    let named = folder.map(|folder| format!(" {}", folder.display())).unwrap_or_default();
    if lower.contains("permission denied") || lower.contains("read-only file system") || lower.contains("operation not permitted") {
        format!(
            "The hub could not keep that change: it may not write to its data folder{named}. Nothing was \
             changed. Let the hub's user write to its data folder, then make the change again."
        )
    } else if lower.contains("no space left") || lower.contains("disk full") || lower.contains("quota") {
        format!(
            "The hub could not keep that change: the disk its data folder{named} is on is full. Nothing was \
             changed. Free some space, then make the change again."
        )
    } else {
        "The hub could not keep that change, so nothing was changed. The hub's log says why."
            .to_string()
    }
}

fn layout_error(err: LayoutError, what: &str) -> AdminError {
    match err {
        LayoutError::InvalidName(problem) => AdminError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field",
            problem.message(what),
        )
        .with_field("name"),
        LayoutError::RoomExists(name) => AdminError::new(
            StatusCode::CONFLICT,
            "room_exists",
            format!("There is already a room called {name}. Choose another name."),
        ),
        LayoutError::UnknownRoom(_) => unknown_room(),
    }
}

/// A caller allowed to change rooms, with the store to change them in.
struct Changer {
    session: PrincipalSession,
    store: Arc<dyn RoomsStore>,
}

async fn changer(state: &AppState, headers: &HeaderMap, change: Change) -> Result<Changer, Response> {
    let session = authenticate(state, headers).map_err(IntoResponse::into_response)?;
    let Some(store) = state.rooms.clone() else {
        return Err(not_available().into_response());
    };
    let principal = session.principal().clone();
    if principal != PrincipalId::root() && !store.may_change(&principal).await {
        tracing::info!(?change, "refused a change to the home's layout from a member without access");
        return Err(not_allowed(change).into_response());
    }
    Ok(Changer { session, store })
}

/// The devices the caller sees and the rooms they make, given `layout`.
fn view(
    session: &PrincipalSession,
    layout: &HomeLayout,
) -> Result<(Vec<Device>, Vec<ListedRoom>), Response> {
    let devices = crate::session_devices(session, layout).map_err(IntoResponse::into_response)?;
    let placements: Vec<rooms::Placement> = devices.iter().map(crate::devices::placement_of).collect();
    let listed = rooms::list_rooms(layout, &placements);
    Ok((devices, listed))
}

fn listed_room(session: &PrincipalSession, layout: &HomeLayout, id: &str) -> Result<Room, Response> {
    let (_, listed) = view(session, layout)?;
    let room = listed
        .into_iter()
        .find(|room| room.id == id)
        .ok_or_else(|| unknown_room().into_response())?;
    Ok(Room {
        id: room.id,
        name: room.name,
        device_count: room.device_count,
    })
}

async fn handle_create_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateRoomRequest>,
) -> Response {
    let Changer { session, store } = match changer(&state, &headers, Change::Rooms).await {
        Ok(changer) => changer,
        Err(response) => return response,
    };
    let _guard = state.rooms_lock.lock().await;
    let mut layout = match store.load().await {
        Ok(layout) => layout,
        Err(err) => return refused(&err, store.as_ref()).await.into_response(),
    };
    let listed = match view(&session, &layout) {
        Ok((_, listed)) => listed,
        Err(response) => return response,
    };
    let room = match rooms::create_room(&mut layout, &listed, &body.name) {
        Ok(room) => room,
        Err(err) => return layout_error(err, "room").into_response(),
    };
    if let Err(err) = store.save(layout, session.principal()).await {
        return refused(&err, store.as_ref()).await.into_response();
    }
    (
        StatusCode::CREATED,
        Json(RoomResponse {
            room: Room {
                id: room.id,
                name: room.name,
                device_count: 0,
            },
        }),
    )
        .into_response()
}

async fn handle_rename_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<RenameRoomRequest>,
) -> Response {
    let Changer { session, store } = match changer(&state, &headers, Change::Rooms).await {
        Ok(changer) => changer,
        Err(response) => return response,
    };
    let _guard = state.rooms_lock.lock().await;
    let mut layout = match store.load().await {
        Ok(layout) => layout,
        Err(err) => return refused(&err, store.as_ref()).await.into_response(),
    };
    let listed = match view(&session, &layout) {
        Ok((_, listed)) => listed,
        Err(response) => return response,
    };
    if let Err(err) = rooms::rename_room(&mut layout, &listed, &id, &body.name) {
        return layout_error(err, "room").into_response();
    }
    if let Err(err) = store.save(layout.clone(), session.principal()).await {
        return refused(&err, store.as_ref()).await.into_response();
    }
    match listed_room(&session, &layout, &id) {
        Ok(room) => (StatusCode::OK, Json(RoomResponse { room })).into_response(),
        Err(response) => response,
    }
}

async fn handle_delete_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiPath(id): ApiPath<String>,
) -> Response {
    let Changer { session, store } = match changer(&state, &headers, Change::Rooms).await {
        Ok(changer) => changer,
        Err(response) => return response,
    };
    let _guard = state.rooms_lock.lock().await;
    let mut layout = match store.load().await {
        Ok(layout) => layout,
        Err(err) => return refused(&err, store.as_ref()).await.into_response(),
    };
    let (devices, listed) = match view(&session, &layout) {
        Ok(view) => view,
        Err(response) => return response,
    };
    let in_room: Vec<&str> = devices
        .iter()
        .filter(|device| device.room_id.as_deref() == Some(id.as_str()))
        .map(|device| device.path.as_str())
        .collect();
    let count = match rooms::delete_room(&mut layout, &listed, &id, &in_room) {
        Ok(count) => count,
        Err(err) => return layout_error(err, "room").into_response(),
    };
    if let Err(err) = store.save(layout, session.principal()).await {
        return refused(&err, store.as_ref()).await.into_response();
    }
    (
        StatusCode::OK,
        Json(RemovedRoomResponse {
            id,
            removed: true,
            devices_unassigned: count,
        }),
    )
        .into_response()
}

/// The device the caller named by id, among those they can see.
fn find_device(devices: &[Device], id: &str) -> Result<String, Response> {
    let id = Uuid::parse_str(id).map_err(|_| unknown_device().into_response())?;
    devices
        .iter()
        .find(|device| device.id == id)
        .map(|device| device.path.as_str().to_owned())
        .ok_or_else(|| unknown_device().into_response())
}

fn device_answer(session: &PrincipalSession, layout: &HomeLayout, path: &str) -> Response {
    match crate::session_devices(session, layout) {
        Ok(devices) => match devices.into_iter().find(|device| device.path.as_str() == path) {
            Some(device) => (StatusCode::OK, Json(DeviceResponse { device })).into_response(),
            None => unknown_device().into_response(),
        },
        Err(err) => err.into_response(),
    }
}

async fn handle_set_device_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<DeviceRoomRequest>,
) -> Response {
    let Changer { session, store } = match changer(&state, &headers, Change::Rooms).await {
        Ok(changer) => changer,
        Err(response) => return response,
    };
    let Some(room) = body.room else {
        return AdminError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field",
            "Say which room, or null for no room.",
        )
        .with_field("room")
        .into_response();
    };
    let _guard = state.rooms_lock.lock().await;
    let mut layout = match store.load().await {
        Ok(layout) => layout,
        Err(err) => return refused(&err, store.as_ref()).await.into_response(),
    };
    let (devices, listed) = match view(&session, &layout) {
        Ok(view) => view,
        Err(response) => return response,
    };
    let path = match find_device(&devices, &id) {
        Ok(path) => path,
        Err(response) => return response,
    };
    if let Err(err) = rooms::assign_room(&mut layout, &listed, &path, room.as_deref()) {
        return layout_error(err, "room").into_response();
    }
    if let Err(err) = store.save(layout.clone(), session.principal()).await {
        return refused(&err, store.as_ref()).await.into_response();
    }
    device_answer(&session, &layout, &path)
}

async fn handle_rename_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<DeviceNameRequest>,
) -> Response {
    let Changer { session, store } = match changer(&state, &headers, Change::DeviceNames).await {
        Ok(changer) => changer,
        Err(response) => return response,
    };
    let Some(name) = body.name else {
        return AdminError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_field",
            "Give the device a name, or null for its own name.",
        )
        .with_field("name")
        .into_response();
    };
    let _guard = state.rooms_lock.lock().await;
    let mut layout = match store.load().await {
        Ok(layout) => layout,
        Err(err) => return refused(&err, store.as_ref()).await.into_response(),
    };
    let devices = match crate::session_devices(&session, &layout) {
        Ok(devices) => devices,
        Err(err) => return err.into_response(),
    };
    let path = match find_device(&devices, &id) {
        Ok(path) => path,
        Err(response) => return response,
    };
    if let Some(other) = name_taken_in_room(&devices, &path, name.as_deref()) {
        let place = match other.room.as_deref() {
            Some(room) => format!("in {room}"),
            None => "in no room".to_owned(),
        };
        let wanted = name
            .clone()
            .or_else(|| devices.iter().find(|d| d.path.as_str() == path).map(|d| d.own_name.clone()))
            .unwrap_or_default();
        let message = if totem_routines::same_name::same(&other.name, &wanted) {
            format!(
                "There is already a device called {} {place}. Choose another name, or move one of them to another room first.",
                other.name
            )
        } else {
            format!(
                "{wanted} is the own name of {} {place} ({}), which its integration keeps for it, so this device can't be given it. Choose another name.",
                other.name,
                other.path.as_str()
            )
        };
        return AdminError::new(StatusCode::CONFLICT, "device_name_taken", message)
            .with_field("name")
            .into_response();
    }
    if let Err(err) = rooms::set_device_name(&mut layout, &path, name.as_deref()) {
        return layout_error(err, "device").into_response();
    }
    if let Err(err) = store.save(layout.clone(), session.principal()).await {
        return refused(&err, store.as_ref()).await.into_response();
    }
    device_answer(&session, &layout, &path)
}

/// The other device a name for the device at `path` would clash with: one in the same room (or
/// in no room with it) already called `name`, or whose own name there is `name`, since a lookup
/// could then mean either. `None` for `name` means the
/// device's own name. The same name typed in another Unicode form or letter case is the same
/// name (see [`totem_routines::same_name`]).
fn name_taken_in_room<'a>(devices: &'a [Device], path: &str, name: Option<&str>) -> Option<&'a Device> {
    let me = devices.iter().find(|device| device.path.as_str() == path)?;
    let name = name.unwrap_or(&me.own_name);
    let same = totem_routines::same_name::same;
    let others = || devices.iter().filter(|other| other.path.as_str() != path);
    others()
        .find(|other| other.room_id == me.room_id && same(&other.name, name))
        .or_else(|| others().find(|other| other.room_id == me.room_id && same(&other.own_name, name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(path: &str, name: &str, room: Option<&str>) -> Device {
        serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::now_v7(),
            "path": path,
            "name": name,
            "own_name": name,
            "room": room,
            "room_id": room.map(str::to_lowercase),
            "integration": "helpers",
            "kind": "switch",
            "available": true,
            "summary": "Off",
            "state": {},
            "capabilities": [],
        }))
        .expect("a device")
    }

    #[test]
    fn a_device_name_in_two_unicode_forms_is_taken_in_its_room_only() {
        let devices = vec![
            device("/helpers/a", "Caf\u{e9}", None),
            device("/helpers/b", "Lamp", None),
            device("/helpers/c", "Lamp", Some("Kitchen")),
        ];
        assert!(name_taken_in_room(&devices, "/helpers/b", Some("Cafe\u{301}")).is_some());
        assert!(name_taken_in_room(&devices, "/helpers/b", Some("CAF\u{c9}")).is_some());
        assert!(name_taken_in_room(&devices, "/helpers/b", Some("Cafe")).is_none(), "an accent makes another name");
        assert!(name_taken_in_room(&devices, "/helpers/c", Some("Caf\u{e9}")).is_none(), "another room");
        assert!(name_taken_in_room(&devices, "/helpers/a", Some("caf\u{e9}")).is_none(), "its own name");
    }

    #[test]
    fn a_name_that_is_another_devices_own_name_in_its_room_is_taken() {
        let mut porch = device("/helpers/porch-light", "Counter", None);
        porch.own_name = "Porch light".to_owned();
        let mut counter = device("/helpers/counter", "Second", None);
        counter.own_name = "Counter".to_owned();
        let devices = vec![porch, counter];
        let taken = name_taken_in_room(&devices, "/helpers/counter", Some("Porch light"));
        assert_eq!(taken.map(|d| d.path.as_str()), Some("/helpers/porch-light"));
        // In another room an own name is no clash.
        let mut kitchen = device("/helpers/kettle", "Tea", Some("Kitchen"));
        kitchen.own_name = "Kettle".to_owned();
        let devices = vec![kitchen, device("/helpers/fan", "Fan", Some("Study"))];
        assert!(name_taken_in_room(&devices, "/helpers/fan", Some("kettle")).is_none());
        // Back to its own name: refused while another device in its room is called that.
        let mut renamed = device("/helpers/a", "Desk", None);
        renamed.own_name = "Lamp".to_owned();
        let devices = vec![renamed, device("/helpers/b", "Lamp", None)];
        assert!(name_taken_in_room(&devices, "/helpers/a", None).is_some());
    }

    #[test]
    fn a_change_that_could_not_be_kept_says_why_and_says_it_once() {
        let denied = not_kept_message("/data/history/.rev-01a2: Permission denied (os error 13)", None);
        assert!(denied.contains("may not write to its data folder"), "{denied}");
        assert!(denied.contains("Nothing was changed"), "{denied}");
        assert!(!denied.contains("os error"), "{denied}");
        let full = not_kept_message("/data/rooms.json: No space left on device (os error 28)", None);
        assert!(full.contains("full"), "{full}");
        let other = not_kept_message("the disk went away", None);
        for message in [&denied, &full, &other] {
            assert_eq!(message.matches("log").count(), usize::from(message == &other), "{message}");
            assert!(!message.contains("Try again;"), "{message}");
        }
    }
}
