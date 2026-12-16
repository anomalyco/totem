//! Routes for rooms: create, rename and delete a room, move a device into a room or out of
//! every room, and give a device a name or restore its own.
//!
//! The server owns the routes, the role check, the error envelope and the rule (shared with the
//! app, [`wrath_routines::rooms`]); where the layout is kept belongs to the host, behind
//! [`RoomsStore`]. A router built without a store lists rooms its devices suggest and answers
//! every change with `501 not_available`.
//!
//! The hub's own token and members the host allows ([`RoomsStore::may_change`]: the `admin`
//! and `family` roles) may change rooms; everyone else gets `403 not_allowed`. Changes are
//! serialized, so two people renaming at once cannot lose each other's change.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{patch, post, put};
use axum::{Extension, Json, Router};
use wrath_core::{PrincipalId, PrincipalSession};
use wrath_protocol::{
    CreateRoomRequest, Device, DeviceNameRequest, DeviceResponse, DeviceRoomRequest,
    RemovedRoomResponse, RenameRoomRequest, Room, RoomResponse,
};
use wrath_routines::rooms::{self, HomeLayout, LayoutError};
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

use crate::integration_admin::AdminError;
use crate::{CallerAuth, ApiJson, ApiPath, AppState};

/// Where the host keeps what the person set, and who may change it.
#[async_trait]
pub trait RoomsStore: Send + Sync {
    /// What the person set.
    async fn load(&self) -> Result<HomeLayout, String>;
    /// Keeps `layout` (and tells clients it changed). `by` is who changed it.
    async fn save(&self, layout: HomeLayout, by: &PrincipalId) -> Result<(), String>;
    /// Persist the owner's assignment and install it on the same running hub.
    async fn protect_load(&self, _id: wrath_core::ThingId, _protect: bool) -> Result<(), String> {
        Err("load assignments unavailable".into())
    }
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
    /// (`wrathd access mint --name`), to say who asked for a change. `None` when the host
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
        .route("/v1/devices/{id}/protected-load", put(handle_protect_load))
        .route("/v1/devices/{id}", patch(handle_rename_device))
}

/// What the person set, or nothing when the host keeps no rooms or cannot read them.
pub(crate) async fn current_layout(state: &AppState) -> HomeLayout {
    let Some(actor) = state.rooms.as_ref() else {
        return HomeLayout::default();
    };
    match actor.store.load().await {
        Ok(layout) => layout,
        Err(err) => {
            tracing::warn!(error = %err, "could not read the home's rooms; listing devices without them");
            HomeLayout::default()
        }
    }
}

enum Change {
    Create(String),
    Rename(String, String),
    Delete(String),
    Move(String, DeviceRoomRequest),
    Name(String, DeviceNameRequest),
    Protection(Uuid, bool),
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

enum Request {
    Edit(Box<(PrincipalSession, Change)>, oneshot::Sender<Response>),
    Forget(Vec<wrath_core::Path>, oneshot::Sender<Result<(), String>>),
}

/// One writer shared by the hub's integration lifecycle and every HTTP edit.
pub struct RoomsActor {
    pub(crate) store: Arc<dyn RoomsStore>,
    changes: mpsc::Sender<Request>,
    layout: watch::Receiver<()>,
}

impl RoomsActor {
    /// The task drains committed edits when the last handle goes away.
    pub fn start(store: Arc<dyn RoomsStore>) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
        let (changes, mut rx) = mpsc::channel::<Request>(32);
        let (saved, layout) = watch::channel(());
        let actor = Arc::new(Self { store: store.clone(), changes, layout });
        let task = tokio::spawn(async move {
            while let Some(request) = rx.recv().await {
                let (edit, mut reply) = match request {
                    Request::Edit(edit, reply) => (edit, reply),
                    Request::Forget(paths, reply) => {
                        // The devices are already unmounted. Finish cleanup even
                        // if the client that requested removal disconnected.
                        let _ = reply.send(forget(&*store, paths, &saved).await);
                        continue;
                    }
                };
                let (session, change) = *edit;
                if let Change::Protection(id, protect) = change {
                    if !reply.is_closed() {
                        let _ = reply.send(protect_load(&*store, &session, id, protect).await);
                    }
                    continue;
                }
                // Cancel queued edits and reads, but never abandon a save: the store
                // may already be writing on another thread when the caller leaves.
                let prepared = tokio::select! {
                    biased;
                    _ = reply.closed() => continue,
                    result = prepare(&*store, &session, change) => result,
                };
                let response = match prepared {
                    Err(error) => error,
                    Ok(_) if reply.is_closed() => continue,
                    Ok((layout, response)) => match store.save(layout, session.principal()).await {
                        Ok(()) => {
                            saved.send_replace(());
                            response
                        }
                        Err(err) => refused(&err, &*store).await.into_response(),
                    },
                };
                let _ = reply.send(response);
            }
        });
        (actor, task)
    }

    /// Coalesce committed edits without publishing paths or names outside their scope.
    pub(crate) fn watch_layout(&self) -> watch::Receiver<()> {
        let mut changes = self.layout.clone();
        changes.mark_unchanged();
        changes
    }

    /// Remove the names and room assignments of devices the hub unmounted.
    pub async fn forget_devices(&self, paths: Vec<wrath_core::Path>) -> Result<(), String> {
        if paths.is_empty() {
            return Ok(());
        }
        let (reply, result) = oneshot::channel();
        self.changes.send(Request::Forget(paths, reply)).await.map_err(|e| e.to_string())?;
        result.await.map_err(|e| e.to_string())?
    }
}

async fn forget(store: &dyn RoomsStore, paths: Vec<wrath_core::Path>, saved: &watch::Sender<()>) -> Result<(), String> {
    let mut layout = store.load().await?;
    let mut changed = false;
    for path in paths {
        changed |= layout.device_rooms.remove(path.as_str()).is_some();
        changed |= layout.device_names.remove(path.as_str()).is_some();
    }
    if changed {
        store.save(layout, &PrincipalId::root()).await?;
        saved.send_replace(());
    }
    Ok(())
}

async fn submit(state: AppState, session: PrincipalSession, change: Change) -> Response {
    let Some(actor) = state.rooms else {
        return AdminError::new(StatusCode::NOT_IMPLEMENTED, "not_available",
            "This hub keeps no rooms, so they cannot be changed here.").into_response();
    };
    let (reply, result) = oneshot::channel();
    let _ = actor.changes.send(Request::Edit(Box::new((session, change)), reply)).await;
    result.await.unwrap_or_else(|_| AdminError::new(StatusCode::SERVICE_UNAVAILABLE, "internal",
        "The hub could not finish the change. Reload the rooms and try again.").into_response())
}

async fn handle_create_room(
    State(state): State<AppState>, Extension(caller): Extension<CallerAuth>, ApiJson(body): ApiJson<CreateRoomRequest>,
) -> impl IntoResponse {
    submit(state, caller.into_session(), Change::Create(body.name)).await
}

async fn handle_rename_room(
    State(state): State<AppState>, Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>, ApiJson(body): ApiJson<RenameRoomRequest>,
) -> impl IntoResponse {
    submit(state, caller.into_session(), Change::Rename(id, body.name)).await
}

async fn handle_delete_room(
    State(state): State<AppState>, Extension(caller): Extension<CallerAuth>, ApiPath(id): ApiPath<String>,
) -> impl IntoResponse {
    submit(state, caller.into_session(), Change::Delete(id)).await
}

async fn handle_protect_load(
    State(state): State<AppState>, Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<Uuid>, ApiJson(body): ApiJson<wrath_protocol::SetProtectedLoad>,
) -> impl IntoResponse {
    submit(state, caller.into_session(), Change::Protection(id, body.protected)).await
}

async fn protect_load(store: &dyn RoomsStore, session: &PrincipalSession, id: Uuid, protect: bool) -> Response {
    use wrath_core::{CriticalRule, PrincipalKind, SubscriberClass};
    if !matches!(session.classification(), Ok((PrincipalKind::Human,
        SubscriberClass::Standard, Some(CriticalRule::Owner)))) {
        return AdminError::new(StatusCode::FORBIDDEN, "not_allowed",
            "Only a household owner can change load protection.").into_response();
    }
    let Ok(records) = session.list_paths() else { return unknown_device().into_response() };
    let Some(target) = records.iter().find(|r| r.thing_id.id == id) else {
        return unknown_device().into_response();
    };
    if !target.schemas_accepted.iter().any(|schema| session.may_receive(target, schema))
        || session.thing_safety(target.thing_id).is_none_or(|(hazard, _)|
            hazard == wrath_core::safety::HazardClass::Critical) {
        return AdminError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_field",
            "Choose a controllable device that is not already critical.").into_response();
    }
    match store.protect_load(target.thing_id, protect).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => {
            tracing::error!(error = %err, "could not keep load protection");
            AdminError::new(StatusCode::SERVICE_UNAVAILABLE, "not_kept",
                "Load protection could not be saved. Check the hub storage.").into_response()
        }
    }
}

async fn handle_set_device_room(
    State(state): State<AppState>, Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>, ApiJson(body): ApiJson<DeviceRoomRequest>,
) -> impl IntoResponse {
    submit(state, caller.into_session(), Change::Move(id, body)).await
}

async fn handle_rename_device(
    State(state): State<AppState>, Extension(caller): Extension<CallerAuth>,
    ApiPath(id): ApiPath<String>, ApiJson(body): ApiJson<DeviceNameRequest>,
) -> impl IntoResponse {
    submit(state, caller.into_session(), Change::Name(id, body)).await
}

async fn prepare(
    store: &dyn RoomsStore, session: &PrincipalSession, change: Change,
) -> Result<(HomeLayout, Response), Response> {
    if !session.principal().is_root() && !store.may_change(session.principal()).await {
        let what = if matches!(change, Change::Name(..)) { "renaming devices" } else { "changing rooms" };
        tracing::info!(what, "refused a change to the home's layout from a member without access");
        return Err(AdminError::new(StatusCode::FORBIDDEN, "not_allowed",
            format!("Your access does not allow {what}. Ask someone in the household with full access."),
        ).into_response());
    }
    let missing = |field, message: &str| AdminError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_field", message)
        .with_field(field).into_response();
    match &change {
        Change::Name(_, body) if body.name.is_none() =>
            return Err(missing("name", "Give the device a name, or null for its own name.")),
        Change::Move(_, body) if body.room.is_none() =>
            return Err(missing("room", "Say which room, or null for no room.")),
        _ => {}
    }
    let mut layout = match store.load().await {
        Ok(layout) => layout,
        Err(err) => return Err(refused(&err, store).await.into_response()),
    };
    let devices = crate::session_devices(session, &layout).map_err(IntoResponse::into_response)?.devices;
    let placements: Vec<_> = devices.iter().map(crate::devices::placement_of).collect();
    let listed = rooms::list_rooms(&layout, &placements);
    let room_error = |err| layout_error(err, "room").into_response();
    let response = match change {
        Change::Protection(..) => unreachable!("handled by the household writer"),
        Change::Create(name) => {
            let room = rooms::create_room(&mut layout, &listed, &name).map_err(room_error)?;
            let room = Room { id: room.id, name: room.name, device_count: 0 };
            (StatusCode::CREATED, Json(RoomResponse { room })).into_response()
        }
        Change::Rename(id, name) => {
            let room = rooms::rename_room(&mut layout, &listed, &id, &name).map_err(room_error)?;
            let device_count = listed.iter().find(|r| r.id == id).map_or(0, |r| r.device_count);
            Json(RoomResponse { room: Room { id, name: room.name, device_count } }).into_response()
        }
        Change::Delete(id) => {
            let paths: Vec<_> = devices.iter().filter(|d| d.room_id.as_ref() == Some(&id))
                .map(|d| d.path.as_str()).collect();
            let devices_unassigned = rooms::delete_room(&mut layout, &listed, &id, &paths).map_err(room_error)?;
            Json(RemovedRoomResponse { id, removed: true, devices_unassigned }).into_response()
        }
        Change::Name(ref id, _) | Change::Move(ref id, _) => {
            let unknown = || unknown_device().into_response();
            let uuid = Uuid::parse_str(id).map_err(|_| unknown())?;
            let device = devices.iter().find(|d| d.id == uuid).ok_or_else(unknown)?;
            let path = device.path.as_str();
            if let Change::Name(_, body) = change {
                let name = body.name.flatten();
                check_device_name(&devices, device, name.as_deref())?;
                rooms::set_device_name(&mut layout, path, name.as_deref())
                    .map_err(|err| layout_error(err, "device").into_response())?;
            } else if let Change::Move(_, body) = change {
                rooms::assign_room(&mut layout, &listed, path, body.room.flatten().as_deref()).map_err(room_error)?;
            }
            let device = crate::session_devices(session, &layout).map_err(IntoResponse::into_response)?.devices
                .into_iter().find(|d| d.path.as_str() == path).ok_or_else(unknown)?;
            Json(DeviceResponse { device }).into_response()
        }
    };
    Ok((layout, response))
}

fn check_device_name(devices: &[Device], device: &Device, name: Option<&str>) -> Result<(), Response> {
    if let Some(other) = name_taken_in_room(devices, device.path.as_str(), name) {
        let place = match other.room.as_deref() {
            Some(room) => format!("in {room}"),
            None => "in no room".to_owned(),
        };
        let wanted = name.unwrap_or(&device.own_name);
        let message = if wrath_routines::same_name::same(&other.name, wanted)
            || other.user_name.as_deref().is_some_and(|user| wrath_routines::same_name::same(user, wanted))
        {
            format!(
                "There is already a device called {} {place}. Choose another name, or move one of them to another room first.",
                wanted
            )
        } else {
            format!(
                "{wanted} is the own name of {} {place} ({}), which its integration keeps for it, so this device can't be given it. Choose another name.",
                other.name,
                other.path.as_str()
            )
        };
        return Err(AdminError::new(StatusCode::CONFLICT, "device_name_taken", message)
            .with_field("name")
            .into_response());
    }
    Ok(())
}

/// The other device a name for the device at `path` would clash with: one in the same room (or
/// in no room with it) already called `name`, or whose own name there is `name`, since a lookup
/// could then mean either. `None` for `name` means the
/// device's own name. The same name typed in another Unicode form or letter case is the same
/// name (see [`wrath_routines::same_name`]).
fn name_taken_in_room<'a>(devices: &'a [Device], path: &str, name: Option<&str>) -> Option<&'a Device> {
    let me = devices.iter().find(|device| device.path.as_str() == path)?;
    let name = name.unwrap_or(&me.own_name);
    let same = wrath_routines::same_name::same;
    let others = || devices.iter().filter(|other| other.path.as_str() != path);
    others()
        .find(|other| other.room_id == me.room_id && (same(&other.name, name)
            || other.user_name.as_deref().is_some_and(|user| same(user, name))))
        .or_else(|| others().find(|other| other.room_id == me.room_id && same(&other.own_name, name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(path: &str, name: &str, room: Option<&str>) -> Device {
        serde_json::from_value(serde_json::json!({
            "id": Uuid::nil(),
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
