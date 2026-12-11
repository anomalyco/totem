//! The demo home's rooms: answers each room call in memory exactly as the rooms wire contract
//! says the hub does, so every room state can be seen and tested without a hub.
//!
//! It only answers; the answer is applied by the same code that applies a real hub's, so the
//! demo and a real hub can't drift apart in what the app does with them.

use serde_json::{Value, json};
use totem_routines::rooms::{self, HomeLayout, LayoutError, ListedRoom, Placement, RoomSource};

use super::RoomOp;
use crate::manage::wire::AdminFailure;
use crate::state::State;

fn refuse(status: u16, code: &str, message: String, field: Option<&str>) -> AdminFailure {
    AdminFailure {
        status,
        code: code.to_owned(),
        message,
        field: field.map(str::to_owned),
    }
}

fn unknown_room() -> AdminFailure {
    refuse(
        404,
        "unknown_room",
        "That room does not exist. It may have been deleted. Reload the rooms and try again.".to_owned(),
        None,
    )
}

/// The refusal the hub gives for a [`LayoutError`], word for word.
fn layout_error(err: LayoutError, what: &str) -> AdminFailure {
    match err {
        LayoutError::InvalidName(problem) => refuse(422, "invalid_field", problem.message(what), Some("name")),
        LayoutError::RoomExists(name) => refuse(
            409,
            "room_exists",
            format!("There is already a room called {name}. Choose another name."),
            None,
        ),
        LayoutError::UnknownRoom(_) => unknown_room(),
    }
}

fn body_name(body: Option<&Value>) -> Option<String> {
    body?.get("name")?.as_str().map(str::to_owned)
}

/// What the person set, as the hub keeps it (a move still in flight is not kept yet), and every
/// device's place by the shared rule.
fn hub_view(state: &State) -> (HomeLayout, Vec<(String, Placement)>, Vec<ListedRoom>) {
    let home = state.rooms.layout.home.clone();
    let room_names = state.room_names();
    let placements: Vec<(String, Placement)> = state
        .things
        .iter()
        .filter(|t| state.is_home_row(t))
        .map(|t| {
            (
                t.primary_path.clone(),
                rooms::place_with_room_names(&t.primary_path, t.owner.as_deref(), &home, &room_names),
            )
        })
        .collect();
    let listed = rooms::list_rooms(&home, placements.iter().map(|(_, p)| p));
    (home, placements, listed)
}

fn device_json(state: &State, home: &HomeLayout, path: &str) -> Value {
    let own = state.own_device_name(path);
    let thing = state.things.iter().find(|t| t.primary_path == path);
    let id = thing.map(|t| t.thing_id.id.clone()).unwrap_or_default();
    let room_names = state.room_names();
    let placement = rooms::place_with_room_names(
        path,
        thing.and_then(|t| t.owner.as_deref()),
        home,
        &room_names,
    );
    json!({
        "id": id,
        "path": path,
        "name": rooms::device_name(path, &own, home),
        "own_name": own,
        "room": placement.room_name(),
        "room_id": placement.room_id(),
        "room_source": placement.source.map(RoomSource::as_str),
    })
}

/// What the hub would answer to `op`, worked out with the hub's own change functions.
pub fn answer(state: &State, op: &RoomOp, body: Option<&Value>) -> Result<Value, AdminFailure> {
    let (mut home, placements, listed) = hub_view(state);
    match op {
        RoomOp::Paths | RoomOp::Devices | RoomOp::List => Ok(Value::Null),
        RoomOp::Create { name, .. } => {
            let room = rooms::create_room(&mut home, &listed, name).map_err(|e| layout_error(e, "room"))?;
            Ok(json!({ "room": { "id": room.id, "name": room.name, "device_count": 0 } }))
        }
        RoomOp::Rename(id) => {
            let name = body_name(body).unwrap_or_default();
            let room = rooms::rename_room(&mut home, &listed, id, &name).map_err(|e| layout_error(e, "room"))?;
            let count = listed.iter().find(|r| &r.id == id).map_or(0, |r| r.device_count);
            Ok(json!({ "room": { "id": room.id, "name": room.name, "device_count": count } }))
        }
        RoomOp::Remove(id) => {
            let in_room: Vec<&str> = placements
                .iter()
                .filter(|(_, p)| p.room_id() == Some(id.as_str()))
                .map(|(path, _)| path.as_str())
                .collect();
            let count = rooms::delete_room(&mut home, &listed, id, &in_room).map_err(|e| layout_error(e, "room"))?;
            Ok(json!({ "id": id, "removed": true, "devices_unassigned": count }))
        }
        RoomOp::Move(path) => {
            let target = body.and_then(|b| b.get("room")).and_then(Value::as_str);
            rooms::assign_room(&mut home, &listed, path, target).map_err(|e| layout_error(e, "room"))?;
            Ok(json!({ "device": device_json(state, &home, path) }))
        }
        RoomOp::Name(path) => {
            let name = body_name(body);
            rooms::set_device_name(&mut home, path, name.as_deref()).map_err(|e| layout_error(e, "device"))?;
            Ok(json!({ "device": device_json(state, &home, path) }))
        }
    }
}
