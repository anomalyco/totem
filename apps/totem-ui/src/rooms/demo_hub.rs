//! The demo home's rooms: answers each room call in memory exactly as the rooms wire contract
//! says the hub does, so every room state can be seen and tested without a hub.
//!
//! It only answers; the answer is applied by the same code that applies a real hub's, so the
//! demo and a real hub can't drift apart in what the app does with them.

use serde_json::{Value, json};

use super::RoomOp;
use super::rule;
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

/// `422 invalid_field` or `409 room_exists` for a name the hub would turn down.
fn check_name(state: &State, name: &str, renaming: Option<&str>) -> Result<(), AdminFailure> {
    if let Some(problem) = rule::name_problem(name) {
        return Err(refuse(422, "invalid_field", problem.to_owned(), Some("name")));
    }
    // The room being made on the way to a move is not in the hub yet.
    let making = state.rooms.provisional.as_ref().map(|r| r.id.as_str());
    let taken = state.room_list().into_iter().find(|r| {
        Some(r.id.as_str()) != renaming
            && Some(r.id.as_str()) != making
            && r.name.eq_ignore_ascii_case(name.trim())
    });
    if let Some(room) = taken {
        return Err(refuse(409, "room_exists", format!("There is already a room called {}.", room.name), None));
    }
    Ok(())
}

fn body_name(body: Option<&Value>) -> Option<String> {
    body?.get("name")?.as_str().map(str::to_owned)
}

fn device_json(state: &State, path: &str, room: Option<String>, source: Option<&str>, name: Option<String>) -> Value {
    let own = state.own_device_name(path);
    let id = state
        .things
        .iter()
        .find(|t| t.primary_path == path)
        .map(|t| t.thing_id.id.clone())
        .unwrap_or_default();
    json!({
        "id": id,
        "path": path,
        "name": name.unwrap_or_else(|| own.clone()),
        "own_name": own,
        "room": room.as_deref().map(|id| state.room_name(id)),
        "room_id": room,
        "room_source": source,
    })
}

/// What the hub would answer to `op`.
pub fn answer(state: &State, op: &RoomOp, body: Option<&Value>) -> Result<Value, AdminFailure> {
    let unknown_room = || refuse(404, "unknown_room", "That room was removed.".to_owned(), None);
    match op {
        RoomOp::Devices | RoomOp::List => Ok(Value::Null),
        RoomOp::Create { name, .. } => {
            check_name(state, name, None)?;
            let name = name.trim();
            Ok(json!({ "room": { "id": rule::slug(name), "name": name, "device_count": 0 } }))
        }
        RoomOp::Rename(id) => {
            let room = state.room_list().into_iter().find(|r| &r.id == id).ok_or_else(unknown_room)?;
            let name = body_name(body).unwrap_or_default();
            check_name(state, &name, Some(id))?;
            Ok(json!({ "room": { "id": id, "name": name.trim(), "device_count": room.count } }))
        }
        RoomOp::Remove(id) => {
            let room = state.room_list().into_iter().find(|r| &r.id == id).ok_or_else(unknown_room)?;
            Ok(json!({ "id": id, "removed": true, "devices_unassigned": room.count }))
        }
        RoomOp::Move(path) => {
            let target = body
                .and_then(|b| b.get("room"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(id) = &target
                && !state.room_list().iter().any(|r| &r.id == id)
            {
                return Err(unknown_room());
            }
            let name = state.rooms.layout.names.get(path).cloned();
            Ok(json!({ "device": device_json(state, path, target, Some("assigned"), name) }))
        }
        RoomOp::Name(path) => {
            let name = body_name(body);
            if let Some(name) = &name
                && let Some(problem) = rule::name_problem(name)
            {
                return Err(refuse(422, "invalid_field", problem.to_owned(), Some("name")));
            }
            let placement = state.things.iter().find(|t| t.primary_path == *path).map(|t| state.placement_of(t));
            let room = placement.as_ref().and_then(|p| p.room.clone());
            let source = match placement.and_then(|p| p.source) {
                Some(rule::Source::Assigned) => Some("assigned"),
                Some(rule::Source::Suggested) => Some("suggested"),
                None => None,
            };
            Ok(json!({ "device": device_json(state, path, room, source, name.map(|n| n.trim().to_owned())) }))
        }
    }
}
