//! Changing rooms from the terminal: `wrath rooms add | rename | remove` and
//! `wrath devices move | rename`.
//!
//! Rooms and devices are named the way `wrath rooms` and `wrath devices` list them. Removing a
//! room that has devices asks first (or needs `--yes` when nobody can answer); its devices are
//! then in no room.

use std::io::{BufRead, Write};

use serde_json::json;
use wrath_client::home::find::{self, Found};
use wrath_client::{AdminCallError, WrathClient};
use wrath_protocol::{Device, Room};

use crate::cli::{DevicesCommand, RoomsCommand};
use crate::everyday::{json_out, print, Hub};
use crate::problem::Problem;

type Done = Result<(), Problem>;

/// The label for devices in no room.
pub const NO_ROOM: &str = "No room";

fn call_problem(hub: &Hub, err: &AdminCallError) -> Problem {
    hub.problem(&err.error).with_field(err.field.clone())
}

async fn rooms_of(hub: &Hub) -> Result<Vec<Room>, Problem> {
    hub.client
        .list_rooms()
        .await
        .map(|r| r.rooms)
        .map_err(|e| hub.problem(&e))
}

async fn devices_of(hub: &Hub) -> Result<Vec<Device>, Problem> {
    hub.client
        .list_devices()
        .await
        .map(|r| r.devices)
        .map_err(|e| hub.problem(&e))
}

/// The problem for a room or device named by nothing at all (`""`, spaces, `/`).
pub fn empty_name(what: &str, example: &str) -> Problem {
    Problem::usage("empty_name", format!("Give the {what}'s name, like {example}."))
}

/// The room `query` names, or a problem that lists the rooms it could be. An empty name names
/// no room, even in a home with only one.
pub fn pick_room<'a>(rooms: &'a [Room], query: &str) -> Result<&'a Room, Problem> {
    if find::normalize(query).is_empty() {
        return Err(empty_name("room", "Kitchen"));
    }
    match find::find_room(rooms, query) {
        Found::One(room) => Ok(room),
        Found::Many(list) => {
            let names: Vec<String> = list.iter().map(|r| r.name.clone()).collect();
            Err(Problem::usage(
                "ambiguous_room",
                format!("\"{query}\" could be {}. Say which one.", names.join(", ")),
            ))
        }
        Found::None(close) => {
            let hint = close
                .first()
                .map(|r| format!(" Did you mean {}?", r.name))
                .unwrap_or_default();
            Err(Problem::not_found(
                "unknown_room",
                format!("No room is called \"{query}\".{hint} Run `wrath rooms` to see them all."),
            ))
        }
    }
}

fn pick_device<'a>(devices: &'a [Device], words: &[String]) -> Result<&'a Device, Problem> {
    let query = words.join(" ");
    if find::normalize(&query).is_empty() {
        return Err(empty_name("device", "Kitchen/Lamp"));
    }
    match find::find_device(devices, &query) {
        Found::One(device) => Ok(device),
        Found::Many(list) => {
            let labels: Vec<String> = find::telling_labels(&list);
            Err(Problem::usage(
                "ambiguous_device",
                format!(
                    "\"{query}\" could be {}. Say which one, as Room/Name or as its path when two share a name.",
                    labels.join(", ")
                ),
            ))
        }
        Found::None(close) => {
            let hint = close
                .first()
                .map(|d| format!(" Did you mean {}?", find::label(d)))
                .unwrap_or_default();
            Err(Problem::not_found(
                "unknown_device",
                format!("No device is called \"{query}\".{hint} Run `wrath devices` to see them all."),
            ))
        }
    }
}

fn read_answer<R: BufRead>(input: &mut R) -> Result<bool, Problem> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| Problem::failed("input_failed", format!("Couldn't read standard input: {e}.")))?;
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

fn devices_phrase(count: usize) -> String {
    if count == 1 {
        "1 device".to_owned()
    } else {
        format!("{count} devices")
    }
}

/// Runs `wrath rooms add | rename | remove`.
pub async fn run<R: BufRead, W: Write, E: Write>(
    hub: &Hub,
    command: &RoomsCommand,
    input: &mut R,
    interactive: bool,
    out: &mut W,
    err: &mut E,
) -> Done {
    let client: &WrathClient = &hub.client;
    match command {
        RoomsCommand::Add { name } => {
            let name = name.join(" ");
            let made = client
                .create_room(&name)
                .await
                .map_err(|e| call_problem(hub, &e))?;
            if hub.json {
                return json_out(out, &json!({ "ok": true, "room": made.room }));
            }
            print(out, &format!("Added the room {}.{}\n", made.room.name, spaces_note(&name, &made.room.name)))
        }
        RoomsCommand::Rename { room, to } => {
            let rooms = rooms_of(hub).await?;
            let chosen = pick_room(&rooms, &room.join(" "))?;
            let renamed = client
                .rename_room(&chosen.id, to)
                .await
                .map_err(|e| call_problem(hub, &e))?;
            if hub.json {
                return json_out(out, &json!({ "ok": true, "room": renamed.room }));
            }
            print(
                out,
                &format!("Renamed {} to {}.{}\n", chosen.name, renamed.room.name, spaces_note(to, &renamed.room.name)),
            )
        }
        RoomsCommand::Remove { room, yes } => {
            let rooms = rooms_of(hub).await?;
            let chosen = pick_room(&rooms, &room.join(" "))?;
            let name = chosen.name.clone();
            if chosen.device_count > 0 && !yes {
                let devices = devices_phrase(chosen.device_count);
                if !interactive {
                    return Err(Problem::usage(
                        "confirm_remove",
                        format!(
                            "{name} has {devices} in it; removing the room puts {} in no room. To remove it, run: wrath rooms remove \"{name}\" --yes",
                            if chosen.device_count == 1 { "it" } else { "them" }
                        ),
                    ));
                }
                let _ = write!(
                    err,
                    "Remove the room {name}? Its {devices} will be in no room. Type yes to remove it: "
                );
                let _ = err.flush();
                if !read_answer(input)? {
                    return Err(Problem::failed("cancelled", "Nothing was removed."));
                }
            }
            let removed = client
                .delete_room(&chosen.id)
                .await
                .map_err(|e| call_problem(hub, &e))?;
            if hub.json {
                return json_out(
                    out,
                    &json!({
                        "ok": true,
                        "id": removed.id,
                        "removed": removed.removed,
                        "devices_unassigned": removed.devices_unassigned,
                    }),
                );
            }
            let line = match removed.devices_unassigned {
                0 => format!("Removed the room {name}.\n"),
                1 => format!("Removed the room {name}. 1 device is now in no room.\n"),
                n => format!("Removed the room {name}. {n} devices are now in no room.\n"),
            };
            print(out, &line)
        }
    }
}

/// Runs `wrath devices move | rename`.
pub async fn device<W: Write>(hub: &Hub, command: &DevicesCommand, out: &mut W) -> Done {
    let devices = devices_of(hub).await?;
    match command {
        DevicesCommand::Move { device, to, no_room } => {
            let chosen = pick_device(&devices, device)?;
            let room = match (to, no_room) {
                (Some(room), false) => {
                    let rooms = rooms_of(hub).await?;
                    room_to_move_to(&rooms, room)?
                }
                _ => None,
            };
            let moved = hub
                .client
                .set_device_room(&chosen.id.to_string(), room.as_deref())
                .await
                .map_err(|e| call_problem(hub, &e))?
                .device;
            if hub.json {
                return json_out(out, &json!({ "ok": true, "device": moved }));
            }
            let line = match moved.room.as_deref() {
                Some(room) => format!("Moved {} to {room}.\n", moved.name),
                None => format!("{} is now in no room.\n", moved.name),
            };
            print(out, &line)
        }
        DevicesCommand::Rename { device, to, own_name } => {
            let chosen = pick_device(&devices, device)?;
            let name = if *own_name { None } else { to.as_deref() };
            if let Some(problem) = same_name_in_place(&devices, chosen, name.unwrap_or(&chosen.own_name)) {
                return Err(problem);
            }
            let renamed = hub
                .client
                .rename_device(&chosen.id.to_string(), name)
                .await
                .map_err(|e| call_problem(hub, &e))?
                .device;
            if hub.json {
                return json_out(out, &json!({ "ok": true, "device": renamed }));
            }
            let line = if name.is_some() {
                format!("Renamed {} to {}.\n", chosen.name, renamed.name)
            } else {
                format!("{} is called {} again.\n", chosen.name, renamed.name)
            };
            print(out, &line)
        }
        DevicesCommand::Show { .. } | DevicesCommand::Identify { .. } => {
            Err(Problem::failed("internal", "This command was handled earlier."))
        }
    }
}

/// Refuses a name another device already has in the same room (or, like it, in no room), as
/// its name or as its own name: the two would then be told apart only by their paths.
fn same_name_in_place(devices: &[Device], chosen: &Device, name: &str) -> Option<Problem> {
    let wanted = find::normalize(name);
    let here = || devices.iter().filter(|other| other.id != chosen.id && other.room == chosen.room);
    let place = |other: &Device| match other.room.as_deref() {
        Some(room) => format!("in {room}"),
        None => "in no room".to_owned(),
    };
    if let Some(other) = here().find(|other| find::normalize(&other.name) == wanted) {
        return Some(Problem::usage(
            "duplicate_name",
            format!(
                "There is already a device called {} {}. Choose another name, or move one of them \
                 to another room first with `wrath devices move`.",
                other.name,
                place(other)
            ),
        ));
    }
    let other = here().find(|other| find::normalize(&other.own_name) == wanted)?;
    Some(Problem::usage(
        "duplicate_name",
        format!(
            "{name} is the own name of {} {} ({}), which its integration keeps for it, so this \
             device can't be given it. Choose another name.",
            other.name,
            place(other),
            other.path.as_str()
        ),
    ))
}

/// What to say after a name that was kept without spaces the person typed around it (or a run
/// of spaces inside it), so a name is never changed without a word.
pub(crate) fn spaces_note(typed: &str, kept: &str) -> &'static str {
    let tidied = typed.split_whitespace().collect::<Vec<_>>().join(" ");
    if typed != kept && (typed.trim() == kept || tidied == kept) {
        " It was kept without the extra spaces you typed."
    } else {
        ""
    }
}

/// The room `--to` names, or `None` for "No room": no room can be called that, so it means
/// what `--no-room` means.
fn room_to_move_to(rooms: &[Room], to: &str) -> Result<Option<String>, Problem> {
    if find::normalize(to) == find::normalize(NO_ROOM) {
        return Ok(None);
    }
    Ok(Some(pick_room(rooms, to)?.id.clone()))
}

/// The room a device is in, in words: its room's name, or "No room".
pub fn room_label(device: &Device) -> String {
    device.room.clone().unwrap_or_else(|| NO_ROOM.to_owned())
}

#[cfg(test)]
mod name_tests {
    use super::*;

    fn device(path: &str, name: &str, room: Option<&str>) -> Device {
        serde_json::from_value(json!({
            "id": uuid::Uuid::now_v7(),
            "path": path,
            "name": name,
            "own_name": name,
            "room": room,
            "integration": "demo",
            "kind": "light",
            "available": true,
            "summary": "Off",
            "state": {},
            "capabilities": [],
        }))
        .expect("a device")
    }

    /// A rename that would leave two devices with one name in one place, so that nothing but
    /// their paths tells them apart, is refused; the same name in another room is not.
    #[test]
    fn a_name_another_device_has_in_the_same_place_is_refused() {
        let devices = vec![
            device("/shelly/hallway/switch/0", "Hallway", None),
            device("/helpers/reading-light", "Reading light", None),
            device("/home/kitchen/lamp", "Lamp", Some("Kitchen")),
        ];
        let problem = same_name_in_place(&devices, &devices[1], " hallway ").expect("refused");
        let said = format!("{problem:?}");
        assert!(said.contains("already a device called Hallway in no room"), "{said}");
        assert!(same_name_in_place(&devices, &devices[1], "Lamp").is_none(), "another room");
        assert!(same_name_in_place(&devices, &devices[0], "Hallway").is_none(), "its own name");
    }

    #[test]
    fn a_name_kept_without_spaces_typed_around_it_says_so() {
        assert_eq!(spaces_note("  Lead", "Lead"), " It was kept without the extra spaces you typed.");
        assert_eq!(spaces_note("Evening   porch ", "Evening porch"), " It was kept without the extra spaces you typed.");
        assert_eq!(spaces_note("Lead", "Lead"), "");
        assert_eq!(spaces_note("Double  space", "Double  space"), "");
    }

    /// "No room" is how devices in no room are shown, and no room can be called that: moving a
    /// device to it takes the device out of its room.
    #[test]
    fn moving_a_device_to_no_room_takes_it_out_of_its_room() {
        let rooms = vec![Room { id: "room".into(), name: "Room".into(), device_count: 1 }];
        assert_eq!(room_to_move_to(&rooms, "No room").expect("understood"), None);
        assert_eq!(room_to_move_to(&rooms, "no  ROOM").expect("understood"), None);
        assert_eq!(room_to_move_to(&rooms, "Room").expect("a room"), Some("room".to_owned()));
    }
}
