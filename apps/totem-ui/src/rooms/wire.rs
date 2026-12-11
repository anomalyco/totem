//! Reads the hub's room answers and its `home.layout@1` fact, leniently: anything the app can't
//! use is skipped rather than failing the whole answer.

use serde_json::Value;
use totem_routines::rooms::{HomeLayout, LayoutRoom, words_from_segment};

/// A room's id and name: the shared rule's [`LayoutRoom`].
pub type RoomRef = LayoutRoom;

/// One device as `GET /v1/devices` and the device routes describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLayout {
    pub path: String,
    pub id: String,
    pub own_name: String,
    /// The person's name for it, when they gave one.
    pub person_name: Option<String>,
    /// What the person set: `Some(None)` for an explicit no room, `Some(Some(room))` for a room.
    pub assigned: Option<Option<RoomRef>>,
    /// The authoritative un-disambiguated room the hub's integration suggested for this device
    /// (`room_source == "suggested"`), kept separately so disambiguated device names never feed
    /// into room-name extraction.
    pub suggested_room: Option<RoomRef>,
    /// `false` for a hub that does not report `room_id` (no room routes).
    pub has_rooms: bool,
}

fn text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn room_ref(value: &Value) -> Option<RoomRef> {
    let id = text(value, "id")?;
    let name = text(value, "name").unwrap_or_else(|| words_from_segment(&id));
    Some(RoomRef { id, name })
}

/// Every usable room in `{"rooms":[...]}`, in the hub's order.
pub fn rooms_from(value: &Value) -> Vec<RoomRef> {
    value
        .get("rooms")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(room_ref).collect())
        .unwrap_or_default()
}

/// The room in `{"room":{...}}`.
pub fn room_from(value: &Value) -> Option<RoomRef> {
    room_ref(value.get("room")?)
}

/// One device object.
///
/// The hub always sends `own_name`, and reports an explicit "no room" as `room_source:
/// "assigned"` with `room_id: null`. A suggested room is not kept: the app places the device by
/// the same shared rule ([`totem_routines::rooms::place`]) from its path and owner.
pub fn device_layout(value: &Value) -> Option<DeviceLayout> {
    let path = text(value, "path")?;
    let id = text(value, "id").unwrap_or_default();
    let name = text(value, "name").unwrap_or_default();
    let own = text(value, "own_name");
    let has_rooms = value.get("room_id").is_some();
    let source = value.get("room_source").and_then(Value::as_str);
    let assigned = match source {
        Some("assigned") if has_rooms => Some(text(value, "room_id").map(|id| {
            let name = text(value, "room").unwrap_or_else(|| words_from_segment(&id));
            RoomRef { id, name }
        })),
        _ => None,
    };
    let suggested_room = match source {
        Some("suggested") if has_rooms => text(value, "room_id").map(|id| {
            let name = text(value, "room").unwrap_or_else(|| words_from_segment(&id));
            RoomRef { id, name }
        }),
        _ => None,
    };
    let person_name = match &own {
        Some(own) if has_rooms && *own != name && !name.is_empty() => Some(name.clone()),
        _ => None,
    };
    Some(DeviceLayout {
        path,
        id,
        own_name: own.unwrap_or(name),
        person_name,
        assigned,
        suggested_room,
        has_rooms,
    })
}

/// Every usable device in `GET /v1/devices`, and whether the hub reports rooms at all.
pub fn devices_from(value: &Value) -> (Vec<DeviceLayout>, bool) {
    let devices: Vec<DeviceLayout> = value
        .get("devices")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(device_layout).collect())
        .unwrap_or_default();
    let has_rooms = devices.iter().any(|d| d.has_rooms);
    (devices, has_rooms)
}

/// The device in `{"device":{...}}`.
pub fn device_from(value: &Value) -> Option<DeviceLayout> {
    device_layout(value.get("device")?)
}

/// Reads the `home.layout@1` payload, or `None` when it is not one. Lenient: an entry the app
/// can't use is skipped rather than failing the whole fact.
pub fn layout_from(payload: &Value) -> Option<HomeLayout> {
    let obj = payload.as_object()?;
    let rooms = rooms_from(payload);
    let device_rooms = obj
        .get("device_rooms")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(path, room)| match room {
                    Value::Null => Some((path.clone(), None)),
                    Value::String(id) if !id.trim().is_empty() => Some((path.clone(), Some(id.clone()))),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let device_names = obj
        .get("device_names")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(path, name)| {
                    let name = name.as_str()?.trim();
                    (!name.is_empty()).then(|| (path.clone(), name.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default();
    Some(HomeLayout { rooms, device_rooms, device_names })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rooms_read_the_documented_list_and_single_room() {
        let list = rooms_from(&json!({"rooms":[
            {"id":"kitchen","name":"Kitchen","device_count":2},
            {"id":"","name":"Broken"},
            {"id":"den"}
        ]}));
        assert_eq!(list, vec![
            RoomRef { id: "kitchen".into(), name: "Kitchen".into() },
            RoomRef { id: "den".into(), name: "Den".into() },
        ]);
        assert_eq!(
            room_from(&json!({"room":{"id":"kitchen","name":"Kitchen","device_count":0}})),
            Some(RoomRef { id: "kitchen".into(), name: "Kitchen".into() })
        );
        assert_eq!(room_from(&json!({"rooms":[]})), None);
    }

    #[test]
    fn devices_read_assigned_suggested_no_room_and_names() {
        let (devices, has_rooms) = devices_from(&json!({"devices":[
            {"id":"a1","path":"/shelly/kitchen-plug","name":"Kettle","own_name":"Kitchen Plug",
             "room":"Kitchen","room_id":"kitchen","room_source":"assigned"},
            {"id":"a2","path":"/home/den/lamp","name":"Lamp","own_name":"Lamp",
             "room":"Den","room_id":"den","room_source":"suggested"},
            {"id":"a3","path":"/helpers/guest-mode","name":"Guest Mode",
             "room":null,"room_id":null,"room_source":null},
            {"id":"a4","path":"/home/den/fan","name":"Fan",
             "room":null,"room_id":null,"room_source":"assigned"},
            {"id":"a5","name":"No path"}
        ]}));
        assert!(has_rooms);
        assert_eq!(devices.len(), 4);
        assert_eq!(devices[0].assigned, Some(Some(RoomRef { id: "kitchen".into(), name: "Kitchen".into() })));
        assert_eq!(devices[0].person_name.as_deref(), Some("Kettle"));
        assert_eq!(devices[0].own_name, "Kitchen Plug");
        assert_eq!(devices[1].assigned, None);
        assert_eq!(devices[1].person_name, None);
        assert_eq!(devices[2].assigned, None, "nothing placed it");
        assert_eq!(devices[2].own_name, "Guest Mode");
        assert_eq!(devices[3].assigned, Some(None), "an explicit no room");
    }

    #[test]
    fn a_hub_without_room_routes_is_recognised() {
        let (devices, has_rooms) = devices_from(&json!({"devices":[
            {"id":"a1","path":"/home/den/lamp","name":"Lamp","room":"Den"}
        ]}));
        assert!(!has_rooms);
        assert_eq!(devices[0].assigned, None);
    }

    #[test]
    fn the_layout_fact_reads_as_documented() {
        let fact = layout_from(&json!({
            "rooms": [{"id": "kitchen", "name": "Kitchen"}],
            "device_rooms": {"/shelly/kitchen-plug": "kitchen", "/helpers/guest-mode": null, "/x": 3},
            "device_names": {"/helpers/guest-mode": "Guest mode", "/y": ""}
        }))
        .unwrap();
        assert_eq!(fact.rooms.len(), 1);
        assert_eq!(fact.device_rooms.get("/shelly/kitchen-plug"), Some(&Some("kitchen".into())));
        assert_eq!(fact.device_rooms.get("/helpers/guest-mode"), Some(&None));
        assert!(!fact.device_rooms.contains_key("/x"));
        assert_eq!(fact.device_names.len(), 1);
        assert_eq!(layout_from(&json!([1])), None);
    }
}
