//! Reads the hub's room answers and its `home.layout@1` fact, leniently: anything the app can't
//! use is skipped rather than failing the whole answer.

use std::collections::BTreeMap;

use serde_json::Value;

use super::rule::{self, Source};

/// A room's id and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomRef {
    pub id: String,
    pub name: String,
}

/// What the hub said about a device's suggested room.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Hint {
    /// The hub did not say (an older hub, or the person's choice hides the suggestion): the
    /// app's own rule decides.
    #[default]
    Unknown,
    /// Nothing places it in a room.
    NoRoom,
    /// The integration's layout places it here.
    Room(RoomRef),
}

/// One device as `GET /v1/devices` and the device routes describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLayout {
    pub path: String,
    pub id: String,
    pub own_name: String,
    /// The person's name for it, when they gave one.
    pub person_name: Option<String>,
    /// What the person set: `Some(None)` for an explicit no room.
    pub assigned: Option<Option<String>>,
    pub hint: Hint,
    /// `false` for a hub that does not report `room_id` (no room routes).
    pub has_rooms: bool,
}

/// The `home.layout@1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LayoutFact {
    pub rooms: Vec<RoomRef>,
    pub device_rooms: BTreeMap<String, Option<String>>,
    pub device_names: BTreeMap<String, String>,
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
    let name = text(value, "name").unwrap_or_else(|| rule::name_from_segment(&id));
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
pub fn device_layout(value: &Value) -> Option<DeviceLayout> {
    let path = text(value, "path")?;
    let id = text(value, "id").unwrap_or_default();
    let name = text(value, "name").unwrap_or_default();
    let own = text(value, "own_name");
    let has_rooms = value.get("room_id").is_some();
    if !has_rooms {
        return Some(DeviceLayout {
            path,
            id,
            own_name: own.unwrap_or(name),
            person_name: None,
            assigned: None,
            hint: Hint::Unknown,
            has_rooms,
        });
    }
    let room_id = text(value, "room_id");
    let source = value.get("room_source").and_then(Value::as_str).and_then(Source::from_wire);
    let (assigned, hint) = match (source, room_id) {
        (Some(Source::Assigned), room) => (Some(room), Hint::Unknown),
        (Some(Source::Suggested), Some(id)) => {
            let name = text(value, "room").unwrap_or_else(|| rule::name_from_segment(&id));
            (None, Hint::Room(RoomRef { id, name }))
        }
        _ => (None, Hint::NoRoom),
    };
    let person_name = match &own {
        Some(own) if *own != name && !name.is_empty() => Some(name.clone()),
        _ => None,
    };
    Some(DeviceLayout {
        path,
        id,
        own_name: own.unwrap_or(name),
        person_name,
        assigned,
        hint,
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

/// Reads the `home.layout@1` payload, or `None` when it is not one.
pub fn layout_from(payload: &Value) -> Option<LayoutFact> {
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
    Some(LayoutFact { rooms, device_rooms, device_names })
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
        assert_eq!(devices[0].assigned, Some(Some("kitchen".into())));
        assert_eq!(devices[0].person_name.as_deref(), Some("Kettle"));
        assert_eq!(devices[0].own_name, "Kitchen Plug");
        assert_eq!(devices[1].assigned, None);
        assert_eq!(devices[1].hint, Hint::Room(RoomRef { id: "den".into(), name: "Den".into() }));
        assert_eq!(devices[1].person_name, None);
        assert_eq!(devices[2].hint, Hint::NoRoom);
        assert_eq!(devices[2].own_name, "Guest Mode");
        assert_eq!(devices[3].assigned, Some(None), "an explicit no room");
    }

    #[test]
    fn a_hub_without_room_routes_is_recognised() {
        let (devices, has_rooms) = devices_from(&json!({"devices":[
            {"id":"a1","path":"/home/den/lamp","name":"Lamp","room":"Den"}
        ]}));
        assert!(!has_rooms);
        assert_eq!(devices[0].hint, Hint::Unknown);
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
