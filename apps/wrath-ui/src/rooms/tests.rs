//! Rooms against a fake hub: every answer is the JSON the rooms wire contract documents, fed in
//! the way the transport delivers it.

use serde_json::{Value, json};

use super::*;
use crate::manage::wire::failure_from;
use crate::protocol::{Causality, Event, EventKind, Origin, Provenance, ThingId};
use crate::state::{SessionState, Msg, update as app_update};

fn thing(id: &str, path: &str, owner: &str) -> ThingRecord {
    ThingRecord {
        thing_id: ThingId { id: id.to_owned(), generation: 1 },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: vec!["switch@1".to_owned()],
        schemas_accepted: vec!["switch@1".to_owned()],
        owner: Some(owner.to_owned()),
        created_at: String::new(),
        mount_timestamps: BTreeMap::new(),
    }
}

/// A connected hub with four devices: two the integration places in a kitchen, one directly
/// under its integration (Helpers), and one plug the person will move.
fn hub_state() -> State {
    let mut s = State {
        connection: SessionState::Connected {
            hub_info: None,
            bus_id: "bus-1".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        },
        ..State::default()
    };
    s.things = vec![
        thing("d1", "/home/kitchen/pendants", "/adapters/insteon"),
        thing("d2", "/home/kitchen/kettle", "/adapters/insteon"),
        thing("d3", "/helpers/guest-mode", "/adapters/helpers"),
        thing("d4", "/shelly/porch-plug", "/adapters/shelly"),
    ];
    s.approvals.clear();
    s.events.clear();
    s.values.clear();
    s.refresh_room_index();
    s
}

fn hub(s: &mut State, op: RoomOp, body: Value) -> Vec<Effect> {
    let serial = s.rooms.requests.get(&op).copied().unwrap_or_default();
    app_update(s, Msg::Rooms(RoomsMsg::Answer { serial, op, result: Ok(body) }))
}

fn refuse(s: &mut State, op: RoomOp, status: u16, body: &str) -> Vec<Effect> {
    let failure = failure_from(status, body, || "The hub turned down that request.".to_owned());
    let serial = s.rooms.requests.get(&op).copied().unwrap_or_default();
    app_update(s, Msg::Rooms(RoomsMsg::Answer { serial, op, result: Err(failure) }))
}

fn r(s: &mut State, msg: RoomsMsg) -> Vec<Effect> {
    app_update(s, Msg::Rooms(msg))
}

fn calls(effects: &[Effect]) -> Vec<(RoomOp, &'static str, String, Option<Value>)> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::Admin(AdminCall { op: AdminOp::Rooms(op, _), method, path, body, .. }) => {
                Some((op.clone(), method.as_str(), path.clone(), body.clone()))
            }
            _ => None,
        })
        .collect()
}

fn devices_json() -> Value {
    json!({"devices":[
        {"id":"d1","path":"/home/kitchen/pendants","name":"Pendants","own_name":"Pendants",
         "room":"Kitchen","room_id":"kitchen","room_source":"suggested"},
        {"id":"d2","path":"/home/kitchen/kettle","name":"Kettle","own_name":"Kettle",
         "room":"Kitchen","room_id":"kitchen","room_source":"suggested"},
        {"id":"d3","path":"/helpers/guest-mode","name":"Guest Mode","own_name":"Guest Mode",
         "room":null,"room_id":null,"room_source":null},
        {"id":"d4","path":"/shelly/porch-plug","name":"Porch Plug","own_name":"Porch Plug",
         "room":null,"room_id":null,"room_source":null}
    ]})
}

fn loaded() -> State {
    let mut s = hub_state();
    hub(&mut s, RoomOp::Devices, devices_json());
    hub(&mut s, RoomOp::List, json!({"rooms":[
        {"id":"kitchen","name":"Kitchen","device_count":2},
        {"id":"hallway","name":"Hallway","device_count":0}
    ]}));
    s
}

/// The hub's retained `home.layout@1` fact, as the event stream delivers it.
fn layout_event(payload: Value) -> Msg {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Msg::EventReceived(Box::new(Event {
        id: format!("0196a1c2-0000-7000-8000-{n:012}"),
        thing_id: ThingId { id: "layout".to_owned(), generation: 1 },
        path: LAYOUT_PATH.to_owned(),
        schema: LAYOUT_SCHEMA.to_owned(),
        timestamp: "2026-12-04T10:00:00Z".to_owned(),
        payload,
        kind: EventKind::Fact,
        causality: Causality {
            trace_id: "0196a1dd-0000-7000-8000-0000000000f1".to_owned(),
            caused_by: None,
            hop_count: 0,
            visited_buses: Vec::new(),
        },
        provenance: Provenance { origin: Origin::Adapter, tainted_by_external: false, llm_derived: false },
        emitter: "/system".to_owned(),
        idempotency_key: None,
    }))
}

#[test]
fn connecting_asks_the_hub_for_devices_and_rooms() {
    let mut s = hub_state();
    let fx = app_update(&mut s, Msg::SnapshotLoaded(Box::new(crate::empty_snapshot())));
    let sent: Vec<(RoomOp, &str, String)> = calls(&fx).into_iter().map(|c| (c.0, c.1, c.2)).collect();
    assert_eq!(
        sent,
        vec![
            (RoomOp::Devices, "GET", "/v1/devices".to_owned()),
            (RoomOp::List, "GET", "/v1/rooms".to_owned()),
        ]
    );
}

#[test]
fn rooms_come_from_the_hub_with_no_room_last_and_no_integration_named_as_a_room() {
    let s = loaded();
    let rail: Vec<(String, usize)> = s.rooms().into_iter().map(|r| (r.label, r.count)).collect();
    assert_eq!(
        rail,
        vec![("Kitchen".to_owned(), 2), ("Hallway".to_owned(), 0), (NO_ROOM.to_owned(), 2)],
        "the hub's rooms in its order, the empty one included, then No room"
    );
    assert!(!s.rooms().iter().any(|r| r.label == "Helpers" || r.label == "Shelly"));
    let groups: Vec<String> = s.grouped_things().into_iter().map(|(label, _)| label).collect();
    assert_eq!(groups, vec!["Kitchen".to_owned(), NO_ROOM.to_owned()], "Home sections");
    assert_eq!(s.room_label_of("/helpers/guest-mode"), NO_ROOM);
}

#[test]
fn integration_scenes_are_actions_in_their_room_and_in_scenes_never_device_rows() {
    use crate::devices::{command::DeviceAction, ui::DeviceMsg};
    use crate::state::{RoutinesTab, Section};

    let mut s = loaded();
    let count = s.home_things_count();
    let path = "/bridge/rooms/kitchen/scenes/read";
    let mut scene = thing("scene", path, "/adapters/bridge");
    scene.schemas_emitted = vec!["name@1".into(), "scene@1".into(), "availability@1".into()];
    scene.schemas_accepted = vec!["scene@1".into()];
    s.things.push(scene);
    apply_name_fact(&mut s, path, &json!({"name":"Reading time"}));
    s.refresh_room_index();
    assert_eq!(s.home_things_count(), count);
    assert_eq!(s.devices_in_room(Some("kitchen")).len(), 2);
    s.selected_room = Some("kitchen".into());
    s.section = Section::Home;
    let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    assert!(rt.a11y_json().contains("Activate Reading time"));
    rt.state.selected_room = None;
    rt.invalidate();
    rt.frame(0.1);
    assert!(rt.find("integration-scenes").is_none());
    rt.state.section = Section::Routines;
    rt.state.routines_tab = RoutinesTab::Scenes;
    rt.state.scenes.clear();
    rt.invalidate();
    rt.frame(0.2);
    assert!(rt.a11y_json().contains("Activate Kitchen Reading time"));
    assert!(rt.find("scenes-empty").is_none());
    let effects = app_update(&mut rt.state, Msg::Device(DeviceMsg::Run {
        path: path.into(), action: DeviceAction::ActivateScene,
    }));
    assert!(matches!(effects.as_slice(), [Effect::SendRequest { body, .. }]
        if body.path == path && body.schema == "scene@1" && body.payload == json!({"active":true})));
}

#[test]
fn every_room_count_equals_the_rows_home_shows_including_no_room() {
    let mut s = loaded();
    let mut total = 0;
    for room in s.rooms() {
        let _ = app_update(&mut s, Msg::SelectRoom(Some(room.key.clone())));
        let rows: usize = s.grouped_things().iter().map(|(_, items)| items.len()).sum();
        assert_eq!(room.count, rows, "{}", room.label);
        total += rows;
    }
    assert_eq!(total, s.home_things_count());
    let _ = app_update(&mut s, Msg::SelectRoom(Some("no room".to_owned())));
    assert_eq!(s.selected_room.as_deref(), Some(NO_ROOM_KEY));
    assert_eq!(s.selected_room_label().as_deref(), Some(NO_ROOM));
}

#[test]
fn the_layout_fact_keeps_rooms_live() {
    let mut s = loaded();
    let _ = app_update(
        &mut s,
        layout_event(json!({
            "rooms": [{"id": "kitchen", "name": "Cook room"}, {"id": "porch", "name": "Porch"}],
            "device_rooms": {"/shelly/porch-plug": "porch", "/home/kitchen/kettle": null},
            "device_names": {"/helpers/guest-mode": "Visitors"}
        })),
    );
    assert_eq!(s.room_label_of("/shelly/porch-plug"), "Porch");
    assert_eq!(s.room_label_of("/home/kitchen/pendants"), "Cook room", "renamed live");
    assert_eq!(s.room_label_of("/home/kitchen/kettle"), NO_ROOM, "explicitly taken out");
    assert_eq!(s.device_name("/helpers/guest-mode"), "Visitors");
    assert!(!s.rooms().iter().any(|r| r.label == "Hallway"), "a room the hub no longer keeps goes");
    // Search finds a device by its room's name and by the person's name for it.
    s.thing_search = rune::TextEdit::new("porch");
    assert_eq!(s.grouped_things()[0].0, "Porch");
    s.thing_search = rune::TextEdit::new("visitors");
    assert_eq!(s.grouped_things()[0].1[0].primary_path, "/helpers/guest-mode");
}

#[test]
fn a_move_shows_at_once_is_sent_as_documented_and_kept_when_the_hub_agrees() {
    let mut s = loaded();
    let fx = r(&mut s, RoomsMsg::Move { path: "/shelly/porch-plug".into(), room: Some("kitchen".into()) });
    assert_eq!(
        calls(&fx),
        vec![(
            RoomOp::Move("/shelly/porch-plug".into()),
            "PUT",
            "/v1/devices/d4/room".to_owned(),
            Some(json!({"room": "kitchen"}))
        )]
    );
    assert_eq!(s.room_label_of("/shelly/porch-plug"), "Kitchen", "the row moves at once");
    hub(&mut s, RoomOp::Move("/shelly/porch-plug".into()), json!({"device": {
        "id":"d4","path":"/shelly/porch-plug","name":"Porch Plug","own_name":"Porch Plug",
        "room":"Kitchen","room_id":"kitchen","room_source":"assigned"
    }}));
    assert!(s.rooms.pending.is_empty());
    assert_eq!(s.room_label_of("/shelly/porch-plug"), "Kitchen");

    let fx = r(&mut s, RoomsMsg::Move { path: "/home/kitchen/kettle".into(), room: None });
    assert_eq!(calls(&fx)[0].3, Some(json!({"room": null})), "no room is sent as null");
}

#[test]
fn a_refused_move_goes_back_with_a_plain_sentence_on_the_row() {
    let mut s = loaded();
    r(&mut s, RoomsMsg::Move { path: "/home/kitchen/kettle".into(), room: Some("hallway".into()) });
    refuse(
        &mut s,
        RoomOp::Move("/home/kitchen/kettle".into()),
        404,
        r#"{"error":{"code":"unknown_room","message":"No room with that id."}}"#,
    );
    assert_eq!(s.room_label_of("/home/kitchen/kettle"), "Kitchen", "it goes back");
    assert_eq!(
        s.devices.failures.get("/home/kitchen/kettle").map(String::as_str),
        Some("Kettle stayed in Kitchen. That room was removed. Pick another.")
    );
    assert_eq!(s.rooms.access, Access::Unknown, "one missing room does not lock the controls");
}

#[test]
fn a_token_that_may_not_change_rooms_gets_no_controls_and_is_told_so() {
    let mut s = loaded();
    assert!(s.rooms_editable());
    r(&mut s, RoomsMsg::TogglePicker("/shelly/porch-plug".into()));
    r(&mut s, RoomsMsg::Move { path: "/shelly/porch-plug".into(), room: Some("kitchen".into()) });
    refuse(
        &mut s,
        RoomOp::Move("/shelly/porch-plug".into()),
        403,
        r#"{"error":{"code":"not_allowed","message":"Guests can't change rooms."}}"#,
    );
    assert_eq!(s.rooms.access, Access::NotAllowed);
    assert!(!s.rooms_editable(), "the controls are no longer offered");
    assert_eq!(s.room_label_of("/shelly/porch-plug"), NO_ROOM);
    let said = s.devices.failures.get("/shelly/porch-plug").unwrap();
    assert_eq!(said, "Porch Plug wasn't moved.", "the reason shows once, where the controls were");
    assert_eq!(s.rooms.access.reason(), Some(NOT_ALLOWED));
}

#[test]
fn a_hub_without_room_routes_places_devices_by_the_rule_and_says_rooms_cant_change() {
    let mut s = hub_state();
    // Today's hub lists rooms made from its paths, an integration's name among them.
    hub(&mut s, RoomOp::List, json!({"rooms":[
        {"id":"helpers","name":"Helpers","device_count":1},
        {"id":"kitchen","name":"Kitchen","device_count":1}
    ]}));
    hub(&mut s, RoomOp::Devices, json!({"devices":[
        {"id":"d1","path":"/home/kitchen/pendants","name":"Pendants","room":"Kitchen"},
        {"id":"d3","path":"/helpers/guest-mode","name":"Guest Mode","room":"Helpers"}
    ]}));
    assert!(!s.rooms().iter().any(|r| r.label == "Helpers"), "its list is never shown");
    assert_eq!(s.rooms.access, Access::NotAvailable);
    assert_eq!(s.room_label_of("/home/kitchen/pendants"), "Kitchen");
    assert_eq!(s.room_label_of("/helpers/guest-mode"), NO_ROOM, "never Helpers");
    assert_eq!(s.rooms.access.reason(), Some(NOT_AVAILABLE));
}

#[test]
fn new_room_is_created_and_the_device_moved_in_one_step() {
    let mut s = loaded();
    r(&mut s, RoomsMsg::TogglePicker("/shelly/porch-plug".into()));
    r(&mut s, RoomsMsg::StartNewRoom);
    s.rooms.new_room = rune::TextEdit::new("Porch");
    let fx = r(&mut s, RoomsMsg::SubmitNewRoom);
    assert_eq!(
        calls(&fx),
        vec![(
            RoomOp::Create { name: "Porch".into(), then_move: Some("/shelly/porch-plug".into()) },
            "POST",
            "/v1/rooms".to_owned(),
            Some(json!({"name": "Porch"}))
        )]
    );
    assert_eq!(s.room_label_of("/shelly/porch-plug"), "Porch", "moves at once");
    let fx = hub(
        &mut s,
        RoomOp::Create { name: "Porch".into(), then_move: Some("/shelly/porch-plug".into()) },
        json!({"room":{"id":"porch","name":"Porch","device_count":0}}),
    );
    assert_eq!(
        calls(&fx),
        vec![(
            RoomOp::Move("/shelly/porch-plug".into()),
            "PUT",
            "/v1/devices/d4/room".to_owned(),
            Some(json!({"room": "porch"}))
        )]
    );
    assert!(s.rooms.picker.is_none());
    assert_eq!(s.room_label_of("/shelly/porch-plug"), "Porch");
}

#[test]
fn the_hubs_name_errors_show_on_the_name_field() {
    let mut s = loaded();
    r(&mut s, RoomsMsg::TogglePicker("/shelly/porch-plug".into()));
    r(&mut s, RoomsMsg::StartNewRoom);
    s.rooms.new_room = rune::TextEdit::new("Garage");
    let op = RoomOp::Create { name: "Garage".into(), then_move: Some("/shelly/porch-plug".into()) };
    r(&mut s, RoomsMsg::SubmitNewRoom);
    refuse(&mut s, op, 409, r#"{"error":{"code":"room_exists","message":"There is already a room called Garage. Choose another name."}}"#);
    let picker = s.rooms.picker.as_ref().expect("the picker stays open");
    assert_eq!(picker.error(), Some("There is already a room called Garage. Choose another name."));
    assert_eq!(s.room_label_of("/shelly/porch-plug"), NO_ROOM, "it goes back");
    assert!(s.rooms.provisional.is_none());

    // The app says so itself for a name it already knows is taken, without asking.
    s.rooms.new_room = rune::TextEdit::new("kitchen");
    assert!(r(&mut s, RoomsMsg::SubmitNewRoom).is_empty());
    assert_eq!(
        s.rooms.picker.as_ref().unwrap().error(),
        Some("There is already a room called Kitchen. Choose another name.")
    );

    // Settings > Rooms: the hub's field error on the add field.
    s.rooms.settings.add = rune::TextEdit::new("Loft");
    r(&mut s, RoomsMsg::SubmitAdd);
    refuse(
        &mut s,
        RoomOp::Create { name: "Loft".into(), then_move: None },
        422,
        r#"{"error":{"code":"invalid_field","message":"Use a room name of 40 characters or fewer.","field":"name"}}"#,
    );
    assert_eq!(s.rooms.settings.add_error.as_deref(), Some("Use a room name of 40 characters or fewer."));
}

#[test]
fn settings_add_rename_and_remove_follow_the_contract() {
    let mut s = loaded();
    s.rooms.settings.add = rune::TextEdit::new("Loft");
    let fx = r(&mut s, RoomsMsg::SubmitAdd);
    assert_eq!(calls(&fx)[0].2, "/v1/rooms");
    hub(&mut s, RoomOp::Create { name: "Loft".into(), then_move: None }, json!({"room":{"id":"loft","name":"Loft","device_count":0}}));
    assert!(s.rooms().iter().any(|r| r.label == "Loft" && r.count == 0), "empty rooms show");
    assert!(s.rooms.settings.add.text.is_empty());

    r(&mut s, RoomsMsg::StartRenameRoom("kitchen".into()));
    assert_eq!(s.rooms.settings.edit.text, "Kitchen");
    s.rooms.settings.edit = rune::TextEdit::new("Dining room");
    let fx = r(&mut s, RoomsMsg::SubmitRenameRoom);
    assert_eq!(
        calls(&fx),
        vec![(RoomOp::Rename("kitchen".into()), "PATCH", "/v1/rooms/kitchen".to_owned(), Some(json!({"name":"Dining room"})))]
    );
    hub(&mut s, RoomOp::Rename("kitchen".into()), json!({"room":{"id":"kitchen","name":"Dining room","device_count":2}}));
    assert_eq!(s.room_label_of("/home/kitchen/pendants"), "Dining room");
    assert_eq!(s.rooms()[0].label, "Dining room");
    assert!(s.rooms.settings.operation.editing().is_none());

    r(&mut s, RoomsMsg::ArmRemove("kitchen".into()));
    let fx = r(&mut s, RoomsMsg::ConfirmRemove);
    assert_eq!(calls(&fx)[0].1, "DELETE");
    assert_eq!(calls(&fx)[0].2, "/v1/rooms/kitchen");
    hub(&mut s, RoomOp::Remove("kitchen".into()), json!({"id":"kitchen","removed":true,"devices_unassigned":2}));
    assert_eq!(s.room_label_of("/home/kitchen/pendants"), NO_ROOM, "its devices go to no room");
    assert!(!s.rooms().iter().any(|r| r.key == "kitchen"), "and the suggestion does not bring it back");
    s.refresh_room_index();
    assert!(s.every_device_in_no_room());
}

#[test]
fn renaming_a_device_and_restoring_its_own_name() {
    let mut s = loaded();
    r(&mut s, RoomsMsg::StartRenameDevice("/shelly/porch-plug".into()));
    assert_eq!(s.rooms.rename_text.text, "Porch Plug");
    s.rooms.rename_text = rune::TextEdit::new("Porch light");
    let fx = r(&mut s, RoomsMsg::SubmitRenameDevice);
    assert_eq!(
        calls(&fx),
        vec![(RoomOp::Name("/shelly/porch-plug".into()), "PATCH", "/v1/devices/d4".to_owned(), Some(json!({"name":"Porch light"})))]
    );
    hub(&mut s, RoomOp::Name("/shelly/porch-plug".into()), json!({"device":{
        "id":"d4","path":"/shelly/porch-plug","name":"Porch light","own_name":"Porch Plug",
        "room":null,"room_id":null,"room_source":null
    }}));
    assert_eq!(s.device_name("/shelly/porch-plug"), "Porch light");
    assert!(s.device_renamed("/shelly/porch-plug"));

    let fx = r(&mut s, RoomsMsg::RestoreName("/shelly/porch-plug".into()));
    assert_eq!(calls(&fx)[0].3, Some(json!({"name": null})));
    hub(&mut s, RoomOp::Name("/shelly/porch-plug".into()), json!({"device":{
        "id":"d4","path":"/shelly/porch-plug","name":"Porch Plug","own_name":"Porch Plug",
        "room":null,"room_id":null,"room_source":null
    }}));
    assert_eq!(s.device_name("/shelly/porch-plug"), "Porch Plug");
    assert!(!s.device_renamed("/shelly/porch-plug"));
}

#[test]
fn home_offers_rooms_only_while_every_device_is_in_no_room() {
    let mut s = hub_state();
    s.things = vec![
        thing("d3", "/helpers/guest-mode", "/adapters/helpers"),
        thing("d4", "/shelly/porch-plug", "/adapters/shelly"),
    ];
    s.refresh_room_index();
    assert!(s.every_device_in_no_room());
    let _ = app_update(&mut s, layout_event(json!({
        "rooms": [{"id": "porch", "name": "Porch"}],
        "device_rooms": {"/shelly/porch-plug": "porch"},
        "device_names": {}
    })));
    assert!(!s.every_device_in_no_room(), "one device with a room ends it");
    s.things.clear();
    s.refresh_room_index();
    assert!(!s.every_device_in_no_room(), "a home without devices has other help");
}

#[test]
fn routines_name_the_hubs_rooms() {
    let mut s = loaded();
    let _ = app_update(&mut s, layout_event(json!({
        "rooms": [{"id": "kitchen", "name": "Kitchen"}, {"id": "porch", "name": "Porch"}],
        "device_rooms": {"/shelly/porch-plug": "porch"},
        "device_names": {}
    })));
    assert_eq!(s.routine_room_options(), vec!["Kitchen".to_owned(), "Porch".to_owned()]);
    assert!(s.path_in_room("/shelly/porch-plug", "Porch"));
    assert!(s.path_in_room("/shelly/porch-plug", "porch"));
    assert!(!s.path_in_room("/helpers/guest-mode", "Helpers"));
}

#[test]
fn the_demo_home_changes_rooms_in_memory() {
    let mut s = State::default();
    assert!(s.connection.is_demo());
    let lamp = crate::devices::demo::paths::FLOOR_LAMP;
    assert!(s.rooms().iter().any(|r| r.label == "Den"));
    assert!(r(&mut s, RoomsMsg::Move { path: lamp.into(), room: Some("bedroom".into()) }).is_empty());
    assert_eq!(s.room_label_of(lamp), "Bedroom");
    assert!(s.rooms.pending.is_empty());

    r(&mut s, RoomsMsg::TogglePicker(lamp.into()));
    r(&mut s, RoomsMsg::StartNewRoom);
    s.rooms.new_room = rune::TextEdit::new("Reading nook");
    assert!(r(&mut s, RoomsMsg::SubmitNewRoom).is_empty());
    assert_eq!(s.room_label_of(lamp), "Reading nook");

    r(&mut s, RoomsMsg::StartRenameRoom("reading-nook".into()));
    s.rooms.settings.edit = rune::TextEdit::new("Den");
    r(&mut s, RoomsMsg::SubmitRenameRoom);
    assert_eq!(s.rooms.settings.operation.edit_error(), Some("There is already a room called Den. Choose another name."));
    s.rooms.settings.edit = rune::TextEdit::new("Library");
    r(&mut s, RoomsMsg::SubmitRenameRoom);
    assert_eq!(s.room_label_of(lamp), "Library");

    r(&mut s, RoomsMsg::ArmRemove("reading-nook".into()));
    r(&mut s, RoomsMsg::ConfirmRemove);
    assert_eq!(s.room_label_of(lamp), NO_ROOM);

    r(&mut s, RoomsMsg::StartRenameDevice(lamp.into()));
    s.rooms.rename_text = rune::TextEdit::new("Reading lamp");
    r(&mut s, RoomsMsg::SubmitRenameDevice);
    assert_eq!(s.device_name(lamp), "Reading lamp");
    r(&mut s, RoomsMsg::RestoreName(lamp.into()));
    assert_eq!(s.device_name(lamp), "Floor Lamp");
}

#[test]
fn room_ids_become_one_path_segment() {
    assert_eq!(segment("dining-room"), "dining-room");
    assert_eq!(segment("kids'-room"), "kids%27-room");
    assert_eq!(segment("caf\u{e9}"), "caf%C3%A9");
}

/// A motion sensor the integration puts in no room, and the person's room "Study" holding it.
fn study_home() -> State {
    let mut s = hub_state();
    let mut sensor = thing("d5", "/zigbee/hall-motion", "/adapters/zigbee");
    sensor.schemas_emitted = vec!["motion@1".to_owned()];
    sensor.schemas_accepted = Vec::new();
    s.things.push(sensor);
    app_update(&mut s, layout_event(json!({
        "rooms": [{"id": "office", "name": "Study"}],
        "device_rooms": {"/zigbee/hall-motion": "office"},
        "device_names": {"/helpers/guest-mode": "Visitors"}
    })));
    s
}

#[test]
fn routines_take_rooms_from_the_hub_never_from_a_path() {
    let mut s = study_home();
    // The room choices are the hub's rooms; the sensor's path says nothing about a room.
    assert!(s.routine_room_options().contains(&"Study".to_owned()), "{:?}", s.routine_room_options());
    assert!(!s.routine_room_options().iter().any(|r| r == "Zigbee" || r == "Helpers"));

    // A typed sentence finds the room the person made and the device they renamed.
    app_update(&mut s, Msg::OpenNewRoutine);
    s.routine_builder.prompt = rune::TextEdit::new("When motion is detected in the study, turn on visitors");
    app_update(&mut s, Msg::SubmitRoutinePrompt);
    let proposal = s.routine_proposal.clone().expect("a proposal");
    assert!(proposal.unresolved.is_empty(), "{:?}", proposal.unresolved);
    assert_eq!(proposal.candidate.room, "Study");
    let wire = crate::routine_wire::compile(&s, &proposal.candidate, "study-motion", true).expect("compiles");
    assert_eq!(wire["trigger_route"]["filter"]["target"]["value"], "/zigbee/hall-motion");
    // Labels in the editor carry the person's names and rooms.
    assert_eq!(s.device_label("/helpers/guest-mode"), "Visitors");
    assert_eq!(s.device_label("/zigbee/hall-motion"), "Study Hall Motion");

    // The hub lists the saved routine.
    let mut list = match layout_event(json!({})) {
        Msg::EventReceived(event) => *event,
        _ => unreachable!(),
    };
    list.path = crate::protocol::FLOW_MANAGEMENT_PATH.to_owned();
    list.schema = crate::protocol::FLOW_LIST_RESPONSE_SCHEMA.to_owned();
    list.kind = EventKind::Fact;
    list.payload = json!({ "ok": true, "flows": [wire] });
    app_update(&mut s, Msg::EventReceived(Box::new(list)));
    assert_eq!(s.flows[0].trigger_summary, "Motion in Study");

    // Renamed on the hub: the routine says the new name and still saves on the same sensor.
    app_update(&mut s, layout_event(json!({
        "rooms": [{"id": "office", "name": "Library"}],
        "device_rooms": {"/zigbee/hall-motion": "office"},
        "device_names": {}
    })));
    assert_eq!(s.flows[0].trigger_summary, "Motion in Library");
    let spec = s.flows[0].spec.clone().expect("readable");
    let again = crate::routine_wire::compile(&s, &spec, "study-motion", true).expect("saves again");
    assert_eq!(again["trigger_route"], wire["trigger_route"]);

    // Removed: the sensor is in no room, so the routine names the sensor, and keeps it.
    app_update(&mut s, layout_event(json!({
        "rooms": [],
        "device_rooms": {"/zigbee/hall-motion": null},
        "device_names": {}
    })));
    assert_eq!(s.flows[0].trigger_summary, "Motion in Hall Motion");
    let spec = s.flows[0].spec.clone().expect("readable");
    let again = crate::routine_wire::compile(&s, &spec, "study-motion", true).expect("saves again");
    assert_eq!(again["trigger_route"], wire["trigger_route"]);
}

#[test]
fn a_device_added_while_the_app_is_open_shows_without_a_reload() {
    let mut s = loaded();
    // The new switch reports its state before the app knows it as a device.
    let fact = |n: u32| match layout_event(json!({"on": false})) {
        Msg::EventReceived(mut event) => {
            event.id = format!("0196a1c2-0000-7000-8000-1000000000{n:02}");
            event.path = "/helpers/away".to_owned();
            event.schema = "switch@1".to_owned();
            Msg::EventReceived(event)
        }
        _ => unreachable!(),
    };
    let fx = app_update(&mut s, fact(1));
    let sent: Vec<(RoomOp, String)> = calls(&fx).into_iter().map(|c| (c.0, c.2)).collect();
    assert_eq!(
        sent,
        vec![(RoomOp::Paths, "/v1/paths".to_owned()), (RoomOp::Devices, "/v1/devices".to_owned())]
    );
    // Asked once per new path, not on every report.
    assert!(calls(&app_update(&mut s, fact(2))).is_empty());

    let mut paths: Vec<Value> = s.things.iter().map(|t| serde_json::to_value(t).unwrap()).collect();
    paths.push(serde_json::to_value(thing("d6", "/helpers/away", "/adapters/helpers")).unwrap());
    hub(&mut s, RoomOp::Paths, json!({ "paths": paths }));
    assert!(s.things.iter().any(|t| t.primary_path == "/helpers/away"));
    assert_eq!(s.room_label_of("/helpers/away"), NO_ROOM);
}

#[test]
fn a_reconnect_after_the_hub_restarts_keeps_open_details_pending_moves_and_the_selected_room() {
    use crate::devices::ui::DeviceMsg;
    const KETTLE: &str = "/home/kitchen/kettle";
    const PLUG: &str = "/shelly/porch-plug";
    let mut s = hub_state();
    let mut snapshot = crate::empty_snapshot();
    snapshot.health.bus_id = "bus-1".to_owned();
    snapshot.paths.paths = s.things.clone();
    let _ = app_update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot.clone())));
    hub(&mut s, RoomOp::Devices, devices_json());
    hub(&mut s, RoomOp::List, json!({"rooms":[
        {"id":"kitchen","name":"Kitchen","device_count":2},
        {"id":"hallway","name":"Hallway","device_count":0}
    ]}));
    // A room the person made: no device's path says it.
    let _ = app_update(&mut s, Msg::SelectRoom(Some("hallway".to_owned())));
    assert_eq!(s.selected_room.as_deref(), Some("hallway"));
    let _ = app_update(&mut s, Msg::Device(DeviceMsg::ToggleExpanded(KETTLE.to_owned())));
    let fx = r(&mut s, RoomsMsg::Move { path: PLUG.to_owned(), room: Some("hallway".to_owned()) });
    assert_eq!(calls(&fx)[0].2, "/v1/devices/d4/room", "the move is sent by the device's id");
    r(&mut s, RoomsMsg::TogglePicker(KETTLE.to_owned()));
    assert_eq!(s.room_id_of(PLUG).as_deref(), Some("hallway"), "the row moves at once");

    // The hub restarts: the stream drops, then the app reads the same hub again. Device ids
    // stay the same across a restart.
    let _ = app_update(&mut s, Msg::TransportOffline(crate::hub_error::HubError::Unreachable));
    let fx = app_update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot)));

    assert_eq!(s.selected_room.as_deref(), Some("hallway"), "still looking at the hallway");
    assert!(s.devices.expanded.contains(KETTLE), "the kettle's details are still open");
    assert_eq!(s.rooms.picker.as_ref().map(|p| p.path.as_str()), Some(KETTLE), "its room choice too");
    assert_eq!(s.room_id_of(PLUG).as_deref(), Some("hallway"), "the move still shows while it is answered");
    assert!(calls(&fx).iter().any(|c| c.0 == RoomOp::Devices), "the hub is read again");

    // The hub reads back as it was; the move's own answer then lands on the same device.
    hub(&mut s, RoomOp::Devices, devices_json());
    hub(&mut s, RoomOp::List, json!({"rooms":[
        {"id":"kitchen","name":"Kitchen","device_count":2},
        {"id":"hallway","name":"Hallway","device_count":0}
    ]}));
    assert_eq!(s.room_id_of(PLUG).as_deref(), Some("hallway"), "a pending move outlasts the read");
    hub(
        &mut s,
        RoomOp::Move(PLUG.to_owned()),
        json!({"device": {"id":"d4","path":PLUG,"name":"Porch Plug","own_name":"Porch Plug",
               "room":"Hallway","room_id":"hallway","room_source":"assigned"}}),
    );
    assert_eq!(s.room_id_of(PLUG).as_deref(), Some("hallway"));
    assert_eq!(s.selected_room.as_deref(), Some("hallway"));
}

#[test]
fn another_hub_starts_from_nothing() {
    let mut s = hub_state();
    let mut snapshot = crate::empty_snapshot();
    snapshot.health.bus_id = "bus-1".to_owned();
    let _ = app_update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot.clone())));
    hub(&mut s, RoomOp::Devices, devices_json());
    r(&mut s, RoomsMsg::TogglePicker("/home/kitchen/kettle".to_owned()));
    snapshot.health.bus_id = "bus-2".to_owned();
    let _ = app_update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot)));
    assert!(s.rooms.picker.is_none() && s.rooms.layout.devices.is_empty(), "nothing of the first hub is kept");
}

/// A fact for `path` with this schema and payload, as the event stream delivers it.
fn fact_event(path: &str, schema: &str, payload: Value) -> Msg {
    let Msg::EventReceived(mut event) = layout_event(payload) else { unreachable!() };
    event.path = path.to_owned();
    event.schema = schema.to_owned();
    event.thing_id = ThingId { id: format!("thing-{path}"), generation: 1 };
    Msg::EventReceived(event)
}

#[test]
fn a_name_that_arrives_after_the_devices_were_read_is_the_one_shown() {
    // A switch just added: the app read the hub's devices on its first fact, before the hub
    // had its name, so the hub answered with a name made from the path. The name the person
    // typed arrives a moment later as the device's `name@1` fact.
    let mut s = loaded();
    assert_eq!(s.device_name("/helpers/guest-mode"), "Guest Mode");
    let _ = app_update(&mut s, fact_event("/helpers/guest-mode", "name@1", json!({"name":"Guest mode"})));
    assert_eq!(s.device_name("/helpers/guest-mode"), "Guest mode");
    assert_eq!(s.own_device_name("/helpers/guest-mode"), "Guest mode");
    // Exactly as typed, in any language; a name the person gave in the app still wins.
    let _ = app_update(&mut s, fact_event("/shelly/porch-plug", "name@1", json!({"name":"  غرفة d’Été 🌞 "})));
    assert_eq!(s.device_name("/shelly/porch-plug"), "غرفة d’Été 🌞");
    s.rooms.layout.home.device_names.insert("/shelly/porch-plug".to_owned(), "Porch".to_owned());
    let _ = app_update(&mut s, fact_event("/shelly/porch-plug", "name@1", json!({"name":"Plug"})));
    assert_eq!((s.device_name("/shelly/porch-plug").as_str(), s.own_device_name("/shelly/porch-plug").as_str()), ("Porch", "Plug"));
    // An empty name changes nothing.
    let _ = app_update(&mut s, fact_event("/helpers/guest-mode", "name@1", json!({"name":"  "})));
    assert_eq!(s.device_name("/helpers/guest-mode"), "Guest mode");
}

#[test]
fn routines_name_devices_by_the_names_they_were_given_in_any_language() {
    // Two switches added with names their paths can't carry: an apostrophe, and Chinese (the
    // hub makes `/helpers/device-...` of it). The hub lists them under those names.
    let mut s = hub_state();
    s.things.push(thing("d5", "/helpers/jo-s-lamp", "/adapters/helpers"));
    s.things.push(thing("d6", "/helpers/device-3eb05537", "/adapters/helpers"));
    let mut devices = devices_json();
    let list = devices["devices"].as_array_mut().expect("a list");
    list.push(json!({"id":"d5","path":"/helpers/jo-s-lamp","name":"Jo's lamp","own_name":"Jo's lamp",
        "room":"Kitchen","room_id":"kitchen","room_source":"assigned"}));
    list.push(json!({"id":"d6","path":"/helpers/device-3eb05537","name":"客厅灯","own_name":"客厅灯",
        "room":null,"room_id":null,"room_source":null}));
    hub(&mut s, RoomOp::Devices, devices);

    // A sentence finds a device by its name, and the proposal says it.
    app_update(&mut s, Msg::OpenNewRoutine);
    s.routine_builder.prompt = rune::TextEdit::new("At 8pm, turn on 客厅灯");
    app_update(&mut s, Msg::SubmitRoutinePrompt);
    let proposal = s.routine_proposal.clone().expect("a proposal");
    assert!(proposal.unresolved.is_empty(), "{:?}", proposal.unresolved);
    assert_eq!(proposal.candidate.action_summary(), "Turn on 客厅灯");
    let lamp = crate::routine_wire::compile(&s, &proposal.candidate, "evening", true).expect("compiles");

    // The hub lists two routines; their rows name the devices as they were named.
    s.routine_builder.prompt = rune::TextEdit::new("At 7am, turn on Jo's lamp");
    app_update(&mut s, Msg::SubmitRoutinePrompt);
    let proposal = s.routine_proposal.clone().expect("a proposal");
    let jo = crate::routine_wire::compile(&s, &proposal.candidate, "morning", true).expect("compiles");
    let mut flows = match layout_event(json!({})) {
        Msg::EventReceived(event) => *event,
        _ => unreachable!(),
    };
    flows.path = crate::protocol::FLOW_MANAGEMENT_PATH.to_owned();
    flows.schema = crate::protocol::FLOW_LIST_RESPONSE_SCHEMA.to_owned();
    flows.payload = json!({ "ok": true, "flows": [lamp, jo] });
    app_update(&mut s, Msg::EventReceived(Box::new(flows)));
    let summaries: Vec<&str> = s.flows.iter().map(|f| f.action_summary.as_str()).collect();
    assert_eq!(summaries, ["Turn on 客厅灯", "Turn on Kitchen Jo's lamp"]);
}

#[test]
fn a_refusal_names_the_device_as_it_is_named() {
    let mut s = hub_state();
    s.things.push(thing("d6", "/helpers/device-3eb05537", "/adapters/helpers"));
    let mut devices = devices_json();
    devices["devices"].as_array_mut().expect("a list").push(json!({"id":"d6",
        "path":"/helpers/device-3eb05537","name":"客厅灯","own_name":"客厅灯",
        "room":null,"room_id":null,"room_source":null}));
    hub(&mut s, RoomOp::Devices, devices);
    // This app asked for the change the hub refuses.
    app_update(&mut s, Msg::ToggleSwitch { path: "/helpers/device-3eb05537".to_owned(), on: true });
    let Msg::EventReceived(mut refused) = fact_event("/helpers/device-3eb05537", "switch@1", json!({"on":true})) else {
        unreachable!()
    };
    refused.kind = EventKind::Rejection {
        correlation_id: "c1".to_owned(),
        reason: json!({"message":"Your access does not allow that."}),
    };
    app_update(&mut s, Msg::EventReceived(refused));
    let said = s.last_error.clone().expect("the refusal is shown");
    assert!(said.contains("客厅灯") && !said.contains("Device 3eb05537"), "{said}");
}

#[test]
fn search_finds_names_in_any_case_with_or_without_accents_and_either_apostrophe() {
    let mut s = hub_state();
    s.things.push(thing("d5", "/helpers/device-1a2b3c4d", "/adapters/helpers"));
    s.things.push(thing("d6", "/helpers/jo-s-lamp", "/adapters/helpers"));
    let mut devices = devices_json();
    let list = devices["devices"].as_array_mut().expect("a list");
    list.push(json!({"id":"d5","path":"/helpers/device-1a2b3c4d","name":"Ёлка у ОКНА","own_name":"Ёлка у ОКНА",
        "room":null,"room_id":null,"room_source":null}));
    list.push(json!({"id":"d6","path":"/helpers/jo-s-lamp","name":"Jo’s Été lamp","own_name":"Jo’s Été lamp",
        "room":null,"room_id":null,"room_source":null}));
    hub(&mut s, RoomOp::Devices, devices);
    let found = |s: &mut State, query: &str| -> Vec<String> {
        s.thing_search = rune::TextEdit::new(query);
        s.grouped_things()
            .into_iter()
            .flat_map(|(_, things)| things.into_iter().map(|t| t.primary_path.clone()))
            .collect()
    };
    for query in ["été", "ÉTÉ", "ete", "jo's", "JO’S", "ёлка", "окна"] {
        let paths = found(&mut s, query);
        assert_eq!(paths.len(), 1, "{query}: {paths:?}");
    }
}

#[test]
fn the_home_grid_keeps_the_rooms_in_the_order_the_rail_lists_them() {
    // Rooms the same size sit in the person's order, as the rail lists them, whatever their
    // names' letters: not Latin first and an emoji last.
    let mut s = loaded();
    app_update(&mut s, layout_event(json!({
        "rooms": [{"id":"zeta","name":"Zeta"},{"id":"alpha","name":"Alpha"},{"id":"game","name":"🎮 Game"}],
        "device_rooms": {"/home/kitchen/pendants":"zeta","/home/kitchen/kettle":"alpha","/shelly/porch-plug":"game"},
        "device_names": {}
    })));
    let rail: Vec<String> = s.rooms().into_iter().map(|r| r.label).collect();
    assert_eq!(rail, ["Zeta", "Alpha", "🎮 Game", NO_ROOM]);
    let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    let nodes: Vec<Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
    let mut headings: Vec<(f32, f32, String)> = nodes
        .iter()
        .filter(|n| n["k"] != "button" && rail.iter().any(|r| n["t"] == r.as_str()))
        .filter_map(|n| {
            let [x, y, _, _] = serde_json::from_value::<[f32; 4]>(n["r"].clone()).ok()?;
            (x > 230.0).then(|| (y, x, n["t"].as_str().unwrap_or_default().to_owned()))
        })
        .collect();
    headings.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.total_cmp(&b.1)));
    let order: Vec<&str> = headings.iter().map(|h| h.2.as_str()).collect();
    assert_eq!(order, ["Zeta", "Alpha", "🎮 Game", NO_ROOM]);
}

#[test]
fn two_devices_with_one_name_can_be_told_apart_by_their_controls() {
    // Two lamps called Lamp, one in the kitchen and one in no room: on screen each sits under
    // its room, but a screen reader reaches each switch on its own, so its name says which.
    let mut s = hub_state();
    let mut devices = devices_json();
    let list = devices["devices"].as_array_mut().expect("a list");
    list[1] = json!({"id":"d2","path":"/home/kitchen/kettle","name":"Lamp","own_name":"Lamp",
        "room":"Kitchen","room_id":"kitchen","room_source":"assigned"});
    list[3] = json!({"id":"d4","path":"/shelly/porch-plug","name":"Lamp","own_name":"Lamp",
        "room":null,"room_id":null,"room_source":null});
    hub(&mut s, RoomOp::Devices, devices);
    hub(&mut s, RoomOp::List, json!({"rooms":[{"id":"kitchen","name":"Kitchen","device_count":2}]}));
    for thing in s.things.clone() {
        s.values.insert((thing.primary_path, "switch@1".to_owned()), json!({"on": false}));
    }
    let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    let nodes: Vec<Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
    let mut switches: Vec<&str> = nodes
        .iter()
        .filter(|n| n["o"] == "switch")
        .filter_map(|n| n["t"].as_str())
        .filter(|t| t.contains("Lamp"))
        .collect();
    switches.sort_unstable();
    assert_eq!(switches, ["Kitchen Lamp power", "Lamp power"]);
    // A name no other device has stays as it is.
    assert!(nodes.iter().any(|n| n["o"] == "switch" && n["t"] == "Pendants power"));
}

#[test]
fn a_token_that_never_reads_the_layout_lists_rooms_in_the_hubs_order() {
    // A guest can't read the hub's layout fact, so its rooms come from the devices and from
    // the hub's list of rooms. The list is in the person's order; the devices are not.
    let mut s = hub_state();
    hub(&mut s, RoomOp::Devices, json!({"devices":[
        {"id":"d1","path":"/home/kitchen/pendants","name":"Pendants","own_name":"Pendants",
         "room":"Den","room_id":"den","room_source":"assigned"},
        {"id":"d2","path":"/home/kitchen/kettle","name":"Kettle","own_name":"Kettle",
         "room":"Kitchen","room_id":"kitchen","room_source":"assigned"}
    ]}));
    hub(&mut s, RoomOp::List, json!({"rooms":[
        {"id":"kitchen","name":"Kitchen","device_count":1},
        {"id":"den","name":"Den","device_count":1},
        {"id":"hallway","name":"Hallway","device_count":0}
    ]}));
    let rail: Vec<String> = s.rooms().into_iter().map(|r| r.label).collect();
    assert_eq!(rail, ["Kitchen", "Den", "Hallway", NO_ROOM]);
    // Once the layout fact arrives it is the order.
    app_update(&mut s, layout_event(json!({
        "rooms": [{"id":"hallway","name":"Hallway"},{"id":"den","name":"Den"},{"id":"kitchen","name":"Kitchen"}],
        "device_rooms": {"/home/kitchen/pendants":"den","/home/kitchen/kettle":"kitchen"},
        "device_names": {}
    })));
    let rail: Vec<String> = s.rooms().into_iter().map(|r| r.label).collect();
    assert_eq!(rail, ["Hallway", "Den", "Kitchen", NO_ROOM]);
}

#[test]
fn a_refused_room_change_is_said_once() {
    // A guest presses Save on a room's new name; the hub refuses. The page says why once, not
    // once as the reason the rooms are locked and again as the change that failed.
    let mut s = loaded();
    r(&mut s, RoomsMsg::StartRenameRoom("kitchen".to_owned()));
    s.rooms.settings.edit = rune::TextEdit::new("Cuisine");
    r(&mut s, RoomsMsg::SubmitRenameRoom);
    refuse(&mut s, RoomOp::Rename("kitchen".to_owned()), 403,
        r#"{"error":{"code":"forbidden","message":"Your access does not allow changing rooms."}}"#);
    s.section = crate::state::Section::System;
    s.system_tab = crate::state::SystemTab::Rooms;
    let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    let nodes: Vec<Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
    let said = nodes.iter().filter(|n| n["t"] == NOT_ALLOWED).count();
    assert_eq!(said, 1, "{NOT_ALLOWED}");
}

#[test]
fn each_rows_details_button_names_its_device() {
    // Every row's disclosure was "Show room and name": a screen reader moving from control to
    // control couldn't tell whose.
    let mut s = loaded();
    for thing in s.things.clone() {
        s.values.insert((thing.primary_path, "switch@1".to_owned()), json!({"on": false}));
    }
    let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    let nodes: Vec<Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
    let details: Vec<&str> = nodes
        .iter()
        .filter_map(|n| n["t"].as_str())
        .filter(|t| t.starts_with("Show "))
        .collect();
    assert!(details.contains(&"Show room and name for Pendants"), "{details:?}");
    let mut unique = details.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), details.len(), "{details:?}");
}

#[test]
fn each_rooms_device_count_says_which_room() {
    // Settings > Rooms: every room's count was "1 device, show them", the same for each room.
    let mut s = loaded();
    s.section = crate::state::Section::System;
    s.system_tab = crate::state::SystemTab::Rooms;
    let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    let nodes: Vec<Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
    let counts: Vec<&str> = nodes
        .iter()
        .filter(|n| n["k"] == "button")
        .filter_map(|n| n["t"].as_str())
        .filter(|t| t.contains("show them"))
        .collect();
    assert!(counts.contains(&"Kitchen: 2 devices, show them"), "{counts:?}");
    assert!(counts.contains(&"No room: 2 devices, show them"), "{counts:?}");
}

#[test]
fn a_refused_device_rename_says_names_cant_change_not_only_rooms() {
    // A guest renames a device; the hub refuses. The app said "can't change rooms", which is
    // not what was tried.
    let mut s = loaded();
    r(&mut s, RoomsMsg::StartRenameDevice("/shelly/porch-plug".to_owned()));
    s.rooms.rename_text = rune::TextEdit::new("Lantern");
    r(&mut s, RoomsMsg::SubmitRenameDevice);
    refuse(&mut s, RoomOp::Name("/shelly/porch-plug".to_owned()), 403,
        r#"{"error":{"code":"not_allowed","message":"Your access does not allow that."}}"#);
    let reason = s.rooms.access.reason().expect("the reason names and rooms are locked");
    assert!(reason.contains("device names"), "{reason}");
}

#[test]
fn live_facts_preserve_the_room_name_and_number_only_duplicates() {
    let mut s = loaded();
    for (suffix, name) in [
        ("", "Gästrum"), ("/taklampa", "Taklampa"), ("/spot-b", "Spot"),
        ("/spot-a", "Spot"), ("/scenes/dimrad", "Dimrad"),
    ] {
        let path = format!("/hue/rooms/g-strum{suffix}");
        s.things.push(thing(&path, &path, "/adapters/hue"));
        app_update(&mut s, fact_event(&path, "name@1", json!({"name":name})));
    }
    assert_eq!(s.room_label_of("/hue/rooms/g-strum/taklampa"), "Gästrum");
    assert_eq!(s.room_name("g-strum"), "Gästrum");
    assert_eq!(s.device_label("/hue/rooms/g-strum/taklampa"), "Gästrum Taklampa");
    assert!(s.room_list().iter().any(|r| r.name == "Gästrum" && r.device_count == 5));
    assert!(!s.room_list().iter().any(|r| r.name == "G Strum"));
    assert_eq!(s.room_label_of("/hue/rooms/g-strum/scenes/dimrad"), "Gästrum");
    assert_eq!(s.device_name("/hue/rooms/g-strum/scenes/dimrad"), "Dimrad");
    assert_eq!(s.device_name("/hue/rooms/g-strum/spot-a"), "Spot 1");
    assert_eq!(s.device_name("/hue/rooms/g-strum/spot-b"), "Spot 2");
}

#[test]
fn disambiguated_room_group_own_name_from_devices_endpoint_never_corrupts_room_name_or_id() {
    let mut s = hub_state();
    s.things.push(thing("hue-room", "/hue/rooms/g-strum", "/adapters/hue"));
    s.things.push(thing("hue-lamp", "/hue/rooms/g-strum/lamp", "/adapters/hue"));
    s.things.push(thing("hue-old-room", "/hue/rooms/kitchen", "/adapters/hue"));
    s.things.push(thing("hue-old-lamp", "/hue/rooms/kitchen/taklampa", "/adapters/hue"));

    // Simulate GET /v1/devices where wrath-server disambiguated the room group Thing and its
    // identically named child light into "Gästrum 1" and "Gästrum 2" while reporting the true
    // un-disambiguated suggested room ("Gästrum", id "g-strum"), plus a persisted Hue room path
    // "/hue/rooms/kitchen" renamed in Hue to "Kök" (id "k-k").
    hub(
        &mut s,
        RoomOp::Devices,
        json!({"devices":[
            {"id":"hue-room","path":"/hue/rooms/g-strum","name":"Gästrum 1","own_name":"Gästrum 1",
             "room":"Gästrum","room_id":"g-strum","room_source":"suggested"},
            {"id":"hue-lamp","path":"/hue/rooms/g-strum/lamp","name":"Gästrum 2","own_name":"Gästrum 2",
             "room":"Gästrum","room_id":"g-strum","room_source":"suggested"},
            {"id":"hue-old-room","path":"/hue/rooms/kitchen","name":"Kök","own_name":"Kök",
             "room":"Kök","room_id":"k-k","room_source":"suggested"},
            {"id":"hue-old-lamp","path":"/hue/rooms/kitchen/taklampa","name":"Taklampa","own_name":"Taklampa",
             "room":"Kök","room_id":"k-k","room_source":"suggested"}
        ]}),
    );
    // Applying home.layout@1 clears layout.listed; room names must remain intact.
    let _ = app_update(
        &mut s,
        layout_event(json!({ "rooms": [], "device_rooms": {}, "device_names": {} })),
    );

    assert_eq!(s.room_id_of("/hue/rooms/g-strum").as_deref(), Some("g-strum"));
    assert_eq!(s.room_id_of("/hue/rooms/g-strum/lamp").as_deref(), Some("g-strum"));
    assert_eq!(s.room_label_of("/hue/rooms/g-strum"), "Gästrum");
    assert_eq!(s.room_label_of("/hue/rooms/g-strum/lamp"), "Gästrum");
    assert_eq!(s.device_name("/hue/rooms/g-strum"), "Gästrum 1");
    assert_eq!(s.device_name("/hue/rooms/g-strum/lamp"), "Gästrum 2");
    assert!(!s.device_renamed("/hue/rooms/g-strum"));
    assert!(!s.device_renamed("/hue/rooms/g-strum/lamp"));

    // Persisted Hue room path renamed to "Kök" resolves by canonical room path.
    assert_eq!(s.room_id_of("/hue/rooms/kitchen/taklampa").as_deref(), Some("k-k"));
    assert_eq!(s.room_label_of("/hue/rooms/kitchen/taklampa"), "Kök");

    let rooms = s.room_list();
    assert!(
        rooms.iter().any(|r| r.id == "g-strum" && r.name == "Gästrum" && r.device_count == 2),
        "expected Gästrum (g-strum, count 2), got {rooms:?}"
    );
    assert!(
        !rooms.iter().any(|r| r.id == "g-strum-1" || r.name == "Gästrum 1"),
        "disambiguated own_name must never create a bogus room: {rooms:?}"
    );

    // Live name@1 update on the room group Thing still wins immediately.
    let _ = app_update(
        &mut s,
        fact_event("/hue/rooms/g-strum", "name@1", json!({ "name": "Bäddrum" })),
    );
    assert_eq!(s.room_label_of("/hue/rooms/g-strum/lamp"), "Bäddrum");
}

#[test]
fn room_index_scales_across_large_hue_home_and_tracks_layout_changes() {
    let mut s = hub_state();
    s.things.clear();

    // 10 Hue rooms x (1 room group + 6 lights + 5 scenes) + 10 ungrouped devices = 130 things.
    let room_specs = [
        ("g-strum", "Gästrum"),
        ("k-k", "Kök"),
        ("vardagsrum", "Vardagsrum"),
        ("sovrum", "Sovrum"),
        ("badrum", "Badrum"),
        ("hall", "Hall"),
        ("kontor", "Kontor"),
        ("balkong", "Balkong"),
        ("tv-ttrum", "Tvättrum"),
        ("f-rr-d", "Förråd"),
    ];
    for (r_idx, (slug, label)) in room_specs.iter().enumerate() {
        let room_path = format!("/hue/rooms/{slug}");
        s.things.push(thing(&format!("r-{r_idx}"), &room_path, "/adapters/hue"));
        let _ = app_update(&mut s, fact_event(&room_path, "name@1", json!({ "name": label })));
        for l in 0..6 {
            let light_path = format!("{room_path}/spot-{l}");
            s.things.push(thing(&format!("l-{r_idx}-{l}"), &light_path, "/adapters/hue"));
            let _ = app_update(&mut s, fact_event(&light_path, "name@1", json!({ "name": "Spot" })));
        }
        for sc in 0..5 {
            let scene_path = format!("{room_path}/scenes/dimrad-{sc}");
            s.things.push(thing(&format!("sc-{r_idx}-{sc}"), &scene_path, "/adapters/hue"));
            let _ = app_update(&mut s, fact_event(&scene_path, "name@1", json!({ "name": "Dimrad" })));
        }
    }
    for u in 0..10 {
        let path = format!("/hue/scenes/legacy-{u}");
        s.things.push(thing(&format!("u-{u}"), &path, "/adapters/hue"));
        let _ = app_update(&mut s, fact_event(&path, "name@1", json!({ "name": "Kväll" })));
    }

    let rooms = s.room_list();
    assert_eq!(rooms.len(), 10);
    assert!(rooms.iter().any(|r| r.name == "Gästrum" && r.device_count == 12));
    assert!(rooms.iter().any(|r| r.name == "Kök" && r.device_count == 12));
    assert_eq!(s.no_room_count(), 10);

    // Query distinct_device_name for every rendered row (the hot path in view/home.rs).
    let index = s.rooms.layout.room_index.clone().unwrap();
    let groups = s.grouped_things();
    let mut rendered = 0usize;
    for (_, items) in &groups {
        for item in items {
            let distinct = s.distinct_device_name(&item.primary_path);
            assert!(!distinct.is_empty());
            rendered += 1;
        }
    }
    assert_eq!(rendered, 130);
    assert!(Arc::ptr_eq(&index, s.rooms.layout.room_index.as_ref().unwrap()));
    assert_eq!(s.device_name("/hue/rooms/g-strum/spot-0"), "Spot 1");
    assert_eq!(s.device_name("/hue/rooms/g-strum/spot-5"), "Spot 6");
    // Shared across rooms, so distinct_device_name includes the UTF-8 room prefix.
    assert_eq!(s.distinct_device_name("/hue/rooms/g-strum/spot-0"), "Gästrum Spot 1");

    app_update(&mut s, layout_event(json!({
        "device_names": {"/hue/rooms/g-strum/spot-0": "Läslampa"}
    })));
    assert_eq!(s.device_name("/hue/rooms/g-strum/spot-0"), "Läslampa");
    assert_eq!(s.distinct_device_name("/hue/rooms/g-strum/spot-0"), "Läslampa");
    assert_eq!(s.device_name("/hue/rooms/g-strum/spot-1"), "Spot 1");
}

#[test]
fn display_numbers_are_not_user_names_and_cloned_layouts_refresh_independently() {
    let mut s = hub_state();
    let group = "/hue/rooms/g-strum";
    let lamp = "/hue/rooms/g-strum/lamp";
    s.things.extend([thing("g", group, "/adapters/hue"), thing("l", lamp, "/adapters/hue")]);
    hub(&mut s, RoomOp::Devices, json!({"devices":[
        {"id":"g","path":group,"name":"Gästrum","own_name":"Gästrum","user_name":null,
         "room":"Gästrum","room_id":"g-strum","room_source":"suggested"},
        {"id":"l","path":lamp,"name":"Gästrum 1","own_name":"Gästrum","user_name":null,
         "room":"Gästrum","room_id":"g-strum","room_source":"suggested"}
    ]}));
    assert!(!s.device_renamed(lamp));
    assert_eq!(s.device_name(group), "Gästrum");
    assert_eq!(s.device_name(lamp), "Gästrum 1");
    let mut copy = hub_state();
    copy.things.clone_from(&s.things);
    copy.rooms = s.rooms.clone();
    app_update(&mut copy, layout_event(json!({"device_names":{(group):"Main lights"}})));
    assert_eq!(copy.device_name(group), "Main lights");
    assert_eq!(copy.room_label_of(lamp), "Gästrum");
    assert_eq!(copy.device_name(lamp), "Gästrum");
    app_update(&mut copy, fact_event(group, "name@1", json!({"name":"Kök"})));
    assert_eq!(copy.room_label_of(lamp), "Kök");
    hub(&mut copy, RoomOp::Devices, json!({"devices":[
        {"id":"g","path":group,"name":"Gästrum","own_name":"Gästrum","user_name":null,
         "room":"Gästrum","room_id":"g-strum","room_source":"suggested"}
    ]}));
    assert_eq!(copy.device_name(group), "Main lights");
    assert_eq!(copy.own_device_name(group), "Kök");
    assert_eq!(wrath_routines::rooms::room_of(copy.things.last().unwrap(), copy.layout()).as_deref(), Some("Kök"));
    assert_eq!(s.room_label_of(lamp), "Gästrum");
    assert_eq!(s.device_name(lamp), "Gästrum 1");
}

#[test]
fn a_group_fact_before_the_paths_reply_already_names_its_children() {
    let mut s = hub_state();
    let lamp = "/hue/rooms/kitchen/lamp";
    s.things.push(thing("l", lamp, "/adapters/hue"));
    app_update(&mut s, fact_event("/hue/rooms/kitchen", "name@1", json!({"name":"Kök"})));
    assert_eq!(s.room_label_of(lamp), "Kök");
    hub(&mut s, RoomOp::Paths, json!({"paths":[]}));
    assert!(s.room_list().is_empty());
    assert_eq!(s.home_things_count(), 0);
}

#[test]
fn reconnect_removes_absent_group_names_but_keeps_new_facts_before_paths() {
    let mut s = hub_state();
    let group = "/hue/rooms/kitchen";
    let lamp = "/hue/rooms/kitchen/lamp";
    s.things = vec![thing("l", lamp, "/adapters/hue")];
    on_connected(&mut s);
    let stale = s.rooms.requests[&RoomOp::Devices];
    apply_name_fact(&mut s, group, &json!({"name":"Kök"}));
    assert_eq!(s.room_label_of(lamp), "Kök");
    let listing = json!({"devices":[{"id":"l","path":lamp,"own_name":"Lamp",
        "room":"Kitchen","room_id":"kitchen","room_source":"suggested"}]});
    on_connected(&mut s);
    hub(&mut s, RoomOp::Devices, listing.clone());
    r(&mut s, RoomsMsg::Answer {
        op: RoomOp::Devices, serial: stale,
        result: Ok(json!({"devices":[{"id":"g","path":group,"own_name":"Kök","room_id":"k-k"}]})),
    });
    assert_eq!(s.room_label_of(lamp), "Kitchen");
    assert_eq!(wrath_routines::rooms::room_of(&s.things[0], s.layout()).as_deref(), Some("Kitchen"));
    on_connected(&mut s);
    apply_name_fact(&mut s, group, &json!({"name":"Gästrum"}));
    hub(&mut s, RoomOp::Devices, listing);
    assert_eq!(s.room_label_of(lamp), "Gästrum");
}

#[test]
fn late_device_replies_never_restore_old_layout_fields() {
    let path = "/shelly/porch-plug";
    let reply = json!({"device":{"path":path,"id":"d4","own_name":"Porch Plug",
        "name":"Lamp","room":"Kitchen","room_id":"kitchen","room_source":"assigned"}});
    for first in [true, false] {
        let mut s = loaded();
        let name = calls(&name_device(&mut s, path, Some("Lamp".into())))[0].0.clone();
        let moved = calls(&move_device(&mut s, path, Some("kitchen".into()), true))[0].0.clone();
        if first {
            hub(&mut s, name.clone(), reply.clone());
            hub(&mut s, moved.clone(), reply.clone());
        }
        app_update(&mut s, layout_event(json!({
            "rooms":[{"id":"hallway","name":"Hallway"}],
            "device_names":{(path):"New name"}, "device_rooms":{(path):"hallway"}
        })));
        if !first {
            hub(&mut s, moved, reply.clone());
            hub(&mut s, name, reply.clone());
        }
        assert_eq!(s.room_label_of(path), "Hallway");
        assert_eq!(s.device_name(path), "New name");
        // A newer edit must still apply even though a layout has been received.
        let name = calls(&name_device(&mut s, path, Some("Lamp".into())))[0].0.clone();
        hub(&mut s, name, reply.clone());
        assert_eq!(s.room_label_of(path), "Hallway");
        assert_eq!(s.device_name(path), "Lamp");
        let moved = calls(&move_device(&mut s, path, Some("kitchen".into()), true))[0].0.clone();
        let mut old_name = reply.clone();
        old_name["device"]["name"] = json!("Old name");
        hub(&mut s, moved, old_name);
        assert_eq!(s.device_name(path), "Lamp");
        assert_eq!(s.room_label_of(path), "Kitchen");
    }
}

#[test]
fn saving_and_removing_keep_their_original_target_until_answered() {
    let mut s = loaded();
    r(&mut s, RoomsMsg::StartRenameRoom("kitchen".into()));
    s.rooms.settings.edit = rune::TextEdit::new("Dining");
    r(&mut s, RoomsMsg::SubmitRenameRoom);
    r(&mut s, RoomsMsg::ArmRemove("den".into()));
    assert!(r(&mut s, RoomsMsg::ConfirmRemove).is_empty());
    assert!(r(&mut s, RoomsMsg::SubmitRenameRoom).is_empty());
    assert_eq!(s.rooms.settings.operation.editing(), Some("kitchen"));
    hub(&mut s, RoomOp::Rename("kitchen".into()), json!({}));
    r(&mut s, RoomsMsg::ArmRemove("kitchen".into()));
    r(&mut s, RoomsMsg::ConfirmRemove);
    r(&mut s, RoomsMsg::ArmRemove("den".into()));
    r(&mut s, RoomsMsg::CancelRemove);
    assert!(r(&mut s, RoomsMsg::ConfirmRemove).is_empty());
    assert_eq!(s.rooms.settings.operation.remove_target(), Some("kitchen"));
}

#[test]
fn a_room_picker_cannot_create_twice_or_close_a_newer_picker() {
    const KETTLE: &str = "/home/kitchen/kettle";
    let mut s = loaded();
    r(&mut s, RoomsMsg::TogglePicker(KETTLE.into()));
    s.rooms.new_room = rune::TextEdit::new("Attic");
    assert!(r(&mut s, RoomsMsg::SubmitNewRoom).is_empty());
    r(&mut s, RoomsMsg::StartNewRoom);
    s.rooms.new_room = rune::TextEdit::new("Attic");
    assert!(!r(&mut s, RoomsMsg::SubmitNewRoom).is_empty());
    assert!(r(&mut s, RoomsMsg::SubmitNewRoom).is_empty());
    r(&mut s, RoomsMsg::TogglePicker("/shelly/porch-plug".into()));
    hub(&mut s, RoomOp::Create { name: "Attic".into(), then_move: Some(KETTLE.into()) },
        json!({"room":{"name":"Attic","id":"attic"}}));
    assert_eq!(s.rooms.picker.unwrap().path, "/shelly/porch-plug");
}

#[test]
fn a_late_device_rename_cannot_close_another_devices_editor() {
    let mut s = loaded();
    let path = "/home/kitchen/kettle";
    r(&mut s, RoomsMsg::StartRenameDevice(path.into()));
    s.rooms.rename_text = rune::TextEdit::new("Tea");
    assert!(!r(&mut s, RoomsMsg::SubmitRenameDevice).is_empty());
    assert!(r(&mut s, RoomsMsg::SubmitRenameDevice).is_empty());
    r(&mut s, RoomsMsg::StartRenameDevice("/shelly/porch-plug".into()));
    hub(&mut s, RoomOp::Name(path.into()), json!({}));
    assert_eq!(s.rooms.rename.unwrap().path, "/shelly/porch-plug");
}
