//! Routines name rooms the way the rest of the home does: a sentence finds the sensor the person
//! moved into a room and the switch they renamed, the routine the hub runs watches that sensor,
//! and reading it back names the same room. An integration's name is never a room.

use std::collections::BTreeMap;

use totem_routines::build::overlay_parsed_routine;
use totem_routines::reader::{ParsedTrigger, parse_in_home, parse_with_scenes};
use totem_routines::rooms::{HomeLayout, LayoutRoom};
use totem_routines::spec::RoutineSpec;
use totem_routines::wire::{compile, read_in_home};
use totem_routines::{HomeSnapshot, ThingId, ThingRecord};

fn thing(path: &str, owner: &str, emitted: &[&str], accepted: &[&str]) -> ThingRecord {
    ThingRecord {
        thing_id: ThingId {
            id: format!("id-{path}"),
            generation: 1,
        },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: emitted.iter().map(|s| (*s).to_owned()).collect(),
        schemas_accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
        owner: Some(owner.to_owned()),
        created_at: String::new(),
        mount_timestamps: BTreeMap::new(),
    }
}

fn home(layout: HomeLayout) -> HomeSnapshot {
    HomeSnapshot {
        things: vec![
            thing("/zigbee/hall-motion", "/adapters/zigbee", &["motion@1"], &[]),
            thing("/helpers/guest-mode", "/adapters/helpers", &["switch@1"], &["switch@1"]),
        ],
        scene_ids: Vec::new(),
        layout,
    }
}

fn study_layout() -> HomeLayout {
    let mut layout = HomeLayout {
        rooms: vec![LayoutRoom {
            id: "office".into(),
            name: "Study".into(),
        }],
        ..HomeLayout::default()
    };
    layout
        .device_rooms
        .insert("/zigbee/hall-motion".into(), Some("office".into()));
    layout
        .device_names
        .insert("/helpers/guest-mode".into(), "Visitors".into());
    layout
}

#[test]
fn motion_in_a_room_the_person_made_runs_on_the_sensor_they_moved_there() {
    let home = home(study_layout());
    let outcome = parse_in_home(
        "When motion is detected in the study, turn on visitors",
        &home.things,
        &[],
        &home.layout,
    );
    assert!(outcome.unresolved.is_empty(), "{:?}", outcome.unresolved);
    assert!(
        matches!(&outcome.routine.trigger, Some(ParsedTrigger::Motion { room }) if room == "Study"),
        "{:?}",
        outcome.routine.trigger
    );
    assert_eq!(
        outcome.routine.actions[0].target_path.as_deref(),
        Some("/helpers/guest-mode")
    );

    let spec = overlay_parsed_routine(&RoutineSpec::default(), &outcome.routine);
    let wire = compile(&home, &spec, "study-motion", true).expect("compiles");
    assert_eq!(
        wire["trigger_route"]["filter"]["target"]["value"],
        "/zigbee/hall-motion"
    );
    let back = read_in_home(&wire, &home).expect("reads back");
    assert_eq!(back.room, "Study");
    // The action names the switch the way the person named it.
    assert_eq!(back.actions()[0].target, "Visitors");
}

#[test]
fn a_saved_routine_names_its_devices_by_the_room_they_are_in_not_their_path() {
    let mut home = home(HomeLayout::default());
    home.things.push(thing("/home/kitchen/pendants", "/adapters/insteon", &["switch@1"], &["switch@1"]));
    let outcome = parse_in_home("At 10 PM turn off the kitchen pendants", &home.things, &[], &home.layout);
    assert!(outcome.unresolved.is_empty(), "{:?}", outcome.unresolved);
    let spec = overlay_parsed_routine(&RoutineSpec::default(), &outcome.routine);
    let wire = compile(&home, &spec, "pendants", true).expect("compiles");
    assert_eq!(read_in_home(&wire, &home).expect("reads").actions()[0].target, "Kitchen Pendants");

    // Moved to the den: the routine says so, though its path still says kitchen.
    home.layout.rooms.push(LayoutRoom { id: "den".into(), name: "Den".into() });
    home.layout
        .device_rooms
        .insert("/home/kitchen/pendants".into(), Some("den".into()));
    let moved = read_in_home(&wire, &home).expect("reads");
    assert_eq!(moved.actions()[0].target, "Den Pendants");
    let again = compile(&home, &moved, "pendants", true).expect("saves again");
    assert_eq!(again["emit_actions"], wire["emit_actions"]);
}

#[test]
fn an_integrations_name_is_never_a_room_in_a_sentence() {
    let home = home(HomeLayout::default());
    let outcome = parse_with_scenes("When motion is detected in zigbee, turn on guest mode", &home.things, &[]);
    assert!(
        !matches!(&outcome.routine.trigger, Some(ParsedTrigger::Motion { room }) if room.eq_ignore_ascii_case("zigbee")),
        "{:?}",
        outcome.routine.trigger
    );
    // A device in no room is still found by its name.
    assert_eq!(
        outcome.routine.actions.first().and_then(|a| a.target_path.as_deref()),
        Some("/helpers/guest-mode")
    );
}

#[test]
fn a_routine_follows_its_room_through_a_rename_and_keeps_its_sensor_once_the_room_is_removed() {
    let mut home = home(study_layout());
    let outcome = parse_in_home(
        "When motion is detected in the study, turn on visitors",
        &home.things,
        &[],
        &home.layout,
    );
    let spec = overlay_parsed_routine(&RoutineSpec::default(), &outcome.routine);
    let wire = compile(&home, &spec, "study-motion", true).expect("compiles");

    // Renamed: the saved routine still watches the same sensor and reads back the new name.
    home.layout.rooms[0].name = "Library".into();
    let renamed = read_in_home(&wire, &home).expect("reads back");
    assert_eq!(renamed.room, "Library");
    assert_eq!(renamed.trigger_summary(), "Motion in Library");
    let again = compile(&home, &renamed, "study-motion", true).expect("saves again");
    assert_eq!(again["trigger_route"], wire["trigger_route"]);

    // Removed: the sensor is in no room, so the routine names the sensor, and saving it again
    // keeps watching that sensor rather than failing.
    home.layout.rooms.clear();
    home.layout
        .device_rooms
        .insert("/zigbee/hall-motion".into(), None);
    let removed = read_in_home(&wire, &home).expect("reads back");
    assert_eq!(removed.room, "Hall Motion");
    assert_eq!(removed.trigger_summary(), "Motion in Hall Motion");
    let again = compile(&home, &removed, "study-motion", true).expect("saves again");
    assert_eq!(again["trigger_route"], wire["trigger_route"]);
}
#[test]
fn non_ascii_hue_room_name_displays_verbatim_in_routines_not_as_slug_words() {
    let mut layout = HomeLayout::default();
    layout
        .device_names
        .insert("/hue/rooms/g-strum".into(), "Gästrum".into());
    layout
        .device_names
        .insert("/hue/rooms/g-strum/taklampa".into(), "Taklampa".into());
    let home = HomeSnapshot {
        things: vec![
            thing(
                "/hue/rooms/g-strum",
                "/adapters/hue",
                &["switch@1", "brightness@1", "name@1"],
                &["switch@1", "brightness@1"],
            ),
            thing(
                "/hue/rooms/g-strum/taklampa",
                "/adapters/hue",
                &["switch@1", "brightness@1", "name@1"],
                &["switch@1", "brightness@1"],
            ),
            thing(
                "/hue/rooms/g-strum/sensor",
                "/adapters/hue",
                &["motion@1"],
                &[],
            ),
        ],
        scene_ids: Vec::new(),
        layout,
    };

    let outcome = parse_in_home(
        "When motion is detected in Gästrum, turn on Gästrum Taklampa",
        &home.things,
        &[],
        &home.layout,
    );
    assert!(outcome.unresolved.is_empty(), "{:?}", outcome.unresolved);
    assert!(
        matches!(&outcome.routine.trigger, Some(ParsedTrigger::Motion { room }) if room == "Gästrum"),
        "expected Gästrum trigger room, got {:?}",
        outcome.routine.trigger
    );
    assert_eq!(
        outcome.routine.actions[0].target_path.as_deref(),
        Some("/hue/rooms/g-strum/taklampa")
    );

    let spec = overlay_parsed_routine(&RoutineSpec::default(), &outcome.routine);
    let wire = compile(&home, &spec, "gastrum-motion", true).expect("compiles");
    assert_eq!(
        wire["trigger_route"]["filter"]["target"]["value"],
        "/hue/rooms/g-strum/sensor"
    );
    let back = read_in_home(&wire, &home).expect("reads back");
    assert_eq!(back.room, "Gästrum");
    assert_eq!(back.actions()[0].target, "Gästrum Taklampa");
    assert_eq!(
        totem_routines::build::thing_label_in(&home.things[1], &home.layout),
        "Gästrum Taklampa"
    );
}
