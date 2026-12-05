//! A device whose name already starts with its room is named once: "Porch light" in the room
//! Porch reads "Porch light", never "Porch Porch light", wherever a routine names it.

use std::collections::BTreeMap;

use totem_routines::build::thing_label_in;
use totem_routines::names::thing_label_for_path;
use totem_routines::reader::parse_in_home;
use totem_routines::rooms::{HomeLayout, LayoutRoom};
use totem_routines::{ThingId, ThingRecord};

fn thing(path: &str) -> ThingRecord {
    ThingRecord {
        thing_id: ThingId { id: format!("id-{path}"), generation: 1 },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: vec!["switch@1".into()],
        schemas_accepted: vec!["switch@1".into()],
        owner: Some("/adapters/helpers".into()),
        created_at: String::new(),
        mount_timestamps: BTreeMap::new(),
    }
}

fn porch() -> HomeLayout {
    let mut layout = HomeLayout {
        rooms: vec![
            LayoutRoom { id: "porch".into(), name: "Porch".into() },
            LayoutRoom { id: "hall".into(), name: "Hall".into() },
        ],
        ..HomeLayout::default()
    };
    for (path, room, name) in [
        ("/helpers/porch-light", "porch", "Porch light"),
        ("/helpers/lamp", "hall", "Lamp"),
        ("/helpers/porchlight", "porch", "Porchlight"),
    ] {
        layout.device_rooms.insert(path.into(), Some(room.into()));
        layout.device_names.insert(path.into(), name.into());
    }
    layout
}

#[test]
fn a_name_that_starts_with_its_room_is_not_given_the_room_again() {
    let layout = porch();
    assert_eq!(thing_label_in(&thing("/helpers/porch-light"), &layout), "Porch light");
    assert_eq!(thing_label_in(&thing("/helpers/lamp"), &layout), "Hall Lamp");
    // Only a whole word counts.
    assert_eq!(thing_label_in(&thing("/helpers/porchlight"), &layout), "Porch Porchlight");
    assert_eq!(thing_label_for_path("/rooms/porch/porch-light"), "Porch Light");

    let things = vec![thing("/helpers/porch-light"), thing("/helpers/lamp")];
    let outcome = parse_in_home("When the porch light turns on, turn on the lamp", &things, &[], &layout);
    assert!(outcome.unresolved.is_empty(), "{:?}", outcome.unresolved);
}
