//! Sentences read against the demo home's devices, listed as the demo hub lists them.

use std::collections::BTreeMap;

use totem_routines::reader::parse_in_home;
use totem_routines::rooms::{HomeLayout, LayoutRoom};
use totem_routines::thing::{ThingId, ThingRecord};

fn thing(n: u64, path: &str, accepted: &[&str]) -> ThingRecord {
    ThingRecord {
        thing_id: ThingId { id: format!("01a2492f-7836-77a2-8074-{n:012}"), generation: 1 },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: accepted.iter().filter(|s| !s.contains(".request")).map(|s| (*s).to_owned()).collect(),
        schemas_accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
        owner: Some("/adapters/simulated-home".to_owned()),
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        mount_timestamps: BTreeMap::new(),
    }
}

/// The demo home as `totem routines add` reads it from the demo hub.
fn demo() -> (Vec<ThingRecord>, HomeLayout) {
    let things = vec![
        thing(1, "/simulated/rooms/living-room/ceiling-lamp", &["switch.request@1", "brightness.request@1", "switch@1", "brightness@1"]),
        thing(2, "/simulated/rooms/living-room/thermostat", &["thermostat.request@1", "thermostat@1"]),
    ];
    let mut layout = HomeLayout {
        rooms: vec![LayoutRoom { id: "living-room".to_owned(), name: "Living Room".to_owned() }],
        ..HomeLayout::default()
    };
    for t in &things {
        layout.device_rooms.insert(t.primary_path.clone(), Some("living-room".to_owned()));
    }
    (things, layout)
}

#[test]
fn the_demo_homes_devices_are_found_by_name() {
    let (things, layout) = demo();
    let out = parse_in_home("At 11pm, turn on the ceiling lamp", &things, &[], &layout);
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
}

/// The one action `sentence` reads to, as `(schema, payload)`.
fn request_of(sentence: &str, things: &[ThingRecord], layout: &HomeLayout) -> (String, serde_json::Value) {
    let out = parse_in_home(sentence, things, &[], layout);
    assert!(out.unresolved.is_empty(), "{sentence}: {:?}", out.unresolved);
    let actions = &out.routine.actions;
    assert_eq!(actions.len(), 1, "{sentence}: {actions:?}");
    let request = actions[0].request.clone().unwrap_or_else(|| panic!("{sentence}: {actions:?}"));
    assert_eq!(actions[0].target_path.as_deref(), Some("/simulated/rooms/living-room/thermostat"), "{sentence}");
    (request.schema, request.payload)
}

/// A hub whose thermostat accepts only `thermostat@1`, like the HomeKit accessories integration.
fn plain_hub() -> (Vec<ThingRecord>, HomeLayout) {
    let things = vec![thing(3, "/simulated/rooms/living-room/thermostat", &["thermostat@1"])];
    (things, HomeLayout::default())
}

#[test]
fn a_thermostat_is_set_to_a_temperature_with_or_without_a_unit() {
    for (things, layout) in [demo(), plain_hub()] {
        for (sentence, celsius) in [
            ("At 11:20pm, set the thermostat to 22", 22.0),
            ("At 11:20pm, set the thermostat to 22 degrees", 22.0),
            ("At 11:20pm, set the thermostat to 21.5°", 21.5),
            ("At 11:20pm, set the thermostat to 22°C", 22.0),
            ("At 11:20pm, set the thermostat to 22 °C", 22.0),
            ("At 11:20pm, set the thermostat to 22 degrees celsius", 22.0),
            ("At 11:20pm, set the thermostat to 72°F", 22.2),
            ("At 11:20pm, set the thermostat to 72 degrees fahrenheit", 22.2),
            // No room is heated to 72 °C: a number only a Fahrenheit home says is Fahrenheit.
            ("At 11:20pm, set the thermostat to 72", 22.2),
        ] {
            let (schema, payload) = request_of(sentence, &things, &layout);
            assert_eq!(schema, "thermostat@1", "{sentence}");
            assert_eq!(payload, serde_json::json!({ "target_celsius": celsius }), "{sentence}");
        }
    }
}

#[test]
fn a_thermostat_is_set_to_a_mode_and_its_heating_turned_off() {
    for (things, layout) in [demo(), plain_hub()] {
        for (sentence, mode) in [
            ("At 11pm, set the thermostat to heat", "heat"),
            ("At 11pm, set the thermostat to cool", "cool"),
            ("At 11pm, set the thermostat to auto", "auto"),
            ("At 11pm, set the thermostat to off", "off"),
            ("At 11pm, turn off the thermostat", "off"),
            ("At 11pm, turn the thermostat off", "off"),
            ("At 11pm, turn the heating off", "off"),
            ("At 11pm, turn off the heating", "off"),
        ] {
            let (_, payload) = request_of(sentence, &things, &layout);
            assert_eq!(payload, serde_json::json!({ "mode": mode }), "{sentence}");
        }
    }
}

#[test]
fn a_temperature_no_thermostat_takes_is_asked_about() {
    let (things, layout) = demo();
    let out = parse_in_home("At 11pm, set the thermostat to 400", &things, &[], &layout);
    assert_eq!(out.unresolved.len(), 1, "{:?}", out.unresolved);
    assert!(out.unresolved[0].contains("400"), "{:?}", out.unresolved);
}
