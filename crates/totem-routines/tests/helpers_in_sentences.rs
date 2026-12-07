//! Numbers, choices, counters and timers that live in the hub can be named in a routine
//! sentence: what the routines engine can run is read, and what it can't is refused in one
//! sentence.

use std::collections::BTreeMap;

use serde_json::json;
use totem_routines::build::overlay_parsed_routine;
use totem_routines::model::DeviceChange;
use totem_routines::reader::{ParseOutcome, ParsedTrigger, parse_in_home};
use totem_routines::rooms::HomeLayout;
use totem_routines::spec::RoutineSpec;
use totem_routines::{HomeSnapshot, ThingId, ThingRecord};

fn thing(path: &str, emitted: &[&str], accepted: &[&str]) -> ThingRecord {
    ThingRecord {
        thing_id: ThingId { id: format!("id-{path}"), generation: 1 },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: emitted.iter().map(|s| (*s).to_owned()).collect(),
        schemas_accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
        owner: Some("/adapters/helpers".into()),
        created_at: String::new(),
        mount_timestamps: BTreeMap::new(),
    }
}

fn home() -> HomeSnapshot {
    let things = vec![
        thing("/astronomy/sun", &["sun@1", "sun.transition@1"], &[]),
        thing("/helpers/kettle", &["helper.boolean@1", "switch@1"], &["helper.boolean@1", "switch@1"]),
        thing("/helpers/volume", &["helper.number@1"], &["helper.number.request@1"]),
        thing("/helpers/house-mode", &["helper.select@1"], &["helper.select.request@1"]),
        thing("/helpers/visits", &["helper.counter@1"], &["helper.counter.request@1"]),
        thing("/helpers/tea-timer", &["helper.timer@1", "timer.finished@1"], &["helper.timer.request@1"]),
    ];
    let mut layout = HomeLayout::default();
    for (path, name) in [
        ("/helpers/kettle", "Kettle"),
        ("/helpers/volume", "Volume"),
        ("/helpers/house-mode", "House mode"),
        ("/helpers/visits", "Visits"),
        ("/helpers/tea-timer", "Tea timer"),
    ] {
        layout.device_names.insert(path.into(), name.into());
    }
    HomeSnapshot { things, scene_ids: Vec::new(), layout }
}

fn read(sentence: &str) -> ParseOutcome {
    let home = home();
    parse_in_home(sentence, &home.things, &[], &home.layout)
}

/// The routine the hub would run for `sentence`.
fn compiled(sentence: &str) -> serde_json::Value {
    let out = read(sentence);
    assert!(out.unresolved.is_empty(), "{sentence}: {:?}", out.unresolved);
    let spec = overlay_parsed_routine(&RoutineSpec::default(), &out.routine);
    totem_routines::wire::compile(&home(), &spec, "draft", true).unwrap_or_else(|e| panic!("{sentence}: {e}"))
}

#[test]
fn a_counter_or_a_number_can_start_a_routine() {
    let out = read("When Visits reaches 5, turn on Kettle");
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    assert!(matches!(
        out.routine.trigger,
        Some(ParsedTrigger::DeviceChange { change: DeviceChange::CountReaches(5), .. })
    ), "{:?}", out.routine.trigger);
    let wire = compiled("When Visits reaches 5, turn on Kettle");
    assert_eq!(wire["trigger_route"]["filter"]["schema"]["value"], "helper.counter@1");

    let out = read("When Volume goes above 50%, turn on Kettle");
    assert!(out.unresolved.is_empty(), "{:?}", out.unresolved);
    assert!(matches!(
        out.routine.trigger,
        Some(ParsedTrigger::DeviceChange { change: DeviceChange::ValueAbove { counter: false, threshold: 50 }, .. })
    ), "{:?}", out.routine.trigger);
    compiled("When Volume goes below 10, turn on Kettle");
    compiled("When Visits goes above 3, turn on Kettle");
}

#[test]
fn numbers_choices_counters_and_timers_can_be_set() {
    let cases = [
        ("At sunset, set Volume to 30", "/helpers/volume", "helper.number.request@1", json!({ "action": "set", "value": 30.0 })),
        ("At sunset, set Volume to 30%", "/helpers/volume", "helper.number.request@1", json!({ "action": "set", "value": 30.0 })),
        ("At sunset, set the House mode to away", "/helpers/house-mode", "helper.select.request@1", json!({ "action": "select", "option": "away" })),
        ("At sunset, start the Tea timer", "/helpers/tea-timer", "helper.timer.request@1", json!({ "action": "start" })),
        ("At sunset, cancel Tea timer", "/helpers/tea-timer", "helper.timer.request@1", json!({ "action": "cancel" })),
        ("At sunset, count Visits up", "/helpers/visits", "helper.counter.request@1", json!({ "action": "increment" })),
        ("At sunset, reset Visits", "/helpers/visits", "helper.counter.request@1", json!({ "action": "reset" })),
    ];
    for (sentence, path, schema, payload) in cases {
        let wire = compiled(sentence);
        let action = &wire["emit_actions"][0];
        assert_eq!(action["target_path"], path, "{sentence}: {wire}");
        assert_eq!(action["schema"]["value"].as_str().or(action["schema"].as_str()), Some(schema), "{sentence}: {wire}");
        assert_eq!(action["payload_override"], payload, "{sentence}: {wire}");
    }
}

#[test]
fn a_number_or_a_choice_can_be_a_condition() {
    let wire = compiled("At sunset, turn on Kettle only if Volume is above 40");
    let condition = &wire["conditions"][0];
    assert_eq!(condition["schema"], "helper.number@1", "{wire}");
    assert_eq!(condition["predicate"], json!({ "op": "greater_than", "pointer": "value", "threshold": 40.0 }));
    let wire = compiled("At sunset, turn on Kettle only if House mode is away");
    let condition = &wire["conditions"][0];
    assert_eq!(condition["schema"], "helper.select@1", "{wire}");
    assert_eq!(condition["predicate"], json!({ "op": "field_equals", "pointer": "option", "value": "away" }));
    compiled("At sunset, turn on Kettle only if Visits is below 3");
}

#[test]
fn what_the_engine_cannot_start_a_routine_with_is_refused_in_one_sentence() {
    for (sentence, words) in [
        ("When Tea timer finishes, turn on Kettle", "Tea timer finishes"),
        ("When House mode changes to away, turn on Kettle", "House mode changes"),
    ] {
        let out = read(sentence);
        assert!(out.routine.trigger.is_none(), "{sentence}: {:?}", out.routine.trigger);
        assert_eq!(out.unresolved.len(), 1, "{sentence}: {:?}", out.unresolved);
        assert!(out.unresolved[0].contains(words), "{sentence}: {:?}", out.unresolved);
        assert!(!out.unresolved[0].contains("Which device"), "{sentence}: {:?}", out.unresolved);
        // The suggestion is said whole, never cut off mid-word.
        assert!(out.unresolved[0].ends_with('.'), "{sentence}: {:?}", out.unresolved);
        assert!(!out.unresolved[0].contains('\u{2026}'), "{sentence}: {:?}", out.unresolved);
    }
}

#[test]
fn such_a_routine_reads_back_the_way_it_was_said() {
    let wire = compiled("When Visits reaches 5, turn on Kettle only if House mode is away");
    let spec = totem_routines::wire::read(&wire).expect("read back");
    assert_eq!(spec.subject.as_ref().map(|s| s.change), Some(DeviceChange::CountReaches(5)));
    let wire = compiled("When Volume goes below 10, turn on Kettle only if Volume is above 2");
    let spec = totem_routines::wire::read(&wire).expect("read back");
    assert_eq!(
        spec.subject.as_ref().map(|s| s.change),
        Some(DeviceChange::ValueBelow { counter: false, threshold: 10 })
    );
    assert_eq!(spec.conditions.len(), 1, "{:?}", spec.conditions);
    let wire = compiled("At sunset, set Volume to 30");
    let spec = totem_routines::wire::read(&wire).expect("read back");
    assert_eq!(spec.actions()[0].summary_in(totem_routines::format::TempUnit::Celsius), "Set Volume to 30");
}
