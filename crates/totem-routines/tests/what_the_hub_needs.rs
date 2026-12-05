//! A routine that needs something the hub doesn't have is refused when it is saved, with what
//! to add: it would otherwise be saved, listed as on, and never run.

use serde_json::json;
use totem_routines::rooms::HomeLayout;
use totem_routines::spec::{RoutineCondition, RoutineSpec, TriggerKind};
use totem_routines::wire::compile;
use totem_routines::{HomeSnapshot, ThingRecord};

fn thing(path: &str, emitted: &[&str], accepted: &[&str]) -> ThingRecord {
    serde_json::from_value(json!({
        "thing_id": { "id": path, "generation": 1 },
        "primary_path": path,
        "schemas_emitted": emitted,
        "schemas_accepted": accepted,
    }))
    .expect("a thing")
}

fn home(with_sun: bool) -> HomeSnapshot {
    let mut things = vec![
        thing("/helpers/porch-light", &["switch@1"], &["switch@1"]),
        thing("/home/garage/door", &["cover@1"], &["cover@1"]),
    ];
    if with_sun {
        things.push(thing("/astronomy/sun", &["sun@1", "sun.transition@1"], &[]));
    }
    HomeSnapshot { things, scene_ids: Vec::new(), layout: HomeLayout::default() }
}

fn porch_light_at(trigger_kind: TriggerKind) -> RoutineSpec {
    RoutineSpec {
        trigger_kind,
        time_hour: 7,
        time_minute: 0,
        target: "Porch Light".to_owned(),
        target_path: Some("/helpers/porch-light".to_owned()),
        turn_on: true,
        brightness_pct: 100,
        ..RoutineSpec::default()
    }
}

#[test]
fn sunrise_and_sunset_routines_need_the_sunrise_and_sunset_integration() {
    for kind in [TriggerKind::Sunset, TriggerKind::Sunrise] {
        let spec = porch_light_at(kind);
        let reason = compile(&home(false), &spec, "draft", true).expect_err("refused without the sun");
        assert!(reason.starts_with("Add the Sunrise and sunset integration first"), "{reason}");
        assert!(compile(&home(true), &spec, "draft", true).is_ok());
    }
}

#[test]
fn a_dark_or_daytime_condition_needs_the_sunrise_and_sunset_integration() {
    for condition in [RoutineCondition::AfterSunset, RoutineCondition::Daytime] {
        let mut spec = porch_light_at(TriggerKind::TimeOfDay);
        spec.conditions.push(condition);
        let reason = compile(&home(false), &spec, "draft", true).expect_err("refused without the sun");
        assert!(reason.contains("Sunrise and sunset"), "{reason}");
        assert!(compile(&home(true), &spec, "draft", true).is_ok());
    }
}

#[test]
fn a_condition_on_a_device_that_cannot_report_that_state_is_refused() {
    let mut spec = porch_light_at(TriggerKind::TimeOfDay);
    // A garage door that reports its position, asked whether it is on.
    spec.conditions.push(RoutineCondition::DeviceState {
        target: "/home/garage/door".to_owned(),
        schema: "switch@1".to_owned(),
        field: "on".to_owned(),
        value: json!(true),
    });
    let reason = compile(&home(true), &spec, "draft", true).expect_err("refused");
    assert_eq!(reason, "Door can't tell the hub whether it's on or off. Choose a device that can.");
}

#[test]
fn a_condition_on_a_device_that_is_gone_is_refused() {
    let mut spec = porch_light_at(TriggerKind::TimeOfDay);
    spec.conditions.push(RoutineCondition::DeviceState {
        target: "/helpers/guest-mode".to_owned(),
        schema: "switch@1".to_owned(),
        field: "on".to_owned(),
        value: json!(true),
    });
    let reason = compile(&home(true), &spec, "draft", true).expect_err("refused");
    assert!(reason.contains("isn't on your hub any more"), "{reason}");
}
