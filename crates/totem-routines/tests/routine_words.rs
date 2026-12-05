//! How a routine reads back to a person: its preview sentence and its name.

use totem_routines::routine_name::{routine_id, stored_name};
use totem_routines::spec::{RoutineCondition, RoutineSpec, TriggerKind};

fn porch_light_at_sunset() -> RoutineSpec {
    RoutineSpec {
        trigger_kind: TriggerKind::Sunset,
        target: "Porch Light".to_owned(),
        target_path: Some("/helpers/porch-light".to_owned()),
        turn_on: true,
        brightness_pct: 100,
        ..RoutineSpec::default()
    }
}

#[test]
fn the_preview_reads_as_one_sentence_with_or_without_conditions() {
    let mut spec = porch_light_at_sunset();
    assert_eq!(spec.preview_sentence(), "At sunset, turn on Porch Light.");
    spec.conditions.push(RoutineCondition::Daytime);
    assert_eq!(spec.preview_sentence(), "At sunset, only if it's daytime, turn on Porch Light.");
    spec.then_more.push(totem_routines::spec::RoutineAction::wait(300));
    assert_eq!(
        spec.preview_sentence(),
        "At sunset, only if it's daytime, turn on Porch Light, then wait 5 min."
    );
}

#[test]
fn a_name_is_kept_as_typed_with_the_number_only_when_another_routine_has_it() {
    let id = routine_id("Anna's lamp", &[]);
    assert_eq!(stored_name("Anna's lamp", &id), "Anna's lamp");
    let second = routine_id("Anna's lamp", &[id.as_str()]);
    assert_eq!(stored_name("Anna's lamp", &second), "Anna's lamp 2");
    assert_eq!(stored_name("  TV off at 10 PM ", &routine_id("TV off at 10 PM", &[])), "TV off at 10 PM");
}
