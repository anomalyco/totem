//! The app and `totem routines add` refuse the same sentences with the same reason when the hub
//! lacks what a routine needs. The sentences, homes and reasons are in `tests/hub_needs.json`,
//! which the command line's own test reads too.

use rune::TextEdit;
use serde_json::{Value, json};

use crate::protocol::{FLOW_UPSERT_REQUEST_SCHEMA, ThingRecord};
use crate::state::{ConnectionStatus, Effect, Msg, State, update};

const SHARED: &str = include_str!("../tests/hub_needs.json");

fn shared() -> Value {
    serde_json::from_str(SHARED).expect("tests/hub_needs.json is JSON")
}

fn things(home: &Value) -> Vec<ThingRecord> {
    home.as_array()
        .expect("a home is a list of devices")
        .iter()
        .map(|device| {
            serde_json::from_value(json!({
                "thing_id": { "id": device["path"], "generation": 1 },
                "primary_path": device["path"],
                "schemas_emitted": device["emits"],
                "schemas_accepted": device["accepts"],
            }))
            .expect("a device")
        })
        .collect()
}

/// The app connected to a hub that lists exactly `things`.
fn connected_to(things: Vec<ThingRecord>) -> State {
    let mut state = State {
        connection: ConnectionStatus::Connected {
            bus_id: "bus-1".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        },
        preview_mode: false,
        things,
        flows: Vec::new(),
        ..State::default()
    };
    state.refresh_room_index();
    state
}

/// What the app does with `sentence`: `None` when it sends the routine to the hub, otherwise
/// the one sentence it shows instead.
fn app_says(things: Vec<ThingRecord>, sentence: &str) -> Option<String> {
    let mut s = connected_to(things);
    let _ = update(&mut s, Msg::OpenNewRoutine);
    s.routine_builder.prompt = TextEdit::new(sentence);
    let _ = update(&mut s, Msg::SubmitRoutinePrompt);
    let proposal = s.routine_proposal.clone().expect("a proposal");
    assert!(proposal.questions.is_empty(), "{sentence}: {:?}", proposal.questions);
    assert!(proposal.unresolved.is_empty(), "{sentence}: {:?}", proposal.unresolved);
    // The proposal says why before anything is applied, in the same words Save would.
    let shown_early = crate::routine_edit::hub_lacks(&s, &proposal);
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let effects = update(&mut s, Msg::SaveRoutine);
    match effects.as_slice() {
        [Effect::SendManagementRequest { body }] if body.schema == FLOW_UPSERT_REQUEST_SCHEMA => {
            assert_eq!(shown_early, None, "{sentence}: the proposal warned of a routine that saves");
            None
        }
        [] => {
            assert!(s.flows.is_empty(), "{sentence}: a refused routine left a row behind");
            assert_eq!(shown_early, s.routines_status, "{sentence}: the proposal and Save disagree");
            s.routines_status.clone()
        }
        other => panic!("{sentence}: unexpected effects {other:?}"),
    }
}

#[test]
fn the_app_refuses_what_the_hub_lacks_with_the_command_lines_words() {
    let shared = shared();
    let mut wrong = Vec::new();
    for case in shared["sentences"].as_array().expect("sentences") {
        let sentence = case["sentence"].as_str().expect("a sentence");
        let home = &shared["homes"][case["home"].as_str().expect("a home")];
        let want = case["refused"].as_str().map(str::to_owned);
        let got = app_says(things(home), sentence);
        if got != want {
            wrong.push(format!("{sentence}\n  want {want:?}\n  got  {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_demo_home_is_made_up_so_it_never_refuses_for_a_missing_integration() {
    let mut s = State::default();
    assert!(s.preview_mode);
    let _ = update(&mut s, Msg::OpenNewRoutine);
    s.routine_builder.prompt = TextEdit::new("At sunset, turn on the porch light");
    let _ = update(&mut s, Msg::SubmitRoutinePrompt);
    let proposal = s.routine_proposal.clone().expect("a proposal");
    assert_eq!(crate::routine_edit::hub_lacks(&s, &proposal), None);
}

#[test]
fn a_new_routine_on_a_hub_without_the_sun_starts_at_a_time_of_day() {
    let shared = shared();
    let new_routine = |home: &str| {
        let mut s = connected_to(things(&shared["homes"][home]));
        let _ = update(&mut s, Msg::OpenNewRoutine);
        let reason = crate::state::routine_save_spec(&s, &s.routine_builder.spec, "draft", true).err();
        (s.routine_builder.spec.trigger_kind, reason)
    };
    let (kind, reason) = new_routine("no_sun");
    assert_eq!(kind, crate::state::TriggerKind::TimeOfDay, "not a sunset the hub can't tell");
    assert!(reason.as_deref().is_none_or(|r| !r.contains("Sunrise and sunset")), "{reason:?}");
    assert_eq!(new_routine("with_sun").0, crate::state::TriggerKind::Sunset);
}
