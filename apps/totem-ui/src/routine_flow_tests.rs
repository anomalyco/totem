//! End-to-end tests of the routine and scene screens through the same messages a press sends:
//! what the sentence reader refuses, how its questions are answered, what is saved, and what
//! the hub's answers do to the list.

use rune::TextEdit;
use serde_json::{Value, json};

use crate::devices::format::TempUnit;
use crate::protocol::{
    Causality, Event, EventKind, FLOW_MANAGEMENT_PATH, FLOW_UPSERT_REQUEST_SCHEMA,
    FLOW_UPSERT_RESPONSE_SCHEMA, Origin, Provenance, ThingId,
};
use crate::routine_edit::RoutineMsg;
use crate::routine_model::{DeviceChange, TriggerSubject};
use crate::state::{
    ActionKind, ConnectionStatus, Effect, Msg, RoutineAction, RoutineCondition, SceneSummary,
    State, TriggerKind, update,
};

fn connected() -> State {
    State {
        connection: ConnectionStatus::Connected {
            bus_id: "bus-1".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        },
        preview_mode: false,
        ..State::default()
    }
}

fn hub_answer(schema: &str, payload: Value) -> Msg {
    Msg::EventReceived(Box::new(Event {
        id: "0196a1ee-0000-7000-8000-0000000000e1".to_owned(),
        thing_id: ThingId {
            id: "0196a100-0000-7000-8000-0000000000f1".to_owned(),
            generation: 1,
        },
        path: FLOW_MANAGEMENT_PATH.to_owned(),
        schema: schema.to_owned(),
        timestamp: "2026-12-01T19:00:00Z".to_owned(),
        payload,
        kind: EventKind::Response {
            correlation_id: "0196a1ee-0000-7000-8000-0000000000c1".to_owned(),
        },
        causality: Causality {
            trace_id: "0196a1dd-0000-7000-8000-0000000000f1".to_owned(),
            caused_by: None,
            hop_count: 16,
            visited_buses: vec!["totem-local".to_owned()],
        },
        provenance: Provenance {
            origin: Origin::Adapter,
            tainted_by_external: false,
            llm_derived: false,
        },
        emitter: "/adapters/flow".to_owned(),
        idempotency_key: None,
    }))
}

fn propose(s: &mut State, sentence: &str) {
    s.routine_builder.prompt = TextEdit::new(sentence);
    let _ = update(s, Msg::SubmitRoutinePrompt);
}

fn upsert_spec(effects: &[Effect]) -> Value {
    match effects {
        [Effect::SendManagementRequest { body }] => {
            assert_eq!(body.schema, FLOW_UPSERT_REQUEST_SCHEMA);
            body.payload["spec"].clone()
        }
        other => panic!("expected one upsert, got {other:?}"),
    }
}

#[test]
fn a_locked_door_condition_is_refused_at_read_time_and_the_rest_still_applies() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(
        &mut s,
        "When motion is detected in Studio, turn on Studio Desk Lamp only if Front Lock is locked",
    );
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.candidate.conditions.is_empty(), "never reaches the routine");
    assert_eq!(proposal.questions.len(), 1);
    assert!(proposal.questions[0].text.contains("can't check another device yet"));

    // Apply waits for the question; leaving the phrase out settles it.
    let draft = s.routine_builder.spec.clone();
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec, draft, "an open question blocks Apply");
    let _ = update(
        &mut s,
        Msg::Routine(RoutineMsg::AnswerQuestion {
            question: 0,
            choice: None,
        }),
    );
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec.trigger_kind, TriggerKind::Motion);
    assert!(s.routine_builder.spec.conditions.is_empty());
    assert!(crate::routine_wire::save_blocker(&s, &s.routine_builder.spec).is_none());
}

#[test]
fn a_daytime_condition_is_answered_with_a_time_window_that_saves() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(
        &mut s,
        "When motion is detected in Studio, turn on Studio Desk Lamp only if it's daytime",
    );
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert_eq!(proposal.questions[0].choices[0].0, "Between 7 AM and 7 PM");
    let _ = update(
        &mut s,
        Msg::Routine(RoutineMsg::AnswerQuestion {
            question: 0,
            choice: Some(0),
        }),
    );
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(
        s.routine_builder.spec.conditions,
        vec![RoutineCondition::TimeWindow {
            from_hour: 7,
            from_minute: 0,
            to_hour: 19,
            to_minute: 0,
        }]
    );
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["filter_predicates"][1]["op"], json!("time_of_day"));
}

#[test]
fn an_ambiguous_time_has_tappable_answers() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "Turn on Studio Desk Lamp at 7");
    let proposal = s.routine_proposal.clone().expect("proposal");
    let labels: Vec<&str> = proposal.questions[0].choices.iter().map(|(l, _)| l.as_str()).collect();
    assert_eq!(labels, vec!["7:00 AM", "7:00 PM"]);
    let _ = update(
        &mut s,
        Msg::Routine(RoutineMsg::AnswerQuestion {
            question: 0,
            choice: Some(1),
        }),
    );
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec.trigger_kind, TriggerKind::TimeOfDay);
    assert_eq!(s.routine_builder.spec.time_hour, 19);
}

#[test]
fn a_sentence_that_is_not_understood_says_so_and_cannot_be_applied() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let draft = s.routine_builder.spec.clone();
    propose(&mut s, "make it cosy");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(!proposal.understood);
    let reason = crate::routine_edit::apply_blocker(&proposal, &draft).expect("blocked");
    assert!(reason.starts_with("I couldn't turn that into a routine."));
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec, draft);
    assert!(s.routine_proposal.is_some(), "the card stays to explain itself");
}

#[test]
fn deleting_a_routine_takes_two_presses() {
    let mut s = State::default();
    let before = s.flows.len();
    let _ = update(&mut s, Msg::EditRoutine("flow-studio-motion".to_owned()));
    let _ = update(&mut s, Msg::DeleteRoutine("flow-studio-motion".to_owned()));
    assert_eq!(s.flows.len(), before, "one press removes nothing");
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmDelete));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::CancelDelete));
    let _ = update(&mut s, Msg::DeleteRoutine("flow-studio-motion".to_owned()));
    assert_eq!(s.flows.len(), before, "a cancelled delete removes nothing");
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmDelete));
    let _ = update(&mut s, Msg::DeleteRoutine("flow-studio-motion".to_owned()));
    assert_eq!(s.flows.len(), before - 1);
}

#[test]
fn a_new_routine_the_hub_refuses_leaves_no_row_behind() {
    let mut s = connected();
    let before: Vec<String> = s.flows.iter().map(|f| f.id.clone()).collect();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    let id = spec["id"].as_str().expect("id").to_owned();
    assert!(s.flows.iter().any(|f| f.id == id), "shown while the hub decides");

    let _ = update(
        &mut s,
        hub_answer(
            FLOW_UPSERT_RESPONSE_SCHEMA,
            json!({ "ok": false, "id": id, "replaced": false, "active_flows": 0, "error": "denied" }),
        ),
    );
    let after: Vec<String> = s.flows.iter().map(|f| f.id.clone()).collect();
    assert_eq!(after, before);
    assert_eq!(
        s.routines_status.as_deref(),
        Some("The hub didn't accept the new routine, so it wasn't added.")
    );
}

#[test]
fn saving_a_renamed_scene_never_recaptures_without_the_explicit_update() {
    let mut s = connected();
    s.scenes = vec![SceneSummary {
        id: "scene-evening".to_owned(),
        name: "Evening".to_owned(),
        entries: 1,
        captured_at: None,
        raw: json!({ "id": "scene-evening", "name": "Evening", "entries": [
            { "target_path": "/home/living/ceiling", "schema": "brightness@1", "payload": { "level": 0.3 } }
        ]}),
    }];
    let _ = update(&mut s, Msg::InspectScene("scene-evening".to_owned()));
    s.scene_name = TextEdit::new("Evening glow");
    assert!(update(&mut s, Msg::SaveSceneEdits).is_empty(), "a rename alone sends nothing");
    assert!(
        s.routines_status
            .as_deref()
            .is_some_and(|m| m.contains("Confirm the update first"))
    );
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmRecapture));
    let effects = update(&mut s, Msg::SaveSceneEdits);
    assert_eq!(effects.len(), 1, "only the confirmed update re-captures");
}

#[test]
fn the_missing_device_sentence_names_the_action() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(
        &mut s,
        Msg::AddRoutineAction(RoutineAction::new(ActionKind::Light, "Porch Light")),
    );
    assert_eq!(
        crate::routine_wire::save_blocker(&s, &s.routine_builder.spec).as_deref(),
        Some("Choose a device for action 2. Porch Light isn't a device on your hub.")
    );
}

#[test]
fn a_door_trigger_with_a_wait_saves_as_a_hold_and_a_script_and_reads_back() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(
        &mut s,
        Msg::Routine(RoutineMsg::SetSubject(TriggerSubject {
            path: "/home/entry/front-door".to_owned(),
            label: "Entry Front Door".to_owned(),
            change: DeviceChange::Opens,
        })),
    );
    let _ = update(
        &mut s,
        Msg::AddRoutineCondition(RoutineCondition::TimeWindow {
            from_hour: 19,
            from_minute: 0,
            to_hour: 6,
            to_minute: 0,
        }),
    );
    let _ = update(&mut s, Msg::AddRoutineAction(RoutineAction::wait(300)));
    let mut off = RoutineAction::at_path(ActionKind::Light, "Studio Desk Lamp", "/home/studio/desk-lamp");
    off.turn_on = false;
    let _ = update(&mut s, Msg::AddRoutineAction(off));
    let draft = s.routine_builder.spec.clone();

    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["trigger_route"]["filter"]["schema"]["value"], json!("contact@1"));
    assert_eq!(spec["trigger_route"]["filter"]["include_retained"], json!(false));
    assert_eq!(spec["filter_predicates"], json!([]));
    let pipeline = &spec["transform"];
    assert_eq!(pipeline["kind"], json!("pipeline"));
    assert_eq!(pipeline["steps"][0]["kind"], json!("hold"));
    assert_eq!(pipeline["steps"][0]["retrigger"], json!(false));
    assert_eq!(pipeline["steps"][0]["predicate"]["op"], json!("all"));
    assert_eq!(pipeline["steps"][1]["steps"][1], json!({ "kind": "delay", "ms": 300_000 }));
    assert_eq!(spec["emit_actions"].as_array().map(Vec::len), Some(1));

    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.subject, draft.subject);
    assert_eq!(read.conditions, draft.conditions);
    assert_eq!(read.action_count(), 3);
    assert_eq!(read.actions()[1].kind, ActionKind::Wait);
    let again = crate::routine_wire::compile(&s, &read, spec["id"].as_str().unwrap_or(""), true)
        .expect("compiles");
    assert_eq!(again, spec, "a read routine saves back unchanged");
    assert_eq!(
        read.trigger_summary_in(TempUnit::Celsius),
        "Entry Front Door opens"
    );
}

#[test]
fn sunrise_with_an_offset_waits_after_the_crossing() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::Sunrise));
    let _ = update(&mut s, Msg::StepRoutineSunsetOffset(15));
    let _ = update(&mut s, Msg::StepRoutineSunsetOffset(-30));
    assert_eq!(s.routine_builder.spec.sunset_offset_min, 0, "never before sunrise");
    let _ = update(&mut s, Msg::StepRoutineSunsetOffset(30));
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(
        spec["filter_predicates"][0],
        json!({ "op": "field_equals", "pointer": "transition", "value": "sunrise" })
    );
    assert_eq!(spec["transform"]["steps"][0], json!({ "kind": "delay", "ms": 1_800_000 }));
    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.trigger_kind, TriggerKind::Sunrise);
    assert_eq!(read.sunset_offset_min, 30);
}

#[test]
fn run_now_sends_the_actions_before_the_first_wait_and_says_so() {
    let mut s = connected();
    let effects = update(
        &mut s,
        Msg::Routine(RoutineMsg::RunNow("flow-front-door-night".to_owned())),
    );
    assert_eq!(effects.len(), 1);
    match &effects[0] {
        Effect::SendRequest { body, .. } => {
            assert_eq!(body.path, "/home/garden/patio-lights");
            assert_eq!(body.payload, json!({ "on": true }));
        }
        other => panic!("expected a device request, got {other:?}"),
    }
    assert_eq!(
        s.routine_ui.last_run.as_ref().map(|(_, m)| m.as_str()),
        Some("Sent 1 action just now. The one after the wait runs only when the routine is triggered.")
    );
}

#[test]
fn turning_a_routine_off_and_on_says_what_happened() {
    let mut s = State::default();
    let id = s.flows[0].id.clone();
    let name = s.flows[0].name.clone();
    let _ = update(&mut s, Msg::ToggleFlow { flow_id: id.clone() });
    assert_eq!(
        s.routines_status.as_deref(),
        Some(format!("{name} is off. It won't run until you turn it back on.").as_str())
    );
    let _ = update(&mut s, Msg::ToggleFlow { flow_id: id });
    assert_eq!(s.routines_status.as_deref(), Some(format!("{name} is on.").as_str()));
}

#[test]
fn every_sample_routine_can_be_saved_as_it_stands() {
    let s = State::default();
    for flow in &s.flows {
        let spec = flow.spec.as_ref().expect("sample spec");
        assert_eq!(
            crate::routine_wire::save_blocker(&s, spec),
            None,
            "{} can't be saved",
            flow.name
        );
    }
}

#[test]
fn a_scene_adds_its_devices_as_actions_with_their_saved_settings() {
    let mut s = State {
        scenes: evening_scene(),
        ..State::default()
    };
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::Routine(RoutineMsg::AddScene("scene-evening".to_owned())));
    let actions = s.routine_builder.spec.actions();
    assert!(actions.len() >= 2);
    let last = &actions[actions.len() - 1];
    assert_eq!(last.kind, ActionKind::Device);
    assert_eq!(last.target_path.as_deref(), Some("/home/kitchen/pendants"));
    assert_eq!(last.summary(), "Turn off Kitchen Pendants");
}

fn evening_scene() -> Vec<SceneSummary> {
    vec![SceneSummary {
        id: "scene-evening".to_owned(),
        name: "Evening".to_owned(),
        entries: 2,
        captured_at: None,
        raw: json!({ "id": "scene-evening", "name": "Evening", "entries": [
            { "target_path": "/home/living/ceiling", "schema": "brightness@1", "payload": { "level": 0.3 } },
            { "target_path": "/home/kitchen/pendants", "schema": "switch@1", "payload": { "on": false } }
        ]}),
    }]
}

#[test]
fn activity_leaves_out_the_hubs_own_bookkeeping_and_filters_by_what_it_shows() {
    let mut s = State::default();
    let base = s.events.back().expect("demo activity").clone();
    let mut status = base.clone();
    status.id = "0196a1ee-0000-7000-8000-0000000000a9".to_owned();
    status.path = "/system/integrations/hue".to_owned();
    status.schema = "integration.status@1".to_owned();
    status.kind = EventKind::Fact;
    s.events.push_back(status);
    assert!(
        s.filtered_events()
            .iter()
            .all(|ev| ev.schema != "integration.status@1"),
        "integration status belongs in Settings, not Activity"
    );

    let _ = update(
        &mut s,
        Msg::SetEventFilter(crate::state::EventFilter::Activity),
    );
    let changes = s.filtered_events();
    assert!(!changes.is_empty());
    assert!(changes.iter().all(|ev| matches!(ev.kind, EventKind::Fact)));
    let _ = update(
        &mut s,
        Msg::SetEventFilter(crate::state::EventFilter::Requests),
    );
    assert!(
        s.filtered_events()
            .iter()
            .all(|ev| !matches!(ev.kind, EventKind::Fact) || ev.schema.starts_with("grant."))
    );
}
