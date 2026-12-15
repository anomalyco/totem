//! End-to-end tests of the routine and scene screens through the same messages a press sends:
//! what the sentence reader understands and refuses, how its questions are answered, what is
//! saved, and what the hub's answers do to the list.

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
    // Every answer is its own event: the app drops an event id it has already seen.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Msg::EventReceived(Box::new(Event {
        id: format!("0196a1ee-0000-7000-8000-{n:012x}"),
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
            visited_buses: vec!["wrath-local".to_owned()],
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

/// A saved routine without the name the app stores beside it.
fn without_name(spec: &Value) -> Value {
    let mut spec = spec.clone();
    if let Some(fields) = spec.as_object_mut() {
        fields.remove("name");
    }
    spec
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
fn a_locked_door_condition_is_read_and_saved_as_a_check_on_the_lock() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(
        &mut s,
        "When motion is detected in Studio, turn on Studio Desk Lamp only if Front Lock is locked",
    );
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    assert_eq!(proposal.candidate.conditions.len(), 1);
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec.trigger_kind, TriggerKind::Motion);
    assert_eq!(s.routine_builder.spec.conditions[0].label(), "Entry Front Lock is locked");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(
        spec["conditions"],
        json!([{
            "kind": "state",
            "path": "/home/entry/front-lock",
            "schema": "lock@1",
            "predicate": { "op": "field_equals", "pointer": "locked", "value": true }
        }])
    );
    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.conditions, s.flows.iter().find(|f| f.id == spec["id"].as_str().unwrap()).and_then(|f| f.spec.clone()).unwrap().conditions);
}

#[test]
fn daytime_and_dark_are_checked_by_the_hub_from_the_sun() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(
        &mut s,
        "When motion is detected in Studio, turn on Studio Desk Lamp only if it's daytime",
    );
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec.conditions, vec![RoutineCondition::Daytime]);
    let _ = update(&mut s, Msg::AddRoutineCondition(RoutineCondition::AfterSunset));
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(
        spec["conditions"],
        json!([{ "kind": "sun", "daytime": true }, { "kind": "sun", "daytime": false }])
    );
    assert_eq!(spec["filter_predicates"].as_array().map(Vec::len), Some(1));
}

#[test]
fn a_weekday_sunrise_with_a_daytime_check_and_a_scene_saves_and_reads_back_unchanged() {
    let mut s = State {
        scenes: evening_scene(),
        ..connected()
    };
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::Sunrise));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::SetDays(crate::routine_model::WEEKDAYS)));
    let _ = update(&mut s, Msg::AddRoutineCondition(RoutineCondition::Daytime));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::AddScene("scene-evening".to_owned())));
    let draft = s.routine_builder.spec.clone();
    assert_eq!(draft.trigger_summary(), "At sunrise on weekdays");

    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["trigger_route"]["filter"]["schema"]["value"], json!("sun.transition@1"));
    assert_eq!(spec["filter_predicates"][1]["op"], json!("day_of_week"));
    assert_eq!(spec["filter_predicates"][1]["days"], json!(["mon", "tue", "wed", "thu", "fri"]));
    assert_eq!(spec["conditions"], json!([{ "kind": "sun", "daytime": true }]));
    let steps = spec["transform"]["steps"].as_array().expect("script");
    assert_eq!(
        steps.last(),
        Some(&json!({ "kind": "activate_scene", "scene_id": "scene-evening", "deadline_ms": 5000 }))
    );

    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.days, crate::routine_model::WEEKDAYS);
    assert_eq!(read.conditions, draft.conditions);
    let last = read.actions().last().cloned().expect("an action");
    assert_eq!(last.kind, ActionKind::Scene);
    assert_eq!(last.target_path.as_deref(), Some("scene-evening"));
    let again = crate::routine_wire::compile(&s, &read, spec["id"].as_str().unwrap_or(""), true)
        .expect("compiles");
    assert_eq!(again, without_name(&spec), "a read routine saves back unchanged");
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
    assert!(update(&mut s, Msg::SaveSceneEdits).is_empty(), "an unconfirmed update sends nothing");
    assert!(
        s.routines_status
            .as_deref()
            .is_some_and(|m| m.contains("Confirm the update first"))
    );
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmRecapture));
    let effects = update(&mut s, Msg::SaveSceneEdits);
    assert_eq!(effects.len(), 1, "only the confirmed update re-captures");
    let Effect::SendManagementRequest { body } = &effects[0] else {
        panic!("expected a capture");
    };
    assert_eq!(body.payload["name"], json!("Evening"), "an update keeps the scene's name");
    assert_eq!(body.payload["entries"], s.scenes[0].raw["entries"]);
    assert!(body.payload.get("target").is_none());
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
    assert_eq!(pipeline["steps"][0]["predicate"]["op"], json!("any"), "the door opening alone");
    assert_eq!(spec["conditions"][0]["kind"], json!("time"), "the window is the hub's check");
    assert_eq!(pipeline["steps"][1]["steps"][1], json!({ "kind": "delay", "ms": 300_000 }));
    assert_eq!(spec["emit_actions"].as_array().map(Vec::len), Some(1));

    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.subject, draft.subject);
    assert_eq!(read.conditions, draft.conditions);
    assert_eq!(read.action_count(), 3);
    assert_eq!(read.actions()[1].kind, ActionKind::Wait);
    let again = crate::routine_wire::compile(&s, &read, spec["id"].as_str().unwrap_or(""), true)
        .expect("compiles");
    assert_eq!(again, without_name(&spec), "a read routine saves back unchanged");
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
    let _ = update(&mut s, Msg::StepRoutineSunsetOffset(-15));
    assert_eq!(s.routine_builder.spec.sunset_offset_min, 0);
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
fn minutes_before_sunset_read_the_suns_forecast_and_read_back() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::Sunset));
    for _ in 0..12 {
        let _ = update(&mut s, Msg::StepRoutineSunsetOffset(-15));
    }
    assert_eq!(s.routine_builder.spec.sunset_offset_min, -120, "two hours before at most");
    for _ in 0..6 {
        let _ = update(&mut s, Msg::StepRoutineSunsetOffset(15));
    }
    assert_eq!(s.routine_builder.spec.trigger_summary(), "30 min before sunset");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["trigger_route"]["filter"]["schema"]["value"], json!("sun@1"));
    assert_eq!(spec["filter_predicates"][0]["op"], json!("timestamp_ahead"));
    assert_eq!(spec["filter_predicates"][0]["pointer"], json!("next_setting"));
    assert_eq!(spec["transform"]["kind"], json!("debounce"), "kept from running twice");
    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.trigger_kind, TriggerKind::Sunset);
    assert_eq!(read.sunset_offset_min, -30);
}

#[test]
fn run_now_asks_the_hub_and_says_what_it_did() {
    let mut s = connected();
    let effects = update(
        &mut s,
        Msg::Routine(RoutineMsg::RunNow("flow-front-door-night".to_owned())),
    );
    match effects.as_slice() {
        [Effect::SendManagementRequest { body }] => {
            assert_eq!(body.path, FLOW_MANAGEMENT_PATH);
            assert_eq!(body.schema, crate::routine_edit::FLOW_RUN_REQUEST_SCHEMA);
            assert_eq!(
                body.payload,
                json!({ "id": "flow-front-door-night", "check_conditions": false })
            );
        }
        other => panic!("expected one run request, got {other:?}"),
    }
    let _ = update(
        &mut s,
        hub_answer(
            crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": "flow-front-door-night", "ran": true }),
        ),
    );
    assert_eq!(
        s.routine_ui.last_run.as_ref().map(|(_, m)| m.as_str()),
        Some("Running now. Actions after a wait follow when the wait is over.")
    );

    // Asked to respect its conditions, the hub may decline, and the row says which one.
    let effects = update(
        &mut s,
        Msg::Routine(RoutineMsg::RunNowIfConditions("flow-front-door-night".to_owned())),
    );
    let [Effect::SendManagementRequest { body }] = effects.as_slice() else {
        panic!("expected one run request");
    };
    assert_eq!(body.payload["check_conditions"], json!(true));
    let mut answer = hub_answer(
        crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA,
        json!({
            "ok": true,
            "id": "flow-front-door-night",
            "ran": false,
            "not_run": { "reason": "condition_not_met", "condition": 0 }
        }),
    );
    if let Msg::EventReceived(event) = &mut answer {
        event.id = "0196a1ee-0000-7000-8000-0000000000e2".to_owned();
    }
    let _ = update(&mut s, answer);
    assert_eq!(
        s.routine_ui.last_run.as_ref().map(|(_, m)| m.as_str()),
        Some("Didn't run: it only runs when the time is between 7:00 PM and 6:00 AM, and right now that isn't so.")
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
fn a_scene_is_added_by_reference_and_follows_a_rename() {
    let mut s = State {
        scenes: evening_scene(),
        ..connected()
    };
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::Routine(RoutineMsg::AddScene("scene-evening".to_owned())));
    let actions = s.routine_builder.spec.actions();
    let last = &actions[actions.len() - 1];
    assert_eq!(last.kind, ActionKind::Scene);
    assert_eq!(last.target_path.as_deref(), Some("scene-evening"));
    assert_eq!(last.summary(), "Set the scene Evening");

    // Renaming the scene is its own request and leaves its settings alone.
    let _ = update(&mut s, Msg::SelectRoutinesTab(crate::state::RoutinesTab::Scenes));
    let _ = update(&mut s, Msg::InspectScene("scene-evening".to_owned()));
    s.scene_name = TextEdit::new("Evening glow");
    let effects = update(&mut s, Msg::Routine(RoutineMsg::RenameScene));
    match effects.as_slice() {
        [Effect::SendManagementRequest { body }] => {
            assert_eq!(body.schema, crate::routine_edit::SCENE_RENAME_REQUEST_SCHEMA);
            assert_eq!(body.payload, json!({ "id": "scene-evening", "name": "Evening glow" }));
        }
        other => panic!("expected one rename, got {other:?}"),
    }
    let _ = update(
        &mut s,
        hub_answer(
            crate::routine_edit::SCENE_RENAME_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": "scene-evening", "renamed": true, "name": "Evening glow" }),
        ),
    );
    assert_eq!(s.scenes[0].name, "Evening glow");
    let last = s.routine_builder.spec.actions().last().cloned().expect("an action");
    assert_eq!(last.summary(), "Set the scene Evening glow", "the routine follows the rename");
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

#[test]
fn the_sentence_reader_understands_days_sun_offsets_scenes_and_colours() {
    let mut s = State {
        scenes: evening_scene(),
        ..connected()
    };
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "Every weekday at 7:00 AM, set the Evening scene");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let spec = s.routine_builder.spec.clone();
    assert_eq!(spec.trigger_summary(), "Weekdays at 7:00 AM");
    assert_eq!(spec.actions()[0].kind, ActionKind::Scene);

    propose(&mut s, "30 minutes before sunset on Saturday and Sunday, turn on Garden Patio Lights");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    assert_eq!(proposal.candidate.sunset_offset_min, -30);
    assert_eq!(proposal.candidate.days, crate::routine_model::WEEKENDS);

    let colour_light = crate::routine_choices::action_targets(&s)
        .into_iter()
        .find(|t| {
            crate::routine_choices::action_choices(&s, t, TempUnit::Celsius)
                .iter()
                .any(|c| c.label == "Blue")
        })
        .expect("a colour light");
    propose(&mut s, &format!("At sunset, set {} to blue", colour_light.label));
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    let action = proposal.candidate.actions()[0].clone();
    assert_eq!(action.kind, ActionKind::Device);
    assert_eq!(
        action.request,
        crate::routine_choices::colour_request(&s, &colour_light.path, "blue"),
        "the same request Home's colour control sends"
    );
    assert!(crate::routine_wire::save_blocker(&s, &proposal.candidate).is_none());
}

#[test]
fn what_the_hub_cannot_run_is_still_refused_with_a_sentence() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "3 hours before sunrise, turn on Studio Desk Lamp");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions[0].text.contains("up to two hours before sunrise"));
    propose(&mut s, "When motion is detected in Studio on weekends, turn on Studio Desk Lamp");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(
        proposal
            .questions
            .iter()
            .any(|q| q.text.contains("Days of the week only go with a time")),
        "{:?}",
        proposal.questions
    );
}

fn hub_lists(s: &mut State, specs: Vec<Value>) {
    let _ = update(
        s,
        hub_answer(
            crate::protocol::FLOW_LIST_RESPONSE_SCHEMA,
            json!({ "ok": true, "flows": specs }),
        ),
    );
}

#[test]
fn a_routine_from_a_sentence_is_named_from_what_it_does_and_keeps_that_name() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    // The name field is left for the person; what it will be called shows as its placeholder.
    assert_eq!(s.routine_builder.name.text, "");
    assert_eq!(s.routine_builder.spec.suggested_name(s.devices.unit), "Studio desk lamp at sunset");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["id"], "flow-studio-desk-lamp-at-sunset");
    assert_eq!(s.flows.last().map(|f| f.name.as_str()), Some("Studio desk lamp at sunset"));
    // The hub keeps no name: the list it sends back reads the same name from the id.
    hub_lists(&mut s, vec![spec]);
    assert_eq!(s.flows[0].name, "Studio desk lamp at sunset");
}

#[test]
fn renaming_a_routine_saves_it_under_the_new_name_and_then_retires_the_old_one() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    hub_lists(&mut s, vec![spec]);
    let old = "flow-studio-desk-lamp-at-sunset";

    let _ = update(&mut s, Msg::EditRoutine(old.to_owned()));
    assert_eq!(s.routine_builder.name.text, "Studio desk lamp at sunset");
    s.routine_builder.name = TextEdit::new("Desk lamp at dusk");
    let renamed = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(renamed["id"], "flow-desk-lamp-at-dusk");
    assert_eq!(s.flows.len(), 1, "one row while the hub saves it: {:?}", s.flows);
    assert_eq!(s.flows[0].name, "Desk lamp at dusk");

    // Only once the hub has the new one is the old one removed.
    let effects = update(
        &mut s,
        hub_answer(
            FLOW_UPSERT_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": "flow-desk-lamp-at-dusk" }),
        ),
    );
    match effects.as_slice() {
        [Effect::SendManagementRequest { body }] => {
            assert_eq!(body.schema, crate::protocol::FLOW_REMOVE_REQUEST_SCHEMA);
            assert_eq!(body.payload["id"], old);
        }
        other => panic!("expected the old routine to be removed, got {other:?}"),
    }
    let _ = update(
        &mut s,
        hub_answer(
            crate::protocol::FLOW_REMOVE_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": old }),
        ),
    );
    assert_eq!(s.routines_status.as_deref(), Some("Desk lamp at dusk is saved on your hub."));
    assert_eq!(s.flows.len(), 1);
}

#[test]
fn a_routine_is_saved_with_its_name_as_typed_and_listed_by_it() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    s.routine_builder.name = TextEdit::new("Anna's lamp");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["id"], "flow-anna-s-lamp");
    assert_eq!(spec["name"], "Anna's lamp");
    hub_lists(&mut s, vec![spec]);
    let row = s.flows.iter().find(|f| f.id == "flow-anna-s-lamp").expect("listed");
    assert_eq!(row.name, "Anna's lamp");
}

#[test]
fn a_rename_the_hub_refuses_puts_the_old_routine_back() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    hub_lists(&mut s, vec![spec]);
    let _ = update(&mut s, Msg::EditRoutine("flow-studio-desk-lamp-at-sunset".to_owned()));
    s.routine_builder.name = TextEdit::new("Desk lamp at dusk");
    let _ = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    let effects = update(
        &mut s,
        hub_answer(
            FLOW_UPSERT_RESPONSE_SCHEMA,
            json!({ "ok": false, "id": "flow-desk-lamp-at-dusk", "error": "no" }),
        ),
    );
    assert!(effects.is_empty(), "{effects:?}");
    let ids: Vec<&str> = s.flows.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["flow-studio-desk-lamp-at-sunset"]);
    assert_eq!(s.flows[0].name, "Studio desk lamp at sunset");
}

#[test]
fn activity_reads_days_in_the_homes_time_zone_and_tells_a_routine_that_did_not_run() {
    let mut s = State::default();
    let base = s.events.back().expect("demo activity").clone();
    let mut zone = base.clone();
    zone.id = "0196a1ee-0000-7000-8000-0000000000b1".to_owned();
    zone.path = "/system/time-zone".to_owned();
    zone.schema = "home.time_zone@1".to_owned();
    zone.kind = EventKind::Fact;
    zone.payload = json!({
        "name": "Asia/Dhaka",
        "offset_minutes": 360,
        "offsets": [{ "from": "2025-11-01T00:00:00Z", "minutes": 360 }]
    });
    let _ = update(&mut s, Msg::EventReceived(Box::new(zone)));
    let home = s.home_zone.clone().expect("the hub's zone is kept");
    assert_eq!(home.name.as_deref(), Some("Asia/Dhaka"));
    assert!(
        s.filtered_events().iter().all(|ev| ev.schema != "home.time_zone@1"),
        "the zone is the hub's own bookkeeping"
    );
    assert_eq!(s.clock_at_home("2026-12-05T17:58:25Z"), "11:58 PM");

    let mut missed = base;
    missed.id = "0196a1ee-0000-7000-8000-0000000000b2".to_owned();
    missed.path = "/adapters/flow".to_owned();
    missed.schema = "routine.run@1".to_owned();
    missed.kind = EventKind::Fact;
    missed.payload = json!({
        "routine_id": "flow-porch-at-7",
        "routine_name": "Porch light at 7",
        "outcome": "missed",
        "summary": "Didn't run at 7:00 AM: the hub was not running then. It runs at its next time.",
        "at": "2026-12-05T02:00:09Z"
    });
    let _ = update(&mut s, Msg::EventReceived(Box::new(missed)));
    let shown = s.filtered_events().into_iter().find(|ev| ev.schema == "routine.run@1").expect("in Activity");
    assert_eq!(
        crate::state::human_event_headline(Default::default(), shown),
        "Didn't run at 7:00 AM: the hub was not running then. It runs at its next time."
    );
}

#[test]
fn activity_tells_why_a_scene_setting_was_refused_under_the_scenes_name() {
    let mut s = State::default();
    let lamp = s.device_name("/home/living/lamp");
    let mut refused = s.events.back().expect("demo activity").clone();
    refused.id = "0196a1ee-0000-7000-8000-0000000000c1".to_owned();
    refused.path = "/adapters/flow".to_owned();
    refused.schema = "scene.run@1".to_owned();
    refused.kind = EventKind::Fact;
    refused.payload = json!({
        "scene_id": "scene-evening",
        "scene_name": "Evening",
        "refused": [
            { "path": "/home/living/lamp", "reason": "not allowed for the one who activated the scene" }
        ]
    });
    let _ = update(&mut s, Msg::EventReceived(Box::new(refused)));
    let shown = s.filtered_events().into_iter().find(|ev| ev.schema == "scene.run@1").expect("in Activity");
    assert_eq!(crate::state::scene_run_subject(shown).as_deref(), Some("Evening"));
    assert_eq!(
        crate::state::scene_run_words(&s, shown).as_deref(),
        Some(format!("{lamp} didn't change: not allowed for the one who activated the scene").as_str())
    );
    // Without the home's names, the hub's reasons alone.
    assert_eq!(
        crate::state::human_event_headline(Default::default(), shown),
        "Not every setting changed: not allowed for the one who activated the scene"
    );
}

#[test]
fn editing_a_held_device_change_saves_the_selected_condition_mode() {
    use wrath_routines::spec::ConditionMode;

    let mut s = connected();
    update(&mut s, Msg::OpenNewRoutine);
    update(&mut s, Msg::Routine(RoutineMsg::SetSubject(TriggerSubject {
        path: "/home/entry/front-door".into(),
        label: "Front Door".into(),
        change: DeviceChange::Opens,
    })));
    for (delta, minutes) in [(-1, 0), (1, 1), (1500, 1440), (-1425, 15)] {
        update(&mut s, Msg::StepRoutineHoldMinutes(delta));
        assert_eq!(s.routine_builder.spec.hold_minutes, minutes);
    }
    for from_hour in [7, 17] {
        update(&mut s, Msg::AddRoutineCondition(RoutineCondition::TimeWindow {
            from_hour, from_minute: 0, to_hour: from_hour + 1, to_minute: 0,
        }));
    }
    for mode in [ConditionMode::Any, ConditionMode::All, ConditionMode::Any] {
        update(&mut s, Msg::SetRoutineConditionMode(mode));
        let preview = s.routine_builder.spec.preview_sentence();
        assert!(preview.contains("stays open for 15 min"), "{preview}");
        assert_eq!(preview.contains(" or "), mode == ConditionMode::Any, "{preview}");
    }
    let saved = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(saved["condition_mode"], "any");
    assert_eq!(saved["transform"]["duration_ms"], 900_000);
    let reopened = crate::routine_wire::read(&saved).unwrap();
    assert_eq!(reopened.hold_minutes, 15);
    assert_eq!(reopened.condition_mode, ConditionMode::Any);
    let id = saved["id"].as_str().unwrap().to_owned();
    update(&mut s, Msg::Routine(RoutineMsg::RunNowIfConditions(id.clone())));
    update(&mut s, hub_answer(crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA, json!({
        "ok": true, "id": id, "ran": false,
        "not_run": { "reason": "condition_not_met", "condition": 0 }
    })));
    assert!(s.routine_ui.last_run.as_ref().unwrap().1.contains("any condition"));
}
