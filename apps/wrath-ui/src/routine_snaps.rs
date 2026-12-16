//! Headless snapshot scenes for Routines, Scenes, replay and Activity.
//!
//! Each scene starts from the demo home and gets where it is through the same messages a press
//! sends, so a snapshot shows what a person would actually see.

use rune::{ColorScheme, TextEdit};
use serde_json::json;

use crate::protocol::{ThingId, ThingRecord};
use crate::routine_edit::RoutineMsg;
use crate::routine_model::{DeviceChange, TriggerSubject};
use crate::state::{
    ActionKind, SessionState, DryRunAction, DryRunReport, DryRunSuppressed, DryRunTrace, Msg,
    RoutineAction, RoutineCondition, RoutinesTab, SceneSummary, Section, State, TriggerKind, update,
};

/// Scene name, dark or light, window size in points, and setup.
pub type RoutineScene = (&'static str, bool, (u32, u32), fn(&mut State));

const WIDE: (u32, u32) = (1280, 800);
const TALL: (u32, u32) = (1280, 1700);
const PHONE: (u32, u32) = (390, 844);

fn start(s: &mut State, dark: bool) {
    *s = State::default();
    s.color_scheme = if dark { ColorScheme::Dark } else { ColorScheme::Light };
    s.approvals.clear();
}

fn routines(s: &mut State, dark: bool) {
    start(s, dark);
    s.section = Section::Routines;
}

/// The demo home's routines as a connected hub would list them.
fn live_routines(s: &mut State, dark: bool) {
    routines(s, dark);
    s.routines_live = true;
    s.connection = SessionState::Connected {
        hub_info: None,
        bus_id: "home".to_owned(),
        principal: "/principals/root".to_owned(),
        grant_epoch: 1,
    };
}

fn msg(s: &mut State, m: Msg) {
    let _ = update(s, m);
}

fn routine(s: &mut State, m: RoutineMsg) {
    let _ = update(s, Msg::Routine(m));
}

fn edit_door(s: &mut State, dark: bool) {
    routines(s, dark);
    msg(s, Msg::EditRoutine("flow-front-door-night".to_owned()));
}

fn movie_night() -> Vec<SceneSummary> {
    vec![
        SceneSummary {
            id: "scene-movie-night".to_owned(),
            name: "Movie Night".to_owned(),
            entries: 2,
            captured_at: Some("2026-12-01T19:00:00Z".to_owned()),
            raw: json!({
                "id": "scene-movie-night",
                "name": "Movie Night",
                "entries": [
                    { "target_path": "/home/living/ceiling", "schema": "brightness@1", "payload": { "level": 0.2 } },
                    { "target_path": "/home/kitchen/pendants", "schema": "switch@1", "payload": { "on": false } }
                ]
            }),
        },
        SceneSummary {
            id: "scene-away".to_owned(),
            name: "Away".to_owned(),
            entries: 2,
            captured_at: Some("2026-12-02T08:10:00Z".to_owned()),
            raw: json!({
                "id": "scene-away",
                "name": "Away",
                "entries": [
                    { "target_path": "/home/entry/front-lock", "schema": "lock@1", "payload": { "locked": true } },
                    { "target_path": "/home/kitchen/pendants", "schema": "switch@1", "payload": { "on": false } }
                ]
            }),
        },
    ]
}

fn scenes(s: &mut State, dark: bool) {
    live_routines(s, dark);
    s.routines_tab = RoutinesTab::Scenes;
    s.scenes = movie_night();
}

/// Moves the demo home's activity onto today and yesterday, keeping its order and times of day.
fn recent_activity(s: &mut State) {
    let offset = s.utc_offset_minutes;
    let today = crate::activity::today(s.clock_ms, offset);
    let yesterday = crate::activity::add_days(today, -1);
    let sign = if offset < 0 { '-' } else { '+' };
    let zone = format!("{sign}{:02}:{:02}", offset.abs() / 60, offset.abs() % 60);
    let total = s.events.len();
    for (index, ev) in s.events.iter_mut().enumerate() {
        let day = if index + 6 >= total { today } else { yesterday };
        let time = ev.timestamp.get(11..19).unwrap_or("12:00:00").to_owned();
        ev.timestamp = format!("{:04}-{:02}-{:02}T{time}{zone}", day.0, day.1, day.2);
    }
}

fn activity(s: &mut State, dark: bool) {
    start(s, dark);
    s.section = Section::Timeline;
    recent_activity(s);
}

/// Every Routines, Scenes, replay and Activity state this pass changed.
pub const SCENES: &[RoutineScene] = &[
    ("routines-list-dark", true, WIDE, |s| {
        live_routines(s, true);
        routine(s, RoutineMsg::RunNow("flow-front-door-night".to_owned()));
        msg(s, Msg::ToggleFlow { flow_id: "flow-morning-heat".to_owned() });
    }),
    ("routines-list-light", false, WIDE, |s| {
        live_routines(s, false);
        routine(s, RoutineMsg::RunNow("flow-front-door-night".to_owned()));
    }),
    ("routine-editor-dark", true, WIDE, |s| edit_door(s, true)),
    ("routine-editor-light", false, WIDE, |s| edit_door(s, false)),
    ("routine-editor-full-dark", true, TALL, |s| edit_door(s, true)),
    ("routine-editor-full-light", false, TALL, |s| edit_door(s, false)),
    ("narrow-routine-editor-dark", true, PHONE, |s| edit_door(s, true)),
    ("narrow-routine-editor-light", false, PHONE, |s| edit_door(s, false)),
    ("routine-sunrise-thermostat-dark", true, TALL, |s| {
        routines(s, true);
        msg(s, Msg::OpenNewRoutine);
        msg(s, Msg::SetRoutineTriggerKind(TriggerKind::Sunrise));
        msg(s, Msg::StepRoutineSunsetOffset(30));
        let choice = crate::routine_choices::action_targets(s)
            .into_iter()
            .find(|t| t.path == "/home/living/thermostat")
            .and_then(|t| {
                crate::routine_choices::action_choices(s, &t, s.devices.unit)
                    .into_iter()
                    .find(|c| c.label == "Heat")
            });
        if let Some(choice) = choice {
            msg(s, Msg::SetRoutineAction { index: 0, action: choice.action });
        }
        s.routine_builder.name = TextEdit::new("Warm up after sunrise");
    }),
    ("routine-temperature-trigger-dark", true, WIDE, |s| {
        routines(s, true);
        msg(s, Msg::OpenNewRoutine);
        routine(
            s,
            RoutineMsg::SetSubject(TriggerSubject {
                path: "/home/hallway/hall-sensor".to_owned(),
                label: "Hallway Hall Sensor".to_owned(),
                change: DeviceChange::TempAbove(26),
            }),
        );
    }),
    ("routine-questions-dark", true, WIDE, |s| {
        routines(s, true);
        msg(s, Msg::OpenNewRoutine);
        s.routine_builder.prompt = TextEdit::new(
            "Turn on Studio Desk Lamp at 7 only if Front Lock is locked and it's daytime",
        );
        msg(s, Msg::SubmitRoutinePrompt);
    }),
    ("routine-not-understood-dark", true, WIDE, |s| {
        routines(s, true);
        msg(s, Msg::OpenNewRoutine);
        s.routine_builder.prompt = TextEdit::new("make it cosy");
        msg(s, Msg::SubmitRoutinePrompt);
        let _ = update(
            s,
            Msg::Routine(RoutineMsg::AnswerQuestion {
                question: 0,
                choice: None,
            }),
        );
    }),
    ("routine-save-blocked-dark", true, TALL, |s| {
        routines(s, true);
        msg(s, Msg::OpenNewRoutine);
        msg(s, Msg::AddRoutineAction(RoutineAction::new(ActionKind::Light, "Porch Light")));
        msg(s, Msg::AddRoutineAction(RoutineAction::wait(120)));
    }),
    ("routine-delete-confirm-dark", true, WIDE, |s| {
        edit_door(s, true);
        routine(s, RoutineMsg::ArmDelete);
    }),
    ("narrow-routines-run-light", false, PHONE, |s| {
        live_routines(s, false);
        routine(s, RoutineMsg::RunNow("flow-front-door-night".to_owned()));
    }),
    ("scenes-open-dark", true, WIDE, |s| {
        scenes(s, true);
        msg(s, Msg::InspectScene("scene-movie-night".to_owned()));
    }),
    ("scenes-update-confirm-dark", true, WIDE, |s| {
        scenes(s, true);
        msg(s, Msg::InspectScene("scene-movie-night".to_owned()));
        routine(s, RoutineMsg::ArmRecapture);
        s.scene_name = TextEdit::new("Movie night, dim");
    }),
    ("scenes-delete-confirm-light", false, WIDE, |s| {
        scenes(s, false);
        msg(s, Msg::InspectScene("scene-movie-night".to_owned()));
        msg(s, Msg::ArmSceneDelete);
    }),
    ("scenes-activate-confirm-dark", true, WIDE, |s| {
        scenes(s, true);
        msg(s, Msg::ActivateScene { id: "scene-away".to_owned() });
    }),
    ("narrow-scenes-dark", true, PHONE, |s| {
        scenes(s, true);
        msg(s, Msg::ActivateScene { id: "scene-away".to_owned() });
        let path = "/home/living/scenes/reading";
        s.things.push(ThingRecord {
            thing_id: ThingId { id: "0196a100-0000-7000-8000-000000000301".to_owned(), generation: 1 },
            primary_path: path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: vec!["name@1".to_owned(), "scene@1".to_owned()],
            schemas_accepted: vec!["scene@1".to_owned()],
            owner: Some("/adapters/bridge".to_owned()),
            created_at: "2026-12-01T08:00:00Z".to_owned(),
            mount_timestamps: Default::default(),
        });
        s.values.insert((path.to_owned(), "name@1".to_owned()), json!({"name": "Evening reading by the fireplace"}));
        s.values.insert((path.to_owned(), "scene@1".to_owned()), json!({"active": true}));
        s.refresh_room_index();
    }),
    ("test-report-dark", true, WIDE, |s| {
        live_routines(s, true);
        msg(s, Msg::EditRoutine("flow-front-door-night".to_owned()));
        s.dry_run = crate::state::DryRunState::Done(sample_report());
    }),
    ("test-empty-light", false, WIDE, |s| {
        live_routines(s, false);
        msg(s, Msg::EditRoutine("flow-studio-motion".to_owned()));
        s.dry_run = crate::state::DryRunState::Done(DryRunReport {
            flow_id: "flow-studio-motion".to_owned(),
            ..DryRunReport::default()
        });
    }),
    ("activity-days-dark", true, WIDE, |s| activity(s, true)),
    ("activity-days-light", false, WIDE, |s| activity(s, false)),
    ("activity-detail-dark", true, WIDE, |s| {
        activity(s, true);
        let id = s.events.back().map(|e| e.id.clone());
        msg(s, Msg::SelectEvent(id));
    }),
    ("activity-technical-dark", true, WIDE, |s| {
        activity(s, true);
        s.selected_event_id = Some("0196a1c2-0003-7000-8000-00000000b012".to_owned());
        s.inspector_raw_json_open = true;
    }),
    ("activity-empty-dark", true, WIDE, |s| {
        activity(s, true);
        s.events.clear();
    }),
    ("activity-no-results-light", false, WIDE, |s| {
        activity(s, false);
        s.event_search = TextEdit::new("sprinkler");
    }),
    ("narrow-activity-days-dark", true, PHONE, |s| activity(s, true)),
    // Routines the hub can now run: days, before the sun, conditions, scenes, colours.
    ("routine-weekday-time-dark", true, WIDE, |s| {
        routines(s, true);
        msg(s, Msg::EditRoutine("flow-weekday-wake".to_owned()));
    }),
    ("routine-weekday-time-light", false, WIDE, |s| {
        routines(s, false);
        msg(s, Msg::EditRoutine("flow-weekday-wake".to_owned()));
    }),
    ("routine-before-sunset-dark", true, TALL, |s| {
        routines(s, true);
        msg(s, Msg::EditRoutine("flow-weekend-patio".to_owned()));
    }),
    ("routine-conditions-dark", true, TALL, |s| conditions(s, true)),
    ("routine-conditions-light", false, TALL, |s| conditions(s, false)),
    ("routine-scene-action-dark", true, TALL, |s| {
        live_routines(s, true);
        s.scenes = movie_night();
        msg(s, Msg::OpenNewRoutine);
        msg(s, Msg::SetRoutineTriggerKind(TriggerKind::Sunrise));
        routine(s, RoutineMsg::SetDays(crate::routine_model::WEEKDAYS));
        msg(s, Msg::AddRoutineCondition(RoutineCondition::Daytime));
        routine(s, RoutineMsg::AddScene("scene-movie-night".to_owned()));
        s.routine_builder.name = TextEdit::new("Weekday sunrise scene");
    }),
    ("routine-colour-action-dark", true, TALL, |s| {
        routines(s, true);
        msg(s, Msg::OpenNewRoutine);
        let choice = crate::routine_choices::action_targets(s).into_iter().find_map(|t| {
            crate::routine_choices::action_choices(s, &t, s.devices.unit)
                .into_iter()
                .find(|c| c.label == "Warm white")
        });
        if let Some(choice) = choice {
            msg(s, Msg::SetRoutineAction { index: 0, action: choice.action });
        }
    }),
    ("routine-sentence-new-dark", true, WIDE, |s| {
        live_routines(s, true);
        s.scenes = movie_night();
        msg(s, Msg::OpenNewRoutine);
        s.routine_builder.prompt = TextEdit::new(
            "Every weekday 30 minutes before sunrise, set the Movie Night scene only if Front Lock is locked",
        );
        msg(s, Msg::SubmitRoutinePrompt);
    }),
    ("routine-sentence-refused-dark", true, WIDE, |s| {
        routines(s, true);
        msg(s, Msg::OpenNewRoutine);
        s.routine_builder.prompt =
            TextEdit::new("3 hours before sunset on weekends, turn on Studio Desk Lamp");
        msg(s, Msg::SubmitRoutinePrompt);
    }),
    ("routines-run-result-dark", true, WIDE, |s| {
        live_routines(s, true);
        s.routine_ui.last_run = Some((
            "flow-front-door-night".to_owned(),
            crate::routine_edit::run_message(false, false, Some("the time is between 7:00 PM and 6:00 AM"), false),
        ));
    }),
    ("scenes-rename-dark", true, WIDE, |s| {
        scenes(s, true);
        msg(s, Msg::InspectScene("scene-movie-night".to_owned()));
        s.scene_name = TextEdit::new("Film night");
    }),
    ("scenes-rename-light", false, WIDE, |s| {
        scenes(s, false);
        msg(s, Msg::InspectScene("scene-movie-night".to_owned()));
        s.scene_name = TextEdit::new("Film night");
    }),
];

/// A routine with every kind of condition the hub checks.
fn conditions(s: &mut State, dark: bool) {
    routines(s, dark);
    msg(s, Msg::OpenNewRoutine);
    msg(s, Msg::AddRoutineCondition(RoutineCondition::Daytime));
    msg(s, Msg::AddRoutineCondition(RoutineCondition::DeviceState {
        target: "/home/entry/front-lock".to_owned(),
        schema: "lock@1".to_owned(),
        field: "locked".to_owned(),
        value: json!(true),
    }));
    let warm = crate::routine_choices::condition_sources(s)
        .into_iter()
        .find_map(|source| {
            source.states.into_iter().find(|state| {
                matches!(state, RoutineCondition::DeviceState { field, .. } if field == "celsius")
            })
        });
    if let Some(warm) = warm {
        msg(s, Msg::AddRoutineCondition(warm));
    }
    s.routine_builder.name = TextEdit::new("Only when it makes sense");
}

fn sample_report() -> DryRunReport {
    DryRunReport {
        flow_id: "flow-front-door-night".to_owned(),
        actions: vec![DryRunAction {
            step: "emit_actions[0]".to_owned(),
            kind: "emit_request".to_owned(),
            target_path: "/home/garden/patio-lights".to_owned(),
            schema: "switch@1".to_owned(),
            payload: json!({ "on": true }),
            deadline_ms: Some(5_000),
            at_ms: 0,
            at_timestamp: Some("2026-12-02T21:14:00Z".to_owned()),
            provenance: String::new(),
            unresolved: false,
        }],
        traces: vec![
            DryRunTrace {
                at_ms: 0,
                stage: "filter".to_owned(),
                detail: "all(any(field_equals open == true, field_equals contact == false), time_of_day 19:00 until Some(6):Some(0))".to_owned(),
                outcome: true,
            },
            DryRunTrace {
                at_ms: 0,
                stage: "script:delay".to_owned(),
                detail: "advanced virtual clock by 300000ms".to_owned(),
                outcome: true,
            },
        ],
        suppressed: vec![DryRunSuppressed {
            at_ms: 0,
            event_id: "ev-1".to_owned(),
            reason: "route_mismatch".to_owned(),
        }],
        events_considered: 24,
        triggers_matched: 1,
        truncated: false,
        error: None,
    }
}
