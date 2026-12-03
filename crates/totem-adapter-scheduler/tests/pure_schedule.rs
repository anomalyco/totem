//! Public-surface tests for the weekly schedule engine.
//!
//! These tests go through the same `serde` configuration shape a daemon reads from disk, then
//! drive the engine with explicit UTC instants. No bus, no runtime and no wall clock is involved.

use serde_json::json;
use totem_adapter_scheduler::schedule::{
    apply_command, reconcile, view_at, ScheduleAction, ScheduleCommand, ScheduleConfig,
    SchedulerState,
};
use totem_adapter_scheduler::time::{local_epoch_secs, CivilDate, MinuteOfDay, UtcOffset};

fn instant(day: u8, hour: u8, minute: u8) -> i64 {
    local_epoch_secs(
        CivilDate::new(2026, 12, day).expect("valid date"),
        MinuteOfDay::from_hour_minute(hour, minute).expect("valid time"),
        UtcOffset::from_minutes(60).expect("valid offset"),
    )
    .expect("valid instant")
}

fn config() -> ScheduleConfig {
    serde_json::from_value(json!({
        "path": "/automation/morning",
        "name": "Morning",
        "utc_offset": "+01:00",
        "enabled": true,
        "slots": [
            {
                "id": "wake",
                "name": "Wake up",
                "days": "mon-fri",
                "start": "07:00",
                "end": "09:00",
                "actions": [
                    {
                        "target_path": "/devices/thermostat",
                        "schema": "thermostat.setpoint@1",
                        "payload": { "heat": 21.0, "cool": 24.0 }
                    }
                ],
                "end_actions": [
                    {
                        "target_path": "/devices/thermostat",
                        "schema": "thermostat.setpoint@1",
                        "payload": { "heat": 17.0, "cool": 27.0 }
                    }
                ]
            }
        ]
    }))
    .expect("the documented configuration shape must deserialize")
}

#[test]
fn a_weekday_slot_publishes_its_next_transition() {
    let config = config();
    config.validate().expect("valid configuration");
    let state = reconcile(
        &config,
        &SchedulerState::initial(&config),
        instant(6, 20, 0),
    )
    .state;

    let view = view_at(&config, &state, Some(instant(6, 20, 0)));
    assert_eq!(view.schedule, "Morning");
    assert_eq!(view.utc_offset, "+01:00");
    assert_eq!(view.slot_ids, vec!["wake".to_owned()]);
    assert_eq!(view.current_slot, None);
    assert_eq!(view.next_slot.as_deref(), Some("wake"));
    assert_eq!(view.next_slot_name.as_deref(), Some("Wake up"));
    assert_eq!(view.next_transition_kind.as_deref(), Some("start"));
    assert_eq!(
        view.next_transition_at.as_deref(),
        Some("2026-12-07T07:00:00+01:00")
    );
}

#[test]
fn a_transition_returns_the_actions_in_order() {
    let config = config();
    let state = reconcile(
        &config,
        &SchedulerState::initial(&config),
        instant(6, 20, 0),
    )
    .state;
    let started = reconcile(&config, &state, instant(7, 7, 0));
    assert_eq!(started.effects.len(), 1);
    assert_eq!(started.effects[0].target_path, "/devices/thermostat");
    assert_eq!(started.effects[0].schema, "thermostat.setpoint@1");
    assert_eq!(started.effects[0].payload["heat"], json!(21.0));

    let ended = reconcile(&config, &started.state, instant(7, 9, 0));
    assert_eq!(ended.effects.len(), 1);
    assert_eq!(ended.effects[0].payload["heat"], json!(17.0));
}

#[test]
fn disable_and_clear_skip_are_pure_state_commands() {
    let config = config();
    let state = reconcile(
        &config,
        &SchedulerState::initial(&config),
        instant(6, 20, 0),
    )
    .state;

    let skipped = apply_command(
        &config,
        &state,
        &ScheduleCommand::new(ScheduleAction::SkipNext, Some("wake".to_owned())),
    )
    .expect("valid skip");
    assert_eq!(
        skipped.skip_next.as_ref().and_then(|s| s.slot_id.clone()),
        Some("wake".to_owned())
    );

    let cleared = apply_command(
        &config,
        &skipped,
        &ScheduleCommand::new(ScheduleAction::ClearSkip, None),
    )
    .expect("valid clear");
    assert!(cleared.skip_next.is_none());

    let disabled = apply_command(
        &config,
        &cleared,
        &ScheduleCommand::new(ScheduleAction::Disable, None),
    )
    .expect("valid disable");
    assert!(!disabled.enabled);
    let view = view_at(&config, &disabled, Some(instant(6, 20, 0)));
    assert!(!view.enabled);
    assert_eq!(view.next_transition_at, None);
}

#[test]
fn bad_serialized_shapes_are_rejected_at_the_pure_boundary() {
    let bad_range = json!({
        "path": "/automation/bad",
        "name": "Bad",
        "utc_offset": "+01:00",
        "slots": [{
            "id": "bad",
            "days": "mon",
            "start": "23:00",
            "end": "23:00"
        }]
    });
    let config: ScheduleConfig = serde_json::from_value(bad_range).expect("shape is valid JSON");
    assert!(config.validate().is_err());

    let bad_offset = json!({
        "path": "/automation/bad",
        "name": "Bad",
        "utc_offset": "+15:00",
        "slots": []
    });
    assert!(serde_json::from_value::<ScheduleConfig>(bad_offset).is_err());
}
