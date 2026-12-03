//! Public-surface tests for the waste collection engine.
//!
//! The configuration is the documented JSON shape, the clock is an explicit instant, and the
//! offset is `+01:00` so every assertion would fail if the engine quietly treated local time as
//! UTC.

use serde_json::json;
use totem_adapter_scheduler::time::{local_epoch_secs, CivilDate, MinuteOfDay, UtcOffset};
use totem_adapter_scheduler::waste::{reconcile, WasteKind, WasteScheduleConfig, WasteState};

fn local(day: u8, hour: u8, minute: u8) -> i64 {
    local_epoch_secs(
        CivilDate::new(2026, 12, day).expect("valid date"),
        MinuteOfDay::from_hour_minute(hour, minute).expect("valid time"),
        UtcOffset::from_minutes(60).expect("valid offset"),
    )
    .expect("valid instant")
}

fn config() -> WasteScheduleConfig {
    serde_json::from_value(json!({
        "path": "/automation/waste",
        "name": "Waste",
        "utc_offset": "+01:00",
        "holiday_shift_days": 1,
        "holidays": ["2026-12-07"],
        "collections": [
            {
                "key": "recycling",
                "kind": "recycling",
                "label": "Recycling",
                "recurrence": { "type": "weekly", "weekday": "monday" },
                "collection_time": "07:00",
                "reminder_days_before": 1,
                "reminder_time": "18:00",
                "reminder_actions": [
                    {
                        "target_path": "/devices/reminder",
                        "schema": "switch@1",
                        "payload": { "on": true }
                    }
                ]
            }
        ]
    }))
    .expect("the documented configuration shape must deserialize")
}

#[test]
fn a_holiday_shift_is_reported_and_moves_the_countdown() {
    let config = config();
    config.validate().expect("valid configuration");
    let collection = &config.collections[0];
    let outcome = reconcile(&config, collection, &WasteState::default(), local(6, 12, 0))
        .expect("a collection");

    assert_eq!(outcome.view.kind, WasteKind::Recycling);
    assert_eq!(outcome.view.raw_date, "2026-12-07");
    assert_eq!(outcome.view.next_date, "2026-12-08");
    assert!(outcome.view.shifted);
    assert_eq!(outcome.view.days_until, 2);
    assert!(!outcome.view.is_today);
    assert!(!outcome.view.is_tomorrow);
    assert!(outcome.view.is_this_week);
    assert_eq!(outcome.view.holiday_shift_days, 1);
    assert_eq!(
        outcome.view.collection_at.as_deref(),
        Some("2026-12-08T07:00:00+01:00")
    );
    assert_eq!(outcome.view.path, "/automation/waste/recycling");
}

#[test]
fn the_reminder_fires_once_and_dispatches_its_actions() {
    let config = config();
    let collection = &config.collections[0];
    let state = reconcile(&config, collection, &WasteState::default(), local(6, 12, 0))
        .expect("a collection")
        .state;

    let before = reconcile(&config, collection, &state, local(7, 17, 0)).expect("a collection");
    assert!(!before.view.reminder_due);
    assert!(before.reminder.is_none());
    assert!(before.effects.is_empty());

    let due = reconcile(&config, collection, &before.state, local(7, 18, 0)).expect("a collection");
    assert!(due.view.reminder_due);
    let reminder = due.reminder.expect("a reminder");
    assert_eq!(reminder.collection_date, "2026-12-08");
    assert_eq!(reminder.days_until, 1);
    assert_eq!(due.effects.len(), 1);
    assert_eq!(due.effects[0].target_path, "/devices/reminder");

    let again = reconcile(&config, collection, &due.state, local(7, 19, 0)).expect("a collection");
    assert!(again.reminder.is_none());
    assert!(again.effects.is_empty());
}

#[test]
fn is_today_flips_at_the_collection_time() {
    let config = config();
    let collection = &config.collections[0];
    let state = reconcile(&config, collection, &WasteState::default(), local(6, 12, 0))
        .expect("a collection")
        .state;

    let today = reconcile(&config, collection, &state, local(8, 6, 59)).expect("a collection");
    assert!(today.view.is_today);
    assert_eq!(today.view.days_until, 0);

    let passed =
        reconcile(&config, collection, &today.state, local(8, 7, 0)).expect("a collection");
    assert!(!passed.view.is_today);
    assert_eq!(passed.view.next_date, "2026-12-14");
    assert_eq!(passed.view.days_until, 6);
}

#[test]
fn biweekly_and_monthly_rules_deserialize() {
    let biweekly = json!({
        "path": "/automation/waste",
        "name": "Waste",
        "utc_offset": "Z",
        "collections": [{
            "key": "trash",
            "kind": "trash",
            "label": "Trash",
            "recurrence": {
                "type": "biweekly",
                "weekday": "wednesday",
                "anchor": "2026-12-02"
            },
            "collection_time": "06:30"
        }]
    });
    let config: WasteScheduleConfig = serde_json::from_value(biweekly).expect("biweekly shape");
    config.validate().expect("valid biweekly configuration");

    let monthly = json!({
        "path": "/automation/waste",
        "name": "Waste",
        "utc_offset": "Z",
        "collections": [{
            "key": "compost",
            "kind": "compost",
            "label": "Compost",
            "recurrence": {
                "type": "monthly_nth_weekday",
                "weekday": "friday",
                "nth": "last"
            },
            "collection_time": "08:00"
        }]
    });
    let config: WasteScheduleConfig = serde_json::from_value(monthly).expect("monthly shape");
    config.validate().expect("valid monthly configuration");
}
