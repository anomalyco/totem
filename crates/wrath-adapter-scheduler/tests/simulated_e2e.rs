//! Simulated end-to-end tests for the scheduler adapter.
//!
//! A real hardened `wrath-core` bus is booted through `wrath-adapter-sdk`'s `TestHarness`. A
//! recording stub device answers the Requests the scheduler dispatches, and every instant is
//! delivered as an explicit `clock.tick@1` Fact, so the whole suite is deterministic.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use parking_lot::Mutex;
use serde_json::{json, Value};
use wrath_adapter_scheduler::config::SchedulerConfig;
use wrath_adapter_scheduler::schedule::{ScheduleConfig, SlotConfig};
use wrath_adapter_scheduler::schemas::{
    schedule_command, schedule_state, waste_collection, waste_reminder,
};
use wrath_adapter_scheduler::time::{MinuteOfDay, UtcOffset, Weekday, WeekdayMask};
use wrath_adapter_scheduler::waste::{
    Recurrence, WasteCollectionConfig, WasteKind, WasteScheduleConfig,
};
use wrath_adapter_scheduler::{build_scheduler_adapter, ActionConfig};
use wrath_adapter_sdk::schemas::{self as sdk_schemas, ClockTick};
use wrath_adapter_sdk::wrath_core::{BusAction, Path, PrincipalId, SchemaPattern};
use wrath_adapter_sdk::{AdapterApp, HandlerResponse, SdkResult, TestHarness};

const ADAPTER_NAME: &str = "scheduler";
const OWNED_PREFIX: &str = "/automation";
const SCHEDULE_PATH: &str = "/automation/morning";
const WASTE_PATH: &str = "/automation/waste/recycling";
const TICK_PATH: &str = "/clock/tick";
const LAMP_PATH: &str = "/devices/lamp";
const REMINDER_PATH: &str = "/devices/reminder";
const WAIT: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(400);

#[derive(Debug, Clone, PartialEq)]
struct Recorded {
    path: String,
    payload: Value,
}

type Records = Arc<Mutex<Vec<Recorded>>>;

fn dt(day: u32, hour: u32, minute: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, day, hour, minute, 0)
        .single()
        .expect("the fixed test instant is valid")
}

fn schedule_config() -> SchedulerConfig {
    let schedule = ScheduleConfig::new(SCHEDULE_PATH, "Morning", UtcOffset::utc()).with_slot(
        SlotConfig::new(
            "wake",
            WeekdayMask::from_days([Weekday::Monday]),
            MinuteOfDay::parse("07:00").expect("valid time"),
            MinuteOfDay::parse("08:00").expect("valid time"),
        )
        .with_action(ActionConfig::new(
            LAMP_PATH,
            "switch@1",
            json!({"on": true}),
        ))
        .with_end_action(ActionConfig::new(
            LAMP_PATH,
            "switch@1",
            json!({"on": false}),
        )),
    );
    SchedulerConfig::new()
        .with_adapter_name(ADAPTER_NAME)
        .with_owned_prefix(OWNED_PREFIX)
        .with_schedule(schedule)
}

fn waste_config() -> SchedulerConfig {
    let waste = WasteScheduleConfig::new("/automation/waste", "Waste", UtcOffset::utc())
        .with_collection(
            WasteCollectionConfig::new(
                "recycling",
                WasteKind::Recycling,
                "Recycling",
                Recurrence::Weekly {
                    weekday: Weekday::Monday,
                },
            )
            .with_collection_time(MinuteOfDay::parse("07:00").expect("valid time"))
            .with_reminder(1, MinuteOfDay::parse("18:00").expect("valid time"))
            .with_reminder_action(ActionConfig::new(
                REMINDER_PATH,
                "switch@1",
                json!({"on": true}),
            )),
        );
    SchedulerConfig::new()
        .with_adapter_name(ADAPTER_NAME)
        .with_owned_prefix(OWNED_PREFIX)
        .with_waste_schedule(waste)
}

fn stub_adapter() -> SdkResult<(Arc<AdapterApp>, Records)> {
    let records = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&records);
    let app = AdapterApp::builder("stub-devices", "/devices")?
        .version("0.1.0")
        .egress_none()
        .register_schemas([sdk_schemas::switch_schema()])
        .mount_thing(
            LAMP_PATH,
            vec![sdk_schemas::switch()],
            vec![sdk_schemas::switch()],
        )?
        .mount_thing(
            REMINDER_PATH,
            vec![sdk_schemas::switch()],
            vec![sdk_schemas::switch()],
        )?
        .on_request::<Value, _, _>(
            "/devices/**",
            sdk_schemas::switch(),
            move |request, payload| {
                let recorder = Arc::clone(&recorder);
                async move {
                    recorder.lock().push(Recorded {
                        path: request.path().as_str().to_owned(),
                        payload: payload.clone(),
                    });
                    Ok(HandlerResponse::with_schema(sdk_schemas::switch(), payload))
                }
            },
        )?
        .build()?;
    Ok((Arc::new(app), records))
}

fn pin_schedule_commands(harness: &TestHarness) -> SdkResult<()> {
    let adapter = PrincipalId::new(format!("/adapters/{ADAPTER_NAME}"))?;
    let schema = schedule_command();
    let thing_id = harness.pin_adapter_critical_thing(&adapter, SCHEDULE_PATH, schema.clone())?;
    harness.pin_thing(
        &PrincipalId::root(),
        BusAction::Request,
        thing_id,
        SchemaPattern::Exact(schema),
    )?;
    Ok(())
}

async fn boot(config: SchedulerConfig) -> SdkResult<(TestHarness, Records)> {
    let has_schedule = !config.schedules.is_empty();
    let harness = TestHarness::new();
    let (stub, records) = stub_adapter()?;
    harness.mount_app(stub).await?;
    let app = build_scheduler_adapter(config)?;
    harness.mount_app(app).await?;
    if has_schedule {
        pin_schedule_commands(&harness)?;
    }
    harness.drain_events();
    Ok((harness, records))
}

fn emit_tick(harness: &TestHarness, at: DateTime<Utc>, sequence: u64) -> SdkResult<()> {
    let path = Path::new(TICK_PATH)?;
    if harness.bus().paths().resolve(&path).is_none() {
        harness.register_thing(TICK_PATH, vec![sdk_schemas::clock_tick()], Vec::new())?;
    }
    let tick = ClockTick {
        schedule: "test".to_owned(),
        interval_ms: 0,
        sequence,
        emitted_at: at,
    };
    harness.emit(
        TICK_PATH,
        sdk_schemas::clock_tick(),
        serde_json::to_value(tick)?,
    )?;
    Ok(())
}

async fn wait_for_records(records: &Records, count: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while records.lock().len() < count {
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "expected {count} dispatched requests, saw {}",
                records.lock().len()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn assert_no_new_records(records: &Records, window: Duration) {
    let before = records.lock().len();
    tokio::time::sleep(window).await;
    assert_eq!(
        records.lock().len(),
        before,
        "a disabled or skipped transition must not dispatch a request"
    );
}

async fn assert_no_fact(
    harness: &TestHarness,
    path: &str,
    schema: wrath_adapter_sdk::wrath_core::SchemaName,
) {
    assert!(
        harness
            .next_fact_matching(path, schema, QUIET)
            .await
            .is_err(),
        "an unchanged schedule must not publish a new Fact"
    );
}

#[tokio::test]
async fn restart_preserves_commands_and_does_not_repeat_a_reminder() -> SdkResult<()> {
    let file = std::env::temp_dir().join(format!("scheduler-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let mut config = schedule_config();
    config.waste_schedules = waste_config().waste_schedules;
    config.state_file = Some(file.clone());
    let (first, records) = boot(config.clone()).await?;
    first.request(SCHEDULE_PATH, schedule_command(), json!({"action":"skip_next","slot":"wake"})).await?;
    emit_tick(&first, dt(6, 18, 0), 1)?;
    wait_for_records(&records, 1).await;
    first.shutdown();
    let (second, records) = boot(config.clone()).await?;
    emit_tick(&second, dt(6, 18, 30), 2)?;
    let state = second.next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT).await?;
    assert_eq!(state.payload["skip_next"], "wake");
    assert_no_fact(&second, WASTE_PATH, waste_reminder()).await;
    assert_no_new_records(&records, QUIET).await;
    second.request(SCHEDULE_PATH, schedule_command(), json!({"action":"disable"})).await?;
    second.shutdown();
    let (third, records) = boot(config).await?;
    emit_tick(&third, dt(6, 23, 0), 3)?;
    emit_tick(&third, dt(7, 7, 0), 4)?;
    assert_no_new_records(&records, QUIET).await;
    std::fs::remove_file(file)?;
    Ok(())
}

#[tokio::test]
async fn a_failed_checkpoint_is_retried_without_replaying_actions() -> SdkResult<()> {
    let dir = std::env::temp_dir().join(format!(
        "scheduler-{}",
        wrath_adapter_sdk::wrath_core::CorrelationId::mint()
    ));
    let file = dir.join("scheduler.json");
    let mut config = schedule_config();
    config.waste_schedules = waste_config().waste_schedules;
    config.state_file = Some(file.clone());
    let (harness, records) = boot(config).await?;

    // The missing directory prevents both schedule and reminder persistence.
    emit_tick(&harness, dt(6, 18, 0), 1)?;
    harness
        .next_fact_matching(WASTE_PATH, waste_reminder(), WAIT)
        .await?;
    wait_for_records(&records, 1).await;
    assert!(!file.exists());

    // Midnight changes the countdown, but opens no new slot or reminder.
    std::fs::create_dir(&dir)?;
    harness.drain_events();
    emit_tick(&harness, dt(7, 0, 0), 2)?;
    harness
        .next_fact_matching(WASTE_PATH, waste_collection(), WAIT)
        .await?;
    let saved: Value = serde_json::from_slice(&std::fs::read(&file)?)?;
    assert_eq!(saved["reminders"][WASTE_PATH], "recycling:2026-12-07");
    assert_eq!(
        saved["schedules"][SCHEDULE_PATH]["last_evaluated_epoch"],
        dt(7, 0, 0).timestamp()
    );
    emit_tick(&harness, dt(7, 7, 0), 3)?;
    wait_for_records(&records, 2).await;
    harness
        .next_event_matching(LAMP_PATH, sdk_schemas::switch(), WAIT)
        .await?;
    assert_no_fact(&harness, WASTE_PATH, waste_reminder()).await;
    harness.shutdown();
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn refused_tick_facts_are_retried_on_an_unchanged_tick() -> SdkResult<()> {
    use wrath_adapter_sdk::wrath_core::{Causality, Event, Origin};

    let mut config = schedule_config();
    config.waste_schedules = waste_config().waste_schedules;
    let (harness, records) = boot(config).await?;
    let id = harness.register_thing(TICK_PATH, vec![sdk_schemas::clock_tick()], Vec::new())?;
    let tick = Event::fact(
        id,
        Path::new(TICK_PATH)?,
        sdk_schemas::clock_tick(),
        serde_json::to_value(ClockTick {
            schedule: "test".to_owned(),
            interval_ms: 0,
            sequence: 1,
            emitted_at: dt(6, 18, 0),
        })?,
        PrincipalId::root(),
        Origin::Human,
    )
    .with_causality(Causality::with_hops(1));
    // Delivery consumes the last hop, so the bus rejects every derived fact.
    harness.bus().emit(tick)?;
    emit_tick(&harness, dt(6, 18, 1), 2)?;
    harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    harness
        .next_fact_matching(WASTE_PATH, waste_collection(), WAIT)
        .await?;
    let reminder = harness
        .next_fact_matching(WASTE_PATH, waste_reminder(), WAIT)
        .await?;
    assert_eq!(reminder.payload["triggered_at"], "2026-12-06T18:00:00Z");
    emit_tick(&harness, dt(7, 7, 0), 3)?;
    wait_for_records(&records, 1).await;
    harness
        .next_event_matching(LAMP_PATH, sdk_schemas::switch(), WAIT)
        .await?;
    Ok(())
}

#[tokio::test]
async fn weekly_slot_dispatches_start_and_end_actions() -> SdkResult<()> {
    let (harness, records) = boot(schedule_config()).await?;

    emit_tick(&harness, dt(6, 23, 0), 1)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], Value::Null);
    assert_eq!(state.payload["next_slot"], "wake");

    emit_tick(&harness, dt(7, 7, 0), 2)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], "wake");
    assert_eq!(state.payload["next_transition_kind"], "end");
    assert_eq!(
        state.payload["current_slot_started_at"],
        "2026-12-07T07:00:00Z"
    );
    wait_for_records(&records, 1).await;
    assert_eq!(records.lock()[0].path, LAMP_PATH);
    assert_eq!(records.lock()[0].payload, json!({"on": true}));

    emit_tick(&harness, dt(7, 8, 0), 3)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], Value::Null);
    wait_for_records(&records, 2).await;
    assert_eq!(records.lock()[1].path, LAMP_PATH);
    assert_eq!(records.lock()[1].payload, json!({"on": false}));

    Ok(())
}

#[tokio::test]
async fn skip_next_suppresses_only_the_named_occurrence() -> SdkResult<()> {
    let (harness, records) = boot(schedule_config()).await?;

    emit_tick(&harness, dt(6, 23, 0), 1)?;
    harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;

    let response = harness
        .request(
            SCHEDULE_PATH,
            schedule_command(),
            json!({"action": "skip_next", "slot": "wake"}),
        )
        .await?;
    assert_eq!(response.payload["skip_next"], "wake");
    harness.drain_events();

    emit_tick(&harness, dt(7, 7, 0), 2)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], "wake");
    assert_eq!(state.payload["current_slot_skipped"], true);
    assert_no_new_records(&records, QUIET).await;

    emit_tick(&harness, dt(7, 8, 0), 3)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], Value::Null);
    assert_no_new_records(&records, QUIET).await;

    emit_tick(&harness, dt(14, 7, 0), 4)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], "wake");
    assert_eq!(state.payload["current_slot_skipped"], false);
    wait_for_records(&records, 1).await;
    assert_eq!(records.lock()[0].payload, json!({"on": true}));

    Ok(())
}

#[tokio::test]
async fn disable_freezes_and_enable_adopts_without_replaying() -> SdkResult<()> {
    let (harness, records) = boot(schedule_config()).await?;

    emit_tick(&harness, dt(6, 23, 0), 1)?;
    harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;

    let response = harness
        .request(
            SCHEDULE_PATH,
            schedule_command(),
            json!({"action": "disable"}),
        )
        .await?;
    assert_eq!(response.payload["enabled"], false);
    harness.drain_events();

    emit_tick(&harness, dt(7, 7, 0), 2)?;
    assert_no_fact(&harness, SCHEDULE_PATH, schedule_state()).await;
    assert_no_new_records(&records, QUIET).await;

    let response = harness
        .request(
            SCHEDULE_PATH,
            schedule_command(),
            json!({"action": "enable"}),
        )
        .await?;
    assert_eq!(response.payload["enabled"], true);
    harness.drain_events();

    emit_tick(&harness, dt(7, 7, 30), 3)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], "wake");
    assert_no_new_records(&records, QUIET).await;

    emit_tick(&harness, dt(7, 8, 0), 4)?;
    let state = harness
        .next_fact_matching(SCHEDULE_PATH, schedule_state(), WAIT)
        .await?;
    assert_eq!(state.payload["current_slot"], Value::Null);
    wait_for_records(&records, 1).await;
    assert_eq!(records.lock()[0].payload, json!({"on": false}));

    Ok(())
}

#[tokio::test]
async fn waste_collection_reminds_once_and_publishes_a_countdown() -> SdkResult<()> {
    let (harness, records) = boot(waste_config()).await?;

    emit_tick(&harness, dt(6, 18, 0), 1)?;
    let collection = harness
        .next_fact_matching(WASTE_PATH, waste_collection(), WAIT)
        .await?;
    assert_eq!(collection.payload["next_date"], "2026-12-07");
    assert_eq!(collection.payload["days_until"], 1);
    assert_eq!(collection.payload["is_tomorrow"], true);
    assert_eq!(collection.payload["reminder_due"], true);
    let reminder = harness
        .next_fact_matching(WASTE_PATH, waste_reminder(), WAIT)
        .await?;
    assert_eq!(reminder.payload["collection_date"], "2026-12-07");
    assert_eq!(reminder.payload["days_until"], 1);
    wait_for_records(&records, 1).await;
    assert_eq!(records.lock()[0].path, REMINDER_PATH);
    assert_eq!(records.lock()[0].payload, json!({"on": true}));

    emit_tick(&harness, dt(6, 18, 30), 2)?;
    assert_no_fact(&harness, WASTE_PATH, waste_collection()).await;
    assert_no_fact(&harness, WASTE_PATH, waste_reminder()).await;
    assert_no_new_records(&records, QUIET).await;

    emit_tick(&harness, dt(7, 6, 59), 3)?;
    let collection = harness
        .next_fact_matching(WASTE_PATH, waste_collection(), WAIT)
        .await?;
    assert_eq!(collection.payload["is_today"], true);
    assert_eq!(collection.payload["days_until"], 0);

    emit_tick(&harness, dt(7, 7, 0), 4)?;
    let collection = harness
        .next_fact_matching(WASTE_PATH, waste_collection(), WAIT)
        .await?;
    assert_eq!(collection.payload["next_date"], "2026-12-14");
    assert_eq!(collection.payload["is_today"], false);
    assert_eq!(collection.payload["days_until"], 7);

    emit_tick(&harness, dt(7, 7, 0), 5)?;
    assert_no_fact(&harness, WASTE_PATH, waste_collection()).await;

    Ok(())
}
