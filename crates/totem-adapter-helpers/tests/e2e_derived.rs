//! End-to-end proof of the DERIVED SENSORS: `utility.meter@1` and `derived.aggregate@1`.
//!
//! Every assertion goes through a real hardened `totem-core` bus via the SDK `TestHarness`:
//! source readings are plain Facts on another Thing's path, the derived sensor answers with its
//! own retained Fact on its own path, and cycle rollover is driven by explicit `clock.tick@1`
//! Facts rather than by sleeping.

mod common;

use std::time::Duration;

use chrono::Duration as ChronoDuration;
use serde_json::{json, Value};
use totem_adapter_helpers::aggregate_sensor::{AggregateSensorConfig, AggregateSource};
use totem_adapter_helpers::config::MAX_CLOCK_SKEW_SECS_CEILING;
use totem_adapter_helpers::schemas::{
    derived_aggregate, energy_kwh, power_watts, utility_meter, utility_meter_request,
    AggregateState, MeterCycle, UtilityMeterState,
};
use totem_adapter_helpers::utility_meter::{MeterSource, UtilityMeterConfig};
use totem_adapter_helpers::HelpersConfig;
use totem_adapter_sdk::schemas::temperature;
use totem_adapter_sdk::{SdkResult, TestHarness};
use totem_core::EventKind;

/// Monotonic energy counter the meters observe.
const GRID: &str = "/home/energy/grid";
/// Monotonic power totalizer the watts meter observes.
const SOLAR: &str = "/home/energy/solar";
/// Daily meter Thing.
const DAILY: &str = "/helpers/grid_daily";
/// Weekly meter Thing.
const WEEKLY: &str = "/helpers/grid_weekly";
/// Monthly meter Thing.
const MONTHLY: &str = "/helpers/grid_monthly";
/// Power meter Thing.
const POWER: &str = "/helpers/solar_power";

/// Temperature sources the aggregate sensor observes.
const TEMP_A: &str = "/home/downstairs/temperature";
const TEMP_B: &str = "/home/upstairs/temperature";
const TEMP_C: &str = "/home/outside/temperature";
/// Aggregate sensor Thing.
const AGGREGATE: &str = "/helpers/temperature_aggregate";

/// Tolerance for float comparisons on the bus.
const TOLERANCE: f64 = 1e-9;

/// How long a "nothing must happen" assertion waits.
const QUIET: Duration = Duration::from_millis(400);

// ---------------------------------------------------------------------------
// Private scaffolding
// ---------------------------------------------------------------------------

fn assert_close(actual: f64, expected: f64, what: &str) {
    assert!(
        (actual - expected).abs() <= TOLERANCE,
        "{what}: expected {expected}, got {actual}"
    );
}

fn as_meter(payload: Value) -> UtilityMeterState {
    serde_json::from_value(payload).expect("utility.meter@1 payload must match UtilityMeterState")
}

fn as_aggregate(payload: Value) -> AggregateState {
    serde_json::from_value(payload).expect("derived.aggregate@1 payload must match AggregateState")
}

/// Registers the source counter Thing and mounts a Helpers adapter owning one meter over it.
async fn mount_meter(harness: &TestHarness, meter_path: &str, cycle: MeterCycle) -> SdkResult<()> {
    harness.register_thing(GRID, vec![energy_kwh()], Vec::new())?;
    // Time travel is a test-only affordance: these tests drive a cycle rollover with a tick
    // days ahead, so the tolerated clock skew is widened to the hard ceiling. The production
    // default is 300 seconds, and `e2e_concurrency.rs` proves that default refuses a tick a
    // week ahead.
    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_max_clock_skew_secs(MAX_CLOCK_SKEW_SECS_CEILING)
            .with_utility_meter(UtilityMeterConfig::new(
                meter_path,
                "Grid Total",
                GRID,
                MeterSource::EnergyKwh,
                cycle,
            )),
    )?;
    common::mount_helpers(harness, app).await
}

/// Emits one `energy.kwh@1` reading on the source Thing.
fn emit_kwh(harness: &TestHarness, kwh: f64) {
    harness
        .emit(GRID, energy_kwh(), json!({ "kwh": kwh }))
        .expect("source fact must be accepted");
}

/// Awaits the next meter Fact whose `samples` equals `samples`.
async fn meter_with_samples(
    harness: &TestHarness,
    meter_path: &str,
    samples: u64,
) -> UtilityMeterState {
    let payload = common::expect_fact_where(harness, meter_path, utility_meter(), move |p| {
        p["samples"].as_u64() == Some(samples)
    })
    .await;
    as_meter(payload)
}

/// Emits a first reading and waits until the meter has published the baseline state.
async fn prime_meter(harness: &TestHarness, meter_path: &str, first: f64) -> UtilityMeterState {
    emit_kwh(harness, first);
    meter_with_samples(harness, meter_path, 1).await
}

fn aggregate_config() -> AggregateSensorConfig {
    AggregateSensorConfig::new(
        AGGREGATE,
        "Temperature Aggregate",
        vec![
            AggregateSource::temperature(TEMP_A),
            AggregateSource::temperature(TEMP_B),
            AggregateSource::temperature(TEMP_C),
        ],
    )
    .with_unit("°C")
}

fn register_temperature_sources(harness: &TestHarness) -> SdkResult<()> {
    for path in [TEMP_A, TEMP_B, TEMP_C] {
        harness.register_thing(path, vec![temperature()], Vec::new())?;
    }
    Ok(())
}

/// Registers the three temperature Things and mounts an adapter owning one aggregate sensor.
async fn mount_aggregate(harness: &TestHarness) -> SdkResult<()> {
    register_temperature_sources(harness)?;
    let app = common::helpers_app(
        HelpersConfig::new("/helpers").with_aggregate_sensor(aggregate_config()),
    )?;
    common::mount_helpers(harness, app).await
}

fn emit_celsius(harness: &TestHarness, path: &str, celsius: f64) {
    harness
        .emit(path, temperature(), json!({ "celsius": celsius }))
        .expect("temperature fact must be accepted");
}

/// Awaits the next aggregate Fact whose `count` equals `count`.
async fn aggregate_with_count(harness: &TestHarness, count: u64) -> AggregateState {
    let payload = common::expect_fact_where(harness, AGGREGATE, derived_aggregate(), move |p| {
        p["count"].as_u64() == Some(count)
    })
    .await;
    as_aggregate(payload)
}

// ---------------------------------------------------------------------------
// Utility meter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn meter_starts_at_zero_for_the_current_cycle() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");

    let initial = as_meter(common::expect_fact(&harness, DAILY, utility_meter()).await);

    assert_close(initial.total, 0.0, "initial total");
    assert_eq!(initial.unit, "kWh");
    assert_eq!(initial.cycle, MeterCycle::Daily);
    assert_eq!(initial.samples, 0);
    assert_eq!(initial.resets, 0);
    assert_eq!(initial.last_source_value, None);
    assert!(
        initial.cycle_start < initial.cycle_end,
        "cycle bounds must be a forward interval: {:?}..{:?}",
        initial.cycle_start,
        initial.cycle_end
    );

    // The initial state is retained, so a late subscriber sees it.
    let retained = common::retained_payload(&harness, DAILY, &utility_meter())
        .expect("initial meter state must be retained");
    assert_eq!(as_meter(retained), initial);
}

#[tokio::test]
async fn first_source_reading_only_establishes_the_baseline() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");
    let _initial = common::expect_fact(&harness, DAILY, utility_meter()).await;

    emit_kwh(&harness, 100.0);
    let fact = common::expect_event_where(&harness, DAILY, utility_meter(), |p| p["samples"] == 1).await;
    let state = as_meter(fact.payload);
    assert!((state.cycle_start..state.cycle_end).contains(&fact.timestamp));
    assert_close(state.total, 0.0, "total after baseline");
    assert_eq!(state.last_source_value, Some(100.0));
    assert_eq!(state.samples, 1);
    assert_eq!(state.resets, 0);
}

#[tokio::test]
async fn monotonic_readings_accumulate_their_deltas() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");
    let _initial = common::expect_fact(&harness, DAILY, utility_meter()).await;
    prime_meter(&harness, DAILY, 100.0).await;

    emit_kwh(&harness, 105.0);
    let after_first_delta = meter_with_samples(&harness, DAILY, 2).await;
    assert_close(after_first_delta.total, 5.0, "total after +5");

    emit_kwh(&harness, 110.0);
    let after_second_delta = meter_with_samples(&harness, DAILY, 3).await;
    assert_close(after_second_delta.total, 10.0, "total after +5 again");
    assert_eq!(after_second_delta.samples, 3);
    assert_eq!(after_second_delta.resets, 0);
    assert_eq!(after_second_delta.last_source_value, Some(110.0));
}

#[tokio::test]
async fn an_unchanged_reading_adds_nothing() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");
    let _initial = common::expect_fact(&harness, DAILY, utility_meter()).await;
    prime_meter(&harness, DAILY, 100.0).await;

    emit_kwh(&harness, 105.0);
    let before = meter_with_samples(&harness, DAILY, 2).await;
    assert_close(before.total, 5.0, "total before the repeat");

    emit_kwh(&harness, 105.0);
    let after = meter_with_samples(&harness, DAILY, 3).await;

    assert_close(after.total, 5.0, "an unchanged reading must add nothing");
    assert!(after.total >= 0.0, "total must never be negative");
    assert_eq!(after.resets, 0, "an unchanged reading is not a reset");
    assert_eq!(after.last_source_value, Some(105.0));
}

#[tokio::test]
async fn a_meter_reset_never_produces_a_negative_spike() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");
    let _initial = common::expect_fact(&harness, DAILY, utility_meter()).await;
    prime_meter(&harness, DAILY, 100.0).await;

    emit_kwh(&harness, 110.0);
    let before = meter_with_samples(&harness, DAILY, 2).await;
    assert_close(before.total, 10.0, "total before the source reset");
    assert_eq!(before.last_source_value, Some(110.0));

    // The source counter was replaced: it now reads far below the baseline.
    emit_kwh(&harness, 3.0);
    let reset = meter_with_samples(&harness, DAILY, 3).await;

    assert_eq!(reset.resets, 1, "a backwards reading counts one reset");
    assert_close(reset.total, 13.0, "the new absolute reading is added");
    assert!(reset.total >= 0.0, "total must never be negative");
    assert_eq!(reset.last_source_value, Some(3.0));

    // Accumulation continues normally from the new baseline.
    emit_kwh(&harness, 8.0);
    let after = meter_with_samples(&harness, DAILY, 4).await;
    assert_close(after.total, 18.0, "delta from the new baseline");
    assert_eq!(after.resets, 1);
    assert_eq!(after.last_source_value, Some(8.0));
}

#[tokio::test]
async fn a_non_numeric_or_non_finite_source_reading_is_ignored() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");
    let _initial = common::expect_fact(&harness, DAILY, utility_meter()).await;
    let before = prime_meter(&harness, DAILY, 100.0).await;

    harness
        .emit(GRID, energy_kwh(), json!({ "kwh": "oops" }))
        .expect("string reading must reach the bus");
    harness
        .emit(GRID, energy_kwh(), json!({ "kwh": null }))
        .expect("null reading must reach the bus");

    harness.drain_events();
    common::assert_no_fact(&harness, DAILY, utility_meter(), QUIET).await;

    let after = common::retained_payload(&harness, DAILY, &utility_meter())
        .expect("meter state must stay retained");
    assert_eq!(
        as_meter(after),
        before,
        "a non-numeric reading must not change meter state"
    );

    // The observer is still alive and still accumulating.
    emit_kwh(&harness, 102.0);
    let next = meter_with_samples(&harness, DAILY, 2).await;
    assert_close(next.total, 2.0, "the meter keeps working after bad input");
}

#[tokio::test]
async fn daily_rollover_resets_the_total_but_keeps_the_baseline() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");
    let _initial = common::expect_fact(&harness, DAILY, utility_meter()).await;
    prime_meter(&harness, DAILY, 100.0).await;

    emit_kwh(&harness, 110.0);
    let before = meter_with_samples(&harness, DAILY, 2).await;
    assert_close(before.total, 10.0, "total before the rollover");

    common::emit_tick_at(
        &harness,
        "/clock/tick",
        before.cycle_start + ChronoDuration::days(2),
        1,
    )
    .expect("tick must be accepted");

    let rolled = meter_with_samples(&harness, DAILY, 0).await;
    assert_close(rolled.total, 0.0, "rollover zeroes the total");
    assert_eq!(rolled.resets, 0, "rollover zeroes the reset count");
    assert!(
        rolled.cycle_start > before.cycle_start,
        "rollover must move the cycle forward: {:?} -> {:?}",
        before.cycle_start,
        rolled.cycle_start
    );
    assert_eq!(
        rolled.last_source_value, before.last_source_value,
        "rollover must keep the source baseline"
    );

    // Keeping the baseline means the first reading of the new cycle contributes only its delta.
    emit_kwh(&harness, 112.0);
    let first_of_new_cycle = meter_with_samples(&harness, DAILY, 1).await;
    assert_close(
        first_of_new_cycle.total,
        2.0,
        "no spike at the cycle boundary",
    );
}

#[tokio::test]
async fn a_weekly_cycle_rolls_over_only_past_its_own_boundary() {
    let harness = TestHarness::new();
    mount_meter(&harness, WEEKLY, MeterCycle::Weekly)
        .await
        .expect("meter must mount");
    let initial = as_meter(common::expect_fact(&harness, WEEKLY, utility_meter()).await);
    assert_eq!(initial.cycle, MeterCycle::Weekly);

    prime_meter(&harness, WEEKLY, 100.0).await;
    emit_kwh(&harness, 110.0);
    let before = meter_with_samples(&harness, WEEKLY, 2).await;
    assert_close(before.total, 10.0, "total before any tick");

    // A tick one hour before the cycle ends must not roll anything over.
    harness.drain_events();
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        before.cycle_end - ChronoDuration::hours(1),
        1,
    )
    .expect("tick must be accepted");
    common::assert_no_fact(&harness, WEEKLY, utility_meter(), QUIET).await;
    let unchanged = as_meter(
        common::retained_payload(&harness, WEEKLY, &utility_meter())
            .expect("weekly meter state must stay retained"),
    );
    assert_eq!(unchanged, before, "a tick inside the cycle is a no-op");

    // Eight days ahead is past the weekly boundary.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        before.cycle_start + ChronoDuration::days(8),
        2,
    )
    .expect("tick must be accepted");

    let rolled = meter_with_samples(&harness, WEEKLY, 0).await;
    assert_close(rolled.total, 0.0, "weekly rollover zeroes the total");
    assert!(rolled.cycle_start > before.cycle_start);
    assert_eq!(rolled.last_source_value, before.last_source_value);
}

#[tokio::test]
async fn a_monthly_cycle_rolls_over_only_past_its_own_boundary() {
    let harness = TestHarness::new();
    mount_meter(&harness, MONTHLY, MeterCycle::Monthly)
        .await
        .expect("meter must mount");
    let initial = as_meter(common::expect_fact(&harness, MONTHLY, utility_meter()).await);
    assert_eq!(initial.cycle, MeterCycle::Monthly);

    prime_meter(&harness, MONTHLY, 100.0).await;
    emit_kwh(&harness, 110.0);
    let before = meter_with_samples(&harness, MONTHLY, 2).await;
    assert_close(before.total, 10.0, "total before any tick");

    harness.drain_events();
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        before.cycle_end - ChronoDuration::hours(1),
        1,
    )
    .expect("tick must be accepted");
    common::assert_no_fact(&harness, MONTHLY, utility_meter(), QUIET).await;

    // Forty days ahead is past the monthly boundary.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        before.cycle_start + ChronoDuration::days(40),
        2,
    )
    .expect("tick must be accepted");

    let rolled = meter_with_samples(&harness, MONTHLY, 0).await;
    assert_close(rolled.total, 0.0, "monthly rollover zeroes the total");
    assert!(rolled.cycle_start > before.cycle_start);
    assert_eq!(rolled.last_source_value, before.last_source_value);
}

#[tokio::test]
async fn meter_reset_request_zeroes_the_cycle_but_keeps_the_baseline() {
    let harness = TestHarness::new();
    mount_meter(&harness, DAILY, MeterCycle::Daily)
        .await
        .expect("meter must mount");
    let _initial = common::expect_fact(&harness, DAILY, utility_meter()).await;
    prime_meter(&harness, DAILY, 100.0).await;
    emit_kwh(&harness, 110.0);
    let before = meter_with_samples(&harness, DAILY, 2).await;
    assert_close(before.total, 10.0, "total before the reset request");

    let response = harness
        .request(DAILY, utility_meter_request(), json!({ "action": "reset" }))
        .await
        .expect("reset request must be routed");
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "expected a Response, got {:?}",
        response.kind
    );
    assert_eq!(response.schema, utility_meter());
    let answered = as_meter(response.payload);
    assert_close(answered.total, 0.0, "reset zeroes the total");
    assert_eq!(answered.samples, 0);
    assert_eq!(answered.resets, 0);
    assert_eq!(
        answered.last_source_value, before.last_source_value,
        "reset must keep the source baseline"
    );

    // The next reading contributes only its delta from the retained baseline.
    emit_kwh(&harness, 112.0);
    let after = meter_with_samples(&harness, DAILY, 1).await;
    assert_close(after.total, 2.0, "only the delta lands after a reset");
}

#[tokio::test]
async fn a_meter_cannot_read_itself() {
    let config = HelpersConfig::new("/helpers").with_utility_meter(UtilityMeterConfig::new(
        "/helpers/self_meter",
        "Self Meter",
        "/helpers/self_meter",
        MeterSource::EnergyKwh,
        MeterCycle::Daily,
    ));

    let err = match common::helpers_app(config) {
        Ok(_) => panic!("a self-reading meter must be refused at build time"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("cannot read itself"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn a_power_meter_counts_energy_not_watts() {
    let harness = TestHarness::new();
    harness
        .register_thing(SOLAR, vec![power_watts()], Vec::new())
        .expect("source thing must register");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_utility_meter(
        UtilityMeterConfig::new(
            POWER,
            "Solar Power",
            SOLAR,
            MeterSource::PowerWatts,
            MeterCycle::Daily,
        ),
    ))
    .expect("power meter must build");
    common::mount_helpers(&harness, app)
        .await
        .expect("power meter must mount");

    let initial = as_meter(common::expect_fact(&harness, POWER, utility_meter()).await);
    assert_eq!(initial.unit, "kWh");

    harness
        .emit(SOLAR, power_watts(), json!({ "watts": 500.0 }))
        .expect("source fact must be accepted");
    let first = meter_with_samples(&harness, POWER, 1).await;
    assert_close(first.total, 0.0, "no time has passed at the first reading");
    assert_eq!(first.last_source_value, Some(500.0));

    // A rise from 500 W to 575 W is not 75 of anything: only the energy drawn in the moment
    // between the two readings counts, far below a watt-hour.
    harness
        .emit(SOLAR, power_watts(), json!({ "watts": 575.0 }))
        .expect("source fact must be accepted");
    let second = meter_with_samples(&harness, POWER, 2).await;
    assert!(second.total < 0.001, "counted watts as energy: {}", second.total);
    assert_eq!(second.unit, "kWh");

    // Power falling is not a counter reset.
    harness
        .emit(SOLAR, power_watts(), json!({ "watts": 100.0 }))
        .expect("source fact must be accepted");
    let third = meter_with_samples(&harness, POWER, 3).await;
    assert!(third.total < 0.001, "a drop in power was added: {}", third.total);
    assert_eq!(third.resets, 0);
}

// ---------------------------------------------------------------------------
// Aggregate sensor
// ---------------------------------------------------------------------------

#[tokio::test]
async fn aggregate_sensor_starts_empty() {
    let harness = TestHarness::new();
    mount_aggregate(&harness)
        .await
        .expect("aggregate sensor must mount");

    let initial = as_aggregate(common::expect_fact(&harness, AGGREGATE, derived_aggregate()).await);

    assert_eq!(initial.count, 0);
    assert_close(initial.sum, 0.0, "empty sum");
    assert!(initial.sources.is_empty(), "no source has reported yet");
    assert_eq!(initial.min, None);
    assert_eq!(initial.max, None);
    assert_eq!(initial.mean, None);
    assert_eq!(initial.unit.as_deref(), Some("°C"));

    let retained = common::retained_payload(&harness, AGGREGATE, &derived_aggregate())
        .expect("initial aggregate state must be retained");
    assert_eq!(as_aggregate(retained), initial);
}

#[tokio::test]
async fn aggregate_sensor_computes_min_max_mean_and_sum_live() {
    let harness = TestHarness::new();
    mount_aggregate(&harness)
        .await
        .expect("aggregate sensor must mount");
    let _initial = common::expect_fact(&harness, AGGREGATE, derived_aggregate()).await;

    emit_celsius(&harness, TEMP_A, 20.0);
    emit_celsius(&harness, TEMP_B, 25.0);
    emit_celsius(&harness, TEMP_C, 30.0);

    let state = aggregate_with_count(&harness, 3).await;

    assert_eq!(state.count, 3);
    assert_close(state.min.expect("min"), 20.0, "min");
    assert_close(state.max.expect("max"), 30.0, "max");
    assert_close(state.mean.expect("mean"), 25.0, "mean");
    assert_close(state.sum, 75.0, "sum");

    // `sources` is a BTreeMap, so the keys come back in deterministic sorted path order.
    let keys: Vec<&str> = state.sources.keys().map(String::as_str).collect();
    assert_eq!(keys, vec![TEMP_A, TEMP_C, TEMP_B]);
    assert_close(state.sources[TEMP_A], 20.0, "source A");
    assert_close(state.sources[TEMP_B], 25.0, "source B");
    assert_close(state.sources[TEMP_C], 30.0, "source C");
}

#[tokio::test]
async fn aggregate_sensor_tracks_only_sources_that_reported() {
    let harness = TestHarness::new();
    mount_aggregate(&harness)
        .await
        .expect("aggregate sensor must mount");
    let _initial = common::expect_fact(&harness, AGGREGATE, derived_aggregate()).await;

    emit_celsius(&harness, TEMP_A, 20.0);
    emit_celsius(&harness, TEMP_C, 30.0);

    let state = aggregate_with_count(&harness, 2).await;

    assert_eq!(state.count, 2);
    assert_eq!(state.sources.len(), 2, "exactly the reporting sources");
    assert!(state.sources.contains_key(TEMP_A));
    assert!(state.sources.contains_key(TEMP_C));
    assert!(!state.sources.contains_key(TEMP_B));
    assert_close(state.min.expect("min"), 20.0, "min");
    assert_close(state.max.expect("max"), 30.0, "max");
    assert_close(state.mean.expect("mean"), 25.0, "mean");
    assert_close(state.sum, 50.0, "sum");

    // The silent source never fills itself in.
    harness.drain_events();
    common::assert_no_fact(&harness, AGGREGATE, derived_aggregate(), QUIET).await;
}

#[tokio::test]
async fn aggregate_sensor_ignores_non_numeric_readings() {
    let harness = TestHarness::new();
    mount_aggregate(&harness)
        .await
        .expect("aggregate sensor must mount");
    let _initial = common::expect_fact(&harness, AGGREGATE, derived_aggregate()).await;

    emit_celsius(&harness, TEMP_A, 20.0);
    let before = aggregate_with_count(&harness, 1).await;

    harness
        .emit(TEMP_B, temperature(), json!({ "celsius": "warm" }))
        .expect("string reading must reach the bus");
    harness
        .emit(TEMP_C, temperature(), json!({ "unit": "C" }))
        .expect("reading without the field must reach the bus");

    harness.drain_events();
    common::assert_no_fact(&harness, AGGREGATE, derived_aggregate(), QUIET).await;

    let after = as_aggregate(
        common::retained_payload(&harness, AGGREGATE, &derived_aggregate())
            .expect("aggregate state must stay retained"),
    );
    assert_eq!(after, before, "a non-numeric reading must not aggregate");

    // The observers are still alive.
    emit_celsius(&harness, TEMP_B, 30.0);
    let next = aggregate_with_count(&harness, 2).await;
    assert_close(next.sum, 50.0, "the sensor keeps working after bad input");
}

#[tokio::test]
async fn aggregate_sensor_updates_when_a_source_changes() {
    let harness = TestHarness::new();
    mount_aggregate(&harness)
        .await
        .expect("aggregate sensor must mount");
    let _initial = common::expect_fact(&harness, AGGREGATE, derived_aggregate()).await;

    emit_celsius(&harness, TEMP_A, 20.0);
    emit_celsius(&harness, TEMP_B, 25.0);
    emit_celsius(&harness, TEMP_C, 30.0);
    let before = aggregate_with_count(&harness, 3).await;
    assert_close(before.sum, 75.0, "sum before the change");

    emit_celsius(&harness, TEMP_A, 40.0);
    let payload = common::expect_fact_where(&harness, AGGREGATE, derived_aggregate(), |p| {
        p["sources"][TEMP_A].as_f64() == Some(40.0)
    })
    .await;
    let after = as_aggregate(payload);

    assert_eq!(after.count, 3);
    assert_close(after.min.expect("min"), 25.0, "min moved up");
    assert_close(after.max.expect("max"), 40.0, "max moved up");
    assert_close(after.sum, 95.0, "sum moved up");
    assert_close(
        after.mean.expect("mean"),
        95.0 / 3.0,
        "mean recomputed over three sources",
    );
    assert_close(after.sources[TEMP_B], 25.0, "untouched source B");
    assert_close(after.sources[TEMP_C], 30.0, "untouched source C");
}

// ---------------------------------------------------------------------------
// Both derived sensors on one adapter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn derived_sensors_coexist_on_one_adapter() {
    let harness = TestHarness::new();
    harness
        .register_thing(GRID, vec![energy_kwh()], Vec::new())
        .expect("grid thing must register");
    register_temperature_sources(&harness).expect("temperature things must register");

    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_utility_meter(UtilityMeterConfig::new(
                DAILY,
                "Grid Total",
                GRID,
                MeterSource::EnergyKwh,
                MeterCycle::Daily,
            ))
            .with_aggregate_sensor(aggregate_config()),
    )
    .expect("combined adapter must build");
    common::mount_helpers(&harness, app)
        .await
        .expect("combined adapter must mount");

    // Both initial retained Facts are published before readiness.
    let initial_meter = as_meter(common::expect_fact(&harness, DAILY, utility_meter()).await);
    let initial_aggregate =
        as_aggregate(common::expect_fact(&harness, AGGREGATE, derived_aggregate()).await);
    assert_close(initial_meter.total, 0.0, "initial meter total");
    assert_eq!(initial_aggregate.count, 0);

    // Both react to their own sources.
    emit_kwh(&harness, 100.0);
    emit_celsius(&harness, TEMP_A, 20.0);
    emit_celsius(&harness, TEMP_B, 25.0);

    let meter = meter_with_samples(&harness, DAILY, 1).await;
    let aggregate = aggregate_with_count(&harness, 2).await;

    assert_eq!(meter.last_source_value, Some(100.0));
    assert_close(meter.total, 0.0, "baseline only");
    assert_close(aggregate.sum, 45.0, "aggregate sum");
    assert_close(aggregate.mean.expect("mean"), 22.5, "aggregate mean");

    emit_kwh(&harness, 104.0);
    let meter_after = meter_with_samples(&harness, DAILY, 2).await;
    assert_close(meter_after.total, 4.0, "meter kept accumulating");

    emit_celsius(&harness, TEMP_C, 30.0);
    let aggregate_after = aggregate_with_count(&harness, 3).await;
    assert_close(aggregate_after.sum, 75.0, "aggregate kept aggregating");
}
