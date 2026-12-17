//! End-to-end and analytical tests for the Energy & Time-of-Use Tariff Adapter.
//!
//! The numerical tests pin the accumulation to closed-form answers (constant power,
//! linear ramp, signed zero crossing, tariff boundary splits) so a regression in the
//! trapezoid or the splitter cannot hide behind a tolerance. The bus tests drive a
//! real hardened `wrath-core` `EventBus` through `TestHarness`.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use wrath_adapter_energy::{
    build_energy_app, energy, energy_summary, energy_summary_request, power, DayFilter,
    EnergyConfig, EnergyError, EnergyRole, EnergySummary, EnergyTracker, PowerReading, TariffRule,
    TariffSchedule, TariffTier, MAX_TRACKED_SOURCES,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, EgressRule, Event, Path, PrincipalKind, SandboxCapability, SchemaPattern,
    SubscriberClass,
};
use wrath_adapter_sdk::TestHarness;

fn at(hour: u32, minute: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, hour, minute, 0).unwrap()
}

fn flat_tariff() -> TariffSchedule {
    TariffSchedule::flat("USD", 0.10, 0.10).expect("static tariff is valid")
}

/// A config that replays deterministic historical timestamps without wall-clock gating.
fn replay_config(tariff: TariffSchedule) -> EnergyConfig {
    EnergyConfig::new(tariff).with_timestamp_window(None, None)
}

fn peak_off_peak_tariff() -> TariffSchedule {
    TariffSchedule::new(
        "USD",
        0,
        TariffTier::new("off_peak", 0.10, 0.05).expect("static tier is valid"),
        vec![TariffRule::new(
            TariffTier::new("peak", 0.40, 0.05).expect("static tier is valid"),
            DayFilter::All,
            960,
            1_200,
        )
        .expect("static rule is valid")],
    )
    .expect("static tariff is valid")
}

fn emit_power(harness: &TestHarness, path: &str, watts: f64, timestamp: DateTime<Utc>) {
    harness
        .emit(
            path,
            power(),
            json!({ "watts": watts, "timestamp": timestamp }),
        )
        .expect("power reading is admitted by the bus");
}

/// Awaits `energy.summary@1` Facts until one matches `predicate`.
async fn await_summary_where<F>(harness: &TestHarness, predicate: F) -> (Event, EnergySummary)
where
    F: Fn(&EnergySummary) -> bool,
{
    for _ in 0..40 {
        let event = harness
            .next_fact_matching(
                "/energy/summary",
                energy_summary(),
                Duration::from_millis(500),
            )
            .await
            .expect("energy.summary@1 fact arrives");
        let summary: EnergySummary =
            serde_json::from_value(event.payload.clone()).expect("summary payload decodes");
        if predicate(&summary) {
            return (event, summary);
        }
    }
    panic!("no energy.summary@1 fact matched the expected totals");
}

// ---------------------------------------------------------------------------
// 1. Analytical trapezoidal accumulation
// ---------------------------------------------------------------------------

#[test]
fn trapezoidal_accumulation_matches_closed_form_results() {
    let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);

    // Constant 2000 W for 30 minutes is exactly 1.0 kWh.
    tracker
        .ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(10, 0),
            2_000.0,
        )
        .unwrap();
    tracker
        .ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(10, 30),
            2_000.0,
        )
        .unwrap();
    let summary = tracker.summary(false);
    assert!((summary.grid_import_kwh - 1.0).abs() < 1e-9);
    assert!((summary.import_cost - 0.10).abs() < 1e-9);

    // A 1000 W -> 3000 W linear ramp over one hour is exactly 2.0 kWh.
    tracker
        .ingest_power("/meters/solar", EnergyRole::Solar, at(11, 0), 1_000.0)
        .unwrap();
    tracker
        .ingest_power("/meters/solar", EnergyRole::Solar, at(12, 0), 3_000.0)
        .unwrap();
    assert!((tracker.summary(false).solar_kwh - 2.0).abs() < 1e-9);

    // +2000 W -> -2000 W on a signed grid role over one hour: the triangles are exact.
    tracker
        .ingest_power("/meters/grid/net", EnergyRole::GridNet, at(13, 0), 2_000.0)
        .unwrap();
    tracker
        .ingest_power("/meters/grid/net", EnergyRole::GridNet, at(14, 0), -2_000.0)
        .unwrap();
    let summary = tracker.summary(true);
    assert!((summary.grid_import_kwh - 1.5).abs() < 1e-9);
    assert!((summary.grid_export_kwh - 0.5).abs() < 1e-9);
    let net = summary.sources.get("/meters/grid/net").unwrap();
    assert!((net.kwh_in - 0.5).abs() < 1e-9);
    assert!((net.kwh_out - 0.5).abs() < 1e-9);
}

// ---------------------------------------------------------------------------
// 2. Time-of-use boundary splitting
// ---------------------------------------------------------------------------

#[test]
fn tariff_boundary_split_prices_each_side_exactly() {
    let schedule = peak_off_peak_tariff();
    let segments = schedule.split_interval(at(15, 30), at(16, 30));
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].2.name, "off_peak");
    assert_eq!(segments[0].1, at(16, 0));
    assert_eq!(segments[1].2.name, "peak");

    let mut tracker = EnergyTracker::new(schedule, 7_200);
    // 1500 W held from 15:30 to 16:30: 0.75 kWh off-peak + 0.75 kWh peak.
    tracker
        .ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(15, 30),
            1_500.0,
        )
        .unwrap();
    tracker
        .ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(16, 30),
            1_500.0,
        )
        .unwrap();
    let summary = tracker.summary(false);
    assert!((summary.grid_import_kwh - 1.5).abs() < 1e-9);
    assert!((summary.import_cost - 0.375).abs() < 1e-9);

    let off_peak = summary.tier_breakdown.get("off_peak").unwrap();
    assert!((off_peak.import_kwh - 0.75).abs() < 1e-9);
    assert!((off_peak.import_cost - 0.075).abs() < 1e-9);
    let peak = summary.tier_breakdown.get("peak").unwrap();
    assert!((peak.import_kwh - 0.75).abs() < 1e-9);
    assert!((peak.import_cost - 0.30).abs() < 1e-9);
    assert_eq!(summary.active_tariff_tier, "peak");
    assert!((summary.active_import_rate_per_kwh - 0.40).abs() < 1e-9);
}

// ---------------------------------------------------------------------------
// 3. Multi-source bus test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_source_flows_emit_and_answer_exact_totals() {
    let harness = TestHarness::new();
    let config = replay_config(peak_off_peak_tariff())
        .with_binding("/meters/grid/import", EnergyRole::GridImport)
        .unwrap()
        .with_binding("/meters/grid/export", EnergyRole::GridExport)
        .unwrap()
        .with_binding("/meters/solar/**", EnergyRole::Solar)
        .unwrap()
        .with_binding("/meters/battery/charge", EnergyRole::BatteryCharge)
        .unwrap()
        .with_binding("/meters/battery/discharge", EnergyRole::BatteryDischarge)
        .unwrap()
        .with_binding("/meters/ev/**", EnergyRole::EvCharger)
        .unwrap();
    let (app, engine) = build_energy_app(config).unwrap();
    assert!(app
        .manifest()
        .sandbox
        .contains(&SandboxCapability::Egress(EgressRule::None)));

    harness.mount_app(Arc::clone(&app)).await.unwrap();

    let meters = [
        "/meters/grid/import",
        "/meters/grid/export",
        "/meters/solar/roof",
        "/meters/battery/charge",
        "/meters/battery/discharge",
        "/meters/ev/garage",
    ];
    for meter in meters {
        harness
            .register_thing(meter, vec![power()], Vec::new())
            .unwrap();
    }

    let readings = [
        ("/meters/grid/import", 1_500.0),
        ("/meters/grid/export", 500.0),
        ("/meters/solar/roof", 2_000.0),
        ("/meters/battery/charge", 500.0),
        ("/meters/battery/discharge", 500.0),
        ("/meters/ev/garage", 3_000.0),
    ];
    for (meter, watts) in readings {
        emit_power(&harness, meter, watts, at(10, 0));
    }
    for (meter, watts) in readings {
        emit_power(&harness, meter, watts, at(11, 0));
    }

    let (fact_event, fact_summary) = await_summary_where(&harness, |summary| {
        (summary.grid_import_kwh - 1.5).abs() < 1e-9
            && (summary.grid_export_kwh - 0.5).abs() < 1e-9
            && (summary.solar_kwh - 2.0).abs() < 1e-9
            && (summary.battery_charge_kwh - 0.5).abs() < 1e-9
            && (summary.battery_discharge_kwh - 0.5).abs() < 1e-9
            && (summary.ev_charge_kwh - 3.0).abs() < 1e-9
    })
    .await;

    assert!(!fact_event.provenance().tainted_by_external);
    assert!((fact_summary.grid_export_kwh - 0.5).abs() < 1e-9);
    assert!((fact_summary.solar_kwh - 2.0).abs() < 1e-9);
    assert!((fact_summary.battery_charge_kwh - 0.5).abs() < 1e-9);
    assert!((fact_summary.battery_discharge_kwh - 0.5).abs() < 1e-9);
    assert!((fact_summary.ev_charge_kwh - 3.0).abs() < 1e-9);
    assert!((fact_summary.net_grid_kwh - 1.0).abs() < 1e-9);
    assert!((fact_summary.self_consumed_solar_kwh - 1.5).abs() < 1e-9);
    assert!((fact_summary.self_consumption_ratio - 0.75).abs() < 1e-9);
    assert!((fact_summary.import_cost - 0.15).abs() < 1e-9);
    assert!((fact_summary.export_credit - 0.025).abs() < 1e-9);
    assert!((fact_summary.net_cost - 0.125).abs() < 1e-9);
    assert_eq!(fact_summary.currency, "USD");
    assert_eq!(fact_summary.active_tariff_tier, "off_peak");
    assert_eq!(fact_summary.sources.len(), 6);
    let solar = fact_summary.sources.get("/meters/solar/roof").unwrap();
    assert_eq!(solar.role, EnergyRole::Solar);
    assert_eq!(solar.samples, 2);
    assert!((solar.kwh_in - 2.0).abs() < 1e-9);
    let tier = fact_summary.tier_breakdown.get("off_peak").unwrap();
    assert!((tier.import_kwh - 1.5).abs() < 1e-9);
    assert!((tier.import_cost - 0.15).abs() < 1e-9);

    let response = harness
        .request(
            "/energy/summary",
            energy_summary_request(),
            json!({ "include_sources": true }),
        )
        .await
        .unwrap();
    let queried: EnergySummary = serde_json::from_value(response.payload.clone()).unwrap();
    assert_eq!(queried, fact_summary);
    assert_eq!(engine.summary(true), fact_summary);

    let lean = harness
        .request(
            "/energy/summary",
            energy_summary_request(),
            json!({ "include_sources": false }),
        )
        .await
        .unwrap();
    let lean_summary: EnergySummary = serde_json::from_value(lean.payload).unwrap();
    assert!(lean_summary.sources.is_empty());
    assert!((lean_summary.grid_import_kwh - 1.5).abs() < 1e-9);
}

#[tokio::test]
async fn energy_counter_and_power_readings_are_both_ingested() {
    let harness = TestHarness::new();
    let config = replay_config(flat_tariff())
        .with_binding("/meters/grid/**", EnergyRole::GridImport)
        .unwrap();
    let (app, _engine) = build_energy_app(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .register_thing("/meters/grid/import", vec![power(), energy()], Vec::new())
        .unwrap();

    // Cumulative counter: the first reading is the baseline, the second adds 1.0 kWh.
    let readings = [
        (at(10, 0), 412.0_f64, true),
        (at(11, 0), 413.0, true),
        (at(12, 0), 0.5, false),
    ];
    for (timestamp, kwh, cumulative) in readings {
        harness
            .emit(
                "/meters/grid/import",
                energy(),
                json!({ "kwh": kwh, "cumulative": cumulative, "timestamp": timestamp }),
            )
            .unwrap();
    }

    let (_, summary) = await_summary_where(&harness, |summary| {
        (summary.grid_import_kwh - 1.5).abs() < 1e-9
    })
    .await;
    assert!((summary.import_cost - 0.15).abs() < 1e-9);
    let source = summary.sources.get("/meters/grid/import").unwrap();
    assert_eq!(source.samples, 3);
    assert!(source.last_watts.is_none());
    assert!((source.kwh_in - 1.5).abs() < 1e-9);
}

// ---------------------------------------------------------------------------
// 4. Meter resets, ordering, gaps, malformed input and bounds
// ---------------------------------------------------------------------------

#[test]
fn cumulative_meters_handle_resets_and_delta_mode() {
    let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
    tracker
        .ingest_energy(
            "/meters/import",
            EnergyRole::GridImport,
            at(0, 0),
            100.0,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 0.0).abs() < 1e-9);
    tracker
        .ingest_energy(
            "/meters/import",
            EnergyRole::GridImport,
            at(1, 0),
            101.5,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 1.5).abs() < 1e-9);
    // The counter resets to 0.5: the whole reading counts as new energy.
    tracker
        .ingest_energy(
            "/meters/import",
            EnergyRole::GridImport,
            at(2, 0),
            0.5,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 2.0).abs() < 1e-9);
    // Repeating the same counter value adds nothing.
    tracker
        .ingest_energy(
            "/meters/import",
            EnergyRole::GridImport,
            at(3, 0),
            0.5,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 2.0).abs() < 1e-9);
    // Delta mode adds each reading directly.
    tracker
        .ingest_energy(
            "/meters/delta",
            EnergyRole::GridImport,
            at(4, 0),
            0.25,
            false,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 2.25).abs() < 1e-9);
}

#[test]
fn out_of_order_and_stale_samples_never_rewind_totals() {
    let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
    tracker
        .ingest_power("/meters/solar", EnergyRole::Solar, at(10, 0), 1_000.0)
        .unwrap();
    tracker
        .ingest_power("/meters/solar", EnergyRole::Solar, at(9, 0), 1_000.0)
        .unwrap();
    assert!((tracker.summary(false).solar_kwh - 0.0).abs() < 1e-9);
    tracker
        .ingest_power("/meters/solar", EnergyRole::Solar, at(10, 30), 1_000.0)
        .unwrap();
    assert!((tracker.summary(false).solar_kwh - 0.5).abs() < 1e-9);
    // Four and a half hours later is beyond the stale-gap budget: no accumulation.
    tracker
        .ingest_power("/meters/solar", EnergyRole::Solar, at(15, 0), 1_000.0)
        .unwrap();
    assert!((tracker.summary(false).solar_kwh - 0.5).abs() < 1e-9);
    // The new sample is the baseline, so the following half hour integrates again.
    tracker
        .ingest_power("/meters/solar", EnergyRole::Solar, at(15, 30), 1_000.0)
        .unwrap();
    assert!((tracker.summary(false).solar_kwh - 1.0).abs() < 1e-9);
}

#[test]
fn invalid_and_negative_readings_are_rejected() {
    let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
    assert!(matches!(
        tracker.ingest_power("/meters/solar", EnergyRole::Solar, at(0, 0), f64::NAN),
        Err(EnergyError::NonFinitePower { .. })
    ));
    assert!(matches!(
        tracker.ingest_power("/meters/solar", EnergyRole::Solar, at(0, 0), f64::INFINITY),
        Err(EnergyError::NonFinitePower { .. })
    ));
    assert!(matches!(
        tracker.ingest_power("/meters/solar", EnergyRole::Solar, at(0, 0), -500.0),
        Err(EnergyError::NegativePower { .. })
    ));
    assert!(matches!(
        tracker.ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(0, 0),
            -1.0
        ),
        Err(EnergyError::NegativePower { .. })
    ));
    assert!(matches!(
        tracker.ingest_energy(
            "/meters/solar",
            EnergyRole::Solar,
            at(0, 0),
            f64::NAN,
            false
        ),
        Err(EnergyError::NonFiniteEnergy { .. })
    ));
    assert!(matches!(
        tracker.ingest_energy("/meters/solar", EnergyRole::Solar, at(0, 0), -0.5, false),
        Err(EnergyError::NegativeEnergy { .. })
    ));
    assert!(matches!(
        tracker.ingest_energy(
            "/meters/grid/net",
            EnergyRole::GridNet,
            at(0, 0),
            0.5,
            false
        ),
        Err(EnergyError::SignedRoleEnergyReading { .. })
    ));
    let summary = tracker.summary(true);
    assert!((summary.solar_kwh - 0.0).abs() < 1e-9);
    assert!((summary.grid_import_kwh - 0.0).abs() < 1e-9);
    assert!(summary.sources.is_empty());
}

#[test]
fn tracked_sources_are_bounded() {
    let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
    for index in 0..MAX_TRACKED_SOURCES {
        tracker
            .ingest_power(
                &format!("/meters/{index}"),
                EnergyRole::Solar,
                at(0, 0),
                100.0,
            )
            .unwrap();
    }
    assert_eq!(tracker.tracked_source_count(), MAX_TRACKED_SOURCES);
    assert!(matches!(
        tracker.ingest_power("/meters/overflow", EnergyRole::Solar, at(0, 0), 100.0),
        Err(EnergyError::TooManySources { .. })
    ));
    assert_eq!(tracker.tracked_source_count(), MAX_TRACKED_SOURCES);
    tracker
        .ingest_power("/meters/0", EnergyRole::Solar, at(1, 0), 100.0)
        .unwrap();
    assert!((tracker.summary(false).solar_kwh - 0.1).abs() < 1e-9);
}

#[tokio::test]
async fn malformed_negative_power_is_discarded_over_the_bus() {
    let harness = TestHarness::new();
    let config = replay_config(flat_tariff())
        .with_binding("/meters/solar/**", EnergyRole::Solar)
        .unwrap();
    let (app, engine) = build_energy_app(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .register_thing("/meters/solar/roof", vec![power()], Vec::new())
        .unwrap();

    emit_power(&harness, "/meters/solar/roof", -250.0, at(10, 0));
    emit_power(&harness, "/meters/solar/roof", 1_000.0, at(10, 30));
    emit_power(&harness, "/meters/solar/roof", 1_000.0, at(11, 0));

    let (_, summary) =
        await_summary_where(&harness, |summary| (summary.solar_kwh - 0.5).abs() < 1e-9).await;
    assert!((summary.solar_kwh - 0.5).abs() < 1e-9);
    assert!((engine.summary(false).solar_kwh - 0.5).abs() < 1e-9);
}

#[tokio::test]
async fn unbound_sources_are_ignored_unless_the_payload_names_a_role() {
    let harness = TestHarness::new();
    // Opting in is the only way an unbound Path may declare its own role.
    let config = replay_config(flat_tariff()).with_allow_self_declared_roles(true);
    let (app, engine) = build_energy_app(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .register_thing("/meters/unknown", vec![power()], Vec::new())
        .unwrap();

    emit_power(&harness, "/meters/unknown", 1_000.0, at(10, 0));
    emit_power(&harness, "/meters/unknown", 1_000.0, at(11, 0));
    harness
        .emit(
            "/meters/unknown",
            power(),
            json!({ "watts": 1_000.0, "role": "ev_charger", "timestamp": at(12, 0) }),
        )
        .unwrap();
    harness
        .emit(
            "/meters/unknown",
            power(),
            json!({ "watts": 1_000.0, "role": "ev_charger", "timestamp": at(13, 0) }),
        )
        .unwrap();

    let (_, summary) = await_summary_where(&harness, |summary| {
        (summary.ev_charge_kwh - 1.0).abs() < 1e-9
    })
    .await;
    assert!((summary.ev_charge_kwh - 1.0).abs() < 1e-9);
    assert!((summary.solar_kwh - 0.0).abs() < 1e-9);
    assert_eq!(engine.tracked_source_count(), 1);
}

#[tokio::test]
async fn self_declared_roles_are_ignored_by_default() {
    let harness = TestHarness::new();
    // The default is fail-closed: no binding means the payload's role is not trusted.
    let config = replay_config(flat_tariff());
    assert!(!config.allow_self_declared_roles);
    let (app, engine) = build_energy_app(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .register_thing("/meters/unknown", vec![power(), energy()], Vec::new())
        .unwrap();

    for timestamp in [at(10, 0), at(11, 0)] {
        harness
            .emit(
                "/meters/unknown",
                power(),
                json!({ "watts": 1_000.0, "role": "grid_import", "timestamp": timestamp }),
            )
            .unwrap();
        harness
            .emit(
                "/meters/unknown",
                energy(),
                json!({ "kwh": 12.5, "role": "grid_import", "timestamp": timestamp }),
            )
            .unwrap();
    }

    // Nothing is counted and no source is created: only a binding or an explicit
    // opt-in can attribute a reading to a role.
    assert_eq!(engine.tracked_source_count(), 0);
    let summary = engine.summary(true);
    assert!((summary.grid_import_kwh - 0.0).abs() < 1e-9);
    assert!((summary.import_cost - 0.0).abs() < 1e-9);
    assert!(summary.sources.is_empty());
}

// ---------------------------------------------------------------------------
// 5. Security: monotonic taint and Grant denial
// ---------------------------------------------------------------------------

#[tokio::test]
async fn external_untrusted_readings_taint_summaries_and_responses() {
    let harness = TestHarness::new();
    let config = replay_config(flat_tariff())
        .with_binding("/meters/solar/**", EnergyRole::Solar)
        .unwrap();
    let (app, engine) = build_energy_app(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .register_thing("/meters/solar/roof", vec![power()], Vec::new())
        .unwrap();

    let external = harness
        .register_principal(
            "/feeds/weather",
            PrincipalKind::ExternalUntrusted,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .allow(
            &external,
            BusAction::Emit,
            "/meters/solar/**",
            SchemaPattern::Exact(power()),
        )
        .unwrap();

    for timestamp in [at(10, 0), at(10, 30)] {
        harness
            .emit_as(
                &external,
                "/meters/solar/roof",
                power(),
                json!({ "watts": 1_000.0, "timestamp": timestamp }),
            )
            .unwrap();
    }

    let (tainted_fact, tainted_summary) =
        await_summary_where(&harness, |summary| (summary.solar_kwh - 0.5).abs() < 1e-9).await;
    assert!(tainted_fact.provenance().tainted_by_external);
    assert!(engine.tainted_by_external());
    assert!((tainted_summary.solar_kwh - 0.5).abs() < 1e-9);

    let response = harness
        .request(
            "/energy/summary",
            energy_summary_request(),
            json!({}),
        )
        .await
        .unwrap();
    assert!(response.provenance().tainted_by_external);
    let queried: EnergySummary = serde_json::from_value(response.payload).unwrap();
    assert!((queried.solar_kwh - 0.5).abs() < 1e-9);

    // A later trusted reading must not launder the accumulated taint.
    emit_power(&harness, "/meters/solar/roof", 1_000.0, at(11, 0));
    let (later_fact, later_summary) =
        await_summary_where(&harness, |summary| (summary.solar_kwh - 1.0).abs() < 1e-9).await;
    assert!(later_fact.provenance().tainted_by_external);
    assert!((later_summary.solar_kwh - 1.0).abs() < 1e-9);

    let stranger = harness
        .register_principal(
            "/principals/stranger",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .assert_request_denied(
            &stranger,
            "/energy/summary",
            energy_summary_request(),
            json!({}),
        )
        .await;
}

// ---------------------------------------------------------------------------
// 6. Hardening: extreme timestamps, runaway magnitudes, precedence, scrubbing
// ---------------------------------------------------------------------------

/// Returns `true` when every numeric field of `summary` is finite.
fn summary_is_finite(summary: &EnergySummary) -> bool {
    let values = [
        summary.grid_import_kwh,
        summary.grid_export_kwh,
        summary.solar_kwh,
        summary.battery_charge_kwh,
        summary.battery_discharge_kwh,
        summary.ev_charge_kwh,
        summary.net_grid_kwh,
        summary.self_consumed_solar_kwh,
        summary.self_consumption_ratio,
        summary.import_cost,
        summary.export_credit,
        summary.net_cost,
        summary.active_import_rate_per_kwh,
        summary.active_export_rate_per_kwh,
    ];
    values.iter().all(|value| value.is_finite())
        && summary.tier_breakdown.values().all(|tier| {
            tier.import_kwh.is_finite()
                && tier.export_kwh.is_finite()
                && tier.import_cost.is_finite()
                && tier.export_credit.is_finite()
        })
        && summary.sources.values().all(|source| {
            source.last_watts.is_none_or(|watts| watts.is_finite())
                && source.kwh_in.is_finite()
                && source.kwh_out.is_finite()
        })
}

#[test]
fn bus_timestamp_window_rejects_forged_backfill_and_future() {
    let path = Path::new("/meters/grid/import").expect("static path is valid");
    let reading = PowerReading {
        watts: 1_000.0,
        role: None,
        timestamp: None,
    };

    // Default configuration: one week of backfill and five minutes of future skew.
    let config = EnergyConfig::new(flat_tariff())
        .with_binding("/meters/grid/import", EnergyRole::GridImport)
        .unwrap();
    assert_eq!(config.max_backfill_secs, Some(7 * 86_400));
    assert_eq!(config.max_future_skew_secs, Some(300));
    let engine = wrath_adapter_energy::EnergyEngine::new(&config).unwrap();

    let long_ago = Utc::now() - chrono::Duration::days(30);
    assert!(matches!(
        engine.ingest_power(&path, &reading, long_ago),
        Err(EnergyError::TimestampSkew { .. })
    ));
    let long_ahead = Utc::now() + chrono::Duration::hours(1);
    assert!(matches!(
        engine.ingest_power(&path, &reading, long_ahead),
        Err(EnergyError::TimestampSkew { .. })
    ));
    assert_eq!(engine.tracked_source_count(), 0);
    let summary = engine.summary(true);
    assert_eq!(summary.window_start, summary.updated_at);
    assert!(summary_is_finite(&summary));

    // Near-now readings are still admitted.
    let now = Utc::now();
    assert!(engine
        .ingest_power(&path, &reading, now)
        .expect("a near-now reading is admitted")
        .is_some());
    assert_eq!(engine.tracked_source_count(), 1);
}

#[test]
fn extreme_timestamps_never_panic_through_the_engine() {
    // A +330 minute offset is the classic overflow case for `MAX_UTC`.
    let tariff = TariffSchedule::new(
        "USD",
        330,
        TariffTier::new("off_peak", 0.10, 0.05).expect("static tier is valid"),
        vec![TariffRule::new(
            TariffTier::new("peak", 0.40, 0.05).expect("static tier is valid"),
            DayFilter::All,
            960,
            1_200,
        )
        .expect("static rule is valid")],
    )
    .expect("static tariff is valid");
    assert_eq!(tariff.tier_at(DateTime::<Utc>::MAX_UTC).name, "off_peak");
    assert!(!tariff
        .split_interval(
            DateTime::<Utc>::MAX_UTC - chrono::Duration::hours(1),
            DateTime::<Utc>::MAX_UTC,
        )
        .is_empty());

    let mut tracker = EnergyTracker::new(tariff, 3_600);
    for extreme in [DateTime::<Utc>::MAX_UTC, DateTime::<Utc>::MIN_UTC] {
        assert!(matches!(
            tracker.ingest_power("/meters/solar", EnergyRole::Solar, extreme, 1_000.0),
            Err(EnergyError::TimestampOutOfRange { .. })
        ));
        assert!(matches!(
            tracker.ingest_energy("/meters/solar", EnergyRole::Solar, extreme, 1.0, true),
            Err(EnergyError::TimestampOutOfRange { .. })
        ));
    }
    let summary = tracker.summary(true);
    assert!(summary.sources.is_empty());
    assert!(summary_is_finite(&summary));
    assert!((summary.solar_kwh - 0.0).abs() < 1e-9);
}

#[tokio::test]
async fn forged_future_timestamp_is_rejected_without_poisoning_updated_at() {
    let harness = TestHarness::new();
    // Historical replay is allowed, but the future window stays enforced.
    let config = EnergyConfig::new(flat_tariff())
        .with_timestamp_window(None, Some(300))
        .with_binding("/meters/solar/**", EnergyRole::Solar)
        .unwrap();
    let (app, engine) = build_energy_app(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .register_thing("/meters/solar/roof", vec![power()], Vec::new())
        .unwrap();

    emit_power(&harness, "/meters/solar/roof", 1_000.0, at(10, 0));
    emit_power(&harness, "/meters/solar/roof", 1_000.0, at(10, 30));
    await_summary_where(&harness, |summary| (summary.solar_kwh - 0.5).abs() < 1e-9).await;
    assert_eq!(engine.summary(false).updated_at, at(10, 30));

    // A forged reading dated decades ahead must be dropped before the tracker sees it.
    let forged = Utc.with_ymd_and_hms(2_099, 1, 1, 0, 0, 0).unwrap();
    emit_power(&harness, "/meters/solar/roof", 5_000.0, forged);

    // The next real reading proves nothing from the forged one stuck: had it landed,
    // `updated_at` would be 2099 and this summary would report that instead.
    emit_power(&harness, "/meters/solar/roof", 1_000.0, at(11, 0));
    let (_, summary) =
        await_summary_where(&harness, |summary| (summary.solar_kwh - 1.0).abs() < 1e-9).await;
    assert_eq!(summary.updated_at, at(11, 0));
    assert_eq!(summary.window_start, at(10, 0));
    assert_eq!(engine.summary(false).updated_at, at(11, 0));
    assert!(summary_is_finite(&summary));
}

#[test]
fn runaway_magnitudes_are_rejected_and_totals_stay_finite() {
    let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
    tracker
        .ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(10, 0),
            1_000.0,
        )
        .unwrap();
    tracker
        .ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(10, 30),
            1_000.0,
        )
        .unwrap();
    let before = tracker.summary(true);
    assert!((before.grid_import_kwh - 0.5).abs() < 1e-9);

    assert!(matches!(
        tracker.ingest_power(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(11, 0),
            1.7e308
        ),
        Err(EnergyError::OutOfRange { field: "watts", .. })
    ));
    assert!(matches!(
        tracker.ingest_energy(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(11, 0),
            1e20,
            false
        ),
        Err(EnergyError::OutOfRange { field: "kwh", .. })
    ));

    let after = tracker.summary(true);
    assert_eq!(before, after);
    assert!(summary_is_finite(&after));
    assert!((after.grid_import_kwh - 0.5).abs() < 1e-9);
    assert!((after.import_cost - 0.05).abs() < 1e-9);
}

#[tokio::test]
async fn power_and_energy_on_one_path_count_once() {
    let harness = TestHarness::new();
    let config = replay_config(flat_tariff())
        .with_binding("/meters/grid/import", EnergyRole::GridImport)
        .unwrap();
    let (app, _engine) = build_energy_app(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .register_thing("/meters/grid/import", vec![power(), energy()], Vec::new())
        .unwrap();

    // The counter is authoritative: 100 -> 103 kWh is 3 kWh, nothing more.
    for (timestamp, kwh) in [(at(10, 0), 100.0_f64), (at(11, 0), 103.0)] {
        harness
            .emit(
                "/meters/grid/import",
                energy(),
                json!({ "kwh": kwh, "cumulative": true, "timestamp": timestamp }),
            )
            .unwrap();
    }
    await_summary_where(&harness, |summary| {
        (summary.grid_import_kwh - 3.0).abs() < 1e-9
    })
    .await;

    // These power samples would add 2 kWh if they were still integrated.
    for timestamp in [at(12, 0), at(13, 0)] {
        emit_power(&harness, "/meters/grid/import", 2_000.0, timestamp);
    }

    let (_, summary) = await_summary_where(&harness, |summary| {
        summary
            .sources
            .get("/meters/grid/import")
            .is_some_and(|source| source.last_watts == Some(2_000.0) && source.samples == 4)
    })
    .await;
    assert!((summary.grid_import_kwh - 3.0).abs() < 1e-9);
    assert!((summary.import_cost - 0.30).abs() < 1e-9);
    let source = summary.sources.get("/meters/grid/import").unwrap();
    assert!((source.kwh_in - 3.0).abs() < 1e-9);
    assert_eq!(source.last_watts, Some(2_000.0));
    assert_eq!(source.samples, 4);
    assert!(summary_is_finite(&summary));
}

#[test]
fn counter_jitter_out_of_order_and_real_resets_are_handled() {
    let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
    tracker
        .ingest_energy(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(0, 0),
            12_000.40,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 0.0).abs() < 1e-9);

    // Rounding wobble: 12000.40 -> 12000.39 must add exactly nothing.
    tracker
        .ingest_energy(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(1, 0),
            12_000.39,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 0.0).abs() < 1e-9);

    // The high-water mark survives, so the next increment is measured from 12000.40.
    tracker
        .ingest_energy(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(2, 0),
            12_000.50,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 0.10).abs() < 1e-6);

    // Out-of-order and duplicate `energy@1` timestamps are ignored.
    let before = tracker.summary(true);
    tracker
        .ingest_energy(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(1, 30),
            12_900.0,
            true,
        )
        .unwrap();
    tracker
        .ingest_energy(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(2, 0),
            12_900.0,
            true,
        )
        .unwrap();
    assert_eq!(tracker.summary(true), before);

    // A genuine reset back near zero still counts the whole new reading.
    tracker
        .ingest_energy(
            "/meters/grid/import",
            EnergyRole::GridImport,
            at(3, 0),
            2.5,
            true,
        )
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 2.60).abs() < 1e-6);

    // And a separate meter that restarts from 100 -> 2.5 adds 2.5 kWh.
    tracker
        .ingest_energy(
            "/meters/other",
            EnergyRole::GridImport,
            at(0, 0),
            100.0,
            true,
        )
        .unwrap();
    tracker
        .ingest_energy("/meters/other", EnergyRole::GridImport, at(1, 0), 2.5, true)
        .unwrap();
    assert!((tracker.summary(false).grid_import_kwh - 5.10).abs() < 1e-6);
}

#[tokio::test]
async fn energy_device_has_a_name_and_reports_the_latest_meter_rate() {
    let h = TestHarness::new();
    let config = replay_config(peak_off_peak_tariff())
        .with_binding("/grid", EnergyRole::GridImport).unwrap();
    assert_eq!(config.summary_path().unwrap().as_str(), "/energy/summary");
    let (app, engine) = build_energy_app(config).unwrap();
    assert!(serde_json::to_value(engine.summary(false)).unwrap()
        .get("current_import_price_per_kwh").is_none());
    h.mount_app(app).await.unwrap();
    let name = h.next_fact_matching("/energy/summary", wrath_adapter_sdk::names::name(),
        Duration::from_secs(2)).await.unwrap();
    assert_eq!(name.emitter.as_str(), "/adapters/energy");
    assert_eq!(name.payload, json!({"name": "Energy"}));
    h.register_thing("/grid", vec![power()], vec![]).unwrap();
    for (hour, rate) in [(15, 0.1), (16, 0.4)] {
        emit_power(&h, "/grid", 1000.0, at(hour, 0));
        let (event, _) = await_summary_where(&h, |s| s.updated_at == at(hour, 0)).await;
        assert_eq!(event.payload["current_import_price_per_kwh"], rate);
        assert_eq!(event.payload["current_export_price_per_kwh"], 0.05);
    }
}

#[tokio::test]
async fn dated_prices_use_only_the_selected_path_and_currency_and_fill_gaps_from_tariff() {
    let h = TestHarness::new();
    let mut config = replay_config(peak_off_peak_tariff()).with_subscribe_glob("/meters/**").unwrap()
        .with_binding("/meters/**", EnergyRole::GridImport).unwrap();
    config.price_source = Some(Path::new("/prices/spot").unwrap());
    let (app, _) = build_energy_app(config).unwrap();
    h.mount_app(app).await.unwrap();
    let schema = wrath_adapter_energy::energy_price();
    for path in ["/prices/spot", "/prices/other"] {
        h.register_thing(path, vec![schema.clone()], vec![]).unwrap();
    }
    h.register_thing("/meters/grid", vec![energy()], vec![]).unwrap();
    h.register_thing("/meters/load", vec![power()], vec![]).unwrap();
    let counter = |timestamp, kwh| h.emit("/meters/grid", energy(), json!({"timestamp":timestamp,"kwh":kwh})).unwrap();
    counter(at(15, 30), 10.0);
    await_summary_where(&h, |_| true).await;
    emit_power(&h, "/meters/load", 4000.0, at(15, 30));
    await_summary_where(&h, |s| s.sources.len() == 2).await;
    for (path, currency, start, end, rate) in [
        ("/prices/other", "USD", at(15, 45), at(16, 0), 99.0),
        ("/prices/spot", "EUR", at(16, 0), at(16, 15), 99.0),
        ("/prices/spot", "USD", at(16, 15), at(16, 30), 0.2),
        ("/prices/spot", "USD", at(15, 30), at(15, 45), -0.1),
    ] {
        h.emit(path, schema.clone(), json!({"currency":currency,"start":start,"end":end,
            "import_price_per_kwh":rate,"export_price_per_kwh":-0.02})).unwrap();
    }
    let (_, dynamic) = await_summary_where(&h, |s| s.active_import_rate_per_kwh == -0.1).await;
    assert_eq!(dynamic.current_import_price_per_kwh, Some(-0.1));
    assert_eq!(dynamic.current_export_price_per_kwh, Some(-0.02));
    counter(at(16, 30), 14.0);
    emit_power(&h, "/meters/load", 4000.0, at(16, 30));
    let (_, s) = await_summary_where(&h, |s| s.grid_import_kwh == 8.0).await;
    assert!((s.import_cost - 2.0 * (-0.1 + 0.1 + 0.4 + 0.2)).abs() < 1e-9);
    assert_eq!(s.tier_breakdown["dynamic"].import_kwh, 4.0);
    assert_eq!(s.active_tariff_tier, "peak");
}

#[test]
fn shutdown_before_the_first_periodic_save_preserves_the_last_reading() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = replay_config(flat_tariff()).with_binding("/grid", EnergyRole::GridImport).unwrap();
    config.snapshot = Some(dir.path().join("energy.json"));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let h = TestHarness::new();
        let (app, _) = build_energy_app(config.clone()).unwrap();
        h.mount_app(app).await.unwrap();
        h.register_thing("/grid", vec![energy()], vec![]).unwrap();
        for (hour, kwh) in [(10, 50), (11, 52)] {
            h.emit("/grid", energy(), json!({"timestamp":at(hour, 0),"kwh":kwh})).unwrap();
        }
        await_summary_where(&h, |s| s.grid_import_kwh == 2.0).await;
        h.shutdown();
    });
    drop(runtime);
    let (_, engine) = build_energy_app(config).unwrap();
    assert_eq!(engine.summary(false).grid_import_kwh, 2.0);
}

#[tokio::test(start_paused = true)]
async fn restart_restores_the_checkpoint_and_counts_the_gap_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("energy.json");
    let mut config = replay_config(flat_tariff()).with_binding("/grid", EnergyRole::GridImport).unwrap();
    config.snapshot = Some(path.clone());
    let h = TestHarness::new();
    let (app, _) = build_energy_app(config.clone()).unwrap();
    h.mount_app(app).await.unwrap();
    h.register_thing("/grid", vec![energy(), power()], vec![]).unwrap();
    for (hour, kwh) in [(10, 50), (11, 51)] {
        h.emit("/grid", energy(), json!({"timestamp":at(hour, 0),"kwh":kwh})).unwrap();
    }
    await_summary_where(&h, |s| s.grid_import_kwh == 1.0).await;
    // Let the periodic save run. The next observed Fact is a barrier behind the write.
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::task::yield_now().await;
    emit_power(&h, "/grid", 4000.0, at(11, 15));
    await_summary_where(&h, |s| s.sources["/grid"].last_watts.is_some()).await;
    h.shutdown();
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let (app, engine) = build_energy_app(config.clone()).unwrap();
    assert_eq!(engine.summary(false).grid_import_kwh, 1.0);
    let h = TestHarness::new();
    h.mount_app(app).await.unwrap();
    h.register_thing("/grid", vec![energy(), power()], vec![]).unwrap();
    for hour in [11, 12] {
        emit_power(&h, "/grid", 4000.0, at(hour, 0));
    }
    h.emit("/grid", energy(), json!({"timestamp":at(12, 0),"kwh":53})).unwrap();
    let (_, s) = await_summary_where(&h, |s| s.sources["/grid"].samples == 5).await;
    assert_eq!(s.grid_import_kwh, 3.0);
    h.shutdown();
    config.bindings[0].role = EnergyRole::GridExport;
    assert_eq!(build_energy_app(config.clone()).unwrap().1.tracked_source_count(), 0);
    config.bindings[0].role = EnergyRole::GridImport;
    // A pending shutdown flush can still replace energy.json.
    let corrupt = dir.path().join("corrupt-energy.json");
    std::fs::write(&corrupt, b"invalid").unwrap();
    config.snapshot = Some(corrupt);
    assert_eq!(build_energy_app(config).unwrap().1.tracked_source_count(), 0);
}
