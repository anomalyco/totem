#![cfg(feature = "host")]

//! End-to-end proof that the pure [`SunReducer`] runs as a standard `totem_core` Adapter.
//!
//! The test mounts the adapter the daemon mounts, checks the manifest declares
//! `EgressRule::None` (no network, no secrets), feeds three `clock.tick@1` events
//! (midday -> dusk -> dawn) through a real `totem-core` EventBus and asserts that:
//!
//! - every tick produces a `sun@1` fact causally linked to the tick, and
//! - horizon crossings produce one `sun.transition@1` fact each (sunset, then sunrise),
//!   also causally linked to the tick that caused them.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability, SchemaName};
use totem_adapter_sdk::{schemas, ClockTick, SunPosition, TestHarness};
use totem_adapter_sun::{
    build_sun_adapter, SolarCoordinates, SolarTransitionKind, SunConfig, SunTransition,
    DEFAULT_SUN_KEY, SUN_TRANSITION_SCHEMA,
};

fn utc(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, hour, minute, 0)
        .single()
        .expect("valid UTC instant")
}

fn transition_schema() -> SchemaName {
    SchemaName::parse(SUN_TRANSITION_SCHEMA).expect("valid sun.transition@1 schema")
}

#[tokio::test]
async fn sun_reducer_runs_under_the_host_with_zero_egress_and_causal_transitions() {
    let harness = TestHarness::new();
    // Standard textbook reference coordinates (51.5074 N, 0.1278 W).
    let coordinates = SolarCoordinates::new(51.5074, -0.1278).expect("valid coordinates");
    let interpreter = Arc::new(build_sun_adapter(SunConfig::new(coordinates)).expect("builds"));

    // --- Manifest: no network, no secrets, correct name -------------------------------
    {
        let manifest = interpreter.manifest();
        assert_eq!(manifest.name, "sun");
        assert!(
            manifest
                .sandbox
                .contains(&SandboxCapability::Egress(EgressRule::None)),
            "the sun adapter must declare EgressRule::None, saw {:?}",
            manifest.sandbox
        );
        assert!(
            !manifest
                .sandbox
                .iter()
                .any(|capability| matches!(capability, SandboxCapability::Secret(_))),
            "the sun adapter must never ask for a secret"
        );
    }

    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("mount");
    interpreter.wait_ready().await.expect("ready");

    harness
        .register_thing(
            "/adapters/clock/sun-poll",
            vec![schemas::clock_tick()],
            vec![],
        )
        .expect("register clock path");

    let emit_tick = |sequence: u64, at: DateTime<Utc>| {
        let tick = ClockTick {
            schedule: "sun-poll".to_string(),
            interval_ms: 60_000,
            sequence,
            emitted_at: at,
        };
        harness
            .emit(
                "/adapters/clock/sun-poll",
                schemas::clock_tick(),
                serde_json::to_value(&tick).expect("tick serializes"),
            )
            .expect("emit tick")
    };

    // --- 1. Midday: above the horizon, no crossing -------------------------------------
    let midday_id = emit_tick(1, utc(2026, 6, 21, 12, 0));
    let midday = harness
        .next_fact_matching("/astronomy/sun", schemas::sun(), Duration::from_secs(2))
        .await
        .expect("midday sun@1");
    let midday_pos: SunPosition =
        serde_json::from_value(midday.payload.clone()).expect("sun position");
    assert!(midday_pos.above_horizon);
    assert!(midday_pos.elevation > 60.0);
    assert_eq!(
        midday.causality.caused_by,
        Some(midday_id),
        "sun@1 must be causally linked to the tick that produced it"
    );
    assert!(
        harness
            .next_fact_matching(
                "/astronomy/sun",
                transition_schema(),
                Duration::from_millis(300),
            )
            .await
            .is_err(),
        "the first observation must not claim a horizon crossing"
    );

    // --- 2. Dusk: below the horizon -> sun@1 + sun.transition@1 (sunset) ---------------
    let dusk_at = utc(2026, 6, 21, 21, 0);
    let dusk_id = emit_tick(2, dusk_at);
    let dusk = harness
        .next_fact_matching("/astronomy/sun", schemas::sun(), Duration::from_secs(2))
        .await
        .expect("dusk sun@1");
    assert_eq!(dusk.payload["above_horizon"], json!(false));
    assert_eq!(dusk.causality.caused_by, Some(dusk_id));

    let sunset = harness
        .next_fact_matching(
            "/astronomy/sun",
            transition_schema(),
            Duration::from_secs(2),
        )
        .await
        .expect("sunset transition");
    assert_eq!(sunset.causality.caused_by, Some(dusk_id));
    let sunset_payload: SunTransition =
        serde_json::from_value(sunset.payload).expect("sun transition payload");
    assert_eq!(sunset_payload.transition, SolarTransitionKind::Sunset);
    assert_eq!(Some(sunset_payload.occurred_at), midday_pos.next_setting, "the sunset reported at midday");
    assert!(sunset_payload.elevation < 0.0);

    // --- 3. Dawn: above the horizon again -> sun@1 + sun.transition@1 (sunrise) -------
    let dawn_at = utc(2026, 6, 22, 6, 0);
    let dawn_id = emit_tick(3, dawn_at);
    let dawn = harness
        .next_fact_matching("/astronomy/sun", schemas::sun(), Duration::from_secs(2))
        .await
        .expect("dawn sun@1");
    assert_eq!(dawn.payload["above_horizon"], json!(true));
    assert_eq!(dawn.causality.caused_by, Some(dawn_id));

    let sunrise = harness
        .next_fact_matching(
            "/astronomy/sun",
            transition_schema(),
            Duration::from_secs(2),
        )
        .await
        .expect("sunrise transition");
    assert_eq!(sunrise.causality.caused_by, Some(dawn_id));
    let sunrise_payload: SunTransition =
        serde_json::from_value(sunrise.payload).expect("sun transition payload");
    assert_eq!(sunrise_payload.transition, SolarTransitionKind::Sunrise);
    let dusk_pos: SunPosition = serde_json::from_value(dusk.payload.clone()).expect("sun position");
    assert_eq!(Some(sunrise_payload.occurred_at), dusk_pos.next_rising, "the sunrise reported at dusk");
    assert!(sunrise_payload.elevation >= 0.0);

    // Both facts live on the same owned thing.
    assert_eq!(dusk.path.as_str(), format!("/astronomy/{DEFAULT_SUN_KEY}"));
    assert_eq!(
        sunrise.path.as_str(),
        format!("/astronomy/{DEFAULT_SUN_KEY}")
    );

    harness.shutdown();
}
