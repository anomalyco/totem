//! End-to-end proof for the virtual power and energy estimator.
//!
//! Every assertion goes through a real hardened `totem-core` bus via the SDK `TestHarness`:
//! source Facts are emitted by another Thing, the estimator folds them through its pure
//! reducer and publishes retained `power@1`/`energy@1` Facts on the Things it owns. Integration
//! arithmetic is proven exhaustively by the reducer unit tests; these tests prove the bus
//! wiring, causality, clamped configuration and the five model families end to end.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_powercalc::schemas::{energy, power};
use totem_adapter_powercalc::{
    build_adapter, ColorTempPoint, DeviceConfig, GroupSource, IntegrationMethod, PowerCalcConfig,
    PowerModel,
};
use totem_adapter_sdk::schemas::{brightness, color_temp, switch};
use totem_adapter_sdk::totem_core::{
    Adapter, EgressRule, Event, SafetyClass, SandboxCapability, Schema, SchemaName,
};
use totem_adapter_sdk::{SdkResult, TestHarness};

const KETTLE: &str = "/home/kitchen/kettle";
const LAMP: &str = "/home/living/lamp";
const BULB: &str = "/home/living/bulb";
const PLAYER: &str = "/home/living/player";
const INVERTER: &str = "/home/solar/inverter";

const KETTLE_METER: &str = "/adapters/powercalc/kettle";
const LAMP_METER: &str = "/adapters/powercalc/lamp";
const BULB_METER: &str = "/adapters/powercalc/bulb";
const PLAYER_METER: &str = "/adapters/powercalc/player";
const ROOM_METER: &str = "/adapters/powercalc/room";

const WAIT: Duration = Duration::from_secs(3);

fn media_player() -> SchemaName {
    SchemaName::parse("media_player@1").expect("static schema valid")
}

fn fixed(key: &str, path: &str, on_watts: f64, standby_watts: f64) -> DeviceConfig {
    DeviceConfig::new(
        key,
        path,
        PowerModel::Fixed {
            on_watts,
            standby_watts,
        },
    )
}

async fn mount(harness: &TestHarness, config: PowerCalcConfig) -> SdkResult<()> {
    let app = build_adapter(config)?;
    harness.mount_app(app).await?;
    Ok(())
}

/// Awaits the next `schema` Fact on `path` whose payload satisfies `predicate`.
async fn expect_fact_where<F>(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    predicate: F,
) -> Event
where
    F: Fn(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "no {schema} Fact matched within {WAIT:?}"
        );
        match harness
            .next_fact_matching(path, schema.clone(), remaining)
            .await
        {
            Ok(event) => {
                if predicate(&event.payload) {
                    return event;
                }
            }
            Err(err) => panic!("no {schema} Fact on {path} matched: {err}"),
        }
    }
}

fn watts(payload: &Value) -> f64 {
    payload["watts"].as_f64().expect("power@1 carries watts")
}

fn kwh(payload: &Value) -> f64 {
    payload["kwh"].as_f64().expect("energy@1 carries kwh")
}

/// Baseline retained Facts exist before the source ever speaks.
#[tokio::test]
async fn a_virtual_meter_publishes_a_zero_baseline_before_any_observation() {
    let harness = TestHarness::new();
    harness
        .register_thing(KETTLE, vec![switch()], Vec::new())
        .expect("source thing");
    mount(
        &harness,
        PowerCalcConfig::new("/adapters/powercalc")
            .with_device(fixed("kettle", KETTLE, 1_500.0, 0.0)),
    )
    .await
    .expect("adapter mounts");

    let baseline = harness
        .next_fact_matching(KETTLE_METER, power(), WAIT)
        .await
        .expect("baseline power fact");
    assert_eq!(watts(&baseline.payload), 0.0);

    let baseline_energy = harness
        .next_fact_matching(KETTLE_METER, energy(), WAIT)
        .await
        .expect("baseline energy fact");
    assert_eq!(kwh(&baseline_energy.payload), 0.0);
    assert_eq!(baseline_energy.payload["cumulative"], json!(true));
}

#[tokio::test]
async fn a_fixed_switch_estimates_watts_and_keeps_cumulative_energy() {
    let harness = TestHarness::new();
    harness
        .register_thing(KETTLE, vec![switch()], Vec::new())
        .expect("source thing");
    mount(
        &harness,
        PowerCalcConfig::new("/adapters/powercalc")
            .with_device(fixed("kettle", KETTLE, 1_500.0, 0.5)),
    )
    .await
    .expect("adapter mounts");

    let on = harness
        .emit(KETTLE, switch(), json!({ "on": true }))
        .expect("switch fact");
    let fact = expect_fact_where(&harness, KETTLE_METER, power(), |payload| {
        watts(payload) == 1_500.0
    })
    .await;
    assert_eq!(fact.causality.caused_by, Some(on));
    assert!(fact.payload["timestamp"].is_string());

    tokio::time::sleep(Duration::from_millis(100)).await;
    harness
        .emit(KETTLE, switch(), json!({ "on": false }))
        .expect("switch fact");

    let energy_fact = expect_fact_where(&harness, KETTLE_METER, energy(), |payload| {
        kwh(payload) > 0.0
    })
    .await;
    assert_eq!(energy_fact.payload["cumulative"], json!(true));
    let first = kwh(&energy_fact.payload);
    assert!(first > 0.0, "energy must accumulate while the kettle is on");

    let off = expect_fact_where(&harness, KETTLE_METER, power(), |payload| {
        watts(payload) == 0.5
    })
    .await;
    assert_eq!(off.payload["watts"], json!(0.5));
}

#[tokio::test]
async fn a_linear_dimmer_tracks_brightness_and_standby() {
    let harness = TestHarness::new();
    harness
        .register_thing(LAMP, vec![switch(), brightness()], Vec::new())
        .expect("source thing");
    mount(
        &harness,
        PowerCalcConfig::new("/adapters/powercalc").with_device(DeviceConfig::new(
            "lamp",
            LAMP,
            PowerModel::Linear {
                min_watts: 4.0,
                max_watts: 40.0,
                standby_watts: 0.5,
            },
        )),
    )
    .await
    .expect("adapter mounts");

    harness
        .emit(LAMP, switch(), json!({ "on": true }))
        .expect("switch fact");
    let full = expect_fact_where(&harness, LAMP_METER, power(), |payload| {
        watts(payload) == 40.0
    })
    .await;
    assert_eq!(full.payload["watts"], json!(40.0));

    harness
        .emit(LAMP, brightness(), json!({ "level": 0.25 }))
        .expect("brightness fact");
    expect_fact_where(&harness, LAMP_METER, power(), |payload| {
        (watts(payload) - 13.0).abs() < 1e-9
    })
    .await;

    harness
        .emit(LAMP, switch(), json!({ "on": false }))
        .expect("switch fact");
    expect_fact_where(&harness, LAMP_METER, power(), |payload| {
        (watts(payload) - 0.5).abs() < 1e-9
    })
    .await;
}

#[tokio::test]
async fn a_colour_temperature_curve_interpolates_brightness_and_kelvin() {
    let harness = TestHarness::new();
    harness
        .register_thing(BULB, vec![switch(), brightness(), color_temp()], Vec::new())
        .expect("source thing");
    mount(
        &harness,
        PowerCalcConfig::new("/adapters/powercalc").with_device(DeviceConfig::new(
            "bulb",
            BULB,
            PowerModel::ColorTempLut {
                points: vec![
                    ColorTempPoint {
                        kelvin: 2_700,
                        min_watts: 2.0,
                        max_watts: 8.0,
                    },
                    ColorTempPoint {
                        kelvin: 6_500,
                        min_watts: 2.0,
                        max_watts: 12.0,
                    },
                ],
                standby_watts: 0.3,
            },
        )),
    )
    .await
    .expect("adapter mounts");

    harness
        .emit(BULB, color_temp(), json!({ "kelvin": 4_600 }))
        .expect("colour temperature fact");
    harness
        .emit(BULB, brightness(), json!({ "level": 0.5 }))
        .expect("brightness fact");

    expect_fact_where(&harness, BULB_METER, power(), |payload| {
        (watts(payload) - 6.0).abs() < 1e-9
    })
    .await;
}

#[tokio::test]
async fn a_multi_state_player_maps_its_state_word_to_watts() {
    let harness = TestHarness::new();
    harness
        .register_schema(
            Schema::new(media_player(), json!({ "type": "object" }))
                .with_retained(true)
                .with_safety(SafetyClass::Standard),
        )
        .expect("media schema");
    harness
        .register_thing(PLAYER, vec![media_player()], Vec::new())
        .expect("source thing");

    let mut states = BTreeMap::new();
    states.insert("playing".to_owned(), 120.0);
    states.insert("paused".to_owned(), 8.0);
    states.insert("idle".to_owned(), 5.0);
    states.insert("off".to_owned(), 0.5);
    mount(
        &harness,
        PowerCalcConfig::new("/adapters/powercalc").with_device(DeviceConfig::new(
            "player",
            PLAYER,
            PowerModel::MultiState {
                states,
                standby_watts: 0.5,
            },
        )),
    )
    .await
    .expect("adapter mounts");

    harness
        .emit(
            PLAYER,
            media_player(),
            json!({ "state": "playing", "muted": false }),
        )
        .expect("media fact");
    expect_fact_where(&harness, PLAYER_METER, power(), |payload| {
        watts(payload) == 120.0
    })
    .await;

    harness
        .emit(
            PLAYER,
            media_player(),
            json!({ "state": "paused", "muted": false }),
        )
        .expect("media fact");
    expect_fact_where(&harness, PLAYER_METER, power(), |payload| {
        watts(payload) == 8.0
    })
    .await;
}

#[tokio::test]
async fn a_group_sums_virtual_members_and_a_real_power_sensor() {
    let harness = TestHarness::new();
    harness
        .register_thing(LAMP, vec![switch()], Vec::new())
        .expect("lamp thing");
    harness
        .register_thing("/home/living/tv", vec![switch()], Vec::new())
        .expect("tv thing");
    harness
        .register_thing(INVERTER, Vec::new(), Vec::new())
        .expect("inverter thing");
    mount(
        &harness,
        PowerCalcConfig::new("/adapters/powercalc")
            .with_device(fixed("lamp", LAMP, 100.0, 0.0))
            .with_device(fixed("tv", "/home/living/tv", 50.0, 0.0))
            .with_device(DeviceConfig::new(
                "room",
                "/home/living/group",
                PowerModel::GroupSum {
                    sources: vec![
                        GroupSource::Device {
                            key: "lamp".to_owned(),
                        },
                        GroupSource::Device {
                            key: "tv".to_owned(),
                        },
                        GroupSource::Power {
                            path: INVERTER.to_owned(),
                        },
                    ],
                },
            )),
    )
    .await
    .expect("adapter mounts");

    harness
        .emit(LAMP, switch(), json!({ "on": true }))
        .expect("lamp fact");
    harness
        .emit("/home/living/tv", switch(), json!({ "on": true }))
        .expect("tv fact");
    harness
        .emit(INVERTER, power(), json!({ "watts": 25.0 }))
        .expect("inverter fact");

    expect_fact_where(&harness, ROOM_METER, power(), |payload| {
        (watts(payload) - 175.0).abs() < 1e-9
    })
    .await;
}

#[tokio::test]
async fn left_riemann_configuration_is_honoured_on_the_bus() {
    let harness = TestHarness::new();
    harness
        .register_thing(KETTLE, vec![switch()], Vec::new())
        .expect("source thing");
    mount(
        &harness,
        PowerCalcConfig::new("/adapters/powercalc")
            .with_integration(IntegrationMethod::LeftRiemann)
            .with_device(fixed("kettle", KETTLE, 1_000.0, 0.0)),
    )
    .await
    .expect("adapter mounts");

    harness
        .emit(KETTLE, switch(), json!({ "on": true }))
        .expect("switch fact");
    expect_fact_where(&harness, KETTLE_METER, power(), |payload| {
        watts(payload) == 1_000.0
    })
    .await;
}

#[test]
fn an_invalid_configuration_is_refused_before_mounting() {
    let config = PowerCalcConfig::new("/adapters/powercalc").with_device(DeviceConfig::new(
        "room",
        "/home/room",
        PowerModel::GroupSum {
            sources: vec![GroupSource::Device {
                key: "missing".to_owned(),
            }],
        },
    ));
    match build_adapter(config) {
        Ok(_) => panic!("an unknown group member must be refused"),
        Err(err) => assert_eq!(err.error_code(), "unknown_device"),
    }
}

#[test]
fn the_estimator_declares_no_network_egress() {
    let config = PowerCalcConfig::new("/adapters/powercalc");
    let app = build_adapter(config).expect("empty configuration is valid");
    assert!(app
        .manifest()
        .sandbox
        .iter()
        .all(|capability| { matches!(capability, SandboxCapability::Egress(EgressRule::None)) }));
}
