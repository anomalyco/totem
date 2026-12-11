//! Simulated end-to-end proof for the smart-home health adapter.
//!
//! Every test mounts the real adapter on a hardened `totem-core` bus through the SDK
//! `TestHarness`, emits ordinary Facts as a foreign device, and asserts on the versioned Facts
//! the adapter publishes. No network, no vendor device and no wall-clock time travel is used.

use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_health::{
    alert_thing_path, audit_thing_path, battery_alert_name, battery_level_name,
    battery_replaced_request_name, battery_summary_name, build_health_app, health_audit_name,
    health_stale_name, health_time_in_state_name, stale_thing_path, summary_thing_path,
    time_in_state_thing_path, AuditFlowConfig, AuditRoomConfig, BatteryConfig, HealthConfig,
    StateTrackerConfig, WatchConfig,
};
use totem_adapter_sdk::schemas::{self, switch};
use totem_adapter_sdk::{SdkResult, TestHarness};
use totem_core::{EventKind, SafetyClass, Schema, SchemaName};

const PREFIX: &str = "/adapters/health";
const SENSOR: &str = "/home/hallway/sensor";
const LAMP: &str = "/home/kitchen/lamp";
const LIGHT: &str = "/home/hallway/light";

/// How long an end-to-end assertion waits.
const WAIT: Duration = Duration::from_secs(4);

/// A short window used to prove that nothing was emitted.
const QUIET: Duration = Duration::from_millis(350);

fn battery_schema() -> Schema {
    Schema::new(
        battery_level_name(),
        json!({
            "type": "object",
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "low": { "type": "boolean" },
                "charge_level": { "type": ["string", "integer"] },
                "state": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Foreign test battery level")
}

fn configure(harness: &TestHarness, path: &str) -> SdkResult<()> {
    if harness
        .bus()
        .paths()
        .resolve(&totem_core::Path::new(path)?)
        .is_none()
    {
        harness.register_thing(path, vec![schemas::switch()], Vec::new())?;
    }
    Ok(())
}

fn register_battery(harness: &TestHarness, path: &str) -> SdkResult<()> {
    harness.register_schema(battery_schema())?;
    harness.register_thing(path, vec![battery_level_name()], Vec::new())?;
    Ok(())
}

async fn mount(config: HealthConfig) -> TestHarness {
    let harness = TestHarness::new();
    let app = build_health_app(config).expect("health app builds");
    harness
        .mount_app(app)
        .await
        .expect("health adapter becomes ready");
    harness
}

async fn expect_fact_where<F>(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    predicate: F,
) -> Value
where
    F: Fn(&Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "no {schema} Fact on {path} matched within {WAIT:?}"
        );
        match harness
            .next_fact_matching(path, schema.clone(), remaining)
            .await
        {
            Ok(event) => {
                if predicate(&event.payload) {
                    return event.payload;
                }
            }
            Err(err) => panic!("no matching {schema} Fact on {path}: {err}"),
        }
    }
}

async fn assert_no_fact(harness: &TestHarness, path: &str, schema: SchemaName) {
    if let Ok(event) = harness
        .next_fact_matching(path, schema.clone(), QUIET)
        .await
    {
        panic!("unexpected {schema} Fact on {path}: {}", event.payload);
    }
}

fn base_battery_config() -> HealthConfig {
    HealthConfig::new(PREFIX)
        .with_evaluate_interval_ms(100)
        .with_low_battery_percent(20.0)
        .with_battery(
            BatteryConfig::new(SENSOR, "Hallway Sensor", "CR2032", 2)
                .with_last_replaced_iso("2026-01-01T00:00:00Z"),
        )
}

#[tokio::test]
async fn battery_readings_drive_alerts_summary_and_shopping_list() {
    let harness = mount(base_battery_config()).await;
    register_battery(&harness, SENSOR).expect("battery Thing");

    harness
        .emit(SENSOR, battery_level_name(), json!({"level": 15}))
        .expect("reading accepted");

    let alert = expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("low")
    })
    .await;
    assert_eq!(alert["path"], json!(SENSOR));
    assert_eq!(alert["percent"], json!(15.0));
    assert_eq!(alert["battery_type"], json!("CR2032"));

    let summary = expect_fact_where(&harness, SUMMARY, battery_summary_name(), |payload| {
        payload["low_total"] == json!(1)
    })
    .await;
    assert_eq!(summary["low_devices"][0]["name"], json!("Hallway Sensor"));
    assert_eq!(summary["shopping_list"][0]["battery_type"], json!("CR2032"));
    assert_eq!(summary["shopping_list"][0]["quantity"], json!(2));

    harness
        .emit(SENSOR, battery_level_name(), json!({"level": 85}))
        .expect("reading accepted");
    expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("recovered")
    })
    .await;
    expect_fact_where(&harness, SUMMARY, battery_summary_name(), |payload| {
        payload["low_total"] == json!(0)
    })
    .await;
}

#[tokio::test]
async fn battery_low_flag_without_percentage_drives_alert_summary_and_recovery() {
    let harness = mount(base_battery_config()).await;
    register_battery(&harness, SENSOR).expect("battery Thing");

    harness
        .emit(SENSOR, battery_level_name(), json!({"low": true}))
        .expect("flag-only low reading accepted");

    let alert = expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("low")
    })
    .await;
    assert_eq!(alert["path"], json!(SENSOR));
    assert_eq!(alert["percent"], json!(null));
    assert_eq!(alert["battery_type"], json!("CR2032"));

    let summary = expect_fact_where(&harness, SUMMARY, battery_summary_name(), |payload| {
        payload["low_total"] == json!(1)
    })
    .await;
    assert_eq!(summary["low_devices"][0]["name"], json!("Hallway Sensor"));
    assert_eq!(summary["low_devices"][0]["percent"], json!(null));
    assert_eq!(summary["shopping_list"][0]["battery_type"], json!("CR2032"));
    assert_eq!(summary["shopping_list"][0]["quantity"], json!(2));
    assert_eq!(summary["unseen"], json!([]));

    harness
        .emit(SENSOR, battery_level_name(), json!({"low": false}))
        .expect("flag-only recovery reading accepted");

    let recovered = expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("recovered")
    })
    .await;
    assert_eq!(recovered["path"], json!(SENSOR));
    assert_eq!(recovered["percent"], json!(null));

    let cleared = expect_fact_where(&harness, SUMMARY, battery_summary_name(), |payload| {
        payload["low_total"] == json!(0)
            && payload["unseen"]
                .as_array()
                .is_some_and(Vec::is_empty)
    })
    .await;
    assert_eq!(cleared["low_devices"], json!([]));
}

#[tokio::test]
async fn battery_charge_level_without_percentage_drives_alert_and_clears() {
    let harness = mount(base_battery_config()).await;
    register_battery(&harness, SENSOR).expect("battery Thing");

    harness
        .emit(
            SENSOR,
            battery_level_name(),
            json!({"charge_level": "warning"}),
        )
        .expect("charge_level warning accepted");

    let alert = expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("low")
    })
    .await;
    assert_eq!(alert["path"], json!(SENSOR));
    assert_eq!(alert["percent"], json!(null));

    harness
        .emit(SENSOR, battery_level_name(), json!({"charge_level": "ok"}))
        .expect("charge_level ok accepted");

    let recovered = expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("recovered")
    })
    .await;
    assert_eq!(recovered["path"], json!(SENSOR));
    assert_eq!(recovered["percent"], json!(null));
}

#[tokio::test]
async fn replacement_request_resets_the_latch_and_a_still_low_reading_re_alerts() {
    let harness = mount(base_battery_config()).await;
    register_battery(&harness, SENSOR).expect("battery Thing");

    harness
        .emit(SENSOR, battery_level_name(), json!({"level": 4}))
        .expect("reading accepted");
    expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("low")
    })
    .await;

    let response = harness
        .request(
            SUMMARY,
            battery_replaced_request_name(),
            json!({"path": SENSOR}),
        )
        .await
        .expect("request answered");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.payload["ok"], json!(true));
    assert_eq!(response.payload["path"], json!(SENSOR));
    assert_eq!(response.payload["low"], json!(false));

    expect_fact_where(&harness, SUMMARY, battery_summary_name(), |payload| {
        payload["low_total"] == json!(0)
    })
    .await;

    harness
        .emit(SENSOR, battery_level_name(), json!({"level": 5}))
        .expect("reading accepted");
    expect_fact_where(&harness, ALERT, battery_alert_name(), |payload| {
        payload["kind"] == json!("low")
    })
    .await;
}

#[tokio::test]
async fn replacement_request_for_an_unknown_battery_is_an_adapter_error() {
    let harness = mount(base_battery_config()).await;
    register_battery(&harness, SENSOR).expect("battery Thing");

    let response = harness
        .request(
            SUMMARY,
            battery_replaced_request_name(),
            json!({"path": "/home/not/a/battery"}),
        )
        .await
        .expect("request answered");
    assert!(
        matches!(
            response.kind,
            EventKind::Response { .. } | EventKind::Rejection { .. }
        ),
        "unexpected response kind: {:?}",
        response.kind
    );
    assert_eq!(response.payload["code"], json!("unknown_battery"));
}

#[tokio::test]
async fn watchdog_reports_stale_then_recovers_on_activity() {
    let harness = mount(
        HealthConfig::new(PREFIX)
            .with_evaluate_interval_ms(50)
            .with_stale_after_secs(1)
            .with_watch(WatchConfig::new(SENSOR, "Hallway Sensor")),
    )
    .await;
    configure(&harness, SENSOR).expect("foreign Thing");

    let stale = expect_fact_where(&harness, STALE, health_stale_name(), |payload| {
        payload["state"] == json!("stale")
    })
    .await;
    assert_eq!(stale["path"], json!(SENSOR));
    assert_eq!(stale["never_seen"], json!(true));
    assert_eq!(stale["last_seen"], json!(null));

    harness
        .emit(SENSOR, switch(), json!({"on": true}))
        .expect("activity accepted");
    let online = expect_fact_where(&harness, STALE, health_stale_name(), |payload| {
        payload["state"] == json!("online")
    })
    .await;
    assert_eq!(online["path"], json!(SENSOR));
    assert_eq!(online["never_seen"], json!(false));
}

#[tokio::test]
async fn audit_reports_dangling_references_and_unroomed_things() {
    let harness = mount(
        HealthConfig::new(PREFIX)
            .with_evaluate_interval_ms(50)
            .with_audit_flow(
                AuditFlowConfig::new("welcome", "Welcome Home")
                    .with_target_paths([SENSOR, "/home/does-not-exist"]),
            )
            .with_audit_room(AuditRoomConfig::new("hall", "Hall").with_device_paths([SENSOR])),
    )
    .await;
    configure(&harness, SENSOR).expect("sensor");
    configure(&harness, LAMP).expect("lamp");

    let audit = expect_fact_where(&harness, AUDIT, health_audit_name(), |payload| {
        let has_dangling = payload["dangling_targets"]
            .as_array()
            .is_some_and(|targets| {
                targets
                    .iter()
                    .any(|target| target["path"] == json!("/home/does-not-exist"))
            });
        let has_unroomed_lamp = payload["unroomed_things"]
            .as_array()
            .is_some_and(|paths| paths.iter().any(|path| path == &json!(LAMP)));
        has_dangling && has_unroomed_lamp
    })
    .await;

    assert_eq!(audit["checked_flows"], json!(1));
    assert_eq!(audit["checked_rooms"], json!(1));
    let unroomed = audit["unroomed_things"]
        .as_array()
        .expect("unroomed array")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    assert!(unroomed.contains(&LAMP), "unroomed: {unroomed:?}");
    assert!(!unroomed.contains(&SENSOR));
    assert!(!unroomed.iter().any(|path| path.starts_with("/adapters")));
}

#[tokio::test]
async fn time_in_state_reports_a_change_and_stays_quiet_on_a_repeat() {
    let harness = mount(
        HealthConfig::new(PREFIX)
            .with_evaluate_interval_ms(50)
            .with_state_tracker(StateTrackerConfig::new(LIGHT, "Hallway Light")),
    )
    .await;
    configure(&harness, LIGHT).expect("light");

    harness
        .emit(LIGHT, switch(), json!({"on": true}))
        .expect("on accepted");
    let on = expect_fact_where(&harness, TIME, health_time_in_state_name(), |payload| {
        payload["state"] == json!("on")
    })
    .await;
    assert_eq!(on["changed"], json!(true));
    assert_eq!(on["elapsed_secs"], json!(0));

    harness
        .emit(LIGHT, switch(), json!({"on": true}))
        .expect("repeat accepted");
    assert_no_fact(&harness, TIME, health_time_in_state_name()).await;

    harness
        .emit(LIGHT, switch(), json!({"on": false}))
        .expect("off accepted");
    let off = expect_fact_where(&harness, TIME, health_time_in_state_name(), |payload| {
        payload["state"] == json!("off")
    })
    .await;
    assert_eq!(off["previous_state"], json!("on"));
    assert_eq!(off["changed"], json!(true));
}

const SUMMARY: &str = "/adapters/health/battery";
const ALERT: &str = "/adapters/health/alerts";
const STALE: &str = "/adapters/health/stale";
const AUDIT: &str = "/adapters/health/audit";
const TIME: &str = "/adapters/health/time-in-state";

#[test]
fn public_path_helpers_match_the_constants_used_by_the_tests() {
    let prefix = totem_core::Path::new(PREFIX).expect("prefix");
    assert_eq!(summary_thing_path(&prefix), SUMMARY);
    assert_eq!(alert_thing_path(&prefix), ALERT);
    assert_eq!(stale_thing_path(&prefix), STALE);
    assert_eq!(audit_thing_path(&prefix), AUDIT);
    assert_eq!(time_in_state_thing_path(&prefix), TIME);
}
