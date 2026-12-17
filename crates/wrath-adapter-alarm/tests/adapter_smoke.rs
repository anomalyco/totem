//! Smoke tests for the public adapter factory. Includes a supervised restart with a pinned panel.

use wrath_adapter_alarm::{
    build_alarm_adapter, AlarmAdapter, AlarmConfig, AlarmSensorConfig, AlarmUserConfig, PinHash,
    PinInput, SensorKind, ZoneKind,
};

const SALT: [u8; 16] = [13u8; 16];

fn config() -> AlarmConfig {
    let pin = PinInput::new("1234").unwrap();
    let hash = PinHash::derive_with_rounds(&pin, 1, SALT, 4_096).unwrap();
    AlarmConfig::new("/security")
        .with_sensor(AlarmSensorConfig::new(
            "/sensors/front_door",
            "Front Door",
            SensorKind::Contact,
            ZoneKind::Perimeter,
        ))
        .with_user(AlarmUserConfig::new(1, "Resident", hash))
        .with_siren_target("/actuators/siren")
        .with_notify_target("/notify/push")
}

#[test]
fn a_valid_configuration_builds_the_adapter() {
    assert!(build_alarm_adapter(config()).is_ok());
    assert!(AlarmAdapter::build(config()).is_ok());
}

#[test]
fn an_invalid_configuration_is_refused_before_startup() {
    let invalid = config().with_panel_path("/elsewhere/panel");
    assert!(build_alarm_adapter(invalid).is_err());
}

#[test]
fn an_invalid_sensor_zone_is_refused_before_startup() {
    let invalid = config().with_sensor(AlarmSensorConfig::new(
        "/sensors/smoke",
        "Smoke",
        SensorKind::Smoke,
        ZoneKind::Interior,
    ));
    assert!(build_alarm_adapter(invalid).is_err());
}

#[tokio::test]
async fn restart_publishes_the_saved_panel_before_any_new_command() {
    use serde_json::json;
    use wrath_adapter_alarm::{
        alarm_control, alarm_event, security_system, security_system_request,
    };
    use wrath_adapter_sdk::{
        wrath_core::{BusAction, PrincipalId, SchemaPattern},
        TestHarness,
    };

    let file = std::env::temp_dir().join(format!("panel-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let mut config = config().with_lockout(wrath_adapter_alarm::LockoutPolicy::new(3, 300));
    config.state_file = Some(file.clone());
    let path = &config.panel_path;
    let mut saved = None;
    for _ in 0..2 {
        let h = TestHarness::new();
        let principal = PrincipalId::new("/adapters/alarm").unwrap();
        let id = h
            .mount_owned_critical_thing(
                &principal,
                path,
                vec![security_system(), alarm_event()],
                vec![security_system_request(), alarm_control()],
            )
            .unwrap();
        for schema in [
            security_system(),
            alarm_event(),
            security_system_request(),
            alarm_control(),
        ] {
            h.pin_adapter_critical_thing(&principal, path, schema)
                .unwrap();
        }
        h.mount_app(build_alarm_adapter(config.clone()).unwrap())
            .await
            .unwrap();
        let initial = h.bus().retained_event(id, &security_system()).unwrap();
        h.pin_thing(
            &PrincipalId::root(),
            BusAction::Request,
            id,
            SchemaPattern::Exact(alarm_control()),
        )
        .unwrap();
        if let Some(expected) = saved {
            assert_eq!(initial.payload, expected);
            let response = h
                .request(
                    path,
                    alarm_control(),
                    json!({"action":"disarm","user_slot":1,"pin":"1234"}),
                )
                .await
                .unwrap();
            assert_eq!(response.payload["code"], "pin_locked_out");
            break;
        }
        assert_eq!(initial.payload["mode"], "disarmed");
        let response = h
            .request(path, alarm_control(), json!({"action":"panic"}))
            .await
            .unwrap();
        assert_eq!(response.payload["mode"], "panic", "{response:?}");
        for _ in 0..3 {
            let denied = h
                .request(
                    path,
                    alarm_control(),
                    json!({"action":"disarm","user_slot":1,"pin":"9999"}),
                )
                .await
                .unwrap();
            assert_eq!(denied.schema, wrath_adapter_sdk::schemas::adapter_error());
        }
        // Each failed attempt advances the private sequence without emitting
        // another public panel report.
        let mut expected = response.payload;
        expected["sequence"] = json!(4);
        saved = Some(expected);
        h.shutdown();
    }
    std::fs::remove_file(file).unwrap();
}
