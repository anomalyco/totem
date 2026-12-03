//! Smoke tests for the public adapter factory. These build the `AdapterApp` but do not run a
//! bus, so they prove configuration, schema declaration and grant construction succeed.

use totem_adapter_alarm::{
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
