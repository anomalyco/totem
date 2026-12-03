//! Contract tests for the schemas and payloads other adapters depend on.

use serde_json::json;
use totem_adapter_alarm::{
    alarm_control_schema, alarm_event_schema, co_schema, contact_schema, leak_schema,
    motion_schema, notify_send_request_schema, occupancy_schema, security_system_request_schema,
    security_system_schema, smoke_schema, AlarmEvent, AlarmEventKind, AlarmMode, AlarmType,
    SecuritySystemState,
};
use totem_adapter_sdk::totem_core::SafetyClass;
use totem_adapter_sdk::TypedSchema;

#[test]
fn the_panel_and_control_surfaces_are_critical() {
    assert_eq!(security_system_schema().safety, SafetyClass::Critical);
    assert_eq!(
        security_system_request_schema().safety,
        SafetyClass::Critical
    );
    assert_eq!(alarm_control_schema().safety, SafetyClass::Critical);
}

#[test]
fn watched_sensors_and_events_stay_standard_and_read_only_by_class() {
    for schema in [
        contact_schema(),
        motion_schema(),
        occupancy_schema(),
        smoke_schema(),
        leak_schema(),
        co_schema(),
        alarm_event_schema(),
        notify_send_request_schema(),
    ] {
        assert_eq!(schema.safety, SafetyClass::Standard, "{}", schema.name);
    }
}

#[test]
fn the_panel_payload_carries_hap_compatible_current_and_target_states() {
    let state = SecuritySystemState {
        state: AlarmMode::ArmedNight.hap_state().to_owned(),
        target_state: "armed_night".to_owned(),
        mode: AlarmMode::ArmedNight,
        alarm_type: None,
        open_sensors: vec!["/security/front_door".to_owned()],
        bypassed_sensors: Vec::new(),
        exit_deadline_secs: None,
        entry_deadline_secs: None,
        changed_by: Some(1),
        last_changed_at_secs: Some(1_700_000_000),
        sequence: 7,
    };
    let value = serde_json::to_value(&state).unwrap();
    assert_eq!(value["state"], json!("armed_night"));
    assert_eq!(value["target_state"], json!("armed_night"));
    assert_eq!(value["mode"], json!("armed_night"));
    assert_eq!(value["sequence"], json!(7));
}

#[test]
fn the_state_payload_never_contains_a_pin_field() {
    let state = SecuritySystemState::default();
    let text = serde_json::to_string(&state).unwrap();
    assert!(!text.contains("pin"));
    assert!(!text.contains("code"));
}

#[test]
fn the_event_payload_never_contains_a_pin_value() {
    let event = AlarmEvent {
        kind: AlarmEventKind::FailedPin,
        mode: AlarmMode::Disarmed,
        arm_mode: None,
        alarm_type: None,
        at_secs: 1_700_000_000,
        user_slot: Some(3),
        sensor: None,
        sensors: Vec::new(),
        locked_out: true,
        reason: Some("invalid_pin".to_owned()),
        sequence: 2,
    };
    let text = serde_json::to_string(&event).unwrap();
    assert!(!text.contains("1234"));
    assert!(!text.contains("pin_value"));
    assert!(text.contains("\"kind\":\"failed_pin\""));
    assert!(text.contains("\"locked_out\":true"));
}

#[test]
fn typed_schema_names_match_the_canonical_names() {
    assert_eq!(
        SecuritySystemState::schema_name().as_str(),
        "security_system@1"
    );
    assert_eq!(AlarmEvent::schema_name().as_str(), "alarm.event@1");
    assert_eq!(
        SecuritySystemState::schema_descriptor().safety,
        SafetyClass::Critical
    );
}

#[test]
fn every_alarm_type_has_a_stable_wire_name() {
    for (alarm_type, wire) in [
        (AlarmType::Intrusion, "intrusion"),
        (AlarmType::Panic, "panic"),
        (AlarmType::Smoke, "smoke"),
        (AlarmType::Leak, "leak"),
        (AlarmType::Co, "co"),
        (AlarmType::ArmingFailed, "arming_failed"),
    ] {
        assert_eq!(alarm_type.wire_name(), wire);
        assert_eq!(serde_json::to_value(alarm_type).unwrap(), json!(wire));
    }
}

#[test]
fn the_homekit_write_payload_deserializes_and_rejects_unknown_fields() {
    let parsed: totem_adapter_alarm::SecuritySystemRequest =
        serde_json::from_value(json!({ "target_state": "armed_away" })).unwrap();
    assert!(parsed.target_state.is_some());

    assert!(
        serde_json::from_value::<totem_adapter_alarm::SecuritySystemRequest>(json!({
            "target_state": "armed_away",
            "nope": true
        }))
        .is_err()
    );
}

#[test]
fn the_totem_control_payload_deserializes_and_rejects_bad_actions() {
    let parsed: totem_adapter_alarm::AlarmControlRequest = serde_json::from_value(json!({
        "action": "arm",
        "mode": "armed_night",
        "pin": "1234",
        "user_slot": 1
    }))
    .unwrap();
    assert_eq!(parsed.action, totem_adapter_alarm::ControlAction::Arm);
    assert!(parsed.mode.is_some());

    assert!(
        serde_json::from_value::<totem_adapter_alarm::AlarmControlRequest>(json!({
            "action": "explode"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<totem_adapter_alarm::AlarmControlRequest>(json!({
            "action": "disarm",
            "pin": "12"
        }))
        .is_err()
    );
}
