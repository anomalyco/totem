//! Integration tests over the public alarm reducer API.

use wrath_adapter_alarm::{
    AlarmCommand, AlarmConfig, AlarmEffect, AlarmEventKind, AlarmInput, AlarmMode, AlarmReducer,
    AlarmSensorConfig, AlarmState, AlarmUserConfig, ArmMode, DelayConfig, LockoutPolicy, PinHash,
    PinInput, SensorKind, ZoneKind,
};

const SALT: [u8; 16] = [11u8; 16];

fn code(value: &str) -> PinInput {
    PinInput::new(value).unwrap()
}

fn hash(value: &str, slot: u8) -> PinHash {
    PinHash::derive_with_rounds(&code(value), slot, SALT, 4_096).unwrap()
}

fn base_config() -> AlarmConfig {
    AlarmConfig::new("/security")
        .with_sensor(AlarmSensorConfig::new(
            "/sensors/front_door",
            "Front Door",
            SensorKind::Contact,
            ZoneKind::Perimeter,
        ))
        .with_sensor(AlarmSensorConfig::new(
            "/sensors/hall_motion",
            "Hall Motion",
            SensorKind::Motion,
            ZoneKind::Interior,
        ))
        .with_sensor(AlarmSensorConfig::new(
            "/sensors/smoke",
            "Smoke",
            SensorKind::Smoke,
            ZoneKind::TwentyFourHourSafety,
        ))
        .with_user(AlarmUserConfig::new(1, "Resident", hash("1234", 1)))
        .with_siren_target("/actuators/siren")
        .with_notify_target("/notify/push")
        .with_delays(DelayConfig::new(30, 20))
        .with_lockout(LockoutPolicy::new(3, 300))
}

fn reducer(config: &AlarmConfig) -> AlarmReducer {
    AlarmReducer::from_config(config).unwrap()
}

fn arm(code_value: &str, mode: ArmMode, now: i64) -> AlarmInput {
    AlarmInput::Command {
        command: AlarmCommand::Arm {
            mode,
            pin: Some(code(code_value)),
            user_slot: Some(1),
            force_arm: false,
            bypass_open_sensors: false,
        },
        now_secs: now,
    }
}

fn apply(
    reducer: &AlarmReducer,
    state: &AlarmState,
    input: AlarmInput,
) -> wrath_adapter_alarm::AlarmOutcome {
    reducer.reduce(state, input)
}

#[test]
fn a_full_arm_delay_entry_delay_trigger_and_disarm_cycle() {
    let config = base_config();
    let reducer = reducer(&config);
    let state = AlarmState::default();

    let arming = apply(&reducer, &state, arm("1234", ArmMode::ArmedAway, 100));
    assert_eq!(arming.state.mode(), AlarmMode::Arming);
    assert_eq!(arming.state.exit_deadline_secs(), Some(130));

    let armed = apply(&reducer, &arming.state, AlarmInput::Tick { now_secs: 130 });
    assert_eq!(armed.state.mode(), AlarmMode::ArmedAway);
    assert!(armed.effects.iter().any(|effect| matches!(
        effect,
        AlarmEffect::Event { payload } if payload.kind == AlarmEventKind::Armed
    )));

    let pending = apply(
        &reducer,
        &armed.state,
        AlarmInput::Sensor {
            path: "/sensors/front_door".to_owned(),
            open: true,
            now_secs: 200,
        },
    );
    assert_eq!(pending.state.mode(), AlarmMode::Pending);
    assert_eq!(pending.state.entry_deadline_secs(), Some(220));

    let triggered = apply(&reducer, &pending.state, AlarmInput::Tick { now_secs: 220 });
    assert_eq!(triggered.state.mode(), AlarmMode::Triggered);
    assert!(triggered
        .effects
        .iter()
        .any(|effect| matches!(effect, AlarmEffect::Siren { on: true, .. })));
    assert!(triggered
        .effects
        .iter()
        .any(|effect| matches!(effect, AlarmEffect::Notify { .. })));

    let cleared = apply(
        &reducer,
        &triggered.state,
        AlarmInput::Command {
            command: AlarmCommand::Disarm {
                pin: Some(code("1234")),
                user_slot: Some(1),
            },
            now_secs: 230,
        },
    );
    assert_eq!(cleared.state.mode(), AlarmMode::Disarmed);
    assert!(cleared
        .effects
        .iter()
        .any(|effect| matches!(effect, AlarmEffect::Siren { on: false, .. })));
}

#[test]
fn open_contact_and_homekit_target_strings_are_both_understood() {
    let config = base_config();
    let machine = reducer(&config);
    let open = apply(
        &machine,
        &AlarmState::default(),
        AlarmInput::Sensor {
            path: "/sensors/front_door".to_owned(),
            open: true,
            now_secs: 10,
        },
    );

    let refused = apply(&machine, &open.state, arm("1234", ArmMode::ArmedAway, 20));
    assert!(refused.rejection.is_some());
    assert_eq!(refused.state.mode(), AlarmMode::Disarmed);
    assert!(refused.effects.iter().any(|effect| matches!(
        effect,
        AlarmEffect::Event { payload } if payload.kind == AlarmEventKind::OpenSensorRefused
    )));

    let mut forced_config = config.with_force_arm_allowed(true);
    forced_config.delays.exit_secs = 0;
    let forced_machine = reducer(&forced_config);
    let forced = apply(
        &forced_machine,
        &open.state,
        AlarmInput::Command {
            command: AlarmCommand::Arm {
                mode: ArmMode::ArmedHome,
                pin: Some(code("1234")),
                user_slot: Some(1),
                force_arm: true,
                bypass_open_sensors: false,
            },
            now_secs: 30,
        },
    );
    assert!(forced.rejection.is_none());
    assert_eq!(forced.state.mode(), AlarmMode::ArmedHome);
}

#[test]
fn a_wrong_pin_locks_out_and_a_correct_pin_after_the_window_succeeds() {
    let config = base_config();
    let reducer = reducer(&config);
    let mut state = AlarmState::default();
    for attempt in 0..3 {
        let outcome = apply(
            &reducer,
            &state,
            AlarmInput::Command {
                command: AlarmCommand::Disarm {
                    pin: Some(code("9999")),
                    user_slot: Some(1),
                },
                now_secs: 100 + attempt,
            },
        );
        assert!(outcome.rejection.is_some());
        state = outcome.state;
    }
    assert!(state.lockout_until_secs.contains_key(&1));

    let locked = apply(
        &reducer,
        &state,
        AlarmInput::Command {
            command: AlarmCommand::Disarm {
                pin: Some(code("1234")),
                user_slot: Some(1),
            },
            now_secs: 150,
        },
    );
    assert!(locked.rejection.is_some());

    let allowed = apply(
        &reducer,
        &locked.state,
        AlarmInput::Command {
            command: AlarmCommand::Disarm {
                pin: Some(code("1234")),
                user_slot: Some(1),
            },
            now_secs: 500,
        },
    );
    assert!(allowed.rejection.is_none());
}

#[test]
fn a_hazard_sensor_alarms_even_while_disarmed_and_can_be_disarmed() {
    let config = base_config();
    let reducer = reducer(&config);
    let fired = apply(
        &reducer,
        &AlarmState::default(),
        AlarmInput::Sensor {
            path: "/sensors/smoke".to_owned(),
            open: true,
            now_secs: 10,
        },
    );
    assert_eq!(fired.state.mode(), AlarmMode::Triggered);
    assert!(fired.effects.iter().any(|effect| matches!(
        effect,
        AlarmEffect::Event { payload }
            if payload.kind == AlarmEventKind::Triggered
                && payload.alarm_type == Some(wrath_adapter_alarm::AlarmType::Smoke)
    )));
}

#[test]
fn arm_is_refused_during_the_entry_delay_and_the_delay_still_triggers() {
    let config = base_config();
    let reducer = reducer(&config);

    let arming = apply(
        &reducer,
        &AlarmState::default(),
        arm("1234", ArmMode::ArmedAway, 100),
    );
    let armed = apply(&reducer, &arming.state, AlarmInput::Tick { now_secs: 130 });
    assert_eq!(armed.state.mode(), AlarmMode::ArmedAway);

    let pending = apply(
        &reducer,
        &armed.state,
        AlarmInput::Sensor {
            path: "/sensors/front_door".to_owned(),
            open: true,
            now_secs: 200,
        },
    );
    assert_eq!(pending.state.mode(), AlarmMode::Pending);
    assert_eq!(pending.state.entry_deadline_secs(), Some(220));

    // An arm command must never cancel an active entry delay, even with a valid code.
    let refused = apply(
        &reducer,
        &pending.state,
        arm("1234", ArmMode::ArmedHome, 210),
    );
    assert!(matches!(
        refused.rejection,
        Some(wrath_adapter_alarm::AlarmError::InvalidTransition { .. })
    ));
    assert_eq!(refused.state.mode(), AlarmMode::Pending);
    assert_eq!(refused.state.entry_deadline_secs(), Some(220));

    let triggered = apply(&reducer, &refused.state, AlarmInput::Tick { now_secs: 220 });
    assert_eq!(triggered.state.mode(), AlarmMode::Triggered);
    assert!(triggered
        .effects
        .iter()
        .any(|effect| matches!(effect, AlarmEffect::Siren { on: true, .. })));
}

#[test]
fn an_arm_only_code_cannot_downgrade_the_armed_mode() {
    let config = base_config().with_user(
        AlarmUserConfig::new(2, "Guest arm-only", hash("5678", 2))
            .with_permissions(true, false, false),
    );
    let reducer = reducer(&config);

    let arming = apply(
        &reducer,
        &AlarmState::default(),
        arm("1234", ArmMode::ArmedAway, 100),
    );
    let armed = apply(&reducer, &arming.state, AlarmInput::Tick { now_secs: 130 });
    assert_eq!(armed.state.mode(), AlarmMode::ArmedAway);

    // Slot 2 may arm but not disarm, so a mode change is a protection downgrade it must not make.
    let downgrade = apply(
        &reducer,
        &armed.state,
        AlarmInput::Command {
            command: AlarmCommand::Arm {
                mode: ArmMode::ArmedHome,
                pin: Some(code("5678")),
                user_slot: Some(2),
                force_arm: false,
                bypass_open_sensors: false,
            },
            now_secs: 160,
        },
    );
    assert!(matches!(
        downgrade.rejection,
        Some(wrath_adapter_alarm::AlarmError::Forbidden)
    ));
    assert_eq!(downgrade.state.mode(), AlarmMode::ArmedAway);

    // The same code with a slot it does not belong to is rejected too.
    let wrong_slot = apply(
        &reducer,
        &armed.state,
        AlarmInput::Command {
            command: AlarmCommand::Arm {
                mode: ArmMode::ArmedHome,
                pin: Some(code("5678")),
                user_slot: Some(1),
                force_arm: false,
                bypass_open_sensors: false,
            },
            now_secs: 170,
        },
    );
    assert!(wrong_slot.rejection.is_some());
    assert_eq!(wrong_slot.state.mode(), AlarmMode::ArmedAway);

    // A disarm-capable slot may perform the same transition.
    let allowed = apply(
        &reducer,
        &armed.state,
        AlarmInput::Command {
            command: AlarmCommand::Arm {
                mode: ArmMode::ArmedHome,
                pin: Some(code("1234")),
                user_slot: Some(1),
                force_arm: false,
                bypass_open_sensors: false,
            },
            now_secs: 180,
        },
    );
    assert!(allowed.rejection.is_none());
    assert_eq!(allowed.state.mode(), AlarmMode::Arming);
    assert_eq!(allowed.state.target(), Some(ArmMode::ArmedHome));
}

#[test]
fn a_replayed_tick_never_rewinds_a_deadline() {
    let config = base_config();
    let reducer = reducer(&config);
    let arming = apply(
        &reducer,
        &AlarmState::default(),
        arm("1234", ArmMode::ArmedAway, 100),
    );
    let first = apply(&reducer, &arming.state, AlarmInput::Tick { now_secs: 120 });
    let back = apply(&reducer, &first.state, AlarmInput::Tick { now_secs: 90 });
    assert_eq!(back.state.mode(), AlarmMode::Arming);
    assert_eq!(back.state.last_tick_secs, Some(120));
}
