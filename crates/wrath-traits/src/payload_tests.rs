use crate::*;
use serde_json::json;
#[cfg(feature = "schema")]
use serde_json::Value;

#[test]
fn scalars_reject_non_finite_and_out_of_range_values_even_through_serde() {
    macro_rules! domain {
        ($ty:ty, $min:expr, $max:expr) => {{
            for n in [$min, $max] {
                assert_eq!(<$ty>::try_new(n).unwrap().as_f64(), n);
            }
            for n in [
                f64::NAN,
                f64::NEG_INFINITY,
                f64::INFINITY,
                $min - 0.01,
                $max + 0.01,
            ] {
                assert!(<$ty>::try_new(n).is_none());
                assert!(serde_json::from_value::<$ty>(json!(n)).is_err());
            }
        }};
    }
    domain!(UnitFloat, 0., 1.);
    domain!(HueDegrees, 0., 360.);
    domain!(Celsius, -100., 150.);
    domain!(ThermostatSetpointC, 5., 35.);
    domain!(HumidityPercent, 0., 100.);
    assert_eq!(UnitFloat::clamped(f64::NAN).as_f64(), 0.);
    assert_eq!(UnitFloat::clamped(f64::INFINITY).as_f64(), 1.);
    assert_eq!(UnitFloat::clamped(-1.).as_f64(), 0.);
    assert_eq!(UnitFloat::from_percent(f64::NAN).as_f64(), 0.);
    for pct in 0..=100 {
        assert_eq!(UnitFloat::from_percent(f64::from(pct)).to_percent_u8(), pct);
    }
    assert_ne!(Observed::default(), Observed::Observed(false));
}

#[test]
fn color_temperature_preserves_the_source_unit() {
    for k in 1_000..=20_000 {
        let kelvin = Kelvin::try_new(k).unwrap();
        assert_eq!(Kelvin::from_mireds(kelvin.to_mireds()), kelvin);
    }
    for m in 50..=1_000 {
        let mireds = Mireds::try_new(m).unwrap();
        assert_eq!(Kelvin::from_mireds(mireds).to_mireds().as_u16(), m);
        assert_eq!(Mireds::try_hap(m).is_some(), (140..=500).contains(&m));
    }
    for raw in [0, 49, 1001, u16::MAX] {
        assert!(Mireds::try_new(raw).is_none());
        assert!(serde_json::from_value::<Mireds>(json!(raw)).is_err());
    }
    for raw in [0, 999, 20_001, u16::MAX] {
        assert!(Kelvin::try_new(raw).is_none());
        assert!(serde_json::from_value::<Kelvin>(json!(raw)).is_err());
    }
    assert!(ColorTempCommand::from_value(&json!({"kelvin":4000,"mireds":500})).is_none());
    assert_eq!(
        ColorTempCommand::from(Mireds::try_hap(250).unwrap()).to_value(),
        json!({"kelvin":4000,"mireds":250})
    );
}

#[test]
fn aliases_are_input_only_and_invalid_combinations_do_not_become_writes() {
    let legacy = json!({"heat_celsius":18., "cool_celsius":25.});
    let canonical = json!({"heat_setpoint_celsius":18., "cool_setpoint_celsius":25.});
    assert_eq!(
        ThermostatCommand::from_value(&legacy).unwrap().to_value(),
        canonical
    );
    assert_eq!(
        ThermostatCommand::from_value(&json!({"mode":"HEAT_COOL"})),
        Some(ThermostatCommand::SetMode(ThermostatMode::Auto))
    );
    for bad in [
        json!({"heat_celsius":18., "heat_setpoint_celsius":18.001}),
        json!({"target_celsius":18., "cool_celsius":25.}),
        json!({"target_celsius":18., "mode":"heat"}),
        json!({"target_celsius":36.}),
        json!({"mode":"unknown"}),
        json!({"display_units":"kelvin"}),
        json!({"fan_timer_seconds":-1}),
    ] {
        assert_eq!(ThermostatCommand::from_value(&bad), None);
    }
    assert!(BrightnessCommand::from_value(&json!({"level":50})).is_none());
    assert!(ColorCommand::from_value(&json!({"hue":0,"saturation":50})).is_none());
    assert!(CoverCommand::from_value(&json!({"position":50})).is_none());
    assert!(FanCommand::from_value(&json!({"speed":101})).is_none());
    assert!(SecurityTarget::from_value(&json!({"target_state":"triggered"})).is_none());
    assert_eq!(
        SecurityState::parse("triggered"),
        Some(SecurityState::Alarm)
    );
    assert_eq!(
        CoverState::parse("closed_timeout"),
        Some(CoverState::ClosedTimeout)
    );
    assert_eq!(
        CoverState::parse("open_timeout"),
        Some(CoverState::OpenTimeout)
    );
}

// These schemas use scalar properties. Require even optional keys to exist in
// the catalog, so an accidental alias cannot pass as an additional property.
#[cfg(feature = "schema")]
fn check(spec: TraitSpec, payload: &Value) {
    let schema = spec.to_schema().json_schema;
    for key in schema["required"].as_array().into_iter().flatten() {
        assert!(payload.get(key.as_str().unwrap()).is_some());
    }
    for (key, v) in payload.as_object().unwrap() {
        let property = &schema["properties"][key];
        assert!(spec.field(key).unwrap().writable);
        match property["type"].as_str().unwrap() {
            "boolean" => assert!(v.is_boolean()),
            "string" => {
                assert!(v.is_string());
                if let Some(values) = property["enum"].as_array() {
                    assert!(values.contains(v));
                }
            }
            ty @ ("integer" | "number") => {
                let number = v.as_f64().unwrap();
                assert!(number.is_finite());
                assert!(ty != "integer" || v.is_u64());
                if let Some(min) = property["minimum"].as_f64() {
                    assert!(number >= min);
                }
                if let Some(max) = property["maximum"].as_f64() {
                    assert!(number <= max);
                }
                if let Some(bounds) = spec.field(key).unwrap().bounds() {
                    assert_eq!(number, bounds.clamp(number));
                }
            }
            other => panic!("unexpected property type {other}"),
        }
    }
}

#[cfg(feature = "schema")]
#[test]
fn every_command_shape_matches_its_schema_and_round_trips() {
    macro_rules! round_trip {
        ($spec:expr, $ty:ty, $($cmd:expr),+ $(,)?) => {
            for command in [$($cmd),+] {
                let payload = command.to_value();
                check($spec, &payload);
                assert_eq!(<$ty>::from_value(&payload), Some(command), "{payload}");
            }
        };
    }
    for on in [false, true] {
        round_trip!(SWITCH, SwitchCommand, SwitchCommand { on });
        round_trip!(SWITCH, SwitchState, SwitchState { on });
        round_trip!(LOCK, LockCommand, LockCommand { locked: on });
        round_trip!(VALVE, ValveCommand, ValveCommand::SetActive(on));
        round_trip!(FAN, FanCommand, FanCommand::SetOn(on));
    }
    for (pct, fraction) in [(-1., 0.), (49.5, 0.5), (50., 0.5), (101., 1.)] {
        let brightness = BrightnessCommand::from_percent(pct);
        assert_eq!(brightness.to_value(), json!({"level":fraction}));
        round_trip!(BRIGHTNESS, BrightnessCommand, brightness);
        let position = CoverCommand::SetPosition(brightness.level);
        round_trip!(COVER, CoverCommand, position);
        let blind = position.to_blind_value();
        check(BLIND, &blind);
        assert_eq!(CoverCommand::from_value(&blind), Some(position));
    }
    for kelvin in [1000, 2700, 6500, 20_000] {
        round_trip!(
            COLOR_TEMP,
            ColorTempCommand,
            ColorTempCommand::from(Kelvin::try_new(kelvin).unwrap())
        );
    }
    for mireds in [50, 140, 250, 500, 1000] {
        round_trip!(
            COLOR_TEMP,
            ColorTempCommand,
            ColorTempCommand::from(Mireds::try_new(mireds).unwrap())
        );
    }
    let hue = HueDegrees::try_new(360.).unwrap();
    let saturation = UnitFloat::from_percent(50.);
    round_trip!(
        COLOR,
        ColorCommand,
        ColorCommand::Hue(hue),
        ColorCommand::Saturation(saturation),
        ColorCommand::Hs { hue, saturation }
    );
    for action in [CoverAction::Open, CoverAction::Close, CoverAction::Stop] {
        round_trip!(COVER, CoverCommand, CoverCommand::Action(action));
    }
    round_trip!(
        VALVE,
        ValveCommand,
        ValveCommand::SetDurationSecs(0),
        ValveCommand::SetDurationSecs(u32::MAX)
    );
    for percent in [0., 50.5, 100.] {
        let speed = FanCommand::SetSpeed(Percent::try_new(percent).unwrap());
        assert_eq!(speed.to_value(), json!({"speed":percent}));
        round_trip!(FAN, FanCommand, speed);
    }
    round_trip!(
        SECURITY_SYSTEM,
        SecurityTarget,
        SecurityTarget::ArmedHome,
        SecurityTarget::ArmedAway,
        SecurityTarget::ArmedNight,
        SecurityTarget::Disarmed
    );
    use ThermostatCommand::*;
    let heat = ThermostatSetpointC::try_new(5.).unwrap();
    let cool = ThermostatSetpointC::try_new(35.).unwrap();
    round_trip!(
        THERMOSTAT,
        ThermostatCommand,
        SetMode(ThermostatMode::Off),
        SetMode(ThermostatMode::Heat),
        SetMode(ThermostatMode::Cool),
        SetMode(ThermostatMode::Auto),
        SetTarget(heat),
        SetHeat(heat),
        SetCool(cool),
        SetRange { heat, cool },
        SetEco(true),
        SetFanTimerSeconds(0),
        SetFanTimerSeconds(900),
        SetDisplayUnits(DisplayUnits::Celsius),
        SetDisplayUnits(DisplayUnits::Fahrenheit)
    );
}
