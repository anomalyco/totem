//! Codecs for the home clusters: every modelled attribute round-trips, out-of-range and
//! wrongly typed values are refused, unknown attributes decode to `None`, and the
//! safety-critical commands carry the timed flag.

use totem_matter::clusters::boolean_state::{self, BooleanStateAttribute};
use totem_matter::clusters::bridged_device_basic_information::{
    self, BridgedDeviceBasicInformationAttribute, Label,
};
use totem_matter::clusters::door_lock::{
    self, DoorLockAttribute, LockDoor, LockState, OperatingMode, PinCode, UnlockDoor,
};
use totem_matter::clusters::occupancy_sensing::{self, Occupancy, OccupancySensingAttribute};
use totem_matter::clusters::power_source::{
    self, BatChargeLevel, BatChargeState, PowerSourceAttribute,
};
use totem_matter::clusters::relative_humidity_measurement::{self, RelativeHumidityAttribute};
use totem_matter::clusters::temperature_measurement::{self, TemperatureMeasurementAttribute};
use totem_matter::clusters::thermostat::{
    self, SetpointMode, SetpointRaiseLower, SystemMode, ThermostatAttribute,
};
use totem_matter::clusters::window_covering::{
    self, DownOrClose, GoToLiftPercentage, GoToTiltPercentage, Movement, StopMotion, UpOrOpen,
    WindowCoveringAttribute,
};
use totem_matter::clusters::{
    BoundedText, ClusterAttribute, ClusterCommand, ClusterError, HalfPercent, Percent,
    Percent100ths, Temperature,
};
use totem_matter::ids::VendorId;
use totem_matter::im::{AttributeId, EndpointId};
use totem_matter::tlv::TlvValue;

fn round_trip<A: ClusterAttribute + PartialEq + core::fmt::Debug>(value: A) {
    let decoded = A::decode(value.id(), &value.to_tlv()).unwrap();
    assert_eq!(decoded, Some(value));
}

fn command_round_trip<C: ClusterCommand + PartialEq + core::fmt::Debug>(command: C) {
    let data = command.to_command_data(EndpointId::new(1)).unwrap();
    assert_eq!(data.path.cluster, C::CLUSTER);
    assert_eq!(data.path.command, C::COMMAND);
    assert_eq!(C::from_command_data(&data).unwrap(), command);
}

#[test]
fn cluster_ids_match_the_specification() {
    assert_eq!(door_lock::ID.get(), 0x0101);
    assert_eq!(window_covering::ID.get(), 0x0102);
    assert_eq!(thermostat::ID.get(), 0x0201);
    assert_eq!(temperature_measurement::ID.get(), 0x0402);
    assert_eq!(relative_humidity_measurement::ID.get(), 0x0405);
    assert_eq!(occupancy_sensing::ID.get(), 0x0406);
    assert_eq!(boolean_state::ID.get(), 0x0045);
    assert_eq!(power_source::ID.get(), 0x002F);
    assert_eq!(bridged_device_basic_information::ID.get(), 0x0039);
}

#[test]
fn door_lock_commands_are_timed_and_redact_the_pin() {
    const { assert!(LockDoor::TIMED) };
    const { assert!(UnlockDoor::TIMED) };
    command_round_trip(LockDoor::default());
    let pin = PinCode::new(b"1234").unwrap();
    assert_eq!(format!("{pin:?}"), "PinCode(<redacted>)");
    command_round_trip(UnlockDoor {
        pin_code: Some(pin),
    });
    assert!(PinCode::new(&[0u8; 33]).is_none());
}

#[test]
fn door_lock_attributes_round_trip_and_refuse_unknown_states() {
    round_trip(DoorLockAttribute::LockState(Some(LockState::Locked)));
    round_trip(DoorLockAttribute::LockState(Some(LockState::Unlatched)));
    round_trip(DoorLockAttribute::LockState(None));
    round_trip(DoorLockAttribute::ActuatorEnabled(true));
    round_trip(DoorLockAttribute::OperatingMode(OperatingMode::Privacy));
    assert!(matches!(
        DoorLockAttribute::decode(door_lock::LOCK_STATE, &TlvValue::UInt(9)),
        Err(ClusterError::InvalidAttribute(0))
    ));
    assert_eq!(
        DoorLockAttribute::decode(AttributeId::new(0x7777), &TlvValue::UInt(1)).unwrap(),
        None
    );
}

#[test]
fn window_covering_commands_and_positions() {
    const { assert!(!UpOrOpen::TIMED) };
    command_round_trip(UpOrOpen);
    command_round_trip(DownOrClose);
    command_round_trip(StopMotion);
    command_round_trip(GoToLiftPercentage {
        lift_percent_100ths: Percent100ths::new(2500).unwrap(),
    });
    command_round_trip(GoToTiltPercentage {
        tilt_percent_100ths: Percent100ths::new(10_000).unwrap(),
    });
    assert!(Percent100ths::new(10_001).is_none());
    round_trip(WindowCoveringAttribute::CurrentPositionLiftPercent100ths(
        Some(Percent100ths::new(5000).unwrap()),
    ));
    round_trip(WindowCoveringAttribute::CurrentPositionLiftPercentage(
        Some(Percent::new(50).unwrap()),
    ));
    round_trip(WindowCoveringAttribute::CurrentPositionTiltPercent100ths(
        None,
    ));
    round_trip(WindowCoveringAttribute::OperationalStatus(0b0000_0101));
    assert!(WindowCoveringAttribute::decode(
        window_covering::CURRENT_POSITION_LIFT_PERCENT_100THS,
        &TlvValue::UInt(10_001)
    )
    .is_err());
    assert_eq!(
        Movement::from_operational_status(0b01),
        Some(Movement::Opening)
    );
    assert_eq!(
        Movement::from_operational_status(0b10),
        Some(Movement::Closing)
    );
    assert_eq!(Movement::from_operational_status(0b11), None);
}

#[test]
fn thermostat_temperatures_are_signed_hundredths() {
    round_trip(ThermostatAttribute::LocalTemperature(Temperature::new(
        -1250,
    )));
    round_trip(ThermostatAttribute::LocalTemperature(None));
    round_trip(ThermostatAttribute::OccupiedHeatingSetpoint(
        Temperature::new(2000).unwrap(),
    ));
    round_trip(ThermostatAttribute::SystemMode(SystemMode::Heat));
    assert_eq!(SystemMode::from_raw(2), None, "2 is reserved");
    assert!(Temperature::new(-27_316).is_none());
    assert_eq!(
        ThermostatAttribute::decode(thermostat::LOCAL_TEMPERATURE, &TlvValue::UInt(2150)).unwrap(),
        Some(ThermostatAttribute::LocalTemperature(Temperature::new(
            2150
        )))
    );
    assert!(ThermostatAttribute::decode(
        thermostat::OCCUPIED_COOLING_SETPOINT,
        &TlvValue::Bool(true)
    )
    .is_err());
    command_round_trip(SetpointRaiseLower {
        mode: SetpointMode::Both,
        amount: -5,
    });
}

#[test]
fn sensors_round_trip() {
    round_trip(TemperatureMeasurementAttribute::MeasuredValue(
        Temperature::new(2234),
    ));
    round_trip(TemperatureMeasurementAttribute::MeasuredValue(None));
    round_trip(RelativeHumidityAttribute::MeasuredValue(
        Percent100ths::new(4550),
    ));
    assert!(RelativeHumidityAttribute::decode(
        relative_humidity_measurement::MEASURED_VALUE,
        &TlvValue::UInt(10_001)
    )
    .is_err());
    round_trip(OccupancySensingAttribute::Occupancy(Occupancy::from_bits(
        1,
    )));
    assert!(Occupancy::from_bits(0b11).occupied());
    assert!(!Occupancy::from_bits(0b10).occupied());
    round_trip(BooleanStateAttribute::StateValue(true));
    assert_eq!(boolean_state::DEVICE_TYPE_CONTACT_SENSOR, 0x0015);
}

#[test]
fn power_source_battery_fields() {
    round_trip(PowerSourceAttribute::BatPercentRemaining(HalfPercent::new(
        200,
    )));
    round_trip(PowerSourceAttribute::BatPercentRemaining(None));
    round_trip(PowerSourceAttribute::BatChargeLevel(
        BatChargeLevel::Warning,
    ));
    round_trip(PowerSourceAttribute::BatChargeState(
        BatChargeState::IsCharging,
    ));
    round_trip(PowerSourceAttribute::BatReplacementNeeded(false));
    round_trip(PowerSourceAttribute::Description(
        BoundedText::new("Battery").unwrap(),
    ));
    assert!(PowerSourceAttribute::decode(
        power_source::BAT_PERCENT_REMAINING,
        &TlvValue::UInt(201)
    )
    .is_err());
}

#[test]
fn bridged_device_names_and_reachability() {
    round_trip(BridgedDeviceBasicInformationAttribute::NodeLabel(
        Label::new("Hallway").unwrap(),
    ));
    round_trip(BridgedDeviceBasicInformationAttribute::Reachable(false));
    round_trip(BridgedDeviceBasicInformationAttribute::VendorId(
        VendorId::new(0x100B),
    ));
    assert!(BridgedDeviceBasicInformationAttribute::decode(
        bridged_device_basic_information::NODE_LABEL,
        &TlvValue::Utf8("x".repeat(33))
    )
    .is_err());
}
