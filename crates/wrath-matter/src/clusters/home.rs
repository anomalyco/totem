//! Typed ids and payload codecs for the everyday and safety-critical home clusters
//! (Matter Application Cluster Specification):
//!
//! | Cluster | Id | Used for |
//! | --- | --- | --- |
//! | [`door_lock`] | `0x0101` | locks (Critical; lock and unlock are timed commands) |
//! | [`window_covering`] | `0x0102` | blinds, shades, garage doors (Critical) |
//! | [`thermostat`] | `0x0201` | heating and cooling setpoints, system mode |
//! | [`temperature_measurement`] | `0x0402` | temperature sensors |
//! | [`relative_humidity_measurement`] | `0x0405` | humidity sensors |
//! | [`occupancy_sensing`] | `0x0406` | occupancy sensors |
//! | [`boolean_state`] | `0x0045` | contact and leak sensors |
//! | [`power_source`] | `0x002F` | battery level and charge state |
//! | [`bridged_device_basic_information`] | `0x0039` | names and reachability of bridged devices |
//!
//! The same rules as the core clusters hold: an attribute id the codec does not model decodes
//! to `Ok(None)`, a modelled attribute with a value of the wrong type or out of its range is
//! an error, and ranged values are newtypes whose constructors are the only check.

use super::{
    attr_bool, attr_nullable, attr_ranged, attr_text, attr_uint, bad, empty_fields, nullable, put,
    ranged, uv, BoundedText, ClusterError,
};
use crate::im::AttributeId;
use crate::tlv::TlvValue;

/// A signed attribute value (`int16` and narrower), accepting an unsigned encoding that fits.
fn attr_i16(v: &TlvValue, id: AttributeId) -> Result<i16, ClusterError> {
    match v {
        TlvValue::Int(n) => i16::try_from(*n).map_err(|_| bad(id)),
        TlvValue::UInt(n) => i16::try_from(*n).map_err(|_| bad(id)),
        _ => Err(bad(id)),
    }
}

fn int(v: i16) -> TlvValue {
    TlvValue::Int(i64::from(v))
}

bounded_uint!(
    /// A position or level in hundredths of a percent, `0..=10000`.
    Percent100ths,
    u16,
    0,
    10000
);

bounded_uint!(
    /// A whole percent, `0..=100`.
    Percent,
    u8,
    0,
    100
);

bounded_uint!(
    /// A battery level in half percent, `0..=200`.
    HalfPercent,
    u8,
    0,
    200
);

/// A temperature in hundredths of a degree Celsius (`temperature` data type).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Temperature(i16);

impl Temperature {
    /// `-273.15` C in hundredths: nothing is colder.
    pub const MIN: i16 = -27315;

    /// Parses a raw value, refusing anything below absolute zero.
    pub const fn new(raw: i16) -> Option<Self> {
        if raw < Self::MIN {
            None
        } else {
            Some(Temperature(raw))
        }
    }

    /// The raw value, hundredths of a degree Celsius.
    pub const fn get(self) -> i16 {
        self.0
    }
}

fn attr_temperature(v: &TlvValue, id: AttributeId) -> Result<Temperature, ClusterError> {
    Temperature::new(attr_i16(v, id)?).ok_or(bad(id))
}

fn attr_nullable_temperature(
    v: &TlvValue,
    id: AttributeId,
) -> Result<Option<Temperature>, ClusterError> {
    match v {
        TlvValue::Null => Ok(None),
        v => attr_temperature(v, id).map(Some),
    }
}

fn nullable_temperature(t: Option<Temperature>) -> TlvValue {
    t.map_or(TlvValue::Null, |t| int(t.get()))
}

/// Door Lock (`0x0101`). Safety-critical: [`door_lock::LockDoor`] and
/// [`door_lock::UnlockDoor`] are timed commands, so they can only be sent inside a timed
/// interaction.
pub mod door_lock {
    use super::{attr_bool, attr_nullable, attr_ranged, attr_uint, put, uv};
    use crate::clusters::{ClusterAttribute, ClusterCommand, ClusterError};
    use crate::im::field::optional_bytes;
    use crate::im::{AttributeId, ClusterId, CommandId, EventId, FieldError};
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0101);

    /// `LockState`.
    pub const LOCK_STATE: AttributeId = AttributeId::new(0x0000);
    /// `LockType`.
    pub const LOCK_TYPE: AttributeId = AttributeId::new(0x0001);
    /// `ActuatorEnabled`.
    pub const ACTUATOR_ENABLED: AttributeId = AttributeId::new(0x0002);
    /// `OperatingMode`.
    pub const OPERATING_MODE: AttributeId = AttributeId::new(0x0025);

    /// `DoorLockAlarm` event.
    pub const DOOR_LOCK_ALARM: EventId = EventId::new(0x00);
    /// `LockOperation` event.
    pub const LOCK_OPERATION: EventId = EventId::new(0x02);
    /// `LockOperationError` event.
    pub const LOCK_OPERATION_ERROR: EventId = EventId::new(0x03);

    /// Longest PIN or RFID code a lock command may carry.
    pub const MAX_PIN_LEN: usize = 32;

    /// `DlLockState`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum LockState {
        /// The bolt is not fully thrown (jammed or in between).
        NotFullyLocked,
        /// Locked.
        Locked,
        /// Unlocked.
        Unlocked,
        /// Unlocked and the latch is held open.
        Unlatched,
    }

    impl LockState {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(LockState::NotFullyLocked),
                1 => Some(LockState::Locked),
                2 => Some(LockState::Unlocked),
                3 => Some(LockState::Unlatched),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                LockState::NotFullyLocked => 0,
                LockState::Locked => 1,
                LockState::Unlocked => 2,
                LockState::Unlatched => 3,
            }
        }
    }

    /// `OperatingModeEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum OperatingMode {
        /// Normal.
        Normal,
        /// Vacation.
        Vacation,
        /// Privacy.
        Privacy,
        /// No remote lock or unlock.
        NoRemoteLockUnlock,
        /// Passage (always unlocked).
        Passage,
    }

    impl OperatingMode {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(OperatingMode::Normal),
                1 => Some(OperatingMode::Vacation),
                2 => Some(OperatingMode::Privacy),
                3 => Some(OperatingMode::NoRemoteLockUnlock),
                4 => Some(OperatingMode::Passage),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                OperatingMode::Normal => 0,
                OperatingMode::Vacation => 1,
                OperatingMode::Privacy => 2,
                OperatingMode::NoRemoteLockUnlock => 3,
                OperatingMode::Passage => 4,
            }
        }
    }

    /// A PIN or RFID code, at most [`MAX_PIN_LEN`] bytes. Redacted in `Debug`.
    #[derive(Clone, PartialEq, Eq)]
    pub struct PinCode(Vec<u8>);

    impl PinCode {
        /// Wraps a code if it is at most [`MAX_PIN_LEN`] bytes.
        pub fn new(bytes: &[u8]) -> Option<Self> {
            (bytes.len() <= MAX_PIN_LEN).then(|| PinCode(bytes.to_vec()))
        }

        /// The code bytes.
        pub fn expose_secret(&self) -> &[u8] {
            &self.0
        }
    }

    impl core::fmt::Debug for PinCode {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("PinCode(<redacted>)")
        }
    }

    fn pin_fields(pin: Option<&PinCode>) -> Result<TlvStructure, TlvError> {
        let mut s = TlvStructure::new();
        if let Some(pin) = pin {
            put(&mut s, 0, TlvValue::Bytes(pin.0.clone()))?;
        }
        Ok(s)
    }

    fn pin_from(s: &TlvStructure) -> Result<Option<PinCode>, ClusterError> {
        optional_bytes(s, 0)?
            .map(|b| PinCode::new(b).ok_or(ClusterError::Field(FieldError::Invalid(0))))
            .transpose()
    }

    /// `LockDoor` (`0x00`). Timed.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct LockDoor {
        /// The PIN, when the lock requires one for remote operation.
        pub pin_code: Option<PinCode>,
    }

    impl crate::clusters::TimedCommand for LockDoor {}

    impl ClusterCommand for LockDoor {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);
        const TIMED: bool = true;

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            pin_fields(self.pin_code.as_ref())
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(LockDoor {
                pin_code: pin_from(s)?,
            })
        }
    }

    /// `UnlockDoor` (`0x01`). Timed.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct UnlockDoor {
        /// The PIN, when the lock requires one for remote operation.
        pub pin_code: Option<PinCode>,
    }

    impl crate::clusters::TimedCommand for UnlockDoor {}

    impl ClusterCommand for UnlockDoor {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x01);
        const TIMED: bool = true;

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            pin_fields(self.pin_code.as_ref())
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(UnlockDoor {
                pin_code: pin_from(s)?,
            })
        }
    }

    /// A Door Lock attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DoorLockAttribute {
        /// `LockState` (null when the lock has not determined it yet).
        LockState(Option<LockState>),
        /// `LockType` (`DlLockType`, kept raw).
        LockType(u8),
        /// `ActuatorEnabled`.
        ActuatorEnabled(bool),
        /// `OperatingMode`.
        OperatingMode(OperatingMode),
    }

    impl ClusterAttribute for DoorLockAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            match self {
                DoorLockAttribute::LockState(_) => LOCK_STATE,
                DoorLockAttribute::LockType(_) => LOCK_TYPE,
                DoorLockAttribute::ActuatorEnabled(_) => ACTUATOR_ENABLED,
                DoorLockAttribute::OperatingMode(_) => OPERATING_MODE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            match self {
                DoorLockAttribute::LockState(s) => super::nullable(s.map(LockState::raw)),
                DoorLockAttribute::LockType(t) => uv(*t),
                DoorLockAttribute::ActuatorEnabled(b) => TlvValue::Bool(*b),
                DoorLockAttribute::OperatingMode(m) => uv(m.raw()),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            Ok(Some(match id {
                LOCK_STATE => {
                    DoorLockAttribute::LockState(attr_nullable(v, id, LockState::from_raw)?)
                }
                LOCK_TYPE => DoorLockAttribute::LockType(attr_uint(v, id)?),
                ACTUATOR_ENABLED => DoorLockAttribute::ActuatorEnabled(attr_bool(v, id)?),
                OPERATING_MODE => {
                    DoorLockAttribute::OperatingMode(attr_ranged(v, id, OperatingMode::from_raw)?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Window Covering (`0x0102`). Safety-critical when it moves a barrier: a controller
/// projects it as Critical and never reports a position it did not read from the device.
pub mod window_covering {
    use super::{attr_nullable, attr_uint, nullable, put, ranged, uv, Percent, Percent100ths};
    use crate::clusters::{ClusterAttribute, ClusterCommand, ClusterError};
    use crate::im::{AttributeId, ClusterId, CommandId};
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0102);

    /// `Type`.
    pub const TYPE: AttributeId = AttributeId::new(0x0000);
    /// `ConfigStatus`.
    pub const CONFIG_STATUS: AttributeId = AttributeId::new(0x0007);
    /// `CurrentPositionLiftPercentage`.
    pub const CURRENT_POSITION_LIFT_PERCENTAGE: AttributeId = AttributeId::new(0x0008);
    /// `CurrentPositionTiltPercentage`.
    pub const CURRENT_POSITION_TILT_PERCENTAGE: AttributeId = AttributeId::new(0x0009);
    /// `OperationalStatus`.
    pub const OPERATIONAL_STATUS: AttributeId = AttributeId::new(0x000A);
    /// `TargetPositionLiftPercent100ths`.
    pub const TARGET_POSITION_LIFT_PERCENT_100THS: AttributeId = AttributeId::new(0x000B);
    /// `TargetPositionTiltPercent100ths`.
    pub const TARGET_POSITION_TILT_PERCENT_100THS: AttributeId = AttributeId::new(0x000C);
    /// `EndProductType`.
    pub const END_PRODUCT_TYPE: AttributeId = AttributeId::new(0x000D);
    /// `CurrentPositionLiftPercent100ths`.
    pub const CURRENT_POSITION_LIFT_PERCENT_100THS: AttributeId = AttributeId::new(0x000E);
    /// `CurrentPositionTiltPercent100ths`.
    pub const CURRENT_POSITION_TILT_PERCENT_100THS: AttributeId = AttributeId::new(0x000F);
    /// `Mode`.
    pub const MODE: AttributeId = AttributeId::new(0x0017);

    no_field_command!(
        /// `UpOrOpen` (`0x00`).
        UpOrOpen,
        ID,
        0x00,
        false
    );
    no_field_command!(
        /// `DownOrClose` (`0x01`).
        DownOrClose,
        ID,
        0x01,
        false
    );
    no_field_command!(
        /// `StopMotion` (`0x02`).
        StopMotion,
        ID,
        0x02,
        false
    );

    /// `GoToLiftPercentage` (`0x05`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GoToLiftPercentage {
        /// Target lift, `0` fully open to `10000` fully closed.
        pub lift_percent_100ths: Percent100ths,
    }

    impl crate::clusters::UntimedCommand for GoToLiftPercentage {}

    impl ClusterCommand for GoToLiftPercentage {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x05);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.lift_percent_100ths.get()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(GoToLiftPercentage {
                lift_percent_100ths: ranged(s, 0, Percent100ths::new)?,
            })
        }
    }

    /// `GoToTiltPercentage` (`0x08`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GoToTiltPercentage {
        /// Target tilt, `0` fully open to `10000` fully closed.
        pub tilt_percent_100ths: Percent100ths,
    }

    impl crate::clusters::UntimedCommand for GoToTiltPercentage {}

    impl ClusterCommand for GoToTiltPercentage {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x08);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.tilt_percent_100ths.get()))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            Ok(GoToTiltPercentage {
                tilt_percent_100ths: ranged(s, 0, Percent100ths::new)?,
            })
        }
    }

    /// The global movement in an `OperationalStatus` bitmap (bits 0 and 1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Movement {
        /// Not moving.
        Stopped,
        /// Opening (lift up).
        Opening,
        /// Closing (lift down).
        Closing,
    }

    impl Movement {
        /// The global movement of an `OperationalStatus` bitmap; `None` for the reserved
        /// value 3.
        pub const fn from_operational_status(bits: u8) -> Option<Self> {
            match bits & 0x03 {
                0 => Some(Movement::Stopped),
                1 => Some(Movement::Opening),
                2 => Some(Movement::Closing),
                _ => None,
            }
        }
    }

    /// A Window Covering attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WindowCoveringAttribute {
        /// `Type` (`TypeEnum`, kept raw: 0 roller shade to 9 projector screen).
        Type(u8),
        /// `ConfigStatus` bitmap.
        ConfigStatus(u8),
        /// `CurrentPositionLiftPercentage`.
        CurrentPositionLiftPercentage(Option<Percent>),
        /// `CurrentPositionTiltPercentage`.
        CurrentPositionTiltPercentage(Option<Percent>),
        /// `OperationalStatus` bitmap.
        OperationalStatus(u8),
        /// `TargetPositionLiftPercent100ths`.
        TargetPositionLiftPercent100ths(Option<Percent100ths>),
        /// `TargetPositionTiltPercent100ths`.
        TargetPositionTiltPercent100ths(Option<Percent100ths>),
        /// `EndProductType` (kept raw).
        EndProductType(u8),
        /// `CurrentPositionLiftPercent100ths`.
        CurrentPositionLiftPercent100ths(Option<Percent100ths>),
        /// `CurrentPositionTiltPercent100ths`.
        CurrentPositionTiltPercent100ths(Option<Percent100ths>),
        /// `Mode` bitmap.
        Mode(u8),
    }

    impl ClusterAttribute for WindowCoveringAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::WindowCoveringAttribute as A;
            match self {
                A::Type(_) => TYPE,
                A::ConfigStatus(_) => CONFIG_STATUS,
                A::CurrentPositionLiftPercentage(_) => CURRENT_POSITION_LIFT_PERCENTAGE,
                A::CurrentPositionTiltPercentage(_) => CURRENT_POSITION_TILT_PERCENTAGE,
                A::OperationalStatus(_) => OPERATIONAL_STATUS,
                A::TargetPositionLiftPercent100ths(_) => TARGET_POSITION_LIFT_PERCENT_100THS,
                A::TargetPositionTiltPercent100ths(_) => TARGET_POSITION_TILT_PERCENT_100THS,
                A::EndProductType(_) => END_PRODUCT_TYPE,
                A::CurrentPositionLiftPercent100ths(_) => CURRENT_POSITION_LIFT_PERCENT_100THS,
                A::CurrentPositionTiltPercent100ths(_) => CURRENT_POSITION_TILT_PERCENT_100THS,
                A::Mode(_) => MODE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::WindowCoveringAttribute as A;
            match self {
                A::Type(v)
                | A::ConfigStatus(v)
                | A::OperationalStatus(v)
                | A::EndProductType(v)
                | A::Mode(v) => uv(*v),
                A::CurrentPositionLiftPercentage(p) | A::CurrentPositionTiltPercentage(p) => {
                    nullable(p.map(Percent::get))
                }
                A::TargetPositionLiftPercent100ths(p)
                | A::TargetPositionTiltPercent100ths(p)
                | A::CurrentPositionLiftPercent100ths(p)
                | A::CurrentPositionTiltPercent100ths(p) => nullable(p.map(Percent100ths::get)),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::WindowCoveringAttribute as A;
            Ok(Some(match id {
                TYPE => A::Type(attr_uint(v, id)?),
                CONFIG_STATUS => A::ConfigStatus(attr_uint(v, id)?),
                CURRENT_POSITION_LIFT_PERCENTAGE => {
                    A::CurrentPositionLiftPercentage(attr_nullable(v, id, Percent::new)?)
                }
                CURRENT_POSITION_TILT_PERCENTAGE => {
                    A::CurrentPositionTiltPercentage(attr_nullable(v, id, Percent::new)?)
                }
                OPERATIONAL_STATUS => A::OperationalStatus(attr_uint(v, id)?),
                TARGET_POSITION_LIFT_PERCENT_100THS => {
                    A::TargetPositionLiftPercent100ths(attr_nullable(v, id, Percent100ths::new)?)
                }
                TARGET_POSITION_TILT_PERCENT_100THS => {
                    A::TargetPositionTiltPercent100ths(attr_nullable(v, id, Percent100ths::new)?)
                }
                END_PRODUCT_TYPE => A::EndProductType(attr_uint(v, id)?),
                CURRENT_POSITION_LIFT_PERCENT_100THS => {
                    A::CurrentPositionLiftPercent100ths(attr_nullable(v, id, Percent100ths::new)?)
                }
                CURRENT_POSITION_TILT_PERCENT_100THS => {
                    A::CurrentPositionTiltPercent100ths(attr_nullable(v, id, Percent100ths::new)?)
                }
                MODE => A::Mode(attr_uint(v, id)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// Thermostat (`0x0201`). Setpoints and the system mode are written as attributes.
pub mod thermostat {
    use super::{
        attr_nullable_temperature, attr_ranged, attr_temperature, attr_uint, int,
        nullable_temperature, put, ranged, uv, Temperature,
    };
    use crate::clusters::{ClusterAttribute, ClusterCommand, ClusterError};
    use crate::im::field::required;
    use crate::im::{AttributeId, ClusterId, CommandId, FieldError};
    use crate::tlv::{TlvError, TlvStructure, TlvValue};

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0201);

    /// `LocalTemperature`.
    pub const LOCAL_TEMPERATURE: AttributeId = AttributeId::new(0x0000);
    /// `OccupiedCoolingSetpoint`.
    pub const OCCUPIED_COOLING_SETPOINT: AttributeId = AttributeId::new(0x0011);
    /// `OccupiedHeatingSetpoint`.
    pub const OCCUPIED_HEATING_SETPOINT: AttributeId = AttributeId::new(0x0012);
    /// `ControlSequenceOfOperation`.
    pub const CONTROL_SEQUENCE_OF_OPERATION: AttributeId = AttributeId::new(0x001B);
    /// `SystemMode`.
    pub const SYSTEM_MODE: AttributeId = AttributeId::new(0x001C);
    /// `ThermostatRunningMode`.
    pub const THERMOSTAT_RUNNING_MODE: AttributeId = AttributeId::new(0x001E);

    /// Active operation reported by ThermostatRunningMode.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[repr(u8)]
    pub enum ThermostatRunningMode {
        /// No demand.
        Off = 0,
        /// Cooling.
        Cool = 1,
        /// Heating.
        Heat = 2,
    }
    impl ThermostatRunningMode {
        fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(Self::Off),
                1 => Some(Self::Cool),
                2 => Some(Self::Heat),
                _ => None,
            }
        }
    }

    /// `SystemModeEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum SystemMode {
        /// Off.
        Off,
        /// Automatic heating and cooling.
        Auto,
        /// Cooling.
        Cool,
        /// Heating.
        Heat,
        /// Emergency heating.
        EmergencyHeat,
        /// Precooling.
        Precooling,
        /// Fan only.
        FanOnly,
        /// Drying.
        Dry,
        /// Sleep.
        Sleep,
    }

    impl SystemMode {
        /// Parses the raw value (2 is reserved).
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(SystemMode::Off),
                1 => Some(SystemMode::Auto),
                3 => Some(SystemMode::Cool),
                4 => Some(SystemMode::Heat),
                5 => Some(SystemMode::EmergencyHeat),
                6 => Some(SystemMode::Precooling),
                7 => Some(SystemMode::FanOnly),
                8 => Some(SystemMode::Dry),
                9 => Some(SystemMode::Sleep),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                SystemMode::Off => 0,
                SystemMode::Auto => 1,
                SystemMode::Cool => 3,
                SystemMode::Heat => 4,
                SystemMode::EmergencyHeat => 5,
                SystemMode::Precooling => 6,
                SystemMode::FanOnly => 7,
                SystemMode::Dry => 8,
                SystemMode::Sleep => 9,
            }
        }
    }

    /// `SetpointRaiseLowerModeEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum SetpointMode {
        /// The heating setpoint.
        Heat,
        /// The cooling setpoint.
        Cool,
        /// Both.
        Both,
    }

    impl SetpointMode {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(SetpointMode::Heat),
                1 => Some(SetpointMode::Cool),
                2 => Some(SetpointMode::Both),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                SetpointMode::Heat => 0,
                SetpointMode::Cool => 1,
                SetpointMode::Both => 2,
            }
        }
    }

    /// `SetpointRaiseLower` (`0x00`): moves setpoints by `amount` tenths of a degree.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SetpointRaiseLower {
        /// Which setpoints.
        pub mode: SetpointMode,
        /// Tenths of a degree Celsius, signed.
        pub amount: i8,
    }

    impl crate::clusters::UntimedCommand for SetpointRaiseLower {}

    impl ClusterCommand for SetpointRaiseLower {
        const CLUSTER: ClusterId = ID;
        const COMMAND: CommandId = CommandId::new(0x00);

        fn to_fields(&self) -> Result<TlvStructure, TlvError> {
            let mut s = TlvStructure::new();
            put(&mut s, 0, uv(self.mode.raw()))?;
            put(&mut s, 1, int(i16::from(self.amount)))?;
            Ok(s)
        }

        fn from_fields(s: &TlvStructure) -> Result<Self, ClusterError> {
            let amount = match required(s, 1)? {
                TlvValue::Int(n) => i8::try_from(*n).ok(),
                TlvValue::UInt(n) => i8::try_from(*n).ok(),
                _ => None,
            }
            .ok_or(ClusterError::Field(FieldError::Invalid(1)))?;
            Ok(SetpointRaiseLower {
                mode: ranged(s, 0, SetpointMode::from_raw)?,
                amount,
            })
        }
    }

    /// A Thermostat attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ThermostatAttribute {
        /// `LocalTemperature` (null when the sensor has no reading).
        LocalTemperature(Option<Temperature>),
        /// `OccupiedCoolingSetpoint`.
        OccupiedCoolingSetpoint(Temperature),
        /// `OccupiedHeatingSetpoint`.
        OccupiedHeatingSetpoint(Temperature),
        /// `ControlSequenceOfOperation` (kept raw).
        ControlSequenceOfOperation(u8),
        /// `SystemMode`.
        SystemMode(SystemMode),
        /// `ThermostatRunningMode` (`Off`, `Cool` or `Heat`).
        ThermostatRunningMode(ThermostatRunningMode),
    }

    impl ClusterAttribute for ThermostatAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::ThermostatAttribute as A;
            match self {
                A::LocalTemperature(_) => LOCAL_TEMPERATURE,
                A::OccupiedCoolingSetpoint(_) => OCCUPIED_COOLING_SETPOINT,
                A::OccupiedHeatingSetpoint(_) => OCCUPIED_HEATING_SETPOINT,
                A::ControlSequenceOfOperation(_) => CONTROL_SEQUENCE_OF_OPERATION,
                A::SystemMode(_) => SYSTEM_MODE,
                A::ThermostatRunningMode(_) => THERMOSTAT_RUNNING_MODE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::ThermostatAttribute as A;
            match self {
                A::LocalTemperature(t) => nullable_temperature(*t),
                A::OccupiedCoolingSetpoint(t) | A::OccupiedHeatingSetpoint(t) => int(t.get()),
                A::ControlSequenceOfOperation(v) => uv(*v),
                A::SystemMode(m) => uv(m.raw()),
                A::ThermostatRunningMode(m) => uv(*m as u8),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::ThermostatAttribute as A;
            Ok(Some(match id {
                LOCAL_TEMPERATURE => A::LocalTemperature(attr_nullable_temperature(v, id)?),
                OCCUPIED_COOLING_SETPOINT => A::OccupiedCoolingSetpoint(attr_temperature(v, id)?),
                OCCUPIED_HEATING_SETPOINT => A::OccupiedHeatingSetpoint(attr_temperature(v, id)?),
                CONTROL_SEQUENCE_OF_OPERATION => A::ControlSequenceOfOperation(attr_uint(v, id)?),
                SYSTEM_MODE => A::SystemMode(attr_ranged(v, id, SystemMode::from_raw)?),
                THERMOSTAT_RUNNING_MODE => {
                    A::ThermostatRunningMode(attr_ranged(v, id, ThermostatRunningMode::from_raw)?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Temperature Measurement (`0x0402`).
pub mod temperature_measurement {
    use super::{attr_nullable_temperature, nullable_temperature, Temperature};
    use crate::clusters::{ClusterAttribute, ClusterError};
    use crate::im::{AttributeId, ClusterId};
    use crate::tlv::TlvValue;

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0402);

    /// `MeasuredValue`.
    pub const MEASURED_VALUE: AttributeId = AttributeId::new(0x0000);
    /// `MinMeasuredValue`.
    pub const MIN_MEASURED_VALUE: AttributeId = AttributeId::new(0x0001);
    /// `MaxMeasuredValue`.
    pub const MAX_MEASURED_VALUE: AttributeId = AttributeId::new(0x0002);

    /// A Temperature Measurement attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TemperatureMeasurementAttribute {
        /// `MeasuredValue` (null when there is no reading).
        MeasuredValue(Option<Temperature>),
        /// `MinMeasuredValue`.
        MinMeasuredValue(Option<Temperature>),
        /// `MaxMeasuredValue`.
        MaxMeasuredValue(Option<Temperature>),
    }

    impl ClusterAttribute for TemperatureMeasurementAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::TemperatureMeasurementAttribute as A;
            match self {
                A::MeasuredValue(_) => MEASURED_VALUE,
                A::MinMeasuredValue(_) => MIN_MEASURED_VALUE,
                A::MaxMeasuredValue(_) => MAX_MEASURED_VALUE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::TemperatureMeasurementAttribute as A;
            match self {
                A::MeasuredValue(t) | A::MinMeasuredValue(t) | A::MaxMeasuredValue(t) => {
                    nullable_temperature(*t)
                }
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::TemperatureMeasurementAttribute as A;
            Ok(Some(match id {
                MEASURED_VALUE => A::MeasuredValue(attr_nullable_temperature(v, id)?),
                MIN_MEASURED_VALUE => A::MinMeasuredValue(attr_nullable_temperature(v, id)?),
                MAX_MEASURED_VALUE => A::MaxMeasuredValue(attr_nullable_temperature(v, id)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// Relative Humidity Measurement (`0x0405`).
pub mod relative_humidity_measurement {
    use super::{attr_nullable, nullable, Percent100ths};
    use crate::clusters::{ClusterAttribute, ClusterError};
    use crate::im::{AttributeId, ClusterId};
    use crate::tlv::TlvValue;

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0405);

    /// `MeasuredValue`.
    pub const MEASURED_VALUE: AttributeId = AttributeId::new(0x0000);
    /// `MinMeasuredValue`.
    pub const MIN_MEASURED_VALUE: AttributeId = AttributeId::new(0x0001);
    /// `MaxMeasuredValue`.
    pub const MAX_MEASURED_VALUE: AttributeId = AttributeId::new(0x0002);

    /// A Relative Humidity Measurement attribute value, in hundredths of a percent.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RelativeHumidityAttribute {
        /// `MeasuredValue` (null when there is no reading).
        MeasuredValue(Option<Percent100ths>),
        /// `MinMeasuredValue`.
        MinMeasuredValue(Option<Percent100ths>),
        /// `MaxMeasuredValue`.
        MaxMeasuredValue(Option<Percent100ths>),
    }

    impl ClusterAttribute for RelativeHumidityAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::RelativeHumidityAttribute as A;
            match self {
                A::MeasuredValue(_) => MEASURED_VALUE,
                A::MinMeasuredValue(_) => MIN_MEASURED_VALUE,
                A::MaxMeasuredValue(_) => MAX_MEASURED_VALUE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::RelativeHumidityAttribute as A;
            match self {
                A::MeasuredValue(p) | A::MinMeasuredValue(p) | A::MaxMeasuredValue(p) => {
                    nullable(p.map(Percent100ths::get))
                }
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::RelativeHumidityAttribute as A;
            Ok(Some(match id {
                MEASURED_VALUE => A::MeasuredValue(attr_nullable(v, id, Percent100ths::new)?),
                MIN_MEASURED_VALUE => {
                    A::MinMeasuredValue(attr_nullable(v, id, Percent100ths::new)?)
                }
                MAX_MEASURED_VALUE => {
                    A::MaxMeasuredValue(attr_nullable(v, id, Percent100ths::new)?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Occupancy Sensing (`0x0406`).
pub mod occupancy_sensing {
    use super::{attr_uint, uv};
    use crate::clusters::{ClusterAttribute, ClusterError};
    use crate::im::{AttributeId, ClusterId};
    use crate::tlv::TlvValue;

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0406);

    /// `Occupancy`.
    pub const OCCUPANCY: AttributeId = AttributeId::new(0x0000);
    /// `OccupancySensorType`.
    pub const OCCUPANCY_SENSOR_TYPE: AttributeId = AttributeId::new(0x0001);
    /// `OccupancySensorTypeBitmap`.
    pub const OCCUPANCY_SENSOR_TYPE_BITMAP: AttributeId = AttributeId::new(0x0002);

    /// An `OccupancyBitmap`: bit 0 is "occupied".
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Occupancy(u8);

    impl Occupancy {
        /// Wraps the raw bitmap (bits above 0 are reserved and ignored).
        pub const fn from_bits(bits: u8) -> Self {
            Occupancy(bits)
        }

        /// The raw bitmap.
        pub const fn bits(self) -> u8 {
            self.0
        }

        /// True when bit 0 is set.
        pub const fn occupied(self) -> bool {
            self.0 & 0x01 != 0
        }
    }

    /// An Occupancy Sensing attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OccupancySensingAttribute {
        /// `Occupancy`.
        Occupancy(Occupancy),
        /// `OccupancySensorType` (kept raw).
        OccupancySensorType(u8),
        /// `OccupancySensorTypeBitmap` (kept raw).
        OccupancySensorTypeBitmap(u8),
    }

    impl ClusterAttribute for OccupancySensingAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::OccupancySensingAttribute as A;
            match self {
                A::Occupancy(_) => OCCUPANCY,
                A::OccupancySensorType(_) => OCCUPANCY_SENSOR_TYPE,
                A::OccupancySensorTypeBitmap(_) => OCCUPANCY_SENSOR_TYPE_BITMAP,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::OccupancySensingAttribute as A;
            match self {
                A::Occupancy(o) => uv(o.bits()),
                A::OccupancySensorType(v) | A::OccupancySensorTypeBitmap(v) => uv(*v),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::OccupancySensingAttribute as A;
            Ok(Some(match id {
                OCCUPANCY => A::Occupancy(Occupancy::from_bits(attr_uint(v, id)?)),
                OCCUPANCY_SENSOR_TYPE => A::OccupancySensorType(attr_uint(v, id)?),
                OCCUPANCY_SENSOR_TYPE_BITMAP => A::OccupancySensorTypeBitmap(attr_uint(v, id)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// Boolean State (`0x0045`): a contact sensor (device type `0x0015`) or a water leak
/// detector (`0x0043`).
pub mod boolean_state {
    use super::attr_bool;
    use crate::clusters::{ClusterAttribute, ClusterError};
    use crate::im::{AttributeId, ClusterId, EventId};
    use crate::tlv::TlvValue;

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0045);

    /// `StateValue`.
    pub const STATE_VALUE: AttributeId = AttributeId::new(0x0000);

    /// `StateChange` event.
    pub const STATE_CHANGE: EventId = EventId::new(0x00);

    /// Device type: Contact Sensor.
    pub const DEVICE_TYPE_CONTACT_SENSOR: u32 = 0x0015;
    /// Device type: Water Leak Detector.
    pub const DEVICE_TYPE_WATER_LEAK_DETECTOR: u32 = 0x0043;

    /// A Boolean State attribute value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BooleanStateAttribute {
        /// `StateValue`: for a contact sensor, `true` means the contact is closed.
        StateValue(bool),
    }

    impl ClusterAttribute for BooleanStateAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            match self {
                BooleanStateAttribute::StateValue(_) => STATE_VALUE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            match self {
                BooleanStateAttribute::StateValue(b) => TlvValue::Bool(*b),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            Ok(Some(match id {
                STATE_VALUE => BooleanStateAttribute::StateValue(attr_bool(v, id)?),
                _ => return Ok(None),
            }))
        }
    }
}

/// Power Source (`0x002F`).
pub mod power_source {
    use super::{attr_bool, attr_nullable, attr_ranged, attr_text, attr_uint, nullable, uv};
    use super::{BoundedText, HalfPercent};
    use crate::clusters::{ClusterAttribute, ClusterError};
    use crate::im::{AttributeId, ClusterId};
    use crate::tlv::TlvValue;

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x002F);

    /// `Status`.
    pub const STATUS: AttributeId = AttributeId::new(0x0000);
    /// `Order`.
    pub const ORDER: AttributeId = AttributeId::new(0x0001);
    /// `Description`.
    pub const DESCRIPTION: AttributeId = AttributeId::new(0x0002);
    /// `BatVoltage`.
    pub const BAT_VOLTAGE: AttributeId = AttributeId::new(0x000B);
    /// `BatPercentRemaining`.
    pub const BAT_PERCENT_REMAINING: AttributeId = AttributeId::new(0x000C);
    /// `BatTimeRemaining`.
    pub const BAT_TIME_REMAINING: AttributeId = AttributeId::new(0x000D);
    /// `BatChargeLevel`.
    pub const BAT_CHARGE_LEVEL: AttributeId = AttributeId::new(0x000E);
    /// `BatReplacementNeeded`.
    pub const BAT_REPLACEMENT_NEEDED: AttributeId = AttributeId::new(0x000F);
    /// `BatChargeState`.
    pub const BAT_CHARGE_STATE: AttributeId = AttributeId::new(0x001A);

    /// `BatChargeLevelEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum BatChargeLevel {
        /// Fine.
        Ok,
        /// Low.
        Warning,
        /// About to run out.
        Critical,
    }

    impl BatChargeLevel {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(BatChargeLevel::Ok),
                1 => Some(BatChargeLevel::Warning),
                2 => Some(BatChargeLevel::Critical),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                BatChargeLevel::Ok => 0,
                BatChargeLevel::Warning => 1,
                BatChargeLevel::Critical => 2,
            }
        }
    }

    /// `BatChargeStateEnum`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum BatChargeState {
        /// Unknown.
        Unknown,
        /// Charging.
        IsCharging,
        /// Full.
        IsAtFullCharge,
        /// Not charging.
        IsNotCharging,
    }

    impl BatChargeState {
        /// Parses the raw value.
        pub const fn from_raw(raw: u8) -> Option<Self> {
            match raw {
                0 => Some(BatChargeState::Unknown),
                1 => Some(BatChargeState::IsCharging),
                2 => Some(BatChargeState::IsAtFullCharge),
                3 => Some(BatChargeState::IsNotCharging),
                _ => None,
            }
        }

        /// The raw value.
        pub const fn raw(self) -> u8 {
            match self {
                BatChargeState::Unknown => 0,
                BatChargeState::IsCharging => 1,
                BatChargeState::IsAtFullCharge => 2,
                BatChargeState::IsNotCharging => 3,
            }
        }
    }

    /// A Power Source attribute value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PowerSourceAttribute {
        /// `Status` (`PowerSourceStatusEnum`, kept raw).
        Status(u8),
        /// `Order`.
        Order(u8),
        /// `Description`.
        Description(BoundedText<60>),
        /// `BatVoltage`, millivolts.
        BatVoltage(Option<u32>),
        /// `BatPercentRemaining`, half percent (`200` is full).
        BatPercentRemaining(Option<HalfPercent>),
        /// `BatTimeRemaining`, seconds.
        BatTimeRemaining(Option<u32>),
        /// `BatChargeLevel`.
        BatChargeLevel(BatChargeLevel),
        /// `BatReplacementNeeded`.
        BatReplacementNeeded(bool),
        /// `BatChargeState`.
        BatChargeState(BatChargeState),
    }

    impl ClusterAttribute for PowerSourceAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::PowerSourceAttribute as A;
            match self {
                A::Status(_) => STATUS,
                A::Order(_) => ORDER,
                A::Description(_) => DESCRIPTION,
                A::BatVoltage(_) => BAT_VOLTAGE,
                A::BatPercentRemaining(_) => BAT_PERCENT_REMAINING,
                A::BatTimeRemaining(_) => BAT_TIME_REMAINING,
                A::BatChargeLevel(_) => BAT_CHARGE_LEVEL,
                A::BatReplacementNeeded(_) => BAT_REPLACEMENT_NEEDED,
                A::BatChargeState(_) => BAT_CHARGE_STATE,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::PowerSourceAttribute as A;
            match self {
                A::Status(v) | A::Order(v) => uv(*v),
                A::Description(t) => TlvValue::Utf8(t.as_str().to_owned()),
                A::BatVoltage(v) | A::BatTimeRemaining(v) => nullable(*v),
                A::BatPercentRemaining(p) => nullable(p.map(HalfPercent::get)),
                A::BatChargeLevel(l) => uv(l.raw()),
                A::BatReplacementNeeded(b) => TlvValue::Bool(*b),
                A::BatChargeState(s) => uv(s.raw()),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::PowerSourceAttribute as A;
            let some = |raw: u32| Some(raw);
            Ok(Some(match id {
                STATUS => A::Status(attr_uint(v, id)?),
                ORDER => A::Order(attr_uint(v, id)?),
                DESCRIPTION => A::Description(attr_text(v, id)?),
                BAT_VOLTAGE => A::BatVoltage(attr_nullable(v, id, some)?),
                BAT_PERCENT_REMAINING => {
                    A::BatPercentRemaining(attr_nullable(v, id, HalfPercent::new)?)
                }
                BAT_TIME_REMAINING => A::BatTimeRemaining(attr_nullable(v, id, some)?),
                BAT_CHARGE_LEVEL => {
                    A::BatChargeLevel(attr_ranged(v, id, BatChargeLevel::from_raw)?)
                }
                BAT_REPLACEMENT_NEEDED => A::BatReplacementNeeded(attr_bool(v, id)?),
                BAT_CHARGE_STATE => {
                    A::BatChargeState(attr_ranged(v, id, BatChargeState::from_raw)?)
                }
                _ => return Ok(None),
            }))
        }
    }
}

/// Bridged Device Basic Information (`0x0039`): names and reachability of a device behind
/// a bridge, one per bridged endpoint.
pub mod bridged_device_basic_information {
    use super::{attr_bool, attr_text, attr_uint, BoundedText};
    use crate::clusters::{ClusterAttribute, ClusterError};
    use crate::ids::VendorId;
    use crate::im::{AttributeId, ClusterId};
    use crate::tlv::TlvValue;

    /// The cluster id.
    pub const ID: ClusterId = ClusterId::new(0x0039);

    /// `VendorName`.
    pub const VENDOR_NAME: AttributeId = AttributeId::new(0x0001);
    /// `VendorID`.
    pub const VENDOR_ID: AttributeId = AttributeId::new(0x0002);
    /// `ProductName`.
    pub const PRODUCT_NAME: AttributeId = AttributeId::new(0x0003);
    /// `NodeLabel`.
    pub const NODE_LABEL: AttributeId = AttributeId::new(0x0005);
    /// `HardwareVersionString`.
    pub const HARDWARE_VERSION_STRING: AttributeId = AttributeId::new(0x0008);
    /// `SoftwareVersionString`.
    pub const SOFTWARE_VERSION_STRING: AttributeId = AttributeId::new(0x000A);
    /// `SerialNumber`.
    pub const SERIAL_NUMBER: AttributeId = AttributeId::new(0x000F);
    /// `Reachable`.
    pub const REACHABLE: AttributeId = AttributeId::new(0x0011);
    /// `UniqueID`.
    pub const UNIQUE_ID: AttributeId = AttributeId::new(0x0012);

    /// A label of at most 32 bytes.
    pub type Label = BoundedText<32>;
    /// A version string of at most 64 bytes.
    pub type VersionString = BoundedText<64>;

    /// A Bridged Device Basic Information attribute value.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum BridgedDeviceBasicInformationAttribute {
        /// `VendorName`.
        VendorName(Label),
        /// `VendorID`.
        VendorId(VendorId),
        /// `ProductName`.
        ProductName(Label),
        /// `NodeLabel`.
        NodeLabel(Label),
        /// `HardwareVersionString`.
        HardwareVersionString(VersionString),
        /// `SoftwareVersionString`.
        SoftwareVersionString(VersionString),
        /// `SerialNumber`.
        SerialNumber(Label),
        /// `Reachable`.
        Reachable(bool),
        /// `UniqueID`.
        UniqueId(Label),
    }

    impl ClusterAttribute for BridgedDeviceBasicInformationAttribute {
        const CLUSTER: ClusterId = ID;

        fn id(&self) -> AttributeId {
            use self::BridgedDeviceBasicInformationAttribute as A;
            match self {
                A::VendorName(_) => VENDOR_NAME,
                A::VendorId(_) => VENDOR_ID,
                A::ProductName(_) => PRODUCT_NAME,
                A::NodeLabel(_) => NODE_LABEL,
                A::HardwareVersionString(_) => HARDWARE_VERSION_STRING,
                A::SoftwareVersionString(_) => SOFTWARE_VERSION_STRING,
                A::SerialNumber(_) => SERIAL_NUMBER,
                A::Reachable(_) => REACHABLE,
                A::UniqueId(_) => UNIQUE_ID,
            }
        }

        fn to_tlv(&self) -> TlvValue {
            use self::BridgedDeviceBasicInformationAttribute as A;
            match self {
                A::VendorName(t)
                | A::ProductName(t)
                | A::NodeLabel(t)
                | A::SerialNumber(t)
                | A::UniqueId(t) => TlvValue::Utf8(t.as_str().to_owned()),
                A::HardwareVersionString(t) | A::SoftwareVersionString(t) => {
                    TlvValue::Utf8(t.as_str().to_owned())
                }
                A::VendorId(v) => TlvValue::UInt(u64::from(v.get())),
                A::Reachable(b) => TlvValue::Bool(*b),
            }
        }

        fn decode(id: AttributeId, v: &TlvValue) -> Result<Option<Self>, ClusterError> {
            use self::BridgedDeviceBasicInformationAttribute as A;
            Ok(Some(match id {
                VENDOR_NAME => A::VendorName(attr_text(v, id)?),
                VENDOR_ID => A::VendorId(VendorId::new(attr_uint(v, id)?)),
                PRODUCT_NAME => A::ProductName(attr_text(v, id)?),
                NODE_LABEL => A::NodeLabel(attr_text(v, id)?),
                HARDWARE_VERSION_STRING => A::HardwareVersionString(attr_text(v, id)?),
                SOFTWARE_VERSION_STRING => A::SoftwareVersionString(attr_text(v, id)?),
                SERIAL_NUMBER => A::SerialNumber(attr_text(v, id)?),
                REACHABLE => A::Reachable(attr_bool(v, id)?),
                UNIQUE_ID => A::UniqueId(attr_text(v, id)?),
                _ => return Ok(None),
            }))
        }
    }
}
