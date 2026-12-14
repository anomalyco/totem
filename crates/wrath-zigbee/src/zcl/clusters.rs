//! Codecs for the core home clusters: typed attribute views and cluster-specific commands.
//!
//! [`decode_attribute`] turns an [`AttributeRecord`] from a report or read response into a
//! typed [`Attribute`], interpreting each attribute's "invalid" sentinel and range.
//! [`ClusterCommand`] covers client-to-server commands a controller sends, and
//! [`ClusterNotification`] the server-to-client commands devices send (lock responses, IAS
//! zone status changes and enrol requests).

use core::fmt;

use super::{
    finish, truncated, AttributeRecord, FrameType, ZclDataType, ZclDirection, ZclError, ZclFrame,
    ZclHeader, ZclStatus, ZclValue,
};
use crate::ids::{ClusterId, CommandId};
use crate::wire::{put_u16_le, Reader};

/// Basic.
pub const BASIC: ClusterId = ClusterId::new(0x0000);
/// Power Configuration.
pub const POWER_CONFIGURATION: ClusterId = ClusterId::new(0x0001);
/// Identify.
pub const IDENTIFY: ClusterId = ClusterId::new(0x0003);
/// On/Off.
pub const ON_OFF: ClusterId = ClusterId::new(0x0006);
/// Level Control.
pub const LEVEL_CONTROL: ClusterId = ClusterId::new(0x0008);
/// Door Lock.
pub const DOOR_LOCK: ClusterId = ClusterId::new(0x0101);
/// Window Covering.
pub const WINDOW_COVERING: ClusterId = ClusterId::new(0x0102);
/// Thermostat.
pub const THERMOSTAT: ClusterId = ClusterId::new(0x0201);
/// Color Control.
pub const COLOR_CONTROL: ClusterId = ClusterId::new(0x0300);
/// Illuminance Measurement.
pub const ILLUMINANCE_MEASUREMENT: ClusterId = ClusterId::new(0x0400);
/// Temperature Measurement.
pub const TEMPERATURE_MEASUREMENT: ClusterId = ClusterId::new(0x0402);
/// Relative Humidity Measurement.
pub const RELATIVE_HUMIDITY: ClusterId = ClusterId::new(0x0405);
/// Occupancy Sensing.
pub const OCCUPANCY_SENSING: ClusterId = ClusterId::new(0x0406);
/// IAS Zone.
pub const IAS_ZONE: ClusterId = ClusterId::new(0x0500);

fn out_of_range(what: &'static str, value: impl Into<i64>) -> ZclError {
    ZclError::OutOfRange {
        what,
        value: value.into(),
    }
}

macro_rules! bounded_u8 {
    ($(#[$doc:meta])* $name:ident, $what:literal, $min:expr, $max:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u8);

        impl $name {
            /// Parses a value inside the allowed range.
            pub fn new(raw: u8) -> Result<Self, ZclError> {
                if ($min..=$max).contains(&raw) {
                    Ok($name(raw))
                } else {
                    Err(out_of_range($what, raw))
                }
            }

            /// The raw value.
            pub const fn get(self) -> u8 {
                self.0
            }
        }
    };
}

bounded_u8!(
    /// A Level Control level, `0..=254` (`0xFF` is invalid).
    Level,
    "level",
    0,
    254
);
bounded_u8!(
    /// A Color Control hue, `0..=254` (360 degrees scaled to 254).
    Hue,
    "hue",
    0,
    254
);
bounded_u8!(
    /// A Color Control saturation, `0..=254`.
    Saturation,
    "saturation",
    0,
    254
);
bounded_u8!(
    /// A percentage, `0..=100`.
    Percent,
    "percent",
    0,
    100
);
bounded_u8!(
    /// Battery remaining in half-percent steps, `0..=200`.
    BatteryHalfPercent,
    "battery percentage",
    0,
    200
);

impl BatteryHalfPercent {
    /// Whole percent, rounded down.
    pub const fn percent(self) -> u8 {
        self.0.wrapping_shr(1)
    }
}

/// A CIE 1931 colour coordinate pair, each `0..=0xFEFF` (value / 65536).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ColorXy {
    x: u16,
    y: u16,
}

impl ColorXy {
    /// Parses a coordinate pair.
    pub fn new(x: u16, y: u16) -> Result<Self, ZclError> {
        if x > 0xFEFF {
            return Err(out_of_range("color x", x));
        }
        if y > 0xFEFF {
            return Err(out_of_range("color y", y));
        }
        Ok(ColorXy { x, y })
    }

    /// x.
    pub const fn x(self) -> u16 {
        self.x
    }

    /// y.
    pub const fn y(self) -> u16 {
        self.y
    }
}

/// A colour temperature in mireds, `1..=0xFEFF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mireds(u16);

impl Mireds {
    /// Parses a colour temperature.
    pub fn new(raw: u16) -> Result<Self, ZclError> {
        if (1..=0xFEFF).contains(&raw) {
            Ok(Mireds(raw))
        } else {
            Err(out_of_range("mireds", raw))
        }
    }

    /// Mireds.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The temperature in kelvin, rounded down.
    pub fn kelvin(self) -> u32 {
        1_000_000u32.checked_div(u32::from(self.0)).unwrap_or(0)
    }
}

/// A transition time in tenths of a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TransitionTime(pub u16);

/// A temperature in hundredths of a degree Celsius, `-273.15..=327.67`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Centidegrees(i16);

impl Centidegrees {
    /// The ZCL "invalid measurement" value.
    pub const INVALID: i16 = i16::MIN;

    /// Parses a temperature; `0x8000` and values below absolute zero are rejected.
    pub fn new(raw: i16) -> Result<Self, ZclError> {
        if raw < -27315 {
            Err(out_of_range("temperature", raw))
        } else {
            Ok(Centidegrees(raw))
        }
    }

    /// Hundredths of a degree.
    pub const fn get(self) -> i16 {
        self.0
    }

    fn measured(raw: i16) -> Result<Option<Self>, ZclError> {
        if raw == Self::INVALID {
            Ok(None)
        } else {
            Self::new(raw).map(Some)
        }
    }
}

/// Relative humidity in hundredths of a percent, `0..=10000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Humidity(u16);

impl Humidity {
    /// Parses a humidity.
    pub fn new(raw: u16) -> Result<Self, ZclError> {
        if raw <= 10_000 {
            Ok(Humidity(raw))
        } else {
            Err(out_of_range("humidity", raw))
        }
    }

    /// Hundredths of a percent.
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Illuminance as ZCL encodes it: `10000 * log10(lux) + 1`, `0..=0xFFFE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Illuminance(u16);

impl Illuminance {
    /// Parses a measured value; `0xFFFF` (invalid) is rejected.
    pub fn new(raw: u16) -> Result<Self, ZclError> {
        if raw == 0xFFFF {
            Err(out_of_range("illuminance", raw))
        } else {
            Ok(Illuminance(raw))
        }
    }

    /// The raw measured value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Approximate lux (`0` means too low to measure).
    pub fn lux(self) -> f64 {
        if self.0 == 0 {
            0.0
        } else {
            10f64.powf((f64::from(self.0) - 1.0) / 10_000.0)
        }
    }
}

/// A door lock PIN, `1..=16` bytes. `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct PinCode(Vec<u8>);

impl PinCode {
    /// The longest PIN accepted.
    pub const MAX_LEN: usize = 16;

    /// Parses a PIN.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ZclError> {
        if bytes.is_empty() || bytes.len() > Self::MAX_LEN {
            Err(out_of_range(
                "PIN length",
                i64::try_from(bytes.len()).unwrap_or(i64::MAX),
            ))
        } else {
            Ok(PinCode(bytes))
        }
    }

    /// The PIN bytes.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinCode(<redacted>)")
    }
}

impl Drop for PinCode {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            *byte = 0;
        }
        core::hint::black_box(&mut self.0);
    }
}

/// Basic cluster power source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerSource {
    /// Unknown.
    Unknown,
    /// Single-phase mains.
    Mains,
    /// Battery.
    Battery,
    /// DC.
    Dc,
    /// Any other value (including three-phase, emergency, backup bit).
    Other(u8),
}

/// Basic cluster attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BasicAttribute {
    /// `0x0000` ZCL version.
    ZclVersion(u8),
    /// `0x0001` application version.
    ApplicationVersion(u8),
    /// `0x0003` hardware version.
    HardwareVersion(u8),
    /// `0x0004` manufacturer name.
    ManufacturerName(Option<String>),
    /// `0x0005` model identifier.
    ModelIdentifier(Option<String>),
    /// `0x0006` date code.
    DateCode(Option<String>),
    /// `0x0007` power source.
    PowerSource(PowerSource),
    /// `0x4000` software build id.
    SwBuildId(Option<String>),
}

/// Power Configuration attributes (battery).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAttribute {
    /// `0x0020` battery voltage in millivolts, `None` when invalid.
    BatteryVoltageMillivolts(Option<u16>),
    /// `0x0021` battery remaining, `None` when invalid.
    BatteryPercentage(Option<BatteryHalfPercent>),
}

/// Colour mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorMode {
    /// Hue and saturation.
    HueSaturation,
    /// CIE xy.
    Xy,
    /// Colour temperature.
    Temperature,
}

/// Color Control attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorAttribute {
    /// `0x0000`.
    CurrentHue(Hue),
    /// `0x0001`.
    CurrentSaturation(Saturation),
    /// `0x0003`.
    CurrentX(u16),
    /// `0x0004`.
    CurrentY(u16),
    /// `0x0007`; `None` when the lamp reports 0 (undefined).
    ColorTemperature(Option<Mireds>),
    /// `0x0008`.
    ColorMode(ColorMode),
}

/// Door lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockState {
    /// Not fully locked (jammed or moving).
    NotFullyLocked,
    /// Locked.
    Locked,
    /// Unlocked.
    Unlocked,
    /// Undefined (`0xFF`).
    Undefined,
}

/// Door Lock attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorLockAttribute {
    /// `0x0000`.
    LockState(LockState),
    /// `0x0001`.
    LockType(u8),
    /// `0x0002`.
    ActuatorEnabled(bool),
}

/// Window Covering attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowCoveringAttribute {
    /// `0x0008` lift percentage (0 = open, 100 = closed); `None` when invalid.
    LiftPercent(Option<Percent>),
    /// `0x0009` tilt percentage; `None` when invalid.
    TiltPercent(Option<Percent>),
}

/// Thermostat system mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemMode {
    /// Off.
    Off,
    /// Auto.
    Auto,
    /// Cool.
    Cool,
    /// Heat.
    Heat,
    /// Emergency heating.
    EmergencyHeat,
    /// Precooling.
    Precooling,
    /// Fan only.
    FanOnly,
    /// Dry.
    Dry,
    /// Sleep.
    Sleep,
}

impl SystemMode {
    const TABLE: [(SystemMode, u8); 9] = [
        (SystemMode::Off, 0),
        (SystemMode::Auto, 1),
        (SystemMode::Cool, 3),
        (SystemMode::Heat, 4),
        (SystemMode::EmergencyHeat, 5),
        (SystemMode::Precooling, 6),
        (SystemMode::FanOnly, 7),
        (SystemMode::Dry, 8),
        (SystemMode::Sleep, 9),
    ];

    /// Parses the enum8 value.
    pub fn from_u8(raw: u8) -> Result<Self, ZclError> {
        Self::TABLE
            .iter()
            .find(|(_, r)| *r == raw)
            .map(|(m, _)| *m)
            .ok_or_else(|| out_of_range("system mode", raw))
    }

    /// The enum8 value.
    pub fn to_u8(self) -> u8 {
        Self::TABLE
            .iter()
            .find(|(m, _)| *m == self)
            .map_or(0, |(_, r)| *r)
    }
}

/// Thermostat attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermostatAttribute {
    /// `0x0000`; `None` when invalid.
    LocalTemperature(Option<Centidegrees>),
    /// `0x0011`.
    OccupiedCoolingSetpoint(Centidegrees),
    /// `0x0012`.
    OccupiedHeatingSetpoint(Centidegrees),
    /// `0x001C`.
    SystemMode(SystemMode),
    /// `0x0029` running state bitmap.
    RunningState(u16),
}

/// Occupancy Sensing attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OccupancyAttribute {
    /// `0x0000` bit 0.
    Occupied(bool),
    /// `0x0001` sensor type (0 PIR, 1 ultrasonic, 2 both, 3 physical contact).
    SensorType(u8),
}

/// IAS zone type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZoneType {
    /// `0x000D` motion sensor.
    Motion,
    /// `0x0015` contact switch.
    ContactSwitch,
    /// `0x0028` fire (smoke) sensor.
    Fire,
    /// `0x002A` water (leak) sensor.
    Water,
    /// `0x002B` carbon monoxide sensor.
    CarbonMonoxide,
    /// `0x002D` vibration or movement sensor.
    Vibration,
    /// `0x0115` key fob.
    KeyFob,
    /// `0x021D` keypad.
    Keypad,
    /// Any other value.
    Other(u16),
}

impl ZoneType {
    const TABLE: [(ZoneType, u16); 8] = [
        (ZoneType::Motion, 0x000D),
        (ZoneType::ContactSwitch, 0x0015),
        (ZoneType::Fire, 0x0028),
        (ZoneType::Water, 0x002A),
        (ZoneType::CarbonMonoxide, 0x002B),
        (ZoneType::Vibration, 0x002D),
        (ZoneType::KeyFob, 0x0115),
        (ZoneType::Keypad, 0x021D),
    ];

    /// Classifies the enum16 value.
    pub fn from_u16(raw: u16) -> Self {
        Self::TABLE
            .iter()
            .find(|(_, r)| *r == raw)
            .map_or(ZoneType::Other(raw), |(t, _)| *t)
    }

    /// The enum16 value.
    pub fn to_u16(self) -> u16 {
        match self {
            ZoneType::Other(raw) => raw,
            known => Self::TABLE
                .iter()
                .find(|(t, _)| *t == known)
                .map_or(0, |(_, r)| *r),
        }
    }
}

/// The IAS zone status bitmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ZoneStatus(pub u16);

/// What an IAS zone status means for a zone of a known type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IasReading {
    /// A contact sensor: open when alarmed.
    Contact {
        /// The door or window is open.
        open: bool,
    },
    /// Motion.
    Motion {
        /// Motion detected.
        detected: bool,
    },
    /// Water leak.
    Leak {
        /// Water detected.
        detected: bool,
    },
    /// Smoke.
    Smoke {
        /// Smoke detected.
        detected: bool,
    },
    /// Carbon monoxide.
    CarbonMonoxide {
        /// CO detected.
        detected: bool,
    },
    /// Vibration.
    Vibration {
        /// Vibration detected.
        detected: bool,
    },
}

impl ZoneStatus {
    /// Alarm 1.
    pub const fn alarm1(self) -> bool {
        self.0 & 0x0001 != 0
    }
    /// Alarm 2.
    pub const fn alarm2(self) -> bool {
        self.0 & 0x0002 != 0
    }
    /// Tamper.
    pub const fn tamper(self) -> bool {
        self.0 & 0x0004 != 0
    }
    /// Battery low.
    pub const fn battery_low(self) -> bool {
        self.0 & 0x0008 != 0
    }
    /// Trouble or failure.
    pub const fn trouble(self) -> bool {
        self.0 & 0x0040 != 0
    }

    /// Reads the alarm bits for a zone type. Either alarm bit counts: devices differ in which
    /// one they use.
    pub fn reading(self, zone_type: ZoneType) -> Option<IasReading> {
        let alarmed = self.alarm1() || self.alarm2();
        match zone_type {
            ZoneType::ContactSwitch => Some(IasReading::Contact { open: alarmed }),
            ZoneType::Motion => Some(IasReading::Motion { detected: alarmed }),
            ZoneType::Water => Some(IasReading::Leak { detected: alarmed }),
            ZoneType::Fire => Some(IasReading::Smoke { detected: alarmed }),
            ZoneType::CarbonMonoxide => Some(IasReading::CarbonMonoxide { detected: alarmed }),
            ZoneType::Vibration => Some(IasReading::Vibration { detected: alarmed }),
            ZoneType::KeyFob | ZoneType::Keypad | ZoneType::Other(_) => None,
        }
    }
}

/// IAS Zone attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IasZoneAttribute {
    /// `0x0000`: enrolled.
    ZoneState(bool),
    /// `0x0001`.
    ZoneType(ZoneType),
    /// `0x0002`.
    ZoneStatus(ZoneStatus),
    /// `0x0010` the CIE's IEEE address, raw.
    CieAddress(u64),
    /// `0x0011`.
    ZoneId(u8),
}

/// A typed attribute of one of the core clusters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribute {
    /// Basic.
    Basic(BasicAttribute),
    /// Power Configuration.
    Power(PowerAttribute),
    /// On/Off `0x0000`.
    OnOff(bool),
    /// Level Control `0x0000`; `None` when invalid.
    CurrentLevel(Option<Level>),
    /// Color Control.
    Color(ColorAttribute),
    /// Door Lock.
    DoorLock(DoorLockAttribute),
    /// Window Covering.
    WindowCovering(WindowCoveringAttribute),
    /// Thermostat.
    Thermostat(ThermostatAttribute),
    /// Temperature Measurement `0x0000`; `None` when invalid.
    Temperature(Option<Centidegrees>),
    /// Illuminance Measurement `0x0000`; `None` when invalid.
    Illuminance(Option<Illuminance>),
    /// Relative Humidity `0x0000`; `None` when invalid.
    Humidity(Option<Humidity>),
    /// Occupancy Sensing.
    Occupancy(OccupancyAttribute),
    /// IAS Zone.
    IasZone(IasZoneAttribute),
}

type T = ZclDataType;

fn mismatch(expected: ZclDataType, value: &ZclValue) -> ZclError {
    ZclError::TypeMismatch {
        expected: expected.code(),
        found: value.data_type().code(),
    }
}

fn as_u8(value: &ZclValue, ty: ZclDataType) -> Result<u8, ZclError> {
    match (value, ty) {
        (ZclValue::Uint8(v), ZclDataType::Uint8)
        | (ZclValue::Enum8(v), ZclDataType::Enum8)
        | (ZclValue::Bitmap8(v), ZclDataType::Bitmap8) => Ok(*v),
        _ => Err(mismatch(ty, value)),
    }
}

fn as_u16(value: &ZclValue, ty: ZclDataType) -> Result<u16, ZclError> {
    match (value, ty) {
        (ZclValue::Uint16(v), ZclDataType::Uint16)
        | (ZclValue::Enum16(v), ZclDataType::Enum16)
        | (ZclValue::Bitmap16(v), ZclDataType::Bitmap16) => Ok(*v),
        _ => Err(mismatch(ty, value)),
    }
}

fn as_i16(value: &ZclValue) -> Result<i16, ZclError> {
    match value {
        ZclValue::Int16(v) => Ok(*v),
        _ => Err(mismatch(ZclDataType::Int16, value)),
    }
}

fn as_bool(value: &ZclValue) -> Result<bool, ZclError> {
    match value {
        ZclValue::Bool(Some(v)) => Ok(*v),
        _ => Err(mismatch(ZclDataType::Bool, value)),
    }
}

fn as_string(value: &ZclValue) -> Result<Option<String>, ZclError> {
    match value {
        ZclValue::CharString(s) => Ok(s.as_ref().map(|s| s.as_str().to_owned())),
        _ => Err(mismatch(ZclDataType::CharString, value)),
    }
}

/// Decodes an attribute of a core cluster. `Ok(None)` means the cluster or attribute is not
/// modelled here; an error means the device sent a wrong type or an out-of-range value.
pub fn decode_attribute(
    cluster: ClusterId,
    record: &AttributeRecord,
) -> Result<Option<Attribute>, ZclError> {
    let v = &record.value;
    let attribute = match (cluster, record.id.get()) {
        (BASIC, 0x0000) => Attribute::Basic(BasicAttribute::ZclVersion(as_u8(v, T::Uint8)?)),
        (BASIC, 0x0001) => {
            Attribute::Basic(BasicAttribute::ApplicationVersion(as_u8(v, T::Uint8)?))
        }
        (BASIC, 0x0003) => Attribute::Basic(BasicAttribute::HardwareVersion(as_u8(v, T::Uint8)?)),
        (BASIC, 0x0004) => Attribute::Basic(BasicAttribute::ManufacturerName(as_string(v)?)),
        (BASIC, 0x0005) => Attribute::Basic(BasicAttribute::ModelIdentifier(as_string(v)?)),
        (BASIC, 0x0006) => Attribute::Basic(BasicAttribute::DateCode(as_string(v)?)),
        (BASIC, 0x0007) => {
            Attribute::Basic(BasicAttribute::PowerSource(match as_u8(v, T::Enum8)? {
                0x00 => PowerSource::Unknown,
                0x01 => PowerSource::Mains,
                0x03 => PowerSource::Battery,
                0x04 => PowerSource::Dc,
                other => PowerSource::Other(other),
            }))
        }
        (BASIC, 0x4000) => Attribute::Basic(BasicAttribute::SwBuildId(as_string(v)?)),
        (POWER_CONFIGURATION, 0x0020) => {
            let raw = as_u8(v, T::Uint8)?;
            Attribute::Power(PowerAttribute::BatteryVoltageMillivolts(
                (raw != 0xFF).then(|| u16::from(raw).saturating_mul(100)),
            ))
        }
        (POWER_CONFIGURATION, 0x0021) => {
            let raw = as_u8(v, T::Uint8)?;
            Attribute::Power(PowerAttribute::BatteryPercentage(if raw == 0xFF {
                None
            } else {
                Some(BatteryHalfPercent::new(raw)?)
            }))
        }
        (ON_OFF, 0x0000) => Attribute::OnOff(as_bool(v)?),
        (LEVEL_CONTROL, 0x0000) => {
            let raw = as_u8(v, T::Uint8)?;
            Attribute::CurrentLevel(if raw == 0xFF {
                None
            } else {
                Some(Level::new(raw)?)
            })
        }
        (COLOR_CONTROL, 0x0000) => {
            Attribute::Color(ColorAttribute::CurrentHue(Hue::new(as_u8(v, T::Uint8)?)?))
        }
        (COLOR_CONTROL, 0x0001) => Attribute::Color(ColorAttribute::CurrentSaturation(
            Saturation::new(as_u8(v, T::Uint8)?)?,
        )),
        (COLOR_CONTROL, 0x0003) => {
            let x = as_u16(v, T::Uint16)?;
            ColorXy::new(x, 0)?;
            Attribute::Color(ColorAttribute::CurrentX(x))
        }
        (COLOR_CONTROL, 0x0004) => {
            let y = as_u16(v, T::Uint16)?;
            ColorXy::new(0, y)?;
            Attribute::Color(ColorAttribute::CurrentY(y))
        }
        (COLOR_CONTROL, 0x0007) => {
            let raw = as_u16(v, T::Uint16)?;
            Attribute::Color(ColorAttribute::ColorTemperature(if raw == 0 {
                None
            } else {
                Some(Mireds::new(raw)?)
            }))
        }
        (COLOR_CONTROL, 0x0008) => {
            Attribute::Color(ColorAttribute::ColorMode(match as_u8(v, T::Enum8)? {
                0 => ColorMode::HueSaturation,
                1 => ColorMode::Xy,
                2 => ColorMode::Temperature,
                other => return Err(out_of_range("color mode", other)),
            }))
        }
        (DOOR_LOCK, 0x0000) => {
            Attribute::DoorLock(DoorLockAttribute::LockState(match as_u8(v, T::Enum8)? {
                0 => LockState::NotFullyLocked,
                1 => LockState::Locked,
                2 => LockState::Unlocked,
                0xFF => LockState::Undefined,
                other => return Err(out_of_range("lock state", other)),
            }))
        }
        (DOOR_LOCK, 0x0001) => {
            Attribute::DoorLock(DoorLockAttribute::LockType(as_u8(v, T::Enum8)?))
        }
        (DOOR_LOCK, 0x0002) => Attribute::DoorLock(DoorLockAttribute::ActuatorEnabled(as_bool(v)?)),
        (WINDOW_COVERING, id @ (0x0008 | 0x0009)) => {
            let raw = as_u8(v, T::Uint8)?;
            let percent = if raw == 0xFF {
                None
            } else {
                Some(Percent::new(raw)?)
            };
            Attribute::WindowCovering(if id == 0x0008 {
                WindowCoveringAttribute::LiftPercent(percent)
            } else {
                WindowCoveringAttribute::TiltPercent(percent)
            })
        }
        (THERMOSTAT, 0x0000) => Attribute::Thermostat(ThermostatAttribute::LocalTemperature(
            Centidegrees::measured(as_i16(v)?)?,
        )),
        (THERMOSTAT, 0x0011) => Attribute::Thermostat(
            ThermostatAttribute::OccupiedCoolingSetpoint(Centidegrees::new(as_i16(v)?)?),
        ),
        (THERMOSTAT, 0x0012) => Attribute::Thermostat(
            ThermostatAttribute::OccupiedHeatingSetpoint(Centidegrees::new(as_i16(v)?)?),
        ),
        (THERMOSTAT, 0x001C) => Attribute::Thermostat(ThermostatAttribute::SystemMode(
            SystemMode::from_u8(as_u8(v, T::Enum8)?)?,
        )),
        (THERMOSTAT, 0x0029) => {
            Attribute::Thermostat(ThermostatAttribute::RunningState(as_u16(v, T::Bitmap16)?))
        }
        (TEMPERATURE_MEASUREMENT, 0x0000) => {
            Attribute::Temperature(Centidegrees::measured(as_i16(v)?)?)
        }
        (ILLUMINANCE_MEASUREMENT, 0x0000) => {
            let raw = as_u16(v, T::Uint16)?;
            Attribute::Illuminance(if raw == 0xFFFF {
                None
            } else {
                Some(Illuminance::new(raw)?)
            })
        }
        (RELATIVE_HUMIDITY, 0x0000) => {
            let raw = as_u16(v, T::Uint16)?;
            Attribute::Humidity(if raw == 0xFFFF {
                None
            } else {
                Some(Humidity::new(raw)?)
            })
        }
        (OCCUPANCY_SENSING, 0x0000) => Attribute::Occupancy(OccupancyAttribute::Occupied(
            as_u8(v, T::Bitmap8)? & 0x01 != 0,
        )),
        (OCCUPANCY_SENSING, 0x0001) => {
            Attribute::Occupancy(OccupancyAttribute::SensorType(as_u8(v, T::Enum8)?))
        }
        (IAS_ZONE, 0x0000) => {
            Attribute::IasZone(IasZoneAttribute::ZoneState(as_u8(v, T::Enum8)? == 0x01))
        }
        (IAS_ZONE, 0x0001) => Attribute::IasZone(IasZoneAttribute::ZoneType(ZoneType::from_u16(
            as_u16(v, T::Enum16)?,
        ))),
        (IAS_ZONE, 0x0002) => Attribute::IasZone(IasZoneAttribute::ZoneStatus(ZoneStatus(as_u16(
            v,
            T::Bitmap16,
        )?))),
        (IAS_ZONE, 0x0010) => match v {
            ZclValue::IeeeAddress(addr) => Attribute::IasZone(IasZoneAttribute::CieAddress(*addr)),
            other => return Err(mismatch(T::IeeeAddress, other)),
        },
        (IAS_ZONE, 0x0011) => Attribute::IasZone(IasZoneAttribute::ZoneId(as_u8(v, T::Uint8)?)),
        _ => return Ok(None),
    };
    Ok(Some(attribute))
}

/// Identify commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentifyCommand {
    /// `0x00`: identify for `identify_time` seconds (`0` stops identifying).
    Identify {
        /// Duration in seconds (little-endian `u16`).
        identify_time: u16,
    },
    /// `0x40`: trigger a predefined identify effect.
    TriggerEffect {
        /// Effect identifier (`0x00` Blink, `0x01` Breathe, `0x02` Okay, `0x0B` Channel change, `0xFE` Finish, `0xFF` Stop).
        effect_id: u8,
        /// Effect variant (`0x00` Default).
        effect_variant: u8,
    },
}

/// Builds a ZCL Identify (`0x0003`) cluster-specific Identify (`0x00`) frame with
/// little-endian `identify_time` seconds.
pub fn identify_command(seq: u8, identify_time: u16) -> ZclFrame {
    ClusterCommand::Identify(IdentifyCommand::Identify { identify_time }).to_frame(seq)
}

/// Builds a ZCL Identify (`0x0003`) cluster-specific Trigger Effect (`0x40`) frame.
pub fn trigger_effect_command(seq: u8, effect_id: u8, effect_variant: u8) -> ZclFrame {
    ClusterCommand::Identify(IdentifyCommand::TriggerEffect {
        effect_id,
        effect_variant,
    })
    .to_frame(seq)
}

/// On/Off commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnOffCommand {
    /// `0x00`.
    Off,
    /// `0x01`.
    On,
    /// `0x02`.
    Toggle,
}

/// Direction for Level Control move and step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveMode {
    /// Up.
    Up,
    /// Down.
    Down,
}

impl MoveMode {
    fn from_u8(raw: u8) -> Result<Self, ZclError> {
        match raw {
            0 => Ok(MoveMode::Up),
            1 => Ok(MoveMode::Down),
            other => Err(out_of_range("move mode", other)),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            MoveMode::Up => 0,
            MoveMode::Down => 1,
        }
    }
}

/// Level Control commands. `with_on_off` selects the "with On/Off" variant (`id + 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelCommand {
    /// `0x00` / `0x04`.
    MoveToLevel {
        /// Target level.
        level: Level,
        /// Transition.
        transition: TransitionTime,
        /// Also switch on/off.
        with_on_off: bool,
    },
    /// `0x01` / `0x05`.
    Move {
        /// Direction.
        mode: MoveMode,
        /// Units per second.
        rate: u8,
        /// Also switch on/off.
        with_on_off: bool,
    },
    /// `0x02` / `0x06`.
    Step {
        /// Direction.
        mode: MoveMode,
        /// Step size.
        step: u8,
        /// Transition.
        transition: TransitionTime,
        /// Also switch on/off.
        with_on_off: bool,
    },
    /// `0x03` / `0x07`.
    Stop {
        /// Also switch on/off.
        with_on_off: bool,
    },
}

/// Hue direction for Move to Hue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HueDirection {
    /// Shortest distance.
    Shortest,
    /// Longest distance.
    Longest,
    /// Up.
    Up,
    /// Down.
    Down,
}

impl HueDirection {
    fn from_u8(raw: u8) -> Result<Self, ZclError> {
        match raw {
            0 => Ok(HueDirection::Shortest),
            1 => Ok(HueDirection::Longest),
            2 => Ok(HueDirection::Up),
            3 => Ok(HueDirection::Down),
            other => Err(out_of_range("hue direction", other)),
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            HueDirection::Shortest => 0,
            HueDirection::Longest => 1,
            HueDirection::Up => 2,
            HueDirection::Down => 3,
        }
    }
}

/// Color Control commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorCommand {
    /// `0x00`.
    MoveToHue {
        /// Target hue.
        hue: Hue,
        /// Direction around the wheel.
        direction: HueDirection,
        /// Transition.
        transition: TransitionTime,
    },
    /// `0x03`.
    MoveToSaturation {
        /// Target saturation.
        saturation: Saturation,
        /// Transition.
        transition: TransitionTime,
    },
    /// `0x06`.
    MoveToHueAndSaturation {
        /// Target hue.
        hue: Hue,
        /// Target saturation.
        saturation: Saturation,
        /// Transition.
        transition: TransitionTime,
    },
    /// `0x07`.
    MoveToColor {
        /// Target xy.
        xy: ColorXy,
        /// Transition.
        transition: TransitionTime,
    },
    /// `0x0A`.
    MoveToColorTemperature {
        /// Target temperature.
        mireds: Mireds,
        /// Transition.
        transition: TransitionTime,
    },
}

/// Door Lock commands. The PIN is sent as an octet string when present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorLockCommand {
    /// `0x00`.
    Lock(Option<PinCode>),
    /// `0x01`.
    Unlock(Option<PinCode>),
}

/// Window Covering commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowCoveringCommand {
    /// `0x00`.
    UpOpen,
    /// `0x01`.
    DownClose,
    /// `0x02`.
    Stop,
    /// `0x05`.
    GoToLiftPercent(Percent),
    /// `0x08`.
    GoToTiltPercent(Percent),
}

/// Which setpoint Setpoint Raise/Lower moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetpointMode {
    /// Heating.
    Heat,
    /// Cooling.
    Cool,
    /// Both.
    Both,
}

/// Thermostat commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermostatCommand {
    /// `0x00`: move the setpoint by `amount` tenths of a degree.
    SetpointRaiseLower {
        /// Which setpoint.
        mode: SetpointMode,
        /// Tenths of a degree, signed.
        amount: i8,
    },
}

/// IAS Zone enrol response codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollResponseCode {
    /// Success.
    Success,
    /// Not supported.
    NotSupported,
    /// No enrol permit.
    NoEnrollPermit,
    /// Too many zones.
    TooManyZones,
}

/// IAS Zone client-to-server commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IasZoneCommand {
    /// `0x00` Zone Enroll Response.
    EnrollResponse {
        /// Result.
        code: EnrollResponseCode,
        /// The zone id assigned.
        zone_id: u8,
    },
}

/// A cluster-specific client-to-server command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterCommand {
    /// Identify.
    Identify(IdentifyCommand),
    /// On/Off.
    OnOff(OnOffCommand),
    /// Level Control.
    Level(LevelCommand),
    /// Color Control.
    Color(ColorCommand),
    /// Door Lock.
    DoorLock(DoorLockCommand),
    /// Window Covering.
    WindowCovering(WindowCoveringCommand),
    /// Thermostat.
    Thermostat(ThermostatCommand),
    /// IAS Zone.
    IasZone(IasZoneCommand),
}

fn with_on_off(id: u8, flag: bool) -> u8 {
    if flag {
        id | 0x04
    } else {
        id
    }
}

/// Level and Color commands may carry trailing `OptionsMask, OptionsOverride` (ZCL 6+).
fn skip_options(r: &mut Reader<'_>) -> Result<(), ZclError> {
    match r.remaining() {
        0 => Ok(()),
        2 => {
            r.take(2);
            Ok(())
        }
        extra => Err(ZclError::TrailingBytes {
            what: "command options",
            extra,
        }),
    }
}

fn read_pin(r: &mut Reader<'_>) -> Result<Option<PinCode>, ZclError> {
    if r.is_empty() {
        return Ok(None);
    }
    match ZclValue::read(r, ZclDataType::OctetString)? {
        ZclValue::OctetString(Some(s)) if !s.as_bytes().is_empty() => {
            Ok(Some(PinCode::new(s.as_bytes().to_vec())?))
        }
        _ => Ok(None),
    }
}

fn write_pin(out: &mut Vec<u8>, pin: &Option<PinCode>) {
    if let Some(pin) = pin {
        if let Ok(len) = u8::try_from(pin.expose_secret().len()) {
            out.push(len);
            out.extend_from_slice(pin.expose_secret());
        }
    }
}

impl ClusterCommand {
    /// The cluster.
    pub fn cluster(&self) -> ClusterId {
        match self {
            ClusterCommand::Identify(_) => IDENTIFY,
            ClusterCommand::OnOff(_) => ON_OFF,
            ClusterCommand::Level(_) => LEVEL_CONTROL,
            ClusterCommand::Color(_) => COLOR_CONTROL,
            ClusterCommand::DoorLock(_) => DOOR_LOCK,
            ClusterCommand::WindowCovering(_) => WINDOW_COVERING,
            ClusterCommand::Thermostat(_) => THERMOSTAT,
            ClusterCommand::IasZone(_) => IAS_ZONE,
        }
    }

    /// The command id.
    pub fn command_id(&self) -> CommandId {
        CommandId::new(match self {
            ClusterCommand::Identify(IdentifyCommand::Identify { .. }) => 0x00,
            ClusterCommand::Identify(IdentifyCommand::TriggerEffect { .. }) => 0x40,
            ClusterCommand::OnOff(OnOffCommand::Off) => 0x00,
            ClusterCommand::OnOff(OnOffCommand::On) => 0x01,
            ClusterCommand::OnOff(OnOffCommand::Toggle) => 0x02,
            ClusterCommand::Level(LevelCommand::MoveToLevel { with_on_off: f, .. }) => {
                with_on_off(0x00, *f)
            }
            ClusterCommand::Level(LevelCommand::Move { with_on_off: f, .. }) => {
                with_on_off(0x01, *f)
            }
            ClusterCommand::Level(LevelCommand::Step { with_on_off: f, .. }) => {
                with_on_off(0x02, *f)
            }
            ClusterCommand::Level(LevelCommand::Stop { with_on_off: f }) => with_on_off(0x03, *f),
            ClusterCommand::Color(ColorCommand::MoveToHue { .. }) => 0x00,
            ClusterCommand::Color(ColorCommand::MoveToSaturation { .. }) => 0x03,
            ClusterCommand::Color(ColorCommand::MoveToHueAndSaturation { .. }) => 0x06,
            ClusterCommand::Color(ColorCommand::MoveToColor { .. }) => 0x07,
            ClusterCommand::Color(ColorCommand::MoveToColorTemperature { .. }) => 0x0A,
            ClusterCommand::DoorLock(DoorLockCommand::Lock(_)) => 0x00,
            ClusterCommand::DoorLock(DoorLockCommand::Unlock(_)) => 0x01,
            ClusterCommand::WindowCovering(WindowCoveringCommand::UpOpen) => 0x00,
            ClusterCommand::WindowCovering(WindowCoveringCommand::DownClose) => 0x01,
            ClusterCommand::WindowCovering(WindowCoveringCommand::Stop) => 0x02,
            ClusterCommand::WindowCovering(WindowCoveringCommand::GoToLiftPercent(_)) => 0x05,
            ClusterCommand::WindowCovering(WindowCoveringCommand::GoToTiltPercent(_)) => 0x08,
            ClusterCommand::Thermostat(ThermostatCommand::SetpointRaiseLower { .. }) => 0x00,
            ClusterCommand::IasZone(IasZoneCommand::EnrollResponse { .. }) => 0x00,
        })
    }

    /// The command payload.
    pub fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            ClusterCommand::Identify(IdentifyCommand::Identify { identify_time }) => {
                put_u16_le(&mut out, *identify_time);
            }
            ClusterCommand::Identify(IdentifyCommand::TriggerEffect {
                effect_id,
                effect_variant,
            }) => {
                out.push(*effect_id);
                out.push(*effect_variant);
            }
            ClusterCommand::OnOff(_) => {}
            ClusterCommand::Level(cmd) => match cmd {
                LevelCommand::MoveToLevel {
                    level, transition, ..
                } => {
                    out.push(level.get());
                    put_u16_le(&mut out, transition.0);
                }
                LevelCommand::Move { mode, rate, .. } => {
                    out.push(mode.to_u8());
                    out.push(*rate);
                }
                LevelCommand::Step {
                    mode,
                    step,
                    transition,
                    ..
                } => {
                    out.push(mode.to_u8());
                    out.push(*step);
                    put_u16_le(&mut out, transition.0);
                }
                LevelCommand::Stop { .. } => {}
            },
            ClusterCommand::Color(cmd) => match cmd {
                ColorCommand::MoveToHue {
                    hue,
                    direction,
                    transition,
                } => {
                    out.push(hue.get());
                    out.push(direction.to_u8());
                    put_u16_le(&mut out, transition.0);
                }
                ColorCommand::MoveToSaturation {
                    saturation,
                    transition,
                } => {
                    out.push(saturation.get());
                    put_u16_le(&mut out, transition.0);
                }
                ColorCommand::MoveToHueAndSaturation {
                    hue,
                    saturation,
                    transition,
                } => {
                    out.push(hue.get());
                    out.push(saturation.get());
                    put_u16_le(&mut out, transition.0);
                }
                ColorCommand::MoveToColor { xy, transition } => {
                    put_u16_le(&mut out, xy.x());
                    put_u16_le(&mut out, xy.y());
                    put_u16_le(&mut out, transition.0);
                }
                ColorCommand::MoveToColorTemperature { mireds, transition } => {
                    put_u16_le(&mut out, mireds.get());
                    put_u16_le(&mut out, transition.0);
                }
            },
            ClusterCommand::DoorLock(DoorLockCommand::Lock(pin))
            | ClusterCommand::DoorLock(DoorLockCommand::Unlock(pin)) => write_pin(&mut out, pin),
            ClusterCommand::WindowCovering(cmd) => match cmd {
                WindowCoveringCommand::GoToLiftPercent(p)
                | WindowCoveringCommand::GoToTiltPercent(p) => out.push(p.get()),
                WindowCoveringCommand::UpOpen
                | WindowCoveringCommand::DownClose
                | WindowCoveringCommand::Stop => {}
            },
            ClusterCommand::Thermostat(ThermostatCommand::SetpointRaiseLower { mode, amount }) => {
                out.push(match mode {
                    SetpointMode::Heat => 0,
                    SetpointMode::Cool => 1,
                    SetpointMode::Both => 2,
                });
                out.extend_from_slice(&amount.to_le_bytes());
            }
            ClusterCommand::IasZone(IasZoneCommand::EnrollResponse { code, zone_id }) => {
                out.push(match code {
                    EnrollResponseCode::Success => 0,
                    EnrollResponseCode::NotSupported => 1,
                    EnrollResponseCode::NoEnrollPermit => 2,
                    EnrollResponseCode::TooManyZones => 3,
                });
                out.push(*zone_id);
            }
        }
        out
    }

    /// The command as a client-to-server ZCL frame.
    pub fn to_frame(&self, tsn: u8) -> ZclFrame {
        ZclFrame {
            header: ZclHeader {
                frame_type: FrameType::ClusterSpecific,
                manufacturer_code: None,
                direction: ZclDirection::ClientToServer,
                disable_default_response: false,
                tsn,
                command: self.command_id(),
            },
            payload: self.encode_payload(),
        }
    }

    /// Decodes a client-to-server cluster-specific command.
    pub fn decode(
        cluster: ClusterId,
        command: CommandId,
        payload: &[u8],
    ) -> Result<ClusterCommand, ZclError> {
        let mut r = Reader::new(payload);
        let t = truncated("cluster command");
        let unknown = || ZclError::UnknownCommand {
            cluster: cluster.get(),
            command: command.get(),
        };
        let id = command.get();
        let decoded = match cluster {
            IDENTIFY => ClusterCommand::Identify(match id {
                0x00 => IdentifyCommand::Identify {
                    identify_time: r.u16_le().ok_or_else(&t)?,
                },
                0x40 => IdentifyCommand::TriggerEffect {
                    effect_id: r.u8().ok_or_else(&t)?,
                    effect_variant: r.u8().ok_or_else(&t)?,
                },
                _ => return Err(unknown()),
            }),
            ON_OFF => ClusterCommand::OnOff(match id {
                0x00 => OnOffCommand::Off,
                0x01 => OnOffCommand::On,
                0x02 => OnOffCommand::Toggle,
                _ => return Err(unknown()),
            }),
            LEVEL_CONTROL => {
                let flag = id & 0x04 != 0;
                let cmd = match id & !0x04 {
                    0x00 if id <= 0x07 => LevelCommand::MoveToLevel {
                        level: Level::new(r.u8().ok_or_else(&t)?)?,
                        transition: TransitionTime(r.u16_le().ok_or_else(&t)?),
                        with_on_off: flag,
                    },
                    0x01 if id <= 0x07 => LevelCommand::Move {
                        mode: MoveMode::from_u8(r.u8().ok_or_else(&t)?)?,
                        rate: r.u8().ok_or_else(&t)?,
                        with_on_off: flag,
                    },
                    0x02 if id <= 0x07 => LevelCommand::Step {
                        mode: MoveMode::from_u8(r.u8().ok_or_else(&t)?)?,
                        step: r.u8().ok_or_else(&t)?,
                        transition: TransitionTime(r.u16_le().ok_or_else(&t)?),
                        with_on_off: flag,
                    },
                    0x03 if id <= 0x07 => LevelCommand::Stop { with_on_off: flag },
                    _ => return Err(unknown()),
                };
                skip_options(&mut r)?;
                ClusterCommand::Level(cmd)
            }
            COLOR_CONTROL => {
                let cmd = match id {
                    0x00 => ColorCommand::MoveToHue {
                        hue: Hue::new(r.u8().ok_or_else(&t)?)?,
                        direction: HueDirection::from_u8(r.u8().ok_or_else(&t)?)?,
                        transition: TransitionTime(r.u16_le().ok_or_else(&t)?),
                    },
                    0x03 => ColorCommand::MoveToSaturation {
                        saturation: Saturation::new(r.u8().ok_or_else(&t)?)?,
                        transition: TransitionTime(r.u16_le().ok_or_else(&t)?),
                    },
                    0x06 => ColorCommand::MoveToHueAndSaturation {
                        hue: Hue::new(r.u8().ok_or_else(&t)?)?,
                        saturation: Saturation::new(r.u8().ok_or_else(&t)?)?,
                        transition: TransitionTime(r.u16_le().ok_or_else(&t)?),
                    },
                    0x07 => ColorCommand::MoveToColor {
                        xy: ColorXy::new(r.u16_le().ok_or_else(&t)?, r.u16_le().ok_or_else(&t)?)?,
                        transition: TransitionTime(r.u16_le().ok_or_else(&t)?),
                    },
                    0x0A => ColorCommand::MoveToColorTemperature {
                        mireds: Mireds::new(r.u16_le().ok_or_else(&t)?)?,
                        transition: TransitionTime(r.u16_le().ok_or_else(&t)?),
                    },
                    _ => return Err(unknown()),
                };
                skip_options(&mut r)?;
                ClusterCommand::Color(cmd)
            }
            DOOR_LOCK => ClusterCommand::DoorLock(match id {
                0x00 => DoorLockCommand::Lock(read_pin(&mut r)?),
                0x01 => DoorLockCommand::Unlock(read_pin(&mut r)?),
                _ => return Err(unknown()),
            }),
            WINDOW_COVERING => ClusterCommand::WindowCovering(match id {
                0x00 => WindowCoveringCommand::UpOpen,
                0x01 => WindowCoveringCommand::DownClose,
                0x02 => WindowCoveringCommand::Stop,
                0x05 => {
                    WindowCoveringCommand::GoToLiftPercent(Percent::new(r.u8().ok_or_else(&t)?)?)
                }
                0x08 => {
                    WindowCoveringCommand::GoToTiltPercent(Percent::new(r.u8().ok_or_else(&t)?)?)
                }
                _ => return Err(unknown()),
            }),
            THERMOSTAT => match id {
                0x00 => ClusterCommand::Thermostat(ThermostatCommand::SetpointRaiseLower {
                    mode: match r.u8().ok_or_else(&t)? {
                        0 => SetpointMode::Heat,
                        1 => SetpointMode::Cool,
                        2 => SetpointMode::Both,
                        other => return Err(out_of_range("setpoint mode", other)),
                    },
                    amount: r.i8().ok_or_else(&t)?,
                }),
                _ => return Err(unknown()),
            },
            IAS_ZONE => match id {
                0x00 => ClusterCommand::IasZone(IasZoneCommand::EnrollResponse {
                    code: match r.u8().ok_or_else(&t)? {
                        0 => EnrollResponseCode::Success,
                        1 => EnrollResponseCode::NotSupported,
                        2 => EnrollResponseCode::NoEnrollPermit,
                        3 => EnrollResponseCode::TooManyZones,
                        other => return Err(out_of_range("enroll response code", other)),
                    },
                    zone_id: r.u8().ok_or_else(&t)?,
                }),
                _ => return Err(unknown()),
            },
            _ => return Err(unknown()),
        };
        finish(r, "cluster command")?;
        Ok(decoded)
    }
}

/// Which lock command a Door Lock response answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockOperation {
    /// Lock Door Response (`0x00`).
    Lock,
    /// Unlock Door Response (`0x01`).
    Unlock,
}

/// A cluster-specific server-to-client command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterNotification {
    /// Door Lock: the result of a lock or unlock command.
    LockResponse {
        /// Which command.
        operation: LockOperation,
        /// Result.
        status: ZclStatus,
    },
    /// IAS Zone `0x00` Zone Status Change Notification.
    ZoneStatusChange {
        /// The new status.
        status: ZoneStatus,
        /// Extended status (reserved, 0).
        extended: u8,
        /// The zone id.
        zone_id: u8,
        /// Delay in quarter seconds.
        delay: u16,
    },
    /// IAS Zone `0x01` Zone Enroll Request.
    ZoneEnrollRequest {
        /// The zone type.
        zone_type: ZoneType,
        /// Manufacturer code.
        manufacturer: u16,
    },
}

impl ClusterNotification {
    /// The cluster.
    pub fn cluster(&self) -> ClusterId {
        match self {
            ClusterNotification::LockResponse { .. } => DOOR_LOCK,
            ClusterNotification::ZoneStatusChange { .. }
            | ClusterNotification::ZoneEnrollRequest { .. } => IAS_ZONE,
        }
    }

    /// The command id.
    pub fn command_id(&self) -> CommandId {
        CommandId::new(match self {
            ClusterNotification::LockResponse {
                operation: LockOperation::Lock,
                ..
            } => 0x00,
            ClusterNotification::LockResponse {
                operation: LockOperation::Unlock,
                ..
            } => 0x01,
            ClusterNotification::ZoneStatusChange { .. } => 0x00,
            ClusterNotification::ZoneEnrollRequest { .. } => 0x01,
        })
    }

    /// The command payload.
    pub fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            ClusterNotification::LockResponse { status, .. } => out.push(status.0),
            ClusterNotification::ZoneStatusChange {
                status,
                extended,
                zone_id,
                delay,
            } => {
                put_u16_le(&mut out, status.0);
                out.push(*extended);
                out.push(*zone_id);
                put_u16_le(&mut out, *delay);
            }
            ClusterNotification::ZoneEnrollRequest {
                zone_type,
                manufacturer,
            } => {
                put_u16_le(&mut out, zone_type.to_u16());
                put_u16_le(&mut out, *manufacturer);
            }
        }
        out
    }

    /// The command as a server-to-client ZCL frame.
    pub fn to_frame(&self, tsn: u8) -> ZclFrame {
        ZclFrame {
            header: ZclHeader {
                frame_type: FrameType::ClusterSpecific,
                manufacturer_code: None,
                direction: ZclDirection::ServerToClient,
                disable_default_response: true,
                tsn,
                command: self.command_id(),
            },
            payload: self.encode_payload(),
        }
    }

    /// Decodes a server-to-client cluster-specific command.
    pub fn decode(
        cluster: ClusterId,
        command: CommandId,
        payload: &[u8],
    ) -> Result<ClusterNotification, ZclError> {
        let mut r = Reader::new(payload);
        let t = truncated("cluster notification");
        let decoded = match (cluster, command.get()) {
            (DOOR_LOCK, id @ (0x00 | 0x01)) => ClusterNotification::LockResponse {
                operation: if id == 0x00 {
                    LockOperation::Lock
                } else {
                    LockOperation::Unlock
                },
                status: ZclStatus(r.u8().ok_or_else(&t)?),
            },
            (IAS_ZONE, 0x00) => {
                let status = ZoneStatus(r.u16_le().ok_or_else(&t)?);
                let extended = r.u8().ok_or_else(&t)?;
                // Zone id and delay were added in ZCL revisions after the first; older
                // devices stop after the extended status.
                let zone_id = r.u8().unwrap_or(0xFF);
                let delay = r.u16_le().unwrap_or(0);
                ClusterNotification::ZoneStatusChange {
                    status,
                    extended,
                    zone_id,
                    delay,
                }
            }
            (IAS_ZONE, 0x01) => ClusterNotification::ZoneEnrollRequest {
                zone_type: ZoneType::from_u16(r.u16_le().ok_or_else(&t)?),
                manufacturer: r.u16_le().ok_or_else(&t)?,
            },
            _ => {
                return Err(ZclError::UnknownCommand {
                    cluster: cluster.get(),
                    command: command.get(),
                })
            }
        };
        finish(r, "cluster notification")?;
        Ok(decoded)
    }
}
