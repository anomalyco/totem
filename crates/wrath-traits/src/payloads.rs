//! Typed commands for the portable trait wire format.
use crate::{
    thermostat_fields as field, FieldSpec, HueDegrees, Kelvin, Mireds, Percent,
    ThermostatSetpointC, UnitFloat,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// The simple payloads already have the same shape as their serde representation.
macro_rules! value_codec {
    ($($ty:ty),+ $(,)?) => {$(
        impl $ty {
            pub fn to_value(self) -> Value {
                json!(self)
            }

            pub fn from_value(value: &Value) -> Option<Self> {
                Self::deserialize(value).ok()
            }
        }
    )+};
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchCommand {
    pub on: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchState {
    pub on: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BrightnessCommand {
    pub level: UnitFloat,
}

impl BrightnessCommand {
    pub fn from_percent(percent: f64) -> Self {
        Self {
            level: UnitFloat::from_percent(percent),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColorTempCommand(Kelvin);

impl From<Kelvin> for ColorTempCommand {
    fn from(value: Kelvin) -> Self {
        Self(value)
    }
}

impl From<Mireds> for ColorTempCommand {
    fn from(value: Mireds) -> Self {
        Self(Kelvin::from_mireds(value))
    }
}

impl ColorTempCommand {
    pub fn to_value(self) -> Value {
        json!({"kelvin": self.0, "mireds": self.0.to_mireds()})
    }

    pub fn from_value(value: &Value) -> Option<Self> {
        match (value.get("kelvin"), value.get("mireds")) {
            (Some(k), m) => {
                let kelvin = Kelvin::deserialize(k).ok()?;
                if let Some(m) = m {
                    if Mireds::deserialize(m).ok()?.as_u16() != kelvin.to_mireds().as_u16() {
                        return None;
                    }
                }
                Some(kelvin.into())
            }
            (None, Some(m)) => Some(Mireds::deserialize(m).ok()?.into()),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ColorCommand {
    Hue(HueDegrees),
    Saturation(UnitFloat),
    Hs {
        hue: HueDegrees,
        saturation: UnitFloat,
    },
}

impl ColorCommand {
    pub fn to_value(self) -> Value {
        match self {
            Self::Hue(hue) => json!({"hue": hue}),
            Self::Saturation(saturation) => json!({"saturation": saturation}),
            Self::Hs { hue, saturation } => json!({"hue": hue, "saturation": saturation}),
        }
    }

    pub fn from_value(value: &Value) -> Option<Self> {
        let hue = value
            .get("hue")
            .map(HueDegrees::deserialize)
            .transpose()
            .ok()?;
        let saturation = value
            .get("saturation")
            .map(UnitFloat::deserialize)
            .transpose()
            .ok()?;
        match (hue, saturation) {
            (Some(hue), Some(saturation)) => Some(Self::Hs { hue, saturation }),
            (Some(hue), None) => Some(Self::Hue(hue)),
            (None, Some(saturation)) => Some(Self::Saturation(saturation)),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermostatMode {
    Off,
    Heat,
    Cool,
    #[serde(alias = "heat_cool", alias = "heatcool", alias = "heat-cool")]
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HvacAction {
    Off,
    Idle,
    #[serde(alias = "heat")]
    Heating,
    #[serde(alias = "cool")]
    Cooling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayUnits {
    Celsius,
    Fahrenheit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetpointError {
    NotNumber,
    OutOfRange,
    Conflict,
}

impl ThermostatSetpointC {
    /// Compare all supplied spellings before any device-specific rounding.
    /// Missing and null fields do not request a change.
    pub fn read(value: &Value, spec: FieldSpec) -> Result<Option<Self>, SetpointError> {
        let mut result = None;
        for key in std::iter::once(spec.canonical).chain(spec.aliases.iter().copied()) {
            let Some(raw) = value.get(key).filter(|v| !v.is_null()) else {
                continue;
            };
            let number = raw.as_f64().ok_or(SetpointError::NotNumber)?;
            let point = Self::try_new(number).ok_or(SetpointError::OutOfRange)?;
            if result.is_some_and(|other| other != point) {
                return Err(SetpointError::Conflict);
            }
            result = Some(point);
        }
        Ok(result)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThermostatCommand {
    SetMode(ThermostatMode),
    SetTarget(ThermostatSetpointC),
    SetHeat(ThermostatSetpointC),
    SetCool(ThermostatSetpointC),
    SetRange {
        heat: ThermostatSetpointC,
        cool: ThermostatSetpointC,
    },
    SetEco(bool),
    SetFanTimerSeconds(u32),
    SetDisplayUnits(DisplayUnits),
}

impl ThermostatCommand {
    pub fn to_value(self) -> Value {
        match self {
            Self::SetMode(mode) => json!({(field::MODE): mode}),
            Self::SetTarget(target) => json!({(field::TARGET_C): target}),
            Self::SetHeat(heat) => json!({(field::HEAT_SETPOINT_C): heat}),
            Self::SetCool(cool) => json!({(field::COOL_SETPOINT_C): cool}),
            Self::SetRange { heat, cool } => json!({
                (field::HEAT_SETPOINT_C): heat, (field::COOL_SETPOINT_C): cool,
            }),
            Self::SetEco(eco) => json!({(field::ECO): eco}),
            Self::SetFanTimerSeconds(seconds) => json!({(field::FAN_TIMER_SECONDS): seconds}),
            Self::SetDisplayUnits(units) => json!({(field::DISPLAY_UNITS): units}),
        }
    }

    /// Parse one command. Compound requests must be handled as a batch so
    /// that, for example, a mode change cannot silently discard a setpoint.
    pub fn from_value(value: &Value) -> Option<Self> {
        let target = ThermostatSetpointC::read(value, field::TARGET).ok()?;
        let heat = ThermostatSetpointC::read(value, field::HEAT).ok()?;
        let cool = ThermostatSetpointC::read(value, field::COOL).ok()?;
        let mut command = match (target, heat, cool) {
            (Some(t), None, None) => Some(Self::SetTarget(t)),
            (None, Some(h), None) => Some(Self::SetHeat(h)),
            (None, None, Some(c)) => Some(Self::SetCool(c)),
            (None, Some(heat), Some(cool)) => Some(Self::SetRange { heat, cool }),
            (None, None, None) => None,
            _ => return None,
        };
        for (key, raw) in value.as_object()? {
            let next = match key.as_str() {
                field::MODE | field::TARGET_MODE => {
                    Self::SetMode(ThermostatMode::parse(raw.as_str()?)?)
                }
                field::ECO => Self::SetEco(raw.as_bool()?),
                field::FAN_TIMER_SECONDS | field::FAN_TIMER_ALIAS => {
                    Self::SetFanTimerSeconds(raw.as_u64()?.try_into().ok()?)
                }
                field::DISPLAY_UNITS => Self::SetDisplayUnits(DisplayUnits::parse(raw.as_str()?)?),
                _ => continue,
            };
            if command.is_some_and(|old| old != next) {
                return None;
            }
            command = Some(next);
        }
        command
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverState {
    Open,
    Closed,
    Opening,
    Closing,
    Stopped,
    OpenTimeout,
    ClosedTimeout,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverAction {
    Open,
    Close,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum CoverCommand {
    #[serde(rename = "action")]
    Action(CoverAction),
    #[serde(rename = "position", alias = "target_position")]
    SetPosition(UnitFloat),
}

impl CoverCommand {
    /// A blind distinguishes its requested position from measured position.
    pub fn to_blind_value(self) -> Value {
        match self {
            Self::SetPosition(position) => json!({"target_position": position}),
            Self::Action(_) => self.to_value(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockState {
    Locked,
    Unlocked,
    Jammed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockCommand {
    pub locked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValveType {
    Generic,
    Irrigation,
    ShowerHead,
    WaterFaucet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValveCommand {
    #[serde(rename = "active", alias = "on")]
    SetActive(bool),
    #[serde(rename = "set_duration_secs", alias = "set_duration")]
    SetDurationSecs(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum FanCommand {
    #[serde(rename = "on")]
    SetOn(bool),
    /// `fan@1` uses percent, including fractional percentage points.
    #[serde(rename = "speed")]
    SetSpeed(Percent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTarget {
    ArmedHome,
    ArmedAway,
    ArmedNight,
    Disarmed,
}

impl SecurityTarget {
    pub fn to_value(self) -> Value {
        json!({"target_state": self})
    }

    pub fn from_value(value: &Value) -> Option<Self> {
        Self::deserialize(value.get("target_state")?).ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityState {
    #[serde(
        alias = "armed home",
        alias = "stay",
        alias = "stay_arm",
        alias = "stay_armed"
    )]
    ArmedHome,
    #[serde(
        alias = "armed away",
        alias = "away",
        alias = "away_arm",
        alias = "away_armed"
    )]
    ArmedAway,
    #[serde(
        alias = "armed night",
        alias = "night",
        alias = "night_arm",
        alias = "night_armed"
    )]
    ArmedNight,
    #[serde(alias = "off")]
    Disarmed,
    #[serde(rename = "triggered", alias = "alarm", alias = "alarm_triggered")]
    Alarm,
}

macro_rules! string_parser {
    ($($ty:ty),+ $(,)?) => {$(
        impl $ty {
            pub fn parse(raw: &str) -> Option<Self> {
                let lower = raw.trim().to_ascii_lowercase();
                Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&lower)).ok()
            }
        }
    )+};
}

string_parser!(
    ThermostatMode,
    HvacAction,
    DisplayUnits,
    CoverState,
    CoverAction,
    LockState,
    ValveType,
    SecurityState
);
value_codec!(
    SwitchCommand,
    SwitchState,
    BrightnessCommand,
    CoverCommand,
    LockCommand,
    ValveCommand,
    FanCommand
);
