//! Two directions of the same HAP setting. The controller reads these values
//! from accessories and the bridge presents them to paired controllers.

use serde_json::{json, Value};
use wrath_adapter_sdk::traits::{
    DisplayUnits, FanCommand, Percent, SwitchCommand, ThermostatSetpointC, UnitFloat,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    On,
    Swing,
    Locked,
    Speed,
    ManualAuto,
    Direction,
    HumidifierMode,
    HeaterMode,
    DisplayUnits,
    Humidify,
    Dehumidify,
    Heat,
    Cool,
    Target,
    Input,
    RemoteKey,
    Volume,
    Mute,
    Playback,
}

const REMOTE_KEYS: &[(u8, &str)] = &[
    (0, "rewind"),
    (1, "fast_forward"),
    (2, "next_track"),
    (3, "previous_track"),
    (4, "arrow_up"),
    (5, "arrow_down"),
    (6, "arrow_left"),
    (7, "arrow_right"),
    (8, "select"),
    (9, "back"),
    (10, "exit"),
    (11, "play_pause"),
    (15, "information"),
];

pub const HAP_SETPOINT: wrath_adapter_sdk::traits::Bounds = wrath_adapter_sdk::traits::Bounds {
    min: 10.,
    max: ThermostatSetpointC::BOUNDS.max,
};

impl Setting {
    fn key(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Swing => "swing",
            Self::Locked => "locked",
            Self::Speed => "speed",
            Self::ManualAuto | Self::HumidifierMode | Self::HeaterMode => "mode",
            Self::Direction => "direction",
            Self::DisplayUnits => "display_units",
            Self::Humidify => "humidifier_threshold_percent",
            Self::Dehumidify => "dehumidifier_threshold_percent",
            Self::Heat => "heating_threshold_celsius",
            Self::Cool => "cooling_threshold_celsius",
            Self::Target => "target_celsius",
            Self::Input => "active_identifier",
            Self::RemoteKey => "remote_key",
            Self::Volume => "volume",
            Self::Mute => "muted",
            Self::Playback => "state",
        }
    }

    fn labels(self) -> &'static [&'static str] {
        match self {
            Self::ManualAuto => &["manual", "auto"],
            Self::Direction => &["clockwise", "counter_clockwise"],
            Self::HumidifierMode => &["humidifier", "dehumidifier", "auto"],
            Self::HeaterMode => &["auto", "heat", "cool"],
            Self::Playback => &["playing", "paused", "idle"],
            _ => &[],
        }
    }

    pub(super) fn max_code(self) -> u8 {
        self.labels().len().saturating_sub(1).max(1) as u8
    }

    /// A Wrath state value as a HAP characteristic.
    pub fn extract(self, payload: &Value) -> Option<Value> {
        let value = payload.get(self.key())?;
        Some(match self {
            Self::On | Self::Swing | Self::Locked => json!(u8::from(value.as_bool()?)),
            Self::Mute => json!(value.as_bool()?),
            Self::Volume => json!(UnitFloat::try_new(value.as_f64()?)?.to_percent_u8()),
            Self::Input => json!(u32::try_from(value.as_u64()?).ok()?),
            Self::RemoteKey => json!(REMOTE_KEYS.iter().find(|(_, label)| value == *label)?.0),
            Self::DisplayUnits => json!(match DisplayUnits::parse(value.as_str()?)? {
                DisplayUnits::Celsius => 0,
                DisplayUnits::Fahrenheit => 1,
            }),
            Self::Speed | Self::Humidify | Self::Dehumidify => {
                json!(Percent::try_new(value.as_f64()?)?)
            }
            Self::Heat | Self::Cool | Self::Target => json!(HAP_SETPOINT.clamp(value.as_f64()?)),
            Self::Playback if value == "off" => json!(2),
            Self::Direction if value == "counterclockwise" => json!(1),
            Self::ManualAuto
            | Self::HumidifierMode
            | Self::HeaterMode
            | Self::Direction
            | Self::Playback => json!(self.labels().iter().position(|label| value == *label)?),
        })
    }

    /// A request uses the state field except for media actions.
    pub fn encode(self, payload: &Value) -> Option<Value> {
        match self {
            Self::Playback => Some(json!(match payload.get("action")?.as_str()? {
                "play" => 0,
                "pause" => 1,
                "stop" => 2,
                _ => return None,
            })),
            Self::Mute => Some(json!(match payload.get("action")?.as_str()? {
                "mute" => true,
                "unmute" => false,
                _ => return None,
            })),
            Self::Volume if payload.get("action")?.as_str()? != "set_volume" => None,
            _ => self.extract(payload),
        }
    }

    /// A HAP reading as a canonical state field.
    pub fn state(self, value: &Value) -> Option<Value> {
        let flag = || match value {
            Value::Bool(b) => Some(*b),
            _ => match value.as_u64()? {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
        };
        let field = match self {
            Self::On => return Some(SwitchCommand { on: flag()? }.to_value()),
            Self::Swing | Self::Locked => json!(flag()?),
            Self::Mute => json!(value.as_bool()?),
            Self::Volume => json!(UnitFloat::from_percent(
                Percent::try_new(value.as_f64()?)?.as_f64()
            )),
            Self::Input => json!(u32::try_from(value.as_u64()?).ok()?),
            Self::RemoteKey => json!(REMOTE_KEYS.iter().find(|(code, _)| value == *code)?.1),
            Self::DisplayUnits => json!(if flag()? {
                DisplayUnits::Fahrenheit
            } else {
                DisplayUnits::Celsius
            }),
            Self::Speed => {
                return Some(FanCommand::SetSpeed(Percent::try_new(value.as_f64()?)?).to_value())
            }
            Self::Humidify | Self::Dehumidify => json!(Percent::try_new(value.as_f64()?)?),
            Self::Heat | Self::Cool | Self::Target => json!(ThermostatSetpointC::try_new(
                HAP_SETPOINT.clamp(value.as_f64()?)
            )?),
            Self::ManualAuto
            | Self::HumidifierMode
            | Self::HeaterMode
            | Self::Direction
            | Self::Playback => json!(self.labels().get(usize::try_from(value.as_u64()?).ok()?)?),
        };
        Some(json!({(self.key()): field}))
    }

    /// A HAP write as a canonical request.
    pub fn request(self, value: &Value) -> Option<Value> {
        match self {
            Self::Playback => Some(json!({"action": match value.as_u64()? {
                0 => "play", 1 => "pause", 2 => "stop", _ => return None,
            }})),
            Self::Mute => Some(json!({"action": if value.as_bool()? { "mute" } else { "unmute" }})),
            Self::Volume => {
                let mut request = self.state(value)?;
                request["action"] = json!("set_volume");
                Some(request)
            }
            _ => self.state(value),
        }
    }
}
