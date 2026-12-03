//! Pure data-point to Totem mapping: which device number becomes which schema, and how.
//!
//! Tuya numbers its data points per product, so there is no universal table — a mapping is
//! configuration, and this module is the pure function that validates and applies one. Every
//! binding names four things:
//!
//! | Field | Meaning |
//! | --- | --- |
//! | `dp` | the device's data-point number |
//! | `surface` | the Totem schema it feeds (`switch@1`, `outlet@1`, `brightness@1`, `color@1`, `color_temp@1`, `blind@1`, `fan@1`, `power@1`) |
//! | `field` | which member of that schema's payload it carries |
//! | `channel` | which thing it belongs to, so one multi-gang device becomes several things |
//!
//! plus a [`DpScale`] that says how a raw number becomes a normalized value, and an `invert` flag
//! for devices that report a blind's position the other way round.
//!
//! # Safety
//!
//! No device-supplied string ever becomes a thing key. A channel's key is the literal segment
//! `channel` plus a canonical decimal index bounded by [`MAX_CHANNEL_INDEX`], and an energy reading
//! is its own thing at `channel/<n>/power`. A hostile status document can therefore neither escape
//! the adapter's owned prefix nor redirect a command.
//!
//! # Values are validated, never clamped
//!
//! A reading outside its scale is dropped rather than published, and a command outside a schema's
//! documented range is refused rather than quietly reinterpreted. `brightness@1` normalizes to
//! `0.0..=1.0`, `color@1` carries hue in degrees and saturation in percent, `color_temp@1` carries
//! kelvin, `blind@1` normalizes position and tilt to `0.0..=1.0`, `fan@1` carries `on` plus a
//! speed in percent, and `power@1` carries watts.
//!
//! # Sources
//!
//! - The data-point document shape and the gateway nesting:
//!   <https://github.com/jasonacox/tinytuya/blob/master/PROTOCOL.md>
//! - The colour data point is widely reported as a `rrggbb` hex string; this adapter converts it
//!   to and from hue and saturation with the standard HSV relation, which is a pure function.

use std::fmt;

use serde::{Deserialize, Serialize};
use totem_adapter_sdk::pure::{AlgebraError, ThingKey};

use crate::dps::{DpValue, MAX_DP_ID};

/// Largest channel index a mapping may name.
pub const MAX_CHANNEL_INDEX: u32 = 31;

/// Lowest colour temperature this adapter publishes, in kelvin.
pub const MIN_KELVIN: u32 = 1_000;

/// Highest colour temperature this adapter publishes, in kelvin.
pub const MAX_KELVIN: u32 = 20_000;

/// Largest power reading this adapter publishes, in watts.
pub const MAX_WATTS: f64 = 100_000.0;

/// First path segment of every thing key this adapter owns.
pub const CHANNEL_SEGMENT: &str = "channel";

/// Last path segment of an energy-reading thing.
pub const POWER_SEGMENT: &str = "power";

/// A Totem schema this adapter can project a data point onto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotemSurface {
    /// `switch@1`: `{"on": <bool>}`.
    Switch,
    /// `outlet@1`: `{"on": <bool>, "in_use"?: <bool>}`.
    Outlet,
    /// `brightness@1`: `{"level": 0.0..=1.0}`.
    Brightness,
    /// `color@1`: `{"hue": 0..=360, "saturation": 0..=100}`.
    Color,
    /// `color_temp@1`: `{"kelvin": 1000..=20000}`.
    ColorTemp,
    /// `blind@1`: `{"position": 0.0..=1.0, "tilt"?: 0.0..=1.0}` — safety-critical.
    Blind,
    /// `fan@1`: `{"on": <bool>, "speed"?: 0..=100}`.
    Fan,
    /// `power@1`: `{"watts": <number>, "volts"?, "amps"?}` — read-only.
    Power,
}

impl TotemSurface {
    /// Every surface, in a stable order.
    pub const ALL: [TotemSurface; 8] = [
        TotemSurface::Switch,
        TotemSurface::Outlet,
        TotemSurface::Brightness,
        TotemSurface::Color,
        TotemSurface::ColorTemp,
        TotemSurface::Blind,
        TotemSurface::Fan,
        TotemSurface::Power,
    ];

    /// The versioned schema tag this surface projects onto.
    #[must_use]
    pub fn schema_tag(self) -> &'static str {
        match self {
            Self::Switch => "switch@1",
            Self::Outlet => "outlet@1",
            Self::Brightness => "brightness@1",
            Self::Color => "color@1",
            Self::ColorTemp => "color_temp@1",
            Self::Blind => "blind@1",
            Self::Fan => "fan@1",
            Self::Power => "power@1",
        }
    }

    /// Stable lowercase name, used in configuration and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Switch => "switch",
            Self::Outlet => "outlet",
            Self::Brightness => "brightness",
            Self::Color => "color",
            Self::ColorTemp => "color_temp",
            Self::Blind => "blind",
            Self::Fan => "fan",
            Self::Power => "power",
        }
    }

    /// Parses a schema tag back into the surface it names.
    #[must_use]
    pub fn from_schema_tag(tag: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|surface| surface.schema_tag() == tag)
    }

    /// Whether this surface actuates a physical barrier and must stay safety-critical.
    #[must_use]
    pub fn is_critical(self) -> bool {
        matches!(self, Self::Blind)
    }

    /// Whether a Request may actuate this surface.
    #[must_use]
    pub fn is_commandable(self) -> bool {
        !matches!(self, Self::Power)
    }

    /// Whether this surface is its own thing rather than a schema on the channel thing.
    #[must_use]
    pub fn owns_its_own_thing(self) -> bool {
        matches!(self, Self::Power)
    }
}

impl fmt::Display for TotemSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which member of a surface's payload one data point carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpField {
    /// `on` — a relay or a fan's run state.
    On,
    /// `in_use` — load detection on an outlet.
    InUse,
    /// `level` — brightness in percent before normalization.
    Level,
    /// `hue` and `saturation` together, from one `rrggbb` data point.
    Color,
    /// `kelvin` — colour temperature.
    Kelvin,
    /// `position` — a blind's travel in percent before normalization.
    Position,
    /// `tilt` — a blind's slat angle in percent before normalization.
    Tilt,
    /// `speed` — a fan's rotation speed in percent.
    Speed,
    /// `watts` — instantaneous active power.
    Watts,
    /// `volts` — RMS voltage.
    Volts,
    /// `amps` — RMS current.
    Amps,
}

impl DpField {
    /// Stable lowercase name, used in configuration and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::InUse => "in_use",
            Self::Level => "level",
            Self::Color => "color",
            Self::Kelvin => "kelvin",
            Self::Position => "position",
            Self::Tilt => "tilt",
            Self::Speed => "speed",
            Self::Watts => "watts",
            Self::Volts => "volts",
            Self::Amps => "amps",
        }
    }

    /// Every field a surface's payload can carry.
    #[must_use]
    pub fn allowed_for(surface: TotemSurface) -> &'static [DpField] {
        match surface {
            TotemSurface::Switch => &[DpField::On],
            TotemSurface::Outlet => &[DpField::On, DpField::InUse],
            TotemSurface::Brightness => &[DpField::Level],
            TotemSurface::Color => &[DpField::Color],
            TotemSurface::ColorTemp => &[DpField::Kelvin],
            TotemSurface::Blind => &[DpField::Position, DpField::Tilt],
            TotemSurface::Fan => &[DpField::On, DpField::Speed],
            TotemSurface::Power => &[DpField::Watts, DpField::Volts, DpField::Amps],
        }
    }

    /// The field a binding means when configuration does not name one.
    #[must_use]
    pub fn default_for(surface: TotemSurface) -> Self {
        Self::allowed_for(surface)[0]
    }
}

impl fmt::Display for DpField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a raw data-point value becomes a normalized one.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DpScale {
    /// A boolean, or an integer that is not zero.
    Bool,
    /// An integer range mapped linearly onto `0..=100` percent.
    Percent {
        /// The device value that means zero percent.
        min: i64,
        /// The device value that means one hundred percent.
        max: i64,
    },
    /// An integer that is already kelvin.
    Kelvin,
    /// An integer range mapped linearly onto a kelvin range.
    KelvinRange {
        /// The device value that means `min_kelvin`.
        dp_min: i64,
        /// The device value that means `max_kelvin`.
        dp_max: i64,
        /// The kelvin value at `dp_min`.
        min_kelvin: u32,
        /// The kelvin value at `dp_max`.
        max_kelvin: u32,
    },
    /// An integer divided by `divisor` to give watts, volts or amps.
    Scaled {
        /// The divisor applied to the raw integer.
        divisor: f64,
    },
    /// An `rrggbb` hex string carrying hue and saturation.
    HexColor,
}

impl DpScale {
    /// The scale a binding means when configuration does not name one.
    #[must_use]
    pub fn default_for(surface: TotemSurface, field: DpField) -> Self {
        match (surface, field) {
            (_, DpField::On | DpField::InUse) => Self::Bool,
            (_, DpField::Color) => Self::HexColor,
            (_, DpField::Kelvin) => Self::Kelvin,
            (_, DpField::Watts | DpField::Volts | DpField::Amps) => Self::Scaled { divisor: 1.0 },
            _ => Self::Percent { min: 0, max: 100 },
        }
    }

    fn validate(&self) -> Result<(), String> {
        match self {
            Self::Bool | Self::Kelvin | Self::HexColor => Ok(()),
            Self::Percent { min, max } => {
                if min >= max {
                    return Err(format!("percent scale needs min < max, got {min}..={max}"));
                }
                Ok(())
            }
            Self::KelvinRange {
                dp_min,
                dp_max,
                min_kelvin,
                max_kelvin,
            } => {
                if dp_min >= dp_max {
                    return Err(format!(
                        "kelvin scale needs dp_min < dp_max, got {dp_min}..={dp_max}"
                    ));
                }
                if min_kelvin >= max_kelvin {
                    return Err(format!(
                        "kelvin scale needs min_kelvin < max_kelvin, got {min_kelvin}..={max_kelvin}"
                    ));
                }
                if *min_kelvin < MIN_KELVIN || *max_kelvin > MAX_KELVIN {
                    return Err(format!(
                        "kelvin scale must stay within {MIN_KELVIN}..={MAX_KELVIN}"
                    ));
                }
                Ok(())
            }
            Self::Scaled { divisor } => {
                if !divisor.is_finite() || *divisor <= 0.0 {
                    return Err("scaled divisor must be a positive finite number".to_string());
                }
                Ok(())
            }
        }
    }
}

/// One configured binding, before its defaults are resolved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DpBinding {
    /// The device's data-point number.
    pub dp: u16,
    /// The Totem surface it feeds.
    pub surface: TotemSurface,
    /// Which member of that surface's payload it carries; defaults per surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<DpField>,
    /// Which thing it belongs to.
    #[serde(default)]
    pub channel: u32,
    /// How the raw value is normalized; defaults per surface and field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<DpScale>,
    /// Whether the normalized percentage is reversed, as some blinds report it.
    #[serde(default)]
    pub invert: bool,
}

/// One validated binding with its defaults resolved.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedBinding {
    /// The device's data-point number.
    pub dp: u16,
    /// The Totem surface it feeds.
    pub surface: TotemSurface,
    /// Which member of that surface's payload it carries.
    pub field: DpField,
    /// Which thing it belongs to.
    pub channel: u32,
    /// How the raw value is normalized.
    pub scale: DpScale,
    /// Whether the normalized percentage is reversed.
    pub invert: bool,
}

/// Everything that can go wrong validating a mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapError {
    /// The mapping named no bindings at all.
    NoBindings,
    /// A data-point identifier was outside `1..=`[`MAX_DP_ID`].
    DpOutOfRange {
        /// The rejected identifier.
        dp: u32,
    },
    /// A channel index exceeded [`MAX_CHANNEL_INDEX`].
    ChannelOutOfRange {
        /// The rejected index.
        channel: u32,
    },
    /// A field does not belong to the surface it was bound to.
    FieldNotAllowed {
        /// The surface, by name.
        surface: &'static str,
        /// The field, by name.
        field: &'static str,
    },
    /// The same data point was bound twice, which would make a command ambiguous.
    DuplicateDp {
        /// The repeated identifier.
        dp: u16,
    },
    /// A scale was impossible.
    BadScale {
        /// The binding's data point.
        dp: u16,
        /// Why the scale was refused.
        reason: String,
    },
    /// The mapping document was not valid JSON for this shape.
    Malformed {
        /// A sanitized description of the parse failure.
        message: String,
    },
    /// A channel key could not be built.
    InvalidKey {
        /// The rejected key.
        key: String,
        /// Why it was rejected.
        reason: String,
    },
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBindings => f.write_str("a mapping must declare at least one binding"),
            Self::DpOutOfRange { dp } => {
                write!(f, "data point {dp} is outside 1..={MAX_DP_ID}")
            }
            Self::ChannelOutOfRange { channel } => {
                write!(f, "channel {channel} exceeds {MAX_CHANNEL_INDEX}")
            }
            Self::FieldNotAllowed { surface, field } => {
                write!(f, "surface {surface} has no field {field}")
            }
            Self::DuplicateDp { dp } => {
                write!(f, "data point {dp} is bound more than once")
            }
            Self::BadScale { dp, reason } => write!(f, "data point {dp} has a bad scale: {reason}"),
            Self::Malformed { message } => write!(f, "mapping is not valid JSON: {message}"),
            Self::InvalidKey { key, reason } => write!(f, "invalid thing key {key:?}: {reason}"),
        }
    }
}

impl std::error::Error for MapError {}

impl From<AlgebraError> for MapError {
    fn from(err: AlgebraError) -> Self {
        Self::InvalidKey {
            key: err.to_string(),
            reason: "the key did not validate".to_string(),
        }
    }
}

/// Builds the key of a channel thing.
///
/// # Errors
///
/// [`MapError::ChannelOutOfRange`] when the index exceeds [`MAX_CHANNEL_INDEX`].
pub fn channel_key(channel: u32) -> Result<ThingKey, MapError> {
    if channel > MAX_CHANNEL_INDEX {
        return Err(MapError::ChannelOutOfRange { channel });
    }
    ThingKey::new(format!("{CHANNEL_SEGMENT}/{channel}")).map_err(MapError::from)
}

/// Builds the key of a channel's energy-reading thing.
///
/// # Errors
///
/// [`MapError::ChannelOutOfRange`] when the index exceeds [`MAX_CHANNEL_INDEX`].
pub fn power_key(channel: u32) -> Result<ThingKey, MapError> {
    if channel > MAX_CHANNEL_INDEX {
        return Err(MapError::ChannelOutOfRange { channel });
    }
    ThingKey::new(format!("{CHANNEL_SEGMENT}/{channel}/{POWER_SEGMENT}")).map_err(MapError::from)
}

/// Parses a canonical decimal channel index: digits only, no leading zeros, in range.
fn parse_channel_index(raw: &str) -> Option<u32> {
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return None;
    }
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>()
        .ok()
        .filter(|index| *index <= MAX_CHANNEL_INDEX)
}

/// Parses a channel key back into its index.
///
/// # Errors
///
/// [`MapError::InvalidKey`] for anything that is not exactly `channel/<canonical index>`.
pub fn parse_channel_key(key: &ThingKey) -> Result<u32, MapError> {
    let segments = key.segments();
    if segments.len() != 2 || segments[0] != CHANNEL_SEGMENT {
        return Err(MapError::InvalidKey {
            key: key.as_str().to_string(),
            reason: "a channel key is exactly 'channel/<index>'".to_string(),
        });
    }
    parse_channel_index(segments[1]).ok_or_else(|| MapError::InvalidKey {
        key: key.as_str().to_string(),
        reason: "the channel index is not canonical".to_string(),
    })
}

/// Parses an energy-reading key back into the channel it belongs to.
///
/// # Errors
///
/// [`MapError::InvalidKey`] for anything that is not exactly `channel/<index>/power`.
pub fn parse_power_key(key: &ThingKey) -> Result<u32, MapError> {
    let segments = key.segments();
    if segments.len() != 3 || segments[0] != CHANNEL_SEGMENT || segments[2] != POWER_SEGMENT {
        return Err(MapError::InvalidKey {
            key: key.as_str().to_string(),
            reason: "an energy key is exactly 'channel/<index>/power'".to_string(),
        });
    }
    parse_channel_index(segments[1]).ok_or_else(|| MapError::InvalidKey {
        key: key.as_str().to_string(),
        reason: "the channel index is not canonical".to_string(),
    })
}

/// Converts an `rrggbb` string into a hue in degrees and a saturation in percent.
///
/// Returns `None` for anything that is not exactly six hexadecimal digits, optionally prefixed
/// with `#`.
#[must_use]
pub fn hex_to_hue_saturation(raw: &str) -> Option<(u16, u8)> {
    let text = raw.trim();
    let text = text.strip_prefix('#').unwrap_or(text);
    if text.len() != 6 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let channel = |index: usize| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok();
    let red = f64::from(channel(0)?);
    let green = f64::from(channel(1)?);
    let blue = f64::from(channel(2)?);

    let max = red.max(green).max(blue);
    let min = red.min(green).min(blue);
    let delta = max - min;
    if delta == 0.0 {
        return Some((0, 0));
    }

    let hue = if max == red {
        60.0 * (((green - blue) / delta) % 6.0)
    } else if max == green {
        60.0 * (((blue - red) / delta) + 2.0)
    } else {
        60.0 * (((red - green) / delta) + 4.0)
    };
    let hue = if hue < 0.0 { hue + 360.0 } else { hue };
    let saturation = (delta / max) * 100.0;
    Some((hue.round() as u16, saturation.round() as u8))
}

/// Converts a hue in degrees and a saturation in percent into an `rrggbb` string at full value.
#[must_use]
pub fn hue_saturation_to_hex(hue: u16, saturation: u8) -> String {
    let hue = f64::from(hue % 360);
    let saturation = f64::from(saturation.min(100)) / 100.0;
    let value = 1.0;

    let chroma = value * saturation;
    let sector = hue / 60.0;
    let x = chroma * (1.0 - ((sector % 2.0) - 1.0).abs());
    let (red, green, blue) = match sector as u8 {
        0 => (chroma, x, 0.0),
        1 => (x, chroma, 0.0),
        2 => (0.0, chroma, x),
        3 => (0.0, x, chroma),
        4 => (x, 0.0, chroma),
        _ => (chroma, 0.0, x),
    };
    let offset = value - chroma;
    let byte = |component: f64| ((component + offset) * 255.0).round().clamp(0.0, 255.0) as u8;
    format!("{:02x}{:02x}{:02x}", byte(red), byte(green), byte(blue))
}

impl ResolvedBinding {
    /// Reads this binding's data point as a boolean.
    #[must_use]
    pub fn read_bool(&self, value: &DpValue) -> Option<bool> {
        let flag = value.as_bool()?;
        Some(if self.invert { !flag } else { flag })
    }

    /// Reads this binding's data point as a percentage in `0..=100`.
    ///
    /// A value outside the configured range is dropped rather than clamped.
    #[must_use]
    pub fn read_percent(&self, value: &DpValue) -> Option<u8> {
        let raw = value.as_int()?;
        let DpScale::Percent { min, max } = self.scale else {
            return None;
        };
        if raw < min || raw > max {
            return None;
        }
        let span = (max - min) as f64;
        let mut percent = (((raw - min) as f64) / span * 100.0).round() as u8;
        if self.invert {
            percent = 100u8.saturating_sub(percent);
        }
        Some(percent.min(100))
    }

    /// Reads this binding's data point as kelvin.
    #[must_use]
    pub fn read_kelvin(&self, value: &DpValue) -> Option<u32> {
        let raw = value.as_int()?;
        match self.scale {
            DpScale::Kelvin => u32::try_from(raw)
                .ok()
                .filter(|kelvin| (MIN_KELVIN..=MAX_KELVIN).contains(kelvin)),
            DpScale::KelvinRange {
                dp_min,
                dp_max,
                min_kelvin,
                max_kelvin,
            } => {
                if raw < dp_min || raw > dp_max {
                    return None;
                }
                let ratio = (raw - dp_min) as f64 / (dp_max - dp_min) as f64;
                let kelvin = f64::from(min_kelvin) + ratio * f64::from(max_kelvin - min_kelvin);
                let kelvin = kelvin.round() as u32;
                (MIN_KELVIN..=MAX_KELVIN)
                    .contains(&kelvin)
                    .then_some(kelvin)
            }
            _ => None,
        }
    }

    /// Reads this binding's data point as a hue and saturation pair.
    #[must_use]
    pub fn read_color(&self, value: &DpValue) -> Option<(u16, u8)> {
        if !matches!(self.scale, DpScale::HexColor) {
            return None;
        }
        hex_to_hue_saturation(value.as_text()?)
    }

    /// Reads this binding's data point as watts, volts or amps.
    #[must_use]
    pub fn read_scaled(&self, value: &DpValue) -> Option<f64> {
        let raw = value.as_int()?;
        let DpScale::Scaled { divisor } = self.scale else {
            return None;
        };
        let scaled = raw as f64 / divisor;
        if !scaled.is_finite() || !(0.0..=MAX_WATTS).contains(&scaled) {
            return None;
        }
        Some((scaled * 1_000.0).round() / 1_000.0)
    }

    /// Writes a boolean to this binding's data point.
    #[must_use]
    pub fn write_bool(&self, flag: bool) -> DpValue {
        DpValue::Bool(if self.invert { !flag } else { flag })
    }

    /// Writes a percentage in `0..=100` to this binding's data point.
    ///
    /// Returns `None` when the binding has no percentage scale.
    #[must_use]
    pub fn write_percent(&self, percent: u8) -> Option<DpValue> {
        let DpScale::Percent { min, max } = self.scale else {
            return None;
        };
        let percent = percent.min(100);
        let percent = if self.invert {
            100u8.saturating_sub(percent)
        } else {
            percent
        };
        let span = (max - min) as f64;
        let raw = min + (f64::from(percent) / 100.0 * span).round() as i64;
        Some(DpValue::Int(raw.clamp(min, max)))
    }

    /// Writes kelvin to this binding's data point.
    ///
    /// Returns `None` when the value is outside the binding's range.
    #[must_use]
    pub fn write_kelvin(&self, kelvin: u32) -> Option<DpValue> {
        match self.scale {
            DpScale::Kelvin => (MIN_KELVIN..=MAX_KELVIN)
                .contains(&kelvin)
                .then(|| DpValue::Int(i64::from(kelvin))),
            DpScale::KelvinRange {
                dp_min,
                dp_max,
                min_kelvin,
                max_kelvin,
            } => {
                if kelvin < min_kelvin || kelvin > max_kelvin {
                    return None;
                }
                let ratio = f64::from(kelvin - min_kelvin) / f64::from(max_kelvin - min_kelvin);
                let raw = dp_min + (ratio * (dp_max - dp_min) as f64).round() as i64;
                Some(DpValue::Int(raw.clamp(dp_min, dp_max)))
            }
            _ => None,
        }
    }

    /// Writes a hue and saturation pair to this binding's data point.
    ///
    /// Returns `None` when the binding is not a hex-colour binding.
    #[must_use]
    pub fn write_color(&self, hue: u16, saturation: u8) -> Option<DpValue> {
        if !matches!(self.scale, DpScale::HexColor) {
            return None;
        }
        Some(DpValue::Text(hue_saturation_to_hex(hue, saturation)))
    }
}

/// A validated data-point mapping.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DpMap {
    bindings: Vec<ResolvedBinding>,
}

impl DpMap {
    /// Validates a set of bindings and resolves their defaults.
    ///
    /// # Errors
    ///
    /// [`MapError::NoBindings`], [`MapError::DpOutOfRange`], [`MapError::ChannelOutOfRange`],
    /// [`MapError::FieldNotAllowed`], [`MapError::DuplicateDp`] and [`MapError::BadScale`].
    pub fn new(bindings: Vec<DpBinding>) -> Result<Self, MapError> {
        if bindings.is_empty() {
            return Err(MapError::NoBindings);
        }

        let mut resolved: Vec<ResolvedBinding> = Vec::with_capacity(bindings.len());
        for binding in bindings {
            if binding.dp == 0 || binding.dp > MAX_DP_ID {
                return Err(MapError::DpOutOfRange {
                    dp: u32::from(binding.dp),
                });
            }
            if binding.channel > MAX_CHANNEL_INDEX {
                return Err(MapError::ChannelOutOfRange {
                    channel: binding.channel,
                });
            }
            if resolved.iter().any(|other| other.dp == binding.dp) {
                return Err(MapError::DuplicateDp { dp: binding.dp });
            }

            let field = binding
                .field
                .unwrap_or_else(|| DpField::default_for(binding.surface));
            if !DpField::allowed_for(binding.surface).contains(&field) {
                return Err(MapError::FieldNotAllowed {
                    surface: binding.surface.as_str(),
                    field: field.as_str(),
                });
            }
            let scale = binding
                .scale
                .unwrap_or_else(|| DpScale::default_for(binding.surface, field));
            scale.validate().map_err(|reason| MapError::BadScale {
                dp: binding.dp,
                reason,
            })?;

            resolved.push(ResolvedBinding {
                dp: binding.dp,
                surface: binding.surface,
                field,
                channel: binding.channel,
                scale,
                invert: binding.invert,
            });
        }

        resolved.sort_by_key(|binding| (binding.channel, binding.surface, binding.field));
        Ok(Self { bindings: resolved })
    }

    /// Parses a mapping from its JSON form: `{"bindings": [ ... ]}`.
    ///
    /// # Errors
    ///
    /// [`MapError::Malformed`] for a document that is not a mapping, plus everything
    /// [`DpMap::new`] reports.
    pub fn from_json(raw: &str) -> Result<Self, MapError> {
        #[derive(Deserialize)]
        struct Document {
            bindings: Vec<DpBinding>,
        }
        let document: Document = serde_json::from_str(raw).map_err(|err| MapError::Malformed {
            message: crate::dps::sanitize_text(&err.to_string()),
        })?;
        Self::new(document.bindings)
    }

    /// The mapping's JSON form, so a host can persist or inspect it.
    #[must_use]
    pub fn to_json(&self) -> String {
        let bindings: Vec<DpBinding> = self
            .bindings
            .iter()
            .map(|binding| DpBinding {
                dp: binding.dp,
                surface: binding.surface,
                field: Some(binding.field),
                channel: binding.channel,
                scale: Some(binding.scale),
                invert: binding.invert,
            })
            .collect();
        serde_json::json!({ "bindings": bindings }).to_string()
    }

    /// Every validated binding, ordered by channel, surface and field.
    #[must_use]
    pub fn bindings(&self) -> &[ResolvedBinding] {
        &self.bindings
    }

    /// Every channel the mapping names, in ascending order.
    #[must_use]
    pub fn channels(&self) -> Vec<u32> {
        let mut channels: Vec<u32> = self
            .bindings
            .iter()
            .map(|binding| binding.channel)
            .collect();
        channels.sort_unstable();
        channels.dedup();
        channels
    }

    /// Every data point the mapping binds, in ascending order.
    #[must_use]
    pub fn bound_dps(&self) -> Vec<u16> {
        let mut dps: Vec<u16> = self.bindings.iter().map(|binding| binding.dp).collect();
        dps.sort_unstable();
        dps
    }

    /// Every binding on one channel.
    #[must_use]
    pub fn bindings_for_channel(&self, channel: u32) -> Vec<&ResolvedBinding> {
        self.bindings
            .iter()
            .filter(|binding| binding.channel == channel)
            .collect()
    }

    /// Every surface one channel projects, in a stable order.
    #[must_use]
    pub fn surfaces_for_channel(&self, channel: u32) -> Vec<TotemSurface> {
        let mut surfaces: Vec<TotemSurface> = self
            .bindings_for_channel(channel)
            .iter()
            .map(|binding| binding.surface)
            .collect();
        surfaces.sort_unstable();
        surfaces.dedup();
        surfaces
    }

    /// The binding that carries one field of one surface on one channel.
    #[must_use]
    pub fn binding(
        &self,
        channel: u32,
        surface: TotemSurface,
        field: DpField,
    ) -> Option<&ResolvedBinding> {
        self.bindings.iter().find(|binding| {
            binding.channel == channel && binding.surface == surface && binding.field == field
        })
    }

    /// A mapping for one switchable channel: a single boolean data point.
    ///
    /// The data-point number is supplied by the caller on purpose. This crate ships no
    /// device-specific defaults, because Tuya numbers data points per product and a guessed
    /// number would silently actuate the wrong surface.
    ///
    /// # Errors
    ///
    /// Whatever [`DpMap::new`] reports for the supplied identifier and channel.
    pub fn single_switch(dp: u16, channel: u32) -> Result<Self, MapError> {
        Self::new(vec![DpBinding {
            dp,
            surface: TotemSurface::Switch,
            field: None,
            channel,
            scale: None,
            invert: false,
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(dp: u16, surface: TotemSurface, field: DpField, channel: u32) -> DpBinding {
        DpBinding {
            dp,
            surface,
            field: Some(field),
            channel,
            scale: None,
            invert: false,
        }
    }

    #[test]
    fn keys_are_built_from_literals_and_a_bounded_index() {
        let key = channel_key(3).unwrap();
        assert_eq!(key.as_str(), "channel/3");
        assert_eq!(parse_channel_key(&key).unwrap(), 3);
        let power = power_key(3).unwrap();
        assert_eq!(power.as_str(), "channel/3/power");
        assert_eq!(parse_power_key(&power).unwrap(), 3);

        assert!(channel_key(MAX_CHANNEL_INDEX + 1).is_err());
        assert!(power_key(MAX_CHANNEL_INDEX + 1).is_err());
        assert!(parse_channel_key(&ThingKey::new("channel/03").unwrap()).is_err());
        assert!(parse_channel_key(&ThingKey::new("channel/32").unwrap()).is_err());
        assert!(parse_channel_key(&ThingKey::new("channel").unwrap()).is_err());
        assert!(parse_channel_key(&ThingKey::new("channel/3/power").unwrap()).is_err());
        assert!(parse_power_key(&ThingKey::new("channel/3/watts").unwrap()).is_err());
        assert!(parse_power_key(&ThingKey::new("switch/0").unwrap()).is_err());
    }

    #[test]
    fn a_mapping_validates_every_binding() {
        assert_eq!(DpMap::new(Vec::new()), Err(MapError::NoBindings));
        assert!(matches!(
            DpMap::new(vec![binding(0, TotemSurface::Switch, DpField::On, 0)]),
            Err(MapError::DpOutOfRange { dp: 0 })
        ));
        assert!(matches!(
            DpMap::new(vec![binding(300, TotemSurface::Switch, DpField::On, 0)]),
            Err(MapError::DpOutOfRange { .. })
        ));
        assert!(matches!(
            DpMap::new(vec![binding(
                1,
                TotemSurface::Switch,
                DpField::On,
                MAX_CHANNEL_INDEX + 1
            )]),
            Err(MapError::ChannelOutOfRange { .. })
        ));
        assert!(matches!(
            DpMap::new(vec![binding(1, TotemSurface::Switch, DpField::Speed, 0)]),
            Err(MapError::FieldNotAllowed { .. })
        ));
        assert!(matches!(
            DpMap::new(vec![
                binding(1, TotemSurface::Switch, DpField::On, 0),
                binding(1, TotemSurface::Outlet, DpField::On, 1),
            ]),
            Err(MapError::DuplicateDp { dp: 1 })
        ));
    }

    #[test]
    fn an_impossible_scale_is_refused() {
        let mut bad = binding(1, TotemSurface::Brightness, DpField::Level, 0);
        bad.scale = Some(DpScale::Percent { min: 100, max: 10 });
        assert!(matches!(
            DpMap::new(vec![bad]),
            Err(MapError::BadScale { .. })
        ));

        let mut bad = binding(2, TotemSurface::Power, DpField::Watts, 0);
        bad.scale = Some(DpScale::Scaled { divisor: 0.0 });
        assert!(matches!(
            DpMap::new(vec![bad]),
            Err(MapError::BadScale { .. })
        ));

        let mut bad = binding(3, TotemSurface::ColorTemp, DpField::Kelvin, 0);
        bad.scale = Some(DpScale::KelvinRange {
            dp_min: 0,
            dp_max: 1000,
            min_kelvin: 6500,
            max_kelvin: 2700,
        });
        assert!(matches!(
            DpMap::new(vec![bad]),
            Err(MapError::BadScale { .. })
        ));
    }

    #[test]
    fn defaults_resolve_per_surface_and_field() {
        let map = DpMap::new(vec![
            DpBinding {
                dp: 1,
                surface: TotemSurface::Switch,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 2,
                surface: TotemSurface::Brightness,
                field: None,
                channel: 0,
                scale: Some(DpScale::Percent { min: 10, max: 1000 }),
                invert: false,
            },
            DpBinding {
                dp: 5,
                surface: TotemSurface::Color,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 18,
                surface: TotemSurface::Power,
                field: None,
                channel: 0,
                scale: Some(DpScale::Scaled { divisor: 10.0 }),
                invert: false,
            },
        ])
        .unwrap();

        assert_eq!(map.bindings().len(), 4);
        assert_eq!(map.channels(), vec![0]);
        assert_eq!(map.bound_dps(), vec![1, 2, 5, 18]);
        assert_eq!(
            map.surfaces_for_channel(0),
            vec![
                TotemSurface::Switch,
                TotemSurface::Brightness,
                TotemSurface::Color,
                TotemSurface::Power
            ]
        );
        assert_eq!(
            map.binding(0, TotemSurface::Brightness, DpField::Level)
                .unwrap()
                .scale,
            DpScale::Percent { min: 10, max: 1000 }
        );
        assert!(map.binding(0, TotemSurface::Fan, DpField::On).is_none());
        assert_eq!(
            map.binding(0, TotemSurface::Color, DpField::Color)
                .unwrap()
                .scale,
            DpScale::HexColor
        );
    }

    #[test]
    fn percentages_are_normalized_and_validated_not_clamped() {
        let map = DpMap::new(vec![DpBinding {
            dp: 2,
            surface: TotemSurface::Brightness,
            field: None,
            channel: 0,
            scale: Some(DpScale::Percent { min: 10, max: 1000 }),
            invert: false,
        }])
        .unwrap();
        let bound = map
            .binding(0, TotemSurface::Brightness, DpField::Level)
            .unwrap();

        assert_eq!(bound.read_percent(&DpValue::Int(10)), Some(0));
        assert_eq!(bound.read_percent(&DpValue::Int(1000)), Some(100));
        assert_eq!(bound.read_percent(&DpValue::Int(505)), Some(50));
        assert_eq!(bound.read_percent(&DpValue::Int(9)), None);
        assert_eq!(bound.read_percent(&DpValue::Int(1001)), None);
        assert_eq!(bound.read_percent(&DpValue::Bool(true)), None);

        assert_eq!(bound.write_percent(0), Some(DpValue::Int(10)));
        assert_eq!(bound.write_percent(100), Some(DpValue::Int(1000)));
        assert_eq!(bound.write_percent(50), Some(DpValue::Int(505)));
    }

    #[test]
    fn an_inverted_binding_reverses_the_percentage() {
        let map = DpMap::new(vec![DpBinding {
            dp: 1,
            surface: TotemSurface::Blind,
            field: Some(DpField::Position),
            channel: 0,
            scale: None,
            invert: true,
        }])
        .unwrap();
        let bound = map
            .binding(0, TotemSurface::Blind, DpField::Position)
            .unwrap();
        assert_eq!(bound.read_percent(&DpValue::Int(0)), Some(100));
        assert_eq!(bound.read_percent(&DpValue::Int(100)), Some(0));
        assert_eq!(bound.write_percent(100), Some(DpValue::Int(0)));
        assert_eq!(bound.write_percent(0), Some(DpValue::Int(100)));
    }

    #[test]
    fn kelvin_reads_and_writes_in_both_scales() {
        let direct = DpMap::new(vec![binding(
            24,
            TotemSurface::ColorTemp,
            DpField::Kelvin,
            0,
        )])
        .unwrap();
        let bound = direct
            .binding(0, TotemSurface::ColorTemp, DpField::Kelvin)
            .unwrap();
        assert_eq!(bound.read_kelvin(&DpValue::Int(2700)), Some(2700));
        assert_eq!(bound.read_kelvin(&DpValue::Int(100)), None);
        assert_eq!(bound.write_kelvin(4000), Some(DpValue::Int(4000)));
        assert_eq!(bound.write_kelvin(100), None);

        let scaled = DpMap::new(vec![DpBinding {
            dp: 24,
            surface: TotemSurface::ColorTemp,
            field: Some(DpField::Kelvin),
            channel: 0,
            scale: Some(DpScale::KelvinRange {
                dp_min: 0,
                dp_max: 1000,
                min_kelvin: 2700,
                max_kelvin: 6500,
            }),
            invert: false,
        }])
        .unwrap();
        let bound = scaled
            .binding(0, TotemSurface::ColorTemp, DpField::Kelvin)
            .unwrap();
        assert_eq!(bound.read_kelvin(&DpValue::Int(0)), Some(2700));
        assert_eq!(bound.read_kelvin(&DpValue::Int(1000)), Some(6500));
        assert_eq!(bound.read_kelvin(&DpValue::Int(500)), Some(4600));
        assert_eq!(bound.read_kelvin(&DpValue::Int(1001)), None);
        assert_eq!(bound.write_kelvin(2700), Some(DpValue::Int(0)));
        assert_eq!(bound.write_kelvin(6500), Some(DpValue::Int(1000)));
        assert_eq!(bound.write_kelvin(1000), None);
    }

    #[test]
    fn colour_converts_between_hex_and_hue_saturation() {
        assert_eq!(hex_to_hue_saturation("ff0000"), Some((0, 100)));
        assert_eq!(hex_to_hue_saturation("#00ff00"), Some((120, 100)));
        assert_eq!(hex_to_hue_saturation("0000ff"), Some((240, 100)));
        assert_eq!(hex_to_hue_saturation("ffffff"), Some((0, 0)));
        assert_eq!(hex_to_hue_saturation("000000"), Some((0, 0)));
        assert_eq!(hex_to_hue_saturation("zzzzzz"), None);
        assert_eq!(hex_to_hue_saturation("fff"), None);

        assert_eq!(hue_saturation_to_hex(0, 100), "ff0000");
        assert_eq!(hue_saturation_to_hex(120, 100), "00ff00");
        assert_eq!(hue_saturation_to_hex(240, 100), "0000ff");
        assert_eq!(hue_saturation_to_hex(0, 0), "ffffff");

        for (hue, saturation) in [(0u16, 100u8), (60, 100), (180, 50), (300, 25)] {
            let hex = hue_saturation_to_hex(hue, saturation);
            let (back_hue, back_saturation) = hex_to_hue_saturation(&hex).unwrap();
            assert!((i32::from(back_hue) - i32::from(hue)).abs() <= 2, "{hex}");
            assert!(
                (i32::from(back_saturation) - i32::from(saturation)).abs() <= 2,
                "{hex}"
            );
        }
    }

    #[test]
    fn power_is_scaled_and_bounded() {
        let map = DpMap::new(vec![DpBinding {
            dp: 18,
            surface: TotemSurface::Power,
            field: Some(DpField::Watts),
            channel: 0,
            scale: Some(DpScale::Scaled { divisor: 10.0 }),
            invert: false,
        }])
        .unwrap();
        let bound = map.binding(0, TotemSurface::Power, DpField::Watts).unwrap();
        assert_eq!(bound.read_scaled(&DpValue::Int(304)), Some(30.4));
        assert_eq!(bound.read_scaled(&DpValue::Int(-1)), None);
        assert_eq!(bound.read_scaled(&DpValue::Int(2_000_000)), None);
        assert_eq!(bound.read_scaled(&DpValue::Text("30".to_string())), None);
    }

    #[test]
    fn a_mapping_round_trips_through_its_json_form() {
        let json = r#"{"bindings":[
            {"dp":1,"surface":"switch","channel":0},
            {"dp":2,"surface":"brightness","channel":0,"scale":{"kind":"percent","min":10,"max":1000}},
            {"dp":3,"surface":"fan","field":"speed","channel":1},
            {"dp":4,"surface":"blind","field":"position","channel":2,"invert":true}
        ]}"#;
        let map = DpMap::from_json(json).unwrap();
        assert_eq!(map.channels(), vec![0, 1, 2]);
        assert_eq!(
            map.binding(1, TotemSurface::Fan, DpField::Speed)
                .unwrap()
                .dp,
            3
        );
        assert!(
            map.binding(2, TotemSurface::Blind, DpField::Position)
                .unwrap()
                .invert
        );

        let reparsed = DpMap::from_json(&map.to_json()).unwrap();
        assert_eq!(reparsed, map);
        assert!(matches!(
            DpMap::from_json("not json"),
            Err(MapError::Malformed { .. })
        ));
    }

    #[test]
    fn surfaces_carry_their_safety_and_command_flags() {
        assert!(TotemSurface::Blind.is_critical());
        assert!(!TotemSurface::Switch.is_critical());
        assert!(!TotemSurface::Power.is_commandable());
        assert!(TotemSurface::Power.owns_its_own_thing());
        assert!(!TotemSurface::Switch.owns_its_own_thing());
        for surface in TotemSurface::ALL {
            assert_eq!(
                TotemSurface::from_schema_tag(surface.schema_tag()),
                Some(surface)
            );
            assert!(!DpField::allowed_for(surface).is_empty());
        }
        assert_eq!(TotemSurface::from_schema_tag("cover@1"), None);
    }

    #[test]
    fn a_single_switch_mapping_needs_an_explicit_data_point() {
        let map = DpMap::single_switch(1, 0).unwrap();
        assert_eq!(map.bound_dps(), vec![1]);
        assert!(DpMap::single_switch(0, 0).is_err());
    }
}
