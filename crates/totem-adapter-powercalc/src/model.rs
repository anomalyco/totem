//! Pure power models: a value in, watts out.
//!
//! Every model is a closed-form function of the last normalized [`DeviceState`] (on/off, a
//! luminance level, a colour temperature and a state word) and, for [`PowerModel::GroupSum`],
//! the current wattages of its members. There is no clock, no cache and no I/O: the same state
//! always produces the same wattage, which is what makes the estimator reproducible in tests.
//!
//! The five models mirror the shapes a device without a smart plug presents on the bus:
//!
//! | Model | Typical source | Estimate |
//! | --- | --- | --- |
//! | [`PowerModel::Fixed`] | `switch@1` | one wattage while on, another while in standby |
//! | [`PowerModel::Linear`] | `brightness@1` | linearly between a floor and a ceiling by level |
//! | [`PowerModel::ColorTempLut`] | `brightness@1` + `color_temp@1` | interpolated warmth/brightness curve |
//! | [`PowerModel::MultiState`] | `media_player@1`, HVAC, vacuum | one wattage per state word |
//! | [`PowerModel::GroupSum`] | other virtual or real power sensors | the sum of its members |

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{PowerCalcError, PowerCalcResult};

/// Largest wattage any single model entry may name (100 kW).
pub const MAX_MODEL_WATTS: f64 = 100_000.0;

/// Maximum number of points in a colour-temperature lookup curve.
pub const MAX_LUT_POINTS: usize = 32;

/// Maximum number of state words in a multi-state model.
pub const MAX_STATE_ENTRIES: usize = 64;

/// Maximum number of sources a group may sum.
pub const MAX_GROUP_SOURCES: usize = 32;

/// Lowest plausible correlated colour temperature, in Kelvin.
pub const MIN_KELVIN: u32 = 1_000;

/// Highest plausible correlated colour temperature, in Kelvin.
pub const MAX_KELVIN: u32 = 20_000;

/// Maximum length of a multi-state key, in bytes.
pub const MAX_STATE_KEY_LEN: usize = 32;

/// A normalised device observation set the models evaluate against.
///
/// `level` defaults to `1.0` so a model that knows nothing about dimming still estimates a
/// device at full power while it is on.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceState {
    /// Whether the device is currently on.
    pub on: bool,
    /// Luminance (or fan speed) level in `0.0..=1.0`.
    pub level: f64,
    /// Correlated colour temperature in Kelvin, when the device reports one.
    pub kelvin: Option<u32>,
    /// A normalised state word (`playing`, `heat`, `docked`, ...), when the device reports one.
    pub state: Option<String>,
    /// A direct wattage reading, when this device observes a real power sensor.
    pub watts: Option<f64>,
}

impl Default for DeviceState {
    fn default() -> Self {
        Self {
            on: false,
            level: 1.0,
            kelvin: None,
            state: None,
            watts: None,
        }
    }
}

/// One point on a colour-temperature lookup curve.
///
/// At `kelvin`, the bulb draws `min_watts` at level `0.0` and `max_watts` at level `1.0`;
/// the estimate is linear in level. Between two points the ceiling and floor are linear in
/// Kelvin, so a curve with two points describes a simple warm/cool bulb and a curve with more
/// points follows a measured table.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColorTempPoint {
    /// Correlated colour temperature in Kelvin.
    pub kelvin: u32,
    /// Wattage at level `0.0` for this colour temperature.
    pub min_watts: f64,
    /// Wattage at level `1.0` for this colour temperature.
    pub max_watts: f64,
}

/// A reference from a [`PowerModel::GroupSum`] to one contributor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupSource {
    /// Another virtual device of this adapter, by key.
    Device {
        /// The member device's key.
        key: String,
    },
    /// A real `power@1` sensor elsewhere on the bus, by absolute path.
    Power {
        /// The watched sensor path.
        path: String,
    },
}

impl GroupSource {
    /// Returns the referenced device key, when this source is a virtual device.
    pub fn device_key(&self) -> Option<&str> {
        match self {
            Self::Device { key } => Some(key),
            Self::Power { .. } => None,
        }
    }

    /// Returns the referenced bus path, when this source is a real power sensor.
    pub fn power_path(&self) -> Option<&str> {
        match self {
            Self::Power { path } => Some(path),
            Self::Device { .. } => None,
        }
    }
}

/// How a device's observed state becomes an estimated wattage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PowerModel {
    /// A device with exactly two levels.
    Fixed {
        /// Wattage while on.
        on_watts: f64,
        /// Wattage while off but still connected.
        standby_watts: f64,
    },
    /// A dimmer or fan whose wattage moves linearly with its level.
    Linear {
        /// Wattage at the lowest usable level.
        min_watts: f64,
        /// Wattage at full level.
        max_watts: f64,
        /// Wattage while off but still connected.
        standby_watts: f64,
    },
    /// A smart bulb with a brightness/colour-temperature wattage curve.
    ColorTempLut {
        /// Curve points, strictly increasing in Kelvin.
        points: Vec<ColorTempPoint>,
        /// Wattage while off but still connected.
        standby_watts: f64,
    },
    /// A device that reports a state word instead of a level.
    MultiState {
        /// State word to wattage. Keys are lower-case and compared as-is.
        states: BTreeMap<String, f64>,
        /// Wattage for an unknown or absent state.
        standby_watts: f64,
    },
    /// The sum of other virtual devices and/or real power sensors.
    GroupSum {
        /// Contributors to the sum.
        sources: Vec<GroupSource>,
    },
}

/// Current wattages available to a [`PowerModel::GroupSum`].
#[derive(Debug, Clone, Copy)]
pub struct GroupInputs<'a> {
    /// Last computed wattage per virtual device key.
    pub devices: &'a BTreeMap<String, f64>,
    /// Last observed wattage per real power sensor path.
    pub paths: &'a BTreeMap<String, f64>,
}

impl PowerModel {
    /// Validates every numeric bound and collection cap in the model.
    ///
    /// A model that passes this check can be evaluated without any further failure: all its
    /// wattages are finite, non-negative and below [`MAX_MODEL_WATTS`].
    pub fn validate(&self) -> PowerCalcResult<()> {
        match self {
            Self::Fixed {
                on_watts,
                standby_watts,
            } => {
                validate_watts("on_watts", *on_watts)?;
                validate_watts("standby_watts", *standby_watts)?;
            }
            Self::Linear {
                min_watts,
                max_watts,
                standby_watts,
            } => {
                validate_watts("min_watts", *min_watts)?;
                validate_watts("max_watts", *max_watts)?;
                validate_watts("standby_watts", *standby_watts)?;
                if min_watts > max_watts {
                    return Err(PowerCalcError::OutOfRange {
                        field: "min_watts",
                        value: *min_watts,
                        min: 0.0,
                        max: *max_watts,
                    });
                }
            }
            Self::ColorTempLut {
                points,
                standby_watts,
            } => {
                validate_watts("standby_watts", *standby_watts)?;
                if points.is_empty() {
                    return Err(PowerCalcError::InvalidConfig(
                        "color_temp_lut needs at least one point".to_owned(),
                    ));
                }
                if points.len() > MAX_LUT_POINTS {
                    return Err(PowerCalcError::TooMany {
                        what: "color_temp_lut points",
                        actual: points.len(),
                        max: MAX_LUT_POINTS,
                    });
                }
                let mut previous = None;
                for point in points {
                    if !(MIN_KELVIN..=MAX_KELVIN).contains(&point.kelvin) {
                        return Err(PowerCalcError::OutOfRange {
                            field: "kelvin",
                            value: f64::from(point.kelvin),
                            min: f64::from(MIN_KELVIN),
                            max: f64::from(MAX_KELVIN),
                        });
                    }
                    if previous.is_some_and(|prior| point.kelvin <= prior) {
                        return Err(PowerCalcError::InvalidConfig(
                            "color_temp_lut points must be strictly increasing in Kelvin"
                                .to_owned(),
                        ));
                    }
                    previous = Some(point.kelvin);
                    validate_watts("min_watts", point.min_watts)?;
                    validate_watts("max_watts", point.max_watts)?;
                    if point.min_watts > point.max_watts {
                        return Err(PowerCalcError::OutOfRange {
                            field: "min_watts",
                            value: point.min_watts,
                            min: 0.0,
                            max: point.max_watts,
                        });
                    }
                }
            }
            Self::MultiState {
                states,
                standby_watts,
            } => {
                validate_watts("standby_watts", *standby_watts)?;
                if states.is_empty() {
                    return Err(PowerCalcError::InvalidConfig(
                        "multi_state needs at least one state".to_owned(),
                    ));
                }
                if states.len() > MAX_STATE_ENTRIES {
                    return Err(PowerCalcError::TooMany {
                        what: "multi_state entries",
                        actual: states.len(),
                        max: MAX_STATE_ENTRIES,
                    });
                }
                for (key, watts) in states {
                    if key.is_empty() || key.len() > MAX_STATE_KEY_LEN {
                        return Err(PowerCalcError::InvalidName(format!(
                            "state key '{key}' must be 1..={MAX_STATE_KEY_LEN} bytes"
                        )));
                    }
                    if key.trim() != key || key.chars().any(char::is_control) {
                        return Err(PowerCalcError::InvalidName(format!(
                            "state key '{key}' must be trimmed and control-free"
                        )));
                    }
                    if key.chars().any(char::is_uppercase) {
                        return Err(PowerCalcError::InvalidName(format!(
                            "state key '{key}' must be lower-case"
                        )));
                    }
                    validate_watts("state_watts", *watts)?;
                }
            }
            Self::GroupSum { sources } => {
                if sources.is_empty() {
                    return Err(PowerCalcError::InvalidConfig(
                        "group_sum needs at least one source".to_owned(),
                    ));
                }
                if sources.len() > MAX_GROUP_SOURCES {
                    return Err(PowerCalcError::TooMany {
                        what: "group_sum sources",
                        actual: sources.len(),
                        max: MAX_GROUP_SOURCES,
                    });
                }
                let mut seen: Vec<&GroupSource> = Vec::with_capacity(sources.len());
                for source in sources {
                    if seen.contains(&source) {
                        return Err(PowerCalcError::InvalidConfig(
                            "group_sum sources must not repeat".to_owned(),
                        ));
                    }
                    seen.push(source);
                }
            }
        }
        Ok(())
    }

    /// Evaluates the model against `state` and the current group inputs.
    ///
    /// The result is finite and non-negative for any validated model. The reducer applies its
    /// own configured ceiling afterwards, so a group of many contributors is still admitted.
    pub fn evaluate(&self, state: &DeviceState, groups: GroupInputs<'_>) -> f64 {
        let level = state.level.clamp(0.0, 1.0);
        match self {
            Self::Fixed {
                on_watts,
                standby_watts,
            } => {
                if state.on {
                    *on_watts
                } else {
                    *standby_watts
                }
            }
            Self::Linear {
                min_watts,
                max_watts,
                standby_watts,
            } => {
                if state.on && level > 0.0 {
                    min_watts + (max_watts - min_watts) * level
                } else {
                    *standby_watts
                }
            }
            Self::ColorTempLut {
                points,
                standby_watts,
            } => {
                if !state.on || level <= 0.0 {
                    return *standby_watts;
                }
                let (min_watts, max_watts) = curve_at(points, state.kelvin);
                min_watts + (max_watts - min_watts) * level
            }
            Self::MultiState {
                states,
                standby_watts,
            } => {
                if let Some(state) = state.state.as_deref() {
                    if let Some(watts) = states.get(state) {
                        return *watts;
                    }
                }
                let fallback = if state.on { "on" } else { "off" };
                states.get(fallback).copied().unwrap_or(*standby_watts)
            }
            Self::GroupSum { sources } => {
                let mut total = 0.0;
                for source in sources {
                    total += match source {
                        GroupSource::Device { key } => {
                            groups.devices.get(key).copied().unwrap_or(0.0)
                        }
                        GroupSource::Power { path } => {
                            groups.paths.get(path).copied().unwrap_or(0.0)
                        }
                    };
                }
                total
            }
        }
    }
}

/// Interpolates the `(min_watts, max_watts)` pair at `kelvin`.
///
/// Below the first point and above the last point the curve is flat, and a device that has not
/// reported a colour temperature is evaluated at the warmest configured point. Both rules are
/// deterministic so a replay of the same observations always produces the same estimate.
fn curve_at(points: &[ColorTempPoint], kelvin: Option<u32>) -> (f64, f64) {
    let first = points[0];
    let Some(kelvin) = kelvin else {
        return (first.min_watts, first.max_watts);
    };
    let last = points[points.len() - 1];
    if kelvin <= first.kelvin {
        return (first.min_watts, first.max_watts);
    }
    if kelvin >= last.kelvin {
        return (last.min_watts, last.max_watts);
    }
    for pair in points.windows(2) {
        let (low, high) = (pair[0], pair[1]);
        if kelvin >= low.kelvin && kelvin <= high.kelvin {
            let span = f64::from(high.kelvin - low.kelvin);
            let offset = f64::from(kelvin - low.kelvin);
            let t = if span == 0.0 { 0.0 } else { offset / span };
            return (
                low.min_watts + (high.min_watts - low.min_watts) * t,
                low.max_watts + (high.max_watts - low.max_watts) * t,
            );
        }
    }
    (last.min_watts, last.max_watts)
}

/// Validates one wattage field.
fn validate_watts(field: &'static str, value: f64) -> PowerCalcResult<()> {
    if !value.is_finite() {
        return Err(PowerCalcError::NotFinite { field });
    }
    if !(0.0..=MAX_MODEL_WATTS).contains(&value) {
        return Err(PowerCalcError::OutOfRange {
            field,
            value,
            min: 0.0,
            max: MAX_MODEL_WATTS,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(on: bool, level: f64) -> DeviceState {
        DeviceState {
            on,
            level,
            ..DeviceState::default()
        }
    }

    fn empty_groups() -> (BTreeMap<String, f64>, BTreeMap<String, f64>) {
        (BTreeMap::new(), BTreeMap::new())
    }

    #[test]
    fn fixed_switches_between_on_and_standby() {
        let model = PowerModel::Fixed {
            on_watts: 60.0,
            standby_watts: 0.5,
        };
        let (devices, paths) = empty_groups();
        let groups = GroupInputs {
            devices: &devices,
            paths: &paths,
        };
        assert_eq!(model.evaluate(&state(true, 1.0), groups), 60.0);
        assert_eq!(model.evaluate(&state(false, 1.0), groups), 0.5);
    }

    #[test]
    fn linear_interpolates_by_level_and_falls_back_to_standby() {
        let model = PowerModel::Linear {
            min_watts: 4.0,
            max_watts: 40.0,
            standby_watts: 0.4,
        };
        let (devices, paths) = empty_groups();
        let groups = GroupInputs {
            devices: &devices,
            paths: &paths,
        };
        assert_eq!(model.evaluate(&state(true, 1.0), groups), 40.0);
        assert_eq!(model.evaluate(&state(true, 0.25), groups), 13.0);
        assert_eq!(model.evaluate(&state(true, 0.0), groups), 0.4);
        assert_eq!(model.evaluate(&state(false, 1.0), groups), 0.4);
    }

    #[test]
    fn colour_temperature_curve_interpolates_both_axes() {
        let model = PowerModel::ColorTempLut {
            points: vec![
                ColorTempPoint {
                    kelvin: 2_700,
                    min_watts: 2.0,
                    max_watts: 8.0,
                },
                ColorTempPoint {
                    kelvin: 6_500,
                    min_watts: 2.0,
                    max_watts: 12.0,
                },
            ],
            standby_watts: 0.3,
        };
        let (devices, paths) = empty_groups();
        let groups = GroupInputs {
            devices: &devices,
            paths: &paths,
        };
        let mut warm = state(true, 1.0);
        warm.kelvin = Some(2_700);
        assert_eq!(model.evaluate(&warm, groups), 8.0);

        let mut middle = state(true, 0.5);
        middle.kelvin = Some(4_600);
        assert_eq!(model.evaluate(&middle, groups), 6.0);

        let mut cool = state(true, 1.0);
        cool.kelvin = Some(9_000);
        assert_eq!(model.evaluate(&cool, groups), 12.0);

        let mut unknown = state(true, 1.0);
        unknown.kelvin = None;
        assert_eq!(model.evaluate(&unknown, groups), 8.0);
        assert_eq!(model.evaluate(&state(false, 1.0), groups), 0.3);
    }

    #[test]
    fn multi_state_prefers_the_state_word_then_on_off_then_standby() {
        let mut states = BTreeMap::new();
        states.insert("playing".to_owned(), 120.0);
        states.insert("off".to_owned(), 0.5);
        let model = PowerModel::MultiState {
            states,
            standby_watts: 3.0,
        };
        let (devices, paths) = empty_groups();
        let groups = GroupInputs {
            devices: &devices,
            paths: &paths,
        };
        let mut playing = state(true, 1.0);
        playing.state = Some("playing".to_owned());
        assert_eq!(model.evaluate(&playing, groups), 120.0);

        let mut unknown = state(true, 1.0);
        unknown.state = Some("buffering".to_owned());
        assert_eq!(model.evaluate(&unknown, groups), 3.0);

        let off = state(false, 1.0);
        assert_eq!(model.evaluate(&off, groups), 0.5);
    }

    #[test]
    fn group_sum_reads_virtual_and_real_sources() {
        let model = PowerModel::GroupSum {
            sources: vec![
                GroupSource::Device {
                    key: "lamp".to_owned(),
                },
                GroupSource::Power {
                    path: "/home/solar/inverter".to_owned(),
                },
            ],
        };
        let mut devices = BTreeMap::new();
        devices.insert("lamp".to_owned(), 12.0);
        let mut paths = BTreeMap::new();
        paths.insert("/home/solar/inverter".to_owned(), 25.0);
        let groups = GroupInputs {
            devices: &devices,
            paths: &paths,
        };
        assert_eq!(model.evaluate(&DeviceState::default(), groups), 37.0);
    }

    #[test]
    fn validation_rejects_absurd_models() {
        assert!(PowerModel::Fixed {
            on_watts: f64::NAN,
            standby_watts: 0.0,
        }
        .validate()
        .is_err());
        assert!(PowerModel::Linear {
            min_watts: 10.0,
            max_watts: 5.0,
            standby_watts: 0.0,
        }
        .validate()
        .is_err());
        assert!(PowerModel::ColorTempLut {
            points: vec![ColorTempPoint {
                kelvin: 2_700,
                min_watts: 9.0,
                max_watts: 8.0,
            }],
            standby_watts: 0.0,
        }
        .validate()
        .is_err());
        assert!(PowerModel::ColorTempLut {
            points: vec![
                ColorTempPoint {
                    kelvin: 6_500,
                    min_watts: 1.0,
                    max_watts: 2.0,
                },
                ColorTempPoint {
                    kelvin: 2_700,
                    min_watts: 1.0,
                    max_watts: 2.0,
                },
            ],
            standby_watts: 0.0,
        }
        .validate()
        .is_err());
        let mut states = BTreeMap::new();
        states.insert("Playing".to_owned(), 1.0);
        assert!(PowerModel::MultiState {
            states,
            standby_watts: 0.0,
        }
        .validate()
        .is_err());
        assert!(PowerModel::GroupSum {
            sources: vec![
                GroupSource::Device {
                    key: "a".to_owned()
                },
                GroupSource::Device {
                    key: "a".to_owned()
                },
            ],
        }
        .validate()
        .is_err());
    }
}
