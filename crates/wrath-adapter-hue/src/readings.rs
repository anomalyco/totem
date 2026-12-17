//! Pure readings: CLIP v2 sensor, button, scene and colour blocks parsed into the values Wrath
//! publishes.
//!
//! Each parser takes one raw wire block from [`crate::clip`] and returns a value that is
//! already on the scale of the standard schema it will be published as (`motion@1`,
//! `temperature@1`, `illuminance@1`, `battery@1`, `contact@1`, `button@1`, `color@1`), or
//! `None` when the bridge sent something that is not a usable reading. Nothing here does I/O,
//! keeps state or can panic.

use serde::{Deserialize, Serialize};

use crate::clip::{
    ClipButton, ClipColor, ClipContactReport, ClipLightLevel, ClipMotion, ClipPowerState,
    ClipSceneStatus, ClipTemperature, ClipXy,
};
use crate::color::{light_level_to_lux, xy_to_hs, CieXy, ColorGamut, HueSaturation};

/// Coldest temperature reading accepted from a Hue sensor, in degrees Celsius.
pub const TEMPERATURE_MIN_CELSIUS: f64 = -100.0;
/// Hottest temperature reading accepted from a Hue sensor, in degrees Celsius.
pub const TEMPERATURE_MAX_CELSIUS: f64 = 150.0;
/// Largest button number a `button@1` press may carry.
pub const BUTTON_NUMBER_MAX: u32 = 255;

/// Reachability of a device from its Hue bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Availability {
    Up,
    Down,
}

/// `motion@1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MotionReading {
    pub detected: bool,
}

/// `temperature@1` payload, in degrees Celsius.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TemperatureCelsius {
    pub celsius: f64,
}

/// `illuminance@1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IlluminanceReading {
    pub lux: f64,
}

/// `battery@1` payload: charge in percent and whether the bridge calls it low.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BatteryReading {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub low: Option<bool>,
}

/// `contact@1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactReading {
    pub open: bool,
    pub contact: bool,
}

/// `color@1` payload: hue in degrees and saturation from 0.0 to 1.0.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ColorReading {
    pub hue: f64,
    pub saturation: f64,
}

impl From<HueSaturation> for ColorReading {
    fn from(color: HueSaturation) -> Self {
        let color = color.rounded();
        Self {
            hue: color.hue(),
            saturation: color.saturation(),
        }
    }
}

/// The kinds of press a Hue button reports, in `button@1` words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonAction {
    /// A short press, reported when the button is released (`short_release`).
    Press,
    /// Two short presses (`double_short_release`).
    DoublePress,
    /// The button was held past the long-press threshold (`long_press`).
    LongPress,
    /// The button is still held; repeats while held (`repeat`).
    HoldPress,
    /// A held button was released (`long_release`).
    HoldRelease,
}

impl ButtonAction {
    /// Parses a CLIP v2 button event.
    ///
    /// `initial_press` is deliberately `None`: every press also ends in a release event, so
    /// publishing the press-down as well would count each press twice.
    pub fn parse(event: &str) -> Option<Self> {
        match event {
            "short_release" => Some(Self::Press),
            "double_short_release" => Some(Self::DoublePress),
            "long_press" => Some(Self::LongPress),
            "repeat" => Some(Self::HoldPress),
            "long_release" => Some(Self::HoldRelease),
            _ => None,
        }
    }

    /// The `button@1` word for this press, one of `wrath_adapter_sdk::schemas::BUTTON_ACTIONS`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Press => "press",
            Self::DoublePress => "double_press",
            Self::LongPress => "long_press",
            Self::HoldPress => "hold_press",
            Self::HoldRelease => "hold_release",
        }
    }
}

/// `button@1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonPress {
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<u32>,
}

/// A Hue button number, `1..=255` (the CLIP v2 `metadata.control_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ButtonNumber(u32);

impl ButtonNumber {
    /// Parses a `control_id`; `None` for zero or anything above [`BUTTON_NUMBER_MAX`].
    pub fn new(raw: u32) -> Option<Self> {
        if (1..=BUTTON_NUMBER_MAX).contains(&raw) {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// The button number.
    pub fn get(self) -> u32 {
        self.0
    }
}

/// Reads a `motion` block; `None` while the sensor says its reading is not valid.
pub fn motion_reading(block: &ClipMotion) -> Option<MotionReading> {
    if block.motion_valid == Some(false) {
        return None;
    }
    block
        .motion_report
        .map(|report| report.motion)
        .or(block.motion)
        .map(|detected| MotionReading { detected })
}

/// Reads a `temperature` block, rounded to two decimals; `None` when invalid or implausible.
pub fn temperature_reading(block: &ClipTemperature) -> Option<TemperatureCelsius> {
    if block.temperature_valid == Some(false) {
        return None;
    }
    let raw = block
        .temperature_report
        .map(|report| report.temperature)
        .or(block.temperature)?;
    if !raw.is_finite() || !(TEMPERATURE_MIN_CELSIUS..=TEMPERATURE_MAX_CELSIUS).contains(&raw) {
        return None;
    }
    Some(TemperatureCelsius {
        celsius: (raw * 100.0).round() / 100.0,
    })
}

/// Reads a `light_level` block as lux.
pub fn illuminance_reading(block: &ClipLightLevel) -> Option<IlluminanceReading> {
    if block.light_level_valid == Some(false) {
        return None;
    }
    let raw = block
        .light_level_report
        .map(|report| report.light_level)
        .or(block.light_level)?;
    light_level_to_lux(raw).map(|lux| IlluminanceReading { lux })
}

/// Reads a `device_power` block; `None` when it carries neither a level nor a state.
pub fn battery_reading(block: &ClipPowerState) -> Option<BatteryReading> {
    let level = block
        .battery_level
        .filter(|level| *level <= 100)
        .map(f64::from);
    let low = match block.battery_state.as_deref() {
        Some("normal") => Some(false),
        Some("low" | "critical") => Some(true),
        _ => None,
    };
    if level.is_none() && low.is_none() {
        return None;
    }
    Some(BatteryReading { level, low })
}

/// Reads a `contact_report`.
pub fn contact_reading(report: &ClipContactReport) -> Option<ContactReading> {
    match report.state.as_str() {
        "contact" => Some(ContactReading {
            open: false,
            contact: true,
        }),
        "no_contact" => Some(ContactReading {
            open: true,
            contact: false,
        }),
        _ => None,
    }
}

/// Reads a `button` block as one press; `None` for a press-down or an unknown event.
pub fn button_press(block: &ClipButton, number: Option<ButtonNumber>) -> Option<ButtonPress> {
    let event = block
        .button_report
        .as_ref()
        .map(|report| report.event.as_str())
        .or(block.last_event.as_deref())?;
    let action = ButtonAction::parse(event)?;
    Some(ButtonPress {
        action: action.as_str().to_string(),
        button: number.map(ButtonNumber::get),
    })
}

/// Reads a scene `status`: `Some(true)` while the scene is active.
pub fn scene_active(status: &ClipSceneStatus) -> Option<bool> {
    match status.active.as_deref() {
        Some("inactive") => Some(false),
        Some("static" | "dynamic_palette") => Some(true),
        _ => None,
    }
}

/// Parses a raw `xy` point.
pub fn parse_xy(raw: ClipXy) -> Option<CieXy> {
    CieXy::new(raw.x, raw.y)
}

/// Parses a light's gamut: the explicit triangle when it is a real one, else the named
/// `gamut_type`, else `None` (no clamping beyond the unit square).
pub fn parse_gamut(color: &ClipColor) -> Option<ColorGamut> {
    let explicit = color.gamut.and_then(|gamut| {
        ColorGamut::new(
            parse_xy(gamut.red)?,
            parse_xy(gamut.green)?,
            parse_xy(gamut.blue)?,
        )
    });
    explicit.or_else(|| {
        color
            .gamut_type
            .as_deref()
            .and_then(ColorGamut::from_gamut_type)
    })
}

/// Reads a `color` block as a `color@1` reading.
pub fn color_reading(color: &ClipColor) -> Option<ColorReading> {
    color
        .xy
        .and_then(parse_xy)
        .map(|xy| ColorReading::from(xy_to_hs(xy)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clip::{
        ClipButtonReport, ClipGamut, ClipLightLevelReport, ClipMotionReport, ClipTemperatureReport,
    };

    #[test]
    fn motion_prefers_the_report_and_honours_validity() {
        let block = ClipMotion {
            motion: Some(false),
            motion_valid: Some(true),
            motion_report: Some(ClipMotionReport { motion: true }),
        };
        assert_eq!(
            motion_reading(&block),
            Some(MotionReading { detected: true })
        );
        let invalid = ClipMotion {
            motion_valid: Some(false),
            ..block
        };
        assert_eq!(motion_reading(&invalid), None);
        assert_eq!(motion_reading(&ClipMotion::default()), None);
    }

    #[test]
    fn temperature_rounds_and_refuses_nonsense() {
        let block = ClipTemperature {
            temperature: Some(21.456),
            temperature_valid: Some(true),
            temperature_report: None,
        };
        assert_eq!(
            temperature_reading(&block),
            Some(TemperatureCelsius { celsius: 21.46 })
        );
        let reported = ClipTemperature {
            temperature_report: Some(ClipTemperatureReport { temperature: -4.0 }),
            ..block
        };
        assert_eq!(
            temperature_reading(&reported),
            Some(TemperatureCelsius { celsius: -4.0 })
        );
        for hostile in [f64::NAN, f64::INFINITY, 1e9, -273.2] {
            let bad = ClipTemperature {
                temperature: Some(hostile),
                temperature_valid: None,
                temperature_report: None,
            };
            assert_eq!(temperature_reading(&bad), None, "{hostile}");
        }
    }

    #[test]
    fn light_level_reads_as_lux() {
        let block = ClipLightLevel {
            light_level: Some(20_001),
            light_level_valid: Some(true),
            light_level_report: None,
        };
        assert_eq!(
            illuminance_reading(&block),
            Some(IlluminanceReading { lux: 100.0 })
        );
        let reported = ClipLightLevel {
            light_level_report: Some(ClipLightLevelReport { light_level: 0 }),
            ..block
        };
        assert_eq!(
            illuminance_reading(&reported),
            Some(IlluminanceReading { lux: 0.0 })
        );
        let huge = ClipLightLevel {
            light_level: Some(u32::MAX),
            ..ClipLightLevel::default()
        };
        assert_eq!(illuminance_reading(&huge), None);
    }

    #[test]
    fn battery_needs_a_level_or_a_state() {
        let both = ClipPowerState {
            battery_state: Some("low".to_string()),
            battery_level: Some(12),
        };
        assert_eq!(
            battery_reading(&both),
            Some(BatteryReading {
                level: Some(12.0),
                low: Some(true)
            })
        );
        let over = ClipPowerState {
            battery_state: Some("normal".to_string()),
            battery_level: Some(250),
        };
        assert_eq!(
            battery_reading(&over),
            Some(BatteryReading {
                level: None,
                low: Some(false)
            })
        );
        assert_eq!(battery_reading(&ClipPowerState::default()), None);
    }

    #[test]
    fn button_events_map_to_button_words_without_double_counting() {
        let press = |event: &str| ClipButton {
            last_event: None,
            button_report: Some(ClipButtonReport {
                event: event.to_string(),
            }),
        };
        let one = ButtonNumber::new(1);
        assert_eq!(
            button_press(&press("short_release"), one),
            Some(ButtonPress {
                action: "press".to_string(),
                button: Some(1)
            })
        );
        let mut down = press("initial_press");
        down.last_event = Some("short_release".to_string());
        assert_eq!(button_press(&down, one), None);
        assert_eq!(button_press(&press("bogus"), one), None);
        for (event, word) in [
            ("double_short_release", "double_press"),
            ("long_press", "long_press"),
            ("repeat", "hold_press"),
            ("long_release", "hold_release"),
        ] {
            let parsed = button_press(&press(event), None).unwrap();
            assert_eq!(parsed.action, word);
            assert!(wrath_adapter_sdk::schemas::BUTTON_ACTIONS.contains(&word));
            assert_eq!(parsed.button, None);
        }
        // `last_event` is the fallback when there is no report.
        let legacy = ClipButton {
            last_event: Some("short_release".to_string()),
            button_report: None,
        };
        assert_eq!(
            button_press(&legacy, None).map(|p| p.action),
            Some("press".to_string())
        );

        assert_eq!(ButtonNumber::new(0), None);
        assert_eq!(ButtonNumber::new(256), None);
        assert_eq!(ButtonNumber::new(4).map(ButtonNumber::get), Some(4));
    }

    #[test]
    fn contact_and_scene_status_parse_known_words_only() {
        let report = |state: &str| ClipContactReport {
            state: state.to_string(),
        };
        assert_eq!(
            contact_reading(&report("no_contact")),
            Some(ContactReading {
                open: true,
                contact: false
            })
        );
        assert_eq!(
            contact_reading(&report("contact")).map(|c| c.open),
            Some(false)
        );
        assert_eq!(contact_reading(&report("ajar")), None);

        let status = |active: &str| ClipSceneStatus {
            active: Some(active.to_string()),
        };
        assert_eq!(scene_active(&status("inactive")), Some(false));
        assert_eq!(scene_active(&status("static")), Some(true));
        assert_eq!(scene_active(&status("dynamic_palette")), Some(true));
        assert_eq!(scene_active(&status("mystery")), None);
        assert_eq!(scene_active(&ClipSceneStatus::default()), None);
    }

    #[test]
    fn gamut_prefers_the_explicit_triangle_then_the_named_type() {
        let xy = |x: f64, y: f64| ClipXy { x, y };
        let explicit = ClipColor {
            xy: Some(xy(0.3, 0.3)),
            gamut: Some(ClipGamut {
                red: xy(0.675, 0.322),
                green: xy(0.409, 0.518),
                blue: xy(0.167, 0.04),
            }),
            gamut_type: Some("C".to_string()),
        };
        assert_eq!(parse_gamut(&explicit), Some(ColorGamut::gamut_b()));
        let degenerate = ClipColor {
            gamut: Some(ClipGamut {
                red: xy(0.3, 0.3),
                green: xy(0.3, 0.3),
                blue: xy(0.3, 0.3),
            }),
            ..explicit.clone()
        };
        assert_eq!(parse_gamut(&degenerate), Some(ColorGamut::gamut_c()));
        let hostile = ClipColor {
            xy: Some(xy(5.0, -1.0)),
            gamut: None,
            gamut_type: Some("other".to_string()),
        };
        assert_eq!(parse_gamut(&hostile), None);
        assert_eq!(color_reading(&hostile), None);
        let red = color_reading(&ClipColor {
            xy: Some(xy(0.64, 0.33)),
            ..ClipColor::default()
        })
        .unwrap();
        assert!(red.hue < 1.0 || red.hue > 359.0, "{red:?}");
        assert!(red.saturation > 0.99, "{red:?}");
    }
}
