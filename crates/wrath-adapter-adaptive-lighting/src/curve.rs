//! Pure circadian curve maths.
//!
//! The only solar signal the adapter needs is elevation. A smoothstep maps elevation onto a
//! `0.0..=1.0` daylight progress, and the configured warm/cool ends turn that progress into a
//! brightness level and a Kelvin target. The functions here are plain arithmetic: no clock,
//! no bus, no allocation, no interior mutability.
//!
//! # Direction and offsets
//!
//! Elevation alone cannot say whether the sun is rising or setting, so the reducer remembers
//! the previous measurement and passes the direction in. A positive sunrise offset raises the
//! elevation at which the morning ramp begins (the ramp starts later); a positive sunset offset
//! lowers the elevation at which the evening ramp ends (dimming starts later). One minute of
//! offset is treated as [`SUN_ELEVATION_DEGREES_PER_MINUTE`] of solar travel. This is a
//! deliberately simple phase model for a controller, not an ephemeris: the Sun adapter owns
//! the astronomy, and this module only needs a monotone curve.

use wrath_adapter_sdk::traits::Kelvin;

use crate::config::{CircadianCurve, SleepConfig};

/// Elevation at which the night end of the curve is reached.
pub const BASE_LOW_ELEVATION_DEG: f64 = -6.0;

/// Elevation at which the day end of the curve is reached.
pub const BASE_HIGH_ELEVATION_DEG: f64 = 24.0;

/// Degrees of solar elevation treated as one minute of phase offset.
pub const SUN_ELEVATION_DEGREES_PER_MINUTE: f64 = 0.15;

/// Smallest solar elevation a sample may carry.
pub const MIN_ELEVATION_DEG: f64 = -90.0;

/// Largest solar elevation a sample may carry.
pub const MAX_ELEVATION_DEG: f64 = 90.0;

/// The target a light should be at right now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CircadianTarget {
    /// Normalised brightness in `0.0..=1.0`.
    pub brightness: f64,
    /// Colour temperature in Kelvin.
    pub kelvin: u32,
    /// Daylight progress in `0.0..=1.0`, where `0.0` is night and `1.0` is full day.
    pub progress: f64,
}

/// Classic cubic smoothstep with clamping, safe for any finite edge order.
///
/// Returns `0.0` when `x <= edge0`, `1.0` when `x >= edge1`, and a smooth Hermite curve between
/// them. When the two edges are equal the function degrades to a step without dividing by zero.
pub fn smoothstep(edge0: f64, edge1: f64, x: f64) -> f64 {
    if !edge0.is_finite() || !edge1.is_finite() || !x.is_finite() {
        return 0.0;
    }
    if edge0 == edge1 {
        return if x < edge0 { 0.0 } else { 1.0 };
    }
    let (low, high, value) = if edge0 < edge1 {
        (edge0, edge1, x)
    } else {
        (edge1, edge0, edge0 + edge1 - x)
    };
    let t = ((value - low) / (high - low)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Returns the elevation window used for `ascending`, after applying the configured offsets.
///
/// * Rising: the morning start moves up by the sunrise offset.
/// * Setting: the evening end moves down by the sunset offset.
/// * Unknown first sample: the two offsets are averaged so a symmetric curve stays symmetric.
pub fn elevation_window(ascending: Option<bool>, curve: &CircadianCurve) -> (f64, f64) {
    let rise = curve.sunrise_offset_minutes as f64 * SUN_ELEVATION_DEGREES_PER_MINUTE;
    let set = curve.sunset_offset_minutes as f64 * SUN_ELEVATION_DEGREES_PER_MINUTE;
    let low = match ascending {
        Some(true) => BASE_LOW_ELEVATION_DEG + rise,
        Some(false) => BASE_LOW_ELEVATION_DEG - set,
        None => BASE_LOW_ELEVATION_DEG + (rise - set) / 2.0,
    };
    // Keep a real ramp even at the extreme end of the allowed offsets.
    let low = low.clamp(MIN_ELEVATION_DEG, BASE_HIGH_ELEVATION_DEG - 1.0);
    (low, BASE_HIGH_ELEVATION_DEG)
}

/// Maps a solar elevation onto daylight progress in `0.0..=1.0`.
pub fn solar_progress(elevation_deg: f64, ascending: Option<bool>, curve: &CircadianCurve) -> f64 {
    let (low, high) = elevation_window(ascending, curve);
    smoothstep(low, high, elevation_deg)
}

/// Maps daylight progress onto a Kelvin target, rounded to the nearest Kelvin.
pub fn kelvin_for_progress(progress: f64, curve: &CircadianCurve) -> u32 {
    let progress = progress.clamp(0.0, 1.0);
    let span = f64::from(curve.max_kelvin) - f64::from(curve.min_kelvin);
    let kelvin = f64::from(curve.min_kelvin) + progress * span;
    kelvin.round().clamp(0.0, f64::from(u32::MAX)) as u32
}

/// Maps daylight progress onto a brightness level, rounded to three decimals so equal
/// observations produce byte-identical payloads.
pub fn brightness_for_progress(progress: f64, curve: &CircadianCurve) -> f64 {
    let progress = progress.clamp(0.0, 1.0);
    let level = curve.min_brightness + progress * (curve.max_brightness - curve.min_brightness);
    round_to(level, 3).clamp(0.0, 1.0)
}

/// Computes the target for one observation.
///
/// Sleep mode short-circuits the curve entirely, so a sleeping home keeps the configured sleep
/// level and colour regardless of the sun.
pub fn circadian_target(
    elevation_deg: f64,
    ascending: Option<bool>,
    sleep_mode: bool,
    curve: &CircadianCurve,
    sleep: &SleepConfig,
) -> CircadianTarget {
    if sleep_mode {
        return CircadianTarget {
            brightness: round_to(sleep.brightness, 3).clamp(0.0, 1.0),
            kelvin: sleep.kelvin,
            progress: 0.0,
        };
    }
    let progress = solar_progress(elevation_deg, ascending, curve);
    CircadianTarget {
        brightness: brightness_for_progress(progress, curve),
        kelvin: kelvin_for_progress(progress, curve),
        progress: round_to(progress, 4),
    }
}

/// Clamps a Kelvin temperature to the shared `color_temp@1` schema range.
pub(crate) fn clamp_kelvin(kelvin: u32) -> Kelvin {
    let clamped = kelvin.clamp(u32::from(Kelvin::MIN), u32::from(Kelvin::MAX)) as u16;
    Kelvin::try_new(clamped).expect("clamped within Kelvin::MIN..=Kelvin::MAX")
}

/// Returns the rounded mired value for a Kelvin temperature, clamped to the schema's legal range.
pub fn kelvin_to_mireds(kelvin: u32) -> u32 {
    u32::from(clamp_kelvin(kelvin).to_mireds().as_u16())
}

/// Rounds `value` to `decimals` decimal places.
fn round_to(value: f64, decimals: u32) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    let factor = 10_f64.powi(decimals as i32);
    (value * factor).round() / factor
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        DEFAULT_MAX_BRIGHTNESS, DEFAULT_MAX_KELVIN, DEFAULT_MIN_BRIGHTNESS, DEFAULT_MIN_KELVIN,
        DEFAULT_SLEEP_BRIGHTNESS, DEFAULT_SLEEP_KELVIN,
    };

    fn curve() -> CircadianCurve {
        CircadianCurve::default()
    }

    fn sleep() -> SleepConfig {
        SleepConfig::default()
    }

    #[test]
    fn smoothstep_is_clamped_and_monotone() {
        assert_eq!(smoothstep(-6.0, 24.0, -30.0), 0.0);
        assert_eq!(smoothstep(-6.0, 24.0, 60.0), 1.0);
        assert!(smoothstep(-6.0, 24.0, 0.0) > 0.0);
        assert!(smoothstep(-6.0, 24.0, 0.0) < 0.5);
        assert_eq!(smoothstep(-6.0, 24.0, 9.0), 0.5);
        assert_eq!(smoothstep(0.0, 0.0, -1.0), 0.0);
        assert_eq!(smoothstep(0.0, 0.0, 1.0), 1.0);
    }

    #[test]
    fn night_is_warm_and_dim_and_day_is_cool_and_bright() {
        let night = circadian_target(-20.0, Some(false), false, &curve(), &sleep());
        assert_eq!(night.progress, 0.0);
        assert_eq!(night.kelvin, DEFAULT_MIN_KELVIN);
        assert_eq!(night.brightness, DEFAULT_MIN_BRIGHTNESS);

        let day = circadian_target(60.0, Some(true), false, &curve(), &sleep());
        assert_eq!(day.progress, 1.0);
        assert_eq!(day.kelvin, DEFAULT_MAX_KELVIN);
        assert_eq!(day.brightness, DEFAULT_MAX_BRIGHTNESS);
    }

    #[test]
    fn progress_increases_with_elevation() {
        let mut previous = -1.0;
        for elevation in [-30.0, -10.0, -2.0, 4.0, 10.0, 20.0, 40.0] {
            let progress = solar_progress(elevation, Some(true), &curve());
            assert!(progress >= previous, "{elevation}: {progress} < {previous}");
            previous = progress;
        }
    }

    #[test]
    fn sunrise_offset_delays_the_morning_ramp() {
        let base = CircadianCurve::default();
        let delayed = CircadianCurve {
            sunrise_offset_minutes: 60,
            ..CircadianCurve::default()
        };
        let elevation = 0.0;
        assert!(
            solar_progress(elevation, Some(true), &delayed)
                < solar_progress(elevation, Some(true), &base)
        );
    }

    #[test]
    fn sunset_offset_delays_the_evening_dim() {
        let base = CircadianCurve::default();
        let delayed = CircadianCurve {
            sunset_offset_minutes: 60,
            ..CircadianCurve::default()
        };
        let elevation = 0.0;
        assert!(
            solar_progress(elevation, Some(false), &delayed)
                > solar_progress(elevation, Some(false), &base)
        );
    }

    #[test]
    fn sleep_mode_overrides_the_curve() {
        let target = circadian_target(60.0, Some(true), true, &curve(), &sleep());
        assert_eq!(target.kelvin, DEFAULT_SLEEP_KELVIN);
        assert_eq!(target.brightness, DEFAULT_SLEEP_BRIGHTNESS);
        assert_eq!(target.progress, 0.0);
    }

    #[test]
    fn kelvin_and_brightness_round_trip_the_curve() {
        for (progress, expected) in [(0.0, 2_200), (0.5, 3_850), (1.0, 5_500)] {
            assert_eq!(kelvin_for_progress(progress, &curve()), expected);
        }
        assert_eq!(brightness_for_progress(0.0, &curve()), 0.2);
        assert_eq!(brightness_for_progress(0.5, &curve()), 0.6);
        assert_eq!(brightness_for_progress(1.0, &curve()), 1.0);
    }

    #[test]
    fn mireds_stay_inside_the_schema_range() {
        assert_eq!(kelvin_to_mireds(2_200), 455);
        assert_eq!(kelvin_to_mireds(5_500), 182);
        assert_eq!(kelvin_to_mireds(20_000), 50);
        assert_eq!(kelvin_to_mireds(1_000), 1_000);
        assert_eq!(kelvin_to_mireds(0), 1_000);
        assert_eq!(kelvin_to_mireds(100_000), 50);
        for raw in Kelvin::MIN..=Kelvin::MAX {
            let expected = u32::from(Kelvin::try_new(raw).unwrap().to_mireds().as_u16());
            assert_eq!(kelvin_to_mireds(u32::from(raw)), expected, "kelvin={raw}");
        }
    }
}
