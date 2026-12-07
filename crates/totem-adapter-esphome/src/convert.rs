//! Pure conversions between ESPHome's wire units and Totem's normalized schemas.
//!
//! Nothing here touches I/O: colour (`color@1` hue and saturation against ESPHome's
//! normalized RGB channels), colour temperature (`color_temp@1` Kelvin against
//! mireds), number setpoints (`number@1` clamped and snapped to the node's
//! `min`/`max`/`step`), select options and fan speed levels. Every function is total:
//! non-finite input yields `None`, never a panic or a division by zero.

/// Highest Kelvin value accepted for `color_temp@1`.
pub const MAX_KELVIN: u32 = 20_000;
/// Lowest Kelvin value accepted for `color_temp@1`.
pub const MIN_KELVIN: u32 = 1_000;

/// Rounds to `places` decimal places, so values that crossed an `f32` wire compare cleanly.
pub fn round_to(value: f64, places: i32) -> f64 {
    let scale = 10f64.powi(places);
    (value * scale).round() / scale
}

/// Converts a hue (degrees, any finite value, wrapped into `0..360`) and a saturation
/// (`0.0..=1.0`) to normalized RGB channels at full value, the form ESPHome expects:
/// the brightest channel is `1.0` and the light's brightness stays separate.
pub fn hs_to_rgb(hue: f64, saturation: f64) -> Option<[f64; 3]> {
    if !hue.is_finite() || !saturation.is_finite() || !(0.0..=1.0).contains(&saturation) {
        return None;
    }
    let hue = hue.rem_euclid(360.0);
    let chroma = saturation;
    let sector = hue / 60.0;
    let x = chroma * (1.0 - ((sector % 2.0) - 1.0).abs());
    let (r, g, b) = match sector as u32 {
        0 => (chroma, x, 0.0),
        1 => (x, chroma, 0.0),
        2 => (0.0, chroma, x),
        3 => (0.0, x, chroma),
        4 => (x, 0.0, chroma),
        _ => (chroma, 0.0, x),
    };
    let m = 1.0 - chroma;
    Some([r + m, g + m, b + m])
}

/// Converts normalized RGB channels (each clamped into `0.0..=1.0`) to a hue in degrees
/// `0.0..360.0` and a saturation in `0.0..=1.0`. Brightness is dropped: it travels as
/// `brightness@1`. All-dark channels carry no colour and yield `None`.
pub fn rgb_to_hs(rgb: [f64; 3]) -> Option<(f64, f64)> {
    if rgb.iter().any(|channel| !channel.is_finite()) {
        return None;
    }
    let [r, g, b] = rgb.map(|channel| channel.clamp(0.0, 1.0));
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    if max <= 0.0 {
        return None;
    }
    let delta = max - min;
    let saturation = delta / max;
    let hue = if delta <= f64::EPSILON {
        0.0
    } else if max == r {
        60.0 * ((g - b) / delta).rem_euclid(6.0)
    } else if max == g {
        60.0 * ((b - r) / delta + 2.0)
    } else {
        60.0 * ((r - g) / delta + 4.0)
    };
    let hue = hue.rem_euclid(360.0);
    Some((hue, saturation.clamp(0.0, 1.0)))
}

/// Scales a normalized channel to `0..=255`.
pub fn channel_to_byte(channel: f64) -> u8 {
    if !channel.is_finite() {
        return 0;
    }
    (channel.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Converts Kelvin to mireds (`1_000_000 / K`), rounded, for Kelvin in
/// [`MIN_KELVIN`]`..=`[`MAX_KELVIN`].
pub fn kelvin_to_mireds(kelvin: u32) -> Option<u32> {
    if !(MIN_KELVIN..=MAX_KELVIN).contains(&kelvin) {
        return None;
    }
    Some((1_000_000.0 / f64::from(kelvin)).round() as u32)
}

/// Converts mireds to Kelvin, rounded, when the result lies in
/// [`MIN_KELVIN`]`..=`[`MAX_KELVIN`].
pub fn mireds_to_kelvin(mireds: f64) -> Option<u32> {
    if !mireds.is_finite() || mireds < 1.0 {
        return None;
    }
    let kelvin = 1_000_000.0 / mireds;
    if !kelvin.is_finite() || !(f64::from(MIN_KELVIN)..=f64::from(MAX_KELVIN)).contains(&kelvin) {
        return None;
    }
    Some(kelvin.round() as u32)
}

/// Clamps a mired value into the range a light advertised. A range that is missing,
/// inverted or not finite leaves the value as it is.
pub fn clamp_mireds(mireds: u32, min_mireds: f32, max_mireds: f32) -> u32 {
    let (min, max) = (f64::from(min_mireds), f64::from(max_mireds));
    if !min.is_finite() || !max.is_finite() || min < 1.0 || max < min {
        return mireds;
    }
    let low = min.ceil() as u32;
    let high = max.floor() as u32;
    if high < low {
        return mireds;
    }
    mireds.clamp(low, high)
}

/// Clamps `value` into a number entity's `min..=max` and snaps it to the nearest `step`
/// counted from `min`.
///
/// A bound that is not finite, or a `min` above `max`, is ignored; a step that is not a
/// positive finite number disables snapping. A snapped value that would land above `max`
/// steps down instead. `None` only for a non-finite `value`.
pub fn snap_number(value: f64, min: f32, max: f32, step: f32) -> Option<f64> {
    if !value.is_finite() {
        return None;
    }
    let (min, max, step) = (f64::from(min), f64::from(max), f64::from(step));
    let bounds = (min.is_finite() && max.is_finite() && min <= max).then_some((min, max));
    let mut out = match bounds {
        Some((low, high)) => value.clamp(low, high),
        None => value,
    };
    if step.is_finite() && step > 0.0 {
        let origin = bounds.map_or(0.0, |(low, _)| low);
        let steps = ((out - origin) / step).round();
        let mut snapped = origin + steps * step;
        if let Some((low, high)) = bounds {
            if snapped > high + step * 1e-9 {
                snapped -= step;
            }
            snapped = snapped.clamp(low, high);
        }
        out = snapped;
    }
    let out = round_to(out, 6);
    out.is_finite().then_some(out)
}

/// Returns the advertised option that `wanted` names exactly, or `None` when the select
/// does not offer it. Matching is exact: a select's options are its device's own words.
pub fn select_option<'a>(options: &'a [String], wanted: &str) -> Option<&'a str> {
    options
        .iter()
        .find(|option| option.as_str() == wanted)
        .map(String::as_str)
}

/// Converts a fan speed level (`1..=count`) to a percentage. `None` when the fan has no
/// speed levels or the level is out of range.
pub fn fan_level_to_percent(level: i32, count: i32) -> Option<f64> {
    if count <= 0 || level < 0 || level > count {
        return None;
    }
    Some(round_to(f64::from(level) * 100.0 / f64::from(count), 2))
}

/// Converts a percentage to the nearest fan speed level. Any speed above zero maps to at
/// least level `1` so a small request never turns the fan off by rounding.
pub fn fan_percent_to_level(percent: f64, count: i32) -> Option<i32> {
    if count <= 0 || !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
        return None;
    }
    if percent <= 0.0 {
        return Some(0);
    }
    let level = (percent / 100.0 * f64::from(count)).round() as i32;
    Some(level.clamp(1, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-6
    }

    #[test]
    fn primary_and_secondary_hues_map_to_exact_channels() {
        let cases = [
            (0.0, [1.0, 0.0, 0.0]),
            (60.0, [1.0, 1.0, 0.0]),
            (120.0, [0.0, 1.0, 0.0]),
            (180.0, [0.0, 1.0, 1.0]),
            (240.0, [0.0, 0.0, 1.0]),
            (300.0, [1.0, 0.0, 1.0]),
            (360.0, [1.0, 0.0, 0.0]),
            (-120.0, [0.0, 0.0, 1.0]),
        ];
        for (hue, want) in cases {
            let got = hs_to_rgb(hue, 1.0).unwrap();
            for (g, w) in got.iter().zip(want) {
                assert!(close(*g, w), "hue {hue}: {got:?} vs {want:?}");
            }
        }
        // No saturation is white.
        assert_eq!(hs_to_rgb(200.0, 0.0), Some([1.0, 1.0, 1.0]));
    }

    #[test]
    fn hue_and_saturation_roundtrip_through_rgb() {
        for hue_tenths in (0..3600).step_by(37) {
            let hue = f64::from(hue_tenths) / 10.0;
            for saturation in [0.05, 0.25, 0.5, 0.75, 1.0] {
                let rgb = hs_to_rgb(hue, saturation).unwrap();
                // Across the f32 wire, as ESPHome would carry it.
                let wire = rgb.map(|c| f64::from(c as f32));
                let (h, s) = rgb_to_hs(wire).unwrap();
                let dh = (h - hue).abs().min(360.0 - (h - hue).abs());
                assert!(dh < 0.01, "hue {hue} sat {saturation}: got {h}");
                assert!((s - saturation).abs() < 1e-5);
            }
        }
    }

    #[test]
    fn colour_conversion_rejects_invalid_input() {
        assert_eq!(hs_to_rgb(f64::NAN, 1.0), None);
        assert_eq!(hs_to_rgb(10.0, 1.5), None);
        assert_eq!(hs_to_rgb(10.0, -0.1), None);
        assert_eq!(hs_to_rgb(f64::INFINITY, 0.5), None);
        assert_eq!(rgb_to_hs([0.0, 0.0, 0.0]), None);
        assert_eq!(rgb_to_hs([f64::NAN, 0.0, 1.0]), None);
        // Channels outside the unit range are clamped, not trusted.
        let (h, s) = rgb_to_hs([2.0, -1.0, 0.0]).unwrap();
        assert!(close(h, 0.0) && close(s, 1.0));
        // Dimmed channels carry the same colour as full ones.
        let (h, s) = rgb_to_hs([0.5, 0.25, 0.0]).unwrap();
        assert!(close(h, 30.0) && close(s, 1.0));
        assert_eq!(channel_to_byte(1.0), 255);
        assert_eq!(channel_to_byte(0.5), 128);
        assert_eq!(channel_to_byte(f64::NAN), 0);
        assert_eq!(channel_to_byte(7.0), 255);
    }

    #[test]
    fn kelvin_and_mireds_convert_both_ways_without_dividing_by_zero() {
        assert_eq!(kelvin_to_mireds(4000), Some(250));
        assert_eq!(kelvin_to_mireds(2700), Some(370));
        assert_eq!(kelvin_to_mireds(6500), Some(154));
        assert_eq!(kelvin_to_mireds(0), None);
        assert_eq!(kelvin_to_mireds(999), None);
        assert_eq!(kelvin_to_mireds(20_001), None);
        assert_eq!(mireds_to_kelvin(250.0), Some(4000));
        assert_eq!(mireds_to_kelvin(153.0), Some(6536));
        assert_eq!(mireds_to_kelvin(0.0), None);
        assert_eq!(mireds_to_kelvin(-5.0), None);
        assert_eq!(mireds_to_kelvin(f64::NAN), None);
        assert_eq!(mireds_to_kelvin(f64::INFINITY), None);
        // 10 mireds is 100 000 K, outside any real light.
        assert_eq!(mireds_to_kelvin(10.0), None);
        for kelvin in (MIN_KELVIN..=MAX_KELVIN).step_by(97) {
            let mireds = kelvin_to_mireds(kelvin).unwrap();
            let back = mireds_to_kelvin(f64::from(mireds)).unwrap();
            // One mired of rounding is at most about 2% of Kelvin at the warm end.
            assert!(
                (f64::from(back) - f64::from(kelvin)).abs() / f64::from(kelvin) < 0.03,
                "{kelvin} K -> {mireds} -> {back}"
            );
        }
    }

    #[test]
    fn mireds_clamp_to_the_advertised_range_only_when_it_is_sane() {
        assert_eq!(clamp_mireds(100, 153.0, 500.0), 153);
        assert_eq!(clamp_mireds(600, 153.0, 500.0), 500);
        assert_eq!(clamp_mireds(250, 153.0, 500.0), 250);
        assert_eq!(clamp_mireds(100, 0.0, 0.0), 100);
        assert_eq!(clamp_mireds(100, 500.0, 153.0), 100);
        assert_eq!(clamp_mireds(100, f32::NAN, 500.0), 100);
        assert_eq!(clamp_mireds(100, 153.2, 153.4), 100);
    }

    #[test]
    fn numbers_clamp_to_bounds_and_snap_to_steps() {
        assert_eq!(snap_number(47.0, 10.0, 90.0, 5.0), Some(45.0));
        assert_eq!(snap_number(48.0, 10.0, 90.0, 5.0), Some(50.0));
        assert_eq!(snap_number(-3.0, 10.0, 90.0, 5.0), Some(10.0));
        assert_eq!(snap_number(1e9, 10.0, 90.0, 5.0), Some(90.0));
        // A max that is not on the step grid steps down instead of overshooting.
        assert_eq!(snap_number(99.0, 0.0, 99.0, 10.0), Some(90.0));
        // Steps count from min, not from zero.
        assert_eq!(snap_number(4.0, 1.0, 10.0, 2.0), Some(5.0));
        // Fractional steps survive without float noise.
        assert_eq!(snap_number(0.36, 0.0, 1.0, 0.1), Some(0.4));
        // No step: clamp only.
        assert_eq!(snap_number(3.3, 0.0, 10.0, 0.0), Some(3.3));
        // Broken bounds are ignored rather than trusted.
        assert_eq!(snap_number(7.0, 10.0, 0.0, 0.0), Some(7.0));
        assert_eq!(snap_number(7.0, f32::NAN, 10.0, 0.0), Some(7.0));
        assert_eq!(snap_number(7.0, 0.0, 10.0, f32::NAN), Some(7.0));
        assert_eq!(snap_number(7.0, 0.0, 10.0, -1.0), Some(7.0));
        assert_eq!(snap_number(f64::NAN, 0.0, 10.0, 1.0), None);
        assert_eq!(snap_number(f64::INFINITY, 0.0, 10.0, 1.0), None);
        // Negative ranges.
        assert_eq!(snap_number(-7.4, -10.0, -1.0, 0.5), Some(-7.5));
    }

    #[test]
    fn select_options_match_exactly() {
        let options = vec!["Low".to_string(), "Medium".to_string(), "High".to_string()];
        assert_eq!(select_option(&options, "Medium"), Some("Medium"));
        assert_eq!(select_option(&options, "medium"), None);
        assert_eq!(select_option(&options, ""), None);
        assert_eq!(select_option(&[], "Low"), None);
    }

    #[test]
    fn fan_speed_levels_and_percentages_convert_both_ways() {
        assert_eq!(fan_level_to_percent(0, 4), Some(0.0));
        assert_eq!(fan_level_to_percent(2, 4), Some(50.0));
        assert_eq!(fan_level_to_percent(3, 3), Some(100.0));
        assert_eq!(fan_level_to_percent(1, 3), Some(33.33));
        assert_eq!(fan_level_to_percent(5, 4), None);
        assert_eq!(fan_level_to_percent(-1, 4), None);
        assert_eq!(fan_level_to_percent(1, 0), None);
        assert_eq!(fan_percent_to_level(0.0, 4), Some(0));
        assert_eq!(fan_percent_to_level(1.0, 4), Some(1));
        assert_eq!(fan_percent_to_level(50.0, 4), Some(2));
        assert_eq!(fan_percent_to_level(100.0, 4), Some(4));
        assert_eq!(fan_percent_to_level(100.1, 4), None);
        assert_eq!(fan_percent_to_level(f64::NAN, 4), None);
        assert_eq!(fan_percent_to_level(50.0, 0), None);
        for count in 1..=10 {
            for level in 0..=count {
                let percent = fan_level_to_percent(level, count).unwrap();
                assert_eq!(fan_percent_to_level(percent, count), Some(level));
            }
        }
    }
}
