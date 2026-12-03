//! Pure normalisation of bus Fact payloads into [`Observation`] values.
//!
//! Devices on a Totem bus describe themselves through several versioned schemas: `switch@1`
//! carries `on`, `brightness@1` carries `level`, `color_temp@1` carries `kelvin`, and media,
//! climate and vacuum adapters carry a `state` (or `mode`/`action`) word. This module reads
//! whichever of those fields a payload actually has and returns a bounded, canonical set of
//! observations. It never looks at the schema name, so a new vendor adapter that reuses a
//! standard field is understood without a code change, and a payload with no recognisable
//! field simply yields nothing.

use serde_json::{Map, Value};

use crate::model::{MAX_KELVIN, MIN_KELVIN};
use crate::reducer::Observation;

/// Maximum length, in bytes, of a state word kept from a payload.
pub const MAX_STATE_WORD_LEN: usize = 32;

/// Extracts every recognisable observation from one Fact payload.
///
/// The order is stable: on/off, level, colour temperature, state word, then a direct wattage.
/// Non-finite numbers and implausible temperatures are dropped rather than clamped into a
/// misleading reading; a level is clamped to `0.0..=1.0` because it is a ratio by definition.
pub fn observations(payload: &Value) -> Vec<Observation> {
    let Some(object) = payload.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(on) = object.get("on").and_then(Value::as_bool) {
        out.push(Observation::On(on));
    }
    if let Some(level) = read_level(object) {
        out.push(Observation::Level(level));
    }
    if let Some(kelvin) = read_kelvin(object) {
        out.push(Observation::Kelvin(kelvin));
    }
    if let Some(state) = read_state(object) {
        out.push(Observation::State(state));
    }
    if let Some(watts) = object
        .get("watts")
        .and_then(Value::as_f64)
        .filter(|watts| watts.is_finite())
    {
        out.push(Observation::Watts(watts));
    }
    out
}

/// Reads a luminance or speed ratio from the first recognised field.
///
/// A normalised `level` (`0.0..=1.0`) wins; then `brightness_pct`/`percentage` (`0..=100`);
/// then a raw `brightness` on the conventional `0..=255` scale. The result is clamped.
fn read_level(object: &Map<String, Value>) -> Option<f64> {
    let raw = if let Some(level) = object.get("level").and_then(Value::as_f64) {
        level
    } else if let Some(percent) = object
        .get("brightness_pct")
        .or_else(|| object.get("percentage"))
        .and_then(Value::as_f64)
    {
        percent / 100.0
    } else {
        object.get("brightness").and_then(Value::as_f64)? / 255.0
    };
    raw.is_finite().then(|| raw.clamp(0.0, 1.0))
}

/// Reads a correlated colour temperature, accepting Kelvin or mireds.
fn read_kelvin(object: &Map<String, Value>) -> Option<u32> {
    if let Some(kelvin) = object.get("kelvin").and_then(Value::as_f64) {
        return plausible_kelvin(kelvin);
    }
    if let Some(mireds) = object.get("mireds").and_then(Value::as_f64) {
        return mireds_to_kelvin(mireds);
    }
    // Several adapters publish `color_temp` as mireds (Home Assistant's native unit) while a
    // few publish Kelvin; the magnitude distinguishes them unambiguously.
    let value = object.get("color_temp").and_then(Value::as_f64)?;
    if (50.0..=1_000.0).contains(&value) {
        mireds_to_kelvin(value)
    } else {
        plausible_kelvin(value)
    }
}

/// Converts mireds to Kelvin, rounding to the nearest Kelvin.
fn mireds_to_kelvin(mireds: f64) -> Option<u32> {
    if !mireds.is_finite() || mireds <= 0.0 {
        return None;
    }
    plausible_kelvin(1_000_000.0 / mireds)
}

/// Keeps a Kelvin value only when it is integral enough and inside the model bounds.
fn plausible_kelvin(kelvin: f64) -> Option<u32> {
    if !kelvin.is_finite() {
        return None;
    }
    let rounded = kelvin.round();
    if !(f64::from(MIN_KELVIN)..=f64::from(MAX_KELVIN)).contains(&rounded) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(rounded as u32)
}

/// Reads a normalised state word from the first recognised field.
fn read_state(object: &Map<String, Value>) -> Option<String> {
    let raw = ["state", "mode", "action", "preset"]
        .iter()
        .find_map(|field| object.get(*field).and_then(Value::as_str))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.len() <= MAX_STATE_WORD_LEN {
        return Some(lowered);
    }
    Some(lowered.chars().take(MAX_STATE_WORD_LEN).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn switch_payload_yields_on() {
        assert_eq!(
            observations(&json!({ "on": true })),
            vec![Observation::On(true)]
        );
    }

    #[test]
    fn brightness_payload_yields_a_clamped_level() {
        assert_eq!(
            observations(&json!({ "level": 0.25 })),
            vec![Observation::Level(0.25)]
        );
        assert_eq!(
            observations(&json!({ "level": 4.0 })),
            vec![Observation::Level(1.0)]
        );
        assert_eq!(
            observations(&json!({ "brightness_pct": 50 })),
            vec![Observation::Level(0.5)]
        );
        assert_eq!(
            observations(&json!({ "percentage": 25 })),
            vec![Observation::Level(0.25)]
        );
        assert_eq!(
            observations(&json!({ "brightness": 255 })),
            vec![Observation::Level(1.0)]
        );
    }

    #[test]
    fn colour_temperature_accepts_kelvin_mireds_and_the_legacy_field() {
        assert_eq!(
            observations(&json!({ "kelvin": 2700 })),
            vec![Observation::Kelvin(2_700)]
        );
        assert_eq!(
            observations(&json!({ "mireds": 370 })),
            vec![Observation::Kelvin(2_703)]
        );
        assert_eq!(
            observations(&json!({ "color_temp": 370 })),
            vec![Observation::Kelvin(2_703)]
        );
        assert_eq!(
            observations(&json!({ "color_temp": 2700 })),
            vec![Observation::Kelvin(2_700)]
        );
        assert!(observations(&json!({ "kelvin": 10 })).is_empty());
    }

    #[test]
    fn media_state_is_lower_cased_and_bounded() {
        assert_eq!(
            observations(&json!({ "state": " Playing " })),
            vec![Observation::State("playing".to_owned())]
        );
        assert_eq!(
            observations(&json!({ "mode": "HEAT" })),
            vec![Observation::State("heat".to_owned())]
        );
        let long = "A".repeat(100);
        let parsed = observations(&json!({ "state": long }));
        match &parsed[0] {
            Observation::State(word) => assert_eq!(word.len(), MAX_STATE_WORD_LEN),
            other => panic!("expected a state word, got {other:?}"),
        }
    }

    #[test]
    fn a_light_state_payload_yields_all_three_signals() {
        let parsed = observations(&json!({
            "on": true,
            "brightness": 128,
            "color_temp": 370,
            "retained": true
        }));
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], Observation::On(true));
        assert!(matches!(parsed[1], Observation::Level(level) if (level - 0.502).abs() < 1e-3));
        assert_eq!(parsed[2], Observation::Kelvin(2_703));
    }

    #[test]
    fn direct_power_and_empty_payloads_are_handled() {
        assert_eq!(
            observations(&json!({ "watts": 12.5 })),
            vec![Observation::Watts(12.5)]
        );
        assert!(observations(&json!({ "unrelated": 1 })).is_empty());
        assert!(observations(&json!("not an object")).is_empty());
        assert!(observations(&json!({ "watts": "twelve" })).is_empty());
    }
}
