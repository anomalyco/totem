//! What a change waiting for approval will do, in words: `lock@1 {"locked": false}` reads
//! "Unlock".
//!
//! The hub says this itself in `GET /v1/approvals` (`change`), for the approvals it received.
//! An approval the app saw arrive live carries only the request, so the app words it here the
//! same way. Pure: no state, no I/O. Raw JSON is never the answer; an unfamiliar request reads
//! "Change settings".

use crate::devices::format::{temp, TempUnit};
use serde_json::Value;

/// The requested change in words, for the approval card.
pub fn change_words(unit: TempUnit, schema: &str, payload: &Value) -> String {
    let family = schema.split_once('@').map_or(schema, |(family, _)| family);
    let family = family.strip_suffix(".request").unwrap_or(family);
    let base = [".command", ".set", ".control"]
        .iter()
        .find_map(|suffix| family.strip_suffix(suffix))
        .unwrap_or(family);
    let field = |key: &str| payload.get(key);
    let words = match base {
        "lock" => field("locked").and_then(Value::as_bool).map(|locked| {
            if locked { "Lock" } else { "Unlock" }.to_owned()
        }).or_else(|| match field("action")?.as_str()? {
            "lock" => Some("Lock".into()),
            "unlock" => Some("Unlock".into()),
            _ => None,
        }),
        "cover" | "garage_door" | "blind" | "window_covering" =>
            crate::devices::command::CoverMove::parse(payload).map(|movement| movement.words("")),
        "brightness" => field("level").and_then(Value::as_f64).map(|level| {
            let pct = if schema == "brightness.request@1" { level } else { level * 100.0 };
            format!("Set brightness to {}%", pct.round())
        }),
        "security_system" | "alarm" => field("target_state")
            .or_else(|| field("mode"))
            .or_else(|| field("action"))
            .and_then(Value::as_str)
            .map(arm_words),
        "thermostat" | "climate" | "hvac" => {
            let mut parts = Vec::new();
            if let Some(mode) = field("mode").and_then(Value::as_str) {
                parts.push(format!("Switch to {}", mode.replace('_', " ")));
            }
            if let Some(c) = field("target_celsius").or_else(|| field("target_temp")).and_then(Value::as_f64) {
                let set = format!("set to {}", temp(c, unit));
                parts.push(if parts.is_empty() { capitalised(&set) } else { set });
            }
            (!parts.is_empty()).then(|| parts.join(", "))
        }
        "valve" => match field("action").and_then(Value::as_str) {
            Some("open") => Some("Open".to_owned()),
            Some("close" | "stop") => Some("Close".to_owned()),
            _ => field("active")
                .or_else(|| field("on"))
                .and_then(Value::as_bool)
                .map(|open| {
                    if open {
                        match field("set_duration_secs")
                            .or_else(|| field("set_duration"))
                            .and_then(Value::as_u64)
                            .filter(|s| *s >= 60)
                        {
                            Some(secs) => format!("Open for {} min", secs / 60),
                            None => "Open".to_owned(),
                        }
                    } else {
                        "Close".to_owned()
                    }
                })
                .or_else(|| {
                    field("position").and_then(Value::as_f64).map(|p| match percent(p) {
                        100 => "Open".to_owned(),
                        0 => "Close".to_owned(),
                        n => format!("Set to {n}%"),
                    })
                }),
        },
        "media_player" | "tv" => field("volume")
            .and_then(Value::as_f64)
            .map(|v| format!("Set volume to {}%", percent(v))),
        _ => None,
    };
    words
        .or_else(|| {
            field("on")
                .or_else(|| field("active"))
                .and_then(Value::as_bool)
                .map(|on| if on { "Turn on" } else { "Turn off" }.to_owned())
        })
        .unwrap_or_else(|| "Change settings".to_owned())
}

/// A level on the wire is a fraction (0.4) or already a percentage (40).
fn percent(level: f64) -> i64 {
    let scaled = if level <= 1.0 { level * 100.0 } else { level };
    scaled.round().clamp(0.0, 100.0) as i64
}

fn arm_words(word: &str) -> String {
    match word {
        "disarm" | "disarmed" | "off" => "Disarm".to_owned(),
        "armed_home" | "stay_armed" | "home" | "stay" => "Arm home".to_owned(),
        "armed_away" | "away_armed" | "away" | "arm" => "Arm away".to_owned(),
        "armed_night" | "night_armed" | "night" => "Arm night".to_owned(),
        _ => "Change the alarm".to_owned(),
    }
}

pub(crate) fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// "expires in 5 min", "expires in 45 s": how long an approval still waits from `now_ms`, in the
/// words `wrath approvals` uses. Read from the hub's own expiry, never from a time of day.
pub fn expires_in(expires_ms: u64, now_ms: u64) -> String {
    let left_ms = expires_ms.saturating_sub(now_ms);
    if left_ms == 0 {
        return "expires now".to_owned();
    }
    let secs = left_ms.div_ceil(1_000);
    if secs >= 60 {
        format!("expires in {} min", secs.div_ceil(60))
    } else {
        format!("expires in {secs} s")
    }
}

/// Unix milliseconds of an RFC 3339 timestamp such as `2026-12-06T02:24:10.697706Z`.
pub fn timestamp_ms(ts: &str) -> Option<u64> {
    let minutes = crate::activity::utc_minutes(ts)?;
    let secs: u64 = ts.get(17..19)?.parse().ok()?;
    let millis = match ts.get(19..20) {
        Some(".") => {
            let digits: String = ts[20..].chars().take_while(char::is_ascii_digit).take(3).collect();
            format!("{digits:0<3}").parse::<u64>().ok()?
        }
        _ => 0,
    };
    u64::try_from(minutes).ok().map(|m| m * 60_000 + secs * 1_000 + millis)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn common_changes_read_as_words() {
        let unit = TempUnit::default();
        assert_eq!(change_words(unit, "brightness.request@1", &json!({"level":1})), "Set brightness to 1%");
        assert_eq!(change_words(unit, "brightness@1", &json!({"level":1})), "Set brightness to 100%");
        assert_eq!(change_words(unit, "blind@1", &json!({"target_position":0.4})), "Move to 40%");
        assert_eq!(change_words(unit, "cover.request@1", &json!({"action":"stop"})), "Stop");
        assert_eq!(change_words(TempUnit::default(), "lock@1", &json!({ "locked": false })), "Unlock");
        assert_eq!(change_words(TempUnit::default(), "lock.request@1", &json!({ "locked": true })), "Lock");
        assert_eq!(change_words(TempUnit::default(), "cover@1", &json!({ "position": 1.0 })), "Open");
        assert_eq!(change_words(TempUnit::default(), "cover@1", &json!({ "position": 0.0 })), "Close");
        assert_eq!(change_words(TempUnit::default(), "blind@1", &json!({ "position": 0.4 })), "Move to 40%");
        assert_eq!(change_words(TempUnit::default(), "garage_door.request@1", &json!({ "action": "open" })), "Open");
        assert_eq!(change_words(TempUnit::default(), "brightness@1", &json!({ "level": 0.4 })), "Set brightness to 40%");
        assert_eq!(change_words(TempUnit::default(), "brightness.request@1", &json!({ "level": 40 })), "Set brightness to 40%");
        assert_eq!(change_words(TempUnit::default(), "switch.request@1", &json!({ "on": false })), "Turn off");
        assert_eq!(change_words(TempUnit::default(), "security_system@1", &json!({ "target_state": "disarmed" })), "Disarm");
        assert_eq!(
            change_words(TempUnit::Celsius, "thermostat.request@1", &json!({ "mode": "heat", "target_celsius": 21.5 })),
            "Switch to heat, set to 21.5°C"
        );
        assert_eq!(change_words(TempUnit::default(), "thermostat@1", &json!({ "target_celsius": 20 })), "Set to 68°F");
        assert_eq!(change_words(TempUnit::default(), "valve@1", &json!({ "active": true, "set_duration_secs": 600 })), "Open for 10 min");
        assert_eq!(change_words(TempUnit::default(), "valve@1", &json!({ "active": false })), "Close");
        assert_eq!(change_words(TempUnit::default(), "valve@1", &json!({ "action": "open" })), "Open");
    }

    #[test]
    fn anything_else_never_shows_raw_json() {
        let words = change_words(TempUnit::default(), "odd.thing@1", &json!({ "x": { "y": 1 } }));
        assert_eq!(words, "Change settings");
        assert!(!change_words(TempUnit::default(), "lock@1", &json!({})).contains('{'));
    }
}
