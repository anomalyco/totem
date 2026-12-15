//! A device's latest report in a few plain words, for routine summaries.

use crate::format::{temp, TempUnit};
use serde_json::Value;

/// Capitalizes the first ASCII letter of a state word (`"heat"` -> `"Heat"`, `"closed"` -> `"Closed"`).
pub fn title_case_word(raw: &str) -> String {
    let mut chars = raw.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// Human-readable one-line summary of a JSON payload for event rows and generic schemas.
pub fn summarize_payload(schema: &str, payload: &Value, unit: TempUnit) -> String {
    match schema {
        "switch@1" => match payload.get("on").and_then(Value::as_bool) {
            Some(true) => "On".to_owned(),
            Some(false) => "Off".to_owned(),
            None => human_fallback_value(payload, unit),
        },
        "brightness@1" => match payload.get("level").and_then(Value::as_f64) {
            Some(level) => format!("{:.0}%", (level.clamp(0.0, 1.0) * 100.0).round()),
            None => human_fallback_value(payload, unit),
        },
        "temperature@1" => match payload.get("celsius").and_then(Value::as_f64) {
            Some(c) => temp(c, unit),
            None => human_fallback_value(payload, unit),
        },
        "humidity@1" => match payload.get("percent").and_then(Value::as_f64) {
            Some(p) => format!("{p:.0}% RH"),
            None => human_fallback_value(payload, unit),
        },
        "thermostat@1" => {
            let mut parts = Vec::new();
            if let Some(mode) = payload.get("mode").and_then(Value::as_str) {
                parts.push(title_case_word(mode));
            }
            if let Some(target) = payload.get("target_celsius").and_then(Value::as_f64) {
                parts.push(format!("set {}", temp(target, unit)));
            }
            if let Some(current) = payload.get("current_celsius").and_then(Value::as_f64) {
                parts.push(format!("now {}", temp(current, unit)));
            }
            if parts.is_empty() {
                human_fallback_value(payload, unit)
            } else {
                parts.join(", ")
            }
        }
        "lock@1" => match payload.get("locked").and_then(Value::as_bool) {
            Some(true) => "Locked".to_owned(),
            Some(false) => "Unlocked".to_owned(),
            None => human_fallback_value(payload, unit),
        },
        "cover@1" => {
            let state = payload.get("state").and_then(Value::as_str);
            let pos = payload.get("position").and_then(Value::as_f64);
            match (state, pos) {
                (Some(s), Some(p)) => format!(
                    "{}, {:.0}%",
                    title_case_word(s),
                    (p.clamp(0.0, 1.0) * 100.0).round()
                ),
                (Some(s), None) => title_case_word(s),
                (None, Some(p)) => format!("{:.0}%", (p.clamp(0.0, 1.0) * 100.0).round()),
                (None, None) => human_fallback_value(payload, unit),
            }
        }
        "motion@1" => match payload.get("detected").and_then(Value::as_bool) {
            Some(true) => "Motion".to_owned(),
            Some(false) => "Clear".to_owned(),
            None => human_fallback_value(payload, unit),
        },
        "occupancy@1" => match payload.get("occupied").and_then(Value::as_bool) {
            Some(true) => "Occupied".to_owned(),
            Some(false) => "Vacant".to_owned(),
            None => human_fallback_value(payload, unit),
        },
        "contact@1" => match payload.get("open").and_then(Value::as_bool) {
            Some(true) => "Open".to_owned(),
            Some(false) => "Closed".to_owned(),
            None => human_fallback_value(payload, unit),
        },
        "grant.ask@1" => {
            let path = payload.get("path").and_then(Value::as_str).unwrap_or("?");
            let sch = payload.get("schema").and_then(Value::as_str).unwrap_or("?");
            format!("Ask {sch} on {path}")
        }
        "grant.approved@1" => "Approved".to_owned(),
        "grant.denied@1" => "Denied".to_owned(),
        "power@1" => match payload.get("watts").and_then(Value::as_f64) {
            Some(watts) => format!("{watts:.0} W"),
            None => human_fallback_value(payload, unit),
        },
        "energy@1" => match payload.get("kwh").and_then(Value::as_f64) {
            Some(kwh) => format!("{kwh:.1} kWh"),
            None => human_fallback_value(payload, unit),
        },
        "weather@1" => {
            let mut parts = Vec::new();
            if let Some(c) = payload.get("temperature_c").and_then(Value::as_f64) {
                parts.push(temp(c, unit));
            }
            if let Some(condition) = payload.get("condition").and_then(Value::as_str)
                && !condition.trim().is_empty()
            {
                parts.push(title_case_word(condition.trim()));
            }
            if let Some(h) = payload.get("humidity_pct").and_then(Value::as_f64) {
                parts.push(format!("{h:.0}%"));
            }
            if parts.is_empty() {
                human_fallback_value(payload, unit)
            } else {
                parts.join(", ")
            }
        }
        "state@1" => human_fallback_value(payload, unit),
        _ => human_fallback_value(payload, unit),
    }
}

/// Extracts a short, human-readable value from any generic payload without ever dumping raw JSON.
pub fn human_fallback_value(payload: &Value, unit: TempUnit) -> String {
    if let Some(s) = payload.as_str() {
        return truncate_human(title_case_word(s.trim()), 24);
    }
    if let Some(b) = payload.as_bool() {
        return if b { "On" } else { "Off" }.to_owned();
    }
    if let Some(n) = payload.as_f64() {
        return format!("{n:.1}");
    }
    if let Some(obj) = payload.as_object() {
        for key in ["state", "status", "value", "label", "mode"] {
            if let Some(v) = obj.get(key) {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with('{') && !trimmed.starts_with('[') {
                        return truncate_human(title_case_word(trimmed), 24);
                    }
                } else if let Some(b) = v.as_bool() {
                    return if b { "On" } else { "Off" }.to_owned();
                } else if let Some(n) = v.as_f64() {
                    return format!("{n:.1}");
                }
            }
        }
        if let Some(on) = obj.get("on").and_then(Value::as_bool) {
            return if on { "On" } else { "Off" }.to_owned();
        }
        if let Some(c) = obj.get("celsius").and_then(Value::as_f64) {
            return temp(c, unit);
        }
        if let Some(p) = obj.get("percent").and_then(Value::as_f64) {
            return format!("{p:.0}%");
        }
    }
    NO_DATA.to_owned()
}

/// What a missing reading says: never a lone dash, never a made-up Off or Closed.
pub const NO_DATA: &str = "No data";

pub fn truncate_human(s: String, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s
    } else {
        let head: String = chars[..max_chars.saturating_sub(1)].iter().collect();
        format!("{head}…")
    }
}

pub fn compact_json(v: &Value) -> String {
    let raw = serde_json::to_string(v).unwrap_or_default();
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() > 64 {
        let prefix: String = chars[..61].iter().collect();
        format!("{prefix}…")
    } else {
        raw
    }
}

