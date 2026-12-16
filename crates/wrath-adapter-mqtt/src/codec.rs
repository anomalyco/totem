//! The pure MQTT codec: what a discovered entity's MQTT messages mean in Wrath's standard
//! traits, and what MQTT messages a Wrath request turns into.
//!
//! Nothing here does I/O. The adapter shell feeds it a parsed [`DiscoveryConfig`], the
//! entity's cached state, and one inbound MQTT publish or one bus request, and publishes or
//! emits what comes back.
//!
//! # Traits
//!
//! | HA component | Wrath traits |
//! | --- | --- |
//! | `light` | `switch@1`, `brightness@1`, `color_temp@1`, `color@1` |
//! | `switch` | `switch@1` |
//! | `fan` | `fan@1` |
//! | `cover` | `cover@1` (Critical) |
//! | `lock` | `lock@1` (Critical) |
//! | `valve` | `valve@1` (Critical) |
//! | `alarm_control_panel` | `security_system@1` (Critical) |
//! | `climate` | `thermostat@1` |
//! | `humidifier` | `switch@1`, `humidity@1`, `mqtt.humidifier@1` |
//! | `sensor` | `temperature@1`, `humidity@1`, `power@1`, `energy@1`, `battery@1`, `illuminance@1` by device class |
//! | `binary_sensor` | `motion@1`, `occupancy@1`, `contact@1`, `leak@1`, `smoke@1`, `co@1`, `battery@1` by device class |
//! | `number`, `select`, `scene` | `mqtt.number@1`, `mqtt.select@1`, `mqtt.scene@1` |
//!
//! # Safety
//!
//! A Critical entity (lock, cover, valve, alarm) accepts only its Critical trait, never an
//! older MQTT-only request schema, and a write to it never reports the state it asked for:
//! only the device's own report does.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Map, Value};
use wrath_adapter_sdk::schemas as sdk;
use wrath_adapter_sdk::wrath_core::SchemaName;

use crate::discovery::{AvailabilityMode, DiscoveryComponent, DiscoveryConfig};
use crate::schemas;
use crate::template::{evaluate_value_template, render_command_template};
use crate::transport::{MqttMessage, QoS};

/// One normalized observation: a schema and its payload.
#[derive(Debug, Clone, PartialEq)]
pub struct Projection {
    pub schema: SchemaName,
    pub payload: Value,
}

impl Projection {
    fn new(schema: SchemaName, payload: Value) -> Self {
        Self { schema, payload }
    }
}

/// What a request turns into: the MQTT messages to publish, and the state to report once they
/// are published when the entity reports no state of its own (never for a Critical entity).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Encoded {
    pub messages: Vec<MqttMessage>,
    pub optimistic: Vec<Projection>,
}

/// Why a request could not be turned into MQTT messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandError {
    /// A code from `wrath_core::answer` (`unsupported_command`, `invalid_payload`,
    /// `out_of_range`, `not_supported`).
    pub code: &'static str,
    pub message: String,
}

impl CommandError {
    fn unsupported(message: impl Into<String>) -> Self {
        Self {
            code: "unsupported_command",
            message: message.into(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: "invalid_payload",
            message: message.into(),
        }
    }

    fn out_of_range(message: impl Into<String>) -> Self {
        Self {
            code: "out_of_range",
            message: message.into(),
        }
    }

    fn not_supported(message: impl Into<String>) -> Self {
        Self {
            code: "not_supported",
            message: message.into(),
        }
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CommandError {}

/// Whether a write to `component` opens a door, gate, valve or the alarm.
pub fn is_critical(component: DiscoveryComponent) -> bool {
    component.is_critical()
}

/// What a light can do beyond on and off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LightCaps {
    pub brightness: bool,
    pub color_temp: bool,
    pub color: bool,
}

/// Reads a light's capabilities from its discovery payload.
pub fn light_caps(config: &DiscoveryConfig) -> LightCaps {
    match config.light_schema.as_str() {
        "json" => {
            let modes = config.option_strings("supported_color_modes");
            let has = |m: &str| modes.iter().any(|x| x == m);
            let flag = |k: &str| config.option_bool(k) == Some(true);
            let color = has("hs")
                || has("xy")
                || has("rgb")
                || has("rgbw")
                || has("rgbww")
                || flag("rgb")
                || flag("hs")
                || flag("xy");
            let color_temp = has("color_temp") || flag("color_temp");
            LightCaps {
                brightness: flag("brightness")
                    || has("brightness")
                    || has("white")
                    || color
                    || color_temp,
                color_temp,
                color,
            }
        }
        "template" => {
            let on_tpl = config.option_str("command_on_template").unwrap_or_default();
            LightCaps {
                brightness: config.option_str("brightness_template").is_some()
                    || on_tpl.contains("brightness"),
                color_temp: config.option_str("color_temp_template").is_some()
                    || on_tpl.contains("color_temp"),
                color: config.option_str("red_template").is_some()
                    || on_tpl.contains("red")
                    || on_tpl.contains("hue"),
            }
        }
        _ => {
            let any = |keys: &[&str]| keys.iter().any(|k| config.topic(k).is_some());
            LightCaps {
                brightness: any(&["brightness_command_topic", "brightness_state_topic"]),
                color_temp: any(&["color_temp_command_topic", "color_temp_state_topic"]),
                color: any(&[
                    "rgb_command_topic",
                    "rgb_state_topic",
                    "hs_command_topic",
                    "hs_state_topic",
                    "xy_command_topic",
                    "xy_state_topic",
                ]),
            }
        }
    }
}

/// The standard trait a sensor of `device_class` reports, if any.
pub fn sensor_trait(device_class: Option<&str>) -> Option<SchemaName> {
    Some(match device_class? {
        "temperature" => sdk::temperature(),
        "humidity" | "moisture" => sdk::humidity(),
        "power" => sdk::power(),
        "energy" => sdk::energy(),
        "battery" => sdk::battery(),
        "illuminance" => sdk::illuminance(),
        _ => return None,
    })
}

/// The standard trait a binary sensor of `device_class` reports, if any.
pub fn binary_sensor_trait(device_class: Option<&str>) -> Option<SchemaName> {
    Some(match device_class? {
        "motion" | "moving" => sdk::motion(),
        "occupancy" | "presence" => sdk::occupancy(),
        "door" | "window" | "opening" | "garage_door" => sdk::contact(),
        "moisture" => sdk::leak(),
        "smoke" => sdk::smoke(),
        "carbon_monoxide" | "co" => sdk::co(),
        "battery" => sdk::battery(),
        _ => return None,
    })
}

/// The standard traits an entity reports and the ones it takes requests on.
pub fn trait_schemas(config: &DiscoveryConfig) -> (Vec<SchemaName>, Vec<SchemaName>) {
    let dc = config.device_class.as_deref();
    match config.component {
        DiscoveryComponent::Light => {
            let caps = light_caps(config);
            let mut traits = vec![sdk::switch()];
            if caps.brightness {
                traits.push(sdk::brightness());
            }
            if caps.color_temp {
                traits.push(sdk::color_temp());
            }
            if caps.color {
                traits.push(sdk::color());
            }
            (traits.clone(), traits)
        }
        DiscoveryComponent::Switch => (vec![sdk::switch()], vec![sdk::switch()]),
        DiscoveryComponent::Sensor => (sensor_trait(dc).into_iter().collect(), Vec::new()),
        DiscoveryComponent::BinarySensor => {
            (binary_sensor_trait(dc).into_iter().collect(), Vec::new())
        }
        DiscoveryComponent::Cover => (vec![sdk::cover()], vec![sdk::cover()]),
        DiscoveryComponent::Lock => (vec![sdk::lock()], vec![sdk::lock()]),
        DiscoveryComponent::Valve => (vec![sdk::valve()], vec![sdk::valve()]),
        DiscoveryComponent::AlarmControlPanel => {
            (vec![sdk::security_system()], vec![sdk::security_system()])
        }
        DiscoveryComponent::Climate => (vec![sdk::thermostat()], vec![sdk::thermostat()]),
        DiscoveryComponent::Fan => (vec![sdk::fan()], vec![sdk::fan()]),
        DiscoveryComponent::Button => (Vec::new(), Vec::new()),
        DiscoveryComponent::Number => (vec![schemas::number()], vec![schemas::number()]),
        DiscoveryComponent::Select => (vec![schemas::select()], vec![schemas::select()]),
        DiscoveryComponent::Scene => (Vec::new(), vec![schemas::scene()]),
        DiscoveryComponent::Humidifier => {
            let mut emitted = vec![sdk::switch(), schemas::humidifier()];
            if config.topic("current_humidity_topic").is_some() {
                emitted.push(sdk::humidity());
            }
            (emitted, vec![sdk::switch(), schemas::humidifier()])
        }
    }
}

// ---------------------------------------------------------------------------
// Availability
// ---------------------------------------------------------------------------

/// Applies an availability publish on `topic` and returns the entity's availability when the
/// publish said something about it.
///
/// `states` holds each availability topic's last word. `all` is online only while every topic
/// says so, `any` while one does, `latest` follows the newest word.
pub fn apply_availability(
    config: &DiscoveryConfig,
    states: &mut BTreeMap<String, bool>,
    topic: &str,
    raw: &str,
) -> Option<bool> {
    let mut latest: Option<bool> = None;
    for entry in &config.availability {
        if entry.topic != topic {
            continue;
        }
        let extracted = match &entry.value_template {
            Some(tpl) => match evaluate_value_template(tpl, raw) {
                Ok(Value::String(s)) => s,
                Ok(other) => other.to_string(),
                Err(_) => continue,
            },
            None => raw.to_string(),
        };
        let online = if extracted == entry.payload_available {
            true
        } else if extracted == entry.payload_not_available {
            false
        } else {
            continue;
        };
        states.insert(entry.topic.clone(), online);
        latest = Some(online);
    }
    let latest = latest?;
    Some(match config.availability_mode {
        AvailabilityMode::Latest => latest,
        AvailabilityMode::All => config
            .availability
            .iter()
            .all(|e| states.get(&e.topic).copied() == Some(true)),
        AvailabilityMode::Any => config
            .availability
            .iter()
            .any(|e| states.get(&e.topic).copied() == Some(true)),
    })
}

// ---------------------------------------------------------------------------
// State decoding
// ---------------------------------------------------------------------------

/// Turns one MQTT publish on `topic` into the entity's observations.
///
/// `cache` holds the entity's last known fields across publishes (a light's brightness and
/// colour arrive on different topics). The older MQTT-only facts (`light.state@1`,
/// `lock.state@1`) come first; with `legacy` off they are left out wherever a standard trait
/// says the same thing.
pub fn decode_state(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    topic: &str,
    raw: &str,
    retained: bool,
    legacy: bool,
) -> Vec<Projection> {
    let (old, standard) = match config.component {
        DiscoveryComponent::Light => decode_light(config, cache, topic, raw, retained),
        DiscoveryComponent::Switch => decode_switch(config, topic, raw, retained),
        DiscoveryComponent::Sensor => decode_sensor(config, topic, raw, retained),
        DiscoveryComponent::BinarySensor => decode_binary_sensor(config, topic, raw, retained),
        DiscoveryComponent::Cover => decode_cover(config, cache, topic, raw, retained),
        DiscoveryComponent::Lock => decode_lock(config, topic, raw, retained),
        DiscoveryComponent::Climate => decode_climate(config, cache, topic, raw, retained),
        DiscoveryComponent::Button => decode_button(config, topic, raw, retained),
        DiscoveryComponent::Fan => decode_fan(config, cache, topic, raw, retained),
        DiscoveryComponent::Valve => (None, decode_valve(config, cache, topic, raw)),
        DiscoveryComponent::AlarmControlPanel => (None, decode_alarm(config, topic, raw)),
        DiscoveryComponent::Number => (None, decode_number(config, topic, raw)),
        DiscoveryComponent::Select => (None, decode_select(config, topic, raw)),
        DiscoveryComponent::Scene => (None, Vec::new()),
        DiscoveryComponent::Humidifier => (None, decode_humidifier(config, cache, topic, raw)),
    };
    let mut out = Vec::new();
    if let Some(old) = old {
        if legacy || standard.is_empty() {
            out.push(old);
        }
    }
    out.extend(standard);
    out
}

type Decoded = (Option<Projection>, Vec<Projection>);

/// The value a template pulls out of a payload, or the payload itself without one. `None`
/// when the template does not apply to this payload (a Tasmota `RESULT` about something else).
fn extract(template: Option<&str>, raw: &str) -> Option<Value> {
    match template {
        Some(tpl) => evaluate_value_template(tpl, raw).ok(),
        None => Some(Value::String(raw.to_string())),
    }
}

fn number_of(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

fn coerce_sensor_value(val: Value) -> Value {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                Value::Number(i.into())
            } else if let Ok(f) = trimmed.parse::<f64>() {
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::String(s))
            } else {
                Value::String(s)
            }
        }
        other => other,
    }
}

/// Whether `val` says `expected`: case-insensitive for words, `true`/`false` for booleans.
pub fn value_matches_token(val: &Value, expected: &str) -> bool {
    match val {
        Value::String(s) => s.trim().eq_ignore_ascii_case(expected.trim()),
        Value::Bool(b) => {
            let e = expected.to_ascii_lowercase();
            (*b && matches!(e.as_str(), "on" | "true" | "1"))
                || (!*b && matches!(e.as_str(), "off" | "false" | "0"))
        }
        Value::Number(n) => n.to_string() == expected.trim(),
        _ => false,
    }
}

fn plain(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn num_json(f: f64) -> Value {
    if f.fract() == 0.0 && f.abs() < 1e15 {
        json!(f as i64)
    } else {
        json!(f)
    }
}

fn round_to(f: f64, digits: i32) -> f64 {
    let factor = 10f64.powi(digits);
    (f * factor).round() / factor
}

/// `on`, `off`, or `None` for a word the entity never declared.
fn on_off(val: &Value, on: &str, off: &str) -> Option<bool> {
    if value_matches_token(val, on) {
        Some(true)
    } else if value_matches_token(val, off) {
        Some(false)
    } else {
        None
    }
}

fn decode_switch(config: &DiscoveryConfig, topic: &str, raw: &str, retained: bool) -> Decoded {
    if config.state_topic.as_deref() != Some(topic) {
        return (None, Vec::new());
    }
    let Some(val) = extract(config.value_template.as_deref(), raw) else {
        return (None, Vec::new());
    };
    let on_token = config.state_on.as_deref().unwrap_or(&config.payload_on);
    let off_token = config.state_off.as_deref().unwrap_or(&config.payload_off);
    let state = on_off(&val, on_token, off_token);
    let old = Projection::new(
        schemas::switch_state(),
        json!({ "on": state == Some(true), "raw": val, "retained": retained }),
    );
    let standard = state
        .map(|on| vec![Projection::new(sdk::switch(), json!({ "on": on }))])
        .unwrap_or_default();
    (Some(old), standard)
}

/// A sensor reading in a standard trait's units, by device class.
fn sensor_reading(config: &DiscoveryConfig, value: f64) -> Option<Projection> {
    let unit = config
        .unit_of_measurement
        .as_deref()
        .unwrap_or_default()
        .trim();
    let schema = sensor_trait(config.device_class.as_deref())?;
    let payload = match config.device_class.as_deref()? {
        "temperature" => {
            let celsius = match unit {
                "°F" | "F" | "℉" | "degF" => (value - 32.0) * 5.0 / 9.0,
                "K" => value - 273.15,
                _ => value,
            };
            let mut p = json!({ "celsius": round_to(celsius, 2), "raw_value": value });
            if !unit.is_empty() {
                p["unit"] = json!(unit);
            }
            p
        }
        "humidity" | "moisture" => {
            if !(0.0..=100.0).contains(&value) {
                return None;
            }
            json!({ "percent": value })
        }
        "power" => {
            let watts = match unit {
                "kW" => value * 1000.0,
                "MW" => value * 1_000_000.0,
                "mW" => value / 1000.0,
                _ => value,
            };
            json!({ "watts": round_to(watts, 3) })
        }
        "energy" => {
            let kwh = match unit {
                "Wh" => value / 1000.0,
                "MWh" => value * 1000.0,
                "GJ" => value * 277.777_777_8,
                _ => value,
            };
            if kwh < 0.0 {
                return None;
            }
            json!({ "kwh": round_to(kwh, 6) })
        }
        "battery" => json!({ "level": value.clamp(0.0, 100.0) }),
        "illuminance" => {
            if value < 0.0 {
                return None;
            }
            json!({ "lux": value })
        }
        _ => return None,
    };
    Some(Projection::new(schema, payload))
}

fn decode_sensor(config: &DiscoveryConfig, topic: &str, raw: &str, retained: bool) -> Decoded {
    if config.state_topic.as_deref() != Some(topic) {
        return (None, Vec::new());
    }
    let Some(val) = extract(config.value_template.as_deref(), raw) else {
        return (None, Vec::new());
    };
    let normalized = coerce_sensor_value(val);
    let mut payload = json!({ "value": normalized, "retained": retained });
    if let Some(unit) = &config.unit_of_measurement {
        payload["unit"] = json!(unit);
    }
    if let Some(dc) = &config.device_class {
        payload["device_class"] = json!(dc);
    }
    let standard = number_of(&normalized)
        .and_then(|v| sensor_reading(config, v))
        .into_iter()
        .collect();
    (
        Some(Projection::new(schemas::sensor_reading(), payload)),
        standard,
    )
}

fn decode_binary_sensor(
    config: &DiscoveryConfig,
    topic: &str,
    raw: &str,
    retained: bool,
) -> Decoded {
    if config.state_topic.as_deref() != Some(topic) {
        return (None, Vec::new());
    }
    let Some(val) = extract(config.value_template.as_deref(), raw) else {
        return (None, Vec::new());
    };
    let state = on_off(&val, &config.payload_on, &config.payload_off);
    let mut payload = json!({ "active": state == Some(true), "raw": val, "retained": retained });
    if let Some(dc) = &config.device_class {
        payload["device_class"] = json!(dc);
    }
    let old = Projection::new(schemas::binary_sensor_state(), payload);
    let (Some(active), Some(schema)) = (state, binary_sensor_trait(config.device_class.as_deref()))
    else {
        return (Some(old), Vec::new());
    };
    let body = match schema.as_str() {
        "occupancy@1" => json!({ "occupied": active }),
        "contact@1" => json!({ "open": active, "contact": !active }),
        "battery@1" => json!({ "low": active }),
        _ => json!({ "detected": active }),
    };
    (Some(old), vec![Projection::new(schema, body)])
}

fn decode_button(config: &DiscoveryConfig, topic: &str, raw: &str, retained: bool) -> Decoded {
    if config.state_topic.as_deref() != Some(topic) {
        return (None, Vec::new());
    }
    let Some(val) = extract(config.value_template.as_deref(), raw) else {
        return (None, Vec::new());
    };
    (
        Some(Projection::new(
            schemas::button_event(),
            json!({ "pressed": true, "payload": val, "retained": retained }),
        )),
        Vec::new(),
    )
}

// --- Light -----------------------------------------------------------------

fn set(cache: &mut Map<String, Value>, key: &str, value: Value) {
    cache.insert(key.to_string(), value);
}

/// Parses `"a,b[,c...]"` into numbers.
fn csv_numbers(text: &str) -> Vec<f64> {
    text.split(',')
        .map(str::trim)
        .filter_map(|p| p.parse::<f64>().ok())
        .filter(|f| f.is_finite())
        .collect()
}

#[derive(Default)]
struct LightTouched {
    on: bool,
    brightness: bool,
    color_temp: bool,
    color: bool,
}

impl LightTouched {
    fn any(&self) -> bool {
        self.on || self.brightness || self.color_temp || self.color
    }
}

fn store_brightness(config: &DiscoveryConfig, cache: &mut Map<String, Value>, bri: f64) {
    let scale = f64::from(config.brightness_scale.max(1));
    let pct = ((bri / scale) * 100.0).round().clamp(0.0, 100.0) as u64;
    set(cache, "brightness", json!(bri));
    set(cache, "brightness_pct", json!(pct));
}

/// Stores a colour temperature the device reported, in mireds or (with `color_temp_kelvin`)
/// kelvin.
fn store_color_temp(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    value: &Value,
) -> bool {
    let Some(n) = number_of(value).filter(|n| *n > 0.0) else {
        return false;
    };
    let mireds = if config.option_bool("color_temp_kelvin") == Some(true) {
        1_000_000.0 / n
    } else {
        n
    };
    set(cache, "color_temp", value.clone());
    set(cache, "mireds", json!(mireds.round() as i64));
    true
}

fn decode_light(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    topic: &str,
    raw: &str,
    retained: bool,
) -> Decoded {
    let mut t = LightTouched::default();
    let is_state = config.state_topic.as_deref() == Some(topic);
    match config.light_schema.as_str() {
        "json" if is_state => {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) {
                if let Some(st) = obj.get("state") {
                    if let Some(on) = on_off(st, &config.payload_on, &config.payload_off) {
                        set(cache, "on", json!(on));
                        t.on = true;
                    }
                }
                if let Some(bri) = obj.get("brightness").and_then(number_of_ref) {
                    store_brightness(config, cache, bri);
                    t.brightness = true;
                }
                if let Some(ct) = obj.get("color_temp") {
                    t.color_temp |= store_color_temp(config, cache, ct);
                }
                if let Some(mode) = obj.get("color_mode").and_then(Value::as_str) {
                    set(cache, "color_mode", json!(mode));
                }
                if let Some(color) = obj.get("color").and_then(Value::as_object) {
                    set(cache, "color", Value::Object(color.clone()));
                    let get = |k: &str| color.get(k).and_then(number_of_ref);
                    if let (Some(h), Some(s)) = (get("h"), get("s")) {
                        set(cache, "hs", json!([h, s]));
                        cache.remove("rgb");
                        cache.remove("xy");
                        t.color = true;
                    } else if let (Some(r), Some(g), Some(b)) = (get("r"), get("g"), get("b")) {
                        set(cache, "rgb", json!([r, g, b]));
                        cache.remove("hs");
                        cache.remove("xy");
                        t.color = true;
                    } else if let (Some(x), Some(y)) = (get("x"), get("y")) {
                        set(cache, "xy", json!([x, y]));
                        cache.remove("hs");
                        cache.remove("rgb");
                        t.color = true;
                    }
                }
            }
        }
        "template" if is_state => {
            let tpl = |k: &str| config.option_str(k);
            if let Some(val) = tpl("state_template").and_then(|tp| extract(Some(tp), raw)) {
                if let Some(on) = on_off(&val, "on", "off") {
                    set(cache, "on", json!(on));
                    t.on = true;
                }
            }
            if let Some(bri) = tpl("brightness_template")
                .and_then(|tp| extract(Some(tp), raw))
                .and_then(|v| number_of(&v))
            {
                store_brightness(config, cache, bri);
                t.brightness = true;
            }
            if let Some(ct) = tpl("color_temp_template").and_then(|tp| extract(Some(tp), raw)) {
                t.color_temp |= store_color_temp(config, cache, &ct);
            }
            let channel = |k: &str| {
                tpl(k)
                    .and_then(|tp| extract(Some(tp), raw))
                    .and_then(|v| number_of(&v))
            };
            if let (Some(r), Some(g), Some(b)) = (
                channel("red_template"),
                channel("green_template"),
                channel("blue_template"),
            ) {
                set(cache, "rgb", json!([r, g, b]));
                cache.remove("hs");
                cache.remove("xy");
                t.color = true;
            }
        }
        "json" | "template" => {}
        _ => {
            if is_state {
                let tpl = config
                    .option_str("state_value_template")
                    .or(config.value_template.as_deref());
                if let Some(val) = extract(tpl, raw) {
                    if let Some(on) = on_off(&val, &config.payload_on, &config.payload_off) {
                        set(cache, "on", json!(on));
                        t.on = true;
                    }
                }
            }
            if config.brightness_state_topic.as_deref() == Some(topic) {
                if let Some(bri) = extract(config.brightness_value_template.as_deref(), raw)
                    .and_then(|v| number_of(&v))
                {
                    store_brightness(config, cache, bri);
                    t.brightness = true;
                }
            }
            let text_of = |key: &str, tpl_key: &str| -> Option<String> {
                if config.topic(key) != Some(topic) {
                    return None;
                }
                extract(config.option_str(tpl_key), raw).map(|v| plain(&v))
            };
            if let Some(text) = text_of("rgb_state_topic", "rgb_value_template") {
                let parts = csv_numbers(&text);
                if parts.len() >= 3 {
                    set(cache, "rgb", json!([parts[0], parts[1], parts[2]]));
                    cache.remove("hs");
                    cache.remove("xy");
                    t.color = true;
                }
            }
            if let Some(text) = text_of("hs_state_topic", "hs_value_template") {
                let parts = csv_numbers(&text);
                if parts.len() >= 2 {
                    set(cache, "hs", json!([parts[0], parts[1]]));
                    cache.remove("rgb");
                    cache.remove("xy");
                    t.color = true;
                }
            }
            if let Some(text) = text_of("xy_state_topic", "xy_value_template") {
                let parts = csv_numbers(&text);
                if parts.len() >= 2 {
                    set(cache, "xy", json!([parts[0], parts[1]]));
                    cache.remove("rgb");
                    cache.remove("hs");
                    t.color = true;
                }
            }
            if config.color_temp_state_topic.as_deref() == Some(topic) {
                if let Some(ct) = extract(config.option_str("color_temp_value_template"), raw) {
                    t.color_temp |= store_color_temp(config, cache, &ct);
                }
            }
        }
    }
    if !t.any() {
        return (None, Vec::new());
    }

    let mut legacy = cache.clone();
    legacy.entry("on".to_string()).or_insert(json!(false));
    legacy.insert("retained".to_string(), json!(retained));
    let old = Projection::new(schemas::light_state(), Value::Object(legacy));

    let mut standard = Vec::new();
    if t.on {
        if let Some(on) = cache.get("on").cloned() {
            standard.push(Projection::new(sdk::switch(), json!({ "on": on })));
        }
    }
    if t.brightness {
        if let Some(bri) = cache.get("brightness").and_then(number_of_ref) {
            let level = (bri / f64::from(config.brightness_scale.max(1))).clamp(0.0, 1.0);
            standard.push(Projection::new(
                sdk::brightness(),
                json!({ "level": round_to(level, 4) }),
            ));
        }
    }
    if t.color_temp {
        if let Some(mireds) = cache
            .get("mireds")
            .and_then(number_of_ref)
            .filter(|m| *m > 0.0)
        {
            let kelvin = (1_000_000.0 / mireds).round().clamp(1000.0, 20000.0) as i64;
            standard.push(Projection::new(
                sdk::color_temp(),
                json!({ "kelvin": kelvin, "mireds": (mireds.round() as i64).clamp(50, 1000) }),
            ));
        }
    }
    if t.color {
        if let Some(color) = color_of(cache) {
            standard.push(Projection::new(sdk::color(), color));
        }
    }
    (Some(old), standard)
}

fn number_of_ref(value: &Value) -> Option<f64> {
    number_of(value)
}

/// The `color@1` payload for the colour in `cache` (from `hs`, `rgb` or `xy`).
fn color_of(cache: &Map<String, Value>) -> Option<Value> {
    let pair = |k: &str| -> Option<Vec<f64>> {
        let arr = cache.get(k)?.as_array()?;
        let nums: Vec<f64> = arr.iter().filter_map(number_of_ref).collect();
        (nums.len() == arr.len()).then_some(nums)
    };
    let (hue, sat, rgb) = if let Some(hs) = pair("hs").filter(|v| v.len() == 2) {
        let (h, s) = (hs[0].rem_euclid(360.0), (hs[1] / 100.0).clamp(0.0, 1.0));
        (h, s, hs_to_rgb(h, s))
    } else if let Some(rgb) = pair("rgb").filter(|v| v.len() == 3) {
        let c = |v: f64| v.clamp(0.0, 255.0).round() as u8;
        let rgb = (c(rgb[0]), c(rgb[1]), c(rgb[2]));
        let (h, s) = rgb_to_hs(rgb);
        (h, s, rgb)
    } else {
        let xy = pair("xy").filter(|v| v.len() == 2)?;
        let rgb = xy_to_rgb(xy[0], xy[1]);
        let (h, s) = rgb_to_hs(rgb);
        (h, s, rgb)
    };
    Some(json!({
        "hue": round_to(hue, 2),
        "saturation": round_to(sat, 4),
        "r": rgb.0,
        "g": rgb.1,
        "b": rgb.2,
    }))
}

/// Hue (degrees) and saturation (0..1) of an RGB colour.
pub fn rgb_to_hs((r, g, b): (u8, u8, u8)) -> (f64, f64) {
    let (r, g, b) = (
        f64::from(r) / 255.0,
        f64::from(g) / 255.0,
        f64::from(b) / 255.0,
    );
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    let hue = if delta == 0.0 {
        0.0
    } else if max == r {
        60.0 * ((g - b) / delta).rem_euclid(6.0)
    } else if max == g {
        60.0 * ((b - r) / delta + 2.0)
    } else {
        60.0 * ((r - g) / delta + 4.0)
    };
    let sat = if max == 0.0 { 0.0 } else { delta / max };
    (hue.rem_euclid(360.0), sat)
}

/// The full-brightness RGB colour of a hue (degrees) and saturation (0..1).
pub fn hs_to_rgb(hue: f64, sat: f64) -> (u8, u8, u8) {
    let h = hue.rem_euclid(360.0) / 60.0;
    let s = sat.clamp(0.0, 1.0);
    let c = s;
    let x = c * (1.0 - (h.rem_euclid(2.0) - 1.0).abs());
    let m = 1.0 - c;
    let (r, g, b) = match h as u8 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let to = |v: f64| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    (to(r), to(g), to(b))
}

/// The sRGB colour of a CIE 1931 `xy` chromaticity at full brightness.
pub fn xy_to_rgb(x: f64, y: f64) -> (u8, u8, u8) {
    if y <= 0.0 || !x.is_finite() || !y.is_finite() {
        return (255, 255, 255);
    }
    let big_y = 1.0;
    let big_x = (big_y / y) * x;
    let big_z = (big_y / y) * (1.0 - x - y);
    let r = big_x * 3.2406 - big_y * 1.5372 - big_z * 0.4986;
    let g = -big_x * 0.9689 + big_y * 1.8758 + big_z * 0.0415;
    let b = big_x * 0.0557 - big_y * 0.2040 + big_z * 1.0570;
    let gamma = |v: f64| {
        let v = v.max(0.0);
        if v <= 0.003_130_8 {
            12.92 * v
        } else {
            1.055 * v.powf(1.0 / 2.4) - 0.055
        }
    };
    let (r, g, b) = (gamma(r), gamma(g), gamma(b));
    let max = r.max(g).max(b);
    let scale = if max > 1.0 { 1.0 / max } else { 1.0 };
    let to = |v: f64| (v * scale * 255.0).round().clamp(0.0, 255.0) as u8;
    (to(r), to(g), to(b))
}

/// The CIE 1931 `xy` chromaticity of an sRGB colour.
pub fn rgb_to_xy((r, g, b): (u8, u8, u8)) -> (f64, f64) {
    let lin = |v: u8| {
        let v = f64::from(v) / 255.0;
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    let (r, g, b) = (lin(r), lin(g), lin(b));
    let x = r * 0.4124 + g * 0.3576 + b * 0.1805;
    let y = r * 0.2126 + g * 0.7152 + b * 0.0722;
    let z = r * 0.0193 + g * 0.1192 + b * 0.9505;
    let sum = x + y + z;
    if sum <= 0.0 {
        return (0.3127, 0.3290);
    }
    (round_to(x / sum, 4), round_to(y / sum, 4))
}

// --- Cover, lock, valve, alarm ----------------------------------------------

fn opt_or<'a>(config: &'a DiscoveryConfig, key: &str, default: &'a str) -> &'a str {
    config.option_str(key).unwrap_or(default)
}

/// Maps a device position into `0.0..=1.0` between `closed` and `open`.
fn fraction(value: f64, closed: f64, open: f64) -> Option<f64> {
    let span = open - closed;
    if span == 0.0 {
        return None;
    }
    Some(((value - closed) / span).clamp(0.0, 1.0))
}

fn decode_cover(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    topic: &str,
    raw: &str,
    retained: bool,
) -> Decoded {
    let mut updated = false;
    let mut state_known = false;
    if config.state_topic.as_deref() == Some(topic) {
        if let Some(val) = extract(config.value_template.as_deref(), raw) {
            let word = if value_matches_token(&val, &config.state_open) {
                Some("open")
            } else if value_matches_token(&val, &config.state_closed) {
                Some("closed")
            } else if value_matches_token(&val, opt_or(config, "state_opening", "opening")) {
                Some("opening")
            } else if value_matches_token(&val, opt_or(config, "state_closing", "closing")) {
                Some("closing")
            } else if value_matches_token(&val, opt_or(config, "state_stopped", "stopped")) {
                Some("stopped")
            } else {
                None
            };
            let text = word.map(String::from).unwrap_or_else(|| plain(&val));
            set(cache, "state", json!(text));
            state_known = word.is_some();
            if word.is_none() {
                cache.remove("state_word");
            } else {
                set(cache, "state_word", json!(text));
            }
            updated = true;
        }
    }
    let closed = config.option_f64("position_closed").unwrap_or(0.0);
    let open = config.option_f64("position_open").unwrap_or(100.0);
    if config.position_topic.as_deref() == Some(topic) {
        let tpl = config
            .option_str("position_template")
            .or(config.value_template.as_deref());
        if let Some(pos) = extract(tpl, raw).and_then(|v| number_of(&v)) {
            if let Some(frac) = fraction(pos, closed, open) {
                let pct = (frac * 100.0).round() as u64;
                set(cache, "position", json!(pct));
                if !cache.contains_key("state") {
                    let word = if pct > 0 { "open" } else { "closed" };
                    set(cache, "state", json!(word));
                    set(cache, "state_word", json!(word));
                }
                updated = true;
                state_known = true;
            }
        }
    }
    if config.topic("tilt_status_topic") == Some(topic) {
        let tilt_min = config.option_f64("tilt_min").unwrap_or(0.0);
        let tilt_max = config.option_f64("tilt_max").unwrap_or(100.0);
        if let Some(tilt) = extract(config.option_str("tilt_status_template"), raw)
            .and_then(|v| number_of(&v))
            .and_then(|t| fraction(t, tilt_min, tilt_max))
        {
            set(cache, "tilt", json!((tilt * 100.0).round() as u64));
            updated = true;
            state_known = true;
        }
    }
    if !updated {
        return (None, Vec::new());
    }
    let mut legacy = cache.clone();
    legacy.remove("state_word");
    legacy.insert("retained".to_string(), json!(retained));
    let old = Projection::new(schemas::cover_state(), Value::Object(legacy));
    if !state_known {
        return (Some(old), Vec::new());
    }
    let mut body = Map::new();
    if let Some(pos) = cache.get("position").and_then(number_of_ref) {
        body.insert("position".into(), json!(round_to(pos / 100.0, 4)));
    }
    if let Some(tilt) = cache.get("tilt").and_then(number_of_ref) {
        body.insert("tilt".into(), json!(round_to(tilt / 100.0, 4)));
    }
    if let Some(word) = cache.get("state_word") {
        body.insert("state".into(), word.clone());
    }
    (
        Some(old),
        vec![Projection::new(sdk::cover(), Value::Object(body))],
    )
}

/// The lock word a device said: `locked`, `unlocked`, `locking`, `unlocking`, `jammed`,
/// `open` or `opening`; `None` for a word the lock never declared.
fn lock_word(config: &DiscoveryConfig, val: &Value) -> Option<&'static str> {
    let words: [(&str, &'static str); 7] = [
        (config.state_locked.as_str(), "locked"),
        (config.state_unlocked.as_str(), "unlocked"),
        (opt_or(config, "state_locking", "LOCKING"), "locking"),
        (opt_or(config, "state_unlocking", "UNLOCKING"), "unlocking"),
        (opt_or(config, "state_jammed", "JAMMED"), "jammed"),
        (config.state_open.as_str(), "open"),
        (opt_or(config, "state_opening", "OPENING"), "opening"),
    ];
    words
        .into_iter()
        .find(|(token, _)| value_matches_token(val, token))
        .map(|(_, word)| word)
}

fn decode_lock(config: &DiscoveryConfig, topic: &str, raw: &str, retained: bool) -> Decoded {
    if config.state_topic.as_deref() != Some(topic) {
        return (None, Vec::new());
    }
    let Some(val) = extract(config.value_template.as_deref(), raw) else {
        return (None, Vec::new());
    };
    let word = lock_word(config, &val);
    let locked = word == Some("locked");
    let old = Projection::new(
        schemas::lock_state(),
        json!({
            "locked": locked,
            "state": match word {
                Some("locked") => "locked",
                Some("unlocked") => "unlocked",
                _ => "unknown",
            },
            "raw": val,
            "retained": retained,
        }),
    );
    let standard = word
        .map(|w| {
            vec![Projection::new(
                sdk::lock(),
                json!({ "locked": locked, "state": w }),
            )]
        })
        .unwrap_or_default();
    (Some(old), standard)
}

fn decode_valve(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    topic: &str,
    raw: &str,
) -> Vec<Projection> {
    if config.state_topic.as_deref() != Some(topic) {
        return Vec::new();
    }
    let Some(val) = extract(config.value_template.as_deref(), raw) else {
        return Vec::new();
    };
    // A valve may send `{"state": "opening", "position": 40}`.
    let (word_val, position_val) = match serde_json::from_str::<Value>(&plain(&val)) {
        Ok(Value::Object(obj)) => (obj.get("state").cloned(), obj.get("position").cloned()),
        _ => (Some(val.clone()), None),
    };
    let closed = config.option_f64("position_closed").unwrap_or(0.0);
    let open = config.option_f64("position_open").unwrap_or(100.0);
    let reports_position = config.option_bool("reports_position") == Some(true);
    let mut word = word_val.as_ref().and_then(|w| {
        [
            (config.state_open.as_str(), "open"),
            (config.state_closed.as_str(), "closed"),
            (opt_or(config, "state_opening", "opening"), "opening"),
            (opt_or(config, "state_closing", "closing"), "closing"),
        ]
        .into_iter()
        .find(|(token, _)| value_matches_token(w, token))
        .map(|(_, w)| w)
    });
    let mut position = position_val.as_ref().and_then(number_of_ref);
    if word.is_none() && reports_position {
        position = position.or_else(|| word_val.as_ref().and_then(number_of_ref));
    }
    let frac = position.and_then(|p| fraction(p, closed, open));
    if word.is_none() {
        word = frac.map(|f| if f > 0.0 { "open" } else { "closed" });
    }
    let Some(word) = word else {
        return Vec::new();
    };
    let on = matches!(word, "open" | "opening");
    set(cache, "state", json!(word));
    let mut body = json!({ "on": on, "active": on, "state": word });
    if let Some(f) = frac {
        body["position"] = json!(round_to(f, 4));
    }
    vec![Projection::new(sdk::valve(), body)]
}

/// An HA alarm panel state as `security_system@1` spells it.
fn alarm_state(word: &str) -> (&'static str, Option<&'static str>) {
    match word {
        "disarmed" => ("disarmed", Some("disarmed")),
        "armed_home" => ("armed_home", Some("armed_home")),
        "armed_away" => ("armed_away", Some("armed_away")),
        "armed_night" => ("armed_night", Some("armed_night")),
        "armed_vacation" => ("unknown", Some("armed_vacation")),
        "armed_custom_bypass" => ("unknown", None),
        "pending" => ("unknown", Some("pending")),
        "arming" => ("unknown", Some("arming")),
        "disarming" => ("unknown", None),
        "triggered" => ("triggered", Some("triggered")),
        _ => ("unknown", None),
    }
}

fn decode_alarm(config: &DiscoveryConfig, topic: &str, raw: &str) -> Vec<Projection> {
    if config.state_topic.as_deref() != Some(topic) {
        return Vec::new();
    }
    let Some(val) = extract(config.value_template.as_deref(), raw) else {
        return Vec::new();
    };
    let word = plain(&val).trim().to_ascii_lowercase();
    let (state, mode) = alarm_state(&word);
    if state == "unknown" && mode.is_none() {
        return Vec::new();
    }
    let mut body = json!({ "state": state });
    if let Some(mode) = mode {
        body["mode"] = json!(mode);
    }
    vec![Projection::new(sdk::security_system(), body)]
}

// --- Climate, fan, humidifier, number, select --------------------------------

fn is_fahrenheit(config: &DiscoveryConfig) -> bool {
    config
        .option_str("temperature_unit")
        .is_some_and(|u| u.trim().trim_start_matches('°').eq_ignore_ascii_case("f"))
}

fn to_celsius(config: &DiscoveryConfig, v: f64) -> f64 {
    if is_fahrenheit(config) {
        round_to((v - 32.0) * 5.0 / 9.0, 2)
    } else {
        v
    }
}

fn decode_climate(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    topic: &str,
    raw: &str,
    retained: bool,
) -> Decoded {
    let mut updated = false;
    let tpl = |key: &str| config.option_str(key).or(config.value_template.as_deref());
    if config.current_temperature_topic.as_deref() == Some(topic) {
        let t = config
            .current_temperature_template
            .as_deref()
            .or(config.value_template.as_deref());
        if let Some(v) = extract(t, raw) {
            set(cache, "current_temperature", coerce_sensor_value(v));
            updated = true;
        }
    }
    if config.temperature_state_topic.as_deref() == Some(topic) {
        if let Some(v) = extract(tpl("temperature_state_template"), raw) {
            set(cache, "target_temperature", coerce_sensor_value(v));
            updated = true;
        }
    }
    if config.mode_state_topic.as_deref() == Some(topic) {
        if let Some(v) = extract(tpl("mode_state_template"), raw) {
            set(cache, "mode", json!(plain(&v)));
            updated = true;
        }
    }
    if config.topic("action_topic") == Some(topic) {
        if let Some(v) = extract(config.option_str("action_template"), raw) {
            set(cache, "action", json!(plain(&v)));
            updated = true;
        }
    }
    if !updated {
        return (None, Vec::new());
    }
    let mut legacy = cache.clone();
    legacy.insert("retained".to_string(), json!(retained));
    let old = Projection::new(schemas::climate_state(), Value::Object(legacy));
    let mut body = Map::new();
    if let Some(mode) = cache.get("mode").and_then(Value::as_str) {
        body.insert("mode".into(), json!(mode));
    }
    if let Some(t) = cache.get("target_temperature").and_then(number_of_ref) {
        body.insert("target_celsius".into(), json!(to_celsius(config, t)));
    }
    if let Some(t) = cache.get("current_temperature").and_then(number_of_ref) {
        body.insert("current_celsius".into(), json!(to_celsius(config, t)));
    }
    if let Some(a) = cache.get("action").and_then(Value::as_str) {
        body.insert("hvac_action".into(), json!(a));
    }
    let standard = if body.is_empty() {
        Vec::new()
    } else {
        vec![Projection::new(sdk::thermostat(), Value::Object(body))]
    };
    (Some(old), standard)
}

/// A fan's speed range (`speed_range_min..=speed_range_max`, default `1..=100`).
fn speed_range(config: &DiscoveryConfig) -> (f64, f64) {
    let min = config.option_f64("speed_range_min").unwrap_or(1.0).max(1.0);
    let max = config
        .option_f64("speed_range_max")
        .unwrap_or(100.0)
        .max(min);
    (min, max)
}

/// A device speed value as a percentage.
fn speed_to_pct(config: &DiscoveryConfig, value: f64) -> f64 {
    if value <= 0.0 {
        return 0.0;
    }
    let (min, max) = speed_range(config);
    ((value - min + 1.0) / (max - min + 1.0) * 100.0)
        .clamp(0.0, 100.0)
        .round()
}

/// A percentage as a device speed value.
fn pct_to_speed(config: &DiscoveryConfig, pct: f64) -> f64 {
    if pct <= 0.0 {
        return 0.0;
    }
    let (min, max) = speed_range(config);
    ((pct.min(100.0) / 100.0) * (max - min + 1.0)).ceil() + min - 1.0
}

fn decode_fan(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    topic: &str,
    raw: &str,
    retained: bool,
) -> Decoded {
    let mut updated = false;
    let mut body = Map::new();
    if config.state_topic.as_deref() == Some(topic) {
        let tpl = config
            .option_str("state_value_template")
            .or(config.value_template.as_deref());
        if let Some(val) = extract(tpl, raw) {
            if let Some(on) = on_off(&val, &config.payload_on, &config.payload_off) {
                set(cache, "on", json!(on));
                body.insert("on".into(), json!(on));
                updated = true;
            }
        }
    }
    if config.percentage_state_topic.as_deref() == Some(topic) {
        if let Some(v) =
            extract(config.percentage_value_template.as_deref(), raw).and_then(|v| number_of(&v))
        {
            let pct = speed_to_pct(config, v);
            set(cache, "percentage", num_json(pct));
            body.insert("speed".into(), num_json(pct));
            updated = true;
        }
    }
    if !updated {
        return (None, Vec::new());
    }
    let mut legacy = cache.clone();
    legacy.insert("retained".to_string(), json!(retained));
    (
        Some(Projection::new(schemas::fan_state(), Value::Object(legacy))),
        vec![Projection::new(sdk::fan(), Value::Object(body))],
    )
}

fn decode_humidifier(
    config: &DiscoveryConfig,
    cache: &mut Map<String, Value>,
    topic: &str,
    raw: &str,
) -> Vec<Projection> {
    let mut out = Vec::new();
    let mut updated = false;
    if config.state_topic.as_deref() == Some(topic) {
        let tpl = config
            .option_str("state_value_template")
            .or(config.value_template.as_deref());
        if let Some(on) =
            extract(tpl, raw).and_then(|v| on_off(&v, &config.payload_on, &config.payload_off))
        {
            set(cache, "on", json!(on));
            out.push(Projection::new(sdk::switch(), json!({ "on": on })));
            updated = true;
        }
    }
    let mut number_at = |topic_key: &str, tpl_key: &str, field: &str| -> Option<f64> {
        if config.topic(topic_key) != Some(topic) {
            return None;
        }
        let v = extract(config.option_str(tpl_key), raw).and_then(|v| number_of(&v))?;
        set(cache, field, num_json(v));
        updated = true;
        Some(v)
    };
    number_at(
        "target_humidity_state_topic",
        "target_humidity_state_template",
        "target_humidity",
    );
    if let Some(current) = number_at(
        "current_humidity_topic",
        "current_humidity_template",
        "current_humidity",
    ) {
        if (0.0..=100.0).contains(&current) {
            out.push(Projection::new(
                sdk::humidity(),
                json!({ "percent": current }),
            ));
        }
    }
    for (topic_key, tpl_key, field) in [
        ("mode_state_topic", "mode_state_template", "mode"),
        ("action_topic", "action_template", "action"),
    ] {
        if config.topic(topic_key) == Some(topic) {
            if let Some(v) = extract(config.option_str(tpl_key), raw) {
                set(cache, field, json!(plain(&v)));
                updated = true;
            }
        }
    }
    if updated {
        out.push(Projection::new(
            schemas::humidifier(),
            Value::Object(cache.clone()),
        ));
    }
    out
}

fn decode_number(config: &DiscoveryConfig, topic: &str, raw: &str) -> Vec<Projection> {
    if config.state_topic.as_deref() != Some(topic) {
        return Vec::new();
    }
    let Some(value) = extract(config.value_template.as_deref(), raw).and_then(|v| number_of(&v))
    else {
        return Vec::new();
    };
    let mut body = json!({ "value": num_json(value) });
    let (min, max, step) = number_bounds(config);
    body["min"] = num_json(min);
    body["max"] = num_json(max);
    body["step"] = num_json(step);
    if let Some(unit) = &config.unit_of_measurement {
        body["unit"] = json!(unit);
    }
    vec![Projection::new(schemas::number(), body)]
}

fn number_bounds(config: &DiscoveryConfig) -> (f64, f64, f64) {
    let min = config.option_f64("min").unwrap_or(1.0);
    let max = config.option_f64("max").unwrap_or(100.0).max(min);
    let step = config
        .option_f64("step")
        .filter(|s| *s > 0.0)
        .unwrap_or(1.0);
    (min, max, step)
}

fn decode_select(config: &DiscoveryConfig, topic: &str, raw: &str) -> Vec<Projection> {
    if config.state_topic.as_deref() != Some(topic) {
        return Vec::new();
    }
    let Some(option) = extract(config.value_template.as_deref(), raw).map(|v| plain(&v)) else {
        return Vec::new();
    };
    let options = config.option_strings("options");
    if !options.is_empty() && !options.contains(&option) {
        return Vec::new();
    }
    vec![Projection::new(
        schemas::select(),
        json!({ "option": option, "options": options }),
    )]
}

// ---------------------------------------------------------------------------
// Command encoding
// ---------------------------------------------------------------------------

/// Whether a request on `schema` is one of the older MQTT-only request schemas.
pub fn is_legacy_request(schema: &SchemaName) -> bool {
    [
        schemas::light_command_request(),
        schemas::switch_command_request(),
        schemas::cover_command_request(),
        schemas::lock_command_request(),
        schemas::climate_command_request(),
        schemas::button_command_request(),
        schemas::fan_command_request(),
    ]
    .contains(schema)
}

struct Out<'a> {
    config: &'a DiscoveryConfig,
    messages: Vec<MqttMessage>,
}

impl<'a> Out<'a> {
    fn new(config: &'a DiscoveryConfig) -> Self {
        Self {
            config,
            messages: Vec::new(),
        }
    }

    fn publish(&mut self, topic: &str, body: impl Into<Vec<u8>>) {
        self.messages.push(
            MqttMessage::new(topic.to_string(), body.into())
                .with_qos(QoS::from_u8(self.config.qos))
                .with_retain(self.config.retain),
        );
    }

    /// Publishes `value` on the topic option `topic_key`, through the command template
    /// option `template_key` when the entity has one.
    fn publish_value(
        &mut self,
        topic_key: &str,
        template_key: &str,
        value: Value,
    ) -> Result<(), CommandError> {
        let topic = self
            .config
            .topic(topic_key)
            .ok_or_else(|| CommandError::not_supported(format!("the device has no {topic_key}")))?
            .to_string();
        let body = match self.config.option_str(template_key) {
            Some(tpl) => {
                let mut vars = Map::new();
                vars.insert("value".to_string(), value);
                render_command_template(tpl, &vars)
                    .map_err(|e| CommandError::invalid(format!("{template_key}: {e}")))?
            }
            None => value_text(&value),
        };
        self.publish(&topic, body);
        Ok(())
    }
}

fn value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 1e15 => format!("{}", f as i64),
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

fn fmt_num(f: f64) -> Value {
    num_json(round_to(f, 3))
}

fn field_f64(payload: &Map<String, Value>, keys: &[&str]) -> Result<Option<f64>, CommandError> {
    for key in keys {
        if let Some(v) = payload.get(*key) {
            let n = v
                .as_f64()
                .filter(|f| f.is_finite())
                .ok_or_else(|| CommandError::invalid(format!("'{key}' must be a number")))?;
            return Ok(Some(n));
        }
    }
    Ok(None)
}

fn field_bool(payload: &Map<String, Value>, keys: &[&str]) -> Result<Option<bool>, CommandError> {
    for key in keys {
        if let Some(v) = payload.get(*key) {
            return v
                .as_bool()
                .map(Some)
                .ok_or_else(|| CommandError::invalid(format!("'{key}' must be true or false")));
        }
    }
    Ok(None)
}

fn unit_fraction(payload: &Map<String, Value>, keys: &[&str]) -> Result<Option<f64>, CommandError> {
    match field_f64(payload, keys)? {
        Some(f) if !(0.0..=1.0).contains(&f) => Err(CommandError::out_of_range(format!(
            "'{}' must be between 0.0 and 1.0",
            keys[0]
        ))),
        other => Ok(other),
    }
}

/// Whether the entity reports no state of its own for what was asked, so the adapter reports
/// the asked-for state itself (HA's optimistic mode). Never for a Critical entity.
fn optimistic(config: &DiscoveryConfig, state_topic: Option<&str>) -> bool {
    if config.component.is_critical() {
        return false;
    }
    match config.optimistic {
        Some(explicit) => explicit,
        None => state_topic.is_none() && config.state_topic.is_none(),
    }
}

/// Turns a request on a standard trait (or an `mqtt.*` schema) into MQTT messages.
///
/// `cache` is the entity's last known state, for a request that sets part of a value (a hue
/// without its saturation).
pub fn encode_command(
    config: &DiscoveryConfig,
    cache: &Map<String, Value>,
    schema: &SchemaName,
    payload: &Value,
) -> Result<Encoded, CommandError> {
    let (_, accepted) = trait_schemas(config);
    if !accepted.contains(schema) {
        return Err(CommandError::unsupported(format!(
            "this {} does not take {schema}",
            config.component.as_str()
        )));
    }
    let obj = payload
        .as_object()
        .ok_or_else(|| CommandError::invalid("the request must be a JSON object"))?;
    let mut encoded = match config.component {
        DiscoveryComponent::Light => encode_light(config, cache, schema, obj)?,
        DiscoveryComponent::Switch => encode_on_off(config, obj, sdk::switch())?,
        DiscoveryComponent::Fan => encode_fan(config, obj)?,
        DiscoveryComponent::Cover => encode_cover(config, obj)?,
        DiscoveryComponent::Lock => encode_lock(config, obj)?,
        DiscoveryComponent::Valve => encode_valve(config, obj)?,
        DiscoveryComponent::AlarmControlPanel => encode_alarm(config, obj)?,
        DiscoveryComponent::Climate => encode_thermostat(config, obj)?,
        DiscoveryComponent::Number => encode_number(config, obj)?,
        DiscoveryComponent::Select => encode_select(config, obj)?,
        DiscoveryComponent::Scene => {
            let mut out = Out::new(config);
            let topic = config
                .command_topic
                .as_deref()
                .ok_or_else(|| CommandError::not_supported("the scene has no command_topic"))?;
            out.publish(topic, config.payload_on.as_bytes().to_vec());
            Encoded {
                messages: out.messages,
                optimistic: Vec::new(),
            }
        }
        DiscoveryComponent::Humidifier => {
            if *schema == sdk::switch() {
                encode_on_off(config, obj, sdk::switch())?
            } else {
                encode_humidifier(config, obj)?
            }
        }
        DiscoveryComponent::Sensor
        | DiscoveryComponent::BinarySensor
        | DiscoveryComponent::Button => {
            return Err(CommandError::unsupported(format!(
                "this {} takes no requests",
                config.component.as_str()
            )))
        }
    };
    if encoded.messages.is_empty() {
        return Err(CommandError::invalid(
            "the request asked for nothing this device can do",
        ));
    }
    if config.component.is_critical() {
        // A Critical write is never reported as done until the device says so.
        encoded.optimistic.clear();
    }
    Ok(encoded)
}

fn encode_on_off(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
    trait_schema: SchemaName,
) -> Result<Encoded, CommandError> {
    let on =
        field_bool(obj, &["on"])?.ok_or_else(|| CommandError::invalid("the request needs 'on'"))?;
    let topic = config
        .command_topic
        .as_deref()
        .ok_or_else(|| CommandError::not_supported("the device has no command_topic"))?;
    let mut out = Out::new(config);
    let body = if on {
        &config.payload_on
    } else {
        &config.payload_off
    };
    match config.option_str("command_template") {
        Some(tpl) => {
            let mut vars = Map::new();
            vars.insert("value".to_string(), json!(body));
            let rendered = render_command_template(tpl, &vars)
                .map_err(|e| CommandError::invalid(format!("command_template: {e}")))?;
            out.publish(topic, rendered);
        }
        None => out.publish(topic, body.as_bytes().to_vec()),
    }
    let optimistic = if optimistic(config, None) {
        vec![Projection::new(trait_schema, json!({ "on": on }))]
    } else {
        Vec::new()
    };
    Ok(Encoded {
        messages: out.messages,
        optimistic,
    })
}

/// Hue and saturation (0..1) for a `color@1` request, filling a missing half from the cache.
fn requested_hs(
    cache: &Map<String, Value>,
    obj: &Map<String, Value>,
) -> Result<(f64, f64), CommandError> {
    let wrath_adapter_sdk::ColorRequest {
        hue,
        saturation: sat,
    } = serde_json::from_value(Value::Object(obj.clone()))
        .map_err(|err| CommandError::invalid(err.to_string()))?;
    let known = color_of(cache);
    let known_h = known
        .as_ref()
        .and_then(|c| c["hue"].as_f64())
        .unwrap_or(0.0);
    let known_s = known
        .as_ref()
        .and_then(|c| c["saturation"].as_f64())
        .unwrap_or(1.0);
    Ok((hue.unwrap_or(known_h), sat.unwrap_or(known_s)))
}

/// Mireds for a `color_temp@1` request, clamped to the light's range.
fn requested_mireds(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<f64, CommandError> {
    let mireds = match (field_f64(obj, &["mireds"])?, field_f64(obj, &["kelvin"])?) {
        (Some(m), _) if m > 0.0 => m,
        (_, Some(k)) if k > 0.0 => 1_000_000.0 / k,
        _ => {
            return Err(CommandError::invalid(
                "a colour temperature request needs 'kelvin' or 'mireds'",
            ))
        }
    };
    let min = config
        .option_f64("min_mireds")
        .or_else(|| config.option_f64("max_kelvin").map(|k| 1_000_000.0 / k))
        .unwrap_or(50.0);
    let max = config
        .option_f64("max_mireds")
        .or_else(|| config.option_f64("min_kelvin").map(|k| 1_000_000.0 / k))
        .unwrap_or(1000.0)
        .max(min);
    Ok(mireds.round().clamp(min, max))
}

/// The light's own colour temperature unit for `mireds`.
fn device_color_temp(config: &DiscoveryConfig, mireds: f64) -> i64 {
    if config.option_bool("color_temp_kelvin") == Some(true) {
        (1_000_000.0 / mireds).round() as i64
    } else {
        mireds.round() as i64
    }
}

fn encode_light(
    config: &DiscoveryConfig,
    cache: &Map<String, Value>,
    schema: &SchemaName,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let scale = f64::from(config.brightness_scale.max(1));
    let mut out = Out::new(config);
    let mut optimistic_state = Vec::new();
    let s = schema.as_str();
    match config.light_schema.as_str() {
        "json" => {
            let topic = config
                .command_topic
                .clone()
                .ok_or_else(|| CommandError::not_supported("the light has no command_topic"))?;
            let mut cmd = Map::new();
            match s {
                "switch@1" => {
                    let on = field_bool(obj, &["on"])?
                        .ok_or_else(|| CommandError::invalid("the request needs 'on'"))?;
                    cmd.insert(
                        "state".into(),
                        json!(if on {
                            &config.payload_on
                        } else {
                            &config.payload_off
                        }),
                    );
                    optimistic_state.push(Projection::new(sdk::switch(), json!({ "on": on })));
                }
                "brightness@1" => {
                    let level = unit_fraction(obj, &["level"])?
                        .ok_or_else(|| CommandError::invalid("the request needs 'level'"))?;
                    if level == 0.0 {
                        cmd.insert("state".into(), json!(config.payload_off));
                    } else {
                        cmd.insert("state".into(), json!(config.payload_on));
                        cmd.insert(
                            "brightness".into(),
                            json!(((level * scale).round() as i64).max(1)),
                        );
                    }
                    optimistic_state.push(Projection::new(
                        sdk::brightness(),
                        json!({ "level": level }),
                    ));
                }
                "color_temp@1" => {
                    let mireds = requested_mireds(config, obj)?;
                    cmd.insert("state".into(), json!(config.payload_on));
                    cmd.insert(
                        "color_temp".into(),
                        json!(device_color_temp(config, mireds)),
                    );
                }
                "color@1" => {
                    let (h, sat) = requested_hs(cache, obj)?;
                    let modes = config.option_strings("supported_color_modes");
                    let has = |m: &str| modes.iter().any(|x| x == m);
                    cmd.insert("state".into(), json!(config.payload_on));
                    let color = if has("hs") || config.option_bool("hs") == Some(true) {
                        json!({ "h": round_to(h, 2), "s": round_to(sat * 100.0, 2) })
                    } else if has("xy") || config.option_bool("xy") == Some(true) {
                        let (x, y) = rgb_to_xy(hs_to_rgb(h, sat));
                        json!({ "x": x, "y": y })
                    } else {
                        let (r, g, b) = hs_to_rgb(h, sat);
                        json!({ "r": r, "g": g, "b": b })
                    };
                    cmd.insert("color".into(), color);
                }
                _ => {
                    return Err(CommandError::unsupported(format!(
                        "a light does not take {s}"
                    )))
                }
            }
            if let Some(t) = obj.get("transition").and_then(Value::as_f64) {
                cmd.insert("transition".into(), json!(t));
            }
            let bytes = serde_json::to_vec(&Value::Object(cmd))
                .map_err(|e| CommandError::invalid(format!("could not encode the command: {e}")))?;
            out.publish(&topic, bytes);
        }
        "template" => {
            let topic = config
                .command_topic
                .clone()
                .ok_or_else(|| CommandError::not_supported("the light has no command_topic"))?;
            let mut vars = Map::new();
            let mut turn_on = true;
            match s {
                "switch@1" => {
                    turn_on = field_bool(obj, &["on"])?
                        .ok_or_else(|| CommandError::invalid("the request needs 'on'"))?;
                    optimistic_state.push(Projection::new(sdk::switch(), json!({ "on": turn_on })));
                }
                "brightness@1" => {
                    let level = unit_fraction(obj, &["level"])?
                        .ok_or_else(|| CommandError::invalid("the request needs 'level'"))?;
                    turn_on = level > 0.0;
                    vars.insert("brightness".into(), json!((level * scale).round() as i64));
                }
                "color_temp@1" => {
                    let mireds = requested_mireds(config, obj)?;
                    vars.insert(
                        "color_temp".into(),
                        json!(device_color_temp(config, mireds)),
                    );
                }
                "color@1" => {
                    let (h, sat) = requested_hs(cache, obj)?;
                    let (r, g, b) = hs_to_rgb(h, sat);
                    vars.insert("red".into(), json!(r));
                    vars.insert("green".into(), json!(g));
                    vars.insert("blue".into(), json!(b));
                    vars.insert("hue".into(), json!(round_to(h, 2)));
                    vars.insert("sat".into(), json!(round_to(sat * 100.0, 2)));
                }
                _ => {
                    return Err(CommandError::unsupported(format!(
                        "a light does not take {s}"
                    )))
                }
            }
            vars.insert("state".into(), json!(if turn_on { "on" } else { "off" }));
            let key = if turn_on {
                "command_on_template"
            } else {
                "command_off_template"
            };
            let tpl = config
                .option_str(key)
                .ok_or_else(|| CommandError::not_supported(format!("the light has no {key}")))?;
            let body = render_command_template(tpl, &vars)
                .map_err(|e| CommandError::invalid(format!("{key}: {e}")))?;
            out.publish(&topic, body);
        }
        _ => match s {
            "switch@1" => {
                let on = field_bool(obj, &["on"])?
                    .ok_or_else(|| CommandError::invalid("the request needs 'on'"))?;
                let topic = config
                    .command_topic
                    .clone()
                    .ok_or_else(|| CommandError::not_supported("the light has no command_topic"))?;
                let body = if on {
                    &config.payload_on
                } else {
                    &config.payload_off
                };
                out.publish(&topic, body.as_bytes().to_vec());
                optimistic_state.push(Projection::new(sdk::switch(), json!({ "on": on })));
            }
            "brightness@1" => {
                let level = unit_fraction(obj, &["level"])?
                    .ok_or_else(|| CommandError::invalid("the request needs 'level'"))?;
                out.publish_value(
                    "brightness_command_topic",
                    "brightness_command_template",
                    json!((level * scale).round() as i64),
                )?;
                optimistic_state.push(Projection::new(
                    sdk::brightness(),
                    json!({ "level": level }),
                ));
            }
            "color_temp@1" => {
                let mireds = requested_mireds(config, obj)?;
                out.publish_value(
                    "color_temp_command_topic",
                    "color_temp_command_template",
                    json!(device_color_temp(config, mireds)),
                )?;
            }
            "color@1" => {
                let (h, sat) = requested_hs(cache, obj)?;
                if config.topic("hs_command_topic").is_some() {
                    let text = format!(
                        "{},{}",
                        value_text(&fmt_num(h)),
                        value_text(&fmt_num(sat * 100.0))
                    );
                    out.publish_value("hs_command_topic", "hs_command_template", json!(text))?;
                } else if let Some(topic) = config.topic("rgb_command_topic").map(String::from) {
                    let (r, g, b) = hs_to_rgb(h, sat);
                    let body = match config.option_str("rgb_command_template") {
                        Some(tpl) => {
                            let mut vars = Map::new();
                            vars.insert("red".into(), json!(r));
                            vars.insert("green".into(), json!(g));
                            vars.insert("blue".into(), json!(b));
                            render_command_template(tpl, &vars).map_err(|e| {
                                CommandError::invalid(format!("rgb_command_template: {e}"))
                            })?
                        }
                        None => format!("{r},{g},{b}"),
                    };
                    out.publish(&topic, body);
                } else if config.topic("xy_command_topic").is_some() {
                    let (x, y) = rgb_to_xy(hs_to_rgb(h, sat));
                    out.publish_value(
                        "xy_command_topic",
                        "xy_command_template",
                        json!(format!("{x},{y}")),
                    )?;
                } else {
                    return Err(CommandError::not_supported("the light takes no colour"));
                }
            }
            _ => {
                return Err(CommandError::unsupported(format!(
                    "a light does not take {s}"
                )))
            }
        },
    }
    let optimistic = if optimistic(config, None) {
        optimistic_state
    } else {
        Vec::new()
    };
    Ok(Encoded {
        messages: out.messages,
        optimistic,
    })
}

fn encode_fan(config: &DiscoveryConfig, obj: &Map<String, Value>) -> Result<Encoded, CommandError> {
    let mut out = Out::new(config);
    let mut body = Map::new();
    if let Some(on) = field_bool(obj, &["on"])? {
        let topic = config
            .command_topic
            .as_deref()
            .ok_or_else(|| CommandError::not_supported("the fan has no command_topic"))?;
        let payload = if on {
            &config.payload_on
        } else {
            &config.payload_off
        };
        out.publish(topic, payload.as_bytes().to_vec());
        body.insert("on".into(), json!(on));
    }
    if let Some(speed) = field_f64(obj, &["speed", "percentage"])? {
        if !(0.0..=100.0).contains(&speed) {
            return Err(CommandError::out_of_range("'speed' must be 0 to 100"));
        }
        out.publish_value(
            "percentage_command_topic",
            "percentage_command_template",
            num_json(pct_to_speed(config, speed)),
        )?;
        body.insert("speed".into(), num_json(speed));
    }
    let optimistic = if optimistic(config, None) && !body.is_empty() {
        vec![Projection::new(sdk::fan(), Value::Object(body))]
    } else {
        Vec::new()
    };
    Ok(Encoded {
        messages: out.messages,
        optimistic,
    })
}

fn encode_cover(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let mut out = Out::new(config);
    let command_topic = config.command_topic.as_deref();
    if let Some(action) = obj.get("action") {
        let action = action
            .as_str()
            .ok_or_else(|| CommandError::invalid("'action' must be open, close or stop"))?;
        let body = match action {
            "open" => &config.payload_open,
            "close" => &config.payload_close,
            "stop" => &config.payload_stop,
            other => {
                return Err(CommandError::invalid(format!(
                    "unsupported cover action '{other}'"
                )))
            }
        };
        let topic = command_topic
            .ok_or_else(|| CommandError::not_supported("the cover has no command_topic"))?;
        out.publish(topic, body.as_bytes().to_vec());
    }
    if let Some(frac) = unit_fraction(obj, &["position", "target_position"])? {
        let closed = config.option_f64("position_closed").unwrap_or(0.0);
        let open = config.option_f64("position_open").unwrap_or(100.0);
        if config.set_position_topic.is_some() {
            let value = (closed + frac * (open - closed)).round();
            out.publish_value(
                "set_position_topic",
                "set_position_template",
                num_json(value),
            )?;
        } else if let (Some(topic), true) = (command_topic, frac == 0.0 || frac == 1.0) {
            let body = if frac == 1.0 {
                &config.payload_open
            } else {
                &config.payload_close
            };
            out.publish(topic, body.as_bytes().to_vec());
        } else {
            return Err(CommandError::not_supported(
                "the cover cannot move to a position",
            ));
        }
    }
    if let Some(tilt) = unit_fraction(obj, &["tilt", "target_tilt"])? {
        let min = config.option_f64("tilt_min").unwrap_or(0.0);
        let max = config.option_f64("tilt_max").unwrap_or(100.0);
        out.publish_value(
            "tilt_command_topic",
            "tilt_command_template",
            num_json((min + tilt * (max - min)).round()),
        )?;
    }
    Ok(Encoded {
        messages: out.messages,
        optimistic: Vec::new(),
    })
}

fn encode_lock(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let locked = field_bool(obj, &["locked"])?
        .ok_or_else(|| CommandError::invalid("a lock request needs 'locked'"))?;
    if let Some(state) = obj.get("state").and_then(Value::as_str) {
        let wants_locked = match state.trim().to_ascii_lowercase().as_str() {
            "locked" => true,
            "unlocked" => false,
            other => {
                return Err(CommandError::invalid(format!(
                    "unsupported lock state '{other}'"
                )))
            }
        };
        if wants_locked != locked {
            return Err(CommandError::invalid(format!(
                "locked={locked} contradicts state '{state}'"
            )));
        }
    }
    let topic = config
        .command_topic
        .as_deref()
        .ok_or_else(|| CommandError::not_supported("the lock has no command_topic"))?;
    let body = if locked {
        &config.payload_lock
    } else {
        &config.payload_unlock
    };
    let mut out = Out::new(config);
    let rendered = match config.option_str("command_template") {
        Some(tpl) => {
            let mut vars = Map::new();
            vars.insert("value".into(), json!(body));
            render_command_template(tpl, &vars)
                .map_err(|e| CommandError::invalid(format!("command_template: {e}")))?
        }
        None => body.clone(),
    };
    out.publish(topic, rendered);
    Ok(Encoded {
        messages: out.messages,
        optimistic: Vec::new(),
    })
}

fn encode_valve(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let topic = config
        .command_topic
        .as_deref()
        .ok_or_else(|| CommandError::not_supported("the valve has no command_topic"))?;
    let mut out = Out::new(config);
    if let Some(on) = field_bool(obj, &["on", "active"])? {
        let body = if on {
            &config.payload_open
        } else {
            &config.payload_close
        };
        out.publish(topic, body.as_bytes().to_vec());
    } else if let Some(action) = obj.get("action").and_then(Value::as_str) {
        let body = match action {
            "open" => &config.payload_open,
            "close" => &config.payload_close,
            "stop" => &config.payload_stop,
            other => {
                return Err(CommandError::invalid(format!(
                    "unsupported valve action '{other}'"
                )))
            }
        };
        out.publish(topic, body.as_bytes().to_vec());
    } else if let Some(frac) = unit_fraction(obj, &["position"])? {
        if config.option_bool("reports_position") != Some(true) {
            return Err(CommandError::not_supported(
                "the valve cannot move to a position",
            ));
        }
        let closed = config.option_f64("position_closed").unwrap_or(0.0);
        let open = config.option_f64("position_open").unwrap_or(100.0);
        out.publish(
            topic,
            value_text(&num_json((closed + frac * (open - closed)).round())),
        );
    }
    Ok(Encoded {
        messages: out.messages,
        optimistic: Vec::new(),
    })
}

fn encode_alarm(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let target = obj
        .get("target_state")
        .or_else(|| obj.get("mode"))
        .and_then(Value::as_str)
        .ok_or_else(|| CommandError::invalid("an alarm request needs 'target_state'"))?;
    let (key, default) = match target {
        "disarmed" => ("payload_disarm", "DISARM"),
        "armed_home" | "stay_armed" => ("payload_arm_home", "ARM_HOME"),
        "armed_away" | "away_armed" => ("payload_arm_away", "ARM_AWAY"),
        "armed_night" | "night_armed" => ("payload_arm_night", "ARM_NIGHT"),
        "armed_vacation" => ("payload_arm_vacation", "ARM_VACATION"),
        "triggered" | "panic" => ("payload_trigger", "TRIGGER"),
        other => {
            return Err(CommandError::invalid(format!(
                "unsupported alarm state '{other}'"
            )))
        }
    };
    let action = opt_or(config, key, default).to_string();
    let topic = config
        .command_topic
        .as_deref()
        .ok_or_else(|| CommandError::not_supported("the alarm has no command_topic"))?;
    let body = match config.option_str("command_template") {
        Some(tpl) => {
            let mut vars = Map::new();
            vars.insert("action".into(), json!(action));
            // Only a code the device's own discovery payload carries; never a remote code.
            if let Some(code) = config
                .option_str("code")
                .filter(|c| !c.starts_with("REMOTE_CODE"))
            {
                vars.insert("code".into(), json!(code));
            }
            render_command_template(tpl, &vars)
                .map_err(|e| CommandError::invalid(format!("command_template: {e}")))?
        }
        None => action,
    };
    let mut out = Out::new(config);
    out.publish(topic, body);
    Ok(Encoded {
        messages: out.messages,
        optimistic: Vec::new(),
    })
}

fn encode_thermostat(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let mut out = Out::new(config);
    let mode = obj.get("mode").and_then(Value::as_str);
    let target = field_f64(obj, &["target_celsius"])?;
    // Check every field before publishing anything, so a refused request changes nothing.
    if let Some(mode) = mode {
        let modes = config.option_strings("modes");
        if !modes.is_empty() && !modes.iter().any(|m| m == mode) {
            return Err(CommandError::invalid(format!(
                "the thermostat has no mode '{mode}'"
            )));
        }
        if config.mode_command_topic.is_none() {
            return Err(CommandError::not_supported(
                "the thermostat has no mode_command_topic",
            ));
        }
    }
    if let Some(c) = target {
        let in_unit = if is_fahrenheit(config) {
            c * 9.0 / 5.0 + 32.0
        } else {
            c
        };
        let min = config.option_f64("min_temp");
        let max = config.option_f64("max_temp");
        if min.is_some_and(|m| in_unit < m) || max.is_some_and(|m| in_unit > m) {
            return Err(CommandError::out_of_range(
                "the target is outside the thermostat's range",
            ));
        }
        if let Some(mode) = mode {
            out.publish_value("mode_command_topic", "mode_command_template", json!(mode))?;
        }
        out.publish_value(
            "temperature_command_topic",
            "temperature_command_template",
            fmt_num(round_to(in_unit, 1)),
        )?;
    } else if let Some(mode) = mode {
        out.publish_value("mode_command_topic", "mode_command_template", json!(mode))?;
    }
    Ok(Encoded {
        messages: out.messages,
        optimistic: Vec::new(),
    })
}

fn encode_number(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let value = field_f64(obj, &["value"])?
        .ok_or_else(|| CommandError::invalid("the request needs 'value'"))?;
    let (min, max, _) = number_bounds(config);
    if value < min || value > max {
        return Err(CommandError::out_of_range(format!(
            "'value' must be {} to {}",
            value_text(&num_json(min)),
            value_text(&num_json(max))
        )));
    }
    let mut out = Out::new(config);
    out.publish_value("command_topic", "command_template", fmt_num(value))?;
    let optimistic = if optimistic(config, None) {
        vec![Projection::new(
            schemas::number(),
            json!({ "value": fmt_num(value) }),
        )]
    } else {
        Vec::new()
    };
    Ok(Encoded {
        messages: out.messages,
        optimistic,
    })
}

fn encode_select(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let option = obj
        .get("option")
        .and_then(Value::as_str)
        .ok_or_else(|| CommandError::invalid("the request needs 'option'"))?;
    let options = config.option_strings("options");
    if !options.iter().any(|o| o == option) {
        return Err(CommandError::invalid(format!(
            "'{option}' is not one of the options"
        )));
    }
    let mut out = Out::new(config);
    out.publish_value("command_topic", "command_template", json!(option))?;
    let optimistic = if optimistic(config, None) {
        vec![Projection::new(
            schemas::select(),
            json!({ "option": option, "options": options }),
        )]
    } else {
        Vec::new()
    };
    Ok(Encoded {
        messages: out.messages,
        optimistic,
    })
}

fn encode_humidifier(
    config: &DiscoveryConfig,
    obj: &Map<String, Value>,
) -> Result<Encoded, CommandError> {
    let mut out = Out::new(config);
    if let Some(on) = field_bool(obj, &["on"])? {
        let topic = config
            .command_topic
            .as_deref()
            .ok_or_else(|| CommandError::not_supported("the humidifier has no command_topic"))?;
        let body = if on {
            &config.payload_on
        } else {
            &config.payload_off
        };
        out.publish(topic, body.as_bytes().to_vec());
    }
    if let Some(target) = field_f64(obj, &["target_humidity"])? {
        let min = config.option_f64("min_humidity").unwrap_or(0.0);
        let max = config.option_f64("max_humidity").unwrap_or(100.0);
        if target < min || target > max {
            return Err(CommandError::out_of_range(
                "the target humidity is out of range",
            ));
        }
        out.publish_value(
            "target_humidity_command_topic",
            "target_humidity_command_template",
            fmt_num(target),
        )?;
    }
    if let Some(mode) = obj.get("mode").and_then(Value::as_str) {
        out.publish_value("mode_command_topic", "mode_command_template", json!(mode))?;
    }
    Ok(Encoded {
        messages: out.messages,
        optimistic: Vec::new(),
    })
}

/// Turns a request on one of the older MQTT-only request schemas
/// (`light.command.request@1`) into MQTT messages. Kept so existing routines and clients keep
/// working on non-Critical entities; a Critical entity never accepts these.
pub fn encode_legacy_command(
    config: &DiscoveryConfig,
    request_payload: &Value,
) -> Result<Vec<MqttMessage>, String> {
    let qos = QoS::from_u8(config.qos);
    let retain = config.retain;
    let obj = request_payload
        .as_object()
        .ok_or_else(|| "request payload must be a JSON object".to_string())?;
    let msg = |topic: &str, body: Vec<u8>| {
        MqttMessage::new(topic.to_string(), body)
            .with_qos(qos)
            .with_retain(retain)
    };

    let mut msgs = Vec::new();
    match config.component {
        DiscoveryComponent::Light => {
            if config.light_schema == "json" {
                let cmd_topic = config
                    .command_topic
                    .as_ref()
                    .ok_or_else(|| "light has no command_topic".to_string())?;
                let mut cmd = Map::new();
                if let Some(on) = obj.get("on").and_then(Value::as_bool) {
                    cmd.insert(
                        "state".to_string(),
                        json!(if on {
                            &config.payload_on
                        } else {
                            &config.payload_off
                        }),
                    );
                }
                if let Some(bri) = obj.get("brightness").and_then(Value::as_u64) {
                    cmd.insert("brightness".to_string(), json!(bri));
                } else if let Some(pct) = obj.get("brightness_pct").and_then(Value::as_f64) {
                    let scaled = ((pct.clamp(0.0, 100.0) / 100.0)
                        * f64::from(config.brightness_scale))
                    .round() as u64;
                    cmd.insert("brightness".to_string(), json!(scaled));
                }
                for key in ["color_temp", "color", "transition"] {
                    if let Some(v) = obj.get(key) {
                        cmd.insert(key.to_string(), v.clone());
                    }
                }
                let bytes = serde_json::to_vec(&Value::Object(cmd))
                    .map_err(|e| format!("failed to encode light command JSON: {e}"))?;
                msgs.push(msg(cmd_topic, bytes));
            } else {
                if let Some(on) = obj.get("on").and_then(Value::as_bool) {
                    let cmd_topic = config
                        .command_topic
                        .as_ref()
                        .ok_or_else(|| "light has no command_topic".to_string())?;
                    let body = if on {
                        &config.payload_on
                    } else {
                        &config.payload_off
                    };
                    msgs.push(msg(cmd_topic, body.as_bytes().to_vec()));
                }
                if let Some(bri_topic) = &config.brightness_command_topic {
                    if let Some(bri) = obj.get("brightness").and_then(Value::as_u64) {
                        msgs.push(msg(bri_topic, bri.to_string().into_bytes()));
                    } else if let Some(pct) = obj.get("brightness_pct").and_then(Value::as_f64) {
                        let scaled = ((pct.clamp(0.0, 100.0) / 100.0)
                            * f64::from(config.brightness_scale))
                        .round() as u64;
                        msgs.push(msg(bri_topic, scaled.to_string().into_bytes()));
                    }
                }
                if let (Some(rgb_topic), Some(rgb)) = (
                    &config.rgb_command_topic,
                    obj.get("rgb").and_then(Value::as_array),
                ) {
                    let parts: Vec<String> = rgb
                        .iter()
                        .filter_map(Value::as_u64)
                        .map(|n| n.to_string())
                        .collect();
                    if parts.len() == 3 {
                        msgs.push(msg(rgb_topic, parts.join(",").into_bytes()));
                    }
                }
                if let (Some(ct_topic), Some(ct)) = (
                    &config.color_temp_command_topic,
                    obj.get("color_temp").and_then(Value::as_u64),
                ) {
                    msgs.push(msg(ct_topic, ct.to_string().into_bytes()));
                }
            }
        }
        DiscoveryComponent::Switch => {
            let cmd_topic = config
                .command_topic
                .as_ref()
                .ok_or_else(|| "switch has no command_topic".to_string())?;
            let on = obj
                .get("on")
                .and_then(Value::as_bool)
                .ok_or_else(|| "switch command requires boolean 'on'".to_string())?;
            let body = if on {
                &config.payload_on
            } else {
                &config.payload_off
            };
            msgs.push(msg(cmd_topic, body.as_bytes().to_vec()));
        }
        DiscoveryComponent::Climate => {
            if let Some(mode) = obj.get("mode").and_then(Value::as_str) {
                let topic = config
                    .mode_command_topic
                    .as_ref()
                    .ok_or_else(|| "climate has no mode_command_topic".to_string())?;
                msgs.push(msg(topic, mode.as_bytes().to_vec()));
            }
            if let Some(temp) = obj.get("target_temperature").and_then(Value::as_f64) {
                let topic = config
                    .temperature_command_topic
                    .as_ref()
                    .ok_or_else(|| "climate has no temperature_command_topic".to_string())?;
                msgs.push(msg(topic, temp.to_string().into_bytes()));
            }
        }
        DiscoveryComponent::Button => {
            let cmd_topic = config
                .command_topic
                .as_ref()
                .ok_or_else(|| "button has no command_topic".to_string())?;
            msgs.push(msg(cmd_topic, config.payload_press.as_bytes().to_vec()));
        }
        DiscoveryComponent::Fan => {
            if let Some(on) = obj.get("on").and_then(Value::as_bool) {
                let cmd_topic = config
                    .command_topic
                    .as_ref()
                    .ok_or_else(|| "fan has no command_topic".to_string())?;
                let body = if on {
                    &config.payload_on
                } else {
                    &config.payload_off
                };
                msgs.push(msg(cmd_topic, body.as_bytes().to_vec()));
            }
            if let Some(pct) = obj.get("percentage").and_then(Value::as_u64) {
                let pct_topic = config
                    .percentage_command_topic
                    .as_ref()
                    .ok_or_else(|| "fan has no percentage_command_topic".to_string())?;
                msgs.push(msg(pct_topic, pct.min(100).to_string().into_bytes()));
            }
        }
        other => {
            return Err(format!(
                "a {} takes only its standard trait, not an MQTT-only request",
                other.as_str()
            ));
        }
    }

    if msgs.is_empty() {
        return Err("command request contained no actionable fields".to_string());
    }
    Ok(msgs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::DiscoveryTopic;

    fn config(component: &str, payload: Value) -> DiscoveryConfig {
        let topic = DiscoveryTopic::parse(
            &format!("homeassistant/{component}/x/config"),
            "homeassistant",
        )
        .unwrap();
        DiscoveryConfig::from_value(&topic, &payload).unwrap()
    }

    fn standard(projections: &[Projection], name: &str) -> Option<Value> {
        projections
            .iter()
            .find(|p| p.schema.as_str() == name)
            .map(|p| p.payload.clone())
    }

    #[test]
    fn colour_conversions_round_trip() {
        assert_eq!(hs_to_rgb(0.0, 1.0), (255, 0, 0));
        assert_eq!(hs_to_rgb(120.0, 1.0), (0, 255, 0));
        assert_eq!(hs_to_rgb(240.0, 1.0), (0, 0, 255));
        assert_eq!(hs_to_rgb(0.0, 0.0), (255, 255, 255));
        let (h, s) = rgb_to_hs((255, 128, 0));
        assert!((h - 30.1).abs() < 0.5 && (s - 1.0).abs() < 1e-9);
        let (x, y) = rgb_to_xy((255, 0, 0));
        let back = xy_to_rgb(x, y);
        assert_eq!(back.0, 255);
        assert!(back.1 < 10 && back.2 < 10);
        assert_eq!(xy_to_rgb(0.3, 0.0), (255, 255, 255));
    }

    #[test]
    fn critical_components_take_only_their_critical_trait() {
        for (component, trait_name) in [
            ("lock", "lock@1"),
            ("cover", "cover@1"),
            ("valve", "valve@1"),
            ("alarm_control_panel", "security_system@1"),
        ] {
            let cfg = config(component, json!({"cmd_t": "x/set", "stat_t": "x/state"}));
            let (_, accepted) = trait_schemas(&cfg);
            assert_eq!(accepted, vec![SchemaName::parse(trait_name).unwrap()]);
            assert!(is_critical(cfg.component));
        }
    }

    #[test]
    fn a_critical_write_never_carries_an_optimistic_state() {
        let lock = config("lock", json!({"cmd_t": "door/set", "optimistic": true}));
        let encoded =
            encode_command(&lock, &Map::new(), &sdk::lock(), &json!({"locked": true})).unwrap();
        assert_eq!(encoded.messages[0].payload, b"LOCK");
        assert!(encoded.optimistic.is_empty());
        let cover = config("cover", json!({"cmd_t": "g/set", "optimistic": true}));
        let encoded = encode_command(
            &cover,
            &Map::new(),
            &sdk::cover(),
            &json!({"action": "open"}),
        )
        .unwrap();
        assert!(encoded.optimistic.is_empty());
        let bad = encode_command(
            &lock,
            &Map::new(),
            &sdk::lock(),
            &json!({"locked": true, "state": "unlocked"}),
        );
        assert_eq!(bad.unwrap_err().code, "invalid_payload");
        let legacy = encode_legacy_command(&lock, &json!({"action": "unlock"}));
        assert!(
            legacy.is_err(),
            "a Critical entity never takes an MQTT-only request"
        );
    }

    #[test]
    fn an_optimistic_switch_reports_what_it_was_asked_and_a_stateful_one_does_not() {
        let plain = config("switch", json!({"cmd_t": "p/set"}));
        let encoded =
            encode_command(&plain, &Map::new(), &sdk::switch(), &json!({"on": true})).unwrap();
        assert_eq!(encoded.optimistic.len(), 1);
        let stateful = config("switch", json!({"cmd_t": "p/set", "stat_t": "p/state"}));
        let encoded =
            encode_command(&stateful, &Map::new(), &sdk::switch(), &json!({"on": true})).unwrap();
        assert!(encoded.optimistic.is_empty());
        let forced = config(
            "switch",
            json!({"cmd_t": "p/set", "stat_t": "p/state", "opt": true}),
        );
        let encoded =
            encode_command(&forced, &Map::new(), &sdk::switch(), &json!({"on": false})).unwrap();
        assert_eq!(encoded.optimistic[0].payload, json!({"on": false}));
    }

    #[test]
    fn a_lock_word_it_never_declared_reports_nothing_standard() {
        let lock = config("lock", json!({"stat_t": "l/state"}));
        for (raw, expected) in [
            ("LOCKED", Some(json!({"locked": true, "state": "locked"}))),
            (
                "UNLOCKED",
                Some(json!({"locked": false, "state": "unlocked"})),
            ),
            ("JAMMED", Some(json!({"locked": false, "state": "jammed"}))),
            ("whatever", None),
        ] {
            let out = decode_state(&lock, &mut Map::new(), "l/state", raw, false, true);
            assert_eq!(standard(&out, "lock@1"), expected, "{raw}");
            assert!(standard(&out, "lock.state@1").is_some());
        }
    }

    #[test]
    fn legacy_facts_are_left_out_only_where_a_standard_trait_says_the_same() {
        let sw = config("switch", json!({"stat_t": "s"}));
        let out = decode_state(&sw, &mut Map::new(), "s", "ON", false, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].schema, sdk::switch());
        let generic = config("sensor", json!({"stat_t": "s", "dev_cla": "pm25"}));
        let out = decode_state(&generic, &mut Map::new(), "s", "12", false, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].schema, schemas::sensor_reading());
    }

    #[test]
    fn a_template_that_does_not_apply_says_nothing() {
        let sw = config(
            "switch",
            json!({"stat_t": "stat/t/RESULT", "val_tpl": "{{ value_json.POWER1 }}"}),
        );
        let out = decode_state(
            &sw,
            &mut Map::new(),
            "stat/t/RESULT",
            r#"{"Dimmer":5}"#,
            false,
            true,
        );
        assert!(out.is_empty());
        let out = decode_state(
            &sw,
            &mut Map::new(),
            "stat/t/RESULT",
            r#"{"POWER1":"OFF"}"#,
            false,
            true,
        );
        assert_eq!(standard(&out, "switch@1"), Some(json!({"on": false})));
    }

    #[test]
    fn fan_speed_ranges_scale_both_ways() {
        let fan = config(
            "fan",
            json!({"pct_cmd_t": "f/pct", "spd_rng_min": 1, "spd_rng_max": 3}),
        );
        assert_eq!(pct_to_speed(&fan, 100.0), 3.0);
        assert_eq!(pct_to_speed(&fan, 34.0), 2.0);
        assert_eq!(pct_to_speed(&fan, 33.0), 1.0);
        assert_eq!(pct_to_speed(&fan, 0.0), 0.0);
        assert_eq!(speed_to_pct(&fan, 3.0), 100.0);
        assert_eq!(speed_to_pct(&fan, 1.0), 33.0);
        let refused = encode_command(&fan, &Map::new(), &sdk::fan(), &json!({"speed": 101}));
        assert_eq!(refused.unwrap_err().code, "out_of_range");
    }

    #[test]
    fn template_lights_render_their_command_templates() {
        let light = config(
            "light",
            json!({"schema": "template", "cmd_t": "l/set",
                   "cmd_on_tpl": "on,{{ brightness|d }},{{ red|d }}-{{ green|d }}-{{ blue|d }}",
                   "cmd_off_tpl": "off", "stat_t": "l/state",
                   "stat_tpl": "{{ value_json.s }}", "bri_tpl": "{{ value_json.b }}"}),
        );
        let caps = light_caps(&light);
        assert!(caps.brightness && caps.color);
        let enc = encode_command(
            &light,
            &Map::new(),
            &sdk::brightness(),
            &json!({"level": 0.5}),
        )
        .unwrap();
        for value in [json!({"hex":"#00ff00"}), json!({"r":0,"g":255,"b":0})] {
            let color = encode_command(&light, &Map::new(), &sdk::color(), &value).unwrap();
            assert_eq!(color.messages[0].payload, b"on,,0-255-0");
        }
        let mut scaled = light.clone();
        scaled.brightness_scale = 100;
        assert_eq!(
            encode_command(
                &scaled,
                &Map::new(),
                &sdk::brightness(),
                &json!({"level":0.6})
            )
            .unwrap()
            .messages[0]
                .payload,
            b"on,60,--"
        );
        assert_eq!(enc.messages[0].payload, b"on,128,--");
        let enc = encode_command(
            &light,
            &Map::new(),
            &sdk::color(),
            &json!({"hue": 0.0, "saturation": 1.0}),
        )
        .unwrap();
        assert_eq!(enc.messages[0].payload, b"on,,255-0-0");
        let enc =
            encode_command(&light, &Map::new(), &sdk::switch(), &json!({"on": false})).unwrap();
        assert_eq!(enc.messages[0].payload, b"off");
        let out = decode_state(
            &light,
            &mut Map::new(),
            "l/state",
            r#"{"s":"on","b":255}"#,
            false,
            true,
        );
        assert_eq!(standard(&out, "switch@1"), Some(json!({"on": true})));
        assert_eq!(standard(&out, "brightness@1"), Some(json!({"level": 1.0})));
    }

    #[test]
    fn json_lights_speak_xy_and_kelvin_when_they_say_so() {
        let light = config(
            "light",
            json!({"schema": "json", "cmd_t": "l/set", "stat_t": "l",
                   "sup_clrm": ["xy", "color_temp"], "clr_temp_k": true}),
        );
        let enc = encode_command(
            &light,
            &Map::new(),
            &sdk::color_temp(),
            &json!({"kelvin": 2700}),
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&enc.messages[0].payload).unwrap();
        assert_eq!(body["color_temp"], json!(2703));
        let enc = encode_command(
            &light,
            &Map::new(),
            &sdk::color(),
            &json!({"hue": 0.0, "saturation": 1.0}),
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&enc.messages[0].payload).unwrap();
        assert!(body["color"]["x"].as_f64().unwrap() > 0.6);
        let out = decode_state(
            &light,
            &mut Map::new(),
            "l",
            r#"{"state":"ON","color_temp":4000,"color":{"x":0.64,"y":0.33}}"#,
            false,
            true,
        );
        assert_eq!(
            standard(&out, "color_temp@1"),
            Some(json!({"kelvin": 4000, "mireds": 250}))
        );
        let color = standard(&out, "color@1").unwrap();
        assert!(color["hue"].as_f64().unwrap() < 5.0);
    }

    #[test]
    fn availability_modes_combine_topics() {
        let mut cfg = config(
            "switch",
            json!({"avty": [{"t": "a"}, {"t": "b"}], "avty_mode": "all"}),
        );
        let mut states = BTreeMap::new();
        assert_eq!(
            apply_availability(&cfg, &mut states, "a", "online"),
            Some(false)
        );
        assert_eq!(
            apply_availability(&cfg, &mut states, "b", "online"),
            Some(true)
        );
        assert_eq!(apply_availability(&cfg, &mut states, "b", "garbage"), None);
        cfg.availability_mode = AvailabilityMode::Latest;
        assert_eq!(
            apply_availability(&cfg, &mut states, "a", "offline"),
            Some(false)
        );
        cfg.availability_mode = AvailabilityMode::Any;
        assert_eq!(
            apply_availability(&cfg, &mut states, "a", "offline"),
            Some(true)
        );
    }

    #[test]
    fn requests_are_checked_before_anything_is_sent() {
        let clim = config(
            "climate",
            json!({"mode_cmd_t": "c/mode", "temp_cmd_t": "c/t", "modes": ["off", "heat"], "max_temp": 30}),
        );
        let bad_mode = encode_command(
            &clim,
            &Map::new(),
            &sdk::thermostat(),
            &json!({"mode": "cool"}),
        );
        assert_eq!(bad_mode.unwrap_err().code, "invalid_payload");
        let too_hot = encode_command(
            &clim,
            &Map::new(),
            &sdk::thermostat(),
            &json!({"mode": "heat", "target_celsius": 31}),
        );
        assert_eq!(too_hot.unwrap_err().code, "out_of_range");
        let light = config("light", json!({"cmd_t": "l/set", "bri_cmd_t": "l/b"}));
        let bad = encode_command(
            &light,
            &Map::new(),
            &sdk::brightness(),
            &json!({"level": 2}),
        );
        assert_eq!(bad.unwrap_err().code, "out_of_range");
        let wrong = encode_command(&light, &Map::new(), &sdk::lock(), &json!({"locked": true}));
        assert_eq!(wrong.unwrap_err().code, "unsupported_command");
    }
}
