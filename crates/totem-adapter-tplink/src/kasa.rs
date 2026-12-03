//! Pure JSON vocabulary of the legacy TP-Link Kasa ("Smart Home") protocol.
//!
//! Every legacy Kasa device answers XOR-framed JSON on port 9999. This module builds the request
//! documents and reads the reply documents; the framing lives in [`crate::xor`] and the Totem
//! mapping lives in [`crate::codec`]. Nothing here touches a socket.
//!
//! # Request documents this adapter sends
//!
//! ```text
//!   {"system":{"get_sysinfo":{}}}
//!   {"system":{"set_relay_state":{"state":1}}}
//!   {"context":{"child_ids":["<id>"]},"system":{"set_relay_state":{"state":1}}}
//!   {"smartlife.iot.dimmer":{"set_switch_state":{"state":1}}}
//!   {"smartlife.iot.dimmer":{"set_brightness":{"brightness":50,"transition_period":500}}}
//!   {"smartlife.iot.smartbulb.lightingservice":{"transition_light_state":{ ... }}}
//!   {"emeter":{"get_realtime":{}}}
//!   {"smartlife.iot.common.emeter":{"get_realtime":{}}}
//! ```
//!
//! Every key in those documents is a fixed literal and every value is a number, a boolean or a
//! boolean literal, so no device-supplied string is ever reflected into a command. The one
//! exception is a child outlet id, which is validated against the path-segment alphabet and a
//! length cap before it is used.
//!
//! # Reply documents this adapter reads
//!
//! `system.get_sysinfo` is read for `model`, `type`, `deviceId`, `alias`, `relay_state`,
//! `brightness`, `hue`, `saturation`, `color_temp`, `feature`, `err_code` and the `children`
//! array of a multi-outlet strip. `emeter.get_realtime` (or its
//! `smartlife.iot.common.emeter` twin on bulbs) is read for `power`, `voltage`, `current` and
//! `total`.
//!
//! # What is verified and what is inferred
//!
//! Verified against public protocol descriptions (see "Sources"): the module paths, the
//! `set_relay_state` / `set_brightness` / `transition_light_state` shapes, the `context.child_ids`
//! targeting of a strip's individual outlets, the sysinfo fields listed above, and the emeter
//! field names with watt / volt / ampere / kilowatt-hour units.
//!
//! Inferred, and therefore treated conservatively:
//!
//! - **Energy support detection.** A device is assumed to expose an energy meter when its
//!   `feature` string contains `ENE`. That heuristic is this adapter's own reading of a
//!   device-specific string, not a documented contract, so a wrong guess is harmless: the codec
//!   stops asking after the first error either way.
//! - **Dimmer detection.** A plug-type device that reports `brightness` in `get_sysinfo` is
//!   treated as a dimmer. A device that never reports brightness simply never grows a
//!   `brightness@1` surface.
//! - **Unit sanity.** Readings outside generous physical bounds are dropped rather than
//!   published, so a glitching device cannot put a megawatt on the bus.
//!
//! # Sources
//!
//! - Protocol description with real captures of `get_sysinfo`, the `children` array and the
//!   port/UDP framing: <https://github.com/pascal-fb-martin/housekasa>
//! - Reverse-engineering write-up of the HS110 including `get_sysinfo` and the emeter
//!   real-time query: <https://www.softscheck.com/en/blog/tp-link-reverse-engineering/>
//! - Independent description of the IOT vs SMART command shapes (`set_relay_state` /
//!   `get_sysinfo` versus `set_device_info` / `get_device_info`):
//!   <https://github.com/jagdeep85/control4-kasa-cloud-driver>

use std::fmt;

use serde_json::{json, Value};

/// Module path of the plain energy meter.
pub const EMETER_MODULE: &str = "emeter";

/// Module path of the energy meter on bulbs.
pub const COMMON_EMETER_MODULE: &str = "smartlife.iot.common.emeter";

/// Largest number of child outlets tracked from one status document.
pub const MAX_CHILDREN: usize = 16;

/// Largest accepted length of a device- or child-supplied identifier.
pub const MAX_ID_LEN: usize = 64;

/// Largest accepted length of a device-supplied alias, in characters.
pub const MAX_ALIAS_BYTES: usize = 96;

/// Upper plausibility bound on an instantaneous power reading, in watts.
pub const MAX_POWER_WATTS: f64 = 1.0e5;

/// Upper plausibility bound on a voltage reading, in volts.
pub const MAX_VOLTAGE_VOLTS: f64 = 1.0e3;

/// Upper plausibility bound on a current reading, in amperes.
pub const MAX_CURRENT_AMPS: f64 = 1.0e3;

/// Largest accepted percentage (brightness, saturation).
pub const MAX_PERCENT: u8 = 100;

/// Largest accepted hue, in degrees.
pub const MAX_HUE_DEGREES: u16 = 360;

/// Everything that can go wrong building or reading a Kasa document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KasaError {
    /// A required field was absent.
    MissingField {
        /// The dotted path that was missing.
        field: &'static str,
    },
    /// A document reported a non-zero `err_code`.
    DeviceError {
        /// The reported code.
        code: i64,
    },
    /// A child outlet id was not a safe path segment.
    UnsafeChildId,
    /// A command parameter was outside the range the protocol accepts.
    InvalidParameter {
        /// Which parameter was rejected.
        parameter: &'static str,
    },
    /// A document was not JSON, or not the JSON shape expected.
    Malformed {
        /// Human-readable cause.
        message: String,
    },
}

impl fmt::Display for KasaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField { field } => write!(f, "document is missing {field}"),
            Self::DeviceError { code } => write!(f, "device reported err_code {code}"),
            Self::UnsafeChildId => f.write_str("child outlet id is not a safe identifier"),
            Self::InvalidParameter { parameter } => {
                write!(f, "parameter {parameter} is out of range")
            }
            Self::Malformed { message } => write!(f, "malformed document: {message}"),
        }
    }
}

impl std::error::Error for KasaError {}

/// Returns `true` for an identifier usable as a Totem path segment.
#[must_use]
pub fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Truncates and strips control characters from a device-supplied display string.
///
/// The result is used for diagnostics and never for a key, a path or a command.
#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_ALIAS_BYTES)
        .collect()
}

fn number_field(value: &Value, key: &str) -> Option<f64> {
    value
        .get(key)
        .and_then(Value::as_f64)
        .filter(|number| number.is_finite())
}

/// Reads a Kasa boolean, which devices send as `true`/`false` or as `0`/`1`.
fn bool_field(value: &Value, key: &str) -> Option<bool> {
    match value.get(key) {
        Some(Value::Bool(flag)) => Some(*flag),
        Some(Value::Number(number)) => number.as_i64().map(|raw| raw != 0),
        _ => None,
    }
}

fn percent_field(value: &Value, key: &str) -> Option<u8> {
    let raw = value.get(key)?.as_i64()?;
    if !(0..=i64::from(MAX_PERCENT)).contains(&raw) {
        return None;
    }
    Some(raw as u8)
}

fn hue_field(value: &Value, key: &str) -> Option<u16> {
    let raw = value.get(key)?.as_i64()?;
    if !(0..=i64::from(MAX_HUE_DEGREES)).contains(&raw) {
        return None;
    }
    Some(raw as u16)
}

fn kelvin_field(value: &Value, key: &str) -> Option<u16> {
    let raw = value.get(key)?.as_i64()?;
    if !(0..=i64::from(u16::MAX)).contains(&raw) {
        return None;
    }
    Some(raw as u16)
}

fn text_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(sanitize_text)
        .filter(|text| !text.is_empty())
}

/// `{"system":{"get_sysinfo":{}}}`.
#[must_use]
pub fn get_sysinfo_request() -> String {
    json!({ "system": { "get_sysinfo": {} } }).to_string()
}

/// `system.set_relay_state`, optionally targeted at one child outlet of a strip.
///
/// # Errors
///
/// [`KasaError::UnsafeChildId`] when `child_id` is not a safe identifier.
pub fn set_relay_state_request(on: bool, child_id: Option<&str>) -> Result<String, KasaError> {
    let state = if on { 1 } else { 0 };
    match child_id {
        Some(id) => {
            if !is_safe_id(id) {
                return Err(KasaError::UnsafeChildId);
            }
            Ok(json!({
                "context": { "child_ids": [id] },
                "system": { "set_relay_state": { "state": state } }
            })
            .to_string())
        }
        None => Ok(json!({ "system": { "set_relay_state": { "state": state } } }).to_string()),
    }
}

/// `smartlife.iot.dimmer.set_switch_state`.
#[must_use]
pub fn dimmer_set_switch_state_request(on: bool) -> String {
    json!({
        "smartlife.iot.dimmer": { "set_switch_state": { "state": if on { 1 } else { 0 } } }
    })
    .to_string()
}

/// `smartlife.iot.dimmer.set_brightness`.
///
/// # Errors
///
/// [`KasaError::InvalidParameter`] when `brightness` exceeds [`MAX_PERCENT`].
pub fn dimmer_set_brightness_request(
    brightness: u8,
    transition_period_ms: u32,
) -> Result<String, KasaError> {
    if brightness > MAX_PERCENT {
        return Err(KasaError::InvalidParameter {
            parameter: "brightness",
        });
    }
    Ok(json!({
        "smartlife.iot.dimmer": {
            "set_brightness": {
                "brightness": brightness,
                "transition_period": transition_period_ms
            }
        }
    })
    .to_string())
}

/// The fields of one `transition_light_state` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BulbTransition {
    /// Relay state of the bulb.
    pub on: bool,
    /// Brightness percentage, when it should be sent.
    pub brightness: Option<u8>,
    /// Hue in degrees, when the command selects colour mode.
    pub hue: Option<u16>,
    /// Saturation percentage, when the command selects colour mode.
    pub saturation: Option<u8>,
    /// Colour temperature in kelvin, when the command selects white mode.
    pub color_temp: Option<u16>,
    /// Transition duration in milliseconds.
    pub transition_period_ms: u32,
}

/// `smartlife.iot.smartbulb.lightingservice.transition_light_state`.
///
/// `ignore_default` is always `true`: this adapter states every field it wants rather than
/// inheriting the bulb's power-on default, which is what makes a replayed command deterministic.
///
/// # Errors
///
/// [`KasaError::InvalidParameter`] when a percentage or hue is out of range.
pub fn bulb_transition_light_state_request(state: &BulbTransition) -> Result<String, KasaError> {
    if state.brightness.is_some_and(|value| value > MAX_PERCENT) {
        return Err(KasaError::InvalidParameter {
            parameter: "brightness",
        });
    }
    if state.saturation.is_some_and(|value| value > MAX_PERCENT) {
        return Err(KasaError::InvalidParameter {
            parameter: "saturation",
        });
    }
    if state.hue.is_some_and(|value| value > MAX_HUE_DEGREES) {
        return Err(KasaError::InvalidParameter { parameter: "hue" });
    }

    let mut params = json!({
        "ignore_default": true,
        "transition_period": state.transition_period_ms,
        "on_off": if state.on { 1 } else { 0 },
        "mode": "normal"
    });
    if let Some(brightness) = state.brightness {
        params["brightness"] = json!(brightness);
    }
    if let Some(hue) = state.hue {
        params["hue"] = json!(hue);
    }
    if let Some(saturation) = state.saturation {
        params["saturation"] = json!(saturation);
    }
    if let Some(color_temp) = state.color_temp {
        params["color_temp"] = json!(color_temp);
    }

    Ok(json!({
        "smartlife.iot.smartbulb.lightingservice": { "transition_light_state": params }
    })
    .to_string())
}

/// `<module>.get_realtime` for the plain or the common energy meter.
#[must_use]
pub fn emeter_get_realtime_request(module: &str) -> String {
    json!({ module: { "get_realtime": {} } }).to_string()
}

/// One child outlet of a multi-outlet strip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KasaChild {
    /// The child's stable identifier, already validated as a safe path segment.
    pub id: String,
    /// The child's alias, sanitized for display only.
    pub alias: Option<String>,
    /// The child's relay state, when reported.
    pub on: Option<bool>,
}

/// The subset of `system.get_sysinfo` this adapter models.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct KasaSysInfo {
    /// Stable device identifier, sanitized for display only.
    pub device_id: Option<String>,
    /// Model string, for example `HS110`.
    pub model: Option<String>,
    /// Device type string, for example `IOT.SMARTPLUGSWITCH`.
    pub device_type: Option<String>,
    /// Alias, sanitized for display only.
    pub alias: Option<String>,
    /// Relay state of a single-channel device.
    pub relay_state: Option<bool>,
    /// Brightness percentage of a dimmer or bulb.
    pub brightness: Option<u8>,
    /// Hue in degrees.
    pub hue: Option<u16>,
    /// Saturation percentage.
    pub saturation: Option<u8>,
    /// Colour temperature in kelvin.
    pub color_temp: Option<u16>,
    /// Child outlets of a strip, in document order.
    pub children: Vec<KasaChild>,
    /// The raw `feature` string, when present.
    pub feature: Option<String>,
}

/// Reads `system.get_sysinfo`.
///
/// # Errors
///
/// [`KasaError::MissingField`] when the document does not carry the sysinfo object,
/// [`KasaError::DeviceError`] when it reports a non-zero `err_code`, and
/// [`KasaError::Malformed`] when the body is not JSON.
pub fn parse_sysinfo(body: &[u8]) -> Result<KasaSysInfo, KasaError> {
    let document: Value = serde_json::from_slice(body).map_err(|err| KasaError::Malformed {
        message: err.to_string(),
    })?;
    let root = document
        .get("system")
        .and_then(|system| system.get("get_sysinfo"))
        .ok_or(KasaError::MissingField {
            field: "system.get_sysinfo",
        })?;

    if let Some(code) = find_err_code(root, 0) {
        if code != 0 {
            return Err(KasaError::DeviceError { code });
        }
    }

    let mut children = Vec::new();
    if let Some(array) = root.get("children").and_then(Value::as_array) {
        for child in array.iter().take(MAX_CHILDREN) {
            let Some(id) = child.get("id").and_then(Value::as_str) else {
                continue;
            };
            if !is_safe_id(id) {
                continue;
            }
            children.push(KasaChild {
                id: id.to_string(),
                alias: text_field(child, "alias"),
                on: bool_field(child, "state"),
            });
        }
    }

    Ok(KasaSysInfo {
        device_id: text_field(root, "deviceId"),
        model: text_field(root, "model"),
        device_type: text_field(root, "type"),
        alias: text_field(root, "alias"),
        relay_state: bool_field(root, "relay_state"),
        brightness: percent_field(root, "brightness"),
        hue: hue_field(root, "hue"),
        saturation: percent_field(root, "saturation"),
        color_temp: kelvin_field(root, "color_temp"),
        children,
        feature: text_field(root, "feature"),
    })
}

/// What a sysinfo document implies about the device's controllable surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KasaShape {
    /// A lighting device rather than a plug or switch.
    pub is_bulb: bool,
    /// A multi-outlet strip whose outlets are addressed individually.
    pub is_strip: bool,
    /// A dimmer or bulb that reports a brightness percentage.
    pub is_dimmable: bool,
    /// A device this adapter believes exposes an energy meter.
    pub has_emeter: bool,
}

/// Derives the device shape from a sysinfo document.
#[must_use]
pub fn detect_shape(info: &KasaSysInfo) -> KasaShape {
    let device_type = info.device_type.as_deref().unwrap_or_default();
    let feature = info.feature.as_deref().unwrap_or_default();
    let is_bulb = device_type.to_ascii_uppercase().contains("BULB");
    KasaShape {
        is_bulb,
        is_strip: !info.children.is_empty(),
        is_dimmable: is_bulb || info.brightness.is_some(),
        has_emeter: feature.to_ascii_uppercase().contains("ENE"),
    }
}

/// One `get_realtime` energy reading.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct KasaEmeter {
    /// Instantaneous active power in watts.
    pub power_watts: Option<f64>,
    /// RMS voltage in volts.
    pub voltage_volts: Option<f64>,
    /// RMS current in amperes.
    pub current_amps: Option<f64>,
}

/// Reads `<module>.get_realtime`.
///
/// # Errors
///
/// [`KasaError::MissingField`] when the module or `get_realtime` object is absent,
/// [`KasaError::DeviceError`] for a non-zero `err_code`, and [`KasaError::Malformed`] for a body
/// that is not JSON.
pub fn parse_emeter(body: &[u8], module: &str) -> Result<KasaEmeter, KasaError> {
    let document: Value = serde_json::from_slice(body).map_err(|err| KasaError::Malformed {
        message: err.to_string(),
    })?;
    let root = document
        .get(module)
        .and_then(|module| module.get("get_realtime"))
        .ok_or(KasaError::MissingField {
            field: "get_realtime",
        })?;

    if let Some(code) = find_err_code(root, 0) {
        if code != 0 {
            return Err(KasaError::DeviceError { code });
        }
    }

    Ok(KasaEmeter {
        power_watts: bounded(number_field(root, "power"), MAX_POWER_WATTS),
        voltage_volts: bounded(number_field(root, "voltage"), MAX_VOLTAGE_VOLTS),
        current_amps: bounded(number_field(root, "current"), MAX_CURRENT_AMPS),
    })
}

fn bounded(value: Option<f64>, max: f64) -> Option<f64> {
    value.filter(|number| *number >= 0.0 && *number <= max)
}

/// Reads the acknowledgement of a command.
///
/// A Kasa command reply carries an `err_code` at some depth; `0` means the device accepted it.
///
/// # Errors
///
/// [`KasaError::Malformed`] when the body is not JSON and [`KasaError::DeviceError`] when a
/// non-zero `err_code` is present.
pub fn parse_command_ack(body: &[u8]) -> Result<(), KasaError> {
    let document: Value = serde_json::from_slice(body).map_err(|err| KasaError::Malformed {
        message: err.to_string(),
    })?;
    match find_err_code(&document, 0) {
        Some(0) | None => Ok(()),
        Some(code) => Err(KasaError::DeviceError { code }),
    }
}

/// Finds an `err_code` at a bounded depth.
fn find_err_code(value: &Value, depth: u8) -> Option<i64> {
    if depth > 4 {
        return None;
    }
    match value {
        Value::Object(map) => {
            if let Some(code) = map.get("err_code").and_then(Value::as_i64) {
                return Some(code);
            }
            map.values()
                .find_map(|nested| find_err_code(nested, depth + 1))
        }
        Value::Array(items) => items
            .iter()
            .find_map(|nested| find_err_code(nested, depth + 1)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_documents_are_built_from_literals() {
        assert_eq!(get_sysinfo_request(), r#"{"system":{"get_sysinfo":{}}}"#);
        assert_eq!(
            set_relay_state_request(true, None).unwrap(),
            r#"{"system":{"set_relay_state":{"state":1}}}"#
        );
        assert_eq!(
            set_relay_state_request(false, Some("8006A1")).unwrap(),
            r#"{"context":{"child_ids":["8006A1"]},"system":{"set_relay_state":{"state":0}}}"#
        );
        assert_eq!(
            dimmer_set_switch_state_request(true),
            r#"{"smartlife.iot.dimmer":{"set_switch_state":{"state":1}}}"#
        );
        assert_eq!(
            dimmer_set_brightness_request(50, 500).unwrap(),
            r#"{"smartlife.iot.dimmer":{"set_brightness":{"brightness":50,"transition_period":500}}}"#
        );
        assert_eq!(
            emeter_get_realtime_request(EMETER_MODULE),
            r#"{"emeter":{"get_realtime":{}}}"#
        );
    }

    #[test]
    fn child_ids_must_be_safe_segments() {
        assert_eq!(
            set_relay_state_request(true, Some("../etc")),
            Err(KasaError::UnsafeChildId)
        );
        assert_eq!(
            set_relay_state_request(true, Some("")),
            Err(KasaError::UnsafeChildId)
        );
        assert!(is_safe_id("8006A1B2C3"));
        assert!(!is_safe_id("a b"));
    }

    #[test]
    fn bulb_transition_states_every_field_it_sets() {
        let request = bulb_transition_light_state_request(&BulbTransition {
            on: true,
            brightness: Some(80),
            hue: Some(200),
            saturation: Some(80),
            color_temp: None,
            transition_period_ms: 500,
        })
        .unwrap();
        let parsed: Value = serde_json::from_str(&request).unwrap();
        let params = &parsed["smartlife.iot.smartbulb.lightingservice"]["transition_light_state"];
        assert_eq!(params["ignore_default"], json!(true));
        assert_eq!(params["on_off"], json!(1));
        assert_eq!(params["brightness"], json!(80));
        assert_eq!(params["hue"], json!(200));
        assert_eq!(params["saturation"], json!(80));
        assert_eq!(params["color_temp"], Value::Null);

        assert_eq!(
            bulb_transition_light_state_request(&BulbTransition {
                on: false,
                brightness: Some(101),
                ..BulbTransition::default()
            }),
            Err(KasaError::InvalidParameter {
                parameter: "brightness"
            })
        );
        assert_eq!(
            dimmer_set_brightness_request(200, 0),
            Err(KasaError::InvalidParameter {
                parameter: "brightness"
            })
        );
    }

    #[test]
    fn reads_a_plug_sysinfo_document() {
        let body = br#"{"system":{"get_sysinfo":{
            "deviceId":"8006ABCDEF",
            "model":"HS110",
            "type":"IOT.SMARTPLUGSWITCH",
            "alias":"Desk",
            "relay_state":1,
            "feature":"TIM:ENE",
            "err_code":0
        }}}"#;
        let info = parse_sysinfo(body).unwrap();
        assert_eq!(info.model.as_deref(), Some("HS110"));
        assert_eq!(info.relay_state, Some(true));
        assert_eq!(info.device_id.as_deref(), Some("8006ABCDEF"));
        let shape = detect_shape(&info);
        assert!(!shape.is_bulb);
        assert!(!shape.is_strip);
        assert!(!shape.is_dimmable);
        assert!(shape.has_emeter);
    }

    #[test]
    fn reads_a_strip_with_children_and_drops_hostile_ids() {
        let body = br#"{"system":{"get_sysinfo":{
            "model":"HS300",
            "type":"IOT.SMARTPLUGSWITCH",
            "children":[
                {"id":"8006A1","alias":"One","state":1},
                {"id":"../escape","state":0},
                {"state":1},
                {"id":"8006A2","state":0}
            ],
            "err_code":0
        }}}"#;
        let info = parse_sysinfo(body).unwrap();
        assert_eq!(info.children.len(), 2);
        assert_eq!(info.children[0].id, "8006A1");
        assert_eq!(info.children[0].on, Some(true));
        assert_eq!(info.children[1].on, Some(false));
        assert!(detect_shape(&info).is_strip);
    }

    #[test]
    fn reads_a_bulb_sysinfo_document() {
        let body = br#"{"system":{"get_sysinfo":{
            "model":"LB130",
            "type":"IOT.SMARTBULB",
            "brightness":75,
            "hue":240,
            "saturation":50,
            "color_temp":2700,
            "err_code":0
        }}}"#;
        let info = parse_sysinfo(body).unwrap();
        assert_eq!(info.brightness, Some(75));
        assert_eq!(info.hue, Some(240));
        assert_eq!(info.saturation, Some(50));
        assert_eq!(info.color_temp, Some(2700));
        let shape = detect_shape(&info);
        assert!(shape.is_bulb);
        assert!(shape.is_dimmable);
        assert!(!shape.has_emeter);
    }

    #[test]
    fn out_of_range_and_missing_fields_are_dropped_not_trusted() {
        let body = br#"{"system":{"get_sysinfo":{
            "brightness":500,
            "hue":9000,
            "saturation":-4,
            "err_code":0
        }}}"#;
        let info = parse_sysinfo(body).unwrap();
        assert_eq!(info.brightness, None);
        assert_eq!(info.hue, None);
        assert_eq!(info.saturation, None);
        assert_eq!(info.model, None);

        assert_eq!(
            parse_sysinfo(br#"{"system":{}}"#),
            Err(KasaError::MissingField {
                field: "system.get_sysinfo"
            })
        );
        assert!(matches!(
            parse_sysinfo(b"not json"),
            Err(KasaError::Malformed { .. })
        ));
    }

    #[test]
    fn device_errors_are_reported() {
        let body = br#"{"system":{"get_sysinfo":{"err_code":-1}}}"#;
        assert_eq!(
            parse_sysinfo(body),
            Err(KasaError::DeviceError { code: -1 })
        );
        assert_eq!(
            parse_command_ack(br#"{"system":{"set_relay_state":{"err_code":-2}}}"#),
            Err(KasaError::DeviceError { code: -2 })
        );
        assert_eq!(
            parse_command_ack(br#"{"system":{"set_relay_state":{"err_code":0}}}"#),
            Ok(())
        );
        assert_eq!(parse_command_ack(br#"{}"#), Ok(()));
    }

    #[test]
    fn reads_an_emeter_document_and_bounds_it() {
        let body = br#"{"emeter":{"get_realtime":{
            "current":0.25,"voltage":121.5,"power":30.4,"total":0.02,"err_code":0
        }}}"#;
        let reading = parse_emeter(body, EMETER_MODULE).unwrap();
        assert_eq!(reading.power_watts, Some(30.4));
        assert_eq!(reading.voltage_volts, Some(121.5));
        assert_eq!(reading.current_amps, Some(0.25));

        let absurd = br#"{"emeter":{"get_realtime":{"power":9.9e9,"voltage":-1,"current":0}}}"#;
        let reading = parse_emeter(absurd, EMETER_MODULE).unwrap();
        assert_eq!(reading.power_watts, None);
        assert_eq!(reading.voltage_volts, None);
        assert_eq!(reading.current_amps, Some(0.0));

        assert_eq!(
            parse_emeter(br#"{"emeter":{}}"#, EMETER_MODULE),
            Err(KasaError::MissingField {
                field: "get_realtime"
            })
        );
        assert_eq!(
            parse_emeter(
                br#"{"smartlife.iot.common.emeter":{"get_realtime":{"power":1.0}}}"#,
                COMMON_EMETER_MODULE
            )
            .unwrap()
            .power_watts,
            Some(1.0)
        );
    }

    #[test]
    fn sanitize_text_strips_control_characters_and_truncates() {
        assert_eq!(sanitize_text("De\u{1b}[31msk"), "De[31msk");
        assert_eq!(sanitize_text(&"x".repeat(500)).len(), MAX_ALIAS_BYTES);
    }
}
