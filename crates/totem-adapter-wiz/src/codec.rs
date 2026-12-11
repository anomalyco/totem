//! Pure functional core of the WiZ LAN adapter.
//!
//! Every decision this adapter makes lives here: the JSON datagram codec, which Totem paths
//! exist, which schemas a device publishes, what a `switch@1` / `brightness@1` / `color@1` /
//! `color_temp@1` Request turns into on the wire, and which facts a device reply becomes. The
//! module is a total function from values to values (no socket, no clock, no lock, no
//! randomness, no logging) so a recorded sequence of inputs replays to exactly the same effects.
//!
//! # Algebra
//!
//! ```text
//! (WizState, WizInput) -> (WizState, Vec<WizEffect>)
//! ```
//!
//! published both as the free function [`reduce`] and as the stateful wrapper [`WizCodec`].
//! Every collection is ordered (`BTreeMap` / `BTreeSet`) and every string that reaches a path is
//! a fixed literal plus a sanitised slug.
//!
//! # Wire shape
//!
//! A WiZ light speaks JSON-RPC style documents over UDP port 38899:
//!
//! ```text
//! request: {"method": "getPilot", "params": {}}
//! reply:   {"method": "getPilot", "env": "pro", "result": { ... }}
//! failure: {"method": "setPilot", "env": "pro", "error": {"code": -32600, "message": "..."}}
//! ```
//!
//! The methods this adapter models are `getSystemConfig` (identity and module name),
//! `registration` (identity, accepted when a light sends it), `getPilot` (state) and `setPilot`
//! (change). [`WizCommand`] encodes the outbound form and [`decode_datagram`] the inbound one.
//! Any other method, and any request a light or another controller broadcasts, decodes to
//! [`WizDatagram::Unknown`] and is ignored.
//!
//! # What a device can do
//!
//! The module name a light reports in `getSystemConfig` says what it is: a plug or socket only
//! switches, a dimmable white light also dims, a tunable white light also changes colour
//! temperature, and a colour light does everything. [`WizKind::from_module`] reads it, and the
//! kind decides which schemas a device is mounted with, which facts it publishes and which
//! Requests it accepts.
//!
//! # Untrusted input
//!
//! - **Device bytes.** A MAC only reaches a path after [`normalize_mac`] reduces it to twelve
//!   lowercase hex digits, and an entered id only when it already is a slug. A device is only
//!   recorded when the address it answered from is private, loopback or link-local. Every number
//!   is clamped, and a device's error text is trimmed of control characters and capped.
//! - **Request payloads.** Every numeric Request value is clamped before it is encoded.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{json, Map, Value};
use totem_adapter_sdk::{BrightnessState, ColorTempState, SwitchState};

use crate::net_policy::{
    WizEndpoint, MAX_COLOR_TEMP_KELVIN, MAX_DATAGRAM_BYTES, MAX_DIMMING,
    MAX_SCHEMA_COLOR_TEMP_KELVIN, MIN_COLOR_TEMP_KELVIN, MIN_DIMMING, MIN_SCHEMA_COLOR_TEMP_KELVIN,
};
use crate::schemas::ColorState;

/// Upper bound on how many devices this projection tracks; later devices are ignored.
pub const MAX_DEVICES: usize = 256;
/// Ceiling on how many distinct paths may ever be allocated.
pub const MAX_TOTAL_PATHS: usize = 4_096;
/// Highest numeric suffix tried when a slug is already taken.
pub const MAX_PATH_SUFFIX: u32 = 64;
/// Longest slug, in bytes, a path segment may have.
pub const MAX_SLUG_CHARS: usize = 48;
/// How many characters of a raw string are inspected before slugging.
pub const MAX_LABEL_CHARS: usize = 96;
/// Longest piece of device-supplied text kept for an error message.
pub const MAX_MESSAGE_CHARS: usize = 120;
/// Upper bound on discovery questions sent by one [`WizInput::Discover`] step.
pub const MAX_DISCOVERY_PROBES: usize = 64;
/// Upper bound on state questions sent by one [`WizInput::PollTick`] step.
pub const MAX_POLL_PROBES: usize = 512;
/// Slug used when a label yields nothing usable.
pub const FALLBACK_SLUG: &str = "device";
/// Number of hex digits in a WiZ MAC.
pub const MAC_HEX_DIGITS: usize = 12;

/// Error code returned when a Request targets a path with no WiZ device.
pub const CODE_NOT_FOUND: &str = "resource_not_found";
/// Error code returned when the device cannot do what the Request asks for.
pub const CODE_UNSUPPORTED: &str = "unsupported_capability";
/// Error code returned when a device has no usable address or has not answered yet.
pub const CODE_UNREACHABLE: &str = "device_unreachable";
/// Error code returned when a device did not answer a command in time.
pub const CODE_TIMEOUT: &str = "device_timeout";
/// Error code returned when a device answered a command with an error.
pub const CODE_REFUSED: &str = "device_refused";
/// Error code returned when a command could not be encoded.
pub const CODE_ENCODE: &str = "protocol_error";

/// Why a datagram could not be decoded or a command could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// The datagram was empty.
    EmptyDatagram,
    /// The datagram was larger than [`MAX_DATAGRAM_BYTES`].
    DatagramTooLarge {
        /// The configured limit.
        limit: usize,
        /// The observed length.
        actual: usize,
    },
    /// The bytes were not a JSON object.
    NotJson,
    /// The document had no string `method`.
    MissingMethod,
    /// The reply's `result` was missing a required field or carried an invalid one.
    MalformedResult,
    /// A command could not be serialised (only reachable on a bug).
    Serialization,
}

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::EmptyDatagram => "the datagram is empty",
            Self::DatagramTooLarge { limit, actual } => {
                return write!(
                    formatter,
                    "the datagram is {actual} bytes, above the {limit}-byte limit"
                );
            }
            Self::NotJson => "the datagram is not a JSON object",
            Self::MissingMethod => "the document has no string method",
            Self::MalformedResult => "the reply is missing a required field",
            Self::Serialization => "the command could not be serialised",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for CodecError {}

/// One 8-bit sRGB colour as the WiZ wire carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rgb {
    /// Red channel.
    pub r: u8,
    /// Green channel.
    pub g: u8,
    /// Blue channel.
    pub b: u8,
}

impl Rgb {
    /// White.
    pub const WHITE: Self = Self {
        r: 255,
        g: 255,
        b: 255,
    };

    /// Builds a colour from its three channels.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Returns `true` when every channel is zero.
    #[must_use]
    pub const fn is_black(self) -> bool {
        self.r == 0 && self.g == 0 && self.b == 0
    }
}

/// What a WiZ device is, read from the module name it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WizKind {
    /// A smart plug or socket: on and off only.
    Plug,
    /// A dimmable white light: on, off and brightness.
    DimmableWhite,
    /// A tunable white light: on, off, brightness and colour temperature.
    TunableWhite,
    /// A colour light: on, off, brightness, colour and colour temperature.
    Color,
}

impl WizKind {
    /// Reads the kind from a module name such as `ESP01_SHRGB_03`, case-insensitively.
    ///
    /// A plug or socket (`SHSW`, `SOCK`) is checked first and a colour module (`RGB`) next, so
    /// a colour module whose name also carries a white marker still offers colour. Then tunable
    /// white (`SHTW`, `_TW`), then dimmable white (`SHDW`, `_DW`). A missing or unknown name is a
    /// colour light, which offers every control; a control the device lacks is refused by it.
    #[must_use]
    pub fn from_module(module: &str) -> Self {
        let upper: String = module
            .chars()
            .take(MAX_LABEL_CHARS)
            .map(|ch| ch.to_ascii_uppercase())
            .collect();
        let has = |needle: &str| upper.contains(needle);
        if has("SHSW") || has("SOCK") {
            Self::Plug
        } else if has("RGB") {
            Self::Color
        } else if has("SHTW") || has("_TW") {
            Self::TunableWhite
        } else if has("SHDW") || has("_DW") {
            Self::DimmableWhite
        } else {
            Self::Color
        }
    }

    /// The schemas a device of this kind publishes and accepts, in order.
    #[must_use]
    pub fn schemas(self) -> Vec<WizSchema> {
        match self {
            Self::Plug => vec![WizSchema::Switch],
            Self::DimmableWhite => vec![WizSchema::Switch, WizSchema::Brightness],
            Self::TunableWhite => vec![
                WizSchema::Switch,
                WizSchema::Brightness,
                WizSchema::ColorTemp,
            ],
            Self::Color => vec![
                WizSchema::Switch,
                WizSchema::Brightness,
                WizSchema::Color,
                WizSchema::ColorTemp,
            ],
        }
    }

    /// Returns `true` when a device of this kind supports `schema`.
    #[must_use]
    pub fn supports(self, schema: WizSchema) -> bool {
        self.schemas().contains(&schema)
    }

    /// The word a discovered device's path starts with.
    #[must_use]
    pub const fn path_word(self) -> &'static str {
        match self {
            Self::Plug => "plug",
            Self::DimmableWhite | Self::TunableWhite | Self::Color => "light",
        }
    }
}

/// The `result` of a `getSystemConfig` reply.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WizSystemConfig {
    /// The device's MAC, normalized by [`normalize_mac`].
    pub mac: String,
    /// The module name, for example `ESP01_SHRGB_03`; empty when not reported.
    pub module_name: String,
    /// The firmware version; empty when not reported.
    pub fw_version: String,
}

/// A device's reported state, as one `getPilot` reply carries it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WizPilot {
    /// Whether the device is on.
    pub state: bool,
    /// Dimming percentage, clamped to `0..=100`, when reported.
    pub dimming: Option<u8>,
    /// White colour temperature in Kelvin, when reported and non-zero.
    pub temp: Option<u32>,
    /// sRGB colour, when all three channels are reported.
    pub color: Option<Rgb>,
    /// The running scene, when reported.
    pub scene_id: Option<u32>,
}

/// One decoded inbound datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizDatagram {
    /// A `getSystemConfig` reply.
    SystemConfig(WizSystemConfig),
    /// A `registration` reply naming the device.
    Registration {
        /// The device's MAC.
        mac: String,
    },
    /// A `getPilot` reply.
    Pilot {
        /// The device's MAC, when the reply carries one.
        mac: Option<String>,
        /// The reported state.
        pilot: WizPilot,
    },
    /// A `setPilot` acknowledgement.
    SetPilotAck {
        /// Whether the device accepted the change.
        success: bool,
    },
    /// An error reply.
    Error {
        /// The method the error answers.
        method: String,
        /// The device's error code, `0` when not given.
        code: i64,
        /// The device's error text, trimmed and capped.
        message: String,
    },
    /// A method this adapter does not model, or a request rather than a reply.
    Unknown,
}

impl WizDatagram {
    /// The device's own words when this datagram refuses a change (`setPilot` answered with an
    /// error or with `success: false`); `None` for anything else.
    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        match self {
            Self::SetPilotAck { success: false } => Some(String::new()),
            Self::Error {
                method, message, ..
            } if method == "setPilot" => Some(message.clone()),
            _ => None,
        }
    }
}

/// The parameters of a `setPilot` command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetPilot {
    /// Desired power state.
    pub state: bool,
    /// Dimming percentage, `10..=100`.
    pub dimming: Option<u8>,
    /// White colour temperature in Kelvin.
    pub temp: Option<u32>,
    /// sRGB colour.
    pub color: Option<Rgb>,
}

/// One outbound command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizCommand {
    /// Ask a device (or everyone, broadcast) who it is.
    GetSystemConfig,
    /// Ask one device for its state.
    GetPilot,
    /// Change one device's state.
    SetPilot(SetPilot),
}

impl WizCommand {
    /// The `method` value this command uses.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        match self {
            Self::GetSystemConfig => "getSystemConfig",
            Self::GetPilot => "getPilot",
            Self::SetPilot(_) => "setPilot",
        }
    }

    fn params(&self) -> Value {
        match self {
            Self::GetSystemConfig | Self::GetPilot => json!({}),
            Self::SetPilot(set) => {
                let mut params = Map::new();
                params.insert("state".to_string(), Value::Bool(set.state));
                if let Some(dimming) = set.dimming {
                    params.insert("dimming".to_string(), json!(dimming));
                }
                if let Some(temp) = set.temp {
                    params.insert("temp".to_string(), json!(temp));
                }
                if let Some(color) = set.color {
                    params.insert("r".to_string(), json!(color.r));
                    params.insert("g".to_string(), json!(color.g));
                    params.insert("b".to_string(), json!(color.b));
                }
                Value::Object(params)
            }
        }
    }
}

/// Encodes one command as the JSON datagram a WiZ device expects.
///
/// # Errors
///
/// [`CodecError::Serialization`] if the document cannot be serialised, which is a bug.
pub fn encode_command(command: &WizCommand) -> Result<Vec<u8>, CodecError> {
    let document = json!({ "method": command.method(), "params": command.params() });
    serde_json::to_vec(&document).map_err(|_| CodecError::Serialization)
}

fn integer(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| {
        value
            .as_u64()
            .map(|number| i64::try_from(number).unwrap_or(i64::MAX))
    })
}

fn boolish(value: &Value) -> Option<bool> {
    value
        .as_bool()
        .or_else(|| integer(value).map(|number| number != 0))
}

fn channel(value: Option<&Value>) -> Option<u8> {
    let number = integer(value?)?;
    u8::try_from(number.clamp(0, 255)).ok()
}

fn text_field(object: &Map<String, Value>, name: &str) -> String {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(clean_text)
        .unwrap_or_default()
}

/// Keeps printable characters of device-supplied text, capped at [`MAX_MESSAGE_CHARS`].
fn clean_text(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_MESSAGE_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Reduces a MAC as a device reports it to twelve lowercase hex digits.
///
/// Colons and dashes are dropped; anything else that is not a hex digit, or any other length,
/// makes the MAC unusable. This is the only way a device-supplied identity reaches a path.
#[must_use]
pub fn normalize_mac(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(MAC_HEX_DIGITS);
    for ch in raw.trim().chars().take(MAX_LABEL_CHARS) {
        if ch == ':' || ch == '-' {
            continue;
        }
        if !ch.is_ascii_hexdigit() || out.len() >= MAC_HEX_DIGITS {
            return None;
        }
        out.push(ch.to_ascii_lowercase());
    }
    (out.len() == MAC_HEX_DIGITS).then_some(out)
}

fn mac_field(object: &Map<String, Value>) -> Option<String> {
    object
        .get("mac")
        .and_then(Value::as_str)
        .and_then(normalize_mac)
}

impl WizPilot {
    fn from_result(object: &Map<String, Value>) -> Result<Self, CodecError> {
        let state = object
            .get("state")
            .and_then(boolish)
            .ok_or(CodecError::MalformedResult)?;
        let dimming = object
            .get("dimming")
            .and_then(integer)
            .and_then(|number| u8::try_from(number.clamp(0, i64::from(MAX_DIMMING))).ok());
        let temp = object
            .get("temp")
            .and_then(integer)
            .and_then(|number| {
                u32::try_from(number.clamp(0, i64::from(MAX_SCHEMA_COLOR_TEMP_KELVIN))).ok()
            })
            .filter(|kelvin| *kelvin > 0);
        let color = match (
            channel(object.get("r")),
            channel(object.get("g")),
            channel(object.get("b")),
        ) {
            (Some(r), Some(g), Some(b)) => Some(Rgb { r, g, b }),
            _ => None,
        };
        let scene_id = object
            .get("sceneId")
            .and_then(integer)
            .and_then(|number| u32::try_from(number.max(0)).ok());
        Ok(Self {
            state,
            dimming,
            temp,
            color,
            scene_id,
        })
    }
}

/// Decodes one inbound datagram.
///
/// # Errors
///
/// [`CodecError`] when the datagram is empty, oversized, not a JSON object, has no `method`, or
/// carries a reply missing a required field. An unknown method, or a request rather than a reply,
/// is not an error: it decodes to [`WizDatagram::Unknown`].
pub fn decode_datagram(bytes: &[u8]) -> Result<WizDatagram, CodecError> {
    if bytes.is_empty() {
        return Err(CodecError::EmptyDatagram);
    }
    if bytes.len() > MAX_DATAGRAM_BYTES {
        return Err(CodecError::DatagramTooLarge {
            limit: MAX_DATAGRAM_BYTES,
            actual: bytes.len(),
        });
    }
    let document: Value = serde_json::from_slice(bytes).map_err(|_| CodecError::NotJson)?;
    let document = document.as_object().ok_or(CodecError::NotJson)?;
    let method = document
        .get("method")
        .and_then(Value::as_str)
        .ok_or(CodecError::MissingMethod)?;
    if let Some(error) = document.get("error") {
        let error = error.as_object();
        return Ok(WizDatagram::Error {
            method: clean_text(method),
            code: error
                .and_then(|error| error.get("code"))
                .and_then(integer)
                .unwrap_or(0),
            message: error
                .map(|error| text_field(error, "message"))
                .unwrap_or_default(),
        });
    }
    let Some(result) = document.get("result") else {
        return Ok(WizDatagram::Unknown);
    };
    let result = result.as_object().ok_or(CodecError::MalformedResult)?;
    match method {
        "getSystemConfig" => Ok(WizDatagram::SystemConfig(WizSystemConfig {
            mac: mac_field(result).ok_or(CodecError::MalformedResult)?,
            module_name: text_field(result, "moduleName"),
            fw_version: text_field(result, "fwVersion"),
        })),
        "registration" => Ok(WizDatagram::Registration {
            mac: mac_field(result).ok_or(CodecError::MalformedResult)?,
        }),
        "getPilot" => Ok(WizDatagram::Pilot {
            mac: mac_field(result),
            pilot: WizPilot::from_result(result)?,
        }),
        "setPilot" => Ok(WizDatagram::SetPilotAck {
            success: result.get("success").and_then(boolish).unwrap_or(true),
        }),
        _ => Ok(WizDatagram::Unknown),
    }
}

/// Converts a `0.0..=1.0` brightness level to a dimming percentage, or `None` for off.
///
/// A level at or below zero turns the device off, because a WiZ light cannot dim below
/// [`MIN_DIMMING`] while on. Anything above is rounded and kept within
/// `MIN_DIMMING..=MAX_DIMMING`. A non-finite level is the dimmest setting, never off.
#[must_use]
pub fn unit_to_dimming(level: f64) -> Option<u8> {
    if !level.is_finite() {
        return Some(MIN_DIMMING);
    }
    if level <= 0.0 {
        return None;
    }
    let scaled = (level.min(1.0) * f64::from(MAX_DIMMING)).round();
    Some(scaled.clamp(f64::from(MIN_DIMMING), f64::from(MAX_DIMMING)) as u8)
}

/// Converts a reported dimming percentage to a `0.0..=1.0` level.
#[must_use]
pub fn dimming_to_unit(dimming: u8) -> f64 {
    f64::from(dimming.min(MAX_DIMMING)) / f64::from(MAX_DIMMING)
}

/// Clamps a requested colour temperature into the range a WiZ light accepts.
#[must_use]
pub fn clamp_color_temp_kelvin(kelvin: u32) -> u32 {
    kelvin.clamp(MIN_COLOR_TEMP_KELVIN, MAX_COLOR_TEMP_KELVIN)
}

/// Converts Kelvin to mireds (`1_000_000 / K`), saturating instead of dividing by zero.
#[must_use]
pub fn kelvin_to_mireds(kelvin: u32) -> u32 {
    1_000_000u32.saturating_div(kelvin.max(1))
}

fn unit_to_u8(value: f64) -> u8 {
    if !value.is_finite() {
        return 0;
    }
    (value.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Converts a hue in degrees and a saturation in `0.0..=1.0` to sRGB at full value.
///
/// A WiZ light refuses an all-black colour, so a non-finite hue reads as `0` and a non-finite
/// or zero saturation as white: the result always has at least one channel at 255.
#[must_use]
pub fn hs_to_rgb(hue: f64, saturation: f64) -> Rgb {
    let hue = if hue.is_finite() { hue } else { 0.0 };
    let saturation = if saturation.is_finite() {
        saturation.clamp(0.0, 1.0)
    } else {
        0.0
    };
    if saturation <= 0.0 {
        return Rgb::WHITE;
    }
    let degrees = hue.rem_euclid(360.0);
    let sector = degrees / 60.0;
    let whole = sector.floor();
    let fraction = sector - whole;
    let low = 1.0 - saturation;
    let falling = 1.0 - saturation * fraction;
    let rising = 1.0 - saturation * (1.0 - fraction);
    let (r, g, b) = match whole.rem_euclid(6.0) as u8 {
        0 => (1.0, rising, low),
        1 => (falling, 1.0, low),
        2 => (low, 1.0, rising),
        3 => (low, falling, 1.0),
        4 => (rising, low, 1.0),
        _ => (1.0, low, falling),
    };
    Rgb {
        r: unit_to_u8(r),
        g: unit_to_u8(g),
        b: unit_to_u8(b),
    }
}

/// Converts an sRGB colour to a hue in `0.0..360.0` and a saturation in `0.0..=1.0`.
///
/// This is the plain hue/saturation/value reading of the colour, so the same colour reads the
/// same here as from every other integration that reports one.
#[must_use]
pub fn rgb_to_hs(color: Rgb) -> (f64, f64) {
    let r = f64::from(color.r) / 255.0;
    let g = f64::from(color.g) / 255.0;
    let b = f64::from(color.b) / 255.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    if delta <= 0.0 {
        return (0.0, 0.0);
    }
    let saturation = if max <= 0.0 { 0.0 } else { delta / max };
    let sector = if max == r {
        ((g - b) / delta).rem_euclid(6.0)
    } else if max == g {
        (b - r) / delta + 2.0
    } else {
        (r - g) / delta + 4.0
    };
    (
        (sector * 60.0).rem_euclid(360.0),
        saturation.clamp(0.0, 1.0),
    )
}

/// Turns a label into a single safe Totem path segment.
///
/// Only ASCII alphanumerics survive, lowercased; every other run of characters becomes a single
/// `-`, leading and trailing dashes are dropped, and the result is capped at [`MAX_SLUG_CHARS`].
/// A label that yields nothing becomes [`FALLBACK_SLUG`].
#[must_use]
pub fn slugify_segment(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.chars().take(MAX_LABEL_CHARS) {
        if ch.is_ascii_alphanumeric() {
            let dash = pending_dash && !out.is_empty();
            let needed: usize = if dash { 2 } else { 1 };
            if out.len().saturating_add(needed) > MAX_SLUG_CHARS {
                break;
            }
            if dash {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        FALLBACK_SLUG.to_string()
    } else {
        out
    }
}

/// Which Totem schema a mounted WiZ device publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WizSchema {
    /// `switch@1`.
    Switch,
    /// `brightness@1`.
    Brightness,
    /// `color@1`.
    Color,
    /// `color_temp@1`.
    ColorTemp,
}

/// One normalized Totem fact the shell should publish.
#[derive(Debug, Clone, PartialEq)]
pub enum WizFact {
    /// `switch@1` payload.
    Switch(SwitchState),
    /// `brightness@1` payload.
    Brightness(BrightnessState),
    /// `color@1` payload.
    Color(ColorState),
    /// `color_temp@1` payload.
    ColorTemp(ColorTempState),
}

/// What a Request asked for, kept so a reply can be confirmed against it.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandIntent {
    /// `switch@1`.
    Switch {
        /// Requested power state.
        on: bool,
    },
    /// `brightness@1`.
    Brightness {
        /// Requested level in `0.0..=1.0`.
        level: f64,
    },
    /// `color@1`.
    Color {
        /// Requested hue in degrees.
        hue: f64,
        /// Requested saturation in `0.0..=1.0`.
        saturation: f64,
    },
    /// `color_temp@1`.
    ColorTemp {
        /// Requested colour temperature in Kelvin.
        kelvin: u32,
    },
}

impl CommandIntent {
    /// The schema this intent belongs to.
    #[must_use]
    pub const fn schema(&self) -> WizSchema {
        match self {
            Self::Switch { .. } => WizSchema::Switch,
            Self::Brightness { .. } => WizSchema::Brightness,
            Self::Color { .. } => WizSchema::Color,
            Self::ColorTemp { .. } => WizSchema::ColorTemp,
        }
    }

    /// The `setPilot` change this intent puts on the wire.
    #[must_use]
    pub fn set_pilot(&self) -> SetPilot {
        match self {
            Self::Switch { on } => SetPilot {
                state: *on,
                ..SetPilot::default()
            },
            Self::Brightness { level } => match unit_to_dimming(*level) {
                Some(dimming) => SetPilot {
                    state: true,
                    dimming: Some(dimming),
                    ..SetPilot::default()
                },
                None => SetPilot::default(),
            },
            Self::Color { hue, saturation } => SetPilot {
                state: true,
                color: Some(hs_to_rgb(*hue, *saturation)),
                ..SetPilot::default()
            },
            Self::ColorTemp { kelvin } => SetPilot {
                state: true,
                temp: Some(clamp_color_temp_kelvin(*kelvin)),
                ..SetPilot::default()
            },
        }
    }
}

/// Why a command did not reach a confirmed reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandFailure {
    /// The device did not answer within the bounded retry budget.
    Timeout,
    /// The device has no usable address.
    Unreachable,
    /// The device cannot do what was asked.
    Unsupported,
}

impl CommandFailure {
    /// Returns the machine-readable error code for this failure.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Timeout => CODE_TIMEOUT,
            Self::Unreachable => CODE_UNREACHABLE,
            Self::Unsupported => CODE_UNSUPPORTED,
        }
    }

    /// Returns a short human-readable description of this failure.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Timeout => "the device did not answer in time",
            Self::Unreachable => "the device has no usable address",
            Self::Unsupported => "the device cannot do this",
        }
    }
}

/// The Request a command was sent for, so the shell can correlate the reply.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandTicket {
    /// Totem path the Request targeted.
    pub path: String,
    /// What the Request asked for.
    pub intent: CommandIntent,
}

/// Everything the shell must do, in order, to realise one reducer step.
#[derive(Debug, Clone, PartialEq)]
pub enum WizEffect {
    /// Mount a Thing at `path`, publishing and accepting `schemas`.
    MountThing {
        /// Totem path to mount.
        path: String,
        /// Schemas the Thing emits and accepts, in order.
        schemas: Vec<WizSchema>,
    },
    /// Publish one normalized fact on the Thing mounted at `path`.
    EmitFact {
        /// Totem path of the Thing.
        path: String,
        /// Fact payload.
        fact: WizFact,
    },
    /// Send one datagram that serves no Request.
    SendDatagram {
        /// Destination; already checked as local or broadcast.
        endpoint: WizEndpoint,
        /// Fully encoded datagram.
        bytes: Vec<u8>,
        /// `true` when the datagram asks the device for its state (`getPilot`). The reply names
        /// no question, so the shell needs to know when such a question went out.
        status_query: bool,
    },
    /// Send a Request's change and then ask for the state that confirms it. Both are sent again
    /// on every attempt, so a lost change is retried as well as a lost answer.
    SendCommand {
        /// Destination; already checked as local.
        endpoint: WizEndpoint,
        /// The encoded `setPilot`.
        command: Vec<u8>,
        /// The encoded `getPilot`.
        query: Vec<u8>,
        /// The Request this serves.
        ticket: CommandTicket,
    },
    /// The Request succeeded; the shell confirms with this fact.
    Confirmed {
        /// Confirmed fact payload.
        fact: WizFact,
    },
    /// The Request failed; the shell answers with this error.
    Rejected {
        /// Machine-readable error code.
        code: String,
        /// Human-readable error message.
        message: String,
    },
}

/// Everything that can move the projection forward.
#[derive(Debug, Clone, PartialEq)]
pub enum WizInput {
    /// List a light the person entered as `<prefix>/<id>` before it answers, and ask it directly.
    Enter {
        /// The id it is kept by; must already be a slug.
        id: String,
        /// Its address.
        endpoint: WizEndpoint,
    },
    /// Ask the given destinations who is there.
    Discover {
        /// Destinations to ask.
        endpoints: Vec<WizEndpoint>,
    },
    /// A `getSystemConfig` reply.
    SystemConfigReply {
        /// Address the reply came from.
        endpoint: WizEndpoint,
        /// Decoded reply.
        config: WizSystemConfig,
    },
    /// A `registration` reply.
    RegistrationReply {
        /// Address the reply came from.
        endpoint: WizEndpoint,
        /// The device's MAC.
        mac: String,
    },
    /// A `getPilot` reply.
    PilotReply {
        /// Address the reply came from.
        endpoint: WizEndpoint,
        /// The MAC the reply carried, if any.
        mac: Option<String>,
        /// Reported state.
        pilot: WizPilot,
    },
    /// A `getPilot` reply that may answer a question sent before the latest command, which the
    /// device already confirmed as `confirmed`. One that contradicts it is dropped.
    FencedPilotReply {
        /// Address the reply came from.
        endpoint: WizEndpoint,
        /// The MAC the reply carried, if any.
        mac: Option<String>,
        /// Reported state.
        pilot: WizPilot,
        /// What the latest command asked for and the device confirmed.
        confirmed: CommandIntent,
    },
    /// The state reply to a command this adapter sent.
    CommandReply {
        /// Path the Request targeted.
        path: String,
        /// What the Request asked for.
        intent: CommandIntent,
        /// Reported state.
        pilot: WizPilot,
    },
    /// The device answered a command with an error.
    CommandRefused {
        /// Path the Request targeted.
        path: String,
        /// The device's own words, already cleaned.
        message: String,
    },
    /// A command this adapter sent never produced a reply.
    CommandFailed {
        /// Path the Request targeted.
        path: String,
        /// Why it failed.
        reason: CommandFailure,
    },
    /// A `switch@1` Request.
    TurnRequest {
        /// Target path.
        path: String,
        /// Requested power state.
        on: bool,
    },
    /// A `brightness@1` Request.
    BrightnessRequest {
        /// Target path.
        path: String,
        /// Requested level in `0.0..=1.0`.
        level: f64,
    },
    /// A `color@1` Request.
    ColorRequest {
        /// Target path.
        path: String,
        /// Requested hue in degrees.
        hue: f64,
        /// Requested saturation.
        saturation: f64,
    },
    /// A `color_temp@1` Request.
    ColorTempRequest {
        /// Target path.
        path: String,
        /// Requested Kelvin.
        kelvin: u32,
    },
    /// Time to ask every known device for its state.
    PollTick,
    /// A mount failed; stop believing this path is mounted.
    Forget {
        /// Path whose mount failed.
        path: String,
    },
}

/// One tracked device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizDevice {
    /// Normalized MAC.
    pub mac: String,
    /// Address it last answered from.
    pub endpoint: WizEndpoint,
    /// Module name, when known.
    pub module_name: String,
    /// Firmware version, when known.
    pub fw_version: String,
    /// What it can do.
    pub kind: WizKind,
    /// Path allocated to it.
    pub path: Option<String>,
    /// Whether a mount was asked for `path`.
    pub mounted: bool,
    /// Last state reported.
    pub pilot: Option<WizPilot>,
    /// Last state already turned into facts.
    pub emitted: Option<WizPilot>,
}

/// The whole projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizState {
    prefix: String,
    devices: BTreeMap<String, WizDevice>,
    endpoint_index: BTreeMap<String, String>,
    path_index: BTreeMap<String, String>,
    allocated_paths: BTreeSet<String>,
    entered: BTreeMap<String, String>,
}

impl WizState {
    /// Builds an empty projection owning `prefix`.
    #[must_use]
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into().trim_end_matches('/').to_string(),
            devices: BTreeMap::new(),
            endpoint_index: BTreeMap::new(),
            path_index: BTreeMap::new(),
            allocated_paths: BTreeSet::new(),
            entered: BTreeMap::new(),
        }
    }

    /// The owned prefix every path is built under.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Every tracked device, by MAC.
    #[must_use]
    pub fn devices(&self) -> &BTreeMap<String, WizDevice> {
        &self.devices
    }

    /// One tracked device by MAC.
    #[must_use]
    pub fn device(&self, mac: &str) -> Option<&WizDevice> {
        self.devices.get(mac)
    }

    /// The path allocated to the device with `mac`.
    #[must_use]
    pub fn path_for(&self, mac: &str) -> Option<&str> {
        self.devices
            .get(mac)
            .and_then(|device| device.path.as_deref())
    }

    /// Every path ever allocated.
    #[must_use]
    pub fn allocated_paths(&self) -> &BTreeSet<String> {
        &self.allocated_paths
    }

    /// The device that answers at `path`.
    #[must_use]
    pub fn device_for_path(&self, path: &str) -> Option<&WizDevice> {
        self.path_index
            .get(path)
            .and_then(|mac| self.devices.get(mac))
    }

    /// Whether `path` is a light the person entered that has not answered yet.
    #[must_use]
    pub fn entered_unanswered(&self, path: &str) -> bool {
        self.entered.values().any(|entered| entered == path) && !self.path_index.contains_key(path)
    }

    /// Last reported hue/saturation for `path`, falling back to `(0.0, 1.0)` when unknown.
    #[must_use]
    pub fn current_color_hs(&self, path: &str) -> (f64, f64) {
        self.device_for_path(path)
            .and_then(|device| device.pilot.as_ref())
            .and_then(|pilot| pilot.color)
            .filter(|color| !color.is_black())
            .map_or((0.0, 1.0), rgb_to_hs)
    }
}

/// Stateful wrapper around [`reduce`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizCodec {
    state: WizState,
}

impl WizCodec {
    /// Builds a codec over a fresh projection.
    #[must_use]
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            state: WizState::new(prefix),
        }
    }

    /// The current projection.
    #[must_use]
    pub fn state(&self) -> &WizState {
        &self.state
    }

    /// Applies one input and returns the effects it produced.
    pub fn reduce(&mut self, input: WizInput) -> Vec<WizEffect> {
        let (next, effects) = reduce(&self.state, input);
        self.state = next;
        effects
    }
}

/// The pure step: `state` and `input` in, the next state and its effects out.
#[must_use]
pub fn reduce(state: &WizState, input: WizInput) -> (WizState, Vec<WizEffect>) {
    let mut next = state.clone();
    let effects = apply(&mut next, input);
    (next, effects)
}

fn apply(state: &mut WizState, input: WizInput) -> Vec<WizEffect> {
    match input {
        WizInput::Enter { id, endpoint } => enter(state, &id, &endpoint),
        WizInput::Discover { endpoints } => discover(endpoints),
        WizInput::SystemConfigReply { endpoint, config } => identify(
            state,
            &endpoint,
            &config.mac,
            Some((config.module_name, config.fw_version)),
        ),
        WizInput::RegistrationReply { endpoint, mac } => identify(state, &endpoint, &mac, None),
        WizInput::PilotReply {
            endpoint,
            mac,
            pilot,
        } => pilot_reply(state, &endpoint, mac.as_deref(), pilot),
        WizInput::FencedPilotReply {
            endpoint,
            mac,
            pilot,
            confirmed,
        } => {
            // The device already reported the confirmed state after the command. A reply saying
            // otherwise answers a question from before it, arriving late.
            if intent_satisfied(&pilot, &confirmed) {
                pilot_reply(state, &endpoint, mac.as_deref(), pilot)
            } else {
                Vec::new()
            }
        }
        WizInput::CommandReply {
            path,
            intent,
            pilot,
        } => command_reply(state, &path, &intent, pilot),
        WizInput::CommandRefused { path, message } => rejected(
            CODE_REFUSED,
            if message.is_empty() {
                format!("the WiZ device at '{path}' refused the change")
            } else {
                format!(
                    "the WiZ device at '{path}' refused the change: {}",
                    clean_text(&message)
                )
            },
        ),
        WizInput::CommandFailed { path, reason } => rejected(
            reason.code(),
            format!("WiZ command for '{path}' failed: {}", reason.message()),
        ),
        WizInput::TurnRequest { path, on } => {
            plan_command(state, &path, CommandIntent::Switch { on })
        }
        WizInput::BrightnessRequest { path, level } => {
            plan_command(state, &path, CommandIntent::Brightness { level })
        }
        WizInput::ColorRequest {
            path,
            hue,
            saturation,
        } => plan_command(state, &path, CommandIntent::Color { hue, saturation }),
        WizInput::ColorTempRequest { path, kelvin } => {
            plan_command(state, &path, CommandIntent::ColorTemp { kelvin })
        }
        WizInput::PollTick => poll_tick(state),
        WizInput::Forget { path } => {
            if let Some(device) = state
                .path_index
                .get(&path)
                .cloned()
                .and_then(|mac| state.devices.get_mut(&mac))
            {
                device.mounted = false;
                device.emitted = None;
            }
            Vec::new()
        }
    }
}

fn rejected(code: &str, message: String) -> Vec<WizEffect> {
    vec![WizEffect::Rejected {
        code: code.to_string(),
        message,
    }]
}

fn datagram(endpoint: WizEndpoint, command: &WizCommand) -> Vec<WizEffect> {
    match encode_command(command) {
        Ok(bytes) => vec![WizEffect::SendDatagram {
            endpoint,
            bytes,
            status_query: matches!(command, WizCommand::GetPilot),
        }],
        Err(_) => Vec::new(),
    }
}

fn enter(state: &mut WizState, id: &str, endpoint: &WizEndpoint) -> Vec<WizEffect> {
    let segment = slugify_segment(id);
    if segment != id || !endpoint.is_local() || state.entered.contains_key(&endpoint.key()) {
        return Vec::new();
    }
    let path = format!("{}/{segment}", state.prefix);
    if state.allocated_paths.contains(&path) || state.allocated_paths.len() >= MAX_TOTAL_PATHS {
        return Vec::new();
    }
    state.allocated_paths.insert(path.clone());
    state.entered.insert(endpoint.key(), path.clone());
    vec![WizEffect::MountThing {
        path,
        schemas: WizKind::Color.schemas(),
    }]
}

fn discover(endpoints: Vec<WizEndpoint>) -> Vec<WizEffect> {
    let mut effects = Vec::new();
    for endpoint in endpoints {
        if effects.len() >= MAX_DISCOVERY_PROBES {
            break;
        }
        if endpoint.is_permitted_target() {
            effects.extend(datagram(endpoint, &WizCommand::GetSystemConfig));
        }
    }
    effects
}

fn unique_path(state: &WizState, base: &str) -> Option<String> {
    if state.allocated_paths.len() >= MAX_TOTAL_PATHS {
        return None;
    }
    let candidate = format!("{}/{base}", state.prefix);
    if !state.allocated_paths.contains(&candidate) {
        return Some(candidate);
    }
    (2u32..=MAX_PATH_SUFFIX)
        .map(|suffix| format!("{}/{base}-{suffix}", state.prefix))
        .find(|candidate| !state.allocated_paths.contains(candidate))
}

/// Records the device with `mac` answering from `endpoint`, then asks it for its state.
fn identify(
    state: &mut WizState,
    endpoint: &WizEndpoint,
    mac: &str,
    module: Option<(String, String)>,
) -> Vec<WizEffect> {
    if !endpoint.is_local() {
        return Vec::new();
    }
    let Some(mac) = normalize_mac(mac) else {
        return Vec::new();
    };
    let is_new = !state.devices.contains_key(&mac);
    if is_new && state.devices.len() >= MAX_DEVICES {
        return Vec::new();
    }
    let key = endpoint.key();
    if let Some(previous) = state.devices.get(&mac).map(|device| device.endpoint.key()) {
        if previous != key {
            state.endpoint_index.remove(&previous);
        }
    }
    state.endpoint_index.insert(key.clone(), mac.clone());

    if is_new {
        let kind = module
            .as_ref()
            .map_or(WizKind::Color, |(name, _)| WizKind::from_module(name));
        // A light the person entered by its address takes the path it was listed at.
        let entered = state
            .entered
            .get(&key)
            .filter(|path| !state.path_index.contains_key(*path))
            .cloned();
        let path = match entered {
            Some(path) => Some(path),
            None => {
                let base = slugify_segment(&format!("{}-{mac}", kind.path_word()));
                let path = unique_path(state, &base);
                if let Some(allocated) = &path {
                    state.allocated_paths.insert(allocated.clone());
                }
                path
            }
        };
        if let Some(allocated) = &path {
            state.path_index.insert(allocated.clone(), mac.clone());
        }
        let (module_name, fw_version) = module.unwrap_or_default();
        state.devices.insert(
            mac.clone(),
            WizDevice {
                mac,
                endpoint: endpoint.clone(),
                module_name,
                fw_version,
                kind,
                path,
                mounted: false,
                pilot: None,
                emitted: None,
            },
        );
    } else if let Some(device) = state.devices.get_mut(&mac) {
        device.endpoint = endpoint.clone();
        if let Some((module_name, fw_version)) = module {
            if !module_name.is_empty() {
                device.kind = WizKind::from_module(&module_name);
                device.module_name = module_name;
            }
            if !fw_version.is_empty() {
                device.fw_version = fw_version;
            }
        }
    }
    datagram(endpoint.clone(), &WizCommand::GetPilot)
}

fn pilot_reply(
    state: &mut WizState,
    endpoint: &WizEndpoint,
    mac: Option<&str>,
    pilot: WizPilot,
) -> Vec<WizEffect> {
    if !endpoint.is_local() {
        return Vec::new();
    }
    let known = state.endpoint_index.get(&endpoint.key()).cloned();
    let by_mac = mac
        .and_then(normalize_mac)
        .filter(|mac| state.devices.contains_key(mac));
    match (known, by_mac) {
        // The reply names a different device than the one last seen here: ask who it is.
        (Some(known), Some(named)) if known != named => {
            datagram(endpoint.clone(), &WizCommand::GetSystemConfig)
        }
        (Some(mac), _) => update_status(state, &mac, pilot),
        // A known device answering from a new address (its lease changed).
        (None, Some(mac)) => {
            let mut effects = identify(state, endpoint, &mac, None);
            effects.retain(|effect| !matches!(effect, WizEffect::SendDatagram { .. }));
            effects.extend(update_status(state, &mac, pilot));
            effects
        }
        // Someone this adapter does not know yet: ask who it is before believing its state.
        (None, None) => datagram(endpoint.clone(), &WizCommand::GetSystemConfig),
    }
}

fn update_status(state: &mut WizState, mac: &str, pilot: WizPilot) -> Vec<WizEffect> {
    let Some(device) = state.devices.get_mut(mac) else {
        return Vec::new();
    };
    device.pilot = Some(pilot.clone());
    let Some(path) = device.path.clone() else {
        return Vec::new();
    };
    let mut effects = Vec::new();
    if !device.mounted {
        device.mounted = true;
        device.emitted = None;
        effects.push(WizEffect::MountThing {
            path: path.clone(),
            schemas: device.kind.schemas(),
        });
    }
    if device.emitted.as_ref() == Some(&pilot) {
        return effects;
    }
    let kind = device.kind;
    device.emitted = Some(pilot.clone());
    effects.extend(
        facts(kind, &pilot)
            .into_iter()
            .map(|fact| WizEffect::EmitFact {
                path: path.clone(),
                fact,
            }),
    );
    effects
}

fn command_reply(
    state: &mut WizState,
    path: &str,
    intent: &CommandIntent,
    pilot: WizPilot,
) -> Vec<WizEffect> {
    let Some(mac) = state.path_index.get(path).cloned() else {
        return rejected(CODE_NOT_FOUND, format!("no WiZ device is at '{path}'"));
    };
    let mut effects = update_status(state, &mac, pilot.clone());
    // A state reply confirms a Request only when it shows the change. One that does not was
    // read before the change was applied; the shell keeps waiting for a later one.
    if intent_satisfied(&pilot, intent) {
        if let Some(fact) = confirmed_fact(&pilot, intent) {
            effects.push(WizEffect::Confirmed { fact });
        }
    }
    effects
}

/// Returns `true` when `pilot` shows the state `intent` asked for.
///
/// Brightness is compared with the dimming the Request put on the wire, and a level of zero is
/// satisfied by the device being off. Colour temperature is satisfied by any white reading,
/// because a light keeps a request within what its own LEDs can do. Colour is compared by hue:
/// a light may move part of a pale colour onto its white LEDs, so the saturation it reports can
/// differ from the request, but the hue cannot.
#[must_use]
pub fn intent_satisfied(pilot: &WizPilot, intent: &CommandIntent) -> bool {
    match intent {
        CommandIntent::Switch { on } => pilot.state == *on,
        CommandIntent::Brightness { level } => match unit_to_dimming(*level) {
            None => !pilot.state,
            Some(dimming) => pilot.state && pilot.dimming == Some(dimming),
        },
        CommandIntent::ColorTemp { .. } => pilot.state && pilot.temp.is_some(),
        CommandIntent::Color { hue, saturation } => {
            let Some(color) = pilot.color.filter(|color| !color.is_black()) else {
                return false;
            };
            if !pilot.state {
                return false;
            }
            let (reported_hue, reported_saturation) = rgb_to_hs(color);
            let wanted = if saturation.is_finite() {
                saturation.clamp(0.0, 1.0)
            } else {
                0.0
            };
            if wanted <= 0.02 {
                return reported_saturation <= 0.1;
            }
            let wanted_hue = if hue.is_finite() {
                hue.rem_euclid(360.0)
            } else {
                0.0
            };
            let distance = (reported_hue - wanted_hue).abs().rem_euclid(360.0);
            let hue_tolerance = (120.0 / (wanted * 255.0).max(1.0)).clamp(5.0, 25.0);
            reported_saturation > 0.02
                && distance.min(360.0 - distance) <= hue_tolerance
                && (reported_saturation - wanted).abs() <= 0.2
        }
    }
}

fn plan_command(state: &WizState, path: &str, intent: CommandIntent) -> Vec<WizEffect> {
    let Some(device) = state.device_for_path(path) else {
        if state.entered_unanswered(path) {
            return rejected(
                CODE_UNREACHABLE,
                format!("the WiZ device at '{path}' has not answered yet"),
            );
        }
        return rejected(CODE_NOT_FOUND, format!("no WiZ device is at '{path}'"));
    };
    if !device.kind.supports(intent.schema()) {
        return rejected(
            CODE_UNSUPPORTED,
            format!(
                "the WiZ device at '{path}' cannot do this: {}",
                CommandFailure::Unsupported.message()
            ),
        );
    }
    if !device.endpoint.is_local() {
        return rejected(
            CODE_UNREACHABLE,
            format!("the WiZ device at '{path}' has no usable address"),
        );
    }
    let (Ok(command), Ok(query)) = (
        encode_command(&WizCommand::SetPilot(intent.set_pilot())),
        encode_command(&WizCommand::GetPilot),
    ) else {
        return rejected(
            CODE_ENCODE,
            format!("the WiZ command for '{path}' could not be encoded"),
        );
    };
    vec![WizEffect::SendCommand {
        endpoint: device.endpoint.clone(),
        command,
        query,
        ticket: CommandTicket {
            path: path.to_string(),
            intent,
        },
    }]
}

fn poll_tick(state: &WizState) -> Vec<WizEffect> {
    let Ok(bytes) = encode_command(&WizCommand::GetPilot) else {
        return Vec::new();
    };
    state
        .devices
        .values()
        .filter(|device| device.endpoint.is_local())
        .take(MAX_POLL_PROBES)
        .map(|device| WizEffect::SendDatagram {
            endpoint: device.endpoint.clone(),
            bytes: bytes.clone(),
            status_query: true,
        })
        .collect()
}

fn color_temp_fact(kelvin: u32) -> ColorTempState {
    let kelvin = kelvin.clamp(MIN_SCHEMA_COLOR_TEMP_KELVIN, MAX_SCHEMA_COLOR_TEMP_KELVIN);
    ColorTempState {
        kelvin,
        mireds: Some(kelvin_to_mireds(kelvin)),
    }
}

/// Returns every fact a reported state implies for a device of `kind`.
///
/// On and off is always published. Brightness is the dimming the device is set to, whether or
/// not it is on, as every other light integration reports it. Colour temperature is published
/// while the device is in white mode, and colour while it reports a colour that is not black
/// (or reports no temperature at all). A device only publishes what its kind supports.
#[must_use]
pub fn facts(kind: WizKind, pilot: &WizPilot) -> Vec<WizFact> {
    let mut out = vec![WizFact::Switch(SwitchState { on: pilot.state })];
    if kind.supports(WizSchema::Brightness) {
        if let Some(dimming) = pilot.dimming {
            out.push(WizFact::Brightness(BrightnessState {
                level: dimming_to_unit(dimming),
            }));
        }
    }
    if kind.supports(WizSchema::Color) {
        if let Some(color) = pilot.color {
            if !color.is_black() || pilot.temp.is_none() {
                let (hue, saturation) = rgb_to_hs(color);
                out.push(WizFact::Color(ColorState { hue, saturation }));
            }
        }
    }
    if kind.supports(WizSchema::ColorTemp) {
        if let Some(kelvin) = pilot.temp {
            out.push(WizFact::ColorTemp(color_temp_fact(kelvin)));
        }
    }
    out
}

fn confirmed_fact(pilot: &WizPilot, intent: &CommandIntent) -> Option<WizFact> {
    match intent {
        CommandIntent::Switch { .. } => Some(WizFact::Switch(SwitchState { on: pilot.state })),
        CommandIntent::Brightness { level } => {
            let level = match (unit_to_dimming(*level), pilot.dimming) {
                (Some(_), Some(dimming)) => dimming_to_unit(dimming),
                // Turned off: no light comes out of it.
                (None, _) => 0.0,
                (Some(_), None) => return None,
            };
            Some(WizFact::Brightness(BrightnessState { level }))
        }
        CommandIntent::Color { .. } => pilot.color.map(|color| {
            let (hue, saturation) = rgb_to_hs(color);
            WizFact::Color(ColorState { hue, saturation })
        }),
        CommandIntent::ColorTemp { .. } => pilot
            .temp
            .map(|kelvin| WizFact::ColorTemp(color_temp_fact(kelvin))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: &str = "a8bb5006033d";
    const PATH: &str = "/wiz/light-a8bb5006033d";

    fn here() -> WizEndpoint {
        WizEndpoint::light("192.168.1.44")
    }

    fn pilot(state: bool, dimming: u8) -> WizPilot {
        WizPilot {
            state,
            dimming: Some(dimming),
            temp: None,
            color: Some(Rgb::new(255, 0, 0)),
            scene_id: Some(0),
        }
    }

    fn known(module: &str) -> WizCodec {
        let mut codec = WizCodec::new("/wiz");
        codec.reduce(WizInput::SystemConfigReply {
            endpoint: here(),
            config: WizSystemConfig {
                mac: MAC.to_string(),
                module_name: module.to_string(),
                fw_version: "1.30.0".to_string(),
            },
        });
        codec.reduce(WizInput::PilotReply {
            endpoint: here(),
            mac: Some(MAC.to_string()),
            pilot: pilot(true, 80),
        });
        codec
    }

    #[test]
    fn requests_encode_the_documented_shape() {
        let text =
            |command| String::from_utf8(encode_command(&command).expect("encodes")).expect("utf8");
        assert_eq!(
            text(WizCommand::GetPilot),
            r#"{"method":"getPilot","params":{}}"#
        );
        assert_eq!(
            text(WizCommand::GetSystemConfig),
            r#"{"method":"getSystemConfig","params":{}}"#
        );
        let set = text(WizCommand::SetPilot(
            CommandIntent::Brightness { level: 0.5 }.set_pilot(),
        ));
        assert_eq!(
            set,
            r#"{"method":"setPilot","params":{"dimming":50,"state":true}}"#
        );
    }

    #[test]
    fn a_system_config_reply_decodes() {
        let decoded = decode_datagram(
            br#"{"method":"getSystemConfig","env":"pro","result":{"mac":"A8:BB:50:06:03:3D","homeId":1,"roomId":2,"rgn":"us","moduleName":"ESP01_SHRGB_03","fwVersion":"1.30.0"}}"#,
        )
        .expect("decodes");
        assert_eq!(
            decoded,
            WizDatagram::SystemConfig(WizSystemConfig {
                mac: MAC.to_string(),
                module_name: "ESP01_SHRGB_03".to_string(),
                fw_version: "1.30.0".to_string(),
            })
        );
    }

    #[test]
    fn a_pilot_reply_decodes_and_clamps() {
        let decoded = decode_datagram(
            br#"{"method":"getPilot","env":"pro","result":{"mac":"a8bb5006033d","rssi":-60,"state":true,"sceneId":0,"dimming":180,"temp":90000,"r":300,"g":-4,"b":0}}"#,
        )
        .expect("decodes");
        let WizDatagram::Pilot { mac, pilot } = decoded else {
            panic!("a pilot");
        };
        assert_eq!(mac.as_deref(), Some(MAC));
        assert_eq!(pilot.dimming, Some(100));
        assert_eq!(pilot.temp, Some(MAX_SCHEMA_COLOR_TEMP_KELVIN));
        assert_eq!(pilot.color, Some(Rgb::new(255, 0, 0)));
    }

    #[test]
    fn requests_errors_and_unknown_methods_decode_without_surprise() {
        assert_eq!(
            decode_datagram(br#"{"method":"getPilot","params":{}}"#),
            Ok(WizDatagram::Unknown)
        );
        assert_eq!(
            decode_datagram(br#"{"method":"firstBeat","result":{}}"#),
            Ok(WizDatagram::Unknown)
        );
        assert_eq!(
            decode_datagram(br#"{"method":"setPilot","env":"pro","error":{"code":-32600,"message":"Invalid Request"}}"#),
            Ok(WizDatagram::Error {
                method: "setPilot".to_string(),
                code: -32600,
                message: "Invalid Request".to_string(),
            })
        );
        assert_eq!(decode_datagram(b""), Err(CodecError::EmptyDatagram));
        assert_eq!(decode_datagram(b"[]"), Err(CodecError::NotJson));
        assert_eq!(decode_datagram(b"{}"), Err(CodecError::MissingMethod));
        assert_eq!(
            decode_datagram(br#"{"method":"getSystemConfig","result":{"mac":"../../x"}}"#),
            Err(CodecError::MalformedResult)
        );
    }

    #[test]
    fn module_names_say_what_a_device_can_do() {
        assert_eq!(WizKind::from_module("ESP01_SHRGB_03"), WizKind::Color);
        assert_eq!(
            WizKind::from_module("ESP15_SHTW1_01"),
            WizKind::TunableWhite
        );
        assert_eq!(
            WizKind::from_module("ESP06_SHDW9_01"),
            WizKind::DimmableWhite
        );
        assert_eq!(WizKind::from_module("ESP10_SOCKET_06"), WizKind::Plug);
        assert_eq!(WizKind::from_module("esp25_shsw_01"), WizKind::Plug);
        assert_eq!(WizKind::from_module(""), WizKind::Color);
    }

    #[test]
    fn a_new_device_is_asked_for_its_state_then_mounted_with_its_facts() {
        let mut codec = WizCodec::new("/wiz");
        let effects = codec.reduce(WizInput::SystemConfigReply {
            endpoint: here(),
            config: WizSystemConfig {
                mac: MAC.to_string(),
                module_name: "ESP01_SHRGB_03".to_string(),
                fw_version: String::new(),
            },
        });
        assert!(matches!(
            effects.as_slice(),
            [WizEffect::SendDatagram {
                status_query: true,
                ..
            }]
        ));
        assert_eq!(codec.state().path_for(MAC), Some(PATH));
        let effects = codec.reduce(WizInput::PilotReply {
            endpoint: here(),
            mac: None,
            pilot: pilot(true, 80),
        });
        assert!(matches!(
            effects.first(),
            Some(WizEffect::MountThing { .. })
        ));
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(effect, WizEffect::EmitFact { .. }))
                .count(),
            3,
            "switch, brightness and colour; no temperature reported"
        );
    }

    #[test]
    fn a_turn_request_plans_one_change_and_its_state_question() {
        let codec = known("ESP01_SHRGB_03");
        let (_, effects) = reduce(
            codec.state(),
            WizInput::TurnRequest {
                path: PATH.to_string(),
                on: false,
            },
        );
        let [WizEffect::SendCommand {
            command,
            query,
            ticket,
            ..
        }] = effects.as_slice()
        else {
            panic!("one command: {effects:?}");
        };
        assert_eq!(
            String::from_utf8_lossy(command),
            r#"{"method":"setPilot","params":{"state":false}}"#
        );
        assert!(String::from_utf8_lossy(query).contains("getPilot"));
        assert_eq!(ticket.intent, CommandIntent::Switch { on: false });
    }

    #[test]
    fn a_plug_refuses_brightness_and_colour() {
        let codec = known("ESP10_SOCKET_06");
        let path = "/wiz/plug-a8bb5006033d";
        for input in [
            WizInput::BrightnessRequest {
                path: path.to_string(),
                level: 0.5,
            },
            WizInput::ColorRequest {
                path: path.to_string(),
                hue: 10.0,
                saturation: 1.0,
            },
        ] {
            let (_, effects) = reduce(codec.state(), input);
            assert!(matches!(
                effects.as_slice(),
                [WizEffect::Rejected { code, .. }] if code == CODE_UNSUPPORTED
            ));
        }
    }

    #[test]
    fn a_stale_reply_does_not_confirm_and_a_fresh_one_does() {
        let codec = known("ESP01_SHRGB_03");
        let intent = CommandIntent::Brightness { level: 0.3 };
        let (_, stale) = reduce(
            codec.state(),
            WizInput::CommandReply {
                path: PATH.to_string(),
                intent: intent.clone(),
                pilot: pilot(true, 80),
            },
        );
        assert!(!stale
            .iter()
            .any(|effect| matches!(effect, WizEffect::Confirmed { .. })));
        let (_, fresh) = reduce(
            codec.state(),
            WizInput::CommandReply {
                path: PATH.to_string(),
                intent,
                pilot: pilot(true, 30),
            },
        );
        assert!(matches!(
            fresh.last(),
            Some(WizEffect::Confirmed { fact: WizFact::Brightness(BrightnessState { level }) }) if (level - 0.3).abs() < 1e-9
        ));
    }

    #[test]
    fn a_fenced_reply_that_contradicts_the_confirmation_is_dropped() {
        let codec = known("ESP01_SHRGB_03");
        let (state, _) = reduce(
            codec.state(),
            WizInput::CommandReply {
                path: PATH.to_string(),
                intent: CommandIntent::Switch { on: false },
                pilot: pilot(false, 80),
            },
        );
        let (after, effects) = reduce(
            &state,
            WizInput::FencedPilotReply {
                endpoint: here(),
                mac: None,
                pilot: pilot(true, 80),
                confirmed: CommandIntent::Switch { on: false },
            },
        );
        assert!(effects.is_empty());
        assert_eq!(after, state);
    }

    #[test]
    fn an_entered_light_is_listed_at_once_and_taken_by_the_device_that_answers() {
        let mut codec = WizCodec::new("/wiz");
        let effects = codec.reduce(WizInput::Enter {
            id: "porch".to_string(),
            endpoint: here(),
        });
        assert!(matches!(
            effects.as_slice(),
            [WizEffect::MountThing { path, .. }] if path == "/wiz/porch"
        ));
        let (_, refused) = reduce(
            codec.state(),
            WizInput::TurnRequest {
                path: "/wiz/porch".to_string(),
                on: true,
            },
        );
        assert!(matches!(
            refused.as_slice(),
            [WizEffect::Rejected { code, .. }] if code == CODE_UNREACHABLE
        ));
        codec.reduce(WizInput::SystemConfigReply {
            endpoint: here(),
            config: WizSystemConfig {
                mac: MAC.to_string(),
                ..WizSystemConfig::default()
            },
        });
        assert_eq!(codec.state().path_for(MAC), Some("/wiz/porch"));
        // An id that is not already a slug is not listed.
        assert!(codec
            .reduce(WizInput::Enter {
                id: "Not A Slug".to_string(),
                endpoint: WizEndpoint::light("192.168.1.45"),
            })
            .is_empty());
    }

    #[test]
    fn colour_conversions_round_trip_primary_hues() {
        for (hue, expected) in [
            (0.0, Rgb::new(255, 0, 0)),
            (120.0, Rgb::new(0, 255, 0)),
            (240.0, Rgb::new(0, 0, 255)),
        ] {
            assert_eq!(hs_to_rgb(hue, 1.0), expected);
            let (back, saturation) = rgb_to_hs(expected);
            assert!((back - hue).abs() < 0.01);
            assert!((saturation - 1.0).abs() < 0.01);
        }
        assert_eq!(hs_to_rgb(f64::NAN, f64::NAN), Rgb::WHITE);
        let (hue, saturation) = rgb_to_hs(Rgb::new(51, 85, 255));
        assert!((hue - 230.0).abs() < 0.5);
        assert!((saturation - 0.8).abs() < 0.01);
    }

    #[test]
    fn brightness_maps_to_dimming_and_back() {
        assert_eq!(unit_to_dimming(0.0), None);
        assert_eq!(unit_to_dimming(-1.0), None);
        assert_eq!(unit_to_dimming(0.01), Some(MIN_DIMMING));
        assert_eq!(unit_to_dimming(0.5), Some(50));
        assert_eq!(unit_to_dimming(7.0), Some(100));
        assert_eq!(unit_to_dimming(f64::NAN), Some(MIN_DIMMING));
        assert!((dimming_to_unit(80) - 0.8).abs() < 1e-9);
        assert!((dimming_to_unit(250) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn ff6a00_round_trips_and_intent_satisfied_checks_saturation_and_pale_tints() {
        let rgb = hs_to_rgb(24.94, 1.0);
        assert_eq!(rgb, Rgb::new(255, 106, 0));
        let (back_h, back_s) = rgb_to_hs(rgb);
        assert!((back_h - 24.94).abs() < 0.02);
        assert!((back_s - 1.0).abs() < 1e-6);

        // Stale full-saturation reply must NOT satisfy a pastel saturation change at the same hue.
        let stale_orange = WizPilot {
            state: true,
            dimming: Some(20),
            temp: None,
            color: Some(Rgb::new(255, 106, 0)),
            scene_id: Some(0),
        };
        assert!(!intent_satisfied(
            &stale_orange,
            &CommandIntent::Color {
                hue: 24.94,
                saturation: 0.3,
            }
        ));

        // Fresh pastel reply confirms cleanly.
        let fresh_pastel = WizPilot {
            state: true,
            dimming: Some(20),
            temp: None,
            color: Some(hs_to_rgb(24.94, 0.3)),
            scene_id: Some(0),
        };
        assert!(intent_satisfied(
            &fresh_pastel,
            &CommandIntent::Color {
                hue: 24.94,
                saturation: 0.3,
            }
        ));

        // Very pale tint with 1-LSB 8-bit quantization still confirms.
        let pale_intent = CommandIntent::Color {
            hue: 24.94,
            saturation: 0.03,
        };
        let pale_rgb = hs_to_rgb(24.94, 0.03);
        let shifted_1lsb = WizPilot {
            state: true,
            dimming: Some(50),
            temp: None,
            color: Some(Rgb::new(pale_rgb.r, pale_rgb.g.saturating_add(1), pale_rgb.b)),
            scene_id: Some(0),
        };
        assert!(intent_satisfied(&shifted_1lsb, &pale_intent));
    }
}
