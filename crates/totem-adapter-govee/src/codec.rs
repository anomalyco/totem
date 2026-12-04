//! Pure functional core of the Govee LAN adapter.
//!
//! Every decision this adapter makes lives here: the JSON datagram codec, which Totem paths
//! exist, which schemas a Thing publishes, what a `switch@1` / `brightness@1` / `color@1` /
//! `color_temp@1` Request turns into on the wire, and which facts a device reply becomes.
//! Nothing else does. The module is a total function from values to values — no socket, no clock,
//! no lock, no interior mutability, no randomness, no logging and no filesystem — so a recorded
//! sequence of inputs replays to exactly the same effects.
//!
//! # Algebra
//!
//! ```text
//! (GoveeState, GoveeInput) -> (GoveeState, Vec<GoveeEffect>)
//! ```
//!
//! published both as the free function [`reduce`] and as the stateful wrapper [`GoveeCodec`].
//! Determinism is structural: every collection is ordered (`BTreeMap` / `BTreeSet`), there is no
//! sequence counter or clock, and every string that reaches a path is built from a fixed literal
//! plus a sanitised slug.
//!
//! # Wire shape
//!
//! One Govee LAN datagram is a JSON object:
//!
//! ```text
//! {"msg": {"cmd": "<command>", "data": { ... }}}
//! ```
//!
//! The commands this adapter models are `scan` (multicast discovery), `devStatus` (state query
//! and reply), `turn`, `brightness` and `colorwc`. [`GoveeCommand`] encodes the outbound form and
//! [`decode_datagram`] parses the inbound one; [`GoveeStatus`] and [`GoveeScanReply`] are the two
//! reply payloads the adapter understands. Any other command decodes to
//! [`GoveeDatagram::Unknown`] and is ignored, so a firmware addition can never surprise the
//! reducer.
//!
//! # Untrusted input
//!
//! Two kinds of untrusted input arrive here and both are contained:
//!
//! - **Device bytes.** A scan reply's device id and SKU only reach a Totem path through
//!   [`slugify_segment`], which keeps ASCII alphanumerics and `-` and nothing else. A device is
//!   only recorded when its observed source endpoint is private, loopback or link-local, so a
//!   reply from a public address never becomes a destination this adapter will send to. Every
//!   numeric reading is clamped or dropped by the conversions below.
//! - **Request payloads.** Every numeric Request value is clamped before it is encoded, so a
//!   hostile or buggy payload cannot produce an out-of-range wire value.
//!
//! # Safety class
//!
//! A Govee light is a lamp. This adapter exposes no lock, cover, valve or alarm, so every schema
//! it publishes stays in the standard safety class — see [`crate::schemas::GOVEE_SAFETY_CLASS`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{json, Map, Value};
use totem_adapter_sdk::{BrightnessState, ColorTempState, SwitchState};

use crate::net_policy::{
    self, GoveeEndpoint, MAX_BRIGHTNESS, MAX_COLOR_TEMP_KELVIN, MAX_DATAGRAM_BYTES,
    MAX_SCHEMA_COLOR_TEMP_KELVIN, MIN_BRIGHTNESS, MIN_COLOR_TEMP_KELVIN,
    MIN_SCHEMA_COLOR_TEMP_KELVIN,
};
use crate::schemas::ColorState;

/// Upper bound on how many devices this projection tracks; later devices are ignored.
pub const MAX_DEVICES: usize = 256;
/// Ceiling on how many distinct paths may ever be allocated.
pub const MAX_TOTAL_PATHS: usize = 4_096;
/// Highest numeric suffix tried when a slug is already taken.
pub const MAX_PATH_SUFFIX: u32 = 64;
/// Longest slug, in bytes, that a device id or SKU may produce.
pub const MAX_SLUG_CHARS: usize = 32;
/// How many characters of a raw string are inspected before slugging.
pub const MAX_LABEL_CHARS: usize = 64;
/// Upper bound on discovery probes emitted by one [`GoveeInput::Discover`] step.
pub const MAX_DISCOVERY_PROBES: usize = 16;
/// Upper bound on poll probes emitted by one [`GoveeInput::PollTick`] step.
pub const MAX_POLL_PROBES: usize = 512;
/// Slug used when a device reports no SKU.
pub const FALLBACK_SKU: &str = "govee";
/// Slug used when a device id yields nothing usable.
pub const FALLBACK_SLUG: &str = "device";

/// Error code returned when a Request targets a path with no mounted Govee device.
pub const CODE_NOT_FOUND: &str = "resource_not_found";
/// Error code returned when the target cannot do what the Request asks for.
pub const CODE_UNSUPPORTED: &str = "unsupported_capability";
/// Error code returned when a device has no usable address on record.
pub const CODE_UNREACHABLE: &str = "device_unreachable";
/// Error code returned when a device did not answer a command in time.
pub const CODE_TIMEOUT: &str = "device_timeout";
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
    /// The bytes were not a JSON document.
    NotJson,
    /// The document had no `msg` object.
    MissingMessage,
    /// The message had no string `cmd`.
    MissingCommand,
    /// The command's `data` was missing or carried invalid fields.
    MalformedData,
    /// A scan reply advertised an address that is not local.
    NonLocalAddress,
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
            Self::NotJson => "the datagram is not a JSON document",
            Self::MissingMessage => "the JSON document has no msg object",
            Self::MissingCommand => "the message has no string cmd",
            Self::MalformedData => "the message data is missing a required field",
            Self::NonLocalAddress => "the scan reply advertised a non-local address",
            Self::Serialization => "the command could not be serialised",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for CodecError {}

/// One 8-bit sRGB colour as the Govee wire reports and accepts it.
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
    /// Pure black, which Govee also uses as the "colour component" of a colour-temperature write.
    pub const BLACK: Self = Self { r: 0, g: 0, b: 0 };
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

    fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        Some(Self {
            r: channel(object.get("r")?)?,
            g: channel(object.get("g")?)?,
            b: channel(object.get("b")?)?,
        })
    }
}

fn channel(value: &Value) -> Option<u8> {
    let number = integer(value)?;
    Some(clamp_i64(number, 0, 255) as u8)
}

fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))
}

fn boolish(value: &Value) -> Option<bool> {
    value
        .as_bool()
        .or_else(|| value.as_i64().map(|number| number != 0))
        .or_else(|| value.as_u64().map(|number| number != 0))
}

fn clamp_i64(value: i64, min: i64, max: i64) -> i64 {
    value.clamp(min, max)
}

fn string_field(object: &Map<String, Value>, name: &str) -> Option<String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(|text| text.trim().to_string())
}

/// The payload of a Govee `scan` reply.
///
/// `device` is the stable device identifier and `sku` the product family; both are stored
/// verbatim for diagnostics but only ever reach a path through [`slugify_segment`]. The version
/// strings are informational. `ip` is informational too: the observed source address is what the
/// reducer trusts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GoveeScanReply {
    /// IPv4 literal the device advertised.
    pub ip: String,
    /// Device identifier (usually a colon-separated MAC).
    pub device: String,
    /// Product SKU, for example `H6159`.
    pub sku: String,
    /// Bluetooth firmware version, when reported.
    pub ble_version_hard: String,
    /// Wi-Fi firmware version, when reported.
    pub wifi_version_soft: String,
}

impl GoveeScanReply {
    /// Parses the `data` object of a `scan` reply.
    fn from_value(value: &Value) -> Result<Self, CodecError> {
        let object = value.as_object().ok_or(CodecError::MalformedData)?;
        let device = string_field(object, "device").ok_or(CodecError::MalformedData)?;
        if device.is_empty() {
            return Err(CodecError::MalformedData);
        }
        let ip = string_field(object, "ip").unwrap_or_default();
        if !ip.is_empty() && !net_policy::is_local_host(&ip) {
            return Err(CodecError::NonLocalAddress);
        }
        Ok(Self {
            ip,
            device,
            sku: string_field(object, "sku").unwrap_or_default(),
            ble_version_hard: string_field(object, "bleVersionHard").unwrap_or_default(),
            wifi_version_soft: string_field(object, "wifiVersionSoft").unwrap_or_default(),
        })
    }
}

/// A device's reported state, as one `devStatus` reply carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoveeStatus {
    /// Whether the light is on.
    pub on_off: bool,
    /// Brightness percentage, normalized to `1..=100`.
    pub brightness: u8,
    /// Reported sRGB colour.
    pub color: Rgb,
    /// White-mode colour temperature in Kelvin; `0` means the device is in colour mode.
    pub color_temp_kelvin: u32,
}

impl GoveeStatus {
    /// Builds a status from its fields, clamping every value into the range the adapter models.
    #[must_use]
    pub fn new(on_off: bool, brightness: u8, color: Rgb, color_temp_kelvin: u32) -> Self {
        Self {
            on_off,
            brightness: brightness.clamp(MIN_BRIGHTNESS, MAX_BRIGHTNESS),
            color,
            color_temp_kelvin,
        }
    }

    /// Parses the `data` object of a `devStatus` reply.
    fn from_value(value: &Value) -> Result<Self, CodecError> {
        let object = value.as_object().ok_or(CodecError::MalformedData)?;
        let on_off = object
            .get("onOff")
            .and_then(boolish)
            .ok_or(CodecError::MalformedData)?;
        let brightness = object
            .get("brightness")
            .and_then(integer)
            .ok_or(CodecError::MalformedData)?;
        let color = object
            .get("color")
            .and_then(Rgb::from_value)
            .unwrap_or(Rgb::BLACK);
        let color_temp_kelvin = object
            .get("colorTemInKelvin")
            .and_then(integer)
            .map(|number| clamp_i64(number, 0, i64::from(MAX_SCHEMA_COLOR_TEMP_KELVIN)) as u32)
            .unwrap_or(0);
        Ok(Self {
            on_off,
            brightness: clamp_i64(
                brightness,
                i64::from(MIN_BRIGHTNESS),
                i64::from(MAX_BRIGHTNESS),
            ) as u8,
            color,
            color_temp_kelvin,
        })
    }
}

/// One decoded inbound datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoveeDatagram {
    /// A discovery reply.
    Scan(GoveeScanReply),
    /// A state report.
    Status(GoveeStatus),
    /// A command this adapter does not model.
    Unknown,
}

/// One outbound command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoveeCommand {
    /// Ask every device on the link to identify itself.
    Scan,
    /// Ask one device for its state.
    DevStatus,
    /// Turn one device on or off.
    Turn {
        /// Desired power state.
        on: bool,
    },
    /// Set one device's brightness percentage.
    Brightness {
        /// Percentage, `1..=100`.
        value: u8,
    },
    /// Set one device's colour or colour temperature.
    ColorWc {
        /// sRGB colour; [`Rgb::BLACK`] for a colour-temperature write.
        color: Rgb,
        /// Kelvin for a white-mode write, `0` to stay in colour mode.
        color_tem_kelvin: u32,
    },
}

impl GoveeCommand {
    /// The `msg.cmd` value this command uses.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::DevStatus => "devStatus",
            Self::Turn { .. } => "turn",
            Self::Brightness { .. } => "brightness",
            Self::ColorWc { .. } => "colorwc",
        }
    }

    fn data(&self) -> Value {
        match self {
            Self::Scan => json!({ "account_topic": "reserve" }),
            Self::DevStatus => json!({}),
            Self::Turn { on } => json!({ "value": if *on { 1 } else { 0 } }),
            Self::Brightness { value } => json!({ "value": value }),
            Self::ColorWc {
                color,
                color_tem_kelvin,
            } => json!({
                "color": { "r": color.r, "g": color.g, "b": color.b },
                "colorTemInKelvin": color_tem_kelvin
            }),
        }
    }
}

/// Encodes one command as the JSON datagram a Govee device expects.
///
/// # Errors
///
/// [`CodecError::Serialization`] if the fixed document cannot be serialised, which is a bug.
pub fn encode_command(command: &GoveeCommand) -> Result<Vec<u8>, CodecError> {
    let document = json!({
        "msg": {
            "cmd": command.name(),
            "data": command.data()
        }
    });
    serde_json::to_vec(&document).map_err(|_| CodecError::Serialization)
}

/// Decodes one inbound datagram.
///
/// # Errors
///
/// [`CodecError`] when the datagram is empty, oversized, not JSON, missing the `msg`/`cmd`
/// envelope, or carries a malformed reply payload. An unknown command is not an error: it
/// decodes to [`GoveeDatagram::Unknown`].
pub fn decode_datagram(bytes: &[u8]) -> Result<GoveeDatagram, CodecError> {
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
    let message = document
        .get("msg")
        .and_then(Value::as_object)
        .ok_or(CodecError::MissingMessage)?;
    let command = message
        .get("cmd")
        .and_then(Value::as_str)
        .ok_or(CodecError::MissingCommand)?;
    let data = message.get("data").unwrap_or(&Value::Null);
    match command {
        "scan" => GoveeScanReply::from_value(data).map(GoveeDatagram::Scan),
        "devStatus" => GoveeStatus::from_value(data).map(GoveeDatagram::Status),
        _ => Ok(GoveeDatagram::Unknown),
    }
}

/// Converts a `0.0..=1.0` brightness level to the device's `1..=100` percentage.
///
/// A non-finite level is treated as the dimmest setting rather than panicking or wrapping.
#[must_use]
pub fn unit_to_brightness(level: f64) -> u8 {
    if !level.is_finite() {
        return MIN_BRIGHTNESS;
    }
    let scaled = level.clamp(0.0, 1.0) * f64::from(MAX_BRIGHTNESS);
    let rounded = scaled.round();
    let bounded = rounded.clamp(f64::from(MIN_BRIGHTNESS), f64::from(MAX_BRIGHTNESS));
    bounded as u8
}

/// Converts a device brightness percentage to a `0.0..=1.0` level.
#[must_use]
pub fn brightness_to_unit(value: u8) -> f64 {
    f64::from(value.clamp(MIN_BRIGHTNESS, MAX_BRIGHTNESS)) / f64::from(MAX_BRIGHTNESS)
}

/// Clamps a requested colour temperature into the range a Govee device accepts.
#[must_use]
pub fn clamp_color_temp_kelvin(kelvin: u32) -> u32 {
    kelvin.clamp(MIN_COLOR_TEMP_KELVIN, MAX_COLOR_TEMP_KELVIN)
}

/// Converts Kelvin to mireds (`1_000_000 / K`), saturating instead of dividing by zero.
#[must_use]
pub fn kelvin_to_mireds(kelvin: u32) -> u32 {
    1_000_000u32.saturating_div(kelvin.max(1))
}

/// Converts a hue in degrees and a saturation in `0.0..=1.0` to sRGB at full value.
///
/// A non-finite hue or saturation becomes black; a zero saturation becomes white, matching the
/// device's own "no chroma" representation.
#[must_use]
pub fn hs_to_rgb(hue: f64, saturation: f64) -> Rgb {
    if !hue.is_finite() || !saturation.is_finite() {
        return Rgb::BLACK;
    }
    let saturation = saturation.clamp(0.0, 1.0);
    if saturation <= 0.0 {
        return Rgb::WHITE;
    }
    let degrees = hue.rem_euclid(360.0);
    let sector = degrees / 60.0;
    let index = sector.floor().rem_euclid(6.0) as u8;
    let fraction = sector - sector.floor();
    let p = 1.0 - saturation;
    let q = 1.0 - saturation * fraction;
    let t = 1.0 - saturation * (1.0 - fraction);
    let (r, g, b) = match index {
        0 => (1.0, t, p),
        1 => (q, 1.0, p),
        2 => (p, 1.0, t),
        3 => (p, q, 1.0),
        4 => (t, p, 1.0),
        _ => (1.0, p, q),
    };
    Rgb {
        r: unit_to_u8(r),
        g: unit_to_u8(g),
        b: unit_to_u8(b),
    }
}

/// Converts an sRGB colour to a hue in `0.0..360.0` and a saturation in `0.0..=1.0`.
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
    let hue = if max == r {
        ((g - b) / delta).rem_euclid(6.0)
    } else if max == g {
        (b - r) / delta + 2.0
    } else {
        (r - g) / delta + 4.0
    };
    let degrees = (hue * 60.0).rem_euclid(360.0);
    (degrees, saturation.clamp(0.0, 1.0))
}

fn unit_to_u8(value: f64) -> u8 {
    if !value.is_finite() {
        return 0;
    }
    (value.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Turns a device id or SKU into a single safe Totem path segment.
///
/// Only ASCII alphanumerics survive, lowercased; every other character collapses into a single
/// `-`, leading and trailing dashes are dropped, and the result is capped at [`MAX_SLUG_CHARS`].
/// Path separators, dots, percent signs, colons and every non-ASCII character are therefore
/// impossible to inject.
#[must_use]
pub fn slugify_segment(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.chars().take(MAX_LABEL_CHARS) {
        if out.len() >= MAX_SLUG_CHARS {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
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

/// Which Totem schema a mounted Govee Thing publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GoveeSchema {
    /// `switch@1`.
    Switch,
    /// `brightness@1`.
    Brightness,
    /// `color@1`.
    Color,
    /// `color_temp@1`.
    ColorTemp,
}

/// One normalized Totem fact the shell should publish on a mounted Thing.
#[derive(Debug, Clone, PartialEq)]
pub enum GoveeFact {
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

/// Why a command did not reach a confirmed reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandFailure {
    /// The device did not answer within the bounded retry budget.
    Timeout,
    /// The device has no usable address on record.
    Unreachable,
    /// The mounted target cannot do what was asked.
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
            Self::Unsupported => "the target does not support this command",
        }
    }
}

/// The Request a datagram was sent for, so the shell can correlate the reply.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandTicket {
    /// Totem path the Request targeted.
    pub path: String,
    /// What the Request asked for.
    pub intent: CommandIntent,
}

/// Everything the shell must do, in order, to realise one reducer step.
#[derive(Debug, Clone, PartialEq)]
pub enum GoveeEffect {
    /// Mount a Thing at `path`, publishing and accepting `schemas`.
    MountThing {
        /// Totem path to mount.
        path: String,
        /// Schemas the Thing emits and accepts, in order.
        schemas: Vec<GoveeSchema>,
    },
    /// Publish one normalized fact on the Thing mounted at `path`.
    EmitFact {
        /// Totem path of the Thing that should publish the fact.
        path: String,
        /// Fact payload.
        fact: GoveeFact,
    },
    /// Send one datagram to `endpoint`.
    SendDatagram {
        /// Destination; already checked as local or multicast by the reducer.
        endpoint: GoveeEndpoint,
        /// Fully encoded datagram.
        bytes: Vec<u8>,
        /// The Request this datagram serves, when it serves one.
        command: Option<CommandTicket>,
        /// `true` when the datagram asks the device for its state (`devStatus`). The reply names
        /// no query, so the shell needs to know when such a question went out.
        status_query: bool,
    },
    /// The Request succeeded; the shell confirms with this fact.
    Confirmed {
        /// Confirmed fact payload.
        fact: GoveeFact,
    },
    /// The Request failed; the shell answers with this error and performs nothing else.
    Rejected {
        /// Machine-readable error code.
        code: String,
        /// Human-readable error message.
        message: String,
    },
}

/// Everything that can move the projection forward.
#[derive(Debug, Clone, PartialEq)]
pub enum GoveeInput {
    /// Send a scan probe to the given destinations.
    Discover {
        /// Destinations to probe.
        endpoints: Vec<GoveeEndpoint>,
    },
    /// A `scan` reply naming a device and the address it answered from.
    ScanReply {
        /// Address the reply came from.
        endpoint: GoveeEndpoint,
        /// Decoded reply payload.
        reply: GoveeScanReply,
    },
    /// A `devStatus` reply for a device this adapter polls.
    StatusReply {
        /// Address the reply came from.
        endpoint: GoveeEndpoint,
        /// Reported state.
        status: GoveeStatus,
    },
    /// A `devStatus` reply that may answer a query sent before the latest command, which the
    /// device already confirmed as `confirmed`.
    ///
    /// Replies name no query, so the shell cannot say which question this one answers. A reply
    /// that contradicts the confirmed state is taken to describe the device before the command
    /// and is dropped rather than published over the confirmation.
    FencedStatusReply {
        /// Address the reply came from.
        endpoint: GoveeEndpoint,
        /// Reported state.
        status: GoveeStatus,
        /// What the latest command asked for and the device confirmed.
        confirmed: CommandIntent,
    },
    /// The reply to a command this adapter sent.
    CommandReply {
        /// Path the Request targeted.
        path: String,
        /// What the Request asked for.
        intent: CommandIntent,
        /// Reported state.
        status: GoveeStatus,
    },
    /// A command this adapter sent never produced a reply.
    CommandFailed {
        /// Path the Request targeted.
        path: String,
        /// What the Request asked for.
        intent: CommandIntent,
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
        /// Requested saturation in `0.0..=1.0`.
        saturation: f64,
    },
    /// A `color_temp@1` Request.
    ColorTempRequest {
        /// Target path.
        path: String,
        /// Requested colour temperature in Kelvin.
        kelvin: u32,
    },
    /// Time to refresh every known device.
    PollTick,
    /// A mount failed; stop believing this path is mounted.
    Forget {
        /// Path whose mount failed.
        path: String,
    },
}

/// One tracked device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoveeDevice {
    /// Device identifier exactly as the scan reply carried it.
    pub id: String,
    /// Command endpoint, `host:command_port`.
    pub endpoint: GoveeEndpoint,
    /// Product SKU.
    pub sku: String,
    /// Bluetooth firmware version, when reported.
    pub ble_version_hard: String,
    /// Wi-Fi firmware version, when reported.
    pub wifi_version_soft: String,
    /// Path allocated to this device.
    pub path: Option<String>,
    /// Whether the shell confirmed a mount for `path`.
    pub mounted: bool,
    /// Last state reported.
    pub status: Option<GoveeStatus>,
    /// Last state already turned into facts.
    pub emitted: Option<GoveeStatus>,
}

/// The whole projection: devices, the paths they own, and the command port in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoveeState {
    prefix: String,
    command_port: u16,
    devices: BTreeMap<String, GoveeDevice>,
    host_index: BTreeMap<String, String>,
    path_index: BTreeMap<String, String>,
    allocated_paths: BTreeSet<String>,
}

impl GoveeState {
    /// Builds an empty projection owning `prefix` and commanding devices on `command_port`.
    #[must_use]
    pub fn new(prefix: impl Into<String>, command_port: u16) -> Self {
        let prefix = prefix.into();
        let prefix = prefix.trim_end_matches('/').to_string();
        Self {
            prefix,
            command_port,
            devices: BTreeMap::new(),
            host_index: BTreeMap::new(),
            path_index: BTreeMap::new(),
            allocated_paths: BTreeSet::new(),
        }
    }

    /// Returns the owned prefix every path is built under.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the UDP port commands are sent to.
    #[must_use]
    pub fn command_port(&self) -> u16 {
        self.command_port
    }

    /// Returns every tracked device, ordered by device id.
    #[must_use]
    pub fn devices(&self) -> &BTreeMap<String, GoveeDevice> {
        &self.devices
    }

    /// Returns one tracked device.
    #[must_use]
    pub fn device(&self, id: &str) -> Option<&GoveeDevice> {
        self.devices.get(id)
    }

    /// Returns the path allocated to one device.
    #[must_use]
    pub fn path_for(&self, id: &str) -> Option<&str> {
        self.devices
            .get(id)
            .and_then(|device| device.path.as_deref())
    }

    /// Returns every device path, ordered.
    #[must_use]
    pub fn path_index(&self) -> &BTreeMap<String, String> {
        &self.path_index
    }

    /// Returns every path ever allocated, ordered.
    #[must_use]
    pub fn allocated_paths(&self) -> &BTreeSet<String> {
        &self.allocated_paths
    }

    /// Resolves a Totem path to the device it addresses.
    #[must_use]
    pub fn device_for_path(&self, path: &str) -> Option<&GoveeDevice> {
        self.path_index
            .get(path)
            .and_then(|id| self.devices.get(id))
    }
}

/// Stateful wrapper around [`reduce`] for callers that own one projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoveeCodec {
    state: GoveeState,
}

impl GoveeCodec {
    /// Builds a codec over a fresh projection.
    #[must_use]
    pub fn new(prefix: impl Into<String>, command_port: u16) -> Self {
        Self {
            state: GoveeState::new(prefix, command_port),
        }
    }

    /// Returns the current projection.
    #[must_use]
    pub fn state(&self) -> &GoveeState {
        &self.state
    }

    /// Applies one input and returns the effects it produced.
    pub fn reduce(&mut self, input: GoveeInput) -> Vec<GoveeEffect> {
        let (next, effects) = reduce(&self.state, input);
        self.state = next;
        effects
    }
}

/// The pure step: `state` and `input` in, the next state and its effects out.
pub fn reduce(state: &GoveeState, input: GoveeInput) -> (GoveeState, Vec<GoveeEffect>) {
    let mut next = state.clone();
    let effects = apply(&mut next, input);
    (next, effects)
}

fn apply(state: &mut GoveeState, input: GoveeInput) -> Vec<GoveeEffect> {
    match input {
        GoveeInput::Discover { endpoints } => discover(state, endpoints),
        GoveeInput::ScanReply { endpoint, reply } => scan_reply(state, endpoint, reply),
        GoveeInput::StatusReply { endpoint, status } => status_reply(state, &endpoint, status),
        GoveeInput::FencedStatusReply {
            endpoint,
            status,
            confirmed,
        } => fenced_status_reply(state, &endpoint, status, &confirmed),
        GoveeInput::CommandReply {
            path,
            intent,
            status,
        } => command_reply(state, &path, &intent, status),
        GoveeInput::CommandFailed {
            path,
            intent,
            reason,
        } => command_failed(&path, &intent, reason),
        GoveeInput::TurnRequest { path, on } => plan_command(
            state,
            &path,
            CommandIntent::Switch { on },
            GoveeCommand::Turn { on },
        ),
        GoveeInput::BrightnessRequest { path, level } => plan_command(
            state,
            &path,
            CommandIntent::Brightness { level },
            GoveeCommand::Brightness {
                value: unit_to_brightness(level),
            },
        ),
        GoveeInput::ColorRequest {
            path,
            hue,
            saturation,
        } => plan_command(
            state,
            &path,
            CommandIntent::Color { hue, saturation },
            GoveeCommand::ColorWc {
                color: hs_to_rgb(hue, saturation),
                color_tem_kelvin: 0,
            },
        ),
        GoveeInput::ColorTempRequest { path, kelvin } => plan_command(
            state,
            &path,
            CommandIntent::ColorTemp { kelvin },
            GoveeCommand::ColorWc {
                color: Rgb::BLACK,
                color_tem_kelvin: clamp_color_temp_kelvin(kelvin),
            },
        ),
        GoveeInput::PollTick => poll_tick(state),
        GoveeInput::Forget { path } => forget(state, &path),
    }
}

fn not_found(path: &str) -> Vec<GoveeEffect> {
    vec![GoveeEffect::Rejected {
        code: CODE_NOT_FOUND.to_string(),
        message: format!("no Govee device is mounted at '{path}'"),
    }]
}

fn unreachable_target(path: &str) -> Vec<GoveeEffect> {
    vec![GoveeEffect::Rejected {
        code: CODE_UNREACHABLE.to_string(),
        message: format!("the Govee device at '{path}' has no usable address"),
    }]
}

fn encode_failed(path: &str) -> Vec<GoveeEffect> {
    vec![GoveeEffect::Rejected {
        code: CODE_ENCODE.to_string(),
        message: format!("the Govee command for '{path}' could not be encoded"),
    }]
}

fn device_schemas() -> Vec<GoveeSchema> {
    vec![
        GoveeSchema::Switch,
        GoveeSchema::Brightness,
        GoveeSchema::Color,
        GoveeSchema::ColorTemp,
    ]
}

fn unique_path(state: &GoveeState, base: &str) -> Option<String> {
    let candidate = format!("{}/{}", state.prefix, base);
    if !state.allocated_paths.contains(&candidate) {
        return Some(candidate);
    }
    for suffix in 2u32..=MAX_PATH_SUFFIX {
        let candidate = format!("{}/{}-{}", state.prefix, base, suffix);
        if !state.allocated_paths.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn path_base(sku: &str, id: &str) -> String {
    let sku_slug = if sku.trim().is_empty() {
        FALLBACK_SKU.to_string()
    } else {
        slugify_segment(sku)
    };
    format!("{}-{}", sku_slug, slugify_segment(id))
}

fn datagram(endpoint: GoveeEndpoint, command: &GoveeCommand) -> Vec<GoveeEffect> {
    match encode_command(command) {
        Ok(bytes) => vec![GoveeEffect::SendDatagram {
            endpoint,
            bytes,
            command: None,
            status_query: matches!(command, GoveeCommand::DevStatus),
        }],
        Err(_) => Vec::new(),
    }
}

fn send_dev_status(endpoint: &GoveeEndpoint) -> Vec<GoveeEffect> {
    datagram(endpoint.clone(), &GoveeCommand::DevStatus)
}

fn discover(_state: &GoveeState, endpoints: Vec<GoveeEndpoint>) -> Vec<GoveeEffect> {
    let mut effects = Vec::new();
    for endpoint in endpoints {
        if effects.len() >= MAX_DISCOVERY_PROBES {
            break;
        }
        if !endpoint.is_permitted_target() {
            continue;
        }
        effects.extend(datagram(endpoint, &GoveeCommand::Scan));
    }
    effects
}

fn scan_reply(
    state: &mut GoveeState,
    endpoint: GoveeEndpoint,
    reply: GoveeScanReply,
) -> Vec<GoveeEffect> {
    if !endpoint.is_local() {
        return Vec::new();
    }
    let id = reply.device.clone();
    if id.trim().is_empty() {
        return Vec::new();
    }
    let is_new = !state.devices.contains_key(&id);
    if is_new && state.devices.len() >= MAX_DEVICES {
        return Vec::new();
    }
    let host = endpoint.host;
    let command_endpoint = GoveeEndpoint::new(host.clone(), state.command_port);
    if let Some(previous) = state
        .devices
        .get(&id)
        .map(|device| device.endpoint.host.clone())
    {
        if previous != host {
            state.host_index.remove(&previous);
        }
    }
    state.host_index.insert(host, id.clone());

    if is_new {
        let base = path_base(&reply.sku, &id);
        let path = unique_path(state, &base);
        if let Some(ref allocated) = path {
            state.allocated_paths.insert(allocated.clone());
            state.path_index.insert(allocated.clone(), id.clone());
        }
        state.devices.insert(
            id,
            GoveeDevice {
                id: reply.device,
                endpoint: command_endpoint.clone(),
                sku: reply.sku,
                ble_version_hard: reply.ble_version_hard,
                wifi_version_soft: reply.wifi_version_soft,
                path,
                mounted: false,
                status: None,
                emitted: None,
            },
        );
    } else if let Some(device) = state.devices.get_mut(&id) {
        device.endpoint = command_endpoint.clone();
        if !reply.sku.trim().is_empty() {
            device.sku = reply.sku;
        }
        if !reply.ble_version_hard.trim().is_empty() {
            device.ble_version_hard = reply.ble_version_hard;
        }
        if !reply.wifi_version_soft.trim().is_empty() {
            device.wifi_version_soft = reply.wifi_version_soft;
        }
    }

    send_dev_status(&command_endpoint)
}

fn status_reply(
    state: &mut GoveeState,
    endpoint: &GoveeEndpoint,
    status: GoveeStatus,
) -> Vec<GoveeEffect> {
    if !endpoint.is_local() {
        return Vec::new();
    }
    let Some(id) = state.host_index.get(&endpoint.host).cloned() else {
        return Vec::new();
    };
    update_status(state, &id, status)
}

fn update_status(state: &mut GoveeState, id: &str, status: GoveeStatus) -> Vec<GoveeEffect> {
    let Some(device) = state.devices.get_mut(id) else {
        return Vec::new();
    };
    device.status = Some(status.clone());
    let Some(path) = device.path.clone() else {
        return Vec::new();
    };
    let mut effects = Vec::new();
    if !device.mounted {
        device.mounted = true;
        device.emitted = None;
        effects.push(GoveeEffect::MountThing {
            path: path.clone(),
            schemas: device_schemas(),
        });
    }
    if device.emitted.as_ref() == Some(&status) {
        return effects;
    }
    device.emitted = Some(status.clone());
    for fact in facts(&status) {
        effects.push(GoveeEffect::EmitFact {
            path: path.clone(),
            fact,
        });
    }
    effects
}

fn fenced_status_reply(
    state: &mut GoveeState,
    endpoint: &GoveeEndpoint,
    status: GoveeStatus,
    confirmed: &CommandIntent,
) -> Vec<GoveeEffect> {
    // The device already reported the confirmed state after the command. A reply saying
    // otherwise can only be trusted once no query from before the command can still be
    // answered, which is the shell's call; until then it is the older reply arriving late.
    if !intent_satisfied(&status, confirmed) {
        return Vec::new();
    }
    status_reply(state, endpoint, status)
}

fn command_reply(
    state: &mut GoveeState,
    path: &str,
    intent: &CommandIntent,
    status: GoveeStatus,
) -> Vec<GoveeEffect> {
    let Some(id) = state.path_index.get(path).cloned() else {
        return not_found(path);
    };
    let mut effects = update_status(state, &id, status.clone());
    // Govee sends no command acknowledgement: a status reply only confirms a Request when it
    // actually reports the requested state. A reply that predates the command is ignored, and
    // the shell keeps waiting for (or re-asking for) a later one.
    if intent_satisfied(&status, intent) {
        if let Some(fact) = confirmed_fact(&status, intent) {
            effects.push(GoveeEffect::Confirmed { fact });
        }
    }
    effects
}

/// Returns `true` when `status` reports the state `intent` asked for.
///
/// This is the Govee acknowledgement rule: commands are unacknowledged, so a status reply only
/// confirms a Request when it reflects the change. Colour is compared with a small tolerance
/// because a device quantizes RGB, and colour temperature accepts any positive Kelvin because a
/// device clamps a request to the range its hardware supports.
#[must_use]
pub fn intent_satisfied(status: &GoveeStatus, intent: &CommandIntent) -> bool {
    match intent {
        CommandIntent::Switch { on } => status.on_off == *on,
        CommandIntent::Brightness { level } => status.brightness == unit_to_brightness(*level),
        CommandIntent::Color { hue, saturation } => {
            let (reported_hue, reported_saturation) = rgb_to_hs(status.color);
            if saturation.clamp(0.0, 1.0) <= 0.02 {
                return reported_saturation <= 0.05;
            }
            let hue_distance = (reported_hue - hue.rem_euclid(360.0))
                .abs()
                .rem_euclid(360.0);
            let hue_distance = hue_distance.min(360.0 - hue_distance);
            hue_distance <= 5.0 && (reported_saturation - saturation.clamp(0.0, 1.0)).abs() <= 0.05
        }
        CommandIntent::ColorTemp { .. } => status.color_temp_kelvin > 0,
    }
}

fn command_failed(path: &str, _intent: &CommandIntent, reason: CommandFailure) -> Vec<GoveeEffect> {
    vec![GoveeEffect::Rejected {
        code: reason.code().to_string(),
        message: format!("Govee command for '{path}' failed: {}", reason.message()),
    }]
}

fn plan_command(
    state: &GoveeState,
    path: &str,
    intent: CommandIntent,
    command: GoveeCommand,
) -> Vec<GoveeEffect> {
    let Some(device) = state.device_for_path(path) else {
        return not_found(path);
    };
    if !device.endpoint.is_local() {
        return unreachable_target(path);
    }
    let endpoint = device.endpoint.clone();
    let Ok(command_bytes) = encode_command(&command) else {
        return encode_failed(path);
    };
    let Ok(status_bytes) = encode_command(&GoveeCommand::DevStatus) else {
        return encode_failed(path);
    };
    vec![
        GoveeEffect::SendDatagram {
            endpoint: endpoint.clone(),
            bytes: command_bytes,
            command: None,
            status_query: false,
        },
        GoveeEffect::SendDatagram {
            endpoint,
            bytes: status_bytes,
            command: Some(CommandTicket {
                path: path.to_string(),
                intent,
            }),
            status_query: true,
        },
    ]
}

fn poll_tick(state: &GoveeState) -> Vec<GoveeEffect> {
    let Ok(bytes) = encode_command(&GoveeCommand::DevStatus) else {
        return Vec::new();
    };
    let mut effects = Vec::new();
    for device in state.devices.values() {
        if effects.len() >= MAX_POLL_PROBES {
            break;
        }
        if !device.endpoint.is_local() {
            continue;
        }
        effects.push(GoveeEffect::SendDatagram {
            endpoint: device.endpoint.clone(),
            bytes: bytes.clone(),
            command: None,
            status_query: true,
        });
    }
    effects
}

fn forget(state: &mut GoveeState, path: &str) -> Vec<GoveeEffect> {
    let Some(id) = state.path_index.get(path).cloned() else {
        return Vec::new();
    };
    if let Some(device) = state.devices.get_mut(&id) {
        device.mounted = false;
        device.emitted = None;
    }
    Vec::new()
}

/// Returns every fact a reported status implies.
///
/// A device in colour mode reports `colorTemInKelvin` as `0`; in that case no colour-temperature
/// fact is produced, because Kelvin `0` is not a temperature. Switch, brightness and colour are
/// always produced.
#[must_use]
pub fn facts(status: &GoveeStatus) -> Vec<GoveeFact> {
    let (hue, saturation) = rgb_to_hs(status.color);
    let mut facts = vec![
        GoveeFact::Switch(SwitchState { on: status.on_off }),
        GoveeFact::Brightness(BrightnessState {
            level: brightness_to_unit(status.brightness),
        }),
        GoveeFact::Color(ColorState { hue, saturation }),
    ];
    if status.color_temp_kelvin > 0 {
        facts.push(GoveeFact::ColorTemp(color_temp_fact(
            status.color_temp_kelvin,
        )));
    }
    facts
}

fn color_temp_fact(kelvin: u32) -> ColorTempState {
    let kelvin = kelvin.clamp(MIN_SCHEMA_COLOR_TEMP_KELVIN, MAX_SCHEMA_COLOR_TEMP_KELVIN);
    ColorTempState {
        kelvin,
        mireds: Some(kelvin_to_mireds(kelvin)),
    }
}

fn confirmed_fact(status: &GoveeStatus, intent: &CommandIntent) -> Option<GoveeFact> {
    match intent {
        CommandIntent::Switch { .. } => Some(GoveeFact::Switch(SwitchState { on: status.on_off })),
        CommandIntent::Brightness { .. } => Some(GoveeFact::Brightness(BrightnessState {
            level: brightness_to_unit(status.brightness),
        })),
        CommandIntent::Color { .. } => {
            let (hue, saturation) = rgb_to_hs(status.color);
            Some(GoveeFact::Color(ColorState { hue, saturation }))
        }
        CommandIntent::ColorTemp { .. } => {
            if status.color_temp_kelvin >= MIN_SCHEMA_COLOR_TEMP_KELVIN {
                Some(GoveeFact::ColorTemp(color_temp_fact(
                    status.color_temp_kelvin,
                )))
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "AA:BB:CC:DD:EE:FF";

    fn scan_document() -> Value {
        json!({
            "msg": {
                "cmd": "scan",
                "data": {
                    "ip": "192.168.1.44",
                    "device": DEVICE,
                    "sku": "H6159",
                    "bleVersionHard": "3.01.01",
                    "bleVersionSoft": "1.02.01",
                    "wifiVersionHard": "1.00.10",
                    "wifiVersionSoft": "1.00.00"
                }
            }
        })
    }

    fn status_document() -> Value {
        json!({
            "msg": {
                "cmd": "devStatus",
                "data": {
                    "onOff": 1,
                    "brightness": 50,
                    "color": { "r": 255, "g": 0, "b": 0 },
                    "colorTemInKelvin": 0
                }
            }
        })
    }

    fn status_of(value: Value) -> GoveeStatus {
        match decode_datagram(value.to_string().as_bytes()) {
            Ok(GoveeDatagram::Status(status)) => status,
            other => panic!("expected a status, got {other:?}"),
        }
    }

    fn state_with_device() -> GoveeState {
        let mut codec = GoveeCodec::new("/govee", 4003);
        codec.reduce(GoveeInput::ScanReply {
            endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
            reply: GoveeScanReply {
                ip: "192.168.1.44".to_string(),
                device: DEVICE.to_string(),
                sku: "H6159".to_string(),
                ble_version_hard: "3.01.01".to_string(),
                wifi_version_soft: "1.00.00".to_string(),
            },
        });
        codec.reduce(GoveeInput::StatusReply {
            endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
            status: status_of(status_document()),
        });
        codec.state().clone()
    }

    #[test]
    fn a_scan_command_encodes_the_documented_envelope() {
        let bytes = encode_command(&GoveeCommand::Scan).expect("encodes");
        let text = String::from_utf8(bytes).expect("utf8");
        assert!(text.contains("\"cmd\":\"scan\""));
        assert!(text.contains("\"account_topic\":\"reserve\""));
    }

    #[test]
    fn a_real_scan_reply_decodes() {
        let decoded = decode_datagram(scan_document().to_string().as_bytes()).expect("decodes");
        let GoveeDatagram::Scan(reply) = decoded else {
            panic!("expected a scan reply");
        };
        assert_eq!(reply.ip, "192.168.1.44");
        assert_eq!(reply.device, DEVICE);
        assert_eq!(reply.sku, "H6159");
        assert_eq!(reply.ble_version_hard, "3.01.01");
        assert_eq!(reply.wifi_version_soft, "1.00.00");
    }

    #[test]
    fn a_real_status_reply_decodes_and_clamps() {
        let status = status_of(status_document());
        assert!(status.on_off);
        assert_eq!(status.brightness, 50);
        assert_eq!(status.color, Rgb::new(255, 0, 0));
        assert_eq!(status.color_temp_kelvin, 0);

        let mut document = status_document();
        if let Some(data) = document
            .get_mut("msg")
            .and_then(|msg| msg.get_mut("data"))
            .and_then(Value::as_object_mut)
        {
            data.insert("brightness".to_string(), json!(0));
            data.insert("colorTemInKelvin".to_string(), json!(-5));
        }
        let clamped = status_of(document);
        assert_eq!(clamped.brightness, MIN_BRIGHTNESS);
        assert_eq!(clamped.color_temp_kelvin, 0);
    }

    #[test]
    fn unknown_commands_are_ignored_not_errors() {
        let document = json!({ "msg": { "cmd": "mystery", "data": {} } });
        assert_eq!(
            decode_datagram(document.to_string().as_bytes()).expect("decodes"),
            GoveeDatagram::Unknown
        );
    }

    #[test]
    fn malformed_datagrams_are_errors_and_never_panic() {
        assert_eq!(decode_datagram(&[]), Err(CodecError::EmptyDatagram));
        assert_eq!(decode_datagram(b"not json"), Err(CodecError::NotJson));
        assert_eq!(
            decode_datagram(br#"{"nope":true}"#),
            Err(CodecError::MissingMessage)
        );
        assert_eq!(
            decode_datagram(br#"{"msg":{}}"#),
            Err(CodecError::MissingCommand)
        );
        assert_eq!(
            decode_datagram(br#"{"msg":{"cmd":"scan","data":{}}}"#),
            Err(CodecError::MalformedData)
        );
        assert_eq!(
            decode_datagram(br#"{"msg":{"cmd":"scan","data":{"device":"A","ip":"203.0.113.9"}}}"#),
            Err(CodecError::NonLocalAddress)
        );
        let oversized = vec![b'x'; MAX_DATAGRAM_BYTES + 1];
        assert!(matches!(
            decode_datagram(&oversized),
            Err(CodecError::DatagramTooLarge { .. })
        ));
    }

    #[test]
    fn commands_encode_to_the_documented_wire_shape() {
        let turn = encode_command(&GoveeCommand::Turn { on: true }).expect("encodes");
        let text = String::from_utf8(turn).expect("utf8");
        assert!(text.contains("\"cmd\":\"turn\""));
        assert!(text.contains("\"value\":1"));

        let brightness = encode_command(&GoveeCommand::Brightness { value: 50 }).expect("encodes");
        let text = String::from_utf8(brightness).expect("utf8");
        assert!(text.contains("\"cmd\":\"brightness\""));
        assert!(text.contains("\"value\":50"));

        let color = encode_command(&GoveeCommand::ColorWc {
            color: Rgb::new(255, 0, 0),
            color_tem_kelvin: 0,
        })
        .expect("encodes");
        let text = String::from_utf8(color).expect("utf8");
        assert!(text.contains("\"cmd\":\"colorwc\""));
        assert!(text.contains("\"r\":255"));
        assert!(text.contains("\"colorTemInKelvin\":0"));
    }

    #[test]
    fn brightness_conversions_clamp_and_round() {
        assert_eq!(unit_to_brightness(0.0), 1);
        assert_eq!(unit_to_brightness(1.0), 100);
        assert_eq!(unit_to_brightness(0.5), 50);
        assert_eq!(unit_to_brightness(f64::NAN), 1);
        assert!((brightness_to_unit(50) - 0.5).abs() <= f64::EPSILON);
    }

    #[test]
    fn colour_conversions_are_inverse_on_primary_hues() {
        for (hue, expected) in [
            (0.0, Rgb::new(255, 0, 0)),
            (120.0, Rgb::new(0, 255, 0)),
            (240.0, Rgb::new(0, 0, 255)),
        ] {
            let rgb = hs_to_rgb(hue, 1.0);
            assert_eq!(rgb, expected, "hue {hue}");
            let (back, saturation) = rgb_to_hs(rgb);
            assert!((back - hue).abs() <= 0.01, "hue round trip {back}");
            assert!((saturation - 1.0).abs() <= 0.01);
        }
        assert_eq!(hs_to_rgb(0.0, 0.0), Rgb::WHITE);
        assert_eq!(hs_to_rgb(f64::NAN, 1.0), Rgb::BLACK);
        assert_eq!(rgb_to_hs(Rgb::new(128, 128, 128)), (0.0, 0.0));
    }

    #[test]
    fn colour_temperature_is_clamped_to_the_device_range() {
        assert_eq!(clamp_color_temp_kelvin(10), MIN_COLOR_TEMP_KELVIN);
        assert_eq!(clamp_color_temp_kelvin(50_000), MAX_COLOR_TEMP_KELVIN);
        assert_eq!(kelvin_to_mireds(0), 1_000_000);
        assert_eq!(kelvin_to_mireds(5_000), 200);
    }

    #[test]
    fn slugs_keep_only_safe_characters() {
        assert_eq!(slugify_segment("Kitchen Lamp"), "kitchen-lamp");
        assert_eq!(slugify_segment("AA:BB:CC:DD:EE:FF"), "aa-bb-cc-dd-ee-ff");
        assert_eq!(slugify_segment("../../etc/passwd"), "etc-passwd");
        assert_eq!(slugify_segment(""), FALLBACK_SLUG);
        assert!(slugify_segment(&"x".repeat(200)).len() <= MAX_SLUG_CHARS);
    }

    #[test]
    fn discovery_emits_one_scan_per_permitted_target() {
        let state = GoveeState::new("/govee", 4003);
        let effects = reduce(
            &state,
            GoveeInput::Discover {
                endpoints: vec![
                    GoveeEndpoint::new("239.255.255.250", 4001),
                    GoveeEndpoint::new("192.168.1.44", 4001),
                    GoveeEndpoint::new("203.0.113.9", 4001),
                ],
            },
        )
        .1;
        assert_eq!(effects.len(), 2);
        assert!(effects
            .iter()
            .all(|effect| matches!(effect, GoveeEffect::SendDatagram { command: None, .. })));
    }

    #[test]
    fn a_scan_reply_records_the_device_and_queries_its_status() {
        let state = GoveeState::new("/govee", 4003);
        let (next, effects) = reduce(
            &state,
            GoveeInput::ScanReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                reply: GoveeScanReply {
                    ip: "192.168.1.44".to_string(),
                    device: DEVICE.to_string(),
                    sku: "H6159".to_string(),
                    ble_version_hard: String::new(),
                    wifi_version_soft: String::new(),
                },
            },
        );
        assert_eq!(next.devices().len(), 1);
        let device = next.device(DEVICE).expect("device recorded");
        assert_eq!(device.endpoint, GoveeEndpoint::new("192.168.1.44", 4003));
        assert_eq!(
            next.path_for(DEVICE),
            Some("/govee/h6159-aa-bb-cc-dd-ee-ff")
        );
        assert!(matches!(
            effects.as_slice(),
            [GoveeEffect::SendDatagram { .. }]
        ));
    }

    #[test]
    fn a_scan_reply_from_a_public_address_is_ignored() {
        let state = GoveeState::new("/govee", 4003);
        let (next, effects) = reduce(
            &state,
            GoveeInput::ScanReply {
                endpoint: GoveeEndpoint::new("203.0.113.7", 4002),
                reply: GoveeScanReply {
                    device: DEVICE.to_string(),
                    ..GoveeScanReply::default()
                },
            },
        );
        assert!(next.devices().is_empty());
        assert!(effects.is_empty());
    }

    #[test]
    fn a_status_reply_mounts_the_thing_then_publishes_facts() {
        let state = GoveeState::new("/govee", 4003);
        let (state, _) = reduce(
            &state,
            GoveeInput::ScanReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                reply: GoveeScanReply {
                    device: DEVICE.to_string(),
                    sku: "H6159".to_string(),
                    ..GoveeScanReply::default()
                },
            },
        );
        let (state, effects) = reduce(
            &state,
            GoveeInput::StatusReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                status: status_of(status_document()),
            },
        );
        assert!(matches!(
            effects.first(),
            Some(GoveeEffect::MountThing { .. })
        ));
        let facts = effects
            .iter()
            .filter(|effect| matches!(effect, GoveeEffect::EmitFact { .. }))
            .count();
        assert_eq!(facts, 3, "switch, brightness and colour; kelvin is 0");

        let (_, again) = reduce(
            &state,
            GoveeInput::StatusReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                status: status_of(status_document()),
            },
        );
        assert!(again.is_empty(), "an unchanged status emits nothing");
    }

    #[test]
    fn a_turn_request_plans_the_command_then_the_status_query() {
        let state = state_with_device();
        let path = "/govee/h6159-aa-bb-cc-dd-ee-ff";
        let effects = reduce(
            &state,
            GoveeInput::TurnRequest {
                path: path.to_string(),
                on: false,
            },
        )
        .1;
        assert_eq!(effects.len(), 2);
        match effects.as_slice() {
            [GoveeEffect::SendDatagram {
                bytes: command_bytes,
                command: None,
                ..
            }, GoveeEffect::SendDatagram {
                bytes: status_bytes,
                command: Some(ticket),
                ..
            }] => {
                assert!(String::from_utf8_lossy(command_bytes).contains("\"value\":0"));
                assert!(String::from_utf8_lossy(status_bytes).contains("devStatus"));
                assert_eq!(ticket.path, path);
                assert_eq!(ticket.intent, CommandIntent::Switch { on: false });
            }
            other => panic!("unexpected effects: {other:?}"),
        }
    }

    #[test]
    fn a_command_reply_confirms_with_what_the_device_reported() {
        let state = state_with_device();
        let path = "/govee/h6159-aa-bb-cc-dd-ee-ff";
        let mut off = status_of(status_document());
        off.on_off = false;
        let (_, effects) = reduce(
            &state,
            GoveeInput::CommandReply {
                path: path.to_string(),
                intent: CommandIntent::Switch { on: false },
                status: off,
            },
        );
        assert!(matches!(
            effects.last(),
            Some(GoveeEffect::Confirmed {
                fact: GoveeFact::Switch(SwitchState { on: false })
            })
        ));
    }

    #[test]
    fn a_missing_target_or_failure_is_rejected_with_a_code() {
        let state = GoveeState::new("/govee", 4003);
        let effects = reduce(
            &state,
            GoveeInput::TurnRequest {
                path: "/govee/nope".to_string(),
                on: true,
            },
        )
        .1;
        assert!(matches!(
            effects.as_slice(),
            [GoveeEffect::Rejected { code, .. }] if code == CODE_NOT_FOUND
        ));

        let effects = reduce(
            &state,
            GoveeInput::CommandFailed {
                path: "/govee/nope".to_string(),
                intent: CommandIntent::Switch { on: true },
                reason: CommandFailure::Timeout,
            },
        )
        .1;
        assert!(matches!(
            effects.as_slice(),
            [GoveeEffect::Rejected { code, .. }] if code == CODE_TIMEOUT
        ));
    }

    #[test]
    fn forgetting_a_path_lets_the_next_status_remount_it() {
        let state = state_with_device();
        let (state, effects) = reduce(
            &state,
            GoveeInput::Forget {
                path: "/govee/h6159-aa-bb-cc-dd-ee-ff".to_string(),
            },
        );
        assert!(effects.is_empty());
        let (_, effects) = reduce(
            &state,
            GoveeInput::StatusReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                status: status_of(status_document()),
            },
        );
        assert!(matches!(
            effects.first(),
            Some(GoveeEffect::MountThing { .. })
        ));
    }

    #[test]
    fn a_stale_status_reply_does_not_confirm_a_command() {
        let state = state_with_device();
        let path = "/govee/h6159-aa-bb-cc-dd-ee-ff";
        // The device still reports brightness 50; a Request asked for 100%.
        let (_, effects) = reduce(
            &state,
            GoveeInput::CommandReply {
                path: path.to_string(),
                intent: CommandIntent::Brightness { level: 1.0 },
                status: status_of(status_document()),
            },
        );
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, GoveeEffect::Confirmed { .. })),
            "a reply that predates the command must not confirm it"
        );
    }

    #[test]
    fn intent_satisfaction_reflects_the_requested_state() {
        let status = status_of(status_document());
        assert!(intent_satisfied(
            &status,
            &CommandIntent::Switch { on: true }
        ));
        assert!(!intent_satisfied(
            &status,
            &CommandIntent::Switch { on: false }
        ));
        assert!(intent_satisfied(
            &status,
            &CommandIntent::Brightness { level: 0.5 }
        ));
        assert!(!intent_satisfied(
            &status,
            &CommandIntent::Brightness { level: 1.0 }
        ));
        assert!(intent_satisfied(
            &status,
            &CommandIntent::Color {
                hue: 0.0,
                saturation: 1.0
            }
        ));
        assert!(!intent_satisfied(
            &status,
            &CommandIntent::Color {
                hue: 120.0,
                saturation: 1.0
            }
        ));
    }

    #[test]
    fn polling_queries_every_recorded_device() {
        let state = state_with_device();
        let effects = reduce(&state, GoveeInput::PollTick).1;
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            effects[0],
            GoveeEffect::SendDatagram {
                command: None,
                status_query: true,
                ..
            }
        ));
    }

    #[test]
    fn only_state_questions_are_marked_as_status_queries() {
        let effects = discover(
            &GoveeState::new("/govee", 4003),
            vec![GoveeEndpoint::new("239.255.255.250", 4001)],
        );
        assert!(matches!(
            effects.as_slice(),
            [GoveeEffect::SendDatagram {
                status_query: false,
                ..
            }]
        ));
        let effects = reduce(
            &state_with_device(),
            GoveeInput::TurnRequest {
                path: "/govee/h6159-aa-bb-cc-dd-ee-ff".to_string(),
                on: false,
            },
        )
        .1;
        assert!(matches!(
            effects.as_slice(),
            [
                GoveeEffect::SendDatagram {
                    status_query: false,
                    ..
                },
                GoveeEffect::SendDatagram {
                    status_query: true,
                    ..
                }
            ]
        ));
    }

    /// A device confirmed `off`; a late reply still saying `on` answers a query from before the
    /// command and must not be published over the confirmation.
    #[test]
    fn a_fenced_reply_contradicting_the_confirmed_state_is_dropped() {
        let path = "/govee/h6159-aa-bb-cc-dd-ee-ff";
        let mut off = status_of(status_document());
        off.on_off = false;
        let (state, _) = reduce(
            &state_with_device(),
            GoveeInput::CommandReply {
                path: path.to_string(),
                intent: CommandIntent::Switch { on: false },
                status: off.clone(),
            },
        );

        let (after, effects) = reduce(
            &state,
            GoveeInput::FencedStatusReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                status: status_of(status_document()),
                confirmed: CommandIntent::Switch { on: false },
            },
        );
        assert!(
            effects.is_empty(),
            "the late reply was published: {effects:?}"
        );
        assert_eq!(after, state, "the late reply changed the projection");

        // The same late reply, unfenced, is what used to bounce the light back on.
        let (_, effects) = reduce(
            &state,
            GoveeInput::StatusReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                status: status_of(status_document()),
            },
        );
        assert!(effects.contains(&GoveeEffect::EmitFact {
            path: path.to_string(),
            fact: GoveeFact::Switch(SwitchState { on: true }),
        }));
    }

    #[test]
    fn a_fenced_reply_agreeing_with_the_confirmed_state_is_applied() {
        let path = "/govee/h6159-aa-bb-cc-dd-ee-ff";
        let mut off = status_of(status_document());
        off.on_off = false;
        let (state, _) = reduce(
            &state_with_device(),
            GoveeInput::CommandReply {
                path: path.to_string(),
                intent: CommandIntent::Switch { on: false },
                status: off.clone(),
            },
        );
        let mut dimmer = off;
        dimmer.brightness = 20;
        let (_, effects) = reduce(
            &state,
            GoveeInput::FencedStatusReply {
                endpoint: GoveeEndpoint::new("192.168.1.44", 4002),
                status: dimmer,
                confirmed: CommandIntent::Switch { on: false },
            },
        );
        assert!(effects.contains(&GoveeEffect::EmitFact {
            path: path.to_string(),
            fact: GoveeFact::Switch(SwitchState { on: false }),
        }));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            GoveeEffect::EmitFact {
                fact: GoveeFact::Brightness(_),
                ..
            }
        )));
    }
}
