//! Pure functional core of the Sonoff LAN / eWeLink DIY adapter.
//!
//! Every function here is a total, deterministic function of its arguments:
//!
//! ```text
//!   poll:    (state, endpoint, bytes)       -> (state, [SonoffEffect])
//!   command: (state, key, schema, payload)  -> (state, [SonoffEffect])
//!   reply:   (state, plan, bytes)           -> (state, [SonoffEffect])
//! ```
//!
//! There is no socket, no clock, no credential store, no task, no lock and no randomness. The
//! shell in `crate::adapter` owns every effect: it opens the HTTP connection, resolves the
//! `secret://` device key from the vault, supplies a fresh IV and performs the effects.
//!
//! # Protocol
//!
//! eWeLink DIY devices answer `POST` requests on port 8081 for five `/zeroconf/...` paths:
//! `info`, `switch`, `switches`, `dimmable` and `sledonline`. A plain device exchanges a JSON
//! object; a sealed device sends `data` as `base64(AES-128-CBC(MD5(devicekey), iv, json))` and
//! carries `base64(iv)` beside it. [`SonoffKey`] derives that key, [`crate::aes`] performs the
//! cipher, and this module only ever turns values into values.
//!
//! # Totem surfaces
//!
//! | Device surface | Key | Schema |
//! | --- | --- | --- |
//! | single relay | `switch/0` | `switch@1` |
//! | multi-gang relay | `outlet/<0..3>` | `outlet@1` |
//! | dimmer level | `brightness/0` | `brightness@1` |
//! | power meter | `power/0` | `power@1` |
//! | TH temperature | `temperature/0` | `temperature@1` |
//! | TH humidity | `humidity/0` | `humidity@1` |
//!
//! All six schemas are ordinary sensing and actuation surfaces and stay
//! [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard). Locks, covers,
//! valves and alarms are [`CRITICAL_SCHEMA_TAGS`]; this adapter projects none of them, and the
//! guard exists so a future one cannot be mounted as standard by accident.
//!
//! # Security boundary
//!
//! No device-supplied string ever becomes a [`ThingKey`], a request target or a schema tag. Keys
//! are built from a fixed segment plus an index parsed as canonical decimal and bounded by
//! [`MAX_GANG_INDEX`]. Request targets are constants. Numeric readings outside their plausibility
//! bounds are dropped rather than published, and every device string that reaches a diagnostic is
//! stripped of control characters and truncated.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use serde_json::{json, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};

use crate::aes;
use crate::md5;

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";

/// Schema tag of a switchable outlet thing (`{"on": <bool>}`).
pub const OUTLET_SCHEMA_TAG: &str = "outlet@1";

/// Schema tag of a normalized brightness thing (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";

/// Schema tag of a real-time power reading (`{"watts", "volts"?, "amps"?}`).
pub const POWER_SCHEMA_TAG: &str = "power@1";

/// Schema tag of a temperature reading (`{"celsius": <f64>}`).
pub const TEMPERATURE_SCHEMA_TAG: &str = "temperature@1";

/// Schema tag of a relative-humidity reading (`{"percent": <f64>}`).
pub const HUMIDITY_SCHEMA_TAG: &str = "humidity@1";

/// Schema tags this adapter classifies as safety-critical.
///
/// A host must register every one of these at `SafetyClass::Critical`; see
/// [`is_critical_schema_tag`].
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Highest multi-gang channel index eWeLink exposes (four gangs, zero-based).
pub const MAX_GANG_INDEX: u32 = 3;

/// Longest device string this codec will retain for a diagnostic.
pub const MAX_TEXT_BYTES: usize = 96;

/// Lowest plausible temperature, in degrees Celsius.
pub const MIN_TEMPERATURE_C: f64 = -60.0;

/// Highest plausible temperature, in degrees Celsius.
pub const MAX_TEMPERATURE_C: f64 = 125.0;

/// Highest plausible instantaneous power, in watts.
pub const MAX_POWER_WATTS: f64 = 100_000.0;

/// Highest plausible RMS voltage, in volts.
pub const MAX_VOLTAGE_VOLTS: f64 = 1_000.0;

/// Highest plausible RMS current, in amperes.
pub const MAX_CURRENT_AMPS: f64 = 1_000.0;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// One `/zeroconf/...` endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SonoffEndpoint {
    /// `/zeroconf/info`: read the device's full state.
    Info,
    /// `/zeroconf/switch`: set a single relay.
    Switch,
    /// `/zeroconf/switches`: set one gang of a multi-gang device.
    Switches,
    /// `/zeroconf/dimmable`: set a dimmer's level.
    Dimmable,
    /// `/zeroconf/sledonline`: set the network indicator LED.
    SledOnline,
}

impl SonoffEndpoint {
    /// The literal request path for this endpoint.
    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Info => "/zeroconf/info",
            Self::Switch => "/zeroconf/switch",
            Self::Switches => "/zeroconf/switches",
            Self::Dimmable => "/zeroconf/dimmable",
            Self::SledOnline => "/zeroconf/sledonline",
        }
    }

    /// A stable lowercase name for diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Switch => "switch",
            Self::Switches => "switches",
            Self::Dimmable => "dimmable",
            Self::SledOnline => "sledonline",
        }
    }
}

/// eWeLink's LAN AES-128 key: `MD5(device_key)`.
///
/// The raw device key never appears in a `Debug` render and is not retained: only the 16-byte
/// derived key is kept, and only for the lifetime of the codec.
#[derive(Clone, PartialEq, Eq)]
pub struct SonoffKey([u8; aes::KEY_LEN]);

impl SonoffKey {
    /// Derives the LAN key from a device key.
    #[must_use]
    pub fn from_device_key(device_key: &str) -> Self {
        Self(md5::derive_lan_key(device_key))
    }

    /// The raw derived key bytes, for [`crate::aes`] only.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; aes::KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SonoffKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SonoffKey([REDACTED])")
    }
}

/// One real-time power reading, in normalized units.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PowerReading {
    /// Instantaneous active power in watts.
    pub watts: f64,
    /// RMS voltage in volts, when reported.
    pub volts: Option<f64>,
    /// RMS current in amperes, when reported.
    pub amps: Option<f64>,
}

impl PowerReading {
    /// The `power@1` payload for this reading.
    #[must_use]
    pub fn payload(&self) -> Value {
        let mut payload = json!({ "watts": self.watts });
        if let Some(volts) = self.volts {
            payload["volts"] = json!(volts);
        }
        if let Some(amps) = self.amps {
            payload["amps"] = json!(amps);
        }
        payload
    }
}

/// Everything the codec remembers about one relay channel.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ChannelState {
    /// Relay state, when known.
    pub on: Option<bool>,
    /// Dimmer level in device percent (`0..=100`), when the channel has one.
    pub brightness: Option<u8>,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SonoffState {
    /// Known channels, ordered by index so effects are deterministic.
    pub channels: BTreeMap<u32, ChannelState>,
    /// Whether the device exposes several gangs.
    pub multi_gang: bool,
    /// Whether the device (or configuration) exposes a dimmer.
    pub dimmer: bool,
    /// Latest power reading, when the device has a meter.
    pub power: Option<PowerReading>,
    /// Latest temperature, in degrees Celsius.
    pub temperature: Option<f64>,
    /// Latest relative humidity, in percent.
    pub humidity: Option<f64>,
    /// Network indicator LED state, when reported.
    pub sled_online: Option<bool>,
    /// Whether at least one poll has been folded in.
    pub polled: bool,
    /// Model string, sanitized for display only.
    pub model: Option<String>,
    /// Device identifier, sanitized for display only.
    pub device_id: Option<String>,
    /// Firmware version, sanitized for display only.
    pub firmware: Option<String>,
    /// Device-reported online flag, when present.
    pub online: Option<bool>,
}

/// The state change a command requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelPatch {
    /// Requested relay state.
    pub on: Option<bool>,
    /// Requested brightness percentage.
    pub brightness: Option<u8>,
}

/// One request document, ready for the transport to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// Which endpoint to post to.
    pub endpoint: SonoffEndpoint,
    /// The JSON document, as text.
    pub body: String,
}

/// A command the codec has encoded and the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandPlan {
    /// The channel key the command targets.
    pub key: ThingKey,
    /// The schema the command arrived under.
    pub schema: SchemaTag,
    /// The request document to send.
    pub request: WireRequest,
    /// The state change to apply once the device acknowledges.
    pub patch: ChannelPatch,
    /// The normalized payload to answer the Request with.
    pub response: Value,
}

/// One input the shell hands to the codec.
#[derive(Debug, Clone, PartialEq)]
pub enum SonoffInput {
    /// A poll reply arrived.
    Poll {
        /// Which endpoint produced the body.
        endpoint: SonoffEndpoint,
        /// The decoded HTTP body.
        body: Vec<u8>,
    },
    /// A Totem Request arrived for one of this adapter's things.
    Command {
        /// The target key.
        key: ThingKey,
        /// The request schema.
        schema: SchemaTag,
        /// The request payload.
        payload: Value,
        /// A fresh AES-CBC IV when the device is sealed; ignored otherwise.
        iv: Option<[u8; aes::BLOCK_LEN]>,
    },
    /// The device answered a command.
    CommandReply {
        /// The plan that produced the request.
        plan: CommandPlan,
        /// The decoded HTTP body.
        body: Vec<u8>,
    },
    /// The transport could not complete a request.
    TransportFailed {
        /// Which endpoint failed.
        endpoint: SonoffEndpoint,
        /// A sanitized description of the failure.
        message: String,
    },
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum SonoffEffect {
    /// Mount a thing at this key.
    MountThing {
        /// The key, relative to the adapter's owned prefix.
        key: ThingKey,
        /// Schemas the thing emits.
        emitted: Vec<SchemaTag>,
        /// Schemas the thing accepts.
        accepted: Vec<SchemaTag>,
    },
    /// Emit a Fact on an already mounted thing.
    EmitFact {
        /// The key.
        key: ThingKey,
        /// The schema of the payload.
        schema: SchemaTag,
        /// The payload.
        payload: Value,
    },
    /// The codec no longer owns this key.
    RemoveThing {
        /// The key.
        key: ThingKey,
    },
    /// Send one request document.
    SendRequest {
        /// The plan describing the request.
        plan: CommandPlan,
    },
    /// Answer the Request that produced a command.
    Respond {
        /// The key.
        key: ThingKey,
        /// The schema to answer under.
        schema: SchemaTag,
        /// The payload.
        payload: Value,
    },
    /// Refuse a Request.
    Rejected {
        /// A stable machine-readable code.
        code: &'static str,
        /// A sanitized human-readable reason.
        message: String,
    },
    /// Report something the operator should know about.
    Diagnostic {
        /// A stable machine-readable code.
        code: &'static str,
        /// A sanitized human-readable message.
        message: String,
    },
}

/// One addressable thing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SonoffTarget {
    /// A single-relay or dimmer switch key.
    Switch(u32),
    /// One gang of a multi-gang device.
    Outlet(u32),
    /// A dimmer level key.
    Brightness(u32),
    /// A power-meter key.
    Power(u32),
    /// A temperature key.
    Temperature(u32),
    /// A humidity key.
    Humidity(u32),
}

impl SonoffTarget {
    /// The channel index this target addresses.
    #[must_use]
    pub fn index(self) -> u32 {
        match self {
            Self::Switch(index)
            | Self::Outlet(index)
            | Self::Brightness(index)
            | Self::Power(index)
            | Self::Temperature(index)
            | Self::Humidity(index) => index,
        }
    }
}

fn build_key(segment: &str, index: u32) -> Result<ThingKey, AlgebraError> {
    let raw = format!("{segment}/{index}");
    if index > MAX_GANG_INDEX {
        return Err(AlgebraError::InvalidKey {
            key: raw,
            reason: format!("channel index exceeds MAX_GANG_INDEX {MAX_GANG_INDEX}"),
        });
    }
    ThingKey::new(raw)
}

/// Builds a static schema tag. Every tag this module uses is a compile-time literal, so the
/// fallback can never be reached.
fn tag(raw: &'static str) -> SchemaTag {
    SchemaTag::new(raw).expect("every tag this module uses is a static, valid schema tag")
}

/// Builds `switch/<index>`.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_GANG_INDEX`].
pub fn switch_key(index: u32) -> Result<ThingKey, AlgebraError> {
    build_key("switch", index)
}

/// Builds `outlet/<index>`.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_GANG_INDEX`].
pub fn outlet_key(index: u32) -> Result<ThingKey, AlgebraError> {
    build_key("outlet", index)
}

/// Builds `brightness/<index>`.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_GANG_INDEX`].
pub fn brightness_key(index: u32) -> Result<ThingKey, AlgebraError> {
    build_key("brightness", index)
}

/// Builds `power/<index>`.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_GANG_INDEX`].
pub fn power_key(index: u32) -> Result<ThingKey, AlgebraError> {
    build_key("power", index)
}

/// Builds `temperature/<index>`.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_GANG_INDEX`].
pub fn temperature_key(index: u32) -> Result<ThingKey, AlgebraError> {
    build_key("temperature", index)
}

/// Builds `humidity/<index>`.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_GANG_INDEX`].
pub fn humidity_key(index: u32) -> Result<ThingKey, AlgebraError> {
    build_key("humidity", index)
}

/// Parses a canonical decimal index: digits only, no leading zeros, within bounds.
fn parse_index(raw: &str) -> Option<u32> {
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return None;
    }
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>()
        .ok()
        .filter(|index| *index <= MAX_GANG_INDEX)
}

/// Parses any key this codec owns.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for anything that is not exactly
/// `"<known segment>/<canonical index>"`.
pub fn parse_thing_key(key: &ThingKey) -> Result<SonoffTarget, AlgebraError> {
    let segments = key.segments();
    let invalid = |reason: &str| AlgebraError::InvalidKey {
        key: key.as_str().to_string(),
        reason: reason.to_string(),
    };
    if segments.len() != 2 {
        return Err(invalid("a Sonoff key is exactly '<segment>/<index>'"));
    }
    let index = parse_index(segments[1]).ok_or_else(|| invalid("index is not canonical"))?;
    match segments[0] {
        "switch" => Ok(SonoffTarget::Switch(index)),
        "outlet" => Ok(SonoffTarget::Outlet(index)),
        "brightness" => Ok(SonoffTarget::Brightness(index)),
        "power" => Ok(SonoffTarget::Power(index)),
        "temperature" => Ok(SonoffTarget::Temperature(index)),
        "humidity" => Ok(SonoffTarget::Humidity(index)),
        _ => Err(invalid("first segment is not a known Sonoff surface")),
    }
}

/// Strips control characters and quotes, trims, and truncates to [`MAX_TEXT_BYTES`].
#[must_use]
pub fn sanitize_text(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '"' && *ch != '\\')
        .take(MAX_TEXT_BYTES)
        .collect::<String>()
        .trim()
        .to_string()
}

fn text_field(data: &Value, key: &str) -> Option<String> {
    let sanitized = sanitize_text(data.get(key)?.as_str()?);
    (!sanitized.is_empty()).then_some(sanitized)
}

fn number_field(data: &Value, key: &str) -> Option<f64> {
    let value = data.get(key)?;
    let number = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(raw) => raw.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    number.is_finite().then_some(number)
}

fn bounded(value: Option<f64>, min: f64, max: f64) -> Option<f64> {
    value.filter(|number| (min..=max).contains(number))
}

fn switch_field(data: &Value, key: &str) -> Option<bool> {
    match data.get(key)? {
        Value::Bool(value) => Some(*value),
        Value::String(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "on" | "1" | "true" => Some(true),
            "off" | "0" | "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn bool_field(data: &Value, key: &str) -> Option<bool> {
    match data.get(key)? {
        Value::Bool(value) => Some(*value),
        _ => None,
    }
}

fn percent_field(data: &Value, key: &str) -> Option<u8> {
    let number = number_field(data, key)?;
    if !(0.0..=100.0).contains(&number) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(number.round() as u8)
}

/// One transport-neutral view of a status reply.
#[derive(Debug, Clone, PartialEq, Default)]
struct Snapshot {
    channels: Vec<(u32, ChannelState)>,
    multi_gang: bool,
    dimmer: bool,
    power: Option<PowerReading>,
    temperature: Option<f64>,
    humidity: Option<f64>,
    sled_online: Option<bool>,
    model: Option<String>,
    device_id: Option<String>,
    firmware: Option<String>,
    online: Option<bool>,
}

impl Snapshot {
    fn is_empty(&self) -> bool {
        self.channels.is_empty()
            && self.power.is_none()
            && self.temperature.is_none()
            && self.humidity.is_none()
            && self.sled_online.is_none()
    }
}

/// Why a reply could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParseFailure {
    Json(String),
    Device { code: i64 },
    Shape(String),
    Crypto(String),
    KeyMissing,
}

impl fmt::Display for ParseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(message) => write!(f, "reply is not JSON: {message}"),
            Self::Device { code } => write!(f, "device reported error code {code}"),
            Self::Shape(message) => f.write_str(message),
            Self::Crypto(message) => write!(f, "sealed payload unusable: {message}"),
            Self::KeyMissing => {
                f.write_str("device reply is sealed but no device key is configured")
            }
        }
    }
}

impl ParseFailure {
    fn is_device_refusal(&self) -> bool {
        matches!(self, Self::Device { .. })
    }
}

fn base64_decode(raw: &str) -> Result<Vec<u8>, ParseFailure> {
    base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|err| ParseFailure::Crypto(err.to_string()))
}

/// The pure codec: endpoint policy, envelope sealing and the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SonoffCodec {
    device_id: String,
    key: Option<SonoffKey>,
    dimmer: bool,
}

impl SonoffCodec {
    /// A codec for a device that exchanges plaintext JSON.
    #[must_use]
    pub fn plain(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            key: None,
            dimmer: false,
        }
    }

    /// A codec for a device whose payloads are sealed with `MD5(device_key)`.
    #[must_use]
    pub fn sealed(device_id: impl Into<String>, key: SonoffKey) -> Self {
        Self {
            device_id: device_id.into(),
            key: Some(key),
            dimmer: false,
        }
    }

    /// Forces dimmer surface exposure even before the device reports a level.
    #[must_use]
    pub fn with_dimmer(mut self, dimmer: bool) -> Self {
        self.dimmer = dimmer;
        self
    }

    /// The things the person's settings say the device has, mounted before it answers so the
    /// device is listed at once: one switch, with its dimmer level when it was entered as a
    /// dimmer. A device with several channels lists each once it answers.
    #[must_use]
    pub fn entered_mounts(&self) -> Vec<SonoffEffect> {
        let mut accepted = vec![tag(SWITCH_SCHEMA_TAG)];
        if self.dimmer {
            accepted.push(tag(BRIGHTNESS_SCHEMA_TAG));
        }
        let mut mounts = vec![SonoffEffect::MountThing {
            key: channel_key(false, 0),
            emitted: vec![tag(SWITCH_SCHEMA_TAG)],
            accepted,
        }];
        if self.dimmer {
            mounts.push(SonoffEffect::MountThing {
                key: brightness_key(0).expect("bounded channel index"),
                emitted: vec![tag(BRIGHTNESS_SCHEMA_TAG)],
                accepted: vec![tag(BRIGHTNESS_SCHEMA_TAG)],
            });
        }
        mounts
    }

    /// What the device answered as, in one sentence starting with "It", when that is not what
    /// it was entered as: a dimmer or not, one switch or several.
    #[must_use]
    pub fn answered_otherwise(&self, state: &SonoffState) -> Option<String> {
        if !state.polled || state.channels.is_empty() {
            return None;
        }
        if state.multi_gang {
            return Some(format!(
                "It answered as a switch with {} channels, not one switch: each channel is listed on its own",
                state.channels.len()
            ));
        }
        let reports_level = state.channels.values().any(|channel| channel.brightness.is_some());
        match (self.dimmer, reports_level) {
            (true, false) => Some(
                "It answered as a switch without a dimmer: turn Dimmer off in the integration's settings"
                    .to_string(),
            ),
            (false, true) => Some(
                "It answered as a dimmer: turn Dimmer on in the integration's settings to set its level"
                    .to_string(),
            ),
            _ => None,
        }
    }

    /// Whether this codec seals payloads.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.key.is_some()
    }

    /// The request documents one poll should send.
    ///
    /// The IV is used only by a sealed codec. The shell supplies a fresh one so the codec itself
    /// never needs randomness.
    #[must_use]
    pub fn poll_requests(
        &self,
        _state: &SonoffState,
        iv: [u8; aes::BLOCK_LEN],
    ) -> Vec<WireRequest> {
        self.build_request(SonoffEndpoint::Info, &json!({}), Some(iv))
            .into_iter()
            .collect()
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(
        &self,
        state: &SonoffState,
        input: SonoffInput,
    ) -> (SonoffState, Vec<SonoffEffect>) {
        match input {
            SonoffInput::Poll { endpoint, body } => self.fold_poll(state, endpoint, &body),
            SonoffInput::Command {
                key,
                schema,
                payload,
                iv,
            } => self.fold_command(state, &key, &schema, &payload, iv),
            SonoffInput::CommandReply { plan, body } => self.fold_reply(state, &plan, &body),
            SonoffInput::TransportFailed { endpoint, message } => (
                state.clone(),
                vec![SonoffEffect::Diagnostic {
                    code: transport_failure_code(endpoint),
                    message: sanitize_text(&message),
                }],
            ),
        }
    }

    /// Builds one wire document for an endpoint.
    fn build_request(
        &self,
        endpoint: SonoffEndpoint,
        data: &Value,
        iv: Option<[u8; aes::BLOCK_LEN]>,
    ) -> Option<WireRequest> {
        let document = match &self.key {
            Some(key) => {
                let iv = iv?;
                let plaintext = data.to_string();
                let ciphertext = aes::cbc_encrypt(key.as_bytes(), &iv, plaintext.as_bytes());
                json!({
                    "deviceid": self.device_id,
                    "data": base64::engine::general_purpose::STANDARD.encode(ciphertext),
                    "iv": base64::engine::general_purpose::STANDARD.encode(iv),
                    "encrypt": true,
                })
            }
            None => json!({
                "deviceid": self.device_id,
                "data": data,
            }),
        };
        Some(WireRequest {
            endpoint,
            body: document.to_string(),
        })
    }

    /// Opens the `data` member of a reply, decrypting it when it is a sealed string.
    fn decode_data(&self, body: &[u8], missing_is_empty: bool) -> Result<Value, ParseFailure> {
        let root: Value = serde_json::from_slice(body)
            .map_err(|err| ParseFailure::Json(sanitize_text(&err.to_string())))?;

        if let Some(code) = root.get("error").and_then(Value::as_i64) {
            if code != 0 {
                return Err(ParseFailure::Device { code });
            }
        }

        let Some(data) = root.get("data") else {
            return if missing_is_empty {
                Ok(json!({}))
            } else {
                Err(ParseFailure::Shape(
                    "reply carries no data member".to_string(),
                ))
            };
        };

        match data {
            Value::Object(_) => Ok(data.clone()),
            Value::String(sealed) => {
                let key = self.key.as_ref().ok_or(ParseFailure::KeyMissing)?;
                let iv_raw = root
                    .get("iv")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ParseFailure::Shape("sealed reply carries no iv".to_string()))?;
                let iv_bytes = base64_decode(iv_raw)?;
                let iv: [u8; aes::BLOCK_LEN] = iv_bytes.try_into().map_err(|_| {
                    ParseFailure::Crypto("iv is not exactly one AES block".to_string())
                })?;
                let ciphertext = base64_decode(sealed)?;
                let plaintext = aes::cbc_decrypt(key.as_bytes(), &iv, &ciphertext)
                    .map_err(|err| ParseFailure::Crypto(err.to_string()))?;
                serde_json::from_slice(&plaintext)
                    .map_err(|err| ParseFailure::Json(sanitize_text(&err.to_string())))
            }
            _ => Err(ParseFailure::Shape(
                "reply data is neither an object nor a string".to_string(),
            )),
        }
    }

    fn fold_poll(
        &self,
        state: &SonoffState,
        endpoint: SonoffEndpoint,
        body: &[u8],
    ) -> (SonoffState, Vec<SonoffEffect>) {
        let mut next = state.clone();
        next.polled = true;

        let snapshot = match self
            .decode_data(body, false)
            .and_then(|data| self.parse_snapshot(endpoint, &data))
        {
            Ok(snapshot) if !snapshot.is_empty() => snapshot,
            Ok(_) => {
                return (
                    next,
                    vec![SonoffEffect::Diagnostic {
                        code: "status_unusable",
                        message: "status reply carries no state".to_string(),
                    }],
                );
            }
            Err(failure) => {
                return (
                    next,
                    vec![SonoffEffect::Diagnostic {
                        code: status_failure_code(endpoint),
                        message: sanitize_text(&failure.to_string()),
                    }],
                );
            }
        };

        let effects = self.apply_snapshot(state, &mut next, snapshot);
        (next, effects)
    }

    fn parse_snapshot(
        &self,
        endpoint: SonoffEndpoint,
        data: &Value,
    ) -> Result<Snapshot, ParseFailure> {
        match endpoint {
            SonoffEndpoint::Info => Ok(self.parse_info(data)),
            SonoffEndpoint::Dimmable => Ok(self.parse_dimmable(data)),
            SonoffEndpoint::SledOnline => Ok(Snapshot {
                sled_online: switch_field(data, "sledOnline"),
                ..Snapshot::default()
            }),
            SonoffEndpoint::Switch | SonoffEndpoint::Switches => Ok(self.parse_info(data)),
        }
    }

    fn parse_info(&self, data: &Value) -> Snapshot {
        let mut snapshot = Snapshot {
            model: text_field(data, "model"),
            device_id: text_field(data, "deviceid"),
            firmware: text_field(data, "fwVersion"),
            online: bool_field(data, "online"),
            sled_online: switch_field(data, "sledOnline"),
            ..Snapshot::default()
        };

        match data.get("switches").and_then(Value::as_array) {
            Some(switches) => {
                snapshot.multi_gang = true;
                for (position, entry) in switches
                    .iter()
                    .enumerate()
                    .take(MAX_GANG_INDEX as usize + 1)
                {
                    let index = entry
                        .get("outlet")
                        .and_then(Value::as_u64)
                        .and_then(|raw| u32::try_from(raw).ok())
                        .unwrap_or(position as u32);
                    if index > MAX_GANG_INDEX {
                        continue;
                    }
                    snapshot.channels.push((
                        index,
                        ChannelState {
                            on: switch_field(entry, "switch"),
                            brightness: percent_field(entry, "brightness"),
                        },
                    ));
                }
                snapshot.channels.sort_by_key(|(index, _)| *index);
            }
            None => {
                snapshot.channels.push((
                    0,
                    ChannelState {
                        on: switch_field(data, "switch"),
                        brightness: percent_field(data, "brightness"),
                    },
                ));
            }
        }

        snapshot.dimmer = snapshot
            .channels
            .first()
            .is_some_and(|(_, channel)| channel.brightness.is_some());

        let watts = bounded(number_field(data, "power"), 0.0, MAX_POWER_WATTS);
        if let Some(watts) = watts {
            snapshot.power = Some(PowerReading {
                watts,
                volts: bounded(number_field(data, "voltage"), 0.0, MAX_VOLTAGE_VOLTS),
                amps: bounded(number_field(data, "current"), 0.0, MAX_CURRENT_AMPS),
            });
        }

        snapshot.temperature = bounded(
            number_field(data, "temperature"),
            MIN_TEMPERATURE_C,
            MAX_TEMPERATURE_C,
        );
        snapshot.humidity = bounded(number_field(data, "humidity"), 0.0, 100.0);

        snapshot
    }

    fn parse_dimmable(&self, data: &Value) -> Snapshot {
        Snapshot {
            channels: vec![(
                0,
                ChannelState {
                    on: switch_field(data, "switch"),
                    brightness: percent_field(data, "brightness"),
                },
            )],
            dimmer: true,
            ..Snapshot::default()
        }
    }

    fn apply_snapshot(
        &self,
        state: &SonoffState,
        next: &mut SonoffState,
        snapshot: Snapshot,
    ) -> Vec<SonoffEffect> {
        let mut effects = Vec::new();
        let layout_changed = state.multi_gang != snapshot.multi_gang;

        if let Some(model) = snapshot.model {
            next.model = Some(model);
        }
        if let Some(device_id) = snapshot.device_id {
            next.device_id = Some(device_id);
        }
        if let Some(firmware) = snapshot.firmware {
            next.firmware = Some(firmware);
        }
        if let Some(online) = snapshot.online {
            next.online = Some(online);
        }
        next.multi_gang = snapshot.multi_gang;
        next.dimmer = snapshot.dimmer || self.dimmer;

        if layout_changed {
            for (index, channel) in &state.channels {
                effects.push(SonoffEffect::RemoveThing {
                    key: channel_key(state.multi_gang, *index),
                });
                if state.dimmer || channel.brightness.is_some() {
                    effects.push(SonoffEffect::RemoveThing {
                        key: brightness_key(*index).expect("bounded channel index"),
                    });
                }
            }
        } else {
            let present: Vec<u32> = snapshot.channels.iter().map(|(index, _)| *index).collect();
            for (index, channel) in &state.channels {
                if !present.contains(index) {
                    effects.push(SonoffEffect::RemoveThing {
                        key: channel_key(state.multi_gang, *index),
                    });
                    if state.dimmer || channel.brightness.is_some() {
                        effects.push(SonoffEffect::RemoveThing {
                            key: brightness_key(*index).expect("bounded channel index"),
                        });
                    }
                }
            }
        }

        next.channels = snapshot.channels.into_iter().collect();
        let state_tag = tag(if next.multi_gang {
            OUTLET_SCHEMA_TAG
        } else {
            SWITCH_SCHEMA_TAG
        });

        let channels: Vec<(u32, ChannelState)> = next
            .channels
            .iter()
            .map(|(index, channel)| (*index, channel.clone()))
            .collect();
        for (index, channel) in channels {
            let previous = if layout_changed {
                None
            } else {
                state.channels.get(&index)
            };
            let key = channel_key(next.multi_gang, index);

            if previous.is_none() {
                let mut accepted = vec![state_tag.clone()];
                if next.dimmer {
                    accepted.push(tag(BRIGHTNESS_SCHEMA_TAG));
                }
                effects.push(SonoffEffect::MountThing {
                    key: key.clone(),
                    emitted: vec![state_tag.clone()],
                    accepted,
                });
            }

            if let Some(on) = channel.on {
                let changed = previous.and_then(|old| old.on) != Some(on);
                if changed {
                    effects.push(SonoffEffect::EmitFact {
                        key: key.clone(),
                        schema: state_tag.clone(),
                        payload: json!({ "on": on }),
                    });
                }
            }

            if next.dimmer {
                let level = channel.brightness;
                if level.is_some() && previous.and_then(|old| old.brightness).is_none() {
                    effects.push(SonoffEffect::MountThing {
                        key: brightness_key(index).expect("bounded channel index"),
                        emitted: vec![tag(BRIGHTNESS_SCHEMA_TAG)],
                        accepted: vec![tag(BRIGHTNESS_SCHEMA_TAG)],
                    });
                }
                if let Some(level) = level {
                    if previous.and_then(|old| old.brightness) != Some(level) {
                        effects.push(SonoffEffect::EmitFact {
                            key: brightness_key(index).expect("bounded channel index"),
                            schema: tag(BRIGHTNESS_SCHEMA_TAG),
                            payload: json!({ "level": f64::from(level) / 100.0 }),
                        });
                    }
                }
            }
        }

        if let Some(power) = snapshot.power {
            if state.power.is_none() {
                effects.push(SonoffEffect::MountThing {
                    key: power_key(0).expect("bounded sensor index"),
                    emitted: vec![tag(POWER_SCHEMA_TAG)],
                    accepted: vec![],
                });
            }
            if state.power != Some(power) {
                effects.push(SonoffEffect::EmitFact {
                    key: power_key(0).expect("bounded sensor index"),
                    schema: tag(POWER_SCHEMA_TAG),
                    payload: power.payload(),
                });
            }
        } else if state.power.is_some() {
            effects.push(SonoffEffect::RemoveThing {
                key: power_key(0).expect("bounded sensor index"),
            });
        }
        next.power = snapshot.power;

        effects.extend(sensor_effects(
            state.temperature,
            snapshot.temperature,
            temperature_key(0),
            TEMPERATURE_SCHEMA_TAG,
            |celsius| json!({ "celsius": celsius }),
        ));
        next.temperature = snapshot.temperature;

        effects.extend(sensor_effects(
            state.humidity,
            snapshot.humidity,
            humidity_key(0),
            HUMIDITY_SCHEMA_TAG,
            |percent| json!({ "percent": percent }),
        ));
        next.humidity = snapshot.humidity;

        if snapshot.sled_online.is_some() && snapshot.sled_online != state.sled_online {
            effects.push(SonoffEffect::Diagnostic {
                code: "sled_state",
                message: format!(
                    "network indicator LED is {}",
                    if snapshot.sled_online == Some(true) {
                        "on"
                    } else {
                        "off"
                    }
                ),
            });
        }
        next.sled_online = snapshot.sled_online.or(state.sled_online);

        effects
    }

    fn fold_command(
        &self,
        state: &SonoffState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
        iv: Option<[u8; aes::BLOCK_LEN]>,
    ) -> (SonoffState, Vec<SonoffEffect>) {
        let target = match parse_thing_key(key) {
            Ok(target) => target,
            Err(err) => return rejected(state, "unknown_thing", &err.to_string()),
        };

        let (endpoint, data, patch, response) = match (schema.as_str(), target) {
            (SWITCH_SCHEMA_TAG, SonoffTarget::Switch(index)) => {
                if index != 0 {
                    return rejected(
                        state,
                        "unknown_thing",
                        "a single-relay switch key is switch/0",
                    );
                }
                let Some(on) = payload.get("on").and_then(Value::as_bool) else {
                    return rejected(state, "invalid_payload", "switch@1 requires a boolean `on`");
                };
                let data = json!({ "switch": if on { "on" } else { "off" } });
                let patch = ChannelPatch {
                    on: Some(on),
                    brightness: None,
                };
                let response = json!({ "on": on });
                (SonoffEndpoint::Switch, data, patch, response)
            }
            (OUTLET_SCHEMA_TAG, SonoffTarget::Outlet(index)) => {
                let Some(on) = payload.get("on").and_then(Value::as_bool) else {
                    return rejected(state, "invalid_payload", "outlet@1 requires a boolean `on`");
                };
                let data = json!({
                    "switches": [{
                        "outlet": index,
                        "switch": if on { "on" } else { "off" },
                    }]
                });
                let patch = ChannelPatch {
                    on: Some(on),
                    brightness: None,
                };
                let response = json!({ "on": on });
                (SonoffEndpoint::Switches, data, patch, response)
            }
            (BRIGHTNESS_SCHEMA_TAG, SonoffTarget::Brightness(index)) => {
                if index != 0 {
                    return rejected(state, "unknown_thing", "a dimmer level key is brightness/0");
                }
                let Some(level) = payload.get("level").and_then(Value::as_f64) else {
                    return rejected(
                        state,
                        "invalid_payload",
                        "brightness@1 requires a numeric `level`",
                    );
                };
                if !(0.0..=1.0).contains(&level) {
                    return rejected(
                        state,
                        "invalid_payload",
                        "brightness level is outside 0.0..=1.0",
                    );
                }
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let percent = (level * 100.0).round() as u8;
                let data = json!({ "switch": "on", "brightness": percent });
                let patch = ChannelPatch {
                    on: Some(true),
                    brightness: Some(percent),
                };
                let response = json!({ "level": f64::from(percent) / 100.0 });
                (SonoffEndpoint::Dimmable, data, patch, response)
            }
            (SWITCH_SCHEMA_TAG, SonoffTarget::Outlet(_))
            | (OUTLET_SCHEMA_TAG, SonoffTarget::Switch(_)) => {
                return rejected(
                    state,
                    "schema_mismatch",
                    "the schema does not match this channel's family",
                );
            }
            (
                _,
                SonoffTarget::Power(_)
                | SonoffTarget::Switch(_)
                | SonoffTarget::Outlet(_)
                | SonoffTarget::Brightness(_)
                | SonoffTarget::Temperature(_)
                | SonoffTarget::Humidity(_),
            ) => {
                return rejected(
                    state,
                    "read_only_surface",
                    "this Sonoff surface does not accept Requests",
                );
            }
        };

        let Some(request) = self.build_request(endpoint, &data, iv) else {
            return rejected(
                state,
                "missing_iv",
                "a sealed device command needs a fresh AES-CBC IV",
            );
        };
        let plan = CommandPlan {
            key: key.clone(),
            schema: schema.clone(),
            request,
            patch,
            response,
        };
        (state.clone(), vec![SonoffEffect::SendRequest { plan }])
    }

    fn fold_reply(
        &self,
        state: &SonoffState,
        plan: &CommandPlan,
        body: &[u8],
    ) -> (SonoffState, Vec<SonoffEffect>) {
        if let Err(failure) = self.decode_data(body, true) {
            let code = if failure.is_device_refusal() {
                "device_refused"
            } else {
                "reply_unusable"
            };
            return rejected(state, code, &failure.to_string());
        }

        let mut next = state.clone();
        next.polled = true;
        let mut effects = Vec::new();

        if let Ok(target) = parse_thing_key(&plan.key) {
            let index = target.index();
            let channel = next.channels.entry(index).or_default();

            match plan.schema.as_str() {
                SWITCH_SCHEMA_TAG | OUTLET_SCHEMA_TAG => {
                    if let Some(on) = plan.patch.on {
                        let changed = channel.on != Some(on);
                        channel.on = Some(on);
                        if changed {
                            let state_tag = tag(if next.multi_gang {
                                OUTLET_SCHEMA_TAG
                            } else {
                                SWITCH_SCHEMA_TAG
                            });
                            effects.push(SonoffEffect::EmitFact {
                                key: channel_key(next.multi_gang, index),
                                schema: state_tag,
                                payload: json!({ "on": on }),
                            });
                        }
                    }
                }
                BRIGHTNESS_SCHEMA_TAG => {
                    if let Some(level) = plan.patch.brightness {
                        let changed = channel.brightness != Some(level);
                        channel.brightness = Some(level);
                        channel.on = Some(true);
                        if changed {
                            effects.push(SonoffEffect::EmitFact {
                                key: brightness_key(index).expect("bounded channel index"),
                                schema: tag(BRIGHTNESS_SCHEMA_TAG),
                                payload: json!({ "level": f64::from(level) / 100.0 }),
                            });
                        }
                        effects.push(SonoffEffect::EmitFact {
                            key: channel_key(next.multi_gang, index),
                            schema: tag(if next.multi_gang {
                                OUTLET_SCHEMA_TAG
                            } else {
                                SWITCH_SCHEMA_TAG
                            }),
                            payload: json!({ "on": true }),
                        });
                    }
                }
                _ => {}
            }
        }

        effects.push(SonoffEffect::Respond {
            key: plan.key.clone(),
            schema: plan.schema.clone(),
            payload: plan.response.clone(),
        });
        (next, effects)
    }
}

/// The channel key for a layout.
fn channel_key(multi_gang: bool, index: u32) -> ThingKey {
    if multi_gang {
        outlet_key(index)
    } else {
        switch_key(index)
    }
    .expect("bounded channel index")
}

/// Mount, update or remove one scalar sensor.
fn sensor_effects(
    previous: Option<f64>,
    next: Option<f64>,
    key: Result<ThingKey, AlgebraError>,
    schema: &'static str,
    payload: impl Fn(f64) -> Value,
) -> Vec<SonoffEffect> {
    let Ok(key) = key else {
        return Vec::new();
    };
    let schema = tag(schema);
    match (previous, next) {
        (None, Some(value)) => vec![
            SonoffEffect::MountThing {
                key: key.clone(),
                emitted: vec![schema.clone()],
                accepted: vec![],
            },
            SonoffEffect::EmitFact {
                key,
                schema,
                payload: payload(value),
            },
        ],
        (Some(old), Some(value)) if old != value => vec![SonoffEffect::EmitFact {
            key,
            schema,
            payload: payload(value),
        }],
        (Some(_), None) => vec![SonoffEffect::RemoveThing { key }],
        _ => Vec::new(),
    }
}

fn rejected(
    state: &SonoffState,
    code: &'static str,
    message: &str,
) -> (SonoffState, Vec<SonoffEffect>) {
    (
        state.clone(),
        vec![SonoffEffect::Rejected {
            code,
            message: sanitize_text(message),
        }],
    )
}

fn status_failure_code(endpoint: SonoffEndpoint) -> &'static str {
    match endpoint {
        SonoffEndpoint::Info => "status_unusable",
        SonoffEndpoint::Switch | SonoffEndpoint::Switches => "switch_reply_unusable",
        SonoffEndpoint::Dimmable => "dimmable_reply_unusable",
        SonoffEndpoint::SledOnline => "sled_reply_unusable",
    }
}

fn transport_failure_code(endpoint: SonoffEndpoint) -> &'static str {
    match endpoint {
        SonoffEndpoint::Info => "info_unreachable",
        SonoffEndpoint::Switch | SonoffEndpoint::Switches => "switch_unreachable",
        SonoffEndpoint::Dimmable => "dimmable_unreachable",
        SonoffEndpoint::SledOnline => "sled_unreachable",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known_key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("valid test key")
    }

    fn known_schema(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("valid test schema")
    }

    fn plain_info() -> Vec<u8> {
        br#"{"seq":1,"error":0,"data":{"switch":"on","power":"12.5","voltage":"230.1","current":"0.05","temperature":23.5,"humidity":48}}"#
            .to_vec()
    }

    #[test]
    fn a_first_poll_mounts_and_emits_every_surface_once() {
        let codec = SonoffCodec::plain("1000test");
        let (state, effects) = codec.reduce(
            &SonoffState::default(),
            SonoffInput::Poll {
                endpoint: SonoffEndpoint::Info,
                body: plain_info(),
            },
        );

        assert!(state.polled);
        assert_eq!(state.channels.len(), 1);
        assert_eq!(state.power.map(|power| power.watts), Some(12.5));
        assert_eq!(state.temperature, Some(23.5));
        assert_eq!(state.humidity, Some(48.0));

        for raw in ["switch/0", "power/0", "temperature/0", "humidity/0"] {
            assert!(
                effects.iter().any(|effect| matches!(
                    effect,
                    SonoffEffect::EmitFact { key, .. } if key.as_str() == raw
                )),
                "missing a fact for {raw}"
            );
        }

        let (_, again) = codec.reduce(
            &state,
            SonoffInput::Poll {
                endpoint: SonoffEndpoint::Info,
                body: plain_info(),
            },
        );
        assert!(again.is_empty(), "an unchanged reply must not emit facts");
    }

    #[test]
    fn a_multi_gang_reply_mounts_one_outlet_per_gang() {
        let codec = SonoffCodec::plain("1000test");
        let body = br#"{"seq":1,"error":0,"data":{"switches":[
            {"outlet":0,"switch":"on"},
            {"outlet":1,"switch":"off"},
            {"outlet":2,"switch":"on"},
            {"outlet":3,"switch":"off"}
        ]}}"#
            .to_vec();
        let (state, effects) = codec.reduce(
            &SonoffState::default(),
            SonoffInput::Poll {
                endpoint: SonoffEndpoint::Info,
                body,
            },
        );

        assert!(state.multi_gang);
        assert_eq!(state.channels.len(), 4);
        for index in 0..4 {
            let raw = format!("outlet/{index}");
            assert!(effects.iter().any(|effect| matches!(
                effect,
                SonoffEffect::MountThing { key, .. } if key.as_str() == raw
            )));
        }
    }

    #[test]
    fn a_command_plans_a_switch_and_rejects_an_out_of_range_level() {
        let codec = SonoffCodec::plain("1000test");
        let (_, effects) = codec.reduce(
            &SonoffState::default(),
            SonoffInput::Command {
                key: known_key("switch/0"),
                schema: known_schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
                iv: None,
            },
        );
        let Some(SonoffEffect::SendRequest { plan }) = effects.first() else {
            panic!("expected a request plan");
        };
        assert_eq!(plan.request.endpoint, SonoffEndpoint::Switch);
        assert!(plan.request.body.contains("\"off\""));

        let (_, rejected) = codec.reduce(
            &SonoffState::default(),
            SonoffInput::Command {
                key: known_key("brightness/0"),
                schema: known_schema(BRIGHTNESS_SCHEMA_TAG),
                payload: json!({ "level": 1.5 }),
                iv: None,
            },
        );
        assert!(matches!(
            rejected.first(),
            Some(SonoffEffect::Rejected {
                code: "invalid_payload",
                ..
            })
        ));
    }

    #[test]
    fn a_sealed_request_and_reply_round_trip_with_a_fixed_iv() {
        let codec = SonoffCodec::sealed("1000test", SonoffKey::from_device_key("fixture-key"));
        let iv = [0x42u8; aes::BLOCK_LEN];
        let request = codec
            .build_request(
                SonoffEndpoint::Switch,
                &json!({ "switch": "off" }),
                Some(iv),
            )
            .expect("a sealed request needs the provided iv");
        let envelope: Value = serde_json::from_str(&request.body).expect("envelope json");
        assert_eq!(envelope["encrypt"], json!(true));
        assert!(envelope["data"].is_string());

        let key = SonoffKey::from_device_key("fixture-key");
        let plaintext = json!({ "switch": "off", "power": "3.2" }).to_string();
        let ciphertext = aes::cbc_encrypt(key.as_bytes(), &iv, plaintext.as_bytes());
        let reply = json!({
            "seq": 1,
            "error": 0,
            "data": base64::engine::general_purpose::STANDARD.encode(ciphertext),
            "iv": base64::engine::general_purpose::STANDARD.encode(iv),
            "encrypt": true,
        })
        .to_string();

        let (state, effects) = codec.reduce(
            &SonoffState::default(),
            SonoffInput::Poll {
                endpoint: SonoffEndpoint::Info,
                body: reply.into_bytes(),
            },
        );
        assert_eq!(
            state.channels.get(&0).and_then(|channel| channel.on),
            Some(false)
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            SonoffEffect::EmitFact { key, schema, .. }
                if key.as_str() == "switch/0" && schema.as_str() == SWITCH_SCHEMA_TAG
        )));
    }

    #[test]
    fn a_malformed_reply_changes_no_state() {
        let codec = SonoffCodec::plain("1000test");
        let state = SonoffState::default();
        let (next, effects) = codec.reduce(
            &state,
            SonoffInput::Poll {
                endpoint: SonoffEndpoint::Info,
                body: b"not json".to_vec(),
            },
        );
        assert_eq!(next.channels, state.channels);
        assert!(matches!(
            effects.first(),
            Some(SonoffEffect::Diagnostic { .. })
        ));
    }
}
