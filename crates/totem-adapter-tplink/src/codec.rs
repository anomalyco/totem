//! Pure functional core of the TP-Link Kasa / Tapo adapter.
//!
//! Everything in this module is a total, deterministic function of its arguments:
//!
//! ```text
//!   poll:    (state, purpose, bytes)      -> (state, [TplinkEffect])
//!   command: (state, key, schema, payload) -> (state, [TplinkEffect])
//!   reply:   (state, plan, bytes)          -> (state, [TplinkEffect])
//! ```
//!
//! There is no socket, no clock, no credential, no task, no lock and no randomness here. The
//! shell in `crate::adapter` owns every effect: it opens connections, performs the handshakes,
//! mounts Things, emits Facts and answers Requests. A recorded exchange therefore replays to
//! exactly the same effects, which is what the tests below assert.
//!
//! # Transport neutrality
//!
//! The two wire protocols differ only below this module. [`crate::kasa`] builds and reads legacy
//! XOR-framed JSON documents, [`crate::klap`] builds and reads SMART method envelopes, and both
//! are reduced here to the same [`StatusSnapshot`] and [`PowerReading`] values. Nothing above
//! this module can tell a Kasa plug from a Tapo plug.
//!
//! # Keys and schemas
//!
//! | Family | Channel key | Emitted and accepted schemas |
//! | --- | --- | --- |
//! | [`TplinkFamily::Plug`] | `switch/<n>` | `switch@1` |
//! | [`TplinkFamily::Outlet`] | `outlet/<n>` | `outlet@1` |
//! | [`TplinkFamily::Dimmer`] | `dimmer/<n>` | `switch@1`, `brightness@1` |
//! | [`TplinkFamily::Bulb`] | `bulb/<n>` | `switch@1`, `brightness@1`, `color@1`, `color_temp@1` |
//!
//! A real-time energy reading is its own thing at `<channel key>/power` under `power@1`.
//!
//! # Security boundary
//!
//! No device-supplied string ever becomes a [`ThingKey`], a schema tag or a request target. Keys
//! are built from a fixed family segment plus a channel index that was parsed as a canonical
//! decimal number and bounds-checked against [`MAX_CHANNEL_INDEX`]; request documents are built
//! from literals plus numbers, with the single exception of a validated child-outlet id. A
//! hostile status document can therefore neither escape the adapter's owned prefix nor redirect a
//! command.
//!
//! Values are filtered the same way: a reading outside its plausibility bound is dropped rather
//! than published, an out-of-range percentage or hue is dropped rather than clamped, and every
//! device-supplied string that reaches a diagnostic is stripped of control characters and
//! truncated.
//!
//! # Safety classification
//!
//! Plugs, outlets, dimmers and bulbs are ordinary actuation surfaces and stay on
//! `SafetyClass::Standard` schemas. Locks, covers, valves and alarms are
//! [`CRITICAL_SCHEMA_TAGS`]: this adapter projects none of them today, and the host refuses to
//! register any of them at a lower class, so a future barrier surface cannot be mounted as
//! standard by accident.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};

use crate::kasa::{self, BulbTransition, KasaError, KasaSysInfo};
use crate::klap::{self, KlapError};
use crate::net_policy;

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";

/// Schema tag of a switchable outlet thing (`{"on": <bool>}`).
pub const OUTLET_SCHEMA_TAG: &str = "outlet@1";

/// Schema tag of a normalized brightness thing (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";

/// Schema tag of a normalized colour thing (`{"hue": 0..=360, "saturation": 0.0..=1.0}`).
pub const COLOR_SCHEMA_TAG: &str = "color@1";

/// Schema tag of a normalized colour-temperature thing (`{"kelvin": 1000..=20000}`).
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";

/// Schema tag of a real-time energy reading (`{"watts": <f64>, "volts"?: <f64>, "amps"?: <f64>}`).
pub const POWER_SCHEMA_TAG: &str = "power@1";

/// Schema tags this adapter classifies as safety-critical.
///
/// A host must register every one of these at `SafetyClass::Critical`; see
/// [`is_critical_schema_tag`].
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Upper bound on a channel index accepted from a device document.
pub const MAX_CHANNEL_INDEX: u32 = 31;

/// Default transition duration sent with a dimming or colour command, in milliseconds.
pub const DEFAULT_TRANSITION_MS: u32 = 500;

/// Largest transition duration this adapter will send, in milliseconds.
pub const MAX_TRANSITION_MS: u32 = 10_000;

/// Lowest colour temperature the canonical `color_temp@1` schema accepts, in kelvin.
pub const MIN_COLOR_TEMP_KELVIN: u32 = 1_000;

/// Highest colour temperature the canonical `color_temp@1` schema accepts, in kelvin.
pub const MAX_COLOR_TEMP_KELVIN: u32 = 20_000;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// Which local protocol a device speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TplinkTransport {
    /// Legacy Kasa XOR-framed JSON on TCP or UDP port 9999.
    Kasa,
    /// KLAP v2 on HTTP port 80.
    Klap,
}

impl TplinkTransport {
    /// Stable lowercase name, used in adapter names and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kasa => "kasa",
            Self::Klap => "klap",
        }
    }

    /// The port this transport normally uses.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Kasa => net_policy::DEFAULT_KASA_PORT,
            Self::Klap => net_policy::DEFAULT_KLAP_PORT,
        }
    }
}

/// The unit a KLAP `get_energy_usage` power reading is reported in.
///
/// Independent implementations disagree: one documents `current_power` in `get_energy_usage` as
/// milliwatts, another notes the ambiguity and advises checking against a real device
/// (<https://github.com/LFF5644/tapo-lan>). The default follows the milliwatt reading, and a
/// deployment that observes watts can switch it with [`TplinkCodec::with_power_unit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PowerUnit {
    /// The device reports milliwatts.
    #[default]
    Milliwatts,
    /// The device reports watts.
    Watts,
}

/// One controllable surface family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum TplinkFamily {
    /// A single-relay plug or wall switch.
    #[default]
    Plug,
    /// One outlet of a multi-outlet strip.
    Outlet,
    /// A dimmer: a switch that also reports and accepts a brightness percentage.
    Dimmer,
    /// A bulb: switch, brightness, colour and colour temperature.
    Bulb,
}

impl TplinkFamily {
    /// Stable lowercase name, used in adapter names and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plug => "plug",
            Self::Outlet => "outlet",
            Self::Dimmer => "dimmer",
            Self::Bulb => "bulb",
        }
    }

    /// First path segment of every key this family owns.
    #[must_use]
    pub fn segment(self) -> &'static str {
        match self {
            Self::Plug => "switch",
            Self::Outlet => "outlet",
            Self::Dimmer => "dimmer",
            Self::Bulb => "bulb",
        }
    }

    /// The schema tag of this family's primary state.
    #[must_use]
    pub fn state_schema_tag(self) -> &'static str {
        match self {
            Self::Plug | Self::Dimmer | Self::Bulb => SWITCH_SCHEMA_TAG,
            Self::Outlet => OUTLET_SCHEMA_TAG,
        }
    }

    /// Parses a key segment back into a family.
    #[must_use]
    pub fn from_segment(segment: &str) -> Option<Self> {
        match segment {
            "switch" => Some(Self::Plug),
            "outlet" => Some(Self::Outlet),
            "dimmer" => Some(Self::Dimmer),
            "bulb" => Some(Self::Bulb),
            _ => None,
        }
    }

    /// Every schema tag this family emits and accepts on its channel thing.
    #[must_use]
    pub fn schema_tags(self) -> Vec<&'static str> {
        match self {
            Self::Plug => vec![SWITCH_SCHEMA_TAG],
            Self::Outlet => vec![OUTLET_SCHEMA_TAG],
            Self::Dimmer => vec![SWITCH_SCHEMA_TAG, BRIGHTNESS_SCHEMA_TAG],
            Self::Bulb => vec![
                SWITCH_SCHEMA_TAG,
                BRIGHTNESS_SCHEMA_TAG,
                COLOR_SCHEMA_TAG,
                COLOR_TEMP_SCHEMA_TAG,
            ],
        }
    }

    /// Returns `true` when this family emits and accepts `tag`.
    #[must_use]
    pub fn handles(self, tag: &str) -> bool {
        self.schema_tags().contains(&tag)
    }
}

/// One addressable channel of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TplinkChannel {
    /// The channel's family.
    pub family: TplinkFamily,
    /// The channel's index, bounded by [`MAX_CHANNEL_INDEX`].
    pub index: u32,
}

/// Builds the key of a channel thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_CHANNEL_INDEX`].
pub fn channel_key(channel: TplinkChannel) -> Result<ThingKey, AlgebraError> {
    let raw = format!("{}/{}", channel.family.segment(), channel.index);
    if channel.index > MAX_CHANNEL_INDEX {
        return Err(AlgebraError::InvalidKey {
            key: raw,
            reason: format!("channel index exceeds MAX_CHANNEL_INDEX {MAX_CHANNEL_INDEX}"),
        });
    }
    ThingKey::new(raw)
}

/// Builds the key of a channel's energy-reading thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_CHANNEL_INDEX`].
pub fn power_key(channel: TplinkChannel) -> Result<ThingKey, AlgebraError> {
    let raw = format!("{}/{}/power", channel.family.segment(), channel.index);
    if channel.index > MAX_CHANNEL_INDEX {
        return Err(AlgebraError::InvalidKey {
            key: raw,
            reason: format!("channel index exceeds MAX_CHANNEL_INDEX {MAX_CHANNEL_INDEX}"),
        });
    }
    ThingKey::new(raw)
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
        .filter(|index| *index <= MAX_CHANNEL_INDEX)
}

/// Parses a channel key back into a channel.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for anything that is not exactly
/// `"<family segment>/<canonical index>"`.
pub fn parse_channel_key(key: &ThingKey) -> Result<TplinkChannel, AlgebraError> {
    let segments = key.segments();
    let invalid = |reason: &str| AlgebraError::InvalidKey {
        key: key.as_str().to_string(),
        reason: reason.to_string(),
    };
    if segments.len() != 2 {
        return Err(invalid("a channel key is exactly '<family>/<index>'"));
    }
    let family = TplinkFamily::from_segment(segments[0])
        .ok_or_else(|| invalid("first segment is not a known family"))?;
    let index = parse_index(segments[1]).ok_or_else(|| invalid("index is not canonical"))?;
    Ok(TplinkChannel { family, index })
}

/// Parses an energy-reading key back into the channel it belongs to.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for anything that is not exactly
/// `"<family>/<index>/power"`.
pub fn parse_power_key(key: &ThingKey) -> Result<TplinkChannel, AlgebraError> {
    let segments = key.segments();
    let invalid = |reason: &str| AlgebraError::InvalidKey {
        key: key.as_str().to_string(),
        reason: reason.to_string(),
    };
    if segments.len() != 3 || segments[2] != "power" {
        return Err(invalid("an energy key is exactly '<family>/<index>/power'"));
    }
    let family = TplinkFamily::from_segment(segments[0])
        .ok_or_else(|| invalid("first segment is not a known family"))?;
    let index = parse_index(segments[1]).ok_or_else(|| invalid("index is not canonical"))?;
    Ok(TplinkChannel { family, index })
}

/// One real-time energy reading.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PowerReading {
    /// Instantaneous active power in watts.
    pub watts: f64,
    /// RMS voltage in volts, when the device reports it.
    pub volts: Option<f64>,
    /// RMS current in amperes, when the device reports it.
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

/// Everything the codec remembers about one channel.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ChannelState {
    /// The channel's family.
    pub family: TplinkFamily,
    /// The device-side child id used to target a strip's outlet, when there is one.
    pub child_id: Option<String>,
    /// Relay state, when known.
    pub on: Option<bool>,
    /// Brightness percentage, when the family has one and the device reported it.
    pub brightness: Option<u8>,
    /// Hue in degrees, when reported.
    pub hue: Option<u16>,
    /// Saturation percentage, when reported.
    pub saturation: Option<u8>,
    /// Colour temperature in kelvin, when reported.
    pub color_temp: Option<u16>,
    /// Latest energy reading, when the device has a meter.
    pub power: Option<PowerReading>,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TplinkState {
    /// Known channels, ordered by index so effects are deterministic.
    pub channels: BTreeMap<u32, ChannelState>,
    /// Whether at least one poll has been folded in.
    pub polled: bool,
    /// Model string, sanitized for display only.
    pub model: Option<String>,
    /// Device identifier, sanitized for display only.
    pub device_id: Option<String>,
    /// Whether the device answers energy queries, once known.
    pub energy_supported: Option<bool>,
}

/// The state change a command requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelPatch {
    /// Requested relay state.
    pub on: Option<bool>,
    /// Requested brightness percentage.
    pub brightness: Option<u8>,
    /// Requested hue in degrees.
    pub hue: Option<u16>,
    /// Requested saturation percentage.
    pub saturation: Option<u8>,
    /// Requested colour temperature in kelvin.
    pub color_temp: Option<u16>,
}

/// Why a wire request is being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPurpose {
    /// Read the device's state.
    Status,
    /// Read the device's energy meter.
    Energy,
    /// Perform a command.
    Command,
}

/// One request document, ready for the transport to frame, seal and send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// Why the request is being sent.
    pub purpose: RequestPurpose,
    /// The JSON document, as text.
    pub json: String,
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
pub enum TplinkInput {
    /// A poll reply arrived.
    Poll {
        /// Which poll produced the body.
        purpose: RequestPurpose,
        /// The decoded JSON body.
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
    },
    /// The device answered a command.
    CommandReply {
        /// The plan that produced the request.
        plan: CommandPlan,
        /// The decoded JSON body.
        body: Vec<u8>,
    },
    /// The transport could not complete a request.
    TransportFailed {
        /// Which request failed.
        purpose: RequestPurpose,
        /// A sanitized description of the failure.
        message: String,
    },
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum TplinkEffect {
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

/// A transport-neutral view of one status reply.
#[derive(Debug, Clone, PartialEq, Default)]
struct StatusSnapshot {
    model: Option<String>,
    device_id: Option<String>,
    channels: Vec<(u32, ChannelState)>,
    energy_supported: Option<bool>,
}

/// Why a status or energy reply could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParseFailure {
    Kasa(KasaError),
    Klap(KlapError),
    Device { code: i64 },
    Shape { message: String },
}

impl fmt::Display for ParseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kasa(err) => write!(f, "{err}"),
            Self::Klap(err) => write!(f, "{err}"),
            Self::Device { code } => write!(f, "device reported error code {code}"),
            Self::Shape { message } => f.write_str(message),
        }
    }
}

impl ParseFailure {
    /// Returns `true` when the device itself refused the request, as opposed to a reply this
    /// adapter could not read.
    fn is_device_refusal(&self) -> bool {
        matches!(
            self,
            Self::Device { .. } | Self::Kasa(KasaError::DeviceError { .. })
        )
    }
}

/// The pure codec: transport, family policy and the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TplinkCodec {
    transport: TplinkTransport,
    family: Option<TplinkFamily>,
    power_unit: PowerUnit,
    request_time_mils: Option<i64>,
    transition_ms: u32,
}

impl TplinkCodec {
    /// Creates a codec for one transport, auto-detecting the family from the device.
    #[must_use]
    pub fn new(transport: TplinkTransport) -> Self {
        Self {
            transport,
            family: None,
            power_unit: PowerUnit::default(),
            request_time_mils: None,
            transition_ms: DEFAULT_TRANSITION_MS,
        }
    }

    /// A codec for the legacy Kasa protocol.
    #[must_use]
    pub fn kasa() -> Self {
        Self::new(TplinkTransport::Kasa)
    }

    /// A codec for KLAP v2.
    #[must_use]
    pub fn klap() -> Self {
        Self::new(TplinkTransport::Klap)
    }

    /// Forces a family instead of detecting it from the device.
    #[must_use]
    pub fn with_family(mut self, family: TplinkFamily) -> Self {
        self.family = Some(family);
        self
    }

    /// Declares the unit a KLAP energy reading arrives in.
    #[must_use]
    pub fn with_power_unit(mut self, unit: PowerUnit) -> Self {
        self.power_unit = unit;
        self
    }

    /// Adds a `requestTimeMils` field to KLAP requests, which some firmware expects.
    ///
    /// The value is a constant chosen at configuration time, never a clock reading, so the codec
    /// stays pure.
    #[must_use]
    pub fn with_request_time_mils(mut self, millis: Option<i64>) -> Self {
        self.request_time_mils = millis;
        self
    }

    /// Sets the transition duration sent with dimming and colour commands.
    ///
    /// Values above [`MAX_TRANSITION_MS`] are clamped.
    #[must_use]
    pub fn with_transition_ms(mut self, millis: u32) -> Self {
        self.transition_ms = millis.min(MAX_TRANSITION_MS);
        self
    }

    /// The transport this codec speaks.
    #[must_use]
    pub fn transport(&self) -> TplinkTransport {
        self.transport
    }

    /// The forced family, when one was configured.
    #[must_use]
    pub fn family(&self) -> Option<TplinkFamily> {
        self.family
    }

    /// The request documents one poll should send.
    ///
    /// The energy request is omitted once the device has told us it has no meter, so a plug
    /// without energy monitoring costs one round trip per poll rather than two.
    #[must_use]
    pub fn poll_requests(&self, state: &TplinkState) -> Vec<WireRequest> {
        let mut requests = vec![WireRequest {
            purpose: RequestPurpose::Status,
            json: self.status_request(),
        }];
        if state.energy_supported != Some(false) {
            requests.push(WireRequest {
                purpose: RequestPurpose::Energy,
                json: self.energy_request(state),
            });
        }
        requests
    }

    fn status_request(&self) -> String {
        match self.transport {
            TplinkTransport::Kasa => kasa::get_sysinfo_request(),
            TplinkTransport::Klap => self.klap_envelope(klap::METHOD_GET_DEVICE_INFO, None),
        }
    }

    fn energy_request(&self, state: &TplinkState) -> String {
        match self.transport {
            TplinkTransport::Kasa => {
                let module = if state
                    .channels
                    .values()
                    .next()
                    .is_some_and(|channel| channel.family == TplinkFamily::Bulb)
                {
                    kasa::COMMON_EMETER_MODULE
                } else {
                    kasa::EMETER_MODULE
                };
                kasa::emeter_get_realtime_request(module)
            }
            TplinkTransport::Klap => self.klap_envelope(klap::METHOD_GET_ENERGY_USAGE, None),
        }
    }

    /// Builds a KLAP envelope for a compile-time-constant method.
    ///
    /// The fallback exists only so the function is total; the method constants are always safe
    /// identifiers, so it can never be reached.
    fn klap_envelope(&self, method: &str, params: Option<&Value>) -> String {
        klap::request_envelope(method, params, self.request_time_mils)
            .unwrap_or_else(|_| format!("{{\"method\":\"{method}\"}}"))
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(
        &self,
        state: &TplinkState,
        input: TplinkInput,
    ) -> (TplinkState, Vec<TplinkEffect>) {
        match input {
            TplinkInput::Poll { purpose, body } => self.fold_poll(state, purpose, &body),
            TplinkInput::Command {
                key,
                schema,
                payload,
            } => self.fold_command(state, &key, &schema, &payload),
            TplinkInput::CommandReply { plan, body } => self.fold_reply(state, &plan, &body),
            TplinkInput::TransportFailed { purpose, message } => (
                state.clone(),
                vec![TplinkEffect::Diagnostic {
                    code: transport_failure_code(purpose),
                    message: kasa::sanitize_text(&message),
                }],
            ),
        }
    }

    fn fold_poll(
        &self,
        state: &TplinkState,
        purpose: RequestPurpose,
        body: &[u8],
    ) -> (TplinkState, Vec<TplinkEffect>) {
        let mut next = state.clone();
        next.polled = true;

        match purpose {
            RequestPurpose::Status => match self.parse_status(body) {
                Ok(snapshot) => {
                    let effects = self.apply_status(state, &mut next, snapshot);
                    (next, effects)
                }
                Err(failure) => (
                    next,
                    vec![TplinkEffect::Diagnostic {
                        code: "status_unusable",
                        message: kasa::sanitize_text(&failure.to_string()),
                    }],
                ),
            },
            RequestPurpose::Energy => match self.parse_energy(state, body) {
                Ok(reading) => {
                    let effects = self.apply_energy(state, &mut next, reading);
                    (next, effects)
                }
                Err(failure) => {
                    let mut effects = vec![TplinkEffect::Diagnostic {
                        code: "energy_unusable",
                        message: kasa::sanitize_text(&failure.to_string()),
                    }];
                    // A device that refuses the energy query is telling us it has no meter, so
                    // stop asking instead of paying for a failing round trip on every poll.
                    if failure.is_device_refusal() {
                        next.energy_supported = Some(false);
                        effects.push(TplinkEffect::Diagnostic {
                            code: "energy_unsupported",
                            message: "device refused the energy query; no further energy polls"
                                .to_string(),
                        });
                    }
                    (next, effects)
                }
            },
            RequestPurpose::Command => (
                next,
                vec![TplinkEffect::Diagnostic {
                    code: "unexpected_poll_purpose",
                    message: "a command reply is not a poll".to_string(),
                }],
            ),
        }
    }

    fn parse_status(&self, body: &[u8]) -> Result<StatusSnapshot, ParseFailure> {
        match self.transport {
            TplinkTransport::Kasa => self.parse_kasa_status(body),
            TplinkTransport::Klap => self.parse_klap_status(body),
        }
    }

    fn parse_kasa_status(&self, body: &[u8]) -> Result<StatusSnapshot, ParseFailure> {
        let info = kasa::parse_sysinfo(body).map_err(ParseFailure::Kasa)?;
        let shape = kasa::detect_shape(&info);

        let mut channels = Vec::new();
        if shape.is_strip {
            for (index, child) in info.children.iter().enumerate() {
                let index = index as u32;
                if index > MAX_CHANNEL_INDEX {
                    break;
                }
                channels.push((
                    index,
                    ChannelState {
                        family: TplinkFamily::Outlet,
                        child_id: Some(child.id.clone()),
                        on: child.on,
                        ..ChannelState::default()
                    },
                ));
            }
        } else {
            let family = self.family.unwrap_or(kasa_family(&info, shape.is_bulb));
            channels.push((
                0,
                ChannelState {
                    family,
                    child_id: None,
                    on: info.relay_state,
                    brightness: info.brightness,
                    hue: info.hue,
                    saturation: info.saturation,
                    color_temp: info.color_temp,
                    power: None,
                },
            ));
        }

        Ok(StatusSnapshot {
            model: info.model.clone(),
            device_id: info.device_id.clone(),
            channels,
            energy_supported: Some(shape.has_emeter),
        })
    }

    fn parse_klap_status(&self, body: &[u8]) -> Result<StatusSnapshot, ParseFailure> {
        let envelope = klap::parse_response_envelope(body).map_err(ParseFailure::Klap)?;
        if envelope.error_code != 0 {
            return Err(ParseFailure::Device {
                code: envelope.error_code,
            });
        }
        let result = envelope.result.ok_or_else(|| ParseFailure::Shape {
            message: "status reply carries no result object".to_string(),
        })?;

        let device_type = text(&result, "type");
        let family = self
            .family
            .unwrap_or_else(|| klap_family(device_type.as_deref()));
        let channel = ChannelState {
            family,
            child_id: None,
            on: boolean(&result, "device_on"),
            brightness: percent(&result, "brightness"),
            hue: hue(&result, "hue"),
            saturation: percent(&result, "saturation"),
            color_temp: kelvin(&result, "color_temp"),
            power: None,
        };

        Ok(StatusSnapshot {
            model: text(&result, "model"),
            device_id: text(&result, "device_id"),
            channels: vec![(0, channel)],
            energy_supported: None,
        })
    }

    fn parse_energy(
        &self,
        state: &TplinkState,
        body: &[u8],
    ) -> Result<Option<PowerReading>, ParseFailure> {
        match self.transport {
            TplinkTransport::Kasa => {
                let module = if state
                    .channels
                    .values()
                    .next()
                    .is_some_and(|channel| channel.family == TplinkFamily::Bulb)
                {
                    kasa::COMMON_EMETER_MODULE
                } else {
                    kasa::EMETER_MODULE
                };
                let reading = kasa::parse_emeter(body, module).map_err(ParseFailure::Kasa)?;
                Ok(power_reading(
                    reading.power_watts,
                    reading.voltage_volts,
                    reading.current_amps,
                ))
            }
            TplinkTransport::Klap => {
                let envelope = klap::parse_response_envelope(body).map_err(ParseFailure::Klap)?;
                if envelope.error_code != 0 {
                    return Err(ParseFailure::Device {
                        code: envelope.error_code,
                    });
                }
                let Some(result) = envelope.result else {
                    return Ok(None);
                };
                let scale = match self.power_unit {
                    PowerUnit::Milliwatts => 1.0 / 1_000.0,
                    PowerUnit::Watts => 1.0,
                };
                let watts = number(&result, "current_power").map(|raw| raw * scale);
                let volts = number(&result, "voltage")
                    .or_else(|| number(&result, "voltage_mv").map(|raw| raw / 1_000.0));
                let amps = number(&result, "current")
                    .or_else(|| number(&result, "current_ma").map(|raw| raw / 1_000.0));
                Ok(power_reading(watts, volts, amps))
            }
        }
    }

    fn apply_status(
        &self,
        previous: &TplinkState,
        next: &mut TplinkState,
        snapshot: StatusSnapshot,
    ) -> Vec<TplinkEffect> {
        let mut effects = Vec::new();

        next.model = snapshot.model;
        next.device_id = snapshot.device_id;
        if snapshot.energy_supported.is_some() {
            next.energy_supported = snapshot.energy_supported;
        }

        let mut channels = BTreeMap::new();
        for (index, reported) in snapshot.channels {
            let prior = previous.channels.get(&index);
            let merged = ChannelState {
                family: reported.family,
                child_id: reported
                    .child_id
                    .clone()
                    .or_else(|| prior.and_then(|state| state.child_id.clone())),
                on: reported.on.or_else(|| prior.and_then(|state| state.on)),
                brightness: reported
                    .brightness
                    .or_else(|| prior.and_then(|state| state.brightness)),
                hue: reported.hue.or_else(|| prior.and_then(|state| state.hue)),
                saturation: reported
                    .saturation
                    .or_else(|| prior.and_then(|state| state.saturation)),
                color_temp: reported
                    .color_temp
                    .or_else(|| prior.and_then(|state| state.color_temp)),
                power: prior.and_then(|state| state.power),
            };

            let channel = TplinkChannel {
                family: merged.family,
                index,
            };
            if let Ok(key) = channel_key(channel) {
                if prior.is_none() {
                    effects.push(TplinkEffect::MountThing {
                        key: key.clone(),
                        emitted: tags(merged.family.schema_tags()),
                        accepted: tags(merged.family.schema_tags()),
                    });
                }
                emit_channel_facts(prior, &merged, &key, &mut effects);
            }
            channels.insert(index, merged);
        }

        for (index, prior) in &previous.channels {
            if channels.contains_key(index) {
                continue;
            }
            let channel = TplinkChannel {
                family: prior.family,
                index: *index,
            };
            if let Ok(key) = channel_key(channel) {
                effects.push(TplinkEffect::RemoveThing { key });
            }
            if prior.power.is_some() {
                if let Ok(key) = power_key(channel) {
                    effects.push(TplinkEffect::RemoveThing { key });
                }
            }
        }

        next.channels = channels;
        effects
    }

    fn apply_energy(
        &self,
        previous: &TplinkState,
        next: &mut TplinkState,
        reading: Option<PowerReading>,
    ) -> Vec<TplinkEffect> {
        let mut effects = Vec::new();
        let Some((index, prior)) = next.channels.iter().next() else {
            effects.push(TplinkEffect::Diagnostic {
                code: "energy_without_channel",
                message: "an energy reply arrived before any channel was known".to_string(),
            });
            return effects;
        };
        let index = *index;
        let family = prior.family;
        let previous_reading = previous.channels.get(&index).and_then(|state| state.power);
        let channel = TplinkChannel { family, index };
        let Ok(key) = power_key(channel) else {
            return effects;
        };

        match reading {
            Some(reading) => {
                if previous_reading.is_none() {
                    effects.push(TplinkEffect::MountThing {
                        key: key.clone(),
                        emitted: tags(vec![POWER_SCHEMA_TAG]),
                        accepted: Vec::new(),
                    });
                }
                if previous_reading != Some(reading) {
                    effects.push(TplinkEffect::EmitFact {
                        key,
                        schema: tag(POWER_SCHEMA_TAG),
                        payload: reading.payload(),
                    });
                }
                if let Some(state) = next.channels.get_mut(&index) {
                    state.power = Some(reading);
                }
            }
            None => {
                if previous_reading.is_some() {
                    effects.push(TplinkEffect::RemoveThing { key });
                }
                if let Some(state) = next.channels.get_mut(&index) {
                    state.power = None;
                }
            }
        }

        effects
    }

    fn fold_command(
        &self,
        state: &TplinkState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
    ) -> (TplinkState, Vec<TplinkEffect>) {
        let channel = match parse_channel_key(key) {
            Ok(channel) => channel,
            Err(err) => return reject(state, "unknown_thing", err.to_string()),
        };
        let Some(channel_state) = state.channels.get(&channel.index) else {
            return reject(
                state,
                "unknown_thing",
                format!("no channel is mounted at {key}"),
            );
        };
        if channel_state.family != channel.family {
            return reject(
                state,
                "unknown_thing",
                format!("{key} does not name the mounted channel family"),
            );
        }
        if !channel_state.family.handles(schema.as_str()) {
            return reject(
                state,
                "unsupported_schema",
                format!(
                    "a {} channel does not accept {}",
                    channel_state.family.as_str(),
                    schema.as_str()
                ),
            );
        }

        let patch = match parse_command_payload(schema.as_str(), payload) {
            Ok(patch) => patch,
            Err(err) => return reject(state, "invalid_payload", err.to_string()),
        };
        let json = match self.encode_command(channel_state, &patch) {
            Ok(json) => json,
            Err(err) => return reject(state, "encode_failed", err.to_string()),
        };

        let plan = CommandPlan {
            key: key.clone(),
            schema: schema.clone(),
            request: WireRequest {
                purpose: RequestPurpose::Command,
                json,
            },
            patch,
            response: response_payload(schema.as_str(), &patch),
        };
        (state.clone(), vec![TplinkEffect::SendRequest { plan }])
    }

    fn encode_command(
        &self,
        channel: &ChannelState,
        patch: &ChannelPatch,
    ) -> Result<String, AlgebraError> {
        let encode_error = |message: String| AlgebraError::Encode { message };
        match self.transport {
            TplinkTransport::Kasa => match channel.family {
                TplinkFamily::Plug | TplinkFamily::Outlet => {
                    let on = patch.on.ok_or_else(|| {
                        encode_error("a relay command must carry a state".to_string())
                    })?;
                    kasa::set_relay_state_request(on, channel.child_id.as_deref())
                        .map_err(|err| encode_error(err.to_string()))
                }
                TplinkFamily::Dimmer => {
                    if let Some(brightness) = patch.brightness {
                        kasa::dimmer_set_brightness_request(brightness, self.transition_ms)
                            .map_err(|err| encode_error(err.to_string()))
                    } else {
                        let on = patch.on.ok_or_else(|| {
                            encode_error("a dimmer command must carry a state".to_string())
                        })?;
                        Ok(kasa::dimmer_set_switch_state_request(on))
                    }
                }
                TplinkFamily::Bulb => {
                    let transition = BulbTransition {
                        on: patch.on.unwrap_or(true),
                        brightness: patch.brightness.or(channel.brightness),
                        hue: patch.hue,
                        saturation: patch.saturation,
                        color_temp: patch.color_temp,
                        transition_period_ms: self.transition_ms,
                    };
                    let transition = apply_bulb_mode(transition);
                    kasa::bulb_transition_light_state_request(&transition)
                        .map_err(|err| encode_error(err.to_string()))
                }
            },
            TplinkTransport::Klap => {
                let mut params = serde_json::Map::new();
                if let Some(on) = patch.on {
                    params.insert("device_on".to_string(), json!(on));
                }
                if let Some(brightness) = patch.brightness {
                    params.insert("brightness".to_string(), json!(brightness));
                }
                if let Some(hue) = patch.hue {
                    params.insert("hue".to_string(), json!(hue));
                }
                if let Some(saturation) = patch.saturation {
                    params.insert("saturation".to_string(), json!(saturation));
                }
                if let Some(color_temp) = patch.color_temp {
                    params.insert("color_temp".to_string(), json!(color_temp));
                }
                let params = Value::Object(params);
                klap::request_envelope(
                    klap::METHOD_SET_DEVICE_INFO,
                    Some(&params),
                    self.request_time_mils,
                )
                .map_err(|err| encode_error(err.to_string()))
            }
        }
    }

    fn fold_reply(
        &self,
        state: &TplinkState,
        plan: &CommandPlan,
        body: &[u8],
    ) -> (TplinkState, Vec<TplinkEffect>) {
        let acknowledged = match self.transport {
            TplinkTransport::Kasa => {
                kasa::parse_command_ack(body).map_err(|err| ParseFailure::Kasa(err).to_string())
            }
            TplinkTransport::Klap => klap::parse_response_envelope(body)
                .map_err(|err| ParseFailure::Klap(err).to_string())
                .and_then(|envelope| {
                    if envelope.error_code == 0 {
                        Ok(())
                    } else {
                        Err(ParseFailure::Device {
                            code: envelope.error_code,
                        }
                        .to_string())
                    }
                }),
        };
        if let Err(message) = acknowledged {
            return reject(state, "device_rejected", message);
        }

        let Ok(channel) = parse_channel_key(&plan.key) else {
            return reject(
                state,
                "unknown_thing",
                format!("{} is not a channel key", plan.key),
            );
        };

        let mut next = state.clone();
        let mut effects = Vec::new();
        let Some(prior) = next.channels.get(&channel.index).cloned() else {
            return reject(
                state,
                "unknown_thing",
                format!("no channel is mounted at {}", plan.key),
            );
        };

        let mut updated = prior.clone();
        if let Some(on) = plan.patch.on {
            updated.on = Some(on);
        }
        if let Some(brightness) = plan.patch.brightness {
            updated.brightness = Some(brightness);
        }
        if let Some(hue) = plan.patch.hue {
            updated.hue = Some(hue);
        }
        if let Some(saturation) = plan.patch.saturation {
            updated.saturation = Some(saturation);
        }
        if let Some(color_temp) = plan.patch.color_temp {
            updated.color_temp = Some(color_temp);
        }

        emit_channel_facts(Some(&prior), &updated, &plan.key, &mut effects);
        if let Some(slot) = next.channels.get_mut(&channel.index) {
            *slot = updated;
        }

        effects.push(TplinkEffect::Respond {
            key: plan.key.clone(),
            schema: plan.schema.clone(),
            payload: plan.response.clone(),
        });
        (next, effects)
    }
}

fn transport_failure_code(purpose: RequestPurpose) -> &'static str {
    match purpose {
        RequestPurpose::Status => "status_transport_failed",
        RequestPurpose::Energy => "energy_transport_failed",
        RequestPurpose::Command => "command_transport_failed",
    }
}

fn reject(
    state: &TplinkState,
    code: &'static str,
    message: impl Into<String>,
) -> (TplinkState, Vec<TplinkEffect>) {
    (
        state.clone(),
        vec![TplinkEffect::Rejected {
            code,
            message: kasa::sanitize_text(&message.into()),
        }],
    )
}

/// Builds a schema tag from one of this module's compile-time constants.
///
/// Every caller passes a literal from the tag constants above, all of which satisfy
/// `SchemaTag`'s grammar; `codec_schema_tags_are_all_valid` pins that, so the `expect` can
/// never fire.
fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("every tag this module uses is a static, valid schema tag")
}

fn tags(raw: Vec<&'static str>) -> Vec<SchemaTag> {
    raw.into_iter().map(tag).collect()
}

fn text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(kasa::sanitize_text)
        .filter(|text| !text.is_empty())
}

fn number(value: &Value, key: &str) -> Option<f64> {
    value
        .get(key)
        .and_then(Value::as_f64)
        .filter(|number| number.is_finite())
}

fn boolean(value: &Value, key: &str) -> Option<bool> {
    match value.get(key) {
        Some(Value::Bool(flag)) => Some(*flag),
        Some(Value::Number(raw)) => raw.as_i64().map(|number| number != 0),
        _ => None,
    }
}

fn percent(value: &Value, key: &str) -> Option<u8> {
    let raw = value.get(key)?.as_i64()?;
    if !(0..=i64::from(kasa::MAX_PERCENT)).contains(&raw) {
        return None;
    }
    Some(raw as u8)
}

fn hue(value: &Value, key: &str) -> Option<u16> {
    let raw = value.get(key)?.as_i64()?;
    if !(0..=i64::from(kasa::MAX_HUE_DEGREES)).contains(&raw) {
        return None;
    }
    Some(raw as u16)
}

fn kelvin(value: &Value, key: &str) -> Option<u16> {
    let raw = value.get(key)?.as_i64()?;
    if !(0..=i64::from(u16::MAX)).contains(&raw) {
        return None;
    }
    Some(raw as u16)
}

fn round3(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

fn power_reading(
    watts: Option<f64>,
    volts: Option<f64>,
    amps: Option<f64>,
) -> Option<PowerReading> {
    let watts = watts.filter(|value| *value >= 0.0 && *value <= kasa::MAX_POWER_WATTS)?;
    Some(PowerReading {
        watts: round3(watts),
        volts: volts
            .filter(|value| *value >= 0.0 && *value <= kasa::MAX_VOLTAGE_VOLTS)
            .map(round3),
        amps: amps
            .filter(|value| *value >= 0.0 && *value <= kasa::MAX_CURRENT_AMPS)
            .map(round3),
    })
}

fn kasa_family(info: &KasaSysInfo, is_bulb: bool) -> TplinkFamily {
    if is_bulb {
        TplinkFamily::Bulb
    } else if info.brightness.is_some() {
        TplinkFamily::Dimmer
    } else {
        TplinkFamily::Plug
    }
}

fn klap_family(device_type: Option<&str>) -> TplinkFamily {
    let upper = device_type.unwrap_or_default().to_ascii_uppercase();
    if upper.contains("BULB") {
        TplinkFamily::Bulb
    } else {
        TplinkFamily::Plug
    }
}

/// Applies the Kasa bulb mode rule: a colour command must clear the colour temperature and a
/// white command must clear hue and saturation, otherwise the bulb keeps the previous mode.
fn apply_bulb_mode(transition: BulbTransition) -> BulbTransition {
    let mut out = transition;
    if out.hue.is_some() || out.saturation.is_some() {
        out.color_temp = Some(0);
    } else if out.color_temp.is_some() {
        out.hue = Some(0);
        out.saturation = Some(0);
    }
    out
}

/// Validates one command payload and turns it into a state patch.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the schema is not a command schema this adapter
/// accepts, or when the payload is missing a required field or carries a value outside its
/// documented range. Nothing is clamped: an out-of-range request is refused rather than quietly
/// reinterpreted.
pub fn parse_command_payload(tag: &str, payload: &Value) -> Result<ChannelPatch, AlgebraError> {
    let unsupported = |message: String| AlgebraError::UnsupportedCommand { message };
    match tag {
        SWITCH_SCHEMA_TAG | OUTLET_SCHEMA_TAG => {
            let on = payload
                .get("on")
                .and_then(Value::as_bool)
                .ok_or_else(|| unsupported("payload must carry a boolean 'on'".to_string()))?;
            Ok(ChannelPatch {
                on: Some(on),
                ..ChannelPatch::default()
            })
        }
        BRIGHTNESS_SCHEMA_TAG => {
            let level = payload
                .get("level")
                .and_then(Value::as_f64)
                .filter(|level| level.is_finite())
                .ok_or_else(|| unsupported("payload must carry a numeric 'level'".to_string()))?;
            if !(0.0..=1.0).contains(&level) {
                return Err(unsupported(
                    "brightness level must be within 0.0..=1.0".to_string(),
                ));
            }
            let percent = (level * 100.0).round().clamp(0.0, 100.0) as u8;
            // Both protocols need the relay state alongside a brightness, so a brightness
            // command asserts it rather than leaving the light off at the new level.
            Ok(ChannelPatch {
                on: Some(percent > 0),
                brightness: Some(percent),
                ..ChannelPatch::default()
            })
        }
        COLOR_SCHEMA_TAG => {
            let hue = payload
                .get("hue")
                .and_then(Value::as_f64)
                .filter(|value| value.is_finite())
                .ok_or_else(|| unsupported("payload must carry a numeric 'hue'".to_string()))?;
            if !(0.0..=f64::from(kasa::MAX_HUE_DEGREES)).contains(&hue) {
                return Err(unsupported("hue must be within 0..=360".to_string()));
            }
            let saturation = payload
                .get("saturation")
                .and_then(Value::as_f64)
                .filter(|value| value.is_finite())
                .ok_or_else(|| {
                    unsupported("payload must carry a numeric 'saturation'".to_string())
                })?;
            if !(0.0..=1.0).contains(&saturation) {
                return Err(unsupported(
                    "saturation must be within 0.0..=1.0".to_string(),
                ));
            }
            Ok(ChannelPatch {
                hue: Some(hue.round() as u16),
                saturation: Some((saturation * 100.0).round().clamp(0.0, 100.0) as u8),
                ..ChannelPatch::default()
            })
        }
        COLOR_TEMP_SCHEMA_TAG => {
            if let Some(kelvin) = payload.get("kelvin").and_then(Value::as_i64) {
                if !(i64::from(MIN_COLOR_TEMP_KELVIN)..=i64::from(MAX_COLOR_TEMP_KELVIN))
                    .contains(&kelvin)
                {
                    return Err(unsupported(format!(
                        "kelvin must be within {MIN_COLOR_TEMP_KELVIN}..={MAX_COLOR_TEMP_KELVIN}"
                    )));
                }
                return Ok(ChannelPatch {
                    color_temp: Some(kelvin as u16),
                    ..ChannelPatch::default()
                });
            }
            let mireds = payload
                .get("mireds")
                .and_then(Value::as_i64)
                .filter(|mireds| (50..=1_000).contains(mireds))
                .ok_or_else(|| {
                    unsupported("payload must carry 'kelvin' or 'mireds'".to_string())
                })?;
            let kelvin = (1_000_000.0 / mireds as f64).round().clamp(
                f64::from(MIN_COLOR_TEMP_KELVIN),
                f64::from(MAX_COLOR_TEMP_KELVIN),
            ) as u16;
            Ok(ChannelPatch {
                color_temp: Some(kelvin),
                ..ChannelPatch::default()
            })
        }
        other => Err(unsupported(format!(
            "schema {other} is not a command this adapter accepts"
        ))),
    }
}

/// The normalized payload a command is answered with.
#[must_use]
pub fn response_payload(tag: &str, patch: &ChannelPatch) -> Value {
    match tag {
        SWITCH_SCHEMA_TAG | OUTLET_SCHEMA_TAG => json!({ "on": patch.on.unwrap_or(false) }),
        BRIGHTNESS_SCHEMA_TAG => json!({
            "level": f64::from(patch.brightness.unwrap_or_default()) / 100.0
        }),
        COLOR_SCHEMA_TAG => json!({
            "hue": patch.hue.unwrap_or_default(),
            "saturation": f64::from(patch.saturation.unwrap_or_default()) / 100.0
        }),
        COLOR_TEMP_SCHEMA_TAG => json!({ "kelvin": patch.color_temp.unwrap_or_default() }),
        _ => json!({ "ok": true }),
    }
}

/// Pushes one Fact per schema whose value changed.
fn emit_channel_facts(
    previous: Option<&ChannelState>,
    next: &ChannelState,
    key: &ThingKey,
    effects: &mut Vec<TplinkEffect>,
) {
    if let Some(on) = next.on {
        if previous.and_then(|state| state.on) != Some(on) {
            effects.push(TplinkEffect::EmitFact {
                key: key.clone(),
                schema: tag(next.family.state_schema_tag()),
                payload: json!({ "on": on }),
            });
        }
    }

    if next.family.handles(BRIGHTNESS_SCHEMA_TAG) {
        if let Some(brightness) = next.brightness {
            if previous.and_then(|state| state.brightness) != Some(brightness) {
                effects.push(TplinkEffect::EmitFact {
                    key: key.clone(),
                    schema: tag(BRIGHTNESS_SCHEMA_TAG),
                    payload: json!({ "level": f64::from(brightness) / 100.0 }),
                });
            }
        }
    }

    if next.family.handles(COLOR_SCHEMA_TAG) {
        if let (Some(hue), Some(saturation)) = (next.hue, next.saturation) {
            let unchanged = previous.is_some_and(|state| {
                state.hue == Some(hue) && state.saturation == Some(saturation)
            });
            if !unchanged {
                effects.push(TplinkEffect::EmitFact {
                    key: key.clone(),
                    schema: tag(COLOR_SCHEMA_TAG),
                    payload: json!({
                        "hue": hue,
                        "saturation": f64::from(saturation) / 100.0
                    }),
                });
            }
        }
    }

    if next.family.handles(COLOR_TEMP_SCHEMA_TAG) {
        if let Some(color_temp) = next.color_temp {
            let kelvin = u32::from(color_temp);
            if (MIN_COLOR_TEMP_KELVIN..=MAX_COLOR_TEMP_KELVIN).contains(&kelvin)
                && previous.and_then(|state| state.color_temp) != Some(color_temp)
            {
                effects.push(TplinkEffect::EmitFact {
                    key: key.clone(),
                    schema: tag(COLOR_TEMP_SCHEMA_TAG),
                    payload: json!({ "kelvin": kelvin }),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("valid test key")
    }

    fn schema(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("valid test tag")
    }

    fn poll(
        codec: &TplinkCodec,
        state: &TplinkState,
        purpose: RequestPurpose,
        body: &str,
    ) -> (TplinkState, Vec<TplinkEffect>) {
        codec.reduce(
            state,
            TplinkInput::Poll {
                purpose,
                body: body.as_bytes().to_vec(),
            },
        )
    }

    fn fact_keys(effects: &[TplinkEffect]) -> Vec<(String, String)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                TplinkEffect::EmitFact { key, schema, .. } => {
                    Some((key.as_str().to_string(), schema.as_str().to_string()))
                }
                _ => None,
            })
            .collect()
    }

    const KASA_PLUG: &str = r#"{"system":{"get_sysinfo":{
        "deviceId":"8006ABCDEF","model":"HS110","type":"IOT.SMARTPLUGSWITCH",
        "relay_state":1,"feature":"ENE","err_code":0}}}"#;

    const KASA_EMETER: &str =
        r#"{"emeter":{"get_realtime":{"power":30.4,"voltage":121.5,"current":0.25,"err_code":0}}}"#;

    #[test]
    fn keys_round_trip_and_reject_escapes() {
        let channel = TplinkChannel {
            family: TplinkFamily::Bulb,
            index: 3,
        };
        let built = channel_key(channel).unwrap();
        assert_eq!(built.as_str(), "bulb/3");
        assert_eq!(parse_channel_key(&built).unwrap(), channel);
        assert_eq!(power_key(channel).unwrap().as_str(), "bulb/3/power");
        assert_eq!(
            parse_power_key(&power_key(channel).unwrap()).unwrap(),
            channel
        );

        assert!(parse_channel_key(&key("bulb/03")).is_err());
        assert!(parse_channel_key(&key("bulb/32")).is_err());
        assert!(parse_channel_key(&key("bulb")).is_err());
        assert!(parse_channel_key(&key("bulb/3/extra")).is_err());
        assert!(parse_channel_key(&key("lamp/0")).is_err());
        assert!(parse_channel_key(&key("bulb/-1")).is_err());
        assert!(parse_power_key(&key("bulb/3/watts")).is_err());
        assert!(channel_key(TplinkChannel {
            family: TplinkFamily::Plug,
            index: MAX_CHANNEL_INDEX + 1
        })
        .is_err());
    }

    #[test]
    fn a_kasa_plug_poll_mounts_and_emits() {
        let codec = TplinkCodec::kasa();
        let (state, effects) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            KASA_PLUG,
        );

        assert!(state.polled);
        assert_eq!(state.model.as_deref(), Some("HS110"));
        assert_eq!(state.channels.len(), 1);
        assert_eq!(state.channels[&0].family, TplinkFamily::Plug);
        assert_eq!(state.channels[&0].on, Some(true));
        assert_eq!(state.energy_supported, Some(true));

        assert!(matches!(
            effects[0],
            TplinkEffect::MountThing { ref key, .. } if key.as_str() == "switch/0"
        ));
        assert_eq!(
            fact_keys(&effects),
            vec![("switch/0".to_string(), "switch@1".to_string())]
        );
    }

    #[test]
    fn an_unchanged_poll_emits_nothing_and_replays_exactly() {
        let codec = TplinkCodec::kasa();
        let (first, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            KASA_PLUG,
        );
        let (second, effects) = poll(&codec, &first, RequestPurpose::Status, KASA_PLUG);
        assert_eq!(second, first);
        assert!(effects.is_empty());

        // Replaying the same input from the same state is the same function.
        let replay = poll(&codec, &first, RequestPurpose::Status, KASA_PLUG);
        assert_eq!(replay, (second, effects));
    }

    #[test]
    fn a_kasa_strip_becomes_outlet_channels() {
        let codec = TplinkCodec::kasa();
        let body = r#"{"system":{"get_sysinfo":{"model":"HS300","type":"IOT.SMARTPLUGSWITCH",
            "children":[{"id":"8006A1","state":1},{"id":"8006A2","state":0}],"err_code":0}}}"#;
        let (state, effects) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );

        assert_eq!(state.channels.len(), 2);
        assert_eq!(state.channels[&0].family, TplinkFamily::Outlet);
        assert_eq!(state.channels[&0].child_id.as_deref(), Some("8006A1"));
        assert_eq!(state.channels[&1].on, Some(false));
        assert_eq!(
            fact_keys(&effects),
            vec![
                ("outlet/0".to_string(), "outlet@1".to_string()),
                ("outlet/1".to_string(), "outlet@1".to_string()),
            ]
        );
    }

    #[test]
    fn a_kasa_bulb_poll_emits_every_surface_it_reports() {
        let codec = TplinkCodec::kasa();
        let body = r#"{"system":{"get_sysinfo":{"model":"LB130","type":"IOT.SMARTBULB",
            "relay_state":1,"brightness":75,"hue":240,"saturation":50,"color_temp":2700,
            "err_code":0}}}"#;
        let (state, effects) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );

        assert_eq!(state.channels[&0].family, TplinkFamily::Bulb);
        let mut emitted = fact_keys(&effects);
        emitted.sort();
        assert_eq!(
            emitted,
            vec![
                ("bulb/0".to_string(), "brightness@1".to_string()),
                ("bulb/0".to_string(), "color@1".to_string()),
                ("bulb/0".to_string(), "color_temp@1".to_string()),
                ("bulb/0".to_string(), "switch@1".to_string()),
            ]
        );
    }

    #[test]
    fn a_kasa_dimmer_is_detected_from_brightness() {
        let codec = TplinkCodec::kasa();
        let body = r#"{"system":{"get_sysinfo":{"model":"HS220","type":"IOT.SMARTPLUGSWITCH",
            "relay_state":1,"brightness":40,"err_code":0}}}"#;
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );
        assert_eq!(state.channels[&0].family, TplinkFamily::Dimmer);
    }

    #[test]
    fn energy_mounts_its_own_thing_and_rounds() {
        let codec = TplinkCodec::kasa();
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            KASA_PLUG,
        );
        let (state, effects) = poll(&codec, &state, RequestPurpose::Energy, KASA_EMETER);

        assert_eq!(
            state.channels[&0].power,
            Some(PowerReading {
                watts: 30.4,
                volts: Some(121.5),
                amps: Some(0.25)
            })
        );
        assert!(matches!(
            effects[0],
            TplinkEffect::MountThing { ref key, .. } if key.as_str() == "switch/0/power"
        ));
        assert_eq!(
            fact_keys(&effects),
            vec![("switch/0/power".to_string(), "power@1".to_string())]
        );

        // An identical reading emits nothing.
        let (_, effects) = poll(&codec, &state, RequestPurpose::Energy, KASA_EMETER);
        assert!(effects.is_empty());
    }

    #[test]
    fn a_device_without_a_meter_stops_being_polled_for_energy() {
        let codec = TplinkCodec::kasa();
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            KASA_PLUG,
        );
        assert_eq!(codec.poll_requests(&state).len(), 2);

        let (state, effects) = poll(
            &codec,
            &state,
            RequestPurpose::Energy,
            r#"{"emeter":{"get_realtime":{"err_code":-1}}}"#,
        );
        assert_eq!(state.energy_supported, Some(false));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            TplinkEffect::Diagnostic {
                code: "energy_unsupported",
                ..
            }
        )));
        assert_eq!(codec.poll_requests(&state).len(), 1);
    }

    #[test]
    fn a_vanished_channel_is_removed_with_its_reading() {
        let codec = TplinkCodec::kasa();
        let strip = r#"{"system":{"get_sysinfo":{"model":"HS300","type":"IOT.SMARTPLUGSWITCH",
            "children":[{"id":"8006A1","state":1},{"id":"8006A2","state":0}],"err_code":0}}}"#;
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            strip,
        );
        let (state, _) = poll(&codec, &state, RequestPurpose::Energy, KASA_EMETER);

        let smaller = r#"{"system":{"get_sysinfo":{"model":"HS300","type":"IOT.SMARTPLUGSWITCH",
            "children":[{"id":"8006A1","state":1}],"err_code":0}}}"#;
        let (state, effects) = poll(&codec, &state, RequestPurpose::Status, smaller);
        assert_eq!(state.channels.len(), 1);
        let removed: Vec<String> = effects
            .iter()
            .filter_map(|effect| match effect {
                TplinkEffect::RemoveThing { key } => Some(key.as_str().to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(removed, vec!["outlet/1".to_string()]);
    }

    #[test]
    fn an_unusable_status_reply_is_a_diagnostic_not_a_wipe() {
        let codec = TplinkCodec::kasa();
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            KASA_PLUG,
        );
        let (next, effects) = poll(&codec, &state, RequestPurpose::Status, "not json");
        assert_eq!(next.channels, state.channels);
        assert!(matches!(
            effects[0],
            TplinkEffect::Diagnostic {
                code: "status_unusable",
                ..
            }
        ));
    }

    #[test]
    fn a_kasa_relay_command_is_encoded_and_acknowledged() {
        let codec = TplinkCodec::kasa();
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            KASA_PLUG,
        );

        let (next, effects) = codec.reduce(
            &state,
            TplinkInput::Command {
                key: key("switch/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
            },
        );
        assert_eq!(next, state);
        let plan = match &effects[0] {
            TplinkEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        assert_eq!(
            plan.request.json,
            r#"{"system":{"set_relay_state":{"state":0}}}"#
        );
        assert_eq!(plan.response, json!({ "on": false }));

        let (next, effects) = codec.reduce(
            &state,
            TplinkInput::CommandReply {
                plan,
                body: br#"{"system":{"set_relay_state":{"err_code":0}}}"#.to_vec(),
            },
        );
        assert_eq!(next.channels[&0].on, Some(false));
        assert_eq!(
            fact_keys(&effects),
            vec![("switch/0".to_string(), "switch@1".to_string())]
        );
        assert!(matches!(
            effects.last(),
            Some(TplinkEffect::Respond { schema, payload, .. })
                if schema.as_str() == "switch@1" && payload == &json!({ "on": false })
        ));
    }

    #[test]
    fn a_strip_outlet_command_carries_its_child_id() {
        let codec = TplinkCodec::kasa();
        let strip = r#"{"system":{"get_sysinfo":{"model":"HS300","type":"IOT.SMARTPLUGSWITCH",
            "children":[{"id":"8006A1","state":1},{"id":"8006A2","state":0}],"err_code":0}}}"#;
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            strip,
        );
        let (_, effects) = codec.reduce(
            &state,
            TplinkInput::Command {
                key: key("outlet/1"),
                schema: schema(OUTLET_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        match &effects[0] {
            TplinkEffect::SendRequest { plan } => assert_eq!(
                plan.request.json,
                r#"{"context":{"child_ids":["8006A2"]},"system":{"set_relay_state":{"state":1}}}"#
            ),
            other => panic!("expected a send request, got {other:?}"),
        }
    }

    #[test]
    fn a_bulb_colour_command_clears_the_white_mode() {
        let codec = TplinkCodec::kasa();
        let body = r#"{"system":{"get_sysinfo":{"model":"LB130","type":"IOT.SMARTBULB",
            "relay_state":1,"brightness":75,"hue":240,"saturation":50,"color_temp":2700,
            "err_code":0}}}"#;
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );

        let (_, effects) = codec.reduce(
            &state,
            TplinkInput::Command {
                key: key("bulb/0"),
                schema: schema(COLOR_SCHEMA_TAG),
                payload: json!({ "hue": 120.0, "saturation": 0.5 }),
            },
        );
        let plan = match &effects[0] {
            TplinkEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        let parsed: Value = serde_json::from_str(&plan.request.json).unwrap();
        let params = &parsed["smartlife.iot.smartbulb.lightingservice"]["transition_light_state"];
        assert_eq!(params["hue"], json!(120));
        assert_eq!(params["saturation"], json!(50));
        assert_eq!(params["color_temp"], json!(0));
        // Brightness is carried over so the bulb does not fall back to its default.
        assert_eq!(params["brightness"], json!(75));
        assert_eq!(params["on_off"], json!(1));
    }

    #[test]
    fn commands_are_refused_for_the_wrong_family_schema_or_thing() {
        let codec = TplinkCodec::kasa();
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            KASA_PLUG,
        );

        for (key_raw, schema_raw, expected) in [
            ("switch/0", BRIGHTNESS_SCHEMA_TAG, "unsupported_schema"),
            ("switch/1", SWITCH_SCHEMA_TAG, "unknown_thing"),
            ("bulb/0", SWITCH_SCHEMA_TAG, "unknown_thing"),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                TplinkInput::Command {
                    key: key(key_raw),
                    schema: schema(schema_raw),
                    payload: json!({ "on": true, "level": 0.5 }),
                },
            );
            assert!(
                matches!(&effects[0], TplinkEffect::Rejected { code, .. } if *code == expected),
                "{key_raw} {schema_raw} produced {effects:?}"
            );
        }
    }

    #[test]
    fn command_payloads_are_validated_not_clamped() {
        assert!(parse_command_payload(SWITCH_SCHEMA_TAG, &json!({ "on": true })).is_ok());
        assert!(parse_command_payload(SWITCH_SCHEMA_TAG, &json!({ "on": "yes" })).is_err());
        assert!(parse_command_payload(SWITCH_SCHEMA_TAG, &json!({})).is_err());

        let patch =
            parse_command_payload(BRIGHTNESS_SCHEMA_TAG, &json!({ "level": 0.255 })).unwrap();
        assert_eq!(patch.brightness, Some(26));
        assert_eq!(patch.on, Some(true));
        let patch = parse_command_payload(BRIGHTNESS_SCHEMA_TAG, &json!({ "level": 0.0 })).unwrap();
        assert_eq!(patch.on, Some(false));
        assert!(parse_command_payload(BRIGHTNESS_SCHEMA_TAG, &json!({ "level": 1.5 })).is_err());
        assert!(parse_command_payload(BRIGHTNESS_SCHEMA_TAG, &json!({ "level": -0.1 })).is_err());

        let patch = parse_command_payload(
            COLOR_SCHEMA_TAG,
            &json!({ "hue": 359.6, "saturation": 1.0 }),
        )
        .unwrap();
        assert_eq!(patch.hue, Some(360));
        assert_eq!(patch.saturation, Some(100));
        assert!(parse_command_payload(
            COLOR_SCHEMA_TAG,
            &json!({ "hue": 400.0, "saturation": 1.0 })
        )
        .is_err());

        let patch =
            parse_command_payload(COLOR_TEMP_SCHEMA_TAG, &json!({ "kelvin": 4000 })).unwrap();
        assert_eq!(patch.color_temp, Some(4000));
        let patch =
            parse_command_payload(COLOR_TEMP_SCHEMA_TAG, &json!({ "mireds": 250 })).unwrap();
        assert_eq!(patch.color_temp, Some(4000));
        assert!(parse_command_payload(COLOR_TEMP_SCHEMA_TAG, &json!({ "kelvin": 100 })).is_err());
        assert!(parse_command_payload(POWER_SCHEMA_TAG, &json!({ "watts": 1.0 })).is_err());
    }

    #[test]
    fn a_klap_poll_reads_a_smart_envelope() {
        let codec = TplinkCodec::klap();
        let body = r#"{"error_code":0,"result":{"device_id":"8022A1","model":"P100",
            "type":"SMART.TAPOPLUG","device_on":true,"brightness":50,"hue":10,"saturation":20,
            "color_temp":0}}"#;
        let (state, effects) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );
        assert_eq!(state.channels[&0].family, TplinkFamily::Plug);
        assert_eq!(state.channels[&0].on, Some(true));
        assert_eq!(state.energy_supported, None);
        // A plug family does not publish the lighting fields it happened to receive.
        assert_eq!(
            fact_keys(&effects),
            vec![("switch/0".to_string(), "switch@1".to_string())]
        );

        let (state, _) = poll(
            &codec,
            &state,
            RequestPurpose::Energy,
            r#"{"error_code":0,"result":{"current_power":3129,"voltage_mv":121500,"current_ma":250}}"#,
        );
        assert_eq!(
            state.channels[&0].power,
            Some(PowerReading {
                watts: 3.129,
                volts: Some(121.5),
                amps: Some(0.25)
            })
        );
    }

    #[test]
    fn a_klap_bulb_is_detected_from_its_type() {
        let codec = TplinkCodec::klap();
        let body = r#"{"error_code":0,"result":{"model":"L530","type":"SMART.TAPOBULB",
            "device_on":true,"brightness":80,"hue":200,"saturation":80,"color_temp":0}}"#;
        let (state, effects) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );
        assert_eq!(state.channels[&0].family, TplinkFamily::Bulb);
        let mut emitted = fact_keys(&effects);
        emitted.sort();
        assert_eq!(
            emitted,
            vec![
                ("bulb/0".to_string(), "brightness@1".to_string()),
                ("bulb/0".to_string(), "color@1".to_string()),
                ("bulb/0".to_string(), "switch@1".to_string()),
            ]
        );
    }

    #[test]
    fn a_klap_command_becomes_a_set_device_info_envelope() {
        let codec = TplinkCodec::klap();
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            r#"{"error_code":0,"result":{"model":"P100","type":"SMART.TAPOPLUG","device_on":false}}"#,
        );
        let (_, effects) = codec.reduce(
            &state,
            TplinkInput::Command {
                key: key("switch/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        match &effects[0] {
            TplinkEffect::SendRequest { plan } => assert_eq!(
                plan.request.json,
                r#"{"method":"set_device_info","params":{"device_on":true}}"#
            ),
            other => panic!("expected a send request, got {other:?}"),
        }
    }

    #[test]
    fn a_rejected_device_reply_does_not_change_state() {
        let codec = TplinkCodec::klap();
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            r#"{"error_code":0,"result":{"model":"P100","type":"SMART.TAPOPLUG","device_on":false}}"#,
        );
        let (_, effects) = codec.reduce(
            &state,
            TplinkInput::Command {
                key: key("switch/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        );
        let plan = match &effects[0] {
            TplinkEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        let (next, effects) = codec.reduce(
            &state,
            TplinkInput::CommandReply {
                plan,
                body: br#"{"error_code":-1501}"#.to_vec(),
            },
        );
        assert_eq!(next, state);
        assert!(matches!(
            &effects[0],
            TplinkEffect::Rejected {
                code: "device_rejected",
                ..
            }
        ));
    }

    #[test]
    fn transport_failures_become_sanitized_diagnostics() {
        let codec = TplinkCodec::kasa();
        let (state, effects) = codec.reduce(
            &TplinkState::default(),
            TplinkInput::TransportFailed {
                purpose: RequestPurpose::Status,
                message: "connect failed\nfor 192.168.0.20".to_string(),
            },
        );
        assert_eq!(state, TplinkState::default());
        match &effects[0] {
            TplinkEffect::Diagnostic { code, message } => {
                assert_eq!(*code, "status_transport_failed");
                assert!(!message.contains('\n'));
            }
            other => panic!("expected a diagnostic, got {other:?}"),
        }
    }

    #[test]
    fn every_schema_tag_this_module_uses_validates() {
        for raw in [
            SWITCH_SCHEMA_TAG,
            OUTLET_SCHEMA_TAG,
            BRIGHTNESS_SCHEMA_TAG,
            COLOR_SCHEMA_TAG,
            COLOR_TEMP_SCHEMA_TAG,
            POWER_SCHEMA_TAG,
        ] {
            assert_eq!(
                SchemaTag::new(raw).expect("declared tag is valid").as_str(),
                raw
            );
        }
        for family in [
            TplinkFamily::Plug,
            TplinkFamily::Outlet,
            TplinkFamily::Dimmer,
            TplinkFamily::Bulb,
        ] {
            for raw in family.schema_tags() {
                assert!(SchemaTag::new(raw).is_ok(), "{raw} must validate");
                assert!(family.handles(raw));
            }
        }
    }

    #[test]
    fn critical_tags_are_the_barrier_surfaces() {
        assert!(is_critical_schema_tag("cover@1"));
        assert!(is_critical_schema_tag("lock@1"));
        assert!(is_critical_schema_tag("valve@1"));
        assert!(is_critical_schema_tag("alarm@1"));
        assert!(!is_critical_schema_tag(SWITCH_SCHEMA_TAG));
        assert!(!is_critical_schema_tag(POWER_SCHEMA_TAG));
    }

    #[test]
    fn poll_requests_are_built_from_literals_only() {
        let kasa = TplinkCodec::kasa();
        let requests = kasa.poll_requests(&TplinkState::default());
        assert_eq!(requests[0].json, r#"{"system":{"get_sysinfo":{}}}"#);
        assert_eq!(requests[1].json, r#"{"emeter":{"get_realtime":{}}}"#);

        let klap = TplinkCodec::klap().with_request_time_mils(Some(1_700_000_000_000));
        let requests = klap.poll_requests(&TplinkState::default());
        assert_eq!(
            requests[0].json,
            r#"{"method":"get_device_info","requestTimeMils":1700000000000}"#
        );
        assert_eq!(
            requests[1].json,
            r#"{"method":"get_energy_usage","requestTimeMils":1700000000000}"#
        );
    }

    #[test]
    fn a_bulb_uses_the_common_emeter_module() {
        let codec = TplinkCodec::kasa();
        let body = r#"{"system":{"get_sysinfo":{"model":"LB130","type":"IOT.SMARTBULB",
            "relay_state":1,"brightness":10,"feature":"ENE","err_code":0}}}"#;
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );
        let requests = codec.poll_requests(&state);
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[1].json,
            r#"{"smartlife.iot.common.emeter":{"get_realtime":{}}}"#
        );
    }

    #[test]
    fn a_bulb_without_a_meter_is_not_polled_for_energy() {
        let codec = TplinkCodec::kasa();
        let body = r#"{"system":{"get_sysinfo":{"model":"LB130","type":"IOT.SMARTBULB",
            "relay_state":1,"brightness":10,"err_code":0}}}"#;
        let (state, _) = poll(
            &codec,
            &TplinkState::default(),
            RequestPurpose::Status,
            body,
        );
        assert_eq!(state.energy_supported, Some(false));
        assert_eq!(codec.poll_requests(&state).len(), 1);
    }
}
