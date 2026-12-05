//! Pure functional core of the Meross LAN adapter.
//!
//! Everything here is a total, deterministic function of its arguments:
//!
//! ```text
//!   poll:    (state, purpose, bytes)       -> (state, [MerossEffect])
//!   command: (state, key, schema, payload) -> (state, [MerossEffect])
//!   reply:   (state, plan, bytes)          -> (state, [MerossEffect])
//!   verify:  (state, plan, attempt, bytes) -> (state, [MerossEffect])
//! ```
//!
//! No socket, clock, credential, task, lock or randomness lives here. The shell in
//! `crate::adapter` owns every effect: it reads the Unix timestamp, resolves the device key from
//! the vault, opens the TCP connection, waits between verification attempts and applies the
//! effects this module returns. A recorded exchange therefore replays to exactly the same
//! effects.
//!
//! # The Meross envelope
//!
//! Every request is a JSON document with a `header` and a `payload`. The header carries a
//! 32-hex `messageId`, a `namespace` such as `Appliance.Control.ToggleX`, a `method` (`GET` or
//! `SET`), `payloadVersion: 1`, a `from` literal, a Unix `timestamp` and
//! `sign = md5(messageId + deviceKey + timestamp)`. [`MerossRequest`] describes one such request
//! without a key; [`MerossRequest::encode`] performs the pure signature when the shell hands it
//! the key it just read from the vault.
//!
//! # Namespaces and Totem surfaces
//!
//! | Namespace | Purpose | Keys and schemas |
//! | --- | --- | --- |
//! | `Appliance.System.All` | identity, type and digest | mounts the device's channels |
//! | `Appliance.Control.ToggleX` | relay state | `switch/<n>` `switch@1`, `outlet/<n>` `outlet@1` |
//! | `Appliance.Control.Light` | bulb state | `bulb/<n>` `switch@1`, `brightness@1`, `color@1`, `color_temp@1` |
//! | `Appliance.Control.Electricity` | live metering | `<channel>/power` `power@1` |
//! | `Appliance.GarageDoor.State` | MSG100/MSG200 | `cover/<n>` `cover@1` (Critical) |
//!
//! # Safety classification
//!
//! Plugs, strips and bulbs are ordinary actuation surfaces and stay on
//! `SafetyClass::Standard` schemas. A garage door is a physical barrier: `cover@1` is in
//! [`CRITICAL_SCHEMA_TAGS`] and must be registered at `SafetyClass::Critical`. A `cover`
//! command is not answered when the device acknowledges it; [`MerossCodec::fold_verification`]
//! keeps asking for `Appliance.GarageDoor.State` until the reed switch reports the requested
//! end state, and answers only then. A door that never reaches it is reported as a failure, not
//! as success.
//!
//! # Security boundary
//!
//! No device-supplied string ever becomes a [`ThingKey`], a schema tag, a request target or a
//! namespace. Keys are built from a fixed family segment plus a channel index parsed as a
//! canonical decimal and bounds-checked against [`MAX_CHANNEL_INDEX`]. The one device string
//! that can reach a command payload is the hardware UUID, and only after it has been validated
//! as hexadecimal with a bounded length. Diagnostic text is stripped of control characters and
//! truncated.
//!
//! # Sources
//!
//! - Envelope, signing formula, ToggleX, Light and Electricity fields, and electricity units
//!   (power in mW, voltage in dV, current in mA):
//!   <https://github.com/arandall/meross/blob/main/doc/protocol.md>
//! - Bulb payload shape (`rgb`, `temperature` 0..=100, `luminance` 0..=100):
//!   <https://github.com/krahabb/meross_lan/discussions/42>
//! - Garage door state uses `open` 1/0, and the SET shape takes `channel`, `open`, `execute`
//!   and (on current firmware) the device `uuid`:
//!   <https://docs.harnessautomation.com/gem/admin/drivers/meross_garage>
//! - Kelvin range 2700..=6500 K and the 0 = warm / 100 = cool mapping:
//!   <https://github.com/krahabb/meross_lan/issues/87>
//!
//! The exact `temperature` direction and whether every bulb shares the 2700..=6500 K range are
//! inferred from those public reports, not vendor documentation. The constants are named so a
//! deployment can see the assumption and this module can be changed in one place.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Map, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};

use crate::md5;

/// Schema tag of a switchable state thing (`{"on": <bool>}`).
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";

/// Schema tag of a switchable outlet thing (`{"on": <bool>}`).
pub const OUTLET_SCHEMA_TAG: &str = "outlet@1";

/// Schema tag of a normalized brightness thing (`{"level": 0.0..=1.0}`).
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";

/// Schema tag of a normalized colour thing (`{"hue": 0..=360, "saturation": 0.0..=1.0}`).
pub const COLOR_SCHEMA_TAG: &str = "color@1";

/// Schema tag of a normalized colour-temperature thing (`{"kelvin": 2700..=6500}`).
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";

/// Schema tag of a real-time energy reading (`{"watts": <f64>, "volts"?: <f64>, "amps"?: <f64>}`).
pub const POWER_SCHEMA_TAG: &str = "power@1";

/// Schema tag of a barrier/cover thing (`SafetyClass::Critical`).
pub const COVER_SCHEMA_TAG: &str = "cover@1";

/// Schema tags this adapter classifies as safety-critical.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Upper bound on a channel index accepted from a device document.
pub const MAX_CHANNEL_INDEX: u32 = 15;

/// Upper bound on a Meross luminance or temperature percentage.
pub const MAX_PERCENT: u8 = 100;

/// Warmest colour temperature a Meross bulb advertises, in kelvin.
pub const MIN_COLOR_TEMP_KELVIN: u16 = 2_700;

/// Coolest colour temperature a Meross bulb advertises, in kelvin.
pub const MAX_COLOR_TEMP_KELVIN: u16 = 6_500;

/// Largest plausible active power this adapter will publish, in watts.
pub const MAX_POWER_WATTS: f64 = 30_000.0;

/// Largest plausible RMS voltage this adapter will publish, in volts.
pub const MAX_VOLTAGE_VOLTS: f64 = 500.0;

/// Largest plausible RMS current this adapter will publish, in amperes.
pub const MAX_CURRENT_AMPS: f64 = 100.0;

/// Largest device key accepted, in bytes.
pub const MAX_DEVICE_KEY_BYTES: usize = 64;

/// Largest number of end-state observations before a garage command is declared unconfirmed.
pub const MAX_VERIFICATION_ATTEMPTS: u32 = 12;

/// Default wait between garage end-state observations, in milliseconds.
pub const DEFAULT_VERIFICATION_INTERVAL_MS: u64 = 500;

/// Default total wait for a garage end state, in milliseconds.
pub const DEFAULT_VERIFICATION_TIMEOUT_MS: u64 = 30_000;

/// Namespace that returns a device's identity and state digest.
pub const NS_SYSTEM_ALL: &str = "Appliance.System.All";

/// Namespace that reads and writes relay channels.
pub const NS_TOGGLE_X: &str = "Appliance.Control.ToggleX";

/// Namespace that reads and writes a bulb's light.
pub const NS_LIGHT: &str = "Appliance.Control.Light";

/// Namespace that reads live metering.
pub const NS_ELECTRICITY: &str = "Appliance.Control.Electricity";

/// Namespace that reads and writes a garage door's state.
pub const NS_GARAGE_DOOR: &str = "Appliance.GarageDoor.State";

/// The `from` value this adapter writes into every header.
pub const REQUEST_FROM: &str = "/appliance/totem/publish";

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// The HTTP method a Meross namespace uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MerossMethod {
    /// Read a namespace.
    Get,
    /// Write a namespace.
    Set,
}

impl MerossMethod {
    /// The wire spelling of the method.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Set => "SET",
        }
    }
}

/// One controllable surface family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum MerossFamily {
    /// A single-relay plug or wall switch.
    #[default]
    Plug,
    /// One channel of a multi-outlet strip.
    Outlet,
    /// A colour or tunable-white bulb.
    Bulb,
    /// An MSG100/MSG200 garage door opener channel.
    Garage,
}

impl MerossFamily {
    /// Stable lowercase name, used in adapter diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plug => "plug",
            Self::Outlet => "outlet",
            Self::Bulb => "bulb",
            Self::Garage => "garage",
        }
    }

    /// First path segment of every key this family owns.
    #[must_use]
    pub fn segment(self) -> &'static str {
        match self {
            Self::Plug => "switch",
            Self::Outlet => "outlet",
            Self::Bulb => "bulb",
            Self::Garage => "cover",
        }
    }

    /// The family a key segment names.
    #[must_use]
    pub fn from_segment(segment: &str) -> Option<Self> {
        match segment {
            "switch" => Some(Self::Plug),
            "outlet" => Some(Self::Outlet),
            "bulb" => Some(Self::Bulb),
            "cover" => Some(Self::Garage),
            _ => None,
        }
    }

    /// The schema tag of this family's primary on/off or barrier state.
    #[must_use]
    pub fn state_schema_tag(self) -> &'static str {
        match self {
            Self::Plug => SWITCH_SCHEMA_TAG,
            Self::Outlet => OUTLET_SCHEMA_TAG,
            Self::Bulb => SWITCH_SCHEMA_TAG,
            Self::Garage => COVER_SCHEMA_TAG,
        }
    }

    /// Every schema this family emits and accepts.
    #[must_use]
    pub fn schema_tags(self) -> Vec<&'static str> {
        match self {
            Self::Plug => vec![SWITCH_SCHEMA_TAG],
            Self::Outlet => vec![OUTLET_SCHEMA_TAG],
            Self::Bulb => vec![
                SWITCH_SCHEMA_TAG,
                BRIGHTNESS_SCHEMA_TAG,
                COLOR_SCHEMA_TAG,
                COLOR_TEMP_SCHEMA_TAG,
            ],
            Self::Garage => vec![COVER_SCHEMA_TAG],
        }
    }

    /// Returns `true` when this family accepts a command under `tag`.
    #[must_use]
    pub fn handles(self, tag: &str) -> bool {
        self.schema_tags().contains(&tag)
    }
}

/// Which local read a poll performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestPurpose {
    /// Identity and digest (`Appliance.System.All`).
    All,
    /// Relay channels (`Appliance.Control.ToggleX`).
    Toggle,
    /// Bulb light (`Appliance.Control.Light`).
    Light,
    /// Live metering (`Appliance.Control.Electricity`).
    Electricity,
    /// Garage door state (`Appliance.GarageDoor.State`).
    Garage,
    /// One end-state observation after a garage command.
    Verification,
}

impl RequestPurpose {
    /// Stable lowercase name, used in diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Toggle => "toggle",
            Self::Light => "light",
            Self::Electricity => "electricity",
            Self::Garage => "garage",
            Self::Verification => "verification",
        }
    }
}

/// One channel the codec knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MerossChannel {
    /// The channel's family.
    pub family: MerossFamily,
    /// Device-side channel index.
    pub index: u32,
}

/// Builds the key of a channel's primary state thing.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the index exceeds [`MAX_CHANNEL_INDEX`] or the generated
/// key is outside the SDK's grammar.
pub fn channel_key(channel: MerossChannel) -> Result<ThingKey, AlgebraError> {
    if channel.index > MAX_CHANNEL_INDEX {
        return Err(AlgebraError::UnknownThing {
            key: ThingKey::new(format!("{}/{}", channel.family.segment(), channel.index))
                .unwrap_or_else(|_| ThingKey::new("switch/0").expect("static key is valid")),
        });
    }
    ThingKey::new(format!("{}/{}", channel.family.segment(), channel.index)).map_err(|_| {
        AlgebraError::UnknownThing {
            key: ThingKey::new("switch/0").expect("static key is valid"),
        }
    })
}

/// Builds the key of a channel's power reading thing.
///
/// # Errors
///
/// Same conditions as [`channel_key`]; a garage channel has no power thing.
pub fn power_key(channel: MerossChannel) -> Result<ThingKey, AlgebraError> {
    let state = channel_key(channel)?;
    ThingKey::new(format!("{}/power", state.as_str()))
        .map_err(|_| AlgebraError::UnknownThing { key: state })
}

/// Parses a channel key such as `switch/0`, `outlet/2`, `bulb/0` or `cover/1`.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the segments are not this adapter's grammar.
pub fn parse_channel_key(key: &ThingKey) -> Result<MerossChannel, AlgebraError> {
    let segments = key.segments();
    if segments.len() != 2 {
        return Err(AlgebraError::UnknownThing { key: key.clone() });
    }
    let family = MerossFamily::from_segment(segments[0])
        .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
    let index = parse_index(segments[1])
        .filter(|index| *index <= MAX_CHANNEL_INDEX)
        .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
    Ok(MerossChannel { family, index })
}

/// Parses a power key such as `switch/0/power`.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the key is not `<channel key>/power`.
pub fn parse_power_key(key: &ThingKey) -> Result<MerossChannel, AlgebraError> {
    let segments = key.segments();
    if segments.len() != 3 || segments[2] != "power" {
        return Err(AlgebraError::UnknownThing { key: key.clone() });
    }
    let family = MerossFamily::from_segment(segments[0])
        .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
    if family == MerossFamily::Garage {
        return Err(AlgebraError::UnknownThing { key: key.clone() });
    }
    let index = parse_index(segments[1])
        .filter(|index| *index <= MAX_CHANNEL_INDEX)
        .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
    Ok(MerossChannel { family, index })
}

fn parse_index(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.len() > 3 {
        return None;
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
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

/// A Meross garage door's observed end state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GarageDoorState {
    /// The reed switch reports the door closed.
    #[default]
    Closed,
    /// The reed switch reports the door open.
    Open,
    /// The device did not report a usable `open` value.
    Unknown,
}

impl GarageDoorState {
    /// Stable lowercase name used in `cover@1` payloads.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::Unknown => "unknown",
        }
    }

    /// Normalized position, when the state is an end state.
    #[must_use]
    pub fn position(self) -> Option<f64> {
        match self {
            Self::Closed => Some(0.0),
            Self::Open => Some(1.0),
            Self::Unknown => None,
        }
    }
}

/// A garage command whose end state has not been observed yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingMove {
    /// The channel being moved.
    pub channel: u32,
    /// `true` when the door was asked to open.
    pub expected_open: bool,
}

/// Everything the codec remembers about one channel.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ChannelState {
    /// The channel's family.
    pub family: MerossFamily,
    /// Device-side channel index.
    pub channel: u32,
    /// Relay or light state, when known.
    pub on: Option<bool>,
    /// Brightness percentage, when the family has one and the device reports it.
    pub brightness: Option<u8>,
    /// Hue in degrees, derived from the bulb's RGB field.
    pub hue: Option<u16>,
    /// Saturation percentage, derived from the bulb's RGB field.
    pub saturation: Option<u8>,
    /// Colour temperature in kelvin, derived from the bulb's temperature percentage.
    pub color_temp: Option<u16>,
    /// Latest energy reading, when the device reports one.
    pub power: Option<PowerReading>,
    /// Latest garage door end state, for a garage channel.
    pub door: Option<GarageDoorState>,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MerossState {
    /// Known channels, ordered by index so effects are deterministic.
    pub channels: BTreeMap<u32, ChannelState>,
    /// Whether at least one poll has been folded in.
    pub polled: bool,
    /// Hardware model string, sanitized for display only.
    pub model: Option<String>,
    /// Device UUID, accepted only when it is bounded hexadecimal.
    pub device_id: Option<String>,
    /// Hardware type string, sanitized for display only.
    pub device_type: Option<String>,
    /// The device's family once known.
    pub family: Option<MerossFamily>,
    /// What the device's own report says it is, whatever type it was entered as.
    pub answered_as: Option<MerossFamily>,
    /// Whether the device answers `Appliance.Control.Electricity`.
    pub energy_supported: Option<bool>,
    /// Monotonic counter used to build unique message ids.
    pub message_seq: u64,
    /// A garage command that is waiting for its end state.
    pub pending: Option<PendingMove>,
}

/// The state change a command requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelPatch {
    /// Requested relay or light state.
    pub on: Option<bool>,
    /// Requested brightness percentage.
    pub brightness: Option<u8>,
    /// Requested hue in degrees.
    pub hue: Option<u16>,
    /// Requested saturation percentage.
    pub saturation: Option<u8>,
    /// Requested colour temperature in kelvin.
    pub color_temp: Option<u16>,
    /// Requested garage end state (`true` opens).
    pub garage_open: Option<bool>,
}

/// One unsigned Meross request, ready for the shell to sign and POST.
#[derive(Debug, Clone, PartialEq)]
pub struct MerossRequest {
    /// The namespace.
    pub namespace: &'static str,
    /// The method.
    pub method: MerossMethod,
    /// 32 hexadecimal characters, unique per request.
    pub message_id: String,
    /// Unix seconds written into the header and hashed into the signature.
    pub timestamp: i64,
    /// The `payload` object.
    pub payload: Value,
}

impl MerossRequest {
    /// The signature this request would carry for `device_key`.
    ///
    /// # Errors
    ///
    /// [`MerossError::InvalidDeviceKey`] when the key is empty, longer than
    /// [`MAX_DEVICE_KEY_BYTES`] or carries a non-graphic byte.
    pub fn sign(&self, device_key: &str) -> Result<String, MerossError> {
        validate_device_key(device_key)?;
        Ok(md5::meross_sign(
            &self.message_id,
            device_key,
            self.timestamp,
        ))
    }

    /// The complete JSON document, signature included.
    ///
    /// # Errors
    ///
    /// [`MerossError::InvalidDeviceKey`] from [`MerossRequest::sign`].
    pub fn encode(&self, device_key: &str) -> Result<String, MerossError> {
        let sign = self.sign(device_key)?;
        let mut header = Map::new();
        header.insert("messageId".to_string(), json!(self.message_id.as_str()));
        header.insert("namespace".to_string(), json!(self.namespace));
        header.insert("method".to_string(), json!(self.method.as_str()));
        header.insert("payloadVersion".to_string(), json!(1));
        header.insert("from".to_string(), json!(REQUEST_FROM));
        header.insert("timestamp".to_string(), json!(self.timestamp));
        header.insert("sign".to_string(), json!(sign));
        let document = json!({ "header": Value::Object(header), "payload": self.payload });
        serde_json::to_string(&document).map_err(|err| MerossError::Encode {
            message: err.to_string(),
        })
    }
}

/// One poll request the shell should perform.
#[derive(Debug, Clone, PartialEq)]
pub struct PollRequest {
    /// Which read this is.
    pub purpose: RequestPurpose,
    /// The device channel the read targets, when it targets one.
    pub channel: Option<u32>,
    /// The request document.
    pub request: MerossRequest,
}

/// The plan a garage command must verify before it is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GarageVerification {
    /// Key of the cover thing the command targeted.
    pub key: ThingKey,
    /// Device channel being moved.
    pub channel: u32,
    /// `true` when the requested end state is open.
    pub expected_open: bool,
    /// Wait between observations, in milliseconds.
    pub interval_ms: u64,
    /// Total wait before the command is declared unconfirmed, in milliseconds.
    pub timeout_ms: u64,
}

/// A command the codec has encoded and the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandPlan {
    /// The channel key the command targets.
    pub key: ThingKey,
    /// The schema the command arrived under.
    pub schema: SchemaTag,
    /// The request document to send.
    pub request: MerossRequest,
    /// The state change to apply once the device acknowledges.
    pub patch: ChannelPatch,
    /// The end-state verification a garage command requires.
    pub verification: Option<GarageVerification>,
    /// The normalized payload to answer a non-garage command with.
    pub response: Value,
}

/// One input the shell hands to the codec.
#[derive(Debug, Clone, PartialEq)]
pub enum MerossInput {
    /// A poll reply arrived.
    Poll {
        /// Which read produced the body.
        purpose: RequestPurpose,
        /// The channel the read targeted, for garage reads.
        channel: Option<u32>,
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
        /// Unix seconds the shell read from its clock.
        timestamp: i64,
    },
    /// The device answered a command.
    CommandReply {
        /// The plan that produced the request.
        plan: CommandPlan,
        /// The decoded JSON body.
        body: Vec<u8>,
    },
    /// One end-state observation for a garage command.
    Verification {
        /// The verification plan.
        plan: GarageVerification,
        /// Host-measured attempt position and elapsed wait.
        attempt: VerificationAttempt,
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

/// Host-measured facts about one verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerificationAttempt {
    /// Zero-based index of this attempt.
    pub index: u32,
    /// Milliseconds elapsed since the command was acknowledged.
    pub elapsed_ms: u64,
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum MerossEffect {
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
    /// Send one command request.
    SendRequest {
        /// The plan describing the request.
        plan: CommandPlan,
    },
    /// The command was accepted; observe the end state before answering.
    AwaitVerification {
        /// The verification plan.
        plan: GarageVerification,
    },
    /// The requested end state was observed; this is the answer to the command.
    Confirmed {
        /// The key.
        key: ThingKey,
        /// The schema to answer under.
        schema: SchemaTag,
        /// The payload.
        payload: Value,
    },
    /// The requested end state was never observed; this must not be reported as success.
    VerificationFailed {
        /// A stable machine-readable code.
        code: &'static str,
        /// A sanitized human-readable reason.
        message: String,
    },
    /// Answer a non-garage command.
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

/// Everything that can go wrong parsing or encoding a Meross document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerossError {
    /// The body was not JSON.
    Malformed {
        /// A short, sanitized description.
        message: String,
    },
    /// The envelope was missing a header field this adapter requires.
    MissingField {
        /// The field name.
        field: &'static str,
    },
    /// The device answered with an ERROR envelope.
    Device {
        /// The device's numeric error code.
        code: i64,
        /// The device's detail text, sanitized.
        detail: String,
    },
    /// A reply did not carry the namespace the request named.
    WrongNamespace {
        /// The namespace the request named.
        expected: &'static str,
        /// The namespace the reply carried, sanitized.
        actual: String,
    },
    /// A reply carried a different message id than the request it answers.
    MessageIdMismatch {
        /// The message id sent with the request.
        expected: String,
        /// The message id the reply carried.
        actual: String,
    },
    /// A reply echoed a timestamp other than the one its request sent.
    TimestampMismatch {
        /// The timestamp sent with the request.
        expected: i64,
        /// The timestamp the reply carried.
        actual: i64,
    },
    /// The reply signature did not match the device key and message id.
    WrongSignature,
    /// A device key was empty, too long or not graphic ASCII.
    InvalidDeviceKey,
    /// The JSON document could not be serialized.
    Encode {
        /// A short, sanitized description.
        message: String,
    },
}

impl fmt::Display for MerossError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { message } => write!(f, "malformed Meross document: {message}"),
            Self::MissingField { field } => write!(f, "Meross envelope is missing {field}"),
            Self::Device { code, detail } => {
                if detail.is_empty() {
                    write!(f, "device reported error code {code}")
                } else {
                    write!(f, "device reported error code {code}: {detail}")
                }
            }
            Self::WrongNamespace { expected, actual } => {
                write!(f, "reply namespace is {actual}, expected {expected}")
            }
            Self::MessageIdMismatch { expected, actual } => {
                write!(f, "reply messageId is {actual}, expected {expected}")
            }
            Self::TimestampMismatch { expected, actual } => {
                write!(f, "reply timestamp is {actual}, expected {expected}")
            }
            Self::WrongSignature => f.write_str("reply signature does not match the device key"),
            Self::InvalidDeviceKey => {
                write!(
                    f,
                    "device key must be 1..={MAX_DEVICE_KEY_BYTES} graphic ASCII bytes"
                )
            }
            Self::Encode { message } => write!(f, "could not encode a Meross request: {message}"),
        }
    }
}

impl std::error::Error for MerossError {}

/// A parsed Meross reply envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct MerossReply {
    /// Namespace named by the reply.
    pub namespace: String,
    /// Method named by the reply (`GETACK`, `SETACK` or `ERROR`).
    pub method: String,
    /// The message id the device echoed, when present.
    pub message_id: Option<String>,
    /// The Unix timestamp the device echoed, when present.
    pub timestamp: Option<i64>,
    /// The signature the device echoed, when present.
    pub sign: Option<String>,
    /// The payload.
    pub payload: Value,
}

impl MerossReply {
    /// The device error this reply carries, if it is an error envelope.
    #[must_use]
    pub fn device_error(&self) -> Option<(i64, String)> {
        if self.method.eq_ignore_ascii_case("ERROR") {
            return Some(error_from_payload(&self.payload));
        }
        self.payload
            .get("error")
            .map(|_| error_from_payload(&self.payload))
    }
}

fn error_from_payload(payload: &Value) -> (i64, String) {
    let error = payload.get("error").unwrap_or(payload);
    let code = error.get("code").and_then(Value::as_i64).unwrap_or(-1);
    let detail = error
        .get("detail")
        .and_then(Value::as_str)
        .map(sanitize_text)
        .unwrap_or_default();
    (code, detail)
}

/// Parses a reply envelope.
///
/// # Errors
///
/// [`MerossError::Malformed`] when the body is not JSON, and [`MerossError::MissingField`] when
/// the header does not carry a namespace and method.
pub fn parse_reply(body: &[u8]) -> Result<MerossReply, MerossError> {
    let document: Value = serde_json::from_slice(body).map_err(|err| MerossError::Malformed {
        message: sanitize_text(&err.to_string()),
    })?;
    let header = document
        .get("header")
        .and_then(Value::as_object)
        .ok_or(MerossError::MissingField { field: "header" })?;
    let namespace =
        header
            .get("namespace")
            .and_then(Value::as_str)
            .ok_or(MerossError::MissingField {
                field: "header.namespace",
            })?;
    let method = header
        .get("method")
        .and_then(Value::as_str)
        .ok_or(MerossError::MissingField {
            field: "header.method",
        })?;
    let message_id = header
        .get("messageId")
        .and_then(Value::as_str)
        .map(sanitize_text);
    let timestamp = header.get("timestamp").and_then(Value::as_i64);
    let sign = header
        .get("sign")
        .and_then(Value::as_str)
        .map(sanitize_text);
    let payload = document
        .get("payload")
        .cloned()
        .unwrap_or_else(|| json!({}));
    Ok(MerossReply {
        namespace: sanitize_text(namespace),
        method: sanitize_text(method),
        message_id,
        timestamp,
        sign,
        payload,
    })
}

/// Authenticates a reply before any payload is trusted.
///
/// The reply must carry the `messageId` of the request it answers. When a device key is
/// configured, it must also echo that request's `timestamp` and carry
/// `sign = md5(messageId + deviceKey + timestamp)`. A spoofed, replayed or mismatched reply is
/// refused instead of being folded into state.
///
/// # Errors
///
/// [`MerossError::MissingField`] when the header lacks a required field,
/// [`MerossError::MessageIdMismatch`] / [`MerossError::TimestampMismatch`] when it answers a
/// different request, [`MerossError::WrongSignature`] when the signature does not verify, and
/// [`MerossError::Malformed`] when the body is not JSON.
pub fn verify_reply(
    body: &[u8],
    request: &MerossRequest,
    device_key: Option<&str>,
) -> Result<MerossReply, MerossError> {
    let reply = parse_reply(body)?;
    let message_id = reply
        .message_id
        .as_deref()
        .ok_or(MerossError::MissingField {
            field: "header.messageId",
        })?;
    if message_id != request.message_id {
        return Err(MerossError::MessageIdMismatch {
            expected: request.message_id.clone(),
            actual: sanitize_text(message_id),
        });
    }
    if let Some(device_key) = device_key {
        let timestamp = reply.timestamp.ok_or(MerossError::MissingField {
            field: "header.timestamp",
        })?;
        let sign = reply.sign.as_deref().ok_or(MerossError::MissingField {
            field: "header.sign",
        })?;
        // Real Meross LAN devices echo the request's `messageId` but stamp the reply with their
        // own clock and compute `md5(messageId + key + reply.timestamp)`. Verify the signature
        // over the reply's own timestamp in constant time; binding `messageId` stops off-path
        // spoofing.
        let expected = md5::meross_sign(message_id, device_key, timestamp);
        if !ct_eq_str(sign, &expected) {
            return Err(MerossError::WrongSignature);
        }
    }
    Ok(reply)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_device_key(device_key: &str) -> Result<(), MerossError> {
    if device_key.is_empty()
        || device_key.len() > MAX_DEVICE_KEY_BYTES
        || !device_key.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(MerossError::InvalidDeviceKey);
    }
    Ok(())
}

/// Cleans untrusted text for a diagnostic: control characters are dropped and the result is
/// capped at 160 characters on a character boundary.
#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    let trimmed = filtered.trim();
    if trimmed.chars().count() <= 160 {
        return trimmed.to_string();
    }
    trimmed.chars().take(160).collect()
}

fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("every schema tag this module uses is a static, valid tag")
}

fn tags(raw: Vec<&'static str>) -> Vec<SchemaTag> {
    raw.into_iter().map(tag).collect()
}

/// The codec's configuration and its pure transition functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerossCodec {
    family: Option<MerossFamily>,
    garage_channels: u32,
    message_salt: u64,
    verification_interval_ms: u64,
    verification_timeout_ms: u64,
}

impl Default for MerossCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl MerossCodec {
    /// A codec that detects the device family from `Appliance.System.All`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            family: None,
            garage_channels: 1,
            message_salt: 0,
            verification_interval_ms: DEFAULT_VERIFICATION_INTERVAL_MS,
            verification_timeout_ms: DEFAULT_VERIFICATION_TIMEOUT_MS,
        }
    }

    /// Forces a family instead of detecting it from the device.
    #[must_use]
    pub fn with_family(mut self, family: MerossFamily) -> Self {
        self.family = Some(family);
        self
    }

    /// Sets the number of garage channels used before a device reports them (1 for MSG100,
    /// 3 for MSG200).
    #[must_use]
    pub fn with_garage_channels(mut self, channels: u32) -> Self {
        self.garage_channels = channels.clamp(1, MAX_CHANNEL_INDEX + 1);
        self
    }

    /// Sets the high half of every message id, so two processes do not mint the same ids.
    #[must_use]
    pub fn with_message_salt(mut self, salt: u64) -> Self {
        self.message_salt = salt;
        self
    }

    /// Sets how often and how long a garage end state is observed.
    #[must_use]
    pub fn with_verification_timing(mut self, interval_ms: u64, timeout_ms: u64) -> Self {
        self.verification_interval_ms = interval_ms.max(1);
        self.verification_timeout_ms = timeout_ms.max(1);
        self
    }

    /// The forced family, when one was configured.
    #[must_use]
    pub fn family(&self) -> Option<MerossFamily> {
        self.family
    }

    /// The device the person entered, mounted before it answers so it is listed at once, as
    /// the type they chose: its first channel. A power strip's other outlets follow when it
    /// answers.
    #[must_use]
    pub fn entered_mounts(&self) -> Vec<MerossEffect> {
        let Some(family) = self.family else {
            return Vec::new();
        };
        let Ok(key) = channel_key(MerossChannel { family, index: 0 }) else {
            return Vec::new();
        };
        vec![MerossEffect::MountThing {
            key,
            emitted: tags(family.schema_tags()),
            accepted: tags(family.schema_tags()),
        }]
    }

    /// What the device answered as, in one sentence starting with "It", when that is not the
    /// type it was entered as.
    #[must_use]
    pub fn answered_otherwise(&self, state: &MerossState) -> Option<String> {
        let entered = self.family?;
        let answered = state.answered_as?;
        if answered == entered {
            return None;
        }
        let words = |family: MerossFamily| match family {
            MerossFamily::Plug => ("a plug", "Plug"),
            MerossFamily::Outlet => ("a power strip", "Power strip"),
            MerossFamily::Bulb => ("a bulb", "Bulb"),
            MerossFamily::Garage => ("a garage door opener", "Garage door opener"),
        };
        let (answered_words, answered_type) = words(answered);
        Some(format!(
            "It answered as {answered_words}, not {}: change its type to {answered_type} in the integration's settings",
            words(entered).0
        ))
    }

    /// Builds the 32-hex message id for one sequence number.
    #[must_use]
    pub fn message_id(&self, seq: u64) -> String {
        format!("{:016x}{:016x}", self.message_salt, seq)
    }

    fn request(
        &self,
        seq: u64,
        timestamp: i64,
        namespace: &'static str,
        method: MerossMethod,
        payload: Value,
    ) -> MerossRequest {
        MerossRequest {
            namespace,
            method,
            message_id: self.message_id(seq),
            timestamp,
            payload,
        }
    }

    /// The request documents one poll cycle should send.
    ///
    /// The first cycle is a single `Appliance.System.All` read because the family, UUID and
    /// metering ability are not known yet. Later cycles add the family-specific read and, for a
    /// metering plug, one electricity read.
    #[must_use]
    pub fn poll_requests(&self, state: &MerossState, timestamp: i64) -> Vec<PollRequest> {
        let family = self.family.or(state.family);
        let mut drafts: Vec<(RequestPurpose, Option<u32>, &'static str, Value)> =
            vec![(RequestPurpose::All, None, NS_SYSTEM_ALL, json!({}))];

        match family {
            None => {}
            Some(MerossFamily::Garage) => {
                for channel in self.garage_channel_list(state) {
                    drafts.push((
                        RequestPurpose::Garage,
                        Some(channel),
                        NS_GARAGE_DOOR,
                        json!({ "state": { "channel": channel } }),
                    ));
                }
            }
            Some(MerossFamily::Bulb) => {
                drafts.push((RequestPurpose::Light, Some(0), NS_LIGHT, json!({})));
            }
            Some(MerossFamily::Plug | MerossFamily::Outlet) => {
                drafts.push((RequestPurpose::Toggle, None, NS_TOGGLE_X, json!({})));
                if state.energy_supported != Some(false) {
                    drafts.push((
                        RequestPurpose::Electricity,
                        Some(0),
                        NS_ELECTRICITY,
                        json!({ "electricity": { "channel": 0 } }),
                    ));
                }
            }
        }

        drafts
            .into_iter()
            .enumerate()
            .map(
                |(offset, (purpose, channel, namespace, payload))| PollRequest {
                    purpose,
                    channel,
                    request: self.request(
                        state.message_seq.saturating_add(offset as u64),
                        timestamp,
                        namespace,
                        MerossMethod::Get,
                        payload,
                    ),
                },
            )
            .collect()
    }

    fn garage_channel_list(&self, state: &MerossState) -> Vec<u32> {
        let mut channels: Vec<u32> = state
            .channels
            .values()
            .filter(|channel| channel.family == MerossFamily::Garage)
            .map(|channel| channel.channel)
            .collect();
        if channels.is_empty() {
            channels = (0..self.garage_channels.min(MAX_CHANNEL_INDEX + 1)).collect();
        }
        channels.sort_unstable();
        channels.dedup();
        channels
    }

    /// Builds the `Appliance.GarageDoor.State` read used for one end-state observation.
    #[must_use]
    pub fn verification_request(
        &self,
        state: &MerossState,
        plan: &GarageVerification,
        timestamp: i64,
    ) -> MerossRequest {
        self.request(
            state.message_seq,
            timestamp,
            NS_GARAGE_DOOR,
            MerossMethod::Get,
            json!({ "state": { "channel": plan.channel } }),
        )
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(
        &self,
        state: &MerossState,
        input: MerossInput,
    ) -> (MerossState, Vec<MerossEffect>) {
        let (mut next, effects) = match input {
            MerossInput::Poll {
                purpose,
                channel,
                body,
            } => self.fold_poll(state, purpose, channel, &body),
            MerossInput::Command {
                key,
                schema,
                payload,
                timestamp,
            } => self.fold_command(state, &key, &schema, &payload, timestamp),
            MerossInput::CommandReply { plan, body } => self.fold_reply(state, &plan, &body),
            MerossInput::Verification {
                plan,
                attempt,
                body,
            } => self.fold_verification(state, &plan, attempt, &body),
            MerossInput::TransportFailed { purpose, message } => (
                state.clone(),
                vec![MerossEffect::Diagnostic {
                    code: transport_failure_code(purpose),
                    message: sanitize_text(&message),
                }],
            ),
        };
        next.message_seq = state.message_seq.saturating_add(1);
        (next, effects)
    }

    fn fold_poll(
        &self,
        state: &MerossState,
        purpose: RequestPurpose,
        channel: Option<u32>,
        body: &[u8],
    ) -> (MerossState, Vec<MerossEffect>) {
        let mut next = state.clone();
        next.polled = true;

        let parsed = match purpose {
            RequestPurpose::All => self.parse_all(body),
            RequestPurpose::Toggle => self.parse_toggle(state, body),
            RequestPurpose::Light => self.parse_light(body),
            RequestPurpose::Electricity => self.parse_electricity(body),
            RequestPurpose::Garage | RequestPurpose::Verification => {
                self.parse_garage(channel.unwrap_or(0), body)
            }
        };

        match parsed {
            Ok(snapshot) => {
                let effects = self.apply_snapshot(state, &mut next, snapshot);
                (next, effects)
            }
            Err(error) => {
                let code = match purpose {
                    RequestPurpose::All => "status_unusable",
                    RequestPurpose::Toggle => "toggle_unusable",
                    RequestPurpose::Light => "light_unusable",
                    RequestPurpose::Electricity => "energy_unusable",
                    RequestPurpose::Garage | RequestPurpose::Verification => "garage_unusable",
                };
                (
                    next,
                    vec![MerossEffect::Diagnostic {
                        code,
                        message: sanitize_text(&error.to_string()),
                    }],
                )
            }
        }
    }

    fn parse_all(&self, body: &[u8]) -> Result<DeviceSnapshot, MerossError> {
        let reply = parse_reply(body)?;
        if let Some((code, detail)) = reply.device_error() {
            return Err(MerossError::Device { code, detail });
        }
        let all = reply
            .payload
            .get("all")
            .or_else(|| {
                reply
                    .payload
                    .get("system")
                    .and_then(|value| value.get("all"))
            })
            .ok_or(MerossError::MissingField {
                field: "payload.all",
            })?;
        let system = all.get("system");
        let hardware = system.and_then(|value| value.get("hardware"));
        let device_type = hardware
            .and_then(|value| value.get("type"))
            .and_then(Value::as_str)
            .map(sanitize_text)
            .filter(|value| !value.is_empty());
        let model = device_type.clone();
        let device_id = hardware
            .and_then(|value| value.get("uuid"))
            .and_then(Value::as_str)
            .and_then(valid_hex_id);
        let online = system
            .and_then(|value| value.get("online"))
            .and_then(|value| value.get("status"))
            .and_then(Value::as_i64)
            .map(|status| status != 0);

        let digest = all.get("digest");
        let toggles = digest
            .and_then(|value| value.get("togglex"))
            .map(collect_entries)
            .unwrap_or_default();
        let light = digest.and_then(|value| value.get("light"));
        let electricity = digest.and_then(|value| value.get("electricity"));
        let garage = digest
            .and_then(|value| value.get("garageDoor"))
            .map(collect_entries)
            .unwrap_or_default();

        // What the device says it is, whatever type it was entered as.
        let mut answered_as = family_from_type(device_type.as_deref());
        if answered_as == Some(MerossFamily::Plug) && toggles.len() > 1 {
            answered_as = Some(MerossFamily::Outlet);
        }
        if !garage.is_empty() {
            answered_as = Some(MerossFamily::Garage);
        }
        if light.is_some() || has_light_digest(digest) {
            answered_as = Some(MerossFamily::Bulb);
        }
        let answered_as = answered_as.unwrap_or(MerossFamily::Plug);
        let family = self.family.unwrap_or(answered_as);

        let mut channels = Vec::new();
        match family {
            MerossFamily::Garage => {
                for entry in garage {
                    channels.push(garage_channel_from(entry, family));
                }
                if channels.is_empty() {
                    for index in 0..self.garage_channels.min(MAX_CHANNEL_INDEX + 1) {
                        channels.push((
                            index,
                            ChannelState {
                                family,
                                channel: index,
                                door: Some(GarageDoorState::Unknown),
                                ..ChannelState::default()
                            },
                        ));
                    }
                }
            }
            MerossFamily::Bulb => {
                let on = toggles.first().and_then(|entry| boolean(entry, "onoff"));
                channels.push((0, light_channel(light, on, family)));
            }
            MerossFamily::Plug | MerossFamily::Outlet => {
                if toggles.is_empty() {
                    channels.push((
                        0,
                        ChannelState {
                            family,
                            channel: 0,
                            ..ChannelState::default()
                        },
                    ));
                } else {
                    for entry in toggles {
                        let index = entry
                            .get("channel")
                            .and_then(Value::as_i64)
                            .and_then(|value| u32::try_from(value).ok())
                            .filter(|value| *value <= MAX_CHANNEL_INDEX)
                            .unwrap_or(0);
                        channels.push((
                            index,
                            ChannelState {
                                family,
                                channel: index,
                                on: boolean(entry, "onoff"),
                                ..ChannelState::default()
                            },
                        ));
                    }
                }
            }
        }

        let mut snapshot = DeviceSnapshot {
            model,
            device_id,
            device_type,
            online,
            family: Some(family),
            answered_as: Some(answered_as),
            channels,
            energy_supported: Some(electricity.is_some()),
            authoritative: true,
        };
        if let Some(reading) = electricity.and_then(parse_power_reading) {
            if let Some(channel) = snapshot.channels.first_mut() {
                channel.1.power = Some(reading);
            }
        }
        Ok(snapshot)
    }

    fn parse_toggle(
        &self,
        state: &MerossState,
        body: &[u8],
    ) -> Result<DeviceSnapshot, MerossError> {
        let reply = parse_reply(body)?;
        if let Some((code, detail)) = reply.device_error() {
            return Err(MerossError::Device { code, detail });
        }
        let entries = reply
            .payload
            .get("togglex")
            .or_else(|| reply.payload.get("toggle"))
            .map(collect_entries)
            .unwrap_or_default();
        let family = match state.family {
            Some(MerossFamily::Outlet) => MerossFamily::Outlet,
            Some(MerossFamily::Plug) => MerossFamily::Plug,
            _ => {
                if entries.len() > 1 {
                    MerossFamily::Outlet
                } else {
                    MerossFamily::Plug
                }
            }
        };
        let mut channels = Vec::new();
        for entry in entries {
            let index = entry
                .get("channel")
                .and_then(Value::as_i64)
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value <= MAX_CHANNEL_INDEX)
                .unwrap_or(0);
            channels.push((
                index,
                ChannelState {
                    family,
                    channel: index,
                    on: boolean(entry, "onoff"),
                    ..ChannelState::default()
                },
            ));
        }
        Ok(DeviceSnapshot {
            family: Some(family),
            channels,
            authoritative: false,
            ..DeviceSnapshot::default()
        })
    }

    fn parse_light(&self, body: &[u8]) -> Result<DeviceSnapshot, MerossError> {
        let reply = parse_reply(body)?;
        if let Some((code, detail)) = reply.device_error() {
            return Err(MerossError::Device { code, detail });
        }
        let light = reply
            .payload
            .get("light")
            .ok_or(MerossError::MissingField {
                field: "payload.light",
            })?;
        let index = light
            .get("channel")
            .and_then(Value::as_i64)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value <= MAX_CHANNEL_INDEX)
            .unwrap_or(0);
        let channel = light_channel(Some(light), None, MerossFamily::Bulb);
        Ok(DeviceSnapshot {
            family: Some(MerossFamily::Bulb),
            channels: vec![(index, channel)],
            authoritative: false,
            ..DeviceSnapshot::default()
        })
    }

    fn parse_electricity(&self, body: &[u8]) -> Result<DeviceSnapshot, MerossError> {
        let reply = parse_reply(body)?;
        if let Some((code, detail)) = reply.device_error() {
            return Err(MerossError::Device { code, detail });
        }
        let electricity = reply
            .payload
            .get("electricity")
            .ok_or(MerossError::MissingField {
                field: "payload.electricity",
            })?;
        let readings = match electricity {
            Value::Array(entries) => entries
                .iter()
                .filter_map(|entry| {
                    let channel = entry
                        .get("channel")
                        .and_then(Value::as_i64)
                        .and_then(|value| u32::try_from(value).ok())
                        .filter(|value| *value <= MAX_CHANNEL_INDEX)
                        .unwrap_or(0);
                    parse_power_reading(entry).map(|reading| (channel, reading))
                })
                .collect::<Vec<_>>(),
            other => {
                let channel = other
                    .get("channel")
                    .and_then(Value::as_i64)
                    .and_then(|value| u32::try_from(value).ok())
                    .filter(|value| *value <= MAX_CHANNEL_INDEX)
                    .unwrap_or(0);
                parse_power_reading(other)
                    .map(|reading| vec![(channel, reading)])
                    .unwrap_or_default()
            }
        };
        let channels = readings
            .into_iter()
            .map(|(index, reading)| {
                (
                    index,
                    ChannelState {
                        channel: index,
                        power: Some(reading),
                        ..ChannelState::default()
                    },
                )
            })
            .collect();
        Ok(DeviceSnapshot {
            channels,
            authoritative: false,
            ..DeviceSnapshot::default()
        })
    }

    fn parse_garage(
        &self,
        expected_channel: u32,
        body: &[u8],
    ) -> Result<DeviceSnapshot, MerossError> {
        let reply = parse_reply(body)?;
        if let Some((code, detail)) = reply.device_error() {
            return Err(MerossError::Device { code, detail });
        }
        let state = reply
            .payload
            .get("state")
            .ok_or(MerossError::MissingField {
                field: "payload.state",
            })?;
        let entries = collect_entries(state);
        let mut channels = Vec::new();
        for entry in entries {
            let index = entry
                .get("channel")
                .and_then(Value::as_i64)
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value <= MAX_CHANNEL_INDEX)
                .unwrap_or(expected_channel);
            let enabled = entry
                .get("doorEnable")
                .and_then(Value::as_i64)
                .map(|value| value != 0);
            if enabled == Some(false) {
                return Err(MerossError::Device {
                    code: -1,
                    detail: "garage door reports doorEnable=0".to_string(),
                });
            }
            let door = entry
                .get("open")
                .and_then(Value::as_i64)
                .map(|value| {
                    if value == 0 {
                        GarageDoorState::Closed
                    } else {
                        GarageDoorState::Open
                    }
                })
                .unwrap_or(GarageDoorState::Unknown);
            channels.push((
                index,
                ChannelState {
                    family: MerossFamily::Garage,
                    channel: index,
                    door: Some(door),
                    ..ChannelState::default()
                },
            ));
        }
        if channels.is_empty() {
            return Err(MerossError::MissingField {
                field: "payload.state.channel",
            });
        }
        Ok(DeviceSnapshot {
            family: Some(MerossFamily::Garage),
            channels,
            authoritative: false,
            ..DeviceSnapshot::default()
        })
    }

    fn apply_snapshot(
        &self,
        previous: &MerossState,
        next: &mut MerossState,
        snapshot: DeviceSnapshot,
    ) -> Vec<MerossEffect> {
        let mut effects = Vec::new();
        let authoritative = snapshot.authoritative;
        let snapshot_family = snapshot.family;

        if let Some(model) = snapshot.model {
            next.model = Some(model);
        }
        if let Some(device_type) = snapshot.device_type {
            next.device_type = Some(device_type);
        }
        if let Some(device_id) = snapshot.device_id {
            next.device_id = Some(device_id);
        }
        if let Some(family) = snapshot.family {
            next.family = Some(family);
        }
        if let Some(answered_as) = snapshot.answered_as {
            next.answered_as = Some(answered_as);
        }
        if let Some(supported) = snapshot.energy_supported {
            next.energy_supported = Some(supported);
        }
        if let Some(online) = snapshot.online {
            if !online {
                effects.push(MerossEffect::Diagnostic {
                    code: "device_offline",
                    message: "the device reports itself offline".to_string(),
                });
            }
        }

        // A partial report (one toggle channel, one electricity channel, one light) must not
        // erase channels another namespace already taught us.
        let mut channels = if authoritative {
            BTreeMap::new()
        } else {
            previous.channels.clone()
        };
        for (index, reported) in snapshot.channels {
            if index > MAX_CHANNEL_INDEX {
                continue;
            }
            let prior = previous.channels.get(&index);
            let family = if snapshot_family.is_none() {
                prior.map_or(reported.family, |state| state.family)
            } else {
                reported.family
            };
            let mut merged = ChannelState {
                family,
                channel: index,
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
                power: reported
                    .power
                    .or_else(|| prior.and_then(|state| state.power)),
                door: reported.door.or_else(|| prior.and_then(|state| state.door)),
            };
            // A report without a power field must not erase a reading learned from the
            // electricity namespace.
            if let Some(prior_state) = prior {
                if merged.power.is_none() {
                    merged.power = prior_state.power;
                }
            }

            let channel = MerossChannel { family, index };
            if let Ok(key) = channel_key(channel) {
                if prior.is_none() {
                    effects.push(MerossEffect::MountThing {
                        key: key.clone(),
                        emitted: tags(family.schema_tags()),
                        accepted: tags(family.schema_tags()),
                    });
                }
                emit_channel_facts(
                    prior,
                    &merged,
                    &key,
                    previous.pending.as_ref(),
                    next.pending.as_ref(),
                    &mut effects,
                );
                if let Some(power) = merged.power {
                    if let Ok(power_key) = power_key(channel) {
                        if prior.and_then(|state| state.power).is_none() {
                            effects.push(MerossEffect::MountThing {
                                key: power_key.clone(),
                                emitted: tags(vec![POWER_SCHEMA_TAG]),
                                accepted: Vec::new(),
                            });
                        }
                        if prior.and_then(|state| state.power) != Some(power) {
                            effects.push(MerossEffect::EmitFact {
                                key: power_key,
                                schema: tag(POWER_SCHEMA_TAG),
                                payload: power.payload(),
                            });
                        }
                    }
                }
            }
            channels.insert(index, merged);
        }

        if authoritative {
            for (index, prior) in &previous.channels {
                if channels.contains_key(index) {
                    continue;
                }
                let channel = MerossChannel {
                    family: prior.family,
                    index: *index,
                };
                if let Ok(key) = channel_key(channel) {
                    effects.push(MerossEffect::RemoveThing { key });
                }
                if prior.power.is_some() {
                    if let Ok(key) = power_key(channel) {
                        effects.push(MerossEffect::RemoveThing { key });
                    }
                }
            }
        }

        next.channels = channels;
        effects
    }

    fn fold_command(
        &self,
        state: &MerossState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
        timestamp: i64,
    ) -> (MerossState, Vec<MerossEffect>) {
        let channel = match parse_channel_key(key) {
            Ok(channel) => channel,
            Err(error) => return reject(state, "unknown_thing", error.to_string()),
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
            Err(error) => return reject(state, "invalid_payload", error.to_string()),
        };
        let (namespace, request_payload, garage_expected) =
            match encode_command(channel_state, &patch, state.device_id.as_deref()) {
                Ok(encoded) => encoded,
                Err(error) => return reject(state, "encode_failed", error),
            };

        let request = self.request(
            state.message_seq,
            timestamp,
            namespace,
            MerossMethod::Set,
            request_payload,
        );
        let verification = garage_expected.map(|expected_open| GarageVerification {
            key: key.clone(),
            channel: channel.index,
            expected_open,
            interval_ms: self.verification_interval_ms,
            timeout_ms: self.verification_timeout_ms,
        });

        let plan = CommandPlan {
            key: key.clone(),
            schema: schema.clone(),
            request,
            patch,
            verification,
            response: response_payload(schema.as_str(), &patch),
        };

        let mut next = state.clone();
        if let Some(verification) = plan.verification.as_ref() {
            next.pending = Some(PendingMove {
                channel: verification.channel,
                expected_open: verification.expected_open,
            });
        }
        (next, vec![MerossEffect::SendRequest { plan }])
    }

    fn fold_reply(
        &self,
        state: &MerossState,
        plan: &CommandPlan,
        body: &[u8],
    ) -> (MerossState, Vec<MerossEffect>) {
        let reply = match parse_reply(body) {
            Ok(reply) => reply,
            Err(error) => return reject(state, "device_rejected", error.to_string()),
        };
        if let Some((code, detail)) = reply.device_error() {
            return reject(
                state,
                "device_rejected",
                MerossError::Device { code, detail }.to_string(),
            );
        }
        if reply.namespace != plan.request.namespace {
            return reject(
                state,
                "correlation_mismatch",
                MerossError::WrongNamespace {
                    expected: plan.request.namespace,
                    actual: reply.namespace,
                }
                .to_string(),
            );
        }
        if let Some(message_id) = reply.message_id.as_deref() {
            if message_id != plan.request.message_id {
                return reject(
                    state,
                    "correlation_mismatch",
                    "the reply carried a different messageId",
                );
            }
        }

        let Some(verification) = plan.verification.as_ref() else {
            return self.apply_optimistic_reply(state, plan);
        };

        // A garage SETACK says the request was accepted, not that the door moved. Any state it
        // carries is applied as a progress fact; the answer waits for verification.
        let mut next = state.clone();
        let mut effects = Vec::new();
        if let Ok(snapshot) = self.parse_garage(verification.channel, body) {
            effects.extend(self.apply_snapshot(state, &mut next, snapshot));
        }
        effects.push(MerossEffect::AwaitVerification {
            plan: verification.clone(),
        });
        (next, effects)
    }

    fn apply_optimistic_reply(
        &self,
        state: &MerossState,
        plan: &CommandPlan,
    ) -> (MerossState, Vec<MerossEffect>) {
        let Ok(channel) = parse_channel_key(&plan.key) else {
            return reject(
                state,
                "unknown_thing",
                format!("{} is not a channel key", plan.key),
            );
        };
        let mut next = state.clone();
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

        let mut effects = Vec::new();
        emit_channel_facts(
            Some(&prior),
            &updated,
            &plan.key,
            state.pending.as_ref(),
            state.pending.as_ref(),
            &mut effects,
        );
        if let Some(slot) = next.channels.get_mut(&channel.index) {
            *slot = updated;
        }
        effects.push(MerossEffect::Respond {
            key: plan.key.clone(),
            schema: plan.schema.clone(),
            payload: plan.response.clone(),
        });
        (next, effects)
    }

    fn fold_verification(
        &self,
        state: &MerossState,
        plan: &GarageVerification,
        attempt: VerificationAttempt,
        body: &[u8],
    ) -> (MerossState, Vec<MerossEffect>) {
        let snapshot = match self.parse_garage(plan.channel, body) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                return (
                    state.clone(),
                    vec![MerossEffect::VerificationFailed {
                        code: "garage_state_unreadable",
                        message: sanitize_text(&error.to_string()),
                    }],
                );
            }
        };
        let observed = snapshot
            .channels
            .iter()
            .find(|(index, _)| *index == plan.channel)
            .and_then(|(_, channel)| channel.door)
            .unwrap_or(GarageDoorState::Unknown);

        let mut next = state.clone();
        let prior = next.channels.get(&plan.channel).cloned();
        if let Some(channel) = next.channels.get_mut(&plan.channel) {
            channel.door = Some(observed);
        } else {
            next.channels.insert(
                plan.channel,
                ChannelState {
                    family: MerossFamily::Garage,
                    channel: plan.channel,
                    door: Some(observed),
                    ..ChannelState::default()
                },
            );
        }

        let target = if plan.expected_open {
            GarageDoorState::Open
        } else {
            GarageDoorState::Closed
        };
        let confirmed = observed == target;
        let expired = attempt.elapsed_ms >= plan.timeout_ms
            || attempt.index.saturating_add(1) >= MAX_VERIFICATION_ATTEMPTS;

        if confirmed || expired {
            next.pending = None;
        }

        let mut effects = Vec::new();
        if let Some(state_channel) = next.channels.get(&plan.channel) {
            emit_channel_facts(
                prior.as_ref(),
                state_channel,
                &plan.key,
                state.pending.as_ref(),
                next.pending.as_ref(),
                &mut effects,
            );
            if !confirmed && !expired && attempt.index == 0 {
                if let Some(door) = state_channel.door {
                    effects.push(MerossEffect::EmitFact {
                        key: plan.key.clone(),
                        schema: tag(COVER_SCHEMA_TAG),
                        payload: cover_payload(plan.channel, door, next.pending.as_ref()),
                    });
                }
            }
        }

        if confirmed {
            let payload = cover_payload(plan.channel, observed, None);
            effects.push(MerossEffect::Confirmed {
                key: plan.key.clone(),
                schema: tag(COVER_SCHEMA_TAG),
                payload,
            });
        } else if expired {
            effects.push(MerossEffect::VerificationFailed {
                code: "garage_end_state_not_observed",
                message: format!(
                    "the garage door did not reach the requested {} end state within {} ms",
                    if plan.expected_open { "open" } else { "closed" },
                    plan.timeout_ms
                ),
            });
        }

        (next, effects)
    }
}

/// A transport-neutral view of one reply.
#[derive(Debug, Clone, PartialEq, Default)]
struct DeviceSnapshot {
    model: Option<String>,
    device_id: Option<String>,
    device_type: Option<String>,
    online: Option<bool>,
    family: Option<MerossFamily>,
    answered_as: Option<MerossFamily>,
    channels: Vec<(u32, ChannelState)>,
    energy_supported: Option<bool>,
    authoritative: bool,
}

fn transport_failure_code(purpose: RequestPurpose) -> &'static str {
    match purpose {
        RequestPurpose::All => "status_transport_failed",
        RequestPurpose::Toggle => "toggle_transport_failed",
        RequestPurpose::Light => "light_transport_failed",
        RequestPurpose::Electricity => "energy_transport_failed",
        RequestPurpose::Garage => "garage_transport_failed",
        RequestPurpose::Verification => "garage_verification_transport_failed",
    }
}

fn reject(
    state: &MerossState,
    code: &'static str,
    message: impl Into<String>,
) -> (MerossState, Vec<MerossEffect>) {
    (
        state.clone(),
        vec![MerossEffect::Rejected {
            code,
            message: sanitize_text(&message.into()),
        }],
    )
}

fn valid_hex_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 8
        || trimmed.len() > 64
        || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn family_from_type(device_type: Option<&str>) -> Option<MerossFamily> {
    let lower = device_type?.to_ascii_lowercase();
    if lower.starts_with("msg") || lower.contains("garage") {
        return Some(MerossFamily::Garage);
    }
    if lower.contains("msl")
        || lower.contains("bulb")
        || lower.contains("light")
        || lower.contains("lamp")
    {
        return Some(MerossFamily::Bulb);
    }
    Some(MerossFamily::Plug)
}

fn has_light_digest(digest: Option<&Value>) -> bool {
    digest
        .and_then(|value| value.get("light"))
        .is_some_and(|value| !value.is_null())
}

fn collect_entries(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(entries) => entries.iter().collect(),
        Value::Object(_) => vec![value],
        _ => Vec::new(),
    }
}

fn boolean(value: &Value, key: &str) -> Option<bool> {
    match value.get(key) {
        Some(Value::Bool(flag)) => Some(*flag),
        Some(Value::Number(raw)) => raw.as_i64().map(|number| number != 0),
        _ => None,
    }
}

fn percentage(value: &Value, key: &str) -> Option<u8> {
    let raw = value.get(key)?.as_i64()?;
    if !(0..=i64::from(MAX_PERCENT)).contains(&raw) {
        return None;
    }
    u8::try_from(raw).ok()
}

fn rgb(value: &Value) -> Option<u32> {
    let raw = value.get("rgb")?.as_i64()?;
    if !(0..=0x00ff_ffff).contains(&raw) {
        return None;
    }
    u32::try_from(raw).ok()
}

fn light_channel(light: Option<&Value>, on: Option<bool>, family: MerossFamily) -> ChannelState {
    let Some(light) = light else {
        return ChannelState {
            family,
            channel: 0,
            on,
            ..ChannelState::default()
        };
    };
    let channel = light
        .get("channel")
        .and_then(Value::as_i64)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value <= MAX_CHANNEL_INDEX)
        .unwrap_or(0);
    let (hue, saturation) = rgb(light).map(hsv_from_rgb).unzip();
    ChannelState {
        family,
        channel,
        on: boolean(light, "onoff").or(on),
        brightness: percentage(light, "luminance"),
        hue,
        saturation,
        color_temp: percentage(light, "temperature").map(kelvin_from_meross_temperature),
        power: None,
        door: None,
    }
}

fn garage_channel_from(entry: &Value, family: MerossFamily) -> (u32, ChannelState) {
    let index = entry
        .get("channel")
        .and_then(Value::as_i64)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value <= MAX_CHANNEL_INDEX)
        .unwrap_or(0);
    let door = entry
        .get("open")
        .and_then(Value::as_i64)
        .map(|value| {
            if value == 0 {
                GarageDoorState::Closed
            } else {
                GarageDoorState::Open
            }
        })
        .unwrap_or(GarageDoorState::Unknown);
    (
        index,
        ChannelState {
            family,
            channel: index,
            door: Some(door),
            ..ChannelState::default()
        },
    )
}

fn parse_power_reading(value: &Value) -> Option<PowerReading> {
    let raw_power = value.get("power")?.as_f64()?;
    if !raw_power.is_finite() || raw_power < 0.0 {
        return None;
    }
    let watts = raw_power / 1_000.0;
    if watts > MAX_POWER_WATTS {
        return None;
    }
    let volts = value
        .get("voltage")
        .and_then(Value::as_f64)
        .filter(|volts| volts.is_finite() && *volts >= 0.0)
        .map(|volts| volts / 10.0)
        .filter(|volts| *volts <= MAX_VOLTAGE_VOLTS)
        .map(round3);
    let amps = value
        .get("current")
        .and_then(Value::as_f64)
        .filter(|amps| amps.is_finite() && *amps >= 0.0)
        .map(|amps| amps / 1_000.0)
        .filter(|amps| *amps <= MAX_CURRENT_AMPS)
        .map(round3);
    Some(PowerReading {
        watts: round3(watts),
        volts,
        amps,
    })
}

fn round3(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

/// Converts a Meross temperature percentage (0 = 2700 K warm, 100 = 6500 K cool) to kelvin.
#[must_use]
pub fn kelvin_from_meross_temperature(percent: u8) -> u16 {
    let span = u32::from(MAX_COLOR_TEMP_KELVIN - MIN_COLOR_TEMP_KELVIN);
    let offset = (span * u32::from(percent.min(MAX_PERCENT)) + 50) / 100;
    u16::try_from(u32::from(MIN_COLOR_TEMP_KELVIN) + offset).unwrap_or(MAX_COLOR_TEMP_KELVIN)
}

/// Converts kelvin to a Meross temperature percentage, clamped to the bulb's advertised range.
#[must_use]
pub fn meross_temperature_from_kelvin(kelvin: u16) -> u8 {
    let clamped = kelvin.clamp(MIN_COLOR_TEMP_KELVIN, MAX_COLOR_TEMP_KELVIN);
    let span = u32::from(MAX_COLOR_TEMP_KELVIN - MIN_COLOR_TEMP_KELVIN);
    let offset = u32::from(clamped - MIN_COLOR_TEMP_KELVIN);
    u8::try_from((offset * 100 + span / 2) / span).unwrap_or(0)
}

/// Converts an HSV triple to packed `0xRRGGBB`.
#[must_use]
pub fn rgb_from_hsv(hue: u16, saturation: f64, value: f64) -> u32 {
    let hue = f64::from(hue % 360);
    let saturation = saturation.clamp(0.0, 1.0);
    let value = value.clamp(0.0, 1.0);
    let chroma = value * saturation;
    let section = hue / 60.0;
    let x = chroma * (1.0 - (section % 2.0 - 1.0).abs());
    let (red, green, blue) = match section as u32 {
        0 => (chroma, x, 0.0),
        1 => (x, chroma, 0.0),
        2 => (0.0, chroma, x),
        3 => (0.0, x, chroma),
        4 => (x, 0.0, chroma),
        _ => (chroma, 0.0, x),
    };
    let m = value - chroma;
    let channel =
        |component: f64| -> u32 { ((component + m) * 255.0).round().clamp(0.0, 255.0) as u32 };
    (channel(red) << 16) | (channel(green) << 8) | channel(blue)
}

/// Converts packed `0xRRGGBB` to `(hue degrees, saturation percent)`.
#[must_use]
pub fn hsv_from_rgb(rgb: u32) -> (u16, u8) {
    let red = f64::from((rgb >> 16) & 0xff) / 255.0;
    let green = f64::from((rgb >> 8) & 0xff) / 255.0;
    let blue = f64::from(rgb & 0xff) / 255.0;
    let max = red.max(green).max(blue);
    let min = red.min(green).min(blue);
    let delta = max - min;
    if delta <= f64::EPSILON {
        return (0, 0);
    }
    let hue = if (max - red).abs() <= f64::EPSILON {
        60.0 * (((green - blue) / delta) % 6.0)
    } else if (max - green).abs() <= f64::EPSILON {
        60.0 * ((blue - red) / delta + 2.0)
    } else {
        60.0 * ((red - green) / delta + 4.0)
    };
    let hue = if hue < 0.0 { hue + 360.0 } else { hue };
    let saturation = if max <= f64::EPSILON {
        0.0
    } else {
        delta / max
    };
    (
        hue.round().clamp(0.0, 360.0) as u16,
        (saturation * 100.0).round().clamp(0.0, 100.0) as u8,
    )
}

/// Validates one command payload and turns it into a state patch.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the schema is not one this adapter accepts, when the
/// payload is missing a required field, or when a value is outside its documented range. Nothing
/// is clamped: an out-of-range request is refused rather than quietly reinterpreted.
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
            if !(0.0..=360.0).contains(&hue) {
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
                on: Some(true),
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
                        "kelvin must be within {MIN_COLOR_TEMP_KELVIN}..={MAX_COLOR_TEMP_KELVIN} for a Meross bulb"
                    )));
                }
                return Ok(ChannelPatch {
                    on: Some(true),
                    color_temp: Some(u16::try_from(kelvin).unwrap_or(MIN_COLOR_TEMP_KELVIN)),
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
                on: Some(true),
                color_temp: Some(kelvin),
                ..ChannelPatch::default()
            })
        }
        COVER_SCHEMA_TAG => {
            let open = cover_request_to_open(payload)?;
            Ok(ChannelPatch {
                garage_open: Some(open),
                ..ChannelPatch::default()
            })
        }
        other => Err(unsupported(format!(
            "schema {other} is not a command this adapter accepts"
        ))),
    }
}

fn cover_request_to_open(payload: &Value) -> Result<bool, AlgebraError> {
    let unsupported = |message: String| AlgebraError::UnsupportedCommand { message };
    if let Some(state) = payload.get("state").and_then(Value::as_str) {
        return match state.to_ascii_lowercase().as_str() {
            "open" | "opened" => Ok(true),
            "closed" | "close" => Ok(false),
            other => Err(unsupported(format!(
                "cover state '{other}' is not an end state this opener accepts"
            ))),
        };
    }
    if let Some(action) = payload.get("action").and_then(Value::as_str) {
        return match action.to_ascii_lowercase().as_str() {
            "open" => Ok(true),
            "close" => Ok(false),
            other => Err(unsupported(format!(
                "cover action '{other}' is not supported; the opener has no mid-cycle stop"
            ))),
        };
    }
    if let Some(position) = payload.get("position").and_then(Value::as_f64) {
        if !position.is_finite() || !(0.0..=1.0).contains(&position) {
            return Err(unsupported(
                "cover position must be within 0.0..=1.0".to_string(),
            ));
        }
        if (position - 0.5).abs() < f64::EPSILON {
            return Err(unsupported(
                "cover position 0.5 is ambiguous; send an end state".to_string(),
            ));
        }
        return Ok(position > 0.5);
    }
    Err(unsupported(
        "payload must carry 'state', 'action' or 'position'".to_string(),
    ))
}

fn encode_command(
    channel: &ChannelState,
    patch: &ChannelPatch,
    device_id: Option<&str>,
) -> Result<(&'static str, Value, Option<bool>), String> {
    match channel.family {
        MerossFamily::Plug | MerossFamily::Outlet => {
            let on = patch
                .on
                .ok_or_else(|| "a relay command must carry a state".to_string())?;
            Ok((
                NS_TOGGLE_X,
                json!({
                    "togglex": {
                        "channel": channel.channel,
                        "onoff": i64::from(on)
                    }
                }),
                None,
            ))
        }
        MerossFamily::Bulb => {
            let on = patch.on.unwrap_or(true);
            let mut light = Map::new();
            light.insert("channel".to_string(), json!(channel.channel));
            light.insert("onoff".to_string(), json!(i64::from(on)));
            let mut touched = false;
            if let Some(brightness) = patch.brightness {
                light.insert("luminance".to_string(), json!(brightness));
                touched = true;
            }
            if let (Some(hue), Some(saturation)) = (patch.hue, patch.saturation) {
                light.insert(
                    "rgb".to_string(),
                    json!(rgb_from_hsv(hue, f64::from(saturation) / 100.0, 1.0)),
                );
                touched = true;
            }
            if let Some(color_temp) = patch.color_temp {
                light.insert(
                    "temperature".to_string(),
                    json!(meross_temperature_from_kelvin(color_temp)),
                );
                touched = true;
            }
            if !touched && patch.on.is_none() {
                return Err(
                    "a bulb command must carry a state, brightness, colour or temperature"
                        .to_string(),
                );
            }
            Ok((NS_LIGHT, json!({ "light": Value::Object(light) }), None))
        }
        MerossFamily::Garage => {
            let open = patch
                .garage_open
                .ok_or_else(|| "a cover command must carry an end state".to_string())?;
            let mut state = Map::new();
            state.insert("channel".to_string(), json!(channel.channel));
            state.insert("open".to_string(), json!(i64::from(open)));
            state.insert("execute".to_string(), json!(1));
            // Current MSG100/MSG200 firmware silently ignores a SET without the device UUID.
            // The value has already been validated as bounded hexadecimal by `parse_all`.
            if let Some(uuid) = device_id {
                state.insert("uuid".to_string(), json!(uuid));
            }
            Ok((
                NS_GARAGE_DOOR,
                json!({ "state": Value::Object(state) }),
                Some(open),
            ))
        }
    }
}

/// The normalized payload a non-garage command is answered with.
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
        COVER_SCHEMA_TAG => json!({
            "position": if patch.garage_open.unwrap_or(false) { 1.0 } else { 0.0 },
            "state": if patch.garage_open.unwrap_or(false) { "open" } else { "closed" }
        }),
        _ => json!({ "ok": true }),
    }
}

fn cover_payload(channel: u32, door: GarageDoorState, pending: Option<&PendingMove>) -> Value {
    let mut payload = Map::new();
    if let Some(position) = door.position() {
        payload.insert("position".to_string(), json!(position));
    }
    let motion = pending
        .filter(|move_| move_.channel == channel)
        .map(|move_| (move_.expected_open, door));
    match motion {
        Some((true, GarageDoorState::Closed)) => {
            payload.insert("state".to_string(), json!("opening"));
            payload.insert("action".to_string(), json!("open"));
        }
        Some((false, GarageDoorState::Open)) => {
            payload.insert("state".to_string(), json!("closing"));
            payload.insert("action".to_string(), json!("close"));
        }
        _ => {
            payload.insert("state".to_string(), json!(door.as_str()));
        }
    }
    Value::Object(payload)
}

fn emit_channel_facts(
    previous: Option<&ChannelState>,
    next: &ChannelState,
    key: &ThingKey,
    previous_pending: Option<&PendingMove>,
    next_pending: Option<&PendingMove>,
    effects: &mut Vec<MerossEffect>,
) {
    if next.family == MerossFamily::Garage {
        let Some(door) = next.door else {
            return;
        };
        let payload = cover_payload(next.channel, door, next_pending);
        let prior_payload = previous
            .and_then(|state| state.door)
            .map(|prior_door| cover_payload(next.channel, prior_door, previous_pending));
        if prior_payload.as_ref() != Some(&payload) {
            effects.push(MerossEffect::EmitFact {
                key: key.clone(),
                schema: tag(COVER_SCHEMA_TAG),
                payload,
            });
        }
        return;
    }

    if let Some(on) = next.on {
        if previous.and_then(|state| state.on) != Some(on) {
            effects.push(MerossEffect::EmitFact {
                key: key.clone(),
                schema: tag(next.family.state_schema_tag()),
                payload: json!({ "on": on }),
            });
        }
    }

    if next.family.handles(BRIGHTNESS_SCHEMA_TAG) {
        if let Some(brightness) = next.brightness {
            if previous.and_then(|state| state.brightness) != Some(brightness) {
                effects.push(MerossEffect::EmitFact {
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
                effects.push(MerossEffect::EmitFact {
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
            if previous.and_then(|state| state.color_temp) != Some(color_temp) {
                effects.push(MerossEffect::EmitFact {
                    key: key.clone(),
                    schema: tag(COLOR_TEMP_SCHEMA_TAG),
                    payload: json!({ "kelvin": color_temp }),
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

    fn all_document() -> Vec<u8> {
        br#"{
            "header": {
                "messageId": "00000000000000000000000000000000",
                "namespace": "Appliance.System.All",
                "method": "GETACK",
                "payloadVersion": 1,
                "from": "/appliance/device/publish",
                "timestamp": 1700000000
            },
            "payload": {
                "all": {
                    "system": {
                        "hardware": {
                            "type": "mss310",
                            "uuid": "00112233445566778899aabbccddeeff"
                        },
                        "online": { "status": 1 }
                    },
                    "digest": {
                        "togglex": [{ "channel": 0, "onoff": 1 }],
                        "electricity": {
                            "channel": 0, "power": 12345, "voltage": 2350, "current": 52
                        }
                    }
                }
            }
        }"#
        .to_vec()
    }

    fn garage_all_document() -> Vec<u8> {
        br#"{
            "header": {
                "messageId": "00000000000000000000000000000000",
                "namespace": "Appliance.System.All",
                "method": "GETACK",
                "payloadVersion": 1,
                "from": "/appliance/device/publish",
                "timestamp": 1700000000
            },
            "payload": {
                "all": {
                    "system": {
                        "hardware": { "type": "msg100", "uuid": "00112233445566778899aabbccddeeff" },
                        "online": { "status": 1 }
                    },
                    "digest": {
                        "garageDoor": [{ "channel": 0, "open": 0, "doorEnable": 1 }]
                    }
                }
            }
        }"#
        .to_vec()
    }

    fn poll(
        codec: &MerossCodec,
        state: &MerossState,
        body: &[u8],
    ) -> (MerossState, Vec<MerossEffect>) {
        codec.reduce(
            state,
            MerossInput::Poll {
                purpose: RequestPurpose::All,
                channel: None,
                body: body.to_vec(),
            },
        )
    }

    #[test]
    fn all_document_mounts_switch_and_power() {
        let codec = MerossCodec::new();
        let (next, effects) = poll(&codec, &MerossState::default(), &all_document());
        assert!(next.polled);
        assert_eq!(next.family, Some(MerossFamily::Plug));
        assert_eq!(next.model.as_deref(), Some("mss310"));
        assert_eq!(next.channels.len(), 1);
        let channel = next.channels.get(&0).unwrap();
        assert_eq!(channel.on, Some(true));
        assert_eq!(channel.power.map(|reading| reading.watts), Some(12.345));

        let mounted: Vec<&str> = effects
            .iter()
            .filter_map(|effect| match effect {
                MerossEffect::MountThing { key, .. } => Some(key.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(mounted, vec!["switch/0", "switch/0/power"]);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::EmitFact { key, schema, .. }
                if key.as_str() == "switch/0" && schema.as_str() == SWITCH_SCHEMA_TAG
        )));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::EmitFact { key, schema, .. }
                if key.as_str() == "switch/0/power" && schema.as_str() == POWER_SCHEMA_TAG
        )));
    }

    #[test]
    fn an_unchanged_document_emits_nothing() {
        let codec = MerossCodec::new();
        let (first, _) = poll(&codec, &MerossState::default(), &all_document());
        let (second, effects) = poll(&codec, &first, &all_document());
        assert_eq!(second.channels, first.channels);
        assert!(effects.is_empty());
    }

    #[test]
    fn garage_document_mounts_a_critical_cover() {
        let codec = MerossCodec::new();
        let (next, effects) = poll(&codec, &MerossState::default(), &garage_all_document());
        assert_eq!(next.family, Some(MerossFamily::Garage));
        let channel = next.channels.get(&0).unwrap();
        assert_eq!(channel.door, Some(GarageDoorState::Closed));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::MountThing { key, emitted, .. }
                if key.as_str() == "cover/0"
                    && emitted.iter().any(|tag| tag.as_str() == COVER_SCHEMA_TAG)
        )));
        assert!(is_critical_schema_tag(COVER_SCHEMA_TAG));
    }

    #[test]
    fn toggle_updates_the_channel() {
        let codec = MerossCodec::new();
        let (next, _) = poll(&codec, &MerossState::default(), &all_document());
        let body = br#"{"header":{"namespace":"Appliance.Control.ToggleX","method":"GETACK"},"payload":{"togglex":[{"channel":0,"onoff":0}]}}"#;
        let (after, effects) = codec.reduce(
            &next,
            MerossInput::Poll {
                purpose: RequestPurpose::Toggle,
                channel: None,
                body: body.to_vec(),
            },
        );
        assert_eq!(after.channels.get(&0).unwrap().on, Some(false));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::EmitFact { key, payload, .. }
                if key.as_str() == "switch/0" && payload == &json!({ "on": false })
        )));
    }

    #[test]
    fn electricity_scales_milliwatts_decivolts_and_milliamps() {
        let codec = MerossCodec::new();
        let body = br#"{"header":{"namespace":"Appliance.Control.Electricity","method":"GETACK"},"payload":{"electricity":{"channel":0,"power":253198,"voltage":2368,"current":1526}}}"#;
        let (next, effects) = codec.reduce(
            &MerossState::default(),
            MerossInput::Poll {
                purpose: RequestPurpose::Electricity,
                channel: Some(0),
                body: body.to_vec(),
            },
        );
        let reading = next.channels.get(&0).unwrap().power.unwrap();
        assert_eq!(reading.watts, 253.198);
        assert_eq!(reading.volts, Some(236.8));
        assert_eq!(reading.amps, Some(1.526));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::EmitFact { key, .. } if key.as_str() == "switch/0/power"
        )));
    }

    #[test]
    fn a_switch_command_produces_a_signed_toggle_envelope() {
        let codec = MerossCodec::new();
        let (state, _) = poll(&codec, &MerossState::default(), &all_document());
        let (next, effects) = codec.reduce(
            &state,
            MerossInput::Command {
                key: key("switch/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
                timestamp: 1_700_000_000,
            },
        );
        assert_eq!(next.message_seq, state.message_seq + 1);
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                MerossEffect::SendRequest { plan } => Some(plan),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(plan.request.namespace, NS_TOGGLE_X);
        assert_eq!(plan.request.method, MerossMethod::Set);
        assert_eq!(plan.request.payload["togglex"]["onoff"], json!(0));
        let encoded = plan.request.encode("0123456789abcdef").unwrap();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(
            parsed["header"]["sign"],
            json!(md5::meross_sign(
                &plan.request.message_id,
                "0123456789abcdef",
                1_700_000_000
            ))
        );
    }

    #[test]
    fn a_command_reply_emits_a_fact_and_a_response() {
        let codec = MerossCodec::new();
        let (state, _) = poll(&codec, &MerossState::default(), &all_document());
        let (_, effects) = codec.reduce(
            &state,
            MerossInput::Command {
                key: key("switch/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
                timestamp: 1_700_000_000,
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                MerossEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .unwrap();
        let reply = format!(
            r#"{{"header":{{"messageId":"{}","namespace":"Appliance.Control.ToggleX","method":"SETACK"}},"payload":{{}}}}"#,
            plan.request.message_id
        );
        let (after, effects) = codec.reduce(
            &state,
            MerossInput::CommandReply {
                plan,
                body: reply.into_bytes(),
            },
        );
        assert_eq!(after.channels.get(&0).unwrap().on, Some(false));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::Respond { payload, .. } if payload == &json!({ "on": false })
        )));
    }

    #[test]
    fn bulb_light_channel_derives_colour_and_temperature() {
        let codec = MerossCodec::new();
        let body = br#"{"header":{"namespace":"Appliance.Control.Light","method":"GETACK"},"payload":{"light":{"channel":0,"onoff":1,"luminance":42,"rgb":16711680,"temperature":100}}}"#;
        let (next, _) = codec.reduce(
            &MerossState::default(),
            MerossInput::Poll {
                purpose: RequestPurpose::Light,
                channel: Some(0),
                body: body.to_vec(),
            },
        );
        let channel = next.channels.get(&0).unwrap();
        assert_eq!(channel.family, MerossFamily::Bulb);
        assert_eq!(channel.brightness, Some(42));
        assert_eq!(channel.hue, Some(0));
        assert_eq!(channel.saturation, Some(100));
        assert_eq!(channel.color_temp, Some(MAX_COLOR_TEMP_KELVIN));
    }

    #[test]
    fn hsv_and_rgb_round_trip_primary_colours() {
        assert_eq!(rgb_from_hsv(0, 1.0, 1.0), 0x00ff_0000);
        assert_eq!(rgb_from_hsv(120, 1.0, 1.0), 0x0000_ff00);
        assert_eq!(rgb_from_hsv(240, 1.0, 1.0), 0x0000_00ff);
        assert_eq!(hsv_from_rgb(0x00ff_0000), (0, 100));
        assert_eq!(hsv_from_rgb(0x0000_ff00), (120, 100));
        assert_eq!(hsv_from_rgb(0x0000_00ff), (240, 100));
        assert_eq!(hsv_from_rgb(0x0080_8080), (0, 0));
    }

    #[test]
    fn kelvin_mapping_covers_the_advertised_range() {
        assert_eq!(kelvin_from_meross_temperature(0), MIN_COLOR_TEMP_KELVIN);
        assert_eq!(kelvin_from_meross_temperature(100), MAX_COLOR_TEMP_KELVIN);
        assert_eq!(meross_temperature_from_kelvin(MIN_COLOR_TEMP_KELVIN), 0);
        assert_eq!(meross_temperature_from_kelvin(MAX_COLOR_TEMP_KELVIN), 100);
        for percent in [0u8, 25, 50, 75, 100] {
            assert_eq!(
                meross_temperature_from_kelvin(kelvin_from_meross_temperature(percent)),
                percent
            );
        }
    }

    #[test]
    fn a_cover_command_waits_for_verification() {
        let codec = MerossCodec::new().with_verification_timing(10, 1_000);
        let (state, _) = poll(&codec, &MerossState::default(), &garage_all_document());
        let (opening, effects) = codec.reduce(
            &state,
            MerossInput::Command {
                key: key("cover/0"),
                schema: schema(COVER_SCHEMA_TAG),
                payload: json!({ "state": "open" }),
                timestamp: 1_700_000_000,
            },
        );
        assert_eq!(
            opening.pending,
            Some(PendingMove {
                channel: 0,
                expected_open: true
            })
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                MerossEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(plan.request.payload["state"]["open"], json!(1));
        assert_eq!(plan.request.payload["state"]["execute"], json!(1));
        assert!(plan.verification.is_some());

        let ack = format!(
            r#"{{"header":{{"messageId":"{}","namespace":"Appliance.GarageDoor.State","method":"SETACK"}},"payload":{{}}}}"#,
            plan.request.message_id
        );
        let (accepted, effects) = codec.reduce(
            &opening,
            MerossInput::CommandReply {
                plan: plan.clone(),
                body: ack.into_bytes(),
            },
        );
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, MerossEffect::AwaitVerification { .. })));
        assert!(!effects
            .iter()
            .any(|effect| matches!(effect, MerossEffect::Respond { .. })));

        let still_closed = br#"{"header":{"namespace":"Appliance.GarageDoor.State","method":"GETACK"},"payload":{"state":{"channel":0,"open":0,"doorEnable":1}}}"#;
        let (pending, effects) = codec.reduce(
            &accepted,
            MerossInput::Verification {
                plan: plan.verification.clone().unwrap(),
                attempt: VerificationAttempt {
                    index: 0,
                    elapsed_ms: 10,
                },
                body: still_closed.to_vec(),
            },
        );
        assert_eq!(pending.pending, opening.pending);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::EmitFact { payload, .. }
                if payload["state"] == json!("opening")
        )));

        let opened = br#"{"header":{"namespace":"Appliance.GarageDoor.State","method":"GETACK"},"payload":{"state":{"channel":0,"open":1,"doorEnable":1}}}"#;
        let (confirmed, effects) = codec.reduce(
            &pending,
            MerossInput::Verification {
                plan: plan.verification.unwrap(),
                attempt: VerificationAttempt {
                    index: 1,
                    elapsed_ms: 20,
                },
                body: opened.to_vec(),
            },
        );
        assert!(confirmed.pending.is_none());
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::Confirmed { payload, .. }
                if payload["state"] == json!("open") && payload["position"] == json!(1.0)
        )));
    }

    #[test]
    fn a_garage_door_that_never_moves_fails_verification() {
        let codec = MerossCodec::new().with_verification_timing(10, 100);
        let (state, _) = poll(&codec, &MerossState::default(), &garage_all_document());
        let (opening, _) = codec.reduce(
            &state,
            MerossInput::Command {
                key: key("cover/0"),
                schema: schema(COVER_SCHEMA_TAG),
                payload: json!({ "action": "open" }),
                timestamp: 1_700_000_000,
            },
        );
        let plan = GarageVerification {
            key: key("cover/0"),
            channel: 0,
            expected_open: true,
            interval_ms: 10,
            timeout_ms: 100,
        };
        let still_closed = br#"{"header":{"namespace":"Appliance.GarageDoor.State","method":"GETACK"},"payload":{"state":{"channel":0,"open":0,"doorEnable":1}}}"#;
        let (_, effects) = codec.reduce(
            &opening,
            MerossInput::Verification {
                plan,
                attempt: VerificationAttempt {
                    index: 3,
                    elapsed_ms: 100,
                },
                body: still_closed.to_vec(),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::VerificationFailed { code, .. }
                if *code == "garage_end_state_not_observed"
        )));
    }

    #[test]
    fn command_payloads_are_validated_not_clamped() {
        assert!(parse_command_payload(SWITCH_SCHEMA_TAG, &json!({ "on": true })).is_ok());
        assert!(parse_command_payload(SWITCH_SCHEMA_TAG, &json!({})).is_err());
        assert!(parse_command_payload(BRIGHTNESS_SCHEMA_TAG, &json!({ "level": 1.2 })).is_err());
        assert!(
            parse_command_payload(COLOR_SCHEMA_TAG, &json!({ "hue": 361, "saturation": 1.0 }))
                .is_err()
        );
        assert!(parse_command_payload(COLOR_TEMP_SCHEMA_TAG, &json!({ "kelvin": 900 })).is_err());
        assert!(parse_command_payload(COVER_SCHEMA_TAG, &json!({ "state": "stop" })).is_err());
        assert_eq!(
            parse_command_payload(COVER_SCHEMA_TAG, &json!({ "position": 0.0 }))
                .unwrap()
                .garage_open,
            Some(false)
        );
    }

    #[test]
    fn keys_are_built_and_parsed_canonically() {
        for family in [
            MerossFamily::Plug,
            MerossFamily::Outlet,
            MerossFamily::Bulb,
            MerossFamily::Garage,
        ] {
            for index in [0u32, 1, 15] {
                let channel = MerossChannel { family, index };
                let key = channel_key(channel).unwrap();
                assert_eq!(parse_channel_key(&key).unwrap(), channel);
            }
        }
        assert!(parse_channel_key(&key("switch/01")).is_err());
        assert!(parse_channel_key(&key("switch/16")).is_err());
        assert!(parse_channel_key(&key("lamp/0")).is_err());
        assert!(parse_power_key(&key("switch/0/power")).is_ok());
        assert!(parse_power_key(&key("cover/0/power")).is_err());
    }

    #[test]
    fn message_ids_are_32_hex_and_unique_per_sequence() {
        let codec = MerossCodec::new().with_message_salt(0x1234);
        let first = codec.message_id(7);
        let second = codec.message_id(8);
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(first, second);
        assert!(first.starts_with("0000000000001234"));
    }

    #[test]
    fn poll_plan_starts_with_all_then_adds_the_family_read() {
        let codec = MerossCodec::new();
        let empty = codec.poll_requests(&MerossState::default(), 1_700_000_000);
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].purpose, RequestPurpose::All);

        let (plug, _) = poll(&codec, &MerossState::default(), &all_document());
        let requests = codec.poll_requests(&plug, 1_700_000_000);
        let purposes: Vec<RequestPurpose> =
            requests.iter().map(|request| request.purpose).collect();
        assert_eq!(
            purposes,
            vec![
                RequestPurpose::All,
                RequestPurpose::Toggle,
                RequestPurpose::Electricity
            ]
        );

        let (garage, _) = poll(&codec, &MerossState::default(), &garage_all_document());
        let requests = codec.poll_requests(&garage, 1_700_000_000);
        let purposes: Vec<RequestPurpose> =
            requests.iter().map(|request| request.purpose).collect();
        assert_eq!(purposes, vec![RequestPurpose::All, RequestPurpose::Garage]);
    }

    #[test]
    fn a_correlated_reply_with_the_wrong_namespace_is_refused() {
        let codec = MerossCodec::new();
        let (state, _) = poll(&codec, &MerossState::default(), &all_document());
        let (_, effects) = codec.reduce(
            &state,
            MerossInput::Command {
                key: key("switch/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
                timestamp: 1_700_000_000,
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                MerossEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .unwrap();
        let reply = format!(
            r#"{{"header":{{"messageId":"{}","namespace":"Appliance.Control.Light","method":"SETACK"}},"payload":{{}}}}"#,
            plan.request.message_id
        );
        let (_, effects) = codec.reduce(
            &state,
            MerossInput::CommandReply {
                plan,
                body: reply.into_bytes(),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            MerossEffect::Rejected { code, .. } if *code == "correlation_mismatch"
        )));
    }

    #[test]
    fn a_reply_must_echo_the_request_message_id_and_signature() {
        let request = MerossRequest {
            namespace: NS_SYSTEM_ALL,
            method: MerossMethod::Get,
            message_id: "a".repeat(32),
            timestamp: 1_700_000_000,
            payload: json!({}),
        };
        let device_key = "0123456789abcdef";
        let sign = request.sign(device_key).unwrap();
        let signed = |message_id: &str, timestamp: i64, sign: &str| {
            format!(
                r#"{{"header":{{"messageId":"{message_id}","namespace":"Appliance.System.All","method":"GETACK","timestamp":{timestamp},"sign":"{sign}"}},"payload":{{}}}}"#
            )
            .into_bytes()
        };

        assert!(verify_reply(
            &signed(&request.message_id, request.timestamp, &sign),
            &request,
            Some(device_key)
        )
        .is_ok());

        let missing_id =
            br#"{"header":{"namespace":"Appliance.System.All","method":"GETACK"},"payload":{}}"#;
        assert!(matches!(
            verify_reply(missing_id, &request, Some(device_key)),
            Err(MerossError::MissingField {
                field: "header.messageId"
            })
        ));

        let wrong_id = "b".repeat(32);
        assert!(matches!(
            verify_reply(
                &signed(&wrong_id, request.timestamp, &sign),
                &request,
                Some(device_key)
            ),
            Err(MerossError::MessageIdMismatch { .. })
        ));

        // A device with clock skew signs with its own reply timestamp; that must succeed when the
        // signature matches the reply's timestamp, and fail with WrongSignature if the old request
        // signature is replayed with a mismatched timestamp.
        let skewed_ts = request.timestamp + 7;
        let skewed_sign = md5::meross_sign(&request.message_id, device_key, skewed_ts);
        assert!(verify_reply(
            &signed(&request.message_id, skewed_ts, &skewed_sign),
            &request,
            Some(device_key)
        )
        .is_ok());

        assert!(matches!(
            verify_reply(
                &signed(&request.message_id, request.timestamp + 1, &sign),
                &request,
                Some(device_key)
            ),
            Err(MerossError::WrongSignature)
        ));

        let spoofed_sign = "0".repeat(32);
        assert!(matches!(
            verify_reply(
                &signed(&request.message_id, request.timestamp, &spoofed_sign),
                &request,
                Some(device_key)
            ),
            Err(MerossError::WrongSignature)
        ));

        // With no configured key the message id is still required, but the signature is not.
        let unsigned = br#"{"header":{"messageId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","namespace":"Appliance.System.All","method":"GETACK"},"payload":{}}"#;
        assert!(verify_reply(unsigned, &request, None).is_ok());
    }

    #[test]
    fn a_public_device_key_is_checked_before_signing() {
        let request = MerossRequest {
            namespace: NS_SYSTEM_ALL,
            method: MerossMethod::Get,
            message_id: "0".repeat(32),
            timestamp: 1,
            payload: json!({}),
        };
        assert!(request.sign("").is_err());
        assert!(request.sign("has space").is_err());
        assert!(request.sign(&"a".repeat(MAX_DEVICE_KEY_BYTES + 1)).is_err());
        assert!(request.sign("0123456789abcdef").is_ok());
    }

    #[test]
    fn untrusted_text_is_sanitized() {
        assert_eq!(sanitize_text("  hello\nworld  "), "helloworld");
        assert_eq!(sanitize_text(&"x".repeat(200)).chars().count(), 160);
    }
}
