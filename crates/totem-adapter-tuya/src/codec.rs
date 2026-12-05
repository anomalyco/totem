//! Pure functional core of the Tuya local adapter.
//!
//! Everything in this module is a total, deterministic function of its arguments:
//!
//! ```text
//!   poll:    (state, bytes)                    -> (state, [TuyaEffect])
//!   command: (state, key, schema, payload, t)  -> (state, [TuyaEffect])
//!   reply:   (state, plan, retcode, bytes)     -> (state, [TuyaEffect])
//! ```
//!
//! There is no socket, no clock, no key, no task, no lock and no randomness here. The shell in
//! `crate::adapter` owns every effect: it opens the connection, negotiates the session, seals and
//! opens frames, mounts Things, emits Facts and answers Requests. A recorded exchange therefore
//! replays to exactly the same effects.
//!
//! # What the codec decides
//!
//! - which command and JSON document a poll or a Request becomes ([`WireRequest`]);
//! - how a device's data points become Totem surfaces, through the configured [`DpMap`];
//! - which Things to mount, which Facts to emit and which Requests to refuse.
//!
//! The time a request carries (`t`) is an argument, never a clock reading, so a request document
//! is a pure function of the state, the payload and the timestamp the shell supplies.
//!
//! # Keys and schemas
//!
//! One device becomes one thing per channel at `channel/<n>`, advertising the schemas its
//! bindings name, plus one energy thing at `channel/<n>/power` when a power binding exists. No
//! device-supplied string ever becomes a key, a schema tag or a request target.
//!
//! | Surface | Schema | Payload |
//! | --- | --- | --- |
//! | switch | `switch@1` | `{"on": <bool>}` |
//! | outlet | `outlet@1` | `{"on": <bool>, "in_use"?: <bool>}` |
//! | brightness | `brightness@1` | `{"level": 0.0..=1.0}` |
//! | color | `color@1` | `{"hue": 0..=360, "saturation": 0.0..=1.0}` (the device counts percent) |
//! | color_temp | `color_temp@1` | `{"kelvin": 1000..=20000}` |
//! | blind | `blind@1` | `{"position": 0.0..=1.0, "tilt"?: 0.0..=1.0}`, 1.0 fully open |
//! | fan | `fan@1` | `{"on": <bool>, "speed"?: 0..=100}` |
//! | power | `power@1` | `{"watts": <number>, "volts"?, "amps"?}` |
//!
//! # Safety classification
//!
//! Every surface this adapter projects is an ordinary actuation surface and stays standard,
//! `blind@1` included: a blind shades a window and is not a barrier (the shared definition in
//! `totem_adapter_sdk::schemas::blind_schema` says why). [`CRITICAL_SCHEMA_TAGS`] and
//! `crate::adapter::validate_schemas` still refuse a barrier surface registered below critical.
//!
//! # Values are validated, never clamped
//!
//! A reading outside its scale is dropped rather than published, a command outside a schema's
//! documented range is refused rather than reinterpreted, and every device-supplied string that
//! reaches a diagnostic is stripped of control characters and truncated.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Map, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};

use crate::dps::{self, DpValue};
use crate::frame::command;
use crate::mapping::{
    channel_key, parse_channel_key, parse_power_key, power_key, DpField, DpMap, TotemSurface,
    MAX_KELVIN, MIN_KELVIN,
};
use crate::session::TuyaVersion;

/// Schema tag of a switchable state thing.
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";

/// Schema tag of a switchable outlet thing.
pub const OUTLET_SCHEMA_TAG: &str = "outlet@1";

/// Schema tag of a normalized brightness thing.
pub const BRIGHTNESS_SCHEMA_TAG: &str = "brightness@1";

/// Schema tag of a normalized colour thing.
pub const COLOR_SCHEMA_TAG: &str = "color@1";

/// Schema tag of a normalized colour-temperature thing.
pub const COLOR_TEMP_SCHEMA_TAG: &str = "color_temp@1";

/// Schema tag of a normalized blind thing (`0.0` fully closed, `1.0` fully open).
pub const BLIND_SCHEMA_TAG: &str = "blind@1";

/// Schema tag of a fan thing.
pub const FAN_SCHEMA_TAG: &str = "fan@1";

/// Schema tag of a real-time energy reading.
pub const POWER_SCHEMA_TAG: &str = "power@1";

/// Schema tags this adapter classifies as safety-critical.
///
/// A host must register every one of these at `SafetyClass::Critical`; see
/// [`is_critical_schema_tag`]. This adapter projects none of them today and refuses to register
/// any of them below critical, so a future barrier surface cannot be mounted as standard by
/// accident.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Every schema tag this adapter emits.
pub const EMITTED_SCHEMA_TAGS: &[&str] = &[
    SWITCH_SCHEMA_TAG,
    OUTLET_SCHEMA_TAG,
    BRIGHTNESS_SCHEMA_TAG,
    COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG,
    BLIND_SCHEMA_TAG,
    FAN_SCHEMA_TAG,
    POWER_SCHEMA_TAG,
];

/// Every schema tag this adapter accepts a Request under.
pub const ACCEPTED_SCHEMA_TAGS: &[&str] = &[
    SWITCH_SCHEMA_TAG,
    OUTLET_SCHEMA_TAG,
    BRIGHTNESS_SCHEMA_TAG,
    COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG,
    BLIND_SCHEMA_TAG,
    FAN_SCHEMA_TAG,
];

/// Longest device identifier or user identifier a request document may carry, in bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 64;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// Why a wire request is being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPurpose {
    /// Read the device's data points.
    Status,
    /// Perform a command.
    Command,
}

/// One request the shell must frame, seal and send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// Why the request is being sent.
    pub purpose: RequestPurpose,
    /// The Tuya command identifier.
    pub command: u32,
    /// The plaintext JSON document.
    pub payload: Vec<u8>,
}

/// A command the codec has encoded and the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandPlan {
    /// The channel key the command targets.
    pub key: ThingKey,
    /// The schema the command arrived under.
    pub schema: SchemaTag,
    /// The request to send.
    pub request: WireRequest,
    /// The data points the command writes, applied once the device acknowledges.
    pub dps: BTreeMap<u16, DpValue>,
    /// The normalized payload to answer the Request with.
    pub response: Value,
}

/// The normalized change a command requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CommandPatch {
    /// Requested relay or fan state.
    pub on: Option<bool>,
    /// Requested brightness percentage.
    pub level: Option<u8>,
    /// Requested hue in degrees.
    pub hue: Option<u16>,
    /// Requested saturation percentage.
    pub saturation: Option<u8>,
    /// Requested colour temperature in kelvin.
    pub kelvin: Option<u32>,
    /// Requested blind position percentage, where 100 is fully open.
    pub position: Option<u8>,
    /// Requested blind tilt percentage.
    pub tilt: Option<u8>,
    /// Requested fan speed percentage.
    pub speed: Option<u8>,
}

/// One input the shell hands to the codec.
#[derive(Debug, Clone, PartialEq)]
pub enum TuyaInput {
    /// A poll reply arrived, already decrypted.
    Poll {
        /// Which request produced the body.
        purpose: RequestPurpose,
        /// The decrypted JSON body.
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
        /// The timestamp the request document carries, in seconds since the Unix epoch.
        now_s: u64,
    },
    /// The device answered a command.
    CommandReply {
        /// The plan that produced the request.
        plan: CommandPlan,
        /// The device's return code.
        retcode: u32,
        /// The decrypted JSON body, which may be empty.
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
pub enum TuyaEffect {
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
    /// Send one request.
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

/// One channel's normalized view of the device's data points.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ChannelView {
    /// Relay or fan state.
    pub on: Option<bool>,
    /// Outlet load detection.
    pub in_use: Option<bool>,
    /// Brightness percentage.
    pub level: Option<u8>,
    /// Hue in degrees.
    pub hue: Option<u16>,
    /// Saturation percentage.
    pub saturation: Option<u8>,
    /// Colour temperature in kelvin.
    pub kelvin: Option<u32>,
    /// Blind position percentage, where 100 is fully open.
    pub position: Option<u8>,
    /// Blind tilt percentage.
    pub tilt: Option<u8>,
    /// Fan speed percentage.
    pub speed: Option<u8>,
    /// Instantaneous active power in watts.
    pub watts: Option<f64>,
    /// RMS voltage in volts.
    pub volts: Option<f64>,
    /// RMS current in amperes.
    pub amps: Option<f64>,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TuyaState {
    /// The device's data points, merged across replies.
    ///
    /// A reply that omits a data point does not erase it: Tuya devices report a stable set and
    /// omit what did not change, so absence means "not reported this time".
    pub dps: BTreeMap<u16, DpValue>,
    /// The normalized view of every mapped channel, ordered by index.
    pub channels: BTreeMap<u32, ChannelView>,
    /// Whether at least one poll has been folded in.
    pub polled: bool,
    /// The device identifier the device reported, sanitized for display only.
    pub device_id: Option<String>,
}

/// Which document a data-point query carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryPayload {
    /// An empty object, which some firmware wants.
    Empty,
    /// The `gwId` / `devId` / `uid` / `t` identifiers protocol 3.3 devices expect.
    Identifiers,
    /// A `protocol` / `t` document, which newer firmware expects.
    Protocol,
}

/// The shape of the request documents this codec builds.
///
/// Public descriptions agree on the data-point document itself and disagree on which identifiers
/// a given firmware requires, so every field is configuration rather than an assumption. The
/// defaults per revision are documented as inferred and can be overridden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestShape {
    /// Whether to carry `devId` (and `gwId` on a query).
    pub include_device_ids: bool,
    /// The `uid` member, when the firmware wants one.
    pub uid: Option<String>,
    /// The `protocol` member, when the firmware wants one.
    pub protocol_field: Option<u8>,
    /// Whether `t` is a JSON string (protocol 3.3) or a JSON number.
    pub timestamp_as_text: bool,
    /// Which document a data-point query carries.
    pub query_payload: QueryPayload,
}

impl RequestShape {
    /// The default shape for a revision.
    ///
    /// Inferred from public descriptions, not verified against hardware: protocol 3.3 devices are
    /// documented to want the identifier document with a textual timestamp, and newer firmware a
    /// `protocol` / `t` document with a numeric one.
    #[must_use]
    pub fn for_version(version: TuyaVersion) -> Self {
        match version {
            TuyaVersion::V33 => Self {
                include_device_ids: true,
                uid: Some(String::new()),
                protocol_field: None,
                timestamp_as_text: true,
                query_payload: QueryPayload::Identifiers,
            },
            TuyaVersion::V34 | TuyaVersion::V35 => Self {
                include_device_ids: false,
                uid: None,
                protocol_field: None,
                timestamp_as_text: false,
                query_payload: QueryPayload::Protocol,
            },
        }
    }
}

/// Why a command could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EncodeFailure {
    /// The channel has no binding for a field the command needs.
    NoBinding(String),
    /// A value fell outside the binding's scale.
    OutOfRange(String),
}

/// The pure codec: revision, mapping, request shape and the reducer.
#[derive(Debug, Clone, PartialEq)]
pub struct TuyaCodec {
    version: TuyaVersion,
    map: DpMap,
    device_id: Option<String>,
    shape: RequestShape,
    query_command: u32,
    control_command: u32,
}

impl TuyaCodec {
    /// Creates a codec for one revision and one mapping.
    #[must_use]
    pub fn new(version: TuyaVersion, map: DpMap) -> Self {
        Self {
            version,
            map,
            device_id: None,
            shape: RequestShape::for_version(version),
            query_command: command::DP_QUERY,
            control_command: command::CONTROL,
        }
    }

    /// Declares the device identifier request documents carry.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] when the identifier is empty, longer than
    /// [`MAX_IDENTIFIER_BYTES`] or carries a byte outside ASCII alphanumerics, `-` and `_`. The
    /// message never echoes the value.
    pub fn with_device_id(mut self, raw: &str) -> Result<Self, AlgebraError> {
        self.device_id = Some(validate_identifier(raw)?);
        Ok(self)
    }

    /// Replaces the request-document shape.
    #[must_use]
    pub fn with_request_shape(mut self, shape: RequestShape) -> Self {
        self.shape = shape;
        self
    }

    /// Declares the `uid` member request documents carry.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] under the same rules as [`TuyaCodec::with_device_id`].
    pub fn with_uid(mut self, raw: &str) -> Result<Self, AlgebraError> {
        self.shape.uid = Some(validate_identifier(raw)?);
        Ok(self)
    }

    /// Declares the `protocol` member request documents carry.
    #[must_use]
    pub fn with_protocol_field(mut self, protocol: Option<u8>) -> Self {
        self.shape.protocol_field = protocol;
        self
    }

    /// Uses another command for data-point queries.
    ///
    /// Some firmware wants `DP_QUERY_NEW` (0x10) or `CONTROL_NEW` (0x0D) with an explicit
    /// data-point list; the identifier is configuration, not an assumption.
    #[must_use]
    pub fn with_query_command(mut self, command: u32) -> Self {
        self.query_command = command;
        self
    }

    /// Uses another command for control documents.
    #[must_use]
    pub fn with_control_command(mut self, command: u32) -> Self {
        self.control_command = command;
        self
    }

    /// The revision this codec speaks.
    #[must_use]
    pub fn version(&self) -> TuyaVersion {
        self.version
    }

    /// The mapping this codec applies.
    #[must_use]
    pub fn map(&self) -> &DpMap {
        &self.map
    }

    /// The request-document shape this codec builds.
    #[must_use]
    pub fn request_shape(&self) -> &RequestShape {
        &self.shape
    }

    /// The command a data-point query uses.
    #[must_use]
    pub fn query_command(&self) -> u32 {
        self.query_command
    }

    /// The command a control document uses.
    #[must_use]
    pub fn control_command(&self) -> u32 {
        self.control_command
    }

    /// The things the mapping says the device has, mounted before it answers so the device the
    /// person entered is listed at once: each channel with the surfaces its data points feed. A
    /// reading kept on a thing of its own (power) follows when the device reports it.
    #[must_use]
    pub fn entered_mounts(&self) -> Vec<TuyaEffect> {
        self.map
            .channels()
            .into_iter()
            .filter_map(|channel| {
                let key = channel_key(channel).ok()?;
                let inline: Vec<TotemSurface> = self
                    .map
                    .surfaces_for_channel(channel)
                    .into_iter()
                    .filter(|surface| !surface.owns_its_own_thing())
                    .collect();
                (!inline.is_empty()).then(|| TuyaEffect::MountThing {
                    key,
                    emitted: inline.iter().map(|surface| tag(surface.schema_tag())).collect(),
                    accepted: inline
                        .iter()
                        .filter(|surface| surface.is_commandable())
                        .map(|surface| tag(surface.schema_tag()))
                        .collect(),
                })
            })
            .collect()
    }

    /// The data points the mapping names that the device, once it has answered, does not
    /// report: what it was entered as cannot work through them.
    #[must_use]
    pub fn unreported_dps(&self, state: &TuyaState) -> Vec<u16> {
        if !state.polled {
            return Vec::new();
        }
        let mut missing: Vec<u16> = self
            .map
            .bindings()
            .iter()
            .filter(|binding| !binding.surface.owns_its_own_thing())
            .map(|binding| binding.dp)
            .filter(|dp| !state.dps.contains_key(dp))
            .collect();
        missing.sort_unstable();
        missing.dedup();
        missing
    }

    /// The request one poll sends.
    ///
    /// A Tuya device answers one query with every data point it exposes, so a poll is a single
    /// round trip whatever the mapping says.
    #[must_use]
    pub fn poll_requests(&self, now_s: u64) -> Vec<WireRequest> {
        vec![WireRequest {
            purpose: RequestPurpose::Status,
            command: self.query_command,
            payload: self.query_payload(now_s),
        }]
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(&self, state: &TuyaState, input: TuyaInput) -> (TuyaState, Vec<TuyaEffect>) {
        match input {
            TuyaInput::Poll { purpose, body } => self.fold_poll(state, purpose, &body),
            TuyaInput::Command {
                key,
                schema,
                payload,
                now_s,
            } => self.fold_command(state, &key, &schema, &payload, now_s),
            TuyaInput::CommandReply {
                plan,
                retcode,
                body,
            } => self.fold_reply(state, &plan, retcode, &body),
            TuyaInput::TransportFailed { purpose, message } => (
                state.clone(),
                vec![TuyaEffect::Diagnostic {
                    code: transport_failure_code(purpose),
                    message: dps::sanitize_text(&message),
                }],
            ),
        }
    }

    fn query_payload(&self, now_s: u64) -> Vec<u8> {
        let mut object = Map::new();
        match self.shape.query_payload {
            QueryPayload::Empty => {}
            QueryPayload::Identifiers => {
                if let Some(device_id) = &self.device_id {
                    object.insert("gwId".to_string(), json!(device_id));
                    object.insert("devId".to_string(), json!(device_id));
                }
                if let Some(uid) = &self.shape.uid {
                    object.insert("uid".to_string(), json!(uid));
                }
                if let Some(protocol) = self.shape.protocol_field {
                    object.insert("protocol".to_string(), json!(protocol));
                }
                object.insert("t".to_string(), self.timestamp(now_s));
            }
            QueryPayload::Protocol => {
                if let Some(protocol) = self.shape.protocol_field {
                    object.insert("protocol".to_string(), json!(protocol));
                }
                object.insert("t".to_string(), self.timestamp(now_s));
            }
        }
        encode_object(object)
    }

    fn control_payload(&self, dps: &BTreeMap<u16, DpValue>, now_s: u64) -> Vec<u8> {
        let mut object = Map::new();
        if self.shape.include_device_ids {
            if let Some(device_id) = &self.device_id {
                object.insert("devId".to_string(), json!(device_id));
            }
        }
        if let Some(uid) = &self.shape.uid {
            object.insert("uid".to_string(), json!(uid));
        }
        if let Some(protocol) = self.shape.protocol_field {
            object.insert("protocol".to_string(), json!(protocol));
        }
        object.insert("t".to_string(), self.timestamp(now_s));
        object.insert("dps".to_string(), dps::encode_dps_map(dps));
        encode_object(object)
    }

    fn timestamp(&self, now_s: u64) -> Value {
        if self.shape.timestamp_as_text {
            json!(now_s.to_string())
        } else {
            json!(now_s)
        }
    }

    fn fold_poll(
        &self,
        state: &TuyaState,
        purpose: RequestPurpose,
        body: &[u8],
    ) -> (TuyaState, Vec<TuyaEffect>) {
        let mut next = state.clone();
        next.polled = true;

        if purpose != RequestPurpose::Status {
            return (
                next,
                vec![TuyaEffect::Diagnostic {
                    code: "unexpected_poll_purpose",
                    message: "a command reply is not a poll".to_string(),
                }],
            );
        }

        match dps::parse_status_document(body) {
            Ok(document) => {
                for (id, value) in document.dps {
                    next.dps.insert(id, value);
                }
                if let Some(device_id) = document.device_id {
                    next.device_id = Some(device_id);
                }

                let mut effects = Vec::new();
                if document.skipped_keys > 0 {
                    effects.push(TuyaEffect::Diagnostic {
                        code: "unusable_dp_keys",
                        message: format!(
                            "the device reported {} data-point keys this adapter could not read",
                            document.skipped_keys
                        ),
                    });
                }
                let bound = self.map.bound_dps();
                let unmapped = next.dps.keys().filter(|id| !bound.contains(id)).count();
                if unmapped > 0 {
                    effects.push(TuyaEffect::Diagnostic {
                        code: "unmapped_dps",
                        message: format!(
                            "the device reported {unmapped} data points this adapter has no binding for"
                        ),
                    });
                }

                let effects = self.apply_dps(state, &mut next, effects);
                (next, effects)
            }
            Err(err) => (
                next,
                vec![TuyaEffect::Diagnostic {
                    code: "status_unusable",
                    message: dps::sanitize_text(&err.to_string()),
                }],
            ),
        }
    }

    fn fold_command(
        &self,
        state: &TuyaState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
        now_s: u64,
    ) -> (TuyaState, Vec<TuyaEffect>) {
        if parse_power_key(key).is_ok() {
            return reject(
                state,
                "unsupported_schema",
                format!("{POWER_SCHEMA_TAG} is a reading and cannot be commanded"),
            );
        }
        let channel = match parse_channel_key(key) {
            Ok(channel) => channel,
            Err(err) => return reject(state, "unknown_thing", err.to_string()),
        };
        let Some(surface) = TotemSurface::from_schema_tag(schema.as_str()) else {
            return reject(
                state,
                "unsupported_schema",
                format!("{} is not a schema this adapter projects", schema.as_str()),
            );
        };
        if !surface.is_commandable() {
            return reject(
                state,
                "unsupported_schema",
                format!("{} is a reading and cannot be commanded", schema.as_str()),
            );
        }
        if !self.map.surfaces_for_channel(channel).contains(&surface) {
            return reject(
                state,
                "unsupported_schema",
                format!("channel {channel} has no {} binding", surface.as_str()),
            );
        }

        let patch = match parse_command_payload(schema.as_str(), payload) {
            Ok(patch) => patch,
            Err(err) => return reject(state, "invalid_payload", err.to_string()),
        };
        let dps = match self.encode_command(channel, surface, &patch) {
            Ok(dps) => dps,
            Err(EncodeFailure::NoBinding(message)) => {
                return reject(state, "unsupported_schema", message)
            }
            Err(EncodeFailure::OutOfRange(message)) => {
                return reject(state, "invalid_payload", message)
            }
        };

        let plan = CommandPlan {
            key: key.clone(),
            schema: schema.clone(),
            request: WireRequest {
                purpose: RequestPurpose::Command,
                command: self.control_command,
                payload: self.control_payload(&dps, now_s),
            },
            dps,
            response: response_payload(surface, &patch),
        };
        (state.clone(), vec![TuyaEffect::SendRequest { plan }])
    }

    fn encode_command(
        &self,
        channel: u32,
        surface: TotemSurface,
        patch: &CommandPatch,
    ) -> Result<BTreeMap<u16, DpValue>, EncodeFailure> {
        let mut out = BTreeMap::new();
        let missing = |field: DpField| {
            EncodeFailure::NoBinding(format!(
                "channel {channel} has no {} binding for {}",
                surface.as_str(),
                field.as_str()
            ))
        };
        let out_of_range = |field: DpField| {
            EncodeFailure::OutOfRange(format!(
                "the requested {} is outside the range this device's {} data point accepts",
                field.as_str(),
                surface.as_str()
            ))
        };

        match surface {
            TotemSurface::Switch | TotemSurface::Outlet => {
                let on = patch.on.ok_or_else(|| {
                    EncodeFailure::OutOfRange("a relay command must carry a state".to_string())
                })?;
                let binding = self
                    .map
                    .binding(channel, surface, DpField::On)
                    .ok_or_else(|| missing(DpField::On))?;
                out.insert(binding.dp, binding.write_bool(on));
            }
            TotemSurface::Fan => {
                if let Some(on) = patch.on {
                    let binding = self
                        .map
                        .binding(channel, surface, DpField::On)
                        .ok_or_else(|| missing(DpField::On))?;
                    out.insert(binding.dp, binding.write_bool(on));
                }
                if let Some(speed) = patch.speed {
                    let binding = self
                        .map
                        .binding(channel, surface, DpField::Speed)
                        .ok_or_else(|| missing(DpField::Speed))?;
                    let value = binding
                        .write_percent(speed)
                        .ok_or_else(|| out_of_range(DpField::Speed))?;
                    out.insert(binding.dp, value);
                }
                if out.is_empty() {
                    return Err(EncodeFailure::OutOfRange(
                        "a fan command must carry a state or a speed".to_string(),
                    ));
                }
            }
            TotemSurface::Brightness => {
                let level = patch.level.ok_or_else(|| {
                    EncodeFailure::OutOfRange("a brightness command must carry a level".to_string())
                })?;
                let binding = self
                    .map
                    .binding(channel, surface, DpField::Level)
                    .ok_or_else(|| missing(DpField::Level))?;
                let value = binding
                    .write_percent(level)
                    .ok_or_else(|| out_of_range(DpField::Level))?;
                out.insert(binding.dp, value);

                // A dimmer needs its relay alongside a level, so a brightness command asserts it
                // rather than leaving the light off at the new level.
                if let Some(relay) = self.map.binding(channel, TotemSurface::Switch, DpField::On) {
                    out.insert(relay.dp, relay.write_bool(level > 0));
                }
            }
            TotemSurface::Color => {
                let (Some(hue), Some(saturation)) = (patch.hue, patch.saturation) else {
                    return Err(EncodeFailure::OutOfRange(
                        "a colour command must carry a hue and a saturation".to_string(),
                    ));
                };
                let binding = self
                    .map
                    .binding(channel, surface, DpField::Color)
                    .ok_or_else(|| missing(DpField::Color))?;
                let value = binding
                    .write_color(hue, saturation)
                    .ok_or_else(|| out_of_range(DpField::Color))?;
                out.insert(binding.dp, value);
            }
            TotemSurface::ColorTemp => {
                let kelvin = patch.kelvin.ok_or_else(|| {
                    EncodeFailure::OutOfRange(
                        "a colour-temperature command must carry a value".to_string(),
                    )
                })?;
                let binding = self
                    .map
                    .binding(channel, surface, DpField::Kelvin)
                    .ok_or_else(|| missing(DpField::Kelvin))?;
                let value = binding
                    .write_kelvin(kelvin)
                    .ok_or_else(|| out_of_range(DpField::Kelvin))?;
                out.insert(binding.dp, value);
            }
            TotemSurface::Blind => {
                if patch.position.is_none() && patch.tilt.is_none() {
                    return Err(EncodeFailure::OutOfRange(
                        "a blind command must carry a position or a tilt".to_string(),
                    ));
                }
                if let Some(position) = patch.position {
                    let binding = self
                        .map
                        .binding(channel, surface, DpField::Position)
                        .ok_or_else(|| missing(DpField::Position))?;
                    let value = binding
                        .write_percent(position)
                        .ok_or_else(|| out_of_range(DpField::Position))?;
                    out.insert(binding.dp, value);
                }

                if let Some(tilt) = patch.tilt {
                    let binding = self
                        .map
                        .binding(channel, surface, DpField::Tilt)
                        .ok_or_else(|| missing(DpField::Tilt))?;
                    let value = binding
                        .write_percent(tilt)
                        .ok_or_else(|| out_of_range(DpField::Tilt))?;
                    out.insert(binding.dp, value);
                }
            }
            TotemSurface::Power => {
                return Err(EncodeFailure::NoBinding(format!(
                    "{POWER_SCHEMA_TAG} is a reading and cannot be commanded"
                )))
            }
        }

        Ok(out)
    }

    fn fold_reply(
        &self,
        state: &TuyaState,
        plan: &CommandPlan,
        retcode: u32,
        body: &[u8],
    ) -> (TuyaState, Vec<TuyaEffect>) {
        if retcode != 0 {
            return reject(
                state,
                "device_rejected",
                format!("the device answered with return code {retcode}"),
            );
        }

        let mut next = state.clone();
        next.polled = true;
        for (id, value) in &plan.dps {
            next.dps.insert(*id, value.clone());
        }
        if !body.is_empty() {
            if let Ok(document) = dps::parse_status_document(body) {
                for (id, value) in document.dps {
                    next.dps.insert(id, value);
                }
            }
        }

        let mut effects = self.apply_dps(state, &mut next, Vec::new());
        effects.push(TuyaEffect::Respond {
            key: plan.key.clone(),
            schema: plan.schema.clone(),
            payload: plan.response.clone(),
        });
        (next, effects)
    }

    fn apply_dps(
        &self,
        previous: &TuyaState,
        next: &mut TuyaState,
        mut effects: Vec<TuyaEffect>,
    ) -> Vec<TuyaEffect> {
        let mut channels = BTreeMap::new();
        for channel in self.map.channels() {
            let view = channel_view(&self.map, &next.dps, channel);
            let prior = previous.channels.get(&channel);
            let Ok(key) = channel_key(channel) else {
                continue;
            };

            let surfaces = self.map.surfaces_for_channel(channel);
            let inline: Vec<TotemSurface> = surfaces
                .iter()
                .copied()
                .filter(|surface| !surface.owns_its_own_thing())
                .collect();
            let has_state = inline
                .iter()
                .any(|surface| surface_payload(*surface, &view).is_some());

            if prior.is_none() && has_state {
                effects.push(TuyaEffect::MountThing {
                    key: key.clone(),
                    emitted: inline
                        .iter()
                        .map(|surface| tag(surface.schema_tag()))
                        .collect(),
                    accepted: inline
                        .iter()
                        .filter(|surface| surface.is_commandable())
                        .map(|surface| tag(surface.schema_tag()))
                        .collect(),
                });
            }

            for surface in &inline {
                let Some(payload) = surface_payload(*surface, &view) else {
                    continue;
                };
                let unchanged = prior.is_some_and(|state| {
                    surface_payload(*surface, state).as_ref() == Some(&payload)
                });
                if !unchanged {
                    effects.push(TuyaEffect::EmitFact {
                        key: key.clone(),
                        schema: tag(surface.schema_tag()),
                        payload,
                    });
                }
            }

            if let Some(payload) = surface_payload(TotemSurface::Power, &view) {
                let Ok(power) = power_key(channel) else {
                    continue;
                };
                let prior_power =
                    prior.and_then(|state| surface_payload(TotemSurface::Power, state));
                if prior_power.is_none() {
                    effects.push(TuyaEffect::MountThing {
                        key: power.clone(),
                        emitted: vec![tag(POWER_SCHEMA_TAG)],
                        accepted: Vec::new(),
                    });
                }
                if prior_power.as_ref() != Some(&payload) {
                    effects.push(TuyaEffect::EmitFact {
                        key: power,
                        schema: tag(POWER_SCHEMA_TAG),
                        payload,
                    });
                }
            }

            channels.insert(channel, view);
        }

        next.channels = channels;
        effects
    }
}

/// The normalized view of one channel, derived from the mapping and the device's data points.
#[must_use]
pub fn channel_view(map: &DpMap, dps: &BTreeMap<u16, DpValue>, channel: u32) -> ChannelView {
    let mut view = ChannelView::default();
    for binding in map.bindings_for_channel(channel) {
        let Some(value) = dps.get(&binding.dp) else {
            continue;
        };
        match (binding.surface, binding.field) {
            (TotemSurface::Switch | TotemSurface::Outlet | TotemSurface::Fan, DpField::On) => {
                view.on = binding.read_bool(value);
            }
            (TotemSurface::Outlet, DpField::InUse) => view.in_use = binding.read_bool(value),
            (TotemSurface::Brightness, DpField::Level) => view.level = binding.read_percent(value),
            (TotemSurface::Color, DpField::Color) => {
                if let Some((hue, saturation)) = binding.read_color(value) {
                    view.hue = Some(hue);
                    view.saturation = Some(saturation);
                }
            }
            (TotemSurface::ColorTemp, DpField::Kelvin) => view.kelvin = binding.read_kelvin(value),
            (TotemSurface::Blind, DpField::Position) => view.position = binding.read_percent(value),
            (TotemSurface::Blind, DpField::Tilt) => view.tilt = binding.read_percent(value),
            (TotemSurface::Fan, DpField::Speed) => view.speed = binding.read_percent(value),
            (TotemSurface::Power, DpField::Watts) => view.watts = binding.read_scaled(value),
            (TotemSurface::Power, DpField::Volts) => view.volts = binding.read_scaled(value),
            (TotemSurface::Power, DpField::Amps) => view.amps = binding.read_scaled(value),
            _ => {}
        }
    }
    view
}

/// The payload one surface projects, or `None` when the device has not reported what it needs.
#[must_use]
pub fn surface_payload(surface: TotemSurface, view: &ChannelView) -> Option<Value> {
    match surface {
        TotemSurface::Switch => view.on.map(|on| json!({ "on": on })),
        TotemSurface::Outlet => view.on.map(|on| {
            let mut payload = json!({ "on": on });
            if let Some(in_use) = view.in_use {
                payload["in_use"] = json!(in_use);
            }
            payload
        }),
        TotemSurface::Fan => view.on.map(|on| {
            let mut payload = json!({ "on": on });
            if let Some(speed) = view.speed {
                payload["speed"] = json!(speed);
            }
            payload
        }),
        TotemSurface::Brightness => view
            .level
            .map(|level| json!({ "level": f64::from(level) / 100.0 })),
        TotemSurface::Color => match (view.hue, view.saturation) {
            (Some(hue), Some(saturation)) => Some(json!({
                "hue": hue,
                "saturation": f64::from(saturation.min(100)) / 100.0
            })),
            _ => None,
        },
        TotemSurface::ColorTemp => view.kelvin.map(|kelvin| json!({ "kelvin": kelvin })),
        TotemSurface::Blind => view.position.map(|position| {
            let mut payload = json!({ "position": f64::from(position.min(100)) / 100.0 });
            if let Some(tilt) = view.tilt {
                payload["tilt"] = json!(f64::from(tilt.min(100)) / 100.0);
            }
            payload
        }),
        TotemSurface::Power => view.watts.map(|watts| {
            let mut payload = json!({ "watts": watts });
            if let Some(volts) = view.volts {
                payload["volts"] = json!(volts);
            }
            if let Some(amps) = view.amps {
                payload["amps"] = json!(amps);
            }
            payload
        }),
    }
}

/// Validates one command payload and turns it into a normalized patch.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the schema is not a command schema this adapter
/// accepts, or when the payload is missing a required field or carries a value outside its
/// documented range. Nothing is clamped.
pub fn parse_command_payload(tag: &str, payload: &Value) -> Result<CommandPatch, AlgebraError> {
    let unsupported = |message: String| AlgebraError::UnsupportedCommand { message };
    let number = |key: &str| -> Result<f64, AlgebraError> {
        payload
            .get(key)
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite())
            .ok_or_else(|| unsupported(format!("payload must carry a numeric '{key}'")))
    };
    let flag = |key: &str| -> Result<bool, AlgebraError> {
        payload
            .get(key)
            .and_then(Value::as_bool)
            .ok_or_else(|| unsupported(format!("payload must carry a boolean '{key}'")))
    };

    match TotemSurface::from_schema_tag(tag) {
        Some(TotemSurface::Switch) | Some(TotemSurface::Outlet) => Ok(CommandPatch {
            on: Some(flag("on")?),
            ..CommandPatch::default()
        }),
        Some(TotemSurface::Fan) => {
            let on = match payload.get("on") {
                Some(_) => Some(flag("on")?),
                None => None,
            };
            let speed = match payload.get("speed") {
                Some(_) => {
                    let raw = number("speed")?;
                    if !(0.0..=100.0).contains(&raw) {
                        return Err(unsupported("speed must be within 0..=100".to_string()));
                    }
                    Some(raw.round() as u8)
                }
                None => None,
            };
            if on.is_none() && speed.is_none() {
                return Err(unsupported(
                    "a fan command must carry 'on' or 'speed'".to_string(),
                ));
            }
            Ok(CommandPatch {
                on,
                speed,
                ..CommandPatch::default()
            })
        }
        Some(TotemSurface::Brightness) => {
            let level = number("level")?;
            if !(0.0..=1.0).contains(&level) {
                return Err(unsupported(
                    "brightness level must be within 0.0..=1.0".to_string(),
                ));
            }
            Ok(CommandPatch {
                level: Some((level * 100.0).round().clamp(0.0, 100.0) as u8),
                ..CommandPatch::default()
            })
        }
        Some(TotemSurface::Color) => {
            let hue = number("hue")?;
            if !(0.0..=360.0).contains(&hue) {
                return Err(unsupported("hue must be within 0..=360".to_string()));
            }
            // `color@1` counts saturation from 0.0 to 1.0; the device counts whole percent.
            let saturation = number("saturation")? * 100.0;
            if !(0.0..=100.0).contains(&saturation) {
                return Err(unsupported("saturation must be within 0.0..=1.0".to_string()));
            }
            Ok(CommandPatch {
                hue: Some(hue.round() as u16),
                saturation: Some(saturation.round().clamp(0.0, 100.0) as u8),
                ..CommandPatch::default()
            })
        }
        Some(TotemSurface::ColorTemp) => {
            if let Some(kelvin) = payload.get("kelvin") {
                let kelvin = kelvin
                    .as_i64()
                    .ok_or_else(|| unsupported("kelvin must be an integer".to_string()))?;
                if !(i64::from(MIN_KELVIN)..=i64::from(MAX_KELVIN)).contains(&kelvin) {
                    return Err(unsupported(format!(
                        "kelvin must be within {MIN_KELVIN}..={MAX_KELVIN}"
                    )));
                }
                return Ok(CommandPatch {
                    kelvin: Some(kelvin as u32),
                    ..CommandPatch::default()
                });
            }
            let mireds = payload
                .get("mireds")
                .and_then(Value::as_i64)
                .filter(|mireds| (50..=1_000).contains(mireds))
                .ok_or_else(|| {
                    unsupported("payload must carry 'kelvin' or 'mireds'".to_string())
                })?;
            let kelvin = (1_000_000.0 / mireds as f64)
                .round()
                .clamp(f64::from(MIN_KELVIN), f64::from(MAX_KELVIN))
                as u32;
            Ok(CommandPatch {
                kelvin: Some(kelvin),
                ..CommandPatch::default()
            })
        }
        Some(TotemSurface::Blind) => {
            // `blind@1` counts from 0.0 fully closed to 1.0 fully open; the device counts whole
            // percent, and a binding marked `invert` turns it round for a device that counts
            // the other way.
            let percent = |field: &str| -> Result<Option<u8>, AlgebraError> {
                let Some(raw) = payload.get(field) else {
                    return Ok(None);
                };
                let raw = raw
                    .as_f64()
                    .filter(|value| value.is_finite())
                    .ok_or_else(|| unsupported(format!("{field} must be a number")))?;
                if !(0.0..=1.0).contains(&raw) {
                    return Err(unsupported(format!("{field} must be within 0.0..=1.0")));
                }
                Ok(Some((raw * 100.0).round().clamp(0.0, 100.0) as u8))
            };
            let action = match payload.get("action").and_then(Value::as_str) {
                Some("open") => Some(100),
                Some("close") => Some(0),
                Some("stop") => {
                    return Err(unsupported(
                        "this blind has no stop data point; set a position instead".to_string(),
                    ))
                }
                Some(other) => {
                    return Err(unsupported(format!(
                        "unsupported blind action '{}'; expected open or close",
                        other.chars().take(16).collect::<String>()
                    )))
                }
                None => None,
            };
            let position = action
                .or(percent("position")?)
                .or(percent("target_position")?);
            let tilt = percent("tilt")?.or(percent("target_tilt")?);
            if position.is_none() && tilt.is_none() {
                return Err(unsupported(
                    "a blind command must carry 'position', 'target_position', 'tilt' or 'action'"
                        .to_string(),
                ));
            }

            Ok(CommandPatch {
                position,
                tilt,
                ..CommandPatch::default()
            })
        }
        Some(TotemSurface::Power) => Err(unsupported(format!(
            "{POWER_SCHEMA_TAG} is a reading and cannot be commanded"
        ))),
        None => Err(unsupported(format!(
            "schema {tag} is not a command this adapter accepts"
        ))),
    }
}

/// The normalized payload a command is answered with.
#[must_use]
pub fn response_payload(surface: TotemSurface, patch: &CommandPatch) -> Value {
    match surface {
        TotemSurface::Switch | TotemSurface::Outlet => {
            json!({ "on": patch.on.unwrap_or(false) })
        }
        TotemSurface::Fan => {
            let mut payload = Map::new();
            if let Some(on) = patch.on {
                payload.insert("on".to_string(), json!(on));
            }
            if let Some(speed) = patch.speed {
                payload.insert("speed".to_string(), json!(speed));
            }
            Value::Object(payload)
        }
        TotemSurface::Brightness => json!({
            "level": f64::from(patch.level.unwrap_or_default()) / 100.0
        }),
        TotemSurface::Color => json!({
            "hue": patch.hue.unwrap_or_default(),
            "saturation": f64::from(patch.saturation.unwrap_or_default().min(100)) / 100.0
        }),
        TotemSurface::ColorTemp => json!({ "kelvin": patch.kelvin.unwrap_or_default() }),
        TotemSurface::Blind => {
            let mut payload = Map::new();
            if let Some(position) = patch.position {
                payload.insert(
                    "position".to_string(),
                    json!(f64::from(position.min(100)) / 100.0),
                );
            }
            if let Some(tilt) = patch.tilt {
                payload.insert("tilt".to_string(), json!(f64::from(tilt.min(100)) / 100.0));
            }
            Value::Object(payload)
        }
        TotemSurface::Power => json!({ "ok": true }),
    }
}

fn validate_identifier(raw: &str) -> Result<String, AlgebraError> {
    let valid = !raw.is_empty()
        && raw.len() <= MAX_IDENTIFIER_BYTES
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if !valid {
        return Err(AlgebraError::InvalidKey {
            key: "<device identifier>".to_string(),
            reason: format!(
                "an identifier must be 1..={MAX_IDENTIFIER_BYTES} bytes of ASCII alphanumerics, '-' or '_'"
            ),
        });
    }
    Ok(raw.to_string())
}

fn encode_object(object: Map<String, Value>) -> Vec<u8> {
    serde_json::to_vec(&Value::Object(object)).unwrap_or_else(|_| b"{}".to_vec())
}

fn transport_failure_code(purpose: RequestPurpose) -> &'static str {
    match purpose {
        RequestPurpose::Status => "status_transport_failed",
        RequestPurpose::Command => "command_transport_failed",
    }
}

fn reject(
    state: &TuyaState,
    code: &'static str,
    message: impl Into<String>,
) -> (TuyaState, Vec<TuyaEffect>) {
    (
        state.clone(),
        vec![TuyaEffect::Rejected {
            code,
            message: dps::sanitize_text(&message.into()),
        }],
    )
}

/// Builds a schema tag from one of this module's compile-time constants.
///
/// Every caller passes a literal from the tag constants above, all of which satisfy
/// `SchemaTag`'s grammar; `every_schema_tag_this_module_uses_validates` pins that.
fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("every tag this module uses is a static, valid schema tag")
}

impl fmt::Display for RequestPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("status"),
            Self::Command => f.write_str("command"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::{DpBinding, DpScale};

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("valid test key")
    }

    fn schema(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("valid test tag")
    }

    fn plug_map() -> DpMap {
        DpMap::new(vec![
            DpBinding {
                dp: 1,
                surface: TotemSurface::Switch,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 18,
                surface: TotemSurface::Power,
                field: Some(DpField::Watts),
                channel: 0,
                scale: Some(DpScale::Scaled { divisor: 10.0 }),
                invert: false,
            },
        ])
        .expect("a valid mapping")
    }

    fn bulb_map() -> DpMap {
        DpMap::new(vec![
            DpBinding {
                dp: 1,
                surface: TotemSurface::Switch,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 2,
                surface: TotemSurface::Brightness,
                field: None,
                channel: 0,
                scale: Some(DpScale::Percent { min: 10, max: 1000 }),
                invert: false,
            },
            DpBinding {
                dp: 5,
                surface: TotemSurface::Color,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 24,
                surface: TotemSurface::ColorTemp,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            },
        ])
        .expect("a valid mapping")
    }

    fn poll(codec: &TuyaCodec, state: &TuyaState, body: &str) -> (TuyaState, Vec<TuyaEffect>) {
        codec.reduce(
            state,
            TuyaInput::Poll {
                purpose: RequestPurpose::Status,
                body: body.as_bytes().to_vec(),
            },
        )
    }

    fn fact_keys(effects: &[TuyaEffect]) -> Vec<(String, String)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                TuyaEffect::EmitFact { key, schema, .. } => {
                    Some((key.as_str().to_string(), schema.as_str().to_string()))
                }
                _ => None,
            })
            .collect()
    }

    const PLUG_STATUS: &str = r#"{"devId":"abc123","dps":{"1":true,"18":304}}"#;
    const BULB_STATUS: &str =
        r#"{"devId":"bulb1","dps":{"1":true,"2":505,"5":"ff0000","24":2700}}"#;

    #[test]
    fn every_schema_tag_this_module_uses_validates() {
        for raw in EMITTED_SCHEMA_TAGS {
            assert_eq!(
                SchemaTag::new(raw).expect("declared tag is valid").as_str(),
                *raw
            );
        }
        for raw in ACCEPTED_SCHEMA_TAGS {
            assert!(
                EMITTED_SCHEMA_TAGS.contains(raw),
                "{raw} must be emitted too"
            );
        }
        assert!(!ACCEPTED_SCHEMA_TAGS.contains(&POWER_SCHEMA_TAG));
        for surface in TotemSurface::ALL {
            assert!(EMITTED_SCHEMA_TAGS.contains(&surface.schema_tag()));
        }
    }

    #[test]
    fn critical_tags_are_the_barrier_surfaces() {
        assert!(!is_critical_schema_tag(BLIND_SCHEMA_TAG));
        assert!(is_critical_schema_tag("cover@1"));
        assert!(is_critical_schema_tag("lock@1"));
        assert!(!is_critical_schema_tag(SWITCH_SCHEMA_TAG));
        assert!(!is_critical_schema_tag(POWER_SCHEMA_TAG));
    }

    #[test]
    fn a_plug_poll_mounts_and_emits() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (state, effects) = poll(&codec, &TuyaState::default(), PLUG_STATUS);

        assert!(state.polled);
        assert_eq!(state.device_id.as_deref(), Some("abc123"));
        assert_eq!(state.channels.len(), 1);
        assert_eq!(state.channels[&0].on, Some(true));
        assert_eq!(state.channels[&0].watts, Some(30.4));

        assert!(effects.iter().any(|effect| matches!(
            effect,
            TuyaEffect::MountThing { key, .. } if key.as_str() == "channel/0"
        )));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            TuyaEffect::MountThing { key, .. } if key.as_str() == "channel/0/power"
        )));
        let mut emitted = fact_keys(&effects);
        emitted.sort();
        assert_eq!(
            emitted,
            vec![
                ("channel/0".to_string(), "switch@1".to_string()),
                ("channel/0/power".to_string(), "power@1".to_string()),
            ]
        );
    }

    #[test]
    fn an_unchanged_poll_emits_nothing_and_replays_exactly() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (first, _) = poll(&codec, &TuyaState::default(), PLUG_STATUS);
        let (second, effects) = poll(&codec, &first, PLUG_STATUS);
        assert_eq!(second, first);
        assert!(effects.is_empty());

        let replay = poll(&codec, &first, PLUG_STATUS);
        assert_eq!(replay, (second, effects));
    }

    #[test]
    fn a_bulb_poll_emits_every_surface_it_reports() {
        let codec = TuyaCodec::new(TuyaVersion::V35, bulb_map());
        let (state, effects) = poll(&codec, &TuyaState::default(), BULB_STATUS);

        assert_eq!(state.channels[&0].level, Some(50));
        assert_eq!(state.channels[&0].hue, Some(0));
        assert_eq!(state.channels[&0].saturation, Some(100));
        assert_eq!(state.channels[&0].kelvin, Some(2700));

        let mut emitted = fact_keys(&effects);
        emitted.sort();
        assert_eq!(
            emitted,
            vec![
                ("channel/0".to_string(), "brightness@1".to_string()),
                ("channel/0".to_string(), "color@1".to_string()),
                ("channel/0".to_string(), "color_temp@1".to_string()),
                ("channel/0".to_string(), "switch@1".to_string()),
            ]
        );
    }

    #[test]
    fn an_unmapped_data_point_is_reported_without_being_published() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (_, effects) = poll(
            &codec,
            &TuyaState::default(),
            r#"{"dps":{"1":true,"101":"blue","0":1}}"#,
        );
        let codes: Vec<&str> = effects
            .iter()
            .filter_map(|effect| match effect {
                TuyaEffect::Diagnostic { code, .. } => Some(*code),
                _ => None,
            })
            .collect();
        assert!(codes.contains(&"unmapped_dps"));
        assert!(codes.contains(&"unusable_dp_keys"));
        assert_eq!(
            fact_keys(&effects),
            vec![("channel/0".to_string(), "switch@1".to_string())]
        );
    }

    #[test]
    fn an_unusable_status_reply_is_a_diagnostic_not_a_wipe() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (state, _) = poll(&codec, &TuyaState::default(), PLUG_STATUS);
        let (next, effects) = poll(&codec, &state, "not json");
        assert_eq!(next.channels, state.channels);
        assert!(matches!(
            effects[0],
            TuyaEffect::Diagnostic {
                code: "status_unusable",
                ..
            }
        ));
    }

    #[test]
    fn a_missing_data_point_keeps_its_previous_value() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (state, _) = poll(&codec, &TuyaState::default(), PLUG_STATUS);
        let (next, effects) = poll(&codec, &state, r#"{"dps":{"1":false}}"#);
        assert_eq!(next.channels[&0].on, Some(false));
        assert_eq!(next.channels[&0].watts, Some(30.4));
        assert_eq!(
            fact_keys(&effects),
            vec![("channel/0".to_string(), "switch@1".to_string())]
        );
    }

    #[test]
    fn a_switch_command_is_encoded_and_acknowledged() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map())
            .with_device_id("abc123")
            .unwrap();
        let (state, _) = poll(&codec, &TuyaState::default(), PLUG_STATUS);

        let (next, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: key("channel/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
                now_s: 1_700_000_000,
            },
        );
        assert_eq!(next, state);
        let plan = match &effects[0] {
            TuyaEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        assert_eq!(plan.request.command, command::CONTROL);
        let document: Value = serde_json::from_slice(&plan.request.payload).unwrap();
        assert_eq!(document["dps"], json!({ "1": false }));
        assert_eq!(document["devId"], json!("abc123"));
        assert_eq!(document["t"], json!("1700000000"));
        assert_eq!(plan.response, json!({ "on": false }));

        let (next, effects) = codec.reduce(
            &state,
            TuyaInput::CommandReply {
                plan,
                retcode: 0,
                body: Vec::new(),
            },
        );
        assert_eq!(next.channels[&0].on, Some(false));
        assert_eq!(
            fact_keys(&effects),
            vec![("channel/0".to_string(), "switch@1".to_string())]
        );
        assert!(matches!(
            effects.last(),
            Some(TuyaEffect::Respond { schema, payload, .. })
                if schema.as_str() == "switch@1" && payload == &json!({ "on": false })
        ));
    }

    #[test]
    fn a_brightness_command_also_asserts_the_relay() {
        let codec = TuyaCodec::new(TuyaVersion::V34, bulb_map());
        let (state, _) = poll(&codec, &TuyaState::default(), BULB_STATUS);
        let (_, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: key("channel/0"),
                schema: schema(BRIGHTNESS_SCHEMA_TAG),
                payload: json!({ "level": 0.25 }),
                now_s: 1,
            },
        );
        let plan = match &effects[0] {
            TuyaEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        // 25% of the 10..=1000 range is 257.5, rounded to 258.
        assert_eq!(plan.dps[&2], DpValue::Int(258));
        assert_eq!(plan.dps[&1], DpValue::Bool(true));
        assert_eq!(plan.response, json!({ "level": 0.25 }));
    }

    #[test]
    fn a_colour_command_becomes_a_hex_data_point() {
        let codec = TuyaCodec::new(TuyaVersion::V35, bulb_map());
        let (state, _) = poll(&codec, &TuyaState::default(), BULB_STATUS);
        let (_, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: key("channel/0"),
                schema: schema(COLOR_SCHEMA_TAG),
                payload: json!({ "hue": 120.0, "saturation": 1.0 }),
                now_s: 1,
            },
        );
        let plan = match &effects[0] {
            TuyaEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        assert_eq!(plan.dps[&5], DpValue::Text("00ff00".to_string()));
        assert_eq!(plan.response, json!({ "hue": 120, "saturation": 1.0 }));
    }

    #[test]
    fn a_rejected_device_reply_does_not_change_state() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (state, _) = poll(&codec, &TuyaState::default(), PLUG_STATUS);
        let (_, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: key("channel/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
                now_s: 1,
            },
        );
        let plan = match &effects[0] {
            TuyaEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        let (next, effects) = codec.reduce(
            &state,
            TuyaInput::CommandReply {
                plan,
                retcode: 1,
                body: Vec::new(),
            },
        );
        assert_eq!(next, state);
        assert!(matches!(
            &effects[0],
            TuyaEffect::Rejected {
                code: "device_rejected",
                ..
            }
        ));
    }

    #[test]
    fn commands_are_refused_for_the_wrong_thing_schema_or_channel() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (state, _) = poll(&codec, &TuyaState::default(), PLUG_STATUS);

        for (key_raw, schema_raw, expected) in [
            ("channel/0", BRIGHTNESS_SCHEMA_TAG, "unsupported_schema"),
            ("channel/1", SWITCH_SCHEMA_TAG, "unsupported_schema"),
            ("channel/0/power", SWITCH_SCHEMA_TAG, "unsupported_schema"),
            ("channel/0", POWER_SCHEMA_TAG, "unsupported_schema"),
            ("switch/0", SWITCH_SCHEMA_TAG, "unknown_thing"),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                TuyaInput::Command {
                    key: key(key_raw),
                    schema: schema(schema_raw),
                    payload: json!({ "on": true, "level": 0.5, "watts": 1.0 }),
                    now_s: 1,
                },
            );
            assert!(
                matches!(&effects[0], TuyaEffect::Rejected { code, .. } if *code == expected),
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
        assert_eq!(patch.level, Some(26));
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
            &json!({ "hue": 10.0, "saturation": 80.0 })
        )
        .is_err(), "saturation is 0.0 to 1.0, never percent");
        assert!(parse_command_payload(
            COLOR_SCHEMA_TAG,
            &json!({ "hue": 400.0, "saturation": 1.0 })
        )
        .is_err());
        assert!(parse_command_payload(COLOR_SCHEMA_TAG, &json!({ "hue": 10.0 })).is_err());

        let patch =
            parse_command_payload(COLOR_TEMP_SCHEMA_TAG, &json!({ "kelvin": 4000 })).unwrap();
        assert_eq!(patch.kelvin, Some(4000));
        let patch =
            parse_command_payload(COLOR_TEMP_SCHEMA_TAG, &json!({ "mireds": 250 })).unwrap();
        assert_eq!(patch.kelvin, Some(4000));
        assert!(parse_command_payload(COLOR_TEMP_SCHEMA_TAG, &json!({ "kelvin": 100 })).is_err());

        let patch = parse_command_payload(FAN_SCHEMA_TAG, &json!({ "speed": 40 })).unwrap();
        assert_eq!(patch.speed, Some(40));
        assert_eq!(patch.on, None);
        assert!(parse_command_payload(FAN_SCHEMA_TAG, &json!({ "speed": 140 })).is_err());
        assert!(parse_command_payload(FAN_SCHEMA_TAG, &json!({})).is_err());

        let patch = parse_command_payload(BLIND_SCHEMA_TAG, &json!({ "position": 0.5 })).unwrap();
        assert_eq!(patch.position, Some(50));
        let patch =
            parse_command_payload(BLIND_SCHEMA_TAG, &json!({ "target_position": 0.25 })).unwrap();
        assert_eq!(patch.position, Some(25));
        let patch = parse_command_payload(BLIND_SCHEMA_TAG, &json!({ "action": "open" })).unwrap();
        assert_eq!(patch.position, Some(100));
        let patch = parse_command_payload(BLIND_SCHEMA_TAG, &json!({ "tilt": 0.3 })).unwrap();
        assert_eq!((patch.position, patch.tilt), (None, Some(30)));
        assert!(parse_command_payload(BLIND_SCHEMA_TAG, &json!({ "position": 50 })).is_err());
        assert!(parse_command_payload(BLIND_SCHEMA_TAG, &json!({ "action": "stop" })).is_err());
        assert!(parse_command_payload(BLIND_SCHEMA_TAG, &json!({})).is_err());

        assert!(parse_command_payload(POWER_SCHEMA_TAG, &json!({ "watts": 1.0 })).is_err());
        assert!(parse_command_payload("cover@1", &json!({ "position": 0.5 })).is_err());
    }

    #[test]
    fn a_blind_binding_projects_position_and_tilt() {
        let map = DpMap::new(vec![
            DpBinding {
                dp: 1,
                surface: TotemSurface::Blind,
                field: Some(DpField::Position),
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 2,
                surface: TotemSurface::Blind,
                field: Some(DpField::Tilt),
                channel: 0,
                scale: None,
                invert: false,
            },
        ])
        .unwrap();
        let codec = TuyaCodec::new(TuyaVersion::V35, map);
        let (state, effects) = poll(&codec, &TuyaState::default(), r#"{"dps":{"1":50,"2":25}}"#);
        assert_eq!(state.channels[&0].position, Some(50));
        assert_eq!(state.channels[&0].tilt, Some(25));
        let payload = effects
            .iter()
            .find_map(|effect| match effect {
                TuyaEffect::EmitFact {
                    schema, payload, ..
                } if schema.as_str() == BLIND_SCHEMA_TAG => Some(payload.clone()),
                _ => None,
            })
            .expect("a blind fact");
        assert_eq!(payload, json!({ "position": 0.5, "tilt": 0.25 }));

        // A blind command writes both data points.
        let (_, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: key("channel/0"),
                schema: schema(BLIND_SCHEMA_TAG),
                payload: json!({ "position": 1.0, "tilt": 0.0 }),
                now_s: 1,
            },
        );
        let plan = match &effects[0] {
            TuyaEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        assert_eq!(plan.dps[&1], DpValue::Int(100));
        assert_eq!(plan.dps[&2], DpValue::Int(0));
    }

    #[test]
    fn a_fan_binding_projects_state_and_speed() {
        let map = DpMap::new(vec![
            DpBinding {
                dp: 1,
                surface: TotemSurface::Fan,
                field: Some(DpField::On),
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 3,
                surface: TotemSurface::Fan,
                field: Some(DpField::Speed),
                channel: 0,
                scale: Some(DpScale::Percent { min: 1, max: 3 }),
                invert: false,
            },
        ])
        .unwrap();
        let codec = TuyaCodec::new(TuyaVersion::V35, map);
        let (_, effects) = poll(&codec, &TuyaState::default(), r#"{"dps":{"1":true,"3":2}}"#);
        let payload = effects
            .iter()
            .find_map(|effect| match effect {
                TuyaEffect::EmitFact {
                    schema, payload, ..
                } if schema.as_str() == FAN_SCHEMA_TAG => Some(payload.clone()),
                _ => None,
            })
            .expect("a fan fact");
        assert_eq!(payload, json!({ "on": true, "speed": 50 }));
    }

    #[test]
    fn poll_requests_follow_the_configured_shape() {
        let v33 = TuyaCodec::new(TuyaVersion::V33, plug_map())
            .with_device_id("abc123")
            .unwrap();
        let request = &v33.poll_requests(1_700_000_000)[0];
        assert_eq!(request.command, command::DP_QUERY);
        let document: Value = serde_json::from_slice(&request.payload).unwrap();
        assert_eq!(document["gwId"], json!("abc123"));
        assert_eq!(document["devId"], json!("abc123"));
        assert_eq!(document["uid"], json!(""));
        assert_eq!(document["t"], json!("1700000000"));

        let v35 = TuyaCodec::new(TuyaVersion::V35, plug_map()).with_protocol_field(Some(5));
        let request = &v35.poll_requests(1_700_000_000)[0];
        let document: Value = serde_json::from_slice(&request.payload).unwrap();
        assert_eq!(document["protocol"], json!(5));
        assert_eq!(document["t"], json!(1_700_000_000u64));
        assert!(document.get("devId").is_none());

        let empty = TuyaCodec::new(TuyaVersion::V35, plug_map()).with_request_shape(RequestShape {
            query_payload: QueryPayload::Empty,
            ..RequestShape::for_version(TuyaVersion::V35)
        });
        assert_eq!(empty.poll_requests(1)[0].payload, b"{}".to_vec());
    }

    #[test]
    fn query_and_control_commands_are_configurable() {
        let codec = TuyaCodec::new(TuyaVersion::V34, plug_map())
            .with_query_command(command::DP_QUERY_NEW)
            .with_control_command(command::CONTROL_NEW);
        assert_eq!(codec.query_command(), command::DP_QUERY_NEW);
        assert_eq!(codec.control_command(), command::CONTROL_NEW);
        assert_eq!(codec.poll_requests(1)[0].command, command::DP_QUERY_NEW);
    }

    #[test]
    fn identifiers_are_validated_without_being_echoed() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        assert!(codec.clone().with_device_id("abc-123_XYZ").is_ok());
        let err = codec.clone().with_device_id("bad id").unwrap_err();
        let rendered = err.to_string();
        assert!(!rendered.contains("bad id"), "{rendered}");
        assert!(codec.clone().with_device_id("").is_err());
        assert!(codec
            .clone()
            .with_device_id(&"a".repeat(MAX_IDENTIFIER_BYTES + 1))
            .is_err());
    }

    #[test]
    fn transport_failures_become_sanitized_diagnostics() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (state, effects) = codec.reduce(
            &TuyaState::default(),
            TuyaInput::TransportFailed {
                purpose: RequestPurpose::Status,
                message: "connect failed\nfor a device".to_string(),
            },
        );
        assert_eq!(state, TuyaState::default());
        match &effects[0] {
            TuyaEffect::Diagnostic { code, message } => {
                assert_eq!(*code, "status_transport_failed");
                assert!(!message.contains('\n'));
            }
            other => panic!("expected a diagnostic, got {other:?}"),
        }
    }

    #[test]
    fn a_command_reply_body_updates_the_device_view() {
        let codec = TuyaCodec::new(TuyaVersion::V33, plug_map());
        let (state, _) = poll(&codec, &TuyaState::default(), PLUG_STATUS);
        let (_, effects) = codec.reduce(
            &state,
            TuyaInput::Command {
                key: key("channel/0"),
                schema: schema(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": false }),
                now_s: 1,
            },
        );
        let plan = match &effects[0] {
            TuyaEffect::SendRequest { plan } => plan.clone(),
            other => panic!("expected a send request, got {other:?}"),
        };
        let (next, effects) = codec.reduce(
            &state,
            TuyaInput::CommandReply {
                plan,
                retcode: 0,
                body: br#"{"dps":{"18":120}}"#.to_vec(),
            },
        );
        assert_eq!(next.channels[&0].on, Some(false));
        assert_eq!(next.channels[&0].watts, Some(12.0));
        let mut emitted = fact_keys(&effects);
        emitted.sort();
        assert_eq!(
            emitted,
            vec![
                ("channel/0".to_string(), "switch@1".to_string()),
                ("channel/0/power".to_string(), "power@1".to_string()),
            ]
        );
    }

    #[test]
    fn a_multi_channel_device_becomes_several_things() {
        let map = DpMap::new(vec![
            DpBinding {
                dp: 1,
                surface: TotemSurface::Switch,
                field: None,
                channel: 0,
                scale: None,
                invert: false,
            },
            DpBinding {
                dp: 2,
                surface: TotemSurface::Switch,
                field: None,
                channel: 1,
                scale: None,
                invert: false,
            },
        ])
        .unwrap();
        let codec = TuyaCodec::new(TuyaVersion::V33, map);
        let (state, effects) = poll(
            &codec,
            &TuyaState::default(),
            r#"{"dps":{"1":true,"2":false}}"#,
        );
        assert_eq!(state.channels.len(), 2);
        assert_eq!(
            fact_keys(&effects),
            vec![
                ("channel/0".to_string(), "switch@1".to_string()),
                ("channel/1".to_string(), "switch@1".to_string()),
            ]
        );
    }

    #[test]
    fn an_out_of_range_reading_is_dropped_rather_than_published() {
        let codec = TuyaCodec::new(TuyaVersion::V33, bulb_map());
        let (state, effects) = poll(
            &codec,
            &TuyaState::default(),
            r#"{"dps":{"1":true,"2":5000,"5":"nothex","24":10}}"#,
        );
        assert_eq!(state.channels[&0].level, None);
        assert_eq!(state.channels[&0].hue, None);
        assert_eq!(state.channels[&0].kelvin, None);
        assert_eq!(
            fact_keys(&effects),
            vec![("channel/0".to_string(), "switch@1".to_string())]
        );
    }
}
