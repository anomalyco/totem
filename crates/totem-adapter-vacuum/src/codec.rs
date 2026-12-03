//! The pure Valetudo codec.
//!
//! Everything in this module is a function from values to values:
//!
//! ```text
//!   state:       (state, status, bytes)          -> (state, [ThingDelta])
//!   capability:  (state, status, bytes)          -> (state, [ThingDelta])
//!   mqtt:        (state, topic, payload)         -> (state, [ThingDelta])
//!   observe:     (state, Observation)            -> (state, [ThingDelta])
//!   command:     (state, key, schema, command)   -> HttpSpec
//!   mqtt order:  (base, state, key, schema, cmd) -> MqttPublish
//!   reply:       (state, key, status, bytes)     -> (state, [ThingDelta], payload)
//! ```
//!
//! There is no request, no runtime, no credential, no clock and no lock here. The host performs
//! the [`HttpSpec`] (or publishes the [`MqttPublish`]) this codec describes and applies the
//! deltas that come back, so a recorded `/api/v2/robot/state` document replays to exactly the
//! same deltas as a live one.
//!
//! # Wire format
//!
//! A poll is `GET /api/v2/robot/state`, which answers with one JSON object carrying an
//! `attributes` array. Each entry names its class in `__class` and carries the fields that
//! class owns: `StatusStateAttribute` (`value`, `flag`), `BatteryStateAttribute` (`level`,
//! `flag`), `FanSpeedStateAttribute` (`value`) and `ErrorStateAttribute` (`error`). Two
//! capability documents describe what the robot can be told:
//! `GET /api/v2/robot/capabilities/FanSpeedControlCapability` (`properties.availablePresets`)
//! and `GET /api/v2/robot/capabilities/MapSegmentationCapability` (`properties.segments`).
//!
//! A command is a `POST` to an action on a capability (`start`, `stop`, `pause`, `home`,
//! `locate`) or a `PUT` carrying a JSON body (`preset`, `clean`).
//!
//! # What was verified and what was inferred
//!
//! Valetudo documents a versioned local REST API (`/api/v2/...`) built from capabilities and
//! state attributes, and a companion MQTT interface that mirrors the same vocabulary, with
//! writable topics suffixed `/set`. That much is checked against the project's own
//! documentation (see the sources below). Everything more specific is **inferred and not
//! verified against a live robot in this repository**:
//!
//! - the exact JSON field names inside an attribute (`value`, `flag`, `level`, `error`) and
//!   the capability property names (`availablePresets`, `segments`);
//! - which HTTP verb each action takes (`POST` for actions, `PUT` for a preset or a segment
//!   clean) and the body shape (`{"name": ...}`, `{"segment_ids": [...], "repeat_count": n}`);
//! - the status vocabulary (`docked`, `cleaning`, `paused`, `returning`, `error`) and the
//!   battery flag vocabulary (`charging`);
//! - the MQTT topic layout (`<prefix>/<robot>/<Class>/<field>`, commands on `<...>/set`) and
//!   the payload shape of each state topic.
//!
//! Because none of that is verified, this codec is deliberately *liberal in what it accepts*
//! and *strict in what it publishes*: an unrecognised attribute class, an unrecognised status
//! value, a fractional battery level, an over-long segment id and a preset name that is not a
//! short lowercase token are all ignored rather than guessed at, and no device-supplied string
//! ever becomes a key, a path, a query value or an unbounded payload field.
//!
//! # Sources
//!
//! - Valetudo documentation (local REST API, capabilities, MQTT): <https://valetudo.cloud/>
//! - Valetudo project: <https://github.com/Hypfer/Valetudo>
//!
//! # Totem mapping
//!
//! | Thing key | Schema | Valetudo source |
//! | --- | --- | --- |
//! | `robot` | `vacuum@1` | `StatusStateAttribute`, `FanSpeedStateAttribute`, `ErrorStateAttribute`, segmentation capability |
//! | `robot/battery` | `battery@1` | `BatteryStateAttribute` |
//!
//! Commands are accepted on `robot` under `vacuum@1` only.
//!
//! # Security boundary
//!
//! Keys and paths are built from fixed literals only, so a hostile document can neither escape
//! the adapter's owned prefix nor point a request somewhere else. A segment id and a fan-speed
//! preset are validated identifiers ([`SegmentId`], [`FanSpeedPreset`]) before they are
//! published or written into a request body, an error is reduced to a short normalized token,
//! and a segment's *name* - the one long device-supplied string in a segmentation document -
//! is never published at all. A state document that carries none of the attributes a robot is
//! known to report is refused as a decode failure rather than read as "the robot has no
//! battery and no status", which would wipe the retained facts. A command reply never
//! contributes a payload, so device JSON can never be written onto a retained schema.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use totem_adapter_sdk::pure::{
    AlgebraError, HttpMethod, HttpSpec, SchemaTag, ThingDelta, ThingKey,
};

/// Schema tag of the robot state thing.
pub const VACUUM_SCHEMA_TAG: &str = "vacuum@1";
/// Schema tag of the battery reading thing.
pub const BATTERY_SCHEMA_TAG: &str = "battery@1";

/// Path of the state document a poll reads.
pub const STATE_PATH: &str = "/api/v2/robot/state";
/// Path of the basic-control capability actions are sent to.
pub const BASIC_CONTROL_PATH: &str = "/api/v2/robot/capabilities/BasicControlCapability";
/// Path of the fan-speed capability.
pub const FAN_SPEED_CAPABILITY_PATH: &str = "/api/v2/robot/capabilities/FanSpeedControlCapability";
/// Path of the map-segmentation capability.
pub const MAP_SEGMENTATION_CAPABILITY_PATH: &str =
    "/api/v2/robot/capabilities/MapSegmentationCapability";
/// Path of the locate capability.
pub const LOCATE_CAPABILITY_PATH: &str = "/api/v2/robot/capabilities/LocateCapability";

/// Thing key of the robot state thing.
pub const ROBOT_KEY: &str = "robot";
/// Thing key of the battery reading thing.
pub const BATTERY_KEY: &str = "robot/battery";

/// Largest state document this codec will parse (256 KiB).
///
/// A robot state document is a few kilobytes; the bound stops a hostile peer from making the
/// parser allocate first.
pub const MAX_STATE_BYTES: usize = 256 * 1024;
/// Largest capability document this codec will parse (64 KiB).
pub const MAX_CAPABILITY_BYTES: usize = 64 * 1024;
/// Largest MQTT payload this codec will parse (16 KiB).
pub const MAX_MQTT_PAYLOAD_BYTES: usize = 16 * 1024;
/// Largest MQTT topic this codec will look at (256 bytes).
pub const MAX_TOPIC_BYTES: usize = 256;
/// Largest prefix or robot token accepted in an MQTT topic base (64 bytes).
pub const MAX_TOPIC_TOKEN_BYTES: usize = 64;

/// Most segments this codec tracks and accepts in one command.
pub const MAX_SEGMENTS: usize = 64;
/// Longest segment id accepted from a document or a command.
pub const MAX_SEGMENT_ID_BYTES: usize = 32;
/// Most fan-speed presets this codec tracks.
pub const MAX_PRESETS: usize = 32;
/// Longest fan-speed preset name accepted from a document or a command.
pub const MAX_PRESET_BYTES: usize = 24;
/// Longest normalized error token published on `vacuum@1`.
pub const MAX_ERROR_CODE_BYTES: usize = 48;
/// Most times one segment-clean command may ask for a pass.
pub const MAX_REPEAT_COUNT: u8 = 3;
/// Battery level at or below which `battery@1` reports `low`.
///
/// This is this adapter's own threshold, not a Valetudo field.
pub const LOW_BATTERY_PERCENT: u8 = 20;
/// Error token published when the robot reports an error with no usable detail.
pub const GENERIC_ERROR_CODE: &str = "error";
/// Error token published when the robot reports no error at all.
pub const NO_ERROR_CODE: &str = "none";
/// Battery flag value that means the robot is charging.
pub const CHARGING_FLAG: &str = "charging";
/// MQTT quality of service used for a command publish.
pub const MQTT_COMMAND_QOS: u8 = 1;

/// The five states this adapter publishes on `vacuum@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VacuumStatus {
    /// On its dock, not cleaning.
    Docked,
    /// Cleaning.
    Cleaning,
    /// Cleaning was paused and can be resumed.
    Paused,
    /// Driving back to the dock.
    Returning,
    /// The robot reports a fault.
    Error,
}

impl VacuumStatus {
    /// Every status, in the order the schema documents them.
    pub const ALL: [VacuumStatus; 5] = [
        Self::Docked,
        Self::Cleaning,
        Self::Paused,
        Self::Returning,
        Self::Error,
    ];

    /// The wire form published on `vacuum@1`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docked => "docked",
            Self::Cleaning => "cleaning",
            Self::Paused => "paused",
            Self::Returning => "returning",
            Self::Error => "error",
        }
    }

    /// Maps a device status value, returning `None` for anything unrecognised.
    ///
    /// An unrecognised value is *not* guessed at: the previous status is kept.
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "docked" => Some(Self::Docked),
            "cleaning" => Some(Self::Cleaning),
            "paused" => Some(Self::Paused),
            "returning" => Some(Self::Returning),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// A validated segment identifier.
///
/// Only ASCII alphanumerics, `-` and `_`, at most [`MAX_SEGMENT_ID_BYTES`] bytes. A segment's
/// human-readable name is never modelled, so no long device string can reach the bus.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SegmentId(String);

impl SegmentId {
    /// Validates `raw`, returning `None` when it is empty, too long or carries a byte outside
    /// the allowed set.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > MAX_SEGMENT_ID_BYTES {
            return None;
        }
        if !raw.bytes().all(is_id_byte) {
            return None;
        }
        Some(Self(raw.to_string()))
    }

    /// The validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated fan-speed preset name.
///
/// Lowercased, then restricted to ASCII lowercase alphanumerics, `-` and `_`, at most
/// [`MAX_PRESET_BYTES`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FanSpeedPreset(String);

impl FanSpeedPreset {
    /// Validates `raw`, returning `None` when it is empty, too long or carries a byte outside
    /// the allowed set.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let lowered = raw.to_ascii_lowercase();
        if lowered.is_empty() || lowered.len() > MAX_PRESET_BYTES {
            return None;
        }
        if !lowered.bytes().all(is_preset_byte) {
            return None;
        }
        Some(Self(lowered))
    }

    /// The validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One thing a robot told us, independent of the transport that carried it.
///
/// Both the REST documents and the MQTT topics are reduced to this shape, so there is exactly
/// one place where an observation becomes state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// A status value, plus the flag that came with it when there was one.
    Status {
        /// The raw device value; mapped by [`VacuumStatus::from_wire`].
        value: String,
        /// The raw device flag, when the document carried one.
        flag: Option<String>,
    },
    /// A battery level, a battery flag, or both.
    Battery {
        /// Level in percent, already bounded to `0..=100`.
        level: Option<u8>,
        /// The raw device flag, when the document carried one.
        flag: Option<String>,
    },
    /// A fan-speed preset value.
    FanSpeed {
        /// The raw device value; validated by [`FanSpeedPreset::parse`].
        value: String,
    },
    /// An error, as raw device text; normalized before it is published.
    ///
    /// Ignored while the robot reports a status that is not an error, so a stale fault can never
    /// be published next to a healthy status.
    Error {
        /// The raw device text, when there was any.
        code: Option<String>,
    },
    /// The complete segment list the robot reports.
    Segments {
        /// Raw candidate identifiers; validated, de-duplicated and bounded.
        ids: Vec<String>,
    },
    /// The complete fan-speed preset list the robot reports.
    Presets {
        /// Raw candidate names; validated, de-duplicated and bounded.
        names: Vec<String>,
    },
}

/// Everything the codec remembers between documents.
///
/// Only what the *next* document or command needs: the last status, fan speed, battery reading
/// and error, plus the capability lists a command is checked against. No device string is kept
/// beyond the validated identifiers above.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VacuumState {
    /// The last status the robot reported, when it ever reported a recognised one.
    pub status: Option<VacuumStatus>,
    /// The last validated fan-speed preset.
    pub fan_speed: Option<FanSpeedPreset>,
    /// The last bounded battery level in percent.
    pub battery_level: Option<u8>,
    /// Whether the robot last said it was charging.
    pub charging: Option<bool>,
    /// The normalized error token, when the robot reports one.
    pub error_code: Option<String>,
    /// Segment ids the robot reports, ascending and de-duplicated.
    pub segments: Vec<SegmentId>,
    /// Fan-speed presets the robot reports, ascending and de-duplicated.
    pub presets: Vec<FanSpeedPreset>,
    /// Whether a state document has ever been decoded into this state.
    pub synced: bool,
    /// Whether a segmentation capability document has been read.
    ///
    /// Until it is `true` a segment the robot has never listed stays commandable; afterwards
    /// only a listed segment is.
    pub segments_known: bool,
    /// Whether a fan-speed capability document has been read.
    pub presets_known: bool,
}

impl VacuumState {
    /// Whether `id` is a segment the robot has reported.
    #[must_use]
    pub fn has_segment(&self, id: &SegmentId) -> bool {
        self.segments.contains(id)
    }

    /// Whether `preset` is a fan-speed preset the robot has reported.
    #[must_use]
    pub fn has_preset(&self, preset: &FanSpeedPreset) -> bool {
        self.presets.contains(preset)
    }
}

/// The action a command asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VacuumAction {
    /// Start (or resume) cleaning.
    Start,
    /// Pause cleaning.
    Pause,
    /// Stop cleaning.
    Stop,
    /// Return to the dock.
    Dock,
    /// Make the robot announce its position.
    Locate,
    /// Select a fan-speed preset.
    SetFanSpeed,
    /// Clean a chosen set of segments.
    CleanSegments,
}

impl VacuumAction {
    /// Every action, in the order the schema documents them.
    pub const ALL: [VacuumAction; 7] = [
        Self::Start,
        Self::Pause,
        Self::Stop,
        Self::Dock,
        Self::Locate,
        Self::SetFanSpeed,
        Self::CleanSegments,
    ];
}

/// Command payload accepted on the bus.
///
/// One shape for every action; the codec rejects fields that do not belong to the action, so a
/// typo can never actuate on another field. Unknown fields fail deserialization rather than
/// being silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VacuumCommand {
    /// What to do.
    pub action: VacuumAction,
    /// Requested preset name, for [`VacuumAction::SetFanSpeed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fan_speed: Option<String>,
    /// Requested segment ids, for [`VacuumAction::CleanSegments`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_ids: Option<Vec<String>>,
    /// Requested pass count, for [`VacuumAction::CleanSegments`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<u8>,
}

impl VacuumCommand {
    /// A command that names only its action.
    #[must_use]
    pub const fn new(action: VacuumAction) -> Self {
        Self {
            action,
            fan_speed: None,
            segment_ids: None,
            repeat: None,
        }
    }

    /// A `set_fan_speed` command.
    #[must_use]
    pub fn set_fan_speed(preset: impl Into<String>) -> Self {
        Self {
            action: VacuumAction::SetFanSpeed,
            fan_speed: Some(preset.into()),
            segment_ids: None,
            repeat: None,
        }
    }

    /// A `clean_segments` command with one pass.
    #[must_use]
    pub fn clean_segments<I, S>(segment_ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            action: VacuumAction::CleanSegments,
            fan_speed: None,
            segment_ids: Some(segment_ids.into_iter().map(Into::into).collect()),
            repeat: None,
        }
    }
}

/// One validated command, expressed for both transports at once.
///
/// Building the pair together is what stops the REST and MQTT encodings from drifting: a
/// command that is refused for one is refused for both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPlan {
    /// The REST request that performs the command.
    pub rest: HttpSpec,
    /// The MQTT topic suffix (relative to a [`MqttTopicBase`]) that performs the command.
    pub mqtt_topic_suffix: String,
    /// The MQTT payload that performs the command; empty for a bodyless action.
    pub mqtt_payload: Vec<u8>,
}

/// A validated MQTT topic base: `<prefix>/<robot>`.
///
/// Both halves are short tokens of ASCII alphanumerics, `-`, `_` and `.`, so neither an MQTT
/// wildcard (`+`, `#`) nor a topic separator (`/`) can be smuggled into a published topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttTopicBase {
    prefix: String,
    robot: String,
}

impl MqttTopicBase {
    /// Validates both halves.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when either half is empty, longer than
    /// [`MAX_TOPIC_TOKEN_BYTES`] or carries a byte outside the allowed set.
    pub fn new(prefix: impl Into<String>, robot: impl Into<String>) -> Result<Self, AlgebraError> {
        let prefix = prefix.into();
        let robot = robot.into();
        if !is_topic_token(&prefix) {
            return Err(unsupported(
                "an mqtt topic prefix must be a short token of ASCII alphanumerics, '-', '_' or '.'",
            ));
        }
        if !is_topic_token(&robot) {
            return Err(unsupported(
                "an mqtt robot id must be a short token of ASCII alphanumerics, '-', '_' or '.'",
            ));
        }
        Ok(Self { prefix, robot })
    }

    /// The validated prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The validated robot id.
    #[must_use]
    pub fn robot(&self) -> &str {
        &self.robot
    }

    /// The base topic, `<prefix>/<robot>`.
    #[must_use]
    pub fn base(&self) -> String {
        format!("{}/{}", self.prefix, self.robot)
    }

    /// A state topic below this base.
    #[must_use]
    pub fn state_topic(&self, suffix: &str) -> String {
        format!("{}/{}", self.base(), suffix)
    }

    /// A command topic below this base; `suffix` already ends with `/set`.
    #[must_use]
    pub fn command_topic(&self, suffix: &str) -> String {
        format!("{}/{}", self.base(), suffix)
    }

    /// The suffix of `topic` when it sits below this base, `None` otherwise.
    ///
    /// A topic carrying an MQTT wildcard is never ours.
    #[must_use]
    pub fn suffix_of<'a>(&self, topic: &'a str) -> Option<&'a str> {
        let rest = topic.strip_prefix(self.base().as_str())?;
        let suffix = rest.strip_prefix('/')?;
        if suffix.is_empty() || suffix.contains('+') || suffix.contains('#') {
            return None;
        }
        Some(suffix)
    }
}

/// One outbound MQTT message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttPublish {
    /// The full topic.
    pub topic: String,
    /// The payload bytes.
    pub payload: Vec<u8>,
    /// Quality of service.
    pub qos: u8,
    /// Whether the broker should retain it.
    pub retain: bool,
}

/// One inbound MQTT message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttMessage {
    /// The full topic.
    pub topic: String,
    /// The payload bytes.
    pub payload: Vec<u8>,
}

impl MqttMessage {
    /// Builds a message from a topic and payload.
    #[must_use]
    pub fn new(topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            topic: topic.into(),
            payload: payload.into(),
        }
    }
}

/// The pure Valetudo codec.
///
/// It holds no configuration and no state of its own: everything a document teaches it is
/// expressed as deltas plus the next [`VacuumState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VacuumCodec;

impl VacuumCodec {
    /// Creates a codec.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// The request a poll performs.
    #[must_use]
    pub fn poll_spec(&self) -> HttpSpec {
        HttpSpec::get(STATE_PATH)
    }

    /// The request that reads the fan-speed capability.
    #[must_use]
    pub fn fan_speed_capability_spec(&self) -> HttpSpec {
        HttpSpec::get(FAN_SPEED_CAPABILITY_PATH)
    }

    /// The request that reads the map-segmentation capability.
    #[must_use]
    pub fn map_segmentation_capability_spec(&self) -> HttpSpec {
        HttpSpec::get(MAP_SEGMENTATION_CAPABILITY_PATH)
    }

    /// Folds one `GET /api/v2/robot/state` response into the next state and its deltas.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status, and [`AlgebraError::Decode`]
    /// for a body that is too large, is not JSON, is not a JSON object, or carries none of the
    /// attributes a robot is known to report.
    pub fn decode_state(
        &self,
        state: &VacuumState,
        status: u16,
        body: &[u8],
    ) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError> {
        let document = parse_document(STATE_PATH, status, body, MAX_STATE_BYTES)?;
        let observations = state_observations(&document)?;
        let next = fold(state, observations);
        let deltas = project(&next)?;
        Ok((next, deltas))
    }

    /// Folds one fan-speed capability response into the next state and its deltas.
    ///
    /// A document that does not list presets is tolerated and changes nothing: refusing it
    /// would leave the adapter unable to answer a `set_fan_speed` command it has no evidence
    /// against.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status and [`AlgebraError::Decode`] for
    /// a body that is too large, is not JSON or is not a JSON object.
    pub fn decode_fan_speed_capability(
        &self,
        state: &VacuumState,
        status: u16,
        body: &[u8],
    ) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError> {
        let document = parse_document(FAN_SPEED_CAPABILITY_PATH, status, body, MAX_CAPABILITY_BYTES)?;
        let names = document
            .get("properties")
            .and_then(|properties| properties.get("availablePresets"))
            .and_then(string_list);
        let next = match names {
            Some(names) => apply(state, Observation::Presets { names }),
            None => state.clone(),
        };
        let deltas = project(&next)?;
        Ok((next, deltas))
    }

    /// Folds one map-segmentation capability response into the next state and its deltas.
    ///
    /// A document that does not list segments is tolerated and changes nothing.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status and [`AlgebraError::Decode`] for
    /// a body that is too large, is not JSON or is not a JSON object.
    pub fn decode_map_segmentation_capability(
        &self,
        state: &VacuumState,
        status: u16,
        body: &[u8],
    ) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError> {
        let document = parse_document(
            MAP_SEGMENTATION_CAPABILITY_PATH,
            status,
            body,
            MAX_CAPABILITY_BYTES,
        )?;
        let ids = document
            .get("properties")
            .and_then(|properties| properties.get("segments"))
            .and_then(segment_ids_from_value);
        let next = match ids {
            Some(ids) => apply(state, Observation::Segments { ids }),
            None => state.clone(),
        };
        let deltas = project(&next)?;
        Ok((next, deltas))
    }

    /// Folds one inbound MQTT message into the next state and its deltas.
    ///
    /// A topic that is not below `base`, a wildcard topic, a command topic (`.../set`) and any
    /// suffix this codec does not model are all ignored: a broker carries other traffic, and
    /// refusing it would make the adapter fail on a neighbour's message.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Decode`] for an over-long topic or payload, and for a payload on a
    /// modelled state topic that is not a JSON object.
    pub fn decode_mqtt_message(
        &self,
        state: &VacuumState,
        base: &MqttTopicBase,
        topic: &str,
        payload: &[u8],
    ) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError> {
        if topic.len() > MAX_TOPIC_BYTES {
            return Err(decode_error(format!(
                "mqtt topic is {} bytes, above the {MAX_TOPIC_BYTES} byte limit",
                topic.len()
            )));
        }
        if payload.len() > MAX_MQTT_PAYLOAD_BYTES {
            return Err(decode_error(format!(
                "mqtt payload is {} bytes, above the {MAX_MQTT_PAYLOAD_BYTES} byte limit",
                payload.len()
            )));
        }
        let Some(suffix) = base.suffix_of(topic) else {
            return Ok((state.clone(), Vec::new()));
        };
        let Some(observation) = mqtt_observation(suffix, payload)? else {
            return Ok((state.clone(), Vec::new()));
        };
        let next = apply(state, observation);
        let deltas = project(&next)?;
        Ok((next, deltas))
    }

    /// Folds one transport-independent [`Observation`] into the next state and its deltas.
    ///
    /// This is the single place an observation becomes state; every decoder above funnels
    /// through it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] or [`AlgebraError::InvalidSchemaTag`] when a static
    /// identifier this codec owns fails validation, which cannot happen for the constants in
    /// this module.
    pub fn observe(
        &self,
        state: &VacuumState,
        observation: Observation,
    ) -> Result<(VacuumState, Vec<ThingDelta>), AlgebraError> {
        let next = apply(state, observation);
        let deltas = project(&next)?;
        Ok((next, deltas))
    }

    /// Turns a command into the REST request that performs it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] for a key this codec does not own;
    /// [`AlgebraError::UnsupportedCommand`] for a schema that is not `vacuum@1`, for a field
    /// the action does not accept, for a value outside its bounds, and for a preset or segment
    /// the robot has not reported since its capability list was read.
    pub fn encode_command(
        &self,
        state: &VacuumState,
        key: &ThingKey,
        schema: &SchemaTag,
        command: VacuumCommand,
    ) -> Result<HttpSpec, AlgebraError> {
        let plan = self.plan(state, key, schema, &command)?;
        Ok(plan.rest)
    }

    /// Turns a command into the MQTT message that performs it.
    ///
    /// The validation is identical to [`VacuumCodec::encode_command`]: both encodings come
    /// from one [`CommandPlan`].
    ///
    /// # Errors
    ///
    /// Everything [`VacuumCodec::encode_command`] reports.
    pub fn encode_mqtt_command(
        &self,
        base: &MqttTopicBase,
        state: &VacuumState,
        key: &ThingKey,
        schema: &SchemaTag,
        command: VacuumCommand,
    ) -> Result<MqttPublish, AlgebraError> {
        let plan = self.plan(state, key, schema, &command)?;
        Ok(MqttPublish {
            topic: base.command_topic(&plan.mqtt_topic_suffix),
            payload: plan.mqtt_payload,
            qos: MQTT_COMMAND_QOS,
            retain: false,
        })
    }

    /// Validates a command and expresses it for both transports.
    ///
    /// # Errors
    ///
    /// Everything [`VacuumCodec::encode_command`] reports.
    pub fn plan(
        &self,
        state: &VacuumState,
        key: &ThingKey,
        schema: &SchemaTag,
        command: &VacuumCommand,
    ) -> Result<CommandPlan, AlgebraError> {
        if key.as_str() != ROBOT_KEY {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }
        if schema.as_str() != VACUUM_SCHEMA_TAG {
            return Err(unsupported(format!(
                "key '{key}' is a {VACUUM_SCHEMA_TAG} thing and does not accept commands on '{}'",
                schema.as_str()
            )));
        }
        match command.action {
            VacuumAction::Start => basic_action(command, "start"),
            VacuumAction::Pause => basic_action(command, "pause"),
            VacuumAction::Stop => basic_action(command, "stop"),
            VacuumAction::Dock => basic_action(command, "home"),
            VacuumAction::Locate => locate_action(command),
            VacuumAction::SetFanSpeed => fan_speed_command(state, command),
            VacuumAction::CleanSegments => clean_segments_command(state, command),
        }
    }

    /// Folds one command reply into state.
    ///
    /// A Valetudo action answers with an empty body or a small envelope, so a reply that *is*
    /// a state document is folded exactly like a poll and anything else teaches the codec
    /// nothing. No payload is ever returned, so device JSON cannot be written onto the
    /// request's retained schema; the host answers with the non-retained acknowledgement
    /// instead.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] for a key this codec does not own,
    /// [`AlgebraError::UnexpectedStatus`] for a non-2xx status, and [`AlgebraError::Decode`]
    /// for a body that is too large or is not JSON.
    pub fn decode_command_response(
        &self,
        state: &VacuumState,
        key: &ThingKey,
        status: u16,
        body: &[u8],
    ) -> Result<(VacuumState, Vec<ThingDelta>, Option<Value>), AlgebraError> {
        if key.as_str() != ROBOT_KEY {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("the robot answered HTTP {status}"),
            });
        }
        if body.is_empty() {
            return Ok((state.clone(), Vec::new(), None));
        }
        if body.len() > MAX_STATE_BYTES {
            return Err(decode_error(format!(
                "command reply is {} bytes, above the {MAX_STATE_BYTES} byte limit",
                body.len()
            )));
        }
        let value: Value = serde_json::from_slice(body).map_err(|err| decode_error(err.to_string()))?;
        let Some(object) = value.as_object() else {
            return Ok((state.clone(), Vec::new(), None));
        };
        let Ok(observations) = state_observations(object) else {
            return Ok((state.clone(), Vec::new(), None));
        };
        let next = fold(state, observations);
        let deltas = project(&next)?;
        Ok((next, deltas, None))
    }
}

/// Whether `body` looks like a Valetudo state document.
///
/// The passive-discovery hint for this adapter: a robot is a Valetudo robot when its state
/// endpoint answers with the attribute vocabulary this codec models.
#[must_use]
pub fn looks_like_valetudo_state(body: &[u8]) -> bool {
    if body.len() > MAX_STATE_BYTES {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    state_observations(object).is_ok()
}

/// Applies a sequence of observations, marking the result as synced.
fn fold(state: &VacuumState, observations: Vec<Observation>) -> VacuumState {
    let mut next = state.clone();
    for observation in observations {
        next = apply(&next, observation);
    }
    next.synced = true;
    next
}

/// Applies one observation.
fn apply(state: &VacuumState, observation: Observation) -> VacuumState {
    let mut next = state.clone();
    match observation {
        Observation::Status { value, .. } => {
            if let Some(status) = VacuumStatus::from_wire(&value) {
                next.status = Some(status);
                next.error_code = if status == VacuumStatus::Error {
                    match next.error_code.clone() {
                        Some(code) => Some(code),
                        None => Some(GENERIC_ERROR_CODE.to_string()),
                    }
                } else {
                    None
                };
            }
        }
        Observation::Battery { level, flag } => {
            if let Some(level) = level {
                next.battery_level = Some(level);
            }
            if let Some(flag) = flag {
                next.charging = Some(flag.eq_ignore_ascii_case(CHARGING_FLAG));
            }
        }
        Observation::FanSpeed { value } => {
            if let Some(preset) = FanSpeedPreset::parse(&value) {
                next.fan_speed = Some(preset);
            }
        }
        Observation::Error { code } => {
            // An error token only makes sense while the robot is in error (or has not told us
            // its status yet); a stale fault next to a healthy status would be a lie.
            if matches!(next.status, None | Some(VacuumStatus::Error)) {
                next.error_code = code.as_deref().and_then(normalize_error_code);
            }
        }
        Observation::Segments { ids } => {
            next.segments = bounded_segments(ids);
            next.segments_known = true;
        }
        Observation::Presets { names } => {
            next.presets = bounded_presets(names);
            next.presets_known = true;
        }
    }
    next
}

/// The deltas a state implies.
///
/// The robot thing is only projected once a status is known, and the battery thing only once a
/// level is known, so a partial update never publishes a payload the schema would reject.
fn project(state: &VacuumState) -> Result<Vec<ThingDelta>, AlgebraError> {
    let mut deltas = Vec::new();
    if let Some(status) = state.status {
        deltas.push(ThingDelta::Upsert {
            key: ThingKey::new(ROBOT_KEY)?,
            schemas: vec![SchemaTag::new(VACUUM_SCHEMA_TAG)?],
            state: vacuum_payload(state, status),
        });
    }
    if let Some(level) = state.battery_level {
        deltas.push(ThingDelta::Upsert {
            key: ThingKey::new(BATTERY_KEY)?,
            schemas: vec![SchemaTag::new(BATTERY_SCHEMA_TAG)?],
            state: battery_payload(state, level),
        });
    }
    Ok(deltas)
}

/// The `vacuum@1` payload for `state`.
fn vacuum_payload(state: &VacuumState, status: VacuumStatus) -> Value {
    let mut map = Map::new();
    map.insert(
        "state".to_string(),
        Value::String(status.as_str().to_string()),
    );
    map.insert(
        "fan_speed".to_string(),
        match &state.fan_speed {
            Some(preset) => Value::String(preset.as_str().to_string()),
            None => Value::Null,
        },
    );
    map.insert(
        "segments".to_string(),
        Value::Array(
            state
                .segments
                .iter()
                .map(|id| Value::String(id.as_str().to_string()))
                .collect(),
        ),
    );
    map.insert(
        "error_code".to_string(),
        Value::String(match &state.error_code {
            Some(code) => code.clone(),
            None => NO_ERROR_CODE.to_string(),
        }),
    );
    Value::Object(map)
}

/// The `battery@1` payload for `state`.
fn battery_payload(state: &VacuumState, level: u8) -> Value {
    let mut map = Map::new();
    map.insert("level".to_string(), json!(level));
    map.insert("low".to_string(), Value::Bool(level <= LOW_BATTERY_PERCENT));
    if let Some(charging) = state.charging {
        map.insert("charging".to_string(), Value::Bool(charging));
    }
    Value::Object(map)
}

/// Parses one bounded JSON object document.
fn parse_document(
    path: &str,
    status: u16,
    body: &[u8],
    limit: usize,
) -> Result<Map<String, Value>, AlgebraError> {
    if !(200..300).contains(&status) {
        return Err(AlgebraError::UnexpectedStatus {
            status,
            message: format!("Valetudo {path} returned HTTP {status}"),
        });
    }
    if body.len() > limit {
        return Err(decode_error(format!(
            "{path} document is {} bytes, above the {limit} byte limit",
            body.len()
        )));
    }
    let value: Value = serde_json::from_slice(body).map_err(|err| decode_error(err.to_string()))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(decode_error(format!(
            "{path} document must be a JSON object"
        ))),
    }
}

/// The observations a state document carries.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the document carries none of the attributes a robot is known
/// to report, so a foreign document can never be read as "the robot has nothing to say".
fn state_observations(document: &Map<String, Value>) -> Result<Vec<Observation>, AlgebraError> {
    let mut observations = Vec::new();
    if let Some(Value::Array(entries)) = document.get("attributes") {
        for entry in entries {
            let Some(object) = entry.as_object() else {
                continue;
            };
            let Some(class) = object.get("__class").and_then(Value::as_str) else {
                continue;
            };
            match class {
                "StatusStateAttribute" => {
                    if let Some(value) = object.get("value").and_then(Value::as_str) {
                        observations.push(Observation::Status {
                            value: value.to_string(),
                            flag: object.get("flag").and_then(Value::as_str).map(str::to_string),
                        });
                    }
                }
                "BatteryStateAttribute" => {
                    observations.push(Observation::Battery {
                        level: object.get("level").and_then(bounded_level),
                        flag: object.get("flag").and_then(Value::as_str).map(str::to_string),
                    });
                }
                "FanSpeedStateAttribute" => {
                    if let Some(value) = object.get("value").and_then(Value::as_str) {
                        observations.push(Observation::FanSpeed {
                            value: value.to_string(),
                        });
                    }
                }
                "ErrorStateAttribute" => {
                    observations.push(Observation::Error {
                        code: object.get("error").and_then(error_text),
                    });
                }
                _ => {}
            }
        }
    }
    if observations.is_empty() {
        return Err(decode_error(
            "the document carries none of the attributes a Valetudo robot reports",
        ));
    }
    Ok(observations)
}

/// The observation one MQTT state topic carries, `None` when the suffix is not modelled.
fn mqtt_observation(suffix: &str, payload: &[u8]) -> Result<Option<Observation>, AlgebraError> {
    let modelled = matches!(
        suffix,
        "StatusStateAttribute/status"
            | "BatteryStateAttribute/level"
            | "BatteryStateAttribute/flag"
            | "FanSpeedStateAttribute/value"
            | "FanSpeedControlCapability/preset"
            | "MapSegmentationCapability/segments"
            | "ErrorStateAttribute/error"
    );
    if !modelled {
        return Ok(None);
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|err| decode_error(err.to_string()))?;
    let Some(object) = value.as_object() else {
        return Err(decode_error(
            "an mqtt state payload must be a JSON object",
        ));
    };

    let observation = match suffix {
        "StatusStateAttribute/status" => object
            .get("value")
            .and_then(Value::as_str)
            .map(|value| Observation::Status {
                value: value.to_string(),
                flag: object.get("flag").and_then(Value::as_str).map(str::to_string),
            }),
        "BatteryStateAttribute/level" => Some(Observation::Battery {
            level: object.get("level").and_then(bounded_level),
            flag: None,
        }),
        "BatteryStateAttribute/flag" => Some(Observation::Battery {
            level: None,
            flag: object.get("flag").and_then(Value::as_str).map(str::to_string),
        }),
        "FanSpeedStateAttribute/value" | "FanSpeedControlCapability/preset" => object
            .get("value")
            .or_else(|| object.get("name"))
            .and_then(Value::as_str)
            .map(|value| Observation::FanSpeed {
                value: value.to_string(),
            }),
        "MapSegmentationCapability/segments" => object
            .get("segments")
            .and_then(segment_ids_from_value)
            .map(|ids| Observation::Segments { ids }),
        _ => Some(Observation::Error {
            code: object
                .get("error")
                .and_then(error_text)
                .or_else(|| object.get("message").and_then(Value::as_str).map(str::to_string)),
        }),
    };
    Ok(observation)
}

/// A bodyless request; `HttpSpec` has no public bodyless `POST` constructor.
fn bodyless(method: HttpMethod, path: &str) -> HttpSpec {
    let mut spec = HttpSpec::get(path);
    spec.method = method;
    spec
}

/// Validates a spec before it leaves this module.
fn checked(spec: HttpSpec) -> Result<HttpSpec, AlgebraError> {
    spec.validate()?;
    Ok(spec)
}

/// Serializes a JSON body.
fn encode_json(value: &Value) -> Result<Vec<u8>, AlgebraError> {
    serde_json::to_vec(value).map_err(|err| AlgebraError::Encode {
        message: err.to_string(),
    })
}

/// One of the four basic-control actions.
fn basic_action(command: &VacuumCommand, action: &str) -> Result<CommandPlan, AlgebraError> {
    reject_extras(command, false, false)?;
    let path = format!("{BASIC_CONTROL_PATH}/{action}");
    Ok(CommandPlan {
        rest: checked(bodyless(HttpMethod::Post, &path))?,
        mqtt_topic_suffix: format!("BasicControlCapability/{action}/set"),
        mqtt_payload: Vec::new(),
    })
}

/// The locate action.
fn locate_action(command: &VacuumCommand) -> Result<CommandPlan, AlgebraError> {
    reject_extras(command, false, false)?;
    let path = format!("{LOCATE_CAPABILITY_PATH}/locate");
    Ok(CommandPlan {
        rest: checked(bodyless(HttpMethod::Post, &path))?,
        mqtt_topic_suffix: "LocateCapability/locate/set".to_string(),
        mqtt_payload: Vec::new(),
    })
}

/// The fan-speed preset command.
fn fan_speed_command(state: &VacuumState, command: &VacuumCommand) -> Result<CommandPlan, AlgebraError> {
    reject_extras(command, true, false)?;
    let Some(raw) = command.fan_speed.as_deref() else {
        return Err(unsupported("'set_fan_speed' requires 'fan_speed'"));
    };
    let Some(preset) = FanSpeedPreset::parse(raw) else {
        return Err(unsupported(
            "'fan_speed' must be a short name of ASCII alphanumerics, '-' or '_'",
        ));
    };
    if state.presets_known && !state.has_preset(&preset) {
        return Err(unsupported(format!(
            "the robot does not offer the fan speed preset '{}'",
            preset.as_str()
        )));
    }
    let body = json!({ "name": preset.as_str() });
    Ok(CommandPlan {
        rest: checked(HttpSpec::put_json(
            format!("{FAN_SPEED_CAPABILITY_PATH}/preset"),
            &body,
        )?)?,
        mqtt_topic_suffix: "FanSpeedControlCapability/preset/set".to_string(),
        mqtt_payload: encode_json(&body)?,
    })
}

/// The segment-clean command.
fn clean_segments_command(
    state: &VacuumState,
    command: &VacuumCommand,
) -> Result<CommandPlan, AlgebraError> {
    reject_extras(command, false, true)?;
    let Some(raw_ids) = command.segment_ids.as_ref() else {
        return Err(unsupported("'clean_segments' requires 'segment_ids'"));
    };
    if raw_ids.is_empty() {
        return Err(unsupported("'segment_ids' must name at least one segment"));
    }
    if raw_ids.len() > MAX_SEGMENTS {
        return Err(unsupported(format!(
            "'segment_ids' must name at most {MAX_SEGMENTS} segments"
        )));
    }

    let mut ids: Vec<SegmentId> = Vec::new();
    for raw in raw_ids {
        let Some(id) = SegmentId::parse(raw) else {
            return Err(unsupported(
                "every entry of 'segment_ids' must be a short id of ASCII alphanumerics, '-' or '_'",
            ));
        };
        if state.segments_known && !state.has_segment(&id) {
            return Err(unsupported(format!(
                "the robot does not report a segment '{}'",
                id.as_str()
            )));
        }
        if !ids.contains(&id) {
            ids.push(id);
        }
    }

    let repeat = match command.repeat {
        Some(value) => {
            if value == 0 || value > MAX_REPEAT_COUNT {
                return Err(unsupported(format!(
                    "'repeat' must be between 1 and {MAX_REPEAT_COUNT}"
                )));
            }
            value
        }
        None => 1,
    };

    let body = json!({
        "segment_ids": ids
            .iter()
            .map(|id| Value::String(id.as_str().to_string()))
            .collect::<Vec<Value>>(),
        "repeat_count": repeat,
    });
    Ok(CommandPlan {
        rest: checked(HttpSpec::put_json(
            format!("{MAP_SEGMENTATION_CAPABILITY_PATH}/clean"),
            &body,
        )?)?,
        mqtt_topic_suffix: "MapSegmentationCapability/clean/set".to_string(),
        mqtt_payload: encode_json(&body)?,
    })
}

/// Refuses the fields an action does not accept.
fn reject_extras(
    command: &VacuumCommand,
    allow_fan_speed: bool,
    allow_segments: bool,
) -> Result<(), AlgebraError> {
    if !allow_fan_speed && command.fan_speed.is_some() {
        return Err(unsupported("this action does not accept 'fan_speed'"));
    }
    if !allow_segments && (command.segment_ids.is_some() || command.repeat.is_some()) {
        return Err(unsupported(
            "this action does not accept 'segment_ids' or 'repeat'",
        ));
    }
    Ok(())
}

/// A battery level bounded to `0..=100`; a fractional or out-of-range level is ignored.
fn bounded_level(value: &Value) -> Option<u8> {
    let raw = value.as_i64()?;
    if !(0..=100).contains(&raw) {
        return None;
    }
    u8::try_from(raw).ok()
}

/// The text of an error value, whether it is a string or an object.
fn error_text(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    let object = value.as_object()?;
    for field in ["message", "subsystem", "code"] {
        if let Some(text) = object.get(field).and_then(Value::as_str) {
            return Some(text.to_string());
        }
    }
    None
}

/// Reduces device error text to a short lowercase token, or `None` when nothing usable remains.
fn normalize_error_code(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut previous_was_dash = false;
    for ch in raw.chars() {
        let mapped = if ch.is_ascii_alphanumeric() {
            ch.to_ascii_lowercase()
        } else {
            '-'
        };
        if mapped == '-' {
            if previous_was_dash || out.is_empty() {
                continue;
            }
            previous_was_dash = true;
        } else {
            previous_was_dash = false;
        }
        out.push(mapped);
        if out.len() >= MAX_ERROR_CODE_BYTES {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Validated, de-duplicated, bounded segment ids in ascending order.
fn bounded_segments(raw: Vec<String>) -> Vec<SegmentId> {
    let mut set: BTreeSet<SegmentId> = BTreeSet::new();
    for candidate in raw {
        if set.len() >= MAX_SEGMENTS {
            break;
        }
        if let Some(id) = SegmentId::parse(&candidate) {
            set.insert(id);
        }
    }
    set.into_iter().collect()
}

/// Validated, de-duplicated, bounded presets in ascending order.
fn bounded_presets(raw: Vec<String>) -> Vec<FanSpeedPreset> {
    let mut set: BTreeSet<FanSpeedPreset> = BTreeSet::new();
    for candidate in raw {
        if set.len() >= MAX_PRESETS {
            break;
        }
        if let Some(preset) = FanSpeedPreset::parse(&candidate) {
            set.insert(preset);
        }
    }
    set.into_iter().collect()
}

/// The candidate segment ids of a segmentation list, `None` when it is not an array.
fn segment_ids_from_value(value: &Value) -> Option<Vec<String>> {
    let Value::Array(entries) = value else {
        return None;
    };
    let mut ids = Vec::new();
    for entry in entries {
        match entry {
            Value::String(text) => ids.push(text.clone()),
            Value::Object(object) => match object.get("id") {
                Some(Value::String(text)) => ids.push(text.clone()),
                Some(Value::Number(number)) => {
                    if let Some(text) = number.as_u64().map(|number| number.to_string()) {
                        ids.push(text);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    Some(ids)
}

/// The strings of a JSON array, `None` when it is not an array.
fn string_list(value: &Value) -> Option<Vec<String>> {
    let Value::Array(entries) = value else {
        return None;
    };
    Some(
        entries
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
    )
}

/// Bytes allowed in a segment id.
fn is_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

/// Bytes allowed in a fan-speed preset name.
fn is_preset_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
}

/// Whether `raw` is a usable MQTT topic token.
fn is_topic_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_TOPIC_TOKEN_BYTES
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// An unsupported-command error.
fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

/// A decode error.
fn decode_error(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("a static test key is valid")
    }

    fn tag(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("a static test tag is valid")
    }

    fn base() -> MqttTopicBase {
        MqttTopicBase::new("valetudo", "robot-1").expect("a static topic base is valid")
    }

    const STATE_FIXTURE: &[u8] = br#"{
        "meta": { "version": "2024.01.0", "identifier": "roborock-s5", "name": "Hallway Robot" },
        "attributes": [
            { "__class": "StatusStateAttribute", "value": "docked", "flag": "none" },
            { "__class": "BatteryStateAttribute", "level": 87, "flag": "charging" },
            { "__class": "FanSpeedStateAttribute", "value": "medium" }
        ]
    }"#;

    #[test]
    fn every_static_spec_validates() {
        let codec = VacuumCodec::new();
        codec.poll_spec().validate().expect("poll spec");
        codec
            .fan_speed_capability_spec()
            .validate()
            .expect("fan speed spec");
        codec
            .map_segmentation_capability_spec()
            .validate()
            .expect("segmentation spec");
        assert_eq!(codec.poll_spec().relative_path, STATE_PATH);
    }

    #[test]
    fn a_state_document_projects_the_robot_and_its_battery() {
        let codec = VacuumCodec::new();
        let (next, deltas) = codec
            .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
            .expect("the fixture decodes");
        assert!(next.synced);
        assert_eq!(next.status, Some(VacuumStatus::Docked));
        assert_eq!(next.battery_level, Some(87));
        assert_eq!(next.charging, Some(true));
        assert_eq!(
            next.fan_speed.as_ref().map(FanSpeedPreset::as_str),
            Some("medium")
        );

        let keys: Vec<&str> = deltas.iter().map(|delta| delta.key().as_str()).collect();
        assert_eq!(keys, vec![ROBOT_KEY, BATTERY_KEY]);

        match &deltas[0] {
            ThingDelta::Upsert { schemas, state, .. } => {
                assert_eq!(schemas[0].as_str(), VACUUM_SCHEMA_TAG);
                assert_eq!(state["state"], json!("docked"));
                assert_eq!(state["fan_speed"], json!("medium"));
                assert_eq!(state["segments"], json!([]));
                assert_eq!(state["error_code"], json!("none"));
            }
            other => panic!("expected an upsert, got {other:?}"),
        }
        match &deltas[1] {
            ThingDelta::Upsert { schemas, state, .. } => {
                assert_eq!(schemas[0].as_str(), BATTERY_SCHEMA_TAG);
                assert_eq!(state["level"], json!(87));
                assert_eq!(state["low"], json!(false));
                assert_eq!(state["charging"], json!(true));
            }
            other => panic!("expected an upsert, got {other:?}"),
        }
    }

    #[test]
    fn a_document_with_no_modelled_attribute_is_refused() {
        let codec = VacuumCodec::new();
        for body in [
            br#"{"meta":{"name":"x"}}"#.as_slice(),
            br#"{"attributes":[]}"#.as_slice(),
            br#"[1,2,3]"#.as_slice(),
            br#"{"attributes":[{"__class":"UnknownAttribute","value":1}]}"#.as_slice(),
        ] {
            assert!(
                codec
                    .decode_state(&VacuumState::default(), 200, body)
                    .is_err(),
                "{body:?} must not be read as a robot state"
            );
        }
        assert!(!looks_like_valetudo_state(br#"{"meta":{}}"#));
        assert!(looks_like_valetudo_state(STATE_FIXTURE));
    }

    #[test]
    fn an_unrecognised_status_keeps_the_previous_one() {
        let codec = VacuumCodec::new();
        let (first, _) = codec
            .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
            .expect("decodes");
        let body = br#"{"attributes":[{"__class":"StatusStateAttribute","value":"dancing"}]}"#;
        let (second, deltas) = codec.decode_state(&first, 200, body).expect("decodes");
        assert_eq!(second.status, Some(VacuumStatus::Docked));
        assert_eq!(deltas.len(), 2, "the retained facts are still projected");
    }

    #[test]
    fn battery_levels_are_bounded_and_fractions_are_ignored() {
        let codec = VacuumCodec::new();
        for (raw, expected) in [
            ("0", Some(0u8)),
            ("100", Some(100)),
            ("101", None),
            ("-1", None),
            ("42.5", None),
            ("\"80\"", None),
        ] {
            let body = format!(r#"{{"attributes":[{{"__class":"BatteryStateAttribute","level":{raw}}}]}}"#);
            let (next, _) = codec
                .decode_state(&VacuumState::default(), 200, body.as_bytes())
                .expect("decodes");
            assert_eq!(next.battery_level, expected, "level {raw}");
        }
    }

    #[test]
    fn an_error_becomes_a_short_normalized_token_and_clears_on_recovery() {
        let codec = VacuumCodec::new();
        let body = br#"{"attributes":[
            {"__class":"StatusStateAttribute","value":"error","flag":"none"},
            {"__class":"ErrorStateAttribute","error":{"severity":"error","subsystem":"brush","message":"Main brush jammed!!"}}
        ]}"#;
        let (next, deltas) = codec
            .decode_state(&VacuumState::default(), 200, body)
            .expect("decodes");
        assert_eq!(next.status, Some(VacuumStatus::Error));
        assert_eq!(next.error_code.as_deref(), Some("main-brush-jammed"));
        match &deltas[0] {
            ThingDelta::Upsert { state, .. } => {
                assert_eq!(state["error_code"], json!("main-brush-jammed"));
            }
            other => panic!("expected an upsert, got {other:?}"),
        }

        let recovered = br#"{"attributes":[{"__class":"StatusStateAttribute","value":"docked"}]}"#;
        let (after, deltas) = codec.decode_state(&next, 200, recovered).expect("decodes");
        assert_eq!(after.error_code, None);
        match &deltas[0] {
            ThingDelta::Upsert { state, .. } => {
                assert_eq!(state["error_code"], json!("none"));
            }
            other => panic!("expected an upsert, got {other:?}"),
        }
    }

    #[test]
    fn an_error_status_without_detail_reports_a_generic_token() {
        let codec = VacuumCodec::new();
        let body = br#"{"attributes":[{"__class":"StatusStateAttribute","value":"error"}]}"#;
        let (next, _) = codec
            .decode_state(&VacuumState::default(), 200, body)
            .expect("decodes");
        assert_eq!(next.error_code.as_deref(), Some(GENERIC_ERROR_CODE));
    }

    #[test]
    fn a_capability_document_bounds_what_a_command_may_ask_for() {
        let codec = VacuumCodec::new();
        let (state, _) = codec
            .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
            .expect("decodes");
        let presets = br#"{"type":"FanSpeedControlCapability","properties":{"availablePresets":["min","low","medium","high","max","MAX ","../escape"]}}"#;
        let (state, _) = codec
            .decode_fan_speed_capability(&state, 200, presets)
            .expect("decodes");
        assert!(state.presets_known);
        let names: Vec<&str> = state.presets.iter().map(FanSpeedPreset::as_str).collect();
        assert_eq!(names, vec!["high", "low", "max", "medium", "min"]);

        let segments = br#"{"type":"MapSegmentationCapability","properties":{"segments":[
            {"id":"2","name":"Hall"},{"id":1,"name":"Kitchen"},{"id":"../../etc/passwd","name":"x"},
            {"name":"no id"},{"id":"2","name":"duplicate"}
        ]}}"#;
        let (state, deltas) = codec
            .decode_map_segmentation_capability(&state, 200, segments)
            .expect("decodes");
        assert!(state.segments_known);
        let ids: Vec<&str> = state.segments.iter().map(SegmentId::as_str).collect();
        assert_eq!(ids, vec!["1", "2"]);
        match &deltas[0] {
            ThingDelta::Upsert { state, .. } => {
                assert_eq!(state["segments"], json!(["1", "2"]));
            }
            other => panic!("expected an upsert, got {other:?}"),
        }
        assert!(
            !serde_json::to_string(&deltas)
                .expect("deltas serialize")
                .contains("Kitchen"),
            "a segment name is never published"
        );
    }

    #[test]
    fn a_capability_document_without_the_property_changes_nothing() {
        let codec = VacuumCodec::new();
        let (state, _) = codec
            .decode_fan_speed_capability(&VacuumState::default(), 200, br#"{"type":"x"}"#)
            .expect("decodes");
        assert!(!state.presets_known);
        let (state, _) = codec
            .decode_map_segmentation_capability(&state, 200, br#"{"properties":{}}"#)
            .expect("decodes");
        assert!(!state.segments_known);
    }

    #[test]
    fn every_action_encodes_the_request_it_is_documented_to_send() {
        let codec = VacuumCodec::new();
        let state = VacuumState::default();
        let key = key(ROBOT_KEY);
        let schema = tag(VACUUM_SCHEMA_TAG);

        for (action, suffix) in [
            (VacuumAction::Start, "start"),
            (VacuumAction::Pause, "pause"),
            (VacuumAction::Stop, "stop"),
            (VacuumAction::Dock, "home"),
        ] {
            let spec = codec
                .encode_command(&state, &key, &schema, VacuumCommand::new(action))
                .expect("encodes");
            assert_eq!(spec.method, HttpMethod::Post);
            assert_eq!(
                spec.relative_path,
                format!("{BASIC_CONTROL_PATH}/{suffix}")
            );
            assert!(spec.body.is_none(), "an action carries no body");
            spec.validate().expect("valid spec");
        }

        let locate = codec
            .encode_command(&state, &key, &schema, VacuumCommand::new(VacuumAction::Locate))
            .expect("encodes");
        assert_eq!(locate.relative_path, format!("{LOCATE_CAPABILITY_PATH}/locate"));

        let fan = codec
            .encode_command(&state, &key, &schema, VacuumCommand::set_fan_speed("Max"))
            .expect("encodes");
        assert_eq!(fan.method, HttpMethod::Put);
        assert_eq!(
            fan.relative_path,
            format!("{FAN_SPEED_CAPABILITY_PATH}/preset")
        );
        assert_eq!(
            fan.body.as_deref(),
            Some(br#"{"name":"max"}"#.as_slice()),
            "a preset name is lowercased"
        );

        let clean = codec
            .encode_command(
                &state,
                &key,
                &schema,
                VacuumCommand::clean_segments(["2", "1", "2"]),
            )
            .expect("encodes");
        assert_eq!(clean.method, HttpMethod::Put);
        assert_eq!(
            clean.relative_path,
            format!("{MAP_SEGMENTATION_CAPABILITY_PATH}/clean")
        );
        let body: Value =
            serde_json::from_slice(clean.body.as_deref().expect("a body")).expect("json");
        assert_eq!(body["segment_ids"], json!(["2", "1"]), "duplicates collapse");
        assert_eq!(body["repeat_count"], json!(1));
    }

    #[test]
    fn a_command_the_codec_cannot_express_is_refused() {
        let codec = VacuumCodec::new();
        let state = VacuumState::default();
        let key = key(ROBOT_KEY);
        let schema = tag(VACUUM_SCHEMA_TAG);

        // The wrong key.
        assert!(matches!(
            codec.encode_command(&state, &ThingKey::new(BATTERY_KEY).expect("a static test key is valid"), &schema, VacuumCommand::new(VacuumAction::Start)),
            Err(AlgebraError::UnknownThing { .. })
        ));
        // The wrong schema.
        assert!(matches!(
            codec.encode_command(&state, &key, &tag(BATTERY_SCHEMA_TAG), VacuumCommand::new(VacuumAction::Start)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        // A field the action does not accept.
        let mut extra = VacuumCommand::new(VacuumAction::Start);
        extra.fan_speed = Some("max".to_string());
        assert!(codec.encode_command(&state, &key, &schema, extra).is_err());
        // A missing required field.
        assert!(codec
            .encode_command(&state, &key, &schema, VacuumCommand::new(VacuumAction::SetFanSpeed))
            .is_err());
        assert!(codec
            .encode_command(
                &state,
                &key,
                &schema,
                VacuumCommand::new(VacuumAction::CleanSegments)
            )
            .is_err());
        // An empty segment list, a hostile id, and an out-of-range repeat.
        assert!(codec
            .encode_command(
                &state,
                &key,
                &schema,
                VacuumCommand::clean_segments(Vec::<String>::new())
            )
            .is_err());
        assert!(codec
            .encode_command(&state, &key, &schema, VacuumCommand::clean_segments(["../etc"]))
            .is_err());
        let mut repeat = VacuumCommand::clean_segments(["1"]);
        repeat.repeat = Some(0);
        assert!(codec.encode_command(&state, &key, &schema, repeat).is_err());
        // A hostile preset name.
        assert!(codec
            .encode_command(&state, &key, &schema, VacuumCommand::set_fan_speed("../../etc"))
            .is_err());
    }

    #[test]
    fn a_capability_list_narrows_what_a_command_may_name() {
        let codec = VacuumCodec::new();
        let (state, _) = codec
            .decode_fan_speed_capability(
                &VacuumState::default(),
                200,
                br#"{"properties":{"availablePresets":["min","max"]}}"#,
            )
            .expect("decodes");
        let (state, _) = codec
            .decode_map_segmentation_capability(
                &state,
                200,
                br#"{"properties":{"segments":[{"id":"1"}]}}"#,
            )
            .expect("decodes");

        let key = key(ROBOT_KEY);
        let schema = tag(VACUUM_SCHEMA_TAG);
        assert!(codec
            .encode_command(&state, &key, &schema, VacuumCommand::set_fan_speed("turbo"))
            .is_err());
        assert!(codec
            .encode_command(&state, &key, &schema, VacuumCommand::clean_segments(["9"]))
            .is_err());
        assert!(codec
            .encode_command(&state, &key, &schema, VacuumCommand::set_fan_speed("max"))
            .is_ok());
        assert!(codec
            .encode_command(&state, &key, &schema, VacuumCommand::clean_segments(["1"]))
            .is_ok());
    }

    #[test]
    fn an_mqtt_command_uses_the_same_validation_as_a_rest_command() {
        let codec = VacuumCodec::new();
        let state = VacuumState::default();
        let key = key(ROBOT_KEY);
        let schema = tag(VACUUM_SCHEMA_TAG);
        let base = base();

        let publish = codec
            .encode_mqtt_command(
                &base,
                &state,
                &key,
                &schema,
                VacuumCommand::set_fan_speed("max"),
            )
            .expect("encodes");
        assert_eq!(
            publish.topic,
            "valetudo/robot-1/FanSpeedControlCapability/preset/set"
        );
        assert_eq!(
            publish.payload,
            br#"{"name":"max"}"#.to_vec(),
            "the same body the REST request carries"
        );
        assert_eq!(publish.qos, MQTT_COMMAND_QOS);
        assert!(!publish.retain);

        let start = codec
            .encode_mqtt_command(
                &base,
                &state,
                &key,
                &schema,
                VacuumCommand::new(VacuumAction::Start),
            )
            .expect("encodes");
        assert_eq!(
            start.topic,
            "valetudo/robot-1/BasicControlCapability/start/set"
        );
        assert!(start.payload.is_empty());

        assert!(codec
            .encode_mqtt_command(
                &base,
                &state,
                &key,
                &schema,
                VacuumCommand::set_fan_speed("../etc")
            )
            .is_err());
    }

    #[test]
    fn an_mqtt_state_topic_updates_exactly_its_own_field() {
        let codec = VacuumCodec::new();
        let base = base();
        let (state, _) = codec
            .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
            .expect("decodes");

        let (state, deltas) = codec
            .decode_mqtt_message(
                &state,
                &base,
                &base.state_topic("StatusStateAttribute/status"),
                br#"{"value":"cleaning","flag":"none"}"#,
            )
            .expect("decodes");
        assert_eq!(state.status, Some(VacuumStatus::Cleaning));
        assert_eq!(deltas.len(), 2);

        let (state, _) = codec
            .decode_mqtt_message(
                &state,
                &base,
                &base.state_topic("BatteryStateAttribute/level"),
                br#"{"level":12}"#,
            )
            .expect("decodes");
        assert_eq!(state.battery_level, Some(12));
        assert_eq!(state.charging, Some(true), "the flag is untouched");

        let (state, _) = codec
            .decode_mqtt_message(
                &state,
                &base,
                &base.state_topic("BatteryStateAttribute/flag"),
                br#"{"flag":"discharging"}"#,
            )
            .expect("decodes");
        assert_eq!(state.charging, Some(false));

        let (state, _) = codec
            .decode_mqtt_message(
                &state,
                &base,
                &base.state_topic("FanSpeedControlCapability/preset"),
                br#"{"value":"max"}"#,
            )
            .expect("decodes");
        assert_eq!(
            state.fan_speed.as_ref().map(FanSpeedPreset::as_str),
            Some("max")
        );
    }

    #[test]
    fn traffic_that_is_not_ours_is_ignored_rather_than_refused() {
        let codec = VacuumCodec::new();
        let base = base();
        let state = VacuumState::default();
        for topic in [
            "valetudo/other-robot/StatusStateAttribute/status",
            "valetudo/robot-1/+/status",
            "valetudo/robot-1/#",
            "valetudo/robot-1",
            "homeassistant/sensor/whatever",
            "valetudo/robot-1/BasicControlCapability/start/set",
            "valetudo/robot-1/UnknownAttribute/value",
        ] {
            let (next, deltas) = codec
                .decode_mqtt_message(&state, &base, topic, br#"{"value":"cleaning"}"#)
                .expect("unrelated traffic is ignored");
            assert_eq!(next, state, "{topic} must change nothing");
            assert!(deltas.is_empty(), "{topic} must produce no deltas");
        }
    }

    #[test]
    fn oversized_mqtt_traffic_is_refused() {
        let codec = VacuumCodec::new();
        let base = base();
        let state = VacuumState::default();
        let long_topic = format!("valetudo/robot-1/{}", "x".repeat(MAX_TOPIC_BYTES));
        assert!(codec
            .decode_mqtt_message(&state, &base, &long_topic, b"{}")
            .is_err());
        let big = vec![b'x'; MAX_MQTT_PAYLOAD_BYTES + 1];
        assert!(codec
            .decode_mqtt_message(
                &state,
                &base,
                &base.state_topic("StatusStateAttribute/status"),
                &big
            )
            .is_err());
        assert!(codec
            .decode_mqtt_message(
                &state,
                &base,
                &base.state_topic("StatusStateAttribute/status"),
                b"not json"
            )
            .is_err());
    }

    #[test]
    fn a_topic_base_refuses_wildcards_and_separators() {
        let too_long = "x".repeat(MAX_TOPIC_TOKEN_BYTES + 1);
        for (prefix, robot) in [
            ("valetudo", "robot/1"),
            ("valetudo", "robot+1"),
            ("valetudo", "robot#1"),
            ("valetudo", ""),
            ("vale tudo", "robot"),
            ("valetudo", too_long.as_str()),
        ] {
            assert!(
                MqttTopicBase::new(prefix, robot).is_err(),
                "{prefix:?}/{robot:?} must be refused"
            );
        }
        assert!(MqttTopicBase::new("valetudo", "robot-1").is_ok());
    }

    #[test]
    fn a_command_reply_never_contributes_a_payload() {
        let codec = VacuumCodec::new();
        let state = VacuumState::default();
        let key = key(ROBOT_KEY);

        let (next, deltas, payload) = codec
            .decode_command_response(&state, &key, 200, b"")
            .expect("an empty reply is fine");
        assert_eq!(next, state);
        assert!(deltas.is_empty());
        assert!(payload.is_none());

        let (_, deltas, payload) = codec
            .decode_command_response(&state, &key, 200, br#"{"ok":true}"#)
            .expect("an envelope is fine");
        assert!(deltas.is_empty());
        assert!(payload.is_none());

        let (next, deltas, payload) = codec
            .decode_command_response(&state, &key, 200, STATE_FIXTURE)
            .expect("a state document folds");
        assert_eq!(next.status, Some(VacuumStatus::Docked));
        assert_eq!(deltas.len(), 2);
        assert!(payload.is_none());

        assert!(codec
            .decode_command_response(&state, &key, 500, b"")
            .is_err());
        assert!(codec
            .decode_command_response(&state, &ThingKey::new(BATTERY_KEY).expect("a static test key is valid"), 200, b"")
            .is_err());
    }

    #[test]
    fn replaying_the_same_inputs_is_deterministic() {
        let codec = VacuumCodec::new();
        let base = base();
        let mut first = VacuumState::default();
        let mut second = VacuumState::default();
        let inputs: Vec<(u16, Vec<u8>)> = vec![
            (200, STATE_FIXTURE.to_vec()),
            (200, br#"{"attributes":[{"__class":"StatusStateAttribute","value":"cleaning"}]}"#.to_vec()),
            (200, br#"{"attributes":[{"__class":"BatteryStateAttribute","level":5,"flag":"discharging"}]}"#.to_vec()),
        ];
        for (status, body) in inputs {
            let (left, left_deltas) = codec.decode_state(&first, status, &body).expect("decodes");
            let (right, right_deltas) = codec.decode_state(&second, status, &body).expect("decodes");
            assert_eq!(left, right);
            assert_eq!(left_deltas, right_deltas);
            first = left;
            second = right;
        }
        let (left, _) = codec
            .decode_mqtt_message(
                &first,
                &base,
                &base.state_topic("StatusStateAttribute/status"),
                br#"{"value":"paused"}"#,
            )
            .expect("decodes");
        let (right, _) = codec
            .decode_mqtt_message(
                &second,
                &base,
                &base.state_topic("StatusStateAttribute/status"),
                br#"{"value":"paused"}"#,
            )
            .expect("decodes");
        assert_eq!(left, right);
        assert_eq!(left.status, Some(VacuumStatus::Paused));
    }

    #[test]
    fn observations_are_transport_independent() {
        let codec = VacuumCodec::new();
        let (via_observation, deltas) = codec
            .observe(
                &VacuumState::default(),
                Observation::Status {
                    value: "returning".to_string(),
                    flag: None,
                },
            )
            .expect("observes");
        let (via_document, document_deltas) = codec
            .decode_state(
                &VacuumState::default(),
                200,
                br#"{"attributes":[{"__class":"StatusStateAttribute","value":"returning"}]}"#,
            )
            .expect("decodes");
        assert_eq!(via_observation.status, via_document.status);
        assert_eq!(deltas, document_deltas);
    }

    #[test]
    fn command_payloads_deserialize_and_reject_unknown_fields() {
        let command: VacuumCommand =
            serde_json::from_str(r#"{"action":"clean_segments","segment_ids":["1"],"repeat":2}"#)
                .expect("deserializes");
        assert_eq!(command.action, VacuumAction::CleanSegments);
        assert_eq!(command.repeat, Some(2));
        assert!(serde_json::from_str::<VacuumCommand>(r#"{"action":"start","on":true}"#).is_err());
        assert!(serde_json::from_str::<VacuumCommand>(r#"{"action":"fly"}"#).is_err());
        assert!(serde_json::from_str::<VacuumCommand>(r#"{}"#).is_err());
    }
}
