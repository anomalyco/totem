//! The pure reducer: Apple TV state, the deltas it implies, and the calls a command plans.
//!
//! Everything in this module is a function from values to values. An [`AirPlayInfo`] or a
//! decoded [`CompanionMessage`] goes in, the next [`AppleTvState`] and the
//! [`ThingDelta`](wrath_adapter_sdk::pure::ThingDelta)s it implies come out, and a
//! [`MediaCommand`](wrath_adapter_media::schema::MediaCommand) or [`RemoteCommand`] becomes the
//! [`PlannedCall`]s a shell performs. No socket, no clock, no lock — which is what
//! `tests/boundary_rules.rs` enforces and what makes a recorded capture replay exactly.
//!
//! ```text
//!   /info reply ──► AirPlayInput ──┐
//!   companion frame ──► input ─────┼──► AppleTvCodec::step ──► ThingDelta ──► bus
//!   poll outcome ──────────────────┘
//!
//!   bus ──► media_player@1 / appletv.remote@1 request ──► plan_*_command ──► PlannedCall ──► I/O
//! ```
//!
//! # What the normalized vocabulary cannot say
//!
//! `media_player@1` describes a player. An Apple TV is also a remote-controlled device with a
//! focus, an application and a power state, so `appletv.remote@1` carries those verbs and
//! [`plan_media_command`] refuses the normalized ones this transport cannot honestly perform —
//! `next`, `previous`, `set_volume`, `mute`, `unmute` and `select_source`. A refusal is a fact
//! about the device, not a gap to be papered over with a guess.
//!
//! # Pairing gates actuation
//!
//! Nothing is sent to a device that has not reported itself paired, because an unpaired Apple TV
//! ignores control frames and a shell that pretended otherwise would report success for a command
//! that never happened.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_appletv::airplay::AirPlayInfo;
//! use wrath_adapter_appletv::codec::{AppleTvCodec, AppleTvInput, AppleTvState};
//! use wrath_adapter_sdk::pure::PureReducer;
//!
//! let codec = AppleTvCodec::new();
//! let (state, deltas) = codec.step(
//!     &AppleTvState::default(),
//!     AppleTvInput::AirPlayInfo {
//!         device: "AABBCCDDEEFF".to_owned(),
//!         info: AirPlayInfo {
//!             model: Some("AppleTV6,2".to_owned()),
//!             volume: Some(0.5),
//!             ..AirPlayInfo::default()
//!         },
//!     },
//! );
//!
//! assert_eq!(deltas.len(), 1);
//! assert_eq!(deltas[0].key().as_str(), "devices/AABBCCDDEEFF");
//! assert_eq!(state.devices["AABBCCDDEEFF"].volume, Some(0.5));
//! ```

use std::collections::BTreeMap;
use std::num::{NonZeroU64, NonZeroUsize};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_media::schema::{
    normalize_volume, MediaCommand, MediaPlayerState, PlaybackState,
};
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};

use crate::airplay::{AirPlayInfo, AirPlayRequest, ScrubPosition};
use crate::companion::{CompanionFrame, CompanionMessage, RemoteKey, WireIds};
use crate::endpoint;
use crate::schema::{MEDIA_PLAYER_SCHEMA_TAG, REMOTE_SCHEMA_TAG, STATUS_SCHEMA_TAG};

/// Key prefix every device thing lives under, relative to the adapter's owned prefix.
pub const DEVICE_KEY_PREFIX: &str = "devices";
/// Key of this adapter's own status thing.
pub const STATUS_KEY: &str = "status";
/// Most devices one instance will ever mount.
pub const MAX_DEVICES: usize = 32;
/// Longest action word compared, in bytes.
///
/// Every action word is far shorter, so a longer one is refused without being echoed.
const MAX_ACTION_WORD_CHARS: usize = 32;

/// Whether a device is awake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PowerState {
    /// The device has not said.
    #[default]
    Unknown,
    /// The device is awake.
    Awake,
    /// The device is asleep.
    Asleep,
}

impl PowerState {
    /// The word this state is reported as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Awake => "awake",
            Self::Asleep => "asleep",
        }
    }
}

/// What this adapter knows about one device.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DeviceState {
    /// The device identifier, which is also its thing-key segment.
    pub id: String,
    /// Model, as the device announced it.
    pub model: Option<String>,
    /// Name, as the device announced it.
    pub name: Option<String>,
    /// Power state.
    pub power: PowerState,
    /// Normalized playback state.
    pub playback: PlaybackState,
    /// Volume in `0.0..=1.0`, when the device reported one.
    pub volume: Option<f64>,
    /// Whether output is muted.
    pub muted: bool,
    /// Title of what is playing.
    pub title: Option<String>,
    /// Artist of what is playing.
    pub artist: Option<String>,
    /// Application producing the media.
    pub app: Option<String>,
    /// Whether the device accepts this client's pairing credential.
    pub paired: bool,
    /// Whether the most recent poll reached the device.
    pub reachable: bool,
    /// Playback position in seconds, when the device reported one.
    pub position: Option<f64>,
    /// Playback duration in seconds, when the device reported one.
    pub duration: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Default)]
enum PollHealth {
    #[default]
    NeverPolled,
    Healthy {
        polls: NonZeroU64,
        last_status: Option<Value>,
    },
    Failing {
        polls: NonZeroU64,
        consecutive_failures: NonZeroUsize,
        last_status: Option<Value>,
    },
}

impl PollHealth {
    fn record(&mut self, success: bool) {
        let (polls, failures, last_status) = match std::mem::take(self) {
            Self::NeverPolled => (NonZeroU64::MIN, NonZeroUsize::MIN, None),
            Self::Healthy { polls, last_status } => {
                (polls.saturating_add(1), NonZeroUsize::MIN, last_status)
            }
            Self::Failing {
                polls,
                consecutive_failures,
                last_status,
            } => (
                polls.saturating_add(1),
                consecutive_failures.saturating_add(1),
                last_status,
            ),
        };
        *self = if success {
            Self::Healthy { polls, last_status }
        } else {
            Self::Failing {
                polls,
                consecutive_failures: failures,
                last_status,
            }
        };
    }
}

/// Everything the reducer remembers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AppleTvState {
    /// Devices by identifier.
    pub devices: BTreeMap<String, DeviceState>,
    health: PollHealth,
}

impl AppleTvState {
    /// Count of completed poll rounds.
    #[must_use]
    pub fn polls(&self) -> u64 {
        match self.health {
            PollHealth::NeverPolled => 0,
            PollHealth::Healthy { polls, .. } | PollHealth::Failing { polls, .. } => polls.get(),
        }
    }

    /// Number of consecutive failed rounds.
    #[must_use]
    pub fn consecutive_failures(&self) -> usize {
        match self.health {
            PollHealth::Failing {
                consecutive_failures,
                ..
            } => consecutive_failures.get(),
            _ => 0,
        }
    }

    /// Most recent outcome, absent until the first poll.
    #[must_use]
    pub fn last_poll_ok(&self) -> Option<bool> {
        match self.health {
            PollHealth::NeverPolled => None,
            PollHealth::Healthy { .. } => Some(true),
            PollHealth::Failing { .. } => Some(false),
        }
    }
}

/// One now-playing report, already decoded and sanitized.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NowPlayingUpdate {
    /// Title, when the device reported one.
    pub title: Option<String>,
    /// Artist, when the device reported one.
    pub artist: Option<String>,
    /// Application, when the device reported one.
    pub app: Option<String>,
    /// Vendor playback-state word, when the device reported one.
    pub state: Option<String>,
    /// Volume, when the device reported one.
    pub volume: Option<f64>,
    /// Mute flag, when the device reported one.
    pub muted: Option<bool>,
}

/// One thing the shell observed, ready to be folded.
#[derive(Debug, Clone, PartialEq)]
pub enum AppleTvInput {
    /// An `/info` reply for one device.
    AirPlayInfo {
        /// Which device.
        device: String,
        /// What it said about itself.
        info: AirPlayInfo,
    },
    /// A now-playing report for one device.
    NowPlaying {
        /// Which device.
        device: String,
        /// What it said it is playing.
        update: NowPlayingUpdate,
    },
    /// A power report for one device.
    Power {
        /// Which device.
        device: String,
        /// `true` for awake.
        on: bool,
    },
    /// A pairing report for one device.
    Pairing {
        /// Which device.
        device: String,
        /// Whether the device accepts this client.
        paired: bool,
    },
    /// A `/scrub` reply for one device.
    Scrub {
        /// Which device.
        device: String,
        /// Where playback is.
        position: ScrubPosition,
    },
    /// A poll round reached every device it tried.
    PollSucceeded,
    /// A poll round failed, optionally naming the device that failed.
    PollFailed {
        /// The device that failed, when one is to blame.
        device: Option<String>,
    },
}

/// The pure reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleTvCodec {
    max_devices: usize,
}

impl Default for AppleTvCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl AppleTvCodec {
    /// A codec that mounts at most [`MAX_DEVICES`] devices.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_devices: MAX_DEVICES,
        }
    }

    /// A codec with an explicit device budget.
    #[must_use]
    pub const fn with_max_devices(max_devices: usize) -> Self {
        Self { max_devices }
    }

    /// The device budget this codec enforces.
    #[must_use]
    pub const fn max_devices(&self) -> usize {
        self.max_devices
    }

    /// Borrows one device, mounting it when the budget allows.
    ///
    /// An identifier that is not one safe path segment never becomes a device, and a device past
    /// the budget is refused rather than evicting one that already works.
    fn entry<'a>(&self, state: &'a mut AppleTvState, id: &str) -> Option<&'a mut DeviceState> {
        if !state.devices.contains_key(id) {
            if endpoint::validate_device_id(id).is_err() {
                return None;
            }
            if state.devices.len() >= self.max_devices {
                return None;
            }
            state.devices.insert(
                id.to_owned(),
                DeviceState {
                    id: id.to_owned(),
                    ..DeviceState::default()
                },
            );
        }
        state.devices.get_mut(id)
    }
}

/// Applies an `/info` reply, keeping the last known value for anything it does not mention.
fn apply_info(entry: &mut DeviceState, info: &AirPlayInfo) {
    entry.reachable = true;
    if let Some(model) = &info.model {
        entry.model = Some(model.clone());
    }
    if let Some(name) = &info.name {
        entry.name = Some(name.clone());
    }
    if let Some(volume) = info.volume {
        entry.volume = normalize_volume(Some(volume));
    }
}

/// Applies a now-playing report.
fn apply_now_playing(entry: &mut DeviceState, update: &NowPlayingUpdate) {
    if let Some(title) = &update.title {
        entry.title = Some(title.clone());
    }
    if let Some(artist) = &update.artist {
        entry.artist = Some(artist.clone());
    }
    if let Some(app) = &update.app {
        entry.app = Some(app.clone());
    }
    if let Some(word) = &update.state {
        entry.playback = match word.trim().to_ascii_lowercase().as_str() {
            "stop" | "stopped" => PlaybackState::Idle,
            _ => PlaybackState::from_vendor_word(word),
        };
        if matches!(entry.playback, PlaybackState::Idle | PlaybackState::Off) {
            entry.title = None;
            entry.artist = None;
            entry.app = None;
        }
    }
    if let Some(volume) = update.volume {
        entry.volume = normalize_volume(Some(volume));
    }
    if let Some(muted) = update.muted {
        entry.muted = muted;
    }
}

impl PureReducer for AppleTvCodec {
    type State = AppleTvState;
    type Input = AppleTvInput;
    type Output = ThingDelta;

    fn step(&self, state: &Self::State, input: Self::Input) -> (Self::State, Vec<Self::Output>) {
        let mut next = state.clone();
        let mut touched: Option<String> = None;
        let mut unheard = false;
        let mut poll_outcome = false;

        match input {
            AppleTvInput::AirPlayInfo { device, info } => {
                touched = Some(device.clone());
                if let Some(entry) = self.entry(&mut next, &device) {
                    apply_info(entry, &info);
                }
            }
            AppleTvInput::NowPlaying { device, update } => {
                touched = Some(device.clone());
                if let Some(entry) = self.entry(&mut next, &device) {
                    apply_now_playing(entry, &update);
                }
            }
            AppleTvInput::Power { device, on } => {
                touched = Some(device.clone());
                if let Some(entry) = self.entry(&mut next, &device) {
                    entry.power = if on {
                        PowerState::Awake
                    } else {
                        PowerState::Asleep
                    };
                }
            }
            AppleTvInput::Pairing { device, paired } => {
                touched = Some(device.clone());
                if let Some(entry) = self.entry(&mut next, &device) {
                    entry.paired = paired;
                    // A pairing known from the settings is not an answer: a device never heard
                    // from has no state to tell, so none is published for it (never "idle").
                    unheard = !entry.reachable && entry.model.is_none();
                }
            }
            AppleTvInput::Scrub { device, position } => {
                touched = Some(device.clone());
                if let Some(entry) = self.entry(&mut next, &device) {
                    entry.position = Some(position.position);
                    if position.duration.is_some() {
                        entry.duration = position.duration;
                    }
                }
            }
            AppleTvInput::PollSucceeded => {
                next.health.record(true);
                poll_outcome = true;
            }
            AppleTvInput::PollFailed { device } => {
                next.health.record(false);
                poll_outcome = true;
                if let Some(device) = device {
                    touched = Some(device.clone());
                    if let Some(entry) = self.entry(&mut next, &device) {
                        // A device that has never answered has no state to tell: a failed poll
                        // of it is not "idle" either.
                        unheard = !entry.reachable && entry.model.is_none();
                        entry.reachable = false;
                    }
                }
            }
        }

        let mut deltas: Vec<ThingDelta> = Vec::new();
        if let Some(id) = touched.filter(|_| !unheard) {
            if let Some(after) = next.devices.get(&id) {
                if state.devices.get(&id) != Some(after) {
                    if let Some(delta) = device_delta(&id, after) {
                        deltas.push(delta);
                    }
                }
            }
        }
        if poll_outcome {
            if let Some(delta) = status_delta(&mut next) {
                deltas.push(delta);
            }
        }

        (next, deltas)
    }
}

/// Builds the upsert for one device, or `None` when a constant this crate owns is malformed.
///
/// The schema tags and the key prefix are constants a unit test asserts are valid, so `None` here
/// would mean this crate is broken rather than that a device said something odd.
fn device_delta(id: &str, device: &DeviceState) -> Option<ThingDelta> {
    Some(ThingDelta::Upsert {
        key: device_key(id).ok()?,
        schemas: device_schemas().ok()?,
        state: device_payload(device).ok()?,
    })
}

/// Builds the upsert for this adapter's own status.
fn status_delta(state: &mut AppleTvState) -> Option<ThingDelta> {
    let payload = status_payload(state);
    let last_status = match &mut state.health {
        PollHealth::NeverPolled => return None,
        PollHealth::Healthy { last_status, .. } | PollHealth::Failing { last_status, .. } => {
            last_status
        }
    };
    if last_status.as_ref() == Some(&payload) {
        return None;
    }
    *last_status = Some(payload.clone());
    Some(ThingDelta::Upsert {
        key: status_key().ok()?,
        schemas: status_schemas().ok()?,
        state: payload,
    })
}

/// Checks that `id` is usable as a device identifier and thing-key segment.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the pure endpoint validator refuses it.
pub fn validate_device_id(id: &str) -> Result<(), AlgebraError> {
    endpoint::validate_device_id(id).map_err(|err| AlgebraError::InvalidKey {
        key: id.to_owned(),
        reason: err.to_string(),
    })
}

/// The thing key of one device, relative to the adapter's owned prefix.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the identifier is not one safe path segment.
pub fn device_key(id: &str) -> Result<ThingKey, AlgebraError> {
    validate_device_id(id)?;
    ThingKey::new(format!("{DEVICE_KEY_PREFIX}/{id}"))
}

/// The thing key of this adapter's own status.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] if the constant key ever stops being valid.
pub fn status_key() -> Result<ThingKey, AlgebraError> {
    ThingKey::new(STATUS_KEY)
}

/// Reads the device identifier out of a thing key; `None` for any other key.
#[must_use]
pub fn device_id_of(key: &ThingKey) -> Option<&str> {
    let segments = key.segments();
    match segments.as_slice() {
        [prefix, id] if *prefix == DEVICE_KEY_PREFIX => Some(*id),
        _ => None,
    }
}

/// The schemas a device thing advertises.
///
/// # Errors
///
/// [`AlgebraError::InvalidSchemaTag`] if the constant tag ever stops being valid.
pub fn device_schemas() -> Result<Vec<SchemaTag>, AlgebraError> {
    Ok(vec![SchemaTag::new(MEDIA_PLAYER_SCHEMA_TAG)?])
}

/// The schemas this adapter's status thing advertises.
///
/// # Errors
///
/// [`AlgebraError::InvalidSchemaTag`] if the constant tag ever stops being valid.
pub fn status_schemas() -> Result<Vec<SchemaTag>, AlgebraError> {
    Ok(vec![SchemaTag::new(STATUS_SCHEMA_TAG)?])
}

/// Every schema this adapter accepts a request for.
///
/// # Errors
///
/// [`AlgebraError::InvalidSchemaTag`] if a constant tag ever stops being valid.
pub fn accepted_schemas() -> Result<Vec<SchemaTag>, AlgebraError> {
    Ok(vec![
        SchemaTag::new(MEDIA_PLAYER_SCHEMA_TAG)?,
        SchemaTag::new(REMOTE_SCHEMA_TAG)?,
    ])
}

/// The `media_player@1` payload for one device.
///
/// # Errors
///
/// [`AlgebraError::Encode`] if the payload cannot be represented as JSON, which a normalized
/// state always can.
pub fn device_payload(device: &DeviceState) -> Result<Value, AlgebraError> {
    MediaPlayerState {
        state: device.playback,
        volume: device.volume,
        muted: device.muted,
        title: device.title.clone(),
        artist: device.artist.clone(),
        app: device.app.clone(),
        source: None,
    }
    .normalized()
    .to_value()
}

/// The `appletv.status@1` payload: counts and booleans the codec computed for itself.
#[must_use]
pub fn status_payload(state: &AppleTvState) -> Value {
    let paired = state
        .devices
        .values()
        .filter(|device| device.paired)
        .count();
    let reachable = state
        .devices
        .values()
        .filter(|device| device.reachable)
        .count();

    json!({
        "devices": state.devices.len(),
        "paired_devices": paired,
        "reachable_devices": reachable,
        "consecutive_failures": state.consecutive_failures(),
        "last_poll_ok": state.last_poll_ok(),
        "degraded": state.consecutive_failures() > 0,
    })
}

/// One call a shell has to perform.
#[derive(Debug, Clone, PartialEq)]
pub enum PlannedCall {
    /// One AirPlay HTTP request.
    AirPlay(AirPlayRequest),
    /// One Companion Link frame.
    Companion(CompanionFrame),
}

/// Everything a plan needs that is host policy rather than protocol.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanContext {
    /// The wire identifiers to write.
    pub wire: WireIds,
    /// The AirPlay session identifier the host supplied.
    pub session_id: String,
    /// The correlation number for the next Companion Link frame.
    pub transaction: u64,
}

impl PlanContext {
    /// Builds a plan context.
    #[must_use]
    pub fn new(wire: WireIds, session_id: impl Into<String>, transaction: u64) -> Self {
        Self {
            wire,
            session_id: session_id.into(),
            transaction,
        }
    }
}

/// One command on the `appletv.remote@1` vocabulary.
///
/// The wire form is internally tagged by `action`, so a request reads
/// `{"action":"press","key":"select"}`. Deserialization goes through a private wire struct,
/// because `deny_unknown_fields` is silently ignored on the unit variants of an internally tagged
/// enum and `{"action":"wake","key":"up"}` must not actuate anything.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RemoteCommand {
    /// Press one remote-control key.
    Press {
        /// The key to press.
        key: RemoteKey,
    },
    /// Launch one application.
    LaunchApp {
        /// Reverse-DNS application identifier.
        bundle_id: String,
    },
    /// Wake the device.
    Wake,
    /// Put the device to sleep.
    Sleep,
}

/// The wire form of a [`RemoteCommand`]: `action` plus the two parameters any action may carry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteCommandWire {
    /// The action word, for example `press` or `launch_app`.
    action: String,
    /// The requested key, when the payload names one.
    #[serde(default, deserialize_with = "present_parameter")]
    key: Option<Option<String>>,
    /// The requested bundle identifier, when the payload names one.
    #[serde(default, deserialize_with = "present_parameter")]
    bundle_id: Option<Option<String>>,
}

/// Reads an optional wire parameter as "absent" / "present and null" / "present and typed".
fn present_parameter<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

impl TryFrom<RemoteCommandWire> for RemoteCommand {
    type Error = AlgebraError;

    fn try_from(wire: RemoteCommandWire) -> Result<Self, AlgebraError> {
        let RemoteCommandWire {
            action,
            key,
            bundle_id,
        } = wire;

        if action.len() > MAX_ACTION_WORD_CHARS {
            return Err(unsupported(
                "remote action word is longer than any known action",
            ));
        }

        let parameterless = match action.as_str() {
            "wake" => Some(Self::Wake),
            "sleep" => Some(Self::Sleep),
            _ => None,
        };
        if let Some(command) = parameterless {
            if key.is_some() || bundle_id.is_some() {
                return Err(unsupported(format!(
                    "remote action '{action}' takes no parameters"
                )));
            }
            return Ok(command);
        }

        match action.as_str() {
            "press" => {
                if bundle_id.is_some() {
                    return Err(unsupported(
                        "remote action 'press' does not accept a bundle_id parameter",
                    ));
                }
                match key {
                    Some(Some(word)) => match RemoteKey::from_word(&word) {
                        Some(key) => Ok(Self::Press { key }),
                        None => Err(unsupported("remote action 'press' needs a known key")),
                    },
                    Some(None) => Err(unsupported("remote action 'press' needs a key")),
                    None => Err(unsupported(
                        "remote action 'press' requires a key parameter",
                    )),
                }
            }
            "launch_app" => {
                if key.is_some() {
                    return Err(unsupported(
                        "remote action 'launch_app' does not accept a key parameter",
                    ));
                }
                match bundle_id {
                    Some(Some(bundle_id)) => Ok(Self::LaunchApp { bundle_id }),
                    Some(None) => Err(unsupported(
                        "remote action 'launch_app' needs a bundle identifier",
                    )),
                    None => Err(unsupported(
                        "remote action 'launch_app' requires a bundle_id parameter",
                    )),
                }
            }
            other => Err(unsupported(format!("unknown remote action '{other}'"))),
        }
    }
}

impl<'de> Deserialize<'de> for RemoteCommand {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = RemoteCommandWire::deserialize(deserializer)?;
        Self::try_from(wire).map_err(serde::de::Error::custom)
    }
}

impl RemoteCommand {
    /// Checks that the command can be expressed, without changing it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when a bundle identifier is not a reverse-DNS name of
    /// at most [`MAX_BUNDLE_ID_CHARS`] characters.
    pub fn validate(&self) -> Result<(), AlgebraError> {
        match self {
            Self::LaunchApp { bundle_id } => endpoint::validate_bundle_id(bundle_id)
                .map_err(|err| unsupported(format!("bundle_id is unusable: {err}"))),
            _ => Ok(()),
        }
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

/// Borrows the device a key names.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the key is not a device this adapter has mounted.
pub fn require_device<'a>(
    state: &'a AppleTvState,
    key: &ThingKey,
) -> Result<&'a DeviceState, AlgebraError> {
    let id = device_id_of(key).ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
    state
        .devices
        .get(id)
        .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })
}

/// Plans one poll round for one device.
///
/// An `/info` request is always planned; a keepalive frame is planned only for a device that has
/// reported itself paired, because an unpaired Companion Link connection has nothing to say.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the session identifier is unusable.
pub fn plan_poll(paired: bool, plan: &PlanContext) -> Result<Vec<PlannedCall>, AlgebraError> {
    let mut calls = vec![PlannedCall::AirPlay(
        AirPlayRequest::info(&plan.session_id).map_err(algebra)?,
    )];
    if paired {
        calls.push(PlannedCall::Companion(CompanionFrame::keepalive(
            &plan.wire,
            plan.transaction,
        )));
    }
    Ok(calls)
}

/// Plans a `media_player@1` command.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] for a key that is not a mounted device, and
/// [`AlgebraError::UnsupportedCommand`] for a command this transport cannot perform, for a device
/// that is not paired, or for an unusable session identifier.
pub fn plan_media_command(
    state: &AppleTvState,
    key: &ThingKey,
    command: &MediaCommand,
    plan: &PlanContext,
) -> Result<Vec<PlannedCall>, AlgebraError> {
    let device = require_device(state, key)?;
    command.validate()?;
    require_paired(device)?;

    let request = match command {
        MediaCommand::Play => AirPlayRequest::rate(&plan.session_id, 1.0),
        MediaCommand::Pause => AirPlayRequest::rate(&plan.session_id, 0.0),
        MediaCommand::Stop => AirPlayRequest::stop(&plan.session_id),
        MediaCommand::Next | MediaCommand::Previous => {
            return Err(unsupported(
                "an Apple TV has no next or previous transport verb; use appletv.remote@1",
            ))
        }
        MediaCommand::SetVolume { .. } => {
            return Err(unsupported(
                "an Apple TV volume cannot be set absolutely; use appletv.remote@1 volume_up or volume_down",
            ))
        }
        MediaCommand::Mute | MediaCommand::Unmute => {
            return Err(unsupported(
                "an Apple TV cannot be muted over AirPlay; use appletv.remote@1 volume_down",
            ))
        }
        MediaCommand::SelectSource { .. } => {
            return Err(unsupported(
                "an Apple TV has no input source; use appletv.remote@1 launch_app",
            ))
        }
    };

    Ok(vec![PlannedCall::AirPlay(request.map_err(algebra)?)])
}

/// Plans an `appletv.remote@1` command.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] for a key that is not a mounted device, and
/// [`AlgebraError::UnsupportedCommand`] for a command this transport cannot perform, for a device
/// that is not paired, or for an unusable bundle identifier.
pub fn plan_remote_command(
    state: &AppleTvState,
    key: &ThingKey,
    command: &RemoteCommand,
    plan: &PlanContext,
) -> Result<Vec<PlannedCall>, AlgebraError> {
    let device = require_device(state, key)?;
    command.validate()?;
    require_paired(device)?;

    let message = match command {
        RemoteCommand::Press { key } => CompanionMessage::RemoteKey { key: *key },
        RemoteCommand::LaunchApp { bundle_id } => CompanionMessage::LaunchApp {
            bundle_id: bundle_id.clone(),
        },
        RemoteCommand::Wake => CompanionMessage::Power { on: true },
        RemoteCommand::Sleep => CompanionMessage::Power { on: false },
    };

    let frame = CompanionFrame::control(&plan.wire, plan.transaction, message);
    // Encoding here is what turns an unusable bundle identifier into a refusal before any I/O.
    frame.encode(&plan.wire).map_err(algebra)?;
    Ok(vec![PlannedCall::Companion(frame)])
}

/// Refuses to actuate a device that has not reported itself paired.
fn require_paired(device: &DeviceState) -> Result<(), AlgebraError> {
    if device.paired {
        Ok(())
    } else {
        Err(unsupported(
            "device is not paired; no control frame may be sent to it",
        ))
    }
}

/// Builds the input an `/info` reply folds into.
#[must_use]
pub fn input_from_info(device: &str, info: AirPlayInfo) -> AppleTvInput {
    AppleTvInput::AirPlayInfo {
        device: device.to_owned(),
        info,
    }
}

/// Builds the input a `/scrub` reply folds into.
#[must_use]
pub fn input_from_scrub(device: &str, position: ScrubPosition) -> AppleTvInput {
    AppleTvInput::Scrub {
        device: device.to_owned(),
        position,
    }
}

/// Builds the input a decoded Companion Link message folds into, when it carries state.
///
/// A keepalive, a pong and an error report carry no device state, so they produce `None`.
#[must_use]
pub fn input_from_companion(device: &str, message: &CompanionMessage) -> Option<AppleTvInput> {
    match message {
        CompanionMessage::NowPlaying {
            title,
            artist,
            app,
            state,
            volume,
            muted,
        } => Some(AppleTvInput::NowPlaying {
            device: device.to_owned(),
            update: NowPlayingUpdate {
                title: title.clone(),
                artist: artist.clone(),
                app: app.clone(),
                state: state.clone(),
                volume: *volume,
                muted: *muted,
            },
        }),
        CompanionMessage::Power { on } => Some(AppleTvInput::Power {
            device: device.to_owned(),
            on: *on,
        }),
        CompanionMessage::PairingState { paired } => Some(AppleTvInput::Pairing {
            device: device.to_owned(),
            paired: *paired,
        }),
        CompanionMessage::LaunchApp { .. }
        | CompanionMessage::RemoteKey { .. }
        | CompanionMessage::Error { .. }
        | CompanionMessage::Ping
        | CompanionMessage::Pong => None,
    }
}

/// Builds the input a decoded Companion Link frame folds into, when it carries state.
#[must_use]
pub fn input_from_frame(device: &str, frame: &CompanionFrame) -> Option<AppleTvInput> {
    input_from_companion(device, &frame.message)
}

/// Maps a pure-algebra error onto the error a plan reports.
fn algebra(err: impl std::fmt::Display) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_adapter_media::schema::MAX_TEXT_CHARS;

    const DEVICE: &str = "AABBCCDDEEFF";

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key")
    }

    fn paired_state() -> AppleTvState {
        let mut state = AppleTvState::default();
        state.devices.insert(
            DEVICE.to_owned(),
            DeviceState {
                id: DEVICE.to_owned(),
                paired: true,
                reachable: true,
                ..DeviceState::default()
            },
        );
        state
    }

    fn plan() -> PlanContext {
        PlanContext::new(WireIds::default(), "session-1", 7)
    }

    fn command(raw: &str) -> Result<RemoteCommand, serde_json::Error> {
        serde_json::from_str(raw)
    }

    #[test]
    fn a_new_device_becomes_one_upsert() {
        let codec = AppleTvCodec::new();
        let (state, deltas) = codec.step(
            &AppleTvState::default(),
            input_from_info(
                DEVICE,
                AirPlayInfo {
                    model: Some("AppleTV6,2".to_owned()),
                    name: Some("Living Room".to_owned()),
                    volume: Some(0.5),
                    ..AirPlayInfo::default()
                },
            ),
        );

        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].key().as_str(), "devices/AABBCCDDEEFF");
        let ThingDelta::Upsert {
            schemas,
            state: payload,
            ..
        } = &deltas[0]
        else {
            panic!("an upsert was expected");
        };
        assert_eq!(schemas[0].as_str(), MEDIA_PLAYER_SCHEMA_TAG);
        assert_eq!(payload["state"], "idle");
        assert_eq!(payload["muted"], false);
        assert_eq!(payload["volume"], 0.5);

        let device = &state.devices[DEVICE];
        assert_eq!(device.model.as_deref(), Some("AppleTV6,2"));
        assert_eq!(device.name.as_deref(), Some("Living Room"));
        assert!(device.reachable);
    }

    #[test]
    fn a_device_never_heard_from_is_not_told_as_idle() {
        let codec = AppleTvCodec::new();
        // The settings say it is paired; it has not answered.
        let (state, deltas) = codec.step(
            &AppleTvState::default(),
            AppleTvInput::Pairing { device: DEVICE.to_owned(), paired: true },
        );
        assert!(deltas.is_empty(), "{deltas:?}");
        assert!(state.devices[DEVICE].paired);
    }

    #[test]
    fn a_failed_poll_of_a_device_never_heard_from_does_not_tell_it_as_idle() {
        let codec = AppleTvCodec::new();
        // No pairing in the settings, and the first poll found nothing at the address.
        let (_, deltas) = codec.step(
            &AppleTvState::default(),
            AppleTvInput::PollFailed { device: Some(DEVICE.to_owned()) },
        );
        let device_deltas: Vec<_> = deltas
            .iter()
            .filter(|delta| device_id_of(delta.key()).is_some())
            .collect();
        assert!(device_deltas.is_empty(), "{device_deltas:?}");
    }

    #[test]
    fn an_unchanged_observation_produces_no_delta() {
        let codec = AppleTvCodec::new();
        let info = AirPlayInfo {
            model: Some("AppleTV6,2".to_owned()),
            ..AirPlayInfo::default()
        };
        let (first, deltas) = codec.step(
            &AppleTvState::default(),
            input_from_info(DEVICE, info.clone()),
        );
        assert_eq!(deltas.len(), 1);

        let (second, deltas) = codec.step(&first, input_from_info(DEVICE, info));
        assert!(deltas.is_empty(), "a repeated observation is not a change");
        assert_eq!(second, first);
    }

    #[test]
    fn now_playing_updates_every_field_it_mentions() {
        let codec = AppleTvCodec::new();
        let (state, deltas) = codec.step(
            &paired_state(),
            AppleTvInput::NowPlaying {
                device: DEVICE.to_owned(),
                update: NowPlayingUpdate {
                    title: Some("Example Title".to_owned()),
                    artist: Some("Example Artist".to_owned()),
                    app: Some("Example App".to_owned()),
                    state: Some("playing".to_owned()),
                    volume: Some(0.25),
                    muted: Some(true),
                },
            },
        );

        assert_eq!(deltas.len(), 1);
        let device = &state.devices[DEVICE];
        assert_eq!(device.playback, PlaybackState::Playing);
        assert_eq!(device.title.as_deref(), Some("Example Title"));
        assert_eq!(device.artist.as_deref(), Some("Example Artist"));
        assert_eq!(device.app.as_deref(), Some("Example App"));
        assert_eq!(device.volume, Some(0.25));
        assert!(device.muted);

        let ThingDelta::Upsert { state: payload, .. } = &deltas[0] else {
            panic!("an upsert was expected");
        };
        assert_eq!(payload["title"], "Example Title");
        assert_eq!(payload["app"], "Example App");
        assert!(payload.get("source").is_none(), "an Apple TV has no input");
    }

    #[test]
    fn stopping_clears_now_playing_metadata() {
        for word in ["idle", "stopped", "off"] {
            let mut device = DeviceState {
                playback: PlaybackState::Playing,
                title: Some("Track".into()),
                artist: Some("Artist".into()),
                app: Some("Player".into()),
                ..Default::default()
            };
            apply_now_playing(
                &mut device,
                &NowPlayingUpdate {
                    state: Some(word.into()),
                    ..Default::default()
                },
            );
            assert!(device.title.is_none() && device.artist.is_none() && device.app.is_none());
            assert_ne!(device.playback, PlaybackState::Playing);
        }
    }

    #[test]
    fn a_now_playing_report_keeps_what_it_does_not_mention() {
        let codec = AppleTvCodec::new();
        let (first, _) = codec.step(
            &paired_state(),
            AppleTvInput::NowPlaying {
                device: DEVICE.to_owned(),
                update: NowPlayingUpdate {
                    title: Some("Example Title".to_owned()),
                    volume: Some(0.25),
                    ..NowPlayingUpdate::default()
                },
            },
        );
        let (second, _) = codec.step(
            &first,
            AppleTvInput::NowPlaying {
                device: DEVICE.to_owned(),
                update: NowPlayingUpdate {
                    state: Some("paused".to_owned()),
                    ..NowPlayingUpdate::default()
                },
            },
        );

        let device = &second.devices[DEVICE];
        assert_eq!(device.title.as_deref(), Some("Example Title"));
        assert_eq!(device.volume, Some(0.25));
        assert_eq!(device.playback, PlaybackState::Paused);
    }

    #[test]
    fn a_non_finite_or_out_of_range_volume_is_normalized() {
        let codec = AppleTvCodec::new();
        for (reported, expected) in [
            (f64::NAN, None),
            (f64::INFINITY, None),
            (-1.0, Some(0.0)),
            (7.0, Some(1.0)),
        ] {
            let (state, _) = codec.step(
                &paired_state(),
                AppleTvInput::AirPlayInfo {
                    device: DEVICE.to_owned(),
                    info: AirPlayInfo {
                        volume: Some(reported),
                        ..AirPlayInfo::default()
                    },
                },
            );
            assert_eq!(state.devices[DEVICE].volume, expected, "{reported}");
        }
    }

    #[test]
    fn power_pairing_and_scrub_fold_into_state() {
        let codec = AppleTvCodec::new();
        let (state, _) = codec.step(
            &AppleTvState::default(),
            AppleTvInput::Power {
                device: DEVICE.to_owned(),
                on: true,
            },
        );
        assert_eq!(state.devices[DEVICE].power, PowerState::Awake);

        let (state, _) = codec.step(
            &state,
            AppleTvInput::Pairing {
                device: DEVICE.to_owned(),
                paired: true,
            },
        );
        assert!(state.devices[DEVICE].paired);

        let (state, deltas) = codec.step(
            &state,
            input_from_scrub(
                DEVICE,
                ScrubPosition {
                    position: 12.5,
                    duration: Some(201.0),
                },
            ),
        );
        assert_eq!(state.devices[DEVICE].position, Some(12.5));
        assert_eq!(state.devices[DEVICE].duration, Some(201.0));
        assert_eq!(deltas.len(), 1, "the position change is a fact");

        let (state, _) = codec.step(
            &state,
            AppleTvInput::Power {
                device: DEVICE.to_owned(),
                on: false,
            },
        );
        assert_eq!(state.devices[DEVICE].power, PowerState::Asleep);
    }

    #[test]
    fn first_failure_and_recovery_have_no_unpolled_status() {
        let codec = AppleTvCodec::new();
        let mut state = AppleTvState::default();
        assert!(status_delta(&mut state).is_none());
        assert_eq!(state.last_poll_ok(), None);
        for count in 1..=2 {
            state = codec
                .step(&state, AppleTvInput::PollFailed { device: None })
                .0;
            assert_eq!(state.consecutive_failures(), count);
            assert_eq!(state.last_poll_ok(), Some(false));
        }
        state = codec.step(&state, AppleTvInput::PollSucceeded).0;
        assert_eq!(state.last_poll_ok(), Some(true));
        assert_eq!(state.polls(), 3);
        assert_eq!(state.consecutive_failures(), 0);
    }

    #[test]
    fn unchanged_polls_do_not_repeat_status_but_device_changes_do() {
        let codec = AppleTvCodec::new();
        let (state, startup) = codec.step(&AppleTvState::default(), AppleTvInput::PollSucceeded);
        assert_eq!(startup.len(), 1);
        let (state, repeated) = codec.step(&state, AppleTvInput::PollSucceeded);
        assert!(repeated.is_empty());
        assert_eq!(state.polls(), 2);

        let (state, _) = codec.step(&state, AppleTvInput::Pairing {
            device: DEVICE.to_owned(),
            paired: true,
        });
        let (state, changed) = codec.step(&state, AppleTvInput::PollSucceeded);
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].key().as_str(), "status");
        let (state, repeated) = codec.step(&state, AppleTvInput::PollSucceeded);
        assert!(repeated.is_empty());
        let (state, failed) = codec.step(&state, AppleTvInput::PollFailed { device: None });
        assert_eq!(failed.len(), 1);
        let (_, recovered) = codec.step(&state, AppleTvInput::PollSucceeded);
        assert_eq!(recovered.len(), 1);
    }

    #[test]
    fn poll_outcomes_publish_the_adapter_status() {
        let codec = AppleTvCodec::new();
        let (state, deltas) = codec.step(&AppleTvState::default(), AppleTvInput::PollSucceeded);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].key().as_str(), "status");
        let ThingDelta::Upsert {
            schemas,
            state: payload,
            ..
        } = &deltas[0]
        else {
            panic!("an upsert was expected");
        };
        assert_eq!(schemas[0].as_str(), STATUS_SCHEMA_TAG);
        assert_eq!(payload["devices"], 0);
        assert_eq!(payload["last_poll_ok"], true);
        assert_eq!(payload["degraded"], false);

        let (state, deltas) = codec.step(
            &state,
            AppleTvInput::PollFailed {
                device: Some(DEVICE.to_owned()),
            },
        );
        assert_eq!(state.consecutive_failures(), 1);
        assert!(!state.devices[DEVICE].reachable);
        let status = deltas
            .iter()
            .find(|delta| delta.key().as_str() == "status")
            .expect("a status fact");
        let ThingDelta::Upsert { state: payload, .. } = status else {
            panic!("an upsert was expected");
        };
        assert_eq!(payload["consecutive_failures"], 1);
        assert_eq!(payload["last_poll_ok"], false);
        assert_eq!(payload["degraded"], true);
        assert_eq!(payload["reachable_devices"], 0);

        let (state, _) = codec.step(&state, AppleTvInput::PollSucceeded);
        assert_eq!(state.consecutive_failures(), 0);
        assert_eq!(state.polls(), 3);
    }

    #[test]
    fn the_status_payload_carries_no_vendor_text() {
        let mut state = paired_state();
        state.devices.get_mut(DEVICE).expect("device").title = Some("x".to_owned());
        let payload = status_payload(&state);
        for (field, value) in payload.as_object().expect("an object") {
            assert!(
                value.is_number() || value.is_boolean() || value.is_null(),
                "{field} must be a count or a flag: {value}"
            );
        }
        assert_eq!(payload["devices"], 1);
        assert_eq!(payload["paired_devices"], 1);
        assert_eq!(payload["reachable_devices"], 1);
    }

    #[test]
    fn a_hostile_identifier_never_becomes_a_device() {
        let codec = AppleTvCodec::new();
        for bad in [
            "",
            "..",
            "../etc",
            "a/b",
            "a b",
            &"a".repeat(MAX_TEXT_CHARS + 1),
        ] {
            let (state, deltas) = codec.step(
                &AppleTvState::default(),
                input_from_info(bad, AirPlayInfo::default()),
            );
            assert!(state.devices.is_empty(), "{bad:?}");
            assert!(deltas.is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn the_device_budget_is_enforced_without_evicting() {
        let codec = AppleTvCodec::with_max_devices(2);
        let mut state = AppleTvState::default();
        for id in ["A", "B", "C"] {
            let (next, _) = codec.step(&state, input_from_info(id, AirPlayInfo::default()));
            state = next;
        }
        assert_eq!(state.devices.len(), 2);
        assert!(state.devices.contains_key("A"));
        assert!(state.devices.contains_key("B"));
        assert!(!state.devices.contains_key("C"));
        assert_eq!(codec.max_devices(), 2);
        assert_eq!(AppleTvCodec::default(), AppleTvCodec::new());
    }

    #[test]
    fn keys_round_trip_between_identifiers_and_thing_keys() {
        let device = device_key(DEVICE).expect("key");
        assert_eq!(device.as_str(), "devices/AABBCCDDEEFF");
        assert_eq!(device_id_of(&device), Some(DEVICE));
        assert_eq!(device_id_of(&key("status")), None);
        assert_eq!(device_id_of(&key("devices")), None);
        assert_eq!(device_id_of(&key("devices/a/b")), None);
        assert_eq!(status_key().expect("key").as_str(), "status");
        assert!(device_key("../etc").is_err());
        assert!(validate_device_id(DEVICE).is_ok());
    }

    #[test]
    fn the_schema_lists_are_the_declared_ones() {
        assert_eq!(
            device_schemas().expect("schemas")[0].as_str(),
            MEDIA_PLAYER_SCHEMA_TAG
        );
        assert_eq!(
            status_schemas().expect("schemas")[0].as_str(),
            STATUS_SCHEMA_TAG
        );
        let accepted = accepted_schemas().expect("schemas");
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[1].as_str(), REMOTE_SCHEMA_TAG);
    }

    #[test]
    fn a_media_command_becomes_one_airplay_request() {
        let state = paired_state();
        let device = device_key(DEVICE).expect("key");
        let plan = plan();

        for (command, target) in [
            (MediaCommand::Play, "/rate?value=1"),
            (MediaCommand::Pause, "/rate?value=0"),
            (MediaCommand::Stop, "/stop"),
        ] {
            let calls = plan_media_command(&state, &device, &command, &plan).expect("plan");
            assert_eq!(calls.len(), 1);
            let PlannedCall::AirPlay(request) = &calls[0] else {
                panic!("an AirPlay call was expected");
            };
            assert_eq!(request.target, target, "{command:?}");
        }
    }

    #[test]
    fn a_media_command_this_transport_cannot_perform_is_refused() {
        let state = paired_state();
        let device = device_key(DEVICE).expect("key");
        let plan = plan();

        for command in [
            MediaCommand::Next,
            MediaCommand::Previous,
            MediaCommand::SetVolume { volume: 0.5 },
            MediaCommand::Mute,
            MediaCommand::Unmute,
            MediaCommand::SelectSource {
                source: "hdmi-1".to_owned(),
            },
        ] {
            let err =
                plan_media_command(&state, &device, &command, &plan).expect_err("must be refused");
            assert!(
                matches!(err, AlgebraError::UnsupportedCommand { .. }),
                "{command:?}: {err:?}"
            );
        }
    }

    #[test]
    fn an_out_of_range_volume_never_reaches_a_plan() {
        let state = paired_state();
        let device = device_key(DEVICE).expect("key");
        let err = plan_media_command(
            &state,
            &device,
            &MediaCommand::SetVolume { volume: 7.0 },
            &plan(),
        )
        .expect_err("refused");
        assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));
    }

    #[test]
    fn an_unpaired_or_unknown_device_is_never_actuated() {
        let device = device_key(DEVICE).expect("key");
        let plan = plan();

        let mut unpaired = paired_state();
        unpaired.devices.get_mut(DEVICE).expect("device").paired = false;
        assert!(plan_media_command(&unpaired, &device, &MediaCommand::Play, &plan).is_err());
        assert!(plan_remote_command(&unpaired, &device, &RemoteCommand::Wake, &plan).is_err());

        let unknown = AppleTvState::default();
        assert!(matches!(
            plan_media_command(&unknown, &device, &MediaCommand::Play, &plan),
            Err(AlgebraError::UnknownThing { .. })
        ));
        assert!(matches!(
            plan_remote_command(&unknown, &device, &RemoteCommand::Wake, &plan),
            Err(AlgebraError::UnknownThing { .. })
        ));
        assert!(matches!(
            plan_media_command(&paired_state(), &key("status"), &MediaCommand::Play, &plan),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn a_remote_command_becomes_one_companion_frame() {
        let state = paired_state();
        let device = device_key(DEVICE).expect("key");
        let plan = plan();

        for (command, expected) in [
            (
                RemoteCommand::Press {
                    key: RemoteKey::Select,
                },
                CompanionMessage::RemoteKey {
                    key: RemoteKey::Select,
                },
            ),
            (
                RemoteCommand::LaunchApp {
                    bundle_id: "com.example.player".to_owned(),
                },
                CompanionMessage::LaunchApp {
                    bundle_id: "com.example.player".to_owned(),
                },
            ),
            (RemoteCommand::Wake, CompanionMessage::Power { on: true }),
            (RemoteCommand::Sleep, CompanionMessage::Power { on: false }),
        ] {
            let calls = plan_remote_command(&state, &device, &command, &plan).expect("plan");
            assert_eq!(calls.len(), 1);
            let PlannedCall::Companion(frame) = &calls[0] else {
                panic!("a companion call was expected");
            };
            assert_eq!(frame.message, expected, "{command:?}");
            assert_eq!(frame.transaction, 7);
            assert_eq!(frame.frame_type, plan.wire.frame_type_control);
        }
    }

    #[test]
    fn an_unusable_bundle_identifier_never_reaches_a_frame() {
        let state = paired_state();
        let device = device_key(DEVICE).expect("key");
        let command = RemoteCommand::LaunchApp {
            bundle_id: "../etc".to_owned(),
        };
        assert!(command.validate().is_err());
        assert!(plan_remote_command(&state, &device, &command, &plan()).is_err());
    }

    #[test]
    fn a_poll_plans_info_and_a_keepalive_only_when_paired() {
        let plan = plan();
        let unpaired = plan_poll(false, &plan).expect("plan");
        assert_eq!(unpaired.len(), 1);
        assert!(matches!(unpaired[0], PlannedCall::AirPlay(_)));

        let paired = plan_poll(true, &plan).expect("plan");
        assert_eq!(paired.len(), 2);
        assert!(matches!(paired[1], PlannedCall::Companion(_)));

        let broken = PlanContext::new(WireIds::default(), "bad session", 1);
        assert!(plan_poll(false, &broken).is_err());
    }

    #[test]
    fn remote_commands_deserialize_from_their_tagged_wire_form() {
        assert_eq!(
            command(r#"{"action":"press","key":"select"}"#).expect("press"),
            RemoteCommand::Press {
                key: RemoteKey::Select
            }
        );
        assert_eq!(
            command(r#"{"action":"launch_app","bundle_id":"com.example.app"}"#).expect("launch"),
            RemoteCommand::LaunchApp {
                bundle_id: "com.example.app".to_owned()
            }
        );
        assert_eq!(
            command(r#"{"action":"wake"}"#).expect("wake"),
            RemoteCommand::Wake
        );
        assert_eq!(
            command(r#"{"action":"sleep"}"#).expect("sleep"),
            RemoteCommand::Sleep
        );

        for bad in [
            r#"{"action":"teleport"}"#,
            r#"{"action":""}"#,
            r#"{"key":"up"}"#,
            r#"{"action":"press"}"#,
            r#"{"action":"press","key":null}"#,
            r#"{"action":"press","key":"teleport"}"#,
            r#"{"action":"press","key":7}"#,
            r#"{"action":"press","key":"up","bundle_id":"com.example.app"}"#,
            r#"{"action":"launch_app"}"#,
            r#"{"action":"launch_app","bundle_id":null}"#,
            r#"{"action":"launch_app","bundle_id":"com.example.app","key":"up"}"#,
            r#"{"action":"wake","key":"up"}"#,
            r#"{"action":"sleep","bundle_id":"com.example.app"}"#,
            r#"{"action":"wake","bogus":1}"#,
            r#"{"action":"press","key":"up","bogus":1}"#,
        ] {
            assert!(command(bad).is_err(), "{bad} must not deserialize");
        }
    }

    #[test]
    fn an_oversized_action_word_is_refused_without_being_echoed() {
        let huge = "x".repeat(MAX_ACTION_WORD_CHARS + 1);
        let err = serde_json::from_value::<RemoteCommand>(json!({ "action": huge }))
            .expect_err("an oversized action word must be refused");
        assert!(
            !err.to_string().contains(&"x".repeat(8)),
            "the rejected word must not be echoed: {err}"
        );
    }

    #[test]
    fn remote_commands_keep_their_documented_wire_form() {
        for (cmd, expected) in [
            (
                RemoteCommand::Press {
                    key: RemoteKey::Home,
                },
                json!({ "action": "press", "key": "home" }),
            ),
            (
                RemoteCommand::LaunchApp {
                    bundle_id: "com.example.app".to_owned(),
                },
                json!({ "action": "launch_app", "bundle_id": "com.example.app" }),
            ),
            (RemoteCommand::Wake, json!({ "action": "wake" })),
            (RemoteCommand::Sleep, json!({ "action": "sleep" })),
        ] {
            assert_eq!(
                serde_json::to_value(&cmd).expect("serializes"),
                expected,
                "{cmd:?}"
            );
        }
    }

    #[test]
    fn a_decoded_frame_folds_only_when_it_carries_state() {
        let device = DEVICE;
        let now_playing = CompanionMessage::NowPlaying {
            title: Some("Example".to_owned()),
            artist: None,
            app: None,
            state: Some("playing".to_owned()),
            volume: None,
            muted: None,
        };
        assert!(matches!(
            input_from_companion(device, &now_playing),
            Some(AppleTvInput::NowPlaying { .. })
        ));
        assert!(matches!(
            input_from_companion(device, &CompanionMessage::Power { on: true }),
            Some(AppleTvInput::Power { on: true, .. })
        ));
        assert!(matches!(
            input_from_companion(device, &CompanionMessage::PairingState { paired: true }),
            Some(AppleTvInput::Pairing { paired: true, .. })
        ));
        for silent in [
            CompanionMessage::Ping,
            CompanionMessage::Pong,
            CompanionMessage::RemoteKey { key: RemoteKey::Up },
            CompanionMessage::LaunchApp {
                bundle_id: "com.example.app".to_owned(),
            },
            CompanionMessage::Error {
                code: "refused".to_owned(),
                message: "no".to_owned(),
            },
        ] {
            assert_eq!(input_from_companion(device, &silent), None, "{silent:?}");
        }

        let frame = CompanionFrame::control(&WireIds::default(), 1, now_playing);
        assert!(input_from_frame(device, &frame).is_some());
    }

    #[test]
    fn power_state_words_are_stable() {
        assert_eq!(PowerState::default(), PowerState::Unknown);
        assert_eq!(PowerState::Unknown.as_str(), "unknown");
        assert_eq!(PowerState::Awake.as_str(), "awake");
        assert_eq!(PowerState::Asleep.as_str(), "asleep");
    }
}
