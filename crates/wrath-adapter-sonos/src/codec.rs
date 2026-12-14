//! The pure heart of the Sonos adapter: keys, state, reduction and command planning.
//!
//! Everything in this module is a function from values to values. It holds no credential, opens
//! no socket, reads no clock, spawns nothing and takes no lock, so a recorded `LastChange` event
//! or a recorded SOAP reply replays to exactly the same deltas as a live one.
//!
//! # Three shapes of work
//!
//! - **Reduction.** [`SonosCodec`] is a [`PureReducer`]: [`SonosInput`] in, next [`SonosState`]
//!   plus [`ThingDelta`]s out. A poll reply, a GENA notification and an announcement lifecycle
//!   event are all inputs, so push and pull are indistinguishable downstream.
//! - **Planning.** [`plan_media_command`], [`plan_control`] and [`plan_announcement`] turn a
//!   request into the ordered [`SoapCall`]s that perform it. They never perform anything.
//! - **Reading.** [`inputs_from_outcome`] and [`inputs_from_notify`] turn protocol values into
//!   inputs, so the shell never decides what a reply *means*.
//!
//! # Keys and identifiers
//!
//! A speaker identifier is one safe path segment (`RINCON_…`); anything else never becomes a
//! thing key, a URL component or a command target. Speakers live at `speakers/<id>`, zone groups
//! at `groups/<coordinator>` — a group's coordinator is a validated speaker identifier, so the
//! key needs no sanitizing — and this adapter's own status at `status`.
//!
//! # Announcements
//!
//! An announcement is a snapshot-play-restore sequence, and the whole sequence is planned here:
//! remember what was playing and how loud it was, unmute and set the chime volume, point the
//! transport at the announcement URI, play, then put everything back
//! ([`play_calls`], [`restore_calls`]). The shell only performs the calls and waits.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_sonos::codec::{self, SonosCodec, SonosInput, SonosState};
//! use wrath_adapter_sonos::soap::{PositionInfo, TransportInfo};
//! use wrath_adapter_sdk::pure::{PureReducer, ThingDelta};
//!
//! let codec = SonosCodec::new();
//! let mut state = SonosState::default();
//!
//! for input in [
//!     SonosInput::TransportInfo {
//!         speaker: "RINCON_A".to_owned(),
//!         info: TransportInfo { state: "PLAYING".to_owned(), status: "OK".to_owned(), speed: "1".to_owned() },
//!     },
//!     SonosInput::Volume { speaker: "RINCON_A".to_owned(), percent: 42 },
//!     SonosInput::Mute { speaker: "RINCON_A".to_owned(), muted: false },
//!     SonosInput::PositionInfo {
//!         speaker: "RINCON_A".to_owned(),
//!         info: PositionInfo { track_uri: "x-file-cifs://nas/music/track.flac".to_owned(), ..PositionInfo::default() },
//!     },
//! ] {
//!     let (next, _deltas) = codec.step(&state, input);
//!     state = next;
//! }
//!
//! let payload = codec::speaker_payload(&state.speakers["RINCON_A"]);
//! assert_eq!(payload["state"], "playing");
//! assert_eq!(payload["volume"], 0.42);
//! assert_eq!(payload["source"], "x-file-cifs");
//! # let _ = ThingDelta::Remove { key: codec::status_key() };
//! ```

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_media::schema::{sanitize_text, MediaCommand, PlaybackState};
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::{name_payload, MAX_NAME_LEN, NAME_SCHEMA};

use super::endpoint;
use super::gena::LastChange;
use super::schema::{
    ANNOUNCE_SCHEMA_TAG, CONTROL_SCHEMA_TAG, GROUP_SCHEMA_TAG, MEDIA_PLAYER_SCHEMA_TAG,
    STATUS_SCHEMA_TAG,
};
use super::soap::{self, PositionInfo, SoapCall, SoapOutcome, TransportInfo};
use super::topology::{self, ZoneGroup};
use super::xml;

/// Key prefix every speaker thing lives under.
pub const SPEAKER_KEY_PREFIX: &str = "speakers";
/// Key prefix every zone-group thing lives under.
pub const GROUP_KEY_PREFIX: &str = "groups";
/// Key of this adapter's own status thing.
pub const STATUS_KEY: &str = "status";

/// Longest speaker identifier accepted, in bytes.
pub const MAX_SPEAKER_ID_BYTES: usize = 64;
/// Most speakers this adapter will ever track.
pub const MAX_SPEAKERS: usize = 64;
/// Most zone groups this adapter will ever track.
pub const MAX_GROUPS_TRACKED: usize = 32;
/// Longest track or announcement URI kept in state, in bytes.
pub const MAX_URI_BYTES: usize = endpoint::MAX_URI_BYTES;
/// Longest DIDL-Lite metadata accepted, in bytes.
pub const MAX_METADATA_BYTES: usize = 4096;
/// Longest seek target accepted, in bytes.
pub const MAX_SEEK_TARGET_BYTES: usize = 16;
/// Longest command action word compared, in bytes.
pub const MAX_ACTION_WORD_BYTES: usize = 32;

/// Loudest volume a speaker accepts, as a percentage.
pub const MAX_VOLUME_PERCENT: u8 = 100;
/// Volume an announcement uses when the request names none.
pub const DEFAULT_ANNOUNCE_VOLUME: u8 = 45;
/// Duration an announcement holds the speaker when the request names none.
pub const DEFAULT_ANNOUNCE_MS: u64 = 8_000;
/// Shortest announcement duration accepted.
pub const MIN_ANNOUNCE_MS: u64 = 500;
/// Longest announcement duration accepted.
pub const MAX_ANNOUNCE_MS: u64 = 120_000;

/// URI schemes [`ControlCommand`] may point a speaker's transport at.
///
/// `x-rincon:` is how a speaker follows another speaker's transport, and the remaining `x-`
/// schemes are the local-library and service forms a household already uses. A public `http` or
/// `https` URI is accepted only when its host is local (or explicitly allowed by the host), which
/// keeps a request from turning a speaker into a fetcher for arbitrary internet content.
pub const PLAY_URI_SCHEMES: &[&str] = &[
    "http",
    "https",
    "x-rincon",
    "x-rincon-queue",
    "x-rincon-stream",
    "x-rincon-mp3radio",
    "x-file",
    "x-file-cifs",
    "x-sonosapi-stream",
    "x-sonosapi-radio",
    "x-sonosapi-hls",
];

/// The pure reducer. It carries no configuration: everything it needs arrives in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SonosCodec;

impl SonosCodec {
    /// Creates the codec.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// What kind of announcement this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnounceKind {
    /// Spoken text rendered to audio.
    #[default]
    Tts,
    /// A doorbell chime.
    Doorbell,
    /// A two-way intercom message.
    Intercom,
}

impl AnnounceKind {
    /// The wire word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tts => "tts",
            Self::Doorbell => "doorbell",
            Self::Intercom => "intercom",
        }
    }
}

/// One validated announcement: what to play, how loud, for how long, and whether to restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announcement {
    /// What kind of announcement this is.
    pub kind: AnnounceKind,
    /// The audio URI, already validated.
    pub uri: String,
    /// Volume to play it at, as a percentage.
    pub volume: u8,
    /// How long the speaker is held before the previous state is restored.
    pub duration_ms: u64,
    /// Whether the previous playback state is restored afterwards.
    pub restore: bool,
}

/// The `media.announce@1` request shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnounceCommand {
    /// Always `announce`.
    pub action: String,
    /// `http`/`https` URI of the audio to play.
    pub uri: String,
    /// What kind of announcement this is; `tts` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AnnounceKind>,
    /// Volume as a percentage; [`DEFAULT_ANNOUNCE_VOLUME`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<u8>,
    /// Hold duration in milliseconds; [`DEFAULT_ANNOUNCE_MS`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Whether to restore the previous playback; `true` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<bool>,
}

impl AnnounceCommand {
    /// Validates the request into an [`Announcement`].
    ///
    /// A volume above 100 or a duration outside the accepted range is **rejected**, not clamped:
    /// an ambiguous request must never actuate a speaker at a level or for a time nobody asked
    /// for.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] for any other action word, a URI that is not a local
    /// (or explicitly allowed) `http`/`https` URL, a volume above 100, or a duration outside
    /// [`MIN_ANNOUNCE_MS`]`..=`[`MAX_ANNOUNCE_MS`].
    pub fn validated(&self, allowed_hosts: &[String]) -> Result<Announcement, AlgebraError> {
        if self.action.len() > MAX_ACTION_WORD_BYTES || self.action != "announce" {
            return Err(unsupported(
                "media.announce@1 accepts only the announce action",
            ));
        }
        endpoint::validate_http_uri(&self.uri, allowed_hosts)?;

        let volume = self.volume.unwrap_or(DEFAULT_ANNOUNCE_VOLUME);
        if volume > MAX_VOLUME_PERCENT {
            return Err(unsupported("announcement volume must be at most 100"));
        }
        let duration_ms = self.duration_ms.unwrap_or(DEFAULT_ANNOUNCE_MS);
        if !(MIN_ANNOUNCE_MS..=MAX_ANNOUNCE_MS).contains(&duration_ms) {
            return Err(unsupported(format!(
                "announcement duration must be within {MIN_ANNOUNCE_MS}..={MAX_ANNOUNCE_MS} ms"
            )));
        }

        Ok(Announcement {
            kind: self.kind.unwrap_or_default(),
            uri: self.uri.clone(),
            volume,
            duration_ms,
            restore: self.restore.unwrap_or(true),
        })
    }
}

/// The `sonos.control@1` request shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlCommand {
    /// One of `seek`, `join_group`, `leave_group`, `play_uri`.
    pub action: String,
    /// `H:MM:SS` target; only `seek` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    /// Coordinator speaker identifier; only `join_group` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator: Option<String>,
    /// URI to play; only `play_uri` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// DIDL-Lite metadata; only `play_uri` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
}

/// A validated `sonos.control@1` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlAction {
    /// Seek the current track to a position.
    Seek {
        /// `H:MM:SS` target.
        position: String,
    },
    /// Follow another speaker's transport.
    JoinGroup {
        /// The coordinator to follow.
        coordinator: String,
    },
    /// Leave whatever group this speaker is in.
    LeaveGroup,
    /// Point the transport at a URI and play it.
    PlayUri {
        /// The URI to play.
        uri: String,
        /// DIDL-Lite metadata, possibly empty.
        metadata: String,
    },
}

impl ControlCommand {
    /// Validates the request into a [`ControlAction`].
    ///
    /// A parameter an action does not accept is refused, including the explicit `null` spelling,
    /// so `{"action":"leave_group","uri":"…"}` can never quietly do something else.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] for an unknown or over-long action word, a missing
    /// required parameter, a parameter the action does not accept, a malformed seek target, an
    /// unsafe coordinator identifier, or a URI that is neither an allowed scheme nor a local
    /// host.
    pub fn validated(&self, allowed_hosts: &[String]) -> Result<ControlAction, AlgebraError> {
        if self.action.len() > MAX_ACTION_WORD_BYTES {
            return Err(unsupported(
                "control action word is longer than any known action",
            ));
        }

        let reject = |name: &str| -> AlgebraError {
            unsupported(format!(
                "control action '{}' does not accept a {name} parameter",
                self.action
            ))
        };

        match self.action.as_str() {
            "seek" => {
                if self.coordinator.is_some() {
                    return Err(reject("coordinator"));
                }
                if self.uri.is_some() {
                    return Err(reject("uri"));
                }
                if self.metadata.is_some() {
                    return Err(reject("metadata"));
                }
                let position = self
                    .position
                    .as_deref()
                    .ok_or_else(|| unsupported("control action 'seek' requires a position"))?;
                validate_seek_target(position)?;
                Ok(ControlAction::Seek {
                    position: position.to_owned(),
                })
            }
            "join_group" => {
                if self.position.is_some() {
                    return Err(reject("position"));
                }
                if self.uri.is_some() {
                    return Err(reject("uri"));
                }
                if self.metadata.is_some() {
                    return Err(reject("metadata"));
                }
                let coordinator = self.coordinator.as_deref().ok_or_else(|| {
                    unsupported("control action 'join_group' requires a coordinator")
                })?;
                validate_speaker_id(coordinator)?;
                Ok(ControlAction::JoinGroup {
                    coordinator: coordinator.to_owned(),
                })
            }
            "leave_group" => {
                for (name, present) in [
                    ("position", self.position.is_some()),
                    ("coordinator", self.coordinator.is_some()),
                    ("uri", self.uri.is_some()),
                    ("metadata", self.metadata.is_some()),
                ] {
                    if present {
                        return Err(reject(name));
                    }
                }
                Ok(ControlAction::LeaveGroup)
            }
            "play_uri" => {
                if self.position.is_some() {
                    return Err(reject("position"));
                }
                if self.coordinator.is_some() {
                    return Err(reject("coordinator"));
                }
                let uri = self
                    .uri
                    .as_deref()
                    .ok_or_else(|| unsupported("control action 'play_uri' requires a uri"))?;
                validate_play_uri(uri, allowed_hosts)?;
                let metadata = self.metadata.clone().unwrap_or_default();
                if metadata.len() > MAX_METADATA_BYTES || metadata.chars().any(char::is_control) {
                    return Err(unsupported("play_uri metadata is oversized or unprintable"));
                }
                Ok(ControlAction::PlayUri {
                    uri: uri.to_owned(),
                    metadata,
                })
            }
            _ => Err(unsupported("unknown control action")),
        }
    }
}

/// What a speaker was doing before an announcement took it over.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlaybackSnapshot {
    /// Normalized playback state.
    pub playback: PlaybackState,
    /// The URI that was playing, when it is known.
    pub track_uri: Option<String>,
    /// The volume, when it is known.
    pub volume: Option<u8>,
    /// The mute flag, when it is known.
    pub muted: Option<bool>,
}

/// One announcement, planned but not performed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncementPlan {
    /// The speaker the plan targets.
    pub speaker: String,
    /// The validated announcement.
    pub announcement: Announcement,
    /// What to restore, when the state already knows it.
    pub snapshot: Option<PlaybackSnapshot>,
    /// The queries to run first when the state does not know it.
    pub snapshot_calls: Vec<SoapCall>,
    /// The calls that play the announcement.
    pub play_calls: Vec<SoapCall>,
}

/// Everything this adapter remembers about one speaker.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpeakerState {
    /// The speaker identifier.
    pub id: String,
    /// The room name, when the household or the topology reported one.
    pub room: Option<String>,
    /// Normalized playback state.
    pub playback: PlaybackState,
    /// Volume as a percentage, when known.
    pub volume: Option<u8>,
    /// Mute flag, when known.
    pub muted: Option<bool>,
    /// The URI the transport points at, when known.
    pub track_uri: Option<String>,
    /// Title from the track metadata, sanitized.
    pub title: Option<String>,
    /// Artist from the track metadata, sanitized.
    pub artist: Option<String>,
    /// The URI scheme the transport points at, when it is a Sonos `x-` scheme.
    pub source: Option<String>,
    /// The zone group this speaker is in, when it is in one.
    pub group_id: Option<String>,
    /// The coordinator of that group.
    pub coordinator: Option<String>,
    /// Whether this speaker coordinates that group.
    pub is_coordinator: bool,
    /// The announcement currently holding the speaker, when one is.
    pub announcement: Option<Announcement>,
    /// Whether a transport state has ever been observed for this speaker.
    pub observed: bool,
}

impl SpeakerState {
    /// Creates an empty speaker state.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ..Self::default()
        }
    }

    /// Points the transport at `uri`, dropping anything unsafe or over-long.
    fn set_track_uri(&mut self, uri: &str) {
        let trimmed = uri.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_URI_BYTES
            || trimmed
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return;
        }
        self.source = source_from_uri(trimmed);
        self.track_uri = Some(trimmed.to_owned());
    }

    /// Reads title and artist out of DIDL-Lite metadata.
    fn set_track_metadata(&mut self, raw: &str) {
        let (title, artist) = track_metadata_fields(raw);
        if title.is_some() {
            self.title = title;
        }
        if artist.is_some() {
            self.artist = artist;
        }
    }
}

/// Everything this adapter remembers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SonosState {
    /// Speakers by identifier.
    pub speakers: BTreeMap<String, SpeakerState>,
    /// Zone groups by coordinator identifier.
    pub groups: BTreeMap<String, ZoneGroup>,
    /// Last primary payload per thing key, with names cached separately under `<key>/name`.
    pub emitted: BTreeMap<String, Value>,
    /// GENA subscriptions the host reports as live.
    pub subscriptions: usize,
    /// Announcements started since the adapter began.
    pub announcements_started: u64,
    /// Announcements finished since the adapter began.
    pub announcements_finished: u64,
    /// Poll failures since the last success.
    pub consecutive_failures: u64,
    /// Whether the most recent poll succeeded, when one has happened.
    pub last_poll_ok: Option<bool>,
    /// How many inputs have been folded in.
    pub steps: u64,
}

/// One thing that happened, as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SonosInput {
    /// A `GetTransportInfo` reply.
    TransportInfo {
        /// Speaker identifier.
        speaker: String,
        /// Parsed reply.
        info: TransportInfo,
    },
    /// A `GetPositionInfo` reply.
    PositionInfo {
        /// Speaker identifier.
        speaker: String,
        /// Parsed reply.
        info: PositionInfo,
    },
    /// A `GetVolume` reply.
    Volume {
        /// Speaker identifier.
        speaker: String,
        /// Volume as a percentage.
        percent: u8,
    },
    /// A `GetMute` reply.
    Mute {
        /// Speaker identifier.
        speaker: String,
        /// Whether output is muted.
        muted: bool,
    },
    /// A zone-group document, from a poll or a notification.
    Topology {
        /// Every group in the household.
        groups: Vec<ZoneGroup>,
    },
    /// A GENA `LastChange` notification.
    Notify {
        /// Speaker identifier.
        speaker: String,
        /// Decoded notification.
        change: LastChange,
    },
    /// An announcement took a speaker over.
    AnnouncementStarted {
        /// Speaker identifier.
        speaker: String,
        /// The announcement.
        announcement: Announcement,
    },
    /// An announcement released a speaker.
    AnnouncementFinished {
        /// Speaker identifier.
        speaker: String,
        /// Whether the previous state was restored.
        restored: bool,
    },
    /// The host reports how many subscriptions are live.
    SubscriptionCount {
        /// Live subscription count.
        count: usize,
    },
    /// A poll round succeeded.
    PollSucceeded,
    /// A poll round failed.
    PollFailed {
        /// The speaker that failed, when the failure was specific.
        speaker: Option<String>,
    },
}

/// Validates a speaker identifier: one safe path segment.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the identifier is empty, over [`MAX_SPEAKER_ID_BYTES`], or
/// carries a byte outside ASCII alphanumerics, `_`, `-` and `.`.
pub fn validate_speaker_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() {
        return Err(invalid_key(id, "speaker id must not be empty"));
    }
    if id.len() > MAX_SPEAKER_ID_BYTES {
        return Err(invalid_key(id, "speaker id is over the length cap"));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(invalid_key(
            id,
            "speaker id may only contain ASCII alphanumerics, '_', '-' and '.'",
        ));
    }
    Ok(())
}

/// The thing key of one speaker.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the identifier is not one safe segment.
pub fn speaker_key(id: &str) -> Result<ThingKey, AlgebraError> {
    validate_speaker_id(id)?;
    ThingKey::new(format!("{SPEAKER_KEY_PREFIX}/{id}"))
}

/// The thing key of the zone group coordinated by `coordinator`.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the coordinator is not one safe segment.
pub fn group_key(coordinator: &str) -> Result<ThingKey, AlgebraError> {
    validate_speaker_id(coordinator)?;
    ThingKey::new(format!("{GROUP_KEY_PREFIX}/{coordinator}"))
}

/// The thing key of this adapter's own status thing.
#[must_use]
pub fn status_key() -> ThingKey {
    ThingKey::new(STATUS_KEY).expect("static status key is valid")
}

/// The speaker identifier a key names, when it names one.
#[must_use]
pub fn speaker_id_of(key: &ThingKey) -> Option<&str> {
    let segments = key.segments();
    match segments.as_slice() {
        [prefix, id] if *prefix == SPEAKER_KEY_PREFIX => Some(id),
        _ => None,
    }
}

/// Every speaker identifier in the state, in key order.
#[must_use]
pub fn speaker_ids(state: &SonosState) -> Vec<String> {
    state.speakers.keys().cloned().collect()
}

/// Maps a Sonos `CurrentTransportState` word onto the normalized vocabulary.
///
/// An unrecognised or over-long word becomes [`PlaybackState::Idle`] rather than being guessed
/// at.
#[must_use]
pub fn playback_from_transport_word(word: &str) -> PlaybackState {
    if word.len() > MAX_ACTION_WORD_BYTES * 2 {
        return PlaybackState::Idle;
    }
    match word.trim().to_ascii_uppercase().as_str() {
        "PLAYING" | "TRANSITIONING" | "BUFFERING" => PlaybackState::Playing,
        "PAUSED_PLAYBACK" | "PAUSED_RECORDING" => PlaybackState::Paused,
        _ => PlaybackState::Idle,
    }
}

/// Converts a speaker volume percentage into the normalized `0.0..=1.0` fraction.
#[must_use]
pub fn volume_to_fraction(percent: u8) -> f64 {
    f64::from(percent.min(MAX_VOLUME_PERCENT)) / 100.0
}

/// Converts a normalized volume fraction into a speaker percentage.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the fraction is not a finite number inside
/// `0.0..=1.0`. It is rejected rather than clamped.
pub fn fraction_to_volume(fraction: f64) -> Result<u8, AlgebraError> {
    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return Err(unsupported(
            "volume must be a finite number within 0.0..=1.0",
        ));
    }
    Ok((fraction * 100.0).round().clamp(0.0, 100.0) as u8)
}

/// Reads title and artist out of DIDL-Lite track metadata.
///
/// Anything that is not parseable XML yields `(None, None)` rather than an error: a speaker that
/// reports metadata this adapter cannot read is not a reason to drop the rest of its state.
#[must_use]
pub fn track_metadata_fields(raw: &str) -> (Option<String>, Option<String>) {
    if raw.trim().is_empty() {
        return (None, None);
    }
    let Ok(document) = xml::parse(raw.as_bytes()) else {
        return (None, None);
    };
    let title = sanitize_text(
        document
            .descendant("title")
            .map(|element| element.text.as_str()),
    );
    let artist = sanitize_text(
        document
            .descendant("artist")
            .map(|element| element.text.as_str()),
    );
    (title, artist)
}

/// The `x-` scheme of a URI, when it has one.
#[must_use]
pub fn source_from_uri(uri: &str) -> Option<String> {
    let (scheme, _) = uri.split_once(':')?;
    if !scheme.starts_with("x-") {
        return None;
    }
    sanitize_text(Some(scheme))
}

/// Validates a seek target as `H:MM:SS` or `HH:MM:SS`.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for any other shape.
pub fn validate_seek_target(raw: &str) -> Result<(), AlgebraError> {
    if raw.is_empty() || raw.len() > MAX_SEEK_TARGET_BYTES {
        return Err(unsupported("seek position is empty or over the length cap"));
    }
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 {
        return Err(unsupported("seek position must be H:MM:SS"));
    }
    let hours = |part: &str| -> Result<u32, AlgebraError> {
        if part.is_empty() || part.len() > 2 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(unsupported("seek position must be H:MM:SS"));
        }
        part.parse::<u32>()
            .map_err(|_| unsupported("seek position must be H:MM:SS"))
    };
    let two_digits = |part: &str| -> Result<u32, AlgebraError> {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(unsupported("seek position must be H:MM:SS"));
        }
        part.parse::<u32>()
            .map_err(|_| unsupported("seek position must be H:MM:SS"))
    };
    hours(parts[0])?;
    let minutes = two_digits(parts[1])?;
    let seconds = two_digits(parts[2])?;
    if minutes > 59 || seconds > 59 {
        return Err(unsupported(
            "seek position minutes and seconds must be below 60",
        ));
    }
    Ok(())
}

/// Validates a URI a request wants a speaker to play.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the URI is over the length cap, carries whitespace
/// or a control character, uses a scheme outside [`PLAY_URI_SCHEMES`], or is an `http`/`https`
/// URI whose host is neither local nor explicitly allowed.
pub fn validate_play_uri(uri: &str, allowed_hosts: &[String]) -> Result<(), AlgebraError> {
    if uri.is_empty() || uri.len() > MAX_URI_BYTES {
        return Err(unsupported("uri is empty or over the length cap"));
    }
    if uri.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(unsupported(
            "uri must not contain whitespace or control characters",
        ));
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err(unsupported("uri must name a scheme"));
    };
    if !PLAY_URI_SCHEMES.contains(&scheme) {
        return Err(unsupported("uri scheme is not one this adapter plays"));
    }
    if rest.is_empty() {
        return Err(unsupported("uri must name something after its scheme"));
    }
    if scheme == "http" || scheme == "https" {
        endpoint::validate_http_uri(uri, allowed_hosts)?;
    }
    Ok(())
}

/// The queries that snapshot what a speaker is doing.
#[must_use]
pub fn snapshot_calls() -> Vec<SoapCall> {
    vec![
        SoapCall::get_transport_info(),
        SoapCall::get_position_info(),
        SoapCall::get_volume(),
        SoapCall::get_mute(),
    ]
}

/// The snapshot the state already holds for one speaker.
#[must_use]
pub fn snapshot_of(speaker: &SpeakerState) -> PlaybackSnapshot {
    PlaybackSnapshot {
        playback: speaker.playback,
        track_uri: speaker.track_uri.clone(),
        volume: speaker.volume,
        muted: speaker.muted,
    }
}

/// Builds a snapshot out of the replies to [`snapshot_calls`].
#[must_use]
pub fn snapshot_from_replies(
    transport: &TransportInfo,
    position: &PositionInfo,
    volume: Option<u8>,
    muted: Option<bool>,
) -> PlaybackSnapshot {
    let track_uri = {
        let trimmed = position.track_uri.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_URI_BYTES {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };
    PlaybackSnapshot {
        playback: playback_from_transport_word(&transport.state),
        track_uri,
        volume,
        muted,
    }
}

/// The calls that play an announcement: chime volume, unmuted, at the announcement URI.
#[must_use]
pub fn play_calls(announcement: &Announcement) -> Vec<SoapCall> {
    vec![
        SoapCall::set_volume(announcement.volume),
        SoapCall::set_mute(false),
        SoapCall::set_av_transport_uri(&announcement.uri, ""),
        SoapCall::play(),
    ]
}

/// The calls that put a speaker back the way a snapshot found it.
///
/// The order matters: the transport is pointed back at the previous URI first, then the volume
/// and mute are restored, and only then is the previous transport state re-applied. A speaker
/// that was idle is stopped rather than left playing the announcement.
#[must_use]
pub fn restore_calls(snapshot: &PlaybackSnapshot) -> Vec<SoapCall> {
    let mut calls: Vec<SoapCall> = Vec::with_capacity(4);
    if let Some(uri) = snapshot.track_uri.as_deref() {
        calls.push(SoapCall::set_av_transport_uri(uri, ""));
    }
    if let Some(volume) = snapshot.volume {
        calls.push(SoapCall::set_volume(volume));
    }
    if let Some(muted) = snapshot.muted {
        calls.push(SoapCall::set_mute(muted));
    }
    calls.push(match snapshot.playback {
        PlaybackState::Playing => SoapCall::play(),
        PlaybackState::Paused => SoapCall::pause(),
        PlaybackState::Idle | PlaybackState::Off => SoapCall::stop(),
    });
    calls
}

/// Plans the calls that perform a `media_player@1` command.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the key is not a speaker this adapter knows,
/// [`AlgebraError::UnsupportedCommand`] for `select_source` (a Sonos source is a URI, expressed
/// with `sonos.control@1` `play_uri`), for a volume outside `0.0..=1.0`, or while an
/// announcement holds the speaker.
pub fn plan_media_command(
    state: &SonosState,
    key: &ThingKey,
    command: &MediaCommand,
) -> Result<Vec<SoapCall>, AlgebraError> {
    let speaker = known_speaker(state, key)?;
    if speaker.announcement.is_some() {
        return Err(unsupported(
            "an announcement holds this speaker; wait for it to finish",
        ));
    }
    let command = command.normalized()?;

    Ok(match command {
        MediaCommand::Play => vec![SoapCall::play()],
        MediaCommand::Pause => vec![SoapCall::pause()],
        MediaCommand::Stop => vec![SoapCall::stop()],
        MediaCommand::Next => vec![SoapCall::next()],
        MediaCommand::Previous => vec![SoapCall::previous()],
        MediaCommand::SetVolume { volume } => {
            vec![SoapCall::set_volume(fraction_to_volume(volume)?)]
        }
        MediaCommand::Mute => vec![SoapCall::set_mute(true)],
        MediaCommand::Unmute => vec![SoapCall::set_mute(false)],
        MediaCommand::SelectSource { .. } => return Err(unsupported(
            "media_player@1 select_source has no Sonos equivalent; use sonos.control@1 play_uri",
        )),
    })
}

/// Plans the calls that perform a `sonos.control@1` command.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the key is not a speaker this adapter knows, and
/// [`AlgebraError::UnsupportedCommand`] for anything [`ControlCommand::validated`] refuses or
/// while an announcement holds the speaker.
pub fn plan_control(
    state: &SonosState,
    key: &ThingKey,
    command: &ControlCommand,
    allowed_hosts: &[String],
) -> Result<Vec<SoapCall>, AlgebraError> {
    let speaker = known_speaker(state, key)?;
    if speaker.announcement.is_some() {
        return Err(unsupported(
            "an announcement holds this speaker; wait for it to finish",
        ));
    }

    Ok(match command.validated(allowed_hosts)? {
        ControlAction::Seek { position } => vec![SoapCall::seek("REL_TIME", &position)],
        ControlAction::JoinGroup { coordinator } => vec![SoapCall::set_av_transport_uri(
            &format!("x-rincon:{coordinator}"),
            "",
        )],
        ControlAction::LeaveGroup => vec![SoapCall::become_coordinator_of_standalone_group()],
        ControlAction::PlayUri { uri, metadata } => vec![
            SoapCall::set_av_transport_uri(&uri, &metadata),
            SoapCall::play(),
        ],
    })
}

/// Plans an announcement: what to snapshot, what to play, and what to restore.
///
/// # Errors
///
/// [`AlgebraError::UnknownThing`] when the key is not a speaker this adapter knows, and
/// [`AlgebraError::UnsupportedCommand`] for anything [`AnnounceCommand::validated`] refuses or
/// when an announcement already holds the speaker.
pub fn plan_announcement(
    state: &SonosState,
    key: &ThingKey,
    command: &AnnounceCommand,
    allowed_hosts: &[String],
) -> Result<AnnouncementPlan, AlgebraError> {
    let speaker = known_speaker(state, key)?;
    if speaker.announcement.is_some() {
        return Err(unsupported(
            "an announcement is already in flight on this speaker",
        ));
    }
    let announcement = command.validated(allowed_hosts)?;

    let (snapshot, snapshot_calls) = if speaker.observed {
        (Some(snapshot_of(speaker)), Vec::new())
    } else {
        (None, snapshot_calls())
    };

    Ok(AnnouncementPlan {
        speaker: speaker.id.clone(),
        play_calls: play_calls(&announcement),
        announcement,
        snapshot,
        snapshot_calls,
    })
}

/// Turns a parsed SOAP reply into the inputs it implies.
///
/// An action this adapter learns nothing from (every actuator) yields no inputs, so a command
/// reply never invents state: the speaker's own notification reports what actually happened.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for an unsafe speaker identifier, and whatever the matching
/// [`soap`] reader reports — including a fault, which becomes
/// [`AlgebraError::UnsupportedCommand`].
pub fn inputs_from_outcome(
    speaker: &str,
    action: &str,
    outcome: &SoapOutcome,
) -> Result<Vec<SonosInput>, AlgebraError> {
    validate_speaker_id(speaker)?;
    let speaker = speaker.to_owned();

    Ok(match action {
        "GetTransportInfo" => vec![SonosInput::TransportInfo {
            speaker,
            info: soap::transport_info(outcome)?,
        }],
        "GetPositionInfo" => vec![SonosInput::PositionInfo {
            speaker,
            info: soap::position_info(outcome)?,
        }],
        "GetVolume" => vec![SonosInput::Volume {
            speaker,
            percent: soap::volume_percent(outcome)?,
        }],
        "GetMute" => vec![SonosInput::Mute {
            speaker,
            muted: soap::mute_flag(outcome)?,
        }],
        "GetZoneGroupState" => vec![SonosInput::Topology {
            groups: topology::parse_zone_group_state(&soap::zone_group_state(outcome)?)?,
        }],
        _ => Vec::new(),
    })
}

/// Turns a decoded notification into the input it implies.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for an unsafe speaker identifier.
pub fn inputs_from_notify(speaker: &str, change: &LastChange) -> Result<SonosInput, AlgebraError> {
    validate_speaker_id(speaker)?;
    Ok(SonosInput::Notify {
        speaker: speaker.to_owned(),
        change: change.clone(),
    })
}

/// The input that reports an announcement taking a speaker over.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for an unsafe speaker identifier.
pub fn announcement_started_input(
    speaker: &str,
    announcement: &Announcement,
) -> Result<SonosInput, AlgebraError> {
    validate_speaker_id(speaker)?;
    Ok(SonosInput::AnnouncementStarted {
        speaker: speaker.to_owned(),
        announcement: announcement.clone(),
    })
}

/// The input that reports an announcement releasing a speaker.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for an unsafe speaker identifier.
pub fn announcement_finished_input(
    speaker: &str,
    restored: bool,
) -> Result<SonosInput, AlgebraError> {
    validate_speaker_id(speaker)?;
    Ok(SonosInput::AnnouncementFinished {
        speaker: speaker.to_owned(),
        restored,
    })
}

/// The `media_player@1` payload of one speaker.
///
/// Only the fields the schema documents are written, and a field the speaker never reported is
/// omitted rather than guessed at.
#[must_use]
pub fn speaker_payload(speaker: &SpeakerState) -> Value {
    let mut payload = json!({
        "state": speaker.playback.as_str(),
        "muted": speaker.muted.unwrap_or(false),
    });
    if let Some(volume) = speaker.volume {
        payload["volume"] = json!(volume_to_fraction(volume));
    }
    if let Some(title) = speaker.title.as_deref() {
        payload["title"] = json!(title);
    }
    if let Some(artist) = speaker.artist.as_deref() {
        payload["artist"] = json!(artist);
    }
    if let Some(source) = speaker.source.as_deref() {
        payload["source"] = json!(source);
    }
    payload
}

/// The `speaker.group@1` payload of one zone group.
#[must_use]
pub fn group_payload(group: &ZoneGroup) -> Value {
    json!({
        "group_id": sanitize_text(Some(group.id.as_str())).unwrap_or_default(),
        "coordinator": group.coordinator,
        "members": group.members.iter().map(|member| member.uuid.clone()).collect::<Vec<_>>(),
        "member_count": group.members.len(),
        "multi_room": group.is_multi_room(),
    })
}

/// The `media.announce@1` payload of one announcement lifecycle event.
#[must_use]
pub fn announce_payload(announcement: &Announcement, phase: &str, restored: Option<bool>) -> Value {
    let mut payload = json!({
        "phase": phase,
        "kind": announcement.kind.as_str(),
        "volume": announcement.volume,
        "duration_ms": announcement.duration_ms,
    });
    if let Some(restored) = restored {
        payload["restored"] = json!(restored);
    }
    payload
}

/// The `sonos.status@1` payload: counts and booleans this adapter computed for itself.
#[must_use]
pub fn status_payload(state: &SonosState) -> Value {
    json!({
        "speakers": state.speakers.len(),
        "groups": state.groups.len(),
        "subscriptions": state.subscriptions,
        "announcements_in_flight": state
            .speakers
            .values()
            .filter(|speaker| speaker.announcement.is_some())
            .count(),
        "announcements_started": state.announcements_started,
        "announcements_finished": state.announcements_finished,
        "consecutive_failures": state.consecutive_failures,
        "last_poll_ok": state.last_poll_ok,
        "degraded": state.consecutive_failures > 0,
    })
}

/// The schemas a speaker thing advertises.
#[must_use]
pub fn speaker_schemas() -> Vec<SchemaTag> {
    vec![
        tag(MEDIA_PLAYER_SCHEMA_TAG),
        tag(ANNOUNCE_SCHEMA_TAG),
        tag(CONTROL_SCHEMA_TAG),
        tag(NAME_SCHEMA),
    ]
}

/// The schemas a zone-group thing advertises.
#[must_use]
pub fn group_schemas() -> Vec<SchemaTag> {
    vec![tag(GROUP_SCHEMA_TAG), tag(NAME_SCHEMA)]
}

/// The schemas this adapter's status thing advertises.
#[must_use]
pub fn status_schemas() -> Vec<SchemaTag> {
    vec![tag(STATUS_SCHEMA_TAG)]
}

impl PureReducer for SonosCodec {
    type State = SonosState;
    type Input = SonosInput;
    type Output = ThingDelta;

    fn step(&self, state: &SonosState, input: SonosInput) -> (SonosState, Vec<ThingDelta>) {
        let mut next = state.clone();
        next.steps = next.steps.saturating_add(1);

        let mut touched: BTreeSet<String> = BTreeSet::new();
        let mut group_upserts: BTreeSet<String> = BTreeSet::new();
        let mut group_removals: BTreeSet<String> = BTreeSet::new();
        let mut emits: Vec<ThingDelta> = Vec::new();

        match input {
            SonosInput::TransportInfo { speaker, info } => {
                if let Some(entry) = ensure_speaker(&mut next, &speaker) {
                    entry.playback = playback_from_transport_word(&info.state);
                    entry.observed = true;
                }
                touched.insert(speaker);
            }
            SonosInput::PositionInfo { speaker, info } => {
                if let Some(entry) = ensure_speaker(&mut next, &speaker) {
                    entry.set_track_uri(&info.track_uri);
                    entry.set_track_metadata(&info.track_meta_data);
                    entry.observed = true;
                }
                touched.insert(speaker);
            }
            SonosInput::Volume { speaker, percent } => {
                if let Some(entry) = ensure_speaker(&mut next, &speaker) {
                    entry.volume = Some(percent.min(MAX_VOLUME_PERCENT));
                }
                touched.insert(speaker);
            }
            SonosInput::Mute { speaker, muted } => {
                if let Some(entry) = ensure_speaker(&mut next, &speaker) {
                    entry.muted = Some(muted);
                }
                touched.insert(speaker);
            }
            SonosInput::Topology { groups } => {
                apply_topology(
                    &mut next,
                    groups,
                    &mut touched,
                    &mut group_upserts,
                    &mut group_removals,
                );
            }
            SonosInput::Notify { speaker, change } => {
                if let Some(entry) = ensure_speaker(&mut next, &speaker) {
                    apply_last_change(entry, &change);
                }
                touched.insert(speaker);

                if let Some(raw) = change.zone_group_state.as_deref() {
                    if let Ok(groups) = topology::parse_zone_group_state(raw) {
                        apply_topology(
                            &mut next,
                            groups,
                            &mut touched,
                            &mut group_upserts,
                            &mut group_removals,
                        );
                    }
                }
            }
            SonosInput::AnnouncementStarted {
                speaker,
                announcement,
            } => {
                let mut started = false;
                if let Some(entry) = ensure_speaker(&mut next, &speaker) {
                    if entry.announcement.is_none() {
                        entry.announcement = Some(announcement.clone());
                        started = true;
                    }
                }
                if started {
                    next.announcements_started = next.announcements_started.saturating_add(1);
                    if let Ok(key) = speaker_key(&speaker) {
                        emits.push(ThingDelta::Emit {
                            key,
                            schema: tag(ANNOUNCE_SCHEMA_TAG),
                            payload: announce_payload(&announcement, "started", None),
                        });
                    }
                }
                touched.insert(speaker);
            }
            SonosInput::AnnouncementFinished { speaker, restored } => {
                let mut finished: Option<Announcement> = None;
                if let Some(entry) = ensure_speaker(&mut next, &speaker) {
                    finished = entry.announcement.take();
                }
                if let Some(announcement) = finished {
                    next.announcements_finished = next.announcements_finished.saturating_add(1);
                    if let Ok(key) = speaker_key(&speaker) {
                        emits.push(ThingDelta::Emit {
                            key,
                            schema: tag(ANNOUNCE_SCHEMA_TAG),
                            payload: announce_payload(
                                &announcement,
                                if restored { "finished" } else { "failed" },
                                Some(restored),
                            ),
                        });
                    }
                }
                touched.insert(speaker);
            }
            SonosInput::SubscriptionCount { count } => {
                next.subscriptions = count;
            }
            SonosInput::PollSucceeded => {
                next.consecutive_failures = 0;
                next.last_poll_ok = Some(true);
            }
            SonosInput::PollFailed { speaker } => {
                next.consecutive_failures = next.consecutive_failures.saturating_add(1);
                next.last_poll_ok = Some(false);
                if let Some(speaker) = speaker {
                    touched.insert(speaker);
                }
            }
        }

        let mut deltas: Vec<ThingDelta> = Vec::new();
        let emitted = &mut next.emitted;

        for id in &touched {
            let Ok(key) = speaker_key(id) else {
                continue;
            };
            let Some(speaker) = next.speakers.get(id) else {
                continue;
            };
            let payload = speaker_payload(speaker);
            push_upsert(emitted, &mut deltas, &key, speaker_schemas(), payload);
            if let Some(room) = speaker.room.as_deref() {
                push_name(emitted, &mut deltas, key, room, "");
            }
        }

        deltas.extend(emits);

        for coordinator in &group_upserts {
            let Ok(key) = group_key(coordinator) else {
                continue;
            };
            let Some(group) = next.groups.get(coordinator) else {
                continue;
            };
            push_upsert(
                emitted,
                &mut deltas,
                &key,
                group_schemas(),
                group_payload(group),
            );
            let mut rooms = Vec::new();
            for member in &group.members {
                let Some(room) = member
                    .zone_name
                    .as_deref()
                    .or_else(|| next.speakers.get(&member.uuid)?.room.as_deref())
                else {
                    continue;
                };
                let room = room.trim();
                if !room.is_empty() && !rooms.contains(&room) {
                    rooms.push(room);
                }
            }
            push_name(emitted, &mut deltas, key, &rooms.join(", "), " (group)");
        }

        for coordinator in &group_removals {
            let Ok(key) = group_key(coordinator) else {
                continue;
            };
            emitted.remove(key.as_str());
            emitted.remove(&format!("{}/name", key.as_str()));
            deltas.push(ThingDelta::Remove { key });
        }

        let status = status_payload(&next);
        push_upsert(
            &mut next.emitted,
            &mut deltas,
            &status_key(),
            status_schemas(),
            status,
        );

        (next, deltas)
    }
}

/// Folds one notification's variables into a speaker.
fn apply_last_change(speaker: &mut SpeakerState, change: &LastChange) {
    for variable in &change.variables {
        match variable.name.as_str() {
            "TransportState" | "CurrentTransportState" => {
                speaker.playback = playback_from_transport_word(&variable.value);
                speaker.observed = true;
            }
            "CurrentTrackURI" | "AVTransportURI" => {
                speaker.set_track_uri(&variable.value);
                speaker.observed = true;
            }
            "CurrentTrackMetaData" | "AVTransportURIMetaData" => {
                speaker.set_track_metadata(&variable.value);
            }
            "Volume"
                if variable
                    .channel
                    .as_deref()
                    .is_none_or(|channel| channel.eq_ignore_ascii_case("Master")) =>
            {
                if let Ok(percent) = soap::parse_volume_word(&variable.value) {
                    speaker.volume = Some(percent);
                }
            }
            "Mute"
                if variable
                    .channel
                    .as_deref()
                    .is_none_or(|channel| channel.eq_ignore_ascii_case("Master")) =>
            {
                if let Ok(muted) = soap::parse_bool_word(&variable.value) {
                    speaker.muted = Some(muted);
                }
            }
            _ => {}
        }
    }
}

/// Replaces the tracked topology and the group facts of every speaker it mentions.
fn apply_topology(
    next: &mut SonosState,
    groups: Vec<ZoneGroup>,
    touched: &mut BTreeSet<String>,
    upserts: &mut BTreeSet<String>,
    removals: &mut BTreeSet<String>,
) {
    let mut kept: BTreeMap<String, ZoneGroup> = BTreeMap::new();
    for group in groups.into_iter().take(MAX_GROUPS_TRACKED) {
        kept.insert(group.coordinator.clone(), group);
    }

    for coordinator in next.groups.keys() {
        if !kept.contains_key(coordinator) {
            removals.insert(coordinator.clone());
        }
    }

    let mut members: BTreeSet<String> = BTreeSet::new();
    for group in kept.values() {
        upserts.insert(group.coordinator.clone());
        for member in &group.members {
            members.insert(member.uuid.clone());
            if let Some(entry) = ensure_speaker(next, &member.uuid) {
                entry.group_id = Some(group.id.clone());
                entry.coordinator = Some(group.coordinator.clone());
                entry.is_coordinator = member.is_coordinator;
                if member.zone_name.is_some() {
                    entry.room = member.zone_name.clone();
                }
            }
            touched.insert(member.uuid.clone());
        }
    }

    let known: Vec<String> = next.speakers.keys().cloned().collect();
    for id in known {
        if members.contains(&id) {
            continue;
        }
        if let Some(entry) = next.speakers.get_mut(&id) {
            if entry.group_id.is_some() || entry.coordinator.is_some() || entry.is_coordinator {
                entry.group_id = None;
                entry.coordinator = None;
                entry.is_coordinator = false;
                touched.insert(id);
            }
        }
    }

    next.groups = kept;
}

/// Returns the speaker's state, creating it when the budget allows.
fn ensure_speaker<'a>(state: &'a mut SonosState, id: &str) -> Option<&'a mut SpeakerState> {
    if !state.speakers.contains_key(id) {
        if validate_speaker_id(id).is_err() || state.speakers.len() >= MAX_SPEAKERS {
            return None;
        }
        state
            .speakers
            .insert(id.to_owned(), SpeakerState::new(id.to_owned()));
    }
    state.speakers.get_mut(id)
}

/// A rename can leave the primary fact unchanged. Keep the suffix even for long room names.
fn push_name(
    emitted: &mut BTreeMap<String, Value>,
    deltas: &mut Vec<ThingDelta>,
    key: ThingKey,
    rooms: &str,
    suffix: &str,
) {
    let rooms = rooms.trim();
    if rooms.is_empty() {
        return;
    }
    let end = rooms.floor_char_boundary(MAX_NAME_LEN - suffix.len());
    let payload = name_payload(&format!("{}{suffix}", rooms[..end].trim_end()));
    let cache_key = format!("{}/name", key.as_str());
    if emitted.get(&cache_key) == Some(&payload) {
        return;
    }
    emitted.insert(cache_key, payload.clone());
    deltas.push(ThingDelta::Emit {
        key,
        schema: tag(NAME_SCHEMA),
        payload,
    });
}

/// Pushes an upsert only when the payload differs from what was last published.
fn push_upsert(
    emitted: &mut BTreeMap<String, Value>,
    deltas: &mut Vec<ThingDelta>,
    key: &ThingKey,
    schemas: Vec<SchemaTag>,
    payload: Value,
) {
    if emitted.get(key.as_str()) == Some(&payload) {
        return;
    }
    emitted.insert(key.as_str().to_owned(), payload.clone());
    deltas.push(ThingDelta::Upsert {
        key: key.clone(),
        schemas,
        state: payload,
    });
}

/// Looks a speaker up by thing key.
fn known_speaker<'a>(
    state: &'a SonosState,
    key: &ThingKey,
) -> Result<&'a SpeakerState, AlgebraError> {
    let id = speaker_id_of(key).ok_or_else(|| unknown(key))?;
    state.speakers.get(id).ok_or_else(|| unknown(key))
}

/// A validated schema tag from a static constant.
fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("static schema tag is valid")
}

fn unknown(key: &ThingKey) -> AlgebraError {
    AlgebraError::UnknownThing { key: key.clone() }
}

fn invalid_key(key: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gena::ChangedVariable;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key is valid")
    }

    fn playing_state() -> SonosState {
        let codec = SonosCodec::new();
        let mut state = SonosState::default();
        for input in [
            SonosInput::TransportInfo {
                speaker: "RINCON_A".to_owned(),
                info: TransportInfo {
                    state: "PLAYING".to_owned(),
                    status: "OK".to_owned(),
                    speed: "1".to_owned(),
                },
            },
            SonosInput::PositionInfo {
                speaker: "RINCON_A".to_owned(),
                info: PositionInfo {
                    track_uri: "x-file-cifs://nas/music/track.flac".to_owned(),
                    track_meta_data:
                        "<DIDL-Lite><item><dc:title>Song</dc:title><upnp:artist>Band</upnp:artist></item></DIDL-Lite>"
                            .to_owned(),
                    ..PositionInfo::default()
                },
            },
            SonosInput::Volume {
                speaker: "RINCON_A".to_owned(),
                percent: 42,
            },
            SonosInput::Mute {
                speaker: "RINCON_A".to_owned(),
                muted: false,
            },
        ] {
            state = codec.step(&state, input).0;
        }
        state
    }

    fn announce(uri: &str) -> AnnounceCommand {
        AnnounceCommand {
            action: "announce".to_owned(),
            uri: uri.to_owned(),
            kind: Some(AnnounceKind::Tts),
            volume: Some(60),
            duration_ms: Some(4_000),
            restore: Some(true),
        }
    }

    #[test]
    fn speaker_ids_and_keys_are_validated() {
        for id in ["RINCON_ABC123", "rincon-1", "a.b", "A"] {
            assert!(validate_speaker_id(id).is_ok(), "{id}");
            assert_eq!(
                speaker_key(id).expect("key").as_str(),
                format!("speakers/{id}")
            );
            assert_eq!(speaker_id_of(&speaker_key(id).expect("key")), Some(id));
        }
        for id in [
            "",
            "../etc",
            "a/b",
            "a b",
            "a:b",
            "café",
            &"x".repeat(MAX_SPEAKER_ID_BYTES + 1),
        ] {
            assert!(validate_speaker_id(id).is_err(), "{id:?}");
            assert!(speaker_key(id).is_err(), "{id:?}");
        }
        assert_eq!(speaker_id_of(&key("groups/RINCON_A")), None);
        assert_eq!(speaker_id_of(&key("speakers")), None);
        assert_eq!(speaker_id_of(&key("speakers/a/b")), None);
        assert_eq!(
            group_key("RINCON_A").expect("key").as_str(),
            "groups/RINCON_A"
        );
        assert_eq!(status_key().as_str(), "status");
    }

    #[test]
    fn volume_converts_both_ways_and_refuses_out_of_range() {
        assert_eq!(volume_to_fraction(0), 0.0);
        assert_eq!(volume_to_fraction(42), 0.42);
        assert_eq!(volume_to_fraction(100), 1.0);
        assert_eq!(volume_to_fraction(200), 1.0, "a reported volume is clamped");
        assert_eq!(fraction_to_volume(0.0).expect("volume"), 0);
        assert_eq!(fraction_to_volume(0.42).expect("volume"), 42);
        assert_eq!(fraction_to_volume(1.0).expect("volume"), 100);
        assert_eq!(fraction_to_volume(0.425).expect("volume"), 43, "rounds");
        for bad in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(fraction_to_volume(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn transport_words_map_onto_the_normalized_vocabulary() {
        assert_eq!(
            playback_from_transport_word("PLAYING"),
            PlaybackState::Playing
        );
        assert_eq!(
            playback_from_transport_word(" paused_playback "),
            PlaybackState::Paused
        );
        assert_eq!(
            playback_from_transport_word("TRANSITIONING"),
            PlaybackState::Playing
        );
        for word in ["STOPPED", "", "unknown", &"x".repeat(200)] {
            assert_eq!(
                playback_from_transport_word(word),
                PlaybackState::Idle,
                "{word:?}"
            );
        }
    }

    #[test]
    fn a_poll_round_builds_a_media_player_payload() {
        let state = playing_state();
        let speaker = &state.speakers["RINCON_A"];
        let payload = speaker_payload(speaker);
        assert_eq!(
            payload,
            json!({
                "state": "playing",
                "muted": false,
                "volume": 0.42,
                "title": "Song",
                "artist": "Band",
                "source": "x-file-cifs",
            })
        );

        // Only the fields the schema documents are ever written.
        let minimal = speaker_payload(&SpeakerState::new("RINCON_B"));
        assert_eq!(minimal, json!({ "state": "idle", "muted": false }));
    }

    #[test]
    fn unchanged_state_publishes_nothing() {
        let codec = SonosCodec::new();
        let state = playing_state();
        let (next, deltas) = codec.step(
            &state,
            SonosInput::Volume {
                speaker: "RINCON_A".to_owned(),
                percent: 42,
            },
        );
        assert!(deltas.is_empty(), "{deltas:?}");
        assert_eq!(next.steps, state.steps + 1);

        let (_next, deltas) = codec.step(
            &state,
            SonosInput::Volume {
                speaker: "RINCON_A".to_owned(),
                percent: 43,
            },
        );
        assert_eq!(deltas.len(), 1, "a changed volume publishes one upsert");
    }

    #[test]
    fn deltas_carry_the_documented_schemas() {
        let codec = SonosCodec::new();
        let (state, deltas) = codec.step(
            &SonosState::default(),
            SonosInput::TransportInfo {
                speaker: "RINCON_A".to_owned(),
                info: TransportInfo {
                    state: "PLAYING".to_owned(),
                    ..TransportInfo::default()
                },
            },
        );
        let upserts: Vec<&ThingDelta> = deltas
            .iter()
            .filter(|delta| matches!(delta, ThingDelta::Upsert { .. }))
            .collect();
        assert_eq!(upserts.len(), 2, "one speaker and one status");
        match upserts[0] {
            ThingDelta::Upsert { key, schemas, .. } => {
                assert_eq!(key.as_str(), "speakers/RINCON_A");
                assert_eq!(schemas, &speaker_schemas());
            }
            other => panic!("expected an upsert, got {other:?}"),
        }
        assert!(state.speakers.contains_key("RINCON_A"));
        assert_eq!(speaker_ids(&state), vec!["RINCON_A".to_owned()]);
    }

    #[test]
    fn topology_updates_groups_and_clears_speakers_that_left() {
        let codec = SonosCodec::new();
        let mut state = playing_state();
        let groups = topology::parse_zone_group_state(
            r#"<ZoneGroupState><ZoneGroups>
                <ZoneGroup Coordinator="RINCON_A" ID="RINCON_A:0">
                  <ZoneGroupMember UUID="RINCON_A" ZoneName="Kitchen"/>
                  <ZoneGroupMember UUID="RINCON_B" ZoneName="Study"/>
                </ZoneGroup>
              </ZoneGroups></ZoneGroupState>"#,
        )
        .expect("topology parses");

        let (next, deltas) = codec.step(&state, SonosInput::Topology { groups });
        state = next;
        assert_eq!(state.groups.len(), 1);
        assert_eq!(
            state.speakers["RINCON_A"].coordinator.as_deref(),
            Some("RINCON_A")
        );
        assert!(state.speakers["RINCON_A"].is_coordinator);
        assert_eq!(state.speakers["RINCON_A"].room.as_deref(), Some("Kitchen"));
        assert!(!state.speakers["RINCON_B"].is_coordinator);
        assert!(deltas
            .iter()
            .any(|delta| delta.key().as_str() == "groups/RINCON_A"));

        let mut group = state.groups["RINCON_A"].clone();
        group.members[0].zone_name = Some("Office".into());
        group.members[1].zone_name = None;
        let renamed = SonosInput::Topology {
            groups: vec![group],
        };
        let (state, deltas) = codec.step(&state, renamed.clone());
        assert_eq!(state.speakers["RINCON_A"].room.as_deref(), Some("Office"));
        assert_eq!(state.speakers["RINCON_B"].room.as_deref(), Some("Study"));
        assert_eq!(deltas.len(), 2);
        for (path, name) in [
            ("speakers/RINCON_A", "Office"),
            ("groups/RINCON_A", "Office, Study (group)"),
        ] {
            assert!(deltas.iter().any(|delta| matches!(delta,
                ThingDelta::Emit { key, schema, payload } if key.as_str() == path
                    && schema.as_str() == "name@1" && payload["name"] == name
            )));
        }
        assert!(codec.step(&state, renamed.clone()).1.is_empty());

        // The group disappears: the group thing is removed and members are cleared.
        let (next, deltas) = codec.step(&state, SonosInput::Topology { groups: Vec::new() });
        assert!(next.groups.is_empty());
        assert!(deltas.iter().any(
            |delta| matches!(delta, ThingDelta::Remove { key } if key.as_str() == "groups/RINCON_A")
        ));
        assert!(next.speakers["RINCON_A"].coordinator.is_none());
        assert!(!next.speakers["RINCON_A"].is_coordinator);
        let (_, restored) = codec.step(&next, renamed);
        assert!(restored.iter().any(|delta| matches!(delta,
            ThingDelta::Emit { key, schema, .. } if key.as_str() == "groups/RINCON_A"
                && schema.as_str() == "name@1"
        )));
    }

    #[test]
    fn a_notification_updates_transport_volume_mute_and_metadata() {
        let codec = SonosCodec::new();
        let change = LastChange {
            variables: vec![
                ChangedVariable {
                    instance_id: 0,
                    name: "TransportState".to_owned(),
                    channel: None,
                    value: "PAUSED_PLAYBACK".to_owned(),
                },
                ChangedVariable {
                    instance_id: 0,
                    name: "CurrentTrackURI".to_owned(),
                    channel: None,
                    value: "x-sonosapi-stream:s1234".to_owned(),
                },
                ChangedVariable {
                    instance_id: 0,
                    name: "CurrentTrackMetaData".to_owned(),
                    channel: None,
                    value: "<DIDL-Lite><item><dc:title>Live</dc:title></item></DIDL-Lite>"
                        .to_owned(),
                },
                ChangedVariable {
                    instance_id: 0,
                    name: "Volume".to_owned(),
                    channel: Some("Master".to_owned()),
                    value: "17".to_owned(),
                },
                ChangedVariable {
                    instance_id: 0,
                    name: "Volume".to_owned(),
                    channel: Some("LF".to_owned()),
                    value: "100".to_owned(),
                },
                ChangedVariable {
                    instance_id: 0,
                    name: "Mute".to_owned(),
                    channel: Some("Master".to_owned()),
                    value: "1".to_owned(),
                },
                ChangedVariable {
                    instance_id: 0,
                    name: "SomethingUnknown".to_owned(),
                    channel: None,
                    value: "ignored".to_owned(),
                },
            ],
            zone_group_state: None,
        };

        let (state, deltas) = codec.step(
            &SonosState::default(),
            SonosInput::Notify {
                speaker: "RINCON_A".to_owned(),
                change,
            },
        );
        let speaker = &state.speakers["RINCON_A"];
        assert_eq!(speaker.playback, PlaybackState::Paused);
        assert_eq!(
            speaker.track_uri.as_deref(),
            Some("x-sonosapi-stream:s1234")
        );
        assert_eq!(speaker.source.as_deref(), Some("x-sonosapi-stream"));
        assert_eq!(speaker.title.as_deref(), Some("Live"));
        assert_eq!(speaker.volume, Some(17), "only the master channel counts");
        assert_eq!(speaker.muted, Some(true));
        assert!(speaker.observed);
        assert!(deltas
            .iter()
            .any(|delta| delta.key().as_str() == "speakers/RINCON_A"));
    }

    #[test]
    fn a_notification_with_bad_numbers_changes_nothing() {
        let codec = SonosCodec::new();
        let change = LastChange {
            variables: vec![
                ChangedVariable {
                    instance_id: 0,
                    name: "Volume".to_owned(),
                    channel: Some("Master".to_owned()),
                    value: "loud".to_owned(),
                },
                ChangedVariable {
                    instance_id: 0,
                    name: "Mute".to_owned(),
                    channel: Some("Master".to_owned()),
                    value: "perhaps".to_owned(),
                },
            ],
            zone_group_state: None,
        };
        let (state, _) = codec.step(
            &SonosState::default(),
            SonosInput::Notify {
                speaker: "RINCON_A".to_owned(),
                change,
            },
        );
        assert_eq!(state.speakers["RINCON_A"].volume, None);
        assert_eq!(state.speakers["RINCON_A"].muted, None);
    }

    #[test]
    fn a_notification_carrying_topology_updates_groups_too() {
        let codec = SonosCodec::new();
        let change = LastChange {
            variables: Vec::new(),
            zone_group_state: Some(
                r#"<ZoneGroupState><ZoneGroups><ZoneGroup Coordinator="RINCON_B" ID="RINCON_B:0">
                   <ZoneGroupMember UUID="RINCON_B" ZoneName="Study"/>
                   <ZoneGroupMember UUID="RINCON_A" ZoneName="Kitchen"/>
                   </ZoneGroup></ZoneGroups></ZoneGroupState>"#
                    .to_owned(),
            ),
        };
        let (state, deltas) = codec.step(
            &SonosState::default(),
            SonosInput::Notify {
                speaker: "RINCON_A".to_owned(),
                change,
            },
        );
        assert_eq!(state.groups.len(), 1);
        assert_eq!(
            state.speakers["RINCON_A"].coordinator.as_deref(),
            Some("RINCON_B")
        );
        assert!(!state.speakers["RINCON_A"].is_coordinator);
        assert!(deltas
            .iter()
            .any(|delta| delta.key().as_str() == "groups/RINCON_B"));
    }

    #[test]
    fn the_speaker_budget_is_enforced() {
        let codec = SonosCodec::new();
        let mut state = SonosState::default();
        for index in 0..MAX_SPEAKERS + 5 {
            state = codec
                .step(
                    &state,
                    SonosInput::Volume {
                        speaker: format!("RINCON_{index}"),
                        percent: 1,
                    },
                )
                .0;
        }
        assert_eq!(state.speakers.len(), MAX_SPEAKERS);

        // An unsafe identifier never becomes a speaker at all.
        let (state, _) = codec.step(
            &SonosState::default(),
            SonosInput::Volume {
                speaker: "../etc".to_owned(),
                percent: 1,
            },
        );
        assert!(state.speakers.is_empty());
    }

    #[test]
    fn media_commands_plan_the_expected_calls() {
        let state = playing_state();
        let speaker = key("speakers/RINCON_A");

        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::Play).expect("plan"),
            vec![SoapCall::play()]
        );
        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::Pause).expect("plan"),
            vec![SoapCall::pause()]
        );
        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::Stop).expect("plan"),
            vec![SoapCall::stop()]
        );
        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::Next).expect("plan"),
            vec![SoapCall::next()]
        );
        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::Previous).expect("plan"),
            vec![SoapCall::previous()]
        );
        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::SetVolume { volume: 0.25 })
                .expect("plan"),
            vec![SoapCall::set_volume(25)]
        );
        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::Mute).expect("plan"),
            vec![SoapCall::set_mute(true)]
        );
        assert_eq!(
            plan_media_command(&state, &speaker, &MediaCommand::Unmute).expect("plan"),
            vec![SoapCall::set_mute(false)]
        );

        assert!(plan_media_command(
            &state,
            &speaker,
            &MediaCommand::SelectSource {
                source: "hdmi-1".to_owned()
            }
        )
        .is_err());
        assert!(
            plan_media_command(&state, &speaker, &MediaCommand::SetVolume { volume: 1.5 }).is_err()
        );
        assert!(plan_media_command(&state, &speaker, &MediaCommand::Play).is_ok());
    }

    #[test]
    fn commands_for_a_thing_this_adapter_does_not_own_are_refused() {
        let state = playing_state();
        assert!(matches!(
            plan_media_command(&state, &key("speakers/RINCON_Z"), &MediaCommand::Play),
            Err(AlgebraError::UnknownThing { .. })
        ));
        assert!(matches!(
            plan_media_command(&state, &key("groups/RINCON_A"), &MediaCommand::Play),
            Err(AlgebraError::UnknownThing { .. })
        ));
        assert!(matches!(
            plan_media_command(&state, &key("status"), &MediaCommand::Play),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    #[test]
    fn control_commands_are_validated_and_planned() {
        let state = playing_state();
        let speaker = key("speakers/RINCON_A");
        let command = |raw: &str| serde_json::from_str::<ControlCommand>(raw).expect("wire form");

        assert_eq!(
            plan_control(
                &state,
                &speaker,
                &command(r#"{"action":"seek","position":"0:01:30"}"#),
                &[]
            )
            .expect("plan"),
            vec![SoapCall::seek("REL_TIME", "0:01:30")]
        );
        assert_eq!(
            plan_control(
                &state,
                &speaker,
                &command(r#"{"action":"join_group","coordinator":"RINCON_B"}"#),
                &[]
            )
            .expect("plan"),
            vec![SoapCall::set_av_transport_uri("x-rincon:RINCON_B", "")]
        );
        assert_eq!(
            plan_control(
                &state,
                &speaker,
                &command(r#"{"action":"leave_group"}"#),
                &[]
            )
            .expect("plan"),
            vec![SoapCall::become_coordinator_of_standalone_group()]
        );
        assert_eq!(
            plan_control(
                &state,
                &speaker,
                &command(r#"{"action":"play_uri","uri":"x-file-cifs://nas/music/a.flac"}"#),
                &[]
            )
            .expect("plan"),
            vec![
                SoapCall::set_av_transport_uri("x-file-cifs://nas/music/a.flac", ""),
                SoapCall::play()
            ]
        );

        for bad in [
            r#"{"action":"seek"}"#,
            r#"{"action":"seek","position":"1:2:3"}"#,
            r#"{"action":"seek","position":"0:60:00"}"#,
            r#"{"action":"seek","position":"0:00:00","uri":"x"}"#,
            r#"{"action":"join_group"}"#,
            r#"{"action":"join_group","coordinator":"../etc"}"#,
            r#"{"action":"leave_group","uri":"x"}"#,
            r#"{"action":"play_uri"}"#,
            r#"{"action":"play_uri","uri":"ftp://192.168.1.10/a"}"#,
            r#"{"action":"play_uri","uri":"http://8.8.8.8/a.mp3"}"#,
            r#"{"action":"play_uri","uri":"http://192.168.1.10/a.mp3","position":"0:00:01"}"#,
            r#"{"action":"explode"}"#,
            r#"{"action":"play_uri","uri":"x-file-cifs://nas/a","bogus":1}"#,
        ] {
            // A payload may be refused while it is still being read, or by the planner: either
            // way nothing is ever actuated.
            let refused = match serde_json::from_str::<ControlCommand>(bad) {
                Ok(parsed) => plan_control(&state, &speaker, &parsed, &[]).is_err(),
                Err(_) => true,
            };
            assert!(refused, "{bad} must be refused");
        }

        // An explicitly allowed host is host policy the pure core still enforces.
        let allowed = vec!["stream.example.net".to_owned()];
        assert!(plan_control(
            &state,
            &speaker,
            &command(r#"{"action":"play_uri","uri":"https://stream.example.net/a.mp3"}"#),
            &allowed
        )
        .is_ok());
    }

    #[test]
    fn seek_targets_are_validated() {
        for good in ["0:00:00", "0:01:30", "12:59:59", "00:00:01"] {
            assert!(validate_seek_target(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "0:0:0",
            "0:00",
            "0:00:00:00",
            "0:60:00",
            "0:00:60",
            "a:bb:cc",
            "0:00:0a",
            &"0".repeat(MAX_SEEK_TARGET_BYTES + 1),
        ] {
            assert!(validate_seek_target(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn play_uris_are_validated() {
        for good in [
            "x-rincon:RINCON_A",
            "x-file-cifs://nas/music/a.flac",
            "http://192.168.1.10/a.mp3",
        ] {
            assert!(validate_play_uri(good, &[]).is_ok(), "{good}");
        }
        for bad in [
            "",
            "ftp://192.168.1.10/a",
            "x-unknown:whatever",
            "http://8.8.8.8/a.mp3",
            "http://192.168.1.10/a b.mp3",
            "x-rincon:",
            "no-scheme",
            &format!("http://192.168.1.10/{}", "a".repeat(MAX_URI_BYTES)),
        ] {
            assert!(validate_play_uri(bad, &[]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_announcement_is_planned_from_the_state_it_already_has() {
        let state = playing_state();
        let plan = plan_announcement(
            &state,
            &key("speakers/RINCON_A"),
            &announce("http://192.168.1.20:8080/tts/1.wav"),
            &[],
        )
        .expect("plan");

        assert_eq!(plan.speaker, "RINCON_A");
        assert!(
            plan.snapshot_calls.is_empty(),
            "the state was already observed"
        );
        let snapshot = plan.snapshot.as_ref().expect("snapshot");
        assert_eq!(snapshot.playback, PlaybackState::Playing);
        assert_eq!(snapshot.volume, Some(42));
        assert_eq!(snapshot.muted, Some(false));
        assert_eq!(
            plan.play_calls,
            vec![
                SoapCall::set_volume(60),
                SoapCall::set_mute(false),
                SoapCall::set_av_transport_uri("http://192.168.1.20:8080/tts/1.wav", ""),
                SoapCall::play(),
            ]
        );

        let restore = restore_calls(snapshot);
        assert_eq!(
            restore,
            vec![
                SoapCall::set_av_transport_uri("x-file-cifs://nas/music/track.flac", ""),
                SoapCall::set_volume(42),
                SoapCall::set_mute(false),
                SoapCall::play(),
            ]
        );
    }

    #[test]
    fn an_unobserved_speaker_is_snapshotted_first() {
        let codec = SonosCodec::new();
        let (state, _) = codec.step(
            &SonosState::default(),
            SonosInput::Volume {
                speaker: "RINCON_A".to_owned(),
                percent: 10,
            },
        );
        let plan = plan_announcement(
            &state,
            &key("speakers/RINCON_A"),
            &announce("http://192.168.1.20:8080/tts/1.wav"),
            &[],
        )
        .expect("plan");
        assert!(plan.snapshot.is_none());
        assert_eq!(plan.snapshot_calls, snapshot_calls());

        let snapshot = snapshot_from_replies(
            &TransportInfo {
                state: "PAUSED_PLAYBACK".to_owned(),
                ..TransportInfo::default()
            },
            &PositionInfo {
                track_uri: "x-file-cifs://nas/a.flac".to_owned(),
                ..PositionInfo::default()
            },
            Some(11),
            Some(true),
        );
        assert_eq!(
            restore_calls(&snapshot),
            vec![
                SoapCall::set_av_transport_uri("x-file-cifs://nas/a.flac", ""),
                SoapCall::set_volume(11),
                SoapCall::set_mute(true),
                SoapCall::pause(),
            ]
        );

        let idle = snapshot_from_replies(
            &TransportInfo {
                state: "STOPPED".to_owned(),
                ..TransportInfo::default()
            },
            &PositionInfo::default(),
            None,
            None,
        );
        assert_eq!(restore_calls(&idle), vec![SoapCall::stop()]);
    }

    #[test]
    fn announcement_requests_are_validated() {
        let command = |raw: &str| serde_json::from_str::<AnnounceCommand>(raw).expect("wire form");
        let validated =
            command(r#"{"action":"announce","uri":"http://192.168.1.20:8080/tts.wav"}"#)
                .validated(&[])
                .expect("valid");
        assert_eq!(validated.kind, AnnounceKind::Tts);
        assert_eq!(validated.volume, DEFAULT_ANNOUNCE_VOLUME);
        assert_eq!(validated.duration_ms, DEFAULT_ANNOUNCE_MS);
        assert!(validated.restore);

        let doorbell =
            command(r#"{"action":"announce","uri":"http://192.168.1.20/c.wav","kind":"doorbell","volume":80,"duration_ms":3000,"restore":false}"#)
                .validated(&[])
                .expect("valid");
        assert_eq!(doorbell.kind, AnnounceKind::Doorbell);
        assert_eq!(doorbell.volume, 80);
        assert!(!doorbell.restore);

        for bad in [
            r#"{"action":"announce","uri":"http://8.8.8.8/tts.wav"}"#,
            r#"{"action":"announce","uri":"x-rincon:RINCON_A"}"#,
            r#"{"action":"announce","uri":"http://192.168.1.20/tts.wav","volume":200}"#,
            r#"{"action":"announce","uri":"http://192.168.1.20/tts.wav","duration_ms":10}"#,
            r#"{"action":"announce","uri":"http://192.168.1.20/tts.wav","duration_ms":999999}"#,
            r#"{"action":"explode","uri":"http://192.168.1.20/tts.wav"}"#,
            r#"{"action":"announce"}"#,
            r#"{"action":"announce","uri":"http://192.168.1.20/tts.wav","bogus":1}"#,
        ] {
            let refused = match serde_json::from_str::<AnnounceCommand>(bad) {
                Ok(parsed) => parsed.validated(&[]).is_err(),
                Err(_) => true,
            };
            assert!(refused, "{bad} must be refused");
        }
    }

    #[test]
    fn an_announcement_holds_the_speaker_until_it_finishes() {
        let codec = SonosCodec::new();
        let state = playing_state();
        let speaker = key("speakers/RINCON_A");
        let announcement = announce("http://192.168.1.20:8080/tts/1.wav")
            .validated(&[])
            .expect("valid");

        let (state, deltas) = codec.step(
            &state,
            announcement_started_input("RINCON_A", &announcement).expect("input"),
        );
        assert_eq!(deltas.len(), 2, "one announce emit and one status upsert");
        let emit = deltas
            .iter()
            .find(|delta| matches!(delta, ThingDelta::Emit { .. }))
            .expect("announce emit");
        match emit {
            ThingDelta::Emit {
                key,
                schema,
                payload,
                ..
            } => {
                assert_eq!(key.as_str(), "speakers/RINCON_A");
                assert_eq!(schema.as_str(), ANNOUNCE_SCHEMA_TAG);
                assert_eq!(payload["phase"], "started");
                assert_eq!(payload["kind"], "tts");
                assert_eq!(payload["volume"], 60);
            }
            other => panic!("expected an emit, got {other:?}"),
        }
        assert_eq!(state.announcements_started, 1);
        assert!(state.speakers["RINCON_A"].announcement.is_some());

        // Nothing may actuate the speaker while the announcement holds it.
        assert!(plan_media_command(&state, &speaker, &MediaCommand::Play).is_err());
        assert!(plan_announcement(
            &state,
            &speaker,
            &announce("http://192.168.1.20/b.wav"),
            &[]
        )
        .is_err());
        assert!(plan_control(
            &state,
            &speaker,
            &serde_json::from_str(r#"{"action":"leave_group"}"#).expect("wire"),
            &[]
        )
        .is_err());

        let (state, deltas) = codec.step(
            &state,
            announcement_finished_input("RINCON_A", true).expect("input"),
        );
        assert!(state.speakers["RINCON_A"].announcement.is_none());
        assert_eq!(state.announcements_finished, 1);
        let emit = deltas
            .iter()
            .find(|delta| matches!(delta, ThingDelta::Emit { .. }))
            .expect("announce emit");
        match emit {
            ThingDelta::Emit { payload, .. } => {
                assert_eq!(payload["phase"], "finished");
                assert_eq!(payload["restored"], true);
            }
            other => panic!("expected an emit, got {other:?}"),
        }
        assert!(plan_media_command(&state, &speaker, &MediaCommand::Play).is_ok());

        // A failed restore is reported as such.
        let (state, _) = codec.step(
            &state,
            announcement_started_input("RINCON_A", &announcement).expect("input"),
        );
        let (_state, deltas) = codec.step(
            &state,
            announcement_finished_input("RINCON_A", false).expect("input"),
        );
        let emit = deltas
            .iter()
            .find(|delta| matches!(delta, ThingDelta::Emit { .. }))
            .expect("announce emit");
        match emit {
            ThingDelta::Emit { payload, .. } => {
                assert_eq!(payload["phase"], "failed");
                assert_eq!(payload["restored"], false);
            }
            other => panic!("expected an emit, got {other:?}"),
        }
    }

    #[test]
    fn a_finished_announcement_without_a_start_publishes_nothing() {
        let codec = SonosCodec::new();
        let (state, deltas) = codec.step(
            &playing_state(),
            announcement_finished_input("RINCON_A", true).expect("input"),
        );
        assert_eq!(state.announcements_finished, 0);
        assert!(!deltas
            .iter()
            .any(|delta| matches!(delta, ThingDelta::Emit { .. })));
    }

    #[test]
    fn replies_become_inputs_and_faults_stay_errors() {
        let reply = |body: &str| {
            soap::parse_response_for_status("GetVolume", 200, body.as_bytes())
                .expect("reply parses")
        };
        let volume = reply(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
             <u:GetVolumeResponse xmlns:u=\"urn:schemas-upnp-org:service:RenderingControl:1\">\
             <CurrentVolume>33</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>",
        );
        assert_eq!(
            inputs_from_outcome("RINCON_A", "GetVolume", &volume).expect("inputs"),
            vec![SonosInput::Volume {
                speaker: "RINCON_A".to_owned(),
                percent: 33
            }]
        );
        assert!(inputs_from_outcome("RINCON_A", "Play", &volume)
            .expect("no inputs")
            .is_empty());
        assert!(inputs_from_outcome("../etc", "GetVolume", &volume).is_err());

        let fault = soap::parse_response_for_status(
            "GetVolume",
            500,
            b"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
              <faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring></s:Fault></s:Body></s:Envelope>",
        )
        .expect("fault parses");
        assert!(inputs_from_outcome("RINCON_A", "GetVolume", &fault).is_err());
    }

    #[test]
    fn zone_group_replies_become_topology_inputs() {
        let outcome = soap::parse_response_for_status(
            "GetZoneGroupState",
            200,
            b"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
              <u:GetZoneGroupStateResponse xmlns:u=\"urn:schemas-upnp-org:service:ZoneGroupTopology:1\">\
              <ZoneGroupState>&lt;ZoneGroupState&gt;&lt;ZoneGroups&gt;&lt;ZoneGroup Coordinator=\"RINCON_A\" ID=\"RINCON_A:0\"&gt;\
              &lt;ZoneGroupMember UUID=\"RINCON_A\" ZoneName=\"Kitchen\"/&gt;&lt;/ZoneGroup&gt;\
              &lt;/ZoneGroups&gt;&lt;/ZoneGroupState&gt;</ZoneGroupState>\
              </u:GetZoneGroupStateResponse></s:Body></s:Envelope>",
        )
        .expect("reply parses");
        let inputs =
            inputs_from_outcome("RINCON_A", "GetZoneGroupState", &outcome).expect("inputs");
        assert_eq!(inputs.len(), 1);
        match &inputs[0] {
            SonosInput::Topology { groups } => {
                assert_eq!(groups.len(), 1);
                assert_eq!(groups[0].coordinator, "RINCON_A");
            }
            other => panic!("expected topology, got {other:?}"),
        }
    }

    #[test]
    fn health_is_published_as_counts_and_booleans() {
        let codec = SonosCodec::new();
        let mut state = playing_state();
        state = codec.step(&state, SonosInput::PollSucceeded).0;
        let payload = status_payload(&state);
        assert_eq!(payload["speakers"], 1);
        assert_eq!(payload["consecutive_failures"], 0);
        assert_eq!(payload["last_poll_ok"], true);
        assert_eq!(payload["degraded"], false);

        state = codec
            .step(
                &state,
                SonosInput::PollFailed {
                    speaker: Some("RINCON_A".to_owned()),
                },
            )
            .0;
        state = codec
            .step(&state, SonosInput::SubscriptionCount { count: 3 })
            .0;
        let payload = status_payload(&state);
        assert_eq!(payload["consecutive_failures"], 1);
        assert_eq!(payload["last_poll_ok"], false);
        assert_eq!(payload["degraded"], true);
        assert_eq!(payload["subscriptions"], 3);
        for (_, value) in payload.as_object().expect("object") {
            assert!(
                value.is_number() || value.is_boolean() || value.is_null(),
                "status must carry no text: {value}"
            );
        }

        state = codec.step(&state, SonosInput::PollSucceeded).0;
        assert_eq!(status_payload(&state)["consecutive_failures"], 0);
    }

    #[test]
    fn track_metadata_and_sources_are_read_defensively() {
        let (title, artist) = track_metadata_fields(
            "<DIDL-Lite><item><dc:title>Ti\u{0}tle</dc:title><upnp:artist>Band</upnp:artist></item></DIDL-Lite>",
        );
        assert_eq!(title.as_deref(), Some("Title"));
        assert_eq!(artist.as_deref(), Some("Band"));
        assert_eq!(track_metadata_fields(""), (None, None));
        assert_eq!(track_metadata_fields("not xml"), (None, None));
        assert_eq!(track_metadata_fields("<DIDL-Lite/>"), (None, None));

        assert_eq!(
            source_from_uri("x-file-cifs://nas/a.flac").as_deref(),
            Some("x-file-cifs")
        );
        assert_eq!(source_from_uri("http://192.168.1.10/a.mp3"), None);
        assert_eq!(source_from_uri("no-scheme"), None);
    }

    #[test]
    fn a_hostile_track_uri_is_dropped_rather_than_kept() {
        let codec = SonosCodec::new();
        let (state, _) = codec.step(
            &SonosState::default(),
            SonosInput::PositionInfo {
                speaker: "RINCON_A".to_owned(),
                info: PositionInfo {
                    track_uri: "x-file-cifs://nas/a b.flac".to_owned(),
                    ..PositionInfo::default()
                },
            },
        );
        assert_eq!(state.speakers["RINCON_A"].track_uri, None);

        let (state, _) = codec.step(
            &SonosState::default(),
            SonosInput::PositionInfo {
                speaker: "RINCON_A".to_owned(),
                info: PositionInfo {
                    track_uri: format!("x-file-cifs://nas/{}", "a".repeat(MAX_URI_BYTES)),
                    ..PositionInfo::default()
                },
            },
        );
        assert_eq!(state.speakers["RINCON_A"].track_uri, None);
    }

    #[test]
    fn reduction_is_a_pure_function_of_its_inputs() {
        let codec = SonosCodec::new();
        let inputs = vec![
            SonosInput::TransportInfo {
                speaker: "RINCON_A".to_owned(),
                info: TransportInfo {
                    state: "PLAYING".to_owned(),
                    ..TransportInfo::default()
                },
            },
            SonosInput::Volume {
                speaker: "RINCON_A".to_owned(),
                percent: 20,
            },
            SonosInput::Topology {
                groups: topology::parse_zone_group_state(
                    r#"<ZoneGroupState><ZoneGroups><ZoneGroup Coordinator="RINCON_A" ID="g">
                       <ZoneGroupMember UUID="RINCON_A" ZoneName="Kitchen"/></ZoneGroup></ZoneGroups></ZoneGroupState>"#,
                )
                .expect("topology"),
            },
            SonosInput::PollSucceeded,
        ];

        let mut forward = SonosState::default();
        let mut forward_deltas = Vec::new();
        for input in inputs.clone() {
            let (next, deltas) = codec.step(&forward, input);
            forward = next;
            forward_deltas.extend(deltas);
        }

        let mut replay = SonosState::default();
        let mut replay_deltas = Vec::new();
        for input in inputs {
            let (next, deltas) = codec.step(&replay, input);
            replay = next;
            replay_deltas.extend(deltas);
        }

        assert_eq!(forward, replay);
        assert_eq!(forward_deltas, replay_deltas);
    }
}
