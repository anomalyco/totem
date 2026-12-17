//! The pure heart of the Cast adapter: keys, state, reduction and command planning.
//!
//! Everything in this module is a function from values to values. It holds no credential, opens
//! no socket, reads no clock, spawns nothing and takes no lock, so a recorded `CastMessage`
//! replays to exactly the same outputs as a live one.
//!
//! # Three shapes of work
//!
//! - **Reduction.** [`CastCodec`] is a [`PureReducer`]: [`CastInput`] in, next [`CastState`] plus
//!   [`CastOutput`]s out. A frame the shell read, a connection event and an announcement
//!   lifecycle event are all inputs, so a live socket and a replay are indistinguishable.
//! - **Planning.** [`CastCodec::plan_media_command`], [`CastCodec::plan_control`] and
//!   [`CastCodec::plan_announce`] turn a request into the ordered [`CastStep`]s that perform it.
//!   They never perform anything.
//! - **Reading.** The reducer parses payloads itself, through
//!   [`namespace::parse_event`](super::namespace::parse_event), so the shell never decides what a
//!   frame *means*.
//!
//! # Why an output is not only a delta
//!
//! A Cast connection is not a request/response API: the reducer has to be able to answer a
//! `PING`, to open a virtual connection to a session it has just learned about, and to ask a new
//! session what it is playing. Those are decisions, and they belong in the pure core, so
//! [`CastOutput`] carries both a [`ThingDelta`] for the bus and a [`CastStep`] for the socket.
//! The shell performs both and decides nothing.
//!
//! # Keys and identifiers
//!
//! A device identifier is one safe path segment; anything else never becomes a thing key, a
//! destination id or a command target. Receivers live at `devices/<id>` and this adapter's own
//! status at `status`.
//!
//! # Sessions
//!
//! A Cast receiver runs applications, and only an application that speaks the media namespace can
//! play anything. Its `transportId` is the destination every media message must address, so the
//! reducer tracks the media sessions it has seen (`DeviceState::sessions`) and refuses a
//! transport command — play, pause, stop, seek, load — when there is none. Volume and mute are
//! receiver-wide and never need a session.
//!
//! # Announcements
//!
//! An announcement is a snapshot-prepare-load-restore sequence, and the whole sequence is planned
//! here: remember what was playing and how loud it was, set the chime volume unmuted, launch the
//! receiver's own media player when nothing is running, load the announcement URI, then put the
//! volume, mute and content back ([`CastCodec::announce_load_steps`],
//! [`CastCodec::announce_restore_steps`]). The shell only performs the steps and waits.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_cast::codec::{CastCodec, CastInput, CastState};
//! use wrath_adapter_cast::namespace;
//! use wrath_adapter_sdk::pure::PureReducer;
//!
//! let codec = CastCodec::new();
//! let (mut state, _) = codec.step(&CastState::default(), CastInput::Connected {device: "abc123".into()});
//!
//! // One recorded receiver status, replayed through the function a live socket would feed.
//! let payload = r#"{"type":"RECEIVER_STATUS","status":{
//!     "volume":{"level":0.42,"muted":false},
//!     "applications":[{"appId":"CC1AD845","displayName":"Default Media Receiver",
//!       "transportId":"web-1","sessionId":"s-1",
//!       "namespaces":[{"name":"urn:x-cast:com.google.cast.media"}]}]}}"#;
//! let message = namespace::message(
//!     namespace::DEFAULT_RECEIVER_ID,
//!     namespace::DEFAULT_SENDER_ID,
//!     namespace::RECEIVER_NAMESPACE,
//!     &serde_json::from_str::<serde_json::Value>(payload).expect("fixture is json"),
//! )?;
//!
//! let (next, outputs) = codec.step(&state, CastInput::Frame { device: "abc123".to_owned(), message });
//! state = next;
//!
//! assert_eq!(state.devices()["abc123"].reading().unwrap().volume, Some(0.42));
//! assert_eq!(state.devices()["abc123"].sessions().count(), 1);
//! assert!(outputs.iter().any(|output| matches!(output, wrath_adapter_cast::codec::CastOutput::Delta(_))));
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_media::schema::{MediaCommand, MediaPlayerState, PlaybackState};
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};

use super::endpoint;
use super::frame::CastMessage;
use super::namespace::{self, CastEvent, MediaStatusEntry, ReceiverStatus};
use super::schema::{
    ANNOUNCE_SCHEMA_TAG, CONTROL_SCHEMA_TAG, MEDIA_PLAYER_SCHEMA_TAG, STATUS_SCHEMA_TAG,
};

/// Key prefix every receiver thing lives under.
pub const DEVICE_KEY_PREFIX: &str = "devices";
/// Key of this adapter's own status thing.
pub const STATUS_KEY: &str = "status";

/// Longest device identifier accepted, in bytes.
pub const MAX_DEVICE_ID_BYTES: usize = 64;
/// Most receivers this adapter will ever track.
pub const MAX_DEVICES: usize = 64;
/// Most media sessions tracked per receiver.
pub const MAX_SESSIONS: usize = 8;
/// Longest command action word compared, in bytes.
pub const MAX_ACTION_WORD_BYTES: usize = 32;
/// Longest seek target accepted, in seconds (24 hours).
pub const MAX_SEEK_SECS: f64 = 86_400.0;

/// Volume an announcement uses when the request names none.
pub const DEFAULT_ANNOUNCE_VOLUME: f64 = 0.45;
/// Duration an announcement holds the receiver when the request names none.
pub const DEFAULT_ANNOUNCE_MS: u64 = 8_000;
/// Shortest announcement duration accepted.
pub const MIN_ANNOUNCE_MS: u64 = 500;
/// Longest announcement duration accepted.
pub const MAX_ANNOUNCE_MS: u64 = 120_000;
/// Content type an announcement uses when the request names none.
pub const DEFAULT_CONTENT_TYPE: &str = "audio/mpeg";

/// The pure reducer. It carries the sender identity it signs its messages with and nothing else:
/// everything about the world arrives in the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastCodec {
    sender_id: String,
}

impl CastCodec {
    /// Creates a codec that speaks as [`namespace::DEFAULT_SENDER_ID`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            sender_id: namespace::DEFAULT_SENDER_ID.to_owned(),
        }
    }

    /// Creates a codec that speaks as `sender_id`.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the identifier is not a safe token.
    pub fn with_sender(sender_id: impl Into<String>) -> Result<Self, AlgebraError> {
        let sender_id = sender_id.into();
        namespace::validate_endpoint_id(&sender_id)?;
        Ok(Self { sender_id })
    }

    /// The sender identity this codec signs its messages with.
    #[must_use]
    pub fn sender_id(&self) -> &str {
        &self.sender_id
    }

    /// One step addressed to the receiver itself.
    fn receiver_step(&self, device: &str, payload: &Value) -> Result<CastStep, AlgebraError> {
        Ok(CastStep {
            device: device.to_owned(),
            message: namespace::message(
                &self.sender_id,
                namespace::DEFAULT_RECEIVER_ID,
                namespace::RECEIVER_NAMESPACE,
                payload,
            )?,
        })
    }

    /// One step addressed to a media session.
    fn media_step(
        &self,
        device: &str,
        session: &SessionRef,
        payload: &Value,
    ) -> Result<CastStep, AlgebraError> {
        Ok(CastStep {
            device: device.to_owned(),
            message: namespace::message(
                &self.sender_id,
                &session.transport_id,
                namespace::MEDIA_NAMESPACE,
                payload,
            )?,
        })
    }

    /// Plans the steps that perform a `media_player@1` command.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] when the key is not a receiver this adapter knows,
    /// [`AlgebraError::UnsupportedCommand`] for `next`, `previous` and `select_source` (a Cast
    /// session has no queue and no input), for a volume outside `0.0..=1.0`, for a transport
    /// command with no media session running, or while an announcement holds the receiver.
    pub fn plan_media_command(
        &self,
        state: &CastState,
        key: &ThingKey,
        command: &MediaCommand,
    ) -> Result<Vec<CastStep>, AlgebraError> {
        let device = known_device(state, key)?;
        if device.announcing() {
            return Err(unsupported(
                "an announcement holds this receiver; wait for it to finish",
            ));
        }
        let command = command.normalized()?;
        let request_id = next_request_id(state, &device.id);

        Ok(match command {
            MediaCommand::Play => {
                let session = session_of(device)?;
                vec![self.media_step(&device.id, session, &namespace::play_payload(request_id))?]
            }
            MediaCommand::Pause => {
                let session = session_of(device)?;
                vec![self.media_step(&device.id, session, &namespace::pause_payload(request_id))?]
            }
            MediaCommand::Stop => {
                let session = session_of(device)?;
                vec![self.media_step(
                    &device.id,
                    session,
                    &namespace::media_stop_payload(request_id),
                )?]
            }
            MediaCommand::SetVolume { volume } => vec![self.receiver_step(
                &device.id,
                &namespace::set_volume_payload(request_id, Some(volume), None)?,
            )?],
            MediaCommand::Mute => vec![self.receiver_step(
                &device.id,
                &namespace::set_volume_payload(request_id, None, Some(true))?,
            )?],
            MediaCommand::Unmute => vec![self.receiver_step(
                &device.id,
                &namespace::set_volume_payload(request_id, None, Some(false))?,
            )?],
            MediaCommand::Next | MediaCommand::Previous => {
                return Err(unsupported(
                    "a cast session has no queue, so next and previous cannot be expressed",
                ))
            }
            MediaCommand::SelectSource { .. } => {
                return Err(unsupported(
                    "media_player@1 select_source has no Cast equivalent; use cast.control@1 load or launch_app",
                ))
            }
        })
    }

    /// Plans the steps that perform a `cast.control@1` command.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] when the key is not a receiver this adapter knows, and
    /// [`AlgebraError::UnsupportedCommand`] for anything [`ControlCommand::validated`] refuses,
    /// for a transport command with no media session running, or while an announcement holds the
    /// receiver.
    pub fn plan_control(
        &self,
        state: &CastState,
        key: &ThingKey,
        command: &ControlCommand,
        allowed_hosts: &[String],
    ) -> Result<Vec<CastStep>, AlgebraError> {
        let device = known_device(state, key)?;
        if device.announcing() {
            return Err(unsupported(
                "an announcement holds this receiver; wait for it to finish",
            ));
        }
        let request_id = next_request_id(state, &device.id);

        Ok(match command.validated(allowed_hosts)? {
            ControlAction::Seek { position_secs } => {
                let session = session_of(device)?;
                vec![self.media_step(
                    &device.id,
                    session,
                    &namespace::seek_payload(request_id, position_secs)?,
                )?]
            }
            ControlAction::Load { uri, content_type } => {
                let session = session_of(device)?;
                vec![self.media_step(
                    &device.id,
                    session,
                    &namespace::load_payload(
                        request_id,
                        &uri,
                        &content_type,
                        PlaybackState::Playing,
                        None,
                    )?,
                )?]
            }
            ControlAction::LaunchApp { app_id } => {
                vec![self
                    .receiver_step(&device.id, &namespace::launch_payload(request_id, &app_id)?)?]
            }
            ControlAction::StopApp { session_id } => vec![self.receiver_step(
                &device.id,
                &namespace::stop_app_payload(request_id, &session_id)?,
            )?],
        })
    }

    /// Plans an announcement: what to snapshot, what to prepare, and whether a media session has
    /// to appear first.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] when the key is not a receiver this adapter knows, and
    /// [`AlgebraError::UnsupportedCommand`] for anything [`AnnounceCommand::validated`] refuses or
    /// when an announcement already holds the receiver.
    pub fn plan_announce(
        &self,
        state: &CastState,
        key: &ThingKey,
        command: &AnnounceCommand,
        allowed_hosts: &[String],
    ) -> Result<AnnouncePlan, AlgebraError> {
        let device = known_device(state, key)?;
        if !device.connected() {
            return Err(unsupported("the receiver is disconnected"));
        }
        if device.announcing() {
            return Err(unsupported(
                "an announcement is already in flight on this receiver",
            ));
        }
        let announcement = command.validated(allowed_hosts)?;
        let snapshot = snapshot_of(device);
        let request_id = next_request_id(state, &device.id);

        let mut prepare_steps = vec![self.receiver_step(
            &device.id,
            &namespace::set_volume_payload(request_id, Some(announcement.volume), Some(false))?,
        )?];

        let transition = if let Some(session) = primary_session(device) {
            AnnounceTransition::LoadExisting(session)
        } else {
            prepare_steps.push(self.receiver_step(
                &device.id,
                &namespace::launch_payload(
                    request_id.saturating_add(1),
                    namespace::DEFAULT_MEDIA_RECEIVER_APP_ID,
                )?,
            )?);
            AnnounceTransition::LaunchThenWait
        };

        Ok(AnnouncePlan {
            device: device.id.clone(),
            announcement,
            snapshot,
            prepare_steps,
            transition,
        })
    }

    /// The step that loads an announcement onto a session that now exists.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the announcement URI or content type is not one
    /// this adapter sends, or the request id is `0`.
    pub fn announce_load_steps(
        &self,
        device: &str,
        session: &SessionRef,
        announcement: &Announcement,
        request_id: u64,
    ) -> Result<Vec<CastStep>, AlgebraError> {
        Ok(vec![self.media_step(
            device,
            session,
            &namespace::load_payload(
                request_id,
                &announcement.uri,
                &announcement.content_type,
                PlaybackState::Playing,
                None,
            )?,
        )?])
    }

    /// The steps that put a receiver back the way a snapshot found it.
    ///
    /// The order matters: whatever was playing is restored (or the session this announcement
    /// launched is stopped) first, and only then are the volume and mute flag put back, so the
    /// receiver never plays the restored content at the chime volume.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when a payload cannot be built.
    pub fn announce_restore_steps(
        &self,
        device: &str,
        snapshot: &PlaybackSnapshot,
        session: Option<&SessionRef>,
        request_id: u64,
    ) -> Result<Vec<CastStep>, AlgebraError> {
        let mut steps: Vec<CastStep> = Vec::with_capacity(3);
        let mut next_id = request_id;

        if let Some(session) = session {
            if let Capture::Session {
                playback,
                current_time,
                content_id,
                content_type,
            } = &snapshot.capture
            {
                match content_id.as_deref() {
                    Some(content_id) => {
                        let content_type = content_type.as_deref().unwrap_or(DEFAULT_CONTENT_TYPE);
                        steps.push(self.media_step(
                            device,
                            session,
                            &namespace::load_payload(
                                next_id,
                                content_id,
                                content_type,
                                *playback,
                                *current_time,
                            )?,
                        )?);
                        next_id = next_id.saturating_add(1);
                    }
                    None => {
                        steps.push(self.media_step(
                            device,
                            session,
                            &namespace::media_stop_payload(next_id),
                        )?);
                        next_id = next_id.saturating_add(1);
                    }
                }
            } else {
                // This announcement launched the session, so the session is not the household's:
                // stop the application rather than leaving it running.
                match session.session_id.as_deref() {
                    Some(session_id) => steps.push(self.receiver_step(
                        device,
                        &namespace::stop_app_payload(next_id, session_id)?,
                    )?),
                    None => steps.push(self.media_step(
                        device,
                        session,
                        &namespace::media_stop_payload(next_id),
                    )?),
                }
                next_id = next_id.saturating_add(1);
            }
        }

        if snapshot.volume.is_some() || snapshot.muted.is_some() {
            steps.push(self.receiver_step(
                device,
                &namespace::set_volume_payload(next_id, snapshot.volume, snapshot.muted)?,
            )?);
        }
        Ok(steps)
    }
}

impl Default for CastCodec {
    fn default() -> Self {
        Self::new()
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

/// One validated announcement: what to cast, how loud, for how long, and whether to restore.
#[derive(Debug, Clone, PartialEq)]
pub struct Announcement {
    /// What kind of announcement this is.
    kind: AnnounceKind,
    /// The audio URI, already validated.
    uri: String,
    /// The media content type of that URI.
    content_type: String,
    /// Volume to play it at, as a `0.0..=1.0` fraction.
    volume: f64,
    /// How long the receiver is held before the previous state is restored.
    duration_ms: u64,
    /// Whether the previous playback state is restored afterwards.
    restore: bool,
}

impl Announcement {
    /// Kind requested by the caller.
    #[must_use]
    pub fn kind(&self) -> AnnounceKind {
        self.kind
    }

    /// Validated volume fraction.
    #[must_use]
    pub fn volume(&self) -> f64 {
        self.volume
    }

    /// Bounded hold time.
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        self.duration_ms
    }

    /// Whether the caller requested playback restoration.
    #[must_use]
    pub fn restore(&self) -> bool {
        self.restore
    }
}

/// The `cast.announce@1` request shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnounceCommand {
    /// Always `announce`.
    pub action: String,
    /// `http`/`https` URI of the audio to cast.
    pub uri: String,
    /// The media content type of that URI; [`DEFAULT_CONTENT_TYPE`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// What kind of announcement this is; `tts` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AnnounceKind>,
    /// Volume as a `0.0..=1.0` fraction; [`DEFAULT_ANNOUNCE_VOLUME`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<f64>,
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
    /// A volume outside `0.0..=1.0` or a duration outside the accepted range is **rejected**,
    /// not clamped: an ambiguous request must never actuate a receiver at a level or for a time
    /// nobody asked for.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] for any other action word, a URI that is not a local
    /// (or explicitly allowed) `http`/`https` URL, an unusable content type, a volume outside
    /// `0.0..=1.0`, or a duration outside [`MIN_ANNOUNCE_MS`]`..=`[`MAX_ANNOUNCE_MS`].
    pub fn validated(&self, allowed_hosts: &[String]) -> Result<Announcement, AlgebraError> {
        if self.action.len() > MAX_ACTION_WORD_BYTES || self.action != "announce" {
            return Err(unsupported(
                "cast.announce@1 accepts only the announce action",
            ));
        }
        endpoint::validate_media_uri(&self.uri, allowed_hosts)?;

        let content_type = match self.content_type.as_deref() {
            Some(raw) => {
                namespace::validate_content_type(raw)?;
                raw.to_owned()
            }
            None => DEFAULT_CONTENT_TYPE.to_owned(),
        };

        let volume = self.volume.unwrap_or(DEFAULT_ANNOUNCE_VOLUME);
        if !volume.is_finite() || !(0.0..=1.0).contains(&volume) {
            return Err(unsupported(
                "announcement volume must be a finite number within 0.0..=1.0",
            ));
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
            content_type,
            volume,
            duration_ms,
            restore: self.restore.unwrap_or(true),
        })
    }
}

/// The `cast.control@1` request shape.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlCommand {
    /// One of `seek`, `load`, `launch_app`, `stop_app`.
    pub action: String,
    /// Target position in seconds; only `seek` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position_secs: Option<f64>,
    /// URI to cast; only `load` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Media content type of `uri`; only `load` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Application to launch; only `launch_app` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Session to stop; only `stop_app` accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// A validated `cast.control@1` request.
#[derive(Debug, Clone, PartialEq)]
pub enum ControlAction {
    /// Seek the current media to a position.
    Seek {
        /// Target position in seconds.
        position_secs: f64,
    },
    /// Load one URI onto the running media session.
    Load {
        /// The URI to cast.
        uri: String,
        /// Its media content type.
        content_type: String,
    },
    /// Launch an application on the receiver.
    LaunchApp {
        /// The application id.
        app_id: String,
    },
    /// Stop one running application.
    StopApp {
        /// The session id to stop.
        session_id: String,
    },
}

impl ControlCommand {
    /// Validates the request into a [`ControlAction`].
    ///
    /// A parameter an action does not accept is refused, including the explicit `null` spelling,
    /// so `{"action":"stop_app","uri":"…"}` can never quietly do something else.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] for an unknown or over-long action word, a missing
    /// required parameter, a parameter the action does not accept, a seek target outside
    /// `0..=`[`MAX_SEEK_SECS`], an unsafe application or session id, or a URI that is neither
    /// local nor explicitly allowed.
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
        let present = |name: &str, is_some: bool| -> Result<(), AlgebraError> {
            if is_some {
                Err(reject(name))
            } else {
                Ok(())
            }
        };

        match self.action.as_str() {
            "seek" => {
                present("uri", self.uri.is_some())?;
                present("content_type", self.content_type.is_some())?;
                present("app_id", self.app_id.is_some())?;
                present("session_id", self.session_id.is_some())?;
                let position_secs = self
                    .position_secs
                    .ok_or_else(|| unsupported("control action 'seek' requires a position_secs"))?;
                if !position_secs.is_finite()
                    || position_secs < 0.0
                    || position_secs > MAX_SEEK_SECS
                {
                    return Err(unsupported(
                        "seek position must be a finite number of seconds within 0..=86400",
                    ));
                }
                Ok(ControlAction::Seek { position_secs })
            }
            "load" => {
                present("position_secs", self.position_secs.is_some())?;
                present("app_id", self.app_id.is_some())?;
                present("session_id", self.session_id.is_some())?;
                let uri = self
                    .uri
                    .as_deref()
                    .ok_or_else(|| unsupported("control action 'load' requires a uri"))?;
                endpoint::validate_media_uri(uri, allowed_hosts)?;
                let content_type = match self.content_type.as_deref() {
                    Some(raw) => {
                        namespace::validate_content_type(raw)?;
                        raw.to_owned()
                    }
                    None => DEFAULT_CONTENT_TYPE.to_owned(),
                };
                Ok(ControlAction::Load {
                    uri: uri.to_owned(),
                    content_type,
                })
            }
            "launch_app" => {
                present("position_secs", self.position_secs.is_some())?;
                present("uri", self.uri.is_some())?;
                present("content_type", self.content_type.is_some())?;
                present("session_id", self.session_id.is_some())?;
                let app_id = self
                    .app_id
                    .as_deref()
                    .ok_or_else(|| unsupported("control action 'launch_app' requires an app_id"))?;
                namespace::validate_app_id(app_id)?;
                Ok(ControlAction::LaunchApp {
                    app_id: app_id.to_owned(),
                })
            }
            "stop_app" => {
                present("position_secs", self.position_secs.is_some())?;
                present("uri", self.uri.is_some())?;
                present("content_type", self.content_type.is_some())?;
                present("app_id", self.app_id.is_some())?;
                let session_id = self.session_id.as_deref().ok_or_else(|| {
                    unsupported("control action 'stop_app' requires a session_id")
                })?;
                namespace::validate_endpoint_id(session_id)?;
                Ok(ControlAction::StopApp {
                    session_id: session_id.to_owned(),
                })
            }
            _ => Err(unsupported("unknown control action")),
        }
    }
}

/// One media session a receiver is running.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionRef {
    /// The transport id every media message to this session must address.
    pub transport_id: String,
    /// The session id, when the receiver reported one.
    pub session_id: Option<String>,
    /// The application this session belongs to.
    pub app_id: String,
    /// The media session id, once a media status has named one.
    pub media_session_id: Option<u64>,
}

/// A single accepted announcement, unique across receiver reconnects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AnnouncementId(u64);

/// Result of releasing an announcement's receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// The caller explicitly left the receiver as it was.
    NotRequested,
    /// Sent the restoration steps successfully.
    Restored,
    /// The announcement or restoration failed.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Default)]
enum Capture {
    #[default]
    NoSession,
    Session {
        playback: PlaybackState,
        current_time: Option<f64>,
        content_id: Option<String>,
        content_type: Option<String>,
    },
}

/// What a receiver was doing before an announcement took it over.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PlaybackSnapshot {
    capture: Capture,
    /// The volume, when it is known.
    pub volume: Option<f64>,
    /// The mute flag, when it is known.
    pub muted: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
enum AnnounceTransition {
    LoadExisting(SessionRef),
    LaunchThenWait,
}

/// One announcement, planned but not performed.
#[derive(Debug, Clone, PartialEq)]
pub struct AnnouncePlan {
    device: String,
    announcement: Announcement,
    snapshot: PlaybackSnapshot,
    /// The steps to perform first: the chime volume and, when needed, a launch.
    prepare_steps: Vec<CastStep>,
    transition: AnnounceTransition,
}

impl AnnouncePlan {
    /// Receiver targeted by every step.
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// Validated chime and restoration policy.
    #[must_use]
    pub fn announcement(&self) -> &Announcement {
        &self.announcement
    }

    /// Playback captured when the plan was made.
    #[must_use]
    pub fn snapshot(&self) -> &PlaybackSnapshot {
        &self.snapshot
    }

    /// Ordered writes that precede the load.
    #[must_use]
    pub fn prepare_steps(&self) -> &[CastStep] {
        &self.prepare_steps
    }

    /// Whether preparation launched an application whose status must arrive first.
    #[must_use]
    pub fn waits_for_session(&self) -> bool {
        matches!(self.transition, AnnounceTransition::LaunchThenWait)
    }

    /// A load for an existing application must still target that same session.
    #[must_use]
    pub fn accepts_session(&self, session: &SessionRef) -> bool {
        match &self.transition {
            AnnounceTransition::LoadExisting(original) => {
                original.transport_id == session.transport_id
                    && original.session_id == session.session_id
            }
            AnnounceTransition::LaunchThenWait => true,
        }
    }
}

/// One message the host should write to one receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastStep {
    /// The receiver this step is for.
    pub device: String,
    /// The message to write.
    pub message: CastMessage,
}

/// One value the reducer produces.
#[derive(Debug, Clone, PartialEq)]
pub enum CastOutput {
    /// A change the host should apply to the bus.
    Delta(ThingDelta),
    /// A message the host should write to a receiver.
    Send(CastStep),
}

impl CastOutput {
    /// The delta this output carries, when it carries one.
    #[must_use]
    pub fn delta(&self) -> Option<&ThingDelta> {
        match self {
            Self::Delta(delta) => Some(delta),
            Self::Send(_) => None,
        }
    }

    /// The step this output carries, when it carries one.
    #[must_use]
    pub fn step(&self) -> Option<&CastStep> {
        match self {
            Self::Send(step) => Some(step),
            Self::Delta(_) => None,
        }
    }
}

/// Media fields accepted by the standalone player payload encoder.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PlayerReading {
    /// The device identifier.
    pub id: String,
    /// Normalized playback state.
    pub playback: PlaybackState,
    /// Volume as a `0.0..=1.0` fraction, when known.
    pub volume: Option<f64>,
    /// Mute flag, when known.
    pub muted: Option<bool>,
    /// Title of what is playing, sanitized.
    pub title: Option<String>,
    /// Artist of what is playing, sanitized.
    pub artist: Option<String>,
    /// Display name of the running application, sanitized.
    pub app: Option<String>,
    /// The running application's id, when one is running.
    pub source: Option<String>,
    /// The content id being played, when known.
    pub content_id: Option<String>,
    /// Its content type, when known.
    pub content_type: Option<String>,
    /// Playback position in seconds, when known.
    pub current_time: Option<f64>,
}

impl PlayerReading {
    fn clear_media(&mut self) {
        self.playback = PlaybackState::Idle;
        self.title = None;
        self.artist = None;
        self.content_id = None;
        self.content_type = None;
        self.current_time = None;
    }

    fn clear_session(&mut self) {
        self.clear_media();
        self.app = None;
        self.source = None;
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
enum ReceiverMedia {
    #[default]
    Unobserved,
    Observed(Box<PlayerReading>),
}

#[derive(Debug, Clone, PartialEq, Default)]
enum ReceiverConn {
    #[default]
    Configured,
    Connected {
        requests_issued: u64,
        sessions: BTreeMap<String, SessionRef>,
        announcement: Option<(AnnouncementId, Announcement)>,
    },
    Disconnected,
    ConnectFailed {
        consecutive_failures: NonZeroU64,
    },
}

/// Everything this adapter remembers about one receiver.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DeviceState {
    /// The device identifier.
    id: String,
    conn: ReceiverConn,
    media: ReceiverMedia,
    /// Frames this adapter read successfully from this receiver.
    pub frames_decoded: u64,
    /// Frames this adapter could not read from this receiver.
    pub frames_rejected: u64,
    /// Requests this receiver refused.
    pub invalid_requests: u64,
    /// Heartbeats this adapter sent to this receiver.
    pub heartbeats: u64,
}

impl DeviceState {
    /// Whether this receiver has a live socket.
    #[must_use]
    pub fn connected(&self) -> bool {
        matches!(self.conn, ReceiverConn::Connected { .. })
    }

    /// Last observed player fields. An untouched receiver has no player fact.
    #[must_use]
    pub fn reading(&self) -> Option<&PlayerReading> {
        match &self.media {
            ReceiverMedia::Unobserved => None,
            ReceiverMedia::Observed(reading) => Some(reading),
        }
    }

    /// Media sessions belonging to this connection, in transport order.
    pub fn sessions(&self) -> impl Iterator<Item = &SessionRef> {
        match &self.conn {
            ReceiverConn::Connected { sessions, .. } => Some(sessions.values()),
            _ => None,
        }
        .into_iter()
        .flatten()
    }

    fn announcing(&self) -> bool {
        matches!(
            self.conn,
            ReceiverConn::Connected {
                announcement: Some(_),
                ..
            }
        )
    }

    fn connect_failed(&mut self) {
        let consecutive_failures = match self.conn {
            ReceiverConn::ConnectFailed {
                consecutive_failures,
            } => consecutive_failures.saturating_add(1),
            _ => NonZeroU64::MIN,
        };
        self.conn = ReceiverConn::ConnectFailed {
            consecutive_failures,
        };
    }
}

/// Everything this adapter remembers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CastState {
    /// Receivers by identifier.
    devices: BTreeMap<String, DeviceState>,
    /// The last payload published per thing key, so an unchanged state publishes nothing.
    pub emitted: BTreeMap<String, Value>,
    /// Announcements started since the adapter began.
    pub announcements_started: u64,
    /// Announcements finished since the adapter began.
    pub announcements_finished: u64,
    /// Frames read successfully since the adapter began.
    pub frames_decoded: u64,
    /// Frames that could not be read since the adapter began.
    pub frames_rejected: u64,
    /// Requests a receiver refused since the adapter began.
    pub invalid_requests: u64,
    /// How many inputs have been folded in.
    pub steps: u64,
}

impl CastState {
    /// Receiver state keyed by configured id.
    #[must_use]
    pub fn devices(&self) -> &BTreeMap<String, DeviceState> {
        &self.devices
    }

    /// The token to retain when a start is accepted and return with its completion.
    #[must_use]
    pub fn active_announcement(&self, device: &str) -> Option<AnnouncementId> {
        match &self.devices.get(device)?.conn {
            ReceiverConn::Connected { announcement, .. } => announcement.as_ref().map(|a| a.0),
            _ => None,
        }
    }

    /// Only the current announcement may plan another load or restore.
    #[must_use]
    pub fn announcement_request_id(&self, device: &str, id: AnnouncementId) -> Option<u64> {
        (self.active_announcement(device) == Some(id)).then(|| next_request_id(self, device))
    }

    fn finish_announcement(
        &mut self,
        device: &str,
        id: AnnouncementId,
        outcome: RestoreOutcome,
        outputs: &mut Vec<CastOutput>,
    ) {
        let Some(ReceiverConn::Connected { announcement, .. }) =
            self.devices.get_mut(device).map(|entry| &mut entry.conn)
        else {
            return;
        };
        let Some((_, finished)) = announcement.take_if(|(active, _)| *active == id) else {
            return;
        };
        self.announcements_finished = self.announcements_finished.saturating_add(1);
        if let Ok(key) = device_key(device) {
            let phase = if outcome == RestoreOutcome::Failed {
                "failed"
            } else {
                "finished"
            };
            outputs.push(CastOutput::Delta(ThingDelta::Emit {
                key,
                schema: tag(ANNOUNCE_SCHEMA_TAG),
                payload: announce_payload(
                    &finished,
                    phase,
                    Some(outcome == RestoreOutcome::Restored),
                ),
            }));
        }
    }

    fn disconnect(
        &mut self,
        device: &str,
        outputs: &mut Vec<CastOutput>,
    ) -> Option<&mut DeviceState> {
        if let Some(id) = self.active_announcement(device) {
            self.finish_announcement(device, id, RestoreOutcome::Failed, outputs);
        }
        let entry = ensure_device(self, device)?;
        if entry.connected() {
            entry.conn = ReceiverConn::Disconnected;
            if let ReceiverMedia::Observed(reading) = &mut entry.media {
                reading.clear_session();
            }
        }
        Some(entry)
    }
}

/// One thing that happened, as a value.
#[derive(Debug, Clone, PartialEq)]
pub enum CastInput {
    /// The host configured this receiver, before any connection to it exists.
    ///
    /// A configured receiver is *known* but not *observed*: it can be planned for, and a request
    /// for it fails with "not connected" rather than "unknown thing", but it publishes no
    /// `media_player@1` fact until a receiver status actually says something about it.
    Configured {
        /// Device identifier.
        device: String,
    },
    /// A connection to a receiver was established.
    Connected {
        /// Device identifier.
        device: String,
    },
    /// A connection to a receiver ended.
    Disconnected {
        /// Device identifier.
        device: String,
    },
    /// A connection attempt failed.
    ConnectFailed {
        /// Device identifier.
        device: String,
    },
    /// One decoded frame arrived from a receiver.
    Frame {
        /// Device identifier.
        device: String,
        /// The decoded message.
        message: CastMessage,
    },
    /// A frame arrived whose envelope could not be decoded at all.
    FrameRejected {
        /// Device identifier.
        device: String,
    },
    /// The host sent a heartbeat.
    HeartbeatSent {
        /// Device identifier.
        device: String,
    },
    /// The host performed planned steps, so the request-id counter advances.
    RequestsIssued {
        /// Device identifier.
        device: String,
        /// How many steps were performed.
        count: u64,
    },
    /// An announcement took a receiver over.
    AnnouncementStarted {
        /// Device identifier.
        device: String,
        /// The announcement.
        announcement: Announcement,
    },
    /// An announcement released a receiver.
    AnnouncementFinished {
        /// Device identifier.
        device: String,
        /// Token assigned when this announcement started.
        id: AnnouncementId,
        /// Outcome of the announcement and optional restoration.
        outcome: RestoreOutcome,
    },
}

/// Validates a device identifier: one safe path segment.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the identifier is empty, over [`MAX_DEVICE_ID_BYTES`], or
/// carries a byte outside ASCII alphanumerics, `_`, `-` and `.`.
pub fn validate_device_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() {
        return Err(invalid_key(id, "device id must not be empty"));
    }
    if id.len() > MAX_DEVICE_ID_BYTES {
        return Err(invalid_key(id, "device id is over the length cap"));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(invalid_key(
            id,
            "device id may only contain ASCII alphanumerics, '_', '-' and '.'",
        ));
    }
    Ok(())
}

/// The thing key of one receiver.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the identifier is not one safe segment.
pub fn device_key(id: &str) -> Result<ThingKey, AlgebraError> {
    validate_device_id(id)?;
    ThingKey::new(format!("{DEVICE_KEY_PREFIX}/{id}"))
}

/// The thing key of this adapter's own status thing.
#[must_use]
pub fn status_key() -> ThingKey {
    ThingKey::new(STATUS_KEY).expect("static status key is valid")
}

/// The device identifier a key names, when it names one.
#[must_use]
pub fn device_id_of(key: &ThingKey) -> Option<&str> {
    let segments = key.segments();
    match segments.as_slice() {
        [prefix, id] if *prefix == DEVICE_KEY_PREFIX => Some(id),
        _ => None,
    }
}

/// Every device identifier in the state, in key order.
#[must_use]
pub fn device_ids(state: &CastState) -> Vec<String> {
    state.devices.keys().cloned().collect()
}

/// The next request id for one receiver.
///
/// Ids are monotonic within one receiver connection, so a plan and the frame it produced can be correlated in
/// a log without a clock or a random source.
#[must_use]
pub fn next_request_id(state: &CastState, device: &str) -> u64 {
    state
        .devices
        .get(device)
        .and_then(|entry| match entry.conn {
            ReceiverConn::Connected {
                requests_issued, ..
            } => Some(requests_issued.saturating_add(1)),
            _ => None,
        })
        .unwrap_or(1)
        .max(1)
}

/// The media session a transport command should address, when one is running.
#[must_use]
pub fn primary_session(device: &DeviceState) -> Option<SessionRef> {
    device.sessions().next().cloned()
}

/// The snapshot the state already holds for one receiver.
#[must_use]
pub fn snapshot_of(device: &DeviceState) -> PlaybackSnapshot {
    let Some(reading) = device.reading() else {
        return PlaybackSnapshot::default();
    };
    let capture = if device.sessions().next().is_some() {
        Capture::Session {
            playback: reading.playback,
            current_time: reading.current_time,
            content_id: reading.content_id.clone(),
            content_type: reading.content_type.clone(),
        }
    } else {
        Capture::NoSession
    };
    PlaybackSnapshot {
        capture,
        volume: reading.volume,
        muted: reading.muted,
    }
}

/// The input that reports an announcement taking a receiver over.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for an unsafe device identifier.
pub fn announcement_started_input(
    device: &str,
    announcement: &Announcement,
) -> Result<CastInput, AlgebraError> {
    validate_device_id(device)?;
    Ok(CastInput::AnnouncementStarted {
        device: device.to_owned(),
        announcement: announcement.clone(),
    })
}

/// The input that reports an announcement releasing a receiver.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for an unsafe device identifier.
pub fn announcement_finished_input(
    device: &str,
    id: AnnouncementId,
    outcome: RestoreOutcome,
) -> Result<CastInput, AlgebraError> {
    validate_device_id(device)?;
    Ok(CastInput::AnnouncementFinished {
        device: device.to_owned(),
        id,
        outcome,
    })
}

/// The `media_player@1` payload of one receiver.
///
/// Only the fields the schema documents are written, and a field the receiver never reported is
/// omitted rather than guessed at.
#[must_use]
pub fn device_payload(device: &PlayerReading) -> Value {
    json!(MediaPlayerState {
        state: device.playback,
        muted: device.muted.unwrap_or(false),
        volume: device.volume,
        title: device.title.clone(),
        artist: device.artist.clone(),
        app: device.app.clone(),
        source: device.source.clone(),
    }
    .normalized())
}

/// The `cast.announce@1` payload of one announcement lifecycle event.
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

/// The `cast.status@1` payload: counts and booleans this adapter computed for itself.
#[must_use]
pub fn status_payload(state: &CastState) -> Value {
    let connected = state
        .devices
        .values()
        .filter(|device| device.connected())
        .count();
    let sessions: usize = state
        .devices
        .values()
        .map(|device| device.sessions().count())
        .sum();
    let in_flight = state
        .devices
        .values()
        .filter(|device| device.announcing())
        .count();
    let failures: u64 = state
        .devices
        .values()
        .map(|device| match device.conn {
            ReceiverConn::ConnectFailed {
                consecutive_failures,
            } => consecutive_failures.get(),
            _ => 0,
        })
        .fold(0u64, u64::saturating_add);
    let attempted = state
        .devices
        .values()
        .any(|device| !matches!(device.conn, ReceiverConn::Configured));
    let last_connect_ok = attempted.then_some(failures == 0);

    json!({
        "devices": state.devices.len(),
        "connected_devices": connected,
        "sessions": sessions,
        "announcements_in_flight": in_flight,
        "announcements_started": state.announcements_started,
        "announcements_finished": state.announcements_finished,
        "frames_decoded": state.frames_decoded,
        "frames_rejected": state.frames_rejected,
        "invalid_requests": state.invalid_requests,
        "consecutive_failures": failures,
        "last_connect_ok": last_connect_ok,
        "degraded": failures > 0,
    })
}

/// The schemas a receiver thing advertises.
#[must_use]
pub fn device_schemas() -> Vec<SchemaTag> {
    vec![
        tag(MEDIA_PLAYER_SCHEMA_TAG),
        tag(ANNOUNCE_SCHEMA_TAG),
        tag(CONTROL_SCHEMA_TAG),
    ]
}

/// The schemas this adapter's status thing advertises.
#[must_use]
pub fn status_schemas() -> Vec<SchemaTag> {
    vec![tag(STATUS_SCHEMA_TAG)]
}

impl PureReducer for CastCodec {
    type State = CastState;
    type Input = CastInput;
    type Output = CastOutput;

    fn step(&self, state: &CastState, input: CastInput) -> (CastState, Vec<CastOutput>) {
        let mut next = state.clone();
        next.steps = next.steps.saturating_add(1);

        let mut touched: BTreeSet<String> = BTreeSet::new();
        let mut outputs: Vec<CastOutput> = Vec::new();

        match input {
            CastInput::Configured { device } => {
                // Deliberately not touched: a receiver nobody has heard from yet must not claim a
                // playback state. Only the status thing changes, so the bus can see that the
                // adapter knows about it.
                ensure_device(&mut next, &device);
            }
            CastInput::Connected { device } => {
                let request_id = 1u64;
                if let Some(entry) = next.disconnect(&device, &mut outputs) {
                    entry.conn = ReceiverConn::Connected {
                        requests_issued: request_id,
                        sessions: BTreeMap::new(),
                        announcement: None,
                    };
                    let mut reading = PlayerReading {
                        id: device.clone(),
                        ..PlayerReading::default()
                    };
                    if let Some(previous) = entry.reading() {
                        reading.volume = previous.volume;
                        reading.muted = previous.muted;
                    }
                    entry.media = ReceiverMedia::Observed(Box::new(reading));
                    touched.insert(device.clone());

                    // The handshake: open the two virtual connections a receiver expects, then
                    // ask for its status. Everything else follows from the status it answers
                    // with.
                    for (namespace, payload) in [
                        (
                            namespace::CONNECTION_NAMESPACE,
                            namespace::connect_payload(),
                        ),
                        (namespace::HEARTBEAT_NAMESPACE, namespace::connect_payload()),
                        (
                            namespace::RECEIVER_NAMESPACE,
                            namespace::get_status_payload(request_id),
                        ),
                    ] {
                        if let Ok(message) = namespace::message(
                            &self.sender_id,
                            namespace::DEFAULT_RECEIVER_ID,
                            namespace,
                            &payload,
                        ) {
                            outputs.push(CastOutput::Send(CastStep {
                                device: device.clone(),
                                message,
                            }));
                        }
                    }
                }
            }
            CastInput::Disconnected { device } => {
                next.disconnect(&device, &mut outputs);
                touched.insert(device);
            }
            CastInput::ConnectFailed { device } => {
                if let Some(entry) = next.disconnect(&device, &mut outputs) {
                    entry.connect_failed();
                }
                touched.insert(device);
            }
            CastInput::Frame { device, message } => {
                if !next
                    .devices
                    .get(&device)
                    .is_some_and(DeviceState::connected)
                {
                    return (next, outputs);
                }
                let parsed = message
                    .payload_text()
                    .map(|text| namespace::parse_event(&message.namespace, text));
                let event = match parsed {
                    Some(Ok(event)) => Some(event),
                    _ => None,
                };

                if let Some(event) = event {
                    next.frames_decoded = next.frames_decoded.saturating_add(1);
                    if let Some(entry) = next.devices.get_mut(&device) {
                        entry.frames_decoded = entry.frames_decoded.saturating_add(1);
                    }
                    apply_event(
                        &self.sender_id,
                        &mut next,
                        &device,
                        &message,
                        event,
                        &mut outputs,
                    );
                } else {
                    next.frames_rejected = next.frames_rejected.saturating_add(1);
                    if let Some(entry) = next.devices.get_mut(&device) {
                        entry.frames_rejected = entry.frames_rejected.saturating_add(1);
                    }
                }
                touched.insert(device);
            }
            CastInput::FrameRejected { device } => {
                ensure_device(&mut next, &device);
                next.frames_rejected = next.frames_rejected.saturating_add(1);
                if let Some(entry) = next.devices.get_mut(&device) {
                    entry.frames_rejected = entry.frames_rejected.saturating_add(1);
                }
                touched.insert(device);
            }
            CastInput::HeartbeatSent { device } => {
                if let Some(entry) = ensure_device(&mut next, &device) {
                    entry.heartbeats = entry.heartbeats.saturating_add(1);
                }
            }
            CastInput::RequestsIssued { device, count } => {
                if let Some(ReceiverConn::Connected {
                    requests_issued, ..
                }) = next.devices.get_mut(&device).map(|d| &mut d.conn)
                {
                    *requests_issued = requests_issued.saturating_add(count);
                }
            }
            CastInput::AnnouncementStarted {
                device,
                announcement,
            } => {
                let Some(generation) = next.announcements_started.checked_add(1) else {
                    return (next, outputs);
                };
                let Some(ReceiverConn::Connected {
                    announcement: slot, ..
                }) = next.devices.get_mut(&device).map(|d| &mut d.conn)
                else {
                    return (next, outputs);
                };
                if slot.is_some() {
                    return (next, outputs);
                }
                if let Ok(key) = device_key(&device) {
                    outputs.push(CastOutput::Delta(ThingDelta::Emit {
                        key,
                        schema: tag(ANNOUNCE_SCHEMA_TAG),
                        payload: announce_payload(&announcement, "started", None),
                    }));
                }
                *slot = Some((AnnouncementId(generation), announcement));
                next.announcements_started = generation;
                touched.insert(device);
            }
            CastInput::AnnouncementFinished {
                device,
                id,
                outcome,
            } => {
                next.finish_announcement(&device, id, outcome, &mut outputs);
                touched.insert(device);
            }
        }

        for id in &touched {
            let Ok(key) = device_key(id) else {
                continue;
            };
            let Some(payload) = next
                .devices
                .get(id)
                .and_then(DeviceState::reading)
                .map(device_payload)
            else {
                continue;
            };
            push_upsert(&mut next, &mut outputs, key, device_schemas(), payload);
        }

        let status = status_payload(&next);
        push_upsert(
            &mut next,
            &mut outputs,
            status_key(),
            status_schemas(),
            status,
        );

        (next, outputs)
    }
}

/// Applies one parsed event to the state and plans whatever it implies.
fn apply_event(
    sender: &str,
    next: &mut CastState,
    device: &str,
    message: &CastMessage,
    event: CastEvent,
    outputs: &mut Vec<CastOutput>,
) {
    match event {
        CastEvent::Ping => {
            // A receiver that pings expects an answer, or it drops the connection.
            if let Ok(reply) = namespace::message(
                sender,
                &message.source_id,
                namespace::HEARTBEAT_NAMESPACE,
                &namespace::pong_payload(),
            ) {
                outputs.push(CastOutput::Send(CastStep {
                    device: device.to_owned(),
                    message: reply,
                }));
            }
        }
        CastEvent::Connect | CastEvent::Pong | CastEvent::Unknown { .. } => {}
        CastEvent::Close => {
            next.disconnect(device, outputs);
        }
        CastEvent::ReceiverStatus(status) => {
            apply_receiver_status(sender, next, device, status, outputs);
        }
        CastEvent::MediaStatus(entries) => {
            apply_media_status(next, device, &message.source_id, entries);
        }
        CastEvent::InvalidRequest { .. } => {
            next.invalid_requests = next.invalid_requests.saturating_add(1);
            if let Some(entry) = next.devices.get_mut(device) {
                entry.invalid_requests = entry.invalid_requests.saturating_add(1);
            }
        }
    }
}

/// Folds a receiver status into one receiver and connects to any session it introduces.
fn apply_receiver_status(
    sender: &str,
    next: &mut CastState,
    device: &str,
    status: ReceiverStatus,
    outputs: &mut Vec<CastOutput>,
) {
    let Some(DeviceState {
        conn:
            ReceiverConn::Connected {
                requests_issued,
                sessions: known,
                ..
            },
        media: ReceiverMedia::Observed(entry),
        ..
    }) = next.devices.get_mut(device)
    else {
        return;
    };

    let mut sessions: BTreeMap<String, SessionRef> = BTreeMap::new();
    let mut app: Option<String> = None;
    let mut source: Option<String> = None;
    for application in status.applications.iter().take(MAX_SESSIONS) {
        // The idle screen is not an application a household is using, and an application that
        // does not speak the media namespace cannot play anything.
        if application.is_idle_screen || !application.speaks_media() {
            continue;
        }
        sessions.insert(
            application.transport_id.clone(),
            SessionRef {
                transport_id: application.transport_id.clone(),
                session_id: application.session_id.clone(),
                app_id: application.app_id.clone(),
                media_session_id: None,
            },
        );
        if app.is_none() {
            app = application.display_name.clone();
        }
        if source.is_none() {
            source = Some(application.app_id.clone());
        }
    }

    let fresh: Vec<SessionRef> = sessions
        .values()
        .filter(|session| !known.contains_key(&session.transport_id))
        .cloned()
        .collect();

    let mut request_id = *requests_issued;

    for session in &fresh {
        request_id = request_id.saturating_add(1).max(1);
        if let Ok(connect) = namespace::message(
            sender,
            &session.transport_id,
            namespace::CONNECTION_NAMESPACE,
            &namespace::connect_payload(),
        ) {
            outputs.push(CastOutput::Send(CastStep {
                device: device.to_owned(),
                message: connect,
            }));
        }
        if let Ok(get_status) = namespace::message(
            sender,
            &session.transport_id,
            namespace::MEDIA_NAMESPACE,
            &namespace::media_get_status_payload(request_id),
        ) {
            outputs.push(CastOutput::Send(CastStep {
                device: device.to_owned(),
                message: get_status,
            }));
        }
    }

    if let Some(volume) = status.volume {
        if let Some(level) = volume.level {
            entry.volume = Some(level);
        }
        if let Some(muted) = volume.muted {
            entry.muted = Some(muted);
        }
    }
    *requests_issued = request_id;
    if sessions.is_empty() {
        entry.clear_session();
    } else {
        if !sessions.keys().any(|id| known.contains_key(id)) {
            entry.clear_media();
        }
        entry.app = app;
        entry.source = source;
    }
    *known = sessions;
}

/// Folds the first entry of a media status into one receiver.
fn apply_media_status(
    next: &mut CastState,
    device: &str,
    source_id: &str,
    entries: Vec<MediaStatusEntry>,
) {
    let Some(DeviceState {
        conn: ReceiverConn::Connected { sessions, .. },
        media: ReceiverMedia::Observed(entry),
        ..
    }) = next.devices.get_mut(device)
    else {
        return;
    };
    let Some(session) = sessions.get_mut(source_id) else {
        return;
    };
    let Some(status) = entries.into_iter().next() else {
        entry.clear_media();
        return;
    };

    if let Some(word) = status.player_state.as_deref() {
        entry.playback = PlaybackState::from_vendor_word(word);
    }
    if let Some(media_session_id) = status.media_session_id {
        session.media_session_id = Some(media_session_id);
    }
    if let Some(current_time) = status.current_time {
        entry.current_time = Some(current_time);
    }
    if status.content_id.is_some() {
        entry.content_id = status.content_id;
    }
    if status.content_type.is_some() {
        entry.content_type = status.content_type;
    }
    if status.title.is_some() {
        entry.title = status.title;
    }
    if status.artist.is_some() {
        entry.artist = status.artist;
    }
    if let Some(volume) = status.volume {
        if let Some(level) = volume.level {
            entry.volume = Some(level);
        }
        if let Some(muted) = volume.muted {
            entry.muted = Some(muted);
        }
    }
}

/// Returns the receiver's state, creating it when the budget allows.
fn ensure_device<'a>(state: &'a mut CastState, id: &str) -> Option<&'a mut DeviceState> {
    if !state.devices.contains_key(id) {
        if validate_device_id(id).is_err() || state.devices.len() >= MAX_DEVICES {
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

/// Pushes an upsert only when the payload differs from what was last published.
fn push_upsert(
    state: &mut CastState,
    outputs: &mut Vec<CastOutput>,
    key: ThingKey,
    schemas: Vec<SchemaTag>,
    payload: Value,
) {
    if state.emitted.get(key.as_str()) == Some(&payload) {
        return;
    }
    state
        .emitted
        .insert(key.as_str().to_owned(), payload.clone());
    outputs.push(CastOutput::Delta(ThingDelta::Upsert {
        key,
        schemas,
        state: payload,
    }));
}

/// Looks a receiver up by thing key.
fn known_device<'a>(state: &'a CastState, key: &ThingKey) -> Result<&'a DeviceState, AlgebraError> {
    let id = device_id_of(key).ok_or_else(|| unknown(key))?;
    state.devices.get(id).ok_or_else(|| unknown(key))
}

/// The media session a transport command must address.
fn session_of(device: &DeviceState) -> Result<&SessionRef, AlgebraError> {
    device.sessions().next().ok_or_else(|| {
        unsupported("no media session is running on this receiver; launch an application first")
    })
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
    use wrath_adapter_media::schema::sanitize_text;

    const DEVICE: &str = "abc123";

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key is valid")
    }

    fn connected_state() -> CastState {
        CastCodec::new()
            .step(
                &CastState::default(),
                CastInput::Connected {
                    device: DEVICE.into(),
                },
            )
            .0
    }

    fn receiver_status(volume: f64, muted: bool, with_session: bool) -> CastMessage {
        let applications = if with_session {
            json!([{
                "appId": "CC1AD845",
                "displayName": "Default Media Receiver",
                "transportId": "web-1",
                "sessionId": "s-1",
                "namespaces": [{ "name": "urn:x-cast:com.google.cast.media" }]
            }])
        } else {
            json!([])
        };
        let payload = json!({
            "type": "RECEIVER_STATUS",
            "status": { "volume": { "level": volume, "muted": muted }, "applications": applications }
        });
        namespace::message(
            namespace::DEFAULT_RECEIVER_ID,
            namespace::DEFAULT_SENDER_ID,
            namespace::RECEIVER_NAMESPACE,
            &payload,
        )
        .expect("message builds")
    }

    fn media_status(player_state: &str, content_id: &str) -> CastMessage {
        let payload = json!({
            "type": "MEDIA_STATUS",
            "status": [{
                "mediaSessionId": 7,
                "playerState": player_state,
                "currentTime": 12.5,
                "media": {
                    "contentId": content_id,
                    "contentType": "audio/mpeg",
                    "metadata": { "title": "Example Track", "artist": "Example Artist" }
                }
            }]
        });
        namespace::message(
            "web-1",
            namespace::DEFAULT_SENDER_ID,
            namespace::MEDIA_NAMESPACE,
            &payload,
        )
        .expect("message builds")
    }

    /// A state with one connected receiver that has a media session and is playing something.
    fn playing_state() -> CastState {
        let codec = CastCodec::new();
        let mut state = CastState::default();
        for input in [
            CastInput::Connected {
                device: DEVICE.to_owned(),
            },
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.25, false, true),
            },
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: media_status("PLAYING", "http://192.168.1.10/a.mp3"),
            },
        ] {
            let (next, _outputs) = codec.step(&state, input);
            state = next;
        }
        state
    }

    fn deltas(outputs: &[CastOutput]) -> Vec<&ThingDelta> {
        outputs.iter().filter_map(CastOutput::delta).collect()
    }

    fn steps(outputs: &[CastOutput]) -> Vec<&CastStep> {
        outputs.iter().filter_map(CastOutput::step).collect()
    }

    #[test]
    fn a_connection_plans_the_handshake_and_nothing_else() {
        let codec = CastCodec::new();
        let (state, outputs) = codec.step(
            &CastState::default(),
            CastInput::Connected {
                device: DEVICE.to_owned(),
            },
        );

        let planned = steps(&outputs);
        assert_eq!(planned.len(), 3);
        assert_eq!(
            planned[0].message.namespace,
            namespace::CONNECTION_NAMESPACE
        );
        assert_eq!(
            planned[0].message.destination_id,
            namespace::DEFAULT_RECEIVER_ID
        );
        assert_eq!(planned[1].message.namespace, namespace::HEARTBEAT_NAMESPACE);
        assert_eq!(planned[2].message.namespace, namespace::RECEIVER_NAMESPACE);
        assert!(planned[2]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("GET_STATUS") && text.contains("\"requestId\":1")));
        assert!(state.devices[DEVICE].connected());
        assert!(state.devices[DEVICE].reading().is_some());
    }

    #[test]
    fn a_receiver_status_becomes_a_player_fact_and_connects_to_a_new_session() {
        let codec = CastCodec::new();
        let (state, outputs) = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.42, true, true),
            },
        );

        let device = state.devices[DEVICE].reading().unwrap();
        assert_eq!(device.volume, Some(0.42));
        assert_eq!(device.muted, Some(true));
        assert_eq!(state.devices[DEVICE].sessions().count(), 1);
        assert_eq!(device.app.as_deref(), Some("Default Media Receiver"));
        assert_eq!(device.source.as_deref(), Some("CC1AD845"));

        let planned = steps(&outputs);
        assert_eq!(
            planned.len(),
            2,
            "connect to the session, then ask what it plays"
        );
        assert_eq!(
            planned[0].message.namespace,
            namespace::CONNECTION_NAMESPACE
        );
        assert_eq!(planned[0].message.destination_id, "web-1");
        assert_eq!(planned[1].message.namespace, namespace::MEDIA_NAMESPACE);
        assert_eq!(planned[1].message.destination_id, "web-1");

        let player = deltas(&outputs)
            .into_iter()
            .find(|delta| delta.key().as_str() == "devices/abc123")
            .expect("a player delta");
        let ThingDelta::Upsert { state, schemas, .. } = player else {
            panic!("expected an upsert");
        };
        assert_eq!(state["volume"], 0.42);
        assert_eq!(state["muted"], true);
        assert_eq!(state["state"], "idle");
        assert_eq!(schemas.len(), 3);
    }

    #[test]
    fn a_session_that_was_already_known_is_not_connected_to_twice() {
        let codec = CastCodec::new();
        let mut state = connected_state();
        let (next, first) = codec.step(
            &state,
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.5, false, true),
            },
        );
        state = next;
        assert_eq!(steps(&first).len(), 2);

        let (next, second) = codec.step(
            &state,
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.5, false, true),
            },
        );
        assert!(steps(&second).is_empty(), "no duplicate virtual connection");
        assert_eq!(next.devices[DEVICE].sessions().count(), 1);
    }

    #[test]
    fn disconnect_fails_the_announcement_and_fences_late_frames_and_completions() {
        let codec = CastCodec::new();
        let announcement = Announcement {
            kind: AnnounceKind::Tts,
            uri: "http://192.168.1.10/a.wav".into(),
            content_type: DEFAULT_CONTENT_TYPE.into(),
            volume: 0.8,
            duration_ms: 1000,
            restore: true,
        };
        let (state, _) = codec.step(
            &playing_state(),
            announcement_started_input(DEVICE, &announcement).unwrap(),
        );
        let first = state.active_announcement(DEVICE).unwrap();
        for input in [
            CastInput::Frame {
                device: DEVICE.into(),
                message: namespace::message(
                    namespace::DEFAULT_RECEIVER_ID,
                    namespace::DEFAULT_SENDER_ID,
                    namespace::CONNECTION_NAMESPACE,
                    &namespace::close_payload(),
                )
                .unwrap(),
            },
            CastInput::Disconnected {
                device: DEVICE.into(),
            },
            CastInput::ConnectFailed {
                device: DEVICE.into(),
            },
        ] {
            let (state, outputs) = codec.step(&state, input);
            assert_eq!(state.announcements_finished, 1);
            assert!(deltas(&outputs).into_iter().any(|delta| matches!(
                delta,
                ThingDelta::Emit { schema, payload, .. }
                    if schema.as_str() == ANNOUNCE_SCHEMA_TAG
                        && payload["phase"] == "failed" && payload["restored"] == false
            )));
            let (state, writes) = codec.step(
                &state,
                CastInput::Frame {
                    device: DEVICE.into(),
                    message: receiver_status(0.9, true, true),
                },
            );
            assert!(steps(&writes).is_empty());
            assert_eq!(status_payload(&state)["announcements_in_flight"], 0);
            assert!(primary_session(&state.devices[DEVICE]).is_none());
            assert_eq!(
                snapshot_of(&state.devices[DEVICE]).capture,
                Capture::NoSession
            );
            let (state, _) = codec.step(
                &state,
                CastInput::Connected {
                    device: DEVICE.into(),
                },
            );
            assert!(!state.devices[DEVICE].announcing());
            assert_eq!(state.devices[DEVICE].sessions().count(), 0);

            // Even identical requests must be distinct when the first handler wakes.
            let (state, _) = codec.step(
                &state,
                announcement_started_input(DEVICE, &announcement).unwrap(),
            );
            let second = state.active_announcement(DEVICE).unwrap();
            assert!(second > first);
            assert_eq!(state.announcement_request_id(DEVICE, first), None);
            let (state, stale) = codec.step(
                &state,
                announcement_finished_input(DEVICE, first, RestoreOutcome::Restored).unwrap(),
            );
            assert!(stale.is_empty());
            assert_eq!(state.active_announcement(DEVICE), Some(second));
            assert!(state.announcement_request_id(DEVICE, second).is_some());
            assert_eq!(state.announcements_started, 2);
            assert_eq!(state.announcements_finished, 1);
            let (state, _) = codec.step(
                &state,
                announcement_finished_input(DEVICE, second, RestoreOutcome::Restored).unwrap(),
            );
            assert_eq!(state.announcements_finished, 2);
            assert_eq!(state.active_announcement(DEVICE), None);
        }
    }

    #[test]
    fn disconnect_and_last_application_close_clear_media() {
        let codec = CastCodec::new();
        for input in [
            CastInput::Disconnected {
                device: DEVICE.into(),
            },
            CastInput::Frame {
                device: DEVICE.into(),
                message: receiver_status(0.25, false, false),
            },
        ] {
            let (next, _) = codec.step(&playing_state(), input);
            let entry = next.devices[DEVICE].reading().unwrap();
            assert_eq!(
                device_payload(entry),
                json!({"state":"idle","volume":0.25,"muted":false})
            );
            assert!(
                entry.content_id.is_none()
                    && entry.content_type.is_none()
                    && entry.current_time.is_none()
            );
        }
    }

    #[test]
    fn a_media_status_becomes_the_normalized_player_state() {
        let state = playing_state();
        let device = state.devices[DEVICE].reading().unwrap();
        assert_eq!(device.playback, PlaybackState::Playing);
        assert_eq!(device.title.as_deref(), Some("Example Track"));
        assert_eq!(device.artist.as_deref(), Some("Example Artist"));
        assert_eq!(
            device.content_id.as_deref(),
            Some("http://192.168.1.10/a.mp3")
        );
        assert_eq!(device.current_time, Some(12.5));
        assert_eq!(
            state.devices[DEVICE]
                .sessions()
                .next()
                .unwrap()
                .media_session_id,
            Some(7),
            "the media session id is recorded on the session the frame came from"
        );

        let payload = device_payload(device);
        assert_eq!(payload["state"], "playing");
        assert_eq!(payload["volume"], 0.25);
        assert_eq!(payload["title"], "Example Track");
        assert_eq!(payload["app"], "Default Media Receiver");
    }

    #[test]
    fn a_ping_is_answered_and_a_pong_is_not() {
        let codec = CastCodec::new();
        let ping = namespace::message(
            namespace::DEFAULT_RECEIVER_ID,
            namespace::DEFAULT_SENDER_ID,
            namespace::HEARTBEAT_NAMESPACE,
            &namespace::ping_payload(),
        )
        .expect("ping builds");

        let (_state, outputs) = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: ping,
            },
        );
        let planned = steps(&outputs);
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].message.namespace, namespace::HEARTBEAT_NAMESPACE);
        assert_eq!(
            planned[0].message.destination_id,
            namespace::DEFAULT_RECEIVER_ID
        );
        assert_eq!(
            planned[0].message.payload_text(),
            Some(r#"{"type":"PONG"}"#)
        );

        let pong = namespace::message(
            namespace::DEFAULT_RECEIVER_ID,
            namespace::DEFAULT_SENDER_ID,
            namespace::HEARTBEAT_NAMESPACE,
            &namespace::pong_payload(),
        )
        .expect("pong builds");
        let (_state, outputs) = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: pong,
            },
        );
        assert!(steps(&outputs).is_empty());
    }

    #[test]
    fn unreadable_frames_are_counted_and_change_nothing_else() {
        let codec = CastCodec::new();
        let garbage = namespace::message(
            namespace::DEFAULT_RECEIVER_ID,
            namespace::DEFAULT_SENDER_ID,
            namespace::RECEIVER_NAMESPACE,
            &json!({ "type": "RECEIVER_STATUS" }),
        )
        .expect("message builds");

        let (state, outputs) = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: garbage,
            },
        );
        assert_eq!(state.frames_rejected, 1);
        assert_eq!(state.devices[DEVICE].frames_rejected, 1);
        assert!(steps(&outputs).is_empty());

        let binary = CastMessage::binary(
            namespace::DEFAULT_RECEIVER_ID,
            namespace::DEFAULT_SENDER_ID,
            namespace::RECEIVER_NAMESPACE,
            vec![0x00, 0x01],
        )
        .expect("binary builds");
        let (state, _outputs) = codec.step(
            &state,
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: binary,
            },
        );
        assert_eq!(
            state.frames_rejected, 2,
            "a binary payload is not readable json"
        );

        let (state, _outputs) = codec.step(
            &state,
            CastInput::FrameRejected {
                device: DEVICE.to_owned(),
            },
        );
        assert_eq!(state.frames_rejected, 3);
        assert_eq!(state.frames_decoded, 0);
    }

    #[test]
    fn a_forged_status_on_the_wrong_namespace_changes_nothing() {
        let codec = CastCodec::new();
        let forged = namespace::message(
            "web-1",
            namespace::DEFAULT_SENDER_ID,
            namespace::MEDIA_NAMESPACE,
            &json!({
                "type": "RECEIVER_STATUS",
                "status": { "volume": { "level": 1.0, "muted": false } }
            }),
        )
        .expect("message builds");

        let (state, outputs) = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: forged,
            },
        );
        assert_eq!(state.devices[DEVICE].reading().unwrap().volume, None);
        assert!(steps(&outputs).is_empty());
        assert_eq!(
            state.frames_decoded, 1,
            "it was a readable frame, just not state"
        );
    }

    #[test]
    fn an_invalid_request_is_counted_and_a_refused_device_id_never_becomes_a_thing() {
        let codec = CastCodec::new();
        let refusal = namespace::message(
            namespace::DEFAULT_RECEIVER_ID,
            namespace::DEFAULT_SENDER_ID,
            namespace::RECEIVER_NAMESPACE,
            &json!({ "type": "INVALID_REQUEST", "reason": "bad app" }),
        )
        .expect("message builds");
        let (state, _outputs) = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: refusal,
            },
        );
        assert_eq!(state.invalid_requests, 1);
        assert_eq!(state.devices[DEVICE].invalid_requests, 1);

        let (state, _outputs) = codec.step(
            &state,
            CastInput::Connected {
                device: "../etc".to_owned(),
            },
        );
        assert!(
            !state.devices.contains_key("../etc"),
            "a refused identifier never becomes a device"
        );
        assert_eq!(state.devices.len(), 1, "only the safe receiver is tracked");
    }

    #[test]
    fn the_device_budget_is_enforced() {
        let codec = CastCodec::new();
        let mut state = CastState::default();
        for index in 0..MAX_DEVICES {
            let (next, _outputs) = codec.step(
                &state,
                CastInput::Connected {
                    device: format!("device-{index}"),
                },
            );
            state = next;
        }
        assert_eq!(state.devices.len(), MAX_DEVICES);

        let (state, _outputs) = codec.step(
            &state,
            CastInput::Connected {
                device: "one-too-many".to_owned(),
            },
        );
        assert_eq!(state.devices.len(), MAX_DEVICES);
        assert!(!state.devices.contains_key("one-too-many"));
    }

    #[test]
    fn an_unchanged_payload_publishes_nothing() {
        let codec = CastCodec::new();
        let mut state = connected_state();
        let (next, first) = codec.step(
            &state,
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.5, false, false),
            },
        );
        state = next;
        assert!(deltas(&first)
            .iter()
            .any(|delta| delta.key().as_str() == "devices/abc123"));

        let (next, second) = codec.step(
            &state,
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.5, false, false),
            },
        );
        assert!(
            !deltas(&second)
                .iter()
                .any(|delta| delta.key().as_str() == "devices/abc123"),
            "the same receiver state must not publish again: {:?}",
            deltas(&second)
        );
        assert_eq!(next.frames_decoded, 2);
    }

    #[test]
    fn connection_health_is_visible_in_the_status_thing() {
        let codec = CastCodec::new();
        let mut state = CastState::default();
        for input in [
            CastInput::ConnectFailed {
                device: DEVICE.to_owned(),
            },
            CastInput::ConnectFailed {
                device: DEVICE.to_owned(),
            },
        ] {
            let (next, _outputs) = codec.step(&state, input);
            state = next;
        }
        let status = status_payload(&state);
        assert_eq!(status["consecutive_failures"], 2);
        assert_eq!(status["degraded"], true);
        assert_eq!(status["last_connect_ok"], false);
        assert_eq!(status["connected_devices"], 0);

        let (state, _outputs) = codec.step(
            &state,
            CastInput::Connected {
                device: DEVICE.to_owned(),
            },
        );
        let status = status_payload(&state);
        assert_eq!(status["consecutive_failures"], 0);
        assert_eq!(status["degraded"], false);
        assert_eq!(status["last_connect_ok"], true);
        assert_eq!(status["connected_devices"], 1);

        for input in [
            CastInput::Disconnected {
                device: DEVICE.into(),
            },
            CastInput::Frame {
                device: DEVICE.into(),
                message: namespace::message(
                    namespace::DEFAULT_RECEIVER_ID,
                    namespace::DEFAULT_SENDER_ID,
                    namespace::CONNECTION_NAMESPACE,
                    &json!({"type": "CLOSE"}),
                )
                .unwrap(),
            },
        ] {
            let (closed, outputs) = codec.step(&state, input);
            let status = deltas(&outputs)
                .into_iter()
                .find_map(|delta| match delta {
                    ThingDelta::Upsert { key, state, .. } if key.as_str() == STATUS_KEY => {
                        Some(state)
                    }
                    _ => None,
                })
                .expect("closing a socket publishes the updated connection count");
            assert_eq!(status["connected_devices"], 0);
            assert_eq!(status["consecutive_failures"], 0);
            assert_eq!(status["degraded"], false);
            assert_eq!(status["last_connect_ok"], true);

            let (failed, _) = codec.step(
                &closed,
                CastInput::ConnectFailed {
                    device: DEVICE.into(),
                },
            );
            let status = status_payload(&failed);
            assert_eq!(status["consecutive_failures"], 1);
            assert_eq!(status["degraded"], true);
            assert_eq!(status["last_connect_ok"], false);
        }
        assert_eq!(
            status_payload(&CastState::default())["last_connect_ok"],
            Value::Null
        );
    }

    #[test]
    fn a_media_command_becomes_the_planned_message() {
        let codec = CastCodec::new();
        let state = playing_state();
        let device_key = key("devices/abc123");

        let plan = codec
            .plan_media_command(&state, &device_key, &MediaCommand::Pause)
            .expect("pause plans");
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].message.namespace, namespace::MEDIA_NAMESPACE);
        assert_eq!(plan[0].message.destination_id, "web-1");
        assert!(plan[0]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("\"PAUSE\"")));

        let plan = codec
            .plan_media_command(
                &state,
                &device_key,
                &MediaCommand::SetVolume { volume: 0.5 },
            )
            .expect("volume plans");
        assert_eq!(plan[0].message.namespace, namespace::RECEIVER_NAMESPACE);
        assert!(plan[0]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("\"level\":0.5")));

        let plan = codec
            .plan_media_command(&state, &device_key, &MediaCommand::Mute)
            .expect("mute plans");
        assert!(plan[0]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("\"muted\":true")));
    }

    #[test]
    fn a_media_command_the_adapter_cannot_express_is_refused() {
        let codec = CastCodec::new();
        let state = playing_state();
        let device_key = key("devices/abc123");

        for command in [
            MediaCommand::Next,
            MediaCommand::Previous,
            MediaCommand::SelectSource {
                source: "hdmi-1".to_owned(),
            },
        ] {
            assert!(
                codec
                    .plan_media_command(&state, &device_key, &command)
                    .is_err(),
                "{command:?} must be refused"
            );
        }
        assert!(codec
            .plan_media_command(
                &state,
                &device_key,
                &MediaCommand::SetVolume { volume: 1.5 }
            )
            .is_err());
        assert!(codec
            .plan_media_command(&state, &key("devices/nope"), &MediaCommand::Play)
            .is_err());
        assert!(codec
            .plan_media_command(&state, &key("status"), &MediaCommand::Play)
            .is_err());
    }

    #[test]
    fn a_transport_command_without_a_session_is_refused() {
        let codec = CastCodec::new();
        let mut state = connected_state();
        let (next, _outputs) = codec.step(
            &state,
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.5, false, false),
            },
        );
        state = next;

        assert!(codec
            .plan_media_command(&state, &key("devices/abc123"), &MediaCommand::Play)
            .is_err());
        // Volume is receiver-wide, so it still works.
        assert!(codec
            .plan_media_command(
                &state,
                &key("devices/abc123"),
                &MediaCommand::SetVolume { volume: 0.5 }
            )
            .is_ok());
    }

    #[test]
    fn control_commands_are_validated_per_action() {
        let seek = ControlCommand {
            action: "seek".to_owned(),
            position_secs: Some(90.0),
            uri: None,
            content_type: None,
            app_id: None,
            session_id: None,
        };
        assert_eq!(
            seek.validated(&[]).expect("seek"),
            ControlAction::Seek {
                position_secs: 90.0
            }
        );

        let load = ControlCommand {
            action: "load".to_owned(),
            position_secs: None,
            uri: Some("http://192.168.1.10/a.mp3".to_owned()),
            content_type: Some("audio/mpeg".to_owned()),
            app_id: None,
            session_id: None,
        };
        assert_eq!(
            load.validated(&[]).expect("load"),
            ControlAction::Load {
                uri: "http://192.168.1.10/a.mp3".to_owned(),
                content_type: "audio/mpeg".to_owned(),
            }
        );

        let launch = ControlCommand {
            action: "launch_app".to_owned(),
            position_secs: None,
            uri: None,
            content_type: None,
            app_id: Some("CC1AD845".to_owned()),
            session_id: None,
        };
        assert_eq!(
            launch.validated(&[]).expect("launch"),
            ControlAction::LaunchApp {
                app_id: "CC1AD845".to_owned()
            }
        );

        let stop = ControlCommand {
            action: "stop_app".to_owned(),
            position_secs: None,
            uri: None,
            content_type: None,
            app_id: None,
            session_id: Some("s-1".to_owned()),
        };
        assert_eq!(
            stop.validated(&[]).expect("stop"),
            ControlAction::StopApp {
                session_id: "s-1".to_owned()
            }
        );
    }

    #[test]
    fn a_control_command_with_the_wrong_parameters_is_refused() {
        let base = ControlCommand {
            action: "seek".to_owned(),
            position_secs: Some(1.0),
            uri: None,
            content_type: None,
            app_id: None,
            session_id: None,
        };

        let mut wrong = base.clone();
        wrong.uri = Some("http://192.168.1.10/a.mp3".to_owned());
        assert!(wrong.validated(&[]).is_err());

        let mut missing = base.clone();
        missing.position_secs = None;
        assert!(missing.validated(&[]).is_err());

        for bad in [-1.0, f64::NAN, f64::INFINITY, MAX_SEEK_SECS + 1.0] {
            let mut out_of_range = base.clone();
            out_of_range.position_secs = Some(bad);
            assert!(
                out_of_range.validated(&[]).is_err(),
                "{bad} must be refused"
            );
        }

        let mut unknown = base.clone();
        unknown.action = "explode".to_owned();
        assert!(unknown.validated(&[]).is_err());

        let mut long = base.clone();
        long.action = "a".repeat(MAX_ACTION_WORD_BYTES + 1);
        assert!(long.validated(&[]).is_err());

        let public = ControlCommand {
            action: "load".to_owned(),
            position_secs: None,
            uri: Some("http://8.8.8.8/a.mp3".to_owned()),
            content_type: None,
            app_id: None,
            session_id: None,
        };
        assert!(public.validated(&[]).is_err());
        assert!(public.validated(&["8.8.8.8".to_owned()]).is_ok());

        let refused_app = ControlCommand {
            action: "launch_app".to_owned(),
            position_secs: None,
            uri: None,
            content_type: None,
            app_id: Some("../etc".to_owned()),
            session_id: None,
        };
        assert!(refused_app.validated(&[]).is_err());
    }

    #[test]
    fn a_control_command_becomes_the_planned_message() {
        let codec = CastCodec::new();
        let state = playing_state();
        let device_key = key("devices/abc123");

        let plan = codec
            .plan_control(
                &state,
                &device_key,
                &ControlCommand {
                    action: "seek".to_owned(),
                    position_secs: Some(90.0),
                    uri: None,
                    content_type: None,
                    app_id: None,
                    session_id: None,
                },
                &[],
            )
            .expect("seek plans");
        assert_eq!(plan[0].message.destination_id, "web-1");
        assert!(plan[0]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("\"currentTime\":90.0")));

        let plan = codec
            .plan_control(
                &state,
                &device_key,
                &ControlCommand {
                    action: "launch_app".to_owned(),
                    position_secs: None,
                    uri: None,
                    content_type: None,
                    app_id: Some("CC1AD845".to_owned()),
                    session_id: None,
                },
                &[],
            )
            .expect("launch plans");
        assert_eq!(plan[0].message.namespace, namespace::RECEIVER_NAMESPACE);
    }

    #[test]
    fn an_announcement_is_validated_before_anything_is_planned() {
        let command = AnnounceCommand {
            action: "announce".to_owned(),
            uri: "http://192.168.1.10:8080/announce.wav".to_owned(),
            content_type: None,
            kind: Some(AnnounceKind::Doorbell),
            volume: Some(0.8),
            duration_ms: Some(1_000),
            restore: None,
        };
        let announcement = command.validated(&[]).expect("valid");
        assert_eq!(announcement.kind, AnnounceKind::Doorbell);
        assert_eq!(announcement.volume, 0.8);
        assert_eq!(announcement.content_type, DEFAULT_CONTENT_TYPE);
        assert!(announcement.restore);

        for bad in [
            AnnounceCommand {
                action: "play".to_owned(),
                ..command.clone()
            },
            AnnounceCommand {
                uri: "http://8.8.8.8/a.wav".to_owned(),
                ..command.clone()
            },
            AnnounceCommand {
                uri: "http://169.254.169.254/latest/meta-data".to_owned(),
                ..command.clone()
            },
            AnnounceCommand {
                volume: Some(1.5),
                ..command.clone()
            },
            AnnounceCommand {
                volume: Some(f64::NAN),
                ..command.clone()
            },
            AnnounceCommand {
                duration_ms: Some(10),
                ..command.clone()
            },
            AnnounceCommand {
                duration_ms: Some(MAX_ANNOUNCE_MS + 1),
                ..command.clone()
            },
            AnnounceCommand {
                content_type: Some("nonsense".to_owned()),
                ..command.clone()
            },
        ] {
            assert!(bad.validated(&[]).is_err(), "{bad:?} must be refused");
        }

        let defaults = AnnounceCommand {
            action: "announce".to_owned(),
            uri: "http://192.168.1.10/a.wav".to_owned(),
            content_type: None,
            kind: None,
            volume: None,
            duration_ms: None,
            restore: None,
        }
        .validated(&[])
        .expect("defaults");
        assert_eq!(defaults.volume, DEFAULT_ANNOUNCE_VOLUME);
        assert_eq!(defaults.duration_ms, DEFAULT_ANNOUNCE_MS);
        assert_eq!(defaults.kind, AnnounceKind::Tts);
    }

    #[test]
    fn an_announcement_launches_a_session_when_there_is_none() {
        let codec = CastCodec::new();
        let mut state = connected_state();
        let (next, _outputs) = codec.step(
            &state,
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.2, true, false),
            },
        );
        state = next;

        let plan = codec
            .plan_announce(
                &state,
                &key("devices/abc123"),
                &AnnounceCommand {
                    action: "announce".to_owned(),
                    uri: "http://192.168.1.10:8080/announce.wav".to_owned(),
                    content_type: None,
                    kind: None,
                    volume: Some(0.8),
                    duration_ms: Some(1_000),
                    restore: Some(true),
                },
                &[],
            )
            .expect("plans");

        assert!(plan.waits_for_session());
        assert_eq!(plan.prepare_steps.len(), 2);
        assert!(
            plan.prepare_steps[0]
                .message
                .payload_text()
                .is_some_and(
                    |text| text.contains("\"level\":0.8") && text.contains("\"muted\":false")
                )
        );
        assert!(plan.prepare_steps[1]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("\"LAUNCH\"")));
        assert!(!matches!(plan.snapshot.capture, Capture::Session { .. }));
        assert_eq!(plan.snapshot.volume, Some(0.2));
        assert_eq!(plan.snapshot.muted, Some(true));
    }

    #[test]
    fn an_announcement_uses_a_running_session_when_there_is_one() {
        let codec = CastCodec::new();
        let state = playing_state();
        let plan = codec
            .plan_announce(
                &state,
                &key("devices/abc123"),
                &AnnounceCommand {
                    action: "announce".to_owned(),
                    uri: "http://192.168.1.10:8080/announce.wav".to_owned(),
                    content_type: Some("audio/wav".to_owned()),
                    kind: None,
                    volume: None,
                    duration_ms: None,
                    restore: Some(true),
                },
                &[],
            )
            .expect("plans");

        assert!(!plan.waits_for_session());
        assert_eq!(plan.prepare_steps.len(), 1);
        assert!(matches!(plan.snapshot.capture, Capture::Session { .. }));

        let session = primary_session(&state.devices[DEVICE]).expect("session");
        let load = codec
            .announce_load_steps(DEVICE, &session, &plan.announcement, 9)
            .expect("load plans");
        assert_eq!(load.len(), 1);
        assert_eq!(load[0].message.destination_id, "web-1");
        assert!(load[0].message.payload_text().is_some_and(|text| text
            .contains("http://192.168.1.10:8080/announce.wav")
            && text.contains("audio/wav")));

        let restore = codec
            .announce_restore_steps(DEVICE, &plan.snapshot, Some(&session), 10)
            .expect("restore plans");
        let mut paused = plan.snapshot.clone();
        if let Capture::Session { playback, .. } = &mut paused.capture {
            *playback = PlaybackState::Paused;
        }
        let paused_steps = codec
            .announce_restore_steps(DEVICE, &paused, Some(&session), 11)
            .unwrap();
        let payload: Value =
            serde_json::from_str(paused_steps[0].message.payload_text().unwrap()).unwrap();
        assert_eq!(payload["autoplay"], false);
        assert_eq!(payload["currentTime"], 12.5);
        assert_eq!(restore.len(), 2, "restore the content, then the volume");
        assert!(restore[0]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("http://192.168.1.10/a.mp3")));
        assert!(restore[1]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("\"level\":0.25")));
    }

    #[test]
    fn restoring_a_session_this_announcement_launched_stops_the_application() {
        let codec = CastCodec::new();
        let snapshot = PlaybackSnapshot {
            capture: Capture::NoSession,
            volume: Some(0.3),
            muted: Some(false),
        };
        let session = SessionRef {
            transport_id: "web-9".to_owned(),
            session_id: Some("s-9".to_owned()),
            app_id: namespace::DEFAULT_MEDIA_RECEIVER_APP_ID.to_owned(),
            media_session_id: None,
        };

        let restore = codec
            .announce_restore_steps(DEVICE, &snapshot, Some(&session), 4)
            .expect("restore plans");
        assert_eq!(restore.len(), 2);
        assert_eq!(restore[0].message.namespace, namespace::RECEIVER_NAMESPACE);
        assert!(restore[0]
            .message
            .payload_text()
            .is_some_and(|text| text.contains("\"sessionId\":\"s-9\"")));

        let no_session_id = SessionRef {
            session_id: None,
            ..session
        };
        let restore = codec
            .announce_restore_steps(DEVICE, &snapshot, Some(&no_session_id), 4)
            .expect("restore plans");
        assert_eq!(restore[0].message.namespace, namespace::MEDIA_NAMESPACE);

        let restore = codec
            .announce_restore_steps(DEVICE, &snapshot, None, 4)
            .expect("restore plans");
        assert_eq!(restore.len(), 1, "only the volume is restored");
    }

    #[test]
    fn an_announcement_lifecycle_is_published_and_blocks_other_commands() {
        let codec = CastCodec::new();
        let state = playing_state();
        let announcement = Announcement {
            kind: AnnounceKind::Tts,
            uri: "http://192.168.1.10/a.wav".to_owned(),
            content_type: DEFAULT_CONTENT_TYPE.to_owned(),
            volume: 0.8,
            duration_ms: 1_000,
            restore: true,
        };

        let (state, outputs) = codec.step(
            &state,
            announcement_started_input(DEVICE, &announcement).expect("input"),
        );
        let started = deltas(&outputs)
            .into_iter()
            .find(|delta| delta.key().as_str() == "devices/abc123")
            .expect("a delta");
        let ThingDelta::Emit {
            schema, payload, ..
        } = started
        else {
            panic!("expected an emit");
        };
        assert_eq!(schema.as_str(), ANNOUNCE_SCHEMA_TAG);
        assert_eq!(payload["phase"], "started");
        assert_eq!(payload["kind"], "tts");
        assert_eq!(payload["volume"], 0.8);
        assert_eq!(state.announcements_started, 1);

        assert!(
            codec
                .plan_media_command(&state, &key("devices/abc123"), &MediaCommand::Play)
                .is_err(),
            "an announcement holds the receiver"
        );
        assert!(codec
            .plan_announce(
                &state,
                &key("devices/abc123"),
                &AnnounceCommand {
                    action: "announce".to_owned(),
                    uri: "http://192.168.1.10/b.wav".to_owned(),
                    content_type: None,
                    kind: None,
                    volume: None,
                    duration_ms: None,
                    restore: None,
                },
                &[],
            )
            .is_err());

        let (state, outputs) = codec.step(
            &state,
            announcement_finished_input(
                DEVICE,
                state.active_announcement(DEVICE).unwrap(),
                RestoreOutcome::Restored,
            )
            .expect("input"),
        );
        let finished = deltas(&outputs)
            .into_iter()
            .find(|delta| delta.key().as_str() == "devices/abc123")
            .expect("a delta");
        let ThingDelta::Emit { payload, .. } = finished else {
            panic!("expected an emit");
        };
        assert_eq!(payload["phase"], "finished");
        assert_eq!(payload["restored"], true);
        assert_eq!(state.announcements_finished, 1);
        assert!(!state.devices[DEVICE].announcing());
    }

    #[test]
    fn skipping_restore_finishes_successfully() {
        let codec = CastCodec::new();
        let announcement = Announcement {
            kind: AnnounceKind::Intercom,
            uri: "http://192.168.1.10/a.wav".into(),
            content_type: DEFAULT_CONTENT_TYPE.into(),
            volume: 0.5,
            duration_ms: 1000,
            restore: false,
        };
        let (state, _) = codec.step(
            &connected_state(),
            announcement_started_input(DEVICE, &announcement).unwrap(),
        );
        let (_, outputs) = codec.step(
            &state,
            announcement_finished_input(
                DEVICE,
                state.active_announcement(DEVICE).unwrap(),
                RestoreOutcome::NotRequested,
            )
            .unwrap(),
        );
        assert!(deltas(&outputs).iter().any(|delta| matches!(
            delta,
            ThingDelta::Emit { payload, .. }
                if payload["phase"] == "finished" && payload["restored"] == false
        )));
    }

    #[test]
    fn a_finished_announcement_that_could_not_restore_is_reported_as_failed() {
        let codec = CastCodec::new();
        let announcement = Announcement {
            kind: AnnounceKind::Intercom,
            uri: "http://192.168.1.10/a.wav".to_owned(),
            content_type: DEFAULT_CONTENT_TYPE.to_owned(),
            volume: 0.5,
            duration_ms: 1_000,
            restore: true,
        };
        let (state, _outputs) = codec.step(
            &connected_state(),
            announcement_started_input(DEVICE, &announcement).expect("input"),
        );
        let (state, outputs) = codec.step(
            &state,
            announcement_finished_input(
                DEVICE,
                state.active_announcement(DEVICE).unwrap(),
                RestoreOutcome::Failed,
            )
            .expect("input"),
        );
        let failed = deltas(&outputs)
            .into_iter()
            .find(|delta| delta.key().as_str() == "devices/abc123")
            .expect("a delta");
        let ThingDelta::Emit { payload, .. } = failed else {
            panic!("expected an emit");
        };
        assert_eq!(payload["phase"], "failed");
        assert_eq!(payload["restored"], false);
        assert_eq!(state.announcements_finished, 1);
    }

    #[test]
    fn a_configured_receiver_is_known_but_publishes_no_player_fact() {
        let codec = CastCodec::new();
        let (state, outputs) = codec.step(
            &CastState::default(),
            CastInput::Configured {
                device: DEVICE.to_owned(),
            },
        );

        assert!(state.devices.contains_key(DEVICE));
        assert!(!state.devices[DEVICE].connected());
        assert!(
            !deltas(&outputs)
                .iter()
                .any(|delta| delta.key().as_str() == "devices/abc123"),
            "a receiver nobody has heard from must not claim a playback state"
        );
        assert_eq!(status_payload(&state)["devices"], 1);
        assert_eq!(status_payload(&state)["last_connect_ok"], Value::Null);

        // It can be planned for, and a transport command is refused for the honest reason.
        assert!(codec
            .plan_media_command(
                &state,
                &key("devices/abc123"),
                &MediaCommand::SetVolume { volume: 0.5 }
            )
            .is_ok());
        assert!(codec
            .plan_media_command(&state, &key("devices/abc123"), &MediaCommand::Play)
            .is_err());
    }

    #[test]
    fn identifiers_keys_and_request_ids_behave() {
        assert_eq!(
            device_key("abc123").expect("key").as_str(),
            "devices/abc123"
        );
        assert_eq!(status_key().as_str(), "status");
        assert_eq!(device_id_of(&key("devices/abc123")), Some("abc123"));
        assert_eq!(device_id_of(&key("status")), None);
        assert_eq!(device_id_of(&key("devices/a/b")), None);

        for bad in [
            "",
            "../etc",
            "a/b",
            "a b",
            &"a".repeat(MAX_DEVICE_ID_BYTES + 1),
        ] {
            assert!(validate_device_id(bad).is_err(), "{bad:?}");
            assert!(device_key(bad).is_err(), "{bad:?}");
        }

        let codec = CastCodec::new();
        let mut state = connected_state();
        assert_eq!(next_request_id(&state, DEVICE), 2);
        let (next, _outputs) = codec.step(
            &state,
            CastInput::RequestsIssued {
                device: DEVICE.to_owned(),
                count: 3,
            },
        );
        state = next;
        assert_eq!(next_request_id(&state, DEVICE), 5);
        assert_eq!(device_ids(&state), vec![DEVICE.to_owned()]);
    }

    #[test]
    fn a_codec_can_speak_as_a_chosen_sender() {
        let codec = CastCodec::with_sender("wrath-1").expect("sender");
        assert_eq!(codec.sender_id(), "wrath-1");
        let (state, outputs) = codec.step(
            &CastState::default(),
            CastInput::Connected {
                device: DEVICE.to_owned(),
            },
        );
        assert_eq!(steps(&outputs)[0].message.source_id, "wrath-1");
        assert!(state.devices.contains_key(DEVICE));
        assert!(CastCodec::with_sender("bad sender").is_err());
        assert_eq!(
            CastCodec::default().sender_id(),
            namespace::DEFAULT_SENDER_ID
        );
    }

    #[test]
    fn a_step_is_a_deterministic_function_of_the_state() {
        let codec = CastCodec::new();
        let state = playing_state();
        let first = codec
            .plan_media_command(&state, &key("devices/abc123"), &MediaCommand::Play)
            .expect("plans");
        let second = codec
            .plan_media_command(&state, &key("devices/abc123"), &MediaCommand::Play)
            .expect("plans");
        assert_eq!(first, second);

        let replay = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.42, true, true),
            },
        );
        let again = codec.step(
            &connected_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message: receiver_status(0.42, true, true),
            },
        );
        assert_eq!(replay, again);
    }

    #[test]
    fn sanitized_text_never_carries_a_control_character() {
        let codec = CastCodec::new();
        let payload = json!({
            "type": "MEDIA_STATUS",
            "status": {
                "playerState": "PLAYING",
                "media": { "contentId": "http://192.168.1.10/a.mp3",
                           "metadata": { "title": "Ti\u{0}tle", "artist": "Ar\u{202E}tist" } }
            }
        });
        let message = namespace::message(
            "web-1",
            namespace::DEFAULT_SENDER_ID,
            namespace::MEDIA_NAMESPACE,
            &payload,
        )
        .expect("message builds");
        let (state, _outputs) = codec.step(
            &playing_state(),
            CastInput::Frame {
                device: DEVICE.to_owned(),
                message,
            },
        );
        let device = state.devices[DEVICE].reading().unwrap();
        assert_eq!(device.title.as_deref(), Some("Title"));
        assert_eq!(device.artist.as_deref(), Some("Artist"));
        assert_eq!(
            sanitize_text(device.title.as_deref()).as_deref(),
            Some("Title")
        );
    }
}
