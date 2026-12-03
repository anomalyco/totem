//! The pure Companion Link control-message codec.
//!
//! A Companion Link frame carries one control message. This module turns a typed
//! [`CompanionMessage`] into the property-list envelope a frame payload holds, and back again, so
//! every remote key press, app launch and power request this adapter sends is a value before it
//! is a byte.
//!
//! # The envelope
//!
//! One payload is one `bplist00` dictionary with three keys:
//!
//! | Key | Meaning |
//! | --- | --- |
//! | [`KEY_IDENTIFIER`] | which message this is, as a word |
//! | [`KEY_TRANSACTION`] | a correlation number the sender chooses |
//! | [`KEY_PAYLOAD`] | the message's own parameters, as a nested dictionary |
//!
//! # Wire identifiers are data, not code
//!
//! The identifier words and the three frame-type bytes are grouped in one [`WireIds`] value
//! rather than being scattered through the codec, because they are the part of this protocol a
//! deployment may have to align with a device it has in front of it. Every function here takes
//! `&WireIds`, so changing them changes nothing else: the encoder, the decoder, the reducer and
//! the tests all keep working, and a message this adapter does not recognise is still refused
//! rather than guessed at.
//!
//! # Untrusted text
//!
//! A now-playing title, artist or app name is written by whoever controls the device. Decoding
//! passes every one of them through the shared sanitizer, so a hostile device cannot put control
//! characters, bidirectional overrides or a multi-megabyte string into a payload.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::companion::{CompanionFrame, CompanionMessage, RemoteKey, WireIds};
//!
//! let ids = WireIds::default();
//! let frame = CompanionFrame::control(&ids, 1, CompanionMessage::RemoteKey { key: RemoteKey::Select });
//!
//! let bytes = frame.encode(&ids)?;
//! let decoded = CompanionFrame::decode(&ids, ids.frame_type_control, &bytes[4..])?;
//! assert_eq!(decoded.message, CompanionMessage::RemoteKey { key: RemoteKey::Select });
//! assert_eq!(decoded.transaction, 1);
//! # Ok::<(), totem_adapter_appletv::companion::CompanionError>(())
//! ```

use serde::Serialize;

use crate::bplist::{self, BplistError, Value};
use crate::endpoint;
use crate::frame::{self, FrameError};
use totem_adapter_media::schema::{sanitize_text, MAX_TEXT_CHARS};

/// Envelope key naming which message a payload carries.
pub const KEY_IDENTIFIER: &str = "_i";
/// Envelope key carrying the sender's correlation number.
pub const KEY_TRANSACTION: &str = "_x";
/// Envelope key carrying the message's parameters.
pub const KEY_PAYLOAD: &str = "_p";

/// Parameter key of the bundle identifier of a launch request.
pub const PARAM_BUNDLE_ID: &str = "bundleId";
/// Parameter key of the remote key of a key press.
pub const PARAM_KEY: &str = "key";
/// Parameter key of the power state of a power request.
pub const PARAM_ON: &str = "on";
/// Parameter key of the pairing state of a pairing report.
pub const PARAM_PAIRED: &str = "paired";
/// Parameter key of the now-playing title.
pub const PARAM_TITLE: &str = "title";
/// Parameter key of the now-playing artist.
pub const PARAM_ARTIST: &str = "artist";
/// Parameter key of the now-playing application.
pub const PARAM_APP: &str = "app";
/// Parameter key of the now-playing playback-state word.
pub const PARAM_STATE: &str = "state";
/// Parameter key of the now-playing volume.
pub const PARAM_VOLUME: &str = "volume";
/// Parameter key of the now-playing mute flag.
pub const PARAM_MUTED: &str = "muted";
/// Parameter key of an error code.
pub const PARAM_CODE: &str = "code";
/// Parameter key of an error message.
pub const PARAM_MESSAGE: &str = "message";

/// The identifiers this adapter writes and reads.
///
/// Every field is host policy about the wire, kept in one value so a deployment can align it with
/// a device without touching any logic. [`WireIds::default`] is what this crate ships.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireIds {
    /// Frame-type byte of a frame this adapter sends.
    pub frame_type_control: u8,
    /// Frame-type byte of a frame a device pushes.
    pub frame_type_event: u8,
    /// Frame-type byte of a keepalive frame.
    pub frame_type_keepalive: u8,
    /// Envelope key naming the message.
    pub identifier_key: String,
    /// Envelope key carrying the correlation number.
    pub transaction_key: String,
    /// Envelope key carrying the parameters.
    pub payload_key: String,
    /// Identifier word of a launch request.
    pub launch_app: String,
    /// Identifier word of a remote key press.
    pub remote_key: String,
    /// Identifier word of a power request.
    pub power: String,
    /// Identifier word of a now-playing report.
    pub now_playing: String,
    /// Identifier word of a pairing-state report.
    pub pairing_state: String,
    /// Identifier word of an error report.
    pub error: String,
    /// Identifier word of a keepalive request.
    pub ping: String,
    /// Identifier word of a keepalive reply.
    pub pong: String,
}

impl Default for WireIds {
    fn default() -> Self {
        Self {
            frame_type_control: 1,
            frame_type_event: 2,
            frame_type_keepalive: 3,
            identifier_key: KEY_IDENTIFIER.to_owned(),
            transaction_key: KEY_TRANSACTION.to_owned(),
            payload_key: KEY_PAYLOAD.to_owned(),
            launch_app: "appletv.launch_app".to_owned(),
            remote_key: "appletv.remote_key".to_owned(),
            power: "appletv.power".to_owned(),
            now_playing: "appletv.now_playing".to_owned(),
            pairing_state: "appletv.pairing_state".to_owned(),
            error: "appletv.error".to_owned(),
            ping: "appletv.ping".to_owned(),
            pong: "appletv.pong".to_owned(),
        }
    }
}

/// One remote-control key.
///
/// The word each key travels as is this crate's own vocabulary; it is enumerated in the
/// `appletv.remote@1` schema, so a flow can only ever name one of these ten.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteKey {
    /// Move the focus up.
    Up,
    /// Move the focus down.
    Down,
    /// Move the focus left.
    Left,
    /// Move the focus right.
    Right,
    /// Activate the focused item.
    Select,
    /// Go back one level.
    Menu,
    /// Go to the home screen.
    Home,
    /// Toggle playback.
    PlayPause,
    /// Raise the volume one step.
    VolumeUp,
    /// Lower the volume one step.
    VolumeDown,
}

impl RemoteKey {
    /// Every key, in schema order.
    pub const ALL: [RemoteKey; 10] = [
        Self::Up,
        Self::Down,
        Self::Left,
        Self::Right,
        Self::Select,
        Self::Menu,
        Self::Home,
        Self::PlayPause,
        Self::VolumeUp,
        Self::VolumeDown,
    ];

    /// The word this key travels as, and the word the schema enumerates.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Left => "left",
            Self::Right => "right",
            Self::Select => "select",
            Self::Menu => "menu",
            Self::Home => "home",
            Self::PlayPause => "play_pause",
            Self::VolumeUp => "volume_up",
            Self::VolumeDown => "volume_down",
        }
    }

    /// Reads a key word; `None` for anything that is not one of the ten.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.as_str() == word)
    }
}

/// One Companion Link control message.
#[derive(Debug, Clone, PartialEq)]
pub enum CompanionMessage {
    /// Launch an application by bundle identifier.
    LaunchApp {
        /// Reverse-DNS application identifier.
        bundle_id: String,
    },
    /// Press one remote-control key.
    RemoteKey {
        /// The key to press.
        key: RemoteKey,
    },
    /// Wake the device or put it to sleep.
    Power {
        /// `true` to wake, `false` to sleep.
        on: bool,
    },
    /// What the device is playing right now.
    NowPlaying {
        /// Title, sanitized and bounded.
        title: Option<String>,
        /// Artist, sanitized and bounded.
        artist: Option<String>,
        /// Application name, sanitized and bounded.
        app: Option<String>,
        /// Vendor playback-state word, sanitized and bounded.
        state: Option<String>,
        /// Volume in `0.0..=1.0`, when the device reports one.
        volume: Option<f64>,
        /// Mute flag, when the device reports one.
        muted: Option<bool>,
    },
    /// Whether the device considers this client paired.
    PairingState {
        /// `true` when the device accepts this client's credential.
        paired: bool,
    },
    /// A refusal or failure the device reported.
    Error {
        /// Short machine-readable code, sanitized and bounded.
        code: String,
        /// Human-readable explanation, sanitized and bounded.
        message: String,
    },
    /// A keepalive request.
    Ping,
    /// A keepalive reply.
    Pong,
}

/// One framed control message: the frame type, the correlation number and the message.
#[derive(Debug, Clone, PartialEq)]
pub struct CompanionFrame {
    /// The frame-type byte the header carries.
    pub frame_type: u8,
    /// The sender's correlation number.
    pub transaction: u64,
    /// The message itself.
    pub message: CompanionMessage,
}

impl CompanionFrame {
    /// Builds a frame this adapter sends.
    #[must_use]
    pub fn control(ids: &WireIds, transaction: u64, message: CompanionMessage) -> Self {
        Self {
            frame_type: ids.frame_type_control,
            transaction,
            message,
        }
    }

    /// Builds a keepalive frame.
    #[must_use]
    pub fn keepalive(ids: &WireIds, transaction: u64) -> Self {
        Self {
            frame_type: ids.frame_type_keepalive,
            transaction,
            message: CompanionMessage::Ping,
        }
    }

    /// Encodes the whole frame, header included.
    ///
    /// # Errors
    ///
    /// [`CompanionError::BadBundleId`] for a launch request naming something that is not a
    /// bundle identifier, [`CompanionError::BadTransaction`] for a correlation number that does
    /// not fit the envelope, and [`CompanionError::Bplist`] or [`CompanionError::Frame`] when the
    /// value cannot be written inside the documented bounds.
    pub fn encode(&self, ids: &WireIds) -> Result<Vec<u8>, CompanionError> {
        let envelope = self.message.envelope(ids, self.transaction)?;
        let payload = bplist::encode(&envelope)?;
        Ok(frame::encode_frame(self.frame_type, &payload)?)
    }

    /// Decodes one frame payload.
    ///
    /// # Errors
    ///
    /// [`CompanionError::Bplist`] when the payload is not a property list,
    /// [`CompanionError::NotADictionary`] when it is not a dictionary,
    /// [`CompanionError::MissingIdentifier`] or [`CompanionError::UnknownIdentifier`] when it
    /// names no message this adapter speaks, and [`CompanionError::MissingParameter`] or
    /// [`CompanionError::BadParameter`] when a parameter is absent or has the wrong shape.
    pub fn decode(ids: &WireIds, frame_type: u8, payload: &[u8]) -> Result<Self, CompanionError> {
        let (transaction, message) = decode_payload(ids, payload)?;
        Ok(Self {
            frame_type,
            transaction,
            message,
        })
    }
}

/// Everything that can go wrong encoding or decoding a control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionError {
    /// The payload is not a readable property list.
    Bplist(BplistError),
    /// The frame could not be written.
    Frame(FrameError),
    /// The payload is not a dictionary.
    NotADictionary,
    /// The payload names no message.
    MissingIdentifier,
    /// The payload names a message this adapter does not speak.
    UnknownIdentifier,
    /// A parameter the message needs is absent.
    MissingParameter(&'static str),
    /// A parameter has the wrong shape or an unusable value.
    BadParameter(&'static str),
    /// A launch request names something that is not a bundle identifier.
    BadBundleId,
    /// A correlation number cannot be written, or is negative on the way in.
    BadTransaction,
}

impl std::fmt::Display for CompanionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bplist(err) => write!(f, "companion payload: {err}"),
            Self::Frame(err) => write!(f, "companion frame: {err}"),
            Self::NotADictionary => f.write_str("companion payload is not a dictionary"),
            Self::MissingIdentifier => f.write_str("companion payload names no message"),
            Self::UnknownIdentifier => {
                f.write_str("companion payload names a message this adapter does not speak")
            }
            Self::MissingParameter(name) => {
                write!(f, "companion message is missing parameter '{name}'")
            }
            Self::BadParameter(name) => {
                write!(f, "companion message parameter '{name}' is unusable")
            }
            Self::BadBundleId => f.write_str("companion launch request needs a bundle identifier"),
            Self::BadTransaction => f.write_str("companion transaction number is out of range"),
        }
    }
}

impl From<BplistError> for CompanionError {
    fn from(err: BplistError) -> Self {
        Self::Bplist(err)
    }
}

impl From<FrameError> for CompanionError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

/// Reads one optional text parameter, sanitized and bounded.
fn text_param(params: &Value, key: &str) -> Result<Option<String>, CompanionError> {
    match params.get(key) {
        None => Ok(None),
        Some(value) => {
            let text = value.text().ok_or(CompanionError::BadParameter("text"))?;
            Ok(sanitize_text(Some(text.as_str()))
                .filter(|clean| clean.chars().count() <= MAX_TEXT_CHARS))
        }
    }
}

/// Reads one optional boolean parameter.
fn bool_param(params: &Value, key: &'static str) -> Result<Option<bool>, CompanionError> {
    match params.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_bool()
            .ok_or(CompanionError::BadParameter(key))
            .map(Some),
    }
}

/// Reads one text parameter the message cannot do without.
fn required_text(params: &Value, key: &'static str) -> Result<String, CompanionError> {
    match params.get(key) {
        None => Err(CompanionError::MissingParameter(key)),
        Some(value) => value.text().ok_or(CompanionError::BadParameter(key)),
    }
}

impl CompanionMessage {
    /// Builds the property-list envelope this message travels in.
    ///
    /// # Errors
    ///
    /// [`CompanionError::BadBundleId`] and [`CompanionError::BadTransaction`], as for
    /// [`CompanionFrame::encode`].
    pub fn envelope(&self, ids: &WireIds, transaction: u64) -> Result<Value, CompanionError> {
        let transaction = i64::try_from(transaction).map_err(|_| CompanionError::BadTransaction)?;

        let (identifier, params) = match self {
            Self::LaunchApp { bundle_id } => {
                endpoint::validate_bundle_id(bundle_id).map_err(|_| CompanionError::BadBundleId)?;
                (
                    &ids.launch_app,
                    Value::dict([(PARAM_BUNDLE_ID, Value::string(bundle_id.clone()))]),
                )
            }
            Self::RemoteKey { key } => (
                &ids.remote_key,
                Value::dict([(PARAM_KEY, Value::string(key.as_str()))]),
            ),
            Self::Power { on } => (&ids.power, Value::dict([(PARAM_ON, Value::Bool(*on))])),
            Self::NowPlaying {
                title,
                artist,
                app,
                state,
                volume,
                muted,
            } => {
                let mut entries: Vec<(&str, Value)> = Vec::new();
                for (key, text) in [
                    (PARAM_TITLE, title),
                    (PARAM_ARTIST, artist),
                    (PARAM_APP, app),
                    (PARAM_STATE, state),
                ] {
                    if let Some(text) = text {
                        entries.push((key, Value::string(text.clone())));
                    }
                }
                if let Some(volume) = volume {
                    if !volume.is_finite() {
                        return Err(CompanionError::BadParameter("volume"));
                    }
                    entries.push((PARAM_VOLUME, Value::Real(*volume)));
                }
                if let Some(muted) = muted {
                    entries.push((PARAM_MUTED, Value::Bool(*muted)));
                }
                (&ids.now_playing, Value::dict(entries))
            }
            Self::PairingState { paired } => (
                &ids.pairing_state,
                Value::dict([(PARAM_PAIRED, Value::Bool(*paired))]),
            ),
            Self::Error { code, message } => (
                &ids.error,
                Value::dict([
                    (PARAM_CODE, Value::string(code.clone())),
                    (PARAM_MESSAGE, Value::string(message.clone())),
                ]),
            ),
            Self::Ping => (&ids.ping, Value::Dict(Default::default())),
            Self::Pong => (&ids.pong, Value::Dict(Default::default())),
        };

        Ok(Value::dict([
            (
                ids.identifier_key.as_str(),
                Value::string(identifier.clone()),
            ),
            (ids.transaction_key.as_str(), Value::Integer(transaction)),
            (ids.payload_key.as_str(), params),
        ]))
    }
}

/// Decodes one frame payload into its correlation number and message.
fn decode_payload(
    ids: &WireIds,
    payload: &[u8],
) -> Result<(u64, CompanionMessage), CompanionError> {
    let document = bplist::decode(payload)?;
    let entries = document.as_dict().ok_or(CompanionError::NotADictionary)?;

    let identifier = entries
        .get(ids.identifier_key.as_str())
        .and_then(Value::text)
        .ok_or(CompanionError::MissingIdentifier)?;

    let transaction = match entries.get(ids.transaction_key.as_str()) {
        None => 0,
        Some(value) => {
            let raw = value.as_i64().ok_or(CompanionError::BadTransaction)?;
            u64::try_from(raw).map_err(|_| CompanionError::BadTransaction)?
        }
    };

    let params = match entries.get(ids.payload_key.as_str()) {
        None => Value::Dict(Default::default()),
        Some(value) if value.as_dict().is_some() => value.clone(),
        Some(_) => return Err(CompanionError::BadParameter("payload")),
    };

    let message = if identifier == ids.launch_app {
        let bundle_id = required_text(&params, PARAM_BUNDLE_ID)?;
        endpoint::validate_bundle_id(&bundle_id).map_err(|_| CompanionError::BadBundleId)?;
        CompanionMessage::LaunchApp { bundle_id }
    } else if identifier == ids.remote_key {
        let word = required_text(&params, PARAM_KEY)?;
        let key = RemoteKey::from_word(&word).ok_or(CompanionError::BadParameter(PARAM_KEY))?;
        CompanionMessage::RemoteKey { key }
    } else if identifier == ids.power {
        let on = params
            .get(PARAM_ON)
            .and_then(Value::as_bool)
            .ok_or(CompanionError::MissingParameter(PARAM_ON))?;
        CompanionMessage::Power { on }
    } else if identifier == ids.now_playing {
        let volume = match params.get(PARAM_VOLUME) {
            None => None,
            Some(value) => {
                let raw = value
                    .as_f64()
                    .filter(|number| number.is_finite())
                    .ok_or(CompanionError::BadParameter(PARAM_VOLUME))?;
                Some(raw)
            }
        };
        CompanionMessage::NowPlaying {
            title: text_param(&params, PARAM_TITLE)?,
            artist: text_param(&params, PARAM_ARTIST)?,
            app: text_param(&params, PARAM_APP)?,
            state: text_param(&params, PARAM_STATE)?,
            volume,
            muted: bool_param(&params, PARAM_MUTED)?,
        }
    } else if identifier == ids.pairing_state {
        let paired = params
            .get(PARAM_PAIRED)
            .and_then(Value::as_bool)
            .ok_or(CompanionError::MissingParameter(PARAM_PAIRED))?;
        CompanionMessage::PairingState { paired }
    } else if identifier == ids.error {
        let code =
            text_param(&params, PARAM_CODE)?.ok_or(CompanionError::MissingParameter(PARAM_CODE))?;
        let message = text_param(&params, PARAM_MESSAGE)?
            .ok_or(CompanionError::MissingParameter(PARAM_MESSAGE))?;
        CompanionMessage::Error { code, message }
    } else if identifier == ids.ping {
        CompanionMessage::Ping
    } else if identifier == ids.pong {
        CompanionMessage::Pong
    } else {
        return Err(CompanionError::UnknownIdentifier);
    };

    Ok((transaction, message))
}

/// Decodes every complete control frame in `bytes`.
///
/// # Errors
///
/// Whatever [`frame::decode_frames`] and [`CompanionFrame::decode`] report.
pub fn decode_frames(
    ids: &WireIds,
    bytes: &[u8],
) -> Result<(Vec<CompanionFrame>, usize), CompanionError> {
    let (frames, consumed) = frame::decode_frames(bytes)?;
    let mut decoded = Vec::with_capacity(frames.len());
    for frame in frames {
        decoded.push(CompanionFrame::decode(
            ids,
            frame.frame_type,
            &frame.payload,
        )?);
    }
    Ok((decoded, consumed))
}

impl std::error::Error for CompanionError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> WireIds {
        WireIds::default()
    }

    fn round_trip(message: CompanionMessage) -> CompanionFrame {
        let ids = ids();
        let frame = CompanionFrame::control(&ids, 42, message);
        let bytes = frame.encode(&ids).expect("frame encodes");
        let (decoded, consumed) = decode_frames(&ids, &bytes).expect("frame decodes");
        assert_eq!(consumed, bytes.len());
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], frame);
        decoded[0].clone()
    }

    #[test]
    fn every_message_round_trips() {
        round_trip(CompanionMessage::LaunchApp {
            bundle_id: "com.example.player".to_owned(),
        });
        round_trip(CompanionMessage::RemoteKey {
            key: RemoteKey::Select,
        });
        round_trip(CompanionMessage::Power { on: true });
        round_trip(CompanionMessage::Power { on: false });
        round_trip(CompanionMessage::NowPlaying {
            title: Some("Example Title".to_owned()),
            artist: Some("Example Artist".to_owned()),
            app: Some("Example App".to_owned()),
            state: Some("playing".to_owned()),
            volume: Some(0.25),
            muted: Some(false),
        });
        round_trip(CompanionMessage::NowPlaying {
            title: None,
            artist: None,
            app: None,
            state: None,
            volume: None,
            muted: None,
        });
        round_trip(CompanionMessage::PairingState { paired: true });
        round_trip(CompanionMessage::Error {
            code: "refused".to_owned(),
            message: "the device refused the request".to_owned(),
        });
        round_trip(CompanionMessage::Ping);
        round_trip(CompanionMessage::Pong);
    }

    #[test]
    fn every_remote_key_round_trips_and_has_one_word() {
        for key in RemoteKey::ALL {
            round_trip(CompanionMessage::RemoteKey { key });
            assert_eq!(RemoteKey::from_word(key.as_str()), Some(key));
            let encoded = serde_json::to_value(key).expect("key serializes");
            assert_eq!(encoded, serde_json::Value::String(key.as_str().to_owned()));
        }
        assert_eq!(RemoteKey::from_word("volume-up"), None);
        assert_eq!(RemoteKey::from_word(""), None);
        assert_eq!(RemoteKey::from_word("UP"), None);
    }

    #[test]
    fn the_envelope_carries_the_documented_keys() {
        let ids = ids();
        let envelope = CompanionMessage::RemoteKey {
            key: RemoteKey::Home,
        }
        .envelope(&ids, 7)
        .expect("envelope");

        assert_eq!(
            envelope.get(KEY_IDENTIFIER).and_then(Value::as_str),
            Some("appletv.remote_key")
        );
        assert_eq!(
            envelope.get(KEY_TRANSACTION).and_then(Value::as_i64),
            Some(7)
        );
        let params = envelope.get(KEY_PAYLOAD).expect("params");
        assert_eq!(params.get(PARAM_KEY).and_then(Value::as_str), Some("home"));
    }

    #[test]
    fn a_launch_request_must_name_a_bundle_identifier() {
        let ids = ids();
        for bad in ["", "player", "com..example", "com example.app"] {
            let frame = CompanionFrame::control(
                &ids,
                1,
                CompanionMessage::LaunchApp {
                    bundle_id: bad.to_owned(),
                },
            );
            assert_eq!(
                frame.encode(&ids),
                Err(CompanionError::BadBundleId),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_transaction_beyond_the_envelope_is_refused() {
        let ids = ids();
        let frame = CompanionFrame::control(&ids, u64::MAX, CompanionMessage::Ping);
        assert_eq!(frame.encode(&ids), Err(CompanionError::BadTransaction));
    }

    #[test]
    fn a_non_finite_volume_is_refused() {
        let ids = ids();
        for bad in [f64::NAN, f64::INFINITY] {
            let frame = CompanionFrame::control(
                &ids,
                1,
                CompanionMessage::NowPlaying {
                    title: None,
                    artist: None,
                    app: None,
                    state: None,
                    volume: Some(bad),
                    muted: None,
                },
            );
            assert_eq!(
                frame.encode(&ids),
                Err(CompanionError::BadParameter("volume")),
                "{bad}"
            );
        }
    }

    #[test]
    fn decoding_sanitizes_and_bounds_vendor_text() {
        let ids = ids();
        let hostile = Value::dict([
            (
                ids.identifier_key.as_str(),
                Value::string(ids.now_playing.clone()),
            ),
            (ids.transaction_key.as_str(), Value::Integer(1)),
            (
                ids.payload_key.as_str(),
                Value::dict([
                    (PARAM_TITLE, Value::string("Ti\u{0}tle\u{202E}")),
                    (PARAM_ARTIST, Value::string("x".repeat(MAX_TEXT_CHARS * 4))),
                ]),
            ),
        ]);
        let payload = bplist::encode(&hostile).expect("payload encodes");
        let (_, message) = decode_payload(&ids, &payload).expect("payload decodes");

        match message {
            CompanionMessage::NowPlaying { title, artist, .. } => {
                assert_eq!(title.as_deref(), Some("Title"));
                assert_eq!(
                    artist.as_deref().map(|text| text.chars().count()),
                    Some(MAX_TEXT_CHARS)
                );
            }
            other => panic!("wrong message: {other:?}"),
        }
    }

    #[test]
    fn an_unknown_or_missing_identifier_is_refused() {
        let ids = ids();
        let unknown = Value::dict([
            (
                ids.identifier_key.as_str(),
                Value::string("appletv.teleport"),
            ),
            (ids.transaction_key.as_str(), Value::Integer(1)),
        ]);
        let payload = bplist::encode(&unknown).expect("payload encodes");
        assert_eq!(
            decode_payload(&ids, &payload),
            Err(CompanionError::UnknownIdentifier)
        );

        let missing = Value::dict([(ids.transaction_key.as_str(), Value::Integer(1))]);
        let payload = bplist::encode(&missing).expect("payload encodes");
        assert_eq!(
            decode_payload(&ids, &payload),
            Err(CompanionError::MissingIdentifier)
        );
    }

    #[test]
    fn a_payload_that_is_not_a_dictionary_is_refused() {
        let ids = ids();
        let payload = bplist::encode(&Value::array([Value::Integer(1)])).expect("encodes");
        assert_eq!(
            decode_payload(&ids, &payload),
            Err(CompanionError::NotADictionary)
        );
        assert!(matches!(
            decode_payload(&ids, b"not a property list"),
            Err(CompanionError::Bplist(_))
        ));
    }

    #[test]
    fn a_missing_or_malformed_parameter_is_refused() {
        let ids = ids();
        let cases: Vec<(Value, CompanionError)> = vec![
            (
                Value::dict([(
                    ids.identifier_key.as_str(),
                    Value::string(ids.remote_key.clone()),
                )]),
                CompanionError::MissingParameter(PARAM_KEY),
            ),
            (
                Value::dict([
                    (
                        ids.identifier_key.as_str(),
                        Value::string(ids.remote_key.clone()),
                    ),
                    (
                        ids.payload_key.as_str(),
                        Value::dict([(PARAM_KEY, Value::Integer(1))]),
                    ),
                ]),
                CompanionError::BadParameter(PARAM_KEY),
            ),
            (
                Value::dict([
                    (
                        ids.identifier_key.as_str(),
                        Value::string(ids.remote_key.clone()),
                    ),
                    (
                        ids.payload_key.as_str(),
                        Value::dict([(PARAM_KEY, Value::string("teleport"))]),
                    ),
                ]),
                CompanionError::BadParameter(PARAM_KEY),
            ),
            (
                Value::dict([(
                    ids.identifier_key.as_str(),
                    Value::string(ids.power.clone()),
                )]),
                CompanionError::MissingParameter(PARAM_ON),
            ),
            (
                Value::dict([
                    (
                        ids.identifier_key.as_str(),
                        Value::string(ids.power.clone()),
                    ),
                    (
                        ids.payload_key.as_str(),
                        Value::dict([(PARAM_ON, Value::Integer(1))]),
                    ),
                ]),
                CompanionError::MissingParameter(PARAM_ON),
            ),
            (
                Value::dict([
                    (
                        ids.identifier_key.as_str(),
                        Value::string(ids.pairing_state.clone()),
                    ),
                    (
                        ids.payload_key.as_str(),
                        Value::dict([(PARAM_PAIRED, Value::string("y"))]),
                    ),
                ]),
                CompanionError::MissingParameter(PARAM_PAIRED),
            ),
            (
                Value::dict([(
                    ids.identifier_key.as_str(),
                    Value::string(ids.error.clone()),
                )]),
                CompanionError::MissingParameter(PARAM_CODE),
            ),
            (
                Value::dict([
                    (
                        ids.identifier_key.as_str(),
                        Value::string(ids.now_playing.clone()),
                    ),
                    (
                        ids.payload_key.as_str(),
                        Value::dict([(PARAM_VOLUME, Value::string("loud"))]),
                    ),
                ]),
                CompanionError::BadParameter(PARAM_VOLUME),
            ),
            (
                Value::dict([
                    (
                        ids.identifier_key.as_str(),
                        Value::string(ids.now_playing.clone()),
                    ),
                    (ids.payload_key.as_str(), Value::string("not a dictionary")),
                ]),
                CompanionError::BadParameter("payload"),
            ),
            (
                Value::dict([
                    (ids.identifier_key.as_str(), Value::string(ids.ping.clone())),
                    (ids.transaction_key.as_str(), Value::Integer(-1)),
                ]),
                CompanionError::BadTransaction,
            ),
        ];

        for (document, expected) in cases {
            let payload = bplist::encode(&document).expect("payload encodes");
            assert_eq!(
                decode_payload(&ids, &payload),
                Err(expected),
                "{document:?}"
            );
        }
    }

    #[test]
    fn a_launch_message_from_a_device_must_still_be_a_bundle_identifier() {
        let ids = ids();
        let document = Value::dict([
            (
                ids.identifier_key.as_str(),
                Value::string(ids.launch_app.clone()),
            ),
            (
                ids.payload_key.as_str(),
                Value::dict([(PARAM_BUNDLE_ID, Value::string("../etc"))]),
            ),
        ]);
        let payload = bplist::encode(&document).expect("payload encodes");
        assert_eq!(
            decode_payload(&ids, &payload),
            Err(CompanionError::BadBundleId)
        );
    }

    #[test]
    fn a_stream_of_frames_decodes_in_order() {
        let ids = ids();
        let mut bytes =
            CompanionFrame::control(&ids, 1, CompanionMessage::RemoteKey { key: RemoteKey::Up })
                .encode(&ids)
                .expect("first");
        bytes.extend_from_slice(
            &CompanionFrame::keepalive(&ids, 2)
                .encode(&ids)
                .expect("second"),
        );

        let (frames, consumed) = decode_frames(&ids, &bytes).expect("stream decodes");
        assert_eq!(consumed, bytes.len());
        assert_eq!(frames.len(), 2);
        assert_eq!(
            frames[0].message,
            CompanionMessage::RemoteKey { key: RemoteKey::Up }
        );
        assert_eq!(frames[1].message, CompanionMessage::Ping);
        assert_eq!(frames[1].frame_type, ids.frame_type_keepalive);
    }

    #[test]
    fn wire_identifiers_can_be_replaced_without_touching_the_codec() {
        let mut ids = ids();
        ids.remote_key = "device.key".to_owned();
        ids.frame_type_control = 9;

        let frame = CompanionFrame::control(
            &ids,
            1,
            CompanionMessage::RemoteKey {
                key: RemoteKey::Menu,
            },
        );
        let bytes = frame.encode(&ids).expect("encodes");
        assert_eq!(bytes[0], 9);

        let decoded = CompanionFrame::decode(&ids, 9, &bytes[4..]).expect("decodes");
        assert_eq!(decoded, frame);

        // The default identifiers no longer recognise the payload, which is the point.
        assert_eq!(
            CompanionFrame::decode(&WireIds::default(), 9, &bytes[4..]),
            Err(CompanionError::UnknownIdentifier)
        );
    }

    #[test]
    fn errors_describe_themselves() {
        for error in [
            CompanionError::Bplist(BplistError::BadMagic),
            CompanionError::Frame(FrameError::Incomplete { needed: 4 }),
            CompanionError::NotADictionary,
            CompanionError::MissingIdentifier,
            CompanionError::UnknownIdentifier,
            CompanionError::MissingParameter(PARAM_KEY),
            CompanionError::BadParameter(PARAM_KEY),
            CompanionError::BadBundleId,
            CompanionError::BadTransaction,
        ] {
            assert!(!error.to_string().is_empty(), "{error:?}");
        }
    }
}
