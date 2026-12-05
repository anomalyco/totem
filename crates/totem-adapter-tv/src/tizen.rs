//! Pure Samsung Tizen remote-control codec: the WebSocket target, the key frames and the replies.
//!
//! A Samsung Tizen television exposes a remote-control channel on a WebSocket at
//! `/api/v2/channels/samsung.remote.control`, on port 8001 in the clear or 8002 over TLS. The
//! channel is write-mostly: the client announces itself with a base64-encoded name, the
//! television answers `ms.channel.connect` — carrying the pairing `token` the first time — and
//! from then on every message is one key press.
//!
//! # Two shapes a key press takes
//!
//! A *click* is a press and release in one frame, which is what a remote does for a menu key. A
//! *press* and a *release* are separate frames, which is what a remote does for a key a viewer
//! holds. [`key_frame`] builds the first; [`key_down_frame`] and [`key_up_frame`] build the
//! other two. Repeating a click is how this adapter approximates a relative volume change, since
//! the protocol has no absolute volume.
//!
//! # Tokens are arguments, never state
//!
//! [`connect_query`] takes the pairing token as an argument and percent-encodes it. This module
//! never stores it, so no pure state and no bus fact can ever carry credential material.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::tizen::{self, TizenKey};
//!
//! let query = tizen::connect_query("Totem", Some("abc123"));
//! assert!(query.starts_with("name="));
//! assert!(query.contains("&token=abc123"));
//!
//! let frame = tizen::key_frame(TizenKey::VolumeUp);
//! assert!(frame.contains("KEY_VOLUP"));
//!
//! let reply = tizen::parse_message(r#"{"data":{"token":"abc123"},"event":"ms.channel.connect"}"#)?;
//! assert_eq!(reply, tizen::TizenMessage::Connected { token: Some("abc123".to_owned()) });
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use serde_json::{json, Value};
use totem_adapter_sdk::pure::AlgebraError;

use super::endpoint;

/// WebSocket path a Samsung Tizen television serves its remote channel on.
pub const REMOTE_CONTROL_PATH: &str = "/api/v2/channels/samsung.remote.control";

/// HTTP path a Samsung Tizen television answers with its device description, on the same port as
/// its remote channel. Reading it opens no remote channel, so it never asks the viewer anything.
pub const DEVICE_INFO_PATH: &str = "/api/v2/";

/// Largest device description accepted, in bytes.
pub const MAX_DEVICE_INFO_BYTES: usize = 64 * 1024;

/// Name this adapter announces itself as, before base64 encoding.
pub const DEFAULT_REMOTE_NAME: &str = "Totem";

/// Largest frame accepted in either direction, in bytes.
pub const MAX_FRAME_BYTES: usize = 16 * 1024;

/// Longest client name accepted, in bytes, before base64 encoding.
pub const MAX_REMOTE_NAME_BYTES: usize = 64;

/// Longest pairing token accepted, in bytes.
pub const MAX_TOKEN_BYTES: usize = 256;

/// One key a Samsung remote can send.
///
/// The word each variant maps to is the television's own `KEY_…` name; it is never built from
/// caller-supplied text, so a request can never send a key this adapter does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TizenKey {
    /// Toggle power.
    Power,
    /// Power on, on the models that accept it.
    PowerOn,
    /// Power off, on the models that accept it.
    PowerOff,
    /// Raise the volume one step.
    VolumeUp,
    /// Lower the volume one step.
    VolumeDown,
    /// Toggle mute.
    Mute,
    /// Show the home screen.
    Home,
    /// Open the settings menu.
    Menu,
    /// Leave the current menu or application.
    Exit,
    /// Open the source list.
    Source,
    /// Move the focus up.
    Up,
    /// Move the focus down.
    Down,
    /// Move the focus left.
    Left,
    /// Move the focus right.
    Right,
    /// Activate the focused item.
    Enter,
    /// Go back one level.
    Return,
    /// Resume playback.
    Play,
    /// Hold playback.
    Pause,
    /// Toggle between play and pause.
    PlayPause,
    /// Stop playback.
    Stop,
    /// Fast-forward.
    FastForward,
    /// Rewind.
    Rewind,
    /// Next channel.
    ChannelUp,
    /// Previous channel.
    ChannelDown,
    /// Show programme information.
    Info,
}

impl TizenKey {
    /// The television's own key word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Power => "KEY_POWER",
            Self::PowerOn => "KEY_POWERON",
            Self::PowerOff => "KEY_POWEROFF",
            Self::VolumeUp => "KEY_VOLUP",
            Self::VolumeDown => "KEY_VOLDOWN",
            Self::Mute => "KEY_MUTE",
            Self::Home => "KEY_HOME",
            Self::Menu => "KEY_MENU",
            Self::Exit => "KEY_EXIT",
            Self::Source => "KEY_SOURCE",
            Self::Up => "KEY_UP",
            Self::Down => "KEY_DOWN",
            Self::Left => "KEY_LEFT",
            Self::Right => "KEY_RIGHT",
            Self::Enter => "KEY_ENTER",
            Self::Return => "KEY_RETURN",
            Self::Play => "KEY_PLAY",
            Self::Pause => "KEY_PAUSE",
            Self::PlayPause => "KEY_PLAYPAUSE",
            Self::Stop => "KEY_STOP",
            Self::FastForward => "KEY_FF",
            Self::Rewind => "KEY_REWIND",
            Self::ChannelUp => "KEY_CHUP",
            Self::ChannelDown => "KEY_CHDOWN",
            Self::Info => "KEY_INFO",
        }
    }

    /// Every key this adapter can send, in a stable order.
    #[must_use]
    pub fn all() -> &'static [TizenKey] {
        &[
            Self::Power,
            Self::PowerOn,
            Self::PowerOff,
            Self::VolumeUp,
            Self::VolumeDown,
            Self::Mute,
            Self::Home,
            Self::Menu,
            Self::Exit,
            Self::Source,
            Self::Up,
            Self::Down,
            Self::Left,
            Self::Right,
            Self::Enter,
            Self::Return,
            Self::Play,
            Self::Pause,
            Self::PlayPause,
            Self::Stop,
            Self::FastForward,
            Self::Rewind,
            Self::ChannelUp,
            Self::ChannelDown,
            Self::Info,
        ]
    }

    /// Maps a caller's word onto a key, accepting both `KEY_VOLUP` and `volup`.
    ///
    /// An unknown or over-long word is refused rather than guessed at.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        if word.is_empty() || word.len() > 32 {
            return None;
        }
        let upper = word.trim().to_ascii_uppercase();
        let upper = upper.strip_prefix("KEY_").unwrap_or(upper.as_str());
        Self::all()
            .iter()
            .copied()
            .find(|key| key.as_str().strip_prefix("KEY_") == Some(upper))
    }
}

/// One frame the television sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TizenMessage {
    /// The channel opened; the first connection carries the pairing token.
    Connected {
        /// The pairing token, when the television sent one.
        token: Option<String>,
    },
    /// The channel is ready to accept key frames.
    Ready,
    /// The channel closed.
    Disconnected,
    /// The television refused something.
    Error {
        /// The television's own message, bounded and stripped of control characters.
        message: String,
    },
    /// A frame this adapter does not interpret.
    Other {
        /// The `event` word, bounded.
        event: String,
    },
}

/// Standard base64 with padding, as the channel's `name` parameter requires.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(ALPHABET[usize::from(b0 >> 2)]));
        out.push(char::from(
            ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[usize::from(b2 & 0x3f)]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Encodes the client name the channel expects.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the name is empty, over [`MAX_REMOTE_NAME_BYTES`],
/// or carries a control character.
pub fn encode_remote_name(name: &str) -> Result<String, AlgebraError> {
    if name.is_empty() || name.len() > MAX_REMOTE_NAME_BYTES {
        return Err(unsupported("remote name is empty or over the length cap"));
    }
    if name.chars().any(char::is_control) {
        return Err(unsupported(
            "remote name must not contain control characters",
        ));
    }
    Ok(base64_encode(name.as_bytes()))
}

/// Builds the query string of the channel URL.
///
/// Both values are percent-encoded, so a token can never inject a parameter.
#[must_use]
pub fn connect_query(name: &str, token: Option<&str>) -> String {
    let encoded_name = base64_encode(name.as_bytes());
    let mut query = endpoint::query_pair("name", &encoded_name);
    if let Some(token) = token {
        query.push('&');
        query.push_str(&endpoint::query_pair("token", token));
    }
    query
}

/// Builds one click frame: press and release in a single message.
#[must_use]
pub fn key_frame(key: TizenKey) -> String {
    remote_frame("Click", key)
}

/// Builds the press half of a held key.
#[must_use]
pub fn key_down_frame(key: TizenKey) -> String {
    remote_frame("Press", key)
}

/// Builds the release half of a held key.
#[must_use]
pub fn key_up_frame(key: TizenKey) -> String {
    remote_frame("Release", key)
}

/// Builds `steps` click frames in order.
///
/// A negative `steps` presses volume-down. The count is capped so one request cannot queue an
/// unbounded burst of key presses.
#[must_use]
pub fn repeated_key_frames(key: TizenKey, times: u8) -> Vec<String> {
    let times = times.min(MAX_KEY_REPEATS);
    (0..times).map(|_| key_frame(key)).collect()
}

/// Most key presses one request may queue.
pub const MAX_KEY_REPEATS: u8 = 20;

fn remote_frame(command: &str, key: TizenKey) -> String {
    serde_json::to_string(&json!({
        "method": "ms.remote.control",
        "params": {
            "Cmd": command,
            "DataOfCmd": key.as_str(),
            "Option": "false",
            "TypeOfRemote": "SendRemoteKey",
        }
    }))
    .expect("a constant frame always serializes")
}

/// Parses one frame the television sent.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the frame is over [`MAX_FRAME_BYTES`], is not a JSON object, or
/// carries no `event` word.
pub fn parse_message(text: &str) -> Result<TizenMessage, AlgebraError> {
    if text.len() > MAX_FRAME_BYTES {
        return Err(decode("frame is over the length cap"));
    }
    let value: Value = serde_json::from_str(text).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| decode("frame is not a json object"))?;
    let event = object
        .get("event")
        .and_then(Value::as_str)
        .ok_or_else(|| decode("frame carries no event"))?;
    let data = object.get("data");

    Ok(match event {
        "ms.channel.connect" => TizenMessage::Connected {
            token: data
                .and_then(|data| data.get("token"))
                .and_then(Value::as_str)
                .map(clean_token),
        },
        "ms.channel.ready" => TizenMessage::Ready,
        "ms.channel.disconnect" => TizenMessage::Disconnected,
        "ms.error" => TizenMessage::Error {
            message: clean_text(
                data.and_then(|data| data.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            ),
        },
        other => TizenMessage::Other {
            event: clean_text(other),
        },
    })
}

/// What a Tizen television says about itself at [`DEVICE_INFO_PATH`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TizenDeviceInfo {
    /// Whether the panel is on, when the model reports `device.PowerState` (`on` or `standby`).
    pub power: Option<bool>,
}

/// Reads the device description a Tizen television serves at [`DEVICE_INFO_PATH`].
///
/// Only the power state is kept; older models do not report it, and then the answer still says
/// the television is there.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the body is over [`MAX_DEVICE_INFO_BYTES`] or is not a JSON
/// object.
///
/// # Example
///
/// ```
/// use totem_adapter_tv::tizen;
///
/// let info = tizen::parse_device_info(br#"{"device":{"PowerState":"standby"}}"#)?;
/// assert_eq!(info.power, Some(false));
/// # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
/// ```
pub fn parse_device_info(bytes: &[u8]) -> Result<TizenDeviceInfo, AlgebraError> {
    if bytes.len() > MAX_DEVICE_INFO_BYTES {
        return Err(decode("device description is over the length cap"));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| decode("device description is not a json object"))?;
    let power = object
        .get("device")
        .and_then(|device| device.get("PowerState"))
        .and_then(Value::as_str)
        .and_then(|state| match state.to_ascii_lowercase().as_str() {
            "on" => Some(true),
            "standby" | "off" => Some(false),
            _ => None,
        });
    Ok(TizenDeviceInfo { power })
}

/// Validates a pairing token before it is written into a URL.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the token is empty, over [`MAX_TOKEN_BYTES`] or
/// carries whitespace or a control character.
pub fn validate_token(token: &str) -> Result<(), AlgebraError> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        return Err(unsupported("token is empty or over the length cap"));
    }
    if token
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(unsupported(
            "token must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

fn clean_token(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() && !ch.is_whitespace())
        .take(MAX_TOKEN_BYTES)
        .collect()
}

fn clean_text(raw: &str) -> String {
    let mut out = String::new();
    let mut kept = 0usize;
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        {
            continue;
        }
        if kept == 256 {
            break;
        }
        out.push(ch);
        kept += 1;
    }
    out.trim().to_owned()
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard_alphabet_and_padding() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(&[0xff, 0xfe, 0xfd]), "//79");
    }

    #[test]
    fn the_connect_query_encodes_the_name_and_the_token() {
        let query = connect_query("Totem", None);
        assert_eq!(query, "name=VG90ZW0%3D");
        assert!(!query.contains("token"));

        let with_token = connect_query("Totem", Some("a b&c"));
        assert!(with_token.starts_with("name=VG90ZW0%3D&token="));
        assert!(
            with_token.ends_with("a%20b%26c"),
            "the token is percent-encoded: {with_token}"
        );
        assert_eq!(
            with_token.matches('&').count(),
            1,
            "a token cannot inject a parameter"
        );
        assert!(endpoint::validate_query(&with_token).is_ok());
    }

    #[test]
    fn a_remote_name_is_bounded_and_printable() {
        assert_eq!(encode_remote_name("Totem").expect("name"), "VG90ZW0=");
        assert!(encode_remote_name("").is_err());
        assert!(encode_remote_name(&"a".repeat(MAX_REMOTE_NAME_BYTES + 1)).is_err());
        assert!(encode_remote_name("a\nb").is_err());
    }

    #[test]
    fn key_frames_carry_the_televisions_own_key_word() {
        let frame = key_frame(TizenKey::VolumeUp);
        let value: Value = serde_json::from_str(&frame).expect("json");
        assert_eq!(value["method"], "ms.remote.control");
        assert_eq!(value["params"]["Cmd"], "Click");
        assert_eq!(value["params"]["DataOfCmd"], "KEY_VOLUP");
        assert_eq!(value["params"]["Option"], "false");
        assert_eq!(value["params"]["TypeOfRemote"], "SendRemoteKey");

        let down: Value = serde_json::from_str(&key_down_frame(TizenKey::Enter)).expect("json");
        assert_eq!(down["params"]["Cmd"], "Press");
        assert_eq!(down["params"]["DataOfCmd"], "KEY_ENTER");
        let up: Value = serde_json::from_str(&key_up_frame(TizenKey::Enter)).expect("json");
        assert_eq!(up["params"]["Cmd"], "Release");
    }

    #[test]
    fn every_documented_key_is_reachable_and_maps_both_ways() {
        for key in TizenKey::all() {
            let word = key.as_str();
            assert!(word.starts_with("KEY_"), "{word}");
            assert_eq!(TizenKey::from_word(word), Some(*key), "{word}");
            assert_eq!(
                TizenKey::from_word(&word.to_ascii_lowercase()),
                Some(*key),
                "{word}"
            );
            assert_eq!(
                TizenKey::from_word(word.strip_prefix("KEY_").unwrap_or(word)),
                Some(*key),
                "{word}"
            );
        }
        for expected in [
            "KEY_VOLUP",
            "KEY_VOLDOWN",
            "KEY_MUTE",
            "KEY_HOME",
            "KEY_UP",
            "KEY_DOWN",
            "KEY_LEFT",
            "KEY_RIGHT",
            "KEY_ENTER",
            "KEY_RETURN",
            "KEY_POWER",
        ] {
            assert!(
                TizenKey::all().iter().any(|key| key.as_str() == expected),
                "the documented key {expected} must be reachable"
            );
        }
    }

    #[test]
    fn an_unknown_or_hostile_key_word_is_refused() {
        let long = "x".repeat(33);
        for word in [
            "",
            "   ",
            "KEY_FACTORY_RESET",
            "KEY_VOLUPX",
            "KEY_",
            long.as_str(),
        ] {
            assert_eq!(TizenKey::from_word(word), None, "{word:?}");
        }
        assert_eq!(TizenKey::from_word(" volup "), Some(TizenKey::VolumeUp));
    }

    #[test]
    fn repeated_frames_are_capped() {
        assert_eq!(repeated_key_frames(TizenKey::VolumeUp, 3).len(), 3);
        assert_eq!(
            repeated_key_frames(TizenKey::VolumeUp, 255).len(),
            usize::from(MAX_KEY_REPEATS)
        );
        assert!(repeated_key_frames(TizenKey::VolumeUp, 0).is_empty());
    }

    #[test]
    fn every_channel_event_parses() {
        assert_eq!(
            parse_message(r#"{"data":{"token":"abc123"},"event":"ms.channel.connect"}"#)
                .expect("parses"),
            TizenMessage::Connected {
                token: Some("abc123".to_owned())
            }
        );
        assert_eq!(
            parse_message(r#"{"event":"ms.channel.connect"}"#).expect("parses"),
            TizenMessage::Connected { token: None }
        );
        assert_eq!(
            parse_message(r#"{"event":"ms.channel.ready"}"#).expect("parses"),
            TizenMessage::Ready
        );
        assert_eq!(
            parse_message(r#"{"event":"ms.channel.disconnect"}"#).expect("parses"),
            TizenMessage::Disconnected
        );
        assert_eq!(
            parse_message(r#"{"data":{"message":"unauthorized"},"event":"ms.error"}"#)
                .expect("parses"),
            TizenMessage::Error {
                message: "unauthorized".to_owned()
            }
        );
        assert_eq!(
            parse_message(r#"{"event":"ms.something.else"}"#).expect("parses"),
            TizenMessage::Other {
                event: "ms.something.else".to_owned()
            }
        );
    }

    #[test]
    fn a_frame_that_is_not_a_channel_event_is_refused() {
        for raw in [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"data":{"token":"abc"}}"#,
            r#"{"event":7}"#,
        ] {
            assert!(parse_message(raw).is_err(), "{raw:?} must be refused");
        }
        let huge = format!(r#"{{"event":"{}"}}"#, "a".repeat(MAX_FRAME_BYTES));
        assert!(
            parse_message(&huge).is_err(),
            "an over-long frame is refused"
        );
    }

    #[test]
    fn a_hostile_token_or_message_is_bounded_and_stripped() {
        let raw = r#"{"data":{"token":"a b\tc\u0000d"},"event":"ms.channel.connect"}"#;
        match parse_message(raw).expect("parses") {
            TizenMessage::Connected { token } => {
                assert_eq!(token.as_deref(), Some("abcd"));
            }
            other => panic!("expected a connect frame, got {other:?}"),
        }

        let raw = format!(
            r#"{{"data":{{"message":"{}"}},"event":"ms.error"}}"#,
            "x\\u0000\\u202e".repeat(300)
        );
        match parse_message(&raw).expect("parses") {
            TizenMessage::Error { message } => {
                assert!(message.chars().count() <= 256);
                assert!(!message.contains('\u{0}'));
                assert!(!message.contains('\u{202E}'));
            }
            other => panic!("expected an error frame, got {other:?}"),
        }
    }

    #[test]
    fn tokens_are_validated_before_they_reach_a_url() {
        assert!(validate_token("abc123").is_ok());
        assert!(validate_token("").is_err());
        assert!(validate_token("a b").is_err());
        assert!(validate_token("a\nb").is_err());
        assert!(validate_token(&"a".repeat(MAX_TOKEN_BYTES + 1)).is_err());
    }
}
