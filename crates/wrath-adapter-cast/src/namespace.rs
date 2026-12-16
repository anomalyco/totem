//! The four standard Cast namespaces: the JSON payloads this adapter sends and the events it
//! reads back.
//!
//! A Cast connection multiplexes several namespaces over one socket, and each namespace has its
//! own vocabulary of `type` words. This module owns that vocabulary as plain values:
//!
//! | Namespace | Sent | Read |
//! | --- | --- | --- |
//! | `urn:x-cast:com.google.cast.tp.connection` | `CONNECT`, `CLOSE` | `CONNECT`, `CLOSE` |
//! | `urn:x-cast:com.google.cast.tp.heartbeat` | `PING`, `PONG` | `PING`, `PONG` |
//! | `urn:x-cast:com.google.cast.receiver` | `GET_STATUS`, `SET_VOLUME`, `LAUNCH`, `STOP` | `RECEIVER_STATUS`, `INVALID_REQUEST` |
//! | `urn:x-cast:com.google.cast.media` | `LOAD`, `PLAY`, `PAUSE`, `STOP`, `SEEK`, `GET_STATUS` | `MEDIA_STATUS` |
//!
//! The namespace names and message words are the ones a Cast receiver accepts on the wire; they
//! are described here from the public Cast protocol documentation
//! (<https://developers.google.com/cast/docs/developers>), and no third-party implementation was
//! used or copied.
//!
//! # A payload is only trusted in its own namespace
//!
//! [`parse_event`] decides what a payload means from the **namespace it arrived on**, not from
//! the `type` word inside it. A message on the media namespace claiming to be a
//! `RECEIVER_STATUS` is an [`CastEvent::Unknown`], so a session cannot forge receiver state —
//! volume, mute and the running application — that only the receiver may report.
//!
//! # Untrusted text
//!
//! Every string a receiver reports is data written by whoever controls it. Titles, artists,
//! application names and status text are bounded and stripped of control and
//! bidirectional-override characters before they leave this module, and a content id that is
//! over-long, empty or carries whitespace is dropped rather than kept.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_cast::namespace;
//!
//! let payload = namespace::set_volume_payload(7, Some(0.5), Some(false))?;
//! assert_eq!(payload["type"], "SET_VOLUME");
//! assert_eq!(payload["volume"]["level"], 0.5);
//!
//! let event = namespace::parse_event(
//!     namespace::RECEIVER_NAMESPACE,
//!     r#"{"type":"RECEIVER_STATUS","status":{"volume":{"level":0.25,"muted":true},
//!        "applications":[{"appId":"CC1AD845","displayName":"Default Media Receiver",
//!        "transportId":"web-1","sessionId":"s-1","namespaces":[{"name":"urn:x-cast:com.google.cast.media"}]}]}}"#,
//! )?;
//! match event {
//!     namespace::CastEvent::ReceiverStatus(status) => {
//!         assert_eq!(status.volume.as_ref().and_then(|v| v.muted), Some(true));
//!         assert_eq!(status.applications.len(), 1);
//!         assert_eq!(status.applications[0].transport_id, "web-1");
//!     }
//!     other => panic!("unexpected event: {other:?}"),
//! }
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

use serde_json::{json, Value};
use wrath_adapter_media::schema::PlaybackState;
use wrath_adapter_media::schema::{normalize_volume, sanitize_text};
use wrath_adapter_sdk::pure::AlgebraError;

use super::frame::CastMessage;

/// The connection namespace: opening and closing a virtual connection.
pub const CONNECTION_NAMESPACE: &str = "urn:x-cast:com.google.cast.tp.connection";
/// The heartbeat namespace: keeping an idle connection alive.
pub const HEARTBEAT_NAMESPACE: &str = "urn:x-cast:com.google.cast.tp.heartbeat";
/// The receiver namespace: volume, the running application, launching and stopping.
pub const RECEIVER_NAMESPACE: &str = "urn:x-cast:com.google.cast.receiver";
/// The media namespace: loading and controlling what a session plays.
pub const MEDIA_NAMESPACE: &str = "urn:x-cast:com.google.cast.media";

/// The sender identifier this adapter uses unless the host names another.
pub const DEFAULT_SENDER_ID: &str = "sender-0";
/// The destination identifier of the receiver itself.
pub const DEFAULT_RECEIVER_ID: &str = "receiver-0";
/// The application id of the receiver's own media player, which needs no cloud account.
pub const DEFAULT_MEDIA_RECEIVER_APP_ID: &str = "CC1AD845";

/// `CONNECT` on the connection namespace.
pub const TYPE_CONNECT: &str = "CONNECT";
/// `CLOSE` on the connection namespace.
pub const TYPE_CLOSE: &str = "CLOSE";
/// `PING` on the heartbeat namespace.
pub const TYPE_PING: &str = "PING";
/// `PONG` on the heartbeat namespace.
pub const TYPE_PONG: &str = "PONG";
/// `GET_STATUS` on the receiver or media namespace.
pub const TYPE_GET_STATUS: &str = "GET_STATUS";
/// `SET_VOLUME` on the receiver namespace.
pub const TYPE_SET_VOLUME: &str = "SET_VOLUME";
/// `LAUNCH` on the receiver namespace.
pub const TYPE_LAUNCH: &str = "LAUNCH";
/// `STOP` on the receiver namespace (stop an application) or the media namespace (stop media).
pub const TYPE_STOP: &str = "STOP";
/// `LOAD` on the media namespace.
pub const TYPE_LOAD: &str = "LOAD";
/// `PLAY` on the media namespace.
pub const TYPE_PLAY: &str = "PLAY";
/// `PAUSE` on the media namespace.
pub const TYPE_PAUSE: &str = "PAUSE";
/// `SEEK` on the media namespace.
pub const TYPE_SEEK: &str = "SEEK";
/// `RECEIVER_STATUS`, the receiver's answer to a receiver-namespace request.
pub const TYPE_RECEIVER_STATUS: &str = "RECEIVER_STATUS";
/// `MEDIA_STATUS`, a session's answer to a media-namespace request.
pub const TYPE_MEDIA_STATUS: &str = "MEDIA_STATUS";
/// `INVALID_REQUEST`, the receiver's refusal.
pub const TYPE_INVALID_REQUEST: &str = "INVALID_REQUEST";

/// Longest identifier (sender, transport or session) accepted, in bytes.
pub const MAX_ID_BYTES: usize = 128;
/// Longest application id accepted, in bytes.
pub const MAX_APP_ID_BYTES: usize = 32;
/// Longest JSON payload this module reads or writes, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 128 * 1024;
/// Longest content id accepted, in bytes.
pub const MAX_CONTENT_ID_BYTES: usize = 2048;
/// Longest content type accepted, in bytes.
pub const MAX_CONTENT_TYPE_BYTES: usize = 64;
/// Most applications read out of one receiver status.
pub const MAX_APPLICATIONS: usize = 16;
/// Most entries read out of one media status.
pub const MAX_MEDIA_STATUS_ENTRIES: usize = 8;
/// Most namespaces read out of one application.
pub const MAX_APPLICATION_NAMESPACES: usize = 16;
/// Longest `type` word compared, in bytes.
pub const MAX_TYPE_WORD_BYTES: usize = 32;
/// The stream type a buffered announcement or media URL is loaded as.
pub const STREAM_TYPE_BUFFERED: &str = "BUFFERED";

/// One volume report: a level and a mute flag, either of which may be absent.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Volume {
    /// Normalized level in `0.0..=1.0`, when reported.
    pub level: Option<f64>,
    /// Whether output is muted, when reported.
    pub muted: Option<bool>,
}

/// One application a receiver reports as running.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Application {
    /// The application id.
    pub app_id: String,
    /// The display name the receiver shows, sanitized.
    pub display_name: Option<String>,
    /// The transport id a sender must address to talk to this application.
    pub transport_id: String,
    /// The session id, when reported.
    pub session_id: Option<String>,
    /// The status text the receiver shows, sanitized.
    pub status_text: Option<String>,
    /// The namespaces this application speaks.
    pub namespaces: Vec<String>,
    /// Whether this is the receiver's idle screen rather than a real application.
    pub is_idle_screen: bool,
}

impl Application {
    /// Whether this application speaks the media namespace.
    #[must_use]
    pub fn speaks_media(&self) -> bool {
        self.namespaces
            .iter()
            .any(|namespace| namespace == MEDIA_NAMESPACE)
    }
}

/// One receiver status report.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ReceiverStatus {
    /// The receiver's volume, when reported.
    pub volume: Option<Volume>,
    /// The applications the receiver reports as running.
    pub applications: Vec<Application>,
}

/// One entry of a media status report.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MediaStatusEntry {
    /// The media session this entry describes.
    pub media_session_id: Option<u64>,
    /// The vendor playback word (`PLAYING`, `PAUSED`, `BUFFERING`, `IDLE`, ...).
    pub player_state: Option<String>,
    /// Playback position in seconds, when reported.
    pub current_time: Option<f64>,
    /// The content id being played, when reported.
    pub content_id: Option<String>,
    /// The content type being played, when reported.
    pub content_type: Option<String>,
    /// Title from the media metadata, sanitized.
    pub title: Option<String>,
    /// Artist from the media metadata, sanitized.
    pub artist: Option<String>,
    /// Subtitle from the media metadata, sanitized.
    pub subtitle: Option<String>,
    /// The session's own volume, when reported.
    pub volume: Option<Volume>,
    /// Why the session went idle, when it says.
    pub idle_reason: Option<String>,
}

/// One thing a payload on a known namespace means.
#[derive(Debug, Clone, PartialEq)]
pub enum CastEvent {
    /// A peer opened a virtual connection.
    Connect,
    /// A peer closed a virtual connection.
    Close,
    /// A peer asked for a heartbeat answer.
    Ping,
    /// A peer answered a heartbeat.
    Pong,
    /// The receiver reported its volume and running applications.
    ReceiverStatus(ReceiverStatus),
    /// A session reported what it is playing.
    MediaStatus(Vec<MediaStatusEntry>),
    /// The receiver refused a request.
    InvalidRequest {
        /// The receiver's own reason, sanitized.
        reason: Option<String>,
    },
    /// A well-formed payload this adapter has no word for.
    Unknown {
        /// The `type` word, when the payload named one.
        kind: Option<String>,
    },
}

impl CastEvent {
    /// Whether this event carries no state at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(
            self,
            Self::Connect | Self::Close | Self::Ping | Self::Pong | Self::Unknown { .. }
        )
    }
}

/// Validates a sender, transport or session identifier.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an empty, over-long or unprintable identifier.
pub fn validate_endpoint_id(raw: &str) -> Result<(), AlgebraError> {
    if raw.is_empty() {
        return Err(unsupported("cast identifier must not be empty"));
    }
    if raw.len() > MAX_ID_BYTES {
        return Err(unsupported("cast identifier is over the length cap"));
    }
    if !raw
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(unsupported(
            "cast identifier may only contain ASCII alphanumerics, '-', '_' and '.'",
        ));
    }
    Ok(())
}

/// Validates an application id.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an empty, over-long or unprintable application id.
pub fn validate_app_id(raw: &str) -> Result<(), AlgebraError> {
    if raw.is_empty() {
        return Err(unsupported("cast application id must not be empty"));
    }
    if raw.len() > MAX_APP_ID_BYTES {
        return Err(unsupported("cast application id is over the length cap"));
    }
    if !raw
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(unsupported(
            "cast application id may only contain ASCII alphanumerics, '-', '_' and '.'",
        ));
    }
    Ok(())
}

/// Validates a content type such as `audio/mpeg`.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an empty, over-long or malformed content type.
pub fn validate_content_type(raw: &str) -> Result<(), AlgebraError> {
    if raw.is_empty() || raw.len() > MAX_CONTENT_TYPE_BYTES {
        return Err(unsupported("content type is empty or over the length cap"));
    }
    let Some((kind, subtype)) = raw.split_once('/') else {
        return Err(unsupported("content type must be 'kind/subtype'"));
    };
    for part in [kind, subtype] {
        if part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'+' | b'.'))
        {
            return Err(unsupported("content type has an unusable kind or subtype"));
        }
    }
    Ok(())
}

/// Validates a request id.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for request id `0`, which a receiver treats as "no id".
pub fn validate_request_id(request_id: u64) -> Result<(), AlgebraError> {
    if request_id == 0 {
        return Err(unsupported("cast request id must be at least 1"));
    }
    Ok(())
}

/// Builds one message on one namespace.
///
/// # Errors
///
/// Whatever [`CastMessage::json`] reports.
pub fn message(
    sender: &str,
    destination: &str,
    namespace: &str,
    payload: &Value,
) -> Result<CastMessage, AlgebraError> {
    CastMessage::json(sender, destination, namespace, payload)
}

/// The `CONNECT` payload.
#[must_use]
pub fn connect_payload() -> Value {
    json!({ "type": TYPE_CONNECT })
}

/// The `CLOSE` payload.
#[must_use]
pub fn close_payload() -> Value {
    json!({ "type": TYPE_CLOSE })
}

/// The `PING` payload.
#[must_use]
pub fn ping_payload() -> Value {
    json!({ "type": TYPE_PING })
}

/// The `PONG` payload.
#[must_use]
pub fn pong_payload() -> Value {
    json!({ "type": TYPE_PONG })
}

/// The receiver `GET_STATUS` payload.
#[must_use]
pub fn get_status_payload(request_id: u64) -> Value {
    json!({ "type": TYPE_GET_STATUS, "requestId": request_id })
}

/// The media `GET_STATUS` payload.
#[must_use]
pub fn media_get_status_payload(request_id: u64) -> Value {
    json!({ "type": TYPE_GET_STATUS, "requestId": request_id })
}

/// The receiver `SET_VOLUME` payload.
///
/// At least one of `level` and `muted` must be present, and a level must be a finite number
/// inside `0.0..=1.0`: an ambiguous volume request must never actuate a receiver at a level
/// nobody asked for.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when neither field is present, when the level is not a
/// finite number in range, or when the request id is `0`.
pub fn set_volume_payload(
    request_id: u64,
    level: Option<f64>,
    muted: Option<bool>,
) -> Result<Value, AlgebraError> {
    validate_request_id(request_id)?;
    if level.is_none() && muted.is_none() {
        return Err(unsupported("set_volume needs a level, a mute flag or both"));
    }
    let mut volume = serde_json::Map::new();
    if let Some(level) = level {
        if !level.is_finite() || !(0.0..=1.0).contains(&level) {
            return Err(unsupported(
                "volume level must be a finite number within 0.0..=1.0",
            ));
        }
        volume.insert("level".to_owned(), json!(level));
    }
    if let Some(muted) = muted {
        volume.insert("muted".to_owned(), json!(muted));
    }
    Ok(json!({
        "type": TYPE_SET_VOLUME,
        "requestId": request_id,
        "volume": Value::Object(volume),
    }))
}

/// The receiver `LAUNCH` payload.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an unusable application id or request id.
pub fn launch_payload(request_id: u64, app_id: &str) -> Result<Value, AlgebraError> {
    validate_request_id(request_id)?;
    validate_app_id(app_id)?;
    Ok(json!({
        "type": TYPE_LAUNCH,
        "requestId": request_id,
        "appId": app_id,
    }))
}

/// The receiver `STOP` payload, which stops one running application.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an unusable session id or request id.
pub fn stop_app_payload(request_id: u64, session_id: &str) -> Result<Value, AlgebraError> {
    validate_request_id(request_id)?;
    validate_endpoint_id(session_id)?;
    Ok(json!({
        "type": TYPE_STOP,
        "requestId": request_id,
        "sessionId": session_id,
    }))
}

/// The media `LOAD` payload for one buffered audio or video URL.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an unusable content id, content type or request id.
pub fn load_payload(
    request_id: u64,
    content_id: &str,
    content_type: &str,
    playback: PlaybackState,
    current_time: Option<f64>,
) -> Result<Value, AlgebraError> {
    validate_request_id(request_id)?;
    validate_content_id(content_id)?;
    validate_content_type(content_type)?;
    let mut load = json!({
        "type": TYPE_LOAD,
        "requestId": request_id,
        "autoplay": playback == PlaybackState::Playing,
        "media": {
            "contentId": content_id,
            "contentType": content_type,
            "streamType": STREAM_TYPE_BUFFERED,
        },
    });
    if let Some(seconds) = current_time.filter(|v| v.is_finite() && *v >= 0.0) {
        load["currentTime"] = json!(seconds);
    }
    Ok(load)
}

/// The media `PLAY` payload.
#[must_use]
pub fn play_payload(request_id: u64) -> Value {
    json!({ "type": TYPE_PLAY, "requestId": request_id })
}

/// The media `PAUSE` payload.
#[must_use]
pub fn pause_payload(request_id: u64) -> Value {
    json!({ "type": TYPE_PAUSE, "requestId": request_id })
}

/// The media `STOP` payload.
#[must_use]
pub fn media_stop_payload(request_id: u64) -> Value {
    json!({ "type": TYPE_STOP, "requestId": request_id })
}

/// The media `SEEK` payload, which resumes playback at the requested position.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a position that is not a finite, non-negative
/// number, or for request id `0`.
pub fn seek_payload(request_id: u64, position_secs: f64) -> Result<Value, AlgebraError> {
    validate_request_id(request_id)?;
    if !position_secs.is_finite() || position_secs < 0.0 {
        return Err(unsupported(
            "seek position must be a finite, non-negative number of seconds",
        ));
    }
    Ok(json!({
        "type": TYPE_SEEK,
        "requestId": request_id,
        "currentTime": position_secs,
        "resumeState": "PLAYBACK_START",
    }))
}

/// Reads one payload as the event its **namespace** says it is.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the payload is over [`MAX_PAYLOAD_BYTES`], is not JSON, is not
/// an object, names no `type` word, or is a status report this module cannot read.
pub fn parse_event(namespace: &str, payload: &str) -> Result<CastEvent, AlgebraError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(decode("cast payload is over the size cap"));
    }
    let value: Value = serde_json::from_str(payload).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| decode("cast payload is not a JSON object"))?;
    let kind = object.get("type").and_then(Value::as_str);
    let Some(kind) = kind else {
        return Err(decode("cast payload names no type word"));
    };
    if kind.len() > MAX_TYPE_WORD_BYTES {
        return Err(decode("cast payload type word is over the length cap"));
    }

    match namespace {
        CONNECTION_NAMESPACE => Ok(match kind {
            TYPE_CONNECT => CastEvent::Connect,
            TYPE_CLOSE => CastEvent::Close,
            _ => CastEvent::Unknown {
                kind: Some(kind.to_owned()),
            },
        }),
        HEARTBEAT_NAMESPACE => Ok(match kind {
            TYPE_PING => CastEvent::Ping,
            TYPE_PONG => CastEvent::Pong,
            _ => CastEvent::Unknown {
                kind: Some(kind.to_owned()),
            },
        }),
        RECEIVER_NAMESPACE => match kind {
            TYPE_RECEIVER_STATUS => Ok(CastEvent::ReceiverStatus(read_receiver_status(object)?)),
            TYPE_INVALID_REQUEST => Ok(CastEvent::InvalidRequest {
                reason: sanitize_text(object.get("reason").and_then(Value::as_str)),
            }),
            _ => Ok(CastEvent::Unknown {
                kind: Some(kind.to_owned()),
            }),
        },
        MEDIA_NAMESPACE => match kind {
            TYPE_MEDIA_STATUS => Ok(CastEvent::MediaStatus(read_media_status(object)?)),
            _ => Ok(CastEvent::Unknown {
                kind: Some(kind.to_owned()),
            }),
        },
        _ => Ok(CastEvent::Unknown {
            kind: Some(kind.to_owned()),
        }),
    }
}

/// Reads the `status` object of a `RECEIVER_STATUS` payload.
fn read_receiver_status(
    object: &serde_json::Map<String, Value>,
) -> Result<ReceiverStatus, AlgebraError> {
    let status = object
        .get("status")
        .and_then(Value::as_object)
        .ok_or_else(|| decode("receiver status payload carries no status object"))?;

    let volume = status
        .get("volume")
        .and_then(Value::as_object)
        .map(|raw| Volume {
            level: normalize_volume(raw.get("level").and_then(Value::as_f64)),
            muted: raw.get("muted").and_then(Value::as_bool),
        });

    let mut applications: Vec<Application> = Vec::new();
    if let Some(list) = status.get("applications").and_then(Value::as_array) {
        for raw in list.iter().take(MAX_APPLICATIONS) {
            let Some(entry) = raw.as_object() else {
                continue;
            };
            let Some(app_id) = entry.get("appId").and_then(Value::as_str) else {
                continue;
            };
            let Some(transport_id) = entry.get("transportId").and_then(Value::as_str) else {
                continue;
            };
            // An application whose identifiers are not safe tokens never becomes a session:
            // a transport id is a destination this adapter would later address.
            if validate_app_id(app_id).is_err() || validate_endpoint_id(transport_id).is_err() {
                continue;
            }
            let session_id = entry
                .get("sessionId")
                .and_then(Value::as_str)
                .filter(|raw| validate_endpoint_id(raw).is_ok())
                .map(str::to_owned);

            let mut namespaces: Vec<String> = Vec::new();
            if let Some(list) = entry.get("namespaces").and_then(Value::as_array) {
                for raw in list.iter().take(MAX_APPLICATION_NAMESPACES) {
                    if let Some(name) = raw.get("name").and_then(Value::as_str) {
                        if name.len() <= MAX_ID_BYTES && !name.chars().any(char::is_control) {
                            namespaces.push(name.to_owned());
                        }
                    }
                }
            }

            applications.push(Application {
                app_id: app_id.to_owned(),
                display_name: sanitize_text(entry.get("displayName").and_then(Value::as_str)),
                transport_id: transport_id.to_owned(),
                session_id,
                status_text: sanitize_text(entry.get("statusText").and_then(Value::as_str)),
                namespaces,
                is_idle_screen: entry
                    .get("isIdleScreen")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
    }

    Ok(ReceiverStatus {
        volume,
        applications,
    })
}

/// Reads the `status` member of a `MEDIA_STATUS` payload, which may be one object or a list.
fn read_media_status(
    object: &serde_json::Map<String, Value>,
) -> Result<Vec<MediaStatusEntry>, AlgebraError> {
    let status = object
        .get("status")
        .ok_or_else(|| decode("media status payload carries no status member"))?;

    let raw_entries: Vec<&Value> = match status {
        Value::Array(list) => list.iter().take(MAX_MEDIA_STATUS_ENTRIES).collect(),
        Value::Object(_) => vec![status],
        _ => {
            return Err(decode(
                "media status member is neither an object nor a list",
            ))
        }
    };

    let mut entries: Vec<MediaStatusEntry> = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        let Some(entry) = raw.as_object() else {
            continue;
        };
        let media = entry.get("media").and_then(Value::as_object);
        let metadata = media
            .and_then(|media| media.get("metadata"))
            .and_then(Value::as_object);
        let current_time = entry
            .get("currentTime")
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite() && *value >= 0.0);

        entries.push(MediaStatusEntry {
            media_session_id: entry.get("mediaSessionId").and_then(Value::as_u64),
            player_state: bounded_word(entry.get("playerState").and_then(Value::as_str)),
            current_time,
            content_id: media
                .and_then(|media| media.get("contentId"))
                .and_then(Value::as_str)
                .and_then(clean_content_id),
            content_type: media
                .and_then(|media| media.get("contentType"))
                .and_then(Value::as_str)
                .filter(|raw| validate_content_type(raw).is_ok())
                .map(str::to_owned),
            title: sanitize_text(
                metadata
                    .and_then(|meta| meta.get("title"))
                    .and_then(Value::as_str),
            ),
            artist: sanitize_text(
                metadata
                    .and_then(|meta| meta.get("artist"))
                    .and_then(Value::as_str),
            ),
            subtitle: sanitize_text(
                metadata
                    .and_then(|meta| meta.get("subtitle"))
                    .and_then(Value::as_str),
            ),
            volume: entry
                .get("volume")
                .and_then(Value::as_object)
                .map(|raw| Volume {
                    level: normalize_volume(raw.get("level").and_then(Value::as_f64)),
                    muted: raw.get("muted").and_then(Value::as_bool),
                }),
            idle_reason: bounded_word(entry.get("idleReason").and_then(Value::as_str)),
        });
    }

    if entries.is_empty() {
        return Err(decode("media status payload carries no readable entry"));
    }
    Ok(entries)
}

/// Validates a content id this adapter is willing to send or keep.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for an empty, over-long or whitespace-carrying id.
pub fn validate_content_id(raw: &str) -> Result<(), AlgebraError> {
    if raw.is_empty() || raw.len() > MAX_CONTENT_ID_BYTES {
        return Err(unsupported("content id is empty or over the length cap"));
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(unsupported(
            "content id must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Keeps a reported content id only when it is one this adapter would accept.
fn clean_content_id(raw: &str) -> Option<String> {
    if validate_content_id(raw).is_ok() {
        Some(raw.to_owned())
    } else {
        None
    }
}

/// Keeps a vendor word only when it is short enough to compare.
fn bounded_word(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    if raw.len() > MAX_TYPE_WORD_BYTES {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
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

    #[test]
    fn connection_and_heartbeat_words_are_read_in_their_own_namespace() {
        assert_eq!(
            parse_event(CONNECTION_NAMESPACE, r#"{"type":"CONNECT"}"#).expect("connect"),
            CastEvent::Connect
        );
        assert_eq!(
            parse_event(CONNECTION_NAMESPACE, r#"{"type":"CLOSE"}"#).expect("close"),
            CastEvent::Close
        );
        assert_eq!(
            parse_event(HEARTBEAT_NAMESPACE, r#"{"type":"PING"}"#).expect("ping"),
            CastEvent::Ping
        );
        assert_eq!(
            parse_event(HEARTBEAT_NAMESPACE, r#"{"type":"PONG"}"#).expect("pong"),
            CastEvent::Pong
        );
        assert!(CastEvent::Ping.is_empty());
        assert!(!CastEvent::ReceiverStatus(ReceiverStatus::default()).is_empty());
    }

    #[test]
    fn a_type_word_is_only_trusted_on_its_own_namespace() {
        let forged =
            r#"{"type":"RECEIVER_STATUS","status":{"volume":{"level":1.0,"muted":false}}}"#;
        match parse_event(MEDIA_NAMESPACE, forged).expect("parses") {
            CastEvent::Unknown { kind } => assert_eq!(kind.as_deref(), Some("RECEIVER_STATUS")),
            other => panic!("a media-namespace payload must not become receiver state: {other:?}"),
        }
        match parse_event(CONNECTION_NAMESPACE, r#"{"type":"PING"}"#).expect("parses") {
            CastEvent::Unknown { kind } => assert_eq!(kind.as_deref(), Some("PING")),
            other => panic!("unexpected: {other:?}"),
        }
        match parse_event("urn:x-cast:com.example.other", r#"{"type":"PING"}"#).expect("parses") {
            CastEvent::Unknown { .. } => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn a_receiver_status_is_read_with_its_volume_and_applications() {
        let payload = r#"{"type":"RECEIVER_STATUS","requestId":1,"status":{
            "volume":{"level":0.42,"muted":true},
            "applications":[
              {"appId":"CC1AD845","displayName":"Default Media Receiver","transportId":"web-1",
               "sessionId":"session-1","statusText":"Ready To Cast",
               "namespaces":[{"name":"urn:x-cast:com.google.cast.media"}]},
              {"appId":"BACKDROP","displayName":"Backdrop","transportId":"web-2","isIdleScreen":true}
            ]}}"#;
        let CastEvent::ReceiverStatus(status) =
            parse_event(RECEIVER_NAMESPACE, payload).expect("parses")
        else {
            panic!("expected a receiver status");
        };

        let volume = status.volume.expect("volume");
        assert_eq!(volume.level, Some(0.42));
        assert_eq!(volume.muted, Some(true));
        assert_eq!(status.applications.len(), 2);
        assert_eq!(status.applications[0].app_id, "CC1AD845");
        assert_eq!(status.applications[0].transport_id, "web-1");
        assert_eq!(
            status.applications[0].session_id.as_deref(),
            Some("session-1")
        );
        assert_eq!(
            status.applications[0].display_name.as_deref(),
            Some("Default Media Receiver")
        );
        assert_eq!(
            status.applications[0].status_text.as_deref(),
            Some("Ready To Cast")
        );
        assert!(status.applications[0].speaks_media());
        assert!(!status.applications[1].speaks_media());
        assert!(status.applications[1].is_idle_screen);
    }

    #[test]
    fn a_receiver_status_without_a_status_object_is_refused() {
        assert!(parse_event(RECEIVER_NAMESPACE, r#"{"type":"RECEIVER_STATUS"}"#).is_err());
        assert!(parse_event(
            RECEIVER_NAMESPACE,
            r#"{"type":"RECEIVER_STATUS","status":7}"#
        )
        .is_err());
    }

    #[test]
    fn an_application_with_a_refused_identifier_never_becomes_a_session() {
        let payload = r#"{"type":"RECEIVER_STATUS","status":{"applications":[
            {"appId":"CC1AD845","transportId":"web 1"},
            {"appId":"../etc","transportId":"web-2"},
            {"appId":"CC1AD845"},
            {"appId":"CC1AD845","transportId":"web-3","sessionId":"bad session"}
        ]}}"#;
        let CastEvent::ReceiverStatus(status) =
            parse_event(RECEIVER_NAMESPACE, payload).expect("parses")
        else {
            panic!("expected a receiver status");
        };
        assert_eq!(status.applications.len(), 1);
        assert_eq!(status.applications[0].transport_id, "web-3");
        assert_eq!(status.applications[0].session_id, None);
    }

    #[test]
    fn a_media_status_is_read_from_a_list_or_a_single_object() {
        let list = r#"{"type":"MEDIA_STATUS","status":[
            {"mediaSessionId":7,"playerState":"PLAYING","currentTime":12.5,
             "media":{"contentId":"http://192.168.1.10/a.mp3","contentType":"audio/mpeg",
                      "metadata":{"title":"Example Track","artist":"Example Artist","subtitle":"Album"}},
             "volume":{"level":0.5,"muted":false}},
            {"mediaSessionId":8,"playerState":"IDLE","idleReason":"FINISHED"}
        ]}"#;
        let CastEvent::MediaStatus(entries) = parse_event(MEDIA_NAMESPACE, list).expect("parses")
        else {
            panic!("expected a media status");
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].media_session_id, Some(7));
        assert_eq!(entries[0].player_state.as_deref(), Some("PLAYING"));
        assert_eq!(entries[0].current_time, Some(12.5));
        assert_eq!(
            entries[0].content_id.as_deref(),
            Some("http://192.168.1.10/a.mp3")
        );
        assert_eq!(entries[0].content_type.as_deref(), Some("audio/mpeg"));
        assert_eq!(entries[0].title.as_deref(), Some("Example Track"));
        assert_eq!(entries[0].artist.as_deref(), Some("Example Artist"));
        assert_eq!(entries[0].subtitle.as_deref(), Some("Album"));
        assert_eq!(entries[0].volume.and_then(|v| v.level), Some(0.5));
        assert_eq!(entries[1].idle_reason.as_deref(), Some("FINISHED"));

        let single = r#"{"type":"MEDIA_STATUS","status":{"playerState":"PAUSED"}}"#;
        let CastEvent::MediaStatus(entries) = parse_event(MEDIA_NAMESPACE, single).expect("parses")
        else {
            panic!("expected a media status");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].player_state.as_deref(), Some("PAUSED"));
    }

    #[test]
    fn hostile_media_status_values_are_dropped_rather_than_kept() {
        let payload = r#"{"type":"MEDIA_STATUS","status":{"playerState":"PLAYING",
            "currentTime":-4.0,
            "media":{"contentId":"http://192.168.1.10/a b.mp3","contentType":"nonsense",
                     "metadata":{"title":"Ti\u0000tle","artist":"  ","subtitle":null}},
            "volume":{"level":42.0}}}"#;
        let CastEvent::MediaStatus(entries) =
            parse_event(MEDIA_NAMESPACE, payload).expect("parses")
        else {
            panic!("expected a media status");
        };
        let entry = &entries[0];
        assert_eq!(entry.current_time, None, "a negative position is dropped");
        assert_eq!(entry.content_id, None, "a whitespace content id is dropped");
        assert_eq!(
            entry.content_type, None,
            "an unusable content type is dropped"
        );
        assert_eq!(entry.title.as_deref(), Some("Title"));
        assert_eq!(entry.artist, None, "whitespace-only text becomes absent");
        assert_eq!(entry.subtitle, None);
        assert_eq!(
            entry.volume.and_then(|v| v.level),
            Some(1.0),
            "a reported level is clamped, not trusted"
        );
    }

    #[test]
    fn an_empty_or_unreadable_media_status_is_refused() {
        assert!(parse_event(MEDIA_NAMESPACE, r#"{"type":"MEDIA_STATUS"}"#).is_err());
        assert!(parse_event(MEDIA_NAMESPACE, r#"{"type":"MEDIA_STATUS","status":[]}"#).is_err());
        assert!(parse_event(MEDIA_NAMESPACE, r#"{"type":"MEDIA_STATUS","status":7}"#).is_err());
        assert!(
            parse_event(MEDIA_NAMESPACE, r#"{"type":"MEDIA_STATUS","status":[7]}"#).is_err(),
            "a list of non-objects carries no readable entry"
        );
    }

    #[test]
    fn malformed_payloads_are_refused() {
        for bad in [
            "",
            "not json",
            "[]",
            "7",
            "{}",
            r#"{"type":7}"#,
            r#"{"type":null}"#,
        ] {
            assert!(
                parse_event(RECEIVER_NAMESPACE, bad).is_err(),
                "{bad:?} must be refused"
            );
        }
        let long_type = format!(r#"{{"type":"{}"}}"#, "a".repeat(MAX_TYPE_WORD_BYTES + 1));
        assert!(parse_event(RECEIVER_NAMESPACE, &long_type).is_err());

        let oversized = format!(
            r#"{{"type":"RECEIVER_STATUS","status":{{"x":"{}"}}}}"#,
            "a".repeat(MAX_PAYLOAD_BYTES)
        );
        assert!(parse_event(RECEIVER_NAMESPACE, &oversized).is_err());
    }

    #[test]
    fn an_invalid_request_is_reported_with_a_sanitized_reason() {
        let event = parse_event(
            RECEIVER_NAMESPACE,
            r#"{"type":"INVALID_REQUEST","reason":"bad app\u0000id"}"#,
        )
        .expect("parses");
        assert_eq!(
            event,
            CastEvent::InvalidRequest {
                reason: Some("bad appid".to_owned())
            }
        );
        let event =
            parse_event(RECEIVER_NAMESPACE, r#"{"type":"INVALID_REQUEST"}"#).expect("parses");
        assert_eq!(event, CastEvent::InvalidRequest { reason: None });
    }

    #[test]
    fn request_payloads_are_built_with_the_documented_words() {
        assert_eq!(connect_payload()["type"], "CONNECT");
        assert_eq!(close_payload()["type"], "CLOSE");
        assert_eq!(ping_payload()["type"], "PING");
        assert_eq!(pong_payload()["type"], "PONG");
        assert_eq!(get_status_payload(3)["requestId"], 3);
        assert_eq!(media_get_status_payload(4)["type"], "GET_STATUS");
        assert_eq!(play_payload(1)["type"], "PLAY");
        assert_eq!(pause_payload(1)["type"], "PAUSE");
        assert_eq!(media_stop_payload(1)["type"], "STOP");

        let volume = set_volume_payload(2, Some(0.5), Some(true)).expect("volume");
        assert_eq!(volume["type"], "SET_VOLUME");
        assert_eq!(volume["volume"]["level"], 0.5);
        assert_eq!(volume["volume"]["muted"], true);

        let level_only = set_volume_payload(2, Some(0.25), None).expect("volume");
        assert!(level_only["volume"].get("muted").is_none());
        let muted_only = set_volume_payload(2, None, Some(false)).expect("volume");
        assert!(muted_only["volume"].get("level").is_none());

        let launch = launch_payload(5, DEFAULT_MEDIA_RECEIVER_APP_ID).expect("launch");
        assert_eq!(launch["appId"], DEFAULT_MEDIA_RECEIVER_APP_ID);

        let stop = stop_app_payload(6, "session-1").expect("stop");
        assert_eq!(stop["sessionId"], "session-1");

        let load = load_payload(
            7,
            "http://192.168.1.10/a.mp3",
            "audio/mpeg",
            PlaybackState::Playing,
            None,
        )
        .expect("load");
        assert_eq!(load["type"], "LOAD");
        assert_eq!(load["autoplay"], true);
        assert_eq!(load["media"]["contentId"], "http://192.168.1.10/a.mp3");
        assert_eq!(load["media"]["contentType"], "audio/mpeg");
        assert_eq!(load["media"]["streamType"], STREAM_TYPE_BUFFERED);

        let seek = seek_payload(8, 90.0).expect("seek");
        assert_eq!(seek["currentTime"], 90.0);
        assert_eq!(seek["resumeState"], "PLAYBACK_START");
    }

    #[test]
    fn request_payloads_refuse_ambiguous_or_unusable_arguments() {
        assert!(set_volume_payload(1, None, None).is_err());
        assert!(set_volume_payload(1, Some(1.5), None).is_err());
        assert!(set_volume_payload(1, Some(f64::NAN), None).is_err());
        assert!(set_volume_payload(0, Some(0.5), None).is_err());
        assert!(launch_payload(1, "").is_err());
        assert!(launch_payload(1, "../etc").is_err());
        assert!(launch_payload(1, &"a".repeat(MAX_APP_ID_BYTES + 1)).is_err());
        assert!(launch_payload(0, DEFAULT_MEDIA_RECEIVER_APP_ID).is_err());
        assert!(stop_app_payload(1, "bad session").is_err());
        assert!(load_payload(1, "", "audio/mpeg", PlaybackState::Playing, None).is_err());
        assert!(load_payload(
            1,
            "http://192.168.1.10/a b.mp3",
            "audio/mpeg",
            PlaybackState::Playing,
            None
        )
        .is_err());
        assert!(load_payload(
            1,
            "http://192.168.1.10/a.mp3",
            "nonsense",
            PlaybackState::Playing,
            None
        )
        .is_err());
        assert!(load_payload(
            1,
            "http://192.168.1.10/a.mp3",
            "audio/",
            PlaybackState::Playing,
            None
        )
        .is_err());
        assert!(seek_payload(1, -1.0).is_err());
        assert!(seek_payload(1, f64::INFINITY).is_err());
        assert!(seek_payload(0, 1.0).is_err());
    }

    #[test]
    fn identifiers_are_validated_as_safe_tokens() {
        for good in ["sender-0", "web-1", "session_1", "a.b", "ABC123"] {
            assert!(validate_endpoint_id(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "web 1",
            "web/1",
            "web\n1",
            "../etc",
            &"a".repeat(MAX_ID_BYTES + 1),
        ] {
            assert!(validate_endpoint_id(bad).is_err(), "{bad:?}");
        }
        assert!(validate_app_id(DEFAULT_MEDIA_RECEIVER_APP_ID).is_ok());
        assert!(validate_app_id(&"a".repeat(MAX_APP_ID_BYTES + 1)).is_err());
        assert!(validate_content_type("audio/mpeg").is_ok());
        assert!(validate_content_type("application/vnd.example+json").is_ok());
        assert!(validate_content_type("audio").is_err());
        assert!(validate_content_type("/mpeg").is_err());
        assert!(validate_content_type("audio/mp eg").is_err());
        assert!(validate_content_id("http://192.168.1.10/a.mp3").is_ok());
        assert!(validate_content_id("http://192.168.1.10/a\n.mp3").is_err());
        assert!(validate_content_id(&"a".repeat(MAX_CONTENT_ID_BYTES + 1)).is_err());
    }

    #[test]
    fn a_message_helper_builds_a_wire_message() {
        let built = message(
            DEFAULT_SENDER_ID,
            DEFAULT_RECEIVER_ID,
            HEARTBEAT_NAMESPACE,
            &ping_payload(),
        )
        .expect("message");
        assert_eq!(built.namespace, HEARTBEAT_NAMESPACE);
        assert_eq!(built.source_id, DEFAULT_SENDER_ID);
        assert_eq!(built.destination_id, DEFAULT_RECEIVER_ID);
        assert_eq!(built.payload_text(), Some(r#"{"type":"PING"}"#));
        assert!(built.is_namespace(HEARTBEAT_NAMESPACE));
        assert!(!built.is_namespace(MEDIA_NAMESPACE));
    }

    #[test]
    fn parsing_is_deterministic() {
        let payload = r#"{"type":"RECEIVER_STATUS","status":{"volume":{"level":0.5}}}"#;
        assert_eq!(
            parse_event(RECEIVER_NAMESPACE, payload).expect("parses"),
            parse_event(RECEIVER_NAMESPACE, payload).expect("parses")
        );
    }
}
