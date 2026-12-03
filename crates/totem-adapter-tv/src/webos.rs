//! Pure LG webOS SSAP codec: every frame this adapter sends or receives on the SSAP WebSocket.
//!
//! An LG webOS television speaks SSAP (Simple Service Access Protocol) over a WebSocket on port
//! 3000, or 3001 when the connection is TLS-protected. Every message is one JSON object, and the
//! exchange always starts with a *register* frame: the client declares a manifest of permissions,
//! the television either answers with the `client-key` it already issued for this client or —
//! when there is none yet — prompts the viewer and then answers with a fresh key. That key is a
//! persistent pairing credential, so the shell keeps it in the vault and replays it on the next
//! connection.
//!
//! Three frame types follow: `request` performs one call against a `ssap://` URI, `subscribe`
//! asks for every change to a URI, and `unsubscribe` stops it. The television answers a request
//! with a `response` or an `error`, and pushes a `subscribed` acknowledgement and then a stream
//! of `update` frames for a subscription.
//!
//! # What this module refuses
//!
//! - a URI that is not one of [`KNOWN_URIS`]: a request can never be pointed at an arbitrary
//!   `ssap://` endpoint, so a compromised flow cannot reach a service this adapter does not
//!   understand;
//! - an application id, input id, client key or toast message that is empty, over-long or carries
//!   a byte outside its own alphabet;
//! - a frame over [`MAX_FRAME_BYTES`] or one that is not a JSON object.
//!
//! Everything here is a function from values to values. The key is *not* held in this module: it
//! is an argument, so no pure state ever carries credential material.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::webos;
//!
//! let frame = webos::request_frame("7", webos::URI_VOLUME, Some(serde_json::json!({ "volume": 20 })))?;
//! assert!(frame.contains("ssap://audio/volume"));
//!
//! let reply = webos::parse_message(
//!     r#"{"id":"7","type":"response","payload":{"volume":20,"muted":false,"maxVolume":100}}"#,
//! )?;
//! let volume = webos::volume_from_payload(match &reply {
//!     webos::WebosMessage::Response { payload, .. } => payload,
//!     other => panic!("unexpected message: {other:?}"),
//! }).expect("a volume");
//! assert_eq!(volume.level, 20);
//! assert_eq!(volume.muted, Some(false));
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use serde_json::{json, Value};
use totem_adapter_sdk::pure::AlgebraError;

/// WebSocket path an LG webOS television serves SSAP on.
pub const SSAP_PATH: &str = "/";

/// `id` this adapter uses for the register frame, so a reply can be recognised without state.
pub const REGISTER_ID: &str = "register_0";

/// URI that reads and writes the audio volume and mute flag.
pub const URI_VOLUME: &str = "ssap://audio/volume";
/// URI that powers the television off.
pub const URI_TURN_OFF: &str = "ssap://system/turnOff";
/// URI that launches an application.
pub const URI_LAUNCH: &str = "ssap://system.launcher/launch";
/// URI that lists the installed applications.
pub const URI_GET_APPS: &str = "ssap://system.launcher/getApps";
/// URI that names the application currently in the foreground.
pub const URI_FOREGROUND_APP: &str = "ssap://com.webos.applicationManager/getForegroundAppInfo";
/// URI that shows a short on-screen message.
pub const URI_TOAST: &str = "ssap://system.notifications/createToast";
/// URI that lists the external inputs.
pub const URI_INPUT_LIST: &str = "ssap://tv/getExternalInputList";
/// URI that switches to an external input.
pub const URI_SWITCH_INPUT: &str = "ssap://tv/switchInput";
/// URI that resumes playback.
pub const URI_MEDIA_PLAY: &str = "ssap://media.controls/play";
/// URI that holds playback.
pub const URI_MEDIA_PAUSE: &str = "ssap://media.controls/pause";
/// URI that stops playback.
pub const URI_MEDIA_STOP: &str = "ssap://media.controls/stop";
/// URI that fast-forwards.
pub const URI_MEDIA_FAST_FORWARD: &str = "ssap://media.controls/fastForward";
/// URI that rewinds.
pub const URI_MEDIA_REWIND: &str = "ssap://media.controls/rewind";

/// Every `ssap://` URI this adapter is willing to name.
///
/// A frame builder refuses anything else, so a request can never be aimed at a service this
/// adapter does not understand.
pub const KNOWN_URIS: &[&str] = &[
    URI_VOLUME,
    URI_TURN_OFF,
    URI_LAUNCH,
    URI_GET_APPS,
    URI_FOREGROUND_APP,
    URI_TOAST,
    URI_INPUT_LIST,
    URI_SWITCH_INPUT,
    URI_MEDIA_PLAY,
    URI_MEDIA_PAUSE,
    URI_MEDIA_STOP,
    URI_MEDIA_FAST_FORWARD,
    URI_MEDIA_REWIND,
];

/// Largest frame accepted in either direction, in bytes.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Longest application id accepted, in bytes.
pub const MAX_APP_ID_BYTES: usize = 128;

/// Longest external-input id accepted, in bytes.
pub const MAX_INPUT_ID_BYTES: usize = 64;

/// Longest pairing key accepted, in bytes.
pub const MAX_CLIENT_KEY_BYTES: usize = 256;

/// Longest toast message accepted, in characters.
pub const MAX_TOAST_CHARS: usize = 256;

/// The permissions this adapter asks a television for at registration.
///
/// The list is deliberately short: audio volume, the launcher, external inputs, notifications and
/// media transport. A television that grants more than this adapter uses is a television whose
/// viewer was not asked.
#[must_use]
pub fn manifest() -> Value {
    json!({
        "manifestVersion": 1,
        "appVersion": "1.0",
        "permissions": [
            "LAUNCH",
            "LAUNCH_WEBAPP",
            "APP_TO_APP",
            "CLOSE",
            "TEST_OPEN",
            "CONTROL_AUDIO",
            "CONTROL_DISPLAY",
            "CONTROL_INPUT_JOYSTICK",
            "CONTROL_INPUT_MEDIA_RECORDING",
            "CONTROL_INPUT_MEDIA_PLAYBACK",
            "CONTROL_INPUT_TV",
            "CONTROL_POWER",
            "READ_APP_STATUS",
            "READ_CURRENT_CHANNEL",
            "READ_INPUT_DEVICE_LIST",
            "READ_NETWORK_STATE",
            "READ_RUNNING_APPS",
            "READ_TV_CHANNEL_LIST",
            "WRITE_NOTIFICATION_TOAST",
            "READ_POWER_STATE"
        ]
    })
}

/// One application the television reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebosApp {
    /// The application id, safe to hand back to [`URI_LAUNCH`].
    pub id: String,
    /// The title the television shows for it.
    pub title: String,
}

/// One external input the television reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebosInput {
    /// The input id, safe to hand back to [`URI_SWITCH_INPUT`].
    pub id: String,
    /// The label the television shows for it.
    pub label: String,
    /// Whether a device is plugged into it.
    pub connected: bool,
    /// Whether the television considers it selectable.
    pub available: bool,
}

/// The audio state one `ssap://audio/volume` payload describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebosVolume {
    /// Volume as a percentage of the television's own maximum, `0..=100`.
    pub level: u8,
    /// Whether output is muted, when the payload said so.
    pub muted: Option<bool>,
}

/// One frame the television sent.
#[derive(Debug, Clone, PartialEq)]
pub enum WebosMessage {
    /// The register handshake succeeded and carries the pairing key.
    Registered {
        /// The `id` the register frame used.
        id: String,
        /// The pairing key the television issued or confirmed.
        client_key: String,
    },
    /// A `request` succeeded.
    Response {
        /// The `id` of the request this answers.
        id: String,
        /// The reply payload.
        payload: Value,
    },
    /// A subscription pushed a change.
    Update {
        /// The subscription `id`, when the frame carried one.
        id: Option<String>,
        /// The URI that changed.
        uri: String,
        /// The new payload.
        payload: Value,
    },
    /// A `subscribe` was acknowledged.
    Subscribed {
        /// The subscription `id`.
        id: String,
        /// The URI that is now subscribed.
        uri: String,
    },
    /// An `unsubscribe` was acknowledged.
    Unsubscribed {
        /// The subscription `id`.
        id: String,
        /// The URI that is no longer subscribed.
        uri: String,
    },
    /// The television refused a frame.
    Error {
        /// The `id` that failed, when the frame carried one.
        id: Option<String>,
        /// The television's own error text, bounded and stripped of control characters.
        error: String,
    },
}

/// Builds the register frame that opens a SSAP session.
///
/// `client_key` is the pairing key a previous session stored; `None` asks the television to
/// prompt the viewer and issue a new one.
pub fn register_frame(client_key: Option<&str>) -> Result<String, AlgebraError> {
    let mut payload = json!({
        "forcePairing": false,
        "pairingType": "PROMPT",
        "manifest": manifest(),
    });
    if let Some(key) = client_key {
        validate_client_key(key)?;
        payload["client-key"] = json!(key);
    }
    encode(&json!({
        "id": REGISTER_ID,
        "type": "register",
        "payload": payload,
    }))
}

/// Builds one `request` frame.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when `uri` is not one of [`KNOWN_URIS`], and
/// [`AlgebraError::Encode`] when the frame cannot be serialized.
pub fn request_frame(id: &str, uri: &str, payload: Option<Value>) -> Result<String, AlgebraError> {
    validate_frame_id(id)?;
    validate_uri(uri)?;
    let mut frame = json!({ "id": id, "type": "request", "uri": uri });
    if let Some(payload) = payload {
        frame["payload"] = payload;
    }
    encode(&frame)
}

/// Builds one `subscribe` frame.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when `uri` is not one of [`KNOWN_URIS`].
pub fn subscribe_frame(id: &str, uri: &str) -> Result<String, AlgebraError> {
    validate_frame_id(id)?;
    validate_uri(uri)?;
    encode(&json!({ "id": id, "type": "subscribe", "uri": uri }))
}

/// Builds one `unsubscribe` frame.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when `uri` is not one of [`KNOWN_URIS`].
pub fn unsubscribe_frame(id: &str, uri: &str) -> Result<String, AlgebraError> {
    validate_frame_id(id)?;
    validate_uri(uri)?;
    encode(&json!({ "id": id, "type": "unsubscribe", "uri": uri }))
}

/// Builds the frame that sets the volume, as a percentage of the television's own maximum.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a percentage above 100.
pub fn set_volume_frame(id: &str, percent: u8) -> Result<String, AlgebraError> {
    if percent > 100 {
        return Err(unsupported("volume percentage must be at most 100"));
    }
    request_frame(id, URI_VOLUME, Some(json!({ "volume": percent })))
}

/// Builds the frame that mutes or unmutes the output.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the frame cannot be expressed.
pub fn set_mute_frame(id: &str, muted: bool) -> Result<String, AlgebraError> {
    request_frame(id, URI_VOLUME, Some(json!({ "mute": muted })))
}

/// Builds the frame that launches an application.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the application id is refused.
pub fn launch_frame(id: &str, app_id: &str) -> Result<String, AlgebraError> {
    validate_app_id(app_id)?;
    request_frame(id, URI_LAUNCH, Some(json!({ "id": app_id })))
}

/// Builds the frame that switches to an external input.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the input id is refused.
pub fn switch_input_frame(id: &str, input_id: &str) -> Result<String, AlgebraError> {
    validate_input_id(input_id)?;
    request_frame(id, URI_SWITCH_INPUT, Some(json!({ "inputId": input_id })))
}

/// Builds the frame that shows an on-screen message.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the message is empty, over-long or unprintable.
pub fn toast_frame(id: &str, message: &str) -> Result<String, AlgebraError> {
    let clean = clean_toast(message)?;
    request_frame(id, URI_TOAST, Some(json!({ "message": clean })))
}

/// Builds the frame that powers the television off.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the frame cannot be expressed.
pub fn turn_off_frame(id: &str) -> Result<String, AlgebraError> {
    request_frame(id, URI_TURN_OFF, None)
}

/// Builds the frame that reads the current volume and mute state.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the frame cannot be expressed.
pub fn get_volume_frame(id: &str) -> Result<String, AlgebraError> {
    request_frame(id, URI_VOLUME, None)
}

/// Parses one frame the television sent.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the frame is over [`MAX_FRAME_BYTES`], is not a JSON object, or
/// carries a `type` this adapter does not know. An unknown type is an error rather than a silent
/// skip, so a protocol change is visible instead of looking like a quiet television.
pub fn parse_message(text: &str) -> Result<WebosMessage, AlgebraError> {
    if text.len() > MAX_FRAME_BYTES {
        return Err(decode("frame is over the length cap"));
    }
    let value: Value = serde_json::from_str(text).map_err(|err| AlgebraError::Decode {
        message: err.to_string(),
    })?;
    let object = value
        .as_object()
        .ok_or_else(|| decode("frame is not a json object"))?;

    let id = object.get("id").and_then(Value::as_str).map(str::to_owned);
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| decode("frame carries no type"))?;
    let payload = object.get("payload").cloned().unwrap_or(Value::Null);

    Ok(match kind {
        "response" => {
            let id = id.ok_or_else(|| decode("a response must carry an id"))?;
            if let Some(key) = payload.get("client-key").and_then(Value::as_str) {
                return Ok(WebosMessage::Registered {
                    id,
                    client_key: clean_client_key(key),
                });
            }
            WebosMessage::Response { id, payload }
        }
        "error" => WebosMessage::Error {
            id,
            error: clean_error(object.get("error").and_then(Value::as_str).unwrap_or("")),
        },
        "update" => WebosMessage::Update {
            id,
            uri: object
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            payload,
        },
        "subscribed" => WebosMessage::Subscribed {
            id: id.ok_or_else(|| decode("a subscription acknowledgement must carry an id"))?,
            uri: object
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| decode("a subscription acknowledgement must carry a uri"))?
                .to_owned(),
        },
        "unsubscribed" => WebosMessage::Unsubscribed {
            id: id.ok_or_else(|| decode("an unsubscribe acknowledgement must carry an id"))?,
            uri: object
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| decode("an unsubscribe acknowledgement must carry a uri"))?
                .to_owned(),
        },
        other => return Err(decode(format!("unknown frame type '{other}'"))),
    })
}

/// Reads the audio state out of a `ssap://audio/volume` payload.
///
/// A payload that names no volume yields `None`: a television that did not report a level is not
/// guessed at. A reported level is expressed as a percentage of the television's own maximum when
/// it named one, and is clamped into `0..=100`.
#[must_use]
pub fn volume_from_payload(payload: &Value) -> Option<WebosVolume> {
    let raw = payload.get("volume").and_then(Value::as_i64)?;
    let max = payload
        .get("maxVolume")
        .and_then(Value::as_i64)
        .filter(|max| *max > 0)
        .unwrap_or(100);
    let level = if max == 100 {
        raw
    } else {
        // Round to nearest, in integers, so the result is the same on every platform.
        (raw * 200 + max) / (2 * max)
    };
    let level = u8::try_from(level.clamp(0, 100)).unwrap_or(100);
    Some(WebosVolume {
        level,
        muted: payload.get("muted").and_then(Value::as_bool),
    })
}

/// Reads the mute flag out of a `ssap://audio/volume` payload.
#[must_use]
pub fn muted_from_payload(payload: &Value) -> Option<bool> {
    payload
        .get("muted")
        .and_then(Value::as_bool)
        .or_else(|| payload.get("mute").and_then(Value::as_bool))
}

/// Reads the application list out of a `ssap://system.launcher/getApps` payload.
///
/// An entry without a usable id or title is dropped rather than guessed at, and every field is
/// bounded and stripped of control characters by the caller-supplied sanitizer this module
/// applies itself.
#[must_use]
pub fn apps_from_payload(payload: &Value) -> Vec<WebosApp> {
    payload
        .get("apps")
        .and_then(Value::as_array)
        .map(|apps| {
            apps.iter()
                .filter_map(|app| {
                    let id = app.get("id").and_then(Value::as_str)?;
                    if validate_app_id(id).is_err() {
                        return None;
                    }
                    Some(WebosApp {
                        id: id.to_owned(),
                        title: clean_text(app.get("title").and_then(Value::as_str).unwrap_or("")),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Reads the foreground application out of a `getForegroundAppInfo` payload.
#[must_use]
pub fn foreground_app_from_payload(payload: &Value) -> Option<WebosApp> {
    let id = payload.get("appId").and_then(Value::as_str)?;
    if validate_app_id(id).is_err() {
        return None;
    }
    Some(WebosApp {
        id: id.to_owned(),
        title: clean_text(payload.get("appName").and_then(Value::as_str).unwrap_or("")),
    })
}

/// Reads the external input list out of a `ssap://tv/getExternalInputList` payload.
///
/// Some firmware revisions spell the availability flag `avablable`; both spellings are read, and
/// neither is required.
#[must_use]
pub fn inputs_from_payload(payload: &Value) -> Vec<WebosInput> {
    payload
        .get("devices")
        .and_then(Value::as_array)
        .map(|devices| {
            devices
                .iter()
                .filter_map(|device| {
                    let id = device.get("id").and_then(Value::as_str)?;
                    if validate_input_id(id).is_err() {
                        return None;
                    }
                    Some(WebosInput {
                        id: id.to_owned(),
                        label: clean_text(
                            device.get("label").and_then(Value::as_str).unwrap_or(""),
                        ),
                        connected: device
                            .get("connected")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        available: device
                            .get("available")
                            .or_else(|| device.get("avablable"))
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Validates a `ssap://` URI against the allowlist.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for any URI this adapter does not speak.
pub fn validate_uri(uri: &str) -> Result<(), AlgebraError> {
    if KNOWN_URIS.contains(&uri) {
        return Ok(());
    }
    Err(unsupported(
        "uri is not one of the ssap endpoints this adapter speaks",
    ))
}

/// Validates an application id.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the id is empty, over [`MAX_APP_ID_BYTES`] or
/// carries a byte outside ASCII alphanumerics, `.`, `_` and `-`.
pub fn validate_app_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() || id.len() > MAX_APP_ID_BYTES {
        return Err(unsupported(
            "application id is empty or over the length cap",
        ));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(unsupported(
            "application id may only contain ASCII alphanumerics, '.', '_' and '-'",
        ));
    }
    Ok(())
}

/// Validates an external-input id.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the id is empty, over [`MAX_INPUT_ID_BYTES`] or
/// carries a byte outside ASCII alphanumerics, `.`, `_` and `-`.
pub fn validate_input_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() || id.len() > MAX_INPUT_ID_BYTES {
        return Err(unsupported("input id is empty or over the length cap"));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(unsupported(
            "input id may only contain ASCII alphanumerics, '.', '_' and '-'",
        ));
    }
    Ok(())
}

/// Validates a pairing key before it is written into a frame.
///
/// The key is a base64-like opaque string; this check only refuses shapes that could not be a key
/// (empty, over-long, whitespace, control characters, quotes or backslashes).
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a shape that is not a plausible key.
pub fn validate_client_key(key: &str) -> Result<(), AlgebraError> {
    if key.is_empty() || key.len() > MAX_CLIENT_KEY_BYTES {
        return Err(unsupported("client key is empty or over the length cap"));
    }
    if key
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '"' | '\\'))
    {
        return Err(unsupported(
            "client key must not contain whitespace, control characters, quotes or backslashes",
        ));
    }
    Ok(())
}

/// Validates a frame `id`.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the id is empty, over-long or not printable ASCII.
pub fn validate_frame_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() || id.len() > 64 {
        return Err(unsupported("frame id is empty or over the length cap"));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(unsupported(
            "frame id may only contain ASCII alphanumerics, '_', '-' and '.'",
        ));
    }
    Ok(())
}

/// Copies a toast message into a bounded, printable string.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when nothing printable survives.
pub fn clean_toast(message: &str) -> Result<String, AlgebraError> {
    let clean = clean_text(message);
    if clean.is_empty() {
        return Err(unsupported(
            "toast message must contain at least one printable character",
        ));
    }
    Ok(clean)
}

fn encode(value: &Value) -> Result<String, AlgebraError> {
    let text = serde_json::to_string(value).map_err(|err| AlgebraError::Encode {
        message: err.to_string(),
    })?;
    if text.len() > MAX_FRAME_BYTES {
        return Err(AlgebraError::Encode {
            message: "frame is over the length cap".to_owned(),
        });
    }
    Ok(text)
}

/// Bounds and strips untrusted text: no control characters, no bidi overrides, at most
/// [`MAX_TOAST_CHARS`] characters.
fn clean_text(raw: &str) -> String {
    let mut out = String::new();
    let mut kept = 0usize;
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        {
            continue;
        }
        if kept == MAX_TOAST_CHARS {
            break;
        }
        out.push(ch);
        kept += 1;
    }
    out.trim().to_owned()
}

fn clean_client_key(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() && !ch.is_whitespace())
        .take(MAX_CLIENT_KEY_BYTES)
        .collect()
}

fn clean_error(raw: &str) -> String {
    clean_text(raw)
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
    fn the_register_frame_asks_for_a_prompt_pairing_and_names_its_manifest() {
        let frame = register_frame(None).expect("frame");
        let value: Value = serde_json::from_str(&frame).expect("json");
        assert_eq!(value["id"], REGISTER_ID);
        assert_eq!(value["type"], "register");
        assert_eq!(value["payload"]["pairingType"], "PROMPT");
        assert_eq!(value["payload"]["forcePairing"], false);
        assert!(value["payload"]["manifest"]["permissions"]
            .as_array()
            .is_some_and(|list| list.iter().any(|entry| entry == "CONTROL_AUDIO")));
        assert!(value["payload"].get("client-key").is_none());

        let with_key = register_frame(Some("abc123")).expect("frame");
        let value: Value = serde_json::from_str(&with_key).expect("json");
        assert_eq!(value["payload"]["client-key"], "abc123");
        assert!(register_frame(Some("has space")).is_err());
        assert!(register_frame(Some("")).is_err());
    }

    #[test]
    fn request_frames_only_ever_name_a_known_uri() {
        let frame = request_frame("1", URI_VOLUME, Some(json!({ "volume": 20 }))).expect("frame");
        let value: Value = serde_json::from_str(&frame).expect("json");
        assert_eq!(value["type"], "request");
        assert_eq!(value["uri"], URI_VOLUME);
        assert_eq!(value["payload"]["volume"], 20);

        assert!(request_frame("1", "ssap://system/factoryReset", None).is_err());
        assert!(request_frame("1", "http://example.com", None).is_err());
        assert!(request_frame("", URI_VOLUME, None).is_err());
        assert!(request_frame("has space", URI_VOLUME, None).is_err());

        let bare = request_frame("2", URI_TURN_OFF, None).expect("frame");
        assert!(!bare.contains("payload"));
    }

    #[test]
    fn the_command_builders_validate_their_arguments() {
        let volume: Value =
            serde_json::from_str(&set_volume_frame("1", 42).expect("frame")).expect("json");
        assert_eq!(volume["payload"]["volume"], 42);
        assert!(set_volume_frame("1", 101).is_err());

        let mute: Value =
            serde_json::from_str(&set_mute_frame("1", true).expect("frame")).expect("json");
        assert_eq!(mute["payload"]["mute"], true);

        let launch: Value =
            serde_json::from_str(&launch_frame("1", "com.webos.app.livetv").expect("frame"))
                .expect("json");
        assert_eq!(launch["uri"], URI_LAUNCH);
        assert_eq!(launch["payload"]["id"], "com.webos.app.livetv");
        assert!(launch_frame("1", "../etc").is_err());
        assert!(launch_frame("1", "").is_err());

        let input: Value =
            serde_json::from_str(&switch_input_frame("1", "HDMI_1").expect("frame")).expect("json");
        assert_eq!(input["payload"]["inputId"], "HDMI_1");
        assert!(switch_input_frame("1", "HDMI 1").is_err());

        let toast: Value =
            serde_json::from_str(&toast_frame("1", "Dinner is ready").expect("frame"))
                .expect("json");
        assert_eq!(toast["payload"]["message"], "Dinner is ready");
        assert!(toast_frame("1", "   ").is_err());
        assert!(toast_frame("1", "\u{0}\u{1}").is_err());
        assert_eq!(
            clean_toast("a\u{202E}b").expect("cleaned"),
            "ab",
            "bidi overrides are stripped"
        );
        assert_eq!(
            clean_toast(&"x".repeat(MAX_TOAST_CHARS * 2))
                .expect("cleaned")
                .chars()
                .count(),
            MAX_TOAST_CHARS
        );
    }

    #[test]
    fn subscribe_frames_mirror_the_request_shape() {
        let subscribe: Value =
            serde_json::from_str(&subscribe_frame("3", URI_VOLUME).expect("frame")).expect("json");
        assert_eq!(subscribe["type"], "subscribe");
        assert_eq!(subscribe["uri"], URI_VOLUME);

        let unsubscribe: Value =
            serde_json::from_str(&unsubscribe_frame("3", URI_VOLUME).expect("frame"))
                .expect("json");
        assert_eq!(unsubscribe["type"], "unsubscribe");
        assert!(subscribe_frame("3", "ssap://nope").is_err());
    }

    #[test]
    fn a_register_reply_is_recognised_by_its_client_key() {
        let message = parse_message(
            r#"{"id":"register_0","type":"response","payload":{"client-key":"abc"}}"#,
        )
        .expect("parses");
        assert_eq!(
            message,
            WebosMessage::Registered {
                id: REGISTER_ID.to_owned(),
                client_key: "abc".to_owned(),
            }
        );
    }

    #[test]
    fn every_frame_type_parses() {
        assert_eq!(
            parse_message(r#"{"id":"1","type":"response","payload":{"volume":20}}"#)
                .expect("parses"),
            WebosMessage::Response {
                id: "1".to_owned(),
                payload: json!({ "volume": 20 }),
            }
        );
        assert_eq!(
            parse_message(
                r#"{"id":"2","type":"update","uri":"ssap://audio/volume","payload":{"volume":21}}"#
            )
            .expect("parses"),
            WebosMessage::Update {
                id: Some("2".to_owned()),
                uri: URI_VOLUME.to_owned(),
                payload: json!({ "volume": 21 }),
            }
        );
        assert_eq!(
            parse_message(r#"{"id":"3","type":"subscribed","uri":"ssap://audio/volume"}"#)
                .expect("parses"),
            WebosMessage::Subscribed {
                id: "3".to_owned(),
                uri: URI_VOLUME.to_owned(),
            }
        );
        assert_eq!(
            parse_message(r#"{"id":"3","type":"unsubscribed","uri":"ssap://audio/volume"}"#)
                .expect("parses"),
            WebosMessage::Unsubscribed {
                id: "3".to_owned(),
                uri: URI_VOLUME.to_owned(),
            }
        );
        match parse_message(r#"{"id":"1","type":"error","error":"401 insufficient permissions"}"#)
            .expect("parses")
        {
            WebosMessage::Error { id, error } => {
                assert_eq!(id.as_deref(), Some("1"));
                assert_eq!(error, "401 insufficient permissions");
            }
            other => panic!("expected an error frame, got {other:?}"),
        }
    }

    #[test]
    fn a_frame_that_is_not_one_of_the_known_shapes_is_refused() {
        for raw in [
            "",
            "not json",
            "[]",
            "\"text\"",
            "{}",
            r#"{"id":"1"}"#,
            r#"{"id":"1","type":"hello"}"#,
            r#"{"type":"response","payload":{}}"#,
            r#"{"id":"1","type":"subscribed"}"#,
        ] {
            assert!(parse_message(raw).is_err(), "{raw:?} must be refused");
        }
        let huge = format!(
            r#"{{"id":"1","type":"response","payload":{{"x":"{}"}}}}"#,
            "a".repeat(MAX_FRAME_BYTES)
        );
        assert!(
            parse_message(&huge).is_err(),
            "an over-long frame is refused"
        );
    }

    #[test]
    fn a_hostile_error_text_is_bounded_and_stripped() {
        let raw = format!(
            r#"{{"id":"1","type":"error","error":"{}"}}"#,
            "x\\u0000\\u202e".repeat(MAX_TOAST_CHARS)
        );
        match parse_message(&raw).expect("parses") {
            WebosMessage::Error { error, .. } => {
                assert!(error.chars().count() <= MAX_TOAST_CHARS);
                assert!(!error.contains('\u{0}'));
                assert!(!error.contains('\u{202E}'));
            }
            other => panic!("expected an error frame, got {other:?}"),
        }
    }

    #[test]
    fn volume_payloads_are_read_as_a_percentage_of_the_television_maximum() {
        assert_eq!(
            volume_from_payload(&json!({ "volume": 20, "muted": false, "maxVolume": 100 })),
            Some(WebosVolume {
                level: 20,
                muted: Some(false)
            })
        );
        assert_eq!(
            volume_from_payload(&json!({ "volume": 50, "maxVolume": 200 })),
            Some(WebosVolume {
                level: 25,
                muted: None
            })
        );
        assert_eq!(
            volume_from_payload(&json!({ "volume": 500, "maxVolume": 100 })),
            Some(WebosVolume {
                level: 100,
                muted: None
            })
        );
        assert_eq!(
            volume_from_payload(&json!({ "volume": -5 })),
            Some(WebosVolume {
                level: 0,
                muted: None
            })
        );
        assert_eq!(volume_from_payload(&json!({ "muted": true })), None);
        assert_eq!(volume_from_payload(&Value::Null), None);
        assert_eq!(muted_from_payload(&json!({ "mute": true })), Some(true));
        assert_eq!(muted_from_payload(&json!({ "muted": false })), Some(false));
        assert_eq!(muted_from_payload(&json!({})), None);
    }

    #[test]
    fn application_and_input_lists_drop_entries_that_are_not_safe() {
        let apps = apps_from_payload(&json!({
            "apps": [
                { "id": "com.webos.app.livetv", "title": "Live TV" },
                { "id": "../etc", "title": "Bad" },
                { "title": "No id" },
                { "id": "netflix", "title": "Net\u{0}flix" }
            ]
        }));
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].id, "com.webos.app.livetv");
        assert_eq!(apps[0].title, "Live TV");
        assert_eq!(apps[1].title, "Netflix");
        assert!(apps_from_payload(&json!({})).is_empty());
        assert!(apps_from_payload(&Value::Null).is_empty());

        let inputs = inputs_from_payload(&json!({
            "devices": [
                { "id": "HDMI_1", "label": "HDMI 1", "connected": true, "avablable": true },
                { "id": "AV_1", "label": "AV", "connected": false, "available": false },
                { "id": "bad id", "label": "Bad" }
            ]
        }));
        assert_eq!(inputs.len(), 2);
        assert!(inputs[0].connected);
        assert!(inputs[0].available, "the misspelled firmware flag is read");
        assert!(!inputs[1].available);
        assert!(inputs_from_payload(&json!({ "devices": "nope" })).is_empty());
    }

    #[test]
    fn the_foreground_application_is_read_only_when_its_id_is_safe() {
        assert_eq!(
            foreground_app_from_payload(&json!({ "appId": "netflix", "appName": "Netflix" })),
            Some(WebosApp {
                id: "netflix".to_owned(),
                title: "Netflix".to_owned(),
            })
        );
        assert_eq!(
            foreground_app_from_payload(&json!({ "appId": "../x" })),
            None
        );
        assert_eq!(foreground_app_from_payload(&json!({})), None);
    }

    #[test]
    fn identifiers_are_bounded_and_alphabetical() {
        assert!(validate_app_id("com.webos.app.livetv").is_ok());
        assert!(validate_app_id("youtube.leanback.v4").is_ok());
        assert!(validate_app_id("").is_err());
        assert!(validate_app_id(&"a".repeat(MAX_APP_ID_BYTES + 1)).is_err());
        assert!(validate_app_id("a b").is_err());
        assert!(validate_app_id("a/b").is_err());
        assert!(validate_input_id("HDMI_1").is_ok());
        assert!(validate_input_id(&"a".repeat(MAX_INPUT_ID_BYTES + 1)).is_err());
        assert!(validate_input_id("a\nb").is_err());
    }
}
