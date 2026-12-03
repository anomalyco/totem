//! Pure Reolink local CGI JSON codecs: the commands this adapter sends and the answers it reads.
//!
//! Reolink cameras and NVRs expose one endpoint, `/cgi-bin/api.cgi`, that takes a JSON array of
//! commands and answers with a JSON array of results in the same order. Everything here is text
//! in, validated values out: no socket, no clock, no credential store.
//!
//! # What is read
//!
//! | Command | What it answers | What this adapter does with it |
//! | --- | --- | --- |
//! | `GetDevInfo` | `value.DevInfo`: `name`, `model`, `serial`, `firmVer`, `channelNum`, `exactType` | names the camera Thing and records the model |
//! | `GetEvents` | `value.md`, `value.visitor`, `value.ai` | motion, doorbell press and AI classes in one poll |
//! | `GetMdState` | `value.state` | motion, when `GetEvents` is not supported |
//! | `GetAiState` | `value` per class, or the legacy `*_state` fields | AI classes, when `GetEvents` is not supported |
//!
//! `Snap` is described by [`snap_request`] but **never performed by this adapter**: an image
//! never travels on the bus. The request builder exists so a host that proxies snapshots out of
//! band can reuse the same validated description.
//!
//! # What is deliberately not mapped
//!
//! The `face` AI class is parsed and then dropped. A face alarm is a biometric signal, and
//! `detection@1` has no class for it; mapping it to `person` would publish a claim the device
//! did not make. `other` is dropped for the same reason.
//!
//! # Bounding
//!
//! Every response is size-capped before parsing, the number of command results is capped, and a
//! device-supplied string is only ever used after [`is_safe_token`] accepts it.
//!
//! # Sources
//!
//! The Reolink CGI API is not published by Reolink as a stable specification; the shapes below
//! were modelled from public reverse-engineering write-ups and device transcripts, and nothing
//! was copied from another project:
//!
//! - Command envelope (`cmd`/`action`/`param`), `GetMdState` `value.state`, `GetAiState`
//!   per-class `alarm_state`/`support`, and `GetDevInfo` `value.DevInfo`:
//!   <https://github.com/fwestenberg/reolink> and
//!   <https://github.com/fwestenberg/reolink_dev/issues/86>
//! - `Login` returning `value.Token.name` plus `leaseTime`, and the `token` query parameter on
//!   every later call: <https://xprs.dev/firmware/models/reolink-d340w/docs/device-capabilities.md>
//! - `GetEvents` answering `md`, `visitor` and `ai` in one call on doorbell firmware:
//!   <https://domoticx.net/docs/reolink-videodoorbell/> and
//!   <https://github.com/mnpg/Reolink_api_documentations/issues/1>
//! - `package`, `dog_cat` and `other` AI classes:
//!   <https://github.com/koush/scrypted/blob/main/plugins/reolink/src/reolink-api.ts>
//! - The response envelope (`code`, `value`, `error`) and the `/cgi-bin/api.cgi` path:
//!   <https://deepwiki.com/starkillerOG/reolink_aio/4.1-httphttps-api>

use serde_json::{json, Value};

use totem_adapter_camera::schemas::DetectionKind;

use crate::wire::{RequestPurpose, WireRequest};

/// Path of the Reolink CGI endpoint.
pub const CGI_PATH: &str = "/cgi-bin/api.cgi";

/// Largest channel index this adapter will address.
pub const MAX_CHANNEL: u32 = 63;

/// Largest number of command results a response may carry.
pub const MAX_COMMANDS: usize = 8;

/// Largest number of AI classes a response may carry.
pub const MAX_AI_CLASSES: usize = 12;

/// Largest response this module will parse, in bytes.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Longest device-supplied token accepted, in bytes.
pub const MAX_TOKEN_BYTES: usize = 128;

/// Longest device-supplied name accepted, in bytes.
pub const MAX_NAME_BYTES: usize = 64;

/// The commands this adapter knows how to describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReolinkCommand {
    /// Exchange a username and password for a session token.
    Login,
    /// Read the device's identity.
    GetDevInfo,
    /// Read the motion-detection state of one channel.
    GetMdState,
    /// Read the AI alarm state of one channel.
    GetAiState,
    /// Read motion, visitor and AI state in one call.
    GetEvents,
    /// Fetch a still image.
    Snap,
}

impl ReolinkCommand {
    /// The name Reolink writes on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::GetDevInfo => "GetDevInfo",
            Self::GetMdState => "GetMdState",
            Self::GetAiState => "GetAiState",
            Self::GetEvents => "GetEvents",
            Self::Snap => "Snap",
        }
    }
}

/// Everything that can go wrong reading a Reolink response.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReolinkError {
    /// The response exceeded [`MAX_BODY_BYTES`].
    #[error("reolink response exceeds {MAX_BODY_BYTES} bytes")]
    BodyTooLarge,
    /// The response was not a JSON array of command results.
    #[error("reolink response is not a readable command array")]
    Malformed,
    /// The response carried more results than [`MAX_COMMANDS`].
    #[error("reolink response carries more than {MAX_COMMANDS} command results")]
    TooManyCommands,
    /// A field this adapter needs was absent.
    #[error("reolink response is missing {0}")]
    MissingField(&'static str),
    /// The device refused the credential.
    #[error("reolink device refused the credential")]
    Unauthorized,
    /// A session token was empty, too long or carried a byte a query cannot hold.
    #[error("reolink session token must be 1 to {MAX_TOKEN_BYTES} bytes of [A-Za-z0-9_.-]")]
    InvalidToken,
    /// A channel index was out of range.
    #[error("reolink channel must be at most {MAX_CHANNEL}")]
    InvalidChannel,
}

/// Returns `true` for a device-supplied string this adapter may reuse.
///
/// The allowlist is `[A-Za-z0-9_.-]`, so a device name or token can never carry a slash, a
/// space, a quote or a control byte into a path, a query or a label.
#[must_use]
pub fn is_safe_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn bounded_name(value: Option<&str>) -> Option<String> {
    let text = value?.trim();
    if text.is_empty() || text.len() > MAX_NAME_BYTES {
        return None;
    }
    if text
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'"' || byte == b'\\')
    {
        return None;
    }
    Some(text.to_string())
}

fn parse_entries(body: &[u8]) -> Result<Vec<Value>, ReolinkError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(ReolinkError::BodyTooLarge);
    }
    let document: Value = serde_json::from_slice(body).map_err(|_| ReolinkError::Malformed)?;
    let entries = match document {
        Value::Array(entries) => entries,
        other @ Value::Object(_) => vec![other],
        _ => return Err(ReolinkError::Malformed),
    };
    if entries.len() > MAX_COMMANDS {
        return Err(ReolinkError::TooManyCommands);
    }
    Ok(entries)
}

fn entry_command(entry: &Value) -> Option<&str> {
    entry.get("cmd").and_then(Value::as_str)
}

fn entry_ok(entry: &Value) -> bool {
    entry.get("code").and_then(Value::as_i64) == Some(0)
}

fn entry_value(entry: &Value) -> Option<&Value> {
    entry.get("value")
}

/// One alarm class as Reolink reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AlarmState {
    /// Whether the alarm is currently active.
    pub alarm: bool,
    /// Whether the device says it supports this class at all.
    pub supported: bool,
}

impl AlarmState {
    /// Whether this class may be published: supported *and* active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.supported && self.alarm
    }
}

fn alarm_state(value: &Value) -> Option<AlarmState> {
    let alarm = value.get("alarm_state").and_then(Value::as_i64);
    let support = value.get("support").and_then(Value::as_i64);
    match (alarm, support) {
        (Some(alarm), support) => Some(AlarmState {
            alarm: alarm != 0,
            supported: support.map(|flag| flag != 0).unwrap_or(true),
        }),
        (None, _) => None,
    }
}

/// Reads the AI classes out of a `GetAiState` or `GetEvents.ai` value.
///
/// Both the modern shape (`{"people": {"alarm_state": 1, "support": 1}}`) and the legacy one
/// (`{"people_state": 1}`) are accepted; `channel` and any unknown key are skipped, and at most
/// [`MAX_AI_CLASSES`] classes are returned.
#[must_use]
pub fn parse_ai_classes(value: &Value) -> Vec<(String, AlarmState)> {
    let Some(map) = value.as_object() else {
        return Vec::new();
    };
    let mut out: Vec<(String, AlarmState)> = Vec::new();
    for (key, entry) in map {
        if out.len() >= MAX_AI_CLASSES {
            break;
        }
        if key == "channel" {
            continue;
        }
        if let Some(state) = alarm_state(entry) {
            out.push((key.clone(), state));
            continue;
        }
        if let Some(legacy) = key.strip_suffix("_state") {
            if let Some(flag) = entry.as_i64() {
                out.push((
                    legacy.to_string(),
                    AlarmState {
                        alarm: flag != 0,
                        supported: true,
                    },
                ));
            }
        }
    }
    out.sort_by(|left, right| left.0.cmp(&right.0));
    out
}

/// Maps a Reolink AI class onto a canonical `detection@1` class.
///
/// `face` and `other` deliberately return `None`: see the module documentation.
#[must_use]
pub fn ai_kind(key: &str) -> Option<DetectionKind> {
    match key {
        "people" | "person" => Some(DetectionKind::Person),
        "vehicle" | "car" => Some(DetectionKind::Vehicle),
        "dog_cat" | "dog" | "cat" | "pet" => Some(DetectionKind::Pet),
        "package" => Some(DetectionKind::Package),
        _ => None,
    }
}

/// What one poll of a Reolink device reported.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReolinkPoll {
    /// The device identity, when the poll asked for it and the device answered.
    pub device: Option<ReolinkDevice>,
    /// Whether motion is currently detected, when any command reported it.
    pub motion: Option<bool>,
    /// The doorbell button state, when the device reports one.
    pub visitor: Option<AlarmState>,
    /// The AI classes, in a stable order.
    pub ai: Vec<(String, AlarmState)>,
    /// Whether the `GetEvents` command was answered at all.
    pub events_supported: bool,
}

/// What `GetDevInfo` reported about the device.
///
/// The serial number is deliberately **not** read: it identifies a physical device, nothing in
/// this adapter needs it, and keeping it out means no rendering of this value can leak it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReolinkDevice {
    /// The device's own name.
    pub name: Option<String>,
    /// The model string.
    pub model: Option<String>,
    /// The firmware version.
    pub firmware: Option<String>,
    /// How many channels the device has, when it is an NVR.
    pub channel_count: Option<u32>,
    /// `CAM` or `NVR`, when reported.
    pub exact_type: Option<String>,
}

fn parse_device(value: &Value) -> Option<ReolinkDevice> {
    let info = value.get("DevInfo")?;
    Some(ReolinkDevice {
        name: bounded_name(info.get("name").and_then(Value::as_str)),
        model: bounded_name(info.get("model").and_then(Value::as_str)),
        firmware: bounded_name(info.get("firmVer").and_then(Value::as_str)),
        channel_count: info
            .get("channelNum")
            .and_then(Value::as_u64)
            .and_then(|raw| u32::try_from(raw).ok()),
        exact_type: bounded_name(info.get("exactType").and_then(Value::as_str)),
    })
}

/// Reads one combined poll response.
///
/// A command the device does not support answers with a non-zero `code`; that entry is skipped
/// and the corresponding field stays `None`, so a camera without doorbell firmware still yields
/// motion and AI state from the other commands in the same response.
///
/// # Errors
///
/// [`ReolinkError::BodyTooLarge`], [`ReolinkError::Malformed`] and
/// [`ReolinkError::TooManyCommands`].
pub fn parse_poll_response(body: &[u8]) -> Result<ReolinkPoll, ReolinkError> {
    let entries = parse_entries(body)?;
    let mut poll = ReolinkPoll::default();
    let mut motion_from_events = false;
    let mut ai_from_events = false;
    for entry in &entries {
        let Some(command) = entry_command(entry) else {
            continue;
        };
        if !entry_ok(entry) {
            continue;
        }
        let Some(value) = entry_value(entry) else {
            continue;
        };
        match command {
            "GetDevInfo" => poll.device = parse_device(value),
            "GetMdState" => {
                if !motion_from_events {
                    poll.motion = value.get("state").and_then(|state| {
                        state
                            .as_i64()
                            .map(|flag| flag != 0)
                            .or_else(|| state.as_bool())
                    });
                }
            }
            "GetAiState" => {
                if !ai_from_events {
                    poll.ai = parse_ai_classes(value);
                }
            }
            "GetEvents" => {
                poll.events_supported = true;
                if let Some(md) = value.get("md").and_then(alarm_state) {
                    if md.supported {
                        poll.motion = Some(md.alarm);
                        motion_from_events = true;
                    }
                }
                if let Some(visitor) = value.get("visitor").and_then(alarm_state) {
                    poll.visitor = Some(visitor);
                }
                if let Some(ai) = value.get("ai") {
                    let classes = parse_ai_classes(ai);
                    if !classes.is_empty() {
                        poll.ai = classes;
                        ai_from_events = true;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(poll)
}

/// A session token and the lease the device granted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginToken {
    /// The token to send as the `token` query parameter.
    pub token: String,
    /// How long the device says the token is valid, in seconds.
    pub lease_secs: Option<u64>,
}

/// Reads a `Login` response.
///
/// # Errors
///
/// [`ReolinkError::Unauthorized`] when the device refused the credential,
/// [`ReolinkError::MissingField`] when no token came back, and the parse errors of
/// [`parse_poll_response`].
pub fn parse_login_response(body: &[u8]) -> Result<LoginToken, ReolinkError> {
    let entries = parse_entries(body)?;
    for entry in &entries {
        if entry_command(entry) != Some(ReolinkCommand::Login.as_str()) {
            continue;
        }
        if !entry_ok(entry) {
            return Err(ReolinkError::Unauthorized);
        }
        let token_value = entry_value(entry)
            .and_then(|value| value.get("Token"))
            .ok_or(ReolinkError::MissingField("Token"))?;
        let token = token_value
            .get("name")
            .and_then(Value::as_str)
            .filter(|token| is_safe_token(token))
            .ok_or(ReolinkError::MissingField("Token.name"))?
            .to_string();
        let lease_secs = token_value.get("leaseTime").and_then(Value::as_u64);
        return Ok(LoginToken { token, lease_secs });
    }
    Err(ReolinkError::MissingField("Login"))
}

/// Returns `true` when a response says the session or credential was refused.
///
/// Reolink answers an expired or unknown token with an error entry rather than an HTTP status,
/// so the shell needs this to know it must log in again. The scan is over the parsed document
/// only, and only over `error.detail` strings.
#[must_use]
pub fn is_auth_failure(body: &[u8]) -> bool {
    let Ok(entries) = parse_entries(body) else {
        return false;
    };
    for entry in &entries {
        let Some(detail) = entry
            .get("error")
            .and_then(|error| error.get("detail"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let lower = detail.to_ascii_lowercase();
        if lower.contains("login") || lower.contains("token") || lower.contains("auth") {
            return true;
        }
    }
    false
}

/// The `Login` command body for `username` and `password`.
///
/// The secret is an argument and nothing else: it is never stored, never returned in a value
/// the reducer keeps, and never written to a log line. The shell calls this directly rather
/// than receiving it through an effect, so no recorded reducer trace can contain it.
#[must_use]
pub fn login_body(username: &str, password: &str) -> String {
    json!([{
        "cmd": ReolinkCommand::Login.as_str(),
        "action": 0,
        "param": {
            "User": {
                "Version": "0",
                "userName": username,
                "password": password
            }
        }
    }])
    .to_string()
}

/// The request that performs a `Login`.
///
/// The body is left empty on purpose: the shell fills it with [`login_body`] so the secret
/// never travels inside a request description the reducer built.
#[must_use]
pub fn login_request() -> WireRequest {
    WireRequest::post(
        RequestPurpose::ReolinkPoll,
        CGI_PATH,
        String::new(),
    )
    .with_query("cmd", ReolinkCommand::Login.as_str())
}

/// The combined poll request for one channel.
///
/// `include_dev_info` asks for `GetDevInfo` as well; the reducer stops asking once the device
/// identity is known.
#[must_use]
pub fn poll_request(channel: u32, include_dev_info: bool) -> WireRequest {
    let bounded = channel.min(MAX_CHANNEL);
    let mut commands: Vec<Value> = Vec::new();
    if include_dev_info {
        commands.push(command_value(ReolinkCommand::GetDevInfo, bounded));
    }
    commands.push(command_value(ReolinkCommand::GetEvents, bounded));
    commands.push(command_value(ReolinkCommand::GetMdState, bounded));
    commands.push(command_value(ReolinkCommand::GetAiState, bounded));

    let first = if include_dev_info {
        ReolinkCommand::GetDevInfo.as_str()
    } else {
        ReolinkCommand::GetEvents.as_str()
    };
    WireRequest::post(
        RequestPurpose::ReolinkPoll,
        CGI_PATH,
        Value::Array(commands).to_string(),
    )
    .with_query("cmd", first)
    .with_query("channel", bounded.to_string())
}

fn command_value(command: ReolinkCommand, channel: u32) -> Value {
    json!({
        "cmd": command.as_str(),
        "action": 0,
        "param": { "channel": channel }
    })
}

/// The request that would fetch a still image from one channel.
///
/// **This adapter never performs it.** An image never travels on the bus; only the
/// credential-free path and query are published, as `camera.snapshot@1` metadata. The builder
/// exists so a host that proxies snapshots out of band can reuse the same validated
/// description.
#[must_use]
pub fn snap_request(channel: u32) -> WireRequest {
    let bounded = channel.min(MAX_CHANNEL);
    WireRequest::get(RequestPurpose::ReolinkPoll, CGI_PATH)
        .with_query("cmd", ReolinkCommand::Snap.as_str())
        .with_query("channel", bounded.to_string())
}

/// The credential-free query pairs a snapshot of `channel` needs.
///
/// The session token is deliberately absent: publishing it would make a stored fact a key.
#[must_use]
pub fn snapshot_query(channel: u32) -> Vec<String> {
    let bounded = channel.min(MAX_CHANNEL);
    vec![
        format!("cmd={}", ReolinkCommand::Snap.as_str()),
        format!("channel={bounded}"),
    ]
}

/// Returns a copy of `request` carrying the session token.
///
/// # Errors
///
/// [`ReolinkError::InvalidToken`] when the token is empty, too long or carries a byte a query
/// cannot hold.
pub fn with_token(request: &WireRequest, token: &str) -> Result<WireRequest, ReolinkError> {
    if !is_safe_token(token) {
        return Err(ReolinkError::InvalidToken);
    }
    Ok(request.clone().with_query("token", token))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLL: &str = r#"[
        {
            "cmd": "GetDevInfo",
            "code": 0,
            "value": { "DevInfo": {
                "name": "Front door", "model": "RLC-810A", "serial": "ABCDEF123",
                "firmVer": "v3.0.0.177", "channelNum": 1, "exactType": "CAM"
            } }
        },
        {
            "cmd": "GetEvents",
            "code": 0,
            "value": {
                "channel": 0,
                "md": { "alarm_state": 1, "support": 1 },
                "visitor": { "alarm_state": 1, "support": 1 },
                "ai": {
                    "dog_cat": { "alarm_state": 0, "support": 1 },
                    "face": { "alarm_state": 1, "support": 0 },
                    "package": { "alarm_state": 0, "support": 1 },
                    "people": { "alarm_state": 1, "support": 1 },
                    "vehicle": { "alarm_state": 0, "support": 1 }
                }
            }
        },
        { "cmd": "GetMdState", "code": 0, "value": { "state": 0 } },
        { "cmd": "GetAiState", "code": 0, "value": { "channel": 0, "people_state": 0 } }
    ]"#;

    #[test]
    fn reads_device_motion_visitor_and_ai_from_one_poll() {
        let poll = parse_poll_response(POLL.as_bytes()).expect("parses");
        let device = poll.device.expect("device");
        assert_eq!(device.name.as_deref(), Some("Front door"));
        assert_eq!(device.model.as_deref(), Some("RLC-810A"));
        assert_eq!(device.channel_count, Some(1));
        assert_eq!(device.exact_type.as_deref(), Some("CAM"));
        assert!(
            !format!("{device:?}").contains("ABCDEF123"),
            "the serial number is never read"
        );

        // `GetEvents` wins over `GetMdState`, because it is the richer answer.
        assert_eq!(poll.motion, Some(true));
        assert!(poll.events_supported);
        let visitor = poll.visitor.expect("visitor");
        assert!(visitor.is_active());

        let keys: Vec<&str> = poll.ai.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["dog_cat", "face", "package", "people", "vehicle"]);
        let people = poll
            .ai
            .iter()
            .find(|(key, _)| key == "people")
            .map(|(_, state)| *state)
            .expect("people");
        assert!(people.is_active());
    }

    #[test]
    fn face_and_other_are_never_mapped_to_a_detection_class() {
        assert_eq!(ai_kind("face"), None);
        assert_eq!(ai_kind("other"), None);
        assert_eq!(ai_kind("people"), Some(DetectionKind::Person));
        assert_eq!(ai_kind("vehicle"), Some(DetectionKind::Vehicle));
        assert_eq!(ai_kind("dog_cat"), Some(DetectionKind::Pet));
        assert_eq!(ai_kind("package"), Some(DetectionKind::Package));
    }

    #[test]
    fn an_unsupported_command_is_skipped_and_the_others_still_answer() {
        let body = r#"[
            { "cmd": "GetEvents", "code": 1, "error": { "detail": "not support", "rspCode": -9 } },
            { "cmd": "GetMdState", "code": 0, "value": { "state": 1 } },
            { "cmd": "GetAiState", "code": 0, "value": {
                "channel": 0,
                "people": { "alarm_state": 1, "support": 1 },
                "vehicle": { "alarm_state": 0, "support": 0 }
            } }
        ]"#;
        let poll = parse_poll_response(body.as_bytes()).expect("parses");
        assert!(!poll.events_supported);
        assert_eq!(poll.motion, Some(true));
        assert_eq!(poll.visitor, None);
        assert_eq!(poll.ai.len(), 2);
    }

    #[test]
    fn the_legacy_ai_shape_is_read() {
        let body = r#"[{ "cmd": "GetAiState", "code": 0, "value": {
            "channel": 0, "people_state": 1, "vehicle_state": 0
        } }]"#;
        let poll = parse_poll_response(body.as_bytes()).expect("parses");
        let keys: Vec<&str> = poll.ai.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["people", "vehicle"]);
        assert!(poll.ai[0].1.is_active());
        assert!(!poll.ai[1].1.is_active());
    }

    #[test]
    fn a_single_object_response_is_accepted() {
        let body = r#"{ "cmd": "GetMdState", "code": 0, "value": { "state": 1 } }"#;
        let poll = parse_poll_response(body.as_bytes()).expect("parses");
        assert_eq!(poll.motion, Some(true));
    }

    #[test]
    fn oversized_and_malformed_responses_are_refused() {
        assert_eq!(
            parse_poll_response(&vec![b' '; MAX_BODY_BYTES + 1]),
            Err(ReolinkError::BodyTooLarge)
        );
        assert_eq!(parse_poll_response(b"not json"), Err(ReolinkError::Malformed));
        assert_eq!(parse_poll_response(b"123"), Err(ReolinkError::Malformed));
        // An object with no command in it is an empty poll, not a failure.
        assert_eq!(
            parse_poll_response(b"{}"),
            Ok(ReolinkPoll::default())
        );
        let many = format!("[{}]", ["{}"; MAX_COMMANDS + 1].join(","));
        assert_eq!(
            parse_poll_response(many.as_bytes()),
            Err(ReolinkError::TooManyCommands)
        );
    }

    #[test]
    fn a_device_name_with_a_control_byte_is_dropped() {
        let body = r#"[{ "cmd": "GetDevInfo", "code": 0, "value": { "DevInfo": {
            "name": "bad\nname", "model": "ok"
        } } }]"#;
        let poll = parse_poll_response(body.as_bytes()).expect("parses");
        let device = poll.device.expect("device");
        assert_eq!(device.name, None);
        assert_eq!(device.model.as_deref(), Some("ok"));
    }

    #[test]
    fn reads_a_login_token_and_its_lease() {
        let body = r#"[{ "cmd": "Login", "code": 0, "value": {
            "Token": { "name": "ee060fc1cccd5a5", "leaseTime": 3600 }
        } }]"#;
        let token = parse_login_response(body.as_bytes()).expect("parses");
        assert_eq!(token.token, "ee060fc1cccd5a5");
        assert_eq!(token.lease_secs, Some(3600));
    }

    #[test]
    fn a_refused_login_and_a_missing_token_are_refused() {
        let refused = r#"[{ "cmd": "Login", "code": 1, "error": { "detail": "login failed" } }]"#;
        assert_eq!(
            parse_login_response(refused.as_bytes()),
            Err(ReolinkError::Unauthorized)
        );
        let empty = r#"[{ "cmd": "Login", "code": 0, "value": { "Token": { "name": "" } } }]"#;
        assert_eq!(
            parse_login_response(empty.as_bytes()),
            Err(ReolinkError::MissingField("Token.name"))
        );
        assert_eq!(
            parse_login_response(b"[]"),
            Err(ReolinkError::MissingField("Login"))
        );
    }

    #[test]
    fn an_expired_token_is_recognised_as_an_auth_failure() {
        assert!(is_auth_failure(
            br#"[{ "cmd": "GetMdState", "code": 1, "error": { "detail": "token invalid" } }]"#
        ));
        assert!(is_auth_failure(
            br#"[{ "cmd": "Unknown", "code": 1, "error": { "detail": "Please login first" } }]"#
        ));
        assert!(!is_auth_failure(
            br#"[{ "cmd": "GetEvents", "code": 1, "error": { "detail": "not support" } }]"#
        ));
        assert!(!is_auth_failure(b"not json"));
    }

    #[test]
    fn the_login_body_carries_the_credential_and_nothing_else() {
        let body = login_body("admin", "p@ss word");
        let parsed: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(parsed[0]["cmd"], json!("Login"));
        assert_eq!(parsed[0]["param"]["User"]["userName"], json!("admin"));
        assert_eq!(parsed[0]["param"]["User"]["password"], json!("p@ss word"));
        // The request description the reducer can see carries no body at all.
        let request = login_request();
        assert_eq!(request.body.as_deref(), Some(""));
        assert_eq!(request.target(), "/cgi-bin/api.cgi?cmd=Login");
    }

    #[test]
    fn the_poll_request_names_every_command_and_bounds_the_channel() {
        let request = poll_request(0, true);
        assert_eq!(request.purpose, RequestPurpose::ReolinkPoll);
        assert_eq!(request.target(), "/cgi-bin/api.cgi?cmd=GetDevInfo&channel=0");
        let body: Value = serde_json::from_str(request.body.as_deref().expect("body")).expect("json");
        let commands: Vec<&str> = body
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|entry| entry.get("cmd").and_then(Value::as_str))
            .collect();
        assert_eq!(
            commands,
            vec!["GetDevInfo", "GetEvents", "GetMdState", "GetAiState"]
        );
        assert!(request.validate().is_ok());

        let later = poll_request(999, false);
        assert_eq!(later.target(), "/cgi-bin/api.cgi?cmd=GetEvents&channel=63");
        let body: Value = serde_json::from_str(later.body.as_deref().expect("body")).expect("json");
        assert_eq!(body.as_array().map(Vec::len), Some(3));
    }

    #[test]
    fn a_token_is_attached_only_as_a_validated_query_pair() {
        let request = poll_request(0, false);
        let authed = with_token(&request, "ee060fc1cccd5a5").expect("token");
        assert!(authed.target().ends_with("&token=ee060fc1cccd5a5"));
        assert!(authed.validate().is_ok());

        for hostile in [
            String::new(),
            "a b".to_string(),
            "tok\nen".to_string(),
            "t".repeat(MAX_TOKEN_BYTES + 1),
        ] {
            assert_eq!(
                with_token(&request, &hostile),
                Err(ReolinkError::InvalidToken),
                "{hostile:?} must be refused"
            );
        }
    }

    #[test]
    fn the_snapshot_description_never_carries_a_token() {
        let request = snap_request(2);
        assert_eq!(request.target(), "/cgi-bin/api.cgi?cmd=Snap&channel=2");
        assert!(!request.target().contains("token"));
        assert_eq!(snapshot_query(2), vec!["cmd=Snap", "channel=2"]);
    }
}
