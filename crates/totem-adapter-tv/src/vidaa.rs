//! Hisense and Vidaa televisions over the MQTT broker they run on the home network.
//!
//! A Vidaa television runs an MQTT 3.1.1 broker on port 36669. A remote control publishes to
//! `/remoteapp/tv/<service>/<client>/actions/<action>` and listens on the two feedback roots
//! `/remoteapp/mobile/broadcast/#` and `/remoteapp/mobile/<client>/#`. Volume is a plain number
//! string, a key press is the key's own name, and everything else is a small JSON document.
//!
//! This module is the pure half of that protocol: it builds topics and packets, derives the
//! broker credentials, and reads the documents the television publishes. It opens no socket,
//! reads no clock and holds no credential after returning it.
//!
//! # Pairing
//!
//! A television only obeys a client it has paired with. The client publishes
//! `vidaa_app_connect`, the television shows a four-digit code, and the client answers with
//! `authenticationcode`. Current firmware then publishes a `tokenissuance` document; the access
//! token in it is the broker password of every later session ([`token_credentials`]). Older
//! firmware issues no token and remembers the client identifier instead.
//!
//! # Transport notes
//!
//! Only the five packet types one short session needs are encoded and decoded here (CONNECT,
//! SUBSCRIBE, PUBLISH at QoS 0, PINGREQ and DISCONNECT, and their answers). The shell writes
//! them to a channel it opened itself, because that channel is TLS with a pinned television
//! certificate and, on current firmware, a client certificate the owner supplies: this crate
//! ships no vendor certificate or key.
//!
//! # Learned from
//!
//! Written from public descriptions of the protocol; no code was copied.
//!
//! - <https://github.com/warrenrees/pyvidaa/blob/master/VIDAA_PROTOCOL_ANALYSIS.md>: topics,
//!   the pairing sequence, the credential recipe and its worked example, state words.
//! - <https://carteakey.github.io/alvidaa/docs/project/STORY.html>: the client-certificate check
//!   and the credential generations of different firmware.
//! - <https://github.com/Krazy998/mqtt-hisensetv/issues/14>: the access token as the broker
//!   password after pairing.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::vidaa;
//!
//! let credentials = vidaa::dynamic_credentials("56:b8:88:4e:f7:19", 1_766_974_704);
//! assert_eq!(credentials.client_id, "56:b8:88:4e:f7:19$his$256DBF_vidaacommon_001");
//!
//! let publish = vidaa::volume_publish(&credentials.client_id, 50);
//! assert_eq!(
//!     publish.topic,
//!     "/remoteapp/tv/platform_service/56:b8:88:4e:f7:19$his$256DBF_vidaacommon_001/actions/changevolume"
//! );
//! assert_eq!(publish.payload, "50");
//! ```

use std::fmt;

use md5::{Digest, Md5};
use serde_json::{json, Value};

/// The broker's default port.
pub const DEFAULT_PORT: u16 = 36669;
/// The MQTT protocol name a Vidaa broker expects.
pub const PROTOCOL_NAME: &str = "MQTT";
/// The MQTT protocol level a Vidaa broker expects (3.1.1).
pub const PROTOCOL_LEVEL: u8 = 4;
/// Keepalive the television accepts, in seconds.
pub const KEEPALIVE_SECS: u16 = 10;
/// Longest MQTT packet this module will encode or decode, in bytes.
pub const MAX_PACKET_BYTES: usize = 64 * 1024;
/// The topic root every feedback topic lives under.
pub const FEEDBACK_ROOT: &str = "/remoteapp/mobile";
/// The static broker user name older televisions accept.
pub const STATIC_USERNAME: &str = "hisenseservice";
/// The static broker secret older televisions accept.
pub const STATIC_SECRET: &str = "multimqttservice";
/// Longest access or refresh token this module keeps, in bytes.
pub const MAX_TOKEN_BYTES: usize = 1024;

const RACE_PATTERN: &str = "38D65DC30F45109A369A86FCE866A85B";
const USERNAME_XOR: u64 = 0x5698_1477_2b03_a968;
const VALUE_SUFFIX: &str = "h!i@s#$v%i^d&a*a";
const MAX_CLIENT_ID_BYTES: usize = 128;
const MAX_TOPIC_BYTES: usize = 512;
const MAX_APP_NAME_CHARS: usize = 64;
const MAX_SOURCE_NAME_CHARS: usize = 64;
const MAX_SOURCES: usize = 64;
const MAX_APPS: usize = 128;

/// A refusal from the pure Vidaa protocol layer: one plain sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VidaaError {
    /// A client identifier is empty, too long, or carries a topic separator.
    ClientId(String),
    /// A topic is empty, too long, or carries a wildcard where one value is required.
    Topic(String),
    /// A document or packet did not have the shape the protocol defines.
    Value(String),
    /// An MQTT packet is truncated, oversized, or names a type this module does not decode.
    Packet(String),
}

impl fmt::Display for VidaaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientId(why) => write!(f, "vidaa client id is not usable: {why}"),
            Self::Topic(why) => write!(f, "vidaa topic is not usable: {why}"),
            Self::Value(why) => write!(f, "vidaa protocol value is not usable: {why}"),
            Self::Packet(why) => write!(f, "vidaa mqtt packet is not usable: {why}"),
        }
    }
}

impl std::error::Error for VidaaError {}
/// The three strings a television's broker expects in CONNECT.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The identifier the broker and every topic use.
    pub client_id: String,
    /// The user name.
    pub username: String,
    /// The secret.
    pub secret: String,
}

/// A publish the shell writes on the television's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    /// The topic.
    pub topic: String,
    /// The payload, exactly as sent.
    pub payload: String,
}

/// One feedback document a television publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The television's own word for what it is doing, for example `sourceswitch`.
    pub statetype: String,
    /// The active source's protocol id, when one is reported.
    pub source_id: Option<String>,
    /// The active source's short name, when one is reported.
    pub source_name: Option<String>,
    /// The active source's display name, when one is reported.
    pub display_name: Option<String>,
}

/// The volume document a television publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    /// The level in percent, when the document carries a level.
    pub level: Option<u8>,
    /// Whether output is muted, when the document carries the mute flag.
    pub muted: Option<bool>,
}

/// One input from a television's source list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The protocol id a `changesource` names.
    pub id: String,
    /// The television's short name, for example `HDMI1`.
    pub name: String,
    /// The television's display name.
    pub display_name: Option<String>,
}

/// One application from a television's app list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    /// The application's stable id, usually the URL word the television launches.
    pub id: String,
    /// The name a person sees.
    pub name: String,
}

/// What the television said about a pairing code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    /// The code was accepted and this client is now paired.
    Accepted,
    /// The code was wrong or had expired.
    Rejected,
}

/// One decoded MQTT packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet<'a> {
    /// The broker accepted (or refused) the CONNECT.
    ConnAck {
        /// The return code; `0` is success.
        code: u8,
    },
    /// The broker answered a SUBSCRIBE.
    SubAck {
        /// The packet identifier the SUBSCRIBE used.
        packet_id: u16,
        /// One return code per filter; `0x80` means the filter was refused.
        codes: Vec<u8>,
    },
    /// The broker delivered a PUBLISH.
    Publish {
        /// The topic.
        topic: &'a str,
        /// The payload.
        payload: &'a [u8],
    },
    /// The broker answered a PINGREQ.
    PingResp,
    /// A packet this module recognises but does not need to inspect.
    Other {
        /// The MQTT control packet type.
        kind: u8,
    },
}

/// Derives the stable client identifier this adapter uses for one television.
///
/// The identifier is a locally administered, MAC-shaped value derived from the television's
/// Totem id, so it survives restarts and keeps the television's pairing. A television accepts
/// any self-consistent client identifier; the MAC shape is the one every published capture of
/// the official remote uses.
#[must_use]
pub fn client_id(tv_id: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(b"totem-vidaa-client\0");
    hasher.update(tv_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 6];
    bytes.copy_from_slice(&digest[..6]);
    // Locally administered and unicast, the same shape a phone's Wi-Fi address has.
    bytes[0] = (bytes[0] & 0xfc) | 0x02;
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn md5_upper(value: &str) -> String {
    let digest = Md5::digest(value.as_bytes());
    let mut out = String::with_capacity(32);
    for byte in digest {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// Derives the timestamped broker credentials a current Vidaa television expects.
///
/// The television checks that the three values agree with each other and with the clock it
/// keeps; the recipe is the one the vendor's own remote app uses. `uuid` is the stable client
/// identifier from [`client_id`], and `unix_seconds` is the host's clock.
#[must_use]
pub fn dynamic_credentials(uuid: &str, unix_seconds: i64) -> Credentials {
    let race = md5_upper(&format!("{RACE_PATTERN}${uuid}"));
    let race = &race[..6];
    let client_id = format!("{uuid}$his${race}_vidaacommon_001");

    let timestamp = unix_seconds.max(0) as u64;
    let username = format!("his${}", timestamp ^ USERNAME_XOR);

    let digit_sum: u64 = timestamp
        .to_string()
        .bytes()
        .filter(|byte| byte.is_ascii_digit())
        .map(|byte| u64::from(byte - b'0'))
        .sum();
    let value = format!("his{}{VALUE_SUFFIX}", digit_sum % 10);
    let value_md5 = md5_upper(&value);
    let secret = md5_upper(&format!("{timestamp}${}", &value_md5[..6]));

    Credentials {
        client_id,
        username,
        secret,
    }
}

/// The credentials older Vidaa televisions accept, unchanged.
#[must_use]
pub fn static_credentials(client_id: impl Into<String>) -> Credentials {
    Credentials {
        client_id: client_id.into(),
        username: STATIC_USERNAME.to_string(),
        secret: STATIC_SECRET.to_string(),
    }
}

/// The credentials a paired television accepts: the timestamped identity, with the access token
/// the television issued as the secret.
#[must_use]
pub fn token_credentials(uuid: &str, unix_seconds: i64, access_token: &str) -> Credentials {
    let mut credentials = dynamic_credentials(uuid, unix_seconds);
    credentials.secret = access_token.to_string();
    credentials
}

/// What a television handed over when it accepted a pairing code.
///
/// This is the value kept in the vault for a paired television. Older firmware issues no
/// token, and the record then only says that pairing happened.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Pairing {
    /// The broker secret of later sessions, when the television issued one.
    pub access_token: Option<String>,
    /// Unix seconds after which the access token is no longer offered, when the television
    /// said how long it lasts.
    pub access_expires: Option<i64>,
    /// The token the television issued for renewing the access token, kept for the owner.
    pub refresh_token: Option<String>,
}

impl Pairing {
    /// The access token to offer at `unix_seconds`, unless it has run out.
    #[must_use]
    pub fn usable_token(&self, unix_seconds: i64) -> Option<&str> {
        let token = self.access_token.as_deref()?;
        match self.access_expires {
            Some(expires) if unix_seconds >= expires => None,
            _ => Some(token),
        }
    }

    /// The text kept in the vault.
    #[must_use]
    pub fn to_secret(&self) -> String {
        json!({
            "v": 1,
            "access_token": self.access_token,
            "access_expires": self.access_expires,
            "refresh_token": self.refresh_token,
        })
        .to_string()
    }

    /// Reads the text [`Pairing::to_secret`] wrote. Anything else is not a pairing.
    #[must_use]
    pub fn from_secret(text: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(text).ok()?;
        if value.get("v")?.as_u64()? != 1 {
            return None;
        }
        Some(Self {
            access_token: token_field(&value, "access_token"),
            access_expires: value.get("access_expires").and_then(Value::as_i64),
            refresh_token: token_field(&value, "refresh_token"),
        })
    }
}

impl fmt::Debug for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pairing")
            .field("access_token_set", &self.access_token.is_some())
            .field("access_expires", &self.access_expires)
            .field("refresh_token_set", &self.refresh_token.is_some())
            .finish()
    }
}

fn token_field(value: &Value, name: &str) -> Option<String> {
    let text = value.get(name)?.as_str()?;
    (!text.is_empty() && text.len() <= MAX_TOKEN_BYTES && !text.chars().any(char::is_control))
        .then(|| text.to_string())
}

fn seconds_field(value: &Value, name: &str) -> Option<i64> {
    let raw = value.get(name)?;
    raw.as_i64()
        .or_else(|| raw.as_str().and_then(|text| text.parse::<i64>().ok()))
        .filter(|seconds| *seconds >= 0)
}

/// Reads the `tokenissuance` document a television publishes after it accepts a pairing code.
///
/// `None` when the document carries no usable access token.
#[must_use]
pub fn parse_tokens(payload: &[u8]) -> Option<Pairing> {
    let value = parse_json(payload)?;
    let access_token = token_field(&value, "accesstoken")?;
    let issued = seconds_field(&value, "accesstoken_time");
    let days = seconds_field(&value, "accesstoken_duration_day");
    let access_expires = match (issued, days) {
        (Some(issued), Some(days)) => issued.checked_add(days.checked_mul(86_400)?),
        _ => None,
    };
    Some(Pairing {
        access_token: Some(access_token),
        access_expires,
        refresh_token: token_field(&value, "refreshtoken"),
    })
}
/// Checks that an identifier can be a client id and every topic segment.
///
/// # Errors
///
/// [`VidaaError::ClientId`] when it is empty, longer than 128 bytes, or contains a topic
/// separator, wildcard or control character.
pub fn validate_client_id(client_id: &str) -> Result<(), VidaaError> {
    if client_id.is_empty() || client_id.len() > MAX_CLIENT_ID_BYTES {
        return Err(VidaaError::ClientId(
            "it must be 1 to 128 bytes long".to_string(),
        ));
    }
    if client_id
        .chars()
        .any(|ch| ch == '/' || ch == '+' || ch == '#' || ch.is_control())
    {
        return Err(VidaaError::ClientId(
            "it must not contain a topic separator, wildcard or control character".to_string(),
        ));
    }
    Ok(())
}

/// Builds one command topic.
///
/// # Errors
///
/// [`VidaaError::ClientId`] or [`VidaaError::Topic`] when a segment is not usable.
pub fn command_topic(client_id: &str, service: &str, action: &str) -> Result<String, VidaaError> {
    validate_client_id(client_id)?;
    for (name, value) in [("service", service), ("action", action)] {
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(VidaaError::Topic(format!(
                "the {name} segment must be one word of letters, digits and underscores"
            )));
        }
    }
    let topic = format!("/remoteapp/tv/{service}/{client_id}/actions/{action}");
    if topic.len() > MAX_TOPIC_BYTES {
        return Err(VidaaError::Topic(
            "the topic is longer than 512 bytes".to_string(),
        ));
    }
    Ok(topic)
}

fn publish(client_id: &str, service: &str, action: &str, payload: impl Into<String>) -> Publish {
    Publish {
        topic: command_topic(client_id, service, action)
            .expect("a validated client id and fixed action build a topic"),
        payload: payload.into(),
    }
}

/// The four reads one short session publishes to learn what the television is doing.
#[must_use]
pub fn snapshot_publishes(client_id: &str) -> Vec<Publish> {
    [
        ("ui_service", "gettvstate"),
        ("platform_service", "getvolume"),
        ("ui_service", "sourcelist"),
        ("ui_service", "applist"),
    ]
    .into_iter()
    .map(|(service, action)| publish(client_id, service, action, ""))
    .collect()
}

/// The feedback documents that answer [`snapshot_publishes`], one for each read. A session that
/// has heard all of them has the whole snapshot and nothing left to wait for.
pub const SNAPSHOT_ANSWERS: [MessageKind; 4] = [
    MessageKind::State,
    MessageKind::Volume,
    MessageKind::SourceList,
    MessageKind::AppList,
];

/// The publish that asks the television to show its pairing code.
#[must_use]
pub fn app_connect_publish(client_id: &str) -> Publish {
    publish(
        client_id,
        "ui_service",
        "vidaa_app_connect",
        json!({
            "app_version": 2,
            "connect_result": 0,
            "device_type": "Mobile App"
        })
        .to_string(),
    )
}

/// The publish that answers the television's pairing prompt.
///
/// # Errors
///
/// [`VidaaError::Value`] when the code is not exactly four decimal digits.
pub fn auth_code_publish(client_id: &str, code: &str) -> Result<Publish, VidaaError> {
    if code.len() != 4 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VidaaError::Value(
            "a pairing code is exactly four decimal digits".to_string(),
        ));
    }
    Ok(publish(
        client_id,
        "ui_service",
        "authenticationcode",
        json!({ "authNum": code }).to_string(),
    ))
}

/// The publish that presses one key.
#[must_use]
pub fn key_publish(client_id: &str, key: &str) -> Publish {
    publish(client_id, "remote_service", "sendkey", key)
}

/// The publish that sets an absolute volume.
#[must_use]
pub fn volume_publish(client_id: &str, percent: u8) -> Publish {
    publish(
        client_id,
        "platform_service",
        "changevolume",
        percent.min(100).to_string(),
    )
}

/// The publish that switches to one source.
#[must_use]
pub fn source_publish(client_id: &str, source_id: &str) -> Publish {
    publish(
        client_id,
        "ui_service",
        "changesource",
        json!({ "sourceid": source_id }).to_string(),
    )
}

/// The publish that launches one application.
#[must_use]
pub fn launch_app_publish(client_id: &str, name: &str, url: &str) -> Publish {
    publish(
        client_id,
        "ui_service",
        "launchapp",
        json!({
            "name": name,
            "urlType": 37,
            "storeType": 0,
            "url": url
        })
        .to_string(),
    )
}

/// Which feedback document a topic carries, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// The television's state, including whether it is in standby.
    State,
    /// A volume level or mute flag.
    Volume,
    /// The source list.
    SourceList,
    /// The application list.
    AppList,
    /// The television is asking for a pairing code.
    Authentication,
    /// The television accepted or refused a pairing code.
    AuthCode,
    /// The television is busy with another remote.
    Busy,
    /// The pairing prompt closed or expired.
    AuthClosed,
    /// The television reports that this client is already connected.
    AppConnect,
    /// The television issued the tokens a paired client signs in with.
    Tokens,
    /// A topic this adapter does not read.
    Other,
}

/// Classifies one feedback topic by its last segment.
#[must_use]
pub fn message_kind(topic: &str) -> MessageKind {
    let last = topic.rsplit('/').next().unwrap_or("");
    match last {
        "state" => MessageKind::State,
        "volume" | "volumechange" | "getvolume" => MessageKind::Volume,
        "sourcelist" => MessageKind::SourceList,
        "applist" => MessageKind::AppList,
        "authentication" => MessageKind::Authentication,
        "authenticationcode" => MessageKind::AuthCode,
        "authenticationcodetoast" => MessageKind::Busy,
        "authenticationcodeclose" => MessageKind::AuthClosed,
        "vidaa_app_connect" => MessageKind::AppConnect,
        "tokenissuance" => MessageKind::Tokens,
        _ => MessageKind::Other,
    }
}

fn parse_json(payload: &[u8]) -> Option<Value> {
    serde_json::from_slice(payload).ok()
}

/// Reads one state document.
///
/// Unknown fields and an unknown `statetype` are kept as they came: the state word is the
/// television's, and a caller decides what an unfamiliar one means.
#[must_use]
pub fn parse_state(payload: &[u8]) -> Option<State> {
    let value = parse_json(payload)?;
    let statetype = value.get("statetype")?.as_str()?.to_string();
    if statetype.is_empty() || statetype.len() > 64 {
        return None;
    }
    Some(State {
        statetype,
        source_id: text_field(&value, "sourceid"),
        source_name: text_field(&value, "sourcename"),
        display_name: text_field(&value, "displayname"),
    })
}

fn text_field(value: &Value, name: &str) -> Option<String> {
    match value.get(name)? {
        Value::String(text) => (!text.is_empty() && text.len() <= 128).then(|| text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Whether a state word means the television is on.
///
/// `fake_sleep_0` is the standby announcement newer firmware sends; `fake_sleep_1` is the
/// moment it wakes, not a sleeping state. Every other state word the protocol documents is a
/// running screen. An unknown word is `None`: the adapter never invents a power state.
#[must_use]
pub fn power_from_state(state: &State) -> Option<bool> {
    match state.statetype.as_str() {
        "fake_sleep_0" => Some(false),
        "fake_sleep_1" | "sourceswitch" | "livetv" | "remote_launcher" | "remote_setting"
        | "app" | "input" | "mediadmp" | "tshift" | "mediadlna" | "voicestate" | "mouse" => {
            Some(true)
        }
        _ => None,
    }
}

/// Reads one volume document.
#[must_use]
pub fn parse_volume(payload: &[u8]) -> Option<Volume> {
    let value = parse_json(payload)?;
    let kind = value
        .get("volume_type")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let raw = value
        .get("volume_value")
        .or_else(|| value.get("volume"))
        .or_else(|| value.get("level"));
    let raw = raw?;
    let number = raw
        .as_u64()
        .or_else(|| raw.as_str().and_then(|text| text.parse::<u64>().ok()))?;
    match kind {
        2 => Some(Volume {
            level: None,
            muted: Some(number != 0),
        }),
        _ => Some(Volume {
            level: Some(u8::try_from(number.min(100)).unwrap_or(100)),
            muted: None,
        }),
    }
}

/// Reads a source list, from either a bare array or the object shape newer firmware uses.
#[must_use]
pub fn parse_sources(payload: &[u8]) -> Vec<Source> {
    let Some(value) = parse_json(payload) else {
        return Vec::new();
    };
    let entries = value
        .as_array()
        .or_else(|| {
            value
                .get("sourcelist")
                .or_else(|| value.get("sourceList"))
                .or_else(|| value.get("data"))
                .and_then(Value::as_array)
        })
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for entry in entries.iter().take(MAX_SOURCES) {
        let Some(id) = text_field(entry, "sourceid").or_else(|| text_field(entry, "sourceId")) else {
            continue;
        };
        let name = text_field(entry, "sourcename")
            .or_else(|| text_field(entry, "sourceName"))
            .unwrap_or_else(|| id.clone());
        out.push(Source {
            id: bounded(&id, MAX_SOURCE_NAME_CHARS),
            name: bounded(&name, MAX_SOURCE_NAME_CHARS),
            display_name: text_field(entry, "displayname")
                .or_else(|| text_field(entry, "displayName"))
                .map(|text| bounded(&text, MAX_SOURCE_NAME_CHARS)),
        });
    }
    out
}

/// Reads an app list, from a bare array or the object shapes published by different firmware.
#[must_use]
pub fn parse_apps(payload: &[u8]) -> Vec<App> {
    let Some(value) = parse_json(payload) else {
        return Vec::new();
    };
    let entries = value
        .as_array()
        .or_else(|| {
            value
                .get("applist")
                .or_else(|| value.get("appList"))
                .or_else(|| value.get("data"))
                .and_then(Value::as_array)
        })
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for entry in entries.iter().take(MAX_APPS) {
        let name = text_field(entry, "name")
            .or_else(|| text_field(entry, "appName"))
            .or_else(|| text_field(entry, "displayName"));
        let id = text_field(entry, "url")
            .or_else(|| text_field(entry, "urlTypeName"))
            .or_else(|| text_field(entry, "appId"))
            .or_else(|| text_field(entry, "id"));
        let (Some(id), Some(name)) = (id, name) else {
            continue;
        };
        out.push(App {
            id: bounded(&id, MAX_APP_NAME_CHARS),
            name: bounded(&name, MAX_APP_NAME_CHARS),
        });
    }
    out
}

fn bounded(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Reads the television's answer to a pairing code.
#[must_use]
pub fn parse_auth_code(payload: &[u8]) -> Option<AuthResult> {
    let value = parse_json(payload)?;
    match value.get("result")?.as_u64()? {
        1 => Some(AuthResult::Accepted),
        _ => Some(AuthResult::Rejected),
    }
}

/// Reads the television's answer to `vidaa_app_connect`.
///
/// `Some(true)` means this client is already authorised and no code is needed.
#[must_use]
pub fn parse_app_connect(payload: &[u8]) -> Option<bool> {
    let value = parse_json(payload)?;
    match value.get("connect_result")?.as_u64()? {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("client_id", &self.client_id)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the secret: a credential value is not a log line.
        write!(f, "vidaa credentials for {}", self.client_id)
    }
}

// ---------------------------------------------------------------------------------------------
// MQTT 3.1.1 packets
// ---------------------------------------------------------------------------------------------

fn push_remaining_length(out: &mut Vec<u8>, mut length: usize) -> Result<(), VidaaError> {
    if length > MAX_PACKET_BYTES {
        return Err(VidaaError::Packet(format!(
            "the packet is longer than {MAX_PACKET_BYTES} bytes"
        )));
    }
    loop {
        let mut byte = (length % 128) as u8;
        length /= 128;
        if length > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if length == 0 {
            return Ok(());
        }
    }
}

fn push_string(out: &mut Vec<u8>, value: &str) -> Result<(), VidaaError> {
    let bytes = value.as_bytes();
    let length = u16::try_from(bytes.len())
        .map_err(|_| VidaaError::Packet("a string is longer than 65535 bytes".to_string()))?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Encodes the MQTT 3.1.1 CONNECT packet for a television.
///
/// # Errors
///
/// [`VidaaError::ClientId`] when the identifier is unusable, or [`VidaaError::Packet`] when a
/// credential string does not fit an MQTT length prefix.
pub fn encode_connect(
    credentials: &Credentials,
    keepalive: u16,
    clean_session: bool,
) -> Result<Vec<u8>, VidaaError> {
    validate_client_id(&credentials.client_id)?;
    let mut payload = Vec::new();
    push_string(&mut payload, &credentials.client_id)?;
    push_string(&mut payload, &credentials.username)?;
    push_string(&mut payload, &credentials.secret)?;

    let mut body = Vec::new();
    push_string(&mut body, PROTOCOL_NAME)?;
    body.push(PROTOCOL_LEVEL);
    let mut flags = 0b1100_0000; // username and secret follow the client id
    if clean_session {
        flags |= 0b0000_0010;
    }
    body.push(flags);
    body.extend_from_slice(&keepalive.to_be_bytes());
    body.extend_from_slice(&payload);

    let mut out = vec![0x10];
    push_remaining_length(&mut out, body.len())?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encodes one SUBSCRIBE packet at QoS 0 for every topic.
///
/// # Errors
///
/// [`VidaaError::Packet`] when the topic list is empty or a topic does not fit a length prefix.
pub fn encode_subscribe(packet_id: u16, topics: &[&str]) -> Result<Vec<u8>, VidaaError> {
    if topics.is_empty() {
        return Err(VidaaError::Packet("a subscribe names no topic".to_string()));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&packet_id.to_be_bytes());
    for topic in topics {
        push_string(&mut body, topic)?;
        body.push(0);
    }
    let mut out = vec![0x82];
    push_remaining_length(&mut out, body.len())?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encodes one QoS 0 PUBLISH.
///
/// # Errors
///
/// [`VidaaError::Topic`] or [`VidaaError::Packet`] when the topic or payload is unusable.
pub fn encode_publish(topic: &str, payload: &[u8]) -> Result<Vec<u8>, VidaaError> {
    if topic.is_empty() || topic.len() > MAX_TOPIC_BYTES {
        return Err(VidaaError::Topic(
            "a publish topic must be 1 to 512 bytes".to_string(),
        ));
    }
    if payload.len() > MAX_PACKET_BYTES {
        return Err(VidaaError::Packet("the payload is too large".to_string()));
    }
    let mut body = Vec::new();
    push_string(&mut body, topic)?;
    body.extend_from_slice(payload);
    let mut out = vec![0x30];
    push_remaining_length(&mut out, body.len())?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encodes a PINGREQ.
#[must_use]
pub fn encode_pingreq() -> Vec<u8> {
    vec![0xc0, 0x00]
}

/// Encodes a DISCONNECT.
#[must_use]
pub fn encode_disconnect() -> Vec<u8> {
    vec![0xe0, 0x00]
}

fn take_u16(bytes: &[u8], at: usize) -> Result<u16, VidaaError> {
    let pair = bytes
        .get(at..at + 2)
        .ok_or_else(|| VidaaError::Packet("a length prefix is truncated".to_string()))?;
    Ok(u16::from_be_bytes([pair[0], pair[1]]))
}

fn take_string<'a>(bytes: &'a [u8], at: &mut usize) -> Result<&'a str, VidaaError> {
    let length = usize::from(take_u16(bytes, *at)?);
    *at += 2;
    let slice = bytes
        .get(*at..*at + length)
        .ok_or_else(|| VidaaError::Packet("a string is truncated".to_string()))?;
    *at += length;
    std::str::from_utf8(slice)
        .map_err(|_| VidaaError::Packet("a string is not valid utf-8".to_string()))
}

/// Decodes one packet from the front of `bytes`.
///
/// Returns `Ok(None)` when the buffer holds only part of a packet and the caller should read
/// more. The `usize` is how many bytes the packet used.
///
/// # Errors
///
/// [`VidaaError::Packet`] when the fixed header, remaining length or a field is malformed.
pub fn decode_packet(bytes: &[u8]) -> Result<Option<(Packet<'_>, usize)>, VidaaError> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    let mut at = 1usize;
    let mut remaining = 0usize;
    let mut multiplier = 1usize;
    loop {
        let Some(&byte) = bytes.get(at) else {
            return Ok(None);
        };
        at += 1;
        remaining = remaining
            .checked_add(usize::from(byte & 0x7f) * multiplier)
            .ok_or_else(|| VidaaError::Packet("the remaining length overflows".to_string()))?;
        if byte & 0x80 == 0 {
            break;
        }
        multiplier = multiplier
            .checked_mul(128)
            .ok_or_else(|| VidaaError::Packet("the remaining length overflows".to_string()))?;
    }
    if remaining > MAX_PACKET_BYTES {
        return Err(VidaaError::Packet(format!(
            "the packet is longer than {MAX_PACKET_BYTES} bytes"
        )));
    }
    let end = at
        .checked_add(remaining)
        .ok_or_else(|| VidaaError::Packet("the remaining length overflows".to_string()))?;
    if bytes.len() < end {
        return Ok(None);
    }
    let body = &bytes[at..end];
    let kind = first >> 4;
    let packet = match kind {
        2 => {
            let code = *body
                .get(1)
                .ok_or_else(|| VidaaError::Packet("a CONNACK is truncated".to_string()))?;
            Packet::ConnAck { code }
        }
        4 => {
            let packet_id = take_u16(body, 0)?;
            Packet::SubAck {
                packet_id,
                codes: body.get(2..).unwrap_or_default().to_vec(),
            }
        }
        3 => {
            let mut cursor = 0usize;
            let topic = take_string(body, &mut cursor)?;
            let qos = (first >> 1) & 0b11;
            if qos > 0 {
                // Skip the packet identifier of a QoS 1 or 2 publish.
                cursor += 2;
            }
            let payload = body.get(cursor..).unwrap_or_default();
            Packet::Publish { topic, payload }
        }
        13 => Packet::PingResp,
        other => Packet::Other { kind: other },
    };
    Ok(Some((packet, end)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_snapshot_read_has_an_answer_a_session_can_wait_for() {
        assert_eq!(snapshot_publishes("aa:bb").len(), SNAPSHOT_ANSWERS.len());
        // The topics a television answers the four reads on.
        let answers = [
            ("/remoteapp/mobile/broadcast/ui_service/state", MessageKind::State),
            ("/remoteapp/mobile/broadcast/platform_service/actions/volumechange", MessageKind::Volume),
            ("/remoteapp/mobile/aa:bb/ui_service/data/sourcelist", MessageKind::SourceList),
            ("/remoteapp/mobile/aa:bb/ui_service/data/applist", MessageKind::AppList),
        ];
        for (topic, kind) in answers {
            assert_eq!(message_kind(topic), kind, "{topic}");
            assert!(SNAPSHOT_ANSWERS.contains(&kind), "{topic}");
        }
    }

    #[test]
    fn the_client_id_is_stable_and_mac_shaped() {
        let first = client_id("living-room");
        assert_eq!(first, client_id("living-room"));
        assert_ne!(first, client_id("bedroom"));
        assert_eq!(first.len(), 17);
        let octets: Vec<u8> = first
            .split(':')
            .map(|part| u8::from_str_radix(part, 16).expect("hex"))
            .collect();
        assert_eq!(octets.len(), 6);
        assert_eq!(octets[0] & 0x01, 0, "unicast");
        assert_eq!(octets[0] & 0x02, 0x02, "locally administered");
    }

    #[test]
    fn the_documented_credential_vector_is_reproduced() {
        let credentials = dynamic_credentials("56:b8:88:4e:f7:19", 1_766_974_704);
        assert_eq!(
            credentials.client_id,
            "56:b8:88:4e:f7:19$his$256DBF_vidaacommon_001"
        );
        assert_eq!(credentials.username, "his$6239759786168176024");
        assert_eq!(credentials.secret, "C3BA44782E18ABF4892AC44D79A622D2");
        assert!(!format!("{credentials}").contains("C3BA"));
    }

    #[test]
    fn the_connect_packet_names_mqtt_3_1_1() {
        let credentials = static_credentials("totem-tv");
        let packet = encode_connect(&credentials, KEEPALIVE_SECS, false).expect("packet");
        assert_eq!(packet[0], 0x10);
        // The variable header starts after the one-byte remaining length.
        assert_eq!(&packet[2..4], &[0x00, 0x04]);
        assert_eq!(&packet[4..8], b"MQTT");
        assert_eq!(packet[8], 4);
        assert!(packet.windows(3).any(|window| window == b"tot"));
        assert!(!format!("{:?}", credentials).contains(STATIC_SECRET));
    }

    #[test]
    fn a_connect_packet_with_a_long_client_id_is_refused() {
        let credentials = static_credentials("x".repeat(129));
        assert!(matches!(
            encode_connect(&credentials, 10, false),
            Err(VidaaError::ClientId(_))
        ));
        let credentials = static_credentials("tv/one");
        assert!(matches!(
            encode_connect(&credentials, 10, false),
            Err(VidaaError::ClientId(_))
        ));
    }

    #[test]
    fn packets_round_trip() {
        let subscribe = encode_subscribe(7, &["/remoteapp/mobile/aa/#", "/remoteapp/mobile/broadcast/#"])
            .expect("subscribe");
        let (packet, used) = decode_packet(&subscribe).expect("decode").expect("one packet");
        assert_eq!(used, subscribe.len());
        match packet {
            Packet::Other { kind: 8 } => {}
            other => panic!("unexpected packet: {other:?}"),
        }

        let publish =
            encode_publish("/remoteapp/tv/remote_service/tv/actions/sendkey", b"KEY_HOME")
                .expect("publish");
        let (packet, used) = decode_packet(&publish).expect("decode").expect("one packet");
        assert_eq!(used, publish.len());
        match packet {
            Packet::Publish { topic, payload } => {
                assert_eq!(topic, "/remoteapp/tv/remote_service/tv/actions/sendkey");
                assert_eq!(payload, b"KEY_HOME");
            }
            other => panic!("unexpected packet: {other:?}"),
        }

        assert_eq!(decode_packet(&[]).expect("empty"), None);
        assert_eq!(
            decode_packet(&publish[..publish.len() - 1]).expect("partial"),
            None
        );
    }

    #[test]
    fn a_broken_packet_is_refused_rather_than_guessed() {
        let mut too_long = vec![0x30, 0xff, 0xff, 0xff, 0x7f];
        too_long.extend_from_slice(&[0; 4]);
        assert!(matches!(
            decode_packet(&too_long),
            Err(VidaaError::Packet(_))
        ));
        assert!(matches!(
            decode_packet(&[0x30, 0x04, 0x00, 0x10, b'a', b'b']),
            Err(VidaaError::Packet(_))
        ));
    }

    #[test]
    fn topics_are_built_without_escapes() {
        let topic = command_topic("aa:bb", "ui_service", "gettvstate").expect("topic");
        assert_eq!(topic, "/remoteapp/tv/ui_service/aa:bb/actions/gettvstate");
        assert!(matches!(
            command_topic("aa/bb", "ui_service", "gettvstate"),
            Err(VidaaError::ClientId(_))
        ));
        assert!(matches!(
            command_topic("aa", "ui service", "gettvstate"),
            Err(VidaaError::Topic(_))
        ));
    }

    #[test]
    fn a_state_document_keeps_what_it_was_given() {
        let state = parse_state(
            br#"{"statetype":"sourceswitch","sourceid":"3","sourcename":"HDMI1","displayname":"HDMI 1"}"#,
        )
        .expect("state");
        assert_eq!(state.statetype, "sourceswitch");
        assert_eq!(state.source_id.as_deref(), Some("3"));
        assert_eq!(power_from_state(&state), Some(true));
        assert_eq!(
            parse_state(br#"{"statetype":"fake_sleep_0"}"#)
                .and_then(|state| power_from_state(&state)),
            Some(false)
        );
        assert_eq!(
            parse_state(br#"{"statetype":"something-new"}"#)
                .and_then(|state| power_from_state(&state)),
            None
        );
        assert!(parse_state(b"not json").is_none());
    }

    #[test]
    fn volume_carries_a_level_or_a_mute_flag() {
        assert_eq!(
            parse_volume(br#"{"volume_type":0,"volume_value":50}"#),
            Some(Volume {
                level: Some(50),
                muted: None
            })
        );
        assert_eq!(
            parse_volume(br#"{"volume_type":2,"volume_value":1}"#),
            Some(Volume {
                level: None,
                muted: Some(true)
            })
        );
        assert_eq!(
            parse_volume(br#"{"volume":"12"}"#),
            Some(Volume {
                level: Some(12),
                muted: None
            })
        );
        assert_eq!(parse_volume(br#"{"volume_type":0}"#), None);
    }

    #[test]
    fn source_and_app_lists_take_both_documented_shapes() {
        let sources = parse_sources(
            br#"[{"sourceid":"0","sourcename":"TV","displayname":"TV"},{"sourceid":"3","sourcename":"HDMI1","displayname":"HDMI 1"}]"#,
        );
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[1].id, "3");
        assert_eq!(sources[1].name, "HDMI1");

        let wrapped = parse_sources(br#"{"sourcelist":[{"sourceid":4,"sourcename":"HDMI2"}]}"#);
        assert_eq!(wrapped.len(), 1);
        assert_eq!(wrapped[0].id, "4");

        let apps = parse_apps(br#"{"appList":[{"name":"Netflix","url":"netflix"}]}"#);
        assert_eq!(
            apps,
            vec![App {
                id: "netflix".to_string(),
                name: "Netflix".to_string()
            }]
        );
        assert!(parse_apps(br#"[{"name":"No id"}]"#).is_empty());
    }

    #[test]
    fn pairing_answers_are_read_conservatively() {
        assert_eq!(
            parse_auth_code(br#"{"result":1,"info":""}"#),
            Some(AuthResult::Accepted)
        );
        assert_eq!(
            parse_auth_code(br#"{"result":100,"info":"Wrong authNum!!"}"#),
            Some(AuthResult::Rejected)
        );
        assert_eq!(parse_app_connect(br#"{"connect_result":1}"#), Some(true));
        assert_eq!(parse_auth_code(b"{}"), None);
        assert!(matches!(
            auth_code_publish("tv", "12a4"),
            Err(VidaaError::Value(_))
        ));
    }

    #[test]
    fn every_published_document_is_classified_by_its_last_segment() {
        assert_eq!(
            message_kind("/remoteapp/mobile/broadcast/ui_service/state"),
            MessageKind::State
        );
        assert_eq!(
            message_kind("/remoteapp/mobile/broadcast/platform_service/actions/volumechange"),
            MessageKind::Volume
        );
        assert_eq!(
            message_kind("/remoteapp/mobile/aa/ui_service/data/sourcelist"),
            MessageKind::SourceList
        );
        assert_eq!(
            message_kind("/remoteapp/mobile/aa/ui_service/data/vidaa_app_connect"),
            MessageKind::AppConnect
        );
        assert_eq!(
            message_kind("/remoteapp/mobile/aa/ui_service/data/authentication"),
            MessageKind::Authentication
        );
        assert_eq!(
            message_kind("/remoteapp/mobile/aa/platform_service/data/tokenissuance"),
            MessageKind::Tokens
        );
        assert_eq!(
            message_kind("/remoteapp/mobile/broadcast/something/else"),
            MessageKind::Other
        );
    }
    #[test]
    fn a_token_document_becomes_a_pairing_that_survives_the_vault() {
        let pairing = parse_tokens(
            br#"{"accesstoken":"access-1","accesstoken_duration_day":30,"accesstoken_time":1735432800,"refreshtoken":"refresh-1","refreshtoken_duration_day":365,"refreshtoken_time":1735432800}"#,
        )
        .expect("tokens");
        assert_eq!(pairing.access_token.as_deref(), Some("access-1"));
        assert_eq!(pairing.access_expires, Some(1_735_432_800 + 30 * 86_400));
        assert_eq!(pairing.usable_token(1_735_432_801), Some("access-1"));
        assert_eq!(pairing.usable_token(1_735_432_800 + 30 * 86_400), None);
        assert_eq!(Pairing::from_secret(&pairing.to_secret()), Some(pairing.clone()));
        assert!(!format!("{pairing:?}").contains("access-1"));

        // An older television accepts the code and issues nothing.
        let bare = Pairing::default();
        assert_eq!(Pairing::from_secret(&bare.to_secret()), Some(bare.clone()));
        assert_eq!(bare.usable_token(0), None);

        assert!(parse_tokens(br#"{"accesstoken":""}"#).is_none());
        assert!(parse_tokens(b"{}").is_none());
        // A webOS client key or anything else in the vault is not a Vidaa pairing.
        assert!(Pairing::from_secret("0123456789abcdef").is_none());
        assert!(Pairing::from_secret(r#"{"v":2}"#).is_none());

        let credentials = token_credentials("56:b8:88:4e:f7:19", 1_766_974_704, "access-1");
        assert_eq!(credentials.username, "his$6239759786168176024");
        assert_eq!(credentials.secret, "access-1");
    }
}
