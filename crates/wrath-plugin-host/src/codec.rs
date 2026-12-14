//! The seam between the host and a plugin's codec: pure functions from bytes to facts and from
//! commands to bytes.
//!
//! A codec does no I/O, keeps no clock and draws no random numbers of its own: what it needs of
//! time and chance comes in [`CodecContext`], so the same input always gives the same output.
//! A plugin's `codec.js` runs behind [`CodecRunner`] as [`crate::psychoscript::PsychoScriptCodec`];
//! the engine does not know or care which language a codec is written in.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a codec may know of the world: the hub's time and a seed, both given by the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecContext {
    /// Milliseconds since the Unix epoch, read by the host.
    pub now_ms: i64,
    /// A fresh seed for anything a protocol wants random (a nonce, a sequence start).
    pub random_seed: u64,
}

/// A device one discovery reply describes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Found {
    /// The device's own stable id (a MAC, a serial). Slugged by the host before it is a path.
    pub id: String,
    /// One of the plugin's `[profiles]`.
    pub profile: String,
    /// The name the device gives itself, if any.
    #[serde(default)]
    pub name: Option<String>,
    /// Codec-private data kept with the device (a channel number, a cloud model). Never routed.
    #[serde(default)]
    pub data: Value,
    /// A request whose reply decides what this is (a gate's own list of commands). The host
    /// makes it and hands the reply to [`CodecRunner::identify_asked`] with this record;
    /// nothing is added until then, and `profile` may be empty.
    #[serde(skip)]
    pub ask: Option<CodecRequest>,
}

impl Found {
    /// A device with `id` and `profile`.
    pub fn new(id: impl Into<String>, profile: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            profile: profile.into(),
            name: None,
            data: Value::Null,
            ask: None,
        }
    }

    /// With the device's own name.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// With codec-private data.
    pub fn data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }
}

/// A device the host has mounted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    /// The device's own id, as [`Found::id`].
    pub id: String,
    /// The last segment of its path, `/<plugin>/<slug>`, stable across restarts.
    pub slug: String,
    pub profile: String,
    /// Its address on the local network (none for a cloud device).
    #[serde(default)]
    pub host: Option<String>,
    pub name: String,
    #[serde(default)]
    pub data: Value,
}

/// An HTTP method a codec may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
}

impl HttpMethod {
    /// The method's name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
        }
    }
}

/// One HTTP call a codec asks for: a path under the plugin's base (a cloud's `base_url`, or a
/// device's address), never a whole URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HttpCall {
    pub method: HttpMethod,
    pub path: String,
    #[serde(default)]
    pub query: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<Vec<u8>>,
}

impl HttpCall {
    /// `GET path`.
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            path: path.into(),
            query: Vec::new(),
            body: None,
        }
    }

    /// `POST path` with a JSON body.
    pub fn post_json(path: impl Into<String>, body: &Value) -> Self {
        Self {
            method: HttpMethod::Post,
            path: path.into(),
            query: Vec::new(),
            body: Some(body.to_string().into_bytes()),
        }
    }

    /// With one more query pair.
    pub fn query(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((key.into(), value.into()));
        self
    }
}

/// What a codec asks the host to send.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CodecRequest {
    /// One datagram to the device (a `[udp]` plugin).
    Datagram(Vec<u8>),
    /// One framed message to the device (a `[tcp]` plugin).
    Frame(Vec<u8>),
    /// One HTTP call (an `[http]` plugin).
    Http(HttpCall),
}

/// Facts decoded from one reply: trait name to payload (`"switch" => {"on": true}`).
/// A codec that knows a device is offline may set `"availability" => {"status": "down"}`.
pub type FactMap = BTreeMap<String, Value>;

/// A request the hub validated, normalised by the host: absolute (no toggles), clamped
/// (`color_temp` to `[ranges] kelvin`), for a trait the device's profile accepts.
#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    /// Last reported value of this trait, for protocols that write a whole set of settings.
    pub current: Option<Value>,
    pub trait_name: String,
    pub payload: Value,
}

/// Why a codec could not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// The device cannot do this.
    #[error("the device cannot do that")]
    Unsupported,
    /// A reply was not what the protocol says.
    #[error("{0}")]
    Malformed(String),
    /// The device said no.
    #[error("{0}")]
    Refused(String),
}

/// A plugin's codec. Every method is pure: same input, same output, no I/O.
pub trait CodecRunner: Send + Sync + 'static {
    /// The discovery datagram, for a binary protocol whose probe is not text in `plugin.toml`.
    fn probe(&self, _ctx: &CodecContext) -> Option<Vec<u8>> {
        None
    }

    /// One discovery reply: the devices it describes.
    fn identify(&self, reply: &[u8], ctx: &CodecContext) -> Result<Vec<Found>, CodecError>;

    /// The reply to the request a found record asked for ([`Found::ask`]): the devices it
    /// confirms, or none to leave it out. A codec that never asks is never called.
    fn identify_asked(
        &self,
        _asked: &Found,
        _reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<Vec<Found>, CodecError> {
        Ok(Vec::new())
    }

    /// The request that reads `dev`'s state. `None` for a `[udp]` plugin means the manifest's
    /// `[poll] request`. Identical HTTP requests in one tick are sent once.
    fn poll_request(&self, dev: &Device, ctx: &CodecContext) -> Option<CodecRequest>;

    /// One reply to a poll: the facts it carries. Empty means "not a state reply" (a late
    /// acknowledgement); the host reads again rather than count it.
    fn decode_state(
        &self,
        dev: &Device,
        reply: &[u8],
        ctx: &CodecContext,
    ) -> Result<FactMap, CodecError>;

    /// One pushed event frame (SSE data, WebSocket message, or unsolicited TCP frame).
    /// Defaults to [`Self::decode_state`] so existing codecs work without changes.
    fn decode_event(
        &self,
        dev: &Device,
        frame: &[u8],
        ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        self.decode_state(dev, frame, ctx)
    }

    /// The request that carries out `cmd` on `dev`.
    fn encode_command(
        &self,
        dev: &Device,
        cmd: &Command,
        ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError>;
}
