//! Pure server-side WebSocket (RFC 6455): the opening handshake and the frame codec.
//!
//! An OCPP 1.6J central system is a WebSocket *server*: the charge point dials it, and the
//! charge point's identity is the last path segment of the URL it dialled. This module is the
//! whole of that transport minus the socket:
//!
//! - [`parse_upgrade_request`] validates an inbound HTTP upgrade and extracts the charge point
//!   identity, the client's key and the requested subprotocol;
//! - [`handshake_response`] builds the `101 Switching Protocols` reply, with the
//!   `Sec-WebSocket-Accept` value RFC 6455 §4.2.2 requires;
//! - [`encode_frame`] and [`decode_frame`] are the frame codec. A server never masks what it
//!   sends and **must** refuse an unmasked frame from a client, so the decoder enforces both
//!   directions of that rule;
//! - [`Assembler`] reassembles a fragmented message, and refuses a continuation with nothing to
//!   continue, an interleaved data frame and an oversized message.
//!
//! Every bound is a value: [`MAX_FRAME_BYTES`], [`MAX_MESSAGE_BYTES`], [`MAX_FRAGMENTS`] and
//! [`MAX_CONTROL_PAYLOAD_BYTES`] cap what a peer can make the shell allocate.
//!
//! # Sources
//!
//! - RFC 6455, *The WebSocket Protocol*: <https://www.rfc-editor.org/rfc/rfc6455>
//!   (§4.2 handshake, §5.2 base framing, §5.3 client-to-server masking, §5.4 fragmentation,
//!   §5.5 control frames)
//! - The `ocpp1.6` subprotocol name and the identity-in-the-URL convention: OCA *OCPP-J 1.6
//!   Specification*, §3.1.2 and §4.1
//!   (<https://raw.githubusercontent.com/mobilityhouse/ocpp/master/docs/v16/ocpp-j-1.6-specification.pdf>)

use std::fmt;

use crate::base64::{self, Base64Error};
use crate::http::{self, HttpError};
use crate::net_policy::{self, NetPolicyError};
use crate::sha1;

/// The fixed GUID RFC 6455 §4.2.2 appends to a client key before hashing.
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The only WebSocket version this adapter speaks.
pub const SUPPORTED_VERSION: &str = "13";

/// The OCPP 1.6J subprotocol name a charge point offers in `Sec-WebSocket-Protocol`.
pub const OCPP_SUBPROTOCOL: &str = "ocpp1.6";

/// Largest single frame payload accepted, in bytes.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Largest reassembled message accepted, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;

/// Largest number of fragments accepted in one message.
pub const MAX_FRAGMENTS: usize = 32;

/// Largest control-frame payload accepted, in bytes (RFC 6455 §5.5).
pub const MAX_CONTROL_PAYLOAD_BYTES: usize = 125;

/// WebSocket opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// Continuation of a fragmented message.
    Continuation,
    /// UTF-8 text payload.
    Text,
    /// Binary payload.
    Binary,
    /// Connection close.
    Close,
    /// Liveness probe.
    Ping,
    /// Liveness reply.
    Pong,
}

impl Opcode {
    /// The wire value of this opcode.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    /// Parses a wire opcode.
    #[must_use]
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    /// Returns `true` for a control opcode, which may be interleaved with a fragmented message.
    #[must_use]
    pub fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// One WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Whether this frame completes its message.
    pub fin: bool,
    /// What the payload means.
    pub opcode: Opcode,
    /// The frame payload, already unmasked.
    pub payload: Vec<u8>,
}

impl Frame {
    /// A complete text frame.
    #[must_use]
    pub fn text(payload: impl Into<String>) -> Self {
        Self {
            fin: true,
            opcode: Opcode::Text,
            payload: payload.into().into_bytes(),
        }
    }

    /// A complete control frame.
    #[must_use]
    pub fn control(opcode: Opcode, payload: Vec<u8>) -> Self {
        Self {
            fin: true,
            opcode,
            payload,
        }
    }

    /// The payload of a text frame as UTF-8.
    ///
    /// # Errors
    ///
    /// [`WsError::NotText`] for any other opcode and [`WsError::InvalidUtf8`] for a text frame
    /// whose payload is not valid UTF-8.
    pub fn as_text(&self) -> Result<String, WsError> {
        if self.opcode != Opcode::Text {
            return Err(WsError::NotText);
        }
        std::str::from_utf8(&self.payload)
            .map(str::to_string)
            .map_err(|_| WsError::InvalidUtf8)
    }
}

/// A validated inbound opening handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRequest {
    /// The charge point identity: the single path segment of the request target.
    pub identity: String,
    /// The client's `Sec-WebSocket-Key`, exactly as received.
    pub key: String,
    /// The `ocpp1.6` subprotocol, when the client offered it.
    pub protocol: Option<String>,
}

/// Everything that can go wrong in this WebSocket subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    /// The bytes were not a usable HTTP request head.
    Http(HttpError),
    /// The request was not a WebSocket upgrade.
    NotAnUpgrade,
    /// The client asked for a WebSocket version this adapter does not speak.
    UnsupportedVersion,
    /// `Sec-WebSocket-Key` was missing or was not base64 of exactly 16 bytes.
    BadKey,
    /// The client offered subprotocols and none of them was `ocpp1.6`.
    UnsupportedProtocol,
    /// The request target did not carry exactly one safe identity segment.
    UnsafeIdentity(NetPolicyError),
    /// The request target was not an absolute path.
    BadTarget,
    /// A frame declared a payload larger than [`MAX_FRAME_BYTES`].
    FrameTooLarge {
        /// The declared payload length in bytes.
        len: usize,
    },
    /// A client frame arrived unmasked, which RFC 6455 §5.1 forbids.
    UnmaskedClientFrame,
    /// A server frame arrived masked, which RFC 6455 §5.1 also forbids.
    MaskedServerFrame,
    /// A reserved bit was set, which this adapter does not negotiate.
    ReservedBit,
    /// The opcode is not one RFC 6455 defines.
    UnknownOpcode(u8),
    /// A control frame carried more than [`MAX_CONTROL_PAYLOAD_BYTES`] bytes.
    ControlFrameTooLarge,
    /// A control frame was fragmented, which RFC 6455 §5.5 forbids.
    FragmentedControlFrame,
    /// A text payload was not valid UTF-8.
    InvalidUtf8,
    /// A text payload was expected and another opcode arrived.
    NotText,
    /// A continuation frame arrived with no message in progress.
    UnexpectedContinuation,
    /// A new data frame arrived while a fragmented message was in progress.
    InterleavedDataFrame,
    /// More than [`MAX_FRAGMENTS`] fragments arrived.
    TooManyFragments,
    /// The reassembled message exceeded [`MAX_MESSAGE_BYTES`].
    MessageTooLarge,
    /// The computed accept value was not a safe header token.
    UnsafeAccept,
    /// A base64 value in the handshake was malformed.
    Base64(Base64Error),
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(err) => write!(f, "handshake is not a usable HTTP request: {err}"),
            Self::NotAnUpgrade => f.write_str("request is not a WebSocket upgrade"),
            Self::UnsupportedVersion => f.write_str("unsupported Sec-WebSocket-Version"),
            Self::BadKey => f.write_str("Sec-WebSocket-Key is missing or not 16 base64 bytes"),
            Self::UnsupportedProtocol => f.write_str("client offered no ocpp1.6 subprotocol"),
            Self::UnsafeIdentity(err) => write!(f, "unusable charge point identity: {err}"),
            Self::BadTarget => f.write_str("request target is not an absolute path"),
            Self::FrameTooLarge { len } => {
                write!(f, "frame payload of {len} bytes exceeds {MAX_FRAME_BYTES}")
            }
            Self::UnmaskedClientFrame => f.write_str("client frame arrived unmasked"),
            Self::MaskedServerFrame => f.write_str("server frame arrived masked"),
            Self::ReservedBit => f.write_str("frame sets a reserved bit"),
            Self::UnknownOpcode(raw) => write!(f, "unknown opcode 0x{raw:x}"),
            Self::ControlFrameTooLarge => f.write_str("control frame payload exceeds 125 bytes"),
            Self::FragmentedControlFrame => f.write_str("control frame must not be fragmented"),
            Self::InvalidUtf8 => f.write_str("text payload is not valid UTF-8"),
            Self::NotText => f.write_str("expected a text frame"),
            Self::UnexpectedContinuation => f.write_str("continuation with no message in progress"),
            Self::InterleavedDataFrame => f.write_str("data frame inside a fragmented message"),
            Self::TooManyFragments => {
                write!(f, "more than {MAX_FRAGMENTS} fragments in one message")
            }
            Self::MessageTooLarge => {
                write!(f, "message exceeds {MAX_MESSAGE_BYTES} bytes")
            }
            Self::UnsafeAccept => f.write_str("computed accept value is not a header token"),
            Self::Base64(err) => write!(f, "malformed base64 in handshake: {err}"),
        }
    }
}

impl std::error::Error for WsError {}

impl From<HttpError> for WsError {
    fn from(err: HttpError) -> Self {
        Self::Http(err)
    }
}

impl From<Base64Error> for WsError {
    fn from(err: Base64Error) -> Self {
        Self::Base64(err)
    }
}

/// Returns `true` for a header token that is base64 (plus padding) and nothing else.
fn is_base64_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn header_contains_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

/// The `Sec-WebSocket-Accept` value for a client key: `base64(SHA-1(key + GUID))`.
#[must_use]
pub fn accept_key(client_key: &str) -> String {
    let mut input = String::with_capacity(client_key.len() + WS_GUID.len());
    input.push_str(client_key);
    input.push_str(WS_GUID);
    base64::encode(&sha1::sha1(input.as_bytes()))
}

/// Validates an inbound opening handshake.
///
/// # Errors
///
/// [`WsError::Http`] when the bytes are not a request head, and any of [`WsError::NotAnUpgrade`],
/// [`WsError::UnsupportedVersion`], [`WsError::BadKey`], [`WsError::UnsupportedProtocol`],
/// [`WsError::BadTarget`] or [`WsError::UnsafeIdentity`] for a handshake this adapter refuses.
pub fn parse_upgrade_request(raw: &[u8]) -> Result<UpgradeRequest, WsError> {
    let request = http::parse_request(raw)?;
    if request.method != "GET" {
        return Err(WsError::NotAnUpgrade);
    }
    let upgrade = http::header_value(&request.headers, "upgrade").unwrap_or_default();
    let connection = http::header_value(&request.headers, "connection").unwrap_or_default();
    if !header_contains_token(upgrade, "websocket") || !header_contains_token(connection, "upgrade")
    {
        return Err(WsError::NotAnUpgrade);
    }
    let version = http::header_value(&request.headers, "sec-websocket-version").unwrap_or_default();
    if version.trim() != SUPPORTED_VERSION {
        return Err(WsError::UnsupportedVersion);
    }

    let key = http::header_value(&request.headers, "sec-websocket-key")
        .ok_or(WsError::BadKey)?
        .trim()
        .to_string();
    if base64::decode(&key)?.len() != 16 {
        return Err(WsError::BadKey);
    }

    let protocol = match http::header_value(&request.headers, "sec-websocket-protocol") {
        Some(offered) => {
            let wanted = offered
                .split(',')
                .map(str::trim)
                .find(|candidate| *candidate == OCPP_SUBPROTOCOL)
                .ok_or(WsError::UnsupportedProtocol)?;
            Some(wanted.to_string())
        }
        None => None,
    };

    let path = request
        .target
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    let identity = path
        .strip_prefix('/')
        .filter(|segment| !segment.is_empty() && !segment.contains('/'))
        .ok_or(WsError::BadTarget)?
        .to_string();
    net_policy::validate_identity(&identity).map_err(WsError::UnsafeIdentity)?;

    Ok(UpgradeRequest {
        identity,
        key,
        protocol,
    })
}

/// Builds the `101 Switching Protocols` reply to a validated handshake.
///
/// The response is written from literals plus the computed accept value, which is base64 by
/// construction, so no peer-supplied byte can inject a header.
///
/// # Errors
///
/// [`WsError::UnsafeAccept`] when the computed accept value is not a header token, and
/// [`WsError::Http`] when a header would be unsafe.
pub fn handshake_response(request: &UpgradeRequest) -> Result<Vec<u8>, WsError> {
    let accept = accept_key(&request.key);
    if !is_base64_token(&accept) {
        return Err(WsError::UnsafeAccept);
    }
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    out.extend_from_slice(b"Upgrade: websocket\r\n");
    out.extend_from_slice(b"Connection: Upgrade\r\n");
    out.extend_from_slice(b"Sec-WebSocket-Accept: ");
    out.extend_from_slice(accept.as_bytes());
    out.extend_from_slice(b"\r\n");
    if let Some(protocol) = request.protocol.as_deref() {
        out.extend_from_slice(b"Sec-WebSocket-Protocol: ");
        out.extend_from_slice(OCPP_SUBPROTOCOL.as_bytes());
        out.extend_from_slice(b"\r\n");
        let _ = protocol;
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Builds a short refusal for a handshake this adapter will not accept.
#[must_use]
pub fn reject_response(status: u16, reason: &str) -> Vec<u8> {
    let safe_reason = if reason
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        reason
    } else {
        "Bad Request"
    };
    http::encode_response(status, safe_reason, &[])
        .unwrap_or_else(|_| b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_vec())
}

/// Encodes one frame.
///
/// A server sends unmasked frames, so `mask` is `None` in production; the parameter exists so the
/// decoder's masking path can be tested without a socket.
///
/// # Errors
///
/// [`WsError::FrameTooLarge`], [`WsError::ControlFrameTooLarge`] or
/// [`WsError::FragmentedControlFrame`].
pub fn encode_frame(frame: &Frame, mask: Option<[u8; 4]>) -> Result<Vec<u8>, WsError> {
    if frame.opcode.is_control() {
        if !frame.fin {
            return Err(WsError::FragmentedControlFrame);
        }
        if frame.payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(WsError::ControlFrameTooLarge);
        }
    }
    if frame.payload.len() > MAX_FRAME_BYTES {
        return Err(WsError::FrameTooLarge {
            len: frame.payload.len(),
        });
    }

    let mut out = Vec::with_capacity(frame.payload.len() + 14);
    out.push(u8::from(frame.fin) << 7 | frame.opcode.as_u8());
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    let len = frame.payload.len();
    if len <= 125 {
        out.push(mask_bit | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            for (index, byte) in frame.payload.iter().enumerate() {
                out.push(byte ^ key[index % 4]);
            }
        }
        None => out.extend_from_slice(&frame.payload),
    }
    Ok(out)
}

/// Decodes the frame at the start of `raw`, which must be a **client** frame and therefore masked.
///
/// Returns `Ok(None)` when fewer bytes have arrived than the header declares, so the shell can
/// keep reading; the second element of the `Some` case is how many bytes the frame consumed.
///
/// # Errors
///
/// [`WsError::UnmaskedClientFrame`], [`WsError::ReservedBit`], [`WsError::UnknownOpcode`],
/// [`WsError::FrameTooLarge`], [`WsError::ControlFrameTooLarge`] or
/// [`WsError::FragmentedControlFrame`].
pub fn decode_frame(raw: &[u8]) -> Result<Option<(Frame, usize)>, WsError> {
    decode(raw, true)
}

/// Decodes the frame at the start of `raw`, which must be a **server** frame and therefore
/// unmasked.
///
/// This is the mirror of [`decode_frame`] and exists for the peer side of a connection: RFC 6455
/// §5.1 requires a client to close a connection on which the server masks a frame.
///
/// # Errors
///
/// [`WsError::MaskedServerFrame`] plus every error [`decode_frame`] can report.
pub fn decode_server_frame(raw: &[u8]) -> Result<Option<(Frame, usize)>, WsError> {
    decode(raw, false)
}

fn decode(raw: &[u8], expect_masked: bool) -> Result<Option<(Frame, usize)>, WsError> {
    if raw.len() < 2 {
        return Ok(None);
    }
    let first = raw[0];
    let second = raw[1];
    let fin = first & 0x80 != 0;
    if first & 0x70 != 0 {
        return Err(WsError::ReservedBit);
    }
    let opcode = Opcode::from_u8(first & 0x0F).ok_or(WsError::UnknownOpcode(first & 0x0F))?;
    let masked = second & 0x80 != 0;
    if expect_masked && !masked {
        return Err(WsError::UnmaskedClientFrame);
    }
    if !expect_masked && masked {
        return Err(WsError::MaskedServerFrame);
    }

    let short_len = usize::from(second & 0x7F);
    let (payload_len, header_len) = match short_len {
        126 => {
            if raw.len() < 4 {
                return Ok(None);
            }
            (usize::from(u16::from_be_bytes([raw[2], raw[3]])), 4usize)
        }
        127 => {
            if raw.len() < 10 {
                return Ok(None);
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&raw[2..10]);
            let declared = u64::from_be_bytes(bytes);
            if declared > MAX_FRAME_BYTES as u64 {
                return Err(WsError::FrameTooLarge {
                    len: declared as usize,
                });
            }
            (declared as usize, 10usize)
        }
        other => (other, 2usize),
    };

    if payload_len > MAX_FRAME_BYTES {
        return Err(WsError::FrameTooLarge { len: payload_len });
    }
    if opcode.is_control() {
        if payload_len > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(WsError::ControlFrameTooLarge);
        }
        if !fin {
            return Err(WsError::FragmentedControlFrame);
        }
    }

    let key_len = if masked { 4 } else { 0 };
    let total = header_len + key_len + payload_len;
    if raw.len() < total {
        return Ok(None);
    }
    let body_start = header_len + key_len;
    let payload = if masked {
        let key = [
            raw[header_len],
            raw[header_len + 1],
            raw[header_len + 2],
            raw[header_len + 3],
        ];
        raw[body_start..total]
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ key[index % 4])
            .collect()
    } else {
        raw[body_start..total].to_vec()
    };

    Ok(Some((
        Frame {
            fin,
            opcode,
            payload,
        },
        total,
    )))
}

/// Reassembles fragmented messages.
///
/// A control frame may arrive in the middle of a fragmented message and is returned immediately,
/// as RFC 6455 §5.4 requires.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Assembler {
    opcode: Option<Opcode>,
    buffer: Vec<u8>,
    fragments: usize,
}

impl Assembler {
    /// An assembler with nothing in progress.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when no fragmented message is in progress.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.opcode.is_none()
    }

    /// Folds one frame in, returning the complete message when the last fragment arrives.
    ///
    /// # Errors
    ///
    /// [`WsError::UnexpectedContinuation`], [`WsError::InterleavedDataFrame`],
    /// [`WsError::TooManyFragments`] or [`WsError::MessageTooLarge`].
    pub fn push(&mut self, frame: Frame) -> Result<Option<Frame>, WsError> {
        if frame.opcode.is_control() {
            return Ok(Some(frame));
        }
        if self.opcode.is_some() && frame.opcode != Opcode::Continuation {
            return Err(WsError::InterleavedDataFrame);
        }

        if frame.opcode == Opcode::Continuation {
            if self.opcode.is_none() {
                return Err(WsError::UnexpectedContinuation);
            }
            self.fragments += 1;
            if self.fragments > MAX_FRAGMENTS {
                return Err(WsError::TooManyFragments);
            }
            self.buffer.extend_from_slice(&frame.payload);
            if self.buffer.len() > MAX_MESSAGE_BYTES {
                return Err(WsError::MessageTooLarge);
            }
            if !frame.fin {
                return Ok(None);
            }
            let opcode = self.opcode.take().unwrap_or(Opcode::Text);
            let payload = std::mem::take(&mut self.buffer);
            self.fragments = 0;
            return Ok(Some(Frame {
                fin: true,
                opcode,
                payload,
            }));
        }

        if frame.fin {
            return Ok(Some(frame));
        }
        self.opcode = Some(frame.opcode);
        self.buffer = frame.payload;
        self.fragments = 1;
        if self.buffer.len() > MAX_MESSAGE_BYTES {
            return Err(WsError::MessageTooLarge);
        }
        Ok(None)
    }
}

/// Builds a close-frame payload: a two-byte big-endian code plus an optional reason.
#[must_use]
pub fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    for byte in reason.bytes().take(MAX_CONTROL_PAYLOAD_BYTES - 2) {
        if byte.is_ascii_graphic() || byte == b' ' {
            payload.push(byte);
        }
    }
    payload
}

/// Reads a close-frame payload, when it carries one.
#[must_use]
pub fn parse_close(payload: &[u8]) -> Option<(u16, String)> {
    if payload.len() < 2 {
        return None;
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    let reason = std::str::from_utf8(&payload[2..]).ok()?.to_string();
    Some((code, reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    fn handshake(extra: &str) -> Vec<u8> {
        format!(
            "GET /CP-001 HTTP/1.1\r\nHost: 192.168.1.10:8000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn accepts_the_rfc_6455_example_key() {
        assert_eq!(accept_key(KEY), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn parses_a_valid_handshake_and_its_identity() {
        let request = parse_upgrade_request(&handshake("")).unwrap();
        assert_eq!(request.identity, "CP-001");
        assert_eq!(request.key, KEY);
        assert_eq!(request.protocol, None);
    }

    #[test]
    fn keeps_the_ocpp_subprotocol_when_it_is_offered() {
        let request =
            parse_upgrade_request(&handshake("Sec-WebSocket-Protocol: ocpp1.6, other\r\n"))
                .unwrap();
        assert_eq!(request.protocol.as_deref(), Some("ocpp1.6"));
    }

    #[test]
    fn refuses_a_handshake_this_adapter_will_not_speak() {
        let not_upgrade = b"GET /CP-001 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        assert_eq!(
            parse_upgrade_request(&not_upgrade),
            Err(WsError::NotAnUpgrade)
        );

        let wrong_version = format!(
            "GET /CP-001 HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 8\r\n\r\n"
        );
        assert_eq!(
            parse_upgrade_request(wrong_version.as_bytes()),
            Err(WsError::UnsupportedVersion)
        );

        let short_key = b"GET /CP-001 HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Version: 13\r\n\r\n".to_vec();
        assert_eq!(parse_upgrade_request(&short_key), Err(WsError::BadKey));

        let other_protocol = format!(
            "GET /CP-001 HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ocpp2.0\r\n\r\n"
        );
        assert_eq!(
            parse_upgrade_request(other_protocol.as_bytes()),
            Err(WsError::UnsupportedProtocol)
        );

        let traversal = format!(
            "GET /a/b HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        assert_eq!(
            parse_upgrade_request(traversal.as_bytes()),
            Err(WsError::BadTarget)
        );
    }

    #[test]
    fn handshake_response_carries_the_accept_value_and_subprotocol() {
        let request =
            parse_upgrade_request(&handshake("Sec-WebSocket-Protocol: ocpp1.6\r\n")).unwrap();
        let text = String::from_utf8(handshake_response(&request).unwrap()).unwrap();
        assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        assert!(text.contains("Sec-WebSocket-Protocol: ocpp1.6\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn a_refusal_is_a_short_response_with_no_body() {
        let text = String::from_utf8(reject_response(400, "Bad Request")).unwrap();
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(text.contains("Content-Length: 0\r\n"));
        let hostile = String::from_utf8(reject_response(400, "Bad\r\nX: 1")).unwrap();
        assert!(!hostile.contains("X: 1"));
    }

    #[test]
    fn encodes_an_unmasked_server_text_frame() {
        let frame = Frame::text("[2,\"1\",\"Heartbeat\",{}]");
        let bytes = encode_frame(&frame, None).unwrap();
        assert_eq!(bytes[0], 0x81);
        assert_eq!(bytes[1] as usize, frame.payload.len());
        assert_eq!(&bytes[2..], frame.payload.as_slice());
    }

    #[test]
    fn encodes_extended_lengths() {
        let medium = Frame {
            fin: true,
            opcode: Opcode::Binary,
            payload: vec![7u8; 200],
        };
        let bytes = encode_frame(&medium, None).unwrap();
        assert_eq!(bytes[1], 126);
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]) as usize, 200);

        let large = Frame {
            fin: true,
            opcode: Opcode::Binary,
            payload: vec![7u8; 70_000],
        };
        let bytes = encode_frame(&large, None).unwrap();
        assert_eq!(bytes[1], 127);
        assert_eq!(bytes.len(), 10 + 70_000);
    }

    #[test]
    fn refuses_oversized_and_malformed_control_frames() {
        let oversized = Frame {
            fin: true,
            opcode: Opcode::Text,
            payload: vec![0u8; MAX_FRAME_BYTES + 1],
        };
        assert!(matches!(
            encode_frame(&oversized, None),
            Err(WsError::FrameTooLarge { .. })
        ));

        let big_control = Frame::control(Opcode::Ping, vec![0u8; 126]);
        assert_eq!(
            encode_frame(&big_control, None),
            Err(WsError::ControlFrameTooLarge)
        );

        let split_control = Frame {
            fin: false,
            opcode: Opcode::Ping,
            payload: Vec::new(),
        };
        assert_eq!(
            encode_frame(&split_control, None),
            Err(WsError::FragmentedControlFrame)
        );
    }

    #[test]
    fn decodes_a_masked_client_frame_and_reports_its_length() {
        let original = Frame::text("hello");
        let wire = encode_frame(&original, Some([0x12, 0x34, 0x56, 0x78])).unwrap();
        assert_eq!(wire[1] & 0x80, 0x80, "the mask bit must be set");
        let (decoded, consumed) = decode_frame(&wire).unwrap().expect("a complete frame");
        assert_eq!(decoded, original);
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded.as_text().unwrap(), "hello");
    }

    #[test]
    fn decoding_reports_a_short_buffer_as_a_value() {
        let wire = encode_frame(&Frame::text("hello"), Some([1, 2, 3, 4])).unwrap();
        assert_eq!(decode_frame(&wire[..1]).unwrap(), None);
        assert_eq!(decode_frame(&wire[..wire.len() - 1]).unwrap(), None);
        assert!(decode_frame(&wire).unwrap().is_some());
    }

    #[test]
    fn refuses_an_unmasked_client_frame_and_a_reserved_bit() {
        let unmasked = encode_frame(&Frame::text("x"), None).unwrap();
        assert_eq!(decode_frame(&unmasked), Err(WsError::UnmaskedClientFrame));
        assert!(decode_server_frame(&unmasked).unwrap().is_some());

        let masked = encode_frame(&Frame::text("x"), Some([9, 9, 9, 9])).unwrap();
        assert_eq!(
            decode_server_frame(&masked),
            Err(WsError::MaskedServerFrame)
        );

        let mut reserved = encode_frame(&Frame::text("x"), Some([9, 9, 9, 9])).unwrap();
        reserved[0] |= 0x40;
        assert_eq!(decode_frame(&reserved), Err(WsError::ReservedBit));

        let mut unknown = encode_frame(&Frame::text("x"), Some([9, 9, 9, 9])).unwrap();
        unknown[0] = 0x83;
        assert_eq!(decode_frame(&unknown), Err(WsError::UnknownOpcode(3)));
    }

    #[test]
    fn a_server_frame_round_trips_through_the_mirror_decoder() {
        let original = Frame::text("[3,\"1\",{}]");
        let wire = encode_frame(&original, None).unwrap();
        let (decoded, consumed) = decode_server_frame(&wire)
            .unwrap()
            .expect("a complete frame");
        assert_eq!(decoded, original);
        assert_eq!(consumed, wire.len());
    }

    #[test]
    fn refuses_a_declared_length_beyond_the_cap() {
        let mut wire = vec![0x82u8, 0xFF];
        wire.extend_from_slice(&(MAX_FRAME_BYTES as u64 + 1).to_be_bytes());
        wire.extend_from_slice(&[0, 0, 0, 0]);
        assert!(matches!(
            decode_frame(&wire),
            Err(WsError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn reassembles_a_fragmented_message() {
        let mut assembler = Assembler::new();
        let first = Frame {
            fin: false,
            opcode: Opcode::Text,
            payload: b"[2,".to_vec(),
        };
        let middle = Frame {
            fin: false,
            opcode: Opcode::Continuation,
            payload: b"\"1\",".to_vec(),
        };
        let last = Frame {
            fin: true,
            opcode: Opcode::Continuation,
            payload: b"\"Heartbeat\",{}]".to_vec(),
        };
        assert_eq!(assembler.push(first).unwrap(), None);
        assert!(!assembler.is_idle());
        assert_eq!(assembler.push(middle).unwrap(), None);
        let complete = assembler.push(last).unwrap().expect("a complete message");
        assert_eq!(complete.as_text().unwrap(), "[2,\"1\",\"Heartbeat\",{}]");
        assert!(assembler.is_idle());
    }

    #[test]
    fn a_control_frame_passes_through_a_fragmented_message() {
        let mut assembler = Assembler::new();
        let first = Frame {
            fin: false,
            opcode: Opcode::Text,
            payload: b"ab".to_vec(),
        };
        assert_eq!(assembler.push(first).unwrap(), None);
        let ping = Frame::control(Opcode::Ping, Vec::new());
        assert_eq!(assembler.push(ping.clone()).unwrap(), Some(ping));
        let last = Frame {
            fin: true,
            opcode: Opcode::Continuation,
            payload: b"cd".to_vec(),
        };
        let complete = assembler.push(last).unwrap().expect("a complete message");
        assert_eq!(complete.payload, b"abcd".to_vec());
    }

    #[test]
    fn refuses_broken_fragmentation() {
        let mut assembler = Assembler::new();
        let stray = Frame {
            fin: true,
            opcode: Opcode::Continuation,
            payload: b"x".to_vec(),
        };
        assert_eq!(assembler.push(stray), Err(WsError::UnexpectedContinuation));

        let mut assembler = Assembler::new();
        let start = Frame {
            fin: false,
            opcode: Opcode::Text,
            payload: b"x".to_vec(),
        };
        let interleaved = Frame {
            fin: true,
            opcode: Opcode::Text,
            payload: b"y".to_vec(),
        };
        assert_eq!(assembler.push(start).unwrap(), None);
        assert_eq!(
            assembler.push(interleaved),
            Err(WsError::InterleavedDataFrame)
        );
    }

    #[test]
    fn refuses_too_many_fragments_and_an_oversized_message() {
        let mut assembler = Assembler::new();
        let start = Frame {
            fin: false,
            opcode: Opcode::Text,
            payload: vec![b'a'; 4],
        };
        assert_eq!(assembler.push(start).unwrap(), None);
        let mut error = None;
        for _ in 0..MAX_FRAGMENTS + 2 {
            let fragment = Frame {
                fin: false,
                opcode: Opcode::Continuation,
                payload: vec![b'b'; 4],
            };
            if let Err(err) = assembler.push(fragment) {
                error = Some(err);
                break;
            }
        }
        assert_eq!(error, Some(WsError::TooManyFragments));

        let mut assembler = Assembler::new();
        let huge = Frame {
            fin: false,
            opcode: Opcode::Text,
            payload: vec![b'a'; MAX_MESSAGE_BYTES + 1],
        };
        assert_eq!(assembler.push(huge), Err(WsError::MessageTooLarge));
    }

    #[test]
    fn close_payloads_round_trip_and_drop_control_bytes() {
        let payload = close_payload(1000, "bye\u{7}now");
        assert_eq!(parse_close(&payload), Some((1000, "byenow".to_string())));
        assert_eq!(parse_close(&[]), None);
    }

    #[test]
    fn text_frames_must_be_utf8() {
        let invalid = Frame {
            fin: true,
            opcode: Opcode::Text,
            payload: vec![0xFF, 0xFE],
        };
        assert_eq!(invalid.as_text(), Err(WsError::InvalidUtf8));
        let binary = Frame {
            fin: true,
            opcode: Opcode::Binary,
            payload: b"x".to_vec(),
        };
        assert_eq!(binary.as_text(), Err(WsError::NotText));
    }
}
