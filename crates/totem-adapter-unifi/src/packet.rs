//! Pure codec for the binary update packets UniFi Protect pushes over its `updates` socket.
//!
//! # The wire format
//!
//! A complete update packet is two length-prefixed frames back to back:
//!
//! ```text
//! header (8 bytes) | action frame | header (8 bytes) | payload frame
//! ```
//!
//! Each 8-byte header is, in order: packet type (`1` action frame, `2` payload frame), payload
//! format (`1` JSON, `2` UTF-8 string, `3` opaque buffer), a deflate flag (`0` or `1`, zlib),
//! one reserved byte that is always `0`, and a big-endian `u32` payload size. The action frame
//! names what changed (`action`, `id`, `modelKey`, `newUpdateId`); the payload frame carries
//! the changed fields.
//!
//! This description is taken from public reverse-engineering write-ups of the protocol — see
//! the crate documentation for the citations — and is **not** an official Ubiquiti
//! specification. Nothing here is copied from another project: the framing below is written
//! from that description and is deliberately defensive about everything it does not describe.
//!
//! # What is enforced
//!
//! - The declared size of each frame is capped ([`MAX_ACTION_FRAME_BYTES`],
//!   [`MAX_PAYLOAD_FRAME_BYTES`]) and the whole packet is capped ([`MAX_PACKET_BYTES`]), so a
//!   lying header can never make this decoder allocate or scan without bound.
//! - A packet that does not consume exactly its own bytes is refused
//!   ([`PacketError::TrailingBytes`]), because a partially delivered packet must not be
//!   interpreted as a complete one.
//! - Every string taken from an action frame is length-capped and character-allowlisted before
//!   it can reach a Totem path or a decision.
//! - An inflated frame is capped by [`MAX_INFLATED_FRAME_BYTES`].

use serde_json::{json, Value};
use thiserror::Error;

use crate::inflate::{inflate_zlib, InflateError};

/// Length of one frame header, in bytes.
pub const HEADER_LEN: usize = 8;

/// Packet type of an action frame.
pub const PACKET_TYPE_ACTION: u8 = 1;

/// Packet type of a payload frame.
pub const PACKET_TYPE_PAYLOAD: u8 = 2;

/// Payload format: a JSON document.
pub const FORMAT_JSON: u8 = 1;

/// Payload format: a UTF-8 string.
pub const FORMAT_UTF8: u8 = 2;

/// Payload format: an opaque buffer.
pub const FORMAT_BUFFER: u8 = 3;

/// Largest action frame this decoder accepts, in bytes.
pub const MAX_ACTION_FRAME_BYTES: usize = 64 * 1024;

/// Largest payload frame this decoder accepts, in bytes.
pub const MAX_PAYLOAD_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Largest inflated frame body this decoder produces, in bytes.
pub const MAX_INFLATED_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Largest complete packet this decoder accepts, in bytes.
pub const MAX_PACKET_BYTES: usize =
    (2 * HEADER_LEN) + MAX_ACTION_FRAME_BYTES + MAX_PAYLOAD_FRAME_BYTES;

/// Longest identifier accepted from an action frame.
pub const MAX_ID_LEN: usize = 64;

/// Longest `modelKey` accepted from an action frame.
pub const MAX_MODEL_KEY_LEN: usize = 32;

/// Longest `action` accepted from an action frame.
pub const MAX_ACTION_LEN: usize = 32;

/// Every way an untrusted packet can be refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PacketError {
    /// The packet is shorter than the framing requires.
    #[error("update packet is truncated")]
    Truncated,
    /// The packet is larger than [`MAX_PACKET_BYTES`].
    #[error("update packet exceeds the {limit} byte cap")]
    PacketTooLarge {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// A frame declared more bytes than its cap allows.
    #[error("frame declares {declared} bytes, above the {limit} byte cap")]
    FrameTooLarge {
        /// The declared size.
        declared: usize,
        /// The cap for this frame.
        limit: usize,
    },
    /// A header carried a packet type that is not part of the format.
    #[error("unexpected packet type {0}")]
    UnexpectedPacketType(u8),
    /// A header carried a payload format that is not part of the format.
    #[error("unexpected payload format {0}")]
    UnexpectedFormat(u8),
    /// The packet carried bytes beyond the end of its second frame.
    #[error("packet declares {expected} bytes but carries {actual}")]
    TrailingBytes {
        /// Bytes the framing accounts for.
        expected: usize,
        /// Bytes actually present.
        actual: usize,
    },
    /// A frame body was not valid JSON.
    #[error("frame body is not valid JSON")]
    InvalidJson,
    /// A frame body was not valid UTF-8.
    #[error("frame body is not valid UTF-8")]
    InvalidUtf8,
    /// A compressed frame body could not be inflated.
    #[error("frame body could not be inflated: {0}")]
    Inflate(#[from] InflateError),
    /// An action frame was not a JSON object with the fields the format requires.
    #[error("action frame is missing a required field or has the wrong shape")]
    InvalidActionFrame,
    /// A field taken from an action frame was too long or carried a disallowed character.
    #[error("action frame field is too long or carries a disallowed character")]
    InvalidField,
}

/// One 8-byte frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// `1` for an action frame, `2` for a payload frame.
    pub packet_type: u8,
    /// `1` JSON, `2` UTF-8 string, `3` opaque buffer.
    pub payload_format: u8,
    /// Whether the frame body is a zlib stream.
    pub deflated: bool,
    /// The reserved byte, which the format always sets to `0`.
    pub reserved: u8,
    /// Declared size of the frame body, in bytes.
    pub payload_size: u32,
}

impl FrameHeader {
    /// Builds a header for an uncompressed frame of `payload_size` bytes.
    pub fn new(packet_type: u8, payload_format: u8, payload_size: u32) -> Self {
        Self {
            packet_type,
            payload_format,
            deflated: false,
            reserved: 0,
            payload_size,
        }
    }

    /// Returns the declared payload size as a `usize`.
    pub fn size(&self) -> usize {
        self.payload_size as usize
    }
}

/// The action frame of an update packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionFrame {
    /// What is happening: `add`, `update` or `remove` in everything observed so far.
    pub action: String,
    /// Identifier of the thing that changed.
    pub id: String,
    /// Which kind of thing changed, for example `camera` or `event`.
    pub model_key: String,
    /// Optional per-update identifier the console attaches.
    pub new_update_id: Option<String>,
}

impl ActionFrame {
    /// Builds an action frame.
    pub fn new(
        action: impl Into<String>,
        id: impl Into<String>,
        model_key: impl Into<String>,
    ) -> Self {
        Self {
            action: action.into(),
            id: id.into(),
            model_key: model_key.into(),
            new_update_id: None,
        }
    }

    /// Attaches a `newUpdateId`.
    pub fn with_new_update_id(mut self, update_id: impl Into<String>) -> Self {
        self.new_update_id = Some(update_id.into());
        self
    }
}

/// The payload frame of an update packet.
#[derive(Debug, Clone, PartialEq)]
pub enum PayloadFrame {
    /// A JSON document.
    Json(Value),
    /// A UTF-8 string.
    Text(String),
    /// An opaque buffer this adapter does not interpret.
    Binary(Vec<u8>),
}

/// A complete update packet: what changed, and the fields that changed.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdatePacket {
    /// The action frame.
    pub action: ActionFrame,
    /// The payload frame.
    pub payload: PayloadFrame,
}

/// Returns `true` for a bounded identifier: 1 to [`MAX_ID_LEN`] bytes of `[A-Za-z0-9_.:-]`.
pub fn is_valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

/// Returns `true` for a bounded `modelKey`: 1 to [`MAX_MODEL_KEY_LEN`] bytes of `[a-zA-Z0-9]`.
pub fn is_valid_model_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MODEL_KEY_LEN
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Returns `true` for a bounded `action`: 1 to [`MAX_ACTION_LEN`] bytes of `[a-z]`.
pub fn is_valid_action(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ACTION_LEN
        && value.bytes().all(|byte| byte.is_ascii_lowercase())
}

/// Decodes one 8-byte frame header.
pub fn decode_frame_header(bytes: &[u8]) -> Result<FrameHeader, PacketError> {
    let raw = bytes.get(..HEADER_LEN).ok_or(PacketError::Truncated)?;
    let packet_type = *raw.first().ok_or(PacketError::Truncated)?;
    let payload_format = *raw.get(1).ok_or(PacketError::Truncated)?;
    let deflated = *raw.get(2).ok_or(PacketError::Truncated)? != 0;
    let reserved = *raw.get(3).ok_or(PacketError::Truncated)?;
    let size_bytes = raw.get(4..HEADER_LEN).ok_or(PacketError::Truncated)?;
    let size_array: [u8; 4] =
        <[u8; 4]>::try_from(size_bytes).map_err(|_| PacketError::Truncated)?;
    Ok(FrameHeader {
        packet_type,
        payload_format,
        deflated,
        reserved,
        payload_size: u32::from_be_bytes(size_array),
    })
}

/// Appends the 8-byte encoding of `header` to `out`.
pub fn encode_frame_header(header: &FrameHeader, out: &mut Vec<u8>) {
    out.push(header.packet_type);
    out.push(header.payload_format);
    out.push(if header.deflated { 1 } else { 0 });
    out.push(header.reserved);
    out.extend_from_slice(&header.payload_size.to_be_bytes());
}

/// Returns the frame body as bytes, inflating it when the header says it is compressed.
pub fn frame_body_bytes(header: &FrameHeader, body: &[u8]) -> Result<Vec<u8>, PacketError> {
    if header.deflated {
        Ok(inflate_zlib(body, MAX_INFLATED_FRAME_BYTES)?)
    } else {
        Ok(body.to_vec())
    }
}

fn decode_body(header: &FrameHeader, body: &[u8]) -> Result<PayloadFrame, PacketError> {
    let bytes = frame_body_bytes(header, body)?;
    match header.payload_format {
        FORMAT_JSON => serde_json::from_slice(&bytes)
            .map(PayloadFrame::Json)
            .map_err(|_| PacketError::InvalidJson),
        FORMAT_UTF8 => String::from_utf8(bytes)
            .map(PayloadFrame::Text)
            .map_err(|_| PacketError::InvalidUtf8),
        FORMAT_BUFFER => Ok(PayloadFrame::Binary(bytes)),
        other => Err(PacketError::UnexpectedFormat(other)),
    }
}

/// Reads an [`ActionFrame`] out of a decoded action-frame JSON document.
pub fn action_frame_from_json(value: &Value) -> Result<ActionFrame, PacketError> {
    let object = value.as_object().ok_or(PacketError::InvalidActionFrame)?;
    let action = object
        .get("action")
        .and_then(Value::as_str)
        .ok_or(PacketError::InvalidActionFrame)?;
    let id = object
        .get("id")
        .and_then(Value::as_str)
        .ok_or(PacketError::InvalidActionFrame)?;
    let model_key = object
        .get("modelKey")
        .and_then(Value::as_str)
        .ok_or(PacketError::InvalidActionFrame)?;
    if !is_valid_action(action) || !is_valid_id(id) || !is_valid_model_key(model_key) {
        return Err(PacketError::InvalidField);
    }
    let new_update_id = match object.get("newUpdateId") {
        Some(Value::String(text)) => {
            if !is_valid_id(text) {
                return Err(PacketError::InvalidField);
            }
            Some(text.clone())
        }
        Some(Value::Null) | None => None,
        Some(_) => return Err(PacketError::InvalidField),
    };
    Ok(ActionFrame {
        action: action.to_string(),
        id: id.to_string(),
        model_key: model_key.to_string(),
        new_update_id,
    })
}

/// Decodes a complete update packet.
pub fn decode_update_packet(bytes: &[u8]) -> Result<UpdatePacket, PacketError> {
    if bytes.len() > MAX_PACKET_BYTES {
        return Err(PacketError::PacketTooLarge {
            limit: MAX_PACKET_BYTES,
        });
    }

    let action_header = decode_frame_header(bytes)?;
    if action_header.packet_type != PACKET_TYPE_ACTION {
        return Err(PacketError::UnexpectedPacketType(action_header.packet_type));
    }
    if action_header.size() > MAX_ACTION_FRAME_BYTES {
        return Err(PacketError::FrameTooLarge {
            declared: action_header.size(),
            limit: MAX_ACTION_FRAME_BYTES,
        });
    }
    let action_start = HEADER_LEN;
    let action_end = action_header
        .size()
        .checked_add(action_start)
        .ok_or(PacketError::Truncated)?;
    let action_body = bytes
        .get(action_start..action_end)
        .ok_or(PacketError::Truncated)?;

    let payload_header_end = action_end
        .checked_add(HEADER_LEN)
        .ok_or(PacketError::Truncated)?;
    let payload_header = decode_frame_header(
        bytes
            .get(action_end..payload_header_end)
            .ok_or(PacketError::Truncated)?,
    )?;
    if payload_header.packet_type != PACKET_TYPE_PAYLOAD {
        return Err(PacketError::UnexpectedPacketType(
            payload_header.packet_type,
        ));
    }
    if payload_header.size() > MAX_PAYLOAD_FRAME_BYTES {
        return Err(PacketError::FrameTooLarge {
            declared: payload_header.size(),
            limit: MAX_PAYLOAD_FRAME_BYTES,
        });
    }
    let payload_end = payload_header_end
        .checked_add(payload_header.size())
        .ok_or(PacketError::Truncated)?;
    let payload_body = bytes
        .get(payload_header_end..payload_end)
        .ok_or(PacketError::Truncated)?;
    if payload_end != bytes.len() {
        return Err(PacketError::TrailingBytes {
            expected: payload_end,
            actual: bytes.len(),
        });
    }

    let action_bytes = frame_body_bytes(&action_header, action_body)?;
    let action_json: Value =
        serde_json::from_slice(&action_bytes).map_err(|_| PacketError::InvalidJson)?;
    let action = action_frame_from_json(&action_json)?;
    let payload = decode_body(&payload_header, payload_body)?;

    Ok(UpdatePacket { action, payload })
}

/// Encodes the opt-in client action frame a policy may ask for after the updates socket opens.
///
/// # Verification status
///
/// A console pushes updates without being asked, and no public write-up describes a
/// client-to-server action frame for this socket. This encoder therefore exists only for an
/// operator who has confirmed the shape against their own console, and the default policy
/// sends nothing at all. It is a normal two-frame packet whose action frame names the socket.
pub fn encode_subscribe_packet(items: &[String]) -> Result<Vec<u8>, PacketError> {
    let action = ActionFrame::new("subscribe", "updates", "updates");
    let payload = PayloadFrame::Json(json!({ "action": "subscribe", "items": items }));
    encode_update_packet(&action, &payload)
}

/// Encodes a complete, **uncompressed** update packet.
///
/// This adapter never sends a compressed frame, and no compressor exists in this crate, so the
/// encoder only ever emits `deflated = false` headers. It exists so a recorded packet can be
/// rebuilt byte-for-byte and so a test can synthesise exactly what a console would send.
pub fn encode_update_packet(
    action: &ActionFrame,
    payload: &PayloadFrame,
) -> Result<Vec<u8>, PacketError> {
    if !is_valid_action(&action.action)
        || !is_valid_id(&action.id)
        || !is_valid_model_key(&action.model_key)
    {
        return Err(PacketError::InvalidField);
    }
    if let Some(update_id) = &action.new_update_id {
        if !is_valid_id(update_id) {
            return Err(PacketError::InvalidField);
        }
    }

    let action_json = json!({
        "action": action.action,
        "id": action.id,
        "modelKey": action.model_key,
        "newUpdateId": action.new_update_id,
    });
    let action_body =
        serde_json::to_vec(&action_json).map_err(|_| PacketError::InvalidActionFrame)?;
    if action_body.len() > MAX_ACTION_FRAME_BYTES {
        return Err(PacketError::FrameTooLarge {
            declared: action_body.len(),
            limit: MAX_ACTION_FRAME_BYTES,
        });
    }

    let (payload_format, payload_body) = match payload {
        PayloadFrame::Json(value) => (
            FORMAT_JSON,
            serde_json::to_vec(value).map_err(|_| PacketError::InvalidJson)?,
        ),
        PayloadFrame::Text(text) => (FORMAT_UTF8, text.as_bytes().to_vec()),
        PayloadFrame::Binary(bytes) => (FORMAT_BUFFER, bytes.clone()),
    };
    if payload_body.len() > MAX_PAYLOAD_FRAME_BYTES {
        return Err(PacketError::FrameTooLarge {
            declared: payload_body.len(),
            limit: MAX_PAYLOAD_FRAME_BYTES,
        });
    }

    let mut out = Vec::with_capacity(
        (2 * HEADER_LEN)
            .saturating_add(action_body.len())
            .saturating_add(payload_body.len()),
    );
    encode_frame_header(
        &FrameHeader::new(
            PACKET_TYPE_ACTION,
            FORMAT_JSON,
            u32::try_from(action_body.len()).map_err(|_| PacketError::FrameTooLarge {
                declared: action_body.len(),
                limit: MAX_ACTION_FRAME_BYTES,
            })?,
        ),
        &mut out,
    );
    out.extend_from_slice(&action_body);
    encode_frame_header(
        &FrameHeader::new(
            PACKET_TYPE_PAYLOAD,
            payload_format,
            u32::try_from(payload_body.len()).map_err(|_| PacketError::FrameTooLarge {
                declared: payload_body.len(),
                limit: MAX_PAYLOAD_FRAME_BYTES,
            })?,
        ),
        &mut out,
    );
    out.extend_from_slice(&payload_body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> UpdatePacket {
        UpdatePacket {
            action: ActionFrame::new("update", "camera-1", "camera").with_new_update_id("update-1"),
            payload: PayloadFrame::Json(json!({ "isMotionDetected": true })),
        }
    }

    #[test]
    fn a_packet_round_trips_through_the_encoder() {
        let packet = sample();
        let bytes = encode_update_packet(&packet.action, &packet.payload).expect("encodes");
        let decoded = decode_update_packet(&bytes).expect("decodes");
        assert_eq!(decoded, packet);
    }

    #[test]
    fn a_header_is_eight_bytes_with_a_big_endian_size() {
        let mut out = Vec::new();
        encode_frame_header(
            &FrameHeader::new(PACKET_TYPE_PAYLOAD, FORMAT_JSON, 258),
            &mut out,
        );
        assert_eq!(out.len(), HEADER_LEN);
        assert_eq!(out[0], PACKET_TYPE_PAYLOAD);
        assert_eq!(out[1], FORMAT_JSON);
        assert_eq!(out[2], 0);
        assert_eq!(out[3], 0);
        assert_eq!(&out[4..], &[0, 0, 1, 2]);
        let header = decode_frame_header(&out).expect("decodes");
        assert_eq!(header.payload_size, 258);
    }

    #[test]
    fn a_wrong_packet_type_is_refused() {
        let packet = sample();
        let mut bytes = encode_update_packet(&packet.action, &packet.payload).expect("encodes");
        bytes[0] = PACKET_TYPE_PAYLOAD;
        assert_eq!(
            decode_update_packet(&bytes),
            Err(PacketError::UnexpectedPacketType(PACKET_TYPE_PAYLOAD))
        );
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let packet = sample();
        let mut bytes = encode_update_packet(&packet.action, &packet.payload).expect("encodes");
        bytes.push(0);
        assert!(matches!(
            decode_update_packet(&bytes),
            Err(PacketError::TrailingBytes { .. })
        ));
    }

    #[test]
    fn a_lying_size_is_refused_rather_than_allocated() {
        let packet = sample();
        let mut bytes = encode_update_packet(&packet.action, &packet.payload).expect("encodes");
        bytes[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_update_packet(&bytes),
            Err(PacketError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn an_action_frame_needs_its_three_required_fields() {
        assert_eq!(
            action_frame_from_json(&json!({ "action": "update" })),
            Err(PacketError::InvalidActionFrame)
        );
        assert_eq!(
            action_frame_from_json(&json!({ "action": "UPDATE", "id": "a", "modelKey": "camera" })),
            Err(PacketError::InvalidField)
        );
        assert_eq!(
            action_frame_from_json(&json!({
                "action": "update",
                "id": "a/../b",
                "modelKey": "camera"
            })),
            Err(PacketError::InvalidField)
        );
    }

    #[test]
    fn fuzzed_packets_decode_or_error() {
        let packet = sample();
        let good = encode_update_packet(&packet.action, &packet.payload).expect("encodes");
        for cut in 0..good.len() {
            let _ = decode_update_packet(&good[..cut]);
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for length in 0..96usize {
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push((state & 0xff) as u8);
            }
            let _ = decode_update_packet(&bytes);
        }
    }
}
