//! Pure Tuya LAN frame codec: the legacy `0x000055AA` frame and the modern `0x00006699` frame.
//!
//! Both frames are a fixed header, a body and a footer. They differ in three ways, and everything
//! else in this crate is written against this module's types:
//!
//! | | legacy `55AA` (protocol 3.1 – 3.4) | modern `6699` (protocol 3.5) |
//! | --- | --- | --- |
//! | header | prefix(4) seq(4) cmd(4) length(4) = 16 bytes | prefix(4) reserved(2) seq(4) cmd(4) length(4) = 18 bytes |
//! | `length` counts | from the first body byte (the return code when present) through the footer | from the first IV byte through the tag, footer **excluded** |
//! | integrity | CRC-32 (3.1 – 3.3) or HMAC-SHA256 (3.4) before the footer | AES-GCM tag inside the body, header fields authenticated as associated data |
//! | return code | a clear 4-byte field in device-to-client frames | inside the ciphertext |
//!
//! This module owns framing and integrity only. Confidentiality — which key encrypts which
//! payload, and where the version header sits — lives in [`crate::session`], because that is
//! where the protocol revision is known.
//!
//! # Sources
//!
//! - TinyTuya's public protocol reference, which documents both layouts, the length semantics,
//!   the command identifiers and the version/source header:
//!   <https://github.com/jasonacox/tinytuya/blob/master/PROTOCOL.md>
//! - An independent public description of the same framing, including the CRC-32 coverage and the
//!   HMAC-SHA256 variant:
//!   <https://github.com/luukvisser/tuya-lan>
//!
//! No code was copied from either project; this module is an independent implementation of the
//! documented layouts.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::crc32;

/// Prefix of every legacy frame.
pub const PREFIX_55AA: u32 = 0x0000_55AA;

/// Footer of every legacy frame.
pub const SUFFIX_AA55: u32 = 0x0000_AA55;

/// Prefix of every protocol 3.5 frame.
pub const PREFIX_6699: u32 = 0x0000_6699;

/// Footer of every protocol 3.5 frame.
pub const SUFFIX_9966: u32 = 0x0000_9966;

/// Legacy header length in bytes: prefix, sequence, command, length.
pub const LEGACY_HEADER_LEN: usize = 16;

/// Modern header length in bytes: prefix, reserved, sequence, command, length.
pub const MODERN_HEADER_LEN: usize = 18;

/// Footer length in bytes.
pub const FOOTER_LEN: usize = 4;

/// Length of a CRC-32 integrity field in bytes.
pub const CRC_FIELD_LEN: usize = 4;

/// Length of an HMAC-SHA256 integrity field in bytes.
pub const HMAC_FIELD_LEN: usize = 32;

/// Length of the return-code field a device-to-client legacy frame carries.
pub const RETCODE_LEN: usize = 4;

/// Largest frame this adapter will encode or decode, in bytes.
///
/// A device that claims more is refused rather than allocated: the length field is the only
/// attacker-controlled size in the protocol.
pub const MAX_FRAME_BYTES: usize = 65_536;

/// Smallest `length` a legacy frame can declare: a CRC-32 plus the footer.
pub const MIN_LEGACY_LENGTH: usize = CRC_FIELD_LEN + FOOTER_LEN;

/// Smallest `length` a modern frame can declare: a 12-byte IV plus a 16-byte tag.
pub const MIN_MODERN_LENGTH: usize = 12 + 16;

/// The command identifiers this adapter knows.
///
/// The five the task specification names — `CONTROL`, `STATUS`, `HEART_BEAT`, `DP_QUERY` and the
/// session-key negotiation triple — are the ones the codec emits; the rest are documented so a
/// decoder can name what it saw.
pub mod command {
    /// Session-key negotiation, client to device: the client nonce.
    pub const SESS_KEY_NEG_START: u32 = 0x03;
    /// Session-key negotiation, device to client: device nonce plus an HMAC of the client nonce.
    pub const SESS_KEY_NEG_RESP: u32 = 0x04;
    /// Session-key negotiation, client to device: an HMAC of the device nonce.
    pub const SESS_KEY_NEG_FINISH: u32 = 0x05;
    /// Set data-point values.
    pub const CONTROL: u32 = 0x07;
    /// A status report, usually pushed by the device.
    pub const STATUS: u32 = 0x08;
    /// Keep-alive.
    pub const HEART_BEAT: u32 = 0x09;
    /// Query data points.
    pub const DP_QUERY: u32 = 0x0A;
    /// Set data-point values with an explicit data-point list.
    pub const CONTROL_NEW: u32 = 0x0D;
    /// Query data points, newer form.
    pub const DP_QUERY_NEW: u32 = 0x10;
    /// Ask the device to refresh its data points asynchronously.
    pub const UPDATEDPS: u32 = 0x12;
    /// Encrypted UDP discovery broadcast.
    pub const UDP_NEW: u32 = 0x13;
    /// Discovery solicitation request.
    pub const REQ_DEVINFO: u32 = 0x25;
    /// Extended gateway operations.
    pub const LAN_EXT_STREAM: u32 = 0x40;
}

/// Which of the two frame layouts a buffer carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// The `0x000055AA` frame used by protocol 3.1 to 3.4.
    Legacy,
    /// The `0x00006699` frame used by protocol 3.5.
    Modern,
}

/// How a legacy frame's integrity field must be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity<'a> {
    /// A CRC-32 over the prefix through the last body byte (protocol 3.1 to 3.3).
    Crc32,
    /// An HMAC-SHA256 over the same bytes, keyed with the session key (protocol 3.4).
    HmacSha256(&'a [u8]),
}

/// Whether a legacy frame carries the clear 4-byte return code.
///
/// The field exists only in device-to-client frames. Some firmware omits it on pushed `STATUS`
/// frames, so a decoder is given the choice explicitly rather than guessing from the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retcode {
    /// The first four body bytes are a big-endian return code.
    Present,
    /// The body starts at the payload.
    Absent,
}

/// Everything that can go wrong framing or verifying a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The buffer does not yet hold a whole frame.
    Incomplete,
    /// The buffer did not start with a known prefix.
    BadPrefix {
        /// The first four bytes, big-endian.
        found: u32,
    },
    /// The declared length was impossible for the frame kind or above [`MAX_FRAME_BYTES`].
    LengthOutOfRange {
        /// The declared `length` field.
        declared: usize,
    },
    /// The frame did not end with the footer its prefix implies.
    BadFooter {
        /// The last four bytes, big-endian.
        found: u32,
    },
    /// The CRC-32 did not match.
    BadCrc {
        /// The value the frame carried.
        expected: u32,
        /// The value this adapter computed.
        actual: u32,
    },
    /// The HMAC-SHA256 did not match.
    BadHmac,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("frame is incomplete"),
            Self::BadPrefix { found } => write!(f, "unknown frame prefix {found:#010x}"),
            Self::LengthOutOfRange { declared } => {
                write!(f, "declared frame length {declared} is out of range")
            }
            Self::BadFooter { found } => write!(f, "unknown frame footer {found:#010x}"),
            Self::BadCrc { expected, actual } => {
                write!(
                    f,
                    "CRC-32 mismatch: frame {expected:#010x}, computed {actual:#010x}"
                )
            }
            Self::BadHmac => f.write_str("HMAC-SHA256 mismatch"),
        }
    }
}

impl std::error::Error for FrameError {}

/// The framing facts a reader needs before it can verify or decrypt anything.
///
/// [`peek_envelope`] computes this from a prefix and a length field alone, so a shell can size a
/// read without holding a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    /// Which frame layout the prefix announced.
    pub kind: FrameKind,
    /// Total frame length in bytes, footer included.
    pub total_len: usize,
    /// The frame sequence number.
    pub sequence: u32,
    /// The frame command.
    pub command: u32,
    /// The declared `length` field, kept so a caller can report it.
    pub declared_len: u32,
}

/// One decoded frame.
///
/// For a legacy frame `body` is the payload that follows the return code; for a modern frame it is
/// the whole `IV || ciphertext || tag` blob, and `aad` is the authenticated header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Which frame layout this is.
    pub kind: FrameKind,
    /// The frame sequence number.
    pub sequence: u32,
    /// The frame command.
    pub command: u32,
    /// The clear return code, when the frame layout carries one outside the ciphertext.
    pub retcode: Option<u32>,
    /// The frame body.
    pub body: Vec<u8>,
    /// The associated data a modern frame authenticates: reserved, sequence, command and length.
    pub aad: Vec<u8>,
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// HMAC-SHA256 of `data` under `key`.
///
/// Tuya uses this for protocol 3.4 frame integrity and for the two session-negotiation proofs.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HMAC_FIELD_LEN] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts a key of any non-zero length");
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; HMAC_FIELD_LEN];
    out.copy_from_slice(&bytes);
    out
}

/// Reads a frame's prefix, header fields and total length without verifying integrity.
///
/// Returns `Ok(None)` while the buffer is still too short to hold the header, so a caller can
/// accumulate bytes and try again.
///
/// # Errors
///
/// [`FrameError::BadPrefix`] for an unknown prefix and [`FrameError::LengthOutOfRange`] for a
/// length that cannot be a frame of that kind.
pub fn peek_envelope(buffer: &[u8]) -> Result<Option<Envelope>, FrameError> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    let prefix = read_u32(buffer, 0);
    match prefix {
        PREFIX_55AA => {
            if buffer.len() < LEGACY_HEADER_LEN {
                return Ok(None);
            }
            let declared = read_u32(buffer, 12) as usize;
            if !(MIN_LEGACY_LENGTH..=MAX_FRAME_BYTES).contains(&declared) {
                return Err(FrameError::LengthOutOfRange { declared });
            }
            let total_len = LEGACY_HEADER_LEN + declared;
            if total_len > MAX_FRAME_BYTES {
                return Err(FrameError::LengthOutOfRange { declared });
            }
            Ok(Some(Envelope {
                kind: FrameKind::Legacy,
                total_len,
                sequence: read_u32(buffer, 4),
                command: read_u32(buffer, 8),
                declared_len: declared as u32,
            }))
        }
        PREFIX_6699 => {
            if buffer.len() < MODERN_HEADER_LEN {
                return Ok(None);
            }
            let declared = read_u32(buffer, 14) as usize;
            if !(MIN_MODERN_LENGTH..=MAX_FRAME_BYTES).contains(&declared) {
                return Err(FrameError::LengthOutOfRange { declared });
            }
            let total_len = MODERN_HEADER_LEN + declared + FOOTER_LEN;
            if total_len > MAX_FRAME_BYTES {
                return Err(FrameError::LengthOutOfRange { declared });
            }
            Ok(Some(Envelope {
                kind: FrameKind::Modern,
                total_len,
                sequence: read_u32(buffer, 6),
                command: read_u32(buffer, 10),
                declared_len: declared as u32,
            }))
        }
        found => Err(FrameError::BadPrefix { found }),
    }
}

/// Decodes and verifies one frame that [`peek_envelope`] already sized.
///
/// # Errors
///
/// [`FrameError::Incomplete`] when the buffer is shorter than the envelope, [`FrameError::BadFooter`],
/// [`FrameError::BadCrc`] and [`FrameError::BadHmac`] for a frame that does not authenticate, and
/// [`FrameError::LengthOutOfRange`] when the envelope does not match the buffer it was read from.
pub fn decode(
    buffer: &[u8],
    envelope: &Envelope,
    integrity: Integrity<'_>,
    retcode: Retcode,
) -> Result<Frame, FrameError> {
    if buffer.len() < envelope.total_len {
        return Err(FrameError::Incomplete);
    }
    let frame = &buffer[..envelope.total_len];

    match envelope.kind {
        FrameKind::Legacy => {
            let trailer = match integrity {
                Integrity::Crc32 => CRC_FIELD_LEN + FOOTER_LEN,
                Integrity::HmacSha256(_) => HMAC_FIELD_LEN + FOOTER_LEN,
            };
            if envelope.declared_len as usize <= trailer {
                return Err(FrameError::LengthOutOfRange {
                    declared: envelope.declared_len as usize,
                });
            }
            let covered = &frame[..envelope.total_len - trailer];
            let footer = read_u32(frame, envelope.total_len - FOOTER_LEN);
            if footer != SUFFIX_AA55 {
                return Err(FrameError::BadFooter { found: footer });
            }
            match integrity {
                Integrity::Crc32 => {
                    let expected = read_u32(frame, envelope.total_len - trailer);
                    let actual = crc32::crc32(covered);
                    if expected != actual {
                        return Err(FrameError::BadCrc { expected, actual });
                    }
                }
                Integrity::HmacSha256(key) => {
                    let start = envelope.total_len - trailer;
                    let expected = &frame[start..start + HMAC_FIELD_LEN];
                    if hmac_sha256(key, covered).ct_eq(expected).unwrap_u8() != 1 {
                        return Err(FrameError::BadHmac);
                    }
                }
            }

            let body_start = LEGACY_HEADER_LEN;
            let body_end = envelope.total_len - trailer;
            let (retcode_value, body) = match retcode {
                Retcode::Present if body_end - body_start >= RETCODE_LEN => (
                    Some(read_u32(frame, body_start)),
                    frame[body_start + RETCODE_LEN..body_end].to_vec(),
                ),
                _ => (None, frame[body_start..body_end].to_vec()),
            };

            Ok(Frame {
                kind: FrameKind::Legacy,
                sequence: envelope.sequence,
                command: envelope.command,
                retcode: retcode_value,
                body,
                aad: Vec::new(),
            })
        }
        FrameKind::Modern => {
            let footer = read_u32(frame, envelope.total_len - FOOTER_LEN);
            if footer != SUFFIX_9966 {
                return Err(FrameError::BadFooter { found: footer });
            }
            let body_start = MODERN_HEADER_LEN;
            let body_end = envelope.total_len - FOOTER_LEN;
            Ok(Frame {
                kind: FrameKind::Modern,
                sequence: envelope.sequence,
                command: envelope.command,
                retcode: None,
                body: frame[body_start..body_end].to_vec(),
                aad: frame[4..MODERN_HEADER_LEN].to_vec(),
            })
        }
    }
}

/// Encodes a legacy `0x000055AA` frame.
///
/// `payload` is the body as it goes on the wire, which for an encrypted command is already
/// ciphertext. A `retcode` is written only for a device-to-client frame.
#[must_use]
pub fn encode_legacy(
    sequence: u32,
    command: u32,
    payload: &[u8],
    retcode: Option<u32>,
    integrity: Integrity<'_>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len() + RETCODE_LEN);
    if let Some(code) = retcode {
        body.extend_from_slice(&code.to_be_bytes());
    }
    body.extend_from_slice(payload);

    let trailer = match integrity {
        Integrity::Crc32 => CRC_FIELD_LEN + FOOTER_LEN,
        Integrity::HmacSha256(_) => HMAC_FIELD_LEN + FOOTER_LEN,
    };
    let declared = body.len() + trailer;

    let mut out = Vec::with_capacity(LEGACY_HEADER_LEN + declared);
    out.extend_from_slice(&PREFIX_55AA.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&command.to_be_bytes());
    out.extend_from_slice(&(declared as u32).to_be_bytes());
    out.extend_from_slice(&body);

    match integrity {
        Integrity::Crc32 => out.extend_from_slice(&crc32::crc32_be_bytes(&out)),
        Integrity::HmacSha256(key) => out.extend_from_slice(&hmac_sha256(key, &out)),
    }
    out.extend_from_slice(&SUFFIX_AA55.to_be_bytes());
    out
}

/// Encodes a modern `0x00006699` frame around an already sealed `IV || ciphertext || tag` body.
///
/// The header is written before the body so a caller can hand the same bytes to
/// [`crate::session`] as associated data; see [`modern_aad`].
#[must_use]
pub fn encode_modern(sequence: u32, command: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MODERN_HEADER_LEN + body.len() + FOOTER_LEN);
    out.extend_from_slice(&PREFIX_6699.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&command.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&SUFFIX_9966.to_be_bytes());
    out
}

/// The associated data a modern frame authenticates: reserved, sequence, command and length.
///
/// The declared length is the body length, so a caller can build the header before it seals.
#[must_use]
pub fn modern_aad(sequence: u32, command: u32, body_len: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MODERN_HEADER_LEN - 4);
    aad.extend_from_slice(&0u16.to_be_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad.extend_from_slice(&command.to_be_bytes());
    aad.extend_from_slice(&(body_len as u32).to_be_bytes());
    aad
}

/// Returns `true` for a command that never carries the 15-byte version header.
///
/// The public protocol reference lists `DP_QUERY`, `DP_QUERY_NEW`, `UPDATEDPS`, `HEART_BEAT`,
/// `LAN_EXT_STREAM` and the three session-negotiation commands.
#[must_use]
pub fn skips_version_header(command: u32) -> bool {
    matches!(
        command,
        command::DP_QUERY
            | command::DP_QUERY_NEW
            | command::UPDATEDPS
            | command::HEART_BEAT
            | command::LAN_EXT_STREAM
            | command::SESS_KEY_NEG_START
            | command::SESS_KEY_NEG_RESP
            | command::SESS_KEY_NEG_FINISH
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_round_trip(integrity_key: Option<&[u8]>) {
        let payload = b"{\"dps\":{\"1\":true}}".to_vec();
        let integrity = match integrity_key {
            Some(key) => Integrity::HmacSha256(key),
            None => Integrity::Crc32,
        };
        let encoded = encode_legacy(7, command::CONTROL, &payload, None, integrity);
        let envelope = peek_envelope(&encoded).unwrap().expect("a whole frame");
        assert_eq!(envelope.kind, FrameKind::Legacy);
        assert_eq!(envelope.sequence, 7);
        assert_eq!(envelope.command, command::CONTROL);

        let frame = decode(&encoded, &envelope, integrity, Retcode::Absent).unwrap();
        assert_eq!(frame.body, payload);
        assert_eq!(frame.retcode, None);
        assert!(frame.aad.is_empty());
    }

    #[test]
    fn a_crc_frame_round_trips() {
        legacy_round_trip(None);
    }

    #[test]
    fn an_hmac_frame_round_trips() {
        legacy_round_trip(Some(&[9u8; 16]));
    }

    #[test]
    fn a_device_frame_carries_a_clear_return_code() {
        let encoded = encode_legacy(1, command::STATUS, b"body", Some(0), Integrity::Crc32);
        let envelope = peek_envelope(&encoded).unwrap().unwrap();
        let frame = decode(&encoded, &envelope, Integrity::Crc32, Retcode::Present).unwrap();
        assert_eq!(frame.retcode, Some(0));
        assert_eq!(frame.body, b"body");

        // The same bytes read as a frame without a return code simply see a longer body.
        let frame = decode(&encoded, &envelope, Integrity::Crc32, Retcode::Absent).unwrap();
        assert_eq!(frame.retcode, None);
        assert_eq!(frame.body.len(), 8);
    }

    #[test]
    fn a_modern_frame_round_trips_and_exposes_its_aad() {
        let body = vec![1u8; 40];
        let encoded = encode_modern(42, command::DP_QUERY_NEW, &body);
        let envelope = peek_envelope(&encoded).unwrap().unwrap();
        assert_eq!(envelope.kind, FrameKind::Modern);
        assert_eq!(
            envelope.total_len,
            MODERN_HEADER_LEN + body.len() + FOOTER_LEN
        );
        assert_eq!(envelope.sequence, 42);

        let frame = decode(&encoded, &envelope, Integrity::Crc32, Retcode::Absent).unwrap();
        assert_eq!(frame.body, body);
        assert_eq!(frame.aad, modern_aad(42, command::DP_QUERY_NEW, body.len()));
        assert_eq!(frame.aad.len(), 14);
    }

    #[test]
    fn the_length_field_follows_each_layout() {
        let legacy = encode_legacy(0, command::HEART_BEAT, b"", None, Integrity::Crc32);
        // length counts the CRC and the footer.
        assert_eq!(read_u32(&legacy, 12) as usize, CRC_FIELD_LEN + FOOTER_LEN);

        let modern = encode_modern(0, command::HEART_BEAT, &[0u8; 28]);
        // length counts the IV through the tag and excludes the footer.
        assert_eq!(read_u32(&modern, 14) as usize, 28);
        assert_eq!(modern.len(), MODERN_HEADER_LEN + 28 + FOOTER_LEN);
    }

    #[test]
    fn peeking_reports_incomplete_buffers_without_guessing() {
        assert_eq!(peek_envelope(&[]), Ok(None));
        assert_eq!(peek_envelope(&[0, 0, 0x55, 0xAA]), Ok(None));
        let encoded = encode_legacy(1, command::CONTROL, b"x", None, Integrity::Crc32);
        assert_eq!(peek_envelope(&encoded[..LEGACY_HEADER_LEN - 1]), Ok(None));
        assert!(peek_envelope(&encoded).unwrap().is_some());
    }

    #[test]
    fn a_corrupted_frame_fails_its_integrity_check() {
        let mut encoded = encode_legacy(1, command::CONTROL, b"payload", None, Integrity::Crc32);
        let envelope = peek_envelope(&encoded).unwrap().unwrap();
        encoded[LEGACY_HEADER_LEN] ^= 0x01;
        assert!(matches!(
            decode(&encoded, &envelope, Integrity::Crc32, Retcode::Absent),
            Err(FrameError::BadCrc { .. })
        ));

        let key = [3u8; 16];
        let mut encoded = encode_legacy(
            1,
            command::CONTROL,
            b"payload",
            None,
            Integrity::HmacSha256(&key),
        );
        let envelope = peek_envelope(&encoded).unwrap().unwrap();
        encoded[LEGACY_HEADER_LEN + 1] ^= 0x01;
        assert_eq!(
            decode(
                &encoded,
                &envelope,
                Integrity::HmacSha256(&key),
                Retcode::Absent
            ),
            Err(FrameError::BadHmac)
        );
    }

    #[test]
    fn a_foreign_prefix_or_footer_is_refused() {
        assert_eq!(
            peek_envelope(&[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]),
            Err(FrameError::BadPrefix { found: 0xdead_beef })
        );

        // A footer that is wrong while the covered bytes are intact is caught by the footer check.
        let mut forged = encode_legacy(1, command::CONTROL, b"x", None, Integrity::Crc32);
        let envelope = peek_envelope(&forged).unwrap().unwrap();
        let last = forged.len() - 1;
        forged[last] ^= 0xff;
        assert_eq!(
            decode(&forged, &envelope, Integrity::Crc32, Retcode::Absent),
            Err(FrameError::BadFooter {
                found: crate::frame::SUFFIX_AA55 ^ 0xff
            })
        );
    }

    #[test]
    fn an_impossible_length_is_refused_before_anything_is_allocated() {
        let mut encoded = encode_legacy(1, command::CONTROL, b"x", None, Integrity::Crc32);
        encoded[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        assert_eq!(
            peek_envelope(&encoded),
            Err(FrameError::LengthOutOfRange {
                declared: 0xFFFF_FFFF
            })
        );

        let mut encoded = encode_legacy(1, command::CONTROL, b"x", None, Integrity::Crc32);
        encoded[12..16].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            peek_envelope(&encoded),
            Err(FrameError::LengthOutOfRange { declared: 1 })
        );
    }

    #[test]
    fn a_short_buffer_is_incomplete_rather_than_wrong() {
        let encoded = encode_legacy(1, command::CONTROL, b"payload", None, Integrity::Crc32);
        let envelope = peek_envelope(&encoded).unwrap().unwrap();
        assert_eq!(
            decode(
                &encoded[..encoded.len() - 1],
                &envelope,
                Integrity::Crc32,
                Retcode::Absent
            ),
            Err(FrameError::Incomplete)
        );
    }

    #[test]
    fn the_version_header_skip_list_matches_the_published_one() {
        for command in [
            command::DP_QUERY,
            command::DP_QUERY_NEW,
            command::UPDATEDPS,
            command::HEART_BEAT,
            command::LAN_EXT_STREAM,
            command::SESS_KEY_NEG_START,
            command::SESS_KEY_NEG_RESP,
            command::SESS_KEY_NEG_FINISH,
        ] {
            assert!(
                skips_version_header(command),
                "{command:#04x} skips the header"
            );
        }
        for command in [command::CONTROL, command::CONTROL_NEW, command::STATUS] {
            assert!(
                !skips_version_header(command),
                "{command:#04x} carries the header"
            );
        }
    }

    #[test]
    fn hmac_matches_rfc_4231_test_case_1() {
        let mac = hmac_sha256(&[0x0bu8; 20], b"Hi There");
        let hex: String = mac.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
