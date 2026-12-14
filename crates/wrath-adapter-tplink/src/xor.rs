//! Pure XOR autokey cipher and framing for the legacy TP-Link "Smart Home" protocol.
//!
//! Every Kasa device on port 9999 speaks JSON wrapped in a byte-wise XOR autokey cipher whose
//! initial key is the fixed constant `0xAB` (171). The running key is the *previous ciphertext*
//! byte, so encryption and decryption are the same construction read in opposite directions:
//!
//! ```text
//!   encrypt:  c[i] = p[i] ^ k ;  k = c[i]
//!   decrypt:  p[i] = c[i] ^ k ;  k = c[i]      (k starts at 0xAB)
//! ```
//!
//! TCP frames prepend a four-byte big-endian length header that must match the plaintext length
//! exactly; UDP datagrams carry no header at all, because the datagram boundary already is the
//! frame boundary. Getting that wrong is the classic Kasa interop bug, so the two encoders are
//! separate functions here and the tests pin both.
//!
//! This module holds no I/O: it turns bytes into bytes.
//!
//! # Sources
//!
//! - Reverse engineering write-up of the HS110, which decompiled the Kasa app's cipher and
//!   documents the `0xAB` initial key and the 4-byte TCP header:
//!   <https://www.softscheck.com/en/blog/tp-link-reverse-engineering/>
//! - Independent description of the same cipher, including the "previous encrypted byte"
//!   autokey rule and the UDP-has-no-header rule:
//!   <https://github.com/pascal-fb-martin/housekasa>
//! - Academic security analysis of Kasa devices confirming the hard-coded initialization vector
//!   and that the length header is mandatory on TCP and rejected on UDP:
//!   <https://dr.lib.iastate.edu/server/api/core/bitstreams/30f5f6ac-993c-4356-8fce-19273e5d0731/content>

use std::fmt;

/// Initial key of the autokey cipher (171).
pub const INITIAL_KEY: u8 = 0xAB;

/// Length of the big-endian TCP frame header.
pub const FRAME_HEADER_LEN: usize = 4;

/// Largest plaintext this adapter will frame or accept, in bytes.
///
/// A Kasa status document is a few kilobytes; the cap keeps a hostile or broken device from
/// making the host allocate an arbitrary buffer after reading a forged length header.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Everything that can go wrong framing or unframing a Kasa message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XorError {
    /// The plaintext is larger than [`MAX_FRAME_BYTES`].
    PlaintextTooLarge {
        /// The rejected plaintext length in bytes.
        len: usize,
    },
    /// Fewer than [`FRAME_HEADER_LEN`] bytes were available.
    TruncatedHeader {
        /// How many bytes were available.
        len: usize,
    },
    /// The declared length exceeds [`MAX_FRAME_BYTES`].
    DeclaredLengthTooLarge {
        /// The declared plaintext length in bytes.
        declared: usize,
    },
    /// The declared length does not match the bytes that followed.
    LengthMismatch {
        /// The declared plaintext length in bytes.
        declared: usize,
        /// The number of bytes actually present after the header.
        actual: usize,
    },
}

impl fmt::Display for XorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlaintextTooLarge { len } => {
                write!(f, "plaintext of {len} bytes exceeds {MAX_FRAME_BYTES}")
            }
            Self::TruncatedHeader { len } => {
                write!(
                    f,
                    "frame of {len} bytes is shorter than the {FRAME_HEADER_LEN}-byte header"
                )
            }
            Self::DeclaredLengthTooLarge { declared } => {
                write!(
                    f,
                    "declared frame length {declared} exceeds {MAX_FRAME_BYTES}"
                )
            }
            Self::LengthMismatch { declared, actual } => {
                write!(f, "frame declares {declared} bytes but carries {actual}")
            }
        }
    }
}

impl std::error::Error for XorError {}

/// Applies the autokey cipher to `input`.
///
/// The function is its own inverse family: [`xor_decode`] of [`xor_encode`] returns the input,
/// and both walk the same running key.
#[must_use]
pub fn xor_encode(plaintext: &[u8]) -> Vec<u8> {
    let mut key = INITIAL_KEY;
    let mut out = Vec::with_capacity(plaintext.len());
    for byte in plaintext {
        key ^= *byte;
        out.push(key);
    }
    out
}

/// Reverses [`xor_encode`].
#[must_use]
pub fn xor_decode(ciphertext: &[u8]) -> Vec<u8> {
    let mut key = INITIAL_KEY;
    let mut out = Vec::with_capacity(ciphertext.len());
    for byte in ciphertext {
        out.push(key ^ *byte);
        key = *byte;
    }
    out
}

/// Frames `plaintext` for TCP: a four-byte big-endian length header plus the cipher body.
///
/// # Errors
///
/// [`XorError::PlaintextTooLarge`] when the plaintext exceeds [`MAX_FRAME_BYTES`].
pub fn encode_tcp_frame(plaintext: &[u8]) -> Result<Vec<u8>, XorError> {
    if plaintext.len() > MAX_FRAME_BYTES {
        return Err(XorError::PlaintextTooLarge {
            len: plaintext.len(),
        });
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + plaintext.len());
    out.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out.extend_from_slice(&xor_encode(plaintext));
    Ok(out)
}

/// Reads one complete TCP frame: it validates the header against the body it was given.
///
/// The caller is expected to have read exactly `FRAME_HEADER_LEN + declared` bytes; a shorter
/// buffer is reported as [`XorError::LengthMismatch`] rather than silently truncated.
///
/// # Errors
///
/// [`XorError::TruncatedHeader`], [`XorError::DeclaredLengthTooLarge`] or
/// [`XorError::LengthMismatch`].
pub fn decode_tcp_frame(frame: &[u8]) -> Result<Vec<u8>, XorError> {
    let Some(header) = frame.get(..FRAME_HEADER_LEN) else {
        return Err(XorError::TruncatedHeader { len: frame.len() });
    };
    let declared = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if declared > MAX_FRAME_BYTES {
        return Err(XorError::DeclaredLengthTooLarge { declared });
    }
    let body = &frame[FRAME_HEADER_LEN..];
    if body.len() != declared {
        return Err(XorError::LengthMismatch {
            declared,
            actual: body.len(),
        });
    }
    Ok(xor_decode(body))
}

/// Reads the declared plaintext length of a TCP frame header.
///
/// # Errors
///
/// [`XorError::TruncatedHeader`] or [`XorError::DeclaredLengthTooLarge`].
pub fn declared_frame_len(header: &[u8]) -> Result<usize, XorError> {
    let Some(header) = header.get(..FRAME_HEADER_LEN) else {
        return Err(XorError::TruncatedHeader { len: header.len() });
    };
    let declared = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if declared > MAX_FRAME_BYTES {
        return Err(XorError::DeclaredLengthTooLarge { declared });
    }
    Ok(declared)
}

/// Encodes a UDP datagram body: the cipher only, with no length header.
#[must_use]
pub fn encode_udp_datagram(plaintext: &[u8]) -> Vec<u8> {
    xor_encode(plaintext)
}

/// Decodes a UDP datagram body.
///
/// # Errors
///
/// [`XorError::PlaintextTooLarge`] when the datagram is larger than [`MAX_FRAME_BYTES`], so the
/// same bound applies to both transports.
pub fn decode_udp_datagram(datagram: &[u8]) -> Result<Vec<u8>, XorError> {
    if datagram.len() > MAX_FRAME_BYTES {
        return Err(XorError::PlaintextTooLarge {
            len: datagram.len(),
        });
    }
    Ok(xor_decode(datagram))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_published_known_answers() {
        // Hand-derived from the documented rule: cipher = plain ^ key, next key = cipher.
        assert_eq!(xor_encode(b"1"), vec![0x9a]);
        assert_eq!(xor_encode(b"12"), vec![0x9a, 0xa8]);
        assert_eq!(xor_encode(b"{"), vec![0xd0]);
        assert_eq!(xor_encode(&[0x00]), vec![0xab]);
        assert!(xor_encode(b"").is_empty());
    }

    #[test]
    fn encode_and_decode_round_trip() {
        let document = br#"{"system":{"get_sysinfo":{}}}"#;
        assert_eq!(xor_decode(&xor_encode(document)), document);
        assert_eq!(xor_encode(&xor_decode(document)), document);
    }

    #[test]
    fn tcp_frame_carries_a_big_endian_length_header() {
        let framed = encode_tcp_frame(b"12").unwrap();
        assert_eq!(&framed[..FRAME_HEADER_LEN], &[0x00, 0x00, 0x00, 0x02]);
        assert_eq!(&framed[FRAME_HEADER_LEN..], &[0x9a, 0xa8]);
        assert_eq!(decode_tcp_frame(&framed).unwrap(), b"12");
        assert_eq!(declared_frame_len(&framed).unwrap(), 2);
    }

    #[test]
    fn udp_datagram_has_no_header() {
        let datagram = encode_udp_datagram(br#"{"system":{"get_sysinfo":{}}}"#);
        assert_eq!(datagram.len(), br#"{"system":{"get_sysinfo":{}}}"#.len());
        assert_eq!(
            decode_udp_datagram(&datagram).unwrap(),
            br#"{"system":{"get_sysinfo":{}}}"#
        );
    }

    #[test]
    fn rejects_bad_frames() {
        assert_eq!(
            decode_tcp_frame(&[0x00, 0x00]),
            Err(XorError::TruncatedHeader { len: 2 })
        );
        assert_eq!(
            decode_tcp_frame(&[0x00, 0x00, 0x00, 0x05, 0x01]),
            Err(XorError::LengthMismatch {
                declared: 5,
                actual: 1
            })
        );
        assert_eq!(
            decode_tcp_frame(&[0xff, 0xff, 0xff, 0xff]),
            Err(XorError::DeclaredLengthTooLarge {
                declared: 4_294_967_295
            })
        );
        let oversized = vec![b'a'; MAX_FRAME_BYTES + 1];
        assert_eq!(
            encode_tcp_frame(&oversized),
            Err(XorError::PlaintextTooLarge {
                len: MAX_FRAME_BYTES + 1
            })
        );
        assert_eq!(
            decode_udp_datagram(&oversized),
            Err(XorError::PlaintextTooLarge {
                len: MAX_FRAME_BYTES + 1
            })
        );
    }

    #[test]
    fn frame_of_exactly_the_cap_is_accepted() {
        let plaintext = vec![b'z'; MAX_FRAME_BYTES];
        let framed = encode_tcp_frame(&plaintext).unwrap();
        assert_eq!(decode_tcp_frame(&framed).unwrap(), plaintext);
    }
}
