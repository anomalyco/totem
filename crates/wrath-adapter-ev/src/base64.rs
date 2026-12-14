//! Pure base64 (RFC 4648 §4, standard alphabet with padding).
//!
//! Two callers need it and neither needs a dependency:
//!
//! - [`crate::ws`] encodes the SHA-1 digest that becomes a WebSocket `Sec-WebSocket-Accept`
//!   value, and decodes a client's `Sec-WebSocket-Key` to check it really carries 16 bytes;
//! - [`crate::http`] encodes an HTTP Basic credential for an OpenEVSE unit whose web password is
//!   set.
//!
//! Decoding is strict: no whitespace, no alternative alphabet, no missing padding. A value that
//! does not round-trip is rejected rather than repaired.
//!
//! # Sources
//!
//! - RFC 4648 §4 (the standard alphabet) and §10 (test vectors):
//!   <https://www.rfc-editor.org/rfc/rfc4648>

use std::fmt;

/// The standard base64 alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Padding byte.
const PAD: u8 = b'=';

/// Everything that can go wrong decoding base64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base64Error {
    /// The input length was not a multiple of four.
    BadLength {
        /// The rejected length in bytes.
        len: usize,
    },
    /// The input carried a byte outside the standard alphabet (padding excepted).
    BadByte {
        /// The offending byte.
        byte: u8,
    },
    /// Padding appeared somewhere other than the last one or two bytes.
    BadPadding,
    /// A padded input carried non-zero bits in its final group.
    NonCanonicalTail,
}

impl fmt::Display for Base64Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength { len } => write!(f, "base64 length {len} is not a multiple of 4"),
            Self::BadByte { byte } => write!(f, "base64 byte 0x{byte:02x} is outside the alphabet"),
            Self::BadPadding => f.write_str("base64 padding is misplaced"),
            Self::NonCanonicalTail => f.write_str("base64 tail carries unused bits"),
        }
    }
}

impl std::error::Error for Base64Error {}

/// Encodes `input` with the standard alphabet and padding.
#[must_use]
pub fn encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for group in input.chunks(3) {
        let b0 = group[0];
        let b1 = group.get(1).copied().unwrap_or(0);
        let b2 = group.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);

        out.push(char::from(ALPHABET[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[((triple >> 12) & 0x3F) as usize]));
        if group.len() > 1 {
            out.push(char::from(ALPHABET[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push(char::from(PAD));
        }
        if group.len() > 2 {
            out.push(char::from(ALPHABET[(triple & 0x3F) as usize]));
        } else {
            out.push(char::from(PAD));
        }
    }
    out
}

fn sextet(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes a padded, standard-alphabet base64 string.
///
/// # Errors
///
/// Any [`Base64Error`] variant; see each variant for the condition it reports.
pub fn decode(input: &str) -> Result<Vec<u8>, Base64Error> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(Base64Error::BadLength { len: bytes.len() });
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let mut padding = 0usize;
    for byte in bytes.iter().rev() {
        if *byte == PAD {
            padding += 1;
        } else {
            break;
        }
    }
    if padding > 2 {
        return Err(Base64Error::BadPadding);
    }
    let body = &bytes[..bytes.len() - padding];
    for byte in body {
        if *byte == PAD {
            return Err(Base64Error::BadPadding);
        }
    }

    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in body {
        let value = sextet(*byte).ok_or(Base64Error::BadByte { byte: *byte })?;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((accumulator >> bits) & 0xFF) as u8);
        }
    }
    // Whatever bits remain must be zero, or two distinct strings would decode to one value.
    if bits > 0 && (accumulator & ((1u32 << bits) - 1)) != 0 {
        return Err(Base64Error::NonCanonicalTail);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_4648_test_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), encoded, "encode {plain:?}");
            assert_eq!(
                decode(encoded).unwrap(),
                plain.as_bytes(),
                "decode {encoded}"
            );
        }
    }

    #[test]
    fn encodes_a_16_byte_websocket_key_shape() {
        let key = [0x01u8; 16];
        let encoded = encode(&key);
        assert_eq!(encoded.len(), 24);
        assert!(encoded.ends_with("=="));
        assert_eq!(decode(&encoded).unwrap(), key.to_vec());
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(decode("Zg="), Err(Base64Error::BadLength { len: 3 }));
        assert_eq!(decode("Zm9v!"), Err(Base64Error::BadLength { len: 5 }));
        assert_eq!(decode("Zm9v!!!!"), Err(Base64Error::BadByte { byte: b'!' }));
        assert_eq!(decode("Z==="), Err(Base64Error::BadPadding));
        assert_eq!(decode("Zm=v"), Err(Base64Error::BadPadding));
        assert_eq!(decode("Zh=="), Err(Base64Error::NonCanonicalTail));
    }

    #[test]
    fn round_trips_every_length_up_to_a_few_blocks() {
        let data: Vec<u8> = (0u8..=40).collect();
        for len in 0..data.len() {
            let slice = &data[..len];
            assert_eq!(decode(&encode(slice)).unwrap(), slice.to_vec());
        }
    }
}
