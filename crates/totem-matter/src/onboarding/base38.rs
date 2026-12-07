//! Base38, the QR payload alphabet (Matter Core Specification 5.1.3.1).
//!
//! Bytes are taken three at a time as a little-endian 24-bit number and written as five
//! characters, least significant first. A final two bytes become four characters and a final
//! single byte two.

/// The 38-character alphabet.
pub const ALPHABET: &[u8; 38] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.";

/// Why a string is not base38.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Base38Error {
    /// A character outside the alphabet.
    #[error("{0:?} is not a base38 character")]
    InvalidCharacter(char),
    /// The length leaves a final chunk of one or three characters.
    #[error("base38 length {0} leaves a partial chunk")]
    InvalidLength(usize),
    /// A chunk decodes to more than its byte count can hold.
    #[error("base38 chunk overflows its byte width")]
    ChunkOverflow,
}

fn chars_for(bytes: usize) -> usize {
    match bytes {
        1 => 2,
        2 => 4,
        _ => 5,
    }
}

/// Encodes `bytes` as base38.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut value: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            value |= u32::from(*b).wrapping_shl(u32::try_from(i).unwrap_or(0).wrapping_mul(8));
        }
        for _ in 0..chars_for(chunk.len()) {
            let index = usize::try_from(value % 38).unwrap_or(0);
            if let Some(c) = ALPHABET.get(index) {
                out.push(char::from(*c));
            }
            value /= 38;
        }
    }
    out
}

fn char_value(c: char) -> Result<u32, Base38Error> {
    ALPHABET
        .iter()
        .position(|a| char::from(*a) == c)
        .and_then(|i| u32::try_from(i).ok())
        .ok_or(Base38Error::InvalidCharacter(c))
}

fn low_byte(value: u32) -> u8 {
    u8::try_from(value & 0xFF).unwrap_or(0)
}

/// Decodes base38 text.
pub fn decode(text: &str) -> Result<Vec<u8>, Base38Error> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::with_capacity((chars.len().saturating_mul(3) / 5).saturating_add(2));
    for chunk in chars.chunks(5) {
        let bytes = match chunk.len() {
            5 => 3u32,
            4 => 2,
            2 => 1,
            _ => return Err(Base38Error::InvalidLength(chars.len())),
        };
        let mut value: u32 = 0;
        for c in chunk.iter().rev() {
            let digit = char_value(*c)?;
            value = value
                .checked_mul(38)
                .and_then(|v| v.checked_add(digit))
                .ok_or(Base38Error::ChunkOverflow)?;
        }
        if value.checked_shr(bytes.wrapping_mul(8)).unwrap_or(0) != 0 {
            return Err(Base38Error::ChunkOverflow);
        }
        for i in 0..bytes {
            out.push(low_byte(value.wrapping_shr(i.wrapping_mul(8))));
        }
    }
    Ok(out)
}
