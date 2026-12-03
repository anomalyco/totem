//! Pure hexadecimal codec for the bus bridge.
//!
//! A raw advertisement cannot travel on the bus as bytes, so the bus contract for one
//! advertisement carries its payload as a hexadecimal string. This module is the whole of that
//! conversion: two total functions, no clock, no descriptor, no randomness.
//!
//! Decoding is strict. An odd number of digits, a non-hexadecimal character or a string longer
//! than the largest payload this crate accepts is a rejection, never a partial decode, so a
//! hostile publisher cannot smuggle a truncated payload past the bound check.

use crate::adv::hex_value;

/// Longest hexadecimal string [`decode_hex`] accepts.
///
/// Twice [`crate::adv::MAX_ADV_PAYLOAD_LEN`], because one payload byte is two digits.
pub const MAX_HEX_LEN: usize = crate::adv::MAX_ADV_PAYLOAD_LEN * 2;

/// Encodes bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        if let Some(ch) = DIGITS.get(high) {
            out.push(char::from(*ch));
        }
        if let Some(ch) = DIGITS.get(low) {
            out.push(char::from(*ch));
        }
    }
    out
}

/// Decodes a lowercase or uppercase hexadecimal string into bytes.
///
/// Returns `None` for an odd length, a non-hexadecimal character, a separator, or a string
/// longer than [`MAX_HEX_LEN`].
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_HEX_LEN {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut high: Option<u8> = None;
    for ch in text.chars() {
        let digit = hex_value(ch)?;
        match high {
            None => high = Some(digit),
            Some(previous) => {
                out.push((previous << 4) | digit);
                high = None;
            }
        }
    }
    if high.is_some() {
        return None;
    }
    Some(out)
}
