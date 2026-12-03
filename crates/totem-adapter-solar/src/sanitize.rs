//! Pure text hygiene for device-supplied strings.
//!
//! A solar gateway, inverter or smart meter hands this adapter strings it chose itself: a
//! manufacturer name, a serial number, a firmware version. Those strings are only ever used for
//! display and diagnostics, never for a key, a schema tag or a request target — but they still
//! reach log lines and Fact payloads, so they are stripped of control characters and truncated
//! here, once, at the edge.

/// Longest device-supplied text this adapter keeps, in bytes.
pub const MAX_TEXT_BYTES: usize = 96;

/// Replaces every control character with `?`, drops NUL padding, trims surrounding whitespace
/// and truncates.
///
/// A NUL is padding rather than content — a fixed-width device string is NUL-padded — so it is
/// dropped outright; every other control character is replaced so it can never reach a log line
/// or a payload as a raw byte.
///
/// Truncation happens on a character boundary, so the result is always valid UTF-8.
#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TEXT_BYTES));
    for character in raw.chars() {
        if out.len() >= MAX_TEXT_BYTES {
            break;
        }
        if character == '\u{0}' {
            continue;
        }
        if character.is_control() {
            out.push('?');
        } else {
            out.push(character);
        }
    }
    out.trim().to_string()
}

/// Sanitizes text and returns `None` when nothing printable survived.
#[must_use]
pub fn sanitize_optional(raw: &str) -> Option<String> {
    let cleaned = sanitize_text(raw);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Decodes a fixed-width ASCII field from a register block.
///
/// A SunSpec string point occupies whole registers, two characters each, most significant
/// character first, padded with NUL or space. Returns `None` when the block is too short or when
/// nothing printable survived.
#[must_use]
pub fn decode_register_string(registers: &[u16], start: usize, len: usize) -> Option<String> {
    if len == 0 || registers.len() < start.saturating_add(len) {
        return None;
    }
    let window = registers.get(start..start + len)?;
    let mut raw = String::with_capacity(len * 2);
    for register in window {
        let high = (register >> 8) as u8;
        let low = (register & 0x00FF) as u8;
        for byte in [high, low] {
            if byte != 0 {
                raw.push(char::from(byte));
            }
        }
    }
    sanitize_optional(raw.trim_matches(|character| character == '\u{0}' || character == ' '))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_control_characters_and_trims() {
        assert_eq!(sanitize_text("  SolarEdge  "), "SolarEdge");
        // NUL padding is dropped; other control characters become `?`.
        assert_eq!(sanitize_text("envoy\u{0}\r\nX: 1"), "envoy??X: 1");
        assert_eq!(sanitize_text(""), "");
    }

    #[test]
    fn truncates_on_a_character_boundary() {
        let long = "é".repeat(MAX_TEXT_BYTES);
        let cleaned = sanitize_text(&long);
        assert!(cleaned.len() <= MAX_TEXT_BYTES);
        assert!(cleaned.chars().all(|character| character == 'é'));
    }

    #[test]
    fn empty_text_becomes_none() {
        assert_eq!(sanitize_optional("   "), None);
        assert_eq!(sanitize_optional("\u{0}\u{0}"), None);
        assert_eq!(sanitize_optional("SMA"), Some("SMA".to_string()));
    }

    #[test]
    fn decodes_a_padded_register_string() {
        // "SMA" then NUL padding, two characters per register, high byte first.
        let registers = vec![0x534D, 0x4100, 0x0000];
        assert_eq!(
            decode_register_string(&registers, 0, 3),
            Some("SMA".to_string())
        );
        // A space-padded field is trimmed too.
        let padded = vec![0x2020, 0x4142];
        assert_eq!(
            decode_register_string(&padded, 0, 2),
            Some("AB".to_string())
        );
        assert_eq!(decode_register_string(&registers, 0, 0), None);
        assert_eq!(decode_register_string(&registers, 2, 4), None);
        assert_eq!(decode_register_string(&[0x0000, 0x0000], 0, 2), None);
    }
}
