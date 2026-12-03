//! Pure Wake-on-LAN: MAC validation and the 102-byte magic packet.
//!
//! A television that is off still listens for one thing on the link: a *magic packet*. The
//! format is fixed and tiny — six `0xFF` synchronisation bytes followed by the target's six-byte
//! hardware address repeated sixteen times, for 102 bytes in total — and it is carried in the
//! payload of an ordinary UDP datagram, normally to the link's broadcast address on port 9
//! (discard) or 7 (echo).
//!
//! Building that packet is a pure function of the MAC address, so it lives here rather than in
//! the shell: [`magic_packet`] is the whole protocol, and the shell's only job is to hand the
//! bytes to a socket.
//!
//! # What is refused
//!
//! The all-zero address and the all-ones broadcast address are refused. Neither names one
//! machine: the first is "unset", and the second would wake every WoL-capable device on the
//! link, which is not what a `power_on` request means.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::wol::{magic_packet, parse_mac, MAGIC_PACKET_LEN};
//!
//! let mac = parse_mac("a4:cf:12:34:56:78")?;
//! let packet = magic_packet(&mac);
//! assert_eq!(packet.len(), MAGIC_PACKET_LEN);
//! assert!(packet[..6].iter().all(|byte| *byte == 0xff));
//! assert_eq!(&packet[6..12], mac.as_bytes());
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

/// Number of `0xFF` synchronisation bytes that open a magic packet.
pub const SYNC_BYTES: usize = 6;

/// How many times the target hardware address is repeated after the synchronisation bytes.
pub const MAC_REPEATS: usize = 16;

/// Exact length of a Wake-on-LAN magic packet, in bytes.
pub const MAGIC_PACKET_LEN: usize = SYNC_BYTES + MAC_REPEATS * 6;

/// Longest MAC address text accepted, in bytes.
///
/// The longest accepted spelling is six two-digit groups with five separators (`aa:bb:cc:dd:ee:ff`
/// is 17 bytes); the cap leaves room for surrounding whitespace without accepting anything
/// meaningful.
pub const MAX_MAC_TEXT_BYTES: usize = 32;

/// A validated IEEE 802 hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Wraps six bytes, refusing the two addresses that do not name one machine.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] for the all-zero and all-ones addresses.
    pub fn from_bytes(bytes: [u8; 6]) -> Result<Self, AlgebraError> {
        if bytes == [0u8; 6] {
            return Err(unsupported(
                "the all-zero hardware address does not name a machine",
            ));
        }
        if bytes == [0xff; 6] {
            return Err(unsupported(
                "the broadcast hardware address would wake every device on the link",
            ));
        }
        Ok(Self(bytes))
    }

    /// The six address bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// The canonical lower-case colon spelling.
    #[must_use]
    pub fn to_canonical(&self) -> String {
        let mut out = String::with_capacity(17);
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 {
                out.push(':');
            }
            out.push(hex_digit(byte >> 4));
            out.push(hex_digit(byte & 0x0f));
        }
        out
    }
}

impl std::fmt::Display for MacAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_canonical())
    }
}

/// Parses a hardware address written as `aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF` or
/// `aabbccddeeff`.
///
/// Surrounding whitespace is ignored and case does not matter. Any other spelling is refused,
/// including a group with one digit, a mixed separator run, or trailing text.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the text is not one of the three accepted spellings,
/// or names the all-zero or all-ones address.
pub fn parse_mac(raw: &str) -> Result<MacAddress, AlgebraError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(unsupported("hardware address must not be empty"));
    }
    if trimmed.len() > MAX_MAC_TEXT_BYTES {
        return Err(unsupported("hardware address is over the length cap"));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(unsupported(
            "hardware address must not contain inner whitespace or control characters",
        ));
    }

    let bytes = if trimmed.contains(':') || trimmed.contains('-') {
        parse_separated(trimmed)?
    } else {
        parse_bare(trimmed)?
    };
    MacAddress::from_bytes(bytes)
}

/// Reads six two-digit groups joined by one consistent separator.
fn parse_separated(raw: &str) -> Result<[u8; 6], AlgebraError> {
    let separator = if raw.contains(':') { ':' } else { '-' };
    if raw.contains(':') && raw.contains('-') {
        return Err(unsupported(
            "hardware address must not mix ':' and '-' separators",
        ));
    }
    let mut bytes = [0u8; 6];
    let mut groups = raw.split(separator);
    for slot in bytes.iter_mut() {
        let group = groups
            .next()
            .ok_or_else(|| unsupported("hardware address must have six groups"))?;
        if group.len() != 2 {
            return Err(unsupported(
                "each hardware address group must be exactly two hex digits",
            ));
        }
        *slot = parse_octet(group)?;
    }
    if groups.next().is_some() {
        return Err(unsupported("hardware address must have exactly six groups"));
    }
    Ok(bytes)
}

/// Reads twelve hex digits with no separator.
fn parse_bare(raw: &str) -> Result<[u8; 6], AlgebraError> {
    if raw.len() != 12 {
        return Err(unsupported(
            "an unseparated hardware address must be exactly twelve hex digits",
        ));
    }
    let mut bytes = [0u8; 6];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = parse_octet(&raw[index * 2..index * 2 + 2])?;
    }
    Ok(bytes)
}

fn parse_octet(pair: &str) -> Result<u8, AlgebraError> {
    if !pair.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(unsupported(
            "hardware address groups must be hexadecimal digits",
        ));
    }
    u8::from_str_radix(pair, 16).map_err(|_| unsupported("hardware address group is out of range"))
}

/// Builds the magic packet that wakes the machine with this hardware address.
///
/// The result is exactly [`MAGIC_PACKET_LEN`] bytes: [`SYNC_BYTES`] `0xFF` bytes followed by the
/// address repeated [`MAC_REPEATS`] times. It is a pure function of the address — the same
/// address always produces the same bytes.
#[must_use]
pub fn magic_packet(mac: &MacAddress) -> [u8; MAGIC_PACKET_LEN] {
    let mut packet = [0xffu8; MAGIC_PACKET_LEN];
    let mut cursor = SYNC_BYTES;
    for _ in 0..MAC_REPEATS {
        packet[cursor..cursor + 6].copy_from_slice(mac.as_bytes());
        cursor += 6;
    }
    packet
}

/// Reads the target address back out of a magic packet.
///
/// Returns `None` for anything that is not exactly [`MAGIC_PACKET_LEN`] bytes with a valid
/// synchronisation run and sixteen identical address repetitions, so a test or a diagnostic can
/// confirm that what was sent is what the protocol defines.
#[must_use]
pub fn parse_magic_packet(bytes: &[u8]) -> Option<MacAddress> {
    if bytes.len() != MAGIC_PACKET_LEN {
        return None;
    }
    if bytes[..SYNC_BYTES].iter().any(|byte| *byte != 0xff) {
        return None;
    }
    let first = &bytes[SYNC_BYTES..SYNC_BYTES + 6];
    for repeat in 1..MAC_REPEATS {
        let start = SYNC_BYTES + repeat * 6;
        if &bytes[start..start + 6] != first {
            return None;
        }
    }
    let mut octets = [0u8; 6];
    octets.copy_from_slice(first);
    MacAddress::from_bytes(octets).ok()
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'a' + (nibble - 10)),
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_three_accepted_spellings_parse_to_the_same_address() {
        let expected = MacAddress::from_bytes([0xa4, 0xcf, 0x12, 0x34, 0x56, 0x78]).expect("mac");
        for raw in [
            "a4:cf:12:34:56:78",
            "A4:CF:12:34:56:78",
            "a4-cf-12-34-56-78",
            "A4-CF-12-34-56-78",
            "a4cf12345678",
            "A4CF12345678",
            "  a4:cf:12:34:56:78  ",
        ] {
            assert_eq!(parse_mac(raw).expect(raw), expected, "{raw}");
        }
        assert_eq!(expected.to_canonical(), "a4:cf:12:34:56:78");
        assert_eq!(expected.to_string(), "a4:cf:12:34:56:78");
    }

    #[test]
    fn malformed_addresses_are_refused() {
        for raw in [
            "",
            "   ",
            "a4:cf:12:34:56",
            "a4:cf:12:34:56:78:9a",
            "a4:cf:12:34:56:7",
            "a4:cf:12:34:56:789",
            "a4:cf:12:34:56:zz",
            "a4cf1234567",
            "a4cf123456789",
            "a4:cf-12:34:56:78",
            "a4::12:34:56:78",
            "a4 cf 12 34 56 78",
            "a4:cf:12:34:56:78 extra",
            "g4:cf:12:34:56:78",
        ] {
            assert!(parse_mac(raw).is_err(), "{raw:?} must be refused");
        }
        let long = "a".repeat(MAX_MAC_TEXT_BYTES + 1);
        assert!(parse_mac(&long).is_err(), "an over-long address is refused");
    }

    #[test]
    fn the_two_addresses_that_name_no_machine_are_refused() {
        assert!(parse_mac("00:00:00:00:00:00").is_err());
        assert!(parse_mac("ff:ff:ff:ff:ff:ff").is_err());
        assert!(parse_mac("000000000000").is_err());
        assert!(parse_mac("ffffffffffff").is_err());
        assert!(MacAddress::from_bytes([0; 6]).is_err());
        assert!(MacAddress::from_bytes([0xff; 6]).is_err());
    }

    #[test]
    fn a_magic_packet_is_the_documented_102_bytes() {
        let mac = parse_mac("a4:cf:12:34:56:78").expect("mac");
        let packet = magic_packet(&mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(MAGIC_PACKET_LEN, 102);
        assert!(packet[..SYNC_BYTES].iter().all(|byte| *byte == 0xff));
        for repeat in 0..MAC_REPEATS {
            let start = SYNC_BYTES + repeat * 6;
            assert_eq!(&packet[start..start + 6], mac.as_bytes(), "repeat {repeat}");
        }
    }

    #[test]
    fn a_magic_packet_round_trips_and_rejects_anything_else() {
        let mac = parse_mac("a4:cf:12:34:56:78").expect("mac");
        let packet = magic_packet(&mac);
        assert_eq!(parse_magic_packet(&packet), Some(mac));

        // One byte short, one byte long, a broken synchronisation run, a broken repetition and a
        // packet whose target is not one machine are all refused.
        assert_eq!(parse_magic_packet(&packet[..101]), None);
        let mut longer = packet.to_vec();
        longer.push(0);
        assert_eq!(parse_magic_packet(&longer), None);
        let mut broken_sync = packet;
        broken_sync[0] = 0x00;
        assert_eq!(parse_magic_packet(&broken_sync), None);
        let mut broken_repeat = packet;
        broken_repeat[MAGIC_PACKET_LEN - 1] ^= 0x01;
        assert_eq!(parse_magic_packet(&broken_repeat), None);
        assert_eq!(parse_magic_packet(&[0xff; MAGIC_PACKET_LEN]), None);
    }

    #[test]
    fn building_a_packet_twice_gives_the_same_bytes() {
        let mac = parse_mac("a4:cf:12:34:56:78").expect("mac");
        assert_eq!(magic_packet(&mac), magic_packet(&mac));
    }
}
