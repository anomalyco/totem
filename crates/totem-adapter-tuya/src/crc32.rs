//! Pure CRC-32 (IEEE 802.3, reflected, polynomial `0xEDB88320`).
//!
//! Protocol 3.1 to 3.3 frames carry a CRC-32 over everything from the frame prefix through the
//! last payload byte. The table is computed at compile time from the polynomial rather than pasted
//! in, and the known-answer test pins the standard check value.
//!
//! # Source
//!
//! - CRC-32 as used by IEEE 802.3, zlib and PNG; the check value `0xCBF43926` for the ASCII
//!   string `123456789` is the universally quoted one:
//!   <https://reveng.sourceforge.io/crc-catalogue/17plus.htm#crc.cat.crc-32-iso-hdlc>

/// Length of a CRC-32 field in bytes.
pub const CRC_LEN: usize = 4;

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 1 {
                (value >> 1) ^ 0xEDB8_8320
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

/// The reflected CRC-32 lookup table, computed at compile time.
const TABLE: [u32; 256] = build_table();

/// The CRC-32 of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        let index = ((crc ^ u32::from(*byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ TABLE[index];
    }
    crc ^ 0xFFFF_FFFF
}

/// The CRC-32 of `data`, as four big-endian bytes, which is how a Tuya frame carries it.
#[must_use]
pub fn crc32_be_bytes(data: &[u8]) -> [u8; CRC_LEN] {
    crc32(data).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_be_bytes(b"123456789"), [0xCB, 0xF4, 0x39, 0x26]);
    }

    #[test]
    fn an_empty_input_is_zero() {
        assert_eq!(crc32(&[]), 0);
    }

    #[test]
    fn a_single_bit_change_changes_the_crc() {
        let mut frame = b"totem".to_vec();
        let before = crc32(&frame);
        frame[0] ^= 0x01;
        assert_ne!(crc32(&frame), before);
    }

    #[test]
    fn the_table_matches_a_direct_computation() {
        for index in 0..256u32 {
            let mut value = index;
            for _ in 0..8 {
                value = if value & 1 == 1 {
                    (value >> 1) ^ 0xEDB8_8320
                } else {
                    value >> 1
                };
            }
            assert_eq!(TABLE[index as usize], value);
        }
    }
}
