//! Pure MD5 (RFC 1321), the only cryptography the Meross LAN protocol needs.
//!
//! Every Meross `/config` request carries
//! `sign = md5(messageId + deviceKey + timestamp)` in its header
//! (<https://github.com/arandall/meross/blob/main/doc/protocol.md>). The digest is an
//! integrity check, not a modern MAC: it is short, unsalted and uses a broken compression
//! function. It is implemented here exactly because the wire format demands it, and it is kept
//! in a pure module so a recorded message replays to the same signature without a crypto
//! service, a clock or a device key in scope.
//!
//! The device key never enters this module. [`md5_hex`] hashes whatever bytes it is handed;
//! [`meross_sign`] receives the key from its caller, and the caller is the shell, which reads
//! the key from the vault immediately before signing one request.
//!
//! # Sources
//!
//! - RFC 1321, *The MD5 Message-Digest Algorithm*:
//!   <https://www.rfc-editor.org/rfc/rfc1321>
//! - Meross message signing, as documented by an independent protocol write-up:
//!   <https://github.com/arandall/meross/blob/main/doc/protocol.md>

/// Per-round left-rotation amounts from RFC 1321 §3.4.
const SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// The sine-derived constants from RFC 1321 §3.4.
const CONSTANTS: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// A 16-byte MD5 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest([u8; 16]);

impl Digest {
    /// The digest as 32 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            out.push_str(HEX[(byte >> 4) as usize]);
            out.push_str(HEX[(byte & 0x0f) as usize]);
        }
        out
    }

    /// The raw digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

const HEX: [&str; 16] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
];

fn left_rotate(value: u32, bits: u32) -> u32 {
    value.rotate_left(bits)
}

fn block_words(block: &[u8]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (index, word) in words.iter_mut().enumerate() {
        let offset = index * 4;
        *word = u32::from_le_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
        ]);
    }
    words
}

/// Computes the MD5 digest of `input`.
///
/// The implementation follows RFC 1321 directly: pad to a multiple of 64 bytes, append the
/// input length in bits as a little-endian `u64`, then run the four-round compression function
/// over every block.
#[must_use]
pub fn md5(input: &[u8]) -> Digest {
    let bit_length = (input.len() as u64).wrapping_mul(8);
    let padded_length = input
        .len()
        .checked_add(9)
        .map(|length| length.div_ceil(64) * 64)
        .unwrap_or(0);

    let mut buffer = Vec::with_capacity(padded_length);
    buffer.extend_from_slice(input);
    buffer.push(0x80);
    while buffer.len() % 64 != 56 {
        buffer.push(0);
    }
    buffer.extend_from_slice(&bit_length.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in buffer.as_chunks::<64>().0 {
        let words = block_words(chunk);
        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;

        for round in 0..64 {
            let (function, index) = match round {
                0..=15 => ((b & c) | ((!b) & d), round),
                16..=31 => ((d & b) | ((!d) & c), (5 * round + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * round + 5) % 16),
                _ => (c ^ (b | !d), (7 * round) % 16),
            };
            let rotated = a
                .wrapping_add(function)
                .wrapping_add(CONSTANTS[round])
                .wrapping_add(words[index]);
            let next_b = b.wrapping_add(left_rotate(rotated, SHIFTS[round]));
            a = d;
            d = c;
            c = b;
            b = next_b;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    Digest(out)
}

/// The lowercase hexadecimal MD5 digest of `input`.
#[must_use]
pub fn md5_hex(input: &[u8]) -> String {
    md5(input).to_hex()
}

/// The Meross request signature: `md5(messageId + deviceKey + timestamp)`.
///
/// The timestamp is formatted as its canonical decimal representation, exactly as it is written
/// into the request header. A negative timestamp is not a Unix second this adapter will ever
/// send, so it is treated as the empty string rather than silently formatted with a minus sign.
#[must_use]
pub fn meross_sign(message_id: &str, device_key: &str, timestamp: i64) -> String {
    let mut material = String::with_capacity(message_id.len() + device_key.len() + 20);
    material.push_str(message_id);
    material.push_str(device_key);
    if timestamp >= 0 {
        material.push_str(&timestamp.to_string());
    }
    md5_hex(material.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(input: &str) -> String {
        md5_hex(input.as_bytes())
    }

    #[test]
    fn matches_the_rfc_1321_test_suite() {
        assert_eq!(hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex("a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex("message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(
            hex("abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            hex("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
        assert_eq!(
            hex("12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn handles_block_boundaries() {
        // 55, 56, 63 and 64 bytes exercise every padding branch.
        for length in [0usize, 1, 55, 56, 63, 64, 65, 127, 128] {
            let digest = md5_hex(&vec![b'x'; length]);
            assert_eq!(digest.len(), 32);
            assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
        assert_eq!(md5_hex(&[b'x'; 55]), md5_hex(&[b'x'; 55]));
        assert_ne!(md5_hex(&[b'x'; 55]), md5_hex(&[b'x'; 56]));
    }

    #[test]
    fn signs_with_message_id_then_key_then_decimal_timestamp() {
        let expected = md5_hex(b"00112233445566778899aabbccddeeffdevice-key1700000000");
        assert_eq!(
            meross_sign(
                "00112233445566778899aabbccddeeff",
                "device-key",
                1_700_000_000
            ),
            expected
        );
    }

    #[test]
    fn digest_round_trips_to_hex_bytes() {
        let digest = md5(b"abc");
        assert_eq!(digest.to_hex(), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(digest.as_bytes().len(), 16);
        assert_eq!(digest.as_bytes()[0], 0x90);
    }

    #[test]
    fn a_negative_timestamp_does_not_gain_a_minus_sign() {
        assert_eq!(meross_sign("id", "key", -1), md5_hex(b"idkey"));
    }
}
