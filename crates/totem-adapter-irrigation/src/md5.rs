//! Clean-room MD5, used only to turn the OpenSprinkler device password into the `pw` query
//! parameter the controller's HTTP API requires.
//!
//! The API reference is explicit that the password "must be provided as a lowercase MD5 hash"
//! (<https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_4_api/>), and the same
//! document gives a worked example: the plaintext password `sprinkler` hashes to
//! `e0ff85143dfa717536cbb668cc8f8e8b`. That pair is a test vector in this module.
//!
//! MD5 is a broken hash for signatures and certificates and is used here for exactly one
//! purpose: reproducing the digest an existing device firmware compares against. Nothing in this
//! crate authenticates a peer with it, and no secret ever leaves the shell through this module —
//! the shell hashes the credential and hands the digest to [`crate::http`] as an opaque
//! 32-character token.
//!
//! The implementation follows RFC 1321 (the algorithm description and its constants) and is
//! written from that description; no code was copied from another project.
//!
//! # Sources
//!
//! - RFC 1321, *The MD5 Message-Digest Algorithm*: <https://www.rfc-editor.org/rfc/rfc1321>
//! - OpenSprinkler firmware 2.2.1(4) API reference, section 0 (authentication) and section 6
//!   (the `sprinkler` example):
//!   <https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_4_api/>

/// Length of an MD5 digest, in bytes.
pub const DIGEST_LEN: usize = 16;

/// Length of an MD5 digest rendered as lowercase hexadecimal, in characters.
pub const MD5_HEX_LEN: usize = DIGEST_LEN * 2;

/// Per-round left-rotation amounts (RFC 1321, section 3.4).
const SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// Per-round additive constants: the integer parts of `2^32 * abs(sin(i + 1))` (RFC 1321).
const SINES: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee, //
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501, //
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be, //
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821, //
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa, //
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8, //
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed, //
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a, //
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c, //
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70, //
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05, //
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665, //
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039, //
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1, //
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1, //
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Initial chaining state (RFC 1321, section 3.3).
const INITIAL_STATE: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// Lowercase hexadecimal alphabet.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Computes the MD5 digest of `data`.
///
/// The input is padded exactly as RFC 1321 section 3.1 describes: a single `1` bit, `0` bits up
/// to the next 56-byte boundary, then the input length in bits as a 64-bit little-endian
/// integer.
#[must_use]
pub fn md5(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut state = INITIAL_STATE;

    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    let bit_length = (data.len() as u64).wrapping_mul(8);
    padded.extend_from_slice(&bit_length.to_le_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut words = [0u32; 16];
        let (word_bytes, _) = block.as_chunks::<4>();
        for (index, word) in word_bytes.iter().enumerate() {
            words[index] = u32::from_le_bytes(*word);
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];

        for round in 0..64usize {
            let (mixed, word_index) = match round / 16 {
                0 => ((b & c) | (!b & d), round),
                1 => ((d & b) | (!d & c), (5 * round + 1) % 16),
                2 => (b ^ c ^ d, (3 * round + 5) % 16),
                _ => (c ^ (b | !d), (7 * round) % 16),
            };
            let carried = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(mixed)
                .wrapping_add(SINES[round])
                .wrapping_add(words[word_index]);
            b = b.wrapping_add(sum.rotate_left(SHIFTS[round]));
            a = carried;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut digest = [0u8; DIGEST_LEN];
    for (index, word) in state.iter().enumerate() {
        digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    digest
}

/// Computes the MD5 digest of `data` and renders it as lowercase hexadecimal.
#[must_use]
pub fn md5_hex(data: &[u8]) -> String {
    let digest = md5(data);
    let mut out = String::with_capacity(MD5_HEX_LEN);
    for byte in digest {
        out.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        out.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Returns `true` for exactly 32 lowercase hexadecimal characters.
#[must_use]
pub fn is_md5_hex(raw: &str) -> bool {
    raw.len() == MD5_HEX_LEN
        && raw
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Accepts a 32-character hexadecimal digest in either case and returns it in lowercase.
///
/// Returns `None` for anything else, so a caller can never put an arbitrary string into a query
/// parameter by mistaking it for a digest.
#[must_use]
pub fn normalize_md5_hex(raw: &str) -> Option<String> {
    if raw.len() != MD5_HEX_LEN {
        return None;
    }
    let lowered = raw.to_ascii_lowercase();
    is_md5_hex(&lowered).then_some(lowered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1321_test_suites_match() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
        assert_eq!(
            md5_hex(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn the_opensprinkler_documented_password_example_matches() {
        // The firmware API reference's `/sp` example hashes the plaintext password `sprinkler`
        // to this digest.
        assert_eq!(md5_hex(b"sprinkler"), "e0ff85143dfa717536cbb668cc8f8e8b");
    }

    #[test]
    fn padding_boundaries_are_handled() {
        // 55, 56 and 64 bytes exercise every branch of the padding rule: a block that fits, a
        // block that needs a whole extra block, and an exact block boundary.
        for length in [55usize, 56, 63, 64, 65, 119, 120] {
            let input = vec![b'x'; length];
            let digest = md5_hex(&input);
            assert_eq!(digest.len(), MD5_HEX_LEN, "length {length}");
            assert!(is_md5_hex(&digest), "length {length}");
            // Deterministic: the same input always hashes to the same digest.
            assert_eq!(digest, md5_hex(&input), "length {length}");
        }
        // Distinct lengths around the boundary must not collide.
        assert_ne!(md5_hex(&[b'x'; 55]), md5_hex(&[b'x'; 56]));
        assert_ne!(md5_hex(&[b'x'; 63]), md5_hex(&[b'x'; 64]));
    }

    #[test]
    fn digest_bytes_are_little_endian_words() {
        let digest = md5(b"abc");
        assert_eq!(
            digest,
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );
    }

    #[test]
    fn hex_validation_is_exact() {
        assert!(is_md5_hex("d41d8cd98f00b204e9800998ecf8427e"));
        assert!(!is_md5_hex("D41D8CD98F00B204E9800998ECF8427E"));
        assert!(!is_md5_hex("d41d8cd98f00b204e9800998ecf8427"));
        assert!(!is_md5_hex("d41d8cd98f00b204e9800998ecf8427e0"));
        assert!(!is_md5_hex("z41d8cd98f00b204e9800998ecf8427e"));
        assert!(!is_md5_hex(""));
        assert!(!is_md5_hex("d41d8cd98f00b204e9800998ecf8427e\n"));
        assert!(!is_md5_hex("d41d8cd98f00b204e9800998ecf8427e "));
    }

    #[test]
    fn normalization_lowercases_and_rejects_everything_else() {
        assert_eq!(
            normalize_md5_hex("D41D8CD98F00B204E9800998ECF8427E").as_deref(),
            Some("d41d8cd98f00b204e9800998ecf8427e")
        );
        assert_eq!(normalize_md5_hex("opendoor"), None);
        assert_eq!(normalize_md5_hex("secret"), None);
        assert_eq!(normalize_md5_hex(""), None);
    }
}
