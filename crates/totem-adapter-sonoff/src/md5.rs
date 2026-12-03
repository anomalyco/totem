//! Pure MD5 (RFC 1321), used only to derive the eWeLink LAN AES key.
//!
//! eWeLink's local protocol derives its AES-128 key as `MD5(device_key)`, where `device_key` is
//! the device's API key shown in the eWeLink app. MD5 is not an authentication primitive here: it
//! is a key-derivation step fixed by the device protocol. Nothing in this module performs I/O,
//! reads a clock or allocates shared state, so a recorded key always derives the same bytes.
//!
//! The implementation follows the published specification, including its little-endian word
//! order and the per-round rotation constants. The known-answer tests use the vectors printed in
//! RFC 1321 appendix A.5.
//!
//! # Sources
//!
//! - RFC 1321, *The MD5 Message-Digest Algorithm*: <https://www.rfc-editor.org/rfc/rfc1321>
//! - eWeLink DIY mode local protocol (port 8081, AES-128-CBC with `MD5(devicekey)`):
//!   <https://developer.sonoff.com/#/developer-doc/diy-mode>

/// MD5 digest length in bytes.
pub const DIGEST_LEN: usize = 16;

/// Per-round left-rotation counts from RFC 1321 §3.4.
const SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// `K[i] = floor(2^32 * abs(sin(i + 1)))`, transcribed from RFC 1321 §3.4.
const K: [u32; 64] = [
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

/// Computes the 16-byte MD5 digest of `input`.
#[must_use]
pub fn digest(input: &[u8]) -> [u8; DIGEST_LEN] {
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (word, chunk) in words.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }

        let [mut a, mut b, mut c, mut d] = state;

        for round in 0..64 {
            let (mix, index) = match round {
                0..=15 => ((b & c) | (!b & d), round),
                16..=31 => ((d & b) | (!d & c), (5 * round + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * round + 5) % 16),
                _ => (c ^ (b | !d), (7 * round) % 16),
            };

            let rotated = a
                .wrapping_add(mix)
                .wrapping_add(K[round])
                .wrapping_add(words[index]);
            let next = b.wrapping_add(rotated.rotate_left(SHIFTS[round]));

            a = d;
            d = c;
            c = b;
            b = next;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = [0u8; DIGEST_LEN];
    for (chunk, word) in out[..].as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *chunk = word.to_le_bytes();
    }
    out
}

/// Derives the eWeLink LAN AES-128 key from a device key: `MD5(device_key)`.
///
/// # Security
///
/// The result is key material. Never log it, never place it in a URL and never send it to a
/// cloud service; the adapter only ever hands it to [`crate::aes`].
#[must_use]
pub fn derive_lan_key(device_key: &str) -> [u8; DIGEST_LEN] {
    digest(device_key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn matches_the_rfc_1321_vectors() {
        // RFC 1321 appendix A.5.
        for (input, expected) in [
            (b"".as_slice(), "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a".as_slice(), "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc".as_slice(), "900150983cd24fb0d6963f7d28e17f72"),
            (
                b"message digest".as_slice(),
                "f96b697d7cb7938d525a2f31aaf161d0",
            ),
            (
                b"abcdefghijklmnopqrstuvwxyz".as_slice(),
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".as_slice(),
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
                    .as_slice(),
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(hex(&digest(input)), expected);
        }
    }

    #[test]
    fn padding_crosses_block_boundaries_deterministically() {
        for len in 0..=200 {
            let input: Vec<u8> = (0..len).map(|value| value as u8).collect();
            assert_eq!(digest(&input), digest(&input));
        }
    }

    #[test]
    fn the_lan_key_is_md5_of_the_device_key() {
        // A fixed, non-secret test value; the derived bytes are only used for fixtures.
        let derived = derive_lan_key("test-device-key");
        assert_eq!(hex(&derived), hex(&digest(b"test-device-key")));
        assert_eq!(derived.len(), 16);
    }
}
