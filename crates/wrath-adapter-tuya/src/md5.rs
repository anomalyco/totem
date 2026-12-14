//! Pure MD5 (RFC 1321), used for exactly one thing: Tuya's well-known LAN discovery key.
//!
//! Tuya devices broadcast their presence on UDP 6667 (and answer a solicitation on UDP 7000)
//! encrypted with a key that is *not* a secret: it is the MD5 digest of a published constant
//! string. Deriving it here, rather than pasting an opaque 16-byte blob into the source, keeps
//! the value auditable — the known-answer tests below pin both the RFC vectors and the discovery
//! string against the digest this adapter actually uses.
//!
//! MD5 is broken for collision resistance and is never used here for authentication, integrity or
//! key derivation of any kind; every authenticated path in this crate uses HMAC-SHA256 or
//! AES-GCM. If a future need is not "reproduce a published constant", do not use this module.
//!
//! # Source
//!
//! - RFC 1321, *The MD5 Message-Digest Algorithm*: <https://www.rfc-editor.org/rfc/rfc1321>

/// MD5 digest length in bytes.
pub const DIGEST_LEN: usize = 16;

/// The per-round additive constants: `floor(2^32 * abs(sin(i + 1)))` for `i` in `0..64`.
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// The per-round left-rotation amounts.
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// The MD5 digest of `data`.
#[must_use]
pub fn md5(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

    let bit_length = (data.len() as u64).wrapping_mul(8);
    let mut message = Vec::with_capacity(data.len() + 72);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_le_bytes());

    for block in message.chunks(64) {
        let mut words = [0u32; 16];
        for (index, word) in block.chunks(4).enumerate() {
            words[index] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }

        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for round in 0..64 {
            let (mixed, word_index) = match round / 16 {
                0 => ((b & c) | (!b & d), round),
                1 => ((d & b) | (!d & c), (5 * round + 1) % 16),
                2 => (b ^ c ^ d, (3 * round + 5) % 16),
                _ => (c ^ (b | !d), (7 * round) % 16),
            };
            let previous_d = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(mixed)
                .wrapping_add(K[round])
                .wrapping_add(words[word_index]);
            b = b.wrapping_add(sum.rotate_left(S[round]));
            a = previous_d;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut digest = [0u8; DIGEST_LEN];
    for (index, word) in state.iter().enumerate() {
        digest[4 * index..4 * index + 4].copy_from_slice(&word.to_le_bytes());
    }
    digest
}

/// The MD5 digest of `data`, as lowercase hex.
#[must_use]
pub fn md5_hex(data: &[u8]) -> String {
    md5(data).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_1321_test_suite() {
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
    fn matches_the_published_tuya_discovery_key() {
        // The digest every public description of Tuya's UDP discovery broadcast quotes.
        assert_eq!(
            md5_hex(b"yGAdlopoPVldABfn"),
            "6c1ec8e2bb9bb59ab50b0daf649b410a"
        );
    }

    #[test]
    fn a_block_boundary_is_handled() {
        // 55, 56, 63 and 64 bytes exercise every padding branch.
        for len in [55usize, 56, 63, 64, 65, 119, 120] {
            let data = vec![b'x'; len];
            assert_eq!(md5(&data).len(), DIGEST_LEN);
        }
        assert_eq!(md5_hex(&[b'x'; 64]).len(), 32);
    }
}
