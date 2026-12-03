//! Pure SHA-1 (FIPS 180-4), used only where the KLAP v2 protocol mandates it.
//!
//! KLAP v2 derives its authentication hash as `SHA-256(SHA-1(username) ‖ SHA-1(password))`. The
//! workspace ships `sha2` (the SHA-2 family) but no SHA-1 crate, and adding a dependency for one
//! legacy digest would break this crate's "no new dependencies" rule, so SHA-1 is implemented
//! here from the published standard.
//!
//! **This is not a security choice.** SHA-1 is collision-broken and is used here only because the
//! device protocol fixes it; nothing in this crate relies on it for integrity, and the session
//! itself is keyed by SHA-256 derivations and authenticated by a SHA-256 signature.
//!
//! The implementation is a total function of its input: no I/O, no clock, no state.
//!
//! # Sources
//!
//! - FIPS 180-4, *Secure Hash Standard*: <https://doi.org/10.6028/NIST.FIPS.180-4> (algorithm and
//!   the "abc" / empty-string / 448-bit example vectors used in the tests below).

/// Length of a SHA-1 digest, in bytes.
pub const DIGEST_LEN: usize = 20;

/// Size of one SHA-1 compression block, in bytes.
const BLOCK_LEN: usize = 64;

/// The four round constants of FIPS 180-4 §4.2.1.
const K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

/// Computes the SHA-1 digest of `data`.
#[must_use]
pub fn digest(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];

    let mut padded = Vec::with_capacity(data.len() + BLOCK_LEN + 8);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % BLOCK_LEN != BLOCK_LEN - 8 {
        padded.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks(BLOCK_LEN) {
        let mut words = [0u32; 80];
        for (index, word) in block.chunks(4).enumerate() {
            words[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (index, word) in words.iter().enumerate() {
            let (mixed, constant) = match index / 20 {
                0 => ((b & c) | (!b & d), K[0]),
                1 => (b ^ c ^ d, K[1]),
                2 => ((b & c) | (b & d) | (c & d), K[2]),
                _ => (b ^ c ^ d, K[3]),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(mixed)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    let mut out = [0u8; DIGEST_LEN];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn matches_the_fips_180_4_vectors() {
        assert_eq!(
            hex(&digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex(&digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn matches_the_long_message_vector() {
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&digest(&million_a)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn handles_block_boundaries() {
        // 55 and 56 bytes straddle the padding boundary; 64 is exactly one block.
        for len in [54usize, 55, 56, 63, 64, 65, 119, 120] {
            let data = vec![b'x'; len];
            assert_eq!(digest(&data).len(), DIGEST_LEN);
        }
        assert_ne!(digest(&[0u8; 55]), digest(&[0u8; 56]));
    }
}
