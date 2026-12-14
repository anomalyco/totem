//! Pure SHA-1, used only to derive a WebSocket `Sec-WebSocket-Accept` value.
//!
//! The WebSocket opening handshake (RFC 6455 §4.2.2) requires the server to prove it understood
//! the client's `Sec-WebSocket-Key` by returning `base64(SHA-1(key + GUID))`. That is the only
//! place this crate needs a hash, and it needs the *legacy* SHA-1 the RFC names — not a
//! collision-resistant one — so this module implements the algorithm from its specification
//! rather than pulling a crypto dependency into a crate whose pure core must stay a function of
//! values.
//!
//! SHA-1 is **not** used here for anything security-sensitive: the accept value is a
//! cache-poisoning guard, not an authentication token.
//!
//! # Sources
//!
//! - FIPS 180-4, *Secure Hash Standard* (SHA-1): <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf>
//! - RFC 6455 §4.2.2 (the handshake accept value):
//!   <https://www.rfc-editor.org/rfc/rfc6455#section-4.2.2>

/// Length of a SHA-1 digest, in bytes.
pub const DIGEST_LEN: usize = 20;

/// SHA-1 compression block length, in bytes.
const BLOCK_LEN: usize = 64;

/// Initial hash value `H0..H4` from FIPS 180-4 §5.3.1.
const INITIAL_STATE: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

/// Computes the SHA-1 digest of `data`.
///
/// # Panics
///
/// Never: the padding loop is bounded by [`BLOCK_LEN`] and every block is exactly
/// [`BLOCK_LEN`] bytes, so the four-byte reads below are always in bounds.
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut state = INITIAL_STATE;

    // Message padding: a single 0x80 bit, zeros up to 56 bytes modulo 64, then the message
    // length in bits as a 64-bit big-endian integer.
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + BLOCK_LEN + 8);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % BLOCK_LEN != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks(BLOCK_LEN) {
        let mut schedule = [0u32; 80];
        for (index, word) in block.chunks(4).enumerate() {
            schedule[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..80 {
            schedule[index] = (schedule[index - 3]
                ^ schedule[index - 8]
                ^ schedule[index - 14]
                ^ schedule[index - 16])
                .rotate_left(1);
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];

        for (index, word) in schedule.iter().enumerate() {
            let (mix, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(mix)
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

    let mut digest = [0u8; DIGEST_LEN];
    for (index, word) in state.iter().enumerate() {
        let start = index * 4;
        digest[start..start + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(digest: &[u8]) -> String {
        let mut out = String::with_capacity(digest.len() * 2);
        for byte in digest {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    #[test]
    fn matches_the_published_empty_and_abc_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn matches_the_published_multi_block_vector() {
        let message = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            hex(&sha1(message)),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn pads_exactly_at_a_block_boundary() {
        // 55 bytes fits one block after padding; 56 bytes forces a second block. Both branches of
        // the 56-mod-64 rule must produce a full digest.
        let fifty_five = vec![b'a'; 55];
        let fifty_six = vec![b'a'; 56];
        assert_eq!(sha1(&fifty_five).len(), DIGEST_LEN);
        assert_eq!(sha1(&fifty_six).len(), DIGEST_LEN);
        assert_ne!(sha1(&fifty_five), sha1(&fifty_six));
        assert_eq!(hex(&sha1(&fifty_six)).len(), DIGEST_LEN * 2);
    }

    #[test]
    fn a_long_message_is_deterministic() {
        let message = vec![0x5Au8; 4096];
        assert_eq!(sha1(&message), sha1(&message));
    }
}
