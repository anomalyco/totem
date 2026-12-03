//! Pure AES-128 block cipher and ECB mode with PKCS#7 padding.
//!
//! The Midea LAN protocol versions 2 and 3 differ mainly in what happens above the four-byte
//! appliance header: version 3 carries a plaintext body, version 2 seals the body with
//! AES-128-ECB under a per-device key. This module is the whole cryptographic primitive, written
//! from the FIPS-197 specification:
//!
//! - FIPS-197, *Advanced Encryption Standard (AES)*:
//!   <https://csrc.nist.gov/pubs/fips/197/final>
//! - RFC 5652 §6.3, *PKCS #7 padding*: <https://www.rfc-editor.org/rfc/rfc5652#section-6.3>
//!
//! Every function here is a pure function of its arguments. There is no key store, no random
//! source, no clock and no allocation beyond the output vector the caller asks for. Key material
//! arrives as a fixed-size array and never leaves the caller's value.
//!
//! # Scope
//!
//! Only AES-128 (16-byte key, 10 rounds) is implemented, because that is the only width the
//! Midea v2 payload uses. ECB is used without an IV, exactly as the protocol requires; this is
//! safe here only because every plaintext begins with a 16-byte per-device token, so identical
//! field blocks in different messages do not produce identical ciphertext blocks.

#![allow(clippy::needless_range_loop)]

use std::fmt;

/// AES block size in bytes.
pub const BLOCK_BYTES: usize = 16;

/// AES-128 key size in bytes.
pub const KEY_BYTES: usize = 16;

/// Number of AES-128 rounds.
const ROUNDS: usize = 10;

/// The forward S-box from FIPS-197 Figure 7.
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// The inverse S-box from FIPS-197 Figure 14.
const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

/// The round constants from FIPS-197 §5.2.
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Everything that can go wrong encrypting or decrypting a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesError {
    /// A key was not exactly [`KEY_BYTES`] long.
    InvalidKeyLength,
    /// A ciphertext was empty or not a whole number of blocks.
    InvalidCiphertextLength,
    /// The PKCS#7 padding was absent or malformed.
    InvalidPadding,
}

impl fmt::Display for AesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength => write!(f, "AES-128 key must be exactly {KEY_BYTES} bytes"),
            Self::InvalidCiphertextLength => {
                f.write_str("ciphertext must be a non-empty multiple of 16 bytes")
            }
            Self::InvalidPadding => f.write_str("ciphertext carries invalid PKCS#7 padding"),
        }
    }
}

impl std::error::Error for AesError {}

/// An AES-128 key schedule.
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u8; BLOCK_BYTES]; ROUNDS + 1],
}

impl fmt::Debug for Aes128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes128")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Aes128 {
    /// Expands a 16-byte key into eleven round keys.
    #[must_use]
    pub fn new(key: &[u8; KEY_BYTES]) -> Self {
        let mut words = [0u8; 4 * 4 * (ROUNDS + 1)];
        words[..KEY_BYTES].copy_from_slice(key);

        for index in 4..(4 * (ROUNDS + 1)) {
            let previous = index - 1;
            let mut temp = [
                words[previous * 4],
                words[previous * 4 + 1],
                words[previous * 4 + 2],
                words[previous * 4 + 3],
            ];
            if index % 4 == 0 {
                temp.rotate_left(1);
                for byte in &mut temp {
                    *byte = SBOX[*byte as usize];
                }
                temp[0] ^= RCON[index / 4 - 1];
            }
            let back = index - 4;
            for offset in 0..4 {
                words[index * 4 + offset] = words[back * 4 + offset] ^ temp[offset];
            }
        }

        let mut round_keys = [[0u8; BLOCK_BYTES]; ROUNDS + 1];
        for (round, chunk) in words.as_chunks::<BLOCK_BYTES>().0.iter().enumerate() {
            round_keys[round].copy_from_slice(chunk);
        }
        Self { round_keys }
    }

    /// Encrypts one 16-byte block.
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut state = *block;
        add_round_key(&mut state, &self.round_keys[0]);
        for round in 1..ROUNDS {
            sub_bytes(&mut state);
            shift_rows(&mut state);
            mix_columns(&mut state);
            add_round_key(&mut state, &self.round_keys[round]);
        }
        sub_bytes(&mut state);
        shift_rows(&mut state);
        add_round_key(&mut state, &self.round_keys[ROUNDS]);
        state
    }

    /// Decrypts one 16-byte block.
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut state = *block;
        add_round_key(&mut state, &self.round_keys[ROUNDS]);
        for round in (1..ROUNDS).rev() {
            inv_shift_rows(&mut state);
            inv_sub_bytes(&mut state);
            add_round_key(&mut state, &self.round_keys[round]);
            inv_mix_columns(&mut state);
        }
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, &self.round_keys[0]);
        state
    }
}

/// Encrypts `plaintext` in ECB mode with PKCS#7 padding.
///
/// The output is always a whole number of blocks and is always longer than the input.
#[must_use]
pub fn ecb_encrypt_padded(key: &[u8; KEY_BYTES], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key);
    let padding = BLOCK_BYTES - (plaintext.len() % BLOCK_BYTES);
    let mut out = Vec::with_capacity(plaintext.len() + padding);
    out.extend_from_slice(plaintext);
    out.extend(std::iter::repeat_n(padding as u8, padding));
    for chunk in out.as_chunks_mut::<BLOCK_BYTES>().0 {
        let mut block = [0u8; BLOCK_BYTES];
        block.copy_from_slice(chunk);
        chunk.copy_from_slice(&cipher.encrypt_block(&block));
    }
    out
}

/// Decrypts an ECB ciphertext and removes its PKCS#7 padding.
///
/// # Errors
///
/// [`AesError::InvalidCiphertextLength`] when the input is empty or not block-aligned, and
/// [`AesError::InvalidPadding`] when the final block's padding is not well formed.
pub fn ecb_decrypt_padded(key: &[u8; KEY_BYTES], ciphertext: &[u8]) -> Result<Vec<u8>, AesError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_BYTES) {
        return Err(AesError::InvalidCiphertextLength);
    }
    let cipher = Aes128::new(key);
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.as_chunks::<BLOCK_BYTES>().0 {
        out.extend_from_slice(&cipher.decrypt_block(chunk));
    }
    let padding = *out.last().ok_or(AesError::InvalidPadding)? as usize;
    if padding == 0 || padding > BLOCK_BYTES || padding > out.len() {
        return Err(AesError::InvalidPadding);
    }
    let split = out.len() - padding;
    if out[split..].iter().any(|byte| *byte as usize != padding) {
        return Err(AesError::InvalidPadding);
    }
    out.truncate(split);
    Ok(out)
}

/// Compares two byte strings without an early exit.
///
/// Used to check the per-device token inside a decrypted Midea body. The comparison time depends
/// only on the length, never on where the first difference is.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Doubles a byte in GF(2^8) modulo the AES polynomial.
fn xtime(byte: u8) -> u8 {
    (byte << 1) ^ (((byte >> 7) & 1) * 0x1b)
}

fn mul(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0u8;
    while right != 0 {
        if right & 1 != 0 {
            product ^= left;
        }
        left = xtime(left);
        right >>= 1;
    }
    product
}

fn add_round_key(state: &mut [u8; BLOCK_BYTES], key: &[u8; BLOCK_BYTES]) {
    for (byte, key_byte) in state.iter_mut().zip(key.iter()) {
        *byte ^= key_byte;
    }
}

fn sub_bytes(state: &mut [u8; BLOCK_BYTES]) {
    for byte in state.iter_mut() {
        *byte = SBOX[*byte as usize];
    }
}

fn inv_sub_bytes(state: &mut [u8; BLOCK_BYTES]) {
    for byte in state.iter_mut() {
        *byte = INV_SBOX[*byte as usize];
    }
}

fn shift_rows(state: &mut [u8; BLOCK_BYTES]) {
    let source = *state;
    for column in 0..4 {
        state[4 * column] = source[4 * column];
        state[1 + 4 * column] = source[1 + 4 * ((column + 1) % 4)];
        state[2 + 4 * column] = source[2 + 4 * ((column + 2) % 4)];
        state[3 + 4 * column] = source[3 + 4 * ((column + 3) % 4)];
    }
}

fn inv_shift_rows(state: &mut [u8; BLOCK_BYTES]) {
    let source = *state;
    for column in 0..4 {
        state[4 * column] = source[4 * column];
        state[1 + 4 * column] = source[1 + 4 * ((column + 3) % 4)];
        state[2 + 4 * column] = source[2 + 4 * ((column + 2) % 4)];
        state[3 + 4 * column] = source[3 + 4 * ((column + 1) % 4)];
    }
}

fn mix_columns(state: &mut [u8; BLOCK_BYTES]) {
    for column in 0..4 {
        let index = column * 4;
        let a0 = state[index];
        let a1 = state[index + 1];
        let a2 = state[index + 2];
        let a3 = state[index + 3];
        state[index] = mul(a0, 2) ^ mul(a1, 3) ^ a2 ^ a3;
        state[index + 1] = a0 ^ mul(a1, 2) ^ mul(a2, 3) ^ a3;
        state[index + 2] = a0 ^ a1 ^ mul(a2, 2) ^ mul(a3, 3);
        state[index + 3] = mul(a0, 3) ^ a1 ^ a2 ^ mul(a3, 2);
    }
}

fn inv_mix_columns(state: &mut [u8; BLOCK_BYTES]) {
    for column in 0..4 {
        let index = column * 4;
        let a0 = state[index];
        let a1 = state[index + 1];
        let a2 = state[index + 2];
        let a3 = state[index + 3];
        state[index] = mul(a0, 14) ^ mul(a1, 11) ^ mul(a2, 13) ^ mul(a3, 9);
        state[index + 1] = mul(a0, 9) ^ mul(a1, 14) ^ mul(a2, 11) ^ mul(a3, 13);
        state[index + 2] = mul(a0, 13) ^ mul(a1, 9) ^ mul(a2, 14) ^ mul(a3, 11);
        state[index + 3] = mul(a0, 11) ^ mul(a1, 13) ^ mul(a2, 9) ^ mul(a3, 14);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(encoded: &str) -> Vec<u8> {
        let digits: Vec<u8> = encoded
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        digits
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let text = std::str::from_utf8(pair).expect("hex digits");
                u8::from_str_radix(text, 16).expect("valid hex")
            })
            .collect()
    }

    #[test]
    fn fips_197_encrypts_and_decrypts_the_known_vector() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .expect("16-byte key");
        let plaintext: [u8; 16] = hex("00112233445566778899aabbccddeeff")
            .try_into()
            .expect("16-byte block");
        let expected = hex("69c4e0d86a7b0430d8cdb78070b4c55a");

        let cipher = Aes128::new(&key);
        assert_eq!(cipher.encrypt_block(&plaintext).to_vec(), expected);
        assert_eq!(
            cipher
                .decrypt_block(&cipher.encrypt_block(&plaintext))
                .to_vec(),
            plaintext.to_vec()
        );
    }

    #[test]
    fn ecb_round_trips_and_pads_every_length() {
        let key = [7u8; 16];
        for length in 0..64 {
            let plaintext: Vec<u8> = (0..length).map(|index| index as u8).collect();
            let ciphertext = ecb_encrypt_padded(&key, &plaintext);
            assert_eq!(ciphertext.len() % BLOCK_BYTES, 0);
            assert!(ciphertext.len() > plaintext.len());
            assert_eq!(ecb_decrypt_padded(&key, &ciphertext).unwrap(), plaintext);
        }
    }

    #[test]
    fn ecb_rejects_short_or_misaligned_ciphertext() {
        let key = [1u8; 16];
        assert_eq!(
            ecb_decrypt_padded(&key, &[]),
            Err(AesError::InvalidCiphertextLength)
        );
        assert_eq!(
            ecb_decrypt_padded(&key, &[0u8; 15]),
            Err(AesError::InvalidCiphertextLength)
        );
    }

    #[test]
    fn ecb_rejects_broken_padding() {
        let key = [3u8; 16];
        let mut ciphertext = ecb_encrypt_padded(&key, b"hello");
        *ciphertext.last_mut().expect("non-empty") ^= 0x01;
        assert_eq!(
            ecb_decrypt_padded(&key, &ciphertext),
            Err(AesError::InvalidPadding)
        );
    }

    #[test]
    fn constant_time_comparison_is_exact() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
    }
}
