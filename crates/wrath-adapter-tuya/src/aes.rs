//! Pure AES-128 (FIPS 197) with ECB + PKCS#7 and AES-128-GCM (NIST SP 800-38D).
//!
//! Tuya's local protocol needs exactly three primitives, and this workspace deliberately ships
//! no AES crate, so they are implemented here from the published standards:
//!
//! | Primitive | Used by |
//! | --- | --- |
//! | AES-128-ECB with PKCS#7 padding | protocol 3.3 and 3.4 payload confidentiality |
//! | one raw AES-128-ECB block | protocol 3.4 session-key derivation |
//! | AES-128-GCM (12-byte nonce, 16-byte tag) | protocol 3.5 frames and its session-key derivation |
//!
//! Every function is a total function of its arguments: no I/O, no clock, no randomness, no
//! interior mutability and no `unsafe`. The S-box and its inverse are *computed* from the field
//! definition at compile time rather than pasted in as a literal table, so a transcription error
//! cannot produce a wrong-but-plausible cipher, and the known-answer tests below pin the result
//! against the vectors published with the standards.
//!
//! # Sources
//!
//! - FIPS 197, *Advanced Encryption Standard* (cipher definition, Appendix B and C.1 vectors):
//!   <https://doi.org/10.6028/NIST.FIPS.197>
//! - NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation* (ECB):
//!   <https://doi.org/10.6028/NIST.SP.800-38A>
//! - NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode*:
//!   <https://doi.org/10.6028/NIST.SP.800-38D>
//! - RFC 5652 §6.3 for the PKCS#7 padding every observed Tuya 3.3/3.4 payload carries:
//!   <https://www.rfc-editor.org/rfc/rfc5652#section-6.3>

use std::fmt;

use subtle::ConstantTimeEq;

/// AES block length in bytes.
pub const BLOCK_LEN: usize = 16;

/// AES-128 key length in bytes.
pub const KEY_LEN: usize = 16;

/// The only GCM nonce length this adapter accepts, which is also the length Tuya 3.5 uses.
pub const GCM_NONCE_LEN: usize = 12;

/// GCM authentication tag length in bytes.
pub const GCM_TAG_LEN: usize = 16;

/// Number of rounds for AES-128.
const ROUNDS: usize = 10;

/// Everything that can go wrong with one of this module's operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesError {
    /// An ECB stream must contain at least one whole block.
    EmptyCiphertext,
    /// An ECB stream length must be a non-zero multiple of [`BLOCK_LEN`].
    InvalidCiphertextLength {
        /// The rejected length in bytes.
        len: usize,
    },
    /// The decrypted final block did not carry a well-formed PKCS#7 trailer.
    InvalidPadding,
    /// GCM here only accepts a 96-bit nonce.
    InvalidNonceLength {
        /// The rejected nonce length in bytes.
        len: usize,
    },
    /// A GCM tag did not authenticate the ciphertext and associated data.
    AuthenticationFailed,
}

impl fmt::Display for AesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCiphertext => f.write_str("ciphertext is empty"),
            Self::InvalidCiphertextLength { len } => {
                write!(
                    f,
                    "ciphertext length {len} is not a multiple of {BLOCK_LEN}"
                )
            }
            Self::InvalidPadding => f.write_str("invalid PKCS#7 padding"),
            Self::InvalidNonceLength { len } => {
                write!(f, "nonce length {len} is not {GCM_NONCE_LEN} bytes")
            }
            Self::AuthenticationFailed => f.write_str("GCM tag verification failed"),
        }
    }
}

impl std::error::Error for AesError {}

/// Multiplication in GF(2^8) modulo the AES reduction polynomial `x^8 + x^4 + x^3 + x + 1`.
const fn gf_mul(left: u8, right: u8) -> u8 {
    let mut product = 0u8;
    let mut a = left;
    let mut b = right;
    let mut round = 0;
    while round < 8 {
        if b & 1 == 1 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        round += 1;
    }
    product
}

/// Multiplicative inverse in GF(2^8), with `0` mapped to `0` as the standard requires.
const fn gf_inverse(value: u8) -> u8 {
    if value == 0 {
        return 0;
    }
    // `value^254` is the inverse of a non-zero element of a field of order 256.
    let mut result = 1u8;
    let mut base = value;
    let mut exponent = 254u32;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

/// One S-box entry: the affine transform of the field inverse.
const fn sbox_entry(value: u8) -> u8 {
    let inverse = gf_inverse(value);
    let mut out = inverse;
    let mut shift = 1;
    while shift <= 4 {
        out ^= inverse.rotate_left(shift);
        shift += 1;
    }
    out ^ 0x63
}

const fn build_sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut index = 0;
    while index < 256 {
        table[index] = sbox_entry(index as u8);
        index += 1;
    }
    table
}

const fn build_inverse_sbox(sbox: &[u8; 256]) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut index = 0;
    while index < 256 {
        table[sbox[index] as usize] = index as u8;
        index += 1;
    }
    table
}

/// Forward AES S-box, computed at compile time.
const SBOX: [u8; 256] = build_sbox();

/// Inverse AES S-box, computed at compile time.
const INVERSE_SBOX: [u8; 256] = build_inverse_sbox(&SBOX);

/// An AES-128 key schedule: eleven 16-byte round keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aes128 {
    round_keys: [[u8; BLOCK_LEN]; ROUNDS + 1],
}

impl Aes128 {
    /// Expands a 128-bit key into its round keys.
    #[must_use]
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        let mut words = [[0u8; 4]; 4 * (ROUNDS + 1)];
        let mut index = 0;
        while index < 4 {
            words[index] = [
                key[4 * index],
                key[4 * index + 1],
                key[4 * index + 2],
                key[4 * index + 3],
            ];
            index += 1;
        }

        let mut rcon = 1u8;
        let mut word = 4;
        while word < words.len() {
            let mut temp = words[word - 1];
            if word % 4 == 0 {
                temp = [temp[1], temp[2], temp[3], temp[0]];
                let mut byte = 0;
                while byte < 4 {
                    temp[byte] = SBOX[temp[byte] as usize];
                    byte += 1;
                }
                temp[0] ^= rcon;
                rcon = gf_mul(rcon, 2);
            }
            let previous = words[word - 4];
            words[word] = [
                previous[0] ^ temp[0],
                previous[1] ^ temp[1],
                previous[2] ^ temp[2],
                previous[3] ^ temp[3],
            ];
            word += 1;
        }

        let mut round_keys = [[0u8; BLOCK_LEN]; ROUNDS + 1];
        let mut round = 0;
        while round <= ROUNDS {
            let mut column = 0;
            while column < 4 {
                let mut byte = 0;
                while byte < 4 {
                    round_keys[round][4 * column + byte] = words[4 * round + column][byte];
                    byte += 1;
                }
                column += 1;
            }
            round += 1;
        }

        Self { round_keys }
    }

    /// Encrypts one block.
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut state = *block;
        xor_into(&mut state, &self.round_keys[0]);
        let mut round = 1;
        while round < ROUNDS {
            substitute(&mut state, &SBOX);
            shift_rows(&mut state);
            mix_columns(&mut state);
            xor_into(&mut state, &self.round_keys[round]);
            round += 1;
        }
        substitute(&mut state, &SBOX);
        shift_rows(&mut state);
        xor_into(&mut state, &self.round_keys[ROUNDS]);
        state
    }

    /// Decrypts one block.
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut state = *block;
        xor_into(&mut state, &self.round_keys[ROUNDS]);
        let mut round = ROUNDS;
        while round > 1 {
            inverse_shift_rows(&mut state);
            substitute(&mut state, &INVERSE_SBOX);
            xor_into(&mut state, &self.round_keys[round - 1]);
            inverse_mix_columns(&mut state);
            round -= 1;
        }
        inverse_shift_rows(&mut state);
        substitute(&mut state, &INVERSE_SBOX);
        xor_into(&mut state, &self.round_keys[0]);
        state
    }
}

fn xor_into(state: &mut [u8; BLOCK_LEN], key: &[u8; BLOCK_LEN]) {
    let mut index = 0;
    while index < BLOCK_LEN {
        state[index] ^= key[index];
        index += 1;
    }
}

fn substitute(state: &mut [u8; BLOCK_LEN], table: &[u8; 256]) {
    let mut index = 0;
    while index < BLOCK_LEN {
        state[index] = table[state[index] as usize];
        index += 1;
    }
}

/// Rotates row `r` left by `r` positions (the state is column-major: byte `4c + r`).
fn shift_rows(state: &mut [u8; BLOCK_LEN]) {
    let source = *state;
    let mut column = 0;
    while column < 4 {
        let mut row = 0;
        while row < 4 {
            state[4 * column + row] = source[4 * ((column + row) % 4) + row];
            row += 1;
        }
        column += 1;
    }
}

fn inverse_shift_rows(state: &mut [u8; BLOCK_LEN]) {
    let source = *state;
    let mut column = 0;
    while column < 4 {
        let mut row = 0;
        while row < 4 {
            state[4 * column + row] = source[4 * ((column + 4 - row) % 4) + row];
            row += 1;
        }
        column += 1;
    }
}

fn mix_columns(state: &mut [u8; BLOCK_LEN]) {
    let mut column = 0;
    while column < 4 {
        let s0 = state[4 * column];
        let s1 = state[4 * column + 1];
        let s2 = state[4 * column + 2];
        let s3 = state[4 * column + 3];
        state[4 * column] = gf_mul(2, s0) ^ gf_mul(3, s1) ^ s2 ^ s3;
        state[4 * column + 1] = s0 ^ gf_mul(2, s1) ^ gf_mul(3, s2) ^ s3;
        state[4 * column + 2] = s0 ^ s1 ^ gf_mul(2, s2) ^ gf_mul(3, s3);
        state[4 * column + 3] = gf_mul(3, s0) ^ s1 ^ s2 ^ gf_mul(2, s3);
        column += 1;
    }
}

fn inverse_mix_columns(state: &mut [u8; BLOCK_LEN]) {
    let mut column = 0;
    while column < 4 {
        let s0 = state[4 * column];
        let s1 = state[4 * column + 1];
        let s2 = state[4 * column + 2];
        let s3 = state[4 * column + 3];
        state[4 * column] = gf_mul(14, s0) ^ gf_mul(11, s1) ^ gf_mul(13, s2) ^ gf_mul(9, s3);
        state[4 * column + 1] = gf_mul(9, s0) ^ gf_mul(14, s1) ^ gf_mul(11, s2) ^ gf_mul(13, s3);
        state[4 * column + 2] = gf_mul(13, s0) ^ gf_mul(9, s1) ^ gf_mul(14, s2) ^ gf_mul(11, s3);
        state[4 * column + 3] = gf_mul(11, s0) ^ gf_mul(13, s1) ^ gf_mul(9, s2) ^ gf_mul(14, s3);
        column += 1;
    }
}

/// Encrypts one block with AES-128-ECB and no padding.
///
/// Protocol 3.4 derives its session key by encrypting the XOR of the two nonces as a single
/// block, so an unpadded primitive is needed alongside the padded stream functions.
#[must_use]
pub fn ecb_encrypt_block(key: &[u8; KEY_LEN], block: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    Aes128::new(key).encrypt_block(block)
}

/// Encrypts `plaintext` with AES-128-ECB and PKCS#7 padding.
///
/// The output is always a whole number of blocks and never empty, because PKCS#7 always appends
/// between one and [`BLOCK_LEN`] bytes.
#[must_use]
pub fn ecb_encrypt_padded(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(key);
    let padding = BLOCK_LEN - (plaintext.len() % BLOCK_LEN);
    let mut padded = Vec::with_capacity(plaintext.len() + padding);
    padded.extend_from_slice(plaintext);
    let mut byte = 0;
    while byte < padding {
        padded.push(padding as u8);
        byte += 1;
    }

    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks(BLOCK_LEN) {
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(chunk);
        out.extend_from_slice(&cipher.encrypt_block(&block));
    }
    out
}

/// Decrypts an AES-128-ECB stream produced by [`ecb_encrypt_padded`].
///
/// # Errors
///
/// [`AesError::EmptyCiphertext`] or [`AesError::InvalidCiphertextLength`] when the stream is not
/// a whole number of blocks, and [`AesError::InvalidPadding`] when the recovered trailer is not a
/// well-formed PKCS#7 padding.
pub fn ecb_decrypt_padded(key: &[u8; KEY_LEN], ciphertext: &[u8]) -> Result<Vec<u8>, AesError> {
    if ciphertext.is_empty() {
        return Err(AesError::EmptyCiphertext);
    }
    if !ciphertext.len().is_multiple_of(BLOCK_LEN) {
        return Err(AesError::InvalidCiphertextLength {
            len: ciphertext.len(),
        });
    }

    let cipher = Aes128::new(key);
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(BLOCK_LEN) {
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(chunk);
        out.extend_from_slice(&cipher.decrypt_block(&block));
    }

    let padding = usize::from(out[out.len() - 1]);
    if padding == 0 || padding > BLOCK_LEN || padding > out.len() {
        return Err(AesError::InvalidPadding);
    }
    let start = out.len() - padding;
    if out[start..]
        .iter()
        .any(|byte| usize::from(*byte) != padding)
    {
        return Err(AesError::InvalidPadding);
    }
    out.truncate(start);
    Ok(out)
}

/// Multiplication in GF(2^128) as GHASH defines it.
fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    let mut index = 0u32;
    while index < 128 {
        let bit = 127 - index;
        if (x >> bit) & 1 == 1 {
            z ^= v;
        }
        let lowest = v & 1;
        v >>= 1;
        if lowest == 1 {
            v ^= 0xE1u128 << 120;
        }
        index += 1;
    }
    z
}

/// GHASH over the associated data and the ciphertext, including the bit-length block.
fn ghash(hash_subkey: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y = 0u128;
    for chunk in [aad, ciphertext] {
        let mut offset = 0;
        while offset < chunk.len() {
            let end = (offset + BLOCK_LEN).min(chunk.len());
            let mut block = [0u8; BLOCK_LEN];
            block[..end - offset].copy_from_slice(&chunk[offset..end]);
            y = ghash_mul(y ^ u128::from_be_bytes(block), hash_subkey);
            offset = end;
        }
    }
    let lengths = (((aad.len() as u128) * 8) << 64) | ((ciphertext.len() as u128) * 8);
    ghash_mul(y ^ lengths, hash_subkey)
}

fn nonce_array(nonce: &[u8]) -> Result<[u8; GCM_NONCE_LEN], AesError> {
    if nonce.len() != GCM_NONCE_LEN {
        return Err(AesError::InvalidNonceLength { len: nonce.len() });
    }
    let mut out = [0u8; GCM_NONCE_LEN];
    out.copy_from_slice(nonce);
    Ok(out)
}

fn counter_block(nonce: &[u8; GCM_NONCE_LEN], counter: u32) -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    block[..GCM_NONCE_LEN].copy_from_slice(nonce);
    block[GCM_NONCE_LEN..].copy_from_slice(&counter.to_be_bytes());
    block
}

/// Encrypts `plaintext` with AES-128-GCM.
///
/// Returns the ciphertext and the 16-byte tag. The nonce must be [`GCM_NONCE_LEN`] bytes and must
/// never repeat under one key; the shell draws it from the operating system CSPRNG.
///
/// # Errors
///
/// [`AesError::InvalidNonceLength`] for any other nonce length.
pub fn gcm_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; GCM_TAG_LEN]), AesError> {
    let nonce = nonce_array(nonce)?;
    let cipher = Aes128::new(key);
    let hash_subkey = u128::from_be_bytes(cipher.encrypt_block(&[0u8; BLOCK_LEN]));
    let j0 = counter_block(&nonce, 1);

    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let mut counter = 1u32;
    for chunk in plaintext.chunks(BLOCK_LEN) {
        counter = counter.wrapping_add(1);
        let keystream = cipher.encrypt_block(&counter_block(&nonce, counter));
        for (index, byte) in chunk.iter().enumerate() {
            ciphertext.push(byte ^ keystream[index]);
        }
    }

    let state = ghash(hash_subkey, aad, &ciphertext);
    let mask = u128::from_be_bytes(cipher.encrypt_block(&j0));
    Ok((ciphertext, (state ^ mask).to_be_bytes()))
}

/// Decrypts an AES-128-GCM ciphertext and verifies its tag in constant time.
///
/// # Errors
///
/// [`AesError::InvalidNonceLength`] for a nonce that is not 96 bits, and
/// [`AesError::AuthenticationFailed`] when the tag does not cover the ciphertext and associated
/// data. A failed tag yields no plaintext at all.
pub fn gcm_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, AesError> {
    let nonce = nonce_array(nonce)?;
    if tag.len() != GCM_TAG_LEN {
        return Err(AesError::AuthenticationFailed);
    }
    let cipher = Aes128::new(key);
    let hash_subkey = u128::from_be_bytes(cipher.encrypt_block(&[0u8; BLOCK_LEN]));
    let j0 = counter_block(&nonce, 1);

    let state = ghash(hash_subkey, aad, ciphertext);
    let mask = u128::from_be_bytes(cipher.encrypt_block(&j0));
    let expected = (state ^ mask).to_be_bytes();
    if expected.ct_eq(tag).unwrap_u8() != 1 {
        return Err(AesError::AuthenticationFailed);
    }

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut counter = 1u32;
    for chunk in ciphertext.chunks(BLOCK_LEN) {
        counter = counter.wrapping_add(1);
        let keystream = cipher.encrypt_block(&counter_block(&nonce, counter));
        for (index, byte) in chunk.iter().enumerate() {
            plaintext.push(byte ^ keystream[index]);
        }
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_from_hex(hex: &str) -> [u8; KEY_LEN] {
        let mut key = [0u8; KEY_LEN];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("hex byte");
        }
        key
    }

    fn bytes_from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("hex byte"))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn the_sbox_matches_the_published_entries() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x01], 0x7c);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        for index in 0..256 {
            assert_eq!(INVERSE_SBOX[SBOX[index] as usize] as usize, index);
        }
    }

    #[test]
    fn encrypts_the_fips_197_appendix_b_vector() {
        let key = key_from_hex("2b7e151628aed2a6abf7158809cf4f3c");
        let block = bytes_from_hex("3243f6a8885a308d313198a2e0370734");
        let mut input = [0u8; BLOCK_LEN];
        input.copy_from_slice(&block);
        assert_eq!(
            hex(&Aes128::new(&key).encrypt_block(&input)),
            "3925841d02dc09fbdc118597196a0b32"
        );
    }

    #[test]
    fn encrypts_and_decrypts_the_fips_197_appendix_c1_vector() {
        let key = key_from_hex("000102030405060708090a0b0c0d0e0f");
        let block = bytes_from_hex("00112233445566778899aabbccddeeff");
        let mut input = [0u8; BLOCK_LEN];
        input.copy_from_slice(&block);

        let cipher = Aes128::new(&key);
        let encrypted = cipher.encrypt_block(&input);
        assert_eq!(hex(&encrypted), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(cipher.decrypt_block(&encrypted), input);
    }

    #[test]
    fn the_zero_key_hash_subkey_matches_the_published_value() {
        // H = E(K, 0^128) is the value every GCM specification quotes for the all-zero key.
        let hash_subkey = Aes128::new(&[0u8; KEY_LEN]).encrypt_block(&[0u8; BLOCK_LEN]);
        assert_eq!(hex(&hash_subkey), "66e94bd4ef8a2c3b884cfa59ca342b2e");
    }

    #[test]
    fn ecb_padding_is_always_added_and_always_removed() {
        let key = key_from_hex("000102030405060708090a0b0c0d0e0f");
        for len in 0..=(2 * BLOCK_LEN + 3) {
            let plaintext: Vec<u8> = (0..len).map(|value| value as u8).collect();
            let ciphertext = ecb_encrypt_padded(&key, &plaintext);
            assert_eq!(ciphertext.len() % BLOCK_LEN, 0);
            assert!(ciphertext.len() > plaintext.len());
            assert_eq!(ecb_decrypt_padded(&key, &ciphertext).unwrap(), plaintext);
        }
    }

    #[test]
    fn ecb_rejects_a_malformed_stream() {
        let key = [7u8; KEY_LEN];
        assert_eq!(
            ecb_decrypt_padded(&key, &[]),
            Err(AesError::EmptyCiphertext)
        );
        assert_eq!(
            ecb_decrypt_padded(&key, &[0u8; 17]),
            Err(AesError::InvalidCiphertextLength { len: 17 })
        );

        let mut forged = ecb_encrypt_padded(&key, b"x");
        forged[BLOCK_LEN - 1] ^= 0xff;
        assert_eq!(
            ecb_decrypt_padded(&key, &forged),
            Err(AesError::InvalidPadding)
        );
    }

    #[test]
    fn a_raw_block_ignores_padding() {
        let key = key_from_hex("000102030405060708090a0b0c0d0e0f");
        let block = [0xa5u8; BLOCK_LEN];
        let encrypted = ecb_encrypt_block(&key, &block);
        assert_eq!(Aes128::new(&key).decrypt_block(&encrypted), block);
    }

    #[test]
    fn gcm_matches_the_published_test_case_1() {
        let (ciphertext, tag) = gcm_seal(&[0u8; KEY_LEN], &[0u8; GCM_NONCE_LEN], &[], &[]).unwrap();
        assert!(ciphertext.is_empty());
        assert_eq!(hex(&tag), "58e2fccefa7e3061367f1d57a4e7455a");
    }

    #[test]
    fn gcm_matches_the_published_test_case_2() {
        let (ciphertext, tag) = gcm_seal(
            &[0u8; KEY_LEN],
            &[0u8; GCM_NONCE_LEN],
            &[],
            &[0u8; BLOCK_LEN],
        )
        .unwrap();
        assert_eq!(hex(&ciphertext), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex(&tag), "ab6e47d42cec13bdf53a67b21257bddf");
    }

    #[test]
    fn gcm_matches_the_published_test_cases_3_to_5() {
        let key = key_from_hex("feffe9928665731c6d6a8f9467308308");
        let nonce = bytes_from_hex("cafebabefacedbaddecaf888");
        let aad = bytes_from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let short = bytes_from_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut long = short.clone();
        long.extend_from_slice(&bytes_from_hex("1aafd255"));

        let (ciphertext, tag) = gcm_seal(&key, &nonce, &[], &long).unwrap();
        assert_eq!(
            hex(&ciphertext),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
        );
        assert_eq!(hex(&tag), "4d5c2af327cd64a62cf35abd2ba6fab4");

        let (ciphertext, tag) = gcm_seal(&key, &nonce, &aad, &short).unwrap();
        assert_eq!(
            hex(&ciphertext),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        );
        assert_eq!(hex(&tag), "5bc94fbc3221a5db94fae95ae7121a47");

        let (ciphertext, tag) = gcm_seal(&key, &nonce, &aad, &long).unwrap();
        assert_eq!(hex(&tag), "da80ce830cfda02da2a218a1744f4c76");
        assert_eq!(ciphertext.len(), long.len());
    }

    #[test]
    fn gcm_authenticates_the_associated_data_of_a_tuya_frame_header() {
        let key = key_from_hex("0102030405060708090a0b0c0d0e0f10");
        let nonce = bytes_from_hex("aabbccddeeff001122334455");
        let aad = bytes_from_hex("000000000000002a0000000d00000074");
        let plaintext = bytes_from_hex("00112233445566778899aabbccddeeff");

        let (ciphertext, tag) = gcm_seal(&key, &nonce, &aad, &plaintext).unwrap();
        assert_eq!(hex(&ciphertext), "852dd1eb5b1db60362d3dc530f08a053");
        assert_eq!(hex(&tag), "4f8de07ab38330163238d7e1953d04aa");

        assert_eq!(
            gcm_open(&key, &nonce, &aad, &ciphertext, &tag).unwrap(),
            plaintext
        );
        // A different header, ciphertext or tag must all fail closed.
        let mut tampered_aad = aad.clone();
        tampered_aad[5] ^= 0x01;
        assert_eq!(
            gcm_open(&key, &nonce, &tampered_aad, &ciphertext, &tag),
            Err(AesError::AuthenticationFailed)
        );
        let mut tampered_ciphertext = ciphertext.clone();
        tampered_ciphertext[0] ^= 0x01;
        assert_eq!(
            gcm_open(&key, &nonce, &aad, &tampered_ciphertext, &tag),
            Err(AesError::AuthenticationFailed)
        );
        let mut tampered_tag = tag;
        tampered_tag[0] ^= 0x01;
        assert_eq!(
            gcm_open(&key, &nonce, &aad, &ciphertext, &tampered_tag),
            Err(AesError::AuthenticationFailed)
        );
    }

    #[test]
    fn gcm_refuses_a_nonce_that_is_not_96_bits() {
        let key = [1u8; KEY_LEN];
        assert_eq!(
            gcm_seal(&key, &[0u8; 8], &[], b"x"),
            Err(AesError::InvalidNonceLength { len: 8 })
        );
        assert_eq!(
            gcm_open(&key, &[0u8; 16], &[], b"", &[0u8; GCM_TAG_LEN]),
            Err(AesError::InvalidNonceLength { len: 16 })
        );
    }

    #[test]
    fn gcm_round_trips_every_length_that_a_frame_can_carry() {
        let key = [3u8; KEY_LEN];
        let nonce = [4u8; GCM_NONCE_LEN];
        let aad = [5u8; 14];
        for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 511] {
            let plaintext: Vec<u8> = (0..len).map(|value| value as u8).collect();
            let (ciphertext, tag) = gcm_seal(&key, &nonce, &aad, &plaintext).unwrap();
            assert_eq!(ciphertext.len(), plaintext.len());
            assert_eq!(
                gcm_open(&key, &nonce, &aad, &ciphertext, &tag).unwrap(),
                plaintext
            );
        }
    }

    #[test]
    fn encryption_is_deterministic_for_equal_inputs() {
        let key = key_from_hex("0f0e0d0c0b0a09080706050403020100");
        let first = ecb_encrypt_padded(&key, b"{\"dps\":{\"1\":true}}");
        let second = ecb_encrypt_padded(&key, b"{\"dps\":{\"1\":true}}");
        assert_eq!(first, second);
    }
}
