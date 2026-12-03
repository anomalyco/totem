//! Pure AES-128 (FIPS 197) with CBC mode and PKCS#7 padding.
//!
//! Tapo's KLAP v2 session framing is AES-128-CBC, and this workspace deliberately ships no AES
//! crate, so the cipher is implemented here from the published standard rather than added as a
//! new dependency. Everything in this module is a total function of its arguments: no I/O, no
//! clock, no randomness, no interior mutability, no `unsafe`.
//!
//! The S-box and its inverse are *computed* from the field definition at compile time instead of
//! being pasted in as literal tables, so a transcription error cannot silently produce a
//! wrong-but-plausible cipher. The known-answer tests below then check the result against the
//! vectors published with the standard.
//!
//! # Sources
//!
//! - FIPS 197, *Advanced Encryption Standard*:
//!   <https://doi.org/10.6028/NIST.FIPS.197> (cipher definition, Appendix B and C.1 vectors).
//! - NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation*:
//!   <https://doi.org/10.6028/NIST.SP.800-38A> (CBC definition, Appendix F.2.1 vectors).
//! - RFC 5652 §6.3 for PKCS#7 padding as used by every KLAP implementation observed.

use std::fmt;

/// AES block length in bytes.
pub const BLOCK_LEN: usize = 16;

/// AES-128 key length in bytes.
pub const KEY_LEN: usize = 16;

/// Number of rounds for AES-128.
const ROUNDS: usize = 10;

/// Everything that can go wrong decrypting a CBC stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesError {
    /// A CBC stream must contain at least one whole block.
    EmptyCiphertext,
    /// A CBC stream length must be a non-zero multiple of [`BLOCK_LEN`].
    InvalidCiphertextLength {
        /// The rejected length in bytes.
        len: usize,
    },
    /// The decrypted final block did not carry a well-formed PKCS#7 padding.
    InvalidPadding,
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
        }
    }
}

impl std::error::Error for AesError {}

/// Multiplication in GF(2^8) modulo the AES reduction polynomial `x^8 + x^4 + x^3 + x + 1`.
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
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
const fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 is the inverse of a non-zero element of a field of order 256.
    let mut result = 1u8;
    let mut base = a;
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
const fn sbox_entry(x: u8) -> u8 {
    let inverse = gf_inv(x);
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

const fn build_inv_sbox(sbox: &[u8; 256]) -> [u8; 256] {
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
const INV_SBOX: [u8; 256] = build_inv_sbox(&SBOX);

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

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        xor_in_place(block, &self.round_keys[0]);
        let mut round = 1;
        while round < ROUNDS {
            sub_bytes(block, &SBOX);
            shift_rows(block);
            mix_columns(block);
            xor_in_place(block, &self.round_keys[round]);
            round += 1;
        }
        sub_bytes(block, &SBOX);
        shift_rows(block);
        xor_in_place(block, &self.round_keys[ROUNDS]);
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        xor_in_place(block, &self.round_keys[ROUNDS]);
        let mut round = ROUNDS;
        while round > 1 {
            inv_shift_rows(block);
            sub_bytes(block, &INV_SBOX);
            xor_in_place(block, &self.round_keys[round - 1]);
            inv_mix_columns(block);
            round -= 1;
        }
        inv_shift_rows(block);
        sub_bytes(block, &INV_SBOX);
        xor_in_place(block, &self.round_keys[0]);
    }
}

fn xor_in_place(block: &mut [u8; BLOCK_LEN], key: &[u8; BLOCK_LEN]) {
    let mut index = 0;
    while index < BLOCK_LEN {
        block[index] ^= key[index];
        index += 1;
    }
}

fn sub_bytes(block: &mut [u8; BLOCK_LEN], table: &[u8; 256]) {
    let mut index = 0;
    while index < BLOCK_LEN {
        block[index] = table[block[index] as usize];
        index += 1;
    }
}

/// Rotates row `r` left by `r` positions (state is column-major: byte `4c + r`).
fn shift_rows(block: &mut [u8; BLOCK_LEN]) {
    let source = *block;
    let mut column = 0;
    while column < 4 {
        let mut row = 0;
        while row < 4 {
            block[4 * column + row] = source[4 * ((column + row) % 4) + row];
            row += 1;
        }
        column += 1;
    }
}

fn inv_shift_rows(block: &mut [u8; BLOCK_LEN]) {
    let source = *block;
    let mut column = 0;
    while column < 4 {
        let mut row = 0;
        while row < 4 {
            block[4 * column + row] = source[4 * ((column + 4 - row) % 4) + row];
            row += 1;
        }
        column += 1;
    }
}

fn mix_columns(block: &mut [u8; BLOCK_LEN]) {
    let mut column = 0;
    while column < 4 {
        let s0 = block[4 * column];
        let s1 = block[4 * column + 1];
        let s2 = block[4 * column + 2];
        let s3 = block[4 * column + 3];
        block[4 * column] = gf_mul(2, s0) ^ gf_mul(3, s1) ^ s2 ^ s3;
        block[4 * column + 1] = s0 ^ gf_mul(2, s1) ^ gf_mul(3, s2) ^ s3;
        block[4 * column + 2] = s0 ^ s1 ^ gf_mul(2, s2) ^ gf_mul(3, s3);
        block[4 * column + 3] = gf_mul(3, s0) ^ s1 ^ s2 ^ gf_mul(2, s3);
        column += 1;
    }
}

fn inv_mix_columns(block: &mut [u8; BLOCK_LEN]) {
    let mut column = 0;
    while column < 4 {
        let s0 = block[4 * column];
        let s1 = block[4 * column + 1];
        let s2 = block[4 * column + 2];
        let s3 = block[4 * column + 3];
        block[4 * column] = gf_mul(14, s0) ^ gf_mul(11, s1) ^ gf_mul(13, s2) ^ gf_mul(9, s3);
        block[4 * column + 1] = gf_mul(9, s0) ^ gf_mul(14, s1) ^ gf_mul(11, s2) ^ gf_mul(13, s3);
        block[4 * column + 2] = gf_mul(13, s0) ^ gf_mul(9, s1) ^ gf_mul(14, s2) ^ gf_mul(11, s3);
        block[4 * column + 3] = gf_mul(11, s0) ^ gf_mul(13, s1) ^ gf_mul(9, s2) ^ gf_mul(14, s3);
        column += 1;
    }
}

/// Encrypts `plaintext` with AES-128-CBC and PKCS#7 padding.
///
/// The output is always a whole number of blocks and is never empty, because PKCS#7 always
/// appends between one and [`BLOCK_LEN`] bytes.
#[must_use]
pub fn cbc_encrypt(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], plaintext: &[u8]) -> Vec<u8> {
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
    let mut previous = *iv;
    for chunk in padded.chunks(BLOCK_LEN) {
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(chunk);
        xor_in_place(&mut block, &previous);
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        previous = block;
    }
    out
}

/// Decrypts an AES-128-CBC stream produced by [`cbc_encrypt`].
///
/// # Errors
///
/// [`AesError::EmptyCiphertext`] or [`AesError::InvalidCiphertextLength`] when the stream is not
/// a whole number of blocks, and [`AesError::InvalidPadding`] when the recovered padding is not
/// a well-formed PKCS#7 trailer.
pub fn cbc_decrypt(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AesError> {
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
    let mut previous = *iv;
    for chunk in ciphertext.chunks(BLOCK_LEN) {
        let mut block = [0u8; BLOCK_LEN];
        block.copy_from_slice(chunk);
        let cipher_block = block;
        cipher.decrypt_block(&mut block);
        xor_in_place(&mut block, &previous);
        out.extend_from_slice(&block);
        previous = cipher_block;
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

    fn block_from_hex(hex: &str) -> [u8; BLOCK_LEN] {
        let mut block = [0u8; BLOCK_LEN];
        for (index, byte) in block.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("hex byte");
        }
        block
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn sbox_matches_the_published_table_entries() {
        // A handful of entries from FIPS 197 Figure 7.
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x01], 0x7c);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        for index in 0..256 {
            assert_eq!(INV_SBOX[SBOX[index] as usize] as usize, index);
        }
    }

    #[test]
    fn encrypts_the_fips_197_appendix_b_vector() {
        let key = key_from_hex("2b7e151628aed2a6abf7158809cf4f3c");
        let mut block = block_from_hex("3243f6a8885a308d313198a2e0370734");
        Aes128::new(&key).encrypt_block(&mut block);
        assert_eq!(hex(&block), "3925841d02dc09fbdc118597196a0b32");
    }

    #[test]
    fn encrypts_the_fips_197_appendix_c1_vector() {
        let key = key_from_hex("000102030405060708090a0b0c0d0e0f");
        let mut block = block_from_hex("00112233445566778899aabbccddeeff");
        let cipher = Aes128::new(&key);
        cipher.encrypt_block(&mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");

        cipher.decrypt_block(&mut block);
        assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn cbc_matches_the_sp_800_38a_vectors() {
        let key = key_from_hex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = block_from_hex("000102030405060708090a0b0c0d0e0f");
        let plaintext = [
            block_from_hex("6bc1bee22e409f96e93d7e117393172a"),
            block_from_hex("ae2d8a571e03ac9c9eb76fac45af8e51"),
        ]
        .concat();

        let ciphertext = cbc_encrypt(&key, &iv, &plaintext);
        assert_eq!(
            hex(&ciphertext[..BLOCK_LEN]),
            "7649abac8119b246cee98e9b12e9197d"
        );
        assert_eq!(
            hex(&ciphertext[BLOCK_LEN..2 * BLOCK_LEN]),
            "5086cb9b507219ee95db113a917678b2"
        );
        assert_eq!(cbc_decrypt(&key, &iv, &ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn padding_is_always_added_and_always_removed() {
        let key = key_from_hex("000102030405060708090a0b0c0d0e0f");
        let iv = [0u8; BLOCK_LEN];
        for len in 0..=(2 * BLOCK_LEN + 3) {
            let plaintext: Vec<u8> = (0..len).map(|value| value as u8).collect();
            let ciphertext = cbc_encrypt(&key, &iv, &plaintext);
            assert_eq!(ciphertext.len() % BLOCK_LEN, 0);
            assert!(ciphertext.len() > plaintext.len());
            assert_eq!(cbc_decrypt(&key, &iv, &ciphertext).unwrap(), plaintext);
        }
    }

    #[test]
    fn rejects_malformed_ciphertext() {
        let key = [7u8; KEY_LEN];
        let iv = [9u8; BLOCK_LEN];
        assert_eq!(cbc_decrypt(&key, &iv, &[]), Err(AesError::EmptyCiphertext));
        assert_eq!(
            cbc_decrypt(&key, &iv, &[0u8; 17]),
            Err(AesError::InvalidCiphertextLength { len: 17 })
        );

        // A whole-block stream whose plaintext ends in a byte that is not a valid trailer.
        let mut forged = cbc_encrypt(&key, &iv, b"x");
        forged[BLOCK_LEN - 1] ^= 0xff;
        assert_eq!(
            cbc_decrypt(&key, &iv, &forged),
            Err(AesError::InvalidPadding)
        );
    }

    #[test]
    fn encryption_is_deterministic_for_equal_inputs() {
        let key = key_from_hex("0f0e0d0c0b0a09080706050403020100");
        let iv = block_from_hex("101112131415161718191a1b1c1d1e1f");
        let first = cbc_encrypt(&key, &iv, b"{\"method\":\"get_device_info\"}");
        let second = cbc_encrypt(&key, &iv, b"{\"method\":\"get_device_info\"}");
        assert_eq!(first, second);
    }
}
