//! Encrypted HAP-IP frame reader & writer (HAP R2 Section 6.5.2).
//!
//! Each encrypted HAP frame carries:
//! - 2-byte little-endian plaintext length (`AAD`, max `1024` bytes)
//! - `plaintext_len`-byte ChaCha20 ciphertext
//! - 16-byte Poly1305 authentication tag
//!
//! Nonces are 12 bytes: `[0, 0, 0, 0]` followed by a 64-bit little-endian frame counter
//! starting at 0 and incrementing by 1 per frame independently per direction.

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{chacha20_decrypt, chacha20_encrypt, hap_counter_nonce, CryptoError, SymmetricKey};

/// Maximum plaintext payload bytes per encrypted HAP frame (HAP R2 Section 6.5.2).
pub const MAX_HAP_FRAME_LEN: usize = 1024;

/// Poly1305 authentication tag size in bytes.
pub const HAP_AUTH_TAG_LEN: usize = 16;

/// Errors occurring on an encrypted HAP frame stream.
#[derive(Debug, Error)]
pub enum SessionError {
    #[error("I/O error on HAP session: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid HAP frame length {0} (max {MAX_HAP_FRAME_LEN})")]
    FrameTooLarge(usize),

    #[error("HAP session frame counter exhausted")]
    NonceExhausted,

    #[error("HAP session AEAD error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Stateful HAP encrypted frame writer splitting arbitrary plaintext into <=1024-byte AEAD frames.
pub struct HapFrameWriter {
    key: SymmetricKey,
    counter: u64,
}

impl HapFrameWriter {
    pub fn new(key: SymmetricKey) -> Self {
        Self { key, counter: 0 }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Encodes `plaintext` into one or more HAP encrypted frames (2-byte LE AAD + ciphertext + 16-byte tag).
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        if plaintext.is_empty() {
            return Ok(Vec::new());
        }
        let num_frames = plaintext.len().div_ceil(MAX_HAP_FRAME_LEN);
        let mut wire = Vec::with_capacity(plaintext.len() + num_frames * (2 + HAP_AUTH_TAG_LEN));

        for chunk in plaintext.chunks(MAX_HAP_FRAME_LEN) {
            let nonce = hap_counter_nonce(self.counter);
            self.counter = self
                .counter
                .checked_add(1)
                .ok_or(SessionError::NonceExhausted)?;
            let aad = (chunk.len() as u16).to_le_bytes();
            let ct_and_tag = chacha20_encrypt(self.key.as_bytes(), &nonce, &aad, chunk)?;
            wire.extend_from_slice(&aad);
            wire.extend_from_slice(&ct_and_tag);
        }

        Ok(wire)
    }

    /// Encrypts and writes all frames for `plaintext` to `writer` and flushes.
    pub async fn write_encrypted<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        plaintext: &[u8],
    ) -> Result<(), SessionError> {
        let wire = self.seal(plaintext)?;
        if !wire.is_empty() {
            writer.write_all(&wire).await?;
            writer.flush().await?;
        }
        Ok(())
    }
}

/// Stateful HAP encrypted frame reader verifying and decrypting incoming AEAD frames.
pub struct HapFrameReader {
    key: SymmetricKey,
    counter: u64,
}

impl HapFrameReader {
    pub fn new(key: SymmetricKey) -> Self {
        Self { key, counter: 0 }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Reads and decrypts a single HAP encrypted frame from `reader`.
    /// Returns `Ok(None)` on clean EOF before the 2-byte length header.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>, SessionError> {
        let mut aad = [0u8; 2];
        match reader.read_exact(&mut aad).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(SessionError::Io(e)),
        }

        let plain_len = u16::from_le_bytes(aad) as usize;
        if plain_len > MAX_HAP_FRAME_LEN {
            return Err(SessionError::FrameTooLarge(plain_len));
        }

        let mut ct_and_tag = vec![0u8; plain_len + HAP_AUTH_TAG_LEN];
        reader.read_exact(&mut ct_and_tag).await?;

        let nonce = hap_counter_nonce(self.counter);
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(SessionError::NonceExhausted)?;

        let plaintext = chacha20_decrypt(self.key.as_bytes(), &nonce, &aad, &ct_and_tag)?;
        Ok(Some(plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn multi_frame_encrypt_decrypt_roundtrip() {
        let key = SymmetricKey([0x7Au8; 32]);
        let mut writer = HapFrameWriter::new(key.clone());
        let mut reader = HapFrameReader::new(key);

        // 2500 bytes -> 1024 + 1024 + 452 = 3 HAP frames
        let payload: Vec<u8> = (0..2500).map(|i| (i % 256) as u8).collect();
        let wire = writer.seal(&payload).unwrap();
        assert_eq!(writer.counter(), 3);
        assert_eq!(wire.len(), 2500 + 3 * (2 + HAP_AUTH_TAG_LEN));

        let mut cursor = Cursor::new(wire);
        let mut recovered = Vec::new();
        while let Some(chunk) = reader.read_frame(&mut cursor).await.unwrap() {
            recovered.extend_from_slice(&chunk);
        }
        assert_eq!(reader.counter(), 3);
        assert_eq!(recovered, payload);
    }

    #[tokio::test]
    async fn rejects_tampered_frame_aad_or_tag() {
        let key = SymmetricKey([0x55u8; 32]);
        let mut writer = HapFrameWriter::new(key.clone());
        let mut reader = HapFrameReader::new(key);

        let mut wire = writer.seal(b"secret homekit payload").unwrap();
        wire[10] ^= 0x01;

        let mut cursor = Cursor::new(wire);
        let err = reader.read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, SessionError::Crypto(CryptoError::AeadDecryptFailed)));
    }
}
