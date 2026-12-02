//! Encrypted HAP-IP frame reader & writer (HAP R2 Section 6.5.2).
//!
//! Each encrypted HAP frame carries:
//! - 2-byte little-endian plaintext length (`AAD`, max `1024` bytes)
//! - `plaintext_len`-byte ChaCha20 ciphertext
//! - 16-byte Poly1305 authentication tag
//!
//! Nonces are 12 bytes: `[0, 0, 0, 0]` followed by a 64-bit little-endian frame counter
//! starting at 0 and incrementing by 1 per frame independently per direction
//! (HAP R2 Section 6.5.2 / Table 6-15).
//!
//! # Fail-closed framing
//!
//! A frame counter must never be reused with the same key: ChaCha20-Poly1305 nonce reuse
//! leaks the XOR of two plaintexts and lets an attacker forge the Poly1305 tag. This
//! module therefore treats *any* framing or authentication failure as fatal for the
//! session ([`SessionError::SessionFailed`]): the counter is left untouched when a frame
//! fails to authenticate, and the reader/writer refuses every later call, so no nonce can
//! ever be reused after an error.

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{
    chacha20_decrypt, chacha20_encrypt, hap_counter_nonce, CryptoError, SymmetricKey,
};

/// Maximum plaintext payload bytes per encrypted HAP frame (HAP R2 Section 6.5.2).
pub const MAX_HAP_FRAME_LEN: usize = 1024;

/// Poly1305 authentication tag size in bytes.
pub const HAP_AUTH_TAG_LEN: usize = 16;

/// Upper bound on the plaintext a single encrypted session may accumulate across frames
/// before one HTTP/1.1 request is complete.
///
/// A controller may split a request over several 1024-byte frames, so a per-frame cap is
/// not enough: without a cumulative cap an authenticated peer (or an attacker who can make
/// a controller forward bytes) can grow the reassembly buffer without bound. The HAP-IP
/// server owns the buffer and MUST enforce this limit on every session, failing the
/// connection closed once it is exceeded.
pub const MAX_SESSION_PLAINTEXT_BYTES: usize = 64 * 1024;

/// Errors occurring on an encrypted HAP frame stream.
#[derive(Debug, Error)]
pub enum SessionError {
    #[error("I/O error on HAP session: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid HAP frame length {0} (max {MAX_HAP_FRAME_LEN})")]
    FrameTooLarge(usize),

    /// A frame announced a zero-length plaintext. HAP R2 Section 6.5.2 frames always carry
    /// payload bytes; accepting an empty frame would let a peer spin the read loop without
    /// making progress.
    #[error("invalid HAP frame: zero-length plaintext")]
    EmptyFrame,

    #[error("HAP session frame counter exhausted")]
    NonceExhausted,

    #[error("HAP session plaintext budget exceeded (limit {limit} bytes)")]
    PlaintextBudgetExceeded { limit: usize },

    /// The session already failed. Every further read/write is refused so a frame counter
    /// can never be reused after an error.
    #[error("HAP session has failed closed and cannot be reused")]
    SessionFailed,

    #[error("HAP session AEAD error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Stateful HAP encrypted frame writer splitting arbitrary plaintext into <=1024-byte AEAD frames.
pub struct HapFrameWriter {
    key: SymmetricKey,
    counter: u64,
    failed: bool,
}

impl HapFrameWriter {
    pub fn new(key: SymmetricKey) -> Self {
        Self {
            key,
            counter: 0,
            failed: false,
        }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns `true` once the writer has failed closed and refuses further frames.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Encodes `plaintext` into one or more HAP encrypted frames (2-byte LE AAD + ciphertext + 16-byte tag).
    ///
    /// Empty `plaintext` produces no frame at all (HAP has no zero-length frame). On any
    /// error the writer fails closed: the counter is not advanced past the failing frame and
    /// [`HapFrameWriter::seal`] refuses every later call, so the failed frame's nonce is
    /// never reused.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        if self.failed {
            return Err(SessionError::SessionFailed);
        }
        if plaintext.is_empty() {
            return Ok(Vec::new());
        }
        let num_frames = plaintext.len().div_ceil(MAX_HAP_FRAME_LEN);
        let mut wire = Vec::with_capacity(plaintext.len() + num_frames * (2 + HAP_AUTH_TAG_LEN));

        for chunk in plaintext.chunks(MAX_HAP_FRAME_LEN) {
            let Some(next_counter) = self.counter.checked_add(1) else {
                self.failed = true;
                return Err(SessionError::NonceExhausted);
            };
            let nonce = hap_counter_nonce(self.counter);
            let aad = (chunk.len() as u16).to_le_bytes();
            match chacha20_encrypt(self.key.as_bytes(), &nonce, &aad, chunk) {
                Ok(ct_and_tag) => {
                    self.counter = next_counter;
                    wire.extend_from_slice(&aad);
                    wire.extend_from_slice(&ct_and_tag);
                }
                Err(err) => {
                    self.failed = true;
                    return Err(SessionError::Crypto(err));
                }
            }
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
            if let Err(err) = writer.write_all(&wire).await {
                self.failed = true;
                return Err(SessionError::Io(err));
            }
            if let Err(err) = writer.flush().await {
                self.failed = true;
                return Err(SessionError::Io(err));
            }
        }
        Ok(())
    }
}

/// Stateful HAP encrypted frame reader verifying and decrypting incoming AEAD frames.
pub struct HapFrameReader {
    key: SymmetricKey,
    counter: u64,
    failed: bool,
}

impl HapFrameReader {
    pub fn new(key: SymmetricKey) -> Self {
        Self {
            key,
            counter: 0,
            failed: false,
        }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns `true` once the reader has failed closed and refuses further frames.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Reads and decrypts a single HAP encrypted frame from `reader`.
    /// Returns `Ok(None)` on clean EOF before the 2-byte length header.
    ///
    /// A frame that fails authentication does **not** advance the counter; instead the
    /// reader fails closed so the same nonce can never be tried on a later frame.
    pub async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>, SessionError> {
        if self.failed {
            return Err(SessionError::SessionFailed);
        }

        let mut aad = [0u8; 2];
        match reader.read_exact(&mut aad).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => {
                self.failed = true;
                return Err(SessionError::Io(e));
            }
        }

        let plain_len = u16::from_le_bytes(aad) as usize;
        if plain_len == 0 {
            self.failed = true;
            return Err(SessionError::EmptyFrame);
        }
        if plain_len > MAX_HAP_FRAME_LEN {
            self.failed = true;
            return Err(SessionError::FrameTooLarge(plain_len));
        }

        let Some(next_counter) = self.counter.checked_add(1) else {
            self.failed = true;
            return Err(SessionError::NonceExhausted);
        };

        let mut ct_and_tag = vec![0u8; plain_len + HAP_AUTH_TAG_LEN];
        if let Err(err) = reader.read_exact(&mut ct_and_tag).await {
            self.failed = true;
            return Err(SessionError::Io(err));
        }

        let nonce = hap_counter_nonce(self.counter);
        let plaintext = match chacha20_decrypt(self.key.as_bytes(), &nonce, &aad, &ct_and_tag) {
            Ok(plaintext) => plaintext,
            Err(err) => {
                // Counter deliberately not advanced: the session is dead, so the nonce of
                // the rejected frame can never be reused.
                self.failed = true;
                return Err(SessionError::Crypto(err));
            }
        };

        self.counter = next_counter;
        Ok(Some(plaintext))
    }
}

/// Bounded accumulator for plaintext reassembled from several encrypted HAP frames.
///
/// The server owns one of these per session and feeds it every frame returned by
/// [`HapFrameReader::read_frame`], calling [`SessionPlaintextBudget::reset`] once a
/// complete HTTP/1.1 request has been consumed from the buffer. Exceeding
/// [`MAX_SESSION_PLAINTEXT_BYTES`] fails the session closed.
#[derive(Debug, Default)]
pub struct SessionPlaintextBudget {
    buffered: usize,
    exhausted: bool,
}

impl SessionPlaintextBudget {
    /// Creates an empty budget.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes currently accounted for in the reassembly buffer.
    pub fn buffered(&self) -> usize {
        self.buffered
    }

    /// Returns `true` once the budget has been exceeded; the session must be torn down.
    pub fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Accounts for `frame` bytes of newly decrypted plaintext.
    ///
    /// Fails with [`SessionError::PlaintextBudgetExceeded`] once the cumulative total would
    /// pass [`MAX_SESSION_PLAINTEXT_BYTES`]; the budget stays exhausted afterwards so a
    /// caller cannot keep accumulating.
    pub fn accumulate(&mut self, frame: &[u8]) -> Result<(), SessionError> {
        if self.exhausted {
            return Err(SessionError::PlaintextBudgetExceeded {
                limit: MAX_SESSION_PLAINTEXT_BYTES,
            });
        }
        let Some(total) = self.buffered.checked_add(frame.len()) else {
            self.exhausted = true;
            return Err(SessionError::PlaintextBudgetExceeded {
                limit: MAX_SESSION_PLAINTEXT_BYTES,
            });
        };
        if total > MAX_SESSION_PLAINTEXT_BYTES {
            self.exhausted = true;
            return Err(SessionError::PlaintextBudgetExceeded {
                limit: MAX_SESSION_PLAINTEXT_BYTES,
            });
        }
        self.buffered = total;
        Ok(())
    }

    /// Clears the accounted bytes after a complete request has been consumed.
    ///
    /// Does not clear an exhausted budget: once the cap is hit the session fails closed.
    pub fn reset(&mut self) {
        if !self.exhausted {
            self.buffered = 0;
        }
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
        assert!(matches!(
            err,
            SessionError::Crypto(CryptoError::AeadDecryptFailed)
        ));
    }

    /// A frame that fails authentication must not advance the counter, and the session must
    /// fail closed so the same nonce is never tried again.
    #[tokio::test]
    async fn counter_not_advanced_and_session_fails_closed_after_auth_error() {
        let key = SymmetricKey([0x33u8; 32]);
        let mut writer = HapFrameWriter::new(key.clone());
        let mut reader = HapFrameReader::new(key);

        let mut wire = writer.seal(b"first frame").unwrap();
        let second = writer.seal(b"second frame").unwrap();
        assert_eq!(writer.counter(), 2);

        // Corrupt the tag of the first frame only.
        let first_len = 2 + 11 + HAP_AUTH_TAG_LEN;
        wire[first_len - 1] ^= 0x80;
        wire.extend_from_slice(&second);

        let mut cursor = Cursor::new(wire);
        let err = reader.read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(
            err,
            SessionError::Crypto(CryptoError::AeadDecryptFailed)
        ));
        assert_eq!(
            reader.counter(),
            0,
            "counter must not advance on auth failure"
        );
        assert!(reader.is_failed());

        // Every later read is refused, so the rejected frame's nonce cannot be reused.
        let err = reader.read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, SessionError::SessionFailed));
        assert_eq!(reader.counter(), 0);
    }

    #[tokio::test]
    async fn zero_length_frame_is_rejected() {
        let key = SymmetricKey([0x11u8; 32]);
        let mut reader = HapFrameReader::new(key);

        // 2-byte AAD announcing 0 plaintext bytes followed by a 16-byte tag.
        let mut wire = Vec::new();
        wire.extend_from_slice(&0u16.to_le_bytes());
        wire.extend_from_slice(&[0u8; HAP_AUTH_TAG_LEN]);

        let mut cursor = Cursor::new(wire);
        let err = reader.read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, SessionError::EmptyFrame));
        assert_eq!(reader.counter(), 0);
        assert!(reader.is_failed());
        assert!(matches!(
            reader.read_frame(&mut cursor).await.unwrap_err(),
            SessionError::SessionFailed
        ));
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_without_advancing_counter() {
        let key = SymmetricKey([0x22u8; 32]);
        let mut reader = HapFrameReader::new(key);

        let mut wire = Vec::new();
        wire.extend_from_slice(&((MAX_HAP_FRAME_LEN + 1) as u16).to_le_bytes());
        wire.extend_from_slice(&[0u8; MAX_HAP_FRAME_LEN + 1 + HAP_AUTH_TAG_LEN]);

        let mut cursor = Cursor::new(wire);
        let err = reader.read_frame(&mut cursor).await.unwrap_err();
        assert!(matches!(err, SessionError::FrameTooLarge(_)));
        assert_eq!(reader.counter(), 0);
        assert!(reader.is_failed());
    }

    #[tokio::test]
    async fn writer_fails_closed_after_error() {
        let key = SymmetricKey([0x44u8; 32]);
        let mut writer = HapFrameWriter::new(key);
        writer.counter = u64::MAX;

        let err = writer.seal(b"payload").unwrap_err();
        assert!(matches!(err, SessionError::NonceExhausted));
        assert!(writer.is_failed());
        // The exhausted counter is not reused for another frame.
        assert!(matches!(
            writer.seal(b"payload").unwrap_err(),
            SessionError::SessionFailed
        ));
        assert_eq!(writer.counter(), u64::MAX);
    }

    #[tokio::test]
    async fn empty_plaintext_writes_no_frame() {
        let key = SymmetricKey([0x66u8; 32]);
        let mut writer = HapFrameWriter::new(key.clone());
        let mut reader = HapFrameReader::new(key);

        assert!(writer.seal(&[]).unwrap().is_empty());
        assert_eq!(writer.counter(), 0);

        // Nothing on the wire is a clean EOF, not an error.
        let mut cursor = Cursor::new(Vec::new());
        assert!(reader.read_frame(&mut cursor).await.unwrap().is_none());
        assert!(!reader.is_failed());
    }

    /// A session that keeps delivering frames without completing a request must fail closed
    /// once [`MAX_SESSION_PLAINTEXT_BYTES`] is reached.
    #[tokio::test]
    async fn plaintext_budget_fails_closed() {
        let key = SymmetricKey([0x88u8; 32]);
        let mut writer = HapFrameWriter::new(key.clone());
        let mut reader = HapFrameReader::new(key);
        let mut budget = SessionPlaintextBudget::new();

        let frame = vec![0xABu8; MAX_HAP_FRAME_LEN];
        let frames_needed = MAX_SESSION_PLAINTEXT_BYTES / MAX_HAP_FRAME_LEN;
        let mut wire = Vec::new();
        for _ in 0..frames_needed {
            wire.extend_from_slice(&writer.seal(&frame).unwrap());
        }
        // One more frame pushes the total past the cap.
        wire.extend_from_slice(&writer.seal(&frame).unwrap());

        let mut cursor = Cursor::new(wire);
        let mut result = Ok(());
        let mut consumed = 0usize;
        while result.is_ok() {
            let Some(plaintext) = reader.read_frame(&mut cursor).await.unwrap() else {
                break;
            };
            consumed += plaintext.len();
            result = budget.accumulate(&plaintext);
        }

        assert!(matches!(
            result,
            Err(SessionError::PlaintextBudgetExceeded { .. })
        ));
        assert!(budget.is_exhausted());
        assert_eq!(consumed, (frames_needed + 1) * MAX_HAP_FRAME_LEN);
        assert_eq!(budget.buffered(), MAX_SESSION_PLAINTEXT_BYTES);

        // Reset must not un-wedge an exhausted budget, and further frames stay refused.
        budget.reset();
        assert!(budget.is_exhausted());
        assert!(matches!(
            budget.accumulate(&frame),
            Err(SessionError::PlaintextBudgetExceeded { .. })
        ));
    }

    #[test]
    fn budget_resets_after_a_completed_request() {
        let mut budget = SessionPlaintextBudget::new();
        budget.accumulate(&[0u8; 1000]).unwrap();
        assert_eq!(budget.buffered(), 1000);
        budget.reset();
        assert_eq!(budget.buffered(), 0);
        assert!(!budget.is_exhausted());
        budget
            .accumulate(&vec![0u8; MAX_SESSION_PLAINTEXT_BYTES])
            .unwrap();
        assert_eq!(budget.buffered(), MAX_SESSION_PLAINTEXT_BYTES);
    }
}
