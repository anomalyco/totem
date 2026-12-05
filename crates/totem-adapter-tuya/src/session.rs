//! Pure session layer: protocol revisions, keys, negotiation and per-revision payload sealing.
//!
//! This module turns "a command, a sequence number and a JSON document" into the exact bytes a
//! Tuya device expects, and the exact bytes a device sends back into a return code plus a JSON
//! document. It is the only place that knows how the three supported revisions differ:
//!
//! | | 3.3 | 3.4 | 3.5 |
//! | --- | --- | --- |
//! | frame | [`crate::frame`] legacy + CRC-32 | legacy + HMAC-SHA256 | modern + AES-GCM tag |
//! | payload key | the static local key | the negotiated session key | the negotiated session key |
//! | version header | clear, in front of the ciphertext | inside the ciphertext | inside the ciphertext |
//! | session negotiation | none | 3-way, payloads AES-ECB under the local key | 3-way, frames AES-GCM under the local key |
//! | session key | — | `AES-ECB(local_key, client_nonce XOR device_nonce)` | first 16 ciphertext bytes of `AES-GCM(local_key, iv = client_nonce[..12], client_nonce XOR device_nonce)` |
//!
//! Nothing here holds a key: a caller passes one in. The shell obtains the local key from the
//! vault and never writes it to a log line, and the codec never sees it at all.
//!
//! # What is verified and what is inferred
//!
//! Verified against the public protocol reference: the frame layouts, the command identifiers, the
//! negotiation message order and proofs, both session-key derivations, the version-header skip
//! list, and that protocol 3.5 authenticates the header fields as associated data
//! (<https://github.com/jasonacox/tinytuya/blob/master/PROTOCOL.md>).
//!
//! Inferred, and therefore configurable rather than assumed:
//!
//! - which integrity field a protocol 3.4 *negotiation* frame carries. No public description
//!   states it, and the session key that authenticates ordinary 3.4 frames does not exist yet, so
//!   [`NegotiationIntegrity`] lets a deployment choose CRC-32 or an HMAC under the local key.
//! - whether a pushed protocol 3.3 `STATUS` frame carries its return code. Some firmware omits
//!   it, so [`open_frame`] tries both readings and keeps the one that decodes.
//!
//! # Sources
//!
//! - <https://github.com/jasonacox/tinytuya/blob/master/PROTOCOL.md>
//! - <https://github.com/luukvisser/tuya-lan>

use std::fmt;

use subtle::ConstantTimeEq;

use crate::aes::{self, AesError};
use crate::frame::{self, FrameError, FrameKind, Integrity, Retcode};

/// Length of a Tuya local key in bytes.
pub const LOCAL_KEY_LEN: usize = 16;

/// Length of a negotiation nonce in bytes.
pub const NONCE_LEN: usize = 16;

/// Length of the version (or source) header a payload may carry, in bytes.
pub const VERSION_HEADER_LEN: usize = 15;

/// Length of a protocol 3.5 per-packet IV in bytes.
pub const IV_LEN: usize = 12;

/// Length of the HMAC-SHA256 proof a negotiation message carries, in bytes.
pub const PROOF_LEN: usize = 32;

/// The three local protocol revisions this adapter speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TuyaVersion {
    /// Protocol 3.3: legacy frames, CRC-32, AES-128-ECB under the static local key.
    V33,
    /// Protocol 3.4: legacy frames, HMAC-SHA256, AES-128-ECB under a negotiated session key.
    V34,
    /// Protocol 3.5: modern frames, AES-128-GCM under a negotiated session key.
    V35,
}

impl TuyaVersion {
    /// Every revision, in ascending order.
    pub const ALL: [TuyaVersion; 3] = [TuyaVersion::V33, TuyaVersion::V34, TuyaVersion::V35];

    /// The revision as it appears on the wire and in configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V33 => "3.3",
            Self::V34 => "3.4",
            Self::V35 => "3.5",
        }
    }

    /// Parses a revision string, accepting `3.3`, `3.4` and `3.5`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "3.3" => Some(Self::V33),
            "3.4" => Some(Self::V34),
            "3.5" => Some(Self::V35),
            _ => None,
        }
    }

    /// Whether a session key must be negotiated before any data command.
    #[must_use]
    pub fn requires_session_key(self) -> bool {
        !matches!(self, Self::V33)
    }

    /// The 15-byte version header: the ASCII revision followed by twelve zero bytes.
    #[must_use]
    pub fn version_header(self) -> [u8; VERSION_HEADER_LEN] {
        let mut header = [0u8; VERSION_HEADER_LEN];
        let text = self.as_str().as_bytes();
        header[..text.len()].copy_from_slice(text);
        header
    }
}

impl fmt::Display for TuyaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Everything that can go wrong sealing, opening or negotiating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// The frame did not decode or did not authenticate.
    Frame(FrameError),
    /// A cipher operation failed.
    Aes(AesError),
    /// A negotiation reply arrived for a different command than expected.
    WrongCommand {
        /// The command the caller expected.
        expected: u32,
        /// The command the frame carried.
        actual: u32,
    },
    /// A negotiation payload was not the length the protocol fixes.
    BadPayloadLength {
        /// The length the protocol requires.
        expected: usize,
        /// The length that arrived.
        actual: usize,
    },
    /// A negotiation proof did not verify under the local key.
    ProofMismatch,
    /// The revision needs a session key and none has been negotiated.
    NoSessionKey,
    /// A protocol 3.5 frame needs a per-packet IV and none was supplied.
    MissingIv,
    /// The revision has no session-key negotiation at all.
    NegotiationUnsupported,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "{err}"),
            Self::Aes(err) => write!(f, "{err}"),
            Self::WrongCommand { expected, actual } => write!(
                f,
                "expected command {expected:#04x} but the frame carried {actual:#04x}"
            ),
            Self::BadPayloadLength { expected, actual } => {
                write!(f, "expected a {expected}-byte payload, got {actual}")
            }
            Self::ProofMismatch => f.write_str("the device's negotiation proof did not verify"),
            Self::NoSessionKey => f.write_str("no session key has been negotiated"),
            Self::MissingIv => f.write_str("a protocol 3.5 frame needs a 12-byte IV"),
            Self::NegotiationUnsupported => {
                f.write_str("this protocol revision has no session-key negotiation")
            }
        }
    }
}

impl std::error::Error for SessionError {}

impl From<FrameError> for SessionError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<AesError> for SessionError {
    fn from(err: AesError) -> Self {
        Self::Aes(err)
    }
}

/// The keys one connection uses.
///
/// The local key is the device's static secret and only ever authenticates the negotiation; every
/// data frame on a 3.4 or 3.5 connection uses the negotiated session key instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionKeys {
    /// The device's static local key.
    pub local_key: [u8; LOCAL_KEY_LEN],
    /// The negotiated session key, once negotiation has succeeded.
    pub session_key: Option<[u8; LOCAL_KEY_LEN]>,
}

impl SessionKeys {
    /// Keys with no negotiated session key yet.
    #[must_use]
    pub fn new(local_key: [u8; LOCAL_KEY_LEN]) -> Self {
        Self {
            local_key,
            session_key: None,
        }
    }

    /// Keys with a negotiated session key.
    #[must_use]
    pub fn with_session_key(
        local_key: [u8; LOCAL_KEY_LEN],
        session_key: [u8; LOCAL_KEY_LEN],
    ) -> Self {
        Self {
            local_key,
            session_key: Some(session_key),
        }
    }

    /// The key data frames are sealed under: the session key when there is one, else the local key.
    #[must_use]
    pub fn payload_key(&self) -> [u8; LOCAL_KEY_LEN] {
        self.session_key.unwrap_or(self.local_key)
    }
}

/// Which integrity field a protocol 3.4 negotiation frame carries.
///
/// Public descriptions agree that the three negotiation payloads are AES-ECB under the local key
/// and use ordinary legacy framing, but none states which integrity field that framing carries,
/// and the session key that authenticates ordinary 3.4 frames does not exist yet. Both readings
/// are therefore supported and a deployment picks one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NegotiationIntegrity {
    /// A CRC-32, as protocol 3.3 frames carry.
    #[default]
    Crc32,
    /// An HMAC-SHA256 under the local key.
    HmacLocalKey,
}

/// One opened frame: its return code and its JSON payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The frame sequence number.
    pub sequence: u32,
    /// The frame command.
    pub command: u32,
    /// The device's return code; `0` when the frame carried none.
    pub retcode: u32,
    /// The payload with any return code and version header removed.
    pub payload: Vec<u8>,
}

/// Parses a sealed local key.
///
/// The key a device shows is 16 characters (Tuya's developer site and the usual tools print it
/// that way), and those characters are the AES key itself. A vault entry may hold that text, the
/// same 16 bytes written as 32 hexadecimal digits, or a JSON object with a `local_key` member
/// holding either, so a person can seal the value they were shown without reformatting it.
#[must_use]
pub fn parse_local_key(raw: &str) -> Option<[u8; LOCAL_KEY_LEN]> {
    let raw = raw.trim();
    // Only an object is a sealed document: a key of 16 digits also reads as a JSON number.
    let text = match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Object(document)) => document
            .get("local_key")
            .and_then(serde_json::Value::as_str)
            .map(|key| key.trim().to_string())?,
        _ => raw.to_string(),
    };
    let mut key = [0u8; LOCAL_KEY_LEN];
    if text.len() == LOCAL_KEY_LEN && text.bytes().all(|byte| byte.is_ascii() && !byte.is_ascii_control()) {
        key.copy_from_slice(text.as_bytes());
        return Some(key);
    }
    if text.len() != LOCAL_KEY_LEN * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(key)
}

/// Returns `true` when `bytes` starts with an ASCII `3.x` version or source header.
fn has_header_prefix(bytes: &[u8]) -> bool {
    bytes.len() >= VERSION_HEADER_LEN
        && bytes[0] == b'3'
        && bytes[1] == b'.'
        && bytes[2].is_ascii_digit()
}

/// Strips a version or source header that sits inside a decrypted payload.
fn strip_inner_header(bytes: &[u8]) -> &[u8] {
    if has_header_prefix(bytes) {
        &bytes[VERSION_HEADER_LEN..]
    } else {
        bytes
    }
}

/// Splits a protocol 3.3 body into its clear version header and its ciphertext.
///
/// A clear header is 15 bytes in front of whole AES blocks, so the body length alone decides:
/// a body whose length is 15 modulo 16 carries one, and a body that is a whole number of blocks
/// does not. The `3.x` prefix check is a second guard against a coincidence.
fn split_clear_header(body: &[u8]) -> &[u8] {
    if body.len() % aes::BLOCK_LEN == VERSION_HEADER_LEN % aes::BLOCK_LEN && has_header_prefix(body)
    {
        &body[VERSION_HEADER_LEN..]
    } else {
        body
    }
}

/// The payload of a session-negotiation START message: the client nonce.
#[must_use]
pub fn negotiation_start_payload(client_nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    client_nonce.to_vec()
}

/// The payload of a session-negotiation FINISH message: an HMAC of the device nonce.
#[must_use]
pub fn negotiation_finish_payload(
    local_key: &[u8; LOCAL_KEY_LEN],
    device_nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    frame::hmac_sha256(local_key, device_nonce).to_vec()
}

/// Reads a session-negotiation RESP payload and verifies the device's proof.
///
/// The payload is the 16-byte device nonce followed by `HMAC-SHA256(local_key, client_nonce)`.
///
/// # Errors
///
/// [`SessionError::BadPayloadLength`] for a payload that is not 48 bytes and
/// [`SessionError::ProofMismatch`] when the proof does not verify under the local key.
pub fn negotiation_device_nonce(
    local_key: &[u8; LOCAL_KEY_LEN],
    client_nonce: &[u8; NONCE_LEN],
    payload: &[u8],
) -> Result<[u8; NONCE_LEN], SessionError> {
    if payload.len() != NONCE_LEN + PROOF_LEN {
        return Err(SessionError::BadPayloadLength {
            expected: NONCE_LEN + PROOF_LEN,
            actual: payload.len(),
        });
    }
    let (nonce, proof) = payload.split_at(NONCE_LEN);
    let expected = frame::hmac_sha256(local_key, client_nonce);
    if expected.ct_eq(proof).unwrap_u8() != 1 {
        return Err(SessionError::ProofMismatch);
    }
    let mut out = [0u8; NONCE_LEN];
    out.copy_from_slice(nonce);
    Ok(out)
}

/// Derives the session key both sides use for data frames.
///
/// # Panics
///
/// Never: protocol 3.3 has no negotiation, so it returns the local key unchanged.
#[must_use]
pub fn derive_session_key(
    version: TuyaVersion,
    local_key: &[u8; LOCAL_KEY_LEN],
    client_nonce: &[u8; NONCE_LEN],
    device_nonce: &[u8; NONCE_LEN],
) -> [u8; LOCAL_KEY_LEN] {
    let mut mixed = [0u8; NONCE_LEN];
    for index in 0..NONCE_LEN {
        mixed[index] = client_nonce[index] ^ device_nonce[index];
    }
    match version {
        TuyaVersion::V33 => *local_key,
        TuyaVersion::V34 => aes::ecb_encrypt_block(local_key, &mixed),
        TuyaVersion::V35 => {
            // The published derivation takes bytes 12..28 of the `IV || ciphertext || tag` blob,
            // which for a 16-byte plaintext is exactly the ciphertext.
            let mut iv = [0u8; IV_LEN];
            iv.copy_from_slice(&client_nonce[..IV_LEN]);
            match aes::gcm_seal(local_key, &iv, &[], &mixed) {
                Ok((ciphertext, _)) if ciphertext.len() >= LOCAL_KEY_LEN => {
                    let mut key = [0u8; LOCAL_KEY_LEN];
                    key.copy_from_slice(&ciphertext[..LOCAL_KEY_LEN]);
                    key
                }
                // A 16-byte plaintext always produces 16 ciphertext bytes; the fallback exists only
                // so the function is total.
                _ => *local_key,
            }
        }
    }
}

fn with_version_header(version: TuyaVersion, command: u32, payload: &[u8]) -> Vec<u8> {
    if frame::skips_version_header(command) {
        return payload.to_vec();
    }
    let mut out = Vec::with_capacity(VERSION_HEADER_LEN + payload.len());
    out.extend_from_slice(&version.version_header());
    out.extend_from_slice(payload);
    out
}

/// Seals one client-to-device data frame.
///
/// `iv` is required for protocol 3.5, where it must be unique per packet under one key, and is
/// ignored otherwise.
///
/// # Errors
///
/// [`SessionError::NoSessionKey`] when the revision needs a negotiated key and none is present,
/// [`SessionError::MissingIv`] for a protocol 3.5 frame without an IV, and [`SessionError::Aes`]
/// for a cipher failure.
pub fn seal_request(
    version: TuyaVersion,
    keys: &SessionKeys,
    sequence: u32,
    command: u32,
    payload: &[u8],
    iv: Option<&[u8; IV_LEN]>,
) -> Result<Vec<u8>, SessionError> {
    match version {
        TuyaVersion::V33 => {
            let ciphertext = aes::ecb_encrypt_padded(&keys.local_key, payload);
            let mut body = Vec::with_capacity(VERSION_HEADER_LEN + ciphertext.len());
            if !frame::skips_version_header(command) {
                body.extend_from_slice(&version.version_header());
            }
            body.extend_from_slice(&ciphertext);
            Ok(frame::encode_legacy(
                sequence,
                command,
                &body,
                None,
                Integrity::Crc32,
            ))
        }
        TuyaVersion::V34 => {
            let session_key = keys.session_key.ok_or(SessionError::NoSessionKey)?;
            let plaintext = with_version_header(version, command, payload);
            let ciphertext = aes::ecb_encrypt_padded(&session_key, &plaintext);
            Ok(frame::encode_legacy(
                sequence,
                command,
                &ciphertext,
                None,
                Integrity::HmacSha256(&session_key),
            ))
        }
        TuyaVersion::V35 => {
            let iv = iv.ok_or(SessionError::MissingIv)?;
            let key = keys.payload_key();
            let plaintext = with_version_header(version, command, payload);
            let body_len = IV_LEN + plaintext.len() + aes::GCM_TAG_LEN;
            let aad = frame::modern_aad(sequence, command, body_len);
            let (ciphertext, tag) = aes::gcm_seal(&key, iv, &aad, &plaintext)?;
            let mut body = Vec::with_capacity(body_len);
            body.extend_from_slice(iv);
            body.extend_from_slice(&ciphertext);
            body.extend_from_slice(&tag);
            Ok(frame::encode_modern(sequence, command, &body))
        }
    }
}

/// Seals one session-negotiation frame under the local key.
///
/// # Errors
///
/// [`SessionError::NegotiationUnsupported`] for protocol 3.3, [`SessionError::MissingIv`] for a
/// protocol 3.5 frame without an IV, and [`SessionError::Aes`] for a cipher failure.
pub fn seal_negotiation(
    version: TuyaVersion,
    local_key: &[u8; LOCAL_KEY_LEN],
    sequence: u32,
    command: u32,
    payload: &[u8],
    iv: Option<&[u8; IV_LEN]>,
    integrity: NegotiationIntegrity,
) -> Result<Vec<u8>, SessionError> {
    match version {
        TuyaVersion::V33 => Err(SessionError::NegotiationUnsupported),
        TuyaVersion::V34 => {
            let ciphertext = aes::ecb_encrypt_padded(local_key, payload);
            let integrity = match integrity {
                NegotiationIntegrity::Crc32 => Integrity::Crc32,
                NegotiationIntegrity::HmacLocalKey => Integrity::HmacSha256(local_key),
            };
            Ok(frame::encode_legacy(
                sequence,
                command,
                &ciphertext,
                None,
                integrity,
            ))
        }
        TuyaVersion::V35 => {
            let iv = iv.ok_or(SessionError::MissingIv)?;
            let body_len = IV_LEN + payload.len() + aes::GCM_TAG_LEN;
            let aad = frame::modern_aad(sequence, command, body_len);
            let (ciphertext, tag) = aes::gcm_seal(local_key, iv, &aad, payload)?;
            let mut body = Vec::with_capacity(body_len);
            body.extend_from_slice(iv);
            body.extend_from_slice(&ciphertext);
            body.extend_from_slice(&tag);
            Ok(frame::encode_modern(sequence, command, &body))
        }
    }
}

fn open_body(
    version: TuyaVersion,
    key: &[u8; LOCAL_KEY_LEN],
    body: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, SessionError> {
    match version {
        TuyaVersion::V33 => {
            let ciphertext = split_clear_header(body);
            if ciphertext.first() == Some(&b'{') {
                // Some firmware answers a query in the clear; nothing to decrypt.
                return Ok(ciphertext.to_vec());
            }
            Ok(aes::ecb_decrypt_padded(key, ciphertext)?)
        }
        TuyaVersion::V34 => {
            let plaintext = aes::ecb_decrypt_padded(key, body)?;
            Ok(strip_inner_header(&plaintext).to_vec())
        }
        TuyaVersion::V35 => {
            if body.len() < IV_LEN + aes::GCM_TAG_LEN {
                return Err(SessionError::Aes(AesError::AuthenticationFailed));
            }
            let (nonce, rest) = body.split_at(IV_LEN);
            let (ciphertext, tag) = rest.split_at(rest.len() - aes::GCM_TAG_LEN);
            Ok(aes::gcm_open(key, nonce, aad, ciphertext, tag)?)
        }
    }
}

/// Splits an opened body into its return code and its payload.
///
/// A legacy frame's return code is a clear field the decoder already read, so only the in-body
/// forms need untangling: protocol 3.5 puts the return code inside the ciphertext, and a pushed
/// protocol 3.3 status frame may carry one without the frame field. The order matters — a
/// decrypted payload that starts with an ASCII `3.x` header has no return code in front of it.
fn split_payload(
    plaintext: &[u8],
    frame_retcode: Option<u32>,
    body_retcode: bool,
) -> (u32, Vec<u8>) {
    if let Some(code) = frame_retcode {
        return (code, strip_inner_header(plaintext).to_vec());
    }
    if !body_retcode {
        return (0, strip_inner_header(plaintext).to_vec());
    }
    if plaintext.first() == Some(&b'{') {
        return (0, plaintext.to_vec());
    }
    if has_header_prefix(plaintext) {
        return (0, strip_inner_header(plaintext).to_vec());
    }
    if plaintext.len() >= 4 {
        let code = u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
        return (code, strip_inner_header(&plaintext[4..]).to_vec());
    }
    (0, plaintext.to_vec())
}

/// Opens one frame with an explicit key and integrity choice.
///
/// `key` is the key payloads are sealed under and `integrity` the legacy integrity field to
/// check; a modern frame ignores both because its tag covers everything. `body_retcode` says
/// whether a return code may sit inside the body, which is true for data frames and false for
/// negotiation frames.
fn open_with(
    version: TuyaVersion,
    key: &[u8; LOCAL_KEY_LEN],
    integrity: Integrity<'_>,
    buffer: &[u8],
    from_device: bool,
    body_retcode: bool,
) -> Result<Opened, SessionError> {
    let envelope =
        frame::peek_envelope(buffer)?.ok_or(SessionError::Frame(FrameError::Incomplete))?;
    if buffer.len() < envelope.total_len {
        return Err(SessionError::Frame(FrameError::Incomplete));
    }

    match envelope.kind {
        FrameKind::Modern => {
            let decoded = frame::decode(buffer, &envelope, Integrity::Crc32, Retcode::Absent)?;
            let plaintext = open_body(version, key, &decoded.body, &decoded.aad)?;
            let (retcode, payload) = split_payload(&plaintext, None, body_retcode);
            Ok(Opened {
                sequence: decoded.sequence,
                command: decoded.command,
                retcode,
                payload,
            })
        }
        FrameKind::Legacy => {
            let policies: &[Retcode] = if from_device {
                &[Retcode::Present, Retcode::Absent]
            } else {
                &[Retcode::Absent]
            };

            let mut last: Option<SessionError> = None;
            for policy in policies {
                let decoded = frame::decode(buffer, &envelope, integrity, *policy)?;
                match open_body(version, key, &decoded.body, &decoded.aad) {
                    Ok(plaintext) => {
                        let (retcode, payload) =
                            split_payload(&plaintext, decoded.retcode, body_retcode);
                        return Ok(Opened {
                            sequence: decoded.sequence,
                            command: decoded.command,
                            retcode,
                            payload,
                        });
                    }
                    Err(err) => last = Some(err),
                }
            }
            Err(last.unwrap_or(SessionError::Frame(FrameError::Incomplete)))
        }
    }
}

/// Opens one data frame from a device.
///
/// For a legacy frame the return code may or may not be present, so both readings are tried and
/// the first that decodes wins; a frame that decodes under neither is reported as an error rather
/// than guessed at.
///
/// # Errors
///
/// [`SessionError::Frame`] when the frame does not decode or authenticate,
/// [`SessionError::NoSessionKey`] when the revision needs a negotiated key and none is present,
/// and [`SessionError::Aes`] for a cipher failure.
pub fn open_frame(
    version: TuyaVersion,
    keys: &SessionKeys,
    buffer: &[u8],
    from_device: bool,
) -> Result<Opened, SessionError> {
    let key = match version {
        TuyaVersion::V33 => keys.local_key,
        _ => keys.session_key.ok_or(SessionError::NoSessionKey)?,
    };
    open_frame_with_key(version, &key, buffer, from_device)
}

/// Opens one frame sealed under an explicit key.
///
/// Discovery broadcasts are keyed with a published constant rather than a negotiated session key,
/// so they need this entry point rather than [`open_frame`].
///
/// # Errors
///
/// [`SessionError::Frame`] when the frame does not decode or authenticate, and
/// [`SessionError::Aes`] for a cipher failure.
pub fn open_frame_with_key(
    version: TuyaVersion,
    key: &[u8; LOCAL_KEY_LEN],
    buffer: &[u8],
    from_device: bool,
) -> Result<Opened, SessionError> {
    let integrity = match version {
        TuyaVersion::V34 => Integrity::HmacSha256(key),
        _ => Integrity::Crc32,
    };
    open_with(version, key, integrity, buffer, from_device, true)
}

/// Opens one session-negotiation frame, which is always sealed under the local key.
///
/// # Errors
///
/// [`SessionError::Frame`], [`SessionError::Aes`] and [`SessionError::NegotiationUnsupported`].
pub fn open_negotiation(
    version: TuyaVersion,
    local_key: &[u8; LOCAL_KEY_LEN],
    buffer: &[u8],
    integrity: NegotiationIntegrity,
) -> Result<Opened, SessionError> {
    if version == TuyaVersion::V33 {
        return Err(SessionError::NegotiationUnsupported);
    }
    let chosen = match version {
        TuyaVersion::V34 => match integrity {
            NegotiationIntegrity::Crc32 => Integrity::Crc32,
            NegotiationIntegrity::HmacLocalKey => Integrity::HmacSha256(local_key),
        },
        TuyaVersion::V35 => Integrity::Crc32,
        TuyaVersion::V33 => return Err(SessionError::NegotiationUnsupported),
    };
    open_with(version, local_key, chosen, buffer, true, false)
}

/// Splits a leading big-endian return code off a payload that does not start with JSON.
#[cfg(test)]
fn split_retcode(bytes: &[u8]) -> (u32, &[u8]) {
    if bytes.first() == Some(&b'{') || bytes.len() < 4 {
        return (0, bytes);
    }
    let code = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    (code, &bytes[4..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::command;

    fn key(byte: u8) -> [u8; LOCAL_KEY_LEN] {
        [byte; LOCAL_KEY_LEN]
    }

    fn nonce(byte: u8) -> [u8; NONCE_LEN] {
        [byte; NONCE_LEN]
    }

    #[test]
    fn version_headers_are_the_ascii_revision_plus_twelve_zero_bytes() {
        for version in TuyaVersion::ALL {
            let header = version.version_header();
            assert_eq!(header.len(), VERSION_HEADER_LEN);
            assert_eq!(&header[..3], version.as_str().as_bytes());
            assert!(header[3..].iter().all(|byte| *byte == 0));
            assert_eq!(TuyaVersion::parse(version.as_str()), Some(version));
        }
        assert_eq!(TuyaVersion::parse("3.1"), None);
        assert_eq!(TuyaVersion::parse(""), None);
        assert!(TuyaVersion::V34.requires_session_key());
        assert!(!TuyaVersion::V33.requires_session_key());
    }

    #[test]
    fn a_local_key_parses_from_hex_or_a_sealed_document() {
        let expected = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(
            parse_local_key("0123456789abcdef0123456789abcdef"),
            Some(expected)
        );
        assert_eq!(
            parse_local_key("0123456789ABCDEF0123456789ABCDEF"),
            Some(expected)
        );
        assert_eq!(
            parse_local_key(r#"{"local_key":"0123456789abcdef0123456789abcdef"}"#),
            Some(expected)
        );
        assert_eq!(parse_local_key("0123"), None);
        assert_eq!(parse_local_key("z".repeat(32).as_str()), None);
        assert_eq!(parse_local_key(r#"{"local_key":"nope"}"#), None);
    }

    #[test]
    fn the_sixteen_character_local_key_a_device_shows_is_its_key_as_written() {
        // Tuya's developer site and the usual tools show the local key as 16 characters; those
        // characters are the AES key itself, whatever they look like.
        for key in ["0123456789abcdef", "1234567890123456", "a#b'c<d|e{f}g~h1", "Zq9;uV]mN?x2@kL^"] {
            let mut expected = [0u8; LOCAL_KEY_LEN];
            expected.copy_from_slice(key.as_bytes());
            assert_eq!(parse_local_key(key), Some(expected), "{key}");
            let sealed = serde_json::json!({ "local_key": key }).to_string();
            assert_eq!(parse_local_key(&sealed), Some(expected), "{sealed}");
        }
        // Not 16 characters, not 32 hexadecimal digits, or not plain text: refused.
        for bad in ["0123456789abcde", "0123456789abcdef0", "0123456789abcd\u{e9}", "0123456789abcde\n"] {
            assert_eq!(parse_local_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_negotiation_proof_verifies_only_for_the_right_nonce() {
        let local = key(0x11);
        let client = nonce(0x22);
        let device = nonce(0x33);

        let mut payload = device.to_vec();
        payload.extend_from_slice(&frame::hmac_sha256(&local, &client));
        assert_eq!(
            negotiation_device_nonce(&local, &client, &payload).unwrap(),
            device
        );

        let mut forged = payload.clone();
        forged[NONCE_LEN] ^= 0x01;
        assert_eq!(
            negotiation_device_nonce(&local, &client, &forged),
            Err(SessionError::ProofMismatch)
        );
        assert_eq!(
            negotiation_device_nonce(&local, &nonce(0x44), &payload),
            Err(SessionError::ProofMismatch)
        );
        assert_eq!(
            negotiation_device_nonce(&local, &client, &payload[..40]),
            Err(SessionError::BadPayloadLength {
                expected: NONCE_LEN + PROOF_LEN,
                actual: 40
            })
        );
        assert_eq!(
            negotiation_finish_payload(&local, &device),
            frame::hmac_sha256(&local, &device).to_vec()
        );
    }

    #[test]
    fn the_protocol_3_4_session_key_is_the_encrypted_nonce_xor() {
        let local = key(0x5a);
        let client = nonce(0x01);
        let device = nonce(0x02);
        let mut mixed = [0u8; NONCE_LEN];
        for index in 0..NONCE_LEN {
            mixed[index] = client[index] ^ device[index];
        }
        assert_eq!(
            derive_session_key(TuyaVersion::V34, &local, &client, &device),
            aes::ecb_encrypt_block(&local, &mixed)
        );
        assert_eq!(
            derive_session_key(TuyaVersion::V33, &local, &client, &device),
            local
        );
    }

    #[test]
    fn the_protocol_3_5_session_key_matches_an_independently_computed_vector() {
        // AES-128-GCM under the published discovery key, IV = the first 12 client-nonce bytes,
        // plaintext = the nonce XOR, session key = the 16 ciphertext bytes. The key is derived
        // rather than transcribed so a typo cannot silently change the vector.
        let local = crate::md5::md5(b"yGAdlopoPVldABfn");
        let client = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0xf0, 0xf1,
            0xf2, 0xf3,
        ];
        let mut device = [0u8; NONCE_LEN];
        for index in 0..NONCE_LEN {
            device[index] = client[index] ^ (0xf0u8 + index as u8);
        }
        let session = derive_session_key(TuyaVersion::V35, &local, &client, &device);
        let hex: String = session.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "4ceee4c1236d0f2671eafa1b2a08df08");
    }

    #[test]
    fn a_3_3_request_round_trips_through_its_own_decoder() {
        let keys = SessionKeys::new(key(0x77));
        let payload = br#"{"devId":"abc","t":"1","dps":{"1":true}}"#;
        let sealed = seal_request(TuyaVersion::V33, &keys, 9, command::CONTROL, payload, None)
            .expect("seal");
        // A control frame carries a clear 15-byte version header in front of whole AES blocks.
        let envelope = frame::peek_envelope(&sealed).unwrap().unwrap();
        let decoded = frame::decode(&sealed, &envelope, Integrity::Crc32, Retcode::Absent).unwrap();
        assert_eq!(
            decoded.body.len() % aes::BLOCK_LEN,
            VERSION_HEADER_LEN % aes::BLOCK_LEN
        );
        let opened = open_frame(TuyaVersion::V33, &keys, &sealed, false).expect("open");
        assert_eq!(opened.payload, payload.to_vec());
        assert_eq!(opened.command, command::CONTROL);
        assert_eq!(opened.sequence, 9);
    }

    #[test]
    fn a_3_3_query_skips_the_version_header() {
        let keys = SessionKeys::new(key(0x77));
        let sealed =
            seal_request(TuyaVersion::V33, &keys, 1, command::DP_QUERY, b"{}", None).expect("seal");
        let envelope = frame::peek_envelope(&sealed).unwrap().unwrap();
        let decoded = frame::decode(&sealed, &envelope, Integrity::Crc32, Retcode::Absent).unwrap();
        assert_eq!(decoded.body.len() % aes::BLOCK_LEN, 0);
        let opened = open_frame(TuyaVersion::V33, &keys, &sealed, false).expect("open");
        assert_eq!(opened.payload, b"{}".to_vec());
    }

    #[test]
    fn a_3_4_request_round_trips_and_needs_a_session_key() {
        let local = key(0x31);
        let keys = SessionKeys::new(local);
        assert_eq!(
            seal_request(TuyaVersion::V34, &keys, 1, command::CONTROL, b"{}", None),
            Err(SessionError::NoSessionKey)
        );

        let keys = SessionKeys::with_session_key(local, key(0x32));
        let payload = br#"{"dps":{"1":false}}"#;
        let sealed =
            seal_request(TuyaVersion::V34, &keys, 4, command::CONTROL, payload, None).unwrap();
        let opened = open_frame(TuyaVersion::V34, &keys, &sealed, false).unwrap();
        assert_eq!(opened.payload, payload.to_vec());
    }

    #[test]
    fn a_3_5_request_round_trips_and_needs_an_iv() {
        let keys = SessionKeys::with_session_key(key(0x41), key(0x42));
        assert_eq!(
            seal_request(TuyaVersion::V35, &keys, 1, command::DP_QUERY, b"{}", None),
            Err(SessionError::MissingIv)
        );

        let iv = [0x24u8; IV_LEN];
        let payload = br#"{"dps":{"1":true}}"#;
        let sealed = seal_request(
            TuyaVersion::V35,
            &keys,
            12,
            command::CONTROL,
            payload,
            Some(&iv),
        )
        .unwrap();
        let opened = open_frame(TuyaVersion::V35, &keys, &sealed, false).unwrap();
        assert_eq!(opened.payload, payload.to_vec());
        assert_eq!(opened.sequence, 12);
    }

    #[test]
    fn a_device_frame_keeps_its_return_code() {
        let keys = SessionKeys::new(key(0x51));
        let ciphertext = aes::ecb_encrypt_padded(&keys.local_key, br#"{"dps":{"1":true}}"#);
        let mut body = TuyaVersion::V33.version_header().to_vec();
        body.extend_from_slice(&ciphertext);
        let encoded = frame::encode_legacy(3, command::STATUS, &body, Some(0), Integrity::Crc32);

        let opened = open_frame(TuyaVersion::V33, &keys, &encoded, true).unwrap();
        assert_eq!(opened.retcode, 0);
        assert_eq!(opened.payload, br#"{"dps":{"1":true}}"#.to_vec());

        // A non-zero return code is reported, not swallowed.
        let encoded = frame::encode_legacy(3, command::STATUS, &body, Some(1), Integrity::Crc32);
        assert_eq!(
            open_frame(TuyaVersion::V33, &keys, &encoded, true)
                .unwrap()
                .retcode,
            1
        );
    }

    #[test]
    fn a_3_5_device_frame_carries_its_return_code_inside_the_ciphertext() {
        let keys = SessionKeys::with_session_key(key(0x61), key(0x62));
        let iv = [0x77u8; IV_LEN];
        let mut plaintext = 0u32.to_be_bytes().to_vec();
        plaintext.extend_from_slice(&TuyaVersion::V35.version_header());
        plaintext.extend_from_slice(br#"{"dps":{"1":true}}"#);
        let body_len = IV_LEN + plaintext.len() + aes::GCM_TAG_LEN;
        let aad = frame::modern_aad(8, command::DP_QUERY_NEW, body_len);
        let (ciphertext, tag) = aes::gcm_seal(&keys.payload_key(), &iv, &aad, &plaintext).unwrap();
        let mut body = iv.to_vec();
        body.extend_from_slice(&ciphertext);
        body.extend_from_slice(&tag);
        let encoded = frame::encode_modern(8, command::DP_QUERY_NEW, &body);

        let opened = open_frame(TuyaVersion::V35, &keys, &encoded, true).unwrap();
        assert_eq!(opened.retcode, 0);
        assert_eq!(opened.payload, br#"{"dps":{"1":true}}"#.to_vec());
    }

    #[test]
    fn a_tampered_frame_never_opens() {
        let keys = SessionKeys::new(key(0x71));
        let mut sealed =
            seal_request(TuyaVersion::V33, &keys, 1, command::CONTROL, b"{}", None).unwrap();
        let index = frame::LEGACY_HEADER_LEN + 1;
        sealed[index] ^= 0x01;
        assert!(open_frame(TuyaVersion::V33, &keys, &sealed, false).is_err());

        let keys = SessionKeys::with_session_key(key(0x72), key(0x73));
        let iv = [0x11u8; IV_LEN];
        let mut sealed = seal_request(
            TuyaVersion::V35,
            &keys,
            1,
            command::CONTROL,
            b"{}",
            Some(&iv),
        )
        .unwrap();
        let index = frame::MODERN_HEADER_LEN + IV_LEN;
        sealed[index] ^= 0x01;
        assert_eq!(
            open_frame(TuyaVersion::V35, &keys, &sealed, false),
            Err(SessionError::Aes(AesError::AuthenticationFailed))
        );
    }

    #[test]
    fn a_full_negotiation_is_three_messages_and_a_derived_key() {
        for version in [TuyaVersion::V34, TuyaVersion::V35] {
            let local = key(0x81);
            let client = nonce(0x82);
            let device = nonce(0x83);
            let iv = [0x84u8; IV_LEN];

            let start = seal_negotiation(
                version,
                &local,
                1,
                command::SESS_KEY_NEG_START,
                &negotiation_start_payload(&client),
                Some(&iv),
                NegotiationIntegrity::Crc32,
            )
            .unwrap();

            // The device answers with its nonce and an HMAC of the client nonce.
            let mut response_payload = device.to_vec();
            response_payload.extend_from_slice(&frame::hmac_sha256(&local, &client));
            let response = match version {
                TuyaVersion::V34 => frame::encode_legacy(
                    2,
                    command::SESS_KEY_NEG_RESP,
                    &aes::ecb_encrypt_padded(&local, &response_payload),
                    Some(0),
                    Integrity::Crc32,
                ),
                _ => {
                    let body_len = IV_LEN + response_payload.len() + aes::GCM_TAG_LEN;
                    let aad = frame::modern_aad(2, command::SESS_KEY_NEG_RESP, body_len);
                    let (ciphertext, tag) =
                        aes::gcm_seal(&local, &iv, &aad, &response_payload).unwrap();
                    let mut body = iv.to_vec();
                    body.extend_from_slice(&ciphertext);
                    body.extend_from_slice(&tag);
                    frame::encode_modern(2, command::SESS_KEY_NEG_RESP, &body)
                }
            };

            let opened =
                open_negotiation(version, &local, &response, NegotiationIntegrity::Crc32).unwrap();
            assert_eq!(opened.command, command::SESS_KEY_NEG_RESP);
            let recovered =
                negotiation_device_nonce(&local, &client, &opened.payload).expect("a valid proof");
            assert_eq!(recovered, device);

            let finish = seal_negotiation(
                version,
                &local,
                3,
                command::SESS_KEY_NEG_FINISH,
                &negotiation_finish_payload(&local, &recovered),
                Some(&iv),
                NegotiationIntegrity::Crc32,
            )
            .unwrap();
            assert!(!finish.is_empty());
            assert!(!start.is_empty());

            let session = derive_session_key(version, &local, &client, &recovered);
            assert_ne!(session, local);
        }

        assert_eq!(
            seal_negotiation(
                TuyaVersion::V33,
                &key(1),
                1,
                command::SESS_KEY_NEG_START,
                b"x",
                None,
                NegotiationIntegrity::Crc32
            ),
            Err(SessionError::NegotiationUnsupported)
        );
    }

    #[test]
    fn a_3_4_negotiation_frame_can_carry_either_integrity_field() {
        let local = key(0x91);
        let payload = negotiation_start_payload(&nonce(0x92));
        for integrity in [
            NegotiationIntegrity::Crc32,
            NegotiationIntegrity::HmacLocalKey,
        ] {
            let sealed = seal_negotiation(
                TuyaVersion::V34,
                &local,
                1,
                command::SESS_KEY_NEG_START,
                &payload,
                None,
                integrity,
            )
            .unwrap();
            let envelope = frame::peek_envelope(&sealed).unwrap().unwrap();
            let check = match integrity {
                NegotiationIntegrity::Crc32 => Integrity::Crc32,
                NegotiationIntegrity::HmacLocalKey => Integrity::HmacSha256(&local),
            };
            let decoded = frame::decode(&sealed, &envelope, check, Retcode::Absent).unwrap();
            assert_eq!(
                aes::ecb_decrypt_padded(&local, &decoded.body).unwrap(),
                payload
            );
        }
    }

    #[test]
    fn a_clear_protocol_3_3_body_is_read_without_decryption() {
        let keys = SessionKeys::new(key(0xa1));
        let body = br#"{"dps":{"1":true}}"#;
        let encoded = frame::encode_legacy(1, command::DP_QUERY, body, Some(0), Integrity::Crc32);
        let opened = open_frame(TuyaVersion::V33, &keys, &encoded, true).unwrap();
        assert_eq!(opened.payload, body.to_vec());
    }

    #[test]
    fn a_bare_return_code_prefix_is_split_only_from_a_non_json_payload() {
        assert_eq!(split_retcode(br#"{"dps":{}}"#), (0, &b"{\"dps\":{}}"[..]));
        assert_eq!(split_retcode(&[0, 0, 0, 1, b'x']), (1, &b"x"[..]));
        assert_eq!(split_retcode(&[0, 0]), (0, &[0u8, 0][..]));
    }
}
