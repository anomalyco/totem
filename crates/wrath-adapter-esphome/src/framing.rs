//! ESPHome Native API framing: plaintext varint frames and the
//! `Noise_NNpsk0_25519_ChaChaPoly_SHA256` encrypted transport.
//!
//! # Plaintext framing
//!
//! `0x00 <varint body_len> <varint msg_type> <protobuf body>`, where `body_len`
//! is the byte length of the protobuf body **only** and never includes the
//! message type varint. `body_len == 0` is legal and carries messages whose body
//! is empty (`PingRequest`, `ListEntitiesDoneResponse`, ...). Getting this wrong
//! is silent frame desynchronisation for every non-empty message, so both the
//! encoder and the decoder below are tested against byte-exact vectors.
//!
//! # Noise framing
//!
//! Every Noise frame on the wire is `0x01 <u16 big-endian length> <payload>`.
//! During the handshake the payload starts with a selector byte (`0x00` for a
//! handshake message, `0x01` for the node's plaintext server hello). After the
//! handshake each payload is an AEAD ciphertext of
//! `<u16 msg_type> <u16 payload_len> <protobuf payload>` with a 16-byte tag.
//!
//! The Noise layer is implemented from the published Noise Protocol Framework
//! specification (revision 34) for the `NNpsk0` pattern with X25519, ChaCha20-Poly1305
//! and SHA-256, using the ESPHome protocol name and prologue. It is not derived from
//! any client library's source. References:
//! <https://noiseprotocol.org/noise.html> and
//! <https://esphome.io/components/api.html#noise-encryption>.
//!
//! Safety properties enforced here:
//! - every declared length is checked against a strict cap *before* allocating;
//! - varint length/type headers are capped at 5 bytes and reject overflow;
//! - a non-zero plaintext indicator byte, truncated headers, truncated payloads,
//!   garbage selector bytes, AEAD failures and nonce exhaustion all return errors;
//! - no `unwrap`/`expect` is used on network data and no parser can panic.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::{Buf, BytesMut};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::tcp_json::AsyncStream;
use wrath_adapter_sdk::{SdkError, SdkResult};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::proto::{self, encode_varint_u32, try_decode_varint_u32_prefix};

/// Default maximum accepted frame payload (256 KiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;

/// Maximum number of bytes in a plaintext framing varint (u32).
pub const MAX_FRAME_VARINT_BYTES: usize = 5;

/// Plaintext frame indicator byte.
pub const PLAINTEXT_INDICATOR: u8 = 0x00;

/// Noise frame indicator byte.
pub const NOISE_INDICATOR: u8 = 0x01;

/// Maximum size of a Noise handshake frame (server hello + name + MAC).
pub const MAX_NOISE_HANDSHAKE_FRAME_BYTES: usize = 512;

const NOISE_PROTOCOL_NAME: &[u8] = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256";
const NOISE_PROLOGUE: &[u8] = b"NoiseAPIInit\x00\x00";
const HASH_LEN: usize = 32;
const TAG_LEN: usize = 16;

fn protocol(message: impl Into<String>) -> SdkError {
    SdkError::Protocol(message.into())
}

/// A single directional ESPHome frame channel (plaintext or encrypted).
#[async_trait]
pub trait FrameTransport: Send {
    /// Sends one message of `msg_type` with `payload` as the protobuf body.
    async fn send_frame(&mut self, msg_type: u32, payload: &[u8]) -> SdkResult<()>;

    /// Receives the next frame, or `Ok(None)` on a clean end of stream.
    async fn recv_frame(&mut self) -> SdkResult<Option<(u32, Vec<u8>)>>;
}

// ---------------------------------------------------------------------------
// Plaintext transport
// ---------------------------------------------------------------------------

/// Plaintext ESPHome frame transport over any [`AsyncStream`].
///
/// The read buffer lives in the struct, which makes [`FrameTransport::recv_frame`]
/// cancellation-safe: dropping the future never loses bytes that already arrived.
pub struct PlaintextTransport<S: AsyncStream> {
    stream: S,
    buf: BytesMut,
    max_frame_bytes: usize,
}

impl<S: AsyncStream> PlaintextTransport<S> {
    /// Wraps `stream` with the default frame cap.
    pub fn new(stream: S) -> Self {
        Self::with_max_frame_bytes(stream, DEFAULT_MAX_FRAME_BYTES)
    }

    /// Wraps `stream` with an explicit maximum frame payload size.
    pub fn with_max_frame_bytes(stream: S, max_frame_bytes: usize) -> Self {
        Self {
            stream,
            buf: BytesMut::with_capacity(1024),
            max_frame_bytes: max_frame_bytes.max(8),
        }
    }

    /// Attempts to parse one complete frame out of the internal buffer.
    ///
    /// Wire layout: `0x00 <varint body_len> <varint msg_type> <body_len bytes>`,
    /// where `body_len` counts the protobuf body only. The declared body length
    /// is capped before any payload byte is buffered.
    ///
    /// Returns `(msg_type, payload, consumed_bytes)` when a full frame is present.
    fn try_parse(
        buf: &BytesMut,
        max_frame_bytes: usize,
    ) -> SdkResult<Option<(u32, Vec<u8>, usize)>> {
        let Some(&indicator) = buf.first() else {
            return Ok(None);
        };
        if indicator != PLAINTEXT_INDICATOR {
            return Err(protocol(format!(
                "unexpected plaintext frame indicator 0x{indicator:02x}"
            )));
        }

        let Some((body_len, len_len)) = try_decode_varint_u32_prefix(&buf[1..])? else {
            return Ok(None);
        };
        let body_len = body_len as usize;
        // Cap the declared body length *before* waiting for or buffering a body.
        if body_len > max_frame_bytes {
            return Err(SdkError::PayloadTooLarge {
                limit: max_frame_bytes,
                actual: Some(body_len),
            });
        }

        let type_start = 1 + len_len;
        let Some((msg_type, type_len)) = try_decode_varint_u32_prefix(&buf[type_start..])? else {
            return Ok(None);
        };
        if msg_type == 0 {
            return Err(protocol("plaintext frame carries message type 0"));
        }

        let total = type_start
            .checked_add(type_len)
            .and_then(|v| v.checked_add(body_len))
            .ok_or_else(|| protocol("plaintext frame length overflow"))?;
        if buf.len() < total {
            return Ok(None);
        }

        let payload = buf[type_start + type_len..total].to_vec();
        Ok(Some((msg_type, payload, total)))
    }
}

#[async_trait]
impl<S: AsyncStream> FrameTransport for PlaintextTransport<S> {
    async fn send_frame(&mut self, msg_type: u32, payload: &[u8]) -> SdkResult<()> {
        // The framing length covers the protobuf body only; the message type
        // varint is framed separately and is never part of `body_len`.
        let body_len = payload.len();
        if body_len > self.max_frame_bytes {
            return Err(SdkError::PayloadTooLarge {
                limit: self.max_frame_bytes,
                actual: Some(body_len),
            });
        }
        let body_len_u32 = u32::try_from(body_len)
            .map_err(|_| protocol("plaintext frame length does not fit u32"))?;

        let mut out = Vec::with_capacity(2 + proto::varint_len_u32(msg_type) + body_len);
        out.push(PLAINTEXT_INDICATOR);
        encode_varint_u32(body_len_u32, &mut out);
        encode_varint_u32(msg_type, &mut out);
        out.extend_from_slice(payload);

        self.stream.write_all(&out).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> SdkResult<Option<(u32, Vec<u8>)>> {
        loop {
            if let Some((msg_type, payload, consumed)) =
                Self::try_parse(&self.buf, self.max_frame_bytes)?
            {
                self.buf.advance(consumed);
                return Ok(Some((msg_type, payload)));
            }

            // Guard against a peer that never terminates a header: the largest
            // legitimate buffer is a capped header plus its capped payload.
            if self.buf.len() > self.max_frame_bytes.saturating_add(16) {
                return Err(protocol("plaintext receive buffer exceeded frame cap"));
            }

            let read = self.stream.read_buf(&mut self.buf).await?;
            if read == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(protocol(
                    "plaintext connection closed in the middle of a frame",
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Noise PSK
// ---------------------------------------------------------------------------

/// 32-byte Noise pre-shared key.
///
/// The key is zeroized on drop, never printed, and never placed in a Wrath Event.
pub struct NoisePsk {
    key: Zeroizing<[u8; 32]>,
}

impl Clone for NoisePsk {
    fn clone(&self) -> Self {
        Self {
            key: Zeroizing::new(*self.key),
        }
    }
}

impl fmt::Debug for NoisePsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoisePsk([redacted])")
    }
}

impl NoisePsk {
    /// Wraps 32 raw key bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(bytes),
        }
    }

    /// Generates a fresh random pre-shared key from the operating system CSPRNG.
    pub fn generate() -> SdkResult<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|err| protocol(format!("OS CSPRNG failure: {err}")))?;
        Ok(Self::from_bytes(bytes))
    }

    /// Parses a base64-encoded 32-byte pre-shared key (the ESPHome `api.encryption.key`).
    pub fn parse_base64(text: &str) -> SdkResult<Self> {
        let trimmed = text.trim();
        let mut decoded = base64::engine::general_purpose::STANDARD
            .decode(trimmed.as_bytes())
            .map_err(|_| protocol("noise pre-shared key is not valid base64"))?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(protocol(
                "noise pre-shared key must decode to exactly 32 bytes",
            ));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self::from_bytes(bytes))
    }

    /// Returns the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }
}

// ---------------------------------------------------------------------------
// Noise primitives
// ---------------------------------------------------------------------------

/// A Noise `CipherState`: one key plus a 64-bit nonce.
#[derive(Zeroize, ZeroizeOnDrop)]
struct CipherState {
    key: [u8; 32],
    #[zeroize(skip)]
    nonce: u64,
}

impl CipherState {
    fn new(key: [u8; 32]) -> Self {
        Self { key, nonce: 0 }
    }

    fn cipher(&self) -> SdkResult<ChaCha20Poly1305> {
        ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| protocol("noise cipher key has an invalid length"))
    }

    fn nonce_bytes(nonce: u64) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        bytes[4..].copy_from_slice(&nonce.to_le_bytes());
        bytes
    }

    fn encrypt(&mut self, associated_data: &[u8], plaintext: &[u8]) -> SdkResult<Vec<u8>> {
        if self.nonce == u64::MAX {
            return Err(protocol("noise nonce exhausted"));
        }
        let cipher = self.cipher()?;
        let nonce = Self::nonce_bytes(self.nonce);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| protocol("noise encryption failed"))?;
        self.nonce += 1;
        Ok(ciphertext)
    }

    fn decrypt(&mut self, associated_data: &[u8], ciphertext: &[u8]) -> SdkResult<Vec<u8>> {
        if self.nonce == u64::MAX {
            return Err(protocol("noise nonce exhausted"));
        }
        if ciphertext.len() < TAG_LEN {
            return Err(protocol("noise ciphertext is shorter than its AEAD tag"));
        }
        let cipher = self.cipher()?;
        let nonce = Self::nonce_bytes(self.nonce);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad: associated_data,
                },
            )
            .map_err(|_| protocol("noise AEAD authentication failed"))?;
        self.nonce += 1;
        Ok(plaintext)
    }

    #[cfg(test)]
    fn with_nonce_for_test(key: [u8; 32], nonce: u64) -> Self {
        Self { key, nonce }
    }
}

fn hkdf_expand(ck: &[u8; 32], ikm: &[u8], count: usize) -> SdkResult<Vec<[u8; 32]>> {
    debug_assert!(count > 0 && count <= 3);
    let hkdf = Hkdf::<Sha256>::new(Some(ck), ikm);
    let mut okm = Zeroizing::new(vec![0u8; HASH_LEN * count]);
    hkdf.expand(&[], okm.as_mut_slice())
        .map_err(|_| protocol("noise HKDF expansion failed"))?;
    let mut out = Vec::with_capacity(count);
    for chunk in okm.as_chunks::<HASH_LEN>().0 {
        let mut key = [0u8; 32];
        key.copy_from_slice(chunk);
        out.push(key);
    }
    Ok(out)
}

/// Chaining key and handshake hash. Each mix yields its cipher directly.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(NOISE_PROTOCOL_NAME);
        let h: [u8; 32] = hasher.finalize().into();
        let mut state = Self { ck: h, h };
        state.mix_hash(NOISE_PROLOGUE);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8]) -> SdkResult<CipherState> {
        let okm = hkdf_expand(&self.ck, ikm, 2)?;
        self.ck = okm[0];
        Ok(CipherState::new(okm[1]))
    }

    fn mix_key_and_hash(&mut self, ikm: &[u8]) -> SdkResult<()> {
        let okm = hkdf_expand(&self.ck, ikm, 3)?;
        self.ck = okm[0];
        self.mix_hash(&okm[1]);
        Ok(())
    }

    fn ephemeral(&mut self, public: &PublicKey) -> SdkResult<CipherState> {
        // NNpsk0 mixes every ephemeral into both the hash and chaining key.
        self.mix_hash(public.as_bytes());
        self.mix_key(public.as_bytes())
    }

    fn exchange(&mut self, local: &StaticSecret, remote: &PublicKey) -> SdkResult<CipherState> {
        let shared = local.diffie_hellman(remote);
        if !shared.was_contributory() {
            return Err(protocol(
                "noise handshake rejected a non-contributory X25519 shared secret",
            ));
        }
        self.mix_key(shared.as_bytes())
    }

    fn write(&mut self, public: &PublicKey, mut cipher: CipherState) -> SdkResult<Vec<u8>> {
        let mut message = Vec::with_capacity(HASH_LEN + TAG_LEN);
        message.extend_from_slice(public.as_bytes());
        let tag = cipher.encrypt(&self.h, &[])?;
        self.mix_hash(&tag);
        message.extend_from_slice(&tag);
        Ok(message)
    }

    fn read(&mut self, message: &HandshakeMessage<'_>, mut cipher: CipherState) -> SdkResult<()> {
        let payload = cipher.decrypt(&self.h, message.ciphertext)?;
        self.mix_hash(message.ciphertext);
        if !payload.is_empty() {
            tracing::debug!(len = payload.len(), "ignoring noise handshake payload");
        }
        Ok(())
    }
}

struct HandshakeMessage<'a> {
    public: PublicKey,
    ciphertext: &'a [u8],
}

impl<'a> TryFrom<&'a [u8]> for HandshakeMessage<'a> {
    type Error = SdkError;
    fn try_from(bytes: &'a [u8]) -> SdkResult<Self> {
        let (key, ciphertext) = bytes
            .split_first_chunk::<HASH_LEN>()
            .filter(|(_, rest)| rest.len() >= TAG_LEN)
            .ok_or_else(|| protocol("noise handshake message is too short"))?;
        Ok(Self {
            public: checked_public_key(key)?,
            ciphertext,
        })
    }
}

/// Noise handshake role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseRole {
    /// Client (the side that dials the node).
    Initiator,
    /// Node (the side that accepts the connection).
    Responder,
}

/// Rejects X25519 public keys that live in the small-order subgroup.
///
/// X25519 clamps every scalar to a multiple of 8, so a peer point of order 1, 2,
/// 4 or 8 always yields the all-zero shared secret ("non-contributory" DH). A
/// non-secret fixed probe scalar is enough to detect that before any key is
/// mixed, which turns a low-order key into an explicit protocol error instead
/// of a silently degenerate handshake.
fn checked_public_key(bytes: &[u8; 32]) -> SdkResult<PublicKey> {
    let public = PublicKey::from(*bytes);
    let probe = StaticSecret::from([0x42u8; 32]);
    if !probe.diffie_hellman(&public).was_contributory() {
        return Err(protocol(
            "noise handshake rejected a low-order (non-contributory) X25519 public key",
        ));
    }
    Ok(public)
}

/// `Noise_NNpsk0_25519_ChaChaPoly_SHA256` handshake state machine.
///
/// `NNpsk0` has no static keys: message one is `psk, e`, message two is `e, ee`.
/// Both messages carry empty encrypted payloads in the ESPHome protocol.
pub enum NoiseHandshake {
    /// Waiting to write the first message.
    #[non_exhaustive]
    InitiatorStart(HandshakeStart),
    /// Waiting for the peer's authenticated response.
    #[non_exhaustive]
    InitiatorSentM1(InitiatorTranscript),
    /// Authenticated initiator transport keys.
    #[non_exhaustive]
    InitiatorDone(TransportKeys),
    /// Waiting for the peer's first message.
    #[non_exhaustive]
    ResponderStart(HandshakeStart),
    /// An authenticated first message is required to reply.
    #[non_exhaustive]
    ResponderReadM1(ResponderTranscript),
    /// Responder transport keys after writing the reply.
    #[non_exhaustive]
    ResponderSentM2(TransportKeys),
}

/// Opaque initial handshake material.
pub struct HandshakeStart {
    psk: NoisePsk,
    #[cfg(test)]
    seed: Option<[u8; 32]>,
}

impl HandshakeStart {
    fn new(psk: &NoisePsk) -> Self {
        Self {
            psk: psk.clone(),
            #[cfg(test)]
            seed: None,
        }
    }

    fn begin(&self) -> SdkResult<SymmetricState> {
        let mut state = SymmetricState::new();
        state.mix_key_and_hash(self.psk.as_bytes())?;
        Ok(state)
    }
}

/// Initiator transcript after sending the local key.
pub struct InitiatorTranscript {
    symmetric: SymmetricState,
    local: StaticSecret,
}

/// Responder transcript after authenticating the peer key.
pub struct ResponderTranscript {
    symmetric: SymmetricState,
    remote: PublicKey,
    #[cfg(test)]
    seed: Option<[u8; 32]>,
}

/// Opaque directional keys of a completed handshake.
pub struct TransportKeys {
    send: CipherState,
    recv: CipherState,
}

impl TransportKeys {
    fn derive(state: SymmetricState, role: NoiseRole) -> SdkResult<Self> {
        let okm = hkdf_expand(&state.ck, &[], 2)?;
        let first = CipherState::new(okm[0]);
        let second = CipherState::new(okm[1]);
        Ok(match role {
            NoiseRole::Initiator => Self {
                send: first,
                recv: second,
            },
            NoiseRole::Responder => Self {
                send: second,
                recv: first,
            },
        })
    }
}

fn generate_ephemeral(#[cfg(test)] seed: Option<[u8; 32]>) -> SdkResult<StaticSecret> {
    #[cfg(test)]
    if let Some(seed) = seed {
        return Ok(StaticSecret::from(seed));
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| protocol(format!("OS CSPRNG failure: {err}")))?;
    let secret = StaticSecret::from(bytes);
    bytes.zeroize();
    Ok(secret)
}

impl NoiseHandshake {
    /// Creates an initiator handshake (client side).
    pub fn initiator(psk: &NoisePsk) -> Self {
        Self::InitiatorStart(HandshakeStart::new(psk))
    }

    /// Creates a responder handshake (node side).
    pub fn responder(psk: &NoisePsk) -> Self {
        Self::ResponderStart(HandshakeStart::new(psk))
    }

    #[cfg(test)]
    fn with_local_ephemeral_for_test(mut self, seed: [u8; 32]) -> Self {
        match &mut self {
            Self::InitiatorStart(start) | Self::ResponderStart(start) => start.seed = Some(seed),
            _ => panic!("test seed must precede the handshake"),
        }
        self
    }

    /// Writes message one exactly once.
    pub fn write_message_1(&mut self) -> SdkResult<Vec<u8>> {
        let Self::InitiatorStart(start) = self else {
            return Err(protocol("unexpected noise message 1 write"));
        };
        let mut symmetric = start.begin()?;
        let local = generate_ephemeral(
            #[cfg(test)]
            start.seed,
        )?;
        let public = PublicKey::from(&local);
        let cipher = symmetric.ephemeral(&public)?;
        let message = symmetric.write(&public, cipher)?;
        *self = Self::InitiatorSentM1(InitiatorTranscript { symmetric, local });
        Ok(message)
    }

    /// Authenticates message one before retaining any peer state.
    pub fn read_message_1(&mut self, bytes: &[u8]) -> SdkResult<()> {
        let Self::ResponderStart(start) = self else {
            return Err(protocol("unexpected noise message 1 read"));
        };
        let message = HandshakeMessage::try_from(bytes)?;
        let mut symmetric = start.begin()?;
        let cipher = symmetric.ephemeral(&message.public)?;
        symmetric.read(&message, cipher)?;
        *self = Self::ResponderReadM1(ResponderTranscript {
            symmetric,
            remote: message.public,
            #[cfg(test)]
            seed: start.seed,
        });
        Ok(())
    }

    /// Writes message two after authenticating message one.
    pub fn write_message_2(&mut self) -> SdkResult<Vec<u8>> {
        let Self::ResponderReadM1(transcript) = self else {
            return Err(protocol("unexpected noise message 2 write"));
        };
        let mut symmetric = transcript.symmetric.clone();
        let local = generate_ephemeral(
            #[cfg(test)]
            transcript.seed,
        )?;
        let public = PublicKey::from(&local);
        symmetric.ephemeral(&public)?;
        let cipher = symmetric.exchange(&local, &transcript.remote)?;
        let message = symmetric.write(&public, cipher)?;
        *self = Self::ResponderSentM2(TransportKeys::derive(symmetric, NoiseRole::Responder)?);
        Ok(message)
    }

    /// Failed authentication leaves the prior transcript intact.
    pub fn read_message_2(&mut self, bytes: &[u8]) -> SdkResult<()> {
        let Self::InitiatorSentM1(transcript) = self else {
            return Err(protocol("unexpected noise message 2 read"));
        };
        let message = HandshakeMessage::try_from(bytes)?;
        let mut symmetric = transcript.symmetric.clone();
        symmetric.ephemeral(&message.public)?;
        let cipher = symmetric.exchange(&transcript.local, &message.public)?;
        symmetric.read(&message, cipher)?;
        *self = Self::InitiatorDone(TransportKeys::derive(symmetric, NoiseRole::Initiator)?);
        Ok(())
    }

    fn split(self) -> SdkResult<(CipherState, CipherState)> {
        match self {
            Self::InitiatorDone(keys) | Self::ResponderSentM2(keys) => Ok((keys.send, keys.recv)),
            _ => Err(protocol("noise handshake is incomplete")),
        }
    }
}

async fn write_raw_frame<S: AsyncStream>(stream: &mut S, body: &[u8]) -> SdkResult<()> {
    let len = u16::try_from(body.len())
        .map_err(|_| protocol("noise handshake frame exceeds 65535 bytes"))?;
    let mut header = [0u8; 3];
    header[0] = NOISE_INDICATOR;
    header[1..].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_raw_frame<S: AsyncStream>(stream: &mut S, max: usize) -> SdkResult<Option<Vec<u8>>> {
    let mut header = [0u8; 3];
    let read = stream.read(&mut header[..1]).await?;
    if read == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut header[1..]).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            protocol("noise connection closed in the middle of a frame header")
        } else {
            SdkError::Io(err)
        }
    })?;
    if header[0] != NOISE_INDICATOR {
        return Err(protocol(format!(
            "unexpected noise frame indicator 0x{:02x}",
            header[0]
        )));
    }
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if len > max {
        return Err(SdkError::PayloadTooLarge {
            limit: max,
            actual: Some(len),
        });
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            protocol("noise connection closed in the middle of a frame payload")
        } else {
            SdkError::Io(err)
        }
    })?;
    Ok(Some(body))
}

fn parse_server_name(server_hello: &[u8]) -> String {
    let name_bytes = server_hello.get(1..).unwrap_or(&[]);
    let end = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    String::from_utf8_lossy(&name_bytes[..end])
        .chars()
        .filter(|ch| *ch != '\0')
        .take(128)
        .collect()
}

/// Encrypted ESPHome transport using `Noise_NNpsk0_25519_ChaChaPoly_SHA256`.
pub struct NoiseTransport<S: AsyncStream> {
    stream: S,
    send_cipher: CipherState,
    recv_cipher: CipherState,
    buf: BytesMut,
    max_frame_bytes: usize,
    peer_name: Option<String>,
}

impl<S: AsyncStream> NoiseTransport<S> {
    /// Performs the initiator (client) handshake against an ESPHome node.
    ///
    /// The node's plaintext server hello is parsed for its hostname; when
    /// `expected_node_name` is set and differs, the connection is refused.
    pub async fn connect(
        mut stream: S,
        psk: &NoisePsk,
        expected_node_name: Option<&str>,
    ) -> SdkResult<Self> {
        let mut handshake = NoiseHandshake::initiator(psk);
        let message_1 = handshake.write_message_1()?;

        // ESPHome reads a leading empty "client hello" frame and folds its bytes
        // into the handshake prologue, so send it before the Noise message.
        write_raw_frame(&mut stream, &[]).await?;

        let mut body = Vec::with_capacity(message_1.len() + 1);
        body.push(0x00);
        body.extend_from_slice(&message_1);
        write_raw_frame(&mut stream, &body).await?;

        let server_hello = read_raw_frame(&mut stream, MAX_NOISE_HANDSHAKE_FRAME_BYTES)
            .await?
            .ok_or_else(|| protocol("node closed the connection during the noise handshake"))?;
        if server_hello.first() != Some(&NOISE_INDICATOR) {
            return Err(protocol(
                "node did not select the Noise transport for this session",
            ));
        }
        let peer_name = parse_server_name(&server_hello);
        if let Some(expected) = expected_node_name {
            if expected != peer_name {
                return Err(protocol(
                    "noise server hello reported a different node name than expected",
                ));
            }
        }

        let handshake_frame = read_raw_frame(&mut stream, MAX_NOISE_HANDSHAKE_FRAME_BYTES)
            .await?
            .ok_or_else(|| protocol("node closed the connection during the noise handshake"))?;
        if handshake_frame.first() != Some(&0x00) {
            return Err(protocol("unexpected noise handshake selector byte"));
        }
        handshake.read_message_2(&handshake_frame[1..])?;
        let (send_cipher, recv_cipher) = handshake.split()?;

        Ok(Self {
            stream,
            send_cipher,
            recv_cipher,
            buf: BytesMut::with_capacity(1024),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            peer_name: Some(peer_name),
        })
    }

    /// Performs the responder (node) handshake, used by the in-memory mock node.
    pub async fn accept(mut stream: S, psk: &NoisePsk, node_name: &str) -> SdkResult<Self> {
        // The optional empty client-hello frame is consumed first; some peers skip it.
        let mut first_frame = read_raw_frame(&mut stream, MAX_NOISE_HANDSHAKE_FRAME_BYTES)
            .await?
            .ok_or_else(|| protocol("client closed the connection during the noise handshake"))?;
        if first_frame.is_empty() {
            first_frame = read_raw_frame(&mut stream, MAX_NOISE_HANDSHAKE_FRAME_BYTES)
                .await?
                .ok_or_else(|| {
                    protocol("client closed the connection during the noise handshake")
                })?;
        }
        if first_frame.first() != Some(&0x00) {
            return Err(protocol("unexpected client hello selector byte"));
        }

        let mut handshake = NoiseHandshake::responder(psk);
        handshake.read_message_1(&first_frame[1..])?;

        let name: String = node_name
            .chars()
            .filter(|ch| *ch != '\0')
            .take(128)
            .collect();
        let mut server_hello = Vec::with_capacity(name.len() + 2);
        server_hello.push(NOISE_INDICATOR);
        server_hello.extend_from_slice(name.as_bytes());
        server_hello.push(0x00);
        write_raw_frame(&mut stream, &server_hello).await?;

        let message_2 = handshake.write_message_2()?;
        let mut body = Vec::with_capacity(message_2.len() + 1);
        body.push(0x00);
        body.extend_from_slice(&message_2);
        write_raw_frame(&mut stream, &body).await?;

        let (send_cipher, recv_cipher) = handshake.split()?;
        Ok(Self {
            stream,
            send_cipher,
            recv_cipher,
            buf: BytesMut::with_capacity(1024),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            peer_name: None,
        })
    }

    /// Uses an explicit maximum frame payload size.
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(32);
        self
    }

    /// Returns the node hostname reported during the handshake (client side only).
    pub fn peer_name(&self) -> Option<&str> {
        self.peer_name.as_deref()
    }

    fn ciphertext_cap(&self) -> usize {
        self.max_frame_bytes.min(u16::MAX as usize).max(TAG_LEN + 4)
    }

    fn try_parse(buf: &BytesMut, cap: usize) -> SdkResult<Option<(usize, usize)>> {
        if buf.len() < 3 {
            return Ok(None);
        }
        if buf[0] != NOISE_INDICATOR {
            return Err(protocol(format!(
                "unexpected noise frame indicator 0x{:02x}",
                buf[0]
            )));
        }
        let len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
        if len > cap {
            return Err(SdkError::PayloadTooLarge {
                limit: cap,
                actual: Some(len),
            });
        }
        if len < TAG_LEN + 4 {
            return Err(protocol("noise data frame is too short"));
        }
        let total = 3 + len;
        if buf.len() < total {
            return Ok(None);
        }
        Ok(Some((3, len)))
    }
}

#[async_trait]
impl<S: AsyncStream> FrameTransport for NoiseTransport<S> {
    async fn send_frame(&mut self, msg_type: u32, payload: &[u8]) -> SdkResult<()> {
        let payload_len = u16::try_from(payload.len())
            .map_err(|_| protocol("noise payload exceeds 65535 bytes"))?;
        let msg_type =
            u16::try_from(msg_type).map_err(|_| protocol("noise message type exceeds 65535"))?;

        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(&msg_type.to_be_bytes());
        body.extend_from_slice(&payload_len.to_be_bytes());
        body.extend_from_slice(payload);

        let cap = self.ciphertext_cap();
        if body.len() + TAG_LEN > cap {
            return Err(SdkError::PayloadTooLarge {
                limit: cap,
                actual: Some(body.len() + TAG_LEN),
            });
        }

        let ciphertext = self.send_cipher.encrypt(&[], &body)?;
        let len = u16::try_from(ciphertext.len())
            .map_err(|_| protocol("noise ciphertext exceeds 65535 bytes"))?;

        let mut header = [0u8; 3];
        header[0] = NOISE_INDICATOR;
        header[1..].copy_from_slice(&len.to_be_bytes());
        self.stream.write_all(&header).await?;
        self.stream.write_all(&ciphertext).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_frame(&mut self) -> SdkResult<Option<(u32, Vec<u8>)>> {
        let cap = self.ciphertext_cap();
        loop {
            if let Some((offset, len)) = Self::try_parse(&self.buf, cap)? {
                let ciphertext = self.buf[offset..offset + len].to_vec();
                self.buf.advance(offset + len);

                let mut plaintext = self.recv_cipher.decrypt(&[], &ciphertext)?;
                if plaintext.len() < 4 {
                    plaintext.zeroize();
                    return Err(protocol("decrypted noise frame is too short"));
                }
                let msg_type = u32::from(u16::from_be_bytes([plaintext[0], plaintext[1]]));
                let declared = usize::from(u16::from_be_bytes([plaintext[2], plaintext[3]]));
                if declared != plaintext.len() - 4 {
                    plaintext.zeroize();
                    return Err(protocol(
                        "decrypted noise frame length header does not match its payload",
                    ));
                }
                let payload = plaintext[4..].to_vec();
                plaintext.zeroize();
                if msg_type == 0 {
                    return Err(protocol("noise frame carries message type 0"));
                }
                return Ok(Some((msg_type, payload)));
            }

            if self.buf.len() > cap.saturating_add(3) {
                return Err(protocol("noise receive buffer exceeded frame cap"));
            }

            let read = self.stream.read_buf(&mut self.buf).await?;
            if read == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(protocol("noise connection closed in the middle of a frame"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Connectors
// ---------------------------------------------------------------------------

/// Establishes fresh ESPHome frame transports for the Adapter runtime.
#[async_trait]
pub trait EsphomeConnector: Send + Sync + 'static {
    /// Opens one transport connection (plaintext or encrypted) to an ESPHome node.
    async fn connect(&self) -> SdkResult<Box<dyn FrameTransport>>;
}

/// TCP connector for a real ESPHome node on port 6053 (or a custom port).
///
/// Every resolved address is validated against an [`EgressPolicy`] before a socket
/// is opened, so cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`,
/// `metadata.google.internal`, ...) and addresses outside the allowed CIDRs are
/// never contacted, even when DNS is attacker-controlled.
#[derive(Clone)]
pub struct TcpEsphomeConnector {
    host: String,
    port: u16,
    encryption: Option<NoisePsk>,
    expected_node_name: Option<String>,
    egress: EgressPolicy,
    connect_timeout: Duration,
    max_frame_bytes: usize,
}

impl fmt::Debug for TcpEsphomeConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpEsphomeConnector")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encrypted", &self.encryption.is_some())
            .field("expected_node_name", &self.expected_node_name)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .finish()
    }
}

impl TcpEsphomeConnector {
    /// Creates a connector for `host` and the default ESPHome port, gated by `egress`.
    pub fn new(host: impl Into<String>, egress: EgressPolicy) -> Self {
        Self {
            host: host.into(),
            port: crate::DEFAULT_ESPHOME_PORT,
            encryption: None,
            expected_node_name: None,
            egress,
            connect_timeout: Duration::from_secs(5),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }

    /// Overrides the TCP port.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Enables Noise encryption with `psk`.
    pub fn with_noise_psk(mut self, psk: NoisePsk) -> Self {
        self.encryption = Some(psk);
        self
    }

    /// Requires the node's Noise server hello to report `name`.
    pub fn with_expected_node_name(mut self, name: impl Into<String>) -> Self {
        self.expected_node_name = Some(name.into());
        self
    }

    /// Overrides the connection timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Overrides the maximum frame payload size.
    pub fn with_max_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_bytes = max_bytes.max(32);
        self
    }

    /// Returns the configured port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Validates a host plus its resolved addresses against the egress policy.
    pub fn validate_egress(&self, host: &str, ips: &[IpAddr]) -> SdkResult<()> {
        self.egress.check_host_and_ips(host, ips)
    }
}

#[async_trait]
impl EsphomeConnector for TcpEsphomeConnector {
    async fn connect(&self) -> SdkResult<Box<dyn FrameTransport>> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err(SdkError::InvalidUrl(
                "esphome host must not be empty".to_string(),
            ));
        }

        // Cheap pre-check before any DNS query: a blocked hostname (for example a
        // cloud metadata alias) fails immediately without touching the resolver.
        self.egress.check_host_only(host)?;

        let lookup = tokio::net::lookup_host((host, self.port));
        let resolved = tokio::time::timeout(self.connect_timeout, lookup)
            .await
            .map_err(|_| SdkError::Timeout("esphome DNS resolution timed out".to_string()))?
            .map_err(SdkError::Io)?;

        let mut ips: Vec<IpAddr> = Vec::new();
        for addr in resolved {
            if !ips.contains(&addr.ip()) {
                ips.push(addr.ip());
            }
        }
        if ips.is_empty() {
            return Err(SdkError::InvalidUrl(format!(
                "esphome host '{host}' resolved to no addresses"
            )));
        }

        // Fail closed on SSRF / cloud metadata / non-allowed CIDRs before connecting.
        self.egress.check_host_and_ips(host, &ips)?;

        let mut stream: Option<TcpStream> = None;
        for ip in ips {
            let addr = SocketAddr::new(ip, self.port);
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(connected)) => {
                    let _ = connected.set_nodelay(true);
                    stream = Some(connected);
                    break;
                }
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "esphome TCP connect attempt failed");
                }
                Err(_) => {
                    tracing::debug!(%addr, "esphome TCP connect attempt timed out");
                }
            }
        }

        let stream = stream.ok_or_else(|| {
            SdkError::Disconnected(format!(
                "could not open a TCP connection to '{host}' on port {}",
                self.port
            ))
        })?;

        match &self.encryption {
            Some(psk) => {
                // A silent peer must not be able to hold the handshake open forever.
                let handshake = tokio::time::timeout(
                    self.connect_timeout,
                    NoiseTransport::connect(stream, psk, self.expected_node_name.as_deref()),
                )
                .await
                .map_err(|_| {
                    SdkError::Timeout("esphome noise handshake timed out".to_string())
                })??;
                Ok(Box::new(
                    handshake.with_max_frame_bytes(self.max_frame_bytes),
                ))
            }
            None => Ok(Box::new(PlaintextTransport::with_max_frame_bytes(
                stream,
                self.max_frame_bytes,
            ))),
        }
    }
}

/// Deterministic in-memory connector backed by [`tokio::io::duplex`] for tests.
///
/// Each connection attempt hands a fresh server-side stream to the paired receiver,
/// so a mock node can run either the plaintext or Noise responder handshake.
#[derive(Clone)]
pub struct DuplexEsphomeConnector {
    buffer_size: usize,
    encryption: Option<(NoisePsk, Option<String>)>,
    max_frame_bytes: usize,
    server_tx: mpsc::UnboundedSender<tokio::io::DuplexStream>,
}

impl std::fmt::Debug for DuplexEsphomeConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DuplexEsphomeConnector")
            .field("buffer_size", &self.buffer_size)
            .field("encrypted", &self.encryption.is_some())
            .finish()
    }
}

impl DuplexEsphomeConnector {
    /// Creates a plaintext in-memory connector and its server-side stream receiver.
    pub fn plaintext(
        buffer_size: usize,
    ) -> (Self, mpsc::UnboundedReceiver<tokio::io::DuplexStream>) {
        Self::build(buffer_size, None)
    }

    /// Creates a Noise in-memory connector and its server-side stream receiver.
    pub fn noise(
        buffer_size: usize,
        psk: NoisePsk,
        expected_node_name: Option<String>,
    ) -> (Self, mpsc::UnboundedReceiver<tokio::io::DuplexStream>) {
        Self::build(buffer_size, Some((psk, expected_node_name)))
    }

    fn build(
        buffer_size: usize,
        encryption: Option<(NoisePsk, Option<String>)>,
    ) -> (Self, mpsc::UnboundedReceiver<tokio::io::DuplexStream>) {
        let (server_tx, server_rx) = mpsc::unbounded_channel();
        (
            Self {
                buffer_size: buffer_size.max(512),
                encryption,
                max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
                server_tx,
            },
            server_rx,
        )
    }

    /// Overrides the maximum frame payload size.
    pub fn with_max_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_bytes = max_bytes.max(32);
        self
    }
}

#[async_trait]
impl EsphomeConnector for DuplexEsphomeConnector {
    async fn connect(&self) -> SdkResult<Box<dyn FrameTransport>> {
        let (client, server) = tokio::io::duplex(self.buffer_size);
        self.server_tx
            .send(server)
            .map_err(|_| SdkError::Disconnected("duplex test peer closed".to_string()))?;

        match &self.encryption {
            Some(pair) => {
                let transport = NoiseTransport::connect(client, &pair.0, pair.1.as_deref())
                    .await?
                    .with_max_frame_bytes(self.max_frame_bytes);
                Ok(Box::new(transport))
            }
            None => Ok(Box::new(PlaintextTransport::with_max_frame_bytes(
                client,
                self.max_frame_bytes,
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plaintext_pair() -> (
        PlaintextTransport<tokio::io::DuplexStream>,
        PlaintextTransport<tokio::io::DuplexStream>,
    ) {
        let (a, b) = tokio::io::duplex(8192);
        (PlaintextTransport::new(a), PlaintextTransport::new(b))
    }

    async fn read_client_handshake_frame(stream: &mut tokio::io::DuplexStream) -> Vec<u8> {
        loop {
            let frame = read_raw_frame(stream, MAX_NOISE_HANDSHAKE_FRAME_BYTES)
                .await
                .unwrap()
                .unwrap();
            if !frame.is_empty() {
                return frame;
            }
        }
    }

    async fn expect_error(mut transport: PlaintextTransport<tokio::io::DuplexStream>) {
        let result = tokio::time::timeout(Duration::from_millis(500), transport.recv_frame()).await;
        match result {
            Ok(Err(_)) => {}
            Ok(Ok(frame)) => panic!("expected an error, got frame {frame:?}"),
            Err(_) => panic!("expected a protocol error, got a timeout"),
        }
    }

    #[tokio::test]
    async fn plaintext_roundtrip() {
        let (mut client, mut server) = plaintext_pair();
        client.send_frame(20, &[0x08, 0x01]).await.unwrap();
        let (msg_type, payload) = server.recv_frame().await.unwrap().unwrap();
        assert_eq!(msg_type, 20);
        assert_eq!(payload, vec![0x08, 0x01]);

        server.send_frame(47, &[]).await.unwrap();
        let (msg_type, payload) = client.recv_frame().await.unwrap().unwrap();
        assert_eq!(msg_type, 47);
        assert!(payload.is_empty());
    }

    #[tokio::test]
    async fn plaintext_clean_eof_returns_none() {
        let (mut client, server) = plaintext_pair();
        drop(server);
        assert!(client.recv_frame().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn plaintext_rejects_wrong_indicator() {
        let (mut raw, server) = tokio::io::duplex(4096);
        let transport = PlaintextTransport::new(server);
        raw.write_all(&[0x01, 0x02, 0x02, 0x08]).await.unwrap();
        expect_error(transport).await;
    }

    #[tokio::test]
    async fn plaintext_rejects_overlong_length_varint() {
        let (mut raw, server) = tokio::io::duplex(4096);
        let transport = PlaintextTransport::new(server);
        raw.write_all(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01])
            .await
            .unwrap();
        expect_error(transport).await;
    }

    #[tokio::test]
    async fn plaintext_rejects_truncated_length_varint() {
        let (mut raw, server) = tokio::io::duplex(4096);
        let transport = PlaintextTransport::new(server);
        raw.write_all(&[0x00, 0x80]).await.unwrap();
        drop(raw);
        expect_error(transport).await;
    }

    #[tokio::test]
    async fn plaintext_rejects_oversized_length_before_allocating() {
        let (mut raw, server) = tokio::io::duplex(4096);
        let transport = PlaintextTransport::with_max_frame_bytes(server, 32);
        let mut frame = vec![0x00];
        encode_varint_u32(33, &mut frame);
        raw.write_all(&frame).await.unwrap();
        expect_error(transport).await;
    }

    #[tokio::test]
    async fn plaintext_waits_for_a_partial_body_after_a_complete_header() {
        // body_len 2, msg_type 20, one body byte so far -> wait, do not fail.
        let (mut raw, server) = tokio::io::duplex(4096);
        let mut transport = PlaintextTransport::with_max_frame_bytes(server, 8);
        raw.write_all(&[0x00, 0x02, 0x14, 0x01]).await.unwrap();
        let result = tokio::time::timeout(Duration::from_millis(50), transport.recv_frame()).await;
        assert!(result.is_err(), "partial frame must wait, not fail");

        raw.write_all(&[0x02]).await.unwrap();
        let (msg_type, payload) = transport.recv_frame().await.unwrap().unwrap();
        assert_eq!(msg_type, 20);
        assert_eq!(payload, vec![0x01, 0x02]);
    }

    #[test]
    fn plaintext_decodes_a_zero_length_body_frame() {
        // 0x00 indicator, body_len 0, msg_type 7 (PingRequest), no body bytes.
        let buf = BytesMut::from(&[0x00u8, 0x00, 0x07][..]);
        let (msg_type, payload, consumed) =
            PlaintextTransport::<tokio::io::DuplexStream>::try_parse(&buf, 64)
                .expect("zero-length body is valid")
                .expect("frame is complete");
        assert_eq!(msg_type, 7);
        assert!(payload.is_empty());
        assert_eq!(consumed, 3);
    }

    #[tokio::test]
    async fn plaintext_send_frame_is_byte_exact_and_body_only() {
        let (client_stream, mut raw) = tokio::io::duplex(4096);
        let mut transport = PlaintextTransport::new(client_stream);
        transport.send_frame(1, &[0x0a, 0x00]).await.unwrap();

        let mut out = [0u8; 5];
        raw.read_exact(&mut out).await.unwrap();
        assert_eq!(
            out,
            [0x00, 0x02, 0x01, 0x0a, 0x00],
            "body_len must be the protobuf body length only"
        );
    }

    #[tokio::test]
    async fn plaintext_decodes_two_back_to_back_frames() {
        let (mut client, mut server) = plaintext_pair();
        client.send_frame(20, &[0x01]).await.unwrap();
        client.send_frame(7, &[]).await.unwrap();

        let (msg_type, payload) = server.recv_frame().await.unwrap().unwrap();
        assert_eq!(msg_type, 20);
        assert_eq!(payload, vec![0x01]);
        let (msg_type, payload) = server.recv_frame().await.unwrap().unwrap();
        assert_eq!(msg_type, 7);
        assert!(payload.is_empty());
    }

    #[tokio::test]
    async fn plaintext_two_byte_message_type_keeps_body_only_length() {
        let body = vec![0x08, 0x01, 0x10, 0x02];
        let (client_stream, mut raw) = tokio::io::duplex(4096);
        let mut transport = PlaintextTransport::new(client_stream);
        transport.send_frame(300, &body).await.unwrap();

        let mut out = vec![0u8; 4 + body.len()];
        raw.read_exact(&mut out).await.unwrap();
        assert_eq!(&out[..2], &[0x00, 0x04], "body_len must equal body.len()");
        assert_eq!(&out[2..4], &[0xac, 0x02], "msg_type 300 varint");
        assert_eq!(&out[4..], &body[..]);

        // The captured bytes decode back to the same message type and body.
        let buf = BytesMut::from(&out[..]);
        let (msg_type, payload, consumed) =
            PlaintextTransport::<tokio::io::DuplexStream>::try_parse(&buf, 64)
                .unwrap()
                .unwrap();
        assert_eq!(msg_type, 300);
        assert_eq!(payload, body);
        assert_eq!(consumed, out.len());
    }

    #[tokio::test]
    async fn plaintext_rejects_truncated_payload() {
        let (mut raw, server) = tokio::io::duplex(4096);
        let transport = PlaintextTransport::new(server);
        raw.write_all(&[0x00, 0x05, 0x14, 0x01]).await.unwrap();
        drop(raw);
        expect_error(transport).await;
    }

    #[tokio::test]
    async fn plaintext_rejects_malformed_message_type_varint() {
        let (mut raw, server) = tokio::io::duplex(4096);
        let transport = PlaintextTransport::new(server);
        // Frame declares 5 bytes: five continuation bytes and no terminator.
        raw.write_all(&[0x00, 0x05, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00])
            .await
            .unwrap();
        expect_error(transport).await;
    }

    #[tokio::test]
    async fn plaintext_rejects_message_type_zero() {
        let (mut raw, server) = tokio::io::duplex(4096);
        let transport = PlaintextTransport::new(server);
        raw.write_all(&[0x00, 0x01, 0x00]).await.unwrap();
        expect_error(transport).await;
    }

    #[tokio::test]
    async fn plaintext_enforces_send_cap() {
        let (mut client, _server) = plaintext_pair();
        let mut small = PlaintextTransport::with_max_frame_bytes(tokio::io::duplex(4096).0, 8);
        let err = small.send_frame(20, &[0u8; 32]).await.unwrap_err();
        assert!(matches!(err, SdkError::PayloadTooLarge { .. }));
        let _ = client.send_frame(20, &[0u8; 4]).await;
    }

    #[test]
    fn noise_psk_parsing_and_redaction() {
        let raw = [7u8; 32];
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let psk = NoisePsk::parse_base64(&encoded).unwrap();
        assert_eq!(psk.as_bytes(), &raw);
        assert_eq!(format!("{psk:?}"), "NoisePsk([redacted])");
        assert!(!format!("{psk:?}").contains('7'));

        assert!(NoisePsk::parse_base64("not base64!!").is_err());
        let short = base64::engine::general_purpose::STANDARD.encode([1u8; 16]);
        assert!(NoisePsk::parse_base64(&short).is_err());

        let generated = NoisePsk::generate().unwrap();
        assert_ne!(generated.as_bytes(), &[0u8; 32]);
    }

    #[tokio::test]
    async fn noise_handshake_and_encrypted_exchange() {
        let psk = NoisePsk::from_bytes([0x42; 32]);
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);

        let server_psk = psk.clone();
        let server = tokio::spawn(async move {
            let mut transport = NoiseTransport::accept(server_stream, &server_psk, "attic-node")
                .await
                .unwrap();
            let (msg_type, payload) = transport.recv_frame().await.unwrap().unwrap();
            assert_eq!(msg_type, 20);
            assert_eq!(payload, vec![0xde, 0xad]);
            transport.send_frame(21, &[0x01]).await.unwrap();
        });

        let mut client = NoiseTransport::connect(client_stream, &psk, Some("attic-node"))
            .await
            .unwrap();
        assert_eq!(client.peer_name(), Some("attic-node"));
        client.send_frame(20, &[0xde, 0xad]).await.unwrap();
        let (msg_type, payload) = client.recv_frame().await.unwrap().unwrap();
        assert_eq!(msg_type, 21);
        assert_eq!(payload, vec![0x01]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn noise_connection_rejects_wrong_psk() {
        let client_psk = NoisePsk::from_bytes([0x11; 32]);
        let server_psk = NoisePsk::from_bytes([0x22; 32]);
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);

        let server = tokio::spawn(async move {
            NoiseTransport::accept(server_stream, &server_psk, "attic-node").await
        });

        let client_result = tokio::time::timeout(
            Duration::from_secs(2),
            NoiseTransport::connect(client_stream, &client_psk, None),
        )
        .await
        .expect("client handshake must not hang");
        assert!(client_result.is_err(), "wrong PSK must fail the handshake");

        let server_result = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server handshake must not hang")
            .unwrap();
        assert!(
            server_result.is_err(),
            "responder must reject the wrong PSK"
        );
    }

    #[tokio::test]
    async fn noise_connection_rejects_name_mismatch() {
        let psk = NoisePsk::from_bytes([0x33; 32]);
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);
        let server_psk = psk.clone();
        let server = tokio::spawn(async move {
            let _ = NoiseTransport::accept(server_stream, &server_psk, "attic-node").await;
        });
        let result = NoiseTransport::connect(client_stream, &psk, Some("kitchen-node")).await;
        assert!(result.is_err());
        let _ = server.await;
    }

    #[tokio::test]
    async fn noise_rejects_tampered_ciphertext() {
        let psk = NoisePsk::from_bytes([0x44; 32]);
        // Complete both handshakes over a pair and then corrupt a ciphertext at the
        // CipherState level; the AEAD tag must fail.
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        let mut initiator = NoiseHandshake::initiator(&psk);
        let mut responder = NoiseHandshake::responder(&psk);
        let m1 = initiator.write_message_1().unwrap();
        let mut body = vec![0x00];
        body.extend_from_slice(&m1);
        write_raw_frame(&mut a, &body).await.unwrap();
        let frame = read_raw_frame(&mut b, MAX_NOISE_HANDSHAKE_FRAME_BYTES)
            .await
            .unwrap()
            .unwrap();
        responder.read_message_1(&frame[1..]).unwrap();
        let _ = write_raw_frame(&mut b, b"\x01attic-node\x00").await;
        let m2 = responder.write_message_2().unwrap();
        let mut body = vec![0x00];
        body.extend_from_slice(&m2);
        write_raw_frame(&mut b, &body).await.unwrap();
        initiator.read_message_2(&m2).unwrap();

        let (mut server_send, _server_recv) = responder.split().unwrap();
        let (_, mut client_recv) = initiator.split().unwrap();
        let mut ciphertext = server_send
            .encrypt(&[], &[0x00, 0x14, 0x00, 0x01, 0x08])
            .unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xff;
        assert!(client_recv.decrypt(&[], &ciphertext).is_err());
    }

    #[tokio::test]
    async fn noise_transport_rejects_tampered_frame_on_the_wire() {
        let psk = NoisePsk::from_bytes([0x55; 32]);
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);

        let server_psk = psk.clone();
        let server = tokio::spawn(async move {
            let mut stream = server_stream;
            let mut handshake = NoiseHandshake::responder(&server_psk);
            let first = read_client_handshake_frame(&mut stream).await;
            handshake.read_message_1(&first[1..]).unwrap();
            write_raw_frame(&mut stream, b"\x01attic-node\x00")
                .await
                .unwrap();
            let m2 = handshake.write_message_2().unwrap();
            let mut body = vec![0x00];
            body.extend_from_slice(&m2);
            write_raw_frame(&mut stream, &body).await.unwrap();

            let (mut send_cipher, _recv_cipher) = handshake.split().unwrap();
            let mut ciphertext = send_cipher
                .encrypt(&[], &[0x00, 0x14, 0x00, 0x01, 0x08])
                .unwrap();
            let last = ciphertext.len() - 1;
            ciphertext[last] ^= 0x01;
            let mut header = [0u8; 3];
            header[0] = NOISE_INDICATOR;
            header[1..].copy_from_slice(&(ciphertext.len() as u16).to_be_bytes());
            stream.write_all(&header).await.unwrap();
            stream.write_all(&ciphertext).await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut client = NoiseTransport::connect(client_stream, &psk, Some("attic-node"))
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), client.recv_frame()).await;
        match result {
            Ok(Err(_)) => {}
            other => panic!("tampered ciphertext must be rejected, got {other:?}"),
        }
        let _ = server.await;
    }

    #[tokio::test]
    async fn noise_transport_rejects_garbage_frame_indicator() {
        let psk = NoisePsk::from_bytes([0x66; 32]);
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);
        let server_psk = psk.clone();

        let server = tokio::spawn(async move {
            let mut stream = server_stream;
            let mut handshake = NoiseHandshake::responder(&server_psk);
            let first = read_client_handshake_frame(&mut stream).await;
            handshake.read_message_1(&first[1..]).unwrap();
            write_raw_frame(&mut stream, b"\x01attic-node\x00")
                .await
                .unwrap();
            let m2 = handshake.write_message_2().unwrap();
            let mut body = vec![0x00];
            body.extend_from_slice(&m2);
            write_raw_frame(&mut stream, &body).await.unwrap();
            stream.write_all(&[0x7f, 0x00, 0x20]).await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut client = NoiseTransport::connect(client_stream, &psk, None)
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), client.recv_frame()).await;
        assert!(matches!(result, Ok(Err(_))));
        let _ = server.await;
    }

    #[tokio::test]
    async fn noise_transport_rejects_oversized_declared_frame() {
        let psk = NoisePsk::from_bytes([0x77; 32]);
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);
        let server_psk = psk.clone();

        let server = tokio::spawn(async move {
            let mut stream = server_stream;
            let mut handshake = NoiseHandshake::responder(&server_psk);
            let first = read_client_handshake_frame(&mut stream).await;
            handshake.read_message_1(&first[1..]).unwrap();
            write_raw_frame(&mut stream, b"\x01attic-node\x00")
                .await
                .unwrap();
            let m2 = handshake.write_message_2().unwrap();
            let mut body = vec![0x00];
            body.extend_from_slice(&m2);
            write_raw_frame(&mut stream, &body).await.unwrap();
            stream.write_all(&[0x01, 0xff, 0xff]).await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut client = NoiseTransport::connect(client_stream, &psk, None)
            .await
            .unwrap()
            .with_max_frame_bytes(64);
        let result = tokio::time::timeout(Duration::from_secs(1), client.recv_frame()).await;
        match result {
            Ok(Err(SdkError::PayloadTooLarge { .. })) => {}
            other => panic!("oversized noise frame must be rejected, got {other:?}"),
        }
        let _ = server.await;
    }

    #[test]
    fn cipher_state_rejects_nonce_exhaustion() {
        let mut cipher = CipherState::with_nonce_for_test([0x01; 32], u64::MAX);
        assert!(cipher.encrypt(&[], b"payload").is_err());
        assert!(cipher.decrypt(&[], &[0u8; 32]).is_err());
    }

    #[test]
    fn cipher_state_roundtrip_and_tag_check() {
        let mut a = CipherState::new([0x09; 32]);
        let mut b = CipherState::new([0x09; 32]);
        let ct = a.encrypt(b"hello", b"world").unwrap();
        assert_eq!(b.decrypt(b"hello", &ct).unwrap(), b"world");
        assert!(b.decrypt(b"other", &ct).is_err());
    }

    #[test]
    fn symmetric_state_mixes_protocol_name_and_prologue() {
        let a = SymmetricState::new();
        let b = SymmetricState::new();
        assert_eq!(a.h, b.h);
        assert_eq!(a.ck, b.ck);
        let mut hasher = Sha256::new();
        hasher.update(b"Noise_NNpsk0_25519_ChaChaPoly_SHA256");
        let init: [u8; 32] = hasher.finalize().into();
        assert_ne!(a.h, init, "prologue must be mixed into the hash");
    }

    #[test]
    fn handshake_rejects_reordering_replays_and_premature_split() {
        let psk = NoisePsk::from_bytes([0x42; 32]);
        assert!(NoiseHandshake::initiator(&psk).split().is_err());
        let mut client = NoiseHandshake::initiator(&psk);
        let mut server = NoiseHandshake::responder(&psk);
        assert!(client.read_message_2(&[]).is_err());
        assert!(server.write_message_2().is_err());
        let m1 = client.write_message_1().unwrap();
        assert!(client.write_message_1().is_err());
        server.read_message_1(&m1).unwrap();
        assert!(server.read_message_1(&m1).is_err());
        let m2 = server.write_message_2().unwrap();
        assert!(server.write_message_2().is_err());
        let mut invalid = m2.clone();
        invalid[HASH_LEN] ^= 1;
        assert!(client.read_message_2(&invalid).is_err());
        client.read_message_2(&m2).unwrap();
        assert!(client.read_message_2(&m2).is_err());
        let (send, recv) = client.split().unwrap();
        assert_ne!(send.key, recv.key);
        assert_ne!(send.key, [0u8; 32]);
    }

    #[test]
    fn noise_frame_bounds_are_rejected_cleanly() {
        let short = BytesMut::from(&[0x01u8, 0x00, 0x01][..]);
        assert!(NoiseTransport::<tokio::io::DuplexStream>::try_parse(&short, 64).is_err());

        let huge = BytesMut::from(&[0x01u8, 0xff, 0xff][..]);
        assert!(matches!(
            NoiseTransport::<tokio::io::DuplexStream>::try_parse(&huge, 64),
            Err(SdkError::PayloadTooLarge { .. })
        ));
    }

    /// The observable result of one complete deterministic handshake.
    struct HandshakeTranscript {
        tag: [u8; TAG_LEN],
        initiator_send: [u8; 32],
        initiator_recv: [u8; 32],
        responder_send: [u8; 32],
        responder_recv: [u8; 32],
    }

    /// Runs a full `NNpsk0` handshake from fixed seeds and returns the message-1
    /// MAC tag plus the four split keys, so tests can compare whole sessions.
    fn deterministic_handshake(
        psk: &NoisePsk,
        initiator_seed: [u8; 32],
        responder_seed: [u8; 32],
    ) -> HandshakeTranscript {
        let mut initiator =
            NoiseHandshake::initiator(psk).with_local_ephemeral_for_test(initiator_seed);
        let mut responder =
            NoiseHandshake::responder(psk).with_local_ephemeral_for_test(responder_seed);

        let message_1 = initiator.write_message_1().unwrap();
        responder.read_message_1(&message_1).unwrap();
        let message_2 = responder.write_message_2().unwrap();
        initiator.read_message_2(&message_2).unwrap();

        let tag: [u8; TAG_LEN] = message_1[message_1.len() - TAG_LEN..]
            .try_into()
            .expect("tag length");

        let (initiator_send, initiator_recv) = initiator.split().unwrap();
        let (responder_send, responder_recv) = responder.split().unwrap();
        assert_eq!(initiator_send.key, responder_recv.key);
        assert_eq!(initiator_recv.key, responder_send.key);

        HandshakeTranscript {
            tag,
            initiator_send: initiator_send.key,
            initiator_recv: initiator_recv.key,
            responder_send: responder_send.key,
            responder_recv: responder_recv.key,
        }
    }

    #[test]
    fn psk_handshake_mixes_ephemeral_public_key_into_every_session() {
        // Spec 9.2: each `e` token does MixHash(e.public_key) *and*
        // MixKey(e.public_key). Without the MixKey every session that reuses the
        // same PSK would derive the same first cipher key and reuse Poly1305 keys.
        let psk = NoisePsk::from_bytes([0x5a; 32]);
        let first = deterministic_handshake(&psk, [0x11; 32], [0x21; 32]);
        let second = deterministic_handshake(&psk, [0x12; 32], [0x21; 32]);

        assert_ne!(
            first.tag, second.tag,
            "different ephemerals must produce different message-1 MAC tags"
        );
        assert_ne!(
            first.initiator_send, second.initiator_send,
            "different ephemerals must produce different initiator send keys"
        );
        assert_ne!(
            first.responder_send, second.responder_send,
            "different ephemerals must produce different responder send keys"
        );

        // Fixed ephemerals replay exactly, which is what makes the check above
        // meaningful rather than a CSPRNG comparison.
        let replay = deterministic_handshake(&psk, [0x11; 32], [0x21; 32]);
        assert_eq!(first.tag, replay.tag);
        assert_eq!(first.initiator_send, replay.initiator_send);
        assert_eq!(first.initiator_recv, replay.initiator_recv);
        assert_eq!(first.responder_recv, replay.responder_recv);
    }

    /// Small-order X25519 points: the identity, the point at u=1, and the
    /// canonical order-8 point from the X25519 test vectors.
    const SMALL_ORDER_PUBLIC_KEYS: [[u8; 32]; 3] = [
        [0u8; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
    ];

    fn assert_contributory_rejection(err: SdkError) {
        assert!(
            matches!(err, SdkError::Protocol(_)),
            "expected a protocol error, got {err}"
        );
        let text = err.to_string();
        assert!(
            text.contains("contributory") || text.contains("low-order"),
            "expected a low-order key rejection, got '{text}'"
        );
    }

    #[test]
    fn noise_rejects_low_order_ephemeral_public_keys() {
        let psk = NoisePsk::from_bytes([0x6b; 32]);

        for key in SMALL_ORDER_PUBLIC_KEYS {
            // Initiator processing message 2 carrying a low-order responder key.
            let mut initiator =
                NoiseHandshake::initiator(&psk).with_local_ephemeral_for_test([0x31; 32]);
            let _ = initiator.write_message_1().unwrap();
            let mut message_2 = vec![0u8; HASH_LEN + TAG_LEN];
            message_2[..HASH_LEN].copy_from_slice(&key);
            assert_contributory_rejection(initiator.read_message_2(&message_2).unwrap_err());

            // Responder processing message 1 carrying a low-order initiator key.
            let mut responder = NoiseHandshake::responder(&psk);
            let mut message_1 = vec![0u8; HASH_LEN + TAG_LEN];
            message_1[..HASH_LEN].copy_from_slice(&key);
            assert_contributory_rejection(responder.read_message_1(&message_1).unwrap_err());

            // And the direct helper used by both read paths.
            assert_contributory_rejection(checked_public_key(&key).unwrap_err());
        }
    }

    #[tokio::test]
    async fn tcp_connector_rejects_metadata_hostname_before_dns() {
        let connector = TcpEsphomeConnector::new(
            "metadata.google.internal",
            EgressPolicy::local_only(["127.0.0.0/8"]),
        );
        match connector.connect().await {
            Err(SdkError::EgressDenied(_)) => {}
            Err(other) => panic!("metadata hostname must be egress-denied, got {other}"),
            Ok(_) => panic!("metadata hostname unexpectedly resolved and connected"),
        }
    }

    #[tokio::test]
    async fn tcp_noise_handshake_times_out_on_a_silent_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback listener");
        let port = listener.local_addr().expect("local addr").port();

        // Accept the connection and then stay silent forever; only the Adapter's
        // handshake timeout can end this.
        let silent_peer = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let connector =
            TcpEsphomeConnector::new("127.0.0.1", EgressPolicy::local_only(["127.0.0.0/8"]))
                .with_port(port)
                .with_noise_psk(NoisePsk::from_bytes([0x77; 32]))
                .with_connect_timeout(Duration::from_millis(150));

        match connector.connect().await {
            Err(SdkError::Timeout(_)) => {}
            Err(other) => panic!("silent peer must time out, got {other}"),
            Ok(_) => panic!("silent peer unexpectedly completed a handshake"),
        }
        silent_peer.abort();
    }
}
