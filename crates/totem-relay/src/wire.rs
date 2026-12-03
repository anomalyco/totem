//! Wire format shared by the relay rendezvous server, the home hub tunnel and the
//! client tunnel.
//!
//! This module is the single source of truth for every byte that crosses a socket in
//! `totem-relay`. Four layers are defined, from the outside in:
//!
//! 1. **Relay control plane** ([`RelayControl`]) — the only bytes the relay server itself
//!    reads. A control frame carries a hub's claim to a routing slot, the relay's
//!    proof-of-possession challenge, the hub's signed answer, a hub-issued client admission
//!    ticket, an admission or an eviction. It is deliberately *not* secret: it is exactly the
//!    metadata the relay is trusted to see. It is recognised by its own [`RELAY_CONTROL_MAGIC`]
//!    prefix so it can never be confused with an endpoint frame.
//! 2. **Relay envelope** ([`RelayToHub`], [`RelayToClient`], [`encode_hub_to_client`]) —
//!    opaque frame forwarding. It carries a routing tag and a [`SessionId`] plus an *opaque*
//!    inner frame. The relay never parses the inner frame, so it can never observe a plaintext
//!    HTTP request, an SSE event, a bearer token or a device state.
//! 3. **Frame header + Noise handshake** ([`FrameHeader`], [`NoiseHandshakeFrame`]) — a fixed
//!    15-byte header followed by a fixed-size Noise XK handshake message or an AEAD
//!    ciphertext. Handshake messages are ephemeral and static X25519 public keys, so they
//!    contain no secrets; everything after them is sealed.
//! 4. **Tunnel message** ([`TunnelMessage`]) — the AEAD plaintext. This is where HTTP
//!    request heads, bearer tokens, response bodies and SSE chunks live, and it is only
//!    ever produced or consumed by the two tunnel endpoints.
//!
//! # What the relay can see
//!
//! The tunnel is **end-to-end encrypted, with metadata visible to the relay**. Concretely, a
//! relay (and anyone who can observe its traffic) learns: the hub id a connection claims, the
//! source IP of every connection, how many clients a household has, when a session starts and
//! ends, how long it lasts, and — before padding — the size of each frame. It never learns a
//! plaintext, a bearer token, a device state, or which enrolled device a session belongs to
//! (the client's static key is encrypted inside Noise message 3). This crate never describes
//! itself as "zero-knowledge": that would be false, and the difference matters to anyone
//! deciding whether to self-host.
//!
//! Every decoder in this module is total: it bounds-checks before slicing, never panics on
//! attacker-controlled input, and rejects anything that is not exactly the expected shape.

use std::fmt;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{ClientAdmissionTicket, HubRegistrationProof};
use crate::error::RelayError;

// ---------------------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------------------

/// Protocol version spoken by this build.
pub const PROTOCOL_VERSION: u8 = 1;

/// Four magic bytes at the start of every endpoint frame.
pub const FRAME_MAGIC: [u8; 4] = *b"TRLY";

/// Length of the fixed frame header: magic (4) + version (1) + kind (1) + direction (1)
/// + counter (8).
pub const FRAME_HEADER_LEN: usize = 15;

/// Length of the Poly1305 authentication tag appended by ChaCha20-Poly1305.
pub const AEAD_TAG_LEN: usize = 16;

/// Length of the ChaCha20-Poly1305 nonce: 4-byte direction prefix + 8-byte counter.
pub const AEAD_NONCE_LEN: usize = 12;

/// Largest AEAD plaintext accepted or produced in a single frame.
///
/// This is the largest padding bucket ([`crate::crypto::MAX_PAD_BUCKET`]), not the largest
/// application payload: every plaintext is padded to a fixed bucket before it is sealed, so a
/// hostile relay cannot read a request's exact size off the wire. `crypto` asserts that this
/// constant and [`crate::crypto::MAX_PAD_BUCKET`] are the same number.
pub const MAX_PLAINTEXT_BYTES: usize = 64 * 1024;

/// Largest sealed frame: header + padded plaintext + tag.
pub const MAX_SEALED_FRAME_BYTES: usize = FRAME_HEADER_LEN + MAX_PLAINTEXT_BYTES + AEAD_TAG_LEN;

/// Largest single WebSocket message the relay server will read or write.
///
/// Sized to cover the largest envelope the endpoints can legitimately produce, plus the
/// largest control frame, with headroom.
pub const MAX_FRAME_BYTES: usize = 128 * 1024;

/// Largest serialized HTTP request or response head (JSON, including a base64 body).
pub const MAX_HEAD_BYTES: usize = 24 * 1024;

/// Largest tunneled request body.
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024;

/// Largest single response body chunk (SSE frames and JSON bodies are chunked to this).
pub const MAX_BODY_CHUNK_BYTES: usize = 16 * 1024;

/// Largest tunneled HTTP request line + header block read from a local socket.
pub const MAX_LOCAL_HEAD_BYTES: usize = 16 * 1024;

/// Largest number of HTTP headers accepted in a tunneled head.
pub const MAX_HEADER_COUNT: usize = 64;

/// Largest number of concurrently open tunnel streams per E2EE session.
pub const MAX_TUNNEL_STREAMS: usize = 32;

/// Largest accepted value of the monotonic per-direction frame counter.
///
/// Keeps the counter far away from `u64::MAX` so a hostile peer can never drive the
/// counter into a wrap that would permit nonce reuse.
pub const MAX_FRAME_COUNTER: u64 = 1 << 48;

/// Length of a relay routing prefix: 1 tag byte + 8-byte big-endian [`SessionId`].
pub const RELAY_HUB_PREFIX_LEN: usize = 9;

/// Length of a relay-to-client prefix: 1 tag byte.
pub const RELAY_CLIENT_PREFIX_LEN: usize = 1;

/// Largest message the relay will ever read or write, envelope included.
pub const MAX_RELAY_MESSAGE_BYTES: usize = RELAY_HUB_PREFIX_LEN + MAX_SEALED_FRAME_BYTES;

/// Largest relay control frame ([`RelayControl`]) this build will read or write.
///
/// A control frame carries at most a hub id, a session id, two public keys, a key epoch, a
/// ticket and a short reason, so this bound is far above any legitimate frame. It exists so a
/// peer cannot make the relay allocate an unbounded buffer before the frame is validated.
pub const MAX_RELAY_CONTROL_BYTES: usize = 4096;

/// Longest untrusted text this crate will ever surface in a log line or an error.
///
/// Untrusted text means anything a peer or a relay chose: a relay-level error reason, a role
/// string, a query parameter, a stream-reset reason. Such a string is unauthenticated in the
/// relay's case and unbounded in every case, so it is truncated to this many bytes before it
/// is formatted anywhere.
pub const MAX_LOGGED_TEXT_BYTES: usize = 128;

/// Marker appended to text that [`sanitize_untrusted_text`] shortened.
const TRUNCATION_MARKER: &str = "...(truncated)";

/// Truncates and sanitises untrusted, attacker-controlled text so it is safe to log or put in
/// an error message.
///
/// Three things make raw peer text dangerous to format:
///
/// * **Log flooding.** A relay can send a reason of tens of kilobytes; formatted verbatim it
///   would dominate (or fill) a log sink.
/// * **Log injection.** Control characters — a newline above all — let a hostile peer forge
///   additional log lines, and an escape sequence can rewrite a terminal.
/// * **Secret-shaped strings.** Nothing here tries to detect or preserve a credential: a
///   bearer token that arrives in untrusted text is truncated and flattened exactly like any
///   other text, so it cannot be smuggled through this helper into a log.
///
/// The result is at most [`MAX_LOGGED_TEXT_BYTES`] bytes of the input (plus the truncation
/// marker when the input was longer), with every control character replaced by a single space.
/// Truncation happens on a UTF-8 boundary, so the result is always valid text.
#[must_use]
pub fn sanitize_untrusted_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LOGGED_TEXT_BYTES));
    let mut truncated = false;
    for ch in raw.chars() {
        if out.len() + ch.len_utf8() > MAX_LOGGED_TEXT_BYTES {
            truncated = true;
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    if truncated {
        out.push_str(TRUNCATION_MARKER);
    }
    out
}

/// Returns `uri` with any query string removed.
///
/// A query string can carry a credential (`?access_token=…`), so it is never printed by a
/// `Debug` impl or placed in an error message. Used by the redacted `Debug` impls in this
/// module and in [`crate::client_tunnel`].
#[must_use]
pub fn redact_query(uri: &str) -> &str {
    uri.split_once('?').map_or(uri, |(path, _)| path)
}

// The relay's outer cap must cover the largest message the endpoints can legitimately
// produce, otherwise a conforming endpoint would be disconnected by its own relay.
const _: () = assert!(MAX_FRAME_BYTES >= MAX_RELAY_MESSAGE_BYTES);
const _: () = assert!(MAX_FRAME_BYTES >= MAX_RELAY_CONTROL_BYTES);
const _: () = assert!(MAX_PLAINTEXT_BYTES >= 5 + MAX_HEAD_BYTES);
const _: () = assert!(MAX_PLAINTEXT_BYTES >= 5 + MAX_BODY_CHUNK_BYTES);

// ---------------------------------------------------------------------------------------
// Frame kinds, directions and tunnel message kinds
// ---------------------------------------------------------------------------------------

/// Frame kind: Noise XK message 1 (`-> e, es`), client to hub.
pub const KIND_NOISE_MSG1: u8 = 0x03;

/// Frame kind: Noise XK message 2 (`<- e, ee`), hub to client.
pub const KIND_NOISE_MSG2: u8 = 0x04;

/// Frame kind: Noise XK message 3 (`-> s, se`), client to hub.
pub const KIND_NOISE_MSG3: u8 = 0x05;

/// Frame kind: an AEAD-sealed tunnel message.
pub const KIND_SEALED: u8 = 0x10;

/// Direction byte used by handshake frames, which are not direction-bound.
pub const DIR_NONE: u8 = 0x00;

/// Direction byte for frames travelling from the client to the home hub.
pub const DIR_CLIENT_TO_HUB: u8 = 0x01;

/// Direction byte for frames travelling from the home hub to the client.
pub const DIR_HUB_TO_CLIENT: u8 = 0x02;

/// Tunnel message kind: an HTTP request head (plus base64 body).
pub const MSG_HTTP_REQUEST: u8 = 0x01;

/// Tunnel message kind: an HTTP response status + header block.
pub const MSG_HTTP_RESPONSE_HEAD: u8 = 0x02;

/// Tunnel message kind: one chunk of an HTTP response body.
pub const MSG_HTTP_RESPONSE_BODY: u8 = 0x03;

/// Tunnel message kind: the end of an HTTP response body.
pub const MSG_HTTP_RESPONSE_END: u8 = 0x04;

/// Tunnel message kind: an in-band abort of one tunnel stream.
pub const MSG_STREAM_RESET: u8 = 0x05;

/// Tunnel message kind: a graceful teardown of the whole E2EE session.
pub const MSG_GOODBYE: u8 = 0x06;

// ---------------------------------------------------------------------------------------
// Relay envelope tags
// ---------------------------------------------------------------------------------------

/// Relay-to-hub tag: an opaque frame forwarded from `session_id`.
pub const RELAY_TAG_TO_HUB_FRAME: u8 = 0x01;

/// Relay-to-hub tag: `session_id` was admitted and is waiting for a Noise handshake.
pub const RELAY_TAG_PEER_JOINED: u8 = 0x02;

/// Relay-to-hub tag: `session_id` disconnected.
pub const RELAY_TAG_PEER_LEFT: u8 = 0x03;

/// Hub-to-relay tag: route the following opaque frame to `session_id`.
pub const RELAY_TAG_HUB_TO_CLIENT: u8 = 0x04;

/// Hub-to-relay tag: a keepalive. The relay consumes it, resets the hub's idle deadline
/// and never forwards it. No payload beyond the routing tag.
///
/// A keepalive carries no payload, is never forwarded, and is therefore never visible to
/// the other endpoint. It exists only so an idle hub tunnel can prove liveness to the relay
/// without inventing relay traffic.
pub const RELAY_TAG_HUB_KEEPALIVE: u8 = 0x05;

/// Client-to-relay tag: a keepalive. The relay consumes it, resets the client's idle
/// deadline and never forwards it. No payload.
///
/// A keepalive carries no payload, is never forwarded, and is therefore never visible to
/// the other endpoint. The tag cannot collide with a routable client frame: every endpoint
/// frame starts with [`FRAME_MAGIC`], so `0x06` is never the first byte of one.
pub const RELAY_TAG_CLIENT_KEEPALIVE: u8 = 0x06;

/// Relay-to-client tag: an opaque frame forwarded from the home hub.
pub const RELAY_TAG_TO_CLIENT_FRAME: u8 = 0x00;

/// Relay-to-client tag: a relay-level error (never security relevant).
pub const RELAY_TAG_TO_CLIENT_ERROR: u8 = 0x7F;

/// Four magic bytes at the start of every relay control frame.
///
/// A control frame and an endpoint frame can never be confused: every endpoint frame starts
/// with [`FRAME_MAGIC`] and every control frame with this, and the two differ in their first
/// byte as well as in all four.
pub const RELAY_CONTROL_MAGIC: [u8; 4] = *b"TRLC";

/// Relay control protocol version spoken by this build.
pub const RELAY_CONTROL_VERSION: u8 = 1;

/// WebSocket path served by the relay rendezvous server.
///
/// The path is **generic**: it names no hub. The hub id travels inside
/// [`RelayControl::ClientHello`] / [`RelayControl::HubHello`], i.e. after TLS, so it never
/// appears in a request line, in a proxy access log, or in a `Referer` header.
pub const RELAY_PATH: &str = "/v1/relay";

/// Query parameter naming the connection role.
pub const QUERY_ROLE: &str = "role";

/// Query parameter that older builds used to name the hub. It is now **rejected**.
///
/// Keeping it in the source only so the decoder can refuse it explicitly, with a message that
/// tells an operator what to do, instead of silently ignoring a leaked identifier.
pub const QUERY_HUB_ID: &str = "hub_id";

/// Role value for a home hub connection.
pub const ROLE_HUB: &str = "hub";

/// Role value for a remote client connection.
pub const ROLE_CLIENT: &str = "client";

/// Exact length of a hub identifier: base64url (no padding) of a SHA-256 digest.
pub const HUB_ID_LEN: usize = 43;

/// Largest accepted relay connect URL.
pub const MAX_RELAY_URL_LEN: usize = 2048;

// ---------------------------------------------------------------------------------------
// Small total helpers
// ---------------------------------------------------------------------------------------

/// Copies a fixed-size array out of `bytes` starting at `offset`.
///
/// Returns [`RelayError::InvalidFrame`] instead of panicking when the slice is too short.
pub fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], RelayError> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| RelayError::InvalidFrame("frame offset overflow".to_string()))?;
    let slice = bytes.get(offset..end).ok_or_else(|| {
        RelayError::InvalidFrame(format!(
            "truncated frame: needed {end} bytes, have {}",
            bytes.len()
        ))
    })?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Reads a big-endian `u64` at `offset`.
pub fn read_u64_be(bytes: &[u8], offset: usize) -> Result<u64, RelayError> {
    Ok(u64::from_be_bytes(read_array::<8>(bytes, offset)?))
}

/// Reads a big-endian `u32` at `offset`.
pub fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32, RelayError> {
    Ok(u32::from_be_bytes(read_array::<4>(bytes, offset)?))
}

/// Reads a big-endian `u16` at `offset`.
pub fn read_u16_be(bytes: &[u8], offset: usize) -> Result<u16, RelayError> {
    Ok(u16::from_be_bytes(read_array::<2>(bytes, offset)?))
}

/// Returns `true` when `name` is a base64url (no padding) character.
fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Validates an opaque hub identifier.
///
/// A hub id is exactly [`HUB_ID_LEN`] base64url characters. The relay never interprets it;
/// validation exists only so a hostile peer cannot inject a query delimiter, a path
/// separator or an unbounded string into the routing table.
pub fn validate_hub_id(hub_id: &str) -> Result<(), RelayError> {
    if hub_id.len() != HUB_ID_LEN {
        return Err(RelayError::InvalidConfig(format!(
            "hub id must be exactly {HUB_ID_LEN} characters, got {}",
            hub_id.len()
        )));
    }
    if !hub_id.bytes().all(is_base64url_byte) {
        return Err(RelayError::InvalidConfig(
            "hub id must contain only base64url characters".to_string(),
        ));
    }
    Ok(())
}

/// Derives the opaque routing identifier of a hub from its pinned Ed25519 public key.
///
/// The identifier is `base64url(SHA-256(public_key))`. Because it is a pure function of the
/// identity key, a client that pins the hub's public key can recompute the identifier and
/// refuse to talk to a relay slot that claims a different one.
pub fn hub_id_from_public_key(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    URL_SAFE_NO_PAD.encode(digest)
}

/// Encodes bytes as base64url without padding.
pub fn encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding.
pub fn decode_b64(encoded: &str) -> Result<Vec<u8>, RelayError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| RelayError::InvalidMessage(format!("invalid base64url payload: {e}")))
}

// ---------------------------------------------------------------------------------------
// Frame header
// ---------------------------------------------------------------------------------------

/// The fixed 15-byte header prefixed to every endpoint frame.
///
/// The whole header is authenticated as AEAD associated data, so `kind`, `direction` and
/// `counter` cannot be rewritten in flight without failing the tag check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Protocol version of the frame.
    pub version: u8,
    /// One of the `KIND_*` constants.
    pub kind: u8,
    /// One of the `DIR_*` constants.
    pub direction: u8,
    /// Strictly monotonic per-direction counter. Zero for handshake frames.
    pub counter: u64,
}

impl FrameHeader {
    /// Builds a handshake frame header (direction and counter zeroed).
    pub fn handshake(kind: u8) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            kind,
            direction: DIR_NONE,
            counter: 0,
        }
    }

    /// Builds a sealed frame header.
    pub fn sealed(direction: u8, counter: u64) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            kind: KIND_SEALED,
            direction,
            counter,
        }
    }

    /// Encodes the header to its fixed 15-byte form.
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut out = [0u8; FRAME_HEADER_LEN];
        out[0..4].copy_from_slice(&FRAME_MAGIC);
        out[4] = self.version;
        out[5] = self.kind;
        out[6] = self.direction;
        out[7..FRAME_HEADER_LEN].copy_from_slice(&self.counter.to_be_bytes());
        out
    }

    /// Decodes and validates a header from the start of `bytes`.
    ///
    /// Rejects a wrong magic, an unsupported version and a truncated buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        let magic = read_array::<4>(bytes, 0)?;
        if magic != FRAME_MAGIC {
            return Err(RelayError::InvalidFrame("bad frame magic".to_string()));
        }
        let version = *bytes.get(4).ok_or_else(|| {
            RelayError::InvalidFrame("truncated frame: missing version byte".to_string())
        })?;
        if version != PROTOCOL_VERSION {
            return Err(RelayError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                actual: version,
            });
        }
        let kind = *bytes
            .get(5)
            .ok_or_else(|| RelayError::InvalidFrame("truncated frame: missing kind".to_string()))?;
        let direction = *bytes.get(6).ok_or_else(|| {
            RelayError::InvalidFrame("truncated frame: missing direction".to_string())
        })?;
        let counter = read_u64_be(bytes, 7)?;
        Ok(Self {
            version,
            kind,
            direction,
            counter,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Session identifiers
// ---------------------------------------------------------------------------------------

/// An opaque, relay-assigned identifier for one client session.
///
/// The relay allocates it when it admits a client — that is, *after* it has verified that
/// client's admission ticket — and uses it in every envelope and control frame that refers to
/// that session, so a hub can name exactly one session when it sends [`RelayControl::Evict`].
/// It carries no meaning: it is a routing tag, never a capability, and a peer that guesses one
/// still has to complete the Noise handshake before anything it sends is believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(u64);

impl SessionId {
    /// Wraps a raw relay-assigned value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw relay-assigned value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session-{}", self.0)
    }
}

// ---------------------------------------------------------------------------------------
// Noise handshake frames
// ---------------------------------------------------------------------------------------

/// Step number of Noise XK message 1 (`-> e, es`), client to hub.
pub const NOISE_STEP_1: u8 = 1;

/// Step number of Noise XK message 2 (`<- e, ee`), hub to client.
pub const NOISE_STEP_2: u8 = 2;

/// Step number of Noise XK message 3 (`-> s, se`), client to hub.
pub const NOISE_STEP_3: u8 = 3;

/// Exact length of Noise XK message 1 with an empty payload: a 32-byte ephemeral X25519
/// public key plus a 16-byte ChaCha20-Poly1305 tag, because `es` has already installed a key
/// and the (empty) payload is therefore still authenticated.
pub const NOISE_MSG1_LEN: usize = 48;

/// Exact length of Noise XK message 2 with an empty payload: a 32-byte ephemeral X25519
/// public key plus a 16-byte tag.
pub const NOISE_MSG2_LEN: usize = 48;

/// Exact length of Noise XK message 3 with an empty payload: the client's static X25519 public
/// key encrypted to 48 bytes, plus a 16-byte tag over the empty payload.
pub const NOISE_MSG3_LEN: usize = 64;

/// Largest Noise handshake frame: the header plus the longest handshake message.
pub const MAX_NOISE_HANDSHAKE_FRAME_LEN: usize = FRAME_HEADER_LEN + NOISE_MSG3_LEN;

/// Returns the exact message length a given Noise step must have, or `None` for a step this
/// build does not implement.
#[must_use]
pub const fn noise_message_len(step: u8) -> Option<usize> {
    match step {
        NOISE_STEP_1 => Some(NOISE_MSG1_LEN),
        NOISE_STEP_2 => Some(NOISE_MSG2_LEN),
        NOISE_STEP_3 => Some(NOISE_MSG3_LEN),
        _ => None,
    }
}

/// Returns the frame kind a given Noise step is carried in.
#[must_use]
pub const fn noise_step_kind(step: u8) -> Option<u8> {
    match step {
        NOISE_STEP_1 => Some(KIND_NOISE_MSG1),
        NOISE_STEP_2 => Some(KIND_NOISE_MSG2),
        NOISE_STEP_3 => Some(KIND_NOISE_MSG3),
        _ => None,
    }
}

/// One Noise XK handshake message, wrapped in an endpoint frame header.
///
/// The three messages of `Noise_XK_25519_ChaChaPoly_SHA256` are:
///
/// 1. `-> e, es` — the client's ephemeral key. The relay can read this one.
/// 2. `<- e, ee` — the hub's ephemeral key.
/// 3. `-> s, se` — the client's **static** key, encrypted. This is what hides *which* enrolled
///    device connected from the relay: the relay forwards the bytes and never learns the
///    device's public key, so it cannot link a session to a household member.
///
/// Every step is fixed-length, so the decoder rejects anything else before it hands a byte to
/// `snow`. That keeps the parser total and makes a truncated or padded handshake message a
/// clean protocol error rather than an allocation sized by a peer.
#[derive(Clone, PartialEq, Eq)]
pub struct NoiseHandshakeFrame {
    step: u8,
    message: Vec<u8>,
}

impl fmt::Debug for NoiseHandshakeFrame {
    /// Prints the step and the length only. A handshake message is public (it is ephemeral and
    /// static X25519 public keys), but printing its bytes adds nothing an operator needs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseHandshakeFrame")
            .field("step", &self.step)
            .field("len", &self.message.len())
            .finish()
    }
}

impl NoiseHandshakeFrame {
    /// Builds a step-1 frame from `message`, rejecting any length but [`NOISE_MSG1_LEN`].
    pub fn message_1(message: &[u8]) -> Result<Self, RelayError> {
        Self::new(NOISE_STEP_1, message)
    }

    /// Builds a step-2 frame from `message`, rejecting any length but [`NOISE_MSG2_LEN`].
    pub fn message_2(message: &[u8]) -> Result<Self, RelayError> {
        Self::new(NOISE_STEP_2, message)
    }

    /// Builds a step-3 frame from `message`, rejecting any length but [`NOISE_MSG3_LEN`].
    pub fn message_3(message: &[u8]) -> Result<Self, RelayError> {
        Self::new(NOISE_STEP_3, message)
    }

    /// Builds a frame for an arbitrary step, enforcing that step's exact message length.
    pub fn new(step: u8, message: &[u8]) -> Result<Self, RelayError> {
        let expected = noise_message_len(step).ok_or_else(|| {
            RelayError::InvalidFrame(format!("unknown noise handshake step {step}"))
        })?;
        if message.len() != expected {
            return Err(RelayError::InvalidFrame(format!(
                "noise step {step} message must be exactly {expected} bytes, got {}",
                message.len()
            )));
        }
        Ok(Self {
            step,
            message: message.to_vec(),
        })
    }

    /// The step this frame carries (`1`, `2` or `3`).
    #[must_use]
    pub const fn step(&self) -> u8 {
        self.step
    }

    /// The raw Noise handshake message.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Encodes this frame: a handshake header (direction and counter zeroed) plus the message.
    #[must_use]
    pub fn encode_frame(&self) -> Vec<u8> {
        let kind = noise_step_kind(self.step).unwrap_or(KIND_NOISE_MSG1);
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.message.len());
        out.extend_from_slice(&FrameHeader::handshake(kind).encode());
        out.extend_from_slice(&self.message);
        out
    }

    /// Decodes a Noise handshake frame.
    ///
    /// Rejects a wrong magic or version, an unknown kind, a non-handshake direction or
    /// counter, an unknown step, and any message whose length is not exactly the length that
    /// step requires.
    pub fn decode_frame(frame: &[u8]) -> Result<Self, RelayError> {
        if frame.len() > MAX_NOISE_HANDSHAKE_FRAME_LEN {
            return Err(RelayError::FrameTooLarge {
                actual: frame.len(),
                limit: MAX_NOISE_HANDSHAKE_FRAME_LEN,
            });
        }
        let header = FrameHeader::decode(frame)?;
        let step = match header.kind {
            KIND_NOISE_MSG1 => NOISE_STEP_1,
            KIND_NOISE_MSG2 => NOISE_STEP_2,
            KIND_NOISE_MSG3 => NOISE_STEP_3,
            other => {
                return Err(RelayError::InvalidFrame(format!(
                    "expected a noise handshake kind, got {other}"
                )))
            }
        };
        if header.direction != DIR_NONE || header.counter != 0 {
            return Err(RelayError::InvalidFrame(
                "a noise handshake frame must not set a direction or counter".to_string(),
            ));
        }
        let message = frame.get(FRAME_HEADER_LEN..).ok_or_else(|| {
            RelayError::InvalidFrame("truncated noise handshake frame".to_string())
        })?;
        Self::new(step, message)
    }
}

// ---------------------------------------------------------------------------------------
// Tunnel messages (AEAD plaintext)
// ---------------------------------------------------------------------------------------

/// A tunneled HTTP request head plus its body.
///
/// The body travels base64url-encoded inside the JSON head so a request is always a single
/// tunnel message. `Authorization` headers live here, which is why the relay never sees a
/// bearer token: this struct only ever exists inside an AEAD-sealed frame.
///
/// `Debug` is hand-written (see the impl below): it prints the method, the path, the header
/// *count* and the body *length*, never a header value or a body byte.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestHead {
    /// HTTP method, upper-case ASCII (for example `GET`).
    pub method: String,
    /// Request target including any query string (for example `/v1/paths?x=1`).
    pub uri: String,
    /// Request headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Base64url (no padding) encoded request body. Empty for bodyless methods.
    pub body_b64: String,
}

impl fmt::Debug for HttpRequestHead {
    /// Prints the method, the request path, the header count and the body length.
    ///
    /// Header values carry bearer tokens and cookies, and the body is decrypted plaintext, so
    /// a derived `Debug` would leak both into any log line or panic message that formats a
    /// request head. The query string is dropped too: it can carry a token of its own.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let body_len = decode_b64(&self.body_b64).map_or(self.body_b64.len(), |b| b.len());
        f.debug_struct("HttpRequestHead")
            .field("method", &self.method)
            .field("path", &redact_query(&self.uri))
            .field("header_count", &self.headers.len())
            .field("body_len", &body_len)
            .finish()
    }
}

impl HttpRequestHead {
    /// Builds a request head, encoding `body` as base64url.
    pub fn new(
        method: impl Into<String>,
        uri: impl Into<String>,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Self {
        Self {
            method: method.into(),
            uri: uri.into(),
            headers,
            body_b64: encode_b64(body),
        }
    }

    /// Decodes the request body.
    pub fn body(&self) -> Result<Vec<u8>, RelayError> {
        if self.body_b64.is_empty() {
            return Ok(Vec::new());
        }
        let body = decode_b64(&self.body_b64)?;
        if body.len() > MAX_REQUEST_BODY_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: body.len(),
                limit: MAX_REQUEST_BODY_BYTES,
            });
        }
        Ok(body)
    }

    /// Returns the first header whose name matches `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A tunneled HTTP response status line and header block.
///
/// `Debug` is hand-written (see the impl below): it prints the status and the header *count*,
/// never a header value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseHead {
    /// HTTP status code.
    pub status: u16,
    /// Response headers in wire order.
    pub headers: Vec<(String, String)>,
}

impl fmt::Debug for HttpResponseHead {
    /// Prints the status and the header count only.
    ///
    /// Response headers can carry credentials (`Set-Cookie`, a `WWW-Authenticate` challenge, a
    /// token), so a derived `Debug` that printed them would leak secrets into any log line or
    /// panic message that formats a response head.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponseHead")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .finish()
    }
}

impl HttpResponseHead {
    /// Returns the first header whose name matches `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One AEAD-protected tunnel message.
///
/// `Debug` is hand-written (see the impl below): a body chunk prints its length, a head prints
/// its own redacted `Debug`, and a peer-supplied reason is truncated and sanitised.
#[derive(Clone, PartialEq, Eq)]
pub enum TunnelMessage {
    /// The client asks the hub to perform one HTTP request against the local server.
    HttpRequest {
        /// Stream id, `1..=u32::MAX`.
        stream_id: u32,
        /// The request head and body.
        head: HttpRequestHead,
    },
    /// The hub reports the response status and headers for a stream.
    HttpResponseHead {
        /// Stream id, `1..=u32::MAX`.
        stream_id: u32,
        /// The response status and headers.
        head: HttpResponseHead,
    },
    /// The hub forwards one chunk of a response body.
    HttpResponseBody {
        /// Stream id, `1..=u32::MAX`.
        stream_id: u32,
        /// Raw body bytes, at most [`MAX_BODY_CHUNK_BYTES`].
        data: Vec<u8>,
    },
    /// The hub finished the response body for a stream.
    HttpResponseEnd {
        /// Stream id, `1..=u32::MAX`.
        stream_id: u32,
    },
    /// Either endpoint aborts one stream with a human-readable reason.
    StreamReset {
        /// Stream id, `1..=u32::MAX`.
        stream_id: u32,
        /// Reason, safe to log (never contains credentials).
        reason: String,
    },
    /// Either endpoint tears down the whole E2EE session.
    Goodbye {
        /// Reason, safe to log (never contains credentials).
        reason: String,
    },
}

impl fmt::Debug for TunnelMessage {
    /// Prints stream ids, shapes and sizes — never a header value, a body byte or a raw
    /// peer-supplied reason.
    ///
    /// This is the type that carries decrypted HTTP traffic: a derived `Debug` would print
    /// every `Authorization` header and every response body chunk, which contradicts the
    /// crate's "no secret in a log line" policy. Body chunks therefore print their length
    /// only, heads delegate to their own redacted impls, and reasons — which a peer chooses —
    /// go through [`sanitize_untrusted_text`] so they can neither flood nor inject into a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpRequest { stream_id, head } => f
                .debug_struct("HttpRequest")
                .field("stream_id", stream_id)
                .field("head", head)
                .finish(),
            Self::HttpResponseHead { stream_id, head } => f
                .debug_struct("HttpResponseHead")
                .field("stream_id", stream_id)
                .field("head", head)
                .finish(),
            Self::HttpResponseBody { stream_id, data } => f
                .debug_struct("HttpResponseBody")
                .field("stream_id", stream_id)
                .field("len", &data.len())
                .finish(),
            Self::HttpResponseEnd { stream_id } => f
                .debug_struct("HttpResponseEnd")
                .field("stream_id", stream_id)
                .finish(),
            Self::StreamReset { stream_id, reason } => f
                .debug_struct("StreamReset")
                .field("stream_id", stream_id)
                .field("reason", &sanitize_untrusted_text(reason))
                .finish(),
            Self::Goodbye { reason } => f
                .debug_struct("Goodbye")
                .field("reason", &sanitize_untrusted_text(reason))
                .finish(),
        }
    }
}

impl TunnelMessage {
    /// Returns the stream id this message belongs to, or `None` for [`Self::Goodbye`].
    pub fn stream_id(&self) -> Option<u32> {
        match self {
            Self::HttpRequest { stream_id, .. }
            | Self::HttpResponseHead { stream_id, .. }
            | Self::HttpResponseBody { stream_id, .. }
            | Self::HttpResponseEnd { stream_id }
            | Self::StreamReset { stream_id, .. } => Some(*stream_id),
            Self::Goodbye { .. } => None,
        }
    }

    /// Encodes the message as AEAD plaintext: `kind || stream_id (u32 BE) || payload`.
    ///
    /// Fails closed if the encoded form would exceed [`MAX_PLAINTEXT_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, RelayError> {
        let (kind, stream_id, payload): (u8, u32, Vec<u8>) = match self {
            Self::HttpRequest { stream_id, head } => {
                // Validate the embedded body eagerly so encode and decode enforce the same
                // bounds: a request that could never be decoded is never produced.
                head.body()?;
                (
                    MSG_HTTP_REQUEST,
                    *stream_id,
                    serde_json::to_vec(head).map_err(RelayError::serialization)?,
                )
            }
            Self::HttpResponseHead { stream_id, head } => (
                MSG_HTTP_RESPONSE_HEAD,
                *stream_id,
                serde_json::to_vec(head).map_err(RelayError::serialization)?,
            ),
            Self::HttpResponseBody { stream_id, data } => {
                if data.len() > MAX_BODY_CHUNK_BYTES {
                    return Err(RelayError::FrameTooLarge {
                        actual: data.len(),
                        limit: MAX_BODY_CHUNK_BYTES,
                    });
                }
                (MSG_HTTP_RESPONSE_BODY, *stream_id, data.clone())
            }
            Self::HttpResponseEnd { stream_id } => (MSG_HTTP_RESPONSE_END, *stream_id, Vec::new()),
            Self::StreamReset {
                stream_id,
                reason,
            } => (MSG_STREAM_RESET, *stream_id, reason.as_bytes().to_vec()),
            Self::Goodbye { reason } => (MSG_GOODBYE, 0, reason.as_bytes().to_vec()),
        };

        if stream_id == 0 && kind != MSG_GOODBYE {
            return Err(RelayError::InvalidMessage(
                "stream id 0 is reserved".to_string(),
            ));
        }
        if payload.len() > MAX_HEAD_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: payload.len(),
                limit: MAX_HEAD_BYTES,
            });
        }
        let total = 5usize.saturating_add(payload.len());
        if total > MAX_PLAINTEXT_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: total,
                limit: MAX_PLAINTEXT_BYTES,
            });
        }

        let mut out = Vec::with_capacity(total);
        out.push(kind);
        out.extend_from_slice(&stream_id.to_be_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decodes AEAD plaintext into a tunnel message.
    ///
    /// Rejects truncated buffers, unknown kinds, reserved stream ids, oversized payloads
    /// and any payload that is not valid UTF-8 or JSON as required by its kind.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        if bytes.len() < 5 {
            return Err(RelayError::InvalidMessage(format!(
                "tunnel message needs at least 5 bytes, got {}",
                bytes.len()
            )));
        }
        if bytes.len() > MAX_PLAINTEXT_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: bytes.len(),
                limit: MAX_PLAINTEXT_BYTES,
            });
        }
        let kind = bytes[0];
        let stream_id = read_u32_be(bytes, 1)?;
        let payload = &bytes[5..];

        let require_stream = |stream_id: u32| -> Result<u32, RelayError> {
            if stream_id == 0 {
                return Err(RelayError::InvalidMessage(
                    "stream id 0 is reserved".to_string(),
                ));
            }
            Ok(stream_id)
        };
        let require_head_bound = |len: usize| -> Result<(), RelayError> {
            if len > MAX_HEAD_BYTES {
                return Err(RelayError::FrameTooLarge {
                    actual: len,
                    limit: MAX_HEAD_BYTES,
                });
            }
            Ok(())
        };
        let utf8 = |bytes: &[u8]| -> Result<String, RelayError> {
            String::from_utf8(bytes.to_vec())
                .map_err(|_| RelayError::InvalidMessage("payload is not valid UTF-8".to_string()))
        };

        match kind {
            MSG_HTTP_REQUEST => {
                require_stream(stream_id)?;
                require_head_bound(payload.len())?;
                let head: HttpRequestHead =
                    serde_json::from_slice(payload).map_err(RelayError::serialization)?;
                // Validate the embedded body eagerly so a malformed body never reaches the
                // local HTTP client.
                head.body()?;
                Ok(Self::HttpRequest { stream_id, head })
            }
            MSG_HTTP_RESPONSE_HEAD => {
                require_stream(stream_id)?;
                require_head_bound(payload.len())?;
                let head: HttpResponseHead =
                    serde_json::from_slice(payload).map_err(RelayError::serialization)?;
                Ok(Self::HttpResponseHead { stream_id, head })
            }
            MSG_HTTP_RESPONSE_BODY => {
                require_stream(stream_id)?;
                if payload.len() > MAX_BODY_CHUNK_BYTES {
                    return Err(RelayError::FrameTooLarge {
                        actual: payload.len(),
                        limit: MAX_BODY_CHUNK_BYTES,
                    });
                }
                Ok(Self::HttpResponseBody {
                    stream_id,
                    data: payload.to_vec(),
                })
            }
            MSG_HTTP_RESPONSE_END => {
                require_stream(stream_id)?;
                if !payload.is_empty() {
                    return Err(RelayError::InvalidMessage(
                        "response end must not carry a payload".to_string(),
                    ));
                }
                Ok(Self::HttpResponseEnd { stream_id })
            }
            MSG_STREAM_RESET => {
                require_stream(stream_id)?;
                require_head_bound(payload.len())?;
                Ok(Self::StreamReset {
                    stream_id,
                    reason: utf8(payload)?,
                })
            }
            MSG_GOODBYE => {
                if stream_id != 0 {
                    return Err(RelayError::InvalidMessage(
                        "goodbye must use stream id 0".to_string(),
                    ));
                }
                require_head_bound(payload.len())?;
                Ok(Self::Goodbye {
                    reason: utf8(payload)?,
                })
            }
            other => Err(RelayError::InvalidMessage(format!(
                "unknown tunnel message kind {other}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Relay envelope
// ---------------------------------------------------------------------------------------

/// A message the relay server sends to a connected home hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayToHub {
    /// An opaque frame forwarded from `session_id`.
    Frame {
        /// Relay-assigned opaque routing tag for the originating client session.
        session_id: SessionId,
        /// The opaque endpoint frame. The relay never parses this.
        frame: Vec<u8>,
    },
    /// `session_id` was admitted and is waiting for a Noise handshake.
    PeerJoined {
        /// Relay-assigned opaque routing tag.
        session_id: SessionId,
    },
    /// `session_id` disconnected.
    PeerLeft {
        /// Relay-assigned opaque routing tag.
        session_id: SessionId,
    },
}

impl RelayToHub {
    /// Encodes the envelope: `tag || session_id (u64 BE) || rest`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (tag, session_id, rest): (u8, SessionId, &[u8]) = match self {
            Self::Frame { session_id, frame } => (RELAY_TAG_TO_HUB_FRAME, *session_id, frame),
            Self::PeerJoined { session_id } => (RELAY_TAG_PEER_JOINED, *session_id, &[]),
            Self::PeerLeft { session_id } => (RELAY_TAG_PEER_LEFT, *session_id, &[]),
        };
        let mut out = Vec::with_capacity(RELAY_HUB_PREFIX_LEN + rest.len());
        out.push(tag);
        out.extend_from_slice(&session_id.get().to_be_bytes());
        out.extend_from_slice(rest);
        out
    }

    /// Decodes an envelope, rejecting unknown tags, truncated prefixes and oversized frames.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        if bytes.len() < RELAY_HUB_PREFIX_LEN {
            return Err(RelayError::InvalidFrame(format!(
                "relay-to-hub message needs at least {RELAY_HUB_PREFIX_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        if bytes.len() > MAX_RELAY_MESSAGE_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: bytes.len(),
                limit: MAX_RELAY_MESSAGE_BYTES,
            });
        }
        let tag = bytes[0];
        let session_id = SessionId::new(read_u64_be(bytes, 1)?);
        let rest = &bytes[RELAY_HUB_PREFIX_LEN..];
        match tag {
            RELAY_TAG_TO_HUB_FRAME => {
                if rest.len() > MAX_SEALED_FRAME_BYTES {
                    return Err(RelayError::FrameTooLarge {
                        actual: rest.len(),
                        limit: MAX_SEALED_FRAME_BYTES,
                    });
                }
                Ok(Self::Frame {
                    session_id,
                    frame: rest.to_vec(),
                })
            }
            RELAY_TAG_PEER_JOINED => {
                if !rest.is_empty() {
                    return Err(RelayError::InvalidFrame(
                        "peer-joined must not carry a payload".to_string(),
                    ));
                }
                Ok(Self::PeerJoined { session_id })
            }
            RELAY_TAG_PEER_LEFT => {
                if !rest.is_empty() {
                    return Err(RelayError::InvalidFrame(
                        "peer-left must not carry a payload".to_string(),
                    ));
                }
                Ok(Self::PeerLeft { session_id })
            }
            other => Err(RelayError::InvalidFrame(format!(
                "unknown relay-to-hub tag {other}"
            ))),
        }
    }
}

/// A message the relay server sends to a connected client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayToClient {
    /// An opaque frame forwarded from the home hub.
    Frame {
        /// The opaque endpoint frame. The relay never parses this.
        frame: Vec<u8>,
    },
    /// A relay-level error. Never security relevant: the endpoints authenticate each other
    /// independently, so a hostile relay can only cause a connection failure.
    Error {
        /// Human-readable reason.
        reason: String,
    },
}

impl RelayToClient {
    /// Encodes the envelope: `tag || rest`.
    pub fn encode(&self) -> Vec<u8> {
        let (tag, rest): (u8, &[u8]) = match self {
            Self::Frame { frame } => (RELAY_TAG_TO_CLIENT_FRAME, frame),
            Self::Error { reason } => (RELAY_TAG_TO_CLIENT_ERROR, reason.as_bytes()),
        };
        let mut out = Vec::with_capacity(RELAY_CLIENT_PREFIX_LEN + rest.len());
        out.push(tag);
        out.extend_from_slice(rest);
        out
    }

    /// Decodes an envelope, rejecting unknown tags and oversized frames.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        let (tag, rest) = bytes
            .split_first()
            .ok_or_else(|| RelayError::InvalidFrame("empty relay-to-client message".to_string()))?;
        if bytes.len() > MAX_RELAY_MESSAGE_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: bytes.len(),
                limit: MAX_RELAY_MESSAGE_BYTES,
            });
        }
        match *tag {
            RELAY_TAG_TO_CLIENT_FRAME => {
                if rest.len() > MAX_SEALED_FRAME_BYTES {
                    return Err(RelayError::FrameTooLarge {
                        actual: rest.len(),
                        limit: MAX_SEALED_FRAME_BYTES,
                    });
                }
                Ok(Self::Frame {
                    frame: rest.to_vec(),
                })
            }
            RELAY_TAG_TO_CLIENT_ERROR => Ok(Self::Error {
                // The reason is chosen by the relay, which is untrusted: bound it and strip
                // control characters here so no consumer can log it or wrap it in an error
                // without sanitising it first.
                reason: sanitize_untrusted_text(&String::from_utf8_lossy(rest)),
            }),
            other => Err(RelayError::InvalidFrame(format!(
                "unknown relay-to-client tag {other}"
            ))),
        }
    }
}

/// Encodes a hub-to-relay message routing `frame` to `session_id`.
#[must_use]
pub fn encode_hub_to_client(session_id: SessionId, frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_HUB_PREFIX_LEN + frame.len());
    out.push(RELAY_TAG_HUB_TO_CLIENT);
    out.extend_from_slice(&session_id.get().to_be_bytes());
    out.extend_from_slice(frame);
    out
}

/// Encodes a hub keepalive. `session_id` is a routing tag the relay ignores.
///
/// The result is exactly [`RELAY_HUB_PREFIX_LEN`] bytes: [`RELAY_TAG_HUB_KEEPALIVE`]
/// followed by the big-endian session id. The relay consumes it, resets the hub's idle
/// deadline and never forwards it, so the other endpoint never sees it.
#[must_use]
pub fn encode_hub_keepalive(session_id: SessionId) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_HUB_PREFIX_LEN);
    out.push(RELAY_TAG_HUB_KEEPALIVE);
    out.extend_from_slice(&session_id.get().to_be_bytes());
    out
}

/// Encodes a client keepalive (a single tag byte).
///
/// The result is exactly [`RELAY_CLIENT_PREFIX_LEN`] bytes. The relay consumes it, resets
/// the client's idle deadline and never forwards it, so the other endpoint never sees it.
#[must_use]
pub fn encode_client_keepalive() -> Vec<u8> {
    vec![RELAY_TAG_CLIENT_KEEPALIVE]
}

/// Decodes a hub-to-relay message into its `(session_id, opaque frame)` pair.
///
/// [`RELAY_TAG_HUB_KEEPALIVE`] is *not* a routable frame and is rejected here: a keepalive
/// carries no payload, is never forwarded and must never reach the other endpoint, so the
/// relay checks for the keepalive tag before it calls this decoder.
pub fn decode_hub_to_client(bytes: &[u8]) -> Result<(SessionId, Vec<u8>), RelayError> {
    if bytes.len() < RELAY_HUB_PREFIX_LEN {
        return Err(RelayError::InvalidFrame(format!(
            "hub-to-relay message needs at least {RELAY_HUB_PREFIX_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    if bytes.len() > MAX_RELAY_MESSAGE_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: bytes.len(),
            limit: MAX_RELAY_MESSAGE_BYTES,
        });
    }
    if bytes[0] != RELAY_TAG_HUB_TO_CLIENT {
        return Err(RelayError::InvalidFrame(format!(
            "unknown hub-to-relay tag {}",
            bytes[0]
        )));
    }
    let session_id = SessionId::new(read_u64_be(bytes, 1)?);
    let rest = &bytes[RELAY_HUB_PREFIX_LEN..];
    if rest.len() > MAX_SEALED_FRAME_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: rest.len(),
            limit: MAX_SEALED_FRAME_BYTES,
        });
    }
    Ok((session_id, rest.to_vec()))
}

// ---------------------------------------------------------------------------------------
// Rendezvous addressing
// ---------------------------------------------------------------------------------------

/// Which side of a rendezvous a connection claims to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRole {
    /// The home hub, which dials out to the relay.
    Hub,
    /// A remote client, which dials in to the relay.
    Client,
}

impl RelayRole {
    /// Returns the wire value of this role.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hub => ROLE_HUB,
            Self::Client => ROLE_CLIENT,
        }
    }

    /// Parses a wire role value.
    ///
    /// A rejected value is untrusted text (it comes from a query string a client or a proxy
    /// supplied), so it is truncated and sanitised before it appears in the error.
    pub fn parse(raw: &str) -> Result<Self, RelayError> {
        match raw {
            ROLE_HUB => Ok(Self::Hub),
            ROLE_CLIENT => Ok(Self::Client),
            other => Err(RelayError::InvalidConfig(format!(
                "unknown relay role '{}'",
                sanitize_untrusted_text(other)
            ))),
        }
    }
}

/// Parses a relay rendezvous query string into the connection role.
///
/// The **only** authoritative parameter is `role`. A `hub_id` parameter is a hard error: the
/// hub id now travels inside [`RelayControl::ClientHello`] / [`RelayControl::HubHello`], after
/// TLS, so a URL that still carries one is either a stale build or a deliberate attempt to
/// leak a household identifier into a request line, a proxy access log or a `Referer` header.
/// Failing closed keeps both honest. Unknown parameters are ignored so the relay can still be
/// fronted by a proxy that appends its own.
pub fn parse_relay_query(query: &str) -> Result<RelayRole, RelayError> {
    let mut role: Option<RelayRole> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        match key {
            QUERY_ROLE => {
                if role.is_some() {
                    return Err(RelayError::InvalidConfig(
                        "duplicate role parameter".to_string(),
                    ));
                }
                role = Some(RelayRole::parse(value)?);
            }
            QUERY_HUB_ID => {
                return Err(RelayError::InvalidConfig(format!(
                    "'{QUERY_HUB_ID}' is no longer accepted in the request path; send \
                     RelayControl::ClientHello or RelayControl::HubHello after TLS instead"
                )));
            }
            _ => {}
        }
    }
    role.ok_or_else(|| {
        RelayError::InvalidConfig(format!("missing '{QUERY_ROLE}' query parameter"))
    })
}

/// Returns the scheme of a relay URL (`"ws"` or `"wss"`), or `None` for anything else.
///
/// The comparison is exact and case-sensitive: `WSS://` is not a scheme this build speaks,
/// because a URL parser that accepts it would also accept a scheme a proxy might rewrite.
#[must_use]
pub fn relay_url_scheme(url: &str) -> Option<&'static str> {
    if url.starts_with("wss://") {
        Some("wss")
    } else if url.starts_with("ws://") {
        Some("ws")
    } else {
        None
    }
}

/// Extracts the host of a relay URL, without brackets, port, path, query or fragment.
///
/// Returns [`RelayError::RelayUrl`] for a URL with no scheme, no host, embedded userinfo
/// (`user:password@host`, which would leak a credential into a log), a non-numeric port or a
/// control character in the host.
pub fn relay_url_host(url: &str) -> Result<&str, RelayError> {
    let scheme = relay_url_scheme(url).ok_or_else(|| {
        RelayError::RelayUrl("relay URL must start with ws:// or wss://".to_string())
    })?;
    let _ = scheme;
    let rest = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| RelayError::RelayUrl("relay URL must start with ws:// or wss://".into()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(RelayError::RelayUrl("relay URL has no host".to_string()));
    }
    if authority.contains('@') {
        return Err(RelayError::RelayUrl(
            "relay URL must not contain userinfo".to_string(),
        ));
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        // Bracketed IPv6 literal: everything up to the closing bracket is the host.
        let end = stripped
            .find(']')
            .ok_or_else(|| RelayError::RelayUrl("malformed IPv6 host in relay URL".to_string()))?;
        &stripped[..end]
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(RelayError::RelayUrl(
                        "relay URL port is not numeric".to_string(),
                    ));
                }
                host
            }
            None => authority,
        }
    };
    if host.is_empty() {
        return Err(RelayError::RelayUrl("relay URL has no host".to_string()));
    }
    if host.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err(RelayError::RelayUrl(
            "relay URL host contains a space or control character".to_string(),
        ));
    }
    Ok(host)
}

/// Returns `true` when `host` is **strictly** loopback.
///
/// Only `127.0.0.1`, `::1` and `localhost` qualify. Other addresses in `127.0.0.0/8`, and
/// names that merely *resolve* to loopback, are deliberately excluded: this predicate is the
/// only thing standing between a plaintext `ws://` connection and a hostile network, so it
/// must be decidable from the URL alone, with no name resolution and no ambiguity.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

/// Validates a relay base URL before any socket is opened.
///
/// * `wss://` is always accepted (its host still has to be well formed).
/// * `ws://` is accepted **only** when `allow_loopback_ws` is `true` *and* the host is strictly
///   loopback ([`is_loopback_host`]). Everything else is refused with [`RelayError::RelayUrl`],
///   so a build that forgets to pass the flag fails closed instead of silently downgrading a
///   remote household's traffic to plaintext.
/// * A query string or fragment is refused: the rendezvous URL must be a bare base URL so no
///   credential can be smuggled into it, and so [`build_relay_url`] is the only thing that
///   appends parameters.
pub fn validate_relay_url(url: &str, allow_loopback_ws: bool) -> Result<(), RelayError> {
    if url.is_empty() {
        return Err(RelayError::RelayUrl("relay URL is empty".to_string()));
    }
    if url.len() > MAX_RELAY_URL_LEN {
        return Err(RelayError::RelayUrl(format!(
            "relay URL exceeds {MAX_RELAY_URL_LEN} bytes"
        )));
    }
    if url.contains('?') || url.contains('#') {
        return Err(RelayError::RelayUrl(
            "relay URL must not contain a query or fragment".to_string(),
        ));
    }
    let scheme = relay_url_scheme(url).ok_or_else(|| {
        RelayError::RelayUrl("relay URL must start with ws:// or wss://".to_string())
    })?;
    let host = relay_url_host(url)?;
    if scheme == "ws" && !(allow_loopback_ws && is_loopback_host(host)) {
        return Err(RelayError::RelayUrl(format!(
            "ws:// is only allowed for a loopback relay when explicitly permitted; '{}' is not \
             loopback, so this relay must be reached over wss://",
            sanitize_untrusted_text(host)
        )));
    }
    Ok(())
}

/// Builds the WebSocket URL a hub or client dials to reach a relay rendezvous slot.
///
/// The path is [`RELAY_PATH`] and the only parameter is the role: the hub id is *not* in the
/// URL. `relay_base` must pass [`validate_relay_url`] with the same `allow_loopback_ws` policy
/// the caller intends to use for the connection, so a URL this function returns can never be
/// dialled less safely than it was validated.
pub fn build_relay_url(
    relay_base: &str,
    role: RelayRole,
    allow_loopback_ws: bool,
) -> Result<String, RelayError> {
    validate_relay_url(relay_base, allow_loopback_ws)?;
    let base = relay_base.trim_end_matches('/');
    let url = format!("{base}{RELAY_PATH}?{QUERY_ROLE}={}", role.as_str());
    if url.len() > MAX_RELAY_URL_LEN {
        return Err(RelayError::RelayUrl(format!(
            "relay connect URL exceeds {MAX_RELAY_URL_LEN} bytes"
        )));
    }
    Ok(url)
}

// ---------------------------------------------------------------------------------------
// Relay control plane
// ---------------------------------------------------------------------------------------

/// Control tag: client to relay, the first frame on a client connection.
const CTRL_CLIENT_HELLO: u8 = 0x01;

/// Control tag: relay to client, the ticket was accepted and a session was allocated.
const CTRL_CLIENT_ADMITTED: u8 = 0x02;

/// Control tag: relay to client, the connection was refused before a slot was allocated.
const CTRL_CLIENT_REJECTED: u8 = 0x03;

/// Control tag: hub to relay, the first frame on a hub connection.
const CTRL_HUB_HELLO: u8 = 0x04;

/// Control tag: relay to hub, a proof-of-possession challenge.
const CTRL_HUB_CHALLENGE: u8 = 0x05;

/// Control tag: hub to relay, the signed answer to the challenge.
const CTRL_HUB_REGISTER: u8 = 0x06;

/// Control tag: relay to hub, the claim was proven and the slot now belongs to this hub.
const CTRL_HUB_REGISTERED: u8 = 0x07;

/// Control tag: relay to hub, an admitted client session is waiting for a Noise handshake.
const CTRL_CLIENT_JOINED: u8 = 0x08;

/// Control tag: relay to hub, a client session ended.
const CTRL_CLIENT_LEFT: u8 = 0x09;

/// Control tag: hub to relay, evict one session immediately.
const CTRL_EVICT: u8 = 0x0A;

/// Control tag: relay to client, the hub evicted this session.
const CTRL_EVICTED: u8 = 0x0B;

/// Control tag: either direction, a relay-level error that is never security relevant.
const CTRL_ERROR: u8 = 0x0E;

/// Largest length-prefixed blob a control frame may carry.
const MAX_CONTROL_BLOB_BYTES: usize = MAX_RELAY_CONTROL_BYTES;

/// A frame the relay server itself reads: admission, registration and eviction.
///
/// This is the whole of the relay's policy surface, and it is deliberately tiny. Every
/// variant is *metadata the relay is trusted to see* — a hub id, a session id, a public key, a
/// key epoch, a ticket, a short reason. No plaintext, no bearer token and no device identity
/// ever appears here: the client's static key is encrypted inside Noise message 3, which the
/// relay forwards without reading.
///
/// # Why a hub must prove possession of its key
///
/// A hub id is a public, stable identifier — it is in every invite a household has ever
/// shared. Before this control plane existed, *anyone* who knew a hub id could claim that
/// hub's routing slot and fill its client table, locking a household out of remote access.
/// [`RelayControl::HubChallenge`] / [`RelayControl::HubRegister`] close that: the relay
/// issues a fresh 256-bit nonce and the hub must sign it with the Ed25519 identity key that
/// the hub id is derived from. Only then does the relay hand out client slots, and only
/// clients carrying a ticket that key signed are admitted at all.
///
/// # Wire format
///
/// `RELAY_CONTROL_MAGIC (4) || version (1) || tag (1) || body`, with every variable-length
/// field carrying a big-endian `u16` length. Every decoder is total and bounded by
/// [`MAX_RELAY_CONTROL_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayControl {
    /// Client to relay: the first frame on a client connection.
    ///
    /// The relay uses `hub_id` only to find the registered hub, and verifies `ticket` against
    /// that hub's Ed25519 identity key **before** it allocates a client slot. A client whose
    /// ticket does not verify costs the relay a signature check and nothing else.
    ClientHello {
        /// The hub this client wants to reach.
        hub_id: String,
        /// A hub-issued admission ticket for the connecting device.
        ticket: ClientAdmissionTicket,
    },
    /// Relay to client: the ticket verified and a session was allocated.
    ///
    /// `hub_x25519_pubkey` is the Noise static the relay believes this hub has. It is
    /// **untrusted**: a client must compare it with the key it pinned from its invite and
    /// refuse the connection if they differ, because a hostile relay would otherwise be able
    /// to point a client at a Noise responder of its own choosing.
    ///
    /// `previous_x25519_pubkey` is the generation this hub still accepts during a rotation
    /// grace window. It is relayed from a value the hub **signed** inside its registration
    /// proof, so a client may treat it as the hub's own statement that the key it pinned is
    /// still good — and it must still run Noise XK against the key it pinned, never against
    /// either value the relay supplied.
    ClientAdmitted {
        /// The session the relay allocated for this client.
        session_id: SessionId,
        /// The hub the client was routed to.
        hub_id: String,
        /// The hub's Noise static X25519 public key, as the relay sees it. Untrusted.
        hub_x25519_pubkey: [u8; 32],
        /// The hub's previous Noise static X25519 public key, if the hub declared one. Untrusted
        /// as a value, but covered by the hub's own registration signature.
        previous_x25519_pubkey: Option<[u8; 32]>,
    },
    /// Relay to client: refused before a slot was allocated.
    ClientRejected {
        /// Human-readable reason, already sanitised on decode.
        reason: String,
    },
    /// Hub to relay: the first frame on a hub connection, naming the slot to claim.
    HubHello {
        /// The hub id this connection claims.
        hub_id: String,
    },
    /// Relay to hub: prove possession of the identity key behind the claimed hub id.
    HubChallenge {
        /// A fresh 256-bit nonce from the relay's CSPRNG. Never reused.
        nonce: [u8; 32],
    },
    /// Hub to relay: the signed answer to a [`RelayControl::HubChallenge`].
    HubRegister {
        /// The registration proof.
        proof: HubRegistrationProof,
    },
    /// Relay to hub: the claim was proven; this connection now owns the slot.
    HubRegistered {
        /// The hub id that was proven.
        hub_id: String,
        /// The key epoch the relay accepted.
        key_epoch: u64,
    },
    /// Relay to hub: an admitted client session is waiting for its Noise handshake.
    ClientJoined {
        /// The session the relay allocated.
        session_id: SessionId,
        /// `SHA-256` of the device public key the ticket was issued to. The relay learns this
        /// from the ticket; it still cannot link it to a Noise session, because the device's
        /// static key arrives encrypted.
        device_key_hash: [u8; 32],
    },
    /// Relay to hub: a client session ended.
    ClientLeft {
        /// The session that ended.
        session_id: SessionId,
    },
    /// Hub to relay: close one session immediately and free its slot.
    ///
    /// This is what lets a hub answer a misbehaving, unauthenticated or freshly revoked client
    /// without waiting for the relay's idle deadline, and it is what keeps a household from
    /// being locked out by sessions that connected but never authenticated.
    Evict {
        /// The session to close.
        session_id: SessionId,
        /// Human-readable reason, safe to log.
        reason: String,
    },
    /// Relay to client: the hub evicted this session.
    Evicted {
        /// The session that was closed.
        session_id: SessionId,
        /// Human-readable reason, already sanitised on decode.
        reason: String,
    },
    /// Either direction: a relay-level error. Never security relevant, because both endpoints
    /// authenticate each other independently of the relay.
    Error {
        /// Human-readable reason, already sanitised on decode.
        reason: String,
    },
}

/// Returns `true` when `bytes` starts with the control-frame magic.
///
/// The relay uses this to decide, without parsing, whether a WebSocket message is a control
/// frame it must read or an opaque endpoint frame it must forward. The two magics differ, so
/// the two namespaces can never be confused.
#[must_use]
pub fn is_relay_control_frame(bytes: &[u8]) -> bool {
    bytes.starts_with(&RELAY_CONTROL_MAGIC)
}

/// Appends a big-endian `u16` length followed by `blob`.
fn push_blob(out: &mut Vec<u8>, blob: &[u8]) -> Result<(), RelayError> {
    if blob.len() > MAX_CONTROL_BLOB_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: blob.len(),
            limit: MAX_CONTROL_BLOB_BYTES,
        });
    }
    let len = u16::try_from(blob.len()).map_err(|_| RelayError::FrameTooLarge {
        actual: blob.len(),
        limit: MAX_CONTROL_BLOB_BYTES,
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(blob);
    Ok(())
}

/// Reads a big-endian `u16` length followed by that many bytes, returning the blob and the
/// offset just past it.
fn read_blob(bytes: &[u8], offset: usize) -> Result<(&[u8], usize), RelayError> {
    let len = usize::from(u16::from_be_bytes(read_array::<2>(bytes, offset)?));
    if len > MAX_CONTROL_BLOB_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: len,
            limit: MAX_CONTROL_BLOB_BYTES,
        });
    }
    let start = offset
        .checked_add(2)
        .ok_or_else(|| RelayError::InvalidFrame("control frame offset overflow".to_string()))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| RelayError::InvalidFrame("control frame offset overflow".to_string()))?;
    let blob = bytes.get(start..end).ok_or_else(|| {
        RelayError::InvalidFrame(format!(
            "truncated control frame: needed {end} bytes, have {}",
            bytes.len()
        ))
    })?;
    Ok((blob, end))
}

/// Reads a hub id from a control frame, validating its shape.
fn read_control_hub_id(bytes: &[u8], offset: usize) -> Result<(String, usize), RelayError> {
    let (blob, next) = read_blob(bytes, offset)?;
    let hub_id = std::str::from_utf8(blob)
        .map_err(|_| RelayError::InvalidFrame("control frame hub id is not UTF-8".to_string()))?
        .to_string();
    validate_hub_id(&hub_id)?;
    Ok((hub_id, next))
}

/// Rejects a control frame whose body is longer than the fields it declares.
fn expect_body_end(body_len: usize, consumed: usize) -> Result<(), RelayError> {
    if consumed != body_len {
        return Err(RelayError::InvalidFrame(format!(
            "control frame body has {} trailing bytes",
            body_len.saturating_sub(consumed)
        )));
    }
    Ok(())
}

/// Reads a peer-supplied reason from a control frame, sanitising it immediately.
fn read_control_reason(bytes: &[u8], offset: usize) -> Result<(String, usize), RelayError> {
    let (blob, next) = read_blob(bytes, offset)?;
    let reason = sanitize_untrusted_text(&String::from_utf8_lossy(blob));
    Ok((reason, next))
}

impl RelayControl {
    /// Encodes this control frame.
    ///
    /// # Errors
    ///
    /// [`RelayError::InvalidConfig`] when a hub id is not a well-formed routing identifier,
    /// [`RelayError::FrameTooLarge`] when a field or the whole frame would exceed its bound,
    /// and whatever the ticket or registration proof encoders can return.
    pub fn encode(&self) -> Result<Vec<u8>, RelayError> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&RELAY_CONTROL_MAGIC);
        out.push(RELAY_CONTROL_VERSION);
        match self {
            Self::ClientHello { hub_id, ticket } => {
                validate_hub_id(hub_id)?;
                out.push(CTRL_CLIENT_HELLO);
                push_blob(&mut out, hub_id.as_bytes())?;
                push_blob(&mut out, &ticket.encode()?)?;
            }
            Self::ClientAdmitted {
                session_id,
                hub_id,
                hub_x25519_pubkey,
                previous_x25519_pubkey,
            } => {
                validate_hub_id(hub_id)?;
                out.push(CTRL_CLIENT_ADMITTED);
                out.extend_from_slice(&session_id.get().to_be_bytes());
                push_blob(&mut out, hub_id.as_bytes())?;
                out.extend_from_slice(hub_x25519_pubkey);
                match previous_x25519_pubkey {
                    Some(previous) => {
                        out.push(1);
                        out.extend_from_slice(previous);
                    }
                    None => out.push(0),
                }
            }
            Self::ClientRejected { reason } => {
                out.push(CTRL_CLIENT_REJECTED);
                push_blob(&mut out, reason.as_bytes())?;
            }
            Self::HubHello { hub_id } => {
                validate_hub_id(hub_id)?;
                out.push(CTRL_HUB_HELLO);
                push_blob(&mut out, hub_id.as_bytes())?;
            }
            Self::HubChallenge { nonce } => {
                out.push(CTRL_HUB_CHALLENGE);
                out.extend_from_slice(nonce);
            }
            Self::HubRegister { proof } => {
                out.push(CTRL_HUB_REGISTER);
                push_blob(&mut out, &proof.encode()?)?;
            }
            Self::HubRegistered { hub_id, key_epoch } => {
                validate_hub_id(hub_id)?;
                out.push(CTRL_HUB_REGISTERED);
                push_blob(&mut out, hub_id.as_bytes())?;
                out.extend_from_slice(&key_epoch.to_be_bytes());
            }
            Self::ClientJoined {
                session_id,
                device_key_hash,
            } => {
                out.push(CTRL_CLIENT_JOINED);
                out.extend_from_slice(&session_id.get().to_be_bytes());
                out.extend_from_slice(device_key_hash);
            }
            Self::ClientLeft { session_id } => {
                out.push(CTRL_CLIENT_LEFT);
                out.extend_from_slice(&session_id.get().to_be_bytes());
            }
            Self::Evict {
                session_id,
                reason,
            } => {
                out.push(CTRL_EVICT);
                out.extend_from_slice(&session_id.get().to_be_bytes());
                push_blob(&mut out, reason.as_bytes())?;
            }
            Self::Evicted {
                session_id,
                reason,
            } => {
                out.push(CTRL_EVICTED);
                out.extend_from_slice(&session_id.get().to_be_bytes());
                push_blob(&mut out, reason.as_bytes())?;
            }
            Self::Error { reason } => {
                out.push(CTRL_ERROR);
                push_blob(&mut out, reason.as_bytes())?;
            }
        }
        if out.len() > MAX_RELAY_CONTROL_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: out.len(),
                limit: MAX_RELAY_CONTROL_BYTES,
            });
        }
        Ok(out)
    }

    /// Decodes a control frame, rejecting anything that is not exactly the expected shape.
    ///
    /// Every hub id is validated, every peer-supplied reason is truncated and sanitised, and
    /// every fixed-width field is bounds-checked. A frame that decodes is still **untrusted**:
    /// a caller must verify the ticket or registration proof with [`crate::crypto`] before it
    /// acts on one.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        if bytes.len() > MAX_RELAY_CONTROL_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: bytes.len(),
                limit: MAX_RELAY_CONTROL_BYTES,
            });
        }
        let magic = read_array::<4>(bytes, 0)?;
        if magic != RELAY_CONTROL_MAGIC {
            return Err(RelayError::InvalidFrame(
                "bad relay control frame magic".to_string(),
            ));
        }
        let version = *bytes.get(4).ok_or_else(|| {
            RelayError::InvalidFrame("truncated control frame: missing version".to_string())
        })?;
        if version != RELAY_CONTROL_VERSION {
            return Err(RelayError::UnsupportedVersion {
                expected: RELAY_CONTROL_VERSION,
                actual: version,
            });
        }
        let tag = *bytes.get(5).ok_or_else(|| {
            RelayError::InvalidFrame("truncated control frame: missing tag".to_string())
        })?;
        let body = bytes.get(6..).ok_or_else(|| {
            RelayError::InvalidFrame("truncated control frame: missing body".to_string())
        })?;

        let frame = match tag {
            CTRL_CLIENT_HELLO => {
                let (hub_id, next) = read_control_hub_id(body, 0)?;
                let (blob, end) = read_blob(body, next)?;
                expect_body_end(body.len(), end)?;
                Self::ClientHello {
                    hub_id,
                    ticket: ClientAdmissionTicket::decode(blob)?,
                }
            }
            CTRL_CLIENT_ADMITTED => {
                let session_id = SessionId::new(read_u64_be(body, 0)?);
                let (hub_id, next) = read_control_hub_id(body, 8)?;
                let hub_x25519_pubkey = read_array::<32>(body, next)?;
                let flag_offset = next + 32;
                let previous_present = *body.get(flag_offset).ok_or_else(|| {
                    RelayError::InvalidFrame("truncated client admission frame".to_string())
                })?;
                let (previous_x25519_pubkey, end) = match previous_present {
                    0 => (None, flag_offset + 1),
                    1 => (
                        Some(read_array::<32>(body, flag_offset + 1)?),
                        flag_offset + 1 + 32,
                    ),
                    other => {
                        return Err(RelayError::InvalidFrame(format!(
                            "a previous-key flag must be 0 or 1, got {other}"
                        )))
                    }
                };
                expect_body_end(body.len(), end)?;
                Self::ClientAdmitted {
                    session_id,
                    hub_id,
                    hub_x25519_pubkey,
                    previous_x25519_pubkey,
                }
            }
            CTRL_CLIENT_REJECTED => {
                let (reason, end) = read_control_reason(body, 0)?;
                expect_body_end(body.len(), end)?;
                Self::ClientRejected { reason }
            }
            CTRL_HUB_HELLO => {
                let (hub_id, end) = read_control_hub_id(body, 0)?;
                expect_body_end(body.len(), end)?;
                Self::HubHello { hub_id }
            }
            CTRL_HUB_CHALLENGE => {
                expect_body_end(body.len(), 32)?;
                Self::HubChallenge {
                    nonce: read_array::<32>(body, 0)?,
                }
            }
            CTRL_HUB_REGISTER => {
                let (blob, end) = read_blob(body, 0)?;
                expect_body_end(body.len(), end)?;
                Self::HubRegister {
                    proof: HubRegistrationProof::decode(blob)?,
                }
            }
            CTRL_HUB_REGISTERED => {
                let (hub_id, next) = read_control_hub_id(body, 0)?;
                let key_epoch = read_u64_be(body, next)?;
                expect_body_end(body.len(), next + 8)?;
                Self::HubRegistered { hub_id, key_epoch }
            }
            CTRL_CLIENT_JOINED => {
                expect_body_end(body.len(), 8 + 32)?;
                Self::ClientJoined {
                    session_id: SessionId::new(read_u64_be(body, 0)?),
                    device_key_hash: read_array::<32>(body, 8)?,
                }
            }
            CTRL_CLIENT_LEFT => {
                expect_body_end(body.len(), 8)?;
                Self::ClientLeft {
                    session_id: SessionId::new(read_u64_be(body, 0)?),
                }
            }
            CTRL_EVICT => {
                let session_id = SessionId::new(read_u64_be(body, 0)?);
                let (reason, end) = read_control_reason(body, 8)?;
                expect_body_end(body.len(), end)?;
                Self::Evict { session_id, reason }
            }
            CTRL_EVICTED => {
                let session_id = SessionId::new(read_u64_be(body, 0)?);
                let (reason, end) = read_control_reason(body, 8)?;
                expect_body_end(body.len(), end)?;
                Self::Evicted { session_id, reason }
            }
            CTRL_ERROR => {
                let (reason, end) = read_control_reason(body, 0)?;
                expect_body_end(body.len(), end)?;
                Self::Error { reason }
            }
            other => {
                return Err(RelayError::InvalidFrame(format!(
                    "unknown relay control tag {other}"
                )))
            }
        };
        Ok(frame)
    }
}

// ---------------------------------------------------------------------------------------
// TLS primitives
// ---------------------------------------------------------------------------------------

/// Builds a `rustls` client configuration that trusts exactly `roots` and offers no client
/// certificate.
///
/// The crypto provider is pinned explicitly rather than taken from a process-wide default, so
/// two components in the same process can never disagree about which provider is in use, and
/// so a build with no default provider installed still works.
pub fn relay_tls_client_config(
    roots: Arc<rustls::RootCertStore>,
) -> Result<Arc<rustls::ClientConfig>, RelayError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(RelayError::tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Builds a `tokio-rustls` connector from [`relay_tls_client_config`].
pub fn relay_tls_connector(
    roots: Arc<rustls::RootCertStore>,
) -> Result<tokio_rustls::TlsConnector, RelayError> {
    Ok(tokio_rustls::TlsConnector::from(relay_tls_client_config(
        roots,
    )?))
}

/// Builds a root store from a PEM bundle.
///
/// This is how a self-hoster pins their own relay's CA instead of trusting the public web PKI:
/// a household that runs its own relay can ship the relay's CA certificate and trust nothing
/// else.
///
/// # Errors
///
/// [`RelayError::Tls`] when no certificate in the bundle parses, when a certificate is not a
/// valid trust anchor, or when the bundle contains no certificate at all — an empty store
/// would make every handshake fail later, with a far less obvious message.
pub fn root_store_from_pem(pem: &[u8]) -> Result<Arc<rustls::RootCertStore>, RelayError> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::CertificateDer;

    let mut store = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|_| {
            RelayError::Tls("could not parse a PEM certificate in the bundle".to_string())
        })?;
        store.add(cert).map_err(RelayError::tls)?;
        added += 1;
    }
    if added == 0 {
        return Err(RelayError::Tls(
            "the PEM bundle contained no certificate".to_string(),
        ));
    }
    Ok(Arc::new(store))
}

/// Returns the TLS server name (SNI and certificate name) for a relay URL.
///
/// # Errors
///
/// [`RelayError::RelayUrl`] when the URL has no usable host, and [`RelayError::Tls`] when the
/// host is not a valid DNS name or IP address.
pub fn tls_server_name(url: &str) -> Result<rustls::pki_types::ServerName<'static>, RelayError> {
    let host = relay_url_host(url)?;
    rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| {
        RelayError::Tls(format!(
            "relay host is not a valid TLS server name: '{}'",
            sanitize_untrusted_text(host)
        ))
    })
}

/// Chooses the WebSocket connector for a relay URL.
///
/// A `wss://` URL gets a rustls connector built from `roots`; a `ws://` URL gets
/// [`tokio_tungstenite::Connector::Plain`] — but only after [`validate_relay_url`] has
/// confirmed that plaintext is permitted for that host, so the policy lives in exactly one
/// place and cannot be bypassed by a caller that forgets to check.
pub fn websocket_connector(
    url: &str,
    allow_loopback_ws: bool,
    roots: Arc<rustls::RootCertStore>,
) -> Result<tokio_tungstenite::Connector, RelayError> {
    validate_relay_url(url, allow_loopback_ws)?;
    if relay_url_scheme(url) == Some("wss") {
        Ok(tokio_tungstenite::Connector::Rustls(
            relay_tls_client_config(roots)?,
        ))
    } else {
        Ok(tokio_tungstenite::Connector::Plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_round_trips_and_rejects_bad_magic_and_version() {
        let header = FrameHeader::sealed(DIR_CLIENT_TO_HUB, 42);
        let encoded = header.encode();
        assert_eq!(encoded.len(), FRAME_HEADER_LEN);
        assert_eq!(FrameHeader::decode(&encoded).unwrap(), header);

        let mut bad_magic = encoded;
        bad_magic[0] = b'X';
        assert!(matches!(
            FrameHeader::decode(&bad_magic),
            Err(RelayError::InvalidFrame(_))
        ));

        let mut bad_version = encoded;
        bad_version[4] = 99;
        assert!(matches!(
            FrameHeader::decode(&bad_version),
            Err(RelayError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                actual: 99
            })
        ));

        assert!(matches!(
            FrameHeader::decode(&encoded[..FRAME_HEADER_LEN - 1]),
            Err(RelayError::InvalidFrame(_))
        ));
    }

    #[test]
    fn noise_handshake_frames_are_exact_length_and_round_trip() {
        for (step, len) in [
            (NOISE_STEP_1, NOISE_MSG1_LEN),
            (NOISE_STEP_2, NOISE_MSG2_LEN),
            (NOISE_STEP_3, NOISE_MSG3_LEN),
        ] {
            let message = vec![step; len];
            let frame = NoiseHandshakeFrame::new(step, &message).expect("valid step");
            assert_eq!(frame.step(), step);
            assert_eq!(frame.message(), message.as_slice());

            let encoded = frame.encode_frame();
            assert_eq!(encoded.len(), FRAME_HEADER_LEN + len);
            assert_eq!(
                NoiseHandshakeFrame::decode_frame(&encoded).expect("decodes"),
                frame
            );

            // One byte short and one byte long are both rejected before `snow` sees them.
            assert!(NoiseHandshakeFrame::decode_frame(&encoded[..encoded.len() - 1]).is_err());
            let mut longer = encoded.clone();
            longer.push(0);
            assert!(NoiseHandshakeFrame::decode_frame(&longer).is_err());
            // So is a wrong length at construction time.
            let mut shorter = message.clone();
            shorter.pop();
            assert!(NoiseHandshakeFrame::new(step, &shorter).is_err());
        }

        // Steps are not interchangeable: a step-1 frame never decodes as step 2.
        let one = NoiseHandshakeFrame::message_1(&[1u8; NOISE_MSG1_LEN])
            .expect("step 1")
            .encode_frame();
        assert!(NoiseHandshakeFrame::decode_frame(&one).is_ok());
        // Both steps happen to be 48 bytes, so a step-2 frame of the wrong length has to be
        // a length no step uses.
        assert!(NoiseHandshakeFrame::message_2(&[1u8; NOISE_MSG3_LEN]).is_err());
        // An unknown step and an unknown kind are both refused.
        assert!(NoiseHandshakeFrame::new(4, &[0u8; 64]).is_err());
        let mut wrong_kind = one.clone();
        wrong_kind[5] = KIND_SEALED;
        assert!(NoiseHandshakeFrame::decode_frame(&wrong_kind).is_err());
        // A handshake frame must not carry a direction or a counter.
        let mut wrong_direction = one.clone();
        wrong_direction[6] = DIR_CLIENT_TO_HUB;
        assert!(NoiseHandshakeFrame::decode_frame(&wrong_direction).is_err());
        // A sealed frame is never mistaken for a handshake frame.
        let sealed = FrameHeader::sealed(DIR_CLIENT_TO_HUB, 1).encode();
        assert!(NoiseHandshakeFrame::decode_frame(&sealed).is_err());
        // And a handshake frame is never mistaken for a control frame.
        assert!(!is_relay_control_frame(&one));
    }

    #[test]
    fn noise_handshake_frame_debug_prints_only_the_step_and_length() {
        let frame = NoiseHandshakeFrame::message_3(&[0xABu8; NOISE_MSG3_LEN]).expect("step 3");
        let rendered = format!("{frame:?}");
        assert!(rendered.contains("step: 3"));
        assert!(rendered.contains(&format!("len: {NOISE_MSG3_LEN}")));
        assert!(!rendered.to_lowercase().contains("ababab"));
    }

    #[test]
    fn session_ids_round_trip_through_the_envelopes() {
        let id = SessionId::new(0xDEAD_BEEF);
        assert_eq!(id.get(), 0xDEAD_BEEF);
        assert_eq!(format!("{id}"), "session-3735928559");
        assert_ne!(id, SessionId::new(1));
    }

    #[test]
    fn tunnel_messages_round_trip() {
        let msgs = vec![
            TunnelMessage::HttpRequest {
                stream_id: 1,
                head: HttpRequestHead::new(
                    "POST",
                    "/v1/requests",
                    vec![("Authorization".to_string(), "Bearer secret".to_string())],
                    b"{\"a\":1}",
                ),
            },
            TunnelMessage::HttpResponseHead {
                stream_id: 2,
                head: HttpResponseHead {
                    status: 200,
                    headers: vec![("content-type".to_string(), "application/json".to_string())],
                },
            },
            TunnelMessage::HttpResponseBody {
                stream_id: 3,
                data: vec![0u8, 1, 2, 255],
            },
            TunnelMessage::HttpResponseEnd { stream_id: 4 },
            TunnelMessage::StreamReset {
                stream_id: 5,
                reason: "local connection refused".to_string(),
            },
            TunnelMessage::Goodbye {
                reason: "revoked".to_string(),
            },
        ];
        for msg in msgs {
            let encoded = msg.encode().unwrap();
            assert!(encoded.len() <= MAX_PLAINTEXT_BYTES);
            assert_eq!(TunnelMessage::decode(&encoded).unwrap(), msg);
        }
    }

    #[test]
    fn tunnel_message_decode_is_total_and_fails_closed() {
        assert!(TunnelMessage::decode(&[]).is_err());
        assert!(TunnelMessage::decode(&[MSG_HTTP_REQUEST]).is_err());
        assert!(TunnelMessage::decode(&[0xFE, 0, 0, 0, 1]).is_err());
        // Reserved stream id 0.
        assert!(TunnelMessage::decode(&[MSG_HTTP_RESPONSE_END, 0, 0, 0, 0]).is_err());
        // Response end with a payload.
        assert!(TunnelMessage::decode(&[MSG_HTTP_RESPONSE_END, 0, 0, 0, 1, 0xAA]).is_err());
        // Goodbye with a non-zero stream id.
        assert!(TunnelMessage::decode(&[MSG_GOODBYE, 0, 0, 0, 1]).is_err());
        // Malformed JSON head.
        assert!(TunnelMessage::decode(&[MSG_HTTP_REQUEST, 0, 0, 0, 1, b'{']).is_err());
        // Oversized body chunk.
        let mut oversized = vec![MSG_HTTP_RESPONSE_BODY, 0, 0, 0, 1];
        oversized.extend(std::iter::repeat_n(0u8, MAX_BODY_CHUNK_BYTES + 1));
        assert!(matches!(
            TunnelMessage::decode(&oversized),
            Err(RelayError::FrameTooLarge { .. })
        ));
        // Malformed base64 body inside a request head.
        let head = HttpRequestHead {
            method: "GET".to_string(),
            uri: "/v1/paths".to_string(),
            headers: Vec::new(),
            body_b64: "!!!not-base64!!!".to_string(),
        };
        let payload = serde_json::to_vec(&head).unwrap();
        let mut bytes = vec![MSG_HTTP_REQUEST, 0, 0, 0, 1];
        bytes.extend_from_slice(&payload);
        assert!(TunnelMessage::decode(&bytes).is_err());
    }

    #[test]
    fn tunnel_message_encode_rejects_reserved_stream_and_oversized_payload() {
        let msg = TunnelMessage::HttpResponseEnd { stream_id: 0 };
        assert!(msg.encode().is_err());

        let msg = TunnelMessage::HttpResponseBody {
            stream_id: 1,
            data: vec![0u8; MAX_BODY_CHUNK_BYTES + 1],
        };
        assert!(matches!(
            msg.encode(),
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn relay_envelopes_round_trip_and_reject_garbage() {
        let msgs = vec![
            RelayToHub::Frame {
                session_id: SessionId::new(7),
                frame: vec![1, 2, 3],
            },
            RelayToHub::PeerJoined {
                session_id: SessionId::new(8),
            },
            RelayToHub::PeerLeft {
                session_id: SessionId::new(9),
            },
        ];
        for msg in msgs {
            let encoded = msg.encode();
            assert_eq!(RelayToHub::decode(&encoded).unwrap(), msg);
        }
        assert!(RelayToHub::decode(&[]).is_err());
        assert!(RelayToHub::decode(&[RELAY_TAG_PEER_JOINED, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(RelayToHub::decode(&[0xEE, 0, 0, 0, 0, 0, 0, 0, 1]).is_err());
        // Peer-joined must not carry a payload.
        assert!(RelayToHub::decode(&[RELAY_TAG_PEER_JOINED, 0, 0, 0, 0, 0, 0, 0, 1, 9]).is_err());

        let client_msgs = vec![
            RelayToClient::Frame {
                frame: vec![4, 5, 6],
            },
            RelayToClient::Error {
                reason: "no hub".to_string(),
            },
        ];
        for msg in client_msgs {
            let encoded = msg.encode();
            assert_eq!(RelayToClient::decode(&encoded).unwrap(), msg);
        }
        assert!(RelayToClient::decode(&[]).is_err());
        assert!(RelayToClient::decode(&[0x42, 1]).is_err());

        let hub_out = encode_hub_to_client(SessionId::new(11), &[7, 7]);
        let (session_id, frame) = decode_hub_to_client(&hub_out).unwrap();
        assert_eq!(session_id, SessionId::new(11));
        assert_eq!(frame, vec![7, 7]);
        assert!(decode_hub_to_client(&hub_out[..RELAY_HUB_PREFIX_LEN - 1]).is_err());
        let mut wrong_tag = hub_out.clone();
        wrong_tag[0] = 0x01;
        assert!(decode_hub_to_client(&wrong_tag).is_err());
    }

    #[test]
    fn keepalives_are_exact_length_and_never_routable() {
        // A hub keepalive is the routing prefix and nothing else, and it is not a routable
        // frame: `decode_hub_to_client` must keep rejecting it so it can never be forwarded.
        let hub_keepalive = encode_hub_keepalive(SessionId::new(42));
        assert_eq!(hub_keepalive.len(), RELAY_HUB_PREFIX_LEN);
        assert_eq!(hub_keepalive[0], RELAY_TAG_HUB_KEEPALIVE);
        assert!(decode_hub_to_client(&hub_keepalive).is_err());

        // A client keepalive is a single tag byte, which no endpoint frame can start with
        // because every endpoint frame starts with `FRAME_MAGIC`.
        let client_keepalive = encode_client_keepalive();
        assert_eq!(client_keepalive.len(), RELAY_CLIENT_PREFIX_LEN);
        assert_eq!(client_keepalive, vec![RELAY_TAG_CLIENT_KEEPALIVE]);
        assert_ne!(client_keepalive[0], FRAME_MAGIC[0]);

        // The two keepalive tags are distinct from every routable relay tag.
        for tag in [
            RELAY_TAG_TO_HUB_FRAME,
            RELAY_TAG_PEER_JOINED,
            RELAY_TAG_PEER_LEFT,
            RELAY_TAG_HUB_TO_CLIENT,
            RELAY_TAG_TO_CLIENT_FRAME,
            RELAY_TAG_TO_CLIENT_ERROR,
        ] {
            assert_ne!(RELAY_TAG_HUB_KEEPALIVE, tag);
            assert_ne!(RELAY_TAG_CLIENT_KEEPALIVE, tag);
        }
    }

    #[test]
    fn hub_id_is_derived_and_validated() {
        let pk = [5u8; 32];
        let hub_id = hub_id_from_public_key(&pk);
        assert_eq!(hub_id.len(), HUB_ID_LEN);
        validate_hub_id(&hub_id).unwrap();
        // Distinct identities yield distinct routing slots.
        assert_ne!(hub_id, hub_id_from_public_key(&[6u8; 32]));

        assert!(validate_hub_id("too-short").is_err());
        assert!(validate_hub_id(&"a".repeat(HUB_ID_LEN + 1)).is_err());
        assert!(validate_hub_id(&".".repeat(HUB_ID_LEN)).is_err());
        assert!(validate_hub_id(&"/".repeat(HUB_ID_LEN)).is_err());
    }

    #[test]
    fn the_query_carries_only_the_role_and_refuses_a_hub_id() {
        assert_eq!(parse_relay_query("role=hub").unwrap(), RelayRole::Hub);
        assert_eq!(parse_relay_query("role=client").unwrap(), RelayRole::Client);
        // Unknown parameters are ignored so a proxy can append its own.
        assert_eq!(
            parse_relay_query("extra=1&role=client").unwrap(),
            RelayRole::Client
        );
        assert!(parse_relay_query("").is_err());
        assert!(parse_relay_query("role=nope").is_err());
        assert!(parse_relay_query("role=hub&role=client").is_err());

        // The hub id must never appear in a request path or query again: it would land in a
        // proxy access log, a `Referer` header and a browser history entry.
        let hub_id = hub_id_from_public_key(&[1u8; 32]);
        let leaked = format!("role=client&hub_id={hub_id}");
        assert!(parse_relay_query(&leaked).is_err());
        assert!(parse_relay_query("hub_id=x").is_err());
    }

    #[test]
    fn the_connect_url_is_generic_and_never_names_a_hub() {
        let url = build_relay_url("wss://relay.example.invalid", RelayRole::Client, false)
            .expect("a wss base URL is always allowed");
        assert_eq!(url, "wss://relay.example.invalid/v1/relay?role=client");
        assert!(!url.contains("hub_id"));

        let hub = build_relay_url("wss://relay.example.invalid/", RelayRole::Hub, false)
            .expect("a trailing slash is trimmed");
        assert_eq!(hub, "wss://relay.example.invalid/v1/relay?role=hub");

        // A loopback plaintext relay is allowed only when the caller says so.
        let loopback = build_relay_url("ws://127.0.0.1:9001", RelayRole::Hub, true)
            .expect("loopback ws is allowed with the flag");
        assert_eq!(loopback, "ws://127.0.0.1:9001/v1/relay?role=hub");
        assert!(build_relay_url("ws://127.0.0.1:9001", RelayRole::Hub, false).is_err());

        // A plaintext remote relay is refused whatever the flag says.
        assert!(build_relay_url("ws://relay.example.invalid", RelayRole::Hub, true).is_err());
        assert!(build_relay_url("http://relay.example.invalid", RelayRole::Hub, false).is_err());
        assert!(build_relay_url("wss://x?a=1", RelayRole::Hub, false).is_err());
        assert!(build_relay_url("wss://x#f", RelayRole::Hub, false).is_err());
    }

    #[test]
    fn validate_relay_url_requires_wss_off_loopback() {
        // `wss://` is fine for every well-formed host.
        for good in [
            "wss://relay.example.invalid",
            "wss://relay.example.invalid:8443",
            "wss://relay.example.invalid/prefix",
            "wss://127.0.0.1:9001",
            "wss://[::1]:9001",
        ] {
            validate_relay_url(good, false).unwrap_or_else(|_| panic!("{good} must be accepted"));
            validate_relay_url(good, true).expect("wss is accepted with any policy");
        }

        // `ws://` needs both the flag and a strictly loopback host.
        for (url, expected) in [
            ("ws://127.0.0.1:9001", true),
            ("ws://127.0.0.1", true),
            ("ws://localhost:9001", true),
            ("ws://LOCALHOST:9001", true),
            ("ws://[::1]:9001", true),
            // An unbracketed IPv6 literal is not a URL this build accepts: RFC 3986 requires
            // the brackets, and without them a port cannot be told from the address.
            ("ws://::1", false),
            // Not strictly loopback: another 127/8 address, a name that merely resolves to
            // loopback, and a lookalike.
            ("ws://127.0.0.2:9001", false),
            ("ws://127.1.1.1:9001", false),
            ("ws://localhost.evil.invalid", false),
            ("ws://notlocalhost", false),
            ("ws://relay.example.invalid", false),
            ("ws://0.0.0.0:9001", false),
        ] {
            assert_eq!(
                validate_relay_url(url, true).is_ok(),
                expected,
                "{url} with the loopback flag"
            );
            assert!(
                validate_relay_url(url, false).is_err(),
                "{url} must be refused without the loopback flag"
            );
        }

        // Structural rejections.
        for bad in [
            "",
            "relay.example.invalid",
            "https://relay.example.invalid",
            "WSS://relay.example.invalid",
            "wss://",
            "wss://relay.example.invalid?x=1",
            "wss://relay.example.invalid#frag",
            "wss://user:secret@relay.example.invalid",
            "wss://relay.example.invalid:port",
            "wss://[::1:9001",
        ] {
            assert!(
                matches!(
                    validate_relay_url(bad, true),
                    Err(RelayError::RelayUrl(_))
                ),
                "{bad:?} must be refused as a relay URL"
            );
        }

        let long = format!("wss://relay.example.invalid/{}", "p".repeat(MAX_RELAY_URL_LEN));
        assert!(matches!(
            validate_relay_url(&long, false),
            Err(RelayError::RelayUrl(_))
        ));
    }

    #[test]
    fn relay_url_host_and_scheme_are_parsed_without_a_url_crate() {
        assert_eq!(relay_url_scheme("wss://a"), Some("wss"));
        assert_eq!(relay_url_scheme("ws://a"), Some("ws"));
        assert_eq!(relay_url_scheme("https://a"), None);

        assert_eq!(relay_url_host("wss://relay.example.invalid").unwrap(), "relay.example.invalid");
        assert_eq!(relay_url_host("wss://relay.example.invalid:8443/x").unwrap(), "relay.example.invalid");
        assert_eq!(relay_url_host("wss://[::1]:9001").unwrap(), "::1");
        assert_eq!(relay_url_host("ws://127.0.0.1:9001").unwrap(), "127.0.0.1");
        assert!(relay_url_host("wss://").is_err());
        assert!(relay_url_host("wss://a:notaport").is_err());
        assert!(relay_url_host("wss://user@a").is_err());

        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LocalHost"));
        assert!(!is_loopback_host("127.0.0.2"));
        assert!(!is_loopback_host("192.168.1.1"));
        assert!(!is_loopback_host("localhost.evil.invalid"));
        assert!(!is_loopback_host(""));
    }

    #[test]
    fn the_connect_url_bound_is_enforced_after_the_path_is_appended() {
        // A base URL that is exactly at the limit cannot take the path and query on top.
        let base = format!("wss://relay.example.invalid/{}", "p".repeat(MAX_RELAY_URL_LEN - 30));
        assert!(base.len() <= MAX_RELAY_URL_LEN);
        assert!(build_relay_url(&base, RelayRole::Hub, false).is_err());
    }

    // -- untrusted text ------------------------------------------------------------------

    #[test]
    fn sanitize_untrusted_text_leaves_short_clean_text_alone() {
        assert_eq!(sanitize_untrusted_text("no hub online"), "no hub online");
        assert_eq!(sanitize_untrusted_text(""), "");
        let exact = "a".repeat(MAX_LOGGED_TEXT_BYTES);
        assert_eq!(sanitize_untrusted_text(&exact), exact);
    }

    #[test]
    fn sanitize_untrusted_text_truncates_and_marks_the_truncation() {
        let long = "a".repeat(MAX_LOGGED_TEXT_BYTES * 4);
        let sanitized = sanitize_untrusted_text(&long);
        assert!(sanitized.len() < long.len());
        assert!(sanitized.starts_with(&"a".repeat(MAX_LOGGED_TEXT_BYTES)));
        assert!(sanitized.ends_with("(truncated)"));

        // Truncation is on a character boundary, so the result is always valid text.
        let multibyte = "é".repeat(MAX_LOGGED_TEXT_BYTES);
        let sanitized = sanitize_untrusted_text(&multibyte);
        assert!(sanitized.ends_with("(truncated)"));
        assert!(sanitized
            .chars()
            .all(|c| c == 'é' || ".(truncated)".contains(c)));
        assert_eq!(sanitized.chars().take_while(|c| *c == 'é').count(), 64);
    }

    #[test]
    fn sanitize_untrusted_text_replaces_control_characters() {
        let injected = "line one\nFAKE: forged log line\r\n\u{1b}[31mred\u{0}";
        let sanitized = sanitize_untrusted_text(injected);
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\u{1b}'));
        assert!(!sanitized.contains('\u{0}'));
        assert_eq!(sanitized, "line one FAKE: forged log line   [31mred ");
    }

    #[test]
    fn sanitize_untrusted_text_does_not_preserve_a_credential() {
        // A credential-shaped string is not detected, kept or specially formatted: it is
        // bounded and flattened exactly like any other untrusted text, so a hostile relay
        // cannot smuggle a token into a log through this helper.
        let token = format!("Bearer {}", "s3cr3t".repeat(64));
        let sanitized = sanitize_untrusted_text(&token);
        assert!(sanitized.len() <= MAX_LOGGED_TEXT_BYTES + 32);
        assert!(sanitized.ends_with("(truncated)"));
        assert!(!sanitized.contains('\n'));

        // The same text with a newline injected is flattened, not preserved.
        let injected = "Bearer abc\ndef";
        assert_eq!(sanitize_untrusted_text(injected), "Bearer abc def");
    }

    #[test]
    fn a_relay_error_reason_is_sanitized_on_decode() {
        let hostile = format!("{}\nFORGED LOG LINE", "x".repeat(4096));
        let encoded = RelayToClient::Error {
            reason: hostile.clone(),
        }
        .encode();
        let decoded = RelayToClient::decode(&encoded).unwrap();
        let RelayToClient::Error { reason } = decoded else {
            panic!("expected a relay error");
        };
        assert!(reason.len() <= MAX_LOGGED_TEXT_BYTES + 32);
        assert!(!reason.contains('\n'));
        assert!(reason.ends_with("(truncated)"));
    }

    #[test]
    fn an_unknown_relay_role_is_sanitized_before_it_reaches_an_error() {
        let hostile = format!("nope\n{}", "y".repeat(4096));
        let err = RelayRole::parse(&hostile).expect_err("an unknown role must be rejected");
        let message = err.to_string();
        assert!(!message.contains('\n'));
        assert!(message.len() < 400, "unbounded role echoed: {message}");
    }

    // -- redacted Debug ------------------------------------------------------------------

    /// A marker shaped like a credential, plus one shaped like a body secret.
    const BEARER_MARKER: &str = "Bearer marker-do-not-log";
    const BODY_MARKER: &str = "body-marker-do-not-log";

    #[test]
    fn request_head_debug_never_prints_a_header_value_or_a_body() {
        let head = HttpRequestHead::new(
            "POST",
            "/v1/paths?access_token=marker-do-not-log",
            vec![("Authorization".to_string(), BEARER_MARKER.to_string())],
            BODY_MARKER.as_bytes(),
        );
        let rendered = format!("{head:?}");
        assert!(!rendered.contains("marker-do-not-log"), "leaked: {rendered}");
        assert!(!rendered.contains("Bearer"), "leaked: {rendered}");
        assert!(rendered.contains("POST"));
        assert!(rendered.contains("/v1/paths"));
        assert!(rendered.contains("header_count: 1"));
        assert!(rendered.contains(&format!("body_len: {}", BODY_MARKER.len())));
    }

    #[test]
    fn response_head_debug_never_prints_a_header_value() {
        let head = HttpResponseHead {
            status: 200,
            headers: vec![("set-cookie".to_string(), BEARER_MARKER.to_string())],
        };
        let rendered = format!("{head:?}");
        assert!(!rendered.contains("marker-do-not-log"), "leaked: {rendered}");
        assert!(rendered.contains("status: 200"));
        assert!(rendered.contains("header_count: 1"));
    }

    #[test]
    fn tunnel_message_debug_never_prints_a_header_value_or_a_body() {
        let messages = [
            TunnelMessage::HttpRequest {
                stream_id: 1,
                head: HttpRequestHead::new(
                    "POST",
                    "/v1/paths",
                    vec![("Authorization".to_string(), BEARER_MARKER.to_string())],
                    BODY_MARKER.as_bytes(),
                ),
            },
            TunnelMessage::HttpResponseHead {
                stream_id: 2,
                head: HttpResponseHead {
                    status: 200,
                    headers: vec![("authorization".to_string(), BEARER_MARKER.to_string())],
                },
            },
            TunnelMessage::HttpResponseBody {
                stream_id: 3,
                data: BODY_MARKER.as_bytes().to_vec(),
            },
            TunnelMessage::StreamReset {
                stream_id: 4,
                reason: "local connection refused\nforged log line".to_string(),
            },
            TunnelMessage::Goodbye {
                reason: "session closed".to_string(),
            },
        ];
        for message in messages {
            let rendered = format!("{message:?}");
            assert!(
                !rendered.contains("marker-do-not-log"),
                "leaked in {rendered}"
            );
            assert!(!rendered.contains("Bearer"), "leaked in {rendered}");
            // A peer-supplied reason is flattened, so it cannot forge a log line.
            assert!(!rendered.contains('\n'), "log injection in {rendered}");
        }
    }
    // -- relay control plane -------------------------------------------------------------

    fn test_hub() -> crate::crypto::HubKeypair {
        crate::crypto::HubKeypair::generate().expect("csprng available")
    }

    fn test_ticket(hub: &crate::crypto::HubKeypair) -> ClientAdmissionTicket {
        let device = crate::crypto::DeviceKeypair::generate().expect("csprng available");
        ClientAdmissionTicket::issue(
            hub,
            &device.public_key(),
            1_700_000_000,
            chrono::Duration::minutes(10),
        )
        .expect("ticket issues")
    }

    #[test]
    fn every_control_frame_round_trips() {
        let hub = test_hub();
        let hub_id = hub.hub_id().to_string();
        let frames = vec![
            RelayControl::ClientHello {
                hub_id: hub_id.clone(),
                ticket: test_ticket(&hub),
            },
            RelayControl::ClientAdmitted {
                session_id: SessionId::new(9),
                hub_id: hub_id.clone(),
                hub_x25519_pubkey: hub.x25519_public_key(),
                previous_x25519_pubkey: None,
            },
            RelayControl::ClientAdmitted {
                session_id: SessionId::new(10),
                hub_id: hub_id.clone(),
                hub_x25519_pubkey: hub.x25519_public_key(),
                previous_x25519_pubkey: Some([0x5Au8; 32]),
            },
            RelayControl::ClientRejected {
                reason: "no such hub".to_string(),
            },
            RelayControl::HubHello {
                hub_id: hub_id.clone(),
            },
            RelayControl::HubChallenge { nonce: [7u8; 32] },
            RelayControl::HubRegister {
                proof: crate::crypto::sign_hub_challenge(&hub, &[7u8; 32]),
            },
            RelayControl::HubRegistered {
                hub_id: hub_id.clone(),
                key_epoch: 3,
            },
            RelayControl::ClientJoined {
                session_id: SessionId::new(11),
                device_key_hash: [0x5Au8; 32],
            },
            RelayControl::ClientLeft {
                session_id: SessionId::new(11),
            },
            RelayControl::Evict {
                session_id: SessionId::new(11),
                reason: "device revoked".to_string(),
            },
            RelayControl::Evicted {
                session_id: SessionId::new(11),
                reason: "device revoked".to_string(),
            },
            RelayControl::Error {
                reason: "relay shutting down".to_string(),
            },
        ];
        for frame in frames {
            let encoded = frame.encode().expect("encodes");
            assert!(encoded.len() <= MAX_RELAY_CONTROL_BYTES);
            assert!(is_relay_control_frame(&encoded));
            assert_eq!(RelayControl::decode(&encoded).expect("decodes"), frame);
        }
    }

    #[test]
    fn control_decode_is_total_and_fails_closed() {
        let hub = test_hub();
        let good = RelayControl::HubChallenge { nonce: [1u8; 32] }
            .encode()
            .expect("encodes");
        assert!(RelayControl::decode(&good).is_ok());

        assert!(RelayControl::decode(&[]).is_err());
        assert!(RelayControl::decode(&good[..5]).is_err());
        assert!(RelayControl::decode(&good[..6]).is_err());

        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(RelayControl::decode(&bad_magic).is_err());

        let mut bad_version = good.clone();
        bad_version[4] = 99;
        assert!(matches!(
            RelayControl::decode(&bad_version),
            Err(RelayError::UnsupportedVersion { .. })
        ));

        let mut bad_tag = good.clone();
        bad_tag[5] = 0x7E;
        assert!(RelayControl::decode(&bad_tag).is_err());

        // Truncated fixed-width bodies.
        assert!(RelayControl::decode(&good[..good.len() - 1]).is_err());
        let mut too_long = good.clone();
        too_long.push(0);
        assert!(RelayControl::decode(&too_long).is_err());

        // A hub id that is not a routing identifier can be neither encoded nor decoded.
        assert!(RelayControl::HubHello {
            hub_id: "../../etc".to_string()
        }
        .encode()
        .is_err());
        let mut hostile_hub = Vec::new();
        hostile_hub.extend_from_slice(&RELAY_CONTROL_MAGIC);
        hostile_hub.push(RELAY_CONTROL_VERSION);
        hostile_hub.push(CTRL_HUB_HELLO);
        hostile_hub.extend_from_slice(&5u16.to_be_bytes());
        hostile_hub.extend_from_slice(b"../..");
        assert!(RelayControl::decode(&hostile_hub).is_err());
        // The same frame with a well-formed hub id decodes.
        let hub_id = hub.hub_id();
        let mut good_hub = Vec::new();
        good_hub.extend_from_slice(&RELAY_CONTROL_MAGIC);
        good_hub.push(RELAY_CONTROL_VERSION);
        good_hub.push(CTRL_HUB_HELLO);
        good_hub.extend_from_slice(&(hub_id.len() as u16).to_be_bytes());
        good_hub.extend_from_slice(hub_id.as_bytes());
        assert_eq!(
            RelayControl::decode(&good_hub).expect("decodes"),
            RelayControl::HubHello {
                hub_id: hub_id.to_string()
            }
        );

        // An oversized frame is refused before it is parsed.
        let huge = vec![0u8; MAX_RELAY_CONTROL_BYTES + 1];
        assert!(matches!(
            RelayControl::decode(&huge),
            Err(RelayError::FrameTooLarge { .. })
        ));

        // An endpoint frame is never a control frame.
        let endpoint = FrameHeader::sealed(DIR_CLIENT_TO_HUB, 1).encode();
        assert!(!is_relay_control_frame(&endpoint));
        assert!(RelayControl::decode(&endpoint).is_err());
    }

    #[test]
    fn a_control_reason_is_sanitized_on_decode() {
        let hostile = format!("{}\nFORGED LOG LINE", "x".repeat(1000));
        let encoded = RelayControl::Evict {
            session_id: SessionId::new(1),
            reason: hostile,
        }
        .encode()
        .expect("encodes");
        let RelayControl::Evict { reason, .. } = RelayControl::decode(&encoded).expect("decodes")
        else {
            panic!("expected an evict frame");
        };
        assert!(reason.len() <= MAX_LOGGED_TEXT_BYTES + 32);
        assert!(!reason.contains('\n'));
        assert!(reason.ends_with("(truncated)"));
    }

    // -- TLS ----------------------------------------------------------------------------

    #[test]
    fn a_pinned_self_signed_relay_certificate_completes_a_handshake() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a self-signed certificate");
        let cert_der = certified.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("a single self-signed certificate");

        // The relay's CA is pinned from its PEM, exactly as a self-hoster would pin it.
        let roots = root_store_from_pem(certified.cert.pem().as_bytes())
            .expect("the self-signed certificate is a trust anchor");
        let connector = relay_tls_connector(roots).expect("a client connector");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime");
        runtime.block_on(async move {
            let (client_io, server_io) = tokio::io::duplex(4096);
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
            let server = tokio::spawn(async move {
                let mut stream = acceptor.accept(server_io).await.expect("accept");
                stream.write_all(b"ok").await.expect("write");
                stream.flush().await.expect("flush");
            });

            let name = tls_server_name("wss://localhost:9443").expect("a server name");
            let mut stream = connector.connect(name, client_io).await.expect("connect");
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, b"ok");
            server.await.expect("the server task finishes");
        });
    }

    #[test]
    fn tls_helpers_reject_a_bad_host_and_an_empty_bundle() {
        assert!(tls_server_name("wss://relay.example.invalid").is_ok());
        assert!(tls_server_name("wss://127.0.0.1:9443").is_ok());
        assert!(tls_server_name("ws://127.0.0.1:9443").is_ok());
        assert!(tls_server_name("https://relay.example.invalid").is_err());
        assert!(tls_server_name("wss://").is_err());

        assert!(matches!(
            root_store_from_pem(b""),
            Err(RelayError::Tls(_))
        ));
        assert!(matches!(
            root_store_from_pem(b"not a certificate"),
            Err(RelayError::Tls(_))
        ));
    }

    #[test]
    fn the_websocket_connector_follows_the_url_policy() {
        let roots = Arc::new(rustls::RootCertStore::empty());
        // A `wss://` URL always gets a TLS connector.
        assert!(matches!(
            websocket_connector("wss://relay.example.invalid", false, roots.clone())
                .expect("a wss connector"),
            tokio_tungstenite::Connector::Rustls(_)
        ));
        // A loopback `ws://` URL gets a plaintext connector, but only with the flag.
        assert!(matches!(
            websocket_connector("ws://127.0.0.1:9001", true, roots.clone())
                .expect("a plaintext loopback connector"),
            tokio_tungstenite::Connector::Plain
        ));
        assert!(websocket_connector("ws://127.0.0.1:9001", false, roots.clone()).is_err());
        // A remote plaintext relay never gets a connector at all.
        assert!(websocket_connector("ws://relay.example.invalid", true, roots).is_err());
    }
}
