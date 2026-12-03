//! Cryptographic core of the Totem relay tunnel.
//!
//! This module is the only place in `totem-relay` that touches key material. It provides
//! the primitives the tunnel, the relay admission control plane and the invite flow are
//! built from:
//!
//! 1. [`HubIdentityKeypair`] — a hub's long-term **Ed25519 signing** identity. It signs the
//!    relay's proof-of-possession challenge and the client admission tickets, and it is what a
//!    hub id is derived from. Signature format:
//!    [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032).
//! 2. [`NoiseStaticKeypair`] — a hub's long-term **X25519 Noise static** key, used *only* to
//!    authenticate the hub as the responder of a Noise XK handshake. It grants nothing by
//!    itself: knowing it is not enough to open a session, which is exactly the property that
//!    keeps a photographed invite from locking a household out.
//! 3. [`DeviceKeypair`] / [`DevicePublicKey`] — one Noise static X25519 keypair per enrolled
//!    client device. The device proves possession of it inside Noise message 3, encrypted, so
//!    the relay never sees the device's *key* — but the admission ticket that let the session
//!    start carries a fixed `device_key_hash`, so the relay can still link sessions by device.
//! 4. [`HubKeypair`] and [`HubKeyring`] — the two hub keys bound together with a `key_epoch`,
//!    plus rotation with a grace window for the previous epoch.
//! 5. [`NoiseInitiator`], [`NoiseResponder`] and [`NoiseTransport`] — the three-message
//!    `Noise_XK_25519_ChaChaPoly_SHA256` handshake and the sealed channel it produces
//!    ([Noise specification](https://noiseprotocol.org/noise.html)).
//! 6. [`pad_payload`] / [`unpad_payload`] — constant-format frame padding, applied to every
//!    application payload before it is sealed.
//! 7. [`HubRegistrationProof`] with [`sign_hub_challenge`] / [`verify_hub_challenge`] — the
//!    relay's proof-of-possession challenge for a hub claiming a routing slot.
//! 8. [`ClientAdmissionTicket`] with [`verify_client_ticket`] — the hub-issued credential a
//!    client presents to the relay *before* the relay allocates it a slot.
//!
//! # Threat model
//!
//! The relay server (and anything on the path between the client and the relay) is assumed
//! to be hostile: it may read, rewrite, drop, duplicate, reorder and inject frames. The
//! properties this module is responsible for are:
//!
//! - **Confidentiality** — the relay never holds a session key, so it cannot read a
//!   plaintext. Frame sizes are padded to fixed buckets, so it cannot read a payload's exact
//!   length either.
//! - **Integrity and authentication** — every sealed frame carries a Poly1305 tag over the
//!   ciphertext, and the 15-byte header is bound to the frame's position in the sequence.
//! - **Replay, reorder and deletion rejection** — a direction's counters must run
//!   `1, 2, 3, …` with no gap whatsoever. A duplicate or backwards counter is refused as a
//!   replay; a forward gap is refused as a missing frame. Because a tunnel runs over an
//!   ordered, reliable WebSocket/TCP transport, any gap is either an attack or a bug — never
//!   legitimate reordering — so **a missing frame terminates the session by design**.
//! - **Mutual authentication** — Noise XK authenticates the hub (its static key is a
//!   pre-message the client pins) *and* the device (its static key is encrypted in message 3
//!   and checked against the hub's enrolment table). A relay that substitutes its own
//!   ephemeral key cannot complete the handshake.
//! - **Admission control** — a hub must sign a relay-issued nonce before it owns a routing
//!   slot, and a client must present a ticket that hub signed before the relay allocates it
//!   anything. Neither check costs the relay a session.
//! - **No cheap denial of service** — a forged frame never advances the replay window (the
//!   tag is checked first, and `snow` only consumes a nonce on a successful decrypt), and the
//!   send counter refuses to wrap, so nonce reuse is impossible rather than merely unlikely.
//!
//! # What the relay still learns
//!
//! This tunnel is **end-to-end encrypted, with metadata visible to the relay**. The relay
//! sees the hub id a connection claims, source IPs, how many clients a household has, when
//! each session starts and ends, and — in the padded bucket sizes — a coarse version of each
//! frame's length. It never sees a plaintext, a bearer token or a device state, and Noise XK
//! keeps the client's static *key* out of its reach. It does **not** keep the client anonymous:
//! every admission ticket carries a fixed `SHA-256(device public key)`, which the relay verifies
//! and forwards to the hub, so a relay can link every session of one device to that device —
//! across reconnects, and for as long as the device key lives. Nothing in this crate is
//! "zero-knowledge", and the module never claims to be.
//!
//! # Secret hygiene
//!
//! No keypair in this module has a public getter for its secret bytes. Persistence goes
//! through `export_key_material`, which hands back a [`Zeroizing`] buffer the caller must
//! store encrypted at rest, and `from_key_material`, which takes one. Every `Debug` impl
//! prints public material only, and no secret ever appears in a [`RelayError`] or a `tracing`
//! field.
//!
//! One honest limitation: `snow` keeps its own copy of a static key in a plain byte array for
//! the lifetime of a handshake state, and does not wipe it. This module therefore drops the
//! handshake state as soon as the transport is derived, and never keeps a `snow` state around
//! for longer than one handshake.

use std::collections::{HashSet, VecDeque};
use std::fmt;

use chrono::Duration;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use snow::params::NoiseParams;
use snow::{Builder, HandshakeState, TransportState};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::RelayError;
use crate::wire::{
    self, FrameHeader, NoiseHandshakeFrame, TunnelMessage, AEAD_TAG_LEN, DIR_CLIENT_TO_HUB,
    DIR_HUB_TO_CLIENT, FRAME_HEADER_LEN, KIND_SEALED, MAX_FRAME_COUNTER, MAX_SEALED_FRAME_BYTES,
    NOISE_MSG1_LEN, NOISE_MSG2_LEN, NOISE_MSG3_LEN, NOISE_STEP_1, NOISE_STEP_2, NOISE_STEP_3,
};

/// Length of an Ed25519 secret key, an X25519 secret key, a public key of either kind, and of
/// a Noise handshake hash.
pub const KEY_LEN: usize = 32;

/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// Length of a client admission ticket's identifier.
pub const TICKET_ID_LEN: usize = 16;

/// The Noise protocol this build speaks.
///
/// `XK` means: the initiator (a client device) knows the responder's (the hub's) static key
/// in advance, and the initiator's own static key is transmitted **encrypted**. That is
/// exactly the shape this system needs — a client pins the hub from its invite, and the relay
/// must not learn the device's key. It does not make the client anonymous to the relay: the
/// admission ticket that precedes the handshake carries a fixed `device_key_hash`, so sessions
/// remain linkable per device.
pub const NOISE_PATTERN: &str = "Noise_XK_25519_ChaChaPoly_SHA256";

/// Prologue mixed into every handshake.
///
/// A prologue binds the handshake to this protocol, so a Noise session from some other
/// product that happens to use the same pattern and keys can never be spliced into this one.
pub const NOISE_PROLOGUE: &[u8] = b"totem-relay-noise-xk-v2";

/// Domain-separation prefix for a hub registration (proof-of-possession) signature.
pub const HUB_CHALLENGE_DOMAIN: &[u8] = b"totem-relay-hub-register-v1";

/// Domain-separation prefix for a client admission ticket signature.
pub const CLIENT_TICKET_DOMAIN: &[u8] = b"totem-relay-client-ticket-v1";

/// Domain-separation prefix for a short authentication string (confirmation code).
pub const CONFIRMATION_CODE_DOMAIN: &[u8] = b"totem-relay-confirmation-code-v1";

/// Longest lifetime a hub may give a client admission ticket.
///
/// A ticket is a bearer credential for one device. An hour is long enough for a phone to
/// reconnect after a tunnel drop and short enough that a captured ticket is useless by the
/// time anyone gets round to using it.
pub const MAX_TICKET_TTL: Duration = Duration::hours(1);

/// How many distinct ticket ids the replay cache remembers.
///
/// Bounded so a hostile client cannot grow it without limit. When it is full the cache fails
/// **closed** (it refuses a new ticket rather than forgetting an old one), because forgetting
/// an old id is what would let a captured ticket be replayed.
pub const TICKET_REPLAY_CACHE_CAPACITY: usize = 4096;

// ---------------------------------------------------------------------------------------
// Randomness and small helpers
// ---------------------------------------------------------------------------------------

/// Fills `dest` with bytes from the operating system CSPRNG.
///
/// Randomness is the one resource whose absence must fail loudly rather than silently
/// degrade: a short or repeated seed would make a static key or a nonce predictable, so a
/// failure is reported as [`RelayError::ResourceExhausted`] and never worked around. The
/// error message carries the operating system's own description, which is not secret.
fn fill_random(dest: &mut [u8]) -> Result<(), RelayError> {
    getrandom::fill(dest).map_err(|err| {
        RelayError::ResourceExhausted(format!("operating system randomness unavailable: {err}"))
    })
}

/// Returns a fresh random fixed-size array in a zeroising buffer.
fn random_array<const N: usize>() -> Result<Zeroizing<[u8; N]>, RelayError> {
    let mut out = Zeroizing::new([0u8; N]);
    fill_random(out.as_mut_slice())?;
    Ok(out)
}

/// Compares two byte strings without an early exit.
///
/// Used for public values (a device key hash, a hub id) where a timing difference would still
/// be a needless signal, and because a constant-time helper is the only kind this module is
/// willing to write for anything that touches a credential.
#[must_use]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parses [`NOISE_PATTERN`].
///
/// The pattern string is a compile-time constant of this crate, so a parse failure is a
/// build-time mistake rather than peer input; it is still surfaced as an error rather than
/// unwrapped.
fn noise_params() -> Result<NoiseParams, RelayError> {
    NOISE_PATTERN.parse::<NoiseParams>().map_err(|err| {
        RelayError::InvalidConfig(format!("the noise pattern constant does not parse: {err}"))
    })
}

/// Reads a 32-byte handshake hash out of a `snow` state.
fn handshake_hash_of(state: &HandshakeState) -> Result<[u8; KEY_LEN], RelayError> {
    let hash = state.get_handshake_hash();
    let mut out = [0u8; KEY_LEN];
    if hash.len() != KEY_LEN {
        return Err(RelayError::Handshake(format!(
            "noise handshake hash must be {KEY_LEN} bytes, got {}",
            hash.len()
        )));
    }
    out.copy_from_slice(hash);
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// Frame padding
// ---------------------------------------------------------------------------------------

/// Length of the big-endian `u32` real-length prefix inside every padded payload.
pub const PAD_LEN_PREFIX_LEN: usize = 4;

/// The fixed sizes every application payload is padded to, in bytes.
///
/// Padding exists because a relay that can see exact frame lengths learns a great deal about
/// a household: how often a light is switched, when someone comes home, how big a
/// `/v1/paths` response is. Bucketing the length to a power of two throws that away. The
/// buckets are powers of two from 256 bytes to 32 KiB plus one final bucket just under the
/// Noise ceiling, so the relay learns at most "which bucket", and the padding overhead is at
/// most a factor of two.
///
/// The last bucket is **not** 64 KiB: the padded buffer is the AEAD *plaintext*, and `snow`
/// refuses any message whose plaintext plus the 16-byte Poly1305 tag exceeds 65535 bytes
/// ([`MAX_NOISE_MESSAGE_BYTES`]). A 65536-byte bucket would therefore make the largest payloads
/// impossible to seal at all — a frame the sender cannot produce and the receiver can never
/// open. See [`MAX_PAD_BUCKET`].
pub const PAD_BUCKETS: [usize; 9] = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65_519];

/// The largest padding bucket, and therefore the largest AEAD plaintext this build produces.
///
/// Bounded so that `bucket + AEAD tag` stays strictly inside `snow`'s 65535-byte maximum
/// message size; see [`MAX_NOISE_MESSAGE_BYTES`].
pub const MAX_PAD_BUCKET: usize = 65_519;

/// The largest application payload that can be padded, i.e. the largest bucket minus the
/// length prefix.
pub const MAX_PADDED_PAYLOAD_BYTES: usize = MAX_PAD_BUCKET - PAD_LEN_PREFIX_LEN;

/// `snow`'s hard ceiling on one Noise message: `MAXMSGLEN` in its `constants` module.
pub const MAX_NOISE_MESSAGE_BYTES: usize = 65_535;

// L4: the padded plaintext plus the 16-byte AEAD tag must fit strictly inside one Noise
// message, or the largest bucket could never be sealed.
const _: () = assert!(MAX_PAD_BUCKET + wire::AEAD_TAG_LEN <= MAX_NOISE_MESSAGE_BYTES);
const _: () = assert!(MAX_PAD_BUCKET <= wire::MAX_PLAINTEXT_BYTES);
const _: () = assert!(MAX_PAD_BUCKET == PAD_BUCKETS[PAD_BUCKETS.len() - 1]);

/// Pads an application payload to the next fixed bucket.
///
/// The result is `u32_be(real_len) || plaintext || zero padding`, exactly one of
/// [`PAD_BUCKETS`] long. Both the length prefix and the all-zero padding are inside the
/// ciphertext, so the relay never sees the real length.
///
/// # Errors
///
/// [`RelayError::FrameTooLarge`] when `4 + plain.len()` exceeds [`MAX_PAD_BUCKET`].
pub fn pad_payload(plain: &[u8]) -> Result<Vec<u8>, RelayError> {
    let needed = plain
        .len()
        .checked_add(PAD_LEN_PREFIX_LEN)
        .ok_or(RelayError::FrameTooLarge {
            actual: usize::MAX,
            limit: MAX_PAD_BUCKET,
        })?;
    let bucket = PAD_BUCKETS
        .iter()
        .copied()
        .find(|size| *size >= needed)
        .ok_or(RelayError::FrameTooLarge {
            actual: needed,
            limit: MAX_PAD_BUCKET,
        })?;

    let mut out = vec![0u8; bucket];
    // `bucket <= MAX_PAD_BUCKET` and `plain.len() < bucket`, so this conversion cannot
    // truncate and the copy below cannot go out of bounds.
    let real_len = u32::try_from(plain.len()).map_err(|_| RelayError::FrameTooLarge {
        actual: plain.len(),
        limit: MAX_PAD_BUCKET,
    })?;
    out[..PAD_LEN_PREFIX_LEN].copy_from_slice(&real_len.to_be_bytes());
    out[PAD_LEN_PREFIX_LEN..PAD_LEN_PREFIX_LEN + plain.len()].copy_from_slice(plain);
    Ok(out)
}

/// Unpads a payload produced by [`pad_payload`].
///
/// Three checks must all pass, and all three are cheap:
///
/// 1. the total length is exactly one of [`PAD_BUCKETS`] — a payload that is not a bucket
///    never came out of this module, so it is refused rather than tolerated;
/// 2. the declared real length fits inside the bucket;
/// 3. every padding byte is zero.
///
/// The padding scan does not exit early, so a malformed payload costs the same work whatever
/// it contains.
///
/// # Errors
///
/// [`RelayError::Padding`] for a length that is not a bucket, a declared length that does not
/// fit, or non-zero padding; [`RelayError::InvalidFrame`] for a buffer too short to hold a
/// length prefix.
pub fn unpad_payload(padded: &[u8]) -> Result<Vec<u8>, RelayError> {
    if !PAD_BUCKETS.contains(&padded.len()) {
        return Err(RelayError::Padding(format!(
            "padded payload must be exactly one of the pad buckets, got {} bytes",
            padded.len()
        )));
    }
    let real_len = usize::try_from(u32::from_be_bytes(wire::read_array::<4>(padded, 0)?))
        .map_err(|_| RelayError::Padding("declared payload length overflows".to_string()))?;
    let available = padded.len() - PAD_LEN_PREFIX_LEN;
    if real_len > available {
        return Err(RelayError::Padding(format!(
            "declared payload length {real_len} exceeds the {available} bytes available"
        )));
    }
    let padding = &padded[PAD_LEN_PREFIX_LEN + real_len..];
    // Full scan, no early exit: a malformed payload costs the same as a well-formed one.
    let non_zero = padding.iter().fold(0u8, |acc, byte| acc | *byte);
    if non_zero != 0 {
        return Err(RelayError::Padding(
            "padding bytes are not all zero".to_string(),
        ));
    }
    Ok(padded[PAD_LEN_PREFIX_LEN..PAD_LEN_PREFIX_LEN + real_len].to_vec())
}

// ---------------------------------------------------------------------------------------
// Hub identity (Ed25519, signing)
// ---------------------------------------------------------------------------------------

/// A hub's long-term Ed25519 signing identity.
///
/// This key signs two things and nothing else: the relay's proof-of-possession challenge
/// ([`sign_hub_challenge`]) and client admission tickets
/// ([`ClientAdmissionTicket::issue`]). Both payloads carry an explicit domain-separation
/// prefix, so a signature made for one can never be replayed as the other.
///
/// The secret is held inside an `ed25519_dalek::SigningKey`, which wipes itself on drop. There
/// is deliberately no `secret_bytes()`: persistence goes through
/// [`HubIdentityKeypair::export_key_material`], which returns a [`Zeroizing`] buffer.
pub struct HubIdentityKeypair {
    signing_key: SigningKey,
    hub_id: String,
}

impl HubIdentityKeypair {
    /// Generates a fresh identity from the OS CSPRNG.
    ///
    /// Fails closed with [`RelayError::ResourceExhausted`] if the platform cannot supply 32
    /// bytes of randomness; it never falls back to a weaker source.
    pub fn generate() -> Result<Self, RelayError> {
        Ok(Self::from_key_material(&random_array::<KEY_LEN>()?))
    }

    /// Rebuilds an identity from stored key material.
    ///
    /// Every 32-byte string is a valid Ed25519 secret scalar, so this cannot fail; the public
    /// key is recomputed from the secret, which means a caller that persists
    /// [`HubIdentityKeypair::export_key_material`] always gets back the same identity and the
    /// same hub id.
    #[must_use]
    pub fn from_key_material(secret: &Zeroizing<[u8; KEY_LEN]>) -> Self {
        let signing_key = SigningKey::from_bytes(secret);
        let public_key = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            hub_id: wire::hub_id_from_public_key(&public_key),
        }
    }

    /// Returns a zeroising copy of the secret key, **for persistence only**.
    ///
    /// The caller owns the copy and is responsible for storing it encrypted at rest; this
    /// crate never writes it anywhere. The returned buffer is wiped when it is dropped, so a
    /// caller must not copy it into a `Vec<u8>` or a `String` on the way to disk.
    #[must_use]
    pub fn export_key_material(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Returns the 32-byte Ed25519 public key a client pins.
    #[must_use]
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the opaque routing id derived from the public key.
    ///
    /// This is `base64url(SHA-256(public_key))`, i.e. exactly
    /// [`wire::hub_id_from_public_key`], so anyone holding the public key can recompute it and
    /// refuse a relay slot that claims a different one.
    #[must_use]
    pub fn hub_id(&self) -> &str {
        &self.hub_id
    }

    /// Signs `message` with the identity key.
    ///
    /// Callers must domain-separate what they sign; see [`HUB_CHALLENGE_DOMAIN`] and
    /// [`CLIENT_TICKET_DOMAIN`].
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.signing_key.sign(message).to_bytes()
    }
}

impl fmt::Debug for HubIdentityKeypair {
    /// Prints the public hub id and public key only. The secret key is never formatted, in
    /// any context, because a `Debug` output routinely ends up in logs and crash reports.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubIdentityKeypair")
            .field("hub_id", &self.hub_id)
            .field("public_key", &wire::encode_b64(&self.public_key()))
            .finish()
    }
}

/// Verifies an Ed25519 signature under `verify_strict`.
///
/// `verify_strict` additionally rejects small-order points and malleable `S` values, so a
/// third party cannot produce a second, distinct signature for the same message.
///
/// # Errors
///
/// [`RelayError::IdentityVerification`] when the public key is not a valid Ed25519 point or
/// the signature does not verify. The message names which check failed and never contains key
/// material or a signature.
pub fn verify_ed25519_signature(
    public_key: &[u8; KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), RelayError> {
    let verifying_key = VerifyingKey::from_bytes(public_key).map_err(|_| {
        RelayError::IdentityVerification(
            "public key is not a valid Ed25519 point".to_string(),
        )
    })?;
    let signature = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| {
            RelayError::IdentityVerification(
                "signature does not verify against the given public key".to_string(),
            )
        })
}

// ---------------------------------------------------------------------------------------
// Noise static keys (X25519)
// ---------------------------------------------------------------------------------------

/// Derives an X25519 public key from a secret scalar.
///
/// `snow` derives its own static public key with `curve25519-dalek`'s
/// `MontgomeryPoint::mul_base_clamped`, which is byte-for-byte what `x25519-dalek` does, so a
/// public key computed here is the one a peer will see in the handshake.
fn x25519_public_from_secret(secret: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let secret = StaticSecret::from(*secret);
    X25519PublicKey::from(&secret).to_bytes()
}

/// Returns `true` when `public` is an all-zero or otherwise low-order Curve25519 point.
///
/// A low-order point has order dividing 8, so *any* clamped scalar multiple of it is the
/// all-zero point: a Diffie-Hellman against it yields a shared secret every observer already
/// knows, which collapses the authentication the Noise handshake is supposed to provide.
/// `snow`'s X25519 `dh` performs no such check, so this module refuses such a key at every
/// boundary instead: a device public key is never accepted, a hub static is never pinned, and
/// the remote static that comes out of Noise message 3 is refused before it is trusted.
///
/// The test is exact rather than a hard-coded blacklist: `[8k]P == 0` for a clamped scalar `8k`
/// holds **iff** `P` lies in the 8-torsion, because a point with a large-order component cannot
/// be annihilated by a small multiple of 8.
#[must_use]
pub fn is_low_order_x25519(public: &[u8; KEY_LEN]) -> bool {
    // Any clamped scalar is a multiple of 8, so the product is `[8k]P`.
    let product = x25519_dalek::x25519([0x01u8; KEY_LEN], *public);
    product.iter().all(|byte| *byte == 0)
}

/// A long-term X25519 keypair used as a Noise static key.
///
/// For a hub this is the key a client pins from an invite and authenticates the responder
/// with. For a device it is the key whose possession is proven, encrypted, in Noise message 3.
///
/// The secret lives in a [`Zeroizing`] buffer. There is no public getter for it.
pub struct NoiseStaticKeypair {
    secret: Zeroizing<[u8; KEY_LEN]>,
    public_key: [u8; KEY_LEN],
}

impl NoiseStaticKeypair {
    /// Generates a fresh static keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self, RelayError> {
        Ok(Self::from_key_material(&random_array::<KEY_LEN>()?))
    }

    /// Rebuilds a static keypair from stored key material.
    #[must_use]
    pub fn from_key_material(secret: &Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self {
            secret: Zeroizing::new(**secret),
            public_key: x25519_public_from_secret(secret),
        }
    }

    /// Returns a zeroising copy of the secret key, **for persistence only**. See
    /// [`HubIdentityKeypair::export_key_material`] for the rules.
    #[must_use]
    pub fn export_key_material(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.secret)
    }

    /// Returns the 32-byte X25519 public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.public_key
    }

    /// Borrows the secret for the duration of a handshake.
    fn secret(&self) -> &[u8; KEY_LEN] {
        &self.secret
    }
}

impl fmt::Debug for NoiseStaticKeypair {
    /// Prints the public key only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseStaticKeypair")
            .field("public_key", &wire::encode_b64(&self.public_key))
            .finish()
    }
}

/// The public half of an enrolled client device's Noise static key.
///
/// A `DevicePublicKey` is what a hub stores when it enrols a device, what an admission ticket
/// is bound to (through [`DevicePublicKey::key_hash`]), and what the hub compares against the
/// static key that arrives encrypted in Noise message 3.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DevicePublicKey([u8; KEY_LEN]);

impl DevicePublicKey {
    /// Wraps raw public key bytes, refusing an all-zero or low-order Curve25519 point.
    ///
    /// A low-order point yields an all-zero Diffie-Hellman output against every peer, so a
    /// device key built from one would authenticate nobody. It is refused here, at the only
    /// place a `DevicePublicKey` can be built from untrusted bytes.
    ///
    /// # Errors
    ///
    /// [`RelayError::InvalidConfig`] when `bytes` is an all-zero or low-order point.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self, RelayError> {
        if is_low_order_x25519(&bytes) {
            return Err(RelayError::InvalidConfig(
                "a device public key must not be an all-zero or low-order curve point".to_string(),
            ));
        }
        Ok(Self(bytes))
    }

    /// Returns the raw public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Returns `SHA-256(public_key)`, the identifier a ticket is bound to.
    ///
    /// Hashing rather than embedding the key keeps a ticket small and means a relay that
    /// collects tickets does not accumulate a list of device public keys. It is **not** an
    /// anonymity measure: the hash is stable for the life of the device key, so a relay that
    /// sees tickets can still link every session of one device together.
    #[must_use]
    pub fn key_hash(&self) -> [u8; KEY_LEN] {
        Sha256::digest(self.0).into()
    }

    /// Encodes the key as base64url without padding.
    #[must_use]
    pub fn to_b64(&self) -> String {
        wire::encode_b64(&self.0)
    }

    /// Decodes a key from base64url without padding, refusing an all-zero or low-order point.
    ///
    /// # Errors
    ///
    /// [`RelayError::InvalidConfig`] for a malformed encoding, a wrong length, or a low-order
    /// point.
    pub fn from_b64(encoded: &str) -> Result<Self, RelayError> {
        let bytes = wire::decode_b64(encoded)?;
        let bytes: [u8; KEY_LEN] = bytes.try_into().map_err(|_| {
            RelayError::InvalidConfig(format!("a device public key is {KEY_LEN} bytes"))
        })?;
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for DevicePublicKey {
    /// Prints the base64url public key. A device public key is not secret — it is what the
    /// hub stores — but printing it in hex would make log lines harder to correlate with the
    /// enrolment table.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DevicePublicKey").field(&self.to_b64()).finish()
    }
}

/// An enrolled client device's Noise static keypair.
///
/// The device proves possession of this key inside Noise message 3, which is encrypted under
/// a forward-secret key. The relay therefore forwards the bytes without learning the device's
/// key — though the admission ticket that admitted the session carries a fixed
/// [`DevicePublicKey::key_hash`], so the relay can still link a device's sessions to each other.
pub struct DeviceKeypair {
    inner: NoiseStaticKeypair,
}

impl DeviceKeypair {
    /// Generates a fresh device keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self, RelayError> {
        Ok(Self {
            inner: NoiseStaticKeypair::generate()?,
        })
    }

    /// Rebuilds a device keypair from stored key material.
    #[must_use]
    pub fn from_key_material(secret: &Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self {
            inner: NoiseStaticKeypair::from_key_material(secret),
        }
    }

    /// Returns a zeroising copy of the secret key, **for persistence only**.
    #[must_use]
    pub fn export_key_material(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.inner.export_key_material()
    }

    /// Returns this device's public key.
    #[must_use]
    pub fn public_key(&self) -> DevicePublicKey {
        // A key this module generated cannot be low-order, so the checked constructor cannot
        // fail here; a failure would mean a broken CSPRNG and must not be papered over.
        DevicePublicKey::from_bytes(self.inner.public_key())
            .expect("a generated X25519 public key is never a low-order point")
    }

    /// Borrows the inner static keypair for a handshake.
    fn static_keypair(&self) -> &NoiseStaticKeypair {
        &self.inner
    }
}

impl fmt::Debug for DeviceKeypair {
    /// Prints the public key only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeypair")
            .field("public_key", &self.public_key())
            .finish()
    }
}

// ---------------------------------------------------------------------------------------
// The hub's two keys, and rotation
// ---------------------------------------------------------------------------------------

/// A hub's signing identity and Noise static key, bound together with a key epoch.
///
/// The two keys do different jobs and must not be confused:
///
/// * the **Ed25519 identity** signs challenges and tickets, and determines the hub id;
/// * the **X25519 Noise static** authenticates the hub as the responder of a Noise XK
///   handshake. It is safe to publish — it is in every invite — because knowing it does not
///   let anyone open a session: a session additionally needs an enrolled device key and a
///   ticket the identity key signed.
///
/// `key_epoch` is a monotonically increasing counter, bumped by every rotation, so a peer can
/// tell which generation of keys it is looking at and a relay can refuse a stale one.
pub struct HubKeypair {
    identity: HubIdentityKeypair,
    noise: NoiseStaticKeypair,
    key_epoch: u64,
}

impl HubKeypair {
    /// Generates a fresh keypair at epoch 1.
    pub fn generate() -> Result<Self, RelayError> {
        Self::generate_at_epoch(1)
    }

    /// Generates a fresh keypair at an explicit epoch.
    pub fn generate_at_epoch(key_epoch: u64) -> Result<Self, RelayError> {
        Ok(Self {
            identity: HubIdentityKeypair::generate()?,
            noise: NoiseStaticKeypair::generate()?,
            key_epoch,
        })
    }

    /// Rebuilds a keypair from stored key material.
    #[must_use]
    pub fn from_key_material(
        identity_secret: &Zeroizing<[u8; KEY_LEN]>,
        noise_secret: &Zeroizing<[u8; KEY_LEN]>,
        key_epoch: u64,
    ) -> Self {
        Self {
            identity: HubIdentityKeypair::from_key_material(identity_secret),
            noise: NoiseStaticKeypair::from_key_material(noise_secret),
            key_epoch,
        }
    }

    /// The Ed25519 signing identity.
    #[must_use]
    pub fn identity(&self) -> &HubIdentityKeypair {
        &self.identity
    }

    /// The X25519 Noise static keypair.
    #[must_use]
    pub fn noise(&self) -> &NoiseStaticKeypair {
        &self.noise
    }

    /// The hub's opaque routing id, derived from the Ed25519 identity key.
    #[must_use]
    pub fn hub_id(&self) -> &str {
        self.identity.hub_id()
    }

    /// The hub's Ed25519 public key.
    #[must_use]
    pub fn ed25519_public_key(&self) -> [u8; KEY_LEN] {
        self.identity.public_key()
    }

    /// The hub's Noise static X25519 public key.
    #[must_use]
    pub fn x25519_public_key(&self) -> [u8; KEY_LEN] {
        self.noise.public_key()
    }

    /// This keypair's generation.
    #[must_use]
    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Signs `message` with the Ed25519 identity key.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.identity.sign(message)
    }

    /// A zeroising copy of the Ed25519 secret, **for persistence only**.
    #[must_use]
    pub fn export_identity_key_material(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.identity.export_key_material()
    }

    /// A zeroising copy of the Noise static secret, **for persistence only**.
    #[must_use]
    pub fn export_noise_key_material(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.noise.export_key_material()
    }

    /// Returns a copy with a fresh Noise static key and the next epoch.
    ///
    /// The Ed25519 identity is unchanged, so the hub id — and therefore every invite already
    /// in circulation — stays valid. This is the rotation a hub should do routinely.
    pub fn with_rotated_noise_key(&self) -> Result<Self, RelayError> {
        Ok(Self {
            identity: HubIdentityKeypair::from_key_material(&self.identity.export_key_material()),
            noise: NoiseStaticKeypair::generate()?,
            key_epoch: self.key_epoch.saturating_add(1),
        })
    }

    /// Returns a copy with a fresh Ed25519 identity **and** a fresh Noise static key.
    ///
    /// The hub id is derived from the Ed25519 identity, so this changes the hub id: every
    /// invite and every enrolled device has to be re-issued. Use it only when the identity key
    /// itself is believed compromised, and expect to re-enrol the household.
    pub fn with_fresh_identity(&self) -> Result<Self, RelayError> {
        Ok(Self {
            identity: HubIdentityKeypair::generate()?,
            noise: NoiseStaticKeypair::generate()?,
            key_epoch: self.key_epoch.saturating_add(1),
        })
    }
}

impl fmt::Debug for HubKeypair {
    /// Prints the public keys, the hub id and the epoch. No secret is ever formatted.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubKeypair")
            .field("hub_id", &self.hub_id())
            .field("ed25519_public_key", &wire::encode_b64(&self.ed25519_public_key()))
            .field("x25519_public_key", &wire::encode_b64(&self.x25519_public_key()))
            .field("key_epoch", &self.key_epoch)
            .finish()
    }
}

/// A hub's active keypair plus, during a grace window, the one it just replaced.
///
/// Rotation is only safe if both generations are accepted for a while: a phone that
/// downloaded an invite yesterday must still be able to connect today. [`HubKeyring::rotate`]
/// therefore keeps the previous keypair until [`HubKeyring::retire_previous`] is called, and
/// every lookup on this type searches both.
pub struct HubKeyring {
    active: HubKeypair,
    previous: Option<HubKeypair>,
}

impl HubKeyring {
    /// Wraps a keypair as the only generation in the ring.
    #[must_use]
    pub fn new(active: HubKeypair) -> Self {
        Self {
            active,
            previous: None,
        }
    }

    /// Generates a ring with a fresh keypair at epoch 1.
    pub fn generate() -> Result<Self, RelayError> {
        Ok(Self::new(HubKeypair::generate()?))
    }

    /// The keypair new signatures and new handshakes should use.
    #[must_use]
    pub fn active(&self) -> &HubKeypair {
        &self.active
    }

    /// The keypair that was replaced, while the grace window is open.
    #[must_use]
    pub fn previous(&self) -> Option<&HubKeypair> {
        self.previous.as_ref()
    }

    /// Replaces the active keypair, keeping the old one for the grace window.
    ///
    /// # Errors
    ///
    /// [`RelayError::InvalidConfig`] when `next`'s epoch is not strictly greater than the
    /// active one. An epoch that goes backwards would let an attacker replay an old
    /// registration or an old ticket and have it accepted as current.
    pub fn rotate(&mut self, next: HubKeypair) -> Result<(), RelayError> {
        if next.key_epoch() <= self.active.key_epoch() {
            return Err(RelayError::InvalidConfig(format!(
                "a rotated keypair must have a greater key epoch than {} , got {}",
                self.active.key_epoch(),
                next.key_epoch()
            )));
        }
        let replaced = std::mem::replace(&mut self.active, next);
        self.previous = Some(replaced);
        Ok(())
    }

    /// Rotates the Noise static key, keeping the hub id and the previous generation.
    pub fn rotate_noise_key(&mut self) -> Result<(), RelayError> {
        let next = self.active.with_rotated_noise_key()?;
        self.rotate(next)
    }

    /// Rotates the Ed25519 identity and the Noise static key. This changes the hub id.
    pub fn rotate_identity(&mut self) -> Result<(), RelayError> {
        let next = self.active.with_fresh_identity()?;
        self.rotate(next)
    }

    /// Drops the previous generation, closing the grace window.
    ///
    /// Call this once every invite and ticket that referenced the old keys has expired.
    pub fn retire_previous(&mut self) {
        self.previous = None;
    }

    /// Returns the keypair for `epoch`, if this ring still accepts it.
    #[must_use]
    pub fn keypair_for_epoch(&self, epoch: u64) -> Option<&HubKeypair> {
        if self.active.key_epoch() == epoch {
            return Some(&self.active);
        }
        self.previous.as_ref().filter(|key| key.key_epoch() == epoch)
    }

    /// Returns the keypair whose Noise static public key is `public_key`, if any.
    #[must_use]
    pub fn keypair_for_noise_public_key(&self, public_key: &[u8; KEY_LEN]) -> Option<&HubKeypair> {
        [&self.active]
            .into_iter()
            .chain(self.previous.as_ref())
            .find(|key| constant_time_eq(&key.x25519_public_key(), public_key))
    }

    /// Returns the keypair whose Ed25519 public key is `public_key`, if any.
    #[must_use]
    pub fn keypair_for_ed25519_public_key(
        &self,
        public_key: &[u8; KEY_LEN],
    ) -> Option<&HubKeypair> {
        [&self.active]
            .into_iter()
            .chain(self.previous.as_ref())
            .find(|key| constant_time_eq(&key.ed25519_public_key(), public_key))
    }

    /// Returns `true` when this ring still accepts signatures from `epoch`.
    #[must_use]
    pub fn accepts_key_epoch(&self, epoch: u64) -> bool {
        self.keypair_for_epoch(epoch).is_some()
    }
}

impl fmt::Debug for HubKeyring {
    /// Prints the epochs and public keys of both generations.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubKeyring")
            .field("active", &self.active)
            .field("previous", &self.previous)
            .finish()
    }
}

// ---------------------------------------------------------------------------------------
// Noise XK handshake
// ---------------------------------------------------------------------------------------

/// Which end of a Noise session this build is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportRole {
    /// The client device: the Noise initiator, which sends `DIR_CLIENT_TO_HUB` frames.
    Client,
    /// The home hub: the Noise responder, which sends `DIR_HUB_TO_CLIENT` frames.
    Hub,
}

impl TransportRole {
    /// The direction byte this role seals with.
    #[must_use]
    pub const fn send_direction(self) -> u8 {
        match self {
            Self::Client => DIR_CLIENT_TO_HUB,
            Self::Hub => DIR_HUB_TO_CLIENT,
        }
    }

    /// The direction byte this role opens.
    #[must_use]
    pub const fn recv_direction(self) -> u8 {
        match self {
            Self::Client => DIR_HUB_TO_CLIENT,
            Self::Hub => DIR_CLIENT_TO_HUB,
        }
    }

    /// Whether this role is the Noise initiator.
    #[must_use]
    pub const fn is_initiator(self) -> bool {
        matches!(self, Self::Client)
    }
}

/// The client half of a Noise XK handshake.
///
/// The three steps are, in order:
///
/// 1. [`NoiseInitiator::write_message_1`] — `-> e, es`. The relay can read this one.
/// 2. [`NoiseInitiator::read_message_2`] — `<- e, ee`. Authenticates the hub: only the holder
///    of the pinned static key could have produced a message 2 that decrypts.
/// 3. [`NoiseInitiator::write_message_3`] — `-> s, se`. Sends the device's static key
///    **encrypted**, which is what hides the device's identity from the relay.
///
/// Every method refuses to run out of order, so a hostile relay cannot make an endpoint skip
/// a step or repeat one.
pub struct NoiseInitiator {
    state: HandshakeState,
    step: u8,
}

impl NoiseInitiator {
    /// Starts a handshake against the hub whose Noise static public key is
    /// `hub_noise_public_key`.
    ///
    /// # Errors
    ///
    /// [`RelayError::Noise`] when `snow` refuses the pattern or the key material, and
    /// [`RelayError::InvalidConfig`] when the pattern constant does not parse.
    pub fn new(
        hub_noise_public_key: &[u8; KEY_LEN],
        device: &DeviceKeypair,
    ) -> Result<Self, RelayError> {
        // A low-order pinned key would make every DH against it all-zero, so the handshake could
        // not authenticate the hub at all. Refuse before a single Noise message exists.
        if is_low_order_x25519(hub_noise_public_key) {
            return Err(RelayError::InvalidConfig(
                "the pinned hub noise key is an all-zero or low-order curve point".to_string(),
            ));
        }
        let state = Builder::new(noise_params()?)
            .prologue(NOISE_PROLOGUE)
            .map_err(RelayError::noise)?
            .local_private_key(device.static_keypair().secret())
            .map_err(RelayError::noise)?
            .remote_public_key(hub_noise_public_key)
            .map_err(RelayError::noise)?
            .build_initiator()
            .map_err(RelayError::noise)?;
        Ok(Self { state, step: 0 })
    }

    /// Produces Noise message 1 (`-> e, es`).
    pub fn write_message_1(&mut self) -> Result<NoiseHandshakeFrame, RelayError> {
        self.expect_step(0, "write_message_1")?;
        let mut out = vec![0u8; NOISE_MSG1_LEN];
        let written = self
            .state
            .write_message(&[], &mut out)
            .map_err(RelayError::noise)?;
        out.truncate(written);
        self.step = NOISE_STEP_1;
        NoiseHandshakeFrame::message_1(&out)
    }

    /// Consumes Noise message 2 (`<- e, ee`).
    pub fn read_message_2(&mut self, frame: &NoiseHandshakeFrame) -> Result<(), RelayError> {
        self.expect_step(NOISE_STEP_1, "read_message_2")?;
        expect_step(frame, NOISE_STEP_2)?;
        let mut payload = vec![0u8; NOISE_MSG2_LEN];
        let read = self
            .state
            .read_message(frame.message(), &mut payload)
            .map_err(RelayError::noise)?;
        expect_empty_payload(read, NOISE_STEP_2)?;
        self.step = NOISE_STEP_2;
        Ok(())
    }

    /// Produces Noise message 3 (`-> s, se`), which carries this device's static key
    /// encrypted.
    pub fn write_message_3(&mut self) -> Result<NoiseHandshakeFrame, RelayError> {
        self.expect_step(NOISE_STEP_2, "write_message_3")?;
        let mut out = vec![0u8; NOISE_MSG3_LEN];
        let written = self
            .state
            .write_message(&[], &mut out)
            .map_err(RelayError::noise)?;
        out.truncate(written);
        self.step = NOISE_STEP_3;
        NoiseHandshakeFrame::message_3(&out)
    }

    /// The 32-byte Noise handshake hash, for channel binding and SAS verification codes.
    pub fn handshake_hash(&self) -> Result<[u8; KEY_LEN], RelayError> {
        handshake_hash_of(&self.state)
    }

    /// Finishes the handshake and returns the sealed channel.
    ///
    /// # Errors
    ///
    /// [`RelayError::Handshake`] when message 3 has not been written yet, or when `snow` does
    /// not consider the handshake complete.
    pub fn finish(self) -> Result<NoiseTransport, RelayError> {
        finish_handshake(self.state, self.step, NOISE_STEP_3, TransportRole::Client)
    }
}

impl fmt::Debug for NoiseInitiator {
    /// Prints the step reached. Nothing about the key material or the handshake state.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseInitiator")
            .field("step", &self.step)
            .finish()
    }
}

/// The hub half of a Noise XK handshake.
///
/// The three steps mirror [`NoiseInitiator`]. [`NoiseResponder::read_message_3`] returns the
/// device public key it authenticated, which is what the hub then looks up in its enrolment
/// table: a static key that is not enrolled gets no session.
pub struct NoiseResponder {
    state: HandshakeState,
    step: u8,
}

impl NoiseResponder {
    /// Starts a handshake using the hub's Noise static keypair.
    pub fn new(hub_noise: &NoiseStaticKeypair) -> Result<Self, RelayError> {
        let state = Builder::new(noise_params()?)
            .prologue(NOISE_PROLOGUE)
            .map_err(RelayError::noise)?
            .local_private_key(hub_noise.secret())
            .map_err(RelayError::noise)?
            .build_responder()
            .map_err(RelayError::noise)?;
        Ok(Self { state, step: 0 })
    }

    /// Consumes Noise message 1 (`-> e, es`).
    pub fn read_message_1(&mut self, frame: &NoiseHandshakeFrame) -> Result<(), RelayError> {
        self.expect_step(0, "read_message_1")?;
        expect_step(frame, NOISE_STEP_1)?;
        let mut payload = vec![0u8; NOISE_MSG1_LEN];
        let read = self
            .state
            .read_message(frame.message(), &mut payload)
            .map_err(RelayError::noise)?;
        expect_empty_payload(read, NOISE_STEP_1)?;
        self.step = NOISE_STEP_1;
        Ok(())
    }

    /// Produces Noise message 2 (`<- e, ee`).
    pub fn write_message_2(&mut self) -> Result<NoiseHandshakeFrame, RelayError> {
        self.expect_step(NOISE_STEP_1, "write_message_2")?;
        let mut out = vec![0u8; NOISE_MSG2_LEN];
        let written = self
            .state
            .write_message(&[], &mut out)
            .map_err(RelayError::noise)?;
        out.truncate(written);
        self.step = NOISE_STEP_2;
        NoiseHandshakeFrame::message_2(&out)
    }

    /// Consumes Noise message 3 (`-> s, se`) and returns the authenticated device key.
    ///
    /// The returned key has been proven, not merely claimed: only the holder of the matching
    /// secret could have produced a message 3 that decrypts under the forward-secret key.
    pub fn read_message_3(
        &mut self,
        frame: &NoiseHandshakeFrame,
    ) -> Result<DevicePublicKey, RelayError> {
        self.expect_step(NOISE_STEP_2, "read_message_3")?;
        expect_step(frame, NOISE_STEP_3)?;
        let mut payload = vec![0u8; NOISE_MSG3_LEN];
        let read = self
            .state
            .read_message(frame.message(), &mut payload)
            .map_err(RelayError::noise)?;
        expect_empty_payload(read, NOISE_STEP_3)?;
        let remote = self.state.get_remote_static().ok_or_else(|| {
            RelayError::Handshake(
                "noise message 3 did not carry a remote static key".to_string(),
            )
        })?;
        let bytes: [u8; KEY_LEN] = remote.try_into().map_err(|_| {
            RelayError::Handshake(format!(
                "a noise static key must be {KEY_LEN} bytes, got {}",
                remote.len()
            ))
        })?;
        // A low-order static would make the `se` DH output all-zero and the handshake
        // unauthenticated, so it is refused here rather than trusted.
        let device = DevicePublicKey::from_bytes(bytes).map_err(|_| {
            RelayError::Handshake(
                "the remote static key is an all-zero or low-order curve point".to_string(),
            )
        })?;
        self.step = NOISE_STEP_3;
        Ok(device)
    }

    /// The 32-byte Noise handshake hash, for channel binding and SAS verification codes.
    pub fn handshake_hash(&self) -> Result<[u8; KEY_LEN], RelayError> {
        handshake_hash_of(&self.state)
    }

    /// Finishes the handshake and returns the sealed channel.
    pub fn finish(self) -> Result<NoiseTransport, RelayError> {
        finish_handshake(self.state, self.step, NOISE_STEP_3, TransportRole::Hub)
    }
}

impl fmt::Debug for NoiseResponder {
    /// Prints the step reached. Nothing about the key material or the handshake state.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseResponder")
            .field("step", &self.step)
            .finish()
    }
}

/// Refuses a handshake method that is not the next one in sequence.
fn expect_step_impl(step: u8, expected: u8, method: &str) -> Result<(), RelayError> {
    if step != expected {
        return Err(RelayError::Handshake(format!(
            "{method} is not valid at handshake step {step}"
        )));
    }
    Ok(())
}

impl NoiseInitiator {
    fn expect_step(&self, expected: u8, method: &str) -> Result<(), RelayError> {
        expect_step_impl(self.step, expected, method)
    }
}

impl NoiseResponder {
    fn expect_step(&self, expected: u8, method: &str) -> Result<(), RelayError> {
        expect_step_impl(self.step, expected, method)
    }
}

/// Refuses a frame that carries the wrong Noise step.
fn expect_step(frame: &NoiseHandshakeFrame, expected: u8) -> Result<(), RelayError> {
    if frame.step() != expected {
        return Err(RelayError::Handshake(format!(
            "expected noise step {expected}, got {}",
            frame.step()
        )));
    }
    Ok(())
}

/// Refuses a handshake message that carries a payload.
///
/// Every step of this handshake has an empty payload by design: the only thing that needs to
/// travel is key material, and everything else (hub id, ticket, session id) travels in the
/// relay's control plane, where the relay can act on it. Accepting a payload here would create
/// a second, unauthenticated channel that a relay could stuff.
fn expect_empty_payload(read: usize, step: u8) -> Result<(), RelayError> {
    if read != 0 {
        return Err(RelayError::Handshake(format!(
            "noise step {step} must not carry a payload, got {read} bytes"
        )));
    }
    Ok(())
}

/// Shared tail of both `finish` methods: capture the handshake hash and the remote static key
/// before `snow` drops them, then move into transport mode.
fn finish_handshake(
    state: HandshakeState,
    step: u8,
    expected: u8,
    role: TransportRole,
) -> Result<NoiseTransport, RelayError> {
    if step != expected {
        return Err(RelayError::Handshake(format!(
            "the noise handshake is at step {step}, not {expected}"
        )));
    }
    if !state.is_handshake_finished() {
        return Err(RelayError::Handshake(
            "the noise handshake is not complete".to_string(),
        ));
    }
    let handshake_hash = handshake_hash_of(&state)?;
    let remote_static = match state.get_remote_static() {
        Some(bytes) => {
            let bytes: [u8; KEY_LEN] = bytes.try_into().map_err(|_| {
                RelayError::Handshake(format!("a noise static key must be {KEY_LEN} bytes"))
            })?;
            // Fail closed: a low-order remote static would mean an unauthenticated handshake.
            Some(DevicePublicKey::from_bytes(bytes).map_err(|_| {
                RelayError::Handshake(
                    "the remote static key is an all-zero or low-order curve point".to_string(),
                )
            })?)
        }
        None => None,
    };
    let state = state.into_transport_mode().map_err(RelayError::noise)?;
    Ok(NoiseTransport::new(state, role, handshake_hash, remote_static))
}

// ---------------------------------------------------------------------------------------
// Sealed channel
// ---------------------------------------------------------------------------------------

/// A sealed, replay-protected, direction-bound bidirectional channel.
///
/// One instance is one end of a Noise session: it seals with the transport's outgoing key and
/// opens only frames carrying the opposite direction. The two ends therefore hold mirrored
/// instances derived from the same handshake.
///
/// Every application payload is padded to a fixed bucket ([`pad_payload`]) before it is
/// sealed, and every opened frame is unpadded with a constant-format check
/// ([`unpad_payload`]). The relay therefore sees a power-of-two frame size and nothing more.
///
/// Received counters are strictly contiguous (`1, 2, 3, …` with no gaps): a missing frame is
/// refused and, by design, ends the session. See [`NoiseTransport::open`].
pub struct NoiseTransport {
    state: TransportState,
    role: TransportRole,
    send_direction: u8,
    recv_direction: u8,
    send_counter: u64,
    last_recv_counter: u64,
    frames_sent: u64,
    frames_received: u64,
    handshake_hash: [u8; KEY_LEN],
    remote_static: Option<DevicePublicKey>,
}

impl NoiseTransport {
    /// Builds a transport. Only [`NoiseInitiator::finish`] and [`NoiseResponder::finish`] can
    /// call this: a transport that did not come out of a completed handshake would be a
    /// session with no authentication at all.
    fn new(
        state: TransportState,
        role: TransportRole,
        handshake_hash: [u8; KEY_LEN],
        remote_static: Option<DevicePublicKey>,
    ) -> Self {
        Self {
            state,
            role,
            send_direction: role.send_direction(),
            recv_direction: role.recv_direction(),
            // Counter 0 is reserved for handshake frames, so the first sealed frame is 1.
            send_counter: 1,
            // Nothing has been accepted yet. Because opening requires strict contiguity, the
            // first frame accepted on this direction must be counter 1.
            last_recv_counter: 0,
            frames_sent: 0,
            frames_received: 0,
            handshake_hash,
            remote_static,
        }
    }

    /// Which end of the session this is.
    #[must_use]
    pub fn role(&self) -> TransportRole {
        self.role
    }

    /// Whether this end is the Noise initiator.
    #[must_use]
    pub fn is_initiator(&self) -> bool {
        self.role.is_initiator()
    }

    /// The 32-byte Noise handshake hash both ends computed.
    ///
    /// Both ends of a session derive the same value, and no two sessions share one, so it is a
    /// sound basis for a short authentication string: two people comparing a code derived from
    /// it have verified that their devices are talking to each other and not to a relay.
    #[must_use]
    pub fn handshake_hash(&self) -> [u8; KEY_LEN] {
        self.handshake_hash
    }

    /// The peer's Noise static key, if the handshake authenticated one.
    ///
    /// On the hub side this is the enrolled device key the session belongs to — the value a
    /// hub looks up in its enrolment table before it lets the session carry any traffic. On
    /// the client side it is the hub's static key, which the client already pinned.
    ///
    /// It is `None` only if `snow` reported no remote static key, which cannot happen for a
    /// completed XK handshake; the `Option` is kept so a caller cannot be given a key that was
    /// never authenticated.
    #[must_use]
    pub fn remote_device_key(&self) -> Option<DevicePublicKey> {
        self.remote_static
    }

    /// Alias for [`NoiseTransport::remote_device_key`], named after the Noise term.
    #[must_use]
    pub fn remote_static_pubkey(&self) -> Option<DevicePublicKey> {
        self.remote_static
    }

    /// Seals one application payload into a complete wire frame (header + ciphertext).
    ///
    /// The payload is padded to a fixed bucket first, so the frame length reveals nothing
    /// beyond the bucket. The send counter is strictly monotonic and is never allowed past
    /// [`wire::MAX_FRAME_COUNTER`]: when the next counter would exceed that bound this returns
    /// [`RelayError::CounterExhausted`] and emits nothing at all. Refusing to seal is what
    /// makes `(key, nonce)` reuse impossible rather than merely improbable, so a session that
    /// reaches the bound must be torn down and re-handshaked.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, RelayError> {
        let counter = self.send_counter;
        if counter == 0 || counter > MAX_FRAME_COUNTER {
            return Err(RelayError::CounterExhausted);
        }

        // The padded buffer holds plaintext, so it is wiped when it goes out of scope.
        let padded = Zeroizing::new(pad_payload(plaintext)?);
        let mut ciphertext = vec![0u8; padded.len().saturating_add(AEAD_TAG_LEN)];
        let written = self
            .state
            .write_message(&padded, &mut ciphertext)
            .map_err(RelayError::noise)?;
        ciphertext.truncate(written);

        let total = FRAME_HEADER_LEN.saturating_add(ciphertext.len());
        if total > MAX_SEALED_FRAME_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: total,
                limit: MAX_SEALED_FRAME_BYTES,
            });
        }

        let mut frame = Vec::with_capacity(total);
        frame.extend_from_slice(&FrameHeader::sealed(self.send_direction, counter).encode());
        frame.extend_from_slice(&ciphertext);

        // Only a frame that was actually produced consumes the counter.
        self.send_counter = counter.saturating_add(1);
        self.frames_sent = self.frames_sent.saturating_add(1);
        Ok(frame)
    }

    /// Opens one complete wire frame and returns the unpadded application payload.
    ///
    /// Rejects a truncated or oversized frame, a non-sealed or wrong-direction header, a
    /// counter outside `1..=MAX_FRAME_COUNTER`, a counter that does not continue this
    /// direction's sequence, any frame whose Poly1305 tag does not verify, and any plaintext
    /// that is not exactly one padding bucket with zero padding.
    ///
    /// # Strict contiguity
    ///
    /// Counters on one direction must form the unbroken sequence `1, 2, 3, …`: the first
    /// frame must be counter 1 and every later frame must be exactly `last_recv_counter + 1`.
    /// Two different errors are reported, because they mean different things:
    ///
    /// * [`RelayError::Replay`] — the counter is a duplicate of, or lower than, one already
    ///   accepted on this direction. Somebody is re-sending a frame.
    /// * [`RelayError::InvalidFrame`] — the counter is *ahead* of the next expected one, so at
    ///   least one frame is missing. Because a tunnel runs over an ordered, reliable
    ///   WebSocket/TCP transport this can only be an attack or a bug, never legitimate
    ///   reordering, so it is fatal: a caller must tear the session down rather than skip the
    ///   gap. Accepting gaps would let a hostile relay delete an interior frame — one SSE
    ///   event, one response body chunk — and have the session carry on as if nothing had
    ///   happened.
    ///
    /// # Ordering matters
    ///
    /// The AEAD tag is checked **before** the replay window is advanced, and `snow` only
    /// consumes a nonce on a successful decrypt. If the window were advanced first, a single
    /// forged frame carrying a large counter would move the window past every legitimate frame
    /// still in flight and permanently break the session — a cheap, unauthenticated denial of
    /// service. Advancing only after the tag verifies means only the authenticated peer can
    /// move the window.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, RelayError> {
        if frame.len() < FRAME_HEADER_LEN + AEAD_TAG_LEN {
            return Err(RelayError::InvalidFrame(format!(
                "sealed frame needs at least {} bytes, got {}",
                FRAME_HEADER_LEN + AEAD_TAG_LEN,
                frame.len()
            )));
        }
        if frame.len() > MAX_SEALED_FRAME_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: frame.len(),
                limit: MAX_SEALED_FRAME_BYTES,
            });
        }

        let header = FrameHeader::decode(frame)?;
        if header.kind != KIND_SEALED {
            return Err(RelayError::InvalidFrame(format!(
                "expected a sealed frame kind {KIND_SEALED}, got {}",
                header.kind
            )));
        }
        // A frame sealed for the other direction is never opened here, even with the right
        // key: this is the direction binding that stops reflection attacks.
        if header.direction != self.recv_direction {
            return Err(RelayError::InvalidFrame(format!(
                "expected direction {}, got {}",
                self.recv_direction, header.direction
            )));
        }

        let counter = header.counter;
        if counter == 0 {
            // Counter 0 belongs to handshake frames; a sealed frame may never use it.
            return Err(RelayError::Replay {
                counter,
                last: self.last_recv_counter,
            });
        }
        if counter > MAX_FRAME_COUNTER {
            return Err(RelayError::InvalidFrame(format!(
                "frame counter {counter} exceeds the maximum {MAX_FRAME_COUNTER}"
            )));
        }
        // A duplicate or backwards counter is a replay: somebody re-sent a frame we already
        // accepted. The window is never rewound, so this can only be an error.
        if counter <= self.last_recv_counter {
            return Err(RelayError::Replay {
                counter,
                last: self.last_recv_counter,
            });
        }
        // Strict contiguity: the frame must be exactly the next one in this direction's
        // sequence. `last_recv_counter` starts at 0, so the first frame must be counter 1.
        let expected = self.last_recv_counter.saturating_add(1);
        if counter != expected {
            return Err(RelayError::InvalidFrame(format!(
                "frame counter gap: expected {expected}, got {counter}"
            )));
        }

        let ciphertext = frame.get(FRAME_HEADER_LEN..).ok_or_else(|| {
            RelayError::InvalidFrame("truncated frame body".to_string())
        })?;
        // The decrypted buffer holds plaintext, so it is wiped when it goes out of scope.
        let mut plaintext = Zeroizing::new(vec![0u8; ciphertext.len()]);
        let read = self
            .state
            .read_message(ciphertext, &mut plaintext)
            .map_err(|err| match err {
                snow::Error::Decrypt => {
                    RelayError::Aead("sealed frame failed authentication".to_string())
                }
                other => RelayError::noise(other),
            })?;

        // The tag verified, so this frame really came from the authenticated peer: only now
        // may the replay window move. See the note on ordering above.
        self.last_recv_counter = counter;
        self.frames_received = self.frames_received.saturating_add(1);

        let padded = plaintext.get(..read).ok_or_else(|| {
            RelayError::InvalidFrame("noise returned more plaintext than it wrote".to_string())
        })?;
        unpad_payload(padded)
    }

    /// Encodes `message` and seals it. A convenience over [`NoiseTransport::seal`].
    pub fn seal_message(&mut self, message: &TunnelMessage) -> Result<Vec<u8>, RelayError> {
        let plaintext = Zeroizing::new(message.encode()?);
        self.seal(&plaintext)
    }

    /// Opens a frame and decodes the tunnel message inside it.
    pub fn open_message(&mut self, frame: &[u8]) -> Result<TunnelMessage, RelayError> {
        let plaintext = Zeroizing::new(self.open(frame)?);
        TunnelMessage::decode(&plaintext)
    }

    /// Returns how many frames this channel has sealed.
    #[must_use]
    pub fn frames_sent(&self) -> u64 {
        self.frames_sent
    }

    /// Returns how many frames this channel has successfully opened.
    #[must_use]
    pub fn frames_received(&self) -> u64 {
        self.frames_received
    }

    /// Test-only: seeds the monotonic send counter.
    ///
    /// Sealing `2^48` frames to reach the ceiling is not something a test can do, so the
    /// counter is seeded directly. This exists only to prove the exhaustion behaviour; it is
    /// not compiled into a release build.
    #[cfg(test)]
    fn set_send_counter(&mut self, counter: u64) {
        self.send_counter = counter;
    }
}

impl fmt::Debug for NoiseTransport {
    /// Prints the role, the counters and the handshake hash prefix — never a key, never a
    /// plaintext.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseTransport")
            .field("role", &self.role)
            .field("send_counter", &self.send_counter)
            .field("last_recv_counter", &self.last_recv_counter)
            .field("frames_sent", &self.frames_sent)
            .field("frames_received", &self.frames_received)
            .finish()
    }
}

// ---------------------------------------------------------------------------------------
// Hub proof of possession
// ---------------------------------------------------------------------------------------

/// The exact bytes a hub signs to prove it owns a routing slot.
///
/// `HUB_CHALLENGE_DOMAIN || nonce || hub_id || hub_x25519_pubkey || key_epoch (u64 BE) ||
/// previous_present (u8) || [previous_x25519_pubkey]`.
///
/// The nonce is 32 bytes from the relay's CSPRNG and the hub id is fixed-length
/// ([`wire::HUB_ID_LEN`]) and validated before it is used, so the concatenation is unambiguous
/// and no field can be shifted into another.
///
/// The Noise static key, the epoch and the optional previous generation are **inside** the
/// signed payload, so the values the relay records — and therefore the key it tells a client
/// to expect — are the hub's own and cannot be swapped by anything on the path. That is what
/// lets a client accept the relay's `previous_x25519_pubkey` during a rotation grace window
/// (M5) and what makes a stale `key_epoch` unforgeable (L8).
#[must_use]
pub fn hub_challenge_payload(
    nonce: &[u8; KEY_LEN],
    hub_id: &str,
    hub_x25519_pubkey: &[u8; KEY_LEN],
    key_epoch: u64,
    previous_x25519_pubkey: Option<&[u8; KEY_LEN]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        HUB_CHALLENGE_DOMAIN.len() + KEY_LEN + hub_id.len() + KEY_LEN + 8 + 1 + KEY_LEN,
    );
    out.extend_from_slice(HUB_CHALLENGE_DOMAIN);
    out.extend_from_slice(nonce);
    out.extend_from_slice(hub_id.as_bytes());
    out.extend_from_slice(hub_x25519_pubkey);
    out.extend_from_slice(&key_epoch.to_be_bytes());
    match previous_x25519_pubkey {
        Some(previous) => {
            out.push(1);
            out.extend_from_slice(previous);
        }
        None => out.push(0),
    }
    out
}

/// A hub's signed answer to a relay proof-of-possession challenge.
///
/// This is what stops anyone who merely *knows* a hub id — a past guest, someone who
/// photographed an invite QR code, a scanner of a proxy log — from claiming that household's
/// routing slot and filling its client table. The relay issues a fresh nonce; only the holder
/// of the Ed25519 identity key the hub id is derived from can answer it.
#[derive(Clone, PartialEq, Eq)]
pub struct HubRegistrationProof {
    /// The hub id being claimed. Must equal `base64url(SHA-256(hub_ed25519_pubkey))`.
    pub hub_id: String,
    /// The hub's Ed25519 identity public key.
    pub hub_ed25519_pubkey: [u8; KEY_LEN],
    /// The hub's Noise static X25519 public key, so the relay can record which key clients
    /// should be told to expect.
    pub hub_x25519_pubkey: [u8; KEY_LEN],
    /// The generation of the hub's keys.
    pub key_epoch: u64,
    /// The Noise static X25519 public key this hub still accepts during a rotation grace
    /// window, if any. Signed, so a client can trust that the previous generation really is
    /// the hub's and pin-check against it while its invite still names the old key.
    pub previous_x25519_pubkey: Option<[u8; KEY_LEN]>,
    /// Ed25519 signature over [`hub_challenge_payload`].
    pub signature: [u8; SIGNATURE_LEN],
}

impl fmt::Debug for HubRegistrationProof {
    /// Prints the public fields and elides the signature. A signature is public, but it is
    /// also long and useless in a log line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubRegistrationProof")
            .field("hub_id", &self.hub_id)
            .field("hub_ed25519_pubkey", &wire::encode_b64(&self.hub_ed25519_pubkey))
            .field("hub_x25519_pubkey", &wire::encode_b64(&self.hub_x25519_pubkey))
            .field("key_epoch", &self.key_epoch)
            .field(
                "previous_x25519_pubkey",
                &self
                    .previous_x25519_pubkey
                    .map(|key| wire::encode_b64(&key)),
            )
            .field("signature", &"<elided>")
            .finish()
    }
}

impl HubRegistrationProof {
    /// Encodes the proof for the wire:
    /// `u16 hub_id_len || hub_id || ed25519 (32) || x25519 (32) || key_epoch (u64) ||
    /// previous_present (u8) || [previous (32)] || sig (64)`.
    ///
    /// # Errors
    ///
    /// [`RelayError::InvalidConfig`] when `hub_id` is not a well-formed routing identifier,
    /// [`RelayError::FrameTooLarge`] when it is too long to length-prefix.
    pub fn encode(&self) -> Result<Vec<u8>, RelayError> {
        wire::validate_hub_id(&self.hub_id)?;
        let len = u16::try_from(self.hub_id.len()).map_err(|_| RelayError::FrameTooLarge {
            actual: self.hub_id.len(),
            limit: usize::from(u16::MAX),
        })?;
        let mut out =
            Vec::with_capacity(2 + self.hub_id.len() + 3 * KEY_LEN + 8 + 1 + SIGNATURE_LEN);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(self.hub_id.as_bytes());
        out.extend_from_slice(&self.hub_ed25519_pubkey);
        out.extend_from_slice(&self.hub_x25519_pubkey);
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        match &self.previous_x25519_pubkey {
            Some(previous) => {
                out.push(1);
                out.extend_from_slice(previous);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decodes a proof, rejecting any other length or shape.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        let len = usize::from(u16::from_be_bytes(wire::read_array::<2>(bytes, 0)?));
        if len != wire::HUB_ID_LEN {
            return Err(RelayError::HubRegistration(format!(
                "a hub id is exactly {} characters, got {len}",
                wire::HUB_ID_LEN
            )));
        }
        let start = 2;
        let end = start + len;
        let hub_id = std::str::from_utf8(bytes.get(start..end).ok_or_else(|| {
            RelayError::HubRegistration("truncated hub registration proof".to_string())
        })?)
        .map_err(|_| RelayError::HubRegistration("hub id is not UTF-8".to_string()))?
        .to_string();
        wire::validate_hub_id(&hub_id)
            .map_err(|_| RelayError::HubRegistration("hub id is not a routing id".to_string()))?;

        let mut offset = end;
        let hub_ed25519_pubkey = wire::read_array::<KEY_LEN>(bytes, offset)?;
        offset += KEY_LEN;
        let hub_x25519_pubkey = wire::read_array::<KEY_LEN>(bytes, offset)?;
        offset += KEY_LEN;
        let key_epoch = wire::read_u64_be(bytes, offset)?;
        offset += 8;
        let previous_present = *bytes.get(offset).ok_or_else(|| {
            RelayError::HubRegistration("truncated hub registration proof".to_string())
        })?;
        offset += 1;
        let previous_x25519_pubkey = match previous_present {
            0 => None,
            1 => {
                let previous = wire::read_array::<KEY_LEN>(bytes, offset)?;
                offset += KEY_LEN;
                Some(previous)
            }
            other => {
                return Err(RelayError::HubRegistration(format!(
                    "a previous-key flag must be 0 or 1, got {other}"
                )))
            }
        };
        let signature = wire::read_array::<SIGNATURE_LEN>(bytes, offset)?;
        offset += SIGNATURE_LEN;
        if offset != bytes.len() {
            return Err(RelayError::HubRegistration(format!(
                "hub registration proof must be exactly {offset} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(Self {
            hub_id,
            hub_ed25519_pubkey,
            hub_x25519_pubkey,
            key_epoch,
            previous_x25519_pubkey,
            signature,
        })
    }
}

/// Signs a relay challenge with the hub's identity key, declaring no previous generation.
#[must_use]
pub fn sign_hub_challenge(keypair: &HubKeypair, nonce: &[u8; KEY_LEN]) -> HubRegistrationProof {
    sign_hub_challenge_with_previous(keypair, None, nonce)
}

/// Signs a relay challenge, additionally declaring the Noise static generation this hub still
/// accepts during a rotation grace window.
#[must_use]
pub fn sign_hub_challenge_with_previous(
    keypair: &HubKeypair,
    previous_x25519_pubkey: Option<&[u8; KEY_LEN]>,
    nonce: &[u8; KEY_LEN],
) -> HubRegistrationProof {
    let hub_id = keypair.hub_id().to_string();
    let payload = hub_challenge_payload(
        nonce,
        &hub_id,
        &keypair.x25519_public_key(),
        keypair.key_epoch(),
        previous_x25519_pubkey,
    );
    HubRegistrationProof {
        hub_id,
        hub_ed25519_pubkey: keypair.ed25519_public_key(),
        hub_x25519_pubkey: keypair.x25519_public_key(),
        key_epoch: keypair.key_epoch(),
        previous_x25519_pubkey: previous_x25519_pubkey.copied(),
        signature: keypair.sign(&payload),
    }
}

/// Signs a relay challenge for the **active** generation of `keyring`, declaring the previous
/// generation while the grace window is open.
///
/// This is what a hub tunnel should call: the relay then records both keys, so a client whose
/// invite still pins the previous generation can be told — under the hub's own signature — that
/// the key it pinned is still accepted.
#[must_use]
pub fn sign_hub_challenge_for_keyring(
    keyring: &HubKeyring,
    nonce: &[u8; KEY_LEN],
) -> HubRegistrationProof {
    let active = keyring.active();
    let previous = keyring.previous().map(|key| key.x25519_public_key());
    sign_hub_challenge_with_previous(active, previous.as_ref(), nonce)
}

/// A hub registration whose proof of possession has been verified.
///
/// The only way to obtain one is [`verify_hub_challenge`], so holding a
/// `VerifiedHubRegistration` is a proof that the named hub signed this exact nonce. It carries
/// no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHubRegistration {
    hub_id: String,
    hub_ed25519_pubkey: [u8; KEY_LEN],
    hub_x25519_pubkey: [u8; KEY_LEN],
    key_epoch: u64,
    previous_x25519_pubkey: Option<[u8; KEY_LEN]>,
}

impl VerifiedHubRegistration {
    /// The hub id that was proven.
    #[must_use]
    pub fn hub_id(&self) -> &str {
        &self.hub_id
    }

    /// The Ed25519 identity key that signed the challenge. Client admission tickets must
    /// verify under this key.
    #[must_use]
    pub fn ed25519_public_key(&self) -> [u8; KEY_LEN] {
        self.hub_ed25519_pubkey
    }

    /// The hub's Noise static X25519 public key.
    #[must_use]
    pub fn x25519_public_key(&self) -> [u8; KEY_LEN] {
        self.hub_x25519_pubkey
    }

    /// The key generation the hub registered with.
    #[must_use]
    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// The Noise static generation this hub still accepts during a rotation grace window.
    ///
    /// It is covered by the same signature as [`Self::x25519_public_key`], so a client may
    /// accept it as an alternative to its pinned key without trusting the relay.
    #[must_use]
    pub fn previous_x25519_pubkey(&self) -> Option<[u8; KEY_LEN]> {
        self.previous_x25519_pubkey
    }
}

/// Verifies a hub's answer to a proof-of-possession challenge, for the slot it claimed.
///
/// Six independent checks must all pass:
///
/// 1. `expected_hub_id` and `proof.hub_id` are syntactically hub ids, so neither can carry a
///    delimiter into a routing table.
/// 2. `proof.hub_id == expected_hub_id`. This is the check that stops a hub from proving
///    possession of *its own* key and being handed somebody else's slot: without it, any
///    household could claim any other household's routing id.
/// 3. `proof.hub_id == base64url(SHA-256(proof.hub_ed25519_pubkey))`. The claimed slot must
///    belong to the key that signed, so a relay can never be talked into routing a client to
///    a key that does not own the id.
/// 4. `key_epoch >= 1`, and neither the X25519 public key nor a declared previous generation is
///    an all-zero or low-order point, which would mean a broken CSPRNG — or a deliberately
///    unauthenticated handshake — rather than a real key.
/// 5. The signature verifies, strictly, over [`hub_challenge_payload`] with the nonce the
///    relay issued **and** the hub's own Noise key, epoch and previous generation. A stale
///    nonce, a nonce from another relay, a nonce from another session, or a key/epoch swapped
///    on the path all fail here.
/// 6. A declared previous generation is not the active one, so a hub cannot claim to be its own
///    predecessor.
///
/// # Errors
///
/// [`RelayError::HubRegistration`] for every failure. The messages name which check failed and
/// never contain key material or a signature.
pub fn verify_hub_challenge(
    nonce: &[u8; KEY_LEN],
    expected_hub_id: &str,
    proof: &HubRegistrationProof,
) -> Result<VerifiedHubRegistration, RelayError> {
    wire::validate_hub_id(expected_hub_id).map_err(|_| {
        RelayError::HubRegistration("the expected hub id is not a routing id".to_string())
    })?;
    wire::validate_hub_id(&proof.hub_id)
        .map_err(|_| RelayError::HubRegistration("hub id is not a routing id".to_string()))?;
    if proof.hub_id != expected_hub_id {
        return Err(RelayError::HubRegistration(
            "the proof answers for a different hub than the slot being claimed".to_string(),
        ));
    }
    if proof.hub_id != wire::hub_id_from_public_key(&proof.hub_ed25519_pubkey) {
        return Err(RelayError::HubRegistration(
            "the claimed hub id does not belong to the signing key".to_string(),
        ));
    }
    if proof.key_epoch == 0 {
        return Err(RelayError::HubRegistration(
            "a key epoch must be at least 1".to_string(),
        ));
    }
    if is_low_order_x25519(&proof.hub_x25519_pubkey) {
        return Err(RelayError::HubRegistration(
            "the hub noise public key is all zero or a low-order point".to_string(),
        ));
    }
    if let Some(previous) = proof.previous_x25519_pubkey.as_ref() {
        if is_low_order_x25519(previous) {
            return Err(RelayError::HubRegistration(
                "the previous hub noise public key is all zero or a low-order point".to_string(),
            ));
        }
        if *previous == proof.hub_x25519_pubkey {
            return Err(RelayError::HubRegistration(
                "the previous hub noise public key equals the active one".to_string(),
            ));
        }
    }
    let payload = hub_challenge_payload(
        nonce,
        &proof.hub_id,
        &proof.hub_x25519_pubkey,
        proof.key_epoch,
        proof.previous_x25519_pubkey.as_ref(),
    );
    verify_ed25519_signature(&proof.hub_ed25519_pubkey, &payload, &proof.signature).map_err(
        |_| {
            RelayError::HubRegistration(
                "the hub did not sign this challenge with the key its hub id derives from"
                    .to_string(),
            )
        },
    )?;
    Ok(VerifiedHubRegistration {
        hub_id: proof.hub_id.clone(),
        hub_ed25519_pubkey: proof.hub_ed25519_pubkey,
        hub_x25519_pubkey: proof.hub_x25519_pubkey,
        key_epoch: proof.key_epoch,
        previous_x25519_pubkey: proof.previous_x25519_pubkey,
    })
}

// ---------------------------------------------------------------------------------------
// Client admission tickets
// ---------------------------------------------------------------------------------------

/// The exact bytes a hub signs to issue a client admission ticket.
///
/// `CLIENT_TICKET_DOMAIN || hub_id || ticket_id || device_key_hash || expires_at_unix (i64 BE)`.
/// Every field is fixed-width except the hub id, which is validated to exactly
/// [`wire::HUB_ID_LEN`] characters, so no field can be shifted into another.
#[must_use]
pub fn client_ticket_payload(
    hub_id: &str,
    ticket_id: &[u8; TICKET_ID_LEN],
    device_key_hash: &[u8; KEY_LEN],
    expires_at_unix: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        CLIENT_TICKET_DOMAIN.len() + hub_id.len() + TICKET_ID_LEN + KEY_LEN + 8,
    );
    out.extend_from_slice(CLIENT_TICKET_DOMAIN);
    out.extend_from_slice(hub_id.as_bytes());
    out.extend_from_slice(ticket_id);
    out.extend_from_slice(device_key_hash);
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

/// A hub-issued credential that admits one device to one household's relay slot.
///
/// A ticket is what turns "anyone who can reach the relay" into "a device this hub enrolled".
/// The relay verifies it against the registered hub's Ed25519 key and its own clock **before**
/// it allocates the client a session, so an unauthenticated peer costs a signature check and
/// no slot — which is what stops one hostile client from filling every household's table.
///
/// A ticket is a bearer credential for one device and one hub, and it is deliberately
/// short-lived ([`MAX_TICKET_TTL`]) and single-use ([`TicketIdReplayCache`]).
#[derive(Clone, PartialEq, Eq)]
pub struct ClientAdmissionTicket {
    /// The hub that issued this ticket. A ticket is only ever valid for its own hub.
    pub hub_id: String,
    /// A random 128-bit identifier, so a relay can refuse a replayed ticket.
    pub ticket_id: [u8; TICKET_ID_LEN],
    /// `SHA-256` of the device public key this ticket admits.
    pub device_key_hash: [u8; KEY_LEN],
    /// Absolute expiry, in seconds since the Unix epoch.
    pub expires_at_unix: i64,
    /// Ed25519 signature over [`client_ticket_payload`].
    pub signature: [u8; SIGNATURE_LEN],
}

impl fmt::Debug for ClientAdmissionTicket {
    /// Prints the routing fields and the expiry, and elides the signature. A ticket is a
    /// bearer credential, so nothing that could be replayed is rendered in full.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientAdmissionTicket")
            .field("hub_id", &self.hub_id)
            .field("ticket_id", &wire::encode_b64(&self.ticket_id))
            .field("device_key_hash", &wire::encode_b64(&self.device_key_hash))
            .field("expires_at_unix", &self.expires_at_unix)
            .field("signature", &"<elided>")
            .finish()
    }
}

impl ClientAdmissionTicket {
    /// Issues and signs a ticket for `device`, valid for `ttl` from `now_unix`.
    ///
    /// # Errors
    ///
    /// [`RelayError::AdmissionTicket`] when `ttl` is not in `(0, MAX_TICKET_TTL]`, when the
    /// expiry would overflow, or when the OS CSPRNG is unavailable. A ticket is only returned
    /// after it has been verified against the issuing key, so `issue` can never hand back a
    /// ticket [`verify_client_ticket`] would reject.
    pub fn issue(
        keypair: &HubKeypair,
        device: &DevicePublicKey,
        now_unix: i64,
        ttl: Duration,
    ) -> Result<Self, RelayError> {
        if ttl <= Duration::zero() {
            return Err(RelayError::AdmissionTicket(
                "a ticket ttl must be greater than zero".to_string(),
            ));
        }
        if ttl > MAX_TICKET_TTL {
            return Err(RelayError::AdmissionTicket(format!(
                "a ticket ttl may be at most {} seconds",
                MAX_TICKET_TTL.num_seconds()
            )));
        }
        let expires_at_unix = now_unix
            .checked_add(ttl.num_seconds())
            .ok_or_else(|| {
                RelayError::AdmissionTicket("the ticket expiry overflows".to_string())
            })?;

        let mut ticket_id = Zeroizing::new([0u8; TICKET_ID_LEN]);
        fill_random(ticket_id.as_mut_slice()).map_err(|_| {
            RelayError::AdmissionTicket(
                "the OS random number generator is unavailable".to_string())
        })?;

        let hub_id = keypair.hub_id().to_string();
        let device_key_hash = device.key_hash();
        let payload = client_ticket_payload(&hub_id, &ticket_id, &device_key_hash, expires_at_unix);
        let ticket = Self {
            hub_id,
            ticket_id: *ticket_id,
            device_key_hash,
            expires_at_unix,
            signature: keypair.sign(&payload),
        };
        // Verify before returning: an issuer that cannot produce a verifiable ticket must find
        // out here, not on a phone.
        let registration = VerifiedHubRegistration {
            hub_id: keypair.hub_id().to_string(),
            hub_ed25519_pubkey: keypair.ed25519_public_key(),
            hub_x25519_pubkey: keypair.x25519_public_key(),
            key_epoch: keypair.key_epoch(),
            previous_x25519_pubkey: None,
        };
        verify_client_ticket(&ticket, &registration, now_unix)?;
        Ok(ticket)
    }

    /// The exact bytes this ticket's signature covers.
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        client_ticket_payload(
            &self.hub_id,
            &self.ticket_id,
            &self.device_key_hash,
            self.expires_at_unix,
        )
    }

    /// Returns `true` when `now_unix` is at or past this ticket's expiry.
    #[must_use]
    pub fn is_expired(&self, now_unix: i64) -> bool {
        now_unix >= self.expires_at_unix
    }

    /// Encodes the ticket for the wire:
    /// `u16 hub_id_len || hub_id || ticket_id (16) || device_key_hash (32) || expiry (i64)
    /// || signature (64)`.
    ///
    /// # Errors
    ///
    /// [`RelayError::InvalidConfig`] when `hub_id` is not a well-formed routing identifier.
    pub fn encode(&self) -> Result<Vec<u8>, RelayError> {
        wire::validate_hub_id(&self.hub_id)?;
        let len = u16::try_from(self.hub_id.len()).map_err(|_| RelayError::FrameTooLarge {
            actual: self.hub_id.len(),
            limit: usize::from(u16::MAX),
        })?;
        let mut out = Vec::with_capacity(
            2 + self.hub_id.len() + TICKET_ID_LEN + KEY_LEN + 8 + SIGNATURE_LEN,
        );
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(self.hub_id.as_bytes());
        out.extend_from_slice(&self.ticket_id);
        out.extend_from_slice(&self.device_key_hash);
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decodes a ticket, rejecting any other length or shape.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        let len = usize::from(u16::from_be_bytes(wire::read_array::<2>(bytes, 0)?));
        if len != wire::HUB_ID_LEN {
            return Err(RelayError::AdmissionTicket(format!(
                "a hub id is exactly {} characters, got {len}",
                wire::HUB_ID_LEN
            )));
        }
        let start = 2;
        let end = start + len;
        let hub_id = std::str::from_utf8(bytes.get(start..end).ok_or_else(|| {
            RelayError::AdmissionTicket("truncated client admission ticket".to_string())
        })?)
        .map_err(|_| RelayError::AdmissionTicket("hub id is not UTF-8".to_string()))?
        .to_string();
        wire::validate_hub_id(&hub_id).map_err(|_| {
            RelayError::AdmissionTicket("hub id is not a routing id".to_string())
        })?;

        let mut offset = end;
        let ticket_id = wire::read_array::<TICKET_ID_LEN>(bytes, offset)?;
        offset += TICKET_ID_LEN;
        let device_key_hash = wire::read_array::<KEY_LEN>(bytes, offset)?;
        offset += KEY_LEN;
        let expires_at_unix = i64::from_be_bytes(wire::read_array::<8>(bytes, offset)?);
        offset += 8;
        let signature = wire::read_array::<SIGNATURE_LEN>(bytes, offset)?;
        offset += SIGNATURE_LEN;
        if offset != bytes.len() {
            return Err(RelayError::AdmissionTicket(format!(
                "a client admission ticket must be exactly {offset} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(Self {
            hub_id,
            ticket_id,
            device_key_hash,
            expires_at_unix,
            signature,
        })
    }
}

/// A client admission ticket whose signature and expiry have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientTicket {
    hub_id: String,
    ticket_id: [u8; TICKET_ID_LEN],
    device_key_hash: [u8; KEY_LEN],
    expires_at_unix: i64,
}

impl VerifiedClientTicket {
    /// The hub that issued the ticket.
    #[must_use]
    pub fn hub_id(&self) -> &str {
        &self.hub_id
    }

    /// The ticket's identifier, for a replay cache.
    #[must_use]
    pub fn ticket_id(&self) -> [u8; TICKET_ID_LEN] {
        self.ticket_id
    }

    /// `SHA-256` of the device public key this ticket admits.
    #[must_use]
    pub fn device_key_hash(&self) -> [u8; KEY_LEN] {
        self.device_key_hash
    }

    /// The ticket's absolute expiry.
    #[must_use]
    pub fn expires_at_unix(&self) -> i64 {
        self.expires_at_unix
    }
}

/// Verifies a client admission ticket against a hub the relay has already authenticated.
///
/// Five checks must all pass before a [`VerifiedClientTicket`] exists, and the relay must run
/// them **before** it allocates a client slot:
///
/// 1. `ticket.hub_id` is syntactically a hub id.
/// 2. `ticket.hub_id == registration.hub_id()`. A ticket issued by one household is never
///    valid for another's slot, so a ticket cannot be used to attack a hub the attacker does
///    not belong to.
/// 3. The ticket has not expired, against the relay's own clock.
/// 4. `device_key_hash` is not all zero.
/// 5. The signature verifies, strictly, under the registered hub's Ed25519 key over
///    [`client_ticket_payload`].
///
/// # Errors
///
/// [`RelayError::AdmissionTicket`] for every failure.
pub fn verify_client_ticket(
    ticket: &ClientAdmissionTicket,
    registration: &VerifiedHubRegistration,
    now_unix: i64,
) -> Result<VerifiedClientTicket, RelayError> {
    wire::validate_hub_id(&ticket.hub_id).map_err(|_| {
        RelayError::AdmissionTicket("ticket hub id is not a routing id".to_string())
    })?;
    if ticket.hub_id != registration.hub_id() {
        return Err(RelayError::AdmissionTicket(
            "the ticket was issued by a different hub than the one requested".to_string(),
        ));
    }
    if ticket.is_expired(now_unix) {
        return Err(RelayError::AdmissionTicket("the ticket has expired".to_string()));
    }
    if ticket.device_key_hash.iter().all(|byte| *byte == 0) {
        return Err(RelayError::AdmissionTicket(
            "the ticket does not name a device".to_string(),
        ));
    }
    verify_ed25519_signature(
        &registration.ed25519_public_key(),
        &ticket.signing_payload(),
        &ticket.signature,
    )
    .map_err(|_| {
        RelayError::AdmissionTicket(
            "the ticket was not signed by the registered hub".to_string(),
        )
    })?;
    Ok(VerifiedClientTicket {
        hub_id: ticket.hub_id.clone(),
        ticket_id: ticket.ticket_id,
        device_key_hash: ticket.device_key_hash,
        expires_at_unix: ticket.expires_at_unix,
    })
}

/// A bounded set of ticket ids the relay has already accepted.
///
/// A ticket is short-lived, but within its lifetime it is a bearer credential, so a captured
/// ticket could otherwise be replayed to open session after session. This cache makes each
/// ticket single-use. It holds public identifiers only — no key material — and it fails
/// **closed** when full: forgetting an old id is exactly what would let a replay through, so
/// a full cache refuses new tickets until entries expire.
#[derive(Debug, Default)]
pub struct TicketIdReplayCache {
    ids: HashSet<[u8; TICKET_ID_LEN]>,
    order: VecDeque<([u8; TICKET_ID_LEN], i64)>,
    capacity: usize,
}

impl TicketIdReplayCache {
    /// Builds a cache with the default capacity ([`TICKET_REPLAY_CACHE_CAPACITY`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(TICKET_REPLAY_CACHE_CAPACITY)
    }

    /// Builds a cache with an explicit capacity. A capacity of zero is treated as one, so the
    /// cache can always hold the ticket it is currently admitting.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            ids: HashSet::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Drops entries whose tickets have expired.
    pub fn prune(&mut self, now_unix: i64) {
        while let Some((id, expires_at)) = self.order.front().copied() {
            if expires_at > now_unix {
                break;
            }
            self.order.pop_front();
            self.ids.remove(&id);
        }
    }

    /// Admits `ticket_id` if it has not been seen, recording it until its expiry.
    ///
    /// # Errors
    ///
    /// [`RelayError::AdmissionTicket`] when the id was already admitted (a replay), and
    /// [`RelayError::ResourceExhausted`] when the cache is full of live tickets — which fails
    /// closed rather than forgetting an id and reopening a replay window.
    pub fn admit(
        &mut self,
        ticket_id: [u8; TICKET_ID_LEN],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), RelayError> {
        self.prune(now_unix);
        if self.ids.contains(&ticket_id) {
            return Err(RelayError::AdmissionTicket(
                "this ticket has already been used".to_string(),
            ));
        }
        if self.ids.len() >= self.capacity {
            return Err(RelayError::ResourceExhausted(format!(
                "the ticket replay cache is full ({}) of live tickets",
                self.capacity
            )));
        }
        self.ids.insert(ticket_id);
        self.order.push_back((ticket_id, expires_at_unix));
        Ok(())
    }

    /// How many live ticket ids are currently remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether the cache is currently empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

// ---------------------------------------------------------------------------------------
// Short authentication string
// ---------------------------------------------------------------------------------------

/// Derives a 6-digit confirmation code (`XXX-XXX`) that two people can compare out of band.
///
/// The code binds three things: the invite's single-use secret (so it is only meaningful for
/// this enrolment), the device's public key (so it identifies *this* device), and the hub's
/// Noise static public key (so it identifies *this* hub). An admin reading the code off the
/// new device's screen and comparing it with the code their own hub shows has therefore
/// confirmed that the device holding the secret is the device that will be enrolled — which is
/// what stops a leaked invite from being redeemed by someone else's phone.
///
/// The code is derived with HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)),
/// salted with the hub's Noise public key and bound to the device key through the `info`
/// string, then reduced to six decimal digits. Six digits is a deliberately small space: this
/// is a *human comparison*, not a secret, and its job is to make an accidental or opportunistic
/// mismatch visible, not to resist an attacker who can already read the invite.
#[must_use]
pub fn derive_confirmation_code(
    invite_secret: &[u8; KEY_LEN],
    device_pubkey: &DevicePublicKey,
    hub_noise_pubkey: &[u8; KEY_LEN],
) -> String {
    let hkdf = Hkdf::<Sha256>::new(Some(hub_noise_pubkey), invite_secret);
    let mut info = Vec::with_capacity(CONFIRMATION_CODE_DOMAIN.len() + 2 * KEY_LEN);
    info.extend_from_slice(CONFIRMATION_CODE_DOMAIN);
    info.extend_from_slice(device_pubkey.as_bytes());
    info.extend_from_slice(hub_noise_pubkey);

    let mut bytes = Zeroizing::new([0u8; 8]);
    // A 64-bit value reduced modulo 10^6 is biased by at most 10^6 / 2^64, which is
    // irrelevant for a human-comparison code and is documented rather than hidden.
    if hkdf.expand(&info, bytes.as_mut_slice()).is_err() {
        // Unreachable for an 8-byte output; a fixed code is still better than a panic.
        return "000-000".to_string();
    }
    let value = u64::from_be_bytes(*bytes) % 1_000_000;
    format!("{:03}-{:03}", value / 1000, value % 1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::HttpRequestHead;

    fn hub() -> HubKeypair {
        HubKeypair::generate().expect("csprng available")
    }

    fn device() -> DeviceKeypair {
        DeviceKeypair::generate().expect("csprng available")
    }

    /// Runs a complete Noise XK handshake and returns both transports.
    fn handshake() -> (NoiseTransport, NoiseTransport, DevicePublicKey) {
        let hub = hub();
        let client = device();
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &client).expect("initiator");
        let mut responder = NoiseResponder::new(hub.noise()).expect("responder");

        let message_1 = initiator.write_message_1().expect("message 1");
        responder.read_message_1(&message_1).expect("read message 1");
        let message_2 = responder.write_message_2().expect("message 2");
        initiator.read_message_2(&message_2).expect("read message 2");
        let message_3 = initiator.write_message_3().expect("message 3");
        let authenticated = responder.read_message_3(&message_3).expect("read message 3");

        let client_transport = initiator.finish().expect("client transport");
        let hub_transport = responder.finish().expect("hub transport");
        (client_transport, hub_transport, authenticated)
    }

    fn request(stream_id: u32) -> TunnelMessage {
        TunnelMessage::HttpRequest {
            stream_id,
            head: HttpRequestHead::new(
                "GET",
                "/zones/alpha",
                vec![("accept".to_string(), "application/json".to_string())],
                b"",
            ),
        }
    }

    fn body(stream_id: u32, data: &[u8]) -> TunnelMessage {
        TunnelMessage::HttpResponseBody {
            stream_id,
            data: data.to_vec(),
        }
    }

    // -----------------------------------------------------------------------------------
    // Padding
    // -----------------------------------------------------------------------------------

    #[test]
    fn padding_round_trips_at_every_bucket_edge() {
        for plain_len in [
            0usize,
            1,
            251,
            252,
            253,
            508,
            4092,
            16_384,
            MAX_PADDED_PAYLOAD_BYTES,
        ] {
            let plain: Vec<u8> = (0..plain_len).map(|i| (i % 251) as u8).collect();
            let padded = pad_payload(&plain).expect("pads");
            assert!(PAD_BUCKETS.contains(&padded.len()), "not a bucket");
            assert!(padded.len() >= plain_len + PAD_LEN_PREFIX_LEN);
            assert_eq!(unpad_payload(&padded).expect("unpads"), plain);
        }
        // The largest payload that fits at all.
        let max = vec![0x5Au8; MAX_PADDED_PAYLOAD_BYTES];
        let padded = pad_payload(&max).expect("pads");
        assert_eq!(padded.len(), MAX_PAD_BUCKET);
        assert_eq!(unpad_payload(&padded).expect("unpads"), max);
        // One byte more is refused rather than silently truncated.
        let too_big = vec![0u8; MAX_PADDED_PAYLOAD_BYTES + 1];
        assert!(matches!(
            pad_payload(&too_big),
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn the_largest_padded_payload_still_seals_and_opens() {
        // L4: the padded buffer is the AEAD plaintext, so `bucket + 16` must fit inside one
        // Noise message. This is the regression: with a 65536-byte bucket the largest payload
        // could be padded but never sealed.
        const _: () = assert!(MAX_PAD_BUCKET + wire::AEAD_TAG_LEN <= MAX_NOISE_MESSAGE_BYTES);
        let (mut client, mut hub_side, _device) = handshake();
        let payload = vec![0x5Au8; MAX_PADDED_PAYLOAD_BYTES];
        let frame = client
            .seal(&payload)
            .expect("the largest padded payload must seal");
        assert!(
            frame.len() <= MAX_SEALED_FRAME_BYTES,
            "the sealed frame must fit the protocol ceiling, got {}",
            frame.len()
        );
        assert_eq!(hub_side.open(&frame).expect("opens"), payload);
    }

    #[test]
    fn padding_hides_the_real_length() {
        // Two very different payloads land in the same bucket, so the relay cannot tell them
        // apart by size.
        let short = pad_payload(b"hi").expect("pads");
        let long = pad_payload(&[7u8; 200]).expect("pads");
        assert_eq!(short.len(), long.len());
        assert_eq!(short.len(), 256);
        // And the padding really is zeros after the length prefix.
        assert!(short[PAD_LEN_PREFIX_LEN + 2..].iter().all(|b| *b == 0));
    }

    #[test]
    fn unpadding_rejects_every_malformed_shape() {
        // Not a bucket.
        for len in [0usize, 1, 4, 255, 257, 1000, 65_537] {
            assert!(
                matches!(
                    unpad_payload(&vec![0u8; len]),
                    Err(RelayError::Padding(_)) | Err(RelayError::InvalidFrame(_))
                ),
                "a {len}-byte payload is not a pad bucket"
            );
        }
        // A declared length longer than the bucket.
        let mut padded = pad_payload(b"hello").expect("pads");
        padded[..4].copy_from_slice(&9999u32.to_be_bytes());
        assert!(matches!(unpad_payload(&padded), Err(RelayError::Padding(_))));
        // Non-zero padding.
        let mut padded = pad_payload(b"hello").expect("pads");
        let last = padded.len() - 1;
        padded[last] = 1;
        assert!(matches!(unpad_payload(&padded), Err(RelayError::Padding(_))));
        // A flipped bit in the plaintext itself round-trips: the padding check does not
        // authenticate anything, the AEAD does.
        let mut padded = pad_payload(b"hello").expect("pads");
        padded[PAD_LEN_PREFIX_LEN] ^= 0x01;
        assert_eq!(unpad_payload(&padded).expect("unpads"), b"iello");
    }

    // -----------------------------------------------------------------------------------
    // Identity and key material
    // -----------------------------------------------------------------------------------

    #[test]
    fn identity_is_stable_and_signatures_round_trip() {
        let identity = HubIdentityKeypair::generate().expect("csprng available");
        let public_key = identity.public_key();
        let hub_id = identity.hub_id().to_string();

        assert_eq!(hub_id, wire::hub_id_from_public_key(&public_key));
        wire::validate_hub_id(&hub_id).expect("derived hub id is valid");

        // Rebuilding from exported key material yields the identical identity.
        let restored = HubIdentityKeypair::from_key_material(&identity.export_key_material());
        assert_eq!(restored.public_key(), public_key);
        assert_eq!(restored.hub_id(), hub_id);

        let message = b"totem test message";
        let signature = identity.sign(message);
        verify_ed25519_signature(&public_key, message, &signature).expect("verifies");

        // A different identity's signature does not.
        let other = HubIdentityKeypair::generate().expect("csprng available");
        assert!(verify_ed25519_signature(&other.public_key(), message, &signature).is_err());
        // A tampered message does not.
        assert!(verify_ed25519_signature(&public_key, b"totem test messagf", &signature).is_err());
        // A flipped signature bit does not.
        for byte in [0usize, 31, 32, 63] {
            let mut flipped = signature;
            flipped[byte] ^= 0x01;
            assert!(verify_ed25519_signature(&public_key, message, &flipped).is_err());
        }
        // A public key that is not a curve point fails closed.
        assert!(verify_ed25519_signature(&[0xFFu8; 32], message, &[0u8; 64]).is_err());
    }

    #[test]
    fn no_keypair_prints_or_exposes_its_secret() {
        let hub = hub();
        let client = device();

        let identity_secret = hub.export_identity_key_material();
        let noise_secret = hub.export_noise_key_material();
        let device_secret = client.export_key_material();

        let rendered = format!(
            "{:?} {:?} {:?} {:?} {:?} {:?}",
            hub.identity(),
            hub.noise(),
            client,
            hub,
            HubKeyring::new(hub_at_epoch(2)),
            client.public_key()
        );
        for secret in [&identity_secret, &noise_secret, &device_secret] {
            let b64 = wire::encode_b64(&secret[..]);
            assert!(!rendered.contains(&b64), "a secret leaked: {rendered}");
            assert!(!rendered.contains(&format!("{secret:?}")));
        }
        // The public material is still there, so an operator can correlate a log line.
        assert!(rendered.contains(&wire::encode_b64(&hub.ed25519_public_key())));
    }

    fn hub_at_epoch(epoch: u64) -> HubKeypair {
        HubKeypair::generate_at_epoch(epoch).expect("csprng available")
    }

    #[test]
    fn key_material_round_trips_through_a_zeroizing_buffer() {
        let hub = hub();
        let restored = HubKeypair::from_key_material(
            &hub.export_identity_key_material(),
            &hub.export_noise_key_material(),
            hub.key_epoch(),
        );
        assert_eq!(restored.hub_id(), hub.hub_id());
        assert_eq!(restored.ed25519_public_key(), hub.ed25519_public_key());
        assert_eq!(restored.x25519_public_key(), hub.x25519_public_key());
        assert_eq!(restored.key_epoch(), hub.key_epoch());

        let client = device();
        let restored_client = DeviceKeypair::from_key_material(&client.export_key_material());
        assert_eq!(restored_client.public_key(), client.public_key());
    }

    #[test]
    fn the_x25519_public_key_matches_what_snow_derives() {
        // If these ever disagreed, a client pinning the hub's public key would be unable to
        // complete a handshake, so the property is asserted rather than assumed.
        let hub = hub();
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &device()).expect("initiator");
        let mut responder = NoiseResponder::new(hub.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        // The responder can only read message 1 if its own static key is the one the initiator
        // pinned.
        responder
            .read_message_1(&message_1)
            .expect("the pinned public key is the one snow derives");
    }

    #[test]
    fn device_public_keys_hash_and_encode() {
        let client = device();
        let public = client.public_key();
        assert_eq!(public.as_bytes(), client.public_key().as_bytes());
        let expected: [u8; KEY_LEN] = Sha256::digest(public.as_bytes()).into();
        assert_eq!(public.key_hash(), expected);
        assert_eq!(
            DevicePublicKey::from_b64(&public.to_b64()).expect("decodes"),
            public
        );
        assert!(DevicePublicKey::from_b64("!!").is_err());
        assert!(DevicePublicKey::from_b64(&wire::encode_b64(&[0u8; 8])).is_err());
        assert!(format!("{public:?}").contains(&public.to_b64()));
    }

    #[test]
    fn low_order_and_all_zero_curve_points_are_refused_everywhere() {
        // L3: an all-zero or low-order point makes every Diffie-Hellman against it all-zero, so
        // it authenticates nobody. `snow` performs no such check, so this module refuses the key
        // at every boundary it can be introduced through.
        let all_zero = [0u8; KEY_LEN];
        assert!(is_low_order_x25519(&all_zero));
        assert!(DevicePublicKey::from_bytes(all_zero).is_err());
        assert!(DevicePublicKey::from_b64(&wire::encode_b64(&all_zero)).is_err());

        // The canonical order-2 point (u = 1) and the order-4 / order-8 points.
        let mut order_two = [0u8; KEY_LEN];
        order_two[0] = 1;
        assert!(is_low_order_x25519(&order_two));
        assert!(DevicePublicKey::from_bytes(order_two).is_err());

        for last in [0xECu8, 0xED, 0xEE] {
            let mut low = [0xFFu8; KEY_LEN];
            low[31] = 0x7F;
            low[0] = last;
            assert!(
                is_low_order_x25519(&low),
                "u with low byte {last:#x} must be recognised as low order"
            );
            assert!(DevicePublicKey::from_bytes(low).is_err());
        }

        // A real key is not low order, and a pinned hub key that is gets refused before any
        // Noise message exists.
        let real = device().public_key();
        assert!(!is_low_order_x25519(real.as_bytes()));
        assert!(NoiseInitiator::new(&all_zero, &device()).is_err());
        assert!(NoiseInitiator::new(&order_two, &device()).is_err());

        // And a registration proof that declares one is refused by the relay's verifier.
        let hub_key = hub();
        let nonce = [0x21u8; KEY_LEN];
        let mut proof = sign_hub_challenge(&hub_key, &nonce);
        proof.hub_x25519_pubkey = all_zero;
        assert!(verify_hub_challenge(&nonce, hub_key.hub_id(), &proof).is_err());
        let mut proof = sign_hub_challenge(&hub_key, &nonce);
        proof.previous_x25519_pubkey = Some(order_two);
        assert!(verify_hub_challenge(&nonce, hub_key.hub_id(), &proof).is_err());
    }

    // -----------------------------------------------------------------------------------
    // Key rotation
    // -----------------------------------------------------------------------------------

    #[test]
    fn rotation_advances_the_epoch_and_keeps_a_grace_window() {
        let mut ring = HubKeyring::generate().expect("csprng available");
        let first = ring.active().key_epoch();
        assert_eq!(first, 1);
        assert!(ring.previous().is_none());
        let first_noise = ring.active().x25519_public_key();

        ring.rotate_noise_key().expect("rotation succeeds");
        assert_eq!(ring.active().key_epoch(), first + 1);
        assert_ne!(ring.active().x25519_public_key(), first_noise);
        // The hub id is derived from the Ed25519 identity, so a noise rotation keeps it.
        assert_eq!(ring.active().hub_id(), ring.previous().expect("previous").hub_id());
        assert!(ring.accepts_key_epoch(first));
        assert!(ring.accepts_key_epoch(first + 1));
        assert!(!ring.accepts_key_epoch(first + 2));
        assert!(ring
            .keypair_for_noise_public_key(&first_noise)
            .is_some());
        assert!(ring
            .keypair_for_ed25519_public_key(&ring.active().ed25519_public_key())
            .is_some());

        // An epoch that does not advance is refused.
        let stale = HubKeypair::generate_at_epoch(first).expect("csprng available");
        assert!(matches!(ring.rotate(stale), Err(RelayError::InvalidConfig(_))));

        // Closing the grace window forgets the old generation.
        ring.retire_previous();
        assert!(ring.previous().is_none());
        assert!(!ring.accepts_key_epoch(first));
        assert!(ring.keypair_for_noise_public_key(&first_noise).is_none());
    }

    #[test]
    fn rotating_the_identity_changes_the_hub_id() {
        let hub = hub();
        let rotated = hub.with_fresh_identity().expect("csprng available");
        assert_ne!(rotated.hub_id(), hub.hub_id());
        assert_eq!(rotated.key_epoch(), hub.key_epoch() + 1);

        // Rotating only the noise key does not.
        let noise_only = hub.with_rotated_noise_key().expect("csprng available");
        assert_eq!(noise_only.hub_id(), hub.hub_id());
        assert_eq!(noise_only.ed25519_public_key(), hub.ed25519_public_key());
    }

    // -----------------------------------------------------------------------------------
    // Noise handshake
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_full_handshake_authenticates_both_ends() {
        let hub = hub();
        let client_device = device();
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &client_device).expect("initiator");
        let mut responder = NoiseResponder::new(hub.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        responder.read_message_1(&message_1).expect("read message 1");
        let message_2 = responder.write_message_2().expect("message 2");
        initiator.read_message_2(&message_2).expect("read message 2");
        let message_3 = initiator.write_message_3().expect("message 3");
        let authenticated = responder.read_message_3(&message_3).expect("read message 3");
        let client = initiator.finish().expect("client transport");
        let hub_side = responder.finish().expect("hub transport");

        assert_eq!(client.role(), TransportRole::Client);
        assert_eq!(hub_side.role(), TransportRole::Hub);
        assert!(client.is_initiator());
        assert!(!hub_side.is_initiator());

        // The hub learned exactly the device key that connected, and nothing else.
        assert_eq!(authenticated, client_device.public_key());
        assert_eq!(hub_side.remote_device_key(), Some(authenticated));
        assert_eq!(hub_side.remote_static_pubkey(), Some(authenticated));
        // The client learned the hub's static key, which it had already pinned.
        assert_eq!(
            client.remote_device_key(),
            Some(DevicePublicKey::from_bytes(hub.x25519_public_key()).expect("valid key"))
        );

        // Both ends computed the same channel-binding hash.
        assert_eq!(client.handshake_hash(), hub_side.handshake_hash());
        assert_ne!(client.handshake_hash(), [0u8; 32]);
    }

    #[test]
    fn the_device_key_the_hub_authenticates_is_the_one_that_connected() {
        let hub = hub();
        let client = device();
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &client).expect("initiator");
        let mut responder = NoiseResponder::new(hub.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        responder.read_message_1(&message_1).expect("read message 1");
        let message_2 = responder.write_message_2().expect("message 2");
        initiator.read_message_2(&message_2).expect("read message 2");
        let message_3 = initiator.write_message_3().expect("message 3");
        let authenticated = responder.read_message_3(&message_3).expect("read message 3");
        assert_eq!(authenticated, client.public_key());
        assert_eq!(authenticated.key_hash(), client.public_key().key_hash());
    }

    #[test]
    fn a_client_pinning_the_wrong_hub_cannot_complete_a_handshake() {
        let real_hub = hub();
        let impostor = HubKeypair::generate().expect("csprng available");
        let client = device();

        let mut initiator =
            NoiseInitiator::new(&impostor.x25519_public_key(), &client).expect("initiator");
        let mut responder = NoiseResponder::new(real_hub.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        // The real hub cannot read a message 1 that was encrypted to a different static key.
        assert!(responder.read_message_1(&message_1).is_err());
    }

    #[test]
    fn a_relay_cannot_substitute_its_own_hub() {
        // A hostile relay terminates the client's connection with its own responder. In XK
        // the very first message is already bound to the pinned static key (`es`), so the
        // relay cannot even read message 1 — let alone forge a message 2 the client accepts.
        let real_hub = hub();
        let relay_hub = HubKeypair::generate().expect("csprng available");
        let client = device();

        let mut initiator =
            NoiseInitiator::new(&real_hub.x25519_public_key(), &client).expect("initiator");
        let mut relay_responder = NoiseResponder::new(relay_hub.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        assert!(relay_responder.read_message_1(&message_1).is_err());

        // A relay that *can* read message 1 — because the client was talked into pinning the
        // relay's own key — is a different session altogether, and the real hub still refuses
        // it. Pinning the hub's key, rather than trusting what the relay offers, is therefore
        // the whole of the client-side defence.
        let mut pinned_to_relay =
            NoiseInitiator::new(&relay_hub.x25519_public_key(), &client).expect("initiator");
        let mut real_responder = NoiseResponder::new(real_hub.noise()).expect("responder");
        let message_1 = pinned_to_relay.write_message_1().expect("message 1");
        assert!(real_responder.read_message_1(&message_1).is_err());
    }

    #[test]
    fn handshake_steps_cannot_be_skipped_or_reordered() {
        let hub = hub();
        let client = device();

        // An initiator cannot read message 2 before it has written message 1, and cannot
        // write message 3 before message 2 was read.
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &client).expect("initiator");
        let stray = NoiseHandshakeFrame::message_2(&[0u8; NOISE_MSG2_LEN]).expect("frame");
        assert!(matches!(
            initiator.read_message_2(&stray),
            Err(RelayError::Handshake(_))
        ));
        assert!(matches!(
            initiator.write_message_3(),
            Err(RelayError::Handshake(_))
        ));

        // A responder cannot produce message 2 before it has read message 1, and cannot read
        // message 3 before it has produced message 2.
        let mut responder = NoiseResponder::new(hub.noise()).expect("responder");
        assert!(matches!(
            responder.write_message_2(),
            Err(RelayError::Handshake(_))
        ));
        let stray_3 = NoiseHandshakeFrame::message_3(&[0u8; NOISE_MSG3_LEN]).expect("frame");
        assert!(matches!(
            responder.read_message_3(&stray_3),
            Err(RelayError::Handshake(_))
        ));

        // A frame of the wrong step is refused even at the right moment.
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &client).expect("initiator");
        let _message_1 = initiator.write_message_1().expect("message 1");
        assert!(matches!(
            initiator.read_message_2(&stray_3),
            Err(RelayError::Handshake(_))
        ));
        // And a step cannot be repeated: writing message 1 twice is refused.
        assert!(matches!(
            initiator.write_message_1(),
            Err(RelayError::Handshake(_))
        ));

        // The same for the responder, at its own step.
        responder
            .read_message_1(&_message_1)
            .expect("a responder may read message 1 first");
        assert!(matches!(
            responder.read_message_1(&_message_1),
            Err(RelayError::Handshake(_))
        ));
    }

    #[test]
    fn a_handshake_cannot_be_finished_early() {
        let hub = hub();
        let client = device();
        let initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &client).expect("initiator");
        assert!(matches!(initiator.finish(), Err(RelayError::Handshake(_))));
        let responder = NoiseResponder::new(hub.noise()).expect("responder");
        assert!(matches!(responder.finish(), Err(RelayError::Handshake(_))));
    }

    #[test]
    fn a_handshake_message_with_a_payload_is_refused() {
        // Every step of this handshake has an empty payload by design. `snow` would happily
        // carry one, so the wrapper checks.
        let hub = hub();
        let client = device();
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &client).expect("initiator");
        let mut responder = NoiseResponder::new(hub.noise()).expect("responder");

        let mut out = vec![0u8; NOISE_MSG1_LEN + 64];
        let written = initiator
            .state
            .write_message(b"smuggled", &mut out)
            .expect("snow writes a payload");
        out.truncate(written);
        // The wrapper only accepts an exact-length message 1, so a longer one is refused
        // before `snow` ever sees it.
        assert!(NoiseHandshakeFrame::message_1(&out).is_err());
        let _ = &mut responder;
    }

    #[test]
    fn two_sessions_derive_different_handshake_hashes() {
        let hub = hub();
        let client = device();
        let run = || {
            let mut initiator =
                NoiseInitiator::new(&hub.x25519_public_key(), &client).expect("initiator");
            let mut responder = NoiseResponder::new(hub.noise()).expect("responder");
            let message_1 = initiator.write_message_1().expect("message 1");
            responder.read_message_1(&message_1).expect("read message 1");
            let message_2 = responder.write_message_2().expect("message 2");
            initiator.read_message_2(&message_2).expect("read message 2");
            let message_3 = initiator.write_message_3().expect("message 3");
            responder.read_message_3(&message_3).expect("read message 3");
            let client_transport = initiator.finish().expect("transport");
            let hub_transport = responder.finish().expect("transport");
            (client_transport, hub_transport)
        };
        let (first_client, first_hub) = run();
        let (second_client, _second_hub) = run();
        assert_eq!(
            first_client.handshake_hash(),
            first_hub.handshake_hash()
        );
        assert_ne!(
            first_client.handshake_hash(),
            second_client.handshake_hash()
        );
    }

    // -----------------------------------------------------------------------------------
    // Sealed channel
    // -----------------------------------------------------------------------------------

    #[test]
    fn frames_round_trip_in_both_directions() {
        let (mut client, mut hub_side, _) = handshake();

        for stream_id in 1..=64u32 {
            let request = request(stream_id);
            let frame = client.seal_message(&request).expect("seal");
            assert!(frame.len() <= MAX_SEALED_FRAME_BYTES);
            assert_eq!(hub_side.open_message(&frame).expect("open"), request);

            let chunk = body(stream_id, &[stream_id as u8; 32]);
            let frame = hub_side.seal_message(&chunk).expect("seal");
            assert_eq!(client.open_message(&frame).expect("open"), chunk);
        }

        assert_eq!(client.frames_sent(), 64);
        assert_eq!(client.frames_received(), 64);
        assert_eq!(hub_side.frames_sent(), 64);
        assert_eq!(hub_side.frames_received(), 64);
    }

    #[test]
    fn a_maximum_size_body_round_trips_through_the_largest_bucket() {
        let (mut client, mut hub_side, _) = handshake();
        let chunk = body(1, &vec![0x5Au8; wire::MAX_BODY_CHUNK_BYTES]);
        let frame = client.seal_message(&chunk).expect("seal");
        assert_eq!(frame.len(), FRAME_HEADER_LEN + 32_768 + AEAD_TAG_LEN);
        assert_eq!(hub_side.open_message(&frame).expect("open"), chunk);
    }

    #[test]
    fn every_frame_is_padded_to_a_bucket() {
        let (mut client, mut hub_side, _) = handshake();
        for len in [0usize, 1, 100, 250, 500, 4000] {
            let frame = client.seal(&vec![0xABu8; len]).expect("seal");
            let ciphertext_len = frame.len() - FRAME_HEADER_LEN;
            assert_eq!(ciphertext_len, pad_payload(&vec![0xABu8; len])
                .expect("pads")
                .len() + AEAD_TAG_LEN);
            assert_eq!(hub_side.open(&frame).expect("open").len(), len);
        }
    }

    #[test]
    fn a_replayed_frame_is_rejected() {
        let (mut client, mut hub_side, _) = handshake();
        let frame = client.seal_message(&request(1)).expect("seal");
        assert!(hub_side.open_message(&frame).is_ok());
        assert!(matches!(
            hub_side.open_message(&frame),
            Err(RelayError::Replay {
                counter: 1,
                last: 1
            })
        ));
        assert_eq!(hub_side.frames_received(), 1);
    }

    #[test]
    fn a_missing_interior_frame_is_rejected() {
        let (mut client, mut hub_side, _) = handshake();
        let frames: Vec<Vec<u8>> = (1..=3u32)
            .map(|id| client.seal_message(&request(id)).expect("seal"))
            .collect();

        // A hostile relay deletes frame 2: opening 1 and then 3 must fail, because a gap over
        // an ordered, reliable transport can only be an attack or a bug.
        assert_eq!(hub_side.open_message(&frames[0]).expect("open"), request(1));
        assert!(matches!(
            hub_side.open_message(&frames[2]),
            Err(RelayError::InvalidFrame(_))
        ));
        assert_eq!(hub_side.frames_received(), 1);
    }

    #[test]
    fn the_first_frame_on_a_direction_must_be_counter_one() {
        let (mut client, _, _) = handshake();
        let frames: Vec<Vec<u8>> = (1..=2u32)
            .map(|id| client.seal_message(&request(id)).expect("seal"))
            .collect();
        let (_, mut hub_side, _) = handshake();
        // Counter 2 as the very first frame implies frame 1 was suppressed. Note that the
        // frames come from a *different* session, so this also proves cross-session refusal.
        assert!(hub_side.open_message(&frames[1]).is_err());
        assert_eq!(hub_side.frames_received(), 0);
    }

    #[test]
    fn a_frame_from_another_session_is_rejected() {
        let (mut client, _, _) = handshake();
        let frame = client.seal_message(&request(1)).expect("seal");
        let (_, mut other_hub, _) = handshake();
        assert!(matches!(
            other_hub.open_message(&frame),
            Err(RelayError::Aead(_))
        ));
    }

    #[test]
    fn a_frame_from_the_wrong_direction_is_rejected() {
        let (mut client, mut hub_side, _) = handshake();
        let frame = client.seal_message(&request(1)).expect("seal");
        // The client's own send direction is the wrong way round for this frame.
        assert!(matches!(
            client.open_message(&frame),
            Err(RelayError::InvalidFrame(_))
        ));
        assert!(hub_side.open_message(&frame).is_ok());
    }

    #[test]
    fn a_tampered_frame_is_rejected_and_never_moves_the_window() {
        let (mut client, mut hub_side, _) = handshake();
        let frame = client.seal_message(&request(1)).expect("seal");

        for offset in [FRAME_HEADER_LEN, frame.len() - 1, frame.len() / 2] {
            let mut tampered = frame.clone();
            tampered[offset] ^= 0x01;
            assert!(
                matches!(hub_side.open_message(&tampered), Err(RelayError::Aead(_))),
                "a flipped bit at offset {offset} must fail authentication"
            );
        }
        // None of the tampering attempts moved the window, so the genuine frame still opens.
        assert_eq!(hub_side.frames_received(), 0);
        assert_eq!(hub_side.open_message(&frame).expect("open"), request(1));
    }

    #[test]
    fn a_tampered_header_is_rejected() {
        let (mut client, mut hub_side, _) = handshake();
        let frames: Vec<Vec<u8>> = (1..=2u32)
            .map(|id| client.seal_message(&request(id)).expect("seal"))
            .collect();
        let frame = &frames[0];

        // kind
        let mut tampered = frame.clone();
        tampered[5] = wire::KIND_NOISE_MSG1;
        assert!(matches!(
            hub_side.open_message(&tampered),
            Err(RelayError::InvalidFrame(_))
        ));

        // direction
        let mut tampered = frame.clone();
        tampered[6] = DIR_HUB_TO_CLIENT;
        assert!(matches!(
            hub_side.open_message(&tampered),
            Err(RelayError::InvalidFrame(_))
        ));

        // counter rewritten in flight: caught by the AEAD, because the header is bound to the
        // nonce `snow` derives from its own internal counter.
        assert!(hub_side.open_message(frame).is_ok());
        let mut tampered = frame.clone();
        tampered[14] ^= 0x03;
        assert!(hub_side.open_message(&tampered).is_err());
        assert_eq!(hub_side.frames_received(), 1);
    }

    #[test]
    fn a_forged_frame_does_not_move_the_replay_window() {
        let (mut client, mut hub_side, _) = handshake();
        let mut forged = Vec::with_capacity(FRAME_HEADER_LEN + AEAD_TAG_LEN);
        forged.extend_from_slice(&FrameHeader::sealed(DIR_CLIENT_TO_HUB, 1_000_000).encode());
        forged.extend_from_slice(&[0x42u8; AEAD_TAG_LEN]);
        assert!(matches!(
            hub_side.open_message(&forged),
            Err(RelayError::InvalidFrame(_))
        ));
        assert_eq!(hub_side.frames_received(), 0);

        // The same attack at the *expected* counter reaches the AEAD check.
        let mut forged = Vec::with_capacity(FRAME_HEADER_LEN + AEAD_TAG_LEN);
        forged.extend_from_slice(&FrameHeader::sealed(DIR_CLIENT_TO_HUB, 1).encode());
        forged.extend_from_slice(&[0x42u8; AEAD_TAG_LEN]);
        assert!(matches!(
            hub_side.open_message(&forged),
            Err(RelayError::Aead(_))
        ));

        // The legitimate frame with that very counter still opens.
        let frame = client.seal_message(&request(1)).expect("seal");
        assert_eq!(hub_side.open_message(&frame).expect("open"), request(1));
    }

    #[test]
    fn the_send_counter_is_exhausted_rather_than_wrapped() {
        let (mut client, _, _) = handshake();

        client.set_send_counter(MAX_FRAME_COUNTER);
        let frame = client.seal(b"last").expect("seal");
        let header = FrameHeader::decode(&frame).expect("header");
        assert_eq!(header.counter, MAX_FRAME_COUNTER);
        assert_eq!(client.frames_sent(), 1);

        assert!(matches!(
            client.seal(b"next"),
            Err(RelayError::CounterExhausted)
        ));
        assert_eq!(client.frames_sent(), 1);

        let (mut beyond, _, _) = handshake();
        beyond.set_send_counter(MAX_FRAME_COUNTER + 1);
        assert!(matches!(
            beyond.seal(b"x"),
            Err(RelayError::CounterExhausted)
        ));
        assert_eq!(beyond.frames_sent(), 0);
    }

    #[test]
    fn oversized_and_truncated_frames_are_rejected() {
        let (mut client, mut hub_side, _) = handshake();
        let frame = client.seal_message(&request(1)).expect("seal");

        let oversized = vec![0u8; MAX_SEALED_FRAME_BYTES + 1];
        assert!(matches!(
            hub_side.open_message(&oversized),
            Err(RelayError::FrameTooLarge { .. })
        ));
        assert!(matches!(
            hub_side.open_message(&[]),
            Err(RelayError::InvalidFrame(_))
        ));
        assert!(matches!(
            hub_side.open_message(&frame[..FRAME_HEADER_LEN]),
            Err(RelayError::InvalidFrame(_))
        ));
        assert!(matches!(
            hub_side.open_message(&frame[..FRAME_HEADER_LEN + AEAD_TAG_LEN - 1]),
            Err(RelayError::InvalidFrame(_))
        ));
        let header_only = FrameHeader::sealed(DIR_CLIENT_TO_HUB, 1).encode();
        assert!(hub_side.open_message(&header_only).is_err());
    }

    #[test]
    fn a_zero_or_out_of_range_counter_is_rejected() {
        let (_, mut hub_side, _) = handshake();
        let mut zero = Vec::with_capacity(FRAME_HEADER_LEN + AEAD_TAG_LEN);
        zero.extend_from_slice(&FrameHeader::sealed(DIR_CLIENT_TO_HUB, 0).encode());
        zero.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        assert!(matches!(
            hub_side.open_message(&zero),
            Err(RelayError::Replay { .. })
        ));

        let mut huge = Vec::with_capacity(FRAME_HEADER_LEN + AEAD_TAG_LEN);
        huge.extend_from_slice(&FrameHeader::sealed(DIR_CLIENT_TO_HUB, MAX_FRAME_COUNTER + 1).encode());
        huge.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        assert!(matches!(
            hub_side.open_message(&huge),
            Err(RelayError::InvalidFrame(_))
        ));
    }

    #[test]
    fn an_authentic_but_badly_padded_plaintext_is_rejected() {
        // Seal a plaintext that is *not* a pad bucket, using the transport's own keys: it is
        // authentic, so the window moves, and only the padding check can refuse it.
        let (mut client, mut hub_side, _) = handshake();
        let mut ciphertext = vec![0u8; 300 + AEAD_TAG_LEN];
        let written = client
            .state
            .write_message(&[0xAAu8; 300], &mut ciphertext)
            .expect("seal");
        ciphertext.truncate(written);
        let mut frame = Vec::new();
        frame.extend_from_slice(&FrameHeader::sealed(DIR_CLIENT_TO_HUB, 1).encode());
        frame.extend_from_slice(&ciphertext);
        assert!(matches!(hub_side.open(&frame), Err(RelayError::Padding(_))));
        // The frame was authentic, so counter 1 is spent.
        assert_eq!(hub_side.frames_received(), 1);
        assert!(matches!(
            hub_side.open(&frame),
            Err(RelayError::Replay {
                counter: 1,
                last: 1
            })
        ));
    }

    #[test]
    fn the_transport_debug_prints_no_key_material() {
        let (client, _, _) = handshake();
        let rendered = format!("{client:?}");
        assert!(rendered.contains("NoiseTransport"));
        assert!(rendered.contains("frames_sent"));
        assert!(!rendered.to_lowercase().contains("secret"));
        assert!(!rendered.contains(&wire::encode_b64(&client.handshake_hash())));
    }

    // -----------------------------------------------------------------------------------
    // Hub proof of possession
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_hub_challenge_round_trips_and_verifies() {
        let hub = hub();
        let nonce = [0x11u8; 32];
        let proof = sign_hub_challenge(&hub, &nonce);
        assert_eq!(proof.hub_id, hub.hub_id());
        assert_eq!(proof.hub_ed25519_pubkey, hub.ed25519_public_key());
        assert_eq!(proof.hub_x25519_pubkey, hub.x25519_public_key());
        assert_eq!(proof.key_epoch, hub.key_epoch());

        let encoded = proof.encode().expect("encodes");
        assert_eq!(HubRegistrationProof::decode(&encoded).expect("decodes"), proof);

        let verified = verify_hub_challenge(&nonce, hub.hub_id(), &proof).expect("verifies");
        assert_eq!(verified.hub_id(), hub.hub_id());
        assert_eq!(verified.ed25519_public_key(), hub.ed25519_public_key());
        assert_eq!(verified.x25519_public_key(), hub.x25519_public_key());
        assert_eq!(verified.key_epoch(), hub.key_epoch());
    }

    #[test]
    fn a_hub_challenge_is_bound_to_its_nonce_and_its_hub() {
        let hub = hub();
        let nonce = [0x11u8; 32];
        let proof = sign_hub_challenge(&hub, &nonce);

        let hub_id = hub.hub_id();
        // A stale or foreign nonce fails.
        assert!(verify_hub_challenge(&[0x12u8; 32], hub_id, &proof).is_err());
        // A proof from another household's key fails for *this* household's slot, which is
        // the check that stops one hub from claiming another's routing id. It verifies for
        // its own slot, as it should.
        let impostor = HubKeypair::generate().expect("csprng available");
        let forged = sign_hub_challenge(&impostor, &nonce);
        assert!(verify_hub_challenge(&nonce, hub_id, &forged).is_err());
        assert!(verify_hub_challenge(&nonce, impostor.hub_id(), &forged).is_ok());
        // A hub id that does not belong to the signing key fails.
        let mut repointed = proof.clone();
        repointed.hub_id = impostor.hub_id().to_string();
        assert!(verify_hub_challenge(&nonce, impostor.hub_id(), &repointed).is_err());
        // A flipped signature bit fails.
        for byte in [0usize, 63] {
            let mut flipped = proof.clone();
            flipped.signature[byte] ^= 0x01;
            assert!(verify_hub_challenge(&nonce, hub_id, &flipped).is_err());
        }
        // A zero key epoch and an all-zero noise key both fail closed.
        let mut zero_epoch = proof.clone();
        zero_epoch.key_epoch = 0;
        assert!(verify_hub_challenge(&nonce, hub_id, &zero_epoch).is_err());
        let mut zero_noise = proof.clone();
        zero_noise.hub_x25519_pubkey = [0u8; 32];
        assert!(verify_hub_challenge(&nonce, hub_id, &zero_noise).is_err());
        // A malformed hub id fails before any curve arithmetic.
        let mut bad_id = proof.clone();
        bad_id.hub_id = "not-a-hub-id".to_string();
        assert!(verify_hub_challenge(&nonce, "not-a-hub-id", &bad_id).is_err());
        assert!(verify_hub_challenge(&nonce, "nope", &proof).is_err());
    }

    #[test]
    fn a_hub_registration_proof_decoder_is_total() {
        let hub = hub();
        let proof = sign_hub_challenge(&hub, &[3u8; 32]);
        let encoded = proof.encode().expect("encodes");
        assert!(HubRegistrationProof::decode(&encoded).is_ok());
        for len in [0usize, 1, 2, 10, encoded.len() - 1] {
            assert!(
                HubRegistrationProof::decode(&encoded[..len]).is_err(),
                "a {len}-byte proof must be refused"
            );
        }
        let mut longer = encoded.clone();
        longer.push(0);
        assert!(HubRegistrationProof::decode(&longer).is_err());
        // A declared hub id length that is not the fixed length is refused.
        let mut bad_len = encoded.clone();
        bad_len[1] = 7;
        assert!(HubRegistrationProof::decode(&bad_len).is_err());
        // Encoding a malformed hub id is refused too.
        let mut bad = proof.clone();
        bad.hub_id = "../../etc".to_string();
        assert!(bad.encode().is_err());
    }

    // -----------------------------------------------------------------------------------
    // Client admission tickets
    // -----------------------------------------------------------------------------------

    fn registration(hub: &HubKeypair) -> VerifiedHubRegistration {
        verify_hub_challenge(
            &[9u8; 32],
            hub.hub_id(),
            &sign_hub_challenge(hub, &[9u8; 32]),
        )
        .expect("the hub's own proof verifies")
    }

    #[test]
    fn a_ticket_round_trips_encodes_and_verifies() {
        let hub = hub();
        let client = device();
        let now = 1_700_000_000;
        let ticket = ClientAdmissionTicket::issue(
            &hub,
            &client.public_key(),
            now,
            Duration::minutes(10),
        )
        .expect("issues");
        assert_eq!(ticket.hub_id, hub.hub_id());
        assert_eq!(ticket.device_key_hash, client.public_key().key_hash());
        assert_eq!(ticket.expires_at_unix, now + 600);
        assert!(!ticket.is_expired(now));

        let encoded = ticket.encode().expect("encodes");
        assert_eq!(ClientAdmissionTicket::decode(&encoded).expect("decodes"), ticket);

        let verified = verify_client_ticket(&ticket, &registration(&hub), now).expect("verifies");
        assert_eq!(verified.hub_id(), hub.hub_id());
        assert_eq!(verified.ticket_id(), ticket.ticket_id);
        assert_eq!(verified.device_key_hash(), client.public_key().key_hash());
        assert_eq!(verified.expires_at_unix(), ticket.expires_at_unix);
    }

    #[test]
    fn ticket_issuance_is_bounded() {
        let hub = hub();
        let client = device();
        let now = 1_700_000_000;
        assert!(ClientAdmissionTicket::issue(
            &hub,
            &client.public_key(),
            now,
            Duration::zero()
        )
        .is_err());
        assert!(ClientAdmissionTicket::issue(
            &hub,
            &client.public_key(),
            now,
            Duration::seconds(-1)
        )
        .is_err());
        assert!(ClientAdmissionTicket::issue(
            &hub,
            &client.public_key(),
            now,
            MAX_TICKET_TTL + Duration::seconds(1)
        )
        .is_err());
        assert!(ClientAdmissionTicket::issue(
            &hub,
            &client.public_key(),
            i64::MAX,
            Duration::minutes(1)
        )
        .is_err());
        // Two tickets for the same device get different ids, so a replay cache can tell them
        // apart.
        let a = ClientAdmissionTicket::issue(
            &hub,
            &client.public_key(),
            now,
            Duration::minutes(1),
        )
        .expect("issues");
        let b = ClientAdmissionTicket::issue(
            &hub,
            &client.public_key(),
            now,
            Duration::minutes(1),
        )
        .expect("issues");
        assert_ne!(a.ticket_id, b.ticket_id);
    }

    #[test]
    fn a_ticket_is_refused_when_expired_foreign_or_tampered() {
        let hub = hub();
        let other = HubKeypair::generate().expect("csprng available");
        let client = device();
        let now = 1_700_000_000;
        let ticket =
            ClientAdmissionTicket::issue(&hub, &client.public_key(), now, Duration::minutes(10))
                .expect("issues");

        // Expired, including on the exact instant.
        assert!(verify_client_ticket(&ticket, &registration(&hub), now + 600).is_err());
        assert!(verify_client_ticket(&ticket, &registration(&hub), now + 601).is_err());
        assert!(verify_client_ticket(&ticket, &registration(&hub), now).is_ok());

        // A ticket from another household is never valid for this hub's slot.
        let foreign = ClientAdmissionTicket::issue(
            &other,
            &client.public_key(),
            now,
            Duration::minutes(10),
        )
        .expect("issues");
        assert!(verify_client_ticket(&foreign, &registration(&hub), now).is_err());

        // A signature from another key fails.
        let mut forged = ticket.clone();
        forged.signature = other.sign(&forged.signing_payload());
        assert!(verify_client_ticket(&forged, &registration(&hub), now).is_err());

        // Every signed field is covered.
        for mutate in [
            |t: &mut ClientAdmissionTicket| t.ticket_id[0] ^= 0x01,
            |t: &mut ClientAdmissionTicket| t.device_key_hash[0] ^= 0x01,
            |t: &mut ClientAdmissionTicket| t.expires_at_unix += 1,
        ] {
            let mut tampered = ticket.clone();
            mutate(&mut tampered);
            assert!(verify_client_ticket(&tampered, &registration(&hub), now).is_err());
        }

        // An all-zero device hash and a malformed hub id are refused.
        let mut no_device = ticket.clone();
        no_device.device_key_hash = [0u8; 32];
        assert!(verify_client_ticket(&no_device, &registration(&hub), now).is_err());
        let mut bad_id = ticket.clone();
        bad_id.hub_id = "nope".to_string();
        assert!(verify_client_ticket(&bad_id, &registration(&hub), now).is_err());
    }

    #[test]
    fn a_ticket_decoder_is_total() {
        let hub = hub();
        let ticket = ClientAdmissionTicket::issue(
            &hub,
            &device().public_key(),
            1_700_000_000,
            Duration::minutes(1),
        )
        .expect("issues");
        let encoded = ticket.encode().expect("encodes");
        assert!(ClientAdmissionTicket::decode(&encoded).is_ok());
        for len in [0usize, 1, 2, 20, encoded.len() - 1] {
            assert!(
                ClientAdmissionTicket::decode(&encoded[..len]).is_err(),
                "a {len}-byte ticket must be refused"
            );
        }
        let mut longer = encoded.clone();
        longer.push(0);
        assert!(ClientAdmissionTicket::decode(&longer).is_err());
        let mut bad_len = encoded.clone();
        bad_len[1] = 3;
        assert!(ClientAdmissionTicket::decode(&bad_len).is_err());
        let mut bad = ticket.clone();
        bad.hub_id = "x".to_string();
        assert!(bad.encode().is_err());
    }

    #[test]
    fn the_replay_cache_makes_a_ticket_single_use() {
        let hub = hub();
        let ticket = ClientAdmissionTicket::issue(
            &hub,
            &device().public_key(),
            1_000,
            Duration::minutes(1),
        )
        .expect("issues");
        let mut cache = TicketIdReplayCache::new();
        assert!(cache.is_empty());
        cache.admit(ticket.ticket_id, ticket.expires_at_unix, 1_000).expect("first use");
        assert_eq!(cache.len(), 1);
        assert!(matches!(
            cache.admit(ticket.ticket_id, ticket.expires_at_unix, 1_001),
            Err(RelayError::AdmissionTicket(_))
        ));
        // Once the ticket has expired the id is forgotten, so the cache cannot grow without
        // bound.
        cache.prune(1_000 + 61);
        assert!(cache.is_empty());
        cache.admit(ticket.ticket_id, ticket.expires_at_unix, 1_100).expect("after expiry");
    }

    #[test]
    fn a_full_replay_cache_fails_closed() {
        let mut cache = TicketIdReplayCache::with_capacity(2);
        cache.admit([1u8; 16], i64::MAX, 0).expect("admit");
        cache.admit([2u8; 16], i64::MAX, 0).expect("admit");
        assert!(matches!(
            cache.admit([3u8; 16], i64::MAX, 0),
            Err(RelayError::ResourceExhausted(_))
        ));
        // A zero capacity is treated as one, so the cache can always hold the current ticket.
        let mut tiny = TicketIdReplayCache::with_capacity(0);
        tiny.admit([4u8; 16], i64::MAX, 0).expect("admit");
        assert!(tiny.admit([5u8; 16], i64::MAX, 0).is_err());
    }

    // -----------------------------------------------------------------------------------
    // Confirmation codes
    // -----------------------------------------------------------------------------------

    #[test]
    fn a_confirmation_code_is_six_digits_and_binds_every_input() {
        let secret = [0x42u8; 32];
        let hub_noise = [0x11u8; 32];
        let device_key = device().public_key();
        let code = derive_confirmation_code(&secret, &device_key, &hub_noise);

        // XXX-XXX
        assert_eq!(code.len(), 7);
        assert_eq!(code.as_bytes()[3], b'-');
        assert!(code.chars().all(|c| c.is_ascii_digit() || c == '-'));

        // Deterministic.
        assert_eq!(
            code,
            derive_confirmation_code(&secret, &device_key, &hub_noise)
        );
        // Every input changes it.
        assert_ne!(
            code,
            derive_confirmation_code(&[0x43u8; 32], &device_key, &hub_noise)
        );
        assert_ne!(
            code,
            derive_confirmation_code(&secret, &device().public_key(), &hub_noise)
        );
        assert_ne!(
            code,
            derive_confirmation_code(&secret, &device_key, &[0x12u8; 32])
        );
    }

    // -----------------------------------------------------------------------------------
    // Threading
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_public_types_are_send() {
        fn assert_send<T: Send>() {}
        assert_send::<HubIdentityKeypair>();
        assert_send::<NoiseStaticKeypair>();
        assert_send::<DeviceKeypair>();
        assert_send::<DevicePublicKey>();
        assert_send::<HubKeypair>();
        assert_send::<HubKeyring>();
        assert_send::<NoiseInitiator>();
        assert_send::<NoiseResponder>();
        assert_send::<NoiseTransport>();
        assert_send::<HubRegistrationProof>();
        assert_send::<ClientAdmissionTicket>();
        assert_send::<TicketIdReplayCache>();
    }
}
