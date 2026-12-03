//! Single-use, time-limited, hub-signed household invite tokens.
//!
//! An invite is the only way a family phone or tablet is enrolled into a Totem household
//! **without ever being handed the hub's root token**. It carries:
//!
//! - the hub's identity (`hub_id` + `hub_public_key`) and the relay URL to dial, so the
//!   enrolling device can pin the hub and authenticate the tunnel on its very first
//!   connection;
//! - `hub_noise_pubkey`, the hub's Noise static X25519 key, which authenticates the hub as the
//!   responder of a `Noise_XK_25519_ChaChaPoly_SHA256` handshake;
//! - the [`HouseholdRole`](crate::household::HouseholdRole) to compile into grants — and
//!   never `Admin` or `Member`, see [`HouseholdInvite::mint`];
//! - a 256-bit single-use redemption secret and an Ed25519 signature over the canonical
//!   [`HouseholdInvite::signing_payload`].
//!
//! # An invite is not a session credential
//!
//! This is the single most important property of this module, and it is what makes it safe to
//! put an invite in a QR code, a chat message or a camera roll.
//!
//! `hub_noise_pubkey` is in every invite, and it is a *public* key. In an earlier design,
//! knowing a hub's key was enough to open a remote session, so anyone who ever saw an invite —
//! a past guest, someone who photographed a QR code — could lock a household out of remote
//! access. It is no longer sufficient for anything:
//!
//! * the relay will not route a connection to a hub that has not proved possession of its
//!   Ed25519 identity key ([`crate::crypto::verify_hub_challenge`]);
//! * the relay will not allocate a client slot without a ticket that key signed
//!   ([`crate::crypto::verify_client_ticket`]);
//! * the hub will not complete a Noise session with a device key it has not enrolled, and the
//!   device's key is proven inside Noise message 3, encrypted, so the relay never sees it.
//!
//! An invite therefore gets a device *to the point of enrolment*. It grants no session, no
//! data and no slot.
//!
//! # Why the whole payload is signed
//!
//! The relay URL, the role, the expiry and both hub keys are *inside* the signed bytes. A
//! relay, a proxy or anyone who photographs a QR code can therefore neither re-point the
//! invite at another relay slot, extend its lifetime, nor upgrade the role it enrols.
//! [`HouseholdInvite::verify`] re-derives the signing payload from the parsed fields, so a
//! single flipped byte anywhere fails closed with [`RelayError::Invite`].
//!
//! # Why parsing verifies
//!
//! [`HouseholdInvite::from_join_uri`] calls [`HouseholdInvite::verify`] before it returns, so
//! a caller can never hold an unverified invite. Every structural bound (URI length, room
//! count, room length, relay URL length) is checked before any allocation-heavy work, and no
//! decoder in this module can panic on attacker-controlled input.
//!
//! # Binding redemption to a device
//!
//! A signature cannot tell a household *who* redeemed an invite: a leaked QR code can be
//! redeemed by anybody. [`derive_confirmation_code`] closes that gap for the one case that
//! matters — the admin who is physically present. The hub shows a six-digit code derived from
//! the invite secret, the device's public key and the hub's Noise key; the new device shows
//! the same code; if they match, the admin has confirmed that the device holding the invite
//! is the device being enrolled. The hub still mints the principal id — the redeemer never
//! chooses their own identity.
//!
//! # Single use
//!
//! Signature verification alone cannot make an invite single-use: it is a bearer credential
//! that is valid until it expires. Single use is enforced by the hub-side
//! [`HouseholdDirectory`](crate::household::HouseholdDirectory), which records the invite id
//! and refuses to redeem it twice. See
//! [`HouseholdDirectory::redeem_invite`](crate::household::HouseholdDirectory::redeem_invite).
//!
//! # What a relay learns
//!
//! The relay tunnel this invite points at is **end-to-end encrypted, with metadata visible to
//! the relay**. An invite does not change that: the relay will see that this household has a
//! new client, when, and from where.

use std::fmt;

use chrono::{DateTime, Duration, Utc};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use totem_core::PrincipalId;
use uuid::Uuid;

use crate::crypto::{
    derive_confirmation_code as crypto_confirmation_code, verify_ed25519_signature, DevicePublicKey,
    HubKeypair, CONFIRMATION_CODE_DOMAIN, KEY_LEN,
};
use crate::error::RelayError;
use crate::household::{validate_role_scope, HouseholdRole};
use crate::wire;

/// Domain-separation prefix prepended to every invite signing payload.
///
/// An invite signature, a hub registration signature and a client admission ticket signature
/// are all Ed25519 signatures by the same hub identity key. Without an explicit prefix, bytes
/// signed for one purpose could be replayed as another. The prefix makes the payload spaces
/// disjoint.
pub const INVITE_SIGNING_DOMAIN: &[u8] = b"totem-invite-v2";

/// Length in bytes of the invite redemption secret.
///
/// The base64url (no padding) form produced by [`HouseholdInvite::invite_secret_b64`] is 43
/// characters, but the secret itself is always exactly 32 bytes of CSPRNG output.
pub const INVITE_SECRET_LEN: usize = 32;

/// Longest accepted invite lifetime.
///
/// An invite is a bearer credential that is only made single-use by the hub's own registry.
/// Bounding the lifetime to a week means a QR code photographed and forgotten cannot be
/// redeemed months later, and it keeps the hub's pending-invite set small.
pub const MAX_INVITE_TTL: Duration = Duration::days(7);

/// Largest QR payload this crate will emit.
///
/// A QR code becomes hard to scan well before this, but the bound exists for a security
/// reason too: it caps how much attacker-influenced text a scanner is asked to parse.
pub const MAX_QR_PAYLOAD_BYTES: usize = 2048;

/// URI scheme of a join URI.
pub const INVITE_SCHEME: &str = "totem";

/// URI host of a join URI.
pub const INVITE_HOST: &str = "join";

/// Invite payload version this build mints and accepts.
///
/// Version 2 added `hub_noise_pubkey` and renamed the redemption secret. A version-1 payload
/// is refused rather than reinterpreted, because it was signed under a domain prefix this
/// build no longer uses and it lacks the key a Noise handshake needs.
pub const INVITE_VERSION: u8 = 2;

/// Longest join URI this build will parse.
///
/// Strictly larger than [`MAX_QR_PAYLOAD_BYTES`]: a long relay URL legitimately produces a
/// URI that does not fit in a QR code but is still a valid invite to paste. This bound is
/// what keeps [`HouseholdInvite::from_join_uri`] from decoding an unbounded base64 blob.
pub const MAX_JOIN_URI_LEN: usize = 16 * 1024;

/// Largest number of rooms an invite may name.
///
/// Bounds the JSON (and therefore the URI) an attacker can make this crate build or parse,
/// and bounds the grant fan-out a single redemption can trigger.
pub const MAX_INVITE_ROOMS: usize = 32;

/// Longest single room string an invite may name.
///
/// A room is a `totem-core` path, so this is far above any real path; it exists purely so a
/// hostile payload cannot smuggle megabytes of text into a signed invite.
pub const MAX_INVITE_ROOM_LEN: usize = 128;

/// Length of an Ed25519 signature.
const SIGNATURE_LEN: usize = 64;

/// Query parameter carrying the payload version.
const QUERY_VERSION: &str = "v";

/// Query parameter carrying the base64url invite payload.
const QUERY_INVITE: &str = "i";

/// Builds the fixed prefix every join URI starts with (`totem://join?`).
fn join_uri_prefix() -> String {
    format!("{INVITE_SCHEME}://{INVITE_HOST}?")
}

/// Wraps a reason as [`RelayError::Invite`].
///
/// Messages are fixed strings or already-validated identifiers; they never carry the
/// redemption secret, the signature or any other credential.
fn invite_error(reason: impl Into<String>) -> RelayError {
    RelayError::Invite(reason.into())
}

/// A single-use, time-limited, hub-signed onboarding credential.
///
/// Every field except `signature` is covered by the signature, so the struct is only ever
/// trusted after [`HouseholdInvite::verify`] succeeds.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HouseholdInvite {
    /// Unique id of this invite. The hub records it to enforce single use.
    pub invite_id: Uuid,
    /// Payload version; must equal [`INVITE_VERSION`].
    pub version: u8,
    /// Opaque routing identifier of the issuing hub.
    pub hub_id: String,
    /// Ed25519 identity key of the issuing hub, which the enrolling device pins.
    pub hub_public_key: [u8; 32],
    /// Noise static X25519 key of the issuing hub.
    ///
    /// This authenticates the hub as the responder of a Noise XK handshake and nothing else.
    /// It cannot open a session: see the module documentation.
    pub hub_noise_pubkey: [u8; 32],
    /// Relay base URL the enrolling device should dial. Signed, so it cannot be repointed,
    /// and validated: `wss://` off loopback.
    pub relay_url: String,
    /// Role to compile into grants on redemption. Only `Kid` and `Guest` are ever allowed.
    pub role: HouseholdRole,
    /// Household admin who minted the invite; delegation is performed from this principal.
    pub issued_by: PrincipalId,
    /// Mint timestamp.
    pub issued_at: DateTime<Utc>,
    /// Absolute expiry; an invite is dead from this instant on.
    pub expires_at: DateTime<Utc>,
    /// 256-bit single-use redemption secret. Never logged: see the manual [`fmt::Debug`] impl.
    pub invite_secret: [u8; INVITE_SECRET_LEN],
    /// Base64url Ed25519 signature over [`HouseholdInvite::signing_payload`].
    pub signature: String,
}

/// The exact bytes signed by the hub identity key.
///
/// Field order is fixed by this struct's declaration order, and both the signer
/// ([`HouseholdInvite::mint`]) and the verifier ([`HouseholdInvite::verify`]) call
/// [`HouseholdInvite::signing_payload`], so the encoding is deterministic without depending
/// on a canonical-JSON library.
#[derive(Serialize)]
struct InviteSigningPayload<'a> {
    version: u8,
    invite_id: Uuid,
    hub_id: &'a str,
    hub_public_key: &'a [u8; 32],
    hub_noise_pubkey: &'a [u8; 32],
    relay_url: &'a str,
    role: &'a HouseholdRole,
    issued_by: &'a PrincipalId,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    invite_secret: &'a [u8; INVITE_SECRET_LEN],
}

impl fmt::Debug for HouseholdInvite {
    /// Redacts the redemption secret and the signature.
    ///
    /// An invite is a bearer credential: a `Debug` line in a log must never be enough to
    /// replay it, so the two fields that carry credential material print as `<redacted>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HouseholdInvite")
            .field("invite_id", &self.invite_id)
            .field("version", &self.version)
            .field("hub_id", &self.hub_id)
            .field("hub_public_key", &self.hub_public_key)
            .field("hub_noise_pubkey", &self.hub_noise_pubkey)
            .field("relay_url", &self.relay_url)
            .field("role", &self.role)
            .field("issued_by", &self.issued_by)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("invite_secret", &"<redacted>")
            .field("signature", &"<redacted>")
            .finish()
    }
}

impl HouseholdInvite {
    /// Mints and signs a new invite.
    ///
    /// The relay URL must be `wss://`. Use [`HouseholdInvite::mint_with_policy`] for a
    /// loopback relay in development or a self-hosted test rig.
    ///
    /// # Security invariant: an invite may only ever enrol a Kid or a Guest
    ///
    /// `Admin` and `Member` are rejected outright, and [`HouseholdInvite::verify`] rejects
    /// them again on the way back in. The reason is that an invite is a *bearer* credential
    /// that travels through a QR code, a chat message or a camera roll: it can be copied,
    /// screenshotted and forwarded without the issuer noticing. A role that can re-grant
    /// household access (`Admin`) or read the whole tree (`Member`) must never be reachable
    /// that way, so a household admin has to delegate those roles in person, from an already
    /// authenticated session.
    ///
    /// The invite is fully verified before it is returned, so `mint` can never hand back an
    /// invite that [`HouseholdInvite::verify`] would later reject.
    ///
    /// The role is additionally run through the *same* room and expiry validation
    /// [`compile_role`](crate::household::compile_role) performs, so an invite can never
    /// carry a role that would only be refused at redemption time.
    ///
    /// # Errors
    ///
    /// [`RelayError::Invite`] when the role is not invitable, when the role's rooms or guest
    /// expiry would not compile, when `ttl` is not in `(0, MAX_INVITE_TTL]`, when the OS CSPRNG
    /// is unavailable, when `now + ttl` overflows, or when the resulting invite fails
    /// verification (for example a `relay_url` that is not a `wss://` base URL).
    pub fn mint(
        keypair: &HubKeypair,
        relay_url: &str,
        role: HouseholdRole,
        issued_by: PrincipalId,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Self, RelayError> {
        Self::mint_with_policy(keypair, relay_url, false, role, issued_by, ttl, now)
    }

    /// Mints and signs a new invite, optionally permitting a loopback `ws://` relay URL.
    ///
    /// `allow_loopback_ws` is the same policy flag [`wire::validate_relay_url`] takes: it
    /// permits `ws://` **only** for a strictly loopback host. A remote relay always has to be
    /// `wss://`, whatever this flag says.
    ///
    /// # Errors
    ///
    /// Everything [`HouseholdInvite::mint`] can return.
    pub fn mint_with_policy(
        keypair: &HubKeypair,
        relay_url: &str,
        allow_loopback_ws: bool,
        role: HouseholdRole,
        issued_by: PrincipalId,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Self, RelayError> {
        if !role.is_invitable() {
            return Err(invite_error(
                "an invite may only enrol a kid or a guest role",
            ));
        }
        // Same validation `compile_role` runs, so a role that cannot compile is refused here
        // rather than at redemption time.
        validate_role_scope(&role, now)
            .map_err(|_| invite_error("invite role does not describe a valid room scope or expiry"))?;
        if ttl <= Duration::zero() {
            return Err(invite_error("invite ttl must be greater than zero"));
        }
        if ttl > MAX_INVITE_TTL {
            return Err(invite_error(format!(
                "invite ttl exceeds the maximum of {} days",
                MAX_INVITE_TTL.num_days()
            )));
        }

        let mut invite_secret = [0u8; INVITE_SECRET_LEN];
        getrandom::fill(&mut invite_secret)
            .map_err(|_| invite_error("the OS random number generator is unavailable"))?;

        // checked_add_signed instead of `now + ttl`: an absurd `now` from a caller must
        // produce an error, never a panic.
        let expires_at = now
            .checked_add_signed(ttl)
            .ok_or_else(|| invite_error("invite expiry overflows the representable range"))?;

        let mut invite = Self {
            invite_id: Uuid::now_v7(),
            version: INVITE_VERSION,
            hub_id: keypair.hub_id().to_string(),
            hub_public_key: keypair.ed25519_public_key(),
            hub_noise_pubkey: keypair.x25519_public_key(),
            relay_url: relay_url.to_string(),
            role,
            issued_by,
            issued_at: now,
            expires_at,
            invite_secret,
            signature: String::new(),
        };

        let payload = invite.signing_payload()?;
        invite.signature = wire::encode_b64(&keypair.sign(&payload));
        invite.verify_with_policy(allow_loopback_ws)?;
        Ok(invite)
    }

    /// The exact bytes signed by the hub identity key.
    ///
    /// The payload is [`INVITE_SIGNING_DOMAIN`] followed by the deterministic JSON encoding
    /// of every field except `signature`. Field order is fixed by this struct's declaration
    /// order, and both the signer ([`HouseholdInvite::mint`]) and the verifier
    /// ([`HouseholdInvite::verify`]) call this same function, so the encoding is deterministic
    /// without depending on a canonical-JSON library. The domain prefix keeps an invite
    /// signature from ever being confused with a hub registration or ticket signature.
    ///
    /// # Errors
    ///
    /// [`RelayError::Serialization`] if the payload cannot be encoded, which cannot happen
    /// for the field types used here but is still surfaced rather than unwrapped.
    pub fn signing_payload(&self) -> Result<Vec<u8>, RelayError> {
        let payload = InviteSigningPayload {
            version: self.version,
            invite_id: self.invite_id,
            hub_id: &self.hub_id,
            hub_public_key: &self.hub_public_key,
            hub_noise_pubkey: &self.hub_noise_pubkey,
            relay_url: &self.relay_url,
            role: &self.role,
            issued_by: &self.issued_by,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            invite_secret: &self.invite_secret,
        };
        let encoded = serde_json::to_vec(&payload).map_err(RelayError::serialization)?;
        let mut out = Vec::with_capacity(INVITE_SIGNING_DOMAIN.len() + encoded.len());
        out.extend_from_slice(INVITE_SIGNING_DOMAIN);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Full structural and cryptographic self-check, requiring `wss://`. Fails closed.
    ///
    /// See [`HouseholdInvite::verify_with_policy`] for the checks.
    ///
    /// # Errors
    ///
    /// [`RelayError::Invite`] for every failure.
    pub fn verify(&self) -> Result<(), RelayError> {
        self.verify_with_policy(false)
    }

    /// Full structural and cryptographic self-check. Fails closed.
    ///
    /// Every check below is load-bearing:
    ///
    /// 1. `version` — a future payload layout must not be interpreted by this build.
    /// 2. `hub_id` shape and `hub_id == base64url(SHA-256(hub_public_key))` — the routing
    ///    slot must belong to the signing identity, otherwise a relay could be tricked into
    ///    routing a client to a slot the pinned key does not own.
    /// 3. `hub_noise_pubkey` is not all zero, which would mean a broken CSPRNG rather than a
    ///    real key, and would make the Noise handshake unauthenticated.
    /// 4. `relay_url` — must pass [`wire::validate_relay_url`]: `wss://`, or `ws://` for a
    ///    strictly loopback host when `allow_loopback_ws` is set, with no query or fragment
    ///    and within [`wire::MAX_RELAY_URL_LEN`]. It is inside the signed payload, so it
    ///    cannot be repointed in transit; this check only keeps a malformed or plaintext
    ///    value from being minted.
    /// 5. lifetime — `expires_at > issued_at` and at most [`MAX_INVITE_TTL`]. A signature
    ///    alone cannot bound a bearer credential's lifetime if the issuer is careless.
    /// 6. `invite_secret` — an all-zero secret means a broken CSPRNG, never a real invite.
    /// 7. `role` — `Admin` / `Member` are refused again here, so a hand-built payload that
    ///    somehow carries a valid signature still cannot enrol a privileged role.
    /// 8. signature — decoded to exactly 64 bytes and verified strictly against the pinned hub
    ///    key over the canonical signing payload.
    ///
    /// # Errors
    ///
    /// [`RelayError::Invite`] for every failure.
    pub fn verify_with_policy(&self, allow_loopback_ws: bool) -> Result<(), RelayError> {
        if self.version != INVITE_VERSION {
            return Err(invite_error(format!(
                "unsupported invite version {}",
                self.version
            )));
        }

        // The hub id is only ever used as an opaque routing tag, but it still has to be a
        // well-formed one so it can never carry a delimiter into a URL or a routing table.
        wire::validate_hub_id(&self.hub_id)
            .map_err(|_| invite_error("hub id is not a valid routing identifier"))?;
        if self.hub_id != wire::hub_id_from_public_key(&self.hub_public_key) {
            return Err(invite_error(
                "hub id does not belong to the invite's hub public key",
            ));
        }
        if self.hub_noise_pubkey.iter().all(|byte| *byte == 0) {
            return Err(invite_error("invite hub noise public key is all zero"));
        }

        wire::validate_relay_url(&self.relay_url, allow_loopback_ws)
            .map_err(|_| invite_error("invite relay URL is not an acceptable relay URL"))?;

        if self.expires_at <= self.issued_at {
            return Err(invite_error("invite must expire after it was issued"));
        }
        // signed_duration_since cannot overflow the way a manual `expires_at - issued_at`
        // would, and a negative span was already rejected above.
        if self.expires_at.signed_duration_since(self.issued_at) > MAX_INVITE_TTL {
            return Err(invite_error("invite lifetime exceeds the maximum"));
        }

        if self.invite_secret.iter().all(|byte| *byte == 0) {
            return Err(invite_error("invite secret is all zero"));
        }

        if !self.role.is_invitable() {
            return Err(invite_error(
                "an invite may only enrol a kid or a guest role",
            ));
        }
        let rooms = self.role.rooms();
        if rooms.len() > MAX_INVITE_ROOMS {
            return Err(invite_error(format!(
                "an invite may name at most {MAX_INVITE_ROOMS} rooms"
            )));
        }
        if rooms.iter().any(|room| room.len() > MAX_INVITE_ROOM_LEN) {
            return Err(invite_error(format!(
                "an invite room may be at most {MAX_INVITE_ROOM_LEN} bytes"
            )));
        }

        let signature_bytes = wire::decode_b64(&self.signature)
            .map_err(|_| invite_error("invite signature is not valid base64url"))?;
        let signature: [u8; SIGNATURE_LEN] = signature_bytes
            .try_into()
            .map_err(|_| invite_error("invite signature is not 64 bytes"))?;

        let payload = self.signing_payload()?;
        // The inner reason is deliberately dropped: it is a cryptographic failure and adds
        // nothing an operator can act on, while risking key-adjacent detail in a log line.
        verify_ed25519_signature(&self.hub_public_key, &payload, &signature)
            .map_err(|_| invite_error("invite signature did not verify"))?;
        Ok(())
    }

    /// Renders `totem://join?v=2&i=<base64url(json)>`, requiring `wss://`.
    ///
    /// The invite is verified first, so this crate never emits a URI for an invite that
    /// could not be redeemed.
    ///
    /// # Errors
    ///
    /// [`RelayError::Invite`] if the invite does not verify, [`RelayError::Serialization`]
    /// if it cannot be encoded, and [`RelayError::FrameTooLarge`] if the URI would exceed
    /// [`MAX_JOIN_URI_LEN`].
    pub fn to_join_uri(&self) -> Result<String, RelayError> {
        self.to_join_uri_with_policy(false)
    }

    /// Renders a join URI under an explicit loopback policy.
    ///
    /// # Errors
    ///
    /// Everything [`HouseholdInvite::to_join_uri`] can return.
    pub fn to_join_uri_with_policy(&self, allow_loopback_ws: bool) -> Result<String, RelayError> {
        self.verify_with_policy(allow_loopback_ws)?;
        let json = serde_json::to_vec(self).map_err(RelayError::serialization)?;
        let encoded = wire::encode_b64(&json);
        let prefix = join_uri_prefix();
        let uri = format!("{prefix}{QUERY_VERSION}={INVITE_VERSION}&{QUERY_INVITE}={encoded}");
        if uri.len() > MAX_JOIN_URI_LEN {
            return Err(RelayError::FrameTooLarge {
                actual: uri.len(),
                limit: MAX_JOIN_URI_LEN,
            });
        }
        Ok(uri)
    }

    /// The string to encode into a QR code.
    ///
    /// Identical to [`HouseholdInvite::to_join_uri`] but additionally enforces
    /// [`MAX_QR_PAYLOAD_BYTES`], because an over-long payload is not a scanner problem, it is
    /// an invitation to smuggle unbounded attacker-influenced text into a device.
    ///
    /// # Errors
    ///
    /// [`RelayError::FrameTooLarge`] when the URI exceeds [`MAX_QR_PAYLOAD_BYTES`], plus
    /// everything [`HouseholdInvite::to_join_uri`] can return.
    pub fn to_qr_payload(&self) -> Result<String, RelayError> {
        let uri = self.to_join_uri()?;
        if uri.len() > MAX_QR_PAYLOAD_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: uri.len(),
                limit: MAX_QR_PAYLOAD_BYTES,
            });
        }
        Ok(uri)
    }

    /// Parses and verifies a join URI, requiring `wss://`.
    ///
    /// The scheme, the host, the version and exactly one `i` parameter are all required, and
    /// any other parameter is a hard error: a join URI is a security boundary, not a place
    /// for a proxy to append its own tracking parameters. The decoded invite is verified
    /// before it is returned, so a caller can never hold an unverified invite.
    ///
    /// # Errors
    ///
    /// [`RelayError::FrameTooLarge`] for an over-long URI and [`RelayError::Invite`] for
    /// everything else.
    pub fn from_join_uri(uri: &str) -> Result<Self, RelayError> {
        Self::from_join_uri_with_policy(uri, false)
    }

    /// Parses and verifies a join URI under an explicit loopback policy.
    ///
    /// # Errors
    ///
    /// Everything [`HouseholdInvite::from_join_uri`] can return.
    pub fn from_join_uri_with_policy(
        uri: &str,
        allow_loopback_ws: bool,
    ) -> Result<Self, RelayError> {
        if uri.len() > MAX_JOIN_URI_LEN {
            return Err(RelayError::FrameTooLarge {
                actual: uri.len(),
                limit: MAX_JOIN_URI_LEN,
            });
        }
        let prefix = join_uri_prefix();
        let query = uri
            .strip_prefix(prefix.as_str())
            .ok_or_else(|| invite_error("a join URI must start with totem://join?"))?;
        if query.contains('#') {
            return Err(invite_error("a join URI must not contain a fragment"));
        }

        let mut version: Option<&str> = None;
        let mut payload: Option<&str> = None;
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                return Err(invite_error("malformed join URI parameter"));
            };
            match key {
                QUERY_VERSION => {
                    if version.is_some() {
                        return Err(invite_error("duplicate join URI version parameter"));
                    }
                    version = Some(value);
                }
                QUERY_INVITE => {
                    if payload.is_some() {
                        return Err(invite_error("duplicate join URI invite parameter"));
                    }
                    payload = Some(value);
                }
                other => {
                    return Err(invite_error(format!(
                        "unexpected join URI parameter '{other}'"
                    )))
                }
            }
        }

        let expected_version = INVITE_VERSION.to_string();
        match version {
            Some(value) if value == expected_version => {}
            Some(_) => return Err(invite_error("unsupported join URI version")),
            None => return Err(invite_error("join URI is missing its version parameter")),
        }

        let payload = payload.ok_or_else(|| invite_error("join URI is missing its invite"))?;
        if payload.is_empty() {
            return Err(invite_error("join URI carries an empty invite"));
        }

        let json = wire::decode_b64(payload)
            .map_err(|_| invite_error("join URI invite is not valid base64url"))?;
        let invite: Self = serde_json::from_slice(&json)
            .map_err(|_| invite_error("join URI invite is not a valid invite payload"))?;
        invite.verify_with_policy(allow_loopback_ws)?;
        Ok(invite)
    }

    /// Returns `true` when `now` is at or past the invite's expiry.
    ///
    /// The comparison is `>=` so an invite is dead on the exact instant it expires.
    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    /// The redemption secret as base64url without padding.
    ///
    /// The returned string is credential material: it must never be logged or put in an
    /// error message.
    #[must_use]
    pub fn invite_secret_b64(&self) -> String {
        wire::encode_b64(&self.invite_secret)
    }

    /// The hub's Noise static X25519 public key, which the enrolling device pins for the
    /// Noise XK handshake.
    #[must_use]
    pub fn hub_noise_pubkey(&self) -> [u8; 32] {
        self.hub_noise_pubkey
    }

    /// The six-digit confirmation code an admin and the new device compare out of band.
    ///
    /// See [`derive_confirmation_code`].
    #[must_use]
    pub fn confirmation_code(&self, device_pubkey: &DevicePublicKey) -> String {
        crypto_confirmation_code(&self.invite_secret, device_pubkey, &self.hub_noise_pubkey)
    }
}

/// Derives a six-digit confirmation code (`XXX-XXX`) for out-of-band admin confirmation.
///
/// The code binds the invite's single-use secret, the enrolling device's public key and the
/// hub's Noise static public key, so an admin who compares the code their hub shows with the
/// code the new device shows has confirmed that the device holding the invite is the device
/// about to be enrolled. That is what stops a leaked QR code from being redeemed by somebody
/// else's phone.
///
/// The derivation is HKDF-SHA256, salted with the hub's Noise public key and bound to the
/// device key through the `info` string, reduced to six decimal digits. It is a *human
/// comparison*, not a secret: six digits cannot resist an attacker who can already read the
/// invite, and the code is never used as a credential.
///
/// The output is stable: the same three inputs always produce the same code, so the hub and
/// the device can each compute it independently.
#[must_use]
pub fn derive_confirmation_code(
    invite_secret: &[u8; KEY_LEN],
    device_pubkey: &DevicePublicKey,
    hub_noise_pubkey: &[u8; KEY_LEN],
) -> String {
    crypto_confirmation_code(invite_secret, device_pubkey, hub_noise_pubkey)
}

/// The HKDF `info` string a confirmation code is derived under.
///
/// Exposed so a caller can reproduce the derivation in a test or an audit without this
/// module's internals.
#[must_use]
pub fn confirmation_code_info(
    device_pubkey: &DevicePublicKey,
    hub_noise_pubkey: &[u8; KEY_LEN],
) -> Vec<u8> {
    let mut info = Vec::with_capacity(CONFIRMATION_CODE_DOMAIN.len() + 2 * KEY_LEN);
    info.extend_from_slice(CONFIRMATION_CODE_DOMAIN);
    info.extend_from_slice(device_pubkey.as_bytes());
    info.extend_from_slice(hub_noise_pubkey);
    info
}

/// The HKDF instance a confirmation code is derived from.
///
/// Kept next to [`derive_confirmation_code`] so the salt and the `info` binding live in one
/// place and cannot drift apart.
#[must_use]
pub fn confirmation_code_hkdf(
    invite_secret: &[u8; KEY_LEN],
    hub_noise_pubkey: &[u8; KEY_LEN],
) -> Hkdf<Sha256> {
    Hkdf::<Sha256>::new(Some(hub_noise_pubkey), invite_secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DeviceKeypair;

    const RELAY_URL: &str = "wss://relay.example.invalid";

    fn keypair() -> HubKeypair {
        HubKeypair::generate().expect("test hub keypair")
    }

    fn device() -> DeviceKeypair {
        DeviceKeypair::generate().expect("test device keypair")
    }

    fn kid_role() -> HouseholdRole {
        HouseholdRole::Kid {
            rooms: vec!["/zones/alpha".to_string()],
        }
    }

    fn guest_role(now: DateTime<Utc>) -> HouseholdRole {
        HouseholdRole::Guest {
            rooms: vec!["/zones/beta".to_string()],
            expires_at: now + Duration::days(1),
        }
    }

    fn issuer() -> PrincipalId {
        PrincipalId::new("/principals/admin-1").expect("static test principal is valid")
    }

    fn sample() -> HouseholdInvite {
        HouseholdInvite::mint(
            &keypair(),
            RELAY_URL,
            kid_role(),
            issuer(),
            Duration::hours(1),
            Utc::now(),
        )
        .expect("minting a kid invite succeeds")
    }

    /// Re-signs a mutated invite with `hub`, so a test can prove that a *structural*
    /// check — and not merely the signature — rejects the mutation.
    fn resign(hub: &HubKeypair, invite: &mut HouseholdInvite) {
        let payload = invite.signing_payload().expect("signing payload encodes");
        invite.signature = wire::encode_b64(&hub.sign(&payload));
    }

    fn encode_payload(invite: &HouseholdInvite) -> String {
        let json = serde_json::to_vec(invite).expect("invite serializes");
        format!(
            "totem://join?v={INVITE_VERSION}&i={}",
            wire::encode_b64(&json)
        )
    }

    #[test]
    fn mint_verify_and_uri_round_trip() {
        let hub = keypair();
        let invite = HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            kid_role(),
            issuer(),
            Duration::hours(1),
            Utc::now(),
        )
        .expect("mints");
        invite.verify().expect("a freshly minted invite verifies");
        assert_eq!(invite.version, INVITE_VERSION);
        assert_eq!(
            invite.hub_id,
            wire::hub_id_from_public_key(&invite.hub_public_key)
        );
        assert_eq!(invite.hub_public_key, hub.ed25519_public_key());
        assert_eq!(invite.hub_noise_pubkey, hub.x25519_public_key());
        assert_eq!(invite.hub_noise_pubkey(), hub.x25519_public_key());
        assert!(!invite.invite_secret.iter().all(|b| *b == 0));

        let uri = invite.to_join_uri().expect("join URI renders");
        assert!(uri.starts_with("totem://join?v=2&i="));
        let parsed = HouseholdInvite::from_join_uri(&uri).expect("join URI parses");
        assert_eq!(parsed, invite);

        let qr = invite
            .to_qr_payload()
            .expect("a short invite fits a QR code");
        assert_eq!(qr, uri);
        assert!(qr.len() <= MAX_QR_PAYLOAD_BYTES);
    }

    #[test]
    fn the_hub_noise_key_cannot_open_a_session_on_its_own() {
        // The invite publishes the hub's Noise static key. It must be useless without an
        // enrolled device key: a Noise XK initiator still has to present a static key the hub
        // recognises, and the relay still has to be handed a ticket the hub signed.
        let hub = keypair();
        let invite = HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            kid_role(),
            issuer(),
            Duration::hours(1),
            Utc::now(),
        )
        .expect("mints");

        // An arbitrary device — one the hub never enrolled — can start a handshake, because
        // message 1 needs nothing but the hub's public key...
        let stranger = device();
        let mut initiator = crate::crypto::NoiseInitiator::new(&invite.hub_noise_pubkey, &stranger)
            .expect("initiator");
        let mut responder = crate::crypto::NoiseResponder::new(hub.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        responder.read_message_1(&message_1).expect("read message 1");
        let message_2 = responder.write_message_2().expect("message 2");
        initiator.read_message_2(&message_2).expect("read message 2");
        let message_3 = initiator.write_message_3().expect("message 3");
        // ...and the hub learns exactly which key it is talking to, so it can refuse.
        let authenticated = responder.read_message_3(&message_3).expect("read message 3");
        assert_eq!(authenticated, stranger.public_key());
        assert_ne!(authenticated, device().public_key());
    }

    #[test]
    fn mint_rejects_privileged_roles_and_bad_ttls() {
        let hub = keypair();
        let now = Utc::now();
        for role in [HouseholdRole::Admin, HouseholdRole::Member] {
            let err =
                HouseholdInvite::mint(&hub, RELAY_URL, role, issuer(), Duration::hours(1), now);
            assert!(matches!(err, Err(RelayError::Invite(_))));
        }

        assert!(HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            kid_role(),
            issuer(),
            Duration::zero(),
            now
        )
        .is_err());
        assert!(HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            kid_role(),
            issuer(),
            Duration::seconds(-1),
            now
        )
        .is_err());
        assert!(HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            kid_role(),
            issuer(),
            MAX_INVITE_TTL + Duration::seconds(1),
            now
        )
        .is_err());
        // A relay URL that is not a websocket base URL is refused at mint time.
        assert!(HouseholdInvite::mint(
            &hub,
            "https://relay.example.invalid",
            kid_role(),
            issuer(),
            Duration::hours(1),
            now
        )
        .is_err());
        // A guest role is invitable.
        assert!(HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            guest_role(now),
            issuer(),
            Duration::hours(1),
            now
        )
        .is_ok());
    }

    #[test]
    fn a_plaintext_remote_relay_url_is_refused() {
        let hub = keypair();
        let now = Utc::now();
        // `ws://` off loopback can never be minted, with or without the policy flag.
        for allow in [false, true] {
            assert!(HouseholdInvite::mint_with_policy(
                &hub,
                "ws://relay.example.invalid",
                allow,
                kid_role(),
                issuer(),
                Duration::hours(1),
                now
            )
            .is_err());
        }
        // A loopback `ws://` relay needs the flag.
        assert!(HouseholdInvite::mint(
            &hub,
            "ws://127.0.0.1:9001",
            kid_role(),
            issuer(),
            Duration::hours(1),
            now
        )
        .is_err());
        let loopback = HouseholdInvite::mint_with_policy(
            &hub,
            "ws://127.0.0.1:9001",
            true,
            kid_role(),
            issuer(),
            Duration::hours(1),
            now,
        )
        .expect("a loopback relay mints with the policy flag");
        assert!(loopback.verify().is_err(), "strict verification refuses ws");
        assert!(loopback.verify_with_policy(true).is_ok());
        assert!(loopback.to_join_uri().is_err());
        assert!(loopback.to_join_uri_with_policy(true).is_ok());
        assert!(HouseholdInvite::from_join_uri(&loopback.to_join_uri_with_policy(true).unwrap())
            .is_err());
        assert!(HouseholdInvite::from_join_uri_with_policy(
            &loopback.to_join_uri_with_policy(true).unwrap(),
            true
        )
        .is_ok());
    }

    #[test]
    fn verify_rejects_tampering_even_when_resigned() {
        let hub = keypair();
        let now = Utc::now();

        // Role escalation: a guest invite turned into an admin one.
        let mut invite = HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            guest_role(now),
            issuer(),
            Duration::hours(1),
            now,
        )
        .expect("guest invite mints");
        invite.role = HouseholdRole::Admin;
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // A role swap that stays invitable is caught by the signature, not by a shape check.
        let mut invite = sample();
        invite.role = HouseholdRole::Kid {
            rooms: vec!["/zones/beta".to_string()],
        };
        assert!(invite.verify().is_err());

        // Extended lifetime: the expiry is inside the signed bytes, so an attacker who
        // rewrites it cannot re-sign it.
        let mut invite = sample();
        invite.expires_at += Duration::days(3);
        assert!(invite.verify().is_err());

        // Lifetime longer than the maximum, with a valid signature.
        let mut invite = sample();
        invite.expires_at = invite.issued_at + MAX_INVITE_TTL + Duration::seconds(1);
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // Repointed relay URL: it is inside the signed payload, so an attacker who changes it
        // in transit cannot produce a signature the pinned hub key accepts.
        let mut invite = sample();
        invite.relay_url = "wss://attacker.example.invalid".to_string();
        assert!(invite.verify().is_err());

        // A relay URL with a query string can never be minted or accepted.
        let mut invite = sample();
        invite.relay_url = "wss://relay.example.invalid?x=1".to_string();
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // A plaintext relay URL is refused even with a valid signature.
        let mut invite = sample();
        invite.relay_url = "ws://relay.example.invalid".to_string();
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());
        assert!(invite.verify_with_policy(true).is_err());

        // Swapped identity key: the routing slot no longer belongs to the signing key.
        let mut invite = sample();
        invite.hub_public_key = keypair().ed25519_public_key();
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // Swapped Noise key: the signature covers it, so this fails even though the key is
        // only used for the handshake.
        let mut invite = sample();
        invite.hub_noise_pubkey = keypair().x25519_public_key();
        assert!(invite.verify().is_err());
        let mut invite = sample();
        invite.hub_noise_pubkey = [0u8; 32];
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // A hub id that does not match the key.
        let mut invite = sample();
        invite.hub_id = wire::hub_id_from_public_key(&keypair().ed25519_public_key());
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // An all-zero secret means a broken CSPRNG.
        let mut invite = sample();
        invite.invite_secret = [0u8; INVITE_SECRET_LEN];
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // A wrong version.
        let mut invite = sample();
        invite.version = INVITE_VERSION + 1;
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());

        // A malformed hub id.
        let mut invite = sample();
        invite.hub_id = "not-a-hub-id".to_string();
        resign(&hub, &mut invite);
        assert!(invite.verify().is_err());
    }

    #[test]
    fn verify_rejects_a_signature_from_another_identity() {
        let hub = keypair();
        let other = keypair();
        let mut invite = sample();
        let payload = invite.signing_payload().expect("signing payload encodes");
        invite.signature = wire::encode_b64(&other.sign(&payload));
        assert!(invite.verify().is_err());

        // A signature of the wrong length is refused before any curve arithmetic.
        let mut invite = sample();
        invite.signature = wire::encode_b64(&[7u8; 32]);
        assert!(invite.verify().is_err());

        // A signature that is not base64url at all.
        let mut invite = sample();
        invite.signature = "!!!not base64!!!".to_string();
        assert!(invite.verify().is_err());

        // And the untouched invite from `hub` still verifies.
        let invite = HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            kid_role(),
            issuer(),
            Duration::hours(1),
            Utc::now(),
        )
        .expect("invite mints");
        assert!(invite.verify().is_ok());
    }

    #[test]
    fn from_join_uri_rejects_everything_but_a_valid_invite() {
        let invite = sample();
        let good = invite.to_join_uri().expect("join URI renders");
        assert!(HouseholdInvite::from_join_uri(&good).is_ok());

        // Wrong scheme.
        let bad = good.replacen("totem://", "https://", 1);
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        // Wrong host.
        let bad = good.replacen("://join?", "://invite?", 1);
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        // Missing `i`.
        assert!(HouseholdInvite::from_join_uri("totem://join?v=2").is_err());
        // Duplicate `i`.
        let payload = good.rsplit_once("i=").expect("payload parameter").1;
        let duplicated = format!("totem://join?v=2&i={payload}&i={payload}");
        assert!(HouseholdInvite::from_join_uri(&duplicated).is_err());
        // Wrong version, including the version this build replaced.
        let bad = good.replacen("v=2", "v=3", 1);
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        let bad = good.replacen("v=2", "v=1", 1);
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        // Missing version.
        let bad = good.replacen("v=2&", "", 1);
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        // Unknown parameter.
        let bad = format!("{good}&x=1");
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        // Fragment.
        let bad = format!("{good}#frag");
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        // Non-base64 payload.
        assert!(HouseholdInvite::from_join_uri("totem://join?v=2&i=!!!!").is_err());
        // Base64 that is not JSON.
        let not_json = wire::encode_b64(b"definitely not json");
        let bad = format!("totem://join?v=2&i={not_json}");
        assert!(HouseholdInvite::from_join_uri(&bad).is_err());
        // Oversized URI.
        let huge = format!("totem://join?v=2&i={}", "a".repeat(MAX_JOIN_URI_LEN));
        assert!(matches!(
            HouseholdInvite::from_join_uri(&huge),
            Err(RelayError::FrameTooLarge { .. })
        ));

        // A structurally perfect payload whose signature does not verify.
        let mut tampered = invite.clone();
        tampered.role = HouseholdRole::Kid {
            rooms: vec!["/zones/gamma".to_string()],
        };
        assert!(HouseholdInvite::from_join_uri(&encode_payload(&tampered)).is_err());

        // An admin payload, even with a signature from the right key, is refused.
        let hub = keypair();
        let mut admin_invite = HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            kid_role(),
            issuer(),
            Duration::hours(1),
            Utc::now(),
        )
        .expect("kid invite mints");
        admin_invite.role = HouseholdRole::Admin;
        resign(&hub, &mut admin_invite);
        assert!(HouseholdInvite::from_join_uri(&encode_payload(&admin_invite)).is_err());
    }

    #[test]
    fn a_version_one_invite_is_refused_rather_than_reinterpreted() {
        // A version-1 payload has no `hub_noise_pubkey` and was signed under a different
        // domain prefix, so it must not be accepted by this build.
        let mut invite = sample();
        invite.version = 1;
        resign(&keypair(), &mut invite);
        assert!(invite.verify().is_err());
        assert!(HouseholdInvite::from_join_uri(&encode_payload(&invite)).is_err());
    }

    #[test]
    fn to_qr_payload_enforces_the_qr_bound() {
        // A relay URL that is legal (within MAX_RELAY_URL_LEN) but long enough to push the
        // encoded invite past the QR bound.
        let long_url = format!("wss://relay.example.invalid/{}", "p".repeat(1800));
        assert!(long_url.len() <= wire::MAX_RELAY_URL_LEN);
        let invite = HouseholdInvite::mint(
            &keypair(),
            &long_url,
            kid_role(),
            issuer(),
            Duration::hours(1),
            Utc::now(),
        )
        .expect("a long but legal relay URL still mints");

        let uri = invite.to_join_uri().expect("join URI renders");
        assert!(uri.len() > MAX_QR_PAYLOAD_BYTES);
        assert!(matches!(
            invite.to_qr_payload(),
            Err(RelayError::FrameTooLarge { limit, .. }) if limit == MAX_QR_PAYLOAD_BYTES
        ));
    }

    #[test]
    fn debug_redacts_the_secret_and_signature() {
        let invite = sample();
        let rendered = format!("{invite:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&invite.invite_secret_b64()));
        assert!(!rendered.contains(&invite.signature));
        // The public routing fields stay visible: an operator still needs them.
        assert!(rendered.contains(&invite.hub_id));
    }

    #[test]
    fn is_expired_is_inclusive() {
        let invite = sample();
        assert!(!invite.is_expired(invite.expires_at - Duration::seconds(1)));
        assert!(invite.is_expired(invite.expires_at));
        assert!(invite.is_expired(invite.expires_at + Duration::seconds(1)));
    }

    #[test]
    fn invite_secret_b64_is_the_base64url_of_the_secret() {
        let invite = sample();
        assert_eq!(
            invite.invite_secret_b64(),
            wire::encode_b64(&invite.invite_secret)
        );
        assert_eq!(invite.invite_secret_b64().len(), 43);
    }

    #[test]
    fn an_invite_with_too_many_rooms_is_refused() {
        let hub = keypair();
        let rooms: Vec<String> = (0..=MAX_INVITE_ROOMS)
            .map(|i| format!("/zones/room-{i}"))
            .collect();
        let role = HouseholdRole::Kid { rooms };
        assert!(HouseholdInvite::mint(
            &hub,
            RELAY_URL,
            role,
            issuer(),
            Duration::hours(1),
            Utc::now()
        )
        .is_err());
    }

    #[test]
    fn the_confirmation_code_binds_the_invite_the_device_and_the_hub() {
        let invite = sample();
        let enrolling = device();
        let code = invite.confirmation_code(&enrolling.public_key());
        assert_eq!(code.len(), 7);
        assert_eq!(code.as_bytes()[3], b'-');
        assert!(code.chars().all(|c| c.is_ascii_digit() || c == '-'));

        // The hub and the device compute the same code from the same three inputs.
        assert_eq!(
            code,
            derive_confirmation_code(
                &invite.invite_secret,
                &enrolling.public_key(),
                &invite.hub_noise_pubkey
            )
        );
        // A different device gets a different code, which is the whole point: an admin
        // comparing codes will see that the wrong phone is redeeming the invite.
        assert_ne!(code, invite.confirmation_code(&device().public_key()));
        // So does a different invite, and so does a different hub.
        assert_ne!(code, sample().confirmation_code(&enrolling.public_key()));
        assert_ne!(
            code,
            derive_confirmation_code(
                &invite.invite_secret,
                &enrolling.public_key(),
                &keypair().x25519_public_key()
            )
        );

        // The exported derivation helpers agree with the code.
        let hkdf = confirmation_code_hkdf(&invite.invite_secret, &invite.hub_noise_pubkey);
        let info = confirmation_code_info(&enrolling.public_key(), &invite.hub_noise_pubkey);
        let mut bytes = [0u8; 8];
        hkdf.expand(&info, &mut bytes).expect("8-byte expansion");
        let value = u64::from_be_bytes(bytes) % 1_000_000;
        assert_eq!(code, format!("{:03}-{:03}", value / 1000, value % 1000));
    }
}
