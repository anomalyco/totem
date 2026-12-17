//! The home hub side of the end-to-end encrypted relay tunnel.
//!
//! # Off by default
//!
//! **A Wrath hub does not reach the internet unless its owner says so.** The relay tunnel is
//! opt-in: [`HubTunnelConfig::enabled`] is `false` in [`HubTunnelConfig::default`], and both
//! [`HubTunnelConfig::validate`] and [`connect`] fail closed with [`RelayError::Config`] — before
//! any socket is opened — while it is `false`. Out of the box a hub opens no public listener,
//! performs no UPnP or port forwarding, and dials **no** relay. Everything in this module —
//! proof of possession, admission tickets, Noise XK, per-IP/admission/keepalive hardening on the
//! relay — applies to a tunnel the owner explicitly enabled.
//!
//! LAN-only does not mean unauthenticated: a request that arrives over the LAN still carries a
//! capability token and is still checked against the `wrath-core` grant table by `wrath-server`.
//! Turning remote access off never turns authentication off.
//!
//! The hub dials **out** to the relay rendezvous server, so a household never has to open a
//! router port, forward a port or punch a hole in its firewall. Once the outbound WebSocket is
//! up the hub:
//!
//! 1. proves possession of its Ed25519 identity key to the relay
//!    ([`crate::wire::RelayControl::HubHello`] -> [`crate::wire::RelayControl::HubChallenge`] ->
//!    [`crate::wire::RelayControl::HubRegister`] -> [`crate::wire::RelayControl::HubRegistered`]),
//! 2. accepts one E2EE session per admitted remote client
//!    ([`crate::wire::RelayControl::ClientJoined`]),
//! 3. completes a `Noise_XK_25519_ChaChaPoly_SHA256` handshake with it
//!    ([`crate::crypto::NoiseResponder`]) and checks that the device key proven inside Noise
//!    message 3 is one this household enrolled and one that may reach it remotely,
//! 4. and then acts as a **transparent byte pipe**: it forwards each tunneled HTTP request to
//!    the local `wrath-server` and streams the response — including a long-lived SSE response —
//!    back inside AEAD-sealed frames.
//!
//! # What authenticates a session
//!
//! Knowing the hub's Noise static key is worth nothing. That key is in every invite a household
//! has ever shared, so a past guest or anyone who photographed a QR code holds it. A session
//! additionally needs:
//!
//! * a ticket the hub's Ed25519 identity key signed, which the relay verifies before it
//!   allocates a slot at all; and
//! * an **enrolled device key**, proven inside Noise message 3, which is encrypted so the relay
//!   never learns which device connected.
//!
//! The hub checks three things about that device key, in this order: that it is the key the
//! relay's ticket named (`device_key.key_hash() == ClientJoined.device_key_hash`), that this
//! household has enrolled it ([`DeviceAuthenticator::is_device_enrolled`]), and that it may
//! reach the household remotely ([`DeviceAuthenticator::remote_allowed`]). Any failure ends the
//! session immediately with [`crate::wire::RelayControl::Evict`], which frees the relay's client
//! slot at once.
//!
//! # A credential-less session gets ten seconds, then it is evicted
//!
//! A client that completes Noise XK and then says nothing has proven a key but presented no
//! credential. [`HubTunnelConfig::first_request_timeout`] bounds how long that may last: once it
//! elapses without a request whose credential verified, the hub sends
//! [`crate::wire::RelayControl::Evict`] and tears the session down. Nothing resets that
//! deadline — not a ping, not a pong, not a relay-level keepalive (which the relay consumes and
//! never forwards) — and the periodic re-check never *passes* for a session that has presented
//! no credential at all.
//!
//! # Why the hub never interprets a payload
//!
//! The hub tunnel deliberately does **not** look inside a request beyond reading the
//! `Authorization` header it must hand to [`DeviceAuthenticator::check_credential`]. It does not
//! evaluate a grant, does not rewrite a URI, does not cache a response and does not parse a
//! body. Authorization stays exactly where it belongs — in `wrath-server` against the
//! `wrath-core` grant table — so the tunnel can never become a second, weaker authorization
//! surface.
//!
//! The one thing the hub does rewrite is the request's *provenance* headers, and it does so in
//! the safe direction only: every client-supplied `forwarded`, `x-forwarded-*`, `x-real-ip`,
//! `true-client-ip`, `cf-connecting-ip` and `x-wrath-*` header is stripped, `connection` is
//! dropped so a client cannot name the hub's own headers as hop-by-hop, and the hub then stamps
//! `X-Wrath-Transport: remote`, `X-Wrath-Auth: remote` and
//! `X-Wrath-Device-Key: <base64url device key>`. A relayed request therefore never looks like a
//! local one, and it can never claim to be.
//!
//! # Bounded by construction
//!
//! Every queue in this module has a small fixed capacity: the relay-bound frame outbox
//! ([`OUTBOUND_QUEUE`] slots in total, [`SESSION_OUTBOUND_QUEUE`] frames and
//! [`SESSION_OUTBOUND_BUDGET_BYTES`] bytes per session), each session's inbound frame queue
//! ([`SESSION_INBOUND_QUEUE`]) and the per-session stream-to-session message queue
//! ([`STREAM_MESSAGE_QUEUE`]). Live sessions are capped by a semaphore of `max_sessions`
//! permits and live streams per session by `max_streams_per_session`. A client that cannot keep
//! up has its frame dropped and its session reset rather than being allowed to stall the hub.
//!
//! # Backpressure, never collateral damage
//!
//! A full outbound queue applies **backpressure to the one session that filled it** and nothing
//! else. A session task that cannot enqueue waits up to [`OUTBOUND_SEND_TIMEOUT`] and only then
//! ends *its own* session; no other session is torn down, no frame of another session is
//! dropped, and no queue is shared between sessions.
//!
//! # Fairness
//!
//! Each session owns a bounded queue inside the [`Outbox`], and the single writer task drains
//! them **round-robin**: the next frame is always taken from the session that has waited
//! longest, so a session that streams megabytes cannot starve another session that sends a
//! single frame. Frames of one session are still delivered strictly in order.
//!
//! # Single writer, single sealer
//!
//! The [`NoiseTransport`] of a session needs `&mut self` to seal, and AEAD nonces must be
//! strictly monotonic per direction. Every session task owns its transport and is the only thing
//! that seals. Per-stream tasks send plain [`TunnelMessage`]s to the session over a bounded
//! channel, the session task is the only thing that enqueues into the outbox, and one writer
//! task is the only thing that touches the WebSocket sink.
//!
//! # Keepalives and revocation are never hostage to the send path
//!
//! * **Liveness.** The relay resets a connection's idle deadline only on frames it forwards, so
//!   the writer task also emits a relay-level keepalive on the raw WebSocket every
//!   [`HubTunnelConfig::keepalive_interval`]. It is never sealed, carries no payload and is
//!   never forwarded, so the client never sees it — and it never counts as a credential.
//! * **Revocation.** A session blocked in `send_frame` reads no inbound frame and runs no
//!   re-check of its own, so the periodic check also runs in a task of its own
//!   (`run_gate_watcher`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tracing::{debug, warn};

use crate::crypto::{
    sign_hub_challenge_for_keyring, DevicePublicKey, HubKeyring, NoiseResponder, NoiseTransport,
};
use crate::error::RelayError;
use crate::household::HouseholdDirectory;
use crate::wire::{self, HttpRequestHead, NoiseHandshakeFrame, RelayControl, SessionId, TunnelMessage};
use wrath_core::{GrantEffect, GrantTable, StreamCapabilityToken};

/// Total number of relay-bound frames the outbox may hold across **all** sessions.
const OUTBOUND_QUEUE: usize = 128;

/// Largest number of relay-bound frames **one** session may have queued.
const SESSION_OUTBOUND_QUEUE: usize = 32;

/// Largest number of queued relay-bound **bytes** one session may hold.
const SESSION_OUTBOUND_BUDGET_BYTES: usize = 1024 * 1024;

/// How long a session waits for room in the outbox before giving up **on itself**.
const OUTBOUND_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a teardown path waits for room to queue an eviction notice.
///
/// Shorter than [`OUTBOUND_SEND_TIMEOUT`] on purpose: an eviction is best effort, and a
/// teardown must not stall for half a minute behind a wedged outbound path. The relay frees the
/// client's slot on its own idle deadline even if the notice never lands.
const EVICT_SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// Target size of the relay socket's write buffer.
const WS_WRITE_BUFFER_BYTES: usize = wire::MAX_FRAME_BYTES;

/// Hard cap on the relay socket's write buffer.
const WS_MAX_WRITE_BUFFER_BYTES: usize =
    WS_WRITE_BUFFER_BYTES + wire::MAX_RELAY_MESSAGE_BYTES + 1;

const _: () = assert!(WS_MAX_WRITE_BUFFER_BYTES > WS_WRITE_BUFFER_BYTES);
const _: () = assert!(SESSION_OUTBOUND_QUEUE <= OUTBOUND_QUEUE);
const _: () = assert!(SESSION_OUTBOUND_BUDGET_BYTES >= wire::MAX_RELAY_MESSAGE_BYTES);

/// Capacity of one session's inbound frame queue (frames forwarded by the relay).
const SESSION_INBOUND_QUEUE: usize = 32;

/// Capacity of the per-session channel that per-stream tasks use to hand response messages to
/// the session task (the only sealer).
const STREAM_MESSAGE_QUEUE: usize = 32;

/// Smallest accepted `gate_check_interval`.
const MIN_GATE_CHECK_INTERVAL: Duration = Duration::from_millis(50);

/// Largest accepted `gate_check_interval`.
const MAX_GATE_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// How long a per-stream task waits for room in the session queue before giving up.
///
/// It MUST be at least [`OUTBOUND_SEND_TIMEOUT`].
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(31);

const _: () = assert!(STREAM_SEND_TIMEOUT.as_secs() >= OUTBOUND_SEND_TIMEOUT.as_secs());

/// How many times a stream tries to hand its terminal reset to the session.
const RESET_DELIVERY_ATTEMPTS: usize = 2;

/// Smallest accepted `keepalive_interval`.
const MIN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// Largest accepted `keepalive_interval`.
const MAX_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How long the gate watcher waits for a session to end itself before aborting it.
const GATE_WATCHER_GRACE: Duration = Duration::from_millis(250);

/// How long `shutdown` / `wait` wait for the writer task to drain and close.
const WRITER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Reason sent to the relay when a session's credential stopped being live.
const REASON_CREDENTIAL_DEAD: &str = "session credential is no longer live";

/// Reason sent to the relay when a session finished Noise XK and never presented a credential.
const REASON_NO_CREDENTIAL: &str = "no authenticated request arrived in time";

/// Reason sent to the relay when a session was refused because the hub is at `max_sessions`.
///
/// Coarse on purpose: the refused peer must not learn the hub's capacity from the reason.
const REASON_TOO_MANY_SESSIONS: &str = "hub is not accepting another session";

/// Reason sent to the relay when the authenticated device key is not enrolled.
const REASON_DEVICE_NOT_ENROLLED: &str = "device key is not enrolled";

/// Reason sent to the relay when the authenticated device may not reach the household remotely.
const REASON_REMOTE_NOT_ALLOWED: &str = "device may not reach this household remotely";

/// Reason sent to the relay when the device key does not match the one the ticket named.
const REASON_DEVICE_MISMATCH: &str = "device key does not match the admitted ticket";

/// Reason sent to the relay when the Noise handshake ran out of time.
const REASON_HANDSHAKE_TIMEOUT: &str = "handshake deadline elapsed";

/// Reason sent to the relay when the Noise handshake failed.
const REASON_HANDSHAKE_FAILED: &str = "handshake failed";

/// Reason sent to a client when a local response head does not fit in a tunnel frame.
const REASON_HEAD_TOO_LARGE: &str = "response head too large";

/// Reason sent to a client when a request carries more than one `Authorization` header.
const REASON_DUPLICATE_AUTHORIZATION: &str = "more than one authorization header";

/// Reason sent to a client when a request names `authorization` in its `Connection` header.
const REASON_AUTHORIZATION_IN_CONNECTION: &str = "authorization named in the connection header";

/// Reason sent to a client when a stream's messages could not be queued for the session.
const REASON_SESSION_STALLED: &str = "session outbound queue stalled";

/// Reason sent to a client when the frames it sent overflowed the session's inbound queue.
const REASON_INBOUND_OVERFLOW: &str = "client inbound queue overflow";

/// The WebSocket stream type produced by `tokio_tungstenite::connect_async`.
type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// The write half of the relay connection.
type WsSink = futures_util::stream::SplitSink<WsStream, Message>;

/// The read half of the relay connection.
type WsSource = futures_util::stream::SplitStream<WsStream>;

/// The registry of live E2EE sessions, keyed by the relay-assigned [`SessionId`].
type SessionRegistry = Arc<Mutex<HashMap<SessionId, SessionHandle>>>;

// ---------------------------------------------------------------------------------------
// Per-request credential gate
// ---------------------------------------------------------------------------------------

/// Decides whether a tunneled credential is still live. Called per request and periodically.
///
/// The gate is the *only* authorization decision the tunnel makes, and it is deliberately
/// narrow: "may this session keep using the credential it presented". Everything else — what a
/// principal may read or write — is still decided by `wrath-server` against the `wrath-core`
/// grant table, so the tunnel cannot widen anyone's access.
///
/// An `Err` tears the whole E2EE session down, including every in-flight stream, so an
/// implementation must fail closed and must never place the credential (or any part of it) in
/// the error it returns.
pub trait SessionGate: Send + Sync + 'static {
    /// Checks one credential.
    ///
    /// `bearer` is the raw value of the tunneled `Authorization` header, or `None` when the
    /// request carried no such header.
    fn check(&self, bearer: Option<&str>) -> Result<(), RelayError>;
}

/// A gate that admits every credential. **This disables revocation entirely**: a revoked
/// member keeps their tunnelled session. Only for tests and for a hub that performs
/// authorisation entirely elsewhere.
///
/// It exists so that opting out is a visible, named choice. [`connect`] takes a
/// [`DeviceAuthenticator`] by value and never accepts "no authenticator", because a silently
/// absent check means a revoked household member keeps streaming events until they happen to
/// make another request.
pub struct PermissiveSessionGate;

impl SessionGate for PermissiveSessionGate {
    fn check(&self, _bearer: Option<&str>) -> Result<(), RelayError> {
        Ok(())
    }
}

/// A [`SessionGate`] backed by the household's `wrath-core` grant table.
///
/// The check is ordered signature -> epoch -> grant liveness:
///
/// 1. **Signature.** [`StreamCapabilityToken::decode_bearer`] plus the table's constant-time
///    HMAC verification proves the token was minted by *this* household's table.
/// 2. **Epoch.** [`GrantTable::verify_stream_token_live`] compares the token's `grant_epoch`
///    against the principal's live epoch, so revoking any grant takes effect on an
///    already-established session.
/// 3. **Grant liveness.** Finally the principal must still hold at least one non-expired
///    **non-`Deny`** grant. A surviving `Deny` is not liveness: a revoked member keeps every
///    principal-tree and `Critical`-schema `Deny` their role installed, so counting any grant at
///    all would keep a fully revoked principal's session open forever.
pub struct GrantTableSessionGate {
    table: Arc<GrantTable>,
}

impl GrantTableSessionGate {
    /// Builds a gate over `table`.
    #[must_use]
    pub fn new(table: Arc<GrantTable>) -> Self {
        Self { table }
    }
}

impl SessionGate for GrantTableSessionGate {
    fn check(&self, bearer: Option<&str>) -> Result<(), RelayError> {
        let raw = bearer.ok_or_else(|| {
            RelayError::Unauthorized("missing tunnel credential".to_string())
        })?;
        let encoded = parse_bearer(raw).ok_or_else(|| {
            RelayError::Unauthorized("malformed tunnel credential".to_string())
        })?;
        // A decode failure is indistinguishable from a forged token, and both are reported
        // with the same coarse message so the error is not an oracle.
        let token = StreamCapabilityToken::decode_bearer(encoded).map_err(|_| {
            RelayError::Unauthorized("malformed tunnel credential".to_string())
        })?;
        self.table.verify_stream_token_live(&token).map_err(|_| {
            RelayError::Unauthorized("tunnel credential is no longer live".to_string())
        })?;
        if !token.principal.is_root()
            && !self
                .table
                .list_for_principal(&token.principal)
                .iter()
                .any(|grant| grant.effect != GrantEffect::Deny)
        {
            return Err(RelayError::Unauthorized(
                "principal holds no live grants".to_string(),
            ));
        }
        Ok(())
    }
}

/// Extracts the token from an `Authorization` header value.
fn parse_bearer(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        return None;
    }
    Some(token)
}

// ---------------------------------------------------------------------------------------
// Device authentication
// ---------------------------------------------------------------------------------------

/// The hub's device policy: which Noise static keys this household has enrolled, which of them
/// may reach it remotely, and whether a request's credential is still live.
///
/// This is the hook that closes the "anyone holding the hub's public key" hole. A session is
/// only ever created for a device key that came out of Noise message 3 — proven, not claimed —
/// and this trait decides what that key is allowed to do.
///
/// Every method must fail closed. A `false` from [`Self::is_device_enrolled`] or
/// [`Self::remote_allowed`], or an `Err` from [`Self::check_credential`], ends the session
/// immediately with [`crate::wire::RelayControl::Evict`] and never reaches the local server.
/// No implementation may place key material, a bearer token or a header value in an error.
pub trait DeviceAuthenticator: Send + Sync + 'static {
    /// Whether this household has enrolled `device`.
    fn is_device_enrolled(&self, device: &DevicePublicKey) -> bool;

    /// Whether `device` may reach this household over the relay right now.
    ///
    /// This is where a per-role `remote` flag belongs: a Guest whose role has remote access
    /// switched off must be refused here even though the device itself is enrolled.
    fn remote_allowed(&self, device: &DevicePublicKey) -> bool;

    /// Verifies the credential one request presented, for `device`.
    ///
    /// `bearer` is the raw value of the tunneled `Authorization` header, or `None` when the
    /// request carried none. Called once per request and again on a schedule, so a revocation
    /// takes effect on an already-established session.
    fn check_credential(
        &self,
        device: &DevicePublicKey,
        bearer: Option<&str>,
    ) -> Result<(), RelayError>;
}

/// A [`DeviceAuthenticator`] over an explicit enrolment set plus a [`SessionGate`].
///
/// Enrolment and remote access are two sets so a household can keep a device enrolled (and
/// therefore able to re-authenticate later) while switching its remote access off. Both are
/// behind a mutex because a hub enrols and revokes while sessions are live.
pub struct EnrolledDeviceAuthenticator {
    enrolled: Arc<Mutex<HashSet<DevicePublicKey>>>,
    remote_denied: Arc<Mutex<HashSet<DevicePublicKey>>>,
    gate: Arc<dyn SessionGate>,
}

impl EnrolledDeviceAuthenticator {
    /// Builds an authenticator with no enrolled devices, delegating credential checks to
    /// `gate`.
    #[must_use]
    pub fn new(gate: Arc<dyn SessionGate>) -> Self {
        Self {
            enrolled: Arc::new(Mutex::new(HashSet::new())),
            remote_denied: Arc::new(Mutex::new(HashSet::new())),
            gate,
        }
    }

    /// Enrols `device`, so it may complete a Noise session.
    pub fn enroll(&self, device: DevicePublicKey) {
        lock_set(&self.enrolled).insert(device);
    }

    /// Removes `device` from the enrolment set. A live session for it is evicted at the next
    /// credential re-check, and no new session can be created.
    pub fn revoke(&self, device: &DevicePublicKey) {
        lock_set(&self.enrolled).remove(device);
    }

    /// Refuses remote access for an enrolled `device` without un-enrolling it.
    pub fn deny_remote(&self, device: DevicePublicKey) {
        lock_set(&self.remote_denied).insert(device);
    }

    /// Restores remote access for `device`.
    pub fn allow_remote(&self, device: &DevicePublicKey) {
        lock_set(&self.remote_denied).remove(device);
    }

    /// How many devices are currently enrolled.
    #[must_use]
    pub fn enrolled_count(&self) -> usize {
        lock_set(&self.enrolled).len()
    }
}

impl DeviceAuthenticator for EnrolledDeviceAuthenticator {
    fn is_device_enrolled(&self, device: &DevicePublicKey) -> bool {
        lock_set(&self.enrolled).contains(device)
    }

    fn remote_allowed(&self, device: &DevicePublicKey) -> bool {
        !lock_set(&self.remote_denied).contains(device)
    }

    fn check_credential(
        &self,
        _device: &DevicePublicKey,
        bearer: Option<&str>,
    ) -> Result<(), RelayError> {
        self.gate.check(bearer)
    }
}

/// Locks a device set without ever panicking.
fn lock_set(set: &Mutex<HashSet<DevicePublicKey>>) -> MutexGuard<'_, HashSet<DevicePublicKey>> {
    set.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The [`DeviceAuthenticator`] a real hub uses: the household's own
/// [`HouseholdDirectory`] plus the `wrath-core` grant table.
///
/// [`EnrolledDeviceAuthenticator`] is a hand-maintained set, which is right for a test and
/// wrong for a hub: enrolment, revocation and the per-role `remote` flag all live in the
/// directory, and a second copy of them would be a second thing to get out of sync. This
/// authenticator therefore reads the directory on **every** call, so
/// [`HouseholdDirectory::revoke_member`], [`HouseholdDirectory::set_remote_allowed`] and
/// [`HouseholdDirectory::confirm_enrollment`] take effect on an already-established session at
/// the next re-check.
///
/// Three things must all hold for a request to be forwarded, and each is checked here rather
/// than assumed:
///
/// 1. the device key the Noise handshake proved is **enrolled**, is **not revoked**, and may
///    reach this household **remotely** ([`HouseholdDirectory::check_remote_access`]);
/// 2. the credential it presented is **live** in this household's grant table
///    ([`GrantTableSessionGate`]: signature, grant epoch, and at least one live grant);
/// 3. the credential belongs to the **same principal** that owns the device key.
///
/// Check 3 is what stops Device A from presenting Device B's bearer token. The ticket and the
/// Noise handshake prove *which device* connected; the token proves *which principal* is
/// asking. Without binding the two, an enrolled device that somehow obtained another member's
/// token would be forwarded as that member, and `wrath-server` — which reads only the token —
/// would answer as them.
///
/// Every failure is a coarse [`RelayError::Unauthorized`]: no key material, no token, no
/// header value ever reaches an error.
pub struct HouseholdDeviceAuthenticator {
    directory: Arc<HouseholdDirectory>,
    gate: Arc<GrantTableSessionGate>,
}

impl HouseholdDeviceAuthenticator {
    /// Builds an authenticator over `directory`, delegating credential liveness to `gate`.
    #[must_use]
    pub fn new(directory: Arc<HouseholdDirectory>, gate: Arc<GrantTableSessionGate>) -> Self {
        Self { directory, gate }
    }

    /// The directory this authenticator reads. The hub keeps the same `Arc`, so a mutation it
    /// makes is visible here immediately.
    #[must_use]
    pub fn directory(&self) -> &Arc<HouseholdDirectory> {
        &self.directory
    }

    /// The gate this authenticator delegates credential liveness to.
    #[must_use]
    pub fn gate(&self) -> &Arc<GrantTableSessionGate> {
        &self.gate
    }
}

impl DeviceAuthenticator for HouseholdDeviceAuthenticator {
    fn is_device_enrolled(&self, device: &DevicePublicKey) -> bool {
        self.directory
            .is_device_enrolled(device)
            .is_some_and(|record| !record.revoked)
    }

    fn remote_allowed(&self, device: &DevicePublicKey) -> bool {
        self.directory
            .is_device_enrolled(device)
            .is_some_and(|record| record.remote_allowed && !record.revoked)
    }

    fn check_credential(
        &self,
        device: &DevicePublicKey,
        bearer: Option<&str>,
    ) -> Result<(), RelayError> {
        // The device first, because it is the cheapest check and the one that must hold before
        // any cryptography is spent on a peer this household has never enrolled.
        let record = self.directory.is_device_enrolled(device).ok_or_else(|| {
            RelayError::Unauthorized(REASON_DEVICE_NOT_ENROLLED.to_string())
        })?;
        if record.revoked {
            return Err(RelayError::Unauthorized(
                "that device key has been revoked".to_string(),
            ));
        }
        // Enrolment, revocation, ownership and the member's `remote` policy, in one place.
        self.directory
            .check_remote_access(&record.principal_id, device)?;

        // Then the credential itself: minted by this household, still inside its epoch, and
        // still backed by at least one live grant.
        self.gate.check(bearer)?;

        // And finally the binding: the token must name the very principal this device key was
        // enrolled for. A token for anybody else is refused even though it is perfectly valid.
        let raw = bearer.ok_or_else(|| {
            RelayError::Unauthorized("missing tunnel credential".to_string())
        })?;
        let encoded = parse_bearer(raw).ok_or_else(|| {
            RelayError::Unauthorized("malformed tunnel credential".to_string())
        })?;
        let token = StreamCapabilityToken::decode_bearer(encoded).map_err(|_| {
            RelayError::Unauthorized("malformed tunnel credential".to_string())
        })?;
        if token.principal != record.principal_id {
            return Err(RelayError::Unauthorized(
                "the credential belongs to a different principal than this device key"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------

/// Configuration for one outbound hub tunnel.
///
/// # Off by default
///
/// [`HubTunnelConfig::enabled`] is **`false`** in [`HubTunnelConfig::default`], and
/// [`connect`] refuses to dial anything while it is `false`. A Wrath hub is LAN/localhost-only
/// and never internet-exposed out of the box: no public listener, no UPnP or port forwarding,
/// and **no outbound relay connection**. Remote relay access is strictly opt-in, and the owner
/// has to say so explicitly by setting `enabled = true`.
///
/// Being LAN-only does not mean unauthenticated: a local request still carries a capability
/// token and is still checked against the `wrath-core` grant table by `wrath-server`.
#[derive(Debug, Clone)]
pub struct HubTunnelConfig {
    /// Whether this hub may dial **out** to a remote relay at all.
    ///
    /// **`false` by default.** While it is `false`, [`HubTunnelConfig::validate`] and
    /// [`connect`] fail closed with [`RelayError::Config`] *before* any socket is opened, so a
    /// build or a deployment that forgets to opt in never opens an outbound relay connection.
    ///
    /// Set it to `true` only when the household owner has deliberately chosen remote access.
    /// Every other bound in this struct — and every per-IP, admission and keepalive hardening
    /// the relay applies — then applies to that opt-in tunnel.
    pub enabled: bool,

    /// Base relay URL, for example `"wss://relay.example"` (no path, no query).
    ///
    /// Validated by [`wire::validate_relay_url`] with [`Self::allow_loopback_ws`], so plaintext
    /// `ws://` is only ever dialled to a strictly loopback host and only when the operator said
    /// so.
    pub relay_url: String,

    /// Whether a plaintext `ws://` relay on a strictly loopback host may be dialled.
    ///
    /// Defaults to `false` in [`HubTunnelConfig::default`], so a build that forgets to set it
    /// fails closed rather than silently downgrading a remote household's traffic.
    pub allow_loopback_ws: bool,

    /// Trust anchors for a `wss://` relay.
    ///
    /// Required for `wss://`: there is no implicit "trust the public web PKI" here, so a
    /// self-hoster pins their relay's CA (see [`wire::root_store_from_pem`]) and a hosted
    /// deployment supplies the roots it wants to trust. Ignored for a loopback `ws://` relay.
    pub tls_root_certs: Option<Arc<rustls::RootCertStore>>,

    /// The local wrath-server to forward to. MUST be a loopback `SocketAddr`.
    ///
    /// This is a hard security property, not a convenience: the tunnel forwards
    /// client-supplied HTTP requests, so a non-loopback target would turn the hub into an SSRF
    /// pivot that lets anyone on the internet reach hosts on the household LAN.
    pub local_addr: String,

    /// Largest number of concurrently live E2EE sessions.
    pub max_sessions: usize,

    /// Largest number of concurrently open tunnel streams per session.
    pub max_streams_per_session: usize,

    /// Deadline for completing the Noise XK handshake with a freshly joined client.
    ///
    /// A client that joins and then says nothing must not hold a session slot. On expiry the hub
    /// sends [`crate::wire::RelayControl::Evict`] and drops the session.
    pub handshake_timeout: Duration,

    /// Deadline for the **first** request whose credential verifies, counted from the moment the
    /// Noise handshake completes.
    ///
    /// A client that finishes Noise XK and then never sends a valid authenticated request is
    /// evicted at this deadline. Nothing extends it: pings, pongs and relay-level keepalives are
    /// not credentials and never reset it.
    pub first_request_timeout: Duration,

    /// Deadline for connecting to the local server and for reading a response head.
    ///
    /// It is deliberately *not* applied to the response body, so a long-lived SSE stream is not
    /// killed every `request_timeout`.
    pub request_timeout: Duration,

    /// How often a live session re-checks its credential. This is what kills an in-flight SSE
    /// stream promptly after a household revocation.
    pub gate_check_interval: Duration,

    /// Deadline for establishing the outbound relay connection and completing the hub's
    /// proof-of-possession registration.
    pub connect_timeout: Duration,

    /// How often the hub sends a relay-level keepalive on the raw WebSocket.
    ///
    /// It MUST be well below the relay's `idle_timeout`. A keepalive carries no payload, is
    /// never sealed and is never forwarded, so the other endpoint never sees it — and it is
    /// never a credential.
    pub keepalive_interval: Duration,
}

impl Default for HubTunnelConfig {
    /// Bounded defaults, and **disabled**.
    ///
    /// `enabled` is `false`: a hub does not reach the internet until its owner says so.
    /// `allow_loopback_ws` is `false` too, so a caller must opt in to plaintext as well.
    fn default() -> Self {
        Self {
            enabled: false,
            relay_url: String::new(),
            allow_loopback_ws: false,
            tls_root_certs: None,
            local_addr: "127.0.0.1:8080".to_string(),
            max_sessions: 16,
            max_streams_per_session: 8,
            handshake_timeout: Duration::from_secs(10),
            first_request_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            gate_check_interval: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(30),
        }
    }
}

impl HubTunnelConfig {
    /// Rejects a configuration that would weaken the tunnel's guarantees.
    ///
    /// Called before any I/O happens, so a bad configuration never opens a socket.
    ///
    /// # Errors
    ///
    /// [`RelayError::Config`] when [`HubTunnelConfig::enabled`] is `false` — the default — and
    /// [`RelayError::InvalidConfig`] / [`RelayError::RelayUrl`] for a bound or URL that cannot
    /// be served safely.
    pub fn validate(&self) -> Result<(), RelayError> {
        // Opt-in gate, checked first and before anything else: while the tunnel is disabled no
        // other field is even looked at, and no socket can be opened.
        if !self.enabled {
            return Err(RelayError::Config(
                "remote relay tunnel is disabled by default; set enabled = true to opt in".into(),
            ));
        }

        // SSRF pivot prevention: the tunnel forwards client-controlled requests, so the target
        // must be loopback. `0.0.0.0` is rejected for the same reason.
        let addr: SocketAddr = self
            .local_addr
            .parse()
            .map_err(|_| {
                RelayError::InvalidConfig("local_addr must be a loopback address".to_string())
            })?;
        if !addr.ip().is_loopback() {
            return Err(RelayError::InvalidConfig(
                "local_addr must be a loopback address".to_string(),
            ));
        }

        // `wss://` is required off loopback, and only a strictly loopback host may be reached in
        // plaintext — and then only when the operator said so.
        wire::validate_relay_url(&self.relay_url, self.allow_loopback_ws)?;
        if wire::relay_url_scheme(&self.relay_url) == Some("wss") && self.tls_root_certs.is_none()
        {
            return Err(RelayError::InvalidConfig(
                "a wss:// relay URL requires tls_root_certs; there is no implicit trust store"
                    .to_string(),
            ));
        }

        if self.max_sessions == 0 {
            return Err(RelayError::InvalidConfig(
                "max_sessions must be at least 1".to_string(),
            ));
        }
        if self.max_streams_per_session == 0 {
            return Err(RelayError::InvalidConfig(
                "max_streams_per_session must be at least 1".to_string(),
            ));
        }
        if self.max_streams_per_session > wire::MAX_TUNNEL_STREAMS {
            return Err(RelayError::InvalidConfig(format!(
                "max_streams_per_session must not exceed {}",
                wire::MAX_TUNNEL_STREAMS
            )));
        }
        for (name, value) in [
            ("handshake_timeout", self.handshake_timeout),
            ("first_request_timeout", self.first_request_timeout),
            ("request_timeout", self.request_timeout),
            ("gate_check_interval", self.gate_check_interval),
            ("connect_timeout", self.connect_timeout),
            ("keepalive_interval", self.keepalive_interval),
        ] {
            if value.is_zero() {
                return Err(RelayError::InvalidConfig(format!(
                    "{name} must be greater than zero"
                )));
            }
        }
        // A floor and a ceiling, so the revocation check can neither be disabled nor made
        // uselessly rare by configuration.
        if self.gate_check_interval < MIN_GATE_CHECK_INTERVAL
            || self.gate_check_interval > MAX_GATE_CHECK_INTERVAL
        {
            return Err(RelayError::InvalidConfig(format!(
                "gate_check_interval must be between {}ms and {}s",
                MIN_GATE_CHECK_INTERVAL.as_millis(),
                MAX_GATE_CHECK_INTERVAL.as_secs()
            )));
        }
        if self.keepalive_interval < MIN_KEEPALIVE_INTERVAL
            || self.keepalive_interval > MAX_KEEPALIVE_INTERVAL
        {
            return Err(RelayError::InvalidConfig(format!(
                "keepalive_interval must be between {}s and {}s",
                MIN_KEEPALIVE_INTERVAL.as_secs(),
                MAX_KEEPALIVE_INTERVAL.as_secs()
            )));
        }
        Ok(())
    }

    /// Builds the WebSocket connector this configuration permits.
    ///
    /// The policy lives in [`wire::websocket_connector`], which re-validates the URL, so a
    /// connector can never be less safe than the URL it was built for.
    fn connector(&self) -> Result<tokio_tungstenite::Connector, RelayError> {
        let roots = match wire::relay_url_scheme(&self.relay_url) {
            Some("wss") => self.tls_root_certs.clone().ok_or_else(|| {
                RelayError::InvalidConfig(
                    "a wss:// relay URL requires tls_root_certs".to_string(),
                )
            })?,
            // Never consulted: `websocket_connector` returns a plaintext connector for a
            // validated `ws://` loopback URL.
            _ => Arc::new(rustls::RootCertStore::empty()),
        };
        wire::websocket_connector(&self.relay_url, self.allow_loopback_ws, roots)
    }
}

// ---------------------------------------------------------------------------------------
// Tunnel plumbing
// ---------------------------------------------------------------------------------------

/// One live E2EE session as seen by the relay reader.
struct SessionHandle {
    /// Bounded queue of frames the relay forwarded for this client.
    inbound: mpsc::Sender<Vec<u8>>,
    /// Aborts the session task.
    abort: AbortHandle,
    /// Monotonic id of this session instance.
    generation: u64,
    /// Doorbell rung when this session's inbound queue overflowed.
    overflow: mpsc::Sender<()>,
    /// Aborts the independent gate watcher of this session.
    watcher: AbortHandle,
}

/// The credential state of one session, shared by the session task and its gate watcher.
///
/// The watcher must be able to read it while the session task is blocked in `send_frame`, so it
/// cannot live inside the session's own future.
struct SessionAuth {
    // LOCK-JUSTIFICATION: the synchronous credential gate and independent watcher share one snapshot.
    inner: Mutex<AuthPhase>,
}

#[derive(Clone)]
enum AuthPhase {
    AwaitingDevice,
    DeviceProven {
        device: DevicePublicKey,
        deadline: tokio::time::Instant,
        credential: CredentialPhase,
    },
}

#[derive(Clone)]
enum CredentialPhase {
    NoneSeen,
    Absent,
    Bearer(String),
}

impl SessionAuth {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(AuthPhase::AwaitingDevice),
        })
    }

    fn phase(&self) -> MutexGuard<'_, AuthPhase> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Only the first proof starts the clock and binds the device.
    fn record_device(&self, device: DevicePublicKey, first_request_timeout: Duration) {
        let mut phase = self.phase();
        if matches!(*phase, AuthPhase::AwaitingDevice) {
            *phase = AuthPhase::DeviceProven {
                device,
                deadline: tokio::time::Instant::now() + first_request_timeout,
                credential: CredentialPhase::NoneSeen,
            };
        }
    }

    /// Remember even a headerless request so the watcher can recheck its gate.
    fn record(&self, bearer: Option<String>) {
        if let AuthPhase::DeviceProven { credential, .. } = &mut *self.phase() {
            *credential = match bearer {
                Some(value) => CredentialPhase::Bearer(value),
                None => CredentialPhase::Absent,
            };
        }
    }

    fn first_request_deadline(&self) -> Option<tokio::time::Instant> {
        match &*self.phase() {
            AuthPhase::DeviceProven {
                deadline,
                credential: CredentialPhase::NoneSeen | CredentialPhase::Absent,
                ..
            } => Some(*deadline),
            _ => None,
        }
    }

    async fn wait_for_expiry(&self) {
        match self.first_request_deadline() {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }
}

/// One open tunnel stream inside a session.
struct OpenStream {
    /// Aborts the per-stream task.
    abort: AbortHandle,
    /// The credential this stream was opened with, cached for the periodic re-check.
    bearer: Option<String>,
}

/// The open streams of one session, aborted on drop.
struct StreamSet {
    streams: HashMap<u32, OpenStream>,
}

impl Drop for StreamSet {
    fn drop(&mut self) {
        abort_streams(&mut self.streams);
    }
}

/// The outbound budget of one session: how much of the shared [`Outbox`] it may occupy.
struct SessionOutbound {
    /// Outbox key: this session instance's generation, unique for the life of the tunnel.
    key: u64,
    /// Per-session frame slots ([`SESSION_OUTBOUND_QUEUE`]).
    frames: Arc<Semaphore>,
    /// Per-session queued-byte budget ([`SESSION_OUTBOUND_BUDGET_BYTES`]).
    budget: Arc<Semaphore>,
}

impl SessionOutbound {
    /// Builds the budget for the session instance identified by `key`.
    fn new(key: u64) -> Self {
        Self {
            key,
            frames: Arc::new(Semaphore::new(SESSION_OUTBOUND_QUEUE)),
            budget: Arc::new(Semaphore::new(SESSION_OUTBOUND_BUDGET_BYTES)),
        }
    }
}

/// One queued relay-bound frame plus the permits that keep it accounted for.
struct QueuedFrame {
    /// The fully encoded relay message.
    bytes: Vec<u8>,
    /// Tunnel-wide slot from the [`OUTBOUND_QUEUE`] semaphore.
    _slot: OwnedSemaphorePermit,
    /// Per-session frame slot.
    _frames: OwnedSemaphorePermit,
    /// Per-session byte budget.
    _budget: OwnedSemaphorePermit,
}

/// One session's queue of relay-bound frames.
struct SessionQueue {
    /// Frames waiting to be written, oldest first.
    frames: VecDeque<QueuedFrame>,
    /// Set once the session has ended: no further frame is accepted, and the writer drops the
    /// queue as soon as it has written what was already queued.
    retired: bool,
}

/// The per-session queues of relay-bound frames, and the ring the writer drains them from.
struct OutboxState {
    /// Frames waiting to be written, keyed by session generation.
    queues: HashMap<u64, SessionQueue>,
    /// Round-robin ring of the session keys whose queue is currently non-empty.
    order: VecDeque<u64>,
    /// Set once the tunnel is ending; no further frame is accepted.
    closed: bool,
}

/// The relay-bound outbox: one bounded queue per session, drained by a single writer task.
struct Outbox {
    state: Mutex<OutboxState>,
    /// Tunnel-wide frame slots ([`OUTBOUND_QUEUE`]).
    slots: Arc<Semaphore>,
    /// Doorbell rung whenever a frame is queued or the outbox is closed.
    bell: mpsc::Sender<()>,
}

impl Outbox {
    /// Builds an outbox holding at most `slots` frames across all sessions.
    fn new(bell: mpsc::Sender<()>, slots: usize) -> Self {
        Self {
            state: Mutex::new(OutboxState {
                queues: HashMap::new(),
                order: VecDeque::new(),
                closed: false,
            }),
            slots: Arc::new(Semaphore::new(slots)),
            bell,
        }
    }

    /// Queues one already-encoded relay message for `session`, waiting for room if necessary.
    async fn push(&self, session: &SessionOutbound, bytes: Vec<u8>) -> Result<(), RelayError> {
        if bytes.len() > SESSION_OUTBOUND_BUDGET_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: bytes.len(),
                limit: SESSION_OUTBOUND_BUDGET_BYTES,
            });
        }
        let permits = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let slots = Arc::clone(&self.slots);
        let frames = Arc::clone(&session.frames);
        let budget = Arc::clone(&session.budget);
        let acquire = async move {
            let slot = slots.acquire_owned().await.ok();
            let frame_permit = frames.acquire_owned().await.ok();
            let budget_permit = budget.acquire_many_owned(permits).await.ok();
            (slot, frame_permit, budget_permit)
        };
        let (slot, frame_permit, budget_permit) =
            tokio::time::timeout(OUTBOUND_SEND_TIMEOUT, acquire)
                .await
                .map_err(|_| {
                    RelayError::Timeout("relay outbound queue stayed full".to_string())
                })?;
        let (Some(slot), Some(frame_permit), Some(budget_permit)) =
            (slot, frame_permit, budget_permit)
        else {
            return Err(RelayError::RelayClosed(
                "relay outbound queue is unavailable".to_string(),
            ));
        };

        {
            let mut state = lock_outbox(&self.state);
            if state.closed {
                return Err(RelayError::RelayClosed(
                    "relay outbound queue is closed".to_string(),
                ));
            }
            let state = &mut *state;
            let queue = state.queues.entry(session.key).or_insert_with(|| SessionQueue {
                frames: VecDeque::new(),
                retired: false,
            });
            if queue.retired {
                return Err(RelayError::RelayClosed(
                    "session outbound queue is retired".to_string(),
                ));
            }
            if queue.frames.is_empty() {
                state.order.push_back(session.key);
            }
            queue.frames.push_back(QueuedFrame {
                bytes,
                _slot: slot,
                _frames: frame_permit,
                _budget: budget_permit,
            });
        }
        let _ = self.bell.try_send(());
        Ok(())
    }

    /// Takes the next frame to write, round-robin across the live session queues.
    fn pop(&self) -> Option<QueuedFrame> {
        let mut state = lock_outbox(&self.state);
        while let Some(key) = state.order.pop_front() {
            let Some(queue) = state.queues.get_mut(&key) else {
                continue;
            };
            let frame = queue.frames.pop_front();
            let drained = queue.frames.is_empty();
            if drained {
                state.queues.remove(&key);
            } else {
                state.order.push_back(key);
            }
            if frame.is_some() {
                return frame;
            }
        }
        None
    }

    /// Retires a session's queue: it accepts nothing further and is dropped once drained.
    fn retire_session(&self, key: u64) {
        let mut state = lock_outbox(&self.state);
        if let Some(queue) = state.queues.get_mut(&key) {
            queue.retired = true;
        }
    }

    /// Discards a session's queue outright, releasing every permit its frames held.
    fn drop_session(&self, key: u64) {
        let mut state = lock_outbox(&self.state);
        state.queues.remove(&key);
        state.order.retain(|candidate| *candidate != key);
    }

    /// Refuses further frames and wakes the writer so it can close the socket.
    fn close(&self) {
        lock_outbox(&self.state).closed = true;
        let _ = self.bell.try_send(());
    }

    /// Whether [`Self::close`] has run.
    fn is_closed(&self) -> bool {
        lock_outbox(&self.state).closed
    }
}

/// Locks the outbox without ever panicking.
fn lock_outbox(state: &Mutex<OutboxState>) -> MutexGuard<'_, OutboxState> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// State shared by the reader task and every session task.
struct TunnelCore {
    config: Arc<HubTunnelConfig>,
    keyring: Arc<HubKeyring>,
    authenticator: Arc<dyn DeviceAuthenticator>,
    outbox: Arc<Outbox>,
    registry: SessionRegistry,
    shutdown: watch::Receiver<bool>,
    permits: Arc<Semaphore>,
    next_generation: AtomicU64,
}

impl TunnelCore {
    /// Starts a session for a client the relay has just admitted.
    ///
    /// `device_key_hash` is what the relay read out of the client's admission ticket. The
    /// session is not created for a device — it is created for a *hash*, and the Noise
    /// handshake has to produce a device key that matches it.
    fn spawn_session(self: &Arc<Self>, session_id: SessionId, device_key_hash: [u8; 32]) {
        if lock_registry(&self.registry).contains_key(&session_id) {
            debug!("ignoring client-joined for an already live session");
            return;
        }
        // Bounded sessions: no permit, no session. The client is told nothing about *why* — the
        // hub must not let an unauthenticated peer learn anything about its capacity — but the
        // relay is told to evict the session at once, so a peer that keeps joining cannot hold
        // `max_clients_per_hub` relay slots until the relay's own idle deadline.
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            debug!(
                max_sessions = self.config.max_sessions,
                "refusing session: session limit reached"
            );
            self.evict_refused_session(session_id);
            return;
        };
        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(SESSION_INBOUND_QUEUE);
        let (overflow_tx, overflow_rx) = mpsc::channel::<()>(1);
        let (gate_tx, gate_rx) = mpsc::channel::<()>(1);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let auth = SessionAuth::new();
        let session = ClientSession {
            core: Arc::clone(self),
            session_id,
            expected_device_key_hash: device_key_hash,
            generation,
            outbound: SessionOutbound::new(generation),
            auth: Arc::clone(&auth),
            overflow: overflow_rx,
            gate_notice: gate_rx,
        };
        let join = tokio::spawn(session.run(inbound_rx, permit));
        // The gate watcher is a task of its own precisely so that a session blocked in
        // `send_frame` cannot delay revocation: see `run_gate_watcher`.
        let watcher = tokio::spawn(run_gate_watcher(
            Arc::clone(self),
            session_id,
            generation,
            auth,
            gate_tx,
            join.abort_handle(),
        ));
        let handle = SessionHandle {
            inbound: inbound_tx,
            abort: join.abort_handle(),
            generation,
            overflow: overflow_tx,
            watcher: watcher.abort_handle(),
        };
        lock_registry(&self.registry).insert(session_id, handle);
        debug!("session registered");
    }

    /// Tells the relay to evict a session this hub refused, freeing its client slot at once.
    ///
    /// Best effort and bounded: the notice is queued under [`EVICT_SEND_TIMEOUT`] on a queue of
    /// its own, so it can neither stall the reader nor disturb a live session's queue. The
    /// reason is coarse on purpose — a refused peer must learn nothing about the hub's capacity
    /// beyond "not now".
    fn evict_refused_session(self: &Arc<Self>, session_id: SessionId) {
        let Ok(encoded) = RelayControl::Evict {
            session_id,
            reason: REASON_TOO_MANY_SESSIONS.to_string(),
        }
        .encode() else {
            return;
        };
        let outbox = Arc::clone(&self.outbox);
        let key = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let outbound = SessionOutbound::new(key);
        tokio::spawn(async move {
            let _ = tokio::time::timeout(EVICT_SEND_TIMEOUT, outbox.push(&outbound, encoded)).await;
            // Retire rather than drop: the writer must still drain the notice it may already
            // hold before the queue disappears.
            outbox.retire_session(key);
        });
    }

    /// Aborts and deregisters one session.
    fn remove_session(&self, session_id: SessionId) {
        let handle = lock_registry(&self.registry).remove(&session_id);
        if let Some(handle) = handle {
            handle.watcher.abort();
            handle.abort.abort();
            self.outbox.retire_session(handle.generation);
            debug!("session removed");
        }
    }

    /// Aborts and deregisters every session.
    fn abort_all_sessions(&self) {
        let drained: Vec<SessionHandle> = lock_registry(&self.registry)
            .drain()
            .map(|(_, handle)| handle)
            .collect();
        for handle in drained {
            handle.watcher.abort();
            handle.abort.abort();
            self.outbox.drop_session(handle.generation);
        }
    }

    /// Hands one relayed frame to the session that owns it.
    fn forward_frame(&self, session_id: SessionId, frame: Vec<u8>) {
        let routed = {
            let registry = lock_registry(&self.registry);
            registry
                .get(&session_id)
                .map(|handle| (handle.inbound.clone(), handle.overflow.clone()))
        };
        let Some((sender, overflow)) = routed else {
            // The relay may forward a frame for a session the hub already reset.
            return;
        };
        match sender.try_send(frame) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                warn!("session inbound queue full; resetting session");
                let _ = overflow.try_send(());
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.remove_session(session_id);
            }
        }
    }

    /// Drops a session's registry entry if it is still the one this task owns.
    fn deregister(&self, session_id: SessionId, generation: u64) {
        let removed = {
            let mut registry = lock_registry(&self.registry);
            if registry
                .get(&session_id)
                .is_some_and(|handle| handle.generation == generation)
            {
                registry.remove(&session_id)
            } else {
                None
            }
        };
        if let Some(handle) = removed {
            handle.watcher.abort();
        }
    }

    /// Whether the session instance `generation` is still registered for `session_id`.
    fn is_session_live(&self, session_id: SessionId, generation: u64) -> bool {
        lock_registry(&self.registry)
            .get(&session_id)
            .is_some_and(|handle| handle.generation == generation)
    }
}

/// The outcome of one credential re-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceAuthStatus {
    /// The Noise handshake has not completed yet, so there is nothing to judge. The session's
    /// own [`HubTunnelConfig::handshake_timeout`] owns that window.
    Pending,
    /// A credential was presented and it is still live.
    Live,
    /// No credential has been presented at all.
    ///
    /// This is deliberately **not** a pass. The session is unauthorised; what ends it is the
    /// first-request deadline, which is never reset by a ping or a keepalive.
    NoCredential,
    /// Device access or the credential was revoked.
    Dead,
}

/// A request without an Authorization header still has to pass the credential gate.
/// Only a session awaiting its first request gets the first-request grace period.
enum Credential<'a> {
    AwaitingRequest,
    Presented(Option<&'a str>),
}

impl DeviceAuthStatus {
    fn authorize(
        auth: &dyn DeviceAuthenticator,
        device: &DevicePublicKey,
        credential: Credential<'_>,
    ) -> Self {
        if !auth.is_device_enrolled(device) || !auth.remote_allowed(device) {
            return Self::Dead;
        }
        match credential {
            Credential::AwaitingRequest => Self::NoCredential,
            Credential::Presented(bearer) => match auth.check_credential(device, bearer) {
                Ok(()) => Self::Live,
                Err(_) => Self::Dead,
            },
        }
    }

    fn session(auth: &dyn DeviceAuthenticator, session: &SessionAuth) -> Self {
        // Release the lock before calling the authenticator.
        let AuthPhase::DeviceProven {
            device, credential, ..
        } = session.phase().clone()
        else {
            return Self::Pending;
        };
        let presented = match &credential {
            CredentialPhase::NoneSeen => Credential::AwaitingRequest,
            CredentialPhase::Absent => Credential::Presented(None),
            CredentialPhase::Bearer(value) => Credential::Presented(Some(value)),
        };
        match Self::authorize(auth, &device, presented) {
            // A permissive gate may allow this request, but it supplied no credential.
            Self::Live if matches!(credential, CredentialPhase::Absent) => Self::NoCredential,
            verdict => verdict,
        }
    }
}

/// Re-checks one session's credential on a schedule of its own.
///
/// A session task blocked in [`ClientSession::send_frame`] — which can take up to
/// [`OUTBOUND_SEND_TIMEOUT`] — reads no inbound frame and runs no re-check of its own, so on a
/// stalled session a revocation could lag by that long. This task owns no outbound state at
/// all: it ticks, asks the authenticator about the credential the session last presented and,
/// on failure, ends the session without waiting for the session's send path.
///
/// A session that has presented **no** credential is never passed: it is either still inside its
/// first-request window (in which case the deadline owns the decision) or overdue, in which case
/// it is killed here too.
async fn run_gate_watcher(
    core: Arc<TunnelCore>,
    session_id: SessionId,
    generation: u64,
    auth: Arc<SessionAuth>,
    notice: mpsc::Sender<()>,
    session: AbortHandle,
) {
    let mut ticker = tokio::time::interval(core.config.gate_check_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // `interval` fires immediately; consume it so the first re-check happens one full interval
    // after the session is established.
    ticker.tick().await;
    let mut shutdown = core.shutdown.clone();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticker.tick() => {}
        }
        let verdict = DeviceAuthStatus::session(core.authenticator.as_ref(), &auth);
        let kill = match verdict {
            DeviceAuthStatus::Pending | DeviceAuthStatus::Live => false,
            DeviceAuthStatus::NoCredential => auth
                .first_request_deadline()
                .is_some_and(|deadline| tokio::time::Instant::now() >= deadline),
            DeviceAuthStatus::Dead => true,
        };
        if !kill {
            continue;
        }
        warn!("session credential is no longer acceptable; ending the session");
        let _ = notice.try_send(());
        let deadline = tokio::time::Instant::now() + GATE_WATCHER_GRACE;
        while core.is_session_live(session_id, generation) {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow_and_update() {
                        return;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        if !core.is_session_live(session_id, generation) {
            return;
        }
        warn!("session did not end in time; aborting it");
        core.outbox.retire_session(generation);
        session.abort();
        core.deregister(session_id, generation);
        return;
    }
}

/// Locks the session registry without ever panicking.
fn lock_registry(
    registry: &Mutex<HashMap<SessionId, SessionHandle>>,
) -> MutexGuard<'_, HashMap<SessionId, SessionHandle>> {
    registry.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Aborts every open stream of a session.
fn abort_streams(streams: &mut HashMap<u32, OpenStream>) {
    for (_, open) in streams.drain() {
        open.abort.abort();
    }
}

/// Returns the coarse kind of an error, for logging.
fn error_kind(err: &RelayError) -> &'static str {
    match err {
        RelayError::InvalidFrame(_) => "invalid_frame",
        RelayError::UnsupportedVersion { .. } => "unsupported_version",
        RelayError::FrameTooLarge { .. } => "frame_too_large",
        RelayError::Replay { .. } => "replay",
        RelayError::CounterExhausted => "counter_exhausted",
        RelayError::Aead(_) => "aead",
        RelayError::Handshake(_) => "handshake",
        RelayError::Noise(_) => "noise",
        RelayError::IdentityVerification(_) => "identity_verification",
        RelayError::HubRegistration(_) => "hub_registration",
        RelayError::AdmissionTicket(_) => "admission_ticket",
        RelayError::Padding(_) => "padding",
        RelayError::RelayUrl(_) => "relay_url",
        RelayError::Tls(_) => "tls",
        RelayError::Evicted(_) => "evicted",
        RelayError::InvalidMessage(_) => "invalid_message",
        RelayError::StreamAlreadyOpen(_) => "stream_already_open",
        RelayError::UnknownStream(_) => "unknown_stream",
        RelayError::TooManyStreams(_) => "too_many_streams",
        RelayError::RelayRejected(_) => "relay_rejected",
        RelayError::RelayClosed(_) => "relay_closed",
        RelayError::ResourceExhausted(_) => "resource_exhausted",
        RelayError::Http(_) => "http",
        RelayError::Unauthorized(_) => "unauthorized",
        RelayError::Household(_) => "household",
        RelayError::Invite(_) => "invite",
        RelayError::InvalidConfig(_) => "invalid_config",
        RelayError::Config(_) => "disabled_by_default",
        RelayError::Timeout(_) => "timeout",
        RelayError::Io(_) => "io",
        RelayError::Serialization(_) => "serialization",
        RelayError::Core(_) => "core",
        RelayError::WebSocket(_) => "websocket",
    }
}

/// Builds a `Goodbye` message.
fn goodbye(reason: &str) -> TunnelMessage {
    TunnelMessage::Goodbye {
        reason: reason.to_string(),
    }
}

/// Whether the session loop keeps going after handling one message.
enum Flow {
    /// Keep serving this session.
    Continue,
    /// Tear the session down.
    End,
}

// ---------------------------------------------------------------------------------------
// Running tunnel
// ---------------------------------------------------------------------------------------

/// A connected hub tunnel.
///
/// Dropping this value without calling [`Self::shutdown`] or [`Self::wait`] still stops the
/// tunnel: the shutdown channel closes, the reader task exits, every session is aborted and the
/// writer task closes the relay connection.
pub struct RunningHubTunnel {
    hub_id: String,
    core: Arc<TunnelCore>,
    shutdown_tx: watch::Sender<bool>,
    reader: JoinHandle<Result<(), RelayError>>,
    writer: JoinHandle<()>,
}

impl RunningHubTunnel {
    /// Returns the hub's opaque routing id, derived from the active identity key.
    #[must_use]
    pub fn hub_id(&self) -> &str {
        &self.hub_id
    }

    /// Returns the number of currently registered sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        lock_registry(&self.core.registry).len()
    }

    /// The keyring this tunnel registered with.
    #[must_use]
    pub fn keyring(&self) -> &Arc<HubKeyring> {
        &self.core.keyring
    }

    /// Stops the tunnel and closes every session.
    pub async fn shutdown(self) {
        let _ = self.finish(true).await;
    }

    /// Runs until the relay connection drops or shutdown is called.
    pub async fn wait(self) -> Result<(), RelayError> {
        self.finish(false).await
    }

    /// Shared teardown for [`Self::shutdown`] and [`Self::wait`].
    async fn finish(self, signal_shutdown: bool) -> Result<(), RelayError> {
        let Self {
            core,
            reader,
            writer,
            shutdown_tx,
            ..
        } = self;
        if signal_shutdown {
            let _ = shutdown_tx.send(true);
            core.abort_all_sessions();
        }
        let outcome = match reader.await {
            Ok(result) => result,
            Err(_) => Err(RelayError::RelayClosed(
                "relay reader task ended unexpectedly".to_string(),
            )),
        };
        core.abort_all_sessions();
        core.outbox.close();
        drop(core);
        let mut writer = writer;
        if tokio::time::timeout(WRITER_DRAIN_TIMEOUT, &mut writer)
            .await
            .is_err()
        {
            writer.abort();
        }
        outcome
    }
}

/// Connects to the relay, proves possession of the hub's identity key and starts serving.
///
/// The hub dials out, so no inbound port is ever opened on the home network.
///
/// **Opt-in only.** [`HubTunnelConfig::enabled`] is `false` in
/// [`HubTunnelConfig::default`], and while it is `false` this function returns
/// [`RelayError::Config`] immediately — before a DNS lookup, before a TCP connect, before a
/// TLS handshake. A hub that never opted in never opens an outbound relay connection at all.
///
/// `authenticator` is **required**: it is the only thing that decides whether a device key may
/// hold a session at all and whether a session's credential is still live, so there is no "no
/// authenticator" overload to reach for by accident. A caller that genuinely performs
/// authorisation elsewhere must say so out loud by passing an
/// [`EnrolledDeviceAuthenticator`] over a [`PermissiveSessionGate`].
///
/// # Errors
///
/// [`RelayError::Config`] when the tunnel is not enabled, plus everything
/// [`HubTunnelConfig::validate`] and the relay handshake can return.
pub async fn connect(
    config: HubTunnelConfig,
    keyring: HubKeyring,
    authenticator: Arc<dyn DeviceAuthenticator>,
) -> Result<RunningHubTunnel, RelayError> {
    // Fail closed before any socket work: a disabled tunnel must not dial.
    if !config.enabled {
        return Err(RelayError::Config(
            "remote relay tunnel is disabled by default; set enabled = true to opt in".into(),
        ));
    }
    config.validate()?;
    let url = wire::build_relay_url(&config.relay_url, wire::RelayRole::Hub, config.allow_loopback_ws)?;
    let connector = config.connector()?;

    // The relay is untrusted, so cap what it can make this process allocate before a single byte
    // is read.
    let ws_config = WebSocketConfig::default()
        .read_buffer_size(wire::MAX_FRAME_BYTES)
        .write_buffer_size(WS_WRITE_BUFFER_BYTES)
        .max_write_buffer_size(WS_MAX_WRITE_BUFFER_BYTES)
        .max_message_size(Some(wire::MAX_FRAME_BYTES))
        .max_frame_size(Some(wire::MAX_FRAME_BYTES));

    let dial = tokio_tungstenite::connect_async_tls_with_config(
        url.as_str(),
        Some(ws_config),
        false,
        Some(connector),
    );
    let (mut websocket, _response) = tokio::time::timeout(config.connect_timeout, dial)
        .await
        .map_err(|_| {
            RelayError::Timeout("relay connect exceeded the connect timeout".to_string())
        })?
        .map_err(RelayError::websocket)?;

    // Proof of possession, before any session can exist. A relay that never issues a challenge
    // is not a relay this hub will serve.
    register_with_relay(&mut websocket, &keyring, config.connect_timeout).await?;

    let hub_id = keyring.active().hub_id().to_string();
    let max_sessions = config.max_sessions;
    let config = Arc::new(config);
    let (bell_tx, bell_rx) = mpsc::channel::<()>(1);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let core = Arc::new(TunnelCore {
        config,
        keyring: Arc::new(keyring),
        authenticator,
        outbox: Arc::new(Outbox::new(bell_tx, OUTBOUND_QUEUE)),
        registry: Arc::new(Mutex::new(HashMap::new())),
        shutdown: shutdown_rx,
        permits: Arc::new(Semaphore::new(max_sessions.min(Semaphore::MAX_PERMITS))),
        next_generation: AtomicU64::new(1),
    });

    let (sink, source) = websocket.split();
    let writer = tokio::spawn(run_writer(
        sink,
        Arc::clone(&core.outbox),
        bell_rx,
        core.config.keepalive_interval,
    ));
    let reader = tokio::spawn(run_reader(source, Arc::clone(&core)));
    debug!("hub tunnel connected and registered");
    Ok(RunningHubTunnel {
        hub_id,
        core,
        shutdown_tx,
        reader,
        writer,
    })
}

/// Completes the relay's hub proof-of-possession handshake on the raw socket.
///
/// The relay issues a fresh 256-bit nonce and the hub signs it with the Ed25519 identity key its
/// hub id is derived from. The whole exchange runs inside one absolute deadline.
async fn register_with_relay(
    ws: &mut WsStream,
    keyring: &HubKeyring,
    timeout: Duration,
) -> Result<(), RelayError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let active = keyring.active();

    send_control(
        ws,
        &RelayControl::HubHello {
            hub_id: active.hub_id().to_string(),
        },
    )
    .await?;

    let nonce = match read_control(ws, deadline).await? {
        RelayControl::HubChallenge { nonce } => nonce,
        RelayControl::Error { reason } => {
            return Err(RelayError::HubRegistration(wire::sanitize_untrusted_text(
                &reason,
            )))
        }
        other => {
            return Err(RelayError::HubRegistration(format!(
                "expected a hub challenge, got {}",
                control_kind(&other)
            )))
        }
    };

    send_control(
        ws,
        &RelayControl::HubRegister {
            // The proof declares the previous Noise generation while the grace window is open,
            // under the same signature, so a client that still pins the old key can accept the
            // rotation without trusting the relay.
            proof: sign_hub_challenge_for_keyring(keyring, &nonce),
        },
    )
    .await?;

    match read_control(ws, deadline).await? {
        RelayControl::HubRegistered { hub_id, key_epoch } => {
            if hub_id != active.hub_id() {
                return Err(RelayError::HubRegistration(
                    "the relay registered a different hub id".to_string(),
                ));
            }
            if key_epoch != active.key_epoch() {
                return Err(RelayError::HubRegistration(
                    "the relay registered a different key epoch".to_string(),
                ));
            }
            Ok(())
        }
        RelayControl::Error { reason } => Err(RelayError::HubRegistration(
            wire::sanitize_untrusted_text(&reason),
        )),
        other => Err(RelayError::HubRegistration(format!(
            "expected a hub registration, got {}",
            control_kind(&other)
        ))),
    }
}

/// Names a control frame for an error message, without printing any of its contents.
fn control_kind(control: &RelayControl) -> &'static str {
    match control {
        RelayControl::ClientHello { .. } => "ClientHello",
        RelayControl::ClientAdmitted { .. } => "ClientAdmitted",
        RelayControl::ClientRejected { .. } => "ClientRejected",
        RelayControl::HubHello { .. } => "HubHello",
        RelayControl::HubChallenge { .. } => "HubChallenge",
        RelayControl::HubRegister { .. } => "HubRegister",
        RelayControl::HubRegistered { .. } => "HubRegistered",
        RelayControl::ClientJoined { .. } => "ClientJoined",
        RelayControl::ClientLeft { .. } => "ClientLeft",
        RelayControl::Evict { .. } => "Evict",
        RelayControl::Evicted { .. } => "Evicted",
        RelayControl::Error { .. } => "Error",
    }
}

/// Encodes and writes one control frame.
async fn send_control(ws: &mut WsStream, control: &RelayControl) -> Result<(), RelayError> {
    let encoded = control.encode()?;
    ws.send(Message::binary(encoded))
        .await
        .map_err(RelayError::websocket)?;
    ws.flush().await.map_err(RelayError::websocket)
}

/// Reads the next control frame, under one absolute deadline.
async fn read_control(
    ws: &mut WsStream,
    deadline: tokio::time::Instant,
) -> Result<RelayControl, RelayError> {
    loop {
        let next = tokio::time::timeout_at(deadline, ws.next())
            .await
            .map_err(|_| {
                RelayError::Timeout("relay control handshake deadline elapsed".to_string())
            })?;
        match next {
            None | Some(Ok(Message::Close(_))) => {
                return Err(RelayError::RelayClosed(
                    "relay closed the connection during registration".to_string(),
                ))
            }
            Some(Err(err)) => return Err(RelayError::websocket(err)),
            Some(Ok(Message::Binary(bytes))) => {
                if !wire::is_relay_control_frame(&bytes) {
                    return Err(RelayError::InvalidFrame(
                        "expected a relay control frame".to_string(),
                    ));
                }
                return RelayControl::decode(&bytes);
            }
            // Pings are answered by tokio-tungstenite itself and carry no control data.
            Some(Ok(Message::Text(_)))
            | Some(Ok(Message::Ping(_)))
            | Some(Ok(Message::Pong(_)))
            | Some(Ok(Message::Frame(_))) => continue,
        }
    }
}

/// Owns the WebSocket sink and is the only task that writes to the relay.
///
/// Frames are taken from the [`Outbox`] round-robin across the live session queues, so no
/// session can monopolise the socket. The same task sends the relay-level keepalive, because it
/// is the only thing that may touch the sink. A keepalive is written on the **raw** WebSocket:
/// it is never sealed, carries no payload, is consumed by the relay and is never forwarded.
async fn run_writer(
    mut sink: WsSink,
    outbox: Arc<Outbox>,
    mut bell: mpsc::Receiver<()>,
    keepalive_interval: Duration,
) {
    let mut next_keepalive = tokio::time::Instant::now() + keepalive_interval;
    loop {
        let now = tokio::time::Instant::now();
        if now >= next_keepalive {
            if sink
                .send(Message::binary(wire::encode_hub_keepalive(SessionId::new(0))))
                .await
                .is_err()
            {
                debug!("relay writer stopped on a transport error");
                return;
            }
            next_keepalive = now + keepalive_interval;
            continue;
        }
        match outbox.pop() {
            Some(mut frame) => {
                let bytes = std::mem::take(&mut frame.bytes);
                let failed = sink.send(Message::binary(bytes)).await.is_err();
                drop(frame);
                if failed {
                    debug!("relay writer stopped on a transport error");
                    return;
                }
            }
            None => {
                if outbox.is_closed() {
                    break;
                }
                let wait = next_keepalive.saturating_duration_since(tokio::time::Instant::now());
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    rung = bell.recv() => {
                        if rung.is_none() {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = sink.send(Message::Close(None)).await;
}

/// Owns the WebSocket read half, decodes relay messages and routes them.
async fn run_reader(mut source: WsSource, core: Arc<TunnelCore>) -> Result<(), RelayError> {
    let mut shutdown = core.shutdown.clone();
    let outcome = loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    break Ok(());
                }
            }
            next = source.next() => {
                match next {
                    Some(Ok(Message::Binary(data))) => {
                        if wire::is_relay_control_frame(&data) {
                            match RelayControl::decode(&data) {
                                Ok(RelayControl::ClientJoined { session_id, device_key_hash }) => {
                                    core.spawn_session(session_id, device_key_hash);
                                }
                                Ok(RelayControl::ClientLeft { session_id }) => {
                                    core.remove_session(session_id);
                                }
                                Ok(RelayControl::Error { reason }) => {
                                    break Err(RelayError::RelayClosed(
                                        wire::sanitize_untrusted_text(&reason),
                                    ));
                                }
                                Ok(other) => {
                                    debug!(kind = control_kind(&other), "ignoring an unexpected relay control frame");
                                }
                                Err(err) => {
                                    warn!(error = error_kind(&err), "rejecting an undecodable relay control frame");
                                    break Err(err);
                                }
                            }
                        } else {
                            match wire::RelayToHub::decode(&data) {
                                Ok(wire::RelayToHub::Frame { session_id, frame }) => {
                                    core.forward_frame(session_id, frame);
                                }
                                // The control plane is authoritative; the legacy envelopes
                                // carry no device key hash and are ignored.
                                Ok(wire::RelayToHub::PeerJoined { .. })
                                | Ok(wire::RelayToHub::PeerLeft { .. }) => {}
                                Err(err) => {
                                    warn!(error = error_kind(&err), "rejecting an undecodable relay envelope");
                                    break Err(err);
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break Err(RelayError::RelayClosed(
                            "relay closed the connection".to_string(),
                        ));
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => break Err(RelayError::websocket(err)),
                }
            }
        }
    };
    core.abort_all_sessions();
    outcome
}

// ---------------------------------------------------------------------------------------
// Client session
// ---------------------------------------------------------------------------------------

/// One remote client's E2EE session.
///
/// The session task is the only sealer and the only writer for its client: it owns the
/// [`NoiseTransport`], and per-stream tasks hand it plain [`TunnelMessage`]s.
struct ClientSession {
    core: Arc<TunnelCore>,
    session_id: SessionId,
    /// `SHA-256` of the device key the relay's admission ticket named.
    expected_device_key_hash: [u8; 32],
    generation: u64,
    /// This session's own slice of the relay-bound outbox.
    outbound: SessionOutbound,
    /// The credential state, shared with the gate watcher.
    auth: Arc<SessionAuth>,
    /// Doorbell rung by the reader when this session's inbound queue overflowed.
    overflow: mpsc::Receiver<()>,
    /// Doorbell rung by the gate watcher when this session must end.
    gate_notice: mpsc::Receiver<()>,
}

impl ClientSession {
    /// Runs the session to completion, then releases everything it holds.
    async fn run(mut self, mut inbound: mpsc::Receiver<Vec<u8>>, permit: OwnedSemaphorePermit) {
        let mut streams = StreamSet {
            streams: HashMap::new(),
        };
        let outcome = match self.handshake(&mut inbound).await {
            Ok((mut transport, device)) => {
                // The first-request clock starts here, at the moment Noise XK completes.
                self.auth
                    .record_device(device, self.core.config.first_request_timeout);
                self.serve(&mut transport, device, &mut inbound, &mut streams.streams)
                    .await;
                None
            }
            Err(err) => {
                debug!(error = error_kind(&err), "session handshake failed");
                Some(handshake_evict_reason(&err))
            }
        };
        abort_streams(&mut streams.streams);
        if let Some(reason) = outcome {
            // Whatever went wrong, the relay is told so the client's slot is freed at once
            // rather than at the next idle deadline.
            self.evict(reason).await;
        }
        self.core.deregister(self.session_id, self.generation);
        self.core.outbox.retire_session(self.generation);
        drop(permit);
        debug!("session ended");
    }

    /// Completes the Noise XK handshake and authenticates the device key it proves.
    ///
    /// The device's static key arrives encrypted inside message 3, so the relay forwards the
    /// bytes without learning which enrolled device this is. The hub then checks that the key
    /// is the one the relay's ticket named, that this household enrolled it, and that it may
    /// reach the household remotely.
    async fn handshake(
        &self,
        inbound: &mut mpsc::Receiver<Vec<u8>>,
    ) -> Result<(NoiseTransport, DevicePublicKey), RelayError> {
        // One absolute deadline for the whole handshake, not one per step: a client that sends
        // message 1 and then stalls must not be able to double its window.
        let deadline = tokio::time::Instant::now() + self.core.config.handshake_timeout;

        let first = tokio::time::timeout_at(deadline, inbound.recv())
            .await
            .map_err(|_| RelayError::Timeout("noise message 1 did not arrive in time".to_string()))?
            .ok_or_else(|| {
                RelayError::RelayClosed("session closed before the handshake".to_string())
            })?;
        let message_1 = NoiseHandshakeFrame::decode_frame(&first)?;

        // The active Noise static answers first. During a rotation grace window the previous
        // generation is still accepted, because a phone that downloaded its invite yesterday
        // pinned the old key.
        let (mut responder, used_previous) = {
            let mut active = NoiseResponder::new(self.core.keyring.active().noise())?;
            match active.read_message_1(&message_1) {
                Ok(()) => (active, false),
                Err(err) => match self.core.keyring.previous() {
                    Some(previous) => {
                        let mut fallback = NoiseResponder::new(previous.noise())?;
                        fallback.read_message_1(&message_1).map_err(|_| err)?;
                        (fallback, true)
                    }
                    None => return Err(err),
                },
            }
        };
        if used_previous {
            debug!("session handshake used the previous noise key generation");
        }

        let message_2 = responder.write_message_2()?;
        self.send_frame(&message_2.encode_frame()).await?;

        let third = tokio::time::timeout_at(deadline, inbound.recv())
            .await
            .map_err(|_| RelayError::Timeout("noise message 3 did not arrive in time".to_string()))?
            .ok_or_else(|| {
                RelayError::RelayClosed("session closed during the handshake".to_string())
            })?;
        let message_3 = NoiseHandshakeFrame::decode_frame(&third)?;
        let device = responder.read_message_3(&message_3)?;
        let transport = responder.finish()?;

        // The key the ticket named, and only that key, may hold this session.
        if !constant_time_eq(&device.key_hash(), &self.expected_device_key_hash) {
            return Err(RelayError::Unauthorized(REASON_DEVICE_MISMATCH.to_string()));
        }
        if !self.core.authenticator.is_device_enrolled(&device) {
            return Err(RelayError::Unauthorized(
                REASON_DEVICE_NOT_ENROLLED.to_string(),
            ));
        }
        if !self.core.authenticator.remote_allowed(&device) {
            return Err(RelayError::Unauthorized(
                REASON_REMOTE_NOT_ALLOWED.to_string(),
            ));
        }
        Ok((transport, device))
    }

    /// Serves tunnel messages until the session ends.
    async fn serve(
        &mut self,
        transport: &mut NoiseTransport,
        device: DevicePublicKey,
        inbound: &mut mpsc::Receiver<Vec<u8>>,
        streams: &mut HashMap<u32, OpenStream>,
    ) {
        let (stream_tx, mut stream_rx) = mpsc::channel::<TunnelMessage>(STREAM_MESSAGE_QUEUE);
        let mut ticker = tokio::time::interval(self.core.config.gate_check_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        let mut shutdown = self.core.shutdown.clone();
        let mut overflow_open = true;
        let mut gate_open = true;

        loop {
            if self.overflow.try_recv().is_ok() {
                self.end_on_overflow(transport, streams).await;
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow_and_update() {
                        break;
                    }
                }
                // The first-request deadline is absolute and is never reset by anything: not by
                // a ping, not by a pong, not by a relay-level keepalive. A session that has
                // proven a device key and then presented no credential is evicted here.
                _ = self.auth.wait_for_expiry() => {
                    warn!("session presented no credential in time; evicting");
                    abort_streams(streams);
                    let _ = self.send_message(transport, &goodbye(REASON_NO_CREDENTIAL)).await;
                    self.evict(REASON_NO_CREDENTIAL).await;
                    break;
                }
                notice = self.overflow.recv(), if overflow_open => {
                    if notice.is_some() {
                        self.end_on_overflow(transport, streams).await;
                        break;
                    }
                    overflow_open = false;
                }
                notice = self.gate_notice.recv(), if gate_open => {
                    match notice {
                        Some(()) => {
                            if self.recheck_gate(streams, &device) == DeviceAuthStatus::Dead {
                                self.end_on_revocation(transport, streams).await;
                                break;
                            }
                        }
                        None => gate_open = false,
                    }
                }
                frame = inbound.recv() => {
                    let Some(frame) = frame else { break };
                    if DeviceAuthStatus::session(self.core.authenticator.as_ref(), &self.auth) == DeviceAuthStatus::Dead {
                        self.end_on_revocation(transport, streams).await;
                        break;
                    }
                    if matches!(
                        self.on_client_frame(transport, &device, &frame, streams, &stream_tx).await,
                        Flow::End
                    ) {
                        break;
                    }
                }
                message = stream_rx.recv() => {
                    let Some(message) = message else { break };
                    if let Some(open) = message.stream_id().and_then(|id| streams.get(&id)) {
                        if DeviceAuthStatus::authorize(
                            self.core.authenticator.as_ref(),
                            &device,
                            Credential::Presented(open.bearer.as_deref()),
                        ) != DeviceAuthStatus::Live {
                            self.end_on_revocation(transport, streams).await;
                            break;
                        }
                    }
                    if matches!(
                        message,
                        TunnelMessage::HttpResponseEnd { .. } | TunnelMessage::StreamReset { .. }
                    ) {
                        if let Some(stream_id) = message.stream_id() {
                            streams.remove(&stream_id);
                        }
                    }
                    if self.deliver(transport, message).await.is_err() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    match self.recheck_gate(streams, &device) {
                        // `Pending` and `NoCredential` are not passes, but the handshake
                        // deadline and the first-request deadline above are what end such a
                        // session, and neither is reset by anything.
                        DeviceAuthStatus::Pending
                        | DeviceAuthStatus::Live
                        | DeviceAuthStatus::NoCredential => {}
                        DeviceAuthStatus::Dead => {
                            self.end_on_revocation(transport, streams).await;
                            break;
                        }
                    }
                }
            }
        }
        abort_streams(streams);
    }

    async fn end_on_revocation(
        &self,
        transport: &mut NoiseTransport,
        streams: &mut HashMap<u32, OpenStream>,
    ) {
        abort_streams(streams);
        let _ = self
            .send_message(transport, &goodbye(REASON_CREDENTIAL_DEAD))
            .await;
        self.evict(REASON_CREDENTIAL_DEAD).await;
    }

    /// Ends the session because the client overflowed its inbound queue.
    async fn end_on_overflow(
        &self,
        transport: &mut NoiseTransport,
        streams: &mut HashMap<u32, OpenStream>,
    ) {
        warn!("client inbound queue overflowed; ending the session");
        abort_streams(streams);
        let _ = self
            .send_message(transport, &goodbye(REASON_INBOUND_OVERFLOW))
            .await;
        self.evict(REASON_INBOUND_OVERFLOW).await;
    }

    /// Re-checks the credential of every open stream and of the session's last request.
    ///
    /// A session that has presented **no** credential returns [`DeviceAuthStatus::NoCredential`],
    /// never [`DeviceAuthStatus::Live`]: there is nothing to authorise, so nothing is passed.
    fn recheck_gate(
        &self,
        streams: &HashMap<u32, OpenStream>,
        device: &DevicePublicKey,
    ) -> DeviceAuthStatus {
        let auth = self.core.authenticator.as_ref();
        for open in streams.values() {
            if DeviceAuthStatus::authorize(
                auth,
                device,
                Credential::Presented(open.bearer.as_deref()),
            ) != DeviceAuthStatus::Live
            {
                return DeviceAuthStatus::Dead;
            }
        }
        DeviceAuthStatus::session(auth, &self.auth)
    }

    /// Seals and queues one outbound message.
    async fn send_message(
        &self,
        transport: &mut NoiseTransport,
        message: &TunnelMessage,
    ) -> Result<(), RelayError> {
        let frame = transport.seal_message(message)?;
        self.send_frame(&frame).await
    }

    /// Delivers one message produced by a per-stream task.
    async fn deliver(
        &self,
        transport: &mut NoiseTransport,
        message: TunnelMessage,
    ) -> Result<(), RelayError> {
        let frame = match transport.seal_message(&message) {
            Ok(frame) => frame,
            Err(err) => {
                let Some(stream_id) = message.stream_id() else {
                    return Err(err);
                };
                debug!(
                    stream_id,
                    error = error_kind(&err),
                    "resetting a stream whose message could not be encoded"
                );
                let reset = TunnelMessage::StreamReset {
                    stream_id,
                    reason: REASON_HEAD_TOO_LARGE.to_string(),
                };
                return self.send_message(transport, &reset).await;
            }
        };
        self.send_frame(&frame).await
    }

    /// Queues one already-sealed endpoint frame for this session's client.
    async fn send_frame(&self, frame: &[u8]) -> Result<(), RelayError> {
        let encoded = wire::encode_hub_to_client(self.session_id, frame);
        self.push_raw(encoded).await
    }

    /// Queues one already-encoded relay message, applying backpressure to this session only.
    async fn push_raw(&self, bytes: Vec<u8>) -> Result<(), RelayError> {
        match self.core.outbox.push(&self.outbound, bytes).await {
            Ok(()) => Ok(()),
            Err(err) => {
                warn!(
                    error = error_kind(&err),
                    "outbound frame could not be queued; ending this session"
                );
                Err(err)
            }
        }
    }

    /// Tells the relay to evict this session now, freeing its client slot immediately.
    ///
    /// Best effort and bounded: an eviction notice is what releases the relay's slot, but a
    /// wedged outbound path must not hold the teardown open for [`OUTBOUND_SEND_TIMEOUT`].
    async fn evict(&self, reason: &str) {
        let Ok(encoded) = RelayControl::Evict {
            session_id: self.session_id,
            reason: reason.to_string(),
        }
        .encode() else {
            return;
        };
        let _ = tokio::time::timeout(
            EVICT_SEND_TIMEOUT,
            self.core.outbox.push(&self.outbound, encoded),
        )
        .await;
    }

    /// Handles one inbound frame from the client.
    async fn on_client_frame(
        &self,
        transport: &mut NoiseTransport,
        device: &DevicePublicKey,
        frame: &[u8],
        streams: &mut HashMap<u32, OpenStream>,
        stream_tx: &mpsc::Sender<TunnelMessage>,
    ) -> Flow {
        let message = match transport.open_message(frame) {
            Ok(message) => message,
            Err(err) => {
                debug!(error = error_kind(&err), "rejecting unopenable frame");
                let _ = self.send_message(transport, &goodbye("frame rejected")).await;
                self.evict("frame rejected").await;
                return Flow::End;
            }
        };

        match message {
            TunnelMessage::HttpRequest { stream_id, head } => {
                if streams.contains_key(&stream_id) {
                    let _ = self
                        .send_message(
                            transport,
                            &TunnelMessage::StreamReset {
                                stream_id,
                                reason: "stream already open".to_string(),
                            },
                        )
                        .await;
                    return Flow::Continue;
                }
                if streams.len() >= self.core.config.max_streams_per_session {
                    let _ = self
                        .send_message(
                            transport,
                            &TunnelMessage::StreamReset {
                                stream_id,
                                reason: "too many concurrent streams".to_string(),
                            },
                        )
                        .await;
                    return Flow::Continue;
                }

                // Only the FIRST `Authorization` header reaches the authenticator, and a
                // `Connection` header that names it would make the local writer strip the very
                // header the gate approved. Both are smuggling primitives, so the request is
                // refused — not the session: a hostile request must not cost a legitimate client
                // its other streams.
                if let Some(reason) = ambiguous_credential(&head) {
                    debug!(stream_id, "rejecting a request with an ambiguous credential");
                    let _ = self
                        .send_message(
                            transport,
                            &TunnelMessage::StreamReset {
                                stream_id,
                                reason: reason.to_string(),
                            },
                        )
                        .await;
                    return Flow::Continue;
                }

                // The credential is checked on every request, not only at handshake time, so a
                // session that was live when it started cannot outlive a revocation.
                let bearer = head.header("authorization").map(str::to_owned);
                if DeviceAuthStatus::authorize(
                    self.core.authenticator.as_ref(),
                    device,
                    Credential::Presented(bearer.as_deref()),
                ) != DeviceAuthStatus::Live
                {
                    self.end_on_revocation(transport, streams).await;
                    return Flow::End;
                }
                // Only a verified bearer satisfies the first-request deadline.
                self.auth.record(bearer.clone());

                let body = match head.body() {
                    Ok(body) => body,
                    Err(err) => {
                        debug!(
                            stream_id,
                            error = error_kind(&err),
                            "rejecting request body"
                        );
                        let _ = self
                            .send_message(
                                transport,
                                &TunnelMessage::StreamReset {
                                    stream_id,
                                    reason: "malformed request body".to_string(),
                                },
                            )
                            .await;
                        return Flow::Continue;
                    }
                };

                let forwarded = prepare_forwarded_head(&head);
                let config = Arc::clone(&self.core.config);
                let tx = stream_tx.clone();
                let join = tokio::spawn(run_stream(
                    stream_id,
                    forwarded,
                    body,
                    *device,
                    config,
                    tx,
                ));
                streams.insert(
                    stream_id,
                    OpenStream {
                        abort: join.abort_handle(),
                        bearer,
                    },
                );
                Flow::Continue
            }
            TunnelMessage::StreamReset { stream_id, .. } => {
                if let Some(open) = streams.remove(&stream_id) {
                    open.abort.abort();
                }
                Flow::Continue
            }
            TunnelMessage::Goodbye { .. } => Flow::End,
            // A client must never send a response-direction message.
            TunnelMessage::HttpResponseHead { .. }
            | TunnelMessage::HttpResponseBody { .. }
            | TunnelMessage::HttpResponseEnd { .. } => {
                let _ = self
                    .send_message(transport, &goodbye("protocol violation"))
                    .await;
                self.evict("protocol violation").await;
                Flow::End
            }
        }
    }
}

/// Maps a handshake failure to the reason the relay is told to evict for.
fn handshake_evict_reason(err: &RelayError) -> &'static str {
    match err {
        RelayError::Timeout(_) => REASON_HANDSHAKE_TIMEOUT,
        RelayError::Unauthorized(_) => REASON_DEVICE_NOT_ENROLLED,
        _ => REASON_HANDSHAKE_FAILED,
    }
}

/// Compares two public byte strings without an early exit.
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

/// Returns why `head` may not carry a gated credential, or `None` when it is unambiguous.
fn ambiguous_credential(head: &HttpRequestHead) -> Option<&'static str> {
    let authorization = head
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .count();
    if authorization > 1 {
        return Some(REASON_DUPLICATE_AUTHORIZATION);
    }
    let stripped = head
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("authorization"));
    if stripped {
        return Some(REASON_AUTHORIZATION_IN_CONNECTION);
    }
    None
}

/// Returns `true` when a client-supplied header must never reach the local server.
///
/// This is the whole "a relayed request must not look local" rule: a remote peer must not be
/// able to assert its own client address, its own proxy chain, or any Wrath provenance of its
/// own choosing. The exact list comes from [`crate::http1::is_spoofable_header`]; the two prefix
/// rules go further, because a household must not depend on an enumeration staying complete.
fn is_client_asserted_provenance(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    crate::http1::is_spoofable_header(name)
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("x-wrath-")
}

/// Rewrites a tunneled request head for the local server.
///
/// Every client-asserted provenance header is stripped, and every `Connection` header is dropped
/// so a client cannot name the hub's own provenance headers as hop-by-hop and have the local
/// writer remove them. The hub's own markers — `X-Wrath-Transport: remote`,
/// `X-Wrath-Auth: remote` and `X-Wrath-Device-Key` — are injected by
/// [`crate::http1::write_relayed_request`], which strips again on its way out, so the values
/// that reach `wrath-server` are always the hub's and never the client's.
fn prepare_forwarded_head(head: &HttpRequestHead) -> HttpRequestHead {
    let mut forwarded = head.clone();
    forwarded.headers.retain(|(name, _)| {
        !is_client_asserted_provenance(name) && !name.eq_ignore_ascii_case("connection")
    });
    forwarded
}

// ---------------------------------------------------------------------------------------
// Per-stream forwarding
// ---------------------------------------------------------------------------------------

/// Forwards one tunneled request to the local server and streams the response back.
async fn run_stream(
    stream_id: u32,
    head: HttpRequestHead,
    body: Vec<u8>,
    device: DevicePublicKey,
    config: Arc<HubTunnelConfig>,
    tx: mpsc::Sender<TunnelMessage>,
) {
    match forward_request(stream_id, &head, &body, device, &config, &tx).await {
        Ok(StreamOutcome::Stalled) => {
            warn!(
                stream_id,
                "session outbound queue stalled; resetting the stream"
            );
            deliver_reset(&tx, stream_id, REASON_SESSION_STALLED).await;
        }
        Ok(StreamOutcome::Complete) => {}
        Err(err) => {
            debug!(stream_id, error = error_kind(&err), "tunnel stream failed");
            deliver_reset(&tx, stream_id, "local request failed").await;
        }
    }
}

/// How one stream's local exchange ended.
enum StreamOutcome {
    /// Every message reached the session.
    Complete,
    /// The session's queue refused a message of this stream.
    Stalled,
}

/// Performs the local HTTP exchange for one stream.
async fn forward_request(
    stream_id: u32,
    head: &HttpRequestHead,
    body: &[u8],
    device: DevicePublicKey,
    config: &HubTunnelConfig,
    tx: &mpsc::Sender<TunnelMessage>,
) -> Result<StreamOutcome, RelayError> {
    let mut stream = tokio::time::timeout(
        config.request_timeout,
        TcpStream::connect(config.local_addr.as_str()),
    )
    .await
    .map_err(|_| RelayError::Timeout("local connect exceeded the request timeout".to_string()))??;
    // The relayed writer strips every spoofable header again on its way out and stamps the
    // provenance markers itself, so the values `wrath-server` reads are the hub's own.
    crate::http1::write_relayed_request(
        &mut stream,
        &config.local_addr,
        head,
        body,
        &device,
    )
    .await?;

    let mut reader = crate::http1::ResponseReader::new(stream).with_request_method(&head.method);
    let response_head = tokio::time::timeout(
        config.request_timeout,
        reader.read_head(wire::MAX_HEAD_BYTES),
    )
    .await
    .map_err(|_| {
        RelayError::Timeout("local response head exceeded the request timeout".to_string())
    })??;
    let head_message = TunnelMessage::HttpResponseHead {
        stream_id,
        head: response_head,
    };
    if head_message.encode().is_err() {
        debug!(stream_id, "local response head does not fit in a tunnel frame");
        let _ = send_to_session(
            tx,
            TunnelMessage::StreamReset {
                stream_id,
                reason: REASON_HEAD_TOO_LARGE.to_string(),
            },
        )
        .await;
        return Ok(StreamOutcome::Complete);
    }
    if !send_to_session(tx, head_message).await {
        return Ok(StreamOutcome::Stalled);
    }

    // No deadline here, on purpose: this loop is what carries SSE events for hours.
    while let Some(chunk) = reader.read_body_chunk(wire::MAX_BODY_CHUNK_BYTES).await? {
        if !send_to_session(
            tx,
            TunnelMessage::HttpResponseBody {
                stream_id,
                data: chunk,
            },
        )
        .await
        {
            return Ok(StreamOutcome::Stalled);
        }
    }
    if !send_to_session(tx, TunnelMessage::HttpResponseEnd { stream_id }).await {
        return Ok(StreamOutcome::Stalled);
    }
    Ok(StreamOutcome::Complete)
}

/// Hands one message to the session task, failing closed if the session is gone.
async fn send_to_session(tx: &mpsc::Sender<TunnelMessage>, message: TunnelMessage) -> bool {
    match tx.try_send(message) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(message)) => {
            tokio::time::timeout(STREAM_SEND_TIMEOUT, tx.send(message))
                .await
                .is_ok_and(|result| result.is_ok())
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// Hands a terminal `StreamReset` to the session, waiting for it to accept messages again.
async fn deliver_reset(tx: &mpsc::Sender<TunnelMessage>, stream_id: u32, reason: &str) {
    let reset = TunnelMessage::StreamReset {
        stream_id,
        reason: reason.to_string(),
    };
    for _ in 0..RESET_DELIVERY_ATTEMPTS {
        match tokio::time::timeout(STREAM_SEND_TIMEOUT, tx.send(reset.clone())).await {
            Ok(Ok(())) => return,
            Ok(Err(_)) => return,
            Err(_) => continue,
        }
    }
    warn!(
        stream_id,
        "session never accepted a stream reset; the session is ending anyway"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{DeviceKeypair, HubKeypair};
    use crate::household::HouseholdRole;
    use chrono::{DateTime, Utc};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wrath_core::{
        BusAction, Grant, GrantConstraints, GrantEffect, GrantTarget, Path, PathGlob, PathTree,
        PrincipalId, PrincipalKind, SchemaPattern, SubscriberClass,
    };

    const ZONE_GLOB: &str = "/zones/alpha/**";

    fn zone_alpha_tree() -> PathTree {
        let tree = PathTree::new();
        let path = Path::new("/zones/alpha").unwrap();
        tree.register(path, Vec::new(), Vec::new()).unwrap();
        tree
    }

    fn allow_grant(principal: &PrincipalId, expires_at: Option<DateTime<Utc>>) -> Grant {
        Grant::new(
            principal.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new(ZONE_GLOB).unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        )
        .with_constraints(GrantConstraints {
            max_rate: None,
            deny_tainted_llm: false,
            expires_at,
            max_hops: None,
        })
    }

    fn mint_bearer(table: &GrantTable, principal: &PrincipalId) -> String {
        table
            .mint_stream_token(
                principal,
                GrantTarget::PathGlob(PathGlob::new(ZONE_GLOB).unwrap()),
                SchemaPattern::Any,
                3_600,
            )
            .unwrap()
            .encode_bearer()
            .unwrap()
    }

    fn guest() -> PrincipalId {
        PrincipalId::new("/principals/guest-alpha").unwrap()
    }

    #[test]
    fn gate_accepts_a_bearer_for_a_principal_with_a_live_allow_grant() {
        let tree = zone_alpha_tree();
        assert!(tree.resolve(&Path::new("/zones/alpha").unwrap()).is_some());

        let table = Arc::new(GrantTable::new());
        let principal = guest();
        table.register_principal(
            principal.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );
        table
            .add_grant_as(&PrincipalId::root(), allow_grant(&principal, None))
            .unwrap();

        let bearer = mint_bearer(&table, &principal);
        let gate = GrantTableSessionGate::new(Arc::clone(&table));
        assert!(gate.check(Some(&format!("Bearer {bearer}"))).is_ok());
    }

    #[test]
    fn gate_rejects_missing_malformed_and_garbage_credentials() {
        let table = Arc::new(GrantTable::new());
        let gate = GrantTableSessionGate::new(Arc::clone(&table));

        assert!(matches!(
            gate.check(None),
            Err(RelayError::Unauthorized(message)) if message == "missing tunnel credential"
        ));
        for raw in [
            "Basic abcdef",
            "Bearer",
            "Bearer   ",
            "wrath_cap_not-a-token",
            "Bearer wrath_cap_!!!!",
            "",
        ] {
            assert!(
                matches!(gate.check(Some(raw)), Err(RelayError::Unauthorized(_))),
                "expected {raw:?} to be rejected"
            );
        }
    }

    #[test]
    fn gate_accepts_a_lowercase_scheme_and_surrounding_whitespace() {
        let table = Arc::new(GrantTable::new());
        let principal = guest();
        table
            .add_grant_as(&PrincipalId::root(), allow_grant(&principal, None))
            .unwrap();
        let bearer = mint_bearer(&table, &principal);
        let gate = GrantTableSessionGate::new(Arc::clone(&table));

        assert!(gate.check(Some(&format!("  bearer {bearer}  "))).is_ok());
    }

    #[test]
    fn gate_rejects_a_token_after_its_principal_is_revoked() {
        let table = Arc::new(GrantTable::new());
        let principal = guest();
        table
            .add_grant_as(&PrincipalId::root(), allow_grant(&principal, None))
            .unwrap();
        let bearer = mint_bearer(&table, &principal);
        let gate = GrantTableSessionGate::new(Arc::clone(&table));
        assert!(gate.check(Some(&format!("Bearer {bearer}"))).is_ok());

        table
            .revoke_all_for_principal(&principal, &PrincipalId::root())
            .unwrap();

        assert!(matches!(
            gate.check(Some(&format!("Bearer {bearer}"))),
            Err(RelayError::Unauthorized(message)) if message == "tunnel credential is no longer live"
        ));
    }

    #[test]
    fn gate_rejects_a_principal_whose_only_grant_expired() {
        let table = Arc::new(GrantTable::new());
        let principal = guest();
        table
            .add_grant_as(
                &PrincipalId::root(),
                allow_grant(&principal, Some(Utc::now() + chrono::Duration::milliseconds(120))),
            )
            .unwrap();
        let bearer = mint_bearer(&table, &principal);
        let gate = GrantTableSessionGate::new(Arc::clone(&table));

        std::thread::sleep(Duration::from_millis(400));

        assert!(matches!(
            gate.check(Some(&format!("Bearer {bearer}"))),
            Err(RelayError::Unauthorized(message)) if message == "principal holds no live grants"
        ));
    }

    #[test]
    fn gate_accepts_root_with_no_grants_in_the_table() {
        let table = Arc::new(GrantTable::new());
        let bearer = mint_bearer(&table, &PrincipalId::root());
        let gate = GrantTableSessionGate::new(Arc::clone(&table));
        assert!(gate.check(Some(&format!("Bearer {bearer}"))).is_ok());
    }

    #[test]
    fn parse_bearer_only_accepts_the_bearer_scheme() {
        assert_eq!(parse_bearer("Bearer abc"), Some("abc"));
        assert_eq!(parse_bearer("  bearer   abc  "), Some("abc"));
        assert_eq!(parse_bearer("BEARER abc"), Some("abc"));
        assert_eq!(parse_bearer("Basic abc"), None);
        assert_eq!(parse_bearer("abc"), None);
        assert_eq!(parse_bearer("Bearer "), None);
        assert_eq!(parse_bearer(""), None);
    }

    // -- device authentication -----------------------------------------------------------

    #[test]
    fn a_headerless_request_keeps_the_deadline_and_is_rechecked_by_the_watcher() {
        let auth = EnrolledDeviceAuthenticator::new(Arc::new(PermissiveSessionGate));
        let device = DeviceKeypair::generate().expect("csprng").public_key();
        auth.enroll(device);
        let session = SessionAuth::new();
        session.record(Some("premature".into()));
        assert_eq!(
            DeviceAuthStatus::session(&auth, &session),
            DeviceAuthStatus::Pending
        );

        session.record_device(device, Duration::ZERO);
        let deadline = session.first_request_deadline().unwrap();
        session.record(None);
        session.record_device(device, Duration::from_secs(30));
        assert_eq!(session.first_request_deadline(), Some(deadline));
        assert!(deadline <= tokio::time::Instant::now());
        assert_eq!(
            DeviceAuthStatus::session(&auth, &session),
            DeviceAuthStatus::NoCredential
        );

        let strict = EnrolledDeviceAuthenticator::new(Arc::new(GrantTableSessionGate::new(
            Arc::new(GrantTable::new()),
        )));
        strict.enroll(device);
        assert_eq!(
            DeviceAuthStatus::session(&strict, &session),
            DeviceAuthStatus::Dead
        );
        session.record(Some("Bearer verified".into()));
        assert_eq!(session.first_request_deadline(), None);
        assert_eq!(
            DeviceAuthStatus::session(&auth, &session),
            DeviceAuthStatus::Live
        );
    }

    #[test]
    fn an_unenrolled_device_is_refused_and_a_revoked_one_stops_being_enrolled() {
        let auth = EnrolledDeviceAuthenticator::new(Arc::new(PermissiveSessionGate));
        let device = DeviceKeypair::generate().expect("csprng").public_key();
        assert!(!auth.is_device_enrolled(&device));

        auth.enroll(device);
        assert!(auth.is_device_enrolled(&device));
        assert_eq!(auth.enrolled_count(), 1);

        auth.revoke(&device);
        assert!(!auth.is_device_enrolled(&device));
        assert_eq!(auth.enrolled_count(), 0);
    }

    #[test]
    fn remote_access_is_separate_from_enrolment() {
        let auth = EnrolledDeviceAuthenticator::new(Arc::new(PermissiveSessionGate));
        let device = DeviceKeypair::generate().expect("csprng").public_key();
        auth.enroll(device);
        assert!(auth.remote_allowed(&device));

        auth.deny_remote(device);
        assert!(auth.is_device_enrolled(&device), "still enrolled");
        assert!(!auth.remote_allowed(&device), "but not remotely");

        auth.allow_remote(&device);
        assert!(auth.remote_allowed(&device));
    }

    #[test]
    fn the_authenticator_delegates_credential_checks_to_its_gate() {
        struct CountingGate(AtomicUsize);
        impl SessionGate for CountingGate {
            fn check(&self, bearer: Option<&str>) -> Result<(), RelayError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                if bearer.is_some() {
                    Ok(())
                } else {
                    Err(RelayError::Unauthorized("missing".to_string()))
                }
            }
        }
        let gate = Arc::new(CountingGate(AtomicUsize::new(0)));
        let auth = EnrolledDeviceAuthenticator::new(Arc::clone(&gate) as Arc<dyn SessionGate>);
        let device = DeviceKeypair::generate().expect("csprng").public_key();
        auth.enroll(device);
        assert!(auth.check_credential(&device, Some("Bearer x")).is_ok());
        assert!(auth.check_credential(&device, None).is_err());
        assert_eq!(gate.0.load(Ordering::SeqCst), 2);
    }

    // -- the household-backed authenticator ------------------------------------------------

    /// A directory with an admin (and the admin's device) plus one member with their own device.
    fn household_fixture() -> (
        Arc<HouseholdDirectory>,
        Arc<GrantTable>,
        PrincipalId,
        DevicePublicKey,
        PrincipalId,
        DevicePublicKey,
    ) {
        let table = Arc::new(GrantTable::new());
        let tree = Arc::new(zone_alpha_tree());
        let directory = Arc::new(HouseholdDirectory::new(
            Arc::clone(&table),
            tree,
            [9u8; 32],
        ));
        let admin = PrincipalId::new("/people/admin-1").expect("principal");
        let admin_device = DeviceKeypair::generate().expect("csprng").public_key();
        directory
            .bootstrap_admin_with_device(&admin, &admin_device, Utc::now())
            .expect("bootstrap the admin and their device");

        let member = PrincipalId::new("/people/member-1").expect("principal");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("grant the member role");
        let member_device = DeviceKeypair::generate().expect("csprng").public_key();
        directory
            .enroll_device(&admin, &member, &member_device, Utc::now())
            .expect("enrol the member device");

        // Every role is local-only by default, so this fixture takes the Admin's explicit
        // opt-in — for themselves and for the member — because these tests exercise the remote
        // authenticator.
        directory
            .set_remote_allowed(&admin, &admin, true)
            .expect("an admin may opt themselves in to remote access");
        directory
            .set_remote_allowed(&admin, &member, true)
            .expect("an admin may opt a member in to remote access");

        (directory, table, admin, admin_device, member, member_device)
    }

    fn household_authenticator(
        directory: &Arc<HouseholdDirectory>,
        table: &Arc<GrantTable>,
    ) -> HouseholdDeviceAuthenticator {
        HouseholdDeviceAuthenticator::new(
            Arc::clone(directory),
            Arc::new(GrantTableSessionGate::new(Arc::clone(table))),
        )
    }

    #[test]
    fn the_household_authenticator_admits_an_enrolled_device_and_its_own_credential() {
        let (directory, table, admin, admin_device, member, member_device) = household_fixture();
        let auth = household_authenticator(&directory, &table);

        assert!(auth.is_device_enrolled(&admin_device));
        assert!(auth.is_device_enrolled(&member_device));
        assert!(auth.remote_allowed(&admin_device));
        assert!(auth.remote_allowed(&member_device));

        // A device the household never enrolled is nothing at all.
        let stranger = DeviceKeypair::generate().expect("csprng").public_key();
        assert!(!auth.is_device_enrolled(&stranger));
        assert!(!auth.remote_allowed(&stranger));
        assert!(auth.check_credential(&stranger, Some("Bearer x")).is_err());

        let member_bearer = mint_bearer(&table, &member);
        assert!(
            auth.check_credential(&member_device, Some(&format!("Bearer {member_bearer}")))
                .is_ok(),
            "an enrolled device presenting its own principal's credential is admitted"
        );
        let admin_bearer = mint_bearer(&table, &admin);
        assert!(
            auth.check_credential(&admin_device, Some(&format!("Bearer {admin_bearer}")))
                .is_ok()
        );
    }

    #[test]
    fn the_household_authenticator_refuses_another_principals_credential() {
        let (directory, table, admin, admin_device, member, member_device) = household_fixture();
        let auth = household_authenticator(&directory, &table);

        let admin_bearer = mint_bearer(&table, &admin);
        let member_bearer = mint_bearer(&table, &member);

        // The exact attack the binding exists for: Device B (the member's phone) presents
        // Device A's (the admin's) perfectly valid token.
        assert!(
            matches!(
                auth.check_credential(&member_device, Some(&format!("Bearer {admin_bearer}"))),
                Err(RelayError::Unauthorized(message))
                    if message.contains("different principal")
            ),
            "an enrolled device must never speak for another principal"
        );
        // And the mirror image.
        assert!(auth
            .check_credential(&admin_device, Some(&format!("Bearer {member_bearer}")))
            .is_err());
        // Root's token is a live credential too, and is refused just the same.
        let root_bearer = mint_bearer(&table, &PrincipalId::root());
        assert!(auth
            .check_credential(&member_device, Some(&format!("Bearer {root_bearer}")))
            .is_err());
    }

    #[test]
    fn the_household_authenticator_sees_revocation_and_the_remote_flag_live() {
        let (directory, table, admin, _admin_device, member, member_device) = household_fixture();
        let auth = household_authenticator(&directory, &table);
        let bearer = mint_bearer(&table, &member);
        let header = format!("Bearer {bearer}");
        assert!(auth
            .check_credential(&member_device, Some(header.as_str()))
            .is_ok());

        // An Admin switches the member's remote access off. The device is still enrolled, but
        // the next re-check must refuse it.
        directory
            .set_remote_allowed(&admin, &member, false)
            .expect("turn remote access off");
        assert!(
            auth.is_device_enrolled(&member_device),
            "still enrolled locally"
        );
        assert!(!auth.remote_allowed(&member_device));
        assert!(auth
            .check_credential(&member_device, Some(header.as_str()))
            .is_err());

        // Switching it back on restores access.
        directory
            .set_remote_allowed(&admin, &member, true)
            .expect("turn remote access on");
        assert!(auth.remote_allowed(&member_device));
        assert!(auth
            .check_credential(&member_device, Some(header.as_str()))
            .is_ok());

        // Revoking the member revokes their device key and kills their grants.
        directory
            .revoke_member(&admin, &member)
            .expect("revoke the member");
        assert!(!auth.is_device_enrolled(&member_device));
        assert!(!auth.remote_allowed(&member_device));
        assert!(auth
            .check_credential(&member_device, Some(header.as_str()))
            .is_err());
    }

    #[test]
    fn the_household_authenticator_refuses_a_missing_or_malformed_credential() {
        let (directory, table, _admin, _admin_device, member, member_device) = household_fixture();
        let auth = household_authenticator(&directory, &table);

        assert!(auth.check_credential(&member_device, None).is_err());
        for raw in ["Basic abc", "Bearer", "wrath_cap_!!!!", ""] {
            assert!(
                auth.check_credential(&member_device, Some(raw)).is_err(),
                "expected {raw:?} to be refused"
            );
        }
        // A structurally valid token for the right principal but minted by another table is
        // refused by the gate's signature check before the binding is even reached.
        let other_table = GrantTable::new();
        other_table.register_principal(
            member.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );
        other_table
            .add_grant_as(&PrincipalId::root(), allow_grant(&member, None))
            .expect("install a grant in the other table");
        let forged = other_table
            .mint_stream_token(
                &member,
                GrantTarget::PathGlob(PathGlob::new(ZONE_GLOB).unwrap()),
                SchemaPattern::Any,
                3_600,
            )
            .unwrap()
            .encode_bearer()
            .unwrap();
        assert!(auth
            .check_credential(&member_device, Some(&format!("Bearer {forged}")))
            .is_err());
    }

    // -- provenance stamping -------------------------------------------------------------

    #[test]
    fn forwarded_headers_are_stripped_before_the_local_writer_sees_them() {
        let head = HttpRequestHead::new(
            "GET",
            "/v1/paths",
            vec![
                ("Accept".to_string(), "application/json".to_string()),
                ("Forwarded".to_string(), "for=203.0.113.9".to_string()),
                ("X-Forwarded-For".to_string(), "203.0.113.9".to_string()),
                ("x-forwarded-host".to_string(), "evil.invalid".to_string()),
                ("X-Real-IP".to_string(), "203.0.113.9".to_string()),
                ("True-Client-IP".to_string(), "203.0.113.9".to_string()),
                ("CF-Connecting-IP".to_string(), "203.0.113.9".to_string()),
                ("X-Wrath-Auth".to_string(), "local".to_string()),
                ("x-wrath-anything".to_string(), "local".to_string()),
                (
                    "Connection".to_string(),
                    "x-wrath-auth, x-wrath-device-key".to_string(),
                ),
                ("Authorization".to_string(), "Bearer abc".to_string()),
            ],
            b"",
        );

        let forwarded = prepare_forwarded_head(&head);
        let names: Vec<String> = forwarded
            .headers
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect();

        for forbidden in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-real-ip",
            "true-client-ip",
            "cf-connecting-ip",
            "x-wrath-auth",
            "x-wrath-anything",
            // A client-controlled `Connection` header is a strip list for the local writer, so
            // it must never survive to name the hub's own provenance headers.
            "connection",
        ] {
            assert!(
                !names.iter().any(|name| name == forbidden),
                "{forbidden} must not reach the local server"
            );
        }
        // The credential and ordinary headers survive.
        assert_eq!(forwarded.header("authorization"), Some("Bearer abc"));
        assert_eq!(forwarded.header("accept"), Some("application/json"));
        assert_eq!(forwarded.method, "GET");
        assert_eq!(forwarded.uri, "/v1/paths");
    }

    #[test]
    fn ambiguous_credentials_are_refused() {
        let mut head = HttpRequestHead::new(
            "GET",
            "/x",
            vec![
                ("Authorization".to_string(), "Bearer a".to_string()),
                ("authorization".to_string(), "Bearer b".to_string()),
            ],
            b"",
        );
        assert_eq!(
            ambiguous_credential(&head),
            Some(REASON_DUPLICATE_AUTHORIZATION)
        );

        head.headers = vec![
            ("Authorization".to_string(), "Bearer a".to_string()),
            ("Connection".to_string(), "keep-alive, Authorization".to_string()),
        ];
        assert_eq!(
            ambiguous_credential(&head),
            Some(REASON_AUTHORIZATION_IN_CONNECTION)
        );

        head.headers = vec![("Authorization".to_string(), "Bearer a".to_string())];
        assert_eq!(ambiguous_credential(&head), None);
    }

    // -- configuration -------------------------------------------------------------------

    fn valid_config() -> HubTunnelConfig {
        HubTunnelConfig {
            enabled: true,
            relay_url: "wss://relay.example".to_string(),
            allow_loopback_ws: false,
            tls_root_certs: Some(Arc::new(rustls::RootCertStore::empty())),
            local_addr: "127.0.0.1:8080".to_string(),
            max_sessions: 8,
            max_streams_per_session: 8,
            handshake_timeout: Duration::from_secs(10),
            first_request_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            gate_check_interval: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(1),
        }
    }

    #[test]
    fn validate_accepts_a_valid_config() {
        assert!(valid_config().validate().is_ok());
    }

    #[test]
    fn the_default_config_requires_wss_and_refuses_plaintext() {
        let config = HubTunnelConfig {
            enabled: true,
            relay_url: "ws://relay.example".to_string(),
            ..HubTunnelConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(RelayError::RelayUrl(_))
        ));
    }

    /// The default posture: a hub is LAN-only and dials no relay until its owner opts in.
    #[test]
    fn the_default_config_is_disabled_and_connect_refuses_to_dial() {
        assert!(
            !HubTunnelConfig::default().enabled,
            "the outbound relay tunnel must be off by default"
        );

        // Even a configuration that is otherwise perfect — a valid `wss://` URL, pinned roots, a
        // loopback local address and bounded limits — is refused while `enabled` is false.
        let mut config = valid_config();
        config.enabled = false;
        let refused = config.validate();
        assert!(
            matches!(
                &refused,
                Err(RelayError::Config(message))
                    if message == "remote relay tunnel is disabled by default; \
                        set enabled = true to opt in"
            ),
            "a disabled tunnel must fail closed, got: {refused:?}"
        );

        // The same config with the opt-in is valid.
        config.enabled = true;
        assert!(config.validate().is_ok());
    }

    /// The opt-in gate runs **before** any socket work: a disabled tunnel must not even resolve
    /// or connect, so a relay that is not there can never be dialled by accident.
    #[tokio::test]
    async fn connect_refuses_to_dial_a_relay_while_the_tunnel_is_disabled() {
        // A relay that *would* answer if it were ever dialled.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            // If the hub dials, this accepts. It must never be reached.
            let accepted = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
            assert!(
                accepted.is_err(),
                "a disabled hub tunnel must never dial the relay"
            );
        });

        let mut config = valid_config();
        config.relay_url = format!("ws://{addr}");
        config.allow_loopback_ws = true;
        config.tls_root_certs = None;
        config.enabled = false;

        let result = connect(config, keyring(), permissive_authenticator()).await;
        let refused = result.err();
        assert!(
            matches!(
                &refused,
                Some(RelayError::Config(message))
                    if message == "remote relay tunnel is disabled by default; \
                        set enabled = true to opt in"
            ),
            "connect must fail closed without dialling, got: {refused:?}"
        );
        relay.await.unwrap();
    }

    /// `HubTunnelConfig::default()` with nothing else changed must be refused too, so a caller
    /// that spreads the default into a struct literal cannot silently enable remote access.
    #[test]
    fn a_default_config_cannot_be_turned_on_by_a_struct_update_alone() {
        let config = HubTunnelConfig {
            relay_url: "wss://relay.example".to_string(),
            tls_root_certs: Some(Arc::new(rustls::RootCertStore::empty())),
            ..HubTunnelConfig::default()
        };
        assert!(!config.enabled);
        assert!(matches!(config.validate(), Err(RelayError::Config(_))));
    }

    #[test]
    fn validate_rejects_a_non_loopback_or_unparseable_local_addr() {
        for addr in ["192.0.2.10:8080", "0.0.0.0:8080", "[2001:db8::1]:8080"] {
            let mut config = valid_config();
            config.local_addr = addr.to_string();
            assert!(
                matches!(
                    config.validate(),
                    Err(RelayError::InvalidConfig(message))
                        if message == "local_addr must be a loopback address"
                ),
                "expected {addr} to be rejected"
            );
        }

        let mut config = valid_config();
        config.local_addr = "not-an-address".to_string();
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));
    }

    #[test]
    fn validate_requires_tls_roots_for_wss() {
        let mut config = valid_config();
        config.tls_root_certs = None;
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(message)) if message.contains("tls_root_certs")
        ));
    }

    #[test]
    fn validate_allows_loopback_ws_only_with_the_flag() {
        let mut config = valid_config();
        config.relay_url = "ws://127.0.0.1:9001".to_string();
        config.tls_root_certs = None;
        assert!(config.validate().is_err());

        config.allow_loopback_ws = true;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validate_rejects_a_bad_relay_url() {
        for bad in [
            "https://relay.example",
            "wss://relay.example?x=1",
            "wss://relay.example#frag",
            "WSS://relay.example",
            "",
        ] {
            let mut config = valid_config();
            config.relay_url = bad.to_string();
            assert!(
                matches!(config.validate(), Err(RelayError::RelayUrl(_))),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_rejects_unbounded_or_zero_limits() {
        let mut config = valid_config();
        config.max_sessions = 0;
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut config = valid_config();
        config.max_streams_per_session = 0;
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut config = valid_config();
        config.max_streams_per_session = wire::MAX_TUNNEL_STREAMS + 1;
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        for mutate in [
            |config: &mut HubTunnelConfig| config.handshake_timeout = Duration::ZERO,
            |config: &mut HubTunnelConfig| config.first_request_timeout = Duration::ZERO,
            |config: &mut HubTunnelConfig| config.request_timeout = Duration::ZERO,
            |config: &mut HubTunnelConfig| config.connect_timeout = Duration::ZERO,
            |config: &mut HubTunnelConfig| config.gate_check_interval = Duration::ZERO,
        ] {
            let mut config = valid_config();
            mutate(&mut config);
            assert!(matches!(
                config.validate(),
                Err(RelayError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn validate_bounds_the_revocation_check_interval() {
        let mut config = valid_config();
        config.gate_check_interval = Duration::from_millis(49);
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut config = valid_config();
        config.gate_check_interval = Duration::from_secs(61);
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut config = valid_config();
        config.gate_check_interval = MIN_GATE_CHECK_INTERVAL;
        assert!(config.validate().is_ok());
        config.gate_check_interval = MAX_GATE_CHECK_INTERVAL;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validate_bounds_the_keepalive_interval() {
        let mut config = valid_config();
        config.keepalive_interval = Duration::from_millis(999);
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut config = valid_config();
        config.keepalive_interval = Duration::ZERO;
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut config = valid_config();
        config.keepalive_interval = MAX_KEEPALIVE_INTERVAL + Duration::from_secs(1);
        assert!(matches!(
            config.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut config = valid_config();
        config.keepalive_interval = MIN_KEEPALIVE_INTERVAL;
        assert!(config.validate().is_ok());
        config.keepalive_interval = MAX_KEEPALIVE_INTERVAL;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn the_connector_is_plaintext_only_for_a_validated_loopback_relay() {
        let mut config = valid_config();
        config.relay_url = "ws://127.0.0.1:9001".to_string();
        config.tls_root_certs = None;
        config.allow_loopback_ws = true;
        assert!(matches!(
            config.connector().expect("connector"),
            tokio_tungstenite::Connector::Plain
        ));

        // The same URL without the flag is refused by the connector too, because the policy
        // lives in exactly one place.
        config.allow_loopback_ws = false;
        assert!(matches!(
            config.connector(),
            Err(RelayError::RelayUrl(_))
        ));
    }

    // -- connect -------------------------------------------------------------------------

    fn keyring() -> HubKeyring {
        HubKeyring::new(HubKeypair::generate().expect("csprng"))
    }

    fn permissive_authenticator() -> Arc<dyn DeviceAuthenticator> {
        Arc::new(EnrolledDeviceAuthenticator::new(Arc::new(
            PermissiveSessionGate,
        )))
    }

    #[tokio::test]
    async fn connect_against_a_relay_that_closes_immediately_does_not_hang() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            drop(websocket);
        });

        let mut config = valid_config();
        config.relay_url = format!("ws://{addr}");
        config.allow_loopback_ws = true;
        config.tls_root_certs = None;
        config.connect_timeout = Duration::from_secs(2);

        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            async {
                let tunnel = connect(config, keyring(), permissive_authenticator()).await?;
                tunnel.wait().await
            },
        )
        .await;
        assert!(outcome.is_ok(), "connect must not hang");
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn connect_refuses_a_relay_that_never_issues_a_challenge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            // Read the hub hello and then say nothing at all.
            let _ = websocket.next().await;
            tokio::time::sleep(Duration::from_millis(800)).await;
        });

        let mut config = valid_config();
        config.relay_url = format!("ws://{addr}");
        config.allow_loopback_ws = true;
        config.tls_root_certs = None;
        config.connect_timeout = Duration::from_millis(300);

        let result = connect(config, keyring(), permissive_authenticator()).await;
        assert!(
            matches!(result, Err(RelayError::Timeout(_)) | Err(RelayError::RelayClosed(_))),
            "a relay that never challenges must not be served"
        );
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn connect_completes_registration_against_a_cooperative_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = keyring();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let hello = match websocket.next().await {
                Some(Ok(Message::Binary(bytes))) => RelayControl::decode(&bytes).expect("hello"),
                other => panic!("expected a hello, got {other:?}"),
            };
            let RelayControl::HubHello { hub_id } = hello else {
                panic!("expected HubHello");
            };
            let nonce = [7u8; 32];
            let challenge = RelayControl::HubChallenge { nonce }
                .encode()
                .expect("challenge");
            websocket
                .send(Message::binary(challenge))
                .await
                .expect("send");
            websocket.flush().await.expect("flush");
            let register = match websocket.next().await {
                Some(Ok(Message::Binary(bytes))) => RelayControl::decode(&bytes).expect("register"),
                other => panic!("expected a register, got {other:?}"),
            };
            let RelayControl::HubRegister { proof } = register else {
                panic!("expected HubRegister");
            };
            // The relay verifies the proof exactly as the real one does.
            crate::crypto::verify_hub_challenge(&nonce, &hub_id, &proof).expect("proof verifies");
            let registered = RelayControl::HubRegistered {
                hub_id,
                key_epoch: proof.key_epoch,
            }
            .encode()
            .expect("registered");
            websocket
                .send(Message::binary(registered))
                .await
                .expect("send");
            websocket.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let mut config = valid_config();
        config.relay_url = format!("ws://{addr}");
        config.allow_loopback_ws = true;
        config.tls_root_certs = None;
        config.connect_timeout = Duration::from_secs(2);

        let tunnel = connect(config, expected, permissive_authenticator())
            .await
            .expect("registers");
        assert_eq!(tunnel.session_count(), 0);
        tunnel.shutdown().await;
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn a_local_server_receives_the_stamped_request() {
        // End-to-end-ish: a real local HTTP server, and a request head rewritten by the hub.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let read = socket.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..read]).to_string();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            raw
        });

        let device = DeviceKeypair::generate().expect("csprng").public_key();
        let head = HttpRequestHead::new(
            "GET",
            "/v1/paths",
            vec![
                ("X-Forwarded-For".to_string(), "203.0.113.9".to_string()),
                ("X-Wrath-Auth".to_string(), "local".to_string()),
                ("Connection".to_string(), "x-wrath-device-key".to_string()),
                ("Accept".to_string(), "application/json".to_string()),
            ],
            b"",
        );
        let forwarded = prepare_forwarded_head(&head);
        let mut socket = TcpStream::connect(addr).await.unwrap();
        crate::http1::write_relayed_request(
            &mut socket,
            &addr.to_string(),
            &forwarded,
            b"",
            &device,
        )
        .await
        .expect("writes");
        let raw = server.await.unwrap();
        assert!(!raw.to_ascii_lowercase().contains("x-forwarded-for"));
        assert!(!raw.to_ascii_lowercase().contains("x-wrath-auth: local"));
        assert!(raw.contains("X-Wrath-Transport: remote"));
        assert!(raw.contains("X-Wrath-Auth: remote"));
        assert!(
            raw.contains(&format!("X-Wrath-Device-Key: {}", device.to_b64())),
            "the device key marker must survive a client-supplied Connection strip list; RAW:\n{raw}"
        );
    }
}
