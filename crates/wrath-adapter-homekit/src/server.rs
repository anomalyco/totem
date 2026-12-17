//! HAP-IP HTTP/1.1 + `EVENT/1.0` TCP server over plaintext pairing and
//! ChaCha20-Poly1305 encrypted HAP sessions.
//!
//! Hardened against LAN DoS and stale-session authorization bugs:
//! - Bounded concurrent TCP connection cap via `tokio::sync::Semaphore`, with a per-peer-IP cap
//!   and a share of permits reserved for peers that completed Pair-Verify
//! - Unverified handshake deadline that bounds **every** plaintext step, including response writes
//!   and the number of pipelined plaintext requests
//! - TTL-bounded global Pair-Setup lease (short provisional M1 grant, extended only by a valid M3
//!   proof) + per-peer-IP M1 cooldown + `spawn_blocking` SRP modpows
//! - Per-request *and* per-`PUT`-item `PairingStore::get_pairing` authorization re-check
//! - Infallible per-connection `CancellationToken` revocation closing all sessions of a removed controller
//! - Rate-limited unauthenticated `POST /identify`
//! - Bounded request shapes (body size, item counts, id-list length) answered with HAP status codes
//! - Bounded per-connection plaintext accumulation and outbound queue with non-blocking EVENT sends
//! - Log records never carry raw attacker bytes: only an error kind, a length and a short
//!   `escape_debug`-escaped prefix, rate-limited per peer
//!
//! # Multi-controller concurrency model
//!
//! Every accepted TCP connection gets its **own** `handle_connection` task, its **own**
//! `PairVerifyState` (fresh ephemeral X25519 keys, therefore fresh
//! `Control-Read/Write-Encryption-Key` pairs), and its **own**
//! [`HapFrameReader`]/[`HapFrameWriter`] pair. Because HAP R2 Section 6.5.2 derives the
//! ChaCha20-Poly1305 nonce from a per-direction 64-bit frame counter, and both the key and
//! the counter are owned by exactly one connection, two controllers can never share or
//! desynchronise a nonce. Four or more simultaneous encrypted sessions (iPhone + iPad +
//! HomePod + Apple TV) therefore run fully in parallel.
//!
//! ## Why HTTP responses and `EVENT/1.0` frames can never interleave
//!
//! On one connection there is exactly **one** owner of the TCP write half and of the
//! `HapFrameWriter`: the spawned writer task. Nothing else ever touches them —
//! `stream.into_split()` moves `OwnedWriteHalf` into that task and it is never cloned or
//! re-borrowed. Both kinds of outbound bytes reach it through the *same* bounded
//! `mpsc` channel:
//!
//! * HTTP responses are enqueued by the reader loop via `out_tx`.
//! * `EVENT/1.0` frames are enqueued by [`BridgeState::broadcast_characteristic_updates`]
//!   via the `Sender` clone stored in the subscriber table.
//!
//! The writer task pulls one `OutboundCommand` at a time and calls
//! `HapFrameWriter::write_encrypted`, which seals the whole message into consecutive
//! AEAD frames and only then writes and flushes it. Since the channel is FIFO and the
//! task is single, a response is either entirely before or entirely after an event; a
//! partial HTTP head can never be followed by an `EVENT/1.0` start line. The plaintext
//! handshake phase writes responses directly to the `TcpStream`, but that phase has no
//! event traffic and completes before the split.
//!
//! ## Slow, stalled or dead controllers
//!
//! Cross-controller isolation comes from three rules:
//!
//! 1. `broadcast_characteristic_updates` only ever uses `try_send`, so a full outbound
//!    queue for one controller can never block the bus task or another controller.
//! 2. Every wait in the **unverified** phase (read, response write, response flush) is bounded:
//!    each plaintext write/flush by [`DEFAULT_PLAINTEXT_WRITE_TIMEOUT`] and the whole step by the
//!    handshake deadline, so a peer that never reads cannot pin a connection permit. On a
//!    **verified** session every write, response enqueue and writer join is bounded by a timeout,
//!    but an idle *read* deliberately is **not**: an Apple home hub that only listens must never be
//!    dropped for inbound silence (HAP has no keepalive frame), so dead verified peers are left to
//!    TCP keepalive and, when the connection cap is actually reached, to
//!    [`BridgeState::evict_longest_idle_verified`], which evicts the longest-idle verified session.
//! 3. No `parking_lot` guard is ever held across an `.await`, so one connection cannot
//!    stall the shared subscriber table or mapper.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use wrath_adapter_sdk::wrath_core::{
    AdapterContext, CoreError, CorrelationId, Event, EventKind, GrantTarget, Origin, Path,
    PathGlob, RejectionReason, SchemaName, SchemaPattern, Subscription, ThingId, ThingRecord,
};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::http::{
    encode_hap_event, try_parse_request, HapHttpRequest, HapHttpResponse, HttpError,
};
use crate::mapper::{
    hap_uuid, BridgeMapper, BridgeMetadata, HapStatus, PendingAidWrite, ProjectionRegistry, WriteResolution,
};
use crate::mdns::{Advertiser, BridgeMode, HapServiceAdvertisement};
use crate::pairing::{
    handle_pairings, PairSetupState, PairVerifyState, SessionKeys, VerifiedController,
};
use crate::session::{
    HapFrameReader, HapFrameWriter, SessionPlaintextBudget, MAX_SESSION_PLAINTEXT_BYTES,
};
use crate::store::{PairingStore, PairingStoreError};
use crate::tlv8::{TlvErrorCode, TlvList, TlvTag};
use tokio::sync::OwnedSemaphorePermit;

/// Default maximum concurrent TCP connections accepted by the HAP-IP server.
///
/// Must comfortably exceed the number of simultaneous Apple Home controllers a household
/// runs (iPhone + iPad + HomePod + Apple TV is already 4).
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Default maximum number of simultaneous TCP connections accepted from one peer IP address.
///
/// Bounds how much of the global connection cap a single LAN host (or a NAT boundary) can
/// consume, so one hostile host cannot reject every real controller.
pub const DEFAULT_MAX_CONNECTIONS_PER_PEER: usize = 8;

/// Upper bound on the number of connection permits reserved for peers that completed Pair-Verify.
///
/// The actual reservation is `min(MAX_RESERVED_VERIFIED_CONNECTIONS, max_connections / 4)` so a
/// small `max_connections` keeps its full unauthenticated capacity.
pub const MAX_RESERVED_VERIFIED_CONNECTIONS: usize = 8;

/// Default maximum time an unverified connection may remain in plaintext/handshake mode.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default inbound-silence threshold used **only** to pick a verified session to evict when the
/// connection cap is reached.
///
/// Inbound silence alone never closes a verified session: an Apple home hub (HomePod, Apple TV)
/// that subscribes and then only listens must keep receiving `EVENT/1.0` frames. Dead peers are
/// reaped by TCP keepalive; this threshold only decides which verified session is the least
/// valuable when a new connection has to be admitted.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default TTL on the global Pair-Setup lease so a stalled client cannot DoS pairing.
pub const DEFAULT_PAIR_SETUP_LEASE_TTL: Duration = Duration::from_secs(30);

/// Upper bound on the provisional Pair-Setup lease granted to an M1 that has not yet proved
/// possession of the setup code.
///
/// A bare M1 must not be able to hold the global lease for the full
/// [`DEFAULT_PAIR_SETUP_LEASE_TTL`]: the grant is only extended to the configured TTL once a
/// valid M3 proof arrives.
pub const DEFAULT_PAIR_SETUP_M1_LEASE_TTL: Duration = Duration::from_secs(5);

/// Base per-peer-IP cooldown armed when a Pair-Setup M1 lease ends without any M3 arriving.
///
/// Doubles for each further unprogressed M1 from the same peer IP (see
/// [`MAX_PAIR_SETUP_M1_PEER_COOLDOWN`]) so a peer that needs no setup code cannot make a real
/// controller receive `kTLVError_Busy` indefinitely.
pub const DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN: Duration = Duration::from_secs(5);

/// Ceiling on the escalated per-peer-IP Pair-Setup M1 cooldown.
pub const MAX_PAIR_SETUP_M1_PEER_COOLDOWN: Duration = Duration::from_secs(60);

/// Maximum number of retained per-peer-IP Pair-Setup M1 cooldown records.
pub const MAX_PAIR_SETUP_PEER_ENTRIES: usize = 256;

/// Maximum time one plaintext handshake response write plus flush may take.
///
/// The plaintext phase writes straight to the `TcpStream` (no writer task exists yet), so an
/// unauthenticated peer that never reads must not be able to pin a connection permit.
pub const DEFAULT_PLAINTEXT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of pipelined plaintext requests processed out of one socket read.
///
/// A peer that pipelines more than this in a single read is an attack, not a controller: the
/// leftovers stay buffered and are only served after more bytes arrive, so the handshake deadline
/// still bounds the connection.
pub const MAX_PLAINTEXT_REQUESTS_PER_STEP: usize = 8;

/// Maximum number of plaintext requests one connection may serve before it must upgrade to an
/// encrypted HAP session.
///
/// A connection that exhausts this without completing Pair-Verify is closed immediately, which
/// releases its permits instead of waiting for the handshake deadline.
pub const MAX_PLAINTEXT_REQUESTS_PER_CONNECTION: usize = 32;

/// Overall deadline for one `PUT /characteristics` request.
///
/// Without it, a 256-item body bounded only by `request_deadline_ms` per item could keep
/// dispatching Wrath Requests for ~21 minutes after the controller was removed.
/// Leave room for a garage door's 45 second confirmation window plus network time.
pub const DEFAULT_PUT_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Default Wrath request deadline, in milliseconds, for an Apple Home write to a protected
/// device (a lock, garage door, security system or valve: every
/// [`SafetyClass::Critical`](wrath_adapter_sdk::wrath_core::SafetyClass::Critical) projection).
///
/// Such a write may first wait for a person's approval, and a garage door then takes up to its
/// integration's confirmation time (45 s by default for Genie Aladdin Connect) to report that it
/// finished. The everyday 5 s budget would cut both short, so the door would be reported as
/// failed while it was still moving.
pub const DEFAULT_CRITICAL_REQUEST_DEADLINE_MS: u64 = 90_000;

/// Minimum time between two accessory-database refreshes triggered by events from Things that
/// are not (yet) mapped to a HAP AID.
///
/// A burst of events from one unmapped Thing must not force a full rebuild per event. A later
/// event, or any `GET /accessories` / `GET /characteristics`, still refreshes unconditionally, so
/// no topology change is lost — only delayed by at most this cooldown.
pub const DEFAULT_UNMAPPED_REFRESH_COOLDOWN: Duration = Duration::from_secs(1);

/// Unprojectable devices can keep reporting indefinitely.
const MAX_UNMAPPED_FACTS: usize = 2048;

/// Minimum time between two malformed-request warnings logged for one peer IP address.
pub const DEFAULT_MALFORMED_WARN_COOLDOWN: Duration = Duration::from_secs(10);

/// Maximum number of retained per-peer-IP malformed-request warning cooldown records.
pub const MAX_MALFORMED_WARN_PEER_ENTRIES: usize = 256;

/// Maximum number of bytes of attacker-supplied request text that may reach a log record.
///
/// The text is truncated at a UTF-8 boundary and then `escape_debug`-escaped, so it can never
/// inject a newline or a terminal escape sequence into the log stream.
pub const MAX_LOGGED_REQUEST_TEXT_BYTES: usize = 64;

/// Default cooldown between unauthenticated `POST /identify` invocations.
pub const DEFAULT_IDENTIFY_COOLDOWN: Duration = Duration::from_secs(5);

/// Maximum number of characteristic objects accepted in one `PUT /characteristics` body.
///
/// HAP R2 caps a bridge at 150 accessories (Section 6.6); 256 items leaves headroom for a
/// bulk `ev` subscription toggle while bounding the work one request can force.
pub const MAX_PUT_CHARACTERISTICS_ITEMS: usize = 256;

/// Maximum number of `aid.iid` pairs accepted in one `GET /characteristics?id=` query.
pub const MAX_GET_CHARACTERISTICS_IDS: usize = 256;

/// Maximum byte length of the raw `id` query-string value in `GET /characteristics`.
pub const MAX_ID_QUERY_BYTES: usize = 4096;

/// Maximum accepted `PUT /characteristics` body size in bytes.
///
/// Sized so a maximal request still fits inside the per-session plaintext budget exported
/// by `session.rs` ([`MAX_SESSION_PLAINTEXT_BYTES`]) once the 16 KiB header allowance from
/// `http.rs` is added: `16 KiB + 32 KiB = 48 KiB < 64 KiB`. A legitimate 256-item write body
/// is only a few kilobytes, so anything larger is an attack, not a batch.
///
/// The relationship to the transport-wide [`crate::http::MAX_BODY_BYTES`] (256 KiB) is
/// documented there: that constant is a parser bound shared with the controller side, while
/// this one is the accessory-side request budget. The two are reconciled by the compile-time
/// assertions below; the session budget is a deliberate DoS bound and is never raised.
pub const MAX_CHARACTERISTICS_BODY_BYTES: usize = 32 * 1024;

// Compile-time reconciliation of the two body-size bounds (see `http::MAX_BODY_BYTES`): a
// maximal accepted HAP request (header block + body) must fit inside one session's plaintext
// budget, and every per-endpoint cap must sit inside the transport-wide parser bound.
const _: () = assert!(
    crate::http::MAX_HEADER_BYTES + MAX_CHARACTERISTICS_BODY_BYTES <= MAX_SESSION_PLAINTEXT_BYTES
);
const _: () = assert!(MAX_CHARACTERISTICS_BODY_BYTES <= crate::http::MAX_BODY_BYTES);
const _: () = assert!(MAX_ID_QUERY_BYTES <= crate::http::MAX_HEADER_BYTES);

/// Bounded capacity of the per-connection outbound command queue.
///
/// Shared by HTTP responses and `EVENT/1.0` frames, which is what guarantees they cannot
/// interleave (see the module docs).
pub const OUTBOUND_QUEUE_CAPACITY: usize = 64;

/// Maximum time the single writer task may spend writing one outbound command.
///
/// A controller that stops reading (TCP window full) cannot pin a connection permit.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time a request handler waits to enqueue its HTTP response before giving up on
/// a controller that is not draining its outbound queue.
pub const DEFAULT_RESPONSE_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time a connection waits for its writer task to finish during teardown.
pub const DEFAULT_WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum time one mDNS advertisement publish may take before it is abandoned.
///
/// Keeps a wedged mDNS responder from stalling pairing or a topology refresh.
pub const DEFAULT_ADVERTISE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a `CorrelationId -> connection` suppression entry is retained.
///
/// Entries are deliberately **not** removed when `AdapterContext::request` returns: the
/// observer subscription can deliver the matching `Response` event after the request
/// future resolves, and dropping the entry early would let a controller receive an
/// `EVENT/1.0` echo of its own write (HAP R2 Section 6.8).
pub const ORIGINATOR_SUPPRESSION_TTL: Duration = Duration::from_secs(30);

/// Hard cap on retained `CorrelationId -> connection` suppression entries.
pub const MAX_ORIGINATOR_SUPPRESSION_ENTRIES: usize = 1024;

/// Longest `ttl` a controller may ask for in `PUT /prepare`, in milliseconds.
///
/// HAP Timed Writes exist to prove a controller is present right now; a long TTL would turn
/// that proof into a standing permission, so the bridge caps it well below a minute.
pub const MAX_TIMED_WRITE_TTL_MS: u64 = 30_000;

/// Shortest `ttl` a controller may ask for in `PUT /prepare`, in milliseconds.
pub const MIN_TIMED_WRITE_TTL_MS: u64 = 1;

/// Hard cap on simultaneously open Timed Write sessions.
///
/// Each entry is a few bytes and expires on its own TTL; the cap only stops a controller
/// from opening unbounded sessions instead of reusing one.
pub const MAX_TIMED_WRITE_SESSIONS: usize = 64;

/// Smallest snapshot dimension a controller may request from `POST /resource`, in pixels.
pub const MIN_SNAPSHOT_DIMENSION: u32 = 16;

/// Largest snapshot width a controller may request from `POST /resource`, in pixels.
pub const MAX_SNAPSHOT_WIDTH: u32 = 3840;

/// Largest snapshot height a controller may request from `POST /resource`, in pixels.
pub const MAX_SNAPSHOT_HEIGHT: u32 = 2160;

/// Largest snapshot body this bridge will serve, in bytes.
///
/// A snapshot travels inside one HAP session's frames; anything larger is a provider bug or
/// an attack, never a real JPEG.
pub const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// Why a snapshot could not be produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    /// No snapshot provider is registered for this accessory.
    Unavailable,
    /// The provider failed (camera offline, encoder error, ...).
    Failed(String),
    /// The provider returned something that is not a JPEG, or is too large.
    InvalidPayload,
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => write!(f, "no snapshot provider is registered"),
            Self::Failed(detail) => write!(f, "snapshot provider failed: {detail}"),
            Self::InvalidPayload => write!(f, "snapshot provider returned an invalid payload"),
        }
    }
}

/// Pluggable camera snapshot source for `POST /resource`.
///
/// A provider is synchronous on purpose: it is called from the connection task, and a real
/// camera bridge hook is expected to hand back an already-encoded JPEG (or to fail fast).
/// The bridge validates the result — JPEG magic bytes and size — before it reaches the wire,
/// so a provider can never make the bridge serve arbitrary bytes.
pub trait SnapshotProvider: Send + Sync + std::fmt::Debug {
    /// Returns a JPEG snapshot of accessory `aid` at `width` x `height` pixels.
    fn snapshot(&self, aid: u64, width: u32, height: u32) -> Result<Vec<u8>, SnapshotError>;
}

/// Snapshot provider backed by a closure, for tests and simple integrations.
#[derive(Clone)]
pub struct FnSnapshotProvider {
    #[allow(clippy::type_complexity)]
    inner: Arc<dyn Fn(u64, u32, u32) -> Result<Vec<u8>, SnapshotError> + Send + Sync>,
}

impl std::fmt::Debug for FnSnapshotProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnSnapshotProvider")
    }
}

impl FnSnapshotProvider {
    /// Wraps `f` as a [`SnapshotProvider`].
    pub fn new(
        f: impl Fn(u64, u32, u32) -> Result<Vec<u8>, SnapshotError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner: Arc::new(f),
        }
    }
}

impl SnapshotProvider for FnSnapshotProvider {
    fn snapshot(&self, aid: u64, width: u32, height: u32) -> Result<Vec<u8>, SnapshotError> {
        (self.inner)(aid, width, height)
    }
}

/// One open HAP Timed Write session (`PUT /prepare`).
#[derive(Debug, Clone, Copy)]
struct TimedWriteSession {
    expires_at: tokio::time::Instant,
    /// Connection that opened the session: a `pid` is only valid for its own controller.
    conn_id: Uuid,
}

/// Configuration for the HomeKit HAP-IP Bridge server.
#[derive(Debug, Clone)]
pub struct HomeKitBridgeConfig {
    /// Human-readable bridge name shown in Apple Home and mDNS.
    pub bridge_name: String,
    /// Bonjour hostname advertised in SRV records (e.g. `"wrath-bridge.local."`).
    pub host_name: String,
    /// Model string advertised in Accessory Information and mDNS `md`.
    pub model: String,
    /// Optional 4-character alphanumeric Setup ID for mDNS Setup Hash (`sh`).
    pub setup_id: Option<String>,
    /// Wrath path glob defining which Things this bridge observes and controls.
    /// Defaults to the narrow `/rooms/**` subtree (not global `/**`).
    pub scope: PathGlob,
    /// Primary paths to omit from Apple Home within the scope.
    pub exclude: Vec<PathGlob>,
    /// Also expose virtual groups as accessories alongside individual devices.
    pub include_groups: bool,
    /// Allow paired controllers to operate protected devices without a Wrath approval.
    pub allow_critical_control: bool,
    /// Request deadline in milliseconds when translating Apple Home writes to Wrath Requests.
    pub request_deadline_ms: u64,
    /// Request deadline in milliseconds for a write to a protected device (see
    /// [`DEFAULT_CRITICAL_REQUEST_DEADLINE_MS`]). The larger of this and
    /// `request_deadline_ms` is used.
    ///
    /// Apple Home is answered within [`HomeKitBridgeConfig::put_total_timeout`] whatever this
    /// says: when the answer is not back by then, the write is reported as timed out
    /// (`-70408 OperationTimedOut`). A direct garage target can be acknowledged sooner (see
    /// `garage_target_ack_wait`). The Wrath request keeps its own deadline,
    /// so an approval the owner is still being asked for stays open and a door that is moving is
    /// still confirmed (or reported as not confirmed) by its integration.
    pub critical_request_deadline_ms: u64,
    /// Wait for immediate errors before acknowledging a single garage door target
    /// when critical control is allowed without approval. Confirmation continues on the bus.
    pub garage_target_ack_wait: Duration,
    /// How long one `PUT /characteristics` may take in total before every unanswered item is
    /// reported as `-70408 OperationTimedOut` (see [`DEFAULT_PUT_TOTAL_TIMEOUT`]).
    pub put_total_timeout: Duration,
    /// Maximum concurrent HAP-IP TCP connections accepted by the bridge.
    pub max_connections: usize,
    /// Maximum number of simultaneous connections accepted from one peer IP address.
    pub max_connections_per_peer: usize,
    /// Maximum duration an unverified connection may spend before completing Pair-Verify.
    pub handshake_timeout: Duration,
    /// Inbound-silence threshold used only to choose a verified session to evict when
    /// `max_connections` is reached. Inbound silence alone never closes a verified session.
    pub idle_timeout: Duration,
    /// Maximum time one connection may hold the global Pair-Setup lease.
    pub pair_setup_lease_ttl: Duration,
    /// Minimum cooldown between unauthenticated `POST /identify` calls when unpaired.
    pub identify_cooldown: Duration,
    /// Whether this server is a `ci=2` bridge or a standalone accessory (camera, doorbell,
    /// television). See [`BridgeMode`].
    pub mode: BridgeMode,
    /// Require a HAP Timed Write (`PUT /prepare`) before writing any characteristic of a
    /// [`SafetyClass::Critical`](wrath_adapter_sdk::wrath_core::SafetyClass::Critical) projection.
    ///
    /// A `pid` that is present on a write item is **always** validated against an open,
    /// unexpired session owned by the same connection, whatever this flag says — a
    /// controller that sends a `pid` is explicitly claiming to be inside a timed write, and
    /// that claim is checked. The flag only decides whether a write that carries *no* `pid`
    /// at all is refused.
    ///
    /// Defaults to `false`: this repository's own controller adapter
    /// (`wrath-adapter-homekit-controller`) does not implement `PUT /prepare` yet, so
    /// requiring a `pid` by default would refuse every lock, garage-door, security-system
    /// and valve write it makes. Deployments whose controllers do support Timed Writes
    /// should turn this on; the enforcement path itself is identical either way.
    pub require_timed_writes: bool,
    /// Camera snapshot source for `POST /resource`. `None` answers every snapshot request
    /// with `-70409 ResourceDoesNotExist`.
    pub snapshot_provider: Option<Arc<dyn SnapshotProvider>>,
}

impl Default for HomeKitBridgeConfig {
    fn default() -> Self {
        Self {
            bridge_name: "Wrath Bridge".to_string(),
            host_name: "wrath-bridge.local.".to_string(),
            model: "Wrath-Bridge".to_string(),
            setup_id: Some("TOTM".to_string()),
            scope: PathGlob::new("/rooms/**").expect("static default scope valid"),
            exclude: Vec::new(),
            include_groups: false,
            allow_critical_control: false,
            request_deadline_ms: 5_000,
            critical_request_deadline_ms: DEFAULT_CRITICAL_REQUEST_DEADLINE_MS,
            garage_target_ack_wait: Duration::from_millis(2_500),
            put_total_timeout: DEFAULT_PUT_TOTAL_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_connections_per_peer: DEFAULT_MAX_CONNECTIONS_PER_PEER,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            pair_setup_lease_ttl: DEFAULT_PAIR_SETUP_LEASE_TTL,
            identify_cooldown: DEFAULT_IDENTIFY_COOLDOWN,
            mode: BridgeMode::Bridge,
            require_timed_writes: false,
            snapshot_provider: None,
        }
    }
}

struct EventSubscriber {
    controller_id: Vec<u8>,
    watched: HashSet<(u64, u64)>,
    tx: mpsc::Sender<OutboundCommand>,
    cancel: CancellationToken,
    /// Last time this verified session delivered an inbound frame.
    ///
    /// Only used to pick an eviction victim when the connection cap is reached: inbound silence
    /// alone never closes a verified session (an Apple home hub may only ever listen).
    last_inbound: Instant,
}

enum OutboundCommand {
    Send(Vec<u8>),
    Close,
}

/// Global Pair-Setup lease grant.
struct PairSetupLeaseEntry {
    owner: Uuid,
    peer: IpAddr,
    /// Absolute expiry of the current grant.
    expires_at: Instant,
    phase: PairLeasePhase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PairLeasePhase {
    ProvisionalAwaitingM3,
    ProvisionalSawM3,
    Extended,
}

/// Per-peer-IP Pair-Setup M1 cooldown record.
struct PairSetupM1Cooldown {
    until: Instant,
    strikes: u32,
}

/// Which Pair-Setup step an inbound `POST /pair-setup` body carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairSetupRequestKind {
    /// `kTLVState_M1`: starts a fresh handshake and only earns a short provisional lease.
    M1,
    /// `kTLVState_M3`: proves possession of the setup code.
    M3,
    /// `kTLVState_M5`: the encrypted controller-info exchange.
    M5,
    /// Anything else, including an undecodable body: treated as a handshake start.
    Other,
}

impl PairSetupRequestKind {
    /// Classifies a `/pair-setup` request body by its `kTLVState` byte.
    ///
    /// An undecodable or state-less body is reported as [`PairSetupRequestKind::Other`], which is
    /// handled as conservatively as an M1.
    fn from_body(body: &[u8]) -> Self {
        let state = TlvList::decode(body)
            .ok()
            .and_then(|tlv| tlv.require_u8(TlvTag::STATE).ok());
        match state {
            Some(0x01) => Self::M1,
            Some(0x03) => Self::M3,
            Some(0x05) => Self::M5,
            _ => Self::Other,
        }
    }

    /// `true` when this request may open a new handshake and therefore needs the global lease.
    fn starts_handshake(self) -> bool {
        !matches!(self, Self::M3 | Self::M5)
    }
}

/// A retained `CorrelationId -> originating connection` suppression record.
struct OriginatorEntry {
    conn_id: Uuid,
    recorded_at: Instant,
}

type CharacteristicUpdate = (u64, u64, Value);
type BroadcastTarget = (mpsc::Sender<OutboundCommand>, Vec<CharacteristicUpdate>);

/// Shown on the integration when too many wrong codes were tried (see
/// [`crate::pairing::MAX_PAIR_SETUP_ATTEMPTS`]).
pub const PAIRING_LOCKED_REASON: &str = "Too many wrong pairing codes were tried, so it no longer accepts new pairings. To pair again with a new code, run `wrath integrations remove homekit`, then `wrath integrations add homekit`";

/// Shared runtime state for the HAP-IP Bridge server.
pub(crate) struct BridgeState {
    pub(crate) ctx: AdapterContext,
    pub(crate) config: HomeKitBridgeConfig,
    pub(crate) store: Arc<dyn PairingStore>,
    pub(crate) advertiser: Arc<dyn Advertiser>,
    commands: mpsc::Sender<(Command, oneshot::Sender<Result<(), HapStatus>>)>,
    snapshot: watch::Receiver<Arc<Snapshot>>,
    bridge_thing_id: Option<ThingId>,
    pub(crate) setup_attempts: crate::pairing::SetupAttempts,
    pair_setup_lease: Mutex<Option<PairSetupLeaseEntry>>,
    pair_setup_m1_cooldowns: Mutex<HashMap<IpAddr, PairSetupM1Cooldown>>,
    last_unpaired_identify: Mutex<Option<Instant>>,
    /// Per-peer-IP cooldown on malformed-request warnings.
    malformed_warn_cooldowns: Mutex<HashMap<IpAddr, Instant>>,
    subscribers: RwLock<HashMap<Uuid, EventSubscriber>>,
    /// Tracks originating HAP connection per in-flight Wrath Request so responses
    /// are never echoed back as `EVENT/1.0` to the writing controller (HAP R2 Section 6.8).
    in_flight_originators: RwLock<HashMap<CorrelationId, OriginatorEntry>>,
}

#[derive(Clone)]
struct Snapshot {
    mapper: BridgeMapper,
    timed_writes: HashMap<u64, TimedWriteSession>,
}

pub(crate) enum Command {
    Refresh,
    Publish,
    Prepare(Uuid, u64, tokio::time::Instant),
    Label(Event),
    Event(Event, Option<Uuid>),
    ReconcileDoor(ThingId),
}

/// Only this task updates the projection. Connection tasks await Wrath approvals
/// independently so their replies can still be observed and other clients served.
pub(crate) struct BridgeOwner {
    pub(crate) state: Arc<BridgeState>,
    commands: mpsc::Receiver<(Command, oneshot::Sender<Result<(), HapStatus>>)>,
    snapshots: watch::Sender<Arc<Snapshot>>,
    current: Arc<Snapshot>,
    topology: Option<Value>,
    last_unmapped_refresh: Option<tokio::time::Instant>,
    unmapped_facts: BTreeMap<(ThingId, SchemaName), Value>,
    unmapped_order: VecDeque<(ThingId, SchemaName)>,
    last_published: Option<HapServiceAdvertisement>,
    bound_port: u16,
}

impl BridgeOwner {
    pub(crate) fn new(
        ctx: AdapterContext,
        config: HomeKitBridgeConfig,
        store: Arc<dyn PairingStore>,
        advertiser: Arc<dyn Advertiser>,
        registry: ProjectionRegistry,
        bound_port: u16,
        bridge_thing_id: Option<ThingId>,
    ) -> Self {
        let identity = store.bridge_identity();
        let metadata = BridgeMetadata {
            name: config.bridge_name.clone(),
            manufacturer: "Wrath".to_string(),
            model: config.model.clone(),
            serial_number: identity.pairing_id,
            firmware_revision: env!("CARGO_PKG_VERSION").to_string(),
        };
        let mut mapper = BridgeMapper::with_store_and_mode(
            metadata,
            registry,
            Arc::clone(&store),
            config.mode,
        );
        mapper.include_groups = config.include_groups;
        mapper.exclude = Arc::from(config.exclude.as_slice());
        let current = Arc::new(Snapshot {
            mapper,
            timed_writes: HashMap::new(),
        });
        let (snapshots, snapshot) = watch::channel(current.clone());
        let (tx, commands) = mpsc::channel(DEFAULT_MAX_CONNECTIONS);
        let state = Arc::new(BridgeState {
            ctx,
            config,
            store,
            advertiser,
            commands: tx,
            snapshot,
            bridge_thing_id,
            setup_attempts: crate::pairing::SetupAttempts::new(),
            pair_setup_lease: Mutex::new(None),
            pair_setup_m1_cooldowns: Mutex::new(HashMap::new()),
            last_unpaired_identify: Mutex::new(None),
            malformed_warn_cooldowns: Mutex::new(HashMap::new()),
            subscribers: RwLock::new(HashMap::new()),
            in_flight_originators: RwLock::new(HashMap::new()),
        });
        Self {
            state,
            commands,
            snapshots,
            current,
            topology: None,
            last_unmapped_refresh: None,
            unmapped_facts: BTreeMap::new(),
            unmapped_order: VecDeque::new(),
            last_published: None,
            bound_port,
        }
    }

    pub(crate) async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        loop {
            let (command, reply) = tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => break,
                Some(request) = self.commands.recv() => request,
            };
            let mut result = Ok(());
            match command {
                Command::Refresh => self.refresh_and_advertise().await,
                Command::Publish => self.publish_advertisement().await,
                Command::Prepare(conn, pid, expiry) => {
                    result = self.open_timed_write(conn, pid, expiry);
                }
                Command::Label(event) => {
                    if self.apply_label_fact(&event) {
                        self.refresh_and_advertise().await;
                    }
                }
                Command::ReconcileDoor(door) => self.reconcile_door_target(door),
                Command::Event(event, writer) => self.handle_bus_event(&event, writer).await,
            }
            let _ = reply.send(result);
        }
        drop(self.commands);
        if let Err(err) = self.state.advertiser.unpublish().await {
            warn!(error = %err, "failed to unpublish HAP mDNS advertisement");
        }
    }

    /// Takes in a fact naming a device or its maker. Returns `true` when what Apple Home shows
    /// may have changed.
    pub(crate) fn apply_label_fact(&mut self, event: &Event) -> bool {
        if !matches!(event.kind, EventKind::Fact) {
            return false;
        }
        Arc::make_mut(&mut self.current)
            .mapper
            .apply_label_fact(event.thing_id, &event.schema, &event.payload)
    }

    /// Observer subscriptions deliver retained facts only once. Keep the latest
    /// payload per key until discovery, evicting the oldest keys at capacity.
    fn remember_unmapped_fact(&mut self, event: &Event) {
        let key = (event.thing_id, event.schema.clone());
        if self.unmapped_facts.insert(key.clone(), event.payload.clone()).is_some() {
            return;
        }
        self.unmapped_order.push_back(key);
        if self.unmapped_order.len() > MAX_UNMAPPED_FACTS {
            if let Some(oldest) = self.unmapped_order.pop_front() {
                self.unmapped_facts.remove(&oldest);
            }
        }
    }

    /// Discover accessories and return whether a new configuration number was committed.
    pub(crate) async fn refresh_accessories(&mut self) -> bool {
        let visible = self.state.list_visible_things();
        let mapper = &mut Arc::make_mut(&mut self.current).mapper;
        // Labels are already keyed by ThingId in the mapper, even before an AID exists.
        let mapped = mapper.sync_things(&visible);
        self.unmapped_order.retain(|key| {
            let (thing, schema) = key;
            if mapper.aid_for_thing(*thing).is_none() {
                return true;
            }
            if let Some(payload) = self.unmapped_facts.remove(key) {
                mapper.apply_wrath_event(*thing, schema, &payload);
            }
            false
        });
        let topology = structural_fingerprint(mapper.accessories_json());
        let pending = mapper.take_pending_aid_writes();
        if pending.is_empty() && !mapped && self.topology.as_ref() == Some(&topology) {
            return false;
        }
        let hash = Sha256::digest(topology.to_string()).into();
        match self.state.flush_store_writes(pending, hash, mapped).await {
            Ok(changed) => {
                self.topology = Some(topology);
                changed
            }
            Err(err) => {
                warn!(error = %err, "failed to persist HAP topology and configuration number");
                false
            }
        }
    }

    /// Serialize live topology changes, including the durable c# bump, before acknowledging GET.
    async fn refresh_and_advertise(&mut self) {
        let changed = self.refresh_accessories().await;
        self.snapshots.send_replace(self.current.clone());
        if changed {
            self.publish_advertisement().await;
        }
    }

    /// No controllers are connected yet. Publish one snapshot for the whole replay,
    /// including availability changes that produce no characteristic updates.
    pub(crate) fn drain_initial_state(&mut self, subs: &[Subscription]) {
        for sub in subs {
            while let Some(delivery) = sub.try_recv() {
                let event = delivery.event;
                if matches!(event.kind, EventKind::Fact) {
                    if self.current.mapper.aid_for_thing(event.thing_id).is_none() {
                        self.remember_unmapped_fact(&event);
                    }
                    Arc::make_mut(&mut self.current).mapper
                        .apply_wrath_event(event.thing_id, &event.schema, &event.payload);
                }
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }
        self.snapshots.send_replace(self.current.clone());
    }
}

impl BridgeState {
    pub(crate) async fn submit(&self, command: Command) -> Result<(), HapStatus> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send((command, tx))
            .await
            .map_err(|_| HapStatus::ServiceCommunicationFailure)?;
        rx.await.unwrap_or(Err(HapStatus::ServiceCommunicationFailure))
    }

    fn timed_write_allows(&self, conn_id: Uuid, pid: Option<u64>) -> bool {
        match pid {
            Some(pid) => self.snapshot.borrow().timed_writes.get(&pid).is_some_and(|session| {
                session.conn_id == conn_id && session.expires_at > tokio::time::Instant::now()
            }),
            None => !self.config.require_timed_writes,
        }
    }

    /// Queries visible Wrath Things strictly via `AdapterContext::mint_stream_token` +
    /// `AdapterContext::open_session` + `PrincipalSession::list_paths`.
    pub(crate) fn list_visible_things(&self) -> Vec<ThingRecord> {
        let Ok(token) = self.ctx.mint_stream_token(
            GrantTarget::PathGlob(self.config.scope.clone()),
            SchemaPattern::Any,
            60,
        ) else {
            return Vec::new();
        };
        let Ok(session) = self.ctx.open_session(&token) else {
            return Vec::new();
        };
        session.list_paths().unwrap_or_default()
    }

    /// Tells the hub, as this integration's connection health, that the bridge stopped taking
    /// new pairings after too many wrong codes, and how the owner starts again.
    ///
    /// Nothing is published while pairing works: the lock is only lifted by a new pairing file.
    pub(crate) fn report_pairing_lock(&self) {
        if self.store.is_paired()
            || self.store.failed_setup_attempts() < crate::pairing::MAX_PAIR_SETUP_ATTEMPTS
        {
            return;
        }
        wrath_adapter_sdk::publish_health_quietly(
            &self.ctx,
            &wrath_adapter_sdk::HealthReport::degraded(
                self.ctx.manifest().name.clone(),
                PAIRING_LOCKED_REASON,
            ),
        );
    }

    /// Persist AID assignments and the c# bump together, off the async worker.
    /// Never advertise a config number that the store failed to commit.
    async fn flush_store_writes(
        &self,
        pending: Vec<PendingAidWrite>,
        topology_hash: [u8; 32],
        mapped: bool,
    ) -> Result<bool, PairingStoreError> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            for write in &pending {
                match *write {
                    PendingAidWrite::Assign { thing_id, aid } => {
                        if let Err(err) = store.save_aid_assignment(thing_id, aid) {
                            warn!(%thing_id, aid, error = %err, "failed to persist ThingId -> AID assignment");
                        }
                    }
                    PendingAidWrite::Remove { aid, .. } => {
                        if let Err(err) = store.remove_aid_assignment(aid) {
                            warn!(aid, error = %err, "failed to remove persisted AID assignment");
                        }
                    }
                }
            }
            store.sync_topology(topology_hash, mapped)
        })
        .await
        .map_err(std::io::Error::other)?
    }

    /// Returns `true` when a malformed-request warning may be logged for `peer` right now.
    ///
    /// Attacker-controlled bytes never reach the log (see [`http_error_log_fields`]); this only
    /// bounds how often one peer can force a log record at all.
    fn allow_malformed_warn_at(&self, peer: IpAddr, now: Instant) -> bool {
        let mut guard = self.malformed_warn_cooldowns.lock();
        guard.retain(|_, last| {
            now.saturating_duration_since(*last) < DEFAULT_MALFORMED_WARN_COOLDOWN
        });
        if let Some(last) = guard.get(&peer) {
            if now.saturating_duration_since(*last) < DEFAULT_MALFORMED_WARN_COOLDOWN {
                return false;
            }
        }
        if guard.len() >= MAX_MALFORMED_WARN_PEER_ENTRIES {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, last)| **last)
                .map(|(ip, _)| *ip)
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(peer, now);
        true
    }
}

impl BridgeOwner {
    pub(crate) async fn publish_advertisement(&mut self) {
        let identity = self.state.store.bridge_identity();
        let ad = HapServiceAdvertisement {
            instance_name: self.state.config.bridge_name.clone(),
            host_name: self.state.config.host_name.clone(),
            port: self.bound_port,
            device_id: identity.pairing_id,
            model: self.state.config.model.clone(),
            config_number: identity.config_number,
            state_number: 1,
            feature_flags: 0,
            status_flags: if self.state.store.is_paired() { 0 } else { 1 },
            category_id: self.state.config.mode.category_id(),
            protocol_version: "1.1".to_string(),
            setup_id: self.state.config.setup_id.clone(),
        };

        if self
            .last_published
            .as_ref()
            .is_some_and(|prev| prev.is_redundant_with(&ad))
        {
            debug!("skipping redundant HAP mDNS advertisement publish");
            return;
        }

        let publish_res = tokio::time::timeout(
            DEFAULT_ADVERTISE_TIMEOUT,
            self.state.advertiser.publish(ad.clone()),
        )
        .await;
        match publish_res {
            Ok(Ok(())) => {
                self.last_published = Some(ad);
            }
            Ok(Err(err)) => {
                // Forget the record so the next attempt really re-advertises.
                self.last_published = None;
                warn!(error = %err, "failed to publish HAP mDNS advertisement");
            }
            Err(_) => {
                self.last_published = None;
                warn!(
                    timeout_ms = DEFAULT_ADVERTISE_TIMEOUT.as_millis() as u64,
                    "timed out publishing HAP mDNS advertisement"
                );
            }
        }
    }

    /// Opens or refreshes a HAP Timed Write session (`PUT /prepare`).
    ///
    /// A `pid` already held by a *different* live connection is refused rather than
    /// stolen: two controllers must never be able to share one procedure identifier, or a
    /// write from one could ride the other's proof of presence.
    fn open_timed_write(
        &mut self,
        conn_id: Uuid,
        pid: u64,
        expires_at: tokio::time::Instant,
    ) -> Result<(), HapStatus> {
        let now = tokio::time::Instant::now();
        if expires_at <= now {
            return Err(HapStatus::OperationTimedOut);
        }
        let sessions = &mut Arc::make_mut(&mut self.current).timed_writes;
        sessions.retain(|_, session| session.expires_at > now);
        if let Some(existing) = sessions.get(&pid) {
            if existing.conn_id != conn_id {
                return Err(HapStatus::ResourceBusy);
            }
        } else if sessions.len() >= MAX_TIMED_WRITE_SESSIONS {
            return Err(HapStatus::OutOfResources);
        }
        sessions.insert(pid, TimedWriteSession { expires_at, conn_id });
        self.snapshots.send_replace(self.current.clone());
        Ok(())
    }

    /// Send the writer a correction even when the previous target is still cached:
    /// its controller may have displayed the accepted target locally.
    fn reconcile_door_target(&mut self, door: ThingId) {
        let mapper = &self.current.mapper;
        let Some((aid, iid)) = mapper.find_characteristic(door, hap_uuid::TARGET_DOOR_STATE) else {
            return;
        };
        let Some((_, current)) = mapper.find_characteristic(door, hap_uuid::CURRENT_DOOR_STATE) else {
            return;
        };
        let Ok(state) = mapper.read_characteristic(aid, current) else { return };
        let Ok(cached) = mapper.read_characteristic(aid, iid) else { return };
        let target = match state.as_u64() {
            Some(0 | 2) => json!(0), // open or opening
            Some(1 | 3) => json!(1), // closed or closing
            // Stopped has no HAP target equivalent. Keep the last known target.
            _ => cached.clone(),
        };
        if cached != target {
            let cover = SchemaName::parse("cover@1").expect("static schema");
            Arc::make_mut(&mut self.current).mapper.apply_wrath_response(
                door, &cover, &json!({ "target_state": target }),
            );
            self.snapshots.send_replace(self.current.clone());
        }
        self.state.broadcast_characteristic_updates(&[(aid, iid, target)], None);
    }

    async fn handle_bus_event(&mut self, event: &Event, writer: Option<Uuid>) {
        let exclude = match event.kind {
            EventKind::Fact => None,
            EventKind::Response { correlation_id } if error_response_status(event).is_none() => {
                writer.or_else(|| self.state.originator_for(&correlation_id))
            }
            _ => return,
        };
        let unmapped = self.current.mapper.aid_for_thing(event.thing_id).is_none();
        let deferred = unmapped && matches!(event.kind, EventKind::Fact);
        if deferred {
            self.remember_unmapped_fact(event);
        }
        // Only observer deliveries trigger discovery. A correlated write reply
        // already has a mapped target and must not consume the cooldown.
        if writer.is_none()
            && unmapped
            && self.last_unmapped_refresh.is_none_or(|last| {
                last.elapsed() >= DEFAULT_UNMAPPED_REFRESH_COOLDOWN
            })
        {
            self.last_unmapped_refresh = Some(tokio::time::Instant::now());
            self.refresh_and_advertise().await;
        }
        // Availability can belong to a sibling that never gets an AID.
        if deferred && event.schema.as_str() != "availability@1" {
            return;
        }
        let mapper = &mut Arc::make_mut(&mut self.current).mapper;
        let updates = if matches!(event.kind, EventKind::Fact) {
            mapper.apply_wrath_event(event.thing_id, &event.schema, &event.payload)
        } else {
            mapper.apply_wrath_response(event.thing_id, &event.schema, &event.payload)
        };
        // Reachability changes read status without changing any characteristic value.
        if !updates.is_empty() || event.schema.as_str() == "availability@1" {
            self.snapshots.send_replace(self.current.clone());
        }
        if !updates.is_empty() {
            self.state.broadcast_characteristic_updates(&updates, exclude);
        }
    }
}

impl BridgeState {
    /// Records that `conn_id` originated the Wrath Request carrying `correlation_id`.
    ///
    /// The entry outlives the `AdapterContext::request` future on purpose (see
    /// [`ORIGINATOR_SUPPRESSION_TTL`]): the observer subscription may deliver the matching
    /// `Response` event after the request resolves, and a controller must never receive an
    /// `EVENT/1.0` echo of its own write.
    fn record_originator(&self, correlation_id: CorrelationId, conn_id: Uuid) {
        let now = Instant::now();
        let mut guard = self.in_flight_originators.write();
        guard.retain(|_, entry| {
            now.saturating_duration_since(entry.recorded_at) < ORIGINATOR_SUPPRESSION_TTL
        });
        if guard.len() >= MAX_ORIGINATOR_SUPPRESSION_ENTRIES {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.recorded_at)
                .map(|(cid, _)| *cid)
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(
            correlation_id,
            OriginatorEntry {
                conn_id,
                recorded_at: now,
            },
        );
    }

    /// Returns the connection that originated `correlation_id`, if it is still suppressed.
    fn originator_for(&self, correlation_id: &CorrelationId) -> Option<Uuid> {
        let now = Instant::now();
        let mut guard = self.in_flight_originators.write();
        guard.retain(|_, entry| {
            now.saturating_duration_since(entry.recorded_at) < ORIGINATOR_SUPPRESSION_TTL
        });
        guard.get(correlation_id).map(|entry| entry.conn_id)
    }

    /// Fans `updates` out as `EVENT/1.0` frames to every subscribed connection.
    ///
    /// Two invariants are enforced here:
    ///
    /// * **Subscription filtering.** A connection only receives characteristics present in
    ///   its own `ev` subscription set (`PUT /characteristics` with `"ev": true`,
    ///   HAP R2 Section 6.8). Unsubscribed characteristics are never serialised for it.
    /// * **No self-echo.** `exclude_conn` (the connection that produced the write, either
    ///   directly or via a correlated `Response` event) is skipped entirely, so a controller
    ///   never receives an event notification for its own write.
    ///
    /// Sends are strictly non-blocking (`try_send`) so a slow, stalled or dead controller
    /// can never delay the bus task or another controller's session.
    ///
    /// # Dropped `EVENT/1.0` frames
    ///
    /// When a controller's bounded outbound queue is full the frame is **dropped**, not
    /// queued and not retried: HAP R2 defines no acknowledgement or retransmission for
    /// `EVENT/1.0`, so queueing would only add latency. The authoritative value stays in
    /// the mapper and is returned by the controller's next `GET /characteristics` or
    /// `GET /accessories`, and Apple Home re-reads any characteristic it needs. Dropping is
    /// always preferable to letting one unresponsive controller apply backpressure to the
    /// Wrath bus.
    fn broadcast_characteristic_updates(
        &self,
        updates: &[CharacteristicUpdate],
        exclude_conn: Option<Uuid>,
    ) {
        let targets: Vec<BroadcastTarget> = {
            let guard = self.subscribers.read();
            guard
                .iter()
                .filter(|(&cid, _)| exclude_conn != Some(cid))
                .filter_map(|(_, sub)| {
                    let matched: Vec<CharacteristicUpdate> = updates
                        .iter()
                        .filter(|(aid, iid, _)| sub.watched.contains(&(*aid, *iid)))
                        .cloned()
                        .collect();
                    if matched.is_empty() {
                        None
                    } else {
                        Some((sub.tx.clone(), matched))
                    }
                })
                .collect()
        };

        for (tx, matched) in targets {
            let chars: Vec<Value> = matched
                .into_iter()
                .map(|(aid, iid, value)| json!({ "aid": aid, "iid": iid, "value": value }))
                .collect();
            let frame = encode_hap_event(&json!({ "characteristics": chars }));
            match tx.try_send(OutboundCommand::Send(frame)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    debug!(
                        capacity = OUTBOUND_QUEUE_CAPACITY,
                        "dropping EVENT/1.0 frame: controller outbound queue is full"
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    debug!("dropping EVENT/1.0 frame: controller connection already closed");
                }
            }
        }
    }

    fn register_subscriber(
        &self,
        conn_id: Uuid,
        controller_id: Vec<u8>,
        tx: mpsc::Sender<OutboundCommand>,
        cancel: CancellationToken,
    ) {
        self.subscribers.write().insert(
            conn_id,
            EventSubscriber {
                controller_id,
                watched: HashSet::new(),
                tx,
                cancel,
                last_inbound: Instant::now(),
            },
        );
    }

    fn unregister_subscriber(&self, conn_id: Uuid) {
        self.subscribers.write().remove(&conn_id);
    }

    /// Records that `conn_id` delivered an inbound frame, for eviction ordering only.
    fn touch_subscriber(&self, conn_id: Uuid) {
        if let Some(sub) = self.subscribers.write().get_mut(&conn_id) {
            sub.last_inbound = Instant::now();
        }
    }

    /// Cancels the verified session that has been silent the longest, if it has been silent for
    /// at least `config.idle_timeout`.
    ///
    /// This is the only path that ever closes a verified session for inbound silence, and it is
    /// only used when the connection cap is actually reached and a new peer has to be admitted:
    /// an event-only Apple home hub is never dropped merely because it only listens. The victim
    /// is unregistered first so the accept loop can retry admission exactly once.
    fn evict_longest_idle_verified_at(&self, now: Instant) -> bool {
        let victim: Option<CancellationToken> = {
            let mut guard = self.subscribers.write();
            let idle_threshold = self.config.idle_timeout;
            let candidate = guard
                .iter()
                .filter(|(_, sub)| {
                    now.saturating_duration_since(sub.last_inbound) >= idle_threshold
                })
                .min_by_key(|(_, sub)| sub.last_inbound)
                .map(|(cid, sub)| (*cid, sub.cancel.clone()));
            match candidate {
                Some((cid, token)) => {
                    guard.remove(&cid);
                    Some(token)
                }
                None => None,
            }
        };
        match victim {
            Some(token) => {
                token.cancel();
                true
            }
            None => false,
        }
    }

    /// Convenience wrapper around [`BridgeState::evict_longest_idle_verified_at`] using the
    /// current monotonic clock.
    fn evict_longest_idle_verified(&self) -> bool {
        self.evict_longest_idle_verified_at(Instant::now())
    }

    fn set_subscription(&self, conn_id: Uuid, aid: u64, iid: u64, enabled: bool) {
        if let Some(sub) = self.subscribers.write().get_mut(&conn_id) {
            if enabled {
                sub.watched.insert((aid, iid));
            } else {
                sub.watched.remove(&(aid, iid));
            }
        }
    }

    /// Immediately cancels every active session belonging to `controller_id`
    /// (except `except_conn`, allowing the caller to flush its own M2 response first).
    fn disconnect_controller_except(&self, controller_id: &[u8], except_conn: Option<Uuid>) {
        let to_cancel: Vec<CancellationToken> = {
            let mut guard = self.subscribers.write();
            let mut tokens = Vec::new();
            guard.retain(|&cid, sub| {
                if sub.controller_id.as_slice() == controller_id && except_conn != Some(cid) {
                    tokens.push(sub.cancel.clone());
                    false
                } else {
                    true
                }
            });
            tokens
        };
        for token in to_cancel {
            token.cancel();
        }
    }

    /// Attempts to acquire or keep the TTL-bounded global Pair-Setup lease for `owner`.
    ///
    /// An M1 (or any body that is not a recognisable M3/M5) only earns a **provisional** grant of
    /// `min(pair_setup_lease_ttl, DEFAULT_PAIR_SETUP_M1_LEASE_TTL)`: a bare M1 that never sends an
    /// M3 must not be able to hold the lease for the full TTL and make a real controller receive
    /// `kTLVError_Busy`. Only [`BridgeState::extend_pair_setup_lease`] — called after a valid M3
    /// proof — raises the grant to the configured TTL.
    ///
    /// A grant that ends without any M3 ever arriving arms a per-peer-IP cooldown
    /// ([`BridgeState::arm_pair_setup_m1_cooldown`]), which also refuses immediate re-acquisition
    /// by an owner whose lease just expired.
    fn try_acquire_pair_setup_lease(
        &self,
        owner: Uuid,
        peer: IpAddr,
        kind: PairSetupRequestKind,
    ) -> bool {
        self.try_acquire_pair_setup_lease_at(owner, peer, kind, Instant::now())
    }

    /// Deterministic [`BridgeState::try_acquire_pair_setup_lease`] taking the clock as a parameter.
    fn try_acquire_pair_setup_lease_at(
        &self,
        owner: Uuid,
        peer: IpAddr,
        kind: PairSetupRequestKind,
        now: Instant,
    ) -> bool {
        let full_ttl = self.config.pair_setup_lease_ttl;
        let provisional_ttl = full_ttl.min(DEFAULT_PAIR_SETUP_M1_LEASE_TTL);

        // 1. Retire an expired grant first, so its unprogressed M1 can arm the peer cooldown
        //    before this very request is judged.
        {
            let mut guard = self.pair_setup_lease.lock();
            if guard.as_ref().is_some_and(|entry| now >= entry.expires_at) {
                let expired = guard.take();
                if let Some(entry) = expired {
                    self.record_unprogressed_m1(&entry, now);
                }
            }
        }

        // 2. Per-peer-IP M1 cooldown.
        if kind.starts_handshake() && !self.allow_pair_setup_m1_at(peer, now) {
            return false;
        }

        // 3. Acquire or keep.
        let mut guard = self.pair_setup_lease.lock();
        match guard.as_mut() {
            Some(entry) if entry.owner == owner => {
                if kind == PairSetupRequestKind::M3
                    && entry.phase == PairLeasePhase::ProvisionalAwaitingM3
                {
                    entry.phase = PairLeasePhase::ProvisionalSawM3;
                }
                if kind.starts_handshake() {
                    // A fresh M1 on our own live grant replaces the SRP challenge but must not
                    // push the deadline out, otherwise a peer could renew the lease forever.
                    entry.phase = PairLeasePhase::ProvisionalAwaitingM3;
                    entry.expires_at = entry.expires_at.min(now + provisional_ttl);
                }
                true
            }
            Some(_) => false,
            None => {
                if !kind.starts_handshake() {
                    // M3/M5 without a grant of ours: the handshake is dead, refuse instead of
                    // minting a full-TTL lease for a step that cannot succeed.
                    return false;
                }
                *guard = Some(PairSetupLeaseEntry {
                    owner,
                    peer,
                    expires_at: now + provisional_ttl,
                    phase: PairLeasePhase::ProvisionalAwaitingM3,
                });
                true
            }
        }
    }

    /// Extends `owner`'s grant to the configured TTL after a valid M3 proof, and clears the
    /// per-peer-IP M1 cooldown: possession of the setup code was just demonstrated.
    fn extend_pair_setup_lease(&self, owner: Uuid, peer: IpAddr) {
        self.extend_pair_setup_lease_at(owner, peer, Instant::now());
    }

    /// Deterministic [`BridgeState::extend_pair_setup_lease`] taking the clock as a parameter.
    fn extend_pair_setup_lease_at(&self, owner: Uuid, peer: IpAddr, now: Instant) {
        let full_ttl = self.config.pair_setup_lease_ttl;
        {
            let mut guard = self.pair_setup_lease.lock();
            if let Some(entry) = guard.as_mut() {
                if entry.owner == owner && now < entry.expires_at {
                    entry.expires_at = now + full_ttl;
                    entry.phase = PairLeasePhase::Extended;
                }
            }
        }
        self.clear_pair_setup_m1_cooldown(peer);
    }

    /// Clears any per-peer-IP M1 cooldown for `peer`.
    fn clear_pair_setup_m1_cooldown(&self, peer: IpAddr) {
        self.pair_setup_m1_cooldowns.lock().remove(&peer);
    }

    /// Returns `true` when `peer` may start a new Pair-Setup handshake right now.
    fn allow_pair_setup_m1_at(&self, peer: IpAddr, now: Instant) -> bool {
        let mut guard = self.pair_setup_m1_cooldowns.lock();
        prune_pair_setup_cooldowns(&mut guard, now);
        !guard.get(&peer).is_some_and(|rec| now < rec.until)
    }

    /// Arms (and escalates) the per-peer-IP M1 cooldown after a grant that never saw an M3.
    fn arm_pair_setup_m1_cooldown_at(&self, peer: IpAddr, now: Instant) {
        let mut guard = self.pair_setup_m1_cooldowns.lock();
        prune_pair_setup_cooldowns(&mut guard, now);
        let strikes = guard
            .get(&peer)
            .map_or(1, |rec| rec.strikes.saturating_add(1));
        let cooldown = pair_setup_m1_cooldown_for(strikes);
        guard.insert(
            peer,
            PairSetupM1Cooldown {
                until: now + cooldown,
                strikes,
            },
        );
        if guard.len() > MAX_PAIR_SETUP_PEER_ENTRIES {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, rec)| rec.until)
                .map(|(ip, _)| *ip)
            {
                guard.remove(&oldest);
            }
        }
    }

    /// Records an unprogressed M1 for `entry`'s peer, if the grant never saw an M3.
    fn record_unprogressed_m1(&self, entry: &PairSetupLeaseEntry, now: Instant) {
        if entry.phase == PairLeasePhase::ProvisionalAwaitingM3 {
            self.arm_pair_setup_m1_cooldown_at(entry.peer, now);
        }
    }

    fn release_pair_setup_lease(&self, owner: Uuid) {
        let now = Instant::now();
        let mut guard = self.pair_setup_lease.lock();
        if guard.as_ref().is_some_and(|e| e.owner == owner) {
            let released = guard.take();
            if let Some(entry) = released {
                self.record_unprogressed_m1(&entry, now);
            }
        }
    }

    /// Checks and updates the cooldown window for unauthenticated `POST /identify`.
    fn allow_unpaired_identify(&self) -> bool {
        let now = Instant::now();
        let cooldown = self.config.identify_cooldown;
        let mut guard = self.last_unpaired_identify.lock();
        if let Some(last) = *guard {
            if now.saturating_duration_since(last) < cooldown {
                return false;
            }
        }
        *guard = Some(now);
        true
    }

    fn emit_identify_event(&self, aid: u64, thing_id: Option<ThingId>) {
        let Some(bridge_tid) = self.bridge_thing_id else {
            return;
        };
        let Ok(path) = Path::new("/adapters/homekit/bridge") else {
            return;
        };
        let Ok(schema) = SchemaName::parse("homekit.identify@1") else {
            return;
        };
        let payload = json!({
            "aid": aid,
            "target_thing_id": thing_id,
        });
        // Always stamp Adapter origin (never forge Origin::Human from LAN inputs).
        let event = Event::fact(
            bridge_tid,
            path,
            schema,
            payload,
            self.ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = self.ctx.emit(event);
    }
}

/// Computes the per-peer-IP M1 cooldown for the `strikes`-th unprogressed M1 from one peer.
///
/// Doubling (capped at [`MAX_PAIR_SETUP_M1_PEER_COOLDOWN`]) means a peer that needs no setup
/// code can delay a real controller for a bounded, ever-longer window instead of forever.
fn pair_setup_m1_cooldown_for(strikes: u32) -> Duration {
    let shift = strikes.saturating_sub(1).min(4);
    DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN
        .saturating_mul(1u32 << shift)
        .min(MAX_PAIR_SETUP_M1_PEER_COOLDOWN)
}

/// Drops Pair-Setup M1 cooldown records that can no longer influence a decision.
///
/// A record is only removed once it has been expired for longer than the maximum cooldown, so
/// the escalation counter of a hostile peer is not forgotten while it still matters.
fn prune_pair_setup_cooldowns(guard: &mut HashMap<IpAddr, PairSetupM1Cooldown>, now: Instant) {
    guard.retain(|_, rec| {
        now.saturating_duration_since(rec.until) < MAX_PAIR_SETUP_M1_PEER_COOLDOWN
    });
}

/// Fields of an [`HttpError`] that are safe to write to a log record.
///
/// Attacker-supplied request bytes can carry bare newlines and terminal escape sequences, and a
/// malformed header block can be up to [`crate::http::MAX_HEADER_BYTES`] long. Only the error
/// kind, the length of the offending text and a truncated, `escape_debug`-escaped prefix are
/// ever logged.
struct LogSafeHttpError {
    kind: &'static str,
    text_len: usize,
    prefix: String,
}

/// Extracts the log-safe fields of `err`.
fn http_error_log_fields(err: &HttpError) -> LogSafeHttpError {
    let (kind, text) = match err {
        HttpError::HeadersTooLarge => ("headers_too_large", ""),
        HttpError::BodyTooLarge => ("body_too_large", ""),
        HttpError::MalformedStartLine(raw) => ("malformed_start_line", raw.as_str()),
        HttpError::MalformedHeader(raw) => ("malformed_header", raw.as_str()),
        HttpError::InvalidContentLength(raw) => ("invalid_content_length", raw.as_str()),
        HttpError::InvalidUtf8 => ("invalid_utf8", ""),
    };
    LogSafeHttpError {
        kind,
        text_len: text.len(),
        prefix: escaped_log_prefix(text),
    }
}

/// Truncates `text` to at most [`MAX_LOGGED_REQUEST_TEXT_BYTES`] on a UTF-8 boundary and escapes
/// every control character, so a log record can never contain a newline or an escape sequence.
fn escaped_log_prefix(text: &str) -> String {
    let mut end = text.len().min(MAX_LOGGED_REQUEST_TEXT_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].escape_debug().to_string()
}

/// Why [`ConnectionGate::try_admit`] refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmitRefusal {
    /// The peer already holds `max_connections_per_peer` connections.
    Peer,
    /// The unauthenticated pool is exhausted, so only verified sessions are left.
    Unauthenticated,
    /// Every connection permit is taken, verified sessions included.
    Total,
}

/// Connection admission control: the global cap, the per-peer-IP cap and the share of permits
/// reserved for peers that complete Pair-Verify.
///
/// The reservation is what stops unauthenticated peers from consuming the whole cap: an accepted
/// connection holds an *unauthenticated* permit until it completes Pair-Verify, at which point it
/// gives that permit back and keeps only its global one, freeing capacity for the next peer that
/// still has to authenticate.
struct ConnectionGate {
    total: Arc<Semaphore>,
    unauthenticated: Arc<Semaphore>,
    per_peer: Mutex<HashMap<IpAddr, u32>>,
    max_per_peer: u32,
}

impl ConnectionGate {
    fn new(max_connections: usize, max_connections_per_peer: usize) -> Arc<Self> {
        let total = max_connections.max(1);
        let reserved = reserved_verified_permits(total);
        Arc::new(Self {
            total: Arc::new(Semaphore::new(total)),
            unauthenticated: Arc::new(Semaphore::new(total - reserved)),
            per_peer: Mutex::new(HashMap::new()),
            max_per_peer: max_connections_per_peer.max(1) as u32,
        })
    }

    /// Attempts to admit one connection from `peer`.
    fn try_admit(self: &Arc<Self>, peer: IpAddr) -> Result<ConnectionPermits, AdmitRefusal> {
        {
            let mut guard = self.per_peer.lock();
            let count = guard.entry(peer).or_insert(0);
            if *count >= self.max_per_peer {
                return Err(AdmitRefusal::Peer);
            }
            *count += 1;
        }

        let unauthenticated = match Arc::clone(&self.unauthenticated).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                self.release_peer(peer);
                return Err(AdmitRefusal::Unauthenticated);
            }
        };
        let total = match Arc::clone(&self.total).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                drop(unauthenticated);
                self.release_peer(peer);
                return Err(AdmitRefusal::Total);
            }
        };

        Ok(ConnectionPermits {
            gate: Arc::clone(self),
            peer,
            _total: total,
            unauthenticated: Some(unauthenticated),
        })
    }

    fn release_peer(&self, peer: IpAddr) {
        let mut guard = self.per_peer.lock();
        if let Some(count) = guard.get_mut(&peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&peer);
            }
        }
    }
}

/// Number of connection permits reserved for peers that completed Pair-Verify.
fn reserved_verified_permits(max_connections: usize) -> usize {
    (max_connections / 4).min(MAX_RESERVED_VERIFIED_CONNECTIONS)
}

/// RAII connection permits: the global permit, the unauthenticated permit and the per-peer count.
struct ConnectionPermits {
    gate: Arc<ConnectionGate>,
    peer: IpAddr,
    _total: OwnedSemaphorePermit,
    unauthenticated: Option<OwnedSemaphorePermit>,
}

impl ConnectionPermits {
    /// Gives the unauthenticated permit back after Pair-Verify succeeded, so verified sessions
    /// can use the reserved share of the connection cap.
    fn release_unauthenticated(&mut self) {
        self.unauthenticated = None;
    }
}

impl Drop for ConnectionPermits {
    fn drop(&mut self) {
        self.unauthenticated = None;
        self.gate.release_peer(self.peer);
    }
}

/// Runs the TCP accept loop with bounded concurrency until `shutdown` signals `true`.
pub(crate) async fn serve_hap_listener(
    listener: TcpListener,
    state: Arc<BridgeState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = ConnectionGate::new(
        state.config.max_connections,
        state.config.max_connections_per_peer,
    );

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                // A closed watch channel means the sender is gone: treat it as shutdown so the
                // loop cannot spin on an immediately-resolving `changed()` future.
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let peer_ip = peer.ip();
                        let mut admitted = gate.try_admit(peer_ip);
                        if matches!(admitted, Err(AdmitRefusal::Total))
                            && state.evict_longest_idle_verified()
                        {
                            // Evicting an idle verified session is the only way a full cap can
                            // make room; retry admission exactly once.
                            admitted = gate.try_admit(peer_ip);
                        }
                        let permits = match admitted {
                            Ok(permits) => permits,
                            Err(refusal) => {
                                warn!(
                                    %peer,
                                    ?refusal,
                                    max = state.config.max_connections,
                                    per_peer_max = state.config.max_connections_per_peer,
                                    "HAP-IP connection cap reached; rejecting peer"
                                );
                                drop(stream);
                                continue;
                            }
                        };
                        debug!(%peer, "accepted HAP-IP TCP connection");
                        let conn_state = Arc::clone(&state);
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_connection(stream, permits, peer_ip, conn_state, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "HAP-IP accept error");
                    }
                }
            }
        }
    }
}

/// RAII lease ensuring `BridgeState::pair_setup_lease` is released if a connection drops mid-pairing.
struct PairSetupLease {
    state: Arc<BridgeState>,
    owner: Uuid,
    peer: IpAddr,
    held: bool,
}

impl PairSetupLease {
    fn new(state: Arc<BridgeState>, peer: IpAddr) -> Self {
        Self {
            state,
            owner: Uuid::now_v7(),
            peer,
            held: false,
        }
    }

    fn try_acquire(&mut self, kind: PairSetupRequestKind) -> bool {
        let ok = self
            .state
            .try_acquire_pair_setup_lease(self.owner, self.peer, kind);
        self.held = ok;
        ok
    }

    /// Extends the grant to the configured TTL and clears the peer cooldown after a valid M3.
    fn extend(&self) {
        self.state.extend_pair_setup_lease(self.owner, self.peer);
    }

    fn release(&mut self) {
        if self.held {
            self.state.release_pair_setup_lease(self.owner);
            self.held = false;
        }
    }
}

impl Drop for PairSetupLease {
    fn drop(&mut self) {
        self.release();
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    mut permits: ConnectionPermits,
    peer: IpAddr,
    state: Arc<BridgeState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut read_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let mut pair_setup = PairSetupState::new();
    let mut pair_setup_lease = PairSetupLease::new(Arc::clone(&state), peer);
    let mut pair_verify = PairVerifyState::new();
    let handshake_deadline = tokio::time::Instant::now() + state.config.handshake_timeout;
    let mut plaintext_request_budget = MAX_PLAINTEXT_REQUESTS_PER_CONNECTION;

    // Phase 1: Plaintext HAP HTTP/1.1 (/pair-setup, /pair-verify, unpaired /identify),
    // strictly bounded by `handshake_timeout` to prevent unauthenticated slowloris/idle DoS.
    // Every step inside the read arm is itself bounded by the same deadline, so a peer that
    // pipelines requests and never reads cannot pin this connection's permits: the response
    // write cannot outlive the handshake deadline.
    let upgraded: Option<(VerifiedController, SessionKeys)> = loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep_until(handshake_deadline) => {
                debug!("HAP-IP unverified connection timed out during handshake");
                return;
            }
            read_res = stream.read(&mut tmp) => {
                match read_res {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        read_buf.extend_from_slice(&tmp[..n]);
                        // Same bound as the encrypted session budget exported by `session.rs`:
                        // the plaintext endpoints (/pair-setup, /pair-verify, /identify) carry
                        // kilobyte-sized TLV8 bodies, so this only ever stops an attack.
                        if read_buf.len() > MAX_SESSION_PLAINTEXT_BYTES {
                            warn!(
                                buffered = read_buf.len(),
                                cap = MAX_SESSION_PLAINTEXT_BYTES,
                                "plaintext HAP session exceeded accumulation cap; closing"
                            );
                            let _ = write_plaintext_response(
                                &mut stream,
                                &invalid_value_response().encode(),
                                handshake_deadline,
                            ).await;
                            return;
                        }
                        let step = tokio::time::timeout_at(
                            handshake_deadline,
                            process_plaintext_buffer(
                                &mut read_buf,
                                &mut stream,
                                &state,
                                &mut pair_setup,
                                &mut pair_setup_lease,
                                &mut pair_verify,
                                peer,
                                handshake_deadline,
                                &mut plaintext_request_budget,
                            ),
                        ).await;
                        match step {
                            Ok(PlaintextStep::Continue) => {}
                            Ok(PlaintextStep::Upgrade(verified)) => break Some(verified),
                            Ok(PlaintextStep::Close) => return,
                            Err(_) => {
                                debug!("HAP-IP handshake deadline reached while serving plaintext requests");
                                return;
                            }
                        }
                    }
                }
            }
        }
    };

    pair_setup_lease.release();

    let Some((controller, session_keys)) = upgraded else {
        return;
    };

    // Pair-Verify succeeded: this connection no longer needs an unauthenticated permit, so the
    // reserved share of the connection cap stays available for peers that still have to pair.
    permits.release_unauthenticated();

    // Phase 2: Encrypted ChaCha20-Poly1305 HAP session with serialized outbound writer
    // and infallible `CancellationToken` revocation.
    //
    // Per-connection isolation: `session_keys` come from this connection's own Pair-Verify
    // ephemeral X25519 exchange, and `frame_reader` / `frame_writer` each own a private
    // 64-bit nonce counter (HAP R2 Section 6.5.2). No counter, key or buffer is shared
    // with any other controller, so N concurrent sessions cannot desynchronise each other.
    let conn_id = Uuid::now_v7();
    let conn_cancel = CancellationToken::new();
    let (read_half, mut write_half) = stream.into_split();
    let mut frame_reader = HapFrameReader::new(session_keys.controller_to_accessory);
    let mut frame_writer = HapFrameWriter::new(session_keys.accessory_to_controller);

    // Bytes a controller pipelined behind `POST /pair-verify` are already-encrypted HAP
    // frames; feed them back into the frame reader instead of discarding them.
    let mut read_half = PrefixedReader::new(std::mem::take(&mut read_buf), read_half);

    let (out_tx, mut out_rx) = mpsc::channel::<OutboundCommand>(OUTBOUND_QUEUE_CAPACITY);
    state.register_subscriber(
        conn_id,
        controller.id.clone(),
        out_tx.clone(),
        conn_cancel.clone(),
    );

    // Double-check controller wasn't removed in the narrow window between Pair-Verify M4
    // and subscriber registration.
    if state.store.get_pairing(&controller.id).is_none() {
        state.unregister_subscriber(conn_id);
        conn_cancel.cancel();
        let _ = write_half.shutdown().await;
        return;
    }

    // Single writer task: the ONLY owner of `write_half` and `frame_writer`. HTTP responses
    // (enqueued by this reader loop) and EVENT/1.0 frames (enqueued by the bus task through
    // the subscriber's `Sender` clone) arrive on the same FIFO channel, so they are sealed
    // and flushed strictly one whole message at a time and can never interleave.
    let writer_cancel = conn_cancel.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = writer_cancel.cancelled() => {
                    break;
                }
                maybe_cmd = out_rx.recv() => {
                    match maybe_cmd {
                        Some(OutboundCommand::Send(plain_bytes)) => {
                            let write_res = tokio::time::timeout(
                                DEFAULT_WRITE_TIMEOUT,
                                frame_writer.write_encrypted(&mut write_half, &plain_bytes),
                            ).await;
                            if !matches!(write_res, Ok(Ok(()))) {
                                debug!("HAP session writer failed or timed out; closing connection");
                                break;
                            }
                        }
                        Some(OutboundCommand::Close) | None => {
                            break;
                        }
                    }
                }
            }
        }
        let _ = write_half.shutdown().await;
    });

    // Per-session plaintext budget exported by `session.rs`: bounds how much decrypted
    // plaintext may accumulate before one HTTP/1.1 request is complete, so an authenticated
    // peer cannot grow the reassembly buffer without bound by streaming well-formed
    // 1024-byte frames (HAP R2 Section 6.5.2) that never terminate a request.
    let mut plaintext_budget = SessionPlaintextBudget::new();

    loop {
        tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => {
                break;
            }
            changed = shutdown.changed() => {
                // A closed watch channel means the sender is gone: treat it as shutdown so this
                // loop cannot spin on an immediately-resolving `changed()` future.
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            // No idle timeout on the read: an Apple home hub that subscribes and then only
            // listens must never be dropped for inbound silence (HAP defines no keepalive
            // frame). Dead peers are reaped by TCP keepalive, and when the connection cap is
            // reached `BridgeState::evict_longest_idle_verified` evicts the longest-idle
            // verified session instead.
            frame_res = frame_reader.read_frame(&mut read_half) => {
                match frame_res {
                    Ok(Some(plaintext)) => {
                        state.touch_subscriber(conn_id);
                        if let Err(err) = plaintext_budget.accumulate(&plaintext) {
                            warn!(
                                conn = %conn_id,
                                error = %err,
                                cap = MAX_SESSION_PLAINTEXT_BYTES,
                                "encrypted HAP session exceeded plaintext accumulation cap; failing closed"
                            );
                            state.unregister_subscriber(conn_id);
                            let _ = enqueue_response(&out_tx, invalid_value_response().encode()).await;
                            let _ = enqueue_close(&out_tx).await;
                            await_writer(writer_task).await;
                            return;
                        }
                        read_buf.extend_from_slice(&plaintext);
                        loop {
                            match try_parse_request(&mut read_buf) {
                                Ok(Some(req)) => {
                                    // A complete request was consumed: re-account only the
                                    // pipelined bytes still buffered for the next request.
                                    plaintext_budget = SessionPlaintextBudget::new();
                                    if !read_buf.is_empty() {
                                        let _ = plaintext_budget.accumulate(&read_buf);
                                    }

                                    // Re-verify pairing & live permissions on EVERY request so
                                    // removed controllers can NEVER issue another command.
                                    let Some(live_pairing) = state.store.get_pairing(&controller.id) else {
                                        debug!("rejecting request from removed controller and closing session");
                                        state.unregister_subscriber(conn_id);
                                        conn_cancel.cancel();
                                        await_writer(writer_task).await;
                                        return;
                                    };
                                    let live_controller = VerifiedController {
                                        id: live_pairing.id,
                                        permissions: live_pairing.permissions,
                                    };

                                    // The handler itself is raced against revocation: removing a
                                    // controller (or this session) must stop an in-flight
                                    // `PUT /characteristics` immediately instead of letting it
                                    // dispatch writes until its own per-item deadlines expire.
                                    let handled = tokio::select! {
                                        biased;
                                        _ = conn_cancel.cancelled() => None,
                                        res = handle_verified_request(
                                            req,
                                            conn_id,
                                            &live_controller,
                                            &state,
                                            &conn_cancel,
                                        ) => Some(res),
                                    };
                                    let Some((resp, close_after)) = handled else {
                                        debug!("controller session revoked while handling a request; closing");
                                        state.unregister_subscriber(conn_id);
                                        conn_cancel.cancel();
                                        await_writer(writer_task).await;
                                        return;
                                    };
                                    // Bounded enqueue: a controller that is not draining its
                                    // outbound queue must not pin this connection's permit.
                                    if !enqueue_response(&out_tx, resp.encode()).await {
                                        state.unregister_subscriber(conn_id);
                                        conn_cancel.cancel();
                                        await_writer(writer_task).await;
                                        return;
                                    }
                                    // A handler can revoke the pairing it was acting on (a
                                    // controller removing itself), or another session can have
                                    // removed it while this request ran: close instead of
                                    // serving one more request from a removed controller.
                                    if close_after || state.store.get_pairing(&controller.id).is_none() {
                                        state.unregister_subscriber(conn_id);
                                        let _ = enqueue_close(&out_tx).await;
                                        await_writer(writer_task).await;
                                        return;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    let safe = http_error_log_fields(&err);
                                    if state.allow_malformed_warn_at(peer, Instant::now()) {
                                        warn!(
                                            peer = %peer,
                                            kind = safe.kind,
                                            text_len = safe.text_len,
                                            prefix = %safe.prefix,
                                            "malformed encrypted HAP HTTP request"
                                        );
                                    } else {
                                        debug!(
                                            peer = %peer,
                                            kind = safe.kind,
                                            text_len = safe.text_len,
                                            "malformed encrypted HAP HTTP request (warning rate-limited)"
                                        );
                                    }
                                    state.unregister_subscriber(conn_id);
                                    let _ = enqueue_response(&out_tx, invalid_value_response().encode()).await;
                                    let _ = enqueue_close(&out_tx).await;
                                    await_writer(writer_task).await;
                                    return;
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(crate::session::SessionError::Io(err)) => {
                        debug!(conn = %conn_id, %peer, error = %err, "HAP session closed");
                        break;
                    }
                    Err(err) => {
                        if state.allow_malformed_warn_at(peer, Instant::now()) {
                            warn!(conn = %conn_id, %peer, error = %err, "HAP session frame error; closing");
                        } else {
                            debug!(conn = %conn_id, %peer, error = %err, "HAP session frame error; closing");
                        }
                        break;
                    }
                }
            }
        }
    }

    state.unregister_subscriber(conn_id);
    conn_cancel.cancel();
    await_writer(writer_task).await;
}

/// Enqueues one HTTP response on the connection's outbound queue, bounded by
/// [`DEFAULT_RESPONSE_ENQUEUE_TIMEOUT`].
///
/// Returns `false` when the writer task is gone or the controller is not draining its
/// queue, in which case the caller must tear the connection down.
async fn enqueue_response(out_tx: &mpsc::Sender<OutboundCommand>, bytes: Vec<u8>) -> bool {
    matches!(
        tokio::time::timeout(
            DEFAULT_RESPONSE_ENQUEUE_TIMEOUT,
            out_tx.send(OutboundCommand::Send(bytes)),
        )
        .await,
        Ok(Ok(()))
    )
}

/// Enqueues a clean close so the writer task flushes any queued response first.
async fn enqueue_close(out_tx: &mpsc::Sender<OutboundCommand>) -> bool {
    matches!(
        tokio::time::timeout(
            DEFAULT_RESPONSE_ENQUEUE_TIMEOUT,
            out_tx.send(OutboundCommand::Close),
        )
        .await,
        Ok(Ok(()))
    )
}

/// Joins the writer task, bounded by [`DEFAULT_WRITER_SHUTDOWN_TIMEOUT`].
///
/// The writer's own write timeout already bounds it, but a belt-and-braces timeout keeps a
/// wedged writer from holding a connection permit for the life of the process.
async fn await_writer(writer_task: JoinHandle<()>) {
    if tokio::time::timeout(DEFAULT_WRITER_SHUTDOWN_TIMEOUT, writer_task)
        .await
        .is_err()
    {
        warn!("HAP session writer task did not stop within the shutdown timeout");
    }
}

/// `AsyncRead` adapter that drains `prefix` before delegating to `inner`.
///
/// A controller is allowed to pipeline its first encrypted request behind `POST /pair-verify`
/// (it already knows both session keys once it has built M3). Discarding those bytes would
/// silently desynchronise the AEAD frame stream, so they are replayed into the
/// [`HapFrameReader`] in arrival order.
struct PrefixedReader<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let remaining = &this.prefix[this.offset..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            this.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

/// Builds the canonical HAP `400 Bad Request` carrying `-70410 InvalidValueInRequest`
/// (HAP R2 Table 6-12) used for every request-shape bound violation.
fn invalid_value_response() -> HapHttpResponse {
    HapHttpResponse::bad_request_json(&json!({
        "status": HapStatus::InvalidValueInRequest.as_i32()
    }))
}

/// Keep the advertised schema and Accessory Information (including names and
/// serial numbers). Live characteristic values must never move c#.
fn structural_fingerprint(mut value: Value) -> Value {
    use crate::mapper::hap_uuid;

    fn strip(v: &mut Value, info: &str) {
        match v {
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some(info)
                    && map.contains_key("characteristics")
                {
                    return;
                }
                map.remove("value");
                map.values_mut().for_each(|v| strip(v, info));
            }
            Value::Array(items) => items.iter_mut().for_each(|v| strip(v, info)),
            _ => {}
        }
    }
    strip(&mut value, &hap_uuid::full_uuid(hap_uuid::ACCESSORY_INFORMATION));
    value
}

enum PlaintextStep {
    Continue,
    Upgrade((VerifiedController, SessionKeys)),
    Close,
}

/// Writes and flushes one plaintext handshake response, bounded by both
/// [`DEFAULT_PLAINTEXT_WRITE_TIMEOUT`] and the remaining handshake deadline.
///
/// The plaintext phase owns the `TcpStream` directly, so an unauthenticated peer that stops
/// reading must never be able to pin a connection permit on a pending `write_all`.
async fn write_plaintext_response(
    stream: &mut TcpStream,
    bytes: &[u8],
    handshake_deadline: tokio::time::Instant,
) -> bool {
    let deadline = std::cmp::min(
        handshake_deadline,
        tokio::time::Instant::now() + DEFAULT_PLAINTEXT_WRITE_TIMEOUT,
    );
    matches!(
        tokio::time::timeout_at(deadline, async {
            stream.write_all(bytes).await?;
            stream.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

/// Serves every complete plaintext request currently buffered, up to `budget` requests.
///
/// `budget` is the connection's remaining plaintext request allowance: each request decrements it
/// and the connection must upgrade to an encrypted HAP session before it runs out. The per-step
/// cap bounds how much work one socket read can force; leftovers stay buffered and are only
/// served after more bytes arrive, so the handshake deadline still bounds the connection.
#[allow(clippy::too_many_arguments)]
async fn process_plaintext_buffer(
    read_buf: &mut Vec<u8>,
    stream: &mut TcpStream,
    state: &BridgeState,
    pair_setup: &mut PairSetupState,
    pair_setup_lease: &mut PairSetupLease,
    pair_verify: &mut PairVerifyState,
    peer: IpAddr,
    handshake_deadline: tokio::time::Instant,
    budget: &mut usize,
) -> PlaintextStep {
    let mut served_this_step = 0usize;
    loop {
        if *budget == 0 {
            // The connection spent its whole plaintext allowance without upgrading: close it
            // now instead of holding a permit until the handshake deadline.
            return PlaintextStep::Close;
        }
        if served_this_step >= MAX_PLAINTEXT_REQUESTS_PER_STEP {
            return PlaintextStep::Continue;
        }
        match try_parse_request(read_buf) {
            Ok(Some(req)) => {
                served_this_step += 1;
                *budget = budget.saturating_sub(1);
                let (resp, upgrade) =
                    handle_plaintext_request(req, state, pair_setup, pair_setup_lease, pair_verify)
                        .await;
                if !write_plaintext_response(stream, &resp.encode(), handshake_deadline).await {
                    return PlaintextStep::Close;
                }
                if let Some(verified) = upgrade {
                    return PlaintextStep::Upgrade(verified);
                }
            }
            Ok(None) => return PlaintextStep::Continue,
            Err(err) => {
                // Includes `HeadersTooLarge` / `BodyTooLarge` from the shared HTTP parser:
                // answer with a HAP status code instead of dropping the peer silently. The
                // error carries attacker bytes, so only log-safe fields are recorded.
                let safe = http_error_log_fields(&err);
                if state.allow_malformed_warn_at(peer, Instant::now()) {
                    warn!(
                        peer = %peer,
                        kind = safe.kind,
                        text_len = safe.text_len,
                        prefix = %safe.prefix,
                        "malformed plaintext HAP HTTP request"
                    );
                } else {
                    debug!(
                        peer = %peer,
                        kind = safe.kind,
                        text_len = safe.text_len,
                        "malformed plaintext HAP HTTP request (warning rate-limited)"
                    );
                }
                let _ = write_plaintext_response(
                    stream,
                    &invalid_value_response().encode(),
                    handshake_deadline,
                )
                .await;
                return PlaintextStep::Close;
            }
        }
    }
}

async fn handle_plaintext_request(
    req: HapHttpRequest,
    state: &BridgeState,
    pair_setup: &mut PairSetupState,
    pair_setup_lease: &mut PairSetupLease,
    pair_verify: &mut PairVerifyState,
) -> (HapHttpResponse, Option<(VerifiedController, SessionKeys)>) {
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/pair-setup") => {
            let kind = PairSetupRequestKind::from_body(&req.body);
            if !pair_setup_lease.try_acquire(kind) {
                // If our own lease expired mid-handshake, reset local PairSetupState cleanly.
                *pair_setup = PairSetupState::new();
                let mut busy = TlvList::new();
                busy.push_u8(TlvTag::STATE, 0x02)
                    .push_u8(TlvTag::ERROR, TlvErrorCode::Busy as u8);
                return (HapHttpResponse::ok_tlv8(busy.encode()), None);
            }
            let reply = pair_setup
                .handle(
                    &req.body,
                    state.store.as_ref(),
                    &state.setup_attempts,
                )
                .await;
            if !pair_setup.is_active() {
                pair_setup_lease.release();
            } else if kind == PairSetupRequestKind::M3 {
                // A valid M3 proof: possession of the setup code was just demonstrated, so the
                // lease may now be held for the full TTL and this peer's M1 cooldown is cleared.
                pair_setup_lease.extend();
            }
            if kind == PairSetupRequestKind::M3 {
                state.report_pairing_lock();
            }
            if reply.newly_paired {
                // M6 is the exact moment the FIRST controller finishes Pair-Setup, so `sf`
                // must flip 1 -> 0 here (HAP R2 Section 6.4.1 / Table 6-7). The publish is
                // deduplicated, so this is a no-op on the LAN if nothing changed.
                let _ = state.submit(Command::Publish).await;
            }
            (HapHttpResponse::ok_tlv8(reply.tlv_bytes), None)
        }
        ("POST", "/pair-verify") => {
            let reply = pair_verify.handle(&req.body, state.store.as_ref());
            (HapHttpResponse::ok_tlv8(reply.tlv_bytes), reply.established)
        }
        ("POST", "/identify") => {
            if state.store.is_paired() {
                (
                    HapHttpResponse::bad_request_json(&json!({
                        "status": HapStatus::InsufficientPrivileges.as_i32()
                    })),
                    None,
                )
            } else if !state.allow_unpaired_identify() {
                (HapHttpResponse::too_many_requests(), None)
            } else {
                state.emit_identify_event(1, None);
                (HapHttpResponse::no_content(), None)
            }
        }
        (_, "/accessories" | "/characteristics" | "/pairings" | "/prepare" | "/resource") => {
            (HapHttpResponse::connection_auth_required(), None)
        }
        _ => (HapHttpResponse::not_found(), None),
    }
}

async fn handle_verified_request(
    req: HapHttpRequest,
    conn_id: Uuid,
    controller: &VerifiedController,
    state: &Arc<BridgeState>,
    conn_cancel: &CancellationToken,
) -> (HapHttpResponse, bool) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/accessories") => {
            if state.submit(Command::Refresh).await.is_err() {
                return (HapHttpResponse::bad_request_json(&json!({
                    "status": HapStatus::ServiceCommunicationFailure.as_i32()
                })), true);
            }
            let snapshot = state.snapshot.borrow().clone();
            let payload = snapshot.mapper.accessories_json();
            (HapHttpResponse::ok_json(&payload), false)
        }
        ("GET", "/characteristics") => (handle_get_characteristics(&req, state).await, false),
        ("PUT", "/characteristics") => (
            handle_put_characteristics(&req, conn_id, controller, state, conn_cancel).await,
            false,
        ),
        ("PUT", "/prepare") => (handle_prepare(&req, conn_id, state).await, false),
        ("POST", "/resource") => (handle_resource(&req, state), false),
        ("POST", "/pairings") => {
            let reply = handle_pairings(&req.body, controller, state.store.as_ref());
            let mut close_self = false;
            for removed_id in &reply.removed_controller_ids {
                if removed_id == &controller.id {
                    close_self = true;
                    // Close all OTHER sessions of this controller immediately; this connection
                    // flushes M2 first and then closes via `close_self = true`.
                    state.disconnect_controller_except(removed_id, Some(conn_id));
                } else {
                    state.disconnect_controller_except(removed_id, None);
                }
            }
            // Re-publish unconditionally rather than trusting `reply.became_unpaired`:
            // `handle_pairings` can still return an error reply *after* it has already removed a
            // pairing from the store, but only in one case now — the last admin was removed and
            // the follow-up `clear_all_pairings` could not be committed. A failed
            // `remove_pairing` is transactional, so memory and disk are left untouched and the
            // target is reported in `removed_controller_ids` purely so its sessions are closed.
            // In the `clear_all_pairings` case the bridge may really be unpaired while
            // `became_unpaired` is `false` and `sf` would stay stuck at 0. This also covers
            // removal performed by a different controller and a controller removing itself.
            // Redundant publishes are suppressed, so this costs nothing on the LAN when nothing
            // changed.
            let _ = state.submit(Command::Publish).await;
            (HapHttpResponse::ok_tlv8(reply.tlv_bytes), close_self)
        }
        ("POST", "/identify") => {
            // HAP R2 Section 6.7.3: POST /identify returns 400 -70401 once paired.
            (
                HapHttpResponse::bad_request_json(&json!({
                    "status": HapStatus::InsufficientPrivileges.as_i32()
                })),
                false,
            )
        }
        _ => (HapHttpResponse::not_found(), false),
    }
}

async fn handle_get_characteristics(
    req: &HapHttpRequest,
    state: &BridgeState,
) -> HapHttpResponse {
    let Some(ids_raw) = req.query.get("id") else {
        return invalid_value_response();
    };

    // Bound the query before doing any work: a controller cannot make the bridge parse an
    // unbounded id list or allocate an unbounded result vector.
    if ids_raw.len() > MAX_ID_QUERY_BYTES {
        return invalid_value_response();
    }

    let mut targets: Vec<(u64, u64)> = Vec::new();
    for pair in ids_raw.split(',') {
        if targets.len() >= MAX_GET_CHARACTERISTICS_IDS {
            return invalid_value_response();
        }
        let Some((aid_s, iid_s)) = pair.split_once('.') else {
            return invalid_value_response();
        };
        let (Ok(aid), Ok(iid)) = (aid_s.parse::<u64>(), iid_s.parse::<u64>()) else {
            return invalid_value_response();
        };
        targets.push((aid, iid));
    }
    if targets.is_empty() {
        return invalid_value_response();
    }

    if let Err(status) = state.submit(Command::Refresh).await {
        return HapHttpResponse::bad_request_json(&json!({ "status": status.as_i32() }));
    }
    let snapshot = state.snapshot.borrow().clone();
    let mut results = Vec::with_capacity(targets.len());
    let mut any_error = false;

    for (aid, iid) in targets {
        match snapshot.mapper.read_characteristic(aid, iid) {
            Ok(val) => {
                results.push(json!({
                    "aid": aid,
                    "iid": iid,
                    "value": val,
                    "status": HapStatus::Success.as_i32()
                }));
            }
            Err(status) => {
                any_error = true;
                results.push(json!({
                    "aid": aid,
                    "iid": iid,
                    "status": status.as_i32()
                }));
            }
        }
    }

    if any_error {
        HapHttpResponse::multi_status_json(&json!({ "characteristics": results }))
    } else {
        let clean: Vec<Value> = results
            .into_iter()
            .map(|mut item| {
                if let Some(obj) = item.as_object_mut() {
                    obj.remove("status");
                }
                item
            })
            .collect();
        HapHttpResponse::ok_json(&json!({ "characteristics": clean }))
    }
}

#[derive(Debug, Deserialize)]
struct PutCharacteristicsBody {
    characteristics: Vec<PutCharacteristicItem>,
}

#[derive(Debug, Deserialize)]
struct PutCharacteristicItem {
    aid: u64,
    iid: u64,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    ev: Option<bool>,
    #[serde(default)]
    r: Option<bool>,
    /// HAP Timed Write procedure identifier, when the controller opened one with
    /// `PUT /prepare`.
    #[serde(default)]
    pid: Option<u64>,
}

/// Only permute dependent value writes within one accessory. Unrelated items
/// keep their slots, and each response is indexed by its original position.
fn write_order(mapper: &BridgeMapper, items: &[PutCharacteristicItem]) -> Vec<usize> {
    let mut order: Vec<_> = (0..items.len()).collect();
    if items.len() < 2 {
        return order;
    }
    let mut groups: HashMap<u64, Vec<(usize, bool)>> = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        if item.value.is_none() {
            continue;
        }
        let level = match mapper.characteristic_type(item.aid, item.iid) {
            Some(
                hap_uuid::TARGET_HEATING_COOLING_STATE
                | hap_uuid::ON
                | hap_uuid::ACTIVE
                | hap_uuid::TARGET_HEATER_COOLER_STATE
                | hap_uuid::TARGET_AIR_PURIFIER_STATE
                | hap_uuid::TARGET_HUMIDIFIER_DEHUMIDIFIER_STATE,
            ) => false,
            Some(
                hap_uuid::TARGET_TEMPERATURE
                | hap_uuid::HEATING_THRESHOLD_TEMPERATURE
                | hap_uuid::COOLING_THRESHOLD_TEMPERATURE
                | hap_uuid::BRIGHTNESS
                | hap_uuid::COLOR_TEMPERATURE
                | hap_uuid::HUE
                | hap_uuid::SATURATION
                | hap_uuid::ROTATION_SPEED,
            ) => true,
            _ => continue,
        };
        groups.entry(item.aid).or_default().push((index, level));
    }
    for group in groups.values() {
        let modes = group.iter().filter(|(_, level)| !level);
        let levels = group.iter().filter(|(_, level)| *level);
        for ((position, _), (source, _)) in group.iter().zip(modes.chain(levels)) {
            order[*position] = *source;
        }
    }
    order
}

/// Body of `PUT /prepare` (HAP R2 Timed Write).
#[derive(Debug, Deserialize)]
struct PrepareBody {
    /// Requested lifetime of the timed write, in milliseconds.
    ttl: u64,
    /// Procedure identifier the controller will echo on every subsequent write.
    pid: u64,
}

/// Handles one `PUT /prepare` request.
///
/// The response is `200 OK` with `{"status": 0}` on success. A `ttl` outside
/// [`MIN_TIMED_WRITE_TTL_MS`]..=[`MAX_TIMED_WRITE_TTL_MS`], a malformed body, or a `pid`
/// already held by another live connection is refused — a timed write is a proof of
/// presence, so every way of weakening it fails closed.
async fn handle_prepare(req: &HapHttpRequest, conn_id: Uuid, state: &BridgeState) -> HapHttpResponse {
    if req.body.len() > MAX_CHARACTERISTICS_BODY_BYTES {
        return invalid_write_response();
    }
    let Ok(body) = serde_json::from_slice::<PrepareBody>(&req.body) else {
        return invalid_write_response();
    };
    if !(MIN_TIMED_WRITE_TTL_MS..=MAX_TIMED_WRITE_TTL_MS).contains(&body.ttl) {
        return invalid_write_response();
    }
    // Queueing behind a refresh must never extend proof of presence.
    let expiry = tokio::time::Instant::now() + Duration::from_millis(body.ttl);
    match state.submit(Command::Prepare(conn_id, body.pid, expiry)).await {
        Ok(()) => HapHttpResponse::ok_json(&json!({ "status": HapStatus::Success.as_i32() })),
        Err(status) => {
            warn!(?status, code = status.as_i32(), "Apple Home timed write preparation failed: {status:?} ({})", status.as_i32());
            HapHttpResponse::bad_request_json(&json!({ "status": status.as_i32() }))
        }
    }
}

/// Handles one `POST /resource` camera snapshot request.
///
/// Authentication is the encrypted session itself (this handler is only reachable from
/// [`handle_verified_request`]); the plaintext path answers `470`. Beyond that the bridge
/// enforces strict bounds: the requested dimensions must be inside
/// [`MIN_SNAPSHOT_DIMENSION`]..=[`MAX_SNAPSHOT_WIDTH`] / [`MAX_SNAPSHOT_HEIGHT`], a
/// provider must be registered, and the bytes it returns must really be a JPEG of at most
/// [`MAX_SNAPSHOT_BYTES`] — a provider can never make the bridge serve arbitrary content.
fn handle_resource(req: &HapHttpRequest, state: &BridgeState) -> HapHttpResponse {
    let Some(aid) = req.query.get("aid").and_then(|raw| raw.parse::<u64>().ok()) else {
        return invalid_value_response();
    };
    let Some(width) = req
        .query
        .get("image_width")
        .and_then(|raw| raw.parse::<u32>().ok())
    else {
        return invalid_value_response();
    };
    let Some(height) = req
        .query
        .get("image_height")
        .and_then(|raw| raw.parse::<u32>().ok())
    else {
        return invalid_value_response();
    };
    if !(MIN_SNAPSHOT_DIMENSION..=MAX_SNAPSHOT_WIDTH).contains(&width)
        || !(MIN_SNAPSHOT_DIMENSION..=MAX_SNAPSHOT_HEIGHT).contains(&height)
    {
        return invalid_value_response();
    }

    let Some(provider) = state.config.snapshot_provider.as_ref() else {
        return HapHttpResponse::not_found();
    };
    match provider.snapshot(aid, width, height) {
        Ok(bytes) => {
            if bytes.len() > MAX_SNAPSHOT_BYTES
                || bytes.len() < 4
                || bytes[0] != 0xFF
                || bytes[1] != 0xD8
            {
                warn!(
                    aid,
                    width,
                    height,
                    bytes = bytes.len(),
                    "snapshot provider returned something that is not a bounded JPEG"
                );
                return HapHttpResponse::bad_request_json(&json!({
                    "status": HapStatus::ServiceCommunicationFailure.as_i32()
                }));
            }
            HapHttpResponse::ok_jpeg(bytes)
        }
        Err(SnapshotError::Unavailable) => HapHttpResponse::not_found(),
        Err(err) => {
            warn!(aid, width, height, error = %err, "snapshot provider failed");
            HapHttpResponse::bad_request_json(&json!({
                "status": HapStatus::ServiceCommunicationFailure.as_i32()
            }))
        }
    }
}

fn invalid_write_response() -> HapHttpResponse {
    let status = HapStatus::InvalidValueInRequest;
    warn!(?status, code = status.as_i32(), "Invalid Apple Home write request: {status:?} ({})", status.as_i32());
    invalid_value_response()
}

/// Both immediate and late replies must recognize the same bus and adapter errors.
fn write_reply(result: Result<Event, CoreError>) -> Result<Event, HapStatus> {
    let reply = result.map_err(|err| match err {
        CoreError::Denied(_) => HapStatus::InsufficientPrivileges,
        CoreError::RateLimited { .. } => HapStatus::ResourceBusy,
        _ => HapStatus::ServiceCommunicationFailure,
    })?;
    match &reply.kind {
        EventKind::Response { .. } => match error_response_status(&reply) {
            Some(status) => Err(status),
            None => Ok(reply),
        },
        EventKind::Rejection { reason, .. } => Err(map_rejection_to_hap_status(reason)),
        _ => Err(HapStatus::ServiceCommunicationFailure),
    }
}

async fn finish_garage_write(
    state: Arc<BridgeState>,
    door: ThingId,
    conn_id: Uuid,
    pending: JoinHandle<Result<Event, CoreError>>,
) {
    let result = pending.await
        .map_err(|_| HapStatus::ServiceCommunicationFailure)
        .and_then(write_reply);
    let command = match result {
        Ok(reply) => Command::Event(reply, Some(conn_id)),
        Err(status) => {
            warn!(?door, ?status, "Garage door did not confirm an acknowledged Apple Home write");
            Command::ReconcileDoor(door)
        }
    };
    let _ = state.submit(command).await;
}

/// Handles one `PUT /characteristics` request.
///
/// Three bounds keep a single request from outliving the controller's authorisation:
///
/// * the pairing is re-checked (and `conn_cancel` polled) **before every item**, so a controller
///   removed mid-request stops dispatching Wrath Requests immediately and the remaining items are
///   answered with [`HapStatus::InsufficientPrivileges`];
/// * every `AdapterContext::request` is bounded by the request's own overall deadline
///   ([`HomeKitBridgeConfig::put_total_timeout`]), and the remaining items are answered with
///   [`HapStatus::OperationTimedOut`] once it passes;
/// * a write to a protected device carries
///   [`HomeKitBridgeConfig::critical_request_deadline_ms`] and runs on its own task, so the
///   bridge giving up on its answer never withdraws an approval the owner is being asked for,
///   nor cuts short the confirmation of a door that is already moving. A single direct
///   garage target can be acknowledged while confirmation continues. Writes needing
///   approval still time out with `-70408` and refusals return `-70401`;
/// * the caller additionally races this whole handler against `conn_cancel`.
async fn handle_put_characteristics(
    req: &HapHttpRequest,
    conn_id: Uuid,
    controller: &VerifiedController,
    state: &Arc<BridgeState>,
    conn_cancel: &CancellationToken,
) -> HapHttpResponse {
    // Bound the body before parsing: a controller cannot force an unbounded JSON parse or
    // an unbounded number of per-item Wrath Requests from one message.
    if req.body.len() > MAX_CHARACTERISTICS_BODY_BYTES {
        return invalid_write_response();
    }

    let Ok(body) = serde_json::from_slice::<PutCharacteristicsBody>(&req.body) else {
        return invalid_write_response();
    };

    if body.characteristics.is_empty() || body.characteristics.len() > MAX_PUT_CHARACTERISTICS_ITEMS
    {
        return invalid_write_response();
    }

    let mut statuses = vec![Value::Null; body.characteristics.len()];
    let mut any_error = false;
    let mut any_write_response = false;
    let deadline = tokio::time::Instant::now() + state.config.put_total_timeout;

    let single_write = body.characteristics.len() == 1;
    let mut items = write_order(&state.snapshot.borrow().mapper, &body.characteristics).into_iter();
    while let Some(index) = items.next() {
        let item = &body.characteristics[index];
        // Revocation check before EVERY item: a removed controller must not keep issuing Wrath
        // Requests (locks, garage doors) for the rest of a large body.
        let abort_status =
            if conn_cancel.is_cancelled() || state.store.get_pairing(&controller.id).is_none() {
                Some(HapStatus::InsufficientPrivileges)
            } else if tokio::time::Instant::now() >= deadline {
                Some(HapStatus::OperationTimedOut)
            } else {
                None
            };
        if let Some(status) = abort_status {
            any_error = true;
            for index in std::iter::once(index).chain(items) {
                let skipped = &body.characteristics[index];
                warn!(
                    aid = skipped.aid, iid = skipped.iid, ?status, code = status.as_i32(),
                    "Apple Home write to {}.{} stopped before dispatch: {status:?} ({})",
                    skipped.aid, skipped.iid, status.as_i32()
                );
                statuses[index] = write_status(skipped, status, None);
            }
            break;
        }

        let mut item_status = HapStatus::Success;
        let mut response_val: Option<Value> = None;
        let snapshot = state.snapshot.borrow().clone();
        let mut protected = false;
        let mut mapped = None;
        let mut rejected = false;

        // 1. Handle EVENT/1.0 notification subscription toggle (`ev`).
        if let Some(ev_enabled) = item.ev {
            match snapshot.mapper.supports_events(item.aid, item.iid) {
                Ok(true) => {
                    state.set_subscription(conn_id, item.aid, item.iid, ev_enabled);
                }
                Ok(false) => {
                    item_status = HapStatus::NotificationNotSupported;
                }
                Err(status) => {
                    item_status = status;
                }
            }
        }

        // 2. HAP Timed Write gate, before anything is dispatched.
        if item_status == HapStatus::Success && item.value.is_some() {
            match snapshot.mapper.requires_timed_write(item.aid, item.iid) {
                Ok(required) => {
                    protected = required;
                    // An explicit pid is always a claim of presence, even on ordinary writes.
                    if (required || item.pid.is_some()) && !state.timed_write_allows(conn_id, item.pid) {
                        item_status = HapStatus::InvalidValueInRequest;
                    }
                }
                Err(status) => item_status = status,
            }
        }

        // 3. Handle characteristic value write -> correlated Wrath Request event!
        if item_status == HapStatus::Success {
            if let Some(val) = &item.value {
                let resolution = snapshot.mapper.resolve_write(item.aid, item.iid, val);
                match resolution {
                    WriteResolution::TransitionRead => {}
                    WriteResolution::Identify { aid, thing_id } => {
                        state.emit_identify_event(aid, thing_id);
                    }
                    WriteResolution::Error(status) => {
                        item_status = status;
                    }
                    WriteResolution::WrathRequest(target) => {
                        let direct_door = protected && single_write && state.config.allow_critical_control
                            && snapshot.mapper.find_characteristic(target.thing_id, hap_uuid::TARGET_DOOR_STATE)
                                == Some((item.aid, item.iid));
                        drop(snapshot);
                        tracing::info!(
                            path = %target.path, schema = %target.request_schema, protected,
                            aid = item.aid, iid = item.iid,
                            "Apple Home write to {} ({}, protected={protected})",
                            target.path, target.request_schema
                        );
                        mapped = Some((target.path.clone(), target.request_schema.clone()));
                        // Never stamp arbitrary LAN controller writes as Origin::Human;
                        // Wrath's bus stamps Origin from this adapter's PrincipalKind::Adapter.
                        let deadline_ms = if protected {
                            state
                                .config
                                .request_deadline_ms
                                .max(state.config.critical_request_deadline_ms)
                        } else {
                            state.config.request_deadline_ms
                        };
                        let req_event = Event::request(
                            target.thing_id,
                            target.path,
                            target.request_schema,
                            target.payload,
                            deadline_ms,
                            state.ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let corr_id = req_event.correlation_id();
                        if let Some(cid) = corr_id {
                            state.record_originator(cid, conn_id);
                        }
                        // The whole request, not just each item, is bounded by `deadline`.
                        let req_res = if protected {
                            // A protected device's request lives its own deadline: Apple Home
                            // giving up on the answer must not withdraw the owner's approval
                            // request, nor stop a moving door from being confirmed.
                            let ctx = state.ctx.clone();
                            let wait_until = if direct_door && !ctx.would_ask(req_event.clone(), false) {
                                tokio::time::Instant::now()
                                    .checked_add(state.config.garage_target_ack_wait)
                                    .unwrap_or(deadline)
                                    .min(deadline)
                            } else {
                                deadline
                            };
                            let mut pending = tokio::spawn(async move { ctx.request(req_event).await });
                            match tokio::time::timeout_at(wait_until, &mut pending).await {
                                Ok(joined) => Some(joined.unwrap_or_else(|err| {
                                    Err(CoreError::Adapter(format!("the request task stopped: {err}")))
                                })),
                                Err(_) if wait_until < deadline => {
                                    // Only the target is accepted. The bus still owns the
                                    // full confirmation deadline; only facts move the door.
                                    tokio::spawn(finish_garage_write(
                                        state.clone(), target.thing_id, conn_id, pending,
                                    ));
                                    return HapHttpResponse::no_content();
                                }
                                Err(_) => None,
                            }
                        } else {
                            tokio::time::timeout_at(deadline, state.ctx.request(req_event))
                                .await
                                .ok()
                        };
                        rejected = matches!(
                            &req_res,
                            Some(Ok(Event { kind: EventKind::Rejection { .. }, .. }))
                        );
                        match req_res.map(write_reply) {
                            None => item_status = HapStatus::OperationTimedOut,
                            Some(Err(status)) => item_status = status,
                            Some(Ok(reply)) => {
                                let apply = state.submit(Command::Event(reply, Some(conn_id)));
                                match tokio::time::timeout_at(deadline, apply).await {
                                    Err(_) => item_status = HapStatus::OperationTimedOut,
                                    Ok(Err(status)) => item_status = status,
                                    Ok(Ok(())) if item.r.unwrap_or(false) => {
                                        any_write_response = true;
                                        response_val = state.snapshot.borrow().mapper
                                            .read_characteristic(item.aid, item.iid).ok();
                                    }
                                    Ok(Ok(())) => {}
                                }
                            }
                        }
                        // The suppression entry is deliberately NOT removed here: the observer
                        // subscription may still deliver this Response after `request` resolves,
                        // and removing it early would echo the write back to this controller.
                    }
                }
            }
        }

        if item_status != HapStatus::Success {
            let message = match item_status {
                HapStatus::OperationTimedOut if protected && !state.config.allow_critical_control => {
                    "Protected Apple Home write timed out and may be waiting in Wrath Approvals"
                }
                HapStatus::OperationTimedOut if protected => "Protected Apple Home write timed out",
                _ if rejected => "Wrath rejected an Apple Home write",
                _ => "Apple Home write failed",
            };
            let (path, schema) = mapped.as_ref()
                .map(|(path, schema)| (path.as_str(), schema.as_str()))
                .unzip();
            warn!(
                path, schema, protected, rejected, aid = item.aid, iid = item.iid,
                status = ?item_status, code = item_status.as_i32(),
                "{message} on {} ({}.{}): {item_status:?} ({})",
                path.unwrap_or("characteristic"), item.aid, item.iid, item_status.as_i32()
            );
            any_error = true;
        }
        statuses[index] = write_status(item, item_status, response_val);
    }

    if any_error {
        HapHttpResponse::multi_status_json(&json!({ "characteristics": statuses }))
    } else if any_write_response {
        HapHttpResponse::ok_json(&json!({ "characteristics": statuses }))
    } else {
        HapHttpResponse::no_content()
    }
}

/// One HAP per-item status entry (HAP R2 Section 6.7.2).
fn write_status(item: &PutCharacteristicItem, status: HapStatus, value: Option<Value>) -> Value {
    let mut entry = json!({
        "aid": item.aid,
        "iid": item.iid,
        "status": status.as_i32(),
    });
    if let Some(rv) = value {
        entry["value"] = rv;
    }
    entry
}

/// Schema family of the correlated error `Response` Wrath request handlers emit
/// (`adapter.error@1` in `wrath-adapter-sdk`).
const ADAPTER_ERROR_SCHEMA_PREFIX: &str = "adapter.error@";

/// `adapter.error@1` `code` values that clearly mean "the request payload itself was
/// rejected", which HAP answers with `-70410 InvalidValueInRequest` rather than the generic
/// `-70402 ServiceCommunicationFailure` (HAP R2 Table 6-12).
const VALIDATION_ERROR_CODES: &[&str] = &[
    "invalid_payload",
    "invalid_value",
    "invalid_argument",
    "validation_error",
    "out_of_range",
    "unsupported_schema",
    "invalid_brightness",
    "invalid_color_temp",
    "invalid_color",
    "invalid_level",
    "setpoint_out_of_range",
    "no_command",
    "invalid_command",
    "range_requires_heat_and_cool",
    "target_while_off",
    "invalid_thermostat_mode",
];

/// `adapter.error@1` `code` values that mean "the command was sent, but the device did not
/// report the end state in time" (a garage door still moving at the end of its confirmation
/// window). HAP answers these with `-70408 OperationTimedOut`: the write is not done, and it
/// has not necessarily failed either, so the person checks the device rather than retrying.
const NOT_CONFIRMED_ERROR_CODES: &[&str] = &["confirmation_timeout", "device_timeout", "timeout"];

/// Classifies a correlated `Response` event as an error, returning the HAP status to report.
///
/// A `Response` is an error when it carries the `adapter.error@1` schema family or a payload
/// with `"ok": false`. Anything else is a successful confirmation and returns `None`.
///
/// The default is [`HapStatus::ServiceCommunicationFailure`]; only a payload whose `code`
/// names a validation failure is reported as [`HapStatus::InvalidValueInRequest`], because
/// that is the one case where the controller's own value was at fault, and one whose `code`
/// says the device did not confirm in time is reported as [`HapStatus::OperationTimedOut`].
fn error_response_status(reply: &Event) -> Option<HapStatus> {
    let schema_is_error = reply
        .schema
        .as_str()
        .starts_with(ADAPTER_ERROR_SCHEMA_PREFIX);
    let payload_says_failed = reply.payload.get("ok").and_then(Value::as_bool) == Some(false);
    if !schema_is_error && !payload_says_failed {
        return None;
    }

    let code = reply
        .payload
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if VALIDATION_ERROR_CODES.contains(&code) {
        Some(HapStatus::InvalidValueInRequest)
    } else if NOT_CONFIRMED_ERROR_CODES.contains(&code) {
        Some(HapStatus::OperationTimedOut)
    } else {
        Some(HapStatus::ServiceCommunicationFailure)
    }
}

/// Translates a `wrath-core` synthetic `RejectionReason` into the exact HAP R2 status code.
pub fn map_rejection_to_hap_status(reason: &RejectionReason) -> HapStatus {
    match reason {
        RejectionReason::Denied { .. } => HapStatus::InsufficientPrivileges,
        RejectionReason::NoRoute => HapStatus::ServiceCommunicationFailure,
        RejectionReason::Timeout => HapStatus::OperationTimedOut,
        RejectionReason::RateLimited { .. } => HapStatus::ResourceBusy,
        RejectionReason::LoopDetected { .. } => HapStatus::ServiceCommunicationFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::HomeKitBridgeAdapter;
    use crate::mdns::InMemoryAdvertiser;
    use crate::store::{InMemoryPairingStore, PairedController};
    use crate::tlv8::PairingPermissions;

    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use wrath_adapter_sdk::wrath_core::{
        Adapter, AdapterManifest, BusAction, DeliveryClass, EventBus, Grant, GrantEffect, PathGlob,
        PrincipalId, PrincipalKind, RouteFilter, Schema, SubscriberClass, Supervisor,
    };

    fn schema(name: &str) -> SchemaName {
        SchemaName::parse(name).expect("static schema name valid")
    }

    /// Minimal supervised adapter that only publishes its `AdapterContext` so tests can
    /// build a real `BridgeState` without starting a TCP listener.
    struct CtxCaptureAdapter {
        manifest: AdapterManifest,
        slot: mpsc::Sender<AdapterContext>,
    }

    #[async_trait]
    impl Adapter for CtxCaptureAdapter {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            let _ = self.slot.send(ctx).await;
            let _ = shutdown.changed().await;
            Ok(())
        }
    }

    struct Harness {
        state: Arc<BridgeState>,
        advertiser: Arc<InMemoryAdvertiser>,
        store: Arc<InMemoryPairingStore>,
        bus: Arc<EventBus>,
        supervisor: Arc<Supervisor>,
        shutdown: watch::Sender<bool>,
        owner: JoinHandle<()>,
    }

    impl Harness {
        fn start(&self, config: HomeKitBridgeConfig) -> Arc<BridgeState> {
            let owner = BridgeOwner::new(
                self.state.ctx.clone(), config, self.store.clone(), self.advertiser.clone(),
                ProjectionRegistry::with_builtins(), 51_826, None,
            );
            let state = owner.state.clone();
            tokio::spawn(owner.run(self.shutdown.subscribe()));
            state
        }
    }

    async fn harness() -> Harness {
        let bus = EventBus::new("homekit-server-unit-bus");
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let scope = PathGlob::new("/rooms/**").expect("static scope valid");
        let manifest = HomeKitBridgeAdapter::default_manifest(&scope);
        let (slot, mut rx) = mpsc::channel(1);
        let capture = Arc::new(CtxCaptureAdapter { manifest, slot });
        supervisor
            .start_root_adapter(capture)
            .expect("start ctx capture adapter");

        let ctx = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await.unwrap().expect("capture adapter published its context");

        for name in [
            "switch@1",
            "brightness@1",
            "switch.request@1",
            "brightness.request@1",
        ] {
            let _ = bus
                .schemas()
                .register(Schema::new(schema(name), json!({ "type": "object" })));
        }

        let store = Arc::new(
            InMemoryPairingStore::new("02:11:22:33:44:55", "314-15-926").expect("valid setup code"),
        );
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let config = HomeKitBridgeConfig {
            bridge_name: "Wrath Bridge".to_string(),
            ..HomeKitBridgeConfig::default()
        };

        let owner = BridgeOwner::new(
            ctx, config, store.clone(), advertiser.clone(),
            ProjectionRegistry::with_builtins(), 51_826, None,
        );
        let (shutdown, rx) = watch::channel(false);
        Harness {
            state: owner.state.clone(),
            owner: tokio::spawn(owner.run(rx)),
            shutdown,
            advertiser,
            store,
            bus,
            supervisor,
        }
    }

    fn admin_controller(id: &[u8], ltpk_byte: u8) -> PairedController {
        PairedController {
            id: id.to_vec(),
            ltpk: [ltpk_byte; 32],
            permissions: PairingPermissions::Admin,
        }
    }

    fn verified_admin(id: &[u8]) -> VerifiedController {
        VerifiedController {
            id: id.to_vec(),
            permissions: PairingPermissions::Admin,
        }
    }

    fn get_request(query: &str) -> HapHttpRequest {
        let mut query_map = HashMap::new();
        query_map.insert("id".to_string(), query.to_string());
        HapHttpRequest {
            method: "GET".to_string(),
            path: "/characteristics".to_string(),
            query: query_map,
            headers: HashMap::new(),
            body: Vec::new(),
        }
    }

    fn put_request(body: Vec<u8>) -> HapHttpRequest {
        HapHttpRequest {
            method: "PUT".to_string(),
            path: "/characteristics".to_string(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body,
        }
    }

    fn status_of(resp: &HapHttpResponse) -> i32 {
        serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .and_then(|v| v.get("status").and_then(Value::as_i64))
            .map(|v| v as i32)
            .unwrap_or(i32::MIN)
    }

    // ---------------------------------------------------------------------------------
    // HAP Timed Writes (`PUT /prepare`) and camera snapshots (`POST /resource`)
    // ---------------------------------------------------------------------------------

    fn prepare_request(body: &Value) -> HapHttpRequest {
        HapHttpRequest {
            method: "PUT".to_string(),
            path: "/prepare".to_string(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: serde_json::to_vec(body).expect("prepare body"),
        }
    }

    fn resource_request(query: &[(&str, &str)]) -> HapHttpRequest {
        HapHttpRequest {
            method: "POST".to_string(),
            path: "/resource".to_string(),
            query: query
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            headers: HashMap::new(),
            body: Vec::new(),
        }
    }

    fn snapshot_state(
        h: &Harness,
        provider: Option<Arc<dyn SnapshotProvider>>,
    ) -> Arc<BridgeState> {
        let config = HomeKitBridgeConfig {
            snapshot_provider: provider,
            ..h.state.config.clone()
        };
        h.start(config)
    }

    #[tokio::test(start_paused = true)]
    async fn put_prepare_opens_a_bounded_timed_write_session() {
        let h = harness().await;
        let conn = Uuid::from_u128(1);

        let ok = handle_prepare(&prepare_request(&json!({ "ttl": 5_000, "pid": 42 })), conn, &h.state).await;
        assert_eq!(ok.status, 200);
        assert_eq!(status_of(&ok), HapStatus::Success.as_i32());
        assert!(h.state.timed_write_allows(conn, Some(42)));

        // A malformed body, a zero TTL and an over-long TTL all fail closed.
        for body in [
            json!({ "ttl": 5_000 }),
            json!({ "pid": 42 }),
            json!({ "ttl": 0, "pid": 42 }),
            json!({ "ttl": MAX_TIMED_WRITE_TTL_MS + 1, "pid": 42 }),
            json!({ "ttl": "soon", "pid": 42 }),
        ] {
            let resp = handle_prepare(&prepare_request(&body), conn, &h.state).await;
            assert_eq!(resp.status, 400, "{body} must be refused");
            assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timed_write_enforces_pid_ownership_expiry_and_presence() {
        let h = harness().await;
        let conn = Uuid::from_u128(1);
        let other = Uuid::from_u128(2);

        // No session at all: a `pid` is refused, whatever the enforcement flag says.
        assert!(!h.state.timed_write_allows(conn, Some(7)));

        // A missing `pid` is refused only when enforcement is on.
        let mut enforcing = h.state.config.clone();
        enforcing.require_timed_writes = true;
        let enforcing_state = h.start(enforcing);
        assert!(!enforcing_state.timed_write_allows(conn, None));

        assert_eq!(
            handle_prepare(&prepare_request(&json!({ "ttl": 1_000, "pid": 7 })), conn, &h.state).await.status,
            200
        );
        assert!(h.state.timed_write_allows(conn, Some(7)));
        // A different connection may not ride this controller's proof of presence.
        assert!(!h.state.timed_write_allows(other, Some(7)));
        // A wrong pid is refused.
        assert!(!h.state.timed_write_allows(conn, Some(8)));

        // The same pid from another connection cannot steal the session.
        let steal = handle_prepare(&prepare_request(&json!({ "ttl": 1_000, "pid": 7 })), other, &h.state).await;
        assert_eq!(steal.status, 400);
        assert_eq!(status_of(&steal), HapStatus::ResourceBusy.as_i32());

        // An expired session stops allowing writes.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!h.state.timed_write_allows(conn, Some(7)));
        assert!(h.state.timed_write_allows(conn, None));
        // Reclaim an expired pid for another connection, then enforce the table cap.
        for pid in 7..7 + MAX_TIMED_WRITE_SESSIONS as u64 {
            let req = prepare_request(&json!({ "ttl": 1000, "pid": pid }));
            assert_eq!(handle_prepare(&req, other, &h.state).await.status, 200);
        }
        assert!(h.state.timed_write_allows(other, Some(7)));
        let req = prepare_request(&json!({ "ttl": 1000, "pid": 1 }));
        let full = handle_prepare(&req, conn, &h.state).await;
        assert_eq!(status_of(&full), HapStatus::OutOfResources.as_i32());
    }

    #[tokio::test]
    async fn a_standalone_server_advertises_its_own_category() {
        let h = harness().await;
        let config = HomeKitBridgeConfig {
            mode: BridgeMode::Standalone {
                category: crate::mdns::HAP_CATEGORY_CAMERA,
            },
            ..h.state.config.clone()
        };
        let state = h.start(config);
        state.submit(Command::Publish).await.unwrap();

        let ad = h.advertiser.latest().expect("advertisement published");
        assert_eq!(ad.category_id, crate::mdns::HAP_CATEGORY_CAMERA);
        assert_eq!(ad.txt_records().get("ci").map(String::as_str), Some("17"));
    }

    #[tokio::test]
    async fn post_resource_serves_a_bounded_jpeg_and_refuses_bad_requests() {
        let h = harness().await;
        // A minimal but structurally valid JPEG: SOI marker plus a payload.
        let jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46];
        let provider: Arc<dyn SnapshotProvider> = Arc::new(FnSnapshotProvider::new({
            let jpeg = jpeg.clone();
            move |_aid, _w, _h| Ok(jpeg.clone())
        }));
        let state = snapshot_state(&h, Some(provider));

        let ok = handle_resource(
            &resource_request(&[("aid", "1"), ("image_width", "640"), ("image_height", "480")]),
            &state,
        );
        assert_eq!(ok.status, 200);
        assert_eq!(ok.content_type, Some(crate::http::CONTENT_TYPE_JPEG));
        assert_eq!(ok.body, jpeg);

        // Missing or unparsable parameters, and out-of-bounds dimensions, fail closed.
        for query in [
            vec![("aid", "1"), ("image_width", "640")],
            vec![("aid", "x"), ("image_width", "640"), ("image_height", "480")],
            vec![("aid", "1"), ("image_width", "0"), ("image_height", "480")],
            vec![("aid", "1"), ("image_width", "640"), ("image_height", "99999")],
            vec![("aid", "1"), ("image_width", "99999"), ("image_height", "480")],
            vec![("aid", "1"), ("image_width", "1"), ("image_height", "480")],
        ] {
            let resp = handle_resource(&resource_request(&query), &state);
            assert_eq!(resp.status, 400, "{query:?} must be refused");
            assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());
        }
    }

    #[tokio::test]
    async fn post_resource_refuses_non_jpeg_and_missing_providers() {
        let h = harness().await;

        // No provider: the resource does not exist.
        let bare = snapshot_state(&h, None);
        let resp = handle_resource(
            &resource_request(&[("aid", "1"), ("image_width", "640"), ("image_height", "480")]),
            &bare,
        );
        assert_eq!(resp.status, 404);
        assert_eq!(status_of(&resp), HapStatus::ResourceDoesNotExist.as_i32());

        // A provider that returns something that is not a JPEG cannot make the bridge serve
        // arbitrary bytes.
        let lying: Arc<dyn SnapshotProvider> = Arc::new(FnSnapshotProvider::new(|_a, _w, _h| {
            Ok(b"<html>not a camera</html>".to_vec())
        }));
        let lying_state = snapshot_state(&h, Some(lying));
        let resp = handle_resource(
            &resource_request(&[("aid", "1"), ("image_width", "640"), ("image_height", "480")]),
            &lying_state,
        );
        assert_eq!(resp.status, 400);
        assert_eq!(
            status_of(&resp),
            HapStatus::ServiceCommunicationFailure.as_i32()
        );

        // A provider that fails is reported as a communication failure, not as a snapshot.
        let failing: Arc<dyn SnapshotProvider> = Arc::new(FnSnapshotProvider::new(|_a, _w, _h| {
            Err(SnapshotError::Failed("camera offline".to_string()))
        }));
        let failing_state = snapshot_state(&h, Some(failing));
        let resp = handle_resource(
            &resource_request(&[("aid", "1"), ("image_width", "640"), ("image_height", "480")]),
            &failing_state,
        );
        assert_eq!(resp.status, 400);
        assert_eq!(
            status_of(&resp),
            HapStatus::ServiceCommunicationFailure.as_i32()
        );
    }

    // ---------------------------------------------------------------------------------
    // Live mDNS `sf` / `c#` transitions
    // ---------------------------------------------------------------------------------

    #[tokio::test]
    async fn initial_discovery_waits_for_retained_state_before_advertising() {
        let h = harness().await;
        let path = Path::new("/rooms/hall/lamp").unwrap();
        let temperature = schema("color_temp@1");
        h.bus.schemas().register(
            Schema::new(temperature.clone(), json!({ "type": "object" })).with_retained(true),
        ).unwrap();
        let lamp = h.bus.paths().register(path.clone(), vec![temperature.clone()], vec![]).unwrap();
        let emitter = PrincipalId::new("/adapters/lights").unwrap();
        h.bus.grants().add_grant(Grant::new(
            emitter.clone(), BusAction::Emit, GrantTarget::Thing(lamp),
            SchemaPattern::Exact(temperature.clone()), GrantEffect::Allow, PrincipalId::root(),
        )).unwrap();
        h.bus.emit(Event::fact(
            lamp, path.clone(), temperature.clone(), json!({ "kelvin": 5000 }),
            emitter, Origin::Adapter,
        )).unwrap();
        // Cover both a device in the first scan and one that mounts between
        // that scan and retained replay, with a slot saved from a previous run.
        h.store.save_aid_assignment(lamp, 7).unwrap();
        for discovered in [true, false] {
            let mut owner = BridgeOwner::new(
                h.state.ctx.clone(), h.state.config.clone(), h.store.clone(), h.advertiser.clone(),
                ProjectionRegistry::with_builtins(), 51_826, None,
            );
            if discovered {
                owner.refresh_accessories().await;
            }
            let sub = owner.state.ctx.subscribe_observer(
                RouteFilter::new(GrantTarget::ExactPath(path.clone()), SchemaPattern::Exact(temperature.clone()))
                    .with_retained(true),
                DeliveryClass::Reliable { capacity: 1 },
            );
            owner.drain_initial_state(std::slice::from_ref(&sub));
            assert!(sub.try_recv().is_none());
            assert_eq!(sub.unacked_count(), 0);
            assert_eq!(h.advertiser.publish_count(), 0);
            if !discovered {
                assert_eq!(owner.current.mapper.aid_for_thing(lamp), None);
                owner.refresh_and_advertise().await;
            }
            let snapshot = owner.state.snapshot.borrow();
            let (aid, iid) = snapshot.mapper.find_characteristic(lamp, hap_uuid::COLOR_TEMPERATURE).unwrap();
            assert_eq!(aid, 7);
            assert_eq!(snapshot.mapper.read_characteristic(aid, iid), Ok(json!(200)));
        }
    }

    #[tokio::test]
    async fn unpaired_boot_publishes_sf_1_and_c_1() {
        let h = harness().await;
        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();

        assert_eq!(h.advertiser.publish_count(), 1);
        let ad = h.advertiser.latest().expect("boot advertisement published");
        assert_eq!(ad.status_flags, 1, "unpaired bridge must advertise sf=1");
        assert_eq!(ad.config_number, 1, "fresh store starts at c#=1");
        assert_eq!(ad.port, 51_826);
        assert_eq!(ad.device_id, "02:11:22:33:44:55");
        let txt = ad.txt_records();
        assert_eq!(txt.get("sf").map(String::as_str), Some("1"));
        assert_eq!(txt.get("c#").map(String::as_str), Some("1"));
    }

    #[tokio::test]
    async fn first_pairing_flips_sf_to_0_without_changing_c_number() {
        let h = harness().await;
        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();
        assert_eq!(h.advertiser.txt_transitions(), vec![(1, 1)]);

        // What `PairSetupState::handle_m5` does on a successful M6.
        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("persist first pairing");
        h.state.submit(Command::Publish).await.unwrap();

        assert_eq!(
            h.advertiser.txt_transitions(),
            vec![(1, 1), (0, 1)],
            "sf must flip 1 -> 0 the moment the first controller finishes Pair-Setup, \
             and c# must not move for a pairing change"
        );
    }

    #[tokio::test]
    async fn adding_an_accessory_bumps_c_number_and_keeps_sf_0() {
        let h = harness().await;
        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();
        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("persist first pairing");
        h.state.submit(Command::Publish).await.unwrap();
        assert_eq!(h.advertiser.txt_transitions(), vec![(1, 1), (0, 1)]);

        // Mount a new bridged Thing under the bridge's `/rooms/**` scope.
        h.bus
            .paths()
            .register(
                Path::new("/rooms/living/lamp").expect("static path valid"),
                vec![schema("switch@1"), schema("brightness@1")],
                vec![schema("switch.request@1"), schema("brightness.request@1")],
            )
            .expect("register lamp thing");
        h.state.submit(Command::Refresh).await.unwrap();

        assert_eq!(
            h.advertiser.txt_transitions(),
            vec![(1, 1), (0, 1), (0, 2)],
            "a bridged accessory appearing is a topology change: c# must increase, sf stays 0"
        );

        // Removing the accessory is also a topology change and bumps c# again.
        h.bus
            .paths()
            .unmount(&Path::new("/rooms/living/lamp").expect("static path valid"))
            .expect("unmount lamp thing");
        h.state.submit(Command::Refresh).await.unwrap();
        assert_eq!(
            h.advertiser.txt_transitions(),
            vec![(1, 1), (0, 1), (0, 2), (0, 3)]
        );
    }

    #[tokio::test]
    async fn paired_bridge_upgrades_topology_once_across_restarts() {
        let h = harness().await;
        let lamp = h.bus.paths().register(
            Path::new("/rooms/living/lamp").unwrap(),
            vec![schema("color_temp@1")],
            vec![],
        ).unwrap();
        // Older stores have pairings and AIDs but no saved topology.
        h.store.put_pairing(admin_controller(b"ios-iphone", 0x11)).unwrap();
        h.store.save_aid_assignment(lamp, 7).unwrap();
        let before = h.store.bridge_identity().config_number;
        // Simulate an older projection whose only wire difference is CE's format.
        let mut old_rule = ProjectionRegistry::with_builtins()
            .rules()
            .iter()
            .find(|rule| rule.name == "lightbulb_color_temp")
            .unwrap()
            .clone();
        old_rule.characteristics[0].format = crate::mapper::HapFormat::Uint16;
        let mut registry = ProjectionRegistry::empty();
        registry.register_rule(old_rule);
        let mut old = BridgeOwner::new(
            h.state.ctx.clone(), h.state.config.clone(), h.store.clone(), h.advertiser.clone(),
            registry, 51_826, None,
        );
        assert!(old.refresh_accessories().await);
        assert_eq!(h.store.bridge_identity().config_number, before + 1);
        drop(old);

        let before_upgrade = h.store.bridge_identity().config_number;
        for _ in 0..2 {
            let state = h.start(h.state.config.clone());
            state.submit(Command::Refresh).await.unwrap();
            state.submit(Command::Publish).await.unwrap();
            let ad = h.advertiser.latest().unwrap();
            assert_eq!(ad.config_number, before_upgrade + 1);
            assert_eq!(ad.status_flags, 0);
            assert_eq!(h.store.load_aid_assignments().get(&lamp), Some(&7));
        }
    }

    #[tokio::test]
    async fn homekit_excluding_the_last_accessory_on_restart_bumps_c_number_once() {
        let h = harness().await;
        let lamp = h.bus.paths().register(
            Path::new("/rooms/living/lamp").unwrap(),
            vec![schema("switch@1")],
            vec![schema("switch.request@1")],
        ).unwrap();
        h.state.submit(Command::Refresh).await.unwrap();
        assert!(h.store.load_aid_assignments().contains_key(&lamp));
        let before = h.store.bridge_identity().config_number;
        let state = h.start(HomeKitBridgeConfig {
            exclude: vec![PathGlob::new("/rooms/living/**").unwrap()],
            ..HomeKitBridgeConfig::default()
        });
        state.submit(Command::Refresh).await.unwrap();
        assert!(!h.store.load_aid_assignments().contains_key(&lamp));
        assert_eq!(h.store.bridge_identity().config_number, before + 1);
        state.submit(Command::Refresh).await.unwrap();
        assert_eq!(h.store.bridge_identity().config_number, before + 1);
    }

    #[tokio::test]
    async fn removing_the_last_pairing_flips_sf_back_to_1() {
        let h = harness().await;
        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();
        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("persist first pairing");
        h.store
            .put_pairing(admin_controller(b"ios-ipad", 0x22))
            .expect("persist second pairing");
        h.state.submit(Command::Publish).await.unwrap();
        assert_eq!(h.advertiser.txt_transitions(), vec![(1, 1), (0, 1)]);

        // A *different* controller removes one pairing: sf must stay 0.
        h.store
            .remove_pairing(b"ios-ipad")
            .expect("remove ipad pairing");
        h.state.submit(Command::Publish).await.unwrap();
        assert_eq!(
            h.advertiser.txt_transitions(),
            vec![(1, 1), (0, 1)],
            "sf stays 0 while a pairing remains; nothing changed so nothing is republished"
        );

        // The remaining controller removes itself: sf must flip back to 1.
        h.store
            .remove_pairing(b"ios-iphone")
            .expect("remove iphone pairing");
        h.state.submit(Command::Publish).await.unwrap();
        assert_eq!(
            h.advertiser.txt_transitions(),
            vec![(1, 1), (0, 1), (1, 1)],
            "sf must flip 0 -> 1 the moment the last pairing is removed"
        );
    }

    #[tokio::test]
    async fn redundant_refresh_publishes_nothing_new() {
        let h = harness().await;
        h.bus
            .paths()
            .register(
                Path::new("/rooms/kitchen/lamp").expect("static path valid"),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .expect("register lamp thing");
        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("persist first pairing");

        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();
        let baseline = h.advertiser.publish_count();
        let baseline_txt = h.advertiser.txt_transitions();
        assert_eq!(baseline, 1);

        // Ten no-op refreshes and ten no-op publishes must not touch the LAN once.
        for _ in 0..10 {
            h.state.submit(Command::Refresh).await.unwrap();
            h.state.submit(Command::Publish).await.unwrap();
        }
        assert_eq!(
            h.advertiser.publish_count(),
            baseline,
            "identical advertisements must be suppressed"
        );
        assert_eq!(h.advertiser.txt_transitions(), baseline_txt);

        // A real state change is not a topology change: c# and sf must not move.
        let lamp_tid = h
            .bus
            .paths()
            .resolve(&Path::new("/rooms/kitchen/lamp").expect("static path valid"))
            .expect("lamp thing id");
        let event = Event::fact(
            lamp_tid,
            Path::new("/rooms/kitchen/lamp").expect("static path valid"),
            schema("switch@1"),
            json!({ "on": true }),
            h.state.ctx.principal().clone(),
            Origin::Adapter,
        );
        let before = h.state.snapshot.borrow().clone();
        let (aid, iid) = before.mapper.find_characteristic(lamp_tid, crate::mapper::hap_uuid::ON).unwrap();
        h.state.submit(Command::Event(event, None)).await.unwrap();
        let after = h.state.snapshot.borrow().clone();
        assert_eq!(after.mapper.read_characteristic(aid, iid), Ok(json!(true)));
        assert_ne!(before.mapper.read_characteristic(aid, iid), Ok(json!(true)));
        assert_eq!(h.advertiser.publish_count(), baseline);
        assert_eq!(h.advertiser.txt_transitions(), baseline_txt);
    }

    #[tokio::test]
    async fn config_number_never_leaves_1_to_65535_through_refresh() {
        let h = harness().await;
        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();

        // Drive the store to the 16-bit ceiling, then force one more topology change.
        while h.store.bridge_identity().config_number != crate::store::MAX_CONFIG_NUMBER {
            h.store.bump_config_number();
        }
        h.bus
            .paths()
            .register(
                Path::new("/rooms/garage/door").expect("static path valid"),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .expect("register garage thing");
        h.state.submit(Command::Refresh).await.unwrap();

        let ad = h.advertiser.latest().expect("advertisement published");
        assert_eq!(
            ad.config_number,
            crate::store::MIN_CONFIG_NUMBER,
            "c# must wrap to 1, never 0"
        );
    }

    #[tokio::test]
    async fn unpublish_clears_suppression_so_restart_readvertises() {
        let mut h = harness().await;
        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();
        assert_eq!(h.advertiser.publish_count(), 1);

        h.shutdown.send(true).unwrap();
        (&mut h.owner).await.unwrap();
        assert!(h.state.submit(Command::Publish).await.is_err());
        assert!(h.advertiser.is_unpublished());
        h.shutdown.send_replace(false);
        h.start(h.state.config.clone()).submit(Command::Publish).await.unwrap();
        assert_eq!(
            h.advertiser.publish_count(),
            2,
            "after a goodbye the same advertisement must be published again"
        );
        assert!(!h.advertiser.is_unpublished());
    }

    // ---------------------------------------------------------------------------------
    // Request-shape bounds
    // ---------------------------------------------------------------------------------

    #[tokio::test]
    async fn get_characteristics_rejects_missing_overlong_and_oversized_id_lists() {
        let h = harness().await;

        // Missing `id` entirely.
        let resp = handle_get_characteristics(
            &HapHttpRequest {
                method: "GET".to_string(),
                path: "/characteristics".to_string(),
                query: HashMap::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
            &h.state,
        )
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());

        // `id` query string longer than MAX_ID_QUERY_BYTES.
        let long_id = (0..(MAX_ID_QUERY_BYTES / 2 + 8))
            .map(|i| format!("{i}.{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(long_id.len() > MAX_ID_QUERY_BYTES);
        let resp = handle_get_characteristics(&get_request(&long_id), &h.state).await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());

        // More ids than MAX_GET_CHARACTERISTICS_IDS, while staying inside the byte cap.
        let many_ids = (0..=MAX_GET_CHARACTERISTICS_IDS)
            .map(|i| format!("2.{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(many_ids.len() <= MAX_ID_QUERY_BYTES);
        let resp = handle_get_characteristics(&get_request(&many_ids), &h.state).await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());

        // Exactly at the cap is accepted (unknown aids yield a 207 Multi-Status, not 400).
        let at_cap = (0..MAX_GET_CHARACTERISTICS_IDS)
            .map(|i| format!("2.{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let resp = handle_get_characteristics(&get_request(&at_cap), &h.state).await;
        assert_eq!(resp.status, 207);

        // Malformed pair still rejected.
        let resp = handle_get_characteristics(&get_request("2"), &h.state).await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());
    }

    #[tokio::test]
    async fn put_characteristics_rejects_oversized_body_and_too_many_items() {
        let h = harness().await;
        let conn_id = Uuid::now_v7();
        let controller = verified_admin(b"ios-iphone");
        let cancel = CancellationToken::new();

        // Body larger than MAX_CHARACTERISTICS_BODY_BYTES (never parsed).
        let huge = vec![b' '; MAX_CHARACTERISTICS_BODY_BYTES + 1];
        let resp =
            handle_put_characteristics(&put_request(huge), conn_id, &controller, &h.state, &cancel)
                .await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());

        // More items than MAX_PUT_CHARACTERISTICS_ITEMS.
        let items: Vec<Value> = (0..=MAX_PUT_CHARACTERISTICS_ITEMS)
            .map(|i| json!({ "aid": 1, "iid": i, "ev": true }))
            .collect();
        let body = serde_json::to_vec(&json!({ "characteristics": items })).expect("serialize");
        assert!(body.len() <= MAX_CHARACTERISTICS_BODY_BYTES);
        let resp =
            handle_put_characteristics(&put_request(body), conn_id, &controller, &h.state, &cancel)
                .await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());

        // Empty list rejected.
        let body = br#"{"characteristics":[]}"#.to_vec();
        let resp =
            handle_put_characteristics(&put_request(body), conn_id, &controller, &h.state, &cancel)
                .await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());

        // Not JSON rejected.
        let resp = handle_put_characteristics(
            &put_request(b"not json".to_vec()),
            conn_id,
            &controller,
            &h.state,
            &cancel,
        )
        .await;
        assert_eq!(resp.status, 400);
        assert_eq!(status_of(&resp), HapStatus::InvalidValueInRequest.as_i32());
    }

    #[test]
    fn plaintext_cap_exceeds_one_maximum_size_legal_request() {
        // Compile-time checked: a maximal legal request on any HAP endpoint must fit inside
        // the per-session plaintext budget exported by `session.rs`, and the per-endpoint
        // caps must sit inside the transport-wide caps enforced by `http.rs`.
        const _: () = assert!(
            crate::http::MAX_HEADER_BYTES + MAX_CHARACTERISTICS_BODY_BYTES
                <= MAX_SESSION_PLAINTEXT_BYTES
        );
        const _: () = assert!(MAX_CHARACTERISTICS_BODY_BYTES <= crate::http::MAX_BODY_BYTES);
        const _: () = assert!(MAX_ID_QUERY_BYTES <= crate::http::MAX_HEADER_BYTES);
        const _: () = assert!(MAX_PUT_CHARACTERISTICS_ITEMS > 0);
        const _: () = assert!(MAX_GET_CHARACTERISTICS_IDS > 0);
        const _: () = assert!(OUTBOUND_QUEUE_CAPACITY >= 4);
        const _: () = assert!(DEFAULT_MAX_CONNECTIONS >= 4);

        // A maximal 256-item PUT body must actually fit in the accepted body size.
        let items: Vec<Value> = (0..MAX_PUT_CHARACTERISTICS_ITEMS)
            .map(|i| json!({ "aid": 149, "iid": i, "value": true, "ev": true, "r": true }))
            .collect();
        let body = serde_json::to_vec(&json!({ "characteristics": items })).expect("serialize");
        assert!(
            body.len() <= MAX_CHARACTERISTICS_BODY_BYTES,
            "a maximal 256-item PUT body ({} bytes) must fit in MAX_CHARACTERISTICS_BODY_BYTES",
            body.len()
        );
    }

    // ---------------------------------------------------------------------------------
    // EVENT/1.0 fan-out: subscription filtering, no self-echo, non-blocking drop
    // ---------------------------------------------------------------------------------

    fn drain_event_frames(rx: &mut mpsc::Receiver<OutboundCommand>) -> Vec<Value> {
        let mut out = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            if let OutboundCommand::Send(bytes) = cmd {
                let text = String::from_utf8_lossy(&bytes).to_string();
                let body = text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default();
                out.push(serde_json::from_slice::<Value>(body.as_bytes()).unwrap_or(Value::Null));
            }
        }
        out
    }

    #[tokio::test]
    async fn event_fan_out_respects_subscriptions_and_never_echoes_the_writer() {
        let h = harness().await;

        let (tx_a, mut rx_a) = mpsc::channel::<OutboundCommand>(OUTBOUND_QUEUE_CAPACITY);
        let (tx_b, mut rx_b) = mpsc::channel::<OutboundCommand>(OUTBOUND_QUEUE_CAPACITY);
        let conn_a = Uuid::now_v7();
        let conn_b = Uuid::now_v7();
        h.state.register_subscriber(
            conn_a,
            b"ios-iphone".to_vec(),
            tx_a,
            CancellationToken::new(),
        );
        h.state
            .register_subscriber(conn_b, b"ios-ipad".to_vec(), tx_b, CancellationToken::new());

        // A watches (2, 9); B watches (2, 10) and (2, 9).
        h.state.set_subscription(conn_a, 2, 9, true);
        h.state.set_subscription(conn_b, 2, 10, true);
        h.state.set_subscription(conn_b, 2, 9, true);

        let updates: Vec<CharacteristicUpdate> = vec![
            (2, 9, json!(true)),
            (2, 10, json!(42)),
            (2, 11, json!("unsubscribed")),
        ];
        h.state.broadcast_characteristic_updates(&updates, None);

        let a_frames = drain_event_frames(&mut rx_a);
        let b_frames = drain_event_frames(&mut rx_b);

        assert_eq!(
            a_frames.len(),
            1,
            "A only gets the characteristic it subscribed to"
        );
        assert_eq!(a_frames[0]["characteristics"][0]["iid"], json!(9));
        assert_eq!(
            a_frames[0]["characteristics"].as_array().map(Vec::len),
            Some(1)
        );

        assert_eq!(b_frames.len(), 1);
        let b_iids: Vec<u64> = b_frames[0]["characteristics"]
            .as_array()
            .expect("characteristics array")
            .iter()
            .filter_map(|c| c.get("iid").and_then(Value::as_u64))
            .collect();
        assert_eq!(
            b_iids,
            vec![9, 10],
            "B never receives the unsubscribed iid 11"
        );

        // Now exclude A (it is the writing controller): A must receive nothing.
        h.state
            .broadcast_characteristic_updates(&updates, Some(conn_a));
        assert!(drain_event_frames(&mut rx_a).is_empty());
        assert_eq!(drain_event_frames(&mut rx_b).len(), 1);
    }

    #[tokio::test]
    async fn event_fan_out_drops_instead_of_blocking_when_a_controller_stalls() {
        let h = harness().await;

        // A tiny queue standing in for a controller that has stopped reading.
        let (tx_slow, mut rx_slow) = mpsc::channel::<OutboundCommand>(1);
        let (tx_fast, mut rx_fast) = mpsc::channel::<OutboundCommand>(OUTBOUND_QUEUE_CAPACITY);
        let slow = Uuid::now_v7();
        let fast = Uuid::now_v7();
        h.state
            .register_subscriber(slow, b"stalled".to_vec(), tx_slow, CancellationToken::new());
        h.state
            .register_subscriber(fast, b"healthy".to_vec(), tx_fast, CancellationToken::new());
        h.state.set_subscription(slow, 2, 9, true);
        h.state.set_subscription(fast, 2, 9, true);

        let updates: Vec<CharacteristicUpdate> = vec![(2, 9, json!(true))];

        // Fill the stalled controller's queue, then push five more.
        for _ in 0..6 {
            h.state.broadcast_characteristic_updates(&updates, None);
        }

        let slow_frames = drain_event_frames(&mut rx_slow);
        let fast_frames = drain_event_frames(&mut rx_fast);
        assert_eq!(
            slow_frames.len(),
            1,
            "the stalled controller's overflow must be dropped, not queued"
        );
        assert_eq!(
            fast_frames.len(),
            6,
            "a stalled controller must never slow or starve a healthy one"
        );
    }

    #[tokio::test]
    async fn originator_suppression_survives_request_completion() {
        let h = harness().await;
        let conn_id = Uuid::now_v7();
        let corr = CorrelationId::mint();

        h.state.record_originator(corr, conn_id);
        assert_eq!(
            h.state.originator_for(&corr),
            Some(conn_id),
            "the suppression entry must outlive the request future so a late Response \
             event cannot be echoed back to the writing controller"
        );

        // A different correlation id is unaffected.
        assert_eq!(h.state.originator_for(&CorrelationId::mint()), None);
    }

    #[test]
    fn structural_fingerprint_ignores_values_but_not_structure() {
        let a = json!({
            "accessories": [{
                "aid": 2,
                "services": [{
                    "iid": 8,
                    "type": "49",
                    "characteristics": [{ "iid": 9, "type": "25", "value": false, "perms": ["pr"] }]
                }]
            }]
        });
        let mut b = a.clone();
        b["accessories"][0]["services"][0]["characteristics"][0]["value"] = json!(true);
        assert_eq!(structural_fingerprint(a.clone()), structural_fingerprint(b));

        let mut c = a.clone();
        c["accessories"][0]["services"][0]["characteristics"][0]["iid"] = json!(10);
        assert_ne!(structural_fingerprint(a.clone()), structural_fingerprint(c));

        let mut d = a.clone();
        d["accessories"][0]["services"][0]["characteristics"][0]["perms"] = json!(["pr", "ev"]);
        assert_ne!(structural_fingerprint(a.clone()), structural_fingerprint(d));

        let mut bulb = a.clone();
        bulb["accessories"][0]["services"][0]["type"] = json!("43");
        assert_ne!(structural_fingerprint(a), structural_fingerprint(bulb));
    }

    #[tokio::test]
    async fn prefixed_reader_replays_pipelined_bytes_then_delegates() {
        use tokio::io::AsyncReadExt as _;
        let inner = std::io::Cursor::new(b"WORLD".to_vec());
        let mut reader = PrefixedReader::new(b"HELLO".to_vec(), inner);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.expect("read all");
        assert_eq!(out, b"HELLOWORLD");
    }

    // ---------------------------------------------------------------------------------
    // A Request answered with an error Response must never look like success
    // ---------------------------------------------------------------------------------

    /// Minimal owner adapter that answers every `switch.request@1` with a fixed correlated
    /// `Response` — an `adapter.error@1` failure, or a plain confirmation.
    struct ScriptedOwnerAdapter {
        manifest: AdapterManifest,
        response_schema: SchemaName,
        response_payload: Value,
        ready: Arc<AtomicBool>,
    }

    #[async_trait]
    impl Adapter for ScriptedOwnerAdapter {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            let filter = RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/rooms/**").expect("static scope valid")),
                SchemaPattern::Exact(schema("switch.request@1")),
            );
            let sub = ctx.subscribe(filter, DeliveryClass::Latest { capacity: 32 });
            self.ready.store(true, Ordering::SeqCst);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_delivery = sub.recv() => {
                        let Some(delivery) = maybe_delivery else {
                            break;
                        };
                        if matches!(delivery.event.kind, EventKind::Request { .. }) {
                            let response = Event::response_to(
                                &delivery.event,
                                self.response_schema.clone(),
                                self.response_payload.clone(),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            );
                            let _ = ctx.emit(response);
                        }
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                    }
                }
            }
            Ok(())
        }
    }

    fn scripted_owner_manifest() -> AdapterManifest {
        let principal =
            PrincipalId::new("/adapters/error-owner").expect("static owner principal valid");
        let scope = PathGlob::new("/rooms/**").expect("static scope valid");
        AdapterManifest {
            name: "error-owner".to_string(),
            version: "0.1.0".to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/adapters/error-owner").expect("static owner prefix valid"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("adapter.error@1"), schema("switch@1")],
            schemas_accepted: vec![schema("switch.request@1")],
            bus_grants: vec![
                Grant::new(
                    principal.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(scope.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal,
                    BusAction::Emit,
                    GrantTarget::PathGlob(scope),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: Vec::new(),
        }
    }

    /// Drives one `PUT /characteristics` against an owner that answers with the given
    /// correlated `Response`, and returns
    /// `(HTTP status, response body, value before, value after, EVENT frames)`.
    async fn scripted_response_scenario(
        response_schema: &str,
        response_payload: Value,
    ) -> (u16, Value, Value, Value, Vec<Value>) {
        let h = harness().await;
        let _ = h.bus.schemas().register(Schema::new(
            schema("adapter.error@1"),
            json!({ "type": "object" }),
        ));

        let ready = Arc::new(AtomicBool::new(false));
        let owner = Arc::new(ScriptedOwnerAdapter {
            manifest: scripted_owner_manifest(),
            response_schema: schema(response_schema),
            response_payload,
            ready: Arc::clone(&ready),
        });
        h.supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start scripted owner adapter");
        for _ in 0..400 {
            if ready.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            ready.load(Ordering::SeqCst),
            "the scripted owner must subscribe before the write is issued"
        );

        let lamp_tid = h
            .bus
            .paths()
            .register(
                Path::new("/rooms/living/lamp").expect("static path valid"),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .expect("register lamp thing");
        h.state.submit(Command::Refresh).await.unwrap();

        let (aid, iid) = h
            .state
            .snapshot.borrow().mapper
            .find_characteristic(lamp_tid, crate::mapper::hap_uuid::ON)
            .expect("On characteristic projected");
        let before = h
            .state
            .snapshot.borrow().mapper
            .read_characteristic(aid, iid)
            .expect("On characteristic readable");

        // A second controller watches the characteristic, so any EVENT/1.0 fan-out is visible.
        let (tx_b, mut rx_b) = mpsc::channel::<OutboundCommand>(OUTBOUND_QUEUE_CAPACITY);
        let conn_b = Uuid::now_v7();
        h.state
            .register_subscriber(conn_b, b"ios-ipad".to_vec(), tx_b, CancellationToken::new());
        h.state.set_subscription(conn_b, aid, iid, true);

        let body = serde_json::to_vec(&json!({
            "characteristics": [{ "aid": aid, "iid": iid, "value": true }]
        }))
        .expect("serialize put body");
        // The writing controller must be paired: every item re-checks the pairing.
        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("persist writing controller pairing");
        let resp = handle_put_characteristics(
            &put_request(body),
            Uuid::now_v7(),
            &verified_admin(b"ios-iphone"),
            &h.state,
            &CancellationToken::new(),
        )
        .await;

        let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
        let after = h
            .state
            .snapshot.borrow().mapper
            .read_characteristic(aid, iid)
            .expect("On characteristic readable");
        let frames = drain_event_frames(&mut rx_b);
        (resp.status, parsed, before, after, frames)
    }

    /// Reads the per-item HAP status out of a `PUT /characteristics` response body.
    fn item_status(body: &Value) -> i32 {
        body["characteristics"][0]["status"]
            .as_i64()
            .expect("per-item status") as i32
    }

    #[tokio::test]
    async fn brightness_put_reaches_a_native_owner_under_home_safety() {
        let h = harness().await;
        wrath_adapter_sdk::schemas::install_home_safety(&h.bus);
        let brightness = schema("brightness@1");
        let id = h
            .bus
            .paths()
            .register(
                Path::new("/rooms/test/lamp").unwrap(),
                vec![brightness.clone()],
                vec![brightness.clone()],
            )
            .unwrap();
        h.state.submit(Command::Refresh).await.unwrap();
        let (aid, iid) = h
            .state
            .snapshot
            .borrow()
            .mapper
            .find_characteristic(id, hap_uuid::BRIGHTNESS)
            .unwrap();
        h.store
            .put_pairing(admin_controller(b"controller", 1))
            .unwrap();
        let owner_id = PrincipalId::new("/adapters/lamp").unwrap();
        h.bus.grants().register_principal(
            owner_id.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );
        for action in [BusAction::Receive, BusAction::Emit] {
            h.bus
                .grants()
                .add_grant(Grant::new(
                    owner_id.clone(),
                    action,
                    GrantTarget::Thing(id),
                    SchemaPattern::Exact(brightness.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .unwrap();
        }
        let sub = h.bus.subscribe(wrath_core::Route::new(
            owner_id.clone(),
            SubscriberClass::Standard,
            RouteFilter::new(
                GrantTarget::Thing(id),
                SchemaPattern::Exact(brightness.clone()),
            ),
            DeliveryClass::Latest { capacity: 1 },
        ));
        let owner = async {
            let request = sub.recv().await.unwrap().event;
            assert_eq!(request.payload, json!({"level": 0.5}));
            h.bus
                .emit(Event::response_to(
                    &request,
                    brightness,
                    request.payload.clone(),
                    owner_id,
                    Origin::Adapter,
                ))
                .unwrap();
        };
        let put = put_request(
            serde_json::to_vec(&json!({
                "characteristics": [{"aid": aid, "iid": iid, "value": 50}]
            }))
            .unwrap(),
        );
        let controller = verified_admin(b"controller");
        let cancel = CancellationToken::new();
        let write =
            handle_put_characteristics(&put, Uuid::now_v7(), &controller, &h.state, &cancel);
        let (response, ()) =
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(write, owner) })
                .await
                .unwrap();
        assert_eq!(response.status, 204);
        assert_eq!(
            h.state
                .snapshot
                .borrow()
                .mapper
                .read_characteristic(aid, iid),
            Ok(json!(50))
        );
    }

    #[tokio::test]
    async fn successful_response_still_updates_the_value_and_notifies_others() {
        let (http_status, body, before, after, frames) =
            scripted_response_scenario("switch@1", json!({ "on": true })).await;
        assert_eq!(
            http_status, 204,
            "an accepted write with no `r` flag is a 204 No Content"
        );
        assert_eq!(body, Value::Null, "a 204 carries no per-item statuses");
        assert_ne!(
            after, before,
            "a confirmed write must still update the cached value"
        );
        assert_eq!(after, json!(true));
        assert_eq!(
            frames.len(),
            1,
            "other subscribed controllers must still receive the EVENT/1.0 update"
        );
    }

    #[tokio::test]
    async fn error_response_is_reported_as_a_hap_failure_and_changes_nothing() {
        let (http_status, body, before, after, frames) = scripted_response_scenario(
            "adapter.error@1",
            json!({ "ok": false, "code": "hardware_failure", "message": "owner refused" }),
        )
        .await;
        assert_eq!(
            http_status, 207,
            "a failed write must be a HAP Multi-Status, never 204/200"
        );
        assert_eq!(
            item_status(&body),
            HapStatus::ServiceCommunicationFailure.as_i32(),
            "an adapter.error@1 Response must not be reported as HAP success"
        );
        assert_eq!(
            after, before,
            "the characteristic value must not be updated"
        );
        assert!(
            frames.is_empty(),
            "no EVENT/1.0 may be broadcast for a write that never happened"
        );
    }

    #[tokio::test]
    async fn validation_error_response_maps_to_invalid_value_in_request() {
        let (http_status, body, before, after, frames) = scripted_response_scenario(
            "adapter.error@1",
            json!({ "ok": false, "code": "invalid_payload", "message": "bad value" }),
        )
        .await;
        assert_eq!(http_status, 207);
        assert_eq!(
            item_status(&body),
            HapStatus::InvalidValueInRequest.as_i32(),
            "a payload-validation error code maps to -70410"
        );
        assert_eq!(
            after, before,
            "the characteristic value must not be updated"
        );
        assert!(frames.is_empty(), "no EVENT/1.0 for a rejected write");
    }

    #[tokio::test]
    async fn ok_false_payload_on_any_schema_is_a_failure() {
        let (http_status, body, before, after, frames) =
            scripted_response_scenario("switch@1", json!({ "ok": false })).await;
        assert_eq!(http_status, 207);
        assert_eq!(
            item_status(&body),
            HapStatus::ServiceCommunicationFailure.as_i32()
        );
        assert_eq!(after, before);
        assert!(frames.is_empty());
    }

    #[test]
    fn mode_and_power_precede_levels_within_each_accessory() {
        let tree = wrath_adapter_sdk::wrath_core::PathTree::new();
        let thermostat = tree
            .register(
                Path::new("/devices/thermostat").unwrap(),
                vec![schema("thermostat@1")],
                vec![schema("thermostat@1")],
            )
            .unwrap();
        let lamp = tree
            .register(
                Path::new("/devices/lamp").unwrap(),
                vec![schema("switch@1"), schema("brightness@1")],
                vec![schema("switch@1"), schema("brightness@1")],
            )
            .unwrap();
        let mut mapper = BridgeMapper::new(
            BridgeMetadata::default(),
            ProjectionRegistry::with_builtins(),
        );
        mapper.sync_things(&tree.list());
        let item = |thing, kind: &str, value: Value| {
            let (aid, iid) = mapper.find_characteristic(thing, kind).unwrap();
            serde_json::from_value(json!({"aid":aid, "iid":iid, "value":value})).unwrap()
        };
        let items = [
            item(thermostat, hap_uuid::TARGET_TEMPERATURE, json!(21)),
            item(lamp, hap_uuid::BRIGHTNESS, json!(70)),
            item(lamp, hap_uuid::ON, Value::Null),
            item(
                thermostat,
                hap_uuid::COOLING_THRESHOLD_TEMPERATURE,
                json!(25),
            ),
            item(lamp, hap_uuid::ON, json!(true)),
            item(thermostat, hap_uuid::TARGET_HEATING_COOLING_STATE, json!(2)),
        ];
        assert_eq!(write_order(&mapper, &items), [5, 4, 2, 0, 1, 3]);
    }

    #[tokio::test]
    async fn error_response_classifier_flags_only_real_failures() {
        let h = harness().await;
        let path = Path::new("/rooms/living/lamp").expect("static path valid");
        let tid = h
            .bus
            .paths()
            .register(path.clone(), Vec::new(), Vec::new())
            .expect("register thing");
        let principal = h.state.ctx.principal().clone();

        // An ordinary confirmation Response is a success.
        let ok = Event::fact(
            tid,
            path.clone(),
            schema("switch@1"),
            json!({ "on": true }),
            principal.clone(),
            Origin::Adapter,
        );
        assert_eq!(error_response_status(&ok), None);

        // A Response explicitly carrying `"ok": false` is a failure whatever its schema.
        let ok_false = Event::fact(
            tid,
            path.clone(),
            schema("switch@1"),
            json!({ "ok": false }),
            principal.clone(),
            Origin::Adapter,
        );
        assert_eq!(
            error_response_status(&ok_false),
            Some(HapStatus::ServiceCommunicationFailure)
        );

        // `adapter.error@1` is a failure even without an `ok` field.
        let err = Event::fact(
            tid,
            path.clone(),
            schema("adapter.error@1"),
            json!({ "code": "io_error" }),
            principal.clone(),
            Origin::Adapter,
        );
        assert_eq!(
            error_response_status(&err),
            Some(HapStatus::ServiceCommunicationFailure)
        );

        for code in [
            "invalid_brightness",
            "invalid_level",
            "setpoint_out_of_range",
            "no_command",
            "invalid_command",
            "range_requires_heat_and_cool",
            "target_while_off",
            "invalid_thermostat_mode",
        ] {
            let mut reply = err.clone();
            reply.payload = json!({ "code": code });
            assert_eq!(
                error_response_status(&reply),
                Some(HapStatus::InvalidValueInRequest),
                "{code}"
            );
        }

        // A validation code is the one case reported as InvalidValueInRequest.
        let validation = Event::fact(
            tid,
            path,
            schema("adapter.error@1"),
            json!({ "ok": false, "code": "invalid_payload" }),
            principal,
            Origin::Adapter,
        );
        assert_eq!(
            error_response_status(&validation),
            Some(HapStatus::InvalidValueInRequest)
        );
    }

    // ---------------------------------------------------------------------------------
    // F-01: bounded plaintext step, per-peer connection cap, permits reserved for verified
    // ---------------------------------------------------------------------------------

    /// RFC 5737 `TEST-NET-1` addresses, so no test ever names a real host.
    fn test_ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    /// A connected loopback socket pair (`server` half first).
    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("loopback local_addr");
        let client = TcpStream::connect(addr).await.expect("connect loopback");
        let (server, _) = listener.accept().await.expect("accept loopback");
        (server, client)
    }

    #[test]
    fn verified_permit_reservation_scales_with_the_connection_cap() {
        assert_eq!(
            reserved_verified_permits(2),
            0,
            "a tiny cap must keep its full unauthenticated capacity"
        );
        assert_eq!(reserved_verified_permits(4), 1);
        assert_eq!(reserved_verified_permits(64), 8);
        assert_eq!(
            reserved_verified_permits(1024),
            MAX_RESERVED_VERIFIED_CONNECTIONS
        );
    }

    #[test]
    fn connection_gate_caps_per_peer_and_reserves_permits_for_verified_sessions() {
        let gate = ConnectionGate::new(8, 2);
        let mut held = Vec::new();

        // Two connections from one peer are fine, a third is refused.
        held.push(gate.try_admit(test_ip(1)).expect("first peer connection"));
        held.push(gate.try_admit(test_ip(1)).expect("second peer connection"));
        assert_eq!(gate.try_admit(test_ip(1)).err(), Some(AdmitRefusal::Peer));

        // Six unauthenticated connections saturate the unauthenticated pool (8 - 2 reserved).
        for last in 2..=5 {
            held.push(gate.try_admit(test_ip(last)).expect("unauthenticated slot"));
        }
        assert_eq!(
            gate.try_admit(test_ip(6)).err(),
            Some(AdmitRefusal::Unauthenticated),
            "unauthenticated peers must not consume the permits reserved for verified sessions"
        );

        // A peer that completes Pair-Verify gives its unauthenticated permit back.
        held[0].release_unauthenticated();
        held.push(
            gate.try_admit(test_ip(6))
                .expect("slot freed by a verified session"),
        );
        assert_eq!(
            gate.try_admit(test_ip(7)).err(),
            Some(AdmitRefusal::Unauthenticated)
        );

        // With unauthenticated permits free but every global permit taken, the refusal is Total.
        held[1].release_unauthenticated();
        held.push(
            gate.try_admit(test_ip(7))
                .expect("global permit still free"),
        );
        for permit in held.iter_mut().skip(2).take(3) {
            permit.release_unauthenticated();
        }
        assert_eq!(
            gate.try_admit(test_ip(8)).err(),
            Some(AdmitRefusal::Total),
            "a verified session must be able to use the reserved share of the global cap"
        );

        // Dropping a connection releases its per-peer slot.
        let dropped = held.remove(0);
        drop(dropped);
        held.push(gate.try_admit(test_ip(1)).expect("per-peer slot released"));
    }

    #[tokio::test]
    async fn plaintext_step_caps_pipelined_requests_per_read() {
        use crate::http::encode_hap_request;
        let h = harness().await;
        let (mut server, mut client) = loopback_pair().await;

        let mut read_buf = Vec::new();
        for _ in 0..(MAX_PLAINTEXT_REQUESTS_PER_STEP + 1) {
            read_buf.extend_from_slice(&encode_hap_request("GET", "/accessories", None, &[]));
        }
        let total = read_buf.len();
        let mut budget = MAX_PLAINTEXT_REQUESTS_PER_CONNECTION;

        let step = process_plaintext_buffer(
            &mut read_buf,
            &mut server,
            &h.state,
            &mut PairSetupState::new(),
            &mut PairSetupLease::new(Arc::clone(&h.state), test_ip(1)),
            &mut PairVerifyState::new(),
            test_ip(1),
            tokio::time::Instant::now() + Duration::from_secs(30),
            &mut budget,
        )
        .await;

        assert!(matches!(step, PlaintextStep::Continue));
        assert_eq!(
            budget,
            MAX_PLAINTEXT_REQUESTS_PER_CONNECTION - MAX_PLAINTEXT_REQUESTS_PER_STEP,
            "one socket read must not force more than MAX_PLAINTEXT_REQUESTS_PER_STEP requests"
        );
        assert!(
            read_buf.len() < total && !read_buf.is_empty(),
            "the requests beyond the cap stay buffered instead of being served"
        );

        let mut received = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let mut tmp = [0u8; 4096];
            loop {
                let n = client
                    .read(&mut tmp)
                    .await
                    .expect("read plaintext response");
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
                if String::from_utf8_lossy(&received)
                    .matches("HTTP/1.1 470")
                    .count()
                    >= MAX_PLAINTEXT_REQUESTS_PER_STEP
                {
                    break;
                }
            }
        })
        .await;
        assert_eq!(
            String::from_utf8_lossy(&received)
                .matches("HTTP/1.1 470")
                .count(),
            MAX_PLAINTEXT_REQUESTS_PER_STEP
        );
    }

    #[tokio::test]
    async fn plaintext_step_stops_when_the_connection_budget_is_spent() {
        use crate::http::encode_hap_request;
        let h = harness().await;
        let (mut server, _client) = loopback_pair().await;

        let mut read_buf = Vec::new();
        for _ in 0..3 {
            read_buf.extend_from_slice(&encode_hap_request("GET", "/accessories", None, &[]));
        }
        let mut budget = 1usize;

        let step = process_plaintext_buffer(
            &mut read_buf,
            &mut server,
            &h.state,
            &mut PairSetupState::new(),
            &mut PairSetupLease::new(Arc::clone(&h.state), test_ip(1)),
            &mut PairVerifyState::new(),
            test_ip(1),
            tokio::time::Instant::now() + Duration::from_secs(30),
            &mut budget,
        )
        .await;

        assert!(
            matches!(step, PlaintextStep::Close),
            "a connection that spent its plaintext allowance without upgrading is closed"
        );
        assert_eq!(budget, 0);
        assert!(!read_buf.is_empty());
    }

    #[tokio::test]
    async fn plaintext_write_is_abandoned_once_the_handshake_deadline_passed() {
        let (mut server, _client) = loopback_pair().await;

        // A small response still goes out while the deadline is alive.
        assert!(
            write_plaintext_response(
                &mut server,
                b"HTTP/1.1 200 OK\r\n\r\n",
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
        );

        // The peer never reads, so the send buffer fills and `write_all` cannot complete: the
        // write must be abandoned by the deadline instead of pinning the connection.
        let payload = vec![b'x'; 16 * 1024 * 1024];
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let started = Instant::now();
        let wrote = write_plaintext_response(&mut server, &payload, deadline).await;
        let elapsed = started.elapsed();
        assert!(
            !wrote,
            "a blocked plaintext write must not outlive the deadline"
        );
        assert!(
            elapsed >= Duration::from_millis(100),
            "the write must be abandoned by the deadline, not fail instantly ({elapsed:?})"
        );
        assert!(
            elapsed < DEFAULT_PLAINTEXT_WRITE_TIMEOUT,
            "the write must not wait for the full write timeout ({elapsed:?})"
        );
    }

    // ---------------------------------------------------------------------------------
    // F-04: short provisional M1 lease, per-peer-IP cooldown, no immediate re-acquisition
    // ---------------------------------------------------------------------------------

    #[test]
    fn pair_setup_request_kind_reads_the_state_byte() {
        let m1 = TlvList::new().push_u8(TlvTag::STATE, 0x01).encode();
        let m3 = TlvList::new().push_u8(TlvTag::STATE, 0x03).encode();
        let m5 = TlvList::new().push_u8(TlvTag::STATE, 0x05).encode();
        assert_eq!(
            PairSetupRequestKind::from_body(&m1),
            PairSetupRequestKind::M1
        );
        assert_eq!(
            PairSetupRequestKind::from_body(&m3),
            PairSetupRequestKind::M3
        );
        assert_eq!(
            PairSetupRequestKind::from_body(&m5),
            PairSetupRequestKind::M5
        );
        assert_eq!(
            PairSetupRequestKind::from_body(b"not tlv8"),
            PairSetupRequestKind::Other
        );
        assert!(PairSetupRequestKind::M1.starts_handshake());
        assert!(PairSetupRequestKind::Other.starts_handshake());
        assert!(!PairSetupRequestKind::M3.starts_handshake());
        assert!(!PairSetupRequestKind::M5.starts_handshake());
    }

    #[test]
    fn m1_cooldown_doubles_per_strike_and_is_capped() {
        assert_eq!(
            pair_setup_m1_cooldown_for(1),
            DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN
        );
        assert_eq!(
            pair_setup_m1_cooldown_for(2),
            DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN * 2
        );
        assert_eq!(
            pair_setup_m1_cooldown_for(99),
            MAX_PAIR_SETUP_M1_PEER_COOLDOWN
        );
    }

    #[tokio::test]
    async fn bare_m1_only_gets_a_short_lease_and_arms_a_per_peer_cooldown() {
        let h = harness().await;
        let ttl = h.state.config.pair_setup_lease_ttl;
        let provisional = ttl.min(DEFAULT_PAIR_SETUP_M1_LEASE_TTL);
        let t0 = Instant::now();
        let owner_a = Uuid::now_v7();
        let owner_b = Uuid::now_v7();

        assert!(h.state.try_acquire_pair_setup_lease_at(
            owner_a,
            test_ip(1),
            PairSetupRequestKind::M1,
            t0
        ));
        assert!(
            !h.state.try_acquire_pair_setup_lease_at(
                owner_b,
                test_ip(2),
                PairSetupRequestKind::M1,
                t0 + Duration::from_millis(1)
            ),
            "a concurrent pairer still gets Busy"
        );
        // The provisional grant is much shorter than the configured TTL.
        assert!(provisional < ttl);
        assert!(
            !h.state.try_acquire_pair_setup_lease_at(
                owner_b,
                test_ip(2),
                PairSetupRequestKind::M1,
                t0 + provisional - Duration::from_millis(1)
            ),
            "a bare M1 must not hold the lease for the full TTL"
        );

        // After expiry the stale owner's peer is put on cooldown, and that same peer cannot
        // immediately re-acquire — not even on a brand-new connection.
        let after_expiry = t0 + provisional + Duration::from_millis(1);
        assert!(h.state.try_acquire_pair_setup_lease_at(
            owner_b,
            test_ip(2),
            PairSetupRequestKind::M1,
            after_expiry
        ));
        assert!(
            !h.state.try_acquire_pair_setup_lease_at(
                Uuid::now_v7(),
                test_ip(1),
                PairSetupRequestKind::M1,
                after_expiry
            ),
            "a peer whose M1 never progressed must not re-pin the lease immediately"
        );
        assert!(h.state.try_acquire_pair_setup_lease_at(
            Uuid::now_v7(),
            test_ip(1),
            PairSetupRequestKind::M1,
            after_expiry + DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN + Duration::from_millis(1)
        ));
    }

    #[tokio::test]
    async fn fresh_m1_after_m3_must_earn_its_own_progress() {
        let h = harness().await;
        let peer = test_ip(3);
        let owner = Uuid::now_v7();
        let now = Instant::now();
        use PairSetupRequestKind::{M1, M3};
        for kind in [M1, M3, M1] {
            assert!(h
                .state
                .try_acquire_pair_setup_lease_at(owner, peer, kind, now));
        }
        let expiry = now + DEFAULT_PAIR_SETUP_M1_LEASE_TTL;
        assert!(!h
            .state
            .try_acquire_pair_setup_lease_at(owner, peer, M1, expiry));
        assert!(!h.state.allow_pair_setup_m1_at(peer, expiry));
        assert!(h
            .state
            .try_acquire_pair_setup_lease_at(Uuid::now_v7(), test_ip(4), M1, expiry));
    }

    #[tokio::test]
    async fn a_valid_m3_extends_the_lease_and_clears_the_peer_cooldown() {
        let h = harness().await;
        let ttl = h.state.config.pair_setup_lease_ttl;
        let t0 = Instant::now();
        let owner = Uuid::now_v7();

        assert!(h.state.try_acquire_pair_setup_lease_at(
            owner,
            test_ip(3),
            PairSetupRequestKind::M1,
            t0
        ));
        // An unprogressed grant arms the cooldown for this peer...
        h.state.arm_pair_setup_m1_cooldown_at(test_ip(3), t0);
        // ...and a valid M3 proof proves possession of the setup code, clearing it.
        h.state
            .extend_pair_setup_lease_at(owner, test_ip(3), t0 + Duration::from_secs(1));

        let later = t0 + DEFAULT_PAIR_SETUP_M1_LEASE_TTL + Duration::from_secs(1);
        assert!(
            !h.state.try_acquire_pair_setup_lease_at(
                Uuid::now_v7(),
                test_ip(4),
                PairSetupRequestKind::M1,
                later
            ),
            "a valid M3 proof extends the grant to the full TTL"
        );
        assert!(
            h.state.try_acquire_pair_setup_lease_at(
                owner,
                test_ip(3),
                PairSetupRequestKind::M3,
                later
            ),
            "the owner keeps its extended grant"
        );
        assert!(
            h.state.allow_pair_setup_m1_at(test_ip(3), later),
            "the peer cooldown was cleared by the valid M3"
        );
        assert!(ttl > DEFAULT_PAIR_SETUP_M1_LEASE_TTL);
    }

    #[tokio::test]
    async fn an_m3_without_a_lease_is_refused_instead_of_minting_a_full_ttl_grant() {
        let h = harness().await;
        let t0 = Instant::now();
        assert!(!h.state.try_acquire_pair_setup_lease_at(
            Uuid::now_v7(),
            test_ip(5),
            PairSetupRequestKind::M3,
            t0
        ));
        assert!(!h.state.try_acquire_pair_setup_lease_at(
            Uuid::now_v7(),
            test_ip(5),
            PairSetupRequestKind::M5,
            t0
        ));
    }

    // ---------------------------------------------------------------------------------
    // F-05: a removed controller cannot keep dispatching Wrath Requests
    // ---------------------------------------------------------------------------------

    /// Owner adapter that removes a pairing the first time it receives a Request, then answers.
    struct RevokingOwnerAdapter {
        manifest: AdapterManifest,
        store: Arc<dyn PairingStore>,
        victim: Vec<u8>,
        requests: Arc<AtomicU32>,
        ready: Arc<AtomicBool>,
    }

    #[async_trait]
    impl Adapter for RevokingOwnerAdapter {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            let filter = RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/rooms/**").expect("static scope valid")),
                SchemaPattern::Exact(schema("switch.request@1")),
            );
            let sub = ctx.subscribe(filter, DeliveryClass::Latest { capacity: 32 });
            self.ready.store(true, Ordering::SeqCst);
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_delivery = sub.recv() => {
                        let Some(delivery) = maybe_delivery else {
                            break;
                        };
                        if matches!(delivery.event.kind, EventKind::Request { .. }) {
                            self.requests.fetch_add(1, Ordering::SeqCst);
                            let _ = self.store.remove_pairing(&self.victim);
                            let response = Event::response_to(
                                &delivery.event,
                                schema("switch@1"),
                                json!({ "on": true }),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            );
                            let _ = ctx.emit(response);
                        }
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                    }
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn put_stops_dispatching_requests_once_the_pairing_is_removed_mid_request() {
        let h = harness().await;
        let _ = h
            .bus
            .schemas()
            .register(Schema::new(schema("switch@1"), json!({ "type": "object" })));

        let requests = Arc::new(AtomicU32::new(0));
        let ready = Arc::new(AtomicBool::new(false));
        let owner = Arc::new(RevokingOwnerAdapter {
            manifest: scripted_owner_manifest(),
            store: Arc::clone(&h.store) as Arc<dyn PairingStore>,
            victim: b"ios-iphone".to_vec(),
            requests: Arc::clone(&requests),
            ready: Arc::clone(&ready),
        });
        h.supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start revoking owner adapter");
        for _ in 0..400 {
            if ready.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(ready.load(Ordering::SeqCst), "owner must subscribe first");

        let lamp_tid = h
            .bus
            .paths()
            .register(
                Path::new("/rooms/living/lamp").expect("static path valid"),
                vec![schema("switch@1"), schema("brightness@1")],
                vec![schema("switch.request@1")],
            )
            .expect("register lamp thing");
        h.state.submit(Command::Refresh).await.unwrap();
        let (aid, iid) = h
            .state
            .snapshot.borrow().mapper
            .find_characteristic(lamp_tid, crate::mapper::hap_uuid::ON)
            .expect("On characteristic projected");

        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("persist writing controller pairing");

        // Power executes first and revokes the pairing. The preceding brightness
        // write must still appear first in the response, with its refusal.
        let (_, brightness) = h
            .state
            .snapshot
            .borrow()
            .mapper
            .find_characteristic(lamp_tid, hap_uuid::BRIGHTNESS)
            .unwrap();
        let body = serde_json::to_vec(&json!({
            "characteristics": [
                { "aid": aid, "iid": brightness, "value": 60 },
                { "aid": aid, "iid": iid, "value": true },
                { "aid": aid, "iid": iid, "value": false },
                { "aid": aid, "iid": iid, "value": true },
            ]
        }))
        .expect("serialize put body");
        let resp = handle_put_characteristics(
            &put_request(body),
            Uuid::now_v7(),
            &verified_admin(b"ios-iphone"),
            &h.state,
            &CancellationToken::new(),
        )
        .await;

        assert_eq!(
            resp.status, 207,
            "a partially refused write is Multi-Status"
        );
        let parsed: Value = serde_json::from_slice(&resp.body).expect("multi-status body");
        let statuses: Vec<i64> = parsed["characteristics"]
            .as_array()
            .expect("characteristics array")
            .iter()
            .map(|c| c["status"].as_i64().expect("per-item status"))
            .collect();
        assert_eq!(statuses.len(), 4, "every item must still be answered");
        assert_eq!(parsed["characteristics"][0]["iid"], brightness);
        assert_eq!(parsed["characteristics"][1]["iid"], iid);
        assert_eq!(
            statuses[1],
            HapStatus::Success.as_i32() as i64,
            "the item that was already dispatched succeeds"
        );
        assert_eq!(
            statuses[0],
            HapStatus::InsufficientPrivileges.as_i32() as i64
        );
        assert_eq!(
            statuses[2..],
            [HapStatus::InsufficientPrivileges.as_i32() as i64; 2]
        );
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "a removed controller must not keep dispatching Wrath Requests"
        );
    }

    #[tokio::test]
    async fn put_refuses_every_item_when_the_session_is_already_revoked() {
        let h = harness().await;
        let lamp_tid = h
            .bus
            .paths()
            .register(
                Path::new("/rooms/living/lamp").expect("static path valid"),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .expect("register lamp thing");
        h.state.submit(Command::Refresh).await.unwrap();
        let (aid, iid) = h
            .state
            .snapshot.borrow().mapper
            .find_characteristic(lamp_tid, crate::mapper::hap_uuid::ON)
            .expect("On characteristic projected");
        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("persist writing controller pairing");

        let body = serde_json::to_vec(&json!({
            "characteristics": [
                { "aid": aid, "iid": iid, "value": true },
                { "aid": aid, "iid": iid, "value": false },
            ]
        }))
        .expect("serialize put body");

        let cancel = CancellationToken::new();
        cancel.cancel();
        let resp = handle_put_characteristics(
            &put_request(body.clone()),
            Uuid::now_v7(),
            &verified_admin(b"ios-iphone"),
            &h.state,
            &cancel,
        )
        .await;
        assert_eq!(resp.status, 207);
        let parsed: Value = serde_json::from_slice(&resp.body).expect("multi-status body");
        for item in parsed["characteristics"]
            .as_array()
            .expect("characteristics array")
        {
            assert_eq!(
                item["status"].as_i64(),
                Some(HapStatus::InsufficientPrivileges.as_i32() as i64),
                "a cancelled session must not dispatch anything"
            );
        }

        // The same holds when the pairing disappeared out of band.
        h.store
            .remove_pairing(b"ios-iphone")
            .expect("remove pairing out of band");
        let resp = handle_put_characteristics(
            &put_request(body),
            Uuid::now_v7(),
            &verified_admin(b"ios-iphone"),
            &h.state,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(resp.status, 207);
        let parsed: Value = serde_json::from_slice(&resp.body).expect("multi-status body");
        for item in parsed["characteristics"]
            .as_array()
            .expect("characteristics array")
        {
            assert_eq!(
                item["status"].as_i64(),
                Some(HapStatus::InsufficientPrivileges.as_i32() as i64)
            );
        }
    }

    // ---------------------------------------------------------------------------------
    // F-06: inbound silence never closes a verified session; only cap pressure evicts one
    // ---------------------------------------------------------------------------------

    #[tokio::test]
    async fn eviction_only_picks_a_verified_session_that_is_idle_past_the_threshold() {
        let h = harness().await;
        let (tx_a, _rx_a) = mpsc::channel::<OutboundCommand>(OUTBOUND_QUEUE_CAPACITY);
        let (tx_b, _rx_b) = mpsc::channel::<OutboundCommand>(OUTBOUND_QUEUE_CAPACITY);
        let conn_a = Uuid::now_v7();
        let conn_b = Uuid::now_v7();
        let cancel_a = CancellationToken::new();
        let cancel_b = CancellationToken::new();
        h.state
            .register_subscriber(conn_a, b"homepod".to_vec(), tx_a, cancel_a.clone());
        h.state
            .register_subscriber(conn_b, b"iphone".to_vec(), tx_b, cancel_b.clone());

        let now = Instant::now();
        assert!(
            !h.state.evict_longest_idle_verified_at(now),
            "inbound silence alone must never close a verified session"
        );
        assert!(!cancel_a.is_cancelled() && !cancel_b.is_cancelled());

        // Connection B keeps talking; A stays silent past the threshold.
        h.state.touch_subscriber(conn_b);
        let later = now + h.state.config.idle_timeout + Duration::from_secs(1);
        assert!(h.state.evict_longest_idle_verified_at(later));
        assert!(
            cancel_a.is_cancelled(),
            "the longest-idle session is evicted"
        );
        assert!(!cancel_b.is_cancelled(), "the active session is kept");
        assert!(
            h.state.subscribers.read().get(&conn_a).is_none(),
            "the evicted session is unregistered so its permit is released"
        );
    }

    // ---------------------------------------------------------------------------------
    // F-07 / F-08: single-flight refresh, unmapped-event debounce, batched blocking flush
    // ---------------------------------------------------------------------------------

    #[tokio::test]
    async fn concurrent_refreshes_bump_the_config_number_exactly_once() {
        let h = harness().await;
        h.state.submit(Command::Refresh).await.unwrap();
        h.state.submit(Command::Publish).await.unwrap();
        assert_eq!(h.advertiser.latest().expect("boot ad").config_number, 1);

        h.bus
            .paths()
            .register(
                Path::new("/rooms/study/lamp").expect("static path valid"),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .expect("register lamp thing");

        // Four concurrent callers observe one topology change: `c#` must move by exactly one.
        let state = Arc::clone(&h.state);
        tokio::try_join!(
            state.submit(Command::Refresh),
            state.submit(Command::Refresh),
            state.submit(Command::Refresh),
            state.submit(Command::Refresh),
        ).unwrap();
        assert_eq!(
            h.advertiser
                .latest()
                .expect("advertisement published")
                .config_number,
            2,
            "one topology change must bump c# exactly once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_replays_thermostat_facts_received_during_discovery_cooldown() {
        let h = harness().await;
        let lamp = Path::new("/rooms/hall/lamp").unwrap();
        let id = h.bus.paths().register(lamp.clone(), vec![schema("switch@1")], vec![]).unwrap();
        let emitter = PrincipalId::new("/adapters/devices").unwrap();
        h.state.submit(Command::Event(Event::fact(
            id, lamp, schema("switch@1"), json!({"on": true}), emitter.clone(), Origin::Adapter,
        ), None)).await.unwrap();

        tokio::time::advance(DEFAULT_UNMAPPED_REFRESH_COOLDOWN / 2).await;
        let path = Path::new("/rooms/hall/thermostat/0").unwrap();
        let id = h.bus.paths().register(
            path.clone(), vec![schema("thermostat@1"), schema("temperature@1"), schema("humidity@1")],
            vec![],
        ).unwrap();
        for (name, payload) in [
            ("thermostat@1", json!({"mode": "heat", "target_celsius": 22.0})),
            ("thermostat@1", json!({
                "mode": "cool", "current_celsius": 20.16, "target_celsius": 28.0, "humidity": 51.0,
            })),
            ("temperature@1", json!({"celsius": 20.16})),
            ("humidity@1", json!({"percent": 51.0})),
        ] {
            let fact = Event::fact(id, path.clone(), schema(name), payload, emitter.clone(), Origin::Adapter);
            h.state.submit(Command::Event(fact, None)).await.unwrap();
        }
        assert_eq!(h.state.snapshot.borrow().mapper.aid_for_thing(id), None);
        h.state.submit(Command::Refresh).await.unwrap();
        let snapshot = h.state.snapshot.borrow();
        for (kind, expected) in [
            (hap_uuid::TARGET_HEATING_COOLING_STATE, json!(2)),
            (hap_uuid::CURRENT_TEMPERATURE, json!(20.16)),
            (hap_uuid::TARGET_TEMPERATURE, json!(28.0)),
            (hap_uuid::CURRENT_RELATIVE_HUMIDITY, json!(51.0)),
        ] {
            let (aid, iid) = snapshot.mapper.find_characteristic(id, kind).unwrap();
            assert_eq!(snapshot.mapper.read_characteristic(aid, iid), Ok(expected), "{kind}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unmapped_thing_event_refreshes_are_debounced() {
        let h = harness().await;
        let path = Path::new("/rooms/unknown").unwrap();
        let tid = h.bus.paths().register(path.clone(), vec![], vec![]).unwrap();
        let event = Event::fact(tid, path, schema("switch@1"), json!({ "on": true }),
            h.state.ctx.principal().clone(), Origin::Adapter);
        let mut snapshots = h.state.snapshot.clone();
        for (delay, refreshed) in [
            (Duration::ZERO, true),
            (Duration::from_millis(10), false),
            (DEFAULT_UNMAPPED_REFRESH_COOLDOWN, true),
        ] {
            tokio::time::advance(delay).await;
            h.state.submit(Command::Event(event.clone(), None)).await.unwrap();
            assert_eq!(snapshots.has_changed().unwrap(), refreshed);
            snapshots.borrow_and_update();
        }
    }

    #[tokio::test]
    async fn pending_aid_writes_and_the_config_bump_share_one_blocking_flush() {
        let h = harness().await;
        let lamp_tid = h
            .bus
            .paths()
            .register(
                Path::new("/rooms/attic/lamp").expect("static path valid"),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .expect("register lamp thing");

        let before = h.store.bridge_identity().config_number;
        h.state
            .flush_store_writes(
                vec![PendingAidWrite::Assign {
                    thing_id: lamp_tid,
                    aid: 7,
                }],
                [1; 32],
                true,
            )
            .await
            .unwrap();

        assert_eq!(
            h.store.load_aid_assignments().get(&lamp_tid),
            Some(&7),
            "the pending AID assignment must be persisted"
        );
        assert_eq!(
            h.store.bridge_identity().config_number,
            before + 1,
            "the c# bump must be applied in the same flush"
        );

        // A no-op flush touches nothing at all.
        assert!(!h.state.flush_store_writes(Vec::new(), [1; 32], false).await.unwrap());
        assert_eq!(h.store.bridge_identity().config_number, before + 1);
    }

    // ---------------------------------------------------------------------------------
    // F-11: attacker bytes never reach a log record
    // ---------------------------------------------------------------------------------

    #[test]
    fn malformed_request_log_fields_are_escaped_truncated_and_typed() {
        let hostile = format!("GET /x HTTP/1.1\n\u{1b}[31mred\r\n{}", "A".repeat(4096));
        let safe = http_error_log_fields(&HttpError::MalformedHeader(hostile.clone()));

        assert_eq!(safe.kind, "malformed_header");
        assert_eq!(safe.text_len, hostile.len());
        assert!(
            !safe.prefix.contains('\n') && !safe.prefix.contains('\r'),
            "a log record must never contain an attacker newline"
        );
        assert!(
            !safe.prefix.contains('\u{1b}'),
            "a log record must never contain a terminal escape sequence"
        );
        assert!(
            safe.prefix.len() <= MAX_LOGGED_REQUEST_TEXT_BYTES * 4,
            "only a short escaped prefix may be logged, got {} bytes",
            safe.prefix.len()
        );
        assert!(safe.prefix.starts_with("GET /x HTTP/1.1\\n"));

        let plain = http_error_log_fields(&HttpError::HeadersTooLarge);
        assert_eq!(plain.kind, "headers_too_large");
        assert_eq!(plain.text_len, 0);
        assert!(plain.prefix.is_empty());
    }

    #[tokio::test]
    async fn malformed_request_warnings_are_rate_limited_per_peer() {
        let h = harness().await;
        let t0 = Instant::now();
        assert!(h.state.allow_malformed_warn_at(test_ip(1), t0));
        assert!(!h
            .state
            .allow_malformed_warn_at(test_ip(1), t0 + Duration::from_millis(1)));
        assert!(
            h.state
                .allow_malformed_warn_at(test_ip(2), t0 + Duration::from_millis(1)),
            "the limit is per peer, not global"
        );
        assert!(h.state.allow_malformed_warn_at(
            test_ip(1),
            t0 + DEFAULT_MALFORMED_WARN_COOLDOWN + Duration::from_millis(1)
        ));
    }

    // ---------------------------------------------------------------------------------
    // F-16: a closed shutdown channel must not spin the loops
    // ---------------------------------------------------------------------------------

    #[tokio::test]
    async fn a_closed_shutdown_channel_stops_the_accept_loop() {
        let h = harness().await;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let (tx, rx) = watch::channel(false);
        drop(tx);

        let joined = tokio::time::timeout(
            Duration::from_secs(10),
            serve_hap_listener(listener, Arc::clone(&h.state), rx),
        )
        .await;
        assert!(
            joined.is_ok(),
            "a dropped shutdown sender must stop the accept loop instead of spinning"
        );
    }
    // ---------------------------------------------------------------------------------
    // Protected writes: a garage door gets the time it needs, and Apple Home the truth.
    // ---------------------------------------------------------------------------------

    /// A garage door's integration: records each request's deadline and answers only when told.
    struct HeldGarageAdapter {
        manifest: AdapterManifest,
        deadlines: Arc<parking_lot::Mutex<Vec<u64>>>,
        release: watch::Receiver<Option<Value>>,
        ready: tokio::sync::Notify,
    }

    #[async_trait]
    impl Adapter for HeldGarageAdapter {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            let filter = RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/rooms/**").expect("static scope valid")),
                SchemaPattern::Exact(schema("cover@1")),
            );
            let sub = ctx.subscribe(filter, DeliveryClass::Latest { capacity: 8 });
            let mut release = self.release.clone();
            self.ready.notify_one();
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_delivery = sub.recv() => {
                        let Some(delivery) = maybe_delivery else {
                            break;
                        };
                        if let EventKind::Request { deadline_ms, .. } = delivery.event.kind {
                            self.deadlines.lock().push(deadline_ms);
                            let Ok(payload) = release.wait_for(Option::is_some).await else { break };
                            let _ = ctx.emit(Event::response_to(
                                &delivery.event,
                                schema("cover@1"),
                                payload.clone().unwrap(),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            ));
                        }
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                    }
                }
            }
            Ok(())
        }
    }

    fn garage_owner_manifest() -> AdapterManifest {
        let principal = PrincipalId::new("/adapters/garage-owner").expect("static principal");
        let scope = PathGlob::new("/rooms/**").expect("static scope valid");
        AdapterManifest {
            name: "garage-owner".to_string(),
            version: "0.1.0".to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/adapters/garage-owner").expect("static prefix valid"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("cover@1")],
            schemas_accepted: vec![schema("cover@1")],
            bus_grants: [BusAction::Receive, BusAction::Emit]
                .into_iter()
                .map(|action| {
                    Grant::new(
                        principal.clone(),
                        action,
                        GrantTarget::PathGlob(scope.clone()),
                        SchemaPattern::Any,
                        GrantEffect::Allow,
                        PrincipalId::root(),
                    )
                })
                .collect(),
            sandbox: Vec::new(),
        }
    }

    /// A bridge in front of one garage door whose integration holds every request until
    /// the test provides a reply.
    ///
    /// Who may open the door is the core's decision, tested in \`wrath-daemon\`
    /// (\`tests/homekit_critical.rs\`); here the door simply lets the bridge through (a grant
    /// pinned to it, given before it is mounted so nothing asks), to test what the bridge
    /// itself does with a write that goes through. The door's integration and the bridge read it
    /// through pins too, as the daemon gives them for an Aladdin door.
    struct GarageScene {
        h: Harness,
        state: Arc<BridgeState>,
        deadlines: Arc<parking_lot::Mutex<Vec<u64>>>,
        release: watch::Sender<Option<Value>>,
        door: ThingId,
        conn: Uuid,
        aid: u64,
        iid: u64,
    }

    async fn garage_scene(config: HomeKitBridgeConfig) -> GarageScene {
        let h = harness().await;
        let _ = h.bus.schemas().register(
            Schema::new(schema("cover@1"), json!({ "type": "object" }))
                .with_safety(wrath_adapter_sdk::wrath_core::SafetyClass::Critical),
        );
        let deadlines = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (release, reply) = watch::channel(None);
        let adapter = Arc::new(HeldGarageAdapter {
            manifest: garage_owner_manifest(),
            deadlines: Arc::clone(&deadlines),
            release: reply,
            ready: tokio::sync::Notify::new(),
        });
        h.supervisor
            .start_root_adapter(adapter.clone())
            .expect("start the garage door's integration");
        adapter.ready.notified().await;

        let door = Path::new("/rooms/garage/door").expect("static path valid");
        let tid = h
            .bus
            .paths()
            .register(door, vec![schema("cover@1")], vec![schema("cover@1")])
            .expect("register the garage door");
        let integration = garage_owner_manifest().principal;
        let bridge = h.state.ctx.principal().clone();
        for (who, action) in [
            (&integration, BusAction::Receive),
            (&integration, BusAction::Emit),
            (&bridge, BusAction::Receive),
            (&bridge, BusAction::Request),
        ] {
            h.bus
                .grants()
                .add_grant(Grant::new(
                    who.clone(),
                    action,
                    GrantTarget::Thing(tid),
                    SchemaPattern::Exact(schema("cover@1")),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .expect("pin the bridge to the door");
        }

        let state = h.start(config);
        state.submit(Command::Refresh).await.unwrap();
        let (aid, iid) = state
            .snapshot.borrow().mapper
            .find_characteristic(tid, crate::mapper::hap_uuid::TARGET_DOOR_STATE)
            .expect("TargetDoorState projected");
        h.store
            .put_pairing(admin_controller(b"ios-iphone", 0x11))
            .expect("pair the writing controller");
        GarageScene {
            h,
            state,
            deadlines,
            release,
            door: tid,
            conn: Uuid::now_v7(),
            aid,
            iid,
        }
    }

    async fn write_door(scene: &GarageScene, value: u8) -> HapHttpResponse {
        let body = serde_json::to_vec(&json!({
            "characteristics": [{ "aid": scene.aid, "iid": scene.iid, "value": value }]
        }))
        .expect("serialize put body");
        handle_put_characteristics(
            &put_request(body),
            scene.conn,
            &verified_admin(b"ios-iphone"),
            &scene.state,
            &CancellationToken::new(),
        )
        .await
    }

    const ACK_WAIT: Duration = Duration::from_millis(10);

    async fn open_garage(allow_critical_control: bool) -> GarageScene {
        let scene = garage_scene(HomeKitBridgeConfig {
            allow_critical_control,
            garage_target_ack_wait: ACK_WAIT,
            ..HomeKitBridgeConfig::default()
        }).await;
        scene.report(json!({ "state": "open" })).await;
        scene
    }

    impl GarageScene {
        async fn report(&self, payload: Value) {
            let fact = Event::fact(
                self.door,
                Path::new("/rooms/garage/door").unwrap(),
                schema("cover@1"),
                payload,
                garage_owner_manifest().principal,
                Origin::Adapter,
            );
            self.state.submit(Command::Event(fact, None)).await.unwrap();
        }

        fn subscribe(&self, iid: u64) -> mpsc::Receiver<OutboundCommand> {
            let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE_CAPACITY);
            self.state.register_subscriber(
                self.conn, b"ios-iphone".to_vec(), tx, CancellationToken::new(),
            );
            self.state.set_subscription(self.conn, self.aid, iid, true);
            rx
        }

        async fn expect_update(&self, rx: &mut mpsc::Receiver<OutboundCommand>, iid: u64, value: u8) {
            let cmd = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
            let OutboundCommand::Send(bytes) = cmd else { panic!("connection closed") };
            assert_eq!(bytes, encode_hap_event(&json!({
                "characteristics": [{ "aid": self.aid, "iid": iid, "value": value }]
            })));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn garage_ack_accepts_the_target_but_only_a_fact_closes_the_door() {
        let scene = open_garage(true).await;
        let (aid, current) = scene.state.snapshot.borrow().mapper
            .find_characteristic(scene.door, hap_uuid::CURRENT_DOOR_STATE).unwrap();
        let mut rx = scene.subscribe(current);
        let start = tokio::time::Instant::now();
        let response = write_door(&scene, 1).await;
        assert_eq!(response.status, 204);
        assert_eq!(start.elapsed(), ACK_WAIT);
        assert_eq!(scene.h.bus.pending_request_count(), 1);
        assert_eq!(*scene.deadlines.lock(), [DEFAULT_CRITICAL_REQUEST_DEADLINE_MS]);

        tokio::time::advance(DEFAULT_PUT_TOTAL_TIMEOUT).await;
        let mut snapshots = scene.state.snapshot.clone();
        scene.release.send_replace(Some(json!({ "state": "closed", "confirmed": true })));
        tokio::time::timeout(Duration::from_secs(1), snapshots.wait_for(|snapshot| {
            snapshot.mapper.read_characteristic(aid, scene.iid) == Ok(json!(1))
        })).await.unwrap().unwrap();
        assert_eq!(scene.h.bus.pending_request_count(), 0);
        assert_eq!(scene.state.snapshot.borrow().mapper.read_characteristic(aid, current), Ok(json!(0)));
        assert!(rx.is_empty());
        scene.report(json!({ "state": "closed" })).await;
        scene.expect_update(&mut rx, current, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn garage_ack_returns_a_fast_adapter_error() {
        let scene = open_garage(true).await;
        scene.release.send_replace(Some(json!({ "ok": false, "code": "invalid_value" })));
        let start = tokio::time::Instant::now();
        let response = write_door(&scene, 1).await;
        assert_eq!(response.status, 207);
        assert_eq!(item_status(&serde_json::from_slice(&response.body).unwrap()),
            HapStatus::InvalidValueInRequest.as_i32());
        assert!(start.elapsed() < ACK_WAIT);
    }

    #[tokio::test(start_paused = true)]
    async fn garage_ack_reconciles_a_failed_close_even_when_the_cached_target_is_open() {
        let scene = open_garage(true).await;
        let mut rx = scene.subscribe(scene.iid);
        assert_eq!(write_door(&scene, 1).await.status, 204);
        assert!(rx.is_empty());
        scene.release.send_replace(Some(json!({ "ok": false, "code": "confirmation_timeout" })));
        scene.expect_update(&mut rx, scene.iid, 0).await;
    }

    #[tokio::test(start_paused = true)]
    async fn garage_ack_bus_timeout_corrects_a_stale_target_in_events_and_reads() {
        let scene = open_garage(true).await;
        assert_eq!(write_door(&scene, 1).await.status, 204);
        scene.report(json!({ "state": "open", "target_state": "closed" })).await;
        let mut rx = scene.subscribe(scene.iid);
        tokio::time::advance(Duration::from_millis(DEFAULT_CRITICAL_REQUEST_DEADLINE_MS)).await;
        scene.expect_update(&mut rx, scene.iid, 0).await;
        assert_eq!(scene.h.bus.pending_request_count(), 0);
        assert_eq!(
            scene.state.snapshot.borrow().mapper.read_characteristic(scene.aid, scene.iid),
            Ok(json!(0))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn garage_ack_never_short_circuits_a_batch() {
        let scene = open_garage(true).await;
        let body = serde_json::to_vec(&json!({ "characteristics": [
            { "aid": scene.aid, "iid": scene.iid, "value": 1 },
            { "aid": scene.aid, "iid": scene.iid, "value": 2 }
        ] })).unwrap();
        let response = handle_put_characteristics(
            &put_request(body),
            scene.conn,
            &verified_admin(b"ios-iphone"),
            &scene.state,
            &CancellationToken::new(),
        ).await;
        assert_eq!(response.status, 207);
        assert_eq!(item_status(&serde_json::from_slice(&response.body).unwrap()),
            HapStatus::OperationTimedOut.as_i32());
    }

    #[tokio::test(start_paused = true)]
    async fn garage_ack_waits_for_completion_when_approval_is_required() {
        let scene = open_garage(false).await;
        let write = write_door(&scene, 1);
        tokio::pin!(write);
        assert!(tokio::time::timeout(ACK_WAIT * 2, &mut write).await.is_err());
        assert_eq!(scene.h.bus.pending_request_count(), 1);
        scene.release.send_replace(Some(json!({ "ok": false })));
        assert_eq!(write.await.status, 207);
    }

    #[tokio::test]
    async fn a_garage_door_write_gets_the_protected_deadline_not_the_everyday_one() {
        let scene = garage_scene(HomeKitBridgeConfig::default()).await;
        scene.release.send_replace(Some(json!({ "state": "open", "position": 1.0 })));
        let resp = write_door(&scene, 0).await;
        assert_eq!(resp.status, 204, "an answered door write is accepted");
        let path = Path::new("/rooms/garage/door").unwrap();
        let door = scene.h.bus.paths().resolve(&path).unwrap();
        let snapshot = scene.state.snapshot.borrow().clone();
        let (aid, iid) = snapshot.mapper
            .find_characteristic(door, crate::mapper::hap_uuid::CURRENT_DOOR_STATE).unwrap();
        assert_eq!(
            snapshot.mapper.read_characteristic(aid, iid), Ok(json!(4)),
            "a reply cannot confirm movement before a fact arrives"
        );
        assert_eq!(
            scene.deadlines.lock().clone(),
            vec![DEFAULT_CRITICAL_REQUEST_DEADLINE_MS],
            "the door's integration gets the protected budget, not the 5 s everyday one"
        );
        const { assert!(DEFAULT_CRITICAL_REQUEST_DEADLINE_MS >= 90_000) };
        assert!(HomeKitBridgeConfig::default().put_total_timeout >= Duration::from_secs(45));
    }

    #[tokio::test]
    async fn the_bridge_giving_up_reports_a_timeout_and_leaves_the_door_its_request() {
        let scene = garage_scene(HomeKitBridgeConfig {
            put_total_timeout: Duration::from_millis(200),
            ..HomeKitBridgeConfig::default()
        }).await;
        let resp = write_door(&scene, 0).await;
        let body: Value = serde_json::from_slice(&resp.body).expect("multi-status body");
        assert_eq!(
            resp.status, 207,
            "a write that has not finished is never a success"
        );
        assert_eq!(
            item_status(&body),
            HapStatus::OperationTimedOut.as_i32(),
            "Apple Home is told the door did not finish, not that it failed or succeeded"
        );
        assert_eq!(
            scene.deadlines.lock().len(),
            1,
            "the door got the command once"
        );
        assert_eq!(
            scene.h.bus.pending_request_count(),
            1,
            "the door's request outlives the bridge's wait"
        );

        // The door finishes; its answer still lands on the bus.
        scene.release.send_replace(Some(json!({ "state": "open", "position": 1.0 })));
        for _ in 0..400 {
            if scene.h.bus.pending_request_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(scene.h.bus.pending_request_count(), 0, "the door answered");
    }

    #[tokio::test]
    async fn an_unconfirmed_door_is_a_timeout_not_a_failure() {
        let h = harness().await;
        let path = Path::new("/rooms/garage/door").expect("static path valid");
        let tid = h
            .bus
            .paths()
            .register(path.clone(), Vec::new(), Vec::new())
            .expect("register thing");
        for code in ["confirmation_timeout", "device_timeout", "timeout"] {
            let reply = Event::fact(
                tid,
                path.clone(),
                schema("adapter.error@1"),
                json!({ "ok": false, "code": code }),
                h.state.ctx.principal().clone(),
                Origin::Adapter,
            );
            assert_eq!(
                error_response_status(&reply),
                Some(HapStatus::OperationTimedOut),
                "{code}"
            );
        }
    }
}
