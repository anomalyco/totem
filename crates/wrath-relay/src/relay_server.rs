//! WebSocket rendezvous relay for the Wrath end-to-end encrypted tunnel.
//!
//! # Off by default
//!
//! **A Wrath hub is LAN/localhost-only and is never internet-exposed out of the box.** No public
//! listener is opened, no UPnP or port forwarding is attempted, and no relay is started or
//! dialled. This relay is therefore **opt-in**: [`RelayConfig::enabled`] is `false` in
//! [`RelayConfig::default`], and [`RelayConfig::validate`], [`RelayServer::new`],
//! [`RelayServer::serve`] and [`start_relay`] all fail closed with [`crate::RelayError::Config`]
//! — before a socket is bound or a connection accepted — while it is `false`. The documented way
//! to turn it on is [`RelayConfig::self_hosted`], which enables it *and* pins an
//! [`RelayConfig::allowed_hub_ids`] allow-list.
//!
//! Everything below — proof of possession, admission tickets, per-IP admission, idle/keepalive
//! handling, frame bounds — is the hardening that applies **once the owner has opted in**. It is
//! not a substitute for the default posture, and it never widens it.
//!
//! LAN-only does not mean unauthenticated: a request that arrives over the LAN still carries a
//! capability token and is still checked against the `wrath-core` grant table by `wrath-server`.
//!
//! The relay is a *transport*, not a policy point. It holds no grants, makes no authorization
//! decision, stores nothing on disk and keeps no per-session state beyond the routing table it
//! needs to hand a frame to the right socket. Because it has no policy of its own there is no
//! second, weaker authorization surface that a remote peer could reach: every tunneled request
//! is still checked by `wrath-server` against the `wrath-core` grant table at the home hub,
//! exactly as a LAN request would be.
//!
//! # End-to-end encrypted, metadata visible to the relay
//!
//! The relay never sees a plaintext HTTP request, an SSE event, a bearer token or a device
//! state, because **it never parses an inner frame**: every endpoint frame that crosses it is
//! an opaque `Vec<u8>` copied verbatim from one socket to another. It *does* see metadata, and
//! this module never claims otherwise: the hub id a connection claims, source IPs, how many
//! clients a household has, when each session starts and ends, and the padded bucket size of
//! each frame. Nothing here is "zero-knowledge".
//!
//! The relay does read one thing: the [`crate::wire::RelayControl`] plane. Those frames carry
//! exactly the metadata the relay is trusted to see — a hub id, a session id, a public key, a
//! key epoch, a ticket and a short reason — and they are recognised by their own
//! [`crate::wire::RELAY_CONTROL_MAGIC`] prefix, which differs from
//! [`crate::wire::FRAME_MAGIC`], so a control frame can never be confused with an endpoint
//! frame in either direction.
//!
//! One consequence is worth stating plainly: the admission ticket a client presents carries a
//! fixed `SHA-256(device public key)`. Noise XK keeps the device's *key* encrypted, but that
//! hash is stable for the life of the device, so a relay can link every session of one device
//! together. Sessions are pseudonymous to the relay, never anonymous.
//!
//! # Admission control
//!
//! Before this relay allocates anything at all it establishes two things:
//!
//! 1. **A hub proves possession of its identity key.** A hub id is public and permanent — it is
//!    in every invite a household has ever shared — so a bare claim to a routing slot is worth
//!    nothing. The relay issues a fresh 256-bit nonce ([`crate::wire::RelayControl::HubChallenge`])
//!    and the hub must sign it with the Ed25519 key its hub id is derived from
//!    ([`crate::crypto::verify_hub_challenge`]). A failed proof closes that connection and
//!    **never touches an existing proven slot**.
//! 2. **A client presents a hub-issued admission ticket.** The relay verifies the ticket
//!    against the *registered* hub's key and its own clock, and checks the ticket id against
//!    that hub's replay cache ([`crate::crypto::TicketIdReplayCache`]), **before** it allocates
//!    a `max_clients_per_hub` slot. An invalid, expired, wrong-hub or replayed ticket costs a
//!    signature check and nothing else.
//!
//! On top of that, admission is bounded **per source IP** ([`RelayConfig::max_connections_per_ip`],
//! [`RelayConfig::max_handshakes_per_ip_per_minute`], [`RelayConfig::max_hubs_per_ip`]) and an
//! over-limit address is refused before a global connection permit, a hub slot or a client slot
//! is taken. The address is canonicalised first, so an IPv4 peer reaching a dual-stack `[::]`
//! listener is keyed by its own IPv4 address rather than sharing one `::ffff:0:0/64` bucket with
//! every other IPv4 peer. These limits are only meaningful when the relay sees the real client
//! address — TLS terminated here, or a PROXY-protocol-aware front end — as documented on
//! [`RelayConfig`], and [`RelayConfig::per_ip_limits`] ([`PerIpLimitsPolicy`]) enforces exactly
//! that: under the default [`PerIpLimitsPolicy::Auto`] a non-loopback cleartext connection is
//! not bucketed by address at all, so one peer behind a plain reverse proxy cannot lock every
//! other household out of a shared bucket. The hub table is never LRU-evicted: when it is full a
//! *new* hub is refused with [`crate::wire::RelayControl::Error`] rather than an active proven
//! household being displaced.
//!
//! # Topology
//!
//! A home hub dials *out* to [`crate::wire::RELAY_PATH`] and claims a slot keyed by its opaque
//! hub id, inside [`crate::wire::RelayControl::HubHello`] — never in the request line. A remote
//! client dials the same generic path and names the hub in
//! [`crate::wire::RelayControl::ClientHello`]. Frames then flow client -> hub and hub -> client,
//! tagged only with a relay-assigned [`crate::wire::SessionId`].
//!
//! # Eviction
//!
//! A hub can end one session immediately with [`crate::wire::RelayControl::Evict`]. The relay
//! forwards a best-effort [`crate::wire::RelayControl::Evicted`] to that client, closes its
//! WebSocket and frees the `max_clients_per_hub` slot at once. That is what lets a hub answer a
//! misbehaving, unauthenticated or freshly revoked client without waiting for an idle deadline.
//!
//! # Resource discipline
//!
//! Every bound in [`RelayConfig`] is enforced before any work is done, every channel is
//! bounded, and every session-frame forwarding path uses `try_send`. A slow or hostile peer
//! can therefore only ever cost *its own* connection: it can never stall the relay, never grow
//! relay memory without bound, and never affect another household's slot.
//!
//! # Fail-closed forwarding
//!
//! The relay never silently discards a frame. The endpoints require strictly contiguous frame
//! counters, so a frame the relay quietly threw away would surface at the endpoint as an
//! unexplained session death. The honest signal is to close the connection.
//!
//! Concretely:
//!
//! * a hub-to-client frame whose target queue is full closes **that client** only;
//! * a client-to-hub frame that the hub's queue cannot take, or that the connection's rate cap
//!   refuses, closes **that client**;
//! * a frame whose outer envelope is malformed, or that exceeds a protocol size bound, closes
//!   the connection that sent it;
//! * a frame addressed to a routing tag that no longer exists has no addressee left to corrupt,
//!   so it is refused without closing anything and counted in [`RelayStats::frames_unroutable`].
//!
//! # The hub is paced, a client is closed
//!
//! The rate caps are deliberately **asymmetric**, because the two roles are not interchangeable:
//! a hub frame that the per-connection limiter or the slot-wide limiter refuses has already been
//! read, and dropping it would leave a hole in a client's frame counter — so the relay *waits*
//! for a token instead, up to [`HUB_PACING_BUDGET`]. A client-to-hub frame keeps
//! close-on-refusal, so a flooding client can only ever cost its own connection.
//!
//! # Keepalives
//!
//! A relay-level keepalive — [`crate::wire::RELAY_TAG_HUB_KEEPALIVE`] hub-to-relay,
//! [`crate::wire::RELAY_TAG_CLIENT_KEEPALIVE`] client-to-relay — is consumed by the relay: it
//! validates the exact length, never forwards it, and resets the *idle* deadline of an
//! **already admitted** connection. It never resets, extends or bypasses a registration or
//! admission deadline: a peer that answers the challenge with nothing but keepalives still runs
//! out its [`RelayConfig::registration_timeout`].
//!
//! The two roles are deliberately asymmetric afterwards. A **registered proven hub** may be kept
//! alive by keepalives for as long as it holds its slot, because it has already paid for that
//! slot with an identity-key proof, an allow-list check and a `max_hubs` entry, and a household
//! tunnel is legitimately silent all night. A **client** session may only be extended for
//! `KEEPALIVE_IDLE_MULTIPLIER` idle timeouts from its last *delivered* data frame, so a client
//! that sends nothing but one-byte keepalives cannot hold a hub slot forever. For a hub, only a
//! frame the relay actually **delivered** counts as data traffic: an unroutable frame naming a
//! session that no longer exists, or a malformed control frame, resets nothing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::error::Elapsed;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use crate::crypto::{
    verify_client_ticket, verify_hub_challenge, ClientAdmissionTicket, TicketIdReplayCache,
    VerifiedHubRegistration, KEY_LEN, TICKET_REPLAY_CACHE_CAPACITY,
};
use crate::error::RelayError;
use crate::wire::{
    decode_hub_to_client, is_relay_control_frame, parse_relay_query, validate_hub_id, RelayControl,
    RelayRole, RelayToClient, RelayToHub, SessionId, MAX_FRAME_BYTES, MAX_RELAY_CONTROL_BYTES,
    MAX_RELAY_MESSAGE_BYTES, MAX_SEALED_FRAME_BYTES, RELAY_CLIENT_PREFIX_LEN,
    RELAY_HUB_PREFIX_LEN, RELAY_PATH, RELAY_TAG_CLIENT_KEEPALIVE, RELAY_TAG_HUB_KEEPALIVE,
};

// ---------------------------------------------------------------------------------------
// Tunables that are not operator configuration
// ---------------------------------------------------------------------------------------

/// First [`SessionId`] handed out. Zero is never used, so a zeroed routing tag can never be
/// mistaken for a live client.
const FIRST_SESSION_ID: u64 = 1;

/// Length of the sliding window [`RelayConfig::max_handshakes_per_ip_per_minute`] is measured
/// over.
const HANDSHAKE_WINDOW: Duration = Duration::from_secs(60);

/// Lower bound on the tungstenite read/write buffers.
///
/// `max_frame_bytes` may be configured very small; a buffer below 4 KiB would make the
/// WebSocket framing path thrash without buying any memory safety.
const MIN_WS_BUFFER: usize = 4 * 1024;

/// Upper bound on the tungstenite read/write buffers.
const MAX_WS_BUFFER: usize = 128 * 1024;

/// How long [`RelayServer::serve`] waits for per-connection tasks to notice a shutdown before
/// it aborts them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// How long a connection may spend writing a final close frame.
const CLOSE_GRACE: Duration = Duration::from_millis(500);

/// Longest a single outbound write may take before the relay gives up on the peer.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a paced hub waits between attempts to take a rate token.
const PACING_TICK: Duration = Duration::from_millis(5);

/// Longest a hub frame may be held back waiting for a rate token before the hub is closed.
const HUB_PACING_BUDGET: Duration = Duration::from_secs(30);

/// How many `idle_timeout`s an admitted **client** session may be kept alive by relay-level
/// keepalives alone, counted from the last **real data frame** it sent.
///
/// A keepalive is one byte that carries nothing, so letting it extend the idle deadline forever
/// lets a peer that sends no data at all hold a connection — and, for a client, a hub slot —
/// indefinitely. Bounding the extension means keepalives still do their job (a client holding an
/// open SSE stream is legitimately silent for a while) without ever becoming an unlimited lease.
/// Only a real frame resets the budget.
///
/// This cap deliberately applies to **client sessions only**. A *registered proven hub* is
/// exempt: it has already spent an identity-key proof, an allow-list check and a
/// `max_hubs` slot to get where it is, and a household's tunnel is legitimately silent all night
/// — dropping it after an hour of keepalives would disconnect every remote client of that
/// household and, because a hub that is dropped is refused on return, could lock a household out
/// of its own relay. A hub's slot is bounded by `max_hubs`, `max_hubs_per_ip` and
/// [`RelayConfig::allowed_hub_ids`] instead.
const KEEPALIVE_IDLE_MULTIPLIER: u32 = 30;

/// Pause after a failed `accept`, so a persistently broken listener cannot become a hot loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Number of consecutive `accept` failures after which [`RelayServer::serve`] gives up.
const MAX_CONSECUTIVE_ACCEPT_ERRORS: u32 = 32;

/// Ceiling for every count-shaped bound in [`RelayConfig`].
const MAX_CONFIG_COUNT: usize = 1 << 16;

/// Ceiling for every duration in [`RelayConfig`].
const MAX_CONFIG_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

/// Ceiling for `max_frames_per_second`.
const MAX_CONFIG_FRAMES_PER_SECOND: u32 = 1_000_000;

/// Ceiling for `max_handshakes_per_ip_per_minute`.
///
/// A window this large would be a per-IP connection flood, and the sliding window itself is a
/// `VecDeque` per address, so the bound also caps how much memory one address can cost.
const MAX_CONFIG_HANDSHAKES_PER_MINUTE: u32 = 100_000;

/// How many ticket replay caches the relay keeps for hub ids that hold **no** slot.
///
/// A cache outlives the connection that created it — that is what makes a ticket single-use
/// across a hub reconnect — so the map needs a bound of its own. The ceiling is this many
/// retired caches on top of `max_hubs` live ones, and a registration that would exceed it is
/// refused rather than a household's replay window being forgotten.
const MAX_RETIRED_TICKET_CACHES: usize = 1_024;

/// Relay-level reason sent to a client whose hub went away after the client was attached.
const REASON_HUB_DISCONNECTED: &str = "hub disconnected";

/// The single reason the relay gives a client it will not attach.
///
/// "no hub registered for this id", "the ticket was issued by another hub", "the hub is at its
/// client limit" and "that ticket was already used" together form an oracle about a household
/// the caller may not belong to. One generic reason for every client-side rejection keeps the
/// reply useless for probing. The detailed reason stays in the relay's own debug log.
const REASON_CLIENT_REJECTED: &str = "relay refused the connection";

/// Reason sent to a hub whose proof of possession failed.
///
/// The hub side keeps detailed reasons, because the hub authenticates itself with its own
/// handshake and a real operator needs to know what went wrong.
const REASON_HUB_PROOF_FAILED: &str = "hub registration proof rejected";

/// Reason sent to a hub when the routing table is full.
const REASON_RELAY_AT_CAPACITY: &str = "relay at capacity";

/// Reason sent to a hub that exceeded its own per-IP hub allowance.
const REASON_HUB_LIMIT_FOR_IP: &str = "too many hubs from this address";

/// Reason sent to a hub whose registration carries a key epoch older than the one already
/// recorded for its slot.
const REASON_STALE_KEY_EPOCH: &str = "hub registration key epoch is stale";

/// Reason sent when a peer failed to complete its registration in time.
const REASON_REGISTRATION_TIMEOUT: &str = "registration deadline elapsed";

/// Reason sent to a hub that spoke the wrong control frame for its role.
const REASON_PROTOCOL_VIOLATION: &str = "relay protocol violation";

// ---------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------

/// When the per-IP admission limits are enforced.
///
/// [`RelayConfig::max_connections_per_ip`], [`RelayConfig::max_handshakes_per_ip_per_minute`]
/// and [`RelayConfig::max_hubs_per_ip`] bucket connections by the peer address this relay's own
/// listener reports. That address is only the *real* client address when TLS terminates inside
/// [`RelayServer`] or when a trusted PROXY-protocol-aware front end supplies it. Behind a plain
/// reverse proxy that terminates TLS itself, every household shares the proxy's address, so
/// enforcing the limits turns one busy household into a denial of service against every other
/// household on the relay — while buying no protection at all, because a stranger's traffic is
/// bucketed together with a real household's.
///
/// This enum is the operator's answer to "do I actually know the client address?". It is
/// [`PerIpLimitsPolicy::Auto`] by default, which is the safe answer: enforce only when the
/// relay can see a real client address.
///
/// Turning per-IP enforcement off never turns off admission control. The global bounds
/// ([`RelayConfig::max_connections`], [`RelayConfig::max_hubs`],
/// [`RelayConfig::max_clients_per_hub`]), [`RelayConfig::allowed_hub_ids`], the signed hub
/// proof of possession and the signed, single-use client admission tickets all still apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PerIpLimitsPolicy {
    /// Enforce the per-IP limits only when the relay can see a real client address.
    ///
    /// That is: [`RelayConfig::tls`] is `Some` (TLS terminates in the relay), or the peer
    /// address is loopback (a local or hermetic deployment, where the peer *is* the client).
    ///
    /// On a non-loopback cleartext connection — the plain-reverse-proxy topology — per-IP
    /// bucketing is bypassed entirely: the connection is not counted against any address, and
    /// no address's counters are touched. This is what stops one peer behind the proxy from
    /// spending the whole allowance and locking every other household out.
    #[default]
    Auto,

    /// Always enforce the per-IP limits.
    ///
    /// For a deployment in which a trusted PROXY-protocol-aware front end supplies the real
    /// client address, or in which the operator has sized the per-IP bounds for the proxy's
    /// real fan-in and wants the limits applied regardless.
    Always,

    /// Never enforce the per-IP limits.
    ///
    /// Every other bound, the allow-list, the signed proofs and the tickets still apply. This is
    /// the explicit opt-out for an operator who has decided the per-IP limits are wrong for
    /// their topology.
    Disabled,
}

impl PerIpLimitsPolicy {
    /// Reports whether a connection from `peer` should be accounted against the per-IP limits.
    ///
    /// `tls_terminated_here` is [`RelayConfig::tls`]`.is_some()`. The loopback check is made on
    /// the canonical form of the address, so an IPv4-mapped loopback peer (`::ffff:127.0.0.1`)
    /// on a dual-stack `[::]` listener is recognised as loopback just like `127.0.0.1`.
    #[must_use]
    pub fn enforces(self, tls_terminated_here: bool, peer: IpAddr) -> bool {
        match self {
            Self::Always => true,
            Self::Disabled => false,
            Self::Auto => tls_terminated_here || peer_is_loopback(peer),
        }
    }
}

/// Reports whether `ip` is a loopback address, canonicalising an IPv4-mapped IPv6 address first.
///
/// A dual-stack listener bound to `[::]` reports an IPv4 peer as `::ffff:a.b.c.d`, and
/// [`IpAddr::is_loopback`] does not look through that mapping, so `::ffff:127.0.0.1` would
/// otherwise be treated as a routable address.
#[must_use]
fn peer_is_loopback(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Operator-supplied bounds for a [`RelayServer`].
///
/// Every field exists to make a specific abuse expensive. None of them can be turned off:
/// [`RelayConfig::validate`] rejects a zero or an out-of-range value, so a misconfiguration
/// fails before the listener is ever created rather than silently disabling a protection.
///
/// # Sizing the queues
///
/// The only buffering the relay does is [`RelayConfig::outbound_queue`] frames per connection,
/// and each frame is at most `max_frame_bytes` bytes, so the worst case for the whole relay is
///
/// ```text
/// outbound_queue * max_frame_bytes * max_connections
/// ```
///
/// plus one in-flight frame per connection. A full queue is never a silent drop: it closes the
/// offending connection, so queues drain rather than staying pinned.
///
/// # Per-IP limits need the real client address
///
/// [`RelayConfig::max_connections_per_ip`], [`RelayConfig::max_handshakes_per_ip_per_minute`]
/// and [`RelayConfig::max_hubs_per_ip`] are keyed by the peer address this relay's own listener
/// reports, canonicalised by `admission_key`. They are therefore only meaningful when
///
/// * [`RelayConfig::tls`] is `Some` — TLS is terminated **inside** `RelayServer`, so the relay
///   sees the real peer; or
/// * the relay sits behind a front end that preserves the client address and is trusted to
///   report it honestly (a PROXY-protocol-aware load balancer).
///
/// Behind a **plain reverse proxy** that terminates TLS itself, every peer shares the proxy's
/// address: all of a relay's households land in one bucket, so one busy household can spend the
/// whole per-IP allowance and lock every other household out — and the per-IP limits buy nothing
/// in return. In that topology either terminate TLS at the relay, put a PROXY-protocol-aware
/// front end in front of it, or raise the per-IP bounds to match the proxy's real fan-in.
/// [`RelayConfig::allowed_hub_ids`] (see [`RelayConfig::self_hosted`]) is the limit that still
/// holds in every topology, because it is keyed by a proven hub id rather than by an address.
///
/// [`RelayConfig::per_ip_limits`] makes that requirement enforceable rather than merely
/// documented: under [`PerIpLimitsPolicy::Auto`] the relay only bucketing-accounts a connection
/// when it can actually see a real client address, so an operator behind a plain reverse proxy
/// cannot accidentally ship a relay in which one household locks out every other.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Whether this relay may listen at all.
    ///
    /// **`false` by default.** While it is `false`, [`RelayConfig::validate`],
    /// [`RelayServer::new`], [`RelayServer::serve`] and [`start_relay`] all fail closed with
    /// [`RelayError::Config`] *before* a socket is bound or accepted, so a relay that nobody
    /// deliberately enabled never opens a listener.
    ///
    /// A Wrath hub is LAN/localhost-only and never internet-exposed by default; a remote relay
    /// is something an owner opts into. Reach for [`RelayConfig::self_hosted`], which sets this
    /// to `true` together with an [`RelayConfig::allowed_hub_ids`] allow-list, or set it
    /// explicitly. Every bound below — the per-IP, admission and keepalive hardening included —
    /// then applies to that opt-in relay.
    pub enabled: bool,

    /// Largest number of sockets the relay will hold open at once.
    pub max_connections: usize,

    /// Largest number of sockets one source IP may hold open at once.
    ///
    /// Checked **before** a global connection permit is taken, so one address cannot spend the
    /// whole relay's connection table. At most `MAX_CONFIG_COUNT`.
    ///
    /// Keyed by the address the relay's own listener reports; see the type-level note on
    /// per-IP limits and TLS termination.
    pub max_connections_per_ip: usize,

    /// Largest number of connection attempts one source IP may make in any 60-second window.
    ///
    /// A sliding window, not a token bucket: it counts attempts rather than smoothing them, so
    /// a flood is refused at its first over-limit connection instead of being absorbed into a
    /// burst allowance. Checked before any permit, hub slot or client slot is allocated. At
    /// most `MAX_CONFIG_HANDSHAKES_PER_MINUTE`.
    ///
    /// Keyed by the address the relay's own listener reports; see the type-level note on
    /// per-IP limits and TLS termination.
    pub max_handshakes_per_ip_per_minute: u32,

    /// Largest number of distinct hub ids that may hold a slot at once.
    ///
    /// Bounds the routing table. When it is full a **new** hub is refused; an active proven hub
    /// is never evicted to make room. At most `MAX_CONFIG_COUNT`.
    pub max_hubs: usize,

    /// Largest number of hub slots one source IP may hold at once.
    ///
    /// Without this a single address could register `max_hubs` proven hubs and leave no room
    /// for any other household. At most `MAX_CONFIG_COUNT`.
    ///
    /// Keyed by the address the relay's own listener reports; see the type-level note on per-IP
    /// limits and TLS termination.
    pub max_hubs_per_ip: usize,

    /// Largest number of remote clients attached to one hub slot. At most `MAX_CONFIG_COUNT`.
    pub max_clients_per_hub: usize,

    /// Largest WebSocket message the relay will read or write.
    ///
    /// Must not exceed [`MAX_FRAME_BYTES`], the protocol-wide ceiling.
    pub max_frame_bytes: usize,

    /// Token-bucket rate, in frames per second, applied per connection and per hub slot.
    pub max_frames_per_second: u32,

    /// Deadline for completing the WebSocket (and, when configured, TLS) upgrade.
    pub handshake_timeout: Duration,

    /// Deadline for completing the relay control handshake.
    ///
    /// A hub must send [`crate::wire::RelayControl::HubHello`], answer the challenge and be
    /// proven within this budget; a client must send a valid
    /// [`crate::wire::RelayControl::ClientHello`] within it. It is an **absolute** deadline:
    /// keepalives, pings and text frames never extend it.
    pub registration_timeout: Duration,

    /// Deadline for the next inbound *binary* frame on an **admitted** connection.
    ///
    /// Only an admitted connection has an idle deadline at all. A relay-level keepalive counts
    /// as liveness here, because an idle hub tunnel and a client holding an open SSE stream are
    /// legitimately silent.
    pub idle_timeout: Duration,

    /// Depth of each bounded outbound queue (per hub and per client). At most
    /// `MAX_CONFIG_COUNT`.
    pub outbound_queue: usize,

    /// Optional TLS configuration.
    ///
    /// When present the relay terminates `wss://` itself with
    /// [`tokio_rustls::TlsAcceptor`], so the hub id (which now travels inside the control plane)
    /// is encrypted on the wire **and** the relay sees each peer's real source address, which is
    /// what makes the per-IP limits meaningful. When absent the relay speaks plain `ws://`, which
    /// is only appropriate behind a terminating proxy or on loopback; behind a plain proxy the
    /// per-IP limits collapse to one shared bucket, so see the type-level note and
    /// [`RelayConfig::per_ip_limits`].
    pub tls: Option<Arc<rustls::ServerConfig>>,

    /// Optional allow-list of hub ids that may register.
    ///
    /// `None` (the [`RelayConfig::default`] value) admits any hub that can prove possession of
    /// its identity key, which is what a *public* relay wants. `Some(set)` restricts
    /// registration to the listed hub ids, and it is the **recommended default for a
    /// self-hosted relay** — see [`RelayConfig::self_hosted`], which is the constructor to reach
    /// for. It closes the Sybil attack in which an attacker proves *their own* keys and fills
    /// `max_hubs` (and every per-IP hub slot), leaving no room for a real household; unlike the
    /// per-IP limits it does not depend on the relay seeing a trustworthy client address. A hub
    /// id that is not on the list is refused with the same coarse reason as a failed proof, so
    /// the list is not an enumeration oracle.
    pub allowed_hub_ids: Option<HashSet<String>>,

    /// When the per-IP limits are enforced. [`PerIpLimitsPolicy::Auto`] by default.
    ///
    /// See [`PerIpLimitsPolicy`] and the type-level note on per-IP limits and TLS termination.
    /// In short: [`PerIpLimitsPolicy::Auto`] enforces the per-IP limits only when TLS terminates
    /// in this relay or the peer address is loopback, so a relay behind a plain TLS-terminating
    /// reverse proxy cannot let one household lock every other household out of a shared bucket.
    pub per_ip_limits: PerIpLimitsPolicy,
}

/// Alias for [`RelayConfig`], named after the server it configures.
pub type RelayServerConfig = RelayConfig;

impl Default for RelayConfig {
    /// Bounded defaults suitable for a small self-hosted relay — and **disabled**.
    ///
    /// [`RelayConfig::enabled`] is `false`, so a relay built from these defaults binds nothing
    /// until an operator opts in (see [`RelayConfig::self_hosted`]).
    fn default() -> Self {
        Self {
            enabled: false,
            max_connections: 256,
            max_connections_per_ip: 16,
            max_handshakes_per_ip_per_minute: 60,
            max_hubs: 64,
            max_hubs_per_ip: 4,
            max_clients_per_hub: 16,
            max_frame_bytes: MAX_FRAME_BYTES,
            max_frames_per_second: 240,
            handshake_timeout: Duration::from_secs(10),
            registration_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(120),
            outbound_queue: 32,
            tls: None,
            allowed_hub_ids: None,
            per_ip_limits: PerIpLimitsPolicy::Auto,
        }
    }
}

impl RelayConfig {
    /// Bounded defaults for a **self-hosted** relay that serves a known set of households.
    ///
    /// This is the constructor an operator running their own relay should reach for, in
    /// preference to [`RelayConfig::default`]. It is [`RelayConfig::default`] with
    /// [`RelayConfig::enabled`] set to `true` — the explicit opt-in — and
    /// [`RelayConfig::allowed_hub_ids`] set to `allowed_hub_ids`, which is what keeps a
    /// stranger's hub — however many identity keys that stranger is willing to generate and
    /// prove — from taking a routing slot, a `max_clients_per_hub` budget or a per-IP hub
    /// allowance away from a real household. An unlisted hub id is refused with the same coarse
    /// reason as a failed proof, so the list is not an enumeration oracle.
    ///
    /// Every other bound keeps its default, so the result still passes
    /// [`RelayConfig::validate`]; an operator that needs different bounds (or
    /// [`RelayConfig::tls`], which is what makes the per-IP limits meaningful) can override
    /// individual fields:
    ///
    /// ```
    /// # use wrath_relay::RelayConfig;
    /// let config = RelayConfig {
    ///     max_hubs: 8,
    ///     ..RelayConfig::self_hosted(["hub-id-one".to_string(), "hub-id-two".to_string()])
    /// };
    /// assert!(config.allowed_hub_ids.is_some());
    /// assert!(config.enabled);
    /// ```
    #[must_use]
    pub fn self_hosted(allowed_hub_ids: impl IntoIterator<Item = String>) -> Self {
        Self {
            enabled: true,
            allowed_hub_ids: Some(allowed_hub_ids.into_iter().collect()),
            ..Self::default()
        }
    }

    /// Reports whether a connection from `peer` is subject to the per-IP limits.
    ///
    /// This is [`RelayConfig::per_ip_limits`] applied to this config's TLS setting and to the
    /// address the listener reported. It is `true` when the relay can see a real client address —
    /// TLS terminated here, a loopback peer, or an explicit
    /// [`PerIpLimitsPolicy::Always`] — and `false` when bucketing by address would group
    /// unrelated households together (a non-loopback cleartext connection, i.e. a plain reverse
    /// proxy) or when the operator disabled the limits outright.
    #[must_use]
    pub fn enforces_per_ip_limits(&self, peer: IpAddr) -> bool {
        self.per_ip_limits.enforces(self.tls.is_some(), peer)
    }

    /// Checks every bound before any I/O happens.
    ///
    /// The opt-in gate comes first: while [`RelayConfig::enabled`] is `false` nothing else is
    /// inspected, and no listener can be bound.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::Config`] when the relay has not been enabled, and
    /// [`RelayError::InvalidConfig`] naming the offending field and the ceiling.
    pub fn validate(&self) -> Result<(), RelayError> {
        fn reject(reason: &'static str) -> RelayError {
            RelayError::InvalidConfig(reason.to_string())
        }

        if !self.enabled {
            return Err(RelayError::Config(
                "remote relay server is disabled by default; set enabled = true or use \
                 RelayConfig::self_hosted(...) to opt in"
                    .into(),
            ));
        }

        for (name, value) in [
            ("max_connections", self.max_connections),
            ("max_connections_per_ip", self.max_connections_per_ip),
            ("max_hubs", self.max_hubs),
            ("max_hubs_per_ip", self.max_hubs_per_ip),
            ("max_clients_per_hub", self.max_clients_per_hub),
            ("outbound_queue", self.outbound_queue),
        ] {
            if value == 0 {
                return Err(RelayError::InvalidConfig(format!(
                    "{name} must be at least 1"
                )));
            }
            if value > MAX_CONFIG_COUNT {
                return Err(RelayError::InvalidConfig(format!(
                    "{name} must not exceed the ceiling of 65536"
                )));
            }
        }
        if self.max_frame_bytes == 0 {
            return Err(reject("max_frame_bytes must be at least 1"));
        }
        if self.max_frame_bytes > MAX_FRAME_BYTES {
            return Err(reject("max_frame_bytes must not exceed MAX_FRAME_BYTES"));
        }
        if self.max_frames_per_second == 0 {
            return Err(reject("max_frames_per_second must be at least 1"));
        }
        if self.max_frames_per_second > MAX_CONFIG_FRAMES_PER_SECOND {
            return Err(reject(
                "max_frames_per_second must not exceed the ceiling of 1000000",
            ));
        }
        if self.max_handshakes_per_ip_per_minute == 0 {
            return Err(reject(
                "max_handshakes_per_ip_per_minute must be at least 1",
            ));
        }
        if self.max_handshakes_per_ip_per_minute > MAX_CONFIG_HANDSHAKES_PER_MINUTE {
            return Err(reject(
                "max_handshakes_per_ip_per_minute must not exceed the ceiling of 100000",
            ));
        }
        for (name, value) in [
            ("handshake_timeout", self.handshake_timeout),
            ("registration_timeout", self.registration_timeout),
            ("idle_timeout", self.idle_timeout),
        ] {
            if value.is_zero() {
                return Err(RelayError::InvalidConfig(format!(
                    "{name} must be greater than zero"
                )));
            }
            if value > MAX_CONFIG_DURATION {
                return Err(RelayError::InvalidConfig(format!(
                    "{name} must not exceed the ceiling of 24 hours"
                )));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------------------

/// A point-in-time snapshot of a relay's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RelayStats {
    /// Sockets currently held open by the relay, upgrades included.
    pub connections_open: usize,
    /// Hub ids currently holding a **proven** rendezvous slot.
    pub hubs_registered: usize,
    /// Remote clients currently attached to any hub slot.
    pub clients_connected: usize,
    /// Opaque frames successfully handed to a peer since start-up.
    pub frames_forwarded: u64,
    /// Opaque payload bytes successfully handed to a peer since start-up.
    pub bytes_forwarded: u64,
    /// Frames whose delivery the relay refused, and which therefore forced a connection close.
    pub frames_dropped: u64,
    /// Frames addressed to a routing tag that no longer exists.
    pub frames_unroutable: u64,
    /// Connections refused before they were ever attached to a slot.
    pub connections_rejected: u64,
    /// Connections that were attached to a slot.
    pub connections_accepted: u64,
    /// Client connections refused because their admission ticket did not verify.
    pub tickets_rejected: u64,
    /// Hub connections refused because their proof of possession did not verify.
    pub hub_proofs_rejected: u64,
    /// Connections refused because the source IP was over one of its limits.
    pub ip_limit_rejections: u64,
}

/// The atomic backing store for [`RelayStats`].
#[derive(Debug, Default)]
struct Counters {
    connections_open: AtomicUsize,
    connections_accepted: AtomicUsize,
    connections_rejected: AtomicUsize,
    frames_forwarded: AtomicU64,
    bytes_forwarded: AtomicU64,
    frames_dropped: AtomicU64,
    frames_unroutable: AtomicU64,
    tickets_rejected: AtomicU64,
    hub_proofs_rejected: AtomicU64,
    ip_limit_rejections: AtomicU64,
}

/// Adds `by` to an atomic counter without ever wrapping.
fn bump(counter: &AtomicU64, by: u64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(by))
    });
}

/// Adds `by` to an atomic counter without ever wrapping.
fn bump_size(counter: &AtomicUsize, by: usize) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(by))
    });
}

/// Decrements the open-connection gauge exactly once, on every exit path.
struct ConnectionGuard(Arc<Counters>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let _ = self
            .0
            .connections_open
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_sub(1)
            });
    }
}

// ---------------------------------------------------------------------------------------
// Per-IP admission control
// ---------------------------------------------------------------------------------------

/// Largest number of distinct admission buckets the relay will track at once.
///
/// Every per-address map in [`IpAdmission`] is bounded by this ceiling, so a peer that walks a
/// `/64` (or a botnet that walks many) cannot grow relay memory without limit. Reaching the cap
/// triggers a prune of every stale sliding window before a new bucket is created, and if the map
/// is still full the attempt is refused — fail closed rather than forget a live address's window.
const MAX_ADMISSION_BUCKETS: usize = 4_096;

/// Normalises a source address to its admission key.
///
/// The address is **canonicalised first**: an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) is
/// folded to its IPv4 form. A dual-stack listener bound to `[::]` reports *every* IPv4 peer as
/// an IPv4-mapped address, so without this step two unrelated IPv4 households would both land in
/// the single `::ffff:0:0/64` bucket and one of them could spend the whole per-address allowance
/// — which is exactly the "one address blocks another" failure the per-IP limits exist to
/// prevent. Canonicalising also makes `::ffff:192.0.2.1` and `192.0.2.1` the *same* bucket, so a
/// peer cannot get a second allowance by choosing which form it connects with.
///
/// IPv4 is then keyed exactly. A genuine IPv6 address is keyed by its `/64` prefix, because that
/// is the smallest prefix a residential or hosting provider hands out: keying an IPv6 address by
/// its exact `/128` lets one host rotate through `2^64` source addresses inside a single `/64`
/// and walk straight past every per-IP limit in this module.
#[must_use]
fn admission_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                0,
                0,
                0,
                0,
            ))
        }
    }
}

/// Per-source-address admission state.
///
/// This is the first thing a connection meets, before a global permit, a hub slot or a client
/// slot is allocated. Every map entry is removed when it reaches zero, and every map is capped by
/// [`MAX_ADMISSION_BUCKETS`], so a hostile peer cannot grow it by opening and closing sockets.
#[derive(Debug, Default)]
struct IpAdmission {
    /// Sockets currently open per address.
    connections: HashMap<IpAddr, usize>,
    /// Attempt timestamps inside the current sliding window, per address.
    handshakes: HashMap<IpAddr, VecDeque<Instant>>,
    /// Proven hub slots currently held per address.
    hubs: HashMap<IpAddr, usize>,
}

impl IpAdmission {
    /// Drops every sliding window whose entries have all aged out.
    ///
    /// Called before a new bucket is created while the map is at its ceiling, so a flood of
    /// one-shot addresses cannot permanently exhaust the table.
    fn prune_handshakes(&mut self, now: Instant) {
        self.handshakes.retain(|_, window| {
            while let Some(front) = window.front().copied() {
                if now.saturating_duration_since(front) >= HANDSHAKE_WINDOW {
                    window.pop_front();
                } else {
                    break;
                }
            }
            !window.is_empty()
        });
    }

    /// Records one connection attempt and reports whether it is admitted.
    ///
    /// The sliding window is pruned first, so an address that was over its limit a minute ago is
    /// not refused forever.
    fn try_admit(
        &mut self,
        ip: IpAddr,
        max_connections: usize,
        max_handshakes_per_minute: u32,
        now: Instant,
    ) -> bool {
        let ip = admission_key(ip);
        let window = self.handshakes.entry(ip).or_default();
        while let Some(front) = window.front().copied() {
            if now.saturating_duration_since(front) >= HANDSHAKE_WINDOW {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.is_empty() {
            self.handshakes.remove(&ip);
        }
        if self.connections.get(&ip).copied().unwrap_or(0) >= max_connections {
            return false;
        }
        if !self.handshakes.contains_key(&ip) {
            if self.handshakes.len() >= MAX_ADMISSION_BUCKETS {
                self.prune_handshakes(now);
            }
            if self.handshakes.len() >= MAX_ADMISSION_BUCKETS {
                // Every tracked address still has a live window: refuse rather than forget one.
                return false;
            }
        }
        let window = self.handshakes.entry(ip).or_default();
        if window.len() >= usize::try_from(max_handshakes_per_minute).unwrap_or(usize::MAX) {
            return false;
        }
        window.push_back(now);
        *self.connections.entry(ip).or_default() += 1;
        true
    }

    /// Releases one open connection for `ip`.
    fn release_connection(&mut self, ip: IpAddr) {
        let ip = admission_key(ip);
        if let Some(count) = self.connections.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.connections.remove(&ip);
            }
        }
    }

    /// Reserves one more proven hub slot for `ip`, or reports that its allowance is spent.
    ///
    /// The reservation is **atomic**: the check and the increment happen under one lock, so two
    /// concurrent connections from one address cannot both observe `max_hubs_per_ip - 1` and both
    /// proceed. The caller must hold the returned reservation until it either becomes a proven
    /// hub or drops it.
    fn reserve_hub(&mut self, ip: IpAddr, max_hubs_per_ip: usize) -> bool {
        let ip = admission_key(ip);
        let count = self.hubs.get(&ip).copied().unwrap_or(0);
        if count >= max_hubs_per_ip {
            return false;
        }
        *self.hubs.entry(ip).or_default() += 1;
        true
    }

    /// Releases one proven hub slot for `ip`.
    fn remove_hub(&mut self, ip: IpAddr) {
        let ip = admission_key(ip);
        if let Some(count) = self.hubs.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.hubs.remove(&ip);
            }
        }
    }
}

/// One connection's share of the per-IP admission state, released on drop.
///
/// Held as a local of the connection task so it also runs when the task is dropped at
/// shutdown, which keeps the per-IP counters honest on every exit path.
///
/// With [`LeaseTracking::Untracked`] this lease owns nothing: the connection was admitted
/// without per-IP bucketing (see [`PerIpLimitsPolicy`]), so it must neither spend nor release a
/// counter. That is what keeps a relay behind a plain reverse proxy from letting one peer's
/// traffic consume another household's allowance.
struct IpLease {
    admission: Arc<Mutex<IpAdmission>>,
    ip: IpAddr,
    tracking: LeaseTracking,
}

enum LeaseTracking {
    Untracked,
    Tracked { hub: LeaseHub },
}

enum LeaseHub {
    None,
    Reserved,
    Proven,
}

impl IpLease {
    /// Proof promotes an existing reservation without charging the address again.
    fn mark_hub(&mut self) {
        if let LeaseTracking::Tracked {
            hub: LeaseHub::Reserved,
        } = self.tracking
        {
            self.tracking = LeaseTracking::Tracked {
                hub: LeaseHub::Proven,
            };
        }
    }

    /// Reserves this connection's hub slot before the challenge is issued (M1).
    ///
    /// Returns `false` when the address is already at `max_hubs_per_ip`. Reserving *before* the
    /// challenge is what makes the limit meaningful: a peer can otherwise open many connections
    /// at once, have all of them pass the pre-challenge check, and only then claim more slots
    /// than the allowance permits. An untracked lease always succeeds, because the per-IP hub
    /// allowance is not enforced for it.
    fn reserve_hub(&mut self, max_hubs_per_ip: usize) -> bool {
        let LeaseTracking::Tracked { hub } = &mut self.tracking else {
            return true;
        };
        if !matches!(hub, LeaseHub::None) {
            return true;
        }
        if !lock_admission(&self.admission).reserve_hub(self.ip, max_hubs_per_ip) {
            return false;
        }
        *hub = LeaseHub::Reserved;
        true
    }
}

impl Drop for IpLease {
    fn drop(&mut self) {
        let LeaseTracking::Tracked { hub } = &self.tracking else {
            return;
        };
        let mut admission = lock_admission(&self.admission);
        if matches!(hub, LeaseHub::Reserved | LeaseHub::Proven) {
            admission.remove_hub(self.ip);
        }
        admission.release_connection(self.ip);
    }
}

/// Locks the per-IP admission state without ever panicking.
fn lock_admission(state: &Arc<Mutex<IpAdmission>>) -> MutexGuard<'_, IpAdmission> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------------------

/// A token bucket over [`Instant`], refilled at a constant rate.
#[derive(Debug)]
struct FrameRateLimiter {
    capacity: f64,
    refill_per_second: f64,
    tokens: f64,
    last_refill: Instant,
}

impl FrameRateLimiter {
    /// Builds a full bucket allowing `max_frames_per_second` frames per second.
    fn new(max_frames_per_second: u32) -> Self {
        let capacity = f64::from(max_frames_per_second);
        Self {
            capacity,
            refill_per_second: capacity,
            tokens: capacity,
            last_refill: Instant::now(),
        }
    }

    /// Consumes one token if one is available.
    fn try_acquire(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_refill);
        self.last_refill = now;
        let refilled = elapsed.as_secs_f64() * self.refill_per_second;
        self.tokens = (self.tokens + refilled).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------------------
// Routing table
// ---------------------------------------------------------------------------------------

/// One rendezvous slot: a **proven** home hub and the clients attached to it.
#[derive(Debug)]
struct HubSlot {
    /// Monotonic id of the hub connection that owns this slot.
    ///
    /// A reconnecting hub replaces its own stale slot, so every operation that touches the
    /// table on behalf of one hub connection compares generations: a connection that has
    /// already been replaced must never mutate, forward into, or tear down its successor.
    generation: u64,
    /// The registration whose proof of possession this relay verified. Client admission tickets
    /// verify against exactly this key, and clients are told exactly this Noise public key.
    registration: VerifiedHubRegistration,
    /// Bounded queue feeding the hub's socket.
    to_hub: mpsc::Sender<Vec<u8>>,
    /// Bounded queues feeding each attached client, keyed by the relay-assigned session id.
    clients: HashMap<SessionId, mpsc::Sender<Vec<u8>>>,
    /// Aggregate cap on hub-to-client frames for this slot.
    to_client_limiter: FrameRateLimiter,
}

/// The whole mutable state of the relay: a hub id to slot map, the ticket replay caches, and
/// nothing else.
#[derive(Debug, Default)]
struct RelayState {
    hubs: HashMap<String, HubSlot>,
    /// Ticket ids already spent, keyed by hub id and **kept across that hub's reconnects**.
    ///
    /// A hub id is permanent and its Ed25519 identity key does not change when the tunnel drops,
    /// so a ticket it signed before a reconnect verifies just as well after one. Keying the
    /// cache by hub id rather than by connection is therefore what keeps a captured ticket
    /// single-use: rebuilding an empty cache on every reconnect would hand an attacker a fresh
    /// replay window every time the household's tunnel blipped.
    tickets: HashMap<String, TicketIdReplayCache>,
    next_generation: u64,
}

/// Where the upgrade callback parks the role it parsed.
type RoleSlot = Arc<Mutex<Option<RelayRole>>>;

/// Outcome of registering a hub connection.
enum HubRegistration {
    /// The claim was proven and the slot now belongs to this connection.
    Registered {
        /// The receiver feeding this hub's socket.
        from_hub: mpsc::Receiver<Vec<u8>>,
        /// The generation of the slot this connection owns.
        generation: u64,
    },
    /// The proof did not verify, the table is full, or the address is over its hub allowance.
    Refused(&'static str),
}

/// Outcome of admitting a client connection.
enum ClientRegistration {
    /// The ticket verified and a session was allocated.
    Joined {
        /// The relay-assigned routing tag.
        session_id: SessionId,
        /// The queue feeding this client's socket.
        from_client: mpsc::Receiver<Vec<u8>>,
        /// The generation of the hub slot this client is attached to.
        hub_generation: u64,
        /// The hub's Noise static public key, to tell the client.
        hub_x25519_pubkey: [u8; KEY_LEN],
        /// The hub's previous Noise static public key, if it declared one, to tell the client.
        previous_x25519_pubkey: Option<[u8; KEY_LEN]>,
        /// `SHA-256` of the device key the ticket named, to tell the hub.
        device_key_hash: [u8; KEY_LEN],
    },
    /// The client was refused before a slot was allocated.
    Refused,
}

/// What the read/write loop must do after one forwarding attempt.
enum Forward {
    /// The frame was queued for its addressee.
    Delivered,
    /// The frame named a client whose delivery could not be completed.
    CloseClient(SessionId),
    /// The frame could not be delivered because of the *sender's* own behaviour.
    CloseSelf,
    /// The frame's addressee no longer exists. Nothing is closed.
    Unroutable,
}

/// One iteration of a connection's read/write loop.
enum ConnEvent {
    /// The relay is shutting down.
    Shutdown,
    /// An inbound message arrived, the socket ended, it failed, or the idle deadline passed.
    Inbound(Result<Option<Result<Message, WsError>>, Elapsed>),
    /// An outbound envelope was queued, or every sender was dropped.
    Outbound(Option<Vec<u8>>),
}

// ---------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------

/// The byte stream a relay connection runs over: a plain TCP socket or a TLS stream.
trait RelayIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> RelayIo for T {}

/// A boxed relay transport, so one code path serves both `ws://` and `wss://`.
type BoxedIo = Box<dyn RelayIo>;

/// The WebSocket stream every relay connection uses.
type RelaySocket = WebSocketStream<BoxedIo>;

// ---------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------

/// A WebSocket rendezvous server for the Wrath end-to-end encrypted tunnel.
///
/// Create one with [`RelayServer::new`], then either drive it yourself with
/// [`RelayServer::serve`] or use [`start_relay`] for a loopback-bound instance.
pub struct RelayServer {
    config: RelayConfig,
    counters: Arc<Counters>,
    state: Mutex<RelayState>,
    admission: Arc<Mutex<IpAdmission>>,
    permits: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    next_session_id: AtomicU64,
}

impl RelayServer {
    /// Validates `config` and builds a server that has not started listening.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::Config`] if `config` has not opted in, and
    /// [`RelayError::InvalidConfig`] if any bound in `config` is unusable.
    pub fn new(config: RelayConfig) -> Result<Arc<Self>, RelayError> {
        // Fail closed before anything is allocated: a relay nobody enabled binds nothing.
        if !config.enabled {
            return Err(RelayError::Config(
                "remote relay server is disabled by default; set enabled = true or use \
                 RelayConfig::self_hosted(...) to opt in"
                    .into(),
            ));
        }
        config.validate()?;
        let (shutdown_tx, _initial_receiver) = watch::channel(false);
        Ok(Arc::new(Self {
            permits: Arc::new(Semaphore::new(config.max_connections)),
            counters: Arc::new(Counters::default()),
            state: Mutex::new(RelayState::default()),
            admission: Arc::new(Mutex::new(IpAdmission::default())),
            shutdown_tx,
            next_session_id: AtomicU64::new(FIRST_SESSION_ID),
            config,
        }))
    }

    /// Returns the bounds this server was built with.
    #[must_use]
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// Returns a snapshot of the relay's counters.
    #[must_use]
    pub fn stats(&self) -> RelayStats {
        let (hubs_registered, clients_connected) = {
            let state = self.lock_state();
            let clients = state
                .hubs
                .values()
                .map(|slot| slot.clients.len())
                .fold(0usize, usize::saturating_add);
            (state.hubs.len(), clients)
        };
        RelayStats {
            connections_open: self.counters.connections_open.load(Ordering::Relaxed),
            hubs_registered,
            clients_connected,
            frames_forwarded: self.counters.frames_forwarded.load(Ordering::Relaxed),
            bytes_forwarded: self.counters.bytes_forwarded.load(Ordering::Relaxed),
            frames_dropped: self.counters.frames_dropped.load(Ordering::Relaxed),
            frames_unroutable: self.counters.frames_unroutable.load(Ordering::Relaxed),
            connections_rejected: usize_to_u64(
                self.counters.connections_rejected.load(Ordering::Relaxed),
            ),
            connections_accepted: usize_to_u64(
                self.counters.connections_accepted.load(Ordering::Relaxed),
            ),
            tickets_rejected: self.counters.tickets_rejected.load(Ordering::Relaxed),
            hub_proofs_rejected: self.counters.hub_proofs_rejected.load(Ordering::Relaxed),
            ip_limit_rejections: self.counters.ip_limit_rejections.load(Ordering::Relaxed),
        }
    }

    /// Returns a cloneable handle that can stop this server from another task.
    #[must_use]
    pub fn shutdown_handle(&self) -> RelayShutdown {
        RelayShutdown {
            tx: self.shutdown_tx.clone(),
        }
    }

    /// Runs the per-IP admission check for one connection and returns its lease.
    ///
    /// This is the whole per-address gate, and the only place it is decided: the accept loop
    /// calls it for every accepted socket. It returns `None` when the address is over
    /// [`RelayConfig::max_connections_per_ip`] or
    /// [`RelayConfig::max_handshakes_per_ip_per_minute`], having already counted the refusal.
    ///
    /// When [`RelayConfig::enforces_per_ip_limits`] is `false` for this peer — a non-loopback
    /// cleartext connection under [`PerIpLimitsPolicy::Auto`], or
    /// [`PerIpLimitsPolicy::Disabled`] — the address is not bucketed at all: no counter is read,
    /// incremented or released, so a peer sharing a reverse proxy's address cannot spend, or be
    /// charged for, another household's allowance.
    fn admit_peer(&self, ip: IpAddr) -> Option<IpLease> {
        if !self.config.enforces_per_ip_limits(ip) {
            return Some(IpLease {
                admission: Arc::clone(&self.admission),
                ip,
                tracking: LeaseTracking::Untracked,
            });
        }
        let admitted = lock_admission(&self.admission).try_admit(
            ip,
            self.config.max_connections_per_ip,
            self.config.max_handshakes_per_ip_per_minute,
            Instant::now(),
        );
        if !admitted {
            self.count_rejected();
            bump(&self.counters.ip_limit_rejections, 1);
            tracing::debug!("relay refused a connection: per-address limit reached");
            return None;
        }
        Some(IpLease {
            admission: Arc::clone(&self.admission),
            ip,
            tracking: LeaseTracking::Tracked {
                hub: LeaseHub::None,
            },
        })
    }

    /// Accepts connections on `listener` until shutdown is signalled.
    ///
    /// The **peer address is preserved** and is the first thing every connection is judged by:
    /// an address over [`RelayConfig::max_connections_per_ip`] or
    /// [`RelayConfig::max_handshakes_per_ip_per_minute`] is refused before a global connection
    /// permit, a hub slot or a client slot is allocated. Only then is a permit taken with
    /// `try_acquire_owned`, so a peer that opens sockets and sends nothing can never make the
    /// relay queue accepts or allocate beyond `max_connections`.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::Config`] if this server was not explicitly enabled, and
    /// [`RelayError::Io`] if the listener fails repeatedly.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> Result<(), RelayError> {
        // Defence in depth: a server built some other way still refuses to accept a single
        // connection while remote relaying is off.
        if !self.config.enabled {
            return Err(RelayError::Config(
                "remote relay server is disabled by default; set enabled = true or use \
                 RelayConfig::self_hosted(...) to opt in"
                    .into(),
            ));
        }
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut consecutive_accept_errors: u32 = 0;
        let mut stopping = false;

        while !stopping {
            while tasks.try_join_next().is_some() {}

            let accepted = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    stopping = changed.is_err() || *shutdown_rx.borrow();
                    None
                }
                result = listener.accept() => Some(result),
            };

            let Some(accepted) = accepted else {
                continue;
            };

            let (stream, peer) = match accepted {
                Ok(pair) => {
                    consecutive_accept_errors = 0;
                    pair
                }
                Err(err) => {
                    consecutive_accept_errors = consecutive_accept_errors.saturating_add(1);
                    tracing::warn!(
                        consecutive = consecutive_accept_errors,
                        "relay listener accept failed"
                    );
                    if consecutive_accept_errors >= MAX_CONSECUTIVE_ACCEPT_ERRORS {
                        return Err(RelayError::Io(err));
                    }
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };

            // Per-IP admission comes first, and it is cheap: an address that is over its limits
            // costs one map lookup and the socket, nothing else.
            let Some(lease) = self.admit_peer(peer.ip()) else {
                drop(stream);
                continue;
            };

            let permit = match Arc::clone(&self.permits).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    self.count_rejected();
                    tracing::debug!("relay refused a connection: connection limit reached");
                    drop(stream);
                    continue;
                }
            };

            bump_size(&self.counters.connections_open, 1);
            let guard = ConnectionGuard(Arc::clone(&self.counters));
            let server = Arc::clone(&self);
            tasks.spawn(async move {
                let _permit: OwnedSemaphorePermit = permit;
                let _guard = guard;
                server.handle_connection(stream, lease).await;
            });
        }

        let drained = async { while tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(SHUTDOWN_GRACE, drained).await.is_err() {
            tracing::debug!("relay teardown grace period elapsed; aborting remaining connections");
        }
        tasks.shutdown().await;
        Ok(())
    }

    /// Upgrades one accepted socket and hands it to the hub or client registration path.
    async fn handle_connection(&self, stream: TcpStream, mut lease: IpLease) {
        // Nagle would add a round-trip of latency to every small relay frame.
        let _ = stream.set_nodelay(true);

        let io: BoxedIo = match self.config.tls.as_ref() {
            Some(tls) => {
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(tls));
                match tokio::time::timeout(self.config.handshake_timeout, acceptor.accept(stream))
                    .await
                {
                    Ok(Ok(tls_stream)) => Box::new(tls_stream),
                    Ok(Err(_)) => {
                        self.count_rejected();
                        tracing::debug!("relay tls handshake was refused");
                        return;
                    }
                    Err(_) => {
                        self.count_rejected();
                        tracing::debug!("relay tls handshake timed out");
                        return;
                    }
                }
            }
            None => Box::new(stream),
        };

        let role_slot: RoleSlot = Arc::new(Mutex::new(None));
        let callback_slot = Arc::clone(&role_slot);

        let callback =
            move |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
                // Everything about the request is attacker-controlled. Nothing from it is ever
                // echoed back or logged, and the path names no hub: the hub id travels inside
                // the control plane, after TLS.
                if request.uri().path() != RELAY_PATH {
                    return Err(reject_upgrade(StatusCode::NOT_FOUND, "not found"));
                }
                let Some(query) = request.uri().query() else {
                    return Err(reject_upgrade(StatusCode::BAD_REQUEST, "bad request"));
                };
                // `parse_relay_query` rejects a `hub_id` parameter outright, so a URL that
                // still carries one is refused rather than silently leaking a household
                // identifier into a request line, a proxy access log or a `Referer` header.
                let Ok(role) = parse_relay_query(query) else {
                    return Err(reject_upgrade(StatusCode::BAD_REQUEST, "bad request"));
                };
                if let Ok(mut slot) = callback_slot.lock() {
                    *slot = Some(role);
                }
                Ok(response)
            };

        let upgraded = tokio::time::timeout(
            self.config.handshake_timeout,
            tokio_tungstenite::accept_hdr_async_with_config(
                io,
                callback,
                Some(self.websocket_config()),
            ),
        )
        .await;

        let ws = match upgraded {
            Ok(Ok(ws)) => ws,
            Ok(Err(_)) => {
                self.count_rejected();
                tracing::debug!("relay websocket upgrade was refused");
                return;
            }
            Err(_) => {
                self.count_rejected();
                tracing::debug!("relay websocket upgrade timed out");
                return;
            }
        };

        let claimed = self
            .lock_optional(&role_slot)
            .and_then(|mut slot| slot.take());
        let Some(role) = claimed else {
            self.count_rejected();
            tracing::debug!("relay connection had no recorded role");
            return;
        };

        tracing::debug!(role = role.as_str(), "relay connection upgraded");

        match role {
            RelayRole::Hub => self.run_hub(ws, &mut lease).await,
            RelayRole::Client => self.run_client(ws).await,
        }
    }

    /// Runs the hub side of a rendezvous slot until the socket ends.
    ///
    /// The control handshake is [`RelayControl::HubHello`] -> [`RelayControl::HubChallenge`] ->
    /// [`RelayControl::HubRegister`] -> [`RelayControl::HubRegistered`], all inside one absolute
    /// [`RelayConfig::registration_timeout`]. Nothing the hub sends — keepalives included —
    /// extends that deadline.
    async fn run_hub(&self, mut ws: RelaySocket, lease: &mut IpLease) {
        let deadline = tokio::time::Instant::now() + self.config.registration_timeout;

        let hub_id = match read_control_frame(
            &mut ws,
            deadline,
            RELAY_TAG_HUB_KEEPALIVE,
            RELAY_HUB_PREFIX_LEN,
        )
        .await
        {
            Ok(RelayControl::HubHello { hub_id }) => hub_id,
            Ok(_) => {
                self.refuse_hub(&mut ws, REASON_PROTOCOL_VIOLATION).await;
                return;
            }
            Err(err) => {
                self.refuse_hub(&mut ws, registration_reason(&err)).await;
                return;
            }
        };
        if validate_hub_id(&hub_id).is_err() {
            self.refuse_hub(&mut ws, REASON_HUB_PROOF_FAILED).await;
            return;
        }

        // M2: an operator-configured allow-list is checked before anything is allocated. A hub
        // that is not on it is refused with the same coarse reason as a failed proof, so the list
        // cannot be probed.
        if let Some(allowed) = self.config.allowed_hub_ids.as_ref() {
            if !allowed.contains(&hub_id) {
                bump(&self.counters.hub_proofs_rejected, 1);
                tracing::debug!(role = "hub", "relay refused a hub: not on the allow-list");
                self.refuse_hub(&mut ws, REASON_HUB_PROOF_FAILED).await;
                return;
            }
        }

        // M1: the per-address hub allowance is *reserved* here, atomically and before the
        // challenge is issued, so concurrent connections from one address cannot all pass the
        // check and then claim more slots than the allowance permits. The reservation is an RAII
        // field of `IpLease`: every early return, failure and drop releases it.
        if !lease.reserve_hub(self.config.max_hubs_per_ip) {
            bump(&self.counters.ip_limit_rejections, 1);
            self.refuse_hub(&mut ws, REASON_HUB_LIMIT_FOR_IP).await;
            return;
        }

        let nonce = match random_nonce() {
            Ok(nonce) => nonce,
            Err(_) => {
                self.refuse_hub(&mut ws, REASON_HUB_PROOF_FAILED).await;
                return;
            }
        };
        if !send_control(&mut ws, &RelayControl::HubChallenge { nonce }).await {
            self.count_rejected();
            return;
        }

        let proof = match read_control_frame(
            &mut ws,
            deadline,
            RELAY_TAG_HUB_KEEPALIVE,
            RELAY_HUB_PREFIX_LEN,
        )
        .await
        {
            Ok(RelayControl::HubRegister { proof }) => proof,
            Ok(_) => {
                self.refuse_hub(&mut ws, REASON_PROTOCOL_VIOLATION).await;
                return;
            }
            Err(err) => {
                self.refuse_hub(&mut ws, registration_reason(&err)).await;
                return;
            }
        };

        // Proof of possession, verified **before** the routing table is touched at all: a failed
        // proof must never disturb an existing proven household's slot.
        let verified = match verify_hub_challenge(&nonce, &hub_id, &proof) {
            Ok(verified) => verified,
            Err(err) => {
                bump(&self.counters.hub_proofs_rejected, 1);
                tracing::debug!(error = %err, "relay refused a hub registration proof");
                self.refuse_hub(&mut ws, REASON_HUB_PROOF_FAILED).await;
                return;
            }
        };

        let registration = self.claim_hub_slot(&hub_id, verified);
        let (mut from_hub, generation) = match registration {
            HubRegistration::Registered {
                from_hub,
                generation,
            } => {
                lease.mark_hub();
                bump_size(&self.counters.connections_accepted, 1);
                (from_hub, generation)
            }
            HubRegistration::Refused(reason) => {
                self.refuse_hub(&mut ws, reason).await;
                return;
            }
        };

        if !send_control(
            &mut ws,
            &RelayControl::HubRegistered {
                hub_id: hub_id.clone(),
                key_epoch: proof.key_epoch,
            },
        )
        .await
        {
            self.remove_hub(&hub_id, generation);
            close_quietly(&mut ws).await;
            return;
        }

        let mut limiter = FrameRateLimiter::new(self.config.max_frames_per_second);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut deadline = tokio::time::Instant::now() + self.config.idle_timeout;

        loop {
            let event = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    let _ = changed;
                    ConnEvent::Shutdown
                }
                inbound = tokio::time::timeout_at(deadline, ws.next()) => ConnEvent::Inbound(inbound),
                outbound = from_hub.recv() => ConnEvent::Outbound(outbound),
            };

            match event {
                ConnEvent::Shutdown => break,
                ConnEvent::Outbound(Some(bytes)) => {
                    if !send_bounded(&mut ws, Message::binary(bytes)).await {
                        break;
                    }
                }
                ConnEvent::Outbound(None) => break,
                ConnEvent::Inbound(Err(_)) => {
                    tracing::debug!(role = "hub", "relay connection idle timeout");
                    break;
                }
                ConnEvent::Inbound(Ok(None)) => break,
                ConnEvent::Inbound(Ok(Some(Err(_)))) => {
                    tracing::debug!(role = "hub", "relay connection read failed");
                    break;
                }
                ConnEvent::Inbound(Ok(Some(Ok(message)))) => match message {
                    Message::Binary(bytes) => {
                        if is_relay_control_frame(&bytes) {
                            match RelayControl::decode(&bytes) {
                                Ok(RelayControl::Evict { session_id, reason }) => {
                                    // The hub is the household's own policy point: it may end
                                    // one session immediately, and the slot is freed at once
                                    // rather than at the next idle deadline.
                                    self.evict_client(&hub_id, generation, session_id, &reason);
                                    continue;
                                }
                                Ok(_) | Err(_) => {
                                    tracing::debug!(
                                        role = "hub",
                                        "relay closed a hub: unexpected control frame"
                                    );
                                    break;
                                }
                            }
                        }
                        if bytes.first() == Some(&RELAY_TAG_HUB_KEEPALIVE) {
                            if bytes.len() != RELAY_HUB_PREFIX_LEN {
                                tracing::debug!(
                                    role = "hub",
                                    "relay closed a hub: malformed keepalive"
                                );
                                break;
                            }
                            // A *proven, registered* hub is exempt from
                            // `KEEPALIVE_IDLE_MULTIPLIER`: its slot is already paid for by an
                            // identity-key proof, the allow-list and `max_hubs`, and a household
                            // tunnel is legitimately silent for hours. Keepalives therefore keep
                            // it alive for as long as it holds the slot.
                            deadline = tokio::time::Instant::now() + self.config.idle_timeout;
                            continue;
                        }
                        if !pace_hub_frame(&mut limiter).await {
                            self.count_dropped();
                            tracing::debug!(
                                role = "hub",
                                "relay closed a hub: pacing budget exhausted"
                            );
                            break;
                        }
                        match self
                            .forward_hub_to_client(&hub_id, generation, &bytes)
                            .await
                        {
                            Forward::Delivered => {
                                // Only a frame that actually reached its addressee counts as
                                // data traffic. A frame naming a session that no longer exists —
                                // or one whose delivery failed — proves nothing about the hub
                                // being alive, so it must not reset the idle deadline.
                                deadline =
                                    tokio::time::Instant::now() + self.config.idle_timeout;
                            }
                            Forward::Unroutable => {}
                            Forward::CloseClient(session_id) => {
                                self.detach_client(&hub_id, generation, session_id);
                            }
                            Forward::CloseSelf => {
                                tracing::debug!(
                                    role = "hub",
                                    "relay closed a hub: undeliverable frame"
                                );
                                break;
                            }
                        }
                    }
                    Message::Close(_) => break,
                    Message::Text(_)
                    | Message::Ping(_)
                    | Message::Pong(_)
                    | Message::Frame(_) => {
                        continue;
                    }
                },
            }
        }

        self.remove_hub(&hub_id, generation);
        close_quietly(&mut ws).await;
    }

    /// Claims a routing slot for a hub whose proof of possession has already been verified.
    ///
    /// A reconnecting hub that proves the **same** hub id is replacing its own stale
    /// connection: the proof binds the hub id to the Ed25519 key that signed the challenge, so a
    /// slot keyed by that id can only ever have been proven by the same household. A *new* hub
    /// id is refused when the table is full — an active proven hub is never evicted to make
    /// room.
    ///
    /// The hub's ticket replay cache is **not** rebuilt: it lives in [`RelayState::tickets`],
    /// keyed by hub id, so a ticket spent before this reconnect is still refused after it.
    fn claim_hub_slot(
        &self,
        hub_id: &str,
        registration: VerifiedHubRegistration,
    ) -> HubRegistration {
        let mut state = self.lock_state();
        // L8: a reconnecting hub may never present an *older* key generation than the one this
        // relay already recorded for it. The epoch is inside the hub's signed registration, so a
        // rollback could only come from a stale or replayed proof — and honouring one would let a
        // captured registration point clients at a retired Noise key.
        if let Some(existing) = state.hubs.get(hub_id) {
            if registration.key_epoch() < existing.registration.key_epoch() {
                tracing::debug!(role = "hub", "relay refused a hub: stale key epoch");
                return HubRegistration::Refused(REASON_STALE_KEY_EPOCH);
            }
        }
        let replaced = state.hubs.remove(hub_id);
        if replaced.is_none() && state.hubs.len() >= self.config.max_hubs {
            tracing::debug!(role = "hub", "relay refused a hub: slot table full");
            return HubRegistration::Refused(REASON_RELAY_AT_CAPACITY);
        }
        if !self.reserve_ticket_cache(&mut state, hub_id) {
            tracing::debug!(role = "hub", "relay refused a hub: ticket replay table full");
            return HubRegistration::Refused(REASON_RELAY_AT_CAPACITY);
        }

        // A replaced hub's clients are told the hub went away, and dropping the old slot closes
        // the stale hub connection.
        if let Some(old) = replaced {
            let notice = RelayToClient::Error {
                reason: REASON_HUB_DISCONNECTED.to_string(),
            }
            .encode();
            for sender in old.clients.values() {
                let _ = sender.try_send(notice.clone());
            }
        }

        let generation = state.next_generation.saturating_add(1);
        state.next_generation = generation;
        let (to_hub, from_hub) = mpsc::channel(self.config.outbound_queue);
        state.hubs.insert(
            hub_id.to_string(),
            HubSlot {
                generation,
                registration,
                to_hub,
                clients: HashMap::new(),
                to_client_limiter: FrameRateLimiter::new(self.config.max_frames_per_second),
            },
        );
        HubRegistration::Registered {
            from_hub,
            generation,
        }
    }

    /// Makes sure `hub_id` has a ticket replay cache, keeping any it already had.
    ///
    /// The map is bounded: every cache is pruned of expired ticket ids first, then caches whose
    /// hub holds no slot are dropped, and if the table is still at its ceiling the registration
    /// is refused rather than a live household's replay window being forgotten — the same
    /// fail-closed rule the cache itself and the per-IP admission table follow.
    fn reserve_ticket_cache(&self, state: &mut RelayState, hub_id: &str) -> bool {
        if state.tickets.contains_key(hub_id) {
            return true;
        }
        let now_unix = unix_now();
        for cache in state.tickets.values_mut() {
            cache.prune(now_unix);
        }
        let ceiling = self
            .config
            .max_hubs
            .saturating_add(MAX_RETIRED_TICKET_CACHES);
        if state.tickets.len() >= ceiling {
            let RelayState { hubs, tickets, .. } = state;
            tickets.retain(|id, _| hubs.contains_key(id));
        }
        if state.tickets.len() >= ceiling {
            return false;
        }
        state.tickets.insert(
            hub_id.to_string(),
            TicketIdReplayCache::with_capacity(TICKET_REPLAY_CACHE_CAPACITY),
        );
        true
    }

    /// Runs the client side of a rendezvous slot until the socket ends.
    async fn run_client(&self, mut ws: RelaySocket) {
        let deadline = tokio::time::Instant::now() + self.config.registration_timeout;

        let (hub_id, ticket) = match read_control_frame(
            &mut ws,
            deadline,
            RELAY_TAG_CLIENT_KEEPALIVE,
            RELAY_CLIENT_PREFIX_LEN,
        )
        .await
        {
            Ok(RelayControl::ClientHello { hub_id, ticket }) => (hub_id, ticket),
            Ok(_) => {
                self.reject_client(&mut ws, REASON_PROTOCOL_VIOLATION).await;
                return;
            }
            Err(err) => {
                self.reject_client(&mut ws, registration_reason(&err)).await;
                return;
            }
        };

        let now_unix = unix_now();
        let ClientRegistration::Joined {
            session_id,
            mut from_client,
            hub_generation,
            hub_x25519_pubkey,
            previous_x25519_pubkey,
            device_key_hash,
        } = self.admit_client(&hub_id, &ticket, now_unix)
        else {
            bump(&self.counters.tickets_rejected, 1);
            self.reject_client(&mut ws, REASON_CLIENT_REJECTED).await;
            return;
        };

        // The client is told which hub it reached and which Noise static the relay believes
        // that hub has, plus the previous generation the hub itself declared. All of it is
        // **untrusted**: the client compares it with the key it pinned from its invite and
        // refuses the connection if neither matches.
        let admitted = RelayControl::ClientAdmitted {
            session_id,
            hub_id: hub_id.clone(),
            hub_x25519_pubkey,
            previous_x25519_pubkey,
        };
        if !send_control(&mut ws, &admitted).await {
            self.remove_client(&hub_id, hub_generation, session_id);
            close_quietly(&mut ws).await;
            return;
        }

        if !self.notify_hub(
            &hub_id,
            hub_generation,
            &RelayControl::ClientJoined {
                session_id,
                device_key_hash,
            },
        ) {
            // The hub could not be told a client joined, so the rendezvous can never complete.
            // Undo the admission rather than leaving a client attached to a hub that does not
            // know it exists.
            self.remove_client(&hub_id, hub_generation, session_id);
            self.reject_client(&mut ws, REASON_CLIENT_REJECTED).await;
            return;
        }
        bump_size(&self.counters.connections_accepted, 1);

        let mut limiter = FrameRateLimiter::new(self.config.max_frames_per_second);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut deadline = tokio::time::Instant::now() + self.config.idle_timeout;
        let mut last_data_at = tokio::time::Instant::now();

        loop {
            let event = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    let _ = changed;
                    ConnEvent::Shutdown
                }
                inbound = tokio::time::timeout_at(deadline, ws.next()) => ConnEvent::Inbound(inbound),
                outbound = from_client.recv() => ConnEvent::Outbound(outbound),
            };

            match event {
                ConnEvent::Shutdown => break,
                ConnEvent::Outbound(Some(bytes)) => {
                    if !send_bounded(&mut ws, Message::binary(bytes)).await {
                        break;
                    }
                }
                ConnEvent::Outbound(None) => break,
                ConnEvent::Inbound(Err(_)) => {
                    tracing::debug!(role = "client", "relay connection idle timeout");
                    break;
                }
                ConnEvent::Inbound(Ok(None)) => break,
                ConnEvent::Inbound(Ok(Some(Err(_)))) => {
                    tracing::debug!(role = "client", "relay connection read failed");
                    break;
                }
                ConnEvent::Inbound(Ok(Some(Ok(message)))) => match message {
                    Message::Binary(bytes) => {
                        // An admitted client has no control plane left: a control frame from it
                        // is a protocol violation, not a notice to act on.
                        if is_relay_control_frame(&bytes) {
                            tracing::debug!(
                                role = "client",
                                "relay closed a client: control frame after admission"
                            );
                            break;
                        }
                        if bytes.first() == Some(&RELAY_TAG_CLIENT_KEEPALIVE) {
                            if bytes.len() != RELAY_CLIENT_PREFIX_LEN {
                                tracing::debug!(
                                    role = "client",
                                    "relay closed a client: malformed keepalive"
                                );
                                break;
                            }
                            // L1: a one-byte keepalive may only extend the idle deadline while
                            // the connection is inside its bounded keepalive budget. A client
                            // that never sends a real frame therefore cannot hold a hub slot
                            // forever.
                            if keepalive_may_extend(
                                last_data_at,
                                self.config.idle_timeout,
                            ) {
                                deadline =
                                    tokio::time::Instant::now() + self.config.idle_timeout;
                            }
                            continue;
                        }
                        last_data_at = tokio::time::Instant::now();
                        deadline = last_data_at + self.config.idle_timeout;
                        if !limiter.try_acquire() {
                            self.count_dropped();
                            tracing::debug!(role = "client", "relay closed an over-rate client");
                            break;
                        }
                        match self.forward_client_to_hub(
                            &hub_id,
                            hub_generation,
                            session_id,
                            Vec::from(bytes),
                        ) {
                            Forward::Delivered | Forward::Unroutable => {}
                            Forward::CloseClient(_) | Forward::CloseSelf => {
                                tracing::debug!(
                                    role = "client",
                                    "relay closed a client: undeliverable frame"
                                );
                                break;
                            }
                        }
                    }
                    Message::Close(_) => break,
                    Message::Text(_)
                    | Message::Ping(_)
                    | Message::Pong(_)
                    | Message::Frame(_) => {
                        continue;
                    }
                },
            }
        }

        self.remove_client(&hub_id, hub_generation, session_id);
        close_quietly(&mut ws).await;
    }

    /// Verifies a client's admission ticket and, only then, allocates it a session.
    ///
    /// The order is the security argument. First the hub slot is found and its registration
    /// cloned out, so the signature check runs without holding the routing-table lock — a peer
    /// spamming invalid tickets cannot serialise every other connection behind its own
    /// verifications. Then the ticket is verified against the **registered** hub's key and the
    /// relay's own clock, then the ticket id is spent in that hub id's replay cache — which
    /// outlives any single hub connection, so a reconnect does not reopen the replay window —
    /// and only after all of that is a `max_clients_per_hub` slot taken.
    fn admit_client(
        &self,
        hub_id: &str,
        ticket: &ClientAdmissionTicket,
        now_unix: i64,
    ) -> ClientRegistration {
        let (registration, generation) = {
            let state = self.lock_state();
            match state.hubs.get(hub_id) {
                Some(slot) => (slot.registration.clone(), slot.generation),
                None => {
                    tracing::debug!(role = "client", "relay refused a client: no proven hub");
                    return ClientRegistration::Refused;
                }
            }
        };

        let verified = match verify_client_ticket(ticket, &registration, now_unix) {
            Ok(verified) => verified,
            Err(err) => {
                tracing::debug!(error = %err, "relay refused a client admission ticket");
                return ClientRegistration::Refused;
            }
        };

        let mut guard = self.lock_state();
        let state = &mut *guard;
        match state.hubs.get(hub_id) {
            Some(slot) if slot.generation == generation => {}
            _ => {
                // Either the slot is gone or the hub reconnected between the lookup and now. The
                // ticket was issued for the previous connection's registration, so it is refused
                // rather than honoured against a slot that has not been told about it.
                return ClientRegistration::Refused;
            }
        }
        // The replay cache is keyed by hub id, not by connection: a ticket spent before the hub
        // reconnected is still spent afterwards.
        let Some(tickets) = state.tickets.get_mut(hub_id) else {
            // Unreachable: `claim_hub_slot` creates the cache before the slot exists.
            tracing::debug!(role = "client", "relay refused a client: no replay cache");
            return ClientRegistration::Refused;
        };
        if tickets
            .admit(verified.ticket_id(), verified.expires_at_unix(), now_unix)
            .is_err()
        {
            tracing::debug!(role = "client", "relay refused a replayed admission ticket");
            return ClientRegistration::Refused;
        }
        let Some(slot) = state.hubs.get_mut(hub_id) else {
            return ClientRegistration::Refused;
        };
        if slot.clients.len() >= self.config.max_clients_per_hub {
            tracing::debug!(role = "client", "relay refused a client: hub at its client limit");
            return ClientRegistration::Refused;
        }
        let Ok(raw) = self.allocate_session_id() else {
            return ClientRegistration::Refused;
        };
        let session_id = SessionId::new(raw);
        let (to_client, from_client) = mpsc::channel(self.config.outbound_queue);
        slot.clients.insert(session_id, to_client);
        ClientRegistration::Joined {
            session_id,
            from_client,
            hub_generation: generation,
            hub_x25519_pubkey: registration.x25519_public_key(),
            previous_x25519_pubkey: registration.previous_x25519_pubkey(),
            device_key_hash: verified.device_key_hash(),
        }
    }

    /// Routes one hub-to-relay message to the client it names.
    ///
    /// The opaque payload is copied verbatim into a [`RelayToClient::Frame`] envelope; this
    /// function never looks inside it. The slot-wide rate cap **paces** rather than refuses: a
    /// hub frame has already been read, and severing the hub would disconnect every client of
    /// the slot.
    async fn forward_hub_to_client(&self, hub_id: &str, generation: u64, message: &[u8]) -> Forward {
        let Ok((session_id, opaque)) = decode_hub_to_client(message) else {
            self.count_dropped();
            return Forward::CloseSelf;
        };
        let frame_len = opaque.len();
        let encoded = RelayToClient::Frame { frame: opaque }.encode();
        if encoded.len() > MAX_RELAY_MESSAGE_BYTES {
            self.count_dropped();
            return Forward::CloseSelf;
        }

        let mut pending = Some(encoded);
        let give_up = Instant::now() + HUB_PACING_BUDGET;
        loop {
            let attempt = {
                let mut state = self.lock_state();
                let Some(slot) = state.hubs.get_mut(hub_id) else {
                    self.count_dropped();
                    return Forward::CloseSelf;
                };
                if slot.generation != generation {
                    // This hub connection has been replaced by its own reconnect; it must not
                    // write into its successor's clients.
                    self.count_dropped();
                    return Forward::CloseSelf;
                }
                let Some(sender) = slot.clients.get(&session_id) else {
                    self.count_unroutable();
                    return Forward::Unroutable;
                };
                if !slot.to_client_limiter.try_acquire() {
                    None
                } else {
                    let payload = pending.take().unwrap_or_default();
                    Some(match sender.try_send(payload) {
                        Ok(()) => {
                            self.count_forwarded(frame_len);
                            Forward::Delivered
                        }
                        Err(TrySendError::Full(_)) => {
                            self.count_dropped();
                            Forward::CloseClient(session_id)
                        }
                        Err(TrySendError::Closed(_)) => {
                            self.count_unroutable();
                            Forward::Unroutable
                        }
                    })
                }
            };

            if let Some(outcome) = attempt {
                return outcome;
            }
            if Instant::now() >= give_up {
                self.count_dropped();
                return Forward::CloseSelf;
            }
            tokio::time::sleep(PACING_TICK).await;
        }
    }

    /// Routes one opaque client frame to the hub.
    fn forward_client_to_hub(
        &self,
        hub_id: &str,
        generation: u64,
        session_id: SessionId,
        frame: Vec<u8>,
    ) -> Forward {
        if frame.len() > MAX_SEALED_FRAME_BYTES {
            self.count_dropped();
            return Forward::CloseSelf;
        }
        let frame_len = frame.len();
        let encoded = RelayToHub::Frame { session_id, frame }.encode();
        if encoded.len() > MAX_RELAY_MESSAGE_BYTES {
            self.count_dropped();
            return Forward::CloseSelf;
        }

        let state = self.lock_state();
        let Some(slot) = state.hubs.get(hub_id) else {
            self.count_dropped();
            return Forward::CloseSelf;
        };
        if slot.generation != generation {
            self.count_dropped();
            return Forward::CloseSelf;
        }
        match slot.to_hub.try_send(encoded) {
            Ok(()) => {
                self.count_forwarded(frame_len);
                Forward::Delivered
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                self.count_dropped();
                Forward::CloseSelf
            }
        }
    }

    /// Removes this connection's hub slot, if it still owns it, and tells its clients.
    fn remove_hub(&self, hub_id: &str, generation: u64) {
        let removed = {
            let mut state = self.lock_state();
            match state.hubs.get(hub_id) {
                Some(slot) if slot.generation == generation => state.hubs.remove(hub_id),
                _ => None,
            }
        };
        let Some(slot) = removed else {
            return;
        };
        let notice = RelayToClient::Error {
            reason: REASON_HUB_DISCONNECTED.to_string(),
        }
        .encode();
        for sender in slot.clients.values() {
            let _ = sender.try_send(notice.clone());
        }
        // Dropping `slot` drops every client sender, which closes each client's outbound
        // channel. Each client task drains the queued notice and then exits.
    }

    /// Detaches one client whose delivery failed, and tells the hub.
    fn detach_client(&self, hub_id: &str, generation: u64, session_id: SessionId) {
        let sender = {
            let mut state = self.lock_state();
            let Some(slot) = state.hubs.get_mut(hub_id) else {
                return;
            };
            if slot.generation != generation {
                return;
            }
            let Some(sender) = slot.clients.remove(&session_id) else {
                return;
            };
            sender
        };
        drop(sender);
        tracing::debug!(role = "client", "relay closed a client: frame undeliverable");
        let _ = self.notify_hub(
            hub_id,
            generation,
            &RelayControl::ClientLeft { session_id },
        );
    }

    /// Evicts one session at the hub's request, freeing its slot immediately.
    ///
    /// The client is told why with a best-effort [`RelayControl::Evicted`]; dropping its sender
    /// is what closes its WebSocket, and the client's own task drains the notice before it
    /// exits. The slot is freed here, not at the next idle deadline.
    fn evict_client(&self, hub_id: &str, generation: u64, session_id: SessionId, reason: &str) {
        let sender = {
            let mut state = self.lock_state();
            let Some(slot) = state.hubs.get_mut(hub_id) else {
                return;
            };
            if slot.generation != generation {
                return;
            }
            let Some(sender) = slot.clients.remove(&session_id) else {
                // Already gone: the client's own task removed it and told the hub.
                return;
            };
            sender
        };
        let evicted = RelayControl::Evicted {
            session_id,
            reason: reason.to_string(),
        };
        if let Ok(encoded) = evicted.encode() {
            let _ = sender.try_send(encoded);
        }
        drop(sender);
        tracing::debug!(role = "client", "relay evicted a client at the hub's request");
    }

    /// Detaches one client from its slot and tells the hub, if the slot still exists.
    fn remove_client(&self, hub_id: &str, generation: u64, session_id: SessionId) {
        let removed = {
            let mut state = self.lock_state();
            let Some(slot) = state.hubs.get_mut(hub_id) else {
                return;
            };
            if slot.generation != generation {
                return;
            }
            slot.clients.remove(&session_id).is_some()
        };
        if removed {
            let _ = self.notify_hub(
                hub_id,
                generation,
                &RelayControl::ClientLeft { session_id },
            );
        }
    }

    /// Offers one control notice to a hub without ever waiting for room in its queue.
    ///
    /// Returns `false` when the notice could not be queued at all, which for a
    /// [`RelayControl::ClientJoined`] means the rendezvous can never complete.
    fn notify_hub(&self, hub_id: &str, generation: u64, notice: &RelayControl) -> bool {
        let Ok(encoded) = notice.encode() else {
            return false;
        };
        if encoded.len() > MAX_RELAY_CONTROL_BYTES {
            return false;
        }
        let sender = {
            let state = self.lock_state();
            match state.hubs.get(hub_id) {
                Some(slot) if slot.generation == generation => Some(slot.to_hub.clone()),
                _ => None,
            }
        };
        let Some(sender) = sender else {
            return false;
        };
        if sender.try_send(encoded).is_err() {
            tracing::debug!(role = "hub", "relay could not deliver a control notice");
            return false;
        }
        true
    }

    /// Sends a control frame to a hub and closes it, without touching any slot.
    async fn refuse_hub(&self, ws: &mut RelaySocket, reason: &str) {
        self.count_rejected();
        let _ = send_control(
            ws,
            &RelayControl::Error {
                reason: reason.to_string(),
            },
        )
        .await;
        close_quietly(ws).await;
    }

    /// Sends a rejection to a client and closes it, without allocating anything.
    async fn reject_client(&self, ws: &mut RelaySocket, reason: &str) {
        self.count_rejected();
        let _ = send_control(
            ws,
            &RelayControl::ClientRejected {
                reason: reason.to_string(),
            },
        )
        .await;
        close_quietly(ws).await;
    }

    /// Allocates the next routing tag.
    ///
    /// Tags come from one process-wide monotonic counter, so a tag is never reused even after a
    /// hub id is re-registered. That is what stops a stale routing tag from aliasing a new
    /// client.
    fn allocate_session_id(&self) -> Result<u64, RelayError> {
        self.next_session_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| {
                RelayError::ResourceExhausted("relay session id space exhausted".to_string())
            })
    }

    /// Builds the tungstenite configuration that enforces `max_frame_bytes`.
    fn websocket_config(&self) -> WebSocketConfig {
        let buffer = self
            .config
            .max_frame_bytes
            .clamp(MIN_WS_BUFFER, MAX_WS_BUFFER);
        let max_write_buffer_size = buffer
            .saturating_add(MAX_RELAY_MESSAGE_BYTES)
            .saturating_add(1);
        WebSocketConfig::default()
            .read_buffer_size(buffer)
            .write_buffer_size(buffer)
            .max_write_buffer_size(max_write_buffer_size)
            .max_message_size(Some(self.config.max_frame_bytes))
            .max_frame_size(Some(self.config.max_frame_bytes))
            .accept_unmasked_frames(false)
    }

    /// Locks the routing table.
    fn lock_state(&self) -> MutexGuard<'_, RelayState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Locks an optional shared cell, treating poisoning as "nothing was recorded".
    fn lock_optional<'a, T>(
        &self,
        cell: &'a Mutex<Option<T>>,
    ) -> Option<MutexGuard<'a, Option<T>>> {
        cell.lock().ok()
    }

    fn count_forwarded(&self, frame_len: usize) {
        bump(&self.counters.frames_forwarded, 1);
        bump(&self.counters.bytes_forwarded, usize_to_u64(frame_len));
    }

    fn count_dropped(&self) {
        bump(&self.counters.frames_dropped, 1);
    }

    fn count_unroutable(&self) {
        bump(&self.counters.frames_unroutable, 1);
    }

    fn count_rejected(&self) {
        bump_size(&self.counters.connections_rejected, 1);
    }
}

/// Widens a byte count to `u64` without ever truncating.
fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Returns the current Unix time in seconds, saturating rather than panicking.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Draws a 32-byte nonce from the OS CSPRNG.
///
/// Randomness is the one resource whose absence must fail loudly: a short or repeated nonce
/// would let a hub registration be replayed, so a failure is an error and never worked around.
fn random_nonce() -> Result<[u8; KEY_LEN], RelayError> {
    let mut nonce = [0u8; KEY_LEN];
    getrandom::fill(&mut nonce).map_err(|err| {
        RelayError::ResourceExhausted(format!("operating system randomness unavailable: {err}"))
    })?;
    Ok(nonce)
}

/// Maps a registration-phase failure to a coarse reason for the peer.
fn registration_reason(err: &RelayError) -> &'static str {
    match err {
        RelayError::Timeout(_) => REASON_REGISTRATION_TIMEOUT,
        _ => REASON_PROTOCOL_VIOLATION,
    }
}

/// Builds the plain-text response sent when an upgrade is refused.
///
/// The body is a fixed literal chosen by the relay. No byte of the request is echoed back.
fn reject_upgrade(status: StatusCode, body: &'static str) -> ErrorResponse {
    let mut response = ErrorResponse::new(Some(body.to_string()));
    *response.status_mut() = status;
    response
}

/// Sends a close frame, bounded so a peer that stopped reading cannot wedge the task.
async fn close_quietly(ws: &mut RelaySocket) {
    let _ = tokio::time::timeout(CLOSE_GRACE, ws.close(None)).await;
}

/// Writes one message, bounded by [`SEND_TIMEOUT`].
async fn send_bounded(ws: &mut RelaySocket, message: Message) -> bool {
    tokio::time::timeout(SEND_TIMEOUT, ws.send(message))
        .await
        .is_ok_and(|result| result.is_ok())
}

/// Encodes and writes one control frame, bounded by [`SEND_TIMEOUT`].
async fn send_control(ws: &mut RelaySocket, control: &RelayControl) -> bool {
    let Ok(encoded) = control.encode() else {
        return false;
    };
    send_bounded(ws, Message::binary(encoded)).await
}

/// Reads the next relay control frame, under one **absolute** deadline.
///
/// The deadline is computed by the caller and never extended here: a keepalive, a ping, a pong
/// or a text frame is consumed and the loop keeps the same deadline. That is what stops a peer
/// from holding a registration or admission slot open forever with one-byte keepalives.
async fn read_control_frame(
    ws: &mut RelaySocket,
    deadline: tokio::time::Instant,
    keepalive_tag: u8,
    keepalive_len: usize,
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
                    "peer closed before the control handshake completed".to_string(),
                ))
            }
            Some(Err(err)) => return Err(RelayError::websocket(err)),
            Some(Ok(Message::Binary(bytes))) => {
                if bytes.first() == Some(&keepalive_tag) {
                    if bytes.len() != keepalive_len {
                        return Err(RelayError::InvalidFrame(
                            "malformed relay keepalive".to_string(),
                        ));
                    }
                    // Consumed, and deliberately *not* an extension of the deadline.
                    continue;
                }
                if !is_relay_control_frame(&bytes) {
                    return Err(RelayError::InvalidFrame(
                        "expected a relay control frame".to_string(),
                    ));
                }
                return RelayControl::decode(&bytes);
            }
            // Text, ping and pong carry no control data. Tungstenite answers pings itself.
            Some(Ok(Message::Text(_)))
            | Some(Ok(Message::Ping(_)))
            | Some(Ok(Message::Pong(_)))
            | Some(Ok(Message::Frame(_))) => continue,
        }
    }
}

/// Whether a relay-level keepalive may still extend this **client** session's idle deadline.
///
/// The budget is [`KEEPALIVE_IDLE_MULTIPLIER`] idle timeouts measured from the last real data
/// frame, so keepalives alone can never keep a client session — and the hub slot it holds —
/// alive without bound. Registered proven hubs are exempt and never call this.
fn keepalive_may_extend(last_data_at: tokio::time::Instant, idle_timeout: Duration) -> bool {
    let budget = idle_timeout.saturating_mul(KEEPALIVE_IDLE_MULTIPLIER);
    tokio::time::Instant::now().saturating_duration_since(last_data_at) <= budget
}

/// Waits for a rate token for one hub frame, pacing instead of refusing.
async fn pace_hub_frame(limiter: &mut FrameRateLimiter) -> bool {
    let give_up = Instant::now() + HUB_PACING_BUDGET;
    loop {
        if limiter.try_acquire() {
            return true;
        }
        if Instant::now() >= give_up {
            return false;
        }
        tokio::time::sleep(PACING_TICK).await;
    }
}

// ---------------------------------------------------------------------------------------
// Shutdown and embedding
// ---------------------------------------------------------------------------------------

/// A cloneable handle that stops a running [`RelayServer`].
#[derive(Clone)]
pub struct RelayShutdown {
    tx: watch::Sender<bool>,
}

impl RelayShutdown {
    /// Signals every task of the associated server to stop.
    pub fn shutdown(&self) {
        let _ = self.tx.send_replace(true);
    }
}

/// A relay bound to a loopback port, for tests and for embedding a relay in-process.
pub struct RunningRelay {
    /// The loopback address the relay is listening on.
    pub addr: SocketAddr,
    /// The running server, for reading [`RelayServer::stats`] or [`RelayServer::config`].
    pub server: Arc<RelayServer>,
    /// Handle that stops the relay.
    pub shutdown: RelayShutdown,
    serve_task: tokio::task::JoinHandle<Result<(), RelayError>>,
}

impl RunningRelay {
    /// Signals shutdown and waits for the serve task to finish tearing connections down.
    pub async fn shutdown(self) {
        self.shutdown.shutdown();
        match self.serve_task.await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => tracing::warn!("relay stopped after a fatal listener error"),
            Err(_) => tracing::warn!("relay serve task was cancelled"),
        }
    }
}

/// Binds `127.0.0.1:0` and starts serving in a background task.
///
/// Loopback-only on purpose: this helper exists for tests and for embedding a relay inside the
/// same process. A reachable deployment must be started by its operator with
/// [`RelayServer::serve`] on a listener they control.
///
/// **Opt-in only:** a [`RelayConfig`] whose [`RelayConfig::enabled`] is `false` — the default —
/// is refused before the socket is bound.
///
/// # Errors
///
/// Returns [`RelayError::Config`] when the relay has not been enabled,
/// [`RelayError::InvalidConfig`] for an unusable config, or [`RelayError::Io`] if the loopback
/// bind fails.
pub async fn start_relay(config: RelayConfig) -> Result<RunningRelay, RelayError> {
    // Fail closed before the bind, so a disabled relay never opens a listener at all.
    if !config.enabled {
        return Err(RelayError::Config(
            "remote relay server is disabled by default; set enabled = true or use \
             RelayConfig::self_hosted(...) to opt in"
                .into(),
        ));
    }
    let server = RelayServer::new(config)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let shutdown = server.shutdown_handle();
    let serve_server = Arc::clone(&server);
    let serve_task = tokio::spawn(async move { serve_server.serve(listener).await });
    Ok(RunningRelay {
        addr,
        server,
        shutdown,
        serve_task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        sign_hub_challenge, ClientAdmissionTicket, DeviceKeypair, HubKeypair, HubRegistrationProof,
    };
    use crate::wire::{
        build_relay_url, encode_client_keepalive, encode_hub_keepalive, encode_hub_to_client,
    };
    use chrono::Duration as ChronoDuration;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::MaybeTlsStream;

    /// How long a positive read may wait before a test declares failure.
    const READ_WAIT: Duration = Duration::from_millis(1500);

    /// How long a negative read waits before concluding that nothing will arrive.
    const SILENCE_WAIT: Duration = Duration::from_millis(250);

    type TestSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

    /// The default bounds **with the opt-in taken**: a test that deliberately exercises an
    /// enabled relay has to say so, exactly as an operator does.
    fn enabled_default() -> RelayConfig {
        RelayConfig {
            enabled: true,
            ..RelayConfig::default()
        }
    }

    fn fast_config() -> RelayConfig {
        RelayConfig {
            registration_timeout: Duration::from_millis(600),
            idle_timeout: Duration::from_secs(30),
            ..enabled_default()
        }
    }

    async fn connect_role(addr: SocketAddr, role: RelayRole) -> Result<TestSocket, RelayError> {
        let base = format!("ws://{addr}");
        let url = build_relay_url(&base, role, true)?;
        let (ws, _response) = connect_async(url).await?;
        Ok(ws)
    }

    async fn try_next_binary(ws: &mut TestSocket, wait: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, ws.next()).await {
                Err(_) | Ok(None) | Ok(Some(Err(_))) => return None,
                Ok(Some(Ok(Message::Binary(bytes)))) => return Some(Vec::from(bytes)),
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    async fn next_control(ws: &mut TestSocket) -> Result<RelayControl, RelayError> {
        let bytes = try_next_binary(ws, READ_WAIT)
            .await
            .ok_or_else(|| RelayError::Timeout("no relay message arrived".to_string()))?;
        RelayControl::decode(&bytes)
    }

    async fn next_control_within(
        ws: &mut TestSocket,
        wait: Duration,
    ) -> Result<RelayControl, RelayError> {
        let bytes = try_next_binary(ws, wait)
            .await
            .ok_or_else(|| RelayError::Timeout("no relay message arrived".to_string()))?;
        RelayControl::decode(&bytes)
    }

    async fn send_control_frame(ws: &mut TestSocket, control: &RelayControl) {
        let encoded = control.encode().expect("control frame encodes");
        ws.send(Message::binary(encoded)).await.expect("send");
        ws.flush().await.expect("flush");
    }

    async fn wait_for_close(ws: &mut TestSocket, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, ws.next()).await {
                Err(_) => return false,
                Ok(None) | Ok(Some(Err(_))) => return true,
                Ok(Some(Ok(Message::Close(_)))) => return true,
                Ok(Some(Ok(_))) => {}
            }
        }
    }

    /// Registers a hub and returns its socket plus the keypair the relay now trusts.
    async fn register_hub(
        addr: SocketAddr,
        keypair: &HubKeypair,
    ) -> Result<TestSocket, RelayError> {
        let mut ws = connect_role(addr, RelayRole::Hub).await?;
        send_control_frame(
            &mut ws,
            &RelayControl::HubHello {
                hub_id: keypair.hub_id().to_string(),
            },
        )
        .await;
        let nonce = match next_control(&mut ws).await? {
            RelayControl::HubChallenge { nonce } => nonce,
            other => {
                return Err(RelayError::InvalidFrame(format!(
                    "expected HubChallenge, got {other:?}"
                )))
            }
        };
        send_control_frame(
            &mut ws,
            &RelayControl::HubRegister {
                proof: sign_hub_challenge(keypair, &nonce),
            },
        )
        .await;
        match next_control(&mut ws).await? {
            RelayControl::HubRegistered { .. } => Ok(ws),
            other => Err(RelayError::InvalidFrame(format!(
                "expected HubRegistered, got {other:?}"
            ))),
        }
    }

    fn ticket_for(hub: &HubKeypair, device: &DeviceKeypair) -> ClientAdmissionTicket {
        ClientAdmissionTicket::issue(
            hub,
            &device.public_key(),
            unix_now(),
            ChronoDuration::minutes(5),
        )
        .expect("ticket issues")
    }

    // -- configuration -------------------------------------------------------------------

    /// The default posture: a relay nobody opted into binds nothing at all.
    #[test]
    fn the_default_relay_config_is_disabled_and_refuses_to_bind() {
        assert!(
            !RelayConfig::default().enabled,
            "the remote relay server must be off by default"
        );

        let refused = RelayConfig::default().validate();
        assert!(
            matches!(
                &refused,
                Err(RelayError::Config(message))
                    if message == "remote relay server is disabled by default; set enabled = true \
                        or use RelayConfig::self_hosted(...) to opt in"
            ),
            "a disabled relay must fail closed, got: {refused:?}"
        );

        // `RelayServer::new` refuses too, so a server object can never exist for a relay that
        // was not enabled.
        assert!(matches!(
            RelayServer::new(RelayConfig::default()),
            Err(RelayError::Config(_))
        ));

        // And `start_relay` refuses before it binds: no listener is ever opened.
        assert!(matches!(
            RelayServer::new(RelayConfig::default()),
            Err(RelayError::Config(_))
        ));
    }

    #[tokio::test]
    async fn start_relay_refuses_to_bind_a_disabled_relay() {
        let result = start_relay(RelayConfig::default()).await;
        let refused = result.err();
        assert!(
            matches!(
                &refused,
                Some(RelayError::Config(message))
                    if message == "remote relay server is disabled by default; set enabled = true \
                        or use RelayConfig::self_hosted(...) to opt in"
            ),
            "start_relay must refuse to bind a disabled relay, got: {refused:?}"
        );
    }

    /// Even a server object built some other way refuses to accept while remote relaying is off.
    #[tokio::test]
    async fn serve_refuses_to_accept_on_a_disabled_relay() {
        // Built through the public constructor over an enabled config, then switched off: the
        // accept path still fails closed.
        let mut config = enabled_default();
        config.enabled = false;
        let server = RelayServer {
            config,
            counters: Arc::new(Counters::default()),
            state: Mutex::new(RelayState::default()),
            admission: Arc::new(Mutex::new(IpAdmission::default())),
            permits: Arc::new(Semaphore::new(1)),
            shutdown_tx: watch::channel(false).0,
            next_session_id: AtomicU64::new(FIRST_SESSION_ID),
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind a listener to hand to serve");
        let result = Arc::new(server).serve(listener).await;
        assert!(
            matches!(result, Err(RelayError::Config(_))),
            "serve must refuse to accept on a disabled relay, got: {result:?}"
        );
    }

    #[test]
    fn config_validate_rejects_every_invalid_field() {
        let base = enabled_default();
        assert!(base.validate().is_ok());

        let cases: Vec<(&str, RelayConfig)> = vec![
            (
                "max_connections",
                RelayConfig {
                    max_connections: 0,
                    ..base.clone()
                },
            ),
            (
                "max_connections_per_ip",
                RelayConfig {
                    max_connections_per_ip: 0,
                    ..base.clone()
                },
            ),
            (
                "max_hubs",
                RelayConfig {
                    max_hubs: 0,
                    ..base.clone()
                },
            ),
            (
                "max_hubs_per_ip",
                RelayConfig {
                    max_hubs_per_ip: 0,
                    ..base.clone()
                },
            ),
            (
                "max_clients_per_hub",
                RelayConfig {
                    max_clients_per_hub: 0,
                    ..base.clone()
                },
            ),
            (
                "max_frame_bytes zero",
                RelayConfig {
                    max_frame_bytes: 0,
                    ..base.clone()
                },
            ),
            (
                "max_frame_bytes above the wire ceiling",
                RelayConfig {
                    max_frame_bytes: MAX_FRAME_BYTES + 1,
                    ..base.clone()
                },
            ),
            (
                "max_frames_per_second",
                RelayConfig {
                    max_frames_per_second: 0,
                    ..base.clone()
                },
            ),
            (
                "max_handshakes_per_ip_per_minute",
                RelayConfig {
                    max_handshakes_per_ip_per_minute: 0,
                    ..base.clone()
                },
            ),
            (
                "outbound_queue",
                RelayConfig {
                    outbound_queue: 0,
                    ..base.clone()
                },
            ),
            (
                "handshake_timeout",
                RelayConfig {
                    handshake_timeout: Duration::ZERO,
                    ..base.clone()
                },
            ),
            (
                "registration_timeout",
                RelayConfig {
                    registration_timeout: Duration::ZERO,
                    ..base.clone()
                },
            ),
            (
                "idle_timeout",
                RelayConfig {
                    idle_timeout: Duration::ZERO,
                    ..base
                },
            ),
        ];

        for (name, config) in cases {
            assert!(
                matches!(config.validate(), Err(RelayError::InvalidConfig(_))),
                "validate must reject {name}"
            );
        }
    }

    #[test]
    fn config_validate_rejects_every_ceiling() {
        let base = enabled_default();

        assert!(RelayConfig {
            max_connections: MAX_CONFIG_COUNT,
            max_connections_per_ip: MAX_CONFIG_COUNT,
            max_hubs: MAX_CONFIG_COUNT,
            max_hubs_per_ip: MAX_CONFIG_COUNT,
            max_clients_per_hub: MAX_CONFIG_COUNT,
            outbound_queue: MAX_CONFIG_COUNT,
            max_frames_per_second: MAX_CONFIG_FRAMES_PER_SECOND,
            max_handshakes_per_ip_per_minute: MAX_CONFIG_HANDSHAKES_PER_MINUTE,
            handshake_timeout: MAX_CONFIG_DURATION,
            registration_timeout: MAX_CONFIG_DURATION,
            idle_timeout: MAX_CONFIG_DURATION,
            ..base.clone()
        }
        .validate()
        .is_ok());

        for (name, config) in [
            (
                "max_connections",
                RelayConfig {
                    max_connections: MAX_CONFIG_COUNT + 1,
                    ..base.clone()
                },
            ),
            (
                "max_connections_per_ip",
                RelayConfig {
                    max_connections_per_ip: MAX_CONFIG_COUNT + 1,
                    ..base.clone()
                },
            ),
            (
                "max_hubs",
                RelayConfig {
                    max_hubs: MAX_CONFIG_COUNT + 1,
                    ..base.clone()
                },
            ),
            (
                "max_hubs_per_ip",
                RelayConfig {
                    max_hubs_per_ip: MAX_CONFIG_COUNT + 1,
                    ..base.clone()
                },
            ),
            (
                "max_clients_per_hub",
                RelayConfig {
                    max_clients_per_hub: MAX_CONFIG_COUNT + 1,
                    ..base.clone()
                },
            ),
            (
                "outbound_queue",
                RelayConfig {
                    outbound_queue: MAX_CONFIG_COUNT + 1,
                    ..base.clone()
                },
            ),
            (
                "max_frames_per_second",
                RelayConfig {
                    max_frames_per_second: MAX_CONFIG_FRAMES_PER_SECOND + 1,
                    ..base.clone()
                },
            ),
            (
                "max_handshakes_per_ip_per_minute",
                RelayConfig {
                    max_handshakes_per_ip_per_minute: MAX_CONFIG_HANDSHAKES_PER_MINUTE + 1,
                    ..base.clone()
                },
            ),
            (
                "registration_timeout",
                RelayConfig {
                    registration_timeout: MAX_CONFIG_DURATION + Duration::from_secs(1),
                    ..base
                },
            ),
        ] {
            match config.validate() {
                Err(RelayError::InvalidConfig(reason)) => assert!(
                    reason.contains(name),
                    "the rejection for {name} must name the field, got {reason}"
                ),
                other => panic!("validate must reject an over-ceiling {name}: {other:?}"),
            }
        }
    }

    #[test]
    fn relay_server_new_rejects_an_invalid_config() {
        let bad = RelayConfig {
            max_hubs: 0,
            ..enabled_default()
        };
        assert!(matches!(
            RelayServer::new(bad),
            Err(RelayError::InvalidConfig(_))
        ));
    }

    #[test]
    fn the_server_config_alias_names_the_same_type() {
        let config: RelayServerConfig = RelayConfig::default();
        assert_eq!(config.max_hubs, 64);
    }

    #[test]
    fn self_hosted_sets_the_allow_list_and_keeps_every_other_default() {
        let base = enabled_default();
        assert!(
            base.allowed_hub_ids.is_none(),
            "the plain default is the public-relay shape"
        );

        let config = RelayConfig::self_hosted(["hub-one".to_string(), "hub-two".to_string()]);
        assert!(
            config.enabled,
            "self_hosted is the documented opt-in constructor, so it must enable the relay"
        );
        let allowed = config
            .allowed_hub_ids
            .as_ref()
            .expect("self_hosted must set the allow-list");
        assert_eq!(allowed.len(), 2);
        assert!(allowed.contains("hub-one") && allowed.contains("hub-two"));
        // Every other bound is untouched, so the result still validates.
        assert_eq!(config.max_hubs, base.max_hubs);
        assert_eq!(config.max_clients_per_hub, base.max_clients_per_hub);
        assert_eq!(config.idle_timeout, base.idle_timeout);
        assert!(config.validate().is_ok());

        // Any `IntoIterator<Item = String>` works, including a lazily built one.
        let from_iter = RelayConfig::self_hosted(std::iter::once("only".to_string()));
        assert_eq!(
            from_iter.allowed_hub_ids.as_ref().map(HashSet::len),
            Some(1)
        );
    }

    // -- per-IP admission ----------------------------------------------------------------

    #[test]
    fn per_ip_connection_admission_is_bounded_and_released() {
        let mut admission = IpAdmission::default();
        let ip: IpAddr = "203.0.113.7".parse().expect("address");
        let now = Instant::now();
        for _ in 0..3 {
            assert!(admission.try_admit(ip, 3, 100, now));
        }
        assert!(!admission.try_admit(ip, 3, 100, now), "fourth is refused");
        admission.release_connection(ip);
        assert!(admission.try_admit(ip, 3, 100, now));
        // A different address has its own budget.
        let other: IpAddr = "203.0.113.8".parse().expect("address");
        assert!(admission.try_admit(other, 3, 100, now));
    }

    #[test]
    fn per_ip_handshake_window_slides() {
        let mut admission = IpAdmission::default();
        let ip: IpAddr = "198.51.100.4".parse().expect("address");
        let start = Instant::now();
        for _ in 0..2 {
            assert!(admission.try_admit(ip, 64, 2, start));
            admission.release_connection(ip);
        }
        assert!(
            !admission.try_admit(ip, 64, 2, start),
            "the third attempt inside the window is refused"
        );
        // A minute later the window has slid and the address is admitted again.
        let later = start + HANDSHAKE_WINDOW + Duration::from_millis(1);
        assert!(admission.try_admit(ip, 64, 2, later));
    }

    #[test]
    fn per_ip_hub_allowance_is_bounded_and_released() {
        let mut admission = IpAdmission::default();
        let ip: IpAddr = "192.0.2.9".parse().expect("address");
        assert!(admission.reserve_hub(ip, 2));
        assert!(admission.reserve_hub(ip, 2));
        assert!(
            !admission.reserve_hub(ip, 2),
            "the third reservation inside the allowance is refused"
        );
        admission.remove_hub(ip);
        assert!(admission.reserve_hub(ip, 2), "one slot was released");
        admission.remove_hub(ip);
        admission.remove_hub(ip);
        // The entry is removed rather than left behind at zero.
        assert!(!admission.hubs.contains_key(&admission_key(ip)));
    }

    #[test]
    fn ipv6_addresses_share_one_admission_bucket_per_slash_64() {
        let mut admission = IpAdmission::default();
        let first: IpAddr = "2001:db8:abcd:12::1".parse().expect("address");
        let second: IpAddr = "2001:db8:abcd:12:ffff:ffff:ffff:fffe".parse().expect("address");
        let other: IpAddr = "2001:db8:abcd:13::1".parse().expect("address");
        assert_eq!(admission_key(first), admission_key(second));
        assert_ne!(admission_key(first), admission_key(other));

        let now = Instant::now();
        assert!(admission.try_admit(first, 8, 1, now));
        admission.release_connection(first);
        assert!(
            !admission.try_admit(second, 8, 1, now),
            "a second address inside the same /64 must share the first one's window"
        );
        assert!(
            admission.try_admit(other, 8, 1, now),
            "a different /64 is a different bucket"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_addresses_are_canonicalised_into_distinct_buckets() {
        // A dual-stack listener bound to `[::]` reports every IPv4 peer as an IPv4-mapped IPv6
        // address. Without canonicalisation both of these would key to `::ffff:0:0/64` and one
        // household could spend the whole per-address allowance for every other household.
        let mapped_one: IpAddr = "::ffff:192.0.2.1".parse().expect("address");
        let mapped_two: IpAddr = "::ffff:192.0.2.2".parse().expect("address");
        let plain_one: IpAddr = "192.0.2.1".parse().expect("address");
        let plain_two: IpAddr = "192.0.2.2".parse().expect("address");

        assert_ne!(
            admission_key(mapped_one),
            admission_key(mapped_two),
            "two distinct IPv4 peers behind one [::] listener must be distinct buckets"
        );
        assert_eq!(
            admission_key(mapped_one),
            admission_key(plain_one),
            "a mapped address and its plain IPv4 form are one bucket, not two"
        );
        assert_eq!(admission_key(mapped_two), admission_key(plain_two));

        let mut admission = IpAdmission::default();
        let now = Instant::now();
        assert!(admission.try_admit(mapped_one, 8, 8, now));
        admission.release_connection(mapped_one);
        assert!(
            admission.try_admit(mapped_two, 8, 8, now),
            "a different IPv4 peer behind the same listener must have its own budget"
        );
        admission.release_connection(mapped_two);
        assert!(
            !admission.try_admit(plain_one, 8, 1, now),
            "the mapped and plain spellings of one address must share a window"
        );

        // The property the review asked for, stated directly: two hubs from `::ffff:192.0.2.1`
        // must not block a hub from `::ffff:192.0.2.2`.
        let mut hubs = IpAdmission::default();
        assert!(hubs.reserve_hub(mapped_one, 2));
        assert!(hubs.reserve_hub(mapped_one, 2));
        assert!(
            !hubs.reserve_hub(mapped_one, 2),
            "the third hub from one address is refused"
        );
        assert!(
            !hubs.reserve_hub(plain_one, 2),
            "the plain form of that same address is the same bucket"
        );
        assert!(
            hubs.reserve_hub(mapped_two, 2),
            "two hubs from ::ffff:192.0.2.1 must not block ::ffff:192.0.2.2"
        );
    }

    // -- per-IP limits are only enforced when the relay can see a real client address --------

    /// Builds a `rustls` server config around a throwaway self-signed certificate.
    ///
    /// No handshake is ever completed with it here: these tests only need
    /// [`RelayConfig::tls`] to be `Some`, because that is what tells
    /// [`PerIpLimitsPolicy::Auto`] that TLS terminates in the relay and the peer address is
    /// therefore the real client address.
    fn throwaway_tls_config() -> Arc<rustls::ServerConfig> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("a self-signed certificate");
        let cert_der = certified.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("safe default protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .expect("a single self-signed certificate"),
        )
    }

    /// A routable address from the TEST-NET-1 documentation range, standing in for a real
    /// household arriving through a reverse proxy.
    fn external_peer() -> IpAddr {
        "192.0.2.10".parse().expect("address")
    }

    /// The same address as a dual-stack `[::]` listener reports it.
    fn mapped_external_peer() -> IpAddr {
        "::ffff:192.0.2.10".parse().expect("address")
    }

    #[test]
    fn auto_only_enforces_per_ip_limits_when_the_relay_sees_the_real_client_address() {
        let loopback: IpAddr = "127.0.0.1".parse().expect("address");
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().expect("address");
        let six_loopback: IpAddr = "::1".parse().expect("address");

        // The default is `Auto`.
        assert_eq!(
            RelayConfig::default().per_ip_limits,
            PerIpLimitsPolicy::Auto,
            "the default policy must be Auto"
        );

        // Auto + cleartext: a non-loopback peer is the plain-reverse-proxy topology, where every
        // household shares one bucket, so per-IP bucketing is bypassed. Loopback is a real client
        // address, so it is still enforced.
        let cleartext = RelayConfig {
            per_ip_limits: PerIpLimitsPolicy::Auto,
            tls: None,
            ..enabled_default()
        };
        assert!(!cleartext.enforces_per_ip_limits(external_peer()));
        assert!(!cleartext.enforces_per_ip_limits(mapped_external_peer()));
        assert!(cleartext.enforces_per_ip_limits(loopback));
        assert!(
            cleartext.enforces_per_ip_limits(mapped_loopback),
            "an IPv4-mapped loopback peer on a [::] listener is loopback"
        );
        assert!(cleartext.enforces_per_ip_limits(six_loopback));

        // Auto + TLS terminated here: every peer address is real.
        let terminated = RelayConfig {
            per_ip_limits: PerIpLimitsPolicy::Auto,
            tls: Some(throwaway_tls_config()),
            ..enabled_default()
        };
        assert!(terminated.enforces_per_ip_limits(external_peer()));
        assert!(terminated.enforces_per_ip_limits(mapped_external_peer()));

        // Always: enforced regardless of topology (a trusted PROXY-protocol front end).
        let always = RelayConfig {
            per_ip_limits: PerIpLimitsPolicy::Always,
            tls: None,
            ..enabled_default()
        };
        assert!(always.enforces_per_ip_limits(external_peer()));
        assert!(always.enforces_per_ip_limits(mapped_external_peer()));
        assert!(always.enforces_per_ip_limits(loopback));

        // Disabled: never enforced, whatever the topology.
        let disabled = RelayConfig {
            per_ip_limits: PerIpLimitsPolicy::Disabled,
            tls: Some(throwaway_tls_config()),
            ..enabled_default()
        };
        assert!(!disabled.enforces_per_ip_limits(external_peer()));
        assert!(!disabled.enforces_per_ip_limits(loopback));
    }

    #[test]
    fn a_non_loopback_cleartext_peer_is_never_per_ip_blocked_while_loopback_is() {
        // The exact gate the accept loop runs, with the tightest possible per-IP bounds: one
        // socket, one handshake per minute, one hub slot.
        let server = RelayServer::new(RelayConfig {
            max_connections_per_ip: 1,
            max_handshakes_per_ip_per_minute: 1,
            max_hubs_per_ip: 1,
            per_ip_limits: PerIpLimitsPolicy::Auto,
            tls: None,
            ..enabled_default()
        })
        .expect("a valid config");

        // A non-loopback cleartext peer is the plain-reverse-proxy topology. No amount of traffic
        // from it may be refused on per-IP grounds, and it may not spend a hub allowance either:
        // one household behind the proxy must never lock another one out.
        let mut held = Vec::new();
        for _ in 0..8 {
            for ip in [external_peer(), mapped_external_peer()] {
                let mut lease = server
                    .admit_peer(ip)
                    .expect("a non-loopback cleartext peer is never per-IP refused");
                assert!(
                    matches!(lease.tracking, LeaseTracking::Untracked),
                    "a non-loopback cleartext peer is not bucketed"
                );
                assert!(
                    lease.reserve_hub(1),
                    "a non-loopback cleartext peer cannot spend the per-IP hub allowance"
                );
                held.push(lease);
            }
        }
        assert_eq!(
            server.stats().ip_limit_rejections,
            0,
            "no non-loopback cleartext connection may be counted as a per-IP refusal"
        );
        drop(held);

        // Loopback *is* a real client address, so the same bounds apply there.
        let loopback: IpAddr = "127.0.0.1".parse().expect("address");
        let first = server
            .admit_peer(loopback)
            .expect("the first loopback socket is admitted");
        assert!(
            matches!(first.tracking, LeaseTracking::Tracked { .. }),
            "a loopback peer is bucketed"
        );
        assert!(
            server.admit_peer(loopback).is_none(),
            "the second loopback socket must be refused by the per-IP connection budget"
        );
        assert_eq!(server.stats().ip_limit_rejections, 1);
    }

    #[test]
    fn tls_termination_or_an_explicit_always_policy_enforces_per_ip_limits_for_any_peer() {
        let policies = [
            RelayConfig {
                per_ip_limits: PerIpLimitsPolicy::Auto,
                tls: Some(throwaway_tls_config()),
                ..enabled_default()
            },
            RelayConfig {
                per_ip_limits: PerIpLimitsPolicy::Always,
                tls: None,
                ..enabled_default()
            },
        ];

        for base in policies {
            // The connection budget.
            let server = RelayServer::new(RelayConfig {
                max_connections_per_ip: 1,
                max_handshakes_per_ip_per_minute: 1,
                ..base.clone()
            })
            .expect("a valid config");
            let first = server
                .admit_peer(external_peer())
                .expect("the first socket is admitted");
            assert!(
                matches!(first.tracking, LeaseTracking::Tracked { .. }),
                "a routable peer is bucketed in this topology"
            );
            assert!(
                server.admit_peer(external_peer()).is_none(),
                "the second socket from one address must be refused"
            );
            assert_eq!(server.stats().ip_limit_rejections, 1);

            // The per-IP hub allowance, on a server with room for the sockets themselves.
            let server = RelayServer::new(RelayConfig {
                max_hubs_per_ip: 1,
                ..base.clone()
            })
            .expect("a valid config");
            let mut first = server.admit_peer(external_peer()).expect("admitted");
            let mut second = server
                .admit_peer(mapped_external_peer())
                .expect("admitted; it is the same address in its mapped spelling");
            assert!(first.reserve_hub(1), "the first hub slot is free");
            assert!(
                !second.reserve_hub(1),
                "the per-IP hub allowance must be enforced for a routable peer here"
            );
            first.mark_hub();
            first.mark_hub();
            assert!(first.reserve_hub(1));
            assert!(!second.reserve_hub(1));
            drop(first);
            assert!(second.reserve_hub(1), "proof spends just one reservation");
            drop(second);
            let mut third = server.admit_peer(external_peer()).expect("admitted");
            assert!(third.reserve_hub(1), "unproven reservations also release");
        }
    }

    #[test]
    fn a_disabled_policy_buckets_no_peer_at_all() {
        let server = RelayServer::new(RelayConfig {
            max_connections_per_ip: 1,
            max_handshakes_per_ip_per_minute: 1,
            max_hubs_per_ip: 1,
            per_ip_limits: PerIpLimitsPolicy::Disabled,
            ..enabled_default()
        })
        .expect("a valid config");

        let mut held = Vec::new();
        for address in ["127.0.0.1", "192.0.2.10"] {
            let ip: IpAddr = address.parse().expect("address");
            for _ in 0..4 {
                let mut lease = server.admit_peer(ip).expect("per-IP limits are disabled");
                assert!(matches!(lease.tracking, LeaseTracking::Untracked));
                assert!(lease.reserve_hub(1));
                held.push(lease);
            }
        }
        assert_eq!(server.stats().ip_limit_rejections, 0);
    }

    #[tokio::test]
    async fn a_loopback_relay_still_enforces_per_ip_limits_end_to_end_under_auto() {
        // The hermetic case: a real listener on loopback, cleartext, default policy. Loopback is
        // a real client address, so the per-IP limits must still bite over a real socket.
        let relay = start_relay(RelayConfig {
            max_connections_per_ip: 1,
            max_handshakes_per_ip_per_minute: 1_000,
            per_ip_limits: PerIpLimitsPolicy::Auto,
            tls: None,
            ..fast_config()
        })
        .await
        .expect("relay starts");

        let _first = connect_role(relay.addr, RelayRole::Client)
            .await
            .expect("the first socket is admitted");
        let second = connect_role(relay.addr, RelayRole::Client).await;
        match second {
            Err(_) => {}
            Ok(mut socket) => assert!(
                wait_for_close(&mut socket, READ_WAIT).await,
                "an over-budget loopback socket must be closed immediately"
            ),
        }
        assert!(
            relay.server.stats().ip_limit_rejections >= 1,
            "the per-IP limits must still be enforced on loopback under Auto"
        );
        relay.shutdown().await;
    }

    #[test]
    fn the_handshake_map_is_bounded_and_pruned() {
        let mut admission = IpAdmission::default();
        let now = Instant::now();
        for index in 0..MAX_ADMISSION_BUCKETS {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000u32 + index as u32));
            assert!(admission.try_admit(ip, 4, 8, now));
            admission.release_connection(ip);
        }
        assert_eq!(admission.handshakes.len(), MAX_ADMISSION_BUCKETS);
        // A brand-new address cannot grow the table past its ceiling while every window is live.
        let fresh = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));
        assert!(
            !admission.try_admit(fresh, 4, 8, now),
            "a full table of live windows must refuse rather than forget one"
        );
        // Once the windows age out, the prune frees the table and the address is admitted.
        let later = now + HANDSHAKE_WINDOW + Duration::from_millis(1);
        assert!(admission.try_admit(fresh, 4, 8, later));
    }

    // -- registration --------------------------------------------------------------------

    #[tokio::test]
    async fn a_hub_that_proves_possession_owns_its_slot() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let _socket = register_hub(relay.addr, &hub).await.expect("registers");
        assert_eq!(relay.server.stats().hubs_registered, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_failed_proof_never_touches_an_existing_proven_slot() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let _proven = register_hub(relay.addr, &hub).await.expect("registers");

        // An impostor that knows the hub id but not the key.
        let impostor = HubKeypair::generate().expect("csprng");
        let mut ws = connect_role(relay.addr, RelayRole::Hub).await.expect("connects");
        send_control_frame(
            &mut ws,
            &RelayControl::HubHello {
                hub_id: hub.hub_id().to_string(),
            },
        )
        .await;
        let nonce = match next_control(&mut ws).await.expect("challenge") {
            RelayControl::HubChallenge { nonce } => nonce,
            other => panic!("expected a challenge, got {other:?}"),
        };
        let forged = HubRegistrationProof {
            hub_id: hub.hub_id().to_string(),
            hub_ed25519_pubkey: hub.ed25519_public_key(),
            hub_x25519_pubkey: impostor.x25519_public_key(),
            key_epoch: 1,
            previous_x25519_pubkey: None,
            // A signature over the right payload, by the wrong key.
            signature: impostor.sign(&crate::crypto::hub_challenge_payload(
                &nonce,
                hub.hub_id(),
                &impostor.x25519_public_key(),
                1,
                None,
            )),
        };
        send_control_frame(&mut ws, &RelayControl::HubRegister { proof: forged }).await;
        match next_control(&mut ws).await.expect("a refusal") {
            RelayControl::Error { reason } => assert_eq!(reason, REASON_HUB_PROOF_FAILED),
            other => panic!("expected an error, got {other:?}"),
        }
        assert!(wait_for_close(&mut ws, READ_WAIT).await, "closed immediately");

        // The real hub's slot is untouched.
        assert_eq!(relay.server.stats().hubs_registered, 1);
        assert_eq!(relay.server.stats().hub_proofs_rejected, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_reconnecting_proven_hub_replaces_its_own_stale_connection() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let mut first = register_hub(relay.addr, &hub).await.expect("registers");
        let _second = register_hub(relay.addr, &hub).await.expect("re-registers");

        assert_eq!(relay.server.stats().hubs_registered, 1);
        assert!(
            wait_for_close(&mut first, READ_WAIT).await,
            "the stale connection is closed"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn concurrent_connections_cannot_bypass_the_per_ip_hub_allowance() {
        // M1: the slot is reserved atomically, before the challenge is issued. Eight connections
        // from one address race for an allowance of two; a check-then-act implementation would
        // let all eight pass the pre-challenge test and then claim eight slots.
        let relay = start_relay(RelayConfig {
            max_hubs: 64,
            max_hubs_per_ip: 2,
            max_connections_per_ip: 64,
            max_handshakes_per_ip_per_minute: 1_000,
            // A generous registration budget: the only thing this test is about is the per-IP
            // hub allowance, and a starved deadline would make the result depend on scheduling.
            registration_timeout: Duration::from_secs(10),
            ..fast_config()
        })
        .await
        .expect("relay starts");

        let keypairs: Vec<HubKeypair> = (0..8)
            .map(|_| HubKeypair::generate().expect("csprng"))
            .collect();
        let addr = relay.addr;
        let mut attempts = Vec::new();
        for keypair in keypairs {
            attempts.push(tokio::spawn(async move {
                register_hub(addr, &keypair).await.is_ok()
            }));
        }
        let mut registered = 0usize;
        for attempt in attempts {
            if attempt.await.expect("task joins") {
                registered += 1;
            }
        }
        // The security property is an upper bound: no amount of concurrency may exceed the
        // allowance. (How many of the losers fail on the allowance rather than on a deadline
        // depends on scheduling, so only the ceiling and the refusals are asserted.)
        assert!(
            registered <= 2,
            "the per-IP hub allowance must hold under concurrency, got {registered}"
        );
        assert!(
            relay.server.stats().hubs_registered <= 2,
            "the routing table must never hold more than the allowance"
        );
        assert!(
            relay.server.stats().ip_limit_rejections >= 1,
            "the over-limit connections must be counted as per-address refusals"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn an_unlisted_hub_id_is_refused_when_an_allow_list_is_configured() {
        // M2: an operator allow-list closes the Sybil table-filling attack for a self-hosted or
        // hosted relay: proving possession of your *own* key is no longer enough.
        let allowed = HubKeypair::generate().expect("csprng");
        let mut allowed_ids = HashSet::new();
        allowed_ids.insert(allowed.hub_id().to_string());
        let relay = start_relay(RelayConfig {
            allowed_hub_ids: Some(allowed_ids),
            ..fast_config()
        })
        .await
        .expect("relay starts");

        let stranger = HubKeypair::generate().expect("csprng");
        let mut refused = connect_role(relay.addr, RelayRole::Hub).await.expect("connects");
        send_control_frame(
            &mut refused,
            &RelayControl::HubHello {
                hub_id: stranger.hub_id().to_string(),
            },
        )
        .await;
        match next_control(&mut refused).await.expect("a refusal") {
            // The same coarse reason as a failed proof, so the list is not an oracle.
            RelayControl::Error { reason } => assert_eq!(reason, REASON_HUB_PROOF_FAILED),
            other => panic!("expected an error, got {other:?}"),
        }
        assert_eq!(relay.server.stats().hubs_registered, 0);

        let _listed = register_hub(relay.addr, &allowed)
            .await
            .expect("the listed hub registers");
        assert_eq!(relay.server.stats().hubs_registered, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_reconnecting_hub_may_not_roll_its_key_epoch_backwards() {
        // L8: the epoch is inside the signed registration, so a rollback can only come from a
        // stale or replayed proof. Honouring one would point clients at a retired Noise key.
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let current = HubKeypair::generate_at_epoch(2).expect("csprng");
        let identity_secret = current.export_identity_key_material();
        // Held for the whole test: the slot must still exist for the epoch check to apply.
        let _current = register_hub(relay.addr, &current)
            .await
            .expect("registers");

        // The same identity, an older generation.
        let noise_secret = crate::crypto::NoiseStaticKeypair::generate()
            .expect("csprng")
            .export_key_material();
        let stale = HubKeypair::from_key_material(&identity_secret, &noise_secret, 1);
        let mut refused = connect_role(relay.addr, RelayRole::Hub).await.expect("connects");
        send_control_frame(
            &mut refused,
            &RelayControl::HubHello {
                hub_id: stale.hub_id().to_string(),
            },
        )
        .await;
        let nonce = match next_control(&mut refused).await.expect("challenge") {
            RelayControl::HubChallenge { nonce } => nonce,
            other => panic!("expected a challenge, got {other:?}"),
        };
        send_control_frame(
            &mut refused,
            &RelayControl::HubRegister {
                proof: sign_hub_challenge(&stale, &nonce),
            },
        )
        .await;
        match next_control(&mut refused).await.expect("a refusal") {
            RelayControl::Error { reason } => assert_eq!(reason, REASON_STALE_KEY_EPOCH),
            other => panic!("expected an error, got {other:?}"),
        }
        assert_eq!(
            relay.server.stats().hubs_registered,
            1,
            "the proven slot must survive the stale registration"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_full_hub_table_refuses_a_new_hub_and_never_evicts_an_active_one() {
        let relay = start_relay(RelayConfig {
            max_hubs: 1,
            max_hubs_per_ip: 8,
            ..fast_config()
        })
        .await
        .expect("relay starts");
        let first = HubKeypair::generate().expect("csprng");
        let second = HubKeypair::generate().expect("csprng");
        let _alive = register_hub(relay.addr, &first).await.expect("registers");

        let mut refused = connect_role(relay.addr, RelayRole::Hub).await.expect("connects");
        send_control_frame(
            &mut refused,
            &RelayControl::HubHello {
                hub_id: second.hub_id().to_string(),
            },
        )
        .await;
        let nonce = match next_control(&mut refused).await.expect("challenge") {
            RelayControl::HubChallenge { nonce } => nonce,
            other => panic!("expected a challenge, got {other:?}"),
        };
        send_control_frame(
            &mut refused,
            &RelayControl::HubRegister {
                proof: sign_hub_challenge(&second, &nonce),
            },
        )
        .await;
        match next_control(&mut refused).await.expect("a refusal") {
            RelayControl::Error { reason } => assert_eq!(reason, REASON_RELAY_AT_CAPACITY),
            other => panic!("expected an error, got {other:?}"),
        }
        // The active proven household still holds its slot.
        assert_eq!(relay.server.stats().hubs_registered, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn one_address_cannot_fill_the_hub_table() {
        let relay = start_relay(RelayConfig {
            max_hubs: 64,
            max_hubs_per_ip: 1,
            ..fast_config()
        })
        .await
        .expect("relay starts");
        let first = HubKeypair::generate().expect("csprng");
        let second = HubKeypair::generate().expect("csprng");
        let _alive = register_hub(relay.addr, &first).await.expect("registers");

        let mut refused = connect_role(relay.addr, RelayRole::Hub).await.expect("connects");
        send_control_frame(
            &mut refused,
            &RelayControl::HubHello {
                hub_id: second.hub_id().to_string(),
            },
        )
        .await;
        match next_control(&mut refused).await.expect("a refusal") {
            RelayControl::Error { reason } => assert_eq!(reason, REASON_HUB_LIMIT_FOR_IP),
            other => panic!("expected an error, got {other:?}"),
        }
        assert_eq!(relay.server.stats().hubs_registered, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_hub_that_never_answers_the_challenge_is_closed() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let mut ws = connect_role(relay.addr, RelayRole::Hub).await.expect("connects");
        send_control_frame(
            &mut ws,
            &RelayControl::HubHello {
                hub_id: hub.hub_id().to_string(),
            },
        )
        .await;
        let _challenge = next_control(&mut ws).await.expect("challenge");
        assert!(wait_for_close(&mut ws, READ_WAIT).await);
        assert_eq!(relay.server.stats().hubs_registered, 0);
        relay.shutdown().await;
    }

    // -- client admission ----------------------------------------------------------------

    #[tokio::test]
    async fn a_valid_ticket_is_admitted_and_the_hub_is_told() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;

        let (session_id, hub_id, key) = match next_control(&mut client).await.expect("admitted") {
            RelayControl::ClientAdmitted {
                session_id,
                hub_id,
                hub_x25519_pubkey,
                ..
            } => (session_id, hub_id, hub_x25519_pubkey),
            other => panic!("expected ClientAdmitted, got {other:?}"),
        };
        assert_eq!(hub_id, hub.hub_id());
        assert_eq!(key, hub.x25519_public_key());

        match next_control(&mut hub_ws).await.expect("joined") {
            RelayControl::ClientJoined {
                session_id: joined,
                device_key_hash,
            } => {
                assert_eq!(joined, session_id);
                assert_eq!(device_key_hash, device.public_key().key_hash());
            }
            other => panic!("expected ClientJoined, got {other:?}"),
        }
        assert_eq!(relay.server.stats().clients_connected, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_ticket_for_another_hub_is_refused_before_a_slot_is_taken() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let other = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&other, &device),
            },
        )
        .await;
        match next_control(&mut client).await.expect("rejected") {
            RelayControl::ClientRejected { reason } => {
                assert_eq!(reason, REASON_CLIENT_REJECTED)
            }
            other => panic!("expected ClientRejected, got {other:?}"),
        }
        assert!(wait_for_close(&mut client, READ_WAIT).await);
        // No client slot was consumed, and the hub was never told about anybody.
        assert_eq!(relay.server.stats().clients_connected, 0);
        assert_eq!(relay.server.stats().tickets_rejected, 1);
        assert!(
            try_next_binary(&mut hub_ws, SILENCE_WAIT).await.is_none(),
            "the hub must not learn about a refused client"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_replayed_ticket_is_refused() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let _hub_ws = register_hub(relay.addr, &hub).await.expect("registers");
        let ticket = ticket_for(&hub, &device);

        let mut first = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut first,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket.clone(),
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut first).await.expect("admitted"),
            RelayControl::ClientAdmitted { .. }
        ));

        let mut second = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut second,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket,
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut second).await.expect("rejected"),
            RelayControl::ClientRejected { .. }
        ));
        assert_eq!(relay.server.stats().clients_connected, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn an_expired_ticket_is_refused() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let _hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        // Issued an hour ago with a one-minute lifetime: expired against the relay's clock.
        let ticket = ClientAdmissionTicket::issue(
            &hub,
            &device.public_key(),
            unix_now() - 3_600,
            ChronoDuration::minutes(1),
        )
        .expect("issues");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket,
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut client).await.expect("rejected"),
            RelayControl::ClientRejected { .. }
        ));
        assert_eq!(relay.server.stats().clients_connected, 0);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_client_for_an_unregistered_hub_is_refused() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut client).await.expect("rejected"),
            RelayControl::ClientRejected { .. }
        ));
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn keepalives_never_extend_the_admission_deadline() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");

        // Flood keepalives past the registration deadline without ever sending a ClientHello.
        let started = tokio::time::Instant::now();
        let keepalive = encode_client_keepalive();
        loop {
            if started.elapsed() > Duration::from_millis(1200) {
                break;
            }
            if client.send(Message::binary(keepalive.clone())).await.is_err() {
                break;
            }
            if client.flush().await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            wait_for_close(&mut client, READ_WAIT).await,
            "a keepalive flood must not hold the admission slot open"
        );
        relay.shutdown().await;
    }

    // -- idle deadlines, keepalives and junk traffic ---------------------------------------

    /// Pumps hub keepalives until `done` reports true or `wait` elapses.
    ///
    /// Assertions about the relay's state must not be raced by the hub simply going quiet, so
    /// the keepalives keep flowing while the assertion is being made.
    async fn pump_hub_keepalives_until(
        ws: &mut TestSocket,
        keepalive: &[u8],
        wait: Duration,
        done: impl Fn() -> bool,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if done() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            if ws.send(Message::binary(keepalive.to_vec())).await.is_err() {
                return false;
            }
            if ws.flush().await.is_err() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn an_idle_registered_hub_outlives_the_keepalive_budget() {
        // A proven hub is exempt from KEEPALIVE_IDLE_MULTIPLIER: its slot is already paid for by
        // an identity-key proof, an allow-list check and a `max_hubs` entry, and a household
        // tunnel is legitimately silent all night. A client session is still bounded, so the same
        // span proves both halves of the rule.
        let idle = Duration::from_millis(100);
        let budget = idle.saturating_mul(KEEPALIVE_IDLE_MULTIPLIER);
        let relay = start_relay(RelayConfig {
            idle_timeout: idle,
            ..fast_config()
        })
        .await
        .expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client)
            .await
            .expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut client).await.expect("admitted"),
            RelayControl::ClientAdmitted { .. }
        ));
        assert!(matches!(
            next_control(&mut hub_ws).await.expect("joined"),
            RelayControl::ClientJoined { .. }
        ));

        let hub_keepalive = encode_hub_keepalive(SessionId::new(0));
        let client_keepalive = encode_client_keepalive();
        let started = tokio::time::Instant::now();
        let mut hub_dropped = false;
        let mut client_writable = true;
        while started.elapsed() < budget + Duration::from_millis(400) {
            hub_ws
                .send(Message::binary(hub_keepalive.clone()))
                .await
                .expect("the hub keepalive is accepted");
            hub_ws.flush().await.expect("flush");
            if client_writable
                && (client
                    .send(Message::binary(client_keepalive.clone()))
                    .await
                    .is_err()
                    || client.flush().await.is_err())
            {
                client_writable = false;
            }
            if relay.server.stats().hubs_registered != 1 {
                hub_dropped = true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            started.elapsed() > budget,
            "the test must outlast the keepalive budget"
        );
        assert!(
            !hub_dropped,
            "an idle proven hub sending keepalives must not be dropped after idle_timeout * KEEPALIVE_IDLE_MULTIPLIER"
        );

        assert!(
            pump_hub_keepalives_until(&mut hub_ws, &hub_keepalive, READ_WAIT, || relay
                .server
                .stats()
                .clients_connected
                == 0)
                .await,
            "a client that sends nothing but keepalives must still be bounded and dropped"
        );
        assert_eq!(
            relay.server.stats().hubs_registered,
            1,
            "the proven hub must still hold its slot"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn unroutable_hub_frames_do_not_count_as_data_traffic() {
        // No client is attached, so every frame names a session that does not exist. Such junk
        // proves nothing about the hub being alive and must not reset its idle deadline.
        let idle = Duration::from_millis(300);
        let relay = start_relay(RelayConfig {
            idle_timeout: idle,
            ..fast_config()
        })
        .await
        .expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let junk = encode_hub_to_client(SessionId::new(9_999), &[1u8, 2, 3]);
        let started = tokio::time::Instant::now();
        while started.elapsed() < idle.saturating_mul(4) {
            if hub_ws.send(Message::binary(junk.clone())).await.is_err() {
                break;
            }
            if hub_ws.flush().await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(
            wait_for_close(&mut hub_ws, READ_WAIT).await,
            "a stream of unroutable frames must not keep a hub alive"
        );
        assert_eq!(relay.server.stats().hubs_registered, 0);
        assert!(
            relay.server.stats().frames_unroutable >= 1,
            "the junk frames must be counted as unroutable"
        );
        assert_eq!(
            relay.server.stats().frames_forwarded, 0,
            "no junk frame may be counted as delivered traffic"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_hub_that_delivers_real_frames_stays_alive() {
        // The other half of the rule: a frame the relay actually delivered *is* data traffic and
        // does reset the idle deadline, so the fix above cannot starve a working hub.
        let idle = Duration::from_millis(300);
        let relay = start_relay(RelayConfig {
            idle_timeout: idle,
            ..fast_config()
        })
        .await
        .expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client)
            .await
            .expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;
        let session_id = match next_control(&mut client).await.expect("admitted") {
            RelayControl::ClientAdmitted { session_id, .. } => session_id,
            other => panic!("expected ClientAdmitted, got {other:?}"),
        };
        assert!(matches!(
            next_control(&mut hub_ws).await.expect("joined"),
            RelayControl::ClientJoined { .. }
        ));

        let client_keepalive = encode_client_keepalive();
        let started = tokio::time::Instant::now();
        let mut hub_dropped = false;
        while started.elapsed() < idle.saturating_mul(4) {
            hub_ws
                .send(Message::binary(encode_hub_to_client(session_id, &[7u8, 7])))
                .await
                .expect("send");
            hub_ws.flush().await.expect("flush");
            // Drain the client so its bounded queue cannot fill, and keep it alive with its own
            // keepalive: this test is about the *hub's* deadline, not the client's.
            let _ = try_next_binary(&mut client, Duration::from_millis(10)).await;
            let _ = client.send(Message::binary(client_keepalive.clone())).await;
            let _ = client.flush().await;
            if relay.server.stats().hubs_registered != 1 {
                hub_dropped = true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(
            !hub_dropped,
            "a hub that keeps delivering real frames must stay registered"
        );
        assert_eq!(relay.server.stats().hubs_registered, 1);
        assert!(relay.server.stats().frames_forwarded >= 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn self_hosted_config_refuses_a_hub_that_is_not_listed() {
        // The recommended shape for a relay an operator runs themselves: proving possession of
        // your own key is no longer enough to take a routing slot.
        let listed = HubKeypair::generate().expect("csprng");
        let config = RelayConfig::self_hosted(vec![listed.hub_id().to_string()]);
        let relay = start_relay(config).await.expect("relay starts");

        let stranger = HubKeypair::generate().expect("csprng");
        let mut refused = connect_role(relay.addr, RelayRole::Hub)
            .await
            .expect("connects");
        send_control_frame(
            &mut refused,
            &RelayControl::HubHello {
                hub_id: stranger.hub_id().to_string(),
            },
        )
        .await;
        match next_control(&mut refused).await.expect("a refusal") {
            // The same coarse reason as a failed proof, so the list is not an oracle.
            RelayControl::Error { reason } => assert_eq!(reason, REASON_HUB_PROOF_FAILED),
            other => panic!("expected an error, got {other:?}"),
        }
        assert!(wait_for_close(&mut refused, READ_WAIT).await);
        assert_eq!(relay.server.stats().hubs_registered, 0);

        let _listed = register_hub(relay.addr, &listed)
            .await
            .expect("the listed hub registers");
        assert_eq!(relay.server.stats().hubs_registered, 1);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_ticket_spent_before_a_hub_reconnect_is_still_refused_afterwards() {
        // The replay cache is keyed by hub id, not by connection: a hub id is permanent and its
        // signing key does not change when the tunnel drops, so rebuilding an empty cache on
        // reconnect would hand out a fresh replay window every time a household's tunnel blipped.
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let first_hub = register_hub(relay.addr, &hub).await.expect("registers");
        let ticket = ticket_for(&hub, &device);

        let mut first = connect_role(relay.addr, RelayRole::Client)
            .await
            .expect("connects");
        send_control_frame(
            &mut first,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket.clone(),
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut first).await.expect("admitted"),
            RelayControl::ClientAdmitted { .. }
        ));

        // The hub's tunnel drops and it dials back in under the same hub id.
        drop(first_hub);
        let _second_hub = register_hub(relay.addr, &hub)
            .await
            .expect("re-registers");
        assert_eq!(relay.server.stats().hubs_registered, 1);

        let mut replay = connect_role(relay.addr, RelayRole::Client)
            .await
            .expect("connects");
        send_control_frame(
            &mut replay,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket,
            },
        )
        .await;
        match next_control(&mut replay).await.expect("rejected") {
            RelayControl::ClientRejected { reason } => {
                assert_eq!(reason, REASON_CLIENT_REJECTED)
            }
            other => panic!("expected ClientRejected, got {other:?}"),
        }
        assert_eq!(relay.server.stats().tickets_rejected, 1);
        relay.shutdown().await;
    }

    // -- forwarding and eviction ---------------------------------------------------------

    #[tokio::test]
    async fn opaque_frames_are_forwarded_in_both_directions() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;
        let session_id = match next_control(&mut client).await.expect("admitted") {
            RelayControl::ClientAdmitted { session_id, .. } => session_id,
            other => panic!("expected ClientAdmitted, got {other:?}"),
        };
        assert!(matches!(
            next_control(&mut hub_ws).await.expect("joined"),
            RelayControl::ClientJoined { .. }
        ));

        // Client -> hub.
        client
            .send(Message::binary(vec![1u8, 2, 3, 4]))
            .await
            .expect("send");
        client.flush().await.expect("flush");
        let forwarded = try_next_binary(&mut hub_ws, READ_WAIT).await.expect("a frame");
        match RelayToHub::decode(&forwarded).expect("decodes") {
            RelayToHub::Frame {
                session_id: tag,
                frame,
            } => {
                assert_eq!(tag, session_id);
                assert_eq!(frame, vec![1u8, 2, 3, 4]);
            }
            other => panic!("expected a forwarded frame, got {other:?}"),
        }

        // Hub -> client.
        hub_ws
            .send(Message::binary(encode_hub_to_client(session_id, &[9u8, 8])))
            .await
            .expect("send");
        hub_ws.flush().await.expect("flush");
        let back = try_next_binary(&mut client, READ_WAIT).await.expect("a frame");
        match RelayToClient::decode(&back).expect("decodes") {
            RelayToClient::Frame { frame } => assert_eq!(frame, vec![9u8, 8]),
            other => panic!("expected a forwarded frame, got {other:?}"),
        }
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_hub_eviction_frees_the_client_slot_immediately() {
        let relay = start_relay(RelayConfig {
            max_clients_per_hub: 1,
            ..fast_config()
        })
        .await
        .expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;
        let session_id = match next_control(&mut client).await.expect("admitted") {
            RelayControl::ClientAdmitted { session_id, .. } => session_id,
            other => panic!("expected ClientAdmitted, got {other:?}"),
        };
        assert!(matches!(
            next_control(&mut hub_ws).await.expect("joined"),
            RelayControl::ClientJoined { .. }
        ));
        assert_eq!(relay.server.stats().clients_connected, 1);

        send_control_frame(
            &mut hub_ws,
            &RelayControl::Evict {
                session_id,
                reason: "revoked".to_string(),
            },
        )
        .await;

        match next_control_within(&mut client, READ_WAIT)
            .await
            .expect("evicted")
        {
            RelayControl::Evicted {
                session_id: evicted,
                reason,
            } => {
                assert_eq!(evicted, session_id);
                assert_eq!(reason, "revoked");
            }
            other => panic!("expected Evicted, got {other:?}"),
        }
        assert!(wait_for_close(&mut client, READ_WAIT).await);
        assert_eq!(
            relay.server.stats().clients_connected,
            0,
            "the slot must be freed at once"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn an_admitted_client_may_not_inject_control_frames() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut client).await.expect("admitted"),
            RelayControl::ClientAdmitted { .. }
        ));
        assert!(matches!(
            next_control(&mut hub_ws).await.expect("joined"),
            RelayControl::ClientJoined { .. }
        ));

        send_control_frame(&mut client, &RelayControl::Error { reason: "hi".into() }).await;
        assert!(wait_for_close(&mut client, READ_WAIT).await);
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn a_client_that_disconnects_tells_the_hub() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut hub_ws = register_hub(relay.addr, &hub).await.expect("registers");

        let mut client = connect_role(relay.addr, RelayRole::Client).await.expect("connects");
        send_control_frame(
            &mut client,
            &RelayControl::ClientHello {
                hub_id: hub.hub_id().to_string(),
                ticket: ticket_for(&hub, &device),
            },
        )
        .await;
        assert!(matches!(
            next_control(&mut client).await.expect("admitted"),
            RelayControl::ClientAdmitted { .. }
        ));
        assert!(matches!(
            next_control(&mut hub_ws).await.expect("joined"),
            RelayControl::ClientJoined { .. }
        ));
        drop(client);

        match next_control(&mut hub_ws).await.expect("left") {
            RelayControl::ClientLeft { .. } => {}
            other => panic!("expected ClientLeft, got {other:?}"),
        }
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn the_upgrade_refuses_a_url_that_names_a_hub() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let url = format!(
            "ws://{}/v1/relay?role=client&hub_id={}",
            relay.addr,
            "A".repeat(crate::wire::HUB_ID_LEN)
        );
        assert!(
            connect_async(url).await.is_err(),
            "a hub_id in the request path must be refused"
        );
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn the_upgrade_refuses_an_unknown_path() {
        let relay = start_relay(fast_config()).await.expect("relay starts");
        let url = format!("ws://{}/v1/other?role=client", relay.addr);
        assert!(connect_async(url).await.is_err());
        relay.shutdown().await;
    }
}
