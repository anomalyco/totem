//! Core bidirectional federation bridge engine shared by Hub and Edge adapters.
//!
//! Security & correctness invariants enforced on every peer session:
//! - **Never trust wire `thing_id` (Critical):** incoming wire `thing_id` values are
//!   discarded; every inbound event resolves its remapped local `Path` through the local
//!   `PathTree` (or registers a bounded local proxy Thing strictly under the peer's
//!   configured prefix and token scope), rejecting anything outside the peer's subtree.
//! - **Hard Loop Prevention (Invariant #2):** clamps incoming `hop_count` to a strict
//!   per-link budget, stamps both local `bus_id` and the peer's authenticated identity
//!   into `visited_buses`, suppresses outbound echoes, and immediately drops any incoming
//!   event whose `visited_buses` already contains local `bus_id` or whose `hop_count == 0`.
//! - **Bounded Deadlines & Correlated Response Verification:** clamps incoming
//!   `deadline_ms` (default max 60s), tracks forwarded outbound `correlation_id`s per link,
//!   and drops any unsolicited, expired, or path-mismatched inbound `Response` / `Rejection`.
//! - **Trust Boundary Enforcement:** monotonic provenance stamping via [`PeerTrustPolicy`]
//!   and strict local `GrantTable` + `GrantEpoch` enforcement through public
//!   `AdapterContext` / `PrincipalSession`.
//! - **Retained State Resync:** replays matching retained Thing states on initial connect
//!   and every reconnect.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch, Semaphore};
use wrath_adapter_sdk::wrath_core::{
    AdapterContext, BusAction, BusId, CoreError, CorrelationId, DeliveryClass, Event, EventId,
    EventKind, GrantCheck, GrantDecision, GrantEpoch, GrantTarget, KernelGrantState,
    KernelRateLimiter, Path, PathGlob, PrincipalId, PrincipalSession, RouteFilter, SchemaName,
    SchemaPattern, StreamCapabilityToken, SubscriberClass, Subscription, ThingId,
    DEFAULT_HOP_COUNT, MAX_REQUEST_DEADLINE_MS,
};
use tracing::{debug, trace, warn};

use crate::error::FederationError;
use crate::remap::PathPrefixMap;
use crate::transport::PeerTransport;
use crate::trust::PeerTrustPolicy;
use crate::wire::FederationFrame;

const MAX_HANDLED_CORRELATIONS: usize = 4096;
const MAX_FORWARDED_REQUESTS: usize = 4096;
const DEFAULT_WIRE_QUEUE_CAPACITY: usize = 256;

/// Default maximum causality hop budget accepted on any single inbound federation link.
pub const DEFAULT_MAX_INBOUND_HOPS: u8 = 8;

/// Default maximum request deadline (in milliseconds) accepted from a remote peer (60 seconds).
pub const DEFAULT_MAX_INBOUND_DEADLINE_MS: u64 = 60_000;

/// Default cap on proxy Things auto-registered per peer session under its mounted prefix.
pub const DEFAULT_MAX_PROXY_THINGS_PER_PEER: usize = 1024;

/// Observable counters for a federation peer link or hub/edge adapter.
#[derive(Debug, Default)]
pub struct BridgeMetrics {
    pub outbound_forwarded: AtomicU64,
    pub inbound_accepted: AtomicU64,
    pub inbound_loops_dropped: AtomicU64,
    pub outbound_loops_suppressed: AtomicU64,
    pub inbound_denied: AtomicU64,
    pub unsolicited_responses_dropped: AtomicU64,
    pub requests_forwarded: AtomicU64,
    pub responses_returned: AtomicU64,
    pub resync_events_sent: AtomicU64,
    pub resync_completed_received: AtomicU64,
    pub reconnects: AtomicU64,
}

impl BridgeMetrics {
    pub fn snapshot(&self) -> BridgeMetricsSnapshot {
        BridgeMetricsSnapshot {
            outbound_forwarded: self.outbound_forwarded.load(Ordering::Relaxed),
            inbound_accepted: self.inbound_accepted.load(Ordering::Relaxed),
            inbound_loops_dropped: self.inbound_loops_dropped.load(Ordering::Relaxed),
            outbound_loops_suppressed: self.outbound_loops_suppressed.load(Ordering::Relaxed),
            inbound_denied: self.inbound_denied.load(Ordering::Relaxed),
            unsolicited_responses_dropped: self
                .unsolicited_responses_dropped
                .load(Ordering::Relaxed),
            requests_forwarded: self.requests_forwarded.load(Ordering::Relaxed),
            responses_returned: self.responses_returned.load(Ordering::Relaxed),
            resync_events_sent: self.resync_events_sent.load(Ordering::Relaxed),
            resync_completed_received: self.resync_completed_received.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
        }
    }
}

/// Plain copyable snapshot of [`BridgeMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BridgeMetricsSnapshot {
    pub outbound_forwarded: u64,
    pub inbound_accepted: u64,
    pub inbound_loops_dropped: u64,
    pub outbound_loops_suppressed: u64,
    pub inbound_denied: u64,
    pub unsolicited_responses_dropped: u64,
    pub requests_forwarded: u64,
    pub responses_returned: u64,
    pub resync_events_sent: u64,
    pub resync_completed_received: u64,
    pub reconnects: u64,
}

/// Configuration for a single bidirectional federation bridge session.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Bidirectional path prefix remapping between local bus paths and wire paths.
    pub path_map: PathPrefixMap,
    /// Standing route filter selecting local events to forward to the remote peer.
    pub outbound_filter: RouteFilter,
    /// Delivery class for the local outbound route subscription.
    pub outbound_delivery: DeliveryClass,
    /// Trust boundary and provenance policy enforced on incoming remote events.
    pub trust: PeerTrustPolicy,
    /// Whether incoming `EventKind::Request` events may be executed on the local bus.
    pub allow_inbound_requests: bool,
    /// Whether outgoing `EventKind::Request` events on the local bus are forwarded remotely.
    pub allow_outbound_requests: bool,
    /// Whether outgoing `EventKind::Fact` events on the local bus are forwarded remotely.
    pub allow_outbound_facts: bool,
    /// Whether unregistered local paths strictly inside `trust.allowed_local_prefix`
    /// may auto-register a local proxy Thing on first inbound event.
    pub auto_register_proxy_things: bool,
    /// Maximum proxy Things that may be auto-registered per peer link.
    pub max_proxy_things: usize,
    /// Maximum number of concurrent in-flight remote requests executed on the local bus.
    pub max_inflight_requests: usize,
    /// Strict upper bound clamped onto incoming `causality.hop_count`.
    pub max_inbound_hops: u8,
    /// Strict upper bound clamped onto incoming request `deadline_ms`.
    pub max_inbound_deadline_ms: u64,
}

impl BridgeConfig {
    /// Constructs a fail-safe bidirectional bridge config for `path_map` and `outbound_filter`.
    pub fn new(path_map: PathPrefixMap, outbound_filter: RouteFilter) -> Self {
        Self {
            path_map,
            outbound_filter,
            outbound_delivery: DeliveryClass::Latest { capacity: 256 },
            trust: PeerTrustPolicy::untrusted(),
            allow_inbound_requests: true,
            allow_outbound_requests: true,
            allow_outbound_facts: true,
            auto_register_proxy_things: false,
            max_proxy_things: DEFAULT_MAX_PROXY_THINGS_PER_PEER,
            max_inflight_requests: 64,
            max_inbound_hops: DEFAULT_MAX_INBOUND_HOPS,
            max_inbound_deadline_ms: DEFAULT_MAX_INBOUND_DEADLINE_MS,
        }
    }
}

/// Public-API-only handle to a local Wrath `EventBus` (either an authenticated
/// remote peer's [`PrincipalSession`] on a Hub, or an [`AdapterContext`] on an Edge).
#[derive(Clone)]
pub enum BusEndpoint {
    /// Authenticated per-peer session on a Hub.
    ///
    /// Inbound Facts/Requests execute strictly through `session` (checking the peer's
    /// `PrincipalId`, `GrantTable`, `StreamCapabilityToken` scope, and live `GrantEpoch`).
    /// When `hub_ctx` is provided, the Hub adapter may register bounded proxy Things strictly
    /// under the peer's granted prefix and act as the active `RouteRole::Handler` for
    /// forwarding Hub -> Edge Requests and emitting verified Responses.
    Session {
        session: PrincipalSession,
        token: StreamCapabilityToken,
        bus_id: BusId,
        hub_ctx: Option<AdapterContext>,
        /// Sliding-window buckets for the peer's own rate limits, enforced on every forwarded
        /// Fact that is re-emitted through the Hub adapter (M6). One limiter per link, so a
        /// peer's buckets are its own and cannot be reset by reconnecting mid-window.
        rate_limiter: Arc<Mutex<KernelRateLimiter>>,
    },
    /// Supervised adapter context on an Edge node (paired with a self-session for
    /// authoritative local path-to-`ThingId` resolution).
    Adapter {
        ctx: AdapterContext,
        self_session: Option<PrincipalSession>,
    },
}

impl BusEndpoint {
    /// Creates a Hub-side peer endpoint backed by an authenticated `PrincipalSession` and token.
    pub fn from_session(
        session: PrincipalSession,
        token: StreamCapabilityToken,
        bus_id: BusId,
        hub_ctx: Option<AdapterContext>,
    ) -> Self {
        Self::Session {
            session,
            token,
            bus_id,
            hub_ctx,
            rate_limiter: Arc::new(Mutex::new(KernelRateLimiter::default())),
        }
    }

    /// Creates an Edge-side adapter endpoint.
    pub fn from_adapter(ctx: AdapterContext) -> Self {
        let self_session = ctx
            .mint_stream_token(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                3600,
            )
            .ok()
            .and_then(|tok| ctx.open_session(&tok).ok());
        Self::Adapter { ctx, self_session }
    }

    pub fn bus_id(&self) -> &BusId {
        match self {
            Self::Session { bus_id, .. } => bus_id,
            Self::Adapter { ctx, .. } => ctx.bus_id(),
        }
    }

    /// Returns a Hub-authenticated peer bus tag derived from the peer's verified `PrincipalId`,
    /// preventing a peer from defeating loop detection by spoofing `Hello.bus_id` or stripping
    /// `visited_buses`.
    pub fn authenticated_peer_bus_id(&self) -> Option<BusId> {
        match self {
            Self::Session { session, .. } => {
                Some(BusId::new(format!("peer:{}", session.principal())))
            }
            Self::Adapter { .. } => None,
        }
    }

    pub fn resolve_path(&self, path: &Path) -> Option<ThingId> {
        match self {
            Self::Session { session, .. } => session.resolve_path(path),
            Self::Adapter { self_session, .. } => {
                self_session.as_ref().and_then(|s| s.resolve_path(path))
            }
        }
    }

    /// Authoritatively resolves `local_path` in the local `PathTree`, or (when enabled and
    /// strictly inside `allowed_prefix`, token scope, and adapter `owned_prefix`) registers
    /// a bounded local proxy Thing. NEVER trusts a peer-supplied wire `thing_id`.
    pub fn resolve_or_register_local_thing(
        &self,
        local_path: &Path,
        schema: &SchemaName,
        allowed_prefix: Option<&Path>,
        auto_register: bool,
        proxy_count: &AtomicU64,
        max_proxies: usize,
    ) -> Result<ThingId, CoreError> {
        if let Some(prefix) = allowed_prefix {
            if !local_path.is_under(prefix) {
                return Err(CoreError::Denied(format!(
                    "path '{local_path}' is outside peer mounted prefix '{prefix}'"
                )));
            }
        }

        if let Some(existing) = self.resolve_path(local_path) {
            return Ok(existing);
        }

        if !auto_register {
            return Err(CoreError::PathNotFound(local_path.to_string()));
        }

        let Some(prefix) = allowed_prefix else {
            return Err(CoreError::Denied(
                "cannot auto-register proxy thing without an explicit peer mount prefix"
                    .to_string(),
            ));
        };
        if !local_path.is_under(prefix) {
            return Err(CoreError::Denied(format!(
                "path '{local_path}' is outside peer mounted prefix '{prefix}'"
            )));
        }

        if proxy_count.load(Ordering::Relaxed) >= max_proxies as u64 {
            return Err(CoreError::Denied(format!(
                "peer exceeded maximum auto-registered proxy things ({max_proxies})"
            )));
        }

        match self {
            Self::Session {
                session,
                token,
                hub_ctx: Some(ctx),
                ..
            } => {
                session.verify_active()?;
                if !token_allows_proxy_path_and_schema(token, local_path, schema) {
                    return Err(CoreError::Denied(format!(
                        "peer capability token scope does not cover '{local_path}' ({schema})"
                    )));
                }
                if !local_path.is_under(&ctx.manifest().owned_prefix) {
                    return Err(CoreError::Denied(format!(
                        "path '{local_path}' is outside hub adapter owned_prefix '{}'",
                        ctx.manifest().owned_prefix
                    )));
                }
                match ctx.register_thing(local_path.clone(), vec![schema.clone()], Vec::new()) {
                    Ok(tid) => {
                        proxy_count.fetch_add(1, Ordering::Relaxed);
                        Ok(tid)
                    }
                    Err(CoreError::PathAlreadyMounted(_)) => self
                        .resolve_path(local_path)
                        .ok_or_else(|| CoreError::PathNotFound(local_path.to_string())),
                    Err(e) => Err(e),
                }
            }
            Self::Session { hub_ctx: None, .. } => {
                Err(CoreError::PathNotFound(local_path.to_string()))
            }
            Self::Adapter { ctx, .. } => {
                if !local_path.is_under(&ctx.manifest().owned_prefix) {
                    return Err(CoreError::PathNotFound(local_path.to_string()));
                }
                match ctx.register_thing(local_path.clone(), vec![schema.clone()], Vec::new()) {
                    Ok(tid) => {
                        proxy_count.fetch_add(1, Ordering::Relaxed);
                        Ok(tid)
                    }
                    Err(CoreError::PathAlreadyMounted(_)) => self
                        .resolve_path(local_path)
                        .ok_or_else(|| CoreError::PathNotFound(local_path.to_string())),
                    Err(e) => Err(e),
                }
            }
        }
    }

    pub fn verify_active(&self) -> Result<(), CoreError> {
        match self {
            Self::Session { session, .. } => session.verify_active(),
            Self::Adapter { .. } => Ok(()),
        }
    }

    pub fn emit(&self, event: Event) -> Result<EventId, CoreError> {
        match self {
            Self::Session { session, .. } => session.emit(event),
            Self::Adapter { ctx, .. } => ctx.emit(event),
        }
    }

    /// Emits a verified correlated `Response` for a request previously forwarded by this link.
    ///
    /// On a Hub session, verifies the peer's live `GrantEpoch` and token scope before emitting
    /// through the Hub adapter's `Handler` principal so `wrath-core` H2 responder checks match
    /// the Hub's active handler route.
    pub fn emit_forwarded_response(&self, event: Event) -> Result<EventId, CoreError> {
        match self {
            Self::Session {
                session,
                token,
                hub_ctx,
                ..
            } => {
                session.verify_active()?;
                if !token.allows_event(event.thing_id, &event.path, &event.schema) {
                    return Err(CoreError::Denied(format!(
                        "peer capability token scope does not permit response on '{}' ({})",
                        event.path, event.schema
                    )));
                }
                if let Some(ctx) = hub_ctx {
                    ctx.emit(event)
                } else {
                    session.emit(event)
                }
            }
            Self::Adapter { ctx, .. } => ctx.emit(event),
        }
    }

    /// Emits a verified inbound forwarded `Fact` received from the authenticated peer.
    ///
    /// Invariant 1 (owner-fact rule): on a Thing that declares an owner, only that owner may
    /// emit a `Fact` — no `Emit` grant, however broad, lets another principal replace the
    /// retained state of an owned Thing. Every Hub proxy Thing under a peer's mounted prefix is
    /// registered through `hub_ctx.register_thing`, so the Hub federation adapter owns it and
    /// the peer's session can never emit Facts on it.
    ///
    /// On a Hub session with a `hub_ctx`, a forwarded Fact whose authoritative local Thing is
    /// owned by another principal is therefore re-emitted through `hub_ctx` (the authoritative
    /// owner, so `event.emitter` becomes the Hub adapter's principal) AFTER independently
    /// re-verifying the peer's own authority:
    /// 1. `session.verify_active()` — the capability token and its `GrantEpoch` are still live,
    /// 2. the token's `(target, schema)` scope covers the resolved local `(thing_id, path, schema)`,
    ///    and
    /// 3. the peer's **full** [`GrantCheck`] for `Emit` evaluates to `Allow` under
    ///    `wrath-core`'s own grant evaluation, with every matching rate-limit bucket enforced
    ///    atomically (M6). That is what preserves the peer's `max_rate`, `max_hops` and
    ///    `deny_tainted_llm` constraints on this path: a hand-rolled "is there an Allow and no
    ///    Deny" scan silently dropped all three.
    ///
    /// # What is and is not preserved
    ///
    /// `causality` (`visited_buses`, hop budget, trace), `payload`, `schema`, `path` and the
    /// locally resolved `thing_id` are preserved untouched, and the **taint flags** of
    /// `provenance` (`tainted_by_external`, `llm_derived`) survive monotonically because the bus
    /// merges them rather than replacing them — so a `deny_tainted_llm` constraint still sees the
    /// peer's taint.
    ///
    /// `provenance.origin` is **not** preserved on this path, and must not be claimed to be: the
    /// bus stamps `Origin` authoritatively from the emitting principal's registered
    /// [`wrath_adapter_sdk::wrath_core::PrincipalKind`], and on this path the emitter is the Hub adapter. The peer's
    /// own classification therefore reads as `Adapter` here. That is a deliberate consequence of
    /// re-emitting through the Thing's owner; a Fact on an unowned Thing keeps the stricter
    /// `session.emit` path, where the peer's own identity and bus-stamped `Origin` stay exactly
    /// as before.
    pub fn emit_forwarded_fact(&self, event: Event) -> Result<EventId, CoreError> {
        match self {
            Self::Session {
                session,
                token,
                hub_ctx,
                rate_limiter,
                ..
            } => {
                session.verify_active()?;
                let Some(ctx) = hub_ctx else {
                    return session.emit(event);
                };
                let owner = local_thing_owner(session, event.thing_id)?;
                if owner.as_ref() == Some(session.principal()) || owner.is_none() {
                    // Unowned Thing (or one the peer itself owns): the kernel's own `Emit` grant
                    // check plus the peer's bus-stamped provenance apply unchanged.
                    return session.emit(event);
                }
                if !token.allows_event(event.thing_id, &event.path, &event.schema) {
                    return Err(CoreError::Denied(format!(
                        "peer capability token scope does not permit fact on '{}' ({})",
                        event.path, event.schema
                    )));
                }
                verify_peer_emit_authority(session, rate_limiter, &event)?;
                // `ctx.emit` stamps the Hub adapter's principal — the authoritative owner of the
                // proxy Thing — while preserving causality, payload, schema, path and the
                // monotonic taint flags of provenance.
                ctx.emit(event)
            }
            Self::Adapter { ctx, .. } => ctx.emit(event),
        }
    }

    pub async fn request(&self, event: Event) -> Result<Event, CoreError> {
        match self {
            Self::Session { session, .. } => session.request(event).await,
            Self::Adapter { ctx, .. } => ctx.request(event).await,
        }
    }

    /// Subscribes to outbound events on the local bus.
    ///
    /// For Hub sessions with `enable_handler_anchor = true`, `session.subscribe` strictly
    /// enforces the peer's `Receive` grants, `SubscriberClass`, `ephemeral` protection, and
    /// token scope, while a lightweight `hub_ctx.subscribe` anchor registers the Hub adapter
    /// as an active `RouteRole::Handler` so local `bus.request()` calls route across the link.
    pub fn subscribe_outbound(
        &self,
        filter: RouteFilter,
        delivery: DeliveryClass,
        enable_handler_anchor: bool,
    ) -> Result<(Subscription, Option<Subscription>), CoreError> {
        match self {
            Self::Session {
                session, hub_ctx, ..
            } => {
                let primary = session.subscribe(filter.clone(), delivery)?;
                let anchor = if enable_handler_anchor {
                    hub_ctx.as_ref().map(|ctx| {
                        ctx.subscribe(
                            filter.with_retained(false),
                            DeliveryClass::Latest { capacity: 1 },
                        )
                    })
                } else {
                    None
                };
                Ok((primary, anchor))
            }
            Self::Adapter { ctx, .. } => {
                let primary = if enable_handler_anchor {
                    ctx.subscribe(filter, delivery)
                } else {
                    ctx.subscribe_observer(filter, delivery)
                };
                Ok((primary, None))
            }
        }
    }

    pub fn epoch_watcher(&self) -> Option<(GrantEpoch, watch::Receiver<GrantEpoch>)> {
        match self {
            Self::Session { session, .. } => {
                Some((session.grant_epoch(), session.watch_epoch()))
            }
            Self::Adapter { .. } => None,
        }
    }
}

fn token_allows_proxy_path_and_schema(
    token: &StreamCapabilityToken,
    local_path: &Path,
    schema: &SchemaName,
) -> bool {
    if !token.schema.matches(schema) {
        return false;
    }
    match &token.target {
        GrantTarget::ExactPath(p) => p == local_path,
        GrantTarget::PathGlob(glob) => glob.matches(local_path),
        // A ThingId-pinned token cannot auto-register brand-new paths.
        GrantTarget::Thing(_) => false,
    }
}

/// Returns the registered owner of `thing_id` as visible to this peer session.
///
/// `PrincipalSession::list_paths` is the only public-API view of a Thing's registered owner,
/// and it only reports Things inside the peer's `Receive` grants and token scope. A Thing that
/// is not visible is reported as unowned, which keeps the caller on the stricter
/// `session.emit` path (fail-closed: the kernel then rejects a Fact on an owned Thing).
fn local_thing_owner(
    session: &PrincipalSession,
    thing_id: ThingId,
) -> Result<Option<PrincipalId>, CoreError> {
    Ok(session
        .list_paths()?
        .into_iter()
        .find(|rec| rec.thing_id == thing_id)
        .and_then(|rec| rec.owner))
}

/// Re-verifies the peer's own live `Emit` authority for `event` before a forwarded Fact is
/// re-emitted through the Hub adapter (which owns the proxy Thing).
///
/// This runs `wrath-core`'s **own** grant evaluation over the peer's live grants instead of a
/// hand-rolled scan, so every rule the kernel applies applies here: monotone `Deny`-wins,
/// most-specific-wins, `Ask` failing closed, the newly-mounted-Thing downgrade, and — the point
/// of M6 — the combined constraints `max_hops` and `deny_tainted_llm`, plus the rate-limit
/// buckets, which are enforced atomically through `limiter`.
///
/// `subscriber_class` is `Standard` because this is an `Emit` check: the ephemeral-schema
/// invariant only binds `Receive`. A schema the peer cannot see is refused outright rather than
/// evaluated against a guessed safety class.
///
/// This never widens what the peer may do: it can only reject.
fn verify_peer_emit_authority(
    session: &PrincipalSession,
    limiter: &Mutex<KernelRateLimiter>,
    event: &Event,
) -> Result<(), CoreError> {
    let now = Utc::now();

    // The peer's own non-expired grants, re-installed into a scratch kernel grant state so the
    // kernel's evaluator — not a re-implementation of it — decides.
    let mut state = KernelGrantState::new();
    for grant in session.list_grants()? {
        state.add_grant(grant, now)?;
    }

    let schema = session
        .list_schemas()?
        .into_iter()
        .find(|schema| schema.name == event.schema)
        .ok_or_else(|| {
            CoreError::Denied(format!(
                "peer '{}' cannot see schema '{}', so its emit authority cannot be verified",
                session.principal(),
                event.schema
            ))
        })?;
    let mounted_at = session
        .list_paths()?
        .into_iter()
        .find(|record| record.thing_id == event.thing_id)
        .and_then(|record| {
            record
                .mount_timestamps
                .get(event.path.as_str())
                .copied()
                .or(Some(record.created_at))
        });

    let check = GrantCheck {
        principal: session.principal(),
        subscriber_class: SubscriberClass::Standard,
        action: BusAction::Emit,
        thing_id: event.thing_id,
        path: &event.path,
        schema: &event.schema,
        schema_ephemeral: schema.ephemeral,
        schema_safety: schema.safety,
        thing_mounted_at: mounted_at,
        provenance: event.provenance(),
        hop_count: event.causality.hop_count,
        now,
    };
    let (decision, rate_limits) = state.evaluate_with_limits(&check);
    match decision {
        GrantDecision::Allow { .. } => {}
        GrantDecision::Ask { reason, .. } => {
            return Err(CoreError::Denied(format!(
                "peer '{}' may not emit on '{}' ({}) without approval: {reason}",
                session.principal(),
                event.path,
                event.schema
            )))
        }
        GrantDecision::Deny(reason) => {
            return Err(CoreError::Denied(format!(
                "peer '{}' may not emit on '{}' ({}): {reason}",
                session.principal(),
                event.path,
                event.schema
            )))
        }
    }

    if !rate_limits.is_empty() {
        let now_ns = now
            .timestamp_nanos_opt()
            .unwrap_or_else(|| now.timestamp_micros().saturating_mul(1_000))
            .max(0) as u64;
        limiter
            .lock()
            .check_and_record_all(&rate_limits, now_ns)
            .map_err(|retry_after_ms| CoreError::RateLimited { retry_after_ms })?;
    }
    Ok(())
}

#[derive(Default)]
struct BoundedCorrelationSet {
    order: VecDeque<CorrelationId>,
    set: HashSet<CorrelationId>,
}

impl BoundedCorrelationSet {
    fn insert(&mut self, id: CorrelationId) {
        if self.set.contains(&id) {
            return;
        }
        if self.order.len() >= MAX_HANDLED_CORRELATIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.order.push_back(id);
        self.set.insert(id);
    }

    fn contains(&self, id: &CorrelationId) -> bool {
        self.set.contains(id)
    }
}

#[derive(Debug, Clone)]
struct ForwardedRequestEntry {
    local_thing_id: ThingId,
    local_path: Path,
    expires_at: Instant,
}

/// Per-link table of outbound requests forwarded to the remote peer.
///
/// Only `Response` frames matching an active, unexpired entry in this table are accepted.
#[derive(Default)]
struct ForwardedRequestTable {
    order: VecDeque<CorrelationId>,
    entries: HashMap<CorrelationId, ForwardedRequestEntry>,
}

impl ForwardedRequestTable {
    fn prune_expired(&mut self, now: Instant) {
        while let Some(&front) = self.order.front() {
            let expired = self
                .entries
                .get(&front)
                .is_none_or(|e| now >= e.expires_at);
            if expired {
                self.order.pop_front();
                self.entries.remove(&front);
            } else {
                break;
            }
        }
    }

    fn record(&mut self, id: CorrelationId, entry: ForwardedRequestEntry, now: Instant) {
        self.prune_expired(now);
        if self.entries.contains_key(&id) {
            return;
        }
        while self.entries.len() >= MAX_FORWARDED_REQUESTS {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(id);
        self.entries.insert(id, entry);
    }

    fn take_valid(&mut self, id: &CorrelationId, now: Instant) -> Option<ForwardedRequestEntry> {
        self.prune_expired(now);
        let entry = self.entries.remove(id)?;
        if now >= entry.expires_at {
            return None;
        }
        Some(entry)
    }
}

/// Runs a bidirectional federation bridge session over an already-handshaked [`PeerTransport`].
///
/// Exits cleanly when the peer disconnects, `shutdown` fires, or a `PrincipalSession`'s
/// `GrantEpoch` is revoked.
pub async fn run_bridge_session(
    endpoint: BusEndpoint,
    remote_bus_id: BusId,
    transport: PeerTransport,
    config: BridgeConfig,
    metrics: Arc<BridgeMetrics>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), FederationError> {
    let local_bus_id = endpoint.bus_id().clone();
    if local_bus_id == remote_bus_id {
        return Err(FederationError::LoopDetected(format!(
            "refusing to bridge bus '{local_bus_id}' to itself"
        )));
    }
    let auth_peer_bus_id = endpoint.authenticated_peer_bus_id();

    let PeerTransport {
        mut sender,
        mut receiver,
    } = transport;

    let (wire_tx, mut wire_rx) = mpsc::channel::<FederationFrame>(DEFAULT_WIRE_QUEUE_CAPACITY);

    let writer_handle = tokio::spawn(async move {
        while let Some(frame) = wire_rx.recv().await {
            if sender.send(frame).await.is_err() {
                break;
            }
        }
        let _ = sender.close().await;
    });

    let (sub, _handler_anchor) = endpoint.subscribe_outbound(
        config.outbound_filter.clone(),
        config.outbound_delivery,
        config.allow_outbound_requests,
    )?;

    let handled_correlations = Arc::new(Mutex::new(BoundedCorrelationSet::default()));
    let forwarded_requests = Arc::new(Mutex::new(ForwardedRequestTable::default()));
    let inflight_semaphore = Arc::new(Semaphore::new(config.max_inflight_requests.max(1)));
    let proxy_count = Arc::new(AtomicU64::new(0));

    // 1. Drain initial retained snapshot immediately (closing boot & reconnect races).
    if config.outbound_filter.include_retained {
        let mut replayed = 0u64;
        while let Some(delivery) = sub.try_recv() {
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            if let Some(frame) = prepare_outbound_frame(
                delivery.event,
                &local_bus_id,
                &remote_bus_id,
                auth_peer_bus_id.as_ref(),
                &config,
                &handled_correlations,
                &forwarded_requests,
                &metrics,
            ) {
                if wire_tx.send(frame).await.is_err() {
                    drop(wire_tx);
                    let _ = tokio::time::timeout(Duration::from_secs(1), writer_handle).await;
                    return Err(FederationError::Disconnected);
                }
                replayed += 1;
                metrics.resync_events_sent.fetch_add(1, Ordering::Relaxed);
                metrics.outbound_forwarded.fetch_add(1, Ordering::Relaxed);
            }
        }
        let _ = wire_tx
            .send(FederationFrame::ResyncComplete {
                bus_id: local_bus_id.clone(),
                replayed,
            })
            .await;
    }

    let mut epoch_watch = endpoint.epoch_watcher();

    // 2. Main bidirectional event loop.
    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Some((initial_epoch, ref rx)) = epoch_watch {
            if *rx.borrow() != initial_epoch || endpoint.verify_active().is_err() {
                let _ = wire_tx
                    .send(FederationFrame::Error {
                        code: "epoch_revoked".to_string(),
                        message: "grant epoch invalidated".to_string(),
                        fatal: true,
                    })
                    .await;
                break;
            }
        }

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            epoch_changed = wait_epoch_change(&mut epoch_watch) => {
                if epoch_changed {
                    let _ = wire_tx
                        .send(FederationFrame::Error {
                            code: "epoch_revoked".to_string(),
                            message: "grant epoch invalidated".to_string(),
                            fatal: true,
                        })
                        .await;
                    break;
                }
            }
            maybe_delivery = sub.recv() => {
                let Some(delivery) = maybe_delivery else {
                    break;
                };
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                if let Some(frame) = prepare_outbound_frame(
                    delivery.event,
                    &local_bus_id,
                    &remote_bus_id,
                    auth_peer_bus_id.as_ref(),
                    &config,
                    &handled_correlations,
                    &forwarded_requests,
                    &metrics,
                ) {
                    if wire_tx.send(frame).await.is_err() {
                        break;
                    }
                    metrics.outbound_forwarded.fetch_add(1, Ordering::Relaxed);
                }
            }
            incoming = receiver.recv() => {
                let frame = match incoming {
                    Ok(Some(f)) => f,
                    Ok(None) => break,
                    Err(err) => {
                        debug!(error = %err, "federation peer transport receive error");
                        break;
                    }
                };
                let should_close = handle_inbound_frame(
                    frame,
                    &endpoint,
                    &local_bus_id,
                    &remote_bus_id,
                    auth_peer_bus_id.as_ref(),
                    &config,
                    &handled_correlations,
                    &forwarded_requests,
                    &inflight_semaphore,
                    &proxy_count,
                    &wire_tx,
                    &metrics,
                ).await;
                if should_close {
                    break;
                }
            }
        }
    }

    drop(_handler_anchor);
    drop(sub);
    drop(wire_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_handle).await;
    Ok(())
}

async fn wait_epoch_change(
    epoch_watch: &mut Option<(GrantEpoch, watch::Receiver<GrantEpoch>)>,
) -> bool {
    match epoch_watch {
        Some((initial, rx)) => {
            if *rx.borrow() != *initial {
                return true;
            }
            match rx.changed().await {
                Ok(()) => *rx.borrow() != *initial,
                Err(_) => true,
            }
        }
        None => std::future::pending::<bool>().await,
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_outbound_frame(
    mut event: Event,
    local_bus_id: &BusId,
    remote_bus_id: &BusId,
    auth_peer_bus_id: Option<&BusId>,
    config: &BridgeConfig,
    handled_correlations: &Mutex<BoundedCorrelationSet>,
    forwarded_requests: &Mutex<ForwardedRequestTable>,
    metrics: &BridgeMetrics,
) -> Option<FederationFrame> {
    let request_meta = match event.kind {
        EventKind::Fact => {
            if !config.allow_outbound_facts {
                return None;
            }
            None
        }
        EventKind::Request {
            correlation_id,
            deadline_ms,
        } => {
            if !config.allow_outbound_requests {
                return None;
            }
            Some((correlation_id, deadline_ms))
        }
        EventKind::Response { correlation_id } | EventKind::Rejection { correlation_id, .. } => {
            if handled_correlations.lock().contains(&correlation_id) {
                return None;
            }
            // Unsolicited local responses/rejections are never forwarded across federation.
            return None;
        }
    };

    // Outbound loop suppression (Invariant #2): never echo an event back to a bus that already saw it.
    let already_visited_remote = event.causality.visited_buses.contains(remote_bus_id)
        || auth_peer_bus_id.is_some_and(|id| event.causality.visited_buses.contains(id));
    if already_visited_remote || event.causality.hop_count == 0 {
        metrics
            .outbound_loops_suppressed
            .fetch_add(1, Ordering::Relaxed);
        return None;
    }

    // Stamp local bus_id so the remote peer always sees our bus in visited_buses
    // (essential for retained events replayed from in-memory cache prior to dispatch).
    if !event.causality.visited_buses.contains(local_bus_id) {
        event.causality.visited_buses.push(local_bus_id.clone());
    }

    // Remap local path to wire path; events outside our mapped local_prefix are not forwarded.
    let local_path = event.path.clone();
    let local_thing_id = event.thing_id;
    let wire_path = config.path_map.to_wire(&event.path)?;
    event.path = wire_path;

    // Record forwarded outbound requests so inbound Responses are accepted ONLY for
    // active correlations forwarded by THIS link.
    if let Some((correlation_id, deadline_ms)) = request_meta {
        let clamped_ms = deadline_ms.clamp(1, MAX_REQUEST_DEADLINE_MS);
        let now = Instant::now();
        // Add a modest grace buffer above deadline_ms for wire transit.
        let ttl = Duration::from_millis(clamped_ms.saturating_add(5_000));
        forwarded_requests.lock().record(
            correlation_id,
            ForwardedRequestEntry {
                local_thing_id,
                local_path,
                expires_at: now + ttl,
            },
            now,
        );
    }

    Some(FederationFrame::event(event))
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_frame(
    frame: FederationFrame,
    endpoint: &BusEndpoint,
    local_bus_id: &BusId,
    remote_bus_id: &BusId,
    auth_peer_bus_id: Option<&BusId>,
    config: &BridgeConfig,
    handled_correlations: &Arc<Mutex<BoundedCorrelationSet>>,
    forwarded_requests: &Arc<Mutex<ForwardedRequestTable>>,
    inflight_semaphore: &Arc<Semaphore>,
    proxy_count: &Arc<AtomicU64>,
    wire_tx: &mpsc::Sender<FederationFrame>,
    metrics: &Arc<BridgeMetrics>,
) -> bool {
    match frame {
        FederationFrame::Ping { seq } => {
            let _ = wire_tx.send(FederationFrame::Pong { seq }).await;
            false
        }
        FederationFrame::Pong { seq } => {
            trace!(seq, "received federation pong");
            false
        }
        FederationFrame::ResyncComplete { bus_id, replayed } => {
            debug!(%bus_id, replayed, "peer completed retained state resync");
            metrics
                .resync_completed_received
                .fetch_add(1, Ordering::Relaxed);
            false
        }
        FederationFrame::Error {
            code,
            message,
            fatal,
        } => {
            warn!(%code, %message, fatal, "received federation error frame from peer");
            fatal
        }
        FederationFrame::Hello { .. } | FederationFrame::Welcome { .. } => {
            let _ = wire_tx
                .send(FederationFrame::Error {
                    code: "unexpected_handshake".to_string(),
                    message: "handshake frame received after session establishment".to_string(),
                    fatal: false,
                })
                .await;
            false
        }
        FederationFrame::Event { event } => {
            let mut event = *event;

            // 1. Hard Loop Prevention (Invariant #2):
            //    - Always drop hop_count == 0 or max_hops == 0 immediately.
            //    - For Facts and Requests, drop immediately if local_bus_id is already in
            //      visited_buses. (Verified single-use return-leg Responses for a request
            //      forwarded by THIS link naturally inherited local_bus_id from the forward leg
            //      under hardened wrath-core causality inheritance; those are strictly gated
            //      by `forwarded_requests.take_valid` below.)
            let max_hops = config.max_inbound_hops.min(DEFAULT_HOP_COUNT);
            let is_return_leg_response = matches!(
                event.kind,
                EventKind::Response { .. } | EventKind::Rejection { .. }
            );
            if event.causality.hop_count == 0
                || max_hops == 0
                || (!is_return_leg_response && event.causality.visited_buses.contains(local_bus_id))
            {
                metrics
                    .inbound_loops_dropped
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }

            // Clamp incoming hop_count strictly to this link's inbound hop budget.
            event.causality.hop_count = event.causality.hop_count.min(max_hops);

            // Always stamp remote peer's bus_id AND authenticated peer identity locally
            // (never trusting a peer that stripped visited_buses).
            if !event.causality.visited_buses.contains(remote_bus_id) {
                event.causality.visited_buses.push(remote_bus_id.clone());
            }
            if let Some(auth_id) = auth_peer_bus_id {
                if !event.causality.visited_buses.contains(auth_id) {
                    event.causality.visited_buses.push(auth_id.clone());
                }
            }

            // 2. Path Prefix Remapping (wire -> local). If wire path doesn't match remote_prefix,
            //    leave it unmapped so trust boundary & local PathTree/GrantTable reject it.
            let original_wire_path = event.path.clone();
            if let Some(mapped_local) = config.path_map.from_wire(&event.path) {
                event.path = mapped_local;
            }

            // 3. Trust boundary: a peer's events are untrusted until paired.
            if let Some(allowed_prefix) = &config.trust.allowed_local_prefix {
                if !event.path.is_under(allowed_prefix) {
                    metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                    let _ = wire_tx
                        .send(FederationFrame::Error {
                            code: "denied".to_string(),
                            message: format!(
                                "path '{}' is outside peer mounted prefix '{}'",
                                event.path, allowed_prefix
                            ),
                            fatal: false,
                        })
                        .await;
                    return false;
                }
            }
            event.inherit_taint(&config.trust.apply_inbound_provenance(&event.provenance()));

            // 4. Handle by EventKind:
            //    - NEVER trust wire `thing_id`!
            //    - Responses/Rejections are accepted ONLY for correlation_ids forwarded by THIS link.
            //    - Requests clamp `deadline_ms` strictly to this link's budget.
            match event.kind {
                EventKind::Response { correlation_id } => {
                    let Some(forwarded) =
                        forwarded_requests
                            .lock()
                            .take_valid(&correlation_id, Instant::now())
                    else {
                        metrics
                            .unsolicited_responses_dropped
                            .fetch_add(1, Ordering::Relaxed);
                        metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                        let _ = wire_tx
                            .send(FederationFrame::Error {
                                code: "unsolicited_response".to_string(),
                                message: format!(
                                    "correlation_id {correlation_id} was not forwarded by this link"
                                ),
                                fatal: false,
                            })
                            .await;
                        return false;
                    };

                    if event.path != forwarded.local_path {
                        metrics
                            .unsolicited_responses_dropped
                            .fetch_add(1, Ordering::Relaxed);
                        metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                        let _ = wire_tx
                            .send(FederationFrame::Error {
                                code: "denied".to_string(),
                                message: format!(
                                    "response path '{}' does not match forwarded request path '{}'",
                                    event.path, forwarded.local_path
                                ),
                                fatal: false,
                            })
                            .await;
                        return false;
                    }

                    // Authoritatively re-resolve local path — NEVER accept wire thing_id!
                    let Some(resolved_tid) = endpoint.resolve_path(&forwarded.local_path) else {
                        metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                        let _ = wire_tx
                            .send(FederationFrame::Error {
                                code: "denied".to_string(),
                                message: format!(
                                    "forwarded request path '{}' is no longer mounted",
                                    forwarded.local_path
                                ),
                                fatal: false,
                            })
                            .await;
                        return false;
                    };
                    if resolved_tid != forwarded.local_thing_id {
                        metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                        let _ = wire_tx
                            .send(FederationFrame::Error {
                                code: "denied".to_string(),
                                message: "target thing identity changed while request was in flight"
                                    .to_string(),
                                fatal: false,
                            })
                            .await;
                        return false;
                    }
                    event.thing_id = resolved_tid;
                    // Remove our own forward-leg bus_id from the single-use return-leg Response
                    // while retaining remote_bus_id and auth_peer_bus_id so it can resolve our
                    // pending request on this bus without ever echoing back to the remote peer.
                    event
                        .causality
                        .visited_buses
                        .retain(|b| b != local_bus_id);

                    match endpoint.emit_forwarded_response(event) {
                        Ok(_) => {
                            metrics.inbound_accepted.fetch_add(1, Ordering::Relaxed);
                            false
                        }
                        Err(CoreError::LoopDetected(_)) => {
                            metrics
                                .inbound_loops_dropped
                                .fetch_add(1, Ordering::Relaxed);
                            false
                        }
                        Err(CoreError::InvalidToken(msg)) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "epoch_revoked".to_string(),
                                    message: msg,
                                    fatal: true,
                                })
                                .await;
                            true
                        }
                        Err(CoreError::Denied(msg)) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "denied".to_string(),
                                    message: msg,
                                    fatal: false,
                                })
                                .await;
                            false
                        }
                        Err(err) => {
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "response_failed".to_string(),
                                    message: err.to_string(),
                                    fatal: false,
                                })
                                .await;
                            false
                        }
                    }
                }
                EventKind::Rejection { correlation_id, .. } => {
                    // Rejections are bus-only in hardened wrath-core (H2); drop unsolicited ones
                    // and consume known correlation entries cleanly without calling bus.emit().
                    let known = forwarded_requests
                        .lock()
                        .take_valid(&correlation_id, Instant::now());
                    if known.is_none() {
                        metrics
                            .unsolicited_responses_dropped
                            .fetch_add(1, Ordering::Relaxed);
                        metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                        let _ = wire_tx
                            .send(FederationFrame::Error {
                                code: "unsolicited_response".to_string(),
                                message: format!(
                                    "rejection for unknown correlation_id {correlation_id}"
                                ),
                                fatal: false,
                            })
                            .await;
                    } else {
                        debug!(
                            %correlation_id,
                            "remote peer rejected forwarded request"
                        );
                    }
                    false
                }
                EventKind::Request {
                    correlation_id,
                    deadline_ms,
                } => {
                    if !config.allow_inbound_requests {
                        metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                        let _ = wire_tx
                            .send(FederationFrame::Error {
                                code: "denied".to_string(),
                                message: "inbound requests are disabled on this federation link"
                                    .to_string(),
                                fatal: false,
                            })
                            .await;
                        return false;
                    }

                    // Clamp incoming request deadline strictly.
                    let max_deadline = config
                        .max_inbound_deadline_ms
                        .clamp(1, MAX_REQUEST_DEADLINE_MS);
                    let clamped_deadline = deadline_ms.clamp(1, max_deadline);
                    event.kind = EventKind::Request {
                        correlation_id,
                        deadline_ms: clamped_deadline,
                    };

                    // Authoritatively resolve local path — NEVER trust wire thing_id!
                    let resolved_tid = match endpoint.resolve_or_register_local_thing(
                        &event.path,
                        &event.schema,
                        config.trust.allowed_local_prefix.as_ref(),
                        false, // Requests NEVER auto-register proxy Things.
                        proxy_count,
                        config.max_proxy_things,
                    ) {
                        Ok(tid) => tid,
                        Err(err) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "denied".to_string(),
                                    message: err.to_string(),
                                    fatal: false,
                                })
                                .await;
                            return false;
                        }
                    };
                    event.thing_id = resolved_tid;

                    let Ok(permit) = Arc::clone(inflight_semaphore).try_acquire_owned() else {
                        let _ = wire_tx
                            .send(FederationFrame::Error {
                                code: "overloaded".to_string(),
                                message: "max in-flight federated requests exceeded".to_string(),
                                fatal: false,
                            })
                            .await;
                        return false;
                    };

                    // Record correlation_id BEFORE dispatching so the local outbound subscription
                    // never duplicates the Response/Rejection over the wire.
                    handled_correlations.lock().insert(correlation_id);
                    metrics.requests_forwarded.fetch_add(1, Ordering::Relaxed);

                    let endpoint_clone = endpoint.clone();
                    let local_bus_clone = local_bus_id.clone();
                    let path_map = config.path_map.clone();
                    let wire_tx_clone = wire_tx.clone();
                    let metrics_clone = Arc::clone(metrics);

                    tokio::spawn(async move {
                        let _permit = permit;
                        match endpoint_clone.request(event).await {
                            Ok(mut outcome) => {
                                metrics_clone
                                    .inbound_accepted
                                    .fetch_add(1, Ordering::Relaxed);
                                if !outcome.causality.visited_buses.contains(&local_bus_clone) {
                                    outcome
                                        .causality
                                        .visited_buses
                                        .push(local_bus_clone.clone());
                                }
                                outcome.path = path_map
                                    .to_wire(&outcome.path)
                                    .unwrap_or(original_wire_path);
                                if wire_tx_clone
                                    .send(FederationFrame::event(outcome))
                                    .await
                                    .is_ok()
                                {
                                    metrics_clone
                                        .responses_returned
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(CoreError::InvalidToken(msg)) => {
                                metrics_clone.inbound_denied.fetch_add(1, Ordering::Relaxed);
                                let _ = wire_tx_clone
                                    .send(FederationFrame::Error {
                                        code: "epoch_revoked".to_string(),
                                        message: msg,
                                        fatal: true,
                                    })
                                    .await;
                            }
                            Err(CoreError::Denied(msg)) => {
                                metrics_clone.inbound_denied.fetch_add(1, Ordering::Relaxed);
                                let _ = wire_tx_clone
                                    .send(FederationFrame::Error {
                                        code: "denied".to_string(),
                                        message: msg,
                                        fatal: false,
                                    })
                                    .await;
                            }
                            Err(err) => {
                                let _ = wire_tx_clone
                                    .send(FederationFrame::Error {
                                        code: "request_failed".to_string(),
                                        message: err.to_string(),
                                        fatal: false,
                                    })
                                    .await;
                            }
                        }
                    });
                    false
                }
                EventKind::Fact => {
                    // Authoritatively resolve or proxy-register local path — NEVER trust wire thing_id!
                    let resolved_tid = match endpoint.resolve_or_register_local_thing(
                        &event.path,
                        &event.schema,
                        config.trust.allowed_local_prefix.as_ref(),
                        config.auto_register_proxy_things,
                        proxy_count,
                        config.max_proxy_things,
                    ) {
                        Ok(tid) => tid,
                        Err(CoreError::InvalidToken(msg)) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "epoch_revoked".to_string(),
                                    message: msg,
                                    fatal: true,
                                })
                                .await;
                            return true;
                        }
                        Err(err) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "denied".to_string(),
                                    message: err.to_string(),
                                    fatal: false,
                                })
                                .await;
                            return false;
                        }
                    };
                    event.thing_id = resolved_tid;

                    match endpoint.emit_forwarded_fact(event) {
                        Ok(_) => {
                            metrics.inbound_accepted.fetch_add(1, Ordering::Relaxed);
                            false
                        }
                        Err(CoreError::LoopDetected(_)) => {
                            metrics
                                .inbound_loops_dropped
                                .fetch_add(1, Ordering::Relaxed);
                            false
                        }
                        Err(CoreError::Denied(msg)) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "denied".to_string(),
                                    message: msg,
                                    fatal: false,
                                })
                                .await;
                            false
                        }
                        Err(CoreError::InvalidToken(msg)) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "epoch_revoked".to_string(),
                                    message: msg,
                                    fatal: true,
                                })
                                .await;
                            true
                        }
                        Err(err) => {
                            metrics.inbound_denied.fetch_add(1, Ordering::Relaxed);
                            let _ = wire_tx
                                .send(FederationFrame::Error {
                                    code: "emit_failed".to_string(),
                                    message: err.to_string(),
                                    fatal: false,
                                })
                                .await;
                            false
                        }
                    }
                }
            }
        }
    }
}
