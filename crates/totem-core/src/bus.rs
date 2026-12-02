//! EventBus: in-memory event router enforcing all Totem invariants.
//!
//! Stores nothing on disk. Holds only:
//! - in-memory `retained` last-value map (`(ThingId, SchemaName) -> Event`, Invariant 5)
//! - active `Route` subscriptions (Invariant 4)
//! - in-memory rate-limit counters (Invariant 3, M1 combined across matching grants)
//! - bounded in-memory causality/provenance ring for monotonic `caused_by`,
//!   bus-enforced `hop_count`, and `visited_buses` (Invariants 2 & 9, C4, M3)
//! - pending request waiters (owner-bound, H2, M4) and suspended `Ask` approvals
//!   with RAII drop guards and per-principal caps (Invariants 6 & 8, C3, H5, M5).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Duration, Utc};
use parking_lot::RwLock;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::error::{CoreError, RejectionReason};
use crate::event::{
    compute_request_payload_hash, BusId, Causality, CorrelationId, Event, EventId, EventKind,
    GrantApprovalPayload, GrantAskPayload, Origin, Provenance, DEFAULT_HOP_COUNT,
};
use crate::grant::{
    BusAction, GrantCheck, GrantDecision, GrantTable, GrantTarget, PrincipalId, PrincipalKind,
    RateLimit,
};
use crate::path::{monotonic_utc_now, Path, PathTree, ThingId};
use crate::route::{Delivery, PushOutcome, Route, RouteId, RouteQueue, RouteRole};
use crate::schema::{SafetyClass, Schema, SchemaName, SchemaRegistry, SubscriberClass};

const MAX_CAUSALITY_CACHE: usize = 8192;
const MAX_SEEN_CORRELATIONS: usize = 16384;

/// Number of independent serialization stripes for retained emits.
///
/// Retained emits that share a `(ThingId, SchemaName)` key must reach every route in the
/// same order they updated the retained map, otherwise a subscriber can end up holding an
/// older value than `retained_event` reports. Striping keeps emits for *different* keys
/// fully parallel instead of serializing the whole bus behind one guard.
const RETAINED_ORDER_STRIPES: usize = 64;

/// Upper bound on any single request deadline to prevent arithmetic overflow panics (H5).
pub const MAX_REQUEST_DEADLINE_MS: u64 = 300_000;

/// Maximum concurrent pending requests allowed per principal (H5).
pub const MAX_PENDING_REQUESTS_PER_PRINCIPAL: usize = 64;

/// Maximum concurrent suspended `Ask` approvals allowed per principal (H5).
pub const MAX_PENDING_ASKS_PER_PRINCIPAL: usize = 32;

#[derive(Debug)]
struct RateBucket {
    timestamps: VecDeque<Instant>,
    last_event: Option<Instant>,
}

/// In-memory sliding-window rate limiter and cooldown tracker per `(PrincipalId, GrantId)`.
#[derive(Debug, Default)]
struct RateLimiter {
    buckets: HashMap<(PrincipalId, Uuid), RateBucket>,
}

impl RateLimiter {
    /// Atomically checks ALL matching `(owner_principal, grant_id, RateLimit)` buckets
    /// across the principal AND its ancestor chain before recording (M1, H1).
    ///
    /// If ANY matching grant's rate limit or cooldown is exceeded, no buckets are modified
    /// and the strictest `retry_after_ms` is returned.
    fn check_and_record_all(
        &mut self,
        limits: &[(PrincipalId, Uuid, RateLimit)],
        now: Instant,
    ) -> Result<(), u64> {
        if limits.is_empty() {
            return Ok(());
        }

        // Phase 1: check all buckets without mutating timestamps/last_event (except pruning expired).
        let mut max_retry: Option<u64> = None;
        for (owner, grant_id, limit) in limits {
            let entry = self
                .buckets
                .entry((owner.clone(), *grant_id))
                .or_insert_with(|| RateBucket {
                    timestamps: VecDeque::new(),
                    last_event: None,
                });

            if let Some(cooldown_ms) = limit.cooldown_ms {
                if let Some(last) = entry.last_event {
                    let elapsed = now.saturating_duration_since(last).as_millis() as u64;
                    if elapsed < cooldown_ms {
                        let retry = cooldown_ms.saturating_sub(elapsed).max(1);
                        max_retry = Some(max_retry.map_or(retry, |prev| prev.max(retry)));
                    }
                }
            }

            let window = StdDuration::from_millis(limit.window_ms.max(1));
            while let Some(&front) = entry.timestamps.front() {
                if now.saturating_duration_since(front) >= window {
                    entry.timestamps.pop_front();
                } else {
                    break;
                }
            }

            if entry.timestamps.len() >= limit.max_events as usize {
                let retry = entry
                    .timestamps
                    .front()
                    .map(|&oldest| {
                        let elapsed = now.saturating_duration_since(oldest).as_millis() as u64;
                        limit.window_ms.saturating_sub(elapsed).max(1)
                    })
                    .unwrap_or(limit.window_ms.max(1));
                max_retry = Some(max_retry.map_or(retry, |prev| prev.max(retry)));
            }
        }

        if let Some(retry_after_ms) = max_retry {
            return Err(retry_after_ms);
        }

        // Phase 2: all passed -> record `now` in every matching bucket.
        for (owner, grant_id, _) in limits {
            if let Some(entry) = self.buckets.get_mut(&(owner.clone(), *grant_id)) {
                entry.timestamps.push_back(now);
                entry.last_event = Some(now);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct CausalityRecord {
    provenance: Provenance,
    remaining_hop_count: u8,
    trace_id: Uuid,
    pre_dispatch_visited_buses: Vec<BusId>,
}

#[derive(Debug, Default)]
struct CausalityRing {
    order: VecDeque<EventId>,
    entries: HashMap<EventId, CausalityRecord>,
}

impl CausalityRing {
    fn record(&mut self, id: EventId, record: CausalityRecord) {
        if self.entries.contains_key(&id) {
            return;
        }
        if self.order.len() >= MAX_CAUSALITY_CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(id);
        self.entries.insert(id, record);
    }

    fn get(&self, id: EventId) -> Option<&CausalityRecord> {
        self.entries.get(&id)
    }
}

#[derive(Debug, Default)]
struct CorrelationRing {
    order: VecDeque<CorrelationId>,
    seen: HashSet<CorrelationId>,
}

impl CorrelationRing {
    /// Returns `false` if `id` was already seen (duplicate correlation_id, H2).
    fn insert_unique(&mut self, id: CorrelationId) -> bool {
        if self.seen.contains(&id) {
            return false;
        }
        if self.order.len() >= MAX_SEEN_CORRELATIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.order.push_back(id);
        self.seen.insert(id);
        true
    }
}

#[derive(Debug)]
enum AskOutcome {
    Approved,
    Denied(String),
}

#[derive(Debug)]
struct PendingAskEntry {
    ask: GrantAskPayload,
    responder: oneshot::Sender<AskOutcome>,
}

#[derive(Debug)]
struct PendingRequestEntry {
    requester: PrincipalId,
    thing_id: ThingId,
    path: Path,
    allowed_responders: HashSet<PrincipalId>,
    responder: oneshot::Sender<Event>,
}

/// RAII guard removing a pending `Ask` entry if the request future is cancelled/dropped (H5).
struct PendingAskGuard<'a> {
    bus: &'a EventBus,
    approval_id: Uuid,
}

impl Drop for PendingAskGuard<'_> {
    fn drop(&mut self) {
        self.bus.pending_asks.write().remove(&self.approval_id);
    }
}

/// RAII guard removing a pending request waiter if the request future is cancelled/dropped (H5).
struct PendingRequestGuard<'a> {
    bus: &'a EventBus,
    correlation_id: CorrelationId,
}

impl Drop for PendingRequestGuard<'_> {
    fn drop(&mut self) {
        self.bus
            .pending_requests
            .write()
            .remove(&self.correlation_id);
    }
}

struct RouteEntry {
    route: Route,
    queue: Arc<RouteQueue>,
}

/// Active handle to a subscribed `Route`.
///
/// Automatically unregisters the route when dropped.
pub struct Subscription {
    route_id: RouteId,
    queue: Arc<RouteQueue>,
    bus: Weak<EventBus>,
}
impl Subscription {
    pub fn route_id(&self) -> RouteId {
        self.route_id
    }

    /// Awaits the next delivered event (returns `None` when closed).
    pub async fn recv(&self) -> Option<Delivery> {
        self.queue.pop().await
    }

    /// Attempts to pop a queued delivery without waiting.
    pub fn try_recv(&self) -> Option<Delivery> {
        self.queue.try_pop()
    }

    /// Returns the number of events dropped by bounded `Latest` backpressure or `Reliable` full queues.
    pub fn dropped_count(&self) -> u64 {
        self.queue.dropped_count()
    }

    /// Returns `true` if this route experienced backpressure / dropped deliveries (N1).
    pub fn is_lagged(&self) -> bool {
        self.queue.is_lagged()
    }

    /// Clears the sticky lagged flag after the subscriber has handled backpressure / resynced.
    pub fn clear_lagged(&self) {
        self.queue.clear_lagged();
    }

    /// Returns the current number of entries held in the retained-replay deduplication buffer (N2).
    pub fn delivered_dedup_len(&self) -> usize {
        self.queue.delivered_dedup_len()
    }

    /// Returns the number of currently unacknowledged `Reliable` deliveries.
    pub fn unacked_count(&self) -> usize {
        self.queue.unacked_count()
    }

    /// Re-queues all unacknowledged `Reliable` deliveries for at-least-once recovery.
    pub fn redeliver_unacked(&self) -> usize {
        self.queue.redeliver_unacked()
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.queue.close();
        if let Some(bus) = self.bus.upgrade() {
            bus.unsubscribe(self.route_id);
        }
    }
}

/// In-memory Totem EventBus coordinating `PathTree`, `SchemaRegistry`, `GrantTable`, and `Route`s.
pub struct EventBus {
    bus_id: BusId,
    system_thing_id: ThingId,
    paths: Arc<PathTree>,
    schemas: Arc<SchemaRegistry>,
    grants: Arc<GrantTable>,
    /// In-memory last-value map (Invariant 5), keyed by `ThingId` then `SchemaName` so a
    /// lookup never has to clone a `SchemaName` key. Values are shared behind `Arc`, so a
    /// retained emit and every fan-out copy reference one immutable event.
    retained: RwLock<HashMap<ThingId, HashMap<SchemaName, Arc<Event>>>>,
    /// Serializes retained emits that share a `(ThingId, SchemaName)` key, so the order a
    /// subscriber observes always matches the order the retained map was updated in.
    ///
    /// Each stripe is an exclusively-held `RwLock<()>` (only writers ever take one).
    /// Acquisition order is stripe -> retained -> routes. `subscribe` never takes a stripe,
    /// and nothing reachable from the fan-out takes one either, so this cannot introduce a
    /// cycle with the `retained` -> `routes` order.
    retained_order: Box<[RwLock<()>]>,
    routes: RwLock<HashMap<RouteId, Arc<RouteEntry>>>,
    rate_limiter: RwLock<RateLimiter>,
    causality_ring: RwLock<CausalityRing>,
    seen_correlations: RwLock<CorrelationRing>,
    /// Per-principal sticky session taint set whenever a non-Human principal receives a
    /// `tainted_by_external` event (C4). Only a registered Human may clear an entry.
    tainted_principals: RwLock<HashSet<PrincipalId>>,
    pending_requests: RwLock<HashMap<CorrelationId, PendingRequestEntry>>,
    pending_asks: RwLock<HashMap<Uuid, PendingAskEntry>>,
}

impl EventBus {
    /// Creates a new in-memory `EventBus` with fresh `PathTree`, `SchemaRegistry`, and `GrantTable`.
    pub fn new(bus_id: impl Into<String>) -> Arc<Self> {
        let paths = Arc::new(PathTree::new());
        let schemas = Arc::new(SchemaRegistry::new());
        let grants = Arc::new(GrantTable::new());
        Self::with_components(BusId::new(bus_id), paths, schemas, grants)
    }

    /// Creates an `EventBus` from explicit core components.
    pub fn with_components(
        bus_id: BusId,
        paths: Arc<PathTree>,
        schemas: Arc<SchemaRegistry>,
        grants: Arc<GrantTable>,
    ) -> Arc<Self> {
        let system_path = Path::new("/system/bus").expect("static bus path is valid");
        let system_thing_id = paths
            .resolve(&system_path)
            .or_else(|| {
                paths
                    .register(
                        system_path,
                        vec![
                            SchemaName::grant_ask(),
                            SchemaName::request_rejected(),
                            SchemaName::grant_revoked(),
                            SchemaName::grant_approved(),
                            SchemaName::grant_denied(),
                        ],
                        vec![],
                    )
                    .ok()
            })
            .unwrap_or_else(ThingId::mint);

        Arc::new(Self {
            bus_id,
            system_thing_id,
            paths,
            schemas,
            grants,
            retained: RwLock::new(HashMap::new()),
            retained_order: (0..RETAINED_ORDER_STRIPES)
                .map(|_| RwLock::new(()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            routes: RwLock::new(HashMap::new()),
            rate_limiter: RwLock::new(RateLimiter::default()),
            causality_ring: RwLock::new(CausalityRing::default()),
            seen_correlations: RwLock::new(CorrelationRing::default()),
            tainted_principals: RwLock::new(HashSet::new()),
            pending_requests: RwLock::new(HashMap::new()),
            pending_asks: RwLock::new(HashMap::new()),
        })
    }

    pub fn bus_id(&self) -> &BusId {
        &self.bus_id
    }

    pub fn system_thing_id(&self) -> ThingId {
        self.system_thing_id
    }

    pub fn paths(&self) -> &Arc<PathTree> {
        &self.paths
    }

    pub fn schemas(&self) -> &Arc<SchemaRegistry> {
        &self.schemas
    }

    pub fn grants(&self) -> &Arc<GrantTable> {
        &self.grants
    }

    /// Returns the number of currently active route subscriptions.
    pub fn route_count(&self) -> usize {
        self.routes.read().len()
    }

    /// Returns the number of currently pending request waiters.
    pub fn pending_request_count(&self) -> usize {
        self.pending_requests.read().len()
    }

    /// Returns the number of currently pending `Ask` approvals.
    pub fn pending_ask_count(&self) -> usize {
        self.pending_asks.read().len()
    }

    /// Returns a snapshot of the in-memory retained event for `(thing_id, schema)`, if any.
    pub fn retained_event(&self, thing_id: ThingId, schema: &SchemaName) -> Option<Event> {
        self.retained
            .read()
            .get(&thing_id)?
            .get(schema)
            .map(|shared| (**shared).clone())
    }

    /// Eagerly evicts all in-memory retained events belonging to `thing_id` (e.g. after hardware replacement).
    pub(crate) fn evict_retained_for_thing(&self, thing_id: ThingId) {
        self.retained.write().remove(&thing_id);
    }

    /// Returns a snapshot of a pending `Ask` payload by `approval_id`.
    pub fn pending_ask(&self, approval_id: Uuid) -> Option<GrantAskPayload> {
        self.pending_asks
            .read()
            .get(&approval_id)
            .map(|entry| entry.ask.clone())
    }

    /// Returns `true` if `principal`'s session is currently tainted by external untrusted input (C4).
    pub fn is_session_tainted(&self, principal: &PrincipalId) -> bool {
        self.tainted_principals.read().contains(principal)
    }

    /// Clears sticky session taint on `target`.
    ///
    /// Strictly restricted to registered [`PrincipalKind::Human`] actors (C4).
    /// Returns `Ok(true)` if `target` was tainted and is now clean, `Ok(false)` if it was already clean.
    pub fn clear_session_taint(
        &self,
        actor: &PrincipalId,
        target: &PrincipalId,
    ) -> Result<bool, CoreError> {
        let actor_kind = self.grants.principal_kind(actor);
        if actor_kind != PrincipalKind::Human {
            return Err(CoreError::Denied(format!(
                "principal '{actor}' is registered as {actor_kind:?}, not Human; cannot clear session taint"
            )));
        }
        Ok(self.tainted_principals.write().remove(target))
    }

    fn mark_session_tainted_if_non_human(&self, principal: &PrincipalId, event: &Event) {
        // Fast path: an untainted event can never mark a session, so no guard is taken.
        if !event.provenance.tainted_by_external {
            return;
        }
        if matches!(event.kind, EventKind::Rejection { .. }) {
            return;
        }
        let (kind, _) = self.grants.principal_meta(principal);
        if kind != PrincipalKind::Human {
            self.tainted_principals.write().insert(principal.clone());
        }
    }

    fn principal_base_provenance(&self, principal: &PrincipalId) -> Provenance {
        let mut prov = Provenance::from_origin(self.grants.principal_kind(principal).origin());
        if self.tainted_principals.read().contains(principal) {
            prov.tainted_by_external = true;
        }
        prov
    }

    /// Registers a schema on behalf of `principal`, gated behind `BusAction::RegisterSchema` (C5).
    pub fn register_schema_as(
        &self,
        principal: &PrincipalId,
        schema: Schema,
    ) -> Result<(), CoreError> {
        if schema.name.is_reserved_bus_schema() && !principal.is_root() {
            return Err(CoreError::Denied(format!(
                "schema '{}' is reserved strictly for the bus",
                schema.name
            )));
        }

        let bus_path = Path::new("/system/bus").expect("static bus path is valid");
        let mounted_at = self.paths.mounted_at(self.system_thing_id, &bus_path);
        let check = GrantCheck {
            principal,
            subscriber_class: self.grants.subscriber_class(principal),
            action: BusAction::RegisterSchema,
            thing_id: self.system_thing_id,
            path: &bus_path,
            schema: &schema.name,
            schema_ephemeral: schema.ephemeral,
            schema_safety: schema.safety,
            thing_mounted_at: mounted_at,
            provenance: self.principal_base_provenance(principal),
            hop_count: 1,
            now: Utc::now(),
        };
        if !matches!(self.grants.evaluate(&check), GrantDecision::Allow { .. }) {
            return Err(CoreError::Denied(format!(
                "principal '{principal}' lacks RegisterSchema grant for '{}'",
                schema.name
            )));
        }
        self.schemas.register(schema)
    }

    /// Checks `BusAction::Mount` on BOTH source `(thing_id, source_path)` and destination
    /// `(thing_id, destination_path)` before aliasing `thing_id` onto `destination_path`.
    pub fn mount_alias_as(
        &self,
        principal: &PrincipalId,
        thing_id: ThingId,
        destination: Path,
    ) -> Result<(), CoreError> {
        let record = self
            .paths
            .get(thing_id)
            .ok_or_else(|| CoreError::ThingNotFound(thing_id.to_string()))?;
        self.check_mount_permission(principal, thing_id, &record.primary_path, &destination)?;
        self.paths.mount_alias(thing_id, destination)
    }

    /// Checks `BusAction::Mount` on BOTH `from` and `to` before moving a mounted path.
    pub fn rename_path_as(
        &self,
        principal: &PrincipalId,
        from: &Path,
        to: Path,
    ) -> Result<ThingId, CoreError> {
        let thing_id = self
            .paths
            .resolve(from)
            .ok_or_else(|| CoreError::PathNotFound(from.to_string()))?;
        self.check_mount_permission(principal, thing_id, from, &to)?;
        self.paths.rename(from, to)
    }

    fn check_mount_permission(
        &self,
        principal: &PrincipalId,
        thing_id: ThingId,
        source_path: &Path,
        destination_path: &Path,
    ) -> Result<(), CoreError> {
        let now = Utc::now();
        let mount_schema = SchemaName::path_mount();
        let mounted_at = self.paths.mounted_at(thing_id, source_path);
        let provenance = self.principal_base_provenance(principal);

        let src_check = GrantCheck {
            principal,
            subscriber_class: self.grants.subscriber_class(principal),
            action: BusAction::Mount,
            thing_id,
            path: source_path,
            schema: &mount_schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: mounted_at,
            provenance,
            hop_count: 1,
            now,
        };
        if !matches!(self.grants.evaluate(&src_check), GrantDecision::Allow { .. }) {
            return Err(CoreError::Denied(format!(
                "principal '{principal}' lacks Mount grant on source '{source_path}' ({thing_id})"
            )));
        }

        let dst_check = GrantCheck {
            principal,
            subscriber_class: self.grants.subscriber_class(principal),
            action: BusAction::Mount,
            thing_id,
            path: destination_path,
            schema: &mount_schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: mounted_at,
            provenance,
            hop_count: 1,
            now,
        };
        if !matches!(self.grants.evaluate(&dst_check), GrantDecision::Allow { .. }) {
            return Err(CoreError::Denied(format!(
                "principal '{principal}' lacks Mount grant on destination '{destination_path}'"
            )));
        }
        Ok(())
    }

    /// Attaches a `Route` and replays matching in-memory `retained` events that pass the
    /// subscriber's `Receive` grants.
    ///
    /// - Enforces the principal's fixed `SubscriberClass` (C5).
    /// - Forces `SubscriberClass::Storage` to `RouteRole::Observer` (M4).
    /// - Snapshots `retained` and pre-populates the brand-new private queue BEFORE the route
    ///   becomes visible in `self.routes`, holding `retained.read()` then `routes.write()` —
    ///   the exact acquisition order `emit` uses — so a concurrent live `emit` can neither land
    ///   ahead of the older retained snapshot nor be delivered twice (boot race, N2).
    /// - Retained state is replayed only for Things that still have a live mount, projected onto
    ///   that live mount path, so replaced/unmounted hardware never leaks stale state and a
    ///   renamed path keeps its retained replay.
    pub fn subscribe(self: &Arc<Self>, mut route: Route) -> Subscription {
        // C5: Enforce fixed SubscriberClass registered for this principal.
        if let Some(fixed_class) = self.grants.registered_subscriber_class(&route.subscriber) {
            route.subscriber_class = fixed_class;
        }
        // M4: Storage subscribers are always passive observers.
        if route.subscriber_class == SubscriberClass::Storage {
            route.role = RouteRole::Observer;
        }

        let route_id = route.id;
        let queue =
            RouteQueue::with_replay_tracking(route.delivery, route.filter.include_retained);
        let mut stale_retained: Vec<(ThingId, SchemaName)> = Vec::new();

        if route.filter.include_retained {
            // Acquisition order MUST match `emit`: `retained` -> `routes`.
            // Hold `retained.read()` across snapshot + queue population so no retained emit can
            // race with us, and take `routes.write()` ONLY for the O(1) insert at the end so we
            // never stall live bus traffic during the retained scan.
            let retained_guard = self.retained.read();

            let mut snapshot: Vec<Arc<Event>> = retained_guard
                .values()
                .flat_map(|per_schema| per_schema.values())
                .filter(|ev| route.filter.schema.matches(&ev.schema))
                .cloned()
                .collect();
            snapshot.sort_by_key(|ev| ev.timestamp);
            let mut live_paths_cache: HashMap<ThingId, Vec<Path>> = HashMap::new();
            let now = Utc::now();
            for ev in snapshot {
                let live_paths = live_paths_cache
                    .entry(ev.thing_id)
                    .or_insert_with(|| self.paths.paths_for(ev.thing_id));
                if live_paths.is_empty() {
                    // Thing was unmounted or its hardware replaced: never replay its stale state.
                    stale_retained.push((ev.thing_id, ev.schema.clone()));
                    continue;
                }
                // Match the route target against the Thing's CURRENT mount(s) and replay the
                // retained snapshot projected onto that live path, so renames keep replay and
                // unmounted paths stop matching.
                let Some(live_path) =
                    self.preferred_live_path(ev.thing_id, live_paths, &route.filter.target)
                else {
                    continue;
                };
                // Only the projected copy is materialized; the retained entry itself stays shared.
                let mut replayed = (*ev).clone();
                replayed.path = live_path;
                if self.can_deliver_to_route(&route, &replayed, now) {
                    let outcome = queue.push_retained(Arc::new(replayed.clone()));
                    if matches!(outcome, PushOutcome::Enqueued | PushOutcome::Deduplicated) {
                        self.mark_session_tainted_if_non_human(&route.subscriber, &replayed);
                    }
                }
            }

            // Expose the route only AFTER the retained snapshot is fully queued.
            {
                let mut routes_guard = self.routes.write();
                routes_guard.insert(
                    route_id,
                    Arc::new(RouteEntry {
                        route: route.clone(),
                        queue: Arc::clone(&queue),
                    }),
                );
            }
            drop(retained_guard);

            // N2: Release replay deduplication set immediately after the retained-replay window.
            queue.finish_retained_replay();
        } else {
            self.routes.write().insert(
                route_id,
                Arc::new(RouteEntry {
                    route: route.clone(),
                    queue: Arc::clone(&queue),
                }),
            );
        }

        // Lazily evict retained state belonging to Things that no longer have any active mount,
        // re-checking liveness under the write guard in case the Thing was re-mounted meanwhile.
        if !stale_retained.is_empty() {
            let mut retained_guard = self.retained.write();
            for (thing_id, schema) in stale_retained {
                if !self.paths.has_mounts(thing_id) {
                    if let Some(per_schema) = retained_guard.get_mut(&thing_id) {
                        per_schema.remove(&schema);
                        if per_schema.is_empty() {
                            retained_guard.remove(&thing_id);
                        }
                    }
                }
            }
        }

        Subscription {
            route_id,
            queue,
            bus: Arc::downgrade(self),
        }
    }

    /// Picks the live mount path of `thing_id` that `target` selects, preferring the Thing's
    /// primary path over its aliases for deterministic replay.
    fn preferred_live_path(
        &self,
        thing_id: ThingId,
        live_paths: &[Path],
        target: &GrantTarget,
    ) -> Option<Path> {
        let primary = self.paths.primary_path_of(thing_id);
        live_paths
            .iter()
            .filter(|candidate| Some(*candidate) == primary.as_ref())
            .chain(
                live_paths
                    .iter()
                    .filter(|candidate| Some(*candidate) != primary.as_ref()),
            )
            .find(|candidate| target.matches(thing_id, candidate))
            .cloned()
    }

    /// Removes a subscribed route.
    pub fn unsubscribe(&self, route_id: RouteId) {
        if let Some(entry) = self.routes.write().remove(&route_id) {
            entry.queue.close();
        }
    }

    /// Emits a `Fact` or `Response` event onto the bus.
    ///
    /// Enforces:
    /// - C1: Authoritative `paths.resolve(&event.path)` check (rejects unknown paths / forged `thing_id`)
    /// - C3 / H2: Rejects non-bus `Rejection` events and reserved `grant.*` / `request.rejected@1` schemas
    /// - C4 / M3: Bus-stamped `Origin` from `PrincipalKind`, bus-enforced `hop_count` & `visited_buses`
    /// - C5: Rejects unregistered schemas; runs `can_deliver_to_route` (Receive + ephemeral) on Responses
    /// - H2: Accepts `Response` ONLY from the authorized thing/path owner matching `(thing_id, path)`
    /// - N1: Isolates `Reliable` backpressure strictly to the lagging route (never fails the emitter)
    /// - M1 & H1: Atomic rate-limit enforcement across ALL matching child + ancestor grants.
    pub fn emit(&self, mut event: Event) -> Result<EventId, CoreError> {
        // H2: Only the bus may emit synthetic Rejection events.
        if matches!(event.kind, EventKind::Rejection { .. }) {
            return Err(CoreError::Denied(
                "only the bus may emit EventKind::Rejection".to_string(),
            ));
        }

        // C3: Reserve `grant.*` and `request.rejected@1` strictly for the bus.
        if event.schema.is_reserved_bus_schema() {
            return Err(CoreError::Denied(format!(
                "schema '{}' is reserved strictly for the bus",
                event.schema
            )));
        }

        // C5: Reject unregistered schemas. The descriptor is shared behind `Arc`, so this
        // costs one reference-count bump instead of a deep clone of its JSON Schema.
        let schema_desc = self
            .schemas
            .get_arc(&event.schema)
            .ok_or_else(|| CoreError::SchemaNotFound(event.schema.to_string()))?;

        // C1: Resolve path authoritatively and reject unknown paths or spoofed ThingIds.
        let resolved_id = self
            .paths
            .resolve(&event.path)
            .ok_or_else(|| CoreError::PathNotFound(event.path.to_string()))?;
        if event.thing_id != resolved_id {
            return Err(CoreError::Denied(format!(
                "thing_id mismatch for path '{}': event carries {}, path resolves to {}",
                event.path, event.thing_id, resolved_id
            )));
        }

        // C4 & M3: Bus-enforced provenance and causality.
        let pre_dispatch_visited = self.enforce_causality_and_provenance(&mut event)?;

        // H2: If this is a Response to an active request, verify owner & target BEFORE committing.
        if let EventKind::Response { correlation_id } = event.kind {
            let pending = self.pending_requests.read();
            if let Some(waiter) = pending.get(&correlation_id) {
                if event.thing_id != waiter.thing_id || event.path != waiter.path {
                    return Err(CoreError::Denied(format!(
                        "response target ({}, '{}') does not match pending request ({}, '{}')",
                        event.thing_id, event.path, waiter.thing_id, waiter.path
                    )));
                }
                if !waiter.allowed_responders.contains(&event.emitter) {
                    return Err(CoreError::Denied(format!(
                        "principal '{}' is not an authorized owner/handler for correlation_id {correlation_id}",
                        event.emitter
                    )));
                }
            }
        }

        let now = Utc::now();
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);

        let check = GrantCheck {
            principal: &event.emitter,
            subscriber_class: self.grants.subscriber_class(&event.emitter),
            action: BusAction::Emit,
            thing_id: event.thing_id,
            path: &event.path,
            schema: &event.schema,
            schema_ephemeral: schema_desc.ephemeral,
            schema_safety: schema_desc.safety,
            thing_mounted_at: mounted_at,
            provenance: event.provenance,
            hop_count: event.causality.hop_count,
            now,
        };

        let (decision, rate_limits) = self.grants.evaluate_with_limits(&check);
        match decision {
            GrantDecision::Allow { .. } => {
                if !rate_limits.is_empty() {
                    if let Err(retry_after_ms) = self
                        .rate_limiter
                        .write()
                        .check_and_record_all(&rate_limits, Instant::now())
                    {
                        return Err(CoreError::RateLimited { retry_after_ms });
                    }
                }
            }
            GrantDecision::Ask { reason, .. } => {
                return Err(CoreError::Denied(format!(
                    "emit cannot suspend for Ask: {reason}"
                )));
            }
            GrantDecision::Deny(reason) => {
                return Err(CoreError::Denied(reason.to_string()));
            }
        }

        // N1: Record causality, update retained state, fan out to all routes (isolating any
        // lagging Reliable route to its own queue so it NEVER fails emits/responses for anyone
        // else), and resolve pending request waiters immediately.
        let event_id = event.id;
        self.causality_ring.write().record(
            event_id,
            CausalityRecord {
                provenance: event.provenance,
                remaining_hop_count: event.causality.hop_count.saturating_sub(1),
                trace_id: event.causality.trace_id,
                pre_dispatch_visited_buses: pre_dispatch_visited,
            },
        );

        // The event is immutable from here on, so every consumer shares one allocation:
        // the retained map, the dispatched copy and each route queue hold `Arc`s.
        let original = Arc::new(event);
        let dispatched = Arc::new(self.prepare_dispatched_copy(&original));

        // Retained state + route snapshot + fan-out.
        //
        // `subscribe` acquires `retained.read()` BEFORE `routes.write()`, so a retained emit
        // MUST take `retained.write()` across BOTH the retained insert and the route snapshot:
        // that makes "is this event already in the retained map" and "did this subscriber exist
        // when the event was dispatched" a single atomic decision, so a subscriber can neither
        // miss the event nor receive it twice. Everything expensive (grant evaluation per route,
        // queue pushes) happens AFTER both guards are released.
        //
        // A non-retained schema never enters the retained map and can never be replayed, so it
        // needs no retained guard at all — the fast path never touches it.
        if schema_desc.retained && !schema_desc.ephemeral {
            // Same-key retained emits are serialized end to end so the order a subscriber
            // observes matches the order the retained map was updated in (last value wins).
            let stripe = self.retained_stripe(original.thing_id, &original.schema);
            let _order_guard = stripe.write();
            let entries: Vec<Arc<RouteEntry>> = {
                let mut retained_guard = self.retained.write();
                // Invariant 1: never keep retained state for a Thing that lost its last mount
                // (hardware replaced or unmounted) while this emit was in flight, so replaced
                // hardware can never leak stale state to a later subscriber. Any entry left by
                // an earlier emit is dropped too, so the retained map never reports a value
                // older than one a live subscriber has already received.
                if self.paths.has_mounts(original.thing_id) {
                    retained_guard
                        .entry(original.thing_id)
                        .or_default()
                        .insert(original.schema.clone(), Arc::clone(&original));
                } else if let Some(per_schema) = retained_guard.get_mut(&original.thing_id) {
                    per_schema.remove(&original.schema);
                    if per_schema.is_empty() {
                        retained_guard.remove(&original.thing_id);
                    }
                }
                self.routes.read().values().cloned().collect()
            };
            let fanout_mounted_at = self.paths.mounted_at(original.thing_id, &original.path);
            self.dispatch_to_entries(
                &entries,
                &dispatched,
                now,
                &schema_desc,
                fanout_mounted_at,
            );
        } else {
            let entries: Vec<Arc<RouteEntry>> = self.routes.read().values().cloned().collect();
            let fanout_mounted_at = self.paths.mounted_at(original.thing_id, &original.path);
            self.dispatch_to_entries(
                &entries,
                &dispatched,
                now,
                &schema_desc,
                fanout_mounted_at,
            );
        }

        // H2, C4, & C5: Resolve awaiting request waiter ONLY if authorized AND requester can receive it.
        if let EventKind::Response { correlation_id } = original.kind {
            let waiter = {
                let mut pending = self.pending_requests.write();
                let authorized = pending.get(&correlation_id).is_some_and(|w| {
                    w.thing_id == original.thing_id
                        && w.path == original.path
                        && w.allowed_responders.contains(&original.emitter)
                });
                if authorized {
                    pending.remove(&correlation_id)
                } else {
                    None
                }
            };
            if let Some(waiter) = waiter {
                // C5: Enforce Receive grant + ephemeral protection on Response delivery!
                if self.can_deliver_to_principal(&waiter.requester, &dispatched, now) {
                    // C4: Sticky session taint when a non-Human requester receives a tainted Response.
                    self.mark_session_tainted_if_non_human(&waiter.requester, &dispatched);
                    let _ = waiter.responder.send((*dispatched).clone());
                } else {
                    let rejection = self.build_synthetic_rejection(
                        &original,
                        correlation_id,
                        RejectionReason::Denied {
                            detail: format!(
                                "requester '{}' is not permitted to receive response schema '{}'",
                                waiter.requester, original.schema
                            ),
                        },
                    );
                    let _ = waiter.responder.send(rejection);
                }
            }
        }

        Ok(event_id)
    }

    /// Submits a correlated `Request` event and awaits the owning adapter's `Response`
    /// or a synthetic bus `Rejection` (`NoRoute | Denied | Timeout | LoopDetected | RateLimited`).
    pub async fn request(&self, mut event: Event) -> Result<Event, CoreError> {
        let (correlation_id, raw_deadline_ms) = match event.kind {
            EventKind::Request {
                correlation_id,
                deadline_ms,
            } => (correlation_id, deadline_ms),
            _ => return Err(CoreError::NotARequest),
        };

        // H5: Clamp deadline_ms and use checked arithmetic (zero panics on u64::MAX).
        let deadline_ms = raw_deadline_ms.clamp(1, MAX_REQUEST_DEADLINE_MS);
        event.kind = EventKind::Request {
            correlation_id,
            deadline_ms,
        };

        // C3: Reserve bus schemas strictly for the bus.
        if event.schema.is_reserved_bus_schema() {
            return Err(CoreError::Denied(format!(
                "schema '{}' is reserved strictly for the bus",
                event.schema
            )));
        }

        // C5: Reject unregistered schemas.
        let schema_desc = self
            .schemas
            .get(&event.schema)
            .ok_or_else(|| CoreError::SchemaNotFound(event.schema.to_string()))?;

        // C1: Resolve path authoritatively and reject unknown paths or spoofed ThingIds.
        let resolved_id = self
            .paths
            .resolve(&event.path)
            .ok_or_else(|| CoreError::PathNotFound(event.path.to_string()))?;
        if event.thing_id != resolved_id {
            return Err(CoreError::Denied(format!(
                "thing_id mismatch for path '{}': request carries {}, path resolves to {}",
                event.path, event.thing_id, resolved_id
            )));
        }

        // H2: Reject duplicate correlation_ids.
        if !self.seen_correlations.write().insert_unique(correlation_id) {
            return Err(CoreError::Denied(format!(
                "duplicate correlation_id {correlation_id}"
            )));
        }

        let start = Instant::now();
        let total_deadline = StdDuration::from_millis(deadline_ms);

        // C4 & M3: Causality loop check + bus-stamped provenance & hop_count.
        let pre_dispatch_visited = match self.enforce_causality_and_provenance(&mut event) {
            Ok(visited) => visited,
            Err(CoreError::LoopDetected(detail)) => {
                return Ok(self.emit_synthetic_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::LoopDetected { detail },
                ));
            }
            Err(other) => return Err(other),
        };

        let now = Utc::now();
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);

        let check = GrantCheck {
            principal: &event.emitter,
            subscriber_class: self.grants.subscriber_class(&event.emitter),
            action: BusAction::Request,
            thing_id: event.thing_id,
            path: &event.path,
            schema: &event.schema,
            schema_ephemeral: schema_desc.ephemeral,
            schema_safety: schema_desc.safety,
            thing_mounted_at: mounted_at,
            provenance: event.provenance,
            hop_count: event.causality.hop_count,
            now,
        };

        // Grant evaluation + Ask suspension (Invariants 3, 8, 9, H3, H5, M1, M5).
        let (decision, mut rate_limits) = self.grants.evaluate_with_limits(&check);
        match decision {
            GrantDecision::Allow { .. } => {}
            GrantDecision::Deny(reason) => {
                return Ok(self.emit_synthetic_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::Denied {
                        detail: reason.to_string(),
                    },
                ));
            }
            GrantDecision::Ask { reason, .. } => {
                let approval_id = Uuid::now_v7();
                let payload_hash = compute_request_payload_hash(
                    event.thing_id,
                    &event.schema,
                    &event.payload,
                );
                // H5: Checked arithmetic for expires_at.
                let expires_at = now
                    .checked_add_signed(Duration::milliseconds(deadline_ms as i64))
                    .unwrap_or(now);

                let ask_payload = GrantAskPayload {
                    approval_id,
                    correlation_id,
                    payload_hash,
                    expires_at,
                    principal: event.emitter.clone(),
                    thing_id: event.thing_id,
                    path: event.path.clone(),
                    schema: event.schema.clone(),
                    request_event_id: event.id,
                    reason: reason.to_string(),
                };

                let (ask_tx, ask_rx) = oneshot::channel();
                {
                    let mut pending = self.pending_asks.write();
                    let active_for_principal = pending
                        .values()
                        .filter(|e| e.ask.principal == event.emitter)
                        .count();
                    if active_for_principal >= MAX_PENDING_ASKS_PER_PRINCIPAL {
                        return Err(CoreError::ResourceExhausted(format!(
                            "principal '{}' exceeded max pending asks ({MAX_PENDING_ASKS_PER_PRINCIPAL})",
                            event.emitter
                        )));
                    }
                    pending.insert(
                        approval_id,
                        PendingAskEntry {
                            ask: ask_payload.clone(),
                            responder: ask_tx,
                        },
                    );
                }
                // H5: RAII drop guard guarantees cleanup if this future is dropped/cancelled!
                let _ask_guard = PendingAskGuard {
                    bus: self,
                    approval_id,
                };

                // Emit system `grant.ask@1` event for human UI / policy adapter.
                self.emit_system_event(
                    SchemaName::grant_ask(),
                    serde_json::to_value(&ask_payload).unwrap_or_default(),
                    Some(&event),
                    EventKind::Fact,
                );

                let remaining = total_deadline.saturating_sub(start.elapsed());
                match tokio::time::timeout(remaining, ask_rx).await {
                    Ok(Ok(AskOutcome::Approved)) => {
                        // M5: Re-verify path binding AND re-evaluate grants after Ask approval!
                        if self.paths.resolve(&event.path) != Some(event.thing_id) {
                            return Ok(self.emit_synthetic_rejection(
                                &event,
                                correlation_id,
                                RejectionReason::Denied {
                                    detail: "target thing changed or unmounted during Ask wait"
                                        .to_string(),
                                },
                            ));
                        }
                        let recheck_now = Utc::now();
                        let recheck_mounted_at = self.paths.mounted_at(event.thing_id, &event.path);
                        let recheck = GrantCheck {
                            principal: &event.emitter,
                            subscriber_class: self.grants.subscriber_class(&event.emitter),
                            action: BusAction::Request,
                            thing_id: event.thing_id,
                            path: &event.path,
                            schema: &event.schema,
                            schema_ephemeral: schema_desc.ephemeral,
                            schema_safety: schema_desc.safety,
                            thing_mounted_at: recheck_mounted_at,
                            provenance: event.provenance,
                            hop_count: event.causality.hop_count,
                            now: recheck_now,
                        };
                        let (recheck_decision, recheck_limits) =
                            self.grants.evaluate_with_limits(&recheck);
                        match recheck_decision {
                            GrantDecision::Deny(reason) => {
                                return Ok(self.emit_synthetic_rejection(
                                    &event,
                                    correlation_id,
                                    RejectionReason::Denied {
                                        detail: format!(
                                            "grant revoked or denied during Ask wait: {reason}"
                                        ),
                                    },
                                ));
                            }
                            GrantDecision::Allow { .. } | GrantDecision::Ask { .. } => {
                                rate_limits = recheck_limits;
                            }
                        }
                    }
                    Ok(Ok(AskOutcome::Denied(detail))) => {
                        return Ok(self.emit_synthetic_rejection(
                            &event,
                            correlation_id,
                            RejectionReason::Denied { detail },
                        ));
                    }
                    Ok(Err(_)) | Err(_) => {
                        return Ok(self.emit_synthetic_rejection(
                            &event,
                            correlation_id,
                            RejectionReason::Timeout,
                        ));
                    }
                }
            }
        }

        // M1 & H1: Rate limit check across ALL matching child + ancestor grants.
        if !rate_limits.is_empty() {
            if let Err(retry_after_ms) = self
                .rate_limiter
                .write()
                .check_and_record_all(&rate_limits, Instant::now())
            {
                return Ok(self.emit_synthetic_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::RateLimited { retry_after_ms },
                ));
            }
        }

        let dispatched = Arc::new(self.prepare_dispatched_copy(&event));
        let dispatch_now = Utc::now();

        // M4 & H2: Identify eligible request handlers vs passive observers before dispatching.
        let explicit_owner = self.paths.owner_of(event.thing_id);
        let candidate_routes: Vec<Arc<RouteEntry>> = self
            .routes
            .read()
            .values()
            .filter(|e| {
                e.route.filter.matches(&dispatched)
                    && self.can_deliver_to_route(&e.route, &dispatched, dispatch_now)
            })
            .cloned()
            .collect();

        let mut handler_responders = HashSet::new();
        for entry in &candidate_routes {
            let route = &entry.route;
            if route.is_request_handler() {
                if let Some(ref owner) = explicit_owner {
                    if &route.subscriber == owner {
                        handler_responders.insert(route.subscriber.clone());
                    }
                } else {
                    handler_responders.insert(route.subscriber.clone());
                }
            }
        }

        if handler_responders.is_empty() {
            return Ok(self.emit_synthetic_rejection(
                &event,
                correlation_id,
                RejectionReason::NoRoute,
            ));
        }

        // H5: Enforce per-principal pending request cap and register waiter BEFORE dispatching.
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = self.pending_requests.write();
            let active_for_principal = pending
                .values()
                .filter(|w| w.requester == event.emitter)
                .count();
            if active_for_principal >= MAX_PENDING_REQUESTS_PER_PRINCIPAL {
                return Err(CoreError::ResourceExhausted(format!(
                    "principal '{}' exceeded max pending requests ({MAX_PENDING_REQUESTS_PER_PRINCIPAL})",
                    event.emitter
                )));
            }
            pending.insert(
                correlation_id,
                PendingRequestEntry {
                    requester: event.emitter.clone(),
                    thing_id: event.thing_id,
                    path: event.path.clone(),
                    allowed_responders: handler_responders,
                    responder: resp_tx,
                },
            );
        }
        // H5: RAII drop guard cleans up pending_requests if future is dropped/cancelled!
        let _req_guard = PendingRequestGuard {
            bus: self,
            correlation_id,
        };

        // Record causality/provenance for the request so responses and downstream hops inherit it.
        self.causality_ring.write().record(
            event.id,
            CausalityRecord {
                provenance: event.provenance,
                remaining_hop_count: dispatched.causality.hop_count,
                trace_id: event.causality.trace_id,
                pre_dispatch_visited_buses: pre_dispatch_visited,
            },
        );

        let mut delivered_to_handler = 0usize;
        for entry in &candidate_routes {
            let route = &entry.route;
            let outcome = entry.queue.push(Arc::clone(&dispatched));
            if matches!(outcome, PushOutcome::Enqueued | PushOutcome::Deduplicated) {
                self.mark_session_tainted_if_non_human(&route.subscriber, &dispatched);
                if route.is_request_handler()
                    && explicit_owner
                        .as_ref()
                        .is_none_or(|owner| owner == &route.subscriber)
                {
                    delivered_to_handler += 1;
                }
            }
        }

        if delivered_to_handler == 0 {
            return Ok(self.emit_synthetic_rejection(
                &event,
                correlation_id,
                RejectionReason::NoRoute,
            ));
        }

        let remaining = total_deadline.saturating_sub(start.elapsed());
        match tokio::time::timeout(remaining, resp_rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) | Err(_) => Ok(self.emit_synthetic_rejection(
                &event,
                correlation_id,
                RejectionReason::Timeout,
            )),
        }
    }

    /// Submits a human approval or denial for a suspended `Ask` request (C3).
    ///
    /// Enforces:
    /// - Approver MUST be registered as [`PrincipalKind::Human`].
    /// - Approver MUST NOT equal the requester (no self-approval).
    /// - Approver MUST hold an explicit [`BusAction::Approve`] grant on the target.
    /// - Rejects `LlmDerived` or `ExternalUntrusted` approvals.
    /// - Verifies exact binding on `(approval_id, correlation_id, payload_hash, expires_at)`.
    /// - Consumes the pending Ask atomically (single-use) and emits the reserved
    ///   `grant.approved@1` / `grant.denied@1` audit event from the bus.
    pub fn submit_approval(
        &self,
        approver: &PrincipalId,
        approval: GrantApprovalPayload,
    ) -> Result<EventId, CoreError> {
        self.submit_approval_with_causality(approver, approval, None)
    }

    /// Like [`Self::submit_approval`], with an optional `caused_by` parent event for
    /// provenance taint checking (rejecting any approval causally tainted by LLM or external input).
    pub fn submit_approval_with_causality(
        &self,
        approver: &PrincipalId,
        approval: GrantApprovalPayload,
        caused_by: Option<EventId>,
    ) -> Result<EventId, CoreError> {
        // C3: Approver must be registered as PrincipalKind::Human.
        let approver_kind = self.grants.principal_kind(approver);
        if approver_kind != PrincipalKind::Human {
            return Err(CoreError::Denied(format!(
                "principal '{approver}' is registered as {approver_kind:?}, not Human; cannot approve Ask requests"
            )));
        }

        // C3 & C4: Compute authoritative approval provenance and reject LLM/external taint.
        let mut prov = Provenance::from_origin(approver_kind.origin());
        if let Some(parent_id) = caused_by {
            if let Some(parent_rec) = self.causality_ring.read().get(parent_id) {
                prov = prov.merge_parent(&parent_rec.provenance);
            } else {
                // Unknown or evicted caused_by defaults to tainted (C4).
                prov.tainted_by_external = true;
            }
        }
        if prov.origin != Origin::Human || prov.llm_derived || prov.tainted_by_external {
            return Err(CoreError::Denied(
                "LLM-derived or externally tainted approvals are forbidden".to_string(),
            ));
        }

        let now = Utc::now();
        let ask_snapshot = {
            let guard = self.pending_asks.read();
            let Some(entry) = guard.get(&approval.approval_id) else {
                return Err(CoreError::ApprovalNotFound(approval.approval_id));
            };
            entry.ask.clone()
        };

        // C3: Approver MUST NOT equal the requester.
        if approver == &ask_snapshot.principal {
            return Err(CoreError::Denied(format!(
                "principal '{approver}' cannot approve its own Ask request"
            )));
        }

        // C3: Approver MUST hold an explicit BusAction::Approve grant on the target.
        let schema_desc = self
            .schemas
            .get(&ask_snapshot.schema)
            .ok_or_else(|| CoreError::SchemaNotFound(ask_snapshot.schema.to_string()))?;
        let mounted_at = self
            .paths
            .mounted_at(ask_snapshot.thing_id, &ask_snapshot.path);
        let approve_check = GrantCheck {
            principal: approver,
            subscriber_class: self.grants.subscriber_class(approver),
            action: BusAction::Approve,
            thing_id: ask_snapshot.thing_id,
            path: &ask_snapshot.path,
            schema: &ask_snapshot.schema,
            schema_ephemeral: schema_desc.ephemeral,
            schema_safety: schema_desc.safety,
            thing_mounted_at: mounted_at,
            provenance: prov,
            hop_count: 1,
            now,
        };
        if !matches!(
            self.grants.evaluate(&approve_check),
            GrantDecision::Allow { .. }
        ) {
            return Err(CoreError::Denied(format!(
                "principal '{approver}' lacks Approve grant for '{}' ({})",
                ask_snapshot.path, ask_snapshot.schema
            )));
        }

        // Verify exact binding and consume atomically (single-use).
        let entry = {
            let mut guard = self.pending_asks.write();
            let Some(entry) = guard.get(&approval.approval_id) else {
                return Err(CoreError::ApprovalNotFound(approval.approval_id));
            };

            if approval.correlation_id != entry.ask.correlation_id {
                return Err(CoreError::InvalidApproval {
                    approval_id: approval.approval_id,
                    reason: format!(
                        "correlation_id mismatch: expected {}, got {}",
                        entry.ask.correlation_id, approval.correlation_id
                    ),
                });
            }

            if approval.payload_hash != entry.ask.payload_hash {
                return Err(CoreError::InvalidApproval {
                    approval_id: approval.approval_id,
                    reason: "payload_hash mismatch (approval bound to a different request payload)"
                        .to_string(),
                });
            }

            if approval.expires_at != entry.ask.expires_at {
                return Err(CoreError::InvalidApproval {
                    approval_id: approval.approval_id,
                    reason: "expires_at mismatch (approval bound to a different expiration timestamp)"
                        .to_string(),
                });
            }

            if now > entry.ask.expires_at || now > approval.expires_at {
                guard.remove(&approval.approval_id);
                return Err(CoreError::InvalidApproval {
                    approval_id: approval.approval_id,
                    reason: "approval expired".to_string(),
                });
            }

            guard
                .remove(&approval.approval_id)
                .expect("entry verified above")
        };

        let schema = if approval.approved {
            SchemaName::grant_approved()
        } else {
            SchemaName::grant_denied()
        };
        let audit_payload = serde_json::to_value(&approval).unwrap_or_default();
        let audit_event = self.emit_system_event(schema, audit_payload, None, EventKind::Fact);

        let outcome = if approval.approved {
            AskOutcome::Approved
        } else {
            AskOutcome::Denied(
                approval
                    .reason
                    .unwrap_or_else(|| "denied by approver".to_string()),
            )
        };
        let _ = entry.responder.send(outcome);
        Ok(audit_event.id)
    }

    /// Enforces C4 (authoritative PrincipalKind origin + sticky session taint + unknown `caused_by` tainted)
    /// and M3 (bus-derived `hop_count = parent.hop_count - 1` + `visited_buses` loop detection).
    ///
    /// Returns the `pre_dispatch_visited_buses` list to record for downstream causal children.
    fn enforce_causality_and_provenance(
        &self,
        event: &mut Event,
    ) -> Result<Vec<BusId>, CoreError> {
        // C4: Stamp Origin strictly from registered PrincipalKind (never caller-supplied!).
        let stamped_origin = self.grants.principal_kind(&event.emitter).origin();
        let mut prov = Provenance::from_origin(stamped_origin);
        // C4: Inherit sticky session taint even when `caused_by: None`!
        if self.tainted_principals.read().contains(&event.emitter) {
            prov.tainted_by_external = true;
        }
        // Allow callers to monotonically add taint flags, never strip them or forge Origin.
        prov.tainted_by_external |= event.provenance.tainted_by_external;
        prov.llm_derived |= event.provenance.llm_derived;

        let pre_dispatch_visited = if let Some(parent_id) = event.causality.caused_by {
            if let Some(parent_rec) = self.causality_ring.read().get(parent_id).cloned() {
                // C4: Merge known parent provenance monotonically.
                prov = prov.merge_parent(&parent_rec.provenance);

                // M3: Enforce bus-derived hop_count strictly from parent's remaining budget.
                if parent_rec.remaining_hop_count == 0 {
                    return Err(CoreError::LoopDetected(
                        "causality hop_count exhausted from causal parent".to_string(),
                    ));
                }
                if event.causality.hop_count == 0 {
                    return Err(CoreError::LoopDetected(
                        "causality hop_count exhausted (reached 0)".to_string(),
                    ));
                }
                event.causality.hop_count =
                    event.causality.hop_count.min(parent_rec.remaining_hop_count);
                event.causality.trace_id = parent_rec.trace_id;

                // M3: Preserve remote visited_buses from parent; detect federation loop-back.
                let mut merged_visited = parent_rec.pre_dispatch_visited_buses.clone();
                if let Some(pos) = event
                    .causality
                    .visited_buses
                    .iter()
                    .position(|b| b == &self.bus_id)
                {
                    // If ANY other bus appears AFTER self.bus_id, this event left this bus
                    // and looped back via federation!
                    if event.causality.visited_buses[pos + 1..]
                        .iter()
                        .any(|b| b != &self.bus_id)
                    {
                        return Err(CoreError::LoopDetected(format!(
                            "bus '{}' already present in federated visited_buses",
                            self.bus_id
                        )));
                    }
                }
                for b in &event.causality.visited_buses {
                    if b != &self.bus_id && !merged_visited.contains(b) {
                        merged_visited.push(b.clone());
                    }
                }
                event.causality.visited_buses = merged_visited.clone();
                merged_visited
            } else {
                // C4: Unknown or evicted caused_by defaults to tainted!
                prov.tainted_by_external = true;

                if event.causality.hop_count == 0 {
                    return Err(CoreError::LoopDetected(
                        "causality hop_count exhausted (reached 0)".to_string(),
                    ));
                }
                event.causality.hop_count = event.causality.hop_count.min(DEFAULT_HOP_COUNT);
                if event.causality.visited_buses.contains(&self.bus_id) {
                    return Err(CoreError::LoopDetected(format!(
                        "bus '{}' already present in visited_buses",
                        self.bus_id
                    )));
                }
                event.causality.visited_buses.clone()
            }
        } else {
            if event.causality.hop_count == 0 {
                return Err(CoreError::LoopDetected(
                    "causality hop_count exhausted (reached 0)".to_string(),
                ));
            }
            event.causality.hop_count = event.causality.hop_count.min(DEFAULT_HOP_COUNT);
            if event.causality.visited_buses.contains(&self.bus_id) {
                return Err(CoreError::LoopDetected(format!(
                    "bus '{}' already present in visited_buses",
                    self.bus_id
                )));
            }
            event.causality.visited_buses.clone()
        };

        event.provenance = prov;
        Ok(pre_dispatch_visited)
    }

    fn prepare_dispatched_copy(&self, event: &Event) -> Event {
        let mut dispatched = event.clone();
        dispatched.causality.hop_count = dispatched.causality.hop_count.saturating_sub(1);
        if !dispatched.causality.visited_buses.contains(&self.bus_id) {
            dispatched.causality.visited_buses.push(self.bus_id.clone());
        }
        dispatched
    }

    /// Picks the serialization stripe for a `(ThingId, SchemaName)` retained key.
    fn retained_stripe(&self, thing_id: ThingId, schema: &SchemaName) -> &RwLock<()> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        thing_id.hash(&mut hasher);
        schema.as_str().hash(&mut hasher);
        let index = (hasher.finish() as usize) % RETAINED_ORDER_STRIPES;
        &self.retained_order[index]
    }

    fn can_deliver_to_principal(
        &self,
        principal: &PrincipalId,
        event: &Event,
        now: DateTime<Utc>,
    ) -> bool {
        let subscriber_class = self.grants.subscriber_class(principal);
        self.can_deliver_with_class(principal, subscriber_class, event, now)
    }

    fn can_deliver_to_route(&self, route: &Route, event: &Event, now: DateTime<Utc>) -> bool {
        let effective_class = self
            .grants
            .registered_subscriber_class(&route.subscriber)
            .unwrap_or(route.subscriber_class);
        self.can_deliver_with_class(&route.subscriber, effective_class, event, now)
    }

    fn can_deliver_with_class(
        &self,
        principal: &PrincipalId,
        subscriber_class: SubscriberClass,
        event: &Event,
        now: DateTime<Utc>,
    ) -> bool {
        let Some(schema_desc) = self.schemas.get_arc(&event.schema) else {
            return false;
        };
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);
        self.can_deliver_with_class_cached(
            principal,
            subscriber_class,
            event,
            now,
            &schema_desc,
            mounted_at,
        )
    }

    /// Same decision as [`Self::can_deliver_with_class`], reusing a schema descriptor and
    /// mount timestamp the caller already resolved for this event. On the fan-out path this
    /// removes one schema lookup and one path-tree lookup per route per event.
    fn can_deliver_with_class_cached(
        &self,
        principal: &PrincipalId,
        subscriber_class: SubscriberClass,
        event: &Event,
        now: DateTime<Utc>,
        schema_desc: &Schema,
        thing_mounted_at: Option<DateTime<Utc>>,
    ) -> bool {
        let check = GrantCheck {
            principal,
            subscriber_class,
            action: BusAction::Receive,
            thing_id: event.thing_id,
            path: &event.path,
            schema: &event.schema,
            schema_ephemeral: schema_desc.ephemeral,
            schema_safety: schema_desc.safety,
            thing_mounted_at,
            provenance: event.provenance,
            hop_count: event.causality.hop_count,
            now,
        };
        matches!(self.grants.evaluate(&check), GrantDecision::Allow { .. })
    }

    /// Fans `event` out to an already-snapshotted route list.
    ///
    /// Called with NO bus-level guard held: grant evaluation and queue pushes must never run
    /// under the retained or routes guard.
    fn dispatch_to_entries(
        &self,
        entries: &[Arc<RouteEntry>],
        event: &Arc<Event>,
        now: DateTime<Utc>,
        schema_desc: &Schema,
        mounted_at: Option<DateTime<Utc>>,
    ) -> DispatchOutcome {
        let mut delivered = 0usize;
        let mut lagged_routes = 0usize;
        for entry in entries {
            let route = &entry.route;
            if !route.filter.matches(event) {
                continue;
            }
            let effective_class = self
                .grants
                .registered_subscriber_class(&route.subscriber)
                .unwrap_or(route.subscriber_class);
            if !self.can_deliver_with_class_cached(
                &route.subscriber,
                effective_class,
                event,
                now,
                schema_desc,
                mounted_at,
            ) {
                continue;
            }
            match entry.queue.push(Arc::clone(event)) {
                PushOutcome::Enqueued | PushOutcome::Deduplicated => {
                    self.mark_session_tainted_if_non_human(&route.subscriber, event);
                    delivered += 1;
                }
                PushOutcome::QueueFull => {
                    // N1: Backpressure is isolated strictly to this lagging route (queue
                    // already recorded dropped_count & lagged=true without poisoning
                    // idempotency keys); healthy routes and the emitter proceed normally.
                    lagged_routes += 1;
                }
                PushOutcome::Closed => {}
            }
        }
        DispatchOutcome {
            delivered,
            lagged_routes,
        }
    }

    fn dispatch_to_routes(&self, event: &Arc<Event>, now: DateTime<Utc>) -> DispatchOutcome {
        let Some(schema_desc) = self.schemas.get_arc(&event.schema) else {
            return DispatchOutcome {
                delivered: 0,
                lagged_routes: 0,
            };
        };
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);
        let entries: Vec<Arc<RouteEntry>> = self.routes.read().values().cloned().collect();
        self.dispatch_to_entries(&entries, event, now, &schema_desc, mounted_at)
    }

    fn build_synthetic_rejection(
        &self,
        request: &Event,
        correlation_id: CorrelationId,
        reason: RejectionReason,
    ) -> Event {
        let payload = serde_json::json!({
            "correlation_id": correlation_id,
            "reason": reason,
        });
        Event {
            id: EventId::mint(),
            thing_id: request.thing_id,
            path: request.path.clone(),
            schema: SchemaName::request_rejected(),
            timestamp: monotonic_utc_now(),
            payload,
            kind: EventKind::Rejection {
                correlation_id,
                reason,
            },
            causality: Causality {
                trace_id: request.causality.trace_id,
                caused_by: Some(request.id),
                hop_count: request.causality.hop_count.saturating_sub(1),
                visited_buses: vec![self.bus_id.clone()],
            },
            provenance: request.provenance,
            emitter: PrincipalId::new("/system/bus").expect("static bus principal is valid"),
            idempotency_key: None,
        }
    }

    fn emit_synthetic_rejection(
        &self,
        request: &Event,
        correlation_id: CorrelationId,
        reason: RejectionReason,
    ) -> Event {
        let rejection = self.build_synthetic_rejection(request, correlation_id, reason);
        let _ = self.dispatch_to_routes(&Arc::new(rejection.clone()), Utc::now());
        rejection
    }

    fn emit_system_event(
        &self,
        schema: SchemaName,
        payload: serde_json::Value,
        parent: Option<&Event>,
        kind: EventKind,
    ) -> Event {
        let causality = match parent {
            Some(p) => Causality {
                trace_id: p.causality.trace_id,
                caused_by: Some(p.id),
                hop_count: p.causality.hop_count.saturating_sub(1),
                visited_buses: vec![self.bus_id.clone()],
            },
            None => Causality::root(),
        };
        let event = Event {
            id: EventId::mint(),
            thing_id: self.system_thing_id,
            path: Path::new("/system/bus").expect("static bus path is valid"),
            schema,
            timestamp: monotonic_utc_now(),
            payload,
            kind,
            causality,
            provenance: Provenance::from_origin(Origin::Adapter),
            emitter: PrincipalId::new("/system/bus").expect("static bus principal is valid"),
            idempotency_key: None,
        };
        let _ = self.dispatch_to_routes(&Arc::new(event.clone()), Utc::now());
        event
    }
}

struct DispatchOutcome {
    #[allow(dead_code)]
    delivered: usize,
    #[allow(dead_code)]
    lagged_routes: usize,
}
