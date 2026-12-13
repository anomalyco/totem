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
//!
//! # Imperative shell around the pure core
//!
//! Every decision this bus makes is [`crate::kernel`]'s: validation, causality and
//! provenance enforcement, grant evaluation, per-subscriber delivery, retained replay
//! projection, provenance, approval binding and rate limiting. This file only supplies what the
//! pure core refuses to do — read a clock, draw entropy, hand an event to a waiting task —
//! and performs the effects the core reports. Simulation and formal verification therefore
//! run on the production decision logic itself, never on a parallel model.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Weak};
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::error::{CoreError, RejectionReason};
use crate::event::{
    BusId, CorrelationId, Event, EventId, EventKind, GrantApprovalPayload, GrantAskPayload,
};
use crate::grant::{GrantDecision, GrantTable, PrincipalId, PrincipalKind};
use crate::kernel::{
    self, ApprovalInputs, CausalityInputs, EmitInputs, FanoutInputs, KernelCausalityRing,
    KernelCorrelationRing, KernelRateLimiter, PendingRequestBinding, RetainedMap,
    RetainedReplayInputs, RouteView,
};
use crate::path::{monotonic_utc_now, Path, PathTree, ThingId};
use crate::route::{Delivery, PushOutcome, Route, RouteId, RouteQueue};
use crate::schema::{Schema, SchemaName, SchemaRegistry, SubscriberClass};
use crate::settled::ChangeLedger;
use crate::safety::{ActionGate, ActuationInputs, ActuationPlan, EmergencyShutoff, HazardClass,
    NumericRule, PolicyRefusal, StateRevision};

/// Number of independent serialization stripes for retained emits.
///
/// Retained emits that share a `(ThingId, SchemaName)` key must reach every route in the
/// same order they updated the retained map, otherwise a subscriber can end up holding an
/// older value than `retained_event` reports. Striping keeps emits for *different* keys
/// fully parallel instead of serializing the whole bus behind one guard.
const RETAINED_ORDER_STRIPES: usize = 64;

pub use crate::kernel::{
    MAX_PENDING_ASKS_PER_PRINCIPAL, MAX_PENDING_REQUESTS_PER_PRINCIPAL, MAX_REQUEST_DEADLINE_MS,
};

pub(crate) enum RequestMode<'a> {
    Direct,
    ForCaller,
    Approval(String, &'a crate::StreamCapabilityToken),
    Compare(StateRevision),
    Restore { expected: StateRevision, expires_at_ms: u64 },
}

#[derive(Debug)]
enum AskOutcome {
    Approved,
    Denied(String),
}

#[derive(Debug)]
struct PendingAskEntry {
    ask: GrantAskPayload,
    /// The held request's payload, exactly as it would be sent: what a person allows.
    payload: serde_json::Value,
    responder: oneshot::Sender<AskOutcome>,
}

#[derive(Debug)]
struct PendingRequestEntry {
    requester: PrincipalId,
    /// Whose per-principal cap this waiter counts against (decision 0008).
    charged_to: PrincipalId,
    thing_id: ThingId,
    path: Path,
    allowed_responders: BTreeSet<PrincipalId>,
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

/// Keeps the change ledger (decision 0013) told of one change to a Thing: it starts when the
/// request is accepted for the Thing, and finishes however the request ends. Its payload is
/// entered as delivered when it is handed to the Thing's handler.
struct ChangeGuard<'a> {
    bus: &'a EventBus,
    thing_id: ThingId,
}

impl<'a> ChangeGuard<'a> {
    fn start(bus: &'a EventBus, thing_id: ThingId) -> Self {
        bus.changes.write().started(thing_id);
        Self { bus, thing_id }
    }
}

impl Drop for ChangeGuard<'_> {
    fn drop(&mut self) {
        self.bus.changes.write().finished(self.thing_id, None);
    }
}

impl Drop for PendingRequestGuard<'_> {
    fn drop(&mut self) {
        self.bus
            .pending_requests
            .write()
            .remove(&self.correlation_id);
    }
}

/// A local result for gateways. Policy details belong to the requester,
/// never to the synthetic rejection broadcast to other subscribers.
pub struct Submission {
    pub outcome: Event,
    pub refused: Option<Box<RefusedCommand>>,
}

pub struct RefusedCommand {
    pub plan: ActuationPlan,
    pub payload: serde_json::Value,
    pub schema: SchemaName,
}

impl From<Event> for Submission {
    fn from(outcome: Event) -> Self {
        Self { outcome, refused: None }
    }
}

struct PreparedRequest {
    pre_dispatch_visited: Vec<BusId>,
    withheld: Option<kernel::WithheldHops>,
    decision: GrantDecision,
    rate_limits: Vec<(PrincipalId, Uuid, crate::RateLimit)>,
    plan: ActuationPlan,
    now: DateTime<Utc>,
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
    /// In-memory last-value map (Invariant 5), keyed by `ThingId` then `SchemaName`.
    /// Values are shared behind `Arc`, so a retained emit and every fan-out copy reference one
    /// immutable event. Only state `Fact`s are ever stored — see
    /// [`kernel::is_retained_state_event`].
    retained: RwLock<RetainedMap>,
    /// Serializes retained emits that share a `(ThingId, SchemaName)` key, so the order a
    /// subscriber observes always matches the order the retained map was updated in.
    ///
    /// Each stripe is an exclusively-held `RwLock<()>` (only writers ever take one).
    /// Acquisition order is stripe -> retained -> routes. `subscribe` never takes a stripe,
    /// and nothing reachable from the fan-out takes one either, so this cannot introduce a
    /// cycle with the `retained` -> `routes` order.
    retained_order: Box<[RwLock<()>]>,
    routes: RwLock<HashMap<RouteId, Arc<RouteEntry>>>,
    rate_limiter: RwLock<KernelRateLimiter>,
    /// Monotonic origin for the pure rate limiter's millisecond scale.
    rate_epoch: Instant,
    causality_ring: RwLock<KernelCausalityRing>,
    seen_correlations: RwLock<KernelCorrelationRing>,
    pending_requests: RwLock<HashMap<CorrelationId, PendingRequestEntry>>,
    pending_asks: RwLock<HashMap<Uuid, PendingAskEntry>>,
    /// Changes in flight to each Thing, and those its reports have not yet shown (decision 0013).
    changes: RwLock<ChangeLedger>,
    pub(crate) policy_changes: tokio::sync::broadcast::Sender<ThingId>,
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
        let system_path = kernel::system_bus_path();
        let system_thing_id = paths
            .resolve(&system_path)
            .or_else(|| {
                paths
                    .register(system_path, kernel::system_bus_schemas(), vec![])
                    .ok()
            })
            .unwrap_or_else(ThingId::mint);

        Arc::new(Self {
            bus_id,
            system_thing_id,
            paths,
            schemas,
            grants,
            retained: RwLock::new(RetainedMap::new()),
            retained_order: (0..RETAINED_ORDER_STRIPES)
                .map(|_| RwLock::new(()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            routes: RwLock::new(HashMap::new()),
            rate_limiter: RwLock::new(KernelRateLimiter::default()),
            rate_epoch: Instant::now(),
            causality_ring: RwLock::new(KernelCausalityRing::default()),
            seen_correlations: RwLock::new(KernelCorrelationRing::default()),
            pending_requests: RwLock::new(HashMap::new()),
            pending_asks: RwLock::new(HashMap::new()),
            changes: RwLock::new(ChangeLedger::default()),
            policy_changes: tokio::sync::broadcast::channel(64).0,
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

    /// Whether the state the hub holds for `thing_id` is the Thing's own word: every change
    /// handed to it has been shown by a report it made since (decision 0013). A change still
    /// waiting for approval has not reached it. Only then may a change that would change
    /// nothing be skipped.
    pub fn change_settled(&self, thing_id: ThingId) -> bool {
        self.changes.read().settled(thing_id)
    }

    /// Returns a snapshot of the in-memory retained event for `(thing_id, schema)`, if any.
    pub fn retained_event(&self, thing_id: ThingId, schema: &SchemaName) -> Option<Event> {
        kernel::retained_get(&self.retained.read(), thing_id, schema)
    }

    /// Eagerly evicts all in-memory retained events belonging to `thing_id` (e.g. after hardware replacement).
    pub(crate) fn evict_retained_for_thing(&self, thing_id: ThingId) {
        kernel::retained_remove_thing(&mut self.retained.write(), thing_id);
    }

    /// Removes every mount of every Thing `owner` (or a child of it) owns and drops their
    /// retained state, so a Thing that lost its last mount keeps nothing (Invariant 1).
    ///
    /// Reached only through [`crate::Supervisor::retire_owned_things`], which first checks the
    /// owner is no longer running.
    pub(crate) fn unmount_owned_by(&self, owner: &PrincipalId) -> Vec<ThingId> {
        let unmounted = self.paths.unmount_owned_by(owner);
        let mut retained = self.retained.write();
        unmounted
            .into_iter()
            .map(|(thing_id, _)| {
                kernel::retained_remove_thing(&mut retained, thing_id);
                thing_id
            })
            .collect()
    }

    /// Unmounts `path` for its owner `owner`; once the Thing has no mount left its retained
    /// state is dropped too.
    pub(crate) fn unmount_owned_path(
        &self,
        owner: &PrincipalId,
        path: &Path,
    ) -> Result<ThingId, CoreError> {
        let (thing_id, last) = self.paths.unmount_owned_path(path, owner)?;
        if last {
            self.evict_retained_for_thing(thing_id);
        }
        Ok(thing_id)
    }

    /// Returns a snapshot of a pending `Ask` payload by `approval_id`.
    pub fn pending_ask(&self, approval_id: Uuid) -> Option<GrantAskPayload> {
        self.pending_asks
            .read()
            .get(&approval_id)
            .map(|entry| entry.ask.clone())
    }

    /// The payload of the request held by approval `approval_id`, while it is held: exactly
    /// what would be sent if a person allowed it (its hash is the approval's `payload_hash`).
    pub fn pending_ask_payload(&self, approval_id: Uuid) -> Option<serde_json::Value> {
        self.pending_asks
            .read()
            .get(&approval_id)
            .map(|entry| entry.payload.clone())
    }

    /// Host-only classification. These methods are not exposed on adapter sessions.
    pub fn install_safety(&self, rules: &'static [NumericRule], external_text: &'static [(&'static str, &'static str)], reversible: &'static [(&'static str, &'static str)]) {
        self.changes.write().safety.install(rules, external_text, reversible);
    }

    pub fn set_emergency_shutoff(&self, command: Option<EmergencyShutoff>) {
        self.changes.write().safety.set_emergency(command);
    }

    /// Install an agent ceiling as a child of a household credential. The
    /// normal grant evaluator also checks the live parent on every decision,
    /// including delivery, deputy actions, Ask constraints and rate debits.
    pub fn delegate_household_agent(&self, owner: &PrincipalId, agent: &PrincipalId,
        ceiling: &[crate::Grant]) -> Result<(), CoreError> {
        use crate::household::PrincipalRole;
        if !matches!(self.grants.household_role(owner), Some(PrincipalRole::Admin | PrincipalRole::Family))
            || self.grants.household_role(agent) != Some(PrincipalRole::Agent)
            || self.grants.has_any_grants(agent)
        {
            return Err(CoreError::Denied("invalid household delegation".into()));
        }
        let parent = self.grants.list_for_principal(owner);
        let requested = crate::household::scoped_ceiling(ceiling, &parent, &self.paths);
        let effective = self.grants.delegate_for_child(owner, agent, &requested, &[], &[], self.paths.as_ref())?;
        self.grants.install_delegated_grants(owner, agent, &effective)
    }

    pub fn protect_load(&self, id: ThingId, protect: bool) -> Result<(), CoreError> {
        let changed = {
            let mut ledger = self.changes.write();
            let before = ledger.safety.hazard(id, HazardClass::Normal);
            ledger.safety.protect(id, protect)?;
            before != ledger.safety.hazard(id, HazardClass::Normal)
        };
        if changed {
            // No observers is normal during restore.
            let _ = self.policy_changes.send(id);
        }
        Ok(())
    }

    pub(crate) fn schema_hazard(&self, name: &SchemaName) -> HazardClass {
        if self.schemas.safety_class(name) == crate::SafetyClass::Critical || self.grants.is_protected_kind(name) {
            HazardClass::Critical
        } else { HazardClass::Normal }
    }

    fn intrinsic(&self, event: &Event) -> HazardClass {
        let Some(record) = self.paths.get(event.thing_id) else { return HazardClass::Critical };
        HazardClass::intrinsic(&record, |name| self.schema_hazard(name) == HazardClass::Critical)
            .join(self.schema_hazard(&event.schema))
    }

    pub(crate) fn thing_safety(&self, record: &crate::ThingRecord)
        -> (HazardClass, Option<crate::safety::HumanOverrideLease>) {
        let intrinsic = HazardClass::intrinsic(record, |name| self.schema_hazard(name) == HazardClass::Critical);
        let state = self.changes.read();
        (state.safety.hazard(record.thing_id, intrinsic),
            state.safety.active_override(record.thing_id, self.rate_now_ns() / 1_000_000))
    }

    pub fn state_revision(&self, id: ThingId) -> StateRevision {
        self.changes.read().safety.revision(id)
    }

    pub(crate) fn receipt(&self, token: &crate::StreamCapabilityToken, request: EventId)
        -> Option<crate::safety::ChangeReceipt> {
        self.changes.write().safety.receipt(token, request, self.rate_now_ns()/1_000_000, Utc::now().timestamp_millis())
    }

    pub(crate) fn take_snapshot(&self, token: &crate::StreamCapabilityToken, handle: crate::safety::UndoHandle)
        -> Option<Vec<crate::safety::StateSnapshot>> {
        self.changes.write().safety.take_snapshot(token, handle, self.rate_now_ns()/1_000_000)
    }

    pub(crate) fn confirmed_revision(&self, principal: &PrincipalId, request: EventId) -> Option<StateRevision> {
        self.changes.read().safety.snapshot(principal, request, self.rate_now_ns()/1_000_000).map(|p|p.expected_post)
    }

    /// Current nanosecond reading on the pure rate limiter's monotonic scale.
    fn rate_now_ns(&self) -> u64 {
        self.rate_epoch.elapsed().as_nanos() as u64
    }

    /// Returns the pure `(kind, registered class)` of `principal` under one state read.
    fn principal_view(
        &self,
        principal: &PrincipalId,
    ) -> (PrincipalKind, Option<SubscriberClass>) {
        self.grants.principal_meta(principal)
    }

    /// Registers a schema on behalf of `principal`, gated behind `BusAction::RegisterSchema` (C5).
    pub fn register_schema_as(
        &self,
        principal: &PrincipalId,
        schema: Schema,
    ) -> Result<(), CoreError> {
        let bus_path = kernel::system_bus_path();
        let mounted_at = self.paths.mounted_at(self.system_thing_id, &bus_path);
        let (kind, registered_class) = self.principal_view(principal);
        kernel::authorize_register_schema(
            &self.grants,
            kernel::RegisterSchemaInputs {
                principal,
                principal_kind: kind,
                principal_class: kernel::principal_subscriber_class(registered_class),
                system_thing_id: self.system_thing_id,
                bus_path: &bus_path,
                thing_mounted_at: mounted_at,
                now: Utc::now(),
            },
            &schema,
        )?;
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
        self.check_mount_permission(principal, thing_id, kernel::mount_source_path(&record), &destination)?;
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
        let (kind, registered_class) = self.principal_view(principal);
        kernel::authorize_mount(
            &self.grants,
            kernel::MountInputs {
                principal,
                principal_kind: kind,
                principal_class: kernel::principal_subscriber_class(registered_class),
                thing_id,
                source_path,
                destination_path,
                thing_mounted_at: self.paths.mounted_at(thing_id, source_path),
                now: Utc::now(),
            },
        )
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
    /// - The replay decision itself is [`kernel::decide_retained_replay`]: retained state is
    ///   replayed only for Things that still have a live mount, projected onto that live mount
    ///   path, so replaced/unmounted hardware never leaks stale state and a renamed path keeps
    ///   its retained replay (BUG-1, BUG-2).
    pub fn subscribe(self: &Arc<Self>, route: Route) -> Subscription {
        // C5 + M4: attach-time normalization is the pure core's single definition.
        let registered_class = self.grants.registered_subscriber_class(&route.subscriber);
        let route = kernel::normalize_route(route, registered_class);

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

            let plan = kernel::decide_retained_replay(
                &self.grants,
                &self.paths,
                &self.schemas,
                RetainedReplayInputs {
                    route: &route,
                    retained: &retained_guard,
                    now: Utc::now(),
                },
            );
            stale_retained = plan.stale;
            for delivery in plan.deliveries {
                let _ = queue.push_retained(delivery.event);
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
            kernel::evict_stale_retained(
                &mut self.retained.write(),
                &stale_retained,
                &self.paths,
            );
        }

        Subscription {
            route_id,
            queue,
            bus: Arc::downgrade(self),
        }
    }

    /// Builds one borrowed route view the pure fan-out decision runs over.
    ///
    /// Lazily mapped per route and free of principal metadata, so a fan-out never materializes
    /// a view buffer and a non-matching route never touches the grant state.
    fn route_view<'a>(entry: &'a RouteEntry) -> RouteView<'a> {
        let route = &entry.route;
        RouteView {
            id: route.id,
            subscriber: &route.subscriber,
            subscriber_class: route.subscriber_class,
            filter: &route.filter,
            role: route.role,
        }
    }

    /// Removes a subscribed route.
    pub fn unsubscribe(&self, route_id: RouteId) {
        if let Some(entry) = self.routes.write().remove(&route_id) {
            entry.queue.close();
        }
    }

    /// Emits a `Fact` or `Response` event onto the bus.
    ///
    /// An `EventKind::Request` is **refused**: a correlated command has to be routed to a
    /// handler, registered as a pending waiter and bounded by its deadline, which only
    /// [`Self::request`] does. Use [`Self::request`] for a Request.
    ///
    /// The whole authorization decision is [`kernel::decide_emit`], which enforces:
    /// - C1: Authoritative `paths.resolve(&event.path)` check (rejects unknown paths / forged `thing_id`)
    /// - C3 / H2: Rejects non-bus `Rejection` events, reserved `grant.*` / `request.rejected@1` schemas
    ///   and every `EventKind::Request` (H-1a)
    /// - C4 / M3: Bus-stamped `Origin` from `PrincipalKind`, bus-enforced `hop_count` & `visited_buses`
    /// - C5: Rejects unregistered schemas; runs the per-route `Receive` + ephemeral check on delivery
    /// - H2: Accepts `Response` ONLY from the authorized thing/path owner matching `(thing_id, path)`
    /// - Invariant 1: Accepts a `Fact` — and a `Response`, solicited or not — on an owned Thing ONLY
    ///   from that Thing's registered owner (a non-owner may still `Request` against it, and unowned
    ///   Things keep relying on `Emit`)
    ///
    /// This shell then performs the effects: atomic rate-limit enforcement (M1 & H1), retained
    /// state update, isolated fan-out (N1), and pending-waiter resolution.
    pub fn emit(&self, event: Event) -> Result<EventId, CoreError> {
        self.report(event, false)
    }

    pub(crate) fn report(&self, mut event: Event, physical: bool) -> Result<EventId, CoreError> {
        // Everything rejectable without state is rejected before a single guard is taken.
        kernel::precheck_emit(&event)?;
        self.changes.read().safety.mark_external(&mut event);

        let schema_desc = self.schemas.get_arc(&event.schema);
        let resolved_id = self.paths.resolve(&event.path);
        let (emitter_kind, registered_class) = self.principal_view(&event.emitter);
        let parent = event
            .causality
            .caused_by
            .and_then(|id| self.causality_ring.read().get(id).cloned());

        // H2: only a Response can be bound to a pending request, so a Fact never takes this
        // guard, and the guard is released before the decision runs.
        let pending_request = match event.kind {
            EventKind::Response { correlation_id } => self
                .pending_requests
                .read()
                .get(&correlation_id)
                .map(|waiter| PendingRequestBinding {
                    thing_id: waiter.thing_id,
                    path: waiter.path.clone(),
                    allowed_responders: waiter.allowed_responders.clone(),
                }),
            _ => None,
        };

        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);
        // Invariant 1: the owner-fact rule needs the Thing's registered owner, if any.
        let thing_owner = self.paths.owner_of(event.thing_id);
        let now = Utc::now();

        let mut decision = kernel::decide_emit(
            &self.grants,
            EmitInputs {
                bus_id: &self.bus_id,
                schema: schema_desc,
                resolved_thing_id: resolved_id,
                emitter_kind,
                emitter_class: kernel::principal_subscriber_class(registered_class),
                parent,
                pending_request,
                thing_mounted_at: mounted_at,
                thing_owner: thing_owner.as_ref(),
                now,
            },
            event,
        )?;

        if physical {
            decision.attest_physical_control(emitter_kind, thing_owner.as_ref())?;
        }

        // M1 & H1: Atomic rate-limit enforcement across ALL matching child + ancestor grants.
        if !decision.rate_limits.is_empty() {
            if let Err(retry_after_ms) = self
                .rate_limiter
                .write()
                .check_and_record_all(&decision.rate_limits, self.rate_now_ns())
            {
                return Err(kernel::rate_limited_error(retry_after_ms));
            }
        }

        // N1: Record causality, update retained state, fan out to all routes (isolating any
        // lagging Reliable route to its own queue so it NEVER fails emits/responses for anyone
        // else), and resolve pending request waiters immediately.
        let event_id = decision.event.id;
        self.causality_ring
            .write()
            .record(event_id, decision.causality_record);

        // The event is immutable from here on, so every consumer shares one allocation:
        // the retained map, the dispatched copy and each route queue hold `Arc`s.
        let original = Arc::new(decision.event);
        let dispatched = Arc::new(kernel::prepare_dispatched_copy(&self.bus_id, &original));
        let schema_desc = decision.schema;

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
        //
        // Inside, `kernel::decide_retained_update` keeps the cached last value a state `Fact`:
        // a correlated `Response` may carry the same retained schema and is emitted outside
        // the handler's own critical section, so caching it would let a stale reply overwrite
        // a newer Fact (a lost update) and would replay that reply to later subscribers as
        // though it were state.
        if kernel::is_retained_schema(&schema_desc) {
            // Same-key retained emits are serialized end to end so the order a subscriber
            // observes matches the order the retained map was updated in (last value wins).
            let stripe = self.retained_stripe(original.thing_id, &original.schema);
            let _order_guard = stripe.write();
            let entries: Vec<Arc<RouteEntry>> = {
                let mut retained_guard = self.retained.write();
                // Invariant 1: never keep retained state for a Thing that lost its last mount
                // (hardware replaced or unmounted) while this emit was in flight.
                let update = kernel::decide_retained_update(
                    &schema_desc,
                    &original.kind,
                    self.paths.has_mounts(original.thing_id),
                );
                // Snapshot readers take retained then changes in this same order.
                if matches!(original.kind, EventKind::Fact) {
                    self.changes.write().report(&original, self.schema_hazard(&original.schema), self.rate_now_ns()/1_000_000)?;
                }
                kernel::apply_retained_update(&mut retained_guard, &original, update);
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
            if matches!(original.kind, EventKind::Fact) {
                self.changes.write().report(&original, self.schema_hazard(&original.schema), self.rate_now_ns()/1_000_000)?;
            }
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
                    kernel::is_authorized_response(
                        &PendingRequestBinding {
                            thing_id: w.thing_id,
                            path: w.path.clone(),
                            allowed_responders: w.allowed_responders.clone(),
                        },
                        &original,
                    )
                });
                if authorized {
                    pending.remove(&correlation_id)
                } else {
                    None
                }
            };
            if let Some(waiter) = waiter {
                let (_, requester_class) = self.principal_view(&waiter.requester);
                let waiter_mounted_at = self
                    .paths
                    .mounted_at(dispatched.thing_id, &dispatched.path);
                match kernel::decide_response_delivery(
                    &self.grants,
                    &waiter.requester,
                    kernel::principal_subscriber_class(requester_class),
                    &dispatched,
                    now,
                    &schema_desc,
                    waiter_mounted_at,
                ) {
                    Ok(()) => {
                        let _ = waiter.responder.send((*dispatched).clone());
                    }
                    Err(reason) => {
                        let rejection = self.synthetic_rejection(&original, correlation_id, reason);
                        let _ = waiter.responder.send(rejection);
                    }
                }
            }
        }

        Ok(event_id)
    }

    /// Submits a correlated `Request` event and awaits the owning adapter's `Response`
    /// or a synthetic bus `Rejection` (`NoRoute | Denied | Timeout | LoopDetected | RateLimited`).
    pub async fn request(&self, event: Event) -> Result<Event, CoreError> {
        self.submit_request(event, RequestMode::Direct).await.map(|result| result.outcome)
    }

    /// Submits a request that its emitter, a part of the hub the host trusts with it, sends
    /// for the one who asked it: the request it follows from (`caused_by`) must be one the
    /// emitter was handed to answer. It is then decided as that person's request (their
    /// grants, rule for Critical Things, rate limits, mark and approvals), and the emitter's
    /// own grants must allow it too. See decision 0008 and [`kernel::caller_to_act_for`].
    pub async fn request_for_caller(&self, event: Event) -> Result<Event, CoreError> {
        self.submit_request(event, RequestMode::ForCaller).await.map(|result| result.outcome)
    }

    /// Preview a fresh request. Unlike submission this never reserves a correlation,
    /// consumes a budget, creates a waiter or emits a rejection.
    pub fn preview(&self, event: Event) -> Result<ActuationPlan, CoreError> {
        self.preview_step(event, false, None)
    }

    /// Check each child against the very same deputy binding as submission.
    /// Charge the outer call and each admitted child only in a private copy.
    pub(crate) fn preview_batch(&self, actor: &PrincipalId, cause: &Event, schema: SchemaName,
        payload: serde_json::Value, steps: &[Event]) -> Result<crate::safety::BatchPlan, CoreError> {
        let mut outer = Event::request(cause.thing_id, cause.path.clone(), schema, payload,
            crate::MAX_REQUEST_DEADLINE_MS, actor.clone(), crate::Origin::Adapter);
        outer.causality.caused_by = Some(cause.id);
        let parent = self.causality_ring.read().get(cause.id).cloned();
        outer.emitter = kernel::caller_to_act_for(self.grants.acts_for_callers(actor), actor,
            &outer, parent.as_ref())?;
        outer.causality.caused_by = cause.causality.caused_by;
        outer.provenance = cause.provenance;
        let mut budget = self.rate_limiter.read().clone();
        let activation = self.preview_step(outer, false, Some(&mut budget))?;
        let mut children = Vec::new();
        if activation.gate == ActionGate::Allow {
            for step in steps {
                if step.causality.caused_by != Some(cause.id) || &step.emitter != actor {
                    return Err(CoreError::Denied("the command has a different caller".into()));
                }
                children.push(self.preview_step(step.clone(), true, Some(&mut budget)));
            }
        }
        Ok(crate::safety::BatchPlan { activation, children })
    }

    pub(crate) fn preview_step(&self, mut event: Event, for_caller: bool, budget: Option<&mut KernelRateLimiter>)
        -> Result<ActuationPlan, CoreError> {
        let schema = self.schemas.get_arc(&event.schema);
        let resolved = self.paths.resolve(&event.path);
        let schema = kernel::validate_request_shape(&mut event, schema, resolved)?;
        let correlation = event.correlation_id().ok_or(CoreError::NotARequest)?;
        if self.seen_correlations.read().contains(correlation) {
            return Err(kernel::duplicate_correlation_error(correlation));
        }
        let charged_to = event.emitter.clone();
        if self.bind_deputy(&mut event, &schema, for_caller)?.is_err() {
            return Err(CoreError::Denied("deputy cannot issue that command".into()));
        }
        let PreparedRequest { mut plan, now, rate_limits, .. } =
            self.prepare_request(&mut event, &schema, None, budget.as_deref())?;
        match plan.gate {
            ActionGate::Allow => {
                let dispatched = kernel::prepare_dispatched_copy(&self.bus_id, &event);
                let (routes, deliveries, _) = self.request_routes(&dispatched, &schema, now);
                if !routes.iter().zip(deliveries).any(|(route, delivery)|
                    delivery.counts_as_handler && route.queue.would_enqueue(&dispatched)) {
                    plan.gate = ActionGate::Refuse { refusal: PolicyRefusal::NoRoute };
                } else {
                    let pending = self.pending_requests.read();
                    let active = kernel::count_pending_requests(pending.values().map(|w| &w.charged_to), &charged_to);
                    kernel::check_pending_request_cap(active, &charged_to)?;
                }
            }
            ActionGate::Ask { ttl_ms, .. } => {
                let candidate = kernel::build_ask_payload(Uuid::nil(), &event, correlation, now, ttl_ms, "", false);
                let pending = self.pending_asks.read();
                if kernel::same_change_waiting(pending.values().map(|entry| &entry.ask), &candidate) {
                    return Err(CoreError::Denied(kernel::ALREADY_WAITING_FOR_APPROVAL.into()));
                }
                let active = kernel::count_pending_asks(pending.values().map(|entry| &entry.ask), &event.emitter);
                kernel::check_pending_ask_cap(active, &event.emitter)?;
            }
            ActionGate::Refuse { .. } => {}
        }
        if let (ActionGate::Allow, Some(budget)) = (plan.gate,budget) {
            budget.check_and_record_all(&rate_limits, self.rate_now_ns())
                .map_err(kernel::rate_limited_error)?;
        }
        Ok(plan)
    }

    /// A deputy can only preview what it could actually send for its caller.
    pub(crate) fn would_ask(&self, mut event: Event, for_caller: bool) -> bool {
        let schema = self.schemas.get_arc(&event.schema);
        let resolved = self.paths.resolve(&event.path);
        let Ok(schema) = kernel::validate_request_shape(&mut event, schema, resolved) else { return false };
        if !matches!(self.bind_deputy(&mut event, &schema, for_caller), Ok(Ok(()))) {
            return false;
        }
        self.prepare_request(&mut event, &schema, None, None)
            .is_ok_and(|request| request.plan.admission(false) == Ok(true))
    }

    fn bind_deputy(&self, event: &mut Event, schema_desc: &Schema, for_caller: bool)
        -> Result<Result<(), RejectionReason>, CoreError> {
        // Decision 0008: a deputy sends for the one who asked it, or not at all.
        let caller = if for_caller {
            let parent = event
                .causality
                .caused_by
                .and_then(|id| self.causality_ring.read().get(id).cloned());
            Some(kernel::caller_to_act_for(
                self.grants.acts_for_callers(&event.emitter),
                &event.emitter,
                event,
                parent.as_ref(),
            )?)
        } else {
            None
        };

        if let Some(caller) = caller {
            let (_, deputy_class) = self.principal_view(&event.emitter);
            let deputy_inputs = kernel::RequestGrantInputs {
                emitter_class: kernel::principal_subscriber_class(deputy_class),
                schema: schema_desc,
                thing_mounted_at: self.paths.mounted_at(event.thing_id, &event.path),
                now: Utc::now(),
            };
            if let Err(reason) = kernel::deputy_permits(&self.grants, deputy_inputs, event) {
                return Ok(Err(reason));
            }
            event.emitter = caller;
        }

        Ok(Ok(()))
    }

    fn prepare_request(&self, event: &mut Event, schema_desc: &Schema, expected: Option<StateRevision>, budget: Option<&KernelRateLimiter>)
        -> Result<PreparedRequest, CoreError> {
        // C4 & M3: Causality loop check + bus-stamped provenance & hop_count.
        let (emitter_kind, registered_class) = self.principal_view(&event.emitter);
        let emitter_class = registered_class.unwrap_or(SubscriberClass::Standard);
        let parent = event
            .causality
            .caused_by
            .and_then(|id| self.causality_ring.read().get(id).cloned());
        let kernel::CausalityOutcome {
            pre_dispatch_visited,
            mut withheld,
        } = kernel::enforce_causality_and_provenance(
            CausalityInputs {
                bus_id: &self.bus_id,
                emitter_kind,
                parent,
            },
            event,
        )?;
        let now = Utc::now();
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);

        // Grant evaluation + Ask suspension (Invariants 3, 8, 9, H3, H5, M1, M5).
        let grant_inputs = kernel::RequestGrantInputs {
            emitter_class,
            schema: schema_desc,
            thing_mounted_at: mounted_at,
            now,
        };
        if let Some(held) = kernel::fit_first_hand_hop_budget(&self.grants, grant_inputs, event) {
            withheld = Some(held);
        }
        let (decision, rate_limits) =
            kernel::decide_request_grant(&self.grants, grant_inputs, event);

        let time = self.rate_now_ns();
        let inputs = ActuationInputs {
            schema: schema_desc, intrinsic: self.intrinsic(event), kind: emitter_kind,
            rule: self.grants.critical_rule(&event.emitter), grant: &decision,
            policy_active: self.grants.is_policy_active(),
            budget: budget.map_or_else(|| self.rate_limiter.read().remaining(&rate_limits, time),
                |snapshot| snapshot.remaining(&rate_limits,time)),
            now_ms: time/1_000_000, expected,
        };
        let plan = self.changes.read().safety.plan_actuation(inputs, event);
        Ok(PreparedRequest { pre_dispatch_visited, withheld, decision, rate_limits, plan, now })
    }

    fn request_routes(&self, dispatched: &Event, schema_desc: &Schema, dispatch_now: DateTime<Utc>)
        -> (Vec<Arc<RouteEntry>>, Vec<kernel::DeliveryDecision>, BTreeSet<PrincipalId>) {
        // M4 & H2: Identify eligible request handlers vs passive observers before dispatching.
        let explicit_owner = self.paths.owner_of(dispatched.thing_id);
        let entries: Vec<Arc<RouteEntry>> = self.routes.read().values().cloned().collect();
        let inputs = FanoutInputs {
            event: dispatched,
            now: dispatch_now,
            schema: schema_desc,
            thing_mounted_at: self.paths.mounted_at(dispatched.thing_id, &dispatched.path),
        };
        let mut candidate_routes: Vec<Arc<RouteEntry>> = Vec::new();
        let mut candidate_decisions = Vec::new();
        let views = entries.iter().map(|entry| Self::route_view(entry));
        kernel::for_each_request_delivery(
            &self.grants,
            views,
            inputs,
            explicit_owner.as_ref(),
            |decision| {
                candidate_routes.push(Arc::clone(&entries[decision.route_index]));
                candidate_decisions.push(decision);
            },
        );

        let handler_responders = kernel::collect_handler_responders(
            candidate_routes
                .iter()
                .zip(candidate_decisions.iter())
                .map(|(entry, decision)| (&entry.route.subscriber, decision.counts_as_handler)),
        );


        (candidate_routes, candidate_decisions, handler_responders)
    }

    pub(crate) async fn submit_request(&self, mut event: Event, mode: RequestMode<'_>) -> Result<Submission, CoreError> {
        let for_caller = matches!(mode, RequestMode::ForCaller);
        let mut expected = match mode {
            RequestMode::Compare(revision) | RequestMode::Restore { expected:revision, .. } => Some(revision),
            _ => None,
        };
        let restore_deadline = match mode {
            RequestMode::Restore { expires_at_ms, .. } => Some(expires_at_ms),
            _ => None,
        };
        let approval = match mode {
            RequestMode::Approval(reason, token) => Some((reason, token)),
            _ => None,
        };
        let request_schema = self.schemas.get_arc(&event.schema);
        let request_resolved = self.paths.resolve(&event.path);
        let schema_desc = kernel::validate_request_shape(&mut event, request_schema, request_resolved)?;
        let (correlation_id, deadline_ms) = match event.kind {
            EventKind::Request {
                correlation_id,
                deadline_ms,
            } => (correlation_id, deadline_ms),
            _ => return Err(CoreError::NotARequest),
        };

        let charged_to = event.emitter.clone();
        let deputy = self.bind_deputy(&mut event, &schema_desc, for_caller)?;
        // H2: Reject duplicate correlation_ids.
        if !self.seen_correlations.write().insert_unique(correlation_id) {
            return Err(kernel::duplicate_correlation_error(correlation_id));
        }
        // From here until it ends, this is a change in flight to the Thing (decision 0013).
        let _change = ChangeGuard::start(self, event.thing_id);


        if let Err(reason) = deputy {
            return Ok(self.emit_synthetic_rejection(&event, correlation_id, reason));
        }

        let start = Instant::now();
        let total_deadline = StdDuration::from_millis(deadline_ms);

        let PreparedRequest { pre_dispatch_visited, withheld, decision, mut rate_limits, plan, now } =
            match self.prepare_request(&mut event, &schema_desc, expected, None) {
                Ok(prepared) => prepared,
                Err(CoreError::LoopDetected(detail)) => return Ok(self.emit_synthetic_rejection(
                    &event, correlation_id, RejectionReason::LoopDetected { detail })),
                Err(other) => return Ok(self.emit_synthetic_rejection(&event, correlation_id,
                    RejectionReason::Denied { detail: other.to_string() })),
            };
        // Undo can never create an approval, even if the grant changed.
        match plan.admission(approval.is_some()) {
            Ok(true) if restore_deadline.is_some() => return Err(CoreError::Denied("Undo requires a direct grant".into())),
            Ok(false) => {}
            Err(refusal) => {
                let rejection = match decision {
                    GrantDecision::Deny(reason) => RejectionReason::Denied { detail: reason.to_string() },
                    _ => refusal.rejection(),
                };
                let mut result = self.emit_synthetic_rejection(&event, correlation_id, rejection);
                result.refused = Some(Box::new(RefusedCommand { plan, payload: event.payload, schema: event.schema }));
                return Ok(result);
            }
            Ok(true) => {
                let (reason, token) = approval.unzip();
                let reason = reason.unwrap_or_else(|| match decision {
                    GrantDecision::Ask { reason, .. } => reason.to_string(),
                    _ => "The owner must approve this protected change.".to_string(),
                });
                let approval_id = Uuid::now_v7();
                let ask_payload = kernel::build_ask_payload(
                    approval_id,
                    &event,
                    correlation_id,
                    now,
                    deadline_ms,
                    &reason,
                    token.is_some(),
                );

                let (ask_tx, ask_rx) = oneshot::channel();
                {
                    let mut pending = self.pending_asks.write();
                    if kernel::same_change_waiting(pending.values().map(|e| &e.ask), &ask_payload) {
                        drop(pending);
                        return Ok(self.emit_synthetic_rejection(
                            &event,
                            correlation_id,
                            RejectionReason::Denied {
                                detail: kernel::ALREADY_WAITING_FOR_APPROVAL.to_string(),
                            },
                        ));
                    }
                    let active_for_principal =
                        kernel::count_pending_asks(pending.values().map(|e| &e.ask), &event.emitter);
                    kernel::check_pending_ask_cap(active_for_principal, &event.emitter)?;
                    pending.insert(
                        approval_id,
                        PendingAskEntry {
                            ask: ask_payload.clone(),
                            payload: event.payload.clone(),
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
                        if let Some(token) = token {
                            self.grants.verify_stream_token_for(token, event.thing_id, &event.path, &event.schema)?;
                            expected = Some(plan.revision);
                        }
                        // M5: Re-verify path binding AND re-evaluate grants after Ask approval.
                        // The emitter's class is re-read here, so the re-check sees the live
                        // registration rather than a pre-wait snapshot.
                        let (_kind, live_class) = self.principal_view(&event.emitter);
                        match kernel::recheck_ask(
                            &self.grants,
                            kernel::AskRecheckInputs {
                                emitter_class: kernel::principal_subscriber_class(live_class),
                                schema: &schema_desc,
                                thing_mounted_at: self
                                    .paths
                                    .mounted_at(event.thing_id, &event.path),
                                path_still_bound: self.paths.resolve(&event.path)
                                    == Some(event.thing_id),
                                now: Utc::now(),
                            },
                            &event,
                        ) {
                            Ok(recheck_limits) => rate_limits = recheck_limits,
                            Err(reason) => {
                                return Ok(self.emit_synthetic_rejection(
                                    &event,
                                    correlation_id,
                                    reason,
                                ));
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
                .check_and_record_all(&rate_limits, self.rate_now_ns())
            {
                return Ok(self.emit_synthetic_rejection(
                    &event,
                    correlation_id,
                    kernel::rate_limited_rejection(retry_after_ms),
                ));
            }
        }

        let dispatched = Arc::new(kernel::prepare_dispatched_copy(&self.bus_id, &event));
        let dispatch_now = Utc::now();

        let (candidate_routes, candidate_decisions, handler_responders) =
            self.request_routes(&dispatched, &schema_desc, dispatch_now);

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
            let active_for_principal =
                kernel::count_pending_requests(pending.values().map(|w| &w.charged_to), &charged_to);
            kernel::check_pending_request_cap(active_for_principal, &charged_to)?;
            pending.insert(
                correlation_id,
                PendingRequestEntry {
                    requester: event.emitter.clone(),
                    charged_to: charged_to.clone(),
                    thing_id: event.thing_id,
                    path: event.path.clone(),
                    allowed_responders: handler_responders.clone(),
                    responder: resp_tx,
                },
            );
        }
        // H5: RAII drop guard cleans up pending_requests if future is dropped/cancelled!
        let _req_guard = PendingRequestGuard {
            bus: self,
            correlation_id,
        };

        // Serialize the revision comparison and reservation with physical reports.
        // Never hold the ledger across an await. Re-plan after a suspended approval:
        // a press, tighter range or new classification invalidates stale authority.
        let commit = {
            let (_, class) = self.principal_view(&event.emitter);
            let inputs = kernel::RequestGrantInputs {
                emitter_class: kernel::principal_subscriber_class(class), schema: &schema_desc,
                thing_mounted_at: self.paths.mounted_at(event.thing_id, &event.path), now: Utc::now(),
            };
            let (live_grant, _) = kernel::decide_request_grant(&self.grants, inputs, &event);
            let retained = self.retained.read();
            let mut ledger = self.changes.write();
            let live = ledger.safety.plan_actuation(ActuationInputs {
                schema: &schema_desc, intrinsic: self.intrinsic(&event),
                kind: self.grants.principal_kind(&event.emitter),
                rule: self.grants.critical_rule(&event.emitter), grant: &live_grant,
                policy_active: self.grants.is_policy_active(), budget: Ok(None),
                now_ms: self.rate_now_ns()/1_000_000, expected,
            }, &event);
            let approved = matches!(plan.gate, ActionGate::Ask { .. }).then_some(plan.hazard);
            let result = match live.readmit(approved) {
                _ if restore_deadline.is_some_and(|deadline| live.now_ms >= deadline) => Err(PolicyRefusal::GrantDenied),
                Err(refusal) => Err(refusal),
                _ if self.paths.resolve(&event.path) != Some(event.thing_id) => Err(PolicyRefusal::RevisionConflict),
                _ => {
                    ledger.dispatch(&event, &retained, &live, &charged_to,
                        self.grants.current_epoch(&event.emitter), Uuid::now_v7)?;
                    drop(retained);

                    // Record causality/provenance for the request so responses and downstream hops inherit it.
                    self.causality_ring.write().record(
                        event.id,
                        kernel::CausalityRecord {
                            provenance: event.provenance,
                            remaining_hop_count: dispatched.causality.hop_count,
                            trace_id: event.causality.trace_id,
                            pre_dispatch_visited_buses: pre_dispatch_visited,
                            asked: Some(kernel::AskedOf {
                                requester: event.emitter.clone(),
                                handlers: handler_responders,
                            }),
                            withheld,
                        },
                    );

                    let mut delivered_to_handler = 0usize;
                    for (entry, decision) in candidate_routes.iter().zip(candidate_decisions.iter()) {
                        let outcome = entry.queue.push(decision.project(&dispatched));
                        if matches!(outcome, PushOutcome::Enqueued | PushOutcome::Deduplicated)
                            && decision.counts_as_handler
                        {
                            delivered_to_handler += 1;
                        }
                    }
                    if delivered_to_handler == 0 {
                        ledger.not_delivered(event.thing_id, &event.payload);
                        Err(PolicyRefusal::NoRoute)
                    } else {
                        Ok(())
                    }
                }
            };
            result.map_err(|refusal| (refusal, live))
        };
        if let Err((refusal, mut live)) = commit {
            live.gate = ActionGate::Refuse { refusal };
            let mut result = self.emit_synthetic_rejection(&event, correlation_id, refusal.rejection());
            result.refused = Some(Box::new(RefusedCommand { plan: live, payload: event.payload, schema: event.schema }));
            return Ok(result);
        }

        let remaining = total_deadline.saturating_sub(start.elapsed());
        match tokio::time::timeout(remaining, resp_rx).await {
            Ok(Ok(response)) => Ok(response.into()),
            Ok(Err(_)) | Err(_) => Ok(self.emit_synthetic_rejection(
                &event,
                correlation_id,
                RejectionReason::Timeout,
            )),
        }
    }

    /// Submits a human approval or denial for a suspended `Ask` request (C3).
    ///
    /// Enforces (all via the pure core):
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
        let (approver_kind, approver_class) = self.principal_view(approver);
        let parent = caused_by.and_then(|id| self.causality_ring.read().get(id).cloned());
        let ask_snapshot = {
            let guard = self.pending_asks.read();
            guard.get(&approval.approval_id).map(|entry| entry.ask.clone())
        };
        let schema_desc = ask_snapshot
            .as_ref()
            .and_then(|ask| self.schemas.get_arc(&ask.schema));
        let thing_mounted_at = ask_snapshot
            .as_ref()
            .and_then(|ask| self.paths.mounted_at(ask.thing_id, &ask.path));
        let now = Utc::now();

        kernel::authorize_approval(
            &self.grants,
            ApprovalInputs {
                approver,
                approver_kind,
                approver_role: self.grants.household_role(approver),
                approver_class: kernel::principal_subscriber_class(approver_class),
                caused_by,
                parent,
                ask: ask_snapshot.as_ref(),
                schema: schema_desc.as_deref(),
                thing_mounted_at,
                now,
            },
            &approval,
        )?;

        if let Some(ask) = &ask_snapshot {
            if self.changes.read().safety.hazard(ask.thing_id, HazardClass::Normal) == HazardClass::ProtectedLoad
                && !self.grants.acts_as_owner(approver) {
                return Err(CoreError::Denied("only the owner can approve a protected load".into()));
            }
        }
        // Verify exact binding and consume atomically (single-use).
        let entry = {
            let mut guard = self.pending_asks.write();
            let Some(entry) = guard.get(&approval.approval_id) else {
                return Err(CoreError::ApprovalNotFound(approval.approval_id));
            };
            if let Err(binding) = kernel::verify_approval_binding(&entry.ask, &approval, now) {
                if binding.consume_pending {
                    guard.remove(&approval.approval_id);
                }
                return Err(binding.error);
            }
            guard
                .remove(&approval.approval_id)
                .expect("entry verified above")
        };

        let audit_payload = kernel::approval_audit_payload(&approval, &entry.ask.principal, approver);
        let audit_event = self.emit_system_event(
            kernel::approval_audit_schema(approval.approved),
            audit_payload,
            None,
            EventKind::Fact,
        );

        let outcome = match kernel::approval_denial_detail(&approval) {
            None => AskOutcome::Approved,
            Some(detail) => AskOutcome::Denied(detail),
        };
        let _ = entry.responder.send(outcome);
        Ok(audit_event.id)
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

    /// Fans `event` out to an already-snapshotted route list.
    ///
    /// The per-route decision (filter match, `Receive` grant + ephemeral isolation) is
    /// [`kernel::for_each_delivery`]; this method only performs the queue push.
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
        let inputs = FanoutInputs {
            event,
            now,
            schema: schema_desc,
            thing_mounted_at: mounted_at,
        };
        let mut outcome = DispatchOutcome {
            delivered: 0,
            lagged_routes: 0,
        };
        let views = entries.iter().map(|entry| Self::route_view(entry));
        kernel::for_each_delivery(&self.grants, views, inputs, |decision| {
            let entry = &entries[decision.route_index];
            match entry.queue.push(decision.project(event)) {
                PushOutcome::Enqueued | PushOutcome::Deduplicated => {
                    outcome.delivered += 1;
                }
                PushOutcome::QueueFull => {
                    // N1: Backpressure is isolated strictly to this lagging route (queue
                    // already recorded dropped_count & lagged=true without poisoning
                    // idempotency keys); healthy routes and the emitter proceed normally.
                    outcome.lagged_routes += 1;
                }
                PushOutcome::Closed => {}
            }
        });
        outcome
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

    /// Supplies the ambient identity and timestamp for the pure rejection builder.
    fn synthetic_rejection(
        &self,
        request: &Event,
        correlation_id: CorrelationId,
        reason: RejectionReason,
    ) -> Event {
        kernel::build_synthetic_rejection(
            request,
            correlation_id,
            reason,
            &self.bus_id,
            EventId::mint(),
            monotonic_utc_now(),
        )
    }

    fn emit_synthetic_rejection(
        &self,
        request: &Event,
        correlation_id: CorrelationId,
        reason: RejectionReason,
    ) -> Submission {
        let rejection = self.synthetic_rejection(request, correlation_id, reason);
        let _ = self.dispatch_to_routes(&Arc::new(rejection.clone()), Utc::now());
        rejection.into()
    }

    fn emit_system_event(
        &self,
        schema: SchemaName,
        payload: serde_json::Value,
        parent: Option<&Event>,
        kind: EventKind,
    ) -> Event {
        let event = kernel::build_system_event(
            schema,
            payload,
            parent,
            kind,
            &self.bus_id,
            self.system_thing_id,
            EventId::mint(),
            Uuid::now_v7(),
            monotonic_utc_now(),
        );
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
