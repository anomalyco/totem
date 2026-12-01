//! EventBus: in-memory event router enforcing all Totem invariants.
//!
//! Stores nothing on disk. Holds only:
//! - in-memory `retained` last-value map (`(ThingId, SchemaName) -> Event`, Invariant 5)
//! - active `Route` subscriptions (Invariant 4)
//! - in-memory rate-limit counters (Invariant 3)
//! - bounded in-memory provenance ring for monotonic `caused_by` enforcement (Invariant 9)
//! - pending request waiters and suspended `Ask` approvals bound to
//!   `(approval_id, correlation_id, payload_hash, expires_at)` (Invariants 6 & 8).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Weak};
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Duration, Utc};
use parking_lot::RwLock;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::error::{CoreError, RejectionReason};
use crate::event::{
    compute_request_payload_hash, BusId, Causality, CorrelationId, Event, EventId, EventKind,
    GrantApprovalPayload, GrantAskPayload, Origin, Provenance,
};
use crate::grant::{
    BusAction, GrantCheck, GrantDecision, GrantTable, PrincipalId, RateLimit,
};
use crate::path::{monotonic_utc_now, Path, PathTree, ThingId};
use crate::route::{Delivery, Route, RouteId, RouteQueue};
use crate::schema::{SafetyClass, SchemaName, SchemaRegistry, SubscriberClass};

const MAX_PROVENANCE_CACHE: usize = 8192;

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
    fn check_and_record(
        &mut self,
        principal: &PrincipalId,
        grant_id: Uuid,
        limit: RateLimit,
        now: Instant,
    ) -> Result<(), u64> {
        let entry = self
            .buckets
            .entry((principal.clone(), grant_id))
            .or_insert_with(|| RateBucket {
                timestamps: VecDeque::new(),
                last_event: None,
            });

        if let Some(cooldown_ms) = limit.cooldown_ms {
            if let Some(last) = entry.last_event {
                let elapsed = now.saturating_duration_since(last).as_millis() as u64;
                if elapsed < cooldown_ms {
                    return Err(cooldown_ms.saturating_sub(elapsed).max(1));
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
            let retry_after_ms = entry
                .timestamps
                .front()
                .map(|&oldest| {
                    let elapsed = now.saturating_duration_since(oldest).as_millis() as u64;
                    limit.window_ms.saturating_sub(elapsed).max(1)
                })
                .unwrap_or(limit.window_ms.max(1));
            return Err(retry_after_ms);
        }

        entry.timestamps.push_back(now);
        entry.last_event = Some(now);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct ProvenanceRing {
    order: VecDeque<EventId>,
    entries: HashMap<EventId, Provenance>,
}

impl ProvenanceRing {
    fn record(&mut self, id: EventId, provenance: Provenance) {
        if self.entries.contains_key(&id) {
            return;
        }
        if self.order.len() >= MAX_PROVENANCE_CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(id);
        self.entries.insert(id, provenance);
    }

    fn get(&self, id: EventId) -> Option<Provenance> {
        self.entries.get(&id).copied()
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

    /// Returns the number of events dropped by bounded `Latest` backpressure.
    pub fn dropped_count(&self) -> u64 {
        self.queue.dropped_count()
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
    retained: RwLock<HashMap<(ThingId, SchemaName), Event>>,
    routes: RwLock<HashMap<RouteId, RouteEntry>>,
    rate_limiter: RwLock<RateLimiter>,
    provenance_ring: RwLock<ProvenanceRing>,
    pending_requests: RwLock<HashMap<CorrelationId, oneshot::Sender<Event>>>,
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
                        ],
                        vec![SchemaName::grant_approved(), SchemaName::grant_denied()],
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
            routes: RwLock::new(HashMap::new()),
            rate_limiter: RwLock::new(RateLimiter::default()),
            provenance_ring: RwLock::new(ProvenanceRing::default()),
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

    /// Returns a snapshot of the in-memory retained event for `(thing_id, schema)`, if any.
    pub fn retained_event(&self, thing_id: ThingId, schema: &SchemaName) -> Option<Event> {
        self.retained
            .read()
            .get(&(thing_id, schema.clone()))
            .cloned()
    }

    /// Returns a snapshot of a pending `Ask` payload by `approval_id`.
    pub fn pending_ask(&self, approval_id: Uuid) -> Option<GrantAskPayload> {
        self.pending_asks
            .read()
            .get(&approval_id)
            .map(|entry| entry.ask.clone())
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

        let src_check = GrantCheck {
            principal,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Mount,
            thing_id,
            path: source_path,
            schema: &mount_schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: mounted_at,
            provenance: Provenance::from_origin(Origin::Adapter),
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
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Mount,
            thing_id,
            path: destination_path,
            schema: &mount_schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: mounted_at,
            provenance: Provenance::from_origin(Origin::Adapter),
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

    /// Attaches a `Route` and immediately replays matching in-memory `retained` events
    /// that pass the subscriber's `Receive` grants (closing the boot race, Invariant 5).
    pub fn subscribe(self: &Arc<Self>, route: Route) -> Subscription {
        let route_id = route.id;
        let queue = RouteQueue::new(route.delivery);

        if route.filter.include_retained {
            let mut snapshot: Vec<Event> = self.retained.read().values().cloned().collect();
            snapshot.sort_by_key(|ev| ev.timestamp);
            let now = Utc::now();
            for ev in snapshot {
                if route.filter.matches(&ev) && self.can_deliver_to_route(&route, &ev, now) {
                    queue.push(ev);
                }
            }
        }

        self.routes.write().insert(
            route_id,
            RouteEntry {
                route,
                queue: Arc::clone(&queue),
            },
        );

        Subscription {
            route_id,
            queue,
            bus: Arc::downgrade(self),
        }
    }

    /// Removes a subscribed route.
    pub fn unsubscribe(&self, route_id: RouteId) {
        if let Some(entry) = self.routes.write().remove(&route_id) {
            entry.queue.close();
        }
    }

    /// Emits a `Fact`, `Response`, or approval event onto the bus.
    ///
    /// Enforces hop/loop checks, monotonic provenance inheritance, `Emit` grants,
    /// rate limits, `retained` updates, and `Receive` grant filtering on subscribers.
    pub fn emit(&self, mut event: Event) -> Result<EventId, CoreError> {
        self.validate_causality(&event)?;
        self.enforce_monotonic_provenance(&mut event);

        let now = Utc::now();
        let schema_ephemeral = self.schemas.is_ephemeral(&event.schema);
        let schema_safety = self.schemas.safety_class(&event.schema);
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);

        let check = GrantCheck {
            principal: &event.emitter,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Emit,
            thing_id: event.thing_id,
            path: &event.path,
            schema: &event.schema,
            schema_ephemeral,
            schema_safety,
            thing_mounted_at: mounted_at,
            provenance: event.provenance,
            hop_count: event.causality.hop_count,
            now,
        };

        match self.grants.evaluate(&check) {
            GrantDecision::Allow {
                grant_id,
                constraints,
            } => {
                if let Some(limit) = constraints.max_rate {
                    if let Err(retry_after_ms) = self.rate_limiter.write().check_and_record(
                        &event.emitter,
                        grant_id,
                        limit,
                        Instant::now(),
                    ) {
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

        // If this event is an Ask approval/denial, verify exact binding before committing.
        if event.schema == SchemaName::grant_approved()
            || event.schema == SchemaName::grant_denied()
        {
            self.process_approval_event(&event)?;
        }

        let event_id = event.id;
        self.provenance_ring
            .write()
            .record(event_id, event.provenance);

        if self.schemas.is_retained(&event.schema) {
            self.retained
                .write()
                .insert((event.thing_id, event.schema.clone()), event.clone());
        }

        // Resolve any awaiting request correlation waiter.
        if let EventKind::Response { correlation_id }
        | EventKind::Rejection { correlation_id, .. } = event.kind
        {
            if let Some(tx) = self.pending_requests.write().remove(&correlation_id) {
                let _ = tx.send(event.clone());
            }
        }

        let dispatched = self.prepare_dispatched_copy(&event);
        self.dispatch_to_routes(&dispatched, now);

        Ok(event_id)
    }

    /// Submits a correlated `Request` event and awaits the owning adapter's `Response`
    /// or a synthetic bus `Rejection` (`NoRoute | Denied | Timeout | LoopDetected | RateLimited`).
    pub async fn request(&self, mut event: Event) -> Result<Event, CoreError> {
        let (correlation_id, deadline_ms) = match event.kind {
            EventKind::Request {
                correlation_id,
                deadline_ms,
            } => (correlation_id, deadline_ms),
            _ => return Err(CoreError::NotARequest),
        };

        let start = Instant::now();
        let total_deadline = StdDuration::from_millis(deadline_ms.max(1));

        // 1. Causality loop check (Invariant 2).
        if let Err(CoreError::LoopDetected(detail)) = self.validate_causality(&event) {
            return Ok(self.emit_synthetic_rejection(
                &event,
                correlation_id,
                RejectionReason::LoopDetected { detail },
            ));
        }

        // 2. Monotonic provenance enforcement (Invariant 9).
        self.enforce_monotonic_provenance(&mut event);

        let now = Utc::now();
        let schema_ephemeral = self.schemas.is_ephemeral(&event.schema);
        let schema_safety = self.schemas.safety_class(&event.schema);
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);

        let check = GrantCheck {
            principal: &event.emitter,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Request,
            thing_id: event.thing_id,
            path: &event.path,
            schema: &event.schema,
            schema_ephemeral,
            schema_safety,
            thing_mounted_at: mounted_at,
            provenance: event.provenance,
            hop_count: event.causality.hop_count,
            now,
        };

        // 3. Grant evaluation + Ask suspension (Invariants 3, 8, 9, newly-mounted protection).
        let (grant_id, constraints) = match self.grants.evaluate(&check) {
            GrantDecision::Allow {
                grant_id,
                constraints,
            } => (grant_id, constraints),
            GrantDecision::Deny(reason) => {
                return Ok(self.emit_synthetic_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::Denied {
                        detail: reason.to_string(),
                    },
                ));
            }
            GrantDecision::Ask {
                grant_id,
                reason,
                constraints,
            } => {
                let approval_id = Uuid::now_v7();
                let payload_hash = compute_request_payload_hash(
                    event.thing_id,
                    &event.schema,
                    &event.payload,
                );
                let expires_at = now + Duration::milliseconds(deadline_ms.max(1) as i64);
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
                self.pending_asks.write().insert(
                    approval_id,
                    PendingAskEntry {
                        ask: ask_payload.clone(),
                        responder: ask_tx,
                    },
                );

                // Emit system `grant.ask@1` event for human UI / policy adapter.
                self.emit_system_event(
                    SchemaName::grant_ask(),
                    serde_json::to_value(&ask_payload).unwrap_or_default(),
                    Some(&event),
                    EventKind::Fact,
                );

                let remaining = total_deadline.saturating_sub(start.elapsed());
                match tokio::time::timeout(remaining, ask_rx).await {
                    Ok(Ok(AskOutcome::Approved)) => (grant_id, constraints),
                    Ok(Ok(AskOutcome::Denied(detail))) => {
                        return Ok(self.emit_synthetic_rejection(
                            &event,
                            correlation_id,
                            RejectionReason::Denied { detail },
                        ));
                    }
                    Ok(Err(_)) | Err(_) => {
                        self.pending_asks.write().remove(&approval_id);
                        return Ok(self.emit_synthetic_rejection(
                            &event,
                            correlation_id,
                            RejectionReason::Timeout,
                        ));
                    }
                }
            }
        };

        // 4. Rate limit check (Invariant 3).
        if let Some(limit) = constraints.max_rate {
            if let Err(retry_after_ms) = self.rate_limiter.write().check_and_record(
                &event.emitter,
                grant_id,
                limit,
                Instant::now(),
            ) {
                return Ok(self.emit_synthetic_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::RateLimited { retry_after_ms },
                ));
            }
        }

        // 5. Record provenance & register waiter before dispatching.
        self.provenance_ring
            .write()
            .record(event.id, event.provenance);

        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending_requests
            .write()
            .insert(correlation_id, resp_tx);

        let dispatched = self.prepare_dispatched_copy(&event);
        let delivered = self.dispatch_to_routes(&dispatched, Utc::now());

        if delivered == 0 {
            self.pending_requests.write().remove(&correlation_id);
            return Ok(self.emit_synthetic_rejection(
                &event,
                correlation_id,
                RejectionReason::NoRoute,
            ));
        }

        let remaining = total_deadline.saturating_sub(start.elapsed());
        match tokio::time::timeout(remaining, resp_rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) | Err(_) => {
                self.pending_requests.write().remove(&correlation_id);
                Ok(self.emit_synthetic_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::Timeout,
                ))
            }
        }
    }

    fn process_approval_event(&self, event: &Event) -> Result<(), CoreError> {
        let approval: GrantApprovalPayload = serde_json::from_value(event.payload.clone())
            .map_err(|e| CoreError::InvalidApproval {
                approval_id: Uuid::nil(),
                reason: format!("malformed approval payload: {e}"),
            })?;

        let now = Utc::now();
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

        if now > entry.ask.expires_at || now > approval.expires_at {
            guard.remove(&approval.approval_id);
            return Err(CoreError::InvalidApproval {
                approval_id: approval.approval_id,
                reason: "approval expired".to_string(),
            });
        }

        let entry = guard
            .remove(&approval.approval_id)
            .expect("entry checked above");
        drop(guard);

        let is_approved = approval.approved && event.schema == SchemaName::grant_approved();
        let outcome = if is_approved {
            AskOutcome::Approved
        } else {
            AskOutcome::Denied(
                approval
                    .reason
                    .unwrap_or_else(|| "denied by approver".to_string()),
            )
        };
        let _ = entry.responder.send(outcome);
        Ok(())
    }

    fn validate_causality(&self, event: &Event) -> Result<(), CoreError> {
        if event.causality.hop_count == 0 {
            return Err(CoreError::LoopDetected(
                "causality hop_count exhausted (reached 0)".to_string(),
            ));
        }
        if event.causality.visited_buses.contains(&self.bus_id) {
            return Err(CoreError::LoopDetected(format!(
                "bus '{}' already present in visited_buses",
                self.bus_id
            )));
        }
        Ok(())
    }

    fn enforce_monotonic_provenance(&self, event: &mut Event) {
        if let Some(parent_id) = event.causality.caused_by {
            if let Some(parent_prov) = self.provenance_ring.read().get(parent_id) {
                event.provenance = event.provenance.merge_parent(&parent_prov);
            }
        }
        // Always ensure self-consistency with origin.
        if matches!(event.provenance.origin, Origin::ExternalUntrusted) {
            event.provenance.tainted_by_external = true;
        }
        if matches!(event.provenance.origin, Origin::LlmDerived) {
            event.provenance.llm_derived = true;
        }
    }

    fn prepare_dispatched_copy(&self, event: &Event) -> Event {
        let mut dispatched = event.clone();
        dispatched.causality.hop_count = dispatched.causality.hop_count.saturating_sub(1);
        if !dispatched.causality.visited_buses.contains(&self.bus_id) {
            dispatched.causality.visited_buses.push(self.bus_id.clone());
        }
        dispatched
    }

    fn can_deliver_to_route(&self, route: &Route, event: &Event, now: DateTime<Utc>) -> bool {
        let schema_ephemeral = self.schemas.is_ephemeral(&event.schema);
        let schema_safety = self.schemas.safety_class(&event.schema);
        let mounted_at = self.paths.mounted_at(event.thing_id, &event.path);
        let check = GrantCheck {
            principal: &route.subscriber,
            subscriber_class: route.subscriber_class,
            action: BusAction::Receive,
            thing_id: event.thing_id,
            path: &event.path,
            schema: &event.schema,
            schema_ephemeral,
            schema_safety,
            thing_mounted_at: mounted_at,
            provenance: event.provenance,
            hop_count: event.causality.hop_count,
            now,
        };
        matches!(self.grants.evaluate(&check), GrantDecision::Allow { .. })
    }

    fn dispatch_to_routes(&self, event: &Event, now: DateTime<Utc>) -> usize {
        let entries: Vec<(Route, Arc<RouteQueue>)> = self
            .routes
            .read()
            .values()
            .map(|e| (e.route.clone(), Arc::clone(&e.queue)))
            .collect();

        let mut delivered = 0usize;
        for (route, queue) in entries {
            if route.filter.matches(event)
                && self.can_deliver_to_route(&route, event, now)
                && queue.push(event.clone())
            {
                delivered += 1;
            }
        }
        delivered
    }

    fn emit_synthetic_rejection(
        &self,
        request: &Event,
        correlation_id: CorrelationId,
        reason: RejectionReason,
    ) -> Event {
        let payload = serde_json::json!({
            "correlation_id": correlation_id,
            "reason": reason,
        });
        let rejection = Event {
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
        };
        self.dispatch_to_routes(&rejection, Utc::now());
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
        self.dispatch_to_routes(&event, Utc::now());
        event
    }
}
