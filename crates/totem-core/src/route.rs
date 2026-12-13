//! Route primitive, DeliveryClass (Latest drop-oldest vs Reliable at-least-once),
//! in-memory idempotency deduplication, and explicit Ack handles.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::event::{Event, EventId};
use crate::grant::{GrantTarget, PrincipalId};
use crate::schema::{SchemaPattern, SubscriberClass};

const MAX_IDEMPOTENCY_KEYS: usize = 4096;
/// Maximum number of EventIds retained in the replay-deduplication ring buffer (N2).
pub const MAX_DELIVERED_IDS: usize = 4096;

/// Unique identifier for an active Route subscription.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(transparent)]
pub struct RouteId(pub Uuid);

impl RouteId {
    pub fn mint() -> Self {
        Self(Uuid::now_v7())
    }
}

impl fmt::Display for RouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Delivery semantics of a Route (Invariant 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum DeliveryClass {
    /// Bounded drop-oldest queue; never stalls the bus when a subscriber lags.
    Latest { capacity: usize },
    /// At-least-once delivery with explicit ack and in-memory idempotency deduplication.
    Reliable { capacity: usize },
}

impl Default for DeliveryClass {
    fn default() -> Self {
        Self::Latest { capacity: 64 }
    }
}

/// Filter selecting which events a Route receives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RouteFilter {
    pub target: GrantTarget,
    pub schema: SchemaPattern,
    /// When `true` (default), matching `retained` events are immediately delivered on attach.
    #[serde(default = "default_include_retained")]
    pub include_retained: bool,
}

fn default_include_retained() -> bool {
    true
}

impl RouteFilter {
    pub fn new(target: GrantTarget, schema: SchemaPattern) -> Self {
        Self {
            target,
            schema,
            include_retained: true,
        }
    }

    pub fn with_retained(mut self, include_retained: bool) -> Self {
        self.include_retained = include_retained;
        self
    }

    pub fn matches(&self, event: &Event) -> bool {
        self.target.matches(event.thing_id, &event.path) && self.schema.matches(&event.schema)
    }
}

/// Distinguishes active request handlers from passive observers (M4).
///
/// Passive observers (recorders, dashboards, SSE streams, flows) receive matching
/// events if permitted, but NEVER count as a request owner/route — preventing a
/// `/**` recorder from turning `NoRoute` into a timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RouteRole {
    /// Passive observer; never counts as a request-handling route.
    Observer,
    /// Active request handler; counts as a route for `EventKind::Request`.
    #[default]
    Handler,
}

/// Standing subscription routing matching events to a subscriber principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Route {
    pub id: RouteId,
    pub subscriber: PrincipalId,
    pub subscriber_class: SubscriberClass,
    pub filter: RouteFilter,
    pub delivery: DeliveryClass,
    #[serde(default)]
    pub role: RouteRole,
}

impl Route {
    pub fn new(
        subscriber: PrincipalId,
        subscriber_class: SubscriberClass,
        filter: RouteFilter,
        delivery: DeliveryClass,
    ) -> Self {
        let role = if matches!(subscriber_class, SubscriberClass::Storage) {
            RouteRole::Observer
        } else {
            RouteRole::Handler
        };
        Self {
            id: RouteId::mint(),
            subscriber,
            subscriber_class,
            filter,
            delivery,
            role,
        }
    }

    /// Creates a passive observer route that never counts as a request handler.
    pub fn observer(
        subscriber: PrincipalId,
        subscriber_class: SubscriberClass,
        filter: RouteFilter,
        delivery: DeliveryClass,
    ) -> Self {
        Self {
            id: RouteId::mint(),
            subscriber,
            subscriber_class,
            filter,
            delivery,
            role: RouteRole::Observer,
        }
    }

    /// Sets the route role (note: `SubscriberClass::Storage` is always enforced as `Observer`).
    pub fn with_role(mut self, role: RouteRole) -> Self {
        self.role = if matches!(self.subscriber_class, SubscriberClass::Storage) {
            RouteRole::Observer
        } else {
            role
        };
        self
    }

    /// Returns `true` if this route is allowed to act as a request handler.
    ///
    /// Delegates to the pure core's single definition so the shell and the core can never
    /// drift on the M4 handler predicate.
    pub fn is_request_handler(&self) -> bool {
        crate::kernel::route_is_request_handler(self.role, self.subscriber_class)
    }
}

/// Explicit acknowledgement handle attached to `DeliveryClass::Reliable` deliveries.
#[derive(Debug)]
pub struct AckHandle {
    event_id: EventId,
    queue: Arc<RouteQueue>,
    resolved: bool,
}

impl AckHandle {
    /// Acknowledges successful processing of the event.
    pub fn ack(mut self) {
        self.resolved = true;
        self.queue.ack(self.event_id);
    }

    /// Negatively acknowledges the event and re-queues it for at-least-once redelivery.
    pub fn nack(mut self) {
        self.resolved = true;
        self.queue.nack(self.event_id);
    }

    pub fn event_id(&self) -> EventId {
        self.event_id
    }
}

/// Event delivered to a subscriber, paired with an optional `AckHandle` for `Reliable` routes.
#[derive(Debug)]
pub struct Delivery {
    pub event: Event,
    pub ack: Option<AckHandle>,
}

/// Result of attempting to enqueue an event into a `RouteQueue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushOutcome {
    Enqueued,
    Deduplicated,
    QueueFull,
    Closed,
}

#[derive(Debug)]
struct QueueState {
    /// Queued deliveries. Events are shared behind `Arc` so a fan-out to N routes costs
    /// N reference-count bumps instead of N deep clones of the payload, causality and
    /// schema strings; the single owned copy is materialized at the public
    /// `Subscription::recv` / `try_recv` boundary.
    items: VecDeque<Arc<Event>>,
    unacked: HashMap<EventId, Arc<Event>>,
    /// Emitter-scoped idempotency keys recorded ONLY after successful enqueue (H4).
    seen_order: VecDeque<(PrincipalId, String)>,
    seen_set: HashSet<(PrincipalId, String)>,
    /// Bounded ring buffer of recently delivered EventIds used ONLY during retained replay (N2).
    delivered_order: VecDeque<EventId>,
    delivered_ids: HashSet<EventId>,
    track_replay_dedup: bool,
    lagged: bool,
    dropped_count: u64,
    closed: bool,
}

impl QueueState {
    fn record_delivered_id(&mut self, id: EventId) {
        if !self.track_replay_dedup || self.delivered_ids.contains(&id) {
            return;
        }
        if self.delivered_order.len() >= MAX_DELIVERED_IDS {
            if let Some(oldest) = self.delivered_order.pop_front() {
                self.delivered_ids.remove(&oldest);
            }
        }
        self.delivered_order.push_back(id);
        self.delivered_ids.insert(id);
    }
}

/// In-memory per-route delivery queue supporting both `Latest` and `Reliable` classes.
#[derive(Debug)]
pub(crate) struct RouteQueue {
    delivery: DeliveryClass,
    state: RwLock<QueueState>,
    notify: Notify,
}

impl RouteQueue {
    #[cfg(test)]
    pub(crate) fn new(delivery: DeliveryClass) -> Arc<Self> {
        Self::with_replay_tracking(delivery, true)
    }

    pub(crate) fn with_replay_tracking(
        delivery: DeliveryClass,
        track_replay_dedup: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            delivery,
            state: RwLock::new(QueueState {
                items: VecDeque::new(),
                unacked: HashMap::new(),
                seen_order: VecDeque::new(),
                seen_set: HashSet::new(),
                delivered_order: VecDeque::new(),
                delivered_ids: HashSet::new(),
                track_replay_dedup,
                lagged: false,
                dropped_count: 0,
                closed: false,
            }),
            notify: Notify::new(),
        })
    }

    /// Non-blocking enqueue called by `EventBus`. Never stalls the bus.
    ///
    /// Delegates to [`Self::try_enqueue`].
    pub(crate) fn push(&self, event: Arc<Event>) -> PushOutcome {
        self.try_enqueue(event)
    }

    /// Attempts a non-blocking enqueue into this route queue.
    ///
    /// For `DeliveryClass::Reliable`:
    /// 1. Checks emitter-scoped idempotency deduplication.
    /// 2. Checks queue capacity BEFORE recording any idempotency key (H4).
    /// 3. Records the emitter-scoped idempotency key ONLY after successful enqueue.
    /// 4. Returns `PushOutcome::QueueFull` and marks this route lagged under backpressure
    ///    without affecting other routes or emitters (N1).
    pub(crate) fn try_enqueue(&self, event: Arc<Event>) -> PushOutcome {
        let mut guard = self.state.write();
        let (outcome, notify) = self.enqueue_locked(&mut guard, event);
        drop(guard);
        if notify {
            self.notify.notify_one();
        }
        outcome
    }

    /// Read-only admission uses the same capacity and duplicate checks as push.
    pub(crate) fn would_enqueue(&self, event: &Event) -> bool {
        self.admit(&self.state.read(), event).is_ok()
    }

    fn admit(&self, guard: &QueueState, event: &Event)
        -> Result<Option<(PrincipalId, String)>, PushOutcome> {
        if guard.closed {
            return Err(PushOutcome::Closed);
        }
        if guard.track_replay_dedup && guard.delivered_ids.contains(&event.id) {
            return Err(PushOutcome::Deduplicated);
        }
        if let DeliveryClass::Reliable { capacity } = self.delivery {
            let key = event.idempotency_key.as_ref().map(|k| (event.emitter.clone(), k.clone()));
            if key.as_ref().is_some_and(|key| guard.seen_set.contains(key)) {
                return Err(PushOutcome::Deduplicated);
            }
            if guard.items.len() >= capacity.max(1) {
                return Err(PushOutcome::QueueFull);
            }
            return Ok(key);
        }
        Ok(None)
    }

    /// Enqueues `event` under an already-held write guard.
    ///
    /// While the retained-replay deduplication window is open (`track_replay_dedup`), an
    /// `EventId` that was already enqueued into this queue is deduplicated. The duplicate check
    /// and the enqueue happen under a SINGLE write guard, so a retained replay can never
    /// interleave with a concurrent live push of the same event and deliver it twice.
    fn enqueue_locked(&self, guard: &mut QueueState, event: Arc<Event>) -> (PushOutcome, bool) {
        let scoped_key = match self.admit(guard, &event) {
            Ok(key) => key,
            Err(reason) => {
                if matches!(reason, PushOutcome::QueueFull) {
                    guard.dropped_count = guard.dropped_count.saturating_add(1);
                    guard.lagged = true;
                }
                return (reason, false);
            }
        };
        match self.delivery {
            DeliveryClass::Latest { capacity } => {
                let cap = capacity.max(1);
                while guard.items.len() >= cap {
                    guard.items.pop_front();
                    guard.dropped_count = guard.dropped_count.saturating_add(1);
                    guard.lagged = true;
                }
                guard.record_delivered_id(event.id);
                guard.items.push_back(event);
                (PushOutcome::Enqueued, true)
            }
            DeliveryClass::Reliable { .. } => {
                // Enqueue succeeded -> now record bounded replay-dedup ID and idempotency key.
                guard.record_delivered_id(event.id);
                guard.items.push_back(event);
                if let Some(scoped) = scoped_key {
                    if guard.seen_order.len() >= MAX_IDEMPOTENCY_KEYS {
                        if let Some(oldest) = guard.seen_order.pop_front() {
                            guard.seen_set.remove(&oldest);
                        }
                    }
                    guard.seen_order.push_back(scoped.clone());
                    guard.seen_set.insert(scoped);
                }
                (PushOutcome::Enqueued, true)
            }
        }
    }

    /// Pushes a retained snapshot event on subscribe without duplicating any live event
    /// that arrived concurrently after the route was inserted.
    ///
    /// The duplicate check and the enqueue run under one write guard (see [`Self::enqueue_locked`]),
    /// so there is no check-then-act window between a retained replay and a concurrent live push.
    pub(crate) fn push_retained(&self, event: Arc<Event>) -> PushOutcome {
        self.try_enqueue(event)
    }

    /// Closes the retained-replay deduplication window and frees all `delivered_ids` memory (N2).
    pub(crate) fn finish_retained_replay(&self) {
        let mut guard = self.state.write();
        guard.track_replay_dedup = false;
        guard.delivered_order.clear();
        guard.delivered_order.shrink_to_fit();
        guard.delivered_ids.clear();
        guard.delivered_ids.shrink_to_fit();
    }

    /// Awaits the next delivery or returns `None` when closed and drained.
    pub(crate) async fn pop(self: &Arc<Self>) -> Option<Delivery> {
        loop {
            let notified = self.notify.notified();
            let taken = {
                let mut guard = self.state.write();
                let shared = guard.items.pop_front();
                let ack = match (&shared, self.delivery) {
                    (Some(shared), DeliveryClass::Reliable { .. }) => {
                        let event_id = shared.id;
                        guard.unacked.insert(event_id, Arc::clone(shared));
                        Some(AckHandle {
                            event_id,
                            queue: Arc::clone(self),
                            resolved: false,
                        })
                    }
                    _ => None,
                };
                match shared {
                    Some(shared) => Some((shared, ack)),
                    None => {
                        if guard.closed {
                            return None;
                        }
                        None
                    }
                }
            };
            if let Some((shared, ack)) = taken {
                // The public `Delivery` owns its event, so the single owned copy is
                // materialized here — once per delivery, never once per enqueue, and never
                // while the queue guard is held.
                return Some(Delivery {
                    event: (*shared).clone(),
                    ack,
                });
            }
            notified.await;
        }
    }

    /// Non-blocking poll for testing or draining queued deliveries immediately.
    pub(crate) fn try_pop(self: &Arc<Self>) -> Option<Delivery> {
        let taken = {
            let mut guard = self.state.write();
            let shared = guard.items.pop_front()?;
            let ack = match self.delivery {
                DeliveryClass::Latest { .. } => None,
                DeliveryClass::Reliable { .. } => {
                    let event_id = shared.id;
                    guard.unacked.insert(event_id, Arc::clone(&shared));
                    Some(AckHandle {
                        event_id,
                        queue: Arc::clone(self),
                        resolved: false,
                    })
                }
            };
            (shared, ack)
        };
        let (shared, ack) = taken;
        Some(Delivery {
            event: (*shared).clone(),
            ack,
        })
    }

    pub(crate) fn ack(&self, event_id: EventId) {
        self.state.write().unacked.remove(&event_id);
    }

    pub(crate) fn nack(&self, event_id: EventId) {
        let mut guard = self.state.write();
        if let Some(event) = guard.unacked.remove(&event_id) {
            guard.items.push_front(event);
            drop(guard);
            self.notify.notify_one();
        }
    }

    /// Re-queues all currently unacknowledged deliveries (at-least-once recovery).
    pub(crate) fn redeliver_unacked(&self) -> usize {
        let mut guard = self.state.write();
        let drained: Vec<Arc<Event>> = guard.unacked.drain().map(|(_, ev)| ev).collect();
        let count = drained.len();
        for ev in drained.into_iter().rev() {
            guard.items.push_front(ev);
        }
        drop(guard);
        if count > 0 {
            self.notify.notify_waiters();
        }
        count
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.state.read().dropped_count
    }

    pub(crate) fn is_lagged(&self) -> bool {
        self.state.read().lagged
    }

    pub(crate) fn clear_lagged(&self) {
        self.state.write().lagged = false;
    }

    pub(crate) fn delivered_dedup_len(&self) -> usize {
        self.state.read().delivered_ids.len()
    }

    pub(crate) fn unacked_count(&self) -> usize {
        self.state.read().unacked.len()
    }

    pub(crate) fn close(&self) {
        self.state.write().closed = true;
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::event::Origin;
    use crate::path::{Path, ThingId};
    use crate::schema::SchemaName;

    fn sample_event(emitter: &PrincipalId, n: usize, key: Option<&str>) -> Arc<Event> {
        let mut ev = Event::fact(
            ThingId::mint(),
            Path::new("/zone/item").unwrap(),
            SchemaName::parse("ledger.entry@1").unwrap(),
            json!({ "n": n }),
            emitter.clone(),
            Origin::Adapter,
        );
        if let Some(k) = key {
            ev = ev.with_idempotency_key(k);
        }
        Arc::new(ev)
    }

    #[test]
    fn reliable_queue_try_enqueue_checks_capacity_before_idempotency_key() {
        let q = RouteQueue::new(DeliveryClass::Reliable { capacity: 1 });
        let emitter_a = PrincipalId::new("/adapters/a").unwrap();
        let emitter_b = PrincipalId::new("/adapters/b").unwrap();

        assert_eq!(
            q.try_enqueue(sample_event(&emitter_a, 1, Some("k1"))),
            PushOutcome::Enqueued
        );
        assert!(!q.is_lagged());

        assert!(!q.would_enqueue(&sample_event(&emitter_a, 2, Some("k2"))));
        assert!(!q.is_lagged());
        assert_eq!(q.dropped_count(), 0);

        // Queue is full -> returns QueueFull, marks lagged, does NOT record "k2"!
        assert_eq!(
            q.try_enqueue(sample_event(&emitter_a, 2, Some("k2"))),
            PushOutcome::QueueFull
        );
        assert!(q.is_lagged());
        assert_eq!(q.dropped_count(), 1);

        // Drain first event and ack.
        let d1 = q.try_pop().unwrap();
        assert_eq!(d1.event.payload["n"], 1);
        d1.ack.unwrap().ack();

        assert!(q.would_enqueue(&sample_event(&emitter_a, 2, Some("k2"))));
        // Retry event 2 with the SAME key "k2" -> MUST enqueue (not deduplicated)!
        assert_eq!(
            q.try_enqueue(sample_event(&emitter_a, 2, Some("k2"))),
            PushOutcome::Enqueued
        );
        let d2 = q.try_pop().unwrap();
        assert_eq!(d2.event.payload["n"], 2);
        d2.ack.unwrap().ack();

        assert!(!q.would_enqueue(&sample_event(&emitter_a, 2, Some("k2"))));
        // Duplicate "k2" from emitter_a IS deduplicated, while emitter_b's "k1" is independent.
        assert_eq!(
            q.try_enqueue(sample_event(&emitter_a, 2, Some("k2"))),
            PushOutcome::Deduplicated
        );
        assert_eq!(
            q.try_enqueue(sample_event(&emitter_b, 9, Some("k1"))),
            PushOutcome::Enqueued
        );
    }

    #[test]
    fn n2_route_queue_delivered_ids_stays_bounded_under_50k_events() {
        let emitter = PrincipalId::new("/adapters/stream").unwrap();

        // Even while replay tracking is active, ring buffer strictly caps at MAX_DELIVERED_IDS.
        let q_replay = RouteQueue::with_replay_tracking(DeliveryClass::Latest { capacity: 16 }, true);
        for i in 0..50_000 {
            let _ = q_replay.try_enqueue(sample_event(&emitter, i, None));
        }
        assert!(
            q_replay.delivered_dedup_len() <= MAX_DELIVERED_IDS,
            "delivered_ids exceeded cap: {}",
            q_replay.delivered_dedup_len()
        );
        assert_eq!(q_replay.delivered_dedup_len(), MAX_DELIVERED_IDS);

        // Closing the retained-replay window frees all replay dedup memory to 0.
        q_replay.finish_retained_replay();
        assert_eq!(q_replay.delivered_dedup_len(), 0);
        let _ = q_replay.try_enqueue(sample_event(&emitter, 50_001, None));
        assert_eq!(q_replay.delivered_dedup_len(), 0);
    }
}
