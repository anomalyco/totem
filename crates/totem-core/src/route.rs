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

/// Standing subscription routing matching events to a subscriber principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Route {
    pub id: RouteId,
    pub subscriber: PrincipalId,
    pub subscriber_class: SubscriberClass,
    pub filter: RouteFilter,
    pub delivery: DeliveryClass,
}

impl Route {
    pub fn new(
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
        }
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

#[derive(Debug)]
struct QueueState {
    items: VecDeque<Event>,
    unacked: HashMap<EventId, Event>,
    seen_order: VecDeque<String>,
    seen_set: HashSet<String>,
    dropped_count: u64,
    closed: bool,
}

/// In-memory per-route delivery queue supporting both `Latest` and `Reliable` classes.
#[derive(Debug)]
pub(crate) struct RouteQueue {
    delivery: DeliveryClass,
    state: RwLock<QueueState>,
    notify: Notify,
}

impl RouteQueue {
    pub(crate) fn new(delivery: DeliveryClass) -> Arc<Self> {
        Arc::new(Self {
            delivery,
            state: RwLock::new(QueueState {
                items: VecDeque::new(),
                unacked: HashMap::new(),
                seen_order: VecDeque::new(),
                seen_set: HashSet::new(),
                dropped_count: 0,
                closed: false,
            }),
            notify: Notify::new(),
        })
    }

    /// Non-blocking enqueue called by `EventBus`. Never stalls the bus.
    pub(crate) fn push(&self, event: Event) -> bool {
        let mut guard = self.state.write();
        if guard.closed {
            return false;
        }
        match self.delivery {
            DeliveryClass::Latest { capacity } => {
                let cap = capacity.max(1);
                while guard.items.len() >= cap {
                    guard.items.pop_front();
                    guard.dropped_count = guard.dropped_count.saturating_add(1);
                }
                guard.items.push_back(event);
                drop(guard);
                self.notify.notify_one();
                true
            }
            DeliveryClass::Reliable { capacity } => {
                if let Some(key) = &event.idempotency_key {
                    if guard.seen_set.contains(key) {
                        return true;
                    }
                    if guard.seen_order.len() >= MAX_IDEMPOTENCY_KEYS {
                        if let Some(oldest) = guard.seen_order.pop_front() {
                            guard.seen_set.remove(&oldest);
                        }
                    }
                    guard.seen_order.push_back(key.clone());
                    guard.seen_set.insert(key.clone());
                }
                let cap = capacity.max(1);
                if guard.items.len() >= cap {
                    guard.dropped_count = guard.dropped_count.saturating_add(1);
                    return false;
                }
                guard.items.push_back(event);
                drop(guard);
                self.notify.notify_one();
                true
            }
        }
    }

    /// Awaits the next delivery or returns `None` when closed and drained.
    pub(crate) async fn pop(self: &Arc<Self>) -> Option<Delivery> {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.state.write();
                if let Some(event) = guard.items.pop_front() {
                    let ack = match self.delivery {
                        DeliveryClass::Latest { .. } => None,
                        DeliveryClass::Reliable { .. } => {
                            let event_id = event.id;
                            guard.unacked.insert(event_id, event.clone());
                            Some(AckHandle {
                                event_id,
                                queue: Arc::clone(self),
                                resolved: false,
                            })
                        }
                    };
                    return Some(Delivery { event, ack });
                }
                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Non-blocking poll for testing or draining queued deliveries immediately.
    pub(crate) fn try_pop(self: &Arc<Self>) -> Option<Delivery> {
        let mut guard = self.state.write();
        let event = guard.items.pop_front()?;
        let ack = match self.delivery {
            DeliveryClass::Latest { .. } => None,
            DeliveryClass::Reliable { .. } => {
                let event_id = event.id;
                guard.unacked.insert(event_id, event.clone());
                Some(AckHandle {
                    event_id,
                    queue: Arc::clone(self),
                    resolved: false,
                })
            }
        };
        Some(Delivery { event, ack })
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
        let drained: Vec<Event> = guard.unacked.drain().map(|(_, ev)| ev).collect();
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

    pub(crate) fn unacked_count(&self) -> usize {
        self.state.read().unacked.len()
    }

    pub(crate) fn close(&self) {
        self.state.write().closed = true;
        self.notify.notify_waiters();
    }
}
