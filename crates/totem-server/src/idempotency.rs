//! Principal-scoped, boot-local request deduplication. A disconnect never
//! releases a claimed key while a device may still be moving.
use std::collections::HashMap;
use std::time::Duration;

use axum::{http::StatusCode, Json};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};
use totem_core::{
    compute_request_payload_hash, Event, EventId, GrantEpoch, PrincipalId, PrincipalSession, RouteFilter,
};
use totem_protocol::RequestResponse;

use super::ApiError;

const CAPACITY: usize = 1024;
const PER_PRINCIPAL: usize = 128;
const TTL: Duration = Duration::from_secs(300);
const MAX_REPLY: usize = 8192;

type Key = (PrincipalId, String);
type Answer = Result<Json<RequestResponse>, ApiError>;

pub(super) enum Decision {
    Submit(Claim),
    Replay(EventId, Box<Answer>),
}
use Decision::{Replay, Submit};

#[derive(PartialEq, Eq)]
pub struct Binding {
    epoch: GrantEpoch,
    scope: RouteFilter,
    digest: String,
}

enum Command {
    Begin(
        Key,
        EventId,
        Binding,
        mpsc::OwnedPermit<Command>,
        oneshot::Sender<Result<Decision, ApiError>>,
    ),
    Finish(Key, Box<Answer>),
}

struct Entry<T> {
    request: EventId,
    binding: Binding,
    reply: Option<(Duration, T)>,
}

#[derive(Clone)]
pub(super) struct Ledger(mpsc::Sender<Command>);

pub(super) struct Claim {
    key: Option<Key>,
    permit: Option<mpsc::OwnedPermit<Command>>,
}

/// One owner, one boot. The caller supplies monotonic elapsed time, so
/// idle pruning and admission use exactly the same expiry boundary.
pub struct ChangeKeys<T> {
    entries: HashMap<Key, Entry<T>>,
}

impl<T> Default for ChangeKeys<T> {
    fn default() -> Self {
        Self { entries: HashMap::new() }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    Conflict,
    InFlight,
    Busy,
}

impl<T: Clone> ChangeKeys<T> {
    fn prune(&mut self, now: Duration) {
        self.entries.retain(|_, entry| {
            entry.reply.as_ref().is_none_or(|(at, _)| now.saturating_sub(*at) < TTL)
        });
    }

    /// None reserves the key. A retry only ever sees the original answer.
    pub fn begin(
        &mut self,
        key: Key,
        request: EventId,
        binding: Binding,
        now: Duration,
    ) -> Result<Option<(EventId, T)>, KeyError> {
        self.prune(now);
        if let Some(entry) = self.entries.get(&key) {
            if entry.binding != binding {
                return Err(KeyError::Conflict);
            }
            return entry.reply.as_ref()
                .map(|(_, reply)| Some((entry.request, reply.clone())))
                .ok_or(KeyError::InFlight);
        }
        if self.entries.len() >= CAPACITY
            || self.entries.keys().filter(|k| k.0 == key.0).count() >= PER_PRINCIPAL
        {
            return Err(KeyError::Busy);
        }
        self.entries.insert(key, Entry { request, binding, reply: None });
        Ok(None)
    }

    pub fn finish(&mut self, key: &Key, answer: T, now: Duration) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.reply = Some((now, answer));
        }
    }
}

impl Binding {
    pub fn new(epoch: GrantEpoch, scope: RouteFilter, event: &Event) -> Self {
        Self {
            epoch,
            scope,
            digest: compute_request_payload_hash(
                event.thing_id,
                &event.schema,
                &serde_json::json!([event.path, event.payload, event.causality.caused_by]),
            ),
        }
    }
}

impl Ledger {
    pub(super) fn start() -> Self {
        let (tx, mut rx) = mpsc::channel(2 * CAPACITY);
        tokio::spawn(async move {
            let boot = Instant::now();
            let mut entries = ChangeKeys::default();
            let mut ticker = tokio::time::interval(TTL);
            loop {
                let command = tokio::select! {
                    next = rx.recv() => match next { Some(cmd) => cmd, None => break },
                    _ = ticker.tick() => {
                        entries.prune(boot.elapsed());
                        continue;
                    }
                };
                match command {
                    Command::Begin(key, request, binding, permit, ack) => {
                        let decision = match entries.begin(key.clone(), request, binding, boot.elapsed()) {
                            Ok(None) => Ok(Submit(Claim { key: Some(key), permit: Some(permit) })),
                            Ok(Some((request, reply))) => Ok(Replay(request, reply)),
                            Err(KeyError::Conflict) => Err(ApiError::new(
                                StatusCode::CONFLICT,
                                "idempotency_conflict",
                                "That key was used for a different change.",
                            )),
                            Err(KeyError::InFlight) => Err(ApiError::new(
                                StatusCode::CONFLICT,
                                "in_flight",
                                "That change is still in progress. Do not repeat it.",
                            )),
                            Err(KeyError::Busy) => Err(busy()),
                        };
                        let _ = ack.send(decision);
                    }
                    Command::Finish(key, answer) => {
                        entries.finish(&key, answer, boot.elapsed());
                    }
                }
            }
        });
        Self(tx)
    }

    pub(super) async fn begin(
        &self,
        session: &PrincipalSession,
        event: &Event,
        key: &str,
    ) -> Result<Decision, ApiError> {
        if !totem_protocol::valid_change_key(key) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_key",
                "Choose a short, nonempty idempotency key.",
            ));
        }
        let key = (session.principal().clone(), key.to_owned());
        let binding = Binding::new(session.grant_epoch(), session.scope_filter(), event);
        let (ack, rx) = oneshot::channel();
        let permit = self.0.clone().try_reserve_owned().map_err(|_| busy())?;
        self.0
            .try_send(Command::Begin(key, event.id, binding, permit, ack))
            .map_err(|_| busy())?;
        rx.await.map_err(|_| busy())?
    }
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "busy",
        "The hub cannot track another change yet.",
    )
}

impl Claim {
    pub(super) fn finish(mut self, answer: &Answer) {
        let small = match answer {
            Ok(Json(reply)) => serde_json::to_vec(reply).is_ok_and(|v| v.len() <= MAX_REPLY),
            Err(err) => err.message.len() <= MAX_REPLY,
        };
        if small {
            if let (Some(key), Some(permit)) = (self.key.take(), self.permit.take()) {
                permit.send(Command::Finish(key, Box::new(answer.clone())));
            }
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let (Some(key), Some(permit)) = (self.key.take(), self.permit.take()) {
            permit.send(Command::Finish(
                key,
                Box::new(Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "already_submitted",
                    "That change was submitted. Check the device before asking again.",
                ))),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_core::{GrantTarget, PathGlob, SchemaPattern};

    async fn begin(ledger: &Ledger, number: usize) -> Result<Decision, ApiError> {
        let (tx, rx) = oneshot::channel();
        let binding = Binding {
            epoch: GrantEpoch(1),
            scope: RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
            digest: "one change".into(),
        };
        let permit = ledger.0.clone().try_reserve_owned().unwrap();
        ledger.0.try_send(Command::Begin((PrincipalId::root(), number.to_string()), EventId::mint(), binding, permit, tx)).unwrap();
        rx.await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn expired_answers_free_quota_between_ticks_but_pending_commands_stay_claimed() {
        let ledger = Ledger::start();
        let Submit(pending) = begin(&ledger, 0).await.unwrap() else { panic!() };
        tokio::time::advance(Duration::from_secs(1)).await;
        for i in 1..PER_PRINCIPAL {
            let Submit(claim) = begin(&ledger, i).await.unwrap() else { panic!() };
            claim.finish(&Err(busy()));
        }
        assert!(matches!(begin(&ledger, 1).await, Ok(Replay(_, _))));
        assert_eq!(begin(&ledger, PER_PRINCIPAL).await.err().unwrap().code, "busy");
        tokio::time::advance(TTL - Duration::from_secs(1)).await;
        assert_eq!(begin(&ledger, PER_PRINCIPAL).await.err().unwrap().code, "busy");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(begin(&ledger, PER_PRINCIPAL).await, Ok(Submit(_))));
        assert_eq!(begin(&ledger, 0).await.err().unwrap().code, "in_flight");
        drop(pending);
    }
}
