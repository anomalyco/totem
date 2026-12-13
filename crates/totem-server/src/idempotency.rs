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
    compute_request_payload_hash, Event, GrantEpoch, PrincipalId, PrincipalSession, RouteFilter,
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
    Replay(Box<Answer>),
}
use Decision::{Replay, Submit};

#[derive(PartialEq, Eq)]
struct Binding {
    epoch: GrantEpoch,
    scope: RouteFilter,
    digest: String,
}

enum Command {
    Begin(
        Key,
        Binding,
        mpsc::OwnedPermit<Command>,
        oneshot::Sender<Result<Decision, ApiError>>,
    ),
    Finish(Key, Answer),
}

struct Entry {
    binding: Binding,
    reply: Option<(Instant, Answer)>,
}

#[derive(Clone)]
pub(super) struct Ledger(mpsc::Sender<Command>);

pub(super) struct Claim {
    key: Option<Key>,
    permit: Option<mpsc::OwnedPermit<Command>>,
}

impl Ledger {
    pub(super) fn start() -> Self {
        let (tx, mut rx) = mpsc::channel(2 * CAPACITY);
        tokio::spawn(async move {
            let mut entries = HashMap::<Key, Entry>::new();
            let mut ticker = tokio::time::interval(TTL);
            loop {
                let command = tokio::select! {
                    next = rx.recv() => match next { Some(cmd) => cmd, None => break },
                    _ = ticker.tick() => {
                        entries.retain(|_, entry| entry.reply.as_ref().is_none_or(|(at,_)| at.elapsed() < TTL));
                        continue;
                    }
                };
                match command {
                    Command::Begin(key, binding, permit, ack) => {
                        if entries
                            .get(&key)
                            .and_then(|e| e.reply.as_ref())
                            .is_some_and(|(at, _)| at.elapsed() >= TTL)
                        {
                            entries.remove(&key);
                        }
                        let decision = if let Some(entry) = entries.get(&key) {
                            if entry.binding != binding {
                                Err(ApiError::new(
                                    StatusCode::CONFLICT,
                                    "idempotency_conflict",
                                    "That key was used for a different change.",
                                ))
                            } else if let Some((_, reply)) = &entry.reply {
                                Ok(Replay(Box::new(reply.clone())))
                            } else {
                                Err(ApiError::new(
                                    StatusCode::CONFLICT,
                                    "in_flight",
                                    "That change is still in progress. Do not repeat it.",
                                ))
                            }
                        } else if entries.len() >= CAPACITY
                            || entries.keys().filter(|k| k.0 == key.0).count() >= PER_PRINCIPAL
                        {
                            Err(busy())
                        } else {
                            entries.insert(
                                key.clone(),
                                Entry {
                                    binding,
                                    reply: None,
                                },
                            );
                            Ok(Submit(Claim {
                                key: Some(key),
                                permit: Some(permit),
                            }))
                        };
                        let _ = ack.send(decision);
                    }
                    Command::Finish(key, answer) => {
                        if let Some(entry) = entries.get_mut(&key) {
                            entry.reply = Some((Instant::now(), answer));
                        }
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
        let binding = Binding {
            epoch: session.grant_epoch(),
            scope: session.scope_filter(),
            digest: compute_request_payload_hash(
                event.thing_id,
                &event.schema,
                &serde_json::json!([event.path, event.payload, event.causality.caused_by]),
            ),
        };
        let (ack, rx) = oneshot::channel();
        let permit = self.0.clone().try_reserve_owned().map_err(|_| busy())?;
        self.0
            .try_send(Command::Begin(key, binding, permit, ack))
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
                permit.send(Command::Finish(key, answer.clone()));
            }
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let (Some(key), Some(permit)) = (self.key.take(), self.permit.take()) {
            permit.send(Command::Finish(
                key,
                Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "already_submitted",
                    "That change was submitted. Check the device before asking again.",
                )),
            ));
        }
    }
}
