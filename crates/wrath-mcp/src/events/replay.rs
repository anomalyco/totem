//! One window per uninterrupted, scoped hub feed. Only the SSE pump owns it.
//! Keep projected notifications, never raw bus frames or per-stream copies.
use super::*;
use projection::ClassifiedEvent;
use tokio::time::Instant;

const CAPACITY: usize = 2048;
const BYTE_LIMIT: usize = wrath_client::MAX_HTTP_RESPONSE_BYTES;

pub(crate) struct Replay {
    epoch: u64,
    seq: u64,
    entries: VecDeque<Entry>,
    bytes: usize,
}

struct Entry {
    event: ClassifiedEvent,
    cursor: String,
    at: Instant,
    bytes: usize,
}

impl Default for Replay {
    fn default() -> Self {
        // The random half distinguishes feeds even within one millisecond.
        Self::new(Uuid::now_v7().as_u64_pair().1)
    }
}

impl Replay {
    pub(super) fn new(epoch: u64) -> Self {
        Self {
            epoch,
            seq: 0,
            entries: VecDeque::new(),
            bytes: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn bounded(&self) -> bool {
        self.entries.len() <= CAPACITY && self.bytes <= BYTE_LIMIT
    }

    pub(super) fn head(&self) -> String {
        format!("{:x}:{:08x}", self.epoch, self.seq)
    }

    /// The last evicted cursor itself is still resumable. A foreign, malformed,
    /// future or older position never silently returns a suffix.
    fn after(&self, raw: &str) -> Option<impl Iterator<Item = &Entry>> {
        let (epoch, seq) = raw.split_once(':')?;
        if epoch != format!("{:x}", self.epoch)
            || !(8..=16).contains(&seq.len())
            || !seq.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let seq = u64::from_str_radix(seq, 16).ok()?;
        let count = usize::try_from(self.seq.checked_sub(seq)?).ok()?;
        Some(
            self.entries
                .iter()
                .skip(self.entries.len().checked_sub(count)?),
        )
    }

    /// No suffix is safe if even the first match exceeds the client's age budget.
    fn matching(&self, request: &EventStreamRequest) -> Option<Vec<&Entry>> {
        let cursor = request.cursor.as_deref()?;
        let matches: Vec<_> = self
            .after(cursor)?
            .filter(|entry| entry.event.matches(&request.filter))
            .collect();
        if let (Some(max_age), Some(first)) = (request.max_age_ms, matches.first()) {
            if first.at.elapsed() > Duration::from_millis(max_age) {
                return None;
            }
        }
        Some(matches)
    }

    fn record(&mut self, entry: Entry) {
        // Each source is a bounded SSE frame or a scoped directory row. Cap
        // retained payload bytes as well as count for unusually large reports.
        let bytes = entry.bytes;
        while self.entries.len() >= CAPACITY || self.bytes + bytes > BYTE_LIMIT {
            let Some(old) = self.entries.pop_front() else {
                return;
            };
            self.bytes -= old.bytes;
        }
        self.bytes += bytes;
        self.entries.push_back(entry);
    }
}

impl EventHub {
    /// Send only to the original registration. A slow writer can give a
    /// cancellation and reuse of the same JSON-RPC id time to overtake replay.
    async fn push(&self, sub: &StreamSub, method: &str, mut params: Value) -> bool {
        let Ok(permit) = self.out_tx.reserve().await else {
            return false;
        };
        let current = {
            let state = self.snapshot();
            state
                .streams
                .get(&sub.id.to_string())
                .is_some_and(|s| Arc::ptr_eq(&s.request, &sub.request))
        };
        if current && !self.index.revoked() {
            params["_meta"] = json!({ SUBSCRIPTION_ID_META_KEY: sub.id });
            permit.send(Self::encode_notification(method, params));
        }
        true
    }

    async fn deliver(&self, sub: &StreamSub, entry: &Entry) -> bool {
        let event = &entry.event;
        self.push(
            sub,
            "notifications/events/event",
            json!({
                "eventId":event.event_id, "name":event.name, "timestamp":event.timestamp,
                "data":event.data, "cursor":entry.cursor
            }),
        )
        .await
    }

    pub(super) async fn publish_event(&self, replay: &mut Replay, event: ClassifiedEvent) -> bool {
        replay.seq += 1;
        let entry = Entry {
            bytes: event.data.to_string().len(),
            event,
            cursor: replay.head(),
            at: Instant::now(),
        };
        let subscribers: Vec<_> = {
            let state = self.snapshot();
            state
                .streams
                .values()
                .filter(|s| {
                    s.phase == StreamPhase::Active && entry.event.matches(&s.request.filter)
                })
                .cloned()
                .collect()
        };
        for sub in subscribers {
            if !self.deliver(&sub, &entry).await {
                return false;
            }
        }
        replay.record(entry);
        true
    }

    /// The hub is the sole authority. An added denial or an expired grant
    /// need not bump the epoch. Require the whole authenticated scope to
    /// still match. Delegated grants can also depend on an unlisted ancestor.
    async fn replay_allowed(&self) -> Result<bool, ClientError> {
        let current = self.client.list_grants().await?;
        if current.principal != self.identity.principal
            || current.grant_epoch != self.identity.grant_epoch
        {
            return Err(ClientError::StreamRevoked {
                reason: "The assistant session changed.".into(),
            });
        }
        Ok(
            current == *self.identity
                && !current.grants.iter().any(|g| g.parent_grant_id.is_some()),
        )
    }

    /// No live append can interleave activation and catch-up: the same pump
    /// owns both. Reuse the original projection and the live filter matcher.
    pub(crate) async fn flush_pending_active(&self, replay: &Replay) -> bool {
        if self
            .snapshot()
            .streams
            .values()
            .all(|s| s.phase == StreamPhase::Active)
        {
            return true;
        }
        let pending: Vec<_> = self
            .update(|state| {
                state
                    .streams
                    .values_mut()
                    .filter(|s| s.phase != StreamPhase::Active)
                    .map(|s| {
                        let pending = s.clone();
                        s.phase = StreamPhase::Active;
                        pending
                    })
                    .collect()
            })
            .await
            .unwrap_or_default();
        for sub in pending {
            let request = &sub.request;
            let items = if sub.phase == StreamPhase::Gap {
                None
            } else if request.cursor.is_none() {
                Some(Vec::new())
            } else {
                match self.replay_allowed().await {
                    Ok(true) => replay.matching(request),
                    Ok(false) => None,
                    Err(err) => {
                        if let Some((message, reason)) = fatal_auth_error(&err) {
                            self.terminate_all_streams(message, reason).await;
                            return false;
                        }
                        None
                    }
                }
            };
            let truncated = items.is_none();
            let items = items.unwrap_or_default();
            // An interrupted replay must be resumable even when the client
            // received only the active frame and no event yet.
            let cursor = if items.is_empty() {
                Some(replay.head())
            } else {
                request.cursor.clone()
            };
            let active = json!({
                "cursor": cursor,
                "truncated": truncated,
                "replayed": items.len(),
                "heartbeatMs": self.heartbeat_ms
            });
            if !self.push(&sub, "notifications/events/active", active).await {
                return false;
            }
            for entry in items {
                if !self.deliver(&sub, entry).await {
                    return false;
                }
            }
        }
        true
    }
}
