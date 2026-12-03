//! Pure bookkeeping behind `GET /v1/approvals`.
//!
//! The bus announces a suspended request once, as the live-only `grant.ask@1` fact, and
//! keeps the authoritative pending table to itself (looked up only by id). So the server
//! keeps an [`ApprovalIndex`] of the asks it has seen, and every listing re-checks each id
//! against the bus before showing it: the index only says *which* ids to ask about, never
//! whether one is still waiting. A client that reconnects, restarts or was offline when the
//! ask was announced still finds it here.
//!
//! No I/O and no clock: the caller passes `now`.

use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Utc};
use totem_protocol::{
    BusAction, Grant, GrantAskPayload, GrantEffect, PendingApproval, PrincipalId,
};
use uuid::Uuid;

use crate::devices::human_name_from_segment;

/// Most asks remembered at once. The bus caps pending asks per principal, so this is only a
/// backstop against an index that is never pruned.
pub const MAX_TRACKED_APPROVALS: usize = 1_024;

/// One remembered ask and when it was announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedAsk {
    pub ask: GrantAskPayload,
    pub announced_at: DateTime<Utc>,
}

/// Asks the server has seen announced, oldest first, bounded by [`MAX_TRACKED_APPROVALS`].
#[derive(Debug, Default)]
pub struct ApprovalIndex {
    entries: BTreeMap<Uuid, TrackedAsk>,
    order: VecDeque<Uuid>,
}

impl ApprovalIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remembers an announced ask, evicting the oldest when full.
    pub fn record(&mut self, ask: GrantAskPayload, announced_at: DateTime<Utc>) {
        let id = ask.approval_id;
        if self
            .entries
            .insert(id, TrackedAsk { ask, announced_at })
            .is_none()
        {
            self.order.push_back(id);
        }
        while self.order.len() > MAX_TRACKED_APPROVALS {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }

    /// Forgets an ask (answered, expired or no longer known to the bus).
    pub fn forget(&mut self, id: Uuid) {
        if self.entries.remove(&id).is_some() {
            self.order.retain(|known| *known != id);
        }
    }

    /// Forgets every ask whose deadline has passed.
    pub fn prune_expired(&mut self, now: DateTime<Utc>) {
        let expired: Vec<Uuid> = self
            .entries
            .values()
            .filter(|tracked| tracked.ask.expires_at <= now)
            .map(|tracked| tracked.ask.approval_id)
            .collect();
        for id in expired {
            self.forget(id);
        }
    }

    /// Remembered asks, oldest first.
    pub fn tracked(&self) -> Vec<TrackedAsk> {
        self.order
            .iter()
            .filter_map(|id| self.entries.get(id).cloned())
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Whether `principal`, holding `grants`, may see this ask: it asked for the change itself,
/// or it holds a live `Approve` grant covering the target.
pub fn visible_to(
    ask: &GrantAskPayload,
    principal: &PrincipalId,
    grants: &[Grant],
    now: DateTime<Utc>,
) -> bool {
    if &ask.principal == principal {
        return true;
    }
    let covered = |grant: &&Grant| {
        grant.action == BusAction::Approve
            && grant.target.matches(ask.thing_id, &ask.path)
            && grant.schema.matches(&ask.schema)
            && !grant.is_expired(now)
    };
    let denied = grants
        .iter()
        .filter(covered)
        .any(|grant| grant.effect == GrantEffect::Deny);
    !denied
        && grants
            .iter()
            .filter(covered)
            .any(|grant| grant.effect != GrantEffect::Deny)
}

/// What the change does, in words: `lock.request@1` -> `Change lock`.
pub fn action_text(schema: &str) -> String {
    let family = schema.split_once('@').map_or(schema, |(family, _)| family);
    let base = [".request", ".command", ".set"]
        .iter()
        .find_map(|suffix| family.strip_suffix(suffix))
        .unwrap_or(family);
    let words = base.replace(['_', '.', '-'], " ");
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    if words.is_empty() {
        "Change device".to_owned()
    } else {
        format!("Change {}", words.to_ascii_lowercase())
    }
}

/// Who asked, in words: the hub owner, or the title-cased last segment of the principal.
pub fn requester_text(principal: &PrincipalId) -> String {
    if principal.is_root() {
        return "Hub owner".to_owned();
    }
    let raw = principal.as_str();
    let leaf = raw.rsplit('/').next().unwrap_or(raw);
    let name = human_name_from_segment(leaf);
    if name.is_empty() {
        "Someone".to_owned()
    } else {
        name
    }
}

/// Why approval is needed, as a plain sentence. The bus's own wording stays in logs.
pub fn reason_text(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("newly mounted") || lower.contains("follow_new") {
        "This device was added recently, so changes to it need your approval first.".to_owned()
    } else {
        "Your access rules ask for approval before this change.".to_owned()
    }
}

/// The wire form of one pending approval.
pub fn to_pending_approval(tracked: &TrackedAsk) -> PendingApproval {
    let ask = &tracked.ask;
    let path = ask.path.as_str();
    let leaf = path.rsplit('/').next().unwrap_or(path);
    let device_name = match human_name_from_segment(leaf) {
        name if name.is_empty() => path.to_owned(),
        name => name,
    };
    PendingApproval {
        id: ask.approval_id,
        device_path: ask.path.clone(),
        device_name,
        action: action_text(ask.schema.as_str()),
        requested_by: requester_text(&ask.principal),
        reason: reason_text(&ask.reason),
        created_ms: tracked.announced_at.timestamp_millis(),
        expires_ms: ask.expires_at.timestamp_millis(),
        schema: ask.schema.clone(),
        principal: ask.principal.clone(),
        correlation_id: ask.correlation_id,
        payload_hash: ask.payload_hash.clone(),
        expires_at: ask.expires_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};
    use totem_protocol::{
        CorrelationId, EventId, GrantTarget, Path, PathGlob, SchemaName, SchemaPattern, ThingId,
    };

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + Duration::seconds(secs)
    }

    fn ask(requester: &str, path: &str, expires: i64) -> GrantAskPayload {
        GrantAskPayload {
            approval_id: Uuid::now_v7(),
            correlation_id: CorrelationId::mint(),
            payload_hash: "ab".repeat(32),
            expires_at: at(expires),
            principal: PrincipalId::new(requester).unwrap(),
            thing_id: ThingId::mint(),
            path: Path::new(path).unwrap(),
            schema: SchemaName::parse("lock.request@1").unwrap(),
            request_event_id: EventId::mint(),
            reason: "grant requires explicit human approval".to_owned(),
        }
    }

    fn grant(principal: &str, action: BusAction, glob: &str, effect: GrantEffect) -> Grant {
        Grant::new(
            PrincipalId::new(principal).unwrap(),
            action,
            GrantTarget::PathGlob(PathGlob::new(glob).unwrap()),
            SchemaPattern::Any,
            effect,
            PrincipalId::root(),
        )
    }

    #[test]
    fn the_index_remembers_forgets_prunes_and_stays_bounded() {
        let mut index = ApprovalIndex::new();
        let first = ask("/principals/agent", "/home/hall/front-door", 60);
        let second = ask("/principals/agent", "/home/hall/back-door", 600);
        index.record(first.clone(), at(0));
        index.record(second.clone(), at(1));
        index.record(first.clone(), at(2));
        assert_eq!(index.len(), 2);
        assert_eq!(index.tracked()[0].ask.approval_id, first.approval_id);

        index.prune_expired(at(61));
        assert_eq!(index.len(), 1);
        index.forget(second.approval_id);
        assert!(index.is_empty());

        for _ in 0..(MAX_TRACKED_APPROVALS + 5) {
            index.record(ask("/principals/agent", "/home/hall/door", 600), at(0));
        }
        assert_eq!(index.len(), MAX_TRACKED_APPROVALS);
        assert_eq!(index.tracked().len(), MAX_TRACKED_APPROVALS);
    }

    #[test]
    fn asks_are_visible_to_the_requester_and_to_approvers_only() {
        let pending = ask("/principals/agent", "/home/hall/front-door", 600);
        let agent = PrincipalId::new("/principals/agent").unwrap();
        let owner = PrincipalId::new("/principals/alex").unwrap();
        let guest = PrincipalId::new("/principals/guest").unwrap();
        assert!(visible_to(&pending, &agent, &[], at(0)));

        let approver = [grant(
            "/principals/alex",
            BusAction::Approve,
            "/home/**",
            GrantEffect::Allow,
        )];
        assert!(visible_to(&pending, &owner, &approver, at(0)));

        let reader = [grant(
            "/principals/guest",
            BusAction::Receive,
            "/**",
            GrantEffect::Allow,
        )];
        assert!(!visible_to(&pending, &guest, &reader, at(0)));

        let elsewhere = [grant(
            "/principals/guest",
            BusAction::Approve,
            "/garden/**",
            GrantEffect::Allow,
        )];
        assert!(!visible_to(&pending, &guest, &elsewhere, at(0)));

        let denied = [
            grant(
                "/principals/alex",
                BusAction::Approve,
                "/**",
                GrantEffect::Allow,
            ),
            grant(
                "/principals/alex",
                BusAction::Approve,
                "/home/hall/**",
                GrantEffect::Deny,
            ),
        ];
        assert!(!visible_to(&pending, &owner, &denied, at(0)));
    }

    #[test]
    fn the_wire_form_uses_plain_words_and_keeps_the_technical_details() {
        let pending = ask("/principals/kitchen-agent", "/home/hall/front-door", 90);
        let tracked = TrackedAsk {
            ask: pending.clone(),
            announced_at: at(30),
        };
        let wire = to_pending_approval(&tracked);
        assert_eq!(wire.device_name, "Front Door");
        assert_eq!(wire.action, "Change lock");
        assert_eq!(wire.requested_by, "Kitchen Agent");
        assert_eq!(
            wire.reason,
            "Your access rules ask for approval before this change."
        );
        assert_eq!(wire.created_ms, at(30).timestamp_millis());
        assert_eq!(wire.expires_ms, at(90).timestamp_millis());
        assert_eq!(wire.payload_hash, pending.payload_hash);
        assert_eq!(wire.correlation_id, pending.correlation_id);

        assert_eq!(requester_text(&PrincipalId::root()), "Hub owner");
        assert_eq!(
            action_text("security_system.request@1"),
            "Change security system"
        );
        assert!(
            reason_text("newly mounted Thing matched non-pinned grant").contains("added recently")
        );
    }
}
