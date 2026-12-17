//! Reversible changes are indexed by admitted action and Thing. A deputy can
//! group settings only under the request it was authorized to answer.
use super::*;
use crate::{EventId, GrantEpoch, StreamCapabilityToken};

pub const UNDO_TTL_MS: u64 = 300_000;
const MAX_UNDO_POINTS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(transparent)]
pub struct UndoHandle(uuid::Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ChangeReceipt {
    AwaitingReport,
    Confirmed {
        undo_token: UndoHandle,
        expires_at_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Setting {
    request: EventId,
    pub schema: SchemaName,
    pub restore: Value,
    requested: Value,
    confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    pub handle: UndoHandle,
    pub expected_post: StateRevision,
    pub expires_at_ms: u64,
    principal: PrincipalId,
    epoch: GrantEpoch,
    pub(crate) path: crate::Path,
    pub(crate) settings: Vec<Setting>,
    issued: Option<i64>,
}

impl StateSnapshot {
    /// An isolated kernel owns its ledger. A live session instead consumes
    /// these through UndoTarget, which holds the bus guard at admission.
    pub fn settings(&self) -> impl Iterator<Item = (&crate::Path, &SchemaName, &Value)> {
        self.settings.iter().map(|s| (&self.path, &s.schema, &s.restore))
    }

    fn covered(&self, token: &StreamCapabilityToken) -> bool {
        self.principal == token.principal
            && self.epoch == token.grant_epoch
            && self
                .settings
                .iter()
                .all(|s| token.allows_event(self.expected_post.thing_id, &self.path, &s.schema))
    }

    fn confirmed(&self) -> bool {
        self.settings.iter().all(|s| s.confirmed)
    }
}

impl SafetyState {
    fn points(&self, request: EventId) -> impl Iterator<Item = (ThingId, &StateSnapshot)> {
        let first = ThingId {
            id: uuid::Uuid::nil(),
            generation: 0,
        };
        self.snapshots
            .range((request, first)..)
            .take_while(move |((root, _), _)| *root == request)
            .map(|((_, id), p)| (*id, p))
    }

    /// A scene can have several absolute settings for one Thing in flight
    /// together. The retained value for another schema is still its own word
    /// only if this action has owned every intervening revision.
    pub(crate) fn continues(&self, event: &Event, action: EventId) -> bool {
        self.snapshots
            .get(&(action, event.thing_id))
            .is_some_and(|p| {
                p.expected_post == self.revision(event.thing_id)
                    && p.issued.is_none()
                    && p.path == event.path
                    && p.principal == event.emitter
                    && p.settings.iter().all(|s| s.schema != event.schema)
            })
    }

    pub(crate) fn dispatched(
        &mut self,
        event: &Event,
        previous: Option<&Event>,
        plan: &ActuationPlan,
        action: EventId,
        epoch: GrantEpoch,
        mint: impl FnOnce() -> uuid::Uuid,
    ) -> Result<(), CoreError> {
        let id = event.thing_id;
        let continuing = self.continues(event, action);
        let revision = self.changed(id)?;
        self.observations.get_mut(&id).expect("reserved").action = None;
        if !event.provenance.llm_derived
            || plan.hazard != HazardClass::Normal
            || self.reversible.is_empty()
        {
            return Ok(());
        }
        let Some(previous) = previous.filter(|p| {
            !p.provenance.tainted_by_external && p.schema == event.schema && p.thing_id == id
        }) else {
            return Ok(());
        };
        let Some((key, value)) = event
            .payload
            .as_object()
            .filter(|v| v.len() == 1)
            .and_then(|v| v.iter().next())
        else {
            return Ok(());
        };
        if !self
            .reversible
            .contains(&(event.schema.as_str(), key.as_str()))
        {
            return Ok(());
        }
        let Some(before) = previous.payload.get(key) else {
            return Ok(());
        };
        if !((value.is_number() && before.is_number())
            || (value.is_boolean() && before.is_boolean()))
        {
            return Ok(());
        }
        if action == event.id && crate::settled::holds(&event.payload, &previous.payload) {
            return Ok(());
        }
        if self.snapshots.len() >= MAX_UNDO_POINTS {
            self.snapshots.retain(|_, p| p.expires_at_ms > plan.now_ms);
            if self.snapshots.len() >= MAX_UNDO_POINTS && !continuing {
                return Ok(());
            }
        }
        let key_id = (action, id);
        if !continuing && self.snapshots.contains_key(&key_id) {
            return Ok(());
        }
        let handle = self
            .points(action)
            .next()
            .map_or_else(|| UndoHandle(mint()), |(_, p)| p.handle);
        let point = self
            .snapshots
            .entry(key_id)
            .or_insert_with(|| StateSnapshot {
                handle,
                principal: event.emitter.clone(),
                epoch,
                path: event.path.clone(),
                expected_post: revision,
                expires_at_ms: plan.now_ms.saturating_add(UNDO_TTL_MS),
                settings: Vec::new(),
                issued: None,
            });
        if point.epoch != epoch {
            return Ok(());
        }
        point.settings.push(Setting {
            request: event.id,
            schema: event.schema.clone(),
            restore: serde_json::json!({(key):before}),
            requested: event.payload.clone(),
            confirmed: false,
        });
        point.expected_post = revision;
        self.observations.get_mut(&id).expect("reserved").action = Some(action);
        Ok(())
    }

    pub(super) fn confirm(&mut self, event: &Event, revision: StateRevision, now_ms: u64) {
        let id = event.thing_id;
        let active = &mut self.observations.get_mut(&id).expect("reported").action;
        let Some(action) = active.take() else { return };
        let Some(point) = self.snapshots.get_mut(&(action, id)) else {
            return;
        };
        // Preserve a sealed receipt for conflict reporting, but never move its
        // anchor again. Even an unrelated poll invalidates the previous value.
        if point.issued.is_some()
            || event.provenance.tainted_by_external
            || event.provenance.origin == crate::Origin::PhysicalControl
            || now_ms >= point.expires_at_ms
            || point.expected_post.state_rev.checked_add(1) != Some(revision.state_rev)
        {
            return;
        }
        let Some(setting) = point
            .settings
            .iter_mut()
            .find(|s| Some(s.request) == event.causality.caused_by)
        else {
            return;
        };
        if event.schema == setting.schema {
            let shown = crate::settled::holds(&setting.requested, &event.payload);
            if setting.confirmed && !shown {
                return;
            }
            if shown && !setting.confirmed {
                setting.confirmed = true;
                point.expires_at_ms = now_ms.saturating_add(UNDO_TTL_MS);
            }
        }
        point.expected_post = revision;
        *active = Some(action);
    }

    pub fn snapshot(
        &self,
        principal: &PrincipalId,
        request: EventId,
        now_ms: u64,
    ) -> Option<&StateSnapshot> {
        self.points(request).find_map(|(id, point)| {
            (point.principal == *principal
                && point.confirmed()
                && now_ms < point.expires_at_ms
                && point.expected_post == self.revision(id))
            .then_some(point)
        })
    }

    /// Seal exactly the confirmed set. A later report cannot enlarge a
    /// receipt already given out, and a retry cannot extend its deadline.
    pub fn receipt(
        &mut self,
        token: &StreamCapabilityToken,
        request: EventId,
        now_ms: u64,
        utc_ms: i64,
    ) -> Option<ChangeReceipt> {
        let mut pending = false;
        let mut targets = Vec::new();
        let mut deadline = u64::MAX;
        for (id, p) in self.points(request) {
            if !p.covered(token) || now_ms >= p.expires_at_ms {
                continue;
            }
            if let Some(expires_at_ms) = p.issued {
                return Some(ChangeReceipt::Confirmed {
                    undo_token: p.handle,
                    expires_at_ms,
                });
            }
            if p.expected_post != self.revision(id) {
                continue;
            }
            // No-op scene members participate in confirmation and ordering,
            // but never cause a redundant command on restore.
            if p.settings
                .iter()
                .all(|s| crate::settled::holds(&s.requested, &s.restore))
            {
                continue;
            }
            if p.confirmed() {
                targets.push(id);
                deadline = deadline.min(p.expires_at_ms);
            } else {
                pending = true;
            }
        }
        if targets.is_empty() {
            return pending.then_some(ChangeReceipt::AwaitingReport);
        }
        // Use the earliest target's deadline, measured from its own report.
        let expires_at_ms = utc_ms.saturating_add(deadline.saturating_sub(now_ms) as i64);
        let mut receipt = None;
        for id in targets {
            let p = self.snapshots.get_mut(&(request, id)).expect("confirmed");
            p.settings
                .retain(|s| !crate::settled::holds(&s.requested, &s.restore));
            p.issued = Some(expires_at_ms);
            p.expires_at_ms = deadline;
            receipt = Some(ChangeReceipt::Confirmed {
                undo_token: p.handle,
                expires_at_ms,
            });
        }
        self.snapshots
            .retain(|(root, _), point| *root != request || point.issued.is_some());
        receipt
    }

    pub fn take_snapshot(
        &mut self,
        token: &StreamCapabilityToken,
        handle: UndoHandle,
        now_ms: u64,
    ) -> Option<Vec<StateSnapshot>> {
        let mut keys = Vec::new();
        for (&key, p) in &self.snapshots {
            if p.handle != handle || p.issued.is_none() {
                continue;
            }
            if !p.covered(token) || now_ms >= p.expires_at_ms {
                return None;
            }
            keys.push(key);
        }
        if keys.is_empty() {
            return None;
        }
        Some(
            keys.into_iter()
                .filter_map(|k| self.snapshots.remove(&k))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventKind, GrantTarget, Origin, Path, PathGlob, SchemaPattern};
    use serde_json::json;

    #[test]
    fn five_minutes_from_settlement_and_a_retry_never_extends_it() {
        let mut ledger = SafetyState::default();
        ledger.install(&[], &[], &[("flag@1", "on")]);
        let id = ThingId::mint();
        let path = Path::new("/home/one").unwrap();
        let schema = SchemaName::parse("flag@1").unwrap();
        let agent = PrincipalId::new("/principals/agent").unwrap();
        let owner = PrincipalId::new("/adapters/one").unwrap();
        let before = Event::fact(
            id,
            path.clone(),
            schema.clone(),
            json!({"on":false}),
            owner.clone(),
            Origin::Adapter,
        );
        let event = Event::request(
            id,
            path.clone(),
            schema.clone(),
            json!({"on":true}),
            10_000,
            agent.clone(),
            Origin::LlmDerived,
        );
        let token = StreamCapabilityToken {
            token_id: uuid::Uuid::nil(),
            principal: agent,
            grant_epoch: GrantEpoch(1),
            target: GrantTarget::PathGlob(PathGlob::any()),
            schema: SchemaPattern::Any,
            expires_at: chrono::DateTime::UNIX_EPOCH,
            signature: String::new(),
        };
        let plan = ActuationPlan {
            revision: ledger.revision(id),
            hazard: HazardClass::Normal,
            protected: false,
            gate: ActionGate::Allow,
            rate_remaining: None,
            active_override: None,
            now_ms: 0,
            clamps: vec![],
        };
        ledger
            .dispatched(
                &event,
                Some(&before),
                &plan,
                event.id,
                token.grant_epoch,
                uuid::Uuid::nil,
            )
            .unwrap();
        assert_eq!(
            ledger.receipt(&token, event.id, 1, 1),
            Some(ChangeReceipt::AwaitingReport)
        );
        let report = Event::derived_from(
            &event,
            id,
            path,
            schema,
            event.payload.clone(),
            EventKind::Fact,
            owner,
            Origin::Adapter,
        );
        ledger
            .reported(&report, HazardClass::Normal, 8_000)
            .unwrap();
        let receipt = ledger.receipt(&token, event.id, 9_000, 9_000);
        let Some(ChangeReceipt::Confirmed {
            undo_token,
            expires_at_ms,
        }) = receipt
        else {
            panic!("missing receipt")
        };
        assert_eq!(expires_at_ms, 308_000);
        assert_eq!(ledger.receipt(&token, event.id, 307_999, 307_999), receipt);
        let mut restricted = token.clone();
        restricted.target = GrantTarget::Thing(ThingId::mint());
        assert!(ledger
            .take_snapshot(&restricted, undo_token, 20_000)
            .is_none());
        restricted.target = token.target.clone();
        restricted.grant_epoch = GrantEpoch(2);
        assert!(ledger
            .take_snapshot(&restricted, undo_token, 20_000)
            .is_none());
        assert!(ledger
            .clone()
            .take_snapshot(&token, undo_token, 307_999)
            .is_some());
        assert!(ledger.take_snapshot(&token, undo_token, 308_000).is_none());
        assert!(ledger.receipt(&token, event.id, 308_000, 308_000).is_none());
    }
}
