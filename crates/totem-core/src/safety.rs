//! Physical safety rules shared by the bus and deterministic replay.

use crate::{SchemaName, ThingRecord};
use serde::{Deserialize, Serialize};

#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HazardClass {
    #[default]
    Normal,
    ProtectedLoad,
    Critical,
}

impl HazardClass {
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }

    /// Resolve from the complete mount, never a caller's filtered view or just
    /// the selected command. One Thing can accept several different commands.
    pub fn intrinsic(record: &ThingRecord, mut critical: impl FnMut(&SchemaName) -> bool) -> Self {
        if record
            .schemas_emitted
            .iter()
            .chain(&record.schemas_accepted)
            .any(&mut critical)
        {
            Self::Critical
        } else {
            Self::Normal
        }
    }
}

use crate::{
    CoreError, CriticalRule, DenyReason, Event, GrantDecision, PrincipalId, PrincipalKind,
    RejectionReason, Schema, ThingId,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const PROTECTED_DEVICE_KINDS: [&str; 14] = [
    "lock",
    "cover",
    "blind",
    "door",
    "window",
    "garage",
    "garage_door",
    "gate",
    "valve",
    "irrigation",
    "alarm",
    "security",
    "security_system",
    "printer3d",
];

pub const MIN_IDENTIFY_DURATION_S: u16 = 1;
pub const MAX_IDENTIFY_DURATION_S: u16 = 60;

const fn range(family: &'static str, field: &'static str, min: f64, max: f64) -> NumericRule {
    NumericRule {
        family,
        field,
        min,
        max,
        integral: false,
    }
}

const fn integer(family: &'static str, field: &'static str, min: f64, max: f64) -> NumericRule {
    NumericRule {
        integral: true,
        ..range(family, field, min, max)
    }
}

pub const COMMAND_RANGES: &[NumericRule] = &[
    range("thermostat", "target_celsius", 5., 35.),
    range("thermostat", "heat_setpoint_celsius", 5., 35.),
    range("thermostat", "cool_setpoint_celsius", 5., 35.),
    range("climate", "target_celsius", 5., 35.),
    range("heater_cooler", "target_celsius", 5., 35.),
    integer("color_temp", "kelvin", 1000., 10000.),
    integer("color_temp", "mireds", 100., 1000.),
    range("brightness", "level", 0., 1.),
    range("brightness.request", "level", 0., 100.),
    range("media_player", "volume", 0., 1.),
    range("tv", "level", 0., 1.),
    range("fan", "speed", 0., 100.),
    range("cover", "position", 0., 1.),
    range("cover", "target_position", 0., 1.),
    range("blind", "position", 0., 1.),
    range("blind", "target_position", 0., 1.),
    range("blind", "tilt", 0., 1.),
    range("blind", "target_tilt", 0., 1.),
    range("helper.number", "value", f64::MIN, f64::MAX),
    range("helper.counter", "value", f64::MIN, f64::MAX),
    integer(
        "identify.request",
        "duration_s",
        MIN_IDENTIFY_DURATION_S as f64,
        MAX_IDENTIFY_DURATION_S as f64,
    ),
];

/// External text in ordinary adapter reports carries taint just as it does
/// when the entire adapter is an untrusted feed.
pub const EXTERNAL_TEXT: &[(&str, &str)] = &[
    ("media_player", "title"),
    ("media_player", "artist"),
    ("media_player", "source"),
    ("media_player", "app"),
    ("media", "title"),
    ("tv", "title"),
];

/// Only absolute setters whose state and command use identical scalar fields.
pub const REVERSIBLE: &[(&str, &str)] = &[
    ("switch@1", "on"),
    ("brightness@1", "level"),
    ("color_temp@1", "kelvin"),
    ("thermostat@1", "target_celsius"),
    ("fan@1", "on"),
    ("outlet@1", "on"),
];

pub const UNDO_TTL_MS: u64 = 300_000;
const MAX_UNDO_POINTS: usize = 1024;

/// A lookup key, not authority. Only the original principal can use it, and
/// every restore goes back through normal grant, range and CAS checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(transparent)]
pub struct UndoHandle(uuid::Uuid);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    pub handle: UndoHandle,
    request_id: crate::EventId,
    pub expected_post: StateRevision,
    pub expires_at_ms: u64,
    pub(crate) principal: PrincipalId,
    pub(crate) path: crate::Path,
    pub(crate) schema: SchemaName,
    pub(crate) restore: Value,
    requested: Value,
    confirmed: bool,
}

pub const OVERRIDE_MS: u64 = 300_000;
pub const MAX_TRACKED_THINGS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HumanOverrideLease {
    pub thing_id: ThingId,
    /// Monotonic time since this hub started, not a calendar timestamp.
    pub started_at_ms: u64,
    pub expires_at_ms: u64,
    pub anchor_rev: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StateRevision {
    pub thing_id: ThingId,
    /// Scoped to this boot. Undo handles must never survive a hub restart.
    pub state_rev: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Observation {
    revision: u64,
    lease: Option<HumanOverrideLease>,
    intrinsic: HazardClass,
    bounds: BTreeMap<String, (Option<f64>, Option<f64>)>,
}

/// Host-installed range in native units. Reported bounds may only tighten it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NumericRule {
    pub family: &'static str,
    pub field: &'static str,
    pub min: f64,
    pub max: f64,
    pub integral: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ValueClamp {
    pub field: String,
    pub min: f64,
    pub max: f64,
    pub integral: bool,
}

impl ValueClamp {
    pub fn accepts(&self, payload: &Value) -> bool {
        payload.get(&self.field).is_none_or(|v| {
            v.as_f64().is_some_and(|n| {
                (self.min..=self.max).contains(&n) && (!self.integral || n.fract() == 0.0)
            })
        })
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema, thiserror::Error,
)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum PolicyRefusal {
    #[error("grant denied")]
    GrantDenied,
    #[error("this principal may never act on a Critical Thing")]
    CriticalTargetForbidden,
    #[error("a protected load needs an explicit request for owner approval")]
    ProtectedLoadRequiresApproval,
    #[error("tainted causal chain")]
    TaintedCausalChain,
    #[error("hop budget exhausted")]
    HopBudgetExhausted,
    #[error("outside the allowed range")]
    ValueOutOfRange,
    #[error("blocked by physical override")]
    BlockedByOverride,
    #[error("the Thing has changed")]
    RevisionConflict,
    #[error("rate limited")]
    RateLimited { retry_after_ms: u64 },
    #[error("no route")]
    NoRoute,
    #[error("policy unavailable")]
    PolicyUnavailable,
}

impl PolicyRefusal {
    pub fn rejection(self) -> RejectionReason {
        match self {
            Self::RateLimited { retry_after_ms } => RejectionReason::RateLimited { retry_after_ms },
            Self::NoRoute => RejectionReason::NoRoute,
            _ => RejectionReason::Denied {
                detail: self.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "gate", rename_all = "snake_case")]
pub enum ActionGate {
    Allow,
    Ask { explicit: bool, ttl_ms: u64 },
    Refuse { refusal: PolicyRefusal },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ActuationPlan {
    pub revision: StateRevision,
    pub hazard: HazardClass,
    pub gate: ActionGate,
    pub rate_remaining: Option<u32>,
    pub active_override: Option<HumanOverrideLease>,
    pub now_ms: u64,
    pub clamps: Vec<ValueClamp>,
}

/// An admitted activation previews children in stored order. A refusal
/// has no child commands and carries the activation's own policy reason.
pub struct BatchPlan {
    pub activation: ActuationPlan,
    pub children: Vec<Result<ActuationPlan, CoreError>>,
}

impl ActuationPlan {
    /// An explicit request for approval must never become a direct command.
    pub fn admission(&self, explicit: bool) -> Result<bool, PolicyRefusal> {
        match self.gate {
            ActionGate::Refuse { refusal } => Err(refusal),
            ActionGate::Ask { explicit: true, .. } if !explicit => {
                Err(PolicyRefusal::ProtectedLoadRequiresApproval)
            }
            ActionGate::Ask { .. } => Ok(true),
            ActionGate::Allow if explicit => Err(PolicyRefusal::GrantDenied),
            ActionGate::Allow => Ok(false),
        }
    }
}

/// The host classifies a dedicated adapter and an exact, closed command.
/// No request field, flow definition or deputy can supply a priority.
#[derive(Debug, Clone, PartialEq)]
pub struct EmergencyShutoff {
    pub principal: PrincipalId,
    pub thing_id: ThingId,
    pub schema: SchemaName,
    pub payload: Value,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SafetyState {
    observations: BTreeMap<ThingId, Observation>,
    protected: BTreeSet<ThingId>,
    emergency: Option<EmergencyShutoff>,
    rules: &'static [NumericRule],
    external_text: &'static [(&'static str, &'static str)],
    reversible: &'static [(&'static str, &'static str)],
    snapshots: BTreeMap<ThingId, StateSnapshot>,
}

pub struct ActuationInputs<'a> {
    pub schema: &'a Schema,
    pub intrinsic: HazardClass,
    pub kind: PrincipalKind,
    pub rule: Option<CriticalRule>,
    pub grant: &'a GrantDecision,
    pub policy_active: bool,
    pub budget: Result<Option<u32>, u64>,
    pub now_ms: u64,
    pub expected: Option<StateRevision>,
}

impl SafetyState {
    pub fn install(
        &mut self,
        rules: &'static [NumericRule],
        external_text: &'static [(&'static str, &'static str)],
        reversible: &'static [(&'static str, &'static str)],
    ) {
        self.reversible = reversible;
        self.external_text = external_text;
        self.rules = rules;
    }

    pub(crate) fn mark_external(&self, event: &mut Event) {
        if matches!(
            event.kind,
            crate::EventKind::Fact | crate::EventKind::Response { .. }
        ) {
            event.provenance.tainted_by_external |=
                self.external_text.iter().any(|&(family, field)| {
                    event.schema.family() == family
                        && event.payload.get(field).is_some_and(Value::is_string)
                });
        }
    }

    pub fn set_emergency(&mut self, command: Option<EmergencyShutoff>) {
        self.emergency = command;
    }

    pub fn protect(&mut self, id: ThingId, protect: bool) -> Result<(), CoreError> {
        if protect {
            if !self.protected.contains(&id) && self.protected.len() >= MAX_TRACKED_THINGS {
                return Err(CoreError::ResourceExhausted("protected loads".into()));
            }
            self.protected.insert(id);
        } else {
            self.protected.remove(&id);
        }
        Ok(())
    }

    pub fn hazard(&self, id: ThingId, intrinsic: HazardClass) -> HazardClass {
        let assigned = if self.protected.contains(&id) {
            HazardClass::ProtectedLoad
        } else {
            HazardClass::Normal
        };
        intrinsic.join(assigned).join(
            self.observations
                .get(&id)
                .map_or(HazardClass::Normal, |o| o.intrinsic),
        )
    }

    pub fn revision(&self, id: ThingId) -> StateRevision {
        StateRevision {
            thing_id: id,
            state_rev: self.observations.get(&id).map_or(0, |o| o.revision),
        }
    }

    fn full(&self, id: ThingId) -> bool {
        !self.observations.contains_key(&id) && self.observations.len() >= MAX_TRACKED_THINGS
    }

    /// Refuse new targets at capacity rather than evict a live lease or reuse a revision.
    pub fn changed(&mut self, id: ThingId) -> Result<StateRevision, CoreError> {
        if self.full(id) {
            return Err(CoreError::ResourceExhausted("tracked Things".into()));
        }
        let entry = self.observations.entry(id).or_default();
        entry.revision = entry
            .revision
            .checked_add(1)
            .ok_or_else(|| CoreError::ResourceExhausted("state revision".into()))?;
        Ok(self.revision(id))
    }

    /// Reserve a revision even before a slow response. Only reversible scalar
    /// setters with a known previous value can produce a snapshot. A second
    /// command to the Thing invalidates the first, even if it sets the same value.
    pub(crate) fn dispatched(
        &mut self,
        event: &Event,
        previous: Option<&Event>,
        plan: &ActuationPlan,
        mint: impl FnOnce() -> uuid::Uuid,
    ) -> Result<(), CoreError> {
        let id = event.thing_id;
        let revision = self.changed(id)?;
        self.snapshots.remove(&id);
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
        let Some(wanted) = event.payload.as_object().filter(|v| v.len() == 1) else {
            return Ok(());
        };
        let Some((key, value)) = wanted.iter().next() else {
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
            || value == before
        {
            return Ok(());
        }
        if self.snapshots.len() >= MAX_UNDO_POINTS {
            self.snapshots
                .retain(|_, point| point.expires_at_ms > plan.now_ms);
            if self.snapshots.len() >= MAX_UNDO_POINTS {
                return Ok(());
            }
        }
        self.snapshots.insert(
            id,
            StateSnapshot {
                handle: UndoHandle(mint()),
                request_id: event.id,
                expected_post: revision,
                principal: event.emitter.clone(),
                path: event.path.clone(),
                schema: event.schema.clone(),
                expires_at_ms: plan.now_ms.saturating_add(UNDO_TTL_MS),
                restore: serde_json::json!({(key): before}),
                requested: event.payload.clone(),
                confirmed: false,
            },
        );
        Ok(())
    }

    fn current_point(&self, point: &StateSnapshot, principal: &PrincipalId, now_ms: u64) -> bool {
        point.confirmed
            && now_ms < point.expires_at_ms
            && point.principal == *principal
            && self.revision(point.expected_post.thing_id) == point.expected_post
    }

    pub fn snapshot(
        &self,
        principal: &PrincipalId,
        request: crate::EventId,
        now_ms: u64,
    ) -> Option<&StateSnapshot> {
        self.snapshots.values().find(|point| {
            point.request_id == request && self.current_point(point, principal, now_ms)
        })
    }

    pub(crate) fn take_snapshot(
        &mut self,
        principal: &PrincipalId,
        handle: UndoHandle,
        now_ms: u64,
        allowed: impl FnOnce(&StateSnapshot) -> bool,
    ) -> Option<StateSnapshot> {
        let point = self
            .snapshots
            .values()
            .find(|point| point.handle == handle)?;
        if !self.current_point(point, principal, now_ms) || !allowed(point) {
            return None;
        }
        let id = point.expected_post.thing_id;
        self.snapshots.remove(&id)
    }

    /// Called only for accepted reports. Polling, echoes and responses
    /// do not refresh an override. A second press extends the deadline.
    pub fn reported(
        &mut self,
        event: &Event,
        intrinsic: HazardClass,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let id = event.thing_id;
        let revision = self.changed(id)?;
        if let Some(point) = self.snapshots.get_mut(&id) {
            // Only a report in this exact command's chain may advance the anchor.
            // An independent poll, a press or a different command invalidates it.
            if event.causality.caused_by != Some(point.request_id)
                || event.provenance.tainted_by_external
                || event.provenance.origin == crate::Origin::PhysicalControl
                || now_ms >= point.expires_at_ms
            {
                self.snapshots.remove(&id);
            } else {
                point.expected_post = revision;
                if event.schema == point.schema {
                    point.confirmed = crate::settled::holds(&point.requested, &event.payload);
                }
            }
        }
        let entry = self.observations.get_mut(&id).expect("recorded");
        entry.intrinsic = entry.intrinsic.join(intrinsic);
        if event.provenance.origin == crate::Origin::PhysicalControl {
            let expires_at_ms = now_ms.saturating_add(OVERRIDE_MS);
            if entry
                .lease
                .is_none_or(|lease| lease.expires_at_ms <= expires_at_ms)
            {
                entry.lease = Some(HumanOverrideLease {
                    thing_id: id,
                    started_at_ms: now_ms,
                    expires_at_ms,
                    anchor_rev: revision.state_rev,
                });
            }
        }
        let family = event.schema.family();
        let min = event.payload.get("min").and_then(Value::as_f64);
        let max = event.payload.get("max").and_then(Value::as_f64);
        if (min.is_some() || max.is_some()) && self.rules.iter().any(|r| r.family == family) {
            let range = entry.bounds.entry(family.into()).or_default();
            *range = (min.or(range.0), max.or(range.1));
        }
        Ok(())
    }

    fn clamps(&self, schema: &Schema, id: ThingId) -> Vec<ValueClamp> {
        let family = schema.name.family();
        let mut clamps = Vec::new();
        for rule in self.rules.iter().filter(|r| {
            family == r.family
                || family.strip_suffix(".request") == Some(r.family)
                || family.strip_suffix(".command.request") == Some(r.family)
        }) {
            if self.rules.iter().any(|other| {
                other.family == family && other.field == rule.field && family != rule.family
            }) {
                continue;
            }
            let mut clamp = ValueClamp {
                field: rule.field.into(),
                min: rule.min,
                max: rule.max,
                integral: rule.integral,
            };
            if let Some(prop) = schema
                .json_schema
                .get("properties")
                .and_then(|p| p.get(rule.field))
            {
                if let Some(min) = prop.get("minimum").and_then(Value::as_f64) {
                    clamp.min = clamp.min.max(min);
                }
                if let Some(max) = prop.get("maximum").and_then(Value::as_f64) {
                    clamp.max = clamp.max.min(max);
                }
                clamp.integral |= prop.get("type").and_then(Value::as_str) == Some("integer");
            }
            if let Some(&(lo, hi)) = self
                .observations
                .get(&id)
                .and_then(|o| o.bounds.get(rule.family))
            {
                if let Some(min) = lo {
                    clamp.min = clamp.min.max(min);
                }
                if let Some(max) = hi {
                    clamp.max = clamp.max.min(max);
                }
            }
            clamps.push(clamp);
        }
        clamps
    }

    pub fn active_override(&self, id: ThingId, now_ms: u64) -> Option<HumanOverrideLease> {
        self.observations.get(&id).and_then(|o| o.lease).filter(|lease| now_ms < lease.expires_at_ms)
    }

    /// No id allocation, suspension, dispatch or debit.
    pub fn plan_actuation(&self, inputs: ActuationInputs<'_>, event: &Event) -> ActuationPlan {
        let id = event.thing_id;
        let mut plan = ActuationPlan {
            revision: self.revision(id),
            hazard: self.hazard(id, inputs.intrinsic),
            gate: ActionGate::Allow,
            rate_remaining: inputs.budget.unwrap_or(Some(0)),
            active_override: self.active_override(id, inputs.now_ms),
            now_ms: inputs.now_ms,
            clamps: self.clamps(inputs.schema, id),
        };
        plan.gate = self
            .gate(&plan, inputs, event)
            .unwrap_or_else(|refusal| ActionGate::Refuse { refusal });
        plan
    }

    fn gate(
        &self,
        plan: &ActuationPlan,
        inputs: ActuationInputs<'_>,
        event: &Event,
    ) -> Result<ActionGate, PolicyRefusal> {
        use PolicyRefusal::*;
        let agent = inputs.kind == PrincipalKind::LlmAgent;
        let follows_agent = agent || event.provenance.llm_derived;
        let protected = plan.hazard == HazardClass::ProtectedLoad;
        let critical = plan.hazard == HazardClass::Critical;
        let grant_asks = matches!(inputs.grant, GrantDecision::Ask { .. });
        if event.provenance.tainted_by_external
            && (follows_agent
                || grant_asks
                || protected
                || critical && inputs.rule == Some(CriticalRule::AskFirst))
        {
            return Err(TaintedCausalChain);
        }
        if critical && (follows_agent || inputs.rule == Some(CriticalRule::Never)) {
            return Err(CriticalTargetForbidden);
        }
        if let GrantDecision::Deny(deny) = inputs.grant {
            return Err(match deny {
                DenyReason::MaxHopsExceeded { .. } => HopBudgetExhausted,
                DenyReason::CriticalRefused | DenyReason::FollowsFromAssistant => {
                    CriticalTargetForbidden
                }
                DenyReason::PolicyUnavailable => PolicyUnavailable,
                DenyReason::TaintedLlmBlocked { .. } => TaintedCausalChain,
                _ => GrantDenied,
            });
        }
        if protected && !agent && (follows_agent || inputs.rule == Some(CriticalRule::Never)) {
            return Err(GrantDenied);
        }
        if self.full(event.thing_id) {
            return Err(PolicyUnavailable);
        }
        if inputs
            .expected
            .is_some_and(|expected| expected != plan.revision)
        {
            return Err(RevisionConflict);
        }
        if !plan
            .clamps
            .iter()
            .all(|clamp| clamp.accepts(&event.payload))
        {
            return Err(ValueOutOfRange);
        }
        let emergency = inputs.kind == PrincipalKind::Adapter
            && !follows_agent
            && !event.provenance.tainted_by_external
            && self.emergency.as_ref().is_some_and(|cmd| {
                cmd.principal == event.emitter
                    && cmd.thing_id == event.thing_id
                    && cmd.schema == event.schema
                    && cmd.payload == event.payload
            });
        if plan.active_override.is_some()
            && (follows_agent || inputs.kind != PrincipalKind::Human)
            && !emergency
        {
            return Err(BlockedByOverride);
        }
        inputs
            .budget
            .map_err(|retry_after_ms| RateLimited { retry_after_ms })?;
        let explicit = protected && agent;
        if grant_asks
            || explicit
            || (protected || critical) && inputs.rule == Some(CriticalRule::AskFirst)
            || protected && inputs.kind != PrincipalKind::Human && !emergency
        {
            if !inputs.policy_active {
                return Err(PolicyUnavailable);
            }
            let ttl_ms = match event.kind {
                crate::EventKind::Request { deadline_ms, .. } => {
                    crate::kernel::clamp_request_deadline_ms(deadline_ms)
                }
                _ => 0,
            };
            return Ok(ActionGate::Ask { explicit, ttl_ms });
        }
        Ok(ActionGate::Allow)
    }
}

pub(crate) fn validate_reason(reason: &str) -> Result<(), CoreError> {
    if reason.trim().is_empty() || reason.len() > 512 || reason.chars().any(char::is_control) {
        return Err(CoreError::Denied(
            "provide a short, single-line reason for approval".into(),
        ));
    }
    Ok(())
}
