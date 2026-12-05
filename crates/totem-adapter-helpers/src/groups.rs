//! Virtual groups: aggregate member Things into one Thing and fan Requests back out.
//!
//! A group is a *derived* Thing. It owns no hardware and writes nothing into another
//! adapter: it only
//!
//! 1. **observes** its members' retained state Facts (one observer route per unique
//!    `(member path, schema)` pair),
//! 2. **aggregates** them into a single retained group Fact
//!    (`group.light@1` / `group.switch@1` / `group.binary_sensor@1`), and
//! 3. for commandable kinds, **fans out** a `switch@1` / `brightness@1` Request addressed to
//!    the group into one derived Request per member.
//!
//! # Invariants
//!
//! - **Least privilege.** The only grants a group ever asks for are `Receive` on exactly the
//!   configured `(member path, schema)` pairs (plus `adapter.error@1` on the member paths that
//!   can actually receive a command, so a member's real error is visible instead of a synthetic
//!   `Denied`) and `Request` on exactly the configured member paths *for the schemas that
//!   member can actually answer*, so a group can never reach a Thing it was not configured
//!   with. A member flagged non-commandable — declared read-only, or reached through a
//!   read-only binary-sensor group — is observed but never granted and never commanded.
//! - **No confused deputy.** Each member Request is sent for the caller
//!   (`AdapterContext::request_for_caller`, decision 0008): it is decided as the caller's own
//!   change of that member, with their access, mark and rate limit, so a group never reaches
//!   what its caller could not change directly. On top of that, a fan-out `Request` grant always carries
//!   `deny_tainted_llm` and a small `max_hops` bound, and the forwarded member Request's hop
//!   budget is clamped to the same bound, so a tainted-LLM chain is refused at the member
//!   exactly as it would be directly and a member Fact -> group Fact -> Flow -> member
//!   Request loop is stopped by the hop budget.
//! - **Group state follows member Facts only.** A fan-out never emits an optimistic group
//!   Fact; the group changes only when a member's own owner reports a new state.
//! - **Group Facts are derived, never fresh roots.** A derived group Fact is emitted with
//!   `ThingHandle::emit_caused_by` from the member Fact that triggered it, so `trace_id`,
//!   `caused_by`, the remaining hop budget, `visited_buses` and monotonic provenance all flow
//!   through. Only the very first Fact emitted from `on_init` is a plain root emit: it has no
//!   triggering event. A member Fact that arrives with an exhausted hop budget therefore
//!   cannot produce a group Fact at all — the bus refuses it — which is the intended
//!   fail-closed outcome: a group may never launder a spent hop budget into a fresh one.
//! - **Compute, compare and emit under one lock.** The observer holds the group mutex for the
//!   whole update — apply the member Fact, recompute, compare with `last_emitted`, emit, and
//!   only then record `last_emitted` — so no two tasks can emit the same snapshot and no
//!   stale retained Fact can survive a failed emit. Emitting is synchronous and
//!   non-blocking and the bus never re-enters adapter code, so holding the guard across it is
//!   safe; the guard is never held across an `.await`.
//! - **Cycle guard.** A group never fans out to its own path, and the whole group graph is
//!   proven acyclic at startup by [`crate::config::validate_group_graph`]. Forwarded member
//!   Requests inherit the caller's causality, so `totem-core`'s hop budget, `visited_buses`
//!   and loop detection still apply even if configuration were wrong.
//! - **A fan-out never re-enters a GROUP of this adapter, but it can re-enter this adapter.**
//!   [`expand_nested_groups`] replaces every configured-group member with that group's leaves,
//!   so a fan-out never targets another group of this adapter. It says nothing about the other
//!   helpers: a group member may be an input boolean of this same adapter, which accepts
//!   `switch@1`, so a fan-out can hand a Request back into this adapter's own handler pool
//!   while outer handlers hold fan-out permits. That is a *bounded stall*, never a deadlock —
//!   the shared limiter, the fan-out budget and the caller's deadline all cap it — and it is
//!   exactly why one limiter is shared by every group.
//! - **Bounded fan-out.** At most [`MAX_FANOUT_CONCURRENCY`] member Requests run at once,
//!   across *every* group and *every* incoming Request when the adapter installs every group
//!   with one shared limiter (see [`install_with_limiter`]), and at most
//!   [`MAX_GROUP_MEMBERS`] members exist at all.
//! - **Bounded time.** A fan-out is budgeted against the caller's own deadline measured from
//!   handler entry, so a slow or silent member can never make the caller receive a bare
//!   `Timeout` instead of the per-member summary.
//! - **Panic-free.** Every value read off the bus is treated as untrusted: unknown fields,
//!   wrong JSON types, non-finite numbers and out-of-range levels are rejected or clamped,
//!   never unwrapped.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Map, Value};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkResult,
};
use totem_adapter_sdk::totem_core::{
    AdapterContext, BusAction, CorrelationId, DeliveryClass, Event, EventKind, Grant,
    GrantConstraints, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalSession, RejectionReason, SchemaName, SchemaPattern, ThingId,
};

use crate::config::{
    parse_path, validate_name, MAX_FANOUT_CONCURRENCY, MAX_FANOUT_DEADLINE_MS, MAX_GROUP_MEMBERS,
};
use crate::error::{HelpersError, HelpersResult};
use crate::schemas;

/// Schema name of the standard on/off state schema, compared as a plain string.
const SWITCH_SCHEMA: &str = "switch@1";

/// Schema name of the standard `0.0..=1.0` level schema, compared as a plain string.
const BRIGHTNESS_SCHEMA: &str = "brightness@1";

/// Schema name of the standard occupancy schema, compared as a plain string.
const OCCUPANCY_SCHEMA: &str = "occupancy@1";

/// Schema name of this crate's virtual light group schema.
const GROUP_LIGHT_SCHEMA: &str = "group.light@1";

/// Schema name of this crate's virtual switch group schema.
const GROUP_SWITCH_SCHEMA: &str = "group.switch@1";

/// Schema name of this crate's virtual binary-sensor group schema.
const GROUP_BINARY_SENSOR_SCHEMA: &str = "group.binary_sensor@1";

/// Bounded queue depth of every member observer route.
///
/// `DeliveryClass::Latest` drops the oldest delivery instead of stalling the bus; member
/// state is retained, so a dropped intermediate Fact is superseded by the next one anyway.
const OBSERVER_CAPACITY: usize = 256;

/// Reported when a member's `ThingId` cannot be resolved, so no Request can be addressed.
const NOT_MOUNTED: &str = "member thing is not mounted";

/// Reported for a member that is the group's own path, which is never fanned out to.
const SKIPPED_SELF: &str = "member is the group itself";

/// Reported for a member whose state schema cannot answer a `switch@1` Request (a pure
/// sensor, or a read-only binary-sensor group).
const SKIPPED_NOT_COMMANDABLE: &str = "member state schema is not commandable";

/// Reported for a member this group may observe but must never command: a leaf reached through
/// a read-only (binary-sensor) group, or a member declared with [`GroupMember::read_only`].
///
/// This reason is deliberately distinct from [`SKIPPED_NOT_COMMANDABLE`] so a caller can tell
/// "the schema cannot answer" from "this group is not allowed to command it at all".
const SKIPPED_READ_ONLY: &str = "member is read-only";

/// Reported for a member that reports no level at all, so it cannot answer a
/// `brightness@1` Request.
const SKIPPED_NO_LEVEL: &str = "member reports no brightness level";

/// Reported for a member whose Request was sent but whose answer did not come before the
/// fan-out budget ran out. The member may well have acted, so it is not a failure.
const NO_ANSWER: &str = "sent, but its answer did not come in time; it may have acted";

/// Reported for a member that was never attempted at all because the fan-out budget expired
/// while it was still queued behind the concurrency limiter.
///
/// Distinct from [`NO_ANSWER`] on purpose: a sent-and-unanswered member may have acted, while a
/// never-attempted member was simply not reached, so retrying the whole fan-out is safe.
const NOT_ATTEMPTED: &str = "not sent: the time ran out first";

/// Placeholder path used only when a fan-out task fails so badly its identity is unknown.
const UNKNOWN_MEMBER: &str = "<unknown member>";

/// Longest error string kept in a fan-out result entry, so a verbose bus error can never
/// inflate a Response without bound.
const MAX_ERROR_LEN: usize = 160;

/// Safety margin subtracted from the caller's deadline before it is spent on member
/// Requests and on the fan-out drain.
///
/// The SDK abandons the group handler at the caller's deadline and the bus answers the
/// caller with a `Timeout` at the same moment, so the summary has to be produced *before*
/// that. The larger of this absolute margin and 20% of the budget is reserved for building
/// and emitting the Response.
const FANOUT_SAFETY_MARGIN_MS: u64 = 100;

/// Fraction of the caller's budget reserved as safety margin, as a percentage.
const FANOUT_SAFETY_MARGIN_PERCENT: u64 = 20;

/// Hop budget a forwarded member Request may carry, and the `max_hops` constraint put on the
/// fan-out `Request` grant.
///
/// Both are the same number on purpose: the grant permits exactly what the fan-out forwards,
/// so a chain of member Fact -> group Fact -> Flow -> member Request cannot walk further than
/// this many hops through a group, however the graph is wired.
///
/// The bound exists so a group fan-out can never be used as a **hop-budget laundering
/// channel**: without it a caller could keep re-deriving Requests through a group and walk an
/// arbitrarily deep causal chain, which is exactly what `totem-core`'s hop budget is there to
/// stop. The clamp in [`run_fanout_job`] and the grant's `max_hops` are kept in agreement by
/// both reading this one constant.
///
/// Eight leaves room for the ordinary automation chain while staying a hard bound. The fan-out
/// Request is submitted with 8 hops and delivered with 7; a member that emits its own state
/// Fact caused by that Request delivers it with 6; the group Fact derived from it is delivered
/// with 5; a Flow deriving a Request from that group Fact is delivered with 4, and its own
/// children — the Response and the target's own Fact — still have budget left. At 4 the same
/// chain ran out one hop too early: the Flow's Request was delivered with 0 and `totem-core`
/// then refused every child of it, so the target acted but the Flow saw a `Timeout`.
const MAX_FANOUT_HOPS: u8 = 8;

/// Maximum group nesting depth [`expand_nested_groups`] follows before it reports a cycle.
///
/// A group path can never appear twice on one expansion chain, so this only bounds a
/// pathologically long (but acyclic) chain; it keeps the recursion depth bounded by a
/// constant instead of by configuration size.
const MAX_GROUP_NESTING_DEPTH: usize = 8;

/// Hard cap on the number of nested-group expansions one `expand_nested_groups` call may
/// perform.
///
/// Expansion is memoised per `(group path, read-only)`, so a diamond-shaped graph no longer
/// costs one walk per path; this budget is the belt-and-braces bound that keeps a pathological
/// configuration from stalling validation and startup.
const MAX_EXPANSION_STEPS: usize = 4096;

/// Returns the payload field carrying a member's on/off state under `schema`.
///
/// Supported member state schemas are `switch@1` (`on`), `occupancy@1` (`occupied`) and the
/// three virtual group schemas (`any_on`, so groups compose). Anything else returns `None`
/// and is rejected by [`GroupMember::validate`].
pub fn state_field(schema: &SchemaName) -> Option<&'static str> {
    match schema.as_str() {
        SWITCH_SCHEMA => Some("on"),
        OCCUPANCY_SCHEMA => Some("occupied"),
        GROUP_LIGHT_SCHEMA | GROUP_SWITCH_SCHEMA | GROUP_BINARY_SENSOR_SCHEMA => Some("any_on"),
        _ => None,
    }
}

/// Returns the payload field carrying a member's `0.0..=1.0` level under `schema`.
///
/// Supported member level schemas are `brightness@1` (`level`) and `group.light@1`
/// (`brightness`). Anything else returns `None` and is rejected by [`GroupMember::validate`].
pub fn level_field(schema: &SchemaName) -> Option<&'static str> {
    match schema.as_str() {
        BRIGHTNESS_SCHEMA => Some("level"),
        GROUP_LIGHT_SCHEMA => Some("brightness"),
        _ => None,
    }
}

/// Reads a boolean `field` out of an untrusted payload.
///
/// Returns `None` when the field is missing or is not a JSON boolean, so a malformed Fact
/// degrades the member to "unknown" instead of panicking or guessing.
pub fn read_bool(payload: &Value, field: &str) -> Option<bool> {
    payload.get(field).and_then(Value::as_bool)
}

/// Normalises a level so `-0.0` can never reach a payload, a comparison or a stored value.
///
/// `-0.0` is a perfectly valid `f64` that serializes as `-0.0` and compares equal to `0.0`,
/// so it would otherwise leak an unusual value into a forwarded `brightness@1` Request and
/// into the retained group Fact.
fn normalise_level(level: f64) -> f64 {
    if level == 0.0 {
        0.0
    } else {
        level
    }
}

/// Reads a `0.0..=1.0` level out of an untrusted payload.
///
/// A missing field, a non-numeric field or a non-finite number yields `None`; a finite number
/// outside the range is clamped into `0.0..=1.0`, never rejected, so a member reporting
/// percent or a slightly out-of-range level still contributes a usable value. `-0.0` is
/// normalised to `0.0` so it never reaches the retained group Fact.
pub fn read_level(payload: &Value, field: &str) -> Option<f64> {
    let raw = payload.get(field).and_then(Value::as_f64)?;
    if !raw.is_finite() {
        return None;
    }
    Some(normalise_level(raw.clamp(0.0, 1.0)))
}

/// Kind of virtual group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    /// Aggregates lights and fans `switch@1` / `brightness@1` out.
    Light,
    /// Aggregates switches and fans `switch@1` out.
    Switch,
    /// Aggregates binary sensors; read-only.
    BinarySensor,
}

impl GroupKind {
    /// Returns the retained group state schema this kind emits.
    fn state_schema(self) -> SchemaName {
        match self {
            Self::Light => schemas::group_light(),
            Self::Switch => schemas::group_switch(),
            Self::BinarySensor => schemas::group_binary_sensor(),
        }
    }

    /// Returns `true` when this kind accepts Requests and fans them out to its members.
    ///
    /// Binary-sensor groups are read-only: they register no Request handler at all.
    fn is_commandable(self) -> bool {
        matches!(self, Self::Light | Self::Switch)
    }
}

/// One member Thing of a virtual group.
#[derive(Debug, Clone)]
pub struct GroupMember {
    /// Absolute path of the member Thing.
    pub path: String,
    /// Schema this member reports its on/off state under.
    pub state_schema: SchemaName,
    /// Optional schema this member reports a `0.0..=1.0` level under.
    pub level_schema: Option<SchemaName>,
    /// Whether this group may ever send a Request to this member.
    ///
    /// `true` for every ordinary member. It is `false` for a member declared with
    /// [`GroupMember::read_only`] and for every leaf [`expand_nested_groups`] reaches *through*
    /// a read-only (binary-sensor) group: such a member is still observed and still counts in
    /// the aggregate, but it is never granted a `Request` and never commanded, so a read-only
    /// inner group keeps its read-only semantics when it is flattened into a commandable outer
    /// group.
    pub commandable: bool,
}

impl GroupMember {
    /// Creates a commandable member with an explicit state schema.
    pub fn new(path: impl Into<String>, state_schema: SchemaName) -> Self {
        Self {
            path: path.into(),
            state_schema,
            level_schema: None,
            commandable: true,
        }
    }

    /// Creates a member this group may observe but must never command.
    ///
    /// The member still contributes its state to the aggregate; it simply never receives a
    /// `switch@1` / `brightness@1` Request, is never granted one, and is reported as skipped
    /// with a read-only reason if a fan-out would otherwise have targeted it.
    pub fn read_only(path: impl Into<String>, state_schema: SchemaName) -> Self {
        Self {
            commandable: false,
            ..Self::new(path, state_schema)
        }
    }

    /// Attaches the schema this member reports a level under.
    pub fn with_level_schema(mut self, schema: SchemaName) -> Self {
        self.level_schema = Some(schema);
        self
    }

    /// Member reporting `switch@1`.
    pub fn switch(path: impl Into<String>) -> Self {
        Self::new(path, totem_adapter_sdk::schemas::switch())
    }

    /// Member reporting `switch@1` plus `brightness@1`.
    pub fn light(path: impl Into<String>) -> Self {
        Self::switch(path).with_level_schema(totem_adapter_sdk::schemas::brightness())
    }

    /// Member reporting `occupancy@1`.
    pub fn occupancy(path: impl Into<String>) -> Self {
        Self::new(path, totem_adapter_sdk::schemas::occupancy())
    }

    /// Member that is itself a virtual light group.
    pub fn light_group(path: impl Into<String>) -> Self {
        Self::new(path, crate::schemas::group_light())
            .with_level_schema(crate::schemas::group_light())
    }

    /// Member that is itself a virtual switch group.
    pub fn switch_group(path: impl Into<String>) -> Self {
        Self::new(path, crate::schemas::group_switch())
    }

    /// Member that is itself a virtual binary-sensor group.
    pub fn binary_sensor_group(path: impl Into<String>) -> Self {
        Self::new(path, crate::schemas::group_binary_sensor())
    }

    /// Validates this member.
    ///
    /// # Errors
    ///
    /// Returns [`HelpersError::InvalidPath`] for an unusable path and
    /// [`HelpersError::UnsupportedSource`] when the state or level schema is not one this
    /// adapter knows how to read a value out of.
    pub fn validate(&self) -> HelpersResult<()> {
        parse_path(&self.path)?;
        if state_field(&self.state_schema).is_none() {
            return Err(HelpersError::UnsupportedSource(format!(
                "state schema '{}' is not a supported group member state schema",
                self.state_schema
            )));
        }
        if let Some(level) = &self.level_schema {
            if level_field(level).is_none() {
                return Err(HelpersError::UnsupportedSource(format!(
                    "level schema '{}' is not a supported group member level schema",
                    level
                )));
            }
        }
        Ok(())
    }
}

/// Configuration for one virtual group.
#[derive(Debug, Clone)]
pub struct GroupConfig {
    /// Absolute Thing path of the group.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Group kind.
    pub kind: GroupKind,
    /// Member Things.
    pub members: Vec<GroupMember>,
}

impl GroupConfig {
    /// Creates a group config.
    pub fn new(
        path: impl Into<String>,
        name: impl Into<String>,
        kind: GroupKind,
        members: Vec<GroupMember>,
    ) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            kind,
            members,
        }
    }

    /// Validates this group's own configuration.
    ///
    /// Cross-group rules (the group graph must be acyclic, every group path must be unique
    /// and inside the adapter's owned prefix) belong to
    /// [`crate::config::HelpersConfig::validate`]; the self-inclusion check here is defence
    /// in depth so a single group can never be built into a self-feeding loop.
    ///
    /// # Errors
    ///
    /// Returns the first violation found: a bad name, a bad path, an empty or over-large
    /// member list, a duplicate member path, a member equal to the group itself, or an
    /// unusable member.
    pub fn validate(&self) -> HelpersResult<()> {
        validate_name(&self.name)?;
        parse_path(&self.path)?;

        if self.members.is_empty() {
            return Err(HelpersError::Config(
                "a group needs at least one member".to_owned(),
            ));
        }
        if self.members.len() > MAX_GROUP_MEMBERS {
            return Err(HelpersError::TooMany {
                what: "group members",
                actual: self.members.len(),
                max: MAX_GROUP_MEMBERS,
            });
        }

        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for member in &self.members {
            if !seen.insert(member.path.as_str()) {
                return Err(HelpersError::Config(format!(
                    "duplicate group member '{}'",
                    member.path
                )));
            }
        }
        if self.members.iter().any(|m| m.path == self.path) {
            return Err(HelpersError::GroupCycle(format!(
                "group '{}' includes itself",
                self.path
            )));
        }

        for member in &self.members {
            member.validate()?;
        }
        Ok(())
    }
}

/// Flattens every group whose members include other configured groups into leaf members.
///
/// For each group, any member whose path is another **configured** group's path is replaced by
/// that group's own (recursively expanded) members, so the returned configurations contain
/// leaf members only. Each group's own `path`, `name` and `kind` are unchanged, and each leaf
/// member keeps its own `state_schema` and `level_schema` — a leaf is never rewritten to the
/// inner group's schema.
///
/// # Deduplication: one leaf per path
///
/// Expanded leaves are deduplicated **by path**, so an expanded group can never hold two
/// members with the same path. That matters because the runtime finds members by path: two
/// entries for one path would leave the second permanently unknown (so `unknown_count` could
/// never reach 0 and `all_on` could never be true), inflate `member_count`, and make a fan-out
/// send one Thing two Requests and list it twice.
///
/// When two declarations for one path disagree they are **merged** rather than dropped:
///
/// - the leaf keeps its **first-seen position** in the member list;
/// - the leaf keeps the **`state_schema` of the first declaration**;
/// - the leaf takes a **`level_schema` if either declaration has one** (the first-seen one
///   wins when both do), so a `GroupMember::light` declaration's brightness is never lost
///   because a `GroupMember::switch` declaration for the same path was seen first;
/// - the leaf is **commandable if either declaration is commandable**, so a leaf that is also
///   reachable directly, or through a commandable group, keeps its command rights.
///
/// # Read-only propagation
///
/// A leaf reached **through** a [`GroupKind::BinarySensor`] group is marked
/// `commandable: false`, however commandable its own declaration looks. Before flattening such
/// a member was skipped as not commandable; expansion must not turn a read-only group's leaves
/// into commandable targets of a commandable outer group, or real devices would be actuated
/// through a group that is documented as read-only. A leaf that is *also* reachable directly or
/// through a commandable group stays commandable (see the merge rule above).
///
/// Order is deterministic: members keep their first-seen order.
///
/// An adapter must call this **before** installing any group. From [`install`]'s point of
/// view a group's members are then always leaves, which is what
///
/// - removes the pending-request multiplication of nested fan-outs (an outer group of eight
///   inner groups of eight members no longer produces 72 member Requests),
/// - removes *group* re-entrancy (a fan-out can no longer target another group of this adapter,
///   and so can no longer re-enter this adapter's Request handler pool *through a group*), and
/// - makes an outer group's `all_on` / `unknown_count` correct by construction, because the
///   outer group now reads real member states instead of an inner group's `any_on`.
///
/// Flattening does **not** stop a fan-out from re-entering this adapter altogether: a group
/// member may be another helper of this same adapter (an input boolean accepts `switch@1`), so
/// a fan-out can still hand a Request back into this adapter's own handler pool while outer
/// handlers hold fan-out permits. That is a bounded stall — the shared limiter, the fan-out
/// budget and the caller's deadline all cap it — never a deadlock.
///
/// # Errors
///
/// Returns [`HelpersError::GroupCycle`] when a group reaches itself (directly or through other
/// groups) or when the nesting is deeper than `MAX_GROUP_NESTING_DEPTH`, and
/// [`HelpersError::TooMany`] when an expanded member list would exceed
/// [`MAX_GROUP_MEMBERS`]. Configuration validation already rejects cycles, but this function
/// is safe on its own: it can never loop forever or recurse without bound.
pub fn expand_nested_groups(groups: &[GroupConfig]) -> HelpersResult<Vec<GroupConfig>> {
    // Duplicate group paths are rejected by configuration validation; if one slipped through,
    // the last declaration wins deterministically.
    let by_path: BTreeMap<&str, &GroupConfig> = groups
        .iter()
        .map(|group| (group.path.as_str(), group))
        .collect();

    let mut expanded = Vec::with_capacity(groups.len());
    // Memoised leaf lists keyed by (group path, read-only). Without this a diamond-shaped graph
    // is re-walked once per path that reaches an inner group, which is exponential in the
    // nesting depth.
    let mut cache: BTreeMap<(String, bool), Vec<GroupMember>> = BTreeMap::new();
    let mut budget: usize = MAX_EXPANSION_STEPS;
    for group in groups {
        let mut leaves: Vec<GroupMember> = Vec::new();
        // Path -> index into `leaves`, so a second declaration for a path merges into the
        // first-seen entry instead of creating a duplicate the runtime could never update.
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        let mut chain: BTreeSet<&str> = BTreeSet::new();
        chain.insert(group.path.as_str());
        expand_members(
            group,
            &by_path,
            &mut chain,
            0,
            false,
            &mut leaves,
            &mut index,
            &mut cache,
            &mut budget,
        )?;
        expanded.push(GroupConfig::new(
            group.path.clone(),
            group.name.clone(),
            group.kind,
            leaves,
        ));
    }
    Ok(expanded)
}

/// Merges a second declaration for an already-seen leaf path into the first-seen entry.
///
/// The first declaration wins on order. Command rights are *unioned*, and a commandable
/// declaration also wins on the schemas used for commanding: its state schema replaces a
/// non-commandable one, and its level schema is the only one that can grant a `brightness@1`
/// fan-out. A read-only declaration therefore contributes observation only — it can never widen
/// what the group is allowed to command. See [`expand_nested_groups`] for the full rule.
fn merge_leaf(existing: &mut GroupMember, incoming: &GroupMember) {
    if incoming.commandable {
        if !existing.commandable {
            existing.state_schema = incoming.state_schema.clone();
        }
        if existing.level_schema.is_none() {
            existing.level_schema = incoming.level_schema.clone();
        }
    }
    existing.commandable = existing.commandable || incoming.commandable;
}

/// Appends the leaf members of `group` to `leaves`, following nested groups recursively.
///
/// `chain` holds the group paths currently being expanded, so a member that points back at a
/// group already on the chain is reported as a cycle instead of recursing forever; `depth`
/// bounds the recursion independently of how many groups are configured. `read_only` is `true`
/// once the expansion has passed through a [`GroupKind::BinarySensor`] group, which makes every
/// leaf below it non-commandable.
// A private recursive helper: the walk state (chain, leaves, index, memo cache and step
// budget) is threaded through explicitly so the recursion reads top-down.
#[allow(clippy::too_many_arguments)]
fn expand_members<'a>(
    group: &'a GroupConfig,
    by_path: &BTreeMap<&'a str, &'a GroupConfig>,
    chain: &mut BTreeSet<&'a str>,
    depth: usize,
    read_only: bool,
    leaves: &mut Vec<GroupMember>,
    index: &mut BTreeMap<String, usize>,
    cache: &mut BTreeMap<(String, bool), Vec<GroupMember>>,
    budget: &mut usize,
) -> HelpersResult<()> {
    if depth > MAX_GROUP_NESTING_DEPTH {
        return Err(HelpersError::GroupCycle(format!(
            "group '{}' nests deeper than {MAX_GROUP_NESTING_DEPTH} groups",
            group.path
        )));
    }

    for member in &group.members {
        let member_path = member.path.as_str();
        if let Some(inner) = by_path.get(member_path) {
            if !chain.insert(member_path) {
                return Err(HelpersError::GroupCycle(format!(
                    "group '{}' reaches itself through '{member_path}'",
                    group.path
                )));
            }
            // Everything below a read-only group stays read-only, however commandable the leaf
            // itself is declared. A member explicitly declared read-only also makes its whole
            // subtree read-only, so a group can never actuate devices another group observes
            // only.
            let inner_read_only =
                read_only || !member.commandable || inner.kind == GroupKind::BinarySensor;

            // A hard step budget bounds the whole expansion even for a pathological graph.
            *budget = budget.saturating_sub(1);
            if *budget == 0 {
                return Err(HelpersError::TooMany {
                    what: "group expansion steps",
                    actual: MAX_EXPANSION_STEPS,
                    max: MAX_EXPANSION_STEPS,
                });
            }

            let cached = cache
                .get(&(member_path.to_owned(), inner_read_only))
                .cloned();
            let inner_leaves = match cached {
                Some(hit) => hit,
                None => {
                    let mut nested: Vec<GroupMember> = Vec::new();
                    let mut nested_index: BTreeMap<String, usize> = BTreeMap::new();
                    expand_members(
                        inner,
                        by_path,
                        chain,
                        depth + 1,
                        inner_read_only,
                        &mut nested,
                        &mut nested_index,
                        cache,
                        budget,
                    )?;
                    cache.insert((member_path.to_owned(), inner_read_only), nested.clone());
                    nested
                }
            };
            chain.remove(member_path);

            for leaf in inner_leaves {
                match index.get(leaf.path.as_str()).copied() {
                    Some(position) => {
                        if let Some(existing) = leaves.get_mut(position) {
                            merge_leaf(existing, &leaf);
                        }
                    }
                    None => {
                        if leaves.len() >= MAX_GROUP_MEMBERS {
                            return Err(HelpersError::TooMany {
                                what: "expanded group members",
                                actual: leaves.len().saturating_add(1),
                                max: MAX_GROUP_MEMBERS,
                            });
                        }
                        index.insert(leaf.path.clone(), leaves.len());
                        leaves.push(leaf);
                    }
                }
            }
            continue;
        }

        let mut leaf = member.clone();
        if read_only {
            leaf.commandable = false;
        }

        match index.get(leaf.path.as_str()).copied() {
            // The path was already expanded: merge instead of adding a second entry, which the
            // path-keyed runtime could never update.
            Some(position) => {
                if let Some(existing) = leaves.get_mut(position) {
                    merge_leaf(existing, &leaf);
                }
            }
            None => {
                if leaves.len() >= MAX_GROUP_MEMBERS {
                    return Err(HelpersError::TooMany {
                        what: "expanded group members",
                        actual: leaves.len().saturating_add(1),
                        max: MAX_GROUP_MEMBERS,
                    });
                }
                index.insert(leaf.path.clone(), leaves.len());
                leaves.push(leaf);
            }
        }
    }
    Ok(())
}

/// Runtime state of one member Thing, as last observed on the bus.
#[derive(Debug, Clone)]
struct MemberState {
    /// Parsed absolute path of the member.
    path: Path,
    /// Schema this member reports its on/off state under.
    state_schema: SchemaName,
    /// Schema this member reports a level under, if this group kind uses levels at all.
    level_schema: Option<SchemaName>,
    /// Last observed on/off state; `None` until the member has reported, or when its last
    /// Fact did not carry a usable boolean.
    on: Option<bool>,
    /// Last observed `0.0..=1.0` level; `None` when unknown.
    level: Option<f64>,
    /// `ThingId` learned from an observed Fact (or resolved on demand) so fan-out can address
    /// the member without minting a token for every Request.
    thing_id: Option<ThingId>,
    /// Whether this group may ever command the member.
    ///
    /// `false` for a member declared read-only and for every leaf reached through a read-only
    /// (binary-sensor) group: such a member is observed and aggregated but never granted a
    /// `Request` and never fanned out to.
    commandable: bool,
}

impl MemberState {
    /// Creates a member whose state and level are both still unknown.
    fn new(
        path: Path,
        state_schema: SchemaName,
        level_schema: Option<SchemaName>,
        commandable: bool,
    ) -> Self {
        Self {
            path,
            state_schema,
            level_schema,
            on: None,
            level: None,
            thing_id: None,
            commandable,
        }
    }
}

/// Shared mutable state of one group, guarded by a [`Mutex`].
///
/// `last_emitted` is stored under the same lock that computes the next payload, so two
/// observer tasks can never both decide to emit the same snapshot.
#[derive(Debug, Default)]
struct GroupState {
    /// One entry per configured member, in configuration order.
    members: Vec<MemberState>,
    /// Serialized group payload most recently emitted, used to suppress duplicate Facts.
    last_emitted: Option<Value>,
    /// The `switch@1` state a switchable group most recently reported, used the same way.
    last_switch: Option<bool>,
}

/// One observer subscription: a member path paired with one schema it reports under.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ObserverTarget {
    /// Member path the route is scoped to.
    path: Path,
    /// Exact schema the route matches.
    schema: SchemaName,
}

/// Which fan-out command a Request handler serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandKind {
    /// `switch@1`: turn members on or off.
    Switch,
    /// `brightness@1`: set a member level.
    Brightness,
}

impl CommandKind {
    /// Returns the schema this command is forwarded under.
    fn schema(self) -> SchemaName {
        match self {
            Self::Switch => sdk_schemas::switch(),
            Self::Brightness => sdk_schemas::brightness(),
        }
    }

    /// Validates an incoming payload and returns the exact payload to forward.
    ///
    /// Validation happens before any state is touched, so a rejected Request leaves the
    /// group exactly as it was.
    fn validate(self, payload: &Value) -> HelpersResult<Value> {
        match self {
            Self::Switch => validate_switch_request(payload),
            Self::Brightness => validate_brightness_request(payload),
        }
    }
}

/// How one member fared during a fan-out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MemberOutcomeKind {
    /// The member's owner answered with a correlated Response.
    Delivered,
    /// The member could not be commanded; carries a short, bounded reason.
    Failed(String),
    /// The member was sent the command but its answer did not come in time: it may have acted.
    NoAnswer,
    /// The member was deliberately not fanned out to; carries the short, bounded reason.
    Skipped(String),
}

/// Per-member result of one fan-out.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MemberOutcome {
    /// Member path, used as the deterministic sort key of the summary.
    path: String,
    /// What happened to this member.
    kind: MemberOutcomeKind,
}

impl MemberOutcome {
    /// Builds a delivered outcome.
    fn delivered(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: MemberOutcomeKind::Delivered,
        }
    }

    /// Builds a failed outcome with a bounded reason.
    fn failed(path: &str, error: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: MemberOutcomeKind::Failed(short(error)),
        }
    }

    /// Builds the outcome of a member that was sent the command and did not answer in time.
    fn no_answer(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: MemberOutcomeKind::NoAnswer,
        }
    }

    /// Builds the outcome of a member that was deliberately not commanded.
    ///
    /// A skipped member is *not* a failure of the fan-out machinery: it is a member this
    /// group is not allowed (or not able) to command at all, reported with the reason so the
    /// caller sees exactly why it was left alone.
    fn skipped(path: &str, reason: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: MemberOutcomeKind::Skipped(short(reason)),
        }
    }

    /// Renders this outcome as one entry of the `results` array.
    fn to_json(&self) -> Value {
        match &self.kind {
            MemberOutcomeKind::Delivered => json_object(vec![
                ("path", Value::String(self.path.clone())),
                ("ok", Value::Bool(true)),
            ]),
            MemberOutcomeKind::Failed(error) => json_object(vec![
                ("path", Value::String(self.path.clone())),
                ("ok", Value::Bool(false)),
                ("error", Value::String(error.clone())),
            ]),
            MemberOutcomeKind::NoAnswer => json_object(vec![
                ("path", Value::String(self.path.clone())),
                ("ok", Value::Bool(false)),
                ("answered", Value::Bool(false)),
                ("error", Value::String(NO_ANSWER.to_owned())),
            ]),
            MemberOutcomeKind::Skipped(reason) => json_object(vec![
                ("path", Value::String(self.path.clone())),
                ("ok", Value::Bool(false)),
                ("error", Value::String(reason.clone())),
            ]),
        }
    }
}

/// Everything one fanned-out member Request needs, owned by its task.
struct FanoutJob {
    /// Member path the Request is addressed to.
    path: Path,
    /// Member `ThingId`, resolved before the task was spawned.
    thing_id: ThingId,
    /// Schema to forward.
    schema: SchemaName,
    /// Validated payload to forward.
    payload: Value,
    /// Adapter context used to submit the Request.
    ctx: AdapterContext,
    /// Incoming group Request, used as the causal parent.
    parent: Event,
    /// This adapter's authoritative principal.
    principal: PrincipalId,
    /// Bus-stamped origin derived from this adapter's principal kind.
    origin: Origin,
    /// Deadline for the member Request.
    deadline_ms: u64,
    /// Concurrency limiter shared by every task of this fan-out.
    permits: Arc<Semaphore>,
    /// Set by the task once the member Request has actually been submitted.
    ///
    /// The fan-out handler reads it when the budget expires, so it can report a member that
    /// was attempted and never answered differently from one that never got a permit and was
    /// never attempted at all.
    attempted: Arc<AtomicBool>,
}

/// Builds a JSON object from `(key, value)` pairs without any fallible conversion.
fn json_object(entries: Vec<(&str, Value)>) -> Value {
    let mut map = Map::new();
    for (key, value) in entries {
        map.insert(key.to_owned(), value);
    }
    Value::Object(map)
}

/// Truncates an untrusted error string to [`MAX_ERROR_LEN`] characters on a char boundary.
fn short(text: &str) -> String {
    if text.chars().count() <= MAX_ERROR_LEN {
        return text.to_owned();
    }
    let mut out = String::new();
    for (taken, ch) in text.chars().enumerate() {
        if taken >= MAX_ERROR_LEN {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

/// Returns the level schema a group actually uses for `member`.
///
/// A [`GroupKind::BinarySensor`] group reports no level at all, so a configured
/// `level_schema` is ignored rather than rejected: no grant is asked for it and no
/// subscription is opened for it.
fn effective_level_schema(kind: GroupKind, member: &GroupMember) -> Option<SchemaName> {
    if kind == GroupKind::BinarySensor {
        return None;
    }
    member.level_schema.clone()
}

/// Builds the runtime member states for `cfg`.
fn member_states(cfg: &GroupConfig) -> SdkResult<Vec<MemberState>> {
    let mut states = Vec::new();
    for member in &cfg.members {
        states.push(MemberState::new(
            parse_path(&member.path)?,
            member.state_schema.clone(),
            effective_level_schema(cfg.kind, member),
            member.commandable,
        ));
    }
    Ok(states)
}

/// Returns every unique `(member path, schema)` pair a group must observe.
///
/// Deduplication matters: a member that is itself a light group reports both its on/off
/// state and its level under `group.light@1`, which must produce exactly one route.
fn observer_targets(members: &[MemberState]) -> Vec<ObserverTarget> {
    let mut pairs: BTreeSet<(Path, SchemaName)> = BTreeSet::new();
    for member in members {
        pairs.insert((member.path.clone(), member.state_schema.clone()));
        if let Some(level) = &member.level_schema {
            pairs.insert((member.path.clone(), level.clone()));
        }
    }
    pairs
        .into_iter()
        .map(|(path, schema)| ObserverTarget { path, schema })
        .collect()
}

/// Returns `true` when a member reporting `schema` can be commanded with a `switch@1`
/// Request.
///
/// A member is commandable when its state schema is `switch@1` or a commandable virtual group
/// schema. `occupancy@1` (a pure sensor) and `group.binary_sensor@1` (a read-only group) are
/// not: commanding them would send a Request nothing can answer.
///
/// This is only the *schema* half of the rule; [`MemberState::commandable`] is the other half
/// and is checked first in [`skip_reason`].
fn state_schema_is_commandable(schema: &SchemaName) -> bool {
    matches!(
        schema.as_str(),
        SWITCH_SCHEMA | GROUP_LIGHT_SCHEMA | GROUP_SWITCH_SCHEMA
    )
}

/// Returns why `member` must not be fanned out to for `command`, or `None` when it may be.
///
/// This is the single place the fan-out target rules live, used both to decide which member
/// paths get a `Request` grant at install time and to decide which members actually get a
/// Request at run time, so a member can never be commanded through a path it was never
/// granted.
///
/// A member flagged non-commandable is refused for **every** command, whatever its schemas
/// say: it is observed and aggregated, never actuated.
fn skip_reason(
    member: &MemberState,
    group_path: &Path,
    command: CommandKind,
) -> Option<&'static str> {
    if member.path == *group_path {
        return Some(SKIPPED_SELF);
    }
    if !member.commandable {
        return Some(SKIPPED_READ_ONLY);
    }
    match command {
        CommandKind::Switch => {
            if state_schema_is_commandable(&member.state_schema) {
                None
            } else {
                Some(SKIPPED_NOT_COMMANDABLE)
            }
        }
        CommandKind::Brightness => {
            if member.level_schema.is_some() {
                None
            } else {
                Some(SKIPPED_NO_LEVEL)
            }
        }
    }
}

/// Returns the unique member paths that may receive a `command` Request.
///
/// This is the least-privilege grant set: a path appears here only if at least one configured
/// member on it is a legal target for that command.
fn command_target_paths(
    members: &[MemberState],
    group_path: &Path,
    command: CommandKind,
) -> Vec<Path> {
    let mut paths: BTreeSet<Path> = BTreeSet::new();
    for member in members {
        if skip_reason(member, group_path, command).is_none() {
            paths.insert(member.path.clone());
        }
    }
    paths.into_iter().collect()
}

/// Returns the union of the member paths that can actually receive a command from this group.
///
/// This is the set an `adapter.error@1` `Receive` grant is worth asking for: a member that is
/// never sent a Request (a pure sensor, or a read-only leaf) can never answer with an error
/// Response, so asking for that grant would widen this adapter's privileges for nothing. The
/// group's own path is filtered out by [`skip_reason`], so a group can never feed itself.
fn commandable_paths(members: &[MemberState], group_path: &Path, kind: GroupKind) -> Vec<Path> {
    let mut paths: BTreeSet<Path> = BTreeSet::new();
    paths.extend(command_target_paths(
        members,
        group_path,
        CommandKind::Switch,
    ));
    // Only a light group fans `brightness@1` out, so only a light group has brightness targets.
    if kind == GroupKind::Light {
        paths.extend(command_target_paths(
            members,
            group_path,
            CommandKind::Brightness,
        ));
    }
    paths.into_iter().collect()
}

/// Aggregates member on/off states into the shared group counts.
///
/// `all_on` is deliberately `false` while any member is still unknown: an unknown member must
/// never be silently treated as off, and "everything is on" must mean exactly that.
fn aggregate(members: &[MemberState]) -> schemas::GroupAggregate {
    let member_count = members.len();
    let on_count = members
        .iter()
        .filter(|member| member.on == Some(true))
        .count();
    let unknown_count = members.iter().filter(|member| member.on.is_none()).count();
    schemas::GroupAggregate {
        any_on: on_count > 0,
        all_on: unknown_count == 0 && members.iter().all(|member| member.on == Some(true)),
        on_count,
        member_count,
        unknown_count,
    }
}

/// Returns the arithmetic mean of the levels members actually reported.
///
/// Members with an unknown level are excluded rather than counted as `0.0`, so a group of
/// three lights with one unlit-but-unknown member does not report a third of its real
/// brightness. A non-finite mean (impossible for clamped levels, guarded anyway) yields
/// `None`.
fn mean_level(members: &[MemberState]) -> Option<f64> {
    let mut sum = 0.0_f64;
    let mut count = 0_usize;
    for member in members {
        if let Some(level) = member.level {
            if level.is_finite() {
                sum += level;
                count = count.saturating_add(1);
            }
        }
    }
    if count == 0 {
        return None;
    }
    let mean = sum / count as f64;
    if mean.is_finite() {
        Some(mean)
    } else {
        None
    }
}

/// Serializes the current group state into the payload of its state schema.
///
/// Returns `None` only if encoding fails, which is logged and treated as "nothing to emit"
/// rather than propagated as a panic.
fn snapshot_payload(kind: GroupKind, members: &[MemberState]) -> Option<Value> {
    let aggregate = aggregate(members);
    let encoded = match kind {
        GroupKind::Light => serde_json::to_value(schemas::LightGroupState {
            aggregate,
            brightness: mean_level(members),
        }),
        GroupKind::Switch => serde_json::to_value(schemas::SwitchGroupState { aggregate }),
        GroupKind::BinarySensor => {
            serde_json::to_value(schemas::BinarySensorGroupState { aggregate })
        }
    };
    match encoded {
        Ok(value) => Some(value),
        Err(err) => {
            tracing::warn!(error = %err, "failed to encode virtual group state");
            None
        }
    }
}

/// Computes the next group payload and returns it only when it differs from `last_emitted`.
///
/// This function is deliberately pure: it does **not** record the payload. The caller must
/// emit first and only then call [`mark_emitted`], so a failed emit never suppresses the
/// retry that would publish the snapshot the group still owes its subscribers. Comparing
/// under the same lock the caller holds for the whole update is what guarantees a given
/// snapshot is emitted by exactly one task.
fn next_payload(state: &GroupState, kind: GroupKind) -> Option<Value> {
    let payload = snapshot_payload(kind, &state.members)?;
    if state.last_emitted.as_ref() == Some(&payload) {
        return None;
    }
    Some(payload)
}

/// The `switch@1` state a switchable group reports next, when it differs from the last one.
///
/// A light or switch group is on when any member is on, so it can be toggled, start a routine,
/// be checked by one and be kept in a scene like any switch. Until a member has reported, the
/// group says nothing: a group nobody has heard from is not "off".
fn next_switch(state: &GroupState, kind: GroupKind) -> Option<bool> {
    if !kind.is_commandable() {
        return None;
    }
    let aggregate = aggregate(&state.members);
    if aggregate.unknown_count >= aggregate.member_count {
        return None;
    }
    Some(aggregate.any_on).filter(|on| state.last_switch != Some(*on))
}

/// Records `payload` as the snapshot most recently emitted successfully.
///
/// Called only after the emit returned `Ok`, while the group lock is still held, so
/// `last_emitted` can never claim a Fact that never reached the bus.
fn mark_emitted(state: &mut GroupState, payload: Value) {
    state.last_emitted = Some(payload);
}

/// Applies one observed member Fact to the shared state.
///
/// Only Facts reach this function; Requests, Responses and Rejections (including this
/// group's own fan-out echoing back) are filtered out by the caller. A Fact that does not
/// carry a usable value degrades that member to "unknown" instead of keeping a stale value,
/// because the member's owner is the authority on what it currently reports.
fn apply_fact(state: &mut GroupState, target: &ObserverTarget, event: &Event) {
    let Some(member) = state
        .members
        .iter_mut()
        .find(|member| member.path == target.path)
    else {
        return;
    };

    member.thing_id = Some(event.thing_id);

    if member.state_schema == target.schema {
        match state_field(&target.schema) {
            Some(field) => member.on = read_bool(&event.payload, field),
            None => tracing::warn!(
                member = %target.path,
                schema = %target.schema,
                "A group member's state cannot be read"
            ),
        }
    }
    if member.level_schema.as_ref() == Some(&target.schema) {
        match level_field(&target.schema) {
            Some(field) => member.level = read_level(&event.payload, field),
            None => tracing::warn!(
                member = %target.path,
                schema = %target.schema,
                "A group member's level cannot be read"
            ),
        }
    }
}

/// Opens one capability-checked session used to resolve member paths for a whole fan-out.
///
/// Returns `None` when a token cannot be minted or the session cannot be opened, in which
/// case every member that still needs resolving is reported as not mounted. Minting exactly
/// one token per fan-out (instead of one per member) keeps a fan-out from minting a token per
/// member and keeps the minting outside the group mutex.
fn open_resolver(ctx: &AdapterContext) -> Option<PrincipalSession> {
    let token = ctx
        .mint_stream_token(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            30,
        )
        .ok()?;
    ctx.open_session(&token).ok()
}

/// Validates a `switch@1` Request payload and returns the payload to forward.
///
/// # Errors
///
/// Returns [`HelpersError::Invalid`] when `on` is missing or is not a JSON boolean.
fn validate_switch_request(payload: &Value) -> HelpersResult<Value> {
    let on = payload.get("on").and_then(Value::as_bool).ok_or_else(|| {
        HelpersError::Invalid("switch@1 request requires a boolean 'on'".to_owned())
    })?;
    Ok(json_object(vec![("on", Value::Bool(on))]))
}

/// Validates a `brightness@1` Request payload and returns the payload to forward.
///
/// The level is normalised before validation, so `-0.0` is accepted and forwarded as `0.0`
/// rather than as a negative zero.
///
/// # Errors
///
/// Returns [`HelpersError::Invalid`] when `level` is missing or not numeric,
/// [`HelpersError::NotFinite`] when it is `NaN` or infinite, and
/// [`HelpersError::OutOfRange`] when it falls outside `0.0..=1.0`.
fn validate_brightness_request(payload: &Value) -> HelpersResult<Value> {
    let level = payload
        .get("level")
        .and_then(Value::as_f64)
        .ok_or_else(|| {
            HelpersError::Invalid("brightness@1 request requires a numeric 'level'".to_owned())
        })?;
    if !level.is_finite() {
        return Err(HelpersError::NotFinite { field: "level" });
    }
    let level = normalise_level(level);
    if !(0.0..=1.0).contains(&level) {
        return Err(HelpersError::OutOfRange {
            field: "level",
            value: level,
            min: 0.0,
            max: 1.0,
        });
    }
    Ok(json_object(vec![("level", Value::from(level))]))
}

/// Returns the budget a fan-out may spend, derived from the caller's own deadline.
///
/// The caller's deadline is honoured when it is tighter than [`MAX_FANOUT_DEADLINE_MS`], so a
/// fan-out can never outlive the Request that caused it, and the result is clamped to
/// `totem-core`'s own maximum. A `deadline_ms` of `0` means "no deadline" to the SDK, so the
/// fan-out cap applies instead. The value is never zero.
fn fanout_deadline_ms(event: &Event) -> u64 {
    let incoming = match event.kind {
        EventKind::Request { deadline_ms, .. } => deadline_ms,
        _ => 0,
    };
    let bounded = if incoming > 0 {
        incoming.min(MAX_FANOUT_DEADLINE_MS)
    } else {
        MAX_FANOUT_DEADLINE_MS
    };
    let capped = bounded.min(totem_adapter_sdk::totem_core::MAX_REQUEST_DEADLINE_MS);
    // A zero deadline would be refused by the bus, so never forward one. Written as an
    // explicit branch rather than `clamp`, which panics if its bounds are ever mis-ordered.
    if capped == 0 {
        1
    } else {
        capped
    }
}

/// Returns the budget each member Request and the whole fan-out drain may use.
///
/// `budget_ms` is the caller's remaining deadline measured from handler entry. The larger of
/// [`FANOUT_SAFETY_MARGIN_MS`] and [`FANOUT_SAFETY_MARGIN_PERCENT`] percent of it is reserved
/// for building and emitting the summary, so the handler answers *before* the SDK abandons it
/// and the bus answers the caller with a bare `Timeout`. The result is never below 1 ms: a
/// zero deadline would be refused by the bus.
fn member_deadline_ms(budget_ms: u64) -> u64 {
    let margin = (budget_ms / 100)
        .saturating_mul(FANOUT_SAFETY_MARGIN_PERCENT)
        .max(FANOUT_SAFETY_MARGIN_MS);
    budget_ms.saturating_sub(margin).max(1)
}

/// Splits members into fan-out targets and members that must never be fanned out to.
///
/// A member equal to the group's own path is skipped: a group fanning a Request out to
/// itself would feed its own handler and, without the cycle guard, loop forever. A member
/// flagged non-commandable (declared read-only, or reached through a read-only binary-sensor
/// group) is skipped with a read-only reason, so it is observed but never actuated. A member
/// whose state schema cannot answer the command (a pure sensor for `switch@1`, a member with
/// no level schema for `brightness@1`) is skipped with a reason rather than sent a Request
/// nothing can answer.
fn fanout_plan(
    members: &[MemberState],
    group_path: &Path,
    command: CommandKind,
) -> (Vec<usize>, Vec<(usize, &'static str)>) {
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    for (index, member) in members.iter().enumerate() {
        match skip_reason(member, group_path, command) {
            Some(reason) => skipped.push((index, reason)),
            None => targets.push(index),
        }
    }
    (targets, skipped)
}

/// Builds the outcome of a member that produced no answer before the fan-out budget ran out.
///
/// `attempted` distinguishes the two cases a caller must be able to tell apart: a member whose
/// Request really was submitted and never answered (retrying at once is unlikely to help) from
/// a member that never got a concurrency permit and so was never attempted at all (retrying the
/// fan-out is safe). A sent member is reported as not answering, never as failed, because it may
/// have acted; a member never sent is reported as failed with [`NOT_ATTEMPTED`].
fn budget_expired_outcome(path: &str, attempted: bool) -> MemberOutcome {
    if attempted {
        MemberOutcome::no_answer(path)
    } else {
        MemberOutcome::failed(path, NOT_ATTEMPTED)
    }
}

/// Clamps a forwarded event's hop count to [`MAX_FANOUT_HOPS`].
///
/// The fan-out `Request` grant carries exactly this bound as its `max_hops` constraint, so the
/// grant permits precisely what is forwarded and a fan-out can never widen a caller's hop
/// budget.
fn clamp_fanout_hops(hop_count: u8) -> u8 {
    hop_count.min(MAX_FANOUT_HOPS)
}

/// Renders a short reason for a synthetic bus rejection.
fn rejection_reason_text(reason: &RejectionReason) -> String {
    match reason {
        RejectionReason::NoRoute => "no route to the member".to_owned(),
        RejectionReason::Denied { detail } => format!("denied: {detail}"),
        RejectionReason::Timeout => "member request timed out".to_owned(),
        RejectionReason::LoopDetected { detail } => format!("loop detected: {detail}"),
        RejectionReason::RateLimited { retry_after_ms } => {
            format!("rate limited, retry after {retry_after_ms} ms")
        }
    }
}

/// Renders the reason carried by a failed member `Response`.
///
/// A correlated `Response` is not automatically a success: an adapter answers a rejected
/// Request with an `adapter.error@1` `Response` (or with any payload carrying `ok: false`).
/// The `code`/`message` pair is untrusted, so it is read defensively and truncated by
/// [`MemberOutcome::failed`].
fn reply_error_text(payload: &Value) -> String {
    let code = payload.get("code").and_then(Value::as_str);
    let message = payload.get("message").and_then(Value::as_str);
    match (code, message) {
        (Some(code), Some(message)) => format!("member error {code}: {message}"),
        (Some(code), None) => format!("member error {code}"),
        (None, Some(message)) => format!("member error: {message}"),
        (None, None) => "member answered with a failure payload".to_owned(),
    }
}

/// Classifies the reply to a member Request.
///
/// A correlated `Response` counts as delivered only when its schema is not
/// `adapter.error@1` and its payload does not carry `ok: false`; otherwise the member is
/// reported as failed with the error the member itself produced.
fn classify_reply(reply: &Event) -> Result<(), String> {
    match &reply.kind {
        EventKind::Response { .. } => {
            let is_adapter_error = reply.schema == sdk_schemas::adapter_error();
            let says_failed = read_bool(&reply.payload, "ok") == Some(false);
            if is_adapter_error || says_failed {
                return Err(reply_error_text(&reply.payload));
            }
            Ok(())
        }
        EventKind::Rejection { reason, .. } => Err(rejection_reason_text(reason)),
        EventKind::Fact => Err("member answered with a fact instead of a response".to_owned()),
        EventKind::Request { .. } => {
            Err("member answered with a request instead of a response".to_owned())
        }
    }
}

/// Builds the deterministic fan-out summary answered to the caller.
///
/// Every configured member appears exactly once in `results`, so
/// `delivered + failed + skipped + no_answer == member_count` always holds, and the entries are sorted by
/// member path so two identical fan-outs answer with byte-identical summaries.
fn fanout_summary(
    group_path: &str,
    schema: &SchemaName,
    mut outcomes: Vec<MemberOutcome>,
) -> Value {
    outcomes.sort_by(|left, right| left.path.cmp(&right.path));

    let delivered = outcomes
        .iter()
        .filter(|outcome| outcome.kind == MemberOutcomeKind::Delivered)
        .count();
    let failed = outcomes
        .iter()
        .filter(|outcome| matches!(outcome.kind, MemberOutcomeKind::Failed(_)))
        .count();
    let skipped = outcomes
        .iter()
        .filter(|outcome| matches!(outcome.kind, MemberOutcomeKind::Skipped(_)))
        .count();
    let no_answer = outcomes
        .iter()
        .filter(|outcome| outcome.kind == MemberOutcomeKind::NoAnswer)
        .count();
    let results = outcomes
        .iter()
        .map(MemberOutcome::to_json)
        .collect::<Vec<Value>>();

    json_object(vec![
        ("ok", Value::Bool(failed == 0 && skipped == 0 && no_answer == 0)),
        ("group", Value::String(group_path.to_owned())),
        ("schema", Value::String(schema.as_str().to_owned())),
        ("member_count", Value::from(outcomes.len())),
        ("delivered", Value::from(delivered)),
        ("failed", Value::from(failed)),
        ("skipped", Value::from(skipped)),
        ("no_answer", Value::from(no_answer)),
        ("results", Value::Array(results)),
    ])
}

/// Sends one member Request and reports how it went.
///
/// The Request is derived from the incoming group Request, so `totem-core`'s hop budget,
/// `visited_buses` and loop detection still apply to the forwarded command. The remaining hop
/// budget is additionally clamped to [`MAX_FANOUT_HOPS`], which is exactly the `max_hops`
/// bound carried by the fan-out `Request` grant: the grant therefore permits precisely what
/// this function forwards, and a member Fact -> group Fact -> Flow -> member Request loop
/// cannot walk further than that many hops through a group.
///
/// `job.attempted` is set only once the Request is really about to be submitted, so the caller
/// can tell an attempted-and-unanswered member from one that never got a permit.
async fn run_fanout_job(job: FanoutJob) -> MemberOutcome {
    let path = job.path.as_str().to_owned();

    let permit = match Arc::clone(&job.permits).acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => return MemberOutcome::failed(&path, "fan-out concurrency limiter is closed"),
    };

    let mut event = Event::derived_from(
        &job.parent,
        job.thing_id,
        job.path.clone(),
        job.schema.clone(),
        job.payload.clone(),
        EventKind::Request {
            correlation_id: CorrelationId::mint(),
            deadline_ms: job.deadline_ms,
        },
        job.principal.clone(),
        job.origin,
    );
    let clamped_hops = clamp_fanout_hops(event.causality.hop_count);
    if clamped_hops != event.causality.hop_count {
        let mut causality = event.causality.clone();
        causality.hop_count = clamped_hops;
        event = event.with_causality(causality);
    }

    job.attempted.store(true, Ordering::Relaxed);
    // Each member's change is the caller's own, with their access, mark and rate limit
    // (decision 0008): a group reaches only what its caller may change directly.
    let outcome = match job.ctx.request_for_caller(event).await {
        // The bus gave up waiting for the member's answer: it may still have acted.
        Ok(reply)
            if matches!(
                reply.kind,
                EventKind::Rejection {
                    reason: RejectionReason::Timeout,
                    ..
                }
            ) =>
        {
            return MemberOutcome::no_answer(&path);
        }
        Ok(reply) => classify_reply(&reply),
        Err(err) => Err(err.to_string()),
    };
    drop(permit);

    match outcome {
        Ok(()) => MemberOutcome::delivered(&path),
        Err(reason) => MemberOutcome::failed(&path, &reason),
    }
}

/// Handles one `switch@1` / `brightness@1` Request addressed to a commandable group.
///
/// Once the payload validates, this handler always answers with a per-member summary rather
/// than an error: a caller that switched five lights and one was offline still gets to see
/// exactly which member failed and why, instead of a single opaque `adapter.error@1`.
///
/// `fanout` is the concurrency limiter injected at install time. It is deliberately *not*
/// created per Request: one limiter shared by every group and every incoming Request is what
/// actually bounds this principal's in-flight member Requests under `totem-core`'s
/// per-principal pending-request cap.
async fn handle_command(
    req: RequestContext<()>,
    state: Arc<Mutex<GroupState>>,
    group_path: Path,
    command: CommandKind,
    fanout: Arc<Semaphore>,
) -> SdkResult<HandlerResponse> {
    // Budget everything from handler entry, not from the first member Request: the SDK
    // abandons this handler at the caller's deadline, and the bus answers the caller with a
    // `Timeout` at the same moment.
    let started = tokio::time::Instant::now();

    let schema = command.schema();
    let payload = command.validate(req.payload())?;

    let ctx = req.runtime.ctx().clone();
    let principal = req.runtime.principal().clone();
    let origin = ctx.manifest().principal_kind.origin();
    let parent = req.event.clone();
    let budget_ms = fanout_deadline_ms(&parent);
    let deadline_ms = member_deadline_ms(budget_ms);
    // `checked_add` keeps a pathological clock from panicking; an overflow degrades to an
    // immediately expired budget, which still answers with a full per-member summary.
    let deadline_at = started
        .checked_add(Duration::from_millis(deadline_ms))
        .unwrap_or(started);

    let mut outcomes: Vec<MemberOutcome> = Vec::new();
    let mut jobs: Vec<FanoutJob> = Vec::new();
    let mut unresolved: Vec<(usize, Path)> = Vec::new();
    {
        let guard = state.lock();
        let (targets, skipped) = fanout_plan(&guard.members, &group_path, command);

        for (index, reason) in skipped {
            if let Some(member) = guard.members.get(index) {
                outcomes.push(MemberOutcome::skipped(member.path.as_str(), reason));
            }
        }

        for index in targets {
            let Some(member) = guard.members.get(index) else {
                continue;
            };
            match member.thing_id {
                Some(thing_id) => jobs.push(FanoutJob {
                    path: member.path.clone(),
                    thing_id,
                    schema: schema.clone(),
                    payload: payload.clone(),
                    ctx: ctx.clone(),
                    parent: parent.clone(),
                    principal: principal.clone(),
                    origin,
                    deadline_ms,
                    permits: Arc::clone(&fanout),
                    attempted: Arc::new(AtomicBool::new(false)),
                }),
                // Resolving needs the bus, so the paths are collected here and resolved
                // outside the group mutex: no token is ever minted under the lock.
                None => unresolved.push((index, member.path.clone())),
            }
        }
    }

    if !unresolved.is_empty() {
        // At most one stream token per fan-out, minted outside the lock.
        let resolver = open_resolver(&ctx);
        let resolved: Vec<(usize, Option<ThingId>)> = unresolved
            .iter()
            .map(|(index, path)| (*index, resolver.as_ref().and_then(|s| s.resolve_path(path))))
            .collect();

        // Short second lock: write the resolved identities back so later fan-outs and the
        // observer share them.
        {
            let mut guard = state.lock();
            for (index, thing_id) in &resolved {
                if let (Some(member), Some(thing_id)) = (guard.members.get_mut(*index), *thing_id) {
                    member.thing_id = Some(thing_id);
                }
            }
        }

        for ((_, path), (_, thing_id)) in unresolved.into_iter().zip(resolved) {
            match thing_id {
                Some(thing_id) => jobs.push(FanoutJob {
                    path,
                    thing_id,
                    schema: schema.clone(),
                    payload: payload.clone(),
                    ctx: ctx.clone(),
                    parent: parent.clone(),
                    principal: principal.clone(),
                    origin,
                    deadline_ms,
                    permits: Arc::clone(&fanout),
                    attempted: Arc::new(AtomicBool::new(false)),
                }),
                None => outcomes.push(MemberOutcome::failed(path.as_str(), NOT_MOUNTED)),
            }
        }
    }

    let mut set: JoinSet<MemberOutcome> = JoinSet::new();
    // One entry per spawned task that has not reported yet: its id, its member path and the
    // flag its task raises once the member Request is really submitted.
    let mut pending: Vec<(tokio::task::Id, String, Arc<AtomicBool>)> =
        Vec::with_capacity(jobs.len());
    for job in jobs {
        let path = job.path.as_str().to_owned();
        let attempted = Arc::clone(&job.attempted);
        let handle = set.spawn(run_fanout_job(job));
        pending.push((handle.id(), path, attempted));
    }

    loop {
        match tokio::time::timeout_at(deadline_at, set.join_next_with_id()).await {
            Ok(Some(Ok((id, outcome)))) => {
                pending.retain(|(pending_id, _, _)| *pending_id != id);
                outcomes.push(outcome);
            }
            Ok(Some(Err(err))) => {
                let position = pending.iter().position(|(id, _, _)| *id == err.id());
                let path = match position {
                    Some(position) => pending.remove(position).1,
                    None => UNKNOWN_MEMBER.to_owned(),
                };
                outcomes.push(MemberOutcome::failed(
                    &path,
                    &format!("fan-out task did not complete: {err}"),
                ));
            }
            // Every task reported: the fan-out is complete.
            Ok(None) => break,
            // The budget ran out. Abort whatever is still running, keep the outcome of every
            // member that finished before the abort took hold, and report the rest, so the
            // caller still receives a complete per-member summary instead of a bare
            // `Timeout`. A member whose Request was sent is reported as not answering (it may
            // have acted); one that never got a permit as not sent, so the caller can tell
            // whether a retry is safe.
            Err(_) => {
                set.abort_all();
                while let Some(joined) = set.join_next_with_id().await {
                    if let Ok((id, outcome)) = joined {
                        pending.retain(|(pending_id, _, _)| *pending_id != id);
                        outcomes.push(outcome);
                    }
                }
                for (_, path, attempted) in std::mem::take(&mut pending) {
                    outcomes.push(budget_expired_outcome(
                        &path,
                        attempted.load(Ordering::Relaxed),
                    ));
                }
                break;
            }
        }
    }

    Ok(HandlerResponse::json(fanout_summary(
        group_path.as_str(),
        &schema,
        outcomes,
    )))
}

/// Observes one `(member path, schema)` pair and keeps the group Fact up to date.
async fn observe(
    rt: AdapterRuntime<()>,
    state: Arc<Mutex<GroupState>>,
    kind: GroupKind,
    group_path: Path,
    target: ObserverTarget,
) -> SdkResult<()> {
    let Some(thing) = rt.thing(group_path.as_str()) else {
        tracing::error!(
            group = %group_path,
            member = %target.path,
            "A group is not set up in the hub, so it does not follow its members"
        );
        return Ok(());
    };

    let subscription = rt.subscribe_observer(
        target.path.as_str(),
        SchemaPattern::Exact(target.schema.clone()),
        DeliveryClass::Latest {
            capacity: OBSERVER_CAPACITY,
        },
    )?;

    if rt.is_shutdown() {
        return Ok(());
    }

    let mut shutdown = rt.shutdown();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                // Any change (or a closed channel) means the supervisor is stopping.
                let _ = changed;
                break;
            }
            delivery = subscription.recv() => {
                let Some(delivery) = delivery else {
                    break;
                };
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                if delivery.event.kind != EventKind::Fact {
                    continue;
                }
                // The group lock is held for the WHOLE update: apply the member Fact,
                // recompute the aggregate, build and compare the payload, emit, and only then
                // record `last_emitted`. Emitting is synchronous and non-blocking and the bus
                // never calls back into adapter code, so nothing can deadlock here; the guard
                // is dropped before the next `.await` on the subscription.
                let mut guard = state.lock();
                apply_fact(&mut guard, &target, &delivery.event);
                if let Some(payload) = next_payload(&guard, kind) {
                    // Derived from the member Fact, never a fresh root: `trace_id`,
                    // `caused_by`, the remaining hop budget, `visited_buses` and monotonic
                    // provenance all flow through, so a tainted-LLM member Fact stays tainted
                    // and a `deny_tainted_llm` grant downstream still matches.
                    match thing.emit_caused_by(&delivery.event, kind.state_schema(), payload.clone())
                    {
                        Ok(_) => mark_emitted(&mut guard, payload),
                        Err(err) => tracing::warn!(
                            group = %group_path,
                            member = %target.path,
                            error = %err,
                            "Could not publish a group's state"
                        ),
                    }
                }
                if let Some(on) = next_switch(&guard, kind) {
                    match thing.emit_caused_by(
                        &delivery.event,
                        sdk_schemas::switch(),
                        serde_json::json!({ "on": on }),
                    ) {
                        Ok(_) => guard.last_switch = Some(on),
                        Err(err) => tracing::warn!(
                            group = %group_path,
                            member = %target.path,
                            error = %err,
                            "Could not say whether a group is on"
                        ),
                    }
                }
                drop(guard);
            }
        }
    }

    Ok(())
}

/// Builds the constrained `Request` grant a fan-out uses for one member path and schema.
///
/// `deny_tainted_llm` closes the confused-deputy hole: without it a caller that is denied on
/// a member because its chain is LLM-derived and externally tainted could still command that
/// member through the group. `max_hops` bounds how deep a forwarded command may sit in a
/// causal chain, matching the clamp applied in [`run_fanout_job`].
///
/// The principal is a placeholder: `AdapterAppBuilder::build` re-stamps `grant.principal`
/// with the adapter's own principal for every extra grant it installs.
///
/// A grant on a group path is effectively a grant on **all** of that group's members, so
/// these constraints are what stop the group from widening any of them.
fn fanout_request_grant(path: &Path, schema: SchemaName) -> SdkResult<Grant> {
    let glob = PathGlob::new(path.as_str())?;
    Ok(Grant::new(
        PrincipalId::root(),
        BusAction::Request,
        GrantTarget::PathGlob(glob),
        SchemaPattern::Exact(schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_constraints(GrantConstraints {
        deny_tainted_llm: true,
        max_hops: Some(MAX_FANOUT_HOPS),
        ..Default::default()
    }))
}

/// Registers one virtual group on `builder`, sharing one fan-out concurrency limiter.
///
/// Schemas are registered centrally by [`crate::adapter::build_adapter`], so this only
/// mounts the group Thing, asks for the least-privilege grants it needs, opens one observer
/// route per unique `(member path, schema)` pair, emits the initial retained group Fact and
/// — for commandable kinds — registers the fan-out Request handlers.
///
/// `fanout` bounds how many member Requests this adapter has in flight. Passing **one**
/// limiter to every group is what actually bounds the adapter's pending member Requests under
/// `totem-core`'s per-principal cap (`MAX_PENDING_REQUESTS_PER_PRINCIPAL`): a per-Request
/// limiter only bounds one fan-out, so concurrent fan-outs and nested groups would multiply
/// in-flight member Requests past the cap and silently starve members. Call
/// [`expand_nested_groups`] first so that no member of an installed group is itself a
/// configured group: a nested fan-out would otherwise target another group of this adapter,
/// which would fan out again from inside this same handler pool while outer handlers hold
/// permits, stalling every helper until its deadline expires.
///
/// Flattening only removes re-entrancy *through groups*. A group member may be another helper
/// of this adapter — an input boolean accepts `switch@1` — so a fan-out can still hand a
/// Request back into this adapter's own handler pool. That is a bounded stall, not a deadlock:
/// the shared limiter, the fan-out budget and the caller's deadline all cap it.
///
/// # Errors
///
/// Returns [`SdkError`](totem_adapter_sdk::SdkError) when a configured path is unusable, the
/// member list exceeds [`MAX_GROUP_MEMBERS`], or the SDK rejects a mount, grant or route.
pub fn install_with_limiter(
    builder: AdapterAppBuilder,
    cfg: &GroupConfig,
    fanout: Arc<Semaphore>,
) -> SdkResult<AdapterAppBuilder> {
    if cfg.members.len() > MAX_GROUP_MEMBERS {
        return Err(HelpersError::TooMany {
            what: "group members",
            actual: cfg.members.len(),
            max: MAX_GROUP_MEMBERS,
        }
        .into());
    }

    let group_path = parse_path(&cfg.path)?;
    let kind = cfg.kind;
    // The member states never change after install, so everything derived from them is
    // computed before the state is wrapped in its mutex: no lock is needed to plan routes
    // or grants.
    let members = member_states(cfg)?;
    let targets = observer_targets(&members);
    let state = Arc::new(Mutex::new(GroupState {
        members,
        last_emitted: None,
        last_switch: None,
    }));

    let (emitted, accepted) = match kind {
        // A switchable group also says whether it is on, the way a switch does: see
        // `next_switch`.
        GroupKind::Light => (
            vec![schemas::group_light(), sdk_schemas::switch()],
            vec![sdk_schemas::switch(), sdk_schemas::brightness()],
        ),
        GroupKind::Switch => (
            vec![schemas::group_switch(), sdk_schemas::switch()],
            vec![sdk_schemas::switch()],
        ),
        GroupKind::BinarySensor => (vec![schemas::group_binary_sensor()], Vec::new()),
    };
    let mut builder = builder.mount_thing(cfg.path.as_str(), emitted, accepted)?;

    for target in &targets {
        builder = builder.allow_receive(
            target.path.as_str(),
            SchemaPattern::Exact(target.schema.clone()),
        )?;
    }

    if kind.is_commandable() {
        // Without this grant the bus turns a member's own `adapter.error@1` Response into a
        // synthetic `Denied` rejection, hiding the reason the member actually reported. It is
        // asked only for the paths that can actually receive a command: a pure sensor member,
        // or a read-only leaf, is never sent a Request and so can never answer with an error,
        // and asking for the grant anyway would widen this adapter's privileges for nothing.
        {
            let guard = state.lock();
            for path in commandable_paths(&guard.members, &group_path, kind) {
                builder = builder.allow_receive(
                    path.as_str(),
                    SchemaPattern::Exact(sdk_schemas::adapter_error()),
                )?;
            }

            // Grants only for the members that can actually answer each command: a pure sensor
            // member and a read-only leaf never get a `switch@1` grant, and a member with no
            // level schema never gets a `brightness@1` grant, so it is reported as skipped
            // instead of commanded.
            for path in command_target_paths(&guard.members, &group_path, CommandKind::Switch) {
                builder = builder.grant(fanout_request_grant(&path, sdk_schemas::switch())?);
            }
            if kind == GroupKind::Light {
                for path in
                    command_target_paths(&guard.members, &group_path, CommandKind::Brightness)
                {
                    builder =
                        builder.grant(fanout_request_grant(&path, sdk_schemas::brightness())?);
                }
            }
        }
    }

    let init_state = Arc::clone(&state);
    let init_path = group_path.clone();
    builder = builder.on_init(move |rt: AdapterRuntime<()>| {
        let state = Arc::clone(&init_state);
        let group_path = init_path.clone();
        async move {
            let Some(thing) = rt.thing(group_path.as_str()) else {
                tracing::error!(
                    group = %group_path,
                    "A group is not set up in the hub; its first state was not published"
                );
                return Ok(());
            };
            // Emitted from whatever the shared state holds, which is all-unknown until a
            // member Fact arrives: this is exactly what a new subscriber sees first. This
            // initial Fact is the one Fact a group emits as a plain root: it has no
            // triggering event to be derived from.
            let mut guard = state.lock();
            if let Some(payload) = next_payload(&guard, kind) {
                match thing.emit(kind.state_schema(), payload.clone()) {
                    Ok(_) => mark_emitted(&mut guard, payload),
                    Err(err) => tracing::warn!(
                        group = %group_path,
                        error = %err,
                        "Could not publish a group's first state"
                    ),
                }
            }
            drop(guard);
            Ok(())
        }
    });

    for target in targets {
        let run_state = Arc::clone(&state);
        let run_path = group_path.clone();
        builder = builder.on_run(move |rt: AdapterRuntime<()>| {
            let state = Arc::clone(&run_state);
            let group_path = run_path.clone();
            let target = target.clone();
            async move { observe(rt, state, kind, group_path, target).await }
        });
    }

    if kind.is_commandable() {
        let switch_state = Arc::clone(&state);
        let switch_path = group_path.clone();
        let switch_fanout = Arc::clone(&fanout);
        builder =
            builder.on_request_json(
                cfg.path.as_str(),
                SchemaPattern::Exact(sdk_schemas::switch()),
                move |req: RequestContext<()>| {
                    let state = Arc::clone(&switch_state);
                    let group_path = switch_path.clone();
                    let fanout = Arc::clone(&switch_fanout);
                    async move {
                        handle_command(req, state, group_path, CommandKind::Switch, fanout).await
                    }
                },
            )?;

        if kind == GroupKind::Light {
            let level_state = Arc::clone(&state);
            let level_path = group_path.clone();
            let level_fanout = Arc::clone(&fanout);
            builder = builder.on_request_json(
                cfg.path.as_str(),
                SchemaPattern::Exact(sdk_schemas::brightness()),
                move |req: RequestContext<()>| {
                    let state = Arc::clone(&level_state);
                    let group_path = level_path.clone();
                    let fanout = Arc::clone(&level_fanout);
                    async move {
                        handle_command(req, state, group_path, CommandKind::Brightness, fanout)
                            .await
                    }
                },
            )?;
        }
    }

    Ok(builder)
}

/// Registers one virtual group on `builder` with its own fan-out concurrency limiter.
///
/// This is [`install_with_limiter`] with a fresh limiter of [`MAX_FANOUT_CONCURRENCY`]
/// permits. It bounds a single fan-out but *not* the adapter as a whole; an adapter that
/// installs several groups should build one [`Semaphore`] and call [`install_with_limiter`]
/// for every group with it.
///
/// # Errors
///
/// Returns [`SdkError`](totem_adapter_sdk::SdkError) when a configured path is unusable, the
/// member list exceeds [`MAX_GROUP_MEMBERS`], or the SDK rejects a mount, grant or route.
pub fn install(builder: AdapterAppBuilder, cfg: &GroupConfig) -> SdkResult<AdapterAppBuilder> {
    install_with_limiter(
        builder,
        cfg,
        Arc::new(Semaphore::new(MAX_FANOUT_CONCURRENCY.max(1))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn path(raw: &str) -> Path {
        Path::new(raw).unwrap()
    }

    fn member(raw: &str, state: SchemaName, level: Option<SchemaName>) -> MemberState {
        MemberState::new(path(raw), state, level, true)
    }

    /// A member this group may observe but must never command.
    fn read_only_member(raw: &str, state: SchemaName, level: Option<SchemaName>) -> MemberState {
        MemberState::new(path(raw), state, level, false)
    }

    fn switch_member(raw: &str, on: Option<bool>) -> MemberState {
        let mut state = member(raw, sdk_schemas::switch(), None);
        state.on = on;
        state
    }

    fn group(members: Vec<GroupMember>) -> GroupConfig {
        GroupConfig::new("/helpers/living", "Living", GroupKind::Switch, members)
    }

    #[test]
    fn state_field_covers_every_supported_schema() {
        assert_eq!(state_field(&sdk_schemas::switch()), Some("on"));
        assert_eq!(state_field(&sdk_schemas::occupancy()), Some("occupied"));
        assert_eq!(state_field(&schemas::group_light()), Some("any_on"));
        assert_eq!(state_field(&schemas::group_switch()), Some("any_on"));
        assert_eq!(state_field(&schemas::group_binary_sensor()), Some("any_on"));
        assert_eq!(state_field(&sdk_schemas::brightness()), None);
        assert_eq!(state_field(&sdk_schemas::temperature()), None);
    }

    #[test]
    fn level_field_covers_every_supported_schema() {
        assert_eq!(level_field(&sdk_schemas::brightness()), Some("level"));
        assert_eq!(level_field(&schemas::group_light()), Some("brightness"));
        assert_eq!(level_field(&sdk_schemas::switch()), None);
        assert_eq!(level_field(&schemas::group_switch()), None);
        assert_eq!(level_field(&sdk_schemas::occupancy()), None);
    }

    #[test]
    fn read_bool_rejects_missing_and_wrong_types() {
        assert_eq!(read_bool(&json!({ "on": true }), "on"), Some(true));
        assert_eq!(read_bool(&json!({ "on": false }), "on"), Some(false));
        assert_eq!(read_bool(&json!({ "on": "yes" }), "on"), None);
        assert_eq!(read_bool(&json!({ "on": 1 }), "on"), None);
        assert_eq!(read_bool(&json!({}), "on"), None);
        assert_eq!(read_bool(&json!([true]), "on"), None);
    }

    #[test]
    fn read_level_clamps_and_rejects() {
        assert_eq!(read_level(&json!({ "level": 0.5 }), "level"), Some(0.5));
        assert_eq!(read_level(&json!({ "level": 1.5 }), "level"), Some(1.0));
        assert_eq!(read_level(&json!({ "level": -0.25 }), "level"), Some(0.0));
        assert_eq!(read_level(&json!({ "level": 0 }), "level"), Some(0.0));
        assert_eq!(read_level(&json!({ "level": "bright" }), "level"), None);
        assert_eq!(read_level(&json!({}), "level"), None);
        // JSON cannot carry NaN or infinity: they arrive as null and read as unknown.
        assert_eq!(read_level(&Value::from(f64::NAN), "level"), None);
        assert_eq!(read_level(&Value::from(f64::INFINITY), "level"), None);
    }

    #[test]
    fn aggregate_of_all_unknown_members() {
        let members = vec![
            switch_member("/home/outside/a", None),
            switch_member("/home/outside/b", None),
        ];
        let aggregate = aggregate(&members);
        assert_eq!(aggregate.member_count, 2);
        assert_eq!(aggregate.on_count, 0);
        assert_eq!(aggregate.unknown_count, 2);
        assert!(!aggregate.any_on);
        assert!(!aggregate.all_on);
    }

    #[test]
    fn aggregate_with_one_member_on() {
        let members = vec![
            switch_member("/home/outside/a", Some(true)),
            switch_member("/home/outside/b", Some(false)),
        ];
        let aggregate = aggregate(&members);
        assert!(aggregate.any_on);
        assert!(!aggregate.all_on);
        assert_eq!(aggregate.on_count, 1);
        assert_eq!(aggregate.unknown_count, 0);
    }

    #[test]
    fn aggregate_all_on_requires_every_member_known_and_on() {
        let all_on = vec![
            switch_member("/home/outside/a", Some(true)),
            switch_member("/home/outside/b", Some(true)),
        ];
        assert!(aggregate(&all_on).all_on);

        let one_unknown = vec![
            switch_member("/home/outside/a", Some(true)),
            switch_member("/home/outside/b", None),
        ];
        let aggregate = aggregate(&one_unknown);
        assert!(aggregate.any_on);
        assert!(!aggregate.all_on);
        assert_eq!(aggregate.unknown_count, 1);
    }

    #[test]
    fn mean_level_averages_known_levels_only() {
        let mut first = member(
            "/home/outside/a",
            sdk_schemas::switch(),
            Some(sdk_schemas::brightness()),
        );
        first.level = Some(0.2);
        let mut second = member(
            "/home/outside/b",
            sdk_schemas::switch(),
            Some(sdk_schemas::brightness()),
        );
        second.level = Some(0.8);
        let third = member(
            "/home/outside/c",
            sdk_schemas::switch(),
            Some(sdk_schemas::brightness()),
        );

        assert_eq!(mean_level(&[first, second, third]), Some(0.5));
    }

    #[test]
    fn mean_level_is_none_without_any_known_level() {
        let members = vec![
            member(
                "/home/outside/a",
                sdk_schemas::switch(),
                Some(sdk_schemas::brightness()),
            ),
            switch_member("/home/outside/b", Some(true)),
        ];
        assert_eq!(mean_level(&members), None);
        assert_eq!(mean_level(&[]), None);
    }

    #[test]
    fn mean_level_falls_back_to_none_for_non_finite_input() {
        let mut broken = member(
            "/home/outside/a",
            sdk_schemas::switch(),
            Some(sdk_schemas::brightness()),
        );
        broken.level = Some(f64::NAN);
        assert_eq!(mean_level(&[broken]), None);
    }

    #[test]
    fn snapshot_payload_matches_the_kind() {
        let members = vec![switch_member("/home/outside/a", Some(true))];
        let light = snapshot_payload(GroupKind::Light, &members).unwrap();
        assert_eq!(light["any_on"], Value::Bool(true));
        assert_eq!(light["member_count"], Value::from(1_usize));
        assert!(light.get("brightness").is_none());

        let switch = snapshot_payload(GroupKind::Switch, &members).unwrap();
        assert!(switch.get("brightness").is_none());

        let sensor = snapshot_payload(GroupKind::BinarySensor, &members).unwrap();
        assert_eq!(sensor["on_count"], Value::from(1_usize));
    }

    #[test]
    fn next_payload_only_returns_a_changed_snapshot() {
        let mut state = GroupState {
            members: vec![switch_member("/home/outside/a", Some(true))],
            last_emitted: None,
            last_switch: None,
        };
        let first = next_payload(&state, GroupKind::Switch).expect("the first snapshot is new");
        // Nothing is recorded until the emit succeeded, so an un-emitted snapshot is still
        // returned.
        assert!(next_payload(&state, GroupKind::Switch).is_some());
        mark_emitted(&mut state, first);
        assert!(next_payload(&state, GroupKind::Switch).is_none());

        state.members[0].on = Some(false);
        let changed = next_payload(&state, GroupKind::Switch).unwrap();
        assert_eq!(changed["any_on"], Value::Bool(false));
    }

    #[test]
    fn apply_fact_updates_state_level_and_thing_id() {
        let mut state = GroupState {
            members: vec![member(
                "/home/outside/a",
                sdk_schemas::switch(),
                Some(sdk_schemas::brightness()),
            )],
            last_emitted: None,
            last_switch: None,
        };
        let thing_id = ThingId::mint();

        let switch_target = ObserverTarget {
            path: path("/home/outside/a"),
            schema: sdk_schemas::switch(),
        };
        let mut event = Event::fact(
            thing_id,
            path("/home/outside/a"),
            sdk_schemas::switch(),
            json!({ "on": true }),
            PrincipalId::root(),
            Origin::Adapter,
        );
        apply_fact(&mut state, &switch_target, &event);
        assert_eq!(state.members[0].on, Some(true));
        assert_eq!(state.members[0].thing_id, Some(thing_id));

        let level_target = ObserverTarget {
            path: path("/home/outside/a"),
            schema: sdk_schemas::brightness(),
        };
        event.schema = sdk_schemas::brightness();
        event.payload = json!({ "level": 2.0 });
        apply_fact(&mut state, &level_target, &event);
        assert_eq!(state.members[0].level, Some(1.0));

        // A Fact without the expected field degrades the member to unknown.
        event.payload = json!({ "unexpected": true });
        apply_fact(&mut state, &level_target, &event);
        assert_eq!(state.members[0].level, None);
    }

    #[test]
    fn apply_fact_handles_a_schema_that_carries_both_state_and_level() {
        let mut state = GroupState {
            members: vec![member(
                "/helpers/inner",
                schemas::group_light(),
                Some(schemas::group_light()),
            )],
            last_emitted: None,
            last_switch: None,
        };
        let target = ObserverTarget {
            path: path("/helpers/inner"),
            schema: schemas::group_light(),
        };
        let event = Event::fact(
            ThingId::mint(),
            path("/helpers/inner"),
            schemas::group_light(),
            json!({ "any_on": true, "brightness": 0.25 }),
            PrincipalId::root(),
            Origin::Adapter,
        );
        apply_fact(&mut state, &target, &event);
        assert_eq!(state.members[0].on, Some(true));
        assert_eq!(state.members[0].level, Some(0.25));
    }

    #[test]
    fn observer_targets_deduplicate_state_and_level_pairs() {
        let members = vec![
            member(
                "/helpers/inner",
                schemas::group_light(),
                Some(schemas::group_light()),
            ),
            member(
                "/home/outside/a",
                sdk_schemas::switch(),
                Some(sdk_schemas::brightness()),
            ),
        ];
        let targets = observer_targets(&members);
        assert_eq!(targets.len(), 3);
    }

    #[test]
    fn binary_sensor_groups_ignore_a_configured_level_schema() {
        let member_cfg = GroupMember::light("/home/downstairs/motion");
        assert!(effective_level_schema(GroupKind::BinarySensor, &member_cfg).is_none());
        assert!(effective_level_schema(GroupKind::Light, &member_cfg).is_some());
    }

    #[test]
    fn fanout_plan_skips_the_groups_own_path() {
        let members = vec![
            switch_member("/helpers/living", Some(true)),
            switch_member("/home/outside/a", None),
        ];
        let (targets, skipped) =
            fanout_plan(&members, &path("/helpers/living"), CommandKind::Switch);
        assert_eq!(targets, vec![1]);
        assert_eq!(skipped, vec![(0, SKIPPED_SELF)]);
        // The group can never hold a grant or an error route on its own path.
        assert!(
            commandable_paths(&members, &path("/helpers/living"), GroupKind::Switch)
                .iter()
                .all(|candidate| candidate.as_str() != "/helpers/living")
        );
    }

    #[test]
    fn a_read_only_member_is_never_granted_or_commanded() {
        let members = vec![
            // A commandable light member.
            member(
                "/home/outside/a",
                sdk_schemas::switch(),
                Some(sdk_schemas::brightness()),
            ),
            // A leaf reached through a read-only group: commandable by schema, but the group
            // must not actuate it.
            read_only_member(
                "/home/outside/b",
                sdk_schemas::switch(),
                Some(sdk_schemas::brightness()),
            ),
        ];
        let group_path = path("/helpers/living");

        for command in [CommandKind::Switch, CommandKind::Brightness] {
            let (targets, skipped) = fanout_plan(&members, &group_path, command);
            assert_eq!(targets, vec![0], "{command:?}");
            assert_eq!(skipped, vec![(1, SKIPPED_READ_ONLY)], "{command:?}");
            assert_eq!(
                command_target_paths(&members, &group_path, command),
                vec![path("/home/outside/a")],
                "{command:?}: a read-only leaf must never be granted a Request"
            );
        }

        // The `adapter.error@1` route is asked only for paths that can receive a command.
        assert_eq!(
            commandable_paths(&members, &group_path, GroupKind::Light),
            vec![path("/home/outside/a")]
        );
    }

    #[test]
    fn the_error_route_is_asked_only_for_commandable_paths() {
        let members = vec![
            // A pure sensor: observed, never commanded, so never worth an error route.
            member("/home/downstairs/motion", sdk_schemas::occupancy(), None),
            // A read-only leaf.
            read_only_member("/home/outside/ro", sdk_schemas::switch(), None),
            // A commandable light.
            member(
                "/home/outside/lamp",
                sdk_schemas::switch(),
                Some(sdk_schemas::brightness()),
            ),
            // A commandable switch with no level.
            switch_member("/home/outside/plug", None),
        ];
        let group_path = path("/helpers/living");

        assert_eq!(
            commandable_paths(&members, &group_path, GroupKind::Light),
            vec![path("/home/outside/lamp"), path("/home/outside/plug")]
        );
        // A switch group never fans `brightness@1` out, so only `switch@1` targets count.
        assert_eq!(
            commandable_paths(&members, &group_path, GroupKind::Switch),
            vec![path("/home/outside/lamp"), path("/home/outside/plug")]
        );
    }

    #[test]
    fn fanout_plan_skips_a_member_that_cannot_answer_the_command() {
        let members = vec![
            // A pure sensor: observed, but never commandable.
            member("/home/downstairs/motion", sdk_schemas::occupancy(), None),
            // A read-only group member: also not commandable.
            member("/helpers/sensors", schemas::group_binary_sensor(), None),
            switch_member("/home/outside/a", None),
        ];
        let group_path = path("/helpers/living");

        let (targets, skipped) = fanout_plan(&members, &group_path, CommandKind::Switch);
        assert_eq!(targets, vec![2]);
        assert_eq!(
            skipped,
            vec![(0, SKIPPED_NOT_COMMANDABLE), (1, SKIPPED_NOT_COMMANDABLE)]
        );

        // Only the commandable member path is ever granted a `switch@1` Request.
        assert_eq!(
            command_target_paths(&members, &group_path, CommandKind::Switch),
            vec![path("/home/outside/a")]
        );
    }

    #[test]
    fn brightness_fan_out_only_targets_members_with_a_level_schema() {
        let members = vec![
            member(
                "/home/outside/lamp",
                sdk_schemas::switch(),
                Some(sdk_schemas::brightness()),
            ),
            switch_member("/home/outside/plug", None),
        ];
        let group_path = path("/helpers/living");

        let (targets, skipped) = fanout_plan(&members, &group_path, CommandKind::Brightness);
        assert_eq!(targets, vec![0]);
        assert_eq!(skipped, vec![(1, SKIPPED_NO_LEVEL)]);
        assert_eq!(
            command_target_paths(&members, &group_path, CommandKind::Brightness),
            vec![path("/home/outside/lamp")]
        );

        // The same plug is still a legal `switch@1` target.
        let (targets, skipped) = fanout_plan(&members, &group_path, CommandKind::Switch);
        assert_eq!(targets, vec![0, 1]);
        assert!(skipped.is_empty());
    }

    #[test]
    fn fanout_deadline_is_bounded_and_never_zero() {
        let parent = Event::request(
            ThingId::mint(),
            path("/helpers/living"),
            sdk_schemas::switch(),
            json!({ "on": true }),
            100,
            PrincipalId::root(),
            Origin::Adapter,
        );
        assert_eq!(fanout_deadline_ms(&parent), 100);

        let generous = Event::request(
            ThingId::mint(),
            path("/helpers/living"),
            sdk_schemas::switch(),
            json!({ "on": true }),
            MAX_FANOUT_DEADLINE_MS * 10,
            PrincipalId::root(),
            Origin::Adapter,
        );
        assert_eq!(fanout_deadline_ms(&generous), MAX_FANOUT_DEADLINE_MS);

        let zero = Event::request(
            ThingId::mint(),
            path("/helpers/living"),
            sdk_schemas::switch(),
            json!({ "on": true }),
            0,
            PrincipalId::root(),
            Origin::Adapter,
        );
        assert_eq!(fanout_deadline_ms(&zero), MAX_FANOUT_DEADLINE_MS);
    }

    #[test]
    fn member_deadline_reserves_a_safety_margin_and_is_never_zero() {
        // At the fan-out cap the percentage margin dominates the absolute one, so the reserved
        // margin is 20% of the budget whatever the cap is configured to.
        let percent_margin =
            (MAX_FANOUT_DEADLINE_MS / 100).saturating_mul(FANOUT_SAFETY_MARGIN_PERCENT);
        assert!(percent_margin > FANOUT_SAFETY_MARGIN_MS);
        assert_eq!(
            member_deadline_ms(MAX_FANOUT_DEADLINE_MS),
            MAX_FANOUT_DEADLINE_MS - percent_margin
        );
        // Below 500 ms the absolute 100 ms margin dominates.
        assert_eq!(member_deadline_ms(400), 300);
        // A budget at or below the margin still yields a deadline the bus will accept.
        assert_eq!(member_deadline_ms(100), 1);
        assert_eq!(member_deadline_ms(1), 1);
        assert_eq!(member_deadline_ms(0), 1);
    }

    #[test]
    fn brightness_request_normalises_negative_zero() {
        let forwarded = validate_brightness_request(&json!({ "level": -0.0 })).unwrap();
        assert_eq!(forwarded["level"], Value::from(0.0));
        assert!(
            forwarded["level"]
                .as_f64()
                .is_some_and(|level| level.is_sign_positive()),
            "a forwarded level must never be negative zero: {forwarded}"
        );
        // The stored side normalises too, so the retained group Fact cannot carry `-0.0`.
        let read = read_level(&json!({ "level": -0.0 }), "level").unwrap();
        assert!(read.is_sign_positive(), "{read}");
    }

    #[test]
    fn switch_request_validation_requires_a_boolean() {
        assert!(validate_switch_request(&json!({ "on": true })).is_ok());
        assert!(validate_switch_request(&json!({ "on": false })).is_ok());
        assert!(matches!(
            validate_switch_request(&json!({ "on": "true" })).unwrap_err(),
            HelpersError::Invalid(_)
        ));
        assert!(matches!(
            validate_switch_request(&json!({})).unwrap_err(),
            HelpersError::Invalid(_)
        ));
    }

    #[test]
    fn brightness_request_validation_bounds_the_level() {
        assert_eq!(
            validate_brightness_request(&json!({ "level": 0.5 })).unwrap()["level"],
            Value::from(0.5)
        );
        assert!(matches!(
            validate_brightness_request(&json!({ "level": 1.5 })).unwrap_err(),
            HelpersError::OutOfRange { .. }
        ));
        assert!(matches!(
            validate_brightness_request(&json!({ "level": -0.1 })).unwrap_err(),
            HelpersError::OutOfRange { .. }
        ));
        assert!(matches!(
            validate_brightness_request(&json!({ "level": "half" })).unwrap_err(),
            HelpersError::Invalid(_)
        ));
        assert!(matches!(
            validate_brightness_request(&Value::from(f64::NAN)).unwrap_err(),
            HelpersError::Invalid(_)
        ));
    }

    #[test]
    fn fanout_summary_counts_and_orders_results() {
        let outcomes = vec![
            MemberOutcome::failed("/home/outside/b", "denied: no grant"),
            MemberOutcome::delivered("/home/outside/a"),
            MemberOutcome::skipped("/helpers/living", SKIPPED_SELF),
        ];
        let summary = fanout_summary("/helpers/living", &sdk_schemas::switch(), outcomes);

        assert_eq!(summary["ok"], Value::Bool(false));
        assert_eq!(
            summary["group"],
            Value::String("/helpers/living".to_owned())
        );
        assert_eq!(summary["schema"], Value::String("switch@1".to_owned()));
        assert_eq!(summary["member_count"], Value::from(3_usize));
        assert_eq!(summary["delivered"], Value::from(1_usize));
        assert_eq!(summary["failed"], Value::from(1_usize));
        assert_eq!(summary["skipped"], Value::from(1_usize));

        let results = summary["results"].as_array().unwrap();
        assert_eq!(
            results[0]["path"],
            Value::String("/helpers/living".to_owned())
        );
        assert_eq!(
            results[1]["path"],
            Value::String("/home/outside/a".to_owned())
        );
        assert_eq!(results[1]["ok"], Value::Bool(true));
        assert_eq!(
            results[2]["path"],
            Value::String("/home/outside/b".to_owned())
        );
        assert_eq!(results[2]["ok"], Value::Bool(false));
        assert_eq!(
            results[2]["error"],
            Value::String("denied: no grant".to_owned())
        );
    }

    #[test]
    fn fanout_summary_is_ok_when_every_member_was_delivered() {
        let outcomes = vec![
            MemberOutcome::delivered("/home/outside/a"),
            MemberOutcome::delivered("/home/outside/b"),
        ];
        let summary = fanout_summary("/helpers/living", &sdk_schemas::switch(), outcomes);
        assert_eq!(summary["ok"], Value::Bool(true));
    }

    #[test]
    fn classify_reply_reports_rejections_and_odd_kinds() {
        let response = Event::fact(
            ThingId::mint(),
            path("/home/outside/a"),
            sdk_schemas::switch(),
            json!({}),
            PrincipalId::root(),
            Origin::Adapter,
        );
        assert!(classify_reply(&response).is_err());

        let mut answered = response.clone();
        answered.kind = EventKind::Response {
            correlation_id: CorrelationId::mint(),
        };
        assert!(classify_reply(&answered).is_ok());

        let mut rejected = response.clone();
        rejected.kind = EventKind::Rejection {
            correlation_id: CorrelationId::mint(),
            reason: RejectionReason::Timeout,
        };
        assert_eq!(
            classify_reply(&rejected).unwrap_err(),
            "member request timed out"
        );
    }

    #[test]
    fn classify_reply_treats_an_adapter_error_response_as_a_failure() {
        let response = Event::fact(
            ThingId::mint(),
            path("/home/outside/a"),
            sdk_schemas::adapter_error(),
            json!({ "ok": false, "code": "not_ready", "message": "device is busy" }),
            PrincipalId::root(),
            Origin::Adapter,
        );
        let mut answered = response.clone();
        answered.kind = EventKind::Response {
            correlation_id: CorrelationId::mint(),
        };
        let error = classify_reply(&answered).unwrap_err();
        assert!(error.contains("not_ready"), "{error}");
        assert!(error.contains("device is busy"), "{error}");

        // An untrusted error string is still bounded by `short`.
        let mut verbose = answered.clone();
        verbose.payload = json!({ "ok": false, "code": "x", "message": "y".repeat(500) });
        let bounded =
            MemberOutcome::failed("/home/outside/a", &classify_reply(&verbose).unwrap_err());
        match bounded.kind {
            MemberOutcomeKind::Failed(text) => {
                assert!(text.chars().count() <= MAX_ERROR_LEN + 1, "{text}");
            }
            other => panic!("expected a failure, got {other:?}"),
        }

        // A non-error schema whose payload says `ok: false` is a failure too.
        let mut lying = answered.clone();
        lying.schema = sdk_schemas::switch();
        assert!(classify_reply(&lying).is_err());

        // ...and a plain success payload stays a success.
        let mut fine = answered;
        fine.schema = sdk_schemas::switch();
        fine.payload = json!({ "on": true });
        assert!(classify_reply(&fine).is_ok());
    }

    #[test]
    fn fanout_request_grant_carries_the_confused_deputy_constraints() {
        let grant = fanout_request_grant(&path("/home/outside/a"), sdk_schemas::switch())
            .expect("a member path is a valid glob");
        assert_eq!(grant.action, BusAction::Request);
        assert_eq!(grant.effect, GrantEffect::Allow);
        assert!(grant.constraints.deny_tainted_llm);
        assert_eq!(grant.constraints.max_hops, Some(MAX_FANOUT_HOPS));
        assert_eq!(grant.schema, SchemaPattern::Exact(sdk_schemas::switch()));
        assert!(
            matches!(&grant.target, GrantTarget::PathGlob(glob) if glob.matches(&path("/home/outside/a"))),
            "{:?}",
            grant.target
        );
        assert!(
            !matches!(&grant.target, GrantTarget::PathGlob(glob) if glob.matches(&path("/home/outside/b"))),
            "a fan-out grant must never reach a path that was not configured"
        );
    }

    #[test]
    fn expand_nested_groups_leaves_a_flat_group_unchanged() {
        let flat = GroupConfig::new(
            "/helpers/living",
            "Living",
            GroupKind::Light,
            vec![
                GroupMember::light("/home/outside/a"),
                GroupMember::light("/home/outside/b"),
            ],
        );
        let expanded = expand_nested_groups(std::slice::from_ref(&flat)).unwrap();
        assert_eq!(expanded.len(), 1);
        assert_eq!(expanded[0].path, flat.path);
        assert_eq!(expanded[0].name, flat.name);
        assert_eq!(expanded[0].kind, flat.kind);
        assert_eq!(expanded[0].members.len(), 2);
        assert_eq!(expanded[0].members[0].path, "/home/outside/a");
        assert_eq!(
            expanded[0].members[0].level_schema,
            Some(sdk_schemas::brightness())
        );
    }

    #[test]
    fn expand_nested_groups_flattens_one_level_of_nesting() {
        let inner = GroupConfig::new(
            "/helpers/inner",
            "Inner",
            GroupKind::Light,
            vec![GroupMember::light("/home/outside/a")],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![GroupMember::light_group("/helpers/inner")],
        );
        let expanded = expand_nested_groups(&[outer, inner]).unwrap();
        assert_eq!(expanded.len(), 2);
        assert_eq!(expanded[0].path, "/helpers/outer");
        assert_eq!(expanded[0].members.len(), 1);
        // The leaf keeps its OWN schemas, never the inner group's.
        assert_eq!(expanded[0].members[0].path, "/home/outside/a");
        assert_eq!(
            expanded[0].members[0].state_schema,
            sdk_schemas::switch(),
            "a leaf must keep its own state schema"
        );
        assert_eq!(
            expanded[0].members[0].level_schema,
            Some(sdk_schemas::brightness())
        );
    }

    #[test]
    fn expand_nested_groups_flattens_two_levels_and_dedupes() {
        let leaf_group = GroupConfig::new(
            "/helpers/leaf",
            "Leaf",
            GroupKind::Light,
            vec![GroupMember::light("/home/outside/a")],
        );
        let middle = GroupConfig::new(
            "/helpers/middle",
            "Middle",
            GroupKind::Light,
            vec![
                GroupMember::light_group("/helpers/leaf"),
                GroupMember::light("/home/outside/b"),
            ],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![
                GroupMember::light_group("/helpers/middle"),
                // The same leaf reached twice, and once directly: one entry survives.
                GroupMember::light_group("/helpers/leaf"),
                GroupMember::light("/home/outside/a"),
            ],
        );
        let expanded = expand_nested_groups(&[outer, middle, leaf_group]).unwrap();
        let paths: Vec<&str> = expanded[0]
            .members
            .iter()
            .map(|member| member.path.as_str())
            .collect();
        assert_eq!(paths, vec!["/home/outside/a", "/home/outside/b"]);
    }

    #[test]
    fn expand_nested_groups_rejects_a_cycle() {
        let a = GroupConfig::new(
            "/helpers/a",
            "A",
            GroupKind::Light,
            vec![GroupMember::light_group("/helpers/b")],
        );
        let b = GroupConfig::new(
            "/helpers/b",
            "B",
            GroupKind::Light,
            vec![GroupMember::light_group("/helpers/a")],
        );
        let err = expand_nested_groups(&[a, b]).unwrap_err();
        assert!(matches!(err, HelpersError::GroupCycle(_)), "{err:?}");

        let itself = GroupConfig::new(
            "/helpers/loop",
            "Loop",
            GroupKind::Light,
            vec![GroupMember::light_group("/helpers/loop")],
        );
        assert!(matches!(
            expand_nested_groups(&[itself]).unwrap_err(),
            HelpersError::GroupCycle(_)
        ));
    }

    #[test]
    fn expand_nested_groups_rejects_a_chain_deeper_than_the_cap() {
        // 10 groups in a chain: deeper than MAX_GROUP_NESTING_DEPTH.
        let mut groups: Vec<GroupConfig> = (0..10)
            .map(|index| {
                GroupConfig::new(
                    format!("/helpers/g{index}"),
                    format!("G{index}"),
                    GroupKind::Light,
                    vec![GroupMember::light_group(format!("/helpers/g{}", index + 1))],
                )
            })
            .collect();
        groups.push(GroupConfig::new(
            "/helpers/g10",
            "G10",
            GroupKind::Light,
            vec![GroupMember::light("/home/outside/a")],
        ));
        assert!(matches!(
            expand_nested_groups(&groups).unwrap_err(),
            HelpersError::GroupCycle(_)
        ));
    }

    #[test]
    fn expand_nested_groups_rejects_an_expansion_over_the_member_cap() {
        // Each inner group is legal on its own; together they expand past the cap.
        let inner_count = MAX_GROUP_MEMBERS + 1;
        let inners: Vec<GroupConfig> = (0..inner_count)
            .map(|index| {
                GroupConfig::new(
                    format!("/helpers/inner_{index}"),
                    format!("Inner {index}"),
                    GroupKind::Light,
                    vec![GroupMember::light(format!("/home/outside/lamp_{index}"))],
                )
            })
            .collect();
        let mut all = inners.clone();
        all.push(GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            inners
                .iter()
                .map(|inner| GroupMember::light_group(inner.path.clone()))
                .collect(),
        ));
        let err = expand_nested_groups(&all).unwrap_err();
        match err {
            HelpersError::TooMany { what, actual, max } => {
                assert_eq!(what, "expanded group members");
                assert_eq!(max, MAX_GROUP_MEMBERS);
                assert_eq!(actual, MAX_GROUP_MEMBERS + 1);
            }
            other => panic!("expected TooMany, got {other:?}"),
        }
    }

    #[test]
    fn short_truncates_on_a_character_boundary() {
        let long = "é".repeat(MAX_ERROR_LEN + 10);
        let truncated = short(&long);
        assert_eq!(truncated.chars().count(), MAX_ERROR_LEN + 1);
        assert!(truncated.ends_with('…'));
        assert_eq!(short("fine"), "fine");
    }

    #[test]
    fn member_validation_rejects_unsupported_schemas() {
        let bad_state = GroupMember::new("/home/outside/a", sdk_schemas::temperature());
        assert!(matches!(
            bad_state.validate().unwrap_err(),
            HelpersError::UnsupportedSource(_)
        ));

        let bad_level =
            GroupMember::switch("/home/outside/a").with_level_schema(sdk_schemas::humidity());
        assert!(matches!(
            bad_level.validate().unwrap_err(),
            HelpersError::UnsupportedSource(_)
        ));

        let bad_path = GroupMember::switch("relative/path");
        assert!(matches!(
            bad_path.validate().unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));

        assert!(GroupMember::light("/home/outside/a").validate().is_ok());
        assert!(GroupMember::occupancy("/home/downstairs/motion")
            .validate()
            .is_ok());
        assert!(GroupMember::light_group("/helpers/inner")
            .validate()
            .is_ok());
    }

    #[test]
    fn group_validation_rejects_structural_problems() {
        assert!(matches!(
            group(Vec::new()).validate().unwrap_err(),
            HelpersError::Config(_)
        ));

        let too_many = (0..=MAX_GROUP_MEMBERS)
            .map(|index| GroupMember::switch(format!("/home/outside/m{index}")))
            .collect::<Vec<_>>();
        assert!(matches!(
            group(too_many).validate().unwrap_err(),
            HelpersError::TooMany { .. }
        ));

        let duplicate = vec![
            GroupMember::switch("/home/outside/a"),
            GroupMember::switch("/home/outside/a"),
        ];
        assert!(matches!(
            group(duplicate).validate().unwrap_err(),
            HelpersError::Config(_)
        ));

        let itself = vec![GroupMember::switch("/helpers/living")];
        assert!(matches!(
            group(itself).validate().unwrap_err(),
            HelpersError::GroupCycle(_)
        ));
    }

    #[test]
    fn group_validation_rejects_bad_names_and_paths() {
        let bad_name = GroupConfig::new(
            "/helpers/living",
            "  ",
            GroupKind::Switch,
            vec![GroupMember::switch("/home/outside/a")],
        );
        assert!(matches!(
            bad_name.validate().unwrap_err(),
            HelpersError::InvalidName(_)
        ));

        let bad_path = GroupConfig::new(
            "helpers/living",
            "Living",
            GroupKind::Switch,
            vec![GroupMember::switch("/home/outside/a")],
        );
        assert!(matches!(
            bad_path.validate().unwrap_err(),
            HelpersError::InvalidPath { .. }
        ));
    }

    #[test]
    fn a_valid_group_passes_validation_for_every_kind() {
        for kind in [GroupKind::Light, GroupKind::Switch, GroupKind::BinarySensor] {
            let cfg = GroupConfig::new(
                "/helpers/all_lights",
                "All Lights",
                kind,
                vec![
                    GroupMember::light("/home/outside/lamp"),
                    GroupMember::switch_group("/helpers/inner"),
                ],
            );
            assert!(cfg.validate().is_ok(), "{kind:?}");
        }
    }

    // -----------------------------------------------------------------------
    // Expansion: one leaf per path, and read-only propagation
    // -----------------------------------------------------------------------

    #[test]
    fn expand_nested_groups_merges_two_declarations_for_one_path() {
        // The same Thing is declared `switch` inside one inner group and `light` inside
        // another, and the outer group reaches it through both. Only one leaf may survive.
        let as_switch = GroupConfig::new(
            "/helpers/inner_switch",
            "Inner Switch",
            GroupKind::Switch,
            vec![GroupMember::switch("/home/outside/a")],
        );
        let as_light = GroupConfig::new(
            "/helpers/inner_light",
            "Inner Light",
            GroupKind::Light,
            vec![GroupMember::light("/home/outside/a")],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![
                GroupMember::switch_group("/helpers/inner_switch"),
                GroupMember::light_group("/helpers/inner_light"),
            ],
        );

        let expanded = expand_nested_groups(&[outer, as_switch, as_light]).unwrap();
        let members = &expanded[0].members;
        assert_eq!(members.len(), 1, "one leaf per path: {members:?}");
        assert_eq!(members[0].path, "/home/outside/a");
        // The first declaration wins on the state schema...
        assert_eq!(members[0].state_schema, sdk_schemas::switch());
        // ...but the level schema of the later `light` declaration is never lost.
        assert_eq!(members[0].level_schema, Some(sdk_schemas::brightness()));
        assert!(members[0].commandable);

        // A duplicate path must never survive expansion, so the expanded config validates.
        assert!(expanded[0].validate().is_ok());
    }

    #[test]
    fn expand_nested_groups_merges_a_direct_and_a_nested_declaration() {
        let inner = GroupConfig::new(
            "/helpers/inner",
            "Inner",
            GroupKind::Light,
            vec![GroupMember::light("/home/outside/a")],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![
                // Seen first directly, as a plain switch: no level schema on this one.
                GroupMember::switch("/home/outside/a"),
                GroupMember::light_group("/helpers/inner"),
            ],
        );

        let expanded = expand_nested_groups(&[outer, inner]).unwrap();
        let members = &expanded[0].members;
        assert_eq!(members.len(), 1, "one leaf per path: {members:?}");
        assert_eq!(members[0].path, "/home/outside/a");
        assert_eq!(members[0].state_schema, sdk_schemas::switch());
        assert_eq!(
            members[0].level_schema,
            Some(sdk_schemas::brightness()),
            "a later declaration's level schema must survive the merge"
        );
    }

    #[test]
    fn expand_nested_groups_marks_leaves_of_a_binary_sensor_group_read_only() {
        // The inner group is read-only. Flattening must not turn its leaves into commandable
        // targets of the commandable outer group.
        let sensors = GroupConfig::new(
            "/helpers/sensors",
            "Sensors",
            GroupKind::BinarySensor,
            vec![
                // Declared as a light: commandable by schema, and it must stay observed with
                // its level, but the outer group must never actuate it.
                GroupMember::light("/home/outside/a"),
            ],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![
                GroupMember::binary_sensor_group("/helpers/sensors"),
                GroupMember::light("/home/outside/b"),
            ],
        );

        let expanded = expand_nested_groups(&[outer, sensors]).unwrap();
        let members = &expanded[0].members;
        assert_eq!(members.len(), 2, "{members:?}");
        assert_eq!(members[0].path, "/home/outside/a");
        assert!(
            !members[0].commandable,
            "a leaf reached through a binary-sensor group must be read-only"
        );
        // Its own schemas are untouched, so it is still observed and still aggregates.
        assert_eq!(members[0].state_schema, sdk_schemas::switch());
        assert_eq!(members[0].level_schema, Some(sdk_schemas::brightness()));

        assert_eq!(members[1].path, "/home/outside/b");
        assert!(
            members[1].commandable,
            "a leaf reached directly stays commandable"
        );
    }

    #[test]
    fn a_leaf_also_reachable_directly_stays_commandable() {
        let sensors = GroupConfig::new(
            "/helpers/sensors",
            "Sensors",
            GroupKind::BinarySensor,
            vec![GroupMember::light("/home/outside/a")],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![
                GroupMember::binary_sensor_group("/helpers/sensors"),
                // The same Thing, declared directly as a commandable light.
                GroupMember::light("/home/outside/a"),
            ],
        );

        let expanded = expand_nested_groups(&[outer, sensors]).unwrap();
        let members = &expanded[0].members;
        assert_eq!(members.len(), 1, "one leaf per path: {members:?}");
        assert!(
            members[0].commandable,
            "a leaf also reachable directly keeps its command rights"
        );
    }

    #[test]
    fn a_read_only_declaration_survives_expansion() {
        let inner = GroupConfig::new(
            "/helpers/inner",
            "Inner",
            GroupKind::Light,
            vec![GroupMember::read_only(
                "/home/outside/a",
                sdk_schemas::switch(),
            )],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![GroupMember::light_group("/helpers/inner")],
        );

        let expanded = expand_nested_groups(&[outer, inner]).unwrap();
        assert_eq!(expanded[0].members.len(), 1);
        assert!(!expanded[0].members[0].commandable);
        // `read_only` starts commandable: true only through `new`; the constructor itself must
        // not be commandable.
        assert!(!GroupMember::read_only("/home/outside/a", sdk_schemas::switch()).commandable);
        assert!(GroupMember::new("/home/outside/a", sdk_schemas::switch()).commandable);
        assert!(GroupMember::light("/home/outside/a").commandable);
    }

    #[test]
    fn every_expanded_group_holds_one_leaf_per_path() {
        let inner = GroupConfig::new(
            "/helpers/inner",
            "Inner",
            GroupKind::Light,
            vec![
                GroupMember::light("/home/outside/a"),
                GroupMember::light("/home/outside/b"),
            ],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Light,
            vec![
                GroupMember::light_group("/helpers/inner"),
                GroupMember::switch("/home/outside/a"),
                GroupMember::switch("/home/outside/b"),
                GroupMember::light("/home/outside/a"),
            ],
        );

        let expanded = expand_nested_groups(&[outer, inner]).unwrap();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for member in &expanded[0].members {
            assert!(
                seen.insert(member.path.as_str()),
                "duplicate expanded leaf '{}'",
                member.path
            );
        }
        assert_eq!(seen.len(), 2);
        assert!(expanded[0].validate().is_ok());
    }

    // -----------------------------------------------------------------------
    // Fan-out budget and hop bound
    // -----------------------------------------------------------------------

    #[test]
    fn a_never_attempted_member_is_reported_distinctly_from_a_timeout() {
        let attempted = budget_expired_outcome("/home/outside/a", true);
        let queued = budget_expired_outcome("/home/outside/b", false);

        assert_eq!(attempted.kind, MemberOutcomeKind::NoAnswer);
        assert_eq!(
            queued.kind,
            MemberOutcomeKind::Failed(NOT_ATTEMPTED.to_owned())
        );
        assert_ne!(attempted.kind, queued.kind);

        // Both still appear exactly once in the summary, under their own bounded reason.
        let summary = fanout_summary(
            "/helpers/living",
            &sdk_schemas::switch(),
            vec![attempted, queued],
        );
        assert_eq!(summary["member_count"], Value::from(2_usize));
        assert_eq!(summary["failed"], Value::from(1_usize));
        assert_eq!(summary["no_answer"], Value::from(1_usize));
        assert_eq!(summary["delivered"], Value::from(0_usize));
        let results = summary["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["path"], Value::String("/home/outside/a".into()));
        assert_eq!(results[0]["error"], Value::String(NO_ANSWER.to_owned()));
        assert_eq!(results[0]["answered"], Value::Bool(false));
        assert_eq!(results[1]["path"], Value::String("/home/outside/b".into()));
        assert_eq!(results[1]["error"], Value::String(NOT_ATTEMPTED.to_owned()));
        assert_ne!(NOT_ATTEMPTED, NO_ANSWER);
    }

    #[test]
    fn the_fan_out_hop_bound_is_eight_and_agrees_with_the_grant() {
        assert_eq!(MAX_FANOUT_HOPS, 8);
        // The forwarded event is clamped to exactly the bound the grant permits...
        assert_eq!(clamp_fanout_hops(0), 0);
        assert_eq!(clamp_fanout_hops(3), 3);
        assert_eq!(clamp_fanout_hops(MAX_FANOUT_HOPS), MAX_FANOUT_HOPS);
        assert_eq!(clamp_fanout_hops(u8::MAX), MAX_FANOUT_HOPS);
        // ...so a fan-out can never launder a spent hop budget into a wider one.
        let grant = fanout_request_grant(&path("/home/outside/a"), sdk_schemas::switch())
            .expect("a member path is a valid glob");
        assert_eq!(grant.constraints.max_hops, Some(MAX_FANOUT_HOPS));
    }

    #[test]
    fn a_read_only_member_makes_a_nested_commandable_group_read_only() {
        let inner = GroupConfig::new(
            "/helpers/inner",
            "Inner",
            GroupKind::Switch,
            vec![GroupMember::switch("/home/outside/lamp")],
        );
        let outer = GroupConfig::new(
            "/helpers/outer",
            "Outer",
            GroupKind::Switch,
            vec![GroupMember::read_only(
                "/helpers/inner",
                crate::schemas::group_switch(),
            )],
        );

        let expanded = expand_nested_groups(&[inner, outer]).expect("expands");
        let outer_expanded = expanded
            .iter()
            .find(|g| g.path == "/helpers/outer")
            .expect("outer present");
        assert_eq!(outer_expanded.members.len(), 1);
        assert!(
            !outer_expanded.members[0].commandable,
            "a member declared read-only must make the whole nested subtree read-only"
        );
    }

    #[test]
    fn merging_prefers_the_commandable_declaration_for_command_schemas() {
        let read_only = GroupMember::read_only("/home/outside/lamp", sdk_schemas::occupancy())
            .with_level_schema(sdk_schemas::brightness());
        let commandable = GroupMember::light("/home/outside/lamp");
        let group = GroupConfig::new(
            "/helpers/g",
            "G",
            GroupKind::Light,
            vec![read_only, commandable],
        );

        let expanded = expand_nested_groups(&[group]).expect("expands");
        let member = &expanded[0].members[0];
        assert_eq!(expanded[0].members.len(), 1, "one leaf per path");
        assert!(member.commandable, "command rights are unioned");
        assert_eq!(
            member.state_schema,
            sdk_schemas::switch(),
            "a commandable declaration wins on the state schema"
        );
        assert_eq!(
            member.level_schema.as_ref(),
            Some(&sdk_schemas::brightness()),
            "the level schema is kept"
        );
    }

    #[test]
    fn a_read_only_declaration_cannot_grant_a_brightness_command() {
        let read_only = GroupMember::read_only("/home/outside/lamp", sdk_schemas::occupancy())
            .with_level_schema(sdk_schemas::brightness());
        let group = GroupConfig::new("/helpers/g", "G", GroupKind::Light, vec![read_only]);

        let expanded = expand_nested_groups(&[group]).expect("expands");
        let member = &expanded[0].members[0];
        // The level stays observable (it feeds the group's brightness mean), but a read-only
        // member can never be commanded, so no brightness@1 Request can be granted or sent.
        assert!(!member.commandable);
        assert!(
            member.level_schema.is_some(),
            "the level remains available for observation"
        );
        // `skip_reason` refuses every command for a non-commandable member, which is what both
        // the Request grants and the fan-out plan consult.
        let state = MemberState {
            path: Path::new("/home/outside/lamp").expect("valid"),
            state_schema: member.state_schema.clone(),
            level_schema: member.level_schema.clone(),
            commandable: member.commandable,
            on: None,
            level: None,
            thing_id: None,
        };
        let group_path = Path::new("/helpers/g").expect("valid");
        for command in [CommandKind::Switch, CommandKind::Brightness] {
            assert!(
                skip_reason(&state, &group_path, command).is_some(),
                "a read-only member must be skipped for {command:?}"
            );
        }
    }
}
