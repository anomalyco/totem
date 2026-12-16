//! Household roles, schema-registry-driven least-privilege grant compilation, device-key
//! enrolment, persistence and membership revocation.
//!
//! A Wrath household is a set of human principals. This module turns the four human roles
//! into `wrath-core` [`Grant`]s and installs them through the hub's own root authority, so a
//! family phone or tablet never needs the hub's root token.
//!
//! # The default posture: LAN-only, authenticated, never internet-exposed
//!
//! **Every role starts local-only.** [`HouseholdRole::default_remote_allowed`] returns `false`
//! for `Admin`, `Member`, `Kid` and `Guest` alike, so out of the box nobody in the household can
//! reach the hub over the remote relay — there is no public listener, no UPnP or port
//! forwarding, and the hub dials no relay at all.
//!
//! Remote access is a deliberate, per-member decision: an Admin calls
//! [`HouseholdDirectory::set_remote_allowed`] with `true` for one member (including themselves).
//! Only then may that member's enrolled device be issued an admission ticket
//! ([`HouseholdDirectory::issue_relay_ticket`]) or pass [`HouseholdDirectory::check_remote_access`].
//! An older state file that predates the field reads as local-only, never as remote-allowed.
//!
//! LAN-only does **not** mean unauthenticated. A request that arrives over the LAN still carries
//! a capability token and is still checked against the `wrath-core` grant table by
//! `wrath-server`; roles and grants apply exactly as they do for a relayed request.
//!
//! | Role | What it may do |
//! | --- | --- |
//! | [`HouseholdRole::Admin`] | every bus action **except `Emit`** on device paths; `Emit` only on `/people/**` and `/household/**` |
//! | [`HouseholdRole::Member`] | receive anywhere, request anywhere (an `Ask` on every `Critical` schema), `Emit` only in its own subtree |
//! | [`HouseholdRole::Kid`] | receive / request inside named rooms on registered `Standard` schemas, `Emit` only in its own subtree |
//! | [`HouseholdRole::Guest`] | receive / request inside named rooms on registered `Standard` schemas, never `Emit`, until an expiry |
//!
//! # The four invariants this module exists to hold
//!
//! ## 1. No household role may `Emit` on a device path
//!
//! `wrath-core` stamps every event's [`wrath_core::Origin`] from the emitting principal's
//! registered [`PrincipalKind`], so a household human's fact is stamped `human`. An `Emit`
//! grant on a device path would therefore let a Kid or a Member forge adapter-owned device
//! state — `motion@1` on somebody else's sensor, `lock@1 {locked:true}` on the front door —
//! and have it replace retained state. [`compile_role`] therefore never emits an `Emit`
//! grant on a device path for **any** role, Admin included: `Emit` is confined to the human
//! personal namespace (`/people/**`, and `/household/**` for an Admin) which is disjoint from
//! adapter-owned mounts. Core's own owner-fact rule (a fact on an owned Thing must come from
//! its owner) is the second layer behind this.
//!
//! ## 2. `Critical` families come from the schema registry, never from a word list
//!
//! [`compile_role`] takes `&wrath_core::SchemaRegistry` and inspects **every** registered
//! schema:
//!
//! * a Kid or Guest gets an explicit [`GrantEffect::Deny`] on `/**` for **every**
//!   [`wrath_core::SafetyClass::Critical`] schema, for every bus action, and only ever
//!   receives `Request` / `Receive` grants naming a **registered `Standard` schema**
//!   ([`SchemaPattern::Exact`]) — never [`SchemaPattern::Any`] and never
//!   [`SchemaPattern::Family`]. A schema registered *after* the role was compiled therefore
//!   has no grant at all and falls to core's default deny, and a Thing mounted *after* the
//!   role was compiled cannot be reached on a `Critical` schema either. Neither mount timing
//!   nor a newly registered schema can bypass the policy.
//! * a Member gets `Request` on `/**` as [`GrantEffect::Ask`] for every `Critical` schema, so
//!   actuating a lock, a cover or an alarm always needs an Admin's approval. The only way to
//!   make it silent is [`HouseholdDirectory::grant_member_pinned_critical`], which mints a
//!   `ThingId`-pinned `Allow` for one Thing an Admin explicitly opted in.
//!
//! The registry is authoritative. An adapter that exposes a privileged control surface must
//! register it with `SafetyClass::Critical`; this module deliberately has no fallback word
//! list, because a word list is exactly what let alarms, valves and relay switches through.
//!
//! ## 3. An invite never chooses its own identity, and never admits a device on its own
//!
//! [`HouseholdDirectory::redeem_invite`] takes **no principal**. The hub mints a fresh,
//! unguessable `/people/<role>-<16 hex>` id from the OS CSPRNG and refuses to mint one that
//! is already known or was ever revoked. Redemption binds to the client's Noise XK static
//! key ([`crate::crypto::DevicePublicKey`]) and produces a [`PendingEnrollment`] carrying a
//! six-digit confirmation code. **Nothing** is granted and **no** device is admitted until an
//! Admin calls [`HouseholdDirectory::confirm_enrollment`] with the matching code.
//!
//! ## 4. Every latch survives a restart
//!
//! The first-admin latch, single-use invites, pending enrolments, enrolled device keys and
//! revoked principals are written through a [`HouseholdStore`] on **every** mutation, and
//! invite minting and registration happen in one call
//! ([`HouseholdDirectory::mint_and_register_invite`]). A save that fails rolls the in-memory
//! state back, so a hub can never report success for a change it did not persist.
//!
//! # Two independent layers of enforcement
//!
//! 1. **Least privilege by construction.** [`compile_role`] emits only the grants a role
//!    needs, plus explicit `Deny` grants for the principal tree so an Admin or Member can
//!    never read, mount or re-grant `/principals/**`.
//! 2. **Monotonic delegation.** [`HouseholdDirectory::grant_role`] never installs a
//!    compiled grant directly. It runs
//!    [`GrantTable::delegate_for_child`], which intersects the request with what the *issuer*
//!    actually holds, so an admin cannot hand out more than they have — and an admin who has
//!    been partly revoked silently stops being able to delegate the missing parts.
//!
//! # Why a `Deny` is now emitted for `Critical` schemas
//!
//! `wrath-core` evaluates grants with monotone `Deny`-wins semantics: if *any* matching
//! grant is a `Deny`, the decision is `Deny`, and a narrower `Allow` — even one pinned to an
//! exact [`wrath_core::ThingId`] — can never carve out an exception underneath it.
//!
//! For a Kid or a Guest that is exactly what is wanted: a `Critical` schema is unreachable,
//! full stop, and no pin can reopen it. For a Member it would be wrong, which is why a Member
//! gets `Ask` rather than `Deny`, and why the opt-in pin is a separate, explicit,
//! `ThingId`-pinned grant.
//!
//! # Concurrency
//!
//! [`HouseholdDirectory`] is `Send + Sync` and usable behind an `Arc`. Its bookkeeping is
//! guarded by a `std::sync::Mutex`; a poisoned lock is recovered rather than panicked on
//! (the state it guards is plain data that is always internally consistent), and no guard is
//! ever held across an `.await` because nothing in this module is async.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use wrath_core::{
    BusAction, Grant, GrantConstraints, GrantEffect, GrantEpoch, GrantTable, GrantTarget, Path,
    PathGlob, PathTree, PrincipalId, PrincipalKind, SafetyClass, SchemaName, SchemaPattern,
    SchemaRegistry, SubscriberClass, ThingId,
};
use uuid::Uuid;

use crate::crypto::{ClientAdmissionTicket, DevicePublicKey, HubKeypair};
use crate::error::RelayError;
use crate::invite::HouseholdInvite;
use crate::wire;

/// A human role in a Wrath household.
///
/// The role is the *only* thing an admin chooses when delegating; every grant, constraint and
/// denial is derived from it by [`compile_role`], so there is no way to ask for a role plus a
/// quiet extra privilege that the role itself does not imply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum HouseholdRole {
    /// Full household control: every bus action except `Emit` on device paths.
    Admin,
    /// Everyday member: receive anywhere, request anywhere, `Emit` only in its own subtree.
    Member,
    /// A child: receive / request inside the named rooms only, `Emit` only in its own subtree.
    Kid {
        /// Rooms (absolute `wrath-core` paths) the kid may use.
        rooms: Vec<String>,
    },
    /// A visitor: receive / request inside the named rooms only, until `expires_at`.
    Guest {
        /// Rooms (absolute `wrath-core` paths) the guest may use.
        rooms: Vec<String>,
        /// Absolute end of the guest's membership.
        expires_at: DateTime<Utc>,
    },
}

impl HouseholdRole {
    /// Returns `true` for the roles an invite may enrol.
    ///
    /// Only `Kid` and `Guest` are invitable: an invite is a bearer credential that can be
    /// photographed and forwarded, so it must never be able to enrol a role that can re-grant
    /// household access or read the whole tree.
    #[must_use]
    pub fn is_invitable(&self) -> bool {
        matches!(self, Self::Kid { .. } | Self::Guest { .. })
    }

    /// Returns `true` for [`HouseholdRole::Admin`].
    #[must_use]
    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Admin)
    }

    /// The rooms a room-scoped role names; empty for `Admin` and `Member`.
    #[must_use]
    pub fn rooms(&self) -> &[String] {
        match self {
            Self::Admin | Self::Member => &[],
            Self::Kid { rooms } | Self::Guest { rooms, .. } => rooms,
        }
    }

    /// Whether a principal holding this role may reach the home hub **over the relay** by
    /// default.
    ///
    /// **Every role is `false`.** A Wrath hub is LAN/localhost-only and never internet-exposed
    /// by default, so no household member — not an Admin, not a Member, not a Kid, not a Guest —
    /// starts with remote relay access. Remote access is granted per member, deliberately, by an
    /// Admin calling [`HouseholdDirectory::set_remote_allowed`].
    ///
    /// LAN-only does not mean unauthenticated: a local request still carries a capability token
    /// and is still checked against the `wrath-core` grant table.
    #[must_use]
    pub fn default_remote_allowed(&self) -> bool {
        false
    }

    /// The path segment an invite-minted principal id is built from.
    fn principal_prefix(&self) -> Option<&'static str> {
        match self {
            Self::Kid { .. } => Some("kid"),
            Self::Guest { .. } => Some("guest"),
            Self::Admin | Self::Member => None,
        }
    }
}

/// Longest accepted Guest membership.
///
/// A guest is by definition temporary. Bounding the window means a forgotten guest grant
/// cannot outlive the visit it was created for, and it keeps the expiry small enough that an
/// operator can reason about it.
pub const MAX_GUEST_TTL: Duration = Duration::days(30);

/// Largest number of rooms a room-scoped role may name.
///
/// This bounds only the *room* dimension of a delegation's grant fan-out. The real grant
/// count of a Kid or Guest role is `rooms × registered Standard schemas × 2` plus
/// `registered Critical schemas × 7` denies plus the seven principal-tree denies, so the
/// registry's size drives it. [`MAX_ROLE_GRANTS`] is the hard ceiling that actually bounds it.
pub const MAX_ROLE_ROOMS: usize = 32;

/// Largest number of grants one compiled role may produce.
///
/// The room list is bounded by [`MAX_ROLE_ROOMS`], but the number of grants a room-scoped
/// role compiles is `rooms × Standard schemas × actions` plus `Critical schemas × 7`
/// explicit denies, and both schema lists come from the registry — which adapters control. A
/// role whose compiled grant set would exceed this ceiling is refused outright (fail closed)
/// rather than installed, so a pathological adapter manifest cannot flood the grant table or
/// make every evaluation linearly expensive.
pub const MAX_ROLE_GRANTS: usize = 8_192;

/// Largest number of extra grants a single delegation may request on top of a role.
pub const MAX_EXTRA_GRANTS: usize = 64;

/// Largest number of unredeemed invites the directory will hold.
///
/// A bound on hub memory: invites are minted by admins, but the set is still capped so a
/// compromised admin session cannot grow it without limit.
pub const MAX_PENDING_INVITES: usize = 1024;

/// Largest number of consumed or revoked invite records remembered for replay rejection.
///
/// The remembered set only needs to cover the window in which a replay is plausible: an
/// entry is dropped once the invite's own expiry has passed, and the hard cap is a backstop
/// that evicts the entry with the earliest expiry. This keeps hub memory bounded without
/// ever letting an *unexpired* consumed invite become registrable again.
pub const MAX_REMEMBERED_INVITES: usize = 1024;

/// Largest number of enrolments awaiting an Admin's confirmation.
pub const MAX_PENDING_ENROLLMENTS: usize = 512;

/// Largest number of device keys the directory will enrol.
///
/// A bound on hub memory and on how many admission tickets a household can ever be issued.
pub const MAX_ENROLLED_DEVICES: usize = 512;

/// How long an unconfirmed enrolment stays redeemable by an Admin's confirmation code.
///
/// Bounded independently of the invite's own expiry so a photographed QR code cannot leave a
/// dormant enrolment sitting in the hub for a week.
pub const MAX_ENROLLMENT_TTL: Duration = Duration::hours(24);

/// Lifetime of an admission ticket minted by [`HouseholdDirectory::issue_relay_ticket`].
///
/// Short on purpose: a ticket is a bearer credential for one device and one hub, and the
/// client re-mints one per session.
pub const RELAY_TICKET_TTL: Duration = Duration::minutes(5);

/// Every bus action, in a fixed order.
const ALL_ACTIONS: [BusAction; 7] = [
    BusAction::Emit,
    BusAction::Receive,
    BusAction::Request,
    BusAction::Spawn,
    BusAction::Mount,
    BusAction::Approve,
    BusAction::RegisterSchema,
];

/// The actions an Admin holds on every device path.
///
/// `Emit` is deliberately absent: see invariant 1 in the module docs.
const ADMIN_DEVICE_ACTIONS: [BusAction; 6] = [
    BusAction::Receive,
    BusAction::Request,
    BusAction::Spawn,
    BusAction::Mount,
    BusAction::Approve,
    BusAction::RegisterSchema,
];

/// The principal tree, which no household role may read, mount or re-grant.
///
/// Core already forbids a non-root principal from mutating root or policy grants; denying the
/// whole subtree for every role is defence in depth, and it is *observable* — an operator can
/// see the denial in the grant table instead of inferring it from core's invariants.
const PRINCIPAL_TREE_GLOB: &str = "/principals/**";

/// The human personal namespace. `Emit` is confined to this subtree and to
/// [`HOUSEHOLD_TREE_GLOB`]; no adapter-owned Thing is mounted here.
const PEOPLE_TREE_GLOB: &str = "/people/**";

/// Household-level configuration paths an Admin may write facts to.
const HOUSEHOLD_TREE_GLOB: &str = "/household/**";

/// Wraps a reason as [`RelayError::Household`].
///
/// Messages carry paths, actions and schema names only — never a secret, a token, a
/// confirmation code or a decrypted payload.
fn household_error(reason: impl Into<String>) -> RelayError {
    RelayError::Household(reason.into())
}

/// Compares two strings without an early return.
///
/// Used for the enrolment confirmation code. The code is a human-comparison artefact rather
/// than a credential (see [`crate::invite::derive_confirmation_code`]), but a byte-by-byte
/// early-exit compare would still leak how much of a guess was right to a caller that can
/// time it, and this costs nothing.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut diff: u32 = (a.len() ^ b.len()) as u32;
    for index in 0..a.len().max(b.len()) {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        diff |= u32::from(left ^ right);
    }
    diff == 0
}

/// One extra grant an issuing admin asks for on top of the role defaults.
///
/// Extras are *requests*, not instructions: [`compile_role`] drops the ones that would put
/// `Emit` on a device path, the ones that touch a `Critical` schema without an explicit
/// `ThingId` pin, and the ones a Kid or Guest may never hold at all. [`HouseholdDirectory::grant_role`]
/// drops the ones the issuer's own grants do not cover. Every drop is reported as a
/// [`GrantOmission`], so nothing is ever silently refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleGrantRequest {
    /// Bus action the extra grant governs.
    pub action: BusAction,
    /// Target selector.
    pub target: GrantTarget,
    /// Schema pattern the extra grant covers.
    pub schema: SchemaPattern,
    /// Effect the extra grant asks for.
    pub effect: GrantEffect,
}

/// Why a requested grant was not installed. Observable, never silent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum GrantOmission {
    /// A Member asked for a `Critical` schema without pinning it to an immutable `ThingId`.
    ///
    /// A Member's `Request` on a `Critical` schema is compiled as `Ask`, so the only silent
    /// route is [`HouseholdDirectory::grant_member_pinned_critical`].
    CriticalSchemaNotPinned {
        /// The requested schema pattern.
        schema: String,
        /// The requested target.
        target: String,
    },
    /// A Kid or Guest asked for anything at all on a `Critical` schema.
    ///
    /// Their role carries an explicit `Deny` on `/**` for every `Critical` schema, and
    /// `wrath-core` is monotone `Deny`-wins, so no pin could reopen it. The request is
    /// refused rather than installed to fail later.
    CriticalSchemaDenied {
        /// The requested schema pattern.
        schema: String,
        /// The requested target.
        target: String,
    },
    /// A Kid or Guest asked for a wildcard schema pattern (`Any` or a `Family`).
    ///
    /// Their role is enumerated over registered `Standard` schema names precisely so a
    /// privileged surface registered later is unreachable. A wildcard extra would silently
    /// widen that, so it is refused whether or not any `Critical` schema exists yet.
    WildcardSchemaRefused {
        /// The requested bus action.
        action: BusAction,
        /// The requested target.
        target: String,
        /// The requested schema pattern.
        schema: String,
    },
    /// An `Emit` extra reached outside the principal's personal namespace.
    ///
    /// No household role may `Emit` on a device path, whatever an admin asks for.
    EmitOutsidePersonalNamespace {
        /// The requested target.
        target: String,
    },
    /// The issuing principal's own grants do not cover the request, so monotonic delegation
    /// dropped it.
    OutsideIssuerScope {
        /// The requested bus action.
        action: BusAction,
        /// The requested target.
        target: String,
        /// The requested schema pattern.
        schema: String,
    },
    /// The request falls outside the role's own scope: an action the role may never hold, or a
    /// target outside the role's rooms.
    OutsideRoleScope {
        /// The requested bus action.
        action: BusAction,
        /// The requested target.
        target: String,
        /// The requested schema pattern.
        schema: String,
    },
}

/// The result of compiling a role: the grants to install plus everything that was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRole {
    /// Grants to install for the member, already carrying principal, issuer and constraints.
    pub grants: Vec<Grant>,
    /// Requests that were refused, with the reason.
    pub omissions: Vec<GrantOmission>,
}

/// Renders a schema pattern for an omission record.
fn schema_label(pattern: &SchemaPattern) -> String {
    match pattern {
        SchemaPattern::Any => "*".to_string(),
        SchemaPattern::Family(family) => family.clone(),
        SchemaPattern::Exact(name) => name.as_str().to_string(),
    }
}

/// Renders a grant target for an omission record.
fn target_label(target: &GrantTarget) -> String {
    match target {
        GrantTarget::Thing(id) => id.to_string(),
        GrantTarget::ExactPath(path) => path.as_str().to_string(),
        GrantTarget::PathGlob(glob) => glob.as_str().to_string(),
    }
}

/// Returns `true` when `pattern` could match `name`, comparing by family.
///
/// Family-level on purpose: if `lock@1` is registered `Critical`, an extra naming
/// `lock@2` or the family `lock` must be treated as `Critical` too. A major-version bump
/// must never silently open a privileged surface.
fn pattern_touches_schema(pattern: &SchemaPattern, name: &SchemaName) -> bool {
    match pattern {
        SchemaPattern::Any => true,
        SchemaPattern::Family(family) => family == name.family(),
        SchemaPattern::Exact(exact) => exact == name || exact.family() == name.family(),
    }
}

/// Every registered schema classified [`SafetyClass::Critical`], in deterministic order.
///
/// This is the *whole* privileged-surface policy: there is no word list anywhere in this
/// module. An adapter that exposes a lock, a cover, an alarm, a valve, a relay switch that
/// drives a garage opener or a camera's pan/tilt/zoom surface must register it as `Critical`.
#[must_use]
pub fn critical_schemas(schemas: &SchemaRegistry) -> Vec<SchemaName> {
    let mut names: Vec<SchemaName> = schemas
        .list()
        .into_iter()
        .filter(|schema| schema.safety == SafetyClass::Critical)
        .map(|schema| schema.name)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Every registered schema classified [`SafetyClass::Standard`], in deterministic order.
///
/// A Kid or Guest is granted `Request` / `Receive` on exactly these names and nothing else,
/// so an unregistered schema and a `Critical` one are both default-denied.
#[must_use]
pub fn standard_schemas(schemas: &SchemaRegistry) -> Vec<SchemaName> {
    let mut names: Vec<SchemaName> = schemas
        .list()
        .into_iter()
        .filter(|schema| schema.safety == SafetyClass::Standard)
        .map(|schema| schema.name)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Fails closed when a compiled role would exceed [`MAX_ROLE_GRANTS`].
fn enforce_grant_ceiling(count: usize) -> Result<(), RelayError> {
    if count > MAX_ROLE_GRANTS {
        return Err(household_error(format!(
            "a compiled role may produce at most {MAX_ROLE_GRANTS} grants"
        )));
    }
    Ok(())
}

/// Validates a room list and turns each room into a `<room>/**` glob.
///
/// A room is validated with [`Path::new`] *before* a glob is built from it, so a room string
/// can never inject a wildcard: `Path` rejects `*`, `**`, `.`, `..` and empty segments.
fn room_globs(rooms: &[String]) -> Result<Vec<PathGlob>, RelayError> {
    if rooms.is_empty() {
        return Err(household_error(
            "a room-scoped role must name at least one room",
        ));
    }
    if rooms.len() > MAX_ROLE_ROOMS {
        return Err(household_error(format!(
            "a room-scoped role may name at most {MAX_ROLE_ROOMS} rooms"
        )));
    }
    let mut globs = Vec::with_capacity(rooms.len());
    for room in rooms {
        let path = Path::new(room)
            .map_err(|_| household_error(format!("'{room}' is not a valid room path")))?;
        if path.as_str() == "/" {
            // `/` would compile to `/**`, i.e. the whole tree: that is a Member, not a Kid.
            return Err(household_error(
                "a room path must not be the root of the tree",
            ));
        }
        let pattern = format!("{room}/**");
        let glob = PathGlob::new(&pattern)
            .map_err(|_| household_error(format!("'{pattern}' is not a valid room glob")))?;
        globs.push(glob);
    }
    Ok(globs)
}

/// Validates a role's rooms and expiry, returning the room globs a room-scoped role covers.
///
/// This is the single definition of "a role that can actually be compiled", shared by
/// [`compile_role`] and [`HouseholdInvite::mint`] so an invite can never carry a role that
/// would later be refused at redemption time. `Admin` and `Member` are not room-scoped and
/// yield an empty vector.
///
/// # Errors
///
/// [`RelayError::Household`] for an empty or over-long room list, a room path that is not a
/// valid [`Path`] (so a room string can never inject a wildcard), the tree root as a room,
/// or a guest expiry that is not in `(now, now + MAX_GUEST_TTL]`.
pub(crate) fn validate_role_scope(
    role: &HouseholdRole,
    now: DateTime<Utc>,
) -> Result<Vec<PathGlob>, RelayError> {
    match role {
        HouseholdRole::Admin | HouseholdRole::Member => Ok(Vec::new()),
        HouseholdRole::Kid { rooms } => room_globs(rooms),
        HouseholdRole::Guest { rooms, expires_at } => {
            if *expires_at <= now {
                return Err(household_error(
                    "a guest membership must expire in the future",
                ));
            }
            // signed_duration_since cannot overflow the way a manual subtraction would.
            if expires_at.signed_duration_since(now) > MAX_GUEST_TTL {
                return Err(household_error(format!(
                    "a guest membership may last at most {} days",
                    MAX_GUEST_TTL.num_days()
                )));
            }
            room_globs(rooms)
        }
    }
}

/// Returns `true` when `role` may ever hold `action`, whatever the target.
///
/// This is the role contract from the module docs, enforced on every extra rather than
/// assumed: a Member or Kid may emit, receive and request; a Guest may only receive and
/// request; only the household Admin is unrestricted. `Emit` is still subject to the
/// personal-namespace target check in [`compile_role`].
fn role_permits_action(role: &HouseholdRole, action: BusAction) -> bool {
    match role {
        HouseholdRole::Admin => true,
        HouseholdRole::Member | HouseholdRole::Kid { .. } => matches!(
            action,
            BusAction::Emit | BusAction::Receive | BusAction::Request
        ),
        HouseholdRole::Guest { .. } => matches!(action, BusAction::Receive | BusAction::Request),
    }
}

/// Returns `true` when `target` lies entirely inside one of the role's room globs.
///
/// [`GrantTarget::is_subset_of`] is conservative in the right direction: a `ThingId` target
/// passes only when at least one of its current mounts is inside the room, an `ExactPath`
/// only when the room glob matches it, and a `PathGlob` only when it is a glob subset.
fn target_within_rooms(target: &GrantTarget, rooms: &[PathGlob], tree: &PathTree) -> bool {
    rooms
        .iter()
        .any(|glob| target.is_subset_of(&GrantTarget::PathGlob(glob.clone()), tree))
}

/// Returns `true` when `target` lies entirely inside one of `allowed`.
fn target_within_any(target: &GrantTarget, allowed: &[PathGlob], tree: &PathTree) -> bool {
    allowed
        .iter()
        .any(|glob| target.is_subset_of(&GrantTarget::PathGlob(glob.clone()), tree))
}

/// The constraint set and `follow_new` policy every grant of one compilation shares.
struct GrantShape {
    /// Constraints stamped onto every grant (a guest's absolute expiry, for example).
    constraints: GrantConstraints,
    /// Whether a grant may auto-allow a Thing mounted after it was created.
    follow_new: bool,
}

/// Builds one grant with an explicit constraint set and `follow_new` policy.
fn make_grant(
    principal: &PrincipalId,
    issued_by: &PrincipalId,
    action: BusAction,
    target: GrantTarget,
    schema: SchemaPattern,
    effect: GrantEffect,
    shape: &GrantShape,
) -> Grant {
    Grant::new(
        principal.clone(),
        action,
        target,
        schema,
        effect,
        issued_by.clone(),
    )
    .with_constraints(shape.constraints.clone())
    .with_follow_new(shape.follow_new)
}

/// Constraints that every grant installed in a role's name must additionally satisfy.
///
/// Only `Guest` adds anything: its membership is bounded by `expires_at`, and that bound must
/// reach **every** grant the guest holds. `GrantTable::delegate_for_child` clones the issuer's
/// `Deny` grants onto the child carrying the *issuer's* constraints, so without this a guest
/// would keep live grants forever and `verify_member_live` (and therefore the hub tunnel's
/// `SessionGate`) would never notice the membership lapsed.
fn role_constraints(role: &HouseholdRole) -> GrantConstraints {
    match role {
        HouseholdRole::Guest { expires_at, .. } => GrantConstraints {
            expires_at: Some(*expires_at),
            ..GrantConstraints::default()
        },
        HouseholdRole::Admin | HouseholdRole::Member | HouseholdRole::Kid { .. } => {
            GrantConstraints::default()
        }
    }
}

/// The `<principal>/**` glob of a principal's own personal subtree.
///
/// Returns `None` when the principal lives inside the reserved `/principals` tree: the
/// principal-tree `Deny` every role carries would make such a grant dead on arrival, and
/// emitting it would only produce a spurious `OutsideIssuerScope` omission.
fn own_subtree_glob(principal: &PrincipalId) -> Option<PathGlob> {
    let raw = principal.as_str();
    if raw == "/principals" || raw.starts_with("/principals/") {
        return None;
    }
    PathGlob::new(format!("{raw}/**")).ok()
}

/// The globs a role's `Emit` grants — and only its `Emit` grants — may target.
///
/// This is the whole of invariant 1, expressed as a set: an `Emit` extra outside it is
/// refused, an `Emit` role grant outside it is never compiled, and nothing an admin asks for
/// can widen it.
fn emit_targets(role: &HouseholdRole, own: Option<&PathGlob>) -> Vec<PathGlob> {
    match role {
        HouseholdRole::Admin => vec![
            PathGlob::new(PEOPLE_TREE_GLOB).expect("static people glob is valid"),
            PathGlob::new(HOUSEHOLD_TREE_GLOB).expect("static household glob is valid"),
        ],
        HouseholdRole::Member | HouseholdRole::Kid { .. } => own.cloned().into_iter().collect(),
        HouseholdRole::Guest { .. } => Vec::new(),
    }
}

/// Compiles a role into least-privilege grants for `principal`.
///
/// Every grant is built with `principal = member` and `issued_by = issuer`. The directory
/// installs the surviving grants with [`GrantTable::add_grant`], which preserves `issued_by`,
/// so the grant table really does record which admin delegated what.
///
/// `schemas` is the hub's live [`SchemaRegistry`]. It is the **only** source of the
/// `Critical` / `Standard` split: see invariant 2 in the module docs.
///
/// # Per-role shape
///
/// - `Admin`: `Allow` on `/**` / `Any` for receive, request, spawn, mount, approve and
///   register-schema, plus `Emit` on `/people/**` and `/household/**` only, plus the seven
///   principal-tree `Deny` grants. An Admin has **no** `Emit` on any device path.
/// - `Member`: `Allow` on `/**` / `Any` for receive and request, one `Ask` on `/**` per
///   registered `Critical` schema for request, `Emit` on its own subtree only, plus the
///   principal-tree denies.
/// - `Kid`: per room, `Allow` for receive and request on **each registered `Standard`
///   schema** ([`SchemaPattern::Exact`]), the same enumeration over its own subtree plus
///   `Emit` there, an explicit `Deny` on `/**` for **every** registered `Critical` schema on
///   every bus action, plus the principal-tree denies.
/// - `Guest`: as `Kid` without any `Emit` grant at all, and with `expires_at` on every grant.
///
/// # Newly mounted Things and newly registered schemas
///
/// A room-scoped role is compiled with `follow_new = true`, which is safe precisely because
/// the grants name exact registered `Standard` schemas:
///
/// - a Thing mounted later on a `Critical` schema is denied by the explicit `/**` `Deny`,
///   whatever `follow_new` says;
/// - a schema registered *after* the role was compiled has no grant at all and falls to
///   core's default deny — there is no [`SchemaPattern::Any`] and no
///   [`SchemaPattern::Family`] `Request` grant for it to ride;
/// - a Thing mounted later on a registered `Standard` schema is allowed, which is the
///   intended behaviour for a kid's own room.
///
/// # Errors
///
/// [`RelayError::Household`] for an empty or over-long room list, an invalid room path, a
/// guest expiry that is not in `(now, now + MAX_GUEST_TTL]`, too many extra requests, or a
/// compiled grant set that would exceed [`MAX_ROLE_GRANTS`].
pub fn compile_role(
    role: &HouseholdRole,
    principal: &PrincipalId,
    issued_by: &PrincipalId,
    extra: &[RoleGrantRequest],
    now: DateTime<Utc>,
    tree: &PathTree,
    schemas: &SchemaRegistry,
) -> Result<CompiledRole, RelayError> {
    if extra.len() > MAX_EXTRA_GRANTS {
        return Err(household_error(format!(
            "a delegation may request at most {MAX_EXTRA_GRANTS} extra grants"
        )));
    }

    // Room and expiry validation is shared with `HouseholdInvite::mint`, so an invite can
    // never carry a role that would not compile.
    let rooms = validate_role_scope(role, now)?;
    let room_scoped = !rooms.is_empty();

    let critical = critical_schemas(schemas);
    let standard = standard_schemas(schemas);
    let own = own_subtree_glob(principal);
    let emit_allowed = emit_targets(role, own.as_ref());

    // `follow_new = true` throughout: `delegate_for_child` preserves the issuer's
    // `created_at`, so `false` would downgrade every Thing in the house to `Ask`/`Deny` and
    // make the role unusable. It is safe here because no grant names a wildcard schema.
    let shape = GrantShape {
        constraints: role_constraints(role),
        follow_new: true,
    };

    let mut grants: Vec<Grant> = Vec::new();
    let mut omissions: Vec<GrantOmission> = Vec::new();

    // 1. Device-path grants.
    match role {
        HouseholdRole::Admin => {
            for action in ADMIN_DEVICE_ACTIONS {
                grants.push(make_grant(
                    principal,
                    issued_by,
                    action,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    &shape,
                ));
            }
            // `Emit` for an Admin is the personal namespace plus household configuration —
            // never a device path.
            for glob in &emit_allowed {
                grants.push(make_grant(
                    principal,
                    issued_by,
                    BusAction::Emit,
                    GrantTarget::PathGlob(glob.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    &shape,
                ));
            }
        }
        HouseholdRole::Member => {
            for action in [BusAction::Receive, BusAction::Request] {
                grants.push(make_grant(
                    principal,
                    issued_by,
                    action,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    &shape,
                ));
            }
            // Every `Critical` schema's `Request` is an `Ask`: `Exact` outranks `Any` and
            // `Ask` outranks `Allow`, so the narrower grant wins deterministically.
            for name in &critical {
                grants.push(make_grant(
                    principal,
                    issued_by,
                    BusAction::Request,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Exact(name.clone()),
                    GrantEffect::Ask,
                    &shape,
                ));
            }
        }
        HouseholdRole::Kid { .. } | HouseholdRole::Guest { .. } => {
            for glob in &rooms {
                for name in &standard {
                    for action in [BusAction::Receive, BusAction::Request] {
                        grants.push(make_grant(
                            principal,
                            issued_by,
                            action,
                            GrantTarget::PathGlob(glob.clone()),
                            SchemaPattern::Exact(name.clone()),
                            GrantEffect::Allow,
                            &shape,
                        ));
                    }
                    enforce_grant_ceiling(grants.len())?;
                }
            }
            // A `Critical` schema is unreachable for a Kid or a Guest on every path and every
            // action. `Deny` is always preserved by monotonic delegation, so this survives
            // delegation whatever the issuer holds.
            for name in &critical {
                for action in ALL_ACTIONS {
                    grants.push(make_grant(
                        principal,
                        issued_by,
                        action,
                        GrantTarget::PathGlob(PathGlob::any()),
                        SchemaPattern::Exact(name.clone()),
                        GrantEffect::Deny,
                        &shape,
                    ));
                }
                enforce_grant_ceiling(grants.len())?;
            }
        }
    }

    // 2. The principal's own personal subtree.
    //
    // A Member already holds receive and request on `/**`, so only `Emit` is added there, and
    // `Emit` in a personal namespace may name any schema. A Kid and a Guest are room-scoped
    // and must never hold a wildcard `Request` anywhere, so their own subtree is enumerated
    // over the registered `Standard` schemas exactly like their rooms are.
    if let Some(own) = own.as_ref() {
        match role {
            HouseholdRole::Admin => {}
            HouseholdRole::Member => {
                grants.push(make_grant(
                    principal,
                    issued_by,
                    BusAction::Emit,
                    GrantTarget::PathGlob(own.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    &shape,
                ));
            }
            HouseholdRole::Kid { .. } | HouseholdRole::Guest { .. } => {
                let own_actions: &[BusAction] = if matches!(role, HouseholdRole::Kid { .. }) {
                    &[BusAction::Emit, BusAction::Receive, BusAction::Request]
                } else {
                    &[BusAction::Receive, BusAction::Request]
                };
                for name in &standard {
                    for action in own_actions {
                        grants.push(make_grant(
                            principal,
                            issued_by,
                            *action,
                            GrantTarget::PathGlob(own.clone()),
                            SchemaPattern::Exact(name.clone()),
                            GrantEffect::Allow,
                            &shape,
                        ));
                    }
                    enforce_grant_ceiling(grants.len())?;
                }
            }
        }
    }

    // 3. The principal tree is closed to every household role, for every action.
    let principal_tree = PathGlob::new(PRINCIPAL_TREE_GLOB)
        .map_err(|_| household_error("the principal tree glob is a static, valid pattern"))?;
    for action in ALL_ACTIONS {
        grants.push(make_grant(
            principal,
            issued_by,
            action,
            GrantTarget::PathGlob(principal_tree.clone()),
            SchemaPattern::Any,
            GrantEffect::Deny,
            &shape,
        ));
    }
    enforce_grant_ceiling(grants.len())?;

    // 4. Extras, filtered by the role's own scope, by the personal-namespace `Emit` rule and
    //    by the `Critical`-schema rule.
    for entry in extra {
        if !role_permits_action(role, entry.action) {
            omissions.push(GrantOmission::OutsideRoleScope {
                action: entry.action,
                target: target_label(&entry.target),
                schema: schema_label(&entry.schema),
            });
            continue;
        }
        if room_scoped && !target_within_rooms(&entry.target, &rooms, tree) {
            omissions.push(GrantOmission::OutsideRoleScope {
                action: entry.action,
                target: target_label(&entry.target),
                schema: schema_label(&entry.schema),
            });
            continue;
        }
        // Invariant 1: `Emit` may never leave the personal namespace, for any role.
        if entry.action == BusAction::Emit && !target_within_any(&entry.target, &emit_allowed, tree)
        {
            omissions.push(GrantOmission::EmitOutsidePersonalNamespace {
                target: target_label(&entry.target),
            });
            continue;
        }

        // N4: a Kid or a Guest may never be handed a wildcard schema pattern — not
        // `SchemaPattern::Any` and not a `SchemaPattern::Family`. The `Critical`-schema rule
        // below can only refuse a pattern that touches a schema registered `Critical` *now*;
        // a wildcard rides straight over a privileged surface registered later, because
        // `refresh_member_critical_grants` installs a `Deny` for the new name while the
        // wildcard grant keeps matching everything else. Room-scoped roles are enumerated over
        // registered `Standard` names for exactly this reason, and an extra must not widen it.
        if matches!(
            role,
            HouseholdRole::Kid { .. } | HouseholdRole::Guest { .. }
        ) && !matches!(entry.schema, SchemaPattern::Exact(_))
        {
            omissions.push(GrantOmission::WildcardSchemaRefused {
                action: entry.action,
                target: target_label(&entry.target),
                schema: schema_label(&entry.schema),
            });
            continue;
        }

        let touches_critical = critical
            .iter()
            .any(|name| pattern_touches_schema(&entry.schema, name));
        if touches_critical {
            match role {
                // A Kid or Guest carries an explicit `/**` `Deny` per `Critical` schema and
                // `Deny` wins monotonically, so no pin could ever reopen it. Refuse now.
                HouseholdRole::Kid { .. } | HouseholdRole::Guest { .. } => {
                    omissions.push(GrantOmission::CriticalSchemaDenied {
                        schema: schema_label(&entry.schema),
                        target: target_label(&entry.target),
                    });
                    continue;
                }
                // A Member's `Critical` `Request` is an `Ask`. The only silent route is an
                // exact, immutable `ThingId` pin naming a registered `Critical` schema.
                HouseholdRole::Member => {
                    let pinned = entry.target.is_thing_pinned()
                        && matches!(entry.effect, GrantEffect::Allow | GrantEffect::Ask)
                        && matches!(&entry.schema, SchemaPattern::Exact(name) if critical.contains(name));
                    if !pinned {
                        omissions.push(GrantOmission::CriticalSchemaNotPinned {
                            schema: schema_label(&entry.schema),
                            target: target_label(&entry.target),
                        });
                        continue;
                    }
                }
                HouseholdRole::Admin => {}
            }
        }

        // A room-scoped role reuses its own shape so an extra can never become more permissive
        // than the role it rides on. An `ExactPath` extra keeps core's own conservative
        // `follow_new = false` default, so a hardware replacement at that exact path still
        // downgrades to `Ask`.
        let entry_shape = GrantShape {
            constraints: shape.constraints.clone(),
            follow_new: shape.follow_new && Grant::default_follow_new(&entry.target),
        };
        grants.push(make_grant(
            principal,
            issued_by,
            entry.action,
            entry.target.clone(),
            entry.schema.clone(),
            entry.effect,
            &entry_shape,
        ));
        enforce_grant_ceiling(grants.len())?;
    }

    enforce_grant_ceiling(grants.len())?;
    Ok(CompiledRole { grants, omissions })
}

/// A member of the household, as recorded by the hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    /// The member's principal.
    pub principal: PrincipalId,
    /// The role they hold.
    pub role: HouseholdRole,
    /// When the role was installed.
    pub joined_at: DateTime<Utc>,
    /// Ids of every grant installed for this member, in installation order.
    pub grant_ids: Vec<Uuid>,
    /// Whether this member may reach the hub over the remote relay.
    ///
    /// **Defaults to `false` for every role** (see [`HouseholdRole::default_remote_allowed`]):
    /// the hub is LAN-only until an Admin opts a member in with
    /// [`HouseholdDirectory::set_remote_allowed`]. A state file written before this field
    /// existed therefore reads as *local-only*, never as remote-allowed.
    #[serde(default = "default_false")]
    pub remote_allowed: bool,
}

/// `serde` default for a boolean that must read as `false` when absent from an older file.
fn default_false() -> bool {
    false
}

/// The outcome of delegating a role: what was installed and what was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleGrantOutcome {
    /// The member the role was installed for.
    pub principal: PrincipalId,
    /// The role that was requested.
    pub role: HouseholdRole,
    /// Ids of the grants that were installed.
    pub installed: Vec<Uuid>,
    /// Requests that were refused, with the reason.
    pub omissions: Vec<GrantOmission>,
    /// The member's grant epoch after installation.
    pub grant_epoch: GrantEpoch,
}

/// Lifecycle state of an invite the hub has seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteStatus {
    /// Registered and not yet redeemed.
    Pending,
    /// Redeemed once. It can never be registered or redeemed again.
    Consumed,
    /// Withdrawn, or invalidated because its issuing admin was revoked.
    Revoked,
}

/// An invite plus the hub's own record of what happened to it.
///
/// The whole invite is kept — not just its id — so a redemption is checked against exactly
/// what was registered rather than against a re-supplied payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedInvite {
    /// The signed invite.
    pub invite: HouseholdInvite,
    /// What the hub has done with it.
    pub status: InviteStatus,
}

/// A redeemed invite awaiting an Admin's out-of-band confirmation.
///
/// Nothing about a `PendingEnrollment` grants anything: the principal is not registered, no
/// grant is installed, and the device key is not admitted. Only
/// [`HouseholdDirectory::confirm_enrollment`] changes that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEnrollment {
    /// Id an Admin names when confirming.
    pub enrollment_id: Uuid,
    /// The invite that was consumed to create this enrolment.
    pub invite_id: Uuid,
    /// The principal the **hub** minted. Never chosen by the redeemer.
    pub principal_id: PrincipalId,
    /// The role the invite carried.
    pub role: HouseholdRole,
    /// The Noise XK static public key of the device that redeemed the invite.
    pub device_key: DevicePublicKey,
    /// The six-digit code the Admin and the device compare out of band.
    pub confirmation_code: String,
    /// The Admin whose delegation will be used at confirmation time.
    pub issued_by: PrincipalId,
    /// Absolute end of the confirmation window.
    pub expires_at: DateTime<Utc>,
    /// Optional, non-authoritative label an operator may attach. It is metadata only: it
    /// never becomes part of the [`PrincipalId`] and never influences a decision.
    pub display_name: Option<String>,
}

/// `serde` representation of a [`PendingEnrollment`] (a device key travels as base64url).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingEnrollmentRepr {
    enrollment_id: Uuid,
    invite_id: Uuid,
    principal_id: PrincipalId,
    role: HouseholdRole,
    device_key_b64: String,
    confirmation_code: String,
    issued_by: PrincipalId,
    expires_at: DateTime<Utc>,
    #[serde(default)]
    display_name: Option<String>,
}

impl Serialize for PendingEnrollment {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PendingEnrollmentRepr {
            enrollment_id: self.enrollment_id,
            invite_id: self.invite_id,
            principal_id: self.principal_id.clone(),
            role: self.role.clone(),
            device_key_b64: self.device_key.to_b64(),
            confirmation_code: self.confirmation_code.clone(),
            issued_by: self.issued_by.clone(),
            expires_at: self.expires_at,
            display_name: self.display_name.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PendingEnrollment {
    /// Fails closed on a device key that is malformed, the wrong length, or a low-order point.
    ///
    /// A `from = "..Repr"` conversion cannot fail, so it used to substitute a placeholder key
    /// for an undecodable one — which would have turned a corrupt or hostile state file into a
    /// silently wrong enrolment record. Refusing to decode the whole file is the honest answer:
    /// an unreadable household store must never be treated as an empty one.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = PendingEnrollmentRepr::deserialize(deserializer)?;
        let device_key = DevicePublicKey::from_b64(&repr.device_key_b64)
            .map_err(|err| serde::de::Error::custom(err.to_string()))?;
        Ok(Self {
            enrollment_id: repr.enrollment_id,
            invite_id: repr.invite_id,
            principal_id: repr.principal_id,
            role: repr.role,
            device_key,
            confirmation_code: repr.confirmation_code,
            issued_by: repr.issued_by,
            expires_at: repr.expires_at,
            display_name: repr.display_name,
        })
    }
}

/// A device key the hub has admitted, and the principal it speaks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledDevice {
    /// The device's Noise XK static public key.
    pub device_key: DevicePublicKey,
    /// The household principal this device acts as.
    pub principal_id: PrincipalId,
    /// The admin who admitted this device key.
    ///
    /// Recorded separately from [`Self::principal_id`] because the two differ whenever an
    /// admin enrols a device for *somebody else*: revoking that admin must take the device
    /// with it, even though the device speaks for a principal who is still a member.
    /// Defaults to [`Self::principal_id`] when an older state file does not carry it.
    pub enrolled_by: PrincipalId,
    /// The role that principal holds.
    pub role: HouseholdRole,
    /// Whether this device may reach the hub over the remote relay.
    ///
    /// Mirrors the member's policy at enrolment time and is refreshed by
    /// [`HouseholdDirectory::set_remote_allowed`].
    pub remote_allowed: bool,
    /// Whether this device has been revoked. A revoked device is never issued a ticket.
    pub revoked: bool,
    /// When the device was admitted.
    pub enrolled_at: DateTime<Utc>,
    /// Optional, non-authoritative label.
    pub display_name: Option<String>,
}

/// `serde` representation of an [`EnrolledDevice`] (a device key travels as base64url).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EnrolledDeviceRepr {
    device_key_b64: String,
    principal_id: PrincipalId,
    /// Absent in state files written before `enrolled_by` existed; see [`EnrolledDevice`].
    #[serde(default)]
    enrolled_by: Option<PrincipalId>,
    role: HouseholdRole,
    remote_allowed: bool,
    revoked: bool,
    enrolled_at: DateTime<Utc>,
    #[serde(default)]
    display_name: Option<String>,
}

impl Serialize for EnrolledDevice {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        EnrolledDeviceRepr {
            device_key_b64: self.device_key.to_b64(),
            principal_id: self.principal_id.clone(),
            enrolled_by: Some(self.enrolled_by.clone()),
            role: self.role.clone(),
            remote_allowed: self.remote_allowed,
            revoked: self.revoked,
            enrolled_at: self.enrolled_at,
            display_name: self.display_name.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EnrolledDevice {
    /// Fails closed on a device key that is malformed, the wrong length, or a low-order point.
    /// See [`PendingEnrollment`]'s `Deserialize` for why a placeholder key is not acceptable.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = EnrolledDeviceRepr::deserialize(deserializer)?;
        let device_key = DevicePublicKey::from_b64(&repr.device_key_b64)
            .map_err(|err| serde::de::Error::custom(err.to_string()))?;
        Ok(Self {
            device_key,
            // A pre-`enrolled_by` record is read as self-enrolled, which is the conservative
            // reading: the device then dies with the principal it speaks for.
            enrolled_by: repr
                .enrolled_by
                .unwrap_or_else(|| repr.principal_id.clone()),
            principal_id: repr.principal_id,
            role: repr.role,
            remote_allowed: repr.remote_allowed,
            revoked: repr.revoked,
            enrolled_at: repr.enrolled_at,
            display_name: repr.display_name,
        })
    }
}

/// Everything the hub must remember across a restart for the household latches to hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedHouseholdState {
    /// Whether [`HouseholdDirectory::bootstrap_admin`] has ever succeeded.
    #[serde(default)]
    pub bootstrapped_admin: bool,
    /// Current member records.
    #[serde(default)]
    pub members: Vec<MemberRecord>,
    /// Every invite the hub has seen, with its lifecycle status.
    #[serde(default)]
    pub invites: Vec<PersistedInvite>,
    /// Enrolments awaiting an Admin's confirmation.
    #[serde(default)]
    pub pending_enrollments: Vec<PendingEnrollment>,
    /// Admitted device keys.
    #[serde(default)]
    pub enrolled_devices: Vec<EnrolledDevice>,
    /// Principals that were revoked and may never be reused.
    #[serde(default)]
    pub revoked_principals: Vec<PrincipalId>,
    /// Every principal this directory has ever enrolled or revoked.
    ///
    /// Used to cross-check the live grant table on bootstrap; see
    /// [`HouseholdDirectory::bootstrap_admin`].
    #[serde(default)]
    pub known_principals: Vec<PrincipalId>,
}

/// Where a hub keeps its household state.
///
/// Implementations must be safe to call from any thread and must make [`save`](Self::save)
/// atomic with respect to a crash: a reader must see either the previous state or the new
/// one, never a torn file.
pub trait HouseholdStore: Send + Sync {
    /// Loads the persisted state, or `None` when nothing has been written yet.
    ///
    /// # Errors
    ///
    /// Any failure to read or decode. A store that cannot be read must **not** be treated as
    /// empty: that would silently re-arm the first-admin latch.
    fn load(&self) -> Result<Option<PersistedHouseholdState>, RelayError>;

    /// Atomically replaces the persisted state.
    ///
    /// # Errors
    ///
    /// Any failure to write. The caller rolls its in-memory state back when this fails.
    fn save(&self, state: &PersistedHouseholdState) -> Result<(), RelayError>;
}

/// An in-process [`HouseholdStore`]. The default for unit tests and for a hub that has not
/// been given a file path.
///
/// It survives a directory being dropped and rebuilt over the same store, which is what makes
/// the restart tests meaningful, but it does not survive a process restart.
#[derive(Debug, Default)]
pub struct MemoryHouseholdStore {
    state: Mutex<Option<PersistedHouseholdState>>,
}

impl MemoryHouseholdStore {
    /// Builds an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Option<PersistedHouseholdState>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl HouseholdStore for MemoryHouseholdStore {
    fn load(&self) -> Result<Option<PersistedHouseholdState>, RelayError> {
        Ok(self.lock().clone())
    }

    fn save(&self, state: &PersistedHouseholdState) -> Result<(), RelayError> {
        *self.lock() = Some(state.clone());
        Ok(())
    }
}

/// A [`HouseholdStore`] backed by one JSON file.
///
/// Writes are atomic: the new state goes to a sibling temp file created `0600`, is flushed and
/// `fsync`ed, and is then renamed over the target. A crash therefore leaves either the old
/// file or the new one, never a truncated one — and a truncated household file would read as
/// "never bootstrapped", which is exactly the latch that must never re-arm.
///
/// The file holds invite secrets and enrolment confirmation codes, so on Unix it is created
/// `0600` and its permissions are re-asserted on every write.
#[derive(Debug, Clone)]
pub struct FileHouseholdStore {
    path: PathBuf,
}

impl FileHouseholdStore {
    /// Builds a store over `path`. The file need not exist yet.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The file this store writes to.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// A sibling temp path in the same directory, so the final `rename` stays on one device.
    fn temp_path(&self) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "household.json".to_string());
        name.push_str(".tmp");
        self.path.with_file_name(name)
    }
}

impl HouseholdStore for FileHouseholdStore {
    fn load(&self) -> Result<Option<PersistedHouseholdState>, RelayError> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(RelayError::Io(err)),
        };
        let state: PersistedHouseholdState =
            serde_json::from_slice(&bytes).map_err(RelayError::serialization)?;
        Ok(Some(state))
    }

    fn save(&self, state: &PersistedHouseholdState) -> Result<(), RelayError> {
        let encoded = serde_json::to_vec_pretty(state).map_err(RelayError::serialization)?;
        let temp = self.temp_path();

        {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(&temp)?;
            file.write_all(&encoded)?;
            file.flush()?;
            file.sync_all()?;
        }

        // Re-assert `0600` in case the temp file already existed with looser permissions.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
        }

        fs::rename(&temp, &self.path)?;

        // Best effort: fsync the directory so the rename itself is durable. A filesystem that
        // refuses this is not a reason to fail a save that already landed.
        if let Some(parent) = self.path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}

/// Bookkeeping guarded by the directory's mutex.
#[derive(Debug, Clone, Default)]
struct DirectoryState {
    /// Member records, ordered by principal so `members()` is deterministic.
    members: BTreeMap<PrincipalId, MemberRecord>,
    /// Every invite the hub has seen, keyed by invite id.
    invites: BTreeMap<Uuid, PersistedInvite>,
    /// Enrolments awaiting an Admin's confirmation.
    pending_enrollments: BTreeMap<Uuid, PendingEnrollment>,
    /// Admitted device keys, keyed by `SHA-256(public key)` so a lookup never compares raw
    /// key bytes against a caller-supplied value more than once.
    enrolled_devices: BTreeMap<[u8; 32], EnrolledDevice>,
    /// Principals that were revoked. Never reusable, and never mintable again.
    revoked_principals: BTreeSet<PrincipalId>,
    /// Every principal this directory has ever enrolled or revoked.
    known_principals: BTreeSet<PrincipalId>,
    /// Whether [`HouseholdDirectory::bootstrap_admin`] has ever run.
    ///
    /// Sticky on purpose. `members` alone is not enough, because revoking the last member
    /// empties it, and `ensure_fresh_principal` deliberately allows re-enrolling a registered
    /// human whose grants are gone — which would otherwise let a revoked household be
    /// bootstrapped a second time.
    bootstrapped: bool,
}

impl DirectoryState {
    /// Drops every consumed or revoked invite record whose own expiry has passed, then
    /// enforces the hard cap by evicting the records with the earliest expiry.
    fn prune_invites(&mut self, now: DateTime<Utc>) {
        self.invites
            .retain(|_, record| record.status == InviteStatus::Pending || now <= record.invite.expires_at);
        let mut remembered: Vec<(Uuid, DateTime<Utc>)> = self
            .invites
            .iter()
            .filter(|(_, record)| record.status != InviteStatus::Pending)
            .map(|(id, record)| (*id, record.invite.expires_at))
            .collect();
        remembered.sort_by_key(|(_, expires_at)| *expires_at);
        let overflow = remembered.len().saturating_sub(MAX_REMEMBERED_INVITES);
        for (id, _) in remembered.into_iter().take(overflow) {
            self.invites.remove(&id);
        }
    }

    /// Drops pending enrolments whose confirmation window has closed.
    fn prune_enrollments(&mut self, now: DateTime<Utc>) {
        self.pending_enrollments
            .retain(|_, enrollment| now < enrollment.expires_at);
    }

    /// Returns `true` when `id` has ever been redeemed or revoked.
    fn is_spent(&self, id: &Uuid) -> bool {
        self.invites
            .get(id)
            .is_some_and(|record| record.status != InviteStatus::Pending)
    }

    /// Marks every pending invite issued by `issuer` as revoked.
    fn revoke_invites_from(&mut self, issuer: &PrincipalId) {
        for record in self.invites.values_mut() {
            if record.status == InviteStatus::Pending && record.invite.issued_by == *issuer {
                record.status = InviteStatus::Revoked;
            }
        }
    }

    /// Converts to the persisted shape.
    fn to_persisted(&self) -> PersistedHouseholdState {
        PersistedHouseholdState {
            bootstrapped_admin: self.bootstrapped,
            members: self.members.values().cloned().collect(),
            invites: self.invites.values().cloned().collect(),
            pending_enrollments: self.pending_enrollments.values().cloned().collect(),
            enrolled_devices: self.enrolled_devices.values().cloned().collect(),
            revoked_principals: self.revoked_principals.iter().cloned().collect(),
            known_principals: self.known_principals.iter().cloned().collect(),
        }
    }

    /// Rebuilds in-memory bookkeeping from a persisted snapshot.
    fn from_persisted(persisted: PersistedHouseholdState) -> Self {
        let mut state = Self {
            bootstrapped: persisted.bootstrapped_admin,
            ..Self::default()
        };
        for member in persisted.members {
            state.known_principals.insert(member.principal.clone());
            state.members.insert(member.principal.clone(), member);
        }
        for record in persisted.invites {
            state.invites.insert(record.invite.invite_id, record);
        }
        for enrollment in persisted.pending_enrollments {
            state.known_principals.insert(enrollment.principal_id.clone());
            state
                .pending_enrollments
                .insert(enrollment.enrollment_id, enrollment);
        }
        for device in persisted.enrolled_devices {
            state.known_principals.insert(device.principal_id.clone());
            state
                .enrolled_devices
                .insert(device.device_key.key_hash(), device);
        }
        for principal in persisted.revoked_principals {
            state.known_principals.insert(principal.clone());
            state.revoked_principals.insert(principal);
        }
        for principal in persisted.known_principals {
            state.known_principals.insert(principal);
        }
        state
    }
}

/// The hub-side household authority.
///
/// It installs grants through the grant table's own mutation checks, and it first proves the
/// *issuer* holds the authority being delegated. See [`HouseholdDirectory::grant_role`].
pub struct HouseholdDirectory {
    table: Arc<GrantTable>,
    tree: Arc<PathTree>,
    schemas: Arc<SchemaRegistry>,
    hub_public_key: [u8; 32],
    store: Arc<dyn HouseholdStore>,
    state: Mutex<DirectoryState>,
}

/// Alias for [`HouseholdDirectory`].
///
/// The directory is the hub's household manager: it owns role compilation, invites, device
/// enrolment, remote-access policy and persistence. Both names refer to the same type.
pub type HouseholdManager = HouseholdDirectory;

impl fmt::Debug for HouseholdDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.lock();
        f.debug_struct("HouseholdDirectory")
            .field("hub_public_key", &wire::encode_b64(&self.hub_public_key))
            .field("member_count", &guard.members.len())
            .field("invite_count", &guard.invites.len())
            .field("pending_enrollment_count", &guard.pending_enrollments.len())
            .field("enrolled_device_count", &guard.enrolled_devices.len())
            .field("bootstrapped", &guard.bootstrapped)
            .finish()
    }
}

impl HouseholdDirectory {
    /// Creates a directory over an existing grant table and path tree, with an **empty**
    /// schema registry and an in-memory store.
    ///
    /// The table is shared, not copied: the hub's tunnel and server keep evaluating against
    /// exactly the grants this directory installs.
    ///
    /// `hub_public_key` is the hub's own Ed25519 identity key. [`Self::register_invite`]
    /// refuses any invite that was not signed by this hub, so a fully substituted invite
    /// carrying an attacker's key can never be registered.
    ///
    /// With an empty registry no schema is `Critical`, so a Kid or Guest compiled through this
    /// constructor is granted `Request` on nothing at all. Production callers should use
    /// [`Self::with_store`] and pass the hub's live registry.
    #[must_use]
    pub fn new(table: Arc<GrantTable>, tree: Arc<PathTree>, hub_public_key: [u8; 32]) -> Self {
        Self {
            table,
            tree,
            schemas: Arc::new(SchemaRegistry::new()),
            hub_public_key,
            store: Arc::new(MemoryHouseholdStore::new()),
            state: Mutex::new(DirectoryState::default()),
        }
    }

    /// Creates a directory with an explicit schema registry and in-memory store.
    #[must_use]
    pub fn with_schemas(
        table: Arc<GrantTable>,
        tree: Arc<PathTree>,
        schemas: Arc<SchemaRegistry>,
        hub_public_key: [u8; 32],
    ) -> Self {
        Self {
            table,
            tree,
            schemas,
            hub_public_key,
            store: Arc::new(MemoryHouseholdStore::new()),
            state: Mutex::new(DirectoryState::default()),
        }
    }

    /// Creates a directory over a [`HouseholdStore`], loading whatever was persisted.
    ///
    /// This is the constructor a hub uses. The loaded state re-arms the first-admin latch, the
    /// single-use invite records, pending enrolments, enrolled device keys and the revoked
    /// principal set, so none of them can be reset by restarting the process.
    ///
    /// # Errors
    ///
    /// [`RelayError::Io`] or [`RelayError::Serialization`] when the store cannot be read. A
    /// read failure is fatal on purpose: treating an unreadable store as empty would re-arm
    /// the first-admin latch.
    pub fn with_store(
        table: Arc<GrantTable>,
        tree: Arc<PathTree>,
        schemas: Arc<SchemaRegistry>,
        hub_public_key: [u8; 32],
        store: Arc<dyn HouseholdStore>,
    ) -> Result<Self, RelayError> {
        let state = match store.load()? {
            Some(persisted) => DirectoryState::from_persisted(persisted),
            None => DirectoryState::default(),
        };
        Ok(Self {
            table,
            tree,
            schemas,
            hub_public_key,
            store,
            state: Mutex::new(state),
        })
    }

    /// Locks the bookkeeping mutex, recovering from poisoning.
    ///
    /// A poisoned lock means some other thread panicked while holding it. The state it guards
    /// is plain data with no half-updated invariants, so recovering is strictly better than
    /// turning one panic into a hub-wide denial of service.
    fn lock(&self) -> MutexGuard<'_, DirectoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the current state through the store.
    fn persist_locked(&self, state: &DirectoryState) -> Result<(), RelayError> {
        self.store.save(&state.to_persisted())
    }

    /// Revokes grants that were installed by an operation whose persist step then failed.
    fn rollback_grants(&self, installed: &[Uuid]) {
        for id in installed {
            let _ = self.table.revoke_grant(*id, &PrincipalId::root());
        }
    }

    /// The role `principal` holds, reading already-locked state.
    fn role_of_locked(state: &DirectoryState, principal: &PrincipalId) -> Option<HouseholdRole> {
        state
            .members
            .get(principal)
            .map(|record| record.role.clone())
    }

    /// Whether the **live grant table** still shows `principal` holding an `Allow`
    /// [`BusAction::Approve`] grant.
    ///
    /// This is the only source of administrative authority. A cached [`MemberRecord::role`] is
    /// bookkeeping, not a credential: a cascade revocation can strip every grant a principal
    /// holds while the record still says `Admin`, and trusting the record alone is exactly what
    /// let a cascade-revoked admin keep confirming enrolments, enrolling devices, minting
    /// invites and revoking other members.
    ///
    /// [`GrantTable::list_for_principal`] already drops expired grants, so an expired Guest (or
    /// an admin whose grants were all revoked) reads as "no authority" here.
    fn live_admin_grant(&self, principal: &PrincipalId) -> bool {
        self.table.list_for_principal(principal).iter().any(|grant| {
            grant.action == BusAction::Approve && grant.effect == GrantEffect::Allow
        })
    }

    /// Whether `principal` may currently exercise administrative authority.
    ///
    /// Both halves must hold: the directory must record the `Admin` role **and** the live grant
    /// table must still show a non-`Deny` `Allow` `Approve` grant for that principal.
    fn is_admin_locked(&self, state: &DirectoryState, principal: &PrincipalId) -> bool {
        Self::role_of_locked(state, principal) == Some(HouseholdRole::Admin)
            && self.live_admin_grant(principal)
    }

    /// Every member whose **live** grants were issued by `issuer`, in deterministic order.
    ///
    /// Used to cascade a revocation: an admin's delegation is the only thing that gave their
    /// downstream members any authority, so revoking the admin must revoke them too — and
    /// transitively, because a downstream admin may have delegated further.
    fn downstream_members(&self, state: &DirectoryState, issuer: &PrincipalId) -> Vec<PrincipalId> {
        state
            .members
            .keys()
            .filter(|member| {
                *member != issuer
                    && self
                        .table
                        .list_for_principal(member)
                        .iter()
                        .any(|grant| grant.issued_by == *issuer)
            })
            .cloned()
            .collect()
    }

    /// Returns `true` when the **live grant table** already shows a root-issued household
    /// admin grant for a principal this directory has ever known.
    ///
    /// This is the second half of the first-admin latch, and it exists because a persisted
    /// flag alone can be lost (a truncated state file, a restored-from-backup grant table, a
    /// hub that was migrated).
    ///
    /// `wrath-core` exposes no way to enumerate every grant in a [`GrantTable`] — only
    /// [`GrantTable::list_for_principal`] — so the sweep covers every principal this
    /// directory has ever enrolled or revoked plus the candidate itself. Together with the
    /// sticky `bootstrapped` flag that closes the realistic ways a second first admin could be
    /// minted; a state file that is lost *entirely* still loses `known_principals` with it,
    /// which is why [`GrantTable::has_any_non_root_admin`] is consulted as well: it answers
    /// from the live table alone, with no candidate set at all (M9).
    fn live_admin_grant_exists(&self, state: &DirectoryState, candidate: &PrincipalId) -> bool {
        let mut principals: BTreeSet<PrincipalId> = state.known_principals.clone();
        principals.insert(candidate.clone());
        principals.into_iter().any(|principal| {
            !principal.is_root()
                && self.table.list_for_principal(&principal).iter().any(|grant| {
                    grant.action == BusAction::Approve
                        && grant.effect == GrantEffect::Allow
                        && grant.issued_by == PrincipalId::root()
                })
        })
    }

    /// Fails closed unless `member` may safely be (re-)enrolled as a household human.
    ///
    /// Every enrolment path (`bootstrap_admin`, `grant_role`, `confirm_enrollment`) runs this
    /// *first*. The dangerous cases this guard exists for are an **Agent → Human** and a
    /// **policy → Human** re-registration, so those still fail closed. What it no longer
    /// refuses is a principal that is provably harmless to re-register, which is what makes
    /// re-enrolling a revoked or expired member possible at all (`revoke_member` cannot
    /// unregister a principal: core's `unregister_principal` is `pub(crate)`).
    ///
    /// Each condition is load-bearing:
    ///
    /// - **root** is the hub's own authority and must never become a household member;
    /// - a member whose path is `/adapters` or under `/adapters/` is refused outright. Core
    ///   owns the adapter principal lifecycle: it unregisters an adapter principal when the
    ///   adapter stops and re-registers it on start with no existence check, so a household
    ///   member enrolled under a stopped adapter's id would later *become* that adapter
    ///   principal and inherit its manifest grants — and, for a policy adapter, become a policy
    ///   principal. The household member namespace must therefore stay disjoint from the
    ///   adapter namespace;
    /// - a **policy principal** is protected because only root may modify a policy adapter's
    ///   grants, and it is checked explicitly so the guard still fails closed if it holds no
    ///   grants and was never registered;
    /// - a principal registered as anything other than `PrincipalKind::Human` is never
    ///   re-registered: overwriting an `Adapter`, `ExternalUntrusted` or `LlmAgent`
    ///   principal's authoritative [`PrincipalKind`] and [`SubscriberClass`] would let an
    ///   agent receive `ephemeral` schemas and become `Approve`-capable;
    /// - a principal that still holds **live** (non-expired) grants is part of the live
    ///   delegation graph: installing new grants on it would bypass "only root may modify a
    ///   policy adapter's grants", and a Kid or Guest redemption naming it would install
    ///   sticky `Deny` grants on it (deny-wins) — a denial of service;
    /// - an **unregistered** principal that holds *any* grant at all (expired or not) is
    ///   refused: it is an adapter or agent principal whose registration was dropped by core
    ///   while its grants survived, and re-registering it as a human would resurrect it.
    ///
    /// What is therefore allowed: a principal that was never registered and holds nothing, and
    /// a principal already registered as `Human` / `Standard` whose grants are all gone
    /// (revoked) or all expired. Re-registering `Human` / `Standard` over an existing
    /// `Human` / `Standard` registration is idempotent and cannot escalate, and expired grants
    /// are inert — `GrantTable::evaluate`, `GrantTable::delegate_for_child` and
    /// `GrantTable::list_for_principal` all skip them.
    ///
    /// # Errors
    ///
    /// [`RelayError::Household`] when `member` may not be enrolled as a household human.
    fn ensure_fresh_principal(&self, member: &PrincipalId) -> Result<(), RelayError> {
        if member.is_root() {
            return Err(household_error(
                "the root principal is not a household member",
            ));
        }
        if member.as_str() == "/adapters" || member.as_str().starts_with("/adapters/") {
            return Err(household_error(
                "a household member may not be an adapter principal",
            ));
        }
        if self.table.is_policy_principal(member) {
            return Err(household_error(format!(
                "principal '{member}' is a policy principal"
            )));
        }
        let registered = self.table.is_principal_registered(member);
        if registered && self.table.principal_kind(member) != PrincipalKind::Human {
            return Err(household_error(format!(
                "principal '{member}' is already registered as a non-human principal"
            )));
        }
        if !self.table.list_for_principal(member).is_empty() {
            return Err(household_error(format!(
                "principal '{member}' already holds live grants"
            )));
        }
        if !registered && self.table.has_any_grants(member) {
            return Err(household_error(format!(
                "principal '{member}' already holds grants"
            )));
        }
        Ok(())
    }

    /// Root issues the first household Admin directly (no delegation).
    ///
    /// Delegation cannot bootstrap the first admin, because
    /// [`GrantTable::delegate_for_child`] intersects against the issuer's own grants and root
    /// holds none. So the very first admin is installed by the hub's own authority.
    ///
    /// The hub is expected to call this **exactly once**, at first run. It fails closed as
    /// soon as **any** of the following says a household already exists:
    ///
    /// - the persisted `bootstrapped_admin` latch is set (survives a restart and survives the
    ///   last member being revoked);
    /// - the directory holds any member record;
    /// - the **live grant table** already shows a root-issued `Approve` grant for a principal
    ///   this directory has ever known (see [`Self::live_admin_grant_exists`]).
    ///
    /// Use [`Self::bootstrap_admin_with_device`] to enrol the admin's own device key in the
    /// same call, so the admin's phone works over the relay without a second round trip.
    ///
    /// # Errors
    ///
    /// [`RelayError::Household`] when `admin` may not be enrolled as a household human
    /// (see `ensure_fresh_principal`) or the household is already bootstrapped,
    /// [`RelayError::Io`] / [`RelayError::Serialization`] when the state cannot be persisted,
    /// and anything [`compile_role`] or [`GrantTable::add_grant_as`] can return.
    pub fn bootstrap_admin(&self, admin: &PrincipalId) -> Result<Vec<Uuid>, RelayError> {
        Ok(self.bootstrap_admin_inner(admin, None, Utc::now())?.0)
    }

    /// Bootstraps the first Admin **and** enrols their device key in one atomic step.
    ///
    /// Without this, a freshly bootstrapped admin would have no enrolled device and therefore
    /// no way to obtain an admission ticket, so the hub could not be reached over the relay
    /// until somebody called [`Self::enroll_device`] from a local session.
    ///
    /// # Errors
    ///
    /// Everything [`Self::bootstrap_admin`] can return, plus
    /// [`RelayError::Unauthorized`] when the device key is already enrolled or
    /// [`RelayError::ResourceExhausted`] when the device table is full.
    pub fn bootstrap_admin_with_device(
        &self,
        admin: &PrincipalId,
        device_key: &DevicePublicKey,
        now: DateTime<Utc>,
    ) -> Result<(Vec<Uuid>, EnrolledDevice), RelayError> {
        let (installed, enrolled) = self.bootstrap_admin_inner(admin, Some(device_key), now)?;
        let enrolled = enrolled.ok_or_else(|| {
            household_error("the bootstrap did not enrol the admin's device key")
        })?;
        Ok((installed, enrolled))
    }

    /// Shared body of the two bootstrap entry points.
    fn bootstrap_admin_inner(
        &self,
        admin: &PrincipalId,
        device_key: Option<&DevicePublicKey>,
        now: DateTime<Utc>,
    ) -> Result<(Vec<Uuid>, Option<EnrolledDevice>), RelayError> {
        self.ensure_fresh_principal(admin)?;
        let mut guard = self.lock();
        if guard.bootstrapped || !guard.members.is_empty() {
            return Err(household_error("the household is already bootstrapped"));
        }
        if self.live_admin_grant_exists(&guard, admin) {
            return Err(household_error(
                "the grant table already shows a bootstrapped household admin",
            ));
        }
        // M9: the latch must survive losing the state file entirely. The sweep above can only
        // look at principals this directory still remembers, so it is backed by a whole-table
        // answer from `wrath-core`: if *any* non-root principal still holds a live `Allow`
        // `Approve` grant, a household admin already exists and a fresh one is refused.
        if self.table.has_any_non_root_admin() {
            return Err(household_error(
                "the grant table already shows a bootstrapped household admin",
            ));
        }
        if let Some(key) = device_key {
            if guard.enrolled_devices.contains_key(&key.key_hash()) {
                return Err(RelayError::Unauthorized(
                    "that device key is already enrolled".to_string(),
                ));
            }
            if guard.enrolled_devices.len() >= MAX_ENROLLED_DEVICES {
                return Err(RelayError::ResourceExhausted(format!(
                    "at most {MAX_ENROLLED_DEVICES} device keys may be enrolled"
                )));
            }
        }

        let rollback = guard.clone();
        let compiled = compile_role(
            &HouseholdRole::Admin,
            admin,
            &PrincipalId::root(),
            &[],
            now,
            &self.tree,
            &self.schemas,
        )?;
        // Registered as a human *before* the grants land, so BusAction::Approve is meaningful
        // for this principal from the first evaluation. `ensure_fresh_principal` has just
        // proven this principal may be registered as a human.
        self.table.register_principal(
            admin.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );

        let mut installed = Vec::with_capacity(compiled.grants.len());
        for grant in compiled.grants {
            installed.push(self.table.add_grant_as(&PrincipalId::root(), grant)?);
        }

        guard.members.insert(
            admin.clone(),
            MemberRecord {
                principal: admin.clone(),
                role: HouseholdRole::Admin,
                joined_at: now,
                grant_ids: installed.clone(),
                remote_allowed: HouseholdRole::Admin.default_remote_allowed(),
            },
        );
        guard.known_principals.insert(admin.clone());
        guard.bootstrapped = true;

        let enrolled = device_key.map(|key| EnrolledDevice {
            device_key: *key,
            principal_id: admin.clone(),
            enrolled_by: admin.clone(),
            role: HouseholdRole::Admin,
            remote_allowed: HouseholdRole::Admin.default_remote_allowed(),
            revoked: false,
            enrolled_at: now,
            display_name: None,
        });
        if let Some(device) = enrolled.as_ref() {
            guard
                .enrolled_devices
                .insert(device.device_key.key_hash(), device.clone());
        }

        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            self.rollback_grants(&installed);
            return Err(err);
        }
        Ok((installed, enrolled))
    }

    /// An existing Admin delegates a role to `member`, monotonically.
    ///
    /// The steps, in order, are the security argument:
    ///
    /// 1. `ensure_fresh_principal` proves `member` may be enrolled as a household
    ///    human, so nothing below can re-register or overwrite an adapter, agent or policy
    ///    principal;
    /// 2. the issuer must currently hold [`HouseholdRole::Admin`];
    /// 3. the role is compiled by [`compile_role`] against the **live schema registry**;
    /// 4. [`GrantTable::delegate_for_child`] intersects the compiled grants with what the
    ///    issuer actually holds. It drops anything the issuer cannot cover, tightens
    ///    constraints, preserves the parent's `created_at` (so newly-mounted-Thing protection
    ///    still works) and propagates the parent's `Deny` grants;
    /// 5. every surviving grant is installed keeping `parent_grant_id` (so cascade revocation
    ///    still works) and `issued_by` (so the audit trail names the delegating admin);
    /// 6. a [`MemberRecord`] is written, the state is persisted, and the member's
    ///    [`GrantEpoch`] is returned.
    ///
    /// A requested grant that disappears in step 4 is reported as
    /// [`GrantOmission::OutsideIssuerScope`]; a request outside the role's own scope is
    /// reported as [`GrantOmission::OutsideRoleScope`]. Nothing is ever silently refused.
    ///
    /// # Re-enrolment
    ///
    /// A member whose grants are all gone — revoked by [`Self::revoke_member`], or expired
    /// because a Guest membership lapsed — may be enrolled again under the same principal id,
    /// and the new [`MemberRecord`] replaces the old one. A member that still holds a live
    /// grant may not stack a second role on top of the first.
    ///
    /// # A note on cascade revocation
    ///
    /// [`wrath_core::EffectiveChildGrants::parent_links`] records *every* covering parent
    /// grant, but the public core API can only record one parent per installed grant
    /// (`Grant::parent_grant_id`). Cascade revocation therefore follows the winning parent
    /// grant only. [`HouseholdDirectory::revoke_member`] does not depend on that: it uses
    /// [`GrantTable::revoke_all_for_principal`], which revokes a member's whole grant set.
    ///
    /// # Errors
    ///
    /// [`RelayError::Household`] when `member` may not be enrolled as a household human, when
    /// the issuer is not an admin, when `member` is the issuer or still holds live grants;
    /// anything [`compile_role`], [`GrantTable::delegate_for_child`] or
    /// [`GrantTable::add_grant`] can return; and a store failure, which rolls the directory
    /// state and the freshly installed grants back.
    pub fn grant_role(
        &self,
        issuer: &PrincipalId,
        member: &PrincipalId,
        role: HouseholdRole,
        extra: &[RoleGrantRequest],
    ) -> Result<RoleGrantOutcome, RelayError> {
        self.grant_role_at(issuer, member, role, extra, Utc::now())
    }

    /// [`Self::grant_role`] with an explicit clock, for tests and for a hub that owns time.
    ///
    /// # Errors
    ///
    /// Everything [`Self::grant_role`] can return.
    pub fn grant_role_at(
        &self,
        issuer: &PrincipalId,
        member: &PrincipalId,
        role: HouseholdRole,
        extra: &[RoleGrantRequest],
        now: DateTime<Utc>,
    ) -> Result<RoleGrantOutcome, RelayError> {
        self.ensure_fresh_principal(member)?;
        if issuer == member {
            return Err(household_error(
                "a principal cannot delegate a role to itself",
            ));
        }

        let mut guard = self.lock();
        if !self.is_admin_locked(&guard, issuer) {
            return Err(household_error("only a household admin may delegate roles"));
        }
        // An existing record is only an obstacle while the member still holds live grants:
        // a revoked or expired member keeps a stale record, and re-enrolling them is the whole
        // point of the relaxed `ensure_fresh_principal`. The record is replaced below.
        if guard.members.contains_key(member) && !self.table.list_for_principal(member).is_empty() {
            return Err(household_error(format!(
                "principal '{member}' already holds a household role"
            )));
        }

        let rollback = guard.clone();
        let compiled = compile_role(
            &role,
            member,
            issuer,
            extra,
            now,
            &self.tree,
            &self.schemas,
        )?;
        let (installed, omissions) = self.delegate_and_install(issuer, member, &compiled, &role)?;
        let grant_epoch = self.table.current_epoch(member);

        guard.members.insert(
            member.clone(),
            MemberRecord {
                principal: member.clone(),
                role: role.clone(),
                joined_at: now,
                grant_ids: installed.clone(),
                remote_allowed: role.default_remote_allowed(),
            },
        );
        guard.known_principals.insert(member.clone());

        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            self.rollback_grants(&installed);
            return Err(err);
        }

        Ok(RoleGrantOutcome {
            principal: member.clone(),
            role,
            installed,
            omissions,
            grant_epoch,
        })
    }

    /// Mints a `ThingId`-pinned `Allow` so one Member may silently actuate one `Critical`
    /// schema on one Thing.
    ///
    /// This is the **only** way a Member's `Request` on a `Critical` schema stops being an
    /// `Ask`. It is deliberately narrow:
    ///
    /// - the target is an immutable [`ThingId`], so a hardware replacement at the same path
    ///   does not inherit it and a rename does not lose it;
    /// - the schema must be registered [`SafetyClass::Critical`] — pinning a `Standard` schema
    ///   is pointless and is refused rather than silently accepted;
    /// - the action must be `Request` or `Receive`. `Emit` is refused outright: invariant 1
    ///   says no household role may `Emit` on a device path, and a pin must not become the
    ///   exception that proves it;
    /// - the Thing must currently be mounted, because monotonic delegation can only prove
    ///   coverage for a target the tree can resolve.
    ///
    /// The grant is still delegated monotonically from `admin`, so an admin who has been
    /// partly revoked cannot hand out what they no longer hold.
    ///
    /// # Errors
    ///
    /// [`RelayError::Household`] when `admin` is not a household admin, `member` is not a
    /// current Member, the schema is not registered `Critical`, the action is not `Request` or
    /// `Receive`, or the Thing is not mounted; anything delegation can return; and a store
    /// failure, which rolls back.
    pub fn grant_member_pinned_critical(
        &self,
        admin: &PrincipalId,
        member: &PrincipalId,
        thing_id: &ThingId,
        schema: &SchemaName,
        action: BusAction,
    ) -> Result<RoleGrantOutcome, RelayError> {
        if !matches!(action, BusAction::Request | BusAction::Receive) {
            return Err(household_error(
                "a pinned critical grant may only cover request or receive, never emit",
            ));
        }
        if !critical_schemas(&self.schemas).contains(schema) {
            return Err(household_error(format!(
                "schema '{}' is not registered as a critical schema",
                schema.as_str()
            )));
        }
        if self.tree.paths_for(*thing_id).is_empty() {
            return Err(household_error(
                "a pinned critical grant requires a currently mounted thing",
            ));
        }

        let mut guard = self.lock();
        if !self.is_admin_locked(&guard, admin) {
            return Err(household_error("only a household admin may delegate roles"));
        }
        let Some(role) = Self::role_of_locked(&guard, member) else {
            return Err(household_error(format!(
                "principal '{member}' holds no household role"
            )));
        };
        if role != HouseholdRole::Member {
            return Err(household_error(
                "a pinned critical grant is only available to a household member",
            ));
        }

        let rollback = guard.clone();
        let requested = Grant::new(
            member.clone(),
            action,
            GrantTarget::Thing(*thing_id),
            SchemaPattern::Exact(schema.clone()),
            GrantEffect::Allow,
            admin.clone(),
        )
        .with_constraints(role_constraints(&role))
        .with_follow_new(true);

        let effective = self.table.delegate_for_child(
            admin,
            member,
            std::slice::from_ref(&requested),
            &[],
            &[],
            &self.tree,
        )?;

        let mut installed = Vec::with_capacity(effective.bus_grants.len());
        for grant in effective.bus_grants {
            installed.push(self.table.add_grant(grant)?);
        }

        if let Some(record) = guard.members.get_mut(member) {
            record.grant_ids.extend(installed.iter().copied());
        }

        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            self.rollback_grants(&installed);
            return Err(err);
        }

        Ok(RoleGrantOutcome {
            principal: member.clone(),
            role,
            installed,
            omissions: Vec::new(),
            grant_epoch: self.table.current_epoch(member),
        })
    }

    /// Runs monotonic delegation and installs the surviving grants.
    ///
    /// The issuer is proven to hold what is being delegated by
    /// [`GrantTable::delegate_for_child`] itself: it only keeps a requested `Allow`/`Ask`
    /// grant when a live parent grant covers the same action, target and schema. A requested
    /// `Deny` is always kept, because a `Deny` can only ever reduce access.
    fn delegate_and_install(
        &self,
        issuer: &PrincipalId,
        member: &PrincipalId,
        compiled: &CompiledRole,
        role: &HouseholdRole,
    ) -> Result<(Vec<Uuid>, Vec<GrantOmission>), RelayError> {
        // Registered before installation so a human principal is never evaluated as an
        // adapter, and so BusAction::Approve means something for them.
        self.table.register_principal(
            member.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );

        let mut effective = self.table.delegate_for_child(
            issuer,
            member,
            &compiled.grants,
            &[],
            &[],
            &self.tree,
        )?;

        // Bound every grant in the member's name by the role's own constraints. This is
        // load-bearing for `Guest`, not cosmetic: `delegate_for_child` clones the issuer's
        // `Deny` grants onto the child with the *issuer's* constraints, so a guest would
        // otherwise keep immortal grants after its membership expired. That would defeat
        // `verify_member_live` and the hub tunnel's `SessionGate`, both of which read "holds
        // at least one non-expired grant" as the liveness signal. Tightening is always
        // monotonic, so it can never widen what the issuer delegated.
        let role_constraints = role_constraints(role);
        for grant in &mut effective.bus_grants {
            grant.constraints = grant.constraints.intersect(&role_constraints);
        }

        // Report every requested grant that monotonic delegation dropped. Matching is by
        // (action, target, schema) because the effective grants are re-minted with fresh ids.
        let mut omissions = compiled.omissions.clone();
        let effective_keys: HashSet<(BusAction, GrantTarget, SchemaPattern)> = effective
            .bus_grants
            .iter()
            .map(|grant| (grant.action, grant.target.clone(), grant.schema.clone()))
            .collect();
        for requested in &compiled.grants {
            if requested.effect == GrantEffect::Deny {
                continue;
            }
            let key = (
                requested.action,
                requested.target.clone(),
                requested.schema.clone(),
            );
            if !effective_keys.contains(&key) {
                omissions.push(GrantOmission::OutsideIssuerScope {
                    action: requested.action,
                    target: target_label(&requested.target),
                    schema: schema_label(&requested.schema),
                });
            }
        }

        let mut installed = Vec::with_capacity(effective.bus_grants.len());
        for grant in effective.bus_grants {
            // `add_grant` (not `add_grant_as(&root, ..)`) so `grant.issued_by` — the
            // delegating admin, set by `delegate_for_child` — is preserved as the audit
            // trail. This is sound because `add_grant` only runs
            // `check_grant_mutation_allowed(issued_by, principal)`, and:
            //
            // - the directory has already proven the issuer currently holds
            //   `HouseholdRole::Admin`, and an admin is never a policy principal (the
            //   enrolment guard rejects those), so the "policy adapter cannot modify its own
            //   grants" branch is unreachable;
            // - `delegate_for_child` has already proven monotonic coverage;
            // - `ensure_fresh_principal` has just proven `member` is neither root nor a policy
            //   principal, which makes the "only root may modify a policy adapter's grants"
            //   branch unreachable too.
            //
            // `parent_grant_id` is preserved so revoking the issuer's grant still cascades.
            installed.push(self.table.add_grant(grant)?);
        }
        Ok((installed, omissions))
    }

    /// Mints **and** registers an invite in one call, so an invite can never exist
    /// unregistered and can never be registered after it was redeemed.
    ///
    /// This is the method a hub should call. [`Self::register_invite`] still exists for a hub
    /// that must accept an invite it did not mint in-process, but the two-step path is the one
    /// that lets a crash between mint and register leave an invite that verifies and is
    /// unknown, or a re-registration attempt after a restart.
    ///
    /// The relay URL must be `wss://`. Use [`Self::mint_and_register_invite_with_policy`] for
    /// a loopback relay in development or a self-hosted test rig.
    ///
    /// # Errors
    ///
    /// Everything [`HouseholdInvite::mint`] and [`Self::register_invite`] can return, plus a
    /// store failure, which rolls back.
    pub fn mint_and_register_invite(
        &self,
        hub_keypair: &HubKeypair,
        admin: &PrincipalId,
        relay_url: &str,
        role: HouseholdRole,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<HouseholdInvite, RelayError> {
        self.mint_and_register_invite_with_policy(
            hub_keypair,
            admin,
            relay_url,
            false,
            role,
            ttl,
            now,
        )
    }

    /// [`Self::mint_and_register_invite`] with the loopback `ws://` policy flag
    /// [`wire::validate_relay_url`] takes.
    ///
    /// # Errors
    ///
    /// Everything [`Self::mint_and_register_invite`] can return.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_and_register_invite_with_policy(
        &self,
        hub_keypair: &HubKeypair,
        admin: &PrincipalId,
        relay_url: &str,
        allow_loopback_ws: bool,
        role: HouseholdRole,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<HouseholdInvite, RelayError> {
        let invite = HouseholdInvite::mint_with_policy(
            hub_keypair,
            relay_url,
            allow_loopback_ws,
            role,
            admin.clone(),
            ttl,
            now,
        )?;
        // The policy flag has to reach the *verification* step too: `register_invite` re-verifies
        // the invite it is about to remember, and a loopback `ws://` invite would be refused by
        // the strict `wss://`-only check even though it was legitimately minted with the policy.
        self.register_invite_with_policy(&invite, allow_loopback_ws)?;
        Ok(invite)
    }

    /// Registers a minted invite so it can later be redeemed exactly once.
    ///
    /// The invite must additionally be **this hub's own**: its embedded `hub_public_key` must
    /// equal the key this directory was constructed with, and its `hub_id` must be the routing
    /// id derived from that key. Without this, a fully substituted invite carrying the
    /// attacker's own key would verify against its own key and be registrable.
    ///
    /// An id the hub has already seen — pending, consumed or revoked — is refused, so a
    /// consumed invite can never be revived by re-registering it, restart or not.
    ///
    /// # Errors
    ///
    /// [`RelayError::Invite`] when the invite does not verify, when it was not issued by this
    /// hub, when its id is already known, or when its issuer is not currently an admin.
    /// [`RelayError::ResourceExhausted`] when the pending set is full.
    pub fn register_invite(&self, invite: &HouseholdInvite) -> Result<(), RelayError> {
        self.register_invite_with_policy(invite, false)
    }

    /// [`Self::register_invite`] with the loopback `ws://` policy flag
    /// [`HouseholdInvite::verify_with_policy`] takes.
    ///
    /// The flag is the same one [`Self::mint_and_register_invite_with_policy`] mints with, so an
    /// invite minted for a loopback relay in development or on a self-hosted test rig can be
    /// registered — and, with [`Self::redeem_invite_with_policy`], redeemed — without ever
    /// loosening the rule for a remote relay.
    ///
    /// # Errors
    ///
    /// Everything [`Self::register_invite`] can return.
    pub fn register_invite_with_policy(
        &self,
        invite: &HouseholdInvite,
        allow_loopback_ws: bool,
    ) -> Result<(), RelayError> {
        invite.verify_with_policy(allow_loopback_ws)?;
        if invite.hub_public_key != self.hub_public_key
            || invite.hub_id != wire::hub_id_from_public_key(&self.hub_public_key)
        {
            return Err(RelayError::Invite(
                "invite was not issued by this hub".to_string(),
            ));
        }
        let mut guard = self.lock();
        guard.prune_invites(Utc::now());
        if guard.is_spent(&invite.invite_id) {
            return Err(RelayError::Invite("invite already redeemed".to_string()));
        }
        if guard.invites.contains_key(&invite.invite_id) {
            return Err(RelayError::Invite("invite already registered".to_string()));
        }
        let pending = guard
            .invites
            .values()
            .filter(|record| record.status == InviteStatus::Pending)
            .count();
        if pending >= MAX_PENDING_INVITES {
            return Err(RelayError::ResourceExhausted(format!(
                "at most {MAX_PENDING_INVITES} invites may be pending"
            )));
        }
        if !self.is_admin_locked(&guard, &invite.issued_by) {
            return Err(RelayError::Invite(
                "invite issuer is not a household admin".to_string(),
            ));
        }

        let rollback = guard.clone();
        guard.invites.insert(
            invite.invite_id,
            PersistedInvite {
                invite: invite.clone(),
                status: InviteStatus::Pending,
            },
        );
        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            return Err(err);
        }
        Ok(())
    }

    /// Mints a fresh, unguessable principal id for an invite redemption.
    ///
    /// The redeemer never supplies this. 64 bits from the OS CSPRNG, checked against every
    /// principal the directory has ever known and against the live grant table, is
    /// unguessable and collision-free in practice; the checks make the "in practice"
    /// unnecessary.
    fn mint_principal_id(
        &self,
        state: &DirectoryState,
        role: &HouseholdRole,
    ) -> Result<PrincipalId, RelayError> {
        let Some(prefix) = role.principal_prefix() else {
            return Err(RelayError::Invite(
                "an invite may only enrol a kid or a guest role".to_string(),
            ));
        };
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|_| {
            RelayError::Invite("the OS random number generator is unavailable".to_string())
        })?;
        let suffix: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let candidate = PrincipalId::new(format!("/people/{prefix}-{suffix}"))
            .map_err(|_| RelayError::Invite("minted principal id is not a valid path".to_string()))?;
        // Never reuse: not a current member, not a principal we have ever seen, not a
        // principal that was revoked, and not anything the live grant table knows about.
        if state.members.contains_key(&candidate)
            || state.known_principals.contains(&candidate)
            || state.revoked_principals.contains(&candidate)
            || self.table.is_principal_registered(&candidate)
            || self.table.has_any_grants(&candidate)
        {
            return Err(RelayError::Invite(
                "minted principal id collided with a known principal".to_string(),
            ));
        }
        Ok(candidate)
    }

    /// Redeems a single-use, time-limited invite into a **pending enrolment**.
    ///
    /// The redeemer supplies no identity. They supply a device key, and the hub supplies
    /// everything else. Every check below fails closed, in this order:
    ///
    /// 1. the id was already redeemed or revoked — **single use**;
    /// 2. the id is not registered — an invite the hub never minted, or one it has forgotten;
    /// 3. the invite has expired;
    /// 4. the invite does not verify — a tampered role, expiry, relay URL or signature;
    /// 5. the supplied invite is not byte-identical to the registered one, so a valid invite
    ///    of one role can never be swapped for a valid invite of another;
    /// 6. the issuing admin no longer holds the admin role, so revoking an admin invalidates
    ///    their outstanding invites;
    /// 7. the device key is already enrolled, or already waiting in another enrolment.
    ///
    /// On success the invite is **consumed immediately** and a [`PendingEnrollment`] is
    /// created. No principal is registered, no grant is installed, no session token exists
    /// and the device key is **not** admitted: an Admin must still call
    /// [`Self::confirm_enrollment`] with the matching confirmation code.
    ///
    /// The replay check comes before the pending-map check on purpose: a consumed invite is
    /// no longer pending, so checking pending first would report a replay as "unknown invite"
    /// and make the bounded remembered set pointless.
    ///
    /// # Errors
    ///
    /// [`RelayError::Invite`] for every invite failure, [`RelayError::Unauthorized`] when the
    /// device key is already known, [`RelayError::ResourceExhausted`] when the enrolment table
    /// is full, and a store failure, which rolls back (so the invite stays redeemable).
    pub fn redeem_invite(
        &self,
        invite: &HouseholdInvite,
        device_key: &DevicePublicKey,
        display_name: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<PendingEnrollment, RelayError> {
        self.redeem_invite_with_policy(invite, device_key, display_name, false, now)
    }

    /// [`Self::redeem_invite`] with the loopback `ws://` policy flag
    /// [`HouseholdInvite::verify_with_policy`] takes.
    ///
    /// A loopback `ws://` invite can only be redeemed with the same policy it was minted under;
    /// a remote `wss://` invite is verified strictly whatever this flag says, because
    /// [`wire::validate_relay_url`] only ever permits plaintext for a strictly loopback host.
    ///
    /// # Errors
    ///
    /// Everything [`Self::redeem_invite`] can return.
    pub fn redeem_invite_with_policy(
        &self,
        invite: &HouseholdInvite,
        device_key: &DevicePublicKey,
        display_name: Option<String>,
        allow_loopback_ws: bool,
        now: DateTime<Utc>,
    ) -> Result<PendingEnrollment, RelayError> {
        let mut guard = self.lock();
        guard.prune_invites(now);
        guard.prune_enrollments(now);

        if guard.is_spent(&invite.invite_id) {
            return Err(RelayError::Invite("invite already redeemed".to_string()));
        }
        let registered = guard
            .invites
            .get(&invite.invite_id)
            .map(|record| record.invite.clone())
            .ok_or_else(|| RelayError::Invite("unknown invite".to_string()))?;

        if invite.is_expired(now) {
            return Err(RelayError::Invite("invite expired".to_string()));
        }
        invite.verify_with_policy(allow_loopback_ws)?;
        if registered != *invite {
            return Err(RelayError::Invite(
                "invite does not match the registered invite".to_string(),
            ));
        }
        if !self.is_admin_locked(&guard, &invite.issued_by) {
            return Err(RelayError::Invite(
                "invite issuer is no longer a household admin".to_string(),
            ));
        }
        if guard.enrolled_devices.contains_key(&device_key.key_hash())
            || guard
                .pending_enrollments
                .values()
                .any(|enrollment| enrollment.device_key == *device_key)
        {
            return Err(RelayError::Unauthorized(
                "that device key is already enrolled or awaiting confirmation".to_string(),
            ));
        }
        if guard.pending_enrollments.len() >= MAX_PENDING_ENROLLMENTS {
            return Err(RelayError::ResourceExhausted(format!(
                "at most {MAX_PENDING_ENROLLMENTS} enrolments may be pending"
            )));
        }

        let rollback = guard.clone();
        let principal_id = self.mint_principal_id(&guard, &invite.role)?;
        let confirmation_code = invite.confirmation_code(device_key);
        let expires_at = invite
            .expires_at
            .min(now + MAX_ENROLLMENT_TTL);
        let enrollment = PendingEnrollment {
            enrollment_id: Uuid::now_v7(),
            invite_id: invite.invite_id,
            principal_id: principal_id.clone(),
            role: invite.role.clone(),
            device_key: *device_key,
            confirmation_code,
            issued_by: invite.issued_by.clone(),
            expires_at,
            display_name,
        };

        // Consume the invite *before* anything else, so a crash after this point can never
        // leave a redeemable invite behind.
        if let Some(record) = guard.invites.get_mut(&invite.invite_id) {
            record.status = InviteStatus::Consumed;
        }
        guard.known_principals.insert(principal_id);
        guard
            .pending_enrollments
            .insert(enrollment.enrollment_id, enrollment.clone());

        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            return Err(err);
        }
        Ok(enrollment)
    }

    /// An Admin confirms a pending enrolment, which is the moment grants exist and the device
    /// key is admitted.
    ///
    /// The confirmation code binds the invite's single-use secret, the enrolling device's
    /// public key and the hub's Noise static key, so an admin comparing the code their hub
    /// shows with the code the new device shows has confirmed that the device holding the
    /// invite is the device about to be enrolled. That is what stops a leaked QR code from
    /// being redeemed by somebody else's phone.
    ///
    /// # Errors
    ///
    /// [`RelayError::Unauthorized`] when `admin` is not a household admin, the enrolment is
    /// unknown or expired, or the code does not match; [`RelayError::Household`] when the
    /// principal may not be enrolled or the issuing admin has since been revoked; anything
    /// compilation or delegation can return; and a store failure, which rolls back.
    pub fn confirm_enrollment(
        &self,
        admin: &PrincipalId,
        enrollment_id: Uuid,
        confirmation_code: &str,
        now: DateTime<Utc>,
    ) -> Result<EnrolledDevice, RelayError> {
        let mut guard = self.lock();
        guard.prune_enrollments(now);

        if !self.is_admin_locked(&guard, admin) {
            return Err(RelayError::Unauthorized(
                "only a household admin may confirm an enrolment".to_string(),
            ));
        }
        let enrollment = guard
            .pending_enrollments
            .get(&enrollment_id)
            .cloned()
            .ok_or_else(|| {
                RelayError::Unauthorized("unknown or expired enrolment".to_string())
            })?;
        if now >= enrollment.expires_at {
            return Err(RelayError::Unauthorized(
                "the enrolment has expired".to_string(),
            ));
        }
        if !constant_time_eq(
            enrollment.confirmation_code.trim(),
            confirmation_code.trim(),
        ) {
            return Err(RelayError::Unauthorized(
                "the confirmation code does not match".to_string(),
            ));
        }
        // The delegation is performed from the admin who minted the invite, so revoking that
        // admin still invalidates the enrolment.
        if !self.is_admin_locked(&guard, &enrollment.issued_by) {
            return Err(household_error(
                "the admin who issued the invite is no longer a household admin",
            ));
        }
        self.ensure_fresh_principal(&enrollment.principal_id)?;
        if guard.enrolled_devices.len() >= MAX_ENROLLED_DEVICES {
            return Err(RelayError::ResourceExhausted(format!(
                "at most {MAX_ENROLLED_DEVICES} device keys may be enrolled"
            )));
        }

        let rollback = guard.clone();
        let compiled = compile_role(
            &enrollment.role,
            &enrollment.principal_id,
            &enrollment.issued_by,
            &[],
            now,
            &self.tree,
            &self.schemas,
        )?;
        let (installed, _omissions) = self.delegate_and_install(
            &enrollment.issued_by,
            &enrollment.principal_id,
            &compiled,
            &enrollment.role,
        )?;

        guard.members.insert(
            enrollment.principal_id.clone(),
            MemberRecord {
                principal: enrollment.principal_id.clone(),
                role: enrollment.role.clone(),
                joined_at: now,
                grant_ids: installed.clone(),
                remote_allowed: enrollment.role.default_remote_allowed(),
            },
        );
        guard.known_principals.insert(enrollment.principal_id.clone());
        guard.pending_enrollments.remove(&enrollment_id);

        let device = EnrolledDevice {
            device_key: enrollment.device_key,
            principal_id: enrollment.principal_id.clone(),
            enrolled_by: admin.clone(),
            role: enrollment.role.clone(),
            remote_allowed: enrollment.role.default_remote_allowed(),
            revoked: false,
            enrolled_at: now,
            display_name: enrollment.display_name.clone(),
        };
        guard
            .enrolled_devices
            .insert(device.device_key.key_hash(), device.clone());

        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            self.rollback_grants(&installed);
            return Err(err);
        }
        Ok(device)
    }

    /// Enrols a device key for an existing household principal.
    ///
    /// This is how an Admin's or a Member's own phone gets a relay credential without going
    /// through an invite: the admin is already authenticated locally, so no bearer QR code is
    /// involved and no confirmation code is needed.
    ///
    /// # Errors
    ///
    /// [`RelayError::Unauthorized`] when `admin` is not a household admin or the device key is
    /// already enrolled, [`RelayError::Household`] when `principal` holds no household role,
    /// [`RelayError::ResourceExhausted`] when the device table is full, and a store failure.
    pub fn enroll_device(
        &self,
        admin: &PrincipalId,
        principal: &PrincipalId,
        device_key: &DevicePublicKey,
        now: DateTime<Utc>,
    ) -> Result<EnrolledDevice, RelayError> {
        let mut guard = self.lock();
        if !self.is_admin_locked(&guard, admin) {
            return Err(RelayError::Unauthorized(
                "only a household admin may enrol a device".to_string(),
            ));
        }
        let Some(role) = Self::role_of_locked(&guard, principal) else {
            return Err(household_error(format!(
                "principal '{principal}' holds no household role"
            )));
        };
        if guard.enrolled_devices.contains_key(&device_key.key_hash()) {
            return Err(RelayError::Unauthorized(
                "that device key is already enrolled".to_string(),
            ));
        }
        if guard.enrolled_devices.len() >= MAX_ENROLLED_DEVICES {
            return Err(RelayError::ResourceExhausted(format!(
                "at most {MAX_ENROLLED_DEVICES} device keys may be enrolled"
            )));
        }

        let rollback = guard.clone();
        let remote_allowed = guard
            .members
            .get(principal)
            .map_or_else(|| role.default_remote_allowed(), |record| record.remote_allowed);
        let device = EnrolledDevice {
            device_key: *device_key,
            principal_id: principal.clone(),
            enrolled_by: admin.clone(),
            role,
            remote_allowed,
            revoked: false,
            enrolled_at: now,
            display_name: None,
        };
        guard
            .enrolled_devices
            .insert(device.device_key.key_hash(), device.clone());

        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            return Err(err);
        }
        Ok(device)
    }

    /// The enrolment record for `device_key`, if the hub has ever admitted it.
    ///
    /// Returns the record even when it is revoked, so a caller can tell "never enrolled" from
    /// "enrolled and then revoked" — but [`Self::issue_relay_ticket`] and
    /// [`Self::check_remote_access`] both refuse a revoked device.
    #[must_use]
    pub fn is_device_enrolled(&self, device_key: &DevicePublicKey) -> Option<EnrolledDevice> {
        let guard = self.lock();
        guard.enrolled_devices.get(&device_key.key_hash()).cloned()
    }

    /// Every enrolled device, ordered by device key hash.
    #[must_use]
    pub fn enrolled_devices(&self) -> Vec<EnrolledDevice> {
        let guard = self.lock();
        guard.enrolled_devices.values().cloned().collect()
    }

    /// Every enrolment awaiting an Admin's confirmation, ordered by enrolment id.
    #[must_use]
    pub fn pending_enrollments(&self) -> Vec<PendingEnrollment> {
        let guard = self.lock();
        guard.pending_enrollments.values().cloned().collect()
    }

    /// Fails closed unless `device_key` may act as `principal` **over the remote relay**.
    ///
    /// This is the single remote-access gate. It requires all four of:
    ///
    /// 1. the device key is enrolled at all;
    /// 2. the device has not been revoked;
    /// 3. the device belongs to `principal` — a ticket or a session for one member is never
    ///    good for another;
    /// 4. the member's `remote_allowed` policy is `true`. **Every role is local-only by
    ///    default**, so this is `false` until an Admin opts the member in with
    ///    [`HouseholdDirectory::set_remote_allowed`].
    ///
    /// # Errors
    ///
    /// [`RelayError::Unauthorized`] for every one of those four failures.
    pub fn check_remote_access(
        &self,
        principal: &PrincipalId,
        device_key: &DevicePublicKey,
    ) -> Result<(), RelayError> {
        let guard = self.lock();
        let Some(device) = guard.enrolled_devices.get(&device_key.key_hash()) else {
            return Err(RelayError::Unauthorized(
                "that device key is not enrolled".to_string(),
            ));
        };
        if device.revoked {
            return Err(RelayError::Unauthorized(
                "that device key has been revoked".to_string(),
            ));
        }
        if device.principal_id != *principal {
            return Err(RelayError::Unauthorized(
                "that device key does not belong to this principal".to_string(),
            ));
        }
        let allowed = guard
            .members
            .get(principal)
            .map_or(device.remote_allowed, |record| record.remote_allowed);
        if !allowed {
            return Err(RelayError::Unauthorized(
                "remote access is not permitted for this household role".to_string(),
            ));
        }
        Ok(())
    }

    /// Issues a relay admission ticket for an enrolled device.
    ///
    /// This is the only place a [`ClientAdmissionTicket`] is minted for a household member, so
    /// it is where the remote-access policy is enforced. An unenrolled device, a revoked
    /// device, a device whose principal holds no live grants, and a device whose principal may
    /// not use the relay are all refused.
    ///
    /// The ticket is bound to `SHA-256(device public key)`, and it expires after
    /// [`RELAY_TICKET_TTL`].
    ///
    /// The relay never learns the device's *key* — Noise XK keeps that encrypted — but the
    /// `device_key_hash` in the ticket is fixed for the life of the device, so a relay can link
    /// every session of one device to that device. The hash is an identifier, not a cloak.
    ///
    /// # Errors
    ///
    /// [`RelayError::Unauthorized`] when the device may not use the relay, and
    /// [`RelayError::AdmissionTicket`] when the ticket cannot be issued.
    pub fn issue_relay_ticket(
        &self,
        hub_keypair: &HubKeypair,
        device_key: &DevicePublicKey,
        now: DateTime<Utc>,
    ) -> Result<ClientAdmissionTicket, RelayError> {
        let principal = {
            let guard = self.lock();
            let Some(device) = guard.enrolled_devices.get(&device_key.key_hash()) else {
                return Err(RelayError::Unauthorized(
                    "that device key is not enrolled".to_string(),
                ));
            };
            if device.revoked {
                return Err(RelayError::Unauthorized(
                    "that device key has been revoked".to_string(),
                ));
            }
            device.principal_id.clone()
        };
        self.check_remote_access(&principal, device_key)?;
        self.verify_member_live(&principal)?;
        ClientAdmissionTicket::issue(hub_keypair, device_key, now.timestamp(), RELAY_TICKET_TTL)
    }

    /// Turns remote relay access on or off for one member.
    ///
    /// **This is the opt-in.** Every role starts local-only
    /// ([`HouseholdRole::default_remote_allowed`] is `false` for all of them), so an Admin has
    /// to call this with `true` — for another member, or for themselves — before that member's
    /// enrolled device can be issued an admission ticket or hold a relayed session.
    ///
    /// The member's policy is authoritative and is refreshed onto every device already enrolled
    /// for them, so an existing session's next ticket request sees the new answer immediately.
    ///
    /// # Errors
    ///
    /// [`RelayError::Unauthorized`] when `admin` is not a household admin,
    /// [`RelayError::Household`] when `member` holds no household role, and a store failure.
    pub fn set_remote_allowed(
        &self,
        admin: &PrincipalId,
        member: &PrincipalId,
        allowed: bool,
    ) -> Result<(), RelayError> {
        let mut guard = self.lock();
        if !self.is_admin_locked(&guard, admin) {
            return Err(RelayError::Unauthorized(
                "only a household admin may change remote access".to_string(),
            ));
        }
        if !guard.members.contains_key(member) {
            return Err(household_error(format!(
                "principal '{member}' holds no household role"
            )));
        }

        let rollback = guard.clone();
        if let Some(record) = guard.members.get_mut(member) {
            record.remote_allowed = allowed;
        }
        for device in guard.enrolled_devices.values_mut() {
            if device.principal_id == *member {
                device.remote_allowed = allowed;
            }
        }

        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            return Err(err);
        }
        Ok(())
    }

    /// Revokes every grant a member holds, advancing their [`GrantEpoch`], revokes every
    /// device key enrolled for them, **and cascades to every member they delegated to**.
    ///
    /// The epoch bump is what kills live tunneled sessions: a stream capability token minted
    /// before the bump no longer matches the principal's live epoch. Revoking the device keys
    /// is what kills the *next* session: no admission ticket can be issued for them again.
    ///
    /// The principal is added to the revoked set, so it can never be re-minted by an invite
    /// redemption, and every pending invite that principal issued is withdrawn.
    ///
    /// # Cascade
    ///
    /// Authority in a household is a delegation chain, so revocation is a chain too: revoking
    /// an admin revokes every member whose live grants that admin issued, and recursively every
    /// member those members issued (A -> B -> C). The cascade is applied both to the
    /// [`GrantTable`] and to the persisted [`HouseholdDirectory`] state — member records,
    /// revoked principals, invites, pending enrolments and enrolled devices — so a
    /// cascade-revoked admin cannot keep confirming enrolments, enrolling devices, minting
    /// invites or revoking anybody else.
    ///
    /// # Errors
    ///
    /// [`RelayError::Household`] when `actor` is neither an admin nor root, or when `member`
    /// is root; anything [`GrantTable::revoke_all_for_principal`] can return; and a store
    /// failure, which rolls back.
    pub fn revoke_member(
        &self,
        actor: &PrincipalId,
        member: &PrincipalId,
    ) -> Result<GrantEpoch, RelayError> {
        if member.is_root() {
            return Err(household_error("the root principal cannot be revoked"));
        }
        let mut guard = self.lock();
        let actor_is_admin = self.is_admin_locked(&guard, actor);
        if !actor.is_root() && !actor_is_admin {
            return Err(household_error(
                "only a household admin or root may revoke a member",
            ));
        }

        // H-2c: revocation cascades. Every member whose live grants were issued by `member` loses
        // them too — transitively, because a downstream admin may have delegated further
        // (A -> B -> C). The set is computed from the **live grant table** before a single grant
        // is revoked, and it is applied to the persisted directory state as well: the member
        // record, the revoked set, the invites, the pending enrolments and the enrolled devices.
        // Without this, core's cascade (which follows one parent grant per installed grant) can
        // leave a downstream admin's record — and even their grants — in place.
        let mut cascade: Vec<PrincipalId> = Vec::new();
        let mut queue: VecDeque<PrincipalId> = VecDeque::new();
        let mut seen: BTreeSet<PrincipalId> = BTreeSet::new();
        seen.insert(member.clone());
        queue.push_back(member.clone());
        while let Some(issuer) = queue.pop_front() {
            for downstream in self.downstream_members(&guard, &issuer) {
                if seen.insert(downstream.clone()) {
                    cascade.push(downstream.clone());
                    queue.push_back(downstream);
                }
            }
        }

        // Stage the entire directory change before publishing any irreversible epoch bumps.
        let mut staged = guard.clone();
        for principal in &seen {
            staged.members.remove(principal);
            staged.revoked_principals.insert(principal.clone());
            staged.known_principals.insert(principal.clone());
            staged.revoke_invites_from(principal);
            staged
                .pending_enrollments
                .retain(|_, enrollment| enrollment.issued_by != *principal);
        }

        // N1: a device dies with the principal it speaks for **and** with the admin who
        // admitted it. An admin may enrol a device key for somebody else, so `principal_id`
        // alone is not enough: a revoked admin would otherwise keep a live relay credential
        // in a household they no longer belong to, holding it through another member's
        // still-valid role. Every principal in the revoked set — the target and the whole
        // cascade — counts as an enroller here.
        for device in staged.enrolled_devices.values_mut() {
            if seen.contains(&device.principal_id)
                || seen.contains(&device.enrolled_by)
            {
                device.revoked = true;
                device.remote_allowed = false;
            }
        }

        self.persist_locked(&staged)?;
        *guard = staged;

        // Root can revoke any principal. Revoke the target once so the returned epoch
        // is exactly the one observers see, then cover all downstream delegations.
        let root = PrincipalId::root();
        let epoch = self.table.revoke_all_for_principal(member, &root)?;
        for principal in cascade {
            self.table.revoke_all_for_principal(&principal, &root)?;
        }
        Ok(epoch)
    }

    /// The role `principal` currently holds, if any.
    #[must_use]
    pub fn role_of(&self, principal: &PrincipalId) -> Option<HouseholdRole> {
        let guard = self.lock();
        Self::role_of_locked(&guard, principal)
    }

    /// Whether `principal` may reach the hub over the relay, as currently recorded.
    #[must_use]
    pub fn remote_allowed(&self, principal: &PrincipalId) -> Option<bool> {
        let guard = self.lock();
        guard.members.get(principal).map(|record| record.remote_allowed)
    }

    /// Every recorded member, ordered by principal.
    #[must_use]
    pub fn members(&self) -> Vec<MemberRecord> {
        let guard = self.lock();
        guard.members.values().cloned().collect()
    }

    /// Ids of every invite that is registered and not yet redeemed, in ascending id order.
    #[must_use]
    pub fn pending_invites(&self) -> Vec<Uuid> {
        let guard = self.lock();
        guard
            .invites
            .iter()
            .filter(|(_, record)| record.status == InviteStatus::Pending)
            .map(|(id, _)| *id)
            .collect()
    }

    /// What the hub has done with `invite_id`, if it has ever seen it.
    #[must_use]
    pub fn invite_status(&self, invite_id: &Uuid) -> Option<InviteStatus> {
        let guard = self.lock();
        guard.invites.get(invite_id).map(|record| record.status)
    }

    /// Whether `principal` was ever revoked and may therefore never be reused.
    #[must_use]
    pub fn is_revoked_principal(&self, principal: &PrincipalId) -> bool {
        let guard = self.lock();
        guard.revoked_principals.contains(principal)
    }

    /// Fails closed unless the principal holds at least one live (non-expired) **non-`Deny`**
    /// grant. Root always passes.
    ///
    /// [`GrantTable::list_for_principal`] already filters expired grants, so this is what makes
    /// an expired Guest fail closed on an **established** session, not merely on new requests.
    ///
    /// A surviving `Deny` is deliberately **not** liveness. A revoked member keeps every
    /// principal-tree and `Critical`-schema `Deny` the role ever installed, so counting any
    /// grant at all would read a fully revoked principal as live and keep their session open.
    ///
    /// # Errors
    ///
    /// [`RelayError::Unauthorized`] when the principal holds no live `Allow`/`Ask` grant.
    pub fn verify_member_live(&self, principal: &PrincipalId) -> Result<(), RelayError> {
        if principal.is_root() {
            return Ok(());
        }
        let live = self.table.list_for_principal(principal);
        if !live
            .iter()
            .any(|grant| grant.effect != GrantEffect::Deny)
        {
            return Err(RelayError::Unauthorized(format!(
                "principal '{principal}' holds no live grants"
            )));
        }
        Ok(())
    }

    /// Upgrades every existing member's grants for a schema that was registered `Critical`
    /// **after** their role was compiled.
    ///
    /// [`compile_role`] reads the live schema registry, so a role compiled before
    /// `alarm.arm@1` was registered carries no `Ask` for it — and a Member would then be able
    /// to actuate a newly registered privileged surface silently. This method closes that gap
    /// for members that already exist:
    ///
    /// * a **Member** gets a `Request` `Ask` on `/**` for the newly `Critical` schema, so
    ///   actuating it needs an Admin's approval;
    /// * a **Kid** or **Guest** gets the explicit `/**` `Deny` for every bus action, which is
    ///   monotone `Deny`-wins and therefore cannot be carved out later.
    ///
    /// Every grant is installed through monotonic delegation from `admin`, so an admin cannot
    /// hand out what they no longer hold, and a schema that is already covered by a live grant
    /// for that member is skipped so the call is idempotent.
    ///
    /// "Covered" is deliberately strict for a **Member**: only a live `Request` `Ask` whose
    /// target is exactly `/**` and whose schema is `Exact(name)` counts. A `ThingId`-pinned
    /// `Allow`, an `ExactPath` grant or a single-room extra grants nothing at all for the
    /// *other* Things and rooms, which stay silently `Allow` through the Member's broad
    /// `/**` / `Any` `Request` grant — so they must never suppress the `/**` `Ask`.
    ///
    /// # Errors
    ///
    /// [`RelayError::Unauthorized`] when `admin` does not currently hold administrative
    /// authority, anything delegation can return, and a store failure, which rolls back.
    pub fn refresh_member_critical_grants(
        &self,
        admin: &PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<Vec<Uuid>, RelayError> {
        let critical = critical_schemas(&self.schemas);
        if critical.is_empty() {
            return Ok(Vec::new());
        }

        let mut guard = self.lock();
        if !self.is_admin_locked(&guard, admin) {
            return Err(RelayError::Unauthorized(
                "only a household admin may refresh critical grants".to_string(),
            ));
        }

        // Snapshot the work list before any mutation, so a failure cannot leave a half-refreshed
        // directory behind.
        let mut requested: Vec<(PrincipalId, HouseholdRole, Vec<Grant>)> = Vec::new();
        for (member, record) in &guard.members {
            if member == admin {
                continue;
            }
            let live = self.table.list_for_principal(member);
            let mut grants = Vec::new();
            match record.role {
                HouseholdRole::Admin => continue,
                // An already-lapsed guest holds nothing live to upgrade.
                HouseholdRole::Guest { expires_at, .. } if expires_at <= now => continue,
                HouseholdRole::Member => {
                    for name in &critical {
                        // M7: a schema counts as covered **only** by the very grant this method
                        // would otherwise install — an active `Request` `Ask` on the whole tree
                        // (`/**`) naming the schema exactly. Anything narrower is *not* coverage:
                        // a `ThingId`-pinned `Allow`, an `ExactPath` grant or a single-room extra
                        // leaves every other Thing and every other room silently `Allow` through
                        // the Member's broad `/**` / `Any` `Request` grant, which is precisely the
                        // gap this refresh exists to close.
                        let covered = live.iter().any(|grant| {
                            grant.action == BusAction::Request
                                && grant.effect == GrantEffect::Ask
                                && grant.target == GrantTarget::PathGlob(PathGlob::any())
                                && matches!(&grant.schema, SchemaPattern::Exact(exact) if exact == name)
                        });
                        if covered {
                            continue;
                        }
                        grants.push(
                            Grant::new(
                                member.clone(),
                                BusAction::Request,
                                GrantTarget::PathGlob(PathGlob::any()),
                                SchemaPattern::Exact(name.clone()),
                                GrantEffect::Ask,
                                admin.clone(),
                            )
                            .with_constraints(role_constraints(&record.role))
                            .with_follow_new(true),
                        );
                    }
                }
                HouseholdRole::Kid { .. } | HouseholdRole::Guest { .. } => {
                    for name in &critical {
                        for action in ALL_ACTIONS {
                            let covered = live.iter().any(|grant| {
                                grant.action == action
                                    && grant.effect == GrantEffect::Deny
                                    && grant.target == GrantTarget::PathGlob(PathGlob::any())
                                    && matches!(&grant.schema, SchemaPattern::Exact(exact) if exact == name)
                            });
                            if covered {
                                continue;
                            }
                            grants.push(
                                Grant::new(
                                    member.clone(),
                                    action,
                                    GrantTarget::PathGlob(PathGlob::any()),
                                    SchemaPattern::Exact(name.clone()),
                                    GrantEffect::Deny,
                                    admin.clone(),
                                )
                                .with_constraints(role_constraints(&record.role))
                                .with_follow_new(true),
                            );
                        }
                    }
                }
            }
            if !grants.is_empty() {
                requested.push((member.clone(), record.role.clone(), grants));
            }
        }

        let rollback = guard.clone();
        let mut installed_all = Vec::new();
        for (member, role, grants) in requested {
            let effective =
                self.table
                    .delegate_for_child(admin, &member, &grants, &[], &[], &self.tree)?;
            let role_bounds = role_constraints(&role);
            let mut installed = Vec::with_capacity(effective.bus_grants.len());
            for mut grant in effective.bus_grants {
                grant.constraints = grant.constraints.intersect(&role_bounds);
                installed.push(self.table.add_grant(grant)?);
            }
            if let Some(record) = guard.members.get_mut(&member) {
                record.grant_ids.extend(installed.iter().copied());
            }
            installed_all.extend(installed);
        }

        if installed_all.is_empty() {
            return Ok(installed_all);
        }
        if let Err(err) = self.persist_locked(&guard) {
            *guard = rollback;
            self.rollback_grants(&installed_all);
            return Err(err);
        }
        Ok(installed_all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DeviceKeypair;
    use serde_json::json;
    use wrath_core::{GrantCheck, GrantDecision, Origin, Provenance, Schema};

    const RELAY_URL: &str = "wss://relay.example.invalid";

    fn principal(raw: &str) -> PrincipalId {
        PrincipalId::new(raw).expect("test principal path is valid")
    }

    fn path(raw: &str) -> Path {
        Path::new(raw).expect("test path is valid")
    }

    fn schema(raw: &str) -> SchemaName {
        SchemaName::parse(raw).expect("test schema name is valid")
    }

    fn pattern(raw: &str) -> SchemaPattern {
        SchemaPattern::parse(raw).expect("test schema pattern is valid")
    }

    fn glob(raw: &str) -> PathGlob {
        PathGlob::new(raw).expect("test glob is valid")
    }

    /// A registry with two `Standard` and four `Critical` schemas, including a dotted
    /// sub-family (`ptz.request`) and a family that merely shares a prefix (`locksmith`).
    fn registry() -> Arc<SchemaRegistry> {
        let registry = SchemaRegistry::new();
        for (name, safety) in [
            ("reading@1", SafetyClass::Standard),
            ("motion@1", SafetyClass::Standard),
            ("lock@1", SafetyClass::Critical),
            ("cover@1", SafetyClass::Critical),
            ("alarm@1", SafetyClass::Critical),
            ("ptz.request@1", SafetyClass::Critical),
            ("locksmith@1", SafetyClass::Standard),
        ] {
            registry
                .register(Schema::new(schema(name), json!({})).with_safety(safety))
                .expect("test schema registers");
        }
        Arc::new(registry)
    }

    fn fixture() -> (Arc<GrantTable>, Arc<PathTree>, HouseholdDirectory) {
        let (table, tree, directory, _hub) = fixture_with_hub();
        (table, tree, directory)
    }

    /// A fixture that also hands back the hub keypair the directory was pinned to, so an
    /// invite can be minted by the very hub that will be asked to register it.
    fn fixture_with_hub() -> (
        Arc<GrantTable>,
        Arc<PathTree>,
        HouseholdDirectory,
        HubKeypair,
    ) {
        let table = Arc::new(GrantTable::new());
        let tree = Arc::new(PathTree::new());
        let hub = HubKeypair::generate().expect("test hub keypair");
        let directory = HouseholdDirectory::with_schemas(
            Arc::clone(&table),
            Arc::clone(&tree),
            registry(),
            hub.ed25519_public_key(),
        );
        (table, tree, directory, hub)
    }

    fn kid_role(rooms: &[&str]) -> HouseholdRole {
        HouseholdRole::Kid {
            rooms: rooms.iter().map(|r| (*r).to_string()).collect(),
        }
    }

    fn guest_role(rooms: &[&str], expires_at: DateTime<Utc>) -> HouseholdRole {
        HouseholdRole::Guest {
            rooms: rooms.iter().map(|r| (*r).to_string()).collect(),
            expires_at,
        }
    }

    fn install(table: &GrantTable, compiled: CompiledRole) -> Vec<Uuid> {
        compiled
            .grants
            .into_iter()
            .map(|grant| {
                table
                    .add_grant_as(&PrincipalId::root(), grant)
                    .expect("root may install a grant")
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate(
        table: &GrantTable,
        tree: &PathTree,
        who: &PrincipalId,
        action: BusAction,
        thing_id: ThingId,
        at: &Path,
        schema_name: &SchemaName,
        safety: SafetyClass,
    ) -> GrantDecision {
        table.evaluate(&GrantCheck {
            principal: who,
            subscriber_class: SubscriberClass::Standard,
            action,
            thing_id,
            path: at,
            schema: schema_name,
            schema_ephemeral: false,
            schema_safety: safety,
            thing_mounted_at: tree.mounted_at(thing_id, at),
            provenance: Provenance::from_origin(Origin::Human),
            hop_count: 0,
            now: Utc::now(),
        })
    }

    fn count_effects(grants: &[Grant]) -> (usize, usize) {
        let allows = grants
            .iter()
            .filter(|g| g.effect == GrantEffect::Allow)
            .count();
        let denies = grants
            .iter()
            .filter(|g| g.effect == GrantEffect::Deny)
            .count();
        (allows, denies)
    }

    /// Boots an admin and returns the directory, table, tree and hub keypair.
    fn booted() -> (
        Arc<GrantTable>,
        Arc<PathTree>,
        HouseholdDirectory,
        HubKeypair,
        PrincipalId,
    ) {
        let (table, tree, directory, hub) = fixture_with_hub();
        let admin = principal("/people/admin-1");
        directory
            .bootstrap_admin(&admin)
            .expect("the first admin bootstraps");
        (table, tree, directory, hub, admin)
    }

    #[test]
    fn directory_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<HouseholdDirectory>();
        assert_send_sync::<MemoryHouseholdStore>();
        assert_send_sync::<FileHouseholdStore>();
    }

    // ---------------------------------------------------------------------------------
    // H3 — no household role may Emit on a device path
    // ---------------------------------------------------------------------------------

    #[test]
    fn no_role_holds_emit_on_a_device_path() {
        let (table, tree, _dir) = fixture();
        let now = Utc::now();
        let zone = path("/zones/alpha");
        let thing = tree
            .register(zone.clone(), vec![], vec![])
            .expect("thing registers");

        for (role, who) in [
            (HouseholdRole::Admin, principal("/people/admin-1")),
            (HouseholdRole::Member, principal("/people/member-1")),
            (kid_role(&["/zones/alpha"]), principal("/people/kid-1")),
            (
                guest_role(&["/zones/alpha"], now + Duration::days(1)),
                principal("/people/guest-1"),
            ),
        ] {
            let compiled = compile_role(
                &role,
                &who,
                &PrincipalId::root(),
                &[],
                now,
                &tree,
                &registry(),
            )
            .expect("role compiles");
            // Nothing in the compiled set is an `Emit` grant on a path glob that is not the
            // personal namespace.
            for grant in &compiled.grants {
                if grant.action != BusAction::Emit || grant.effect != GrantEffect::Allow {
                    continue;
                }
                let GrantTarget::PathGlob(target) = &grant.target else {
                    panic!("an emit grant must be path-scoped");
                };
                assert!(
                    target.as_str() == PEOPLE_TREE_GLOB
                        || target.as_str() == HOUSEHOLD_TREE_GLOB
                        || target.as_str().starts_with("/people/"),
                    "role {role:?} holds Emit on {target}",
                );
            }
            install(&table, compiled);
            assert!(
                matches!(
                    evaluate(
                        &table,
                        &tree,
                        &who,
                        BusAction::Emit,
                        thing,
                        &zone,
                        &schema("motion@1"),
                        SafetyClass::Standard
                    ),
                    GrantDecision::Deny(_)
                ),
                "role {role:?} must not be able to forge device state",
            );
        }
    }

    #[test]
    fn admin_may_emit_in_the_personal_and_household_namespaces() {
        let (table, tree, _dir) = fixture();
        let admin = principal("/people/admin-1");
        let compiled = compile_role(
            &HouseholdRole::Admin,
            &admin,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("admin compiles");
        install(&table, compiled);

        for raw in ["/people/admin-1/notes", "/household/scenes"] {
            let at = path(raw);
            let thing = tree.register(at.clone(), vec![], vec![]).expect("mounts");
            assert!(
                matches!(
                    evaluate(
                        &table,
                        &tree,
                        &admin,
                        BusAction::Emit,
                        thing,
                        &at,
                        &schema("motion@1"),
                        SafetyClass::Standard
                    ),
                    GrantDecision::Allow { .. }
                ),
                "an admin may emit at {raw}",
            );
        }
    }

    #[test]
    fn admin_still_holds_every_non_emit_action_on_device_paths() {
        let (table, tree, _dir) = fixture();
        let admin = principal("/people/admin-1");
        let compiled = compile_role(
            &HouseholdRole::Admin,
            &admin,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("admin compiles");
        install(&table, compiled);

        let zone = path("/zones/alpha");
        let thing = tree.register(zone.clone(), vec![], vec![]).expect("mounts");
        for action in ADMIN_DEVICE_ACTIONS {
            assert!(
                matches!(
                    evaluate(
                        &table,
                        &tree,
                        &admin,
                        action,
                        thing,
                        &zone,
                        &schema("reading@1"),
                        SafetyClass::Standard
                    ),
                    GrantDecision::Allow { .. }
                ),
                "an admin keeps {action:?} on a device path",
            );
        }
        // And the principal tree stays closed.
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &admin,
                BusAction::Receive,
                ThingId::mint(),
                &path("/principals/root"),
                &schema("reading@1"),
                SafetyClass::Standard
            ),
            GrantDecision::Deny(_)
        ));
    }

    #[test]
    fn a_member_may_emit_only_in_its_own_subtree() {
        let (table, tree, _dir) = fixture();
        let member = principal("/people/member-1");
        let compiled = compile_role(
            &HouseholdRole::Member,
            &member,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("member compiles");
        install(&table, compiled);

        let own = path("/people/member-1/notes");
        let own_thing = tree.register(own.clone(), vec![], vec![]).expect("mounts");
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &member,
                BusAction::Emit,
                own_thing,
                &own,
                &schema("motion@1"),
                SafetyClass::Standard
            ),
            GrantDecision::Allow { .. }
        ));

        let other = path("/people/member-2/notes");
        let other_thing = tree.register(other.clone(), vec![], vec![]).expect("mounts");
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &member,
                BusAction::Emit,
                other_thing,
                &other,
                &schema("motion@1"),
                SafetyClass::Standard
            ),
            GrantDecision::Deny(_)
        ));
    }

    #[test]
    fn an_emit_extra_outside_the_personal_namespace_is_refused_for_every_role() {
        let (_table, tree, _dir) = fixture();
        let now = Utc::now();
        let extra = [RoleGrantRequest {
            action: BusAction::Emit,
            target: GrantTarget::PathGlob(glob("/zones/alpha/**")),
            schema: pattern("motion@1"),
            effect: GrantEffect::Allow,
        }];
        for (role, who) in [
            (HouseholdRole::Admin, principal("/people/admin-1")),
            (HouseholdRole::Member, principal("/people/member-1")),
            (kid_role(&["/zones/alpha"]), principal("/people/kid-1")),
        ] {
            let compiled = compile_role(
                &role,
                &who,
                &PrincipalId::root(),
                &extra,
                now,
                &tree,
                &registry(),
            )
            .expect("role compiles");
            assert!(
                compiled
                    .omissions
                    .iter()
                    .any(|omission| matches!(omission, GrantOmission::EmitOutsidePersonalNamespace { .. })),
                "role {role:?} must refuse an Emit extra on a device path",
            );
            assert!(!compiled.grants.iter().any(|grant| {
                grant.action == BusAction::Emit
                    && grant.effect == GrantEffect::Allow
                    && matches!(&grant.target, GrantTarget::PathGlob(g) if g.as_str() == "/zones/alpha/**")
            }));
        }
    }

    // ---------------------------------------------------------------------------------
    // M5 — Critical families come from the schema registry
    // ---------------------------------------------------------------------------------

    #[test]
    fn critical_and_standard_lists_come_from_the_registry() {
        let schemas = registry();
        let critical = critical_schemas(&schemas);
        assert_eq!(
            critical,
            vec![
                schema("alarm@1"),
                schema("cover@1"),
                schema("lock@1"),
                schema("ptz.request@1"),
            ]
        );
        assert!(standard_schemas(&schemas).contains(&schema("reading@1")));
        assert!(standard_schemas(&schemas).contains(&schema("locksmith@1")));
        assert!(!standard_schemas(&schemas).contains(&schema("lock@1")));
    }

    #[test]
    fn a_member_must_ask_before_actuating_every_critical_schema() {
        let (table, tree, _dir) = fixture();
        // `Ask` is only reachable while a policy adapter is active; without one core fails
        // closed with `Deny(PolicyUnavailable)`, which is stricter, not weaker.
        table.set_policy_active(true);
        let member = principal("/people/member-1");
        let compiled = compile_role(
            &HouseholdRole::Member,
            &member,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("member compiles");
        install(&table, compiled);

        let door = path("/zones/alpha/front-door");
        let thing = tree.register(door.clone(), vec![], vec![]).expect("mounts");

        for name in critical_schemas(&registry()) {
            let decision = evaluate(
                &table,
                &tree,
                &member,
                BusAction::Request,
                thing,
                &door,
                &name,
                SafetyClass::Critical,
            );
            assert!(
                matches!(decision, GrantDecision::Ask { .. }),
                "{} must be an Ask for a member, got {decision:?}",
                name.as_str()
            );
        }
        // An ordinary schema is still a silent allow.
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &member,
                BusAction::Request,
                thing,
                &door,
                &schema("reading@1"),
                SafetyClass::Standard
            ),
            GrantDecision::Allow { .. }
        ));
    }

    #[test]
    fn a_kid_is_denied_every_critical_schema_on_every_action() {
        let (table, tree, _dir) = fixture();
        let kid = principal("/people/kid-1");
        let compiled = compile_role(
            &kid_role(&["/zones/alpha"]),
            &kid,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("kid compiles");
        // Seven denies for each of the four critical schemas, plus the seven principal-tree
        // denies.
        let (_, denies) = count_effects(&compiled.grants);
        assert_eq!(denies, 4 * 7 + 7);
        install(&table, compiled);

        let lamp = path("/zones/alpha/lamp");
        let thing = tree.register(lamp.clone(), vec![], vec![]).expect("mounts");
        for name in critical_schemas(&registry()) {
            for action in ALL_ACTIONS {
                assert!(
                    matches!(
                        evaluate(
                            &table,
                            &tree,
                            &kid,
                            action,
                            thing,
                            &lamp,
                            &name,
                            SafetyClass::Critical
                        ),
                        GrantDecision::Deny(_)
                    ),
                    "a kid must be denied {action:?} on {}",
                    name.as_str()
                );
            }
        }
    }

    #[test]
    fn a_kid_may_request_a_registered_standard_schema_in_its_room() {
        let (table, tree, _dir) = fixture();
        let kid = principal("/people/kid-1");
        let compiled = compile_role(
            &kid_role(&["/zones/alpha"]),
            &kid,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("kid compiles");
        install(&table, compiled);

        let lamp = path("/zones/alpha/lamp");
        let thing = tree.register(lamp.clone(), vec![], vec![]).expect("mounts");
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &kid,
                BusAction::Request,
                thing,
                &lamp,
                &schema("reading@1"),
                SafetyClass::Standard
            ),
            GrantDecision::Allow { .. }
        ));
        // A schema that is not registered at all has no grant, so it is default-denied.
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &kid,
                BusAction::Request,
                thing,
                &lamp,
                &schema("valve@1"),
                SafetyClass::Standard
            ),
            GrantDecision::Deny(_)
        ));
    }

    #[test]
    fn a_schema_registered_critical_after_compilation_is_still_denied() {
        let (table, tree, _dir) = fixture();
        let schemas = registry();
        let kid = principal("/people/kid-1");
        let compiled = compile_role(
            &kid_role(&["/zones/alpha"]),
            &kid,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &schemas,
        )
        .expect("kid compiles");
        // No wildcard `Request` *allow* exists, so nothing can ride a later registration. (The
        // principal-tree `Deny` grants do name `Any`, and a `Deny` can only ever reduce.)
        assert!(!compiled.grants.iter().any(|grant| {
            grant.action == BusAction::Request
                && grant.effect != GrantEffect::Deny
                && grant.schema == SchemaPattern::Any
        }));
        assert!(!compiled.grants.iter().any(|grant| {
            grant.action == BusAction::Request
                && grant.effect != GrantEffect::Deny
                && matches!(&grant.schema, SchemaPattern::Family(_))
        }));
        install(&table, compiled);

        schemas
            .register(
                Schema::new(schema("valve@1"), json!({})).with_safety(SafetyClass::Critical),
            )
            .expect("a new critical schema registers");
        let valve = path("/zones/alpha/valve");
        let thing = tree.register(valve.clone(), vec![], vec![]).expect("mounts");
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &kid,
                BusAction::Request,
                thing,
                &valve,
                &schema("valve@1"),
                SafetyClass::Critical
            ),
            GrantDecision::Deny(_)
        ));
    }

    #[test]
    fn mount_timing_cannot_reach_a_critical_schema() {
        let (table, tree, _dir) = fixture();
        let kid = principal("/people/kid-1");
        let compiled = compile_role(
            &kid_role(&["/zones/alpha"]),
            &kid,
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("kid compiles");
        install(&table, compiled);

        // Mounted *after* the role was compiled, on a Critical schema.
        let door = path("/zones/alpha/back-door");
        let thing = tree.register(door.clone(), vec![], vec![]).expect("mounts");
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &kid,
                BusAction::Request,
                thing,
                &door,
                &schema("lock@1"),
                SafetyClass::Critical
            ),
            GrantDecision::Deny(_)
        ));
    }

    #[test]
    fn a_kid_and_guest_extra_on_a_critical_schema_is_refused_outright() {
        let (_table, tree, _dir) = fixture();
        let now = Utc::now();
        let door = path("/zones/alpha/front-door");
        let thing = tree.register(door, vec![], vec![]).expect("mounts");
        let extra = [RoleGrantRequest {
            action: BusAction::Request,
            target: GrantTarget::Thing(thing),
            schema: pattern("lock@1"),
            effect: GrantEffect::Allow,
        }];
        for (role, who) in [
            (kid_role(&["/zones/alpha"]), principal("/people/kid-1")),
            (
                guest_role(&["/zones/alpha"], now + Duration::days(1)),
                principal("/people/guest-1"),
            ),
        ] {
            let compiled = compile_role(
                &role,
                &who,
                &PrincipalId::root(),
                &extra,
                now,
                &tree,
                &registry(),
            )
            .expect("role compiles");
            assert!(compiled
                .omissions
                .iter()
                .any(|omission| matches!(omission, GrantOmission::CriticalSchemaDenied { .. })));
        }
    }

    /// **N4.** A Kid or a Guest must never be handed a wildcard schema pattern, whether or not
    /// any `Critical` schema happens to be registered at compile time. A wildcard extra would
    /// otherwise ride over a privileged surface registered *later*: the role's own grants are
    /// enumerated over registered `Standard` names precisely so a new `Critical` name is
    /// unreachable, and a wildcard silently widens that.
    #[test]
    fn a_kid_or_guest_extra_may_never_name_a_wildcard_schema() {
        let (_table, tree, _dir) = fixture();
        let now = Utc::now();
        tree.register(path("/zones/alpha/front-door"), vec![], vec![])
            .expect("mounts");

        // No `Critical` schema at all: the refusal must not depend on one existing.
        let no_critical = SchemaRegistry::new();
        no_critical
            .register(
                Schema::new(schema("reading@1"), json!({})).with_safety(SafetyClass::Standard),
            )
            .expect("a standard schema registers");

        let wildcards = [
            ("SchemaPattern::Any", SchemaPattern::Any),
            ("a family pattern", pattern("reading")),
        ];
        for (label, wildcard) in wildcards {
            let extra = [RoleGrantRequest {
                action: BusAction::Request,
                target: GrantTarget::PathGlob(glob("/zones/alpha/**")),
                schema: wildcard.clone(),
                effect: GrantEffect::Allow,
            }];
            for (role, who) in [
                (kid_role(&["/zones/alpha"]), principal("/people/kid-1")),
                (
                    guest_role(&["/zones/alpha"], now + Duration::days(1)),
                    principal("/people/guest-1"),
                ),
            ] {
                for (registry_label, registry) in [
                    ("with no critical schema registered", &no_critical),
                    ("with critical schemas registered", &registry()),
                ] {
                    let compiled = compile_role(
                        &role,
                        &who,
                        &PrincipalId::root(),
                        &extra,
                        now,
                        &tree,
                        registry,
                    )
                    .expect("role compiles");
                    assert!(
                        compiled.omissions.iter().any(|omission| matches!(
                            omission,
                            GrantOmission::WildcardSchemaRefused { .. }
                        )),
                        "{label} must be refused for a kid or guest {registry_label}"
                    );
                    assert!(
                        !compiled
                            .grants
                            .iter()
                            .any(|grant| grant.schema == wildcard
                                && grant.effect != GrantEffect::Deny),
                        "{label} must install no grant for a kid or guest {registry_label}"
                    );
                }
            }
        }

        // An `Exact` extra is still accepted, so the rule refuses wildcards and nothing else.
        let exact = [RoleGrantRequest {
            action: BusAction::Request,
            target: GrantTarget::PathGlob(glob("/zones/alpha/**")),
            schema: pattern("reading@1"),
            effect: GrantEffect::Allow,
        }];
        let compiled = compile_role(
            &kid_role(&["/zones/alpha"]),
            &principal("/people/kid-1"),
            &PrincipalId::root(),
            &exact,
            now,
            &tree,
            &no_critical,
        )
        .expect("kid compiles");
        assert!(
            compiled.omissions.is_empty(),
            "an exact extra must still compile: {:?}",
            compiled.omissions
        );
    }

    #[test]
    fn a_member_extra_on_a_critical_schema_must_be_thing_pinned() {
        let (_table, tree, _dir) = fixture();
        let member = principal("/people/member-1");
        let unpinned = [RoleGrantRequest {
            action: BusAction::Request,
            target: GrantTarget::PathGlob(glob("/zones/alpha/**")),
            schema: pattern("lock@1"),
            effect: GrantEffect::Allow,
        }];
        let compiled = compile_role(
            &HouseholdRole::Member,
            &member,
            &PrincipalId::root(),
            &unpinned,
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("member compiles");
        assert!(compiled
            .omissions
            .iter()
            .any(|omission| matches!(omission, GrantOmission::CriticalSchemaNotPinned { .. })));

        // The same family under a different major version is treated as critical too.
        let bumped = [RoleGrantRequest {
            action: BusAction::Request,
            target: GrantTarget::Thing(ThingId::mint()),
            schema: pattern("lock@2"),
            effect: GrantEffect::Allow,
        }];
        let compiled = compile_role(
            &HouseholdRole::Member,
            &member,
            &PrincipalId::root(),
            &bumped,
            Utc::now(),
            &tree,
            &registry(),
        )
        .expect("member compiles");
        assert!(compiled
            .omissions
            .iter()
            .any(|omission| matches!(omission, GrantOmission::CriticalSchemaNotPinned { .. })));
    }

    #[test]
    fn a_pinned_critical_grant_silences_exactly_one_thing() {
        let (table, tree, directory, _hub, admin) = booted();
        table.set_policy_active(true);
        let member = principal("/people/member-1");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("an admin may delegate a member role");

        let front = path("/zones/alpha/front-door");
        let back = path("/zones/alpha/back-door");
        let front_thing = tree.register(front.clone(), vec![], vec![]).expect("mounts");
        let back_thing = tree.register(back.clone(), vec![], vec![]).expect("mounts");

        directory
            .grant_member_pinned_critical(
                &admin,
                &member,
                &front_thing,
                &schema("lock@1"),
                BusAction::Request,
            )
            .expect("an admin may pin one thing");

        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &member,
                BusAction::Request,
                front_thing,
                &front,
                &schema("lock@1"),
                SafetyClass::Critical
            ),
            GrantDecision::Allow { .. }
        ));
        // The other lock in the same room is still an Ask.
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &member,
                BusAction::Request,
                back_thing,
                &back,
                &schema("lock@1"),
                SafetyClass::Critical
            ),
            GrantDecision::Ask { .. }
        ));
    }

    #[test]
    fn a_pinned_critical_grant_can_never_emit() {
        let (_table, tree, directory, _hub, admin) = booted();
        let member = principal("/people/member-1");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("member delegates");
        let door = path("/zones/alpha/front-door");
        let thing = tree.register(door, vec![], vec![]).expect("mounts");
        assert!(matches!(
            directory.grant_member_pinned_critical(
                &admin,
                &member,
                &thing,
                &schema("lock@1"),
                BusAction::Emit,
            ),
            Err(RelayError::Household(_))
        ));
    }

    #[test]
    fn a_pinned_critical_grant_requires_a_registered_critical_schema_and_a_mount() {
        let (_table, tree, directory, _hub, admin) = booted();
        let member = principal("/people/member-1");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("member delegates");
        let door = path("/zones/alpha/front-door");
        let thing = tree.register(door, vec![], vec![]).expect("mounts");

        assert!(matches!(
            directory.grant_member_pinned_critical(
                &admin,
                &member,
                &thing,
                &schema("reading@1"),
                BusAction::Request,
            ),
            Err(RelayError::Household(_))
        ));
        assert!(matches!(
            directory.grant_member_pinned_critical(
                &admin,
                &member,
                &ThingId::mint(),
                &schema("lock@1"),
                BusAction::Request,
            ),
            Err(RelayError::Household(_))
        ));
    }

    // ---------------------------------------------------------------------------------
    // Roles, rooms and delegation
    // ---------------------------------------------------------------------------------

    #[test]
    fn room_lists_are_validated() {
        let (_table, tree, _dir) = fixture();
        let now = Utc::now();
        let schemas = registry();
        for role in [
            kid_role(&[]),
            kid_role(&["/"]),
            kid_role(&["/zones/*"]),
            kid_role(&["zones/alpha"]),
            guest_role(&["/zones/alpha"], now - Duration::hours(1)),
            guest_role(&["/zones/alpha"], now + Duration::days(31)),
        ] {
            assert!(
                compile_role(&role, &principal("/people/x"), &PrincipalId::root(), &[], now, &tree, &schemas)
                    .is_err(),
                "{role:?} must not compile"
            );
        }
    }

    #[test]
    fn a_guest_never_emits_and_every_grant_expires() {
        let (table, tree, _dir) = fixture();
        let now = Utc::now();
        let expires_at = now + Duration::days(1);
        let guest = principal("/people/guest-1");
        let compiled = compile_role(
            &guest_role(&["/zones/alpha"], expires_at),
            &guest,
            &PrincipalId::root(),
            &[],
            now,
            &tree,
            &registry(),
        )
        .expect("guest compiles");
        assert!(!compiled
            .grants
            .iter()
            .any(|grant| grant.action == BusAction::Emit && grant.effect == GrantEffect::Allow));
        assert!(compiled
            .grants
            .iter()
            .all(|grant| grant.constraints.expires_at == Some(expires_at)));
        install(&table, compiled);
    }

    #[test]
    fn delegation_is_monotonic() {
        let (_table, _tree, directory, _hub, admin) = booted();
        let kid = principal("/people/kid-1");
        let member = principal("/people/member-1");
        let stranger = principal("/people/stranger-1");

        let outcome = directory
            .grant_role(&admin, &kid, kid_role(&["/zones/alpha"]), &[])
            .expect("an admin may delegate a kid role");
        assert!(outcome.omissions.is_empty());
        assert!(!outcome.installed.is_empty());
        assert_eq!(directory.role_of(&kid), Some(kid_role(&["/zones/alpha"])));

        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("an admin may delegate a member role");
        // A member may not delegate anything, and neither may a stranger.
        assert!(matches!(
            directory.grant_role(&member, &stranger, kid_role(&["/zones/alpha"]), &[]),
            Err(RelayError::Household(_))
        ));
        assert!(matches!(
            directory.grant_role(&stranger, &kid, kid_role(&["/zones/alpha"]), &[]),
            Err(RelayError::Household(_))
        ));
        // Nor may an admin delegate to themselves or to root.
        assert!(directory
            .grant_role(&admin, &admin, HouseholdRole::Member, &[])
            .is_err());
        assert!(directory
            .grant_role(&admin, &PrincipalId::root(), HouseholdRole::Member, &[])
            .is_err());
        // A principal that already holds a role cannot stack a second one.
        assert!(directory
            .grant_role(&admin, &kid, HouseholdRole::Member, &[])
            .is_err());
    }

    #[test]
    fn an_issuer_who_lost_a_grant_cannot_delegate_it() {
        let (table, _tree, directory, _hub, admin) = booted();
        let stranger = principal("/people/stranger-1");
        // Deliberately `Mount`, not `Approve`: an issuer who loses `Approve` is no longer an
        // admin at all (see `an_admin_who_lost_approve_holds_no_authority`), so the interesting
        // monotonic-delegation case is losing one of the *other* actions.
        let mount = table
            .list_for_principal(&admin)
            .into_iter()
            .find(|grant| grant.action == BusAction::Mount && grant.effect == GrantEffect::Allow)
            .expect("the admin holds a mount grant");
        table
            .revoke_grant(mount.id, &PrincipalId::root())
            .expect("root may revoke a grant");

        let extra = [RoleGrantRequest {
            action: BusAction::Mount,
            target: GrantTarget::PathGlob(glob("/zones/alpha/**")),
            schema: pattern("reading@1"),
            effect: GrantEffect::Allow,
        }];
        let outcome = directory
            .grant_role(&admin, &stranger, HouseholdRole::Admin, &extra)
            .expect("the rest of the role still delegates");
        assert!(outcome.omissions.iter().any(|omission| matches!(
            omission,
            GrantOmission::OutsideIssuerScope {
                action: BusAction::Mount,
                ..
            }
        )));
        assert!(!table
            .list_for_principal(&stranger)
            .iter()
            .any(|grant| grant.action == BusAction::Mount && grant.effect == GrantEffect::Allow));
    }

    #[test]
    fn an_admin_who_lost_approve_holds_no_authority() {
        // H-2: administrative authority comes from a LIVE `Allow` `Approve` grant, never from
        // the cached `MemberRecord::role`. Revoking that one grant must strip every admin
        // operation, not just delegation.
        let (table, _tree, directory, _hub, admin) = booted();
        let stranger = principal("/people/stranger-1");
        let device = DeviceKeypair::generate().expect("device key");
        let approve = table
            .list_for_principal(&admin)
            .into_iter()
            .find(|grant| grant.action == BusAction::Approve && grant.effect == GrantEffect::Allow)
            .expect("the admin holds an approve grant");
        table
            .revoke_grant(approve.id, &PrincipalId::root())
            .expect("root may revoke a grant");
        assert!(
            directory.role_of(&admin) == Some(HouseholdRole::Admin),
            "the cached record still claims the role; only the live table decides"
        );

        assert!(matches!(
            directory.grant_role(&admin, &stranger, HouseholdRole::Member, &[]),
            Err(RelayError::Household(_))
        ));
        assert!(matches!(
            directory.enroll_device(&admin, &admin, &device.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
        assert!(matches!(
            directory.set_remote_allowed(&admin, &admin, false),
            Err(RelayError::Unauthorized(_))
        ));
        assert!(matches!(
            directory.revoke_member(&admin, &stranger),
            Err(RelayError::Household(_))
        ));
        assert!(matches!(
            directory.refresh_member_critical_grants(&admin, Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
    }

    #[test]
    fn a_role_whose_grant_set_would_exceed_the_ceiling_is_refused() {
        let (_table, tree, _dir) = fixture();
        let schemas = SchemaRegistry::new();
        for index in 0..(MAX_ROLE_GRANTS / 2) {
            schemas
                .register(Schema::new(schema(&format!("bulk{index}@1")), json!({})))
                .expect("bulk schema registers");
        }
        let rooms: Vec<String> = (0..MAX_ROLE_ROOMS)
            .map(|index| format!("/zones/room{index}"))
            .collect();
        assert!(compile_role(
            &HouseholdRole::Kid { rooms },
            &principal("/people/kid-1"),
            &PrincipalId::root(),
            &[],
            Utc::now(),
            &tree,
            &schemas
        )
        .is_err());
    }

    #[test]
    fn ensure_fresh_principal_refuses_every_dangerous_re_registration() {
        let (table, _tree, directory) = fixture();
        assert!(directory
            .ensure_fresh_principal(&PrincipalId::root())
            .is_err());

        let agent = principal("/adapters/agent-1");
        table.register_principal(
            agent.clone(),
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        );
        assert!(directory.ensure_fresh_principal(&agent).is_err());

        let adapter = principal("/adapters/http");
        assert!(directory.ensure_fresh_principal(&adapter).is_err());

        let policy = principal("/adapters/policy");
        table.register_policy_principal(policy.clone());
        assert!(directory.ensure_fresh_principal(&policy).is_err());
    }

    // ---------------------------------------------------------------------------------
    // M4 — persistence and the first-admin latch
    // ---------------------------------------------------------------------------------

    #[test]
    fn bootstrap_admin_may_only_run_once() {
        let (_table, _tree, directory) = fixture();
        let admin = principal("/people/admin-1");
        let second = principal("/people/admin-2");
        directory
            .bootstrap_admin(&admin)
            .expect("the first admin bootstraps");
        assert!(matches!(
            directory.bootstrap_admin(&second),
            Err(RelayError::Household(_))
        ));
        assert!(directory.role_of(&second).is_none());
    }

    #[test]
    fn a_fully_revoked_household_cannot_be_bootstrapped_again() {
        let (table, _tree, directory) = fixture();
        let admin = principal("/people/admin-1");
        directory
            .bootstrap_admin(&admin)
            .expect("the first admin bootstraps");
        directory
            .revoke_member(&PrincipalId::root(), &admin)
            .expect("root may revoke an admin");
        assert!(directory.members().is_empty());
        assert!(table.list_for_principal(&admin).is_empty());
        assert!(matches!(
            directory.bootstrap_admin(&admin),
            Err(RelayError::Household(_))
        ));
        assert!(directory.role_of(&admin).is_none());
        assert!(table.list_for_principal(&admin).is_empty());
    }

    #[test]
    fn failed_revocation_preserves_members_grants_and_epochs() {
        struct RejectRevocation(MemoryHouseholdStore);

        impl HouseholdStore for RejectRevocation {
            fn load(&self) -> Result<Option<PersistedHouseholdState>, RelayError> {
                self.0.load()
            }

            fn save(&self, state: &PersistedHouseholdState) -> Result<(), RelayError> {
                if !state.revoked_principals.is_empty() {
                    return Err(household_error("revocation write failed"));
                }
                self.0.save(state)
            }
        }

        let table = Arc::new(GrantTable::new());
        let directory = HouseholdDirectory::with_store(
            table.clone(),
            Arc::new(PathTree::new()),
            registry(),
            HubKeypair::generate().unwrap().ed25519_public_key(),
            Arc::new(RejectRevocation(MemoryHouseholdStore::new())),
        )
        .unwrap();
        let admin = principal("/people/admin");
        let member = principal("/people/member");
        directory.bootstrap_admin(&admin).unwrap();
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .unwrap();
        let before = [&admin, &member].map(|who| {
            (
                who,
                table.current_epoch(who),
                table.list_for_principal(who),
                directory.role_of(who),
            )
        });

        assert!(directory
            .revoke_member(&PrincipalId::root(), &admin)
            .is_err());
        for (who, epoch, grants, role) in before {
            assert!(!grants.is_empty());
            assert_eq!(table.current_epoch(who), epoch);
            assert_eq!(table.list_for_principal(who), grants);
            assert_eq!(directory.role_of(who), role);
            assert!(!directory.is_revoked_principal(who));
        }
    }

    #[test]
    fn the_first_admin_latch_survives_a_restart() {
        let table = Arc::new(GrantTable::new());
        let tree = Arc::new(PathTree::new());
        let hub = HubKeypair::generate().expect("hub keypair");
        let store: Arc<dyn HouseholdStore> = Arc::new(MemoryHouseholdStore::new());
        let admin = principal("/people/admin-1");

        {
            let directory = HouseholdDirectory::with_store(
                Arc::clone(&table),
                Arc::clone(&tree),
                registry(),
                hub.ed25519_public_key(),
                Arc::clone(&store),
            )
            .expect("store loads");
            directory
                .bootstrap_admin(&admin)
                .expect("the first admin bootstraps");
        }

        // A brand new directory over the same store and the same (live) grant table.
        let restarted = HouseholdDirectory::with_store(
            Arc::clone(&table),
            Arc::clone(&tree),
            registry(),
            hub.ed25519_public_key(),
            Arc::clone(&store),
        )
        .expect("store loads");
        assert!(matches!(
            restarted.bootstrap_admin(&principal("/people/admin-2")),
            Err(RelayError::Household(_))
        ));
        assert_eq!(restarted.role_of(&admin), Some(HouseholdRole::Admin));
    }

    #[test]
    fn the_live_grant_table_refuses_a_second_bootstrap_even_without_the_flag() {
        // A state file that says "never bootstrapped" but names a principal the live grant
        // table already shows as a root-issued admin. The flag alone would let a second first
        // admin be minted; the grant-table cross-check must not.
        let table = Arc::new(GrantTable::new());
        let tree = Arc::new(PathTree::new());
        let hub = HubKeypair::generate().expect("hub keypair");
        let admin = principal("/people/admin-1");

        table
            .add_grant_as(
                &PrincipalId::root(),
                Grant::new(
                    admin.clone(),
                    BusAction::Approve,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            )
            .expect("root may install a grant");

        let store = MemoryHouseholdStore::new();
        store
            .save(&PersistedHouseholdState {
                bootstrapped_admin: false,
                known_principals: vec![admin.clone()],
                ..PersistedHouseholdState::default()
            })
            .expect("seeds the store");

        let directory = HouseholdDirectory::with_store(
            Arc::clone(&table),
            Arc::clone(&tree),
            registry(),
            hub.ed25519_public_key(),
            Arc::new(store),
        )
        .expect("store loads");
        assert!(
            matches!(
                directory.bootstrap_admin(&principal("/people/admin-2")),
                Err(RelayError::Household(_))
            ),
            "a lost bootstrap flag must not re-arm the first-admin latch"
        );
    }

    #[test]
    fn a_file_store_round_trips_and_is_written_privately() {
        let dir = std::env::temp_dir().join(format!("wrath-household-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join("household.json");
        let store = FileHouseholdStore::new(file.clone());

        let table = Arc::new(GrantTable::new());
        let tree = Arc::new(PathTree::new());
        let hub = HubKeypair::generate().expect("hub keypair");
        let admin = principal("/people/admin-1");
        let directory = HouseholdDirectory::with_store(
            Arc::clone(&table),
            Arc::clone(&tree),
            registry(),
            hub.ed25519_public_key(),
            Arc::new(store.clone()),
        )
        .expect("store loads");
        directory
            .bootstrap_admin(&admin)
            .expect("the first admin bootstraps");

        assert!(file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&file).expect("stat").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the household file must be 0600");
        }

        let loaded = store.load().expect("loads").expect("state exists");
        assert!(loaded.bootstrapped_admin);
        assert_eq!(loaded.members.len(), 1);
        assert_eq!(loaded.members[0].principal, admin);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_store_is_never_treated_as_empty() {
        let dir = std::env::temp_dir().join(format!("wrath-household-bad-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join("household.json");
        fs::write(&file, b"{ not json").expect("writes");

        let result = HouseholdDirectory::with_store(
            Arc::new(GrantTable::new()),
            Arc::new(PathTree::new()),
            registry(),
            [0u8; 32],
            Arc::new(FileHouseholdStore::new(file)),
        );
        assert!(matches!(result, Err(RelayError::Serialization(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------------------------
    // M3 — invites, device keys and admin confirmation
    // ---------------------------------------------------------------------------------

    fn device() -> DeviceKeypair {
        DeviceKeypair::generate().expect("test device keypair")
    }

    fn mint_kid_invite(hub: &HubKeypair, issued_by: &PrincipalId, ttl: Duration) -> HouseholdInvite {
        HouseholdInvite::mint(
            hub,
            RELAY_URL,
            kid_role(&["/zones/alpha"]),
            issued_by.clone(),
            ttl,
            Utc::now(),
        )
        .expect("kid invite mints")
    }

    #[test]
    fn redeeming_an_invite_grants_nothing_until_an_admin_confirms() {
        let (table, _tree, directory, hub, admin) = booted();
        let invite = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                kid_role(&["/zones/alpha"]),
                Duration::hours(1),
                Utc::now(),
            )
            .expect("invite mints and registers");
        let phone = device();

        let enrollment = directory
            .redeem_invite(&invite, &phone.public_key(), None, Utc::now())
            .expect("a fresh invite redeems");

        // The hub minted the identity; the redeemer chose nothing.
        assert!(enrollment.principal_id.as_str().starts_with("/people/kid-"));
        assert_eq!(enrollment.principal_id.as_str().len(), "/people/kid-".len() + 16);
        assert_eq!(
            enrollment.confirmation_code,
            invite.confirmation_code(&phone.public_key())
        );

        // Nothing is granted and no device is admitted yet.
        assert!(directory.role_of(&enrollment.principal_id).is_none());
        assert!(table
            .list_for_principal(&enrollment.principal_id)
            .is_empty());
        assert!(directory.is_device_enrolled(&phone.public_key()).is_none());
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
        // The invite is already spent.
        assert_eq!(
            directory.invite_status(&invite.invite_id),
            Some(InviteStatus::Consumed)
        );

        // A wrong code is refused.
        assert!(matches!(
            directory.confirm_enrollment(&admin, enrollment.enrollment_id, "000-000", Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));

        let enrolled = directory
            .confirm_enrollment(
                &admin,
                enrollment.enrollment_id,
                &enrollment.confirmation_code,
                Utc::now(),
            )
            .expect("the matching code confirms");
        assert_eq!(enrolled.principal_id, enrollment.principal_id);
        assert_eq!(directory.role_of(&enrollment.principal_id), Some(kid_role(&["/zones/alpha"])));
        assert!(!table
            .list_for_principal(&enrollment.principal_id)
            .is_empty());
        assert!(directory.is_device_enrolled(&phone.public_key()).is_some());
    }

    #[test]
    fn an_invite_is_single_use_and_cannot_be_re_registered() {
        let (_table, _tree, directory, hub, admin) = booted();
        let invite = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                kid_role(&["/zones/alpha"]),
                Duration::hours(1),
                Utc::now(),
            )
            .expect("invite mints and registers");

        let first = device();
        let second = device();
        directory
            .redeem_invite(&invite, &first.public_key(), None, Utc::now())
            .expect("redeems once");
        assert!(matches!(
            directory.redeem_invite(&invite, &second.public_key(), None, Utc::now()),
            Err(RelayError::Invite(_))
        ));
        assert!(matches!(
            directory.register_invite(&invite),
            Err(RelayError::Invite(_))
        ));
    }

    #[test]
    fn an_unregistered_or_expired_or_tampered_invite_is_refused() {
        let (_table, _tree, directory, hub, admin) = booted();
        let phone = device();

        let unknown = mint_kid_invite(&hub, &admin, Duration::hours(1));
        assert!(matches!(
            directory.redeem_invite(&unknown, &phone.public_key(), None, Utc::now()),
            Err(RelayError::Invite(_))
        ));

        let short = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                kid_role(&["/zones/alpha"]),
                Duration::minutes(5),
                Utc::now(),
            )
            .expect("invite mints");
        assert!(matches!(
            directory.redeem_invite(
                &short,
                &phone.public_key(),
                None,
                Utc::now() + Duration::hours(1)
            ),
            Err(RelayError::Invite(_))
        ));

        let mut tampered = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                kid_role(&["/zones/alpha"]),
                Duration::hours(1),
                Utc::now(),
            )
            .expect("invite mints");
        tampered.role = kid_role(&["/zones/beta"]);
        assert!(matches!(
            directory.redeem_invite(&tampered, &phone.public_key(), None, Utc::now()),
            Err(RelayError::Invite(_))
        ));
    }

    #[test]
    fn an_invite_can_never_mint_an_admin_or_a_member() {
        let (_table, _tree, directory, hub, admin) = booted();
        for role in [HouseholdRole::Admin, HouseholdRole::Member] {
            assert!(directory
                .mint_and_register_invite(
                    &hub,
                    &admin,
                    RELAY_URL,
                    role,
                    Duration::hours(1),
                    Utc::now()
                )
                .is_err());
        }
    }

    #[test]
    fn a_device_key_may_only_be_redeemed_once() {
        let (_table, _tree, directory, hub, admin) = booted();
        let phone = device();
        let first = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                kid_role(&["/zones/alpha"]),
                Duration::hours(1),
                Utc::now(),
            )
            .expect("invite mints");
        let second = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                kid_role(&["/zones/alpha"]),
                Duration::hours(1),
                Utc::now(),
            )
            .expect("invite mints");

        directory
            .redeem_invite(&first, &phone.public_key(), None, Utc::now())
            .expect("redeems");
        assert!(matches!(
            directory.redeem_invite(&second, &phone.public_key(), None, Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
    }

    #[test]
    fn revoking_the_issuing_admin_invalidates_their_invites_and_enrolments() {
        let (_table, _tree, directory, hub, admin) = booted();
        let invite = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                kid_role(&["/zones/alpha"]),
                Duration::hours(1),
                Utc::now(),
            )
            .expect("invite mints");
        let phone = device();
        let enrollment = directory
            .redeem_invite(&invite, &phone.public_key(), None, Utc::now())
            .expect("redeems");

        directory
            .revoke_member(&PrincipalId::root(), &admin)
            .expect("root may revoke an admin");

        assert!(matches!(
            directory.redeem_invite(&invite, &device().public_key(), None, Utc::now()),
            Err(RelayError::Invite(_))
        ));
        assert!(matches!(
            directory.confirm_enrollment(
                &PrincipalId::root(),
                enrollment.enrollment_id,
                &enrollment.confirmation_code,
                Utc::now()
            ),
            Err(RelayError::Unauthorized(_))
        ));
    }

    #[test]
    fn a_revoked_principal_id_is_never_minted_again() {
        let (_table, _tree, directory, _hub, admin) = booted();
        directory
            .revoke_member(&PrincipalId::root(), &admin)
            .expect("root may revoke an admin");
        assert!(directory.is_revoked_principal(&admin));
        // The bootstrap latch is sticky, so the revoked id cannot come back that way either.
        assert!(directory.bootstrap_admin(&admin).is_err());
    }

    // ---------------------------------------------------------------------------------
    // M6 — per-role remote access
    // ---------------------------------------------------------------------------------

    #[test]
    fn a_guest_is_local_only_by_default_and_an_admin_may_opt_in() {
        let (_table, _tree, directory, hub, admin) = booted();
        let invite = directory
            .mint_and_register_invite(
                &hub,
                &admin,
                RELAY_URL,
                guest_role(&["/zones/alpha"], Utc::now() + Duration::days(1)),
                Duration::hours(1),
                Utc::now(),
            )
            .expect("guest invite mints");
        let phone = device();
        let enrollment = directory
            .redeem_invite(&invite, &phone.public_key(), None, Utc::now())
            .expect("redeems");
        let enrolled = directory
            .confirm_enrollment(
                &admin,
                enrollment.enrollment_id,
                &enrollment.confirmation_code,
                Utc::now(),
            )
            .expect("confirms");

        assert!(!enrolled.remote_allowed);
        assert_eq!(directory.remote_allowed(&enrolled.principal_id), Some(false));
        assert!(matches!(
            directory.check_remote_access(&enrolled.principal_id, &phone.public_key()),
            Err(RelayError::Unauthorized(_))
        ));
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));

        directory
            .set_remote_allowed(&admin, &enrolled.principal_id, true)
            .expect("an admin may opt a guest in");
        assert!(directory
            .check_remote_access(&enrolled.principal_id, &phone.public_key())
            .is_ok());
        assert!(directory
            .issue_relay_ticket(&hub, &phone.public_key(), Utc::now())
            .is_ok());
        assert!(directory
            .is_device_enrolled(&phone.public_key())
            .is_some_and(|device| device.remote_allowed));
    }

    /// The default posture, proven for **every** role: nothing in a household may reach the hub
    /// over the relay until an Admin opts that member in — while the LAN path stays fully
    /// authenticated with capability tokens and grants.
    #[test]
    fn every_role_is_local_only_by_default_until_an_admin_opts_in() {
        // The role-level default is the same for everybody, Admin included.
        for role in [
            HouseholdRole::Admin,
            HouseholdRole::Member,
            kid_role(&["/zones/alpha"]),
            guest_role(&["/zones/alpha"], Utc::now() + Duration::days(1)),
        ] {
            assert!(
                !role.default_remote_allowed(),
                "{role:?} must default to local-only"
            );
        }

        let (table, _tree, directory, hub, admin) = booted();
        let guest_expiry = Utc::now() + Duration::days(1);

        let mut members: Vec<(PrincipalId, DeviceKeypair)> = Vec::new();
        for (who, role) in [
            (principal("/people/member-1"), HouseholdRole::Member),
            (principal("/people/kid-1"), kid_role(&["/zones/alpha"])),
            (
                principal("/people/guest-1"),
                guest_role(&["/zones/alpha"], guest_expiry),
            ),
        ] {
            directory
                .grant_role(&admin, &who, role, &[])
                .expect("the admin delegates the role");
            let phone = device();
            directory
                .enroll_device(&admin, &who, &phone.public_key(), Utc::now())
                .expect("an admin may enrol a device");
            members.push((who, phone));
        }
        // The bootstrapped Admin gets a device of their own.
        let admin_phone = device();
        directory
            .enroll_device(&admin, &admin, &admin_phone.public_key(), Utc::now())
            .expect("an admin may enrol their own device");
        members.push((admin.clone(), admin_phone));

        for (who, phone) in &members {
            // --- Local-only by default. ---
            assert_eq!(
                directory.remote_allowed(who),
                Some(false),
                "{who} must start local-only"
            );
            let record = directory
                .is_device_enrolled(&phone.public_key())
                .expect("the device is enrolled");
            assert!(
                !record.remote_allowed,
                "{who}'s device must start local-only"
            );

            // --- Refused over the relay: no remote access, so no admission ticket exists. ---
            assert!(
                matches!(
                    directory.check_remote_access(who, &phone.public_key()),
                    Err(RelayError::Unauthorized(_))
                ),
                "{who} must be refused over the relay by default"
            );
            assert!(
                matches!(
                    directory.issue_relay_ticket(&hub, &phone.public_key(), Utc::now()),
                    Err(RelayError::Unauthorized(_))
                ),
                "{who} must never be issued a ticket by default"
            );

            // --- The LAN path is untouched: grants are live and a capability token still
            // authenticates. LAN-only never means unauthenticated. ---
            directory
                .verify_member_live(who)
                .expect("the member's grants are still live on the LAN");
            assert!(
                table
                    .list_for_principal(who)
                    .iter()
                    .any(|grant| grant.effect != GrantEffect::Deny),
                "{who} must still hold live grants"
            );
            let token = table
                .mint_stream_token(
                    who,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    3_600,
                )
                .expect("mint a capability token");
            table
                .verify_stream_token_live(&token)
                .expect("a LAN capability token still authenticates");

            // --- The Admin's explicit, per-member opt-in is what opens the relay path. ---
            directory
                .set_remote_allowed(&admin, who, true)
                .expect("an admin may opt a member in to remote access");
            assert_eq!(directory.remote_allowed(who), Some(true));
            assert!(directory
                .check_remote_access(who, &phone.public_key())
                .is_ok());
            assert!(directory
                .issue_relay_ticket(&hub, &phone.public_key(), Utc::now())
                .is_ok());
        }
    }

    #[test]
    fn an_admin_and_a_member_device_works_over_the_relay() {
        let (_table, _tree, directory, hub, admin) = booted();
        let admin_phone = device();
        directory
            .enroll_device(&admin, &admin, &admin_phone.public_key(), Utc::now())
            .expect("an admin may enrol their own device");

        // Every role is local-only by default, so nothing reaches the relay until an Admin opts
        // in — and an Admin may opt **themselves** in.
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &admin_phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
        directory
            .set_remote_allowed(&admin, &admin, true)
            .expect("an admin may opt themselves in to remote access");
        assert!(directory
            .issue_relay_ticket(&hub, &admin_phone.public_key(), Utc::now())
            .is_ok());

        let member = principal("/people/member-1");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("member delegates");
        let member_phone = device();
        directory
            .enroll_device(&admin, &member, &member_phone.public_key(), Utc::now())
            .expect("an admin may enrol a member device");
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &member_phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
        directory
            .set_remote_allowed(&admin, &member, true)
            .expect("an admin may opt a member in to remote access");
        assert!(directory
            .issue_relay_ticket(&hub, &member_phone.public_key(), Utc::now())
            .is_ok());
    }

    #[test]
    fn a_ticket_is_refused_for_an_unenrolled_or_mismatched_device() {
        let (_table, _tree, directory, hub, admin) = booted();
        let phone = device();
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));

        let other = principal("/people/member-1");
        directory
            .grant_role(&admin, &other, HouseholdRole::Member, &[])
            .expect("member delegates");
        directory
            .enroll_device(&admin, &admin, &phone.public_key(), Utc::now())
            .expect("enrols");
        assert!(matches!(
            directory.check_remote_access(&other, &phone.public_key()),
            Err(RelayError::Unauthorized(_))
        ));
    }

    #[test]
    fn revoking_a_member_revokes_every_device_key_they_enrolled() {
        let (_table, _tree, directory, hub, admin) = booted();
        let member = principal("/people/member-1");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("member delegates");
        let phone = device();
        let tablet = device();
        directory
            .enroll_device(&admin, &member, &phone.public_key(), Utc::now())
            .expect("enrols");
        directory
            .enroll_device(&admin, &member, &tablet.public_key(), Utc::now())
            .expect("enrols");
        // The explicit opt-in this test needs: remote access is off for every role by default.
        directory
            .set_remote_allowed(&admin, &member, true)
            .expect("an admin may opt a member in to remote access");
        assert!(directory
            .issue_relay_ticket(&hub, &phone.public_key(), Utc::now())
            .is_ok());

        directory
            .revoke_member(&admin, &member)
            .expect("an admin may revoke a member");

        for key in [phone.public_key(), tablet.public_key()] {
            let record = directory
                .is_device_enrolled(&key)
                .expect("the record survives so a caller can tell revoked from unknown");
            assert!(record.revoked);
            assert!(matches!(
                directory.issue_relay_ticket(&hub, &key, Utc::now()),
                Err(RelayError::Unauthorized(_))
            ));
            assert!(matches!(
                directory.check_remote_access(&member, &key),
                Err(RelayError::Unauthorized(_))
            ));
        }
    }

    /// **N1.** An admin may enrol a device key for *another* principal, so a device's
    /// `principal_id` is not the only principal whose revocation must kill it: the admin who
    /// admitted it is recorded as `enrolled_by`, and revoking that admin takes every device
    /// they enrolled with it. Without this, a revoked admin would keep a live relay credential
    /// inside the household, held through a member whose role is still perfectly valid.
    #[test]
    fn revoking_an_admin_revokes_a_device_it_enrolled_for_somebody_else() {
        let (_table, _tree, directory, hub, admin) = booted();
        let deputy = principal("/people/deputy-1");
        let member = principal("/people/member-1");
        directory
            .grant_role(&admin, &deputy, HouseholdRole::Admin, &[])
            .expect("an admin may delegate an admin role");
        directory
            .grant_role(&admin, &member, HouseholdRole::Member, &[])
            .expect("an admin may delegate a member role");

        // The deputy enrols a device that speaks for the *member*, not for the deputy.
        let phone = device();
        let enrolled = directory
            .enroll_device(&deputy, &member, &phone.public_key(), Utc::now())
            .expect("a deputy admin may enrol a device for a member");
        assert_eq!(enrolled.principal_id, member);
        assert_eq!(
            enrolled.enrolled_by, deputy,
            "the admitting admin must be recorded, not the principal the device speaks for"
        );
        // The explicit opt-in: every role is local-only by default.
        directory
            .set_remote_allowed(&admin, &member, true)
            .expect("an admin may opt a member in to remote access");
        assert!(directory
            .issue_relay_ticket(&hub, &phone.public_key(), Utc::now())
            .is_ok());

        // The member is untouched; only the deputy is revoked.
        directory
            .revoke_member(&admin, &deputy)
            .expect("an admin may revoke another admin");

        assert_eq!(
            directory.role_of(&member),
            Some(HouseholdRole::Member),
            "the member the device speaks for must survive"
        );
        let record = directory
            .is_device_enrolled(&phone.public_key())
            .expect("the record survives so a caller can tell revoked from unknown");
        assert!(
            record.revoked,
            "a device enrolled by a revoked admin must be revoked, even for another principal"
        );
        assert!(!record.remote_allowed);
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
        assert!(matches!(
            directory.check_remote_access(&member, &phone.public_key()),
            Err(RelayError::Unauthorized(_))
        ));
    }

    /// The same rule through a cascade: a device enrolled by a downstream admin dies when the
    /// upstream admin is revoked and the cascade reaches them.
    #[test]
    fn a_cascade_revocation_takes_a_device_enrolled_by_a_downstream_admin() {
        let (_table, _tree, directory, hub, admin) = booted();
        let deputy = principal("/people/deputy-1");
        let member = principal("/people/member-1");
        directory
            .grant_role(&admin, &deputy, HouseholdRole::Admin, &[])
            .expect("an admin may delegate an admin role");
        // Delegated by the deputy, so revoking the deputy cascades to the member.
        directory
            .grant_role(&deputy, &member, HouseholdRole::Member, &[])
            .expect("a deputy admin may delegate a member role");

        let phone = device();
        directory
            .enroll_device(&deputy, &member, &phone.public_key(), Utc::now())
            .expect("a deputy admin may enrol a device for a member");

        directory
            .revoke_member(&admin, &deputy)
            .expect("an admin may revoke another admin");

        let record = directory
            .is_device_enrolled(&phone.public_key())
            .expect("the record survives");
        assert!(record.revoked);
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
    }

    #[test]
    fn bootstrap_admin_with_device_enrols_the_admin_phone() {
        let table = Arc::new(GrantTable::new());
        let tree = Arc::new(PathTree::new());
        let hub = HubKeypair::generate().expect("hub keypair");
        let directory = HouseholdDirectory::with_schemas(
            Arc::clone(&table),
            Arc::clone(&tree),
            registry(),
            hub.ed25519_public_key(),
        );
        let admin = principal("/people/admin-1");
        let phone = device();
        let (_installed, enrolled) = directory
            .bootstrap_admin_with_device(&admin, &phone.public_key(), Utc::now())
            .expect("bootstraps with a device");
        assert_eq!(enrolled.principal_id, admin);
        // An Admin starts local-only like everybody else, and may opt themselves in.
        assert!(!enrolled.remote_allowed);
        assert!(matches!(
            directory.issue_relay_ticket(&hub, &phone.public_key(), Utc::now()),
            Err(RelayError::Unauthorized(_))
        ));
        directory
            .set_remote_allowed(&admin, &admin, true)
            .expect("an admin may opt themselves in to remote access");
        assert!(directory
            .issue_relay_ticket(&hub, &phone.public_key(), Utc::now())
            .is_ok());
    }

    #[test]
    fn an_expired_guest_holds_no_live_grants_at_all() {
        let (table, tree, directory, _hub, admin) = booted();
        let expires_at = Utc::now() + Duration::seconds(1);
        let guest = principal("/people/guest-1");
        directory
            .grant_role_at(
                &admin,
                &guest,
                guest_role(&["/zones/alpha"], expires_at),
                &[],
                Utc::now(),
            )
            .expect("guest delegates");
        directory
            .verify_member_live(&guest)
            .expect("a guest with live grants passes");
        let lamp = path("/zones/alpha/lamp");
        let thing = tree.register(lamp.clone(), vec![], vec![]).expect("mounts");
        assert!(matches!(
            evaluate(
                &table,
                &tree,
                &guest,
                BusAction::Request,
                thing,
                &lamp,
                &schema("reading@1"),
                SafetyClass::Standard
            ),
            GrantDecision::Allow { .. }
        ));
    }

    #[test]
    fn constant_time_eq_matches_plain_equality() {
        assert!(constant_time_eq("123-456", "123-456"));
        assert!(!constant_time_eq("123-456", "123-457"));
        assert!(!constant_time_eq("123-456", "123-4567"));
        assert!(!constant_time_eq("", "1"));
        assert!(constant_time_eq("", ""));
    }
}
