//! Pure functional core of Wrath.
//!
//! Every core domain decision lives here as a deterministic, side-effect-free function:
//! no wall clock, no OS entropy, no I/O, no async runtime, no synchronization primitives.
//! Time and identity always arrive as explicit arguments ([`step`] takes `now`, minting goes
//! through [`IdGen`]), so the exact same code can be driven by a production process or by a
//! fast-forward simulation / model checker.
//!
//! # No parallel model
//!
//! The imperative shell in this crate is a thin effectful wrapper around these functions:
//!
//! | Shell type | Pure state it wraps | Pure functions it calls |
//! | --- | --- | --- |
//! | [`crate::path::PathTree`] | [`KernelPathState`] | `register`, `mount_alias`, `rename`, `unmount`, `replace_hardware`, readers |
//! | [`crate::schema::SchemaRegistry`] | [`KernelSchemaState`] | `register`, readers |
//! | [`crate::grant::GrantTable`] | [`KernelGrantState`] | `evaluate*`, `add_grant*`, `revoke*`, `delegate_for_child`, epoch bumps |
//! | [`crate::bus::EventBus`] | [`KernelState`] | [`decide_emit`], [`decide_retained_replay`], [`authorize_approval`], [`verify_approval_binding`], [`for_each_delivery`], [`for_each_request_delivery`], [`enforce_causality_and_provenance`], [`apply_retained_update`], [`KernelRateLimiter`], [`KernelCausalityRing`], [`KernelCorrelationRing`] |
//!
//! The shell supplies the three things the core refuses to do: read a clock, draw entropy,
//! and hand an event to a waiting task. Nothing else is duplicated, so verifying
//! [`KernelState`] verifies the production decision logic itself.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::error::{CoreError, RejectionReason};
use crate::event::{
    compute_request_payload_hash, BusId, Causality, CorrelationId, Event, EventId, EventKind,
    GrantApprovalPayload, GrantAskPayload, Origin, Provenance, DEFAULT_HOP_COUNT,
};
use crate::grant::{
    intersect_sandbox_capabilities, AskReason, BusAction, DenyReason, EffectiveChildGrants, Grant,
    GrantCheck, GrantConstraints, GrantDecision, GrantEffect, GrantEpoch, GrantTarget, PrincipalId,
    PrincipalKind, CriticalRule, RateLimit, SandboxCapability,
};
use crate::path::{KnownThing, Path, PathGlob, ReplacementResult, ThingId, ThingRecord};
use crate::route::{Route, RouteFilter, RouteId, RouteRole};
use crate::safety::{ActionGate, ActuationInputs, ActuationPlan, HazardClass, LoadRisk, PolicyRefusal, SafetyState};
use crate::schema::{SafetyClass, Schema, SchemaName, SchemaPattern, SubscriberClass};

/// Upper bound on any single request deadline to prevent arithmetic overflow (H5).
pub const MAX_REQUEST_DEADLINE_MS: u64 = 300_000;

/// Maximum concurrent pending requests allowed per principal (H5).
pub const MAX_PENDING_REQUESTS_PER_PRINCIPAL: usize = 64;

/// Maximum concurrent suspended `Ask` approvals allowed per principal (H5).
pub const MAX_PENDING_ASKS_PER_PRINCIPAL: usize = 32;

/// Bound on the in-memory causality/provenance ring.
pub const MAX_CAUSALITY_CACHE: usize = 8192;

/// Bound on the in-memory seen-`correlation_id` ring.
pub const MAX_SEEN_CORRELATIONS: usize = 16384;

// ---------------------------------------------------------------------------
// Explicit identity and time.
// ---------------------------------------------------------------------------

/// Deterministic identity source replacing OS entropy.
///
/// Production callers seed it from a process-unique value; simulations seed it from a fixed
/// constant so a replay produces byte-identical identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdGen {
    state: u128,
}

impl IdGen {
    /// Creates a generator from an explicit 128-bit seed.
    pub fn from_seed(seed: u128) -> Self {
        Self { state: seed }
    }

    /// Creates a generator from an explicit seed UUID.
    pub fn from_uuid(seed: Uuid) -> Self {
        Self {
            state: seed.as_u128(),
        }
    }

    /// Returns the next deterministic UUID in the sequence.
    pub fn next_uuid(&mut self) -> Uuid {
        // SplitMix-style mixing over the 128-bit state: deterministic, no entropy source.
        let mut z = self
            .state
            .wrapping_add(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835);
        self.state = z;
        z = (z ^ (z >> 61)).wrapping_mul(0xD6E8_FEB8_6659_FD93_2545_F491_4F6C_DD1D);
        z ^= z >> 59;
        // Stamp version/variant bits so the result is a well-formed UUID for storage and
        // serialization, while staying a pure function of the seed and the counter.
        let mut bytes = z.to_be_bytes();
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid::from_bytes(bytes)
    }

    /// Returns the next deterministic [`EventId`].
    pub fn next_event_id(&mut self) -> EventId {
        EventId(self.next_uuid())
    }

    /// Returns the next deterministic [`CorrelationId`].
    pub fn next_correlation_id(&mut self) -> CorrelationId {
        CorrelationId(self.next_uuid())
    }

    /// Returns the next deterministic [`ThingId`] at `generation`.
    pub fn next_thing_id(&mut self, generation: u64) -> ThingId {
        ThingId {
            id: self.next_uuid(),
            generation,
        }
    }
}

/// Pure analogue of the shell's monotonic wall clock.
///
/// Turns a caller-supplied wall timestamp into a strictly increasing one, so ordering between
/// grant creation and later mounts stays deterministic even inside one microsecond.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MonotonicClock {
    last_nanos: i64,
}

impl MonotonicClock {
    /// Creates a clock that has not yet observed any timestamp.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a timestamp strictly greater than every previous one, never below `now`.
    pub fn tick(&mut self, now: DateTime<Utc>) -> DateTime<Utc> {
        let wall = now
            .timestamp_nanos_opt()
            .unwrap_or_else(|| now.timestamp_micros().saturating_mul(1_000));
        let next = if wall > self.last_nanos {
            wall
        } else {
            self.last_nanos.saturating_add(1)
        };
        self.last_nanos = next;
        DateTime::<Utc>::from_timestamp_nanos(next)
    }
}

// ---------------------------------------------------------------------------
// Pure path state.
// ---------------------------------------------------------------------------

/// Read-only view of mount state, so pure decisions can run against either the pure
/// [`KernelPathState`] or the shared [`crate::path::PathTree`] shell.
pub trait PathLookup {
    /// Resolves a path to its currently mounted `ThingId`.
    fn resolve(&self, path: &Path) -> Option<ThingId>;
    /// Returns every currently mounted path (primary + aliases) for `thing_id`, sorted.
    fn paths_for(&self, thing_id: ThingId) -> Vec<Path>;
    /// Returns the primary path of `thing_id`, if registered.
    fn primary_path_of(&self, thing_id: ThingId) -> Option<Path>;
    /// Returns the timestamp at which `thing_id` was mounted at `path`, if at all.
    fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>>;
    /// Returns `true` if `thing_id` currently has at least one mounted path.
    fn has_mounts(&self, thing_id: ThingId) -> bool;
}

impl<T: PathLookup + ?Sized> PathLookup for &T {
    fn resolve(&self, path: &Path) -> Option<ThingId> {
        (**self).resolve(path)
    }
    fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        (**self).paths_for(thing_id)
    }
    fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        (**self).primary_path_of(thing_id)
    }
    fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        (**self).mounted_at(thing_id, path)
    }
    fn has_mounts(&self, thing_id: ThingId) -> bool {
        (**self).has_mounts(thing_id)
    }
}

/// `true` when `principal` is `ancestor` itself or a child principal strictly derived from
/// it (`<ancestor>/<child>`, the only way the supervisor names children).
pub fn principal_is_or_descends_from(principal: &PrincipalId, ancestor: &PrincipalId) -> bool {
    let (principal, ancestor) = (principal.as_str(), ancestor.as_str());
    principal == ancestor
        || principal
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/') && !ancestor.ends_with('/'))
}

mod mounts;

/// Pure mount state: immutable `ThingId`s plus mutable path mounts (Invariant 1).
///
/// Ordered maps throughout, so every derived list is deterministic. This is the single
/// implementation of mount mutation; [`crate::path::PathTree`] only adds a guard and the
/// ambient clock/identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPathState {
    path_to_id: BTreeMap<Path, ThingId>,
    things: BTreeMap<ThingId, ThingRecord>,
    /// Reverse index of `path_to_id`, maintained by every mutation so lookups by `ThingId`
    /// stay O(log n) instead of a scan. Each per-Thing vector is kept sorted by `Path`, so it
    /// yields the same lexicographic order a scan of `path_to_id` would. An entry is dropped
    /// as soon as its last mount goes away.
    id_to_paths: BTreeMap<ThingId, Vec<Path>>,
    /// The identity each primary path last had, kept after its mounts go, so the same owner
    /// mounting the same path again gets the same `ThingId` (see [`KnownThing`]).
    known: BTreeMap<Path, KnownThing>,
    unclaimed: BTreeSet<ThingId>,
}

impl KernelPathState {
    /// Creates an empty pure mount state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `path` as a mount of `id`, keeping the per-Thing vector sorted by `Path`.
    fn index_mount(&mut self, id: ThingId, path: Path) {
        let paths = self.id_to_paths.entry(id).or_default();
        if let Err(pos) = paths.binary_search(&path) {
            paths.insert(pos, path);
        }
    }

    /// Drops `path` from the mounts of `id`, removing the entry once no mounts remain.
    fn index_unmount(&mut self, id: ThingId, path: &Path) {
        let now_empty = match self.id_to_paths.get_mut(&id) {
            Some(paths) => {
                if let Ok(pos) = paths.binary_search(path) {
                    paths.remove(pos);
                }
                paths.is_empty()
            }
            None => false,
        };
        if now_empty {
            self.id_to_paths.remove(&id);
        }
    }

    /// Registers a new Thing at `primary_path` under the explicit `thing_id` and `now`.
    pub fn register(
        &mut self,
        primary_path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
        thing_id: ThingId,
        now: DateTime<Utc>,
    ) -> Result<ThingId, CoreError> {
        if self.path_to_id.contains_key(&primary_path) {
            return Err(CoreError::PathAlreadyMounted(primary_path.to_string()));
        }
        if self.things.contains_key(&thing_id) {
            return Err(CoreError::Denied(format!(
                "thing_id {thing_id} is already registered"
            )));
        }
        let mut mount_timestamps = BTreeMap::new();
        mount_timestamps.insert(primary_path.as_str().to_string(), now);
        let record = ThingRecord {
            thing_id,
            primary_path: primary_path.clone(),
            aliases: Vec::new(),
            schemas_emitted,
            schemas_accepted,
            owner,
            created_at: now,
            mount_timestamps,
        };
        self.index_mount(thing_id, primary_path.clone());
        self.path_to_id.insert(primary_path.clone(), thing_id);
        self.known.insert(
            primary_path,
            KnownThing {
                thing_id,
                owner: record.owner.clone(),
                since: now,
            },
        );
        self.things.insert(thing_id, record);
        Ok(thing_id)
    }

    /// The identity a registration of `primary_path` by `owner` takes back: the one the path
    /// last had under exactly this owner, while that Thing has no mount. `None` means a new
    /// identity is minted.
    pub fn known_identity(
        &self,
        primary_path: &Path,
        owner: Option<&PrincipalId>,
    ) -> Option<&KnownThing> {
        self.known.get(primary_path).filter(|known| {
            known.owner.as_ref() == owner && !self.has_mounts(known.thing_id)
        })
    }

    /// Registers a Thing at `primary_path`, taking back the identity the path had under the
    /// same owner ([`Self::known_identity`]) with its first mount time, or `fresh` at `now`
    /// when there is none.
    ///
    /// A Thing that comes back is not newly mounted to grants written after it first
    /// appeared, and grants pinned to it match again. Another owner never inherits an
    /// identity: its registration mints `fresh`, which replaces the remembered one.
    pub fn register_known(
        &mut self,
        primary_path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
        fresh: ThingId,
        now: DateTime<Utc>,
    ) -> Result<ThingId, CoreError> {
        if let Some(id) = self.resolve(&primary_path) {
            let record = self.things.get_mut(&id)
                .filter(|r| owner.is_some() && r.owner == owner && r.primary_path == primary_path)
                .ok_or_else(|| CoreError::PathAlreadyMounted(primary_path.to_string()))?;
            if self.unclaimed.remove(&id) {
                // Claiming a restored Thing adopts this launch's declared schemas.
                record.schemas_emitted = schemas_emitted;
                record.schemas_accepted = schemas_accepted;
            } else {
                // Re-registering an already-claimed Thing is additive so a partial
                // re-open cannot drop an existing protected schema in place.
                for schema in schemas_emitted {
                    if !record.schemas_emitted.contains(&schema) {
                        record.schemas_emitted.push(schema);
                    }
                }
                for schema in schemas_accepted {
                    if !record.schemas_accepted.contains(&schema) {
                        record.schemas_accepted.push(schema);
                    }
                }
            }
            return Ok(id);
        }
        let Some(known) = self.known_identity(&primary_path, owner.as_ref()).cloned() else {
            return self.register(
                primary_path,
                schemas_emitted,
                schemas_accepted,
                owner,
                fresh,
                now,
            );
        };
        // Never stamp a mount later than it happens, and never earlier than the identity was
        // first seen here: a remembered time from a clock that has since gone back is capped.
        let since = known.since.min(now);
        let mut mount_timestamps = BTreeMap::new();
        mount_timestamps.insert(primary_path.as_str().to_string(), since);
        let record = ThingRecord {
            thing_id: known.thing_id,
            primary_path: primary_path.clone(),
            aliases: Vec::new(),
            schemas_emitted,
            schemas_accepted,
            owner,
            created_at: since,
            mount_timestamps,
        };
        self.index_mount(known.thing_id, primary_path.clone());
        self.path_to_id.insert(primary_path, known.thing_id);
        // The earlier record of this identity has no mount (checked above), so replacing it
        // drops nothing still reachable.
        self.things.insert(known.thing_id, record);
        Ok(known.thing_id)
    }

    /// Remembers `known` for `path`, as the host loaded it from durable storage. Ignored while
    /// `path` is mounted: the live mount is what the path is now.
    pub fn remember(&mut self, path: Path, known: KnownThing) {
        if self.path_to_id.contains_key(&path) {
            return;
        }
        self.known.insert(path, known);
    }

    /// The identity remembered for `path`, mounted or not.
    pub fn known(&self, path: &Path) -> Option<&KnownThing> {
        self.known.get(path)
    }

    /// Every remembered identity, ordered by path.
    pub fn known_identities(&self) -> Vec<(Path, KnownThing)> {
        self.known
            .iter()
            .map(|(path, known)| (path.clone(), known.clone()))
            .collect()
    }

    /// Forgets the identity of every Thing with no mount whose owner is `owner` or one of its
    /// children, so registering those paths again mints new identities and no grant pinned
    /// to the old ones carries over. Returns the forgotten paths, ordered.
    pub fn forget_owned_by(&mut self, owner: &PrincipalId) -> Vec<Path> {
        let forgotten: Vec<Path> = self
            .known
            .iter()
            .filter(|(_, known)| {
                known
                    .owner
                    .as_ref()
                    .is_some_and(|recorded| principal_is_or_descends_from(recorded, owner))
                    && !self.has_mounts(known.thing_id)
            })
            .map(|(path, _)| path.clone())
            .collect();
        for path in &forgotten {
            self.known.remove(path);
        }
        forgotten
    }

    /// Adds an additional alias path pointing to an existing `ThingId`.
    pub fn mount_alias(
        &mut self,
        thing_id: ThingId,
        alias: Path,
        now: DateTime<Utc>,
    ) -> Result<(), CoreError> {
        if self.path_to_id.contains_key(&alias) {
            return Err(CoreError::PathAlreadyMounted(alias.to_string()));
        }
        let record = self
            .things
            .get_mut(&thing_id)
            .ok_or_else(|| CoreError::ThingNotFound(thing_id.to_string()))?;
        record.aliases.push(alias.clone());
        record
            .mount_timestamps
            .insert(alias.as_str().to_string(), now);
        self.index_mount(thing_id, alias.clone());
        self.path_to_id.insert(alias, thing_id);
        Ok(())
    }

    /// Moves a mounted path `from` to `to`, keeping the exact same `ThingId`.
    pub fn rename(
        &mut self,
        from: &Path,
        to: Path,
        now: DateTime<Utc>,
    ) -> Result<ThingId, CoreError> {
        if self.path_to_id.contains_key(&to) {
            return Err(CoreError::PathAlreadyMounted(to.to_string()));
        }
        let thing_id = self
            .path_to_id
            .remove(from)
            .ok_or_else(|| CoreError::PathNotFound(from.to_string()))?;
        if let Some(record) = self.things.get_mut(&thing_id) {
            if &record.primary_path == from {
                record.primary_path = to.clone();
            } else {
                record.aliases.retain(|p| p != from);
                record.aliases.push(to.clone());
            }
            record.mount_timestamps.remove(from.as_str());
            record.mount_timestamps.insert(to.as_str().to_string(), now);
        }
        self.index_unmount(thing_id, from);
        self.index_mount(thing_id, to.clone());
        // The identity moves with the path: the old path no longer names this Thing.
        if self
            .known
            .get(from)
            .is_some_and(|known| known.thing_id == thing_id)
        {
            if let Some(mut known) = self.known.remove(from) {
                known.since = now;
                self.known.insert(to.clone(), known);
            }
        }
        self.path_to_id.insert(to, thing_id);
        Ok(thing_id)
    }

    /// Removes a single path mount. If the primary path is removed and an alias exists, the
    /// first alias becomes primary; if no mounts remain, the Thing stays recorded by
    /// `ThingId` with no active mounts.
    pub fn unmount(&mut self, path: &Path) -> Result<ThingId, CoreError> {
        let thing_id = self
            .path_to_id
            .remove(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        self.index_unmount(thing_id, path);
        if let Some(record) = self.things.get_mut(&thing_id) {
            record.mount_timestamps.remove(path.as_str());
            if &record.primary_path == path {
                if !record.aliases.is_empty() {
                    record.primary_path = record.aliases.remove(0);
                    let known = self.known.remove(path).unwrap_or_else(|| KnownThing {
                        thing_id,
                        owner: record.owner.clone(),
                        since: record.created_at,
                    });
                    self.known.insert(record.primary_path.clone(), known);
                }
            } else {
                record.aliases.retain(|p| p != path);
            }
        }
        if !self.has_mounts(thing_id) {
            self.unclaimed.remove(&thing_id);
        }
        Ok(thing_id)
    }

    /// Unmounts `path` only when its Thing's registered owner is exactly `owner`.
    ///
    /// Returns the Thing and whether that was its last mount (its retained state must then
    /// go, Invariant 1). A path on a Thing with another owner, or none, is refused.
    pub fn unmount_owned_path(
        &mut self,
        path: &Path,
        owner: &PrincipalId,
    ) -> Result<(ThingId, bool), CoreError> {
        let thing_id = self
            .resolve(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        if self.owner_of(thing_id).as_ref() != Some(owner) {
            return Err(CoreError::Denied(format!(
                "'{owner}' does not own the Thing mounted at '{path}'"
            )));
        }
        self.unmount(path)?;
        Ok((thing_id, !self.has_mounts(thing_id)))
    }

    /// Explicitly replaces the backing hardware mounted at `path`.
    ///
    /// `new_uuid` supplies only the fresh identity bits; the generation is derived HERE, under
    /// the same guard that reads the previous identity, so two concurrent replacements can
    /// never install the same generation or move it backwards.
    ///
    /// Rebinds `path` and its aliases to the new identity; old grants pinned to the previous
    /// identity are never transferred. The replaced Thing keeps NO active mounts, so its
    /// reverse-index entry, aliases and per-mount timestamps all go away and no stale mount
    /// metadata can leak (Invariant 1, BUG-1).
    pub fn replace_hardware(
        &mut self,
        path: &Path,
        new_uuid: Uuid,
        now: DateTime<Utc>,
    ) -> Result<ReplacementResult, CoreError> {
        let previous_id = *self
            .path_to_id
            .get(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        let previous = self
            .things
            .get(&previous_id)
            .cloned()
            .ok_or_else(|| CoreError::ThingNotFound(previous_id.to_string()))?;
        let new_id = ThingId {
            id: new_uuid,
            generation: previous_id.generation.saturating_add(1),
        };
        if new_id == previous_id || self.things.contains_key(&new_id) {
            return Err(CoreError::Denied(format!(
                "replacement identity {new_id} collides with an existing Thing"
            )));
        }

        let mut rebound_paths = Vec::with_capacity(1 + previous.aliases.len());
        rebound_paths.push(previous.primary_path.clone());
        rebound_paths.extend(previous.aliases.iter().cloned());

        let mut mount_timestamps = BTreeMap::new();
        for p in &rebound_paths {
            if let Some(previous_owner) = self.path_to_id.insert(p.clone(), new_id) {
                if previous_owner != previous_id {
                    // The record's path list can name a path another Thing has since taken
                    // over (a record keeps its `primary_path` after its last mount is
                    // removed). Keep the reverse index an exact inverse of `path_to_id`.
                    self.index_unmount(previous_owner, p);
                }
            }
            self.index_mount(new_id, p.clone());
            mount_timestamps.insert(p.as_str().to_string(), now);
        }
        self.id_to_paths.remove(&previous_id);
        if self.unclaimed.remove(&previous_id) {
            self.unclaimed.insert(new_id);
        }

        let new_record = ThingRecord {
            thing_id: new_id,
            primary_path: previous.primary_path,
            aliases: previous.aliases,
            schemas_emitted: previous.schemas_emitted,
            schemas_accepted: previous.schemas_accepted,
            owner: previous.owner,
            created_at: now,
            mount_timestamps,
        };
        self.things.insert(new_id, new_record);

        if let Some(previous_record) = self.things.get_mut(&previous_id) {
            previous_record.aliases.clear();
            previous_record.mount_timestamps.clear();
        }

        // New hardware is a new identity for good: a later mount of these paths takes it back,
        // never the replaced one.
        for p in &rebound_paths {
            if let Some(known) = self.known.get_mut(p) {
                if known.thing_id == previous_id {
                    known.thing_id = new_id;
                    known.since = now;
                }
            }
        }

        Ok(ReplacementResult {
            previous_id,
            new_id,
            rebound_paths,
        })
    }

    /// Resolves a path to its currently mounted `ThingId`.
    pub fn resolve(&self, path: &Path) -> Option<ThingId> {
        self.path_to_id.get(path).copied()
    }

    /// Returns all currently mounted paths (primary + aliases) for `thing_id`, sorted.
    pub fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        self.id_to_paths.get(&thing_id).cloned().unwrap_or_default()
    }

    /// Returns the primary path of `thing_id`, or `None` if it is not registered.
    pub fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        self.things
            .get(&thing_id)
            .map(|rec| rec.primary_path.clone())
    }

    /// Returns `true` if `thing_id` currently has at least one mounted path.
    pub fn has_mounts(&self, thing_id: ThingId) -> bool {
        self.id_to_paths
            .get(&thing_id)
            .is_some_and(|paths| !paths.is_empty())
    }

    /// Returns the `ThingRecord` for `thing_id`, if registered.
    pub fn get(&self, thing_id: ThingId) -> Option<ThingRecord> {
        self.things.get(&thing_id).cloned()
    }

    /// Returns the registered owner principal for `thing_id`, if any.
    pub fn owner_of(&self, thing_id: ThingId) -> Option<PrincipalId> {
        self.things
            .get(&thing_id)
            .and_then(|rec| rec.owner.clone())
    }

    /// Returns the timestamp at which `thing_id` was mounted at `path`, or `None` if unknown
    /// or not currently mounted there (which grant evaluation treats fail-safely as newly
    /// mounted).
    pub fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        let record = self.things.get(&thing_id)?;
        record.mount_timestamps.get(path.as_str()).copied()
    }

    /// Lists all active Thing records that currently have at least one mounted path, ordered
    /// by `ThingId`.
    pub fn list(&self) -> Vec<ThingRecord> {
        self.things
            .values()
            .filter(|rec| self.has_mounts(rec.thing_id))
            .cloned()
            .collect()
    }

    /// Returns all `(Path, ThingId)` mounts matching `glob`, ordered by path.
    pub fn match_glob(&self, glob: &PathGlob) -> Vec<(Path, ThingId)> {
        self.path_to_id
            .iter()
            .filter(|(p, _)| glob.matches(p))
            .map(|(p, id)| (p.clone(), *id))
            .collect()
    }

    /// Returns the number of registered Thing records (mounted or not).
    pub fn thing_count(&self) -> usize {
        self.things.len()
    }
}

impl PathLookup for KernelPathState {
    fn resolve(&self, path: &Path) -> Option<ThingId> {
        KernelPathState::resolve(self, path)
    }
    fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        KernelPathState::paths_for(self, thing_id)
    }
    fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        KernelPathState::primary_path_of(self, thing_id)
    }
    fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        KernelPathState::mounted_at(self, thing_id, path)
    }
    fn has_mounts(&self, thing_id: ThingId) -> bool {
        KernelPathState::has_mounts(self, thing_id)
    }
}

// ---------------------------------------------------------------------------
// Pure schema state.
// ---------------------------------------------------------------------------

/// Read-only schema lookup, so pure decisions can run against either the pure
/// [`KernelSchemaState`] or the shared [`crate::schema::SchemaRegistry`] shell.
pub trait SchemaLookup {
    /// Returns the shared descriptor for `name`, if registered.
    fn schema_arc(&self, name: &SchemaName) -> Option<Arc<Schema>>;
}

impl<T: SchemaLookup + ?Sized> SchemaLookup for &T {
    fn schema_arc(&self, name: &SchemaName) -> Option<Arc<Schema>> {
        (**self).schema_arc(name)
    }
}

/// The core system schema descriptors every registry starts with.
pub fn builtin_schemas() -> Vec<Schema> {
    use serde_json::json;
    vec![
        Schema::new(
            SchemaName::grant_ask(),
            json!({ "type": "object", "required": ["approval_id", "correlation_id", "payload_hash", "expires_at"] }),
        )
        .with_description("Emitted when a request suspends waiting for explicit human approval"),
        Schema::new(
            SchemaName::grant_approved(),
            json!({ "type": "object", "required": ["approval_id", "correlation_id", "payload_hash", "expires_at", "approved"] }),
        )
        .with_description("Emitted by an authorized approver to release a suspended Ask request"),
        Schema::new(
            SchemaName::grant_denied(),
            json!({ "type": "object", "required": ["approval_id", "correlation_id", "payload_hash", "expires_at", "approved"] }),
        )
        .with_description("Emitted by an authorized approver to reject a suspended Ask request"),
        Schema::new(
            SchemaName::grant_revoked(),
            json!({ "type": "object", "required": ["principal", "grant_epoch"] }),
        )
        .with_description("Emitted when a principal's grant epoch advances due to revocation"),
        Schema::new(
            SchemaName::request_rejected(),
            json!({ "type": "object", "required": ["correlation_id", "reason"] }),
        )
        .with_description("Synthetically emitted by the bus when a request cannot be satisfied"),
        Schema::new(
            SchemaName::adapter_health(),
            json!({ "type": "object", "required": ["adapter", "status"] }),
        )
        .with_retained(true)
        .with_description("Retained adapter lifecycle status"),
        Schema::new(SchemaName::path_mount(), json!({ "type": "object" }))
            .with_description("Reserved schema used when evaluating BusAction::Mount grants"),
    ]
}

/// Pure versioned-schema registry state.
///
/// Descriptors are shared behind `Arc` so hot-path callers pay a reference-count bump
/// instead of deep-cloning a JSON Schema.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KernelSchemaState {
    schemas: BTreeMap<SchemaName, Arc<Schema>>,
}

impl KernelSchemaState {
    /// Creates a registry pre-populated with the core system schemas.
    pub fn new() -> Self {
        let mut state = Self::default();
        for schema in builtin_schemas() {
            state.schemas.insert(schema.name.clone(), Arc::new(schema));
        }
        state
    }

    /// Registers a schema. Re-registering an identical descriptor is idempotent;
    /// re-registering with conflicting metadata or JSON schema fails.
    pub fn register(&mut self, schema: Schema) -> Result<(), CoreError> {
        if let Some(existing) = self.schemas.get(&schema.name) {
            if **existing == schema {
                return Ok(());
            }
            return Err(CoreError::SchemaConflict(schema.name.to_string()));
        }
        self.schemas.insert(schema.name.clone(), Arc::new(schema));
        Ok(())
    }

    /// Looks up a schema by exact `SchemaName`.
    pub fn get(&self, name: &SchemaName) -> Option<Schema> {
        self.schemas.get(name).map(|s| (**s).clone())
    }

    /// Looks up a schema by exact `SchemaName` and shares it without deep-cloning.
    pub fn get_arc(&self, name: &SchemaName) -> Option<Arc<Schema>> {
        self.schemas.get(name).cloned()
    }

    /// Lists all registered schemas in deterministic sorted order.
    pub fn list(&self) -> Vec<Schema> {
        self.schemas.values().map(|s| (**s).clone()).collect()
    }

    /// Returns `true` if the schema is registered as `retained` and NOT `ephemeral`.
    pub fn is_retained(&self, name: &SchemaName) -> bool {
        self.schemas
            .get(name)
            .is_some_and(|s| s.retained && !s.ephemeral)
    }

    /// Returns `true` if the schema is registered as `ephemeral`.
    pub fn is_ephemeral(&self, name: &SchemaName) -> bool {
        self.schemas.get(name).is_some_and(|s| s.ephemeral)
    }

    /// Returns the `SafetyClass` of a schema (defaults to `Standard` if unregistered).
    pub fn safety_class(&self, name: &SchemaName) -> SafetyClass {
        self.schemas
            .get(name)
            .map(|s| s.safety)
            .unwrap_or(SafetyClass::Standard)
    }

    /// Returns the number of registered descriptors.
    pub fn len(&self) -> usize {
        self.schemas.len()
    }

    /// Returns `true` if no descriptor is registered.
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }
}

impl SchemaLookup for KernelSchemaState {
    fn schema_arc(&self, name: &SchemaName) -> Option<Arc<Schema>> {
        self.get_arc(name)
    }
}

// ---------------------------------------------------------------------------
// Pure grant state and evaluation.
// ---------------------------------------------------------------------------

/// Authoritative registration of a principal's kind and fixed subscriber class (C3, C4, C5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalMeta {
    pub role: Option<crate::household::PrincipalRole>,
    pub kind: PrincipalKind,
    pub subscriber_class: SubscriberClass,
}

/// Effect rank used as the final tie-breaker of grant specificity ordering.
pub fn effect_rank(effect: GrantEffect) -> u8 {
    match effect {
        GrantEffect::Allow => 0u8,
        GrantEffect::Ask => 1u8,
        GrantEffect::Deny => 2u8,
    }
}

/// Clamps a grant's creation timestamp so it can never lie in the future of the instant it is
/// installed (H3 fail-closed).
pub fn clamp_grant_created_at(mut grant: Grant, now: DateTime<Utc>) -> Grant {
    grant.created_at = grant.created_at.min(now);
    grant
}

/// A grant plus its precomputed evaluation keys, as stored in the per-principal index.
///
/// The keys are exactly the ones [`compare_grant_specificity`] derives from a `Grant`, so
/// winner selection on the evaluation hot path never recomputes target or schema specificity.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexedGrant {
    pub grant: Arc<Grant>,
    target_specificity: (u8, u8, usize, usize, usize),
    schema_specificity: u8,
    effect_rank: u8,
}

impl IndexedGrant {
    /// Precomputes the evaluation keys of `grant`.
    pub fn new(grant: Arc<Grant>) -> Self {
        let target_specificity = grant.target.specificity();
        let schema_specificity = grant.schema.specificity();
        let effect_rank = effect_rank(grant.effect);
        Self {
            grant,
            target_specificity,
            schema_specificity,
            effect_rank,
        }
    }

    /// Ordering identical to [`compare_grant_specificity`], from precomputed keys.
    fn cmp_specificity(&self, other: &Self) -> Ordering {
        self.target_specificity
            .cmp(&other.target_specificity)
            .then_with(|| self.schema_specificity.cmp(&other.schema_specificity))
            .then_with(|| self.effect_rank.cmp(&other.effect_rank))
    }
}

/// Specificity ordering used by monotonic child delegation: target, then schema, then
/// `Ask` over `Allow`.
pub fn compare_grant_specificity(a: &Grant, b: &Grant) -> Ordering {
    a.target
        .specificity()
        .cmp(&b.target.specificity())
        .then_with(|| a.schema.specificity().cmp(&b.schema.specificity()))
        .then_with(|| effect_rank(a.effect).cmp(&effect_rank(b.effect)))
}

fn schema_patterns_may_overlap(a: &SchemaPattern, b: &SchemaPattern) -> bool {
    match (a, b) {
        (SchemaPattern::Any, _) | (_, SchemaPattern::Any) => true,
        (SchemaPattern::Family(fa), SchemaPattern::Family(fb)) => fa == fb,
        (SchemaPattern::Family(f), SchemaPattern::Exact(e))
        | (SchemaPattern::Exact(e), SchemaPattern::Family(f)) => e.family() == f,
        (SchemaPattern::Exact(ea), SchemaPattern::Exact(eb)) => ea == eb,
    }
}

/// Pure fail-closed grant table state: the single implementation of grant evaluation,
/// mutation, cascading revocation, delegation and epochs.
///
/// [`crate::grant::GrantTable`] only adds the per-principal epoch broadcast channels.
#[derive(Debug, Clone, PartialEq)]
pub struct KernelGrantState {
    /// Flat list in insertion order; source of truth for listing and revocation.
    grants: Vec<Arc<Grant>>,
    /// Per-principal index over `grants`, each list in the same insertion order as `grants`,
    /// so evaluation scans only the grants owned by the evaluated principal and still sees
    /// them in the order the flat list would have produced.
    by_principal: HashMap<PrincipalId, Vec<IndexedGrant>>,
    policy_active: bool,
    policy_principals: Vec<PrincipalId>,
    principals: HashMap<PrincipalId, PrincipalMeta>,
    /// Authoritative per-principal epoch. Never removed, so an epoch observed once stays
    /// comparable for the life of the state.
    epochs: HashMap<PrincipalId, GrantEpoch>,
    global_epoch: u64,
    /// Maps parent grant ID -> derived child grant IDs for cascading revocation (H1).
    derived_grants: HashMap<Uuid, Vec<Uuid>>,
    /// Maps parent principal -> child principals for cascading Deny propagation (H1).
    child_principals: HashMap<PrincipalId, Vec<PrincipalId>>,
    /// Maps child principal -> parent principal for runtime full-ancestry evaluation (H1).
    parent_of: HashMap<PrincipalId, PrincipalId>,
    /// Principals the host trusts to read newly mounted Critical Things (see
    /// [`critical_protects`]). Only the host adds to it; no grant or manifest can.
    new_critical_readers: std::collections::BTreeSet<PrincipalId>,
    /// What each principal may do with Critical Things (see [`CriticalRule`]). Only
    /// the host sets it; no grant or manifest can.
    protected_rules: BTreeMap<PrincipalId, CriticalRule>,
    /// Principals the host lets send a request as the one who asked them (see
    /// [`caller_to_act_for`]). Only the host adds to it; no grant or manifest can.
    caller_deputies: std::collections::BTreeSet<PrincipalId>,
    /// First words of schema families the host treats as Critical for every [`CriticalRule`],
    /// whatever their schema's [`SafetyClass`] (see [`KernelGrantState::set_protected_kinds`]).
    protected_kinds: std::collections::BTreeSet<String>,
}

impl Default for KernelGrantState {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelGrantState {
    /// Creates an empty fail-closed grant state with `policy_active = false` until a policy
    /// adapter registers (M2).
    pub fn new() -> Self {
        let mut principals = HashMap::new();
        principals.insert(
            PrincipalId::root(),
            PrincipalMeta {
                role: None,
                kind: PrincipalKind::Human,
                subscriber_class: SubscriberClass::Standard,
            },
        );
        Self {
            grants: Vec::new(),
            by_principal: HashMap::new(),
            policy_active: false,
            policy_principals: Vec::new(),
            principals,
            epochs: HashMap::new(),
            global_epoch: 1,
            derived_grants: HashMap::new(),
            child_principals: HashMap::new(),
            parent_of: HashMap::new(),
            new_critical_readers: std::collections::BTreeSet::new(),
            caller_deputies: std::collections::BTreeSet::new(),
            protected_rules: BTreeMap::new(),
            protected_kinds: std::collections::BTreeSet::new(),
        }
    }

    /// Appends `grant` to the flat list AND the per-principal index, keeping both in sync and
    /// preserving insertion order in each.
    fn push_grant(&mut self, grant: Grant) {
        let grant = Arc::new(grant);
        let indexed = IndexedGrant::new(Arc::clone(&grant));
        let principal = grant.principal.clone();
        self.grants.push(grant);
        self.by_principal.entry(principal).or_default().push(indexed);
    }

    /// Drops every indexed grant whose id appears in `ids`, keeping the index in sync with a
    /// flat-list removal of exactly those ids.
    fn prune_index(&mut self, ids: &HashSet<Uuid>) {
        if ids.is_empty() {
            return;
        }
        for list in self.by_principal.values_mut() {
            if list.iter().any(|indexed| ids.contains(&indexed.grant.id)) {
                list.retain(|indexed| !ids.contains(&indexed.grant.id));
            }
        }
        // A long-lived parent can be delegated repeatedly. Discard links
        // to children that were revoked independently of the parent.
        self.derived_grants.retain(|_, children| {
            children.retain(|child| !ids.contains(child));
            !children.is_empty()
        });
        // Drop principals that no longer hold any grant so a long-lived table cannot
        // accumulate one empty entry per churned principal.
        self.by_principal.retain(|_, list| !list.is_empty());
    }

    /// Returns the flat grant list in insertion order.
    pub fn grants(&self) -> &[Arc<Grant>] {
        &self.grants
    }

    /// Returns the current global epoch counter.
    pub fn global_epoch(&self) -> u64 {
        self.global_epoch
    }

    /// Returns whether a policy adapter is currently active.
    pub fn is_policy_active(&self) -> bool {
        self.policy_active
    }

    /// Registers a principal's authoritative kind and fixed subscriber class (C3, C4, C5).
    ///
    /// Enforces that `PrincipalKind::LlmAgent` always receives `SubscriberClass::Agent`.
    pub fn register_principal(
        &mut self,
        principal: PrincipalId,
        kind: PrincipalKind,
        subscriber_class: SubscriberClass,
    ) {
        let fixed_class = if kind == PrincipalKind::LlmAgent {
            SubscriberClass::Agent
        } else {
            subscriber_class
        };
        self.principals.insert(
            principal.clone(),
            PrincipalMeta {
                role: None,
                kind,
                subscriber_class: fixed_class,
            },
        );
        self.epochs.entry(principal).or_insert(GrantEpoch(1));
    }

    pub fn register_household(&mut self, principal: PrincipalId, role: crate::household::PrincipalRole) {
        self.register_principal(principal.clone(), role.principal_kind(), role.subscriber_class());
        if let Some(meta) = self.principals.get_mut(&principal) {
            meta.role = Some(role);
        }
        self.set_critical_rule(principal, role.critical_rule());
    }

    pub fn household_role(&self, principal: &PrincipalId) -> Option<crate::household::PrincipalRole> {
        self.principals.get(principal)?.role
    }

    /// Returns the registered kind for `principal`, defaulting fail-safely to
    /// [`PrincipalKind::Adapter`] (never `Human`).
    pub fn principal_kind(&self, principal: &PrincipalId) -> PrincipalKind {
        self.principals
            .get(principal)
            .map(|m| m.kind)
            .unwrap_or(PrincipalKind::Adapter)
    }

    /// Returns the fixed subscriber class for `principal` (`Standard` if unregistered).
    pub fn subscriber_class(&self, principal: &PrincipalId) -> SubscriberClass {
        self.principals
            .get(principal)
            .map(|m| m.subscriber_class)
            .unwrap_or(SubscriberClass::Standard)
    }

    /// Returns `Some(SubscriberClass)` if `principal` was explicitly registered.
    pub fn registered_subscriber_class(&self, principal: &PrincipalId) -> Option<SubscriberClass> {
        self.principals
            .get(principal)
            .map(|m| m.subscriber_class)
    }

    /// Returns the registered kind and, when explicitly registered, the fixed subscriber
    /// class, from a single state read.
    pub fn principal_meta(
        &self,
        principal: &PrincipalId,
    ) -> (PrincipalKind, Option<SubscriberClass>) {
        match self.principals.get(principal) {
            Some(meta) => (meta.kind, Some(meta.subscriber_class)),
            None => (PrincipalKind::Adapter, None),
        }
    }

    /// Returns `true` if `principal` is explicitly registered.
    pub fn is_principal_registered(&self, principal: &PrincipalId) -> bool {
        self.principals.contains_key(principal)
    }

    /// Removes a stopped non-root adapter's registration and parent/child links so the name
    /// can be cleanly reused, while preserving epochs so old tokens stay invalid.
    pub fn unregister_principal(&mut self, principal: &PrincipalId) {
        if principal.is_root() {
            return;
        }
        self.principals.remove(principal);
        if let Some(parent) = self.parent_of.remove(principal) {
            if let Some(siblings) = self.child_principals.get_mut(&parent) {
                siblings.retain(|c| c != principal);
            }
        }
    }

    /// Clears any stale parent link when starting a top-level root adapter.
    pub fn clear_parent_link(&mut self, principal: &PrincipalId) {
        if let Some(parent) = self.parent_of.remove(principal) {
            if let Some(siblings) = self.child_principals.get_mut(&parent) {
                siblings.retain(|c| c != principal);
            }
        }
    }

    /// Returns `true` if `principal` currently holds any grants (including expired/Deny).
    pub fn has_any_grants(&self, principal: &PrincipalId) -> bool {
        self.grants.iter().any(|g| &g.principal == principal)
    }

    /// Marks whether a policy adapter / approval handler is currently active.
    pub fn set_policy_active(&mut self, active: bool) {
        self.policy_active = active;
    }

    /// Lets `principal` read (only read) Critical Things mounted after its grants were written,
    /// under those grants (see [`critical_protects`]). For the host's own parts that must see every
    /// Thing, never for people, agents or other adapters.
    pub fn allow_reading_new_critical(&mut self, principal: PrincipalId) {
        self.new_critical_readers.insert(principal);
    }

    /// Whether `principal` was let read newly mounted Critical Things.
    pub fn reads_new_critical(&self, principal: &PrincipalId) -> bool {
        self.new_critical_readers.contains(principal)
    }

    /// Lets `principal` send a request as the one who asked it (see [`caller_to_act_for`]).
    /// For the host's own parts that change Things because a person asked them to (the
    /// routines engine, the helpers' groups), never for people, agents or other adapters.
    pub fn allow_acting_for_callers(&mut self, principal: PrincipalId) {
        self.caller_deputies.insert(principal);
    }

    /// Whether `principal` may send a request as the one who asked it.
    pub fn acts_for_callers(&self, principal: &PrincipalId) -> bool {
        self.caller_deputies.contains(principal)
    }

    /// Sets what `principal` may do with Critical Things (see [`CriticalRule`]). For
    /// the host only, from a person's household role or from what one of its parts is for.
    pub fn set_critical_rule(&mut self, principal: PrincipalId, rule: CriticalRule) {
        self.protected_rules.insert(principal, rule);
    }

    /// The rule the host set for `principal`, if any.
    pub fn critical_rule(&self, principal: &PrincipalId) -> Option<CriticalRule> {
        self.protected_rules.get(principal).copied()
    }

    /// Names the kinds of Thing every [`CriticalRule`] covers, whatever the safety class of the
    /// schema a request uses: each kind is the first word of a schema family (`kind`,
    /// `kind.request`, `kind.command.request`, ...). A host whose Things report one kind under
    /// several schemas, some Standard, names the kind here so no spelling escapes the rule. It
    /// governs who may act; the newly mounted protection still follows [`SafetyClass`] alone.
    pub fn set_protected_kinds(&mut self, kinds: impl IntoIterator<Item = String>) {
        self.protected_kinds = kinds.into_iter().collect();
    }

    /// Whether `schema` is one of the kinds named with [`Self::set_protected_kinds`].
    pub fn is_protected_kind(&self, schema: &SchemaName) -> bool {
        let kind = schema.family().split('.').next().unwrap_or_default();
        self.protected_kinds.contains(kind)
    }

    /// Returns `true` if `principal` is a registered policy adapter.
    pub fn is_policy_principal(&self, principal: &PrincipalId) -> bool {
        self.policy_principals.contains(principal)
    }

    /// Registers a principal as a policy adapter and marks `policy_active = true`.
    pub fn register_policy_principal(&mut self, principal: PrincipalId) {
        if !self.policy_principals.contains(&principal) {
            self.policy_principals.push(principal);
        }
        self.policy_active = true;
    }

    /// Unregisters a stopped policy adapter; transitions to fail-closed if none remain.
    pub fn unregister_policy_principal(&mut self, principal: &PrincipalId) {
        self.policy_principals.retain(|p| p != principal);
        if self.policy_principals.is_empty() {
            self.policy_active = false;
        }
    }

    fn check_grant_mutation_allowed(
        &self,
        actor: &PrincipalId,
        target_principal: &PrincipalId,
    ) -> Result<(), CoreError> {
        if !actor.is_root() {
            if target_principal == actor && self.policy_principals.contains(actor) {
                return Err(CoreError::PolicySelfElevation(format!(
                    "policy adapter '{actor}' cannot modify its own grants"
                )));
            }
            if target_principal.is_root() {
                return Err(CoreError::PolicySelfElevation(format!(
                    "principal '{actor}' cannot modify root grants"
                )));
            }
            if self.policy_principals.contains(target_principal) {
                return Err(CoreError::PolicySelfElevation(format!(
                    "only root may modify grants for policy adapter '{target_principal}'"
                )));
            }
        }
        Ok(())
    }

    /// Adds a grant, enforcing policy-adapter self-elevation prevention.
    ///
    /// `now` is the ceiling for `grant.created_at`: a grant can never claim to be created in
    /// the future of the instant it is installed, so a clock mismatch can never skip the
    /// newly-mounted-Thing protection (H3).
    pub fn add_grant(&mut self, grant: Grant, now: DateTime<Utc>) -> Result<Uuid, CoreError> {
        let grant = clamp_grant_created_at(grant, now);
        self.check_grant_mutation_allowed(&grant.issued_by, &grant.principal)?;
        let id = grant.id;
        let principal = grant.principal.clone();
        if let Some(parent_id) = grant.parent_grant_id {
            self.derived_grants.entry(parent_id).or_default().push(id);
        }
        self.push_grant(grant);
        self.epochs.entry(principal).or_insert(GrantEpoch(1));
        Ok(id)
    }

    /// Authenticated grant addition deriving `issued_by` strictly from `actor` (M2).
    ///
    /// `now` is the ceiling for `grant.created_at` (see [`Self::add_grant`]).
    pub fn add_grant_as(
        &mut self,
        actor: &PrincipalId,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Uuid, CoreError> {
        let mut grant = clamp_grant_created_at(grant, now);
        if !actor.is_root() && !self.policy_principals.contains(actor) {
            return Err(CoreError::Denied(format!(
                "principal '{actor}' is not authorized to add grants"
            )));
        }
        grant.issued_by = actor.clone();
        self.check_grant_mutation_allowed(actor, &grant.principal)?;
        let id = grant.id;
        let principal = grant.principal.clone();
        if let Some(parent_id) = grant.parent_grant_id {
            self.derived_grants.entry(parent_id).or_default().push(id);
        }
        self.push_grant(grant);
        self.epochs.entry(principal).or_insert(GrantEpoch(1));
        Ok(id)
    }

    /// Atomically installs delegated child grants and records parent->child links for
    /// cascading revocation (H1).
    pub fn install_delegated_grants(
        &mut self,
        parent: &PrincipalId,
        child: &PrincipalId,
        effective: &EffectiveChildGrants,
    ) -> Result<(), CoreError> {
        for grant in &effective.bus_grants {
            if grant.principal != *child {
                return Err(CoreError::Denied(format!(
                    "delegated grant principal '{}' does not match child '{child}'",
                    grant.principal
                )));
            }
            if grant.principal.is_root() || self.policy_principals.contains(&grant.principal) {
                return Err(CoreError::PolicySelfElevation(format!(
                    "cannot delegate grants onto protected principal '{}'",
                    grant.principal
                )));
            }
        }

        if parent == child {
            return Err(CoreError::Denied(format!(
                "principal '{child}' cannot be its own parent"
            )));
        }

        let child_list = self.child_principals.entry(parent.clone()).or_default();
        if !child_list.contains(child) {
            child_list.push(child.clone());
        }
        self.parent_of.insert(child.clone(), parent.clone());

        for grant in &effective.bus_grants {
            if let Some(pid) = grant.parent_grant_id {
                self.derived_grants.entry(pid).or_default().push(grant.id);
            }
            self.push_grant(grant.clone());
        }
        for &(parent_gid, child_gid) in &effective.parent_links {
            let children = self.derived_grants.entry(parent_gid).or_default();
            if !children.contains(&child_gid) {
                children.push(child_gid);
            }
        }
        self.epochs.entry(child.clone()).or_insert(GrantEpoch(1));
        Ok(())
    }

    fn collect_cascade_grant_ids(&self, seeds: &[Uuid]) -> HashSet<Uuid> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        for &id in seeds {
            if visited.insert(id) {
                queue.push_back(id);
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(children) = self.derived_grants.get(&curr) {
                for &child_id in children {
                    if visited.insert(child_id) {
                        queue.push_back(child_id);
                    }
                }
            }
        }
        visited
    }

    /// Advances `principal`'s epoch to the next global value and returns it.
    pub fn bump_epoch(&mut self, principal: &PrincipalId) -> GrantEpoch {
        self.global_epoch = self.global_epoch.saturating_add(1);
        let next = GrantEpoch(self.global_epoch);
        self.epochs.insert(principal.clone(), next);
        next
    }

    /// Returns the current epoch for `principal` (`1` if never bumped).
    pub fn current_epoch(&self, principal: &PrincipalId) -> GrantEpoch {
        self.epochs
            .get(principal)
            .copied()
            .unwrap_or(GrantEpoch(1))
    }

    /// Revokes a single grant by `grant_id`, cascading to all transitively derived child
    /// grants (H1) and advancing the epoch of every affected principal.
    pub fn revoke_grant(&mut self, grant_id: Uuid, actor: &PrincipalId) -> Result<GrantEpoch, CoreError> {
        self.revoke_grant_detailed(grant_id, actor).map(|(epoch, _)| epoch)
    }

    /// Same as [`Self::revoke_grant`], additionally reporting every `(principal, epoch)` bump
    /// so a shell can broadcast them.
    pub fn revoke_grant_detailed(
        &mut self,
        grant_id: Uuid,
        actor: &PrincipalId,
    ) -> Result<(GrantEpoch, Vec<(PrincipalId, GrantEpoch)>), CoreError> {
        if !actor.is_root() && !self.policy_principals.contains(actor) {
            return Err(CoreError::Denied(format!(
                "principal '{actor}' is not authorized to revoke grants"
            )));
        }
        let pos = self
            .grants
            .iter()
            .position(|g| g.id == grant_id)
            .ok_or_else(|| CoreError::Denied(format!("grant '{grant_id}' not found")))?;

        let target_principal = self.grants[pos].principal.clone();
        self.check_grant_mutation_allowed(actor, &target_principal)?;

        let to_remove = self.collect_cascade_grant_ids(&[grant_id]);
        // Sorted so epoch numbering is a deterministic function of state, never of hash order.
        let mut affected_principals: BTreeSet<PrincipalId> = BTreeSet::new();
        affected_principals.insert(target_principal.clone());
        for g in &self.grants {
            if to_remove.contains(&g.id) {
                affected_principals.insert(g.principal.clone());
            }
        }

        self.grants.retain(|g| !to_remove.contains(&g.id));
        self.prune_index(&to_remove);
        for id in &to_remove {
            self.derived_grants.remove(id);
        }

        let mut target_epoch = GrantEpoch(1);
        let mut bumps = Vec::with_capacity(affected_principals.len());
        for p in affected_principals {
            let ep = self.bump_epoch(&p);
            if p == target_principal {
                target_epoch = ep;
            }
            bumps.push((p, ep));
        }
        Ok((target_epoch, bumps))
    }

    /// Revokes all grants for `principal`, cascading to derived child grants (H1) and
    /// advancing the epoch of every affected principal.
    pub fn revoke_all_for_principal(
        &mut self,
        principal: &PrincipalId,
        actor: &PrincipalId,
    ) -> Result<GrantEpoch, CoreError> {
        self.revoke_all_for_principal_detailed(principal, actor)
            .map(|(epoch, _)| epoch)
    }

    /// Same as [`Self::revoke_all_for_principal`], additionally reporting every
    /// `(principal, epoch)` bump so a shell can broadcast them.
    pub fn revoke_all_for_principal_detailed(
        &mut self,
        principal: &PrincipalId,
        actor: &PrincipalId,
    ) -> Result<(GrantEpoch, Vec<(PrincipalId, GrantEpoch)>), CoreError> {
        if !actor.is_root() && !self.policy_principals.contains(actor) {
            return Err(CoreError::Denied(format!(
                "principal '{actor}' is not authorized to revoke grants"
            )));
        }
        self.check_grant_mutation_allowed(actor, principal)?;

        let root_ids: Vec<Uuid> = self
            .grants
            .iter()
            .filter(|g| &g.principal == principal)
            .map(|g| g.id)
            .collect();
        let to_remove = self.collect_cascade_grant_ids(&root_ids);

        let mut affected_principals: BTreeSet<PrincipalId> = BTreeSet::new();
        affected_principals.insert(principal.clone());
        for g in &self.grants {
            if to_remove.contains(&g.id) {
                affected_principals.insert(g.principal.clone());
            }
        }

        self.grants
            .retain(|g| &g.principal != principal && !to_remove.contains(&g.id));
        self.prune_index(&to_remove);
        for id in &to_remove {
            self.derived_grants.remove(id);
        }

        let mut target_epoch = GrantEpoch(1);
        let mut bumps = Vec::with_capacity(affected_principals.len());
        for p in affected_principals {
            let ep = self.bump_epoch(&p);
            if &p == principal {
                target_epoch = ep;
            }
            bumps.push((p, ep));
        }
        Ok((target_epoch, bumps))
    }

    /// Adds an explicit `Deny` grant, propagates it to all transitive child principals (H1),
    /// and advances the epoch of all affected principals.
    pub fn add_revoking_deny(
        &mut self,
        deny_grant: Grant,
        ids: &mut IdGen,
        now: DateTime<Utc>,
    ) -> Result<GrantEpoch, CoreError> {
        self.add_revoking_deny_detailed(deny_grant, ids, now)
            .map(|(epoch, _)| epoch)
    }

    /// Same as [`Self::add_revoking_deny`], additionally reporting every `(principal, epoch)`
    /// bump so a shell can broadcast them.
    pub fn add_revoking_deny_detailed(
        &mut self,
        mut deny_grant: Grant,
        ids: &mut IdGen,
        now: DateTime<Utc>,
    ) -> Result<(GrantEpoch, Vec<(PrincipalId, GrantEpoch)>), CoreError> {
        deny_grant.effect = GrantEffect::Deny;
        let principal = deny_grant.principal.clone();
        let parent_id = self.add_grant(deny_grant.clone(), now)?;

        // Propagate Deny to all transitive child principals (H1), in deterministic order.
        let mut queue = VecDeque::new();
        let mut visited_children: BTreeSet<PrincipalId> = BTreeSet::new();
        queue.push_back(principal.clone());
        while let Some(curr) = queue.pop_front() {
            if let Some(children) = self.child_principals.get(&curr).cloned() {
                for child in children {
                    if visited_children.insert(child.clone()) {
                        queue.push_back(child);
                    }
                }
            }
        }

        let mut bumps = Vec::with_capacity(visited_children.len() + 1);
        for child in &visited_children {
            let mut child_deny = deny_grant.clone();
            child_deny.id = ids.next_uuid();
            child_deny.principal = child.clone();
            child_deny.parent_grant_id = Some(parent_id);
            self.derived_grants
                .entry(parent_id)
                .or_default()
                .push(child_deny.id);
            self.push_grant(child_deny);
            bumps.push((child.clone(), self.bump_epoch(child)));
        }

        let epoch = self.bump_epoch(&principal);
        bumps.push((principal, epoch));
        Ok((epoch, bumps))
    }

    /// Lists all non-expired grants owned by `principal` at `now`.
    pub fn list_for_principal(&self, principal: &PrincipalId, now: DateTime<Utc>) -> Vec<Grant> {
        self.grants
            .iter()
            .filter(|g| &g.principal == principal && !g.is_expired(now))
            .map(|g| (**g).clone())
            .collect()
    }

    /// Deterministic fail-closed evaluation of a bus action.
    pub fn evaluate(&self, req: &GrantCheck<'_>) -> GrantDecision {
        self.evaluate_with_limits(req).0
    }

    /// Evaluates a grant check across the principal AND its full parent/ancestor chain (H1),
    /// returning every `(owner_principal, grant_id, RateLimit)` from all matching grants so
    /// the caller can enforce all overlapping rate buckets atomically (M1, H1).
    pub fn evaluate_with_limits(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        let (mut combined_decision, mut combined_limits) = self.evaluate_single(req);
        if matches!(combined_decision, GrantDecision::Deny(_)) {
            return (combined_decision, Vec::new());
        }

        // H1: Walk the full ancestry chain on the exact same check, combining with the
        // strictest effect (Deny > Ask > Allow) and combined constraints + rate limits.
        let mut visited: Vec<&PrincipalId> = Vec::new();
        let mut current: &PrincipalId = req.principal;

        while let Some(ancestor) = self.parent_of.get(current) {
            // Cycle detection (including a chain looping back onto `req.principal`) is
            // fail-closed exactly as before.
            if ancestor == req.principal || visited.contains(&ancestor) {
                return (
                    GrantDecision::Deny(DenyReason::NoMatchingGrant),
                    Vec::new(),
                );
            }
            visited.push(ancestor);
            let ancestor_class = self
                .principals
                .get(ancestor)
                .map(|m| m.subscriber_class)
                .unwrap_or(SubscriberClass::Standard);
            let effective_class = match (req.subscriber_class, ancestor_class) {
                (SubscriberClass::Storage, _) | (_, SubscriberClass::Storage) => {
                    SubscriberClass::Storage
                }
                (SubscriberClass::Agent, _) | (_, SubscriberClass::Agent) => {
                    SubscriberClass::Agent
                }
                _ => SubscriberClass::Standard,
            };
            let ancestor_req = GrantCheck {
                principal: ancestor,
                subscriber_class: effective_class,
                action: req.action,
                thing_id: req.thing_id,
                path: req.path,
                schema: req.schema,
                schema_ephemeral: req.schema_ephemeral,
                schema_safety: req.schema_safety,
                thing_mounted_at: req.thing_mounted_at,
                provenance: req.provenance,
                hop_count: req.hop_count,
                now: req.now,
            };

            let (anc_decision, anc_limits) = self.evaluate_single(&ancestor_req);
            match anc_decision {
                GrantDecision::Deny(reason) => {
                    return (GrantDecision::Deny(reason), Vec::new());
                }
                GrantDecision::Ask {
                    grant_id: anc_gid,
                    reason: anc_reason,
                    constraints: anc_constraints,
                } => {
                    combined_limits.extend(anc_limits);
                    combined_decision = match combined_decision {
                        GrantDecision::Allow { constraints, .. } => GrantDecision::Ask {
                            grant_id: anc_gid,
                            reason: anc_reason,
                            constraints: constraints.intersect(&anc_constraints),
                        },
                        GrantDecision::Ask {
                            grant_id,
                            reason,
                            constraints,
                        } => {
                            let (best_gid, best_reason) = if reason == AskReason::ExplicitAsk {
                                (grant_id, reason)
                            } else if anc_reason == AskReason::ExplicitAsk {
                                (anc_gid, anc_reason)
                            } else {
                                (grant_id, reason)
                            };
                            GrantDecision::Ask {
                                grant_id: best_gid,
                                reason: best_reason,
                                constraints: constraints.intersect(&anc_constraints),
                            }
                        }
                        GrantDecision::Deny(r) => GrantDecision::Deny(r),
                    };
                }
                GrantDecision::Allow {
                    constraints: anc_constraints,
                    ..
                } => {
                    combined_limits.extend(anc_limits);
                    combined_decision = match combined_decision {
                        GrantDecision::Allow {
                            grant_id,
                            constraints,
                        } => GrantDecision::Allow {
                            grant_id,
                            constraints: constraints.intersect(&anc_constraints),
                        },
                        GrantDecision::Ask {
                            grant_id,
                            reason,
                            constraints,
                        } => GrantDecision::Ask {
                            grant_id,
                            reason,
                            constraints: constraints.intersect(&anc_constraints),
                        },
                        GrantDecision::Deny(r) => GrantDecision::Deny(r),
                    };
                }
            }
            current = ancestor;
        }

        // Deduplicate rate-limit buckets by (owner_principal, limit), keeping the FIRST
        // occurrence: grants of one principal that carry the same limit draw on one budget
        // (see [`KernelRateLimiter`]), so one action is counted once, however many of them
        // match. With at most one bucket there is nothing to drop, so the pass (and its set)
        // is skipped entirely on the common path.
        if combined_limits.len() > 1 {
            let mut seen_buckets: HashSet<(PrincipalId, RateLimit)> = HashSet::new();
            combined_limits.retain(|(owner, _, limit)| seen_buckets.insert((owner.clone(), *limit)));
        }

        (combined_decision, combined_limits)
    }

    fn evaluate_single(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        // 1. Hard invariant (Invariant 11): ephemeral schemas can NEVER reach Storage or Agent.
        if req.action == BusAction::Receive
            && req.schema_ephemeral
            && matches!(
                req.subscriber_class,
                SubscriberClass::Storage | SubscriberClass::Agent
            )
        {
            return (GrantDecision::Deny(DenyReason::EphemeralRestricted), Vec::new());
        }

        let agent = self.principal_kind(req.principal) == PrincipalKind::LlmAgent;
        if agent && matches!(req.action, BusAction::Approve | BusAction::Mount
            | BusAction::RegisterSchema | BusAction::Spawn)
        {
            return (GrantDecision::Deny(DenyReason::AgentCeiling), Vec::new());
        }

        // A broad home read is never authority to inspect system status.
        // Audit events at /system/bus retain their separate grant rules.
        let mut needs_status_grant = agent && req.action == BusAction::Receive && system_status_path(req.path);

        // A principal that must ask before it acts on a Critical Thing, or may never act on one,
        // never answers an approval: otherwise it could allow what it was told to ask for.
        let protected_rule = self.protected_rules.get(req.principal).copied();
        if req.action == BusAction::Approve
            && protected_rule.is_some_and(|rule| !rule.may_approve())
        {
            return (GrantDecision::Deny(DenyReason::NotAnApprover), Vec::new());
        }
        // A Critical Thing, or one of the kinds the host protects whatever their schema's
        // safety class (a kind reported under a Standard schema by one source and a Critical
        // one by another is decided the same way for both).
        let on_critical = req.action == BusAction::Request
            && (req.schema_safety == SafetyClass::Critical || self.is_protected_kind(req.schema));
        if on_critical && (agent || protected_rule == Some(CriticalRule::Never)) {
            return (GrantDecision::Deny(DenyReason::CriticalRefused), Vec::new());
        }

        // Only this principal's grants can match, in the same order the flat grant list
        // would have yielded them.
        let candidates = match self.by_principal.get(req.principal) {
            Some(candidates) => candidates.as_slice(),
            None => {
                return (GrantDecision::Deny(DenyReason::NoMatchingGrant), Vec::new());
            }
        };

        // Single pass over the candidate grants: matching, monotone Deny, constraint
        // combination (M1), rate-bucket collection, and winner selection.
        let mut combined_constraints = GrantConstraints::default();
        let mut rate_limits: Option<Vec<(PrincipalId, Uuid, RateLimit)>> = None;
        let mut tainted_blocker: Option<Uuid> = None;
        let mut hops_blocker: Option<(Uuid, u8)> = None;
        let mut winner: Option<&IndexedGrant> = None;

        for indexed in candidates {
            let g = &*indexed.grant;
            if g.action != req.action
                || g.is_expired(req.now)
                || !g.target.matches(req.thing_id, req.path)
                || !g.schema.matches(req.schema)
            {
                continue;
            }

            // 2. Monotone Deny wins: cannot be carved out by a narrower Allow.
            // The first matching Deny grant in insertion order is the one reported.
            if g.effect == GrantEffect::Deny {
                return (
                    GrantDecision::Deny(DenyReason::ExplicitDeny { grant_id: g.id }),
                    Vec::new(),
                );
            }

            if needs_status_grant && matches!(g.schema, SchemaPattern::Exact(_)) {
                needs_status_grant = match &g.target {
                    GrantTarget::Thing(_) | GrantTarget::ExactPath(_) => false,
                    GrantTarget::PathGlob(glob) => !glob.as_str().starts_with("/system/"),
                };
            }

            // 3. M1: Combine restrictive constraints across ALL matching grants.
            combined_constraints = combined_constraints.intersect(&g.constraints);
            if g.constraints.deny_tainted_llm && tainted_blocker.is_none() {
                tainted_blocker = Some(g.id);
            }
            if let Some(mh) = g.constraints.max_hops {
                if req.hop_count > mh {
                    hops_blocker = match hops_blocker {
                        Some((id, prev)) if prev <= mh => Some((id, prev)),
                        _ => Some((g.id, mh)),
                    };
                }
            }
            if let Some(rl) = g.constraints.max_rate {
                rate_limits
                    .get_or_insert_with(Vec::new)
                    .push((g.principal.clone(), g.id, rl));
            }

            // 4. Most-specific Allow/Ask wins (Thing > ExactPath > PathGlob, then Schema,
            // then Ask > Allow). The LAST maximum wins.
            winner = match winner {
                None => Some(indexed),
                Some(best) if best.cmp_specificity(indexed) != Ordering::Greater => Some(indexed),
                Some(best) => Some(best),
            };
        }

        if needs_status_grant {
            return (GrantDecision::Deny(DenyReason::AgentCeiling), Vec::new());
        }
        // No matching non-Deny grant at all: default deny.
        let Some(winner) = winner else {
            return (GrantDecision::Deny(DenyReason::NoMatchingGrant), Vec::new());
        };
        // Whatever follows from an assistant stays marked as the assistant's, through every
        // routine and scene it sets off. Another principal acting on such a chain (a routine
        // running with its own access) never reaches a Critical Thing for it, not even by
        // waiting for an approval: what the assistant itself may do there is its own grants'
        // and rule's to decide, never borrowed (decision 0009).
        if on_critical
            && req.provenance.llm_derived
            && self.principal_kind(req.principal) != PrincipalKind::LlmAgent
        {
            return (GrantDecision::Deny(DenyReason::FollowsFromAssistant), Vec::new());
        }
        let winner = &*winner.grant;
        let rate_limits = rate_limits.unwrap_or_default();

        // Constraint check: deny_tainted_llm across ALL matching grants (Invariant 9, M1).
        if req.action == BusAction::Request && req.provenance.tainted_by_external
            && (agent || req.provenance.llm_derived)
        {
            return (
                GrantDecision::Deny(DenyReason::TaintedLlmBlocked { grant_id: winner.id }),
                Vec::new(),
            );
        }
        if let Some(grant_id) = tainted_blocker {
            if req.provenance.is_tainted_llm() {
                return (
                    GrantDecision::Deny(DenyReason::TaintedLlmBlocked { grant_id }),
                    Vec::new(),
                );
            }
        }

        // Constraint check: max_hops across ALL matching grants (Invariant 2, M1).
        if let Some((grant_id, max_hops)) = hops_blocker {
            return (
                GrantDecision::Deny(DenyReason::MaxHopsExceeded { grant_id, max_hops }),
                Vec::new(),
            );
        }

        // 5. Newly mounted Thing protection for non-pinned grants (C1, H3):
        // Unknown mount time (`None`) is treated fail-safely as newly mounted.
        // `BusAction::Spawn` targets a child adapter namespace prefix rather than a mounted
        // hardware Thing, so an explicit Allow on ExactPath does not downgrade to Ask.
        let is_newly_mounted = match req.thing_mounted_at {
            Some(mounted_at) => mounted_at > winner.created_at,
            None => true,
        };

        // The owner (and whoever the host trusts like the owner) is the person an approval
        // would go to, and may not approve its own request, so the protection would only ever
        // shut it out of a Thing it just added.
        let owner_lifts_protection = protected_rule == Some(CriticalRule::Owner)
            && matches!(
                req.action,
                BusAction::Request | BusAction::Receive | BusAction::Approve
            );
        let downgraded_to_ask = req.action != BusAction::Spawn
            && winner.effect == GrantEffect::Allow
            && !winner.target.is_thing_pinned()
            && is_newly_mounted
            && ((critical_protects(req.action, req.schema_safety, self.reads_new_critical(req.principal))
                && !owner_lifts_protection)
                || !winner.follow_new);
        // A principal that must ask does so on every Critical Thing, whatever grant won: a
        // schema-family Ask that misses a Thing's real schema name, or an Allow pinned to one
        // Thing, can never turn its request into a silent allow.
        let asks_first = on_critical
            && winner.effect == GrantEffect::Allow
            && protected_rule == Some(CriticalRule::AskFirst);

        if winner.effect == GrantEffect::Ask || downgraded_to_ask || asks_first {
            if !self.policy_active {
                return (GrantDecision::Deny(DenyReason::PolicyUnavailable), Vec::new());
            }
            let reason = if winner.effect == GrantEffect::Ask {
                AskReason::ExplicitAsk
            } else if asks_first {
                AskReason::CriticalAskFirst
            } else {
                AskReason::NewThingOnProtectedGrant
            };
            return (
                GrantDecision::Ask {
                    grant_id: winner.id,
                    reason,
                    constraints: combined_constraints,
                },
                rate_limits,
            );
        }

        (
            GrantDecision::Allow {
                grant_id: winner.id,
                constraints: combined_constraints,
            },
            rate_limits,
        )
    }

    /// Monotonic child delegation: `effective(child) = effective(parent) ∩ child_manifest` (H1).
    ///
    /// Pure: `now` and every minted id arrive explicitly.
    #[allow(clippy::too_many_arguments)]
    pub fn delegate_for_child<P: PathLookup + ?Sized>(
        &self,
        parent: &PrincipalId,
        child: &PrincipalId,
        requested_bus_grants: &[Grant],
        requested_sandbox: &[SandboxCapability],
        parent_sandbox: &[SandboxCapability],
        tree: &P,
        now: DateTime<Utc>,
        ids: &mut IdGen,
    ) -> Result<EffectiveChildGrants, CoreError> {
        let parent_grants = self.list_for_principal(parent, now);
        let mut effective_bus = Vec::new();
        let mut parent_links = Vec::new();

        // Always propagate parent Deny grants monotonically onto the child.
        for pg in parent_grants
            .iter()
            .filter(|g| g.effect == GrantEffect::Deny && !g.is_expired(now))
        {
            let mut propagated = pg.clone();
            propagated.id = ids.next_uuid();
            propagated.principal = child.clone();
            propagated.issued_by = parent.clone();
            propagated.parent_grant_id = Some(pg.id);
            parent_links.push((pg.id, propagated.id));
            effective_bus.push(propagated);
        }

        for cg in requested_bus_grants {
            if cg.effect == GrantEffect::Deny {
                let mut child_deny = cg.clone();
                child_deny.id = ids.next_uuid();
                child_deny.principal = child.clone();
                child_deny.issued_by = parent.clone();
                child_deny.parent_grant_id = None;
                effective_bus.push(child_deny);
                continue;
            }

            // Find ALL parent Allow/Ask grants that cover this child grant's action, target
            // and schema.
            let covering: Vec<&Grant> = parent_grants
                .iter()
                .filter(|pg| {
                    pg.effect != GrantEffect::Deny
                        && pg.action == cg.action
                        && !pg.is_expired(now)
                        && cg.target.is_subset_of(&pg.target, tree)
                        && cg.schema.is_subset_of(&pg.schema)
                })
                .collect();

            if covering.is_empty() {
                // Outside parent's effective grant set -> omitted from intersection.
                continue;
            }

            // H1: Match the parent's evaluation specificity ordering (Thing > ExactPath >
            // PathGlob, then Schema, then Ask > Allow) — NEVER pick a broad Allow over a
            // narrower Ask.
            let winning_parent = covering
                .iter()
                .copied()
                .max_by(|a, b| compare_grant_specificity(a, b))
                .expect("covering is non-empty");

            // Combine constraints across ALL covering parent grants + child constraints (M1).
            let mut constraints = cg.constraints.clone();
            let mut earliest_created_at = winning_parent.created_at;
            let mut combined_follow_new = cg.follow_new;
            for pg in &covering {
                constraints = constraints.intersect(&pg.constraints);
                if pg.created_at < earliest_created_at {
                    earliest_created_at = pg.created_at;
                }
                combined_follow_new = combined_follow_new && pg.follow_new;
                // H1(c) defense-in-depth: an ExactPath child under an ID-pinned parent must
                // never follow hardware replacements.
                if matches!(cg.target, GrantTarget::ExactPath(_)) && pg.target.is_thing_pinned() {
                    combined_follow_new = false;
                }
            }

            let mut effect = match (winning_parent.effect, cg.effect) {
                (GrantEffect::Ask, _) | (_, GrantEffect::Ask) => GrantEffect::Ask,
                _ => GrantEffect::Allow,
            };

            // Also check parent Ask grants that are narrower than or overlap with this child
            // Allow grant.
            let mut narrower_parent_asks: Vec<&Grant> = Vec::new();
            if effect == GrantEffect::Allow {
                for pg in parent_grants.iter().filter(|pg| {
                    pg.effect == GrantEffect::Ask && pg.action == cg.action && !pg.is_expired(now)
                }) {
                    if pg.target.is_subset_of(&cg.target, tree)
                        && pg.schema.is_subset_of(&cg.schema)
                    {
                        narrower_parent_asks.push(pg);
                    } else if pg.target.may_overlap(&cg.target, tree)
                        && schema_patterns_may_overlap(&pg.schema, &cg.schema)
                    {
                        // Partial overlap with a parent Ask -> conservatively downgrade.
                        effect = GrantEffect::Ask;
                    }
                }
            }

            let child_grant_id = ids.next_uuid();
            let mut granted = cg.clone();
            granted.id = child_grant_id;
            granted.principal = child.clone();
            granted.effect = effect;
            granted.constraints = constraints;
            granted.follow_new = combined_follow_new;
            // H1: Preserve the parent's created_at (never reset to now).
            granted.created_at = earliest_created_at;
            granted.issued_by = parent.clone();
            granted.parent_grant_id = Some(winning_parent.id);

            for pg in &covering {
                parent_links.push((pg.id, child_grant_id));
            }
            effective_bus.push(granted);

            // Propagate narrower parent Ask grants within the child's granted scope.
            for pg in narrower_parent_asks {
                let mut propagated_ask = pg.clone();
                propagated_ask.id = ids.next_uuid();
                propagated_ask.principal = child.clone();
                propagated_ask.issued_by = parent.clone();
                propagated_ask.parent_grant_id = Some(pg.id);
                parent_links.push((pg.id, propagated_ask.id));
                effective_bus.push(propagated_ask);
            }
        }

        let effective_sandbox =
            intersect_sandbox_capabilities(parent_sandbox, requested_sandbox)?;

        Ok(EffectiveChildGrants {
            bus_grants: effective_bus,
            sandbox: effective_sandbox,
            parent_links,
        })
    }
}

/// Grant evaluation as seen by the pure decision functions, so the same decision code runs
/// against the pure [`KernelGrantState`] and the shared [`crate::grant::GrantTable`].
///
/// Every method is required: a partial implementation must never be able to silently drop
/// rate-limit buckets (M1, H1) or the authoritative principal classification (C3, C4, C5).
pub trait GrantEvaluator {
    /// Evaluates a check and returns every matching rate-limit bucket (M1, H1).
    fn evaluate_check_with_limits(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>);
    /// Evaluates a single check.
    fn evaluate_check(&self, req: &GrantCheck<'_>) -> GrantDecision {
        self.evaluate_check_with_limits(req).0
    }
    /// Returns the authoritative kind and, when registered, the fixed subscriber class of
    /// `principal`, from a single state read.
    fn principal_meta_of(
        &self,
        principal: &PrincipalId,
    ) -> (PrincipalKind, Option<SubscriberClass>);
}

impl GrantEvaluator for KernelGrantState {
    fn evaluate_check_with_limits(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        self.evaluate_with_limits(req)
    }
    fn principal_meta_of(
        &self,
        principal: &PrincipalId,
    ) -> (PrincipalKind, Option<SubscriberClass>) {
        self.principal_meta(principal)
    }
}

// ---------------------------------------------------------------------------
// Pure bus state fragments.
// ---------------------------------------------------------------------------

/// What the bus remembers about one dispatched event so causal children inherit provenance
/// and hop budget (Invariants 2 & 9, C4, M3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CausalityRecord {
    pub provenance: Provenance,
    pub remaining_hop_count: u8,
    pub trace_id: Uuid,
    pub pre_dispatch_visited_buses: Vec<BusId>,
    /// For a dispatched request: who sent it and who was handed it to answer, so a handler
    /// the host trusts can act for the sender (see [`caller_to_act_for`]).
    pub asked: Option<AskedOf>,
    /// Budget a principal's hop cap held back from this chain (see [`WithheldHops`]).
    pub withheld: Option<WithheldHops>,
}

/// Hop budget a principal's `max_hops` cap held back from a chain it started.
///
/// [`fit_first_hand_hop_budget`] lowers a first-hand request to its sender's cap, so the sender,
/// and the parts of the hub acting for it (decision 0008), set off at most that many further
/// hops. What the home does in answer is not the sender's doing: as soon as anyone else speaks
/// in the chain (a Thing reporting its new state, a routine running on its own trigger), the
/// budget held back is given back, so the chain reaches exactly as far as it would have for a
/// person, and never further. See decision 0009.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithheldHops {
    /// The principal whose cap held the budget back.
    pub by: PrincipalId,
    /// How many hops were held back.
    pub hops: u8,
}

/// What [`enforce_causality_and_provenance`] settled for an event's own causality record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CausalityOutcome {
    /// The `pre_dispatch_visited_buses` list to record for downstream causal children.
    pub pre_dispatch_visited: Vec<BusId>,
    /// Budget still held back from the chain by a sender's hop cap.
    pub withheld: Option<WithheldHops>,
}

/// Who sent a dispatched request, and who was handed it to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedOf {
    pub requester: PrincipalId,
    pub handlers: BTreeSet<PrincipalId>,
}

/// The one a request is sent for when `actor` sends it as a deputy (decision 0008).
///
/// A part of the hub that changes Things because someone asked it to (the routines engine
/// flipping a Thing, activating a scene or running a routine by hand) must do it with the
/// access of the one who asked, never with its own: otherwise a guest could flip what it may
/// not change directly, an assistant's change would lose its mark, and a member's change of a
/// Critical Thing would be approved as the engine's. So such a request is sent as the one who asked:
/// their grants, their rule for Critical Things, their rate limits, their mark, and their
/// approvals decide it.
///
/// It is allowed only when the host named `actor` ([`KernelGrantState::allow_acting_for_callers`])
/// and the request follows (`caused_by`) from a request the hub still remembers handing to
/// `actor` to answer. The deputy's own grants must allow it too (see [`deputy_permits`]), so
/// neither side gains anything by going through the other.
pub fn caller_to_act_for(
    acts_for_callers: bool,
    actor: &PrincipalId,
    event: &Event,
    parent: Option<&CausalityRecord>,
) -> Result<PrincipalId, CoreError> {
    if !acts_for_callers {
        return Err(CoreError::Denied(format!(
            "'{actor}' may not send a request for the one who asked it"
        )));
    }
    if event.causality.caused_by.is_none() {
        return Err(CoreError::Denied(
            "a request sent for the one who asked must follow from their request".to_string(),
        ));
    }
    let Some(asked) = parent.and_then(|record| record.asked.as_ref()) else {
        return Err(CoreError::Denied(
            "the request this follows from is not one the hub still remembers, so who asked \
             for it is not known"
                .to_string(),
        ));
    };
    if !asked.handlers.contains(actor) {
        return Err(CoreError::Denied(format!(
            "the request this follows from was not asked of '{actor}'"
        )));
    }
    Ok(asked.requester.clone())
}

/// Whether the deputy's own grants allow what it sends for the one who asked (decision 0008).
/// An `Ask` is not a refusal here: whether to ask a person is decided for the one who asked.
pub fn deputy_permits<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: RequestGrantInputs<'_>,
    event: &Event,
) -> Result<(), RejectionReason> {
    match decide_request_grant(grants, inputs, event).0 {
        GrantDecision::Deny(reason) => Err(RejectionReason::Denied {
            detail: reason.to_string(),
        }),
        GrantDecision::Allow { .. } | GrantDecision::Ask { .. } => Ok(()),
    }
}

/// Bounded in-memory causality/provenance ring.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelCausalityRing {
    order: VecDeque<EventId>,
    entries: HashMap<EventId, CausalityRecord>,
}

impl KernelCausalityRing {
    /// Records `record` for `id` unless `id` is already present.
    pub fn record(&mut self, id: EventId, record: CausalityRecord) {
        if self.entries.contains_key(&id) {
            return;
        }
        if self.order.len() >= MAX_CAUSALITY_CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(id);
        self.entries.insert(id, record);
    }

    /// Returns the record for `id`, if still cached.
    pub fn get(&self, id: EventId) -> Option<&CausalityRecord> {
        self.entries.get(&id)
    }

    /// Returns every cached record in insertion order, oldest first.
    ///
    /// Deterministic, unlike iterating the lookup map, so a replay can be compared
    /// projection by projection.
    pub fn records(&self) -> Vec<(EventId, &CausalityRecord)> {
        self.order
            .iter()
            .filter_map(|id| self.entries.get(id).map(|record| (*id, record)))
            .collect()
    }

    /// Returns the number of cached records.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Bounded in-memory ring of already-seen `correlation_id`s (H2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelCorrelationRing {
    order: VecDeque<CorrelationId>,
    seen: HashSet<CorrelationId>,
}

impl KernelCorrelationRing {
    pub(crate) fn contains(&self, id: CorrelationId) -> bool {
        self.seen.contains(&id)
    }

    pub(crate) fn preview(&self, event: &Event) -> Result<CorrelationId, CoreError> {
        let id = event.correlation_id().ok_or(CoreError::NotARequest)?;
        if self.contains(id) {
            return Err(duplicate_correlation_error(id));
        }
        Ok(id)
    }

    /// Returns `false` if `id` was already seen (duplicate correlation_id, H2).
    pub fn insert_unique(&mut self, id: CorrelationId) -> bool {
        if self.contains(id) {
            return false;
        }
        if self.order.len() >= MAX_SEEN_CORRELATIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.order.push_back(id);
        self.seen.insert(id);
        true
    }

    /// Returns the number of remembered correlation ids.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` if no correlation id is remembered.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

const NANOS_PER_MS: u64 = 1_000_000;

/// Rounds a remaining nanosecond budget up to whole milliseconds, never below 1.
fn ceil_ms(remaining_ns: u64) -> u64 {
    remaining_ns.div_ceil(NANOS_PER_MS).max(1)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct KernelRateBucket {
    timestamps: VecDeque<u64>,
    last_event: Option<u64>,
}

/// In-memory sliding-window rate limiter and cooldown tracker, one budget per
/// `(PrincipalId, RateLimit)`.
///
/// A rate limit is a budget of the principal whose grant carries it, not of the grant: every
/// grant of one principal with the same limit draws on the same budget. A role that allows
/// several kinds of change, each "at most 30 a minute", therefore allows 30 changes a minute in
/// all, whatever their kind. A grant with a different limit is a budget of its own, and every
/// budget that matches an action must have room for it. The grant id that comes with each limit
/// only says which grant it came from.
///
/// Pure: the caller supplies the current time in NANOSECONDS on its own monotonic scale, so
/// sub-millisecond windows and cooldowns keep their full resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRateLimiter {
    buckets: HashMap<(PrincipalId, RateLimit), KernelRateBucket>,
}

impl KernelRateLimiter {
    /// Atomically checks ALL matching `(owner_principal, grant_id, RateLimit)` buckets
    /// across the principal AND its ancestor chain before recording (M1, H1).
    ///
    /// If ANY matching grant's rate limit or cooldown is exceeded, no buckets are modified
    /// and the strictest `retry_after_ms` is returned.
    pub fn check_and_record_all(
        &mut self,
        limits: &[(PrincipalId, Uuid, RateLimit)],
        now_ns: u64,
    ) -> Result<(), u64> {
        self.remaining(limits, now_ns)?;
        // Phase 2: all passed -> prune and record `now_ns` in every matching bucket.
        for (index, (owner, _grant_id, limit)) in limits.iter().enumerate() {
            if limits[..index].iter().any(|(o, _, l)| o == owner && l == limit) {
                continue;
            }
            let window_ns = limit.window_ms.max(1).saturating_mul(NANOS_PER_MS);
            let entry = self.buckets.entry((owner.clone(), *limit)).or_default();
            while let Some(&front) = entry.timestamps.front() {
                if now_ns.saturating_sub(front) >= window_ns {
                    entry.timestamps.pop_front();
                } else {
                    break;
                }
            }
            entry.timestamps.push_back(now_ns);
            entry.last_event = Some(now_ns);
        }
        Ok(())
    }

    /// Check the tightest live budget without creating or pruning buckets.
    pub fn remaining(&self, limits: &[(PrincipalId, Uuid, RateLimit)], now_ns: u64) -> Result<Option<u32>, u64> {
        let mut remaining = None;
        if limits.is_empty() {
            return Ok(None);
        }

        // Phase 1: decide WITHOUT mutating anything — no bucket is created and no expired
        // timestamp is pruned until every limit has passed. A rejected check therefore leaves
        // the limiter byte-for-byte unchanged, so a rejected step stays atomic.
        let mut max_retry: Option<u64> = None;
        // One action is counted once per budget, however many of its grants share it.
        let mut seen: Vec<(&PrincipalId, &RateLimit)> = Vec::with_capacity(limits.len());
        for (owner, _grant_id, limit) in limits {
            if seen.contains(&(owner, limit)) {
                continue;
            }
            seen.push((owner, limit));
            let entry = self.buckets.get(&(owner.clone(), *limit));
            let window_ns = limit.window_ms.max(1).saturating_mul(NANOS_PER_MS);

            if let Some(cooldown_ms) = limit.cooldown_ms {
                if let Some(last) = entry.and_then(|e| e.last_event) {
                    let cooldown_ns = cooldown_ms.saturating_mul(NANOS_PER_MS);
                    let elapsed = now_ns.saturating_sub(last);
                    if elapsed < cooldown_ns {
                        let retry = ceil_ms(cooldown_ns.saturating_sub(elapsed));
                        max_retry = Some(max_retry.map_or(retry, |prev| prev.max(retry)));
                    }
                }
            }

            // Live entries are counted in place; expired ones are only pruned in phase 2.
            let live: Vec<u64> = entry.map_or_else(Vec::new, |e| {
                e.timestamps
                    .iter()
                    .copied()
                    .filter(|&ts| now_ns.saturating_sub(ts) < window_ns)
                    .collect()
            });

            let left = limit.max_events.saturating_sub(live.len() as u32);
            remaining = Some(remaining.map_or(left, |n: u32| n.min(left)));
            if live.len() >= limit.max_events as usize {
                let retry = live
                    .first()
                    .map(|&oldest| {
                        let elapsed = now_ns.saturating_sub(oldest);
                        ceil_ms(window_ns.saturating_sub(elapsed))
                    })
                    .unwrap_or_else(|| limit.window_ms.max(1));
                max_retry = Some(max_retry.map_or(retry, |prev| prev.max(retry)));
            }
        }

        if let Some(retry_after_ms) = max_retry {
            return Err(retry_after_ms);
        }

        Ok(remaining)
    }

    /// Returns the number of tracked buckets.
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
}

/// In-memory last-value map (Invariant 5), keyed by `ThingId` then `SchemaName`.
///
/// Values are shared behind `Arc`, so a retained emit and every fan-out copy reference one
/// immutable event. Ordered maps keep replay deterministic.
pub type RetainedMap = BTreeMap<ThingId, BTreeMap<SchemaName, Arc<Event>>>;

/// What a validated emit does to the retained map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedUpdate {
    /// Store `event` as the last value for its `(ThingId, SchemaName)` key.
    Store,
    /// Drop any value for the key (the Thing lost its last mount).
    Evict,
    /// Never cached: the schema is not retained (or is ephemeral), or the event is not a
    /// state `Fact` — see [`is_retained_state_event`].
    Skip,
}

/// The subscriber class a principal is evaluated under when it is not explicitly registered
/// (C5): `Standard`. One definition, shared by the shell and the core.
pub fn principal_subscriber_class(registered: Option<SubscriberClass>) -> SubscriberClass {
    registered.unwrap_or(SubscriberClass::Standard)
}

/// Counts the suspended `Ask`s belonging to `principal` (H5). One definition, shared by the
/// shell and the core.
pub fn count_pending_asks<'a, I>(asks: I, principal: &PrincipalId) -> usize
where
    I: IntoIterator<Item = &'a GrantAskPayload>,
{
    asks.into_iter().filter(|ask| &ask.principal == principal).count()
}

/// Counts the pending request waiters belonging to `principal` (H5). One definition, shared by
/// the shell and the core.
pub fn count_pending_requests<'a, I>(requesters: I, principal: &PrincipalId) -> usize
where
    I: IntoIterator<Item = &'a PrincipalId>,
{
    requesters.into_iter().filter(|r| *r == principal).count()
}

/// Whether `event` is an authorized response to the pending request `binding` (H2).
pub fn is_authorized_response(binding: &PendingRequestBinding, event: &Event) -> bool {
    check_response_binding(binding, event).is_ok()
}

/// The source path a mount/alias authorization is checked against (M4): the Thing's primary
/// path. One definition, shared by the shell and the core.
pub fn mount_source_path(record: &ThingRecord) -> &Path {
    &record.primary_path
}

/// The single definition of "this schema is cached as a last value" (Invariant 5): retained
/// and not ephemeral.
pub fn is_retained_schema(schema: &Schema) -> bool {
    schema.retained && !schema.ephemeral
}

/// Whether an event of `kind` on `schema` may become the cached last value for its
/// `(ThingId, SchemaName)` key.
///
/// Only a `Fact` is state. A correlated `Response` is a one-shot reply to a single requester,
/// and a `Request` is a command, so neither is an observation of the Thing's state — but both
/// may legitimately carry a retained schema name (an adapter is free to answer with its own
/// state schema).
///
/// Caching them is a lost update. A handler publishes its state `Fact` inside its own
/// critical section, but the SDK emits the correlated `Response` only *after* the handler
/// future has returned, from up to 64 handler tasks at once and therefore outside that
/// critical section. Both events then race for the same retained key and the last writer
/// wins, so a reply carrying an older value silently overwrites a newer state `Fact` and the
/// retained last value regresses. Retained replay would also hand that reply to later
/// subscribers as though it were state.
pub fn is_retained_state_event(schema: &Schema, kind: &EventKind) -> bool {
    matches!(kind, EventKind::Fact) && is_retained_schema(schema)
}

/// Decides the retained-map effect of an emit.
///
/// Invariant 1: state for a Thing that lost its last mount is never kept, so replaced
/// hardware can never leak stale state to a later subscriber, and the map never reports a
/// value older than one a live subscriber already received.
///
/// Invariant 5: only a `Fact` is ever stored — see [`is_retained_state_event`]. A `Request`,
/// `Response` or `Rejection` on a retained schema still evicts a key whose Thing lost its
/// last mount, but never becomes the cached last value.
pub fn decide_retained_update(
    schema: &Schema,
    kind: &EventKind,
    has_mounts: bool,
) -> RetainedUpdate {
    if !is_retained_schema(schema) {
        return RetainedUpdate::Skip;
    }
    if !has_mounts {
        return RetainedUpdate::Evict;
    }
    if is_retained_state_event(schema, kind) {
        RetainedUpdate::Store
    } else {
        RetainedUpdate::Skip
    }
}

/// Applies a [`RetainedUpdate`] to the retained map.
pub fn apply_retained_update(map: &mut RetainedMap, event: &Arc<Event>, update: RetainedUpdate) {
    match update {
        RetainedUpdate::Store => {
            map.entry(event.thing_id)
                .or_default()
                .insert(event.schema.clone(), Arc::clone(event));
        }
        RetainedUpdate::Evict => {
            if let Some(per_schema) = map.get_mut(&event.thing_id) {
                per_schema.remove(&event.schema);
                if per_schema.is_empty() {
                    map.remove(&event.thing_id);
                }
            }
        }
        RetainedUpdate::Skip => {}
    }
}

/// Drops every retained value belonging to `thing_id`.
pub fn retained_remove_thing(map: &mut RetainedMap, thing_id: ThingId) {
    map.remove(&thing_id);
}

/// Returns an owned snapshot of the retained value for `(thing_id, schema)`.
pub fn retained_get(map: &RetainedMap, thing_id: ThingId, schema: &SchemaName) -> Option<Event> {
    map.get(&thing_id)?.get(schema).map(|shared| (**shared).clone())
}

/// Returns every retained value, in deterministic `(ThingId, SchemaName)` order.
pub fn retained_values(map: &RetainedMap) -> Vec<Arc<Event>> {
    map.values()
        .flat_map(|per_schema| per_schema.values())
        .cloned()
        .collect()
}

/// Evicts retained state belonging to Things that no longer have any active mount,
/// re-checking liveness at eviction time in case the Thing was re-mounted meanwhile.
pub fn evict_stale_retained<P: PathLookup + ?Sized>(
    map: &mut RetainedMap,
    stale: &[(ThingId, SchemaName)],
    paths: &P,
) {
    for (thing_id, schema) in stale {
        if !paths.has_mounts(*thing_id) {
            if let Some(per_schema) = map.get_mut(thing_id) {
                per_schema.remove(schema);
                if per_schema.is_empty() {
                    map.remove(thing_id);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pure causality, provenance and taint decisions.
// ---------------------------------------------------------------------------

/// Inputs the bus gathers from its own state before a pure causality decision.
#[derive(Debug, Clone)]
pub struct CausalityInputs<'a> {
    pub bus_id: &'a BusId,
    /// Authoritative kind of the emitter (C4: never caller-supplied).
    pub emitter_kind: PrincipalKind,
    /// The cached record for `event.causality.caused_by`, if it is still known.
    pub parent: Option<CausalityRecord>,
}

/// Enforces C4 (authoritative origin from `PrincipalKind`, taint inherited from the causal
/// parent, unknown `caused_by` treated as tainted) and M3 (bus-derived `hop_count`,
/// `visited_buses` loop detection).
///
/// A chain whose budget a sender's hop cap held back gets it back when anyone but that sender
/// speaks in it ([`WithheldHops`]).
///
/// Returns the `pre_dispatch_visited_buses` list to record for downstream causal children, and
/// any budget still held back.
pub fn enforce_causality_and_provenance(
    inputs: CausalityInputs<'_>,
    event: &mut Event,
) -> Result<CausalityOutcome, CoreError> {
    let mut withheld = None;
    // C4: Stamp Origin strictly from the registered PrincipalKind.
    let stamped_origin = inputs.emitter_kind.origin();
    let mut prov = Provenance::from_origin(stamped_origin);
    // Taint belongs to an event and what it causes, never to the principal that read or
    // received it (decision 0007): nothing is inherited from earlier deliveries.
    // Allow callers to monotonically add taint flags, never strip them or forge Origin.
    prov.tainted_by_external |= event.provenance.tainted_by_external;
    prov.llm_derived |= event.provenance.llm_derived;

    let pre_dispatch_visited = if event.causality.caused_by.is_some() {
        if let Some(parent_rec) = inputs.parent.as_ref() {
            // C4: Merge known parent provenance monotonically.
            prov = prov.merge_parent(&parent_rec.provenance);

            // M3: Enforce bus-derived hop_count strictly from the parent's remaining budget,
            // plus what a sender's cap held back once someone else speaks (decision 0009).
            // Given back, the budget never exceeds what an uncapped chain would still hold.
            let (budget, given_back) = match &parent_rec.withheld {
                Some(held) if held.by != event.emitter => (
                    parent_rec
                        .remaining_hop_count
                        .saturating_add(held.hops)
                        .min(DEFAULT_HOP_COUNT),
                    held.hops,
                ),
                other => {
                    withheld = other.clone();
                    (parent_rec.remaining_hop_count, 0)
                }
            };
            if budget == 0 {
                return Err(CoreError::LoopDetected(
                    "causality hop_count exhausted from causal parent".to_string(),
                ));
            }
            if event.causality.hop_count == 0 {
                return Err(CoreError::LoopDetected(
                    "causality hop_count exhausted (reached 0)".to_string(),
                ));
            }
            // A sender copies its trigger's budget; what was held back is added to that.
            event.causality.hop_count = event
                .causality
                .hop_count
                .saturating_add(given_back)
                .min(budget);
            event.causality.trace_id = parent_rec.trace_id;

            // M3: Preserve remote visited_buses from the parent; detect federation loop-back.
            let mut merged_visited = parent_rec.pre_dispatch_visited_buses.clone();
            if let Some(pos) = event
                .causality
                .visited_buses
                .iter()
                .position(|b| b == inputs.bus_id)
            {
                // If ANY other bus appears AFTER self.bus_id, this event left this bus and
                // looped back via federation.
                if event.causality.visited_buses[pos + 1..]
                    .iter()
                    .any(|b| b != inputs.bus_id)
                {
                    return Err(CoreError::LoopDetected(format!(
                        "bus '{}' already present in federated visited_buses",
                        inputs.bus_id
                    )));
                }
            }
            for b in &event.causality.visited_buses {
                if b != inputs.bus_id && !merged_visited.contains(b) {
                    merged_visited.push(b.clone());
                }
            }
            event.causality.visited_buses = merged_visited.clone();
            merged_visited
        } else {
            // C4: Unknown or evicted caused_by defaults to tainted.
            prov.tainted_by_external = true;

            if event.causality.hop_count == 0 {
                return Err(CoreError::LoopDetected(
                    "causality hop_count exhausted (reached 0)".to_string(),
                ));
            }
            event.causality.hop_count = event.causality.hop_count.min(DEFAULT_HOP_COUNT);
            if event.causality.visited_buses.contains(inputs.bus_id) {
                return Err(CoreError::LoopDetected(format!(
                    "bus '{}' already present in visited_buses",
                    inputs.bus_id
                )));
            }
            event.causality.visited_buses.clone()
        }
    } else {
        if event.causality.hop_count == 0 {
            return Err(CoreError::LoopDetected(
                "causality hop_count exhausted (reached 0)".to_string(),
            ));
        }
        event.causality.hop_count = event.causality.hop_count.min(DEFAULT_HOP_COUNT);
        if event.causality.visited_buses.contains(inputs.bus_id) {
            return Err(CoreError::LoopDetected(format!(
                "bus '{}' already present in visited_buses",
                inputs.bus_id
            )));
        }
        event.causality.visited_buses.clone()
    };

    event.provenance = prov;
    Ok(CausalityOutcome {
        pre_dispatch_visited,
        withheld,
    })
}

/// Builds the provenance a principal's own actions start from (C4).
///
/// Only the principal's registered kind decides it: what the principal read or was answered
/// before never marks its later actions (decision 0007).
pub fn principal_base_provenance(kind: PrincipalKind) -> Provenance {
    Provenance::from_origin(kind.origin())
}

/// Returns the copy handed to subscribers: hop budget spent, this bus recorded as visited.
pub fn prepare_dispatched_copy(bus_id: &BusId, event: &Event) -> Event {
    let mut dispatched = event.clone();
    dispatched.causality.hop_count = dispatched.causality.hop_count.saturating_sub(1);
    if !dispatched.causality.visited_buses.contains(bus_id) {
        dispatched.causality.visited_buses.push(bus_id.clone());
    }
    dispatched
}

/// Whether the newly-mounted-Thing protection on a `SafetyClass::Critical` schema applies to
/// `action` by a principal (C1, H3).
///
/// The protection exists so that a broad grant written before a Critical Thing existed never
/// lets anyone read it, act on it or speak for it without a person deciding first: an
/// unpinned `Allow` becomes an `Ask`. It applies to every principal and every action, with one
/// exception the host opts into by name ([`KernelGrantState::allow_reading_new_critical`]): a
/// principal the host trusts to *read* every Thing, such as the hub's own routines engine,
/// may `Receive` a newly mounted Critical Thing under its grant (whose own `follow_new` still
/// applies). Acting on it (`Request`), speaking for it (`Emit`), `Mount`, `Approve` and
/// `RegisterSchema` keep the protection for everyone.
pub fn critical_protects(action: BusAction, safety: SafetyClass, reads_new_critical: bool) -> bool {
    safety == SafetyClass::Critical && !(action == BusAction::Receive && reads_new_critical)
}

// ---------------------------------------------------------------------------
// Pure delivery decisions.
// ---------------------------------------------------------------------------

/// Decides whether `principal` may receive `event` under its effective subscriber class.
pub fn decide_receive<E: GrantEvaluator + ?Sized>(
    grants: &E,
    principal: &PrincipalId,
    subscriber_class: SubscriberClass,
    event: &Event,
    now: DateTime<Utc>,
    schema: &Schema,
    thing_mounted_at: Option<DateTime<Utc>>,
) -> bool {
    let check = GrantCheck {
        principal,
        subscriber_class,
        action: BusAction::Receive,
        thing_id: event.thing_id,
        path: &event.path,
        schema: &event.schema,
        schema_ephemeral: schema.ephemeral,
        schema_safety: schema.safety,
        thing_mounted_at,
        provenance: event.provenance,
        hop_count: event.causality.hop_count,
        now,
    };
    matches!(grants.evaluate_check(&check), GrantDecision::Allow { .. })
}

/// The subscriber class delivery is actually evaluated under (C5): the principal's
/// registered class overrides the route's own when present.
pub fn effective_subscriber_class(
    route_class: SubscriberClass,
    registered_class: Option<SubscriberClass>,
) -> SubscriberClass {
    registered_class.unwrap_or(route_class)
}

/// Whether a route may act as an active request handler (M4).
///
/// The single definition of the predicate; [`crate::route::Route::is_request_handler`]
/// delegates here so the shell and the core can never drift.
pub fn route_is_request_handler(role: RouteRole, subscriber_class: SubscriberClass) -> bool {
    role == RouteRole::Handler && subscriber_class != SubscriberClass::Storage
}

/// Whether a route counts as an authorized handler for a request targeting a Thing owned by
/// `explicit_owner` (M4, H2).
pub fn route_handles_request(
    role: RouteRole,
    subscriber_class: SubscriberClass,
    subscriber: &PrincipalId,
    explicit_owner: Option<&PrincipalId>,
) -> bool {
    if !route_is_request_handler(role, subscriber_class) {
        return false;
    }
    match explicit_owner {
        Some(owner) => subscriber == owner,
        None => true,
    }
}

/// Borrowed view of one registered route, so pure fan-out decisions run over either the
/// bus's route table or the pure [`KernelState`] without cloning a `Route`.
///
/// Deliberately carries NO principal metadata: resolving a subscriber's kind and registered
/// class costs a grant-state read, so the fan-out decision resolves it only after the route
/// filter has already matched. A route that does not match costs exactly one filter test.
#[derive(Debug, Clone, Copy)]
pub struct RouteView<'a> {
    pub id: RouteId,
    pub subscriber: &'a PrincipalId,
    pub subscriber_class: SubscriberClass,
    pub filter: &'a RouteFilter,
    pub role: RouteRole,
}

/// Inputs for a pure fan-out decision over an already-snapshotted route list.
#[derive(Debug, Clone, Copy)]
pub struct FanoutInputs<'a> {
    pub event: &'a Event,
    pub now: DateTime<Utc>,
    pub schema: &'a Schema,
    pub thing_mounted_at: Option<DateTime<Utc>>,
}

/// One route the pure fan-out decision selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryDecision {
    subscriber_class: SubscriberClass,
    /// Index into the `routes` slice the decision was made over.
    pub route_index: usize,
    pub route_id: RouteId,
    /// Whether an accepted delivery counts as a request handler delivery (M4).
    pub counts_as_handler: bool,
}

fn system_status_path(path: &Path) -> bool {
    let path = path.as_str();
    path == "/system" || (path.starts_with("/system/") && path != "/system/bus")
}

/// Status explanations can include private endpoints. Project both live
/// and retained deliveries before the event leaves the hub, never altering
/// the original fact that an operator can inspect.
fn subscriber_event(mut event: Arc<Event>, class: SubscriberClass) -> Arc<Event> {
    if class == SubscriberClass::Agent && system_status_path(&event.path) {
        let payload = &mut Arc::make_mut(&mut event).payload;
        if let Some(fields) = payload.as_object_mut() {
            fields.retain(|key, _| matches!(key.as_str(), "id" | "name" | "state" | "since_ms" | "retry_at_ms"));
        } else {
            *payload = serde_json::Value::Null;
        }
    }
    event
}

impl DeliveryDecision {
    pub(crate) fn project(&self, event: &Arc<Event>) -> Arc<Event> {
        subscriber_event(Arc::clone(event), self.subscriber_class)
    }
}

fn for_each_candidate<'a, E, I, F>(
    grants: &E,
    routes: I,
    inputs: FanoutInputs<'_>,
    explicit_owner: Option<&PrincipalId>,
    mut on_delivery: F,
) where
    E: GrantEvaluator + ?Sized,
    I: IntoIterator<Item = RouteView<'a>>,
    F: FnMut(DeliveryDecision),
{
    // The route list is consumed lazily, so a hot fan-out never materializes a view buffer.
    for (route_index, route) in routes.into_iter().enumerate() {
        // Cheapest test first: a non-matching route never touches the grant state.
        if !route.filter.matches(inputs.event) {
            continue;
        }
        // The effective subscriber class (C5).
        let (kind, registered_class) = grants.principal_meta_of(route.subscriber);
        let effective_class =
            effective_subscriber_class(route.subscriber_class, registered_class);
        // A scoped routine reply is for its correlated waiter, never another
        // household member's stream. Observers still see activity facts.
        if inputs.event.path.as_str() == "/adapters/flow"
            && !matches!(inputs.event.kind, EventKind::Fact)
            && (effective_class == SubscriberClass::Agent
                || (kind == PrincipalKind::Human && route.subscriber != &inputs.event.emitter))
        {
            continue;
        }
        // To its registered owner a Thing is never newly mounted (as in `decide_emit`): the
        // owner hearing a request for its own Thing is the Thing being asked, which the
        // requester's own grant decision has already allowed. Without this a request to a
        // Critical Thing found no handler until the hub restarted. Its `Receive` grant must
        // still match, and Deny grants still apply.
        let thing_mounted_at = if explicit_owner == Some(route.subscriber) {
            Some(DateTime::<Utc>::MIN_UTC)
        } else {
            inputs.thing_mounted_at
        };
        if !decide_receive(
            grants,
            route.subscriber,
            effective_class,
            inputs.event,
            inputs.now,
            inputs.schema,
            thing_mounted_at,
        ) {
            continue;
        }
        on_delivery(DeliveryDecision {
            subscriber_class: effective_class,
            route_index,
            route_id: route.id,
            // The LIVE effective class decides, so a principal re-registered as `Storage`
            // after subscribing immediately stops counting as a request handler (M4).
            counts_as_handler: route_handles_request(
                route.role,
                effective_class,
                route.subscriber,
                explicit_owner,
            ),
        });
    }
}

/// Decides, for every route in `routes`, whether `event` may be delivered — and reports the
/// decision through `on_delivery` so the caller can perform the effect (the queue push)
/// without the decision logic living outside this module.
///
/// `routes` is any iterator of borrowed [`RouteView`]s in the caller's own route order;
/// [`DeliveryDecision::route_index`] indexes that same order. Grant evaluation and queue
/// pushes therefore never need a bus-level guard: the caller invokes this with no guard held.
pub fn for_each_delivery<'a, E, I, F>(
    grants: &E,
    routes: I,
    inputs: FanoutInputs<'_>,
    on_delivery: F,
) where
    E: GrantEvaluator + ?Sized,
    I: IntoIterator<Item = RouteView<'a>>,
    F: FnMut(DeliveryDecision),
{
    for_each_candidate(grants, routes, inputs, None, on_delivery);
}

/// Same as [`for_each_delivery`], additionally reporting which routes count as authorized
/// request handlers for a Thing owned by `explicit_owner` (M4, H2).
pub fn for_each_request_delivery<'a, E, I, F>(
    grants: &E,
    routes: I,
    inputs: FanoutInputs<'_>,
    explicit_owner: Option<&PrincipalId>,
    on_delivery: F,
) where
    E: GrantEvaluator + ?Sized,
    I: IntoIterator<Item = RouteView<'a>>,
    F: FnMut(DeliveryDecision),
{
    for_each_candidate(grants, routes, inputs, explicit_owner, on_delivery);
}

// ---------------------------------------------------------------------------
// Pure retained-replay (subscribe) decision.
// ---------------------------------------------------------------------------

/// Inputs for the retained snapshot a new subscription replays.
#[derive(Debug, Clone, Copy)]
pub struct RetainedReplayInputs<'a> {
    /// The route as normalized by [`normalize_route`].
    pub route: &'a Route,
    /// The live retained map, shared by the shell and the pure state.
    pub retained: &'a RetainedMap,
    pub now: DateTime<Utc>,
}

/// Normalizes a route at attach time (C5, M4): the principal's registered class overrides the
/// route's own, and a `Storage` subscriber is always a passive observer.
///
/// The single definition of subscribe-time normalization, used by both the shell and
/// [`step`].
pub fn normalize_route(mut route: Route, registered_class: Option<SubscriberClass>) -> Route {
    if let Some(fixed_class) = registered_class {
        route.subscriber_class = fixed_class;
    }
    if route.subscriber_class == SubscriberClass::Storage {
        route.role = RouteRole::Observer;
    }
    route
}

/// One retained value projected onto a live mount path and cleared for delivery.
#[derive(Debug, Clone, PartialEq)]
pub struct RetainedDelivery {
    pub event: Arc<Event>,
}

/// The complete pure outcome of a retained replay.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RetainedReplayPlan {
    /// Values to hand to the new route's queue, oldest first.
    pub deliveries: Vec<RetainedDelivery>,
    /// `(ThingId, SchemaName)` keys whose Thing has no live mount and may be evicted.
    pub stale: Vec<(ThingId, SchemaName)>,
}

/// Picks the live mount path of `thing_id` that `target` selects, preferring the Thing's
/// primary path over its aliases for deterministic replay.
pub fn preferred_live_path<P: PathLookup + ?Sized>(
    paths: &P,
    thing_id: ThingId,
    live_paths: &[Path],
    target: &GrantTarget,
) -> Option<Path> {
    let primary = paths.primary_path_of(thing_id);
    live_paths
        .iter()
        .filter(|candidate| Some(*candidate) == primary.as_ref())
        .chain(
            live_paths
                .iter()
                .filter(|candidate| Some(*candidate) != primary.as_ref()),
        )
        .find(|candidate| target.matches(thing_id, candidate))
        .cloned()
}

/// Decides which retained values a brand-new subscription replays.
///
/// - Retained state is replayed only for Things that still have a live mount, projected onto
///   that live mount path, so replaced or unmounted hardware never leaks stale state and a
///   renamed path keeps its retained replay (BUG-1, BUG-2).
/// - The route target is matched against the Thing's CURRENT mounts, never against the path
///   the value was originally emitted on.
/// - Replay order is fully deterministic: timestamp, then `ThingId`, then `SchemaName`.
pub fn decide_retained_replay<E, P, S>(
    grants: &E,
    paths: &P,
    schemas: &S,
    inputs: RetainedReplayInputs<'_>,
) -> RetainedReplayPlan
where
    E: GrantEvaluator + ?Sized,
    P: PathLookup + ?Sized,
    S: SchemaLookup + ?Sized,
{
    // The subscriber's fixed class (C5).
    let (_, registered_class) = grants.principal_meta_of(&inputs.route.subscriber);
    let effective_class =
        effective_subscriber_class(inputs.route.subscriber_class, registered_class);

    // Filter by the route's schema pattern BEFORE materializing anything, so a route that
    // does not match a retained value costs one pattern test and no reference-count bump.
    let mut ordered: Vec<&Arc<Event>> = inputs
        .retained
        .values()
        .flat_map(|per_schema| per_schema.values())
        .filter(|ev| inputs.route.filter.schema.matches(&ev.schema))
        .collect();
    ordered.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then_with(|| a.thing_id.cmp(&b.thing_id))
            .then_with(|| a.schema.cmp(&b.schema))
    });

    let mut plan = RetainedReplayPlan::default();
    let mut live_paths_cache: HashMap<ThingId, Vec<Path>> = HashMap::new();

    for ev in ordered {
        let live_paths = live_paths_cache
            .entry(ev.thing_id)
            .or_insert_with(|| paths.paths_for(ev.thing_id));
        if live_paths.is_empty() {
            // Thing was unmounted or its hardware replaced: never replay its stale state.
            plan.stale.push((ev.thing_id, ev.schema.clone()));
            continue;
        }
        let Some(live_path) =
            preferred_live_path(paths, ev.thing_id, live_paths, &inputs.route.filter.target)
        else {
            continue;
        };
        // Only the projected copy is materialized; the retained entry itself stays shared.
        let mut replayed = (**ev).clone();
        replayed.path = live_path;

        let Some(schema_desc) = schemas.schema_arc(&replayed.schema) else {
            continue;
        };
        let mounted_at = paths.mounted_at(replayed.thing_id, &replayed.path);
        if decide_receive(
            grants,
            &inputs.route.subscriber,
            effective_class,
            &replayed,
            inputs.now,
            &schema_desc,
            mounted_at,
        ) {
            plan.deliveries.push(RetainedDelivery {
                event: subscriber_event(Arc::new(replayed), effective_class),
            });
        }
    }

    plan
}

// ---------------------------------------------------------------------------
// Pure emit decision.
// ---------------------------------------------------------------------------

/// The pending request a `Response` event claims to answer.
///
/// Owned, so the caller can release its pending-table guard before running the decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRequestBinding {
    pub thing_id: ThingId,
    pub path: Path,
    pub allowed_responders: BTreeSet<PrincipalId>,
}

/// Why a `Response` does not answer the pending request it claims to (H2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseBindingViolation {
    /// `(thing_id, path)` does not match the pending request's target.
    TargetMismatch,
    /// The emitter is not an authorized owner/handler for this `correlation_id`.
    UnauthorizedResponder,
}

/// The single definition of the H2 response binding check, used by the emit decision, by the
/// waiter-resolution step and by [`step`].
pub fn check_response_binding(
    binding: &PendingRequestBinding,
    event: &Event,
) -> Result<(), ResponseBindingViolation> {
    if event.thing_id != binding.thing_id || event.path != binding.path {
        return Err(ResponseBindingViolation::TargetMismatch);
    }
    if !binding.allowed_responders.contains(&event.emitter) {
        return Err(ResponseBindingViolation::UnauthorizedResponder);
    }
    Ok(())
}

/// Everything the bus resolves from its own state before an emit can be decided.
#[derive(Debug, Clone)]
pub struct EmitInputs<'a> {
    pub bus_id: &'a BusId,
    /// Registered descriptor for `event.schema`, if any.
    pub schema: Option<Arc<Schema>>,
    /// Authoritative `paths.resolve(&event.path)`, if mounted.
    pub resolved_thing_id: Option<ThingId>,
    pub emitter_kind: PrincipalKind,
    pub emitter_class: SubscriberClass,
    /// Cached record for `event.causality.caused_by`, if still known.
    pub parent: Option<CausalityRecord>,
    /// The pending request this event answers, looked up by its `correlation_id`.
    pub pending_request: Option<PendingRequestBinding>,
    pub thing_mounted_at: Option<DateTime<Utc>>,
    /// The registered owner of `event.thing_id`, if the Thing declares one.
    ///
    /// `None` means the Thing is unowned, so an `Emit` grant alone still authorizes a fact.
    pub thing_owner: Option<&'a PrincipalId>,
    pub now: DateTime<Utc>,
}

/// A fully validated emit, ready for the caller to apply.
#[derive(Debug, Clone, PartialEq)]
pub struct EmitDecision {
    /// The event with bus-enforced causality and provenance applied.
    pub event: Event,
    pub schema: Arc<Schema>,
    /// What to record in the causality ring for downstream causal children.
    pub causality_record: CausalityRecord,
    /// Rate-limit buckets to enforce atomically before committing (M1, H1).
    pub rate_limits: Vec<(PrincipalId, Uuid, RateLimit)>,
}

impl EmitDecision {
    /// Only the root report of the registered local owner can start a lease.
    pub(crate) fn attest_physical_control(&mut self, kind: PrincipalKind, owner: Option<&PrincipalId>) -> Result<(), CoreError> {
        if kind != PrincipalKind::Adapter || owner != Some(&self.event.emitter)
            || !matches!(self.event.kind, EventKind::Fact) || self.event.causality.caused_by.is_some()
            || self.event.provenance.llm_derived || self.event.provenance.tainted_by_external {
            return Err(CoreError::Denied("only a local owner can report physical control".into()));
        }
        self.event.provenance.origin = Origin::PhysicalControl;
        self.causality_record.provenance = self.event.provenance;
        Ok(())
    }
}

/// The stateless half of emit validation: everything that can be rejected without reading any
/// state. Lets a caller reject a forged `Rejection` or a reserved schema before it takes a
/// single guard.
pub fn precheck_emit(event: &Event) -> Result<(), CoreError> {
    // H2: Only the bus may emit synthetic Rejection events.
    if matches!(event.kind, EventKind::Rejection { .. }) {
        return Err(CoreError::Denied(
            "only the bus may emit EventKind::Rejection".to_string(),
        ));
    }
    // H-1a: a `Request` may never travel through the emit path. A Request is a correlated
    // command that has to be routed to a handler, registered as a pending waiter and bounded by
    // its deadline — all of which lives in `EventBus::request` / `Kernel::request`. Emitting one
    // would fan it out like a fact, so it is refused here, before any state is read.
    if matches!(event.kind, EventKind::Request { .. }) {
        return Err(CoreError::Denied(
            "a Request must be submitted through request(), never emit()".to_string(),
        ));
    }
    // C3: Reserve `grant.*` and `request.rejected@1` strictly for the bus.
    if event.schema.is_reserved_bus_schema() {
        return Err(CoreError::Denied(format!(
            "schema '{}' is reserved strictly for the bus",
            event.schema
        )));
    }
    Ok(())
}

/// Validates and authorizes an emit, enforcing:
/// - C1: authoritative `paths.resolve(&event.path)` (rejects unknown paths / forged `thing_id`)
/// - C3 / H2: non-bus `Rejection` events and reserved `grant.*` / `request.rejected@1` schemas
/// - C4 / M3: bus-stamped origin, taint from the causal parent, hop budget & federation loop detection
/// - C5: registered schemas only
/// - H2: a `Response` is accepted only from the authorized thing/path owner
/// - H-1a: an `EventKind::Request` is refused outright — a Request must go through
///   `EventBus::request` / `Kernel::request`, never `emit`
/// - Invariant 1 (owner-fact rule): on a Thing that declares an owner, a `Fact` may only be
///   emitted by that owner — a broad `Emit` grant never lets another principal forge retained
///   state on an owned Thing. The same rule covers a `Response` on an owned Thing, solicited or
///   not (H-1b). A `Request` to an owned Thing stays governed by request routing and grants.
/// - Invariant 3 / M1: the emit grant decision plus every matching rate-limit bucket
pub fn decide_emit<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: EmitInputs<'_>,
    mut event: Event,
) -> Result<EmitDecision, CoreError> {
    precheck_emit(&event)?;

    // C5: Reject unregistered schemas.
    let schema_desc = inputs
        .schema
        .ok_or_else(|| CoreError::SchemaNotFound(event.schema.to_string()))?;

    // C1: Resolve the path authoritatively and reject unknown paths or spoofed ThingIds.
    let resolved_id = inputs
        .resolved_thing_id
        .ok_or_else(|| CoreError::PathNotFound(event.path.to_string()))?;
    if event.thing_id != resolved_id {
        return Err(CoreError::Denied(format!(
            "thing_id mismatch for path '{}': event carries {}, path resolves to {}",
            event.path, event.thing_id, resolved_id
        )));
    }

    // Invariant 1 (owner-fact rule): a `Fact` on a Thing that declares an owner may only come
    // from that owner. This runs BEFORE grant evaluation, so no `Emit` grant — however broad —
    // lets a non-owner replace the retained state of an owned Thing. A `Request` to an owned
    // Thing stays governed by request routing and grants, and an unowned Thing keeps relying on
    // its `Emit` grant alone.
    if matches!(event.kind, EventKind::Fact) {
        if let Some(owner) = inputs.thing_owner {
            if &event.emitter != owner {
                return Err(CoreError::Denied(format!(
                    "principal '{}' cannot emit facts on thing {} ('{}') owned by '{}'",
                    event.emitter, event.thing_id, event.path, owner
                )));
            }
        }
    }

    // C4 & M3: Bus-enforced provenance and causality.
    let CausalityOutcome {
        pre_dispatch_visited,
        withheld,
    } = enforce_causality_and_provenance(
        CausalityInputs {
            bus_id: inputs.bus_id,
            emitter_kind: inputs.emitter_kind,
            parent: inputs.parent,
        },
        &mut event,
    )?;

    // H-1b (owner-response rule): on a Thing that declares an owner, a `Response` may only come
    // from that owner — whether or not a pending request exists for this `correlation_id`. An
    // unsolicited Response from a non-owner would otherwise be an unauthenticated write against
    // an owned Thing that no grant, however broad, is allowed to make.
    if let EventKind::Response { correlation_id } = event.kind {
        if let Some(owner) = inputs.thing_owner {
            if &event.emitter != owner {
                return Err(CoreError::Denied(format!(
                    "principal '{}' cannot emit a response on thing {} ('{}') owned by '{}' \
                     (correlation_id {correlation_id})",
                    event.emitter, event.thing_id, event.path, owner
                )));
            }
        }
    }

    // H2: If this is a Response to an active request, verify owner & target BEFORE committing.
    if let EventKind::Response { correlation_id } = event.kind {
        if let Some(waiter) = inputs.pending_request.as_ref() {
            match check_response_binding(waiter, &event) {
                Ok(()) => {}
                Err(ResponseBindingViolation::TargetMismatch) => {
                    return Err(CoreError::Denied(format!(
                        "response target ({}, '{}') does not match pending request ({}, '{}')",
                        event.thing_id, event.path, waiter.thing_id, waiter.path
                    )));
                }
                Err(ResponseBindingViolation::UnauthorizedResponder) => {
                    return Err(CoreError::Denied(format!(
                        "principal '{}' is not an authorized owner/handler for correlation_id {correlation_id}",
                        event.emitter
                    )));
                }
            }
        }
    }

    // The registered owner reporting on a Thing it mounted (its state, or its answer to a
    // request that already reached it) is the Thing speaking, not anyone acting on it or
    // speaking for it: the owner-fact and owner-response rules above refuse every other
    // emitter. To its owner a Thing is never "newly mounted": without this an owner could
    // never publish the first state of its own new Critical Thing, because an emit cannot wait
    // on an approval. Its `Emit` grant must still match, and Deny grants, tainted provenance
    // and hop limits still apply.
    let owner_reports_its_own_thing =
        matches!(event.kind, EventKind::Fact | EventKind::Response { .. })
            && inputs.thing_owner == Some(&event.emitter);
    let check = GrantCheck {
        principal: &event.emitter,
        subscriber_class: inputs.emitter_class,
        action: BusAction::Emit,
        thing_id: event.thing_id,
        path: &event.path,
        schema: &event.schema,
        schema_ephemeral: schema_desc.ephemeral,
        schema_safety: schema_desc.safety,
        thing_mounted_at: if owner_reports_its_own_thing {
            Some(DateTime::<Utc>::MIN_UTC)
        } else {
            inputs.thing_mounted_at
        },
        provenance: event.provenance,
        hop_count: event.causality.hop_count,
        now: inputs.now,
    };

    let (decision, rate_limits) = grants.evaluate_check_with_limits(&check);
    match decision {
        GrantDecision::Allow { .. } => {}
        GrantDecision::Ask { reason, .. } => {
            return Err(CoreError::Denied(format!(
                "emit cannot suspend for Ask: {reason}"
            )));
        }
        GrantDecision::Deny(reason) => {
            return Err(CoreError::Denied(reason.to_string()));
        }
    }

    let causality_record = CausalityRecord {
        provenance: event.provenance,
        remaining_hop_count: event.causality.hop_count.saturating_sub(1),
        trace_id: event.causality.trace_id,
        pre_dispatch_visited_buses: pre_dispatch_visited,
        asked: None,
        withheld,
    };

    Ok(EmitDecision {
        event,
        schema: schema_desc,
        causality_record,
        rate_limits,
    })
}

/// Decides whether a resolved request waiter may receive `event`, or the synthetic
/// rejection reason to hand it instead (C5).
pub fn decide_response_delivery<E: GrantEvaluator + ?Sized>(
    grants: &E,
    requester: &PrincipalId,
    requester_class: SubscriberClass,
    event: &Event,
    now: DateTime<Utc>,
    schema: &Schema,
    thing_mounted_at: Option<DateTime<Utc>>,
) -> Result<(), RejectionReason> {
    if decide_receive(
        grants,
        requester,
        requester_class,
        event,
        now,
        schema,
        thing_mounted_at,
    ) {
        Ok(())
    } else {
        Err(RejectionReason::Denied {
            detail: format!(
                "requester '{requester}' is not permitted to receive response schema '{}'",
                event.schema
            ),
        })
    }
}

// ---------------------------------------------------------------------------
// Pure request decisions.
// ---------------------------------------------------------------------------

/// Clamps a caller-supplied request deadline (H5: no arithmetic overflow on `u64::MAX`).
pub fn clamp_request_deadline_ms(raw_deadline_ms: u64) -> u64 {
    raw_deadline_ms.clamp(1, MAX_REQUEST_DEADLINE_MS)
}

/// Computes the `expires_at` binding of a suspended `Ask` (H5: checked arithmetic).
///
/// Clamps internally, so an unclamped caller can neither overflow nor wrap the deadline into
/// the past.
pub fn ask_expires_at(now: DateTime<Utc>, deadline_ms: u64) -> DateTime<Utc> {
    let clamped = clamp_request_deadline_ms(deadline_ms);
    let millis = i64::try_from(clamped).unwrap_or(i64::MAX);
    now.checked_add_signed(Duration::milliseconds(millis))
        .unwrap_or(now)
}

/// Validates the shape of a request before any state is touched: it must be a `Request`,
/// its deadline is clamped, its schema must be registered and non-reserved, and its path
/// must authoritatively resolve to the `ThingId` it carries.
pub fn validate_request_shape(
    event: &mut Event,
    schema: Option<Arc<Schema>>,
    resolved_thing_id: Option<ThingId>,
) -> Result<Arc<Schema>, CoreError> {
    let (correlation_id, raw_deadline_ms) = match event.kind {
        EventKind::Request {
            correlation_id,
            deadline_ms,
        } => (correlation_id, deadline_ms),
        _ => return Err(CoreError::NotARequest),
    };

    // H5: Clamp deadline_ms and use checked arithmetic (zero panics on u64::MAX).
    event.kind = EventKind::Request {
        correlation_id,
        deadline_ms: clamp_request_deadline_ms(raw_deadline_ms),
    };

    // C3: Reserve bus schemas strictly for the bus.
    if event.schema.is_reserved_bus_schema() {
        return Err(CoreError::Denied(format!(
            "schema '{}' is reserved strictly for the bus",
            event.schema
        )));
    }

    // C5: Reject unregistered schemas.
    let schema_desc =
        schema.ok_or_else(|| CoreError::SchemaNotFound(event.schema.to_string()))?;

    // C1: Resolve the path authoritatively and reject unknown paths or spoofed ThingIds.
    let resolved_id =
        resolved_thing_id.ok_or_else(|| CoreError::PathNotFound(event.path.to_string()))?;
    if event.thing_id != resolved_id {
        return Err(CoreError::Denied(format!(
            "thing_id mismatch for path '{}': request carries {}, path resolves to {}",
            event.path, event.thing_id, resolved_id
        )));
    }

    Ok(schema_desc)
}

/// What a request that asks for a change already waiting for approval is told: the change is
/// held once, and only a person's answer to that one approval can release it.
pub const ALREADY_WAITING_FOR_APPROVAL: &str = "the same change is already waiting for approval";

/// Whether `ask` asks for exactly a change already waiting for approval: the same requester,
/// Thing, schema and payload. Asking again never raises a second approval for it.
pub fn same_change_waiting<'a, I>(waiting: I, ask: &GrantAskPayload) -> bool
where
    I: IntoIterator<Item = &'a GrantAskPayload>,
{
    waiting.into_iter().any(|held| {
        held.principal == ask.principal
            && held.thing_id == ask.thing_id
            && held.schema == ask.schema
            && held.payload_hash == ask.payload_hash
    })
}

/// A duplicate takes precedence over the quota even when the queue is full.
pub(crate) fn pending_ask_load<'a>(
    waiting: impl Iterator<Item = &'a GrantAskPayload> + Clone,
    candidate: &GrantAskPayload,
) -> Result<usize, CoreError> {
    if same_change_waiting(waiting.clone(), candidate) {
        return Err(CoreError::Denied(ALREADY_WAITING_FOR_APPROVAL.into()));
    }
    Ok(count_pending_asks(waiting, &candidate.principal))
}

/// Finish both previews against the caller's live routes and pending entries.
/// Only the bus has queue backpressure. Neither preview reserves a slot.
pub(crate) fn finish_preview(
    mut plan: ActuationPlan,
    event: &Event,
    correlation: CorrelationId,
    now: DateTime<Utc>,
    claimed: bool,
    can_dispatch: impl FnOnce() -> Result<bool, CoreError>,
    can_ask: impl FnOnce(&GrantAskPayload) -> Result<(), CoreError>,
) -> Result<ActuationPlan, CoreError> {
    match plan.gate {
        ActionGate::Refuse { .. } => {}
        ActionGate::Allow if claimed && can_dispatch()? => {}
        ActionGate::Ask { ttl_ms, explicit } if claimed => {
            can_ask(&build_ask_payload(Uuid::nil(), event, correlation, now, ttl_ms, "", explicit))?;
        }
        _ => plan.gate = ActionGate::Refuse { refusal: PolicyRefusal::NoRoute },
    }
    Ok(plan)
}

/// Builds the `grant.ask@1` payload binding an approval to the exact request (C3, BUG-4).
pub fn build_ask_payload(
    approval_id: Uuid,
    event: &Event,
    correlation_id: CorrelationId,
    now: DateTime<Utc>,
    deadline_ms: u64,
    reason: &str,
    explicit: bool,
) -> GrantAskPayload {
    GrantAskPayload {
        approval_id,
        correlation_id,
        payload_hash: compute_request_payload_hash(event.thing_id, &event.schema, &event.payload),
        expires_at: ask_expires_at(now, deadline_ms),
        principal: event.emitter.clone(),
        thing_id: event.thing_id,
        path: event.path.clone(),
        schema: event.schema.clone(),
        request_event_id: event.id,
        explicit,
        reason: reason.to_string(),
    }
}

/// Inputs for the pure `BusAction::Request` grant decision.
#[derive(Debug, Clone, Copy)]
pub struct RequestGrantInputs<'a> {
    pub emitter_class: SubscriberClass,
    /// Registered descriptor of the request's schema.
    pub schema: &'a Schema,
    pub thing_mounted_at: Option<DateTime<Utc>>,
    pub now: DateTime<Utc>,
}

/// Evaluates `BusAction::Request` for `event` and returns the decision together with every
/// matching rate-limit bucket across the principal and its ancestors (M1, H1).
///
/// Shared by the initial request evaluation and the post-approval re-check (M5), so both can
/// never drift apart.
pub fn decide_request_grant<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: RequestGrantInputs<'_>,
    event: &Event,
) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
    let check = GrantCheck {
        principal: &event.emitter,
        subscriber_class: inputs.emitter_class,
        action: BusAction::Request,
        thing_id: event.thing_id,
        path: &event.path,
        schema: &event.schema,
        schema_ephemeral: inputs.schema.ephemeral,
        schema_safety: inputs.schema.safety,
        thing_mounted_at: inputs.thing_mounted_at,
        provenance: event.provenance,
        hop_count: event.causality.hop_count,
        now: inputs.now,
    };
    grants.evaluate_check_with_limits(&check)
}

/// Fits a first-hand request's hop budget to the tightest `max_hops` its grants allow.
///
/// `hop_count` is a remaining budget: a request starts with [`DEFAULT_HOP_COUNT`] and every
/// dispatch spends one. A grant's `max_hops` caps how much budget an event it governs may still
/// carry, so an action under it can set off at most that many further hops (an assistant's
/// request may ripple through a routine or two, never through a long chain). A request nothing
/// on the bus caused, that has crossed no bus and still holds the full default budget, never
/// chose that budget: its sender simply named none. Refusing it would refuse every first-hand
/// request under a capped grant; instead it is sent with the largest budget the grants allow.
/// A request that is part of a chain keeps the budget the chain left it, and the cap still
/// refuses it when that is too much, exactly as before.
///
/// Returns the budget held back, so the chain gets it back once anyone but the sender speaks
/// in it ([`WithheldHops`], decision 0009).
pub fn fit_first_hand_hop_budget<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: RequestGrantInputs<'_>,
    event: &mut Event,
) -> Option<WithheldHops> {
    if event.causality.caused_by.is_some()
        || !event.causality.visited_buses.is_empty()
        || event.causality.hop_count != DEFAULT_HOP_COUNT
    {
        return None;
    }
    // Each round lowers the budget strictly, so this ends within `DEFAULT_HOP_COUNT` rounds.
    loop {
        match decide_request_grant(grants, inputs, event).0 {
            GrantDecision::Deny(DenyReason::MaxHopsExceeded { max_hops, .. })
                if max_hops > 0 && max_hops < event.causality.hop_count =>
            {
                event.causality.hop_count = max_hops;
            }
            _ => break,
        }
    }
    let hops = DEFAULT_HOP_COUNT - event.causality.hop_count;
    (hops > 0).then(|| WithheldHops {
        by: event.emitter.clone(),
        hops,
    })
}

/// The rejection for a duplicate `correlation_id` (H2). One definition, so the shell and
/// [`step`] can never report it differently.
pub fn duplicate_correlation_error(correlation_id: CorrelationId) -> CoreError {
    CoreError::Denied(format!("duplicate correlation_id {correlation_id}"))
}

/// The error an emit returns when a matching rate-limit bucket is exhausted (M1, H1).
pub fn rate_limited_error(retry_after_ms: u64) -> CoreError {
    CoreError::RateLimited { retry_after_ms }
}

/// The synthetic rejection a request receives when a matching rate-limit bucket is
/// exhausted (M1, H1).
pub fn rate_limited_rejection(retry_after_ms: u64) -> RejectionReason {
    RejectionReason::RateLimited { retry_after_ms }
}

/// The payload of the audit event for an approval decision: the answer itself, who asked
/// for the change (`requested_by`) and who answered it (`approved_by`), so the home's activity
/// says who allowed or denied what.
pub fn approval_audit_payload(
    approval: &GrantApprovalPayload,
    requested_by: &PrincipalId,
    approver: &PrincipalId,
) -> serde_json::Value {
    let mut payload = serde_json::to_value(approval).unwrap_or_default();
    if let Some(object) = payload.as_object_mut() {
        object.insert("requested_by".to_string(), serde_json::json!(requested_by));
        object.insert("approved_by".to_string(), serde_json::json!(approver));
    }
    payload
}

/// The reserved audit schema for an approval decision (C3).
pub fn approval_audit_schema(approved: bool) -> SchemaName {
    if approved {
        SchemaName::grant_approved()
    } else {
        SchemaName::grant_denied()
    }
}

/// The denial detail an approver's `reason` resolves to, or `None` when the approval is a
/// grant. One definition, shared by the shell and [`step`].
pub fn approval_denial_detail(approval: &GrantApprovalPayload) -> Option<String> {
    if approval.approved {
        None
    } else {
        Some(
            approval
                .reason
                .clone()
                .unwrap_or_else(|| "denied by approver".to_string()),
        )
    }
}

/// Inputs for the post-approval re-check of a suspended request (M5).
#[derive(Debug, Clone, Copy)]
pub struct AskRecheckInputs<'a> {
    /// The emitter's subscriber class, re-read AFTER the wait.
    pub emitter_class: SubscriberClass,
    pub schema: &'a Schema,
    pub thing_mounted_at: Option<DateTime<Utc>>,
    /// Whether `paths.resolve(&event.path)` still yields `event.thing_id`.
    pub path_still_bound: bool,
    pub now: DateTime<Utc>,
}

/// The single definition of the M5 post-approval re-check: re-verify the path binding AND
/// re-evaluate grants, returning the rate-limit buckets to enforce on the resumed dispatch or
/// the synthetic rejection the requester must receive.
pub fn recheck_ask<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: AskRecheckInputs<'_>,
    event: &Event,
) -> Result<Vec<(PrincipalId, Uuid, RateLimit)>, RejectionReason> {
    if !inputs.path_still_bound {
        return Err(RejectionReason::Denied {
            detail: "target thing changed or unmounted during Ask wait".to_string(),
        });
    }
    let (decision, rate_limits) = decide_request_grant(
        grants,
        RequestGrantInputs {
            emitter_class: inputs.emitter_class,
            schema: inputs.schema,
            thing_mounted_at: inputs.thing_mounted_at,
            now: inputs.now,
        },
        event,
    );
    match decision {
        GrantDecision::Deny(reason) => Err(RejectionReason::Denied {
            detail: format!("grant revoked or denied during Ask wait: {reason}"),
        }),
        GrantDecision::Allow { .. } | GrantDecision::Ask { .. } => Ok(rate_limits),
    }
}

/// Collects the authorized handler principals of a request fan-out (M4, H2).
///
/// Takes `(subscriber, counts_as_handler)` pairs so the shell can build it from its own
/// queue outcomes while the decision itself stays in the core.
pub fn collect_handler_responders<'a, I>(deliveries: I) -> BTreeSet<PrincipalId>
where
    I: IntoIterator<Item = (&'a PrincipalId, bool)>,
{
    deliveries
        .into_iter()
        .filter(|(_, counts_as_handler)| *counts_as_handler)
        .map(|(subscriber, _)| subscriber.clone())
        .collect()
}

/// Enforces the per-principal pending request cap (H5).
pub fn check_pending_request_cap(
    active_for_principal: usize,
    principal: &PrincipalId,
) -> Result<(), CoreError> {
    if active_for_principal >= MAX_PENDING_REQUESTS_PER_PRINCIPAL {
        return Err(CoreError::ResourceExhausted(format!(
            "principal '{principal}' exceeded max pending requests ({MAX_PENDING_REQUESTS_PER_PRINCIPAL})"
        )));
    }
    Ok(())
}

/// Enforces the per-principal suspended `Ask` cap (H5).
pub fn check_pending_ask_cap(
    active_for_principal: usize,
    principal: &PrincipalId,
) -> Result<(), CoreError> {
    if active_for_principal >= MAX_PENDING_ASKS_PER_PRINCIPAL {
        return Err(CoreError::ResourceExhausted(format!(
            "principal '{principal}' exceeded max pending asks ({MAX_PENDING_ASKS_PER_PRINCIPAL})"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure approval decisions.
// ---------------------------------------------------------------------------

/// Everything the bus resolves before an approval can be decided.
#[derive(Debug, Clone)]
pub struct ApprovalInputs<'a> {
    pub approver: &'a PrincipalId,
    pub approver_kind: PrincipalKind,
    pub approver_role: Option<crate::household::PrincipalRole>,
    pub approver_class: SubscriberClass,
    /// The `caused_by` parent the approval claims, if any.
    pub caused_by: Option<EventId>,
    /// Cached record for `caused_by`, if still known.
    pub parent: Option<CausalityRecord>,
    /// Snapshot of the pending `Ask` being answered, if it exists.
    pub ask: Option<&'a GrantAskPayload>,
    /// Registered descriptor for the suspended request's schema, if any.
    pub schema: Option<&'a Schema>,
    pub thing_mounted_at: Option<DateTime<Utc>>,
    pub now: DateTime<Utc>,
}

/// Authorizes an approver against a suspended `Ask` (C3, C4).
///
/// Enforces:
/// - the approver is registered as [`PrincipalKind::Human`]
/// - the approval is not LLM-derived or externally tainted (unknown `caused_by` counts as tainted)
/// - the approver is not the requester (no self-approval)
/// - the approver holds an explicit [`BusAction::Approve`] grant on the target
///
/// On success the caller must still verify the exact binding with
/// [`verify_approval_binding`] and consume the pending entry single-use.
pub fn authorize_approval<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: ApprovalInputs<'_>,
    approval: &GrantApprovalPayload,
) -> Result<(), CoreError> {
    // C3: Approver must be registered as PrincipalKind::Human.
    if inputs.approver_kind != PrincipalKind::Human {
        return Err(CoreError::Denied(format!(
            "principal '{}' is registered as {:?}, not Human; cannot approve Ask requests",
            inputs.approver, inputs.approver_kind
        )));
    }

    // C3 & C4: Compute authoritative approval provenance and reject LLM/external taint.
    let mut prov = Provenance::from_origin(inputs.approver_kind.origin());
    if inputs.caused_by.is_some() {
        if let Some(parent_rec) = inputs.parent.as_ref() {
            prov = prov.merge_parent(&parent_rec.provenance);
        } else {
            // Unknown or evicted caused_by defaults to tainted (C4).
            prov.tainted_by_external = true;
        }
    }
    if prov.origin != Origin::Human || prov.llm_derived || prov.tainted_by_external {
        return Err(CoreError::Denied(
            "LLM-derived or externally tainted approvals are forbidden".to_string(),
        ));
    }

    let ask_snapshot = inputs
        .ask
        .ok_or(CoreError::ApprovalNotFound(approval.approval_id))?;

    if ask_snapshot.explicit && !inputs.approver.is_root()
        && inputs.approver_role != Some(crate::household::PrincipalRole::Admin)
    {
        return Err(CoreError::Denied("Only a household administrator can decide this request.".into()));
    }

    // C3: Approver MUST NOT equal the requester.
    if inputs.approver == &ask_snapshot.principal {
        return Err(CoreError::Denied(format!(
            "principal '{}' cannot approve its own Ask request",
            inputs.approver
        )));
    }

    // C3: Approver MUST hold an explicit BusAction::Approve grant on the target.
    let schema_desc = inputs
        .schema
        .ok_or_else(|| CoreError::SchemaNotFound(ask_snapshot.schema.to_string()))?;
    let approve_check = GrantCheck {
        principal: inputs.approver,
        subscriber_class: inputs.approver_class,
        action: BusAction::Approve,
        thing_id: ask_snapshot.thing_id,
        path: &ask_snapshot.path,
        schema: &ask_snapshot.schema,
        schema_ephemeral: schema_desc.ephemeral,
        schema_safety: schema_desc.safety,
        thing_mounted_at: inputs.thing_mounted_at,
        provenance: prov,
        hop_count: 1,
        now: inputs.now,
    };
    if !matches!(
        grants.evaluate_check(&approve_check),
        GrantDecision::Allow { .. }
    ) {
        return Err(CoreError::Denied(format!(
            "principal '{}' lacks Approve grant for '{}' ({})",
            inputs.approver, ask_snapshot.path, ask_snapshot.schema
        )));
    }

    Ok(())
}

/// A rejected approval binding, plus whether the pending `Ask` must be consumed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalBindingError {
    pub error: CoreError,
    /// `true` when the pending entry must be dropped (expired approval, single-use).
    pub consume_pending: bool,
}

/// Verifies the exact `(approval_id, correlation_id, payload_hash, expires_at)` binding of an
/// approval against the pending `Ask` (C3, BUG-4).
///
/// An expired approval is rejected AND consumes the pending entry, so a stale approval can
/// never be retried.
pub fn verify_approval_binding(
    ask: &GrantAskPayload,
    approval: &GrantApprovalPayload,
    now: DateTime<Utc>,
) -> Result<(), ApprovalBindingError> {
    if approval.correlation_id != ask.correlation_id {
        return Err(ApprovalBindingError {
            error: CoreError::InvalidApproval {
                approval_id: approval.approval_id,
                reason: format!(
                    "correlation_id mismatch: expected {}, got {}",
                    ask.correlation_id, approval.correlation_id
                ),
            },
            consume_pending: false,
        });
    }

    if approval.payload_hash != ask.payload_hash {
        return Err(ApprovalBindingError {
            error: CoreError::InvalidApproval {
                approval_id: approval.approval_id,
                reason: "payload_hash mismatch (approval bound to a different request payload)"
                    .to_string(),
            },
            consume_pending: false,
        });
    }

    if approval.expires_at != ask.expires_at {
        return Err(ApprovalBindingError {
            error: CoreError::InvalidApproval {
                approval_id: approval.approval_id,
                reason: "expires_at mismatch (approval bound to a different expiration timestamp)"
                    .to_string(),
            },
            consume_pending: false,
        });
    }

    if now >= ask.expires_at || now >= approval.expires_at {
        return Err(ApprovalBindingError {
            error: CoreError::InvalidApproval {
                approval_id: approval.approval_id,
                reason: "approval expired".to_string(),
            },
            consume_pending: true,
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Pure mount and schema-registration decisions.
// ---------------------------------------------------------------------------

/// Everything needed to authorize a mount/alias/rename (checks BOTH source and destination).
#[derive(Debug, Clone, Copy)]
pub struct MountInputs<'a> {
    pub principal: &'a PrincipalId,
    pub principal_kind: PrincipalKind,
    pub principal_class: SubscriberClass,
    pub thing_id: ThingId,
    pub source_path: &'a Path,
    pub destination_path: &'a Path,
    pub thing_mounted_at: Option<DateTime<Utc>>,
    pub now: DateTime<Utc>,
}

/// Checks `BusAction::Mount` on BOTH source and destination before a path is aliased or moved.
pub fn authorize_mount<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: MountInputs<'_>,
) -> Result<(), CoreError> {
    let mount_schema = SchemaName::path_mount();
    let provenance = principal_base_provenance(inputs.principal_kind);

    let src_check = GrantCheck {
        principal: inputs.principal,
        subscriber_class: inputs.principal_class,
        action: BusAction::Mount,
        thing_id: inputs.thing_id,
        path: inputs.source_path,
        schema: &mount_schema,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Standard,
        thing_mounted_at: inputs.thing_mounted_at,
        provenance,
        hop_count: 1,
        now: inputs.now,
    };
    if !matches!(
        grants.evaluate_check(&src_check),
        GrantDecision::Allow { .. }
    ) {
        return Err(CoreError::Denied(format!(
            "principal '{}' lacks Mount grant on source '{}' ({})",
            inputs.principal, inputs.source_path, inputs.thing_id
        )));
    }

    let dst_check = GrantCheck {
        principal: inputs.principal,
        subscriber_class: inputs.principal_class,
        action: BusAction::Mount,
        thing_id: inputs.thing_id,
        path: inputs.destination_path,
        schema: &mount_schema,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Standard,
        thing_mounted_at: inputs.thing_mounted_at,
        provenance,
        hop_count: 1,
        now: inputs.now,
    };
    if !matches!(
        grants.evaluate_check(&dst_check),
        GrantDecision::Allow { .. }
    ) {
        return Err(CoreError::Denied(format!(
            "principal '{}' lacks Mount grant on destination '{}'",
            inputs.principal, inputs.destination_path
        )));
    }
    Ok(())
}

/// Everything needed to authorize a schema registration (C5).
#[derive(Debug, Clone, Copy)]
pub struct RegisterSchemaInputs<'a> {
    pub principal: &'a PrincipalId,
    pub principal_kind: PrincipalKind,
    pub principal_class: SubscriberClass,
    pub system_thing_id: ThingId,
    pub bus_path: &'a Path,
    pub thing_mounted_at: Option<DateTime<Utc>>,
    pub now: DateTime<Utc>,
}

/// Authorizes registering `schema` on behalf of a principal, gated behind
/// `BusAction::RegisterSchema` (C5) and the reserved-schema rule.
pub fn authorize_register_schema<E: GrantEvaluator + ?Sized>(
    grants: &E,
    inputs: RegisterSchemaInputs<'_>,
    schema: &Schema,
) -> Result<(), CoreError> {
    if schema.name.is_reserved_bus_schema() && !inputs.principal.is_root() {
        return Err(CoreError::Denied(format!(
            "schema '{}' is reserved strictly for the bus",
            schema.name
        )));
    }

    let check = GrantCheck {
        principal: inputs.principal,
        subscriber_class: inputs.principal_class,
        action: BusAction::RegisterSchema,
        thing_id: inputs.system_thing_id,
        path: inputs.bus_path,
        schema: &schema.name,
        schema_ephemeral: schema.ephemeral,
        schema_safety: schema.safety,
        thing_mounted_at: inputs.thing_mounted_at,
        provenance: principal_base_provenance(inputs.principal_kind),
        hop_count: 1,
        now: inputs.now,
    };
    if !matches!(grants.evaluate_check(&check), GrantDecision::Allow { .. }) {
        return Err(CoreError::Denied(format!(
            "principal '{}' lacks RegisterSchema grant for '{}'",
            inputs.principal, schema.name
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure synthetic event construction.
// ---------------------------------------------------------------------------

/// The reserved system bus path (`/system/bus`).
pub fn system_bus_path() -> Path {
    Path::new("/system/bus").expect("static bus path is valid")
}

/// The reserved system bus principal (`/system/bus`).
pub fn system_bus_principal() -> PrincipalId {
    PrincipalId::new("/system/bus").expect("static bus principal is valid")
}

/// The reserved system bus `SchemaName`s a fresh bus mounts on `/system/bus`.
pub fn system_bus_schemas() -> Vec<SchemaName> {
    vec![
        SchemaName::grant_ask(),
        SchemaName::request_rejected(),
        SchemaName::grant_revoked(),
        SchemaName::grant_approved(),
        SchemaName::grant_denied(),
    ]
}

/// Builds the synthetic `request.rejected@1` event for an unsatisfiable request (Invariant 6).
///
/// Pure: the event id and timestamp arrive explicitly.
pub fn build_synthetic_rejection(
    request: &Event,
    correlation_id: CorrelationId,
    reason: RejectionReason,
    bus_id: &BusId,
    id: EventId,
    timestamp: DateTime<Utc>,
) -> Event {
    let payload = serde_json::json!({
        "correlation_id": correlation_id,
        "reason": reason,
    });
    Event {
        id,
        thing_id: request.thing_id,
        path: request.path.clone(),
        schema: SchemaName::request_rejected(),
        timestamp,
        payload,
        kind: EventKind::Rejection {
            correlation_id,
            reason,
        },
        causality: Causality {
            trace_id: request.causality.trace_id,
            caused_by: Some(request.id),
            hop_count: request.causality.hop_count.saturating_sub(1),
            visited_buses: vec![bus_id.clone()],
        },
        provenance: request.provenance,
        emitter: system_bus_principal(),
        idempotency_key: None,
    }
}

/// Builds a bus-originated system event (`grant.ask@1`, `grant.approved@1`, ...).
///
/// Pure: the event id, the root trace id and the timestamp arrive explicitly, so no entropy
/// is drawn here.
#[allow(clippy::too_many_arguments)]
pub fn build_system_event(
    schema: SchemaName,
    payload: serde_json::Value,
    parent: Option<&Event>,
    kind: EventKind,
    bus_id: &BusId,
    system_thing_id: ThingId,
    id: EventId,
    root_trace_id: Uuid,
    timestamp: DateTime<Utc>,
) -> Event {
    let causality = match parent {
        Some(p) => Causality {
            trace_id: p.causality.trace_id,
            caused_by: Some(p.id),
            hop_count: p.causality.hop_count.saturating_sub(1),
            visited_buses: vec![bus_id.clone()],
        },
        None => Causality {
            trace_id: root_trace_id,
            caused_by: None,
            hop_count: DEFAULT_HOP_COUNT,
            visited_buses: Vec::new(),
        },
    };
    Event {
        id,
        thing_id: system_thing_id,
        path: system_bus_path(),
        schema,
        timestamp,
        payload,
        kind,
        causality,
        provenance: Provenance::from_origin(Origin::Adapter),
        emitter: system_bus_principal(),
        idempotency_key: None,
    }
}

// ---------------------------------------------------------------------------
// The pure state machine.
// ---------------------------------------------------------------------------

/// A pending request waiter, as the pure core models it (H2, M4).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingRequest {
    pub requester: PrincipalId,
    /// Whose per-principal cap the waiter counts against: the requester, or the deputy that
    /// sent it for them (decision 0008).
    pub charged_to: PrincipalId,
    pub thing_id: ThingId,
    pub path: Path,
    pub allowed_responders: BTreeSet<PrincipalId>,
    /// The original request, so an expiry or routing failure can be turned into a synthetic
    /// rejection linked back to it.
    pub request: Event,
    pub deadline_at: DateTime<Utc>,
}

/// A suspended `Ask`, as the pure core models it (Invariants 6 & 8, C3, H5, M5).
#[derive(Debug, Clone, PartialEq)]
pub struct PendingAsk {
    pub hazard: HazardClass,
    pub protected: bool,
    pub revision: crate::safety::StateRevision,
    pub ask: GrantAskPayload,
    /// Whose per-principal request cap the resumed request counts against.
    pub charged_to: PrincipalId,
    /// The suspended request, resumed verbatim once an approval arrives.
    pub request: Event,
    pub pre_dispatch_visited_buses: Vec<BusId>,
    /// Budget the sender's hop cap held back from the chain ([`WithheldHops`]).
    pub withheld: Option<WithheldHops>,
    /// The absolute deadline of the WHOLE request: the Ask wait and the response wait share
    /// one budget, exactly as the production shell's single monotonic deadline does.
    pub deadline_at: DateTime<Utc>,
}

/// Every effect a [`step`] can ask the imperative shell to perform.
///
/// The core decides; the shell performs. Nothing here reads a clock, draws entropy, or
/// touches I/O.
#[derive(Debug, Clone, PartialEq)]
pub enum KernelEffect {
    /// Hand `event` to the route's queue.
    DeliverEvent {
        route_id: RouteId,
        event: Arc<Event>,
    },
    /// Resolve a pending request waiter with a response or a synthetic rejection.
    ResolveRequest {
        correlation_id: CorrelationId,
        event: Event,
    },
    /// Resolve a suspended `Ask`.
    ResolveAsk {
        approval_id: Uuid,
        approved: bool,
        detail: Option<String>,
    },
    /// A bus-originated system event (`grant.ask@1`, `grant.approved@1`, `grant.denied@1`,
    /// `request.rejected@1`) that was also dispatched to every matching route.
    SystemEvent { event: Event },
}

/// Every core domain decision, expressed as an input to [`step`].
#[derive(Debug, Clone, PartialEq)]
pub enum KernelInput {
    /// Register a principal's authoritative kind and fixed subscriber class (C3, C4, C5).
    RegisterPrincipal {
        principal: PrincipalId,
        kind: PrincipalKind,
        subscriber_class: SubscriberClass,
    },
    /// Register a policy adapter and mark the policy plane active (M2).
    RegisterPolicyPrincipal { principal: PrincipalId },
    /// Unregister a stopped policy adapter; fail closed when none remain.
    UnregisterPolicyPrincipal { principal: PrincipalId },
    /// Mark whether an approval handler is currently active.
    SetPolicyActive { active: bool },
    /// Let the host's own `principal` read newly mounted Critical Things (only read).
    AllowReadingNewCritical { principal: PrincipalId },
    /// Set what `principal` may do with Critical Things (see [`CriticalRule`]).
    SetCriticalRule {
        principal: PrincipalId,
        rule: CriticalRule,
    },
    /// Add a grant, deriving authority from `grant.issued_by`.
    AddGrant { grant: Grant },
    /// Add a grant, deriving `issued_by` strictly from `actor` (M2).
    AddGrantAs { actor: PrincipalId, grant: Grant },
    /// Revoke one grant, cascading to derived child grants (H1).
    RevokeGrant { grant_id: Uuid, actor: PrincipalId },
    /// Revoke every grant of a principal, cascading to derived child grants (H1).
    RevokeAllForPrincipal {
        principal: PrincipalId,
        actor: PrincipalId,
    },
    /// Insert an explicit `Deny` and propagate it to all transitive child principals (H1).
    AddRevokingDeny { grant: Grant },
    /// Monotonic child delegation plus atomic installation (H1).
    Delegate {
        parent: PrincipalId,
        child: PrincipalId,
        requested_bus_grants: Vec<Grant>,
        requested_sandbox: Vec<SandboxCapability>,
        parent_sandbox: Vec<SandboxCapability>,
    },
    /// Register a schema descriptor, gated by `BusAction::RegisterSchema` (C5).
    RegisterSchema { principal: PrincipalId, schema: Schema },
    /// Mount a Thing at `path`: the identity the path had under the same owner, or a new one.
    MountThing {
        path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
    },
    /// Alias an existing `ThingId` onto a destination path (Mount checked on both ends).
    MountAlias {
        principal: PrincipalId,
        thing_id: ThingId,
        destination: Path,
    },
    /// Move a mounted path, keeping the same `ThingId` (Mount checked on both ends).
    RenamePath {
        principal: PrincipalId,
        from: Path,
        to: Path,
    },
    /// Remove one path mount.
    Unmount { path: Path },
    /// Remove every mount of every Thing `owner` (or a child of it) owns, and the retained
    /// state of those Things. Used once that owner has been stopped for good.
    UnmountOwnedBy { owner: PrincipalId },
    /// Explicitly replace the hardware behind a path, minting a fresh `ThingId`.
    ReplaceHardware { path: Path },
    /// Attach a route and replay the retained snapshot it is entitled to.
    Subscribe { route: Route },
    /// Detach a route.
    Unsubscribe { route_id: RouteId },
    /// Emit a `Fact` or `Response` event.
    Emit { event: Event },
    /// Host-attested local report, distinct from an ordinary emit.
    PhysicalControl { event: Event },
    /// Raise an explicit approval for an Ask-gated change only.
    RequestApproval { event: Event, reason: String },
    /// Submit a correlated `Request` event.
    Request { event: Event },
    /// Submit a correlated `Request` event that `actor` sends for the one who asked it
    /// (decision 0008, [`caller_to_act_for`]).
    RequestForCaller { actor: PrincipalId, event: Event },
    /// Let the host's own `principal` send requests for the one who asked it.
    AllowActingForCallers { principal: PrincipalId },
    /// Submit a human approval or denial for a suspended `Ask` (C3).
    SubmitApproval {
        approver: PrincipalId,
        approval: GrantApprovalPayload,
        caused_by: Option<EventId>,
    },
    /// Advance the virtual clock with no other input: expires every `Ask` and request waiter
    /// whose deadline has passed. Always succeeds, so a simulation can observe timeouts even
    /// while every other input would be rejected.
    Tick,
}

/// The complete pure core state: everything a Wrath bus decides, with no ambient time,
/// entropy, I/O or synchronization.
///
/// [`step`] is a total function of `(state, input, now)`, so the same sequence of inputs
/// with the same virtual timestamps always yields the same state and the same effects.
#[derive(Debug, Clone, PartialEq)]
pub struct KernelState {
    bus_id: BusId,
    system_thing_id: ThingId,
    paths: KernelPathState,
    schemas: KernelSchemaState,
    grants: KernelGrantState,
    retained: RetainedMap,
    routes: BTreeMap<RouteId, Route>,
    causality: KernelCausalityRing,
    seen_correlations: KernelCorrelationRing,
    pending_requests: BTreeMap<CorrelationId, PendingRequest>,
    pending_asks: BTreeMap<Uuid, PendingAsk>,
    rate_limiter: KernelRateLimiter,
    changes: crate::settled::ChangeLedger,
    ids: IdGen,
    clock: MonotonicClock,
}

fn now_ns(now: DateTime<Utc>) -> u64 {
    // Same fallback as `MonotonicClock::tick`, so a virtual clock outside the nanosecond
    // range of chrono still advances the rate-limit windows.
    now.timestamp_nanos_opt()
        .unwrap_or_else(|| now.timestamp_micros().saturating_mul(1_000))
        .max(0) as u64
}

struct RequestDispatch {
    dispatched: Arc<Event>,
    decisions: Vec<DeliveryDecision>,
    handler_responders: BTreeSet<PrincipalId>,
}

struct RequestPlan {
    pre_dispatch_visited: Vec<BusId>,
    withheld: Option<WithheldHops>,
    decision: GrantDecision,
    rate_limits: Vec<(PrincipalId, Uuid, RateLimit)>,
    plan: ActuationPlan,
}

impl KernelState {
    /// Creates a fresh pure core state with `/system/bus` mounted.
    ///
    /// `seed` fixes the identity sequence and `now` the creation timestamp, so two states
    /// built with the same arguments are identical.
    pub fn new(bus_id: impl Into<String>, seed: u128, now: DateTime<Utc>) -> Self {
        let bus_id = BusId::new(bus_id);
        let mut ids = IdGen::from_seed(seed);
        let mut clock = MonotonicClock::new();
        let created = clock.tick(now);
        let system_thing_id = ids.next_thing_id(1);
        let mut paths = KernelPathState::new();
        paths
            .register(
                system_bus_path(),
                system_bus_schemas(),
                Vec::new(),
                None,
                system_thing_id,
                created,
            )
            .expect("the system bus path is free in a fresh state");
        Self {
            bus_id,
            system_thing_id,
            paths,
            schemas: KernelSchemaState::new(),
            grants: KernelGrantState::new(),
            retained: BTreeMap::new(),
            routes: BTreeMap::new(),
            causality: KernelCausalityRing::default(),
            seen_correlations: KernelCorrelationRing::default(),
            pending_requests: BTreeMap::new(),
            pending_asks: BTreeMap::new(),
            rate_limiter: KernelRateLimiter::default(),
            changes: crate::settled::ChangeLedger::default(),
            ids,
            clock,
        }
    }

    /// The bus identity recorded in `visited_buses`.
    pub fn bus_id(&self) -> &BusId {
        &self.bus_id
    }

    /// The `ThingId` mounted at `/system/bus`.
    pub fn system_thing_id(&self) -> ThingId {
        self.system_thing_id
    }

    /// Pure mount state.
    pub fn paths(&self) -> &KernelPathState {
        &self.paths
    }

    /// Mutable pure mount state, for callers driving the core directly.
    pub fn paths_mut(&mut self) -> &mut KernelPathState {
        &mut self.paths
    }

    /// Pure schema registry state.
    pub fn schemas(&self) -> &KernelSchemaState {
        &self.schemas
    }

    /// Mutable pure schema registry state.
    pub fn schemas_mut(&mut self) -> &mut KernelSchemaState {
        &mut self.schemas
    }

    /// Pure grant table state.
    pub fn grants(&self) -> &KernelGrantState {
        &self.grants
    }

    /// Mutable pure grant table state.
    pub fn grants_mut(&mut self) -> &mut KernelGrantState {
        &mut self.grants
    }

    /// Pure in-memory last-value map.
    pub fn retained(&self) -> &RetainedMap {
        &self.retained
    }

    /// Active routes, ordered by `RouteId`.
    pub fn routes(&self) -> &BTreeMap<RouteId, Route> {
        &self.routes
    }

    /// The causality/provenance ring.
    pub fn causality(&self) -> &KernelCausalityRing {
        &self.causality
    }

    /// Pending request waiters.
    pub fn pending_requests(&self) -> &BTreeMap<CorrelationId, PendingRequest> {
        &self.pending_requests
    }

    /// Suspended `Ask` approvals.
    pub fn pending_asks(&self) -> &BTreeMap<Uuid, PendingAsk> {
        &self.pending_asks
    }

    /// The pure rate limiter.
    pub fn rate_limiter(&self) -> &KernelRateLimiter {
        &self.rate_limiter
    }

    /// The deterministic identity source.
    pub fn ids(&self) -> IdGen {
        self.ids
    }

    /// The monotonic clock the core stamps bus-originated events with.
    pub fn clock(&self) -> MonotonicClock {
        self.clock
    }

    /// Returns an owned snapshot of the retained value for `(thing_id, schema)`.
    pub fn retained_event(&self, thing_id: ThingId, schema: &SchemaName) -> Option<Event> {
        retained_get(&self.retained, thing_id, schema)
    }

    /// Returns the number of active routes.
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Returns the number of pending request waiters.
    pub fn pending_request_count(&self) -> usize {
        self.pending_requests.len()
    }

    /// Returns the number of suspended `Ask` approvals.
    pub fn pending_ask_count(&self) -> usize {
        self.pending_asks.len()
    }

    /// Pure fail-closed grant evaluation over this state.
    pub fn evaluate(&self, req: &GrantCheck<'_>) -> GrantDecision {
        self.grants.evaluate(req)
    }

    /// Returns the next monotonic timestamp for a bus-originated event.
    fn stamp(&mut self, now: DateTime<Utc>) -> DateTime<Utc> {
        self.clock.tick(now)
    }

    fn deliveries(
        &self,
        event: &Event,
        schema: &Schema,
        now: DateTime<Utc>,
        explicit_owner: Option<&PrincipalId>,
    ) -> Vec<DeliveryDecision> {
        let views = self.routes.values().map(|route| RouteView {
            id: route.id,
            subscriber: &route.subscriber,
            subscriber_class: route.subscriber_class,
            filter: &route.filter,
            role: route.role,
        });
        let inputs = FanoutInputs {
            event,
            now,
            schema,
            thing_mounted_at: self.paths.mounted_at(event.thing_id, &event.path),
        };
        let mut decisions = Vec::new();
        for_each_request_delivery(&self.grants, views, inputs, explicit_owner, |decision| {
            decisions.push(decision);
        });
        decisions
    }

    /// Fans `event` out to every route the pure decision selects and reports the per-route
    /// effects.
    fn dispatch(
        &self,
        event: &Arc<Event>,
        schema: &Schema,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) -> usize {
        let decisions = self.deliveries(event, schema, now, None);
        let delivered = decisions.len();
        for decision in decisions {
            effects.push(KernelEffect::DeliverEvent {
                route_id: decision.route_id,
                event: decision.project(event),
            });
        }
        delivered
    }

    /// Dispatches a bus-originated system event to matching routes and reports it.
    fn dispatch_system(
        &mut self,
        event: Event,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) {
        if let Some(schema_desc) = self.schemas.get_arc(&event.schema) {
            let shared = Arc::new(event.clone());
            self.dispatch(&shared, &schema_desc, now, effects);
        }
        effects.push(KernelEffect::SystemEvent { event });
    }

    /// Builds, dispatches and reports a synthetic rejection for `request`.
    fn emit_rejection(
        &mut self,
        request: &Event,
        correlation_id: CorrelationId,
        reason: RejectionReason,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) {
        let id = self.ids.next_event_id();
        let timestamp = self.stamp(now);
        let rejection = build_synthetic_rejection(
            request,
            correlation_id,
            reason,
            &self.bus_id,
            id,
            timestamp,
        );
        if let Some(schema_desc) = self.schemas.get_arc(&rejection.schema) {
            let shared = Arc::new(rejection.clone());
            self.dispatch(&shared, &schema_desc, now, effects);
            effects.push(KernelEffect::SystemEvent {
                event: rejection.clone(),
            });
        }
        effects.push(KernelEffect::ResolveRequest {
            correlation_id,
            event: rejection,
        });
    }

    /// Fails every pending `Ask` and request waiter whose deadline has passed on the virtual
    /// clock, so a fast-forward simulation observes timeouts without waiting.
    ///
    /// `skip_approval` keeps one suspended `Ask` alive so an approval aimed at it can reach
    /// the binding check and report the exact "approval expired" outcome the shell reports,
    /// instead of an unrelated "not found".
    fn expire_pending(
        &mut self,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
        undo: &mut ExpiryUndo,
        skip_approval: Option<Uuid>,
    ) {
        let expired_asks: Vec<Uuid> = self
            .pending_asks
            .iter()
            .filter(|(id, entry)| now >= entry.ask.expires_at && Some(**id) != skip_approval)
            .map(|(id, _)| *id)
            .collect();
        for approval_id in expired_asks {
            if let Some(entry) = self.pending_asks.remove(&approval_id) {
                undo.expired_asks.push((approval_id, entry.clone()));
                let correlation_id = entry.ask.correlation_id;
                effects.push(KernelEffect::ResolveAsk {
                    approval_id,
                    approved: false,
                    detail: Some("timeout".to_string()),
                });
                self.emit_rejection(
                    &entry.request,
                    correlation_id,
                    RejectionReason::Timeout,
                    now,
                    effects,
                );
            }
        }

        let expired_requests: Vec<CorrelationId> = self
            .pending_requests
            .iter()
            .filter(|(_, waiter)| now > waiter.deadline_at)
            .map(|(id, _)| *id)
            .collect();
        for correlation_id in expired_requests {
            if let Some(waiter) = self.pending_requests.remove(&correlation_id) {
                undo.expired_requests.push((correlation_id, waiter.clone()));
                self.emit_rejection(
                    &waiter.request,
                    correlation_id,
                    RejectionReason::Timeout,
                    now,
                    effects,
                );
            }
        }
    }

    pub fn safety_mut(&mut self) -> &mut SafetyState {
        &mut self.changes.safety
    }

    pub fn safety(&self) -> &SafetyState {
        &self.changes.safety
    }

    fn critical(&self, name: &SchemaName) -> bool {
        self.schemas.safety_class(name) == SafetyClass::Critical || self.grants.is_protected_kind(name)
    }

    fn actuation(&self, event: &Event, schema: &Schema, decision: &GrantDecision,
        limits: &[(PrincipalId, Uuid, RateLimit)], now: DateTime<Utc>,
        expected: Option<crate::safety::StateRevision>) -> ActuationPlan {
        let intrinsic = match self.paths.get(event.thing_id) {
            Some(record) if !self.critical(&event.schema) =>
                HazardClass::intrinsic(&record, |name| self.critical(name)),
            _ => HazardClass::Critical,
        };
        self.changes.safety.plan_actuation(ActuationInputs {
            schema, intrinsic,
            kind: self.grants.principal_kind(&event.emitter),
            rule: self.grants.critical_rule(&event.emitter),
            grant: decision, policy_active: self.grants.is_policy_active(),
            budget: self.rate_limiter.remaining(limits, now_ns(now)),
            now_ms: now_ns(now)/NANOS_PER_MS, expected,
        }, event)
    }

    fn step_emit(
        &mut self,
        mut event: Event,
        physical: bool,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) -> Result<(), CoreError> {
        let schema = self.schemas.get_arc(&event.schema);
        let resolved_thing_id = self.paths.resolve(&event.path);
        let emitter_kind = self.grants.principal_kind(&event.emitter);
        let emitter_class = self.grants.subscriber_class(&event.emitter);
        let parent = event
            .causality
            .caused_by
            .and_then(|id| self.causality.get(id).cloned());
        let pending_request = match event.kind {
            EventKind::Response { correlation_id } => self
                .pending_requests
                .get(&correlation_id)
                .map(|waiter| PendingRequestBinding {
                    thing_id: waiter.thing_id,
                    path: waiter.path.clone(),
                    allowed_responders: waiter.allowed_responders.clone(),
                }),
            _ => None,
        };
        let thing_mounted_at = self.paths.mounted_at(event.thing_id, &event.path);
        // Invariant 1: the owner-fact rule needs the Thing's registered owner, if any.
        let thing_owner = self.paths.owner_of(event.thing_id);

        self.changes.safety.mark_external(&mut event);
        let mut decision = decide_emit(
            &self.grants,
            EmitInputs {
                bus_id: &self.bus_id,
                schema,
                resolved_thing_id,
                emitter_kind,
                emitter_class,
                parent,
                pending_request,
                thing_mounted_at,
                thing_owner: thing_owner.as_ref(),
                now,
            },
            event,
        )?;

        if physical {
            decision.attest_physical_control(emitter_kind, thing_owner.as_ref())?;
        }
        // M1 & H1: Atomic rate-limit enforcement across ALL matching child + ancestor grants.
        if !decision.rate_limits.is_empty() {
            if let Err(retry_after_ms) = self
                .rate_limiter
                .check_and_record_all(&decision.rate_limits, now_ns(now))
            {
                return Err(rate_limited_error(retry_after_ms));
            }
        }

        if matches!(decision.event.kind, EventKind::Fact) {
            let hazard = if self.critical(&decision.event.schema) { HazardClass::Critical } else { HazardClass::Normal };
            self.changes.report(&decision.event, hazard, now_ns(now)/NANOS_PER_MS)?;
        }
        let event_id = decision.event.id;
        self.causality.record(event_id, decision.causality_record);

        // The event is immutable from here on, so every consumer shares one allocation.
        let original = Arc::new(decision.event);
        let dispatched = Arc::new(prepare_dispatched_copy(&self.bus_id, &original));

        // Invariant 1 + Invariant 5: retained state only for Things that still have a mount.
        let update = decide_retained_update(
            &decision.schema,
            &original.kind,
            self.paths.has_mounts(original.thing_id),
        );
        apply_retained_update(&mut self.retained, &original, update);

        self.dispatch(&dispatched, &decision.schema, now, effects);

        // H2, C4 & C5: Resolve an awaiting request waiter only if authorized AND the
        // requester is permitted to receive the response.
        if let EventKind::Response { correlation_id } = original.kind {
            let authorized = self.pending_requests.get(&correlation_id).is_some_and(|w| {
                is_authorized_response(
                    &PendingRequestBinding {
                        thing_id: w.thing_id,
                        path: w.path.clone(),
                        allowed_responders: w.allowed_responders.clone(),
                    },
                    &original,
                )
            });
            if authorized {
                let waiter = self
                    .pending_requests
                    .remove(&correlation_id)
                    .expect("waiter verified above");
                let mounted_at = self
                    .paths
                    .mounted_at(dispatched.thing_id, &dispatched.path);
                let requester_class = self.grants.subscriber_class(&waiter.requester);
        let _ = &requester_class;
                match decide_response_delivery(
                    &self.grants,
                    &waiter.requester,
                    requester_class,
                    &dispatched,
                    now,
                    &decision.schema,
                    mounted_at,
                ) {
                    Ok(()) => {
                        effects.push(KernelEffect::ResolveRequest {
                            correlation_id,
                            event: (*dispatched).clone(),
                        });
                    }
                    Err(reason) => {
                        let id = self.ids.next_event_id();
                        let timestamp = self.stamp(now);
                        let rejection = build_synthetic_rejection(
                            &original,
                            correlation_id,
                            reason,
                            &self.bus_id,
                            id,
                            timestamp,
                        );
                        effects.push(KernelEffect::ResolveRequest {
                            correlation_id,
                            event: rejection,
                        });
                    }
                }
            }
        }

        Ok(())
    }

    /// Preview a direct request without reserving a correlation, budget or revision.
    pub fn preview(
        &self,
        mut event: Event,
        now: DateTime<Utc>,
        expected: Option<crate::safety::StateRevision>,
    ) -> Result<ActuationPlan, CoreError> {
        let descriptor = self.schemas.get_arc(&event.schema);
        let resolved = self.paths.resolve(&event.path);
        let schema = validate_request_shape(&mut event, descriptor, resolved)?;
        let correlation = self.seen_correlations.preview(&event)?;
        let plan = self.plan_request(&mut event, &schema, now, expected)?.plan;
        finish_preview(
            plan,
            &event,
            correlation,
            now,
            self.paths.is_claimed(event.thing_id),
            || Ok(self.prepare_dispatch(&event, &schema, &event.emitter, now)?.is_some()),
            |candidate| self.check_pending_ask(candidate, now),
        )
    }

    // A preview at `now` must see the same slots as a step after its expiry sweep.
    fn check_pending_ask(&self, candidate: &GrantAskPayload, now: DateTime<Utc>) -> Result<(), CoreError> {
        let active = self.pending_asks.values().filter(|entry| entry.deadline_at > now);
        let count = pending_ask_load(active.map(|entry| &entry.ask), candidate)?;
        check_pending_ask_cap(count, &candidate.principal)
    }

    fn prepare_dispatch(
        &self,
        event: &Event,
        schema: &Schema,
        charged_to: &PrincipalId,
        now: DateTime<Utc>,
    ) -> Result<Option<RequestDispatch>, CoreError> {
        if !self.paths.is_claimed(event.thing_id) {
            return Ok(None);
        }
        let dispatched = Arc::new(prepare_dispatched_copy(&self.bus_id, event));
        let owner = self.paths.owner_of(event.thing_id);
        let decisions = self.deliveries(&dispatched, schema, now, owner.as_ref());
        let handler_responders = collect_handler_responders(
            decisions.iter().map(|d| (&self.routes[&d.route_id].subscriber, d.counts_as_handler)),
        );
        if handler_responders.is_empty() {
            return Ok(None);
        }
        let active = self.pending_requests.values().filter(|entry| entry.deadline_at > now);
        let count = count_pending_requests(active.map(|entry| &entry.charged_to), charged_to);
        check_pending_request_cap(count, charged_to)?;
        Ok(Some(RequestDispatch { dispatched, decisions, handler_responders }))
    }

    fn plan_request(
        &self,
        event: &mut Event,
        schema_desc: &Schema,
        now: DateTime<Utc>,
        expected: Option<crate::safety::StateRevision>,
    ) -> Result<RequestPlan, CoreError> {
        let emitter_kind = self.grants.principal_kind(&event.emitter);
        let emitter_class = self.grants.subscriber_class(&event.emitter);
        let parent = event
            .causality
            .caused_by
            .and_then(|id| self.causality.get(id).cloned());

        // C4 & M3: Causality loop check + bus-stamped provenance & hop_count.
        let CausalityOutcome {
            pre_dispatch_visited,
            mut withheld,
        } = enforce_causality_and_provenance(
            CausalityInputs {
                bus_id: &self.bus_id,
                emitter_kind,
                parent,
            },
            event,
        )?;

        let grant_inputs = RequestGrantInputs {
            emitter_class,
            schema: schema_desc,
            thing_mounted_at: self.paths.mounted_at(event.thing_id, &event.path),
            now,
        };
        if let Some(held) = fit_first_hand_hop_budget(&self.grants, grant_inputs, event) {
            withheld = Some(held);
        }
        let (decision, rate_limits) = decide_request_grant(&self.grants, grant_inputs, event);

        let plan = self.actuation(event, schema_desc, &decision, &rate_limits, now, expected);

        Ok(RequestPlan { pre_dispatch_visited, withheld, decision, rate_limits, plan })
    }

    fn step_request(
        &mut self,
        event: Event,
        deputy: Option<PrincipalId>,
        approval_reason: Option<String>,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) -> Result<(), CoreError> {
        let mut event = event;
        let correlation_id = event.correlation_id().ok_or(CoreError::NotARequest)?;
        let schema = self.schemas.get_arc(&event.schema);
        let resolved_thing_id = self.paths.resolve(&event.path);
        let schema_desc = validate_request_shape(&mut event, schema, resolved_thing_id)?;

        // Decision 0008: a deputy sends for the one who asked it, or not at all.
        let charged_to = match deputy {
            Some(actor) => {
                event.emitter = actor.clone();
                let parent = event
                    .causality
                    .caused_by
                    .and_then(|id| self.causality.get(id));
                let caller = caller_to_act_for(
                    self.grants.acts_for_callers(&actor),
                    &actor,
                    &event,
                    parent,
                )?;
                Some((actor, caller))
            }
            None => None,
        };

        // H2: Reject duplicate correlation_ids.
        if !self.seen_correlations.insert_unique(correlation_id) {
            return Err(duplicate_correlation_error(correlation_id));
        }

        let charged_to = match charged_to {
            Some((actor, caller)) => {
                let deputy_inputs = RequestGrantInputs {
                    emitter_class: self.grants.subscriber_class(&actor),
                    schema: &schema_desc,
                    thing_mounted_at: self.paths.mounted_at(event.thing_id, &event.path),
                    now,
                };
                if let Err(reason) = deputy_permits(&self.grants, deputy_inputs, &event) {
                    self.emit_rejection(&event, correlation_id, reason, now, effects);
                    return Ok(());
                }
                event.emitter = caller;
                actor
            }
            None => event.emitter.clone(),
        };

        let RequestPlan {
            pre_dispatch_visited,
            withheld,
            decision,
            rate_limits,
            plan,
        } = match self.plan_request(&mut event, &schema_desc, now, None) {
            Ok(outcome) => outcome,
            Err(CoreError::LoopDetected(detail)) => {
                self.emit_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::LoopDetected { detail },
                    now,
                    effects,
                );
                return Ok(());
            }
            // Causality enforcement only ever yields `LoopDetected`, handled above. Any future
            // variant is surfaced to the REQUESTER as a rejection rather than abandoning a
            // half-applied transition: the `correlation_id` is already recorded at this point,
            // so returning `Err` here would leave state ahead of the reported outcome.
            Err(other) => {
                self.emit_rejection(
                    &event,
                    correlation_id,
                    RejectionReason::Denied {
                        detail: other.to_string(),
                    },
                    now,
                    effects,
                );
                return Ok(());
            }
        };

        let request_deadline_ms = match event.kind {
            EventKind::Request { deadline_ms, .. } => deadline_ms,
            _ => clamp_request_deadline_ms(1),
        };
        match plan.admission(approval_reason.is_some()) {
            Ok(false) => {}
            // Dispatch charges the rate budget before rejecting an unclaimed Thing.
            Ok(true) if !self.paths.is_claimed(event.thing_id) => {}
            Err(refusal) => {
                let rejection = match decision {
                    GrantDecision::Deny(reason) => RejectionReason::Denied { detail: reason.to_string() },
                    _ => refusal.rejection(),
                };
                self.emit_rejection(&event, correlation_id, rejection, now, effects);
                return Ok(());
            }
            Ok(true) => {
                let explicit = approval_reason.is_some();
                let reason = approval_reason.unwrap_or_else(|| match decision {
                    GrantDecision::Ask { reason, .. } => reason.to_string(),
                    _ => "The owner must approve this protected change.".to_string(),
                });
                let deadline_ms = request_deadline_ms;
                let approval_id = self.ids.next_uuid();
                let ask = build_ask_payload(
                    approval_id,
                    &event,
                    correlation_id,
                    now,
                    deadline_ms,
                    &reason,
                    explicit,
                );

                match self.check_pending_ask(&ask, now) {
                    Err(CoreError::Denied(detail)) => {
                        self.emit_rejection(
                            &event,
                            correlation_id,
                            RejectionReason::Denied { detail },
                            now,
                            effects,
                        );
                        return Ok(());
                    }
                    result => result?,
                }
                self.pending_asks.insert(
                    approval_id,
                    PendingAsk {
                        hazard: plan.hazard,
                        protected: plan.protected,
                        revision: plan.revision,
                        ask: ask.clone(),
                        charged_to: charged_to.clone(),
                        request: event.clone(),
                        pre_dispatch_visited_buses: pre_dispatch_visited.clone(),
                        withheld: withheld.clone(),
                        deadline_at: ask.expires_at,
                    },
                );

                // Emit the system `grant.ask@1` event for a human UI / policy adapter.
                let id = self.ids.next_event_id();
                let timestamp = self.stamp(now);
                let root_trace_id = self.ids.next_uuid();
                let system_event = build_system_event(
                    SchemaName::grant_ask(),
                    serde_json::to_value(&ask).unwrap_or_default(),
                    Some(&event),
                    EventKind::Fact,
                    &self.bus_id,
                    self.system_thing_id,
                    id,
                    root_trace_id,
                    timestamp,
                );
                self.dispatch_system(system_event, now, effects);
                return Ok(());
            }
        }

        self.dispatch_request(
            event,
            charged_to,
            correlation_id,
            pre_dispatch_visited,
            withheld,
            schema_desc,
            rate_limits,
            &plan,
            ask_expires_at(now, request_deadline_ms),
            now,
            effects,
        )
    }

    /// Routes an authorized request to its handlers, or reports why it cannot be satisfied.
    #[allow(clippy::too_many_arguments)]
    fn dispatch_request(
        &mut self,
        event: Event,
        charged_to: PrincipalId,
        correlation_id: CorrelationId,
        pre_dispatch_visited: Vec<BusId>,
        withheld: Option<WithheldHops>,
        schema_desc: Arc<Schema>,
        rate_limits: Vec<(PrincipalId, Uuid, RateLimit)>,
        plan: &ActuationPlan,
        deadline_at: DateTime<Utc>,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) -> Result<(), CoreError> {
        // M1 & H1: Rate limit check across ALL matching child + ancestor grants.
        if !rate_limits.is_empty() {
            if let Err(retry_after_ms) = self
                .rate_limiter
                .check_and_record_all(&rate_limits, now_ns(now))
            {
                self.emit_rejection(
                    &event,
                    correlation_id,
                    rate_limited_rejection(retry_after_ms),
                    now,
                    effects,
                );
                return Ok(());
            }
        }

        let Some(RequestDispatch { dispatched, decisions, handler_responders }) =
            self.prepare_dispatch(&event, &schema_desc, &charged_to, now)?
        else {
            self.emit_rejection(&event, correlation_id, RejectionReason::NoRoute, now, effects);
            return Ok(());
        };

        self.changes.dispatch(&event, &self.retained, plan, &charged_to,
            self.grants.current_epoch(&event.emitter), || self.ids.next_uuid())?;
        let asked = AskedOf {
            requester: event.emitter.clone(),
            handlers: handler_responders.clone(),
        };
        self.pending_requests.insert(
            correlation_id,
            PendingRequest {
                requester: event.emitter.clone(),
                charged_to,
                thing_id: event.thing_id,
                path: event.path.clone(),
                allowed_responders: handler_responders,
                request: event.clone(),
                deadline_at,
            },
        );

        // Record causality/provenance for the request so responses and downstream hops
        // inherit it.
        self.causality.record(
            event.id,
            CausalityRecord {
                provenance: event.provenance,
                remaining_hop_count: dispatched.causality.hop_count,
                trace_id: event.causality.trace_id,
                pre_dispatch_visited_buses: pre_dispatch_visited,
                asked: Some(asked),
                withheld,
            },
        );

        let mut delivered_to_handler = 0usize;
        for decision in decisions {
            if decision.counts_as_handler {
                delivered_to_handler += 1;
            }
            effects.push(KernelEffect::DeliverEvent {
                route_id: decision.route_id,
                event: decision.project(&dispatched),
            });
        }

        if delivered_to_handler == 0 {
            self.pending_requests.remove(&correlation_id);
            self.emit_rejection(
                &event,
                correlation_id,
                RejectionReason::NoRoute,
                now,
                effects,
            );
        }

        Ok(())
    }

    /// Resumes a suspended request after a human approval (M5): re-verify the path binding
    /// AND re-evaluate grants before dispatching.
    ///
    /// Never fails: an approver's `Ok` must not turn into an error, and the REQUESTER is the
    /// party that learns the request could not be resumed.
    fn resume_ask(
        &mut self,
        pending: PendingAsk,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) {
        let event = pending.request;
        let correlation_id = pending.ask.correlation_id;

        let Some(schema_desc) = self.schemas.get_arc(&event.schema) else {
            self.emit_rejection(
                &event,
                correlation_id,
                RejectionReason::Denied {
                    detail: format!("schema '{}' is no longer registered", event.schema),
                },
                now,
                effects,
            );
            return;
        };

        // The emitter's class is re-read AFTER the wait, so the re-check sees the live
        // registration rather than a pre-wait snapshot (M5).
        let emitter_class = self.grants.subscriber_class(&event.emitter);
        let rate_limits = match recheck_ask(
            &self.grants,
            AskRecheckInputs {
                emitter_class,
                schema: &schema_desc,
                thing_mounted_at: self.paths.mounted_at(event.thing_id, &event.path),
                path_still_bound: self.paths.resolve(&event.path) == Some(event.thing_id),
                now,
            },
            &event,
        ) {
            Ok(limits) => limits,
            Err(reason) => {
                self.emit_rejection(&event, correlation_id, reason, now, effects);
                return;
            }
        };

        let (decision, _) = decide_request_grant(&self.grants, RequestGrantInputs {
            emitter_class, schema: &schema_desc,
            thing_mounted_at: self.paths.mounted_at(event.thing_id, &event.path), now,
        }, &event);
        let plan = self.actuation(&event, &schema_desc, &decision, &rate_limits, now, None);
        if pending.ask.explicit && plan.revision != pending.revision {
            self.emit_rejection(&event, correlation_id, crate::safety::PolicyRefusal::RevisionConflict.rejection(), now, effects);
            return;
        }
        let approved = LoadRisk::new(pending.hazard, pending.protected);
        if let Err(refusal) = plan.readmit(Some(approved)) {
            self.emit_rejection(&event, correlation_id, refusal.rejection(), now, effects);
            return;
        }
        if let Err(err) = self.dispatch_request(
            event.clone(),
            pending.charged_to,
            correlation_id,
            pending.pre_dispatch_visited_buses,
            pending.withheld,
            schema_desc,
            rate_limits,
            &plan,
            pending.deadline_at,
            now,
            effects,
        ) {
            // e.g. the per-principal pending-request cap (H5): the requester is told, the
            // approver is not.
            self.emit_rejection(
                &event,
                correlation_id,
                RejectionReason::Denied {
                    detail: err.to_string(),
                },
                now,
                effects,
            );
        }
    }

    fn step_submit_approval(
        &mut self,
        approver: PrincipalId,
        approval: GrantApprovalPayload,
        caused_by: Option<EventId>,
        now: DateTime<Utc>,
        effects: &mut Vec<KernelEffect>,
    ) -> Result<(), CoreError> {
        let approver_kind = self.grants.principal_kind(&approver);
        let approver_class = self.grants.subscriber_class(&approver);
        let parent = caused_by.and_then(|id| self.causality.get(id).cloned());
        let pending = self.pending_asks.get(&approval.approval_id);
        let ask_snapshot = pending.map(|entry| &entry.ask);
        let schema_desc = ask_snapshot.and_then(|ask| self.schemas.get_arc(&ask.schema));
        let thing_mounted_at = ask_snapshot
            .and_then(|ask| self.paths.mounted_at(ask.thing_id, &ask.path));

        authorize_approval(
            &self.grants,
            ApprovalInputs {
                approver: &approver,
                approver_kind,
                approver_role: self.grants.household_role(&approver),
                approver_class,
                caused_by,
                parent,
                ask: ask_snapshot,
                schema: schema_desc.as_deref(),
                thing_mounted_at,
                now,
            },
            &approval,
        )?;

        let entry = pending.ok_or(CoreError::ApprovalNotFound(approval.approval_id))?;
        let risk = LoadRisk::new(entry.hazard, entry.protected);
        let live = self.changes.safety.risk(entry.ask.thing_id, HazardClass::Normal);
        risk.join(live).authorize_approval(&approver, || self.grants.critical_rule(&approver))?;

        // Verify the exact binding and consume atomically (single-use).
        if let Err(binding) = verify_approval_binding(&entry.ask, &approval, now) {
            if binding.consume_pending {
                self.pending_asks.remove(&approval.approval_id);
            }
            return Err(binding.error);
        }
        let pending = self
            .pending_asks
            .remove(&approval.approval_id)
            .expect("entry verified above");

        // Emit the reserved audit event from the bus.
        let schema = approval_audit_schema(approval.approved);
        let id = self.ids.next_event_id();
        let timestamp = self.stamp(now);
        let root_trace_id = self.ids.next_uuid();
        let audit_event = build_system_event(
            schema,
            approval_audit_payload(&approval, &pending.ask.principal, &approver),
            None,
            EventKind::Fact,
            &self.bus_id,
            self.system_thing_id,
            id,
            root_trace_id,
            timestamp,
        );
        self.dispatch_system(audit_event, now, effects);

        match approval_denial_detail(&approval) {
            None => {
                effects.push(KernelEffect::ResolveAsk {
                    approval_id: approval.approval_id,
                    approved: true,
                    detail: None,
                });
                self.resume_ask(pending, now, effects);
            }
            Some(detail) => {
                let correlation_id = pending.ask.correlation_id;
                effects.push(KernelEffect::ResolveAsk {
                    approval_id: approval.approval_id,
                    approved: false,
                    detail: Some(detail.clone()),
                });
                self.emit_rejection(
                    &pending.request,
                    correlation_id,
                    RejectionReason::Denied { detail },
                    now,
                    effects,
                );
            }
        }

        Ok(())
    }
}

/// Advances the pure core by one input at the explicit virtual time `now`.
///
/// Total and deterministic: the same `(state, input, now)` always yields the same state and
/// the same effects. Time only moves when the caller says so, so a simulation can fast-
/// forward across weeks of TTL expiries, `Ask` timeouts and hardware swaps in microseconds.
///
/// **Atomic.** Every arm validates before it mutates, and the one thing that runs first —
/// the virtual-clock expiry sweep — is checkpointed, so a rejected input leaves the state
/// exactly as it found it and never discards effects it already produced. A rejected step
/// therefore changes nothing at all; use [`KernelInput::Tick`] to advance time on its own.
pub fn step(
    state: &mut KernelState,
    input: KernelInput,
    now: DateTime<Utc>,
) -> Result<Vec<KernelEffect>, CoreError> {
    // Mutations that can precede an input's own validation are undone on rejection: the
    // virtual-clock expiry sweep, and — for a `Request` — the correlation ring and the rate
    // limiter, which are written before the per-principal caps are checked. Nothing is cloned
    // wholesale: only the entries the sweep actually expired are moved into the undo record.
    let is_request = matches!(
        input,
        KernelInput::Request { .. }
            | KernelInput::RequestForCaller { .. }
            | KernelInput::RequestApproval { .. }
    );
    let mut undo = ExpiryUndo {
        ids: state.ids,
        clock: state.clock,
        expired_asks: Vec::new(),
        expired_requests: Vec::new(),
        seen_correlations: is_request.then(|| state.seen_correlations.clone()),
        rate_limiter: is_request.then(|| state.rate_limiter.clone()),
    };
    let skip_approval = match &input {
        KernelInput::SubmitApproval { approval, .. } => Some(approval.approval_id),
        _ => None,
    };

    let mut effects = Vec::new();
    state.expire_pending(now, &mut effects, &mut undo, skip_approval);
    if let Err(err) = apply_input(state, input, now, &mut effects) {
        state.ids = undo.ids;
        state.clock = undo.clock;
        for (approval_id, entry) in undo.expired_asks {
            state.pending_asks.insert(approval_id, entry);
        }
        for (correlation_id, entry) in undo.expired_requests {
            state.pending_requests.insert(correlation_id, entry);
        }
        if let Some(ring) = undo.seen_correlations {
            state.seen_correlations = ring;
        }
        if let Some(limiter) = undo.rate_limiter {
            state.rate_limiter = limiter;
        }
        return Err(err);
    }
    Ok(effects)
}

/// The bounded undo record of a rejected step.
struct ExpiryUndo {
    ids: IdGen,
    clock: MonotonicClock,
    expired_asks: Vec<(Uuid, PendingAsk)>,
    expired_requests: Vec<(CorrelationId, PendingRequest)>,
    seen_correlations: Option<KernelCorrelationRing>,
    rate_limiter: Option<KernelRateLimiter>,
}

fn apply_input(
    state: &mut KernelState,
    input: KernelInput,
    now: DateTime<Utc>,
    effects: &mut Vec<KernelEffect>,
) -> Result<(), CoreError> {
    match input {
        KernelInput::RegisterPrincipal {
            principal,
            kind,
            subscriber_class,
        } => {
            state
                .grants
                .register_principal(principal, kind, subscriber_class);
        }
        KernelInput::RegisterPolicyPrincipal { principal } => {
            state.grants.register_policy_principal(principal);
        }
        KernelInput::UnregisterPolicyPrincipal { principal } => {
            state.grants.unregister_policy_principal(&principal);
        }
        KernelInput::SetPolicyActive { active } => {
            state.grants.set_policy_active(active);
        }
        KernelInput::AllowReadingNewCritical { principal } => {
            state.grants.allow_reading_new_critical(principal);
        }
        KernelInput::SetCriticalRule { principal, rule } => {
            state.grants.set_critical_rule(principal, rule);
        }
        KernelInput::AddGrant { grant } => {
            // The stamp advances the virtual clock past the grant, so a mount in the same
            // virtual instant is still strictly newer and keeps its H3 protection.
            let stamp = state.stamp(now);
            state.grants.add_grant(grant, stamp)?;
        }
        KernelInput::AddGrantAs { actor, grant } => {
            let stamp = state.stamp(now);
            state.grants.add_grant_as(&actor, grant, stamp)?;
        }
        KernelInput::RevokeGrant { grant_id, actor } => {
            state.grants.revoke_grant(grant_id, &actor)?;
        }
        KernelInput::RevokeAllForPrincipal { principal, actor } => {
            state.grants.revoke_all_for_principal(&principal, &actor)?;
        }
        KernelInput::AddRevokingDeny { grant } => {
            let mut ids = state.ids;
            let stamp = state.stamp(now);
            let epoch = state.grants.add_revoking_deny(grant, &mut ids, stamp)?;
            state.ids = ids;
            let _ = epoch;
        }
        KernelInput::Delegate {
            parent,
            child,
            requested_bus_grants,
            requested_sandbox,
            parent_sandbox,
        } => {
            let mut ids = state.ids;
            let effective = state.grants.delegate_for_child(
                &parent,
                &child,
                &requested_bus_grants,
                &requested_sandbox,
                &parent_sandbox,
                &state.paths,
                now,
                &mut ids,
            )?;
            state.ids = ids;
            state
                .grants
                .install_delegated_grants(&parent, &child, &effective)?;
        }
        KernelInput::RegisterSchema { principal, schema } => {
            let bus_path = system_bus_path();
            let mounted_at = state.paths.mounted_at(state.system_thing_id, &bus_path);
            authorize_register_schema(
                &state.grants,
                RegisterSchemaInputs {
                    principal: &principal,
                    principal_kind: state.grants.principal_kind(&principal),
                    principal_class: state.grants.subscriber_class(&principal),
                    system_thing_id: state.system_thing_id,
                    bus_path: &bus_path,
                    thing_mounted_at: mounted_at,
                    now,
                },
                &schema,
            )?;
            state.schemas.register(schema)?;
        }
        KernelInput::MountThing {
            path,
            schemas_emitted,
            schemas_accepted,
            owner,
        } => {
            let thing_id = state.ids.next_thing_id(1);
            let timestamp = state.stamp(now);
            state.paths.register_known(
                path,
                schemas_emitted,
                schemas_accepted,
                owner,
                thing_id,
                timestamp,
            )?;
        }
        KernelInput::MountAlias {
            principal,
            thing_id,
            destination,
        } => {
            let record = state
                .paths
                .get(thing_id)
                .ok_or_else(|| CoreError::ThingNotFound(thing_id.to_string()))?;
            let source_path = mount_source_path(&record).clone();
            let thing_mounted_at = state.paths.mounted_at(thing_id, &source_path);
            authorize_mount(
                &state.grants,
                MountInputs {
                    principal: &principal,
                    principal_kind: state.grants.principal_kind(&principal),
                    principal_class: state.grants.subscriber_class(&principal),
                    thing_id,
                    source_path: &source_path,
                    destination_path: &destination,
                    thing_mounted_at,
                    now,
                },
            )?;
            let timestamp = state.stamp(now);
            state.paths.mount_alias(thing_id, destination, timestamp)?;
        }
        KernelInput::RenamePath { principal, from, to } => {
            let thing_id = state
                .paths
                .resolve(&from)
                .ok_or_else(|| CoreError::PathNotFound(from.to_string()))?;
            let thing_mounted_at = state.paths.mounted_at(thing_id, &from);
            authorize_mount(
                &state.grants,
                MountInputs {
                    principal: &principal,
                    principal_kind: state.grants.principal_kind(&principal),
                    principal_class: state.grants.subscriber_class(&principal),
                    thing_id,
                    source_path: &from,
                    destination_path: &to,
                    thing_mounted_at,
                    now,
                },
            )?;
            let timestamp = state.stamp(now);
            state.paths.rename(&from, to, timestamp)?;
        }
        KernelInput::Unmount { path } => {
            state.paths.unmount(&path)?;
        }
        KernelInput::UnmountOwnedBy { owner } => {
            for (thing_id, _) in state.paths.unmount_owned_by(&owner) {
                retained_remove_thing(&mut state.retained, thing_id);
            }
        }
        KernelInput::ReplaceHardware { path } => {
            let new_uuid = state.ids.next_uuid();
            let timestamp = state.stamp(now);
            let result = state.paths.replace_hardware(&path, new_uuid, timestamp)?;
            retained_remove_thing(&mut state.retained, result.previous_id);
        }
        KernelInput::Subscribe { route } => {
            // C5 + M4: one definition of attach-time normalization.
            let registered_class = state.grants.registered_subscriber_class(&route.subscriber);
            let route = normalize_route(route, registered_class);

            if route.filter.include_retained {
                let plan = decide_retained_replay(
                    &state.grants,
                    &state.paths,
                    &state.schemas,
                    RetainedReplayInputs {
                        route: &route,
                        retained: &state.retained,
                        now,
                    },
                );
                for delivery in plan.deliveries {
                    effects.push(KernelEffect::DeliverEvent {
                        route_id: route.id,
                        event: delivery.event,
                    });
                }
                evict_stale_retained(&mut state.retained, &plan.stale, &state.paths);
            }

            state.routes.insert(route.id, route);
        }
        KernelInput::Unsubscribe { route_id } => {
            state.routes.remove(&route_id);
        }
        KernelInput::Emit { event } => {
            state.step_emit(event, false, now, effects)?;
        }
        KernelInput::PhysicalControl { event } => {
            state.step_emit(event, true, now, effects)?;
        }
        KernelInput::RequestApproval { event, reason } => {
            crate::safety::validate_reason(&reason)?;
            state.step_request(event, None, Some(reason), now, effects)?;
        }
        KernelInput::Request { event } => {
            state.step_request(event, None, None, now, effects)?;
        }
        KernelInput::RequestForCaller { actor, event } => {
            state.step_request(event, Some(actor), None, now, effects)?;
        }
        KernelInput::AllowActingForCallers { principal } => {
            state.grants.allow_acting_for_callers(principal);
        }
        KernelInput::SubmitApproval {
            approver,
            approval,
            caused_by,
        } => {
            state.step_submit_approval(approver, approval, caused_by, now, effects)?;
        }
        KernelInput::Tick => {}
    }

    Ok(())
}
