//! Immutable Thing identities and the mutable hierarchical Path tree.
//!
//! Enforces Invariant 1: identity is not the path. Every Thing has an immutable
//! UUIDv7 identifier plus a monotonic generation counter. Paths are mutable
//! mounts pointing at a `ThingId`, and a single Thing may have multiple aliases.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use chrono::{DateTime, TimeZone, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::CoreError;
use crate::grant::PrincipalId;
use crate::kernel::{KernelPathState, PathLookup};
use crate::schema::SchemaName;

static LAST_UTC_NANOS: AtomicI64 = AtomicI64::new(0);

/// Returns a strictly monotonic UTC timestamp so ordering between grant creation
/// and subsequent Thing mounts is deterministic even within the same microsecond.
pub fn monotonic_utc_now() -> DateTime<Utc> {
    let wall = Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| Utc::now().timestamp_micros() * 1_000);
    let mut prev = LAST_UTC_NANOS.load(Ordering::Relaxed);
    loop {
        let next = if wall > prev { wall } else { prev + 1 };
        match LAST_UTC_NANOS.compare_exchange_weak(
            prev,
            next,
            Ordering::SeqCst,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Utc.timestamp_nanos(next),
            Err(observed) => prev = observed,
        }
    }
}

/// Immutable identity of a Thing: UUIDv7 plus a generation counter.
///
/// Renaming or moving a path keeps the exact same `ThingId`.
/// Explicitly replacing the backing hardware mints a brand-new `ThingId`
/// (fresh UUIDv7 and incremented generation) so old grants never silently transfer.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
pub struct ThingId {
    /// Time-sortable 128-bit UUIDv7 identifier.
    pub id: Uuid,
    /// Monotonic generation counter starting at 1.
    pub generation: u64,
}

impl ThingId {
    /// Mints a brand-new `ThingId` at generation 1.
    pub fn mint() -> Self {
        Self {
            id: Uuid::now_v7(),
            generation: 1,
        }
    }

    /// Mints a replacement `ThingId` with a fresh UUIDv7 and `generation = self.generation + 1`.
    pub fn mint_replacement(&self) -> Self {
        Self {
            id: Uuid::now_v7(),
            generation: self.generation.saturating_add(1),
        }
    }
}

impl fmt::Display for ThingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.id, self.generation)
    }
}

/// Validated absolute path in the Wrath tree, e.g. `/zones/alpha/unit-1`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(try_from = "String", into = "String")]
pub struct Path(String);

impl Path {
    /// Parses and validates an absolute path.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        if !s.starts_with('/') {
            return Err(CoreError::InvalidPath {
                path: s.to_string(),
                reason: "must start with '/'".to_string(),
            });
        }
        if s == "/" {
            return Ok(Self("/".to_string()));
        }
        if s.ends_with('/') {
            return Err(CoreError::InvalidPath {
                path: s.to_string(),
                reason: "must not end with '/'".to_string(),
            });
        }
        for seg in s[1..].split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(CoreError::InvalidPath {
                    path: s.to_string(),
                    reason: format!("invalid segment '{seg}'"),
                });
            }
            if !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(CoreError::InvalidPath {
                    path: s.to_string(),
                    reason: format!("segment '{seg}' contains unsupported characters"),
                });
            }
        }
        Ok(Self(s.to_string()))
    }

    /// Returns the raw string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the path segments (empty for root `/`).
    pub fn segments(&self) -> Vec<&str> {
        if self.0 == "/" {
            Vec::new()
        } else {
            self.0[1..].split('/').collect()
        }
    }

    /// Returns `true` if `self` is equal to `prefix` or nested under `prefix`.
    pub fn is_under(&self, prefix: &Path) -> bool {
        if prefix.0 == "/" {
            return true;
        }
        if self.0 == prefix.0 {
            return true;
        }
        self.0.starts_with(&prefix.0) && self.0.as_bytes().get(prefix.0.len()) == Some(&b'/')
    }
}

impl TryFrom<String> for Path {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Path> for String {
    fn from(value: Path) -> Self {
        value.0
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Zero-allocation iterator over the `/`-separated segments of a path or glob string.
///
/// Yields nothing for the root `/`, mirroring `Path::segments` and `PathGlob::segments`
/// without building a `Vec`. Used by the hot `PathGlob::matches` comparison.
enum SegmentIter<'a> {
    Root,
    Split(std::str::Split<'a, char>),
}

impl<'a> Iterator for SegmentIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        match self {
            SegmentIter::Root => None,
            SegmentIter::Split(iter) => iter.next(),
        }
    }
}

/// Builds a `SegmentIter` over `raw`, which must start with `/`.
fn segment_iter(raw: &str) -> SegmentIter<'_> {
    if raw == "/" {
        SegmentIter::Root
    } else {
        SegmentIter::Split(raw[1..].split('/'))
    }
}

/// Glob pattern over Wrath paths supporting exact segments, `*` (single segment),
/// and trailing `/**` (recursive subtree).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(try_from = "String", into = "String")]
pub struct PathGlob(String);

impl PathGlob {
    /// Parses and validates a path glob pattern.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        if !s.starts_with('/') {
            return Err(CoreError::InvalidPathGlob {
                glob: s.to_string(),
                reason: "must start with '/'".to_string(),
            });
        }
        if s == "/" || s == "/**" {
            return Ok(Self(s.to_string()));
        }
        if s.ends_with('/') {
            return Err(CoreError::InvalidPathGlob {
                glob: s.to_string(),
                reason: "must not end with '/'".to_string(),
            });
        }
        let segs: Vec<&str> = s[1..].split('/').collect();
        for (idx, seg) in segs.iter().enumerate() {
            if seg.is_empty() || *seg == "." || *seg == ".." {
                return Err(CoreError::InvalidPathGlob {
                    glob: s.to_string(),
                    reason: format!("invalid segment '{seg}'"),
                });
            }
            if *seg == "**" {
                if idx + 1 != segs.len() {
                    return Err(CoreError::InvalidPathGlob {
                        glob: s.to_string(),
                        reason: "'**' is only allowed as the final segment".to_string(),
                    });
                }
                continue;
            }
            if *seg == "*" {
                continue;
            }
            if !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err(CoreError::InvalidPathGlob {
                    glob: s.to_string(),
                    reason: format!("segment '{seg}' contains unsupported characters"),
                });
            }
        }
        Ok(Self(s.to_string()))
    }

    /// Returns a glob matching every path (`/**`).
    pub fn any() -> Self {
        Self("/**".to_string())
    }

    /// Returns the raw glob string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the pattern segments.
    pub fn segments(&self) -> Vec<&str> {
        if self.0 == "/" {
            Vec::new()
        } else {
            self.0[1..].split('/').collect()
        }
    }

    /// Returns `true` if `path` matches this glob.
    ///
    /// Compares segment by segment over `str::split('/')` iterators with no heap
    /// allocation: this runs for every grant target check and every route filter check.
    /// The result is identical to comparing `self.segments()` against `path.segments()`:
    /// a trailing `**` matches any equal-or-deeper path whose prefix segments are
    /// compatible, `*` matches exactly one segment, and a non-recursive glob needs the
    /// same number of segments as the path.
    pub fn matches(&self, path: &Path) -> bool {
        if self.0 == "/**" {
            return true;
        }
        let mut pat = segment_iter(&self.0);
        let mut seg = segment_iter(&path.0);

        // `self.0` always starts with `/`, so a final `**` segment means the string ends
        // with "/**"; `/**` itself already returned above.
        if self.0.ends_with("/**") {
            loop {
                match pat.next() {
                    // Prefix exhausted without reaching `**` (only possible for an empty
                    // prefix): every path matches.
                    None => return true,
                    // The recursive tail: any remaining path segments are accepted. `**` is
                    // only ever the final segment of a validated glob, so anything after it
                    // would have been compared literally and can never match.
                    Some("**") => return pat.next().is_none(),
                    Some(p) => match seg.next() {
                        // Path is shallower than the glob prefix.
                        None => return false,
                        Some(s) => {
                            if p != "*" && p != s {
                                return false;
                            }
                        }
                    },
                }
            }
        }

        // Non-recursive: the segment counts must be equal and every pair compatible.
        loop {
            match (pat.next(), seg.next()) {
                (None, None) => return true,
                (Some(p), Some(s)) => {
                    if p != "*" && p != s {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    /// Specificity ranking tuple used for deterministic grant resolution.
    ///
    /// Higher values are more specific:
    /// `(has_no_recursive_wildcard, literal_prefix_segments, literal_segments, raw_len)`.
    pub fn specificity(&self) -> (u8, usize, usize, usize) {
        let segs = self.segments();
        let has_recursive = segs.last() == Some(&"**");
        let literal_prefix = segs
            .iter()
            .take_while(|s| **s != "*" && **s != "**")
            .count();
        let literal_total = segs.iter().filter(|s| **s != "*" && **s != "**").count();
        let no_recursive_score = if has_recursive { 0 } else { 1 };
        (no_recursive_score, literal_prefix, literal_total, self.0.len())
    }

    /// Conservative subset check: returns `true` only when every path matched
    /// by `self` is guaranteed to also be matched by `parent`.
    pub fn is_subset_of(&self, parent: &PathGlob) -> bool {
        if parent.0 == "/**" {
            return true;
        }
        let child_segs = self.segments();
        let parent_segs = parent.segments();
        let child_recursive = child_segs.last() == Some(&"**");
        let parent_recursive = parent_segs.last() == Some(&"**");

        if parent_recursive {
            let parent_prefix = &parent_segs[..parent_segs.len() - 1];
            let child_core = if child_recursive {
                &child_segs[..child_segs.len() - 1]
            } else {
                &child_segs[..]
            };
            if child_core.len() < parent_prefix.len() {
                return false;
            }
            return parent_prefix
                .iter()
                .zip(child_core.iter())
                .all(|(p, c)| *p == "*" || p == c);
        }

        if child_recursive || child_segs.len() != parent_segs.len() {
            return false;
        }

        parent_segs
            .iter()
            .zip(child_segs.iter())
            .all(|(p, c)| *p == "*" || p == c)
    }
}

impl TryFrom<String> for PathGlob {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PathGlob> for String {
    fn from(value: PathGlob) -> Self {
        value.0
    }
}

impl fmt::Display for PathGlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Snapshot of a registered Thing in the `PathTree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ThingRecord {
    pub thing_id: ThingId,
    pub primary_path: Path,
    pub aliases: Vec<Path>,
    pub schemas_emitted: Vec<SchemaName>,
    pub schemas_accepted: Vec<SchemaName>,
    /// Principal owning this Thing (authorized to answer requests targeting it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PrincipalId>,
    pub created_at: DateTime<Utc>,
    /// Per-mount timestamps keyed by path string so newly mounted aliases are tracked.
    pub mount_timestamps: BTreeMap<String, DateTime<Utc>>,
}

/// The identity a path last had under its owner, remembered after the Thing's mounts go.
///
/// A Thing's identity is its owner plus its primary path: when the same owner mounts the same
/// path again (after a hub restart, or after its Adapter was stopped and started), it gets
/// this exact `ThingId` back, and its first mount time, so grants pinned to it keep matching
/// and it is not treated as newly mounted. Explicitly replacing the hardware, renaming the
/// path, or forgetting the identity are the only ways it changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownThing {
    /// The identity a registration at this path by `owner` takes.
    pub thing_id: ThingId,
    /// The principal that registered it; another owner never inherits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<PrincipalId>,
    /// When this identity was first mounted at this path.
    pub since: DateTime<Utc>,
}

/// Durable record of [`KnownThing`]s, written by the host as identities are learned and
/// forgotten so they survive a restart.
///
/// Calls arrive in the order the identities changed. `known` is the identity now remembered
/// for `path`, or `None` once it is forgotten.
pub trait IdentityJournal: Send + Sync {
    /// Records the identity now remembered for `path`.
    fn record(&self, path: &Path, known: Option<&KnownThing>);
}

/// Durable primary mounts, in mutation order. Claims last only for one adapter launch.
pub trait MountJournal: Send + Sync {
    /// Inserts or refreshes the mount at the record's primary path.
    fn record_mount(&self, record: &ThingRecord);
    /// Removes any saved mount at this primary path.
    fn remove_mount(&self, path: &Path);
}

/// Result returned when hardware backing a Thing is explicitly replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReplacementResult {
    pub previous_id: ThingId,
    pub new_id: ThingId,
    pub rebound_paths: Vec<Path>,
}

#[derive(Default)]
struct JournalSlot {
    identities: Option<Arc<dyn IdentityJournal>>,
    mounts: Option<Arc<dyn MountJournal>>,
}

impl fmt::Debug for JournalSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalSlot")
            .field("identities", &self.identities.is_some())
            .field("mounts", &self.mounts.is_some())
            .finish()
    }
}

/// In-memory mapping between mutable `Path` mounts and immutable `ThingId`s.
///
/// Stores nothing on disk itself. This is the imperative shell around
/// [`KernelPathState`]: it supplies the ambient clock and identity, and delegates every
/// mount mutation to the pure core. Identities the core learns or forgets are handed to an
/// attached [`IdentityJournal`] and primary mounts to the [`MountJournal`], in order.
#[derive(Debug, Default)]
pub struct PathTree {
    state: RwLock<KernelPathState>,
    /// Taken while the state guard is still held, so journal calls keep the order of the
    /// changes even though they run after the guard is released.
    journal: RwLock<JournalSlot>,
}

impl PathTree {
    /// Creates an empty in-memory `PathTree`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches the journal that keeps learned identities; replaces any earlier one.
    pub fn set_identity_journal(&self, journal: Arc<dyn IdentityJournal>) {
        self.journal.write().identities = Some(journal);
    }

    /// Attaches the host's durable mount journal.
    pub fn set_mount_journal(&self, journal: Arc<dyn MountJournal>) {
        self.journal.write().mounts = Some(journal);
    }

    /// Each edit affects one Thing. Compare its primary record on both sides of the edit,
    /// including when an alias becomes primary. A claim alone changes neither journal.
    fn mutate<T>(
        &self,
        path: &Path,
        change: impl FnOnce(&mut KernelPathState) -> Result<(ThingId, T), CoreError>,
    ) -> Result<T, CoreError> {
        let mut state = self.state.write();
        let previous = state
            .resolve(path)
            .and_then(|id| state.get(id))
            .filter(|r| state.resolve(&r.primary_path) == Some(r.thing_id));
        let primary = previous.as_ref().map_or(path, |r| &r.primary_path);
        let known = state.known(primary).cloned();
        let (id, result) = change(&mut state)?;
        let current = state
            .get(id)
            .filter(|r| state.resolve(&r.primary_path) == Some(id));
        if previous == current {
            return Ok(result);
        }
        let moved =
            previous.is_some() && current.as_ref().is_some_and(|r| &r.primary_path != primary);
        let identity = state.known(primary).cloned();
        let new_identity = current
            .as_ref()
            .filter(|_| moved)
            .and_then(|r| state.known(&r.primary_path).cloned());
        let journal = self.journal.write();
        drop(state);
        if let Some(ids) = &journal.identities {
            if known != identity {
                ids.record(primary, identity.as_ref());
            }
            if let (Some(record), Some(new)) = (&current, &new_identity) {
                ids.record(&record.primary_path, Some(new));
            }
        }
        if let Some(mounts) = &journal.mounts {
            if previous.is_some() && (moved || current.is_none()) {
                mounts.remove_mount(primary);
            }
            if let Some(record) = &current {
                mounts.record_mount(record);
            }
        }
        Ok(result)
    }

    /// Remembers `known` as the identity of `path`, as the host loaded it from its journal.
    ///
    /// Ignored while `path` is mounted: the live mount is what the path is now. Nothing is
    /// journaled, since the identity came from the journal.
    pub fn remember(&self, path: Path, known: KnownThing) {
        self.state.write().remember(path, known);
    }

    /// The identity remembered for `path`, mounted or not.
    pub fn known(&self, path: &Path) -> Option<KnownThing> {
        self.state.read().known(path).cloned()
    }

    /// Every remembered identity, ordered by path.
    pub fn known_identities(&self) -> Vec<(Path, KnownThing)> {
        self.state.read().known_identities()
    }

    /// Forgets the identity of every unmounted Thing owned by `owner` or one of its children,
    /// so a later registration at those paths mints a new one. Returns the paths forgotten.
    pub fn forget_owned_by(&self, owner: &PrincipalId) -> Vec<Path> {
        let mut state = self.state.write();
        let forgotten = state.forget_owned_by(owner);
        let journal = self.journal.write();
        drop(state);
        for path in &forgotten {
            if let Some(ids) = &journal.identities {
                ids.record(path, None);
            }
            if let Some(mounts) = &journal.mounts {
                mounts.remove_mount(path);
            }
        }
        forgotten
    }

    /// Restores a remembered Thing before its Adapter starts. Nothing is journaled.
    pub fn restore_owned_unclaimed(
        &self,
        path: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
        owner: PrincipalId,
        aliases: Vec<Path>,
    ) -> Result<ThingId, CoreError> {
        let mut state = self.state.write();
        let id = state.restore_owned_unclaimed(path, emitted, accepted, owner)?;
        for alias in aliases {
            if let Err(error) = state.mount_alias(id, alias.clone(), monotonic_utc_now()) {
                tracing::warn!(%alias, %error, "could not restore an alternate path");
            }
        }
        Ok(id)
    }

    pub(crate) fn read_mounts(&self) -> parking_lot::RwLockReadGuard<'_, KernelPathState> {
        self.state.read()
    }

    /// Whether the mounted Thing has a live claim.
    pub fn is_claimed(&self, id: ThingId) -> bool {
        self.state.read().is_claimed(id)
    }

    /// Keeps the owner's mounts but stops accepting requests for them.
    pub fn clear_claims_for_owner(&self, owner: &PrincipalId) {
        self.state.write().clear_claims_for_owner(owner);
    }

    /// Registers a new Thing at `primary_path`, minting a fresh `ThingId`.
    pub fn register(
        &self,
        primary_path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> Result<ThingId, CoreError> {
        self.register_with_owner(primary_path, schemas_emitted, schemas_accepted, None)
    }

    /// Claims a primary path for its owner, refreshing its schemas on repeated registration.
    pub fn register_owned(
        &self,
        primary_path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        owner: PrincipalId,
    ) -> Result<ThingId, CoreError> {
        self.register_with_owner(primary_path, schemas_emitted, schemas_accepted, Some(owner))
    }

    fn register_with_owner(
        &self,
        primary_path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
    ) -> Result<ThingId, CoreError> {
        self.mutate(&primary_path, |state| {
            let id = state.register_known(
                primary_path.clone(),
                schemas_emitted,
                schemas_accepted,
                owner,
                ThingId::mint(),
                monotonic_utc_now(),
            )?;
            Ok((id, id))
        })
    }

    /// Returns the registered owner principal for `thing_id`, if any.
    pub fn owner_of(&self, thing_id: ThingId) -> Option<PrincipalId> {
        self.state.read().owner_of(thing_id)
    }

    /// Adds an additional alias path pointing to an existing `ThingId`.
    pub fn mount_alias(&self, thing_id: ThingId, alias: Path) -> Result<(), CoreError> {
        self.mutate(&alias, |state| {
            state.mount_alias(thing_id, alias.clone(), monotonic_utc_now())?;
            Ok((thing_id, ()))
        })
    }

    /// Moves a mounted path `from` to `to`, keeping the exact same `ThingId`.
    pub fn rename(&self, from: &Path, to: Path) -> Result<ThingId, CoreError> {
        self.mutate(from, |state| {
            let id = state.rename(from, to, monotonic_utc_now())?;
            Ok((id, id))
        })
    }

    /// Removes a single path mount. If the primary path is removed and an alias
    /// exists, the first alias becomes primary; if no mounts remain, the Thing
    /// stays recorded by `ThingId` with no active mounts.
    pub fn unmount(&self, path: &Path) -> Result<ThingId, CoreError> {
        self.mutate(path, |state| {
            let id = state.unmount(path)?;
            Ok((id, id))
        })
    }

    /// Removes every mount of every Thing owned by `owner` or by a child principal derived
    /// from it, under one guard. Records keep their `ThingId`s; see
    /// [`crate::kernel::KernelPathState::unmount_owned_by`].
    pub fn unmount_owned_by(&self, owner: &PrincipalId) -> Vec<(ThingId, Vec<Path>)> {
        self.unmount_many(|state| state.unmount_owned_by(owner))
    }

    /// Removes the unclaimed Things of exactly this owner after a full inventory.
    pub fn unmount_unclaimed_owned_by(&self, owner: &PrincipalId) -> Vec<(ThingId, Vec<Path>)> {
        self.unmount_many(|state| state.unmount_unclaimed_owned_by(owner))
    }

    fn unmount_many(
        &self,
        remove: impl FnOnce(&mut KernelPathState) -> Vec<(ThingId, Vec<Path>)>,
    ) -> Vec<(ThingId, Vec<Path>)> {
        let mut state = self.state.write();
        let removed = remove(&mut state);
        let primaries: Vec<_> = removed
            .iter()
            .filter_map(|(id, paths)| {
                state
                    .primary_path_of(*id)
                    .filter(|primary| paths.contains(primary))
            })
            .collect();
        let journal = self.journal.write();
        drop(state);
        if let Some(mounts) = &journal.mounts {
            for primary in primaries {
                mounts.remove_mount(&primary);
            }
        }
        removed
    }

    /// Unmounts `path` only when its Thing is owned by exactly `owner`, under one guard.
    /// Returns the Thing and whether that was its last mount.
    pub fn unmount_owned_path(
        &self,
        path: &Path,
        owner: &PrincipalId,
    ) -> Result<(ThingId, bool), CoreError> {
        self.mutate(path, |state| {
            let result = state.unmount_owned_path(path, owner)?;
            Ok((result.0, result))
        })
    }

    /// Explicitly replaces the backing hardware mounted at `path`.
    ///
    /// Mints a brand-new `ThingId` (fresh UUIDv7 and incremented generation)
    /// and rebinds `path` and its aliases to the new identity. Old grants pinned
    /// to `previous_id` are never transferred.
    pub fn replace_hardware(&self, path: &Path) -> Result<ReplacementResult, CoreError> {
        // Only the fresh identity bits come from the shell; the pure core derives the
        // generation under the same guard that reads the previous identity, so two concurrent
        // replacements can never install the same generation or move it backwards.
        self.mutate(path, |state| {
            let result = state.replace_hardware(path, Uuid::now_v7(), monotonic_utc_now())?;
            Ok((result.new_id, result))
        })
    }

    /// Resolves a path to its currently mounted `ThingId`.
    pub fn resolve(&self, path: &Path) -> Option<ThingId> {
        self.state.read().resolve(path)
    }

    /// Returns all currently mounted paths (primary + aliases) for `thing_id`.
    ///
    /// O(log n) in the number of Things plus a clone of this Thing's own paths. The order is
    /// lexicographic by `Path`.
    pub fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        self.state.read().paths_for(thing_id)
    }

    /// Returns the primary path of `thing_id`, or `None` if it is not registered.
    pub fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        self.state.read().primary_path_of(thing_id)
    }

    /// Returns `true` if `thing_id` currently has at least one mounted path.
    pub fn has_mounts(&self, thing_id: ThingId) -> bool {
        self.state.read().has_mounts(thing_id)
    }

    /// Returns the `ThingRecord` for `thing_id`, if registered.
    pub fn get(&self, thing_id: ThingId) -> Option<ThingRecord> {
        self.state.read().get(thing_id)
    }

    /// Returns the timestamp at which `thing_id` was mounted at `path`, or `None` if
    /// `thing_id` is unknown or not currently mounted at `path` (which `GrantTable`
    /// treats fail-safely as newly mounted).
    pub fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        self.state.read().mounted_at(thing_id, path)
    }

    /// Lists all active Thing records that currently have at least one mounted path.
    pub fn list(&self) -> Vec<ThingRecord> {
        self.state.read().list()
    }

    /// Returns all `(Path, ThingId)` mounts matching `glob`.
    pub fn match_glob(&self, glob: &PathGlob) -> Vec<(Path, ThingId)> {
        self.state.read().match_glob(glob)
    }
}

impl PathLookup for PathTree {
    fn resolve(&self, path: &Path) -> Option<ThingId> {
        PathTree::resolve(self, path)
    }
    fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        PathTree::paths_for(self, thing_id)
    }
    fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        PathTree::primary_path_of(self, thing_id)
    }
    fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        PathTree::mounted_at(self, thing_id, path)
    }
    fn has_mounts(&self, thing_id: ThingId) -> bool {
        PathTree::has_mounts(self, thing_id)
    }
}

impl PathLookup for Arc<PathTree> {
    fn resolve(&self, path: &Path) -> Option<ThingId> {
        PathTree::resolve(self, path)
    }
    fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        PathTree::paths_for(self, thing_id)
    }
    fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        PathTree::primary_path_of(self, thing_id)
    }
    fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        PathTree::mounted_at(self, thing_id, path)
    }
    fn has_mounts(&self, thing_id: ThingId) -> bool {
        PathTree::has_mounts(self, thing_id)
    }
}
