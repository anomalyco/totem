//! Immutable Thing identities and the mutable hierarchical Path tree.
//!
//! Enforces Invariant 1: identity is not the path. Every Thing has an immutable
//! UUIDv7 identifier plus a monotonic generation counter. Paths are mutable
//! mounts pointing at a `ThingId`, and a single Thing may have multiple aliases.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, TimeZone, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::CoreError;
use crate::grant::PrincipalId;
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

/// Validated absolute path in the Totem tree, e.g. `/zones/alpha/unit-1`.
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

/// Glob pattern over Totem paths supporting exact segments, `*` (single segment),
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

/// Result returned when hardware backing a Thing is explicitly replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReplacementResult {
    pub previous_id: ThingId,
    pub new_id: ThingId,
    pub rebound_paths: Vec<Path>,
}

#[derive(Debug, Default)]
struct PathTreeState {
    path_to_id: BTreeMap<Path, ThingId>,
    things: HashMap<ThingId, ThingRecord>,
    /// Reverse index of `path_to_id`, maintained by every mutation so lookups by
    /// `ThingId` are O(1) instead of a scan over every mount. Each per-Thing vector is
    /// kept sorted by `Path`, so it yields the same lexicographic order that iterating
    /// `path_to_id` produced. An entry is dropped as soon as its last mount goes away.
    id_to_paths: HashMap<ThingId, Vec<Path>>,
}

impl PathTreeState {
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
}

/// In-memory mapping between mutable `Path` mounts and immutable `ThingId`s.
///
/// Stores nothing on disk.
#[derive(Debug, Default)]
pub struct PathTree {
    state: RwLock<PathTreeState>,
}

impl PathTree {
    /// Creates an empty in-memory `PathTree`.
    pub fn new() -> Self {
        Self::default()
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

    /// Registers a new Thing at `primary_path` owned by `owner`, minting a fresh `ThingId`.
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
        let mut guard = self.state.write();
        if guard.path_to_id.contains_key(&primary_path) {
            return Err(CoreError::PathAlreadyMounted(primary_path.to_string()));
        }
        let thing_id = ThingId::mint();
        let now = monotonic_utc_now();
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
        guard.index_mount(thing_id, primary_path.clone());
        guard.path_to_id.insert(primary_path, thing_id);
        guard.things.insert(thing_id, record);
        Ok(thing_id)
    }

    /// Returns the registered owner principal for `thing_id`, if any.
    pub fn owner_of(&self, thing_id: ThingId) -> Option<PrincipalId> {
        self.state
            .read()
            .things
            .get(&thing_id)
            .and_then(|rec| rec.owner.clone())
    }

    /// Adds an additional alias path pointing to an existing `ThingId`.
    pub fn mount_alias(&self, thing_id: ThingId, alias: Path) -> Result<(), CoreError> {
        let mut guard = self.state.write();
        if guard.path_to_id.contains_key(&alias) {
            return Err(CoreError::PathAlreadyMounted(alias.to_string()));
        }
        let record = guard
            .things
            .get_mut(&thing_id)
            .ok_or_else(|| CoreError::ThingNotFound(thing_id.to_string()))?;
        let now = monotonic_utc_now();
        record.aliases.push(alias.clone());
        record
            .mount_timestamps
            .insert(alias.as_str().to_string(), now);
        guard.index_mount(thing_id, alias.clone());
        guard.path_to_id.insert(alias, thing_id);
        Ok(())
    }

    /// Moves a mounted path `from` to `to`, keeping the exact same `ThingId`.
    pub fn rename(&self, from: &Path, to: Path) -> Result<ThingId, CoreError> {
        let mut guard = self.state.write();
        if guard.path_to_id.contains_key(&to) {
            return Err(CoreError::PathAlreadyMounted(to.to_string()));
        }
        let thing_id = guard
            .path_to_id
            .remove(from)
            .ok_or_else(|| CoreError::PathNotFound(from.to_string()))?;
        let now = monotonic_utc_now();
        if let Some(record) = guard.things.get_mut(&thing_id) {
            if &record.primary_path == from {
                record.primary_path = to.clone();
            } else {
                record.aliases.retain(|p| p != from);
                record.aliases.push(to.clone());
            }
            record.mount_timestamps.remove(from.as_str());
            record.mount_timestamps.insert(to.as_str().to_string(), now);
        }
        guard.index_unmount(thing_id, from);
        guard.index_mount(thing_id, to.clone());
        guard.path_to_id.insert(to, thing_id);
        Ok(thing_id)
    }

    /// Removes a single path mount. If the primary path is removed and an alias
    /// exists, the first alias becomes primary; if no mounts remain, the Thing
    /// stays recorded by `ThingId` with no active mounts.
    pub fn unmount(&self, path: &Path) -> Result<ThingId, CoreError> {
        let mut guard = self.state.write();
        let thing_id = guard
            .path_to_id
            .remove(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        guard.index_unmount(thing_id, path);
        if let Some(record) = guard.things.get_mut(&thing_id) {
            record.mount_timestamps.remove(path.as_str());
            if &record.primary_path == path {
                if !record.aliases.is_empty() {
                    record.primary_path = record.aliases.remove(0);
                }
            } else {
                record.aliases.retain(|p| p != path);
            }
        }
        Ok(thing_id)
    }

    /// Explicitly replaces the backing hardware mounted at `path`.
    ///
    /// Mints a brand-new `ThingId` (fresh UUIDv7 and incremented generation)
    /// and rebinds `path` and its aliases to the new identity. Old grants pinned
    /// to `previous_id` are never transferred.
    pub fn replace_hardware(&self, path: &Path) -> Result<ReplacementResult, CoreError> {
        let mut guard = self.state.write();
        let previous_id = *guard
            .path_to_id
            .get(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        let previous = guard
            .things
            .get(&previous_id)
            .cloned()
            .ok_or_else(|| CoreError::ThingNotFound(previous_id.to_string()))?;

        let new_id = previous_id.mint_replacement();
        let now = monotonic_utc_now();

        let mut rebound_paths = Vec::with_capacity(1 + previous.aliases.len());
        rebound_paths.push(previous.primary_path.clone());
        rebound_paths.extend(previous.aliases.iter().cloned());

        let mut mount_timestamps = BTreeMap::new();
        for p in &rebound_paths {
            if let Some(previous_owner) = guard.path_to_id.insert(p.clone(), new_id) {
                if previous_owner != previous_id {
                    // The record's path list can name a path another Thing has since taken
                    // over (a record keeps its `primary_path` after its last mount is
                    // removed). Keep the reverse index an exact inverse of `path_to_id`, so
                    // `paths_for` / `has_mounts` never report a mount that no longer exists.
                    guard.index_unmount(previous_owner, p);
                }
            }
            guard.index_mount(new_id, p.clone());
            mount_timestamps.insert(p.as_str().to_string(), now);
        }
        // Invariant 1: the replaced Thing keeps NO active mounts, so its reverse-index
        // entry goes away with them.
        guard.id_to_paths.remove(&previous_id);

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
        guard.things.insert(new_id, new_record);

        // Invariant 1: the replaced Thing keeps NO active mounts. `path_to_id` no longer points
        // at `previous_id` and its reverse-index entry was dropped above, so `paths_for(previous_id)`
        // is empty; clearing its aliases and per-mount timestamps makes `mounted_at(previous_id, ..)`
        // return `None` as well, so no stale retained state or mount metadata from the
        // decommissioned hardware can leak.
        if let Some(previous_record) = guard.things.get_mut(&previous_id) {
            previous_record.aliases.clear();
            previous_record.mount_timestamps.clear();
        }

        Ok(ReplacementResult {
            previous_id,
            new_id,
            rebound_paths,
        })
    }

    /// Resolves a path to its currently mounted `ThingId`.
    pub fn resolve(&self, path: &Path) -> Option<ThingId> {
        self.state.read().path_to_id.get(path).copied()
    }

    /// Returns all currently mounted paths (primary + aliases) for `thing_id`.
    ///
    /// O(1) in the number of mounts in the tree: one hash lookup plus a clone of this
    /// Thing's own paths. The order is lexicographic by `Path`, identical to the order a
    /// scan of the path index produced.
    pub fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        let guard = self.state.read();
        guard.id_to_paths.get(&thing_id).cloned().unwrap_or_default()
    }

    /// Returns the primary path of `thing_id`, or `None` if it is not registered.
    ///
    /// Cheaper than `get`: one hash lookup and one `Path` clone, no record clone.
    pub fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        self.state
            .read()
            .things
            .get(&thing_id)
            .map(|rec| rec.primary_path.clone())
    }

    /// Returns `true` if `thing_id` currently has at least one mounted path.
    ///
    /// O(1) via the reverse index; equivalent to `!paths_for(thing_id).is_empty()`.
    pub fn has_mounts(&self, thing_id: ThingId) -> bool {
        self.state
            .read()
            .id_to_paths
            .get(&thing_id)
            .is_some_and(|paths| !paths.is_empty())
    }

    /// Returns the `ThingRecord` for `thing_id`, if registered.
    pub fn get(&self, thing_id: ThingId) -> Option<ThingRecord> {
        self.state.read().things.get(&thing_id).cloned()
    }

    /// Returns the timestamp at which `thing_id` was mounted at `path`, or `None` if
    /// `thing_id` is unknown or not currently mounted at `path` (which `GrantTable`
    /// treats fail-safely as newly mounted).
    pub fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        let guard = self.state.read();
        let record = guard.things.get(&thing_id)?;
        record.mount_timestamps.get(path.as_str()).copied()
    }

    /// Lists all active Thing records that currently have at least one mounted path.
    pub fn list(&self) -> Vec<ThingRecord> {
        let guard = self.state.read();
        guard
            .things
            .values()
            .filter(|rec| {
                guard
                    .id_to_paths
                    .get(&rec.thing_id)
                    .is_some_and(|paths| !paths.is_empty())
            })
            .cloned()
            .collect()
    }

    /// Returns all `(Path, ThingId)` mounts matching `glob`.
    pub fn match_glob(&self, glob: &PathGlob) -> Vec<(Path, ThingId)> {
        let guard = self.state.read();
        guard
            .path_to_id
            .iter()
            .filter(|(p, _)| glob.matches(p))
            .map(|(p, id)| (p.clone(), *id))
            .collect()
    }
}
