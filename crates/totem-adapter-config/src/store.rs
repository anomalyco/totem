//! On-disk store for Totem's modular configuration tree.
//!
//! The store owns a directory tree:
//!
//! ```text
//! <root>/.lock                      exclusive advisory lock, held for the store's lifetime
//! <root>/home.toml
//! <root>/rooms.toml
//! <root>/flows/<id>.toml
//! <root>/history/HEAD               highest revision ever published (high-water mark)
//! <root>/history/announced          highest revision whose audit Fact was announced
//! <root>/history/<revision zero-padded to 12 digits>/home.toml      (only if present)
//! <root>/history/<revision zero-padded to 12 digits>/rooms.toml     (only if present)
//! <root>/history/<revision zero-padded to 12 digits>/flows/<id>.toml
//! <root>/history/<revision zero-padded to 12 digits>/meta.toml
//! ```
//!
//! A state with no `home.toml` simply omits the file; likewise `rooms.toml` is omitted
//! while there are no rooms, and a `flows/` directory is omitted while there are no
//! Flows. `.lock`, `HEAD` and `announced` are store bookkeeping: they are never part of
//! the tree, never appear in a snapshot and never appear in `changed_paths`.
//!
//! # One store per root
//!
//! [`ConfigStore::open`] creates `<root>/.lock` (mode `0600`) and takes an **exclusive**
//! advisory lock on it, which it holds until the store is dropped. A second
//! [`ConfigStore`] — in this process or another one — on the same root fails fast with
//! [`ConfigError::Io`]; it never blocks and never waits. This is what makes revision
//! numbering and the pre-image/restore dance safe across processes.
//!
//! # Publish-first ordering
//!
//! Every mutation is serialised by one internal mutex and then committed in this order:
//!
//! 1. stage the target tree as a uniquely named directory `history/.rev-<uuid>`
//! 2. publish it as revision *N* (atomic rename, directory `fsync`, then the high-water
//!    mark in `history/HEAD`)
//! 3. apply the target tree to the live tree with atomic per-file replaces and deletes
//!
//! Because the revision is durable before the live tree moves, a crash can never leave a
//! live change that is unversioned and unaudited. If step 3 fails, the live tree is
//! restored from the in-memory pre-image and a compensating revision *N+1* is published
//! whose snapshot is that pre-image, with the same actor and the reason
//! `"reverted a failed apply"`; the original error is returned. If the restore itself
//! fails, nothing is published, an error says that revision *N* is authoritative, and a
//! warning is logged.
//!
//! [`ConfigStore::open`] reconciles: while holding the lock it compares the live tree
//! with the head revision's snapshot and, when they differ, rolls the live tree forward
//! to the head revision. This is idempotent, and it is what repairs a crash between steps
//! 2 and 3 or part-way through step 3.
//!
//! # Other guarantees
//!
//! - every file write is atomic: a uniquely named temp file (`.tmp-<uuid>`) in the same
//!   directory, `fsync`, `rename` over the destination, then a parent-directory `fsync`
//!   whose failure is reported
//! - files are created `0640` and directories `0700` on Unix, set explicitly rather than
//!   through the process umask; `<root>` and any pre-existing directory the store walks
//!   (`flows/`, `history/`, …) that carries group or other permission bits is tightened
//!   to `0700` with a warning
//! - symbolic links, special files and id slugs that look like path traversal are
//!   rejected before any read or write
//! - revision numbers are never reused: the next number is
//!   `max(highest 12-digit directory name, history/HEAD, highest seen by this store) + 1`
//! - at most [`MAX_REVISIONS`] revisions are kept; after a successful publish the oldest
//!   revision directories are pruned, never the head
//! - a mutation whose target tree is byte-identical to the live tree publishes nothing
//! - leftovers from a crashed run (`history/.rev-*` directories and `.tmp-*` files) are
//!   swept at open, while the lock is held
//! - staged directories and temp files are created exclusively under unpredictable
//!   `uuid` v7 names, so a leftover can never be reused
//! - no error ever carries file contents: a `toml` parse failure is reported as the file
//!   label plus a line number, never as the offending source line
//!
//! # Reads fail closed, recovery works on raw bytes
//!
//! [`ConfigStore::snapshot`], [`ConfigStore::load_home`], [`ConfigStore::load_rooms`],
//! [`ConfigStore::load_flow`] and [`ConfigStore::list_flows`] parse and validate every
//! file they read and **fail closed**: one invalid or oversized file makes the read fail
//! rather than return a partial answer. `apply` and `validate_change` parse only what the
//! change touches (`SetHome` nothing, `UpsertRoom` only `rooms.toml`, `UpsertFlow` and
//! `RemoveFlow` nothing), and they copy the rest of the tree as raw bytes.
//!
//! [`ConfigStore::rollback`] and `RemoveFlow` deliberately work on raw bytes — the live
//! tree is read with only the [`MAX_RAW_FILE_BYTES`] hard cap and no parsing — so they
//! remain a recovery path when the live tree has been damaged by hand. A live file that
//! is oversized, unparseable or invalid therefore never stops a rollback or the removal
//! of a different Flow. The *target* snapshot is always fully validated (TOML parse,
//! model validation, secret scan) before it is trusted.
//!
//! Snapshots copy raw bytes too, so a hand-edited live file larger than
//! [`MAX_CONFIG_FILE_BYTES`] is copied into a new snapshot under the raw cap instead of
//! blocking the recovery path. Such a snapshot is not restorable, and
//! [`ConfigStore::validate_rollback`] reports that.
//!
//! # Machine-owned documents
//!
//! `home.toml`, `rooms.toml` and `flows/*.toml` are written by Totem, not by hand. A
//! rewrite drops hand-written comments, and an unknown key is a validation error
//! (`deny_unknown_fields`), not a silently ignored typo.
//!
//! # Known limits of the path-based defences
//!
//! The symlink and TOCTOU defence is path-based: [`ConfigStore`] walks every component of
//! a root-relative path with `symlink_metadata` and re-checks the device and inode of the
//! file it actually opened. That does **not** close a race against a same-UID local
//! process that can write inside the `0700` tree: such a process could swap a component
//! between the check and the open. Closing it fully would need directory-fd-relative
//! opens (`openat`) all the way down, which this store does not do.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::monotonic_utc_now;
use uuid::Uuid;

use crate::model::{
    looks_like_secret_value, scan_toml_for_secrets, validate_id, ConfigError, FlowConfig,
    HomeConfig, Room, RoomsConfig, MAX_CONFIG_FILE_BYTES, MAX_FLOWS,
};

/// Directory holding one TOML file per Flow.
const FLOWS_DIR: &str = "flows";
/// Directory holding numbered revision snapshots.
const HISTORY_DIR: &str = "history";
/// File name of the home document.
const HOME_FILE: &str = "home.toml";
/// File name of the rooms document.
const ROOMS_FILE: &str = "rooms.toml";
/// File name of the revision metadata document.
const META_FILE: &str = "meta.toml";
/// File holding the highest revision ever published.
const HEAD_FILE: &str = "HEAD";
/// File holding the highest revision whose audit Fact was announced.
const ANNOUNCED_FILE: &str = "announced";
/// Name of the exclusive lock file at the configuration root.
const LOCK_FILE: &str = ".lock";
/// Prefix of a staged, not yet published, revision directory.
const STAGE_PREFIX: &str = ".rev-";
/// Prefix of a temporary file written before an atomic rename.
const TEMP_PREFIX: &str = ".tmp-";
/// Prefix of a directory holding a live tree that diverged from the head revision and was
/// preserved before a roll-forward. Never a revision: it is not listed, pruned or
/// rolled back to.
const RECOVERED_PREFIX: &str = "recovered-";
/// Width, in digits, of a revision directory name.
const REVISION_WIDTH: usize = 12;
/// Largest revision number that still fits a revision directory name.
const MAX_REVISION_NUMBER: u64 = 999_999_999_999;
/// File mode for every file this store creates (Unix).
const FILE_MODE: u32 = 0o640;
/// File mode for the lock file (Unix).
const LOCK_MODE: u32 = 0o600;
/// File mode for every directory this store creates (Unix).
const DIR_MODE: u32 = 0o700;
/// Most Flow files a raw recovery read accepts before giving up. Deliberately far above
/// [`MAX_FLOWS`]: the cap only exists to bound memory, it must not block recovery.
const MAX_RAW_FLOW_FILES: usize = MAX_FLOWS * 16;
/// Reason recorded on the revision that reverts a failed live apply.
const COMPENSATION_REASON: &str = "reverted a failed apply";

/// Most revision snapshots kept under `history/`.
///
/// After a successful publish the oldest revision directories are pruned while more than
/// this many remain. The head revision is never deleted, and revision numbers are never
/// reused, so a pruned revision is simply gone from [`ConfigStore::revisions`].
pub const MAX_REVISIONS: usize = 256;

/// Hard cap, in bytes, on a live file read as opaque bytes for recovery.
///
/// This is the only limit applied when [`ConfigStore::rollback`], `RemoveFlow` or the
/// reconciliation at open read the live tree; nothing is parsed on that path. Reads that
/// parse a file keep failing closed at [`MAX_CONFIG_FILE_BYTES`].
pub const MAX_RAW_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Who asked for a configuration change, recorded in every revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// Principal that requested the change, for example `/agents/claude` or `/users/root`.
    pub principal: String,
    /// Where the request came from: `human`, `adapter`, `external_untrusted` or
    /// `llm_derived`.
    pub origin: String,
    /// Why the change was made, if the caller said.
    pub reason: Option<String>,
}

impl Actor {
    /// Creates an actor record.
    pub fn new(
        principal: impl Into<String>,
        origin: impl Into<String>,
        reason: Option<String>,
    ) -> Self {
        Self {
            principal: principal.into(),
            origin: origin.into(),
            reason,
        }
    }
}

/// One requested mutation of the configuration tree.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigChange {
    /// Replace `home.toml`.
    SetHome(HomeConfig),
    /// Insert or replace one room in `rooms.toml`.
    UpsertRoom(Room),
    /// Replace the whole `rooms.toml`: rooms, zones, devices in no room and device names.
    SetRooms(RoomsConfig),
    /// Insert or replace one Flow in `flows/<id>.toml`.
    UpsertFlow(FlowConfig),
    /// Delete `flows/<id>.toml`.
    RemoveFlow {
        /// Id of the Flow to delete.
        id: String,
    },
}

/// What a successful mutation published.
///
/// A mutation whose target tree is byte-identical to the live tree publishes nothing: it
/// reports the current head revision as both `revision` and `previous_revision`, with an
/// empty `changed_paths`. A no-op `apply` reports `rolled_back_to: None`; a no-op
/// [`ConfigStore::rollback`] still reports `rolled_back_to: Some(revision)` so the caller
/// can see which revision was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedChange {
    /// The new revision number published by this mutation, or the current head when the
    /// mutation was a no-op.
    pub revision: u64,
    /// The revision that was live before this mutation.
    pub previous_revision: u64,
    /// Root-relative posix paths this mutation touched, sorted and de-duplicated.
    pub changed_paths: Vec<String>,
    /// Set when this mutation was a rollback, naming the revision restored.
    pub rolled_back_to: Option<u64>,
}

/// Metadata stored as `meta.toml` in every revision directory.
///
/// Unknown keys are rejected: the document is machine-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionMeta {
    /// Revision number.
    pub revision: u64,
    /// Creation time, RFC 3339 UTC.
    pub created_at: String,
    /// Principal that requested the change.
    pub actor_principal: String,
    /// Origin of the request.
    pub actor_origin: String,
    /// Why the change was made, if the caller said.
    pub reason: Option<String>,
    /// Root-relative posix paths the mutation touched, sorted and de-duplicated.
    pub changed_paths: Vec<String>,
    /// Set when this revision was produced by a rollback.
    pub rolled_back_to: Option<u64>,
}

/// The whole configuration tree as of one revision.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigSnapshot {
    /// Highest published revision at read time, `0` when none exists.
    pub revision: u64,
    /// The home document, when present.
    pub home: Option<HomeConfig>,
    /// The rooms document; empty when absent.
    pub rooms: RoomsConfig,
    /// Every Flow, sorted by id.
    pub flows: Vec<FlowConfig>,
}

/// The raw bytes of the tree as they exist on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TreeFiles {
    home: Option<Vec<u8>>,
    rooms: Option<Vec<u8>>,
    flows: BTreeMap<String, Vec<u8>>,
}

/// The parsed, validated tree.
#[derive(Debug, Clone, Default)]
struct TreeState {
    home: Option<HomeConfig>,
    rooms: RoomsConfig,
    flows: BTreeMap<String, FlowConfig>,
}

/// Versioned, atomically written configuration tree on disk.
pub struct ConfigStore {
    root: PathBuf,
    lock: Mutex<()>,
    /// Kept for the whole lifetime of the store: closing it releases the exclusive
    /// advisory lock on `<root>/.lock`. Never read, only dropped.
    #[allow(dead_code)]
    lock_file: File,
    /// Highest revision number this store has published or seen on disk. Kept in memory
    /// as well as in `history/HEAD` so that wiping `history/` while the store is open
    /// cannot make it reuse a number.
    high_water: AtomicU64,
}

impl ConfigStore {
    /// Opens (creating if needed) the configuration root.
    ///
    /// In order: the root is created if missing, canonicalised and tightened to `0700`;
    /// `<root>/.lock` is created with mode `0600` and locked exclusively, so a second
    /// store or process on the same root fails fast; `flows/` and `history/` are created
    /// with mode `0700`; leftovers from a crashed run are swept; and, while the lock is
    /// held, a baseline revision `0` snapshot is written when `history/` holds no
    /// revision directory yet and the pre-existing tree validates, then the live tree is
    /// reconciled with the head revision.
    ///
    /// A pre-existing tree that does not validate (invalid TOML, a model rule, an
    /// oversized file or a plaintext secret) gets **no** baseline snapshot and does not
    /// fail `open`: a warning is logged and the reads that parse it report the error.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let root: PathBuf = root.into();
        match fs::symlink_metadata(&root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ConfigError::SymlinkRejected {
                        path: root.display().to_string(),
                        reason: "configuration root is a symbolic link".to_string(),
                    });
                }
                if !meta.is_dir() {
                    return Err(ConfigError::SymlinkRejected {
                        path: root.display().to_string(),
                        reason: "configuration root is not a directory".to_string(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                create_dir_all_mode(&root)
                    .map_err(|err| io_error(&root.display().to_string(), err))?;
            }
            Err(err) => return Err(io_error(&root.display().to_string(), err)),
        }
        let canonical =
            fs::canonicalize(&root).map_err(|err| io_error(&root.display().to_string(), err))?;
        tighten_dir(&canonical, ".")?;
        let lock_file = acquire_lock(&canonical)?;
        let store = Self {
            root: canonical,
            lock: Mutex::new(()),
            lock_file,
            high_water: AtomicU64::new(0),
        };
        store.ensure_dir(FLOWS_DIR)?;
        store.ensure_dir(HISTORY_DIR)?;

        {
            let _guard = store.lock.lock();
            store.sweep_leftovers();
            store.refresh_high_water()?;
            if store.dir_numbers()?.is_empty() {
                store.write_baseline()?;
            }
            store.reconcile();
        }
        Ok(store)
    }

    /// Returns the canonical configuration root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns `<root>/home.toml`.
    pub fn home_path(&self) -> PathBuf {
        self.root.join(HOME_FILE)
    }

    /// Returns `<root>/rooms.toml`.
    pub fn rooms_path(&self) -> PathBuf {
        self.root.join(ROOMS_FILE)
    }

    /// Returns `<root>/flows/<id>.toml`, validating the id first.
    pub fn flow_path(&self, id: &str) -> Result<PathBuf, ConfigError> {
        check_flow_id(id)?;
        let rel = flow_rel(id);
        self.ensure_safe(&rel)?;
        Ok(self.root.join(rel))
    }

    /// Reads and validates `home.toml`; `None` when the file is absent.
    ///
    /// Fails closed: an invalid or oversized file is an error, never a partial answer.
    pub fn load_home(&self) -> Result<Option<HomeConfig>, ConfigError> {
        let _guard = self.lock.lock();
        match self.read_optional(HOME_FILE)? {
            Some(bytes) => parse_home(&bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Reads and validates `rooms.toml`; an empty configuration when the file is absent.
    ///
    /// Fails closed: an invalid or oversized file is an error, never a partial answer.
    pub fn load_rooms(&self) -> Result<RoomsConfig, ConfigError> {
        let _guard = self.lock.lock();
        match self.read_optional(ROOMS_FILE)? {
            Some(bytes) => parse_rooms(&bytes),
            None => Ok(RoomsConfig::default()),
        }
    }

    /// Reads and validates one Flow.
    ///
    /// Fails closed: an invalid or oversized file is an error, never a partial answer.
    pub fn load_flow(&self, id: &str) -> Result<FlowConfig, ConfigError> {
        let _guard = self.lock.lock();
        check_flow_id(id)?;
        let rel = flow_rel(id);
        let bytes = self.read_file(&rel)?;
        parse_flow(id, &bytes)
    }

    /// Reads and validates every Flow, sorted by id.
    ///
    /// Fails closed: one invalid or oversized Flow file makes the whole listing fail.
    pub fn list_flows(&self) -> Result<Vec<FlowConfig>, ConfigError> {
        let _guard = self.lock.lock();
        let files = self.read_flow_files("", false)?;
        let mut flows = Vec::with_capacity(files.len());
        for (id, bytes) in &files {
            flows.push(parse_flow(id, bytes)?);
        }
        Ok(flows)
    }

    /// Reads the whole tree plus the highest published revision.
    ///
    /// Fails closed: every file is parsed, validated and scanned for secrets.
    pub fn snapshot(&self) -> Result<ConfigSnapshot, ConfigError> {
        let _guard = self.lock.lock();
        let files = self.read_tree_at("")?;
        let state = parse_tree(&files)?;
        Ok(ConfigSnapshot {
            revision: self.head_locked()?,
            home: state.home,
            rooms: state.rooms,
            flows: state.flows.into_values().collect(),
        })
    }

    /// Validates a change completely without touching disk.
    ///
    /// Covers id validation, model validation, the secret scan, the TOML round-trip proof
    /// and existence checks: a `RemoveFlow` must name a Flow file that exists, and the
    /// resulting tree must stay within [`MAX_FLOWS`] and the room limits.
    ///
    /// Only what the change touches is parsed: `SetHome`, `UpsertFlow` and `RemoveFlow`
    /// parse nothing from the live tree, `UpsertRoom` parses `rooms.toml` alone. An
    /// unrelated invalid or oversized Flow file therefore does not block a dry run.
    pub fn validate_change(&self, change: &ConfigChange) -> Result<(), ConfigError> {
        let _guard = self.lock.lock();
        let before = self.read_tree_raw()?;
        self.plan(change, &before).map(|_| ())
    }

    /// Validates, snapshots and applies a change, publishing a new revision.
    ///
    /// The revision is published (durable intent) before the live tree is touched. If the
    /// live apply fails, the live tree is restored from the in-memory pre-image and a
    /// compensating revision is published whose snapshot is that pre-image; the original
    /// error is returned. If the target tree is byte-identical to the live tree, nothing
    /// is published and the current head revision is reported with an empty
    /// `changed_paths`.
    ///
    /// Only what the change touches is parsed, so an unrelated invalid or oversized Flow
    /// file does not block a mutation.
    pub fn apply(&self, change: ConfigChange, actor: &Actor) -> Result<AppliedChange, ConfigError> {
        let _guard = self.lock.lock();
        let before = self.read_tree_raw()?;
        let after = self.plan(&change, &before)?;
        let previous_revision = self.head_locked()?;
        if before == after {
            return Ok(AppliedChange {
                revision: previous_revision,
                previous_revision,
                changed_paths: Vec::new(),
                rolled_back_to: None,
            });
        }
        let changed_paths = diff_paths(&before, &after);
        let revision = self.next_revision()?;
        let meta = RevisionMeta {
            revision,
            created_at: monotonic_utc_now().to_rfc3339(),
            actor_principal: actor.principal.clone(),
            actor_origin: actor.origin.clone(),
            reason: actor.reason.clone(),
            changed_paths: changed_paths.clone(),
            rolled_back_to: None,
        };
        self.commit(&before, &after, &meta)?;
        Ok(AppliedChange {
            revision,
            previous_revision,
            changed_paths,
            rolled_back_to: None,
        })
    }

    /// Returns every published revision, oldest first.
    ///
    /// Only revision directories that hold a readable `meta.toml` are listed; pruning
    /// (`MAX_REVISIONS`) removes the oldest ones.
    pub fn revisions(&self) -> Result<Vec<RevisionMeta>, ConfigError> {
        let _guard = self.lock.lock();
        let mut out = Vec::new();
        for revision in self.listed_numbers()? {
            out.push(self.read_meta(revision)?);
        }
        Ok(out)
    }

    /// Returns the metadata of one revision.
    pub fn revision(&self, revision: u64) -> Result<RevisionMeta, ConfigError> {
        let _guard = self.lock.lock();
        self.read_meta(revision)
    }

    /// Highest published revision, `0` when history is empty.
    ///
    /// This is `max(history/HEAD, highest revision directory with a readable
    /// `meta.toml`)`, so a revision that is durable but not yet visible in
    /// [`ConfigStore::revisions`] still counts as the head.
    pub fn head_revision(&self) -> Result<u64, ConfigError> {
        let _guard = self.lock.lock();
        self.head_locked()
    }

    /// Highest revision whose `config.changed@1` audit Fact this store has seen announced,
    /// persisted in `history/announced`; `0` when absent.
    pub fn announced_revision(&self) -> Result<u64, ConfigError> {
        let _guard = self.lock.lock();
        Ok(self.read_mark(&announced_rel())?.unwrap_or(0))
    }

    /// Records that the audit Fact for `revision` was emitted (atomic write, mode `0640`).
    ///
    /// The mark never moves backwards: a lower or equal value is ignored.
    pub fn mark_announced(&self, revision: u64) -> Result<(), ConfigError> {
        let _guard = self.lock.lock();
        let current = self.read_mark(&announced_rel())?.unwrap_or(0);
        if revision <= current {
            return Ok(());
        }
        self.write_mark(&announced_rel(), revision)
    }

    /// Proves `revision` exists **and** is restorable without writing anything.
    ///
    /// The snapshot is read, parsed, model-validated and scanned for secrets, exactly as
    /// [`ConfigStore::rollback`] would, so a dry run can refuse a revision whose snapshot
    /// no longer validates. Nothing is created, staged or published.
    pub fn validate_rollback(&self, revision: u64) -> Result<(), ConfigError> {
        let _guard = self.lock.lock();
        self.read_snapshot(revision).map(|_| ())
    }

    /// Restores the tree to exactly the contents of `revision` and publishes a new
    /// revision whose metadata records `rolled_back_to`.
    ///
    /// Files present in the snapshot are rewritten, files absent from it are deleted. The
    /// snapshot is re-validated (TOML parse, model validation, secret scan) before it is
    /// trusted; the live tree is read as raw bytes with only the [`MAX_RAW_FILE_BYTES`]
    /// cap and no parsing, so this stays a recovery path when the live tree has been
    /// damaged by hand.
    ///
    /// If the live tree already equals the snapshot, nothing is published: the current
    /// head revision is returned with an empty `changed_paths` and
    /// `rolled_back_to: Some(revision)`.
    pub fn rollback(&self, revision: u64, actor: &Actor) -> Result<AppliedChange, ConfigError> {
        let _guard = self.lock.lock();
        let target = self.read_snapshot(revision)?;
        let before = self.read_tree_raw()?;
        let previous_revision = self.head_locked()?;
        if before == target {
            return Ok(AppliedChange {
                revision: previous_revision,
                previous_revision,
                changed_paths: Vec::new(),
                rolled_back_to: Some(revision),
            });
        }
        let changed_paths = diff_paths(&before, &target);
        let new_revision = self.next_revision()?;
        let meta = RevisionMeta {
            revision: new_revision,
            created_at: monotonic_utc_now().to_rfc3339(),
            actor_principal: actor.principal.clone(),
            actor_origin: actor.origin.clone(),
            reason: actor.reason.clone(),
            changed_paths: changed_paths.clone(),
            rolled_back_to: Some(revision),
        };
        self.commit(&before, &target, &meta)?;
        Ok(AppliedChange {
            revision: new_revision,
            previous_revision,
            changed_paths,
            rolled_back_to: Some(revision),
        })
    }

    // -- planning ----------------------------------------------------------

    /// Validates a change against the current tree and returns the bytes the live tree
    /// should hold afterwards. Writes nothing.
    ///
    /// Only what the change touches is parsed: `SetHome` parses nothing, `UpsertRoom`
    /// parses `rooms.toml` alone, `UpsertFlow` validates the id and counts the existing
    /// Flow files, and `RemoveFlow` checks that the file exists.
    fn plan(&self, change: &ConfigChange, before: &TreeFiles) -> Result<TreeFiles, ConfigError> {
        let mut after = before.clone();
        match change {
            ConfigChange::SetHome(home) => {
                home.validate()?;
                let text = round_trip(home, HOME_FILE)?;
                after.home = Some(text.into_bytes());
            }
            ConfigChange::UpsertRoom(room) => {
                room.validate()?;
                let mut rooms = match &before.rooms {
                    Some(bytes) => parse_rooms(bytes)?,
                    None => RoomsConfig::default(),
                };
                rooms.upsert(room.clone());
                rooms.validate()?;
                let text = round_trip(&rooms, ROOMS_FILE)?;
                after.rooms = Some(text.into_bytes());
            }
            ConfigChange::SetRooms(rooms) => {
                rooms.validate()?;
                let text = round_trip(rooms, ROOMS_FILE)?;
                after.rooms = Some(text.into_bytes());
            }
            ConfigChange::UpsertFlow(flow) => {
                check_flow_id(&flow.id)?;
                flow.validate()?;
                if !before.flows.contains_key(&flow.id) && before.flows.len() >= MAX_FLOWS {
                    return Err(ConfigError::TooLarge(format!(
                        "at most {MAX_FLOWS} Flows are allowed"
                    )));
                }
                let text = round_trip(flow, &flow_rel(&flow.id))?;
                after.flows.insert(flow.id.clone(), text.into_bytes());
            }
            ConfigChange::RemoveFlow { id } => {
                check_flow_id(id)?;
                if !before.flows.contains_key(id) {
                    return Err(ConfigError::NotFound(flow_rel(id)));
                }
                after.flows.remove(id);
            }
        }
        Ok(after)
    }

    // -- commit ------------------------------------------------------------

    /// Stages the target snapshot, publishes it as `meta.revision` and only then applies
    /// the live tree. A failed live apply is compensated by restoring the pre-image and
    /// publishing it as the next revision.
    fn commit(
        &self,
        before: &TreeFiles,
        after: &TreeFiles,
        meta: &RevisionMeta,
    ) -> Result<(), ConfigError> {
        let staged = self.stage_snapshot(after, meta)?;
        if let Err(err) = self.publish_staged(&staged, meta.revision) {
            self.discard_staged(&staged);
            return Err(err);
        }
        match self.apply_tree(before, after, false) {
            Ok(()) => Ok(()),
            Err(err) => Err(self.compensate(before, after, meta, err)),
        }
    }

    /// Undoes a failed live apply: restores `before` from a fresh raw read of the live
    /// tree and publishes it as the next revision. Returns the error the caller should
    /// report.
    fn compensate(
        &self,
        before: &TreeFiles,
        after: &TreeFiles,
        meta: &RevisionMeta,
        cause: ConfigError,
    ) -> ConfigError {
        let head = meta.revision;
        let restored = match self.read_tree_raw() {
            Ok(live) => self.apply_tree(&live, before, true),
            Err(err) => Err(err),
        };
        if let Err(restore_err) = restored {
            tracing::warn!(
                revision = head,
                error = %restore_err,
                "failed to restore the live configuration tree after a failed apply"
            );
            return ConfigError::Io {
                path: HISTORY_DIR.to_string(),
                message: format!(
                    "failed to apply revision {head} ({cause}) and restoring the previous tree failed ({restore_err}); revision {head} is authoritative and reconciliation will roll forward on the next open"
                ),
            };
        }

        let compensation = match self.next_revision() {
            Ok(revision) => revision,
            Err(err) => {
                tracing::warn!(
                    revision = head,
                    error = %err,
                    "could not number the compensating revision after a failed apply"
                );
                return ConfigError::Io {
                    path: HISTORY_DIR.to_string(),
                    message: format!(
                        "failed to apply revision {head} ({cause}); the previous tree was restored but no compensating revision could be numbered ({err}); revision {head} is authoritative and reconciliation will roll forward on the next open"
                    ),
                };
            }
        };
        let comp_meta = RevisionMeta {
            revision: compensation,
            created_at: monotonic_utc_now().to_rfc3339(),
            actor_principal: meta.actor_principal.clone(),
            actor_origin: meta.actor_origin.clone(),
            reason: Some(COMPENSATION_REASON.to_string()),
            changed_paths: diff_paths(after, before),
            rolled_back_to: None,
        };
        let published = match self.stage_snapshot(before, &comp_meta) {
            Ok(staged) => {
                let result = self.publish_staged(&staged, compensation);
                if result.is_err() {
                    self.discard_staged(&staged);
                }
                result
            }
            Err(err) => Err(err),
        };
        match published {
            Ok(()) => cause,
            Err(err) => {
                tracing::warn!(
                    revision = head,
                    error = %err,
                    "could not publish the compensating revision after a failed apply"
                );
                ConfigError::Io {
                    path: HISTORY_DIR.to_string(),
                    message: format!(
                        "failed to apply revision {head} ({cause}); the previous tree was restored but publishing the compensating revision failed ({err}); revision {head} is authoritative and reconciliation will roll forward on the next open"
                    ),
                }
            }
        }
    }

    /// Writes the baseline revision `0` snapshot of a pre-existing tree, but only when
    /// that tree validates: an unscanned tree must never be preserved in history.
    fn write_baseline(&self) -> Result<(), ConfigError> {
        let files = match self.read_tree_at("") {
            Ok(files) => files,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "the pre-existing configuration tree cannot be read safely; no baseline snapshot was written"
                );
                return Ok(());
            }
        };
        if let Err(err) = parse_tree(&files) {
            tracing::warn!(
                error = %err,
                "the pre-existing configuration tree does not validate; no baseline snapshot was written"
            );
            return Ok(());
        }
        let meta = RevisionMeta {
            revision: 0,
            created_at: monotonic_utc_now().to_rfc3339(),
            actor_principal: "/system/config-adapter".to_string(),
            actor_origin: "adapter".to_string(),
            reason: Some("baseline snapshot written when the store was opened".to_string()),
            changed_paths: Vec::new(),
            rolled_back_to: None,
        };
        let staged = self.stage_snapshot(&files, &meta)?;
        if let Err(err) = self.publish_staged(&staged, 0) {
            self.discard_staged(&staged);
            return Err(err);
        }
        Ok(())
    }

    /// Rolls the live tree forward to the head revision when the two differ, which is how
    /// a crash between publishing and applying is repaired. Idempotent, and a no-op when
    /// no revision exists. A failure is logged rather than returned: reads and
    /// [`ConfigStore::rollback`] must stay available.
    fn reconcile(&self) {
        match self.dir_numbers() {
            Ok(numbers) if numbers.is_empty() => return,
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(error = %err, "could not list revisions; skipping reconciliation");
                return;
            }
        }
        let head = match self.head_locked() {
            Ok(head) => head,
            Err(err) => {
                tracing::warn!(error = %err, "could not read the head revision; skipping reconciliation");
                return;
            }
        };
        let target = match self.read_snapshot(head) {
            Ok(files) => files,
            Err(err) => {
                tracing::warn!(
                    revision = head,
                    error = %err,
                    "the head revision could not be read or does not validate; skipping reconciliation"
                );
                return;
            }
        };
        let live = match self.read_tree_raw() {
            Ok(files) => files,
            Err(err) => {
                tracing::warn!(error = %err, "the live configuration tree could not be read; skipping reconciliation");
                return;
            }
        };
        if live == target {
            return;
        }
        // Never destroy bytes silently. A tree edited while the store was closed (a
        // `git checkout`, for example) is preserved outside the revision sequence before
        // the live tree is rolled forward to the published head.
        match self.preserve_divergent(&live) {
            Ok(Some(preserved)) => tracing::warn!(
                revision = head,
                preserved = %preserved,
                "the live configuration tree differs from the head revision; the divergent bytes were preserved and the tree is being rolled forward"
            ),
            Ok(None) => tracing::warn!(
                revision = head,
                "the live configuration tree differs from the head revision; rolling forward"
            ),
            Err(err) => {
                tracing::error!(
                    revision = head,
                    error = %err,
                    "could not preserve the divergent live tree; skipping reconciliation so no bytes are lost"
                );
                return;
            }
        }
        if let Err(err) = self.apply_tree(&live, &target, true) {
            tracing::error!(
                revision = head,
                error = %err,
                "failed to roll the live configuration tree forward to the head revision"
            );
        }
    }

    /// Copies a divergent live tree into `history/recovered-<uuid>/` as raw bytes.
    ///
    /// This is deliberately not a revision: it is never listed by [`ConfigStore::revisions`],
    /// never pruned and never a rollback target. It exists only so a roll-forward can never
    /// discard bytes silently.
    fn preserve_divergent(&self, live: &TreeFiles) -> Result<Option<String>, ConfigError> {
        if live.home.is_none() && live.rooms.is_none() && live.flows.is_empty() {
            return Ok(None);
        }
        let rel = format!("{HISTORY_DIR}/{RECOVERED_PREFIX}{}", Uuid::now_v7());
        self.ensure_safe(&rel)?;
        create_dir_exclusive(&self.root.join(&rel)).map_err(|err| io_error(&rel, err))?;
        let written = (|| -> Result<(), ConfigError> {
            if let Some(bytes) = &live.home {
                self.write_atomic_raw(&join_rel(&rel, HOME_FILE), bytes)?;
            }
            if let Some(bytes) = &live.rooms {
                self.write_atomic_raw(&join_rel(&rel, ROOMS_FILE), bytes)?;
            }
            if !live.flows.is_empty() {
                let flows_rel = join_rel(&rel, FLOWS_DIR);
                self.ensure_dir(&flows_rel)?;
                for (id, bytes) in &live.flows {
                    self.write_atomic_raw(&join_rel(&flows_rel, &format!("{id}.toml")), bytes)?;
                }
            }
            fsync_dir(&self.root.join(&rel), &rel)
        })();
        if let Err(err) = written {
            let _ = fs::remove_dir_all(self.root.join(&rel));
            return Err(err);
        }
        Ok(Some(rel))
    }

    /// Stages a snapshot under an unpredictable name created exclusively, so a leftover
    /// directory from a crashed run can never be reused.
    fn stage_snapshot(
        &self,
        files: &TreeFiles,
        meta: &RevisionMeta,
    ) -> Result<String, ConfigError> {
        self.ensure_dir(HISTORY_DIR)?;
        let rel = format!("{HISTORY_DIR}/{STAGE_PREFIX}{}", Uuid::now_v7());
        self.ensure_safe(&rel)?;
        create_dir_exclusive(&self.root.join(&rel)).map_err(|err| io_error(&rel, err))?;
        match self.write_snapshot(&rel, files, meta) {
            Ok(()) => Ok(rel),
            Err(err) => {
                self.discard_staged(&rel);
                Err(err)
            }
        }
    }

    /// Copies the tree into a staged directory as raw bytes (no parsing) and writes
    /// `meta.toml`.
    fn write_snapshot(
        &self,
        dir_rel: &str,
        files: &TreeFiles,
        meta: &RevisionMeta,
    ) -> Result<(), ConfigError> {
        if let Some(bytes) = &files.home {
            self.write_atomic_raw(&join_rel(dir_rel, HOME_FILE), bytes)?;
        }
        if let Some(bytes) = &files.rooms {
            self.write_atomic_raw(&join_rel(dir_rel, ROOMS_FILE), bytes)?;
        }
        if !files.flows.is_empty() {
            let flows_rel = join_rel(dir_rel, FLOWS_DIR);
            self.ensure_dir(&flows_rel)?;
            for (id, bytes) in &files.flows {
                self.write_atomic_raw(&join_rel(&flows_rel, &format!("{id}.toml")), bytes)?;
            }
        }
        let meta_rel = join_rel(dir_rel, META_FILE);
        let meta_text = round_trip(meta, &meta_rel)?;
        self.write_atomic(&meta_rel, meta_text.as_bytes())?;
        fsync_dir(&self.root.join(dir_rel), dir_rel)
    }

    /// Publishes a staged directory as `revision`: atomic rename, history `fsync`, then
    /// the high-water mark. Prunes old revisions afterwards.
    ///
    /// If the `fsync` or the high-water mark fails after the rename succeeded, the rename
    /// is rolled back, so a revision the caller was told failed can never be applied by
    /// reconciliation at the next `open`.
    fn publish_staged(&self, staged_rel: &str, revision: u64) -> Result<(), ConfigError> {
        let final_rel = revision_dir_rel(revision);
        self.ensure_safe(&final_rel)?;
        let from = self.root.join(staged_rel);
        let to = self.root.join(&final_rel);
        if fs::symlink_metadata(&to).is_ok() {
            return Err(ConfigError::Io {
                path: final_rel,
                message: "revision directory already exists".to_string(),
            });
        }
        fs::rename(&from, &to).map_err(|err| io_error(&final_rel, err))?;
        let durable = (|| -> Result<(), ConfigError> {
            fsync_dir(&self.root.join(HISTORY_DIR), HISTORY_DIR)?;
            self.write_mark(&head_rel(), revision)?;
            Ok(())
        })();
        if let Err(err) = durable {
            if let Err(unpublish_err) = fs::rename(&to, &from) {
                tracing::error!(
                    revision,
                    error = %unpublish_err,
                    "could not unpublish a revision after a failed history fsync"
                );
                return Err(ConfigError::Io {
                    path: final_rel,
                    message: format!(
                        "publishing revision {revision} failed after the rename ({err}) and the revision could not be unpublished ({unpublish_err}); revision {revision} is authoritative and reconciliation will roll forward on the next open"
                    ),
                });
            }
            if let Err(fsync_err) = fsync_dir(&self.root.join(HISTORY_DIR), HISTORY_DIR) {
                tracing::warn!(revision, error = %fsync_err, "history fsync failed while unpublishing a revision");
            }
            return Err(err);
        }
        self.high_water.fetch_max(revision, Ordering::AcqRel);
        self.prune_revisions(revision);
        Ok(())
    }

    fn discard_staged(&self, staged_rel: &str) {
        let prefix = format!("{HISTORY_DIR}/{STAGE_PREFIX}");
        if staged_rel.starts_with(&prefix) {
            if let Err(err) = fs::remove_dir_all(self.root.join(staged_rel)) {
                tracing::warn!(
                    path = staged_rel,
                    error = %err,
                    "could not remove a staged revision directory"
                );
            }
        }
    }

    /// Brings the live tree from `current` to `target` with per-file atomic replaces and
    /// deletes. Files whose bytes already match are left alone.
    ///
    /// `raw` selects the write cap: a normal mutation writes content this store has just
    /// produced (capped at [`MAX_CONFIG_FILE_BYTES`]), while a restore or a roll-forward
    /// writes bytes that were read back from disk as opaque data (capped at
    /// [`MAX_RAW_FILE_BYTES`]).
    fn apply_tree(
        &self,
        current: &TreeFiles,
        target: &TreeFiles,
        raw: bool,
    ) -> Result<(), ConfigError> {
        let write = |rel: &str, bytes: &[u8]| -> Result<(), ConfigError> {
            if raw {
                self.write_atomic_raw(rel, bytes)
            } else {
                self.write_atomic(rel, bytes)
            }
        };
        match (&target.home, &current.home) {
            (Some(bytes), existing) if existing.as_ref() != Some(bytes) => {
                write(HOME_FILE, bytes)?;
            }
            (None, Some(_)) => self.remove_file(HOME_FILE)?,
            _ => {}
        }
        match (&target.rooms, &current.rooms) {
            (Some(bytes), existing) if existing.as_ref() != Some(bytes) => {
                write(ROOMS_FILE, bytes)?;
            }
            (None, Some(_)) => self.remove_file(ROOMS_FILE)?,
            _ => {}
        }
        for (id, bytes) in &target.flows {
            if current.flows.get(id) != Some(bytes) {
                write(&flow_rel(id), bytes)?;
            }
        }
        for id in current.flows.keys() {
            if !target.flows.contains_key(id) {
                self.remove_file(&flow_rel(id))?;
            }
        }
        Ok(())
    }

    // -- revisions ---------------------------------------------------------

    /// Every 12-digit entry under `history/`, whether or not it holds a `meta.toml`.
    /// Used for numbering, so an incomplete directory can never make a number collide.
    fn dir_numbers(&self) -> Result<Vec<u64>, ConfigError> {
        let entries = match fs::read_dir(self.root.join(HISTORY_DIR)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(io_error(HISTORY_DIR, err)),
        };
        let mut revisions = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| io_error(HISTORY_DIR, err))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(revision) = parse_revision_dir_name(&name) else {
                continue;
            };
            let rel = join_rel(HISTORY_DIR, &name);
            self.ensure_safe(&rel)?;
            let meta =
                fs::symlink_metadata(self.root.join(&rel)).map_err(|err| io_error(&rel, err))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ConfigError::SymlinkRejected {
                    path: rel,
                    reason: "revision entry is not a real directory".to_string(),
                });
            }
            revisions.push(revision);
        }
        revisions.sort_unstable();
        revisions.dedup();
        Ok(revisions)
    }

    /// The revision directories that hold a regular `meta.toml`, oldest first.
    fn listed_numbers(&self) -> Result<Vec<u64>, ConfigError> {
        let mut revisions = Vec::new();
        for revision in self.dir_numbers()? {
            let rel = join_rel(&revision_dir_rel(revision), META_FILE);
            match fs::symlink_metadata(self.root.join(&rel)) {
                Ok(meta) if meta.file_type().is_file() => revisions.push(revision),
                Ok(_) => {
                    return Err(ConfigError::SymlinkRejected {
                        path: rel,
                        reason: "revision metadata is not a regular file".to_string(),
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(io_error(&rel, err)),
            }
        }
        Ok(revisions)
    }

    fn head_locked(&self) -> Result<u64, ConfigError> {
        let listed = self.listed_numbers()?;
        let mark = self.read_mark(&head_rel())?.unwrap_or(0);
        Ok(mark.max(listed.last().copied().unwrap_or(0)))
    }

    fn refresh_high_water(&self) -> Result<(), ConfigError> {
        let dirs = self.dir_numbers()?;
        let mark = self.read_mark(&head_rel())?.unwrap_or(0);
        let highest = dirs.last().copied().unwrap_or(0).max(mark);
        self.high_water.fetch_max(highest, Ordering::AcqRel);
        Ok(())
    }

    fn next_revision(&self) -> Result<u64, ConfigError> {
        let dirs = self.dir_numbers()?;
        let mark = self.read_mark(&head_rel())?.unwrap_or(0);
        let seen = self.high_water.load(Ordering::Acquire);
        let highest = dirs.last().copied().unwrap_or(0).max(mark).max(seen);
        if highest >= MAX_REVISION_NUMBER {
            return Err(ConfigError::TooLarge(format!(
                "revision numbers are exhausted at {MAX_REVISION_NUMBER}"
            )));
        }
        Ok(highest + 1)
    }

    fn read_mark(&self, rel: &str) -> Result<Option<u64>, ConfigError> {
        let bytes = match self.read_file(rel) {
            Ok(bytes) => bytes,
            Err(ConfigError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| ConfigError::Validation(format!("{rel} is not a revision number")))?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        trimmed
            .parse::<u64>()
            .map(Some)
            .map_err(|_| ConfigError::Validation(format!("{rel} is not a revision number")))
    }

    fn write_mark(&self, rel: &str, value: u64) -> Result<(), ConfigError> {
        // The high-water mark only ever moves forward: publishing a lower revision (the
        // baseline `0`) must never make a previously published number reusable.
        let value = match self.read_mark(rel) {
            Ok(Some(existing)) => existing.max(value),
            Ok(None) => value,
            Err(err) => {
                tracing::warn!(path = rel, error = %err, "could not read a high-water mark before writing it");
                value
            }
        };
        self.write_atomic(rel, format!("{value}\n").as_bytes())
    }

    fn read_meta(&self, revision: u64) -> Result<RevisionMeta, ConfigError> {
        let rel = join_rel(&revision_dir_rel(revision), META_FILE);
        let bytes = match self.read_file(&rel) {
            Ok(bytes) => bytes,
            Err(ConfigError::NotFound(_)) => return Err(ConfigError::RevisionNotFound(revision)),
            Err(err) => return Err(err),
        };
        let text = to_text(&bytes, &rel)?;
        let meta: RevisionMeta =
            toml::from_str(&text).map_err(|err| toml_error(&rel, &err, &text))?;
        if meta.revision != revision {
            return Err(ConfigError::Validation(format!(
                "{rel} declares a different revision number"
            )));
        }
        Ok(meta)
    }

    /// Reads and fully validates a revision snapshot: TOML parse, model validation and the
    /// secret scan all run again before the bytes are trusted.
    fn read_snapshot(&self, revision: u64) -> Result<TreeFiles, ConfigError> {
        let rel = revision_dir_rel(revision);
        match fs::symlink_metadata(self.root.join(&rel)) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ConfigError::SymlinkRejected {
                        path: rel,
                        reason: "revision snapshot is not a real directory".to_string(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(ConfigError::RevisionNotFound(revision))
            }
            Err(err) => return Err(io_error(&rel, err)),
        }
        let files = self.read_tree_at(&rel)?;
        parse_tree(&files)?;
        Ok(files)
    }

    /// Prunes the oldest revision directories while more than [`MAX_REVISIONS`] remain.
    ///
    /// Only entries whose name is exactly twelve digits directly under `history/` are
    /// considered, so a staged `.rev-*` directory is never touched, and the head revision
    /// is never deleted. Failures are logged, never fatal: retention is best effort.
    fn prune_revisions(&self, head: u64) {
        let numbers = match self.dir_numbers() {
            Ok(numbers) => numbers,
            Err(err) => {
                tracing::warn!(error = %err, "could not list revisions for pruning");
                return;
            }
        };
        if numbers.len() <= MAX_REVISIONS {
            return;
        }
        let excess = numbers.len() - MAX_REVISIONS;
        let mut removed = 0usize;
        for revision in numbers.into_iter().take(excess) {
            if revision == head {
                continue;
            }
            let name = format!("{revision:0REVISION_WIDTH$}");
            if parse_revision_dir_name(&name) != Some(revision) {
                continue;
            }
            let rel = join_rel(HISTORY_DIR, &name);
            let full = self.root.join(&rel);
            let outcome = match fs::symlink_metadata(&full) {
                Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(&full),
                Ok(_) => Err(io::Error::other("revision entry is not a directory")),
                Err(err) => Err(err),
            };
            match outcome {
                Ok(()) => removed += 1,
                Err(err) => tracing::warn!(
                    path = rel,
                    error = %err,
                    "could not prune an old revision directory"
                ),
            }
        }
        if removed > 0 {
            tracing::warn!(
                removed,
                kept = MAX_REVISIONS,
                "pruned old configuration revisions"
            );
            if let Err(err) = fsync_dir(&self.root.join(HISTORY_DIR), HISTORY_DIR) {
                tracing::warn!(error = %err, "could not fsync the history directory after pruning");
            }
        }
    }

    // -- reading -----------------------------------------------------------

    /// Reads a tree with the strict per-file cap and parses nothing.
    fn read_tree_at(&self, base: &str) -> Result<TreeFiles, ConfigError> {
        let home = self.read_optional(&join_rel(base, HOME_FILE))?;
        let rooms = self.read_optional(&join_rel(base, ROOMS_FILE))?;
        let flows = self.read_flow_files(base, false)?;
        Ok(TreeFiles { home, rooms, flows })
    }

    /// Reads the live tree as opaque bytes with only the [`MAX_RAW_FILE_BYTES`] cap and no
    /// parsing, so recovery keeps working on a damaged tree.
    fn read_tree_raw(&self) -> Result<TreeFiles, ConfigError> {
        let home = match self.read_file_raw(HOME_FILE) {
            Ok(bytes) => Some(bytes),
            Err(ConfigError::NotFound(_)) => None,
            Err(err) => return Err(err),
        };
        let rooms = match self.read_file_raw(ROOMS_FILE) {
            Ok(bytes) => Some(bytes),
            Err(ConfigError::NotFound(_)) => None,
            Err(err) => return Err(err),
        };
        let flows = self.read_flow_files("", true)?;
        Ok(TreeFiles { home, rooms, flows })
    }

    /// Lists the Flow files of one tree. In `raw` mode nothing is parsed and only names
    /// that are safe to turn back into a path are returned; otherwise every stem must be a
    /// valid id and the listing fails closed on anything else.
    fn read_flow_files(
        &self,
        base: &str,
        raw: bool,
    ) -> Result<BTreeMap<String, Vec<u8>>, ConfigError> {
        let dir_rel = join_rel(base, FLOWS_DIR);
        self.ensure_safe(&dir_rel)?;
        let entries = match fs::read_dir(self.root.join(&dir_rel)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => return Err(io_error(&dir_rel, err)),
        };
        let cap = if raw {
            MAX_RAW_FILE_BYTES
        } else {
            MAX_CONFIG_FILE_BYTES
        };
        let file_cap = if raw { MAX_RAW_FLOW_FILES } else { MAX_FLOWS };
        let mut flows: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in entries {
            let entry = entry.map_err(|err| io_error(&dir_rel, err))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let entry_rel = join_rel(&dir_rel, &name);
            let meta =
                fs::symlink_metadata(entry.path()).map_err(|err| io_error(&entry_rel, err))?;
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                return Err(ConfigError::SymlinkRejected {
                    path: entry_rel,
                    reason: "flow directory contains a symbolic link".to_string(),
                });
            }
            if file_type.is_dir() {
                continue;
            }
            if !file_type.is_file() {
                return Err(ConfigError::SymlinkRejected {
                    path: entry_rel,
                    reason: "flow directory contains a special file".to_string(),
                });
            }
            let Some(stem) = name.strip_suffix(".toml") else {
                continue;
            };
            if raw {
                if !is_recoverable_stem(stem) {
                    continue;
                }
            } else {
                validate_id(stem)?;
            }
            if flows.len() >= file_cap {
                return Err(ConfigError::TooLarge(format!(
                    "at most {file_cap} flow files are allowed"
                )));
            }
            let bytes = self.read_file_capped(&entry_rel, cap)?;
            flows.insert(stem.to_string(), bytes);
        }
        Ok(flows)
    }

    fn read_optional(&self, rel: &str) -> Result<Option<Vec<u8>>, ConfigError> {
        match self.read_file(rel) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(ConfigError::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Reads a file under the root with the full symlink, special-file, size and TOCTOU
    /// defences applied, refusing anything above [`MAX_CONFIG_FILE_BYTES`].
    fn read_file(&self, rel: &str) -> Result<Vec<u8>, ConfigError> {
        self.read_file_capped(rel, MAX_CONFIG_FILE_BYTES)
    }

    /// Reads a live file as opaque bytes with only the [`MAX_RAW_FILE_BYTES`] cap.
    fn read_file_raw(&self, rel: &str) -> Result<Vec<u8>, ConfigError> {
        self.read_file_capped(rel, MAX_RAW_FILE_BYTES)
    }

    fn read_file_capped(&self, rel: &str, cap: u64) -> Result<Vec<u8>, ConfigError> {
        self.ensure_safe(rel)?;
        let full = self.root.join(rel);
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(ConfigError::NotFound(rel.to_string()))
            }
            Err(err) => return Err(io_error(rel, err)),
        };
        if !meta.file_type().is_file() {
            return Err(ConfigError::SymlinkRejected {
                path: rel.to_string(),
                reason: "not a regular file".to_string(),
            });
        }
        if meta.len() > cap {
            return Err(ConfigError::TooLarge(format!(
                "{rel} is larger than {cap} bytes"
            )));
        }
        let file = File::open(&full).map_err(|err| io_error(rel, err))?;
        let opened = file.metadata().map_err(|err| io_error(rel, err))?;
        if !opened.is_file() {
            return Err(ConfigError::SymlinkRejected {
                path: rel.to_string(),
                reason: "opened something other than a regular file".to_string(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
                return Err(ConfigError::SymlinkRejected {
                    path: rel.to_string(),
                    reason: "file changed between the safety check and open".to_string(),
                });
            }
        }
        let mut bytes = Vec::new();
        file.take(cap + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| io_error(rel, err))?;
        if bytes.len() as u64 > cap {
            return Err(ConfigError::TooLarge(format!(
                "{rel} is larger than {cap} bytes"
            )));
        }
        Ok(bytes)
    }

    // -- writing -----------------------------------------------------------

    /// Writes `bytes` to `rel` atomically, refusing anything above
    /// [`MAX_CONFIG_FILE_BYTES`]: temp file in the same directory, `fsync`, `rename` over
    /// the destination, then a parent-directory `fsync`.
    fn write_atomic(&self, rel: &str, bytes: &[u8]) -> Result<(), ConfigError> {
        self.write_atomic_capped(rel, bytes, MAX_CONFIG_FILE_BYTES, false)
    }

    /// Writes raw bytes that were read back from disk (a snapshot copy, a restore or a
    /// roll-forward) atomically, refusing anything above [`MAX_RAW_FILE_BYTES`].
    fn write_atomic_raw(&self, rel: &str, bytes: &[u8]) -> Result<(), ConfigError> {
        self.write_atomic_capped(rel, bytes, MAX_RAW_FILE_BYTES, true)
    }

    fn write_atomic_capped(
        &self,
        rel: &str,
        bytes: &[u8],
        cap: u64,
        _raw: bool,
    ) -> Result<(), ConfigError> {
        #[cfg(test)]
        if injected_write_failure(rel, _raw) {
            return Err(io_error(rel, io::Error::other("injected write failure")));
        }
        if bytes.len() as u64 > cap {
            return Err(ConfigError::TooLarge(format!(
                "{rel} would be larger than {cap} bytes"
            )));
        }
        self.ensure_safe(rel)?;
        let full = self.root.join(rel);
        let dir = match full.parent() {
            Some(parent) => parent.to_path_buf(),
            None => return Err(io_error(rel, io::Error::other("path has no parent"))),
        };
        if let Some(parent_rel) = parent_rel(rel) {
            self.ensure_dir(&parent_rel)?;
        }
        let temp = dir.join(format!("{TEMP_PREFIX}{}", Uuid::now_v7()));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(FILE_MODE);
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(err) => return Err(io_error(rel, err)),
        };
        if let Err(err) = file.write_all(bytes) {
            let _ = fs::remove_file(&temp);
            return Err(io_error(rel, err));
        }
        // `OpenOptions::mode` is masked by the process umask, so the mode is set
        // explicitly on the open file.
        if let Err(err) = set_file_mode(&file, FILE_MODE) {
            let _ = fs::remove_file(&temp);
            return Err(io_error(rel, err));
        }
        if let Err(err) = file.sync_all() {
            let _ = fs::remove_file(&temp);
            return Err(io_error(rel, err));
        }
        drop(file);
        if let Err(err) = fs::rename(&temp, &full) {
            let _ = fs::remove_file(&temp);
            return Err(io_error(rel, err));
        }
        fsync_dir(&dir, rel)
    }

    fn remove_file(&self, rel: &str) -> Result<(), ConfigError> {
        self.ensure_safe(rel)?;
        let full = self.root.join(rel);
        match fs::remove_file(&full) {
            Ok(()) => match full.parent() {
                Some(parent) => fsync_dir(parent, rel),
                None => Ok(()),
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io_error(rel, err)),
        }
    }

    // -- path safety -------------------------------------------------------

    /// Walks the components of a root-relative path and rejects symbolic links and
    /// special files. Components that do not exist yet are allowed.
    fn ensure_safe(&self, rel: &str) -> Result<(), ConfigError> {
        let mut current = self.root.clone();
        for component in rel.split('/') {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                return Err(ConfigError::PathTraversal {
                    id: rel.to_string(),
                    reason: "contains a '..' segment".to_string(),
                });
            }
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    let file_type = meta.file_type();
                    if file_type.is_symlink() {
                        return Err(ConfigError::SymlinkRejected {
                            path: rel.to_string(),
                            reason: "a path component is a symbolic link".to_string(),
                        });
                    }
                    if !file_type.is_file() && !file_type.is_dir() {
                        return Err(ConfigError::SymlinkRejected {
                            path: rel.to_string(),
                            reason: "a path component is a special file".to_string(),
                        });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(io_error(rel, err)),
            }
        }
        Ok(())
    }

    /// Creates every missing component of a root-relative directory with mode `0700` set
    /// explicitly, rejecting symbolic links and special files on the way. A component that
    /// already exists with group or other permission bits is tightened to `0700`.
    fn ensure_dir(&self, rel: &str) -> Result<(), ConfigError> {
        let mut current = self.root.clone();
        for component in rel.split('/') {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                return Err(ConfigError::PathTraversal {
                    id: rel.to_string(),
                    reason: "contains a '..' segment".to_string(),
                });
            }
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    let file_type = meta.file_type();
                    if file_type.is_symlink() {
                        return Err(ConfigError::SymlinkRejected {
                            path: rel.to_string(),
                            reason: "a directory component is a symbolic link".to_string(),
                        });
                    }
                    if !file_type.is_dir() {
                        return Err(ConfigError::SymlinkRejected {
                            path: rel.to_string(),
                            reason: "a directory component is not a directory".to_string(),
                        });
                    }
                    // Label the failure with the root-relative path, never the absolute
                    // one: this error can reach a bus Response.
                    tighten_dir(&current, rel)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    create_dir_exclusive(&current).map_err(|err| io_error(rel, err))?;
                }
                Err(err) => return Err(io_error(rel, err)),
            }
        }
        fsync_dir(&current, rel)
    }

    // -- housekeeping ------------------------------------------------------

    /// Best-effort removal of what a crashed run left behind: staged `.rev-*` directories
    /// under `history/` and `.tmp-*` files under the root, `flows/` and `history/`.
    fn sweep_leftovers(&self) {
        self.sweep_dir("", &[TEMP_PREFIX]);
        self.sweep_dir(FLOWS_DIR, &[TEMP_PREFIX]);
        self.sweep_dir(HISTORY_DIR, &[STAGE_PREFIX, TEMP_PREFIX]);
    }

    fn sweep_dir(&self, dir_rel: &str, prefixes: &[&str]) {
        let entries = match fs::read_dir(self.root.join(dir_rel)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return,
            Err(err) => {
                tracing::warn!(
                    path = dir_rel,
                    error = %err,
                    "could not read a directory while sweeping leftovers"
                );
                return;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    tracing::warn!(error = %err, "could not read a directory entry while sweeping leftovers");
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if !prefixes.iter().any(|prefix| name.starts_with(prefix)) {
                continue;
            }
            let path = entry.path();
            let outcome = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(&path),
                Ok(_) => fs::remove_file(&path),
                Err(err) => Err(err),
            };
            match outcome {
                Ok(()) => tracing::warn!(
                    path = join_rel(dir_rel, &name),
                    "removed a leftover entry from a previous run"
                ),
                Err(err) => tracing::warn!(
                    path = join_rel(dir_rel, &name),
                    error = %err,
                    "could not remove a leftover entry"
                ),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

fn io_error(path: &str, err: io::Error) -> ConfigError {
    ConfigError::Io {
        path: path.to_string(),
        message: err.to_string(),
    }
}

fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

fn parent_rel(rel: &str) -> Option<String> {
    rel.rsplit_once('/').map(|(parent, _)| parent.to_string())
}

fn flow_rel(id: &str) -> String {
    format!("{FLOWS_DIR}/{id}.toml")
}

fn head_rel() -> String {
    join_rel(HISTORY_DIR, HEAD_FILE)
}

fn announced_rel() -> String {
    join_rel(HISTORY_DIR, ANNOUNCED_FILE)
}

/// Validates a Flow id and refuses one that itself looks like a raw credential, so a
/// secret can never be smuggled into — or echoed back from — a file name.
fn check_flow_id(id: &str) -> Result<(), ConfigError> {
    validate_id(id)?;
    if looks_like_secret_value(id) {
        return Err(ConfigError::SecretRejected {
            key_path: "flow.id".to_string(),
            reason: "id looks like a raw credential".to_string(),
        });
    }
    Ok(())
}

fn revision_dir_rel(revision: u64) -> String {
    format!("{HISTORY_DIR}/{revision:0REVISION_WIDTH$}")
}

fn parse_revision_dir_name(name: &str) -> Option<u64> {
    if name.len() != REVISION_WIDTH || !name.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

/// True for a Flow file stem that a raw recovery read may turn back into a path: no
/// hidden name, nothing that could escape the Flow directory, and nothing that looks like
/// a credential (such a file is left alone rather than copied or echoed).
fn is_recoverable_stem(stem: &str) -> bool {
    !stem.is_empty()
        && !stem.starts_with('.')
        && !stem.contains("..")
        && !stem.contains('\\')
        && !stem.contains('\0')
        && !looks_like_secret_value(stem)
}

/// Opens `<root>/.lock` with mode `0600` and takes an exclusive advisory lock on it,
/// failing fast when another store or process already holds it.
fn acquire_lock(root: &Path) -> Result<File, ConfigError> {
    let path = root.join(LOCK_FILE);
    // The lock file is opened for writing and then chmodded, so a symlink planted at
    // `<root>/.lock` would redirect both. Refuse it rather than follow it.
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ConfigError::SymlinkRejected {
                path: LOCK_FILE.to_string(),
                reason: "the configuration lock file is a symbolic link or not a regular file"
                    .to_string(),
            });
        }
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(LOCK_MODE);
    }
    let file = options
        .open(&path)
        .map_err(|err| io_error(LOCK_FILE, err))?;
    set_file_mode(&file, LOCK_MODE).map_err(|err| io_error(LOCK_FILE, err))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(ConfigError::Io {
            path: LOCK_FILE.to_string(),
            message: "configuration root is locked by another ConfigStore or process".to_string(),
        }),
        Err(fs::TryLockError::Error(err)) => Err(io_error(LOCK_FILE, err)),
    }
}

/// Creates one directory, failing if it already exists, and sets its mode to `0700`
/// explicitly.
fn create_dir_exclusive(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(DIR_MODE);
    }
    builder.create(path)?;
    set_dir_mode(path)
}

fn create_dir_all_mode(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(DIR_MODE);
    }
    builder.create(path)
}

#[cfg(unix)]
fn set_dir_mode(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(DIR_MODE))
}

#[cfg(not(unix))]
fn set_dir_mode(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_mode(file: &File, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_file_mode(_file: &File, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Tightens a directory that already exists with group or other permission bits to `0700`.
#[cfg(unix)]
fn tighten_dir(path: &Path, label: &str) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).map_err(|err| io_error(label, err))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 == 0 {
        return Ok(());
    }
    tracing::warn!(
        path = label,
        mode = format!("{mode:o}"),
        "tightening a pre-existing configuration directory to 0700"
    );
    set_dir_mode(path).map_err(|err| io_error(label, err))
}

#[cfg(not(unix))]
fn tighten_dir(_path: &Path, _label: &str) -> Result<(), ConfigError> {
    Ok(())
}

/// `fsync`s a directory so a rename or unlink inside it is durable. Failures are
/// returned, never swallowed.
fn fsync_dir(dir: &Path, label: &str) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        let handle = File::open(dir).map_err(|err| io_error(label, err))?;
        handle.sync_all().map_err(|err| io_error(label, err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, label);
    }
    Ok(())
}

fn to_text(bytes: &[u8], rel: &str) -> Result<String, ConfigError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| ConfigError::Toml(format!("{rel} is not valid UTF-8")))
}

/// Builds a [`ConfigError::Toml`] from a parse failure without ever quoting TOML's own
/// `Display` output, which prints the offending source line and would leak a pasted
/// credential. Only the file label and the 1-based line number are reported.
fn toml_error(label: &str, err: &toml::de::Error, text: &str) -> ConfigError {
    match err.span() {
        Some(span) => {
            let offset = span.start.min(text.len());
            let line = text.as_bytes()[..offset]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count()
                + 1;
            ConfigError::Toml(format!("{label}: invalid TOML at line {line}"))
        }
        None => ConfigError::Toml(format!("{label}: invalid TOML")),
    }
}

/// Runs the secret scan over text that came from, or is about to go to, disk. A parse
/// failure is reported with the file label only; a rejected secret keeps the model's
/// value-free key path.
fn scan_on_disk(label: &str, text: &str) -> Result<(), ConfigError> {
    scan_toml_for_secrets(text).map_err(|err| match err {
        ConfigError::Toml(message) => ConfigError::Toml(format!("{label}: {message}")),
        other => other,
    })
}

/// Maps a model validation failure on a document read from disk to a message built only
/// from the file label and a fixed reason, so no file content can reach an error. A
/// rejected secret is passed through: `model` guarantees its key path is value-free.
fn check_on_disk(label: &str, result: Result<(), ConfigError>) -> Result<(), ConfigError> {
    result.map_err(|err| match err {
        ConfigError::SecretRejected { .. } => err,
        _ => ConfigError::Validation(format!("{label}: failed validation")),
    })
}

fn parse_home(bytes: &[u8]) -> Result<HomeConfig, ConfigError> {
    let text = to_text(bytes, HOME_FILE)?;
    scan_on_disk(HOME_FILE, &text)?;
    let home: HomeConfig = toml::from_str(&text)
        .map_err(|_| ConfigError::Toml(format!("{HOME_FILE}: invalid TOML")))?;
    check_on_disk(HOME_FILE, home.validate())?;
    Ok(home)
}

fn parse_rooms(bytes: &[u8]) -> Result<RoomsConfig, ConfigError> {
    let text = to_text(bytes, ROOMS_FILE)?;
    scan_on_disk(ROOMS_FILE, &text)?;
    let rooms: RoomsConfig = toml::from_str(&text)
        .map_err(|_| ConfigError::Toml(format!("{ROOMS_FILE}: invalid TOML")))?;
    check_on_disk(ROOMS_FILE, rooms.validate())?;
    Ok(rooms)
}

fn parse_flow(stem: &str, bytes: &[u8]) -> Result<FlowConfig, ConfigError> {
    let rel = flow_rel(stem);
    let text = to_text(bytes, &rel)?;
    scan_on_disk(&rel, &text)?;
    let flow: FlowConfig =
        toml::from_str(&text).map_err(|_| ConfigError::Toml(format!("{rel}: invalid TOML")))?;
    check_on_disk(&rel, flow.validate())?;
    if flow.id != stem {
        return Err(ConfigError::Validation(format!(
            "{rel} declares a different id than its file name"
        )));
    }
    Ok(flow)
}

fn parse_tree(files: &TreeFiles) -> Result<TreeState, ConfigError> {
    let home = match &files.home {
        Some(bytes) => Some(parse_home(bytes)?),
        None => None,
    };
    let rooms = match &files.rooms {
        Some(bytes) => parse_rooms(bytes)?,
        None => RoomsConfig::default(),
    };
    let mut flows = BTreeMap::new();
    for (id, bytes) in &files.flows {
        flows.insert(id.clone(), parse_flow(id, bytes)?);
    }
    rooms.validate()?;
    Ok(TreeState { home, rooms, flows })
}

/// Serialises a model to TOML, refuses anything above [`MAX_CONFIG_FILE_BYTES`], scans the
/// exact text for secrets, parses it back and requires the result to equal the input. The
/// returned text is what gets written.
fn round_trip<T>(value: &T, what: &str) -> Result<String, ConfigError>
where
    T: Serialize + DeserializeOwned + PartialEq,
{
    let text = toml::to_string(value)
        .map_err(|_| ConfigError::Toml(format!("{what}: could not be serialised as TOML")))?;
    if text.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::TooLarge(format!(
            "{what} would be larger than {MAX_CONFIG_FILE_BYTES} bytes"
        )));
    }
    scan_on_disk(what, &text)?;
    let back: T = toml::from_str(&text).map_err(|err| toml_error(what, &err, &text))?;
    if back != *value {
        return Err(ConfigError::Toml(format!(
            "{what}: writing and reading it back is not lossless"
        )));
    }
    Ok(text)
}

fn diff_paths(before: &TreeFiles, after: &TreeFiles) -> Vec<String> {
    let mut changed: BTreeSet<String> = BTreeSet::new();
    if before.home != after.home {
        changed.insert(HOME_FILE.to_string());
    }
    if before.rooms != after.rooms {
        changed.insert(ROOMS_FILE.to_string());
    }
    for (id, bytes) in &before.flows {
        if after.flows.get(id) != Some(bytes) {
            changed.insert(flow_rel(id));
        }
    }
    for id in after.flows.keys() {
        if !before.flows.contains_key(id) {
            changed.insert(flow_rel(id));
        }
    }
    changed.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Test-only fault injection
// ---------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    /// Root-relative paths whose next strict write must fail.
    static FAIL_STRICT_WRITES: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Root-relative paths whose next raw write must fail.
    static FAIL_RAW_WRITES: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn injected_write_failure(rel: &str, raw: bool) -> bool {
    let slot = if raw {
        &FAIL_RAW_WRITES
    } else {
        &FAIL_STRICT_WRITES
    };
    slot.with(|paths| {
        let mut paths = paths.borrow_mut();
        match paths.iter().position(|path| path == rel) {
            Some(index) => {
                paths.swap_remove(index);
                true
            }
            None => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FlowEmit, FlowFilter, FlowTrigger, TemperatureUnit};
    use serde_json::json;
    use std::sync::Arc;

    fn actor() -> Actor {
        Actor::new("/users/root", "human", Some("test change".to_string()))
    }

    fn open_store() -> (tempfile::TempDir, ConfigStore) {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("config");
        let store = ConfigStore::open(root).expect("open store");
        (dir, store)
    }

    fn flow(id: &str) -> FlowConfig {
        FlowConfig::new(
            id,
            FlowTrigger {
                path_glob: "/things/living-room/**".to_string(),
                schema: "reading@1".to_string(),
            },
            vec![FlowEmit {
                target_path: "/things/living-room/lamp".to_string(),
                schema: "command.set@1".to_string(),
                deadline_ms: Some(2_000),
                payload: Some(json!({ "level": 80 })),
            }],
        )
    }

    fn room(id: &str, thing_path: &str) -> Room {
        let mut room = Room::new(id, format!("Room {id}"));
        room.thing_paths = vec![thing_path.to_string()];
        room.friendly_names
            .insert(thing_path.to_string(), format!("Alias {id}"));
        room
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    fn revision_numbers(store: &ConfigStore) -> Vec<u64> {
        store
            .revisions()
            .expect("revisions")
            .into_iter()
            .map(|meta| meta.revision)
            .collect()
    }

    fn dot_entries(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.') && name != LOCK_FILE)
            .collect()
    }

    fn fail_strict_writes(paths: &[&str]) {
        FAIL_STRICT_WRITES.with(|slot| {
            *slot.borrow_mut() = paths.iter().map(|path| path.to_string()).collect();
        });
    }

    fn fail_raw_writes(paths: &[&str]) {
        FAIL_RAW_WRITES.with(|slot| {
            *slot.borrow_mut() = paths.iter().map(|path| path.to_string()).collect();
        });
    }

    // -- open --------------------------------------------------------------

    #[test]
    fn open_creates_the_layout_and_a_baseline_revision() {
        let (_dir, store) = open_store();
        assert!(store.root().join(FLOWS_DIR).is_dir());
        assert!(store.root().join(HISTORY_DIR).is_dir());
        assert!(!store.home_path().exists());
        assert!(!store.rooms_path().exists());
        assert!(store.root().join(LOCK_FILE).is_file());

        let revisions = store.revisions().expect("revisions");
        assert_eq!(revisions.len(), 1);
        assert_eq!(revisions[0].revision, 0);
        assert!(revisions[0].rolled_back_to.is_none());
        assert_eq!(store.revision(0).expect("revision 0").revision, 0);
        assert!(matches!(
            store.revision(7),
            Err(ConfigError::RevisionNotFound(7))
        ));
        assert_eq!(store.head_revision().expect("head"), 0);
    }

    #[test]
    fn reopening_does_not_add_a_second_baseline() {
        let (dir, store) = open_store();
        let root = store.root().to_path_buf();
        drop(store);
        let reopened = ConfigStore::open(root).expect("reopen");
        assert_eq!(reopened.revisions().expect("revisions").len(), 1);
        drop(dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_a_symlinked_root() {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = dir.path().join("real");
        fs::create_dir(&real).expect("create dir");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(matches!(
            ConfigStore::open(link),
            Err(ConfigError::SymlinkRejected { .. })
        ));
    }

    #[test]
    fn a_second_store_on_the_same_root_fails_fast() {
        let (_dir, store) = open_store();
        let root = store.root().to_path_buf();

        let err = ConfigStore::open(&root)
            .err()
            .expect("a second store on the same root must fail");
        match err {
            ConfigError::Io { path, message } => {
                assert_eq!(path, LOCK_FILE);
                assert!(
                    message.contains("locked by another ConfigStore or process"),
                    "{message}"
                );
            }
            other => panic!("expected a lock error, got {other:?}"),
        }

        drop(store);
        let reopened = ConfigStore::open(&root).expect("reopen after the first store is dropped");
        assert_eq!(reopened.head_revision().expect("head"), 0);
    }

    #[test]
    fn leftovers_are_swept_at_open() {
        let (dir, store) = open_store();
        let root = store.root().to_path_buf();
        drop(store);

        let staged = root
            .join(HISTORY_DIR)
            .join(format!("{STAGE_PREFIX}{}", Uuid::now_v7()));
        fs::create_dir_all(staged.join(FLOWS_DIR)).expect("create staged dir");
        fs::write(staged.join("flows/ghost.toml"), "id = \"ghost\"\n").expect("write ghost");
        for dir_rel in ["", FLOWS_DIR, HISTORY_DIR] {
            fs::write(
                root.join(dir_rel)
                    .join(format!("{TEMP_PREFIX}{}", Uuid::now_v7())),
                "junk",
            )
            .expect("write temp");
        }

        let reopened = ConfigStore::open(&root).expect("reopen");
        assert!(!staged.exists(), "the staged directory must be swept");
        for dir_rel in ["", FLOWS_DIR, HISTORY_DIR] {
            assert!(
                dot_entries(&root.join(dir_rel)).is_empty(),
                "{dir_rel} still holds leftovers"
            );
        }
        assert!(reopened.list_flows().expect("list").is_empty());
        assert!(reopened.snapshot().expect("snapshot").flows.is_empty());
        drop(dir);
    }

    #[test]
    fn a_tree_with_a_secret_gets_no_baseline_and_reads_fail_closed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("config");
        fs::create_dir_all(root.join(FLOWS_DIR)).expect("create dirs");
        fs::write(
            root.join(FLOWS_DIR).join("leak.toml"),
            "id = \"leak\"\n[trigger]\npath_glob = \"/things/**\"\nschema = \"reading@1\"\n\
             [[emit]]\ntarget_path = \"/things/lamp\"\nschema = \"command.set@1\"\n\
             payload = { token = \"ghp_EXAMPLEexampleEXAMPLEexample1234\" }\n",
        )
        .expect("write leaky flow");

        let store = ConfigStore::open(&root).expect("open must succeed");
        assert!(store.revisions().expect("revisions").is_empty());
        assert!(!root.join(revision_dir_rel(0)).exists());
        assert_eq!(store.head_revision().expect("head"), 0);

        let err = store.load_flow("leak").expect_err("reads fail closed");
        assert!(matches!(err, ConfigError::SecretRejected { .. }), "{err:?}");
        assert!(!err.to_string().contains("ghp_"), "{err}");
        assert!(store.list_flows().is_err());
        assert!(store.snapshot().is_err());
        drop(dir);
    }

    #[cfg(unix)]
    #[test]
    fn preexisting_directories_are_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("config");
        fs::create_dir_all(root.join(FLOWS_DIR)).expect("create dirs");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod root");
        fs::set_permissions(root.join(FLOWS_DIR), fs::Permissions::from_mode(0o755))
            .expect("chmod flows");

        let store = ConfigStore::open(&root).expect("open");
        assert_eq!(mode_of(store.root()), DIR_MODE);
        assert_eq!(mode_of(&store.root().join(FLOWS_DIR)), DIR_MODE);
        assert_eq!(mode_of(&store.root().join(HISTORY_DIR)), DIR_MODE);
        assert_eq!(mode_of(&store.root().join(LOCK_FILE)), LOCK_MODE);
        drop(dir);
    }

    #[test]
    fn open_reconciles_a_live_tree_that_differs_from_the_head() {
        let (dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev2");
        let root = store.root().to_path_buf();
        let head_files = store.read_snapshot(2).expect("head snapshot");
        drop(store);

        // Hand-modify the live tree so it no longer matches the head revision.
        fs::write(root.join(HOME_FILE), "name = \"Handwritten\"\n").expect("write home");
        fs::remove_file(root.join("flows/alpha.toml")).expect("remove alpha");
        fs::write(root.join("flows/rogue.toml"), "id = \"rogue\"\n").expect("write rogue");

        let reopened = ConfigStore::open(&root).expect("reopen");
        assert_eq!(reopened.read_tree_raw().expect("live"), head_files);
        assert_eq!(reopened.head_revision().expect("head"), 2);
        assert!(!root.join("flows/rogue.toml").exists());
        let snapshot = reopened.snapshot().expect("snapshot");
        assert_eq!(snapshot.home.map(|home| home.name), Some("One".to_string()));
        assert_eq!(snapshot.flows.len(), 1);

        // Reconciliation is idempotent and publishes nothing.
        drop(reopened);
        let again = ConfigStore::open(&root).expect("reopen again");
        assert_eq!(again.read_tree_raw().expect("live"), head_files);
        assert_eq!(revision_numbers(&again), vec![0, 1, 2]);
        drop(dir);
    }

    // -- apply / load ------------------------------------------------------

    #[test]
    fn apply_home_rooms_and_flows() {
        let (_dir, store) = open_store();

        let home = HomeConfig {
            name: "Home".to_string(),
            time_zone: Some("Europe/London".to_string()),
            temperature_unit: TemperatureUnit::Fahrenheit,
            homes: Vec::new(),
        };
        let applied = store
            .apply(ConfigChange::SetHome(home.clone()), &actor())
            .expect("apply home");
        assert_eq!(applied.revision, 1);
        assert_eq!(applied.previous_revision, 0);
        assert_eq!(applied.changed_paths, vec![HOME_FILE.to_string()]);
        assert!(applied.rolled_back_to.is_none());
        assert_eq!(store.load_home().expect("load home"), Some(home));

        let rooms = room("living-room", "/things/living-room/lamp");
        let applied = store
            .apply(ConfigChange::UpsertRoom(rooms.clone()), &actor())
            .expect("apply room");
        assert_eq!(applied.revision, 2);
        assert_eq!(applied.changed_paths, vec![ROOMS_FILE.to_string()]);
        let loaded = store.load_rooms().expect("load rooms");
        assert_eq!(loaded.rooms.len(), 1);
        assert_eq!(loaded.room("living-room"), Some(&rooms));

        let applied = store
            .apply(ConfigChange::UpsertFlow(flow("evening")), &actor())
            .expect("apply flow");
        assert_eq!(applied.revision, 3);
        assert_eq!(
            applied.changed_paths,
            vec!["flows/evening.toml".to_string()]
        );
        assert_eq!(
            store.load_flow("evening").expect("load flow"),
            flow("evening")
        );

        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("apply flow");
        let ids: Vec<String> = store
            .list_flows()
            .expect("list flows")
            .into_iter()
            .map(|flow| flow.id)
            .collect();
        assert_eq!(ids, vec!["alpha".to_string(), "evening".to_string()]);

        let snapshot = store.snapshot().expect("snapshot");
        assert_eq!(snapshot.revision, 4);
        assert_eq!(snapshot.flows.len(), 2);
        assert_eq!(snapshot.rooms.rooms.len(), 1);
        assert!(snapshot.home.is_some());
    }

    #[test]
    fn remove_flow_deletes_the_file() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("evening")), &actor())
            .expect("apply");
        let path = store.flow_path("evening").expect("flow path");
        assert!(path.exists());

        let applied = store
            .apply(
                ConfigChange::RemoveFlow {
                    id: "evening".to_string(),
                },
                &actor(),
            )
            .expect("remove");
        assert_eq!(
            applied.changed_paths,
            vec!["flows/evening.toml".to_string()]
        );
        assert!(!path.exists());
        assert!(store.list_flows().expect("list").is_empty());
        assert!(matches!(
            store.load_flow("evening"),
            Err(ConfigError::NotFound(_))
        ));
        assert!(matches!(
            store.apply(
                ConfigChange::RemoveFlow {
                    id: "evening".to_string()
                },
                &actor()
            ),
            Err(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn upsert_flow_replaces_an_existing_flow() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("evening")), &actor())
            .expect("apply");
        let mut updated = flow("evening");
        updated.description = Some("updated".to_string());
        updated.filters = vec![FlowFilter {
            op: "field_exists".to_string(),
            pointer: "/level".to_string(),
            value: None,
        }];
        store
            .apply(ConfigChange::UpsertFlow(updated.clone()), &actor())
            .expect("apply");
        assert_eq!(store.load_flow("evening").expect("load"), updated);
        assert_eq!(store.list_flows().expect("list").len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_0640_and_directories_are_0700() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("Home")), &actor())
            .expect("apply home");
        store
            .apply(
                ConfigChange::UpsertRoom(room("kitchen", "/things/kitchen/kettle")),
                &actor(),
            )
            .expect("apply room");
        store
            .apply(ConfigChange::UpsertFlow(flow("evening")), &actor())
            .expect("apply flow");

        assert_eq!(mode_of(&store.home_path()), FILE_MODE);
        assert_eq!(mode_of(&store.rooms_path()), FILE_MODE);
        assert_eq!(
            mode_of(&store.flow_path("evening").expect("path")),
            FILE_MODE
        );
        assert_eq!(mode_of(store.root()), DIR_MODE);
        assert_eq!(mode_of(&store.root().join(FLOWS_DIR)), DIR_MODE);
        assert_eq!(mode_of(&store.root().join(HISTORY_DIR)), DIR_MODE);
        assert_eq!(mode_of(&store.root().join(LOCK_FILE)), LOCK_MODE);
        assert_eq!(mode_of(&store.root().join("history/HEAD")), FILE_MODE);
        assert_eq!(
            mode_of(&store.root().join("history/000000000001")),
            DIR_MODE
        );
        assert_eq!(
            mode_of(&store.root().join("history/000000000001/home.toml")),
            FILE_MODE
        );
        assert_eq!(
            mode_of(&store.root().join("history/000000000001/meta.toml")),
            FILE_MODE
        );
        assert_eq!(
            mode_of(&store.root().join("history/000000000003/flows")),
            DIR_MODE
        );
    }

    // -- safety ------------------------------------------------------------

    #[test]
    fn traversal_is_rejected_and_writes_nothing_outside_the_root() {
        let (dir, store) = open_store();
        assert!(matches!(
            store.flow_path("../evil"),
            Err(ConfigError::PathTraversal { .. })
        ));
        assert!(matches!(
            store.flow_path(".."),
            Err(ConfigError::PathTraversal { .. })
        ));

        let mut evil = flow("evening");
        evil.id = "../evil".to_string();
        assert!(matches!(
            store.apply(ConfigChange::UpsertFlow(evil), &actor()),
            Err(ConfigError::PathTraversal { .. })
        ));
        assert!(matches!(
            store.apply(
                ConfigChange::RemoveFlow {
                    id: "../../evil".to_string()
                },
                &actor()
            ),
            Err(ConfigError::PathTraversal { .. })
        ));

        assert!(!dir.path().join("evil.toml").exists());
        assert!(!store.root().join("evil.toml").exists());
        assert!(!store
            .root()
            .join("flows")
            .join("..")
            .join("evil.toml")
            .exists());
        assert_eq!(store.revisions().expect("revisions").len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_inside_the_root_are_rejected() {
        let (dir, store) = open_store();
        let outside = dir.path().join("outside.toml");
        fs::write(&outside, "name = \"outside\"\n").expect("write outside");

        std::os::unix::fs::symlink(&outside, store.home_path()).expect("symlink home");
        assert!(matches!(
            store.load_home(),
            Err(ConfigError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            store.apply(ConfigChange::SetHome(HomeConfig::new("Home")), &actor()),
            Err(ConfigError::SymlinkRejected { .. })
        ));
        fs::remove_file(store.home_path()).expect("remove symlink");

        std::os::unix::fs::symlink(&outside, store.root().join("flows/evil.toml"))
            .expect("symlink flow");
        assert!(matches!(
            store.list_flows(),
            Err(ConfigError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            store.apply(ConfigChange::UpsertFlow(flow("evening")), &actor()),
            Err(ConfigError::SymlinkRejected { .. })
        ));
        assert_eq!(store.revisions().expect("revisions").len(), 1);
    }

    #[test]
    fn plaintext_secrets_are_rejected_and_nothing_is_written() {
        let (_dir, store) = open_store();
        let mut leaky = flow("evening");
        leaky.emit[0].payload = Some(json!({
            "token": "sk-test-EXAMPLE0000000000000000"
        }));
        let err = store
            .apply(ConfigChange::UpsertFlow(leaky.clone()), &actor())
            .expect_err("must reject");
        assert!(matches!(err, ConfigError::SecretRejected { .. }));
        assert!(!err.to_string().contains("EXAMPLE"));
        assert!(!store.root().join("flows/evening.toml").exists());
        assert_eq!(store.revisions().expect("revisions").len(), 1);

        let mut leaky_home = HomeConfig::new("Home");
        leaky_home.name = "${X} sk-live-abcdefghijklmnop".to_string();
        assert!(matches!(
            store.apply(ConfigChange::SetHome(leaky_home), &actor()),
            Err(ConfigError::SecretRejected { .. })
        ));
        assert!(!store.home_path().exists());

        let mut secret_id = flow("evening");
        secret_id.id = "sk-test-example0000000000000000".to_string();
        assert!(matches!(
            store.apply(ConfigChange::UpsertFlow(secret_id), &actor()),
            Err(ConfigError::SecretRejected { .. })
        ));
    }

    #[test]
    fn validate_change_writes_nothing() {
        let (_dir, store) = open_store();
        let change = ConfigChange::UpsertFlow(flow("evening"));
        store.validate_change(&change).expect("valid");
        assert!(!store.root().join("flows/evening.toml").exists());
        assert_eq!(store.revisions().expect("revisions").len(), 1);

        let mut leaky = flow("evening");
        leaky.emit[0].payload = Some(json!({ "note": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" }));
        assert!(matches!(
            store.validate_change(&ConfigChange::UpsertFlow(leaky)),
            Err(ConfigError::SecretRejected { .. })
        ));
        assert!(matches!(
            store.validate_change(&ConfigChange::RemoveFlow {
                id: "missing".to_string()
            }),
            Err(ConfigError::NotFound(_))
        ));
        assert_eq!(store.revisions().expect("revisions").len(), 1);
        assert!(!store.root().join("flows/evening.toml").exists());
    }

    #[test]
    fn hand_edited_files_fail_closed() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("evening")), &actor())
            .expect("apply");
        let path = store.flow_path("evening").expect("path");

        fs::write(
            &path,
            "id = \"evening\"\n[trigger]\npath_glob = \"/things/**\"\nschema = \"reading@1\"\n\
             [[emit]]\ntarget_path = \"/things/lamp\"\nschema = \"command.set@1\"\n\
             payload = { token = \"sk-test-EXAMPLE0000000000000000\" }\n",
        )
        .expect("write");
        assert!(matches!(
            store.load_flow("evening"),
            Err(ConfigError::SecretRejected { .. })
        ));

        fs::write(
            &path,
            "id = \"evening\"\n[trigger]\npath_glob = \"no-leading-slash\"\nschema = \"reading@1\"\n\
             [[emit]]\ntarget_path = \"/things/lamp\"\nschema = \"command.set@1\"\n",
        )
        .expect("write");
        assert!(matches!(
            store.load_flow("evening"),
            Err(ConfigError::Validation(_))
        ));

        fs::write(&path, "id = \"other\"\n").expect("write");
        assert!(store.load_flow("evening").is_err());

        fs::write(&path, "this is not toml = = =").expect("write");
        assert!(matches!(
            store.load_flow("evening"),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn errors_never_echo_toml_source_lines() {
        let (_dir, store) = open_store();
        let path = store.root().join("flows/leak.toml");

        // Invalid TOML whose offending line holds a pasted token.
        fs::write(&path, "api_key = ghp_EXAMPLEexampleEXAMPLEexample1234\n").expect("write");
        let err = store.load_flow("leak").expect_err("invalid TOML");
        assert!(matches!(err, ConfigError::Toml(_)), "{err:?}");
        assert!(!err.to_string().contains("ghp_"), "{err}");
        let err = store.snapshot().expect_err("the whole tree fails closed");
        assert!(!err.to_string().contains("ghp_"), "{err}");

        // The same value in valid TOML is a rejected secret: the key path is reported, the
        // value is not.
        fs::write(
            &path,
            "api_key = \"ghp_EXAMPLEexampleEXAMPLEexample1234\"\n",
        )
        .expect("write");
        let err = store.load_flow("leak").expect_err("secret");
        assert!(matches!(err, ConfigError::SecretRejected { .. }), "{err:?}");
        assert!(!err.to_string().contains("ghp_"), "{err}");

        // Revision metadata is read the same way.
        let meta = store.root().join(revision_dir_rel(0)).join(META_FILE);
        fs::write(
            &meta,
            "revision = 0\napi_key = ghp_EXAMPLEexampleEXAMPLEexample1234\n",
        )
        .expect("write meta");
        let err = store.revision(0).expect_err("invalid metadata");
        assert!(!err.to_string().contains("ghp_"), "{err}");
    }

    #[test]
    fn oversized_files_are_rejected() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("evening")), &actor())
            .expect("apply");
        let path = store.flow_path("evening").expect("path");
        let padding = "# padding padding padding padding padding padding\n".repeat(6000);
        fs::write(&path, padding).expect("write");
        assert!(matches!(
            store.load_flow("evening"),
            Err(ConfigError::TooLarge(_))
        ));
    }

    #[test]
    fn oversized_writes_are_rejected_and_the_store_still_works() {
        let (_dir, store) = open_store();
        let mut huge = flow("huge");
        huge.emit[0].payload = Some(json!({
            "note": "x".repeat(MAX_CONFIG_FILE_BYTES as usize)
        }));

        let err = store
            .apply(ConfigChange::UpsertFlow(huge), &actor())
            .expect_err("an oversized document must be refused");
        assert!(matches!(err, ConfigError::TooLarge(_)), "{err:?}");
        assert!(!store.root().join("flows/huge.toml").exists());
        assert_eq!(revision_numbers(&store), vec![0]);

        // The anti-brick property: everything still works after the refused write.
        store
            .apply(ConfigChange::UpsertFlow(flow("small")), &actor())
            .expect("apply still works");
        assert_eq!(store.list_flows().expect("list").len(), 1);
        store.rollback(0, &actor()).expect("rollback still works");
        assert!(store.list_flows().expect("list").is_empty());
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("Home")), &actor())
            .expect("apply still works");
        assert_eq!(
            store.load_home().expect("load").map(|home| home.name),
            Some("Home".to_string())
        );
    }

    #[test]
    fn a_bad_live_flow_does_not_block_remove_or_rollback() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev1");
        store
            .apply(ConfigChange::UpsertFlow(flow("beta")), &actor())
            .expect("rev2");

        // Hand-edit beta into something no read can parse.
        let beta = store.flow_path("beta").expect("path");
        let padding = "# padding padding padding padding padding padding\n".repeat(6000);
        fs::write(&beta, padding).expect("write");
        assert!(matches!(
            store.load_flow("beta"),
            Err(ConfigError::TooLarge(_))
        ));
        assert!(store.list_flows().is_err());
        assert!(store.snapshot().is_err());

        // Removing a different Flow still works: only raw bytes are touched.
        let applied = store
            .apply(
                ConfigChange::RemoveFlow {
                    id: "alpha".to_string(),
                },
                &actor(),
            )
            .expect("remove alpha");
        assert_eq!(applied.changed_paths, vec!["flows/alpha.toml".to_string()]);
        assert!(!store.flow_path("alpha").expect("path").exists());

        // So does rolling back to a revision that predates the bad file.
        let rolled = store.rollback(1, &actor()).expect("rollback");
        assert_eq!(rolled.rolled_back_to, Some(1));
        assert!(!beta.exists());
        let ids: Vec<String> = store
            .list_flows()
            .expect("list")
            .into_iter()
            .map(|flow| flow.id)
            .collect();
        assert_eq!(ids, vec!["alpha".to_string()]);

        // The same holds for a file that is small but unparseable.
        store
            .apply(ConfigChange::UpsertFlow(flow("gamma")), &actor())
            .expect("apply gamma");
        let gamma = store.flow_path("gamma").expect("path");
        fs::write(&gamma, "this is not toml = = =").expect("write");
        assert!(matches!(
            store.load_flow("gamma"),
            Err(ConfigError::Toml(_))
        ));
        store
            .apply(
                ConfigChange::RemoveFlow {
                    id: "alpha".to_string(),
                },
                &actor(),
            )
            .expect("remove alpha again");
        store.rollback(1, &actor()).expect("rollback again");
        assert!(!gamma.exists());
        assert_eq!(store.list_flows().expect("list").len(), 1);
    }

    // -- revisions and rollback -------------------------------------------

    #[test]
    fn rollback_restores_byte_identical_contents_and_deletes_later_flows() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(
                ConfigChange::UpsertRoom(room("kitchen", "/things/kitchen/kettle")),
                &actor(),
            )
            .expect("rev2");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev3");

        let home_before = fs::read(store.home_path()).expect("read home");
        let rooms_before = fs::read(store.rooms_path()).expect("read rooms");
        let alpha_before = fs::read(store.flow_path("alpha").expect("path")).expect("read flow");

        store
            .apply(ConfigChange::UpsertFlow(flow("beta")), &actor())
            .expect("rev4");
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("Two")), &actor())
            .expect("rev5");
        assert!(store.flow_path("beta").expect("path").exists());

        let applied = store.rollback(3, &actor()).expect("rollback");
        assert_eq!(applied.rolled_back_to, Some(3));
        assert_eq!(applied.revision, 6);
        assert_eq!(applied.previous_revision, 5);
        assert_eq!(
            applied.changed_paths,
            vec!["flows/beta.toml".to_string(), HOME_FILE.to_string()]
        );

        assert_eq!(fs::read(store.home_path()).expect("read"), home_before);
        assert_eq!(fs::read(store.rooms_path()).expect("read"), rooms_before);
        assert_eq!(
            fs::read(store.flow_path("alpha").expect("path")).expect("read"),
            alpha_before
        );
        assert!(!store.flow_path("beta").expect("path").exists());

        let meta = store.revision(6).expect("meta");
        assert_eq!(meta.rolled_back_to, Some(3));
        assert_eq!(meta.changed_paths, applied.changed_paths);
        assert_eq!(meta.actor_principal, "/users/root");
        assert_eq!(meta.actor_origin, "human");
        assert_eq!(meta.reason.as_deref(), Some("test change"));

        let revisions = store.revisions().expect("revisions");
        let numbers: Vec<u64> = revisions.iter().map(|meta| meta.revision).collect();
        assert_eq!(numbers, vec![0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn rollback_to_revision_zero_empties_the_tree() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(
                ConfigChange::UpsertRoom(room("kitchen", "/things/kitchen/kettle")),
                &actor(),
            )
            .expect("rev2");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev3");

        let applied = store.rollback(0, &actor()).expect("rollback");
        assert_eq!(applied.rolled_back_to, Some(0));
        assert_eq!(
            applied.changed_paths,
            vec![
                "flows/alpha.toml".to_string(),
                HOME_FILE.to_string(),
                ROOMS_FILE.to_string()
            ]
        );
        assert!(!store.home_path().exists());
        assert!(!store.rooms_path().exists());
        assert!(store.load_home().expect("load").is_none());
        assert!(store.load_rooms().expect("load").rooms.is_empty());
        assert!(store.list_flows().expect("list").is_empty());
    }

    #[test]
    fn rollback_to_a_missing_revision_fails() {
        let (_dir, store) = open_store();
        assert!(matches!(
            store.rollback(42, &actor()),
            Err(ConfigError::RevisionNotFound(42))
        ));
        assert_eq!(store.revisions().expect("revisions").len(), 1);
    }

    #[test]
    fn rollback_rejects_a_snapshot_that_no_longer_validates() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev1");
        let snapshot_flow = store.root().join("history/000000000001/flows/alpha.toml");
        fs::write(
            &snapshot_flow,
            "id = \"alpha\"\n[trigger]\npath_glob = \"/things/**\"\nschema = \"reading@1\"\n\
             [[emit]]\ntarget_path = \"/things/lamp\"\nschema = \"command.set@1\"\n\
             payload = { token = \"sk-test-EXAMPLE0000000000000000\" }\n",
        )
        .expect("write");
        assert!(matches!(
            store.rollback(1, &actor()),
            Err(ConfigError::SecretRejected { .. })
        ));
        assert_eq!(store.revisions().expect("revisions").len(), 2);
    }

    #[test]
    fn rollback_restores_a_hand_corrupted_tree_exactly() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev2");
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("Two")), &actor())
            .expect("rev3");
        store
            .apply(ConfigChange::UpsertFlow(flow("beta")), &actor())
            .expect("rev4");
        let target = store.read_snapshot(2).expect("snapshot 2");

        // Corrupt the live tree by hand: unparseable home, truncated Flow, missing Flow.
        fs::write(store.home_path(), "name = ").expect("corrupt home");
        fs::write(
            store.flow_path("alpha").expect("path"),
            "id = \"alpha\"\n[trigger]\n",
        )
        .expect("corrupt alpha");
        fs::remove_file(store.flow_path("beta").expect("path")).expect("delete beta");
        assert!(store.snapshot().is_err());

        let applied = store.rollback(2, &actor()).expect("rollback");
        assert_eq!(applied.revision, 5);
        assert_eq!(store.read_tree_raw().expect("live"), target);
        assert_eq!(
            store
                .snapshot()
                .expect("snapshot")
                .home
                .map(|home| home.name),
            Some("One".to_string())
        );
        assert_eq!(store.list_flows().expect("list").len(), 1);
    }

    #[test]
    fn noop_apply_and_noop_rollback_publish_nothing() {
        let (_dir, store) = open_store();

        // A rollback to the revision the live tree already matches publishes nothing.
        let rolled = store.rollback(0, &actor()).expect("noop rollback");
        assert_eq!(rolled.revision, 0);
        assert_eq!(rolled.previous_revision, 0);
        assert!(rolled.changed_paths.is_empty());
        assert_eq!(rolled.rolled_back_to, Some(0));
        assert_eq!(revision_numbers(&store), vec![0]);

        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        let again = store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("noop apply");
        assert_eq!(again.revision, 1);
        assert_eq!(again.previous_revision, 1);
        assert!(again.changed_paths.is_empty());
        assert!(again.rolled_back_to.is_none());
        assert_eq!(revision_numbers(&store), vec![0, 1]);

        let rolled = store.rollback(1, &actor()).expect("noop rollback to head");
        assert_eq!(rolled.revision, 1);
        assert_eq!(rolled.previous_revision, 1);
        assert!(rolled.changed_paths.is_empty());
        assert_eq!(rolled.rolled_back_to, Some(1));
        assert_eq!(revision_numbers(&store), vec![0, 1]);
        assert_eq!(store.head_revision().expect("head"), 1);
    }

    #[test]
    fn head_revision_reports_the_highest_published_revision() {
        let (_dir, store) = open_store();
        assert_eq!(store.head_revision().expect("head"), 0);
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev2");
        assert_eq!(store.head_revision().expect("head"), 2);
        store.rollback(1, &actor()).expect("rollback");
        assert_eq!(store.head_revision().expect("head"), 3);
        assert_eq!(store.snapshot().expect("snapshot").revision, 3);
    }

    #[test]
    fn validate_rollback_checks_restorability_without_writing() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev1");
        let history = store.root().join(HISTORY_DIR);
        let entries_before = fs::read_dir(&history).expect("read history").count();

        assert!(store.validate_rollback(0).is_ok());
        assert!(store.validate_rollback(1).is_ok());
        assert!(matches!(
            store.validate_rollback(42),
            Err(ConfigError::RevisionNotFound(42))
        ));

        // A snapshot that no longer validates is not restorable.
        fs::write(
            history
                .join("000000000001")
                .join(FLOWS_DIR)
                .join("alpha.toml"),
            "id = \"alpha\"\n[trigger]\npath_glob = \"/things/**\"\nschema = \"reading@1\"\n\
             [[emit]]\ntarget_path = \"/things/lamp\"\nschema = \"command.set@1\"\n\
             payload = { token = \"sk-test-EXAMPLE0000000000000000\" }\n",
        )
        .expect("write");
        assert!(matches!(
            store.validate_rollback(1),
            Err(ConfigError::SecretRejected { .. })
        ));

        // Nothing was written.
        assert_eq!(
            fs::read_dir(&history).expect("read history").count(),
            entries_before
        );
        assert_eq!(revision_numbers(&store), vec![0, 1]);
        assert!(dot_entries(&history).is_empty());
        assert!(dot_entries(store.root()).is_empty());
    }

    #[test]
    fn announced_revision_round_trips_and_never_moves_backwards() {
        let (dir, store) = open_store();
        assert_eq!(store.announced_revision().expect("announced"), 0);

        store.mark_announced(7).expect("mark 7");
        assert_eq!(store.announced_revision().expect("announced"), 7);
        store.mark_announced(3).expect("a lower value is ignored");
        assert_eq!(store.announced_revision().expect("announced"), 7);
        store.mark_announced(7).expect("the same value is ignored");
        assert_eq!(store.announced_revision().expect("announced"), 7);
        assert_eq!(
            mode_of(&store.root().join(HISTORY_DIR).join(ANNOUNCED_FILE)),
            FILE_MODE
        );

        let root = store.root().to_path_buf();
        drop(store);
        let reopened = ConfigStore::open(&root).expect("reopen");
        assert_eq!(reopened.announced_revision().expect("announced"), 7);
        reopened.mark_announced(9).expect("mark 9");
        assert_eq!(reopened.announced_revision().expect("announced"), 9);
        drop(dir);
    }

    // -- numbering and retention ------------------------------------------

    #[test]
    fn an_incomplete_revision_directory_does_not_block_publishing() {
        let (_dir, store) = open_store();
        // A 12-digit directory without meta.toml is not a revision, but its number is
        // still taken.
        let blocked = store.root().join(revision_dir_rel(3));
        fs::create_dir_all(blocked.join(FLOWS_DIR)).expect("create dir");
        fs::write(blocked.join("flows/ghost.toml"), "id = \"ghost\"\n").expect("write");

        let applied = store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("apply");
        assert_eq!(applied.revision, 4);
        assert_eq!(applied.previous_revision, 0);
        assert_eq!(revision_numbers(&store), vec![0, 4]);
        assert_eq!(store.head_revision().expect("head"), 4);
    }

    #[test]
    fn revision_numbers_are_never_reused_after_wiping_history() {
        let (_dir, store) = open_store();
        for index in 0..3 {
            store
                .apply(
                    ConfigChange::SetHome(HomeConfig::new(format!("Home {index}"))),
                    &actor(),
                )
                .expect("apply");
        }
        assert_eq!(store.head_revision().expect("head"), 3);

        // Wiping history/ at runtime empties it; the high-water mark must survive.
        fs::remove_dir_all(store.root().join(HISTORY_DIR)).expect("wipe history");
        assert_eq!(store.head_revision().expect("head"), 0);

        let applied = store
            .apply(ConfigChange::SetHome(HomeConfig::new("Home 3")), &actor())
            .expect("apply after the wipe");
        assert_eq!(applied.revision, 4);
        assert_eq!(applied.previous_revision, 0);
        assert!(store
            .root()
            .join(revision_dir_rel(4))
            .join(META_FILE)
            .is_file());
        assert_eq!(store.head_revision().expect("head"), 4);
    }

    #[test]
    fn retention_prunes_the_oldest_revisions_and_keeps_the_head() {
        let (_dir, store) = open_store();
        let mutations = MAX_REVISIONS + 2;
        for index in 0..mutations {
            store
                .apply(
                    ConfigChange::SetHome(HomeConfig::new(format!("Home {index}"))),
                    &actor(),
                )
                .expect("apply");
        }
        let head = mutations as u64;

        let numbers = revision_numbers(&store);
        assert_eq!(numbers.len(), MAX_REVISIONS);
        assert_eq!(numbers.first().copied(), Some(3));
        assert_eq!(numbers.last().copied(), Some(head));
        assert_eq!(store.head_revision().expect("head"), head);
        assert!(!store.root().join(revision_dir_rel(0)).exists());
        assert!(!store.root().join(revision_dir_rel(2)).exists());
        assert!(store.root().join(revision_dir_rel(3)).is_dir());
        assert!(matches!(
            store.revision(0),
            Err(ConfigError::RevisionNotFound(0))
        ));

        // The head is still restorable, and rolling back to it is a no-op.
        let rolled = store.rollback(head, &actor()).expect("rollback to head");
        assert_eq!(rolled.revision, head);
        assert_eq!(rolled.rolled_back_to, Some(head));
        assert!(rolled.changed_paths.is_empty());
        store.validate_rollback(head).expect("head is restorable");

        // Numbers are never reused after pruning either.
        let next = store
            .apply(
                ConfigChange::SetHome(HomeConfig::new("Home next")),
                &actor(),
            )
            .expect("apply");
        assert_eq!(next.revision, head + 1);
        assert_eq!(next.previous_revision, head);
    }

    // -- atomicity ---------------------------------------------------------

    #[test]
    fn a_failed_live_apply_publishes_a_compensating_revision() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev2");
        let before = store.read_tree_raw().expect("pre-image");

        // A directory squatting where a file must be written makes the live apply fail
        // after the revision has already been published.
        let squatted = store.root().join("flows/beta.toml");
        fs::create_dir(&squatted).expect("squat");

        let err = store
            .apply(ConfigChange::UpsertFlow(flow("beta")), &actor())
            .expect_err("the live apply must fail");
        assert!(matches!(err, ConfigError::Io { .. }), "{err:?}");

        // The live tree is exactly the pre-image again.
        assert_eq!(store.read_tree_raw().expect("live"), before);
        assert_eq!(
            fs::read(store.home_path()).expect("read home"),
            *before.home.as_ref().expect("home bytes")
        );

        // Revision 3 is the durable intent, revision 4 reverts it.
        assert_eq!(revision_numbers(&store), vec![0, 1, 2, 3, 4]);
        assert_eq!(store.head_revision().expect("head"), 4);
        let compensation = store.revision(4).expect("compensation");
        assert_eq!(compensation.reason.as_deref(), Some(COMPENSATION_REASON));
        assert_eq!(compensation.actor_principal, "/users/root");
        assert_eq!(compensation.actor_origin, "human");
        assert!(compensation.rolled_back_to.is_none());
        assert_eq!(store.read_snapshot(4).expect("snapshot"), before);

        assert!(
            dot_entries(&store.root().join(HISTORY_DIR)).is_empty(),
            "staging leftovers"
        );
        assert!(dot_entries(store.root()).is_empty());
    }

    #[test]
    fn a_failed_restore_publishes_nothing_and_reports_the_head_as_authoritative() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev2");
        store
            .apply(ConfigChange::UpsertFlow(flow("beta")), &actor())
            .expect("rev3");
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("Two")), &actor())
            .expect("rev4");
        let mut updated = flow("beta");
        updated.description = Some("updated".to_string());
        store
            .apply(ConfigChange::UpsertFlow(updated), &actor())
            .expect("rev5");

        // The live apply writes home.toml and then fails on flows/beta.toml; restoring the
        // pre-image then fails while writing home.toml back.
        fail_strict_writes(&[&flow_rel("beta")]);
        fail_raw_writes(&[HOME_FILE]);

        let err = store.rollback(3, &actor()).expect_err("must fail");
        assert!(matches!(err, ConfigError::Io { .. }), "{err:?}");
        let message = err.to_string();
        assert!(message.contains("authoritative"), "{message}");
        assert!(message.contains("reconciliation"), "{message}");

        // The intent revision is the head and nothing was published after it.
        assert_eq!(revision_numbers(&store), vec![0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(store.head_revision().expect("head"), 6);
        assert_eq!(store.revision(6).expect("intent").rolled_back_to, Some(3));

        // The next open rolls the mixed live tree forward to the head revision.
        let root = store.root().to_path_buf();
        drop(store);
        let reopened = ConfigStore::open(&root).expect("reopen");
        assert_eq!(reopened.head_revision().expect("head"), 6);
        assert_eq!(
            reopened.read_tree_raw().expect("live"),
            reopened.read_snapshot(6).expect("head snapshot")
        );
        assert_eq!(revision_numbers(&reopened), vec![0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn no_temp_files_are_left_behind_after_a_successful_apply() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("One")), &actor())
            .expect("rev1");
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("rev2");
        for dir in [
            store.root().to_path_buf(),
            store.root().join(FLOWS_DIR),
            store.root().join(HISTORY_DIR),
        ] {
            let leftovers = dot_entries(&dir);
            assert!(leftovers.is_empty(), "{dir:?} has leftovers {leftovers:?}");
        }
    }

    #[test]
    fn concurrent_applies_all_succeed_with_unique_monotonic_revisions() {
        let (_dir, store) = open_store();
        let store = Arc::new(store);
        let threads = 8usize;
        let per_thread = 5usize;

        let handles: Vec<_> = (0..threads)
            .map(|thread_index| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || {
                    let mut applied = Vec::new();
                    for index in 0..per_thread {
                        let id = format!("flow-{thread_index}-{index}");
                        let change = ConfigChange::UpsertFlow(flow(&id));
                        applied.push(store.apply(change, &actor()).expect("apply"));
                    }
                    applied
                })
            })
            .collect();

        let mut revisions = Vec::new();
        for handle in handles {
            for applied in handle.join().expect("thread") {
                assert!(applied.revision > applied.previous_revision);
                revisions.push(applied.revision);
            }
        }

        let total = threads * per_thread;
        assert_eq!(revisions.len(), total);
        let mut unique = revisions.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), total, "revisions must be unique");
        assert_eq!(unique, (1..=total as u64).collect::<Vec<u64>>());

        let published: Vec<u64> = store
            .revisions()
            .expect("revisions")
            .into_iter()
            .map(|meta| meta.revision)
            .collect();
        assert_eq!(published, (0..=total as u64).collect::<Vec<u64>>());
        assert_eq!(store.list_flows().expect("list").len(), total);
    }

    // -- helpers -----------------------------------------------------------

    #[test]
    fn revision_dir_names_are_twelve_digits() {
        assert_eq!(revision_dir_rel(0), "history/000000000000");
        assert_eq!(revision_dir_rel(7), "history/000000000007");
        assert_eq!(parse_revision_dir_name("000000000007"), Some(7));
        assert_eq!(parse_revision_dir_name("7"), None);
        assert_eq!(parse_revision_dir_name(".rev-1-2"), None);
        assert_eq!(parse_revision_dir_name("00000000000a"), None);
    }

    #[test]
    fn diff_paths_is_sorted_and_deduplicated() {
        let before = TreeFiles {
            home: Some(b"a".to_vec()),
            rooms: None,
            flows: BTreeMap::from([("alpha".to_string(), b"x".to_vec())]),
        };
        let after = TreeFiles {
            home: Some(b"b".to_vec()),
            rooms: Some(b"r".to_vec()),
            flows: BTreeMap::from([
                ("alpha".to_string(), b"x".to_vec()),
                ("beta".to_string(), b"y".to_vec()),
            ]),
        };
        assert_eq!(
            diff_paths(&before, &after),
            vec![
                "flows/beta.toml".to_string(),
                HOME_FILE.to_string(),
                ROOMS_FILE.to_string()
            ]
        );
        assert_eq!(diff_paths(&before, &before), Vec::<String>::new());
    }

    #[test]
    fn state_without_a_home_omits_the_file() {
        let (_dir, store) = open_store();
        store
            .apply(ConfigChange::UpsertFlow(flow("alpha")), &actor())
            .expect("apply");
        assert!(!store.home_path().exists());
        assert!(!store.rooms_path().exists());
        assert!(!store.root().join("history/000000000001/home.toml").exists());
        assert!(!store
            .root()
            .join("history/000000000001/rooms.toml")
            .exists());
        assert!(store
            .root()
            .join("history/000000000001/flows/alpha.toml")
            .exists());
    }

    #[test]
    fn a_failed_history_write_unpublishes_the_revision() {
        let (_dir, store) = open_store();
        let before = store.revisions().expect("revisions").len();

        // The high-water mark write fails AFTER the staged directory was renamed into
        // place. The revision must be unpublished, never left behind for reconciliation to
        // apply at the next open.
        fail_strict_writes(&[&head_rel()]);
        let err = match store.apply(ConfigChange::SetHome(HomeConfig::new("Brisbane")), &actor()) {
            Ok(_) => panic!("the apply must fail"),
            Err(err) => err,
        };
        assert!(
            matches!(err, ConfigError::Io { .. }),
            "unexpected error: {err}"
        );
        assert!(
            !store.root().join(revision_dir_rel(1)).exists(),
            "a revision the caller was told failed must not stay published"
        );
        assert!(
            !store.home_path().exists(),
            "nothing may reach the live tree"
        );
        assert_eq!(store.revisions().expect("revisions").len(), before);

        // The store still works afterwards.
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("Brisbane")), &actor())
            .expect("a later apply succeeds");
        assert!(store.home_path().exists());
    }

    #[test]
    fn a_divergent_live_tree_is_preserved_before_roll_forward() {
        let (dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("Brisbane")), &actor())
            .expect("apply");
        let head = store.head_revision().expect("head");
        let head_home = fs::read(store.home_path()).expect("head home bytes");
        drop(store);

        // Simulate an offline hand edit, for example a `git checkout` while the store was
        // closed. It must not be discarded silently.
        let root = dir.path().join("config");
        fs::write(root.join(HOME_FILE), b"name = \"Handwritten\"\n").expect("hand edit");

        let store = ConfigStore::open(root).expect("reopen");
        assert_eq!(
            fs::read(store.home_path()).expect("home"),
            head_home,
            "the live tree must still be rolled forward to the head revision"
        );
        let preserved: Vec<String> = fs::read_dir(store.root().join(HISTORY_DIR))
            .expect("history")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(RECOVERED_PREFIX))
            .collect();
        assert_eq!(
            preserved.len(),
            1,
            "the divergent bytes must be preserved exactly once"
        );
        assert_eq!(
            fs::read(
                store
                    .root()
                    .join(HISTORY_DIR)
                    .join(&preserved[0])
                    .join(HOME_FILE)
            )
            .expect("preserved home"),
            b"name = \"Handwritten\"\n"
        );
        // A preserved directory is not a revision.
        assert!(store.revision(head).is_ok());
        assert!(store
            .revisions()
            .expect("revisions")
            .iter()
            .all(|meta| meta.revision <= head));
    }

    #[test]
    fn the_high_water_mark_never_regresses() {
        let (dir, store) = open_store();
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("A")), &actor())
            .expect("apply 1");
        store
            .apply(ConfigChange::SetHome(HomeConfig::new("B")), &actor())
            .expect("apply 2");
        let head = store.head_revision().expect("head");
        assert_eq!(head, 2);
        drop(store);

        // Wipe every numbered revision directory but keep the mark, then reopen: the
        // baseline path must not lower the mark back to 0 and reuse numbers.
        let history = dir.path().join("config").join(HISTORY_DIR);
        for entry in fs::read_dir(&history).expect("history") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.len() == REVISION_WIDTH && name.chars().all(|c| c.is_ascii_digit()) {
                fs::remove_dir_all(entry.path()).expect("remove revision");
            }
        }
        let store = ConfigStore::open(dir.path().join("config")).expect("reopen");
        let applied = store
            .apply(ConfigChange::SetHome(HomeConfig::new("C")), &actor())
            .expect("apply 3");
        assert!(
            applied.revision > head,
            "revision numbers must never be reused, got {}",
            applied.revision
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_lock_file_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("config");
        fs::create_dir_all(&root).expect("root");
        let outside = dir.path().join("outside");
        fs::write(&outside, b"x").expect("outside file");
        std::os::unix::fs::symlink(&outside, root.join(LOCK_FILE)).expect("symlink");

        let err = match ConfigStore::open(root) {
            Ok(_) => panic!("a symlinked lock file must be refused"),
            Err(err) => err,
        };
        assert!(
            matches!(err, ConfigError::SymlinkRejected { .. }),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_whole_rooms_document_is_stored_and_survives_reopening() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("config");
        let mut rooms = RoomsConfig::default();
        let mut zebra = Room::new("zebra", "Zebra");
        zebra.thing_paths.push("/shelly/plug".to_string());
        rooms.rooms = vec![zebra, Room::new("attic", "Attic")];
        rooms.no_room = vec!["/helpers/guest-mode".to_string()];
        rooms
            .device_names
            .insert("/helpers/guest-mode".to_string(), "Guest mode".to_string());
        {
            let store = ConfigStore::open(&root).expect("open");
            let applied = store
                .apply(ConfigChange::SetRooms(rooms.clone()), &actor())
                .expect("apply");
            assert_eq!(applied.changed_paths, vec![ROOMS_FILE.to_string()]);
        }
        let store = ConfigStore::open(&root).expect("reopen");
        assert_eq!(store.load_rooms().expect("load"), rooms);

        let mut bad = rooms.clone();
        bad.no_room.push("/shelly/plug".to_string());
        assert!(store.apply(ConfigChange::SetRooms(bad), &actor()).is_err());
        assert_eq!(store.load_rooms().expect("load"), rooms);
    }
}
