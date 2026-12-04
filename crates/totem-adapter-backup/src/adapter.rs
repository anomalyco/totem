//! Adapter wiring, configuration and passphrase sources for `totem-adapter-backup`.
//!
//! [`build_backup_app`] assembles a grant-hardened [`AdapterApp`] over the public `totem-core`
//! adapter API: it registers the four request schemas plus the retained `backup.status@1`, mounts
//! one Thing at [`BACKUP_THING_PATH`], declares `egress_none()` and a
//! `SecretMode::DirectLocalOnly` for every configured key id, and answers requests with typed
//! handlers.
//!
//! # Secrets never travel on the bus (RULES.md rule 4)
//!
//! A request carries only an opaque `key_id`. Passphrase material is resolved inside this
//! adapter through a [`PassphraseSource`] — an environment variable, a mode-0600 file, or an
//! in-memory map for tests — and is never emitted, logged or placed in an error message.
//!
//! Because this adapter resolves the raw passphrase bytes in its own process (and holds the
//! derived key), the manifest declares `SecretMode::DirectLocalOnly` rather than
//! `SecretMode::OpaqueHandle`: the latter would claim the adapter only ever sees an opaque handle.
//! `DirectLocalOnly` is compatible with `egress_none()`, and it is what makes the core's
//! Exfiltration Triangle check fire if egress is ever added to this adapter.
//!
//! # Restore is refused until an operator configures a restore root
//!
//! A restore target is only accepted when it lies inside one of [`BackupConfig::restore_roots`],
//! which is **empty by default**. Until an operator configures at least one restore root every
//! `backup.restore.request@1` is refused with `restore_target_rejected`, and nothing on the
//! filesystem is touched. A target is additionally refused when it is equal to, inside, or an
//! ancestor of the store root or the source root, when any component is a symlink, and when its
//! existing parent directory is group- or world-writable (unix).
//!
//! # Concurrency
//!
//! Every operation that touches the source root, the store or a restore target is serialised
//! behind one operation lock in [`BackupState`] and runs inside `tokio::task::spawn_blocking`, so
//! file and key-derivation work never blocks the async runtime. The lock is taken as an *owned*
//! guard that is moved into the blocking task, and the `busy` flag is cleared by a drop guard
//! inside that same task: if the SDK drops the handler future because the request deadline expired
//! or the adapter is shutting down, the detached blocking task keeps the lock until its work
//! finishes, so a later request can never run concurrently with it. Each handler emits an updated
//! `backup.status@1` fact before responding.
//!
//! # What the retained `backup.status@1` fact may contain
//!
//! `last_error` never carries request text, archive-header text or host paths. It is built from
//! the stable [`BackupError::code`](crate::error::BackupError::code) plus a fixed, bounded
//! description of the failure class; the full detail goes to `tracing` only. A create failure is
//! tracked separately from other operations, so a later `list` or `verify` — success or failure —
//! never erases or overwrites the last *backup* failure.
//!
//! # Residual risks that are documented rather than closed
//!
//! - **Restore target time-of-check/time-of-use.** The target is validated against the configured
//!   roots and forbidden roots, then the archive is read and decrypted, and the target is
//!   re-validated immediately before staging to narrow the window. Both checks are path-based:
//!   safe Rust offers no way to anchor them to a directory handle, so a local party who can write
//!   to the target's parent directory can still swap an ancestor for a symlink between the check
//!   and the use. Refusing a group- or world-writable parent directory is what makes that party
//!   the directory's owner; a restore root should therefore be a directory only the operator can
//!   write to.
//! - **Prune failures are logged, not returned.** A prune that fails after the new archive is
//!   already on disk is reported through `tracing` at error level and the create still answers
//!   `ok: true` with the names that were deleted. The response schema has no field for a
//!   post-write warning, so the caller learns about it from the logs and from the retained status
//!   inventory, not from the response.
//! - **Environment and file passphrase sources normalise differently.** [`EnvPassphrase`] trims
//!   surrounding whitespace while [`FilePassphrase`] strips at most one trailing newline, so the
//!   same passphrase text can derive different keys when it is moved between the two sources.
//! - **Key ids `a-b` and `a_b` map to the same environment variable.** The private
//!   `env_var_name` helper folds `-` to `_`, so two configured key ids that differ only in that
//!   character share one variable.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::io::Read;
use std::path::Path as FsPath;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};
use totem_adapter_sdk::totem_core::{monotonic_utc_now, Path};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::archive::{
    create_archive, extract, open_archive, CreateOptions, CreatedArchive, OpenedArchive,
};
use crate::crypto::KdfParams;
use crate::error::{BackupError, BackupResult};
use crate::format::FORMAT_VERSION;
use crate::guard::{validate_archive_name, validate_restore_target};
use crate::schemas::{
    backup_create_request_name, backup_create_request_schema, backup_list_request_name,
    backup_list_request_schema, backup_restore_request_name, backup_restore_request_schema,
    backup_status_name, backup_status_schema, backup_verify_request_name,
    backup_verify_request_schema, BackupCreateRequest, BackupCreateResponse, BackupListRequest,
    BackupListResponse, BackupRestoreRequest, BackupRestoreResponse, BackupStatus,
    BackupVerifyRequest, BackupVerifyResponse,
};
use crate::store::BackupStore;

/// Maximum accepted length in bytes of an opaque key id.
const MAX_KEY_ID_LEN: usize = 64;

/// Maximum accepted size in bytes of a key file read by [`FilePassphrase`].
///
/// Passphrases are bounded anyway, so this only stops a hostile or mistaken key file from being
/// read into memory in full.
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// Resolves passphrase material for an opaque key id, entirely inside the adapter.
///
/// Implementations must never expose the passphrase through an event, a log line or an error
/// message; failures use [`crate::error::BackupError::UnknownKeyId`] or a generic I/O variant.
pub trait PassphraseSource: Send + Sync + 'static {
    /// Returns the passphrase for `key_id` in a zeroizing buffer.
    fn passphrase(&self, key_id: &str) -> BackupResult<Zeroizing<Vec<u8>>>;
}

/// In-memory passphrase source for tests and local development only.
///
/// Passphrases live in process memory; production deployments should use [`EnvPassphrase`] or
/// [`FilePassphrase`] so the secret is not held by this adapter's own heap.
#[allow(dead_code)]
pub struct StaticPassphrase {
    /// Key id to passphrase mapping, kept sorted so lookups are deterministic.
    entries: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl StaticPassphrase {
    /// Creates a source from `(key_id, passphrase)` pairs.
    ///
    /// A repeated key id keeps the last passphrase supplied. The passphrase bytes move into a
    /// zeroizing buffer, so no unzeroized copy is retained by this source.
    pub fn new(entries: Vec<(String, String)>) -> Self {
        let mut map: BTreeMap<String, Zeroizing<Vec<u8>>> = BTreeMap::new();
        for (key_id, passphrase) in entries {
            map.insert(key_id, Zeroizing::new(passphrase.into_bytes()));
        }
        Self { entries: map }
    }
}

impl PassphraseSource for StaticPassphrase {
    fn passphrase(&self, key_id: &str) -> BackupResult<Zeroizing<Vec<u8>>> {
        // Validated here as well as in the adapter, so a caller that reaches this source directly
        // can never get an arbitrary request string echoed back in an error.
        validate_key_id(key_id)?;
        match self.entries.get(key_id) {
            Some(passphrase) => Ok(Zeroizing::new(passphrase.as_slice().to_vec())),
            None => Err(BackupError::UnknownKeyId(key_id.to_string())),
        }
    }
}

/// Outcome of one environment-variable lookup performed by an [`EnvSource`].
pub enum EnvLookup {
    /// The variable exists; its raw bytes are returned in a zeroizing buffer.
    Present(Zeroizing<Vec<u8>>),
    /// The variable is not set.
    NotPresent,
    /// The variable is set but does not hold valid UTF-8.
    NotUnicode,
}

/// Resolves an environment-variable name to its raw bytes.
///
/// This exists so [`EnvPassphrase`] can be exercised without mutating the process environment,
/// which would race with every other thread reading it.
pub trait EnvSource: Send + Sync + 'static {
    /// Returns the raw bytes of the environment variable `name`.
    fn lookup(&self, name: &str) -> EnvLookup;
}

/// The real process environment, read through [`std::env::var`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnv;

impl EnvSource for ProcessEnv {
    fn lookup(&self, name: &str) -> EnvLookup {
        match std::env::var(name) {
            Ok(value) => EnvLookup::Present(Zeroizing::new(value.into_bytes())),
            Err(std::env::VarError::NotPresent) => EnvLookup::NotPresent,
            Err(std::env::VarError::NotUnicode(_)) => EnvLookup::NotUnicode,
        }
    }
}

/// Passphrase source backed by environment variables.
///
/// Reads `<prefix><KEY_ID>` where the key id is uppercased and `-` is replaced by `_`, so key id
/// `backup-main` with prefix `TOTEM_BACKUP_` reads `TOTEM_BACKUP_BACKUP_MAIN`.
///
/// The surrounding whitespace of the value is trimmed. Note that two key ids differing only in
/// `-` versus `_` resolve to the same variable name.
#[allow(dead_code)]
pub struct EnvPassphrase {
    /// Prefix prepended to the derived environment variable name.
    prefix: String,
    /// Where the variable is read from; the real environment unless one is injected.
    env: Arc<dyn EnvSource>,
}

impl EnvPassphrase {
    /// Creates a source using `prefix` as the environment variable name prefix and reading the
    /// real process environment.
    pub fn new(prefix: impl Into<String>) -> Self {
        Self::with_env(prefix, Arc::new(ProcessEnv))
    }

    /// Creates a source using `prefix` and reading variables through `env`.
    ///
    /// Useful for tests and for deployments that keep secrets outside the process environment.
    pub fn with_env(prefix: impl Into<String>, env: Arc<dyn EnvSource>) -> Self {
        Self {
            prefix: prefix.into(),
            env,
        }
    }
}

impl PassphraseSource for EnvPassphrase {
    fn passphrase(&self, key_id: &str) -> BackupResult<Zeroizing<Vec<u8>>> {
        validate_key_id(key_id)?;
        let var_name = env_var_name(&self.prefix, key_id);
        match self.env.lookup(&var_name) {
            EnvLookup::Present(raw) => {
                let text = std::str::from_utf8(raw.as_slice()).map_err(|_| {
                    BackupError::Rejected(
                        "the configured environment variable is not valid UTF-8".to_string(),
                    )
                })?;
                Ok(Zeroizing::new(text.trim().as_bytes().to_vec()))
            }
            EnvLookup::NotPresent => Err(BackupError::UnknownKeyId(key_id.to_string())),
            EnvLookup::NotUnicode => Err(BackupError::Rejected(
                "the configured environment variable is not valid UTF-8".to_string(),
            )),
        }
    }
}

/// Passphrase source backed by mode-0600 key files.
///
/// Reads `<dir>/<key_id>.key`, requires a regular non-symlink file with mode 0600 and trims a
/// single trailing newline. Anything else is refused.
///
/// The file is opened **once** and the type, mode and length are all checked on that open handle
/// before a single byte is read, and the read itself is bounded with
/// `take(MAX_KEY_FILE_BYTES + 1)`. A path swapped for a symlink (or for a larger file) between the
/// inspection and the read can therefore not defeat the checks. On unix the device and inode of
/// the handle are also compared with the metadata inspected just before opening.
#[allow(dead_code)]
pub struct FilePassphrase {
    /// Directory holding one `<key_id>.key` file per configured key id.
    dir: PathBuf,
}

impl FilePassphrase {
    /// Creates a source reading key files from `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
}

impl PassphraseSource for FilePassphrase {
    fn passphrase(&self, key_id: &str) -> BackupResult<Zeroizing<Vec<u8>>> {
        validate_key_id(key_id)?;
        let path = self.dir.join(format!("{key_id}.key"));
        let display = path.display().to_string();
        let before = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(BackupError::UnknownKeyId(key_id.to_string()));
            }
            Err(err) => return Err(BackupError::io(display, err)),
        };
        if before.file_type().is_symlink() {
            return Err(BackupError::Symlink(display));
        }

        // One open, and every check is made on the handle that is actually read.
        let mut file = fs::File::open(&path).map_err(|err| BackupError::io(display.clone(), err))?;
        let opened = file
            .metadata()
            .map_err(|err| BackupError::io(display.clone(), err))?;
        if !opened.file_type().is_file() {
            return Err(BackupError::Rejected(format!(
                "key file '{display}' is not a regular file"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            use std::os::unix::fs::PermissionsExt as _;
            if before.dev() != opened.dev() || before.ino() != opened.ino() {
                return Err(BackupError::Symlink(display));
            }
            let mode = opened.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(BackupError::Rejected(format!(
                    "key file '{display}' must have mode 0600, found {mode:o}"
                )));
            }
        }
        if opened.len() > MAX_KEY_FILE_BYTES {
            return Err(BackupError::Rejected(format!(
                "key file '{display}' is larger than {MAX_KEY_FILE_BYTES} bytes"
            )));
        }

        // One byte over the cap is enough to prove the cap was exceeded, so a file that grows
        // while it is being read cannot make this adapter allocate without bound.
        let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        Read::by_ref(&mut file)
            .take(MAX_KEY_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| BackupError::io(display.clone(), err))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_KEY_FILE_BYTES {
            return Err(BackupError::Rejected(format!(
                "key file '{display}' is larger than {MAX_KEY_FILE_BYTES} bytes"
            )));
        }
        Ok(Zeroizing::new(trim_one_trailing_newline(&bytes).to_vec()))
    }
}

/// Default owned prefix and Thing path of this adapter.
pub const DEFAULT_OWNED_PREFIX: &str = "/adapters/backup";

/// Path of the single Thing this adapter mounts.
pub const BACKUP_THING_PATH: &str = "/adapters/backup";

/// Default number of newest archives kept by retention pruning.
pub const DEFAULT_RETENTION_KEEP: usize = 5;

/// Validates an opaque key id against `[a-z0-9_-]{1,64}`.
///
/// Key ids are public identifiers that travel on the bus; they are never secret. Rejecting
/// anything else keeps them safe to embed in an environment variable name or a file name.
///
/// Rejections use [`crate::error::BackupError::Rejected`] and report only the *length* of the
/// rejected value, never the value itself: a client that mistakenly puts passphrase material in
/// `key_id` must not have it copied into an error that can reach a retained fact.
pub fn validate_key_id(key_id: &str) -> BackupResult<()> {
    let allowed = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
    };
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_LEN || !key_id.bytes().all(allowed) {
        return Err(BackupError::Rejected(format!(
            "key id of {} bytes must match [a-z0-9_-]{{1,{MAX_KEY_ID_LEN}}}",
            key_id.len()
        )));
    }
    Ok(())
}

/// Configuration of the backup adapter.
#[derive(Clone)]
pub struct BackupConfig {
    /// Owned prefix declared in the adapter manifest.
    pub owned_prefix: Path,
    /// Totem data directory that archives are created from. Must be absolute.
    pub source_root: PathBuf,
    /// Directory holding the `.totembak` archives. Must be absolute.
    pub store_root: PathBuf,
    /// Directories a restore target must lie inside; empty by default.
    ///
    /// While this is empty every `backup.restore.request@1` is refused, so a restore can never
    /// happen until an operator has named the directories it is allowed to write to. Each root
    /// must be absolute.
    pub restore_roots: Vec<PathBuf>,
    /// Number of newest archives kept by retention pruning.
    pub retention_keep: usize,
    /// Argon2id parameters used for new archives.
    pub kdf: KdfParams,
    /// Whether `recorder.db` is part of the default bundle.
    pub include_recorder: bool,
    /// Source that resolves passphrase material for an opaque key id.
    pub passphrase: Arc<dyn PassphraseSource>,
    /// Key ids this adapter accepts; each is declared as a direct local secret.
    pub key_ids: Vec<String>,
}

impl BackupConfig {
    /// Creates a configuration with the default owned prefix, retention and key-derivation
    /// parameters, `recorder.db` excluded from the default bundle and **no restore roots**.
    ///
    /// `key_ids` is sorted and de-duplicated so the manifest and every lookup are deterministic.
    ///
    /// Because [`BackupConfig::restore_roots`] starts empty, restore is refused until
    /// [`BackupConfig::with_restore_roots`] names at least one directory.
    pub fn new(
        source_root: impl Into<PathBuf>,
        store_root: impl Into<PathBuf>,
        passphrase: Arc<dyn PassphraseSource>,
        key_ids: Vec<String>,
    ) -> Self {
        let mut key_ids = key_ids;
        key_ids.sort();
        key_ids.dedup();
        Self {
            owned_prefix: Path::new(DEFAULT_OWNED_PREFIX)
                .expect("static default owned prefix is a valid path"),
            source_root: source_root.into(),
            store_root: store_root.into(),
            restore_roots: Vec::new(),
            retention_keep: DEFAULT_RETENTION_KEEP,
            kdf: KdfParams::default(),
            include_recorder: false,
            passphrase,
            key_ids,
        }
    }

    /// Overrides the Argon2id parameters used for new archives.
    pub fn with_kdf(self, kdf: KdfParams) -> Self {
        Self { kdf, ..self }
    }

    /// Overrides the retention count.
    pub fn with_retention(self, keep: usize) -> Self {
        Self {
            retention_keep: keep,
            ..self
        }
    }

    /// Overrides the owned prefix declared in the manifest.
    pub fn with_owned_prefix(self, prefix: Path) -> Self {
        Self {
            owned_prefix: prefix,
            ..self
        }
    }

    /// Overrides whether `recorder.db` is part of the default bundle.
    pub fn with_include_recorder(self, include: bool) -> Self {
        Self {
            include_recorder: include,
            ..self
        }
    }

    /// Overrides the directories a restore target must lie inside.
    ///
    /// Every root must be absolute; [`build_backup_app`] refuses a relative one. An empty list
    /// keeps restore refused.
    pub fn with_restore_roots(self, roots: Vec<PathBuf>) -> Self {
        Self {
            restore_roots: roots,
            ..self
        }
    }
}

/// Shared state of the running backup adapter.
#[allow(dead_code)]
pub struct BackupState {
    /// Immutable configuration.
    config: Arc<BackupConfig>,
    /// Serialises every operation that touches the source root, the store or a restore target.
    ///
    /// Held behind an [`Arc`] so an owned guard can be moved into the blocking task that does the
    /// work, instead of living in a handler future that the SDK may drop.
    operation_lock: Arc<tokio::sync::Mutex<()>>,
    /// Creation timestamp of the most recent successful backup.
    last_backup_at: parking_lot::Mutex<Option<DateTime<Utc>>>,
    /// Sanitised message of the most recent *create* failure; never secret, never request text.
    last_backup_error: parking_lot::Mutex<Option<String>>,
    /// Sanitised message of the most recent failure of any other operation.
    last_operation_error: parking_lot::Mutex<Option<String>>,
    /// `true` while an operation holds the lock.
    busy: AtomicBool,
}

impl BackupState {
    /// Wraps `config` in the shared state every handler and hook reads.
    fn new(config: BackupConfig) -> Self {
        Self {
            config: Arc::new(config),
            operation_lock: Arc::new(tokio::sync::Mutex::new(())),
            last_backup_at: parking_lot::Mutex::new(None),
            last_backup_error: parking_lot::Mutex::new(None),
            last_operation_error: parking_lot::Mutex::new(None),
            busy: AtomicBool::new(false),
        }
    }
}

/// Which kind of operation produced an outcome.
///
/// A create failure is remembered separately from any other failure, so a later `list` or
/// `verify` can neither erase nor overwrite the last backup failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperationKind {
    /// `backup.create.request@1`: the outcome is a backup outcome.
    Backup,
    /// Any other request.
    Other,
}

/// Sets the `busy` flag for as long as a blocking operation runs, and clears it on drop.
///
/// The guard lives *inside* the blocking task, so the flag is cleared exactly when the work ends —
/// including when the handler future that started it was abandoned on a deadline or on shutdown.
struct BusyGuard<'a> {
    /// State whose `busy` flag is held.
    state: &'a BackupState,
}

impl<'a> BusyGuard<'a> {
    /// Marks the adapter busy.
    fn arm(state: &'a BackupState) -> Self {
        state.busy.store(true, Ordering::SeqCst);
        Self { state }
    }
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.state.busy.store(false, Ordering::SeqCst);
    }
}

/// Store inventory and source-root presence behind one `backup.status@1` fact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StatusInputs {
    /// Number of archives currently in the store.
    archive_count: usize,
    /// Total size in bytes of all archives in the store.
    total_archive_bytes: u64,
    /// `true` when the configured source root exists as a directory.
    source_root_present: bool,
}

/// Returns the default bundle of relative paths for `include_recorder`.
///
/// Always `state.db`, `vault.bin`, `homekit-pairings.json` and `config`, plus `recorder.db` when
/// `include_recorder` is `true`. A `.db` entry is archived together with its `-wal` and `-shm`
/// sidecars when they exist.
pub fn default_bundle_paths(include_recorder: bool) -> Vec<String> {
    let mut paths = vec![
        "state.db".to_string(),
        "vault.bin".to_string(),
        "homekit-pairings.json".to_string(),
        "config".to_string(),
    ];
    if include_recorder {
        paths.push("recorder.db".to_string());
    }
    paths
}

/// Bundle entries that must be present in a collected set before an archive may be written.
///
/// Everything else in [`default_bundle_paths`] — `recorder.db`, `homekit-pairings.json` and
/// `config` — is optional.
const MANDATORY_ENTRIES: [&str; 2] = ["state.db", "vault.bin"];

/// Fails closed when a configured host path is not usable as a root.
///
/// A relative path would be resolved against whatever working directory the daemon happens to
/// have, so it is refused at startup rather than silently pointing somewhere else. A `..`
/// component is refused for the same reason. The message never echoes the path.
fn require_absolute_root(path: &FsPath, what: &str) -> SdkResult<()> {
    let has_parent = path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir));
    if !path.is_absolute() || has_parent || path.as_os_str().is_empty() {
        return Err(SdkError::handler(
            "invalid_configuration",
            format!("the configured {what} must be an absolute path without '..' components"),
        ));
    }
    Ok(())
}

/// Builds the runnable [`AdapterApp`] for this adapter.
///
/// The builder is `AdapterApp::builder("totem-adapter-backup", owned_prefix)` with
/// [`BackupState`] attached. It registers, emits and accepts `backup.create.request@1`,
/// `backup.list.request@1`, `backup.verify.request@1`, `backup.restore.request@1` and the
/// retained `backup.status@1`, mounts one Thing at [`BACKUP_THING_PATH`], declares
/// `egress_none()` and a `SecretMode::DirectLocalOnly` per configured key id, registers typed
/// handlers for the four requests and an `on_init` hook that emits an initial `backup.status@1`
/// fact.
///
/// Configuration is validated here, so a bad configuration fails at startup instead of at the
/// first request: every key id must satisfy [`validate_key_id`], and the source root, the store
/// root and every restore root must be an absolute path without `..` components. A relative root
/// is refused with the `invalid_configuration` code. The error never echoes the offending path.
///
/// Handler behaviour:
///
/// - **create** — validates the key id, resolves the passphrase, fails closed when the source
///   root is missing or is not a directory, builds the bundle from `default_bundle_paths`, creates
///   the archive, fails closed when nothing was collected or a mandatory entry (`state.db` or
///   `vault.bin`) is missing, writes it atomically under a fresh
///   [`BackupStore::next_name`](crate::store::BackupStore::next_name), reads it back and opens it
///   in full, and only then prunes by retention — never deleting the archive just written. A
///   prune failure is logged and the create still answers `ok: true`. A request may only *raise*
///   the configured retention count; `retention_keep: 0` is refused.
/// - **list** — lists the store and responds with a
///   [`BackupListResponse`].
/// - **verify** — reads the archive and opens it (full authentication and integrity
///   verification) without writing anything.
/// - **restore** (`SafetyClass::Critical`) — validates the key id, refuses any target that is not
///   inside a configured restore root or that is equal to, inside or an ancestor of the store
///   root or the source root, reads and fully verifies the archive, re-validates the target
///   immediately before staging, and for a dry run responds with the file list while touching
///   nothing. Otherwise it stages the archive into a sibling temporary directory
///   `<target_dir>.totem-restore-<uuid v7>`, requires `overwrite == true` when the target already
///   exists, moves the old target aside to `<target_dir>.totem-pre-restore-<uuid v7>`, renames the
///   staging directory into place and only then deletes the old one.
///
/// [`BACKUP_THING_PATH`] is mounted whenever it lies under the configured owned prefix; with an
/// overridden prefix the Thing is mounted at the prefix itself, because `totem-core` refuses to
/// mount a Thing outside it.
pub fn build_backup_app(config: BackupConfig) -> SdkResult<Arc<AdapterApp<BackupState>>> {
    for key_id in &config.key_ids {
        validate_key_id(key_id)?;
    }
    require_absolute_root(&config.source_root, "source root")?;
    require_absolute_root(&config.store_root, "store root")?;
    for root in &config.restore_roots {
        require_absolute_root(root, "restore root")?;
    }

    let key_ids = config.key_ids.clone();
    let owned_prefix = config.owned_prefix.clone();
    let thing_path = thing_path_for(&owned_prefix);
    let request_glob = owned_glob(&owned_prefix);

    let emitted = vec![
        backup_create_request_name(),
        backup_list_request_name(),
        backup_verify_request_name(),
        backup_restore_request_name(),
        backup_status_name(),
    ];
    let accepted = vec![
        backup_create_request_name(),
        backup_list_request_name(),
        backup_verify_request_name(),
        backup_restore_request_name(),
    ];

    let mut builder = AdapterApp::builder("totem-adapter-backup", owned_prefix.as_str())?
        .with_state(BackupState::new(config))
        .register_schemas(vec![
            backup_create_request_schema(),
            backup_list_request_schema(),
            backup_verify_request_schema(),
            backup_restore_request_schema(),
            backup_status_schema(),
        ])
        .emit_schemas(emitted.clone())
        .accept_schemas(accepted.clone())
        .egress_none()
        .mount_thing(thing_path.as_str(), emitted, accepted)?;

    for key_id in &key_ids {
        builder = builder.secret_direct_local(key_id.clone());
    }

    let init_thing_path = thing_path.clone();
    let app = builder
        .on_request_typed::<BackupCreateRequest, _, _>(
            request_glob.as_str(),
            |req, payload| async move { handle_create(req, payload).await },
        )?
        .on_request_typed::<BackupListRequest, _, _>(
            request_glob.as_str(),
            |req, payload| async move { handle_list(req, payload).await },
        )?
        .on_request_typed::<BackupVerifyRequest, _, _>(
            request_glob.as_str(),
            |req, payload| async move { handle_verify(req, payload).await },
        )?
        .on_request_typed::<BackupRestoreRequest, _, _>(
            request_glob.as_str(),
            |req, payload| async move { handle_restore(req, payload).await },
        )?
        .on_init(move |rt: AdapterRuntime<BackupState>| {
            let path = init_thing_path.clone();
            async move { emit_initial_status(&rt, &path).await }
        })
        .build()?;

    Ok(Arc::new(app))
}

/// Returns the environment variable name [`EnvPassphrase`] reads for `key_id`.
fn env_var_name(prefix: &str, key_id: &str) -> String {
    let mut name = String::with_capacity(prefix.len().saturating_add(key_id.len()));
    name.push_str(prefix);
    for ch in key_id.chars() {
        if ch == '-' {
            name.push('_');
        } else {
            name.push(ch.to_ascii_uppercase());
        }
    }
    name
}

/// Drops one trailing newline (and a preceding carriage return) from `bytes`.
fn trim_one_trailing_newline(bytes: &[u8]) -> &[u8] {
    match bytes.split_last() {
        Some((&b'\n', head)) => match head.split_last() {
            Some((&b'\r', head)) => head,
            _ => head,
        },
        _ => bytes,
    }
}

/// Returns the Thing path this adapter mounts for `owned_prefix`.
fn thing_path_for(owned_prefix: &Path) -> String {
    let default_thing =
        Path::new(BACKUP_THING_PATH).expect("static backup Thing path is a valid path");
    if default_thing.is_under(owned_prefix) {
        BACKUP_THING_PATH.to_string()
    } else {
        owned_prefix.as_str().to_string()
    }
}

/// Returns the request path glob covering `owned_prefix`.
fn owned_glob(owned_prefix: &Path) -> String {
    if owned_prefix.as_str() == "/" {
        "/**".to_string()
    } else {
        format!("{}/**", owned_prefix.as_str())
    }
}

/// Opens the store for a read-only operation, without creating it.
fn open_store_for_read(config: &BackupConfig) -> BackupResult<Option<BackupStore>> {
    if !config.store_root.is_dir() {
        return Ok(None);
    }
    // Read-only operations never prune, so a zero retention count must not reject them.
    let keep = config.retention_keep.max(1);
    Ok(Some(BackupStore::new(&config.store_root, keep)?))
}

/// Reads the store inventory and source-root presence for a `backup.status@1` fact.
fn inventory(config: &BackupConfig) -> BackupResult<StatusInputs> {
    let source_root_present = config.source_root.is_dir();
    let (archive_count, total_archive_bytes) = match open_store_for_read(config)? {
        Some(store) => {
            let summaries = store.list()?;
            let total = summaries
                .iter()
                .fold(0u64, |acc, summary| acc.saturating_add(summary.size_bytes));
            (summaries.len(), total)
        }
        None => (0, 0),
    };
    Ok(StatusInputs {
        archive_count,
        total_archive_bytes,
        source_root_present,
    })
}

/// Reads the store inventory and source-root presence for a `backup.status@1` fact.
///
/// Never fails the caller: an operation that has already completed must not be reported as failed
/// because the inventory could not be read afterwards. A failure is logged and the default
/// inventory (zero archives) is returned.
fn inventory_or_default(config: &BackupConfig) -> StatusInputs {
    match inventory(config) {
        Ok(inputs) => inputs,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to read the backup store inventory after a completed operation"
            );
            StatusInputs::default()
        }
    }
}

/// Resolves the passphrase for `key_id`, refusing any key id this adapter was not configured with.
fn resolve_passphrase(config: &BackupConfig, key_id: &str) -> BackupResult<Zeroizing<Vec<u8>>> {
    validate_key_id(key_id)?;
    if !config.key_ids.iter().any(|configured| configured == key_id) {
        return Err(BackupError::UnknownKeyId(key_id.to_string()));
    }
    config.passphrase.passphrase(key_id)
}

/// Reads and fully verifies archive `name` from the store.
fn read_verified_archive(
    config: &BackupConfig,
    name: &str,
    passphrase: &[u8],
) -> BackupResult<OpenedArchive> {
    let name = validate_archive_name(name)?;
    let store = open_store_for_read(config)?.ok_or_else(|| BackupError::NotFound(name.clone()))?;
    let bytes = store.read(&name)?;
    open_archive(&bytes, passphrase)
}

/// Resolves the retention count for one create.
///
/// A request may only *raise* the operator's retention: the effective count is
/// `max(config.retention_keep, requested)`, so a `Standard`-class create request can never
/// shorten the backup history. Zero is refused in both the request and the configuration.
fn resolve_retention(config: &BackupConfig, requested: Option<u32>) -> BackupResult<usize> {
    let configured = config.retention_keep;
    if configured == 0 {
        return Err(BackupError::Rejected(
            "the configured retention count must be at least 1".to_string(),
        ));
    }
    let Some(raw) = requested else {
        return Ok(configured);
    };
    let requested = usize::try_from(raw)
        .map_err(|_| BackupError::Rejected("retention_keep is not representable".to_string()))?;
    if requested == 0 {
        return Err(BackupError::Rejected(
            "retention_keep must be at least 1".to_string(),
        ));
    }
    Ok(configured.max(requested))
}

/// Fails closed when the source root is not a usable directory.
///
/// Checked before a single byte is read, so an unmounted, mistyped or missing source root can
/// never produce an archive at all.
fn require_source_root(config: &BackupConfig) -> BackupResult<()> {
    let metadata = match fs::symlink_metadata(&config.source_root) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(BackupError::Rejected(
                "the configured source root does not exist; refusing to write an archive"
                    .to_string(),
            ));
        }
        Err(err) => {
            return Err(BackupError::io(
                config.source_root.display().to_string(),
                err,
            ));
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(BackupError::Symlink(
            config.source_root.display().to_string(),
        ));
    }
    if !metadata.is_dir() {
        return Err(BackupError::Rejected(
            "the configured source root is not a directory; refusing to write an archive"
                .to_string(),
        ));
    }
    Ok(())
}

/// Fails closed when the collected set is empty or a mandatory entry is missing.
///
/// An archive of nothing is a valid container but a useless backup, and writing one would rotate
/// real archives out through retention pruning. `state.db` and `vault.bin` are mandatory;
/// `recorder.db`, `homekit-pairings.json` and `config/` are optional.
fn require_collected(included: &[String]) -> BackupResult<()> {
    if included.is_empty() {
        return Err(BackupError::Rejected(
            "no files were collected from the source root; refusing to write an archive".to_string(),
        ));
    }
    for entry in MANDATORY_ENTRIES {
        if !included.iter().any(|path| path == entry) {
            return Err(BackupError::Rejected(format!(
                "mandatory source entry '{entry}' is missing; refusing to write an archive"
            )));
        }
    }
    Ok(())
}

/// Creates, writes and prunes one archive; runs on a blocking thread.
///
/// Fails closed before anything is written when the source root is missing or is not a directory,
/// when nothing was collected, or when a mandatory entry is missing; retention pruning never runs
/// after such a failure. After the archive is on disk it is read back and opened in full, and only
/// then is retention applied — and the archive just written is never a prune candidate.
fn create_blocking(
    config: &BackupConfig,
    request: &BackupCreateRequest,
) -> BackupResult<(BackupCreateResponse, StatusInputs)> {
    let passphrase = resolve_passphrase(config, &request.key_id)?;
    let keep = resolve_retention(config, request.retention_keep)?;
    require_source_root(config)?;

    let include_recorder = request.include_recorder.unwrap_or(config.include_recorder);
    let bundle = default_bundle_paths(include_recorder);
    let options = CreateOptions {
        label: request.label.clone(),
        kdf: config.kdf,
        created_at: monotonic_utc_now(),
    };
    let created = create_archive(
        &config.source_root,
        &bundle,
        passphrase.as_slice(),
        &options,
    )?;
    require_collected(&created.included)?;

    let store = BackupStore::new(&config.store_root, keep)?;
    let name = store.next_name(options.created_at);
    let archive_bytes = u64::try_from(created.bytes.len()).unwrap_or(u64::MAX);
    store.write_atomic(&name, &created.bytes)?;
    let CreatedArchive {
        bytes,
        header,
        included,
        skipped,
    } = created;
    // The container is durable on disk; releasing it before the read-back keeps the peak near two
    // copies of the payload instead of three.
    drop(bytes);

    // Read the archive back and open it in full before pruning anything: retention must never
    // delete an older archive on the strength of a new one that cannot be opened.
    let written = store.read(&name)?;
    let opened = open_archive(&written, passphrase.as_slice())?;
    if opened.header.manifest_sha256 != header.manifest_sha256 {
        return Err(BackupError::IntegrityMismatch {
            path: "<manifest>".to_string(),
            expected: header.manifest_sha256.clone(),
            actual: opened.header.manifest_sha256.clone(),
        });
    }
    drop(opened);
    drop(written);

    // A prune failure must not turn a completed create into a failed request; the archive is
    // already durable on disk. It is logged and reported through the retained status inventory.
    let pruned = match store.prune_excluding(Some(&name)) {
        Ok(names) => names,
        Err(err) => {
            tracing::error!(
                error = %err,
                archive = %name,
                "retention pruning failed after a successful create; the archive is on disk"
            );
            Vec::new()
        }
    };

    let response = BackupCreateResponse {
        ok: true,
        archive: name,
        format_version: header.format_version,
        file_count: header.file_count,
        total_bytes: header.total_plaintext_bytes,
        archive_bytes,
        manifest_sha256: header.manifest_sha256.clone(),
        created_at: header.created_at,
        included,
        skipped,
        pruned,
    };
    Ok((response, inventory_or_default(config)))
}

/// Lists the store; runs on a blocking thread.
fn list_blocking(config: &BackupConfig) -> BackupResult<(BackupListResponse, StatusInputs)> {
    let archives = match open_store_for_read(config)? {
        Some(store) => store.list()?,
        None => Vec::new(),
    };
    let total_archive_bytes = archives
        .iter()
        .fold(0u64, |acc, summary| acc.saturating_add(summary.size_bytes));
    let inputs = StatusInputs {
        archive_count: archives.len(),
        total_archive_bytes,
        source_root_present: config.source_root.is_dir(),
    };
    let response = BackupListResponse {
        ok: true,
        count: archives.len(),
        archives,
    };
    Ok((response, inputs))
}

/// Authenticates and fully verifies one archive without writing anything.
fn verify_blocking(
    config: &BackupConfig,
    request: &BackupVerifyRequest,
) -> BackupResult<(BackupVerifyResponse, StatusInputs)> {
    let passphrase = resolve_passphrase(config, &request.key_id)?;
    let name = validate_archive_name(&request.archive)?;
    let opened = read_verified_archive(config, &name, passphrase.as_slice())?;
    let response = BackupVerifyResponse {
        ok: true,
        archive: name,
        format_version: opened.header.format_version,
        file_count: opened.header.file_count,
        total_bytes: opened.total_bytes(),
        manifest_sha256: opened.header.manifest_sha256.clone(),
        created_at: opened.header.created_at,
        files: opened.manifest.files.clone(),
    };
    Ok((response, inventory_or_default(config)))
}

/// Verifies and restores one archive into a fresh host directory.
///
/// The target is validated against the configured restore roots and the forbidden roots *before*
/// the archive is read, and again immediately before staging, so the window in which the
/// filesystem could have changed underneath the first check is as small as this design allows.
/// Both checks are path-based; see the module documentation for the residual risk.
fn restore_blocking(
    config: &BackupConfig,
    request: &BackupRestoreRequest,
) -> BackupResult<(BackupRestoreResponse, StatusInputs)> {
    let passphrase = resolve_passphrase(config, &request.key_id)?;
    let name = validate_archive_name(&request.archive)?;
    // The live data directory and the archive store are never a restore destination, and a target
    // must lie inside one of the operator-configured restore roots.
    let forbidden = vec![config.store_root.clone(), config.source_root.clone()];
    let target = validate_restore_target(&request.target_dir, &config.restore_roots, &forbidden)
        .map_err(restore_target_error)?;
    let opened = read_verified_archive(config, &name, passphrase.as_slice())?;

    let mut restored_files = opened.file_paths();
    restored_files.sort();
    let total_bytes = opened.total_bytes();
    let manifest_sha256 = opened.header.manifest_sha256.clone();
    let target_dir = target.display().to_string();

    if request.dry_run {
        let response = BackupRestoreResponse {
            ok: true,
            archive: name,
            target_dir,
            dry_run: true,
            restored_files,
            total_bytes,
            manifest_sha256,
        };
        return Ok((response, inventory_or_default(config)));
    }

    // Re-validate immediately before touching the filesystem: the archive has just been read and
    // decrypted, which is the widest gap in this operation.
    let target = validate_restore_target(&request.target_dir, &config.restore_roots, &forbidden)
        .map_err(restore_target_error)?;
    require_private_parent(&target)?;

    let written = restore_into(&opened, &target, request.overwrite)?;
    let response = BackupRestoreResponse {
        ok: true,
        archive: name,
        target_dir,
        dry_run: false,
        restored_files: written,
        total_bytes,
        manifest_sha256,
    };
    Ok((response, inventory_or_default(config)))
}

/// Maps any restore-target guard failure to [`BackupError::RestoreTarget`].
///
/// Only the guard's stable code travels in the message: the rejected target is requester-chosen
/// text and must not be copied into an error that can reach a retained fact. The full detail goes
/// to `tracing`.
fn restore_target_error(err: BackupError) -> BackupError {
    tracing::warn!(code = %err.code(), detail = %err, "a restore target was refused");
    BackupError::RestoreTarget(format!("the restore target was refused ({})", err.code()))
}

/// Refuses a restore target whose existing parent directory is group- or world-writable (unix).
///
/// A parent directory that other local users can write to is exactly the party that could swap an
/// ancestor for a symlink between the validation and the staging, so the target is refused rather
/// than restored into a directory this adapter does not control.
fn require_private_parent(target: &FsPath) -> BackupResult<()> {
    let parent = target.parent().ok_or_else(|| {
        BackupError::RestoreTarget("the restore target has no parent directory".to_string())
    })?;
    let metadata = match fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(BackupError::RestoreTarget(
                "the parent directory of the restore target does not exist".to_string(),
            ));
        }
        Err(err) => return Err(BackupError::io(parent.display().to_string(), err)),
    };
    if metadata.file_type().is_symlink() {
        return Err(BackupError::RestoreTarget(
            "the parent directory of the restore target is a symlink".to_string(),
        ));
    }
    if !metadata.is_dir() {
        return Err(BackupError::RestoreTarget(
            "the parent of the restore target is not a directory".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(BackupError::RestoreTarget(
                "the parent directory of the restore target is group- or world-writable".to_string(),
            ));
        }
    }
    Ok(())
}

/// Stages a verified archive next to `target` and swaps it into place.
fn restore_into(
    opened: &OpenedArchive,
    target: &FsPath,
    overwrite: bool,
) -> BackupResult<Vec<String>> {
    let parent = target.parent().ok_or_else(|| {
        BackupError::RestoreTarget(format!(
            "restore target '{}' has no parent directory",
            target.display()
        ))
    })?;
    if !parent.is_dir() {
        return Err(BackupError::RestoreTarget(format!(
            "parent directory '{}' of the restore target does not exist",
            parent.display()
        )));
    }
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            BackupError::RestoreTarget(format!(
                "restore target '{}' has no usable directory name",
                target.display()
            ))
        })?;

    let token = Uuid::now_v7();
    let staging = parent.join(format!("{name}.totem-restore-{token}"));
    let aside = parent.join(format!("{name}.totem-pre-restore-{token}"));

    let target_exists = fs::symlink_metadata(target).is_ok();
    if target_exists && !overwrite {
        return Err(BackupError::RestoreTarget(format!(
            "restore target '{}' already exists and overwrite is false",
            target.display()
        )));
    }
    for candidate in [&staging, &aside] {
        if fs::symlink_metadata(candidate).is_ok() {
            return Err(BackupError::RestoreTarget(format!(
                "temporary path '{}' already exists",
                candidate.display()
            )));
        }
    }

    let mut written = match extract(opened, &staging) {
        Ok(paths) => paths,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(err);
        }
    };
    written.sort();

    let moved_aside = if target_exists {
        match fs::rename(target, &aside) {
            Ok(()) => true,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                return Err(BackupError::io(target.display().to_string(), err));
            }
        }
    } else {
        false
    };

    if let Err(err) = fs::rename(&staging, target) {
        if moved_aside {
            if let Err(rollback_err) = fs::rename(&aside, target) {
                tracing::error!(
                    path = %target.display(),
                    error = %rollback_err,
                    "failed to roll a restore target back into place"
                );
            }
        }
        let _ = fs::remove_dir_all(&staging);
        return Err(BackupError::io(target.display().to_string(), err));
    }

    fsync_dir(parent);

    if moved_aside {
        if let Err(err) = fs::remove_dir_all(&aside) {
            tracing::warn!(
                path = %aside.display(),
                error = %err,
                "restore completed but the pre-restore directory could not be deleted"
            );
        }
    }

    Ok(written)
}

/// Best-effort `fsync` of a directory after a rename.
fn fsync_dir(dir: &FsPath) {
    match fs::File::open(dir) {
        Ok(handle) => {
            if let Err(err) = handle.sync_all() {
                tracing::warn!(
                    path = %dir.display(),
                    error = %err,
                    "failed to fsync a directory after a rename"
                );
            }
        }
        Err(err) => {
            tracing::warn!(
                path = %dir.display(),
                error = %err,
                "failed to open a directory for fsync"
            );
        }
    }
}

/// Runs one blocking operation under the adapter's single operation lock.
///
/// The lock is taken as an owned guard and moved *into* the blocking task, so a handler future
/// dropped on a request deadline or on adapter shutdown cannot release it while the detached work
/// keeps reading, deriving keys, writing, pruning or swapping directories. The `busy` flag is
/// cleared by a drop guard inside the same task, so it can never stay stuck.
async fn execute<T, F>(state: &Arc<BackupState>, work: F) -> BackupResult<(T, StatusInputs)>
where
    T: Send + 'static,
    F: FnOnce() -> BackupResult<(T, StatusInputs)> + Send + 'static,
{
    let lock = Arc::clone(&state.operation_lock).lock_owned().await;
    let busy_state = Arc::clone(state);
    let joined = tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let _busy = BusyGuard::arm(&busy_state);
        work()
    })
    .await;

    match joined {
        Ok(result) => result,
        Err(err) => Err(BackupError::Rejected(format!(
            "backup operation task failed: {err}"
        ))),
    }
}

/// Reads the store inventory on a blocking thread, never failing the caller.
async fn inventory_for_status(state: &Arc<BackupState>) -> StatusInputs {
    let config = Arc::clone(&state.config);
    match tokio::task::spawn_blocking(move || inventory(&config)).await {
        Ok(Ok(inputs)) => inputs,
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "failed to read the backup store inventory");
            StatusInputs::default()
        }
        Err(err) => {
            tracing::warn!(error = %err, "backup inventory task failed");
            StatusInputs::default()
        }
    }
}

/// Builds the retained `backup.status@1` fact from state and inventory.
///
/// The published `last_error` prefers the last *backup* failure, so a later `list` or `verify`
/// outcome never hides a failed backup.
fn status_snapshot(state: &BackupState, inputs: StatusInputs) -> BackupStatus {
    let last_backup_at = *state.last_backup_at.lock();
    let backup_error = state.last_backup_error.lock().clone();
    let operation_error = state.last_operation_error.lock().clone();
    let last_error = backup_error.or(operation_error);
    let label = if state.busy.load(Ordering::SeqCst) {
        "busy"
    } else if last_error.is_some() {
        "error"
    } else {
        "idle"
    };
    BackupStatus {
        state: label.to_string(),
        archive_count: inputs.archive_count,
        total_archive_bytes: inputs.total_archive_bytes,
        retention_keep: state.config.retention_keep,
        format_version: FORMAT_VERSION,
        last_backup_at,
        last_error,
        source_root_present: inputs.source_root_present,
    }
}

/// Emits an updated `backup.status@1` fact caused by the incoming request.
fn emit_status(req: &RequestContext<BackupState>, status: &BackupStatus) {
    if let Err(err) = req.emit_typed_fact_caused_by(status) {
        tracing::warn!(error = %err, "failed to emit a backup.status@1 fact");
    }
}

/// Returns the fixed, bounded description of a failure class that may travel in a retained fact.
///
/// No request value, no archive-header text and no host path is ever included: only the stable
/// code and this static sentence.
fn describe_error(err: &BackupError) -> &'static str {
    match err {
        BackupError::UnsafePath { .. } => "a path failed the safety guard",
        BackupError::Symlink(_) => "a symlink was rejected",
        BackupError::TooLarge(_) => "a size, count or depth limit was exceeded",
        BackupError::UnsupportedVersion(_) => "the archive format version is not supported",
        BackupError::Malformed(_) => "the archive is malformed",
        BackupError::AuthFailed => "authentication failed",
        BackupError::IntegrityMismatch { .. } => "an integrity check failed",
        BackupError::NotFound(_) => "the requested archive was not found",
        BackupError::WeakPassphrase(_) => "the passphrase does not meet the policy",
        BackupError::KdfParams(_) => "the key derivation parameters were rejected",
        BackupError::UnknownKeyId(_) => "the key id is not configured",
        BackupError::RestoreTarget(_) => "the restore target was rejected",
        BackupError::Io { .. } => "a file operation failed",
        BackupError::Serde(_) => "serialisation failed",
        BackupError::Rejected(_) => "the request was rejected",
    }
}

/// Builds the bounded, sanitised message stored for a failure.
fn sanitised_error(err: &BackupError) -> String {
    format!("{}: {}", err.code(), describe_error(err))
}

/// Records a failure for the retained status fact.
///
/// The full detail — which may carry request text, unauthenticated archive-header text or host
/// paths — goes to `tracing` only; the retained fact gets the code plus a fixed description. A
/// create failure is recorded separately so no other operation can overwrite it.
fn record_error(state: &BackupState, err: &BackupError, kind: OperationKind) {
    tracing::warn!(
        code = %err.code(),
        detail = %err,
        "a backup operation failed"
    );
    let message = sanitised_error(err);
    let mut slot = match kind {
        OperationKind::Backup => state.last_backup_error.lock(),
        OperationKind::Other => state.last_operation_error.lock(),
    };
    *slot = Some(message);
}

/// Clears the recorded failure of a successful operation.
///
/// A successful `list` or `verify` clears only the other-operation slot: a failed backup stays
/// visible until the next successful backup.
fn clear_error(state: &BackupState, kind: OperationKind) {
    {
        let mut slot = state.last_operation_error.lock();
        *slot = None;
    }
    if kind == OperationKind::Backup {
        let mut slot = state.last_backup_error.lock();
        *slot = None;
    }
}

/// Emits an updated status fact and turns the operation outcome into a handler response.
async fn respond_with_status<T, R>(
    req: &RequestContext<BackupState>,
    outcome: BackupResult<(T, StatusInputs)>,
    kind: OperationKind,
    record: R,
) -> SdkResult<HandlerResponse>
where
    T: TypedSchema,
    R: FnOnce(&BackupState, &T),
{
    let state = req.state_arc();
    match outcome {
        Ok((response, inputs)) => {
            record(&state, &response);
            clear_error(&state, kind);
            emit_status(req, &status_snapshot(&state, inputs));
            HandlerResponse::typed(&response)
        }
        Err(err) => {
            record_error(&state, &err, kind);
            let inputs = inventory_for_status(&state).await;
            emit_status(req, &status_snapshot(&state, inputs));
            Err(err.into())
        }
    }
}

/// Handler for `backup.create.request@1`.
async fn handle_create(
    req: RequestContext<BackupState>,
    payload: BackupCreateRequest,
) -> SdkResult<HandlerResponse> {
    let state = req.state_arc();
    let config = Arc::clone(&state.config);
    let outcome = execute(&state, move || create_blocking(&config, &payload)).await;
    respond_with_status(
        &req,
        outcome,
        OperationKind::Backup,
        |state: &BackupState, response: &BackupCreateResponse| {
            let mut slot = state.last_backup_at.lock();
            *slot = Some(response.created_at);
        },
    )
    .await
}

/// Handler for `backup.list.request@1`.
async fn handle_list(
    req: RequestContext<BackupState>,
    payload: BackupListRequest,
) -> SdkResult<HandlerResponse> {
    let _ = payload;
    let state = req.state_arc();
    let config = Arc::clone(&state.config);
    let outcome = execute(&state, move || list_blocking(&config)).await;
    respond_with_status(
        &req,
        outcome,
        OperationKind::Other,
        |_state: &BackupState, _response: &BackupListResponse| {},
    )
    .await
}

/// Handler for `backup.verify.request@1`.
async fn handle_verify(
    req: RequestContext<BackupState>,
    payload: BackupVerifyRequest,
) -> SdkResult<HandlerResponse> {
    let state = req.state_arc();
    let config = Arc::clone(&state.config);
    let outcome = execute(&state, move || verify_blocking(&config, &payload)).await;
    respond_with_status(
        &req,
        outcome,
        OperationKind::Other,
        |_state: &BackupState, _response: &BackupVerifyResponse| {},
    )
    .await
}

/// Handler for `backup.restore.request@1` (`SafetyClass::Critical`).
async fn handle_restore(
    req: RequestContext<BackupState>,
    payload: BackupRestoreRequest,
) -> SdkResult<HandlerResponse> {
    let state = req.state_arc();
    let config = Arc::clone(&state.config);
    let outcome = execute(&state, move || restore_blocking(&config, &payload)).await;
    respond_with_status(
        &req,
        outcome,
        OperationKind::Other,
        |_state: &BackupState, _response: &BackupRestoreResponse| {},
    )
    .await
}

/// `on_init` hook: emits the initial retained `backup.status@1` fact.
///
/// A store that cannot be read yet never fails startup; the fact then reports zero archives.
async fn emit_initial_status(rt: &AdapterRuntime<BackupState>, thing_path: &str) -> SdkResult<()> {
    let state = rt.state_arc();
    let inputs = inventory_for_status(&state).await;
    let status = status_snapshot(&state, inputs);
    match rt.thing(thing_path) {
        Some(handle) => {
            if let Err(err) = handle.emit_typed(&status) {
                tracing::warn!(error = %err, "failed to emit the initial backup.status@1 fact");
            }
        }
        None => {
            tracing::warn!(
                path = %thing_path,
                "backup Thing is not mounted; initial backup.status@1 fact not emitted"
            );
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use std::os::unix::fs::PermissionsExt;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability, SecretMode};

    /// Creates a fresh, symlink-free test directory below the canonical temporary directory.
    fn test_dir(label: &str) -> PathBuf {
        let base = std::env::temp_dir();
        let base = fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(format!("totem-backup-adapter-{label}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).expect("test directory is created");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .expect("test directory permissions are set");
        dir
    }

    /// Writes `contents` to `path` with mode 0600.
    fn write_key_file(path: &FsPath, contents: &[u8]) {
        fs::write(path, contents).expect("key file is written");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("key file permissions are set");
    }

    fn secret_bytes(source: &dyn PassphraseSource, key_id: &str) -> BackupResult<Vec<u8>> {
        source.passphrase(key_id).map(|value| value.to_vec())
    }

    #[test]
    fn validate_key_id_accepts_the_documented_shape() {
        for key_id in ["a", "backup-main", "backup_main", "k0", &"a".repeat(64)] {
            assert!(
                validate_key_id(key_id).is_ok(),
                "key id '{key_id}' should be accepted"
            );
        }
    }

    #[test]
    fn validate_key_id_rejects_everything_else_without_echoing_the_value() {
        for key_id in [
            "",
            "Backup",
            "backup.main",
            "backup/main",
            "../escape",
            "backup main",
            "backup\nmain",
            &"a".repeat(65),
        ] {
            let err = validate_key_id(key_id).expect_err("key id must be rejected");
            assert_eq!(err.code(), "request_rejected");
            let message = err.to_string();
            assert!(
                !message.contains(key_id) || key_id.is_empty(),
                "a rejected key id must not be echoed: {message}"
            );
            assert!(
                message.contains(&format!("{} bytes", key_id.len())),
                "the rejection must report the length of the value: {message}"
            );
        }
    }

    #[test]
    fn static_passphrase_returns_the_configured_value() {
        let source = StaticPassphrase::new(vec![
            (
                "backup-main".to_string(),
                "correct horse battery".to_string(),
            ),
            (
                "backup-offsite".to_string(),
                "another long secret".to_string(),
            ),
        ]);
        assert_eq!(
            secret_bytes(&source, "backup-main").expect("known key id"),
            b"correct horse battery".to_vec()
        );
        assert_eq!(
            secret_bytes(&source, "backup-offsite").expect("known key id"),
            b"another long secret".to_vec()
        );
    }

    #[test]
    fn static_passphrase_rejects_an_unknown_key_id() {
        let source = StaticPassphrase::new(vec![(
            "backup-main".to_string(),
            "correct horse battery".to_string(),
        )]);
        let err = source
            .passphrase("backup-other")
            .expect_err("unknown key id must be refused");
        assert_eq!(err.code(), "unknown_key_id");
    }

    #[test]
    fn static_passphrase_rejects_an_unsafe_key_id() {
        let source = StaticPassphrase::new(vec![(
            "backup-main".to_string(),
            "correct horse battery".to_string(),
        )]);
        let err = source
            .passphrase("../../etc/passwd")
            .expect_err("unsafe key id must be refused");
        assert_eq!(err.code(), "request_rejected");
    }

    #[test]
    fn static_passphrase_is_sorted_and_deterministic() {
        let source = StaticPassphrase::new(vec![
            ("zeta".to_string(), "first secret value".to_string()),
            ("alpha".to_string(), "second secret value".to_string()),
        ]);
        let keys: Vec<&String> = source.entries.keys().collect();
        assert_eq!(keys, vec!["alpha", "zeta"]);
    }

    /// An [`EnvSource`] backed by a fixed map, so no test ever mutates the process environment.
    struct FakeEnv {
        /// Variable name to raw value, sorted so lookups are deterministic.
        entries: BTreeMap<String, Vec<u8>>,
        /// When `true`, every lookup reports a non-UTF-8 value.
        not_unicode: bool,
    }

    impl FakeEnv {
        fn with(entries: &[(&str, &str)]) -> Self {
            Self {
                entries: entries
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), value.as_bytes().to_vec()))
                    .collect(),
                not_unicode: false,
            }
        }
    }

    impl EnvSource for FakeEnv {
        fn lookup(&self, name: &str) -> EnvLookup {
            if self.not_unicode {
                return EnvLookup::NotUnicode;
            }
            match self.entries.get(name) {
                Some(value) => EnvLookup::Present(Zeroizing::new(value.clone())),
                None => EnvLookup::NotPresent,
            }
        }
    }

    #[test]
    fn env_passphrase_derives_the_variable_name() {
        assert_eq!(
            env_var_name("TOTEM_BACKUP_", "backup-main"),
            "TOTEM_BACKUP_BACKUP_MAIN"
        );
        assert_eq!(env_var_name("P_", "k0"), "P_K0");
    }

    #[test]
    fn env_passphrase_reads_and_trims_the_value() {
        // The lookup is injected, so the real process environment is never touched.
        let env = Arc::new(FakeEnv::with(&[(
            "TOTEM_BACKUP_TEST_ENV_BACKUP_MAIN",
            "  a long passphrase  ",
        )]));
        let source = EnvPassphrase::with_env("TOTEM_BACKUP_TEST_ENV_", env);
        assert_eq!(
            secret_bytes(&source, "backup-main").expect("the variable is present"),
            b"a long passphrase".to_vec()
        );
    }

    #[test]
    fn env_passphrase_rejects_a_missing_variable() {
        let source = EnvPassphrase::with_env("TOTEM_BACKUP_TEST_MISSING_", Arc::new(FakeEnv::with(&[])));
        let err = source
            .passphrase("backup-main")
            .expect_err("missing variable must be refused");
        assert_eq!(err.code(), "unknown_key_id");
    }

    #[test]
    fn env_passphrase_rejects_a_non_utf8_variable() {
        let env = Arc::new(FakeEnv {
            entries: BTreeMap::new(),
            not_unicode: true,
        });
        let source = EnvPassphrase::with_env("TOTEM_BACKUP_TEST_UNICODE_", env);
        let err = source
            .passphrase("backup-main")
            .expect_err("a non-UTF-8 variable must be refused");
        assert_eq!(err.code(), "request_rejected");
        assert!(
            !err.to_string().contains("TOTEM_BACKUP_TEST_UNICODE_"),
            "the variable name must not be echoed: {err}"
        );
    }

    #[test]
    fn env_passphrase_rejects_an_unsafe_key_id() {
        let source = EnvPassphrase::with_env("TOTEM_BACKUP_TEST_UNSAFE_", Arc::new(FakeEnv::with(&[])));
        let err = source
            .passphrase("../../etc/passwd")
            .expect_err("unsafe key id must be refused");
        assert_eq!(err.code(), "request_rejected");
    }

    #[test]
    fn file_passphrase_reads_a_mode_0600_key_file() {
        let dir = test_dir("file-ok");
        write_key_file(&dir.join("backup-main.key"), b"a very long passphrase\n");
        let source = FilePassphrase::new(dir.clone());
        let resolved = secret_bytes(&source, "backup-main").expect("key file is readable");
        assert_eq!(resolved, b"a very long passphrase".to_vec());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_passphrase_trims_only_one_newline() {
        let dir = test_dir("file-newline");
        write_key_file(&dir.join("backup-main.key"), b"a very long passphrase\n\n");
        let source = FilePassphrase::new(dir.clone());
        let resolved = secret_bytes(&source, "backup-main").expect("key file is readable");
        assert_eq!(resolved, b"a very long passphrase\n".to_vec());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_passphrase_rejects_a_missing_key_file() {
        let dir = test_dir("file-missing");
        let source = FilePassphrase::new(dir.clone());
        let err = source
            .passphrase("backup-main")
            .expect_err("missing key file must be refused");
        assert_eq!(err.code(), "unknown_key_id");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_passphrase_rejects_a_wrong_mode() {
        let dir = test_dir("file-mode");
        let path = dir.join("backup-main.key");
        fs::write(&path, b"a very long passphrase").expect("key file is written");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .expect("key file permissions are set");
        let source = FilePassphrase::new(dir.clone());
        let err = source
            .passphrase("backup-main")
            .expect_err("wrong mode must be refused");
        assert_eq!(err.code(), "request_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_passphrase_rejects_a_symlink() {
        let dir = test_dir("file-symlink");
        let real = dir.join("real.key");
        write_key_file(&real, b"a very long passphrase");
        std::os::unix::fs::symlink(&real, dir.join("backup-main.key")).expect("symlink is created");
        let source = FilePassphrase::new(dir.clone());
        let err = source
            .passphrase("backup-main")
            .expect_err("symlinked key file must be refused");
        assert_eq!(err.code(), "symlink_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_passphrase_rejects_an_unsafe_key_id() {
        let dir = test_dir("file-unsafe");
        let source = FilePassphrase::new(dir.clone());
        let err = source
            .passphrase("../../etc/passwd")
            .expect_err("unsafe key id must be refused");
        assert_eq!(err.code(), "request_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_passphrase_rejects_a_directory() {
        let dir = test_dir("file-dir");
        fs::create_dir_all(dir.join("backup-main.key")).expect("directory is created");
        let source = FilePassphrase::new(dir.clone());
        let err = source
            .passphrase("backup-main")
            .expect_err("directory must be refused");
        assert_eq!(err.code(), "request_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_passphrase_rejects_an_oversized_key_file() {
        let dir = test_dir("file-big");
        let path = dir.join("backup-main.key");
        let payload = vec![b'x'; usize::try_from(MAX_KEY_FILE_BYTES).expect("cap fits in usize") + 1];
        write_key_file(&path, &payload);
        let source = FilePassphrase::new(dir.clone());
        let err = source
            .passphrase("backup-main")
            .expect_err("an oversized key file must be refused");
        assert_eq!(err.code(), "request_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_bundle_paths_lists_the_documented_entries() {
        assert_eq!(
            default_bundle_paths(false),
            vec![
                "state.db".to_string(),
                "vault.bin".to_string(),
                "homekit-pairings.json".to_string(),
                "config".to_string(),
            ]
        );
        let with_recorder = default_bundle_paths(true);
        assert_eq!(with_recorder.len(), 5);
        assert!(with_recorder.contains(&"recorder.db".to_string()));
    }

    /// Builds a configuration with one restore root and production key-derivation parameters.
    ///
    /// Archive creation is held to the production KDF floor, so the fixtures use
    /// [`KdfParams::default`].
    fn test_config(dir: &FsPath) -> BackupConfig {
        BackupConfig {
            owned_prefix: Path::new(DEFAULT_OWNED_PREFIX).expect("static prefix is valid"),
            source_root: dir.join("data"),
            store_root: dir.join("store"),
            restore_roots: vec![dir.to_path_buf()],
            retention_keep: DEFAULT_RETENTION_KEEP,
            kdf: KdfParams::default(),
            include_recorder: false,
            passphrase: Arc::new(StaticPassphrase::new(vec![(
                "backup-main".to_string(),
                "a very long passphrase".to_string(),
            )])),
            key_ids: vec!["backup-main".to_string()],
        }
    }

    #[test]
    fn config_builders_override_only_the_named_field() {
        let dir = test_dir("config");
        let config = test_config(&dir)
            .with_retention(9)
            .with_include_recorder(true)
            .with_owned_prefix(Path::new("/adapters/backup-alt").expect("prefix is valid"))
            .with_kdf(KdfParams {
                memory_kib: 20_480,
                iterations: 2,
                parallelism: 1,
            })
            .with_restore_roots(vec![dir.join("restores")]);
        assert_eq!(config.retention_keep, 9);
        assert!(config.include_recorder);
        assert_eq!(config.owned_prefix.as_str(), "/adapters/backup-alt");
        assert_eq!(config.kdf.memory_kib, 20_480);
        assert_eq!(config.key_ids, vec!["backup-main".to_string()]);
        assert_eq!(config.restore_roots, vec![dir.join("restores")]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fresh_configuration_has_no_restore_roots() {
        let dir = test_dir("no-restore-roots");
        let config = BackupConfig::new(
            dir.join("data"),
            dir.join("store"),
            Arc::new(StaticPassphrase::new(vec![(
                "backup-main".to_string(),
                "a very long passphrase".to_string(),
            )])),
            vec!["backup-main".to_string()],
        );
        assert!(
            config.restore_roots.is_empty(),
            "restore must stay refused until an operator names a restore root"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_backup_app_declares_grants_and_direct_local_secret_handles() {
        let dir = test_dir("app");
        let app = build_backup_app(test_config(&dir)).expect("adapter app is built");
        let manifest = app.manifest();
        assert_eq!(manifest.name, "totem-adapter-backup");
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        for name in [
            backup_create_request_name(),
            backup_list_request_name(),
            backup_verify_request_name(),
            backup_restore_request_name(),
            backup_status_name(),
        ] {
            assert!(
                manifest.schemas_emitted.contains(&name),
                "schema {name} must be emitted"
            );
        }
        for name in [
            backup_create_request_name(),
            backup_list_request_name(),
            backup_verify_request_name(),
            backup_restore_request_name(),
        ] {
            assert!(
                manifest.schemas_accepted.contains(&name),
                "schema {name} must be accepted"
            );
        }
        assert!(manifest
            .sandbox
            .iter()
            .any(|capability| matches!(capability, SandboxCapability::Egress(EgressRule::None))));
        // The adapter resolves raw passphrase bytes itself, so it must not claim an opaque handle.
        assert!(manifest.sandbox.iter().any(|capability| matches!(
            capability,
            SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle })
                if handle == "backup-main"
        )));
        assert!(
            !manifest.sandbox.iter().any(|capability| matches!(
                capability,
                SandboxCapability::Secret(SecretMode::OpaqueHandle { .. })
            )),
            "the manifest must not under-declare secret access"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_backup_app_rejects_an_unsafe_key_id() {
        let dir = test_dir("app-unsafe");
        let mut config = test_config(&dir);
        config.key_ids = vec!["../escape".to_string()];
        assert!(build_backup_app(config).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_backup_app_rejects_a_relative_root() {
        let dir = test_dir("app-relative");
        for mutate in [
            (|config: &mut BackupConfig| config.source_root = PathBuf::from("data"))
                as fn(&mut BackupConfig),
            |config: &mut BackupConfig| config.store_root = PathBuf::from("store"),
            |config: &mut BackupConfig| config.restore_roots = vec![PathBuf::from("restores")],
        ] {
            let mut config = test_config(&dir);
            mutate(&mut config);
            match build_backup_app(config) {
                Ok(_) => panic!("a relative root must be refused"),
                Err(err) => assert_eq!(err.error_code(), "invalid_configuration"),
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn thing_path_follows_the_owned_prefix() {
        let default_prefix = Path::new(DEFAULT_OWNED_PREFIX).expect("static prefix is valid");
        assert_eq!(thing_path_for(&default_prefix), BACKUP_THING_PATH);
        let other = Path::new("/adapters/backup-alt").expect("prefix is valid");
        assert_eq!(thing_path_for(&other), "/adapters/backup-alt");
        assert_eq!(owned_glob(&default_prefix), "/adapters/backup/**");
    }

    #[test]
    fn trim_one_trailing_newline_removes_at_most_one() {
        assert_eq!(trim_one_trailing_newline(b"secret"), b"secret");
        assert_eq!(trim_one_trailing_newline(b"secret\n"), b"secret");
        assert_eq!(trim_one_trailing_newline(b"secret\r\n"), b"secret");
        assert_eq!(trim_one_trailing_newline(b"secret\n\n"), b"secret\n");
        assert_eq!(trim_one_trailing_newline(b""), b"");
        assert_eq!(trim_one_trailing_newline(b"\n"), b"");
    }

    #[test]
    fn resolve_passphrase_refuses_an_unconfigured_key_id() {
        let dir = test_dir("resolve");
        let config = test_config(&dir);
        let err = resolve_passphrase(&config, "backup-other").expect_err("unconfigured key id");
        assert_eq!(err.code(), "unknown_key_id");
        assert!(resolve_passphrase(&config, "backup-main").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_snapshot_reports_idle_then_error() {
        let dir = test_dir("status");
        let state = BackupState::new(test_config(&dir));
        let inputs = StatusInputs {
            archive_count: 2,
            total_archive_bytes: 42,
            source_root_present: true,
        };
        let idle = status_snapshot(&state, inputs);
        assert_eq!(idle.state, "idle");
        assert_eq!(idle.archive_count, 2);
        assert_eq!(idle.total_archive_bytes, 42);
        assert_eq!(idle.retention_keep, DEFAULT_RETENTION_KEEP);
        assert_eq!(idle.format_version, FORMAT_VERSION);
        assert!(idle.last_error.is_none());

        record_error(&state, &BackupError::AuthFailed, OperationKind::Backup);
        let failed = status_snapshot(&state, inputs);
        assert_eq!(failed.state, "error");
        assert_eq!(
            failed.last_error.as_deref(),
            Some("auth_failed: authentication failed"),
            "the retained fact carries the code and a fixed description only"
        );

        clear_error(&state, OperationKind::Backup);
        state.busy.store(true, Ordering::SeqCst);
        assert_eq!(status_snapshot(&state, inputs).state, "busy");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_list_outcome_never_overwrites_the_last_backup_error() {
        let dir = test_dir("status-backup-error");
        let state = BackupState::new(test_config(&dir));
        let inputs = StatusInputs::default();

        record_error(
            &state,
            &BackupError::Rejected("a very long request string".to_string()),
            OperationKind::Backup,
        );
        // A later failure of another operation must not replace the backup failure.
        record_error(&state, &BackupError::NotFound("x".to_string()), OperationKind::Other);
        let snapshot = status_snapshot(&state, inputs);
        assert_eq!(
            snapshot.last_error.as_deref(),
            Some("request_rejected: the request was rejected")
        );
        assert!(
            !snapshot
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("a very long request string"),
            "no request text may reach the retained fact"
        );

        // Nor may a successful list clear it.
        clear_error(&state, OperationKind::Other);
        assert_eq!(
            status_snapshot(&state, inputs).last_error.as_deref(),
            Some("request_rejected: the request was rejected")
        );
        // Only a successful backup clears it.
        clear_error(&state, OperationKind::Backup);
        assert!(status_snapshot(&state, inputs).last_error.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitised_errors_carry_no_paths_or_header_text() {
        let header_text = "unsupported key derivation function 'attacker-chosen-text'";
        for err in [
            BackupError::Malformed(header_text.to_string()),
            BackupError::Io {
                path: "/absolute/host/path".to_string(),
                source: std::io::Error::other("boom"),
            },
            BackupError::Symlink("/absolute/host/path".to_string()),
            BackupError::UnsafePath {
                path: "/absolute/host/path".to_string(),
                reason: "inside a forbidden prefix".to_string(),
            },
        ] {
            let message = sanitised_error(&err);
            assert!(!message.contains('/'), "no host path: {message}");
            assert!(!message.contains("attacker"), "no header text: {message}");
            assert!(message.len() < 120, "the message stays bounded: {message}");
        }
    }

    /// Creates a small Totem data directory to archive.
    fn seed_source(root: &FsPath) {
        fs::create_dir_all(root.join("config/nested")).expect("source tree is created");
        fs::write(root.join("state.db"), b"state-bytes").expect("state.db is written");
        fs::write(root.join("vault.bin"), b"vault-bytes").expect("vault.bin is written");
        fs::write(root.join("homekit-pairings.json"), b"{\"pairings\":[]}")
            .expect("pairings file is written");
        fs::write(root.join("config/nested/a.json"), b"{\"a\":1}")
            .expect("nested config file is written");
    }

    fn create_request() -> BackupCreateRequest {
        BackupCreateRequest {
            key_id: "backup-main".to_string(),
            label: Some("test-label".to_string()),
            include_recorder: None,
            retention_keep: None,
        }
    }

    fn restore_request(
        archive: &str,
        target: &FsPath,
        overwrite: bool,
        dry_run: bool,
    ) -> BackupRestoreRequest {
        BackupRestoreRequest {
            key_id: "backup-main".to_string(),
            archive: archive.to_string(),
            target_dir: target.display().to_string(),
            overwrite,
            dry_run,
        }
    }

    #[test]
    fn create_list_verify_and_restore_round_trip() {
        let dir = test_dir("pipeline");
        let config = test_config(&dir);
        seed_source(&config.source_root);

        let (created, inputs) =
            create_blocking(&config, &create_request()).expect("archive is created");
        assert!(created.ok);
        assert_eq!(created.format_version, FORMAT_VERSION);
        assert_eq!(created.file_count, 4);
        assert_eq!(
            created.included,
            vec![
                "config/nested/a.json".to_string(),
                "homekit-pairings.json".to_string(),
                "state.db".to_string(),
                "vault.bin".to_string(),
            ]
        );
        assert!(created.skipped.is_empty());
        assert!(created.pruned.is_empty());
        assert!(created.archive_bytes > 0);
        assert_eq!(inputs.archive_count, 1);
        assert!(inputs.source_root_present);

        let (listed, listed_inputs) = list_blocking(&config).expect("store is listed");
        assert!(listed.ok);
        assert_eq!(listed.count, 1);
        assert_eq!(listed.archives.len(), 1);
        assert_eq!(listed.archives[0].name, created.archive);
        assert_eq!(listed_inputs.total_archive_bytes, created.archive_bytes);

        let verify = BackupVerifyRequest {
            key_id: "backup-main".to_string(),
            archive: created.archive.clone(),
        };
        let (verified, _) = verify_blocking(&config, &verify).expect("archive verifies");
        assert!(verified.ok);
        assert_eq!(verified.file_count, 4);
        assert_eq!(verified.files.len(), 4);
        assert_eq!(verified.total_bytes, created.total_bytes);
        assert_eq!(verified.manifest_sha256, created.manifest_sha256);

        // A dry run verifies everything and writes nothing.
        let dry_target = dir.join("restore-dry");
        let (dry, _) = restore_blocking(
            &config,
            &restore_request(&created.archive, &dry_target, false, true),
        )
        .expect("dry run completes");
        assert!(dry.ok);
        assert!(dry.dry_run);
        assert_eq!(dry.restored_files.len(), 4);
        assert!(!dry_target.exists());

        // A real restore writes the tree into a fresh directory.
        let target = dir.join("restore");
        let (restored, _) = restore_blocking(
            &config,
            &restore_request(&created.archive, &target, false, false),
        )
        .expect("restore completes");
        assert!(restored.ok);
        assert!(!restored.dry_run);
        assert_eq!(restored.total_bytes, created.total_bytes);
        assert_eq!(
            fs::read(target.join("state.db")).expect("state.db is restored"),
            b"state-bytes".to_vec()
        );
        assert_eq!(
            fs::read(target.join("config/nested/a.json")).expect("nested config is restored"),
            b"{\"a\":1}".to_vec()
        );

        // Restoring again without overwrite is refused and leaves the tree alone.
        let err = restore_blocking(
            &config,
            &restore_request(&created.archive, &target, false, false),
        )
        .expect_err("existing target must be refused without overwrite");
        assert_eq!(err.code(), "restore_target_rejected");
        assert!(target.join("state.db").is_file());

        // With overwrite the target is replaced and no staging directory is left behind.
        let (again, _) = restore_blocking(
            &config,
            &restore_request(&created.archive, &target, true, false),
        )
        .expect("overwrite restore completes");
        assert_eq!(again.restored_files, restored.restored_files);
        let mut leftovers: Vec<String> = fs::read_dir(&dir)
            .expect("test directory is readable")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".totem-restore-") || name.contains(".totem-pre-restore-"))
            .collect();
        leftovers.sort();
        assert!(leftovers.is_empty(), "leftover directories: {leftovers:?}");
        assert!(target.join("vault.bin").is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_honours_the_recorder_override() {
        let dir = test_dir("recorder");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        fs::write(config.source_root.join("recorder.db"), b"recorder-bytes")
            .expect("recorder.db is written");

        let mut request = create_request();
        request.include_recorder = Some(true);
        let (created, _) = create_blocking(&config, &request).expect("archive is created");
        assert!(created.included.contains(&"recorder.db".to_string()));
        assert_eq!(created.file_count, 5);

        let (without, _) = create_blocking(&config, &create_request()).expect("archive is created");
        assert!(!without.included.contains(&"recorder.db".to_string()));
        assert_eq!(without.file_count, 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_rejects_a_zero_retention_override() {
        let dir = test_dir("retention");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        let mut request = create_request();
        request.retention_keep = Some(0);
        let err = create_blocking(&config, &request).expect_err("zero retention must be refused");
        assert_eq!(err.code(), "request_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_rejects_an_unconfigured_key_id() {
        let dir = test_dir("key-id");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        let mut request = create_request();
        request.key_id = "backup-other".to_string();
        let err = create_blocking(&config, &request).expect_err("unknown key id must be refused");
        assert_eq!(err.code(), "unknown_key_id");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_reports_an_unknown_archive() {
        let dir = test_dir("verify-missing");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        let (created, _) = create_blocking(&config, &create_request()).expect("archive is created");
        assert!(created.ok);
        let verify = BackupVerifyRequest {
            key_id: "backup-main".to_string(),
            archive: "totem-backup-20200101T000000Z-deadbeef.totembak".to_string(),
        };
        let err = verify_blocking(&config, &verify).expect_err("missing archive must be refused");
        assert_eq!(err.code(), "archive_not_found");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_refuses_a_target_inside_the_source_root_or_the_store() {
        let dir = test_dir("restore-forbidden");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        let (created, _) = create_blocking(&config, &create_request()).expect("archive is created");

        let inside_source = config.source_root.join("restored");
        let err = restore_blocking(
            &config,
            &restore_request(&created.archive, &inside_source, true, false),
        )
        .expect_err("a target inside the source root must be refused");
        assert_eq!(err.code(), "restore_target_rejected");

        let inside_store = config.store_root.join("restored");
        let err = restore_blocking(
            &config,
            &restore_request(&created.archive, &inside_store, true, false),
        )
        .expect_err("a target inside the store must be refused");
        assert_eq!(err.code(), "restore_target_rejected");
        assert!(!inside_source.exists());
        assert!(!inside_store.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_refuses_a_target_that_is_an_ancestor_of_the_source_root_and_the_store() {
        let dir = test_dir("restore-ancestor");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        let (created, _) = create_blocking(&config, &create_request()).expect("archive is created");

        // The base directory holds both the live data directory and the archive store; replacing it
        // would destroy every backup and the live state.
        let err = restore_blocking(
            &config,
            &restore_request(&created.archive, &dir, true, false),
        )
        .expect_err("an ancestor of the source root and the store must be refused");
        assert_eq!(err.code(), "restore_target_rejected");
        assert!(config.source_root.join("state.db").is_file());
        assert!(config.store_root.join(&created.archive).is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_is_refused_until_a_restore_root_is_configured() {
        let dir = test_dir("restore-no-root");
        let mut config = test_config(&dir);
        seed_source(&config.source_root);
        let (created, _) = create_blocking(&config, &create_request()).expect("archive is created");
        config.restore_roots = Vec::new();

        let target = dir.join("restore");
        let err = restore_blocking(
            &config,
            &restore_request(&created.archive, &target, true, false),
        )
        .expect_err("a target outside every configured restore root must be refused");
        assert_eq!(err.code(), "restore_target_rejected");
        assert!(!target.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_refuses_a_group_or_world_writable_parent() {
        let dir = test_dir("restore-shared-parent");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        let (created, _) = create_blocking(&config, &create_request()).expect("archive is created");

        let shared = dir.join("shared");
        fs::create_dir_all(&shared).expect("the shared parent is created");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777))
            .expect("the shared parent permissions are set");
        let target = shared.join("restore");

        let err = restore_blocking(
            &config,
            &restore_request(&created.archive, &target, false, false),
        )
        .expect_err("a group- or world-writable parent must be refused");
        assert_eq!(err.code(), "restore_target_rejected");
        assert!(!target.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_refuses_a_target_whose_parent_is_missing() {
        let dir = test_dir("restore-parent");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        let (created, _) = create_blocking(&config, &create_request()).expect("archive is created");
        let target = dir.join("missing-parent").join("restore");
        let err = restore_blocking(
            &config,
            &restore_request(&created.archive, &target, false, false),
        )
        .expect_err("a target without an existing parent must be refused");
        assert_eq!(err.code(), "restore_target_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Sets the modification time of `path` to `secs` seconds after the Unix epoch.
    fn set_modified(path: &FsPath, secs: u64) {
        let file = fs::File::options()
            .write(true)
            .open(path)
            .expect("the archive is opened for its mtime");
        let when = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        file.set_modified(when).expect("the mtime is set");
    }

    #[test]
    fn create_fails_closed_when_the_source_root_is_absent() {
        let dir = test_dir("source-absent");
        let config = test_config(&dir);
        let err = create_blocking(&config, &create_request())
            .expect_err("an absent source root must be refused");
        assert_eq!(err.code(), "request_rejected");
        assert!(
            !config.store_root.exists() || dir_entries_sorted(&config.store_root).is_empty(),
            "nothing may be written when the source root is absent"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_fails_closed_when_the_source_root_is_a_file() {
        let dir = test_dir("source-file");
        let config = test_config(&dir);
        fs::write(&config.source_root, b"not a directory").expect("the source root file is written");
        let err = create_blocking(&config, &create_request())
            .expect_err("a source root that is a file must be refused");
        assert_eq!(err.code(), "request_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_fails_closed_when_nothing_was_collected() {
        let dir = test_dir("source-empty");
        let config = test_config(&dir);
        fs::create_dir_all(&config.source_root).expect("the empty source root is created");
        let err = create_blocking(&config, &create_request())
            .expect_err("an empty source root must be refused");
        assert_eq!(err.code(), "request_rejected");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_fails_closed_when_a_mandatory_entry_is_missing() {
        let dir = test_dir("source-mandatory");
        let config = test_config(&dir);
        seed_source(&config.source_root);
        fs::remove_file(config.source_root.join("state.db")).expect("state.db is removed");

        let err = create_blocking(&config, &create_request())
            .expect_err("a source without state.db must be refused");
        assert_eq!(err.code(), "request_rejected");
        assert!(
            dir_entries_sorted(&config.store_root).is_empty(),
            "no archive may be written when a mandatory entry is missing"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_create_never_prunes_an_existing_archive() {
        let dir = test_dir("no-prune-on-failure");
        let mut config = test_config(&dir);
        config.retention_keep = 1;
        seed_source(&config.source_root);
        let (first, _) = create_blocking(&config, &create_request()).expect("archive is created");
        assert!(first.pruned.is_empty());

        // Break the source so the next create fails closed; the good archive must survive.
        fs::remove_file(config.source_root.join("vault.bin")).expect("vault.bin is removed");
        let err = create_blocking(&config, &create_request())
            .expect_err("a source without vault.bin must be refused");
        assert_eq!(err.code(), "request_rejected");
        assert_eq!(
            dir_entries_sorted(&config.store_root),
            vec![first.archive.clone()],
            "a failed create must never prune"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_may_only_be_raised_by_a_request() {
        let dir = test_dir("retention-raise");
        let mut config = test_config(&dir);
        config.retention_keep = 3;
        assert_eq!(
            resolve_retention(&config, None).expect("the configured value is used"),
            3
        );
        assert_eq!(
            resolve_retention(&config, Some(1)).expect("a lower request is ignored"),
            3,
            "a request may never shorten the retention"
        );
        assert_eq!(
            resolve_retention(&config, Some(9)).expect("a higher request is honoured"),
            9
        );
        assert_eq!(
            resolve_retention(&config, Some(0))
                .expect_err("zero must be refused")
                .code(),
            "request_rejected"
        );
        config.retention_keep = 0;
        assert_eq!(
            resolve_retention(&config, None)
                .expect_err("a zero configuration must be refused")
                .code(),
            "request_rejected"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_never_deletes_the_archive_just_written() {
        let dir = test_dir("prune-excludes-new");
        let mut config = test_config(&dir);
        config.retention_keep = 1;
        seed_source(&config.source_root);

        let (first, _) = create_blocking(&config, &create_request()).expect("archive is created");
        assert!(first.pruned.is_empty());
        // A fixed past mtime makes the newest-first ordering of the store unambiguous without
        // depending on the filesystem timestamp granularity.
        set_modified(&config.store_root.join(&first.archive), 1_700_000_000);

        let (second, _) = create_blocking(&config, &create_request()).expect("archive is created");
        assert_eq!(second.pruned, vec![first.archive.clone()]);
        assert!(
            config.store_root.join(&second.archive).is_file(),
            "the archive just written must survive its own prune"
        );
        assert!(!config.store_root.join(&first.archive).exists());

        // A request that asks for a *lower* retention changes nothing: the effective count stays
        // at the configured maximum, so only the oldest archive is pruned again.
        set_modified(&config.store_root.join(&second.archive), 1_700_000_000);
        let mut request = create_request();
        request.retention_keep = Some(1);
        let (third, _) = create_blocking(&config, &request).expect("archive is created");
        assert_eq!(third.pruned, vec![second.archive.clone()]);
        assert!(config.store_root.join(&third.archive).is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    /// Returns the sorted file names in `dir`; an absent directory is empty.
    fn dir_entries_sorted(dir: &FsPath) -> Vec<String> {
        let mut names: Vec<String> = match fs::read_dir(dir) {
            Ok(reader) => reader
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect(),
            Err(_) => Vec::new(),
        };
        names.sort();
        names
    }
}
