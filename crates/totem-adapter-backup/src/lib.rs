//! `totem-adapter-backup`: removable encrypted backup and disaster-recovery adapter for Totem.
//!
//! This adapter creates atomic, AEAD-encrypted, passphrase-protected `.totembak` archives of a
//! Totem data directory (`state.db`, `vault.bin`, `homekit-pairings.json`, `config/` recursively
//! and optionally `recorder.db`), verifies them, restores them into a fresh directory and prunes
//! old archives by retention.
//!
//! # How it complies with RULES.md
//!
//! - **Adapter first (rule 1).** Everything here is a plain adapter built only from the public
//!   `totem-core` adapter API through `totem-adapter-sdk`. There are no private hooks and no
//!   privileged code path; the crate adds no core primitive.
//! - **Removable, but never locked out (rule 2).** The crate is a standalone workspace member.
//!   Removing it removes backups, nothing else: no other adapter and no core type depends on it.
//! - **Act through requests (rule 3).** The adapter never writes another adapter's state. It
//!   answers four requests — `backup.create.request@1`, `backup.list.request@1`,
//!   `backup.verify.request@1` and `backup.restore.request@1` — and emits `backup.status@1`
//!   facts plus correlated responses. Nothing is written outside the configured source root
//!   (read-only), the backup store and an explicitly requested restore target, and a restore is
//!   refused outright until an operator configures at least one restore root.
//! - **Everything is observable, except what must not be kept (rule 4).** Secrets never travel on
//!   the bus. Requests carry only an opaque `key_id` string; passphrase material is resolved
//!   inside the adapter through a [`PassphraseSource`] (environment variable, mode-0600 file or
//!   in-memory for tests) and never appears in an event, a response, a log line or an error
//!   message. The manifest declares `SecretMode::DirectLocalOnly` for each configured key id -
//!   the adapter really does resolve raw passphrase bytes in its own process, so declaring an
//!   opaque handle would understate its access - together with `egress_none()`.
//! - **Permissions are grants (rule 7).** The adapter declares its schemas, its emitted and
//!   accepted schemas, its owned prefix and its sandbox capabilities in its manifest; every
//!   request still passes the core grant check.
//! - **Clean room (rule 11).** All code is original. The container format, key derivation and
//!   AEAD choices follow published specifications: Argon2id (RFC 9106), ChaCha20-Poly1305
//!   (RFC 8439), SHA-256 (FIPS 180-4) and the OWASP Argon2id baseline parameters.
//!
//! # Security model
//!
//! - Argon2id key derivation with a fresh 32-byte random salt per archive, ChaCha20-Poly1305
//!   AEAD with a fresh 96-bit random nonce, and Associated Data covering the whole container
//!   header prefix, so any header tampering fails authentication.
//! - A per-file SHA-256 manifest is authenticated inside the ciphertext; every file is re-hashed
//!   and size-checked on open and any mismatch fails closed.
//! - Strict path guards on archive creation and restore: no absolute paths, no dot-dot, no
//!   backslashes, no NUL or control bytes, no drive letters, depth/length/count/size caps,
//!   symlink rejection everywhere and no writes outside the destination root. Archives and
//!   restored files are written with mode 0600 and directories with mode 0700.
//! - Atomic writes: temporary file in the same directory, `fsync`, `rename`, `fsync` of the
//!   directory. Restore stages into a sibling temporary directory and only then swaps it into
//!   place.
//! - A restore target must be a strict descendant of an operator-configured restore root and
//!   must never be, contain or sit above the live data directory or the archive store.
//! - Create fails closed before writing anything when the source root is missing, is not a
//!   directory, yields no files or is missing a mandatory entry (`state.db`, `vault.bin`), so a
//!   misconfigured path can never rotate real backups out for empty ones.
//! - `.db` entries are archived together with their `-wal` and `-shm` sidecars, and a database
//!   that changes while it is being read fails the create instead of producing a torn copy. A
//!   fully consistent SQLite snapshot still requires the owning adapter to checkpoint; this is a
//!   documented limitation.
//! - `backup.restore.request@1` is [`totem_adapter_sdk::totem_core::SafetyClass::Critical`]; the other request
//!   schemas are `Standard` and `backup.status@1` is retained.
//!
//! # Layout
//!
//! - [`crypto`]: passphrase policy, Argon2id key derivation, AEAD seal/open, SHA-256 hex and
//!   fallible operating-system randomness.
//! - [`mod@format`]: `.totembak` container and plaintext layouts plus their (de)serialisation.
//! - [`guard`]: path, size, count and symlink guards shared by creation, store and restore.
//! - [`store`]: the on-disk archive directory, atomic writes, listing and retention pruning.
//! - [`archive`]: source collection, archive creation, authenticated opening and extraction.
//! - [`schemas`]: versioned Totem schema descriptors and typed request/response payloads.
//! - [`adapter`]: passphrase sources, configuration and the [`AdapterApp`](totem_adapter_sdk::AdapterApp)
//!   wiring.
//! - [`error`]: [`BackupError`] with stable snake_case codes for `adapter.error@1`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adapter;
pub mod archive;
pub mod crypto;
pub mod error;
pub mod format;
pub mod guard;
pub mod schemas;
pub mod store;

pub use adapter::{
    build_backup_app, default_bundle_paths, BackupConfig, BackupState, EnvLookup, EnvPassphrase,
    EnvSource, FilePassphrase, PassphraseSource, ProcessEnv, StaticPassphrase, BACKUP_THING_PATH,
    DEFAULT_OWNED_PREFIX, DEFAULT_RETENTION_KEEP,
};
pub use archive::{
    collect_sources, create_archive, extract, open_archive, CollectedSources, CreateOptions,
    CreatedArchive, OpenedArchive,
};
pub use crypto::{
    derive_key, open, random_nonce, random_salt, seal, sha256_hex, validate_passphrase, KdfParams,
    KEY_LEN, MIN_CREATION_ITERATIONS, MIN_CREATION_MEMORY_KIB, MIN_PASSPHRASE_LEN, NONCE_LEN,
    SALT_LEN,
};
pub use error::{BackupError, BackupResult};
pub use format::{
    build_plaintext, canonical_manifest_bytes, container_prefix, decode_container, encode_container,
    parse_plaintext, ArchiveHeader, ArchiveManifest, DecodedContainer, ManifestFile, FORMAT_VERSION,
    MAGIC, MAX_HEADER_BYTES,
};
pub use guard::{
    check_archive_size, check_file_count, check_file_size, reject_symlink_components,
    reject_symlink_path, safe_join, validate_archive_name, validate_host_dir,
    validate_relative_path, validate_restore_target, MAX_ARCHIVE_BYTES, MAX_DEPTH, MAX_FILES,
    MAX_FILE_BYTES, MAX_PATH_BYTES,
};
pub use schemas::{
    backup_create_request_name, backup_create_request_schema, backup_list_request_name,
    backup_list_request_schema, backup_restore_request_name, backup_restore_request_schema,
    backup_status_name, backup_status_schema, backup_verify_request_name,
    backup_verify_request_schema, BackupCreateRequest, BackupCreateResponse, BackupListRequest,
    BackupListResponse, BackupRestoreRequest, BackupRestoreResponse, BackupStatus,
    BackupVerifyRequest, BackupVerifyResponse,
};
pub use store::{ArchiveSummary, BackupStore};
