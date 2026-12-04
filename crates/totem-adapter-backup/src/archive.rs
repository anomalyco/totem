//! Archive creation, authenticated opening and extraction for `totem-adapter-backup`.
//!
//! [`collect_sources`] reads a bundle of files and directories from a source root under the
//! strict path guards, [`create_archive`] turns it into an encrypted `.totembak` container,
//! [`open_archive`] authenticates a container and re-verifies every byte against the
//! authenticated manifest, and [`extract`] writes a verified archive into a destination directory
//! without ever writing outside it.
//!
//! # Memory bounds
//!
//! Collection keeps a running total of the bytes already read and fails with
//! [`crate::error::BackupError::TooLarge`] as soon as reading one more file would take the archive
//! past [`crate::guard::MAX_ARCHIVE_BYTES`], so an over-sized source tree is refused *before* the
//! remaining files are read rather than after everything is resident. `create_archive` and
//! `open_archive` also drop each intermediate buffer as soon as the next one exists, so the peak
//! is roughly two copies of the payload rather than four or five.
//!
//! # Live SQLite databases: known limitation
//!
//! A SQLite database in WAL mode is more than one file: the main `.db` file plus the `-wal`
//! write-ahead log and the `-shm` shared-memory index. Copying only the `.db` file can capture a
//! stale or torn state that still passes every integrity check in this crate, because the
//! manifest only proves that the bytes are the bytes that were read.
//!
//! What this module does about it:
//!
//! - Every collected regular file whose name ends with `.db` is archived **together with** its
//!   `<name>-wal` and `<name>-shm` sidecars when they exist, as ordinary validated relative paths
//!   under exactly the same rules (no symlinks, depth/length/count/size caps enforced). Archiving
//!   the sidecars means committed WAL content survives a restore.
//! - The `.db` file and its sidecars are read as one group under a read-stability check: the
//!   length and modification time of every member are captured immediately before the group is
//!   read and again immediately after, and the whole group is re-read if any of them changed (at
//!   most three attempts). If the group still will not hold still, collection
//!   fails closed with [`crate::error::BackupError::Rejected`] rather than archiving a database
//!   that changed underneath it.
//!
//! What this module does **not** do, and cannot: it is not a SQLite client and takes no database
//! lock. A fully consistent point-in-time snapshot still requires the owning adapter to
//! checkpoint (or otherwise quiesce) the database before a backup is taken. The stability check
//! detects a database that is being written *while* it is archived; it does not make an
//! un-checkpointed database consistent. This is a known limitation of file-level archiving.
//!
//! # Residual time-of-check/time-of-use window
//!
//! Every candidate path is inspected with `symlink_metadata` (which does not follow links) and
//! then opened. `std::fs::File::open` has no `O_NOFOLLOW` equivalent in safe Rust and this crate
//! forbids `unsafe`, so the link check and the open are two separate syscalls. To close the gap as
//! far as safe Rust allows, the identity of the opened handle is compared against the metadata
//! that was inspected: on unix the `(dev, ino)` pair must match, and on other platforms the file
//! type and length must match. A path swapped for a symlink to a *different* regular file between
//! the two syscalls is therefore rejected with [`crate::error::BackupError::Symlink`].
//!
//! Two residual risks remain and are documented rather than hidden:
//!
//! - A path swapped for a symlink to the *same* file passes the identity check, but the bytes are
//!   then identical to what was already going to be archived, so nothing extra is disclosed.
//! - A path swapped for a FIFO (or another blocking special file) can make `File::open` block
//!   until a writer appears, while the operation lock is held. This cannot be closed without
//!   `O_NOFOLLOW`/`O_NONBLOCK`, which would need either `unsafe` or a new dependency.
//!
//! # Other known limitations
//!
//! - **Copies of file bytes are not all zeroized.** The plaintext assembled by `create_archive`
//!   and the plaintext returned by [`crate::crypto::open`] are wiped on drop, and the intermediate
//!   buffers are released as early as they can be. The plain `Vec<u8>` buffers that the public
//!   [`CollectedSources`] and [`OpenedArchive`] types expose cannot be wrapped in
//!   [`zeroize::Zeroizing`] without changing those public types, so copies of archived file
//!   contents do remain in freed heap until the allocator reuses it. Callers must not format those
//!   buffers with `{:?}` into a log.
//! - **A missing entry is still skipped.** [`collect_sources`] records a requested entry that does
//!   not exist in [`CollectedSources::skipped`] and an archive of nothing is still a valid archive.
//!   Whether an empty result should be refused is a policy decision for the caller, not for this
//!   module.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use zeroize::Zeroizing;

use crate::crypto::{
    derive_key, open, random_nonce, random_salt, seal, sha256_hex, validate_passphrase, KdfParams,
    KEY_LEN, NONCE_LEN, SALT_LEN,
};
use crate::error::{BackupError, BackupResult};
use crate::format::{
    build_plaintext, canonical_manifest_bytes, container_prefix, decode_container,
    encode_container, parse_plaintext, ArchiveHeader, ArchiveManifest, DecodedContainer,
    ManifestFile, FORMAT_VERSION,
};
use crate::guard::{
    check_archive_size, check_file_count, check_file_size, reject_symlink_components,
    reject_symlink_path, safe_join, validate_relative_path, MAX_DEPTH, MAX_FILE_BYTES,
};

/// The only key-derivation function this build writes and accepts.
const KDF_ID: &str = "argon2id";

/// Length in bytes of the ChaCha20-Poly1305 authentication tag appended to the ciphertext.
const AEAD_TAG_LEN: u64 = 16;

/// Suffix that marks a collected file as a SQLite database.
const DB_SUFFIX: &str = ".db";

/// Suffixes of the SQLite sidecar files archived alongside a `.db` file, in a fixed order.
const DB_SIDECAR_SUFFIXES: [&str; 2] = ["-wal", "-shm"];

/// Number of attempts made to read a `.db` file and its sidecars as one stable group.
///
/// Bounded so a database that is being written continuously fails the backup quickly instead of
/// looping forever.
const DB_STABILITY_ATTEMPTS: u32 = 3;

/// Options for [`create_archive`].
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// Optional human-readable label stored in the authenticated header.
    pub label: Option<String>,
    /// Argon2id parameters for this archive.
    pub kdf: KdfParams,
    /// Archive creation timestamp in UTC.
    pub created_at: DateTime<Utc>,
}

impl Default for CreateOptions {
    /// No label, [`KdfParams::default`] and `totem_adapter_sdk::totem_core::monotonic_utc_now()`.
    fn default() -> Self {
        Self {
            label: None,
            kdf: KdfParams::default(),
            created_at: totem_adapter_sdk::totem_core::monotonic_utc_now(),
        }
    }
}

/// The files gathered from a source root, plus the requested entries that were missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedSources {
    /// Relative path and contents of every collected file, in deterministic sorted order.
    pub files: Vec<(String, Vec<u8>)>,
    /// Requested top-level entries that did not exist, sorted.
    pub skipped: Vec<String>,
}

/// Collects the requested relative paths from `root`.
///
/// For each requested relative path: a regular file is included as-is; a directory is walked
/// recursively, including regular files only, in deterministic sorted order; a missing top-level
/// entry is recorded in [`CollectedSources::skipped`]. Anything else — a symlink, FIFO or device
/// — is rejected with [`crate::error::BackupError::Symlink`] or
/// [`crate::error::BackupError::UnsafePath`]. Depth, path length, file count and file size caps
/// are enforced throughout, and no symlink is followed anywhere.
///
/// A running byte total is kept while collecting, so the call fails with
/// [`crate::error::BackupError::TooLarge`] as soon as one more file would take the archive past
/// [`crate::guard::MAX_ARCHIVE_BYTES`], before that file is read.
///
/// Every collected file whose name ends with `.db` is archived together with its `-wal` and `-shm`
/// sidecars when they exist, under a read-stability check; see the module documentation for the
/// SQLite limitations this does and does not address.
pub fn collect_sources(root: &Path, rel_paths: &[String]) -> BackupResult<CollectedSources> {
    // A BTreeMap keeps the result in deterministic sorted order and collapses a file that two
    // overlapping requests would otherwise archive twice.
    let mut collector = Collector::default();
    let mut skipped: BTreeSet<String> = BTreeSet::new();

    for raw in rel_paths {
        let rel = validate_relative_path(raw)?;
        // No symlink may sit on the way from the root to the requested entry.
        reject_symlink_components(root, &rel)?;
        let abs = root.join(&rel);
        let meta = match fs::symlink_metadata(&abs) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                skipped.insert(rel);
                continue;
            }
            Err(err) => return Err(io_error(&abs, err)),
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            return Err(BackupError::Symlink(rel));
        }
        if file_type.is_file() {
            collect_regular_file(&abs, &rel, &mut collector)?;
        } else if file_type.is_dir() {
            walk_directory(&abs, &rel, &mut collector)?;
        } else {
            return Err(BackupError::UnsafePath {
                path: rel,
                reason: "only regular files and directories can be archived".to_string(),
            });
        }
    }

    Ok(CollectedSources {
        files: collector.into_files(),
        skipped: skipped.into_iter().collect(),
    })
}

/// The files gathered so far, in deterministic sorted order, with the byte total already read.
///
/// The running total is what keeps an over-sized source tree from being read into memory in full
/// before the archive cap is applied: every candidate is checked against it *before* it is read.
#[derive(Debug, Default)]
struct Collector {
    /// Relative path to contents, sorted by path.
    files: BTreeMap<String, Vec<u8>>,
    /// Total number of bytes currently held in `files`.
    total_bytes: u64,
}

impl Collector {
    /// Returns `true` when `rel` has already been collected.
    fn contains(&self, rel: &str) -> bool {
        self.files.contains_key(rel)
    }

    /// Number of distinct files collected so far.
    fn len(&self) -> usize {
        self.files.len()
    }

    /// Bytes already accounted for `rel`, or zero when it has not been collected yet.
    fn accounted(&self, rel: &str) -> u64 {
        self.files
            .get(rel)
            .map(|bytes| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    /// Fails closed when holding `additional` bytes for `rel` would take the archive past
    /// [`crate::guard::MAX_ARCHIVE_BYTES`].
    ///
    /// Called before the bytes are read, so the cap bounds memory rather than merely describing it
    /// afterwards. Replacing an entry that is already collected is accounted for, so an overlapping
    /// request never counts the same file twice.
    fn check_budget(&self, rel: &str, additional: u64) -> BackupResult<()> {
        let projected = self
            .total_bytes
            .saturating_sub(self.accounted(rel))
            .checked_add(additional)
            .ok_or_else(|| {
                BackupError::TooLarge(
                    "total archived size does not fit in a 64-bit size".to_string(),
                )
            })?;
        check_archive_size(projected)
    }

    /// Fails closed when holding every `(relative path, length)` pair of `members` would take the
    /// archive past [`crate::guard::MAX_ARCHIVE_BYTES`].
    fn check_group_budget(&self, members: &[(String, u64)]) -> BackupResult<()> {
        let mut projected = self.total_bytes;
        for (rel, len) in members {
            projected = projected
                .saturating_sub(self.accounted(rel))
                .checked_add(*len)
                .ok_or_else(|| {
                    BackupError::TooLarge(
                        "total archived size does not fit in a 64-bit size".to_string(),
                    )
                })?;
        }
        check_archive_size(projected)
    }

    /// Fails closed when collecting `rels` would take the archive past the file-count cap.
    fn check_count_for(&self, rels: &[&str]) -> BackupResult<()> {
        let fresh = rels
            .iter()
            .filter(|rel| !self.files.contains_key(**rel))
            .count();
        check_file_count(self.len().saturating_add(fresh))
    }

    /// Stores `bytes` under `rel`, replacing any previous entry and keeping the running total exact.
    fn insert(&mut self, rel: &str, bytes: Vec<u8>) -> BackupResult<()> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.check_budget(rel, len)?;
        self.total_bytes = self
            .total_bytes
            .saturating_sub(self.accounted(rel))
            .saturating_add(len);
        self.files.insert(rel.to_string(), bytes);
        Ok(())
    }

    /// Consumes the collector, returning the files in deterministic sorted order.
    fn into_files(self) -> Vec<(String, Vec<u8>)> {
        self.files.into_iter().collect()
    }
}

/// A freshly created archive: its bytes, its header and what went into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedArchive {
    /// The complete encoded `.totembak` container.
    pub bytes: Vec<u8>,
    /// The authenticated header that was sealed into the container.
    pub header: ArchiveHeader,
    /// Relative paths included in the archive, sorted.
    pub included: Vec<String>,
    /// Requested top-level entries that did not exist, sorted.
    pub skipped: Vec<String>,
}

/// Creates an encrypted `.totembak` archive of `rel_paths` under `root`.
///
/// Validates the passphrase, requires key-derivation parameters that meet the production floor
/// ([`KdfParams::validate_for_creation`]), collects the sources, enforces the file-count cap,
/// builds the manifest (sorted paths with per-file size and SHA-256), hashes the canonical
/// manifest bytes into the header, builds the plaintext, draws a fresh random salt and nonce,
/// derives the key and seals the plaintext with the container header prefix as Associated Data.
///
/// `header.ciphertext_len` must be known before the Associated Data is built: it is computed as
/// the plaintext length plus the 16-byte ChaCha20-Poly1305 tag and verified against the real
/// ciphertext length after sealing, failing with [`crate::error::BackupError::Malformed`] on any
/// mismatch.
///
/// A persistent operating system CSPRNG failure fails the call with
/// [`crate::error::BackupError::Rejected`] before any archive is produced; the host process keeps
/// running.
pub fn create_archive(
    root: &Path,
    rel_paths: &[String],
    passphrase: &[u8],
    opts: &CreateOptions,
) -> BackupResult<CreatedArchive> {
    validate_passphrase(passphrase)?;
    // Creation is held to the production floor; opening an existing archive is not.
    opts.kdf.validate_for_creation()?;

    let collected = collect_sources(root, rel_paths)?;
    check_file_count(collected.files.len())?;

    let mut manifest_files: Vec<ManifestFile> = Vec::with_capacity(collected.files.len());
    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(collected.files.len());
    let mut included: Vec<String> = Vec::with_capacity(collected.files.len());
    let mut total_plaintext_bytes: u64 = 0;

    for (path, bytes) in collected.files {
        let size = u64::try_from(bytes.len()).map_err(|_| {
            BackupError::TooLarge(format!("file '{path}' does not fit in a 64-bit size"))
        })?;
        check_file_size(&path, size)?;
        total_plaintext_bytes = total_plaintext_bytes.checked_add(size).ok_or_else(|| {
            BackupError::TooLarge("total plaintext size does not fit in a 64-bit size".to_string())
        })?;
        manifest_files.push(ManifestFile {
            path: path.clone(),
            size,
            sha256: sha256_hex(&bytes),
        });
        included.push(path);
        blobs.push(bytes);
    }

    let file_count = u32::try_from(manifest_files.len()).map_err(|_| {
        BackupError::TooLarge("file count does not fit in a 32-bit counter".to_string())
    })?;

    let manifest = ArchiveManifest {
        files: manifest_files,
    };
    let manifest_bytes = canonical_manifest_bytes(&manifest)?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    let plaintext = Zeroizing::new(build_plaintext(&manifest, &blobs)?);
    // The blobs are now copied into the plaintext, so the originals are released before the
    // ciphertext and the container are allocated: peak memory stays near two copies of the
    // payload instead of four.
    drop(blobs);
    let plaintext_len = u64::try_from(plaintext.len())
        .map_err(|_| BackupError::TooLarge("plaintext does not fit in a 64-bit size".to_string()))?;
    check_archive_size(plaintext_len)?;
    let ciphertext_len = plaintext_len
        .checked_add(AEAD_TAG_LEN)
        .ok_or_else(|| BackupError::TooLarge("ciphertext length overflows".to_string()))?;
    check_archive_size(ciphertext_len)?;

    let salt = random_salt()?;
    let nonce = random_nonce()?;

    let header = ArchiveHeader {
        format_version: FORMAT_VERSION,
        kdf: KDF_ID.to_string(),
        kdf_params: opts.kdf,
        salt_b64: BASE64.encode(salt),
        nonce_b64: BASE64.encode(nonce),
        created_at: opts.created_at,
        label: opts.label.clone(),
        file_count,
        total_plaintext_bytes,
        ciphertext_len,
        manifest_sha256,
    };

    // The prefix is the Associated Data, so it must be built from the final header, including
    // the ciphertext length that was computed above.
    let prefix = container_prefix(&header)?;
    let key = derive_key(passphrase, &salt, opts.kdf)?;
    let key_ref: &[u8; KEY_LEN] = &key;
    let ciphertext = seal(key_ref, &nonce, &prefix, plaintext.as_slice())?;
    // The plaintext is no longer needed once it is sealed; wipe it before the container copy.
    drop(plaintext);
    drop(prefix);

    let sealed_len = u64::try_from(ciphertext.len())
        .map_err(|_| BackupError::TooLarge("ciphertext does not fit in a 64-bit size".to_string()))?;
    if sealed_len != header.ciphertext_len {
        return Err(BackupError::Malformed(format!(
            "sealed ciphertext is {sealed_len} bytes but the header declared {}",
            header.ciphertext_len
        )));
    }

    let bytes = encode_container(&header, &ciphertext)?;

    Ok(CreatedArchive {
        bytes,
        header,
        included,
        skipped: collected.skipped,
    })
}

/// A fully authenticated and verified archive held in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedArchive {
    /// The authenticated container header.
    pub header: ArchiveHeader,
    /// The authenticated manifest.
    pub manifest: ArchiveManifest,
    /// Every verified file with its manifest entry, in manifest order.
    pub files: Vec<(ManifestFile, Vec<u8>)>,
}

impl OpenedArchive {
    /// Returns the total plaintext bytes of all verified files.
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().fold(0u64, |acc, (_, bytes)| {
            acc.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
        })
    }

    /// Returns the relative paths of all verified files, in manifest order.
    pub fn file_paths(&self) -> Vec<String> {
        self.files
            .iter()
            .map(|(entry, _)| entry.path.clone())
            .collect()
    }
}

/// Decodes, authenticates and fully verifies an archive.
///
/// Decodes the container, rejects an unsupported format version, a key-derivation function other
/// than `"argon2id"`, out-of-range key-derivation parameters, a salt that is not 32 bytes and a
/// nonce that is not 12 bytes. Derives the key, opens the AEAD with the authenticated prefix as
/// Associated Data, parses the plaintext and then verifies that the canonical manifest digest,
/// the declared file count, the declared total plaintext size and every file's SHA-256 and size
/// match. Any mismatch fails closed with [`crate::error::BackupError::IntegrityMismatch`].
pub fn open_archive(bytes: &[u8], passphrase: &[u8]) -> BackupResult<OpenedArchive> {
    let decoded = decode_container(bytes)?;
    let header_ref = &decoded.header;

    if header_ref.format_version != FORMAT_VERSION {
        return Err(BackupError::UnsupportedVersion(header_ref.format_version));
    }
    if header_ref.kdf.as_str() != KDF_ID {
        return Err(BackupError::Malformed(format!(
            "unsupported key derivation function '{}'",
            header_ref.kdf
        )));
    }
    header_ref.kdf_params.validate()?;

    let salt = decode_fixed::<SALT_LEN>(&header_ref.salt_b64, "salt")?;
    let nonce = decode_fixed::<NONCE_LEN>(&header_ref.nonce_b64, "nonce")?;

    let key = derive_key(passphrase, &salt, header_ref.kdf_params)?;
    let key_ref: &[u8; KEY_LEN] = &key;
    let DecodedContainer {
        header,
        prefix,
        ciphertext,
    } = decoded;
    let plaintext = open(key_ref, &nonce, prefix.as_slice(), &ciphertext)?;
    // The ciphertext and the prefix are no longer needed once the AEAD has verified them; freeing
    // them before parsing keeps peak memory near two copies of the payload.
    drop(ciphertext);
    drop(prefix);
    let (manifest, blobs) = parse_plaintext(plaintext.as_slice())?;
    drop(plaintext);

    let canonical = canonical_manifest_bytes(&manifest)?;
    let actual_digest = sha256_hex(&canonical);
    if actual_digest != header.manifest_sha256 {
        return Err(BackupError::IntegrityMismatch {
            path: "<manifest>".to_string(),
            expected: header.manifest_sha256.clone(),
            actual: actual_digest,
        });
    }

    let actual_count = u32::try_from(manifest.files.len()).unwrap_or(u32::MAX);
    if actual_count != header.file_count {
        return Err(BackupError::IntegrityMismatch {
            path: "<file count>".to_string(),
            expected: header.file_count.to_string(),
            actual: actual_count.to_string(),
        });
    }

    if blobs.len() != manifest.files.len() {
        return Err(BackupError::Malformed(format!(
            "manifest lists {} files but the payload holds {}",
            manifest.files.len(),
            blobs.len()
        )));
    }

    let mut actual_total: u64 = 0;
    for blob in &blobs {
        actual_total =
            actual_total.saturating_add(u64::try_from(blob.len()).unwrap_or(u64::MAX));
    }
    if actual_total != header.total_plaintext_bytes {
        return Err(BackupError::IntegrityMismatch {
            path: "<total plaintext size>".to_string(),
            expected: header.total_plaintext_bytes.to_string(),
            actual: actual_total.to_string(),
        });
    }

    let mut files: Vec<(ManifestFile, Vec<u8>)> = Vec::with_capacity(manifest.files.len());
    for (entry, blob) in manifest.files.iter().zip(blobs) {
        let actual_size = u64::try_from(blob.len()).unwrap_or(u64::MAX);
        if actual_size != entry.size {
            return Err(BackupError::IntegrityMismatch {
                path: entry.path.clone(),
                expected: format!("size {}", entry.size),
                actual: format!("size {actual_size}"),
            });
        }
        let digest = sha256_hex(blob.as_slice());
        if digest != entry.sha256 {
            return Err(BackupError::IntegrityMismatch {
                path: entry.path.clone(),
                expected: format!("sha256 {}", entry.sha256),
                actual: format!("sha256 {digest}"),
            });
        }
        // The verified blob is moved, not copied: only the small manifest entry is cloned.
        files.push((entry.clone(), blob));
    }

    Ok(OpenedArchive {
        header,
        manifest,
        files,
    })
}

/// Writes every verified file of `opened` into `dest` and returns the written relative paths
/// sorted.
///
/// Creates `dest` with mode 0700 if it is missing. For each file the relative path is re-validated,
/// joined safely, checked for symlink components, its parent directories are created with mode
/// 0700, and the file is created with `create_new(true)` and mode 0600, written in full and
/// `fsync`ed. Nothing is ever written outside `dest`.
pub fn extract(opened: &OpenedArchive, dest: &Path) -> BackupResult<Vec<String>> {
    reject_symlink_path(dest)?;
    ensure_private_dir(dest)?;
    check_file_count(opened.files.len())?;

    let mut written: Vec<String> = Vec::with_capacity(opened.files.len());
    for (entry, bytes) in &opened.files {
        let rel = validate_relative_path(&entry.path)?;
        let full = safe_join(dest, &rel)?;
        reject_symlink_components(dest, &rel)?;
        if let Some(parent) = full.parent() {
            ensure_private_dir(parent)?;
        }
        check_file_size(&rel, u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;

        let mut file = create_new_private_file(&full)?;
        file.write_all(bytes).map_err(|err| io_error(&full, err))?;
        file.sync_all().map_err(|err| io_error(&full, err))?;
        written.push(rel);
    }

    written.sort();
    Ok(written)
}

/// Wraps an I/O failure together with the host path it happened on.
fn io_error(path: &Path, source: std::io::Error) -> BackupError {
    BackupError::io(path.display().to_string(), source)
}

/// Number of path segments in a validated relative path.
fn segment_count(rel: &str) -> usize {
    rel.split('/').count()
}

/// Walks `abs` (the directory at relative path `rel`) with an explicit stack, collecting regular
/// files only.
///
/// Every entry is inspected with `symlink_metadata`, so a symlink is rejected instead of followed,
/// and every discovered relative path is re-validated, so depth, length and character guards hold
/// for names this adapter did not choose.
fn walk_directory(abs: &Path, rel: &str, collector: &mut Collector) -> BackupResult<()> {
    let mut stack: Vec<(PathBuf, String, usize)> =
        vec![(abs.to_path_buf(), rel.to_string(), segment_count(rel))];

    while let Some((dir_abs, dir_rel, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return Err(BackupError::UnsafePath {
                path: dir_rel,
                reason: format!("path depth exceeds the maximum of {MAX_DEPTH} segments"),
            });
        }

        let reader = fs::read_dir(&dir_abs).map_err(|err| io_error(&dir_abs, err))?;
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry in reader {
            let entry = entry.map_err(|err| io_error(&dir_abs, err))?;
            let name = entry.file_name().into_string().map_err(|_| BackupError::UnsafePath {
                path: dir_rel.clone(),
                reason: "file name is not valid UTF-8".to_string(),
            })?;
            children.push((name, entry.path()));
        }
        // Sorted traversal keeps even the first failure deterministic.
        children.sort_by(|left, right| left.0.cmp(&right.0));

        for (name, child_abs) in children {
            let child_rel = format!("{dir_rel}/{name}");
            let meta = fs::symlink_metadata(&child_abs).map_err(|err| io_error(&child_abs, err))?;
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                return Err(BackupError::Symlink(child_rel));
            }
            if file_type.is_dir() {
                validate_relative_path(&child_rel)?;
                stack.push((child_abs, child_rel, depth.saturating_add(1)));
            } else if file_type.is_file() {
                validate_relative_path(&child_rel)?;
                collect_regular_file(&child_abs, &child_rel, collector)?;
            } else {
                return Err(BackupError::UnsafePath {
                    path: child_rel,
                    reason: "only regular files and directories can be archived".to_string(),
                });
            }
        }
    }

    Ok(())
}

/// Reads one regular file into `collector` under its validated relative path.
///
/// A file whose name ends with `.db` is handed to [`collect_db_group`] instead, so it is archived
/// together with its SQLite sidecars under a read-stability check.
///
/// The per-file size cap and the running archive-size cap are both enforced from the metadata
/// *before* any byte is read, and again from the bytes actually read, so neither a huge file nor a
/// file that grows while it is being read can make this adapter allocate without bound.
fn collect_regular_file(abs: &Path, rel: &str, collector: &mut Collector) -> BackupResult<()> {
    if collector.contains(rel) {
        // Overlapping requests name the same file; it is read once so the result stays
        // deterministic and the count cap counts distinct files.
        return Ok(());
    }
    if rel.ends_with(DB_SUFFIX) {
        return collect_db_group(abs, rel, collector);
    }

    let meta = fs::symlink_metadata(abs).map_err(|err| io_error(abs, err))?;
    if meta.file_type().is_symlink() {
        return Err(BackupError::Symlink(rel.to_string()));
    }
    if !meta.file_type().is_file() {
        return Err(BackupError::UnsafePath {
            path: rel.to_string(),
            reason: "only regular files and directories can be archived".to_string(),
        });
    }
    check_file_size(rel, meta.len())?;
    collector.check_count_for(&[rel])?;
    collector.check_budget(rel, meta.len())?;

    let bytes = read_regular_file(abs, rel)?;
    collector.insert(rel, bytes)
}

/// Reads the bytes of one regular file, refusing anything that is not the file that was inspected.
///
/// `symlink_metadata` does not follow links but `File::open` does, and safe Rust offers no
/// `O_NOFOLLOW`, so the two calls are separate syscalls. The opened handle is therefore compared
/// against the metadata that was just inspected: on unix the `(dev, ino)` pair must match, and on
/// other platforms the file type and length must match. A mismatch means the path was swapped
/// between the two calls and is rejected with [`BackupError::Symlink`].
///
/// The residual window is documented in the module documentation: a swap to a symlink pointing at
/// the very same file is indistinguishable (and harmless, because the bytes are identical), and a
/// swap to a FIFO can still block `File::open`.
fn read_regular_file(abs: &Path, rel: &str) -> BackupResult<Vec<u8>> {
    let before = fs::symlink_metadata(abs).map_err(|err| io_error(abs, err))?;
    if before.file_type().is_symlink() {
        return Err(BackupError::Symlink(rel.to_string()));
    }
    if !before.file_type().is_file() {
        return Err(BackupError::UnsafePath {
            path: rel.to_string(),
            reason: "only regular files and directories can be archived".to_string(),
        });
    }
    check_file_size(rel, before.len())?;

    let file = File::open(abs).map_err(|err| io_error(abs, err))?;
    let opened = file.metadata().map_err(|err| io_error(abs, err))?;
    if !opened.file_type().is_file() {
        return Err(BackupError::UnsafePath {
            path: rel.to_string(),
            reason: "opened path is not a regular file".to_string(),
        });
    }
    if !same_file(&before, &opened) {
        return Err(BackupError::Symlink(rel.to_string()));
    }
    check_file_size(rel, opened.len())?;

    // One byte over the cap is enough to prove the cap was exceeded, so a file that grows while
    // it is being read cannot make this adapter allocate without bound.
    let mut bytes: Vec<u8> = Vec::new();
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| io_error(abs, err))?;
    check_file_size(rel, u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;

    Ok(bytes)
}

/// Returns `true` when the opened handle describes the same file as the metadata that was
/// inspected just before opening it.
///
/// On unix this compares the device and inode numbers, which is what identifies a file
/// independently of the path used to reach it. Other platforms expose no such pair through safe
/// Rust, so the file type and length are compared instead, which is weaker but still refuses the
/// common swap to a symlink pointing at a different file.
fn same_file(before: &fs::Metadata, opened: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        before.dev() == opened.dev() && before.ino() == opened.ino()
    }
    #[cfg(not(unix))]
    {
        before.file_type().is_file() == opened.file_type().is_file() && before.len() == opened.len()
    }
}

/// One member of a `.db` group: its validated relative path and its host path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GroupMember {
    /// Validated relative path inside the archive.
    rel: String,
    /// Host path the bytes are read from.
    abs: PathBuf,
}

/// Length and modification time of a file, used to detect a change across a read.
type Stamp = (u64, SystemTime);

/// Lists the `.db` file at `abs`/`rel` together with every SQLite sidecar that exists next to it.
///
/// The sidecars are ordinary validated relative paths, so they are subject to exactly the same
/// guards as any other entry (no symlinks, depth/length/count/size caps). A sidecar that does not
/// exist is simply absent from the group.
fn db_group_members(abs: &Path, rel: &str) -> BackupResult<Vec<GroupMember>> {
    let mut members = vec![GroupMember {
        rel: rel.to_string(),
        abs: abs.to_path_buf(),
    }];
    let Some(name) = abs.file_name().and_then(|name| name.to_str()) else {
        return Ok(members);
    };
    for suffix in DB_SIDECAR_SUFFIXES {
        let sidecar_name = format!("{name}{suffix}");
        let sidecar_abs = abs.with_file_name(&sidecar_name);
        match fs::symlink_metadata(&sidecar_abs) {
            Ok(_) => {
                let sidecar_rel = match rel.rsplit_once('/') {
                    Some((parent, _)) => format!("{parent}/{sidecar_name}"),
                    None => sidecar_name,
                };
                let validated = validate_relative_path(&sidecar_rel)?;
                members.push(GroupMember {
                    rel: validated,
                    abs: sidecar_abs,
                });
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(io_error(&sidecar_abs, err)),
        }
    }
    Ok(members)
}

/// Captures the length and modification time of every member of a group.
///
/// Returns `None` when a member has disappeared since the group was listed, which counts as a
/// change rather than as an error.
fn group_stamps(members: &[GroupMember]) -> BackupResult<Option<Vec<Stamp>>> {
    let mut stamps: Vec<Stamp> = Vec::with_capacity(members.len());
    for member in members {
        let meta = match fs::symlink_metadata(&member.abs) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_error(&member.abs, err)),
        };
        let modified = meta.modified().map_err(|err| io_error(&member.abs, err))?;
        stamps.push((meta.len(), modified));
    }
    Ok(Some(stamps))
}

/// Reads a `.db` file and its SQLite sidecars as one group under a read-stability check.
///
/// The length and modification time of every member are captured immediately before the group is
/// read and again immediately after, and the member list itself is re-derived afterwards so a
/// sidecar that appeared or vanished during the read also counts as a change. If anything changed
/// the whole group is read again, at most [`DB_STABILITY_ATTEMPTS`] times; if it still will not
/// hold still, the call fails closed with [`BackupError::Rejected`] rather than archiving a
/// database that changed underneath it.
///
/// This detects a database being written while it is archived. It does not make an un-checkpointed
/// database consistent; see the module documentation.
fn collect_db_group(abs: &Path, rel: &str, collector: &mut Collector) -> BackupResult<()> {
    let mut attempt: u32 = 0;
    loop {
        attempt = attempt.saturating_add(1);

        let members = db_group_members(abs, rel)?;
        let before = group_stamps(&members)?;
        let Some(before) = before else {
            // A member vanished between listing and stamping; treat it as an unstable group.
            if attempt >= DB_STABILITY_ATTEMPTS {
                return Err(unstable_database(rel));
            }
            continue;
        };

        let budget: Vec<(String, u64)> = members
            .iter()
            .zip(before.iter())
            .map(|(member, (len, _))| (member.rel.clone(), *len))
            .collect();
        let rels: Vec<&str> = members.iter().map(|member| member.rel.as_str()).collect();
        collector.check_count_for(&rels)?;
        collector.check_group_budget(&budget)?;

        let mut read: Vec<(String, Vec<u8>)> = Vec::with_capacity(members.len());
        for member in &members {
            let bytes = read_regular_file(&member.abs, &member.rel)?;
            #[cfg(test)]
            inject_db_mutation(&member.abs);
            read.push((member.rel.clone(), bytes));
        }

        let after_members = db_group_members(abs, rel)?;
        let after = group_stamps(&after_members)?;
        let stable = after_members.len() == members.len()
            && after_members
                .iter()
                .zip(members.iter())
                .all(|(left, right)| left.rel == right.rel)
            && after.as_ref() == Some(&before);

        if stable {
            for (member_rel, bytes) in read {
                collector.insert(&member_rel, bytes)?;
            }
            return Ok(());
        }

        if attempt >= DB_STABILITY_ATTEMPTS {
            return Err(unstable_database(rel));
        }
    }
}

/// The fail-closed error for a `.db` group that kept changing while it was being archived.
fn unstable_database(rel: &str) -> BackupError {
    BackupError::Rejected(format!(
        "database '{rel}' changed while it was being archived; checkpoint or quiesce it and retry"
    ))
}

/// Test-only fault injection: appends a byte to the registered path so a read-stability check sees
/// a change across the read.
///
/// The target is a path held in thread-local state, so a test can never disturb another test
/// running in parallel (each test runs on its own thread and collection is synchronous).
#[cfg(test)]
fn inject_db_mutation(abs: &Path) {
    DB_MUTATION_TARGET.with(|target| {
        if target.borrow().as_deref() != Some(abs) {
            return;
        }
        if let Ok(mut file) = OpenOptions::new().append(true).open(abs) {
            let _ = file.write_all(b"!");
        }
    });
}

// The path `inject_db_mutation` mutates during a read on this thread, if any. A doc comment
// cannot be attached to a macro invocation, so this is a plain comment.
#[cfg(test)]
thread_local! {
    static DB_MUTATION_TARGET: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Decodes a base64 field that must decode to exactly `N` bytes.
fn decode_fixed<const N: usize>(b64: &str, what: &str) -> BackupResult<[u8; N]> {
    let raw = BASE64
        .decode(b64)
        .map_err(|_| BackupError::Malformed(format!("{what} is not valid base64")))?;
    let len = raw.len();
    <[u8; N]>::try_from(raw.as_slice()).map_err(|_| {
        BackupError::Malformed(format!("{what} must be {N} bytes, found {len}"))
    })
}

/// Creates `path` and every missing ancestor as a private directory with mode 0700.
///
/// An existing component that is a symlink or not a directory is refused, so nothing is written
/// through a link.
fn ensure_private_dir(path: &Path) -> BackupResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BackupError::Symlink(path.display().to_string()));
            }
            if !meta.is_dir() {
                return Err(BackupError::UnsafePath {
                    path: path.display().to_string(),
                    reason: "expected a directory".to_string(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    ensure_private_dir(parent)?;
                }
            }
            create_private_dir(path)
        }
        Err(err) => Err(io_error(path, err)),
    }
}

/// Creates one directory with mode 0700, never recursively.
fn create_private_dir(path: &Path) -> BackupResult<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|err| io_error(path, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // The mode passed to the builder is masked by the umask; set it explicitly so the
        // directory is exactly 0700.
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|err| io_error(path, err))?;
    }
    Ok(())
}

/// Creates a new file with mode 0600, refusing to overwrite anything that already exists.
fn create_new_private_file(path: &Path) -> BackupResult<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|err| io_error(path, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| io_error(path, err))?;
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary directory that removes itself when the test ends.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "totem-backup-test-{tag}-{}",
                uuid::Uuid::now_v7()
            ));
            fs::create_dir_all(&path).expect("create temporary directory");
            // Canonicalise so a platform that routes its temporary directory through a symlink
            // (macOS `/var`) does not make the symlink guards reject the fixture root.
            let path = fs::canonicalize(&path).expect("canonicalise temporary directory");
            Self { path }
        }

        /// A temporary directory with a short name, for fixtures that need a short path.
        fn new_short(tag: &str) -> Self {
            let unique = uuid::Uuid::now_v7().simple().to_string();
            let short: String = unique.chars().take(8).collect();
            let path = std::env::temp_dir().join(format!("tb-{tag}-{short}"));
            fs::create_dir_all(&path).expect("create temporary directory");
            let path = fs::canonicalize(&path).expect("canonicalise temporary directory");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(root: &Path, rel: &str, contents: &[u8]) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent directory");
        }
        fs::write(full, contents).expect("write fixture file");
    }

    fn requested(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| (*p).to_string()).collect()
    }

    fn fast_options() -> CreateOptions {
        // Archive creation is held to the production KDF floor, so the fixtures use the default
        // (OWASP baseline) parameters. `KdfParams::fast_for_tests()` is only usable for key
        // derivation and decryption tests.
        CreateOptions {
            label: Some("test archive".to_string()),
            kdf: KdfParams::default(),
            created_at: DateTime::<Utc>::from_timestamp(0, 0).expect("epoch timestamp"),
        }
    }

    /// Registers `path` for [`inject_db_mutation`] on this thread for as long as the guard lives.
    struct MutationGuard {
        path: PathBuf,
    }

    impl MutationGuard {
        fn new(path: PathBuf) -> Self {
            DB_MUTATION_TARGET.with(|target| {
                *target.borrow_mut() = Some(path.clone());
            });
            Self { path }
        }
    }

    impl Drop for MutationGuard {
        fn drop(&mut self) {
            DB_MUTATION_TARGET.with(|target| {
                let mut slot = target.borrow_mut();
                if slot.as_deref() == Some(self.path.as_path()) {
                    *slot = None;
                }
            });
        }
    }

    const PASSPHRASE: &[u8] = b"correct horse battery staple";

    #[test]
    fn collects_files_and_directories_in_sorted_order() {
        let dir = TempDir::new("collect");
        write_file(dir.path(), "state.db", b"state");
        write_file(dir.path(), "config/b.json", b"b");
        write_file(dir.path(), "config/a.json", b"a");
        write_file(dir.path(), "config/nested/deep/c.json", b"c");

        let collected = collect_sources(dir.path(), &requested(&["state.db", "config"]))
            .expect("collect sources");

        let paths: Vec<&str> = collected.files.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "config/a.json",
                "config/b.json",
                "config/nested/deep/c.json",
                "state.db"
            ]
        );
        let contents: Vec<&[u8]> = collected.files.iter().map(|(_, b)| b.as_slice()).collect();
        assert_eq!(
            contents,
            vec![
                b"a".as_slice(),
                b"b".as_slice(),
                b"c".as_slice(),
                b"state".as_slice()
            ]
        );
        assert!(collected.skipped.is_empty());
    }

    #[test]
    fn missing_top_level_entry_is_skipped() {
        let dir = TempDir::new("skip");
        write_file(dir.path(), "state.db", b"state");

        let collected = collect_sources(
            dir.path(),
            &requested(&["vault.bin", "state.db", "recorder.db"]),
        )
        .expect("collect sources");

        assert_eq!(collected.files.len(), 1);
        assert_eq!(collected.skipped, vec!["recorder.db", "vault.bin"]);
    }

    #[test]
    fn empty_directory_contributes_no_files() {
        let dir = TempDir::new("empty-dir");
        fs::create_dir_all(dir.path().join("config")).expect("create directory");

        let collected =
            collect_sources(dir.path(), &requested(&["config"])).expect("collect sources");

        assert!(collected.files.is_empty());
        assert!(collected.skipped.is_empty());
    }

    #[test]
    fn overlapping_requests_collect_each_file_once() {
        let dir = TempDir::new("overlap");
        write_file(dir.path(), "config/a.json", b"a");

        let collected = collect_sources(dir.path(), &requested(&["config", "config/a.json"]))
            .expect("collect sources");

        assert_eq!(collected.files.len(), 1);
        assert_eq!(collected.files[0].0, "config/a.json");
    }

    #[test]
    fn unsafe_requested_path_is_rejected() {
        let dir = TempDir::new("unsafe");
        write_file(dir.path(), "state.db", b"state");

        for bad in ["../escape", "/absolute", "config/../../etc", "a\\b"] {
            let err = collect_sources(dir.path(), &requested(&[bad])).expect_err("must reject");
            assert_eq!(err.code(), "unsafe_path", "for {bad}");
        }
    }

    #[test]
    fn path_longer_than_the_cap_is_rejected() {
        let dir = TempDir::new("long-path");
        let segment = "x".repeat(64);
        let long = vec![segment; 20].join("/");

        let err = collect_sources(dir.path(), &requested(&[&long])).expect_err("must reject");
        assert!(matches!(
            err,
            BackupError::UnsafePath { .. } | BackupError::TooLarge(_)
        ));
    }

    #[test]
    fn depth_beyond_the_cap_is_rejected() {
        let dir = TempDir::new("deep");
        let mut rel = String::from("d");
        for _ in 0..(MAX_DEPTH + 2) {
            rel.push_str("/d");
        }
        write_file(dir.path(), &format!("{rel}/leaf"), b"leaf");

        let err = collect_sources(dir.path(), &requested(&[&rel])).expect_err("must reject");
        assert!(matches!(
            err,
            BackupError::UnsafePath { .. } | BackupError::TooLarge(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_at_top_level_is_rejected() {
        let dir = TempDir::new("symlink-top");
        write_file(dir.path(), "state.db", b"state");
        std::os::unix::fs::symlink(dir.path().join("state.db"), dir.path().join("link"))
            .expect("create symlink");

        let err = collect_sources(dir.path(), &requested(&["link"])).expect_err("must reject");
        assert_eq!(err.code(), "symlink_rejected");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_a_directory_is_rejected() {
        let dir = TempDir::new("symlink-nested");
        write_file(dir.path(), "config/a.json", b"a");
        std::os::unix::fs::symlink(dir.path().join("config/a.json"), dir.path().join("config/b"))
            .expect("create symlink");

        let err = collect_sources(dir.path(), &requested(&["config"])).expect_err("must reject");
        assert_eq!(err.code(), "symlink_rejected");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directory_inside_a_tree_is_rejected() {
        let dir = TempDir::new("symlink-dir");
        write_file(dir.path(), "elsewhere/a.json", b"a");
        fs::create_dir_all(dir.path().join("config")).expect("create directory");
        std::os::unix::fs::symlink(
            dir.path().join("elsewhere"),
            dir.path().join("config/linked"),
        )
        .expect("create symlink");

        let err = collect_sources(dir.path(), &requested(&["config"])).expect_err("must reject");
        assert_eq!(err.code(), "symlink_rejected");
    }

    #[cfg(unix)]
    #[test]
    fn non_regular_file_is_rejected() {
        let dir = TempDir::new_short("sock");
        let _listener = std::os::unix::net::UnixListener::bind(dir.path().join("sock"))
            .expect("bind unix socket");

        let err = collect_sources(dir.path(), &requested(&["sock"])).expect_err("must reject");
        assert_eq!(err.code(), "unsafe_path");
    }

    #[test]
    fn create_and_open_round_trip() {
        let dir = TempDir::new("round-trip");
        write_file(dir.path(), "state.db", b"state bytes");
        write_file(dir.path(), "vault.bin", b"vault bytes");
        write_file(dir.path(), "config/a.json", b"{\"a\":1}");

        let created = create_archive(
            dir.path(),
            &requested(&["state.db", "vault.bin", "config", "recorder.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");

        assert_eq!(
            created.included,
            vec!["config/a.json", "state.db", "vault.bin"]
        );
        assert_eq!(created.skipped, vec!["recorder.db"]);
        assert_eq!(created.header.format_version, FORMAT_VERSION);
        assert_eq!(created.header.kdf, "argon2id");
        assert_eq!(created.header.file_count, 3);
        assert_eq!(created.header.total_plaintext_bytes, 11 + 11 + 7);
        assert_eq!(created.header.label.as_deref(), Some("test archive"));

        let opened = open_archive(&created.bytes, PASSPHRASE).expect("open archive");
        assert_eq!(opened.file_paths(), created.included);
        assert_eq!(opened.total_bytes(), created.header.total_plaintext_bytes);
        assert_eq!(opened.header, created.header);
        assert_eq!(opened.manifest.files.len(), 3);
        assert_eq!(opened.files[0].1, b"{\"a\":1}");
    }

    #[test]
    fn two_archives_of_the_same_tree_differ() {
        let dir = TempDir::new("fresh-nonce");
        write_file(dir.path(), "state.db", b"state");

        let first = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create first archive");
        let second = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create second archive");

        assert_ne!(first.header.salt_b64, second.header.salt_b64);
        assert_ne!(first.header.nonce_b64, second.header.nonce_b64);
        assert_ne!(first.bytes, second.bytes);
    }

    #[test]
    fn wrong_passphrase_fails_authentication() {
        let dir = TempDir::new("wrong-passphrase");
        write_file(dir.path(), "state.db", b"state");

        let created = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");

        let err = open_archive(&created.bytes, b"another sufficiently long passphrase")
            .expect_err("must fail");
        assert_eq!(err.code(), "auth_failed");
    }

    #[test]
    fn weak_passphrase_is_rejected_before_any_work() {
        let dir = TempDir::new("weak");
        write_file(dir.path(), "state.db", b"state");

        let err = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            b"short",
            &fast_options(),
        )
        .expect_err("must reject");
        assert_eq!(err.code(), "weak_passphrase");
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let dir = TempDir::new("tamper-ciphertext");
        write_file(dir.path(), "state.db", b"state");

        let created = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");

        let mut tampered = created.bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;

        let err = open_archive(&tampered, PASSPHRASE).expect_err("must fail");
        assert_eq!(err.code(), "auth_failed");
    }

    #[test]
    fn tampered_header_fails_closed() {
        let dir = TempDir::new("tamper-header");
        write_file(dir.path(), "state.db", b"state");

        let created = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");

        // The header JSON starts after MAGIC(8) || version(4) || header_len(4).
        let mut tampered = created.bytes.clone();
        tampered[20] ^= 0x01;

        let err = open_archive(&tampered, PASSPHRASE).expect_err("must fail");
        assert!(
            matches!(
                err,
                BackupError::AuthFailed | BackupError::Malformed(_) | BackupError::Serde(_)
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn truncated_container_is_malformed() {
        let dir = TempDir::new("truncated");
        write_file(dir.path(), "state.db", b"state");

        let created = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");

        let err = open_archive(&created.bytes[..created.bytes.len() / 2], PASSPHRASE)
            .expect_err("must fail");
        assert!(matches!(
            err,
            BackupError::Malformed(_) | BackupError::AuthFailed | BackupError::Serde(_)
        ));
    }

    #[test]
    fn garbage_bytes_are_rejected() {
        let err = open_archive(b"not an archive at all", PASSPHRASE).expect_err("must fail");
        assert!(matches!(
            err,
            BackupError::Malformed(_) | BackupError::UnsupportedVersion(_) | BackupError::Serde(_)
        ));
    }

    #[test]
    fn extract_writes_every_verified_file() {
        let dir = TempDir::new("extract");
        write_file(dir.path(), "state.db", b"state bytes");
        write_file(dir.path(), "config/nested/a.json", b"{\"a\":1}");

        let created = create_archive(
            dir.path(),
            &requested(&["state.db", "config"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");
        let opened = open_archive(&created.bytes, PASSPHRASE).expect("open archive");

        let dest = dir.path().join("restored");
        let written = extract(&opened, &dest).expect("extract");

        assert_eq!(written, vec!["config/nested/a.json", "state.db"]);
        assert_eq!(
            fs::read(dest.join("state.db")).expect("read restored file"),
            b"state bytes"
        );
        assert_eq!(
            fs::read(dest.join("config/nested/a.json")).expect("read restored file"),
            b"{\"a\":1}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_uses_private_modes() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new("modes");
        write_file(dir.path(), "config/a.json", b"a");

        let created = create_archive(
            dir.path(),
            &requested(&["config"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");
        let opened = open_archive(&created.bytes, PASSPHRASE).expect("open archive");

        let dest = dir.path().join("restored");
        extract(&opened, &dest).expect("extract");

        let dir_mode = fs::metadata(dest.join("config"))
            .expect("stat directory")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(dest.join("config/a.json"))
            .expect("stat file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    #[test]
    fn extract_rejects_a_traversal_path() {
        let dir = TempDir::new("extract-traversal");
        let opened = OpenedArchive {
            header: ArchiveHeader {
                format_version: FORMAT_VERSION,
                kdf: KDF_ID.to_string(),
                kdf_params: KdfParams::fast_for_tests(),
                salt_b64: BASE64.encode([0u8; SALT_LEN]),
                nonce_b64: BASE64.encode([0u8; NONCE_LEN]),
                created_at: DateTime::<Utc>::from_timestamp(0, 0).expect("epoch timestamp"),
                label: None,
                file_count: 1,
                total_plaintext_bytes: 4,
                ciphertext_len: 0,
                manifest_sha256: String::new(),
            },
            manifest: ArchiveManifest {
                files: vec![ManifestFile {
                    path: "../escape".to_string(),
                    size: 4,
                    sha256: sha256_hex(b"evil"),
                }],
            },
            files: vec![(
                ManifestFile {
                    path: "../escape".to_string(),
                    size: 4,
                    sha256: sha256_hex(b"evil"),
                },
                b"evil".to_vec(),
            )],
        };

        let dest = dir.path().join("restored");
        let err = extract(&opened, &dest).expect_err("must reject");
        assert_eq!(err.code(), "unsafe_path");
        assert!(!dir.path().join("escape").exists());
    }

    #[test]
    fn extract_refuses_to_overwrite_an_existing_file() {
        let dir = TempDir::new("extract-overwrite");
        write_file(dir.path(), "state.db", b"state");

        let created = create_archive(
            dir.path(),
            &requested(&["state.db"]),
            PASSPHRASE,
            &fast_options(),
        )
        .expect("create archive");
        let opened = open_archive(&created.bytes, PASSPHRASE).expect("open archive");

        let dest = dir.path().join("restored");
        write_file(&dest, "state.db", b"existing");

        let err = extract(&opened, &dest).expect_err("must refuse");
        assert_eq!(err.code(), "io_error");
        assert_eq!(
            fs::read(dest.join("state.db")).expect("read untouched file"),
            b"existing"
        );
    }

    #[test]
    fn totals_and_paths_of_a_hand_built_archive() {
        let entry = ManifestFile {
            path: "config/a.json".to_string(),
            size: 3,
            sha256: sha256_hex(b"abc"),
        };
        let opened = OpenedArchive {
            header: ArchiveHeader {
                format_version: FORMAT_VERSION,
                kdf: KDF_ID.to_string(),
                kdf_params: KdfParams::fast_for_tests(),
                salt_b64: BASE64.encode([0u8; SALT_LEN]),
                nonce_b64: BASE64.encode([0u8; NONCE_LEN]),
                created_at: DateTime::<Utc>::from_timestamp(0, 0).expect("epoch timestamp"),
                label: None,
                file_count: 1,
                total_plaintext_bytes: 3,
                ciphertext_len: 0,
                manifest_sha256: String::new(),
            },
            manifest: ArchiveManifest {
                files: vec![entry.clone()],
            },
            files: vec![(entry, b"abc".to_vec())],
        };

        assert_eq!(opened.total_bytes(), 3);
        assert_eq!(opened.file_paths(), vec!["config/a.json"]);
    }

    #[test]
    fn create_options_default_has_no_label() {
        let opts = CreateOptions::default();
        assert!(opts.label.is_none());
        assert_eq!(opts.kdf, KdfParams::default());
    }

    #[test]
    fn creation_rejects_the_test_kdf_profile() {
        let dir = TempDir::new("weak-kdf");
        write_file(dir.path(), "state.db", b"state");

        let opts = CreateOptions {
            kdf: KdfParams::fast_for_tests(),
            ..CreateOptions::default()
        };
        let err = create_archive(dir.path(), &requested(&["state.db"]), PASSPHRASE, &opts)
            .expect_err("the test profile must never create an archive");
        assert_eq!(err.code(), "invalid_kdf_params");
    }

    #[test]
    fn db_sidecars_are_archived_with_the_database() {
        let dir = TempDir::new("sidecars");
        write_file(dir.path(), "state.db", b"db bytes");
        write_file(dir.path(), "state.db-wal", b"wal bytes");
        write_file(dir.path(), "state.db-shm", b"shm bytes");

        let collected =
            collect_sources(dir.path(), &requested(&["state.db"])).expect("collect sources");

        let paths: Vec<&str> = collected.files.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, vec!["state.db", "state.db-shm", "state.db-wal"]);
        let contents: Vec<&[u8]> = collected.files.iter().map(|(_, b)| b.as_slice()).collect();
        assert_eq!(
            contents,
            vec![
                b"db bytes".as_slice(),
                b"shm bytes".as_slice(),
                b"wal bytes".as_slice()
            ]
        );
    }

    #[test]
    fn db_sidecars_are_archived_when_the_directory_is_walked() {
        let dir = TempDir::new("sidecars-walk");
        write_file(dir.path(), "data/state.db", b"db");
        write_file(dir.path(), "data/state.db-wal", b"wal");

        let collected = collect_sources(dir.path(), &requested(&["data"])).expect("collect");

        let paths: Vec<&str> = collected.files.iter().map(|(p, _)| p.as_str()).collect();
        // The sidecar is collected once, as part of the group, not a second time by the walk.
        assert_eq!(paths, vec!["data/state.db", "data/state.db-wal"]);
    }

    #[test]
    fn db_without_sidecars_archives_only_the_database() {
        let dir = TempDir::new("no-sidecars");
        write_file(dir.path(), "state.db", b"db bytes");

        let collected =
            collect_sources(dir.path(), &requested(&["state.db"])).expect("collect sources");

        let paths: Vec<&str> = collected.files.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, vec!["state.db"]);
    }

    #[cfg(unix)]
    #[test]
    fn db_sidecar_symlink_is_rejected() {
        let dir = TempDir::new("sidecar-link");
        write_file(dir.path(), "state.db", b"db");
        write_file(dir.path(), "elsewhere.bin", b"secret");
        std::os::unix::fs::symlink(
            dir.path().join("elsewhere.bin"),
            dir.path().join("state.db-wal"),
        )
        .expect("create symlink");

        let err = collect_sources(dir.path(), &requested(&["state.db"])).expect_err("must reject");
        assert_eq!(err.code(), "symlink_rejected");
    }

    #[test]
    fn a_database_that_changes_during_the_read_fails_closed() {
        let dir = TempDir::new("unstable");
        write_file(dir.path(), "state.db", b"db bytes");
        let db = dir.path().join("state.db");
        let _guard = MutationGuard::new(db);

        let err = collect_sources(dir.path(), &requested(&["state.db"])).expect_err("must reject");
        assert_eq!(err.code(), "request_rejected");
        assert!(
            err.to_string()
                .contains("changed while it was being archived"),
            "unexpected message: {err}"
        );
    }

    #[test]
    fn a_stable_database_is_archived_even_with_the_mutation_hook_armed_elsewhere() {
        let dir = TempDir::new("stable");
        write_file(dir.path(), "state.db", b"db bytes");
        write_file(dir.path(), "other.db", b"other");
        let _guard = MutationGuard::new(dir.path().join("other.db"));

        let collected =
            collect_sources(dir.path(), &requested(&["state.db"])).expect("collect sources");
        assert_eq!(collected.files.len(), 1);
        assert_eq!(collected.files[0].0, "state.db");
    }

    #[test]
    fn collector_refuses_to_exceed_the_archive_cap_before_reading() {
        let collector = Collector {
            total_bytes: crate::guard::MAX_ARCHIVE_BYTES.saturating_sub(1),
            ..Collector::default()
        };

        assert!(collector.check_budget("state.db", 1).is_ok());
        assert!(matches!(
            collector.check_budget("state.db", 2),
            Err(BackupError::TooLarge(_))
        ));
        assert!(matches!(
            collector.check_group_budget(&[("a.db".to_string(), 2), ("b.db".to_string(), 0)]),
            Err(BackupError::TooLarge(_))
        ));
    }

    #[test]
    fn collector_counts_each_distinct_path_once() {
        let mut collector = Collector::default();
        collector
            .insert("state.db", b"abcd".to_vec())
            .expect("first insert");
        collector
            .insert("state.db", b"ab".to_vec())
            .expect("replacing insert");
        assert_eq!(collector.total_bytes, 2);
        assert_eq!(collector.len(), 1);
        assert_eq!(collector.accounted("state.db"), 2);
        assert_eq!(collector.accounted("absent"), 0);
    }

    #[cfg(unix)]
    #[test]
    fn an_opened_handle_must_be_the_file_that_was_inspected() {
        let dir = TempDir::new("identity");
        write_file(dir.path(), "a.bin", b"a");
        write_file(dir.path(), "b.bin", b"bb");

        let inspected =
            fs::symlink_metadata(dir.path().join("a.bin")).expect("inspect the first file");
        let other = File::open(dir.path().join("b.bin")).expect("open the second file");
        let opened = other.metadata().expect("handle metadata");

        assert!(
            !same_file(&inspected, &opened),
            "two different files must not compare as the same file"
        );

        let same = File::open(dir.path().join("a.bin")).expect("open the first file");
        let same_meta = same.metadata().expect("handle metadata");
        assert!(same_file(&inspected, &same_meta));
    }
}
