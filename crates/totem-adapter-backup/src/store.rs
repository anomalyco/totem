//! On-disk backup store for `totem-adapter-backup`.
//!
//! The store is one directory holding `.totembak` files. Names are validated with an allowlist
//! before any filesystem access, archives are written atomically (temporary file in the same
//! directory, `fsync`, `rename`, `fsync` of the directory) with mode 0600, and retention pruning
//! only ever deletes files that pass [`validate_archive_name`](crate::guard::validate_archive_name)
//! and are regular files.
//!
//! # Permissions
//!
//! On unix the store directory is created with mode 0700 and every archive and temporary file is
//! created with mode 0600 (`std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt}`),
//! with an explicit `set_permissions` after creation so a permissive umask cannot widen them.
//! Directories are `fsync`ed after a rename or a prune so the directory entry survives a crash.
//! On non-unix platforms these calls do not exist: directories and files are created with the
//! platform default permissions and the directory `fsync` is skipped, which is documented here
//! rather than silently pretended.
//!
//! # Retention ordering
//!
//! [`BackupStore::list`] orders archives newest first by the timestamp embedded in the archive
//! name written by [`BackupStore::next_name`] (`YYYYMMDDTHHMMSS.mmmZ`, milliseconds included).
//! File modification times are deliberately **not** the primary key: a backwards clock step, a
//! filesystem with a coarse timestamp, or an offsite copy that touches `mtime` would otherwise
//! make retention delete the archive that was just written. A name that carries no parseable
//! timestamp (a hand-placed file) falls back to its modification time. Ties are broken by
//! modification time descending and then by name descending, so the order is total and
//! deterministic.
//!
//! # Residual risk
//!
//! An archive whose modification time cannot be represented as a UTC timestamp (a filesystem with
//! 64-bit timestamps and an extreme value) is **skipped** by [`BackupStore::list`] instead of
//! panicking. Such a file is therefore never listed, never counted towards retention and never
//! pruned: it stays on disk until an operator removes it by hand. Skipping is the safe direction
//! for a backup store, because the alternative — deleting a file this crate cannot describe —
//! could destroy the only usable archive.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{BackupError, BackupResult};
use crate::guard::{self, MAX_ARCHIVE_BYTES};

/// Prefix of every archive name produced by [`BackupStore::next_name`].
const NAME_PREFIX: &str = "totem-backup-";

/// Suffix of every archive file name, mirroring the guard's private constant.
const ARCHIVE_SUFFIX: &str = ".totembak";

/// Length in bytes of the `YYYYMMDDTHHMMSS` part of an embedded name timestamp.
const STAMP_SECONDS_BYTES: usize = 15;

/// Length in bytes of the millisecond part of an embedded name timestamp.
const STAMP_MILLIS_BYTES: usize = 3;


/// One archive in the store, as reported by [`BackupStore::list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSummary {
    /// Archive file name inside the store.
    pub name: String,
    /// Archive size in bytes.
    pub size_bytes: u64,
    /// Last modification time of the archive file in UTC.
    pub modified_at: DateTime<Utc>,
}

/// A directory of `.totembak` archives with retention.
#[allow(dead_code)]
pub struct BackupStore {
    /// Absolute path of the store directory.
    root: PathBuf,
    /// Number of newest archives retained by [`BackupStore::prune`].
    keep: usize,
}

impl BackupStore {
    /// Opens (creating if missing, with mode 0700) the store directory at `root`.
    ///
    /// Rejects `keep == 0`, because a retention of zero would delete every archive immediately
    /// after it is written.
    ///
    /// `root` is made absolute without resolving symlinks. A store directory that already exists
    /// is used as it is (its permissions are left alone), but it must be a real directory and not
    /// a symlink. Ancestors are deliberately not inspected, because system temporary directories
    /// are commonly reached through a symlink.
    pub fn new(root: impl Into<PathBuf>, keep: usize) -> BackupResult<Self> {
        if keep == 0 {
            return Err(BackupError::Rejected(
                "retention keep must be at least 1".to_owned(),
            ));
        }
        let raw = root.into();
        let root = std::path::absolute(&raw).map_err(|err| BackupError::io(display(&raw), err))?;

        match fs::symlink_metadata(&root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BackupError::Symlink(display(&root)));
                }
                if !meta.is_dir() {
                    return Err(BackupError::UnsafePath {
                        path: display(&root),
                        reason: "store root is not a directory".to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => create_private_dir(&root)?,
            Err(err) => return Err(BackupError::io(display(&root), err)),
        }

        Ok(Self { root, keep })
    }

    /// Returns the store directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the configured retention count.
    pub fn keep(&self) -> usize {
        self.keep
    }

    /// Returns a fresh archive name: `totem-backup-<YYYYMMDDTHHMMSS.mmmZ>-<8 hex>.totembak`.
    ///
    /// The timestamp comes from `now` and carries milliseconds, so archives written within the
    /// same second still order chronologically by name; the suffix comes from a fresh UUIDv7, so
    /// names never collide.
    pub fn next_name(&self, now: DateTime<Utc>) -> String {
        let stamp = format!(
            "{}.{:03}Z",
            now.format("%Y%m%dT%H%M%S"),
            now.timestamp_subsec_millis()
        );
        let id = uuid::Uuid::now_v7();
        let simple = id.simple().to_string();
        // The last four bytes of a UUIDv7 are pure randomness, so the suffix keeps names unique
        // even when several archives are created within the same millisecond.
        let suffix = simple.get(24..).unwrap_or(simple.as_str());
        format!("{NAME_PREFIX}{stamp}-{suffix}{ARCHIVE_SUFFIX}")
    }

    /// Writes `bytes` as archive `name` atomically and returns the final path.
    ///
    /// Validates `name` with the allowlist, refuses to overwrite an existing archive, enforces
    /// `guard::check_archive_size`, writes a temporary file in the same directory with mode 0600,
    /// `fsync`s it, renames it into place and `fsync`s the directory.
    ///
    /// A failed write removes the temporary file again, so no partial archive is left behind.
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> BackupResult<PathBuf> {
        let name = guard::validate_archive_name(name)?;
        guard::check_archive_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;

        let final_path = self.root.join(&name);
        match fs::symlink_metadata(&final_path) {
            Ok(meta) => {
                return Err(if meta.file_type().is_symlink() {
                    BackupError::Symlink(name)
                } else {
                    BackupError::Rejected(format!("archive already exists: {name}"))
                });
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(BackupError::io(display(&final_path), err)),
        }

        let tmp_path = self.temp_path(&name);
        if let Err(err) = write_private_file(&tmp_path, bytes) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(BackupError::io(display(&final_path), err));
        }
        fsync_dir(&self.root)?;
        Ok(final_path)
    }

    /// Lists the archives in the store, newest first.
    ///
    /// Only regular files whose names pass the allowlist are reported. Ordering is deterministic
    /// and total: first by the timestamp embedded in the archive name (parsed from names produced
    /// by [`BackupStore::next_name`], falling back to the modification time for a name that does
    /// not parse), then by modification time descending, then by name descending. A file whose
    /// modification time cannot be represented as a UTC timestamp is skipped rather than
    /// panicking.
    pub fn list(&self) -> BackupResult<Vec<ArchiveSummary>> {
        let entries =
            fs::read_dir(&self.root).map_err(|err| BackupError::io(display(&self.root), err))?;
        let mut out: Vec<ArchiveSummary> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| BackupError::io(display(&self.root), err))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if guard::validate_archive_name(&name).is_err() {
                continue;
            }
            let path = entry.path();
            let meta =
                fs::symlink_metadata(&path).map_err(|err| BackupError::io(display(&path), err))?;
            if !meta.file_type().is_file() {
                continue;
            }
            let modified = meta
                .modified()
                .map_err(|err| BackupError::io(display(&path), err))?;
            let Some(modified_at) = system_time_to_utc(modified) else {
                // An mtime outside the representable range is skipped, never panicked on: a
                // hostile or corrupt timestamp must not take the whole adapter down.
                continue;
            };
            out.push(ArchiveSummary {
                name,
                size_bytes: meta.len(),
                modified_at,
            });
        }
        out.sort_by(|a, b| {
            let a_key = name_timestamp(&a.name).unwrap_or(a.modified_at);
            let b_key = name_timestamp(&b.name).unwrap_or(b.modified_at);
            b_key
                .cmp(&a_key)
                .then_with(|| b.modified_at.cmp(&a.modified_at))
                .then_with(|| b.name.cmp(&a.name))
        });
        Ok(out)
    }

    /// Resolves `name` to an existing archive path inside the store.
    ///
    /// Validates `name`, then requires the entry to exist, to be a regular file and not to be a
    /// symlink. Returns [`crate::error::BackupError::NotFound`] when it is not there.
    pub fn resolve(&self, name: &str) -> BackupResult<PathBuf> {
        let name = guard::validate_archive_name(name)?;
        let path = self.root.join(&name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(BackupError::NotFound(name));
            }
            Err(err) => return Err(BackupError::io(display(&path), err)),
        };
        if meta.file_type().is_symlink() {
            return Err(BackupError::Symlink(name));
        }
        if !meta.file_type().is_file() {
            return Err(BackupError::UnsafePath {
                path: name,
                reason: "not a regular file".to_owned(),
            });
        }
        Ok(path)
    }

    /// Reads archive `name` into memory after resolving it and enforcing the archive size cap.
    ///
    /// The file is opened once and everything is checked on the open handle: it must still be a
    /// regular file, it must still be the same inode that was inspected before opening (so a path
    /// swapped for a symlink between the check and the open is rejected), and both the size
    /// reported by the handle and the number of bytes actually read must stay within
    /// [`MAX_ARCHIVE_BYTES`].
    pub fn read(&self, name: &str) -> BackupResult<Vec<u8>> {
        let path = self.resolve(name)?;
        let before =
            fs::symlink_metadata(&path).map_err(|err| BackupError::io(display(&path), err))?;
        let mut file = File::open(&path).map_err(|err| BackupError::io(display(&path), err))?;
        let meta = file
            .metadata()
            .map_err(|err| BackupError::io(display(&path), err))?;
        if !meta.file_type().is_file() {
            return Err(BackupError::UnsafePath {
                path: name.to_owned(),
                reason: "not a regular file".to_owned(),
            });
        }
        #[cfg(unix)]
        if before.dev() != meta.dev() || before.ino() != meta.ino() {
            return Err(BackupError::Symlink(name.to_owned()));
        }
        guard::check_archive_size(meta.len())?;

        let mut buf = Vec::new();
        let limit = MAX_ARCHIVE_BYTES.saturating_add(1);
        Read::by_ref(&mut file)
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|err| BackupError::io(display(&path), err))?;
        guard::check_archive_size(u64::try_from(buf.len()).unwrap_or(u64::MAX))?;
        Ok(buf)
    }

    /// Deletes every archive beyond the newest `keep`, returning the deleted names sorted.
    ///
    /// Never deletes anything that is not a validated regular archive file, so an unrelated file
    /// dropped into the store directory is left untouched. Equivalent to
    /// [`BackupStore::prune_excluding`] with no protected name.
    pub fn prune(&self) -> BackupResult<Vec<String>> {
        self.prune_excluding(None)
    }

    /// Deletes every archive beyond the newest `keep`, never deleting `keep_name`.
    ///
    /// `keep_name` is protected regardless of where it sorts: a caller that has just written an
    /// archive passes its name here, so a backwards clock step or a touched modification time can
    /// never make retention delete the archive it is reporting as created. When the protected
    /// archive is not among the newest `keep` the store therefore holds `keep + 1` archives, which
    /// is the safe direction for a backup store.
    ///
    /// Returns the deleted names sorted. An entry that is not a validated regular archive file is
    /// never deleted, so an unrelated file dropped into the store directory is left untouched.
    pub fn prune_excluding(&self, keep_name: Option<&str>) -> BackupResult<Vec<String>> {
        let archives = self.list()?;
        let mut deleted: Vec<String> = Vec::new();
        for summary in archives.iter().skip(self.keep) {
            if Some(summary.name.as_str()) == keep_name {
                continue;
            }
            if guard::validate_archive_name(&summary.name).is_err() {
                continue;
            }
            let path = self.root.join(&summary.name);
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(BackupError::io(display(&path), err)),
            };
            if !meta.file_type().is_file() {
                continue;
            }
            fs::remove_file(&path).map_err(|err| BackupError::io(display(&path), err))?;
            deleted.push(summary.name.clone());
        }
        deleted.sort();
        if !deleted.is_empty() {
            fsync_dir(&self.root)?;
        }
        Ok(deleted)
    }

    /// Returns a temporary path in the store directory for `name`.
    ///
    /// The temporary name starts with a dot, so it can never pass
    /// [`validate_archive_name`](crate::guard::validate_archive_name) and can never be mistaken
    /// for an archive by [`BackupStore::list`] or [`BackupStore::prune`].
    fn temp_path(&self, name: &str) -> PathBuf {
        let unique = uuid::Uuid::now_v7().simple();
        self.root.join(format!(".{name}.tmp-{unique}"))
    }
}

/// Renders a path for an error message.
fn display(path: &Path) -> String {
    path.display().to_string()
}

/// Converts a file modification time into UTC without ever panicking.
///
/// Returns `None` when the value cannot be represented as a UTC timestamp (an extreme timestamp
/// on a filesystem with 64-bit times), so a caller can skip the entry instead of aborting inside
/// the blocking worker.
fn system_time_to_utc(time: SystemTime) -> Option<DateTime<Utc>> {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(delta) => {
            let secs = i64::try_from(delta.as_secs()).ok()?;
            DateTime::<Utc>::from_timestamp(secs, delta.subsec_nanos())
        }
        Err(err) => {
            // Before the epoch: step back by whole seconds and then by the sub-second remainder.
            let delta = err.duration();
            let secs = i64::try_from(delta.as_secs()).ok()?.checked_neg()?;
            let base = DateTime::<Utc>::from_timestamp(secs, 0)?;
            base.checked_sub_signed(Duration::nanoseconds(i64::from(delta.subsec_nanos())))
        }
    }
}

/// Parses the creation timestamp embedded in an archive name written by [`BackupStore::next_name`].
///
/// Accepts the current `YYYYMMDDTHHMMSS.mmmZ` form and the older `YYYYMMDDTHHMMSSZ` form.
/// Returns `None` for any other name — a hand-placed file, a foreign tool's name or a name whose
/// stamp is not a real date — so the caller can fall back to the modification time.
fn name_timestamp(name: &str) -> Option<DateTime<Utc>> {
    let middle = name
        .strip_prefix(NAME_PREFIX)?
        .strip_suffix(ARCHIVE_SUFFIX)?;
    let (stamp, _suffix) = middle.rsplit_once('-')?;
    let core = stamp.strip_suffix('Z')?;
    let (seconds, millis) = match core.split_once('.') {
        Some((head, fraction)) => {
            if fraction.len() != STAMP_MILLIS_BYTES
                || !fraction.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            (head, fraction.parse::<u32>().ok()?)
        }
        None => (core, 0u32),
    };
    if seconds.len() != STAMP_SECONDS_BYTES {
        return None;
    }
    if seconds.as_bytes().get(8) != Some(&b'T') {
        return None;
    }
    let date_part = seconds.get(..8)?;
    let time_part = seconds.get(9..)?;
    if !date_part.bytes().all(|byte| byte.is_ascii_digit())
        || !time_part.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let date = NaiveDate::parse_from_str(date_part, "%Y%m%d").ok()?;
    let time = NaiveTime::parse_from_str(time_part, "%H%M%S").ok()?;
    let nanos = millis.checked_mul(1_000_000)?;
    NaiveDateTime::new(date, time)
        .and_utc()
        .checked_add_signed(Duration::nanoseconds(i64::from(nanos)))
}

/// Creates `root` and any missing parent with mode 0700 on unix.
fn create_private_dir(root: &Path) -> BackupResult<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(root)
        .map_err(|err| BackupError::io(display(root), err))?;
    #[cfg(unix)]
    fs::set_permissions(root, fs::Permissions::from_mode(0o700))
        .map_err(|err| BackupError::io(display(root), err))?;
    Ok(())
}

/// Creates `path` exclusively with mode 0600, writes `bytes` in full and `fsync`s it.
fn write_private_file(path: &Path, bytes: &[u8]) -> BackupResult<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .map_err(|err| BackupError::io(display(path), err))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|err| BackupError::io(display(path), err))?;
    file.write_all(bytes)
        .map_err(|err| BackupError::io(display(path), err))?;
    file.sync_all()
        .map_err(|err| BackupError::io(display(path), err))?;
    Ok(())
}

/// `fsync`s a directory so a rename or an unlink inside it is durable.
///
/// Non-unix platforms do not allow opening a directory as a file, so the call is skipped there.
fn fsync_dir(dir: &Path) -> BackupResult<()> {
    #[cfg(unix)]
    {
        let handle = File::open(dir).map_err(|err| BackupError::io(display(dir), err))?;
        handle
            .sync_all()
            .map_err(|err| BackupError::io(display(dir), err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    /// Extracts the error of a result whose success type is not `Debug`.
    fn expect_err<T>(result: BackupResult<T>, what: &str) -> BackupError {
        match result {
            Ok(_) => panic!("expected an error: {what}"),
            Err(err) => err,
        }
    }

    /// A throwaway directory under the platform temporary directory.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let unique = uuid::Uuid::now_v7().simple();
            let path = std::env::temp_dir().join(format!(
                "totem-backup-store-{tag}-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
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

    fn store(root: &Path, keep: usize) -> BackupStore {
        BackupStore::new(root, keep).expect("open store")
    }

    fn set_modified(path: &Path, secs: u64) {
        let file = fs::File::options()
            .write(true)
            .open(path)
            .expect("open for mtime");
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        file.set_modified(when).expect("set mtime");
    }

    fn entries(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(root)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_str()
                    .expect("utf-8 name")
                    .to_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn new_creates_directory_with_private_mode() {
        let tmp = TempDir::new("new");
        let root = tmp.path().join("store");
        let store = BackupStore::new(&root, 3).expect("open store");
        assert_eq!(store.keep(), 3);
        assert!(store.root().is_absolute());
        assert!(root.is_dir());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&root).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn new_rejects_zero_retention() {
        let tmp = TempDir::new("zero");
        let err = expect_err(BackupStore::new(tmp.path().join("store"), 0), "keep 0");
        assert_eq!(err.code(), "request_rejected");
    }

    #[test]
    fn new_accepts_existing_directory_and_rejects_file_and_symlink() {
        let tmp = TempDir::new("existing");
        let root = tmp.path().join("store");
        fs::create_dir(&root).expect("create dir");
        let store = BackupStore::new(&root, 1).expect("open existing");
        assert_eq!(store.root(), root.as_path());

        let file = tmp.path().join("not-a-dir");
        fs::write(&file, b"x").expect("write file");
        let err = expect_err(BackupStore::new(&file, 1), "file root");
        assert_eq!(err.code(), "unsafe_path");

        #[cfg(unix)]
        {
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&root, &link).expect("symlink");
            let err = expect_err(BackupStore::new(&link, 1), "symlink root");
            assert_eq!(err.code(), "symlink_rejected");
        }
    }

    #[test]
    fn next_name_shape_and_uniqueness() {
        let tmp = TempDir::new("name");
        let store = store(tmp.path(), 2);
        let now =
            DateTime::<Utc>::from(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let first = store.next_name(now);
        let second = store.next_name(now);
        assert_ne!(first, second);
        assert!(first.starts_with("totem-backup-20231114T221320.000Z-"));
        assert!(first.ends_with(".totembak"));
        assert_eq!(first.len(), 51);
        let validated = guard::validate_archive_name(&first).expect("generated name is valid");
        assert_eq!(validated, first);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            assert!(seen.insert(store.next_name(now)));
        }
    }

    #[test]
    fn next_name_carries_milliseconds_and_parses_back() {
        let tmp = TempDir::new("name-millis");
        let store = store(tmp.path(), 2);
        let base = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("valid timestamp");
        let early = base
            .checked_add_signed(chrono::Duration::milliseconds(10))
            .expect("timestamp in range");
        let late = base
            .checked_add_signed(chrono::Duration::milliseconds(900))
            .expect("timestamp in range");
        let early_name = store.next_name(early);
        let late_name = store.next_name(late);
        assert!(early_name < late_name, "names must sort chronologically");
        assert!(early_name.contains("T221320.010Z"), "got {early_name}");
        assert!(late_name.contains("T221320.900Z"), "got {late_name}");

        let parsed = name_timestamp(&early_name).expect("the embedded timestamp parses");
        assert_eq!(parsed, early);
        // The older second-resolution spelling still parses.
        assert_eq!(
            name_timestamp("totem-backup-20231114T221320Z-deadbeef.totembak"),
            Some(base)
        );
        // Anything else does not, so the caller falls back to the modification time.
        for unparseable in [
            "totem-backup-keep.totembak",
            "totem-backup-20231114T221320.10Z-deadbeef.totembak",
            "totem-backup-20231345T999999.000Z-deadbeef.totembak",
            "totem-backup-20231114X221320.000Z-deadbeef.totembak",
            "totem-backup-20231114T221320.00aZ-deadbeef.totembak",
            "totem-backup--deadbeef.totembak",
        ] {
            assert_eq!(
                name_timestamp(unparseable),
                None,
                "name {unparseable} must not parse"
            );
        }
    }

    #[test]
    fn write_atomic_creates_private_file_and_round_trips() {
        let tmp = TempDir::new("write");
        let store = store(tmp.path(), 2);
        let name = store.next_name(Utc::now());
        let bytes = b"totembak-bytes".to_vec();
        let path = store.write_atomic(&name, &bytes).expect("write");
        assert_eq!(path, store.root().join(&name));
        assert_eq!(fs::read(&path).expect("read back"), bytes);
        assert_eq!(store.read(&name).expect("store read"), bytes);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(entries(store.root()), vec![name]);
    }

    #[test]
    fn write_atomic_refuses_overwrite_and_keeps_original() {
        let tmp = TempDir::new("overwrite");
        let store = store(tmp.path(), 2);
        let name = store.next_name(Utc::now());
        store.write_atomic(&name, b"first").expect("first write");
        let err = store
            .write_atomic(&name, b"second")
            .expect_err("overwrite must fail");
        assert_eq!(err.code(), "request_rejected");
        assert_eq!(store.read(&name).expect("read"), b"first".to_vec());
        assert_eq!(entries(store.root()), vec![name]);
    }

    #[test]
    fn write_atomic_rejects_unsafe_names() {
        let tmp = TempDir::new("unsafe");
        let store = store(tmp.path(), 2);
        for name in [
            "../evil.totembak",
            "sub/evil.totembak",
            "/abs.totembak",
            "evil.txt",
            ".hidden.totembak",
            "a..b.totembak",
            "back\\slash.totembak",
            "",
        ] {
            let err = store
                .write_atomic(name, b"payload")
                .expect_err("unsafe name must fail");
            assert_eq!(err.code(), "unsafe_path", "name {name}");
        }
        assert!(entries(store.root()).is_empty());
    }

    #[test]
    fn write_atomic_rejects_overlong_name_and_accepts_empty_payload() {
        let tmp = TempDir::new("limits");
        let store = store(tmp.path(), 2);
        let overlong = format!("{}.totembak", "a".repeat(200));
        let err = store
            .write_atomic(&overlong, b"payload")
            .expect_err("overlong name must fail");
        assert!(
            matches!(
                err,
                BackupError::TooLarge(_) | BackupError::UnsafePath { .. }
            ),
            "unexpected error: {err}"
        );

        let name = "totem-backup-empty.totembak";
        let path = store.write_atomic(name, b"").expect("empty write");
        assert_eq!(fs::metadata(&path).expect("metadata").len(), 0);
        assert!(store.read(name).expect("read").is_empty());
    }

    #[test]
    fn list_orders_newest_first_and_filters_foreign_entries() {
        let tmp = TempDir::new("list");
        let store = store(tmp.path(), 5);
        let names: Vec<String> = (0..3)
            .map(|i| {
                let name = format!("totem-backup-a{i}.totembak");
                store.write_atomic(&name, b"x").expect("write");
                name
            })
            .collect();
        for (index, name) in names.iter().enumerate() {
            let secs = 1_700_000_000u64 + index as u64;
            set_modified(&store.root().join(name), secs);
        }
        fs::write(store.root().join("notes.txt"), b"unrelated").expect("write unrelated");
        fs::create_dir(store.root().join("dir.totembak")).expect("create dir");
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            store.root().join(&names[0]),
            store.root().join("link.totembak"),
        )
        .expect("symlink");

        let listed = store.list().expect("list");
        let listed_names: Vec<&str> = listed.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            listed_names,
            vec![names[2].as_str(), names[1].as_str(), names[0].as_str()]
        );
        assert!(listed.iter().all(|s| s.size_bytes == 1));
    }

    #[test]
    fn list_ties_break_on_name_descending() {
        let tmp = TempDir::new("ties");
        let store = store(tmp.path(), 5);
        for name in ["totem-backup-a.totembak", "totem-backup-b.totembak"] {
            store.write_atomic(name, b"x").expect("write");
            set_modified(&store.root().join(name), 1_700_000_000);
        }
        let listed = store.list().expect("list");
        let listed_names: Vec<&str> = listed.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            listed_names,
            vec!["totem-backup-b.totembak", "totem-backup-a.totembak"]
        );
    }

    #[test]
    fn list_orders_by_the_name_timestamp_before_the_mtime() {
        let tmp = TempDir::new("name-order");
        let store = store(tmp.path(), 5);
        let base = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("valid timestamp");
        let older = store.next_name(base);
        let newer = store.next_name(
            base.checked_add_signed(chrono::Duration::milliseconds(500))
                .expect("timestamp in range"),
        );
        store.write_atomic(&older, b"x").expect("write older");
        store.write_atomic(&newer, b"x").expect("write newer");
        // The modification times say the opposite of the names, as they would after a backwards
        // clock step or an offsite copy that touched every mtime.
        set_modified(&store.root().join(&newer), 1_600_000_000);
        set_modified(&store.root().join(&older), 1_700_000_000);

        let listed = store.list().expect("list");
        let listed_names: Vec<&str> = listed.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(listed_names, vec![newer.as_str(), older.as_str()]);

        // A name with no parseable timestamp falls back to its modification time.
        let foreign = "totem-backup-handwritten.totembak";
        store.write_atomic(foreign, b"x").expect("write foreign");
        set_modified(&store.root().join(foreign), 1_650_000_000);
        let listed = store.list().expect("list");
        let listed_names: Vec<&str> = listed.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            listed_names,
            vec![newer.as_str(), older.as_str(), foreign]
        );
    }

    #[test]
    fn prune_excluding_never_deletes_the_named_archive() {
        let tmp = TempDir::new("prune-excluding");
        let store = store(tmp.path(), 1);
        let base = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("valid timestamp");
        let oldest = store.next_name(base);
        let middle = store.next_name(
            base.checked_add_signed(chrono::Duration::milliseconds(1))
                .expect("timestamp in range"),
        );
        // The "just written" archive has the oldest timestamp, as it would after a backwards
        // clock step: it must still survive.
        let just_written = store.next_name(
            base.checked_sub_signed(chrono::Duration::milliseconds(1))
                .expect("timestamp in range"),
        );
        for name in [&oldest, &middle, &just_written] {
            store.write_atomic(name, b"x").expect("write archive");
        }

        let deleted = store
            .prune_excluding(Some(just_written.as_str()))
            .expect("prune excluding");
        assert_eq!(deleted, vec![oldest.clone()]);
        assert!(store.root().join(just_written.as_str()).is_file());
        assert!(store.root().join(middle.as_str()).is_file());
        assert!(!store.root().join(oldest.as_str()).exists());

        // Plain prune delegates with no protected name and deletes everything beyond retention.
        let deleted = store.prune().expect("prune");
        assert_eq!(deleted, vec![just_written.clone()]);
        assert_eq!(entries(store.root()), vec![middle]);
    }

    #[test]
    fn an_unrepresentable_mtime_is_skipped_instead_of_panicking() {
        // The conversion itself must never panic, whatever the timestamp.
        let extreme = SystemTime::UNIX_EPOCH + Duration::from_secs(20_000_000_000_000);
        assert_eq!(system_time_to_utc(extreme), None);
        assert_eq!(
            system_time_to_utc(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            DateTime::<Utc>::from_timestamp(1_700_000_000, 0)
        );
        assert!(system_time_to_utc(SystemTime::UNIX_EPOCH - Duration::from_secs(1)).is_some());

        let tmp = TempDir::new("mtime");
        let store = store(tmp.path(), 5);
        let name = "totem-backup-mtime.totembak";
        store.write_atomic(name, b"x").expect("write");
        let path = store.root().join(name);
        let applied = fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(extreme))
            .is_ok();
        // Some filesystems clamp an extreme timestamp to the largest value they can store, which
        // is representable again; only assert the skip when the stored value really is not.
        let representable = fs::symlink_metadata(&path)
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(system_time_to_utc)
            .is_some();

        let listed = store.list().expect("listing an extreme mtime must not panic");
        if applied && !representable {
            assert!(
                listed.is_empty(),
                "an unrepresentable mtime is skipped, got {listed:?}"
            );
        }
    }

    #[test]
    fn resolve_reports_not_found_symlink_and_unsafe_name() {
        let tmp = TempDir::new("resolve");
        let store = store(tmp.path(), 2);
        let name = "totem-backup-resolve.totembak";
        store.write_atomic(name, b"payload").expect("write");
        assert_eq!(
            store.resolve(name).expect("resolve"),
            store.root().join(name)
        );

        let err = store
            .resolve("totem-backup-missing.totembak")
            .expect_err("missing must fail");
        assert_eq!(err.code(), "archive_not_found");

        let err = store.resolve("../escape.totembak").expect_err("unsafe");
        assert_eq!(err.code(), "unsafe_path");

        fs::create_dir(store.root().join("dir.totembak")).expect("create dir");
        let err = store.resolve("dir.totembak").expect_err("dir must fail");
        assert_eq!(err.code(), "unsafe_path");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(store.root().join(name), store.root().join("link.totembak"))
                .expect("symlink");
            let err = store
                .resolve("link.totembak")
                .expect_err("symlink must fail");
            assert_eq!(err.code(), "symlink_rejected");
            let err = store
                .read("link.totembak")
                .expect_err("symlink read must fail");
            assert_eq!(err.code(), "symlink_rejected");
        }
    }

    #[test]
    fn read_enforces_name_guard_and_returns_bytes() {
        let tmp = TempDir::new("read");
        let store = store(tmp.path(), 2);
        let name = store.next_name(Utc::now());
        let payload = vec![7u8; 4096];
        store.write_atomic(&name, &payload).expect("write");
        assert_eq!(store.read(&name).expect("read"), payload);
        let err = store.read("../escape.totembak").expect_err("bad name");
        assert_eq!(err.code(), "unsafe_path");
        let err = store
            .read("totem-backup-absent.totembak")
            .expect_err("absent archive");
        assert_eq!(err.code(), "archive_not_found");
    }

    #[test]
    fn prune_keeps_newest_and_leaves_foreign_files() {
        let tmp = TempDir::new("prune");
        let store = store(tmp.path(), 2);
        let names: Vec<String> = (0..4)
            .map(|i| {
                let name = format!("totem-backup-p{i}.totembak");
                store.write_atomic(&name, b"x").expect("write");
                set_modified(&store.root().join(&name), 1_700_000_000 + i as u64);
                name
            })
            .collect();
        fs::write(store.root().join("keep-me.txt"), b"unrelated").expect("write unrelated");

        let deleted = store.prune().expect("prune");
        assert_eq!(deleted, vec![names[0].clone(), names[1].clone()]);
        let remaining = entries(store.root());
        assert_eq!(
            remaining,
            vec!["keep-me.txt".to_owned(), names[2].clone(), names[3].clone(),]
        );
        assert!(store.prune().expect("second prune").is_empty());
    }

    #[test]
    fn prune_never_deletes_symlinks_or_directories() {
        let tmp = TempDir::new("prune-guard");
        let store = store(tmp.path(), 1);
        let kept = "totem-backup-keep.totembak";
        store.write_atomic(kept, b"x").expect("write");
        set_modified(&store.root().join(kept), 1_700_000_100);
        fs::create_dir(store.root().join("dir.totembak")).expect("create dir");
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.bin");
            fs::write(&outside, b"outside").expect("write outside");
            std::os::unix::fs::symlink(&outside, store.root().join("link.totembak"))
                .expect("symlink");
        }

        let deleted = store.prune().expect("prune");
        assert!(deleted.is_empty());
        assert!(store.root().join("dir.totembak").is_dir());
        #[cfg(unix)]
        {
            assert!(fs::symlink_metadata(store.root().join("link.totembak"))
                .expect("link metadata")
                .file_type()
                .is_symlink());
            assert_eq!(
                fs::read(tmp.path().join("outside.bin")).expect("outside"),
                b"outside"
            );
        }
    }

    #[test]
    fn prune_deletes_nothing_when_within_retention() {
        let tmp = TempDir::new("prune-none");
        let store = store(tmp.path(), 5);
        store
            .write_atomic("totem-backup-only.totembak", b"x")
            .expect("write");
        assert!(store.prune().expect("prune").is_empty());
        assert_eq!(entries(store.root()).len(), 1);
    }

    #[test]
    fn write_private_file_leaves_no_temporary_behind_on_success() {
        let tmp = TempDir::new("tmp-clean");
        let store = store(tmp.path(), 2);
        let name = store.next_name(Utc::now());
        store.write_atomic(&name, b"payload").expect("write");
        let leftovers: Vec<String> = entries(store.root())
            .into_iter()
            .filter(|entry| entry.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    }

    #[test]
    fn temp_path_is_hidden_and_never_a_valid_archive_name() {
        let tmp = TempDir::new("temp-path");
        let store = store(tmp.path(), 2);
        let path = store.temp_path("totem-backup-x.totembak");
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("utf-8 temp name");
        assert!(file_name.starts_with('.'));
        assert!(guard::validate_archive_name(file_name).is_err());
        assert_eq!(path.parent(), Some(store.root()));
    }

    #[test]
    fn fsync_dir_accepts_directory() {
        let tmp = TempDir::new("fsync");
        let store = store(tmp.path(), 1);
        fsync_dir(store.root()).expect("fsync dir");
    }

    #[test]
    fn write_private_file_refuses_existing_path() {
        let tmp = TempDir::new("exclusive");
        let path = tmp.path().join("file.bin");
        write_private_file(&path, b"one").expect("first");
        let err = write_private_file(&path, b"two").expect_err("must not overwrite");
        assert_eq!(err.code(), "io_error");
        let mut buf = Vec::new();
        fs::File::open(&path)
            .expect("open")
            .read_to_end(&mut buf)
            .expect("read");
        assert_eq!(buf, b"one".to_vec());
    }

    #[test]
    fn list_on_empty_store_is_empty() {
        let tmp = TempDir::new("empty");
        let store = store(tmp.path(), 1);
        assert!(store.list().expect("list").is_empty());
    }

    #[test]
    fn write_atomic_uses_a_single_directory_entry() {
        let tmp = TempDir::new("single");
        let store = store(&tmp.path().join("store"), 2);
        let name = store.next_name(Utc::now());
        store.write_atomic(&name, b"payload").expect("write");
        assert_eq!(entries(store.root()), vec![name]);
    }
}
