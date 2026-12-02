//! Path, size, count and symlink guards for `totem-adapter-backup`.
//!
//! Every byte that enters or leaves an archive passes through these checks, on both archive
//! creation and restore. The guards are deliberately strict and fail closed: an archive entry
//! that is not a plain relative path under the destination root is rejected rather than
//! normalised, so a hostile archive can never escape the directory it is restored into.
//!
//! Rejections use [`crate::error::BackupError::UnsafePath`],
//! [`crate::error::BackupError::Symlink`] and [`crate::error::BackupError::TooLarge`].
//!
//! Nothing here rewrites a path: [`validate_relative_path`] and [`validate_archive_name`] return
//! their input byte for byte, so a caller can compare the result against what it validated. A
//! path that is not exactly a plain relative path is rejected, never repaired.
//!
//! # Strictness beyond the obvious
//!
//! - A path is bounded twice: the whole relative path by [`MAX_PATH_BYTES`] and every single
//!   segment by a per-segment byte cap, because a per-component limit is what the filesystem
//!   enforces. Both caps are checked before any filesystem access.
//! - Control characters are rejected by Unicode category, so C1 controls and DEL fail as well as
//!   NUL and the C0 range.
//! - [`safe_join`] also refuses a base that is empty or that contains a `..` component, so the
//!   joined result cannot be redirected by a hostile base.
//! - [`reject_symlink_components`] refuses an intermediate component that exists but is not a
//!   directory, because a later `create_dir` would otherwise fail at write time.
//! - [`validate_host_dir`] and [`validate_restore_target`] refuse a system directory **and
//!   everything below one** (`/etc/ssh`, `/usr/local`, `/var/lib`, `/root`, `/opt`,
//!   `/private/etc`), plus anything inside a pseudo filesystem (`/dev`, `/proc`, `/sys`), where no
//!   real directory can live.
//! - [`validate_restore_target`] is the guard a destructive restore must use. It compares
//!   canonicalised paths in both directions and confines the target to an operator-configured
//!   restore root, so an approved restore request can never rename and delete the live data
//!   directory, the archive store, or an ancestor of either.
//!
//! # Residual risk
//!
//! - The host-directory guards compare canonicalised spellings, which does **not** fold case. On
//!   a case-insensitive filesystem a differently cased spelling of the same directory can fail to
//!   match a configured root. The restore-root confinement in [`validate_restore_target`] still
//!   holds, because the target must be a strict descendant of a configured root; only the
//!   forbidden-prefix overlap could be missed by a case change.
//! - Every check is path-based and therefore subject to a time-of-check/time-of-use race: a local
//!   party with write access to a parent directory of the target can swap a component for a
//!   symlink after the guard ran. Closing it completely needs directory-handle (`openat`-style)
//!   staging, which this crate does not use.
//! - Home directories are deliberately not in the system list: refusing them would also refuse a
//!   legitimate operator-installed data directory. The restore-root allowlist is what confines a
//!   restore, not the system list.
//! - Canonicalisation needs the filesystem: a root or target whose ancestors cannot be resolved
//!   (permission denied) is rejected rather than compared lexically, which fails closed.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::error::{BackupError, BackupResult};

/// Maximum accepted size in bytes of a whole archive file (2 GiB).
pub const MAX_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum accepted size in bytes of a single archived file (512 MiB).
pub const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum accepted number of files in one archive.
pub const MAX_FILES: usize = 4096;

/// Maximum accepted length in bytes of a relative archive path.
pub const MAX_PATH_BYTES: usize = 1024;

/// Maximum accepted number of path segments in a relative archive path.
pub const MAX_DEPTH: usize = 16;

/// Maximum accepted length in bytes of a single path segment.
///
/// Every mainstream filesystem bounds a component rather than a whole path, so a path that is
/// short overall can still be unopenable; rejecting it here fails closed instead of at write time.
const MAX_SEGMENT_BYTES: usize = 255;

/// Maximum accepted length in bytes of an archive file name.
const MAX_NAME_BYTES: usize = 128;

/// Required suffix of every archive file name.
const ARCHIVE_SUFFIX: &str = ".totembak";

/// Directories that may never be used as a restore target or a source root.
///
/// Matched as a prefix, so everything below one of them is refused as well (`/etc/ssh`,
/// `/usr/local`, `/var/lib`, `/root`, `/opt`, `/private/etc`). The filesystem root `/` is matched
/// by equality only, because every absolute path starts with it.
///
/// The list is defence in depth, not the primary control: [`validate_restore_target`] confines a
/// destructive restore to an operator-configured root, and this list only makes the obviously
/// dangerous locations impossible even for a misconfigured root.
const SYSTEM_ROOTS: [&str; 16] = [
    "/",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/System",
    "/Library",
    "/var",
    "/root",
    "/opt",
    "/private/etc",
    "/private/var/db",
];

/// Pseudo filesystems: nothing inside them is a real directory, so they are refused as a whole
/// rather than only at their root.
const PSEUDO_FS_ROOTS: [&str; 3] = ["/dev", "/proc", "/sys"];

/// Longest path fragment copied into a [`BackupError::TooLarge`] message.
///
/// The path is only ever echoed so an operator can tell which entry tripped a cap; keeping it
/// bounded stops a hostile archive from inflating an error that travels on the bus.
const MAX_MESSAGE_PATH_BYTES: usize = 192;

/// Builds an [`BackupError::UnsafePath`] carrying the offending path exactly as supplied.
fn unsafe_path(path: &str, reason: &str) -> BackupError {
    BackupError::UnsafePath {
        path: path.to_string(),
        reason: reason.to_string(),
    }
}

/// Copies at most [`MAX_MESSAGE_PATH_BYTES`] bytes of `raw` for use inside a size-limit message.
///
/// Truncation always happens on a UTF-8 boundary and never panics on a short or empty input.
fn bounded_label(raw: &str) -> String {
    if raw.len() <= MAX_MESSAGE_PATH_BYTES {
        return raw.to_string();
    }
    let mut end = MAX_MESSAGE_PATH_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let head = raw.get(..end).unwrap_or("");
    let mut out = String::with_capacity(head.len().saturating_add(3));
    out.push_str(head);
    out.push_str("...");
    out
}

/// Resolves `.` and `..` in `path` lexically, without touching the filesystem.
///
/// Used on a configured forbidden prefix or restore root before it is made absolute and
/// canonicalised, so a dotted spelling of a configured root still matches its real location.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Returns `true` when `path` is a system root, lies below one, or lies inside a pseudo filesystem.
fn is_system_path(path: &Path) -> bool {
    for root in SYSTEM_ROOTS {
        let root_path = Path::new(root);
        let hit = if root == "/" {
            path == root_path
        } else {
            path.starts_with(root_path)
        };
        if hit {
            return true;
        }
    }
    for root in PSEUDO_FS_ROOTS {
        if path.starts_with(Path::new(root)) {
            return true;
        }
    }
    false
}

/// Canonicalises the deepest existing ancestor of `path`, appending the components that do not
/// exist yet.
///
/// `std::fs::canonicalize` is called on the longest prefix that exists, and the remaining
/// components are appended unchanged, so a restore target that has not been created yet still
/// resolves to the same location a later `create_dir` would use. Fails closed when no ancestor can
/// be resolved.
fn canonicalize_deepest(path: &Path) -> BackupResult<PathBuf> {
    let label = bounded_label(&path.display().to_string());
    let mut candidate = path.to_path_buf();
    let mut missing: Vec<OsString> = Vec::new();
    loop {
        match fs::canonicalize(&candidate) {
            Ok(real) => {
                let mut out = real;
                for name in missing.iter().rev() {
                    out.push(name);
                }
                return Ok(out);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = candidate.file_name().map(|name| name.to_os_string()) else {
                    return Err(unsafe_path(&label, "no existing ancestor could be resolved"));
                };
                missing.push(name);
                if !candidate.pop() {
                    return Err(unsafe_path(&label, "no existing ancestor could be resolved"));
                }
            }
            Err(err) => return Err(BackupError::io(label, err)),
        }
    }
}

/// Resolves a configured root (restore root or forbidden prefix) for comparison.
///
/// The root is lexically normalised, made absolute against the current directory without touching
/// the filesystem, and then canonicalised at its deepest existing ancestor. A root configured
/// through a symlinked spelling therefore resolves to the same path as its canonical spelling, and
/// a relative root can no longer silently fail to match an absolute target.
fn resolve_root(root: &Path) -> BackupResult<PathBuf> {
    let label = bounded_label(&root.display().to_string());
    let normalized = lexical_normalize(root);
    if normalized.as_os_str().is_empty() {
        return Err(unsafe_path(&label, "configured root is empty"));
    }
    let absolute =
        std::path::absolute(&normalized).map_err(|err| BackupError::io(label.clone(), err))?;
    canonicalize_deepest(&absolute)
}

/// Returns `true` when `target` and `root` overlap in either direction.
///
/// Equal counts, `target` inside `root` counts, and `target` being an **ancestor** of `root`
/// counts: an overwrite restore of an ancestor renames it aside and deletes it, which destroys
/// everything below it.
fn overlaps(target: &Path, root: &Path) -> bool {
    target == root || target.starts_with(root) || root.starts_with(target)
}

/// Rejects a target that equals, is inside, or is an ancestor of any forbidden root.
fn reject_forbidden_overlap(
    raw: &str,
    target: &Path,
    forbidden: &[PathBuf],
) -> BackupResult<()> {
    for prefix in forbidden {
        let normalized = lexical_normalize(prefix);
        if overlaps(target, &normalized) {
            return Err(unsafe_path(
                raw,
                "equal to, inside, or an ancestor of a forbidden prefix",
            ));
        }
        let resolved = resolve_root(prefix)?;
        if overlaps(target, &resolved) {
            return Err(unsafe_path(
                raw,
                "equal to, inside, or an ancestor of a forbidden prefix",
            ));
        }
    }
    Ok(())
}

/// Checks the shape of a host path: non-empty, bounded, no NUL or control bytes, absolute, and
/// free of `.` and `..` components. Returns the path unchanged.
fn check_host_path_shape(raw: &str) -> BackupResult<&Path> {
    if raw.is_empty() {
        return Err(unsafe_path(raw, "empty path"));
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err(BackupError::TooLarge(format!(
            "host path of {} bytes exceeds the {} byte limit",
            raw.len(),
            MAX_PATH_BYTES
        )));
    }
    if raw.contains('\0') {
        return Err(unsafe_path(raw, "NUL byte"));
    }
    if raw.chars().any(char::is_control) {
        return Err(unsafe_path(raw, "control character"));
    }

    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(unsafe_path(raw, "path is not absolute"));
    }
    for component in path.components() {
        match component {
            Component::ParentDir => return Err(unsafe_path(raw, "'..' segment")),
            Component::CurDir => return Err(unsafe_path(raw, "'.' segment")),
            _ => {}
        }
    }
    Ok(path)
}

/// Requires `path` to be absent or to be a real directory.
fn ensure_directory_or_absent(raw: &str, path: &Path) -> BackupResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(unsafe_path(raw, "exists and is not a directory"));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(BackupError::io(raw, err)),
    }
    Ok(())
}

/// Validates a relative archive path and returns its normalised form.
///
/// Rejects: an empty path, an absolute path, a leading or trailing slash, empty segments, `.` and
/// `..` segments, backslashes, NUL and other control bytes, a Windows drive-letter prefix, a byte
/// length above [`MAX_PATH_BYTES`] and a depth above [`MAX_DEPTH`]. The returned path is the
/// input with nothing rewritten, so a caller can compare it byte for byte.
pub fn validate_relative_path(raw: &str) -> BackupResult<String> {
    if raw.is_empty() {
        return Err(unsafe_path(raw, "empty path"));
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err(BackupError::TooLarge(format!(
            "relative path of {} bytes exceeds the {} byte limit",
            raw.len(),
            MAX_PATH_BYTES
        )));
    }
    if raw.starts_with('/') {
        return Err(unsafe_path(raw, "absolute path"));
    }
    if raw.ends_with('/') {
        return Err(unsafe_path(raw, "trailing separator"));
    }
    if raw.contains('\\') {
        return Err(unsafe_path(raw, "backslash separator"));
    }
    if raw.contains('\0') {
        return Err(unsafe_path(raw, "NUL byte"));
    }
    if raw.chars().any(char::is_control) {
        return Err(unsafe_path(raw, "control character"));
    }
    let bytes = raw.as_bytes();
    let has_drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if has_drive_prefix {
        return Err(unsafe_path(raw, "drive-letter prefix"));
    }

    let mut depth: usize = 0;
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err(unsafe_path(raw, "empty path segment"));
        }
        if segment == "." {
            return Err(unsafe_path(raw, "'.' segment"));
        }
        if segment == ".." {
            return Err(unsafe_path(raw, "'..' segment"));
        }
        if segment.len() > MAX_SEGMENT_BYTES {
            return Err(BackupError::TooLarge(format!(
                "path segment of {} bytes exceeds the {} byte limit",
                segment.len(),
                MAX_SEGMENT_BYTES
            )));
        }
        depth = depth.saturating_add(1);
    }
    if depth > MAX_DEPTH {
        return Err(BackupError::TooLarge(format!(
            "path depth {} exceeds the limit of {}",
            depth, MAX_DEPTH
        )));
    }
    Ok(raw.to_string())
}

/// Joins a validated relative path onto `base`, guaranteeing the result stays under `base`.
///
/// Validates `rel` with [`validate_relative_path`] first, then joins it and verifies that the
/// result is strictly below `base`. Used by restore so no write can escape the destination root.
///
/// `base` itself must be non-empty and must not contain a `..` component: a base that can climb
/// out of its own tree would make the containment check meaningless.
pub fn safe_join(base: &Path, rel: &str) -> BackupResult<PathBuf> {
    let validated = validate_relative_path(rel)?;
    if base.as_os_str().is_empty() {
        return Err(unsafe_path("", "empty base directory"));
    }

    let joined = base.join(&validated);
    let expected_components = base
        .components()
        .count()
        .saturating_add(validated.split('/').count());
    let joined_components = joined.components().count();
    if joined_components != expected_components {
        return Err(unsafe_path(
            &validated,
            "joined path does not stay below the base directory",
        ));
    }
    if !joined.starts_with(base) || joined == base {
        return Err(unsafe_path(
            &validated,
            "joined path does not stay below the base directory",
        ));
    }
    if joined
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(unsafe_path(
            &validated,
            "joined path escapes through a '..' component",
        ));
    }
    Ok(joined)
}

/// Rejects any symlink on the way from `base` to the relative path `rel`.
///
/// Walks every component with `symlink_metadata` and fails with
/// [`crate::error::BackupError::Symlink`] as soon as one is a symlink. A component that does not
/// exist yet is allowed, because restore creates the directories it needs.
///
/// `base` itself must not be a symlink either, and an intermediate component that exists but is
/// not a directory is refused, so nothing can be written through an unexpected file type. The
/// ancestors of `base` are checked by [`reject_symlink_path`], which callers use for a whole host
/// path.
pub fn reject_symlink_components(base: &Path, rel: &str) -> BackupResult<()> {
    let validated = validate_relative_path(rel)?;
    if base.as_os_str().is_empty() {
        return Err(unsafe_path("", "empty base directory"));
    }

    match fs::symlink_metadata(base) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BackupError::Symlink(base.display().to_string()));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(BackupError::io(base.display().to_string(), err)),
    }

    let segments: Vec<&str> = validated.split('/').collect();
    let last_index = segments.len().saturating_sub(1);
    let mut current = base.to_path_buf();
    for (index, segment) in segments.iter().enumerate() {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BackupError::Symlink(current.display().to_string()));
                }
                if index != last_index && !meta.is_dir() {
                    return Err(unsafe_path(
                        &validated,
                        "a parent component exists and is not a directory",
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(BackupError::io(current.display().to_string(), err)),
        }
    }
    Ok(())
}

/// Rejects any symlink on an absolute host path.
///
/// Every existing component of `path` must not be a symlink, so a restore target or source root
/// cannot be redirected through a link.
///
/// Note that on some platforms a system directory is itself a link (macOS `/var` and `/tmp` point
/// into `/private`), so callers that build a path from the environment should resolve it with
/// [`std::fs::canonicalize`] before calling this guard.
pub fn reject_symlink_path(path: &Path) -> BackupResult<()> {
    if path.as_os_str().is_empty() {
        return Err(unsafe_path("", "empty path"));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BackupError::Symlink(current.display().to_string()));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(BackupError::io(current.display().to_string(), err)),
        }
    }
    Ok(())
}

/// Validates an absolute host directory used as a restore target or as a source root.
///
/// The path must be absolute, must contain no `..` segment, must have no symlink component, must
/// not be a system root **or lie below one** (`/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/boot`,
/// `/dev`, `/proc`, `/sys`, `/System`, `/Library`, `/var`, `/root`, `/opt`, `/private/etc`,
/// `/private/var/db`) and must not overlap any `forbidden` prefix in either direction: equal to
/// it, inside it, or an ancestor of it. Returns the resolved path, canonicalised at its deepest
/// existing ancestor.
///
/// The path may not exist yet, because restore creates a fresh directory, but if it does exist it
/// must be a directory. Anything inside a pseudo filesystem (`/dev`, `/proc`, `/sys`) is refused
/// as well as the roots themselves.
///
/// This guard does **not** confine a destructive restore to an operator-configured location; use
/// [`validate_restore_target`] for that.
pub fn validate_host_dir(raw: &str, forbidden: &[PathBuf]) -> BackupResult<PathBuf> {
    let path = check_host_path_shape(raw)?;
    if is_system_path(path) {
        return Err(unsafe_path(raw, "system directory"));
    }
    reject_symlink_path(path)?;
    let resolved = canonicalize_deepest(path)?;
    if is_system_path(&resolved) {
        return Err(unsafe_path(raw, "system directory"));
    }
    reject_forbidden_overlap(raw, &resolved, forbidden)?;
    ensure_directory_or_absent(raw, &resolved)?;
    Ok(resolved)
}

/// Validates a directory a restore is allowed to replace, and returns its resolved path.
///
/// This is the guard every destructive restore must pass. It fails closed: with no configured
/// `restore_roots` nothing is accepted at all, because an unbounded restore target turns an
/// approved request into a delete-and-replace primitive for any directory the daemon can write.
///
/// The target is rejected when:
///
/// - `raw` is empty, over [`MAX_PATH_BYTES`], holds a NUL or control byte, is relative, or holds a
///   `.` or `..` component;
/// - any component of `raw` is a symlink;
/// - `restore_roots` is empty, or the resolved target is not a **strict** descendant of at least
///   one of them (a target equal to a restore root is refused);
/// - the resolved target equals, lies inside, or is an **ancestor** of any `forbidden` root (the
///   live data directory and the archive store), because an overwrite restore renames the target
///   aside and deletes it, which would destroy everything below it;
/// - the resolved target is a system root or lies below one, or lies inside a pseudo filesystem;
/// - the target exists and is not a directory.
///
/// Roots are resolved before comparison (lexically normalised, made absolute, canonicalised at
/// their deepest existing ancestor), so a root configured through a symlinked spelling, or as a
/// relative path, still matches its real location.
///
/// # Residual risk
///
/// Canonicalisation does not fold case, so on a case-insensitive filesystem a differently cased
/// spelling of a forbidden root may not be recognised; the restore-root confinement still holds.
/// The checks are path-based, so a local party with write access to a parent directory of the
/// target can still swap a component after this guard ran.
pub fn validate_restore_target(
    raw: &str,
    restore_roots: &[PathBuf],
    forbidden: &[PathBuf],
) -> BackupResult<PathBuf> {
    let path = check_host_path_shape(raw)?;
    if restore_roots.is_empty() {
        return Err(unsafe_path(
            raw,
            "no restore root is configured; a restore target must be confined to one",
        ));
    }
    if is_system_path(path) {
        return Err(unsafe_path(raw, "system directory"));
    }
    reject_symlink_path(path)?;
    let resolved = canonicalize_deepest(path)?;
    if is_system_path(&resolved) {
        return Err(unsafe_path(raw, "system directory"));
    }
    reject_forbidden_overlap(raw, &resolved, forbidden)?;

    let mut confined = false;
    for root in restore_roots {
        let resolved_root = resolve_root(root)?;
        if resolved.starts_with(&resolved_root) && resolved != resolved_root {
            confined = true;
            break;
        }
    }
    if !confined {
        return Err(unsafe_path(
            raw,
            "not strictly inside any configured restore root",
        ));
    }

    ensure_directory_or_absent(raw, &resolved)?;
    Ok(resolved)
}

/// Enforces [`MAX_FILE_BYTES`] for one archived file.
pub fn check_file_size(rel: &str, len: u64) -> BackupResult<()> {
    if len > MAX_FILE_BYTES {
        return Err(BackupError::TooLarge(format!(
            "file '{}' is {} bytes, over the {} byte per-file limit",
            bounded_label(rel),
            len,
            MAX_FILE_BYTES
        )));
    }
    Ok(())
}

/// Enforces [`MAX_ARCHIVE_BYTES`] for a whole archive.
pub fn check_archive_size(len: u64) -> BackupResult<()> {
    if len > MAX_ARCHIVE_BYTES {
        return Err(BackupError::TooLarge(format!(
            "archive is {} bytes, over the {} byte limit",
            len, MAX_ARCHIVE_BYTES
        )));
    }
    Ok(())
}

/// Enforces [`MAX_FILES`] for the number of files in one archive.
pub fn check_file_count(count: usize) -> BackupResult<()> {
    if count > MAX_FILES {
        return Err(BackupError::TooLarge(format!(
            "archive holds {} files, over the limit of {}",
            count, MAX_FILES
        )));
    }
    Ok(())
}

/// Validates an archive file name and returns it unchanged.
///
/// The name must be 1..=128 bytes drawn from `[A-Za-z0-9._-]`, must end with `.totembak`, must not
/// start with a dot, must not contain `..` and must not contain a path separator. This allowlist
/// is the only way a request can name a file inside the backup store.
pub fn validate_archive_name(name: &str) -> BackupResult<String> {
    if name.is_empty() {
        return Err(unsafe_path(name, "empty name"));
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(BackupError::TooLarge(format!(
            "archive name of {} bytes exceeds the {} byte limit",
            name.len(),
            MAX_NAME_BYTES
        )));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(unsafe_path(name, "path separator"));
    }
    if !name.ends_with(ARCHIVE_SUFFIX) {
        return Err(unsafe_path(name, "name does not end with .totembak"));
    }
    if name.starts_with('.') {
        return Err(unsafe_path(name, "leading dot"));
    }
    if name.contains("..") {
        return Err(unsafe_path(name, "contains '..'"));
    }
    let allowed = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !allowed {
        return Err(unsafe_path(
            name,
            "character outside the [A-Za-z0-9._-] allowlist",
        ));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Creates a unique, fully resolved temporary directory for a test.
    ///
    /// [`std::env::temp_dir`] is resolved with [`std::fs::canonicalize`] because a system temp
    /// directory may itself sit behind a symlink (`/var` on macOS), which
    /// [`reject_symlink_path`] correctly refuses.
    fn temp_root(tag: &str) -> PathBuf {
        let raw = std::env::temp_dir();
        let base = fs::canonicalize(&raw).unwrap_or(raw);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "totem-guard-test-{}-{}-{}",
            tag,
            std::process::id(),
            unique
        ));
        fs::create_dir_all(&dir).expect("create temporary directory");
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    fn make_symlink(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).expect("create symlink");
    }

    #[test]
    fn relative_path_accepts_plain_paths_unchanged() {
        for good in ["state.db", "vault.bin", "config/a.json", "config/a/b/c.txt"] {
            let out = validate_relative_path(good).expect("plain relative path is accepted");
            assert_eq!(out, good);
        }
    }

    #[test]
    fn relative_path_rejects_escapes_and_separators() {
        for bad in [
            "",
            "/etc/passwd",
            "config/",
            "/",
            "config//a",
            "./a",
            "config/./a",
            "..",
            "config/../a",
            "a/..",
            "config\\a",
            "config/a\0b",
            "config/a\nb",
            "config/a\u{7f}b",
            "config/a\u{85}b",
            "C:config",
            "c:\\config",
        ] {
            let err = validate_relative_path(bad).expect_err("hostile path must be rejected");
            assert!(
                matches!(err, BackupError::UnsafePath { .. }),
                "expected unsafe path for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn relative_path_enforces_depth_and_length_caps() {
        let at_depth = vec!["a"; MAX_DEPTH].join("/");
        assert!(validate_relative_path(&at_depth).is_ok());
        let over_depth = vec!["a"; MAX_DEPTH.saturating_add(1)].join("/");
        assert!(matches!(
            validate_relative_path(&over_depth),
            Err(BackupError::TooLarge(_))
        ));

        // 255 + 255 + 255 + 254 + 1 = 1020 name bytes plus 4 separators = MAX_PATH_BYTES exactly.
        let at_len = format!(
            "{}/{}/{}/{}/{}",
            "a".repeat(255),
            "b".repeat(255),
            "c".repeat(255),
            "d".repeat(254),
            "e"
        );
        assert_eq!(at_len.len(), MAX_PATH_BYTES);
        assert!(validate_relative_path(&at_len).is_ok());

        let over_len = "a".repeat(MAX_PATH_BYTES.saturating_add(1));
        assert!(matches!(
            validate_relative_path(&over_len),
            Err(BackupError::TooLarge(_))
        ));

        let over_segment = format!("{}/a", "a".repeat(MAX_SEGMENT_BYTES.saturating_add(1)));
        assert!(matches!(
            validate_relative_path(&over_segment),
            Err(BackupError::TooLarge(_))
        ));
    }

    #[test]
    fn safe_join_stays_under_base() {
        let base = temp_root("join");
        let joined = safe_join(&base, "config/a.json").expect("join under base");
        assert!(joined.starts_with(&base));
        assert_eq!(joined, base.join("config").join("a.json"));

        for bad in ["../escape", "config/../../escape", "/abs"] {
            assert!(
                safe_join(&base, bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(safe_join(&base, "..").is_err());
        assert!(safe_join(Path::new(""), "a").is_err());
        assert!(safe_join(&base.join(".."), "a").is_err());
        cleanup(&base);
    }

    #[test]
    fn reject_symlink_components_allows_missing_and_rejects_links() {
        let base = temp_root("components");
        fs::create_dir_all(base.join("config")).expect("create directory");
        fs::write(base.join("config").join("a.json"), b"{}").expect("write file");

        assert!(reject_symlink_components(&base, "config/a.json").is_ok());
        assert!(reject_symlink_components(&base, "fresh/dir/a.json").is_ok());
        assert!(reject_symlink_components(&base, "../escape").is_err());
        // An intermediate component that exists as a regular file cannot hold children.
        assert!(matches!(
            reject_symlink_components(&base, "config/a.json/child"),
            Err(BackupError::UnsafePath { .. })
        ));
        cleanup(&base);
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlink_components_rejects_every_link() {
        let base = temp_root("links");
        fs::create_dir_all(base.join("real")).expect("create directory");
        fs::write(base.join("real").join("a.json"), b"{}").expect("write file");
        make_symlink(&base.join("real"), &base.join("linked-dir"));
        make_symlink(&base.join("real").join("a.json"), &base.join("leaf-link"));

        assert!(matches!(
            reject_symlink_components(&base, "linked-dir/a.json"),
            Err(BackupError::Symlink(_))
        ));
        assert!(matches!(
            reject_symlink_components(&base, "leaf-link"),
            Err(BackupError::Symlink(_))
        ));

        let linked_base = temp_root("linked-base");
        let base_link = base.join("base-link");
        make_symlink(&linked_base, &base_link);
        assert!(matches!(
            reject_symlink_components(&base_link, "a.json"),
            Err(BackupError::Symlink(_))
        ));
        cleanup(&base);
        cleanup(&linked_base);
    }

    #[test]
    fn reject_symlink_path_accepts_real_paths() {
        let base = temp_root("hostpath");
        assert!(reject_symlink_path(&base).is_ok());
        assert!(reject_symlink_path(&base.join("not").join("there")).is_ok());
        assert!(reject_symlink_path(Path::new("")).is_err());
        cleanup(&base);
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlink_path_rejects_linked_component() {
        let base = temp_root("hostlink");
        fs::create_dir_all(base.join("real")).expect("create directory");
        make_symlink(&base.join("real"), &base.join("linked"));
        assert!(matches!(
            reject_symlink_path(&base.join("linked").join("child")),
            Err(BackupError::Symlink(_))
        ));
        cleanup(&base);
    }

    #[test]
    fn validate_host_dir_accepts_real_directory() {
        let base = temp_root("hostdir");
        let raw = base.to_string_lossy().to_string();
        let out = validate_host_dir(&raw, &[]).expect("real absolute directory is accepted");
        assert_eq!(out, base);
        // A restore target that does not exist yet is allowed.
        let fresh = base.join("fresh");
        let fresh_raw = fresh.to_string_lossy().to_string();
        assert!(validate_host_dir(&fresh_raw, &[]).is_ok());
        cleanup(&base);
    }

    #[test]
    fn validate_host_dir_rejects_unsafe_locations() {
        for bad in [
            "",
            "relative/path",
            "./relative",
            "/tmp/../etc",
            "/",
            "/etc",
            "/usr",
            "/var/db",
            "/System",
            "/dev/null",
            "/proc/self",
            "/sys/kernel",
            "/tmp/a\0b",
            "/tmp/a\nb",
        ] {
            assert!(
                validate_host_dir(bad, &[]).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn validate_host_dir_rejects_forbidden_prefixes() {
        let base = temp_root("forbidden");
        let inside = base.join("data");
        fs::create_dir_all(&inside).expect("create directory");
        let inside_raw = inside.to_string_lossy().to_string();
        let base_raw = base.to_string_lossy().to_string();

        assert!(validate_host_dir(&inside_raw, std::slice::from_ref(&base)).is_err());
        assert!(validate_host_dir(&base_raw, std::slice::from_ref(&base)).is_err());
        assert!(validate_host_dir(&inside_raw, &[PathBuf::from("/nonexistent")]).is_ok());
        // A lexically normalised prefix still matches.
        let dotted = base.join("x").join("..");
        assert!(validate_host_dir(&inside_raw, &[dotted]).is_err());

        fs::write(base.join("plain-file"), b"x").expect("write file");
        let file_raw = base.join("plain-file").to_string_lossy().to_string();
        assert!(matches!(
            validate_host_dir(&file_raw, &[]),
            Err(BackupError::UnsafePath { .. })
        ));
        cleanup(&base);
    }

    #[cfg(unix)]
    #[test]
    fn validate_host_dir_rejects_symlinked_directory() {
        let base = temp_root("hostdir-link");
        let target = base.join("real");
        fs::create_dir_all(&target).expect("create directory");
        let link = base.join("linked");
        make_symlink(&target, &link);
        let link_raw = link.to_string_lossy().to_string();
        assert!(matches!(
            validate_host_dir(&link_raw, &[]),
            Err(BackupError::Symlink(_))
        ));
        cleanup(&base);
    }

    #[test]
    fn system_roots_are_matched_as_a_prefix() {
        for bad in [
            "/etc/ssh",
            "/etc",
            "/usr/local",
            "/usr/local/bin",
            "/var/lib",
            "/root",
            "/opt/thing",
            "/private/etc",
            "/private/var/db",
            "/Library/LaunchDaemons",
            "/dev/null",
            "/proc/self",
            "/sys/kernel",
        ] {
            let err = validate_host_dir(bad, &[]).expect_err("a system path must be refused");
            assert!(
                matches!(err, BackupError::UnsafePath { .. }),
                "expected an unsafe-path rejection for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn validate_restore_target_accepts_a_target_under_a_configured_root() {
        let base = temp_root("restore-ok");
        let restore_root = base.join("restore-root");
        fs::create_dir_all(&restore_root).expect("create restore root");
        let target = restore_root.join("fresh").join("tree");
        let raw = target.to_string_lossy().to_string();

        let out = validate_restore_target(&raw, std::slice::from_ref(&restore_root), &[])
            .expect("a canonicalised target under a restore root is accepted");
        assert_eq!(out, target);
        cleanup(&base);
    }

    #[test]
    fn validate_restore_target_refuses_the_parent_of_the_source_root_and_of_the_store() {
        let base = temp_root("restore-ancestor");
        let restore_root = base.join("restore-root");
        let inner = restore_root.join("inner");
        let source = inner.join("data");
        let store = inner.join("store");
        fs::create_dir_all(&source).expect("create source root");
        fs::create_dir_all(&store).expect("create store root");
        let roots = vec![restore_root.clone()];
        let raw = inner.to_string_lossy().to_string();

        // The target is an ancestor of the live data directory: an overwrite restore would rename
        // it aside and delete the data directory with it.
        let err = validate_restore_target(&raw, &roots, std::slice::from_ref(&source))
            .expect_err("an ancestor of the source root must be refused");
        assert!(
            matches!(err, BackupError::UnsafePath { .. }),
            "got {err:?}"
        );
        // The same holds for the archive store.
        let err = validate_restore_target(&raw, &roots, std::slice::from_ref(&store))
            .expect_err("an ancestor of the store root must be refused");
        assert!(
            matches!(err, BackupError::UnsafePath { .. }),
            "got {err:?}"
        );
        // Both directions at once, and the target itself being forbidden.
        let err = validate_restore_target(&raw, &roots, &[source.clone(), store.clone()])
            .expect_err("an ancestor of both roots must be refused");
        assert!(matches!(err, BackupError::UnsafePath { .. }), "got {err:?}");
        let source_raw = source.to_string_lossy().to_string();
        assert!(validate_restore_target(&source_raw, &roots, std::slice::from_ref(&source)).is_err());

        // A sibling of the forbidden roots under the same restore root is still accepted.
        let sibling = inner.join("restored");
        let sibling_raw = sibling.to_string_lossy().to_string();
        assert!(validate_restore_target(&sibling_raw, &roots, &[source, store]).is_ok());
        cleanup(&base);
    }

    #[test]
    fn validate_restore_target_requires_a_strict_descendant_of_a_restore_root() {
        let base = temp_root("restore-strict");
        let restore_root = base.join("restore-root");
        let other_root = base.join("other-root");
        fs::create_dir_all(&restore_root).expect("create restore root");
        fs::create_dir_all(&other_root).expect("create other root");
        let roots = vec![restore_root.clone()];

        // Equal to the restore root itself: refused, because restoring into the root would replace
        // every other restore target with it.
        let root_raw = restore_root.to_string_lossy().to_string();
        assert!(
            validate_restore_target(&root_raw, &roots, &[]).is_err(),
            "a restore root itself must be refused"
        );

        // An ancestor of the restore root is outside it.
        let base_raw = base.to_string_lossy().to_string();
        assert!(validate_restore_target(&base_raw, &roots, &[]).is_err());

        // Outside every configured root.
        let outside = other_root.join("tree");
        let outside_raw = outside.to_string_lossy().to_string();
        assert!(validate_restore_target(&outside_raw, &roots, &[]).is_err());

        // Fail closed: with no configured root nothing is accepted.
        let inside = restore_root.join("tree");
        let inside_raw = inside.to_string_lossy().to_string();
        assert!(
            validate_restore_target(&inside_raw, &[], &[]).is_err(),
            "an empty restore-root list must fail closed"
        );
        cleanup(&base);
    }

    #[test]
    fn validate_restore_target_resolves_relative_roots() {
        let base = temp_root("restore-relative");
        let target = base.join("tree");
        let raw = target.to_string_lossy().to_string();

        // A relative root is resolved against the current directory, so it cannot silently match
        // an absolute target that is not below it.
        let err = validate_restore_target(&raw, &[PathBuf::from("relative-restore-root")], &[])
            .expect_err("a relative root that does not contain the target must be refused");
        assert!(matches!(err, BackupError::UnsafePath { .. }), "got {err:?}");

        // A relative root that really does contain the target is accepted, which proves the root
        // is resolved rather than ignored.
        let cwd = fs::canonicalize(std::env::current_dir().expect("current directory"))
            .expect("canonicalise the current directory");
        let root_name = "totem-guard-relative-restore-root";
        let inside = cwd.join(root_name).join("tree");
        let inside_raw = inside.to_string_lossy().to_string();
        let out = validate_restore_target(&inside_raw, &[PathBuf::from(root_name)], &[])
            .expect("a relative root containing the target is accepted");
        assert_eq!(out, inside);
        cleanup(&base);
    }

    #[cfg(unix)]
    #[test]
    fn validate_restore_target_accepts_a_root_configured_through_a_symlink() {
        let base = temp_root("restore-alias");
        let real_root = base.join("real-root");
        fs::create_dir_all(&real_root).expect("create restore root");
        let alias = base.join("alias-root");
        make_symlink(&real_root, &alias);

        // The root is configured through a symlinked spelling; the target uses the real one.
        let target = real_root.join("tree");
        let raw = target.to_string_lossy().to_string();
        let out = validate_restore_target(&raw, std::slice::from_ref(&alias), &[])
            .expect("a symlinked root spelling still contains its real target");
        assert_eq!(out, target);

        // The target itself may not be reached through a symlink.
        let aliased_target = alias.join("tree");
        let aliased_raw = aliased_target.to_string_lossy().to_string();
        assert!(matches!(
            validate_restore_target(&aliased_raw, std::slice::from_ref(&alias), &[]),
            Err(BackupError::Symlink(_))
        ));
        cleanup(&base);
    }

    #[test]
    fn validate_restore_target_refuses_system_directories_and_their_children() {
        for bad in ["/etc/ssh", "/private/etc", "/usr/local", "/var/lib", "/dev/null"] {
            let err = validate_restore_target(bad, &[PathBuf::from("/")], &[])
                .expect_err("a system path must be refused");
            assert!(
                matches!(err, BackupError::UnsafePath { .. }),
                "expected an unsafe-path rejection for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn size_and_count_caps_are_inclusive() {
        assert!(check_file_size("state.db", MAX_FILE_BYTES).is_ok());
        assert!(matches!(
            check_file_size("state.db", MAX_FILE_BYTES.saturating_add(1)),
            Err(BackupError::TooLarge(_))
        ));
        assert!(check_archive_size(MAX_ARCHIVE_BYTES).is_ok());
        assert!(matches!(
            check_archive_size(MAX_ARCHIVE_BYTES.saturating_add(1)),
            Err(BackupError::TooLarge(_))
        ));
        assert!(check_file_count(MAX_FILES).is_ok());
        assert!(matches!(
            check_file_count(MAX_FILES.saturating_add(1)),
            Err(BackupError::TooLarge(_))
        ));
        assert!(check_file_size("state.db", 0).is_ok());
    }

    #[test]
    fn bounded_label_never_panics() {
        assert_eq!(bounded_label("short"), "short");
        let long = "é".repeat(MAX_MESSAGE_PATH_BYTES);
        let out = bounded_label(&long);
        assert!(out.len() <= MAX_MESSAGE_PATH_BYTES.saturating_add(3));
        assert!(out.ends_with("..."));
        let over = format!("{}tail", "a".repeat(MAX_MESSAGE_PATH_BYTES));
        assert!(bounded_label(&over).ends_with("..."));
    }

    #[test]
    fn archive_name_allowlist() {
        let good = "totem-backup-20260101T000000Z-abcdef01.totembak";
        assert_eq!(
            validate_archive_name(good).expect("valid archive name"),
            good.to_string()
        );

        let over_len = format!("{}.totembak", "a".repeat(MAX_NAME_BYTES));
        assert!(over_len.len() > MAX_NAME_BYTES);
        assert!(matches!(
            validate_archive_name(&over_len),
            Err(BackupError::TooLarge(_))
        ));

        for bad in [
            "",
            ".totembak",
            "..totembak",
            "a/b.totembak",
            "a\\b.totembak",
            "backup.totembakx",
            "backup",
            ".hidden.totembak",
            "a..b.totembak",
            "a b.totembak",
            "a\tb.totembak",
            "ä.totembak",
        ] {
            let err = validate_archive_name(bad).expect_err("hostile name must be rejected");
            assert!(
                matches!(err, BackupError::UnsafePath { .. }),
                "expected unsafe path for {bad:?}, got {err:?}"
            );
        }
    }
}
