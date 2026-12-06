//! What the hub does before it writes over a file a person may have edited by hand.
//!
//! The hub owns a few files a person may also edit: `home.toml`, `rooms.toml` and the routine
//! files under `<data_dir>/config/`, and one file per integration under
//! `<data_dir>/integrations/`. The rule, the same for every one of them:
//!
//! - before the hub writes or deletes such a file whose bytes on disk are not what the hub last
//!   read or wrote, or that it could not read at all, it keeps the person's version beside it
//!   as `<name>.kept-<date>` ([`keep_beside`]) and says so;
//! - a kept copy is never read as configuration (its name does not end in `.toml`) and stays
//!   until a person removes it; [`kept_copies`] lists them for `totemd check` and `totem status`.
//!
//! The copy is a hard link where the file system allows one, so even a file the hub may not
//! read (`chmod 000`) is kept byte for byte; otherwise it is copied. When neither works the
//! write is refused rather than lose the person's version.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// What a kept copy's name holds between the file's own name and the date.
pub const KEPT_MARK: &str = ".kept-";

/// Folder under `<config>/history/` where an older hub put a tree it rolled back at start.
/// Listed with the kept copies, since it holds a person's edits too.
const RECOVERED_PREFIX: &str = "recovered-";

/// The date part of a kept copy's name for `now`: `2026-12-05-103000` (UTC).
pub fn stamp(now: chrono::DateTime<chrono::Utc>) -> String {
    now.format("%Y-%m-%d-%H%M%S").to_string()
}

/// The date part of a kept copy's name for this moment.
pub fn stamp_now() -> String {
    stamp(totem_adapter_sdk::totem_core::monotonic_utc_now())
}

/// Keeps the file at `path` beside it as `<name>.kept-<stamp>` (with `-2`, `-3`, … when that
/// name is taken) and returns the kept copy's path.
///
/// A hard link is tried first, so a file the hub cannot read is kept too; a copy is the
/// fallback. Refuses a folder or a symbolic link: those are left where they are.
pub fn keep_beside(path: &Path, stamp: &str) -> io::Result<PathBuf> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::other(if meta.is_dir() {
            "it is a folder, not a file"
        } else {
            "it is not a regular file"
        }));
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("the file name is not plain text"))?;
    let parent = path.parent().unwrap_or(Path::new("."));
    for attempt in 1u32..=1000 {
        let suffix = if attempt == 1 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let kept = parent.join(format!("{name}{KEPT_MARK}{stamp}{suffix}"));
        match fs::hard_link(path, &kept) {
            Ok(()) => return Ok(kept),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => {}
        }
        // No hard link on this file system: copy, never over an existing name.
        let bytes = fs::read(path)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&kept) {
            Ok(mut file) => {
                use std::io::Write;
                file.write_all(&bytes)?;
                file.sync_all()?;
                return Ok(kept);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::other("too many kept copies with the same date"))
}

/// Whether `name` is a kept copy's file name.
pub fn is_kept_name(name: &str) -> bool {
    name.contains(KEPT_MARK)
}

/// Every kept copy in `dir` and its `flows/` folder, plus the folders an older hub left in
/// `history/recovered-*`, sorted. A folder that does not exist lists nothing.
pub fn kept_copies(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for folder in [dir.to_path_buf(), dir.join("flows")] {
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_str().is_some_and(is_kept_name) {
                found.push(entry.path());
            }
        }
    }
    if let Ok(entries) = fs::read_dir(dir.join("history")) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(RECOVERED_PREFIX))
            {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// The highest `version` a file the hub reads may declare. Files written today carry none.
pub const SUPPORTED_FILE_VERSION: i64 = 1;

/// When `text` declares a top-level `version` above [`SUPPORTED_FILE_VERSION`] (a file
/// written by a newer hub): that version and the line it is on.
pub fn newer_version(text: &str) -> Option<(i64, usize)> {
    let table = toml::from_str::<toml::Table>(text).ok()?;
    let version = table.get("version")?.as_integer()?;
    if version <= SUPPORTED_FILE_VERSION {
        return None;
    }
    let line = text
        .lines()
        .position(|line| {
            line.trim_start()
                .strip_prefix("version")
                .is_some_and(|rest| rest.trim_start().starts_with('='))
        })
        .map_or(1, |index| index + 1);
    Some((version, line))
}

/// Why a file from a newer hub is refused, in one sentence.
pub fn newer_version_sentence(version: i64) -> String {
    format!(
        "it says version {version}, so it was written by a newer Totem than this hub, which reads version {SUPPORTED_FILE_VERSION}; update the hub, or put back the file this hub wrote"
    )
}

/// One sentence saying that the hub kept `file`'s hand-edited version as `kept`.
pub fn kept_sentence(file: &str, kept: &str) -> String {
    format!(
        "{file} had been changed by hand since the hub last read it, so the hub kept that version as {kept} before writing over it"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_copy_holds_the_old_bytes_and_is_never_a_toml_file() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("home.toml");
        fs::write(&file, b"name = \"Hand\"\n").expect("write");
        let kept = keep_beside(&file, "2026-01-02-030405").expect("kept");
        assert_eq!(
            kept.file_name().and_then(|name| name.to_str()),
            Some("home.toml.kept-2026-01-02-030405")
        );
        fs::write(dir.path().join(".tmp"), b"new").expect("tmp");
        fs::rename(dir.path().join(".tmp"), &file).expect("replace");
        assert_eq!(fs::read(&kept).expect("kept bytes"), b"name = \"Hand\"\n");
        let again = keep_beside(&file, "2026-01-02-030405").expect("second");
        assert!(again.to_string_lossy().ends_with("-2"));
        assert_eq!(kept_copies(dir.path()), vec![kept, again]);
    }

    #[test]
    fn a_folder_is_never_kept_or_moved() {
        let dir = tempfile::tempdir().expect("dir");
        let folder = dir.path().join("rooms.toml");
        fs::create_dir(&folder).expect("folder");
        assert!(keep_beside(&folder, "x").is_err());
        assert!(folder.is_dir());
    }

    #[test]
    fn the_stamp_is_the_date_and_time_in_utc() {
        let at = chrono::DateTime::parse_from_rfc3339("2026-12-05T10:30:07Z")
            .expect("time")
            .with_timezone(&chrono::Utc);
        assert_eq!(stamp(at), "2026-12-05-103007");
    }
}
