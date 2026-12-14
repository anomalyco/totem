//! Atomic on-disk persistence for Hue `rid -> path` allocations.
//!
//! When an adapter restarts after a user renames a light, room, sensor, or scene in the Hue app,
//! restoring the persisted `rid -> path` map preserves each resource's Wrath path and immutable
//! `ThingId`, while `name@1` updates to the new display name.
//!
//! Writes use a sibling temp file followed by `sync_all` and `rename` so a crash mid-write can
//! never truncate or corrupt the allocation table.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wrath_adapter_sdk::{SdkError, SdkResult};

use crate::pure_codec::{PathAllocations, PATH_ALLOCATIONS_VERSION};

/// Maximum size accepted when loading a persisted allocation file (4 MiB).
const MAX_ALLOCATIONS_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Process-local sequence counter used to create unique sibling temp files without reading the
/// wall clock.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Persists [`PathAllocations`] atomically inside an adapter state directory.
#[derive(Debug, Clone)]
pub struct PathStore {
    file_path: PathBuf,
}

impl PathStore {
    /// Creates a store rooted inside `state_dir`, isolated per `adapter_name`.
    pub fn new(state_dir: &Path, adapter_name: &str) -> Self {
        let stem = sanitize_filename_stem(adapter_name);
        Self {
            file_path: state_dir.join(format!("{stem}-paths.json")),
        }
    }

    /// Returns the target JSON file path managed by this store.
    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    /// Loads persisted allocations from disk, returning empty allocations when the file does not
    /// exist yet.
    pub fn load(&self) -> SdkResult<PathAllocations> {
        let meta = match fs::metadata(&self.file_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PathAllocations::default());
            }
            Err(err) => {
                return Err(SdkError::Protocol(format!(
                    "failed to stat Hue path allocation store: {err}"
                )));
            }
        };
        if meta.len() > MAX_ALLOCATIONS_FILE_BYTES {
            return Err(SdkError::PayloadTooLarge {
                limit: usize::try_from(MAX_ALLOCATIONS_FILE_BYTES).unwrap_or(usize::MAX),
                actual: usize::try_from(meta.len()).ok(),
            });
        }
        let raw = fs::read(&self.file_path).map_err(|err| {
            SdkError::Protocol(format!("failed to read Hue path allocation store: {err}"))
        })?;
        let parsed: PathAllocations = serde_json::from_slice(&raw).map_err(|err| {
            SdkError::Protocol(format!("failed to parse Hue path allocation store: {err}"))
        })?;
        if parsed.version != 0 && parsed.version != PATH_ALLOCATIONS_VERSION {
            return Err(SdkError::Protocol(format!(
                "unsupported Hue path allocation store version {}",
                parsed.version
            )));
        }
        Ok(parsed)
    }

    /// Atomically writes `allocations` to disk using a sibling temp file, `sync_all`, and rename.
    pub fn save(&self, allocations: &PathAllocations) -> SdkResult<()> {
        let parent = self.file_path.parent().ok_or_else(|| {
            SdkError::Protocol("Hue path allocation store has no parent directory".to_string())
        })?;
        fs::create_dir_all(parent).map_err(|err| {
            SdkError::Protocol(format!(
                "failed to create Hue path allocation state directory: {err}"
            ))
        })?;

        let serialized = serde_json::to_vec_pretty(allocations).map_err(|err| {
            SdkError::Protocol(format!("failed to serialize Hue path allocations: {err}"))
        })?;

        let file_name = self
            .file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hue-paths.json");
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

        let write_result = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp_path)?;
            file.write_all(&serialized)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.file_path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(SdkError::Protocol(format!(
                "failed to save Hue path allocation store: {err}"
            )));
        }
        Ok(())
    }
}

fn sanitize_filename_stem(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "hue".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wrath-hue-path-store-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_file_loads_empty_and_atomic_save_round_trips_without_temp_files() {
        let dir = temp_dir("roundtrip");
        let store = PathStore::new(&dir, "hue");

        let initial = store.load().expect("missing store must load empty");
        assert!(initial.paths.is_empty());

        let mut paths = BTreeMap::new();
        paths.insert(
            "light/light-1".to_string(),
            "/hue/lights/kitchen-lamp".to_string(),
        );
        paths.insert("room/room-1".to_string(), "/hue/rooms/k-k".to_string());
        let expected = PathAllocations {
            version: PATH_ALLOCATIONS_VERSION,
            owned_prefix: "/hue".to_string(),
            paths,
        };

        store.save(&expected).expect("atomic save succeeds");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file = store.file_path();
            let mode = || file.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(), 0o600);
            fs::set_permissions(file, fs::Permissions::from_mode(0o644)).unwrap();
            store.save(&expected).expect("atomic replacement succeeds");
            assert_eq!(mode(), 0o600);
        }
        let loaded = store.load().expect("reload succeeds");
        assert_eq!(loaded, expected);

        // No leftover temp files in state directory.
        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["hue-paths.json".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_unsupported_version_files_return_clean_errors() {
        let dir = temp_dir("corrupt");
        let store = PathStore::new(&dir, "hue");

        fs::write(store.file_path(), b"{not valid json").unwrap();
        assert!(store.load().is_err());

        fs::write(
            store.file_path(),
            br#"{"version":99,"owned_prefix":"/hue","paths":{}}"#,
        )
        .unwrap();
        assert!(store.load().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn separate_adapter_names_use_isolated_files() {
        let dir = temp_dir("isolated");
        let upstairs = PathStore::new(&dir, "hue-upstairs");
        let downstairs = PathStore::new(&dir, "hue/downstairs");
        assert_ne!(upstairs.file_path(), downstairs.file_path());
        assert!(upstairs
            .file_path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with("hue-upstairs-paths.json"));
        let _ = fs::remove_dir_all(&dir);
    }
}