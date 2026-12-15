//! A plugin's private key-value store, bounded by its [`wrath_core::SandboxCapability::Kv`]:
//! keys and values are counted together, so a plugin cannot hide bytes in long keys.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;

/// The longest key.
pub const MAX_KEY_BYTES: usize = 256;

/// Why a write was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KvError {
    #[error("the store holds at most {max_bytes} bytes; this write needs {needed}")]
    Full { max_bytes: usize, needed: usize },
    #[error("a key is 1 to {MAX_KEY_BYTES} bytes")]
    BadKey,
}

/// Where a store's entries live between runs. The hub keeps them on disk under the plugin's
/// id; [`MemoryKv`] keeps them for a test or a run.
pub trait KvBackend: Send + Sync {
    /// Every entry, at start.
    fn load(&self) -> BTreeMap<String, Vec<u8>>;
    /// Writes one entry, or removes it with `None`.
    fn save(&self, key: &str, value: Option<&[u8]>);
}

/// A [`KvBackend`] in memory, shareable to stand in for a restart.
#[derive(Debug, Default, Clone)]
pub struct MemoryKv {
    entries: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl MemoryKv {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KvBackend for MemoryKv {
    fn load(&self) -> BTreeMap<String, Vec<u8>> {
        self.entries.lock().clone()
    }

    fn save(&self, key: &str, value: Option<&[u8]>) {
        let mut entries = self.entries.lock();
        match value {
            Some(value) => {
                entries.insert(key.to_string(), value.to_vec());
            }
            None => {
                entries.remove(key);
            }
        }
    }
}

/// One plugin's bounded store.
pub struct KvStore {
    max_bytes: usize,
    used: usize,
    entries: BTreeMap<String, Vec<u8>>,
    backend: Arc<dyn KvBackend>,
}

impl KvStore {
    /// Opens the store over `backend`, holding at most `max_bytes` of keys and values. Entries
    /// beyond the bound (a smaller bound than last time) are dropped, oldest key first.
    pub fn open(max_bytes: u32, backend: Arc<dyn KvBackend>) -> Self {
        let mut store = Self {
            max_bytes: max_bytes as usize,
            used: 0,
            entries: BTreeMap::new(),
            backend,
        };
        for (key, value) in store.backend.load() {
            let size = key.len() + value.len();
            if store.used + size <= store.max_bytes && !key.is_empty() && key.len() <= MAX_KEY_BYTES
            {
                store.used += size;
                store.entries.insert(key, value);
            } else {
                store.backend.save(&key, None);
            }
        }
        store
    }

    /// The value at `key`.
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    /// Writes `value` at `key`, unless the store would hold more than its bound.
    pub fn put(&mut self, key: &str, value: &[u8]) -> Result<(), KvError> {
        if key.is_empty() || key.len() > MAX_KEY_BYTES {
            return Err(KvError::BadKey);
        }
        let current = self.entries.get(key).map_or(0, |v| key.len() + v.len());
        let needed = self.used - current + key.len() + value.len();
        if needed > self.max_bytes {
            return Err(KvError::Full {
                max_bytes: self.max_bytes,
                needed,
            });
        }
        self.used = needed;
        self.entries.insert(key.to_string(), value.to_vec());
        self.backend.save(key, Some(value));
        Ok(())
    }

    /// Removes `key`.
    pub fn delete(&mut self, key: &str) {
        if let Some(value) = self.entries.remove(key) {
            self.used -= key.len() + value.len();
            self.backend.save(key, None);
        }
    }

    /// A first-use key must survive a restart before we can rely on the pin.
    pub(crate) fn persisted(&self, key: &str) -> bool {
        self.get(key).is_some_and(|value| {
            self.backend
                .load()
                .get(key)
                .is_some_and(|saved| saved == value)
        })
    }

    /// Bytes held, keys and values together.
    pub fn used_bytes(&self) -> usize {
        self.used
    }

    /// The bound.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// A [`KvBackend`] in one JSON file, written whole and renamed into place on every change: the
/// hub keeps each plugin's store in its data folder, so paths survive a restart.
#[derive(Debug)]
pub struct FileKv {
    path: std::path::PathBuf,
    lock: Mutex<()>,
}

impl FileKv {
    /// The store kept at `path`.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    fn read(&self) -> BTreeMap<String, Vec<u8>> {
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return BTreeMap::new();
        };
        let raw: BTreeMap<String, String> = serde_json::from_str(&text).unwrap_or_default();
        raw.into_iter()
            .filter_map(|(key, hex)| {
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
                    .collect::<Option<Vec<u8>>>()?;
                Some((key, bytes))
            })
            .collect()
    }
}

impl KvBackend for FileKv {
    fn load(&self) -> BTreeMap<String, Vec<u8>> {
        let _guard = self.lock.lock();
        self.read()
    }

    fn save(&self, key: &str, value: Option<&[u8]>) {
        let _guard = self.lock.lock();
        let mut entries = self.read();
        match value {
            Some(value) => {
                entries.insert(key.to_string(), value.to_vec());
            }
            None => {
                entries.remove(key);
            }
        }
        let raw: BTreeMap<&String, String> = entries
            .iter()
            .map(|(k, v)| (k, v.iter().map(|b| format!("{b:02x}")).collect()))
            .collect();
        let Ok(text) = serde_json::to_vec(&raw) else {
            return;
        };
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let temporary = self.path.with_extension("json.new");
        let written =
            std::fs::write(&temporary, text).and_then(|()| std::fs::rename(&temporary, &self.path));
        if let Err(err) = written {
            tracing::warn!(file = %self.path.display(), error = %err, "could not keep a plugin's store");
        }
    }
}
