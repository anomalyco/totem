//! A plugin's private key-value store, bounded by its [`totem_core::SandboxCapability::Kv`]:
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

    /// Bytes held, keys and values together.
    pub fn used_bytes(&self) -> usize {
        self.used
    }

    /// The bound.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}
