//! Adapter-owned HomeKit pairing and AID persistence store.
//!
//! Strictly obeys Totem Principle 8 & Rule 6: **zero secrets or pairing keys ever
//! enter `totem-core`**. All Ed25519 long-term keys, setup codes, paired Apple Home
//! controller records, and stable `ThingId -> AID` assignments live exclusively
//! inside the adapter-owned `PairingStore`.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ed25519_dalek::{SigningKey, VerifyingKey};
use parking_lot::RwLock;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use totem_core::ThingId;
use uuid::Uuid;

use crate::tlv8::PairingPermissions;

/// Errors returned by `PairingStore` implementations.
#[derive(Debug, Error)]
pub enum PairingStoreError {
    #[error("invalid setup code format '{0}': expected XXX-XX-XXX digits")]
    InvalidSetupCode(String),

    #[error("invalid controller public key length: expected 32, got {0}")]
    InvalidPublicKeyLength(usize),

    #[error("I/O error in pairing store: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error in pairing store: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Validates that `code` matches HAP setup code format `XXX-XX-XXX` (ASCII digits).
pub fn validate_setup_code(code: &str) -> Result<(), PairingStoreError> {
    let bytes = code.as_bytes();
    if bytes.len() != 10 || bytes[3] != b'-' || bytes[6] != b'-' {
        return Err(PairingStoreError::InvalidSetupCode(code.to_string()));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if idx == 3 || idx == 6 {
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(PairingStoreError::InvalidSetupCode(code.to_string()));
        }
    }
    Ok(())
}

/// Generates a random valid MAC-formatted HAP bridge Device ID (`XX:XX:XX:XX:XX:XX`).
pub fn generate_pairing_id() -> String {
    let mut bytes = [0u8; 6];
    rand_core::OsRng.fill_bytes(&mut bytes);
    // Set locally administered unicast bit for clean virtual MAC semantics.
    bytes[0] = (bytes[0] | 0x02) & 0xFE;
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

/// Bridge long-term Ed25519 identity and HAP configuration number.
#[derive(Clone)]
pub struct BridgeIdentity {
    /// HAP Device ID (`XX:XX:XX:XX:XX:XX`) used as `AccessoryPairingID` and mDNS `id`.
    pub pairing_id: String,
    /// Bridge Ed25519 long-term signing key (`AccessoryLTSK`).
    pub signing_key: SigningKey,
    /// Current HAP configuration number (`c#`), starting at 1 and incrementing on topology change.
    pub config_number: u32,
}

impl BridgeIdentity {
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

/// A paired Apple Home controller stored by the bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedController {
    /// Controller pairing identifier (`iOSDevicePairingID`, UTF-8 or opaque bytes).
    pub id: Vec<u8>,
    /// Controller Ed25519 long-term public key (`iOSDeviceLTPK`, 32 bytes).
    pub ltpk: [u8; 32],
    /// Controller permission level (`Admin` or `RegularUser`).
    pub permissions: PairingPermissions,
}

impl PairedController {
    pub fn verifying_key(&self) -> Result<VerifyingKey, PairingStoreError> {
        VerifyingKey::from_bytes(&self.ltpk)
            .map_err(|_| PairingStoreError::InvalidPublicKeyLength(32))
    }
}

/// Persisted `ThingId -> AID` assignment entry ensuring bridged accessories never renumber on restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedAidEntry {
    thing_id: ThingId,
    aid: u64,
}

/// Pluggable adapter-owned storage for HAP bridge identity, paired controllers,
/// and persisted `ThingId -> AID` assignments.
pub trait PairingStore: Send + Sync + 'static {
    fn bridge_identity(&self) -> BridgeIdentity;
    fn setup_code(&self) -> String;
    fn get_pairing(&self, controller_id: &[u8]) -> Option<PairedController>;
    fn put_pairing(&self, controller: PairedController) -> Result<(), PairingStoreError>;
    fn remove_pairing(&self, controller_id: &[u8]) -> Result<bool, PairingStoreError>;
    /// Removes every stored pairing and returns the removed controller IDs.
    fn clear_all_pairings(&self) -> Result<Vec<Vec<u8>>, PairingStoreError>;
    fn list_pairings(&self) -> Vec<PairedController>;
    fn is_paired(&self) -> bool {
        !self.list_pairings().is_empty()
    }
    fn bump_config_number(&self) -> u32;

    /// Loads all persisted `ThingId -> AID` assignments so restarts keep stable HAP AIDs.
    fn load_aid_assignments(&self) -> HashMap<ThingId, u64>;
    /// Persists a `ThingId -> AID` assignment.
    fn save_aid_assignment(&self, thing_id: ThingId, aid: u64) -> Result<(), PairingStoreError>;
    /// Removes any persisted assignment currently bound to `aid` (used only on slot reclamation).
    fn remove_aid_assignment(&self, aid: u64) -> Result<(), PairingStoreError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    pairing_id: String,
    secret_key_bytes: [u8; 32],
    setup_code: String,
    config_number: u32,
    controllers: BTreeMap<String, PairedController>,
    #[serde(default)]
    aid_assignments: Vec<PersistedAidEntry>,
}

impl PersistedState {
    fn new(pairing_id: String, setup_code: String) -> Result<Self, PairingStoreError> {
        validate_setup_code(&setup_code)?;
        let signing_key = SigningKey::generate(&mut rand_core::OsRng);
        Ok(Self {
            pairing_id,
            secret_key_bytes: signing_key.to_bytes(),
            setup_code,
            config_number: 1,
            controllers: BTreeMap::new(),
            aid_assignments: Vec::new(),
        })
    }

    fn key_for(controller_id: &[u8]) -> String {
        let mut out = String::with_capacity(controller_id.len() * 2);
        for b in controller_id {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn identity(&self) -> BridgeIdentity {
        BridgeIdentity {
            pairing_id: self.pairing_id.clone(),
            signing_key: SigningKey::from_bytes(&self.secret_key_bytes),
            config_number: self.config_number,
        }
    }

    fn aid_map(&self) -> HashMap<ThingId, u64> {
        self.aid_assignments
            .iter()
            .map(|e| (e.thing_id, e.aid))
            .collect()
    }

    fn set_aid(&mut self, thing_id: ThingId, aid: u64) {
        self.aid_assignments
            .retain(|e| e.thing_id != thing_id && e.aid != aid);
        self.aid_assignments.push(PersistedAidEntry { thing_id, aid });
    }

    fn remove_aid(&mut self, aid: u64) -> bool {
        let before = self.aid_assignments.len();
        self.aid_assignments.retain(|e| e.aid != aid);
        self.aid_assignments.len() != before
    }
}

/// Pure in-memory `PairingStore` (ideal for ephemeral bridges and unit/integration tests).
pub struct InMemoryPairingStore {
    state: RwLock<PersistedState>,
}

impl InMemoryPairingStore {
    pub fn new(
        pairing_id: impl Into<String>,
        setup_code: impl Into<String>,
    ) -> Result<Self, PairingStoreError> {
        Ok(Self {
            state: RwLock::new(PersistedState::new(pairing_id.into(), setup_code.into())?),
        })
    }

    pub fn with_random_id(setup_code: impl Into<String>) -> Result<Self, PairingStoreError> {
        Self::new(generate_pairing_id(), setup_code)
    }
}

impl PairingStore for InMemoryPairingStore {
    fn bridge_identity(&self) -> BridgeIdentity {
        self.state.read().identity()
    }

    fn setup_code(&self) -> String {
        self.state.read().setup_code.clone()
    }

    fn get_pairing(&self, controller_id: &[u8]) -> Option<PairedController> {
        let key = PersistedState::key_for(controller_id);
        self.state.read().controllers.get(&key).cloned()
    }

    fn put_pairing(&self, controller: PairedController) -> Result<(), PairingStoreError> {
        let key = PersistedState::key_for(&controller.id);
        self.state.write().controllers.insert(key, controller);
        Ok(())
    }

    fn remove_pairing(&self, controller_id: &[u8]) -> Result<bool, PairingStoreError> {
        let key = PersistedState::key_for(controller_id);
        Ok(self.state.write().controllers.remove(&key).is_some())
    }

    fn clear_all_pairings(&self) -> Result<Vec<Vec<u8>>, PairingStoreError> {
        let mut guard = self.state.write();
        let removed: Vec<Vec<u8>> = guard
            .controllers
            .values()
            .map(|c| c.id.clone())
            .collect();
        guard.controllers.clear();
        Ok(removed)
    }

    fn list_pairings(&self) -> Vec<PairedController> {
        self.state.read().controllers.values().cloned().collect()
    }

    fn bump_config_number(&self) -> u32 {
        let mut guard = self.state.write();
        guard.config_number = if guard.config_number >= 65535 {
            1
        } else {
            guard.config_number + 1
        };
        guard.config_number
    }

    fn load_aid_assignments(&self) -> HashMap<ThingId, u64> {
        self.state.read().aid_map()
    }

    fn save_aid_assignment(&self, thing_id: ThingId, aid: u64) -> Result<(), PairingStoreError> {
        self.state.write().set_aid(thing_id, aid);
        Ok(())
    }

    fn remove_aid_assignment(&self, aid: u64) -> Result<(), PairingStoreError> {
        self.state.write().remove_aid(aid);
        Ok(())
    }
}

/// File-backed adapter-owned `PairingStore` storing Ed25519 bridge keys, paired
/// controller LTPKs, and stable `ThingId -> AID` assignments as JSON on local disk.
///
/// Writes atomically via a sibling temp file created directly with mode `0600` (on Unix)
/// followed by `sync_all()` and `rename()`, eliminating any permission-window exposure.
pub struct FilePairingStore {
    path: PathBuf,
    state: RwLock<PersistedState>,
}

impl FilePairingStore {
    /// Loads an existing pairing store from `path`, or initializes and persists a fresh one.
    pub fn load_or_create(
        path: impl AsRef<Path>,
        default_pairing_id: Option<String>,
        setup_code: impl Into<String>,
    ) -> Result<Self, PairingStoreError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let bytes = std::fs::read(&path)?;
            let persisted: PersistedState = serde_json::from_slice(&bytes)?;
            validate_setup_code(&persisted.setup_code)?;
            return Ok(Self {
                path,
                state: RwLock::new(persisted),
            });
        }

        let pairing_id = default_pairing_id.unwrap_or_else(generate_pairing_id);
        let persisted = PersistedState::new(pairing_id, setup_code.into())?;
        let store = Self {
            path,
            state: RwLock::new(persisted),
        };
        store.flush()?;
        Ok(store)
    }

    /// Atomically persists the store using a `0600` temp file in the target directory + rename.
    fn flush(&self) -> Result<(), PairingStoreError> {
        let snapshot = self.state.read().clone();
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;

        let json = serde_json::to_vec_pretty(&snapshot)?;
        let file_name = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("pairings.json");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::now_v7()));

        let write_result = (|| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(&json)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PairingStoreError::Io(err));
        }

        Ok(())
    }
}

impl PairingStore for FilePairingStore {
    fn bridge_identity(&self) -> BridgeIdentity {
        self.state.read().identity()
    }

    fn setup_code(&self) -> String {
        self.state.read().setup_code.clone()
    }

    fn get_pairing(&self, controller_id: &[u8]) -> Option<PairedController> {
        let key = PersistedState::key_for(controller_id);
        self.state.read().controllers.get(&key).cloned()
    }

    fn put_pairing(&self, controller: PairedController) -> Result<(), PairingStoreError> {
        let key = PersistedState::key_for(&controller.id);
        self.state.write().controllers.insert(key, controller);
        self.flush()
    }

    fn remove_pairing(&self, controller_id: &[u8]) -> Result<bool, PairingStoreError> {
        let key = PersistedState::key_for(controller_id);
        let removed = self.state.write().controllers.remove(&key).is_some();
        if removed {
            self.flush()?;
        }
        Ok(removed)
    }

    fn clear_all_pairings(&self) -> Result<Vec<Vec<u8>>, PairingStoreError> {
        let removed = {
            let mut guard = self.state.write();
            let ids: Vec<Vec<u8>> = guard
                .controllers
                .values()
                .map(|c| c.id.clone())
                .collect();
            guard.controllers.clear();
            ids
        };
        if !removed.is_empty() {
            self.flush()?;
        }
        Ok(removed)
    }

    fn list_pairings(&self) -> Vec<PairedController> {
        self.state.read().controllers.values().cloned().collect()
    }

    fn bump_config_number(&self) -> u32 {
        let next = {
            let mut guard = self.state.write();
            guard.config_number = if guard.config_number >= 65535 {
                1
            } else {
                guard.config_number + 1
            };
            guard.config_number
        };
        let _ = self.flush();
        next
    }

    fn load_aid_assignments(&self) -> HashMap<ThingId, u64> {
        self.state.read().aid_map()
    }

    fn save_aid_assignment(&self, thing_id: ThingId, aid: u64) -> Result<(), PairingStoreError> {
        self.state.write().set_aid(thing_id, aid);
        self.flush()
    }

    fn remove_aid_assignment(&self, aid: u64) -> Result<(), PairingStoreError> {
        let changed = self.state.write().remove_aid(aid);
        if changed {
            self.flush()?;
        }
        Ok(())
    }
}
