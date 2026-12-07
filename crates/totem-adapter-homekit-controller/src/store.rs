//! Adapter-owned controller-side HomeKit pairing store.
//!
//! The core knows and stores nothing: **zero secrets ever enter
//! `totem-core`**. The Controller's Ed25519 long-term secret key
//! (`ControllerLTSK`), every learned accessory LTPK and configuration mapping
//! live exclusively inside this crate.
//!
//! Two implementations are provided:
//! - [`InMemoryControllerStore`] for tests and ephemeral setups.
//! - [`FileControllerStore`] for real deployments, writing atomically through a
//!   `0600` temporary file followed by `rename()` in the target directory, so a
//!   permission window never exists on disk.
//!
//! Both enforce [`MAX_PAIRED_ACCESSORIES`] so a malicious or buggy accessory
//! cannot grow the store without bound.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey};
use parking_lot::RwLock;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use totem_adapter_homekit::vault_slot::VaultSlotError;

pub mod vault;

pub use vault::{VaultControllerStore, VaultPairingStore};

/// Hard cap on how many accessory pairings this Controller will remember.
pub const MAX_PAIRED_ACCESSORIES: usize = 64;

/// Hard cap on the length of an accessory pairing identifier.
pub const MAX_ACCESSORY_ID_LEN: usize = 128;

/// Hard cap on the length of a stored accessory label (display only).
pub const MAX_LABEL_LEN: usize = 96;

/// Errors surfaced by controller-owned pairing stores.
#[derive(Debug, Error)]
pub enum ControllerStoreError {
    #[error("I/O error in controller store: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error in controller store: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("controller store is full (max {MAX_PAIRED_ACCESSORIES} paired accessories)")]
    Full,

    #[error("invalid accessory identifier of length {0}")]
    InvalidAccessoryId(usize),

    #[error("invalid controller identifier of length {0}")]
    InvalidControllerId(usize),

    #[error("invalid accessory label")]
    InvalidLabel,

    #[error("controller store file contains too many accessories (max {MAX_PAIRED_ACCESSORIES})")]
    TooManyAccessories,

    #[error("controller store file contains a structurally invalid identity")]
    InvalidIdentity,

    /// The sealed controller entry in the vault cannot be read back. It is left as it is
    /// and is never replaced with a fresh identity.
    #[error("the HomeKit controller entry in the vault is damaged; restore it from a vault backup, or delete it and pair the accessories again")]
    VaultDamaged,

    /// The controller pairing file being moved into the vault cannot be read back. It is
    /// left as it is and nothing is sealed from it.
    #[error("the HomeKit controller pairing file is damaged; it was left as it is and nothing was moved into the vault")]
    FileDamaged,

    /// The vault could not read or write the controller entry.
    #[error("vault error in controller store: {0}")]
    Vault(#[from] VaultSlotError),

    /// A controller pairing file and the vault hold two different controller identities.
    #[error("the HomeKit controller pairing file and the vault hold two different controller identities; nothing was changed")]
    MigrationConflict,
}

/// Long-term identity of *this* HomeKit Controller (the Totem adapter).
///
/// The Ed25519 secret key is held inside [`Zeroizing`] so it is wiped when the
/// identity is dropped, and [`fmt::Debug`] never prints secret bytes.
#[derive(Clone)]
pub struct ControllerIdentity {
    controller_id: Vec<u8>,
    secret_key: Zeroizing<[u8; 32]>,
}

impl ControllerIdentity {
    /// Generates a fresh Ed25519 identity for `controller_id`.
    pub fn generate(controller_id: impl Into<Vec<u8>>) -> Result<Self, ControllerStoreError> {
        let controller_id = controller_id.into();
        validate_controller_id(&controller_id)?;
        let signing_key = SigningKey::generate(&mut rand_core::OsRng);
        Ok(Self {
            controller_id,
            secret_key: Zeroizing::new(signing_key.to_bytes()),
        })
    }

    /// Reconstructs an identity from persisted secret bytes.
    pub fn from_secret_bytes(
        controller_id: Vec<u8>,
        secret_key: [u8; 32],
    ) -> Result<Self, ControllerStoreError> {
        validate_controller_id(&controller_id)?;
        Ok(Self {
            controller_id,
            secret_key: Zeroizing::new(secret_key),
        })
    }

    /// Generates a random, URL-safe controller pairing identifier.
    pub fn random_id() -> Vec<u8> {
        let mut bytes = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut bytes);
        let mut id = String::with_capacity(16 + 32);
        id.push_str("totem-homekit-controller-");
        for byte in bytes {
            id.push_str(&format!("{byte:02x}"));
        }
        id.into_bytes()
    }

    /// Returns the `ControllerPairingID` sent in Pair-Setup M5 and Pair-Verify M3.
    pub fn id(&self) -> &[u8] {
        &self.controller_id
    }

    /// Returns the Ed25519 long-term signing key (`ControllerLTSK`).
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.secret_key)
    }

    /// Returns the Ed25519 long-term public key (`ControllerLTPK`).
    pub fn ltpk(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    /// Signs `message` with the Controller long-term secret key.
    ///
    /// The reconstructed signing key lives only for the duration of this call.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key().sign(message)
    }

    /// Returns the raw secret bytes for persistence (never logged or emitted).
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret_key
    }
}

impl fmt::Debug for ControllerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerIdentity")
            .field("controller_id", &short_hex(&self.controller_id))
            .field("ltpk", &hex_prefix(&self.ltpk(), 4))
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

/// An accessory this Controller has paired with (or is allowed to pair with).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedAccessory {
    /// `AccessoryPairingID` learned from Pair-Setup M6.
    pub accessory_id: Vec<u8>,
    /// `AccessoryLTPK` learned from Pair-Setup M6 and pinned on every reconnect.
    pub ltpk: [u8; 32],
    /// Human-readable label for operators and diagnostics (no secrets).
    pub label: String,
}

impl PairedAccessory {
    /// Builds a validated pairing record.
    pub fn new(
        accessory_id: Vec<u8>,
        ltpk: [u8; 32],
        label: impl Into<String>,
    ) -> Result<Self, ControllerStoreError> {
        let accessory = Self {
            accessory_id,
            ltpk,
            label: label.into(),
        };
        validate_accessory(&accessory)?;
        Ok(accessory)
    }
}

impl fmt::Debug for PairedAccessory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The LTPK is a public key, but it is still redacted so pairing material
        // can never be replayed from a log line.
        f.debug_struct("PairedAccessory")
            .field("accessory_id", &short_hex(&self.accessory_id))
            .field("ltpk", &"<redacted>")
            .field("label", &self.label)
            .finish()
    }
}

/// Pluggable, adapter-owned storage for Controller identity and accessory pairings.
pub trait ControllerPairingStore: Send + Sync + 'static {
    /// Returns this Controller's long-term identity.
    fn identity(&self) -> Arc<ControllerIdentity>;

    /// Looks up a paired accessory by its `AccessoryPairingID`.
    fn get_accessory(&self, accessory_id: &[u8]) -> Option<PairedAccessory>;

    /// Inserts or replaces a paired accessory (bounded by [`MAX_PAIRED_ACCESSORIES`]).
    fn put_accessory(&self, accessory: PairedAccessory) -> Result<(), ControllerStoreError>;

    /// Removes a paired accessory, returning `true` when it existed.
    fn remove_accessory(&self, accessory_id: &[u8]) -> Result<bool, ControllerStoreError>;

    /// Lists all paired accessories in deterministic `accessory_id` order.
    fn list_accessories(&self) -> Vec<PairedAccessory>;

    /// Returns `true` when at least one accessory pairing is stored.
    fn is_paired(&self) -> bool {
        !self.list_accessories().is_empty()
    }

    /// Returns the default accessory used when the configuration does not pin one.
    fn primary_accessory(&self) -> Option<PairedAccessory> {
        self.list_accessories().into_iter().next()
    }
}

/// Pure in-memory controller store (ideal for tests and ephemeral Controllers).
pub struct InMemoryControllerStore {
    identity: Arc<ControllerIdentity>,
    accessories: RwLock<BTreeMap<String, PairedAccessory>>,
}

impl InMemoryControllerStore {
    /// Creates an empty store with a freshly generated Controller identity.
    pub fn new(controller_id: impl Into<Vec<u8>>) -> Result<Self, ControllerStoreError> {
        Ok(Self {
            identity: Arc::new(ControllerIdentity::generate(controller_id)?),
            accessories: RwLock::new(BTreeMap::new()),
        })
    }

    /// Creates a store from an existing identity (for reconnects sharing state).
    pub fn with_identity(identity: ControllerIdentity) -> Self {
        Self {
            identity: Arc::new(identity),
            accessories: RwLock::new(BTreeMap::new()),
        }
    }
}

impl ControllerPairingStore for InMemoryControllerStore {
    fn identity(&self) -> Arc<ControllerIdentity> {
        Arc::clone(&self.identity)
    }

    fn get_accessory(&self, accessory_id: &[u8]) -> Option<PairedAccessory> {
        self.accessories.read().get(&hex_key(accessory_id)).cloned()
    }

    fn put_accessory(&self, accessory: PairedAccessory) -> Result<(), ControllerStoreError> {
        validate_accessory(&accessory)?;
        let key = hex_key(&accessory.accessory_id);
        let mut guard = self.accessories.write();
        if guard.len() >= MAX_PAIRED_ACCESSORIES && !guard.contains_key(&key) {
            return Err(ControllerStoreError::Full);
        }
        guard.insert(key, accessory);
        Ok(())
    }

    fn remove_accessory(&self, accessory_id: &[u8]) -> Result<bool, ControllerStoreError> {
        Ok(self
            .accessories
            .write()
            .remove(&hex_key(accessory_id))
            .is_some())
    }

    fn list_accessories(&self) -> Vec<PairedAccessory> {
        self.accessories.read().values().cloned().collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedControllerState {
    controller_id: Vec<u8>,
    secret_key: [u8; 32],
    #[serde(default)]
    accessories: Vec<PairedAccessory>,
}

/// File-backed controller store with `0600` permissions and atomic replacement.
pub struct FileControllerStore {
    path: PathBuf,
    identity: Arc<ControllerIdentity>,
    accessories: RwLock<BTreeMap<String, PairedAccessory>>,
}

impl FileControllerStore {
    /// Loads an existing store from `path`, or creates and persists a fresh identity.
    pub fn load_or_create(
        path: impl AsRef<Path>,
        controller_id: impl Into<Vec<u8>>,
    ) -> Result<Self, ControllerStoreError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let bytes = std::fs::read(&path)?;
            let persisted: PersistedControllerState = serde_json::from_slice(&bytes)?;
            if persisted.accessories.len() > MAX_PAIRED_ACCESSORIES {
                return Err(ControllerStoreError::TooManyAccessories);
            }
            let identity = ControllerIdentity::from_secret_bytes(
                persisted.controller_id,
                persisted.secret_key,
            )?;
            let mut accessories = BTreeMap::new();
            for accessory in persisted.accessories {
                validate_accessory(&accessory)?;
                accessories.insert(hex_key(&accessory.accessory_id), accessory);
            }
            return Ok(Self {
                path,
                identity: Arc::new(identity),
                accessories: RwLock::new(accessories),
            });
        }

        let store = Self {
            path,
            identity: Arc::new(ControllerIdentity::generate(controller_id)?),
            accessories: RwLock::new(BTreeMap::new()),
        };
        store.flush()?;
        Ok(store)
    }

    /// Atomically persists the store through a `0600` sibling temp file + `rename()`.
    fn flush(&self) -> Result<(), ControllerStoreError> {
        let snapshot = PersistedControllerState {
            controller_id: self.identity.id().to_vec(),
            secret_key: *self.identity.secret_bytes(),
            accessories: self.accessories.read().values().cloned().collect(),
        };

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
            .unwrap_or("homekit-controller.json");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", uuid::Uuid::now_v7()));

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
            return Err(ControllerStoreError::Io(err));
        }

        Ok(())
    }
}

impl ControllerPairingStore for FileControllerStore {
    fn identity(&self) -> Arc<ControllerIdentity> {
        Arc::clone(&self.identity)
    }

    fn get_accessory(&self, accessory_id: &[u8]) -> Option<PairedAccessory> {
        self.accessories.read().get(&hex_key(accessory_id)).cloned()
    }

    fn put_accessory(&self, accessory: PairedAccessory) -> Result<(), ControllerStoreError> {
        validate_accessory(&accessory)?;
        let key = hex_key(&accessory.accessory_id);
        {
            let mut guard = self.accessories.write();
            if guard.len() >= MAX_PAIRED_ACCESSORIES && !guard.contains_key(&key) {
                return Err(ControllerStoreError::Full);
            }
            guard.insert(key, accessory);
        }
        self.flush()
    }

    fn remove_accessory(&self, accessory_id: &[u8]) -> Result<bool, ControllerStoreError> {
        let removed = self
            .accessories
            .write()
            .remove(&hex_key(accessory_id))
            .is_some();
        if removed {
            self.flush()?;
        }
        Ok(removed)
    }

    fn list_accessories(&self) -> Vec<PairedAccessory> {
        self.accessories.read().values().cloned().collect()
    }
}

fn validate_controller_id(controller_id: &[u8]) -> Result<(), ControllerStoreError> {
    if controller_id.is_empty() || controller_id.len() > MAX_ACCESSORY_ID_LEN {
        return Err(ControllerStoreError::InvalidControllerId(
            controller_id.len(),
        ));
    }
    Ok(())
}

fn validate_accessory(accessory: &PairedAccessory) -> Result<(), ControllerStoreError> {
    if accessory.accessory_id.is_empty() || accessory.accessory_id.len() > MAX_ACCESSORY_ID_LEN {
        return Err(ControllerStoreError::InvalidAccessoryId(
            accessory.accessory_id.len(),
        ));
    }
    if accessory.label.len() > MAX_LABEL_LEN
        || !accessory
            .label
            .chars()
            .all(|c| c.is_ascii_graphic() || c == ' ')
    {
        return Err(ControllerStoreError::InvalidLabel);
    }
    Ok(())
}

fn hex_key(accessory_id: &[u8]) -> String {
    let mut out = String::with_capacity(accessory_id.len() * 2);
    for byte in accessory_id {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_prefix(bytes: &[u8], limit: usize) -> String {
    let mut out = String::with_capacity(limit * 2);
    for byte in bytes.iter().take(limit) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn short_hex(bytes: &[u8]) -> String {
    if bytes.len() <= 8 {
        hex_prefix(bytes, 8)
    } else {
        format!("{}..({} bytes)", hex_prefix(bytes, 6), bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_path() -> PathBuf {
        std::env::temp_dir()
            .join(format!("totem-hkctl-test-{}", uuid::Uuid::now_v7()))
            .join("controller.json")
    }

    #[test]
    fn in_memory_store_round_trips_and_bounds_capacity() {
        let store = InMemoryControllerStore::new("totem-test-controller").expect("store");
        assert!(!store.is_paired());

        for index in 0..MAX_PAIRED_ACCESSORIES {
            store
                .put_accessory(
                    PairedAccessory::new(
                        format!("accessory-{index}").into_bytes(),
                        [index as u8; 32],
                        "test",
                    )
                    .expect("accessory"),
                )
                .expect("put accessory");
        }
        assert_eq!(store.list_accessories().len(), MAX_PAIRED_ACCESSORIES);

        let overflow = store.put_accessory(
            PairedAccessory::new(b"one-too-many".to_vec(), [0u8; 32], "test").expect("accessory"),
        );
        assert!(matches!(overflow, Err(ControllerStoreError::Full)));

        // Replacing an existing pairing is always allowed.
        store
            .put_accessory(
                PairedAccessory::new(b"accessory-0".to_vec(), [9u8; 32], "renamed")
                    .expect("accessory"),
            )
            .expect("replace existing");
        assert_eq!(
            store
                .get_accessory(b"accessory-0")
                .expect("accessory lookup")
                .label,
            "renamed"
        );

        assert!(store.remove_accessory(b"accessory-1").expect("remove"));
        assert!(!store.remove_accessory(b"accessory-1").expect("remove"));
    }

    #[test]
    fn file_store_persists_identity_and_pairings_atomically() {
        let path = temp_store_path();
        let store = FileControllerStore::load_or_create(&path, "totem-file-controller")
            .expect("create store");
        store
            .put_accessory(
                PairedAccessory::new(b"accessory-a".to_vec(), [7u8; 32], "file test")
                    .expect("accessory"),
            )
            .expect("put accessory");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "controller store must be 0600");
        }

        let controller_id = store.identity().id().to_vec();
        let ltpk = store.identity().ltpk();
        drop(store);

        let reloaded =
            FileControllerStore::load_or_create(&path, "ignored-on-load").expect("reload store");
        assert_eq!(reloaded.identity().id(), controller_id.as_slice());
        assert_eq!(reloaded.identity().ltpk(), ltpk);
        assert_eq!(reloaded.list_accessories().len(), 1);
        assert_eq!(
            reloaded
                .get_accessory(b"accessory-a")
                .expect("pairing")
                .ltpk,
            [7u8; 32]
        );

        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn debug_output_never_contains_secret_bytes_or_ltpk() {
        let identity = ControllerIdentity::generate("totem-debug-controller").expect("identity");
        let secret_hex = hex_prefix(identity.secret_bytes(), 32);
        let identity_debug = format!("{identity:?}");
        assert!(identity_debug.contains("<redacted>"));
        assert!(!identity_debug.contains(&secret_hex));

        let accessory =
            PairedAccessory::new(b"accessory-debug".to_vec(), [0xABu8; 32], "debug").expect("acc");
        let accessory_debug = format!("{accessory:?}");
        assert!(accessory_debug.contains("<redacted>"));
        assert!(!accessory_debug.to_ascii_lowercase().contains("ababab"));
    }

    #[test]
    fn rejects_invalid_accessory_identifiers_and_labels() {
        assert!(PairedAccessory::new(Vec::new(), [0u8; 32], "empty").is_err());
        assert!(
            PairedAccessory::new(vec![0u8; MAX_ACCESSORY_ID_LEN + 1], [0u8; 32], "long").is_err()
        );
        assert!(
            PairedAccessory::new(b"ok".to_vec(), [0u8; 32], "x".repeat(MAX_LABEL_LEN + 1)).is_err()
        );
        assert!(PairedAccessory::new(b"ok".to_vec(), [0u8; 32], "bad\nlabel").is_err());
    }
}
