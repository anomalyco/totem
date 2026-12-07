//! Vault-backed controller [`ControllerPairingStore`].
//!
//! Holds exactly what [`FileControllerStore`] holds (this controller's Ed25519 long-term
//! key and every pinned accessory public key) as one sealed [`VaultSlot`] entry, so the keys
//! are encrypted at rest by Totem's vault and ride its encrypted backup.
//!
//! The payload is the same JSON document `homekit-controller-pairings.json` holds, which
//! makes the move from the file ([`VaultControllerStore::migrate_from_file_if_present`]) a
//! straight copy. Every change builds the new state privately, seals it, and only then
//! publishes it, so a failed vault write changes nothing.

use std::path::Path;

use serde::{Deserializer, Serializer};
use subtle::ConstantTimeEq as _;
use totem_adapter_homekit::vault_slot::{
    read_pairing_file, remove_migrated_file, MigrationOutcome, VaultSlot,
};

use super::*;

/// The sealed payload: the same JSON shape as the controller pairing file.
#[derive(Serialize, Deserialize)]
struct SealedControllerState {
    controller_id: Vec<u8>,
    #[serde(serialize_with = "ser_key", deserialize_with = "de_key")]
    secret_key: Zeroizing<[u8; 32]>,
    #[serde(default)]
    accessories: Vec<PairedAccessory>,
}

fn ser_key<S: Serializer>(value: &Zeroizing<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error> {
    value.as_slice().serialize(serializer)
}

fn de_key<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Zeroizing<[u8; 32]>, D::Error> {
    let bytes = Zeroizing::new(Vec::<u8>::deserialize(deserializer)?);
    bytes
        .as_slice()
        .try_into()
        .map(Zeroizing::new)
        .map_err(|_| serde::de::Error::custom("expected exactly 32 long-term key bytes"))
}

/// A parsed, canonical controller state: a valid identity and at most
/// [`MAX_PAIRED_ACCESSORIES`] valid pairings keyed by accessory id.
#[derive(Clone)]
struct ControllerState {
    identity: Arc<ControllerIdentity>,
    accessories: BTreeMap<String, PairedAccessory>,
}

impl ControllerState {
    /// Parse, don't validate: either every field is usable or there is no state.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let sealed: SealedControllerState = serde_json::from_slice(bytes).ok()?;
        if sealed.accessories.len() > MAX_PAIRED_ACCESSORIES {
            return None;
        }
        let identity =
            ControllerIdentity::from_secret_bytes(sealed.controller_id, *sealed.secret_key).ok()?;
        let mut accessories = BTreeMap::new();
        for accessory in sealed.accessories {
            validate_accessory(&accessory).ok()?;
            accessories.insert(hex_key(&accessory.accessory_id), accessory);
        }
        Some(Self {
            identity: Arc::new(identity),
            accessories,
        })
    }

    fn serialize(&self) -> Result<Zeroizing<Vec<u8>>, ControllerStoreError> {
        let sealed = SealedControllerState {
            controller_id: self.identity.id().to_vec(),
            secret_key: Zeroizing::new(*self.identity.secret_bytes()),
            accessories: self.accessories.values().cloned().collect(),
        };
        Ok(Zeroizing::new(serde_json::to_vec(&sealed)?))
    }

    fn same_identity(&self, other: &Self) -> bool {
        self.identity.id() == other.identity.id()
            && bool::from(
                self.identity
                    .secret_bytes()
                    .ct_eq(other.identity.secret_bytes()),
            )
    }
}

/// Controller pairing store sealed in Totem's vault (see the module documentation).
pub struct VaultControllerStore {
    slot: VaultSlot,
    identity: Arc<ControllerIdentity>,
    accessories: RwLock<BTreeMap<String, PairedAccessory>>,
    /// Serializes "copy -> seal -> publish" across every mutator.
    persist: parking_lot::Mutex<()>,
}

/// The same store under the name the bridge crate uses for its vault store.
pub type VaultPairingStore = VaultControllerStore;

impl VaultControllerStore {
    fn from_state(slot: VaultSlot, state: ControllerState) -> Self {
        Self {
            slot,
            identity: state.identity,
            accessories: RwLock::new(state.accessories),
            persist: parking_lot::Mutex::new(()),
        }
    }

    fn load_sealed(slot: &VaultSlot) -> Result<Option<ControllerState>, ControllerStoreError> {
        match slot.load()? {
            Some(bytes) => ControllerState::parse(&bytes)
                .map(Some)
                .ok_or(ControllerStoreError::VaultDamaged),
            None => Ok(None),
        }
    }

    fn create(slot: VaultSlot, controller_id: Vec<u8>) -> Result<Self, ControllerStoreError> {
        let state = ControllerState {
            identity: Arc::new(ControllerIdentity::generate(controller_id)?),
            accessories: BTreeMap::new(),
        };
        slot.store(&state.serialize()?)?;
        Ok(Self::from_state(slot, state))
    }

    /// Loads this controller's identity and pairings from the vault, or creates and seals a
    /// fresh identity for `controller_id`.
    ///
    /// A damaged entry is refused with [`ControllerStoreError::VaultDamaged`] and left as it
    /// is: it is never replaced by a fresh identity, which would orphan every pairing.
    pub fn load_or_create(
        slot: VaultSlot,
        controller_id: impl Into<Vec<u8>>,
    ) -> Result<Self, ControllerStoreError> {
        match Self::load_sealed(&slot)? {
            Some(state) => Ok(Self::from_state(slot, state)),
            None => Self::create(slot, controller_id.into()),
        }
    }

    /// Moves an existing `0600` controller pairing file at `file` into the vault.
    ///
    /// Same rules as the bridge's
    /// [`totem_adapter_homekit::VaultPairingStore::migrate_from_file_if_present`]: a file
    /// alone is parsed (a damaged one is refused with [`ControllerStoreError::FileDamaged`]),
    /// sealed, read back, compared and only then deleted; a vault entry wins over a left-over
    /// file of the same identity, which is deleted; two different identities are a
    /// [`ControllerStoreError::MigrationConflict`] and neither is touched.
    pub fn migrate_from_file_if_present(
        slot: VaultSlot,
        file: impl AsRef<Path>,
        controller_id: impl Into<Vec<u8>>,
    ) -> Result<(Self, MigrationOutcome), ControllerStoreError> {
        let file = file.as_ref();
        let sealed = Self::load_sealed(&slot)?;
        let from_file = match read_pairing_file(file)? {
            Some(bytes) => {
                Some(ControllerState::parse(&bytes).ok_or(ControllerStoreError::FileDamaged)?)
            }
            None => None,
        };
        match (sealed, from_file) {
            (Some(state), None) => Ok((
                Self::from_state(slot, state),
                MigrationOutcome::AlreadyInVault,
            )),
            (Some(state), Some(stale)) => {
                if !state.same_identity(&stale) {
                    return Err(ControllerStoreError::MigrationConflict);
                }
                let file_removed = remove_migrated_file(file);
                Ok((
                    Self::from_state(slot, state),
                    MigrationOutcome::StaleFileRemoved { file_removed },
                ))
            }
            (None, Some(state)) => {
                slot.store(&state.serialize()?)?;
                let back = Self::load_sealed(&slot)?.ok_or(ControllerStoreError::VaultDamaged)?;
                if !state.same_identity(&back) || state.accessories != back.accessories {
                    return Err(ControllerStoreError::VaultDamaged);
                }
                let pairings = back.accessories.len();
                let file_removed = remove_migrated_file(file);
                tracing::info!(
                    pairings,
                    file_removed,
                    "moved the HomeKit controller pairings from the pairing file into the vault"
                );
                Ok((
                    Self::from_state(slot, back),
                    MigrationOutcome::Migrated {
                        pairings,
                        file_removed,
                    },
                ))
            }
            (None, None) => Ok((
                Self::create(slot, controller_id.into())?,
                MigrationOutcome::Created,
            )),
        }
    }

    /// The vault entry this store seals its state in.
    pub fn slot(&self) -> &VaultSlot {
        &self.slot
    }

    /// Applies `mutate` to a private copy of the pairings, seals it, then publishes it.
    ///
    /// `Ok(false)` from `mutate` means nothing changed: nothing is sealed.
    fn apply(
        &self,
        mutate: impl FnOnce(
            &mut BTreeMap<String, PairedAccessory>,
        ) -> Result<bool, ControllerStoreError>,
    ) -> Result<bool, ControllerStoreError> {
        let _persist = self.persist.lock();
        let mut next = self.accessories.read().clone();
        if !mutate(&mut next)? {
            return Ok(false);
        }
        let state = ControllerState {
            identity: Arc::clone(&self.identity),
            accessories: next,
        };
        self.slot.store(&state.serialize()?)?;
        *self.accessories.write() = state.accessories;
        Ok(true)
    }
}

/// Redacted: the long-term secret key and accessory keys are never printed.
impl fmt::Debug for VaultControllerStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultControllerStore")
            .field("slot", &self.slot)
            .field("identity", &self.identity)
            .field("paired_accessories", &self.accessories.read().len())
            .finish()
    }
}

impl ControllerPairingStore for VaultControllerStore {
    fn identity(&self) -> Arc<ControllerIdentity> {
        Arc::clone(&self.identity)
    }

    fn get_accessory(&self, accessory_id: &[u8]) -> Option<PairedAccessory> {
        self.accessories.read().get(&hex_key(accessory_id)).cloned()
    }

    fn put_accessory(&self, accessory: PairedAccessory) -> Result<(), ControllerStoreError> {
        validate_accessory(&accessory)?;
        let key = hex_key(&accessory.accessory_id);
        self.apply(|accessories| {
            if accessories.len() >= MAX_PAIRED_ACCESSORIES && !accessories.contains_key(&key) {
                return Err(ControllerStoreError::Full);
            }
            accessories.insert(key, accessory);
            Ok(true)
        })
        .map(|_| ())
    }

    fn remove_accessory(&self, accessory_id: &[u8]) -> Result<bool, ControllerStoreError> {
        let key = hex_key(accessory_id);
        self.apply(|accessories| Ok(accessories.remove(&key).is_some()))
    }

    fn list_accessories(&self) -> Vec<PairedAccessory> {
        self.accessories.read().values().cloned().collect()
    }

    fn is_paired(&self) -> bool {
        !self.accessories.read().is_empty()
    }
}
