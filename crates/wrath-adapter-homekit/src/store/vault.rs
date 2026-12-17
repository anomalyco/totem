//! Vault-backed bridge [`PairingStore`].
//!
//! Holds exactly what [`FilePairingStore`] holds (the bridge's Ed25519 long-term key, the
//! setup code, paired Apple Home controllers, `c#`, `ThingId -> AID` assignments and the
//! wrong-code count) as one sealed [`VaultSlot`] entry, so the keys are encrypted at rest by
//! Wrath's vault and ride its encrypted backup.
//!
//! The payload is the same JSON document the pairing file holds, which makes the move from a
//! file ([`VaultPairingStore::migrate_from_file_if_present`]) a straight copy. Every change
//! follows the file store's discipline: build the new state privately, seal it, and only then
//! publish it in memory, so a failed vault write changes nothing.

use std::fmt;
use std::path::Path;

use subtle::ConstantTimeEq as _;

use super::*;
use crate::vault_slot::{read_pairing_file, remove_migrated_file, MigrationOutcome, VaultSlot};

/// Parses a sealed or file payload into a state this store can serve.
///
/// Parse, don't validate: the result is canonical (controller keys rebuilt from their ids,
/// `c#` clamped into `1..=65535`) and its setup code has the HAP shape, or there is no result.
fn parse_state(bytes: &[u8]) -> Option<PersistedState> {
    let mut state: PersistedState = serde_json::from_slice(bytes).ok()?;
    validate_setup_code(state.setup_code.as_str()).ok()?;
    if state.pairing_id.is_empty() {
        return None;
    }
    state.config_number = normalize_config_number(state.config_number);
    let controllers = std::mem::take(&mut state.controllers);
    state.controllers = controllers
        .into_values()
        .map(|controller| (PersistedState::key_for(&controller.id), controller))
        .collect();
    Some(state)
}

fn serialize_state(state: &PersistedState) -> Result<Zeroizing<Vec<u8>>, PairingStoreError> {
    Ok(Zeroizing::new(serde_json::to_vec(state)?))
}

/// `true` when both states hold the same bridge identity (Device ID and long-term key).
fn same_identity(a: &PersistedState, b: &PersistedState) -> bool {
    a.pairing_id == b.pairing_id && bool::from(a.secret_key_bytes.ct_eq(&*b.secret_key_bytes))
}

/// `true` when everything that matters for pairing survived a seal and read-back.
fn same_pairings(a: &PersistedState, b: &PersistedState) -> bool {
    same_identity(a, b)
        && a.controllers == b.controllers
        && a.config_number == b.config_number
        && a.topology_hash == b.topology_hash
        && a.setup_code.as_str() == b.setup_code.as_str()
        && a.aid_assignments == b.aid_assignments
        && a.failed_setup_attempts == b.failed_setup_attempts
}

/// Bridge pairing store sealed in Wrath's vault (see the module documentation).
pub struct VaultPairingStore {
    slot: VaultSlot,
    state: RwLock<PersistedState>,
    /// Serializes "copy -> seal -> publish" across every mutator.
    persist: Mutex<()>,
}

impl VaultPairingStore {
    fn from_state(slot: VaultSlot, state: PersistedState) -> Self {
        Self {
            slot,
            state: RwLock::new(state),
            persist: Mutex::new(()),
        }
    }

    /// Reads the sealed entry, refusing a damaged one with [`PairingStoreError::VaultDamaged`].
    fn load_sealed(slot: &VaultSlot) -> Result<Option<PersistedState>, PairingStoreError> {
        match slot.load()? {
            Some(bytes) => parse_state(&bytes)
                .map(Some)
                .ok_or(PairingStoreError::VaultDamaged),
            None => Ok(None),
        }
    }

    fn create(
        slot: VaultSlot,
        default_pairing_id: Option<String>,
        setup_code: String,
    ) -> Result<Self, PairingStoreError> {
        let pairing_id = default_pairing_id.unwrap_or_else(generate_pairing_id);
        let state = PersistedState::new(pairing_id, setup_code)?;
        slot.store(&serialize_state(&state)?)?;
        Ok(Self::from_state(slot, state))
    }

    /// Loads the bridge's pairings from the vault, or creates and seals a fresh identity.
    ///
    /// `default_pairing_id` and `setup_code` are used only when the entry does not exist yet.
    /// A damaged entry is refused with [`PairingStoreError::VaultDamaged`] and left as it is:
    /// it is never replaced by a fresh identity, which would silently unpair every controller.
    pub fn load_or_create(
        slot: VaultSlot,
        default_pairing_id: Option<String>,
        setup_code: impl Into<String>,
    ) -> Result<Self, PairingStoreError> {
        match Self::load_sealed(&slot)? {
            Some(state) => Ok(Self::from_state(slot, state)),
            None => Self::create(slot, default_pairing_id, setup_code.into()),
        }
    }

    /// Moves an existing `0600` pairing file at `file` into the vault, then serves from it.
    ///
    /// - Only a file: it is parsed (a damaged one is refused with
    ///   [`PairingStoreError::Damaged`] and nothing is sealed), sealed in one vault write,
    ///   read back and compared, and only then deleted. A crash at any point leaves the
    ///   pairings in the file, the vault, or both.
    /// - Only a vault entry: it is loaded.
    /// - Both, holding the same bridge identity: the vault is authoritative (it has every
    ///   change made since the move) and the left-over file is deleted, so a controller
    ///   removed after the move can never come back from it.
    /// - Both, holding different identities: [`PairingStoreError::MigrationConflict`], and
    ///   neither is touched.
    /// - Neither: a fresh identity is sealed, exactly like [`Self::load_or_create`].
    pub fn migrate_from_file_if_present(
        slot: VaultSlot,
        file: impl AsRef<Path>,
        default_pairing_id: Option<String>,
        setup_code: impl Into<String>,
    ) -> Result<(Self, MigrationOutcome), PairingStoreError> {
        let file = file.as_ref();
        let sealed = Self::load_sealed(&slot)?;
        let from_file = match read_pairing_file(file)? {
            Some(bytes) => Some(parse_state(&bytes).ok_or(PairingStoreError::Damaged)?),
            None => None,
        };
        match (sealed, from_file) {
            (Some(state), None) => Ok((
                Self::from_state(slot, state),
                MigrationOutcome::AlreadyInVault,
            )),
            (Some(state), Some(stale)) => {
                if !same_identity(&state, &stale) {
                    return Err(PairingStoreError::MigrationConflict);
                }
                let file_removed = remove_migrated_file(file);
                Ok((
                    Self::from_state(slot, state),
                    MigrationOutcome::StaleFileRemoved { file_removed },
                ))
            }
            (None, Some(state)) => {
                slot.store(&serialize_state(&state)?)?;
                let back = Self::load_sealed(&slot)?.ok_or(PairingStoreError::VaultDamaged)?;
                if !same_pairings(&state, &back) {
                    return Err(PairingStoreError::VaultDamaged);
                }
                let pairings = back.controllers.len();
                let file_removed = remove_migrated_file(file);
                tracing::info!(
                    pairings,
                    file_removed,
                    "moved the Apple Home bridge pairings from the pairing file into the vault"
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
                Self::create(slot, default_pairing_id, setup_code.into())?,
                MigrationOutcome::Created,
            )),
        }
    }

    /// The vault entry this store seals its state in.
    pub fn slot(&self) -> &VaultSlot {
        &self.slot
    }

    /// Applies `mutate` to a private copy, seals it, and only then publishes it.
    ///
    /// `Ok(None)` from `mutate` means nothing changed: nothing is sealed. Any error leaves
    /// memory and vault exactly as they were.
    fn apply<T>(
        &self,
        mutate: impl FnOnce(&mut PersistedState) -> Result<Option<T>, PairingStoreError>,
    ) -> Result<Option<T>, PairingStoreError> {
        let _persist = self.persist.lock();
        let mut next = self.state.read().clone();
        let Some(outcome) = mutate(&mut next)? else {
            return Ok(None);
        };
        self.slot.store(&serialize_state(&next)?)?;
        *self.state.write() = next;
        Ok(Some(outcome))
    }
}

/// Redacted: the long-term key and the setup code are never printed.
impl fmt::Debug for VaultPairingStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.read();
        f.debug_struct("VaultPairingStore")
            .field("slot", &self.slot)
            .field("pairing_id", &state.pairing_id)
            .field("secret_key", &"<redacted>")
            .field("setup_code", &"<redacted>")
            .field("config_number", &state.config_number)
            .field("paired_controllers", &state.controllers.len())
            .field("aid_assignments", &state.aid_assignments.len())
            .finish()
    }
}

impl PairingStore for VaultPairingStore {
    fn bridge_identity(&self) -> BridgeIdentity {
        self.state.read().identity()
    }

    fn setup_code(&self) -> String {
        self.state.read().setup_code.as_str().to_owned()
    }

    fn get_pairing(&self, controller_id: &[u8]) -> Option<PairedController> {
        let key = PersistedState::key_for(controller_id);
        self.state.read().controllers.get(&key).cloned()
    }

    fn put_pairing(&self, controller: PairedController) -> Result<(), PairingStoreError> {
        let key = PersistedState::key_for(&controller.id);
        self.apply(|state| {
            insert_pairing(state, key, controller)?;
            Ok(Some(()))
        })
        .map(|_| ())
    }

    fn remove_pairing(&self, controller_id: &[u8]) -> Result<bool, PairingStoreError> {
        let key = PersistedState::key_for(controller_id);
        let removed = self.apply(|state| Ok(state.controllers.remove(&key).map(|_| ())))?;
        Ok(removed.is_some())
    }

    fn clear_all_pairings(&self) -> Result<Vec<Vec<u8>>, PairingStoreError> {
        let removed = self.apply(|state| {
            if state.controllers.is_empty() {
                return Ok(None);
            }
            let ids: Vec<Vec<u8>> = state.controllers.values().map(|c| c.id.clone()).collect();
            state.controllers.clear();
            Ok(Some(ids))
        })?;
        Ok(removed.unwrap_or_default())
    }

    fn list_pairings(&self) -> Vec<PairedController> {
        self.state.read().controllers.values().cloned().collect()
    }

    fn is_paired(&self) -> bool {
        !self.state.read().controllers.is_empty()
    }

    fn bump_config_number(&self) -> u32 {
        match self.try_bump_config_number() {
            Ok(next) => next,
            Err(err) => {
                tracing::error!(error = %err, "failed to seal the new HAP configuration number");
                self.bridge_identity().config_number
            }
        }
    }

    fn try_bump_config_number(&self) -> Result<u32, PairingStoreError> {
        let next = self.apply(|state| {
            state.config_number = next_config_number(state.config_number);
            Ok(Some(state.config_number))
        })?;
        Ok(next.unwrap_or_else(|| self.bridge_identity().config_number))
    }

    fn sync_topology(&self, fingerprint: [u8; 32], mapped: bool) -> Result<bool, PairingStoreError> {
        self.apply(|state| Ok(state.sync_topology(fingerprint, mapped)))
            .map(Option::unwrap_or_default)
    }

    fn load_ledger(&self) -> Vec<PersistedAidEntry> {
        self.state.read().aid_assignments.clone()
    }

    fn commit_topology(
        &self,
        ledger: &[PersistedAidEntry],
        fingerprint: [u8; 32],
        mapped: bool,
    ) -> Result<bool, PairingStoreError> {
        self.apply(|state| Ok(state.commit_topology(ledger, fingerprint, mapped)))
            .map(Option::unwrap_or_default)
    }

    fn load_aid_assignments(&self) -> HashMap<ThingId, u64> {
        self.state.read().aid_map()
    }

    fn save_aid_assignment(&self, thing_id: ThingId, aid: u64) -> Result<(), PairingStoreError> {
        self.apply(|state| state.set_aid(thing_id, aid)).map(|_| ())
    }

    fn remove_aid_assignment(&self, aid: u64) -> Result<(), PairingStoreError> {
        self.apply(|state| Ok(state.remove_aid(aid).then_some(())))
            .map(|_| ())
    }

    fn failed_setup_attempts(&self) -> u32 {
        self.state.read().failed_setup_attempts
    }

    fn record_failed_setup_attempt(&self) -> Result<u32, PairingStoreError> {
        let written = self.apply(|state| {
            state.failed_setup_attempts = state.failed_setup_attempts.saturating_add(1);
            Ok(Some(state.failed_setup_attempts))
        });
        match written {
            Ok(count) => Ok(count.unwrap_or_else(|| self.failed_setup_attempts())),
            Err(err) => {
                // As in the file store: a wrong code is counted even when it cannot be
                // sealed, so a broken vault never hands a guesser free attempts.
                let _persist = self.persist.lock();
                let mut guard = self.state.write();
                guard.failed_setup_attempts = guard.failed_setup_attempts.saturating_add(1);
                Err(err)
            }
        }
    }

    fn reset_failed_setup_attempts(&self) -> Result<(), PairingStoreError> {
        self.apply(|state| {
            if state.failed_setup_attempts == 0 {
                return Ok(None);
            }
            state.failed_setup_attempts = 0;
            Ok(Some(()))
        })
        .map(|_| ())
    }
}
