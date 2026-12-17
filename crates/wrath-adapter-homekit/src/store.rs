//! Adapter-owned HomeKit pairing and AID persistence store.
//!
//! The core knows and stores nothing: **zero secrets or pairing keys ever
//! enter `wrath-core`**. All Ed25519 long-term keys, setup codes, paired Apple Home
//! controller records, and stable `ThingId -> AID` assignments live exclusively
//! inside the adapter-owned `PairingStore`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ed25519_dalek::{SigningKey, VerifyingKey};
use parking_lot::{Mutex, RwLock};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wrath_adapter_sdk::wrath_core::ThingId;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::tlv8::PairingPermissions;
use crate::vault_slot::VaultSlotError;

pub mod vault;

pub use vault::VaultPairingStore;

/// Errors returned by `PairingStore` implementations.
///
/// No variant ever carries secret material: a rejected setup code is reported by its byte
/// length only, so any of these errors can be logged, returned to a caller or attached to a
/// bus event without leaking the code.
#[derive(Debug, Error)]
pub enum PairingStoreError {
    /// A setup code did not have the HAP `XXX-XX-XXX` shape.
    ///
    /// Carries only the byte length of the rejected input, never the code itself.
    #[error("invalid setup code format ({len} bytes): expected XXX-XX-XXX digits")]
    InvalidSetupCode {
        /// Byte length of the rejected input.
        len: usize,
    },

    #[error("invalid controller public key length: expected 32, got {0}")]
    InvalidPublicKeyLength(usize),

    /// The store already holds [`MAX_PAIRED_CONTROLLERS`] pairings and the identifier is new.
    ///
    /// Carries the cap, which is not secret, so a caller can report it.
    #[error("pairing store is full: at most {0} pairings may be stored")]
    MaxPeers(usize),

    #[error("accessory identifier {0} is already assigned")]
    AidInUse(u64),

    #[error("I/O error in pairing store: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error in pairing store: {0}")]
    Serde(#[from] serde_json::Error),

    /// The pairing file on disk cannot be read back: it is not a pairing file, or it was cut
    /// short or edited by hand. The file is left as it is.
    #[error("the Apple Home pairing file is damaged. Delete it and restart the hub, then remove the bridge from the Home app and pair again")]
    Damaged,

    /// The sealed pairing entry in the vault cannot be read back. It is left as it is and is
    /// never replaced with a fresh identity.
    #[error("the Apple Home pairing entry in the vault is damaged. Restore it from a vault backup, or delete it and pair the bridge with the Home app again")]
    VaultDamaged,

    /// The vault could not read or write the pairing entry.
    #[error("vault error in pairing store: {0}")]
    Vault(#[from] VaultSlotError),

    /// A pairing file and the vault hold two different bridge identities. Neither was changed.
    #[error("the Apple Home pairing file and the vault hold two different bridges; nothing was changed. Keep the one the Home app is paired with and delete the other")]
    MigrationConflict,
}

/// Validates that `code` matches HAP setup code format `XXX-XX-XXX` (ASCII digits).
///
/// This is a **format** check only. It deliberately still accepts the trivial codes HAP R2
/// Section 4.2.1.2 forbids (`000-00-000`, `123-45-678`, ...), because an already-persisted
/// store must stay loadable and existing callers (including the controller adapter and the
/// simulated-home example) validate codes they did not generate. Strength is enforced where a
/// code is *generated*, with [`crate::setup_uri::validate_setup_code_strength`].
///
/// The returned error never echoes `code`: only its byte length is reported.
pub fn validate_setup_code(code: &str) -> Result<(), PairingStoreError> {
    let bytes = code.as_bytes();
    let invalid = || PairingStoreError::InvalidSetupCode { len: bytes.len() };
    if bytes.len() != 10 || bytes[3] != b'-' || bytes[6] != b'-' {
        return Err(invalid());
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if idx == 3 || idx == 6 {
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Largest legal HAP configuration number (`c#`).
///
/// HAP R2 Section 6.4.1 / Table 6-7 define `c#` as an unsigned 16-bit value that must
/// never be `0`: a controller treats a *different* `c#` as "the accessory database
/// changed, re-read `GET /accessories`", and `0` is not a legal value.
pub const MAX_CONFIG_NUMBER: u32 = 65_535;

/// Smallest legal HAP configuration number (`c#`).
pub const MIN_CONFIG_NUMBER: u32 = 1;

/// Clamps a persisted or externally supplied configuration number into `1..=65535`.
///
/// Guards against a hand-edited or corrupted `pairings.json` (or a store written by an
/// older build) advertising `c# = 0` or `c# > 65535`, both of which are illegal per
/// HAP R2 Section 6.4.1 and can wedge a controller's accessory cache.
pub fn normalize_config_number(raw: u32) -> u32 {
    raw.clamp(MIN_CONFIG_NUMBER, MAX_CONFIG_NUMBER)
}

/// Computes the next configuration number, wrapping from [`MAX_CONFIG_NUMBER`] back to
/// [`MIN_CONFIG_NUMBER`] so `c#` stays inside `1..=65535` and is never `0`.
///
/// HAP R2 Section 6.4.1 requires `c#` to change whenever the accessory database changes;
/// wrapping is the documented behaviour once the 16-bit range is exhausted.
pub fn next_config_number(current: u32) -> u32 {
    let current = normalize_config_number(current);
    if current >= MAX_CONFIG_NUMBER {
        MIN_CONFIG_NUMBER
    } else {
        current + 1
    }
}

/// Maximum number of paired controllers any [`PairingStore`] will hold.
///
/// HAP R2 does not fix a peer limit for an accessory; it only defines the
/// `kTLVError_MaxPeers` error code (HAP R2 Table 4-5) that an accessory answers with when its
/// own limit is reached. The value below is therefore an adapter-chosen bound, **inferred and
/// not specified**: a home bridge never needs more than a handful of Apple Home controllers,
/// while an unbounded list would let one admin — or a stolen admin key — grow the pairing file
/// without limit, with quadratic I/O per add (every add rewrites and renames the whole file)
/// and a `ListPairings` response that grows with it. 32 is far above any realistic household
/// and far below anything that hurts.
///
/// Storing a **new** identifier at the cap fails with [`PairingStoreError::MaxPeers`], which
/// [`crate::pairing::handle_pairings`] turns into `kTLVError_MaxPeers`. Updating an identifier
/// that is already stored is never rejected by the cap.
pub const MAX_PAIRED_CONTROLLERS: usize = 32;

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
pub struct PersistedAidEntry {
    pub thing_id: ThingId,
    pub aid: u64,
    #[serde(default)]
    pub primary_path: Option<String>,
    #[serde(default)]
    pub schemas_emitted: Vec<String>,
    #[serde(default)]
    pub schemas_accepted: Vec<String>,
    #[serde(default)]
    pub pinned_service: Option<String>,
    #[serde(default)]
    pub iid_map: BTreeMap<String, u64>,
    #[serde(default)]
    pub next_iid: u64,
    #[serde(default)]
    pub label: Option<PersistedLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedLabel {
    pub name: String,
    pub manufacturer: String,
    pub model: String,
}

impl PersistedAidEntry {
    pub fn new(thing_id: ThingId, aid: u64) -> Self {
        Self {
            thing_id,
            aid,
            primary_path: None,
            schemas_emitted: Vec::new(),
            schemas_accepted: Vec::new(),
            pinned_service: None,
            iid_map: BTreeMap::new(),
            next_iid: 0,
            label: None,
        }
    }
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
    /// Returns `true` when at least one controller pairing is stored.
    ///
    /// The default implementation materialises the whole list; both stores in this module
    /// override it so the check — which runs on every Pair-Setup M1, every `POST /identify`
    /// and every mDNS advertisement — never clones every pairing.
    fn is_paired(&self) -> bool {
        !self.list_pairings().is_empty()
    }
    fn bump_config_number(&self) -> u32;
    /// Bumps the configuration number and reports a failure to persist it.
    ///
    /// [`PairingStore::bump_config_number`] cannot report a persistence failure, so a store
    /// that writes to disk overrides this and answers with the configuration number that is
    /// actually in force. The default implementation defers to `bump_config_number`.
    fn try_bump_config_number(&self) -> Result<u32, PairingStoreError> {
        Ok(self.bump_config_number())
    }

    /// Commit the accessory database fingerprint together with c#. Returns whether
    /// c# advanced. Stores without fingerprint support use the live mapper change.
    fn sync_topology(
        &self,
        _fingerprint: [u8; 32],
        mapped: bool,
    ) -> Result<bool, PairingStoreError> {
        if mapped {
            self.try_bump_config_number()?;
        }
        Ok(mapped)
    }

    /// Load projection metadata when available. Legacy stores still reserve every AID.
    fn load_ledger(&self) -> Vec<PersistedAidEntry> {
        self.load_aid_assignments()
            .into_iter()
            .map(|(id, aid)| PersistedAidEntry::new(id, aid))
            .collect()
    }

    /// Replace the complete ledger and fingerprint together. Returns whether c# advanced.
    /// Custom stores implementing only the assignment API retain their original semantics.
    fn commit_topology(
        &self,
        ledger: &[PersistedAidEntry],
        fingerprint: [u8; 32],
        mapped: bool,
    ) -> Result<bool, PairingStoreError> {
        let previous = self.load_aid_assignments();
        for (&id, &aid) in &previous {
            if !ledger
                .iter()
                .any(|entry| entry.thing_id == id && entry.aid == aid)
            {
                self.remove_aid_assignment(aid)?;
            }
        }
        for entry in ledger {
            if previous.get(&entry.thing_id) != Some(&entry.aid) {
                self.save_aid_assignment(entry.thing_id, entry.aid)?;
            }
        }
        self.sync_topology(fingerprint, mapped)
    }

    /// Loads all persisted `ThingId -> AID` assignments so restarts keep stable HAP AIDs.
    fn load_aid_assignments(&self) -> HashMap<ThingId, u64>;
    /// Persists a `ThingId -> AID` assignment.
    fn save_aid_assignment(&self, thing_id: ThingId, aid: u64) -> Result<(), PairingStoreError>;
    /// Removes any persisted assignment currently bound to `aid` on explicit removal.
    fn remove_aid_assignment(&self, aid: u64) -> Result<(), PairingStoreError>;

    /// Wrong setup codes tried since the bridge was created or last paired.
    ///
    /// HAP R2 Section 5.6.2 (Pair-Setup M1, step 2): after more than 100 unsuccessful
    /// authentication attempts the accessory answers `kTLVError_MaxTries`. The count is kept with
    /// the pairing, so neither time nor a restart clears it; only a successful pairing does, or
    /// the owner starting again with a new pairing file (removing Apple Home and adding it again).
    fn failed_setup_attempts(&self) -> u32;
    /// Counts one more wrong setup code and returns the new count.
    ///
    /// A store that cannot write the count still counts it in memory and reports the failure,
    /// so the limit holds for the life of the process even on a broken disk.
    fn record_failed_setup_attempt(&self) -> Result<u32, PairingStoreError>;
    /// Clears the count after a successful pairing.
    fn reset_failed_setup_attempts(&self) -> Result<(), PairingStoreError>;
}

/// Serde glue for the zeroizing 32-byte long-term secret key.
///
/// The on-disk JSON shape is unchanged (an array of numbers), so a store written by an older
/// build still loads; only the in-memory holder zeroizes on drop.
mod secret_key_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(
        value: &Zeroizing<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.as_slice().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<[u8; 32]>, D::Error> {
        let bytes = Zeroizing::new(Vec::<u8>::deserialize(deserializer)?);
        match bytes.as_slice().try_into() {
            Ok(array) => Ok(Zeroizing::new(array)),
            Err(_) => Err(serde::de::Error::custom(
                "expected exactly 32 long-term key bytes",
            )),
        }
    }
}

/// Serde glue for the zeroizing setup code; the on-disk JSON shape stays a plain string.
mod secret_setup_code {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(
        value: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.as_str().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        Ok(Zeroizing::new(String::deserialize(deserializer)?))
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedState {
    pairing_id: String,
    #[serde(with = "secret_key_bytes")]
    secret_key_bytes: Zeroizing<[u8; 32]>,
    #[serde(with = "secret_setup_code")]
    setup_code: Zeroizing<String>,
    config_number: u32,
    #[serde(default)]
    topology_hash: Option<[u8; 32]>,
    controllers: BTreeMap<String, PairedController>,
    #[serde(default)]
    aid_assignments: Vec<PersistedAidEntry>,
    /// Wrong setup codes tried since the bridge was created or last paired.
    #[serde(default)]
    failed_setup_attempts: u32,
}

/// Redacted `Debug`: the long-term secret key and the setup code are never printed, only the
/// fact that they are present.
impl fmt::Debug for PersistedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedState")
            .field("pairing_id", &self.pairing_id)
            .field("secret_key_bytes", &"<redacted>")
            .field("setup_code", &"<redacted>")
            .field("config_number", &self.config_number)
            .field("controllers", &self.controllers)
            .field("aid_assignments", &self.aid_assignments.len())
            .field("failed_setup_attempts", &self.failed_setup_attempts)
            .finish()
    }
}

impl PersistedState {
    fn new(pairing_id: String, setup_code: String) -> Result<Self, PairingStoreError> {
        validate_setup_code(&setup_code)?;
        let signing_key = SigningKey::generate(&mut rand_core::OsRng);
        Ok(Self {
            pairing_id,
            secret_key_bytes: Zeroizing::new(signing_key.to_bytes()),
            setup_code: Zeroizing::new(setup_code),
            config_number: 1,
            topology_hash: None,
            controllers: BTreeMap::new(),
            aid_assignments: Vec::new(),
            failed_setup_attempts: 0,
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
            config_number: normalize_config_number(self.config_number),
        }
    }

    /// A fresh mapper rediscovers every accessory at startup. Once we have a
    /// saved hash, only a different database should advance c#. Older paired
    /// bridges need one refresh even if discovery currently finds no devices.
    fn sync_topology(&mut self, fingerprint: [u8; 32], mapped: bool) -> Option<bool> {
        if self.topology_hash == Some(fingerprint) {
            return None;
        }
        let bump = self.topology_hash.is_some() || mapped || !self.controllers.is_empty();
        self.topology_hash = Some(fingerprint);
        if bump {
            self.config_number = next_config_number(self.config_number);
        }
        Some(bump)
    }

    fn commit_topology(
        &mut self,
        ledger: &[PersistedAidEntry],
        fingerprint: [u8; 32],
        mapped: bool,
    ) -> Option<bool> {
        let changed = self.aid_assignments != ledger;
        if changed {
            self.aid_assignments = ledger.to_vec();
        }
        self.sync_topology(fingerprint, mapped)
            .or(changed.then_some(false))
    }

    fn aid_map(&self) -> HashMap<ThingId, u64> {
        self.aid_assignments
            .iter()
            .map(|e| (e.thing_id, e.aid))
            .collect()
    }

    fn set_aid(&mut self, thing_id: ThingId, aid: u64) -> Result<Option<()>, PairingStoreError> {
        if let Some(entry) = self.aid_assignments.iter().find(|e| e.aid == aid) {
            return if entry.thing_id == thing_id {
                Ok(None)
            } else {
                Err(PairingStoreError::AidInUse(aid))
            };
        }
        if let Some(entry) = self
            .aid_assignments
            .iter_mut()
            .find(|e| e.thing_id == thing_id)
        {
            entry.aid = aid;
        } else {
            self.aid_assignments
                .push(PersistedAidEntry::new(thing_id, aid));
        }
        Ok(Some(()))
    }

    fn remove_aid(&mut self, aid: u64) -> bool {
        let before = self.aid_assignments.len();
        self.aid_assignments.retain(|e| e.aid != aid);
        self.aid_assignments.len() != before
    }
}

/// Inserts `controller` under `key`, refusing a **new** identifier once
/// [`MAX_PAIRED_CONTROLLERS`] pairings are stored.
///
/// Updating an identifier that is already stored is always allowed, so re-adding or changing
/// the permissions of an existing controller never fails because of the cap.
fn insert_pairing(
    state: &mut PersistedState,
    key: String,
    controller: PairedController,
) -> Result<(), PairingStoreError> {
    if !state.controllers.contains_key(&key) && state.controllers.len() >= MAX_PAIRED_CONTROLLERS {
        return Err(PairingStoreError::MaxPeers(MAX_PAIRED_CONTROLLERS));
    }
    state.controllers.insert(key, controller);
    Ok(())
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
        self.state.read().setup_code.as_str().to_owned()
    }

    fn get_pairing(&self, controller_id: &[u8]) -> Option<PairedController> {
        let key = PersistedState::key_for(controller_id);
        self.state.read().controllers.get(&key).cloned()
    }

    fn put_pairing(&self, controller: PairedController) -> Result<(), PairingStoreError> {
        let key = PersistedState::key_for(&controller.id);
        let mut guard = self.state.write();
        insert_pairing(&mut guard, key, controller)
    }

    fn remove_pairing(&self, controller_id: &[u8]) -> Result<bool, PairingStoreError> {
        let key = PersistedState::key_for(controller_id);
        Ok(self.state.write().controllers.remove(&key).is_some())
    }

    fn clear_all_pairings(&self) -> Result<Vec<Vec<u8>>, PairingStoreError> {
        let mut guard = self.state.write();
        let removed: Vec<Vec<u8>> = guard.controllers.values().map(|c| c.id.clone()).collect();
        guard.controllers.clear();
        Ok(removed)
    }

    fn list_pairings(&self) -> Vec<PairedController> {
        self.state.read().controllers.values().cloned().collect()
    }

    fn is_paired(&self) -> bool {
        !self.state.read().controllers.is_empty()
    }

    fn bump_config_number(&self) -> u32 {
        let mut guard = self.state.write();
        guard.config_number = next_config_number(guard.config_number);
        guard.config_number
    }

    fn sync_topology(&self, fingerprint: [u8; 32], mapped: bool) -> Result<bool, PairingStoreError> {
        Ok(self.state.write().sync_topology(fingerprint, mapped).unwrap_or(false))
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
        Ok(self
            .state
            .write()
            .commit_topology(ledger, fingerprint, mapped)
            .unwrap_or(false))
    }

    fn load_aid_assignments(&self) -> HashMap<ThingId, u64> {
        self.state.read().aid_map()
    }

    fn save_aid_assignment(&self, thing_id: ThingId, aid: u64) -> Result<(), PairingStoreError> {
        self.state.write().set_aid(thing_id, aid).map(|_| ())
    }

    fn remove_aid_assignment(&self, aid: u64) -> Result<(), PairingStoreError> {
        self.state.write().remove_aid(aid);
        Ok(())
    }

    fn failed_setup_attempts(&self) -> u32 {
        self.state.read().failed_setup_attempts
    }

    fn record_failed_setup_attempt(&self) -> Result<u32, PairingStoreError> {
        let mut guard = self.state.write();
        guard.failed_setup_attempts = guard.failed_setup_attempts.saturating_add(1);
        Ok(guard.failed_setup_attempts)
    }

    fn reset_failed_setup_attempts(&self) -> Result<(), PairingStoreError> {
        self.state.write().failed_setup_attempts = 0;
        Ok(())
    }
}

/// File-backed adapter-owned `PairingStore` storing Ed25519 bridge keys, paired
/// controller LTPKs, and stable `ThingId -> AID` assignments as JSON on local disk.
///
/// # Durability, ordering and atomicity
///
/// Every mutator runs through [`FilePairingStore::apply`], which
///
/// 1. takes one mutex that is held across the whole sequence, so two flushes — including the
///    ones the bus task triggers with `save_aid_assignment` and
///    [`PairingStore::try_bump_config_number`] — can never interleave, and a stale snapshot
///    can never be renamed over a newer one;
/// 2. builds the new state in a private copy, so nothing observable changes yet;
/// 3. writes that copy to a sibling temp file created directly with mode `0600` (on Unix),
///    `sync_all()`s it and renames it over the target, eliminating any permission-window
///    exposure; and
/// 4. only then publishes the new state in memory.
///
/// A failed write therefore leaves both memory and disk exactly as they were: a controller
/// whose removal could not be persisted stays paired, and a controller whose pairing could
/// not be persisted is not paired — so `is_paired()`, further Pair-Setup attempts and the mDNS
/// `sf` flag can never disagree with the file on disk.
///
/// The file itself holds the long-term secret key and the setup code in clear; the mitigations
/// are the `0600` mode, the atomic rename and the fact that the store is adapter-owned. The
/// in-memory copies are zeroized on drop.
pub struct FilePairingStore {
    path: PathBuf,
    state: RwLock<PersistedState>,
    /// Serializes "snapshot -> write -> rename -> publish" across every mutator.
    persist: Mutex<()>,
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
            let mut persisted: PersistedState =
                serde_json::from_slice(&bytes).map_err(|_| PairingStoreError::Damaged)?;
            validate_setup_code(persisted.setup_code.as_str())
                .map_err(|_| PairingStoreError::Damaged)?;
            // HAP R2 Section 6.4.1: c# must stay inside 1..=65535 even if the file on disk
            // was hand-edited or written by an older build.
            persisted.config_number = normalize_config_number(persisted.config_number);
            return Ok(Self {
                path,
                state: RwLock::new(persisted),
                persist: Mutex::new(()),
            });
        }

        let pairing_id = default_pairing_id.unwrap_or_else(generate_pairing_id);
        let persisted = PersistedState::new(pairing_id, setup_code.into())?;
        write_state_file(&path, &persisted)?;
        Ok(Self {
            path,
            state: RwLock::new(persisted),
            persist: Mutex::new(()),
        })
    }

    /// Applies `mutate` to a private copy of the state, persists that copy, and only then
    /// publishes it in memory.
    ///
    /// `mutate` returns `Ok(None)` when nothing changed, in which case nothing is written and
    /// the in-memory state is left alone. Any error — from `mutate` itself or from the write —
    /// leaves memory and disk untouched, because the new state is discarded before it is
    /// published. The `persist` mutex is held for the whole call.
    fn apply<T>(
        &self,
        mutate: impl FnOnce(&mut PersistedState) -> Result<Option<T>, PairingStoreError>,
    ) -> Result<Option<T>, PairingStoreError> {
        let _persist = self.persist.lock();
        let mut next = self.state.read().clone();
        let Some(outcome) = mutate(&mut next)? else {
            return Ok(None);
        };
        write_state_file(&self.path, &next)?;
        *self.state.write() = next;
        Ok(Some(outcome))
    }
}

/// Atomically persists `state` to `path` using a `0600` temp file in the target directory,
/// `sync_all()` and `rename()`.
///
/// The serialized buffer holds the long-term key and the setup code in clear, so it is
/// zeroized as soon as the file has been written.
fn write_state_file(path: &Path, state: &PersistedState) -> Result<(), PairingStoreError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let json = Zeroizing::new(serde_json::to_vec_pretty(state)?);
    let file_name = path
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
        file.write_all(json.as_slice())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(PairingStoreError::Io(err));
    }

    Ok(())
}

impl PairingStore for FilePairingStore {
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
                // Nothing was written and nothing was published, so the configuration number
                // in force is still the persisted one: report it rather than a number no
                // controller could ever see again after a restart.
                tracing::error!(error = %err, "failed to persist the new HAP configuration number");
                self.bridge_identity().config_number
            }
        }
    }

    fn try_bump_config_number(&self) -> Result<u32, PairingStoreError> {
        let next = self.apply(|state| {
            state.config_number = next_config_number(state.config_number);
            Ok(Some(state.config_number))
        })?;
        // `apply` only answers `None` when the closure reports no change, which this one never
        // does; fall back to the value in force rather than inventing one.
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
                // Unlike every other change, a wrong code is counted even when it cannot be
                // written: forgetting it would hand a guesser free attempts.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn controller(id: &[u8], byte: u8) -> PairedController {
        PairedController {
            id: id.to_vec(),
            ltpk: [byte; 32],
            permissions: PairingPermissions::Admin,
        }
    }

    #[test]
    fn config_number_stays_in_1_to_65535_and_never_wraps_to_zero() {
        assert_eq!(normalize_config_number(0), MIN_CONFIG_NUMBER);
        assert_eq!(normalize_config_number(1), 1);
        assert_eq!(normalize_config_number(65_535), MAX_CONFIG_NUMBER);
        assert_eq!(normalize_config_number(u32::MAX), MAX_CONFIG_NUMBER);

        assert_eq!(next_config_number(1), 2);
        assert_eq!(next_config_number(65_534), 65_535);
        // Wrap to 1, never 0 (HAP R2 Section 6.4.1).
        assert_eq!(next_config_number(65_535), MIN_CONFIG_NUMBER);
        assert_eq!(
            next_config_number(0),
            2,
            "out-of-range input is clamped first"
        );
    }

    #[test]
    fn in_memory_store_bumps_and_wraps_config_number() {
        let store = InMemoryPairingStore::new("02:11:22:33:44:55", "314-15-926").unwrap();
        assert_eq!(store.bridge_identity().config_number, 1);
        assert_eq!(store.bump_config_number(), 2);
        assert_eq!(store.bump_config_number(), 3);
        assert_eq!(store.bridge_identity().config_number, 3);

        // Drive the counter to the 16-bit ceiling and prove the wrap lands on 1, not 0.
        while store.bridge_identity().config_number != MAX_CONFIG_NUMBER {
            store.bump_config_number();
        }
        assert_eq!(store.bump_config_number(), MIN_CONFIG_NUMBER);
        assert_eq!(store.bridge_identity().config_number, MIN_CONFIG_NUMBER);
    }

    #[test]
    fn pairing_membership_reflects_is_paired() {
        let store = InMemoryPairingStore::new("02:11:22:33:44:55", "314-15-926").unwrap();
        assert!(!store.is_paired());

        store.put_pairing(controller(b"ios-iphone", 0x11)).unwrap();
        store.put_pairing(controller(b"ios-ipad", 0x22)).unwrap();
        assert!(store.is_paired());
        assert_eq!(store.list_pairings().len(), 2);

        assert!(store.remove_pairing(b"ios-iphone").unwrap());
        assert!(store.is_paired());
        assert!(store.remove_pairing(b"ios-ipad").unwrap());
        assert!(!store.is_paired());
    }

    /// A rejected setup code must never appear in the error, only its length.
    #[test]
    fn setup_code_errors_report_only_the_length() {
        for bad in ["12345678", "abc-de-fgh", "123-45-67a", ""] {
            let err = validate_setup_code(bad).expect_err("must be rejected");
            assert_eq!(
                err.to_string(),
                format!(
                    "invalid setup code format ({} bytes): expected XXX-XX-XXX digits",
                    bad.len()
                )
            );
            assert!(
                !format!("{err:?}").contains(bad) || bad.is_empty(),
                "the rejected code must not be echoed: {err:?}"
            );
        }
        assert!(validate_setup_code("314-15-926").is_ok());
    }

    /// Neither the long-term key nor the setup code may appear in a `Debug` rendering.
    #[test]
    fn persisted_state_debug_redacts_the_key_and_the_setup_code() {
        let state = PersistedState::new("02:11:22:33:44:55".to_string(), "314-15-926".to_string())
            .expect("valid setup code");
        let rendered = format!("{state:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("314-15-926"), "{rendered}");
        assert!(!rendered.contains("31415926"), "{rendered}");
        // The secret key must not leak as hex or as a byte list either.
        let key_hex: String = state
            .secret_key_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!rendered.contains(&key_hex), "{rendered}");
    }

    /// A serialized round trip keeps the on-disk shape and the secret values intact.
    #[test]
    fn persisted_state_round_trips_through_json() {
        let state = PersistedState::new("02:11:22:33:44:55".to_string(), "314-15-926".to_string())
            .expect("valid setup code");
        let json = serde_json::to_vec_pretty(&state).expect("serialize");
        let text = String::from_utf8(json.clone()).expect("utf-8 JSON");
        assert!(text.contains("\"setup_code\": \"314-15-926\""));
        assert!(text.contains("\"secret_key_bytes\""));

        let loaded: PersistedState = serde_json::from_slice(&json).expect("deserialize");
        assert_eq!(loaded.pairing_id, state.pairing_id);
        assert_eq!(loaded.setup_code.as_str(), "314-15-926");
        assert_eq!(
            loaded.identity().verifying_key().to_bytes(),
            state.identity().verifying_key().to_bytes(),
            "the long-term key must survive a reload"
        );
    }

    #[test]
    fn legacy_aid_entries_reserve_their_slot_without_projection_metadata() {
        let thing = ThingId::mint();
        let old = serde_json::json!({ "thing_id": thing, "aid": 7 });
        let entry: PersistedAidEntry = serde_json::from_value(old).unwrap();
        assert_eq!(entry, PersistedAidEntry::new(thing, 7));
    }

    /// The cap refuses a new identifier but never an update of one already stored.
    #[test]
    fn pairing_cap_rejects_new_identifiers_and_allows_updates() {
        let store = InMemoryPairingStore::new("02:11:22:33:44:55", "314-15-926").unwrap();
        for idx in 0..MAX_PAIRED_CONTROLLERS {
            store
                .put_pairing(controller(format!("ctl-{idx}").as_bytes(), 0x11))
                .unwrap_or_else(|err| panic!("pairing {idx} must fit under the cap: {err}"));
        }
        assert_eq!(store.list_pairings().len(), MAX_PAIRED_CONTROLLERS);

        let err = store
            .put_pairing(controller(b"one-too-many", 0x33))
            .expect_err("a new identifier at the cap must be refused");
        assert!(matches!(
            err,
            PairingStoreError::MaxPeers(MAX_PAIRED_CONTROLLERS)
        ));
        assert!(store.get_pairing(b"one-too-many").is_none());
        assert_eq!(store.list_pairings().len(), MAX_PAIRED_CONTROLLERS);

        // Updating an existing pairing is not a new peer and must still succeed.
        let mut updated = controller(b"ctl-0", 0x11);
        updated.permissions = PairingPermissions::RegularUser;
        store
            .put_pairing(updated)
            .expect("updating a stored pairing must not be refused by the cap");
        assert_eq!(
            store
                .get_pairing(b"ctl-0")
                .expect("pairing still stored")
                .permissions,
            PairingPermissions::RegularUser
        );

        // Freeing one slot lets exactly one new identifier in again.
        assert!(store.remove_pairing(b"ctl-1").unwrap());
        store
            .put_pairing(controller(b"one-too-many", 0x33))
            .expect("a freed slot must accept a new identifier");
        assert!(store.put_pairing(controller(b"another-one", 0x44)).is_err());
    }

    #[test]
    fn file_store_commits_the_topology_hash_and_config_number_together() {
        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        let open = || FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        let store = open();
        assert!(!store.sync_topology([1; 32], false).unwrap());
        assert_eq!(store.bridge_identity().config_number, 1);
        assert!(open().sync_topology([2; 32], false).unwrap());
        let reloaded = open();
        assert!(!reloaded.sync_topology([2; 32], true).unwrap());
        assert_eq!(reloaded.bridge_identity().config_number, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The file store enforces the same cap, and the cap survives a reload.
    #[test]
    fn file_store_enforces_the_pairing_cap() {
        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        let store = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        for idx in 0..MAX_PAIRED_CONTROLLERS {
            store
                .put_pairing(controller(format!("ctl-{idx}").as_bytes(), 0x11))
                .unwrap();
        }
        assert!(matches!(
            store
                .put_pairing(controller(b"one-too-many", 0x33))
                .expect_err("cap must apply to the file store too"),
            PairingStoreError::MaxPeers(MAX_PAIRED_CONTROLLERS)
        ));
        assert!(store.get_pairing(b"one-too-many").is_none());

        let reloaded = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert_eq!(reloaded.list_pairings().len(), MAX_PAIRED_CONTROLLERS);
        assert!(reloaded.get_pairing(b"one-too-many").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A write that fails must leave memory *and* disk exactly as they were.
    #[cfg(unix)]
    #[test]
    fn a_failed_flush_changes_neither_memory_nor_disk() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        let store = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        store.put_pairing(controller(b"kept", 0x11)).unwrap();
        let committed = std::fs::read(&path).expect("committed file");

        // Make every later write fail by taking write permission away from the directory: the
        // sibling temp file can no longer be created, while the committed file stays readable.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(dir.join("probe"), b"x").is_ok() {
            // Running as root, or a filesystem that ignores the mode: the failure cannot be
            // injected, so there is nothing to assert.
            let _ = std::fs::remove_file(dir.join("probe"));
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skipped: cannot make the store directory read-only");
            return;
        }

        assert!(
            store.put_pairing(controller(b"rejected", 0x22)).is_err(),
            "the write must fail"
        );
        assert!(
            store.get_pairing(b"rejected").is_none(),
            "a pairing that could not be persisted must not appear in memory"
        );

        assert!(
            store.remove_pairing(b"kept").is_err(),
            "the write must fail"
        );
        assert!(
            store.get_pairing(b"kept").is_some(),
            "a removal that could not be persisted must not take effect in memory"
        );
        assert!(store.is_paired());

        // A configuration-number bump that cannot be persisted must not take effect either,
        // and must be reported rather than swallowed.
        assert!(store.try_bump_config_number().is_err());
        assert_eq!(store.bridge_identity().config_number, 1);
        assert_eq!(
            store.bump_config_number(),
            1,
            "the value in force is still the persisted one"
        );

        // Disk is untouched: same bytes, no stray temp file, and a fresh store loaded from it
        // sees exactly the committed state.
        assert_eq!(
            std::fs::read(&path).expect("file still readable"),
            committed
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let reloaded = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert!(reloaded.get_pairing(b"kept").is_some());
        assert!(reloaded.get_pairing(b"rejected").is_none());
        assert_eq!(reloaded.bridge_identity().config_number, 1);
        let entries = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .count();
        assert_eq!(entries, 1, "no stray temp file may be left behind");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Concurrent flushes must be serialized: the file must always end up holding every
    /// committed write, never a stale snapshot renamed over a newer one.
    #[test]
    fn concurrent_flushes_never_lose_a_committed_write() {
        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        let store = std::sync::Arc::new(
            FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap(),
        );

        const THREADS: u64 = 8;
        const PER_THREAD: u64 = 12;
        let handles: Vec<_> = (0..THREADS)
            .map(|worker| {
                let store = std::sync::Arc::clone(&store);
                std::thread::spawn(move || {
                    for step in 0..PER_THREAD {
                        store
                            .save_aid_assignment(ThingId::mint(), worker * 100 + step + 1)
                            .unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("worker thread");
        }

        let in_memory = store.load_aid_assignments();
        assert_eq!(in_memory.len() as u64, THREADS * PER_THREAD);

        let reloaded = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert_eq!(
            reloaded.load_aid_assignments(),
            in_memory,
            "the file must hold exactly the committed in-memory state"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `is_paired` must answer from the map, not from a cloned list, and must stay correct
    /// after a persisted removal.
    #[test]
    fn is_paired_tracks_persisted_removals_in_the_file_store() {
        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        let store = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert!(!store.is_paired());

        store.put_pairing(controller(b"only", 0x11)).unwrap();
        assert!(store.is_paired());

        assert!(store.remove_pairing(b"only").unwrap());
        assert!(!store.is_paired());

        let reloaded = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert!(
            !reloaded.is_paired(),
            "a removed controller must not reappear after a restart"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Wrong setup codes are kept with the pairing: a restart (a reload) does not clear them,
    /// and only a successful pairing does (HAP R2 Section 5.6.2).
    #[test]
    fn failed_setup_attempts_survive_a_restart() {
        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        let store = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert_eq!(store.failed_setup_attempts(), 0);
        assert_eq!(store.record_failed_setup_attempt().unwrap(), 1);
        assert_eq!(store.record_failed_setup_attempt().unwrap(), 2);

        let reloaded = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert_eq!(reloaded.failed_setup_attempts(), 2, "a restart must not clear the count");

        reloaded.reset_failed_setup_attempts().unwrap();
        let reloaded = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert_eq!(reloaded.failed_setup_attempts(), 0);

        // A pairing file written before the count existed loads with none counted.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value.as_object_mut().unwrap().remove("failed_setup_attempts");
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let older = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        assert_eq!(older.failed_setup_attempts(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A wrong code that cannot be written is still counted for the life of the process.
    #[cfg(unix)]
    #[test]
    fn a_failed_attempt_that_cannot_be_written_still_counts() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        let store = FilePairingStore::load_or_create(&path, None, "314-15-926").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(dir.join("probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(dir.join("probe"));
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skipped: cannot make the store directory read-only");
            return;
        }
        assert!(store.record_failed_setup_attempt().is_err());
        assert_eq!(store.failed_setup_attempts(), 1);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A damaged file is reported in plain words and left as it is.
    #[test]
    fn a_damaged_pairing_file_is_reported_plainly_and_kept() {
        let dir = temp_store_dir();
        let path = dir.join("pairings.json");
        std::fs::write(&path, b"garbage not json").unwrap();
        let err = FilePairingStore::load_or_create(&path, None, "314-15-926")
            .err()
            .expect("a damaged file must not load");
        assert!(matches!(err, PairingStoreError::Damaged), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("damaged") && !text.contains("serialization"), "{text}");
        assert_eq!(std::fs::read(&path).unwrap(), b"garbage not json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_store_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wrath-homekit-store-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }
}
