//! One sealed vault entry holding a HomeKit long-term key payload.
//!
//! Both directions of Totem's HomeKit support keep Ed25519 long-term keys: the bridge its
//! `AccessoryLTSK` and every paired Apple Home controller's public key, the controller its
//! `ControllerLTSK` and every pinned accessory public key. A [`VaultSlot`] names exactly one
//! [`totem_adapter_vault::VaultStore`] entry for such a payload, so the keys are sealed at
//! rest by the vault and travel with its encrypted backup instead of sitting in a clear-text
//! JSON file.
//!
//! The entry is always a [`SecretKind::RadioKey`] with protocol [`HOMEKIT_RADIO_PROTOCOL`]:
//! a persistent local key that must survive a restart, that a `RadioKeysOnly` backup carries,
//! and that no egress host may ever receive (its host list is empty).
//!
//! Inputs are parsed, not validated: a [`SlotName`] can only be built from a name the vault
//! accepts, and [`VaultSlot::load`] only hands back a payload whose kind is a HomeKit key.

use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use thiserror::Error;
use totem_adapter_sdk::totem_core::PrincipalId;
use totem_adapter_vault::{
    is_valid_secret_name, SecretEntry, SecretKind, SecretMetadata, SecretValue, VaultError,
    VaultStore,
};
use zeroize::Zeroizing;

/// `SecretKind::RadioKey` protocol label for every HomeKit key payload.
pub const HOMEKIT_RADIO_PROTOCOL: &str = "homekit";

/// Default vault secret name for the bridge's pairing payload.
pub const BRIDGE_PAIRINGS_SECRET_NAME: &str = "homekit-bridge-pairings";

/// Default vault secret name for the controller's pairing payload.
pub const CONTROLLER_PAIRINGS_SECRET_NAME: &str = "homekit-controller-pairings";

/// Source of the timestamps written into the vault entry's metadata.
///
/// Injected so tests run on a fixed instant; the default reads `Utc::now`.
pub type VaultClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Errors from a [`VaultSlot`]. None of them ever carries key material.
#[derive(Debug, Error)]
pub enum VaultSlotError {
    /// The name is not one the vault can store.
    #[error("'{0}' cannot name a vault entry: use 1 to 128 letters, digits, '.', '_' or '-'")]
    InvalidName(String),

    /// An entry of another kind already uses this name. It was neither read nor replaced.
    #[error(
        "the vault entry '{name}' holds a {kind} secret, not a HomeKit key; it was left as it is"
    )]
    WrongKind {
        /// The slot's secret name.
        name: String,
        /// The kind found in the vault (a label, never a value).
        kind: &'static str,
    },

    /// The vault could not read or write the entry.
    #[error("the vault could not read or write the HomeKit key entry '{name}': {source}")]
    Vault {
        /// The slot's secret name.
        name: String,
        /// The vault's own error, which never carries secret values.
        #[source]
        source: VaultError,
    },
}

/// A vault secret name, parsed once so it can never be invalid later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotName(String);

impl SlotName {
    /// Parses `raw` into a slot name the vault accepts (`[A-Za-z0-9._-]{1,128}`).
    pub fn parse(raw: impl Into<String>) -> Result<Self, VaultSlotError> {
        let raw = raw.into();
        if is_valid_secret_name(&raw) {
            Ok(Self(raw))
        } else {
            Err(VaultSlotError::InvalidName(raw))
        }
    }

    /// The name as stored in the vault.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SlotName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a move from a pairing file into the vault did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationOutcome {
    /// Neither the vault nor the file held pairings: a fresh identity was sealed.
    Created,
    /// The vault already held the pairings and there was no file.
    AlreadyInVault,
    /// The file's pairings were sealed in the vault, read back and found equal.
    Migrated {
        /// Number of pairings carried over.
        pairings: usize,
        /// `false` when the clear-text file could not be deleted; it is retried next start.
        file_removed: bool,
    },
    /// The vault already held this identity and a file of the same identity was left
    /// over (an interrupted move). The vault is authoritative, so the file was dropped.
    StaleFileRemoved {
        /// `false` when the clear-text file could not be deleted; it is retried next start.
        file_removed: bool,
    },
}

/// One named vault entry holding a sealed HomeKit pairing payload.
#[derive(Clone)]
pub struct VaultSlot {
    vault: Arc<VaultStore>,
    owner: PrincipalId,
    name: SlotName,
    clock: VaultClock,
    /// When the entry was first sealed, kept so a rewrite does not reset it.
    created_at: Arc<Mutex<Option<DateTime<Utc>>>>,
}

impl VaultSlot {
    /// Names the entry `name` owned by the adapter principal `owner` in `vault`.
    pub fn new(vault: Arc<VaultStore>, owner: PrincipalId, name: SlotName) -> Self {
        Self {
            vault,
            owner,
            name,
            clock: Arc::new(Utc::now),
            created_at: Arc::new(Mutex::new(None)),
        }
    }

    /// Replaces the clock used for the entry's metadata timestamps.
    pub fn with_clock(mut self, clock: VaultClock) -> Self {
        self.clock = clock;
        self
    }

    /// The adapter principal that owns the entry.
    pub fn owner(&self) -> &PrincipalId {
        &self.owner
    }

    /// The entry's secret name.
    pub fn name(&self) -> &SlotName {
        &self.name
    }

    fn kind() -> SecretKind {
        SecretKind::RadioKey {
            protocol: HOMEKIT_RADIO_PROTOCOL.to_string(),
        }
    }

    fn vault_error(&self, source: VaultError) -> VaultSlotError {
        VaultSlotError::Vault {
            name: self.name.as_str().to_string(),
            source,
        }
    }

    /// Reads the sealed payload, or `None` when the entry does not exist.
    ///
    /// An entry of any other kind under this name is refused with
    /// [`VaultSlotError::WrongKind`] and its value is never handed out.
    pub fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, VaultSlotError> {
        let Some(entry) = self
            .vault
            .get(&self.owner, self.name.as_str())
            .map_err(|source| self.vault_error(source))?
        else {
            return Ok(None);
        };
        if entry.metadata.kind != Self::kind() {
            return Err(VaultSlotError::WrongKind {
                name: self.name.as_str().to_string(),
                kind: entry.metadata.kind.kind_label(),
            });
        }
        *self.created_at.lock() = Some(entry.metadata.created_at);
        Ok(Some(Zeroizing::new(entry.value.as_bytes().to_vec())))
    }

    /// Seals `payload` as the entry's new value, replacing the old one in one vault write.
    pub fn store(&self, payload: &[u8]) -> Result<(), VaultSlotError> {
        let now = (self.clock)();
        let created_at = *self.created_at.lock().get_or_insert(now);
        let entry = SecretEntry {
            metadata: SecretMetadata {
                adapter_id: self.owner.clone(),
                secret_name: self.name.as_str().to_string(),
                // Never injected into any outbound request: no host may receive it.
                allowed_hosts: Vec::new(),
                kind: Self::kind(),
                expires_at: None,
                created_at,
                updated_at: now,
            },
            value: SecretValue::new(payload.to_vec()),
        };
        self.vault
            .put(entry)
            .map_err(|source| self.vault_error(source))
    }

    /// Deletes the entry. Returns `true` when it existed.
    pub fn clear(&self) -> Result<bool, VaultSlotError> {
        let removed = self
            .vault
            .delete(&self.owner, self.name.as_str())
            .map_err(|source| self.vault_error(source))?;
        *self.created_at.lock() = None;
        Ok(removed)
    }
}

/// Redacted: names the entry, never its value.
impl fmt::Debug for VaultSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSlot")
            .field("owner", &self.owner.as_str())
            .field("name", &self.name.as_str())
            .field("value", &"<sealed>")
            .finish()
    }
}

/// Removes a migrated clear-text pairing file, reporting (not failing on) an error.
///
/// The vault copy is already authoritative when this runs, so a file that cannot be
/// deleted only means the next start tries again.
pub fn remove_migrated_file(path: &std::path::Path) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "the HomeKit pairings are in the vault, but the old clear-text pairing file \
                 could not be deleted; it will be tried again on the next start"
            );
            false
        }
    }
}

/// Reads a pairing file, or `None` when it does not exist.
pub fn read_pairing_file(path: &std::path::Path) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}
