//! Vault-backed persistence for the native Zigbee coordinator network.
//!
//! Stores the coordinator's [`NetworkKey`], [`LinkKey`], [`PanId`], [`ExtendedPanId`],
//! [`RadioChannel`], and [`TxPower`] in [`totem_adapter_vault::VaultStore`] as a single
//! [`SecretKind::RadioKey`] with `protocol: "zigbee"` and an empty egress host list.
//!
//! Storing the network as a `RadioKey` ensures that:
//! - encrypted backups with `BackupScope::RadioKeysOnly` preserve the Zigbee network across
//!   reboots and dongle replacements without re-pairing every device;
//! - no raw key material ever appears in `Debug`, `Display`, error messages, or logs;
//! - egress brokers never inject the key material into outbound network requests;
//! - every loaded field is parsed back into its narrow `totem-zigbee` newtype at the boundary.

use std::fmt;
use std::sync::Arc;

use totem_adapter_sdk::totem_core::PrincipalId;
use totem_adapter_vault::{
    is_valid_secret_name, SecretEntry, SecretKind, SecretValue, VaultError, VaultStore,
};
use totem_zigbee::coordinator::NetworkSettings;
use totem_zigbee::ids::{
    ExtendedPanId, IdError, LinkKey, NetworkKey, PanId, RadioChannel, TxPower,
};

/// `SecretKind::RadioKey` protocol label for Zigbee coordinator network state.
pub const ZIGBEE_RADIO_PROTOCOL: &str = "zigbee";

/// Default vault secret name for the native Zigbee coordinator network.
pub const DEFAULT_NETWORK_SECRET_NAME: &str = "zigbee-coordinator-network";

/// Binary magic + format version prefix for sealed Zigbee network records.
const SEALED_MAGIC: [u8; 4] = *b"TZN1";

/// Exact byte length of a version-1 sealed Zigbee network record:
/// 4 (magic) + 2 (pan_id) + 8 (extended_pan_id) + 1 (channel) + 1 (tx_power)
/// + 16 (network_key) + 16 (link_key) = 48 bytes.
const SEALED_LEN: usize = 48;

/// Errors returned by [`VaultNetworkStore`]. Never includes raw key bytes.
#[derive(Debug)]
pub enum VaultNetworkError {
    /// The slot name is not accepted by `VaultStore`.
    InvalidSlotName(String),
    /// An entry already exists under this slot name with a different secret kind.
    WrongKind {
        /// The slot's secret name.
        name: String,
        /// The label of the kind found in the vault.
        kind: &'static str,
    },
    /// The sealed record bytes did not match the versioned binary layout.
    CorruptPayload(&'static str),
    /// A field inside the sealed record failed `totem-zigbee` boundary parsing.
    InvalidField(IdError),
    /// The underlying vault backend returned an error.
    Vault {
        /// The slot's secret name.
        name: String,
        /// The vault error (never holds secret values).
        source: VaultError,
    },
}

impl fmt::Display for VaultNetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlotName(raw) => write!(
                f,
                "'{raw}' cannot name a Zigbee vault entry: use 1 to 128 ASCII letters, digits, '.', '_' or '-'"
            ),
            Self::WrongKind { name, kind } => write!(
                f,
                "vault entry '{name}' holds a {kind} secret, not a Zigbee radio key"
            ),
            Self::CorruptPayload(reason) => {
                write!(f, "sealed Zigbee network payload is corrupt: {reason}")
            }
            Self::InvalidField(err) => {
                write!(f, "sealed Zigbee network field failed validation: {err}")
            }
            Self::Vault { name, source } => {
                write!(f, "vault operation on Zigbee network '{name}' failed: {source}")
            }
        }
    }
}

impl std::error::Error for VaultNetworkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidField(err) => Some(err),
            Self::Vault { source, .. } => Some(source),
            Self::InvalidSlotName(_) | Self::WrongKind { .. } | Self::CorruptPayload(_) => None,
        }
    }
}

impl From<IdError> for VaultNetworkError {
    fn from(err: IdError) -> Self {
        Self::InvalidField(err)
    }
}

/// A parsed vault secret name (`[A-Za-z0-9._-]{1,128}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSlotName(String);

impl NetworkSlotName {
    /// Parses `raw` into a vault-accepted slot name.
    pub fn parse(raw: impl Into<String>) -> Result<Self, VaultNetworkError> {
        let raw = raw.into();
        if is_valid_secret_name(&raw) {
            Ok(Self(raw))
        } else {
            Err(VaultNetworkError::InvalidSlotName(raw))
        }
    }

    /// Returns the default slot name (`zigbee-coordinator-network`).
    #[must_use]
    pub fn default_slot() -> Self {
        Self(DEFAULT_NETWORK_SECRET_NAME.to_string())
    }

    /// Returns the raw slot name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for NetworkSlotName {
    fn default() -> Self {
        Self::default_slot()
    }
}

impl fmt::Display for NetworkSlotName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Complete Zigbee coordinator network parameters and keys stored in the vault.
///
/// `Debug` redacts both `network_key` and `link_key`. Both keys are zeroized on drop by
/// `totem-zigbee`.
#[derive(PartialEq, Eq)]
pub struct StoredNetwork {
    /// 16-bit PAN identifier (never `0x0000` or `0xFFFF`).
    pub pan_id: PanId,
    /// 64-bit extended PAN identifier (never all zeros or all ones).
    pub extended_pan_id: ExtendedPanId,
    /// 2.4 GHz IEEE 802.15.4 channel (`11..=26`).
    pub channel: RadioChannel,
    /// Radio TX power in dBm (`-20..=20`).
    pub tx_power: TxPower,
    /// 128-bit Zigbee network key.
    pub network_key: NetworkKey,
    /// 128-bit trust-center link key.
    pub link_key: LinkKey,
}

impl fmt::Debug for StoredNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredNetwork")
            .field("pan_id", &self.pan_id)
            .field("extended_pan_id", &self.extended_pan_id)
            .field("channel", &self.channel)
            .field("tx_power", &self.tx_power)
            .field("network_key", &"<redacted>")
            .field("link_key", &"<redacted>")
            .finish()
    }
}

impl StoredNetwork {
    /// Builds a [`StoredNetwork`] from already-parsed Zigbee identifiers and keys.
    #[must_use]
    pub fn new(
        pan_id: PanId,
        extended_pan_id: ExtendedPanId,
        channel: RadioChannel,
        tx_power: TxPower,
        network_key: NetworkKey,
        link_key: LinkKey,
    ) -> Self {
        Self {
            pan_id,
            extended_pan_id,
            channel,
            tx_power,
            network_key,
            link_key,
        }
    }

    /// Clones this record's parameters and keys into a fresh [`StoredNetwork`].
    ///
    /// Both keys are non-zero by construction, so constructing fresh key handles cannot fail.
    pub fn try_clone(&self) -> Result<Self, VaultNetworkError> {
        let network_key = NetworkKey::new(*self.network_key.expose_secret())?;
        let link_key = LinkKey::new(*self.link_key.expose_secret())?;
        Ok(Self {
            pan_id: self.pan_id,
            extended_pan_id: self.extended_pan_id,
            channel: self.channel,
            tx_power: self.tx_power,
            network_key,
            link_key,
        })
    }

    /// Converts a borrowed [`StoredNetwork`] into [`NetworkSettings`] for `CoordinatorEngine`.
    pub fn to_network_settings(&self) -> Result<NetworkSettings, VaultNetworkError> {
        let network_key = NetworkKey::new(*self.network_key.expose_secret())?;
        Ok(NetworkSettings {
            pan_id: self.pan_id,
            extended_pan_id: self.extended_pan_id,
            channel: self.channel,
            tx_power: self.tx_power,
            network_key,
        })
    }

    /// Consumes this [`StoredNetwork`] into [`NetworkSettings`] for `CoordinatorEngine`.
    #[must_use]
    pub fn into_network_settings(self) -> NetworkSettings {
        NetworkSettings {
            pan_id: self.pan_id,
            extended_pan_id: self.extended_pan_id,
            channel: self.channel,
            tx_power: self.tx_power,
            network_key: self.network_key,
        }
    }

    /// Encodes this network into a zero-on-drop [`SecretValue`] using the fixed versioned binary
    /// layout, wiping the stack scratch buffer before returning.
    #[must_use]
    pub fn encode_sealed(&self) -> SecretValue {
        let mut buf = [0u8; SEALED_LEN];
        buf[0..4].copy_from_slice(&SEALED_MAGIC);
        buf[4..6].copy_from_slice(&self.pan_id.get().to_le_bytes());
        buf[6..14].copy_from_slice(&self.extended_pan_id.to_be_bytes());
        buf[14] = self.channel.get();
        buf[15] = self.tx_power.get().to_le_bytes()[0];
        buf[16..32].copy_from_slice(self.network_key.expose_secret());
        buf[32..48].copy_from_slice(self.link_key.expose_secret());

        let value = SecretValue::new(buf.to_vec());
        wipe_bytes(&mut buf);
        value
    }

    /// Decodes and parses a sealed byte slice into a [`StoredNetwork`].
    pub fn decode_sealed(bytes: &[u8]) -> Result<Self, VaultNetworkError> {
        if bytes.len() != SEALED_LEN {
            return Err(VaultNetworkError::CorruptPayload("unexpected byte length"));
        }
        if bytes.get(0..4) != Some(&SEALED_MAGIC[..]) {
            return Err(VaultNetworkError::CorruptPayload("unknown record header"));
        }

        let pan_bytes: [u8; 2] = bytes[4..6]
            .try_into()
            .map_err(|_| VaultNetworkError::CorruptPayload("missing PAN id"))?;
        let epan_bytes: [u8; 8] = bytes[6..14]
            .try_into()
            .map_err(|_| VaultNetworkError::CorruptPayload("missing extended PAN id"))?;
        let pan_id = PanId::new(u16::from_le_bytes(pan_bytes))?;
        let extended_pan_id = ExtendedPanId::new(epan_bytes)?;
        let channel = RadioChannel::new(bytes[14])?;
        let tx_power = TxPower::new(i8::from_le_bytes([bytes[15]]))?;

        let mut net_bytes = [0u8; 16];
        net_bytes.copy_from_slice(&bytes[16..32]);
        let network_key_res = NetworkKey::new(net_bytes);
        wipe_bytes(&mut net_bytes);
        let network_key = network_key_res?;

        let mut link_bytes = [0u8; 16];
        link_bytes.copy_from_slice(&bytes[32..48]);
        let link_key_res = LinkKey::new(link_bytes);
        wipe_bytes(&mut link_bytes);
        let link_key = link_key_res?;

        Ok(Self {
            pan_id,
            extended_pan_id,
            channel,
            tx_power,
            network_key,
            link_key,
        })
    }
}

/// Overwrites `buf` with zeros using a black-box hint to prevent dead-store elimination.
fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(buf);
}

/// Vault persistence handle for one Zigbee coordinator network.
#[derive(Clone)]
pub struct VaultNetworkStore {
    vault: Arc<VaultStore>,
    owner: PrincipalId,
    slot: NetworkSlotName,
}

impl VaultNetworkStore {
    /// Creates a store targeting `(owner, slot)` inside `vault`.
    #[must_use]
    pub fn new(vault: Arc<VaultStore>, owner: PrincipalId, slot: NetworkSlotName) -> Self {
        Self { vault, owner, slot }
    }

    /// Returns the adapter principal that owns the vault entry.
    #[must_use]
    pub fn owner(&self) -> &PrincipalId {
        &self.owner
    }

    /// Returns the vault slot name.
    #[must_use]
    pub fn slot(&self) -> &NetworkSlotName {
        &self.slot
    }

    /// Returns the underlying shared [`VaultStore`].
    #[must_use]
    pub fn vault(&self) -> &Arc<VaultStore> {
        &self.vault
    }

    /// The required [`SecretKind`] for Zigbee coordinator network entries.
    #[must_use]
    pub fn secret_kind() -> SecretKind {
        SecretKind::RadioKey {
            protocol: ZIGBEE_RADIO_PROTOCOL.to_string(),
        }
    }

    /// Loads the persisted Zigbee coordinator network from the vault, or returns `Ok(None)` if
    /// no network has been sealed yet.
    ///
    /// Refuses entries whose [`SecretKind`] is not `SecretKind::RadioKey { protocol: "zigbee" }`.
    pub fn load(&self) -> Result<Option<StoredNetwork>, VaultNetworkError> {
        let Some(entry) = self
            .vault
            .get(&self.owner, self.slot.as_str())
            .map_err(|source| VaultNetworkError::Vault {
                name: self.slot.as_str().to_string(),
                source,
            })?
        else {
            return Ok(None);
        };
        if entry.metadata.kind != Self::secret_kind() {
            return Err(VaultNetworkError::WrongKind {
                name: self.slot.as_str().to_string(),
                kind: entry.metadata.kind.kind_label(),
            });
        }
        StoredNetwork::decode_sealed(entry.value.as_bytes()).map(Some)
    }

    /// Persists `network` in the vault as `SecretKind::RadioKey { protocol: "zigbee" }` with an
    /// empty `allowed_hosts` list so it can never be injected into outbound egress traffic.
    pub fn save(&self, network: &StoredNetwork) -> Result<(), VaultNetworkError> {
        let entry = SecretEntry::new(
            self.owner.clone(),
            self.slot.as_str(),
            Vec::new(),
            Self::secret_kind(),
            network.encode_sealed(),
            None,
        );
        self.vault
            .put(entry)
            .map_err(|source| VaultNetworkError::Vault {
                name: self.slot.as_str().to_string(),
                source,
            })
    }

    /// Removes the persisted Zigbee network entry from the vault. Returns `true` if one existed.
    pub fn clear(&self) -> Result<bool, VaultNetworkError> {
        self.vault
            .delete(&self.owner, self.slot.as_str())
            .map_err(|source| VaultNetworkError::Vault {
                name: self.slot.as_str().to_string(),
                source,
            })
    }
}

impl fmt::Debug for VaultNetworkStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultNetworkStore")
            .field("owner", &self.owner.as_str())
            .field("slot", &self.slot.as_str())
            .field("keys", &"<sealed>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use totem_adapter_vault::{BackupKdfParams, BackupScope};

    use super::*;

    const TEST_NET_KEY: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x42,
    ];
    const TEST_LINK_KEY: [u8; 16] = [
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
        0x90,
    ];

    fn sample_network() -> StoredNetwork {
        StoredNetwork::new(
            PanId::new(0x1A62).expect("pan id"),
            ExtendedPanId::new([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]).expect("epan"),
            RadioChannel::new(15).expect("channel"),
            TxPower::new(8).expect("tx power"),
            NetworkKey::new(TEST_NET_KEY).expect("network key"),
            LinkKey::new(TEST_LINK_KEY).expect("link key"),
        )
    }

    fn owner() -> PrincipalId {
        PrincipalId::new("/adapters/zigbee").expect("principal")
    }

    #[test]
    fn round_trips_network_through_vault_as_zigbee_radio_key() {
        let vault = Arc::new(VaultStore::in_memory());
        let store = VaultNetworkStore::new(Arc::clone(&vault), owner(), NetworkSlotName::default());
        assert!(store.load().expect("empty load").is_none());

        let original = sample_network();
        store.save(&original).expect("save");

        let meta = vault.list_metadata(Some(&owner())).expect("list metadata");
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].secret_name, DEFAULT_NETWORK_SECRET_NAME);
        assert_eq!(
            meta[0].kind,
            SecretKind::RadioKey {
                protocol: "zigbee".to_string()
            }
        );
        assert!(meta[0].allowed_hosts.is_empty());

        let loaded = store.load().expect("load").expect("present");
        assert_eq!(loaded, original);
    }

    #[test]
    fn debug_and_display_never_leak_raw_keys() {
        let network = sample_network();
        let vault = Arc::new(VaultStore::in_memory());
        let store = VaultNetworkStore::new(vault, owner(), NetworkSlotName::default());

        let net_dbg = format!("{network:?}");
        let store_dbg = format!("{store:?}");
        for text in [&net_dbg, &store_dbg] {
            assert!(!text.contains("11223344"));
            assert!(!text.contains("a1b2c3d4"));
            assert!(!text.contains("A1B2C3D4"));
            assert!(!text.contains("17, 34, 51"));
        }
        assert!(net_dbg.contains("<redacted>"));
        assert!(store_dbg.contains("<sealed>"));
    }

    #[test]
    fn radio_keys_only_encrypted_backup_preserves_zigbee_network() {
        let source_vault = Arc::new(VaultStore::in_memory());
        let source_store = VaultNetworkStore::new(
            Arc::clone(&source_vault),
            owner(),
            NetworkSlotName::default(),
        );
        let original = sample_network();
        source_store.save(&original).expect("save");

        let fast_params = BackupKdfParams {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        let envelope = source_vault
            .export_encrypted_backup_with_params(
                b"test-backup-passphrase",
                BackupScope::RadioKeysOnly,
                fast_params,
            )
            .expect("export backup");
        assert_eq!(envelope.record_count, 1);

        let restored_vault = Arc::new(VaultStore::in_memory());
        let report = restored_vault
            .import_encrypted_backup(&envelope, b"test-backup-passphrase")
            .expect("import backup");
        assert_eq!(report.radio_keys_imported, 1);

        let restored_store = VaultNetworkStore::new(
            Arc::clone(&restored_vault),
            owner(),
            NetworkSlotName::default(),
        );
        let restored = restored_store.load().expect("load").expect("present");
        assert_eq!(restored, original);
    }

    #[test]
    fn wrong_secret_kind_is_rejected_without_reading_bytes() {
        let vault = Arc::new(VaultStore::in_memory());
        vault
            .put(SecretEntry::new(
                owner(),
                DEFAULT_NETWORK_SECRET_NAME,
                Vec::new(),
                SecretKind::StaticToken,
                SecretValue::new(vec![0u8; SEALED_LEN]),
                None,
            ))
            .expect("seed wrong kind");

        let store = VaultNetworkStore::new(vault, owner(), NetworkSlotName::default());
        let err = store.load().expect_err("wrong kind must fail");
        assert!(matches!(
            err,
            VaultNetworkError::WrongKind {
                kind: "static_token",
                ..
            }
        ));
    }

    #[test]
    fn corrupt_and_out_of_range_payloads_fail_closed() {
        assert!(matches!(
            StoredNetwork::decode_sealed(&[0u8; 10]),
            Err(VaultNetworkError::CorruptPayload(_))
        ));

        let mut bad_magic = sample_network().encode_sealed().as_bytes().to_vec();
        bad_magic[0] = b'X';
        assert!(matches!(
            StoredNetwork::decode_sealed(&bad_magic),
            Err(VaultNetworkError::CorruptPayload(_))
        ));

        // Reserved PAN ID 0x0000 must be rejected at parse time.
        let mut bad_pan = sample_network().encode_sealed().as_bytes().to_vec();
        bad_pan[4] = 0;
        bad_pan[5] = 0;
        assert!(matches!(
            StoredNetwork::decode_sealed(&bad_pan),
            Err(VaultNetworkError::InvalidField(IdError::ReservedPanId(0)))
        ));

        // Channel 10 (out of 11..=26) must be rejected.
        let mut bad_channel = sample_network().encode_sealed().as_bytes().to_vec();
        bad_channel[14] = 10;
        assert!(matches!(
            StoredNetwork::decode_sealed(&bad_channel),
            Err(VaultNetworkError::InvalidField(IdError::ChannelOutOfRange(
                10
            )))
        ));

        // All-zero network key must be rejected.
        let mut zero_key = sample_network().encode_sealed().as_bytes().to_vec();
        zero_key[16..32].fill(0);
        assert!(matches!(
            StoredNetwork::decode_sealed(&zero_key),
            Err(VaultNetworkError::InvalidField(IdError::ZeroKey))
        ));
    }

    #[test]
    fn slot_name_parses_only_vault_safe_identifiers() {
        assert!(NetworkSlotName::parse("zigbee-net-1").is_ok());
        assert!(NetworkSlotName::parse("").is_err());
        assert!(NetworkSlotName::parse("bad/slot").is_err());
        assert!(NetworkSlotName::parse("__oauth_bundle:x").is_err());
    }
}
