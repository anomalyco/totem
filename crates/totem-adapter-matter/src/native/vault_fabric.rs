//! Vault-backed persistence for the native Matter fabric PKI and commissioned node records.
//!
//! Every secret is sealed in [`totem_adapter_vault::VaultStore`] as
//! [`SecretKind::RadioKey`] with `protocol: "matter"` and an empty `allowed_hosts` list, so:
//!
//! 1. Encrypted `RadioKeysOnly` vault backups preserve the Matter fabric and node resumption
//!    records across host replacements without re-commissioning devices.
//! 2. No HTTP egress broker can ever expand these secrets into an outbound request header.
//! 3. Raw private keys, IPK bytes, and CASE resumption secrets never appear in `Debug`,
//!    `Display`, or tracing output.

use std::fmt;
use std::sync::Arc;

use rand_core::CryptoRng;
use totem_adapter_sdk::totem_core::PrincipalId;
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultError, VaultStore};
use totem_matter::clock::UnixTime;
use totem_matter::controller::{
    ControllerConfig, ControllerError, FabricMaterial, NodeRecord, PersistUpdate,
};
use totem_matter::ids::NodeId;

/// Vault protocol tag for all native Matter fabric and node secrets.
pub const MATTER_RADIO_PROTOCOL: &str = "matter";

/// Vault secret name for the fabric RCAC P-256 private key (32 bytes).
pub const FABRIC_ROOT_KEY_SECRET: &str = "matter.fabric.root-key";
/// Vault secret name for the fabric RCAC Matter TLV certificate.
pub const FABRIC_ROOT_CERT_SECRET: &str = "matter.fabric.root-cert";
/// Vault secret name for the fabric IPK epoch key (16 bytes).
pub const FABRIC_IPK_EPOCH_KEY_SECRET: &str = "matter.fabric.ipk-epoch-key";
/// Vault secret name for the hub NOC P-256 private key (32 bytes).
pub const FABRIC_HUB_NOC_KEY_SECRET: &str = "matter.fabric.hub-noc-key";
/// Vault secret name for the hub NOC Matter TLV certificate.
pub const FABRIC_HUB_NOC_CERT_SECRET: &str = "matter.fabric.hub-noc";

/// Prefix for commissioned node records (carrying CASE resumption secrets).
pub const NODE_RECORD_SECRET_PREFIX: &str = "matter.node.";

const FABRIC_SECRET_NAMES: [&str; 5] = [
    FABRIC_ROOT_KEY_SECRET,
    FABRIC_ROOT_CERT_SECRET,
    FABRIC_IPK_EPOCH_KEY_SECRET,
    FABRIC_HUB_NOC_KEY_SECRET,
    FABRIC_HUB_NOC_CERT_SECRET,
];

/// Errors returned while loading or sealing Matter fabric material in the vault.
///
/// Error messages never include raw secret bytes.
#[derive(Debug, thiserror::Error)]
pub enum VaultFabricError {
    /// Underlying vault storage failure.
    #[error("vault operation failed: {0}")]
    Vault(#[from] VaultError),

    /// Matter core rejected a generated or loaded key, certificate, or record.
    #[error("matter fabric record error: {0}")]
    Matter(#[from] ControllerError),

    /// Only a subset of the five fabric entries existed in the vault (fail closed rather
    /// than silently generating a new fabric and orphaning commissioned nodes).
    #[error("incomplete Matter fabric in vault: found {present} of {expected} required entries")]
    IncompleteFabric { present: usize, expected: usize },

    /// An entry stored under a Matter fabric or node key had an unexpected `SecretKind`.
    #[error("unexpected secret kind for '{secret_name}': expected radio_key(matter)")]
    WrongSecretKind { secret_name: String },

    /// The stored hub NOC belongs to a different fabric id or hub node id than configured.
    #[error("stored Matter fabric identity does not match controller configuration")]
    FabricIdentityMismatch,

    /// A persisted node secret name did not parse as a valid 16-hex-digit node id.
    #[error("malformed Matter node secret name '{secret_name}'")]
    MalformedNodeSecretName { secret_name: String },

    /// A persisted node record decoded to a different node id than its vault key.
    #[error("persisted node record id {decoded} does not match vault key {expected}")]
    NodeIdMismatch { expected: NodeId, decoded: NodeId },
}

/// Vault-backed store for a native Matter controller's fabric PKI and commissioned nodes.
#[derive(Clone)]
pub struct VaultFabricStore {
    vault: Arc<VaultStore>,
    principal: PrincipalId,
}

impl fmt::Debug for VaultFabricStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultFabricStore")
            .field("principal", &self.principal)
            .finish_non_exhaustive()
    }
}

impl VaultFabricStore {
    /// Creates a fabric store scoped to `principal` inside `vault`.
    pub fn new(vault: Arc<VaultStore>, principal: PrincipalId) -> Self {
        Self { vault, principal }
    }

    /// Returns the owning adapter principal under which secrets are scoped.
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns the vault secret name for a commissioned node record.
    pub fn node_secret_name(node_id: NodeId) -> String {
        format!("{NODE_RECORD_SECRET_PREFIX}{:016x}", node_id.get())
    }

    /// Loads the five fabric entries from the vault and validates key/certificate integrity.
    ///
    /// Returns `Ok(None)` only when all five entries are absent. A partial fabric fails
    /// closed with [`VaultFabricError::IncompleteFabric`].
    pub fn load_fabric(&self) -> Result<Option<FabricMaterial>, VaultFabricError> {
        let mut entries: Vec<Option<SecretEntry>> = Vec::with_capacity(FABRIC_SECRET_NAMES.len());
        let mut present = 0usize;
        for name in FABRIC_SECRET_NAMES {
            let entry = self.vault.get(&self.principal, name)?;
            if let Some(ref found) = entry {
                ensure_matter_radio_kind(name, &found.metadata.kind)?;
                present += 1;
            }
            entries.push(entry);
        }

        if present == 0 {
            return Ok(None);
        }
        if present != FABRIC_SECRET_NAMES.len() {
            return Err(VaultFabricError::IncompleteFabric {
                present,
                expected: FABRIC_SECRET_NAMES.len(),
            });
        }

        let mut iter = entries.into_iter().flatten();
        let (Some(root_key), Some(root_cert), Some(ipk_epoch), Some(hub_key), Some(hub_noc)) = (
            iter.next(),
            iter.next(),
            iter.next(),
            iter.next(),
            iter.next(),
        ) else {
            return Err(VaultFabricError::IncompleteFabric {
                present,
                expected: FABRIC_SECRET_NAMES.len(),
            });
        };

        let fabric = FabricMaterial::from_parts(
            root_key.value.as_bytes(),
            root_cert.value.as_bytes(),
            ipk_epoch.value.as_bytes(),
            hub_key.value.as_bytes(),
            hub_noc.value.as_bytes(),
        )?;
        Ok(Some(fabric))
    }

    /// Seals all five parts of `fabric` into the vault as `SecretKind::RadioKey { protocol: "matter" }`.
    pub fn save_fabric(&self, fabric: &FabricMaterial) -> Result<(), VaultFabricError> {
        let root_key = fabric.root_key_bytes();
        let rcac_tlv = fabric.rcac_tlv()?;
        let ipk_epoch = fabric.ipk_epoch_bytes();
        let hub_key = fabric.hub_key_bytes();
        let hub_noc_tlv = fabric.hub_noc_tlv()?;

        self.put_radio_secret(FABRIC_ROOT_KEY_SECRET, root_key.as_slice().to_vec())?;
        self.put_radio_secret(FABRIC_ROOT_CERT_SECRET, rcac_tlv)?;
        self.put_radio_secret(FABRIC_IPK_EPOCH_KEY_SECRET, ipk_epoch.as_slice().to_vec())?;
        self.put_radio_secret(FABRIC_HUB_NOC_KEY_SECRET, hub_key.as_slice().to_vec())?;
        self.put_radio_secret(FABRIC_HUB_NOC_CERT_SECRET, hub_noc_tlv)?;
        Ok(())
    }

    /// Loads an existing fabric from the vault (verifying it matches `config`'s fabric id and
    /// hub node id) or generates and seals a fresh fabric when the vault has none.
    pub fn load_or_generate_fabric<R: CryptoRng + ?Sized>(
        &self,
        config: &ControllerConfig,
        now: UnixTime,
        rng: &mut R,
    ) -> Result<FabricMaterial, VaultFabricError> {
        if let Some(fabric) = self.load_fabric()? {
            let subject = fabric.hub_noc().subject();
            let fabric_matches = subject.fabric_id() == Some(config.fabric_id.get());
            let node_matches = subject.node_id() == Some(config.hub_node_id.get());
            if !fabric_matches || !node_matches {
                return Err(VaultFabricError::FabricIdentityMismatch);
            }
            return Ok(fabric);
        }

        let fabric = FabricMaterial::generate(config, now, rng)?;
        self.save_fabric(&fabric)?;
        Ok(fabric)
    }

    /// Seals a commissioned [`NodeRecord`] (including its CASE resumption secret) in the vault.
    pub fn save_node(&self, record: &NodeRecord) -> Result<(), VaultFabricError> {
        let encoded = record.to_bytes()?;
        let name = Self::node_secret_name(record.node_id);
        self.put_radio_secret(&name, encoded.as_slice().to_vec())
    }

    /// Removes a commissioned node's sealed record from the vault.
    pub fn delete_node(&self, node_id: NodeId) -> Result<bool, VaultFabricError> {
        let name = Self::node_secret_name(node_id);
        Ok(self.vault.delete(&self.principal, &name)?)
    }

    /// Loads every persisted [`NodeRecord`] belonging to this adapter principal.
    pub fn load_nodes(&self) -> Result<Vec<NodeRecord>, VaultFabricError> {
        let metadata = self.vault.list_metadata(Some(&self.principal))?;
        let mut records = Vec::new();
        for meta in metadata {
            let Some(hex_id) = meta.secret_name.strip_prefix(NODE_RECORD_SECRET_PREFIX) else {
                continue;
            };
            ensure_matter_radio_kind(&meta.secret_name, &meta.kind)?;
            let expected_id = parse_node_id_hex(&meta.secret_name, hex_id)?;
            let Some(entry) = self.vault.get(&self.principal, &meta.secret_name)? else {
                continue;
            };
            ensure_matter_radio_kind(&meta.secret_name, &entry.metadata.kind)?;
            let decoded = NodeRecord::from_bytes(entry.value.as_bytes())?;
            if decoded.node_id != expected_id {
                return Err(VaultFabricError::NodeIdMismatch {
                    expected: expected_id,
                    decoded: decoded.node_id,
                });
            }
            records.push(decoded);
        }
        records.sort_by_key(|r| r.node_id);
        Ok(records)
    }

    /// Applies one [`PersistUpdate`] emitted by [`totem_matter::controller::MatterController`].
    pub fn apply_persist_update(&self, update: &PersistUpdate) -> Result<(), VaultFabricError> {
        match update {
            PersistUpdate::Node(record) => self.save_node(record),
            PersistUpdate::NodeRemoved(node_id) => {
                let _ = self.delete_node(*node_id)?;
                Ok(())
            }
        }
    }

    fn put_radio_secret(&self, secret_name: &str, bytes: Vec<u8>) -> Result<(), VaultFabricError> {
        let entry = SecretEntry::new(
            self.principal.clone(),
            secret_name,
            Vec::new(),
            matter_radio_kind(),
            SecretValue::new(bytes),
            None,
        );
        self.vault.put(entry)?;
        Ok(())
    }
}

/// Returns the canonical [`SecretKind::RadioKey`] used for native Matter secrets.
pub fn matter_radio_kind() -> SecretKind {
    SecretKind::RadioKey {
        protocol: MATTER_RADIO_PROTOCOL.to_string(),
    }
}

fn ensure_matter_radio_kind(secret_name: &str, kind: &SecretKind) -> Result<(), VaultFabricError> {
    match kind {
        SecretKind::RadioKey { protocol } if protocol == MATTER_RADIO_PROTOCOL => Ok(()),
        _ => Err(VaultFabricError::WrongSecretKind {
            secret_name: secret_name.to_string(),
        }),
    }
}

fn parse_node_id_hex(secret_name: &str, hex_id: &str) -> Result<NodeId, VaultFabricError> {
    if hex_id.len() != 16 {
        return Err(VaultFabricError::MalformedNodeSecretName {
            secret_name: secret_name.to_string(),
        });
    }
    let raw =
        u64::from_str_radix(hex_id, 16).map_err(|_| VaultFabricError::MalformedNodeSecretName {
            secret_name: secret_name.to_string(),
        })?;
    NodeId::new(raw).map_err(|_| VaultFabricError::MalformedNodeSecretName {
        secret_name: secret_name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{TryCryptoRng, TryRng};
    use totem_adapter_vault::{is_valid_secret_name, BackupKdfParams, BackupScope};
    use totem_matter::attest::PaaTrustStore;
    use totem_matter::case::{ResumptionId, ResumptionRecord};
    use totem_matter::cert::CaseAuthTag;
    use totem_matter::clusters::FabricIndex;
    use totem_matter::controller::PeerAddress;
    use totem_matter::ids::{FabricId, ProductId, VendorId};
    use totem_matter::secret::SharedSecret;

    const FIXED_UNIX: u64 = 1_796_601_600;

    /// Deterministic test PRNG (xorshift64*, never for production).
    struct DetRng(u64);

    impl DetRng {
        fn new(seed: u64) -> Self {
            Self(seed | 1)
        }

        fn step(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
    }

    impl TryRng for DetRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok((self.step() >> 32) as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(self.step())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.step().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for DetRng {}

    fn test_config() -> ControllerConfig {
        ControllerConfig::new(
            FabricId::new(0xFAB0_0001).unwrap(),
            NodeId::new(0x0001_0001).unwrap(),
            CaseAuthTag::new(0x0001_0001).unwrap(),
            PaaTrustStore::new(),
        )
    }

    fn test_principal() -> PrincipalId {
        PrincipalId::new("/adapters/matter-native").unwrap()
    }

    fn fast_kdf() -> BackupKdfParams {
        BackupKdfParams {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn all_secret_names_are_valid_vault_identifiers() {
        for name in FABRIC_SECRET_NAMES {
            assert!(is_valid_secret_name(name), "invalid secret name: {name}");
        }
        let node_name = VaultFabricStore::node_secret_name(NodeId::new(0x0001_0042).unwrap());
        assert!(is_valid_secret_name(&node_name));
    }

    #[test]
    fn generates_seals_reloads_and_preserves_fabric_across_radio_keys_backup() {
        let vault = Arc::new(VaultStore::in_memory());
        let store = VaultFabricStore::new(Arc::clone(&vault), test_principal());
        let cfg = test_config();
        let mut rng = DetRng::new(42);

        assert!(store.load_fabric().unwrap().is_none());

        let generated = store
            .load_or_generate_fabric(&cfg, UnixTime::from_unix_seconds(FIXED_UNIX), &mut rng)
            .unwrap();

        // All 5 entries exist as SecretKind::RadioKey { protocol: "matter" } with empty allowed_hosts.
        let metadata = vault.list_metadata(Some(&test_principal())).unwrap();
        assert_eq!(metadata.len(), 5);
        for meta in &metadata {
            assert_eq!(meta.kind, matter_radio_kind());
            assert!(meta.kind.requires_persistence());
            assert!(meta.allowed_hosts.is_empty());
        }

        // Persist a commissioned node record carrying a resumption secret.
        let node_id = NodeId::new(0x0001_0000).unwrap();
        let record = NodeRecord {
            node_id,
            address: PeerAddress::new("127.0.0.1:5540").unwrap(),
            fabric_index: FabricIndex::new(1).unwrap(),
            vendor_id: VendorId::new(0xFFF1),
            product_id: ProductId::new(0x8000),
            resumption: Some(ResumptionRecord::from_parts(
                ResumptionId::from_bytes([0xAB; 16]),
                SharedSecret::from_bytes([0xCD; 32]),
                node_id,
                cfg.fabric_id,
                vec![cfg.admin_cat],
            )),
            label: None,
        };
        store
            .apply_persist_update(&PersistUpdate::Node(record.clone()))
            .unwrap();

        // Export an encrypted RadioKeysOnly backup and restore into a brand new vault.
        let envelope = vault
            .export_encrypted_backup_with_params(
                b"test-backup-passphrase",
                BackupScope::RadioKeysOnly,
                fast_kdf(),
            )
            .unwrap();
        let restored_vault = Arc::new(VaultStore::in_memory());
        let report = restored_vault
            .import_encrypted_backup(&envelope, b"test-backup-passphrase")
            .unwrap();
        assert_eq!(report.radio_keys_imported, 6);

        let restored_store = VaultFabricStore::new(restored_vault, test_principal());
        let loaded = restored_store
            .load_or_generate_fabric(&cfg, UnixTime::from_unix_seconds(FIXED_UNIX), &mut rng)
            .unwrap();
        assert_eq!(
            loaded.root_key_bytes().as_slice(),
            generated.root_key_bytes().as_slice()
        );
        assert_eq!(loaded.rcac_tlv().unwrap(), generated.rcac_tlv().unwrap());
        assert_eq!(
            loaded.ipk_epoch_bytes().as_slice(),
            generated.ipk_epoch_bytes().as_slice()
        );
        assert_eq!(
            loaded.hub_key_bytes().as_slice(),
            generated.hub_key_bytes().as_slice()
        );
        assert_eq!(
            loaded.hub_noc_tlv().unwrap(),
            generated.hub_noc_tlv().unwrap()
        );

        let loaded_nodes = restored_store.load_nodes().unwrap();
        assert_eq!(loaded_nodes.len(), 1);
        assert_eq!(loaded_nodes[0].node_id, node_id);
        assert_eq!(loaded_nodes[0].address.as_str(), "127.0.0.1:5540");
        assert_eq!(
            loaded_nodes[0]
                .resumption
                .as_ref()
                .unwrap()
                .resumption_id()
                .as_bytes(),
            &[0xAB; 16]
        );

        // Node removal deletes the sealed record.
        restored_store
            .apply_persist_update(&PersistUpdate::NodeRemoved(node_id))
            .unwrap();
        assert!(restored_store.load_nodes().unwrap().is_empty());
    }

    #[test]
    fn partial_fabric_fails_closed_and_debug_never_leaks_keys() {
        let vault = Arc::new(VaultStore::in_memory());
        let store = VaultFabricStore::new(Arc::clone(&vault), test_principal());
        let cfg = test_config();
        let mut rng = DetRng::new(99);

        let fabric = store
            .load_or_generate_fabric(&cfg, UnixTime::from_unix_seconds(FIXED_UNIX), &mut rng)
            .unwrap();

        let root_hex = to_hex(fabric.root_key_bytes().as_slice());
        let ipk_hex = to_hex(fabric.ipk_epoch_bytes().as_slice());
        let hub_hex = to_hex(fabric.hub_key_bytes().as_slice());

        let store_debug = format!("{store:?}");
        assert!(!store_debug.contains(&root_hex));
        assert!(!store_debug.contains(&ipk_hex));
        assert!(!store_debug.contains(&hub_hex));

        // Delete one entry to simulate partial corruption.
        assert!(vault
            .delete(&test_principal(), FABRIC_HUB_NOC_KEY_SECRET)
            .unwrap());
        let err = store.load_fabric().unwrap_err();
        assert!(matches!(
            err,
            VaultFabricError::IncompleteFabric {
                present: 4,
                expected: 5
            }
        ));
        let err_debug = format!("{err:?} {err}");
        assert!(!err_debug.contains(&root_hex));
        assert!(!err_debug.contains(&ipk_hex));
    }

    #[test]
    fn rejects_mismatched_fabric_identity_and_wrong_secret_kind() {
        let vault = Arc::new(VaultStore::in_memory());
        let store = VaultFabricStore::new(Arc::clone(&vault), test_principal());
        let cfg = test_config();
        let mut rng = DetRng::new(123);

        store
            .load_or_generate_fabric(&cfg, UnixTime::from_unix_seconds(FIXED_UNIX), &mut rng)
            .unwrap();

        let other_cfg = ControllerConfig::new(
            FabricId::new(0xFAB0_9999).unwrap(),
            NodeId::new(0x0001_0001).unwrap(),
            CaseAuthTag::new(0x0001_0001).unwrap(),
            PaaTrustStore::new(),
        );
        let err = store
            .load_or_generate_fabric(
                &other_cfg,
                UnixTime::from_unix_seconds(FIXED_UNIX),
                &mut rng,
            )
            .unwrap_err();
        assert!(matches!(err, VaultFabricError::FabricIdentityMismatch));

        // Overwrite one entry with CloudToken instead of RadioKey { protocol: "matter" }.
        vault
            .put(SecretEntry::new(
                test_principal(),
                FABRIC_IPK_EPOCH_KEY_SECRET,
                Vec::new(),
                SecretKind::CloudToken,
                SecretValue::new(vec![0u8; 16]),
                None,
            ))
            .unwrap();
        let err = store.load_fabric().unwrap_err();
        assert!(matches!(err, VaultFabricError::WrongSecretKind { .. }));
    }
}
