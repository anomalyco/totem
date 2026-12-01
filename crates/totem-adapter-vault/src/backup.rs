//! Passphrase-protected encrypted backup export/import for no-TPM hosts.
//!
//! Uses Argon2id (RFC 9106) key derivation + ChaCha20-Poly1305 AEAD with a random
//! 32-byte salt, random 96-bit nonce, versioned header, and Associated Data (AAD)
//! committing to all header fields so parameter tampering fails authentication.
//!
//! Designed so hosts without a TPM or hardware keystore can safely persist and
//! restore persistent [`SecretKind::RadioKey`] material (Z-Wave S2, Zigbee network
//! key, Matter fabric) across reboots without re-pairing every node, while allowing
//! ephemeral [`SecretKind::CloudToken`] credentials to remain excluded when desired.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use totem_core::PrincipalId;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::secret::{SecretEntry, SecretKind, SecretMetadata, SecretValue};
use crate::store::VaultStore;

/// Current encrypted backup envelope format version.
pub const BACKUP_FORMAT_VERSION: u32 = 1;

/// Canonical KDF identifier recorded in the backup envelope header.
pub const BACKUP_KDF_ARGON2ID: &str = "argon2id";

const MIN_MEMORY_KIB: u32 = 1024; // 1 MiB minimum
const MAX_MEMORY_KIB: u32 = 512 * 1024; // 512 MiB cap to guard against DoS envelopes
const MIN_ITERATIONS: u32 = 1;
const MAX_ITERATIONS: u32 = 64;
const MIN_PARALLELISM: u32 = 1;
const MAX_PARALLELISM: u32 = 16;

/// Selects which sealed secrets are included in an encrypted backup export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum BackupScope {
    /// Export every sealed secret in the vault.
    All,
    /// Export only persistent radio/fabric keys (`SecretKind::RadioKey`), excluding
    /// ephemeral/re-authorizable cloud tokens.
    RadioKeysOnly,
    /// Export all sealed secrets owned by a single adapter principal.
    Adapter { adapter_id: PrincipalId },
}

/// Argon2id parameters stored in the backup envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupKdfParams {
    /// Memory cost in KiB (e.g. `19_456` = 19 MiB OWASP baseline, `65_536` = 64 MiB).
    pub memory_kib: u32,
    /// Time cost (number of Argon2id iterations).
    pub iterations: u32,
    /// Degree of parallelism (lanes).
    pub parallelism: u32,
}

impl Default for BackupKdfParams {
    /// OWASP Argon2id baseline (`19 MiB`, 2 iterations, 1 lane).
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl BackupKdfParams {
    /// High-security Argon2id profile (`64 MiB`, 3 iterations, 1 lane).
    pub fn high_security() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }

    /// Validates parameter bounds to prevent degenerate or DoS-inducing envelopes.
    pub fn validate(&self) -> Result<(), VaultError> {
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(VaultError::Crypto(format!(
                "invalid Argon2id memory_kib {} (expected {}..={})",
                self.memory_kib, MIN_MEMORY_KIB, MAX_MEMORY_KIB
            )));
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err(VaultError::Crypto(format!(
                "invalid Argon2id iterations {} (expected {}..={})",
                self.iterations, MIN_ITERATIONS, MAX_ITERATIONS
            )));
        }
        if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&self.parallelism) {
            return Err(VaultError::Crypto(format!(
                "invalid Argon2id parallelism {} (expected {}..={})",
                self.parallelism, MIN_PARALLELISM, MAX_PARALLELISM
            )));
        }
        Ok(())
    }
}

/// Self-contained, passphrase-protected encrypted backup envelope.
///
/// Header fields are authenticated via ChaCha20-Poly1305 AAD so tampering with
/// `version`, `kdf`, `kdf_params`, `salt_b64`, `scope`, or `record_count` causes
/// decryption to fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackupEnvelope {
    pub version: u32,
    pub kdf: String,
    pub kdf_params: BackupKdfParams,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub scope: BackupScope,
    pub record_count: usize,
    pub created_at: DateTime<Utc>,
    pub ciphertext_b64: String,
}

impl EncryptedBackupEnvelope {
    /// Serializes the envelope as pretty JSON bytes suitable for writing to removable media.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, VaultError> {
        serde_json::to_vec_pretty(self)
            .map_err(|e| VaultError::StorageIo(format!("failed serializing backup envelope: {e}")))
    }

    /// Parses a JSON-encoded encrypted backup envelope.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        serde_json::from_slice(bytes)
            .map_err(|e| VaultError::StorageIo(format!("failed parsing backup envelope: {e}")))
    }

    fn build_aad(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            self.version,
            self.kdf.as_str(),
            &self.kdf_params,
            self.salt_b64.as_str(),
            &self.scope,
            self.record_count,
        ))
        .unwrap_or_default()
    }
}

/// Summary returned after unlocking and importing an [`EncryptedBackupEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupImportReport {
    pub imported_count: usize,
    pub radio_keys_imported: usize,
    pub cloud_tokens_imported: usize,
    pub other_secrets_imported: usize,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct BackupRecordPlaintext {
    #[zeroize(skip)]
    metadata: SecretMetadata,
    value_b64: String,
}

/// Exports secrets from `store` matching `scope` into an Argon2id + ChaCha20-Poly1305
/// passphrase-protected [`EncryptedBackupEnvelope`].
pub fn export_backup(
    store: &VaultStore,
    passphrase: &[u8],
    scope: BackupScope,
    kdf_params: BackupKdfParams,
) -> Result<EncryptedBackupEnvelope, VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::Crypto(
            "backup passphrase must not be empty".to_string(),
        ));
    }
    kdf_params.validate()?;

    let filter_adapter = match &scope {
        BackupScope::Adapter { adapter_id } => Some(adapter_id),
        BackupScope::All | BackupScope::RadioKeysOnly => None,
    };

    let metadatas = store.list_metadata(filter_adapter)?;
    let mut records = Vec::new();
    for meta in metadatas {
        if matches!(scope, BackupScope::RadioKeysOnly) && !meta.kind.requires_persistence() {
            continue;
        }
        if let Some(entry) = store.get(&meta.adapter_id, &meta.secret_name)? {
            records.push(BackupRecordPlaintext {
                metadata: entry.metadata,
                value_b64: BASE64.encode(entry.value.as_bytes()),
            });
        }
    }

    let plaintext = Zeroizing::new(
        serde_json::to_vec(&records)
            .map_err(|e| VaultError::Crypto(format!("failed serializing backup payload: {e}")))?,
    );

    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_argon2id_key(passphrase, &salt, kdf_params)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;

    let mut envelope = EncryptedBackupEnvelope {
        version: BACKUP_FORMAT_VERSION,
        kdf: BACKUP_KDF_ARGON2ID.to_string(),
        kdf_params,
        salt_b64: BASE64.encode(salt),
        nonce_b64: BASE64.encode(nonce_bytes),
        scope,
        record_count: records.len(),
        created_at: Utc::now(),
        ciphertext_b64: String::new(),
    };

    let aad = envelope.build_aad();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("backup encryption failed: {e}")))?;

    envelope.ciphertext_b64 = BASE64.encode(ciphertext);
    Ok(envelope)
}

/// Unlocks an [`EncryptedBackupEnvelope`] with `passphrase` and imports all contained
/// secrets into `store`.
pub fn import_backup(
    store: &VaultStore,
    envelope: &EncryptedBackupEnvelope,
    passphrase: &[u8],
) -> Result<BackupImportReport, VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::Crypto(
            "backup passphrase must not be empty".to_string(),
        ));
    }
    if envelope.version != BACKUP_FORMAT_VERSION {
        return Err(VaultError::Crypto(format!(
            "unsupported backup envelope version {}",
            envelope.version
        )));
    }
    if envelope.kdf != BACKUP_KDF_ARGON2ID {
        return Err(VaultError::Crypto(format!(
            "unsupported backup KDF '{}'",
            envelope.kdf
        )));
    }
    envelope.kdf_params.validate()?;

    let salt = BASE64
        .decode(&envelope.salt_b64)
        .map_err(|e| VaultError::Crypto(format!("invalid backup salt: {e}")))?;
    if salt.len() < 16 {
        return Err(VaultError::Crypto("backup salt too short".to_string()));
    }

    let nonce_raw = BASE64
        .decode(&envelope.nonce_b64)
        .map_err(|e| VaultError::Crypto(format!("invalid backup nonce: {e}")))?;
    if nonce_raw.len() != 12 {
        return Err(VaultError::Crypto("invalid backup nonce length".to_string()));
    }

    let ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| VaultError::Crypto(format!("invalid backup ciphertext: {e}")))?;

    let key = derive_argon2id_key(passphrase, &salt, envelope.kdf_params)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;

    let aad = envelope.build_aad();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_raw),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                VaultError::Crypto(
                    "backup unlock failed (wrong passphrase or tampered envelope)".to_string(),
                )
            })?,
    );

    let records: Vec<BackupRecordPlaintext> = serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| VaultError::Crypto(format!("corrupt backup payload: {e}")))?;

    if records.len() != envelope.record_count {
        return Err(VaultError::Crypto(format!(
            "backup record count mismatch: header claims {}, payload has {}",
            envelope.record_count,
            records.len()
        )));
    }

    let mut report = BackupImportReport {
        imported_count: 0,
        radio_keys_imported: 0,
        cloud_tokens_imported: 0,
        other_secrets_imported: 0,
    };

    for rec in &records {
        let raw_bytes = BASE64
            .decode(&rec.value_b64)
            .map_err(|e| VaultError::Crypto(format!("invalid secret bytes in backup: {e}")))?;

        match &rec.metadata.kind {
            SecretKind::RadioKey { .. } => report.radio_keys_imported += 1,
            SecretKind::CloudToken | SecretKind::OAuthToken { .. } => {
                report.cloud_tokens_imported += 1
            }
            SecretKind::StaticToken | SecretKind::HmacSigningKey => {
                report.other_secrets_imported += 1
            }
        }

        store.put(SecretEntry {
            metadata: rec.metadata.clone(),
            value: SecretValue::new(raw_bytes),
        })?;
        report.imported_count += 1;
    }

    Ok(report)
}

pub(crate) fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
    kdf_params: BackupKdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(32),
    )
    .map_err(|e| VaultError::Crypto(format!("invalid Argon2id params: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id derivation failed: {e}")))?;
    Ok(key)
}
