//! Pluggable sealed secret storage backends:
//! - [`InMemoryVault`]: zero-disk-write test/ephemeral backend with zero-on-drop values.
//! - [`EncryptedFileVault`]: Argon2id KDF + ChaCha20-Poly1305 AEAD encrypted-at-rest local
//!   vault with random salt/nonce and AAD bound to `(adapter_id, secret_name, allowed_hosts, kind)`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use parking_lot::RwLock;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use wrath_core::PrincipalId;
use zeroize::Zeroizing;

use crate::audit::{VaultAuditEvent, VaultAuditSink};
use crate::backup::{derive_argon2id_key, BackupKdfParams, BACKUP_KDF_ARGON2ID};
use crate::error::VaultError;
use crate::secret::{
    SecretEntry, SecretKey, SecretMetadata, SecretValue, INTERNAL_OAUTH_BUNDLE_PREFIX,
};

/// Current encrypted local vault file format version (v2 = Argon2id header).
pub const VAULT_FORMAT_VERSION: u32 = 2;

/// Storage backend trait for sealed adapter secrets.
pub trait VaultBackend: Send + Sync {
    /// Seals (inserts or replaces) a secret scoped to `(adapter_id, secret_name)`.
    fn put(&self, entry: SecretEntry) -> Result<(), VaultError>;

    /// Unseals a secret scoped to `(adapter_id, secret_name)`.
    fn get(&self, key: &SecretKey) -> Result<Option<SecretEntry>, VaultError>;

    /// Deletes a secret scoped to `(adapter_id, secret_name)`. Returns `true` if removed.
    fn delete(&self, key: &SecretKey) -> Result<bool, VaultError>;

    /// Lists observable metadata only (never secret material) for `adapter_id`,
    /// or all adapters when `adapter_id` is `None`.
    fn list_metadata(&self, adapter_id: Option<&PrincipalId>) -> Result<Vec<SecretMetadata>, VaultError>;
}

/// High-level vault store wrapping any [`VaultBackend`] with optional metadata-only audit emission.
pub struct VaultStore {
    backend: Box<dyn VaultBackend>,
    audit_sink: RwLock<Option<Arc<dyn VaultAuditSink>>>,
    /// The order every OAuth broker on this store keeps for one grant.
    pub(crate) grants: crate::oauth::GrantGuards,
}

impl VaultStore {
    /// Creates an in-memory vault store (zero disk I/O).
    pub fn in_memory() -> Self {
        Self {
            backend: Box::new(InMemoryVault::new()),
            audit_sink: RwLock::new(None),
            grants: Default::default(),
        }
    }

    /// Creates or opens an encrypted-at-rest Argon2id + ChaCha20-Poly1305 local vault file
    /// using default OWASP Argon2id parameters.
    pub fn encrypted_file(
        path: impl Into<PathBuf>,
        master_passphrase: &[u8],
    ) -> Result<Self, VaultError> {
        let vault = EncryptedFileVault::open_or_create(path, master_passphrase)?;
        Ok(Self {
            backend: Box::new(vault),
            audit_sink: RwLock::new(None),
            grants: Default::default(),
        })
    }

    /// Creates or opens an encrypted-at-rest Argon2id + ChaCha20-Poly1305 local vault file
    /// using explicit Argon2id parameters.
    pub fn encrypted_file_with_params(
        path: impl Into<PathBuf>,
        master_passphrase: &[u8],
        kdf_params: BackupKdfParams,
    ) -> Result<Self, VaultError> {
        let vault =
            EncryptedFileVault::open_or_create_with_params(path, master_passphrase, kdf_params)?;
        Ok(Self {
            backend: Box::new(vault),
            audit_sink: RwLock::new(None),
            grants: Default::default(),
        })
    }

    /// Wraps a custom [`VaultBackend`].
    pub fn with_backend(backend: Box<dyn VaultBackend>) -> Self {
        Self {
            backend,
            audit_sink: RwLock::new(None),
            grants: Default::default(),
        }
    }

    /// Attaches a metadata-only [`VaultAuditSink`] so `put` and `delete` emit
    /// `vault.secret.stored@1` and `vault.secret.revoked@1` events.
    pub fn set_audit_sink(&self, sink: Option<Arc<dyn VaultAuditSink>>) {
        *self.audit_sink.write() = sink;
    }

    /// Only the binding and a fixed description belong in the log, never a provider reply.
    pub(crate) fn warn_oauth(&self, adapter: &PrincipalId, name: &str, message: &'static str) {
        let sink = self.audit_sink.read().clone();
        if let Some(sink) = sink {
            sink.emit_audit(VaultAuditEvent::audit(
                adapter,
                "oauth",
                "warn",
                None,
                Some(name),
                Some(message),
            ));
        } else {
            eprintln!("WARN {message} for {adapter}/{name}");
        }
    }

    pub fn put(&self, entry: SecretEntry) -> Result<(), VaultError> {
        let is_internal = entry
            .metadata
            .secret_name
            .starts_with(INTERNAL_OAUTH_BUNDLE_PREFIX);
        let meta = entry.metadata.clone();
        self.backend.put(entry)?;
        if !is_internal {
            if let Some(sink) = self.audit_sink.read().as_ref() {
                sink.emit_audit(VaultAuditEvent::secret_stored(&meta));
            }
        }
        Ok(())
    }

    pub fn get(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<Option<SecretEntry>, VaultError> {
        let key = SecretKey::new(adapter_id.clone(), secret_name);
        self.backend.get(&key)
    }

    pub fn delete(&self, adapter_id: &PrincipalId, secret_name: &str) -> Result<bool, VaultError> {
        let key = SecretKey::new(adapter_id.clone(), secret_name);
        let removed = self.backend.delete(&key)?;
        if removed && !secret_name.starts_with(INTERNAL_OAUTH_BUNDLE_PREFIX) {
            if let Some(sink) = self.audit_sink.read().as_ref() {
                sink.emit_audit(VaultAuditEvent::secret_revoked(adapter_id, secret_name));
            }
        }
        Ok(removed)
    }

    pub fn list_metadata(
        &self,
        adapter_id: Option<&PrincipalId>,
    ) -> Result<Vec<SecretMetadata>, VaultError> {
        let entries = self.backend.list_metadata(adapter_id)?;
        Ok(entries
            .into_iter()
            .filter(|m| !m.secret_name.starts_with(INTERNAL_OAUTH_BUNDLE_PREFIX))
            .collect())
    }

    /// Exports sealed secrets matching `scope` into a passphrase-protected Argon2id +
    /// ChaCha20-Poly1305 encrypted backup envelope (default OWASP Argon2id parameters).
    pub fn export_encrypted_backup(
        &self,
        passphrase: &[u8],
        scope: crate::backup::BackupScope,
    ) -> Result<crate::backup::EncryptedBackupEnvelope, VaultError> {
        crate::backup::export_backup(
            self,
            passphrase,
            scope,
            crate::backup::BackupKdfParams::default(),
        )
    }

    /// Exports sealed secrets matching `scope` using explicit Argon2id KDF parameters.
    pub fn export_encrypted_backup_with_params(
        &self,
        passphrase: &[u8],
        scope: crate::backup::BackupScope,
        kdf_params: crate::backup::BackupKdfParams,
    ) -> Result<crate::backup::EncryptedBackupEnvelope, VaultError> {
        crate::backup::export_backup(self, passphrase, scope, kdf_params)
    }

    /// Unlocks a passphrase-protected encrypted backup envelope and restores its
    /// sealed secrets into this vault store.
    pub fn import_encrypted_backup(
        &self,
        envelope: &crate::backup::EncryptedBackupEnvelope,
        passphrase: &[u8],
    ) -> Result<crate::backup::BackupImportReport, VaultError> {
        crate::backup::import_backup(self, envelope, passphrase)
    }
}

/// Ephemeral in-memory vault backend storing zero-on-drop secret entries.
#[derive(Default)]
pub struct InMemoryVault {
    entries: RwLock<BTreeMap<SecretKey, SecretEntry>>,
}

impl InMemoryVault {
    pub fn new() -> Self {
        Self::default()
    }
}

impl VaultBackend for InMemoryVault {
    fn put(&self, entry: SecretEntry) -> Result<(), VaultError> {
        let key = SecretKey::new(
            entry.metadata.adapter_id.clone(),
            entry.metadata.secret_name.clone(),
        );
        self.entries.write().insert(key, entry);
        Ok(())
    }

    fn get(&self, key: &SecretKey) -> Result<Option<SecretEntry>, VaultError> {
        Ok(self.entries.read().get(key).cloned())
    }

    fn delete(&self, key: &SecretKey) -> Result<bool, VaultError> {
        Ok(self.entries.write().remove(key).is_some())
    }

    fn list_metadata(
        &self,
        adapter_id: Option<&PrincipalId>,
    ) -> Result<Vec<SecretMetadata>, VaultError> {
        let guard = self.entries.read();
        Ok(guard
            .values()
            .filter(|e| adapter_id.is_none_or(|id| &e.metadata.adapter_id == id))
            .map(|e| e.metadata.clone())
            .collect())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedRecordDisk {
    metadata: SecretMetadata,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFileDisk {
    version: u32,
    kdf: String,
    kdf_params: BackupKdfParams,
    salt_b64: String,
    /// A fixed text sealed under the vault's key, so a later open can prove it holds the same
    /// key before reading or writing anything. Vaults written before this field existed have
    /// none; their key is proven against an existing record instead, then this is added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_check: Option<KeyCheckDisk>,
    records: BTreeMap<String, SealedRecordDisk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyCheckDisk {
    nonce_b64: String,
    ciphertext_b64: String,
}

/// The text sealed in [`KeyCheckDisk`]. It is bound to the vault's salt as associated data, so
/// a proof copied from another vault does not pass.
const KEY_CHECK_TEXT: &[u8] = b"wrath vault key check v1";

/// Encrypted-at-rest local vault using Argon2id KDF + ChaCha20-Poly1305 AEAD.
///
/// The vault file header stores the Argon2id algorithm identifier, validated KDF parameters,
/// and random 32-byte salt. Every record is encrypted with a fresh random 96-bit nonce and
/// Associated Data (AAD) committing to `(adapter_id, secret_name, allowed_hosts, kind)` so
/// ciphertext cannot be swapped between adapters, host bindings, or secret kinds.
pub struct EncryptedFileVault {
    path: PathBuf,
    derived_key: Zeroizing<[u8; 32]>,
    state: RwLock<VaultFileDisk>,
    /// The file's bytes as this vault last read or wrote them. Another process (`wrathd vault
    /// seal-secret` while the hub runs) may change the file; when it no longer reads like this,
    /// the records are read again before anything is read or written ([`Self::refresh`]).
    on_disk: parking_lot::Mutex<Vec<u8>>,
}

impl EncryptedFileVault {
    /// Opens an existing encrypted vault file or initializes a new one with default OWASP
    /// Argon2id parameters and a random 32-byte salt.
    pub fn open_or_create(
        path: impl Into<PathBuf>,
        master_passphrase: &[u8],
    ) -> Result<Self, VaultError> {
        Self::open_or_create_with_params(path, master_passphrase, BackupKdfParams::default())
    }

    /// Opens an existing encrypted vault file or initializes a new one with explicit
    /// Argon2id parameters (when opening an existing file, the header's validated KDF
    /// parameters and salt are used).
    pub fn open_or_create_with_params(
        path: impl Into<PathBuf>,
        master_passphrase: &[u8],
        kdf_params: BackupKdfParams,
    ) -> Result<Self, VaultError> {
        let path = path.into();
        if master_passphrase.is_empty() {
            return Err(VaultError::Crypto(
                "master passphrase must not be empty".to_string(),
            ));
        }

        let existed = path.exists();
        let mut read_bytes: Vec<u8> = Vec::new();
        let (disk, salt, effective_params) = if existed {
            let raw = fs::read_to_string(&path)
                .map_err(|e| VaultError::StorageIo(format!("failed reading vault file: {e}")))?;
            read_bytes = raw.as_bytes().to_vec();
            let disk: VaultFileDisk = serde_json::from_str(&raw)
                .map_err(|e| VaultError::StorageIo(format!("corrupt vault file: {e}")))?;
            if disk.version != VAULT_FORMAT_VERSION {
                return Err(VaultError::StorageIo(format!(
                    "unsupported vault version {}",
                    disk.version
                )));
            }
            if disk.kdf != BACKUP_KDF_ARGON2ID {
                return Err(VaultError::Crypto(format!(
                    "unsupported vault KDF '{}'",
                    disk.kdf
                )));
            }
            disk.kdf_params.validate()?;
            let salt = BASE64
                .decode(&disk.salt_b64)
                .map_err(|e| VaultError::Crypto(format!("invalid vault salt: {e}")))?;
            if salt.len() < 16 {
                return Err(VaultError::Crypto("vault salt too short".to_string()));
            }
            let params = disk.kdf_params;
            (disk, salt, params)
        } else {
            kdf_params.validate()?;
            let mut salt = [0u8; 32];
            OsRng.fill_bytes(&mut salt);
            let disk = VaultFileDisk {
                version: VAULT_FORMAT_VERSION,
                kdf: BACKUP_KDF_ARGON2ID.to_string(),
                kdf_params,
                salt_b64: BASE64.encode(salt),
                key_check: None,
                records: BTreeMap::new(),
            };
            (disk, salt.to_vec(), kdf_params)
        };

        let derived_key = derive_argon2id_key(master_passphrase, &salt, effective_params)?;
        let vault = Self {
            path,
            derived_key,
            state: RwLock::new(disk),
            on_disk: parking_lot::Mutex::new(read_bytes),
        };
        // Prove the key before anything else touches the vault: a key that does not open
        // what is already stored must never read from it or write to it.
        let proven_by_check = {
            let guard = vault.state.read();
            match &guard.key_check {
                Some(check) => {
                    if !vault.opens_key_check(check, &salt) {
                        return Err(vault.wrong_key());
                    }
                    true
                }
                None => {
                    if !guard.records.is_empty()
                        && !guard
                            .records
                            .values()
                            .any(|record| vault.opens_record(record))
                    {
                        return Err(vault.wrong_key());
                    }
                    false
                }
            }
        };
        if !proven_by_check {
            let check = vault.seal_key_check(&salt)?;
            let mut guard = vault.state.write();
            guard.key_check = Some(check);
            vault.persist_locked(&guard)?;
        } else if !existed {
            vault.persist_locked(&vault.state.read())?;
        }
        Ok(vault)
    }

    fn wrong_key(&self) -> VaultError {
        VaultError::WrongKey {
            path: self.path.display().to_string(),
        }
    }

    fn cipher(&self) -> Result<ChaCha20Poly1305, VaultError> {
        ChaCha20Poly1305::new_from_slice(self.derived_key.as_slice())
            .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))
    }

    fn seal_key_check(&self, salt: &[u8]) -> Result<KeyCheckDisk, VaultError> {
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = self
            .cipher()?
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: KEY_CHECK_TEXT,
                    aad: salt,
                },
            )
            .map_err(|e| VaultError::Crypto(format!("encryption failed: {e}")))?;
        Ok(KeyCheckDisk {
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(ciphertext),
        })
    }

    fn opens_key_check(&self, check: &KeyCheckDisk, salt: &[u8]) -> bool {
        let (Ok(nonce), Ok(ciphertext), Ok(cipher)) = (
            BASE64.decode(&check.nonce_b64),
            BASE64.decode(&check.ciphertext_b64),
            self.cipher(),
        ) else {
            return false;
        };
        if nonce.len() != 12 {
            return false;
        }
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: salt,
                },
            )
            .is_ok_and(|plain| plain == KEY_CHECK_TEXT)
    }

    fn opens_record(&self, record: &SealedRecordDisk) -> bool {
        self.decrypt_record(record).is_ok()
    }

    fn decrypt_record(&self, record: &SealedRecordDisk) -> Result<Vec<u8>, VaultError> {
        let cipher = self.cipher()?;
        let nonce_raw = BASE64
            .decode(&record.nonce_b64)
            .map_err(|e| VaultError::Crypto(format!("invalid nonce base64: {e}")))?;
        if nonce_raw.len() != 12 {
            return Err(VaultError::Crypto("invalid nonce length".to_string()));
        }
        let ciphertext = BASE64
            .decode(&record.ciphertext_b64)
            .map_err(|e| VaultError::Crypto(format!("invalid ciphertext base64: {e}")))?;
        let aad = Self::build_aad(&record.metadata);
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
                    "AEAD authentication failed (wrong passphrase or tampered record)".to_string(),
                )
            })
    }

    /// Returns the Argon2id parameters stored in this vault's file header.
    pub fn kdf_params(&self) -> BackupKdfParams {
        self.state.read().kdf_params
    }

    fn record_id(key: &SecretKey) -> String {
        format!("{}::{}", key.adapter_id.as_str(), key.secret_name)
    }

    fn build_aad(metadata: &SecretMetadata) -> Vec<u8> {
        serde_json::to_vec(&(
            metadata.adapter_id.as_str(),
            metadata.secret_name.as_str(),
            &metadata.allowed_hosts,
            &metadata.kind,
            &metadata.expires_at,
        ))
        .unwrap_or_default()
    }

    fn persist_locked(&self, disk: &VaultFileDisk) -> Result<(), VaultError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    VaultError::StorageIo(format!("failed creating vault dir: {e}"))
                })?;
            }
        }
        let serialized = serde_json::to_vec_pretty(disk)
            .map_err(|e| VaultError::StorageIo(format!("failed serializing vault: {e}")))?;

        let tmp_path = tmp_sibling_path(&self.path);
        fs::write(&tmp_path, &serialized)
            .map_err(|e| VaultError::StorageIo(format!("failed writing temp vault file: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(&tmp_path, perms).map_err(|e| {
                VaultError::StorageIo(format!("failed setting vault permissions: {e}"))
            })?;
        }

        fs::rename(&tmp_path, &self.path)
            .map_err(|e| VaultError::StorageIo(format!("failed committing vault file: {e}")))?;
        *self.on_disk.lock() = serialized;
        Ok(())
    }

    /// Reads the records again when another process changed the file since this vault last
    /// read or wrote it, so a secret saved there is seen at once and never written over.
    ///
    /// A file that is gone is left to the next write to make again. A file that now holds a
    /// different vault (another salt) is refused: its records were not sealed with this key.
    fn refresh(&self, disk: &mut VaultFileDisk) -> Result<(), VaultError> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(VaultError::StorageIo(format!(
                    "failed reading vault file: {e}"
                )))
            }
        };
        let mut seen = self.on_disk.lock();
        if *seen == bytes {
            return Ok(());
        }
        let now: VaultFileDisk = serde_json::from_slice(&bytes)
            .map_err(|e| VaultError::StorageIo(format!("corrupt vault file: {e}")))?;
        if now.version != disk.version
            || now.kdf != disk.kdf
            || now.salt_b64 != disk.salt_b64
            || now.kdf_params != disk.kdf_params
        {
            return Err(VaultError::StorageIo(format!(
                "the vault file {} was replaced by another vault while it was open",
                self.path.display()
            )));
        }
        disk.key_check = now.key_check;
        disk.records = now.records;
        *seen = bytes;
        Ok(())
    }
}

impl VaultBackend for EncryptedFileVault {
    fn put(&self, entry: SecretEntry) -> Result<(), VaultError> {
        let cipher = ChaCha20Poly1305::new_from_slice(self.derived_key.as_slice())
            .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = Self::build_aad(&entry.metadata);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: entry.value.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Crypto(format!("encryption failed: {e}")))?;

        let key = SecretKey::new(
            entry.metadata.adapter_id.clone(),
            entry.metadata.secret_name.clone(),
        );
        let record = SealedRecordDisk {
            metadata: entry.metadata,
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(ciphertext),
        };

        let mut guard = self.state.write();
        self.refresh(&mut guard)?;
        guard.records.insert(Self::record_id(&key), record);
        self.persist_locked(&guard)?;
        Ok(())
    }

    fn get(&self, key: &SecretKey) -> Result<Option<SecretEntry>, VaultError> {
        let record = {
            let mut guard = self.state.write();
            self.refresh(&mut guard)?;
            match guard.records.get(&Self::record_id(key)) {
                Some(r) => r.clone(),
                None => return Ok(None),
            }
        };

        let plaintext = self.decrypt_record(&record)?;

        Ok(Some(SecretEntry {
            metadata: record.metadata,
            value: SecretValue::new(plaintext),
        }))
    }

    fn delete(&self, key: &SecretKey) -> Result<bool, VaultError> {
        let mut guard = self.state.write();
        self.refresh(&mut guard)?;
        let removed = guard.records.remove(&Self::record_id(key)).is_some();
        if removed {
            self.persist_locked(&guard)?;
        }
        Ok(removed)
    }

    fn list_metadata(
        &self,
        adapter_id: Option<&PrincipalId>,
    ) -> Result<Vec<SecretMetadata>, VaultError> {
        let mut guard = self.state.write();
        self.refresh(&mut guard)?;
        Ok(guard
            .records
            .values()
            .filter(|r| adapter_id.is_none_or(|id| &r.metadata.adapter_id == id))
            .map(|r| r.metadata.clone())
            .collect())
    }
}

fn tmp_sibling_path(path: &FsPath) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.json");
    path.with_file_name(format!(".{file_name}.tmp.{}", uuid::Uuid::now_v7()))
}
