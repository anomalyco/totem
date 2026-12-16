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
use crate::backup::{derive_argon2id_key, BackupKdfParams, BackupScope, BACKUP_KDF_ARGON2ID};
use crate::error::VaultError;
use crate::secret::{
    SecretEntry, SecretKey, SecretMetadata, SecretValue, INTERNAL_OAUTH_BUNDLE_PREFIX,
};

/// Current encrypted local vault file format version (v2 = Argon2id header).
pub const VAULT_FORMAT_VERSION: u32 = 2;

/// A sign-in can deliberately replace a grant. Edits and rotations may only
/// commit if the bundle they read is unchanged, including when it was absent.
pub enum OAuthWrite<'a> {
    Register,
    IfUnchanged(Option<&'a SecretValue>),
}

/// Storage backend trait for sealed adapter secrets.
pub trait VaultBackend: Send + Sync {
    /// Seals (inserts or replaces) a secret scoped to `(adapter_id, secret_name)`.
    fn put(&self, entry: SecretEntry) -> Result<(), VaultError>;

    /// Commit both halves of a grant. File stores must compare the previous bundle
    /// under the same writer lock as the commit so a concurrent deletion wins.
    fn put_oauth(
        &self,
        access: SecretEntry,
        bundle: SecretEntry,
        _write: OAuthWrite<'_>,
    ) -> Result<(), VaultError> {
        self.put(access)?;
        self.put(bundle)
    }

    /// Remove refresh authority first, including any orphan from an older vault.
    fn delete_credential(&self, key: &SecretKey) -> Result<bool, VaultError> {
        let bundle = bundle_key(key);
        let removed = self.delete(&bundle)?;
        Ok(self.delete(key)? || removed)
    }

    /// Include internal records in an encrypted backup. Snapshot backends override this
    /// to read every included record from the same generation.
    fn backup_entries(&self, scope: &BackupScope) -> Result<Vec<SecretEntry>, VaultError> {
        self.list_metadata(None)?
            .into_iter()
            .filter(|meta| scope.includes(meta))
            .map(|meta| {
                self.get(&SecretKey::new(meta.adapter_id, meta.secret_name))?
                    .ok_or_else(|| VaultError::StorageIo("vault changed during backup".into()))
            })
            .collect()
    }

    /// Unseals a secret scoped to `(adapter_id, secret_name)`.
    fn get(&self, key: &SecretKey) -> Result<Option<SecretEntry>, VaultError>;

    /// Deletes a secret scoped to `(adapter_id, secret_name)`. Returns `true` if removed.
    fn delete(&self, key: &SecretKey) -> Result<bool, VaultError>;

    /// Lists observable metadata only (never secret material) for `adapter_id`,
    /// or all adapters when `adapter_id` is `None`.
    fn list_metadata(&self, adapter_id: Option<&PrincipalId>) -> Result<Vec<SecretMetadata>, VaultError>;
}

fn bundle_key(key: &SecretKey) -> SecretKey {
    SecretKey::new(
        key.adapter_id.clone(),
        crate::oauth::OAuthBroker::bundle_secret_name(&key.secret_name),
    )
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
            grants: crate::oauth::GrantGuards::single_record_backend(),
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
            grants: crate::oauth::GrantGuards::single_record_backend(),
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
        let meta = entry.metadata.clone();
        self.backend.put(entry)?;
        self.audit_stored(&meta);
        Ok(())
    }

    pub(crate) fn put_oauth(
        &self,
        access: SecretEntry,
        bundle: SecretEntry,
        write: OAuthWrite<'_>,
    ) -> Result<(), VaultError> {
        let meta = access.metadata.clone();
        self.backend.put_oauth(access, bundle, write)?;
        self.audit_stored(&meta);
        Ok(())
    }

    fn audit_stored(&self, meta: &SecretMetadata) {
        let is_internal = meta.secret_name.starts_with(INTERNAL_OAUTH_BUNDLE_PREFIX);
        if !is_internal {
            if let Some(sink) = self.audit_sink.read().as_ref() {
                sink.emit_audit(VaultAuditEvent::secret_stored(meta));
            }
        }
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
        if secret_name.starts_with(INTERNAL_OAUTH_BUNDLE_PREFIX) {
            return self.backend.delete(&key);
        }
        let removed = {
            let _records = self.grants.lock_records();
            self.backend.delete_credential(&key)?
        };
        if removed {
            if let Some(sink) = self.audit_sink.read().as_ref() {
                sink.emit_audit(VaultAuditEvent::secret_revoked(adapter_id, secret_name));
            }
        }
        Ok(removed)
    }

    /// Only encrypted backups may enumerate the internal half of OAuth grants.
    pub(crate) fn backup_entries(
        &self,
        scope: &BackupScope,
    ) -> Result<Vec<SecretEntry>, VaultError> {
        let _records = self.grants.lock_records();
        self.backend.backup_entries(scope)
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
    salt_b64: String,
    kdf_params: BackupKdfParams,
}

/// Lock a stable handle, since committing a snapshot replaces the vault inode.
/// On Unix the containing directory survives every rename. This serializes vaults
/// in the same directory and leaves no extra file for a hub backup to capture.
struct VaultWriter {
    _file: fs::File,
}

impl VaultWriter {
    fn acquire(path: &FsPath) -> Result<Self, VaultError> {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| FsPath::new("."));
        fs::create_dir_all(parent)
            .map_err(|e| VaultError::StorageIo(format!("failed creating vault dir: {e}")))?;
        #[cfg(unix)]
        let handle = fs::File::open(parent);
        // Platforms without directory locks need a stable sibling. Never delete
        // it: other writers may already be waiting on the same open file.
        #[cfg(not(unix))]
        let handle = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_added_extension("lock"));
        let file = handle
            .map_err(|e| VaultError::StorageIo(format!("failed opening vault lock: {e}")))?;
        file.lock()
            .map_err(|e| VaultError::StorageIo(format!("failed locking vault: {e}")))?;
        Ok(Self { _file: file })
    }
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

        let writer = VaultWriter::acquire(&path)?;
        let (mut disk, salt, effective_params) = if path
            .try_exists()
            .map_err(|e| VaultError::StorageIo(format!("failed locating vault file: {e}")))?
        {
            let disk = Self::read_disk(&path)?;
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
            salt_b64: disk.salt_b64.clone(),
            kdf_params: effective_params,
        };
        // Creation and key-check upgrades use the same writer as ordinary mutations.
        match &disk.key_check {
            Some(check) if !vault.opens_key_check(check, &salt) => return Err(vault.wrong_key()),
            Some(_) => {}
            None => {
                if !disk.records.is_empty()
                    && !disk
                        .records
                        .values()
                        .any(|record| vault.decrypt_record(record).is_ok())
                {
                    return Err(vault.wrong_key());
                }
                disk.key_check = Some(vault.seal_key_check(&salt)?);
                vault.persist_locked(&writer, &disk)?;
            }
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

    fn open_record(&self, record: SealedRecordDisk) -> Result<SecretEntry, VaultError> {
        Ok(SecretEntry {
            value: SecretValue::new(self.decrypt_record(&record)?),
            metadata: record.metadata,
        })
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
        self.kdf_params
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

    fn persist_locked(
        &self,
        _writer: &VaultWriter,
        disk: &VaultFileDisk,
    ) -> Result<(), VaultError> {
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
        Ok(())
    }

    fn read_disk(path: &FsPath) -> Result<VaultFileDisk, VaultError> {
        let bytes = fs::read(path)
            .map_err(|e| VaultError::StorageIo(format!("failed reading vault file: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| VaultError::StorageIo(format!("corrupt vault file: {e}")))
    }

    // Read a complete snapshot from the atomically replaced file. Never resurrect a
    // missing file or retain uncommitted mutations after a failed write.
    fn refresh(&self) -> Result<VaultFileDisk, VaultError> {
        let now = Self::read_disk(&self.path)?;
        if now.version != VAULT_FORMAT_VERSION
            || now.kdf != BACKUP_KDF_ARGON2ID
            || now.salt_b64 != self.salt_b64
            || now.kdf_params != self.kdf_params
        {
            return Err(VaultError::StorageIo(format!(
                "the vault file {} was replaced by another vault while it was open",
                self.path.display()
            )));
        }
        Ok(now)
    }

    fn mutate(
        &self,
        change: impl FnOnce(&mut VaultFileDisk) -> Result<bool, VaultError>,
    ) -> Result<bool, VaultError> {
        let writer = VaultWriter::acquire(&self.path)?;
        let mut disk = self.refresh()?;
        let changed = change(&mut disk)?;
        if changed {
            self.persist_locked(&writer, &disk)?;
        }
        Ok(changed)
    }

    fn seal_record(&self, disk: &mut VaultFileDisk, entry: SecretEntry) -> Result<(), VaultError> {
        let cipher = self.cipher()?;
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

        disk.records.insert(Self::record_id(&key), record);
        Ok(())
    }
}

impl VaultBackend for EncryptedFileVault {
    fn backup_entries(&self, scope: &BackupScope) -> Result<Vec<SecretEntry>, VaultError> {
        self.refresh()?
            .records
            .into_values()
            .filter(|record| scope.includes(&record.metadata))
            .map(|record| self.open_record(record))
            .collect()
    }

    fn put(&self, entry: SecretEntry) -> Result<(), VaultError> {
        self.mutate(|disk| {
            self.seal_record(disk, entry)?;
            Ok(true)
        })?;
        Ok(())
    }

    fn put_oauth(
        &self,
        access: SecretEntry,
        bundle: SecretEntry,
        write: OAuthWrite<'_>,
    ) -> Result<(), VaultError> {
        self.mutate(|disk| {
            if let OAuthWrite::IfUnchanged(previous) = write {
                let key = SecretKey::new(
                    bundle.metadata.adapter_id.clone(),
                    &bundle.metadata.secret_name,
                );
                let current = disk
                    .records
                    .get(&Self::record_id(&key))
                    .map(|record| self.decrypt_record(record).map(SecretValue::new))
                    .transpose()?;
                if current.as_ref().map(SecretValue::as_bytes) != previous.map(SecretValue::as_bytes) {
                    return Err(VaultError::OAuthRefreshFailed {
                        secret_name: access.metadata.secret_name,
                        reason: "the sign-in changed during the edit".into(),
                    });
                }
            }
            self.seal_record(disk, access)?;
            self.seal_record(disk, bundle)?;
            Ok(true)
        })?;
        Ok(())
    }

    fn get(&self, key: &SecretKey) -> Result<Option<SecretEntry>, VaultError> {
        let Some(record) = self.refresh()?.records.remove(&Self::record_id(key)) else {
            return Ok(None);
        };
        self.open_record(record).map(Some)
    }

    fn delete(&self, key: &SecretKey) -> Result<bool, VaultError> {
        self.mutate(|disk| Ok(disk.records.remove(&Self::record_id(key)).is_some()))
    }

    fn delete_credential(&self, key: &SecretKey) -> Result<bool, VaultError> {
        self.mutate(|disk| {
            let bundle = disk.records.remove(&Self::record_id(&bundle_key(key)));
            Ok(disk.records.remove(&Self::record_id(key)).is_some() || bundle.is_some())
        })
    }

    fn list_metadata(
        &self,
        adapter_id: Option<&PrincipalId>,
    ) -> Result<Vec<SecretMetadata>, VaultError> {
        Ok(self
            .refresh()?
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
