//! OAuth 2.0 token broker keeping refresh tokens sealed inside the vault store.
//!
//! Persists full [`OAuthCredential`] bundles sealed inside [`VaultStore`] (encrypted
//! at rest when backed by [`EncryptedFileVault`]) and serializes concurrent refreshes
//! per `(adapter_id, secret_name)` so rotating refresh tokens are never raced.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use totem_core::PrincipalId;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::secret::{
    SecretEntry, SecretKey, SecretKind, SecretValue, INTERNAL_OAUTH_BUNDLE_PREFIX,
};
use crate::store::VaultStore;

/// Refresh lead time before `expires_at` when an access token is proactively refreshed.
const DEFAULT_REFRESH_SKEW_SECS: i64 = 30;

/// Sealed OAuth 2.0 credential record held exclusively by the vault broker.
///
/// The refresh token and optional client secret never leave the vault or enter
/// adapter memory.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OAuthCredential {
    #[zeroize(skip)]
    pub token_url: String,
    #[zeroize(skip)]
    pub client_id: String,
    pub client_secret: Option<SecretValue>,
    pub access_token: SecretValue,
    pub refresh_token: Option<SecretValue>,
    #[zeroize(skip)]
    pub scopes: Vec<String>,
    #[zeroize(skip)]
    pub allowed_hosts: Vec<String>,
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PersistedOAuthBundle {
    #[zeroize(skip)]
    token_url: String,
    #[zeroize(skip)]
    client_id: String,
    client_secret_b64: Option<String>,
    access_token_b64: String,
    refresh_token_b64: Option<String>,
    #[zeroize(skip)]
    scopes: Vec<String>,
    #[zeroize(skip)]
    allowed_hosts: Vec<String>,
    #[zeroize(skip)]
    expires_at: Option<DateTime<Utc>>,
}

impl PersistedOAuthBundle {
    fn from_credential(cred: &OAuthCredential) -> Self {
        Self {
            token_url: cred.token_url.clone(),
            client_id: cred.client_id.clone(),
            client_secret_b64: cred
                .client_secret
                .as_ref()
                .map(|s| BASE64.encode(s.as_bytes())),
            access_token_b64: BASE64.encode(cred.access_token.as_bytes()),
            refresh_token_b64: cred
                .refresh_token
                .as_ref()
                .map(|s| BASE64.encode(s.as_bytes())),
            scopes: cred.scopes.clone(),
            allowed_hosts: cred.allowed_hosts.clone(),
            expires_at: cred.expires_at,
        }
    }

    fn into_credential(self) -> Result<OAuthCredential, VaultError> {
        let client_secret = match &self.client_secret_b64 {
            Some(b64) => Some(SecretValue::new(
                BASE64
                    .decode(b64)
                    .map_err(|e| VaultError::Crypto(format!("corrupt oauth client_secret: {e}")))?,
            )),
            None => None,
        };
        let access_token = SecretValue::new(
            BASE64
                .decode(&self.access_token_b64)
                .map_err(|e| VaultError::Crypto(format!("corrupt oauth access_token: {e}")))?,
        );
        let refresh_token = match &self.refresh_token_b64 {
            Some(b64) => Some(SecretValue::new(
                BASE64
                    .decode(b64)
                    .map_err(|e| VaultError::Crypto(format!("corrupt oauth refresh_token: {e}")))?,
            )),
            None => None,
        };

        Ok(OAuthCredential {
            token_url: self.token_url.clone(),
            client_id: self.client_id.clone(),
            client_secret,
            access_token,
            refresh_token,
            scopes: self.scopes.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            expires_at: self.expires_at,
        })
    }
}

/// Refreshed token payload returned by an [`OAuthRefresher`].
#[derive(Clone)]
pub struct RefreshedToken {
    pub access_token: SecretValue,
    pub refresh_token: Option<SecretValue>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Pluggable OAuth 2.0 refresh transport.
#[async_trait]
pub trait OAuthRefresher: Send + Sync {
    async fn refresh(&self, credential: &OAuthCredential) -> Result<RefreshedToken, VaultError>;
}

/// Default fail-closed refresher used when no external OAuth refresh transport is configured.
#[derive(Debug, Default)]
pub struct DisabledOAuthRefresher;

#[async_trait]
impl OAuthRefresher for DisabledOAuthRefresher {
    async fn refresh(&self, _credential: &OAuthCredential) -> Result<RefreshedToken, VaultError> {
        Err(VaultError::OAuthRefreshFailed {
            secret_name: "oauth".to_string(),
            reason: "no OAuth refresher configured".to_string(),
        })
    }
}

/// Manages OAuth 2.0 credentials, persisting sealed bundles inside [`VaultStore`]
/// and serializing refreshes per `(adapter_id, secret_name)`.
pub struct OAuthBroker {
    store: Arc<VaultStore>,
    refresher: Arc<dyn OAuthRefresher>,
    credentials: RwLock<HashMap<SecretKey, OAuthCredential>>,
    refresh_locks: RwLock<HashMap<SecretKey, Arc<Mutex<()>>>>,
    refresh_skew: Duration,
}

impl OAuthBroker {
    /// Creates an `OAuthBroker` backed by `store` and `refresher`.
    pub fn new(store: Arc<VaultStore>, refresher: Arc<dyn OAuthRefresher>) -> Self {
        Self {
            store,
            refresher,
            credentials: RwLock::new(HashMap::new()),
            refresh_locks: RwLock::new(HashMap::new()),
            refresh_skew: Duration::seconds(DEFAULT_REFRESH_SKEW_SECS),
        }
    }

    /// Creates an `OAuthBroker` with no active refresh transport.
    pub fn disabled(store: Arc<VaultStore>) -> Self {
        Self::new(store, Arc::new(DisabledOAuthRefresher))
    }

    fn bundle_secret_name(secret_name: &str) -> String {
        format!("{INTERNAL_OAUTH_BUNDLE_PREFIX}{secret_name}")
    }

    fn persist_bundle(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
        credential: &OAuthCredential,
    ) -> Result<(), VaultError> {
        let bundle = PersistedOAuthBundle::from_credential(credential);
        let serialized = Zeroizing::new(serde_json::to_vec(&bundle).map_err(|e| {
            VaultError::Crypto(format!("failed serializing oauth bundle: {e}"))
        })?);

        let bundle_entry = SecretEntry::new(
            adapter_id.clone(),
            Self::bundle_secret_name(secret_name),
            credential.allowed_hosts.clone(),
            SecretKind::OAuthToken {
                token_url: credential.token_url.clone(),
                scopes: credential.scopes.clone(),
            },
            SecretValue::new(serialized.as_slice().to_vec()),
            credential.expires_at,
        );
        self.store.put(bundle_entry)
    }

    fn load_persisted_bundle(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<Option<OAuthCredential>, VaultError> {
        let Some(entry) = self
            .store
            .get(adapter_id, &Self::bundle_secret_name(secret_name))?
        else {
            return Ok(None);
        };
        let bundle: PersistedOAuthBundle = serde_json::from_slice(entry.value.as_bytes())
            .map_err(|e| VaultError::Crypto(format!("corrupt persisted oauth bundle: {e}")))?;
        Ok(Some(bundle.into_credential()?))
    }

    /// Registers an OAuth credential scoped to `(adapter_id, secret_name)` and seals
    /// both its active access token AND full refresh bundle into the vault store.
    pub fn register(
        &self,
        adapter_id: PrincipalId,
        secret_name: impl Into<String>,
        credential: OAuthCredential,
    ) -> Result<(), VaultError> {
        let secret_name = secret_name.into();
        let key = SecretKey::new(adapter_id.clone(), secret_name.clone());

        let entry = SecretEntry::new(
            adapter_id.clone(),
            secret_name.clone(),
            credential.allowed_hosts.clone(),
            SecretKind::OAuthToken {
                token_url: credential.token_url.clone(),
                scopes: credential.scopes.clone(),
            },
            credential.access_token.clone(),
            credential.expires_at,
        );
        self.store.put(entry)?;
        self.persist_bundle(&adapter_id, &secret_name, &credential)?;
        self.credentials.write().insert(key, credential);
        Ok(())
    }

    /// Removes an OAuth credential and deletes both its access token and sealed refresh bundle.
    pub fn revoke(&self, adapter_id: &PrincipalId, secret_name: &str) -> Result<bool, VaultError> {
        let key = SecretKey::new(adapter_id.clone(), secret_name);
        let removed_cred = self.credentials.write().remove(&key).is_some();
        self.refresh_locks.write().remove(&key);
        let removed_bundle = self
            .store
            .delete(adapter_id, &Self::bundle_secret_name(secret_name))?;
        let removed_store = self.store.delete(adapter_id, secret_name)?;
        Ok(removed_cred || removed_bundle || removed_store)
    }

    /// Returns a fresh access token entry for `(adapter_id, secret_name)` if registered as OAuth.
    ///
    /// Automatically reloads persisted sealed OAuth bundles from [`VaultStore`] after restarts
    /// and serializes concurrent refreshes under a per-secret async mutex.
    pub async fn resolve_if_oauth(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<Option<SecretEntry>, VaultError> {
        let key = SecretKey::new(adapter_id.clone(), secret_name);

        let needs_refresh = {
            let cached = self.credentials.read().get(&key).cloned();
            if let Some(cred) = cached {
                self.is_expiring(&cred)
            } else if let Some(loaded) = self.load_persisted_bundle(adapter_id, secret_name)? {
                let expiring = self.is_expiring(&loaded);
                self.credentials.write().insert(key.clone(), loaded);
                expiring
            } else {
                return Ok(None);
            }
        };

        if needs_refresh {
            let lock = self.lock_for(&key);
            let _guard = lock.lock().await;

            // Double-check after acquiring the per-secret refresh lock.
            let snapshot = {
                let guard = self.credentials.read();
                match guard.get(&key) {
                    Some(cred) if self.is_expiring(cred) => Some(cred.clone()),
                    Some(_) => None,
                    None => return Ok(None),
                }
            };

            if let Some(mut cred) = snapshot {
                if cred.refresh_token.is_none() {
                    return Err(VaultError::OAuthRefreshFailed {
                        secret_name: secret_name.to_string(),
                        reason: "access token expired and no refresh token is sealed".to_string(),
                    });
                }

                let refreshed = self.refresher.refresh(&cred).await.map_err(|e| {
                    VaultError::OAuthRefreshFailed {
                        secret_name: secret_name.to_string(),
                        reason: e.to_string(),
                    }
                })?;

                cred.access_token = refreshed.access_token;
                if let Some(rotated_refresh) = refreshed.refresh_token {
                    cred.refresh_token = Some(rotated_refresh);
                }
                cred.expires_at = refreshed.expires_at;

                let entry = SecretEntry::new(
                    adapter_id.clone(),
                    secret_name,
                    cred.allowed_hosts.clone(),
                    SecretKind::OAuthToken {
                        token_url: cred.token_url.clone(),
                        scopes: cred.scopes.clone(),
                    },
                    cred.access_token.clone(),
                    cred.expires_at,
                );
                self.store.put(entry)?;
                self.persist_bundle(adapter_id, secret_name, &cred)?;
                self.credentials.write().insert(key.clone(), cred);
            }
        }

        self.store.get(adapter_id, secret_name)
    }

    fn is_expiring(&self, cred: &OAuthCredential) -> bool {
        cred.expires_at
            .is_some_and(|exp| Utc::now() + self.refresh_skew >= exp)
    }

    fn lock_for(&self, key: &SecretKey) -> Arc<Mutex<()>> {
        let mut locks = self.refresh_locks.write();
        locks
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}
