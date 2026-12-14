//! OAuth 2.0 token broker keeping refresh tokens sealed inside the vault store.
//!
//! Persists full [`OAuthCredential`] bundles sealed inside [`VaultStore`] (encrypted
//! at rest when backed by [`EncryptedFileVault`]) and serializes concurrent refreshes
//! per `(adapter_id, secret_name)` so rotating refresh tokens are never raced.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use parking_lot::RwLock;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use totem_core::PrincipalId;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::secret::{
    SecretEntry, SecretKey, SecretKind, SecretValue, INTERNAL_OAUTH_BUNDLE_PREFIX,
};
use crate::store::VaultStore;

/// Default lifetime assumed when a token endpoint omits `expires_in`, in seconds.
const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 3000;

/// Upper bound on an accepted `expires_in`, so a hostile value cannot overflow the clock.
const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 3_155_760_000;

/// Refresh lead time before `expires_at` when an access token is proactively refreshed.
const DEFAULT_REFRESH_SKEW_SECS: i64 = 30;

/// How a confidential OAuth client authenticates to its token endpoint (RFC 6749).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenAuthMethod {
    #[default]
    Body,
    Basic,
}

/// Account credentials for a provider that issues authorization codes directly over HTTPS.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PkceBootstrap {
    pub auth_code_url: String,
    pub redirect_uri: String,
    pub username: String,
    pub password: SecretValue,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PersistedBootstrap {
    auth_code_url: String,
    redirect_uri: String,
    username: String,
    password_b64: String,
}
/// Sealed OAuth 2.0 credential record held exclusively by the vault broker.
///
/// The refresh token and optional client secret never leave the vault or enter
/// adapter memory.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OAuthCredential {
    #[zeroize(skip)]
    pub token_url: String,
    #[zeroize(skip)]
    pub token_auth: TokenAuthMethod,
    pub pkce_bootstrap: Option<PkceBootstrap>,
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
    #[serde(default)]
    #[zeroize(skip)]
    token_auth: TokenAuthMethod,
    #[serde(default)]
    pkce_bootstrap: Option<PersistedBootstrap>,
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
            token_auth: cred.token_auth,
            pkce_bootstrap: cred.pkce_bootstrap.as_ref().map(|p| PersistedBootstrap {
                auth_code_url: p.auth_code_url.clone(),
                redirect_uri: p.redirect_uri.clone(),
                username: p.username.clone(),
                password_b64: BASE64.encode(p.password.as_bytes()),
            }),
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
            Some(b64) => {
                Some(SecretValue::new(BASE64.decode(b64).map_err(|_| {
                    VaultError::Crypto("corrupt oauth client_secret".into())
                })?))
            }
            None => None,
        };
        let access_token = SecretValue::new(
            BASE64
                .decode(&self.access_token_b64)
                .map_err(|_| VaultError::Crypto("corrupt oauth access_token".into()))?,
        );
        let refresh_token = match &self.refresh_token_b64 {
            Some(b64) => {
                Some(SecretValue::new(BASE64.decode(b64).map_err(|_| {
                    VaultError::Crypto("corrupt oauth refresh_token".into())
                })?))
            }
            None => None,
        };

        Ok(OAuthCredential {
            token_url: self.token_url.clone(),
            token_auth: self.token_auth,
            pkce_bootstrap: match &self.pkce_bootstrap {
                Some(p) => Some(PkceBootstrap {
                    auth_code_url: p.auth_code_url.clone(),
                    redirect_uri: p.redirect_uri.clone(),
                    username: p.username.clone(),
                    password: SecretValue::new(
                        BASE64
                            .decode(&p.password_b64)
                            .map_err(|_| VaultError::Crypto("corrupt OAuth password".into()))?,
                    ),
                }),
                None => None,
            },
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

/// Generic HTTP OAuth 2.0 refresh transport.
///
/// Supports PKCE code exchange and two refresh shapes:
///
/// - **JSON-brokered refresh**: when the credential names neither a client id nor a client
///   secret, the refresh token is POSTed as `{"refresh_token":"<rt>"}` with
///   `Content-Type: application/json`. A vault broker that front-ends the vendor's token
///   endpoint accepts this shape.
/// - **RFC 6749 refresh grant**: otherwise the standard form-urlencoded body
///   (`grant_type=refresh_token`, `refresh_token`, `client_id`, optional `client_secret`) is
///   POSTed. Basic clients send their credentials in the Authorization header instead.
///
/// The token endpoint must be `https://`, or a loopback `http://127.0.0.1`, `http://[::1]` or
/// `http://localhost` origin so local tests can use a mock server. Redirects are never followed
/// and the request is bounded by a 15-second timeout, so a hostile endpoint cannot bounce the
/// sealed refresh token to another origin.
pub struct HttpOAuthRefresher {
    client: reqwest::Client,
}

impl Default for HttpOAuthRefresher {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpOAuthRefresher {
    /// Builds the redirect-refusing, 15-second client used by every refresh.
    ///
    /// # Panics
    ///
    /// Panics only if the process-wide TLS backend cannot build a client at all, which is a
    /// startup misconfiguration rather than a per-request failure.
    #[must_use]
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client for OAuth refresh should build");
        Self { client }
    }
    fn post<'a>(
        &self,
        cred: &'a OAuthCredential,
        url: &str,
        mut form: Vec<(&str, &'a str)>,
    ) -> Result<reqwest::RequestBuilder, VaultError> {
        let mut request = self.client.post(url);
        let secret = cred
            .client_secret
            .as_ref()
            .map(SecretValue::as_str)
            .transpose()?;
        match cred.token_auth {
            TokenAuthMethod::Body => {
                if !cred.client_id.is_empty() {
                    form.push(("client_id", &cred.client_id));
                }
                if let Some(secret) = secret {
                    form.push(("client_secret", secret));
                }
            }
            TokenAuthMethod::Basic => {
                if cred.client_id.is_empty() {
                    return Err(refresh_failed("Basic authentication needs a client id"));
                }
                // RFC 6749 section 2.3.1: encode each component before joining with ':'.
                let encode = |s: &str| {
                    Zeroizing::new(
                        url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>(),
                    )
                };
                let id = encode(&cred.client_id);
                let password = encode(secret.unwrap_or_default());
                request = request.basic_auth(id.as_str(), Some(password.as_str()));
            }
        }
        Ok(request.form(&form))
    }

    async fn bootstrap(&self, cred: &OAuthCredential) -> Result<reqwest::Response, VaultError> {
        let pkce = cred
            .pkce_bootstrap
            .as_ref()
            .ok_or_else(|| refresh_failed("no refresh token is sealed"))?;
        if !is_allowed_token_url(&pkce.auth_code_url) || !is_allowed_token_url(&pkce.redirect_uri) {
            return Err(refresh_failed(
                "auth_code_url and redirect_uri must use https or loopback",
            ));
        }
        // RFC 7636 sections 4.1 and 4.2. Each exchange gets independent 256-bit values.
        let verifier = random_value()?;
        let state = random_value()?;
        let nonce = random_value()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut form = vec![
            ("response_type", "code"),
            ("username", pkce.username.as_str()),
            ("password", pkce.password.as_str()?),
            ("redirect_uri", pkce.redirect_uri.as_str()),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
            ("state", state.as_str()),
            ("nonce", nonce.as_str()),
        ];
        if cred.token_auth == TokenAuthMethod::Basic {
            form.push(("client_id", &cred.client_id));
        }
        let response = send(self.post(cred, &pkce.auth_code_url, form)?).await?;
        if !response.status().is_success() {
            return Err(refresh_failed("authorization code request was refused"));
        }
        let reply: CodeResponse = response
            .json()
            .await
            .map_err(|_| refresh_failed("invalid authorization code response"))?;
        if reply.code.trim().is_empty() || reply.state.as_ref().is_some_and(|s| s != state.as_str())
        {
            return Err(refresh_failed(
                "missing authorization code or mismatched state",
            ));
        }
        send(self.post(
            cred,
            &cred.token_url,
            vec![
                ("grant_type", "authorization_code"),
                ("redirect_uri", &pkce.redirect_uri),
                ("code", &reply.code),
                ("code_verifier", &verifier),
            ],
        )?)
        .await
    }
}

fn random_value() -> Result<Zeroizing<String>, VaultError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(bytes.as_mut())
        .map_err(|_| refresh_failed("randomness unavailable"))?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response, VaultError> {
    request
        .send()
        .await
        .map_err(|_| refresh_failed("OAuth endpoint request failed"))
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct CodeResponse {
    code: String,
    state: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct GrantError {
    error: String,
}

#[async_trait]
impl OAuthRefresher for HttpOAuthRefresher {
    async fn refresh(&self, cred: &OAuthCredential) -> Result<RefreshedToken, VaultError> {
        if !is_allowed_token_url(&cred.token_url) {
            return Err(refresh_failed(
                "token_url must use https:// or loopback http://",
            ));
        }
        let mut keep_refresh = None;
        let response = if let Some(token) = cred.refresh_token.as_ref().filter(|t| !t.is_empty()) {
            let token = token.as_str()?;
            let request = if cred.client_id.is_empty()
                && cred.client_secret.is_none()
                && cred.token_auth == TokenAuthMethod::Body
                && cred.pkce_bootstrap.is_none()
            {
                // Preserve the existing clientless JSON broker protocol.
                self.client
                    .post(&cred.token_url)
                    .json(&HashMap::from([("refresh_token", token)]))
            } else {
                self.post(
                    cred,
                    &cred.token_url,
                    vec![("grant_type", "refresh_token"), ("refresh_token", token)],
                )?
            };
            let response = send(request).await?;
            if matches!(response.status().as_u16(), 400 | 401) && cred.pkce_bootstrap.is_some() {
                // Only a rejected grant warrants sending the account password again.
                if !response
                    .json::<GrantError>()
                    .await
                    .is_ok_and(|e| e.error == "invalid_grant")
                {
                    return Err(refresh_failed("token endpoint refused refresh"));
                }
                self.bootstrap(cred).await?
            } else {
                if cred.pkce_bootstrap.is_some() {
                    keep_refresh = cred.refresh_token.clone();
                }
                response
            }
        } else {
            self.bootstrap(cred).await?
        };
        if !response.status().is_success() {
            return Err(refresh_failed(&format!(
                "token endpoint answered HTTP {}",
                response.status().as_u16()
            )));
        }
        let payload: TokenEndpointResponse = response
            .json()
            .await
            .map_err(|_| refresh_failed("invalid token response"))?;
        if payload.access_token.trim().is_empty() {
            return Err(refresh_failed(
                "token response carried an empty access_token",
            ));
        }
        let ttl = payload
            .expires_in
            .unwrap_or(DEFAULT_ACCESS_TOKEN_TTL_SECS)
            .min(MAX_ACCESS_TOKEN_TTL_SECS);
        Ok(RefreshedToken {
            access_token: SecretValue::from_utf8(&payload.access_token),
            refresh_token: payload
                .refresh_token
                .as_ref()
                .filter(|token| !token.is_empty())
                .map(SecretValue::from_utf8)
                .or(keep_refresh),
            expires_at: Utc::now().checked_add_signed(Duration::seconds(ttl as i64)),
        })
    }
}
/// Token endpoint success payload; unrelated fields are ignored.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
}

/// Builds a refresh failure without ever including secret material in the reason.
fn refresh_failed(reason: &str) -> VaultError {
    VaultError::OAuthRefreshFailed {
        secret_name: "oauth".to_string(),
        reason: reason.to_string(),
    }
}

/// Accepts `https://` anywhere and plain `http://` only on a loopback origin.
fn is_allowed_token_url(token_url: &str) -> bool {
    let Ok(url) = url::Url::parse(token_url) else {
        return false;
    };
    url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || (url.scheme() == "http"
                && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))))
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
        let serialized =
            Zeroizing::new(serde_json::to_vec(&bundle).map_err(|e| {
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

    /// For host-side credential edits only. Read the current sealed bundle so an edit
    /// never replaces a rotated grant with the original form value.
    pub fn load_persisted_bundle(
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
            .map_err(|_| VaultError::Crypto("corrupt persisted oauth bundle".into()))?;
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

    /// Stores an OAuth credential under `(adapter_id, secret_name)`.
    ///
    /// An explicit, intent-revealing alias for [`Self::register`] used by `totemd vault
    /// seal-oauth`: it seals both the active access token and the full refresh bundle.
    pub fn store_credential(
        &self,
        adapter_id: PrincipalId,
        secret_name: impl Into<String>,
        credential: OAuthCredential,
    ) -> Result<(), VaultError> {
        self.register(adapter_id, secret_name, credential)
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
    ///
    /// A refresh runs on its own task. A provider that rotates the grant has retired the old
    /// one by the time it answers, so a caller that stops waiting (a poll dropped to serve a
    /// request) must not take the new grant with it: the refresh still finishes and is sealed.
    pub async fn resolve_if_oauth(
        self: &Arc<Self>,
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
            let broker = Arc::clone(self);
            let (adapter, name) = (adapter_id.clone(), secret_name.to_string());
            let registered = tokio::spawn(async move { broker.refresh(&adapter, &name).await })
                .await
                .map_err(|_| VaultError::OAuthRefreshFailed {
                    secret_name: secret_name.to_string(),
                    reason: "the refresh stopped before it finished".to_string(),
                })??;
            if !registered {
                return Ok(None);
            }
        }

        self.store.get(adapter_id, secret_name)
    }

    /// One refresh of `(adapter_id, secret_name)` under its lock, sealed before it returns.
    /// `false` when the credential was revoked while this waited.
    async fn refresh(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<bool, VaultError> {
        let key = SecretKey::new(adapter_id.clone(), secret_name);
        let lock = self.lock_for(&key);
        let _guard = lock.lock().await;

        // Double-check after acquiring the per-secret refresh lock.
        let snapshot = {
            let guard = self.credentials.read();
            match guard.get(&key) {
                Some(cred) if self.is_expiring(cred) => Some(cred.clone()),
                Some(_) => None,
                None => return Ok(false),
            }
        };

        if let Some(mut cred) = snapshot {
            if cred.refresh_token.is_none() && cred.pkce_bootstrap.is_none() {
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
            if refreshed.refresh_token.is_some() || cred.pkce_bootstrap.is_some() {
                cred.refresh_token = refreshed.refresh_token;
            }
            cred.expires_at = refreshed.expires_at;

            self.store_credential(adapter_id.clone(), secret_name, cred)?;
        }
        Ok(true)
    }

    fn is_expiring(&self, cred: &OAuthCredential) -> bool {
        cred.access_token.is_empty()
            || cred
                .expires_at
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Form, Json, Router};
    use serde_json::json;

    type Fields = Form<HashMap<String, String>>;

    async fn serve(router: Router) -> OAuthCredential {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        OAuthCredential {
            token_url: format!("{origin}/token"),
            client_id: "key".into(),
            client_secret: None,
            token_auth: TokenAuthMethod::Body,
            pkce_bootstrap: None,
            access_token: SecretValue::new(Vec::new()),
            refresh_token: Some(SecretValue::from_utf8("initial")),
            allowed_hosts: vec!["api.example.test".into()],
            scopes: vec![],
            expires_at: None,
        }
    }

    fn basic(cred: &mut OAuthCredential) {
        cred.token_auth = TokenAuthMethod::Basic;
        cred.client_secret = Some(SecretValue::from_utf8("private:+"));
    }

    fn check_basic(headers: HeaderMap, form: &HashMap<String, String>) {
        assert_eq!(
            headers["authorization"],
            format!("Basic {}", BASE64.encode("key:private%3A%2B"))
        );
        assert!(!form.contains_key("client_secret"));
    }

    #[tokio::test]
    async fn legacy_bundle_and_body_and_basic_grants() {
        let mut cred = serve(Router::new().route(
            "/token",
            post(|headers: HeaderMap, Form(form): Fields| async move {
                assert_eq!(form["grant_type"], "refresh_token");
                assert_eq!(form["refresh_token"], "initial");
                if headers.contains_key("authorization") {
                    check_basic(headers, &form);
                    assert_eq!(form.len(), 2);
                } else {
                    assert_eq!(form["client_id"], "key");
                    assert_eq!(form.len(), 3);
                }
                Json(json!({"access_token":"fresh"}))
            }),
        ))
        .await;
        let mut legacy =
            serde_json::to_value(PersistedOAuthBundle::from_credential(&cred)).unwrap();
        legacy.as_object_mut().unwrap().remove("token_auth");
        legacy.as_object_mut().unwrap().remove("pkce_bootstrap");
        let old: PersistedOAuthBundle = serde_json::from_value(legacy).unwrap();
        let refresher = HttpOAuthRefresher::new();
        refresher
            .refresh(&old.into_credential().unwrap())
            .await
            .unwrap();
        basic(&mut cred);
        refresher.refresh(&cred).await.unwrap();
    }

    fn bootstrap(cred: &mut OAuthCredential) {
        basic(cred);
        cred.refresh_token = None;
        cred.pkce_bootstrap = Some(PkceBootstrap {
            auth_code_url: cred.token_url.replace("/token", "/auth-code"),
            redirect_uri: "https://example.test/role".into(),
            username: "account".into(),
            password: SecretValue::from_utf8("private-password"),
        });
    }

    #[tokio::test]
    async fn pkce_bootstrap_seals_rotated_grant_and_recovers_from_invalid_grant() {
        let router = Router::new().route("/auth-code", post(|headers: HeaderMap, Form(form): Fields| async move {
            check_basic(headers, &form);
            assert_eq!(form["username"], "account");
            assert_eq!(form["password"], "private-password");
            assert_eq!(form["code_challenge_method"], "S256");
            assert_ne!(form["nonce"], form["state"]);
            for key in ["state", "nonce", "code_challenge"] {
                assert_eq!(URL_SAFE_NO_PAD.decode(&form[key]).unwrap().len(), 32);
            }
            // Echo the challenge as the code to verify the binding on the second request.
            Json(json!({"code":form["code_challenge"],"state":form["state"]}))
        })).route("/token", post(|headers: HeaderMap, Form(form): Fields| async move {
            check_basic(headers, &form);
            assert!(!form.contains_key("client_id"));
            let body = match form["grant_type"].as_str() {
                "authorization_code" => {
                    assert_eq!(form["redirect_uri"], "https://example.test/role");
                    assert_eq!(form["code"], URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes())));
                    json!({"access_token":"first","refresh_token":"rotated","expires_in":1})
                }
                "refresh_token" if form["refresh_token"] == "rotated" => json!({"access_token":"second","refresh_token":"expired","expires_in":1}),
                "refresh_token" if form["refresh_token"] == "expired" => return (StatusCode::BAD_REQUEST, Json(json!({"error":"invalid_grant"}))),
                _ => panic!("unexpected grant"),
            };
            (StatusCode::OK, Json(body))
        }));
        let mut cred = serve(router).await;
        bootstrap(&mut cred);
        let store = Arc::new(VaultStore::in_memory());
        let principal = PrincipalId::new("/adapters/test").unwrap();
        OAuthBroker::disabled(store.clone())
            .store_credential(principal.clone(), "access", cred)
            .unwrap();
        for want in ["first", "second", "first"] {
            let broker = Arc::new(OAuthBroker::new(
                store.clone(),
                Arc::new(HttpOAuthRefresher::new()),
            ));
            let entry = broker
                .resolve_if_oauth(&principal, "access")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(entry.value.as_str().unwrap(), want);
        }
    }

    /// Retires each grant the moment it is offered, and answers only when released.
    struct SlowRotation {
        offered: std::sync::atomic::AtomicUsize,
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait]
    impl OAuthRefresher for SlowRotation {
        async fn refresh(&self, cred: &OAuthCredential) -> Result<RefreshedToken, VaultError> {
            let n = self
                .offered
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let offered = cred.refresh_token.as_ref().unwrap().as_str()?;
            if offered != format!("grant-{n}") {
                return Err(refresh_failed("invalid_grant"));
            }
            self.started.notify_one();
            self.release.notified().await;
            Ok(RefreshedToken {
                access_token: SecretValue::from_utf8(format!("access-{}", n + 1)),
                refresh_token: Some(SecretValue::from_utf8(format!("grant-{}", n + 1))),
                expires_at: Utc::now().checked_add_signed(Duration::hours(1)),
            })
        }
    }

    #[tokio::test]
    async fn a_rotated_grant_is_sealed_although_its_caller_stopped_waiting() {
        let mut cred = serve(Router::new()).await;
        cred.refresh_token = Some(SecretValue::from_utf8("grant-0"));
        let store = Arc::new(VaultStore::in_memory());
        let principal = PrincipalId::new("/adapters/test").unwrap();
        let rotation = Arc::new(SlowRotation {
            offered: Default::default(),
            started: Default::default(),
            release: Default::default(),
        });
        let broker = Arc::new(OAuthBroker::new(store.clone(), rotation.clone()));
        broker
            .store_credential(principal.clone(), "access", cred)
            .unwrap();

        // The provider has retired grant-0 and not yet answered when the caller is dropped.
        tokio::select! {
            biased;
            _ = broker.resolve_if_oauth(&principal, "access") => panic!("answered while held"),
            () = rotation.started.notified() => {}
        }
        // The next caller waits for that same refresh instead of offering grant-0 again.
        let next = tokio::spawn({
            let (broker, principal) = (broker.clone(), principal.clone());
            async move { broker.resolve_if_oauth(&principal, "access").await }
        });
        rotation.release.notify_one();
        let entry = next.await.unwrap().unwrap().unwrap();
        assert_eq!(entry.value.as_str().unwrap(), "access-1");
        assert_eq!(
            rotation.offered.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        // Sealed, so a restart continues from the rotated grant.
        let sealed = OAuthBroker::disabled(store)
            .load_persisted_bundle(&principal, "access")
            .unwrap()
            .unwrap();
        assert_eq!(
            sealed.refresh_token.as_ref().unwrap().as_str().unwrap(),
            "grant-1"
        );
        assert_eq!(sealed.access_token.as_str().unwrap(), "access-1");
    }

    #[tokio::test]
    async fn endpoints_and_errors_are_fail_closed() {
        let mut cred = serve(
            Router::new()
                .route(
                    "/auth-code",
                    post(|| async { Json(json!({"code":"private-code","state":"wrong"})) }),
                )
                .route(
                    "/token",
                    post(|| async {
                        (
                            StatusCode::BAD_REQUEST,
                            "private-password private-code initial",
                        )
                    }),
                ),
        )
        .await;
        let refresher = HttpOAuthRefresher::new();
        let err = refresher.refresh(&cred).await.err().unwrap().to_string();
        assert!(err.contains("400") && !err.contains("private") && !err.contains("initial"));
        bootstrap(&mut cred);
        let err = refresher.refresh(&cred).await.err().unwrap().to_string();
        assert!(err.contains("state") && !err.contains("private"));
        for url in [
            "http://127.0.0.1:80@other.example/",
            "http://example.test/",
            "https://private@example.test/",
        ] {
            cred.pkce_bootstrap.as_mut().unwrap().auth_code_url = url.into();
            let err = refresher.refresh(&cred).await.err().unwrap().to_string();
            assert!(err.contains("auth_code_url") && !err.contains("private"));
        }
    }
}
