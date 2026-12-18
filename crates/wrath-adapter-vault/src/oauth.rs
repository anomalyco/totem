//! OAuth 2.0 token broker keeping refresh tokens sealed inside the vault store.
//!
//! Persists full [`OAuthCredential`] bundles sealed inside [`VaultStore`] (encrypted
//! at rest when backed by [`EncryptedFileVault`]) and serializes concurrent refreshes
//! per `(adapter_id, secret_name)` so rotating refresh tokens are never raced.
//!
//! The sealed bundle is the only copy of a grant. Every broker on one store reads it there
//! and takes its turn through the store's [`GrantGuards`], so a refresh one broker began is
//! seen, and fenced, by a removal or a replacement made through another.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use wrath_core::PrincipalId;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::secret::{
    SecretEntry, SecretKey, SecretKind, SecretValue, INTERNAL_OAUTH_BUNDLE_PREFIX,
};
use crate::store::{OAuthWrite, VaultStore};

/// Default lifetime assumed when a token endpoint omits `expires_in`, in seconds.
const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 3000;

/// Upper bound on an accepted `expires_in`, so a hostile value cannot overflow the clock.
const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 3_155_760_000;

/// Refresh lead time before `expires_at` when an access token is proactively refreshed.
const DEFAULT_REFRESH_SKEW_SECS: i64 = 30;

/// User-Agent sent on OAuth token requests so upstream WAFs do not reject bare requests (HTTP 406).
const OAUTH_USER_AGENT: &str = concat!("wrath/", env!("CARGO_PKG_VERSION"));

/// How a confidential OAuth client authenticates to its token endpoint (RFC 6749).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenAuthMethod {
    #[default]
    Body,
    Basic,
    /// GET the token endpoint with raw `Authorization` and `RefreshToken` headers (no Bearer prefix).
    #[serde(rename = "raw_get")]
    RawGet,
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

/// OAuth 2.0 credential at the broker and refresher API boundary.
///
/// The broker accepts static access tokens and checks for a grant only on refresh.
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

/// Borrow the secrets from the zeroizing record for the lifetime of one operation.
/// A public client with no identifier can use the JSON broker.
#[derive(Clone, Copy)]
enum OAuthClient<'a> {
    Public {
        client_id: &'a str,
    },
    Confidential {
        client_id: &'a str,
        client_secret: &'a SecretValue,
    },
}

impl<'a> OAuthClient<'a> {
    fn parts(self) -> (&'a str, Option<&'a SecretValue>) {
        match self {
            Self::Public { client_id } => (client_id, None),
            Self::Confidential {
                client_id,
                client_secret,
            } => (client_id, Some(client_secret)),
        }
    }
}

#[derive(Clone, Copy)]
enum OAuthGrant<'a> {
    AccessTokenOnly,
    RefreshToken {
        refresh_token: &'a SecretValue,
        pkce_bootstrap: Option<&'a PkceBootstrap>,
    },
    PkceBootstrapOnly {
        pkce_bootstrap: &'a PkceBootstrap,
    },
}

impl<'a> OAuthGrant<'a> {
    fn parts(self) -> (Option<&'a SecretValue>, Option<&'a PkceBootstrap>) {
        match self {
            Self::AccessTokenOnly => (None, None),
            Self::RefreshToken {
                refresh_token,
                pkce_bootstrap,
            } => (Some(refresh_token), pkce_bootstrap),
            Self::PkceBootstrapOnly { pkce_bootstrap } => (None, Some(pkce_bootstrap)),
        }
    }
}

struct OAuthOffer<'a> {
    token_url: &'a str,
    auth: TokenAuthMethod,
    client: OAuthClient<'a>,
    grant: OAuthGrant<'a>,
}

impl<'a> From<&'a OAuthCredential> for OAuthOffer<'a> {
    fn from(cred: &'a OAuthCredential) -> Self {
        let client_id = cred.client_id.as_str();
        let client = match &cred.client_secret {
            Some(client_secret) => OAuthClient::Confidential {
                client_id,
                client_secret,
            },
            None => OAuthClient::Public { client_id },
        };
        let token = cred.refresh_token.as_ref().filter(|t| !t.is_empty());
        let grant = match (token, cred.pkce_bootstrap.as_ref()) {
            (Some(refresh_token), pkce_bootstrap) => OAuthGrant::RefreshToken {
                refresh_token,
                pkce_bootstrap,
            },
            (None, Some(pkce_bootstrap)) => OAuthGrant::PkceBootstrapOnly { pkce_bootstrap },
            (None, None) => OAuthGrant::AccessTokenOnly,
        };
        Self {
            token_url: &cred.token_url,
            auth: cred.token_auth,
            client,
            grant,
        }
    }
}

/// The flat, base64-encoded format is shared with older vaults.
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

impl From<&OAuthCredential> for PersistedOAuthBundle {
    fn from(cred: &OAuthCredential) -> Self {
        let offer = OAuthOffer::from(cred);
        let (client_id, secret) = offer.client.parts();
        let (token, bootstrap) = offer.grant.parts();
        Self {
            token_url: offer.token_url.to_owned(),
            token_auth: offer.auth,
            pkce_bootstrap: bootstrap.map(|p| PersistedBootstrap {
                auth_code_url: p.auth_code_url.clone(),
                redirect_uri: p.redirect_uri.clone(),
                username: p.username.clone(),
                password_b64: BASE64.encode(p.password.as_bytes()),
            }),
            client_id: client_id.to_owned(),
            client_secret_b64: secret.map(|s| BASE64.encode(s.as_bytes())),
            access_token_b64: BASE64.encode(cred.access_token.as_bytes()),
            refresh_token_b64: token.map(|s| BASE64.encode(s.as_bytes())),
            scopes: cred.scopes.clone(),
            allowed_hosts: cred.allowed_hosts.clone(),
            expires_at: cred.expires_at,
        }
    }
}

impl TryFrom<PersistedOAuthBundle> for OAuthCredential {
    type Error = VaultError;

    fn try_from(bundle: PersistedOAuthBundle) -> Result<Self, VaultError> {
        let client_secret = match &bundle.client_secret_b64 {
            Some(b64) => {
                Some(SecretValue::new(BASE64.decode(b64).map_err(|_| {
                    VaultError::Crypto("corrupt oauth client_secret".into())
                })?))
            }
            None => None,
        };
        let access_token = SecretValue::new(
            BASE64
                .decode(&bundle.access_token_b64)
                .map_err(|_| VaultError::Crypto("corrupt oauth access_token".into()))?,
        );
        let refresh_token = match &bundle.refresh_token_b64 {
            Some(b64) => {
                Some(SecretValue::new(BASE64.decode(b64).map_err(|_| {
                    VaultError::Crypto("corrupt oauth refresh_token".into())
                })?))
            }
            None => None,
        };

        Ok(Self {
            token_url: bundle.token_url.clone(),
            token_auth: bundle.token_auth,
            pkce_bootstrap: match &bundle.pkce_bootstrap {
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
            client_id: bundle.client_id.clone(),
            client_secret,
            access_token,
            refresh_token: refresh_token.filter(|token| !token.is_empty()),
            scopes: bundle.scopes.clone(),
            allowed_hosts: bundle.allowed_hosts.clone(),
            expires_at: bundle.expires_at,
        })
    }
}

impl<'a> OAuthOffer<'a> {
    /// Include only what goes to the provider. A host allowlist edit can keep a rotation.
    fn identity(&self) -> impl PartialEq + 'a {
        let (client_id, secret) = self.client.parts();
        let (token, bootstrap) = self.grant.parts();
        (
            self.token_url,
            self.auth,
            client_id,
            secret.map(SecretValue::as_bytes),
            token.map(SecretValue::as_bytes),
            bootstrap.map(|p| {
                (
                    &p.auth_code_url,
                    &p.redirect_uri,
                    &p.username,
                    p.password.as_bytes(),
                )
            }),
        )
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
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        let client = reqwest::Client::builder()
            .user_agent(OAUTH_USER_AGENT)
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client for OAuth refresh should build");
        Self { client }
    }
    fn post<'a>(
        &self,
        offer: &OAuthOffer<'a>,
        url: &str,
        mut form: Vec<(&str, &'a str)>,
    ) -> Result<reqwest::RequestBuilder, VaultError> {
        let mut request = self.client.post(url);
        let (client_id, secret) = offer.client.parts();
        let secret = secret.map(SecretValue::as_str).transpose()?;
        match offer.auth {
            TokenAuthMethod::Body => {
                if !client_id.is_empty() {
                    form.push(("client_id", client_id));
                }
                if let Some(secret) = secret {
                    form.push(("client_secret", secret));
                }
            }
            TokenAuthMethod::RawGet => {
                return Err(refresh_failed("raw_get uses GET refresh, not POST"));
            }
            TokenAuthMethod::Basic => {
                // RFC 6749 section 2.3.1: encode each component before joining with ':'.
                let encode = |s: &str| {
                    Zeroizing::new(
                        url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>(),
                    )
                };
                let id = encode(client_id);
                let password = encode(secret.unwrap_or_default());
                request = request.basic_auth(id.as_str(), Some(password.as_str()));
            }
        }
        Ok(request.form(&form))
    }

    async fn bootstrap(
        &self,
        offer: &OAuthOffer<'_>,
        pkce: &PkceBootstrap,
    ) -> Result<reqwest::Response, VaultError> {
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
        if offer.auth == TokenAuthMethod::Basic {
            form.push(("client_id", offer.client.parts().0));
        }
        let response = send(self.post(offer, &pkce.auth_code_url, form)?).await?;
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
            offer,
            offer.token_url,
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
        let offer = OAuthOffer::from(cred);
        if offer.auth == TokenAuthMethod::Basic && cred.client_id.trim().is_empty() {
            return Err(refresh_failed("Basic authentication needs a client id"));
        }
        if offer.auth == TokenAuthMethod::RawGet {
            return self.refresh_raw_get(cred, &offer).await;
        }
        let mut keep_refresh = None;
        let response = match offer.grant {
            OAuthGrant::AccessTokenOnly => return Err(refresh_failed("no refresh token is sealed")),
            OAuthGrant::PkceBootstrapOnly { pkce_bootstrap } => {
                self.bootstrap(&offer, pkce_bootstrap).await?
            }
            OAuthGrant::RefreshToken {
                refresh_token,
                pkce_bootstrap,
            } => {
                let token = refresh_token.as_str()?;
                let request = if matches!(offer.client, OAuthClient::Public { client_id: "" })
                    && pkce_bootstrap.is_none()
                {
                    // Preserve the clientless JSON broker protocol.
                    self.client
                        .post(offer.token_url)
                        .json(&HashMap::from([("refresh_token", token)]))
                } else {
                    self.post(
                        &offer,
                        offer.token_url,
                        vec![("grant_type", "refresh_token"), ("refresh_token", token)],
                    )?
                };
                let response = send(request).await?;
                if let (400 | 401, Some(pkce)) = (response.status().as_u16(), pkce_bootstrap) {
                    // Only a rejected grant warrants sending the account password again.
                    if !response
                        .json::<GrantError>()
                        .await
                        .is_ok_and(|e| e.error == "invalid_grant")
                    {
                        return Err(refresh_failed("token endpoint refused refresh"));
                    }
                    self.bootstrap(&offer, pkce).await?
                } else {
                    if pkce_bootstrap.is_some() {
                        keep_refresh = Some(refresh_token.clone());
                    }
                    response
                }
            }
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
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct RawGetTokenResponse {
    #[serde(default)]
    data: Option<RawGetTokenData>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct RawGetTokenData {
    #[serde(rename = "accessToken", default)]
    access_token: Option<String>,
    #[serde(rename = "refreshToken", default)]
    refresh_token: Option<String>,
    #[serde(rename = "accessTokenExp", default)]
    access_token_exp: Option<i64>,
}

impl HttpOAuthRefresher {
    async fn refresh_raw_get(
        &self,
        cred: &OAuthCredential,
        offer: &OAuthOffer<'_>,
    ) -> Result<RefreshedToken, VaultError> {
        if !cred.allowed_hosts.is_empty() {
            let parsed = reqwest::Url::parse(offer.token_url)
                .map_err(|_| refresh_failed("invalid token_url"))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| refresh_failed("token_url has no host"))?;
            if !cred
                .allowed_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(host))
            {
                return Err(refresh_failed("raw_get token_url host is not in allowed_hosts"));
            }
        }
        let refresh_token = match offer.grant {
            OAuthGrant::RefreshToken { refresh_token, .. } => refresh_token,
            _ => return Err(refresh_failed("no refresh token is sealed")),
        };
        let mut req = self
            .client
            .get(offer.token_url)
            .header("RefreshToken", refresh_token.as_str()?);
        if !cred.access_token.is_empty() {
            req = req.header("Authorization", cred.access_token.as_str()?);
        }
        let response = send(req).await?;
        if !response.status().is_success() {
            return Err(refresh_failed(&format!(
                "token endpoint answered HTTP {}",
                response.status().as_u16()
            )));
        }
        let payload: RawGetTokenResponse = response
            .json()
            .await
            .map_err(|_| refresh_failed("invalid token response"))?;
        let now = Utc::now();
        let data = &payload.data;
        let new_access = data
            .as_ref()
            .and_then(|d| d.access_token.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let new_refresh = data
            .as_ref()
            .and_then(|d| d.refresh_token.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(SecretValue::from_utf8);
        let exp_hint = data.as_ref().and_then(|d| d.access_token_exp);
        if let Some(access) = new_access {
            let expires_at = exp_hint
                .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                .or_else(|| decode_jwt_expiry(&access))
                .filter(|dt| *dt > now)
                .map(|dt| {
                    let max = now + Duration::seconds(MAX_ACCESS_TOKEN_TTL_SECS as i64);
                    dt.min(max)
                })
                .or_else(|| now.checked_add_signed(Duration::seconds(DEFAULT_ACCESS_TOKEN_TTL_SECS as i64)));
            Ok(RefreshedToken {
                access_token: SecretValue::from_utf8(&access),
                refresh_token: new_refresh.or_else(|| Some(refresh_token.clone())),
                expires_at,
            })
        } else if !cred.access_token.is_empty() {
            // Only keep the existing token when its JWT exp is demonstrably still in the future;
            // never fabricate a validity window for an expired or opaque token.
            let Some(exp) = cred
                .access_token
                .as_str()
                .ok()
                .and_then(decode_jwt_expiry)
                .filter(|dt| *dt > now + Duration::seconds(60))
            else {
                return Err(refresh_failed("token response did not include a refreshed accessToken"));
            };
            let max = now + Duration::seconds(MAX_ACCESS_TOKEN_TTL_SECS as i64);
            Ok(RefreshedToken {
                access_token: cred.access_token.clone(),
                refresh_token: new_refresh.or_else(|| Some(refresh_token.clone())),
                expires_at: Some(exp.min(max)),
            })
        } else {
            Err(refresh_failed("token response did not include an accessToken"))
        }
    }
}

/// Extracts the numeric `exp` claim from an unverified JWT payload for proactive refresh timing.
pub fn decode_jwt_expiry(token: &str) -> Option<DateTime<Utc>> {
    let payload_b64 = token.trim().split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let exp = val.get("exp")?.as_i64()?;
    DateTime::<Utc>::from_timestamp(exp, 0)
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

/// What every [`OAuthBroker`] on one [`VaultStore`] shares. Each plugin runs its own broker
/// and the host seals, edits and removes a sign-in through another, so the order they act in
/// is kept with the store they all hold, not inside any one of them.
#[derive(Default)]
pub(crate) struct GrantGuards {
    // LOCK-JUSTIFICATION: synchronous single-record backends need ordering across the two records in a grant.
    records: Option<parking_lot::Mutex<()>>,
    // LOCK-JUSTIFICATION: brokers meet only at the synchronous `VaultStore`; this map hands each the same turn for a grant's refresh.
    refreshing: parking_lot::Mutex<HashMap<SecretKey, Arc<Mutex<()>>>>,
}

impl GrantGuards {
    pub(crate) fn single_record_backend() -> Self {
        Self {
            records: Some(Default::default()),
            ..Self::default()
        }
    }

    // File backends commit both records under the OS lock, including a comparison
    // with the bundle read before the edit. No process-local guard spans disk I/O.
    pub(crate) fn lock_records(&self) -> Option<parking_lot::MutexGuard<'_, ()>> {
        self.records.as_ref().map(|records| records.lock())
    }

    /// The turn every broker waits on to refresh `key`. It outlives a removal, so a refresh
    /// still in flight keeps the next sign-in under that name from offering beside it.
    fn refresh_turn(&self, key: &SecretKey) -> Arc<Mutex<()>> {
        Arc::clone(self.refreshing.lock().entry(key.clone()).or_default())
    }
}

/// Manages OAuth 2.0 credentials, persisting sealed bundles inside [`VaultStore`]
/// and serializing refreshes per `(adapter_id, secret_name)` across every broker on it.
pub struct OAuthBroker {
    store: Arc<VaultStore>,
    refresher: Arc<dyn OAuthRefresher>,
}

impl OAuthBroker {
    /// Creates an `OAuthBroker` backed by `store` and `refresher`.
    pub fn new(store: Arc<VaultStore>, refresher: Arc<dyn OAuthRefresher>) -> Self {
        Self { store, refresher }
    }

    /// Creates an `OAuthBroker` with no active refresh transport.
    pub fn disabled(store: Arc<VaultStore>) -> Self {
        Self::new(store, Arc::new(DisabledOAuthRefresher))
    }

    pub(crate) fn bundle_secret_name(secret_name: &str) -> String {
        format!("{INTERNAL_OAUTH_BUNDLE_PREFIX}{secret_name}")
    }

    /// Writes both records of a grant: the access token an adapter may name, and the bundle.
    /// The caller orders single-record backends and supplies the prior value for file edits.
    fn seal(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
        credential: &OAuthCredential,
        write: OAuthWrite<'_>,
    ) -> Result<(), VaultError> {
        let bundle = PersistedOAuthBundle::from(credential);
        let kind = SecretKind::OAuthToken {
            token_url: credential.token_url.clone(),
            scopes: credential.scopes.clone(),
        };
        let access = SecretEntry::new(
            adapter_id.clone(),
            secret_name,
            credential.allowed_hosts.clone(),
            kind.clone(),
            credential.access_token.clone(),
            credential.expires_at,
        );
        let serialized =
            Zeroizing::new(serde_json::to_vec(&bundle).map_err(|e| {
                VaultError::Crypto(format!("failed serializing oauth bundle: {e}"))
            })?);
        let bundle = SecretEntry::new(
            adapter_id.clone(),
            Self::bundle_secret_name(secret_name),
            credential.allowed_hosts.clone(),
            kind,
            SecretValue::new(serialized.as_slice().to_vec()),
            credential.expires_at,
        );
        self.store.put_oauth(access, bundle, write)
    }

    /// The grant sealed under `(adapter_id, secret_name)` as it stands, rotations included.
    pub fn load_persisted_bundle(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<Option<OAuthCredential>, VaultError> {
        Ok(self
            .read_bundle(adapter_id, secret_name)?
            .map(|(cred, _)| cred))
    }

    fn read_bundle(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<Option<(OAuthCredential, SecretEntry)>, VaultError> {
        let Some(entry) = self
            .store
            .get(adapter_id, &Self::bundle_secret_name(secret_name))?
        else {
            return Ok(None);
        };
        let bundle: PersistedOAuthBundle = serde_json::from_slice(entry.value.as_bytes())
            .map_err(|_| VaultError::Crypto("corrupt persisted oauth bundle".into()))?;
        Ok(Some((OAuthCredential::try_from(bundle)?, entry)))
    }

    /// Registers an OAuth credential scoped to `(adapter_id, secret_name)` and seals
    /// both its active access token AND full refresh bundle into the vault store.
    pub fn register(
        &self,
        adapter_id: PrincipalId,
        secret_name: impl Into<String>,
        credential: OAuthCredential,
    ) -> Result<(), VaultError> {
        let _records = self.store.grants.lock_records();
        self.seal(
            &adapter_id,
            &secret_name.into(),
            &credential,
            OAuthWrite::Register,
        )
    }

    /// Stores an OAuth credential under `(adapter_id, secret_name)`.
    ///
    /// An explicit, intent-revealing alias for [`Self::register`] used by `wrathd vault
    /// seal-oauth`: it seals both the active access token and the full refresh bundle.
    pub fn store_credential(
        &self,
        adapter_id: PrincipalId,
        secret_name: impl Into<String>,
        credential: OAuthCredential,
    ) -> Result<(), VaultError> {
        self.register(adapter_id, secret_name, credential)
    }

    /// For host-side credential edits only. Hands `edit` the sealed grant as it stands and
    /// seals what it returns, as one step: a refresh that finishes meanwhile lands wholly
    /// before it or is checked against its result, so an edit never puts back a grant the
    /// provider has just replaced. `edit` must not call the broker. What it refuses is
    /// handed back inside `Ok`, and nothing is written.
    pub fn edit<E>(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
        edit: impl FnOnce(Option<OAuthCredential>) -> Result<OAuthCredential, E>,
    ) -> Result<Result<(), E>, VaultError> {
        let _records = self.store.grants.lock_records();
        let (sealed, previous) = self.read_bundle(adapter_id, secret_name)?.unzip();
        match edit(sealed) {
            Ok(credential) => self
                .seal(
                    adapter_id,
                    secret_name,
                    &credential,
                    OAuthWrite::IfUnchanged(previous.as_ref().map(|entry| &entry.value)),
                )
                .map(Ok),
            Err(refused) => Ok(Err(refused)),
        }
    }

    /// Keep the refresh grant, expiring only the access token that actually got a 401.
    /// A late rejection must never invalidate a newer token or restore a removed grant.
    pub(crate) fn unauthorized(&self, sent: &SecretEntry) -> Result<bool, VaultError> {
        let meta = &sent.metadata;
        let result = self.edit(&meta.adapter_id, &meta.secret_name, |sealed| {
            let mut credential = sealed.ok_or(false)?;
            if credential.access_token.as_bytes() != sent.value.as_bytes() {
                // Another request already refreshed it. Re-resolve before retrying.
                return Err(true);
            }
            credential.access_token = SecretValue::new(Vec::new());
            credential.expires_at = Some(Utc::now());
            Ok(credential)
        })?;
        Ok(!matches!(result, Err(false)))
    }

    /// Removes an OAuth credential and deletes both its access token and sealed refresh bundle.
    ///
    /// A refresh of it still in flight, on this broker or another, finds it gone when the
    /// provider answers and seals nothing.
    pub fn revoke(&self, adapter_id: &PrincipalId, secret_name: &str) -> Result<bool, VaultError> {
        self.store.delete(adapter_id, secret_name)
    }

    /// Returns a fresh access token entry for `(adapter_id, secret_name)` if registered as OAuth.
    ///
    /// The sealed bundle is read on every call, so a grant sealed, replaced or removed through
    /// another broker (or by `wrathd vault seal-oauth`) is the one this broker acts on.
    /// Concurrent refreshes take turns per secret.
    ///
    /// A refresh runs on its own task. A provider that rotates the grant has retired the old
    /// one by the time it answers, so a caller that stops waiting (a poll dropped to serve a
    /// request) must not take the new grant with it: the refresh still finishes and is sealed.
    pub async fn resolve_if_oauth(
        self: &Arc<Self>,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<Option<SecretEntry>, VaultError> {
        let Some((sealed, issued)) = self.read_bundle(adapter_id, secret_name)? else {
            return Ok(None);
        };

        if is_expiring(&sealed, issued.metadata.updated_at) {
            let broker = Arc::clone(self);
            let (adapter, name) = (adapter_id.clone(), secret_name.to_string());
            let registered = tokio::spawn(async move {
                broker.refresh(&adapter, &name).await.inspect_err(|_| {
                    // Provider errors may contain credentials. Log only the binding.
                    broker
                        .store
                        .warn_oauth(&adapter, &name, "OAuth refresh failed");
                })
            })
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

    /// One refresh of `(adapter_id, secret_name)` in its turn, sealed before it returns.
    /// `false` when the credential was removed before or while the provider answered.
    ///
    /// The provider's answer belongs to the grant that was offered. It is sealed only while
    /// that grant is still the one sealed: after a removal it is dropped, and after a
    /// replacement it is refused, so a late answer neither restores a sign-in that was taken
    /// away nor writes over the one that took its place.
    async fn refresh(
        &self,
        adapter_id: &PrincipalId,
        secret_name: &str,
    ) -> Result<bool, VaultError> {
        let failed = |reason: String| VaultError::OAuthRefreshFailed {
            secret_name: secret_name.to_string(),
            reason,
        };
        let turn = self
            .store
            .grants
            .refresh_turn(&SecretKey::new(adapter_id.clone(), secret_name));
        let _turn = turn.lock().await;

        // Read again in turn: whoever went first may have refreshed, replaced or removed it.
        let Some((offered, issued)) = self.read_bundle(adapter_id, secret_name)? else {
            return Ok(false);
        };
        if !is_expiring(&offered, issued.metadata.updated_at) {
            return Ok(true);
        }

        let offer = OAuthOffer::from(&offered);
        if matches!(offer.grant, OAuthGrant::AccessTokenOnly) {
            return Err(failed(
                "access token expired and no refresh token is sealed".to_string(),
            ));
        }

        let refreshed = self
            .refresher
            .refresh(&offered)
            .await
            .map_err(|e| failed(e.to_string()))?;

        let _records = self.store.grants.lock_records();
        let Some((mut sealed, previous)) = self.read_bundle(adapter_id, secret_name)? else {
            return Ok(false);
        };
        if OAuthOffer::from(&sealed).identity() != offer.identity() {
            return Err(failed(
                "the sign-in was replaced while it was being refreshed".to_string(),
            ));
        }
        sealed.access_token = refreshed.access_token;
        let rotated = refreshed.refresh_token.filter(|token| !token.is_empty());
        if rotated.is_some() || sealed.pkce_bootstrap.is_some() {
            sealed.refresh_token = rotated;
        }
        sealed.expires_at = refreshed.expires_at;
        self.seal(
            adapter_id,
            secret_name,
            &sealed,
            OAuthWrite::IfUnchanged(Some(&previous.value)),
        )?;
        // Even a zero-lifetime response may have rotated the grant. Keep the new grant,
        // but never hand out an already expired access token.
        if sealed.expires_at.is_some_and(|expiry| expiry <= Utc::now()) {
            return Err(failed(
                "the new access token has already expired".to_owned(),
            ));
        }
        Ok(true)
    }
}

fn is_expiring(cred: &OAuthCredential, issued: DateTime<Utc>) -> bool {
    cred.access_token.is_empty()
        || cred.expires_at.is_some_and(|expiry| {
            // Measure from sealing, not from now: the refresh point stays fixed across calls
            // and restarts, even for tokens whose entire lifetime is under thirty seconds.
            let lifetime = (expiry - issued).max(Duration::zero());
            let skew = (lifetime / 2).min(Duration::seconds(DEFAULT_REFRESH_SKEW_SECS));
            Utc::now() >= expiry - skew
        })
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
                assert_eq!(headers["user-agent"], OAUTH_USER_AGENT);
                assert_eq!(headers["accept"], "application/json");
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
        // A pre-PKCE vault has neither token_auth nor pkce_bootstrap.
        let old: PersistedOAuthBundle = serde_json::from_value(json!({
            "token_url": cred.token_url,
            "client_id": "key",
            "client_secret_b64": null,
            "access_token_b64": "",
            "refresh_token_b64": BASE64.encode("initial"),
            "allowed_hosts": ["api.example.test"],
            "scopes": [],
            "expires_at": null
        }))
        .unwrap();
        let refresher = HttpOAuthRefresher::new();
        refresher
            .refresh(&OAuthCredential::try_from(old).unwrap())
            .await
            .unwrap();
        basic(&mut cred);
        refresher.refresh(&cred).await.unwrap();
    }

    #[tokio::test]
    async fn clientless_json_refresh_sends_user_agent_and_accept_json() {
        let mut cred = serve(Router::new().route(
            "/token",
            post(|headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                assert_eq!(headers["user-agent"], OAUTH_USER_AGENT);
                assert_eq!(headers["accept"], "application/json");
                assert_eq!(body["refresh_token"], "initial");
                Json(json!({"access_token": "fresh"}))
            }),
        ))
        .await;
        cred.client_id.clear();
        HttpOAuthRefresher::new().refresh(&cred).await.unwrap();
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
    async fn static_tokens_resolve_until_refresh_is_needed() {
        let store = Arc::new(VaultStore::in_memory());
        let principal = PrincipalId::new("/adapters/test").unwrap();
        let broker = Arc::new(OAuthBroker::disabled(store.clone()));
        let mut cred = serve(Router::new()).await;
        cred.client_id.clear();
        cred.access_token = SecretValue::from_utf8("access");
        cred.refresh_token = None;
        broker.register(principal.clone(), "access", cred).unwrap();
        assert!(sealed(&store, &principal).unwrap().refresh_token.is_none());
        let entry = broker
            .resolve_if_oauth(&principal, "access")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.value.as_str().unwrap(), "access");

        assert!(broker.unauthorized(&entry).unwrap());
        assert!(matches!(
            broker.resolve_if_oauth(&principal, "access").await,
            Err(VaultError::OAuthRefreshFailed { reason, .. })
                if reason.contains("no refresh token")
        ));
    }

    #[tokio::test]
    async fn legacy_bundles_load_before_refresh_checks_and_normalize_empty_tokens() {
        let mut cred = serve(Router::new()).await;
        let mut bundle = PersistedOAuthBundle::from(&cred);
        bundle.refresh_token_b64 = Some(String::new());
        bundle.client_id.clear();
        bundle.client_secret_b64 = Some(BASE64.encode("secret"));
        bundle.access_token_b64 = BASE64.encode("access");
        let restored = OAuthCredential::try_from(bundle).unwrap();
        assert_eq!(restored.access_token.as_str().unwrap(), "access");
        assert!(restored.client_secret.is_some());
        assert!(restored.refresh_token.is_none());
        assert!(matches!(
            OAuthOffer::from(&restored).grant,
            OAuthGrant::AccessTokenOnly
        ));

        bootstrap(&mut cred);
        let mut bundle = PersistedOAuthBundle::from(&cred);
        bundle.refresh_token_b64 = Some(String::new());
        let restored = OAuthCredential::try_from(bundle).unwrap();
        assert!(restored.refresh_token.is_none());
        let offer = OAuthOffer::from(&restored);
        assert!(matches!(offer.grant, OAuthGrant::PkceBootstrapOnly { .. }));
        assert!(matches!(offer.client, OAuthClient::Confidential { .. }));

        let mut bundle = PersistedOAuthBundle::from(&restored);
        bundle.client_id.clear();
        let restored = OAuthCredential::try_from(bundle).unwrap();
        assert!(matches!(
            HttpOAuthRefresher::new().refresh(&restored).await,
            Err(VaultError::OAuthRefreshFailed { reason, .. })
                if reason.contains("Basic authentication needs a client id")
        ));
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
            // Force expiry rather than relying on a fixed skew to consume every grant.
            broker.unauthorized(&entry).unwrap();
        }
    }

    /// Retires each grant the moment it is offered: the nth offer must be the grant numbered
    /// n, and is answered with the next. The first answer is kept back until released.
    #[derive(Default)]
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
            let Some(family) = offered.strip_suffix(&format!("-{n}")) else {
                return Err(refresh_failed("invalid_grant"));
            };
            if n == 0 {
                self.started.notify_one();
                self.release.notified().await;
            }
            Ok(RefreshedToken {
                access_token: SecretValue::from_utf8(format!("access-{}", n + 1)),
                refresh_token: Some(SecretValue::from_utf8(format!("{family}-{}", n + 1))),
                expires_at: Utc::now().checked_add_signed(Duration::hours(1)),
            })
        }
    }

    type Held = (
        Arc<VaultStore>,
        PrincipalId,
        Arc<SlowRotation>,
        Arc<OAuthBroker>,
    );

    /// `grant-0` sealed under `access`, on a broker whose first refresh is kept back.
    async fn slow_rotation() -> Held {
        let mut cred = serve(Router::new()).await;
        cred.refresh_token = Some(SecretValue::from_utf8("grant-0"));
        let store = Arc::new(VaultStore::in_memory());
        let principal = PrincipalId::new("/adapters/test").unwrap();
        let rotation = Arc::new(SlowRotation::default());
        let broker = Arc::new(OAuthBroker::new(store.clone(), rotation.clone()));
        broker
            .store_credential(principal.clone(), "access", cred)
            .unwrap();
        (store, principal, rotation, broker)
    }

    /// A caller of `broker` whose refresh the provider has taken and not yet answered.
    async fn held_refresh(
        (_, principal, rotation, broker): &Held,
    ) -> tokio::task::JoinHandle<Result<Option<SecretEntry>, VaultError>> {
        let (broker, principal) = (broker.clone(), principal.clone());
        let caller =
            tokio::spawn(async move { broker.resolve_if_oauth(&principal, "access").await });
        rotation.started.notified().await;
        caller
    }

    fn sealed(store: &Arc<VaultStore>, principal: &PrincipalId) -> Option<OAuthCredential> {
        OAuthBroker::disabled(store.clone())
            .load_persisted_bundle(principal, "access")
            .unwrap()
    }

    fn offers(rotation: &SlowRotation) -> usize {
        rotation.offered.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn a_rotated_grant_is_sealed_although_its_caller_stopped_waiting() {
        let held = slow_rotation().await;
        let (store, principal, rotation, broker) = &held;

        // The provider has retired grant-0 and not yet answered when the caller is dropped.
        tokio::select! {
            biased;
            _ = broker.resolve_if_oauth(principal, "access") => panic!("answered while held"),
            () = rotation.started.notified() => {}
        }
        // The next caller waits for that same refresh instead of offering grant-0 again, on
        // a broker of its own as much as on the same one.
        let next = tokio::spawn({
            let other = Arc::new(OAuthBroker::new(store.clone(), rotation.clone()));
            let principal = principal.clone();
            async move { other.resolve_if_oauth(&principal, "access").await }
        });
        rotation.release.notify_one();
        let entry = next.await.unwrap().unwrap().unwrap();
        assert_eq!(entry.value.as_str().unwrap(), "access-1");
        assert_eq!(offers(rotation), 1);

        // Sealed, so a restart continues from the rotated grant.
        let sealed = sealed(store, principal).unwrap();
        assert_eq!(
            sealed.refresh_token.as_ref().unwrap().as_str().unwrap(),
            "grant-1"
        );
        assert_eq!(sealed.access_token.as_str().unwrap(), "access-1");
    }

    #[tokio::test]
    async fn deleting_the_public_name_during_refresh_removes_both_records() {
        let held = slow_rotation().await;
        let (store, principal, rotation, broker) = &held;
        let caller = held_refresh(&held).await;
        assert!(store.delete(principal, "access").unwrap());
        rotation.release.notify_one();
        assert!(caller.await.unwrap().unwrap().is_none());
        assert!(sealed(store, principal).is_none());
        assert!(store.get(principal, "access").unwrap().is_none());
        assert!(broker
            .resolve_if_oauth(principal, "access")
            .await
            .unwrap()
            .is_none());
        assert_eq!(offers(rotation), 1);
    }

    #[tokio::test]
    async fn a_refresh_answered_after_its_sign_in_was_removed_seals_nothing() {
        let held = slow_rotation().await;
        let (store, principal, rotation, broker) = &held;
        let caller = held_refresh(&held).await;

        // The host removes a plugin's sign-in through a broker of its own.
        assert!(OAuthBroker::disabled(store.clone())
            .revoke(principal, "access")
            .unwrap());
        rotation.release.notify_one();
        assert!(
            caller.await.unwrap().unwrap().is_none(),
            "the late answer handed out a token for a sign-in that was removed"
        );

        for name in ["access", "__oauth_bundle:access"] {
            assert!(
                store.get(principal, name).unwrap().is_none(),
                "the late answer put {name} back in the vault"
            );
        }
        // The broker that refreshed kept no copy to hand out or seal later either.
        assert!(broker
            .resolve_if_oauth(principal, "access")
            .await
            .unwrap()
            .is_none());
        assert_eq!(offers(rotation), 1);
    }

    #[tokio::test]
    async fn a_refresh_answered_after_its_sign_in_was_replaced_leaves_the_replacement() {
        let held = slow_rotation().await;
        let (store, principal, rotation, _) = &held;
        let caller = held_refresh(&held).await;

        // The host seals another account in its place, through a broker of its own.
        OAuthBroker::disabled(store.clone())
            .edit(principal, "access", |sealed| {
                let mut other = sealed.expect("the first sign-in is sealed");
                assert_eq!(
                    other.refresh_token.as_ref().unwrap().as_str().unwrap(),
                    "grant-0"
                );
                other.client_id = "other-key".into();
                other.refresh_token = Some(SecretValue::from_utf8("other-1"));
                Ok::<_, VaultError>(other)
            })
            .unwrap()
            .unwrap();
        // The plugin starts again on a new broker. It waits its turn rather than offering
        // beside the answer still owed, and then refreshes the replacement, not the old grant.
        let restarted = tokio::spawn({
            let next = Arc::new(OAuthBroker::new(store.clone(), rotation.clone()));
            let principal = principal.clone();
            async move { next.resolve_if_oauth(&principal, "access").await }
        });
        rotation.release.notify_one();

        let late = caller
            .await
            .unwrap()
            .expect_err("the late answer is refused");
        assert!(late.to_string().contains("replaced"), "{late}");
        let entry = restarted.await.unwrap().unwrap().unwrap();
        assert_eq!(entry.value.as_str().unwrap(), "access-2");
        let sealed = sealed(store, principal).unwrap();
        assert_eq!(sealed.client_id, "other-key");
        assert_eq!(
            sealed.refresh_token.as_ref().unwrap().as_str().unwrap(),
            "other-2",
            "the first sign-in's rotated grant was written over the replacement"
        );
        assert_eq!(offers(rotation), 2);
    }

    #[tokio::test]
    async fn an_edit_that_keeps_the_grant_keeps_the_rotation_answered_after_it() {
        let held = slow_rotation().await;
        let (store, principal, rotation, _) = &held;
        let caller = held_refresh(&held).await;

        // The same sign-in, bound to another address: the form left the grant as it was,
        // and the provider has already retired that grant.
        OAuthBroker::disabled(store.clone())
            .edit(principal, "access", |sealed| {
                let mut same = sealed.expect("the sign-in is sealed");
                same.allowed_hosts = vec!["api.other.test".into()];
                Ok::<_, VaultError>(same)
            })
            .unwrap()
            .unwrap();
        rotation.release.notify_one();

        let entry = caller.await.unwrap().unwrap().unwrap();
        assert_eq!(entry.value.as_str().unwrap(), "access-1");
        assert_eq!(entry.metadata.allowed_hosts, ["api.other.test"]);
        let sealed = sealed(store, principal).unwrap();
        assert_eq!(sealed.allowed_hosts, ["api.other.test"]);
        assert_eq!(
            sealed.refresh_token.as_ref().unwrap().as_str().unwrap(),
            "grant-1",
            "the edit put back a grant the provider had retired"
        );
        assert_eq!(offers(rotation), 1);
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
