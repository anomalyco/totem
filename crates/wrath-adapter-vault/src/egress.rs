//! Host-side Capability-Gated Egress Broker.
//!
//! Enforces:
//! - Exfiltration Triangle manifest validation (`AdapterManifest::validate`)
//! - Opaque `secret://<name>` placeholder resolution scoped to `(adapter_id, secret_name)`,
//!   double-checked against BOTH manifest `allowed_hosts` and secret `allowed_hosts`,
//!   expiration (`expires_at`), and `SecretKind` separation (`HmacSigningKey` cannot be
//!   injected into headers; `sign_hmac_sha256` requires `SecretKind::HmacSigningKey`)
//! - DNS-pinned SSRF / RFC1918 / loopback / link-local / metadata / embedded-IPv4 IPv6 blocking
//! - Cross-host HTTP redirect stripping of injected secret & authorization headers
//! - Anti-bypass hardening on secret-injected requests: rejects `TRACE`, strips `Range` /
//!   `If-Range` / `TE`, forces `Accept-Encoding: identity`, and fails closed if the upstream
//!   response includes any non-identity `Content-Encoding`
//! - Response body, response header, and error message redaction of exact secret values
//! - Clamped request timeouts (`max_timeout`) and metadata-only audit event emission
//! - Per-plugin host-owned auth ([`HttpAuth`]: RFC 7616 digest with SHA-256 and an MD5
//!   fallback, basic, bearer), `secret://` placeholders as whole query values, an unset
//!   optional secret left out ([`UnsetSecret::Omit`]), and no secret over plain `http` unless
//!   the plugin's manifest says `cleartext` ([`EgressOptions`])

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use chrono::Utc;
use hmac::{Hmac, Mac};
use http::header::{HeaderName, HeaderValue, HOST, LOCATION};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use rand_core::{OsRng, RngCore};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use md5::Md5;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wrath_core::{adapter::ValidatedManifest, AdapterManifest, SandboxCapability, SecretMode};
use url::Url;

use crate::audit::{VaultAuditEvent, VaultAuditSink};
use crate::error::VaultError;
use crate::network::{
    http_host, manifest_allows_host, DnsResolver, SystemDnsResolver, VerifiedTarget,
};
use crate::oauth::{HttpOAuthRefresher, OAuthBroker};
use crate::secret::{
    find_secret_placeholders, normalize_secret_name, redact_bytes, redact_str, SecretEntry,
    SecretKind, SecretValue, SECRET_SCHEME_PREFIX,
};
use crate::store::VaultStore;

type HmacSha256 = Hmac<Sha256>;

/// Headers always stripped on cross-host redirects or HTTPS->HTTP downgrades.
const SENSITIVE_REDIRECT_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
];

/// Headers stripped from outbound requests carrying injected secrets to prevent
/// compressed or partial-range response redaction bypasses.
const REDACTION_BYPASS_REQUEST_HEADERS: &[&str] = &[
    "accept-encoding",
    "range",
    "if-range",
    "te",
];

/// Outbound HTTP request passed from an adapter to the Capability-Gated Egress Broker.
#[derive(Debug, Clone)]
pub struct EgressRequest<H = String> {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, H)>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: Option<u64>,
}

/// Parsed once at the guest boundary, before any token is resolved. A value
/// can contain several placeholders, with literal text between them.
#[derive(Clone)]
enum HeaderValueSpec {
    Plain(String),
    SecretTemplate {
        parts: Vec<(String, SecretHandle)>,
        suffix: String,
    },
}

#[derive(Clone)]
struct SecretHandle(String);

impl HeaderValueSpec {
    fn parse(value: String) -> Result<Self, VaultError> {
        let handles = find_secret_placeholders(&value)?;
        if handles.is_empty() {
            return Ok(Self::Plain(value));
        }
        let mut parts = Vec::with_capacity(handles.len());
        let mut cursor = 0;
        for (start, end, name) in handles {
            parts.push((value[cursor..start].to_owned(), SecretHandle(name)));
            cursor = end;
        }
        Ok(Self::SecretTemplate { parts, suffix: value[cursor..].to_owned() })
    }
}

impl EgressRequest {
    fn parse_headers(self, options: &EgressOptions) -> Result<EgressRequest<HeaderValueSpec>, VaultError> {
        let headers = self.headers.into_iter()
            .filter(|(name, _)| options.auth.is_none() || !name.eq_ignore_ascii_case("authorization"))
            .map(|(name, value)| Ok((name, HeaderValueSpec::parse(value)?)))
            .collect::<Result<_, VaultError>>()?;
        Ok(EgressRequest {
            headers,
            method: self.method,
            url: self.url,
            body: self.body,
            timeout_ms: self.timeout_ms,
        })
    }
}

/// Redacted HTTP response returned by the Capability-Gated Egress Broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Runtime limits for the Capability-Gated Egress Broker.
#[derive(Debug, Clone)]
pub struct EgressBrokerConfig {
    pub max_redirects: usize,
    pub max_response_bytes: usize,
    pub default_timeout: Duration,
    /// Hard upper bound clamping guest-requested `timeout_ms`.
    pub max_timeout: Duration,
}

impl Default for EgressBrokerConfig {
    fn default() -> Self {
        Self {
            max_redirects: 5,
            max_response_bytes: 4 * 1024 * 1024,
            default_timeout: Duration::from_secs(15),
            max_timeout: Duration::from_secs(60),
        }
    }
}

/// How the broker proves who a plugin is to a device or service. The secret is read host-side
/// from the vault; the plugin only ever names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpAuth {
    /// RFC 7616 digest, answered when the device challenges with a 401: SHA-256 when offered,
    /// MD5 when that is all an older device offers. The password itself never leaves the hub.
    Digest { user: String, secret: String },
    /// `Authorization: Basic`, sent with every request.
    Basic { user: String, secret: String },
    /// `Authorization: Bearer`, sent with every request.
    Bearer { secret: String },
    /// `Authorization: <secret>`, sent verbatim without a scheme prefix.
    Raw { secret: String },
}

impl HttpAuth {
    /// The secret's handle or name (`secret://password` or `password`).
    pub fn secret(&self) -> &str {
        match self {
            Self::Digest { secret, .. }
            | Self::Basic { secret, .. }
            | Self::Bearer { secret }
            | Self::Raw { secret } => {
                secret
            }
        }
    }
}

/// What a `secret://` placeholder naming a secret nobody set means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsetSecret {
    /// The request is refused with [`VaultError::SecretNotFound`].
    Refuse,
    /// The header or query pair naming it is removed, and auth with it is not attempted: an
    /// optional password left empty.
    Omit,
}

/// Per-plugin rules for one [`EgressBroker::execute_with`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressOptions {
    /// Auth the host performs.
    pub auth: Option<HttpAuth>,
    /// Whether a secret may travel over plain `http` (a header, a query value, basic or
    /// bearer). Digest needs no permission: its password is never sent.
    pub allow_cleartext_secrets: bool,
    /// What an unset secret means.
    pub unset_secret: UnsetSecret,
}

impl EgressOptions {
    /// The broker's original rules, kept by [`EgressBroker::execute`]: no auth, a missing
    /// secret is an error, and plain `http` is allowed.
    pub fn legacy() -> Self {
        Self {
            auth: None,
            allow_cleartext_secrets: true,
            unset_secret: UnsetSecret::Refuse,
        }
    }

    /// A plugin's rules: the auth its manifest declares, plain `http` only when it says
    /// `cleartext = true`, and an unset secret left out.
    pub fn plugin(auth: Option<HttpAuth>, cleartext: bool) -> Self {
        Self {
            auth,
            allow_cleartext_secrets: cleartext,
            unset_secret: UnsetSecret::Omit,
        }
    }
}

/// Host-side Capability-Gated Egress Broker.
///
/// Sits strictly outside the sandboxed adapter, mediating every outbound HTTP call
/// and HMAC signing operation so raw secret material never enters adapter memory.
pub struct EgressBroker {
    store: Arc<VaultStore>,
    oauth: Arc<OAuthBroker>,
    resolver: Arc<dyn DnsResolver>,
    config: EgressBrokerConfig,
    tls_config: Arc<ClientConfig>,
    audit_sink: RwLock<Option<Arc<dyn VaultAuditSink>>>,
}

impl EgressBroker {
    /// Creates an `EgressBroker` using system DNS and default safety limits.
    pub fn new(store: Arc<VaultStore>) -> Self {
        let oauth = Arc::new(OAuthBroker::disabled(Arc::clone(&store)));
        Self::with_components(
            store,
            oauth,
            Arc::new(SystemDnsResolver),
            EgressBrokerConfig::default(),
        )
    }

    /// Creates an `EgressBroker` whose OAuth broker refreshes tokens over HTTPS.
    ///
    /// This is the production wiring: a sealed [`OAuthCredential`](crate::OAuthCredential) whose
    /// access token is expiring is refreshed by [`HttpOAuthRefresher`] against its `token_url`,
    /// and the rotated refresh token is sealed again before the fresh access token is injected.
    pub fn with_http_oauth(store: Arc<VaultStore>) -> Self {
        let oauth = Arc::new(OAuthBroker::new(
            Arc::clone(&store),
            Arc::new(HttpOAuthRefresher::new()),
        ));
        Self::with_components(
            store,
            oauth,
            Arc::new(SystemDnsResolver),
            EgressBrokerConfig::default(),
        )
    }

    /// Creates an `EgressBroker` with explicit `OAuthBroker`, `DnsResolver`, and config.
    pub fn with_components(
        store: Arc<VaultStore>,
        oauth: Arc<OAuthBroker>,
        resolver: Arc<dyn DnsResolver>,
        config: EgressBrokerConfig,
    ) -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

        Self {
            store,
            oauth,
            resolver,
            config,
            tls_config: Arc::new(tls_config),
            audit_sink: RwLock::new(None),
        }
    }

    pub fn store(&self) -> &Arc<VaultStore> {
        &self.store
    }

    pub fn oauth(&self) -> &Arc<OAuthBroker> {
        &self.oauth
    }

    pub fn config(&self) -> &EgressBrokerConfig {
        &self.config
    }

    /// Attaches a metadata-only [`VaultAuditSink`] for egress and HMAC audit emission.
    pub fn set_audit_sink(&self, sink: Option<Arc<dyn VaultAuditSink>>) {
        *self.audit_sink.write() = sink;
    }

    fn emit_audit(
        &self,
        manifest: &AdapterManifest,
        action: &str,
        outcome: &str,
        host: Option<&str>,
        secret_name: Option<&str>,
        reason: Option<&str>,
    ) {
        if let Some(sink) = self.audit_sink.read().as_ref() {
            sink.emit_audit(VaultAuditEvent::audit(
                &manifest.principal,
                action,
                outcome,
                host,
                secret_name,
                reason,
            ));
        }
    }

    /// Executes an outbound HTTP request on behalf of `manifest`.
    ///
    /// The broker's original rules: no host-owned auth, a `secret://` placeholder whose secret
    /// is missing is an error, and a secret may travel over plain `http` (the manifest's own
    /// ranges and hosts still bind it). A plugin goes through [`EgressBroker::execute_with`].
    pub async fn execute(
        &self,
        manifest: &AdapterManifest,
        request: EgressRequest,
    ) -> Result<EgressResponse, VaultError> {
        self.execute_with(manifest, request, &EgressOptions::legacy())
            .await
    }

    /// Executes an outbound HTTP request on behalf of `manifest` under `options`: the
    /// host-owned [`HttpAuth`], whether a secret may cross the network unencrypted, and what an
    /// unset secret means.
    ///
    /// `secret://<name>` is replaced in header values (anywhere in the value) and in query
    /// values (the whole value only). With [`UnsetSecret::Omit`], a header or query pair naming
    /// a secret nobody set is removed, and auth whose secret is unset is not attempted.
    pub async fn execute_with(
        &self,
        manifest: &AdapterManifest,
        request: EgressRequest,
        options: &EgressOptions,
    ) -> Result<EgressResponse, VaultError> {
        let deny = |err: VaultError| {
            self.emit_audit(manifest, "egress", "deny", None, None, Some(&err.to_string()));
            err
        };
        let manifest = manifest.clone().validate_into().map_err(|err| deny(err.into()))?;
        let request = request.parse_headers(options).map_err(deny)?;
        let (response, rejected) = self.execute_attempt(&manifest, &request, options, &[]).await?;
        // Only a same-origin OAuth rejection permits one replay. Resolve the original
        // templates again, repeating all egress checks and redacting both tokens.
        if response.status == StatusCode::UNAUTHORIZED.as_u16()
            && !rejected.is_empty()
            && matches!(request.method.trim(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE")
        {
            let (response, _) = self.execute_attempt(&manifest, &request, options, &rejected).await?;
            return Ok(response);
        }
        Ok(response)
    }

    async fn execute_attempt(
        &self,
        manifest: &ValidatedManifest,
        request: &EgressRequest<HeaderValueSpec>,
        options: &EgressOptions,
        previous: &[SecretValue],
    ) -> Result<(EgressResponse, Vec<SecretValue>), VaultError> {
        let (mut current_url, initial_host) = match parse_http_url(&request.url) {
            Ok(u) => u,
            Err(err) => {
                self.emit_audit(manifest, "egress", "deny", None, None, Some(&err.to_string()));
                return Err(err);
            }
        };
        let mut current_method = match Method::from_bytes(request.method.trim().as_bytes()) {
            Ok(m) => m,
            Err(_) => {
                let err = VaultError::InvalidMethod(request.method.clone());
                self.emit_audit(manifest, "egress", "deny", None, None, Some(&err.to_string()));
                return Err(err);
            }
        };
        let mut current_body = request.body.as_deref().unwrap_or_default();

        if !manifest_allows_host(&manifest.sandbox, &initial_host) {
            let err = VaultError::ManifestHostDenied {
                host: initial_host.clone(),
            };
            self.emit_audit(
                manifest,
                "egress",
                "deny",
                Some(&initial_host),
                None,
                Some(&err.to_string()),
            );
            return Err(err);
        }

        let deny = |err: VaultError, secret: Option<&str>| {
            self.emit_audit(
                manifest,
                "egress",
                "deny",
                Some(&initial_host),
                secret,
                Some(&err.to_string()),
            );
            err
        };

        let mut injected_secrets: Vec<SecretEntry> = Vec::new();
        let mut basic_encoded = None;
        let mut injected_header_names: HashSet<String> = HashSet::new();
        // Secrets that would travel as they are (a header, a query value, basic or bearer):
        // the cleartext guard counts these, not a digest password, which never leaves.
        let mut sent_as_is = false;

        // 2. Resolve `secret://<name>` placeholders that are whole query values.
        // Decoded first: a placeholder may arrive percent-encoded (`secret%3A%2F%2Ftoken`).
        let pairs: Vec<(String, String)> = current_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if pairs
            .iter()
            .any(|(k, v)| k.contains(SECRET_SCHEME_PREFIX) || v.contains(SECRET_SCHEME_PREFIX))
        {
            let mut rebuilt: Vec<(String, String)> = Vec::with_capacity(pairs.len());
            for (key, value) in pairs {
                if key.contains(SECRET_SCHEME_PREFIX) {
                    return Err(deny(VaultError::InvalidPlaceholder(key), None));
                }
                let placeholders = find_secret_placeholders(&value).map_err(|e| deny(e, None))?;
                if placeholders.is_empty() {
                    rebuilt.push((key, value));
                    continue;
                }
                let whole = placeholders.len() == 1
                    && placeholders[0].0 == 0
                    && placeholders[0].1 == value.len();
                if !whole {
                    return Err(deny(
                        VaultError::InvalidPlaceholder(format!(
                            "a secret in the query must be the whole value of '{key}'"
                        )),
                        None,
                    ));
                }
                let secret_name = placeholders[0].2.clone();
                match self
                    .resolve_injectable_secret(manifest, &secret_name, &initial_host, options)
                    .await
                {
                    Ok(Some(entry)) => {
                        let secret_str = entry.value.as_str()?.to_string();
                        rebuilt.push((key, secret_str));
                        injected_secrets.push(entry);
                        sent_as_is = true;
                    }
                    // Unset and optional: the pair is removed.
                    Ok(None) => {}
                    Err(err) => return Err(deny(err, Some(&secret_name))),
                }
            }
            if rebuilt.is_empty() {
                current_url.set_query(None);
            } else {
                current_url
                    .query_pairs_mut()
                    .clear()
                    .extend_pairs(rebuilt.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            }
        }

        // 3. Resolve and inject `secret://<name>` header placeholders strictly for initial_host.
        let mut resolved_headers: Vec<(String, String)> = Vec::with_capacity(request.headers.len());

        'headers: for (raw_name, spec) in &request.headers {
            let (parts, suffix) = match spec {
                HeaderValueSpec::Plain(value) => {
                    resolved_headers.push((raw_name.clone(), value.clone()));
                    continue;
                }
                HeaderValueSpec::SecretTemplate { parts, suffix } => (parts, suffix),
            };
            let mut expanded = String::new();
            let mut header_secrets = Vec::new();
            for (prefix, SecretHandle(secret_name)) in parts {
                expanded.push_str(prefix);
                let entry = match self
                    .resolve_injectable_secret(manifest, secret_name, &initial_host, options)
                    .await
                {
                    Ok(Some(entry)) => entry,
                    // Unset and optional: the header is removed.
                    Ok(None) => continue 'headers,
                    Err(err) => return Err(deny(err, Some(secret_name))),
                };
                let secret_str = entry.value.as_str()?;
                expanded.push_str(secret_str);
                header_secrets.push(entry);
            }
            expanded.push_str(suffix);
            injected_secrets.extend(header_secrets);
            sent_as_is = true;
            injected_header_names.insert(raw_name.to_ascii_lowercase());
            resolved_headers.push((raw_name.clone(), expanded));
        }

        // 4. Host-owned auth: the secret is read here and never handed to the adapter.
        let mut digest: Option<(String, SecretValue)> = None;
        if let Some(auth) = &options.auth {
            let secret_name = normalize_secret_name(auth.secret())
                .map_err(|e| deny(e, None))?
                .to_string();
            let entry = self
                .resolve_injectable_secret(manifest, &secret_name, &initial_host, options)
                .await
                .map_err(|e| deny(e, Some(&secret_name)))?;
            if let Some(entry) = entry {
                match auth {
                    HttpAuth::Basic { user, .. } => {
                        let pair = Zeroizing::new(format!("{user}:{}", entry.value.as_str()?));
                        let encoded = Zeroizing::new(BASE64_STANDARD.encode(pair.as_bytes()));
                        resolved_headers.push((
                            "Authorization".to_string(),
                            format!("Basic {}", encoded.as_str()),
                        ));
                        injected_header_names.insert("authorization".to_string());
                        sent_as_is = true;
                        basic_encoded = Some(SecretValue::from_utf8(encoded.as_str()));
                    }
                    HttpAuth::Bearer { .. } => {
                        resolved_headers.push((
                            "Authorization".to_string(),
                            format!("Bearer {}", entry.value.as_str()?),
                        ));
                        injected_header_names.insert("authorization".to_string());
                        sent_as_is = true;
                    }
                    HttpAuth::Raw { .. } => {
                        resolved_headers.push((
                            "Authorization".to_string(),
                            entry.value.as_str()?.to_string(),
                        ));
                        injected_header_names.insert("authorization".to_string());
                        sent_as_is = true;
                    }
                    HttpAuth::Digest { user, .. } => {
                        digest = Some((user.clone(), entry.value.clone()));
                    }
                }
                injected_secrets.push(entry);
            }
        }

        let has_injected_secrets = !injected_secrets.is_empty();
        let primary_secret_name = injected_secrets
            .first()
            .map(|s| s.metadata.secret_name.as_str());

        // 5. A secret that would cross the network unencrypted needs the manifest's word.
        if sent_as_is
            && !options.allow_cleartext_secrets
            && !current_url.scheme().eq_ignore_ascii_case("https")
        {
            return Err(deny(
                VaultError::InvalidUrl {
                    url: request.url.clone(),
                    reason: "this would send a secret across the network unencrypted; the plugin must say [http] cleartext = true, or use digest".to_string(),
                },
                primary_secret_name,
            ));
        }

        // 6. Anti-bypass hardening when secrets are injected:
        //    reject TRACE, strip Range/If-Range/TE/Accept-Encoding, force Accept-Encoding: identity.
        if has_injected_secrets {
            if current_method == Method::TRACE {
                let err = VaultError::InvalidMethod(
                    "TRACE is forbidden on secret-injected requests".to_string(),
                );
                return Err(deny(err, primary_secret_name));
            }

            resolved_headers.retain(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                !REDACTION_BYPASS_REQUEST_HEADERS.contains(&lower.as_str())
            });
            resolved_headers.push(("Accept-Encoding".to_string(), "identity".to_string()));
        }

        // Clamp guest timeout_ms strictly to `1ms..=max_timeout`.
        let timeout = request
            .timeout_ms
            .map(|ms| Duration::from_millis(ms.max(1)).min(self.config.max_timeout))
            .unwrap_or_else(|| self.config.default_timeout.min(self.config.max_timeout));

        // The digest password was authorised for this origin only: scheme, host and port.
        let initial_origin = current_url.origin();

        let transport = async {
            let response = self
                .execute_redirect_loop(
                    manifest,
                    &mut current_url,
                    &mut current_method,
                    &mut resolved_headers,
                    &mut current_body,
                    &injected_header_names,
                )
                .await?;
            let Some((user, password)) = &digest else {
                return Ok(response);
            };
            if response.status != StatusCode::UNAUTHORIZED.as_u16() {
                return Ok(response);
            }
            // A host the request was redirected to never gets an answer: it could guess the
            // password offline against a nonce of its choosing.
            if current_url.origin() != initial_origin {
                return Ok(response);
            }
            // 7. RFC 7616: answer the device's challenge once, SHA-256 preferred.
            let Some(challenge) = pick_digest_challenge(&response.headers) else {
                return Ok(response);
            };
            let uri = match current_url.query() {
                Some(q) => format!("{}?{q}", current_url.path()),
                None => current_url.path().to_string(),
            };
            let Some(authorization) = digest_authorization(
                &challenge,
                current_method.as_str(),
                &uri,
                user,
                password.as_str()?,
                &fresh_cnonce(),
            ) else {
                return Ok(response);
            };
            let mut answered = injected_header_names.clone();
            answered.insert("authorization".to_string());
            resolved_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
            resolved_headers.push(("Authorization".to_string(), authorization));
            self.execute_redirect_loop(
                manifest,
                &mut current_url,
                &mut current_method,
                &mut resolved_headers,
                &mut current_body,
                &answered,
            )
            .await
        };

        let secret_slices: Vec<&[u8]> = injected_secrets
            .iter()
            .map(|entry| entry.value.as_bytes())
            .chain(basic_encoded.iter().chain(previous).map(SecretValue::as_bytes))
            .collect();

        match RedactedError::run(transport, timeout, &secret_slices).await {
            Err(RedactedError(err)) => Err(deny(err, primary_secret_name)),
            Ok(mut response) => {
                let mut rejected = Vec::new();
                if response.status == StatusCode::UNAUTHORIZED.as_u16()
                    && current_url.origin() == initial_origin
                {
                    for sent in &injected_secrets {
                        if matches!(sent.metadata.kind, SecretKind::OAuthToken { .. }) {
                            let name = &sent.metadata.secret_name;
                            self.store.warn_oauth(
                                &manifest.principal,
                                name,
                                "OAuth access rejected (401)",
                            );
                            if self.oauth.unauthorized(sent).map_err(|err| deny(err, Some(name)))? {
                                rejected.push(sent.value.clone());
                            }
                        }
                    }
                }
                // Fail closed if upstream returned a non-identity Content-Encoding on a
                // secret-injected request (blocks compressed-body redaction bypass).
                if has_injected_secrets {
                    if let Err(err) = validate_identity_content_encoding(&response.headers) {
                        return Err(deny(RedactedError::scrub(err, &secret_slices).0, primary_secret_name));
                    }
                }

                // Redact any echoed secret bytes from response body and headers.
                response.body = redact_bytes(&response.body, &secret_slices);
                response.headers = response
                    .headers
                    .into_iter()
                    .map(|(k, v)| (k, redact_str(&v, &secret_slices)))
                    .collect();

                self.emit_audit(
                    manifest,
                    "egress",
                    "allow",
                    Some(&initial_host),
                    primary_secret_name,
                    None,
                );
                Ok((response, rejected))
            }
        }
    }

    /// The secret `secret_name` for a header, a query value or auth, or `None` when nobody set
    /// it and `options` lets an unset secret be left out.
    async fn resolve_injectable_secret(
        &self,
        manifest: &ValidatedManifest,
        secret_name: &str,
        host: &str,
        options: &EgressOptions,
    ) -> Result<Option<SecretEntry>, VaultError> {
        let entry = match self
            .resolve_authorized_secret(manifest, secret_name, host)
            .await
        {
            Ok(entry) => entry,
            Err(VaultError::SecretNotFound { .. }) if options.unset_secret == UnsetSecret::Omit => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        // Refuse injection of HMAC signing keys (strict kind separation).
        if matches!(entry.metadata.kind, SecretKind::HmacSigningKey) {
            return Err(VaultError::SecretKindMismatch {
                secret_name: secret_name.to_string(),
                expected: "header-injectable token".to_string(),
                actual: entry.metadata.kind.kind_label().to_string(),
            });
        }
        Ok(Some(entry))
    }

    /// Computes a host-side HMAC-SHA256 digest using a sealed [`SecretKind::HmacSigningKey`]
    /// bound to `target_host` so raw key bytes never enter adapter memory.
    pub async fn sign_hmac_sha256(
        &self,
        manifest: &AdapterManifest,
        secret_handle: &str,
        target_host: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let validated = manifest.clone().validate_into().map_err(|err| {
            let err = VaultError::from(err);
            self.emit_audit(manifest, "hmac_sha256", "deny", Some(target_host), None, Some(&err.to_string()));
            err
        })?;
        let manifest = &validated;

        let secret_name = match normalize_secret_name(secret_handle) {
            Ok(n) => n,
            Err(err) => {
                self.emit_audit(
                    manifest,
                    "hmac_sha256",
                    "deny",
                    Some(target_host),
                    None,
                    Some(&err.to_string()),
                );
                return Err(err);
            }
        };

        if !manifest_allows_host(&manifest.sandbox, target_host) {
            let err = VaultError::ManifestHostDenied {
                host: target_host.to_string(),
            };
            self.emit_audit(
                manifest,
                "hmac_sha256",
                "deny",
                Some(target_host),
                Some(secret_name),
                Some(&err.to_string()),
            );
            return Err(err);
        }

        let entry = match self
            .resolve_authorized_secret(manifest, secret_name, target_host)
            .await
        {
            Ok(e) => e,
            Err(err) => {
                self.emit_audit(
                    manifest,
                    "hmac_sha256",
                    "deny",
                    Some(target_host),
                    Some(secret_name),
                    Some(&err.to_string()),
                );
                return Err(err);
            }
        };

        if !matches!(entry.metadata.kind, SecretKind::HmacSigningKey) {
            let err = VaultError::SecretKindMismatch {
                secret_name: secret_name.to_string(),
                expected: "hmac_signing_key".to_string(),
                actual: entry.metadata.kind.kind_label().to_string(),
            };
            self.emit_audit(
                manifest,
                "hmac_sha256",
                "deny",
                Some(target_host),
                Some(secret_name),
                Some(&err.to_string()),
            );
            return Err(err);
        }

        let mut mac = HmacSha256::new_from_slice(entry.value.as_bytes())
            .map_err(|e| VaultError::Crypto(format!("HMAC key init failed: {e}")))?;
        mac.update(payload);
        let digest = mac.finalize().into_bytes().to_vec();

        self.emit_audit(
            manifest,
            "hmac_sha256",
            "allow",
            Some(target_host),
            Some(secret_name),
            None,
        );
        Ok(digest)
    }

    async fn resolve_authorized_secret(
        &self,
        manifest: &ValidatedManifest,
        secret_name: &str,
        target_host: &str,
    ) -> Result<SecretEntry, VaultError> {
        if !manifest_declares_opaque_secret(&manifest.sandbox, secret_name) {
            return Err(VaultError::ManifestSecretDenied {
                adapter_id: manifest.principal.to_string(),
                secret_name: secret_name.to_string(),
            });
        }

        // Prefer OAuthBroker if this secret is an OAuth token (handles transparent refresh).
        let entry = match self
            .oauth
            .resolve_if_oauth(&manifest.principal, secret_name)
            .await?
        {
            Some(entry) => entry,
            None => self
                .store
                .get(&manifest.principal, secret_name)?
                .ok_or_else(|| VaultError::SecretNotFound {
                    adapter_id: manifest.principal.to_string(),
                    secret_name: secret_name.to_string(),
                })?,
        };

        // Refuse to inject or sign with expired secrets.
        if entry
            .metadata
            .expires_at
            .is_some_and(|exp| Utc::now() >= exp)
        {
            return Err(VaultError::SecretExpired {
                secret_name: secret_name.to_string(),
            });
        }

        if !entry.metadata.allows_host(target_host) {
            return Err(VaultError::SecretHostDenied {
                secret_name: secret_name.to_string(),
                host: target_host.to_string(),
            });
        }

        Ok(entry)
    }

    async fn execute_redirect_loop(
        &self,
        manifest: &ValidatedManifest,
        current_url: &mut Url,
        current_method: &mut Method,
        headers: &mut Vec<(String, String)>,
        body: &mut &[u8],
        injected_header_names: &HashSet<String>,
    ) -> Result<EgressResponse, TransportError> {
        for redirect_hop in 0..=self.config.max_redirects {
            let target = VerifiedTarget::resolve(current_url, manifest, self.resolver.as_ref()).await?;
            let resp = self.send_single_request(target, current_method, headers, body).await?;

            // Handle redirects manually with cross-host credential stripping.
            let status =
                StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            if is_redirect_status(status) {
                if let Some(location) = find_header_value(&resp.headers, LOCATION.as_str()) {
                    if redirect_hop >= self.config.max_redirects {
                        return Err(VaultError::TooManyRedirects {
                            max_redirects: self.config.max_redirects,
                        }.into());
                    }

                    let next_url =
                        current_url.join(location).map_err(|e| VaultError::InvalidUrl {
                            url: location.to_string(),
                            reason: format!("invalid redirect Location: {e}"),
                        })?;
                    if current_url.origin() != next_url.origin() {
                        headers.retain(|(name, _)| {
                            let lower = name.to_ascii_lowercase();
                            !injected_header_names.contains(&lower)
                                && !SENSITIVE_REDIRECT_HEADERS.contains(&lower.as_str())
                        });
                    }

                    // Rewrite method per RFC 9110 for 303 (or 301/302 on POST).
                    if status == StatusCode::SEE_OTHER
                        || ((status == StatusCode::MOVED_PERMANENTLY
                            || status == StatusCode::FOUND)
                            && *current_method == Method::POST)
                    {
                        *current_method = Method::GET;
                        *body = &[];
                    }

                    *current_url = next_url;
                    continue;
                }
            }

            return Ok(resp);
        }

        Err(VaultError::TooManyRedirects {
            max_redirects: self.config.max_redirects,
        }.into())
    }

    async fn send_single_request(
        &self,
        target: VerifiedTarget<'_>,
        method: &Method,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<EgressResponse, TransportError> {
        let url = target.url();
        let host = target.host().to_owned();
        let scheme = url.scheme();
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };

        let host_header = match url.port() {
            Some(port) => {
                if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
            None => {
                if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.clone()
                }
            }
        };

        let mut req_builder = Request::builder()
            .method(method.clone())
            .uri(path_and_query)
            .header(HOST, host_header);

        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            let h_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                VaultError::InvalidHeader {
                    name: name.clone(),
                    reason: e.to_string(),
                }
            })?;
            let h_val = HeaderValue::from_str(value).map_err(|e| VaultError::InvalidHeader {
                name: name.clone(),
                reason: e.to_string(),
            })?;
            req_builder = req_builder.header(h_name, h_val);
        }

        let http_req = req_builder
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|e| VaultError::HttpTransport(format!("failed building HTTP request: {e}")))?;

        // Connect strictly to the pre-validated pinned SocketAddr (no second DNS lookup!).
        let tcp = TcpStream::connect(target.addr())
            .await
            .map_err(|e| VaultError::HttpTransport(format!("TCP connect failed: {e}")))?;

        let response = if scheme.eq_ignore_ascii_case("https") {
            let server_name = ServerName::try_from(host.clone())
                .map_err(|e| VaultError::TlsError(format!("invalid TLS SNI '{host}': {e}")))?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| VaultError::TlsError(format!("TLS handshake failed: {e}")))?;
            send_http1(TokioIo::new(tls_stream), http_req).await?
        } else {
            send_http1(TokioIo::new(tcp), http_req).await?
        };

        let status = response.status().as_u16();
        let resp_headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();

        let mut body_bytes = Vec::new();
        let mut incoming = response.into_body();
        while let Some(frame_res) = incoming.frame().await {
            let frame = frame_res.map_err(|e| {
                VaultError::HttpTransport(format!("failed reading response body: {e}"))
            })?;
            if let Some(chunk) = frame.data_ref() {
                if body_bytes.len().saturating_add(chunk.len()) > self.config.max_response_bytes {
                    return Err(VaultError::ResponseTooLarge {
                        max_bytes: self.config.max_response_bytes,
                    }.into());
                }
                body_bytes.extend_from_slice(chunk);
            }
        }

        Ok(EgressResponse {
            status,
            headers: resp_headers,
            body: body_bytes,
        })
    }
}

fn validate_identity_content_encoding(headers: &[(String, String)]) -> Result<(), TransportError> {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-encoding") {
            for token in value.split(',') {
                let enc = token.trim();
                if !enc.is_empty() && !enc.eq_ignore_ascii_case("identity") {
                    return Err(VaultError::UnsupportedResponseEncoding { encoding: enc.to_owned() }.into());
                }
            }
        }
    }
    Ok(())
}

async fn send_http1<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, TransportError>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| VaultError::HttpTransport(format!("HTTP/1.1 handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    sender
        .send_request(req)
        .await
        .map_err(|e| VaultError::HttpTransport(format!("HTTP request failed: {e}")).into())
}

fn parse_http_url(raw: &str) -> Result<(Url, String), VaultError> {
    let url = Url::parse(raw).map_err(|e| VaultError::InvalidUrl {
        url: raw.to_string(),
        reason: e.to_string(),
    })?;
    let host = http_host(&url)?.to_owned();
    Ok((url, host))
}

fn manifest_declares_opaque_secret(caps: &[SandboxCapability], secret_name: &str) -> bool {
    caps.iter().any(|cap| match cap {
        SandboxCapability::Secret(SecretMode::OpaqueHandle { handle }) => {
            normalize_secret_name(handle).is_ok_and(|n| n == secret_name)
        }
        _ => false,
    })
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn find_header_value<'a>(headers: &'a [(String, String)], target_lower: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target_lower))
        .map(|(_, v)| v.as_str())
}

/// No Display, Debug or conversion back to VaultError. Propagating a
/// transport failure directly from the broker with `?` is a type error.
struct TransportError(VaultError);

impl From<VaultError> for TransportError {
    fn from(err: VaultError) -> Self {
        Self(err)
    }
}

/// The only way a failed transport operation can reach the broker's audit
/// and return paths. Unknown error types fail closed when secrets are in use.
struct RedactedError(VaultError);

impl RedactedError {
    async fn run(
        transport: impl std::future::Future<Output = Result<EgressResponse, TransportError>>,
        timeout: Duration,
        secrets: &[&[u8]],
    ) -> Result<EgressResponse, Self> {
        tokio::time::timeout(timeout, transport)
            .await
            .map_err(|_| Self(VaultError::Timeout { timeout_ms: timeout.as_millis() as u64 }))?
            .map_err(|err| Self::scrub(err, secrets))
    }

    fn scrub(TransportError(err): TransportError, secrets: &[&[u8]]) -> Self {
        use VaultError::*;
        if secrets.is_empty() {
            return Self(err);
        }
        let clean = |s: String| redact_str(&s, secrets);
        Self(match err {
            HttpTransport(msg) => HttpTransport(clean(msg)),
            TlsError(msg) => TlsError(clean(msg)),
            InvalidHeader { name, reason } => InvalidHeader { name: clean(name), reason: clean(reason) },
            InvalidUrl { url, reason } => InvalidUrl { url: clean(url), reason: clean(reason) },
            DnsResolutionFailed { host, reason } => DnsResolutionFailed { host: clean(host), reason: clean(reason) },
            ManifestHostDenied { host } => ManifestHostDenied { host: clean(host) },
            SsrfBlocked { host, ip } => SsrfBlocked { host: clean(host), ip: clean(ip) },
            UnsupportedResponseEncoding { encoding } => UnsupportedResponseEncoding { encoding: clean(encoding) },
            TooManyRedirects { .. } | ResponseTooLarge { .. } | Timeout { .. } => err,
            _ => HttpTransport("outbound request failed".into()),
        })
    }
}

/// One parsed `WWW-Authenticate: Digest` challenge.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    /// `SHA-256`, `MD5`, or their `-sess` forms; absent means MD5.
    pub algorithm: String,
    /// Whether the server offers `qop=auth`.
    pub qop_auth: bool,
}

/// The hash a digest algorithm names, or `None` for one this broker does not speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestHash {
    Sha256,
    Md5,
}

impl DigestChallenge {
    fn hash(&self) -> Option<(DigestHash, bool)> {
        let algorithm = self.algorithm.to_ascii_uppercase();
        let (base, sess) = match algorithm.strip_suffix("-SESS") {
            Some(base) => (base.to_string(), true),
            None => (algorithm, false),
        };
        match base.as_str() {
            "" | "MD5" => Some((DigestHash::Md5, sess)),
            "SHA-256" => Some((DigestHash::Sha256, sess)),
            _ => None,
        }
    }
}

/// Parses one header value as a digest challenge.
pub fn parse_digest_challenge(header: &str) -> Option<DigestChallenge> {
    let trimmed = header.trim_start();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("digest ") {
        return None;
    }
    let mut challenge = DigestChallenge::default();
    let mut have_realm = false;
    for (key, value) in parse_auth_params(&trimmed[7..]) {
        match key.to_ascii_lowercase().as_str() {
            "realm" => {
                challenge.realm = value;
                have_realm = true;
            }
            "nonce" => challenge.nonce = value,
            "opaque" => challenge.opaque = Some(value),
            "algorithm" => challenge.algorithm = value,
            "qop" => {
                challenge.qop_auth = value
                    .split(',')
                    .any(|q| q.trim().eq_ignore_ascii_case("auth"));
            }
            _ => {}
        }
    }
    (have_realm && !challenge.nonce.is_empty()).then_some(challenge)
}

/// Splits `k=v, k="quoted, value"` into pairs, undoing `\\` escapes inside quotes.
fn parse_auth_params(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == ',' || bytes[i].is_whitespace()) {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != '=' && bytes[i] != ',' {
            i += 1;
        }
        let key: String = bytes[key_start..i]
            .iter()
            .collect::<String>()
            .trim()
            .to_string();
        if i >= bytes.len() || bytes[i] != '=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == '"' {
            i += 1;
            while i < bytes.len() && bytes[i] != '"' {
                if bytes[i] == '\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                value.push(bytes[i]);
                i += 1;
            }
            i += 1;
        } else {
            while i < bytes.len() && bytes[i] != ',' {
                value.push(bytes[i]);
                i += 1;
            }
            value = value.trim().to_string();
        }
        if !key.is_empty() {
            out.push((key, value));
        }
    }
    out
}

/// The best digest challenge among a response's headers: SHA-256 over MD5.
fn pick_digest_challenge(headers: &[(String, String)]) -> Option<DigestChallenge> {
    let mut best: Option<DigestChallenge> = None;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("www-authenticate") {
            continue;
        }
        let Some(challenge) = parse_digest_challenge(value) else {
            continue;
        };
        let Some((hash, _)) = challenge.hash() else {
            continue;
        };
        let better = match &best {
            None => true,
            Some(current) => {
                hash == DigestHash::Sha256
                    && current.hash().map(|(h, _)| h) != Some(DigestHash::Sha256)
            }
        };
        if better {
            best = Some(challenge);
        }
    }
    best
}

fn fresh_cnonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn digest_hex(hash: DigestHash, input: &str) -> String {
    match hash {
        DigestHash::Sha256 => hex(&Sha256::digest(input.as_bytes())),
        DigestHash::Md5 => hex(&md5(input.as_bytes())),
    }
}

/// The `response` value of RFC 7616 for one request (`nc` is `00000001`: one answer per
/// challenge). `None` for an algorithm this broker does not speak.
#[allow(clippy::too_many_arguments)]
pub fn digest_response(
    challenge: &DigestChallenge,
    method: &str,
    uri: &str,
    user: &str,
    password: &str,
    nc: &str,
    cnonce: &str,
) -> Option<String> {
    let (hash, sess) = challenge.hash()?;
    let ha1_input = Zeroizing::new(format!("{user}:{}:{password}", challenge.realm));
    let mut ha1 = Zeroizing::new(digest_hex(hash, &ha1_input));
    if sess {
        let sess_input =
            Zeroizing::new(format!("{}:{}:{cnonce}", ha1.as_str(), challenge.nonce));
        ha1 = Zeroizing::new(digest_hex(hash, &sess_input));
    }
    let ha2 = digest_hex(hash, &format!("{method}:{uri}"));
    Some(if challenge.qop_auth {
        let response_input = Zeroizing::new(format!(
            "{}:{}:{nc}:{cnonce}:auth:{ha2}",
            ha1.as_str(),
            challenge.nonce
        ));
        digest_hex(hash, &response_input)
    } else {
        let response_input =
            Zeroizing::new(format!("{}:{}:{ha2}", ha1.as_str(), challenge.nonce));
        digest_hex(hash, &response_input)
    })
}

fn quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The `Authorization` header answering `challenge` for one request.
pub fn digest_authorization(
    challenge: &DigestChallenge,
    method: &str,
    uri: &str,
    user: &str,
    password: &str,
    cnonce: &str,
) -> Option<String> {
    const NC: &str = "00000001";
    let response = digest_response(challenge, method, uri, user, password, NC, cnonce)?;
    let algorithm = if challenge.algorithm.is_empty() {
        "MD5".to_string()
    } else {
        challenge.algorithm.clone()
    };
    let mut header = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm={algorithm}, response=\"{response}\"",
        quote(user),
        quote(&challenge.realm),
        quote(&challenge.nonce),
        quote(uri),
    );
    if challenge.qop_auth {
        header.push_str(&format!(
            ", qop=auth, nc={NC}, cnonce=\"{}\"",
            quote(cnonce)
        ));
    }
    if let Some(opaque) = &challenge.opaque {
        header.push_str(&format!(", opaque=\"{}\"", quote(opaque)));
    }
    Some(header)
}

/// MD5 (RFC 1321), only for answering digest challenges from older devices.
fn md5(input: &[u8]) -> [u8; 16] {
    Md5::digest(input).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_preserve_every_literal_and_handle() {
        let value = HeaderValueSpec::parse("a:secret://one,b:secret://two;".into()).unwrap();
        let HeaderValueSpec::SecretTemplate { parts, suffix } = value else {
            panic!("expected a template");
        };
        assert_eq!(parts.len(), 2);
        assert_eq!((&*parts[0].0, &*parts[0].1.0), ("a:", "one"));
        assert_eq!((&*parts[1].0, &*parts[1].1.0), (",b:", "two"));
        assert_eq!(suffix, ";");
        assert!(matches!(HeaderValueSpec::parse("text".into()), Ok(HeaderValueSpec::Plain(_))));
        assert!(HeaderValueSpec::parse("prefix secret://".into()).is_err());
    }

    #[tokio::test]
    async fn transport_errors_redact_peer_controlled_fields_and_unknown_errors() {
        for err in [
            VaultError::DnsResolutionFailed { host: "token".into(), reason: "token".into() },
            VaultError::ManifestHostDenied { host: "token".into() },
            VaultError::UnsupportedResponseEncoding { encoding: "token".into() },
            VaultError::InvalidHeader { name: "token".into(), reason: "token".into() },
            VaultError::InvalidUrl { url: "token".into(), reason: "token".into() },
            VaultError::HttpTransport("token".into()),
            VaultError::Crypto("token".into()),
        ] {
            let RedactedError(clean) = RedactedError::run(
                async { Err(err.into()) }, Duration::from_secs(1), &[b"token"],
            ).await.unwrap_err();
            assert!(!format!("{clean:?}").contains("token"));
        }
    }

    #[test]
    fn md5_matches_rfc_1321() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        let long = vec![b'a'; 1000];
        assert_eq!(hex(&md5(&long)), "cabe45dcc9ae5b66ba86600cca6b8ba8");
    }

    fn rfc_7616_challenge(algorithm: &str) -> DigestChallenge {
        parse_digest_challenge(&format!(
            "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm={algorithm}, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\""
        ))
        .expect("the RFC's challenge parses")
    }

    #[test]
    fn digest_matches_rfc_7616_examples() {
        let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
        let md5 = rfc_7616_challenge("MD5");
        assert!(md5.qop_auth);
        assert_eq!(
            digest_response(
                &md5,
                "GET",
                "/dir/index.html",
                "Mufasa",
                "Circle of Life",
                "00000001",
                cnonce
            )
            .unwrap(),
            "8ca523f5e9506fed4657c9700eebdbec"
        );
        let sha = rfc_7616_challenge("SHA-256");
        assert_eq!(
            digest_response(
                &sha,
                "GET",
                "/dir/index.html",
                "Mufasa",
                "Circle of Life",
                "00000001",
                cnonce
            )
            .unwrap(),
            "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"
        );
        let header = digest_authorization(
            &sha,
            "GET",
            "/dir/index.html",
            "Mufasa",
            "Circle of Life",
            cnonce,
        )
        .unwrap();
        assert!(header.starts_with("Digest username=\"Mufasa\""), "{header}");
        assert!(header.contains("algorithm=SHA-256"), "{header}");
        assert!(header.contains("qop=auth, nc=00000001"), "{header}");
        assert!(
            header.contains("opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\""),
            "{header}"
        );
        assert!(!header.contains("Circle of Life"));
    }

    #[test]
    fn sha256_is_preferred_and_unknown_algorithms_are_skipped() {
        let headers = vec![
            (
                "WWW-Authenticate".to_string(),
                "Digest realm=\"r\", nonce=\"n\", algorithm=MD5".to_string(),
            ),
            (
                "www-authenticate".to_string(),
                "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256, qop=\"auth\"".to_string(),
            ),
            (
                "WWW-Authenticate".to_string(),
                "Basic realm=\"r\"".to_string(),
            ),
        ];
        assert_eq!(
            pick_digest_challenge(&headers).unwrap().algorithm,
            "SHA-256"
        );
        let only_odd = vec![(
            "WWW-Authenticate".to_string(),
            "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256".to_string(),
        )];
        assert!(pick_digest_challenge(&only_odd).is_none());
        assert!(parse_digest_challenge("Digest nonce=\"n\"").is_none());
    }

    #[test]
    fn rfc_7616_md5_and_md5_sess_match_vectors() {
        // RFC 2617 section 3.5 / RFC 7616 MD5 vector with qop=auth.
        let rfc2617 = parse_digest_challenge(
            r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#,
        )
        .expect("RFC 2617 challenge parses");
        assert_eq!(
            digest_response(
                &rfc2617,
                "GET",
                "/dir/index.html",
                "Mufasa",
                "Circle Of Life",
                "00000001",
                "0a4f113b",
            )
            .unwrap(),
            "6629fae49393a05397450978507c4ef1"
        );

        // RFC 7616 MD5-sess exercises the session HA1 step over the md-5 backend.
        let sess = rfc_7616_challenge("MD5-sess");
        let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
        let ha1_base = hex(&Md5::digest(b"Mufasa:http-auth@example.org:Circle of Life"));
        let ha1_sess = hex(&Md5::digest(
            format!("{ha1_base}:7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v:{cnonce}").as_bytes(),
        ));
        let ha2 = hex(&Md5::digest(b"GET:/dir/index.html"));
        let expected_sess = hex(&Md5::digest(
            format!(
                "{ha1_sess}:7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v:00000001:{cnonce}:auth:{ha2}"
            )
            .as_bytes(),
        ));
        assert_eq!(
            digest_response(
                &sess,
                "GET",
                "/dir/index.html",
                "Mufasa",
                "Circle of Life",
                "00000001",
                cnonce,
            )
            .unwrap(),
            expected_sess
        );
    }
}
