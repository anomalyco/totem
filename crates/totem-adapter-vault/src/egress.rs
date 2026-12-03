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

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use hmac::{Hmac, Mac};
use http::header::{HeaderName, HeaderValue, HOST, LOCATION};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::Sha256;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use totem_core::{AdapterManifest, SandboxCapability, SecretMode};
use url::Url;

use crate::audit::{VaultAuditEvent, VaultAuditSink};
use crate::error::VaultError;
use crate::network::{
    manifest_allows_host, validate_resolved_ip, DnsResolver, SystemDnsResolver,
};
use crate::oauth::{HttpOAuthRefresher, OAuthBroker};
use crate::secret::{
    find_secret_placeholders, normalize_secret_name, redact_bytes, redact_str, SecretEntry,
    SecretKind, SecretValue,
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
pub struct EgressRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: Option<u64>,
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
    pub async fn execute(
        &self,
        manifest: &AdapterManifest,
        request: EgressRequest,
    ) -> Result<EgressResponse, VaultError> {
        // 1. Always enforce Exfiltration Triangle invariant on the manifest first.
        if let Err(err) = manifest.validate() {
            let verr = VaultError::from(err);
            self.emit_audit(manifest, "egress", "deny", None, None, Some(&verr.to_string()));
            return Err(verr);
        }

        let mut current_url = match parse_http_url(&request.url) {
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
        let mut current_body = request.body.unwrap_or_default();

        let initial_host = extract_host(&current_url)?;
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

        // 2. Resolve and inject `secret://<name>` header placeholders strictly for initial_host.
        let mut injected_secrets: Vec<SecretValue> = Vec::new();
        let mut injected_secret_names: Vec<String> = Vec::new();
        let mut injected_header_names: HashSet<String> = HashSet::new();
        let mut resolved_headers: Vec<(String, String)> = Vec::with_capacity(request.headers.len());

        for (raw_name, raw_value) in &request.headers {
            let placeholders = match find_secret_placeholders(raw_value) {
                Ok(p) => p,
                Err(err) => {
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
            };
            if placeholders.is_empty() {
                resolved_headers.push((raw_name.clone(), raw_value.clone()));
                continue;
            }

            let mut expanded = String::with_capacity(raw_value.len() + 64);
            let mut last = 0usize;
            for (start, end, secret_name) in placeholders {
                expanded.push_str(&raw_value[last..start]);
                let entry = match self
                    .resolve_authorized_secret(manifest, &secret_name, &initial_host)
                    .await
                {
                    Ok(e) => e,
                    Err(err) => {
                        self.emit_audit(
                            manifest,
                            "egress",
                            "deny",
                            Some(&initial_host),
                            Some(&secret_name),
                            Some(&err.to_string()),
                        );
                        return Err(err);
                    }
                };

                // Refuse header injection of HMAC signing keys (strict kind separation).
                if matches!(entry.metadata.kind, SecretKind::HmacSigningKey) {
                    let err = VaultError::SecretKindMismatch {
                        secret_name: secret_name.clone(),
                        expected: "header-injectable token".to_string(),
                        actual: entry.metadata.kind.kind_label().to_string(),
                    };
                    self.emit_audit(
                        manifest,
                        "egress",
                        "deny",
                        Some(&initial_host),
                        Some(&secret_name),
                        Some(&err.to_string()),
                    );
                    return Err(err);
                }

                let secret_str = entry.value.as_str()?;
                expanded.push_str(secret_str);
                injected_secrets.push(entry.value);
                injected_secret_names.push(secret_name);
                last = end;
            }
            expanded.push_str(&raw_value[last..]);

            injected_header_names.insert(raw_name.to_ascii_lowercase());
            resolved_headers.push((raw_name.clone(), expanded));
        }

        let has_injected_secrets = !injected_secrets.is_empty();
        let primary_secret_name = injected_secret_names.first().map(String::as_str);

        // 3. Anti-bypass hardening when secrets are injected:
        //    reject TRACE, strip Range/If-Range/TE/Accept-Encoding, force Accept-Encoding: identity.
        if has_injected_secrets {
            if current_method == Method::TRACE {
                let err = VaultError::InvalidMethod(
                    "TRACE is forbidden on secret-injected requests".to_string(),
                );
                self.emit_audit(
                    manifest,
                    "egress",
                    "deny",
                    Some(&initial_host),
                    primary_secret_name,
                    Some(&err.to_string()),
                );
                return Err(err);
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

        let result = tokio::time::timeout(
            timeout,
            self.execute_redirect_loop(
                manifest,
                &mut current_url,
                &mut current_method,
                &mut resolved_headers,
                &mut current_body,
                &injected_header_names,
            ),
        )
        .await;

        let secret_slices: Vec<&[u8]> = injected_secrets.iter().map(|s| s.as_bytes()).collect();

        match result {
            Err(_) => {
                let err = VaultError::Timeout {
                    timeout_ms: timeout.as_millis() as u64,
                };
                self.emit_audit(
                    manifest,
                    "egress",
                    "deny",
                    Some(&initial_host),
                    primary_secret_name,
                    Some(&err.to_string()),
                );
                Err(err)
            }
            Ok(Err(err)) => {
                let redacted = redact_error(err, &secret_slices);
                self.emit_audit(
                    manifest,
                    "egress",
                    "deny",
                    Some(&initial_host),
                    primary_secret_name,
                    Some(&redacted.to_string()),
                );
                Err(redacted)
            }
            Ok(Ok(mut response)) => {
                // Fail closed if upstream returned a non-identity Content-Encoding on a
                // secret-injected request (blocks compressed-body redaction bypass).
                if has_injected_secrets {
                    if let Err(err) = validate_identity_content_encoding(&response.headers) {
                        self.emit_audit(
                            manifest,
                            "egress",
                            "deny",
                            Some(&initial_host),
                            primary_secret_name,
                            Some(&err.to_string()),
                        );
                        return Err(err);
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
                Ok(response)
            }
        }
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
        if let Err(err) = manifest.validate() {
            let verr = VaultError::from(err);
            self.emit_audit(
                manifest,
                "hmac_sha256",
                "deny",
                Some(target_host),
                None,
                Some(&verr.to_string()),
            );
            return Err(verr);
        }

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
        manifest: &AdapterManifest,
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
        manifest: &AdapterManifest,
        current_url: &mut Url,
        current_method: &mut Method,
        headers: &mut Vec<(String, String)>,
        body: &mut Vec<u8>,
        injected_header_names: &HashSet<String>,
    ) -> Result<EgressResponse, VaultError> {
        for redirect_hop in 0..=self.config.max_redirects {
            let host = extract_host(current_url)?;
            let port = current_url.port_or_known_default().ok_or_else(|| {
                VaultError::InvalidUrl {
                    url: current_url.to_string(),
                    reason: "missing port for scheme".to_string(),
                }
            })?;

            if !manifest_allows_host(&manifest.sandbox, &host) {
                return Err(VaultError::ManifestHostDenied { host });
            }

            // Resolve DNS ONCE and validate EVERY returned IP before connecting (DNS-rebinding defense).
            let addrs = self.resolver.resolve(&host, port).await?;
            for addr in &addrs {
                validate_resolved_ip(&manifest.sandbox, &host, addr.ip())?;
            }
            let pinned_addr = addrs[0];

            // Send single HTTP/1.1 request directly to the pinned SocketAddr.
            let resp = self
                .send_single_request(current_url, pinned_addr, current_method, headers, body)
                .await?;

            // Handle redirects manually with cross-host credential stripping.
            let status =
                StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            if is_redirect_status(status) {
                if let Some(location) = find_header_value(&resp.headers, LOCATION.as_str()) {
                    if redirect_hop >= self.config.max_redirects {
                        return Err(VaultError::TooManyRedirects {
                            max_redirects: self.config.max_redirects,
                        });
                    }

                    let next_url =
                        current_url.join(location).map_err(|e| VaultError::InvalidUrl {
                            url: location.to_string(),
                            reason: format!("invalid redirect Location: {e}"),
                        })?;
                    validate_http_scheme(&next_url)?;

                    let prev_host = extract_host(current_url)?;
                    let prev_port = current_url.port_or_known_default();
                    let prev_scheme = current_url.scheme().to_ascii_lowercase();

                    let next_host = extract_host(&next_url)?;
                    let next_port = next_url.port_or_known_default();
                    let next_scheme = next_url.scheme().to_ascii_lowercase();

                    let cross_host = !prev_host.eq_ignore_ascii_case(&next_host);
                    let scheme_downgrade = prev_scheme == "https" && next_scheme == "http";
                    let cross_origin =
                        cross_host || prev_port != next_port || prev_scheme != next_scheme;

                    if cross_host || scheme_downgrade || cross_origin {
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
                        body.clear();
                    }

                    *current_url = next_url;
                    continue;
                }
            }

            return Ok(resp);
        }

        Err(VaultError::TooManyRedirects {
            max_redirects: self.config.max_redirects,
        })
    }

    async fn send_single_request(
        &self,
        url: &Url,
        pinned_addr: SocketAddr,
        method: &Method,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<EgressResponse, VaultError> {
        let host = extract_host(url)?;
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
        let tcp = TcpStream::connect(pinned_addr)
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
                    });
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

fn validate_identity_content_encoding(headers: &[(String, String)]) -> Result<(), VaultError> {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-encoding") {
            for token in value.split(',') {
                let enc = token.trim().to_ascii_lowercase();
                if !enc.is_empty() && enc != "identity" {
                    return Err(VaultError::UnsupportedResponseEncoding { encoding: enc });
                }
            }
        }
    }
    Ok(())
}

async fn send_http1<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, VaultError>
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
        .map_err(|e| VaultError::HttpTransport(format!("HTTP request failed: {e}")))
}

fn parse_http_url(raw: &str) -> Result<Url, VaultError> {
    let url = Url::parse(raw).map_err(|e| VaultError::InvalidUrl {
        url: raw.to_string(),
        reason: e.to_string(),
    })?;
    validate_http_scheme(&url)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(VaultError::InvalidUrl {
            url: raw.to_string(),
            reason: "embedded URL credentials are forbidden; use secret:// headers".to_string(),
        });
    }
    Ok(url)
}

fn validate_http_scheme(url: &Url) -> Result<(), VaultError> {
    match url.scheme() {
        "http" | "https" => Ok(()),
        other => Err(VaultError::InvalidUrl {
            url: url.to_string(),
            reason: format!("unsupported scheme '{other}' (only http/https permitted)"),
        }),
    }
}

fn extract_host(url: &Url) -> Result<String, VaultError> {
    let host = url.host_str().ok_or_else(|| VaultError::InvalidUrl {
        url: url.to_string(),
        reason: "URL is missing a host".to_string(),
    })?;
    Ok(host.trim_matches(|c| c == '[' || c == ']').to_string())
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

fn redact_error(err: VaultError, secrets: &[&[u8]]) -> VaultError {
    if secrets.is_empty() {
        return err;
    }
    match err {
        VaultError::HttpTransport(msg) => VaultError::HttpTransport(redact_str(&msg, secrets)),
        VaultError::TlsError(msg) => VaultError::TlsError(redact_str(&msg, secrets)),
        VaultError::InvalidHeader { name, reason } => VaultError::InvalidHeader {
            name,
            reason: redact_str(&reason, secrets),
        },
        VaultError::InvalidUrl { url, reason } => VaultError::InvalidUrl {
            url: redact_str(&url, secrets),
            reason: redact_str(&reason, secrets),
        },
        other => other,
    }
}
