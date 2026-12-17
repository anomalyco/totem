//! Reusable hardened HTTP JSON REST & SSE (`text/event-stream`) helper for Wrath Adapters.
//!
//! Security defaults built in:
//! - `redirect::Policy::none()` (never auto-follows redirects, preventing redirect SSRF/token leaks)
//! - Strict egress validation against [`wrath_core::EgressRule`] plus explicit cloud metadata
//!   blocking (`169.254.169.254`, `169.254.170.2`, `169.254.170.23`, `168.63.129.16`,
//!   `100.100.100.200`, `192.0.0.192`, `fd00:ec2::254`, `metadata.google.internal`)
//!   unless explicitly opted in
//! - Configurable connect/request timeouts and streaming response body byte caps
//! - Safe transport error formatting via `reqwest::Error::without_url()` so query tokens never leak
//! - Optional custom CA PEM or strict local-bridge CA pinning (e.g. local hardware bridges)
//! - Incremental byte-buffered UTF-8 SSE decoder with exponential backoff reconnect
//! - `clock.tick@1` polling helper so push (SSE) and pull (polling) emit identical Wrath Events.

use std::future::Future;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT};
use reqwest::{Certificate, Method};
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde::Serialize;
use tokio::sync::watch;
use wrath_core::{EgressRule, Event};
use url::Url;

use crate::app::AdapterRuntime;
use crate::error::{SdkError, SdkResult};
use crate::schemas::ClockTick;

/// Default TCP/TLS connect timeout (5 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default total HTTP request timeout for REST calls (15 seconds).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default maximum response body size (2 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum SSE single-line length (256 KiB).
pub const DEFAULT_MAX_SSE_LINE_BYTES: usize = 256 * 1024;
/// Default maximum SSE event payload length (2 MiB).
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 2 * 1024 * 1024;

/// Outbound HTTP egress policy enforced before every REST and SSE connection.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub rule: EgressRule,
    /// Blocks cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`,
    /// `100.100.100.200`, `metadata.google.internal`) unless explicitly allowed.
    pub allow_cloud_metadata: bool,
}

impl EgressPolicy {
    /// Creates an egress policy from a manifest [`EgressRule`] with cloud metadata blocked.
    pub fn from_rule(rule: EgressRule) -> Self {
        Self {
            rule,
            allow_cloud_metadata: false,
        }
    }

    /// Denies all outbound HTTP traffic.
    pub fn deny_all() -> Self {
        Self::from_rule(EgressRule::None)
    }

    /// Permits only strictly private/local CIDRs (with cloud metadata blocked by default).
    pub fn local_only<I, S>(cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::from_rule(EgressRule::LocalOnly {
            cidrs: cidrs.into_iter().map(Into::into).collect(),
        })
    }

    /// Permits only public internet hosts matching `hosts` (blocking all private/local/metadata IPs).
    pub fn hosts<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::from_rule(EgressRule::HostPattern {
            hosts: hosts.into_iter().map(Into::into).collect(),
        })
    }

    /// Explicitly permits or blocks cloud metadata addresses (`169.254.169.254`, etc.).
    pub fn with_allow_cloud_metadata(mut self, allow: bool) -> Self {
        self.allow_cloud_metadata = allow;
        self
    }

    /// Validates only the hostname before DNS resolution (blocking `EgressRule::None`,
    /// cloud-metadata hostnames, and non-matching `HostPattern` rules without touching
    /// the resolver). Callers MUST still invoke [`Self::check_host_and_ips`] with the
    /// resolved IP addresses before connecting.
    pub fn check_host_only(&self, host: &str) -> SdkResult<()> {
        let normalized_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
        if !self.allow_cloud_metadata && is_cloud_metadata_host(&normalized_host) {
            return Err(SdkError::EgressDenied(format!(
                "cloud metadata host '{normalized_host}' is blocked"
            )));
        }
        match &self.rule {
            EgressRule::None => Err(SdkError::EgressDenied(
                "egress policy is EgressRule::None".to_string(),
            )),
            EgressRule::LocalOnly { .. } => Ok(()),
            EgressRule::HostPattern { hosts } => {
                if !hosts
                    .iter()
                    .any(|pat| host_pattern_matches(pat, &normalized_host))
                {
                    return Err(SdkError::EgressDenied(format!(
                        "host '{normalized_host}' does not match allowed HostPattern list"
                    )));
                }
                Ok(())
            }
        }
    }

    /// Validates a host and its resolved IP addresses synchronously.
    pub fn check_host_and_ips(&self, host: &str, ips: &[IpAddr]) -> SdkResult<()> {
        // M12: an empty resolution must fail closed, never silently pass validation.
        if ips.is_empty() {
            return Err(SdkError::EgressDenied(format!(
                "host '{host}' resolved to no IP addresses; refusing to connect"
            )));
        }
        let normalized_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
        if !self.allow_cloud_metadata && is_cloud_metadata_host(&normalized_host) {
            return Err(SdkError::EgressDenied(format!(
                "cloud metadata host '{normalized_host}' is blocked"
            )));
        }

        match &self.rule {
            EgressRule::None => {
                return Err(SdkError::EgressDenied(
                    "egress policy is EgressRule::None".to_string(),
                ));
            }
            EgressRule::LocalOnly { cidrs } => {
                for &raw_ip in ips {
                    let ip = canonical_ip(raw_ip);
                    if !self.allow_cloud_metadata && is_cloud_metadata_ip(ip) {
                        return Err(SdkError::EgressDenied(format!(
                            "SSRF blocked: cloud metadata IP {ip} is forbidden"
                        )));
                    }
                    if !cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr)) {
                        return Err(SdkError::EgressDenied(format!(
                            "resolved IP {ip} is outside allowed LocalOnly CIDRs"
                        )));
                    }
                }
            }
            EgressRule::HostPattern { hosts } => {
                if !hosts
                    .iter()
                    .any(|pat| host_pattern_matches(pat, &normalized_host))
                {
                    return Err(SdkError::EgressDenied(format!(
                        "host '{normalized_host}' does not match allowed HostPattern list"
                    )));
                }
                for &raw_ip in ips {
                    let ip = canonical_ip(raw_ip);
                    if !self.allow_cloud_metadata && is_cloud_metadata_ip(ip) {
                        return Err(SdkError::EgressDenied(format!(
                            "SSRF blocked: cloud metadata IP {ip} is forbidden"
                        )));
                    }
                    if is_non_public_ip(ip) {
                        return Err(SdkError::EgressDenied(format!(
                            "SSRF blocked: host '{normalized_host}' resolved to non-public IP {ip}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Parses `raw_url`, checks scheme and host, resolves DNS, and validates every IP.
    pub async fn validate_url(&self, raw_url: &str) -> SdkResult<Url> {
        let url = Url::parse(raw_url).map_err(|e| SdkError::InvalidUrl(e.to_string()))?;
        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(SdkError::InvalidUrl(format!(
                    "unsupported URL scheme '{other}': only http and https are allowed"
                )));
            }
        }

        let host = url
            .host_str()
            .ok_or_else(|| SdkError::InvalidUrl("URL is missing host".to_string()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| SdkError::InvalidUrl("URL is missing port".to_string()))?;

        let addrs = resolve_host_addrs(host, port).await?;
        let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
        self.check_host_and_ips(host, &ips)?;
        Ok(url)
    }
}

/// Custom `reqwest` DNS resolver that enforces [`EgressPolicy`] at connection time
/// to defeat DNS rebinding.
struct EgressValidatingResolver {
    policy: Arc<EgressPolicy>,
}

impl Resolve for EgressValidatingResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = Arc::clone(&self.policy);
        let host = name.as_str().to_string();
        Box::pin(async move {
            let resolved = resolve_host_addrs(&host, 0)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let ips: Vec<IpAddr> = resolved.iter().map(SocketAddr::ip).collect();
            policy
                .check_host_and_ips(&host, &ips)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Builder configuration for [`HttpClient`].
#[derive(Clone)]
pub struct HttpClientConfig {
    pub egress: EgressPolicy,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    pub default_headers: HeaderMap,
    pub extra_root_certs_pem: Vec<Vec<u8>>,
    /// When `true`, disables public WebPKI root CAs and trusts ONLY `extra_root_certs_pem`
    /// (for strictly pinning a local bridge CA certificate).
    pub pin_only_custom_roots: bool,
}

impl std::fmt::Debug for HttpClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Header *values* are credentials (bridge keys, API tokens) and must never be printed.
        f.debug_struct("HttpClientConfig")
            .field("egress", &self.egress)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("default_header_count", &self.default_headers.len())
            .field("extra_root_cert_count", &self.extra_root_certs_pem.len())
            .field("pin_only_custom_roots", &self.pin_only_custom_roots)
            .finish()
    }
}

impl HttpClientConfig {
    /// Creates a hardened config for the given [`EgressPolicy`].
    pub fn new(egress: EgressPolicy) -> Self {
        Self {
            egress,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_headers: HeaderMap::new(),
            extra_root_certs_pem: Vec::new(),
            pin_only_custom_roots: false,
        }
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.max(1);
        self
    }

    /// Adds a default HTTP header sent on every request (e.g. a local bridge application key).
    pub fn default_header(mut self, name: &str, value: &str) -> SdkResult<Self> {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| SdkError::Protocol(format!("invalid header name: {e}")))?;
        let mut header_val = HeaderValue::from_str(value)
            .map_err(|e| SdkError::Protocol(format!("invalid header value: {e}")))?;
        // Credentials must never be printed by `Debug`/`log`/`tracing` instrumentation.
        header_val.set_sensitive(true);
        self.default_headers.insert(header_name, header_val);
        Ok(self)
    }

    /// Adds an additional trusted CA certificate in PEM format.
    pub fn add_root_cert_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.extra_root_certs_pem.push(pem.into());
        self
    }

    /// Pins TLS trust strictly to the supplied local bridge CA PEM certificate(s),
    /// disabling public built-in root CAs.
    ///
    /// The bundle is validated immediately so malformed or non-certificate PEMs are rejected
    /// at configuration time instead of surfacing as an opaque handshake failure later.
    pub fn pin_local_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> SdkResult<Self> {
        let pem = pem.into();
        validate_ca_pem_bundle(&pem)?;
        self.extra_root_certs_pem.push(pem);
        self.pin_only_custom_roots = true;
        Ok(self)
    }
}

const PEM_BEGIN_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END_CERTIFICATE: &str = "-----END CERTIFICATE-----";

/// Strictly validates a PEM certificate bundle and returns ready-to-use `reqwest` roots.
///
/// Rejects empty or non-UTF8 input, PEM without `BEGIN`/`END CERTIFICATE` armour, bundles whose
/// DER payloads fail to parse, and certificates that are not structurally valid X.509 roots.
pub fn validate_ca_pem_bundle(pem: &[u8]) -> SdkResult<Vec<Certificate>> {
    if pem.is_empty() {
        return Err(SdkError::Tls(
            "CA PEM bundle is empty; refusing to trust zero certificates".to_string(),
        ));
    }
    let text = std::str::from_utf8(pem)
        .map_err(|e| SdkError::Tls(format!("CA PEM bundle is not valid UTF-8 text: {e}")))?;
    if !text.contains(PEM_BEGIN_CERTIFICATE) || !text.contains(PEM_END_CERTIFICATE) {
        return Err(SdkError::Tls(
            "CA PEM bundle is missing '-----BEGIN CERTIFICATE-----' / \
             '-----END CERTIFICATE-----' markers"
                .to_string(),
        ));
    }

    let mut cursor = Cursor::new(pem);
    // M11: a CA bundle must contain ONLY certificates. Private keys or other PEM blocks are
    // rejected outright rather than silently ignored (and never end up trusted by accident).
    let mut ders: Vec<CertificateDer<'static>> = Vec::new();
    for item in rustls_pemfile::read_all(&mut cursor) {
        match item.map_err(|e| SdkError::Tls(format!("failed to parse CA PEM bundle: {e}")))? {
            rustls_pemfile::Item::X509Certificate(der) => ders.push(der),
            rustls_pemfile::Item::Pkcs1Key(_)
            | rustls_pemfile::Item::Pkcs8Key(_)
            | rustls_pemfile::Item::Sec1Key(_) => {
                return Err(SdkError::Tls(
                    "CA PEM bundle contains a private key; only certificates are allowed"
                        .to_string(),
                ));
            }
            _ => {
                return Err(SdkError::Tls(
                    "CA PEM bundle contains a non-certificate PEM block".to_string(),
                ));
            }
        }
    }
    if ders.is_empty() {
        return Err(SdkError::Tls(
            "CA PEM bundle contained zero certificates".to_string(),
        ));
    }

    let mut certs = Vec::with_capacity(ders.len());
    for der in &ders {
        RootCertStore::empty()
            .add(der.clone())
            .map_err(|e| SdkError::Tls(format!("CA certificate is not a valid X.509 cert: {e}")))?;
        let cert = Certificate::from_der(der.as_ref())
            .map_err(|e| SdkError::Tls(format!("failed to build TLS root certificate: {e}")))?;
        certs.push(cert);
    }
    Ok(certs)
}

/// Hardened reusable HTTP JSON REST & SSE client for Wrath Adapters.
#[derive(Clone)]
pub struct HttpClient {
    rest: reqwest::Client,
    stream: reqwest::Client,
    policy: Arc<EgressPolicy>,
    max_response_bytes: usize,
}

impl HttpClient {
    /// Builds a hardened [`HttpClient`] from [`HttpClientConfig`].
    pub fn new(config: HttpClientConfig) -> SdkResult<Self> {
        let policy = Arc::new(config.egress.clone());
        let rest = build_reqwest_client(&config, Arc::clone(&policy), Some(config.request_timeout))?;
        // Streaming SSE client omits total request timeout so long-lived streams stay open.
        let stream = build_reqwest_client(&config, Arc::clone(&policy), None)?;
        Ok(Self {
            rest,
            stream,
            policy,
            max_response_bytes: config.max_response_bytes.max(1),
        })
    }

    /// Returns the active [`EgressPolicy`].
    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Sends an HTTP `GET` request and deserializes the capped JSON response body.
    pub async fn get_json<T: DeserializeOwned>(&self, url: &str) -> SdkResult<T> {
        self.request_json::<(), T>(Method::GET, url, None, None)
            .await
    }

    /// Sends an HTTP `GET` request and returns the capped response body as it came, for a
    /// caller that tells a device answering with something else apart from one not answering.
    pub async fn get_bytes(&self, url: &str) -> SdkResult<Vec<u8>> {
        self.request_bytes::<()>(Method::GET, url, None, None).await
    }

    /// Sends an HTTP `POST` request with a JSON body and deserializes the JSON response.
    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> SdkResult<T> {
        self.request_json(Method::POST, url, Some(body), None).await
    }

    /// Sends an HTTP `PUT` request with a JSON body and deserializes the JSON response.
    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> SdkResult<T> {
        self.request_json(Method::PUT, url, Some(body), None).await
    }

    /// Sends an HTTP `DELETE` request and deserializes the JSON response.
    pub async fn delete_json<T: DeserializeOwned>(&self, url: &str) -> SdkResult<T> {
        self.request_json::<(), T>(Method::DELETE, url, None, None)
            .await
    }

    /// Sends an HTTP request with optional JSON body and extra headers, returning raw capped bytes.
    pub async fn request_bytes<B: Serialize>(
        &self,
        method: Method,
        url: &str,
        body: Option<&B>,
        headers: Option<&HeaderMap>,
    ) -> SdkResult<Vec<u8>> {
        let validated = self.policy.validate_url(url).await?;
        let mut req = self.rest.request(method, validated);
        if let Some(extra) = headers {
            req = req.headers(extra.clone());
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let response = req
            .send()
            .await
            .map_err(|err| format_reqwest_error("http request failed", err))?;

        let status = response.status();
        let bytes = read_capped_body(response, self.max_response_bytes).await?;

        // A partial response cannot stand in for the requested full document.
        if !status.is_success()
            || (status.as_u16() == 206 && !headers.is_some_and(|h| h.contains_key("range")))
        {
            let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_string();
            return Err(SdkError::HttpStatus {
                status: status.as_u16(),
                detail: preview,
            });
        }
        Ok(bytes)
    }

    /// Sends an HTTP request and deserializes the capped JSON response body.
    pub async fn request_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<&B>,
        headers: Option<&HeaderMap>,
    ) -> SdkResult<T> {
        let bytes = self.request_bytes(method, url, body, headers).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Connects to a Server-Sent Events (`text/event-stream`) endpoint and streams decoded
    /// [`SseEvent`]s into `on_event`, automatically reconnecting with exponential backoff
    /// until `shutdown` fires.
    pub async fn stream_sse<F, Fut>(
        &self,
        url: &str,
        config: SseConfig,
        mut shutdown: watch::Receiver<bool>,
        mut on_event: F,
    ) -> SdkResult<()>
    where
        F: FnMut(SseEvent) -> Fut + Send,
        Fut: Future<Output = SdkResult<()>> + Send,
    {
        let mut backoff = config.initial_backoff;
        let mut last_event_id: Option<String> = None;
        let report = |outcome: Result<(), String>| {
            if let Some(report) = config.connection_report.as_ref() {
                report(outcome);
            }
        };

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }

            let validated = match self.policy.validate_url(url).await {
                Ok(u) => u,
                Err(err @ SdkError::EgressDenied(_)) | Err(err @ SdkError::InvalidUrl(_)) => {
                    return Err(err);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "SSE target validation failed; retrying with backoff");
                    report(Err(err.to_string()));
                    if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                        return Ok(());
                    }
                    backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
                    continue;
                }
            };

            let mut req = self
                .stream
                .get(validated)
                .header(ACCEPT, "text/event-stream");
            if !config.headers.is_empty() {
                req = req.headers(config.headers.clone());
            }
            if let Some(ref id) = last_event_id {
                if let Ok(val) = HeaderValue::from_str(id) {
                    req = req.header("Last-Event-ID", val);
                }
            }

            let send_fut = req.send();
            let response = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                res = send_fut => {
                    match res {
                        Ok(resp) if resp.status().is_success() => {
                            backoff = config.initial_backoff;
                            report(Ok(()));
                            resp
                        }
                        Ok(resp) => {
                            tracing::warn!(status = resp.status().as_u16(), "SSE endpoint returned non-success status; reconnecting");
                            report(Err(format!("the device answered with HTTP status {}", resp.status().as_u16())));
                            if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                                return Ok(());
                            }
                            backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
                            continue;
                        }
                        Err(err) => {
                            let safe = format_reqwest_error("SSE connect failed", err);
                            tracing::warn!(error = %safe, "SSE connect error; reconnecting");
                            report(Err(safe.to_string()));
                            if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                                return Ok(());
                            }
                            backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
                            continue;
                        }
                    }
                }
            };

            let mut decoder = SseDecoder::new(config.max_line_bytes, config.max_event_bytes);
            let mut body_stream = response.bytes_stream();

            // M14: the labelled loop lets a decode error break out of the WHOLE stream read and
            // reconnect, instead of only escaping the inner `for` over the current chunk.
            'stream: loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                    maybe_chunk = body_stream.next() => {
                        match maybe_chunk {
                            Some(Ok(chunk)) => {
                                for item in decoder.push_bytes(&chunk) {
                                    match item {
                                        Ok(ev) => {
                                            if let Some(ref id) = ev.id {
                                                last_event_id = Some(id.clone());
                                            }
                                            if let Some(retry_ms) = ev.retry_ms {
                                                let hint = Duration::from_millis(retry_ms.max(50));
                                                backoff = hint.min(config.max_backoff);
                                            }
                                            on_event(ev).await?;
                                        }
                                        Err(parse_err) => {
                                            tracing::warn!(error = %parse_err, "SSE decode error; reconnecting");
                                            break 'stream;
                                        }
                                    }
                                }
                            }
                            Some(Err(err)) => {
                                let safe = format_reqwest_error("SSE stream read error", err);
                                tracing::warn!(error = %safe, "SSE stream interrupted; reconnecting");
                                report(Err(safe.to_string()));
                                break 'stream;
                            }
                            None => {
                                for ev in decoder.finish().into_iter().flatten() {
                                    if let Some(ref id) = ev.id {
                                        last_event_id = Some(id.clone());
                                    }
                                    on_event(ev).await?;
                                }
                                report(Err("the device closed the connection".to_string()));
                                break 'stream;
                            }
                        }
                    }
                }
            }

            if wait_backoff_or_shutdown(&mut shutdown, backoff).await {
                return Ok(());
            }
            backoff = next_backoff(backoff, config.max_backoff, config.backoff_multiplier);
        }
    }
}

fn build_reqwest_client(
    config: &HttpClientConfig,
    policy: Arc<EgressPolicy>,
    request_timeout: Option<Duration>,
) -> SdkResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.connect_timeout)
        // H5: an ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` would route the connection through
        // a proxy that resolves DNS itself, silently bypassing `EgressValidatingResolver`.
        .no_proxy()
        .dns_resolver(Arc::new(EgressValidatingResolver { policy }));

    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }
    if !config.default_headers.is_empty() {
        builder = builder.default_headers(config.default_headers.clone());
    }
    if config.pin_only_custom_roots {
        if config.extra_root_certs_pem.is_empty() {
            return Err(SdkError::Tls(
                "pin_only_custom_roots requires at least one custom root certificate".to_string(),
            ));
        }
        let mut roots = RootCertStore::empty();
        let mut pinned_ders: Vec<CertificateDer<'static>> = Vec::new();
        for pem in &config.extra_root_certs_pem {
            let mut cursor = Cursor::new(pem.as_slice());
            let mut found = false;
            for item in rustls_pemfile::read_all(&mut cursor) {
                let item = item.map_err(|e| SdkError::Tls(format!("failed to parse CA PEM: {e}")))?;
                if let rustls_pemfile::Item::X509Certificate(der) = item {
                    found = true;
                    pinned_ders.push(der.clone());
                    roots
                        .add(der)
                        .map_err(|e| SdkError::Tls(format!("CA certificate is not a valid X.509 cert: {e}")))?;
                }
            }
            if !found {
                return Err(SdkError::Tls(
                    "CA PEM bundle contained zero certificates".to_string(),
                ));
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            crate::tls_pin::PinnedBridgeCertVerifier::new(roots, pinned_ders, Arc::clone(&provider))?;
        let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| SdkError::Tls(format!("TLS protocol version setup failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        builder = builder.use_preconfigured_tls(tls_config);
    } else {
        for pem in &config.extra_root_certs_pem {
            for cert in validate_ca_pem_bundle(pem)? {
                builder = builder.add_root_certificate(cert);
            }
        }
    }

    builder
        .build()
        .map_err(|err| format_reqwest_error("failed to construct HTTP client", err))
}

fn format_reqwest_error(context: &str, err: reqwest::Error) -> SdkError {
    // Preserve a certificate rejection without exposing the URL or the raw error chain.
    let mut cause = std::error::Error::source(&err);
    while let Some(source) = cause {
        if matches!(source.downcast_ref::<rustls::Error>(), Some(rustls::Error::InvalidCertificate(_))) {
            return SdkError::Tls("server certificate was rejected".into());
        }
        cause = match source.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            Some(inner) => Some(inner),
            None => source.source(),
        };
    }
    // Strip URLs so query strings / API keys never leak into errors or logs.
    let sanitized = err.without_url();
    if sanitized.is_timeout() {
        SdkError::Timeout(format!("{context}: {sanitized}"))
    } else {
        SdkError::HttpTransport(format!("{context}: {sanitized}"))
    }
}

async fn read_capped_body(mut response: reqwest::Response, max_bytes: usize) -> SdkResult<Vec<u8>> {
    let mut hinted_len = 0usize;
    if let Some(content_len) = response.content_length() {
        let len_usize = usize::try_from(content_len).unwrap_or(usize::MAX);
        if len_usize > max_bytes {
            return Err(SdkError::PayloadTooLarge {
                limit: max_bytes,
                actual: Some(len_usize),
            });
        }
        hinted_len = len_usize;
    }

    // Pre-size from the advertised (already cap-checked) length so the body does not go
    // through repeated doubling reallocations. The hint is additionally capped well below
    // `max_bytes` so a peer advertising a huge Content-Length and then stalling cannot make
    // every in-flight request reserve the full cap up front.
    const MAX_PREALLOC_BYTES: usize = 64 * 1024;
    let mut buf = Vec::with_capacity(hinted_len.min(MAX_PREALLOC_BYTES));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format_reqwest_error("failed reading response body", err))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(SdkError::PayloadTooLarge {
                limit: max_bytes,
                actual: Some(next_len),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Configuration for [`HttpClient::stream_sse`].
#[derive(Clone)]
pub struct SseConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub backoff_multiplier: u32,
    pub max_line_bytes: usize,
    pub max_event_bytes: usize,
    pub headers: HeaderMap,
    /// Told whether each connection attempt worked, so the adapter's health follows it.
    pub connection_report: Option<crate::health::ConnectionReport>,
}

impl Default for SseConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(30),
            backoff_multiplier: 2,
            max_line_bytes: DEFAULT_MAX_SSE_LINE_BYTES,
            max_event_bytes: DEFAULT_MAX_SSE_EVENT_BYTES,
            headers: HeaderMap::new(),
            connection_report: None,
        }
    }
}

impl SseConfig {
    /// Reports each connection outcome (see [`crate::health::ConnectionReport`]).
    pub fn with_connection_report(mut self, report: crate::health::ConnectionReport) -> Self {
        self.connection_report = Some(report);
        self
    }

    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    pub fn with_caps(mut self, max_line_bytes: usize, max_event_bytes: usize) -> Self {
        self.max_line_bytes = max_line_bytes.max(1);
        self.max_event_bytes = max_event_bytes.max(1);
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> SdkResult<Self> {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| SdkError::Protocol(format!("invalid header name: {e}")))?;
        let mut header_val = HeaderValue::from_str(value)
            .map_err(|e| SdkError::Protocol(format!("invalid header value: {e}")))?;
        // Credentials must never be printed by `Debug`/`log`/`tracing` instrumentation.
        header_val.set_sensitive(true);
        self.headers.insert(header_name, header_val);
        Ok(self)
    }
}

impl std::fmt::Debug for SseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseConfig")
            .field("initial_backoff", &self.initial_backoff)
            .field("max_backoff", &self.max_backoff)
            .field("backoff_multiplier", &self.backoff_multiplier)
            .field("max_line_bytes", &self.max_line_bytes)
            .field("max_event_bytes", &self.max_event_bytes)
            // Header values are credentials: only the count is ever printed.
            .field("header_count", &self.headers.len())
            .finish()
    }
}

/// A decoded Server-Sent Events frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
    pub retry_ms: Option<u64>,
}

impl SseEvent {
    /// Parses `self.data` as JSON into `T`.
    pub fn json<T: DeserializeOwned>(&self) -> SdkResult<T> {
        Ok(serde_json::from_str(&self.data)?)
    }
}

/// Incremental byte-buffered UTF-8 SSE (`text/event-stream`) parser.
///
/// Buffers raw bytes until `\n` so multi-byte UTF-8 characters split across TCP
/// chunks decode safely without corruption.
#[derive(Debug)]
pub struct SseDecoder {
    max_line_bytes: usize,
    max_event_bytes: usize,
    /// Reused across lines: taking it for decoding and dropping it would allocate and free
    /// one buffer per SSE line.
    line_buf: Vec<u8>,
    event_type: Option<String>,
    event_id: Option<String>,
    retry_ms: Option<u64>,
    /// Accumulated `data:` field values joined with `\n`, exactly as `Vec<String>::join("\n")`
    /// would produce, without one `String` allocation per data line.
    data: String,
    /// `data:` lines seen for the current event. A `data:` line with an empty value still
    /// produces an event, so emptiness of `data` cannot stand in for "no data line".
    has_data: bool,
    event_bytes: usize,
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SSE_LINE_BYTES, DEFAULT_MAX_SSE_EVENT_BYTES)
    }
}

impl SseDecoder {
    pub fn new(max_line_bytes: usize, max_event_bytes: usize) -> Self {
        Self {
            max_line_bytes: max_line_bytes.max(1),
            max_event_bytes: max_event_bytes.max(1),
            line_buf: Vec::new(),
            event_type: None,
            event_id: None,
            retry_ms: None,
            data: String::new(),
            has_data: false,
            event_bytes: 0,
        }
    }

    /// Feeds raw transport bytes and yields any completed [`SseEvent`]s or errors.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Vec<SdkResult<SseEvent>> {
        let mut out = Vec::new();
        let mut remaining = chunk;

        while !remaining.is_empty() {
            if let Some(pos) = remaining.iter().position(|&b| b == b'\n') {
                let seg = &remaining[..pos];
                remaining = &remaining[pos + 1..];

                let next_len = self.line_buf.len().saturating_add(seg.len());
                if next_len > self.max_line_bytes {
                    self.line_buf.clear();
                    self.reset_event();
                    out.push(Err(SdkError::PayloadTooLarge {
                        limit: self.max_line_bytes,
                        actual: Some(next_len),
                    }));
                    continue;
                }

                self.line_buf.extend_from_slice(seg);
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                // Decode from a temporarily owned buffer, then hand the allocation back so
                // the next line reuses it instead of allocating again.
                let raw_line = std::mem::take(&mut self.line_buf);
                let produced = self.process_raw_line(&raw_line);
                self.line_buf = raw_line;
                self.line_buf.clear();
                if let Some(ev) = produced {
                    out.push(ev);
                }
            } else {
                let next_len = self.line_buf.len().saturating_add(remaining.len());
                if next_len > self.max_line_bytes {
                    self.line_buf.clear();
                    self.reset_event();
                    out.push(Err(SdkError::PayloadTooLarge {
                        limit: self.max_line_bytes,
                        actual: Some(next_len),
                    }));
                    break;
                }
                self.line_buf.extend_from_slice(remaining);
                break;
            }
        }
        out
    }

    /// Flushes any trailing buffered frame on EOF.
    pub fn finish(&mut self) -> Vec<SdkResult<SseEvent>> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let raw_line = std::mem::take(&mut self.line_buf);
            let produced = self.process_raw_line(&raw_line);
            self.line_buf = raw_line;
            self.line_buf.clear();
            if let Some(ev) = produced {
                out.push(ev);
            }
        }
        if let Some(ev) = self.dispatch_event() {
            out.push(ev);
        }
        out
    }

    fn reset_event(&mut self) {
        self.event_type = None;
        self.event_id = None;
        self.retry_ms = None;
        self.data.clear();
        self.has_data = false;
        self.event_bytes = 0;
    }

    fn process_raw_line(&mut self, raw: &[u8]) -> Option<SdkResult<SseEvent>> {
        let line = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(err) => {
                self.reset_event();
                return Some(Err(SdkError::Protocol(format!(
                    "invalid UTF-8 in SSE stream: {err}"
                ))));
            }
        };
        if line.is_empty() {
            return self.dispatch_event();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = Some(raw_val.to_string()),
            "id" => {
                if !raw_val.contains('\0') {
                    self.event_id = Some(raw_val.to_string());
                }
            }
            "retry" => {
                if let Ok(ms) = raw_val.parse::<u64>() {
                    self.retry_ms = Some(ms);
                }
            }
            "data" => {
                let next_bytes = self.event_bytes.saturating_add(raw_val.len() + 1);
                if next_bytes > self.max_event_bytes {
                    self.reset_event();
                    return Some(Err(SdkError::PayloadTooLarge {
                        limit: self.max_event_bytes,
                        actual: Some(next_bytes),
                    }));
                }
                self.event_bytes = next_bytes;
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(raw_val);
                self.has_data = true;
            }
            _ => {}
        }
        None
    }

    fn dispatch_event(&mut self) -> Option<SdkResult<SseEvent>> {
        let event = self.event_type.take();
        let id = self.event_id.take();
        let retry_ms = self.retry_ms.take();
        let has_data = self.has_data;
        self.has_data = false;
        self.event_bytes = 0;
        if !has_data {
            return None;
        }
        let data = std::mem::take(&mut self.data);
        Some(Ok(SseEvent {
            event,
            id,
            data,
            retry_ms,
        }))
    }
}

/// Runs a `clock.tick@1`-driven polling loop for an adapter, so a poll looks like a push.
///
/// Subscribes as a passive observer to `clock.tick@1` events matching `clock_glob`
/// and invokes `on_tick(tick, event)` on each tick until shutdown.
pub async fn run_clock_poller<S, F, Fut>(
    rt: &AdapterRuntime<S>,
    clock_glob: impl AsRef<str>,
    mut on_tick: F,
) -> SdkResult<()>
where
    S: Send + Sync + 'static,
    F: FnMut(ClockTick, Event) -> Fut + Send,
    Fut: Future<Output = SdkResult<()>> + Send,
{
    let sub = rt.subscribe_clock_ticks(clock_glob)?;
    let mut shutdown = rt.shutdown();
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            maybe_delivery = sub.recv() => {
                let Some(delivery) = maybe_delivery else {
                    return Ok(());
                };
                // Deserialize straight from the borrowed payload (serde_json implements
                // `Deserializer` for `&Value`) so no tick clones the whole JSON payload.
                // The borrow ends with this statement, before `delivery.event` is moved.
                let parsed_tick = ClockTick::deserialize(&delivery.event.payload).ok();
                if let Some(tick) = parsed_tick {
                    if let Err(err) = on_tick(tick, delivery.event).await {
                        tracing::warn!(error = %err, "clock poller iteration failed");
                    }
                }
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }
    }
}

async fn wait_backoff_or_shutdown(shutdown: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(delay) => *shutdown.borrow(),
    }
}

fn next_backoff(current: Duration, max: Duration, multiplier: u32) -> Duration {
    current.saturating_mul(multiplier.max(1)).min(max)
}

async fn resolve_host_addrs(host: &str, port: u16) -> SdkResult<Vec<SocketAddr>> {
    let clean = host.trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((clean, port))
        .await
        .map_err(|e| SdkError::HttpTransport(format!("DNS lookup failed: {e}")))?
        .collect();
    if resolved.is_empty() {
        return Err(SdkError::HttpTransport(
            "DNS lookup returned no addresses".to_string(),
        ));
    }
    Ok(resolved)
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their canonical IPv4 form.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn is_cloud_metadata_host(host: &str) -> bool {
    matches!(
        host,
        "metadata.google.internal" | "metadata" | "instance-data" | "169.254.169.254"
    )
}

/// Returns `true` if `ip` is a known cloud instance metadata endpoint.
pub fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
                || v4 == Ipv4Addr::new(169, 254, 170, 23)
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                || v4 == Ipv4Addr::new(192, 0, 0, 192)
        }
        IpAddr::V6(v6) => v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    }
}

/// Returns `true` if `ip` is private, loopback, link-local, CGNAT, ULA, multicast, or unspecified.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        }
    }
}

fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    // `host` is already ASCII-lowercased by the caller, so comparing with `eq_ignore_ascii_case`
    // is exactly `pattern.to_ascii_lowercase() == host` without the allocation.
    if pattern == "*" || pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.eq_ignore_ascii_case(host) {
            return true;
        }
        // `host.ends_with(".{suffix}")` on bytes: byte indexing keeps this panic-free for
        // non-ASCII hosts and allocation-free.
        let host_bytes = host.as_bytes();
        let suffix_bytes = suffix.as_bytes();
        if host_bytes.len() > suffix_bytes.len() {
            let split = host_bytes.len() - suffix_bytes.len();
            if host_bytes[split - 1] == b'.'
                && host_bytes[split..].eq_ignore_ascii_case(suffix_bytes)
            {
                return true;
            }
        }
    }
    false
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    match (canonical_ip(ip), canonical_ip(net_ip)) {
        (IpAddr::V4(a), IpAddr::V4(net)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(net)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}
