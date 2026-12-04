//! Reusable TCP / TLS newline-delimited JSON protocol helper for Totem Adapters.
//!
//! Designed for JSON-over-TCP/TLS protocols (such as Lutron LEAP, JSON-RPC bridges,
//! and local hardware controllers) with:
//! - Pluggable [`AsyncStream`] and [`StreamConnector`] traits (plain TCP, `rustls` TLS/mTLS,
//!   and deterministic in-memory [`DuplexConnector`] for tests)
//! - Strictly capped newline-delimited JSON framing (protects against unbounded lines)
//! - Request-tag correlation supporting both top-level (`"tag"`, `"id"`) and nested
//!   dot-paths (`"Header.ClientTag"`)
//! - Optional periodic keepalive ping and exponential-backoff auto-reconnect.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Map, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;

use crate::error::{SdkError, SdkResult};
use crate::http::EgressPolicy;

/// Default maximum byte length of a single newline-delimited JSON frame (1 MiB).
pub const DEFAULT_MAX_JSON_LINE_BYTES: usize = 1024 * 1024;

/// Marker trait for bidirectional async byte streams usable by [`TcpJsonClient`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Pluggable connector establishing fresh streams on initial boot and reconnect.
#[async_trait]
pub trait StreamConnector: Send + Sync + 'static {
    type Stream: AsyncStream;

    async fn connect(&self) -> SdkResult<Self::Stream>;
}

/// Plain TCP [`StreamConnector`] with a configurable connect timeout.
///
/// Set [`TcpConnector::with_egress_policy`] to force every dial through a single
/// pre-validated DNS resolution (zero DNS-rebinding TOCTOU).
#[derive(Debug, Clone)]
pub struct TcpConnector {
    pub addr: String,
    pub connect_timeout: Duration,
    /// Optional egress policy validated *after* one resolution and *before* dialling.
    pub egress: Option<EgressPolicy>,
}

impl TcpConnector {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            connect_timeout: Duration::from_secs(5),
            egress: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Validates `addr` against `policy` before every connect (dialling only the
    /// already-validated addresses, so a second DNS answer can never swap the target).
    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress = Some(policy);
        self
    }
}

#[async_trait]
impl StreamConnector for TcpConnector {
    type Stream = TcpStream;

    async fn connect(&self) -> SdkResult<Self::Stream> {
        connect_tcp_validated(&self.addr, self.connect_timeout, self.egress.as_ref()).await
    }
}

/// Connects to `addr` honouring an optional [`EgressPolicy`].
///
/// With a policy the address is split into `(host, port)`, resolved **once**, every resolved
/// [`IpAddr`] is validated, and the validated [`SocketAddr`] slice is dialled directly. That
/// removes the classic resolve-then-connect DNS-rebinding time-of-check/time-of-use window.
async fn connect_tcp_validated(
    addr: &str,
    timeout: Duration,
    egress: Option<&EgressPolicy>,
) -> SdkResult<TcpStream> {
    let Some(policy) = egress else {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| SdkError::Timeout(format!("TCP connect to '{addr}' timed out")))?
            .map_err(SdkError::Io)?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    };

    let (host, port) = split_host_port(addr)?;
    let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host((host.as_str(), port)))
        .await
        .map_err(|_| SdkError::Timeout(format!("DNS lookup for '{host}' timed out")))?
        .map_err(|e| SdkError::HttpTransport(format!("DNS lookup for '{host}' failed: {e}")))?;
    let addrs: Vec<SocketAddr> = resolved.collect();
    if addrs.is_empty() {
        return Err(SdkError::HttpTransport(format!(
            "DNS lookup for '{host}' returned no addresses"
        )));
    }
    let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
    policy.check_host_and_ips(&host, &ips)?;

    let stream = tokio::time::timeout(timeout, TcpStream::connect(&addrs[..]))
        .await
        .map_err(|_| SdkError::Timeout(format!("TCP connect to '{addr}' timed out")))?
        .map_err(SdkError::Io)?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Splits `host:port`, `[v6]:port` or `4-octet-ip:port` into a host string and port.
fn split_host_port(addr: &str) -> SdkResult<(String, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| {
            SdkError::InvalidUrl(format!("malformed bracketed IPv6 address '{addr}'"))
        })?;
        let port = tail.strip_prefix(':').ok_or_else(|| {
            SdkError::InvalidUrl(format!("address '{addr}' is missing a port"))
        })?;
        let port = port
            .parse::<u16>()
            .map_err(|_| SdkError::InvalidUrl(format!("invalid port in '{addr}'")))?;
        return Ok((host.to_string(), port));
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| SdkError::InvalidUrl(format!("address '{addr}' is missing a port")))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| SdkError::InvalidUrl(format!("invalid port in '{addr}'")))?;
    if host.is_empty() {
        return Err(SdkError::InvalidUrl(format!(
            "address '{addr}' is missing a host"
        )));
    }
    Ok((host.to_string(), port))
}

/// Configuration for [`TlsConnector`] supporting custom CA PEMs and optional mTLS client certs.
#[derive(Clone)]
pub struct TlsConnectorConfig {
    pub addr: String,
    pub server_name: String,
    pub connect_timeout: Duration,
    pub extra_ca_pems: Vec<Vec<u8>>,
    pub use_webpki_roots: bool,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
    /// Optional egress policy validated *after* one resolution and *before* dialling.
    pub egress: Option<EgressPolicy>,
}

impl fmt::Debug for TlsConnectorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print private keys or client certificates: configs end up in logs and traces.
        f.debug_struct("TlsConnectorConfig")
            .field("addr", &self.addr)
            .field("server_name", &self.server_name)
            .field("connect_timeout", &self.connect_timeout)
            .field("extra_ca_pems", &self.extra_ca_pems.len())
            .field("use_webpki_roots", &self.use_webpki_roots)
            .field("client_cert_pem_set", &self.client_cert_pem.is_some())
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("egress", &self.egress)
            .finish()
    }
}

impl TlsConnectorConfig {
    pub fn new(addr: impl Into<String>, server_name: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            server_name: server_name.into(),
            connect_timeout: Duration::from_secs(5),
            extra_ca_pems: Vec::new(),
            use_webpki_roots: true,
            client_cert_pem: None,
            client_key_pem: None,
            egress: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Validates `addr` against `policy` before every connect.
    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress = Some(policy);
        self
    }

    pub fn add_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.extra_ca_pems.push(pem.into());
        self
    }

    pub fn pin_only_custom_ca(mut self, ca_pem: impl Into<Vec<u8>>) -> Self {
        self.extra_ca_pems.push(ca_pem.into());
        self.use_webpki_roots = false;
        self
    }

    /// Configures mutual TLS (client certificate chain + private key in PEM format).
    pub fn with_client_auth_pem(
        mut self,
        cert_pem: impl Into<Vec<u8>>,
        key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        self.client_cert_pem = Some(cert_pem.into());
        self.client_key_pem = Some(key_pem.into());
        self
    }
}

/// `rustls`-backed TLS / mTLS [`StreamConnector`] pinned explicitly to the `ring` crypto provider.
#[derive(Clone)]
pub struct TlsConnector {
    addr: String,
    server_name: ServerName<'static>,
    connect_timeout: Duration,
    connector: tokio_rustls::TlsConnector,
    egress: Option<EgressPolicy>,
}

impl TlsConnector {
    pub fn new(config: TlsConnectorConfig) -> SdkResult<Self> {
        let mut roots = RootCertStore::empty();
        let mut pinned_ders: Vec<CertificateDer<'static>> = Vec::new();
        if config.use_webpki_roots {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for pem in &config.extra_ca_pems {
            let mut cursor = Cursor::new(pem.as_slice());
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| SdkError::Tls(format!("failed to parse CA PEM: {e}")))?;
            if certs.is_empty() {
                return Err(SdkError::Tls(
                    "CA PEM bundle contained zero certificates".to_string(),
                ));
            }
            for cert in certs {
                pinned_ders.push(cert.clone());
                roots
                    .add(cert)
                    .map_err(|e| SdkError::Tls(format!("failed to add CA cert: {e}")))?;
            }
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let base_builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| SdkError::Tls(format!("TLS protocol version setup failed: {e}")))?;

        let builder = if !pinned_ders.is_empty() {
            let verifier =
                crate::tls_pin::PinnedBridgeCertVerifier::new(roots, pinned_ders, provider)?;
            base_builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        } else {
            base_builder.with_root_certificates(roots)
        };

        let tls_config = match (config.client_cert_pem, config.client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let mut cert_cursor = Cursor::new(cert_pem.as_slice());
                let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| SdkError::Tls(format!("invalid client cert PEM: {e}")))?;
                let mut key_cursor = Cursor::new(key_pem.as_slice());
                let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
                    .map_err(|e| SdkError::Tls(format!("invalid client key PEM: {e}")))?
                    .ok_or_else(|| SdkError::Tls("no private key found in PEM".to_string()))?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| SdkError::Tls(format!("client auth setup failed: {e}")))?
            }
            (None, None) => builder.with_no_client_auth(),
            _ => {
                return Err(SdkError::Tls(
                    "client_cert_pem and client_key_pem must both be provided for mTLS".to_string(),
                ));
            }
        };

        let server_name = ServerName::try_from(config.server_name)
            .map_err(|e| SdkError::Tls(format!("invalid TLS server name: {e}")))?;

        Ok(Self {
            addr: config.addr,
            server_name,
            connect_timeout: config.connect_timeout,
            connector: tokio_rustls::TlsConnector::from(Arc::new(tls_config)),
            egress: config.egress,
        })
    }
}

#[async_trait]
impl StreamConnector for TlsConnector {
    type Stream = TlsStream<TcpStream>;

    async fn connect(&self) -> SdkResult<Self::Stream> {
        let tcp = connect_tcp_validated(&self.addr, self.connect_timeout, self.egress.as_ref())
            .await?;
        let tls = tokio::time::timeout(
            self.connect_timeout,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| SdkError::Timeout("TLS handshake timed out".to_string()))?
        .map_err(|e| SdkError::Tls(format!("TLS handshake failed: {e}")))?;
        Ok(tls)
    }
}

/// Records the certificate a peer presents during one handshake, and only that.
///
/// Used by [`capture_presented_certificate`] alone: it accepts any certificate so the hub can
/// learn it, while the handshake signature is still checked against the presented key.
#[derive(Debug)]
struct CaptureCertificate {
    seen: Mutex<Option<Vec<u8>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for CaptureCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.seen.lock() = Some(end_entity.as_ref().to_vec());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Learns the certificate a local device presents, as a PEM document, for trust on first
/// use: connects once to `config.addr` under its egress policy, completes the TLS handshake,
/// keeps the end-entity certificate and closes without sending anything.
///
/// The caller then pins exactly that certificate ([`TlsConnectorConfig::pin_only_custom_ca`]
/// falls back to an exact DER match), so every later connection must reach the same device.
/// This is for devices whose maker's certificate authority the hub has no copy of, reached
/// on the home network right after a person proved physical access to them.
pub async fn capture_presented_certificate(config: &TlsConnectorConfig) -> SdkResult<Vec<u8>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(CaptureCertificate {
        seen: Mutex::new(None),
        provider: Arc::clone(&provider),
    });
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SdkError::Tls(format!("TLS protocol version setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn rustls::client::danger::ServerCertVerifier>)
        .with_no_client_auth();
    let server_name = ServerName::try_from(config.server_name.clone())
        .map_err(|e| SdkError::Tls(format!("invalid TLS server name: {e}")))?;
    let tcp = connect_tcp_validated(&config.addr, config.connect_timeout, config.egress.as_ref()).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let mut stream = tokio::time::timeout(config.connect_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| SdkError::Timeout("TLS handshake timed out".to_string()))?
        .map_err(|e| SdkError::Tls(format!("TLS handshake failed: {e}")))?;
    let _ = stream.shutdown().await;
    let der = verifier
        .seen
        .lock()
        .take()
        .ok_or_else(|| SdkError::Tls("the device presented no certificate".to_string()))?;
    Ok(pem_certificate(&der))
}

/// `-----BEGIN CERTIFICATE-----` PEM text for one DER certificate.
pub fn pem_certificate(der: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem.into_bytes()
}

/// Deterministic in-memory [`StreamConnector`] backed by [`tokio::io::duplex`] for tests.
///
/// Each connection attempt delivers a fresh server-side [`tokio::io::DuplexStream`] to the
/// paired receiver, enabling full testing of request correlation, push frames, and reconnects.
#[derive(Clone)]
pub struct DuplexConnector {
    buffer_size: usize,
    server_tx: mpsc::UnboundedSender<tokio::io::DuplexStream>,
}

impl DuplexConnector {
    pub fn new(buffer_size: usize) -> (Self, mpsc::UnboundedReceiver<tokio::io::DuplexStream>) {
        let (server_tx, server_rx) = mpsc::unbounded_channel();
        (
            Self {
                buffer_size: buffer_size.max(256),
                server_tx,
            },
            server_rx,
        )
    }
}

#[async_trait]
impl StreamConnector for DuplexConnector {
    type Stream = tokio::io::DuplexStream;

    async fn connect(&self) -> SdkResult<Self::Stream> {
        let (client, server) = tokio::io::duplex(self.buffer_size);
        self.server_tx
            .send(server)
            .map_err(|_| SdkError::Disconnected("duplex test peer closed".to_string()))?;
        Ok(client)
    }
}

/// Future returned by a [`TcpJsonConfig::on_connect`] hook.
type ConnectHookFuture = Pin<Box<dyn Future<Output = SdkResult<()>> + Send>>;

/// Boxed per-connection hook invoked after every successful connect.
type ConnectHook = dyn Fn(TcpJsonClient, u64) -> ConnectHookFuture + Send + Sync;

/// Configuration for [`TcpJsonClient`].
#[derive(Clone)]
pub struct TcpJsonConfig {
    pub max_line_bytes: usize,
    /// Top-level or dot-separated JSON path used to correlate request/response frames
    /// (e.g. `"tag"`, `"id"`, or `"Header.ClientTag"`).
    pub tag_field: String,
    pub request_timeout: Duration,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_payload: Option<Value>,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub notification_buffer: usize,
    on_connect: Option<Arc<ConnectHook>>,
    /// Told whether each connection attempt worked, so the adapter's health follows it.
    connection_report: Option<crate::health::ConnectionReport>,
}

impl fmt::Debug for TcpJsonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpJsonConfig")
            .field("max_line_bytes", &self.max_line_bytes)
            .field("tag_field", &self.tag_field)
            .field("request_timeout", &self.request_timeout)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_payload", &self.keepalive_payload)
            .field("initial_backoff", &self.initial_backoff)
            .field("max_backoff", &self.max_backoff)
            .field("notification_buffer", &self.notification_buffer)
            .field("on_connect", &self.on_connect.is_some())
            .field("connection_report", &self.connection_report.is_some())
            .finish()
    }
}

impl Default for TcpJsonConfig {
    fn default() -> Self {
        Self {
            max_line_bytes: DEFAULT_MAX_JSON_LINE_BYTES,
            tag_field: "tag".to_string(),
            request_timeout: Duration::from_secs(5),
            keepalive_interval: None,
            keepalive_payload: None,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(10),
            notification_buffer: 128,
            on_connect: None,
            connection_report: None,
        }
    }
}

impl TcpJsonConfig {
    /// Reports each connection outcome (see [`crate::health::ConnectionReport`]).
    pub fn with_connection_report(mut self, report: crate::health::ConnectionReport) -> Self {
        self.connection_report = Some(report);
        self
    }

    pub fn with_tag_field(mut self, path: impl Into<String>) -> Self {
        self.tag_field = path.into();
        self
    }

    pub fn with_max_line_bytes(mut self, max_bytes: usize) -> Self {
        self.max_line_bytes = max_bytes.max(1);
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn with_keepalive(mut self, interval: Duration, payload: Value) -> Self {
        self.keepalive_interval = Some(interval);
        self.keepalive_payload = Some(payload);
        self
    }

    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    /// Registers a per-connection hook invoked after every successful connect, including
    /// reconnects, with the [`TcpJsonClient`] and the 1-based connection generation.
    ///
    /// The hook runs in its own task, so it may safely issue `client.request(...)` calls
    /// (for example a login handshake or an initial state fetch) without deadlocking the
    /// connection loop. Any previous generation's hook is aborted when the connection drops.
    pub fn on_connect<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(TcpJsonClient, u64) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<()>> + Send + 'static,
    {
        let hook = Arc::new(hook);
        self.on_connect = Some(Arc::new(
            move |client: TcpJsonClient, generation: u64| -> ConnectHookFuture {
                let hook = Arc::clone(&hook);
                Box::pin(async move { hook(client, generation).await })
            },
        ));
        self
    }
}

struct OutboundFrame {
    payload: Value,
    write_ack: Option<oneshot::Sender<SdkResult<()>>>,
    /// Connection generation this frame was enqueued for (`None` = not yet generation-bound).
    enqueued_generation: Option<u64>,
}

/// Signals the connection loop that every external [`TcpJsonClient`] handle is gone.
///
/// Lives behind an [`Arc`] shared by all clones of one external handle family, so the loop keeps
/// running while *any* handle exists and stops as soon as the last one is dropped.
struct ClientLiveness {
    closed_tx: watch::Sender<bool>,
}

impl Drop for ClientLiveness {
    fn drop(&mut self) {
        let _ = self.closed_tx.send(true);
    }
}

/// Removes a request tag from the pending map when a `request()` future is dropped, cancelled or
/// timed out, so a stale tag can never swallow a later response frame.
struct PendingGuard {
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>>,
    tag: String,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.pending.lock().remove(&self.tag);
    }
}

/// Async newline-delimited JSON client with request-tag correlation, keepalive, and auto-reconnect.
#[derive(Clone)]
pub struct TcpJsonClient {
    outbound_tx: mpsc::Sender<OutboundFrame>,
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>>,
    next_tag: Arc<AtomicU64>,
    connected_rx: watch::Receiver<bool>,
    connect_gen_rx: watch::Receiver<u64>,
    tag_field: String,
    request_timeout: Duration,
    /// `Some(generation)` for hook clients bound to exactly one connection generation.
    bound_generation: Option<u64>,
    /// Present on external handles only; dropping the last one stops the connection loop.
    #[allow(dead_code)] // Held purely for its `Drop` side effect.
    _liveness: Option<Arc<ClientLiveness>>,
}

impl TcpJsonClient {
    /// Spawns a background connection loop using `connector` and returns the client handle
    /// plus a receiver of unsolicited push frames (frames not matching a pending request tag).
    pub fn spawn<C: StreamConnector>(
        connector: C,
        config: TcpJsonConfig,
        shutdown: watch::Receiver<bool>,
    ) -> (Self, mpsc::Receiver<Value>) {
        let (outbound_tx, outbound_rx) = mpsc::channel::<OutboundFrame>(128);
        let (notif_tx, notif_rx) = mpsc::channel::<Value>(config.notification_buffer.max(1));
        let (connected_tx, connected_rx) = watch::channel(false);
        let (connect_gen_tx, connect_gen_rx) = watch::channel(0u64);
        let (closed_tx, closed_rx) = watch::channel(false);
        let pending: Arc<Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let next_tag = Arc::new(AtomicU64::new(1));

        let client = Self {
            outbound_tx,
            pending: Arc::clone(&pending),
            next_tag: Arc::clone(&next_tag),
            connected_rx,
            connect_gen_rx,
            tag_field: config.tag_field.clone(),
            request_timeout: config.request_timeout,
            bound_generation: None,
            _liveness: Some(Arc::new(ClientLiveness { closed_tx })),
        };

        // The loop only ever holds a WEAK sender: a strong sender or a strong client handle
        // inside the loop would keep the channel alive forever and leak the loop itself.
        let outbound_weak = client.outbound_tx.downgrade();

        tokio::spawn(run_connection_loop(
            connector,
            config,
            outbound_rx,
            outbound_weak,
            notif_tx,
            pending,
            next_tag,
            connected_tx,
            connect_gen_tx,
            closed_rx,
            shutdown,
        ));

        (client, notif_rx)
    }

    /// Returns `true` if the underlying stream is currently connected.
    pub fn is_connected(&self) -> bool {
        *self.connected_rx.borrow()
    }

    /// Returns the number of successful connections so far (`0` before the first connect).
    pub fn connect_generation(&self) -> u64 {
        *self.connect_gen_rx.borrow()
    }

    /// Subscribes to connection-generation changes (`1`, `2`, ... on every successful connect).
    pub fn subscribe_connect_generation(&self) -> watch::Receiver<u64> {
        self.connect_gen_rx.clone()
    }

    /// Waits until the underlying stream establishes a connection (or closes).
    pub async fn wait_connected(&self) -> SdkResult<()> {
        let mut rx = self.connected_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "tcp-json connection task terminated".to_string(),
                ));
            }
        }
    }

    /// Connection generation a frame enqueued right now belongs to.
    fn enqueue_generation(&self) -> Option<u64> {
        match self.bound_generation {
            Some(generation) => Some(generation),
            None => {
                let current = *self.connect_gen_rx.borrow();
                // Pre-first-connect sends carry no generation so they may still be flushed by the
                // initial connection; anything after that is pinned to the live generation.
                (current > 0).then_some(current)
            }
        }
    }

    /// Sends a single newline-delimited JSON frame without waiting for a correlated reply.
    pub async fn send(&self, payload: Value) -> SdkResult<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.outbound_tx
            .send(OutboundFrame {
                payload,
                write_ack: Some(ack_tx),
                enqueued_generation: self.enqueue_generation(),
            })
            .await
            .map_err(|_| SdkError::Disconnected("tcp-json client loop closed".to_string()))?;
        ack_rx
            .await
            .map_err(|_| SdkError::Disconnected("tcp-json write channel dropped".to_string()))?
    }

    /// Sends a JSON request frame (injecting a unique correlation tag at `tag_field` if absent)
    /// and awaits the correlated response frame within `request_timeout`.
    ///
    /// The whole operation — queueing, the actual write and the response wait — shares one
    /// timeout, so a stalled peer can never wedge a caller forever.
    pub async fn request(&self, mut payload: Value) -> SdkResult<Value> {
        let tag = match extract_tag(&payload, &self.tag_field) {
            Some(existing) => existing,
            None => {
                let generated = format!("req-{}", self.next_tag.fetch_add(1, Ordering::Relaxed));
                inject_tag(&mut payload, &self.tag_field, &generated)?;
                generated
            }
        };

        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending.lock().insert(tag.clone(), resp_tx);
        // RAII: removes the tag whether we return, time out, or get cancelled mid-flight.
        let _guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            tag: tag.clone(),
        };

        let exchange = async {
            self.send(payload).await?;
            match resp_rx.await {
                Ok(result) => result,
                Err(_) => Err(SdkError::Disconnected(
                    "tcp-json request waiter closed".to_string(),
                )),
            }
        };

        match tokio::time::timeout(self.request_timeout, exchange).await {
            Ok(result) => result,
            Err(_) => Err(SdkError::Timeout(format!(
                "tcp-json request with tag '{tag}' timed out"
            ))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_connection_loop<C: StreamConnector>(
    connector: C,
    config: TcpJsonConfig,
    mut outbound_rx: mpsc::Receiver<OutboundFrame>,
    outbound_weak: mpsc::WeakSender<OutboundFrame>,
    notif_tx: mpsc::Sender<Value>,
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>>,
    next_tag: Arc<AtomicU64>,
    connected_tx: watch::Sender<bool>,
    connect_gen_tx: watch::Sender<u64>,
    mut handles_closed_rx: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let tag_field = config.tag_field.clone();
    let request_timeout = config.request_timeout;
    let mut backoff = config.initial_backoff;
    let mut connect_generation: u64 = 0;
    let mut on_connect_task: Option<JoinHandle<()>> = None;

    loop {
        // Every exit condition is re-checked here so a dropped handle can never leave the loop
        // spinning on a channel that only it still holds.
        if *shutdown.borrow()
            || *handles_closed_rx.borrow()
            || outbound_weak.upgrade().is_none()
        {
            break;
        }

        let stream = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            changed = handles_closed_rx.changed() => {
                if changed.is_err() || *handles_closed_rx.borrow() {
                    break;
                }
                continue;
            }
            res = connector.connect() => {
                match res {
                    Ok(s) => {
                        backoff = config.initial_backoff;
                        if let Some(report) = config.connection_report.as_ref() {
                            report(Ok(()));
                        }
                        // Publish connectivity first, then the generation, so a hook observer
                        // woken by the generation always sees `is_connected() == true`.
                        let _ = connected_tx.send(true);
                        connect_generation = connect_generation.saturating_add(1);
                        let _ = connect_gen_tx.send(connect_generation);
                        if let Some(previous) = on_connect_task.take() {
                            previous.abort();
                        }
                        let hook_and_sender =
                            (config.on_connect.as_ref(), outbound_weak.upgrade());
                        if let (Some(hook), Some(outbound_tx)) = hook_and_sender {
                            let hook = Arc::clone(hook);
                            let generation = connect_generation;
                            // Hook clients are generation-bound and carry no liveness handle,
                            // so they never keep the connection loop alive by themselves.
                            let hook_client = TcpJsonClient {
                                outbound_tx,
                                pending: Arc::clone(&pending),
                                next_tag: Arc::clone(&next_tag),
                                connected_rx: connected_tx.subscribe(),
                                connect_gen_rx: connect_gen_tx.subscribe(),
                                tag_field: tag_field.clone(),
                                request_timeout,
                                bound_generation: Some(generation),
                                _liveness: None,
                            };
                            on_connect_task = Some(tokio::spawn(async move {
                                if let Err(err) = hook(hook_client, generation).await {
                                    tracing::warn!(
                                        generation,
                                        error = %err,
                                        "tcp-json on_connect hook failed"
                                    );
                                }
                            }));
                        }
                        s
                    }
                    Err(err) => {
                        let _ = connected_tx.send(false);
                        tracing::warn!(error = %err, "tcp-json connect failed; backing off");
                        if let Some(report) = config.connection_report.as_ref() {
                            report(Err(err.to_string()));
                        }
                        if wait_delay_or_closed(
                            &mut shutdown,
                            &mut handles_closed_rx,
                            backoff,
                        )
                        .await
                        {
                            break;
                        }
                        backoff = backoff.saturating_mul(2).min(config.max_backoff);
                        continue;
                    }
                }
            }
        };

        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let mut line_buf = Vec::new();

        // M6: a zero interval would panic inside `tokio::time::interval`, so treat it as off.
        let mut keepalive_timer = config
            .keepalive_interval
            .filter(|dur| !dur.is_zero())
            .map(|dur| {
                let mut iv = tokio::time::interval(dur);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                iv
            });
        if let Some(ref mut iv) = keepalive_timer {
            // Skip immediate tick at t=0.
            iv.tick().await;
        }

        // `true` when the loop must stop for good (handle dropped / shutdown), `false` merely
        // means "this connection ended, reconnect after the backoff".
        let mut terminate = false;

        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        terminate = true;
                        break;
                    }
                }
                changed = handles_closed_rx.changed() => {
                    if changed.is_err() || *handles_closed_rx.borrow() {
                        terminate = true;
                        break;
                    }
                }
                read_res = read_capped_line(&mut reader, &mut line_buf, config.max_line_bytes) => {
                    match read_res {
                        Ok(Some(line)) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            match serde_json::from_str::<Value>(trimmed) {
                                Ok(val) => {
                                    let handled = extract_tag(&val, &config.tag_field)
                                        .and_then(|tag| pending.lock().remove(&tag))
                                        .map(|tx| {
                                            let _ = tx.send(Ok(val.clone()));
                                        })
                                        .is_some();
                                    if !handled {
                                        // C3: never block the read loop on a slow notification
                                        // consumer; drop the frame instead of deadlocking.
                                        match notif_tx.try_send(val) {
                                            Ok(()) => {}
                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                tracing::warn!(
                                                    "tcp-json notification buffer full; dropping frame"
                                                );
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "discarding invalid JSON line from tcp-json peer");
                                }
                            }
                        }
                        Ok(None) => {
                            // Clean EOF -> reconnect.
                            if let Some(report) = config.connection_report.as_ref() {
                                report(Err("the device closed the connection".to_string()));
                            }
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "tcp-json read error; reconnecting");
                            if let Some(report) = config.connection_report.as_ref() {
                                report(Err(err.to_string()));
                            }
                            break;
                        }
                    }
                }
                maybe_out = outbound_rx.recv() => {
                    let Some(frame) = maybe_out else {
                        terminate = true;
                        break;
                    };
                    let OutboundFrame {
                        payload,
                        write_ack,
                        enqueued_generation,
                    } = frame;

                    // H2: a frame enqueued for an older connection must never be replayed onto
                    // the current one (it may reference state the peer has already forgotten).
                    if let Some(enqueued_for) = enqueued_generation {
                        if enqueued_for != connect_generation {
                            if let Some(ack) = write_ack {
                                let _ = ack.send(Err(SdkError::Disconnected(
                                    "stale tcp-json frame from prior connection generation"
                                        .to_string(),
                                )));
                            }
                            continue;
                        }
                    }

                    let outcome = write_frame_watched(
                        &mut write_half,
                        &payload,
                        config.max_line_bytes,
                        config.request_timeout,
                        &mut shutdown,
                        &mut handles_closed_rx,
                    )
                    .await;
                    let (result, stop) = outcome.into_result();
                    let failed = result.is_err();
                    if let Some(ack) = write_ack {
                        let _ = ack.send(result);
                    }
                    if failed {
                        terminate = stop;
                        break;
                    }
                }
                _ = keepalive_tick(&mut keepalive_timer) => {
                    if let Some(ref ping) = config.keepalive_payload {
                        let outcome = write_frame_watched(
                            &mut write_half,
                            ping,
                            config.max_line_bytes,
                            config.request_timeout,
                            &mut shutdown,
                            &mut handles_closed_rx,
                        )
                        .await;
                        let (result, stop) = outcome.into_result();
                        if let Err(err) = result {
                            tracing::warn!(error = %err, "tcp-json keepalive write failed; reconnecting");
                            terminate = stop;
                            break;
                        }
                    }
                }
            }
        }

        if let Some(task) = on_connect_task.take() {
            task.abort();
        }
        let _ = connected_tx.send(false);
        // H2: anything still queued belongs to the connection that just died; fail it now rather
        // than replaying it onto the next connection.
        drain_outbound(&mut outbound_rx, "tcp-json connection dropped");
        fail_all_pending(&pending, "tcp-json connection dropped");
        if terminate {
            break;
        }
        if wait_delay_or_closed(&mut shutdown, &mut handles_closed_rx, backoff).await {
            break;
        }
        backoff = backoff.saturating_mul(2).min(config.max_backoff);
    }

    if let Some(task) = on_connect_task.take() {
        task.abort();
    }
    let _ = connected_tx.send(false);
    drain_outbound(&mut outbound_rx, "tcp-json client stopped");
    fail_all_pending(&pending, "tcp-json client stopped");
}

/// Result of writing one frame while watching shutdown and external-handle liveness.
enum WriteWatchOutcome {
    Wrote(SdkResult<()>),
    TimedOut,
    Shutdown,
    Closed,
}

impl WriteWatchOutcome {
    /// Maps the outcome to the acknowledgement result and whether the loop must stop for good.
    fn into_result(self) -> (SdkResult<()>, bool) {
        match self {
            Self::Wrote(result) => (result, false),
            Self::TimedOut => (
                Err(SdkError::Timeout(
                    "tcp-json write timed out; reconnecting".to_string(),
                )),
                false,
            ),
            Self::Shutdown => (
                Err(SdkError::Disconnected(
                    "tcp-json adapter is shutting down".to_string(),
                )),
                true,
            ),
            Self::Closed => (
                Err(SdkError::Disconnected(
                    "tcp-json client handle dropped".to_string(),
                )),
                true,
            ),
        }
    }
}

/// Writes one JSON line while racing adapter shutdown, external-handle liveness and a hard
/// timeout, so a stalled peer can never wedge the connection loop (or its callers) forever.
async fn write_frame_watched<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
    max_bytes: usize,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
    handles_closed_rx: &mut watch::Receiver<bool>,
) -> WriteWatchOutcome {
    let write = write_json_line(writer, value, max_bytes);
    tokio::pin!(write);
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return WriteWatchOutcome::Shutdown;
                }
            }
            changed = handles_closed_rx.changed() => {
                if changed.is_err() || *handles_closed_rx.borrow() {
                    return WriteWatchOutcome::Closed;
                }
            }
            _ = &mut deadline => return WriteWatchOutcome::TimedOut,
            result = &mut write => return WriteWatchOutcome::Wrote(result),
        }
    }
}

/// Waits for the next keepalive tick, or forever when keepalive is disabled.
async fn keepalive_tick(timer: &mut Option<tokio::time::Interval>) {
    match timer {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Fails every still-queued outbound frame so callers never wait on a dead connection.
fn drain_outbound(rx: &mut mpsc::Receiver<OutboundFrame>, reason: &str) {
    while let Ok(frame) = rx.try_recv() {
        if let Some(ack) = frame.write_ack {
            let _ = ack.send(Err(SdkError::Disconnected(reason.to_string())));
        }
    }
}

fn fail_all_pending(
    pending: &Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>,
    reason: &str,
) {
    let drained: Vec<_> = pending.lock().drain().collect();
    for (_, tx) in drained {
        let _ = tx.send(Err(SdkError::Disconnected(reason.to_string())));
    }
}

async fn wait_delay_or_closed(
    shutdown: &mut watch::Receiver<bool>,
    handles_closed_rx: &mut watch::Receiver<bool>,
    delay: Duration,
) -> bool {
    tokio::select! {
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        changed = handles_closed_rx.changed() => {
            changed.is_err() || *handles_closed_rx.borrow()
        }
        _ = tokio::time::sleep(delay) => *shutdown.borrow() || *handles_closed_rx.borrow(),
    }
}

/// Reads a single `\n`-terminated UTF-8 line while enforcing `max_bytes` strictly before buffering.
///
/// Cancel-safe across [`tokio::select!`] iterations: `buf` is never cleared on entry (only on
/// exit paths), and every byte is either committed to `buf` or left in the reader, so a partially
/// read line spanning many `fill_buf` cycles survives a cancelled poll intact.
pub async fn read_capped_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> SdkResult<Option<String>> {
    loop {
        let available = match reader.fill_buf().await {
            Ok(available) => available,
            Err(err) => {
                // Clear on error so a retry can never splice stale bytes into a later frame.
                buf.clear();
                return Err(SdkError::Io(err));
            }
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            let s = String::from_utf8(std::mem::take(buf))
                .map_err(|e| SdkError::Protocol(format!("invalid UTF-8 in JSON line: {e}")))?;
            return Ok(Some(s));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            let next_len = buf.len().saturating_add(nl_pos);
            if next_len > max_bytes {
                reader.consume(take);
                buf.clear();
                return Err(SdkError::PayloadTooLarge {
                    limit: max_bytes,
                    actual: Some(next_len),
                });
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(take);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let s = String::from_utf8(std::mem::take(buf))
                .map_err(|e| SdkError::Protocol(format!("invalid UTF-8 in JSON line: {e}")))?;
            return Ok(Some(s));
        }

        let avail_len = available.len();
        let next_len = buf.len().saturating_add(avail_len);
        if next_len > max_bytes {
            reader.consume(avail_len);
            buf.clear();
            return Err(SdkError::PayloadTooLarge {
                limit: max_bytes,
                actual: Some(next_len),
            });
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Serializes `value` as a single newline-delimited JSON frame enforcing `max_bytes`.
pub async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
    max_bytes: usize,
) -> SdkResult<()> {
    let mut encoded = serde_json::to_vec(value)?;
    if encoded.len() > max_bytes {
        return Err(SdkError::PayloadTooLarge {
            limit: max_bytes,
            actual: Some(encoded.len()),
        });
    }
    encoded.push(b'\n');
    writer.write_all(&encoded).await.map_err(SdkError::Io)?;
    writer.flush().await.map_err(SdkError::Io)?;
    Ok(())
}

/// Extracts a correlation tag from `value` at a top-level key or dot-separated path.
pub fn extract_tag(value: &Value, tag_path: &str) -> Option<String> {
    let mut current = value;
    for part in tag_path.split('.') {
        current = current.get(part)?;
    }
    match current {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Injects `tag` into `value` at a top-level key or dot-separated path.
pub fn inject_tag(value: &mut Value, tag_path: &str, tag: &str) -> SdkResult<()> {
    let parts: Vec<&str> = tag_path.split('.').collect();
    if parts.is_empty() {
        return Err(SdkError::Protocol("tag_field cannot be empty".to_string()));
    }
    let mut current = value;
    for part in &parts[..parts.len() - 1] {
        let obj = current.as_object_mut().ok_or_else(|| {
            SdkError::Protocol(format!("expected JSON object while setting '{tag_path}'"))
        })?;
        current = obj
            .entry((*part).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    let leaf = parts[parts.len() - 1];
    let obj = current.as_object_mut().ok_or_else(|| {
        SdkError::Protocol(format!("expected JSON object at '{tag_path}'"))
    })?;
    obj.insert(leaf.to_string(), Value::String(tag.to_string()));
    Ok(())
}
