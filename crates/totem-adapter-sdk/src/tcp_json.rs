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
use std::io::Cursor;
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
use tokio_rustls::client::TlsStream;

use crate::error::{SdkError, SdkResult};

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
#[derive(Debug, Clone)]
pub struct TcpConnector {
    pub addr: String,
    pub connect_timeout: Duration,
}

impl TcpConnector {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            connect_timeout: Duration::from_secs(5),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
}

#[async_trait]
impl StreamConnector for TcpConnector {
    type Stream = TcpStream;

    async fn connect(&self) -> SdkResult<Self::Stream> {
        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| SdkError::Timeout(format!("TCP connect to '{}' timed out", self.addr)))?
            .map_err(SdkError::Io)?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

/// Configuration for [`TlsConnector`] supporting custom CA PEMs and optional mTLS client certs.
#[derive(Debug, Clone)]
pub struct TlsConnectorConfig {
    pub addr: String,
    pub server_name: String,
    pub connect_timeout: Duration,
    pub extra_ca_pems: Vec<Vec<u8>>,
    pub use_webpki_roots: bool,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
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
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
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
}

impl TlsConnector {
    pub fn new(config: TlsConnectorConfig) -> SdkResult<Self> {
        let mut roots = RootCertStore::empty();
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
                roots
                    .add(cert)
                    .map_err(|e| SdkError::Tls(format!("failed to add CA cert: {e}")))?;
            }
        }

        let builder = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| SdkError::Tls(format!("TLS protocol version setup failed: {e}")))?
        .with_root_certificates(roots);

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
        })
    }
}

#[async_trait]
impl StreamConnector for TlsConnector {
    type Stream = TlsStream<TcpStream>;

    async fn connect(&self) -> SdkResult<Self::Stream> {
        let tcp = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| SdkError::Timeout(format!("TCP connect to '{}' timed out", self.addr)))?
            .map_err(SdkError::Io)?;
        let _ = tcp.set_nodelay(true);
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

/// Configuration for [`TcpJsonClient`].
#[derive(Debug, Clone)]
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
        }
    }
}

impl TcpJsonConfig {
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
}

struct OutboundFrame {
    payload: Value,
    write_ack: Option<oneshot::Sender<SdkResult<()>>>,
}

/// Async newline-delimited JSON client with request-tag correlation, keepalive, and auto-reconnect.
#[derive(Clone)]
pub struct TcpJsonClient {
    outbound_tx: mpsc::Sender<OutboundFrame>,
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>>,
    next_tag: Arc<AtomicU64>,
    connected_rx: watch::Receiver<bool>,
    tag_field: String,
    request_timeout: Duration,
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
        let pending: Arc<Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let client = Self {
            outbound_tx,
            pending: Arc::clone(&pending),
            next_tag: Arc::new(AtomicU64::new(1)),
            connected_rx,
            tag_field: config.tag_field.clone(),
            request_timeout: config.request_timeout,
        };

        tokio::spawn(run_connection_loop(
            connector,
            config,
            outbound_rx,
            notif_tx,
            pending,
            connected_tx,
            shutdown,
        ));

        (client, notif_rx)
    }

    /// Returns `true` if the underlying stream is currently connected.
    pub fn is_connected(&self) -> bool {
        *self.connected_rx.borrow()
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

    /// Sends a single newline-delimited JSON frame without waiting for a correlated reply.
    pub async fn send(&self, payload: Value) -> SdkResult<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.outbound_tx
            .send(OutboundFrame {
                payload,
                write_ack: Some(ack_tx),
            })
            .await
            .map_err(|_| SdkError::Disconnected("tcp-json client loop closed".to_string()))?;
        ack_rx
            .await
            .map_err(|_| SdkError::Disconnected("tcp-json write channel dropped".to_string()))?
    }

    /// Sends a JSON request frame (injecting a unique correlation tag at `tag_field` if absent)
    /// and awaits the correlated response frame within `request_timeout`.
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

        if let Err(err) = self.send(payload).await {
            self.pending.lock().remove(&tag);
            return Err(err);
        }

        match tokio::time::timeout(self.request_timeout, resp_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(SdkError::Disconnected(
                "tcp-json request waiter closed".to_string(),
            )),
            Err(_) => {
                self.pending.lock().remove(&tag);
                Err(SdkError::Timeout(format!(
                    "tcp-json request with tag '{tag}' timed out"
                )))
            }
        }
    }
}

async fn run_connection_loop<C: StreamConnector>(
    connector: C,
    config: TcpJsonConfig,
    mut outbound_rx: mpsc::Receiver<OutboundFrame>,
    notif_tx: mpsc::Sender<Value>,
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<SdkResult<Value>>>>>,
    connected_tx: watch::Sender<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff = config.initial_backoff;

    loop {
        if *shutdown.borrow() {
            break;
        }

        let stream = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            res = connector.connect() => {
                match res {
                    Ok(s) => {
                        backoff = config.initial_backoff;
                        let _ = connected_tx.send(true);
                        s
                    }
                    Err(err) => {
                        let _ = connected_tx.send(false);
                        tracing::warn!(error = %err, "tcp-json connect failed; backing off");
                        if wait_delay_or_shutdown(&mut shutdown, backoff).await {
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

        let mut keepalive_timer = config.keepalive_interval.map(|dur| {
            let mut iv = tokio::time::interval(dur);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            iv
        });
        if let Some(ref mut iv) = keepalive_timer {
            // Skip immediate tick at t=0.
            iv.tick().await;
        }

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        let _ = connected_tx.send(false);
                        fail_all_pending(&pending, "adapter shutting down");
                        return;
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
                                        let _ = notif_tx.send(val).await;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "discarding invalid JSON line from tcp-json peer");
                                }
                            }
                        }
                        Ok(None) => {
                            // Clean EOF -> reconnect.
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "tcp-json read error; reconnecting");
                            break;
                        }
                    }
                }
                maybe_out = outbound_rx.recv() => {
                    let Some(frame) = maybe_out else {
                        let _ = connected_tx.send(false);
                        fail_all_pending(&pending, "client handle dropped");
                        return;
                    };
                    let res = write_json_line(&mut write_half, &frame.payload, config.max_line_bytes).await;
                    let failed = res.is_err();
                    if let Some(ack) = frame.write_ack {
                        let _ = ack.send(res);
                    }
                    if failed {
                        break;
                    }
                }
                _ = async {
                    if let Some(ref mut iv) = keepalive_timer {
                        iv.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if let Some(ref ping) = config.keepalive_payload {
                        if let Err(err) = write_json_line(&mut write_half, ping, config.max_line_bytes).await {
                            tracing::warn!(error = %err, "tcp-json keepalive write failed; reconnecting");
                            break;
                        }
                    }
                }
            }
        }

        let _ = connected_tx.send(false);
        fail_all_pending(&pending, "tcp-json connection dropped");
        if wait_delay_or_shutdown(&mut shutdown, backoff).await {
            break;
        }
        backoff = backoff.saturating_mul(2).min(config.max_backoff);
    }

    let _ = connected_tx.send(false);
    fail_all_pending(&pending, "tcp-json client stopped");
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

async fn wait_delay_or_shutdown(shutdown: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(delay) => *shutdown.borrow(),
    }
}

/// Reads a single `\n`-terminated UTF-8 line while enforcing `max_bytes` strictly before buffering.
pub async fn read_capped_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> SdkResult<Option<String>> {
    buf.clear();
    loop {
        let available = reader.fill_buf().await.map_err(SdkError::Io)?;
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
