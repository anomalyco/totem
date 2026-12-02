//! Pluggable WebSocket transport for a Z-Wave JS Server with a strict egress guard.
//!
//! Security properties enforced by [`TungsteniteTransport`]:
//!
//! - Only `ws` and `wss` URLs are accepted; credentials embedded in the URL are rejected.
//! - The host **and every resolved IP address** are validated against
//!   [`totem_adapter_sdk::http::EgressPolicy`] before any socket is opened, which blocks
//!   cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`, ...)
//!   and any address outside the configured `LocalOnly` CIDRs.
//! - The TCP connection is opened directly to the already-validated IP literal, so a
//!   second DNS answer cannot redirect the socket (DNS-rebinding defence).
//! - Explicit ports in the URL authority (`:80`, `:443`, `:3000`, ...) are preserved; only
//!   a URL with no port at all falls back to the Z-Wave JS default of `3000`.
//! - `wss://` uses a `rustls` client configuration pinned to the `ring` crypto provider, so
//!   a workspace that links both `ring` and `aws-lc-rs` can never panic on TLS setup.
//! - [`tokio_tungstenite::tungstenite::protocol::WebSocketConfig`] caps inbound message
//!   and frame sizes, every received frame is re-checked against `max_frame_bytes`, and
//!   sends/closes are bounded by [`TungsteniteTransport::io_timeout`].

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream};
use totem_adapter_sdk::http::EgressPolicy;
use totem_adapter_sdk::{SdkError, SdkResult};
use url::Url;

/// Default Z-Wave JS Server WebSocket port.
pub const DEFAULT_ZWAVE_PORT: u16 = 3000;
/// Default maximum accepted inbound WebSocket frame size (2 MiB).
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Default TCP connect and WebSocket handshake timeout (5 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for one outbound send or close (5 seconds).
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// An active text-frame WebSocket connection to a Z-Wave JS Server.
#[async_trait]
pub trait WsConnection: Send + 'static {
    /// Sends one UTF-8 JSON text frame.
    async fn send_text(&mut self, text: String) -> SdkResult<()>;

    /// Awaits the next inbound frame, returning `Ok(None)` on a clean close or EOF.
    async fn recv_text(&mut self) -> SdkResult<Option<String>>;

    /// Starts a clean WebSocket close handshake.
    async fn close(&mut self) -> SdkResult<()>;
}

/// Pluggable dialer so tests and alternative deployments can swap the socket layer.
#[async_trait]
pub trait WsTransport: Send + Sync + 'static {
    /// Opens a fresh connection to the configured Z-Wave JS Server.
    async fn connect(&self) -> SdkResult<Box<dyn WsConnection>>;
}

/// Real WebSocket transport backed by `tokio-tungstenite` with an egress guard.
#[derive(Clone)]
pub struct TungsteniteTransport {
    url: String,
    policy: Arc<EgressPolicy>,
    max_frame_bytes: usize,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl fmt::Debug for TungsteniteTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TungsteniteTransport")
            .field("url", &redact_url(&self.url))
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl TungsteniteTransport {
    /// Creates a transport for `url` that enforces `policy` before every connect.
    pub fn new(url: impl Into<String>, policy: EgressPolicy) -> Self {
        Self {
            url: url.into(),
            policy: Arc::new(policy),
            max_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
        }
    }

    /// Overrides the maximum accepted inbound frame size (clamped to at least 1 KiB).
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(1024);
        self
    }

    /// Overrides the TCP connect and WebSocket handshake timeout (minimum 1 ms).
    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout.max(Duration::from_millis(1));
        self
    }

    /// Overrides the timeout applied to one outbound send or close (minimum 1 ms).
    ///
    /// Without this bound a peer that stops reading could stall the adapter's command loop
    /// forever on a single `send_text` call.
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout.max(Duration::from_millis(1));
        self
    }

    /// Returns the configured maximum inbound frame size.
    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Returns the timeout applied to one outbound send or close.
    pub fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    /// Returns the egress policy applied before every connection.
    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Parses and validates the URL, resolves the host, and validates every resolved IP.
    ///
    /// The port is taken from the URL authority when one was written (including the
    /// `ws`/`wss` default ports `80`/`443`, which `url` normalises away), and otherwise
    /// falls back to [`DEFAULT_ZWAVE_PORT`]. No credentials are ever carried.
    pub async fn resolve_and_validate(&self) -> SdkResult<(Url, Vec<SocketAddr>)> {
        let mut url = Url::parse(&self.url).map_err(|err| SdkError::InvalidUrl(err.to_string()))?;

        match url.scheme() {
            "ws" | "wss" => {}
            other => {
                return Err(SdkError::InvalidUrl(format!(
                    "unsupported WebSocket URL scheme '{other}': only ws and wss are allowed"
                )));
            }
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(SdkError::InvalidUrl(
                "WebSocket URL must not embed credentials".to_string(),
            ));
        }

        let host = url
            .host_str()
            .ok_or_else(|| SdkError::InvalidUrl("WebSocket URL is missing a host".to_string()))?
            .trim_matches(['[', ']'])
            .to_string();

        let port = match declared_port(&self.url) {
            // An explicit `:80` / `:443` must never be rewritten to the Z-Wave default.
            Some(port) => port,
            None => {
                url.set_port(Some(DEFAULT_ZWAVE_PORT)).map_err(|_| {
                    SdkError::InvalidUrl("cannot apply the default port".to_string())
                })?;
                DEFAULT_ZWAVE_PORT
            }
        };

        // 1a. Validate the host name *before* DNS so cloud metadata hostnames are refused
        //     even when they cannot resolve (the decision must not depend on DNS answers).
        self.policy.check_host_and_ips(&host, &[])?;

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|err| SdkError::Disconnected(format!("DNS lookup failed: {err}")))?
            .collect();
        if addrs.is_empty() {
            return Err(SdkError::Disconnected(
                "DNS lookup returned no addresses".to_string(),
            ));
        }

        // 1b. Validate every resolved address too, which defeats DNS rebinding.
        let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
        self.policy.check_host_and_ips(&host, &ips)?;

        Ok((url, addrs))
    }
}

/// Returns the port written in a raw URL authority, if any.
///
/// `url::Url` normalises `ws://host:80` and `wss://host:443` to "no explicit port", so the
/// original text is inspected instead. IPv6 literals must be bracketed (`[::1]:3000`).
fn declared_port(raw: &str) -> Option<u16> {
    let authority = raw.split_once("://")?.1;
    let authority = authority.split(['/', '?', '#']).next()?;
    let host_port = match authority.rsplit_once('@') {
        Some((_, host_port)) => host_port,
        None => authority,
    };
    let port = match host_port.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.1.strip_prefix(':')?,
        None => host_port.rsplit_once(':')?.1,
    };
    port.trim().parse::<u16>().ok()
}

/// Returns the process-wide `ring`-backed `rustls` client configuration.
///
/// The crypto provider is pinned explicitly instead of using the process default: a
/// workspace that links both `ring` and `aws-lc-rs` has no unambiguous default provider,
/// and `ClientConfig::builder()` panics in that situation (aborting the adapter task).
fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the safe default TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Arc::new(config)
    }))
}

#[async_trait]
impl WsTransport for TungsteniteTransport {
    async fn connect(&self) -> SdkResult<Box<dyn WsConnection>> {
        // 1. Validate scheme, host and every resolved address BEFORE touching the network.
        let (url, addrs) = self.resolve_and_validate().await?;

        // 2. Connect to an already-validated IP literal (no second DNS lookup).
        let mut last_error: Option<SdkError> = None;
        let mut stream: Option<TcpStream> = None;
        for addr in addrs {
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(connected)) => {
                    stream = Some(connected);
                    break;
                }
                Ok(Err(err)) => {
                    last_error = Some(SdkError::Disconnected(format!(
                        "tcp connect to {addr} failed: {err}"
                    )));
                }
                Err(_) => {
                    last_error = Some(SdkError::Timeout(format!(
                        "tcp connect to {addr} timed out"
                    )));
                }
            }
        }
        let Some(stream) = stream else {
            return Err(last_error.unwrap_or_else(|| {
                SdkError::Disconnected("no resolved address could be connected".to_string())
            }));
        };
        let _ = stream.set_nodelay(true);

        // 3. Enforce frame caps in the WebSocket layer as well as per frame below.
        let ws_config = capped_ws_config(self.max_frame_bytes);

        let request = url.as_str().into_client_request().map_err(|err| {
            SdkError::InvalidUrl(format!("invalid WebSocket handshake request: {err}"))
        })?;
        let connector = match url.scheme() {
            "wss" => Some(Connector::Rustls(tls_client_config())),
            _ => Some(Connector::Plain),
        };

        let handshake = client_async_tls_with_config(request, stream, Some(ws_config), connector);
        let (stream, _response) = tokio::time::timeout(self.connect_timeout, handshake)
            .await
            .map_err(|_| SdkError::Timeout("WebSocket handshake timed out".to_string()))?
            .map_err(|err| SdkError::Disconnected(format!("WebSocket handshake failed: {err}")))?;

        Ok(Box::new(TungsteniteConnection {
            stream,
            max_frame_bytes: self.max_frame_bytes,
            io_timeout: self.io_timeout,
        }))
    }
}

struct TungsteniteConnection {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    max_frame_bytes: usize,
    io_timeout: Duration,
}

impl TungsteniteConnection {
    fn check_len(&self, len: usize) -> SdkResult<()> {
        if len > self.max_frame_bytes {
            return Err(SdkError::PayloadTooLarge {
                limit: self.max_frame_bytes,
                actual: Some(len),
            });
        }
        Ok(())
    }
}

/// Builds a `WebSocketConfig` whose inbound message and frame caps are `max_frame_bytes`.
///
/// `WebSocketConfig` is `#[non_exhaustive]`, so it must be mutated after construction
/// rather than built with a struct literal.
#[allow(clippy::field_reassign_with_default)]
fn capped_ws_config(max_frame_bytes: usize) -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(max_frame_bytes);
    config.max_frame_size = Some(max_frame_bytes);
    config
}

#[async_trait]
impl WsConnection for TungsteniteConnection {
    async fn send_text(&mut self, text: String) -> SdkResult<()> {
        // A peer that stops reading must never stall the adapter's command loop forever.
        match tokio::time::timeout(
            self.io_timeout,
            self.stream.send(Message::Text(text.into())),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(SdkError::Disconnected(format!(
                "WebSocket send failed: {err}"
            ))),
            Err(_) => Err(SdkError::Timeout(format!(
                "WebSocket send timed out after {:?}",
                self.io_timeout
            ))),
        }
    }

    async fn recv_text(&mut self) -> SdkResult<Option<String>> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(text))) => {
                    self.check_len(text.as_str().len())?;
                    return Ok(Some(text.to_string()));
                }
                Some(Ok(Message::Binary(bytes))) => {
                    self.check_len(bytes.len())?;
                    return String::from_utf8(bytes.to_vec()).map(Some).map_err(|err| {
                        SdkError::Protocol(format!("non-UTF-8 binary frame: {err}"))
                    });
                }
                // `tungstenite` answers control pings itself while reading; sending another
                // `Pong` here would put two pongs on the wire for one ping.
                Some(Ok(Message::Ping(_)))
                | Some(Ok(Message::Pong(_)))
                | Some(Ok(Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(err)) => {
                    return Err(SdkError::Disconnected(format!(
                        "WebSocket receive failed: {err}"
                    )));
                }
            }
        }
    }

    async fn close(&mut self) -> SdkResult<()> {
        // Bounded close: a wedged peer must not block session teardown.
        let _ = tokio::time::timeout(self.io_timeout, self.stream.close(None)).await;
        Ok(())
    }
}

/// Returns a log-safe rendering of `raw` with user info, query and fragment removed.
pub fn redact_url(raw: &str) -> String {
    let Ok(url) = Url::parse(raw) else {
        return "<invalid url>".to_string();
    };
    let host = url.host_str().unwrap_or("<no host>");
    match url.port_or_known_default() {
        Some(port) => format!("{}://{host}:{port}{}", url.scheme(), url.path()),
        None => format!("{}://{host}{}", url.scheme(), url.path()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_urls_never_include_credentials_or_queries() {
        assert_eq!(
            redact_url("ws://user:token@127.0.0.1:3000/ws?token=secret"),
            "ws://127.0.0.1:3000/ws"
        );
        assert_eq!(redact_url("not a url"), "<invalid url>");
    }

    #[test]
    fn declared_ports_are_read_from_the_raw_authority() {
        assert_eq!(declared_port("ws://127.0.0.1:80/"), Some(80));
        assert_eq!(declared_port("wss://zwave.example:443/ws"), Some(443));
        assert_eq!(declared_port("ws://127.0.0.1/ws"), None);
        assert_eq!(declared_port("ws://[::1]:3000/ws"), Some(3000));
        assert_eq!(declared_port("ws://[::1]/ws"), None);
        assert_eq!(declared_port("ws://user:pw@127.0.0.1:8080/"), Some(8080));
        assert_eq!(declared_port("not a url"), None);
    }

    #[tokio::test]
    async fn explicit_default_ports_are_preserved() {
        let policy = EgressPolicy::local_only(["127.0.0.0/8"]);

        let ws80 = TungsteniteTransport::new("ws://127.0.0.1:80/", policy.clone());
        let (_, addrs) = ws80.resolve_and_validate().await.unwrap();
        assert_eq!(
            addrs[0].port(),
            80,
            "an explicit :80 must not be rewritten to 3000"
        );

        let wss443 = TungsteniteTransport::new("wss://127.0.0.1:443/", policy.clone());
        let (_, addrs) = wss443.resolve_and_validate().await.unwrap();
        assert_eq!(
            addrs[0].port(),
            443,
            "an explicit :443 must not be rewritten to 3000"
        );

        let custom = TungsteniteTransport::new("ws://127.0.0.1:8080/", policy);
        let (_, addrs) = custom.resolve_and_validate().await.unwrap();
        assert_eq!(addrs[0].port(), 8080);
    }

    #[tokio::test]
    async fn metadata_and_public_addresses_are_denied_before_connecting() {
        let loopback = EgressPolicy::local_only(["127.0.0.0/8"]);

        let metadata_ip = TungsteniteTransport::new("ws://169.254.169.254:3000/", loopback.clone());
        assert!(matches!(
            metadata_ip.resolve_and_validate().await,
            Err(SdkError::EgressDenied(_))
        ));

        let metadata_host = TungsteniteTransport::new(
            "ws://metadata.google.internal:3000/",
            EgressPolicy::local_only(["127.0.0.0/8", "10.0.0.0/8"]),
        );
        assert!(matches!(
            metadata_host.resolve_and_validate().await,
            Err(SdkError::EgressDenied(_))
        ));

        let public = TungsteniteTransport::new("ws://192.0.2.10:3000/", loopback);
        assert!(matches!(
            public.resolve_and_validate().await,
            Err(SdkError::EgressDenied(_))
        ));
    }

    #[tokio::test]
    async fn bad_schemes_and_embedded_credentials_are_rejected() {
        let policy = EgressPolicy::local_only(["127.0.0.0/8"]);

        let http = TungsteniteTransport::new("http://127.0.0.1:3000/", policy.clone());
        assert!(matches!(
            http.resolve_and_validate().await,
            Err(SdkError::InvalidUrl(_))
        ));

        let credentials = TungsteniteTransport::new("ws://alice:secret@127.0.0.1:3000/", policy);
        assert!(matches!(
            credentials.resolve_and_validate().await,
            Err(SdkError::InvalidUrl(_))
        ));
    }

    #[tokio::test]
    async fn loopback_is_allowed_and_defaults_to_port_3000() {
        let policy = EgressPolicy::local_only(["127.0.0.0/8"]);
        let transport = TungsteniteTransport::new("ws://127.0.0.1/", policy);
        let (url, addrs) = transport.resolve_and_validate().await.unwrap();
        assert_eq!(url.port(), Some(DEFAULT_ZWAVE_PORT));
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].port(), DEFAULT_ZWAVE_PORT);
    }

    #[test]
    fn io_timeout_is_bounded_and_used_for_sends() {
        let policy = EgressPolicy::local_only(["127.0.0.0/8"]);
        let transport = TungsteniteTransport::new("ws://127.0.0.1:3000/", policy)
            .with_io_timeout(Duration::ZERO);
        assert_eq!(
            transport.io_timeout(),
            Duration::from_millis(1),
            "a zero io timeout must be clamped, never disable the bound"
        );
        assert_eq!(DEFAULT_IO_TIMEOUT, Duration::from_secs(5));
    }

    #[test]
    fn tls_config_is_ring_backed_and_builds_without_panicking() {
        // Regression for the workspace panic when both `ring` and `aws-lc-rs` are linked:
        // `ClientConfig::builder()` would abort here because there is no process default
        // crypto provider.
        let config = tls_client_config();
        assert!(
            config.alpn_protocols.is_empty(),
            "a default client config carries no ALPN protocol"
        );
        // The same configuration is reused for every connection.
        let again = tls_client_config();
        assert!(Arc::ptr_eq(&config, &again));
    }

    #[tokio::test]
    async fn wss_to_a_plaintext_server_fails_cleanly() {
        // The mock speaks plain `ws`; a `wss` handshake against it must fail with an error,
        // never a panic from the TLS configuration path.
        let mock = crate::mock::MockZwaveServer::start().await;
        let url = mock.ws_url().replace("ws://", "wss://");
        let transport = TungsteniteTransport::new(url, EgressPolicy::local_only(["127.0.0.0/8"]))
            .with_connect_timeout(Duration::from_millis(500));
        let outcome = transport.connect().await;
        assert!(
            matches!(
                outcome,
                Err(SdkError::Disconnected(_)) | Err(SdkError::Timeout(_))
            ),
            "expected a clean TLS handshake failure, got {:?}",
            outcome.map(|_| "connected")
        );
        mock.shutdown();
    }
}
