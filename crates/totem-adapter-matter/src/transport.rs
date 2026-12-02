//! Pluggable WebSocket transport with SSRF/egress validation, DNS-rebinding protection,
//! hard frame-size caps, and explicit `ring`-backed rustls for `wss://`.
//!
//! The real [`TungsteniteTransport`] validates the URL scheme and host, resolves the host
//! exactly once, checks **every** resolved address against
//! [`totem_adapter_sdk::http::EgressPolicy`] (which blocks cloud metadata endpoints and
//! addresses outside the configured `LocalOnly` CIDRs), and then dials the already
//! validated IP directly. The WebSocket handshake is performed on that same socket, so a
//! second DNS answer can never redirect the connection.
//!
//! URL parsing keeps explicit `:80` / `:443` ports (the `url` crate would otherwise fold
//! them into the scheme default) and normalises IPv6 literals such as `[::1]` or
//! `[::ffff:169.254.169.254]` through [`url::Host`].

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream};
use totem_adapter_sdk::http::EgressPolicy;
use totem_adapter_sdk::{SdkError, SdkResult};
use url::{Host, Url};

/// Default Matter Controller Sidecar WebSocket port.
pub const DEFAULT_MATTER_PORT: u16 = 5580;
/// Default maximum accepted WebSocket message and frame size (2 MiB).
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Default TCP connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for a WebSocket text send or close frame.
pub const DEFAULT_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Validated WebSocket target derived from a Matter sidecar URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsEndpoint {
    /// `ws` or `wss`.
    pub scheme: String,
    /// Host without IPv6 brackets (for example `::1`).
    pub host: String,
    /// Dialled port, honouring an explicit `:80` / `:443` in the URL.
    pub port: u16,
    /// `true` for `wss://`.
    pub secure: bool,
}

/// Parses and validates a Matter sidecar WebSocket URL without dialling it.
///
/// Explicit ports are preserved even when they equal the scheme default (`:80` for `ws`,
/// `:443` for `wss`); a URL with no port uses [`DEFAULT_MATTER_PORT`].
pub fn parse_ws_endpoint(raw: &str) -> SdkResult<WsEndpoint> {
    let parsed = Url::parse(raw).map_err(|err| SdkError::InvalidUrl(err.to_string()))?;
    let secure = match parsed.scheme() {
        "ws" => false,
        "wss" => true,
        other => {
            return Err(SdkError::InvalidUrl(format!(
                "unsupported URL scheme '{other}': only ws and wss are allowed"
            )))
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SdkError::InvalidUrl(
            "websocket URL must not embed credentials".to_string(),
        ));
    }

    let host = match parsed.host() {
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => ip.to_string(),
        Some(Host::Domain(domain)) => domain.to_string(),
        None => {
            return Err(SdkError::InvalidUrl(
                "websocket URL is missing a host".to_string(),
            ))
        }
    };
    if host.is_empty() {
        return Err(SdkError::InvalidUrl(
            "websocket URL is missing a host".to_string(),
        ));
    }

    let port = explicit_port(raw)
        .or_else(|| parsed.port())
        .unwrap_or(DEFAULT_MATTER_PORT);

    Ok(WsEndpoint {
        scheme: parsed.scheme().to_string(),
        host,
        port,
        secure,
    })
}

/// Extracts an explicitly written port from the URL authority, including a port that
/// equals the scheme default (which `Url::port()` reports as `None`).
fn explicit_port(raw: &str) -> Option<u16> {
    let (_, after_scheme) = raw.split_once("://")?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, remainder)| remainder);

    if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest.find(']')?;
        return rest[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok());
    }

    let (host, port) = host_port.rsplit_once(':')?;
    if host.is_empty() || port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok()
}

/// Active text-frame WebSocket connection abstraction.
#[async_trait]
pub trait WsConnection: Send {
    /// Sends one UTF-8 JSON text frame.
    async fn send_text(&mut self, text: String) -> SdkResult<()>;

    /// Awaits the next UTF-8 JSON text frame, returning `Ok(None)` on a clean close/EOF.
    async fn recv_text(&mut self) -> SdkResult<Option<String>>;

    /// Initiates a clean WebSocket close handshake.
    async fn close(&mut self) -> SdkResult<()>;
}

/// Pluggable WebSocket dialer enabling the hardened real transport or test transports.
#[async_trait]
pub trait WsTransport: Send + Sync {
    /// Opens a fresh WebSocket connection to `url`.
    async fn connect(&self, url: &str) -> SdkResult<Box<dyn WsConnection>>;
}

/// Real WebSocket transport backed by `tokio-tungstenite`.
///
/// `wss://` always uses an explicit `ring` crypto provider, so a workspace that also builds
/// `aws-lc-rs` can never hit rustls' "no process-level CryptoProvider" panic.
#[derive(Clone)]
pub struct TungsteniteTransport {
    policy: EgressPolicy,
    max_frame_bytes: usize,
    connect_timeout: Duration,
    send_timeout: Duration,
}

impl fmt::Debug for TungsteniteTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TungsteniteTransport")
            .field("egress_rule", &self.policy.rule)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("connect_timeout", &self.connect_timeout)
            .field("send_timeout", &self.send_timeout)
            .finish()
    }
}

impl TungsteniteTransport {
    /// Creates a transport enforcing `policy` on every connection.
    pub fn new(policy: EgressPolicy) -> Self {
        Self {
            policy,
            max_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            send_timeout: DEFAULT_SEND_TIMEOUT,
        }
    }

    /// Creates a transport restricted to the given strictly local CIDRs.
    pub fn with_cidrs<I, S>(cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(EgressPolicy::local_only(cidrs))
    }

    /// Sets the maximum WebSocket message and frame size in bytes (minimum 1 KiB).
    pub fn with_max_frame_bytes(mut self, bytes: usize) -> Self {
        self.max_frame_bytes = bytes.max(1024);
        self
    }

    /// Sets the TCP connect timeout (minimum 1 ms).
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets the per-send / close timeout (minimum 1 ms).
    pub fn with_send_timeout(mut self, timeout: Duration) -> Self {
        self.send_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Returns the egress policy enforced by this transport.
    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.policy
    }
}

struct TungsteniteConnection {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    max_frame_bytes: usize,
    send_timeout: Duration,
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

#[async_trait]
impl WsConnection for TungsteniteConnection {
    async fn send_text(&mut self, text: String) -> SdkResult<()> {
        self.check_len(text.len())?;
        let timeout = self.send_timeout;
        match tokio::time::timeout(timeout, self.stream.send(Message::Text(text.into()))).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(SdkError::Disconnected(format!(
                "websocket send failed: {err}"
            ))),
            Err(_) => Err(SdkError::Timeout(format!(
                "websocket send exceeded {timeout:?}"
            ))),
        }
    }

    async fn recv_text(&mut self) -> SdkResult<Option<String>> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(text))) => {
                    let text = text.to_string();
                    self.check_len(text.len())?;
                    return Ok(Some(text));
                }
                Some(Ok(Message::Binary(bytes))) => {
                    self.check_len(bytes.len())?;
                    let text = String::from_utf8(bytes.to_vec()).map_err(|err| {
                        SdkError::Protocol(format!("non-utf8 binary websocket frame: {err}"))
                    })?;
                    return Ok(Some(text));
                }
                Some(Ok(Message::Ping(_))) => {
                    // `tungstenite` queues the protocol-correct Pong itself; flush it
                    // instead of hand-rolling a reply.
                    let _ = tokio::time::timeout(self.send_timeout, self.stream.flush()).await;
                }
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(err)) => {
                    return Err(SdkError::Disconnected(format!(
                        "websocket receive failed: {err}"
                    )))
                }
            }
        }
    }

    async fn close(&mut self) -> SdkResult<()> {
        let _ = tokio::time::timeout(self.send_timeout, self.stream.close(None)).await;
        Ok(())
    }
}

#[async_trait]
impl WsTransport for TungsteniteTransport {
    async fn connect(&self, url: &str) -> SdkResult<Box<dyn WsConnection>> {
        let endpoint = parse_ws_endpoint(url)?;
        let parsed = Url::parse(url).map_err(|err| SdkError::InvalidUrl(err.to_string()))?;

        // Host-level checks (cloud metadata names and HostPattern matching) run before DNS
        // so a blocked name cannot even be resolved.
        self.policy.check_host_and_ips(&endpoint.host, &[])?;

        let connect_timeout = self.connect_timeout;
        let host_for_error = endpoint.host.clone();
        let port_for_error = endpoint.port;
        tokio::time::timeout(connect_timeout, async move {
            let addresses = resolve_addresses(&endpoint.host, endpoint.port).await?;
            let ips: Vec<IpAddr> = addresses.iter().map(SocketAddr::ip).collect();
            self.policy.check_host_and_ips(&endpoint.host, &ips)?;

            let mut last_error: Option<SdkError> = None;
            let mut socket: Option<TcpStream> = None;
            for address in addresses {
                match tokio::time::timeout(connect_timeout, TcpStream::connect(address)).await {
                    Ok(Ok(stream)) => {
                        socket = Some(stream);
                        break;
                    }
                    Ok(Err(err)) => {
                        last_error = Some(SdkError::Io(err));
                    }
                    Err(_) => {
                        last_error = Some(SdkError::Timeout(format!(
                            "TCP connect to {address} timed out after {connect_timeout:?}"
                        )));
                    }
                }
            }

            let socket = socket.ok_or_else(|| {
                last_error.unwrap_or_else(|| {
                    SdkError::Disconnected("no validated address could be reached".to_string())
                })
            })?;
            socket.set_nodelay(true)?;

            let mut connect_url = parsed.clone();
            connect_url
                .set_port(Some(endpoint.port))
                .map_err(|_| SdkError::InvalidUrl("cannot set websocket port".to_string()))?;
            let request = connect_url.as_str().into_client_request().map_err(|err| {
                SdkError::InvalidUrl(format!("invalid websocket handshake URL: {err}"))
            })?;

            let config = WebSocketConfig::default()
                .max_message_size(Some(self.max_frame_bytes))
                .max_frame_size(Some(self.max_frame_bytes));

            let connector = if endpoint.secure {
                Connector::Rustls(tls_config()?)
            } else {
                Connector::Plain
            };

            let (stream, _response) =
                client_async_tls_with_config(request, socket, Some(config), Some(connector))
                    .await
                    .map_err(|err| {
                        SdkError::Protocol(format!("websocket handshake failed: {err}"))
                    })?;

            Ok(Box::new(TungsteniteConnection {
                stream,
                max_frame_bytes: self.max_frame_bytes,
                send_timeout: self.send_timeout,
            }) as Box<dyn WsConnection>)
        })
        .await
        .map_err(|_| {
            SdkError::Timeout(format!(
                "websocket connect/upgrade to {host_for_error}:{port_for_error} timed out after {connect_timeout:?}"
            ))
        })?
    }
}

/// Explicit `ring`-backed rustls client configuration for `wss://`.
///
/// rustls 0.23 cannot pick a default provider when both `ring` and `aws-lc-rs` are in the
/// dependency graph; naming `ring` here keeps `wss://` deterministic in every workspace.
fn tls_config() -> SdkResult<Arc<ClientConfig>> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(Arc::clone(config));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            SdkError::Tls(format!(
                "ring crypto provider rejected the default TLS versions: {err}"
            ))
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let config = Arc::new(config);
    let _ = CONFIG.set(Arc::clone(&config));
    Ok(config)
}

async fn resolve_addresses(host: &str, port: u16) -> SdkResult<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| SdkError::Protocol(format!("DNS lookup failed: {err}")))?
        .collect();
    if addresses.is_empty() {
        return Err(SdkError::Protocol(
            "DNS lookup returned no addresses".to_string(),
        ));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_default_ports_are_preserved() {
        assert_eq!(parse_ws_endpoint("ws://127.0.0.1:80/ws").unwrap().port, 80);
        assert_eq!(
            parse_ws_endpoint("wss://127.0.0.1:443/ws").unwrap().port,
            443
        );
        assert_eq!(
            parse_ws_endpoint("ws://127.0.0.1:5580/ws").unwrap().port,
            5580
        );
        assert_eq!(
            parse_ws_endpoint("ws://127.0.0.1/ws").unwrap().port,
            DEFAULT_MATTER_PORT
        );
    }

    #[test]
    fn ipv6_literal_hosts_parse_without_brackets() {
        let endpoint = parse_ws_endpoint("ws://[::1]:5580/ws").unwrap();
        assert_eq!(endpoint.host, "::1");
        assert_eq!(endpoint.port, 5580);

        let endpoint = parse_ws_endpoint("wss://[fd00:ec2::254]/ws").unwrap();
        assert_eq!(endpoint.host, "fd00:ec2::254");
        assert_eq!(endpoint.port, DEFAULT_MATTER_PORT);
        assert!(endpoint.secure);
    }

    #[test]
    fn explicit_port_detection_handles_brackets_and_userinfo_free_urls() {
        assert_eq!(explicit_port("ws://[::1]:80/ws"), Some(80));
        assert_eq!(explicit_port("ws://[::1]/ws"), None);
        assert_eq!(explicit_port("ws://host:8080/ws"), Some(8080));
        assert_eq!(explicit_port("ws://host/ws"), None);
        assert_eq!(explicit_port("ws://host:not-a-port/ws"), None);
    }

    #[test]
    fn invalid_schemes_and_credentials_are_rejected() {
        assert!(matches!(
            parse_ws_endpoint("http://127.0.0.1/ws"),
            Err(SdkError::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_ws_endpoint("ws://user:pass@127.0.0.1/ws"),
            Err(SdkError::InvalidUrl(_))
        ));
    }

    #[test]
    fn explicit_ring_tls_config_is_built_once_with_webpki_roots() {
        let first = tls_config().expect("ring-backed TLS client config");
        let second = tls_config().expect("cached TLS client config");
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!first.crypto_provider().cipher_suites.is_empty());
    }
}
