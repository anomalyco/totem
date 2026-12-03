//! WebSocket push transport for a WLED device.
//!
//! WLED pushes its state document over a WebSocket at `/ws` whenever anything changes, and
//! that is the only direction this transport carries: a WLED command always travels over HTTP
//! (`POST /json/state`), so nothing here can actuate a device.
//!
//! Security properties enforced before any socket is opened:
//!
//! - only `ws` and `wss` URLs are accepted, and the URL is derived from the device's HTTP
//!   origin by [`ws_url_from_base`], so it can never name a different host;
//! - credentials embedded in a URL are rejected;
//! - the host **and every resolved IP address** are validated against
//!   [`totem_adapter_sdk::http::EgressPolicy`] before connecting, which blocks cloud metadata
//!   (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`, ...) and any address
//!   outside the configured `LocalOnly` CIDRs;
//! - the TCP connection is opened directly to an already-validated IP literal, so a second DNS
//!   answer cannot redirect the socket (DNS-rebinding defence);
//! - [`tokio_tungstenite::tungstenite::protocol::WebSocketConfig`] caps inbound message and
//!   frame sizes, and every received frame is re-checked against the same bound;
//! - a receive is bounded by an idle timeout, so a silent peer cannot wedge the adapter's
//!   push loop forever.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream};
use totem_adapter_sdk::http::EgressPolicy;
use totem_adapter_sdk::{SdkError, SdkResult};
use url::Url;

/// Path a WLED device serves its state WebSocket on.
pub const WLED_WS_PATH: &str = "/ws";

/// Default maximum accepted inbound WebSocket frame size (256 KiB).
///
/// A WLED state document is a few kilobytes; the pure codec refuses anything above
/// [`crate::codec::MAX_FRAME_BYTES`], and this bound stops a hostile peer from making the
/// transport buffer megabytes first.
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 256 * 1024;

/// Default TCP connect and WebSocket handshake timeout (5 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default idle timeout for one inbound frame (90 seconds).
///
/// A WLED device sends nothing while nothing changes, so this is deliberately long; it exists
/// only so a half-open connection is eventually noticed and reconnected.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// One open push connection to a WLED device.
#[async_trait]
pub trait WledFrameStream: Send + 'static {
    /// Awaits the next inbound text frame, returning `Ok(None)` on a clean close or EOF.
    async fn recv_text(&mut self) -> SdkResult<Option<String>>;

    /// Starts a clean WebSocket close handshake.
    async fn close(&mut self) -> SdkResult<()>;
}

/// Pluggable dialer, so a test or an alternative deployment can swap the socket layer.
#[async_trait]
pub trait WledFrameSource: Send + Sync + 'static {
    /// Opens a fresh push connection to the configured device.
    async fn connect(&self) -> SdkResult<Box<dyn WledFrameStream>>;
}

/// Real WebSocket push transport backed by `tokio-tungstenite`, behind an egress guard.
#[derive(Clone)]
pub struct TungsteniteFrameSource {
    url: String,
    policy: Arc<EgressPolicy>,
    max_frame_bytes: usize,
    connect_timeout: Duration,
    idle_timeout: Duration,
}

impl fmt::Debug for TungsteniteFrameSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TungsteniteFrameSource")
            .field("url", &redact_url(&self.url))
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("connect_timeout", &self.connect_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .finish()
    }
}

impl TungsteniteFrameSource {
    /// Creates a source for `url` that enforces `policy` before every connect.
    #[must_use]
    pub fn new(url: impl Into<String>, policy: EgressPolicy) -> Self {
        Self {
            url: url.into(),
            policy: Arc::new(policy),
            max_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }

    /// Overrides the maximum accepted inbound frame size (clamped to at least 1 KiB).
    #[must_use]
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(1024);
        self
    }

    /// Overrides the TCP connect and WebSocket handshake timeout (minimum 1 ms).
    #[must_use]
    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout.max(Duration::from_millis(1));
        self
    }

    /// Overrides the idle timeout applied to one inbound frame (minimum 1 ms).
    #[must_use]
    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout.max(Duration::from_millis(1));
        self
    }

    /// The configured maximum inbound frame size.
    #[must_use]
    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// The configured idle timeout.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// The egress policy applied before every connection.
    #[must_use]
    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Parses and validates the URL, resolves the host, and validates every resolved IP.
    ///
    /// # Errors
    ///
    /// [`SdkError::InvalidUrl`] for a scheme other than `ws`/`wss`, for embedded credentials
    /// and for a URL without a host; [`SdkError::EgressDenied`] when the host or any resolved
    /// address is outside the egress policy; [`SdkError::Disconnected`] when DNS fails.
    pub async fn resolve_and_validate(&self) -> SdkResult<(Url, Vec<SocketAddr>)> {
        let url = Url::parse(&self.url).map_err(|err| SdkError::InvalidUrl(err.to_string()))?;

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
        let port = url
            .port_or_known_default()
            .ok_or_else(|| SdkError::InvalidUrl("WebSocket URL is missing a port".to_string()))?;

        // Validate the host name *before* DNS, so a cloud metadata name is refused even when
        // it cannot resolve: the decision must not depend on a DNS answer.
        self.policy.check_host_only(&host)?;

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|err| SdkError::Disconnected(format!("DNS lookup failed: {err}")))?
            .collect();
        if addrs.is_empty() {
            return Err(SdkError::Disconnected(
                "DNS lookup returned no addresses".to_string(),
            ));
        }

        // Validate every resolved address too, which defeats DNS rebinding.
        let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
        self.policy.check_host_and_ips(&host, &ips)?;

        Ok((url, addrs))
    }
}

#[async_trait]
impl WledFrameSource for TungsteniteFrameSource {
    async fn connect(&self) -> SdkResult<Box<dyn WledFrameStream>> {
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

        Ok(Box::new(TungsteniteFrameStream {
            stream,
            max_frame_bytes: self.max_frame_bytes,
            idle_timeout: self.idle_timeout,
        }))
    }
}

struct TungsteniteFrameStream {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    max_frame_bytes: usize,
    idle_timeout: Duration,
}

impl TungsteniteFrameStream {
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
impl WledFrameStream for TungsteniteFrameStream {
    async fn recv_text(&mut self) -> SdkResult<Option<String>> {
        loop {
            let next = tokio::time::timeout(self.idle_timeout, self.stream.next()).await;
            let Some(message) = (match next {
                Ok(message) => message,
                Err(_) => {
                    return Err(SdkError::Timeout(format!(
                        "no frame within {:?}; treating the connection as dead",
                        self.idle_timeout
                    )));
                }
            }) else {
                return Ok(None);
            };

            match message {
                Ok(Message::Text(text)) => {
                    self.check_len(text.as_str().len())?;
                    return Ok(Some(text.to_string()));
                }
                Ok(Message::Binary(bytes)) => {
                    self.check_len(bytes.len())?;
                    return String::from_utf8(bytes.to_vec()).map(Some).map_err(|err| {
                        SdkError::Protocol(format!("non-UTF-8 binary frame: {err}"))
                    });
                }
                // `tungstenite` answers control pings itself while reading; sending another
                // `Pong` here would put two pongs on the wire for one ping.
                Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => continue,
                Ok(Message::Close(_)) => return Ok(None),
                Err(err) => {
                    return Err(SdkError::Disconnected(format!(
                        "WebSocket receive failed: {err}"
                    )));
                }
            }
        }
    }

    async fn close(&mut self) -> SdkResult<()> {
        // Bounded close: a wedged peer must not block teardown.
        let _ = tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, self.stream.close(None)).await;
        Ok(())
    }
}

/// Derives a device's WebSocket URL from its HTTP origin.
///
/// The scheme is rewritten (`http` -> `ws`, `https` -> `wss`), the path becomes `/ws`, and any
/// query or fragment is dropped. Because the host and port come from the already-validated
/// HTTP origin, this function cannot point the push channel at a different device.
///
/// # Errors
///
/// [`SdkError::InvalidUrl`] for a URL that cannot be parsed, whose scheme is neither `http` nor
/// `https`, or that embeds credentials.
pub fn ws_url_from_base(base: &str) -> SdkResult<String> {
    let mut url = Url::parse(base).map_err(|err| SdkError::InvalidUrl(err.to_string()))?;
    let scheme = match url.scheme() {
        "http" => "ws",
        "https" => "wss",
        other => {
            return Err(SdkError::InvalidUrl(format!(
                "unsupported device base URL scheme '{other}': only http and https are allowed"
            )));
        }
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SdkError::InvalidUrl(
            "device base URL must not embed credentials".to_string(),
        ));
    }
    url.set_scheme(scheme)
        .map_err(|_| SdkError::InvalidUrl("cannot rewrite the device URL scheme".to_string()))?;
    url.set_path(WLED_WS_PATH);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

/// Builds a `WebSocketConfig` whose inbound message and frame caps are `max_frame_bytes`.
///
/// `WebSocketConfig` is `#[non_exhaustive]`, so it must be mutated after construction rather
/// than built with a struct literal.
#[allow(clippy::field_reassign_with_default)]
fn capped_ws_config(max_frame_bytes: usize) -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(max_frame_bytes);
    config.max_frame_size = Some(max_frame_bytes);
    config
}

/// Returns the process-wide `ring`-backed `rustls` client configuration.
///
/// The crypto provider is pinned explicitly instead of using the process default: a workspace
/// that links both `ring` and `aws-lc-rs` has no unambiguous default provider, and
/// `ClientConfig::builder()` panics in that situation.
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

/// Returns a log-safe rendering of `raw` with user info, query and fragment removed.
#[must_use]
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
    use futures_util::SinkExt;
    use tokio::net::TcpListener;

    #[test]
    fn the_push_url_is_derived_from_the_http_origin() {
        assert_eq!(
            ws_url_from_base("http://192.168.0.10").unwrap(),
            "ws://192.168.0.10/ws"
        );
        assert_eq!(
            ws_url_from_base("http://192.168.0.10:8080/").unwrap(),
            "ws://192.168.0.10:8080/ws"
        );
        assert_eq!(
            ws_url_from_base("https://device.example:443").unwrap(),
            "wss://device.example/ws"
        );
        assert_eq!(
            ws_url_from_base("http://192.168.0.10/?x=1#frag").unwrap(),
            "ws://192.168.0.10/ws",
            "a query and a fragment are dropped"
        );
    }

    #[test]
    fn a_base_url_that_is_not_an_http_origin_is_refused() {
        for base in [
            "ftp://192.168.0.10",
            "ws://192.168.0.10",
            "not a url",
            "http://user:secret@192.168.0.10",
        ] {
            assert!(
                ws_url_from_base(base).is_err(),
                "{base} must be refused as a device base URL"
            );
        }
    }

    #[test]
    fn redacted_urls_never_include_credentials_or_queries() {
        assert_eq!(
            redact_url("ws://user:token@127.0.0.1:80/ws?token=secret"),
            "ws://127.0.0.1:80/ws"
        );
        assert_eq!(redact_url("not a url"), "<invalid url>");
    }

    #[test]
    fn bounds_are_clamped_never_disabled() {
        let source = TungsteniteFrameSource::new(
            "ws://127.0.0.1/ws",
            EgressPolicy::local_only(["127.0.0.0/8"]),
        )
        .with_max_frame_bytes(1)
        .with_connect_timeout(Duration::ZERO)
        .with_idle_timeout(Duration::ZERO);
        assert_eq!(source.max_frame_bytes(), 1024);
        assert_eq!(source.connect_timeout, Duration::from_millis(1));
        assert_eq!(source.idle_timeout(), Duration::from_millis(1));
    }

    #[tokio::test]
    async fn metadata_and_public_addresses_are_denied_before_connecting() {
        let loopback = EgressPolicy::local_only(["127.0.0.0/8"]);

        let metadata_ip = TungsteniteFrameSource::new("ws://169.254.169.254/ws", loopback.clone());
        assert!(matches!(
            metadata_ip.resolve_and_validate().await,
            Err(SdkError::EgressDenied(_))
        ));

        let metadata_host = TungsteniteFrameSource::new(
            "ws://metadata.google.internal/ws",
            EgressPolicy::local_only(["127.0.0.0/8", "10.0.0.0/8"]),
        );
        assert!(matches!(
            metadata_host.resolve_and_validate().await,
            Err(SdkError::EgressDenied(_))
        ));

        let public = TungsteniteFrameSource::new("ws://192.0.2.10/ws", loopback);
        assert!(matches!(
            public.resolve_and_validate().await,
            Err(SdkError::EgressDenied(_))
        ));
    }

    #[tokio::test]
    async fn bad_schemes_and_embedded_credentials_are_rejected() {
        let policy = EgressPolicy::local_only(["127.0.0.0/8"]);

        let http = TungsteniteFrameSource::new("http://127.0.0.1/ws", policy.clone());
        assert!(matches!(
            http.resolve_and_validate().await,
            Err(SdkError::InvalidUrl(_))
        ));

        let credentials = TungsteniteFrameSource::new("ws://alice:secret@127.0.0.1/ws", policy);
        assert!(matches!(
            credentials.resolve_and_validate().await,
            Err(SdkError::InvalidUrl(_))
        ));
    }

    #[tokio::test]
    async fn a_loopback_device_is_allowed_and_keeps_its_port() {
        let source = TungsteniteFrameSource::new(
            "ws://127.0.0.1:8080/ws",
            EgressPolicy::local_only(["127.0.0.0/8"]),
        );
        let (url, addrs) = source.resolve_and_validate().await.unwrap();
        assert_eq!(url.path(), WLED_WS_PATH);
        assert_eq!(addrs[0].port(), 8080);
    }

    #[tokio::test]
    async fn a_wss_handshake_against_a_plaintext_server_fails_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = tokio_tungstenite::accept_async(stream).await;
            }
        });

        let source = TungsteniteFrameSource::new(
            format!("wss://{addr}/ws"),
            EgressPolicy::local_only(["127.0.0.0/8"]),
        )
        .with_connect_timeout(Duration::from_millis(500));
        let outcome = source.connect().await;
        assert!(
            matches!(
                outcome,
                Err(SdkError::Disconnected(_)) | Err(SdkError::Timeout(_))
            ),
            "expected a clean TLS handshake failure"
        );
    }

    #[tokio::test]
    async fn frames_are_received_and_an_oversized_one_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("handshake");
            ws.send(Message::Text(r#"{"on":true,"bri":1,"seg":[]}"#.into()))
                .await
                .expect("send a state frame");
            ws.send(Message::Text("x".repeat(4096).into()))
                .await
                .expect("send an oversized frame");
            let _ = ws.close(None).await;
        });

        let source = TungsteniteFrameSource::new(
            format!("ws://{addr}/ws"),
            EgressPolicy::local_only(["127.0.0.0/8"]),
        )
        .with_max_frame_bytes(2048)
        .with_idle_timeout(Duration::from_secs(5));
        let mut stream = source.connect().await.expect("connect");

        let first = stream.recv_text().await.expect("first frame");
        assert_eq!(first.as_deref(), Some(r#"{"on":true,"bri":1,"seg":[]}"#));

        let second = stream.recv_text().await;
        // The WebSocket layer usually refuses an oversized message before the per-frame check
        // runs; either way the frame is never handed to the codec.
        assert!(
            matches!(
                second,
                Err(SdkError::PayloadTooLarge { .. }) | Err(SdkError::Disconnected(_))
            ),
            "an oversized frame must be refused, got {second:?}"
        );
    }
}
