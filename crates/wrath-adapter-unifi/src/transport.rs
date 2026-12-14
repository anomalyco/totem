//! The I/O shell: HTTPS requests and the Protect updates socket.
//!
//! Everything here is effect — dialling the console, resolving a `secret://` handle into a
//! header, reading a socket. Every decision — which path to request, what a body means, what
//! to publish — comes from [`crate::pure_codec`], and this module never interprets a body or
//! a frame itself.
//!
//! # Local-only egress
//!
//! Two independent checks stand between this adapter and the network:
//!
//! 1. The pure core refuses a console host that is not a private, loopback or link-local
//!    literal or a `.local` name ([`crate::pure_codec::is_local_host`]).
//! 2. Both transports carry an [`EgressPolicy`] restricted to the configured local CIDRs, so a
//!    name that resolves to a public address is refused *after* resolution and before the
//!    connection is made.
//!
//! # TLS
//!
//! A UniFi OS console presents a self-signed certificate, so a pinned trust anchor is the
//! normal configuration:
//!
//! - HTTPS goes through [`wrath_adapter_sdk::HttpClient`] with
//!   [`HttpClientConfig::pin_local_ca_pem`], which trusts only the pinned certificate.
//! - The updates socket goes through [`wrath_adapter_sdk::tcp_json::TlsConnector`] with
//!   [`TlsConnectorConfig::pin_only_custom_ca`]. That connector builds the SDK's pinned
//!   bridge-certificate verifier, which additionally accepts an **exact DER match** against
//!   the pinned certificate when WebPKI rules reject a self-signed LAN certificate — the
//!   usual case for a console addressed by IP.
//!
//! The verifier itself (`wrath_adapter_sdk::tls_pin`) is crate-private, so this adapter
//! reaches it through the SDK's public connector rather than reimplementing certificate
//! pinning.
//!
//! # Secrets
//!
//! A credential is a `secret://` handle plus a resolver. The handle is what the manifest
//! declares; the secret is resolved per request, used for one header, and dropped. It is
//! never logged, never included in an error and never handed to the pure core.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use wrath_adapter_sdk::http::{EgressPolicy, HttpClient, HttpClientConfig};
use wrath_adapter_sdk::tcp_json::{StreamConnector, TlsConnector, TlsConnectorConfig};
use wrath_adapter_vault::SecretValue;

use crate::packet::MAX_PACKET_BYTES;
use crate::pure_codec::{
    auth_header_name, auth_value_prefix, is_local_host, FailureKind, UnifiAuthKind, UnifiRequest,
};

/// Largest WebSocket message this adapter will buffer, in bytes.
///
/// A complete Protect update packet is capped by [`MAX_PACKET_BYTES`]; refusing anything
/// larger at the socket keeps a hostile or broken console from making this adapter buffer
/// megabytes before the pure decoder can refuse it.
pub const MAX_SOCKET_MESSAGE_BYTES: usize = MAX_PACKET_BYTES;

/// Default cap on one HTTPS response body, in bytes.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Every way the shell can fail, in terms that carry no address and no secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnifiError {
    /// The transport configuration is unusable.
    #[error("unifi transport is not configured: {0}")]
    Config(String),
    /// The `secret://` handle could not be resolved.
    #[error("unifi credential could not be resolved")]
    Credential,
    /// The console refused the credential.
    #[error("unifi console refused the credential (status {status})")]
    Unauthorized {
        /// The HTTP status the console answered with.
        status: u16,
    },
    /// The console answered with an unexpected status.
    #[error("unifi console answered with status {status}")]
    Status {
        /// The HTTP status the console answered with.
        status: u16,
    },
    /// The console could not be reached.
    #[error("unifi console could not be reached")]
    Unreachable,
    /// The console did not answer in time.
    #[error("unifi console did not answer in time")]
    Timeout,
    /// The TLS session could not be established.
    #[error("unifi console certificate was rejected")]
    Tls,
    /// The egress policy refused the destination.
    #[error("unifi egress was denied")]
    EgressDenied,
    /// The updates socket failed.
    #[error("unifi updates socket failed")]
    Socket,
}

impl UnifiError {
    /// The coarse failure the pure core reasons about.
    pub fn failure_kind(&self) -> FailureKind {
        match self {
            UnifiError::Unauthorized { .. } => FailureKind::Unauthorized,
            UnifiError::Timeout => FailureKind::Timeout,
            UnifiError::Tls => FailureKind::Tls,
            UnifiError::Status { .. } | UnifiError::Socket | UnifiError::Config(_) => {
                FailureKind::Payload
            }
            UnifiError::Credential | UnifiError::Unreachable | UnifiError::EgressDenied => {
                FailureKind::Unreachable
            }
        }
    }
}

/// Resolves a `secret://` handle into the raw secret.
///
/// A host wires this to `wrath-adapter-vault` (or to the egress broker); a test wires it to a
/// fixed string. The handle is passed through so one resolver can serve several handles.
pub trait UnifiSecretResolver: Send + Sync + 'static {
    /// Resolves `handle`.
    fn resolve(&self, handle: &str) -> Result<String, UnifiError>;
}

/// A [`UnifiSecretResolver`] holding one secret in a zero-on-drop container.
pub struct StaticUnifiSecretResolver {
    secret: SecretValue,
}

impl StaticUnifiSecretResolver {
    /// Wraps `secret`.
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: SecretValue::from_utf8(secret),
        }
    }
}

impl fmt::Debug for StaticUnifiSecretResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticUnifiSecretResolver")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl UnifiSecretResolver for StaticUnifiSecretResolver {
    fn resolve(&self, _handle: &str) -> Result<String, UnifiError> {
        self.secret
            .as_str()
            .map(str::to_string)
            .map_err(|_| UnifiError::Credential)
    }
}

/// How this adapter holds the console credential.
///
/// `Debug` prints the handle and the custody mode and never the secret.
#[derive(Clone)]
pub struct UnifiCredential {
    handle: String,
    kind: UnifiAuthKind,
    direct: bool,
    resolver: Arc<dyn UnifiSecretResolver>,
}

impl UnifiCredential {
    /// A brokered credential: the handle is declared as an opaque vault handle and the
    /// resolver supplies the secret on demand.
    pub fn opaque_handle(
        handle: impl Into<String>,
        kind: UnifiAuthKind,
        resolver: Arc<dyn UnifiSecretResolver>,
    ) -> Self {
        Self {
            handle: handle.into(),
            kind,
            direct: false,
            resolver,
        }
    }

    /// A credential held directly in this process, declared as local-only.
    ///
    /// `wrath-core` refuses to combine a direct local secret with internet egress, which is
    /// why this adapter only ever declares local egress.
    pub fn from_token(
        handle: impl Into<String>,
        kind: UnifiAuthKind,
        token: impl Into<String>,
    ) -> Self {
        Self {
            handle: handle.into(),
            kind,
            direct: true,
            resolver: Arc::new(StaticUnifiSecretResolver::new(token)),
        }
    }

    /// The non-sensitive handle declared in the manifest.
    pub fn handle(&self) -> &str {
        &self.handle
    }

    /// How the secret is presented to the console.
    pub fn kind(&self) -> UnifiAuthKind {
        self.kind
    }

    /// Whether this process holds the raw secret.
    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// Builds the one header this credential is sent in, as a name and a value.
    ///
    /// The value is returned as plain text so each transport can build its own header type
    /// without this module assuming the two libraries share one.
    fn header(&self) -> Result<(String, String), UnifiError> {
        let secret = self.resolver.resolve(&self.handle)?;
        let value = format!("{}{}", auth_value_prefix(self.kind), secret);
        if value.contains('\r') || value.contains('\n') || value.is_empty() {
            return Err(UnifiError::Credential);
        }
        Ok((auth_header_name(self.kind).to_string(), value))
    }
}

impl fmt::Debug for UnifiCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnifiCredential")
            .field("handle", &self.handle)
            .field("kind", &self.kind)
            .field(
                "custody",
                &if self.direct {
                    "direct_local_only"
                } else {
                    "opaque_handle"
                },
            )
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// The updates socket, reduced to the two operations this adapter needs.
#[async_trait]
pub trait UnifiUpdateStream: Send + 'static {
    /// Returns the next message's bytes, or `None` when the socket closed.
    async fn next_message(&mut self) -> Result<Option<Vec<u8>>, UnifiError>;

    /// Sends one binary frame.
    async fn send_frame(&mut self, bytes: Vec<u8>) -> Result<(), UnifiError>;
}

/// The two console interactions this adapter performs.
#[async_trait]
pub trait UnifiTransport: Send + Sync + 'static {
    /// Performs one HTTPS `GET` and returns the capped response body.
    async fn fetch(&self, request: &UnifiRequest) -> Result<Vec<u8>, UnifiError>;

    /// Opens the updates socket described by `request`.
    async fn open_updates(
        &self,
        request: &UnifiRequest,
    ) -> Result<Box<dyn UnifiUpdateStream>, UnifiError>;
}

/// How the shell reaches one console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiTransportConfig {
    /// Console host: a local address literal or a `.local` name, never a port.
    pub host: String,
    /// Console port.
    pub port: u16,
    /// Whether to use TLS.
    pub use_tls: bool,
    /// Name to verify the console certificate against; defaults to `host`.
    pub tls_server_name: Option<String>,
    /// PEM certificate(s) to pin as the only trust anchor.
    pub pinned_ca_pem: Option<Vec<u8>>,
    /// Whether cleartext is permitted, which is only ever allowed to loopback.
    pub allow_cleartext_loopback: bool,
    /// CIDRs the egress policy permits.
    pub allowed_cidrs: Vec<String>,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Cap on one response body, in bytes.
    pub max_response_bytes: usize,
}

impl UnifiTransportConfig {
    /// Builds a TLS configuration for `host` on `port` with the given local CIDRs.
    pub fn new(host: impl Into<String>, port: u16, allowed_cidrs: Vec<String>) -> Self {
        Self {
            host: host.into(),
            port,
            use_tls: true,
            tls_server_name: None,
            pinned_ca_pem: None,
            allow_cleartext_loopback: false,
            allowed_cidrs,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Pins `pem` as the only trust anchor.
    pub fn with_pinned_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.pinned_ca_pem = Some(pem.into());
        self
    }

    /// Verifies the console certificate against `name` instead of the host.
    pub fn with_tls_server_name(mut self, name: impl Into<String>) -> Self {
        self.tls_server_name = Some(name.into());
        self
    }

    /// Uses cleartext, which is refused unless the host is a loopback literal and
    /// `allow_cleartext_loopback` is also set.
    pub fn with_cleartext_loopback(mut self, allow: bool) -> Self {
        self.use_tls = !allow;
        self.allow_cleartext_loopback = allow;
        self
    }

    /// Overrides the timeouts and the response cap.
    pub fn with_budgets(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
        max_response_bytes: usize,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self.max_response_bytes = max_response_bytes.max(1);
        self
    }

    pub(crate) fn validate(&self) -> Result<(), UnifiError> {
        if !is_local_host(&self.host) {
            return Err(UnifiError::Config(
                "console host must be a local address literal or a .local name".to_string(),
            ));
        }
        if self.port == 0 {
            return Err(UnifiError::Config(
                "console port must not be zero".to_string(),
            ));
        }
        if self.allowed_cidrs.is_empty() {
            return Err(UnifiError::Config(
                "allowed_cidrs must not be empty".to_string(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(UnifiError::Config(
                "max_response_bytes must be greater than zero".to_string(),
            ));
        }
        if self.use_tls && self.pinned_ca_pem.is_none() {
            return Err(UnifiError::Config("unifi console certificate is not pinned".into()));
        }
        if !self.use_tls {
            if !self.allow_cleartext_loopback {
                return Err(UnifiError::Config(
                    "cleartext requires allow_cleartext_loopback".to_string(),
                ));
            }
            let loopback = self
                .host
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
            if !loopback {
                return Err(UnifiError::Config(
                    "cleartext is only permitted to a loopback address".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn socket_address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn server_name(&self) -> String {
        self.tls_server_name
            .clone()
            .unwrap_or_else(|| self.host.clone())
    }
}

/// The real transport: HTTPS through the SDK's hardened client, and the updates socket over
/// either a pinned TLS session or a loopback cleartext session.
pub struct HttpsUnifiTransport {
    client: HttpClient,
    egress: EgressPolicy,
    config: UnifiTransportConfig,
    credential: UnifiCredential,
    http_base: String,
    socket_base: String,
}

impl fmt::Debug for HttpsUnifiTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpsUnifiTransport")
            .field("config", &self.config)
            .field("credential", &self.credential)
            .finish()
    }
}

impl HttpsUnifiTransport {
    /// Builds the transport, refusing a configuration that could leave the LAN.
    pub fn new(
        config: UnifiTransportConfig,
        credential: UnifiCredential,
    ) -> Result<Self, UnifiError> {
        config.validate()?;
        let egress = EgressPolicy::local_only(config.allowed_cidrs.clone());

        let mut http_config = HttpClientConfig::new(egress.clone())
            .connect_timeout(config.connect_timeout)
            .request_timeout(config.request_timeout)
            .max_response_bytes(config.max_response_bytes);
        if let Some(pem) = config.pinned_ca_pem.clone() {
            http_config = http_config
                .pin_local_ca_pem(pem)
                .map_err(|err| UnifiError::Config(format!("pinned CA PEM is unusable: {err}")))?;
        }
        let client = HttpClient::new(http_config)
            .map_err(|err| UnifiError::Config(format!("HTTP client could not be built: {err}")))?;

        let (http_scheme, socket_scheme) = if config.use_tls {
            ("https", "wss")
        } else {
            ("http", "ws")
        };
        let authority = config.socket_address();
        Ok(Self {
            client,
            egress,
            http_base: format!("{http_scheme}://{authority}"),
            socket_base: format!("{socket_scheme}://{authority}"),
            config,
            credential,
        })
    }

    /// The egress policy every connection is checked against.
    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.egress
    }

    fn url(&self, base: &str, request: &UnifiRequest) -> String {
        let mut url = format!("{base}{}", request.path);
        for (index, (key, value)) in request.query.iter().enumerate() {
            let separator = if index == 0 { '?' } else { '&' };
            url.push(separator);
            url.push_str(key);
            url.push('=');
            url.push_str(value);
        }
        url
    }

    fn socket_config() -> WebSocketConfig {
        WebSocketConfig::default()
            .max_message_size(Some(MAX_SOCKET_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_SOCKET_MESSAGE_BYTES))
    }

    fn socket_request(&self, request: &UnifiRequest) -> Result<http::Request<()>, UnifiError> {
        let url = self.url(&self.socket_base, request);
        let mut socket_request = url
            .as_str()
            .into_client_request()
            .map_err(|_| UnifiError::Socket)?;
        let (name, value) = self.credential.header()?;
        let header_name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| UnifiError::Config("credential header name is invalid".to_string()))?;
        let mut header_value =
            http::HeaderValue::from_str(&value).map_err(|_| UnifiError::Credential)?;
        header_value.set_sensitive(true);
        socket_request
            .headers_mut()
            .insert(header_name, header_value);
        Ok(socket_request)
    }
}

#[async_trait]
impl UnifiTransport for HttpsUnifiTransport {
    async fn fetch(&self, request: &UnifiRequest) -> Result<Vec<u8>, UnifiError> {
        let url = self.url(&self.http_base, request);
        let (name, value) = self.credential.header()?;
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| UnifiError::Config("credential header name is invalid".to_string()))?;
        let mut header_value = HeaderValue::from_str(&value).map_err(|_| UnifiError::Credential)?;
        header_value.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(header_name, header_value);

        self.client
            .request_bytes::<()>(reqwest::Method::GET, &url, None, Some(&headers))
            .await
            .map_err(|err| match err {
                wrath_adapter_sdk::SdkError::HttpStatus { status, .. } if status == 401 => {
                    UnifiError::Unauthorized { status }
                }
                wrath_adapter_sdk::SdkError::HttpStatus { status, .. } => {
                    UnifiError::Status { status }
                }
                wrath_adapter_sdk::SdkError::Timeout(_) => UnifiError::Timeout,
                wrath_adapter_sdk::SdkError::EgressDenied(_) => UnifiError::EgressDenied,
                wrath_adapter_sdk::SdkError::Tls(_) => UnifiError::Tls,
                _ => UnifiError::Unreachable,
            })
    }

    async fn open_updates(
        &self,
        request: &UnifiRequest,
    ) -> Result<Box<dyn UnifiUpdateStream>, UnifiError> {
        let socket_request = self.socket_request(request)?;
        let config = Self::socket_config();

        if !self.config.use_tls {
            let (stream, _response) =
                tokio_tungstenite::connect_async_with_config(socket_request, Some(config), false)
                    .await
                    .map_err(|_| UnifiError::Socket)?;
            return Ok(Box::new(TungsteniteStream { stream }));
        }

        let mut tls_config =
            TlsConnectorConfig::new(self.config.socket_address(), self.config.server_name())
                .with_timeout(self.config.connect_timeout)
                .with_egress_policy(self.egress.clone());
        if let Some(pem) = self.config.pinned_ca_pem.clone() {
            tls_config = tls_config.pin_only_custom_ca(pem);
        }
        let connector = TlsConnector::new(tls_config).map_err(|_| UnifiError::Tls)?;
        let stream = connector.connect().await.map_err(|err| match err {
            wrath_adapter_sdk::SdkError::Timeout(_) => UnifiError::Timeout,
            wrath_adapter_sdk::SdkError::EgressDenied(_) => UnifiError::EgressDenied,
            wrath_adapter_sdk::SdkError::Tls(_) => UnifiError::Tls,
            _ => UnifiError::Unreachable,
        })?;
        let (stream, _response) =
            tokio_tungstenite::client_async_with_config(socket_request, stream, Some(config))
                .await
                .map_err(|_| UnifiError::Socket)?;
        Ok(Box::new(TungsteniteStream { stream }))
    }
}

struct TungsteniteStream<S> {
    stream: WebSocketStream<S>,
}

#[async_trait]
impl<S> UnifiUpdateStream for TungsteniteStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async fn next_message(&mut self) -> Result<Option<Vec<u8>>, UnifiError> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Binary(bytes))) => return Ok(Some(bytes.to_vec())),
                Some(Ok(Message::Text(text))) => {
                    return Ok(Some(text.as_str().as_bytes().to_vec()))
                }
                Some(Ok(Message::Close(_))) => return Ok(None),
                // Ping, pong and anything else the socket carries is not an update packet.
                Some(Ok(_)) => continue,
                Some(Err(_)) => return Err(UnifiError::Socket),
                None => return Ok(None),
            }
        }
    }

    async fn send_frame(&mut self, bytes: Vec<u8>) -> Result<(), UnifiError> {
        self.stream
            .send(Message::Binary(bytes.into()))
            .await
            .map_err(|_| UnifiError::Socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential() -> UnifiCredential {
        UnifiCredential::from_token("secret://unifi/key", UnifiAuthKind::ApiKey, "tok")
    }

    #[test]
    fn a_public_or_unusable_host_is_refused() {
        for host in ["8.8.8.8", "example.com", "", "192.168.1.1:443"] {
            let config = UnifiTransportConfig::new(host, 443, vec!["192.168.0.0/16".to_string()]);
            assert!(
                HttpsUnifiTransport::new(config, credential()).is_err(),
                "{host:?} must be refused"
            );
        }
    }

    #[test]
    fn cleartext_is_refused_off_loopback() {
        let config =
            UnifiTransportConfig::new("192.168.1.1", 80, vec!["192.168.0.0/16".to_string()])
                .with_cleartext_loopback(true);
        assert!(HttpsUnifiTransport::new(config, credential()).is_err());
    }

    #[test]
    fn cleartext_to_loopback_is_permitted_when_asked_for() {
        let config = UnifiTransportConfig::new("127.0.0.1", 80, vec!["127.0.0.0/8".to_string()])
            .with_cleartext_loopback(true);
        assert!(HttpsUnifiTransport::new(config, credential()).is_ok());
    }

    #[test]
    fn a_credential_never_prints_its_secret() {
        let credential = credential();
        let rendered = format!("{credential:?}");
        assert!(rendered.contains("secret://unifi/key"));
        assert!(!rendered.contains("tok"));
        let resolver = StaticUnifiSecretResolver::new("tok");
        assert!(!format!("{resolver:?}").contains("tok"));
    }

    #[test]
    fn the_header_is_built_from_the_pure_auth_kind() {
        let credential = credential();
        let (name, value) = credential.header().expect("header");
        assert_eq!(name, "X-API-Key");
        assert_eq!(value, "tok");

        let cookie =
            UnifiCredential::from_token("secret://unifi/cookie", UnifiAuthKind::SessionCookie, "t");
        let (name, value) = cookie.header().expect("header");
        assert_eq!(name, "Cookie");
        assert_eq!(value, "TOKEN=t");

        let bearer =
            UnifiCredential::from_token("secret://unifi/bearer", UnifiAuthKind::Bearer, "t");
        let (name, value) = bearer.header().expect("header");
        assert_eq!(name, "Authorization");
        assert_eq!(value, "Bearer t");

        let injected = UnifiCredential::from_token(
            "secret://unifi/bad",
            UnifiAuthKind::ApiKey,
            "tok\r\nX-Evil: 1",
        );
        assert_eq!(injected.header(), Err(UnifiError::Credential));
    }

    #[test]
    fn tls_failure_preserves_the_certificate_availability_reason() {
        assert_eq!(
            UnifiError::Tls.failure_kind().reason(),
            "unifi console certificate was rejected"
        );
    }

    #[test]
    fn failure_kinds_never_carry_an_address() {
        for error in [
            UnifiError::Unreachable,
            UnifiError::Timeout,
            UnifiError::Tls,
            UnifiError::EgressDenied,
            UnifiError::Socket,
            UnifiError::Credential,
            UnifiError::Status { status: 500 },
            UnifiError::Unauthorized { status: 401 },
        ] {
            let rendered = error.to_string();
            assert!(!rendered.contains("192.168"), "{rendered}");
            assert!(!rendered.contains("tok"), "{rendered}");
        }
        assert_eq!(
            UnifiError::Unauthorized { status: 401 }.failure_kind(),
            FailureKind::Unauthorized
        );
    }
}
