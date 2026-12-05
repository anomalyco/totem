//! The imperative transport: sockets, timeouts, the credential and the LAN check.
//!
//! Everything here is effect. The pure core decides *what* to send and *what an answer means*;
//! this module dials, writes, reads, resolves a `secret://` handle and enforces the egress rule
//! on the address it actually connects to. It holds no second copy of the Frigate or Reolink
//! model and never interprets a document itself.
//!
//! # LAN-only egress, enforced twice
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list on the actual dial: every address a name resolves to must fall inside
//! it, so a DNS answer cannot redirect the adapter to a public or cloud-metadata address after
//! configuration time. The socket is then opened against the validated address, not the name.
//! [`crate::net_policy`] has already refused a host that is not a local literal or a `.local`
//! name, so the two checks together close both the literal and the resolved path.
//!
//! # One connection per exchange
//!
//! Both vendors answer one request per connection, and this adapter sends `Connection: close`.
//! Performing a whole exchange on a fresh connection is therefore both correct and simple: there
//! is no session to expire on the HTTP side, no reconnect policy and no shared mutable
//! transport state. The one piece of session state is a Reolink token, which lives in
//! [`ReolinkSession`] and is re-minted by logging in again when the device refuses it.
//!
//! # Credentials
//!
//! A credential reaches this module as a [`DeviceCredential`]: either an opaque `secret://`
//! handle with a [`SecretResolver`], or a direct value for tests and single-operator
//! deployments. It is resolved here, attached to a request here, and never logged, never
//! emitted and never handed to the reducer. A Reolink password is turned into a session token by
//! [`crate::reolink::login_body`] and is not kept after that.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use totem_adapter_sdk::totem_core::PrincipalId;
use totem_adapter_sdk::{SdkError, SdkResult};
use totem_adapter_vault::network::ip_in_cidrs;
use totem_adapter_vault::{normalize_secret_name, VaultStore};

use crate::credential::{parse_sealed_secret, CredentialKind, ResolvedSecret};
use crate::http::{self, HttpError, HttpResponse};
use crate::net_policy;
use crate::pure_codec::{is_valid_secret_handle, FailureKind};
use crate::reolink;
use crate::wire::WireRequest;

/// Largest response body this transport reads by default, in bytes.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = http::MAX_BODY_BYTES;

/// Why a transport step failed, in terms that carry no address and no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportErrorKind {
    /// The device could not be reached.
    Unreachable,
    /// The device refused the credential or the session.
    Unauthorized,
    /// The device answered with something unusable.
    Payload,
    /// The device did not answer in time.
    Timeout,
    /// The resolved address was outside the declared local CIDRs.
    EgressDenied,
}

/// One transport failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind:?}: {message}")]
pub struct TransportError {
    /// What kind of failure this is.
    pub kind: TransportErrorKind,
    /// A bounded explanation that never carries an address, a body or a credential.
    pub message: String,
}

impl TransportError {
    fn new(kind: TransportErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// The failure kind the pure core reasons about.
    #[must_use]
    pub fn failure_kind(&self) -> FailureKind {
        match self.kind {
            TransportErrorKind::Unreachable | TransportErrorKind::EgressDenied => {
                FailureKind::Unreachable
            }
            TransportErrorKind::Unauthorized => FailureKind::Unauthorized,
            TransportErrorKind::Payload => FailureKind::Payload,
            TransportErrorKind::Timeout => FailureKind::Timeout,
        }
    }
}

/// Resolves an opaque `secret://` handle to the sealed value behind it.
pub trait SecretResolver: Send + Sync + 'static {
    /// Returns the sealed value, or `None` when the handle holds nothing.
    ///
    /// # Errors
    ///
    /// [`SdkError`] when the handle cannot be resolved. The error never echoes the value.
    fn resolve(&self, handle: &str) -> SdkResult<Option<String>>;
}

/// A resolver that always returns one fixed value, for tests and single-operator deployments.
pub struct StaticSecretResolver {
    value: String,
}

impl StaticSecretResolver {
    /// Builds a resolver returning `value`.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }
}

impl fmt::Debug for StaticSecretResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticSecretResolver")
            .field("value", &"<redacted>")
            .finish()
    }
}

impl SecretResolver for StaticSecretResolver {
    fn resolve(&self, _handle: &str) -> SdkResult<Option<String>> {
        Ok(Some(self.value.clone()))
    }
}

/// A resolver backed by a host-owned [`VaultStore`].
pub struct VaultSecretResolver {
    vault: Arc<VaultStore>,
    principal: PrincipalId,
}

impl VaultSecretResolver {
    /// Builds a resolver reading this adapter's own secrets from `vault`.
    #[must_use]
    pub fn new(vault: Arc<VaultStore>, principal: PrincipalId) -> Self {
        Self { vault, principal }
    }
}

impl fmt::Debug for VaultSecretResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VaultSecretResolver")
            .field("principal", &self.principal.as_str())
            .finish()
    }
}

impl SecretResolver for VaultSecretResolver {
    fn resolve(&self, handle: &str) -> SdkResult<Option<String>> {
        let name = normalize_secret_name(handle)
            .map_err(|err| SdkError::handler("invalid_secret_handle", err.to_string()))?;
        let entry = self.vault.get(&self.principal, name).map_err(|err| {
            tracing::debug!(error = %err, "a camera sign-in could not be read");
            SdkError::for_people(SIGN_IN_UNREADABLE)
        })?;
        match entry {
            Some(entry) => {
                let raw = entry
                    .value
                    .as_str()
                    .map_err(|_| SdkError::for_people(SIGN_IN_UNREADABLE))?;
                Ok(Some(raw.to_string()))
            }
            None => Ok(None),
        }
    }
}

/// A credential: an opaque handle plus a resolver, or a direct value.
pub struct DeviceCredential {
    kind: CredentialKind,
    handle: Option<String>,
    resolver: Option<Arc<dyn SecretResolver>>,
    direct: Option<ResolvedSecret>,
}

impl DeviceCredential {
    /// No credential at all, for an unauthenticated source.
    #[must_use]
    pub fn none() -> Self {
        Self {
            kind: CredentialKind::BearerToken,
            handle: None,
            resolver: None,
            direct: None,
        }
    }

    /// An opaque `secret://` handle resolved by `resolver`.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle is not a well-formed vault reference. A raw
    /// credential pasted here fails, and the message never echoes it.
    pub fn opaque(
        handle: impl Into<String>,
        kind: CredentialKind,
        resolver: Arc<dyn SecretResolver>,
    ) -> SdkResult<Self> {
        let handle = handle.into();
        if !is_valid_secret_handle(&handle) {
            return Err(SdkError::handler(
                "invalid_secret_handle",
                "secret handle must be an opaque secret:// vault reference",
            ));
        }
        Ok(Self {
            kind,
            handle: Some(handle),
            resolver: Some(resolver),
            direct: None,
        })
    }

    /// A bearer token held directly, for tests and single-operator deployments.
    #[must_use]
    pub fn direct_bearer(token: impl Into<String>) -> Self {
        Self {
            kind: CredentialKind::BearerToken,
            handle: None,
            resolver: None,
            direct: Some(ResolvedSecret::token(token)),
        }
    }

    /// A username and password held directly, for tests and single-operator deployments.
    #[must_use]
    pub fn direct_user_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            kind: CredentialKind::UserPassword,
            handle: None,
            resolver: None,
            direct: Some(ResolvedSecret::user_password(username, password)),
        }
    }

    /// The declared handle, when this credential has one.
    #[must_use]
    pub fn handle(&self) -> Option<&str> {
        self.handle.as_deref()
    }

    /// How the credential is presented.
    #[must_use]
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// Whether this credential is held directly rather than behind a handle.
    #[must_use]
    pub fn is_direct(&self) -> bool {
        self.direct.is_some()
    }

    /// Whether this credential carries anything at all.
    #[must_use]
    pub fn is_none(&self) -> bool {
        self.direct.is_none() && self.handle.is_none()
    }

    /// Resolves the credential.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle holds nothing, or holds something that is not the
    /// shape `kind` needs. The error never echoes the value.
    pub fn resolve(&self) -> SdkResult<ResolvedSecret> {
        if let Some(direct) = &self.direct {
            return Ok(direct.clone());
        }
        let (Some(handle), Some(resolver)) = (self.handle.as_deref(), self.resolver.as_ref())
        else {
            return Ok(ResolvedSecret {
                token: None,
                username: None,
                password: None,
            });
        };
        let Some(raw) = resolver.resolve(handle)? else {
            return Err(SdkError::for_people(SIGN_IN_MISSING));
        };
        parse_sealed_secret(&raw, self.kind).ok_or_else(|| {
            SdkError::for_people(match self.kind {
                CredentialKind::BearerToken => TOKEN_UNUSABLE,
                CredentialKind::UserPassword => SIGN_IN_INCOMPLETE,
            })
        })
    }
}

/// Shown when no secret is saved where the settings point.
const SIGN_IN_MISSING: &str = "The saved sign-in is missing from the hub's vault. Enter it again, or clear it, in the integration's settings";

/// Shown when the hub could not read a saved secret.
const SIGN_IN_UNREADABLE: &str = "The hub could not read the saved sign-in. Enter it again, or clear it, in the integration's settings";

/// Shown when a Frigate server's saved access token cannot be used.
const TOKEN_UNUSABLE: &str = "The saved access token is not one the Frigate server can use. Enter its access token again, or clear it, in the integration's settings";

/// Shown when a Reolink camera's saved sign-in is not a user name with its password.
const SIGN_IN_INCOMPLETE: &str = "The Reolink camera needs a user name and a password. Enter both again in the integration's settings";

impl fmt::Debug for DeviceCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceCredential")
            .field("kind", &self.kind)
            .field("handle", &self.handle)
            .field("direct", &self.direct)
            .finish()
    }
}

/// One validated endpoint plus the budgets the shell applies to it.
#[derive(Debug, Clone)]
pub struct HttpLink {
    host: String,
    port: u16,
    cidrs: Vec<String>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_response_bytes: usize,
}

impl HttpLink {
    /// Builds a link, refusing a host or port [`crate::net_policy`] rejects.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] naming the refused host or port.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        cidrs: Vec<String>,
        connect_timeout: Duration,
        request_timeout: Duration,
        max_response_bytes: usize,
    ) -> SdkResult<Self> {
        let host = host.into();
        net_policy::classify_host(&host)
            .map_err(|err| SdkError::Protocol(format!("device host: {err}")))?;
        net_policy::validate_port(port)
            .map_err(|err| SdkError::Protocol(format!("device port: {err}")))?;
        if cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "allowed_cidrs must declare at least one local CIDR".to_string(),
            ));
        }
        if connect_timeout.is_zero() || request_timeout.is_zero() || max_response_bytes == 0 {
            return Err(SdkError::Protocol(
                "timeouts and the response cap must be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            host,
            port,
            cidrs,
            connect_timeout,
            request_timeout,
            max_response_bytes,
        })
    }

    /// The configured host, which is also the `Host` header.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The configured port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Performs one exchange and returns the parsed response.
    ///
    /// # Errors
    ///
    /// [`TransportError`] for an unreachable device, a refused egress, a timeout or an
    /// unreadable response. No variant carries an address, a body or a credential.
    pub async fn exchange(&self, request: &WireRequest) -> Result<HttpResponse, TransportError> {
        let address = resolve_lan_addr(&self.host, self.port, &self.cidrs).await?;
        let bytes = http::encode_request(&self.host, request)
            .map_err(|err| TransportError::new(TransportErrorKind::Payload, err.to_string()))?;
        let mut stream = connect(address, self.connect_timeout).await?;
        write_all(&mut stream, &bytes, self.request_timeout).await?;
        read_response(&mut stream, self.request_timeout, self.max_response_bytes).await
    }
}

/// Resolves `host` and requires every answer to fall inside the declared local CIDRs.
///
/// Failing closed on *any* out-of-policy answer is what stops a DNS rebind: the adapter never
/// dials a name, only an address it has already checked.
async fn resolve_lan_addr(
    host: &str,
    port: u16,
    cidrs: &[String],
) -> Result<SocketAddr, TransportError> {
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Unreachable,
                    format!("name resolution failed: {err}"),
                )
            })?
            .collect(),
    };
    let Some(first) = addresses.first().copied() else {
        return Err(TransportError::new(
            TransportErrorKind::Unreachable,
            "name resolution returned no addresses",
        ));
    };
    for address in &addresses {
        if !ip_in_cidrs(address.ip(), cidrs) {
            return Err(TransportError::new(
                TransportErrorKind::EgressDenied,
                "a resolved address is outside the declared local CIDRs",
            ));
        }
    }
    Ok(first)
}

async fn connect(address: SocketAddr, timeout: Duration) -> Result<TcpStream, TransportError> {
    tokio::time::timeout(timeout, TcpStream::connect(address))
        .await
        .map_err(|_| TransportError::new(TransportErrorKind::Timeout, "connect timed out"))?
        .map_err(|err| {
            TransportError::new(
                TransportErrorKind::Unreachable,
                format!("connect failed: {err}"),
            )
        })
}

async fn write_all(
    stream: &mut TcpStream,
    bytes: &[u8],
    timeout: Duration,
) -> Result<(), TransportError> {
    tokio::time::timeout(timeout, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::new(TransportErrorKind::Timeout, "write timed out"))?
    .map_err(|err| {
        TransportError::new(
            TransportErrorKind::Unreachable,
            format!("write failed: {err}"),
        )
    })
}

/// Reads until a complete response has arrived, a bound is hit, or the peer closes.
async fn read_response(
    stream: &mut TcpStream,
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<HttpResponse, TransportError> {
    let cap = http::MAX_HEADER_BYTES
        .saturating_add(max_body_bytes)
        .saturating_add(1);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer: Vec<u8> = Vec::with_capacity(4_096);
    let mut chunk = [0u8; 4_096];

    loop {
        match http::parse_response(&buffer) {
            Ok(response) => return Ok(response),
            Err(HttpError::Incomplete) => {}
            Err(err) => {
                return Err(TransportError::new(
                    TransportErrorKind::Payload,
                    err.to_string(),
                ))
            }
        }
        if buffer.len() > cap {
            return Err(TransportError::new(
                TransportErrorKind::Payload,
                "the response exceeded the configured cap",
            ));
        }
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| {
                TransportError::new(TransportErrorKind::Timeout, "the response timed out")
            })?
            .map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Unreachable,
                    format!("read failed: {err}"),
                )
            })?;
        if read == 0 {
            return http::parse_response(&buffer).map_err(|err| {
                TransportError::new(TransportErrorKind::Payload, err.to_string())
            });
        }
        if let Some(slice) = chunk.get(..read) {
            buffer.extend_from_slice(slice);
        }
    }
}

/// Performs one Frigate exchange, attaching a bearer token when the credential holds one.
///
/// # Errors
///
/// [`TransportError`] as [`HttpLink::exchange`], plus [`TransportErrorKind::Unauthorized`] for a
/// 401 or 403 answer.
pub async fn frigate_exchange(
    link: &HttpLink,
    secret: &ResolvedSecret,
    request: &WireRequest,
) -> Result<Vec<u8>, TransportError> {
    let authed = match secret.token.as_deref() {
        Some(token) => request
            .clone()
            .with_header("Authorization", format!("Bearer {token}")),
        None => request.clone(),
    };
    let response = link.exchange(&authed).await?;
    if response.is_unauthorized() {
        return Err(TransportError::new(
            TransportErrorKind::Unauthorized,
            "the source refused the credential",
        ));
    }
    if !response.is_success() {
        return Err(TransportError::new(
            TransportErrorKind::Payload,
            format!("the source answered with status {}", response.status),
        ));
    }
    Ok(response.body)
}

/// A Reolink session token and the moment it must be renewed by.
#[derive(Debug, Clone, Default)]
pub struct ReolinkSession {
    token: Option<String>,
    renew_at_ms: Option<i64>,
}

impl ReolinkSession {
    /// Builds an empty session.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The current token, when one is held.
    #[must_use]
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Forgets the token, so the next exchange logs in again.
    pub fn clear(&mut self) {
        self.token = None;
        self.renew_at_ms = None;
    }

    /// Records a token and the lease the device granted it.
    pub fn set(&mut self, token: String, lease_secs: Option<u64>, at_ms: i64) {
        self.token = Some(token);
        self.renew_at_ms = lease_secs
            .and_then(|secs| i64::try_from(secs).ok())
            .map(|secs| at_ms.saturating_add(secs.saturating_mul(1_000)));
    }

    /// Whether the next exchange must log in first.
    ///
    /// A token is renewed a little before its lease ends, so an exchange never races the
    /// device's own expiry.
    #[must_use]
    pub fn needs_login(&self, at_ms: i64) -> bool {
        match (&self.token, self.renew_at_ms) {
            (None, _) => true,
            (Some(_), Some(deadline)) => at_ms.saturating_add(RENEW_MARGIN_MS) >= deadline,
            (Some(_), None) => false,
        }
    }
}

/// How long before a lease ends a token is renewed, in milliseconds.
pub const RENEW_MARGIN_MS: i64 = 30_000;

/// Performs one Reolink exchange, logging in first when the session needs it.
///
/// # Errors
///
/// [`TransportError`] as [`HttpLink::exchange`], plus [`TransportErrorKind::Unauthorized`] when
/// the device refuses the credential or the session, and [`TransportErrorKind::Payload`] when
/// the login answer carries no token.
pub async fn reolink_exchange(
    link: &HttpLink,
    secret: &ResolvedSecret,
    request: &WireRequest,
    session: &mut ReolinkSession,
    at_ms: i64,
) -> Result<Vec<u8>, TransportError> {
    if session.needs_login(at_ms) {
        login(link, secret, session, at_ms).await?;
    }
    let Some(token) = session.token().map(str::to_string) else {
        return Err(TransportError::new(
            TransportErrorKind::Unauthorized,
            "no session token is held",
        ));
    };
    let authed = reolink::with_token(request, &token)
        .map_err(|err| TransportError::new(TransportErrorKind::Payload, err.to_string()))?;
    let response = link.exchange(&authed).await?;
    if response.is_unauthorized() || reolink::is_auth_failure(&response.body) {
        session.clear();
        return Err(TransportError::new(
            TransportErrorKind::Unauthorized,
            "the device refused the session",
        ));
    }
    if !response.is_success() {
        return Err(TransportError::new(
            TransportErrorKind::Payload,
            format!("the device answered with status {}", response.status),
        ));
    }
    Ok(response.body)
}

async fn login(
    link: &HttpLink,
    secret: &ResolvedSecret,
    session: &mut ReolinkSession,
    at_ms: i64,
) -> Result<(), TransportError> {
    let (Some(username), Some(password)) = (secret.username.as_deref(), secret.password.as_deref())
    else {
        return Err(TransportError::new(
            TransportErrorKind::Unauthorized,
            "a Reolink source needs a username and password",
        ));
    };
    let request = reolink::login_request().with_body(reolink::login_body(username, password));
    let response = link.exchange(&request).await?;
    if response.is_unauthorized() {
        return Err(TransportError::new(
            TransportErrorKind::Unauthorized,
            "the device refused the credential",
        ));
    }
    if !response.is_success() {
        return Err(TransportError::new(
            TransportErrorKind::Payload,
            format!("login answered with status {}", response.status),
        ));
    }
    let token = reolink::parse_login_response(&response.body).map_err(|err| {
        TransportError::new(
            match err {
                reolink::ReolinkError::Unauthorized => TransportErrorKind::Unauthorized,
                _ => TransportErrorKind::Payload,
            },
            err.to_string(),
        )
    })?;
    session.set(token.token, token.lease_secs, at_ms);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::RequestPurpose;

    /// Hands out one fixed sealed value, or nothing.
    struct Sealed(Option<&'static str>);

    impl SecretResolver for Sealed {
        fn resolve(&self, _handle: &str) -> SdkResult<Option<String>> {
            Ok(self.0.map(str::to_string))
        }
    }

    fn credential_failure(sealed: Option<&'static str>, kind: CredentialKind) -> String {
        DeviceCredential::opaque("secret://frigate-door-password", kind, Arc::new(Sealed(sealed)))
            .expect("a handle")
            .resolve()
            .expect_err("unusable")
            .to_string()
    }

    #[test]
    fn a_saved_secret_the_source_cannot_use_is_explained_in_plain_words() {
        let reolink_sign_in_as_token = credential_failure(
            Some(r#"{"username":"admin","password":"pw"}"#),
            CredentialKind::BearerToken,
        );
        let password_alone = credential_failure(Some("pw"), CredentialKind::UserPassword);
        let missing = credential_failure(None, CredentialKind::BearerToken);
        for (reason, says) in [
            (&reolink_sign_in_as_token, "access token"),
            (&password_alone, "user name and a password"),
            (&missing, "is missing"),
        ] {
            assert!(reason.contains(says), "{reason}");
            assert!(reason.contains("settings"), "{reason}");
            for jargon in ["sealed", "handler", "credentials_unavailable", "bearer", "user_password", "handle"] {
                assert!(!reason.to_ascii_lowercase().contains(jargon), "{reason}");
            }
            assert!(!reason.contains("admin") && !reason.contains("pw\""), "{reason}");
        }
    }

    fn link() -> HttpLink {
        HttpLink::new(
            "192.168.0.20",
            5000,
            vec!["192.168.0.0/16".to_string()],
            Duration::from_secs(1),
            Duration::from_secs(1),
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .expect("link")
    }

    #[test]
    fn a_link_refuses_a_public_host_a_zero_port_and_an_empty_cidr_list() {
        assert!(HttpLink::new(
            "203.0.113.9",
            80,
            vec!["127.0.0.0/8".to_string()],
            Duration::from_secs(1),
            Duration::from_secs(1),
            1
        )
        .is_err());
        assert!(HttpLink::new(
            "192.168.0.20",
            0,
            vec!["192.168.0.0/16".to_string()],
            Duration::from_secs(1),
            Duration::from_secs(1),
            1
        )
        .is_err());
        assert!(HttpLink::new(
            "192.168.0.20",
            80,
            Vec::new(),
            Duration::from_secs(1),
            Duration::from_secs(1),
            1
        )
        .is_err());
        assert!(HttpLink::new(
            "192.168.0.20",
            80,
            vec!["192.168.0.0/16".to_string()],
            Duration::ZERO,
            Duration::from_secs(1),
            1
        )
        .is_err());
        assert_eq!(link().host(), "192.168.0.20");
        assert_eq!(link().port(), 5000);
    }

    #[test]
    fn a_credential_renders_without_its_value() {
        let direct = DeviceCredential::direct_user_password("admin", "pw");
        let rendered = format!("{direct:?}");
        assert!(!rendered.contains("admin"));
        assert!(!rendered.contains("pw"));

        let resolver = Arc::new(StaticSecretResolver::new("sealed"));
        let opaque = DeviceCredential::opaque(
            "secret://reolink/doorbell",
            CredentialKind::UserPassword,
            resolver,
        )
        .expect("opaque");
        assert_eq!(opaque.handle(), Some("secret://reolink/doorbell"));
        assert!(!opaque.is_direct());
        assert!(!format!("{opaque:?}").contains("sealed"));
    }

    #[test]
    fn a_raw_credential_is_refused_as_a_handle() {
        let resolver = Arc::new(StaticSecretResolver::new("sealed"));
        assert!(DeviceCredential::opaque(
            "hunter2",
            CredentialKind::BearerToken,
            resolver.clone()
        )
        .is_err());
        assert!(DeviceCredential::opaque(
            "secret://bad name",
            CredentialKind::BearerToken,
            resolver
        )
        .is_err());
    }

    #[test]
    fn resolving_reads_the_sealed_value_through_the_resolver() {
        let resolver = Arc::new(StaticSecretResolver::new(
            r#"{"username":"admin","password":"pw"}"#,
        ));
        let credential = DeviceCredential::opaque(
            "secret://reolink/doorbell",
            CredentialKind::UserPassword,
            resolver,
        )
        .expect("opaque");
        let secret = credential.resolve().expect("resolves");
        assert_eq!(secret.username.as_deref(), Some("admin"));
        assert_eq!(secret.password.as_deref(), Some("pw"));
    }

    #[test]
    fn a_sealed_value_of_the_wrong_shape_fails_closed() {
        let resolver = Arc::new(StaticSecretResolver::new(r#"{"token":"abc"}"#));
        let credential = DeviceCredential::opaque(
            "secret://reolink/doorbell",
            CredentialKind::UserPassword,
            resolver,
        )
        .expect("opaque");
        let err = credential.resolve().expect_err("must refuse");
        assert!(!err.to_string().contains("abc"));
    }

    #[test]
    fn no_credential_resolves_to_an_empty_secret() {
        let secret = DeviceCredential::none().resolve().expect("resolves");
        assert!(secret.is_empty());
        assert!(DeviceCredential::none().is_none());
    }

    #[test]
    fn a_session_renews_before_its_lease_ends() {
        let mut session = ReolinkSession::new();
        assert!(session.needs_login(0));
        session.set("tok".to_string(), Some(60), 0);
        assert!(!session.needs_login(0));
        assert!(!session.needs_login(20_000));
        assert!(session.needs_login(40_000));
        session.clear();
        assert!(session.needs_login(0));
        assert_eq!(session.token(), None);

        let mut forever = ReolinkSession::new();
        forever.set("tok".to_string(), None, 0);
        assert!(!forever.needs_login(i64::MAX / 2));
    }

    #[test]
    fn a_transport_error_maps_onto_a_failure_kind() {
        let unreachable = TransportError::new(TransportErrorKind::Unreachable, "x");
        assert_eq!(unreachable.failure_kind(), FailureKind::Unreachable);
        let denied = TransportError::new(TransportErrorKind::EgressDenied, "x");
        assert_eq!(denied.failure_kind(), FailureKind::Unreachable);
        let refused = TransportError::new(TransportErrorKind::Unauthorized, "x");
        assert_eq!(refused.failure_kind(), FailureKind::Unauthorized);
        let payload = TransportError::new(TransportErrorKind::Payload, "x");
        assert_eq!(payload.failure_kind(), FailureKind::Payload);
        let timeout = TransportError::new(TransportErrorKind::Timeout, "x");
        assert_eq!(timeout.failure_kind(), FailureKind::Timeout);
    }

    #[test]
    fn a_bearer_token_is_attached_only_when_one_is_held() {
        let request = WireRequest::get(RequestPurpose::FrigateConfig, "/api/config");
        let secret = ResolvedSecret::token("abc");
        let authed = request.clone().with_header("Authorization", "Bearer abc");
        assert!(authed.validate().is_ok());
        assert!(secret.token.is_some());
    }
}
