//! Host-side shell for the pure TP-Link codec.
//!
//! Everything in this module is host policy and I/O; every decision about *what* to send and
//! *what a reply means* lives in [`crate::codec`], [`crate::kasa`], [`crate::klap`],
//! [`crate::xor`] and [`crate::http`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN device
//!   ([`crate::net_policy`] plus a resolved-address check against the declared egress CIDRs);
//! - opens one short-lived connection per exchange — TCP or UDP for the legacy Kasa protocol,
//!   plain HTTP for KLAP — and performs a complete KLAP handshake on every exchange;
//! - folds each reply into the codec, then performs the effects the codec returns: mounts,
//!   Facts, correlated Responses and diagnostics;
//! - polls on a bounded interval with exponential backoff, and never fails readiness because a
//!   device happened to be offline at start-up.
//!
//! # One connection per exchange
//!
//! Kasa devices answer one request per connection, and KLAP requires the two handshake posts to
//! share a connection. Performing a whole exchange — handshake included — on a fresh connection
//! is therefore both correct and simple: there is no session to expire, no reconnect policy and
//! no shared mutable transport state. The cost is two extra round trips per KLAP poll, which at a
//! poll interval of seconds is irrelevant next to the correctness win.
//!
//! # An older answer never overwrites a newer one
//!
//! Polls run in their own task while Request handlers send commands, each exchange on its own
//! connection, so answers can arrive in any order: a poll read sent before a command can be
//! answered after the command was confirmed, and of two commands to one Thing the older one can
//! be answered last. Each describes the device before the newer change. Every read and command is
//! stamped in the SDK's [`StateFence`] when it goes out, and a fact the fence calls stale is not
//! published. A superseded command is still answered; only its fact is withheld, and the next
//! poll publishes the device's state again.
//!
//! # Credentials
//!
//! KLAP proves possession of a TP-Link account by hashing the username and password into the
//! handshake. The credential reaches this module either as an opaque `secret://` vault handle
//! (preferred) or as an explicit [`KlapCredentials`] value for tests and single-operator
//! deployments. It is hashed by [`crate::klap::auth_hash_v2`], never written to a log line, never
//! placed in a URL and never handed to the codec, which has no notion of a credential at all.
//!
//! # LAN-only egress
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list on the actual dial: every address a name resolves to must fall inside
//! it, so a DNS answer cannot redirect the adapter to a public or cloud-metadata address after
//! configuration time. The socket is then opened against the validated address, not the name.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
use totem_adapter_sdk::totem_core::{PrincipalId, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    schemas, AdapterApp, AdapterRuntime, FenceStamp, HandlerResponse, RequestContext, SdkError,
    SdkResult, StateFence,
};
use totem_adapter_vault::network::ip_in_cidrs;
use totem_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    channel_key, is_critical_schema_tag, CommandPlan, PowerUnit, TplinkChannel, TplinkCodec,
    TplinkEffect, TplinkFamily, TplinkInput, TplinkState, TplinkTransport, WireRequest,
    BRIGHTNESS_SCHEMA_TAG,
    COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG, OUTLET_SCHEMA_TAG, POWER_SCHEMA_TAG,
    SWITCH_SCHEMA_TAG,
};
use crate::discovery::{self, DiscoveredDevice};
use crate::http;
use crate::klap;
use crate::net_policy;
use crate::xor;

/// Local-network CIDRs a TP-Link device typically lives on.
///
/// Loopback is included so a simulated device in a test can be reached; the three RFC 1918
/// blocks are the ranges a home network actually uses. A deployment should narrow this to the
/// subnet its devices sit on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Default interval between polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Smallest poll interval this adapter will run, whatever a configuration asks for.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Largest poll interval backoff may reach.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(300);

/// How many times a failing poll interval may double before it is capped.
pub const MAX_POLL_BACKOFF_STEPS: u32 = 4;

/// Default per-exchange timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// Which framing the legacy Kasa transport uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KasaDatagram {
    /// Length-prefixed frames over TCP, the usual choice.
    #[default]
    Tcp,
    /// Headerless datagrams over UDP.
    Udp,
}

/// A TP-Link account credential for the KLAP handshake.
///
/// Prefer [`TplinkConfig::with_secret_handle`]: a handle keeps the credential in the vault and
/// out of configuration files. This type exists for tests and for single-operator deployments
/// that already keep credentials in a secret manager of their own.
#[derive(Clone)]
pub struct KlapCredentials {
    /// The account username (an e-mail address on a consumer account).
    pub username: String,
    /// The account password.
    pub password: String,
}

impl std::fmt::Debug for KlapCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KlapCredentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// The usual TP-Link deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`TplinkConfig::validate`] runs
/// again on every builder that can change a security-relevant field and inside
/// [`build_tplink_adapter_with_vault`]. Mutating a field after construction therefore cannot
/// smuggle a public host or a zero port past the LAN rule.
#[derive(Debug, Clone)]
pub struct TplinkConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port.
    pub port: u16,
    /// Which local protocol the device speaks.
    pub transport: TplinkTransport,
    /// Which framing the legacy Kasa transport uses.
    pub kasa_datagram: KasaDatagram,
    /// Forces a family instead of detecting it from the device.
    pub family: Option<TplinkFamily>,
    /// What the person entered the device as (a strip is [`TplinkFamily::Outlet`]): it is
    /// listed as that from the start, before it answers, and a device that answers as something
    /// else says so in its status.
    pub entered: Option<TplinkFamily>,
    /// Unit a KLAP energy reading arrives in.
    pub power_unit: PowerUnit,
    /// Constant `requestTimeMils` value for KLAP requests, when firmware wants one.
    pub request_time_mils: Option<i64>,
    /// Transition duration sent with dimming and colour commands.
    pub transition_ms: u32,
    /// CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
    /// Opaque vault handle holding the KLAP credential, when one is used.
    pub secret_handle: Option<String>,
    /// An explicit KLAP credential, for tests and single-operator deployments.
    pub credentials: Option<KlapCredentials>,
}

impl TplinkConfig {
    /// A configuration for a legacy Kasa device on its default port.
    ///
    /// # Errors
    ///
    /// Whatever [`TplinkConfig::validate`] reports.
    pub fn kasa(host: impl Into<String>) -> SdkResult<Self> {
        Self::new(TplinkTransport::Kasa, host)
    }

    /// A configuration for a KLAP v2 device on its default port.
    ///
    /// # Errors
    ///
    /// Whatever [`TplinkConfig::validate`] reports.
    pub fn klap(host: impl Into<String>) -> SdkResult<Self> {
        Self::new(TplinkTransport::Klap, host)
    }

    /// A configuration for one transport, with that transport's default port.
    ///
    /// # Errors
    ///
    /// Whatever [`TplinkConfig::validate`] reports.
    pub fn new(transport: TplinkTransport, host: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: format!("tplink-{}", transport.as_str()),
            owned_prefix: format!("/tplink-{}", transport.as_str()),
            host: host.into(),
            port: transport.default_port(),
            transport,
            kasa_datagram: KasaDatagram::default(),
            family: None,
            entered: None,
            power_unit: PowerUnit::default(),
            request_time_mils: None,
            transition_ms: crate::codec::DEFAULT_TRANSITION_MS,
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            secret_handle: None,
            credentials: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name.
    ///
    /// The default is per transport, not per device, so a second device needs its own name or it
    /// would claim the same principal.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the device port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Forces a family instead of detecting it from the device.
    #[must_use]
    pub fn with_family(mut self, family: TplinkFamily) -> Self {
        self.family = Some(family);
        self
    }

    /// Says what the person entered the device as; see [`TplinkConfig::entered`].
    #[must_use]
    pub fn with_entered(mut self, family: TplinkFamily) -> Self {
        self.entered = Some(family);
        self
    }

    /// Declares the unit a KLAP energy reading arrives in.
    #[must_use]
    pub fn with_power_unit(mut self, unit: PowerUnit) -> Self {
        self.power_unit = unit;
        self
    }

    /// Adds a constant `requestTimeMils` field to KLAP requests.
    #[must_use]
    pub fn with_request_time_mils(mut self, millis: Option<i64>) -> Self {
        self.request_time_mils = millis;
        self
    }

    /// Sets the transition duration sent with dimming and colour commands.
    #[must_use]
    pub fn with_transition_ms(mut self, millis: u32) -> Self {
        self.transition_ms = millis;
        self
    }

    /// Uses UDP rather than TCP for the legacy Kasa transport.
    #[must_use]
    pub fn with_kasa_udp(mut self) -> Self {
        self.kasa_datagram = KasaDatagram::Udp;
        self
    }

    /// Replaces the CIDRs the adapter may reach.
    #[must_use]
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the poll interval; values below [`MIN_POLL_INTERVAL`] are clamped at run time.
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Sets the per-exchange timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Declares an opaque vault handle holding the KLAP credential.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle is not a well-formed `secret://<name>` reference. A
    /// raw credential pasted into configuration fails here, and the message never echoes it.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.secret_handle = Some(handle);
        Ok(self)
    }

    /// Declares an explicit KLAP credential.
    #[must_use]
    pub fn with_credentials(mut self, credentials: KlapCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Re-checks every rule [`TplinkConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for an empty name or prefix, a host that is not a private IPv4
    /// literal or a plain hostname, port `0`, an empty CIDR list, or a malformed secret handle.
    pub fn validate(&self) -> SdkResult<()> {
        if self.name.trim().is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "name must not be empty",
            ));
        }
        if !self.owned_prefix.starts_with('/') || self.owned_prefix.trim() == "/" {
            return Err(SdkError::handler(
                "invalid_config",
                "owned_prefix must be an absolute non-root path",
            ));
        }
        net_policy::validate_host(&self.host)
            .map_err(|err| SdkError::handler("invalid_host", err.to_string()))?;
        net_policy::validate_port(self.port)
            .map_err(|err| SdkError::handler("invalid_port", err.to_string()))?;
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "egress_cidrs must declare at least one local CIDR",
            ));
        }
        if let Some(handle) = self.secret_handle.as_deref() {
            validate_secret_handle(handle)?;
        }
        Ok(())
    }

    /// The pure codec this configuration implies.
    #[must_use]
    pub fn codec(&self) -> TplinkCodec {
        let mut codec = TplinkCodec::new(self.transport)
            .with_power_unit(self.power_unit)
            .with_request_time_mils(self.request_time_mils)
            .with_transition_ms(self.transition_ms);
        if let Some(family) = self.family {
            codec = codec.with_family(family);
        }
        codec
    }

    /// The full bus path of a codec key.
    #[must_use]
    pub fn bus_path(&self, key: &ThingKey) -> String {
        format!(
            "{}/{}",
            self.owned_prefix.trim_end_matches('/'),
            key.as_str()
        )
    }
}

/// Requires an opaque, well-formed vault handle rather than raw credential material.
fn validate_secret_handle(handle: &str) -> SdkResult<()> {
    let Some(name) = handle.strip_prefix(SECRET_SCHEME) else {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "secret_handle must be an opaque secret:// vault reference; raw credentials are forbidden",
        ));
    };
    if !is_valid_secret_name(name) {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "secret_handle is not a valid vault secret name",
        ));
    }
    Ok(())
}

/// Descriptor for `outlet@1` (retained, [`SafetyClass::Standard`]).
///
/// One switchable outlet of a multi-outlet strip. The payload is the same `{"on": <bool>}` a
/// `switch@1` carries; the separate schema exists so a flow can address an outlet without
/// confusing it with a whole-device relay.
#[must_use]
pub fn outlet_schema() -> Schema {
    totem_adapter_sdk::schemas::outlet_schema()
}

/// Descriptor for `color@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn color_schema() -> Schema {
    totem_adapter_sdk::schemas::color_schema()
}

/// Descriptor for `power@1` (retained, [`SafetyClass::Standard`]).
///
/// The payload is `{"watts": <number>}` plus `volts` and `amps` when the device reports them.
#[must_use]
pub fn power_schema() -> Schema {
    totem_adapter_sdk::schemas::power_schema()
}

/// Every schema this adapter emits and accepts.
#[must_use]
pub fn tplink_schemas() -> Vec<Schema> {
    vec![
        schemas::switch_schema(),
        outlet_schema(),
        schemas::brightness_schema(),
        color_schema(),
        schemas::color_temp_schema(),
        power_schema(),
    ]
}

/// Refuses a schema set that would register a barrier surface below [`SafetyClass::Critical`].
///
/// # Errors
///
/// [`SdkError::Protocol`] naming the schema that was downgraded.
pub fn validate_schemas(registered: &[Schema]) -> SdkResult<()> {
    for schema in registered {
        if is_critical_schema_tag(schema.name.as_str()) && schema.safety != SafetyClass::Critical {
            return Err(SdkError::Protocol(format!(
                "{} must retain SafetyClass::Critical",
                schema.name.as_str()
            )));
        }
    }
    Ok(())
}

/// Every schema tag this adapter accepts a Request under.
const ACCEPTED_TAGS: &[&str] = &[
    SWITCH_SCHEMA_TAG,
    OUTLET_SCHEMA_TAG,
    BRIGHTNESS_SCHEMA_TAG,
    COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG,
];

/// Every schema tag this adapter emits.
const EMITTED_TAGS: &[&str] = &[
    SWITCH_SCHEMA_TAG,
    OUTLET_SCHEMA_TAG,
    BRIGHTNESS_SCHEMA_TAG,
    COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG,
    POWER_SCHEMA_TAG,
];

fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag)
        .map_err(|err| SdkError::Protocol(format!("invalid schema tag {tag}: {err}")))
}

fn schema_tag(name: &SchemaName) -> SdkResult<SchemaTag> {
    SchemaTag::new(name.as_str()).map_err(|err| SdkError::Protocol(err.to_string()))
}

/// One resolved endpoint plus everything the shell needs to talk to it.
struct Link {
    host: String,
    port: u16,
    transport: TplinkTransport,
    kasa_datagram: KasaDatagram,
    cidrs: Vec<String>,
    timeout: Duration,
    credentials: Option<KlapCredentials>,
}

impl Link {
    fn new(config: &TplinkConfig, credentials: Option<KlapCredentials>) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            transport: config.transport,
            kasa_datagram: config.kasa_datagram,
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
            credentials,
        }
    }

    async fn exchange(&self, request: &WireRequest) -> SdkResult<Vec<u8>> {
        let addr = resolve_lan_addr(&self.host, self.port, &self.cidrs).await?;
        match self.transport {
            TplinkTransport::Kasa => match self.kasa_datagram {
                KasaDatagram::Tcp => self.kasa_tcp(addr, &request.json).await,
                KasaDatagram::Udp => self.kasa_udp(addr, &request.json).await,
            },
            TplinkTransport::Klap => self.klap(addr, &request.json).await,
        }
    }

    async fn kasa_tcp(&self, addr: SocketAddr, json: &str) -> SdkResult<Vec<u8>> {
        let mut stream = connect(addr, self.timeout).await?;
        let frame = xor::encode_tcp_frame(json.as_bytes())
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        write_all(&mut stream, &frame, self.timeout).await?;

        let mut header = [0u8; xor::FRAME_HEADER_LEN];
        read_exact(&mut stream, &mut header, self.timeout).await?;
        let declared =
            xor::declared_frame_len(&header).map_err(|err| SdkError::Protocol(err.to_string()))?;
        let mut body = vec![0u8; declared];
        read_exact(&mut stream, &mut body, self.timeout).await?;
        Ok(xor::xor_decode(&body))
    }

    async fn kasa_udp(&self, addr: SocketAddr, json: &str) -> SdkResult<Vec<u8>> {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(addr).await?;
        let datagram = xor::encode_udp_datagram(json.as_bytes());
        socket.send(&datagram).await?;

        let mut buffer = vec![0u8; xor::MAX_FRAME_BYTES + 1];
        let read = tokio::time::timeout(self.timeout, socket.recv(&mut buffer))
            .await
            .map_err(|_| SdkError::Timeout("no UDP reply from the device".to_string()))??;
        xor::decode_udp_datagram(&buffer[..read]).map_err(|err| SdkError::Protocol(err.to_string()))
    }

    async fn klap(&self, addr: SocketAddr, json: &str) -> SdkResult<Vec<u8>> {
        let credentials = self.credentials.as_ref().ok_or_else(|| {
            SdkError::handler(
                "credentials_unavailable",
                "KLAP requires a TP-Link account credential; declare with_secret_handle or with_credentials",
            )
        })?;
        let auth_hash = klap::auth_hash_v2(&credentials.username, &credentials.password);

        let mut local_seed = [0u8; klap::SEED_LEN];
        getrandom::fill(&mut local_seed)
            .map_err(|err| SdkError::Protocol(format!("OS CSPRNG failure: {err}")))?;

        let mut stream = connect(addr, self.timeout).await?;

        let first = http_post(
            &mut stream,
            &self.host,
            klap::HANDSHAKE1_PATH,
            None,
            &klap::handshake1_body(&local_seed),
            self.timeout,
        )
        .await?;
        require_ok(&first, "handshake1")?;
        let remote_seed = klap::parse_handshake1_response(&local_seed, &auth_hash, &first.body)
            .map_err(|err| SdkError::handler("klap_handshake_failed", err.to_string()))?;
        let cookie = http::set_cookie_pair(&first.headers, klap::SESSION_COOKIE_NAME)
            .ok_or_else(|| SdkError::Protocol("handshake1 set no session cookie".to_string()))?;

        let second = http_post(
            &mut stream,
            &self.host,
            klap::HANDSHAKE2_PATH,
            Some(&cookie),
            &klap::handshake2_body(&local_seed, &remote_seed, &auth_hash),
            self.timeout,
        )
        .await?;
        require_ok(&second, "handshake2")?;

        let mut session = klap::KlapSession::derive(&local_seed, &remote_seed, &auth_hash);
        let (seq, sealed) = session.seal_request(json.as_bytes());
        let response = http_post(
            &mut stream,
            &self.host,
            &klap::KlapSession::request_target(seq),
            Some(&cookie),
            &sealed,
            self.timeout,
        )
        .await?;
        if response.status == 403 {
            return Err(SdkError::handler(
                "klap_session_refused",
                "device refused the KLAP session",
            ));
        }
        require_ok(&response, "request")?;
        session
            .open_response(seq, &response.body)
            .map_err(|err| SdkError::Protocol(err.to_string()))
    }
}

fn require_ok(response: &http::HttpResponse, stage: &str) -> SdkResult<()> {
    if response.status == 200 {
        return Ok(());
    }
    Err(SdkError::HttpStatus {
        status: response.status,
        detail: format!("KLAP {stage} rejected"),
    })
}

async fn connect(addr: SocketAddr, timeout: Duration) -> SdkResult<TcpStream> {
    tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| SdkError::Timeout(format!("connect to {addr} timed out")))?
        .map_err(SdkError::Io)
}

async fn write_all(stream: &mut TcpStream, bytes: &[u8], timeout: Duration) -> SdkResult<()> {
    tokio::time::timeout(timeout, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| SdkError::Timeout("write timed out".to_string()))?
    .map_err(SdkError::Io)
}

async fn read_exact(stream: &mut TcpStream, buffer: &mut [u8], timeout: Duration) -> SdkResult<()> {
    tokio::time::timeout(timeout, stream.read_exact(buffer))
        .await
        .map_err(|_| SdkError::Timeout("read timed out".to_string()))?
        .map(|_| ())
        .map_err(SdkError::Io)
}

/// Resolves `host` and requires every answer to fall inside the declared local CIDRs.
///
/// Failing closed on *any* out-of-policy answer is what stops a DNS rebind: the adapter never
/// dials a name, only an address it has already checked.
async fn resolve_lan_addr(host: &str, port: u16, cidrs: &[String]) -> SdkResult<SocketAddr> {
    let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| SdkError::HttpTransport(format!("name resolution failed: {err}")))?
            .collect(),
    };
    let Some(first) = addresses.first().copied() else {
        return Err(SdkError::HttpTransport(
            "name resolution returned no addresses".to_string(),
        ));
    };
    for address in &addresses {
        if !ip_in_cidrs(address.ip(), cidrs) {
            return Err(SdkError::EgressDenied(format!(
                "resolved address {} is outside the declared local CIDRs",
                address.ip()
            )));
        }
    }
    Ok(first)
}

async fn http_post(
    stream: &mut TcpStream,
    host: &str,
    target: &str,
    cookie: Option<&str>,
    body: &[u8],
    timeout: Duration,
) -> SdkResult<http::HttpResponse> {
    let mut headers = Vec::new();
    if let Some(cookie) = cookie {
        headers.push(("Cookie".to_string(), cookie.to_string()));
    }
    let request = http::HttpRequest {
        method: "POST",
        target: target.to_string(),
        headers,
        body: body.to_vec(),
    };
    let bytes =
        http::encode_request(host, &request).map_err(|err| SdkError::Protocol(err.to_string()))?;
    write_all(stream, &bytes, timeout).await?;
    read_http_response(stream, timeout).await
}

/// Reads until a complete response has arrived, or a bound is hit.
async fn read_http_response(
    stream: &mut TcpStream,
    timeout: Duration,
) -> SdkResult<http::HttpResponse> {
    let cap = http::MAX_HEADER_BYTES + http::MAX_BODY_BYTES;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    loop {
        if let Ok(response) = http::parse_response(&buffer) {
            return Ok(response);
        }
        if buffer.len() > cap {
            return Err(SdkError::PayloadTooLarge {
                limit: cap,
                actual: Some(buffer.len()),
            });
        }
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| SdkError::Timeout("device response timed out".to_string()))?
            .map_err(SdkError::Io)?;
        if read == 0 {
            return http::parse_response(&buffer)
                .map_err(|err| SdkError::Protocol(format!("incomplete HTTP response: {err}")));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Shared shell state: the codec's state behind a lock, plus the link.
struct Shared {
    state: Mutex<TplinkState>,
    link: Link,
    codec: TplinkCodec,
    prefix: String,
    /// What the person entered the device as.
    entered: Option<TplinkFamily>,
    /// Orders polls and commands per Thing so an older answer is never published over a newer
    /// one; see the module documentation.
    fence: Mutex<StateFence>,
}

impl Shared {
    fn reduce(&self, input: TplinkInput) -> Vec<TplinkEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    /// Mounts the device the person entered, as what they entered it as, before it answers: it
    /// can be named, put in a room and used in a routine while it is off. A power strip is
    /// listed with its first outlet; the others follow when it answers.
    fn mount_entered(&self, rt: &AdapterRuntime) {
        let Some(family) = self.entered else {
            return;
        };
        let Ok(key) = channel_key(TplinkChannel { family, index: 0 }) else {
            return;
        };
        let path = self.bus_path(&key);
        if rt.thing(&path).is_some() {
            return;
        }
        let tags: Vec<SchemaName> = family
            .schema_tags()
            .into_iter()
            .filter_map(|tag| SchemaName::parse(tag).ok())
            .collect();
        if let Err(err) = rt.mount_thing(&path, tags.clone(), tags) {
            tracing::warn!(path = %path, error = %err, "Could not add a TP-Link device to the hub");
        }
    }

    /// What the device answered as, when that is not what the person entered it as.
    fn answered_otherwise(&self) -> Option<String> {
        let entered = self.entered?;
        let answered = self.state.lock().channels.get(&0)?.family;
        (answered != entered).then(|| answered_otherwise_sentence(answered, entered))
    }

    /// Whether the device has answered at least once, so the hub knows what it is.
    fn has_answered(&self) -> bool {
        !self.state.lock().channels.is_empty()
    }

    /// Performs the effects of a poll: mounts, Facts and diagnostics.
    fn apply_poll_effects(
        &self,
        rt: &AdapterRuntime,
        stamp: FenceStamp,
        effects: Vec<TplinkEffect>,
    ) {
        for effect in effects {
            match effect {
                TplinkEffect::MountThing {
                    key,
                    emitted,
                    accepted,
                } => {
                    let path = self.bus_path(&key);
                    if rt.thing(&path).is_some() {
                        continue;
                    }
                    let emitted = names(&emitted);
                    let accepted = names(&accepted);
                    if let Err(err) = rt.mount_thing(&path, emitted, accepted) {
                        tracing::warn!(path = %path, error = %err, "Could not add a TP-Link device to the hub");
                    }
                }
                TplinkEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    if !self.fence.lock().is_current(key.as_str(), stamp) {
                        tracing::debug!(key = %key.as_str(), "dropping a TP-Link poll answer older than a command");
                        continue;
                    }
                    let path = self.bus_path(&key);
                    match rt.thing(&path) {
                        Some(handle) => {
                            if let Ok(name) = schema_name(schema.as_str()) {
                                if let Err(err) = handle.emit(name, payload) {
                                    tracing::warn!(path = %path, error = %err, "Could not publish a TP-Link reading");
                                }
                            }
                        }
                        None => {
                            tracing::debug!(path = %path, "no mounted thing for a TP-Link fact")
                        }
                    }
                }
                TplinkEffect::RemoveThing { key } => {
                    // Totem's adapter API has no unmount, so a vanished channel is reported
                    // rather than silently forgotten; the codec keeps describing the removal so
                    // a host that can unmount is able to.
                    tracing::info!(path = %self.bus_path(&key), "A TP-Link device no longer reports one of its parts");
                }
                TplinkEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, detail = %message, "The TP-Link device reported a problem");
                }
                TplinkEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected rejection during a poll");
                }
                TplinkEffect::SendRequest { .. } | TplinkEffect::Respond { .. } => {
                    tracing::debug!("ignoring a command effect during a poll");
                }
            }
        }
    }

    /// Performs one full poll and reports whether every exchange succeeded.
    async fn poll_once(&self, rt: &AdapterRuntime) -> bool {
        let requests = {
            let guard = self.state.lock();
            self.codec.poll_requests(&guard)
        };
        let mut failure: Option<String> = None;
        for request in requests {
            // Taken before the read goes out: a command sent after this makes its answer stale.
            let stamp = self.fence.lock().read_started();
            let input = match self.link.exchange(&request).await {
                Ok(body) => TplinkInput::Poll {
                    purpose: request.purpose,
                    body,
                },
                Err(err) => {
                    let message = err.to_string();
                    failure.get_or_insert_with(|| message.clone());
                    TplinkInput::TransportFailed {
                        purpose: request.purpose,
                        message,
                    }
                }
            };
            let effects = self.reduce(input);
            self.apply_poll_effects(rt, stamp, effects);
        }
        match failure {
            None => {
                match self.answered_otherwise() {
                    Some(sentence) => rt.answered_otherwise(sentence),
                    None => rt.connected(),
                }
                true
            }
            Some(reason) => {
                rt.not_connected(reason);
                false
            }
        }
    }
}

/// What a family is called in the form's Type list.
fn family_words(family: TplinkFamily) -> (&'static str, &'static str) {
    match family {
        TplinkFamily::Plug => ("a plug or switch", "Plug or switch"),
        TplinkFamily::Outlet => ("a power strip", "Power strip"),
        TplinkFamily::Dimmer => ("a dimmer", "Dimmer"),
        TplinkFamily::Bulb => ("a bulb", "Bulb"),
    }
}

/// The status sentence for a device that answered as `answered` but was entered as `entered`.
fn answered_otherwise_sentence(answered: TplinkFamily, entered: TplinkFamily) -> String {
    let (answered_words, answered_type) = family_words(answered);
    let (entered_words, _) = family_words(entered);
    format!(
        "It answered as {answered_words}, not {entered_words}: change its type to {answered_type} in the integration's settings"
    )
}

/// The refusal for a command to a device that has not answered yet.
fn not_answered_yet() -> SdkError {
    SdkError::handler("not_connected", "the device has not answered yet")
}

fn names(tags: &[SchemaTag]) -> Vec<SchemaName> {
    tags.iter()
        .filter_map(|tag| SchemaName::parse(tag.as_str()).ok())
        .collect()
}

fn relative_key(path: &str, prefix: &str) -> SdkResult<ThingKey> {
    let stripped = path
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| {
            SdkError::handler("unknown_thing", format!("{path} is not under {prefix}"))
        })?;
    ThingKey::new(stripped).map_err(|err| SdkError::handler("unknown_thing", err.to_string()))
}

async fn handle_command(req: RequestContext, shared: Arc<Shared>) -> SdkResult<HandlerResponse> {
    let key = relative_key(req.path().as_str(), &shared.prefix)?;
    if !shared.has_answered() {
        return Err(not_answered_yet());
    }
    let schema = schema_tag(req.schema())?;
    let effects = shared.reduce(TplinkInput::Command {
        key: key.clone(),
        schema,
        payload: req.payload().clone(),
    });

    let mut plan: Option<CommandPlan> = None;
    for effect in effects {
        match effect {
            TplinkEffect::SendRequest { plan: next } => plan = Some(next),
            TplinkEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected command effect"),
        }
    }
    let plan = plan.ok_or_else(|| {
        SdkError::Protocol("the codec produced no request for this command".to_string())
    })?;

    let stamp = shared.fence.lock().command_started(key.as_str());
    let body = match shared.link.exchange(&plan.request).await {
        Ok(body) => body,
        Err(err) => {
            let _ = shared.fence.lock().command_settled(key.as_str(), stamp);
            return Err(err);
        }
    };
    // False when a newer command to this Thing went out meanwhile: its answer, not this one,
    // describes the device now, so this one is answered but not published.
    let publish = shared.fence.lock().command_settled(key.as_str(), stamp);
    let effects = shared.reduce(TplinkInput::CommandReply { plan, body });

    let mut response: Option<HandlerResponse> = None;
    for effect in effects {
        match effect {
            TplinkEffect::EmitFact {
                key: fact_key,
                schema,
                payload,
            } => {
                let name = schema_name(schema.as_str())?;
                if fact_key == key {
                    if publish {
                        req.emit_fact_caused_by(name, payload)?;
                    }
                } else if !shared.fence.lock().is_current(fact_key.as_str(), stamp) {
                    continue;
                } else if let Some(handle) = req.runtime.thing(shared.bus_path(&fact_key)) {
                    handle.emit(name, payload)?;
                }
            }
            TplinkEffect::Respond {
                schema, payload, ..
            } => {
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    payload,
                ));
            }
            TplinkEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            TplinkEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "A TP-Link command ran into a problem");
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected reply effect"),
        }
    }

    response.ok_or_else(|| {
        SdkError::Protocol("the codec produced no response for this command".to_string())
    })
}

async fn run_poll_loop(rt: AdapterRuntime, shared: Arc<Shared>, base: Duration) -> SdkResult<()> {
    let base = base.max(MIN_POLL_INTERVAL);
    let mut interval = base;
    let mut failures = 0u32;
    let mut shutdown = rt.shutdown();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(interval) => {}
        }
        if rt.is_shutdown() {
            break;
        }

        if shared.poll_once(&rt).await {
            failures = 0;
            interval = base;
        } else {
            failures = failures.saturating_add(1);
            let steps = failures.min(MAX_POLL_BACKOFF_STEPS);
            let factor = 1u32 << steps;
            interval = base.saturating_mul(factor).min(MAX_POLL_INTERVAL);
        }
    }
    Ok(())
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a convenience entrypoint for hosts that have not yet wired their shared
/// [`VaultStore`]. Because that vault holds no sealed secret, a KLAP device fails closed with
/// `credentials_unavailable` rather than leaking a credential. Real deployments must pass their
/// host-owned vault to [`build_tplink_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`TplinkConfig::validate`], from schema validation, or from building the
/// adapter app.
pub fn build_tplink_adapter(config: TplinkConfig) -> SdkResult<Arc<AdapterApp>> {
    build_tplink_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`TplinkConfig::validate`], from schema validation, from resolving the
/// declared secret handle, or from building the adapter app.
pub fn build_tplink_adapter_with_vault(
    config: TplinkConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let registered = tplink_schemas();
    validate_schemas(&registered)?;

    let credentials = resolve_credentials(&config, &vault)?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let shared = Arc::new(Shared {
        state: Mutex::new(TplinkState::default()),
        link: Link::new(&config, credentials),
        codec: config.codec(),
        prefix,
        entered: config.entered,
        fence: Mutex::new(StateFence::new()),
    });

    let mut builder = AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .register_schemas(registered)
        .egress_local_only(config.egress_cidrs.clone());

    for tag in EMITTED_TAGS {
        builder = builder.emit_schema(schema_name(tag)?);
    }
    for tag in ACCEPTED_TAGS {
        let name = schema_name(tag)?;
        let handler_shared = Arc::clone(&shared);
        builder = builder.on_request_json(
            &glob,
            totem_adapter_sdk::totem_core::SchemaPattern::Exact(name),
            move |req| {
                let shared = Arc::clone(&handler_shared);
                async move { handle_command(req, shared).await }
            },
        )?;
    }

    let init_shared = Arc::clone(&shared);
    let run_shared = Arc::clone(&shared);
    let poll_interval = config.poll_interval;
    let app = builder
        .on_init(move |rt| {
            let shared = Arc::clone(&init_shared);
            async move {
                // The device the person entered exists from the start, under the name they
                // gave it, whether or not it answers.
                shared.mount_entered(&rt);
                // A device that is offline at start-up must not stop the adapter from becoming
                // ready: the poll loop retries with backoff and the operator sees a diagnostic.
                if !shared.poll_once(&rt).await {
                    tracing::warn!(
                        "initial TP-Link poll did not complete; retrying on the poll interval"
                    );
                }
                Ok(())
            }
        })
        .on_run(move |rt| {
            let shared = Arc::clone(&run_shared);
            async move { run_poll_loop(rt, shared, poll_interval).await }
        })
        .build()?;

    Ok(Arc::new(app))
}

/// Resolves the KLAP credential from an explicit value or the declared vault handle.
fn resolve_credentials(
    config: &TplinkConfig,
    vault: &Arc<VaultStore>,
) -> SdkResult<Option<KlapCredentials>> {
    if let Some(credentials) = config.credentials.clone() {
        return Ok(Some(credentials));
    }
    let Some(handle) = config.secret_handle.as_deref() else {
        return Ok(None);
    };
    let name = normalize_secret_name(handle)
        .map_err(|err| SdkError::handler("invalid_secret_handle", err.to_string()))?;
    let principal = PrincipalId::new(format!("/adapters/{}", config.name))
        .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
    let entry = vault
        .get(&principal, name)
        .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?
        .ok_or_else(|| {
            SdkError::handler(
                "credentials_unavailable",
                "the declared secret handle holds no sealed credential",
            )
        })?;
    let raw = entry
        .value
        .as_str()
        .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?;
    parse_credentials(raw).map(Some).ok_or_else(|| {
        SdkError::handler(
            "credentials_unavailable",
            "the sealed credential is not a username/password pair",
        )
    })
}

/// Reads a sealed credential as `{"username": "...", "password": "..."}` or `username:password`.
///
/// The error a caller sees never echoes the value.
fn parse_credentials(raw: &str) -> Option<KlapCredentials> {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        let username = value.get("username")?.as_str()?.to_string();
        let password = value.get("password")?.as_str()?.to_string();
        if username.is_empty() || password.is_empty() {
            return None;
        }
        return Some(KlapCredentials { username, password });
    }
    let (username, password) = raw.split_once(':')?;
    if username.is_empty() || password.is_empty() {
        return None;
    }
    Some(KlapCredentials {
        username: username.to_string(),
        password: password.to_string(),
    })
}

/// Sends one Kasa discovery probe and collects the replies.
///
/// The probe is a headerless XOR-encoded `get_sysinfo` datagram. `target` defaults to the IPv4
/// limited-broadcast address on [`discovery::KASA_DISCOVERY_PORT`]. Every reply is decoded by
/// [`discovery::parse_kasa_discovery_response`], so the function returns device documents rather
/// than raw bytes.
///
/// # Errors
///
/// [`SdkError::Io`] when the socket cannot be bound or the probe cannot be sent.
pub async fn discover_kasa_devices(
    target: Option<SocketAddr>,
    timeout: Duration,
    max_devices: usize,
) -> SdkResult<Vec<(SocketAddr, DiscoveredDevice)>> {
    let target = target.unwrap_or_else(|| {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::BROADCAST),
            discovery::KASA_DISCOVERY_PORT,
        )
    });
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let socket = UdpSocket::bind(bind).await?;
    if target.ip().is_ipv4() {
        let _ = socket.set_broadcast(true);
    }
    socket
        .send_to(&discovery::kasa_discovery_probe(), target)
        .await?;

    let mut found: Vec<(SocketAddr, DiscoveredDevice)> = Vec::new();
    let mut buffer = vec![0u8; xor::MAX_FRAME_BYTES + 1];
    let deadline = tokio::time::Instant::now() + timeout;

    while found.len() < max_devices {
        let received = match tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
        {
            Ok(Ok(received)) => received,
            Ok(Err(err)) => return Err(SdkError::Io(err)),
            Err(_) => break,
        };
        let (read, source) = received;
        let Ok(device) = discovery::parse_kasa_discovery_response(&buffer[..read]) else {
            continue;
        };
        if found.iter().any(|(known, _)| *known == source) {
            continue;
        }
        found.push((source, device));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_name_the_transport() {
        let kasa = TplinkConfig::kasa("192.168.0.20").unwrap();
        assert_eq!(kasa.name, "tplink-kasa");
        assert_eq!(kasa.owned_prefix, "/tplink-kasa");
        assert_eq!(kasa.port, net_policy::DEFAULT_KASA_PORT);
        assert_eq!(kasa.kasa_datagram, KasaDatagram::Tcp);

        let klap = TplinkConfig::klap("192.168.0.21").unwrap();
        assert_eq!(klap.port, net_policy::DEFAULT_KLAP_PORT);
        assert_eq!(klap.transport, TplinkTransport::Klap);
    }

    #[test]
    fn a_public_host_or_zero_port_is_refused() {
        assert!(TplinkConfig::kasa("203.0.113.5").is_err());
        assert!(TplinkConfig::kasa("192.168.0.20:9999").is_err());
        assert!(TplinkConfig::kasa("192.168.0.20")
            .unwrap()
            .with_port(0)
            .validate()
            .is_err());
        assert!(TplinkConfig::kasa("192.168.0.20")
            .unwrap()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
    }

    #[test]
    fn a_raw_credential_is_refused_as_a_secret_handle() {
        let config = TplinkConfig::klap("192.168.0.21").unwrap();
        assert!(config.clone().with_secret_handle("hunter2").is_err());
        assert!(config
            .clone()
            .with_secret_handle("secret://tplink-account")
            .is_ok());
        assert!(config.with_secret_handle("secret://bad name").is_err());
    }

    #[test]
    fn credentials_never_appear_in_a_debug_render() {
        let credentials = KlapCredentials {
            username: "owner@example.test".to_string(),
            password: "correct horse".to_string(),
        };
        let rendered = format!("{credentials:?}");
        assert!(!rendered.contains("owner@example.test"));
        assert!(!rendered.contains("correct horse"));
    }

    #[test]
    fn sealed_credentials_parse_from_json_or_a_pair() {
        let from_json =
            parse_credentials(r#"{"username":"owner@example.test","password":"pw"}"#).unwrap();
        assert_eq!(from_json.username, "owner@example.test");
        assert_eq!(from_json.password, "pw");

        let from_pair = parse_credentials("owner@example.test:pw").unwrap();
        assert_eq!(from_pair.password, "pw");

        assert!(parse_credentials("no-colon").is_none());
        assert!(parse_credentials(":pw").is_none());
        assert!(parse_credentials(r#"{"username":"only"}"#).is_none());
    }

    #[test]
    fn schemas_cover_every_tag_and_keep_barriers_critical() {
        let registered = tplink_schemas();
        validate_schemas(&registered).unwrap();
        let names: Vec<String> = registered
            .iter()
            .map(|schema| schema.name.as_str().to_string())
            .collect();
        for tag in EMITTED_TAGS {
            assert!(
                names.iter().any(|name| name == tag),
                "{tag} must be registered"
            );
        }

        let downgraded = Schema::new(
            SchemaName::parse("cover@1").unwrap(),
            serde_json::json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard);
        assert!(validate_schemas(&[downgraded]).is_err());
    }

    #[test]
    fn a_codec_key_becomes_a_bus_path_under_the_prefix() {
        let config = TplinkConfig::kasa("192.168.0.20")
            .unwrap()
            .with_owned_prefix("/tplink/bench");
        let key = ThingKey::new("switch/0").unwrap();
        assert_eq!(config.bus_path(&key), "/tplink/bench/switch/0");
        assert_eq!(
            relative_key("/tplink/bench/switch/0", "/tplink/bench").unwrap(),
            key
        );
        assert!(relative_key("/elsewhere/switch/0", "/tplink/bench").is_err());
    }

    #[test]
    fn the_codec_follows_the_configuration() {
        let config = TplinkConfig::klap("192.168.0.21")
            .unwrap()
            .with_family(TplinkFamily::Bulb)
            .with_power_unit(PowerUnit::Watts)
            .with_request_time_mils(Some(1_700_000_000_000))
            .with_transition_ms(60_000);
        let codec = config.codec();
        assert_eq!(codec.transport(), TplinkTransport::Klap);
        assert_eq!(codec.family(), Some(TplinkFamily::Bulb));
        let requests = codec.poll_requests(&TplinkState::default());
        assert!(requests[0].json.contains("requestTimeMils"));
    }
}
