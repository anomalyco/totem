//! Host-side shell for the pure HVAC codec.
//!
//! Everything in this module is host policy and I/O; every decision about *what* to send and
//! *what a reply means* lives in [`crate::codec`], [`crate::midea`], [`crate::venstar`],
//! [`crate::comfort`], [`crate::http`] and [`crate::net_policy`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN device
//!   ([`crate::net_policy`] plus a resolved-address check against the declared egress CIDRs);
//! - opens one short-lived TCP connection per exchange — a framed Midea request or one HTTP
//!   request to a Venstar controller;
//! - folds each reply into the codec, then performs the effects the codec returns: mounts, Facts,
//!   correlated Responses and diagnostics;
//! - polls on a bounded interval with exponential backoff, and never fails readiness because a
//!   device happened to be offline at start-up.
//!
//! # Credentials
//!
//! A Midea v2 unit needs a per-device token and AES key. The credential reaches this module
//! either as an opaque `secret://` vault handle (preferred) or as an explicit [`MideaKeys`] value
//! for tests and single-operator deployments. It is never written to a log line, never placed in
//! a URL and never echoed in an error. The pure codec holds it only as a value; see
//! [`crate::midea::MideaKeys`].
//!
//! # LAN-only egress
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list on the actual dial: every address a name resolves to must fall inside
//! it, so a DNS answer cannot redirect the adapter to a public or cloud-metadata address after
//! configuration time. The socket is then opened against the validated address, not the name.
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

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
use totem_adapter_sdk::totem_core::{PrincipalId, SafetyClass, Schema, SchemaName, SchemaPattern};
use totem_adapter_sdk::{
    schemas, AdapterApp, AdapterRuntime, FenceStamp, HandlerResponse, RequestContext, SdkError,
    SdkResult, StateFence,
};
use totem_adapter_vault::network::ip_in_cidrs;
use totem_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    is_critical_schema_tag, CommandPlan, HvacCodec, HvacEffect, HvacInput, HvacKind, HvacState,
    WireRequest, HUMIDITY_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG, THERMAL_COMFORT_SCHEMA_TAG,
    THERMOSTAT_SCHEMA_TAG,
};
use crate::http;
use crate::midea::{MideaKeys, MideaVersion};
use crate::net_policy;
use crate::venstar::VenstarUnit;

/// Local-network CIDRs a controller typically lives on.
///
/// Loopback is included so a simulated device in a test can be reached; the three RFC 1918
/// blocks are the ranges a home network actually uses. A deployment should narrow this to the
/// subnet its equipment sits on.
pub const DEFAULT_HVAC_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Default interval between polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Smallest poll interval this adapter will run, whatever a configuration asks for.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Largest poll interval backoff may reach.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(600);

/// How many times a failing poll interval may double before it is capped.
pub const MAX_POLL_BACKOFF_STEPS: u32 = 4;

/// Default per-exchange timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// A device address plus the protocol it speaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HvacTarget {
    /// A Midea / MrCool / Carrier LAN air conditioner.
    MideaAc {
        /// Device host: a private IPv4 literal or a hostname the shell resolves.
        host: String,
        /// Device TCP port.
        port: u16,
    },
    /// A Venstar ColorTouch / Explorer controller.
    Venstar {
        /// Device host: a private IPv4 literal or a hostname the shell resolves.
        host: String,
        /// Device HTTP port.
        port: u16,
    },
}

impl HvacTarget {
    /// The configured host.
    #[must_use]
    pub fn host(&self) -> &str {
        match self {
            Self::MideaAc { host, .. } | Self::Venstar { host, .. } => host,
        }
    }

    /// The configured port.
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::MideaAc { port, .. } | Self::Venstar { port, .. } => *port,
        }
    }

    /// The protocol.
    #[must_use]
    pub fn kind(&self) -> HvacKind {
        match self {
            Self::MideaAc { .. } => HvacKind::MideaAc,
            Self::Venstar { .. } => HvacKind::Venstar,
        }
    }

    /// Replaces the port, keeping the host and protocol.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        match &mut self {
            Self::MideaAc { port: current, .. } | Self::Venstar { port: current, .. } => {
                *current = port
            }
        }
        self
    }
}

/// The usual HVAC deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`HvacConfig::validate`] runs again
/// on every builder that can change a security-relevant field and inside
/// [`build_hvac_adapter_with_vault`]. Mutating a field after construction therefore cannot
/// smuggle a public host or a zero port past the LAN rule.
#[derive(Debug, Clone)]
pub struct HvacConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// The device address and protocol.
    pub target: HvacTarget,
    /// Midea protocol version. Ignored for a Venstar target.
    pub midea_version: MideaVersion,
    /// Preferred Venstar unit before the controller reports one.
    pub venstar_unit: Option<VenstarUnit>,
    /// CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
    /// Opaque vault handle holding a Midea v2 token/key pair, when one is used.
    pub secret_handle: Option<String>,
    /// An explicit Midea v2 token/key pair, for tests and single-operator deployments.
    pub midea_keys: Option<MideaKeys>,
}

impl HvacConfig {
    /// A configuration for a Midea LAN air conditioner on its default port.
    ///
    /// # Errors
    ///
    /// Whatever [`HvacConfig::validate`] reports.
    pub fn midea(host: impl Into<String>) -> SdkResult<Self> {
        Self::new(HvacKind::MideaAc, host)
    }

    /// A configuration for a Venstar controller on its default HTTP port.
    ///
    /// # Errors
    ///
    /// Whatever [`HvacConfig::validate`] reports.
    pub fn venstar(host: impl Into<String>) -> SdkResult<Self> {
        Self::new(HvacKind::Venstar, host)
    }

    /// A configuration for one protocol, with that protocol's default port.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for an invalid host, port or name.
    pub fn new(kind: HvacKind, host: impl Into<String>) -> SdkResult<Self> {
        let host = host.into();
        let target = match kind {
            HvacKind::MideaAc => HvacTarget::MideaAc {
                host,
                port: net_policy::DEFAULT_MIDEA_PORT,
            },
            HvacKind::Venstar => HvacTarget::Venstar {
                host,
                port: net_policy::DEFAULT_VENSTAR_PORT,
            },
        };
        let config = Self {
            name: format!("hvac-{}", kind.as_str()),
            owned_prefix: format!("/hvac-{}", kind.as_str()),
            target,
            midea_version: MideaVersion::V3,
            venstar_unit: None,
            egress_cidrs: DEFAULT_HVAC_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            secret_handle: None,
            midea_keys: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name.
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
        self.target = self.target.with_port(port);
        self
    }

    /// Sets the Midea protocol version.
    #[must_use]
    pub fn with_midea_version(mut self, version: MideaVersion) -> Self {
        self.midea_version = version;
        self
    }

    /// Sets the preferred Venstar unit before the controller reports one.
    #[must_use]
    pub fn with_venstar_unit(mut self, unit: VenstarUnit) -> Self {
        self.venstar_unit = Some(unit);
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

    /// Declares an opaque vault handle holding a Midea v2 token/key pair.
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

    /// Declares an explicit Midea v2 token/key pair.
    #[must_use]
    pub fn with_midea_keys(mut self, keys: MideaKeys) -> Self {
        self.midea_keys = Some(keys);
        self
    }

    /// Re-checks every rule [`HvacConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for an empty name or prefix, a host that is not a private IPv4
    /// literal or a plain hostname, port `0`, an empty CIDR list, a malformed secret handle, or a
    /// Midea v2 target with no way to obtain its token/key pair.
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
        net_policy::validate_host(self.target.host())
            .map_err(|err| SdkError::handler("invalid_host", err.to_string()))?;
        net_policy::validate_port(self.target.port())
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
        if self.target.kind() == HvacKind::MideaAc
            && self.midea_version == MideaVersion::V2
            && self.midea_keys.is_none()
            && self.secret_handle.is_none()
        {
            return Err(SdkError::handler(
                "credentials_unavailable",
                "Midea v2 needs a token/key pair; declare with_secret_handle or with_midea_keys",
            ));
        }
        Ok(())
    }

    /// The pure codec this configuration and resolved key pair imply.
    #[must_use]
    pub fn codec(&self, keys: Option<MideaKeys>) -> HvacCodec {
        match self.target.kind() {
            HvacKind::MideaAc => {
                let codec = HvacCodec::midea(self.midea_version);
                match keys {
                    Some(keys) => codec.with_midea_keys(keys),
                    None => codec,
                }
            }
            HvacKind::Venstar => {
                let codec = HvacCodec::venstar();
                match self.venstar_unit {
                    Some(unit) => codec.with_venstar_unit(unit),
                    None => codec,
                }
            }
        }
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

/// Descriptor for `thermal_comfort@1` (retained, [`SafetyClass::Standard`]).
///
/// The payload carries the two inputs, the Magnus dew point, absolute humidity, an optional NOAA
/// heat index and an optional frost point, plus the documented mould-risk band.
#[must_use]
pub fn comfort_schema() -> Schema {
    Schema::new(
        SchemaName::parse(THERMAL_COMFORT_SCHEMA_TAG)
            .expect("static thermal_comfort@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": [
                "temperature_celsius",
                "humidity_percent",
                "dew_point_celsius",
                "absolute_humidity_gm3",
                "frost_risk",
                "mold_risk"
            ],
            "properties": {
                "temperature_celsius": { "type": "number" },
                "humidity_percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "dew_point_celsius": { "type": "number" },
                "heat_index_celsius": { "type": "number" },
                "absolute_humidity_gm3": { "type": "number", "minimum": 0.0 },
                "frost_point_celsius": { "type": "number" },
                "frost_risk": { "type": "boolean" },
                "mold_risk": { "type": "string", "enum": ["none", "low", "moderate", "high"] }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Psychrometric dew point, heat index, absolute humidity, frost point and mould risk",
    )
}

/// Every schema this adapter emits and accepts.
#[must_use]
pub fn hvac_schemas() -> Vec<Schema> {
    vec![
        schemas::thermostat_schema(),
        schemas::temperature_schema(),
        schemas::humidity_schema(),
        comfort_schema(),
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
const ACCEPTED_TAGS: &[&str] = &[THERMOSTAT_SCHEMA_TAG];

/// Every schema tag this adapter emits.
const EMITTED_TAGS: &[&str] = &[
    THERMOSTAT_SCHEMA_TAG,
    TEMPERATURE_SCHEMA_TAG,
    HUMIDITY_SCHEMA_TAG,
    THERMAL_COMFORT_SCHEMA_TAG,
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
    cidrs: Vec<String>,
    timeout: Duration,
}

impl Link {
    fn new(config: &HvacConfig) -> Self {
        Self {
            host: config.target.host().to_string(),
            port: config.target.port(),
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
        }
    }

    async fn exchange(&self, request: &WireRequest) -> SdkResult<Vec<u8>> {
        let addr = resolve_lan_addr(&self.host, self.port, &self.cidrs).await?;
        match request {
            WireRequest::Midea { frame, .. } => self.midea(addr, frame).await,
            WireRequest::Http {
                verb, path, body, ..
            } => {
                let body = body.as_deref().map(str::as_bytes);
                let bytes = http::encode_request(&self.host, *verb, path, body)
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                let response = self.http(addr, &bytes).await?;
                let parsed = http::parse_response(&response)
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                if parsed.status != 200 {
                    return Err(SdkError::HttpStatus {
                        status: parsed.status,
                        detail: format!("{path} rejected"),
                    });
                }
                Ok(parsed.body)
            }
        }
    }

    async fn midea(&self, addr: SocketAddr, frame: &[u8]) -> SdkResult<Vec<u8>> {
        let mut stream = connect(addr, self.timeout).await?;
        write_all(&mut stream, frame, self.timeout).await?;

        let mut header = [0u8; 3];
        read_exact(&mut stream, &mut header, self.timeout).await?;
        if header[..2] != crate::midea::FRAME_SYNC {
            return Err(SdkError::Protocol(
                "device reply does not start with 0x5A5A".to_string(),
            ));
        }
        let mut body = vec![0u8; header[2] as usize];
        read_exact(&mut stream, &mut body, self.timeout).await?;

        let mut reply = Vec::with_capacity(3 + body.len());
        reply.extend_from_slice(&header);
        reply.extend_from_slice(&body);
        Ok(reply)
    }

    async fn http(&self, addr: SocketAddr, request: &[u8]) -> SdkResult<Vec<u8>> {
        let mut stream = connect(addr, self.timeout).await?;
        write_all(&mut stream, request, self.timeout).await?;
        read_http_response(&mut stream, self.timeout).await
    }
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

/// Reads until a complete HTTP response has arrived, or a bound is hit.
async fn read_http_response(stream: &mut TcpStream, timeout: Duration) -> SdkResult<Vec<u8>> {
    let cap = http::MAX_HEADER_BYTES + http::MAX_BODY_BYTES;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    loop {
        if http::parse_response(&buffer).is_ok() {
            return Ok(buffer);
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
                .map(|_| buffer)
                .map_err(|err| SdkError::Protocol(format!("incomplete HTTP response: {err}")));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Shared shell state: the codec's state behind a lock, plus the link.
struct Shared {
    state: Mutex<HvacState>,
    link: Link,
    codec: HvacCodec,
    prefix: String,
    /// Orders polls and commands per Thing so an older answer is never published over a newer
    /// one; see the module documentation.
    fence: Mutex<StateFence>,
}

impl Shared {
    fn reduce(&self, input: HvacInput) -> Vec<HvacEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    /// Performs the effects of a poll: mounts, Facts and diagnostics.
    fn apply_poll_effects(&self, rt: &AdapterRuntime, stamp: FenceStamp, effects: Vec<HvacEffect>) {
        for effect in effects {
            match effect {
                HvacEffect::MountThing {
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
                        tracing::warn!(path = %path, error = %err, "Could not add a heating or cooling device to the hub");
                    }
                }
                HvacEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    if !self.fence.lock().is_current(key.as_str(), stamp) {
                        tracing::debug!(key = %key.as_str(), "dropping a stale poll answer");
                        continue;
                    }
                    let path = self.bus_path(&key);
                    match rt.thing(&path) {
                        Some(handle) => {
                            if let Ok(name) = schema_name(schema.as_str()) {
                                if let Err(err) = handle.emit(name, payload) {
                                    tracing::warn!(path = %path, error = %err, "Could not publish a heating or cooling reading");
                                }
                            }
                        }
                        None => {
                            tracing::debug!(path = %path, "no mounted thing for an HVAC fact")
                        }
                    }
                }
                HvacEffect::RemoveThing { key } => {
                    // Totem's adapter API has no unmount, so a vanished surface is reported
                    // rather than silently forgotten; the codec keeps describing the removal so
                    // a host that can unmount is able to.
                    tracing::info!(path = %self.bus_path(&key), "an HVAC surface is no longer reported by the device");
                }
                HvacEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "The heating or cooling device reported a problem");
                }
                HvacEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected rejection during a poll");
                }
                HvacEffect::SendRequest { .. } | HvacEffect::Respond { .. } => {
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
        if requests.is_empty() {
            tracing::warn!("The heating or cooling device has nothing to ask for");
            return false;
        }
        let mut failure: Option<String> = None;
        for request in requests {
            let purpose = request.purpose();
            // Taken before the read goes out: a command sent after this makes its answer stale.
            let stamp = self.fence.lock().read_started();
            let input = match self.link.exchange(&request).await {
                Ok(body) => HvacInput::Poll { purpose, body },
                Err(err) => {
                    failure.get_or_insert_with(|| err.to_string());
                    HvacInput::TransportFailed {
                        purpose,
                        message: err.to_string(),
                    }
                }
            };
            let effects = self.reduce(input);
            self.apply_poll_effects(rt, stamp, effects);
        }
        match failure {
            None => {
                match self.codec.answered_otherwise(&self.state.lock()) {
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
    if shared.state.lock().climate.is_none() {
        return Err(SdkError::handler("not_connected", "the device has not answered yet"));
    }
    let schema = schema_tag(req.schema())?;
    let effects = shared.reduce(HvacInput::Command {
        key: key.clone(),
        schema,
        payload: req.payload().clone(),
    });

    let mut plan: Option<CommandPlan> = None;
    for effect in effects {
        match effect {
            HvacEffect::SendRequest { plan: next } => plan = Some(next),
            HvacEffect::Rejected { code, message } => {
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
    let effects = shared.reduce(HvacInput::CommandReply { plan, body });

    let mut response: Option<HandlerResponse> = None;
    for effect in effects {
        match effect {
            HvacEffect::EmitFact {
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
            HvacEffect::Respond {
                schema, payload, ..
            } => {
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    payload,
                ));
            }
            HvacEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            HvacEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "A heating or cooling command ran into a problem");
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
/// [`VaultStore`]. Because that vault holds no sealed secret, a Midea v2 device fails closed with
/// `credentials_unavailable` rather than leaking a credential. Real deployments must pass their
/// host-owned vault to [`build_hvac_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`HvacConfig::validate`], from schema validation, or from building the
/// adapter app.
pub fn build_hvac_adapter(config: HvacConfig) -> SdkResult<Arc<AdapterApp>> {
    build_hvac_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`HvacConfig::validate`], from schema validation, from resolving the
/// declared secret handle, or from building the adapter app.
pub fn build_hvac_adapter_with_vault(
    config: HvacConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let registered = hvac_schemas();
    validate_schemas(&registered)?;

    let keys = resolve_midea_keys(&config, &vault)?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let shared = Arc::new(Shared {
        state: Mutex::new(HvacState::default()),
        link: Link::new(&config),
        codec: config.codec(keys),
        prefix,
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
        builder = builder.on_request_json(&glob, SchemaPattern::Exact(name), move |req| {
            let shared = Arc::clone(&handler_shared);
            async move { handle_command(req, shared).await }
        })?;
    }

    let init_shared = Arc::clone(&shared);
    let run_shared = Arc::clone(&shared);
    let poll_interval = config.poll_interval;
    let app = builder
        .on_init(move |rt| {
            let shared = Arc::clone(&init_shared);
            async move {
                // The unit the person entered exists from the start, under the name they gave
                // it, whether or not it answers.
                let stamp = shared.fence.lock().read_started();
                shared.apply_poll_effects(&rt, stamp, shared.codec.entered_mounts());
                // A device that is offline at start-up must not stop the adapter from becoming
                // ready: the poll loop retries with backoff and the operator sees a diagnostic.
                if !shared.poll_once(&rt).await {
                    tracing::warn!(
                        "initial HVAC poll did not complete; retrying on the poll interval"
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

/// Resolves the Midea token/key pair from an explicit value or the declared vault handle.
fn resolve_midea_keys(
    config: &HvacConfig,
    vault: &Arc<VaultStore>,
) -> SdkResult<Option<MideaKeys>> {
    if config.target.kind() != HvacKind::MideaAc {
        return Ok(None);
    }
    if let Some(keys) = config.midea_keys.clone() {
        return Ok(Some(keys));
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
    MideaKeys::from_sealed_json(raw).map(Some).map_err(|_| {
        SdkError::handler(
            "credentials_unavailable",
            "the sealed credential is not a token/key pair",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::CLIMATE_KEY;
    use crate::midea::MideaKeys;

    fn keys() -> MideaKeys {
        MideaKeys::from_hex(
            "00112233445566778899aabbccddeeff",
            "ffeeddccbbaa99887766554433221100",
        )
        .unwrap()
    }

    #[test]
    fn defaults_validate_and_name_the_protocol() {
        let midea = HvacConfig::midea("192.168.0.50").unwrap();
        assert_eq!(midea.name, "hvac-midea");
        assert_eq!(midea.owned_prefix, "/hvac-midea");
        assert_eq!(midea.target.port(), net_policy::DEFAULT_MIDEA_PORT);

        let venstar = HvacConfig::venstar("192.168.0.51").unwrap();
        assert_eq!(venstar.name, "hvac-venstar");
        assert_eq!(venstar.target.port(), net_policy::DEFAULT_VENSTAR_PORT);
    }

    #[test]
    fn a_public_host_or_zero_port_is_refused() {
        assert!(HvacConfig::midea("203.0.113.5").is_err());
        assert!(HvacConfig::midea("192.168.0.50:6444").is_err());
        assert!(HvacConfig::midea("192.168.0.50")
            .unwrap()
            .with_port(0)
            .validate()
            .is_err());
        assert!(HvacConfig::midea("192.168.0.50")
            .unwrap()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
    }

    #[test]
    fn midea_v2_requires_a_key_source() {
        assert!(HvacConfig::midea("192.168.0.50")
            .unwrap()
            .with_midea_version(MideaVersion::V2)
            .validate()
            .is_err());
        assert!(HvacConfig::midea("192.168.0.50")
            .unwrap()
            .with_midea_version(MideaVersion::V2)
            .with_midea_keys(keys())
            .validate()
            .is_ok());
        assert!(HvacConfig::midea("192.168.0.50")
            .unwrap()
            .with_midea_version(MideaVersion::V2)
            .with_secret_handle("secret://midea-ac")
            .unwrap()
            .validate()
            .is_ok());
    }

    #[test]
    fn a_raw_credential_is_refused_as_a_secret_handle() {
        let config = HvacConfig::midea("192.168.0.50").unwrap();
        assert!(config.clone().with_secret_handle("hunter2").is_err());
        assert!(config
            .clone()
            .with_secret_handle("secret://midea-ac")
            .is_ok());
        assert!(config.with_secret_handle("secret://bad name").is_err());
    }

    #[test]
    fn keys_never_appear_in_a_debug_render() {
        let rendered = format!("{:?}", keys());
        assert!(!rendered.contains("00112233445566778899aabbccddeeff"));
        assert!(!rendered.contains("ffeeddccbbaa99887766554433221100"));
    }

    #[test]
    fn schemas_cover_every_tag_and_keep_barriers_critical() {
        let registered = hvac_schemas();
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
        let config = HvacConfig::midea("192.168.0.50")
            .unwrap()
            .with_owned_prefix("/hvac/bench");
        let key = ThingKey::new(CLIMATE_KEY).unwrap();
        assert_eq!(config.bus_path(&key), "/hvac/bench/climate/0");
        assert_eq!(
            relative_key("/hvac/bench/climate/0", "/hvac/bench").unwrap(),
            key
        );
        assert!(relative_key("/elsewhere/climate/0", "/hvac/bench").is_err());
    }

    #[test]
    fn the_codec_follows_the_configuration() {
        let v2 = HvacConfig::midea("192.168.0.50")
            .unwrap()
            .with_midea_version(MideaVersion::V2)
            .with_midea_keys(keys());
        let codec = v2.codec(Some(keys()));
        assert_eq!(codec.midea_version(), MideaVersion::V2);
        assert!(codec.credentials_ready());

        let venstar = HvacConfig::venstar("192.168.0.51")
            .unwrap()
            .with_venstar_unit(VenstarUnit::Celsius);
        assert_eq!(venstar.codec(None).kind(), HvacKind::Venstar);
    }
}
