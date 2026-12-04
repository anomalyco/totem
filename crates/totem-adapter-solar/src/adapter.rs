//! Host-side shell for the pure solar and smart-meter codec.
//!
//! Everything in this module is host policy and I/O; every decision about *what* to fetch and
//! *what a reply means* lives in [`crate::codec`], [`crate::envoy`], [`crate::modbus`],
//! [`crate::sunspec`] and [`crate::dsmr`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN device
//!   ([`crate::net_policy`] plus a resolved-address check against the declared egress CIDRs);
//! - performs the requests the codec describes: two local HTTP `GET`s for an Enphase gateway, a
//!   chain of Modbus TCP reads for a SunSpec device, one telegram read for a DSMR bridge;
//! - folds each reply into the codec, then performs the effects the codec returns: mounts, Facts
//!   and diagnostics;
//! - polls on a bounded interval with exponential backoff, and never fails readiness because a
//!   device happened to be offline at start-up.
//!
//! # One connection per poll cycle
//!
//! Modbus TCP servers are strict about connections: SolarEdge documents a **single** connection
//! and session, and SMA reaps an abandoned one only after two hours. A shell that opened a
//! socket per request would therefore lock itself out. One connection per poll cycle, reused for
//! every read in that cycle and dropped at the end, is both correct and simple: there is no
//! session to expire and no reconnect policy, and the server sees exactly one client.
//!
//! # Credentials
//!
//! An Enphase gateway running software 7 or later requires a bearer token on every local
//! request. The token reaches this module either as an opaque `secret://` vault handle
//! (preferred) or as an explicit [`BearerToken`] for tests and single-operator deployments. It is
//! placed in an `Authorization` header marked sensitive, never written to a log line, never
//! placed in a URL and never handed to the codec, which has no notion of a credential at all.
//!
//! # TLS
//!
//! An IQ Gateway serves HTTPS with its own certificate. [`SolarConfig::with_local_ca_pem`] pins
//! trust strictly to that certificate and disables the public root store, so a gateway's
//! self-signed certificate is accepted and nothing else is. Pinning by IP address requires the
//! certificate to carry a matching IP subject alternative name; a deployment that reaches its
//! gateway by `.local` name avoids that constraint.
//!
//! # LAN-only egress
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list on the actual dial: every address a name resolves to must fall inside
//! it, so a DNS answer cannot redirect the adapter to a public or cloud-metadata address after
//! configuration time. The socket is then opened against the validated address, not the name.
//! The HTTP path additionally runs through `totem-adapter-sdk`'s hardened client, which repeats
//! the check at connection time.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
use totem_adapter_sdk::totem_core::{PrincipalId, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, EgressPolicy, HttpClient, HttpClientConfig, SdkError, SdkResult,
};
use totem_adapter_vault::network::ip_in_cidrs;
use totem_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    is_critical_schema_tag, MeterRole, RequestPurpose, SolarCodec, SolarDialect, SolarEffect,
    SolarInput, SolarState, WireRequest, BATTERY_SCHEMA_TAG, ENERGY_SCHEMA_TAG, MAX_SCAN_EXCHANGES,
    POWER_SCHEMA_TAG,
};
use crate::dsmr;
use crate::modbus;
use crate::net_policy;

/// Local-network CIDRs a solar gateway, inverter or meter bridge typically lives on.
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

/// Consecutive failed poll cycles after which stale readings are withdrawn.
///
/// A meter that has been silent for this many intervals must stop publishing its last known
/// watts: an energy integrator would otherwise keep integrating a value the device stopped
/// reporting, which is worse than reporting nothing.
pub const MAX_STALE_POLLS: u32 = 4;

/// Default per-exchange timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// Every schema tag this adapter emits.
const EMITTED_TAGS: &[&str] = &[POWER_SCHEMA_TAG, ENERGY_SCHEMA_TAG, BATTERY_SCHEMA_TAG];

/// An Enphase local API bearer token.
///
/// The value never appears in a `Debug` render, so it cannot leak through a log line or an error
/// message that formats the configuration.
#[derive(Clone)]
pub struct BearerToken(String);

impl BearerToken {
    /// Wraps a raw token.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// The token text, for building an `Authorization` header.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the token carries no text.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BearerToken").field(&"<redacted>").finish()
    }
}

/// The usual deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`SolarConfig::validate`] runs
/// again on every builder that can change a security-relevant field and inside
/// [`build_solar_adapter_with_vault`]. Mutating a field after construction therefore cannot
/// smuggle a public host, a zero port or a foreign URL scheme past the LAN rule.
#[derive(Debug, Clone)]
pub struct SolarConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port.
    pub port: u16,
    /// Which local protocol the device speaks.
    pub dialect: SolarDialect,
    /// URL scheme for the Envoy dialect: `http` or `https`.
    pub scheme: String,
    /// SunSpec base register address.
    pub sunspec_base: u16,
    /// Modbus unit id.
    pub unit_id: u8,
    /// How a SunSpec meter's signed real power should be read.
    pub meter_role: MeterRole,
    /// CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
    /// Opaque vault handle holding the bearer token, when one is used.
    pub secret_handle: Option<String>,
    /// An explicit bearer token, for tests and single-operator deployments.
    pub bearer_token: Option<BearerToken>,
    /// PEM certificate(s) to pin for the Envoy dialect's TLS trust.
    pub local_ca_pem: Option<Vec<u8>>,
}

impl SolarConfig {
    /// A configuration for one dialect, with that dialect's default port and scheme.
    ///
    /// # Errors
    ///
    /// Whatever [`SolarConfig::validate`] reports.
    pub fn new(dialect: SolarDialect, host: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: format!("solar-{}", dialect.as_str()),
            owned_prefix: format!("/solar-{}", dialect.as_str()),
            host: host.into(),
            port: dialect.default_port(),
            dialect,
            scheme: "https".to_string(),
            sunspec_base: crate::codec::DEFAULT_SUNSPEC_BASE,
            unit_id: crate::codec::DEFAULT_MODBUS_UNIT_ID,
            meter_role: MeterRole::default(),
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            secret_handle: None,
            bearer_token: None,
            local_ca_pem: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// A configuration for an Enphase Envoy / IQ Gateway on its HTTPS port.
    ///
    /// # Errors
    ///
    /// Whatever [`SolarConfig::validate`] reports.
    pub fn envoy(host: impl Into<String>) -> SdkResult<Self> {
        Self::new(SolarDialect::Envoy, host)
    }

    /// A configuration for a SunSpec Modbus TCP device on port 502.
    ///
    /// # Errors
    ///
    /// Whatever [`SolarConfig::validate`] reports.
    pub fn sunspec(host: impl Into<String>) -> SdkResult<Self> {
        Self::new(SolarDialect::SunSpec, host)
    }

    /// A configuration for a DSMR P1 bridge on port 1502.
    ///
    /// # Errors
    ///
    /// Whatever [`SolarConfig::validate`] reports.
    pub fn dsmr(host: impl Into<String>) -> SdkResult<Self> {
        Self::new(SolarDialect::Dsmr, host)
    }

    /// Sets the adapter name.
    ///
    /// The default is per dialect, not per device, so a second device needs its own name or it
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

    /// Sets the URL scheme for the Envoy dialect.
    #[must_use]
    pub fn with_scheme(mut self, scheme: impl Into<String>) -> Self {
        self.scheme = scheme.into();
        self
    }

    /// Sets the SunSpec base register address.
    #[must_use]
    pub fn with_sunspec_base(mut self, base: u16) -> Self {
        self.sunspec_base = base;
        self
    }

    /// Sets the Modbus unit id.
    #[must_use]
    pub fn with_unit_id(mut self, unit_id: u8) -> Self {
        self.unit_id = unit_id;
        self
    }

    /// Declares how a SunSpec meter's signed real power should be read.
    #[must_use]
    pub fn with_meter_role(mut self, role: MeterRole) -> Self {
        self.meter_role = role;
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

    /// Declares an opaque vault handle holding the bearer token.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle is not a well-formed `secret://<name>` reference. A
    /// raw token pasted into configuration fails here, and the message never echoes it.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.secret_handle = Some(handle);
        Ok(self)
    }

    /// Declares an explicit bearer token.
    #[must_use]
    pub fn with_bearer_token(mut self, token: BearerToken) -> Self {
        self.bearer_token = Some(token);
        self
    }

    /// Pins TLS trust strictly to the supplied PEM certificate(s).
    #[must_use]
    pub fn with_local_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.local_ca_pem = Some(pem.into());
        self
    }

    /// Re-checks every rule [`SolarConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for an empty name or prefix, a host that is not a private IPv4
    /// literal or a plain hostname, port `0`, a scheme that is not `http` or `https`, an empty
    /// CIDR list, a unit id outside `1..=247`, or a malformed secret handle.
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
        net_policy::validate_scheme(&self.scheme)
            .map_err(|err| SdkError::handler("invalid_scheme", err.to_string()))?;
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "egress_cidrs must declare at least one local CIDR",
            ));
        }
        if self.unit_id == 0 || self.unit_id > modbus::MAX_UNIT_ID {
            return Err(SdkError::handler(
                "invalid_config",
                format!(
                    "unit_id must be an addressed device id in 1..={}",
                    modbus::MAX_UNIT_ID
                ),
            ));
        }
        if let Some(handle) = self.secret_handle.as_deref() {
            validate_secret_handle(handle)?;
        }
        Ok(())
    }

    /// The pure codec this configuration implies.
    #[must_use]
    pub fn codec(&self) -> SolarCodec {
        SolarCodec::new(self.dialect)
            .with_sunspec_base(self.sunspec_base)
            .with_unit_id(self.unit_id)
            .with_meter_role(self.meter_role)
    }

    /// The base URL an Envoy request is built from.
    ///
    /// Every component is validated configuration; the path is appended by the codec from a
    /// literal.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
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

/// The `role` vocabulary `totem-adapter-energy` accepts, spelled out so this adapter's
/// `power@1` and `energy@1` payloads validate against the same descriptor.
fn role_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "string",
        "enum": [
            "grid_import",
            "grid_export",
            "grid_net",
            "solar",
            "battery_charge",
            "battery_discharge",
            "battery_net",
            "ev_charger"
        ]
    })
}

/// Descriptor for `power@1` (retained, [`SafetyClass::Standard`]).
///
/// The shape matches `totem-adapter-energy`'s own `power@1`, so a Fact emitted here is accepted
/// downstream without translation.
#[must_use]
pub fn power_schema() -> Schema {
    Schema::new(
        SchemaName::parse(POWER_SCHEMA_TAG).expect("static power@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number" },
                "role": role_schema(),
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous electrical power in watts, with an optional energy role")
}

/// Descriptor for `energy@1` (retained, [`SafetyClass::Standard`]).
///
/// The shape matches `totem-adapter-energy`'s own `energy@1`.
#[must_use]
pub fn energy_schema() -> Schema {
    Schema::new(
        SchemaName::parse(ENERGY_SCHEMA_TAG).expect("static energy@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["kwh"],
            "properties": {
                "kwh": { "type": "number", "minimum": 0.0 },
                "cumulative": { "type": "boolean", "default": true },
                "role": role_schema(),
                "timestamp": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Metered energy in kilowatt-hours, read as a monotonic counter")
}

/// Descriptor for `battery@1` (retained, [`SafetyClass::Standard`]).
///
/// This adapter's own home-battery schema. `level` is the normalized state of charge; `percent`,
/// `watts` and `charging` are added when battery power is known.
#[must_use]
pub fn battery_schema() -> Schema {
    Schema::new(
        SchemaName::parse(BATTERY_SCHEMA_TAG).expect("static battery@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["level"],
            "properties": {
                "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "percent": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "watts": { "type": "number" },
                "charging": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Home battery state of charge, with power and direction when known")
}

/// Every schema this adapter emits.
#[must_use]
pub fn solar_schemas() -> Vec<Schema> {
    vec![power_schema(), energy_schema(), battery_schema()]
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

fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag)
        .map_err(|err| SdkError::Protocol(format!("invalid schema tag {tag}: {err}")))
}

fn names(tags: &[SchemaTag]) -> Vec<SchemaName> {
    tags.iter()
        .filter_map(|tag| SchemaName::parse(tag.as_str()).ok())
        .collect()
}

/// One resolved endpoint plus everything the shell needs to talk to it.
struct Link {
    host: String,
    port: u16,
    cidrs: Vec<String>,
    timeout: Duration,
    base_url: String,
    http: Option<HttpClient>,
}

impl Link {
    fn new(config: &SolarConfig, token: Option<BearerToken>) -> SdkResult<Self> {
        let http = if config.dialect == SolarDialect::Envoy {
            Some(build_http_client(config, token)?)
        } else {
            None
        };
        Ok(Self {
            host: config.host.clone(),
            port: config.port,
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
            base_url: config.base_url(),
            http,
        })
    }

    /// Resolves the host and requires every answer to fall inside the declared local CIDRs.
    ///
    /// Failing closed on *any* out-of-policy answer is what stops a DNS rebind: the adapter never
    /// dials a name, only an address it has already checked.
    async fn resolve(&self) -> SdkResult<SocketAddr> {
        let addresses: Vec<SocketAddr> = match self.host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, self.port)],
            Err(_) => tokio::net::lookup_host((self.host.as_str(), self.port))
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
            if !ip_in_cidrs(address.ip(), &self.cidrs) {
                return Err(SdkError::EgressDenied(format!(
                    "resolved address {} is outside the declared local CIDRs",
                    address.ip()
                )));
            }
        }
        Ok(first)
    }

    async fn connect(&self) -> SdkResult<TcpStream> {
        let addr = self.resolve().await?;
        tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| SdkError::Timeout(format!("connect to {addr} timed out")))?
            .map_err(SdkError::Io)
    }

    /// Fetches one local HTTP document.
    async fn http_get(&self, path: &str) -> SdkResult<Vec<u8>> {
        let client = self
            .http
            .as_ref()
            .ok_or_else(|| SdkError::Protocol("no HTTP client for this dialect".to_string()))?;
        let url = format!("{}{}", self.base_url, path);
        // The response is re-encoded rather than handed over raw: the codec parses JSON either
        // way, and this keeps the shell free of any HTTP client type of its own.
        let document: serde_json::Value = client.get_json(&url).await?;
        Ok(serde_json::to_vec(&document).unwrap_or_else(|_| b"null".to_vec()))
    }

    /// Performs one Modbus Read Holding Registers exchange on an open connection.
    async fn modbus_read(
        &self,
        stream: &mut TcpStream,
        transaction_id: u16,
        unit_id: u8,
        start: u16,
        quantity: u16,
    ) -> SdkResult<Vec<u16>> {
        let frame = modbus::encode_read_holding_registers(transaction_id, unit_id, start, quantity)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        write_all(stream, &frame, self.timeout).await?;

        let mut header = [0u8; modbus::MBAP_HEADER_LEN];
        read_exact(stream, &mut header, self.timeout).await?;
        let parsed = modbus::parse_mbap_header(&header)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        let declared = parsed.adu_len();
        if !(modbus::MBAP_HEADER_LEN..=modbus::MAX_ADU_BYTES).contains(&declared) {
            return Err(SdkError::Protocol(format!(
                "the device declared a {declared}-byte Modbus frame"
            )));
        }
        let mut rest = vec![0u8; declared - modbus::MBAP_HEADER_LEN];
        read_exact(stream, &mut rest, self.timeout).await?;

        let mut full = header.to_vec();
        full.extend_from_slice(&rest);
        let response =
            modbus::parse_read_holding_registers_response(&full, transaction_id, unit_id)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
        Ok(response.registers)
    }

    /// Reads one complete DSMR telegram from an open connection.
    async fn dsmr_telegram(&self, stream: &mut TcpStream) -> SdkResult<Vec<u8>> {
        let cap = dsmr::MAX_TELEGRAM_BYTES * 2;
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut buffer: Vec<u8> = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];

        loop {
            if let Some(span) =
                dsmr::find_telegram(&buffer).map_err(|err| SdkError::Protocol(err.to_string()))?
            {
                return Ok(buffer[span.start..span.end].to_vec());
            }
            if buffer.len() > cap {
                return Err(SdkError::PayloadTooLarge {
                    limit: cap,
                    actual: Some(buffer.len()),
                });
            }
            let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
                .await
                .map_err(|_| SdkError::Timeout("no complete DSMR telegram arrived".to_string()))?
                .map_err(SdkError::Io)?;
            if read == 0 {
                return Err(SdkError::Protocol(
                    "the P1 stream closed before a complete telegram arrived".to_string(),
                ));
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Builds the hardened HTTP client the Envoy dialect uses.
fn build_http_client(config: &SolarConfig, token: Option<BearerToken>) -> SdkResult<HttpClient> {
    let mut settings = HttpClientConfig::new(EgressPolicy::local_only(config.egress_cidrs.clone()))
        .connect_timeout(config.request_timeout)
        .request_timeout(config.request_timeout)
        .max_response_bytes(crate::envoy::MAX_ENVOY_BODY_BYTES);

    if let Some(token) = token {
        if token.is_empty() {
            return Err(SdkError::handler(
                "credentials_unavailable",
                "the resolved bearer token is empty",
            ));
        }
        settings =
            settings.default_header("Authorization", &format!("Bearer {}", token.as_str()))?;
    }
    if let Some(pem) = config.local_ca_pem.clone() {
        settings = settings.pin_local_ca_pem(pem)?;
    }
    HttpClient::new(settings)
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

/// Shared shell state: the codec's state behind a lock, plus the link.
struct Shared {
    state: Mutex<SolarState>,
    link: Link,
    codec: SolarCodec,
    prefix: String,
}

impl Shared {
    fn reduce(&self, input: SolarInput) -> Vec<SolarEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    fn wants_scan(&self) -> bool {
        self.codec.wants_scan(&self.state.lock())
    }

    /// Performs the effects of a poll: mounts, Facts and diagnostics.
    fn apply_effects(&self, rt: &AdapterRuntime, effects: Vec<SolarEffect>) {
        for effect in effects {
            match effect {
                SolarEffect::MountThing { key, emitted } => {
                    let path = self.bus_path(&key);
                    if rt.thing(&path).is_some() {
                        continue;
                    }
                    if let Err(err) = rt.mount_thing(&path, names(&emitted), Vec::new()) {
                        tracing::warn!(path = %path, error = %err, "failed to mount a solar thing");
                    }
                }
                SolarEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => {
                    let path = self.bus_path(&key);
                    match rt.thing(&path) {
                        Some(handle) => match schema_name(schema.as_str()) {
                            Ok(name) => {
                                if let Err(err) = handle.emit(name, payload) {
                                    tracing::warn!(path = %path, error = %err, "failed to emit a solar fact");
                                }
                            }
                            Err(err) => {
                                tracing::warn!(path = %path, error = %err, "unusable schema tag");
                            }
                        },
                        None => tracing::debug!(path = %path, "no mounted thing for a solar fact"),
                    }
                }
                SolarEffect::RemoveThing { key } => {
                    // Totem's adapter API has no unmount, so a withdrawn channel is reported
                    // rather than silently forgotten; the codec keeps describing the removal so a
                    // host that can unmount is able to.
                    tracing::info!(path = %self.bus_path(&key), "a solar thing is no longer reported");
                }
                SolarEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "solar adapter diagnostic");
                }
            }
        }
    }

    /// Performs one full poll cycle and reports whether every exchange succeeded.
    async fn poll_once(&self, rt: &AdapterRuntime) -> bool {
        let mut failure: Option<String> = None;
        let mut exchanges = 0usize;
        let mut stream: Option<TcpStream> = None;

        while exchanges < MAX_SCAN_EXCHANGES {
            let requests = {
                let guard = self.state.lock();
                self.codec.poll_requests(&guard)
            };
            if requests.is_empty() {
                break;
            }
            // Whether this round is still walking the SunSpec chain decides when the cycle ends:
            // a scan round is always followed by another, so the round that *completes* the scan
            // is still followed by the one that reads the models it found.
            let scanning = self.wants_scan();

            for request in requests {
                if exchanges >= MAX_SCAN_EXCHANGES {
                    break;
                }
                exchanges += 1;
                let purpose = request.purpose();
                let input = match self.perform(&request, &mut stream).await {
                    Ok(input) => input,
                    Err(err) => {
                        failure.get_or_insert_with(|| err.to_string());
                        SolarInput::TransportFailed {
                            purpose,
                            message: err.to_string(),
                        }
                    }
                };
                let effects = self.reduce(input);
                self.apply_effects(rt, effects);
            }

            if !scanning {
                break;
            }
        }

        match failure {
            None => {
                rt.connected();
                true
            }
            Some(reason) => {
                rt.not_connected(reason);
                false
            }
        }
    }

    /// Performs one request, opening the cycle's connection on first use for the stream dialects.
    async fn perform(
        &self,
        request: &WireRequest,
        stream: &mut Option<TcpStream>,
    ) -> SdkResult<SolarInput> {
        match request {
            WireRequest::HttpGet { purpose, path } => {
                let body = self.link.http_get(path).await?;
                Ok(match purpose {
                    RequestPurpose::EnvoyProduction => SolarInput::EnvoyProduction { body },
                    _ => SolarInput::EnvoyMeters { body },
                })
            }
            WireRequest::ModbusRead {
                purpose,
                transaction_id,
                unit_id,
                start,
                quantity,
            } => {
                if stream.is_none() {
                    *stream = Some(self.link.connect().await?);
                }
                let connection = stream.as_mut().expect("a connection was just opened");
                let registers = self
                    .link
                    .modbus_read(connection, *transaction_id, *unit_id, *start, *quantity)
                    .await?;
                Ok(SolarInput::SunSpecRegisters {
                    purpose: *purpose,
                    transaction_id: *transaction_id,
                    start: *start,
                    registers,
                })
            }
            WireRequest::DsmrTelegram { .. } => {
                if stream.is_none() {
                    *stream = Some(self.link.connect().await?);
                }
                let connection = stream.as_mut().expect("a connection was just opened");
                let bytes = self.link.dsmr_telegram(connection).await?;
                Ok(SolarInput::DsmrTelegram { bytes })
            }
        }
    }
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
            continue;
        }

        failures = failures.saturating_add(1);
        let steps = failures.min(MAX_POLL_BACKOFF_STEPS);
        let factor = 1u32 << steps;
        interval = base.saturating_mul(factor).min(MAX_POLL_INTERVAL);

        if failures >= MAX_STALE_POLLS {
            // Withdraw the last known readings so an integrator stops integrating a value the
            // device stopped reporting.
            let effects = shared.reduce(SolarInput::Reset);
            shared.apply_effects(&rt, effects);
        }
    }
    Ok(())
}

/// Mounts the codec against an empty, fail-closed in-memory vault.
///
/// Kept as a convenience entrypoint for hosts that have not yet wired their shared
/// [`VaultStore`]. Because that vault holds no sealed secret, an Envoy gateway that needs a token
/// fails closed with `credentials_unavailable` rather than leaking one. Real deployments must pass
/// their host-owned vault to [`build_solar_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`SolarConfig::validate`], from schema validation, or from building the
/// adapter app.
pub fn build_solar_adapter(config: SolarConfig) -> SdkResult<Arc<AdapterApp>> {
    build_solar_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`SolarConfig::validate`], from schema validation, from resolving the
/// declared secret handle, or from building the adapter app.
pub fn build_solar_adapter_with_vault(
    config: SolarConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let registered = solar_schemas();
    validate_schemas(&registered)?;

    let token = resolve_token(&config, &vault)?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let shared = Arc::new(Shared {
        state: Mutex::new(SolarState::default()),
        link: Link::new(&config, token)?,
        codec: config.codec(),
        prefix,
    });

    let mut builder = AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .register_schemas(registered)
        .egress_local_only(config.egress_cidrs.clone());

    for tag in EMITTED_TAGS {
        builder = builder.emit_schema(schema_name(tag)?);
    }

    let init_shared = Arc::clone(&shared);
    let run_shared = Arc::clone(&shared);
    let poll_interval = config.poll_interval;
    let app = builder
        .on_init(move |rt| {
            let shared = Arc::clone(&init_shared);
            async move {
                // A device that is offline at start-up must not stop the adapter from becoming
                // ready: the poll loop retries with backoff and the operator sees a diagnostic.
                if !shared.poll_once(&rt).await {
                    tracing::warn!(
                        "initial solar poll did not complete; retrying on the poll interval"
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

/// Resolves the bearer token from an explicit value or the declared vault handle.
fn resolve_token(config: &SolarConfig, vault: &Arc<VaultStore>) -> SdkResult<Option<BearerToken>> {
    if let Some(token) = config.bearer_token.clone() {
        return Ok(Some(token));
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
                "the declared secret handle holds no sealed token",
            )
        })?;
    let raw = entry
        .value
        .as_str()
        .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?;
    let token = BearerToken::new(raw.trim());
    if token.is_empty() {
        return Err(SdkError::handler(
            "credentials_unavailable",
            "the sealed token is empty",
        ));
    }
    Ok(Some(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_name_the_dialect() {
        let envoy = SolarConfig::envoy("192.168.0.20").unwrap();
        assert_eq!(envoy.name, "solar-envoy");
        assert_eq!(envoy.owned_prefix, "/solar-envoy");
        assert_eq!(envoy.port, net_policy::DEFAULT_ENVOY_HTTPS_PORT);
        assert_eq!(envoy.scheme, "https");
        assert_eq!(envoy.base_url(), "https://192.168.0.20:443");

        let sunspec = SolarConfig::sunspec("192.168.0.21").unwrap();
        assert_eq!(sunspec.port, net_policy::DEFAULT_MODBUS_PORT);
        assert_eq!(sunspec.dialect, SolarDialect::SunSpec);

        let dsmr = SolarConfig::dsmr("192.168.0.22").unwrap();
        assert_eq!(dsmr.port, net_policy::DEFAULT_DSMR_PORT);
    }

    #[test]
    fn a_public_host_zero_port_or_foreign_scheme_is_refused() {
        assert!(SolarConfig::sunspec("203.0.113.5").is_err());
        assert!(SolarConfig::sunspec("192.168.0.20:502").is_err());
        assert!(SolarConfig::envoy("169.254.169.254").is_err());
        assert!(SolarConfig::sunspec("192.168.0.20")
            .unwrap()
            .with_port(0)
            .validate()
            .is_err());
        assert!(SolarConfig::sunspec("192.168.0.20")
            .unwrap()
            .with_scheme("file")
            .validate()
            .is_err());
        assert!(SolarConfig::sunspec("192.168.0.20")
            .unwrap()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
        assert!(SolarConfig::sunspec("192.168.0.20")
            .unwrap()
            .with_unit_id(0)
            .validate()
            .is_err());
        assert!(SolarConfig::sunspec("192.168.0.20")
            .unwrap()
            .with_unit_id(248)
            .validate()
            .is_err());
    }

    #[test]
    fn a_raw_token_is_refused_as_a_secret_handle() {
        let config = SolarConfig::envoy("192.168.0.20").unwrap();
        assert!(config.clone().with_secret_handle("hunter2").is_err());
        assert!(config
            .clone()
            .with_secret_handle("secret://envoy-token")
            .is_ok());
        assert!(config.with_secret_handle("secret://bad name").is_err());
    }

    #[test]
    fn a_token_never_appears_in_a_debug_render() {
        let token = BearerToken::new("super-secret-token");
        let rendered = format!("{token:?}");
        assert!(!rendered.contains("super-secret-token"));

        let config = SolarConfig::envoy("192.168.0.20")
            .unwrap()
            .with_bearer_token(token);
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("super-secret-token"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn schemas_cover_every_emitted_tag_and_keep_barriers_critical() {
        let registered = solar_schemas();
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
        let config = SolarConfig::sunspec("192.168.0.20")
            .unwrap()
            .with_owned_prefix("/solar/roof");
        let key = ThingKey::new("production").unwrap();
        assert_eq!(config.bus_path(&key), "/solar/roof/production");
    }

    #[test]
    fn the_codec_follows_the_configuration() {
        let config = SolarConfig::sunspec("192.168.0.20")
            .unwrap()
            .with_sunspec_base(50_000)
            .with_unit_id(71)
            .with_meter_role(MeterRole::Production);
        let codec = config.codec();
        assert_eq!(codec.dialect(), SolarDialect::SunSpec);
        assert_eq!(codec.sunspec_base(), 50_000);
        assert_eq!(codec.unit_id(), 71);
        assert_eq!(codec.meter_role(), MeterRole::Production);
    }
}
