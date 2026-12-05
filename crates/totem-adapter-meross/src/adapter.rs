//! Host-side shell for the pure Meross codec.
//!
//! Everything here is host policy and I/O; every decision about *what* to send and *what a
//! reply means* lives in [`crate::codec`], [`crate::md5`], [`crate::http`] and
//! [`crate::net_policy`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN device
//!   ([`crate::net_policy`] plus a resolved-address check against the declared egress CIDRs);
//! - reads the device key from the vault once, at build time, through an opaque `secret://`
//!   handle, and never writes it to a log line or a URL;
//! - opens one short-lived plain-HTTP connection per exchange and POSTs a signed JSON envelope
//!   to `/config`;
//! - folds each reply into the codec, then performs the effects the codec returns: mounts,
//!   Facts, correlated Responses and diagnostics;
//! - for a garage command, waits and re-reads `Appliance.GarageDoor.State` until the reed
//!   switch reports the requested end state, and answers only then;
//! - polls on a bounded interval with exponential backoff, and never fails readiness because a
//!   device happened to be offline at start-up.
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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};
use totem_adapter_sdk::totem_core::{PrincipalId, SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{
    schemas, AdapterApp, AdapterRuntime, FenceStamp, HandlerResponse, RequestContext, SdkError,
    SdkResult, StateFence,
};
use totem_adapter_vault::network::ip_in_cidrs;
use totem_adapter_vault::{is_valid_secret_name, normalize_secret_name, VaultStore};

use crate::codec::{
    self, is_critical_schema_tag, GarageVerification, MerossCodec, MerossEffect, MerossFamily,
    MerossInput, MerossRequest, MerossState, VerificationAttempt, BRIGHTNESS_SCHEMA_TAG,
    COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG, COVER_SCHEMA_TAG, MAX_DEVICE_KEY_BYTES,
    MAX_VERIFICATION_ATTEMPTS, OUTLET_SCHEMA_TAG, POWER_SCHEMA_TAG, SWITCH_SCHEMA_TAG,
};
use crate::http;
use crate::net_policy;

/// Local-network CIDRs a Meross device typically lives on.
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

/// The usual Meross deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`MerossConfig::validate`] runs
/// again on every builder that can change a security-relevant field and inside
/// [`build_meross_adapter_with_vault`]. Mutating a field after construction therefore cannot
/// smuggle a public host, a bad port or a raw credential past validation.
#[derive(Debug, Clone)]
pub struct MerossConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port, almost always [`net_policy::DEFAULT_MEROSS_PORT`].
    pub port: u16,
    /// Forces a family instead of detecting it from `Appliance.System.All`.
    pub family: Option<MerossFamily>,
    /// Garage channels used before the device reports them (1 for MSG100, 3 for MSG200).
    pub garage_channels: u32,
    /// High half of every generated message id.
    pub message_salt: u64,
    /// CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
    /// Opaque vault handle holding the per-device key.
    pub secret_handle: Option<String>,
    /// Wait between garage end-state observations.
    pub verification_interval: Duration,
    /// Total wait for a garage end state.
    pub verification_timeout: Duration,
}

impl MerossConfig {
    /// A configuration for a device on the default HTTP port.
    ///
    /// The device key is not part of this value: declare it with
    /// [`MerossConfig::with_secret_handle`], and [`MerossConfig::validate`] will refuse to build
    /// without one.
    ///
    /// # Errors
    ///
    /// [`SdkError::handler`] for an empty name, a non-absolute prefix, a host that is not a
    /// private IPv4 literal or a plain hostname, or port `0`.
    pub fn new(host: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: "meross".to_string(),
            owned_prefix: "/meross".to_string(),
            host: host.into(),
            port: net_policy::DEFAULT_MEROSS_PORT,
            family: None,
            garage_channels: 1,
            message_salt: 0,
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            secret_handle: None,
            verification_interval: Duration::from_millis(codec::DEFAULT_VERIFICATION_INTERVAL_MS),
            verification_timeout: Duration::from_millis(codec::DEFAULT_VERIFICATION_TIMEOUT_MS),
        };
        config.validate_endpoint()?;
        Ok(config)
    }

    /// Sets the adapter name.
    ///
    /// The default is shared by every Meross device, so a second device needs its own name or it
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
    pub fn with_family(mut self, family: MerossFamily) -> Self {
        self.family = Some(family);
        self
    }

    /// Sets the number of garage channels used before the device reports them.
    #[must_use]
    pub fn with_garage_channels(mut self, channels: u32) -> Self {
        self.garage_channels = channels.clamp(1, codec::MAX_CHANNEL_INDEX + 1);
        self
    }

    /// Sets the high half of every generated message id.
    #[must_use]
    pub fn with_message_salt(mut self, salt: u64) -> Self {
        self.message_salt = salt;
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

    /// Sets how often and how long a garage end state is observed.
    #[must_use]
    pub fn with_verification_timing(mut self, interval: Duration, timeout: Duration) -> Self {
        self.verification_interval = interval.max(Duration::from_millis(1));
        self.verification_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Declares an opaque vault handle holding the per-device key.
    ///
    /// # Errors
    ///
    /// [`SdkError::handler`] when the handle is not a well-formed `secret://<name>` reference. A
    /// raw key pasted into configuration fails here, and the message never echoes it.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.secret_handle = Some(handle);
        Ok(self)
    }

    /// Re-checks every rule [`MerossConfig::new`] enforces, plus the mandatory vault handle.
    ///
    /// # Errors
    ///
    /// [`SdkError::handler`] for an invalid endpoint, an empty CIDR list, a missing or malformed
    /// secret handle, or a zero-sized verification wait.
    pub fn validate(&self) -> SdkResult<()> {
        self.validate_endpoint()?;
        let Some(handle) = self.secret_handle.as_deref() else {
            return Err(SdkError::handler(
                "invalid_config",
                "a Meross device key must be declared as a secret:// vault handle",
            ));
        };
        validate_secret_handle(handle)?;
        if self.verification_interval.is_zero() || self.verification_timeout.is_zero() {
            return Err(SdkError::handler(
                "invalid_config",
                "garage verification timing must be non-zero",
            ));
        }
        Ok(())
    }

    fn validate_endpoint(&self) -> SdkResult<()> {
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
        Ok(())
    }

    /// The pure codec this configuration implies.
    #[must_use]
    pub fn codec(&self) -> MerossCodec {
        let mut codec = MerossCodec::new()
            .with_garage_channels(self.garage_channels)
            .with_message_salt(self.message_salt)
            .with_verification_timing(
                duration_millis(self.verification_interval),
                duration_millis(self.verification_timeout),
            );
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

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Requires an opaque, well-formed vault handle rather than raw key material.
fn validate_secret_handle(handle: &str) -> SdkResult<()> {
    let Some(name) = handle.strip_prefix(SECRET_SCHEME) else {
        return Err(SdkError::handler(
            "invalid_secret_handle",
            "secret_handle must be an opaque secret:// vault reference; raw device keys are forbidden",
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
#[must_use]
pub fn outlet_schema() -> Schema {
    Schema::new(
        SchemaName::parse(OUTLET_SCHEMA_TAG).expect("static outlet@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["on"],
            "properties": { "on": { "type": "boolean" } }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized switchable outlet state and control")
}

/// Descriptor for `color@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn color_schema() -> Schema {
    Schema::new(
        SchemaName::parse(COLOR_SCHEMA_TAG).expect("static color@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["hue", "saturation"],
            "properties": {
                "hue": { "type": "number", "minimum": 0.0, "maximum": 360.0 },
                "saturation": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized hue in degrees and saturation in [0.0, 1.0]")
}

/// Descriptor for `power@1` (retained, [`SafetyClass::Standard`]).
#[must_use]
pub fn power_schema() -> Schema {
    Schema::new(
        SchemaName::parse(POWER_SCHEMA_TAG).expect("static power@1 schema name is valid"),
        serde_json::json!({
            "type": "object",
            "required": ["watts"],
            "properties": {
                "watts": { "type": "number", "minimum": 0.0 },
                "volts": { "type": "number", "minimum": 0.0 },
                "amps": { "type": "number", "minimum": 0.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Instantaneous active power in watts, with optional voltage and current")
}

/// Descriptor for `cover@1` (retained, **`SafetyClass::Critical`**).
#[must_use]
pub fn cover_schema() -> Schema {
    schemas::cover_schema()
}

/// Every schema this adapter emits and accepts.
#[must_use]
pub fn meross_schemas() -> Vec<Schema> {
    vec![
        schemas::switch_schema(),
        outlet_schema(),
        schemas::brightness_schema(),
        color_schema(),
        schemas::color_temp_schema(),
        power_schema(),
        cover_schema(),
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
    COVER_SCHEMA_TAG,
];

/// Every schema tag this adapter emits.
const EMITTED_TAGS: &[&str] = &[
    SWITCH_SCHEMA_TAG,
    OUTLET_SCHEMA_TAG,
    BRIGHTNESS_SCHEMA_TAG,
    COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG,
    POWER_SCHEMA_TAG,
    COVER_SCHEMA_TAG,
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
    fn new(config: &MerossConfig) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
        }
    }

    fn host_header(&self) -> String {
        if self.port == net_policy::DEFAULT_MEROSS_PORT {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    async fn exchange(&self, request: &MerossRequest, device_key: &str) -> SdkResult<Vec<u8>> {
        let body = request
            .encode(device_key)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        let addr = resolve_lan_addr(&self.host, self.port, &self.cidrs).await?;
        let request_bytes = http::encode_json_post(
            &self.host_header(),
            crate::discovery::MEROSS_CONFIG_PATH,
            body.as_bytes(),
        )
        .map_err(|err| SdkError::Protocol(err.to_string()))?;

        let mut stream = connect(addr, self.timeout).await?;
        write_all(&mut stream, &request_bytes, self.timeout).await?;
        let response = read_http_response(&mut stream, self.timeout).await?;
        if response.status != 200 {
            return Err(SdkError::HttpStatus {
                status: response.status,
                detail: "Meross /config rejected the request".to_string(),
            });
        }
        // The reply must answer *this* request and carry the signature the device key
        // produces; a spoofed or replayed body is never folded into adapter state.
        crate::codec::verify_reply(&response.body, request, Some(device_key))
            .map_err(|err| SdkError::Protocol(format!("unauthenticated Meross reply: {err}")))?;
        Ok(response.body)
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

/// Shared shell state: the codec's state behind a lock, plus the link and the key.
struct Shared {
    state: Mutex<MerossState>,
    codec: MerossCodec,
    link: Link,
    device_key: String,
    prefix: String,
    /// Orders polls and commands per Thing so an older answer is never published over a newer
    /// one; see the module documentation.
    fence: Mutex<StateFence>,
}

impl Shared {
    fn reduce(&self, input: MerossInput) -> Vec<MerossEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    fn mount_thing(
        &self,
        rt: &AdapterRuntime,
        key: &ThingKey,
        emitted: &[SchemaTag],
        accepted: &[SchemaTag],
    ) {
        let path = self.bus_path(key);
        if rt.thing(&path).is_some() {
            return;
        }
        if let Err(err) = rt.mount_thing(&path, names(emitted), names(accepted)) {
            tracing::warn!(path = %path, error = %err, "failed to mount a Meross thing");
        }
    }

    /// Performs the effects of a poll: mounts, Facts and diagnostics.
    fn apply_poll_effects(
        &self,
        rt: &AdapterRuntime,
        stamp: FenceStamp,
        effects: Vec<MerossEffect>,
    ) {
        for effect in effects {
            match effect {
                MerossEffect::MountThing {
                    key,
                    emitted,
                    accepted,
                } => self.mount_thing(rt, &key, &emitted, &accepted),
                MerossEffect::EmitFact {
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
                                    tracing::warn!(path = %path, error = %err, "failed to emit a Meross fact");
                                }
                            }
                        }
                        None => {
                            tracing::debug!(path = %path, "no mounted thing for a Meross fact")
                        }
                    }
                }
                MerossEffect::RemoveThing { key } => {
                    // Totem's adapter API has no unmount, so a vanished channel is reported
                    // rather than silently forgotten; the codec keeps describing the removal so
                    // a host that can unmount is able to.
                    tracing::info!(path = %self.bus_path(&key), "a Meross thing is no longer reported by the device");
                }
                MerossEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "Meross adapter diagnostic");
                }
                MerossEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected rejection during a poll");
                }
                other => {
                    tracing::debug!(effect = ?other, "ignoring a command effect during a poll");
                }
            }
        }
    }

    /// Performs one full poll and reports whether every exchange succeeded.
    async fn poll_once(&self, rt: &AdapterRuntime) -> bool {
        let requests = {
            let guard = self.state.lock();
            self.codec.poll_requests(&guard, unix_timestamp())
        };
        let mut failure: Option<String> = None;
        for request in requests {
            // Taken before the read goes out: a command sent after this makes its answer stale.
            let stamp = self.fence.lock().read_started();
            let input = match self.link.exchange(&request.request, &self.device_key).await {
                Ok(body) => MerossInput::Poll {
                    purpose: request.purpose,
                    channel: request.channel,
                    body,
                },
                Err(err) => {
                    failure.get_or_insert_with(|| err.to_string());
                    MerossInput::TransportFailed {
                        purpose: request.purpose,
                        message: err.to_string(),
                    }
                }
            };
            let effects = self.reduce(input);
            self.apply_poll_effects(rt, stamp, effects);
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
    let schema = schema_tag(req.schema())?;
    let effects = shared.reduce(MerossInput::Command {
        key: key.clone(),
        schema,
        payload: req.payload().clone(),
        timestamp: unix_timestamp(),
    });

    let mut plan = None;
    for effect in effects {
        match effect {
            MerossEffect::SendRequest { plan: next } => plan = Some(next),
            MerossEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected command effect"),
        }
    }
    let plan = plan.ok_or_else(|| {
        SdkError::Protocol("the codec produced no request for this command".to_string())
    })?;

    let stamp = shared.fence.lock().command_started(key.as_str());
    let body = match shared
        .link
        .exchange(&plan.request, &shared.device_key)
        .await
    {
        Ok(body) => body,
        Err(err) => {
            let _ = shared.fence.lock().command_settled(key.as_str(), stamp);
            return Err(err);
        }
    };
    let effects = shared.reduce(MerossInput::CommandReply {
        plan: plan.clone(),
        body,
    });
    // A command that still has to observe its end state stays in flight until it does; any
    // other is settled by this reply. Its facts are published only while no newer command to
    // this Thing went out, whose answer would describe the device now.
    let fenced = if effects
        .iter()
        .any(|effect| matches!(effect, MerossEffect::AwaitVerification { .. }))
    {
        Fenced {
            stamp,
            publish: shared.fence.lock().is_current(key.as_str(), stamp),
        }
    } else {
        Fenced {
            stamp,
            publish: shared.fence.lock().command_settled(key.as_str(), stamp),
        }
    };

    let mut verification: Option<GarageVerification> = None;
    let mut response: Option<HandlerResponse> = None;
    for effect in effects {
        match effect {
            MerossEffect::AwaitVerification { plan } => verification = Some(plan),
            MerossEffect::Respond {
                key: fact_key,
                schema,
                payload,
            } => {
                let answer = payload.clone();
                apply_command_fact(&req, &shared, fenced, &key, &fact_key, &schema, payload)?;
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    answer,
                ));
            }
            MerossEffect::Confirmed {
                key: fact_key,
                schema,
                payload,
            } => {
                apply_command_fact(
                    &req,
                    &shared,
                    fenced,
                    &key,
                    &fact_key,
                    &schema,
                    payload.clone(),
                )?;
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    payload,
                ));
            }
            MerossEffect::EmitFact {
                key: fact_key,
                schema,
                payload,
            } => apply_command_fact(&req, &shared, fenced, &key, &fact_key, &schema, payload)?,
            MerossEffect::MountThing {
                key,
                emitted,
                accepted,
            } => shared.mount_thing(&req.runtime, &key, &emitted, &accepted),
            MerossEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            MerossEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "Meross command diagnostic");
            }
            other => tracing::debug!(effect = ?other, "ignoring an unexpected reply effect"),
        }
    }

    if let Some(plan) = verification {
        let verified = verify_garage(&req, &shared, stamp, &plan).await;
        let _ = shared.fence.lock().command_settled(key.as_str(), stamp);
        return verified;
    }
    response.ok_or_else(|| {
        SdkError::Protocol("the codec produced no response for this command".to_string())
    })
}

/// A command's fence stamp, and whether its own Thing's facts may be published.
#[derive(Clone, Copy)]
struct Fenced {
    stamp: FenceStamp,
    publish: bool,
}

fn apply_command_fact(
    req: &RequestContext,
    shared: &Shared,
    fenced: Fenced,
    command_key: &ThingKey,
    fact_key: &ThingKey,
    schema: &SchemaTag,
    payload: serde_json::Value,
) -> SdkResult<()> {
    let name = schema_name(schema.as_str())?;
    if fact_key == command_key {
        if fenced.publish {
            req.emit_fact_caused_by(name, payload)?;
        }
    } else if !shared
        .fence
        .lock()
        .is_current(fact_key.as_str(), fenced.stamp)
    {
        return Ok(());
    } else if let Some(handle) = req.runtime.thing(shared.bus_path(fact_key)) {
        handle.emit(name, payload)?;
    }
    Ok(())
}

/// Observes a garage door until the requested end state is seen, or reports failure.
///
/// The codec decides — as a pure function of the reply and the host-measured attempt — whether
/// to keep waiting, confirm or fail. This loop only supplies the clock, the socket and the wait.
async fn verify_garage(
    req: &RequestContext,
    shared: &Shared,
    stamp: FenceStamp,
    plan: &GarageVerification,
) -> SdkResult<HandlerResponse> {
    let started = Instant::now();
    let interval = Duration::from_millis(plan.interval_ms);
    let mut attempt_index = 0u32;

    loop {
        if attempt_index > 0 {
            tokio::time::sleep(interval).await;
        }
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let request = {
            let state = shared.state.lock();
            shared
                .codec
                .verification_request(&state, plan, unix_timestamp())
        };
        let body = shared.link.exchange(&request, &shared.device_key).await?;
        // Published only while no newer command to this door went out.
        let fenced = Fenced {
            stamp,
            publish: shared.fence.lock().is_current(plan.key.as_str(), stamp),
        };
        let effects = shared.reduce(MerossInput::Verification {
            plan: plan.clone(),
            attempt: VerificationAttempt {
                index: attempt_index,
                elapsed_ms,
            },
            body,
        });

        for effect in effects {
            match effect {
                MerossEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } => apply_command_fact(req, shared, fenced, &plan.key, &key, &schema, payload)?,
                MerossEffect::Confirmed {
                    key,
                    schema,
                    payload,
                } => {
                    apply_command_fact(
                        req,
                        shared,
                        fenced,
                        &plan.key,
                        &key,
                        &schema,
                        payload.clone(),
                    )?;
                    return Ok(HandlerResponse::with_schema(
                        schema_name(schema.as_str())?,
                        payload,
                    ));
                }
                MerossEffect::VerificationFailed { code, message } => {
                    return Err(SdkError::handler(code, message));
                }
                MerossEffect::MountThing {
                    key,
                    emitted,
                    accepted,
                } => shared.mount_thing(&req.runtime, &key, &emitted, &accepted),
                MerossEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "Meross verification diagnostic");
                }
                MerossEffect::Rejected { code, message } => {
                    return Err(SdkError::handler(code, message));
                }
                other => {
                    tracing::debug!(effect = ?other, "ignoring an unexpected verification effect")
                }
            }
        }

        attempt_index = attempt_index.saturating_add(1);
        if attempt_index > MAX_VERIFICATION_ATTEMPTS {
            return Err(SdkError::Timeout(
                "the garage door did not report its end state".to_string(),
            ));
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
/// Because that vault holds no sealed key, [`build_meross_adapter`] always fails with
/// `credentials_unavailable`. Real deployments must pass their host-owned vault to
/// [`build_meross_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`MerossConfig::validate`], from schema validation, or from resolving the
/// declared secret handle.
pub fn build_meross_adapter(config: MerossConfig) -> SdkResult<Arc<AdapterApp>> {
    build_meross_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`MerossConfig::validate`], from schema validation, from resolving the
/// declared secret handle, or from building the adapter app.
pub fn build_meross_adapter_with_vault(
    config: MerossConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let registered = meross_schemas();
    validate_schemas(&registered)?;
    // `cover@1` is a canonical SDK schema. The host registers it before any adapter mounts,
    // and a Critical registration that looks like a fresh mount is downgraded to Ask; the SDK
    // interpreter tolerates that and so does this shell. A host that never registered it fails
    // closed at mount and emit time instead of silently treating the barrier as Standard.
    let to_register: Vec<Schema> = registered
        .iter()
        .filter(|schema| schema.safety != SafetyClass::Critical)
        .cloned()
        .collect();

    let device_key = resolve_device_key(&config, &vault)?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let shared = Arc::new(Shared {
        state: Mutex::new(MerossState::default()),
        codec: config.codec(),
        link: Link::new(&config),
        device_key,
        prefix,
        fence: Mutex::new(StateFence::new()),
    });

    let mut builder = AdapterApp::builder(&config.name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .register_schemas(to_register)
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
                // A device that is offline at start-up must not stop the adapter from becoming
                // ready: the poll loop retries with backoff and the operator sees a diagnostic.
                if !shared.poll_once(&rt).await {
                    tracing::warn!(
                        "initial Meross poll did not complete; retrying on the poll interval"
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

/// Resolves the device key from the declared vault handle.
fn resolve_device_key(config: &MerossConfig, vault: &Arc<VaultStore>) -> SdkResult<String> {
    let handle = config.secret_handle.as_deref().ok_or_else(|| {
        SdkError::handler(
            "credentials_unavailable",
            "a Meross device key must be declared as a secret:// vault handle",
        )
    })?;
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
                "the declared secret handle holds no sealed Meross device key",
            )
        })?;
    let raw = entry
        .value
        .as_str()
        .map_err(|err| SdkError::handler("credentials_unavailable", err.to_string()))?;
    let key = raw.trim();
    if key.is_empty()
        || key.len() > MAX_DEVICE_KEY_BYTES
        || !key.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(SdkError::handler(
            "credentials_unavailable",
            "the sealed Meross device key is empty or not graphic ASCII",
        ));
    }
    Ok(key.to_string())
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue};

    fn config() -> MerossConfig {
        MerossConfig::new("192.168.0.30")
            .unwrap()
            .with_secret_handle("secret://meross-key")
            .unwrap()
    }

    #[test]
    fn defaults_validate_and_name_the_device() {
        let config = config();
        assert_eq!(config.name, "meross");
        assert_eq!(config.owned_prefix, "/meross");
        assert_eq!(config.port, net_policy::DEFAULT_MEROSS_PORT);
        config.validate().unwrap();
    }

    #[test]
    fn a_public_host_or_zero_port_is_refused() {
        assert!(MerossConfig::new("203.0.113.5").is_err());
        assert!(MerossConfig::new("192.168.0.30:80").is_err());
        assert!(MerossConfig::new("192.168.0.30")
            .unwrap()
            .with_port(0)
            .validate()
            .is_err());
        assert!(MerossConfig::new("192.168.0.30")
            .unwrap()
            .with_egress_cidrs(Vec::<String>::new())
            .validate()
            .is_err());
    }

    #[test]
    fn a_missing_or_raw_key_is_refused() {
        assert!(MerossConfig::new("192.168.0.30")
            .unwrap()
            .validate()
            .is_err());
        assert!(config().clone().with_secret_handle("hunter2").is_err());
        assert!(config().with_secret_handle("secret://bad name").is_err());
    }

    #[test]
    fn schemas_cover_every_tag_and_keep_barriers_critical() {
        let registered = meross_schemas();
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
        let cover = registered
            .iter()
            .find(|schema| schema.name.as_str() == COVER_SCHEMA_TAG)
            .expect("cover@1 is registered");
        assert_eq!(cover.safety, SafetyClass::Critical);

        let downgraded = Schema::new(
            SchemaName::parse(COVER_SCHEMA_TAG).unwrap(),
            serde_json::json!({ "type": "object" }),
        )
        .with_safety(SafetyClass::Standard);
        assert!(validate_schemas(&[downgraded]).is_err());
    }

    #[test]
    fn a_codec_key_becomes_a_bus_path_under_the_prefix() {
        let config = config().with_owned_prefix("/meross/bench");
        let key = ThingKey::new("cover/0").unwrap();
        assert_eq!(config.bus_path(&key), "/meross/bench/cover/0");
        assert_eq!(
            relative_key("/meross/bench/cover/0", "/meross/bench").unwrap(),
            key
        );
        assert!(relative_key("/elsewhere/cover/0", "/meross/bench").is_err());
    }

    #[test]
    fn the_codec_follows_the_configuration() {
        let config = config()
            .with_family(MerossFamily::Garage)
            .with_garage_channels(3)
            .with_message_salt(0xabcd)
            .with_verification_timing(Duration::from_millis(100), Duration::from_secs(10));
        let codec = config.codec();
        assert_eq!(codec.family(), Some(MerossFamily::Garage));
        assert!(codec.message_id(1).starts_with("000000000000abcd"));
    }

    #[test]
    fn a_sealed_key_is_read_from_the_declaring_principal_only() {
        let config = config();
        let principal = PrincipalId::new("/adapters/meross").unwrap();
        let vault = Arc::new(VaultStore::in_memory());
        vault
            .put(SecretEntry::new(
                principal,
                "meross-key",
                Vec::new(),
                SecretKind::StaticToken,
                SecretValue::from_utf8("0123456789abcdef"),
                None,
            ))
            .unwrap();
        assert_eq!(
            resolve_device_key(&config, &vault).unwrap(),
            "0123456789abcdef"
        );

        let other = config.clone().with_name("other-meross");
        assert!(resolve_device_key(&other, &vault).is_err());
    }

    #[test]
    fn a_sealed_key_that_is_not_graphic_ascii_is_refused() {
        let config = config();
        let principal = PrincipalId::new("/adapters/meross").unwrap();
        let vault = Arc::new(VaultStore::in_memory());
        vault
            .put(SecretEntry::new(
                principal,
                "meross-key",
                Vec::new(),
                SecretKind::StaticToken,
                SecretValue::from_utf8("bad key"),
                None,
            ))
            .unwrap();
        assert!(resolve_device_key(&config, &vault).is_err());
    }
}
