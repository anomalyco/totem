//! Host-side shell for the pure Sonoff codec.
//!
//! Everything here is host policy and I/O; every decision about *what* to send and *what a reply
//! means* lives in [`crate::codec`]. This file:
//!
//! - validates the configured endpoint and refuses anything that is not a LAN device
//!   ([`crate::net_policy`] plus a resolved-address check against the declared egress CIDRs);
//! - reads the device key from a `secret://` vault handle and derives the AES key with
//!   [`SonoffKey::from_device_key`];
//! - opens one short-lived HTTP connection per exchange and posts to a literal `/zeroconf/...`
//!   path;
//! - folds each reply into the codec, then performs the effects the codec returns: mounts, Facts,
//!   correlated Responses and diagnostics;
//! - polls on a bounded interval with exponential backoff, and never fails readiness because a
//!   device happened to be offline at start-up.
//!
//! # One connection per exchange
//!
//! The eWeLink DIY service is stateless per request. A fresh `Connection: close` request keeps the
//! shell free of session expiry, reconnect policy and shared mutable transport state.
//!
//! # Credentials
//!
//! The raw device key is read from [`VaultStore`] only for as long as it takes to derive the
//! 16-byte AES key. It is never written to a log line, never placed in a URL, never handed to the
//! codec and never retained after construction. A test may mount the adapter over an in-memory
//! vault holding a fixture key; no raw key can be pasted into [`SonoffConfig`].
//!
//! # LAN-only egress
//!
//! The manifest declares `EgressRule::LocalOnly` over the configured CIDRs, and this module
//! enforces the same list on the actual dial: every address a name resolves to must fall inside
//! it, so a DNS answer cannot redirect the adapter to a public or cloud-metadata address after
//! configuration time. The socket is opened against the validated address, not the name.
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
    is_critical_schema_tag, CommandPlan, SonoffCodec, SonoffEffect, SonoffInput, SonoffKey,
    SonoffState, WireRequest, BRIGHTNESS_SCHEMA_TAG, HUMIDITY_SCHEMA_TAG, OUTLET_SCHEMA_TAG,
    POWER_SCHEMA_TAG, SWITCH_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG,
};
use crate::discovery;
use crate::http;
use crate::net_policy;

/// Local-network CIDRs a Sonoff device typically lives on.
///
/// Loopback is included so a simulated device in a test can be reached; the three RFC 1918 blocks
/// are the ranges a home network actually uses. A deployment should narrow this to the subnet its
/// devices sit on.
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

/// Largest interval poll backoff may reach.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(300);

/// How many times a failing poll interval may double before it is capped.
pub const MAX_POLL_BACKOFF_STEPS: u32 = 4;

/// Default per-exchange timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Literal prefix of an opaque vault handle.
const SECRET_SCHEME: &str = "secret://";

/// The largest response this shell will buffer, in bytes.
const MAX_RESPONSE_BYTES: usize = http::MAX_HEADER_BYTES + http::MAX_BODY_BYTES;

/// The usual Sonoff LAN deployment, expressed as one value.
///
/// Every field is public because other host code reads it, so [`SonoffConfig::validate`] runs
/// again on every builder that can change a security-relevant field and inside
/// [`build_sonoff_adapter_with_vault`].
#[derive(Debug, Clone)]
pub struct SonoffConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device HTTP port (normally 8081).
    pub port: u16,
    /// eWeLink device identifier sent in every request (may be empty on older firmware).
    pub device_id: String,
    /// Whether payloads are sealed with `MD5(devicekey)`.
    pub sealed: bool,
    /// Whether the device exposes a dimmer level.
    pub dimmer: bool,
    /// Opaque vault handle holding the eWeLink device key.
    pub secret_handle: Option<String>,
    /// CIDRs the adapter may reach.
    pub egress_cidrs: Vec<String>,
    /// Interval between polls; clamped to [`MIN_POLL_INTERVAL`] at run time.
    pub poll_interval: Duration,
    /// Per-exchange timeout.
    pub request_timeout: Duration,
}

impl SonoffConfig {
    /// A configuration for a plaintext device on the default eWeLink port.
    ///
    /// # Errors
    ///
    /// Whatever [`SonoffConfig::validate`] reports.
    pub fn new(host: impl Into<String>) -> SdkResult<Self> {
        let config = Self {
            name: "sonoff-lan".to_string(),
            owned_prefix: "/sonoff".to_string(),
            host: host.into(),
            port: net_policy::DEFAULT_SONOFF_PORT,
            device_id: String::new(),
            sealed: false,
            dimmer: false,
            secret_handle: None,
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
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
        self.port = port;
        self
    }

    /// Sets the eWeLink device identifier.
    #[must_use]
    pub fn with_device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = device_id.into();
        self
    }

    /// Declares that the device seals payloads with `MD5(devicekey)`.
    #[must_use]
    pub fn with_sealed(mut self, sealed: bool) -> Self {
        self.sealed = sealed;
        self
    }

    /// Declares that the device exposes a dimmer surface.
    #[must_use]
    pub fn with_dimmer(mut self, dimmer: bool) -> Self {
        self.dimmer = dimmer;
        self
    }

    /// Declares an opaque vault handle holding the device key.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] when the handle is not a well-formed `secret://<name>` reference. A
    /// raw device key pasted into configuration fails here, and the message never echoes it.
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> SdkResult<Self> {
        let handle = handle.into();
        validate_secret_handle(&handle)?;
        self.secret_handle = Some(handle);
        Ok(self)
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

    /// Re-checks every rule [`SonoffConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Handler`] for an empty name or prefix, a host that is not a private IPv4
    /// literal or a plain hostname, port `0`, an empty CIDR list, a malformed secret handle or a
    /// sealed configuration without a handle.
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
        if self.device_id.len() > crate::codec::MAX_TEXT_BYTES
            || !self
                .device_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(SdkError::handler(
                "invalid_config",
                "device_id must be empty or a short device identifier",
            ));
        }
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "egress_cidrs must declare at least one local CIDR",
            ));
        }
        if let Some(handle) = self.secret_handle.as_deref() {
            validate_secret_handle(handle)?;
        }
        if self.sealed && self.secret_handle.is_none() {
            return Err(SdkError::handler(
                "invalid_config",
                "a sealed device needs a secret:// vault handle for its device key",
            ));
        }
        Ok(())
    }

    /// The pure codec this configuration implies.
    #[must_use]
    pub fn codec(&self, key: Option<SonoffKey>) -> SonoffCodec {
        let codec = match key {
            Some(key) => SonoffCodec::sealed(self.device_id.clone(), key),
            None => SonoffCodec::plain(self.device_id.clone()),
        };
        codec.with_dimmer(self.dimmer)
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
///
/// One gang of a multi-gang Sonoff device. The payload is the same `{"on": <bool>}` a `switch@1`
/// carries; the separate schema exists so a flow can address one gang without confusing it with a
/// whole-device relay.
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

/// Every schema this adapter emits and accepts.
#[must_use]
pub fn sonoff_schemas() -> Vec<Schema> {
    vec![
        schemas::switch_schema(),
        outlet_schema(),
        schemas::brightness_schema(),
        schemas::temperature_schema(),
        schemas::humidity_schema(),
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
const ACCEPTED_TAGS: &[&str] = &[SWITCH_SCHEMA_TAG, OUTLET_SCHEMA_TAG, BRIGHTNESS_SCHEMA_TAG];

/// Every schema tag this adapter emits.
const EMITTED_TAGS: &[&str] = &[
    SWITCH_SCHEMA_TAG,
    OUTLET_SCHEMA_TAG,
    BRIGHTNESS_SCHEMA_TAG,
    TEMPERATURE_SCHEMA_TAG,
    HUMIDITY_SCHEMA_TAG,
    POWER_SCHEMA_TAG,
];

fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag)
        .map_err(|err| SdkError::Protocol(format!("invalid schema tag {tag}: {err}")))
}

fn schema_tag(name: &SchemaName) -> SdkResult<SchemaTag> {
    SchemaTag::new(name.as_str()).map_err(|err| SdkError::Protocol(err.to_string()))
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

/// One resolved endpoint plus everything the shell needs to talk to it.
struct Link {
    host: String,
    port: u16,
    cidrs: Vec<String>,
    timeout: Duration,
}

impl Link {
    fn new(config: &SonoffConfig) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            cidrs: config.egress_cidrs.clone(),
            timeout: config.request_timeout,
        }
    }

    async fn exchange(&self, request: &WireRequest) -> SdkResult<Vec<u8>> {
        let addr = resolve_lan_addr(&self.host, self.port, &self.cidrs).await?;
        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| SdkError::Timeout(format!("connect to {addr}")))?
            .map_err(SdkError::Io)?;

        let bytes = http::post_request(
            &self.host,
            self.port,
            request.endpoint.path(),
            request.body.as_bytes(),
        );
        tokio::time::timeout(self.timeout, stream.write_all(&bytes))
            .await
            .map_err(|_| SdkError::Timeout("write request".to_string()))?
            .map_err(SdkError::Io)?;
        tokio::time::timeout(self.timeout, stream.flush())
            .await
            .map_err(|_| SdkError::Timeout("flush request".to_string()))?
            .map_err(SdkError::Io)?;

        self.read_response(&mut stream).await
    }

    async fn read_response(&self, stream: &mut TcpStream) -> SdkResult<Vec<u8>> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = tokio::time::timeout(self.timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| SdkError::Timeout("read response".to_string()))?
                .map_err(SdkError::Io)?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.len() > MAX_RESPONSE_BYTES {
                return Err(SdkError::PayloadTooLarge {
                    limit: MAX_RESPONSE_BYTES,
                    actual: Some(buffer.len()),
                });
            }
            match http::parse_response(&buffer) {
                Ok(response) => {
                    // A content-length response is complete; without one, keep reading until the
                    // device closes the connection.
                    if response
                        .headers
                        .iter()
                        .any(|(name, _)| name == "content-length")
                    {
                        return finish_response(response);
                    }
                }
                Err(http::HttpError::Incomplete) => {}
                Err(err) => return Err(SdkError::Protocol(err.to_string())),
            }
        }

        let response = http::parse_response(&buffer)
            .map_err(|err| SdkError::Protocol(format!("response framing: {err}")))?;
        finish_response(response)
    }
}

fn finish_response(response: http::ParsedResponse) -> SdkResult<Vec<u8>> {
    if (200..=299).contains(&response.status) {
        Ok(response.body)
    } else {
        Err(SdkError::HttpStatus {
            status: response.status,
            detail: "the eWeLink endpoint refused the request".to_string(),
        })
    }
}

/// Resolves a host and requires the chosen address to fall inside the declared local CIDRs.
async fn resolve_lan_addr(host: &str, port: u16, cidrs: &[String]) -> SdkResult<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip_in_cidrs(ip, cidrs) {
            return Ok(SocketAddr::new(ip, port));
        }
        return Err(SdkError::EgressDenied(format!(
            "{host} is outside the configured local CIDRs"
        )));
    }

    let mut resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(SdkError::Io)?;
    resolved
        .find(|addr| ip_in_cidrs(addr.ip(), cidrs))
        .ok_or_else(|| {
            SdkError::EgressDenied(format!(
                "{host} resolves only to addresses outside the configured local CIDRs"
            ))
        })
}

fn random_iv() -> SdkResult<[u8; crate::aes::BLOCK_LEN]> {
    let mut iv = [0u8; crate::aes::BLOCK_LEN];
    getrandom::fill(&mut iv)
        .map_err(|err| SdkError::Protocol(format!("OS CSPRNG failure: {err}")))?;
    Ok(iv)
}

/// Shared host state.
struct Shared {
    state: Mutex<SonoffState>,
    link: Link,
    codec: SonoffCodec,
    prefix: String,
    /// Orders polls and commands per Thing so an older answer is never published over a newer
    /// one; see the module documentation.
    fence: Mutex<StateFence>,
}

impl Shared {
    fn reduce(&self, input: SonoffInput) -> Vec<SonoffEffect> {
        let mut guard = self.state.lock();
        let (next, effects) = self.codec.reduce(&guard, input);
        *guard = next;
        effects
    }

    fn bus_path(&self, key: &ThingKey) -> String {
        format!("{}/{}", self.prefix, key.as_str())
    }

    /// Performs the effects of a poll: mounts, Facts and diagnostics.
    fn apply_poll_effects(
        &self,
        rt: &AdapterRuntime,
        stamp: FenceStamp,
        effects: Vec<SonoffEffect>,
    ) {
        for effect in effects {
            match effect {
                SonoffEffect::MountThing {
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
                        tracing::warn!(path = %path, error = %err, "failed to mount a Sonoff thing");
                    }
                }
                SonoffEffect::EmitFact {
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
                                    tracing::warn!(path = %path, error = %err, "failed to emit a Sonoff fact");
                                }
                            }
                        }
                        None => {
                            tracing::debug!(path = %path, "no mounted thing for a Sonoff fact")
                        }
                    }
                }
                SonoffEffect::RemoveThing { key } => {
                    // Totem's adapter API has no unmount, so a vanished surface is reported rather
                    // than silently forgotten; the codec keeps describing the removal so a host
                    // that can unmount is able to.
                    tracing::info!(
                        path = %self.bus_path(&key),
                        "a Sonoff surface is no longer reported by the device"
                    );
                }
                SonoffEffect::Diagnostic { code, message } => {
                    tracing::warn!(code = %code, message = %message, "Sonoff adapter diagnostic");
                }
                SonoffEffect::Rejected { code, message } => {
                    tracing::warn!(code = %code, message = %message, "unexpected rejection during a poll");
                }
                SonoffEffect::SendRequest { .. } | SonoffEffect::Respond { .. } => {
                    tracing::debug!("ignoring a command effect during a poll");
                }
            }
        }
    }

    /// Performs one full poll and reports whether the exchange succeeded.
    async fn poll_once(&self, rt: &AdapterRuntime) -> bool {
        let iv = match random_iv() {
            Ok(iv) => iv,
            Err(err) => {
                tracing::warn!(error = %err, "no IV for the Sonoff poll");
                return false;
            }
        };
        let requests = {
            let guard = self.state.lock();
            self.codec.poll_requests(&guard, iv)
        };

        let mut failure: Option<String> = None;
        for request in requests {
            // Taken before the read goes out: a command sent after this makes its answer stale.
            let stamp = self.fence.lock().read_started();
            let input = match self.link.exchange(&request).await {
                Ok(body) => SonoffInput::Poll {
                    endpoint: request.endpoint,
                    body,
                },
                Err(err) => {
                    failure.get_or_insert_with(|| err.to_string());
                    SonoffInput::TransportFailed {
                        endpoint: request.endpoint,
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

async fn handle_command(req: RequestContext, shared: Arc<Shared>) -> SdkResult<HandlerResponse> {
    let key = relative_key(req.path().as_str(), &shared.prefix)?;
    let schema = schema_tag(req.schema())?;
    let iv = random_iv()?;

    let effects = shared.reduce(SonoffInput::Command {
        key: key.clone(),
        schema,
        payload: req.payload().clone(),
        iv: Some(iv),
    });

    let mut plan: Option<CommandPlan> = None;
    for effect in effects {
        match effect {
            SonoffEffect::SendRequest { plan: next } => plan = Some(next),
            SonoffEffect::Rejected { code, message } => {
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
    let effects = shared.reduce(SonoffInput::CommandReply { plan, body });

    let mut response: Option<HandlerResponse> = None;
    for effect in effects {
        match effect {
            SonoffEffect::EmitFact {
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
            SonoffEffect::Respond {
                schema, payload, ..
            } => {
                response = Some(HandlerResponse::with_schema(
                    schema_name(schema.as_str())?,
                    payload,
                ));
            }
            SonoffEffect::Rejected { code, message } => {
                return Err(SdkError::handler(code, message));
            }
            SonoffEffect::Diagnostic { code, message } => {
                tracing::warn!(code = %code, message = %message, "Sonoff command diagnostic");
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
/// Kept as a convenience entrypoint for hosts that have not yet wired their shared [`VaultStore`].
/// Because that vault holds no sealed secret, a sealed device fails closed with
/// `device_key_unavailable` rather than leaking a credential. Real deployments must pass their
/// host-owned vault to [`build_sonoff_adapter_with_vault`].
///
/// # Errors
///
/// [`SdkError`] from [`SonoffConfig::validate`], schema validation, key resolution or app building.
pub fn build_sonoff_adapter(config: SonoffConfig) -> SdkResult<Arc<AdapterApp>> {
    build_sonoff_adapter_with_vault(config, Arc::new(VaultStore::in_memory()))
}

/// Mounts the codec against a vault the caller owns.
///
/// # Errors
///
/// [`SdkError`] from [`SonoffConfig::validate`], schema validation, key resolution or app building.
pub fn build_sonoff_adapter_with_vault(
    config: SonoffConfig,
    vault: Arc<VaultStore>,
) -> SdkResult<Arc<AdapterApp>> {
    config.validate()?;

    let registered = sonoff_schemas();
    validate_schemas(&registered)?;

    let key = resolve_key(&config, &vault)?;
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let glob = format!("{prefix}/**");
    let shared = Arc::new(Shared {
        state: Mutex::new(SonoffState::default()),
        link: Link::new(&config),
        codec: config.codec(key),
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
                // A device that is offline at start-up must not stop the adapter from becoming
                // ready: the poll loop retries with backoff and the operator sees a diagnostic.
                if !shared.poll_once(&rt).await {
                    tracing::warn!(
                        "initial Sonoff poll did not complete; retrying on the poll interval"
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
fn resolve_key(config: &SonoffConfig, vault: &Arc<VaultStore>) -> SdkResult<Option<SonoffKey>> {
    if !config.sealed {
        return Ok(None);
    }
    let handle = config.secret_handle.as_deref().ok_or_else(|| {
        SdkError::handler(
            "device_key_unavailable",
            "a sealed device needs a secret:// vault handle",
        )
    })?;
    let name = normalize_secret_name(handle)
        .map_err(|err| SdkError::handler("invalid_secret_handle", err.to_string()))?;
    let principal = PrincipalId::new(format!("/adapters/{}", config.name))
        .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
    let entry = vault
        .get(&principal, name)
        .map_err(|err| SdkError::handler("device_key_unavailable", err.to_string()))?
        .ok_or_else(|| {
            SdkError::handler(
                "device_key_unavailable",
                "the declared secret handle holds no sealed device key",
            )
        })?;
    let raw = entry
        .value
        .as_str()
        .map_err(|err| SdkError::handler("device_key_unavailable", err.to_string()))?;
    if raw.is_empty() {
        return Err(SdkError::handler(
            "device_key_unavailable",
            "the sealed device key is empty",
        ));
    }
    Ok(Some(SonoffKey::from_device_key(raw)))
}

/// The mDNS service type this adapter owns, re-exported for host wiring.
#[must_use]
pub fn mdns_service_type() -> &'static str {
    discovery::MDNS_SERVICE_TYPE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_use_the_documented_port() {
        let config = SonoffConfig::new("127.0.0.1").unwrap();
        assert_eq!(config.port, net_policy::DEFAULT_SONOFF_PORT);
        assert_eq!(config.port, 8081);
        assert!(!config.sealed);
        config.validate().unwrap();
    }

    #[test]
    fn a_public_host_or_zero_port_is_refused() {
        let public = SonoffConfig::new("203.0.113.10");
        assert!(public.is_err());

        let config = SonoffConfig::new("192.168.1.20").unwrap().with_port(0);
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_raw_device_key_is_refused_as_a_secret_handle() {
        let config = SonoffConfig::new("192.168.1.20").unwrap();
        assert!(config
            .clone()
            .with_secret_handle("abcd1234devicekey")
            .is_err());
        assert!(config.with_secret_handle("secret://bad name").is_err());
    }

    #[test]
    fn a_sealed_device_needs_a_handle() {
        let config = SonoffConfig::new("192.168.1.20").unwrap().with_sealed(true);
        assert!(config.validate().is_err());
        let config = config.with_secret_handle("secret://sonoff-lab").unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn schemas_cover_every_tag_and_keep_barriers_critical() {
        let registered = sonoff_schemas();
        for tag in EMITTED_TAGS {
            assert!(
                registered.iter().any(|schema| schema.name.as_str() == *tag),
                "missing {tag}"
            );
        }
        validate_schemas(&registered).unwrap();

        let mut downgraded = registered;
        downgraded.push(
            Schema::new(
                SchemaName::parse("lock@1").unwrap(),
                serde_json::json!({ "type": "object" }),
            )
            .with_safety(SafetyClass::Standard),
        );
        assert!(validate_schemas(&downgraded).is_err());
    }

    #[test]
    fn a_codec_key_becomes_a_bus_path_under_the_prefix() {
        let config = SonoffConfig::new("192.168.1.20")
            .unwrap()
            .with_owned_prefix("/lab/sonoff/");
        let key = crate::codec::switch_key(0).unwrap();
        assert_eq!(config.bus_path(&key), "/lab/sonoff/switch/0");
    }

    #[test]
    fn the_mdns_fingerprint_is_the_ewelink_service() {
        assert_eq!(mdns_service_type(), "_ewelink._tcp");
    }

    #[test]
    fn a_sealed_config_without_a_vault_entry_fails_closed() {
        let config = SonoffConfig::new("192.168.1.20")
            .unwrap()
            .with_sealed(true)
            .with_secret_handle("secret://sonoff-lab")
            .unwrap();
        let vault = Arc::new(VaultStore::in_memory());
        let result = build_sonoff_adapter_with_vault(config, vault);
        let err = match result {
            Ok(_) => panic!("a sealed device with no vault entry must fail closed"),
            Err(err) => err,
        };
        assert_eq!(err.error_code(), "device_key_unavailable");
    }
}
