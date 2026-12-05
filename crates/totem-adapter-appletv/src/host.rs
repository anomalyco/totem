//! The thin imperative shell around the pure Apple TV codec.
//!
//! Everything a value cannot express lives here, and nothing else does:
//!
//! - the `reqwest` client that performs the [`AirPlayRequest`](crate::airplay::AirPlayRequest)s
//!   the codec planned, against URLs the pure [`endpoint`](crate::endpoint) module validated;
//! - the `tokio` TCP connection that writes a Companion Link frame and reads whatever the device
//!   answers within a short window;
//! - the poll loop, the pairing gate the configuration declares, and the adapter's manifest;
//! - mounting things and turning [`ThingDelta`]s into bus facts.
//!
//! No protocol parsing, no state reduction and no command encoding happens here: this module
//! decides *when* to do something, never *what* it means.
//!
//! # Egress and SSRF
//!
//! Every request URL is built by [`endpoint::airplay_url`] from a validated local host and a fixed
//! path, and every socket address by [`endpoint::companion_address`]; both are then checked again
//! against the adapter's own [`EgressPolicy`] before a connection is opened. A configuration that
//! names a public host or a link-local metadata address is refused at build time, so the shell
//! never has to decide whether a target is safe.
//!
//! # Pairing
//!
//! A device is treated as paired when its configuration names a vault credential handle, and the
//! device can revoke that by reporting otherwise. Nothing in this crate ever holds the credential
//! itself: the handle is declared in the manifest as an opaque secret, and the host injects the
//! bytes. An unpaired device is never sent a control frame.
//!
//! # An older answer never overwrites a newer one
//!
//! The poll loop runs in its own task while request handlers send commands, each exchange on its
//! own connection, so answers can arrive in any order: a poll that asked before a command can be
//! answered after the command was confirmed, and of two commands to one device the older one can
//! be answered last. Each describes the device before the newer change. Every poll and every
//! command is stamped per device in the SDK's [`StateFence`] when it goes out, and what an answer
//! the fence calls stale says is not folded in. A superseded command is still answered; only its
//! reply is withheld, and the next poll reports the device again.
//!
//! # Taint
//!
//! Titles, artists, app names and device names are written by whoever controls the device. Every
//! fact this shell emits is therefore built with `Origin::ExternalUntrusted`: the bus stamps
//! `Origin` from the adapter's registered principal kind, and this request survives as
//! `provenance.tainted_by_external`, so vendor text can never be laundered into trustworthy local
//! state.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use totem_adapter_media::schema::MediaCommand;
use totem_adapter_sdk::app::{
    AdapterApp, AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext,
};
use totem_adapter_sdk::error::{SdkError, SdkResult};
use totem_adapter_sdk::http::EgressPolicy;
use totem_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, Event, Origin, SafetyClass, Schema,
    SchemaName, SchemaPattern,
};
use totem_adapter_sdk::StateFence;

use crate::airplay::{self, AirPlayRequest};
use crate::codec::{
    self, AppleTvCodec, AppleTvInput, AppleTvState, DeviceState, PlanContext, PlannedCall,
    RemoteCommand,
};
use crate::companion::{self, CompanionFrame, WireIds};
use crate::endpoint;
use crate::pairing::PairingHandle;
use crate::schema;

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_NAME: &str = "appletv";
/// Default prefix this adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/appletv";
/// Default interval between poll rounds.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Shortest poll interval accepted.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Default per-request timeout for a local device.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default window a Companion Link connection is read for before it is closed.
pub const DEFAULT_COMPANION_READ_WINDOW: Duration = Duration::from_millis(250);
/// Largest AirPlay response body read from a device, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Largest Companion Link byte count read from one exchange, in bytes.
pub const MAX_COMPANION_BYTES: usize = 256 * 1024;
/// Session identifier used when a configuration names none.
///
/// A deployment should supply its own per-run identifier; this one is a documented placeholder
/// that is valid but shared, so two adapters on one network can be told apart by configuration.
pub const DEFAULT_SESSION_ID: &str = "totem-appletv-session";
/// Egress CIDRs a household of Apple TVs typically lives on.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = endpoint::DEFAULT_DEVICE_CIDRS;

/// Descriptor for `media_player@1` (retained, [`SafetyClass::Standard`]).
///
/// This is byte-for-byte the descriptor `totem-adapter-media` registers, because the core refuses
/// a second registration of one schema name that disagrees with the first. `tests/` asserts the
/// two stay identical.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema() -> SdkResult<Schema> {
    Ok(Schema::new(
        media_player_schema_name()?,
        schema::media_player_json_schema(),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized media player state and control"))
}

/// Descriptor for `appletv.remote@1` (non-retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn remote_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(remote_schema_name()?, schema::remote_json_schema())
            .with_retained(false)
            .with_safety(SafetyClass::Standard)
            .with_description("Remote key presses, application launch and power for one Apple TV"),
    )
}

/// Descriptor for `appletv.status@1` (retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(status_schema_name()?, schema::status_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description("The Apple TV adapter's own devices and polling"),
    )
}

/// Every schema this adapter registers, in a stable order.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects one of this crate's constant schema tags.
pub fn appletv_schemas() -> SdkResult<Vec<Schema>> {
    Ok(vec![
        media_player_schema()?,
        remote_schema()?,
        status_schema()?,
    ])
}

/// Parsed schema name for `media_player@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::MEDIA_PLAYER_SCHEMA_TAG)
}

/// Parsed schema name for `appletv.remote@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn remote_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::REMOTE_SCHEMA_TAG)
}

/// Parsed schema name for `appletv.status@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::STATUS_SCHEMA_TAG)
}

/// One Apple TV this adapter talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleTvEndpoint {
    /// The device identifier, which is also its thing-key segment.
    pub id: String,
    /// The device's host, validated as local by [`AppleTvConfig::validate`].
    pub host: String,
    /// The AirPlay HTTP port, normally [`endpoint::DEFAULT_AIRPLAY_PORT`].
    pub airplay_port: u16,
    /// The Companion Link TCP port, normally [`endpoint::DEFAULT_COMPANION_PORT`].
    pub companion_port: u16,
    /// The vault handle of this device's pairing credential, when one is sealed.
    pub credential: Option<PairingHandle>,
}

impl AppleTvEndpoint {
    /// Creates an endpoint on the default ports, with no credential.
    #[must_use]
    pub fn new(id: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            host: host.into(),
            airplay_port: endpoint::DEFAULT_AIRPLAY_PORT,
            companion_port: endpoint::DEFAULT_COMPANION_PORT,
            credential: None,
        }
    }

    /// Sets the AirPlay HTTP port.
    #[must_use]
    pub fn with_airplay_port(mut self, port: u16) -> Self {
        self.airplay_port = port;
        self
    }

    /// Sets the Companion Link TCP port.
    #[must_use]
    pub fn with_companion_port(mut self, port: u16) -> Self {
        self.companion_port = port;
        self
    }

    /// Declares the vault handle of this device's pairing credential.
    ///
    /// The handle is a name, never the credential: the manifest declares it as an opaque secret
    /// and the host injects the bytes.
    #[must_use]
    pub fn with_credential(mut self, credential: PairingHandle) -> Self {
        self.credential = Some(credential);
        self
    }

    /// The URL of one AirPlay request target on this device.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the host, port or path is refused by the pure validator.
    pub fn airplay_url(&self, target: &str) -> SdkResult<String> {
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (target, None),
        };
        let mut url = endpoint::airplay_url(&self.host, self.airplay_port, path)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        if let Some(query) = query {
            url.push('?');
            url.push_str(query);
        }
        Ok(url)
    }

    /// The socket address text of this device's Companion Link port.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the host or port is refused by the pure validator.
    pub fn companion_address(&self) -> SdkResult<String> {
        endpoint::companion_address(&self.host, self.companion_port)
            .map_err(|err| SdkError::Protocol(err.to_string()))
    }
}

/// The usual Apple TV deployment, expressed as one value.
///
/// Every field is host policy: the adapter's name, the prefix it owns, the devices it may reach,
/// how often it polls, which wire identifiers it writes and which networks it may reach. The
/// codec sees none of it.
#[derive(Debug, Clone)]
pub struct AppleTvConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// The devices this instance talks to.
    pub devices: Vec<AppleTvEndpoint>,
    /// Interval between poll rounds.
    pub poll_interval: Duration,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// How long one Companion Link exchange is read for.
    pub companion_read_window: Duration,
    /// The AirPlay session identifier the host supplied.
    pub session_id: String,
    /// The wire identifiers this instance writes.
    pub wire: WireIds,
    /// Egress CIDRs declared in the manifest and enforced on every request.
    pub egress_cidrs: Vec<String>,
}

impl AppleTvConfig {
    /// Creates a configuration for a set of devices with Apple TV defaults.
    ///
    /// Defaults: name [`DEFAULT_NAME`], owned prefix [`DEFAULT_OWNED_PREFIX`], a 30 second poll
    /// interval, a five second request timeout, a 250 millisecond Companion Link read window, the
    /// default session identifier, the default wire identifiers and [`DEFAULT_DEVICE_CIDRS`].
    ///
    /// # Errors
    ///
    /// Whatever [`AppleTvConfig::validate`] reports.
    pub fn new<I: IntoIterator<Item = AppleTvEndpoint>>(devices: I) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_NAME.to_owned(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_owned(),
            devices: devices.into_iter().collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            companion_read_window: DEFAULT_COMPANION_READ_WINDOW,
            session_id: DEFAULT_SESSION_ID.to_owned(),
            wire: WireIds::default(),
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name and, with it, the derived principal.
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

    /// Adds one device.
    #[must_use]
    pub fn with_device(mut self, device: AppleTvEndpoint) -> Self {
        self.devices.push(device);
        self
    }

    /// Sets the poll interval, clamped to at least [`MIN_POLL_INTERVAL`].
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(MIN_POLL_INTERVAL);
        self
    }

    /// Sets the per-request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Sets how long one Companion Link exchange is read for.
    #[must_use]
    pub fn with_companion_read_window(mut self, window: Duration) -> Self {
        self.companion_read_window = window;
        self
    }

    /// Sets the AirPlay session identifier.
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self
    }

    /// Replaces the wire identifiers this instance writes.
    #[must_use]
    pub fn with_wire(mut self, wire: WireIds) -> Self {
        self.wire = wire;
        self
    }

    /// Replaces the egress CIDRs declared in the manifest.
    #[must_use]
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Re-checks every rule [`AppleTvConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when there is no device, when a device identifier, host or port is
    /// refused by the pure validator, when the session identifier is unusable, or when the
    /// adapter name or owned prefix is not a usable path.
    pub fn validate(&self) -> SdkResult<()> {
        if self.name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "adapter name must not be empty".to_owned(),
            ));
        }
        if !self.owned_prefix.starts_with('/') {
            return Err(SdkError::Protocol(
                "owned_prefix must start with '/'".to_owned(),
            ));
        }
        if self.devices.is_empty() {
            return Err(SdkError::Protocol(
                "at least one device must be configured".to_owned(),
            ));
        }
        for device in &self.devices {
            codec::validate_device_id(&device.id)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_host(&device.host)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_port(device.airplay_port)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_port(device.companion_port)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
        }
        if airplay::AirPlayRequest::info(&self.session_id).is_err() {
            return Err(SdkError::Protocol(
                "session_id must be a short token of ASCII alphanumerics and dashes".to_owned(),
            ));
        }
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "egress_cidrs must not be empty for a network adapter".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Everything the shell needs at run time.
struct Shell {
    codec: AppleTvCodec,
    state: Mutex<AppleTvState>,
    devices: BTreeMap<String, AppleTvEndpoint>,
    client: reqwest::Client,
    policy: EgressPolicy,
    owned_prefix: String,
    accepted: Vec<SchemaName>,
    wire: WireIds,
    session_id: String,
    transaction: AtomicU64,
    poll_interval: Duration,
    request_timeout: Duration,
    companion_read_window: Duration,
    /// Orders polls and commands per device so an older answer is never folded in over a newer
    /// one; see the module documentation.
    fence: Mutex<StateFence>,
}

impl Shell {
    /// Locks the pure state.
    fn lock_state(&self) -> std::sync::MutexGuard<'_, AppleTvState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Locks the fence.
    fn lock_fence(&self) -> std::sync::MutexGuard<'_, StateFence> {
        self.fence.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// The endpoint of one device.
    fn endpoint(&self, id: &str) -> SdkResult<&AppleTvEndpoint> {
        self.devices
            .get(id)
            .ok_or_else(|| SdkError::Protocol(format!("unknown device '{id}'")))
    }

    /// The plan context for the next call: the configured wire, session and a fresh correlation
    /// number.
    fn plan(&self) -> PlanContext {
        PlanContext::new(
            self.wire.clone(),
            self.session_id.clone(),
            self.transaction.fetch_add(1, Ordering::Relaxed),
        )
    }
}

/// A runnable Apple TV adapter.
///
/// It is an [`Adapter`] over the SDK's [`AdapterApp`]: the manifest, schema registration, thing
/// mounting and request dispatch come from the SDK, and the I/O this crate owns is wired in
/// through `on_init` and `on_run` hooks.
pub struct AppleTvAdapter {
    app: AdapterApp<Arc<Shell>>,
    config: AppleTvConfig,
}

impl AppleTvAdapter {
    /// The configuration this adapter was built from.
    #[must_use]
    pub fn config(&self) -> &AppleTvConfig {
        &self.config
    }

    /// Waits until schemas are registered, things are mounted and startup finished.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when startup failed, [`SdkError::Disconnected`] when the adapter
    /// stopped first.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }

    /// The devices this adapter currently knows about, for diagnostics.
    #[must_use]
    pub fn known_devices(&self) -> Vec<DeviceState> {
        self.app
            .state()
            .lock_state()
            .devices
            .values()
            .cloned()
            .collect()
    }
}

#[async_trait]
impl Adapter for AppleTvAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.app.run(ctx, shutdown).await
    }
}

/// Builds the adapter from a configuration.
///
/// # Errors
///
/// [`SdkError::Protocol`] for a configuration [`AppleTvConfig::validate`] refuses, and any
/// [`SdkError`] from building the SDK app (an unusable name, prefix or schema).
pub fn build_appletv_adapter(config: AppleTvConfig) -> SdkResult<AppleTvAdapter> {
    config.validate()?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.request_timeout)
        .timeout(config.request_timeout)
        .build()
        .map_err(|err| SdkError::HttpTransport(err.to_string()))?;

    let accepted = vec![media_player_schema_name()?, remote_schema_name()?];

    let devices: BTreeMap<String, AppleTvEndpoint> = config
        .devices
        .iter()
        .map(|device| (device.id.clone(), device.clone()))
        .collect();

    let shell = Arc::new(Shell {
        codec: AppleTvCodec::new(),
        state: Mutex::new(AppleTvState::default()),
        devices,
        client,
        policy: EgressPolicy::local_only(config.egress_cidrs.clone()),
        owned_prefix: config.owned_prefix.clone(),
        accepted: accepted.clone(),
        wire: config.wire.clone(),
        session_id: config.session_id.clone(),
        transaction: AtomicU64::new(1),
        poll_interval: config.poll_interval,
        request_timeout: config.request_timeout,
        companion_read_window: config.companion_read_window,
        fence: Mutex::new(StateFence::new()),
    });

    let mut builder: AdapterAppBuilder<Arc<Shell>> =
        AdapterApp::builder(config.name.clone(), config.owned_prefix.clone())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress_local_only(config.egress_cidrs.clone())
            .with_state(Arc::clone(&shell));

    for descriptor in appletv_schemas()? {
        builder = builder.register_schema(descriptor);
    }
    for name in [media_player_schema_name()?, status_schema_name()?] {
        builder = builder.emit_schema(name);
    }
    for name in accepted.clone() {
        builder = builder.accept_schema(name);
    }

    // A credential handle is declared as an opaque secret, so the host injects the bytes and this
    // crate never sees them. Two devices may share one handle; it is declared once.
    let mut declared: Vec<String> = Vec::new();
    for device in &config.devices {
        if let Some(credential) = &device.credential {
            let reference = credential.reference();
            if !declared.contains(&reference) {
                builder = builder.secret_opaque(reference.clone());
                declared.push(reference);
            }
        }
    }

    // Devices and the adapter's own status exist before readiness, so a device thing is declared
    // up front rather than discovered by a poll.
    for device in &config.devices {
        let key = codec::device_key(&device.id).map_err(algebra)?;
        builder = builder.mount_thing(
            format!("{}/{}", config.owned_prefix, key.as_str()),
            vec![media_player_schema_name()?],
            accepted.clone(),
        )?;
    }
    builder = builder.mount_thing(
        format!("{}/{}", config.owned_prefix, codec::STATUS_KEY),
        vec![status_schema_name()?],
        Vec::new(),
    )?;

    let device_glob = format!("{}/devices/*", config.owned_prefix);
    builder = builder
        .on_request_json(
            device_glob.clone(),
            SchemaPattern::Exact(media_player_schema_name()?),
            handle_media_request,
        )?
        .on_request_json(
            device_glob,
            SchemaPattern::Exact(remote_schema_name()?),
            handle_remote_request,
        )?;

    let init_shell = Arc::clone(&shell);
    builder = builder.on_init(move |runtime: AdapterRuntime<Arc<Shell>>| {
        let shell = Arc::clone(&init_shell);
        async move {
            // A device whose configuration names a credential is treated as paired; a device that
            // reports otherwise revokes it on the next exchange.
            let mut inputs: Vec<AppleTvInput> = Vec::new();
            for (id, device) in &shell.devices {
                if device.credential.is_some() {
                    inputs.push(AppleTvInput::Pairing {
                        device: id.clone(),
                        paired: true,
                    });
                }
            }
            if !inputs.is_empty() {
                fold_and_publish(&shell, &runtime, inputs).await?;
            }
            let _ = poll_round(&shell, &runtime).await;
            Ok(())
        }
    });

    let poll_shell = Arc::clone(&shell);
    builder = builder.on_run(move |runtime: AdapterRuntime<Arc<Shell>>| {
        let shell = Arc::clone(&poll_shell);
        async move { run_poll_loop(shell, runtime).await }
    });

    Ok(AppleTvAdapter {
        app: builder.build()?,
        config,
    })
}

/// Handles a `media_player@1` request.
async fn handle_media_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let runtime = req.runtime.clone();
    let key = relative_key(req.path().as_str(), &shell.owned_prefix)?;
    let command: MediaCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler("invalid_command", "payload is not a media_player@1 command")
    })?;

    let plan = shell.plan();
    let calls = {
        let state = shell.lock_state();
        codec::plan_media_command(&state, &key, &command, &plan).map_err(algebra)?
    };
    let device = codec::device_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a device"))?
        .to_owned();

    let performed = perform_all(&shell, &runtime, &device, &calls).await?;
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "device": device,
        "calls": performed,
    })))
}

/// Handles an `appletv.remote@1` request.
async fn handle_remote_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let runtime = req.runtime.clone();
    let key = relative_key(req.path().as_str(), &shell.owned_prefix)?;
    let command: RemoteCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler(
            "invalid_command",
            "payload is not an appletv.remote@1 command",
        )
    })?;

    let plan = shell.plan();
    let calls = {
        let state = shell.lock_state();
        codec::plan_remote_command(&state, &key, &command, &plan).map_err(algebra)?
    };
    let device = codec::device_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a device"))?
        .to_owned();

    let performed = perform_all(&shell, &runtime, &device, &calls).await?;
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "device": device,
        "calls": performed,
    })))
}

/// Performs a planned call list, folding whatever the replies teach into state.
async fn perform_all(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    device: &str,
    calls: &[PlannedCall],
) -> SdkResult<usize> {
    let mut inputs: Vec<AppleTvInput> = Vec::new();
    let mut performed = 0usize;
    let stamp = shell.lock_fence().command_started(device);
    for call in calls {
        match perform(shell, device, call).await {
            Ok(mut produced) => inputs.append(&mut produced),
            Err(err) => {
                let _ = shell.lock_fence().command_settled(device, stamp);
                return Err(err);
            }
        }
        performed += 1;
    }
    // False when a newer command to this device went out meanwhile: its reply, not this one,
    // describes the device now, so this one is answered but changes nothing.
    let current = shell.lock_fence().command_settled(device, stamp);
    if current && !inputs.is_empty() {
        fold_and_publish(shell, runtime, inputs).await?;
    }
    Ok(performed)
}

/// Performs one planned call and returns the inputs its reply implies.
async fn perform(
    shell: &Arc<Shell>,
    device: &str,
    call: &PlannedCall,
) -> SdkResult<Vec<AppleTvInput>> {
    let endpoint = shell.endpoint(device)?;
    match call {
        PlannedCall::AirPlay(request) => {
            let body = perform_airplay(shell, endpoint, request).await?;
            let path = request.target.split('?').next().unwrap_or_default();
            match path {
                airplay::INFO_PATH => {
                    let info = airplay::parse_info(&body)
                        .map_err(|err| SdkError::Protocol(err.to_string()))?;
                    Ok(vec![codec::input_from_info(device, info)])
                }
                airplay::SCRUB_PATH => {
                    let position = airplay::parse_scrub_response(&body)
                        .map_err(|err| SdkError::Protocol(err.to_string()))?;
                    Ok(vec![codec::input_from_scrub(device, position)])
                }
                _ => Ok(Vec::new()),
            }
        }
        PlannedCall::Companion(frame) => {
            let bytes = frame
                .encode(&shell.wire)
                .map_err(|err| SdkError::Protocol(err.to_string()))?;
            let replies = companion_exchange(shell, endpoint, &bytes).await?;
            Ok(replies
                .iter()
                .filter_map(|reply| codec::input_from_frame(device, reply))
                .collect())
        }
    }
}

/// Performs one AirPlay request against one device and returns the reply body.
async fn perform_airplay(
    shell: &Arc<Shell>,
    endpoint: &AppleTvEndpoint,
    request: &AirPlayRequest,
) -> SdkResult<Vec<u8>> {
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;
    let url = endpoint.airplay_url(&request.target)?;

    let method = reqwest::Method::from_bytes(request.method.as_str().as_bytes())
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    let mut builder = shell.client.request(method, &url);
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    if !request.body.is_empty() {
        builder = builder.body(request.body.clone());
    }

    let response = builder
        .send()
        .await
        .map_err(|err| SdkError::HttpTransport(err.without_url().to_string()))?;
    let status = response.status().as_u16();
    airplay::parse_status(status).map_err(|err| SdkError::HttpStatus {
        status,
        detail: err.to_string(),
    })?;
    read_capped(response, MAX_RESPONSE_BYTES).await
}

/// Reads a response body, refusing anything over `cap`.
async fn read_capped(mut response: reqwest::Response, cap: usize) -> SdkResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| SdkError::HttpTransport(err.without_url().to_string()))?
    {
        if out.len() + chunk.len() > cap {
            return Err(SdkError::PayloadTooLarge {
                limit: cap,
                actual: None,
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Writes one Companion Link frame and reads whatever the device answers in the read window.
async fn companion_exchange(
    shell: &Arc<Shell>,
    endpoint: &AppleTvEndpoint,
    out: &[u8],
) -> SdkResult<Vec<CompanionFrame>> {
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;
    let address = endpoint.companion_address()?;

    let mut stream = tokio::time::timeout(shell.request_timeout, TcpStream::connect(&address))
        .await
        .map_err(|_| SdkError::Timeout(format!("connecting to {address} timed out")))?
        .map_err(SdkError::Io)?;
    stream.write_all(out).await.map_err(SdkError::Io)?;
    stream.flush().await.map_err(SdkError::Io)?;

    let bytes = read_window(
        &mut stream,
        shell.companion_read_window,
        MAX_COMPANION_BYTES,
    )
    .await?;
    let (frames, _) = companion::decode_frames(&shell.wire, &bytes)
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    Ok(frames)
}

/// Reads until the peer closes, the window expires or the cap is reached.
async fn read_window(stream: &mut TcpStream, window: Duration, cap: usize) -> SdkResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + window;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                if out.len() + read > cap {
                    return Err(SdkError::PayloadTooLarge {
                        limit: cap,
                        actual: None,
                    });
                }
                out.extend_from_slice(&chunk[..read]);
            }
            Ok(Err(err)) => return Err(SdkError::Io(err)),
            Err(_) => break,
        }
    }

    Ok(out)
}

/// One poll round: every device's `/info`, plus a Companion Link exchange for a paired device.
async fn poll_round(shell: &Arc<Shell>, runtime: &AdapterRuntime<Arc<Shell>>) -> bool {
    let mut inputs: Vec<AppleTvInput> = Vec::new();
    let mut ok = true;
    let mut failed: Option<String> = None;

    let ids: Vec<String> = shell.devices.keys().cloned().collect();
    for id in &ids {
        let paired = shell
            .lock_state()
            .devices
            .get(id)
            .map(|device| device.paired)
            .unwrap_or(false);
        let plan = shell.plan();
        let calls = match codec::plan_poll(paired, &plan) {
            Ok(calls) => calls,
            Err(_) => {
                ok = false;
                failed = Some(id.clone());
                continue;
            }
        };

        // Taken before the poll asks anything: a command sent after this makes its answer stale.
        let stamp = shell.lock_fence().read_started();
        let mut answers: Vec<AppleTvInput> = Vec::new();
        let mut answered = true;
        for call in &calls {
            match perform(shell, id, call).await {
                Ok(mut produced) => answers.append(&mut produced),
                Err(err) => {
                    // Each Apple TV answers or not on its own, so the status can say which.
                    if answered {
                        runtime.device_not_connected(id, &err);
                    }
                    answered = false;
                    ok = false;
                    failed = Some(id.clone());
                }
            }
        }
        if answered {
            runtime.device_connected(id);
        }
        // A stale answer is dropped whole; the next poll reports the device again.
        if shell.lock_fence().is_current(id, stamp) {
            inputs.append(&mut answers);
        }
    }

    inputs.push(if ok {
        AppleTvInput::PollSucceeded
    } else {
        AppleTvInput::PollFailed { device: failed }
    });

    fold_and_publish(shell, runtime, inputs).await.is_ok() && ok
}

/// Folds inputs into the pure state and publishes the deltas they produced.
async fn fold_and_publish(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    inputs: Vec<AppleTvInput>,
) -> SdkResult<()> {
    let deltas = {
        let mut state = shell.lock_state();
        let mut all: Vec<ThingDelta> = Vec::new();
        for input in inputs {
            let (next, produced) = shell.codec.step(&state, input);
            *state = next;
            all.extend(produced);
        }
        all
    };
    publish(shell, runtime, deltas)
}

/// Turns deltas into mounted things and bus facts.
fn publish(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    deltas: Vec<ThingDelta>,
) -> SdkResult<()> {
    for delta in deltas {
        match delta {
            ThingDelta::Upsert {
                key,
                schemas,
                state,
            } => {
                let Some(primary) = schemas.first().cloned() else {
                    continue;
                };
                let handle = ensure_mounted(shell, runtime, &key, &schemas)?;
                emit_fact(runtime, &handle, schema_name(primary.as_str())?, state)?;
            }
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => {
                let handle = ensure_mounted(shell, runtime, &key, std::slice::from_ref(&schema))?;
                emit_fact(runtime, &handle, schema_name(schema.as_str())?, payload)?;
            }
            // The public core API exposes no unmount, so a removed thing keeps its path and its
            // last retained fact; it simply stops receiving new ones.
            ThingDelta::Remove { .. } => {}
        }
    }
    Ok(())
}

/// Mounts a thing under the owned prefix, or returns the handle already mounted there.
fn ensure_mounted(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    key: &ThingKey,
    schemas: &[SchemaTag],
) -> SdkResult<totem_adapter_sdk::ThingHandle> {
    let path = format!("{}/{}", shell.owned_prefix, key.as_str());
    if let Some(handle) = runtime.thing(&path) {
        return Ok(handle);
    }
    let emitted = schemas
        .iter()
        .map(|tag| schema_name(tag.as_str()))
        .collect::<SdkResult<Vec<SchemaName>>>()?;
    runtime.mount_thing(path, emitted, shell.accepted.clone())
}

/// Emits one fact, always stamped as external untrusted data.
fn emit_fact(
    runtime: &AdapterRuntime<Arc<Shell>>,
    handle: &totem_adapter_sdk::ThingHandle,
    schema: SchemaName,
    payload: Value,
) -> SdkResult<()> {
    let event = Event::fact(
        handle.id(),
        handle.path().clone(),
        schema,
        payload,
        runtime.principal().clone(),
        Origin::ExternalUntrusted,
    );
    runtime.ctx().emit(event)?;
    Ok(())
}

/// Polls every device on the configured interval until shutdown.
async fn run_poll_loop(shell: Arc<Shell>, runtime: AdapterRuntime<Arc<Shell>>) -> SdkResult<()> {
    let mut shutdown = runtime.shutdown();
    let mut ticker = tokio::time::interval(shell.poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick of a fresh interval fires immediately, and `on_init` has already polled:
    // consume it so a device is not polled twice at startup.
    ticker.tick().await;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let _ = poll_round(&shell, &runtime).await;
            }
            _ = shutdown.changed() => {
                return Ok(());
            }
        }
    }
}

/// Strips the owned prefix from a bus path and validates the remainder as a thing key.
fn relative_key(path: &str, owned_prefix: &str) -> SdkResult<ThingKey> {
    let trimmed = path.trim_start_matches('/');
    let prefix = owned_prefix.trim_matches('/');
    let rest = trimmed
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| SdkError::handler("unknown_thing", "path is outside this adapter"))?;
    ThingKey::new(rest).map_err(algebra)
}

/// Parses a schema tag into a core schema name.
fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag).map_err(SdkError::Core)
}

/// Maps a pure-algebra error onto the SDK error a handler reports.
fn algebra(err: AlgebraError) -> SdkError {
    match err {
        AlgebraError::UnknownThing { .. } => SdkError::handler("unknown_thing", err.to_string()),
        AlgebraError::UnsupportedCommand { .. } => {
            SdkError::handler("unsupported_command", err.to_string())
        }
        AlgebraError::InvalidKey { .. } | AlgebraError::InvalidSchemaTag { .. } => {
            SdkError::handler("invalid_key", err.to_string())
        }
        other => SdkError::Protocol(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> AppleTvEndpoint {
        AppleTvEndpoint::new("AABBCCDDEEFF", "192.168.1.20")
    }

    #[test]
    fn schema_descriptors_carry_the_documented_flags() {
        let player = media_player_schema().expect("descriptor");
        assert!(player.retained);
        assert_eq!(player.safety, SafetyClass::Standard);

        let remote = remote_schema().expect("descriptor");
        assert!(!remote.retained, "a command schema is not retained");
        assert_eq!(remote.safety, SafetyClass::Standard);

        let status = status_schema().expect("descriptor");
        assert!(status.retained);
        assert_eq!(status.safety, SafetyClass::Standard);

        assert_eq!(appletv_schemas().expect("descriptors").len(), 3);
    }

    #[test]
    fn a_default_configuration_validates() {
        let config = AppleTvConfig::new([device()]).expect("valid");
        assert_eq!(config.name, DEFAULT_NAME);
        assert_eq!(config.owned_prefix, DEFAULT_OWNED_PREFIX);
        assert_eq!(config.poll_interval, DEFAULT_POLL_INTERVAL);
        assert_eq!(config.request_timeout, DEFAULT_REQUEST_TIMEOUT);
        assert_eq!(config.companion_read_window, DEFAULT_COMPANION_READ_WINDOW);
        assert_eq!(config.session_id, DEFAULT_SESSION_ID);
        assert_eq!(config.egress_cidrs, DEFAULT_DEVICE_CIDRS);
        assert_eq!(
            config.devices[0].airplay_port,
            endpoint::DEFAULT_AIRPLAY_PORT
        );
        assert_eq!(
            config.devices[0].companion_port,
            endpoint::DEFAULT_COMPANION_PORT
        );
        assert!(config.devices[0].credential.is_none());
        assert_eq!(
            config
                .with_poll_interval(Duration::from_millis(10))
                .poll_interval,
            MIN_POLL_INTERVAL
        );
    }

    #[test]
    fn a_configuration_refuses_unsafe_devices_and_hosts() {
        assert!(AppleTvConfig::new(Vec::new()).is_err(), "no devices");

        let public = AppleTvConfig::new([AppleTvEndpoint::new("AABBCCDDEEFF", "8.8.8.8")]);
        assert!(public.is_err(), "a public host is refused");

        let metadata =
            AppleTvConfig::new([AppleTvEndpoint::new("AABBCCDDEEFF", "169.254.169.254")]);
        assert!(metadata.is_err(), "a metadata address is refused");

        let traversal = AppleTvConfig::new([AppleTvEndpoint::new("../etc", "192.168.1.20")]);
        assert!(traversal.is_err(), "an unsafe identifier is refused");

        let zero_port = AppleTvConfig::new([device().with_airplay_port(0)]);
        assert!(zero_port.is_err(), "port 0 is refused");

        let zero_companion = AppleTvConfig::new([device().with_companion_port(0)]);
        assert!(zero_companion.is_err(), "port 0 is refused");

        let bad_session = AppleTvConfig::new([device()])
            .expect("valid")
            .with_session_id("bad session");
        assert!(bad_session.validate().is_err());

        let no_egress = AppleTvConfig::new([device()])
            .expect("valid")
            .with_egress_cidrs(Vec::<String>::new());
        assert!(no_egress.validate().is_err());

        let bad_prefix = AppleTvConfig::new([device()])
            .expect("valid")
            .with_owned_prefix("appletv");
        assert!(bad_prefix.validate().is_err());

        let bad_name = AppleTvConfig::new([device()])
            .expect("valid")
            .with_name("  ");
        assert!(bad_name.validate().is_err());
    }

    #[test]
    fn bus_paths_are_reduced_to_relative_thing_keys() {
        assert_eq!(
            relative_key("/appletv/devices/AABBCCDDEEFF", "/appletv")
                .expect("key")
                .as_str(),
            "devices/AABBCCDDEEFF"
        );
        assert!(relative_key("/other/devices/AABBCCDDEEFF", "/appletv").is_err());
        assert!(relative_key("/appletv", "/appletv").is_err());
        assert!(relative_key("/appletv/devices/../etc", "/appletv").is_err());
    }

    #[test]
    fn endpoint_urls_are_built_from_validated_parts() {
        let device = device();
        assert_eq!(
            device.airplay_url("/info").expect("url"),
            "http://192.168.1.20:7000/info"
        );
        assert_eq!(
            device.airplay_url("/rate?value=1").expect("url"),
            "http://192.168.1.20:7000/rate?value=1"
        );
        assert_eq!(
            device.companion_address().expect("address"),
            "192.168.1.20:49152"
        );

        let hostile = AppleTvEndpoint::new("AABBCCDDEEFF", "8.8.8.8");
        assert!(hostile.airplay_url("/info").is_err());
        assert!(hostile.companion_address().is_err());
        assert!(device.airplay_url("info").is_err());
        assert!(device.airplay_url("/a//b").is_err());
    }

    #[test]
    fn a_credential_handle_is_declared_but_never_carried() {
        let handle = PairingHandle::parse("appletv-living-room").expect("handle");
        let device = device().with_credential(handle.clone());
        assert_eq!(device.credential, Some(handle));
    }

    #[test]
    fn building_an_adapter_needs_no_runtime() {
        let config = AppleTvConfig::new([device()]).expect("valid");
        let adapter = build_appletv_adapter(config).expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, DEFAULT_NAME);
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == "media_player@1"));
        assert!(manifest
            .schemas_accepted
            .iter()
            .any(|name| name.as_str() == "appletv.remote@1"));
        assert_eq!(adapter.config().devices.len(), 1);
        assert!(adapter.known_devices().is_empty(), "nothing is polled yet");
    }

    #[test]
    fn an_invalid_configuration_never_builds_an_adapter() {
        let mut broken = AppleTvConfig::new([device()]).expect("valid");
        broken.devices[0].host = "8.8.8.8".to_owned();
        assert!(build_appletv_adapter(broken).is_err());
    }
}
