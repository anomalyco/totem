//! Imperative shell for the LIFX local LAN UDP adapter.
//!
//! Everything here is effect: binding a UDP socket, broadcasting a discovery probe, sending
//! datagrams, waiting for a reply under a bounded retry budget, mounting Things and publishing
//! facts. Every decision — which paths exist, which schemas a Thing publishes, what a Request
//! puts on the wire and what a reply means — comes from [`crate::pure_codec`]. This module
//! holds no second copy of the LIFX model and never encodes or interprets a LIFX frame itself.
//!
//! # No credentials
//!
//! The LIFX LAN protocol has no authentication: any host on the same link can talk to a device.
//! This adapter therefore declares no secret capability at all and only ever declares
//! `EgressRule::LocalOnly` egress. Belt and braces: the pure core refuses to record or send to
//! any address that is not a private, loopback or link-local literal (see
//! [`LifxEndpoint::is_local`]), so a device that answers from a public address never becomes a
//! destination this adapter will talk to.
//!
//! # One socket, one loop
//!
//! A single [`UdpSocket`] is bound once and shared. Exactly one task owns the receive loop, the
//! periodic discovery probe and the periodic refresh, so reducer steps are serialised by
//! construction rather than by a lock held across I/O. A Request handler sends its datagram and
//! then waits on a one-shot channel the receive loop resolves, which is why a command is
//! confirmed from the device's own reply instead of from an optimistic guess.
//!
//! # An older answer never overwrites a newer one
//!
//! Commands run in Request handlers while refresh queries go out from the loop, so answers can
//! arrive in any order: the reply to a refresh sent before a command can land after the reply that
//! confirmed it, and of two commands to one light the older one's reply can land last. Each
//! describes the light before the newer change. The shell stamps every query and command in a
//! [`StateFence`] keyed by the device, keeps the stamp of each query by the sequence number its
//! reply will echo, and drops a reply the fence calls stale instead of publishing the light
//! bouncing back. A superseded command is still answered with what the device reported; only the
//! published state is withheld.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch, OnceCell};
use totem_adapter_sdk::schemas::{
    self as sdk_schemas, BrightnessState, ColorRequest, ColorTempState, SwitchState,
};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, FenceStamp, HandlerResponse, RequestContext, SdkError, SdkResult,
    StateFence, ThingHandle,
};
use totem_adapter_sdk::totem_core::SchemaName;

use crate::packet::{decode_packet, MacAddress, MAX_DATAGRAM_LEN};
use crate::pure_codec::{
    input_from_frame, observed_from_payload, CommandFailure, CommandTicket, LifxEffect,
    LifxEndpoint, LifxFact, LifxInput, LifxReducer, LifxSchema, DEFAULT_TRANSITION_MS,
};
use crate::schemas::{color, lifx_schema_names, lifx_schemas};

/// Default strictly local/private CIDRs permitted for LIFX LAN communication.
pub const DEFAULT_LOCAL_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fd00::/8",
    "::1/128",
];

/// Default address the adapter's UDP socket binds to (an ephemeral port on every interface).
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:0";
/// Default destination of the discovery probe.
pub const DEFAULT_BROADCAST_ADDR: &str = "255.255.255.255:56700";
/// Default interval between discovery broadcasts.
pub const DEFAULT_DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);
/// Default interval between state refreshes of every known device.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);
/// Default time a command waits for its reply before it is retried.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(750);
/// Default bound on how long startup waits for the first device before reporting readiness.
pub const DEFAULT_DISCOVERY_WAIT: Duration = Duration::from_secs(2);
/// Default number of *extra* sends of a command before it is declared failed.
pub const DEFAULT_MAX_RETRIES: u8 = 2;
/// Hard ceiling on the retry budget, so a misconfiguration cannot stall a Request forever.
pub const MAX_RETRY_LIMIT: u8 = 8;
/// Default client identifier stamped into every frame this adapter sends.
pub const DEFAULT_SOURCE_ID: u32 = 0x544F_544D;
/// Upper bound on simultaneously in-flight commands, so a Request flood cannot grow the
/// correlation table without bound.
pub const MAX_PENDING_COMMANDS: usize = 64;

/// Configuration for [`LifxAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifxAdapterConfig {
    /// Adapter name; also the leaf of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Path prefix this adapter owns.
    pub owned_prefix: String,
    /// Address the UDP socket binds to.
    pub bind_addr: String,
    /// Destination of the discovery probe.
    pub broadcast_addr: String,
    /// Extra unicast destinations probed in addition to the broadcast.
    pub static_targets: Vec<String>,
    /// Lights the person entered, as the id each is kept by and its `address:port`: each is
    /// listed from the start under `<owned_prefix>/<id>`, before it answers, and probed directly.
    pub entered_lights: Vec<(String, String)>,
    /// Client identifier stamped into every frame.
    pub source_id: u32,
    /// Transition duration requested for colour and power changes, in milliseconds.
    pub transition_ms: u32,
    /// Interval between discovery broadcasts.
    pub discovery_interval: Duration,
    /// Interval between state refreshes.
    pub poll_interval: Duration,
    /// How long a command waits for its reply before it is retried.
    pub request_timeout: Duration,
    /// How long startup waits for the first device before reporting readiness.
    pub discovery_wait: Duration,
    /// Extra sends of a command before it is declared failed.
    pub max_retries: u8,
    /// CIDRs declared as the adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

impl Default for LifxAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "lifx".to_string(),
            owned_prefix: "/lifx".to_string(),
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            broadcast_addr: DEFAULT_BROADCAST_ADDR.to_string(),
            static_targets: Vec::new(),
            entered_lights: Vec::new(),
            source_id: DEFAULT_SOURCE_ID,
            transition_ms: DEFAULT_TRANSITION_MS,
            discovery_interval: DEFAULT_DISCOVERY_INTERVAL,
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            discovery_wait: DEFAULT_DISCOVERY_WAIT,
            max_retries: DEFAULT_MAX_RETRIES,
            allowed_cidrs: DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl LifxAdapterConfig {
    /// Returns the default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the adapter name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned path prefix.
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into().trim_end_matches('/').to_string();
        self
    }

    /// Overrides the address the UDP socket binds to.
    pub fn with_bind_addr(mut self, addr: impl Into<String>) -> Self {
        self.bind_addr = addr.into();
        self
    }

    /// Overrides the discovery destination.
    pub fn with_broadcast_addr(mut self, addr: impl Into<String>) -> Self {
        self.broadcast_addr = addr.into();
        self
    }

    /// Adds unicast destinations probed in addition to the broadcast.
    pub fn with_static_targets<I, S>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.static_targets = targets.into_iter().map(Into::into).collect();
        self
    }

    /// Lights the person entered, as `(id, "address:port")`; see
    /// [`LifxAdapterConfig::entered_lights`].
    pub fn with_entered_lights<I>(mut self, lights: I) -> Self
    where
        I: IntoIterator<Item = (String, String)>,
    {
        self.entered_lights = lights.into_iter().collect();
        self
    }

    /// Overrides the client identifier stamped into every frame.
    pub fn with_source_id(mut self, source_id: u32) -> Self {
        self.source_id = source_id;
        self
    }

    /// Overrides the transition duration requested for commands.
    pub fn with_transition_ms(mut self, transition_ms: u32) -> Self {
        self.transition_ms = transition_ms;
        self
    }

    /// Overrides the discovery and refresh intervals.
    pub fn with_intervals(mut self, discovery: Duration, poll: Duration) -> Self {
        self.discovery_interval = discovery;
        self.poll_interval = poll;
        self
    }

    /// Overrides the per-attempt reply timeout and the retry budget.
    pub fn with_request_budget(mut self, timeout: Duration, max_retries: u8) -> Self {
        self.request_timeout = timeout;
        self.max_retries = max_retries;
        self
    }

    /// Overrides how long startup waits for the first device.
    pub fn with_discovery_wait(mut self, wait: Duration) -> Self {
        self.discovery_wait = wait;
        self
    }

    /// Overrides the CIDRs declared as permitted egress.
    pub fn with_allowed_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "lifx adapter_name must not be empty".to_string(),
            ));
        }
        if !self.owned_prefix.starts_with('/') {
            return Err(SdkError::Protocol(format!(
                "lifx owned_prefix '{}' must be an absolute path",
                self.owned_prefix
            )));
        }
        if self.source_id == 0 {
            return Err(SdkError::Protocol(
                "lifx source_id must not be zero".to_string(),
            ));
        }
        if self.max_retries > MAX_RETRY_LIMIT {
            return Err(SdkError::Protocol(format!(
                "lifx max_retries {} exceeds the limit of {MAX_RETRY_LIMIT}",
                self.max_retries
            )));
        }
        if self.request_timeout.is_zero() {
            return Err(SdkError::Protocol(
                "lifx request_timeout must be greater than zero".to_string(),
            ));
        }
        if self.discovery_interval.is_zero() || self.poll_interval.is_zero() {
            return Err(SdkError::Protocol(
                "lifx discovery_interval and poll_interval must be greater than zero".to_string(),
            ));
        }
        if self.allowed_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "lifx allowed_cidrs must not be empty".to_string(),
            ));
        }
        parse_socket_addr(&self.bind_addr)?;
        parse_socket_addr(&self.broadcast_addr)?;
        Ok(())
    }
}

fn parse_socket_addr(raw: &str) -> SdkResult<SocketAddr> {
    raw.parse::<SocketAddr>().map_err(|err| {
        SdkError::Protocol(format!("invalid socket address '{raw}': {err}"))
    })
}

fn parse_static_target(raw: &str) -> SdkResult<LifxEndpoint> {
    let addr = parse_socket_addr(raw)?;
    let endpoint = LifxEndpoint::new(addr.ip().to_string(), addr.port());
    if !endpoint.is_permitted_destination() {
        return Err(SdkError::Protocol(format!(
            "static LIFX target '{raw}' is not a local address"
        )));
    }
    Ok(endpoint)
}

/// Resolves a pure endpoint to a socket address without ever consulting a resolver.
///
/// The host is already a literal by the time the pure core produced it, so a name lookup here
/// would only add a way for a device-supplied string to point somewhere else.
fn socket_addr_of(endpoint: &LifxEndpoint) -> SdkResult<SocketAddr> {
    let ip = endpoint.host.parse::<std::net::IpAddr>().map_err(|err| {
        SdkError::Protocol(format!(
            "invalid LIFX endpoint host '{}': {err}",
            endpoint.host
        ))
    })?;
    Ok(SocketAddr::new(ip, endpoint.port))
}

/// What a command's reply resolved to.
enum CommandOutcome {
    /// The device confirmed the command with this fact; `publish` is false when a newer command
    /// to the same device was sent meanwhile, so the fact is no longer the device's state.
    Confirmed { fact: LifxFact, publish: bool },
    /// The command failed with this code and message.
    Rejected { code: String, message: String },
}

/// One in-flight command awaiting its reply.
struct PendingCommand {
    id: u64,
    mac: Option<MacAddress>,
    endpoint: LifxEndpoint,
    sequence: u8,
    ticket: CommandTicket,
    /// Fence key and stamp taken when the command went out.
    fence: (String, FenceStamp),
    slot: Arc<Mutex<Option<oneshot::Sender<CommandOutcome>>>>,
}

/// The result of performing one reducer step's effects.
enum Applied {
    /// Effects were performed and nothing needs answering.
    None,
    /// A Request was confirmed with this fact, published only when `publish` is true.
    Confirmed { fact: LifxFact, publish: bool },
    /// A Request was rejected with this code and message.
    Rejected { code: String, message: String },
}

/// Who is performing a step's effects.
#[derive(Clone, Copy)]
enum ApplyMode {
    /// A Request handler: a command datagram is sent and its reply awaited.
    Handler,
    /// The receive loop: datagrams are fire-and-forget, because awaiting one here would
    /// deadlock the only task that can receive it.
    Loop,
}

/// Shared effect state: the pure reducer plus the transport it drives.
struct LifxShell {
    config: LifxAdapterConfig,
    reducer: Arc<RwLock<LifxReducer>>,
    socket: Arc<OnceCell<Arc<UdpSocket>>>,
    pending: Arc<Mutex<Vec<PendingCommand>>>,
    next_command_id: AtomicU64,
    static_targets: Vec<LifxEndpoint>,
    discovered_tx: watch::Sender<bool>,
    /// Orders queries and commands per device; see the module documentation.
    fence: Mutex<StateFence>,
    /// For each sequence number, the device and stamp of the latest query sent with it. A reply
    /// echoes its query's sequence, so this is how a reply finds when its question left.
    /// Indexed by the sequence number, one slot per possible value.
    query_stamps: Mutex<Vec<Option<(String, FenceStamp)>>>,
}

impl LifxShell {
    fn new(
        config: LifxAdapterConfig,
        static_targets: Vec<LifxEndpoint>,
        discovered_tx: watch::Sender<bool>,
    ) -> Self {
        let reducer = LifxReducer::new(
            config.owned_prefix.clone(),
            config.source_id,
            config.transition_ms,
        );
        Self {
            config,
            reducer: Arc::new(RwLock::new(reducer)),
            socket: Arc::new(OnceCell::new()),
            pending: Arc::new(Mutex::new(Vec::new())),
            next_command_id: AtomicU64::new(1),
            static_targets,
            discovered_tx,
            fence: Mutex::new(StateFence::new()),
            query_stamps: Mutex::new(vec![None; usize::from(u8::MAX) + 1]),
        }
    }

    /// A query with `sequence` is about to go to the device `mac`.
    fn query_sent(&self, mac: MacAddress, sequence: u8) {
        let stamp = self.fence.lock().read_started();
        if let Some(slot) = self.query_stamps.lock().get_mut(usize::from(sequence)) {
            *slot = Some((fence_key(mac), stamp));
        }
    }

    /// `sequence` now belongs to a datagram that is not a query of one device.
    fn forget_sequence(&self, sequence: u8) {
        if let Some(slot) = self.query_stamps.lock().get_mut(usize::from(sequence)) {
            *slot = None;
        }
    }

    /// Whether a reply from `mac` echoing `sequence` still describes the device's latest state.
    ///
    /// A reply that answers no query this shell sent (an unsolicited state report) is current.
    fn reply_is_current(&self, mac: MacAddress, sequence: u8) -> bool {
        let key = fence_key(mac);
        let stamp = match self.query_stamps.lock().get(usize::from(sequence)) {
            Some(Some((queried, stamp))) if *queried == key => *stamp,
            _ => return true,
        };
        self.fence.lock().is_current(&key, stamp)
    }

    fn reduce(&self, input: LifxInput) -> Vec<LifxEffect> {
        self.reducer.write().reduce(input)
    }

    fn mark_discovered(&self) {
        let _ = self.discovered_tx.send(true);
    }

    /// Binds the shared socket on first use and returns it.
    async fn socket(&self) -> SdkResult<Arc<UdpSocket>> {
        let socket = self
            .socket
            .get_or_try_init(|| async {
                let addr = parse_socket_addr(&self.config.bind_addr)?;
                let socket = UdpSocket::bind(addr).await?;
                socket.set_broadcast(true)?;
                Ok::<Arc<UdpSocket>, SdkError>(Arc::new(socket))
            })
            .await?;
        Ok(Arc::clone(socket))
    }

    /// Every destination one discovery step probes.
    fn discovery_endpoints(&self) -> Vec<LifxEndpoint> {
        let mut endpoints = Vec::with_capacity(self.static_targets.len().saturating_add(1));
        if let Ok(addr) = self.config.broadcast_addr.parse::<SocketAddr>() {
            endpoints.push(LifxEndpoint::new(addr.ip().to_string(), addr.port()));
        }
        endpoints.extend(self.static_targets.iter().cloned());
        endpoints
    }

    fn register_pending(
        &self,
        mac: Option<MacAddress>,
        endpoint: LifxEndpoint,
        sequence: u8,
        ticket: CommandTicket,
        fence: (String, FenceStamp),
        slot: Arc<Mutex<Option<oneshot::Sender<CommandOutcome>>>>,
    ) -> SdkResult<u64> {
        let mut guard = self.pending.lock();
        if guard.len() >= MAX_PENDING_COMMANDS {
            return Err(SdkError::Protocol(
                "too many in-flight LIFX commands".to_string(),
            ));
        }
        let id = self.next_command_id.fetch_add(1, Ordering::Relaxed);
        guard.push(PendingCommand {
            id,
            mac,
            endpoint,
            sequence,
            ticket,
            fence,
            slot,
        });
        Ok(id)
    }

    fn remove_pending(&self, id: u64) {
        self.pending.lock().retain(|pending| pending.id != id);
    }

    /// Claims the in-flight command a datagram answers, if any.
    fn take_pending(
        &self,
        mac: Option<MacAddress>,
        endpoint: &LifxEndpoint,
        sequence: u8,
    ) -> Option<PendingCommand> {
        let mut guard = self.pending.lock();
        let index = guard.iter().position(|pending| {
            pending.sequence == sequence
                && (pending.endpoint == *endpoint || (mac.is_some() && pending.mac == mac))
        })?;
        Some(guard.remove(index))
    }
}

/// Configured LIFX local LAN Adapter wrapping a runnable [`AdapterApp`].
pub struct LifxAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
}

impl LifxAdapter {
    /// Builds a validated [`LifxAdapter`] and its underlying [`AdapterApp`].
    pub fn build(config: LifxAdapterConfig) -> SdkResult<Self> {
        config.validate()?;

        let mut static_targets = Vec::with_capacity(config.static_targets.len());
        for raw in &config.static_targets {
            static_targets.push(parse_static_target(raw)?);
        }
        // A light entered by its address is asked directly, as well as found on its own.
        for (_, raw) in &config.entered_lights {
            let endpoint = parse_static_target(raw)?;
            if !static_targets.contains(&endpoint) {
                static_targets.push(endpoint);
            }
        }

        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let request_glob = format!("{prefix}/**");
        let (discovered_tx, discovered_rx) = watch::channel(false);
        let shell = Arc::new(LifxShell::new(
            config.clone(),
            static_targets,
            discovered_tx,
        ));

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_local_only(config.allowed_cidrs.clone())
            .register_schemas(lifx_schemas())
            .emit_schemas(lifx_schema_names())
            .accept_schemas(lifx_schema_names())
            .allow_mount(&request_glob)?;

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<SwitchState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let input = LifxInput::SwitchRequest {
                            path: req.path().as_str().to_string(),
                            on: desired.on,
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<BrightnessState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let input = LifxInput::BrightnessRequest {
                            path: req.path().as_str().to_string(),
                            level: desired.level,
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<ColorRequest, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let path = req.path().as_str().to_string();
                        let (cur_hue, cur_sat) =
                            shell.reducer.read().state().current_color_hs(&path);
                        let input = LifxInput::ColorRequest {
                            path,
                            hue: desired.hue.unwrap_or(cur_hue),
                            saturation: desired.saturation.unwrap_or(cur_sat),
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        {
            let shell = Arc::clone(&shell);
            builder = builder.on_request_typed::<ColorTempState, _, _>(
                &request_glob,
                move |req, desired| {
                    let shell = Arc::clone(&shell);
                    async move {
                        let input = LifxInput::ColorTempRequest {
                            path: req.path().as_str().to_string(),
                            kelvin: desired.kelvin,
                        };
                        handle_request(req, input, &shell).await
                    }
                },
            )?;
        }

        let app = builder
            .on_init(move |rt| {
                let shell = Arc::clone(&shell);
                async move { run_init(rt, shell).await }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            discovered_rx,
        })
    }

    /// Returns the underlying runnable [`AdapterApp`] for mounting on a supervisor or
    /// [`TestHarness`](totem_adapter_sdk::TestHarness).
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one device has been discovered and mounted.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut rx = self.discovered_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "lifx adapter stopped before discovering a device".to_string(),
                ));
            }
        }
    }
}

fn schema_name(schema: LifxSchema) -> SchemaName {
    match schema {
        LifxSchema::Switch => sdk_schemas::switch(),
        LifxSchema::Brightness => sdk_schemas::brightness(),
        LifxSchema::Color => color(),
        LifxSchema::ColorTemp => sdk_schemas::color_temp(),
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &LifxFact) {
    let outcome = match fact {
        LifxFact::Switch(state) => handle.emit_typed(state),
        LifxFact::Brightness(state) => handle.emit_typed(state),
        LifxFact::Color(state) => handle.emit_typed(state),
        LifxFact::ColorTemp(state) => handle.emit_typed(state),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "Could not publish a LIFX change");
    }
}

/// The key a device's queries and commands are fenced under: commands to a device and to its
/// zones change what every query of that device reports.
fn fence_key(mac: MacAddress) -> String {
    mac.to_hex()
}

/// Answers a confirmed Request, publishing the confirmed fact only when `publish` is true.
fn confirm(req: &RequestContext, fact: &LifxFact, publish: bool) -> SdkResult<HandlerResponse> {
    match fact {
        LifxFact::Switch(state) => {
            if publish {
                let _ = req.emit_typed_fact_caused_by(state);
            }
            HandlerResponse::typed(state)
        }
        LifxFact::Brightness(state) => {
            if publish {
                let _ = req.emit_typed_fact_caused_by(state);
            }
            HandlerResponse::typed(state)
        }
        LifxFact::Color(state) => {
            if publish {
                let _ = req.emit_typed_fact_caused_by(state);
            }
            HandlerResponse::typed(state)
        }
        LifxFact::ColorTemp(state) => {
            if publish {
                let _ = req.emit_typed_fact_caused_by(state);
            }
            HandlerResponse::typed(state)
        }
    }
}

async fn send_datagram(
    socket: &UdpSocket,
    endpoint: &LifxEndpoint,
    bytes: &[u8],
) -> SdkResult<()> {
    let addr = socket_addr_of(endpoint)?;
    socket.send_to(bytes, addr).await?;
    Ok(())
}

/// Performs one reducer step's effects, in order.
///
/// No reducer lock is held across any of this. One failed mount is isolated: it is logged, the
/// reducer is told to forget that path so it stops believing the Thing is mounted, and the rest
/// of the batch still runs.
async fn apply_effects(
    shell: &LifxShell,
    rt: &AdapterRuntime,
    mode: ApplyMode,
    effects: Vec<LifxEffect>,
) -> SdkResult<Applied> {
    for effect in effects {
        match effect {
            LifxEffect::MountThing { path, schemas } => {
                // A light entered by its address was listed before it answered.
                if rt.thing(&path).is_some() {
                    shell.mark_discovered();
                    continue;
                }
                let names: Vec<SchemaName> = schemas.into_iter().map(schema_name).collect();
                match rt.mount_thing(&path, names.clone(), names) {
                    Ok(_) => shell.mark_discovered(),
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "Could not add a LIFX light to the hub; skipping it"
                        );
                        let _ = shell.reduce(LifxInput::Forget { path });
                    }
                }
            }
            LifxEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "A LIFX change has no device in the hub; skipping it"
                ),
            },
            LifxEffect::SendDatagram {
                endpoint,
                target,
                sequence,
                bytes,
                command,
                ..
            } => {
                let mac = target.mac();
                match (mode, command) {
                    (ApplyMode::Handler, Some(ticket)) => {
                        return run_command(shell, rt, mac, &endpoint, sequence, &bytes, ticket)
                            .await;
                    }
                    (_, command) => {
                        if command.is_some() {
                            tracing::warn!(
                                "LIFX command datagram outside a Request context; sending without awaiting a reply"
                            );
                        }
                        let socket = shell.socket().await?;
                        match (mac, &command) {
                            // Recorded before the send, so a reply can never precede its stamp.
                            (Some(mac), None) => shell.query_sent(mac, sequence),
                            _ => shell.forget_sequence(sequence),
                        }
                        if let Err(err) = send_datagram(&socket, &endpoint, &bytes).await {
                            tracing::warn!(
                                endpoint = %endpoint.key(),
                                error = %err,
                                "failed to send LIFX datagram"
                            );
                        }
                    }
                }
            }
            LifxEffect::Confirmed { fact } => {
                return Ok(Applied::Confirmed {
                    fact,
                    publish: true,
                })
            }
            LifxEffect::Rejected { code, message } => {
                return Ok(Applied::Rejected { code, message })
            }
        }
    }
    Ok(Applied::None)
}

/// Sends one command datagram and waits for the device's own reply, retrying within the
/// configured budget.
///
/// The reply is never awaited by this task: the receive loop reduces it and resolves the
/// one-shot slot, so a device that answers is confirmed by what it actually reported.
async fn run_command(
    shell: &LifxShell,
    rt: &AdapterRuntime,
    mac: Option<MacAddress>,
    endpoint: &LifxEndpoint,
    sequence: u8,
    bytes: &[u8],
    ticket: CommandTicket,
) -> SdkResult<Applied> {
    let socket = shell.socket().await?;
    let (tx, mut rx) = oneshot::channel::<CommandOutcome>();
    let slot = Arc::new(Mutex::new(Some(tx)));
    let key = mac.map_or_else(|| ticket.path.clone(), fence_key);
    shell.forget_sequence(sequence);
    let stamp = shell.fence.lock().command_started(&key);
    let id = match shell.register_pending(
        mac,
        endpoint.clone(),
        sequence,
        ticket.clone(),
        (key.clone(), stamp),
        Arc::clone(&slot),
    ) {
        Ok(id) => id,
        Err(err) => {
            let _ = shell.fence.lock().command_settled(&key, stamp);
            return Err(err);
        }
    };

    let mut attempt = 0u8;
    let outcome = loop {
        if let Err(err) = send_datagram(&socket, endpoint, bytes).await {
            tracing::warn!(
                endpoint = %endpoint.key(),
                error = %err,
                "failed to send LIFX command datagram"
            );
        }
        match tokio::time::timeout(shell.config.request_timeout, &mut rx).await {
            Ok(Ok(outcome)) => break Some(outcome),
            Ok(Err(_)) => break None,
            Err(_) => {
                attempt = attempt.saturating_add(1);
                if attempt > shell.config.max_retries {
                    break None;
                }
            }
        }
    };
    shell.remove_pending(id);

    if let Some(outcome) = outcome {
        return Ok(match outcome {
            CommandOutcome::Confirmed { fact, publish } => Applied::Confirmed { fact, publish },
            CommandOutcome::Rejected { code, message } => Applied::Rejected { code, message },
        });
    }
    // No reply: the device may or may not have applied the command, so a query that overlapped
    // it says nothing reliable either.
    let _ = shell.fence.lock().command_settled(&key, stamp);

    let effects = shell.reduce(LifxInput::CommandFailed {
        path: ticket.path.clone(),
        intent: ticket.intent.clone(),
        reason: CommandFailure::Timeout,
    });
    // Boxed: `apply_effects` calls this function, so the cycle needs one level of indirection.
    Box::pin(apply_effects(shell, rt, ApplyMode::Loop, effects)).await
}

/// Reduces one received datagram and performs whatever it means.
async fn handle_datagram(
    shell: &LifxShell,
    rt: &AdapterRuntime,
    bytes: &[u8],
    from: SocketAddr,
) {
    let decoded = match decode_packet(bytes) {
        Ok(decoded) => decoded,
        Err(err) => {
            tracing::debug!(error = %err, "ignoring unparseable LIFX datagram");
            return;
        }
    };
    let endpoint = LifxEndpoint::new(from.ip().to_string(), from.port());
    if !endpoint.is_local() {
        tracing::warn!(
            endpoint = %endpoint.key(),
            "ignoring a LIFX datagram from a non-local address"
        );
        return;
    }
    let mac = decoded.header.target.mac();

    if let Some(pending) = shell.take_pending(mac, &endpoint, decoded.header.sequence) {
        let Some(observed) = observed_from_payload(decoded.payload) else {
            tracing::debug!("LIFX command reply carried no state; leaving the command pending");
            return;
        };
        let (key, stamp) = &pending.fence;
        let publish = shell.fence.lock().command_settled(key, *stamp);
        let mut effects = shell.reduce(LifxInput::CommandReply {
            path: pending.ticket.path.clone(),
            intent: pending.ticket.intent.clone(),
            observed,
        });
        if !publish {
            // A newer command to this device went out after this one: its reply, not this one,
            // describes the device now.
            effects.retain(|effect| !matches!(effect, LifxEffect::EmitFact { .. }));
        }
        let outcome = match apply_effects(shell, rt, ApplyMode::Loop, effects).await {
            Ok(Applied::Confirmed { fact, .. }) => CommandOutcome::Confirmed { fact, publish },
            Ok(Applied::Rejected { code, message }) => CommandOutcome::Rejected { code, message },
            Ok(Applied::None) => CommandOutcome::Rejected {
                code: CommandFailure::Timeout.code().to_string(),
                message: "the LIFX reply confirmed nothing".to_string(),
            },
            Err(err) => CommandOutcome::Rejected {
                code: err.error_code().to_string(),
                message: err.to_string(),
            },
        };
        let mut slot = pending.slot.lock();
        if let Some(sender) = slot.take() {
            let _ = sender.send(outcome);
        }
        return;
    }

    let Some(mac) = mac else {
        return;
    };
    if !shell.reply_is_current(mac, decoded.header.sequence) {
        tracing::debug!(
            sequence = decoded.header.sequence,
            "dropping a LIFX reply to a query sent before a newer command"
        );
        return;
    }
    let Some(input) = input_from_frame(mac, &endpoint, decoded.payload) else {
        return;
    };
    let effects = shell.reduce(input);
    if let Err(err) = apply_effects(shell, rt, ApplyMode::Loop, effects).await {
        tracing::warn!(error = %err, "failed to apply LIFX effects");
    }
}

/// The single task owning the socket: receive, discovery and refresh.
async fn run_io_loop(rt: AdapterRuntime, shell: Arc<LifxShell>) -> SdkResult<()> {
    let socket = shell.socket().await?;
    let mut buffer = vec![0u8; MAX_DATAGRAM_LEN];
    let mut discovery = tokio::time::interval(shell.config.discovery_interval);
    let mut poll = tokio::time::interval(shell.config.poll_interval);
    discovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = rt.shutdown();
    let mut quiet = totem_adapter_sdk::QuietPolls::default();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = discovery.tick() => {
                let effects = shell.reduce(LifxInput::Discover {
                    endpoints: shell.discovery_endpoints(),
                });
                if let Err(err) = apply_effects(&shell, &rt, ApplyMode::Loop, effects).await {
                    tracing::warn!(error = %err, "LIFX discovery step failed");
                }
            }
            _ = poll.tick() => {
                if quiet.polled() {
                    rt.not_connected("no device answered");
                }
                let effects = shell.reduce(LifxInput::PollTick);
                if let Err(err) = apply_effects(&shell, &rt, ApplyMode::Loop, effects).await {
                    tracing::warn!(error = %err, "LIFX refresh step failed");
                }
            }
            received = socket.recv_from(&mut buffer) => {
                match received {
                    Ok((len, from)) => {
                        let Some(bytes) = buffer.get(..len) else {
                            continue;
                        };
                        quiet.heard();
                        rt.connected();
                        handle_datagram(&shell, &rt, bytes, from).await;
                    }
                    Err(err) => {
                        rt.not_connected(&err);
                        tracing::warn!(error = %err, "LIFX socket receive failed");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Startup: bind, start the receive loop, probe once, then wait a bounded time for a device.
async fn run_init(rt: AdapterRuntime, shell: Arc<LifxShell>) -> SdkResult<()> {
    // The lights the person entered exist from the start, under the names they gave them,
    // whether or not they answer.
    for (id, raw) in &shell.config.entered_lights {
        let endpoint = parse_static_target(raw)?;
        let effects = shell.reducer.write().enter(id, &endpoint);
        apply_effects(&shell, &rt, ApplyMode::Loop, effects).await?;
    }
    shell.socket().await?;

    let loop_rt = rt.clone();
    let loop_shell = Arc::clone(&shell);
    tokio::spawn(async move {
        let report_rt = loop_rt.clone();
        if let Err(err) = run_io_loop(loop_rt, loop_shell).await {
            tracing::warn!(error = %err, "The connection to LIFX lights stopped with an error");
            report_rt.not_connected(&err);
        }
    });

    let effects = shell.reduce(LifxInput::Discover {
        endpoints: shell.discovery_endpoints(),
    });
    apply_effects(&shell, &rt, ApplyMode::Loop, effects).await?;

    let mut discovered = shell.discovered_tx.subscribe();
    let wait = shell.config.discovery_wait;
    let mut shutdown = rt.shutdown();
    tokio::select! {
        _ = tokio::time::timeout(wait, async {
            loop {
                if *discovered.borrow() {
                    break;
                }
                if discovered.changed().await.is_err() {
                    break;
                }
            }
        }) => {}
        changed = shutdown.changed() => {
            let _ = changed;
        }
    }
    Ok(())
}

async fn handle_request(
    req: RequestContext,
    input: LifxInput,
    shell: &LifxShell,
) -> SdkResult<HandlerResponse> {
    let effects = shell.reduce(input);
    match apply_effects(shell, &req.runtime, ApplyMode::Handler, effects).await? {
        Applied::Confirmed { fact, publish } => confirm(&req, &fact, publish),
        Applied::Rejected { code, message } => Err(SdkError::handler(code, message)),
        Applied::None => Err(SdkError::Protocol(
            "lifx request produced no confirmation".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability};

    #[test]
    fn manifest_declares_local_egress_and_no_secret() {
        let adapter = LifxAdapter::build(LifxAdapterConfig::new()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "lifx");
        assert_eq!(manifest.owned_prefix.as_str(), "/lifx");
        assert!(manifest
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::LocalOnly { .. }))));
        assert!(
            !manifest
                .sandbox
                .iter()
                .any(|cap| matches!(cap, SandboxCapability::Secret(_))),
            "the LIFX LAN protocol has no credential to declare"
        );
    }

    #[test]
    fn manifest_declares_the_four_schemas_it_owns() {
        let adapter = LifxAdapter::build(LifxAdapterConfig::new()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        let emitted: Vec<&str> = manifest
            .schemas_emitted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for expected in ["switch@1", "brightness@1", "color@1", "color_temp@1"] {
            assert!(emitted.contains(&expected), "missing {expected}");
        }
        let accepted: Vec<&str> = manifest
            .schemas_accepted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for expected in ["switch@1", "brightness@1", "color@1", "color_temp@1"] {
            assert!(accepted.contains(&expected), "missing {expected}");
        }
    }

    #[test]
    fn rejects_invalid_configuration() {
        assert!(LifxAdapter::build(LifxAdapterConfig::new().with_name("  ")).is_err());
        assert!(LifxAdapter::build(LifxAdapterConfig::new().with_owned_prefix("lifx")).is_err());
        assert!(LifxAdapter::build(LifxAdapterConfig::new().with_source_id(0)).is_err());
        assert!(LifxAdapter::build(
            LifxAdapterConfig::new().with_request_budget(Duration::from_millis(10), 99)
        )
        .is_err());
        assert!(LifxAdapter::build(
            LifxAdapterConfig::new().with_request_budget(Duration::ZERO, 1)
        )
        .is_err());
        assert!(LifxAdapter::build(LifxAdapterConfig::new().with_bind_addr("not-an-address"))
            .is_err());
        assert!(LifxAdapter::build(LifxAdapterConfig::new().with_allowed_cidrs(Vec::<String>::new()))
            .is_err());
        assert!(
            LifxAdapter::build(LifxAdapterConfig::new().with_static_targets(["8.8.8.8:56700"]))
                .is_err(),
            "a public static target is refused"
        );
        assert!(
            LifxAdapter::build(LifxAdapterConfig::new().with_allowed_cidrs(["0.0.0.0/0"])).is_err(),
            "a public egress CIDR is refused"
        );
    }

    #[test]
    fn static_targets_must_be_local() {
        let adapter = LifxAdapter::build(
            LifxAdapterConfig::new().with_static_targets(["127.0.0.1:56700", "192.168.1.9:56700"]),
        )
        .expect("builds");
        let app = adapter.app();
        assert_eq!(app.manifest().name, "lifx");
    }
}
