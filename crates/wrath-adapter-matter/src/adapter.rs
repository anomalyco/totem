//! Matter Controller Sidecar Adapter: connection, projection, and command routing.
//!
//! One background runner owns the WebSocket socket and the bounded pending-request map.
//! Request handlers never touch the socket directly; they enqueue a [`DeviceCommandArgs`]
//! job on a bounded channel and await a correlated reply with a per-request timeout.
//! When the connection drops, every pending waiter and every queued job fails immediately
//! with [`SdkError::Disconnected`], then the runner reconnects with exponential backoff and
//! performs a full `server_info` -> `start_listening` resync before accepting new commands.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::schemas::{
    self, BrightnessState, ColorTempState, OccupancyState, SwitchState, TemperatureReading,
    ThermostatState,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, LastWord, RequestContext, SdkError, SdkResult,
    ThingHandle, WordStamp,
};
use tracing::{debug, info, warn};
use url::Url;
use uuid::Uuid;

use crate::protocol::{
    device_command_frame, extract_node_id, extract_nodes_with_limit, is_supported_cluster,
    parse_attribute_update, parse_incoming, start_listening_frame, write_attribute_frame,
    AttributePath, DeviceCommandArgs, IncomingFrame, MatterNode, ServerInfoMessage,
    WriteAttributeArgs, ATTR_COLOR_TEMPERATURE_MIREDS, ATTR_CURRENT_LEVEL, ATTR_LOCAL_TEMPERATURE,
    ATTR_LOCK_STATE, ATTR_MEASURED_VALUE, ATTR_OCCUPANCY, ATTR_OCCUPIED_COOLING_SETPOINT,
    ATTR_OCCUPIED_HEATING_SETPOINT, ATTR_ON_OFF, ATTR_SYSTEM_MODE, CLUSTER_COLOR_CONTROL,
    CLUSTER_DOOR_LOCK, CLUSTER_LEVEL_CONTROL, CLUSTER_OCCUPANCY_SENSING, CLUSTER_ON_OFF,
    CLUSTER_TEMPERATURE_MEASUREMENT, CLUSTER_THERMOSTAT, COMMAND_LOCK_DOOR,
    COMMAND_MOVE_TO_COLOR_TEMPERATURE, COMMAND_MOVE_TO_LEVEL_WITH_ON_OFF, COMMAND_OFF, COMMAND_ON,
    COMMAND_UNLOCK_DOOR, SYSTEM_MODE_AUTO, SYSTEM_MODE_COOL, SYSTEM_MODE_HEAT, SYSTEM_MODE_OFF,
};
use crate::schemas::{lock, LockState};
use crate::transport::{
    TungsteniteTransport, WsConnection, WsTransport, DEFAULT_MAX_WS_FRAME_BYTES,
};

/// Hard cap on correlated outbound commands awaiting a sidecar response.
pub const MAX_PENDING_REQUESTS: usize = 256;
/// Bounded queue capacity between Request handlers and the socket runner.
const OUTBOUND_QUEUE_CAPACITY: usize = 256;
/// How often the runner prunes pending replies whose deadline has passed.
pub const PENDING_SWEEP_INTERVAL: Duration = Duration::from_millis(250);
/// Matter "timed interaction" timeout attached to DoorLock lock/unlock commands.
pub const DOOR_LOCK_TIMED_REQUEST_TIMEOUT_MS: u32 = 1000;

/// The fixed set of Matter `(cluster, attribute)` pairs this Adapter projects into Facts.
///
/// The cached attribute set is deliberately closed: unknown clusters/attributes are never
/// stored, so a hostile sidecar cannot grow adapter memory or smuggle arbitrary JSON into a
/// projected payload.
pub const PROJECTED_ATTRIBUTES: [(u32, u32); 10] = [
    (CLUSTER_ON_OFF, ATTR_ON_OFF),
    (CLUSTER_LEVEL_CONTROL, ATTR_CURRENT_LEVEL),
    (CLUSTER_COLOR_CONTROL, ATTR_COLOR_TEMPERATURE_MIREDS),
    (CLUSTER_DOOR_LOCK, ATTR_LOCK_STATE),
    (CLUSTER_THERMOSTAT, ATTR_LOCAL_TEMPERATURE),
    (CLUSTER_THERMOSTAT, ATTR_OCCUPIED_COOLING_SETPOINT),
    (CLUSTER_THERMOSTAT, ATTR_OCCUPIED_HEATING_SETPOINT),
    (CLUSTER_THERMOSTAT, ATTR_SYSTEM_MODE),
    (CLUSTER_TEMPERATURE_MEASUREMENT, ATTR_MEASURED_VALUE),
    (CLUSTER_OCCUPANCY_SENSING, ATTR_OCCUPANCY),
];

/// Live counters describing what the Adapter has mounted and cached.
///
/// Cheap to clone (shared `Arc`-backed atomics) and safe to read from tests or metrics.
#[derive(Debug, Default)]
pub struct MatterDiagnostics {
    cached_attributes: AtomicUsize,
    mounted_things: AtomicUsize,
    fabric_replacements: AtomicU64,
    dropped_attributes: AtomicU64,
}

impl MatterDiagnostics {
    /// Creates a zeroed diagnostics handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of projected attributes currently cached across every endpoint.
    pub fn cached_attributes(&self) -> usize {
        self.cached_attributes.load(Ordering::Relaxed)
    }

    /// Number of Things this Adapter has mounted.
    pub fn mounted_things(&self) -> usize {
        self.mounted_things.load(Ordering::Relaxed)
    }

    /// Number of `replace_hardware()` identity replacements caused by fabric changes or
    /// node removal.
    pub fn fabric_replacements(&self) -> u64 {
        self.fabric_replacements.load(Ordering::Relaxed)
    }

    /// Number of attribute updates dropped because they were unprojected or non-scalar.
    pub fn dropped_attributes(&self) -> u64 {
        self.dropped_attributes.load(Ordering::Relaxed)
    }
}

/// Configuration for [`build_matter_adapter`].
#[derive(Debug, Clone)]
pub struct MatterConfig {
    /// Adapter name used in the manifest (for example `"matter"`).
    pub adapter_name: String,
    /// Wrath Path prefix owned by this Adapter (for example `"/matter"`).
    pub owned_prefix: String,
    /// Matter sidecar WebSocket URL (for example `ws://127.0.0.1:5580/ws`).
    pub ws_url: String,
    /// Strictly local CIDRs allowed for egress.
    pub egress_cidrs: Vec<String>,
    /// Per-command timeout waiting for a correlated `result` frame.
    pub request_timeout: Duration,
    /// TCP connect timeout for the sidecar socket.
    pub connect_timeout: Duration,
    /// Timeout for `server_info` and `start_listening` during a resync.
    pub sync_timeout: Duration,
    /// Delay before the first reconnect attempt.
    pub initial_backoff: Duration,
    /// Upper bound on reconnect backoff.
    pub max_backoff: Duration,
    /// Maximum accepted WebSocket frame size in bytes.
    pub max_frame_bytes: usize,
    /// Maximum correlated commands in flight before backpressure.
    pub max_pending_requests: usize,
    /// Maximum Matter nodes projected per snapshot/event.
    pub max_nodes: usize,
    /// Maximum endpoints projected per Matter node.
    pub max_endpoints_per_node: usize,
    /// Maximum Things mounted across the whole adapter lifetime.
    pub max_things: usize,
    /// Maximum attribute snapshots accepted per Matter node before any value is cloned.
    pub max_attributes_per_node: usize,
    /// Shared runtime counters (mount/cache/identity-replacement).
    pub diagnostics: Arc<MatterDiagnostics>,
}

impl Default for MatterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "matter".to_string(),
            owned_prefix: "/matter".to_string(),
            ws_url: format!(
                "ws://127.0.0.1:{}/ws",
                crate::transport::DEFAULT_MATTER_PORT
            ),
            egress_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            sync_timeout: Duration::from_secs(10),
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(10),
            max_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
            max_pending_requests: MAX_PENDING_REQUESTS,
            max_nodes: 512,
            max_endpoints_per_node: 64,
            max_things: 4096,
            max_attributes_per_node: crate::protocol::DEFAULT_MAX_ATTRIBUTES_PER_NODE,
            diagnostics: Arc::new(MatterDiagnostics::new()),
        }
    }
}

impl MatterConfig {
    /// Creates a configuration for `ws_url` under `owned_prefix`.
    pub fn new(ws_url: impl Into<String>, owned_prefix: impl Into<String>) -> Self {
        Self {
            ws_url: ws_url.into(),
            owned_prefix: owned_prefix.into(),
            ..Self::default()
        }
    }

    /// Overrides the Adapter name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned Path prefix.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Overrides the allowed local egress CIDRs.
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the per-command timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Overrides the TCP connect timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Overrides the resync timeout.
    pub fn with_sync_timeout(mut self, timeout: Duration) -> Self {
        self.sync_timeout = timeout;
        self
    }

    /// Overrides the reconnect backoff bounds.
    pub fn with_reconnect(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    /// Overrides the maximum WebSocket frame size.
    pub fn with_max_frame_bytes(mut self, bytes: usize) -> Self {
        self.max_frame_bytes = bytes;
        self
    }

    /// Overrides the maximum number of correlated commands in flight.
    pub fn with_max_pending_requests(mut self, count: usize) -> Self {
        self.max_pending_requests = count;
        self
    }

    /// Overrides the maximum number of projected Matter nodes.
    pub fn with_max_nodes(mut self, count: usize) -> Self {
        self.max_nodes = count;
        self
    }

    /// Overrides the maximum endpoints projected per Matter node.
    pub fn with_max_endpoints_per_node(mut self, count: usize) -> Self {
        self.max_endpoints_per_node = count;
        self
    }

    /// Overrides the maximum number of Things mounted by this Adapter.
    pub fn with_max_things(mut self, count: usize) -> Self {
        self.max_things = count;
        self
    }

    /// Overrides the maximum attribute snapshots accepted per Matter node.
    pub fn with_max_attributes_per_node(mut self, count: usize) -> Self {
        self.max_attributes_per_node = count;
        self
    }

    /// Attaches a shared diagnostics handle (metrics or tests).
    pub fn with_diagnostics(mut self, diagnostics: Arc<MatterDiagnostics>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    /// Deterministic Wrath Path for one Matter node endpoint:
    /// `{prefix}/node/{node_id}/ep/{endpoint_id}`.
    pub fn endpoint_path(&self, node_id: u64, endpoint_id: u16) -> String {
        format!(
            "{}/node/{node_id}/ep/{endpoint_id}",
            self.owned_prefix.trim_end_matches('/')
        )
    }
}

/// Observable lifecycle state of the sidecar link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatterLinkState {
    /// No connection attempt has started.
    Idle,
    /// Connecting and resyncing.
    Connecting,
    /// Connected, resynced, and accepting commands.
    Synced { generation: u64 },
    /// Disconnected and waiting to reconnect.
    Disconnected { attempt: u32, last_error: String },
}

/// Validates a Matter sidecar URL without dialing it.
pub fn validate_matter_ws_url(raw: &str) -> SdkResult<()> {
    let parsed = Url::parse(raw).map_err(|err| SdkError::InvalidUrl(err.to_string()))?;
    match parsed.scheme() {
        "ws" | "wss" => {}
        other => {
            return Err(SdkError::InvalidUrl(format!(
                "unsupported URL scheme '{other}': only ws and wss are allowed"
            )))
        }
    }
    if parsed.host_str().is_none() {
        return Err(SdkError::InvalidUrl(
            "websocket URL is missing a host".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SdkError::InvalidUrl(
            "websocket URL must not embed credentials".to_string(),
        ));
    }
    Ok(())
}

/// Sanitizes an external identifier into one valid Wrath `Path` segment.
pub fn sanitize_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut last_separator = false;
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        let ch = ch.to_ascii_lowercase();
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_separator = false;
        } else if matches!(ch, '-' | '_') {
            if !last_separator && !out.is_empty() {
                out.push(ch);
                last_separator = true;
            }
        } else if !last_separator && !out.is_empty() {
            out.push('-');
            last_separator = true;
        }
    }
    let trimmed = out.trim_matches(['-', '_']).to_string();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed
    }
}

/// Builds a Matter Adapter using the hardened `tokio-tungstenite` transport.
pub fn build_matter_adapter(config: MatterConfig) -> SdkResult<Arc<AdapterApp>> {
    let transport = Arc::new(
        TungsteniteTransport::new(EgressPolicy::local_only(config.egress_cidrs.clone()))
            .with_max_frame_bytes(config.max_frame_bytes)
            .with_connect_timeout(config.connect_timeout),
    );
    build_matter_adapter_with_transport(config, transport)
}

/// Builds a Matter Adapter using a custom [`WsTransport`] (for example in-memory tests).
pub fn build_matter_adapter_with_transport(
    config: MatterConfig,
    transport: Arc<dyn WsTransport>,
) -> SdkResult<Arc<AdapterApp>> {
    let mut config = config;
    config.max_frame_bytes = config.max_frame_bytes.max(1024);
    config.max_pending_requests = config.max_pending_requests.max(1);
    validate_matter_ws_url(&config.ws_url)?;

    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let endpoint_glob = format!("{prefix}/node/*/ep/*");

    let (status_tx, status_rx) = watch::channel(MatterLinkState::Idle);
    let command_slot: Arc<RwLock<Option<mpsc::Sender<CommandJob>>>> = Arc::new(RwLock::new(None));

    let shared = Arc::new(MatterShared {
        config: config.clone(),
        topology: RwLock::new(MatterTopology::default()),
        diagnostics: Arc::clone(&config.diagnostics),
        commands: CommandClient {
            tx: Arc::clone(&command_slot),
            status: status_rx,
            timeout: config.request_timeout,
        },
        words: LastWord::new(),
    });

    let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .egress_local_only(config.egress_cidrs.clone())
        .bidirectional_typed_schema::<SwitchState>()
        .bidirectional_typed_schema::<BrightnessState>()
        .bidirectional_typed_schema::<ColorTempState>()
        .bidirectional_typed_schema::<LockState>()
        .bidirectional_typed_schema::<ThermostatState>()
        .emit_typed_schema::<TemperatureReading>()
        .emit_typed_schema::<OccupancyState>();

    let switch_shared = Arc::clone(&shared);
    builder =
        builder.on_request_typed::<SwitchState, _, _>(&endpoint_glob, move |req, desired| {
            let shared = Arc::clone(&switch_shared);
            async move { handle_switch(shared, req, desired).await }
        })?;

    let brightness_shared = Arc::clone(&shared);
    builder = builder.on_request_typed::<BrightnessState, _, _>(
        &endpoint_glob,
        move |req, desired| {
            let shared = Arc::clone(&brightness_shared);
            async move { handle_brightness(shared, req, desired).await }
        },
    )?;

    let color_shared = Arc::clone(&shared);
    builder =
        builder.on_request_typed::<ColorTempState, _, _>(&endpoint_glob, move |req, desired| {
            let shared = Arc::clone(&color_shared);
            async move { handle_color_temp(shared, req, desired).await }
        })?;

    let lock_shared = Arc::clone(&shared);
    builder =
        builder.on_request_typed::<LockState, _, _>(&endpoint_glob, move |req, desired| {
            let shared = Arc::clone(&lock_shared);
            async move { handle_lock(shared, req, desired).await }
        })?;

    let thermostat_shared = Arc::clone(&shared);
    builder = builder.on_request_typed::<ThermostatState, _, _>(
        &endpoint_glob,
        move |req, desired| {
            let shared = Arc::clone(&thermostat_shared);
            async move { handle_thermostat(shared, req, desired).await }
        },
    )?;

    let run_shared = Arc::clone(&shared);
    let run_config = config.clone();
    let run_transport = Arc::clone(&transport);
    let run_slot = Arc::clone(&command_slot);
    let run_status = status_tx.clone();
    builder = builder.on_run(move |rt| {
        let shared = Arc::clone(&run_shared);
        let config = run_config.clone();
        let transport = Arc::clone(&run_transport);
        let slot = Arc::clone(&run_slot);
        let status = run_status.clone();
        async move { run_matter(rt, config, shared, transport, slot, status).await }
    });

    Ok(Arc::new(builder.build()?))
}

#[derive(Clone)]
struct CommandClient {
    /// The runner publishes a fresh sender for every (re)start here.
    tx: Arc<RwLock<Option<mpsc::Sender<CommandJob>>>>,
    status: watch::Receiver<MatterLinkState>,
    timeout: Duration,
}

impl CommandClient {
    fn sender(&self) -> SdkResult<mpsc::Sender<CommandJob>> {
        self.tx.read().clone().ok_or_else(|| {
            SdkError::Disconnected("Matter sidecar runner is not running".to_string())
        })
    }

    async fn send_device(&self, args: DeviceCommandArgs) -> SdkResult<Answered> {
        self.send(Outbound::Device(args)).await
    }

    async fn send_write(&self, args: WriteAttributeArgs) -> SdkResult<Answered> {
        self.send(Outbound::WriteAttribute(args)).await
    }

    async fn send(&self, outbound: Outbound) -> SdkResult<Answered> {
        let generation = {
            let state = self.status.borrow();
            match &*state {
                MatterLinkState::Synced { generation } => Some(*generation),
                _ => None,
            }
        };
        let Some(generation) = generation else {
            return Err(SdkError::Disconnected(
                "Matter sidecar link is not synced".to_string(),
            ));
        };

        let timeout = self.timeout.max(Duration::from_millis(1));
        let deadline = tokio::time::Instant::now() + timeout;
        let (reply_tx, reply_rx) = oneshot::channel();
        let job = CommandJob {
            generation,
            deadline,
            outbound,
            reply: reply_tx,
        };

        let sender = self.sender()?;
        // Bound the enqueue: a saturated queue must surface as a timeout, never as an
        // unbounded await that outlives the caller's deadline.
        match tokio::time::timeout(timeout, sender.send(job)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(SdkError::Disconnected(
                    "Matter sidecar runner stopped".to_string(),
                ))
            }
            Err(_) => {
                return Err(SdkError::Timeout(format!(
                    "Matter command queue stayed full for {timeout:?}"
                )))
            }
        }

        match tokio::time::timeout_at(deadline, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(SdkError::Disconnected(
                "Matter command reply channel was dropped".to_string(),
            )),
            Err(_) => Err(SdkError::Timeout(format!(
                "Matter command did not complete within {timeout:?}"
            ))),
        }
    }
}

/// One outbound request the runner serialises onto the sidecar socket.
#[derive(Debug, Clone)]
enum Outbound {
    Device(DeviceCommandArgs),
    WriteAttribute(WriteAttributeArgs),
}

struct CommandJob {
    generation: u64,
    deadline: tokio::time::Instant,
    outbound: Outbound,
    reply: oneshot::Sender<SdkResult<Answered>>,
}

/// A command's `result`, and when the reader read it in the order [`LastWord`] keeps.
type Answered = (Value, WordStamp);

/// A correlated reply still awaiting its `result` frame.
struct PendingReply {
    reply: oneshot::Sender<SdkResult<Answered>>,
    deadline: tokio::time::Instant,
}

struct MatterShared {
    config: MatterConfig,
    topology: RwLock<MatterTopology>,
    diagnostics: Arc<MatterDiagnostics>,
    commands: CommandClient,
    /// The ordered path every publish about an endpoint goes through. The sidecar reader
    /// resolves command results and publishes attribute updates in one task, in the order
    /// the sidecar sent them, and stamps each result there, so a handler that wakes after a
    /// newer update was published never publishes its older confirmation over it.
    words: LastWord,
}

/// Fixed-size, allowlisted cache of projected Matter attributes.
///
/// Slots are indexed by [`PROJECTED_ATTRIBUTES`]. Only scalar JSON values (boolean,
/// number or null) are accepted; arrays, objects and strings are dropped so an
/// `attribute_updated` flood can never grow this cache or smuggle structured data into a
/// projected Fact payload.
#[derive(Clone, Default)]
struct ProjectedAttributes {
    slots: [Option<Value>; PROJECTED_ATTRIBUTES.len()],
}

impl ProjectedAttributes {
    fn slot_of(cluster_id: u32, attribute_id: u32) -> Option<usize> {
        PROJECTED_ATTRIBUTES
            .iter()
            .position(|pair| *pair == (cluster_id, attribute_id))
    }

    /// Stores `value` when `(cluster_id, attribute_id)` is projected and the value is scalar.
    ///
    /// Returns `Some(true)` when a previously empty slot was filled, `Some(false)` when an
    /// existing slot was replaced, and `None` when the update was dropped.
    fn insert(&mut self, cluster_id: u32, attribute_id: u32, value: Value) -> Option<bool> {
        let index = Self::slot_of(cluster_id, attribute_id)?;
        let value = scalar_value(value)?;
        let was_empty = self.slots[index].is_none();
        self.slots[index] = Some(value);
        Some(was_empty)
    }

    fn get(&self, cluster_id: u32, attribute_id: u32) -> Option<&Value> {
        self.slots[Self::slot_of(cluster_id, attribute_id)?].as_ref()
    }

    fn len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }
}

/// Keeps only the JSON scalars a Matter attribute can legitimately project.
fn scalar_value(value: Value) -> Option<Value> {
    match value {
        Value::Bool(_) | Value::Number(_) | Value::Null => Some(value),
        _ => None,
    }
}

#[derive(Clone)]
struct EndpointBinding {
    handle: ThingHandle,
    clusters: BTreeSet<u32>,
    attrs: ProjectedAttributes,
    available: bool,
}

impl EndpointBinding {
    fn has(&self, cluster_id: u32) -> bool {
        self.clusters.contains(&cluster_id)
    }

    fn attribute(&self, cluster_id: u32, attribute_id: u32) -> Option<&Value> {
        self.attrs.get(cluster_id, attribute_id)
    }
}

#[derive(Default)]
struct MatterTopology {
    by_key: HashMap<(u64, u16), EndpointBinding>,
    key_by_path: HashMap<String, (u64, u16)>,
    /// Fabric identity pinned on first sync. A different fabric on reconnect forces a
    /// hardware replacement so no pinned Critical grant can follow the old identity.
    pinned_fabric_id: Option<u64>,
}

impl MatterTopology {
    fn clear(&mut self) {
        self.by_key.clear();
        self.key_by_path.clear();
    }
}

async fn handle_switch(
    shared: Arc<MatterShared>,
    req: RequestContext,
    desired: SwitchState,
) -> SdkResult<HandlerResponse> {
    let (binding, node_id, endpoint_id) = lookup_endpoint(&shared, &req)?;
    ensure_available(&binding)?;
    reject_lock_bypass(&binding, &schemas::switch())?;
    if !binding.has(CLUSTER_ON_OFF) {
        return Err(not_supported("switch", "OnOff"));
    }

    let command = shared.words.command_started(req.path().as_str());
    let (_, as_of) = shared
        .commands
        .send_device(DeviceCommandArgs {
            endpoint_id,
            node_id,
            cluster_id: CLUSTER_ON_OFF,
            command_name: if desired.on {
                COMMAND_ON.to_string()
            } else {
                COMMAND_OFF.to_string()
            },
            payload: json!({}),
            timed_request_timeout_ms: None,
        })
        .await?;

    let state = SwitchState { on: desired.on };
    shared
        .words
        .confirm(req.path().as_str(), command, as_of, || {
            req.emit_typed_fact_caused_by(&state)
        });
    HandlerResponse::typed(&state)
}

async fn handle_brightness(
    shared: Arc<MatterShared>,
    req: RequestContext,
    desired: BrightnessState,
) -> SdkResult<HandlerResponse> {
    if !desired.level.is_finite() || !(0.0..=1.0).contains(&desired.level) {
        return Err(SdkError::handler(
            "invalid_level",
            format!(
                "brightness level must be finite and in 0.0..=1.0, got {}",
                desired.level
            ),
        ));
    }

    let (binding, node_id, endpoint_id) = lookup_endpoint(&shared, &req)?;
    ensure_available(&binding)?;
    reject_lock_bypass(&binding, &schemas::brightness())?;
    if !binding.has(CLUSTER_LEVEL_CONTROL) {
        return Err(not_supported("brightness", "LevelControl"));
    }

    let matter_level = (desired.level * 254.0).round().clamp(0.0, 254.0) as u8;
    let command = shared.words.command_started(req.path().as_str());
    let (_, as_of) = shared
        .commands
        .send_device(DeviceCommandArgs {
            endpoint_id,
            node_id,
            cluster_id: CLUSTER_LEVEL_CONTROL,
            command_name: COMMAND_MOVE_TO_LEVEL_WITH_ON_OFF.to_string(),
            payload: json!({ "level": matter_level, "transitionTime": 0 }),
            timed_request_timeout_ms: None,
        })
        .await?;

    let state = BrightnessState {
        level: f64::from(matter_level) / 254.0,
    };
    shared
        .words
        .confirm(req.path().as_str(), command, as_of, || {
            req.emit_typed_fact_caused_by(&state)
        });
    HandlerResponse::typed(&state)
}

async fn handle_color_temp(
    shared: Arc<MatterShared>,
    req: RequestContext,
    desired: ColorTempState,
) -> SdkResult<HandlerResponse> {
    if !(1000..=20000).contains(&desired.kelvin) {
        return Err(SdkError::handler(
            "invalid_kelvin",
            format!(
                "color temperature kelvin must be in 1000..=20000, got {}",
                desired.kelvin
            ),
        ));
    }

    let (binding, node_id, endpoint_id) = lookup_endpoint(&shared, &req)?;
    ensure_available(&binding)?;
    reject_lock_bypass(&binding, &schemas::color_temp())?;
    if !binding.has(CLUSTER_COLOR_CONTROL) {
        return Err(not_supported("color_temp", "ColorControl"));
    }

    // `kelvin` is validated to at least 1000, so this division can never be by zero.
    let mireds = ((1_000_000.0 / f64::from(desired.kelvin)).round() as u32).clamp(50, 1000) as u16;
    let command = shared.words.command_started(req.path().as_str());
    let (_, as_of) = shared
        .commands
        .send_device(DeviceCommandArgs {
            endpoint_id,
            node_id,
            cluster_id: CLUSTER_COLOR_CONTROL,
            command_name: COMMAND_MOVE_TO_COLOR_TEMPERATURE.to_string(),
            payload: json!({ "colorTemperatureMireds": mireds, "transitionTime": 0 }),
            timed_request_timeout_ms: None,
        })
        .await?;

    let state = ColorTempState {
        kelvin: desired.kelvin,
        mireds: Some(u32::from(mireds)),
    };
    shared
        .words
        .confirm(req.path().as_str(), command, as_of, || {
            req.emit_typed_fact_caused_by(&state)
        });
    HandlerResponse::typed(&state)
}

async fn handle_lock(
    shared: Arc<MatterShared>,
    req: RequestContext,
    desired: LockState,
) -> SdkResult<HandlerResponse> {
    let (binding, node_id, endpoint_id) = lookup_endpoint(&shared, &req)?;
    ensure_available(&binding)?;
    if !binding.has(CLUSTER_DOOR_LOCK) {
        return Err(not_supported("lock", "DoorLock"));
    }
    validate_lock_request(&desired)?;

    shared
        .commands
        .send_device(DeviceCommandArgs {
            endpoint_id,
            node_id,
            cluster_id: CLUSTER_DOOR_LOCK,
            command_name: if desired.locked {
                COMMAND_LOCK_DOOR.to_string()
            } else {
                COMMAND_UNLOCK_DOOR.to_string()
            },
            payload: json!({}),
            timed_request_timeout_ms: Some(DOOR_LOCK_TIMED_REQUEST_TIMEOUT_MS),
        })
        .await?;

    // No optimistic Fact: the authoritative `lock@1` Fact is emitted from the
    // `attribute_updated` push carrying the device's real LockState. The Response only
    // acknowledges the validated goal state.
    let state = if desired.locked {
        LockState::locked()
    } else {
        LockState::unlocked()
    };
    HandlerResponse::typed(&state)
}

/// Rejects `lock@1` payloads whose `locked` flag contradicts their `state` string.
fn validate_lock_request(desired: &LockState) -> SdkResult<()> {
    let Some(state) = desired.state.as_deref() else {
        return Ok(());
    };
    let normalized = state.trim().to_ascii_lowercase();
    let expects_unlocked = match normalized.as_str() {
        "locked" => false,
        "unlocked" | "not_fully_locked" => true,
        _ => {
            return Err(SdkError::handler(
                "invalid_lock_state",
                format!("unsupported lock state '{state}'"),
            ))
        }
    };
    if expects_unlocked == desired.locked {
        return Err(SdkError::handler(
            "contradictory_lock_state",
            format!(
                "lock payload locked={} contradicts state '{state}'",
                desired.locked
            ),
        ));
    }
    Ok(())
}

async fn handle_thermostat(
    shared: Arc<MatterShared>,
    req: RequestContext,
    desired: ThermostatState,
) -> SdkResult<HandlerResponse> {
    let (binding, node_id, endpoint_id) = lookup_endpoint(&shared, &req)?;
    ensure_available(&binding)?;
    reject_lock_bypass(&binding, &schemas::thermostat())?;
    if !binding.has(CLUSTER_THERMOSTAT) {
        return Err(not_supported("thermostat", "Thermostat"));
    }

    // Validate every field before writing anything so a rejected request cannot leave the
    // thermostat half-updated.
    let requested_mode = match desired.mode.as_deref() {
        Some(mode) => Some(system_mode_value(mode).ok_or_else(|| {
            SdkError::handler(
                "invalid_mode",
                format!("unsupported thermostat mode '{mode}'"),
            )
        })?),
        None => None,
    };

    let requested_target = match desired.target_celsius {
        Some(target) => {
            if !target.is_finite() || !(-50.0..=100.0).contains(&target) {
                return Err(SdkError::handler(
                    "invalid_setpoint",
                    format!("target_celsius must be finite and in -50.0..=100.0, got {target}"),
                ));
            }
            Some(((target * 100.0).round() as i16, target))
        }
        None => None,
    };

    if requested_mode.is_none() && requested_target.is_none() {
        return Err(SdkError::handler(
            "empty_request",
            "thermostat request must include mode and/or target_celsius",
        ));
    }

    let effective_mode = requested_mode.or_else(|| {
        binding
            .attribute(CLUSTER_THERMOSTAT, ATTR_SYSTEM_MODE)
            .and_then(value_u64)
    });

    // Real Matter thermostats are written with `write_attribute`; there is no
    // SetSystemMode / SetOccupiedHeatingSetpoint command on the Thermostat cluster.
    let command = shared.words.command_started(req.path().as_str());
    let mut as_of = shared.words.stamp();
    if let Some(mode) = requested_mode {
        (_, as_of) = shared
            .commands
            .send_write(WriteAttributeArgs::new(
                node_id,
                endpoint_id,
                CLUSTER_THERMOSTAT,
                ATTR_SYSTEM_MODE,
                json!(mode),
            ))
            .await?;
    }

    if let Some((raw_setpoint, _)) = requested_target {
        let attribute_id = if effective_mode == Some(SYSTEM_MODE_COOL) {
            ATTR_OCCUPIED_COOLING_SETPOINT
        } else {
            ATTR_OCCUPIED_HEATING_SETPOINT
        };
        (_, as_of) = shared
            .commands
            .send_write(WriteAttributeArgs::new(
                node_id,
                endpoint_id,
                CLUSTER_THERMOSTAT,
                attribute_id,
                json!(raw_setpoint),
            ))
            .await?;
    }

    // Build the response from cached authoritative attributes plus the validated
    // mode/setpoint just written. Requester-supplied `current_celsius` and `hvac_action`
    // are never echoed back into a Fact or a Response.
    let mut state = ThermostatState {
        mode: effective_mode
            .and_then(system_mode_name)
            .map(str::to_string),
        target_celsius: requested_target.map(|(_, celsius)| celsius),
        current_celsius: binding
            .attribute(CLUSTER_THERMOSTAT, ATTR_LOCAL_TEMPERATURE)
            .and_then(hundredths_to_celsius),
        ..ThermostatState::default()
    };
    if state.target_celsius.is_none() {
        state.target_celsius = binding
            .attribute(CLUSTER_THERMOSTAT, ATTR_OCCUPIED_HEATING_SETPOINT)
            .and_then(hundredths_to_celsius)
            .or_else(|| {
                binding
                    .attribute(CLUSTER_THERMOSTAT, ATTR_OCCUPIED_COOLING_SETPOINT)
                    .and_then(hundredths_to_celsius)
            });
    }

    shared
        .words
        .confirm(req.path().as_str(), command, as_of, || {
            req.emit_typed_fact_caused_by(&state)
        });
    HandlerResponse::typed(&state)
}

fn ensure_available(binding: &EndpointBinding) -> SdkResult<()> {
    if !binding.available {
        return Err(SdkError::handler(
            "node_unavailable",
            "Matter node is currently unavailable; refusing actuation",
        ));
    }
    Ok(())
}

fn lookup_endpoint(
    shared: &MatterShared,
    req: &RequestContext,
) -> SdkResult<(EndpointBinding, u64, u16)> {
    let path = req.path().as_str().to_string();
    let guard = shared.topology.read();
    let key = guard.key_by_path.get(&path).copied().ok_or_else(|| {
        SdkError::handler(
            "unknown_endpoint",
            format!("no Matter endpoint is mounted at '{path}'"),
        )
    })?;
    // The clone is bounded: one `ThingHandle`, one cluster set and the fixed ten-slot
    // projected attribute cache. No sidecar-supplied map is ever copied per Request.
    let binding = guard.by_key.get(&key).cloned().ok_or_else(|| {
        SdkError::handler(
            "unknown_endpoint",
            format!("Matter endpoint binding for '{path}' is not ready"),
        )
    })?;
    Ok((binding, key.0, key.1))
}

fn reject_lock_bypass(
    binding: &EndpointBinding,
    schema: &wrath_adapter_sdk::wrath_core::SchemaName,
) -> SdkResult<()> {
    if binding.has(CLUSTER_DOOR_LOCK) {
        return Err(SdkError::handler(
            "door_lock_requires_lock_schema",
            format!("Matter DoorLock endpoints accept only lock@1; refusing {schema} actuation"),
        ));
    }
    Ok(())
}

fn not_supported(schema: &str, cluster: &str) -> SdkError {
    SdkError::handler(
        "cluster_not_supported",
        format!("this Matter endpoint does not expose the {cluster} cluster for {schema}"),
    )
}

fn system_mode_value(mode: &str) -> Option<u64> {
    match mode.to_ascii_lowercase().as_str() {
        "off" => Some(SYSTEM_MODE_OFF),
        "auto" => Some(SYSTEM_MODE_AUTO),
        "cool" => Some(SYSTEM_MODE_COOL),
        "heat" => Some(SYSTEM_MODE_HEAT),
        _ => None,
    }
}

fn system_mode_name(mode: u64) -> Option<&'static str> {
    match mode {
        SYSTEM_MODE_OFF => Some("off"),
        SYSTEM_MODE_AUTO => Some("auto"),
        SYSTEM_MODE_COOL => Some("cool"),
        SYSTEM_MODE_HEAT => Some("heat"),
        _ => None,
    }
}

fn schemas_for_clusters(
    clusters: &BTreeSet<u32>,
) -> (
    Vec<wrath_adapter_sdk::wrath_core::SchemaName>,
    Vec<wrath_adapter_sdk::wrath_core::SchemaName>,
) {
    // L3: a DoorLock endpoint advertises `lock@1` only. Even if the endpoint also exposes
    // OnOff/LevelControl (common on combo locks), no Standard schema may be accepted, so a
    // Standard Request can never reach the actuator.
    if clusters.contains(&CLUSTER_DOOR_LOCK) {
        return (vec![lock()], vec![lock()]);
    }

    let mut emitted = BTreeSet::new();
    let mut accepted = BTreeSet::new();
    for cluster in clusters {
        match *cluster {
            CLUSTER_ON_OFF => {
                emitted.insert(schemas::switch());
                accepted.insert(schemas::switch());
            }
            CLUSTER_LEVEL_CONTROL => {
                emitted.insert(schemas::brightness());
                accepted.insert(schemas::brightness());
            }
            CLUSTER_COLOR_CONTROL => {
                emitted.insert(schemas::color_temp());
                accepted.insert(schemas::color_temp());
            }
            CLUSTER_DOOR_LOCK => {
                emitted.insert(lock());
                accepted.insert(lock());
            }
            CLUSTER_THERMOSTAT => {
                emitted.insert(schemas::thermostat());
                accepted.insert(schemas::thermostat());
            }
            CLUSTER_TEMPERATURE_MEASUREMENT => {
                emitted.insert(schemas::temperature());
            }
            CLUSTER_OCCUPANCY_SENSING => {
                emitted.insert(schemas::occupancy());
            }
            _ => {}
        }
    }
    (
        emitted.into_iter().collect(),
        accepted.into_iter().collect(),
    )
}

fn ensure_endpoint(
    rt: &AdapterRuntime,
    shared: &MatterShared,
    node_id: u64,
    endpoint_id: u16,
    clusters: &BTreeSet<u32>,
) -> SdkResult<bool> {
    let supported: BTreeSet<u32> = clusters
        .iter()
        .copied()
        .filter(|cluster| is_supported_cluster(*cluster))
        .collect();
    if supported.is_empty() {
        return Ok(false);
    }
    // A DoorLock endpoint is projected as `lock@1` only: any OnOff/LevelControl it also
    // exposes stays unprojected so no Standard schema can actuate the device.
    let supported: BTreeSet<u32> = if supported.contains(&CLUSTER_DOOR_LOCK) {
        BTreeSet::from([CLUSTER_DOOR_LOCK])
    } else {
        supported
    };

    let path = shared.config.endpoint_path(node_id, endpoint_id);
    let key = (node_id, endpoint_id);

    {
        let guard = shared.topology.read();
        if !guard.by_key.contains_key(&key) {
            let endpoints_on_node = guard
                .by_key
                .keys()
                .filter(|(node, _)| *node == node_id)
                .count();
            if endpoints_on_node >= shared.config.max_endpoints_per_node {
                warn!(
                    node_id,
                    endpoint_id,
                    cap = shared.config.max_endpoints_per_node,
                    "skipping Matter endpoint beyond max_endpoints_per_node"
                );
                return Ok(false);
            }
        }
    }

    // `mount_thing` is idempotent and always refreshes the runtime's cached handle, which
    // matters after a fabric change replaced the Thing's identity.
    let mounting_new_thing = rt.thing(&path).is_none();
    if mounting_new_thing && rt.things().len() >= shared.config.max_things {
        warn!(
            path = %path,
            cap = shared.config.max_things,
            "skipping Matter endpoint beyond max_things"
        );
        return Ok(false);
    }

    let (emitted, accepted) = schemas_for_clusters(&supported);
    let handle = rt.mount_thing(&path, emitted, accepted)?;

    let mut guard = shared.topology.write();
    if let Some(binding) = guard.by_key.get_mut(&key) {
        binding.handle = handle;
        binding.clusters.extend(supported);
    } else {
        guard.by_key.insert(
            key,
            EndpointBinding {
                handle,
                clusters: supported,
                attrs: ProjectedAttributes::default(),
                available: true,
            },
        );
    }
    guard.key_by_path.insert(path, key);
    drop(guard);

    shared
        .diagnostics
        .mounted_things
        .store(rt.things().len(), Ordering::Relaxed);
    Ok(true)
}

fn project_nodes(
    rt: &AdapterRuntime,
    shared: &MatterShared,
    nodes: &[MatterNode],
) -> SdkResult<()> {
    let max_nodes = shared.config.max_nodes;
    if nodes.len() > max_nodes {
        warn!(
            received = nodes.len(),
            cap = max_nodes,
            "ignoring Matter nodes beyond max_nodes"
        );
    }

    for node in nodes.iter().take(max_nodes) {
        let mut endpoints: BTreeMap<u16, BTreeSet<u32>> = BTreeMap::new();
        for raw_path in node.attributes.keys() {
            if endpoints.len() >= shared.config.max_endpoints_per_node {
                break;
            }
            let Some(path) = AttributePath::parse(raw_path) else {
                continue;
            };
            if is_supported_cluster(path.cluster_id) {
                endpoints
                    .entry(path.endpoint)
                    .or_default()
                    .insert(path.cluster_id);
            }
        }

        for (endpoint_id, clusters) in endpoints {
            if !ensure_endpoint(rt, shared, node.node_id, endpoint_id, &clusters)? {
                continue;
            }

            let mut events: Vec<(ThingHandle, SchemaNameValue)> = Vec::new();
            {
                let mut guard = shared.topology.write();
                if let Some(binding) = guard.by_key.get_mut(&(node.node_id, endpoint_id)) {
                    binding.available = node.available;
                    for (raw_path, value) in &node.attributes {
                        let Some(path) = AttributePath::parse(raw_path) else {
                            continue;
                        };
                        if path.endpoint == endpoint_id {
                            cache_attribute(
                                shared,
                                binding,
                                path.cluster_id,
                                path.attribute_id,
                                value.clone(),
                            );
                        }
                    }
                    // Unavailable nodes stay mounted (so grant pinning can happen) but
                    // never emit cached Facts. Only clusters actually bound on this
                    // endpoint are projected (DoorLock endpoints expose `lock@1` alone).
                    if node.available {
                        let projected: Vec<u32> = binding.clusters.iter().copied().collect();
                        for cluster in projected {
                            if let Some(value) = snapshot_event(binding, cluster) {
                                events.push((binding.handle.clone(), value));
                            }
                        }
                    }
                }
            }

            for (handle, (schema, payload)) in events {
                let _ = shared.words.device_said(
                    handle.path().as_str(),
                    schema.as_str(),
                    &payload,
                    || handle.emit(schema.clone(), payload.clone()),
                );
            }
        }
    }
    Ok(())
}

/// Inserts one attribute into the bounded cache and keeps diagnostics in sync.
fn cache_attribute(
    shared: &MatterShared,
    binding: &mut EndpointBinding,
    cluster_id: u32,
    attribute_id: u32,
    value: Value,
) {
    match binding.attrs.insert(cluster_id, attribute_id, value) {
        Some(true) => {
            shared
                .diagnostics
                .cached_attributes
                .fetch_add(1, Ordering::Relaxed);
        }
        Some(false) => {}
        None => {
            shared
                .diagnostics
                .dropped_attributes
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

type SchemaNameValue = (wrath_adapter_sdk::wrath_core::SchemaName, Value);

fn apply_attribute(shared: &MatterShared, node_id: u64, path: &AttributePath, value: Value) {
    let mut guard = shared.topology.write();
    let Some(binding) = guard.by_key.get_mut(&(node_id, path.endpoint)) else {
        return;
    };
    cache_attribute(shared, binding, path.cluster_id, path.attribute_id, value);
    let event = if binding.available && binding.has(path.cluster_id) {
        snapshot_event(binding, path.cluster_id)
    } else {
        None
    };
    let handle = binding.handle.clone();
    drop(guard);

    if let Some((schema, payload)) = event {
        let _ = shared
            .words
            .device_said(handle.path().as_str(), schema.as_str(), &payload, || {
                handle.emit(schema.clone(), payload.clone())
            });
    }
}

fn snapshot_event(binding: &EndpointBinding, cluster_id: u32) -> Option<SchemaNameValue> {
    match cluster_id {
        CLUSTER_ON_OFF => {
            let on = binding
                .attribute(CLUSTER_ON_OFF, ATTR_ON_OFF)
                .and_then(value_bool)?;
            Some((schemas::switch(), json!({ "on": on })))
        }
        CLUSTER_LEVEL_CONTROL => {
            let raw = binding
                .attribute(CLUSTER_LEVEL_CONTROL, ATTR_CURRENT_LEVEL)
                .and_then(value_f64)?;
            if !raw.is_finite() || !(0.0..=254.0).contains(&raw) {
                return None;
            }
            let level = raw / 254.0;
            Some((schemas::brightness(), json!({ "level": level })))
        }
        CLUSTER_COLOR_CONTROL => {
            let mireds = binding
                .attribute(CLUSTER_COLOR_CONTROL, ATTR_COLOR_TEMPERATURE_MIREDS)
                .and_then(value_u64)?;
            if !(50..=1000).contains(&mireds) {
                return None;
            }
            let kelvin = (1_000_000u64 / mireds) as u32;
            Some((
                schemas::color_temp(),
                json!({ "kelvin": kelvin, "mireds": mireds }),
            ))
        }
        CLUSTER_DOOR_LOCK => {
            let state = binding
                .attribute(CLUSTER_DOOR_LOCK, ATTR_LOCK_STATE)
                .and_then(value_u64)?;
            let lock_state = LockState::from_matter_state(state)?;
            let mut payload = Map::new();
            payload.insert("locked".to_string(), Value::Bool(lock_state.locked));
            if let Some(state) = lock_state.state {
                payload.insert("state".to_string(), Value::String(state));
            }
            Some((lock(), Value::Object(payload)))
        }
        CLUSTER_THERMOSTAT => thermostat_snapshot(binding),
        CLUSTER_TEMPERATURE_MEASUREMENT => {
            let raw = binding.attribute(CLUSTER_TEMPERATURE_MEASUREMENT, ATTR_MEASURED_VALUE)?;
            let raw = value_i64(raw)?;
            if raw == i64::from(i16::MIN) {
                return None;
            }
            let celsius = raw as f64 / 100.0;
            if !celsius.is_finite() || !(-273.15..=1000.0).contains(&celsius) {
                return None;
            }
            Some((
                schemas::temperature(),
                json!({
                    "celsius": celsius,
                    "raw_value": raw as f64,
                    "unit": "celsius"
                }),
            ))
        }
        CLUSTER_OCCUPANCY_SENSING => {
            let bitmap = binding
                .attribute(CLUSTER_OCCUPANCY_SENSING, ATTR_OCCUPANCY)
                .and_then(value_u64)?;
            Some((
                schemas::occupancy(),
                json!({ "occupied": (bitmap & 0x01) != 0 }),
            ))
        }
        _ => None,
    }
}

fn thermostat_snapshot(binding: &EndpointBinding) -> Option<SchemaNameValue> {
    let mut payload = Map::new();

    if let Some(current) = binding
        .attribute(CLUSTER_THERMOSTAT, ATTR_LOCAL_TEMPERATURE)
        .and_then(hundredths_to_celsius)
    {
        payload.insert("current_celsius".to_string(), json!(current));
    }

    let heating = binding
        .attribute(CLUSTER_THERMOSTAT, ATTR_OCCUPIED_HEATING_SETPOINT)
        .and_then(hundredths_to_celsius);
    let cooling = binding
        .attribute(CLUSTER_THERMOSTAT, ATTR_OCCUPIED_COOLING_SETPOINT)
        .and_then(hundredths_to_celsius);
    if let Some(target) = heating.or(cooling) {
        payload.insert("target_celsius".to_string(), json!(target));
    }

    if let Some(mode) = binding
        .attribute(CLUSTER_THERMOSTAT, ATTR_SYSTEM_MODE)
        .and_then(value_u64)
        .and_then(system_mode_name)
    {
        payload.insert("mode".to_string(), Value::String(mode.to_string()));
    }

    if payload.is_empty() {
        None
    } else {
        Some((schemas::thermostat(), Value::Object(payload)))
    }
}

fn hundredths_to_celsius(value: &Value) -> Option<f64> {
    let raw = value_i64(value)?;
    if raw == i64::from(i16::MIN) {
        return None;
    }
    let celsius = raw as f64 / 100.0;
    if celsius.is_finite() && (-100.0..=100.0).contains(&celsius) {
        Some(celsius)
    } else {
        None
    }
}

fn value_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::Number(number) => number.as_i64().map(|n| n != 0),
        _ => None,
    }
}

fn value_f64(value: &Value) -> Option<f64> {
    value.as_f64()
}

fn value_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|n| i64::try_from(n).ok())),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn value_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().and_then(|n| u64::try_from(n).ok())),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

struct Backoff {
    initial: Duration,
    current: Duration,
    max: Duration,
}

impl Backoff {
    fn new(initial: Duration, max: Duration) -> Self {
        let initial = initial.max(Duration::from_millis(1));
        let max = max.max(initial);
        Self {
            initial,
            current: initial,
            max,
        }
    }

    fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = self.current.saturating_mul(2).min(self.max);
        delay
    }

    fn reset(&mut self) {
        self.current = self.initial;
    }
}

async fn run_matter(
    rt: AdapterRuntime,
    config: MatterConfig,
    shared: Arc<MatterShared>,
    transport: Arc<dyn WsTransport>,
    command_slot: Arc<RwLock<Option<mpsc::Sender<CommandJob>>>>,
    status_tx: watch::Sender<MatterLinkState>,
) -> SdkResult<()> {
    let mut shutdown = rt.shutdown();
    // A fresh channel per run: restarting the same `Arc<AdapterApp>` never reuses an
    // already-consumed receiver, and the freshly published sender replaces the old one.
    let (command_tx, mut receiver) = mpsc::channel(OUTBOUND_QUEUE_CAPACITY);
    *command_slot.write() = Some(command_tx.clone());
    let mut backoff = Backoff::new(config.initial_backoff, config.max_backoff);
    let mut attempt: u32 = 0;
    let mut generation: u64 = 0;

    loop {
        if *shutdown.borrow() {
            publish_status(
                &command_slot,
                &command_tx,
                &status_tx,
                MatterLinkState::Idle,
            );
            return Ok(());
        }
        publish_status(
            &command_slot,
            &command_tx,
            &status_tx,
            MatterLinkState::Connecting,
        );

        let connect_result = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    publish_status(&command_slot, &command_tx, &status_tx, MatterLinkState::Idle);
                    return Ok(());
                }
                continue;
            }
            result = connect_and_sync(&*transport, &config, &rt, &shared) => result,
        };

        match connect_result {
            Err(err) => {
                attempt = attempt.saturating_add(1);
                let delay = backoff.next_delay();
                warn!(
                    attempt,
                    error = %err,
                    delay_ms = delay.as_millis(),
                    "The Matter controller did not answer; trying again"
                );
                rt.not_connected(&err);
                publish_status(
                    &command_slot,
                    &command_tx,
                    &status_tx,
                    MatterLinkState::Disconnected {
                        attempt,
                        last_error: err.to_string(),
                    },
                );
                drain_queued(&mut receiver, "Matter sidecar is reconnecting");
                if wait_or_shutdown(delay, &mut shutdown).await {
                    publish_status(
                        &command_slot,
                        &command_tx,
                        &status_tx,
                        MatterLinkState::Idle,
                    );
                    return Ok(());
                }
            }
            Ok((mut connection, server_info)) => {
                rt.connected();
                attempt = 0;
                backoff.reset();
                generation = generation.wrapping_add(1);
                publish_status(
                    &command_slot,
                    &command_tx,
                    &status_tx,
                    MatterLinkState::Synced { generation },
                );
                info!(
                    sdk_version = %server_info.sdk_version,
                    schema_version = server_info.schema_version,
                    "Matter sidecar synced"
                );

                let mut pending: HashMap<String, PendingReply> = HashMap::new();
                let mut sweep = tokio::time::interval(PENDING_SWEEP_INTERVAL);
                sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let disconnect_reason = loop {
                    tokio::select! {
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break "adapter shutdown".to_string();
                            }
                        }
                        _ = sweep.tick() => {
                            sweep_expired(&mut pending);
                        }
                        job = receiver.recv() => {
                            let Some(job) = job else {
                                break "Matter command queue closed".to_string();
                            };
                            if job.generation != generation {
                                let _ = job.reply.send(Err(SdkError::Disconnected(
                                    "Matter command belonged to an earlier connection".to_string(),
                                )));
                                continue;
                            }
                            // Never actuate a command whose caller has already given up: the
                            // reply channel is closed or the deadline has passed while queued.
                            if job.reply.is_closed()
                                || tokio::time::Instant::now() >= job.deadline
                            {
                                debug!("dropping expired Matter command before send");
                                continue;
                            }
                            if pending.len() >= config.max_pending_requests.max(1) {
                                if !job.reply.is_closed() {
                                    let _ = job.reply.send(Err(SdkError::handler(
                                        "busy",
                                        "too many pending Matter commands",
                                    )));
                                }
                                continue;
                            }

                            let message_id = Uuid::now_v7().to_string();
                            let frame = match &job.outbound {
                                Outbound::Device(args) => device_command_frame(&message_id, args),
                                Outbound::WriteAttribute(args) => {
                                    write_attribute_frame(&message_id, args)
                                }
                            };
                            let text = match serde_json::to_string(&frame) {
                                Ok(text) => text,
                                Err(err) => {
                                    let _ = job.reply.send(Err(SdkError::Json(err)));
                                    continue;
                                }
                            };
                            let remaining = job
                                .deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            let sent = tokio::time::timeout(
                                remaining,
                                connection.send_text(text),
                            )
                            .await
                            .unwrap_or_else(|_| {
                                Err(SdkError::Timeout(
                                    "Matter websocket send exceeded the command deadline"
                                        .to_string(),
                                ))
                            });
                            match sent {
                                Ok(()) => {
                                    pending.insert(
                                        message_id,
                                        PendingReply {
                                            reply: job.reply,
                                            deadline: job.deadline,
                                        },
                                    );
                                }
                                Err(err) => {
                                    let _ = job.reply.send(Err(err));
                                    break "Matter websocket send failed".to_string();
                                }
                            }
                        }
                        incoming = connection.recv_text() => {
                            match incoming {
                                Ok(Some(text)) => {
                                    if text.len() > config.max_frame_bytes {
                                        break format!(
                                            "Matter frame exceeded {} bytes",
                                            config.max_frame_bytes
                                        );
                                    }
                                    if let Err(err) = handle_incoming(&text, &mut pending, &rt, &shared) {
                                        debug!(error = %err, "ignoring malformed Matter frame");
                                    }
                                }
                                Ok(None) => break "Matter websocket closed".to_string(),
                                Err(err) => break err.to_string(),
                            }
                        }
                    }
                };

                fail_pending(&mut pending, &disconnect_reason);
                if !*shutdown.borrow() {
                    rt.not_connected(&disconnect_reason);
                }
                drain_queued(&mut receiver, "Matter sidecar disconnected");
                let _ = connection.close().await;

                attempt = attempt.saturating_add(1);
                let delay = backoff.next_delay();
                publish_status(
                    &command_slot,
                    &command_tx,
                    &status_tx,
                    MatterLinkState::Disconnected {
                        attempt,
                        last_error: disconnect_reason.clone(),
                    },
                );
                debug!(
                    reason = %disconnect_reason,
                    delay_ms = delay.as_millis(),
                    "Matter sidecar disconnected; reconnecting"
                );
                if wait_or_shutdown(delay, &mut shutdown).await {
                    publish_status(
                        &command_slot,
                        &command_tx,
                        &status_tx,
                        MatterLinkState::Idle,
                    );
                    return Ok(());
                }
            }
        }
    }
}

/// True while `tx` is still the sender published for the current run.
fn owns_command_slot(
    slot: &RwLock<Option<mpsc::Sender<CommandJob>>>,
    tx: &mpsc::Sender<CommandJob>,
) -> bool {
    slot.read()
        .as_ref()
        .is_some_and(|current| current.same_channel(tx))
}

/// Publishes link state only while this run still owns the command channel, so a stale
/// runner from a previous adapter generation cannot overwrite a fresh `Synced` state.
fn publish_status(
    slot: &RwLock<Option<mpsc::Sender<CommandJob>>>,
    tx: &mpsc::Sender<CommandJob>,
    status: &watch::Sender<MatterLinkState>,
    state: MatterLinkState,
) {
    if owns_command_slot(slot, tx) {
        let _ = status.send(state);
    }
}

/// Drops pending replies whose deadline passed so timed-out callers can never wedge the
/// bounded pending map.
fn sweep_expired(pending: &mut HashMap<String, PendingReply>) {
    let now = tokio::time::Instant::now();
    pending.retain(|_, entry| entry.deadline > now && !entry.reply.is_closed());
}

async fn connect_and_sync(
    transport: &dyn WsTransport,
    config: &MatterConfig,
    rt: &AdapterRuntime,
    shared: &MatterShared,
) -> SdkResult<(Box<dyn WsConnection>, ServerInfoMessage)> {
    let mut connection = transport.connect(&config.ws_url).await?;
    let server_info = await_server_info(&mut *connection, config).await?;

    pin_or_replace_fabric(rt, shared, &server_info);

    let message_id = Uuid::now_v7().to_string();
    let frame = start_listening_frame(&message_id);
    let text = serde_json::to_string(&frame)?;
    connection.send_text(text).await?;

    let result = await_correlated_result(&mut *connection, &message_id, config).await?;
    let nodes = parse_nodes(&result, config.max_attributes_per_node)?;
    project_nodes(rt, shared, &nodes)?;

    debug!(
        nodes = nodes.len(),
        "Matter start_listening projection complete"
    );
    Ok((connection, server_info))
}

/// Fabric identity as presented by the sidecar, if it disclosed one.
fn fabric_identity(server_info: &ServerInfoMessage) -> Option<u64> {
    if server_info.compressed_fabric_id != 0 {
        Some(server_info.compressed_fabric_id)
    } else if server_info.fabric_id != 0 {
        Some(server_info.fabric_id)
    } else {
        None
    }
}

/// Pins the fabric on first sync and replaces every mounted Thing's identity when a later
/// connection presents a different fabric.
///
/// `Wrath` grants pinned to the previous `ThingId` can therefore never authorise actuation
/// on the new fabric: the replacement mints fresh `ThingId`s for every endpoint.
fn pin_or_replace_fabric(
    rt: &AdapterRuntime,
    shared: &MatterShared,
    server_info: &ServerInfoMessage,
) {
    let Some(incoming) = fabric_identity(server_info) else {
        return;
    };

    let mut guard = shared.topology.write();
    let pinned = guard.pinned_fabric_id;
    match pinned {
        None => {
            guard.pinned_fabric_id = Some(incoming);
        }
        Some(current) if current == incoming => {}
        Some(current) => {
            warn!(
                previous_fabric = current,
                new_fabric = incoming,
                "The Matter network changed; the hub sets up every Matter device again"
            );
            let handles: Vec<ThingHandle> = guard
                .by_key
                .values()
                .map(|binding| binding.handle.clone())
                .collect();
            guard.clear();
            guard.pinned_fabric_id = Some(incoming);
            shared
                .diagnostics
                .cached_attributes
                .store(0, Ordering::Relaxed);
            drop(guard);

            let mut replacements = 0u64;
            for handle in handles {
                match handle.replace_hardware() {
                    Ok(replaced) => {
                        replacements = replacements.saturating_add(1);
                        // Refresh the runtime's cached handle so later projections use the
                        // fresh identity rather than the replaced one.
                        let _ = rt.mount_thing(replaced.path().as_str(), Vec::new(), Vec::new());
                    }
                    Err(err) => warn!(
                        path = %handle.path(),
                        error = %err,
                        "Could not set up a Matter device again after its network changed"
                    ),
                }
            }
            shared
                .diagnostics
                .fabric_replacements
                .fetch_add(replacements, Ordering::Relaxed);
        }
    }
}

async fn await_server_info(
    connection: &mut dyn WsConnection,
    config: &MatterConfig,
) -> SdkResult<ServerInfoMessage> {
    let timeout = config.sync_timeout.max(Duration::from_millis(1));
    tokio::time::timeout(timeout, async {
        loop {
            match connection.recv_text().await? {
                Some(text) => {
                    if text.len() > config.max_frame_bytes {
                        return Err(SdkError::PayloadTooLarge {
                            limit: config.max_frame_bytes,
                            actual: Some(text.len()),
                        });
                    }
                    match parse_incoming(&text)? {
                        IncomingFrame::ServerInfo(info) => return Ok(info),
                        other => debug!(?other, "ignoring frame before server_info"),
                    }
                }
                None => {
                    return Err(SdkError::Disconnected(
                        "Matter sidecar closed before server_info".to_string(),
                    ))
                }
            }
        }
    })
    .await
    .map_err(|_| {
        SdkError::Timeout(format!(
            "Matter server_info not received within {timeout:?}"
        ))
    })?
}

async fn await_correlated_result(
    connection: &mut dyn WsConnection,
    message_id: &str,
    config: &MatterConfig,
) -> SdkResult<Value> {
    let timeout = config.sync_timeout.max(Duration::from_millis(1));
    tokio::time::timeout(timeout, async {
        loop {
            match connection.recv_text().await? {
                Some(text) => {
                    if text.len() > config.max_frame_bytes {
                        return Err(SdkError::PayloadTooLarge {
                            limit: config.max_frame_bytes,
                            actual: Some(text.len()),
                        });
                    }
                    match parse_incoming(&text)? {
                        IncomingFrame::Result {
                            message_id: id,
                            result,
                        } if id == message_id => return Ok(result),
                        IncomingFrame::Error {
                            message_id: Some(id),
                            error_code,
                            details,
                        } if id == message_id => {
                            return Err(SdkError::Protocol(format!(
                                "Matter sidecar error {error_code}: {}",
                                truncate(&details, 240)
                            )))
                        }
                        other => debug!(?other, "ignoring frame while awaiting result"),
                    }
                }
                None => {
                    return Err(SdkError::Disconnected(
                        "Matter sidecar closed before start_listening result".to_string(),
                    ))
                }
            }
        }
    })
    .await
    .map_err(|_| {
        SdkError::Timeout(format!(
            "Matter start_listening result not received within {timeout:?}"
        ))
    })?
}

fn parse_nodes(result: &Value, max_attributes: usize) -> SdkResult<Vec<MatterNode>> {
    if result.is_null() {
        return Ok(Vec::new());
    }
    if let Some(items) = result.as_array() {
        return Ok(items
            .iter()
            .filter_map(|item| MatterNode::from_value_with_limit(item, max_attributes))
            .collect());
    }
    if let Some(node) = MatterNode::from_value_with_limit(result, max_attributes) {
        return Ok(vec![node]);
    }
    Err(SdkError::Protocol(
        "start_listening result was neither a node array nor a node object".to_string(),
    ))
}

fn handle_incoming(
    text: &str,
    pending: &mut HashMap<String, PendingReply>,
    rt: &AdapterRuntime,
    shared: &MatterShared,
) -> SdkResult<()> {
    match parse_incoming(text)? {
        IncomingFrame::Result { message_id, result } => {
            if let Some(entry) = pending.remove(&message_id) {
                let _ = entry.reply.send(Ok((result, shared.words.stamp())));
            } else {
                debug!(message_id = %message_id, "unmatched Matter result");
            }
        }
        IncomingFrame::Error {
            message_id,
            error_code,
            details,
        } => {
            let message = format!(
                "Matter sidecar error {error_code}: {}",
                truncate(&details, 240)
            );
            if let Some(id) = message_id {
                if let Some(entry) = pending.remove(&id) {
                    let _ = entry.reply.send(Err(SdkError::Protocol(message)));
                } else {
                    debug!(message_id = %id, "unmatched Matter error");
                }
            } else {
                warn!(error = %message, "Matter sidecar reported an uncorrelated error");
            }
        }
        IncomingFrame::Event { event, data } => match event.as_str() {
            "attribute_updated" => {
                if let Some((node_id, path, value)) = parse_attribute_update(&data) {
                    apply_attribute(shared, node_id, &path, value);
                } else {
                    debug!("ignoring malformed Matter attribute_updated event");
                }
            }
            "node_added" | "node_updated" => {
                let nodes = extract_nodes_with_limit(&data, shared.config.max_attributes_per_node);
                if !nodes.is_empty() {
                    if let Err(err) = project_nodes(rt, shared, &nodes) {
                        warn!(error = %err, "failed to project Matter node update");
                    }
                }
            }
            "node_removed" => {
                if let Some(node_id) = extract_node_id(&data) {
                    remove_node(shared, node_id);
                }
            }
            other => debug!(event = %other, "ignoring unprojected Matter event"),
        },
        IncomingFrame::ServerInfo(info) => {
            debug!(sdk_version = %info.sdk_version, "ignoring repeated server_info");
        }
        IncomingFrame::Unknown => debug!("ignoring unknown Matter frame"),
    }
    Ok(())
}

/// Drops every binding for `node_id` and mints fresh Thing identities so grants pinned to
/// the removed node's Things can no longer authorise anything.
fn remove_node(shared: &MatterShared, node_id: u64) {
    let handles: Vec<ThingHandle> = {
        let mut guard = shared.topology.write();
        let keys: Vec<(u64, u16)> = guard
            .by_key
            .keys()
            .filter(|(node, _)| *node == node_id)
            .copied()
            .collect();
        let mut handles = Vec::with_capacity(keys.len());
        let mut removed_attributes = 0usize;
        for key in keys {
            if let Some(binding) = guard.by_key.remove(&key) {
                removed_attributes += binding.attrs.len();
                handles.push(binding.handle);
            }
        }
        guard.key_by_path.retain(|_, key| key.0 != node_id);
        let cached = shared.diagnostics.cached_attributes();
        shared
            .diagnostics
            .cached_attributes
            .store(cached.saturating_sub(removed_attributes), Ordering::Relaxed);
        handles
    };

    if handles.is_empty() {
        return;
    }

    debug!(node_id, things = handles.len(), "Matter node removed");
    let mut replacements = 0u64;
    for handle in handles {
        match handle.replace_hardware() {
            Ok(_) => replacements = replacements.saturating_add(1),
            Err(err) => warn!(
                path = %handle.path(),
                error = %err,
                "Could not forget a removed Matter device"
            ),
        }
    }
    shared
        .diagnostics
        .fabric_replacements
        .fetch_add(replacements, Ordering::Relaxed);
    let mounted = shared.diagnostics.mounted_things();
    shared.diagnostics.mounted_things.store(
        mounted.saturating_sub(replacements as usize),
        Ordering::Relaxed,
    );
}

fn fail_pending(pending: &mut HashMap<String, PendingReply>, reason: &str) {
    for (_, entry) in pending.drain() {
        let _ = entry
            .reply
            .send(Err(SdkError::Disconnected(reason.to_string())));
    }
}

fn drain_queued(receiver: &mut mpsc::Receiver<CommandJob>, reason: &str) {
    while let Ok(job) = receiver.try_recv() {
        let _ = job
            .reply
            .send(Err(SdkError::Disconnected(reason.to_string())));
    }
}

async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(delay) => *shutdown.borrow(),
    }
}

fn truncate(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for ch in raw.chars().take(max_chars) {
        out.push(ch);
    }
    if raw.chars().count() > max_chars {
        out.push('…');
    }
    out
}
