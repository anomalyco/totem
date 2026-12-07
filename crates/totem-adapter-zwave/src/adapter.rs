//! Z-Wave JS Server (WebSocket, default port 3000) Adapter built on `totem-adapter-sdk`.
//!
//! One [`AdapterApp`] owns the connection to a Z-Wave JS Server. On every (re)connect it
//! performs the same three-step handshake, then projects the server's node/value snapshot
//! into Totem Things:
//!
//! 1. read the `version` frame and negotiate a schema version,
//! 2. send `initialize` and await the correlated `result`,
//! 3. send `start_listening`, project `result.state.nodes`, and keep processing live
//!    `value updated` / `notification` / `node removed` pushes plus outbound
//!    `node.set_value` commands.
//!
//! Projection rules (Command Class -> Totem Schema):
//!
//! | Endpoint | Totem Schema |
//! | --- | --- |
//! | 37 `Binary Switch` | `switch@1` (emit + accept) |
//! | 38 `Multilevel Switch` | `brightness@1` + `switch@1` (emit + accept) |
//! | 98 `Door Lock` | `lock@1`, [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical), **accept only** |
//! | 102 `Barrier Operator` / 106 `Window Covering` / 118 legacy `Lock` / motor device classes | `cover@1` ([`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical)), **emit only** |
//! | 64 `Thermostat Mode` / 67 `Thermostat Setpoint` | `thermostat@1` (emit + accept) |
//! | 49 `Multilevel Sensor` | `temperature@1`, `humidity@1`, `zwave.sensor@1` (emit only) |
//! | 113 `Notification` | `zwave.notification@1`, `occupancy@1` (emit only) |
//!
//! Network management lives on one more Thing, `{prefix}/controller` (see
//! [`ZwaveConfig::controller_path`]). It accepts `zwave.controller@1`
//! ([`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical),
//! ephemeral) and publishes `zwave.controller_status@1`. Requests are parsed into
//! [`ControllerAction`] by the SDK and checked against the connection's
//! [`InclusionSession`] inside the connection loop, so an action that does not fit the current
//! phase is refused before any frame is sent. `node added` and a node's `ready` event mount
//! the device through the same projection and Critical rules as a snapshot; `node removed`
//! retires its identity.
//!
//! Reliability and safety invariants:
//!
//! - A bounded pending-command map ([`MAX_PENDING_REQUESTS`]) with per-command deadlines,
//!   exponential reconnect backoff, idempotent re-mounting on resync, and immediate
//!   `SdkError::Disconnected` delivery to every waiting caller when the socket drops.
//! - A physical barrier/motor endpoint is never exposed as a Standard `switch@1` /
//!   `brightness@1`, and a node that carries a Door Lock never exposes a Standard-actuatable
//!   sibling endpoint.
//! - Each Thing tracks its hardware fingerprint and accepted-schema set. When the hardware
//!   changes, or the projected schemas would *gain* a schema, the old identity is retired
//!   with [`ThingHandle::replace_hardware`] so no grant pinned to the previous `ThingId`
//!   can ever reach the new device. A Critical Thing is never downgraded in place, even if
//!   a partial snapshot forgets its critical Command Class.
//! - Hardware identity is never guessed: a partial snapshot without identity fields is not
//!   a hardware swap, and a removal is not a silent identity transfer.
//! - No protocol payload can panic the Adapter, and no per-value state is retained.
//!
//! # The last word is the node's
//!
//! The connection loop publishes the values the server reports while request handlers answer
//! `node.set_value` commands, in separate tasks. Both publish through one [`LastWord`], so every
//! publish about a Thing happens in one order. A handler never publishes what it asked for over
//! what the node reported: after a switch, dimmer or thermostat write it waits, up to
//! [`ZwaveConfig::confirm_window`], for the node's own `value updated` and answers the request
//! with it, failing the request when the node reports something other than what was asked.
//! Only when the node says nothing in that window is the requested value published, and only
//! if no newer command went out and the node has not spoken since; a later report that
//! contradicts it replaces it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use totem_adapter_sdk::http::EgressPolicy;
use totem_adapter_sdk::last_word::{agrees, describe};
use totem_adapter_sdk::schemas::{
    self, BrightnessState, HumidityReading, OccupancyState, SwitchState, TemperatureReading,
    ThermostatState,
};
use totem_adapter_sdk::totem_core::SchemaName;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, Answer, HandlerResponse, Heard, LastWord, RequestContext, SdkError,
    SdkResult, ThingHandle,
};

use crate::controller::{
    controller_result_refused, ControllerAction, ControllerCommand, ControllerEvent,
    ControllerSnapshot, InclusionSession, Undo, UNKNOWN_COMMAND_ERROR_CODE,
};
use crate::protocol::{
    negotiate_schema_version, parse_server_message, sanitize_path_segment, ClientCommand,
    HardwareFingerprint, NodeValueArgs, ResultMessage, ServerMessage, VersionMessage,
    ZwaveDeviceClass, ZwaveEvent, ZwaveEventKind, ZwaveNode, ZwaveState, ZwaveValue, ZwaveValueId,
    CC_BARRIER_OPERATOR, CC_BINARY_SWITCH, CC_DOOR_LOCK, CC_LEGACY_LOCK, CC_MULTILEVEL_SENSOR,
    CC_MULTILEVEL_SWITCH, CC_NOTIFICATION, CC_THERMOSTAT_MODE, CC_THERMOSTAT_SETPOINT,
    CC_WINDOW_COVERING, DOOR_LOCK_JAMMED, DOOR_LOCK_SECURED, DOOR_LOCK_UNSECURED,
};
use crate::schemas::{
    lock, lock_schema, zwave_controller, zwave_controller_schema, zwave_controller_status,
    zwave_controller_status_schema, zwave_notification, zwave_notification_schema, zwave_sensor,
    zwave_sensor_schema, LockState, ZwaveNotificationEvent, ZwaveSensorReading,
};
use crate::transport::{
    redact_url, TungsteniteTransport, WsConnection, WsTransport, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_IO_TIMEOUT, DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_ZWAVE_PORT,
};

/// Maximum number of in-flight `node.set_value` commands (queue length and pending map cap).
pub const MAX_PENDING_REQUESTS: usize = 256;
/// Default per-command timeout waiting for a correlated `result` frame.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default time a handler waits for the node's own report after a write.
pub const DEFAULT_CONFIRM_WINDOW: Duration = Duration::from_secs(2);
/// Default delay before the first reconnect attempt.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
/// Default maximum reconnect delay.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(10);
/// Default ceiling on nodes projected from one snapshot.
pub const DEFAULT_MAX_NODES: usize = 512;
/// Default ceiling on endpoints projected per node.
pub const DEFAULT_MAX_ENDPOINTS_PER_NODE: usize = 64;
/// Default ceiling on values read from one node snapshot.
pub const DEFAULT_MAX_VALUES_PER_NODE: usize = 1024;
/// Default ceiling on Things mounted by this Adapter.
pub const DEFAULT_MAX_THINGS: usize = 4096;
/// Default ceiling for a single thermostat setpoint written in Celsius.
const MAX_SETPOINT_CELSIUS: f64 = 60.0;
/// Default floor for a single thermostat setpoint written in Celsius.
const MIN_SETPOINT_CELSIUS: f64 = -50.0;

/// Configuration for [`build_zwave_adapter`].
#[derive(Clone)]
pub struct ZwaveConfig {
    /// Manifest name of the Adapter.
    pub adapter_name: String,
    /// Path prefix owned by the Adapter (every Thing it mounts lives under it).
    pub owned_prefix: String,
    /// WebSocket URL of the Z-Wave JS Server (`ws://host:3000`).
    pub server_url: String,
    /// Strict egress allow-list for the server (cloud metadata is always blocked).
    pub egress_cidrs: Vec<String>,
    /// Per-command timeout waiting for a correlated `result`.
    pub request_timeout: Duration,
    /// TCP connect and WebSocket handshake timeout.
    pub connect_timeout: Duration,
    /// Backoff used after a clean sync that then dropped.
    pub initial_backoff: Duration,
    /// Ceiling for exponential backoff.
    pub max_backoff: Duration,
    /// Maximum accepted inbound WebSocket frame size.
    pub max_frame_bytes: usize,
    /// Maximum number of in-flight commands.
    pub max_pending_requests: usize,
    /// Maximum number of nodes projected from one snapshot.
    pub max_nodes: usize,
    /// Maximum number of endpoints projected per node.
    pub max_endpoints_per_node: usize,
    /// Maximum number of values read from one node snapshot.
    pub max_values_per_node: usize,
    /// Maximum number of Things this Adapter may mount.
    pub max_things: usize,
    /// How long a handler waits for the node's own report after a write before it publishes
    /// the requested value instead.
    pub confirm_window: Duration,
}

impl Default for ZwaveConfig {
    fn default() -> Self {
        Self {
            adapter_name: "zwave".to_string(),
            owned_prefix: "/zwave".to_string(),
            server_url: format!("ws://127.0.0.1:{DEFAULT_ZWAVE_PORT}"),
            egress_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            max_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
            max_pending_requests: MAX_PENDING_REQUESTS,
            max_nodes: DEFAULT_MAX_NODES,
            max_endpoints_per_node: DEFAULT_MAX_ENDPOINTS_PER_NODE,
            max_values_per_node: DEFAULT_MAX_VALUES_PER_NODE,
            max_things: DEFAULT_MAX_THINGS,
            confirm_window: DEFAULT_CONFIRM_WINDOW,
        }
    }
}

/// Log-safe rendering: user info, query and fragment are stripped from the server URL so a
/// token embedded by mistake can never reach a log line.
impl fmt::Debug for ZwaveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZwaveConfig")
            .field("adapter_name", &self.adapter_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("server_url", &redact_url(&self.server_url))
            .field("egress_cidrs", &self.egress_cidrs)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("initial_backoff", &self.initial_backoff)
            .field("max_backoff", &self.max_backoff)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_pending_requests", &self.max_pending_requests)
            .field("max_nodes", &self.max_nodes)
            .field("max_endpoints_per_node", &self.max_endpoints_per_node)
            .field("max_values_per_node", &self.max_values_per_node)
            .field("max_things", &self.max_things)
            .finish()
    }
}

impl ZwaveConfig {
    /// Overrides the manifest name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned path prefix.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Overrides the Z-Wave JS Server WebSocket URL.
    pub fn with_server_url(mut self, url: impl Into<String>) -> Self {
        self.server_url = url.into();
        self
    }

    /// Overrides the strict egress allow-list.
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
        self.request_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Overrides the TCP connect and WebSocket handshake timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Overrides the reconnect backoff window.
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial.max(Duration::from_millis(1));
        self.max_backoff = max.max(self.initial_backoff);
        self
    }

    /// Overrides the maximum accepted inbound frame size.
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(1024);
        self
    }

    /// Overrides the maximum number of in-flight commands.
    pub fn with_max_pending_requests(mut self, max_pending_requests: usize) -> Self {
        self.max_pending_requests = max_pending_requests.max(1);
        self
    }

    /// Overrides the maximum number of nodes projected from one snapshot (minimum 1).
    pub fn with_max_nodes(mut self, max_nodes: usize) -> Self {
        self.max_nodes = max_nodes.max(1);
        self
    }

    /// Overrides the maximum number of endpoints projected per node (minimum 1).
    pub fn with_max_endpoints_per_node(mut self, max_endpoints_per_node: usize) -> Self {
        self.max_endpoints_per_node = max_endpoints_per_node.max(1);
        self
    }

    /// Overrides the maximum number of values read from one node snapshot (minimum 1).
    pub fn with_max_values_per_node(mut self, max_values_per_node: usize) -> Self {
        self.max_values_per_node = max_values_per_node.max(1);
        self
    }

    /// Overrides how long a handler waits for the node's own report after a write.
    pub fn with_confirm_window(mut self, window: Duration) -> Self {
        self.confirm_window = window;
        self
    }

    /// Overrides the maximum number of Things this Adapter may mount (minimum 1).
    pub fn with_max_things(mut self, max_things: usize) -> Self {
        self.max_things = max_things.max(1);
        self
    }

    /// Canonical Totem `Path` for a Z-Wave node endpoint.
    ///
    /// Deterministic and sanitized: `{prefix}/node/{node_id}` for the root endpoint and
    /// `{prefix}/node/{node_id}/ep/{endpoint}` for every other endpoint.
    pub fn node_path(&self, node_id: u16, endpoint: u16) -> String {
        let prefix = self.owned_prefix.trim_end_matches('/');
        let node_segment = sanitize_path_segment(&node_id.to_string());
        if endpoint == 0 {
            format!("{prefix}/node/{node_segment}")
        } else {
            let endpoint_segment = sanitize_path_segment(&endpoint.to_string());
            format!("{prefix}/node/{node_segment}/ep/{endpoint_segment}")
        }
    }

    /// Path glob matching every Thing this Adapter can mount.
    pub fn node_glob(&self) -> String {
        format!("{}/node/**", self.owned_prefix.trim_end_matches('/'))
    }

    /// Path of the controller Thing that answers `zwave.controller@1` requests (adding and
    /// removing devices, rebuilding routes) and publishes `zwave.controller_status@1`.
    pub fn controller_path(&self) -> String {
        format!("{}/controller", self.owned_prefix.trim_end_matches('/'))
    }
}

/// Builds a Z-Wave JS Server [`AdapterApp`] over a hardened WebSocket transport.
pub fn build_zwave_adapter(config: ZwaveConfig) -> SdkResult<Arc<AdapterApp>> {
    let transport = TungsteniteTransport::new(
        config.server_url.clone(),
        EgressPolicy::local_only(config.egress_cidrs.clone()),
    )
    .with_max_frame_bytes(config.max_frame_bytes)
    .with_connect_timeout(config.connect_timeout)
    .with_io_timeout(DEFAULT_IO_TIMEOUT);
    build_zwave_adapter_with_transport(config, transport)
}

/// Builds a Z-Wave JS Server [`AdapterApp`] over any [`WsTransport`].
pub fn build_zwave_adapter_with_transport<T>(
    config: ZwaveConfig,
    transport: T,
) -> SdkResult<Arc<AdapterApp>>
where
    T: WsTransport + Clone,
{
    let node_glob = config.node_glob();
    let cfg = Arc::new(config.clone());

    let topology = Arc::new(RwLock::new(Topology::default()));
    let client_slot: ClientSlot = Arc::new(Mutex::new(None));

    let switch_topology = Arc::clone(&topology);
    let switch_slot = Arc::clone(&client_slot);
    let switch_cfg = Arc::clone(&cfg);

    let brightness_topology = Arc::clone(&topology);
    let brightness_slot = Arc::clone(&client_slot);
    let brightness_cfg = Arc::clone(&cfg);

    let thermostat_topology = Arc::clone(&topology);
    let thermostat_slot = Arc::clone(&client_slot);
    let thermostat_cfg = Arc::clone(&cfg);

    let lock_topology = Arc::clone(&topology);
    let lock_slot = Arc::clone(&client_slot);
    let lock_cfg = Arc::clone(&cfg);

    let controller_slot = Arc::clone(&client_slot);
    let controller_cfg = Arc::clone(&cfg);
    let controller_path = config.controller_path();

    let run_topology = Arc::clone(&topology);
    let run_slot = Arc::clone(&client_slot);
    let run_cfg = Arc::clone(&cfg);

    let app = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .egress_local_only(config.egress_cidrs.clone())
        .bidirectional_typed_schema::<SwitchState>()
        .bidirectional_typed_schema::<BrightnessState>()
        .bidirectional_typed_schema::<ThermostatState>()
        .emit_typed_schema::<TemperatureReading>()
        .emit_typed_schema::<HumidityReading>()
        .emit_typed_schema::<OccupancyState>()
        .register_schema(lock_schema())
        .emit_schema(lock())
        .accept_schema(lock())
        .register_schema(schemas::cover_schema())
        .emit_schema(schemas::cover())
        .register_schema(zwave_sensor_schema())
        .emit_schema(zwave_sensor())
        .register_schema(zwave_notification_schema())
        .emit_schema(zwave_notification())
        .register_schema(zwave_controller_schema())
        .register_schema(zwave_controller_status_schema())
        .emit_schema(zwave_controller_status())
        .on_request_typed::<SwitchState, _, _>(&node_glob, move |req, desired| {
            let topology = Arc::clone(&switch_topology);
            let slot = Arc::clone(&switch_slot);
            let cfg = Arc::clone(&switch_cfg);
            async move {
                let mounted = lookup_mounted(&topology, req.path().as_str(), &schemas::switch())?;
                let client = active_client(&slot)?;
                let mut expected = vec![Expected::exactly(schemas::switch(), &desired)?];
                let (value_id, raw) = match mounted.switch_command_class {
                    Some(CC_MULTILEVEL_SWITCH) => {
                        // Dimmers answer `switch@1` through the Multilevel Switch Command Class.
                        let raw_level: u8 = if desired.on { 99 } else { 0 };
                        expected.push(Expected::exactly(
                            schemas::brightness(),
                            &BrightnessState {
                                level: f64::from(raw_level) / 99.0,
                            },
                        )?);
                        (
                            ZwaveValueId::new(CC_MULTILEVEL_SWITCH, mounted.endpoint, "targetValue"),
                            json!(raw_level),
                        )
                    }
                    _ => (
                        ZwaveValueId::new(CC_BINARY_SWITCH, mounted.endpoint, "targetValue"),
                        Value::Bool(desired.on),
                    ),
                };
                let write = async {
                    client
                        .set_value(mounted.node_id, value_id, raw, cfg.request_timeout)
                        .await
                        .map(|_| ())
                };
                command_node(
                    &req,
                    &topology,
                    &mounted.handle,
                    cfg.confirm_window,
                    write,
                    expected,
                    || {},
                )
                .await?;
                HandlerResponse::typed(&desired)
            }
        })?
        .on_request_typed::<BrightnessState, _, _>(&node_glob, move |req, desired| {
            let topology = Arc::clone(&brightness_topology);
            let slot = Arc::clone(&brightness_slot);
            let cfg = Arc::clone(&brightness_cfg);
            async move {
                if !desired.level.is_finite() || !(0.0..=1.0).contains(&desired.level) {
                    return Err(SdkError::handler(
                        "invalid_level",
                        format!(
                            "brightness level must be finite and in 0.0..=1.0, got {}",
                            desired.level
                        ),
                    ));
                }
                let mounted =
                    lookup_mounted(&topology, req.path().as_str(), &schemas::brightness())?;
                let client = active_client(&slot)?;
                let raw_level = ((desired.level * 99.0).round() as u8).min(99);
                let value_id =
                    ZwaveValueId::new(CC_MULTILEVEL_SWITCH, mounted.endpoint, "targetValue");
                let confirmed = BrightnessState {
                    level: f64::from(raw_level) / 99.0,
                };
                let write = async {
                    client
                        .set_value(
                            mounted.node_id,
                            value_id,
                            json!(raw_level),
                            cfg.request_timeout,
                        )
                        .await
                        .map(|_| ())
                };
                command_node(
                    &req,
                    &topology,
                    &mounted.handle,
                    cfg.confirm_window,
                    write,
                    vec![
                        Expected::exactly(schemas::brightness(), &confirmed)?,
                        Expected::exactly(schemas::switch(), &SwitchState { on: raw_level > 0 })?,
                    ],
                    || {},
                )
                .await?;
                HandlerResponse::typed(&confirmed)
            }
        })?
        .on_request_typed::<ThermostatState, _, _>(&node_glob, move |req, desired| {
            let topology = Arc::clone(&thermostat_topology);
            let slot = Arc::clone(&thermostat_slot);
            let cfg = Arc::clone(&thermostat_cfg);
            async move {
                // Validate *every* field before the first `node.set_value` frame leaves the
                // adapter, so a half-applied thermostat write is impossible.
                if desired.mode.is_none() && desired.target_celsius.is_none() {
                    return Err(SdkError::handler(
                        "invalid_thermostat_request",
                        "thermostat@1 requires at least one of 'mode' or 'target_celsius'"
                            .to_string(),
                    ));
                }
                let canonical_mode = match desired.mode.as_deref() {
                    Some(raw_mode) => Some(
                        thermostat_mode_canonical(raw_mode).ok_or_else(|| {
                            SdkError::handler(
                                "unsupported_thermostat_mode",
                                format!("mode '{raw_mode}' is not one of off, heat, cool, auto"),
                            )
                        })?,
                    ),
                    None => None,
                };
                let setpoint_celsius = match desired.target_celsius {
                    Some(target_celsius) => {
                        if !target_celsius.is_finite()
                            || !(MIN_SETPOINT_CELSIUS..=MAX_SETPOINT_CELSIUS)
                                .contains(&target_celsius)
                        {
                            return Err(SdkError::handler(
                                "invalid_setpoint",
                                format!(
                                    "target_celsius must be finite and in {MIN_SETPOINT_CELSIUS}..={MAX_SETPOINT_CELSIUS}, got {target_celsius}"
                                ),
                            ));
                        }
                        Some(target_celsius)
                    }
                    None => None,
                };

                let mounted =
                    lookup_mounted(&topology, req.path().as_str(), &schemas::thermostat())?;
                let client = active_client(&slot)?;

                let mut confirmed = mounted.climate.clone();
                if let Some(canonical) = canonical_mode {
                    confirmed.mode = Some(canonical.to_string());
                }
                if let Some(target_celsius) = setpoint_celsius {
                    confirmed.target_celsius = Some(target_celsius);
                }
                // What the node should report: only what was asked for.
                let wanted = ThermostatState {
                    mode: canonical_mode.map(str::to_string),
                    target_celsius: setpoint_celsius,
                    current_celsius: None,
                    hvac_action: None,
                };
                let writes = async {
                if let Some(canonical) = canonical_mode {
                    let value_id =
                        ZwaveValueId::new(CC_THERMOSTAT_MODE, mounted.endpoint, "mode");
                    client
                        .set_value(
                            mounted.node_id,
                            value_id,
                            Value::String(canonical.to_string()),
                            cfg.request_timeout,
                        )
                        .await?;
                }

                if let Some(target_celsius) = setpoint_celsius {
                    let raw_setpoint = if mounted.setpoint_unit_fahrenheit {
                        target_celsius * 9.0 / 5.0 + 32.0
                    } else {
                        target_celsius
                    };
                    let value_id = ZwaveValueId::with_property_key(
                        CC_THERMOSTAT_SETPOINT,
                        mounted.endpoint,
                        "setpoint",
                        mounted.setpoint_property_key.clone(),
                    );
                    client
                        .set_value(
                            mounted.node_id,
                            value_id,
                            json!(raw_setpoint),
                            cfg.request_timeout,
                        )
                        .await?;
                }
                Ok(())
                };

                // A thermostat is a Standard schema: when the node says nothing, the optimistic
                // Fact is acceptable here, and the cached climate follows it.
                command_node(
                    &req,
                    &topology,
                    &mounted.handle,
                    cfg.confirm_window,
                    writes,
                    vec![Expected {
                        schema: schemas::thermostat(),
                        publish: serde_json::to_value(&confirmed)?,
                        wanted: serde_json::to_value(&wanted)?,
                    }],
                    || {
                        let mut guard = topology.write();
                        if let Some(existing) = guard
                            .things
                            .get_mut(&(mounted.node_id, mounted.endpoint))
                        {
                            existing.climate = confirmed.clone();
                        }
                    },
                )
                .await?;
                HandlerResponse::typed(&confirmed)
            }
        })?
        .on_request_typed::<LockState, _, _>(&node_glob, move |req, desired| {
            let topology = Arc::clone(&lock_topology);
            let slot = Arc::clone(&lock_slot);
            let cfg = Arc::clone(&lock_cfg);
            async move {
                // Reject self-contradictory payloads before anything is looked up or written:
                // `{ "locked": false, "state": "locked" }` must never be turned into a write
                // whose meaning depends on which field the handler happens to read first.
                if let Some(state) = desired.state.as_deref() {
                    let normalized = state.trim().to_ascii_lowercase();
                    let contradiction = match normalized.as_str() {
                        "locked" | "secured" => !desired.locked,
                        "unlocked" | "unsecured" => desired.locked,
                        _ => false,
                    };
                    if contradiction {
                        return Err(SdkError::handler(
                            "invalid_lock_request",
                            format!(
                                "lock@1 payload contradicts itself: locked = {} with state '{}'",
                                desired.locked, state
                            ),
                        ));
                    }
                }
                // `lookup_mounted` rejects every Thing that does not accept `lock@1`
                // (and `lock@1` is accepted only by Door Lock Things), so there is no
                // Standard-schema path to a physical bolt.
                let mounted = lookup_mounted(&topology, req.path().as_str(), &lock())?;
                let client = active_client(&slot)?;
                let target_mode = if desired.locked {
                    DOOR_LOCK_SECURED
                } else {
                    DOOR_LOCK_UNSECURED
                };
                let value_id = ZwaveValueId::new(CC_DOOR_LOCK, mounted.endpoint, "targetMode");
                client
                    .set_value(
                        mounted.node_id,
                        value_id,
                        json!(target_mode),
                        cfg.request_timeout,
                    )
                    .await?;
                // No optimistic Fact: the authoritative retained `lock@1` state is published
                // only when the server reports `currentMode`, so a failed or ignored write can
                // never claim a physical bolt is locked.
                HandlerResponse::typed(&LockState::confirmed(desired.locked))
            }
        })?
        .on_request::<ControllerAction, _, _>(
            &controller_path,
            zwave_controller(),
            move |_req, action| {
                let slot = Arc::clone(&controller_slot);
                let cfg = Arc::clone(&controller_cfg);
                async move {
                    // The action is already parsed (a PIN is five digits, a class is one of
                    // four); whether it fits the current phase is decided by the connection
                    // loop, which owns the session, before anything is sent.
                    let client = active_client(&slot)?;
                    let status = client.controller(action, cfg.request_timeout).await?;
                    Ok(HandlerResponse::with_schema(
                        zwave_controller_status(),
                        status,
                    ))
                }
            },
        )?
        .on_run(move |rt| {
            let transport = transport.clone();
            let topology = Arc::clone(&run_topology);
            let slot = Arc::clone(&run_slot);
            let cfg = Arc::clone(&run_cfg);
            async move {
                let controller = match rt.mount_thing(
                    cfg.controller_path(),
                    vec![zwave_controller_status()],
                    vec![zwave_controller()],
                ) {
                    Ok(handle) => Some(handle),
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "Could not add the Z-Wave controller to the hub; adding and removing devices is unavailable"
                        );
                        None
                    }
                };
                run_connection_loop(transport, rt, topology, slot, cfg, controller).await;
                Ok(())
            }
        })
        .build()?;

    Ok(Arc::new(app))
}

/// Locator for a mounted Thing, keyed by `(node_id, endpoint)`.
type ThingKey = (u16, u16);

/// Shared handle to the live connection loop's command queue.
type ClientSlot = Arc<Mutex<Option<ZwaveClient>>>;

/// The Adapter's projection of the current server state.
///
/// Only Things and their paths are retained: individual values are *not* cached (they are
/// projected into Facts and dropped), so a loquacious device cannot grow Adapter memory and
/// no User Code / PIN value is ever retained by this process.
#[derive(Default)]
struct Topology {
    things: HashMap<ThingKey, MountedThing>,
    path_index: HashMap<String, ThingKey>,
    /// The ordered path every publish about every Thing goes through.
    words: Arc<LastWord>,
}

impl Topology {
    fn get(&self, key: &ThingKey) -> Option<&MountedThing> {
        self.things.get(key)
    }
}

/// A Thing mounted for one Z-Wave node endpoint.
#[derive(Clone)]
struct MountedThing {
    node_id: u16,
    endpoint: u16,
    handle: ThingHandle,
    /// Hardware identity of the node when this Thing was mounted.
    fingerprint: HardwareFingerprint,
    schemas_emitted: Vec<SchemaName>,
    /// Schemas this Thing answers; the authoritative actuation gate.
    accepted_schemas: BTreeSet<SchemaName>,
    /// `true` for Door Lock and physical barrier/motor Things.
    is_critical: bool,
    /// Command Class used to switch this endpoint on or off (`37` or `38`).
    switch_command_class: Option<u16>,
    climate: ThermostatState,
    setpoint_property_key: Option<Value>,
    setpoint_unit_fahrenheit: bool,
}

impl MountedThing {
    fn emits(&self, schema: &SchemaName) -> bool {
        self.schemas_emitted.contains(schema)
    }

    fn accepts(&self, schema: &SchemaName) -> bool {
        self.accepted_schemas.contains(schema)
    }

    /// Returns `true` when `accepted` contains a schema this Thing does not accept yet.
    fn would_gain(&self, accepted: &BTreeSet<SchemaName>) -> bool {
        accepted.iter().any(|schema| !self.accepts(schema))
    }

    fn absorb_metadata(&mut self, value: &ZwaveValue) {
        if value.command_class != Some(CC_THERMOSTAT_SETPOINT) {
            return;
        }
        if !value.property_is("setpoint") {
            return;
        }
        if self.setpoint_property_key.is_none() {
            self.setpoint_property_key = value.property_key.clone();
        }
        if let Some(metadata) = value.metadata.as_ref() {
            self.setpoint_unit_fahrenheit = metadata.is_fahrenheit();
        }
    }
}

/// Schema set chosen for one node endpoint.
struct Projection {
    emitted: Vec<SchemaName>,
    accepted: BTreeSet<SchemaName>,
    /// Command Class used to switch this endpoint on or off.
    switch_command_class: Option<u16>,
    /// `true` for Door Lock and physical barrier/motor projections.
    is_critical: bool,
}

/// Node-level facts that change how one endpoint is projected.
#[derive(Clone, Copy, Default)]
struct NodeContext<'a> {
    device_class: Option<&'a ZwaveDeviceClass>,
    /// `true` when *any* endpoint of the node exposes the Door Lock Command Class.
    node_has_door_lock: bool,
}

impl<'a> NodeContext<'a> {
    fn from_node(node: &'a ZwaveNode) -> Self {
        Self {
            device_class: node.device_class.as_ref(),
            node_has_door_lock: node.has_door_lock(),
        }
    }

    fn is_motor_or_barrier(&self, command_classes: &BTreeSet<u16>) -> bool {
        command_classes.contains(&CC_BARRIER_OPERATOR)
            || command_classes.contains(&CC_WINDOW_COVERING)
            || command_classes.contains(&CC_LEGACY_LOCK)
            || self
                .device_class
                .is_some_and(ZwaveDeviceClass::is_motor_or_barrier)
    }
}

/// Maps the Command Classes present on an endpoint onto Totem Schemas.
///
/// Safety rules applied here, in order:
///
/// 1. A Door Lock endpoint accepts **only** `lock@1`, so no Standard schema can reach the bolt.
/// 2. A barrier / motor / covering / legacy-lock endpoint is exposed as `cover@1`
///    ([`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical)) and
///    accepts nothing: a garage door or shutter is never an ordinary `switch@1`.
/// 3. On a node that carries a Door Lock, sibling endpoints are never Standard-actuatable.
fn project_endpoint(
    command_classes: &BTreeSet<u16>,
    context: &NodeContext<'_>,
) -> Option<Projection> {
    if command_classes.contains(&CC_DOOR_LOCK) {
        let mut emitted = vec![lock()];
        if command_classes.contains(&CC_NOTIFICATION) {
            emitted.push(zwave_notification());
        }
        return Some(Projection {
            emitted,
            accepted: BTreeSet::from([lock()]),
            switch_command_class: None,
            is_critical: true,
        });
    }

    if context.is_motor_or_barrier(command_classes) {
        let mut emitted = vec![schemas::cover()];
        if command_classes.contains(&CC_NOTIFICATION) {
            emitted.push(zwave_notification());
        }
        return Some(Projection {
            emitted,
            accepted: BTreeSet::new(),
            switch_command_class: None,
            is_critical: true,
        });
    }

    let mut emitted: Vec<SchemaName> = Vec::new();
    let mut accepted: BTreeSet<SchemaName> = BTreeSet::new();
    let mut push_emitted = |schema: SchemaName| {
        if !emitted.contains(&schema) {
            emitted.push(schema);
        }
    };

    if command_classes.contains(&CC_BINARY_SWITCH) {
        push_emitted(schemas::switch());
        accepted.insert(schemas::switch());
    }
    if command_classes.contains(&CC_MULTILEVEL_SWITCH) {
        push_emitted(schemas::switch());
        push_emitted(schemas::brightness());
        accepted.insert(schemas::switch());
        accepted.insert(schemas::brightness());
    }
    if command_classes.contains(&CC_THERMOSTAT_MODE)
        || command_classes.contains(&CC_THERMOSTAT_SETPOINT)
    {
        push_emitted(schemas::thermostat());
        accepted.insert(schemas::thermostat());
    }
    if command_classes.contains(&CC_MULTILEVEL_SENSOR) {
        push_emitted(schemas::temperature());
        push_emitted(schemas::humidity());
        push_emitted(zwave_sensor());
    }
    if command_classes.contains(&CC_NOTIFICATION) {
        push_emitted(zwave_notification());
        push_emitted(schemas::occupancy());
    }

    // Node-level lock isolation (M11): a Door Lock anywhere on the node means no sibling
    // endpoint may be Standard-actuatable, whatever Command Classes it advertises.
    if context.node_has_door_lock {
        emitted.retain(|schema| schema != &schemas::switch() && schema != &schemas::brightness());
        accepted.remove(&schemas::switch());
        accepted.remove(&schemas::brightness());
    }

    if emitted.is_empty() {
        return None;
    }
    let switch_command_class = if command_classes.contains(&CC_MULTILEVEL_SWITCH) {
        Some(CC_MULTILEVEL_SWITCH)
    } else if command_classes.contains(&CC_BINARY_SWITCH) {
        Some(CC_BINARY_SWITCH)
    } else {
        None
    };
    Some(Projection {
        emitted,
        accepted,
        // A sibling endpoint of a lock node is never switchable, even if it advertises
        // Binary/Multilevel Switch: `switch_command_class` is cleared below.
        switch_command_class: if context.node_has_door_lock {
            None
        } else {
            switch_command_class
        },
        is_critical: false,
    })
}

/// What a Request asks the connection loop to put on the wire.
enum Outbound {
    /// `node.set_value`.
    SetValue {
        node_id: u16,
        value_id: ZwaveValueId,
        value: Value,
    },
    /// A network-management action, checked against the session before anything is sent.
    Controller(ControllerAction),
}

/// A command waiting to be sent, then for its correlated `result`.
struct CommandRequest {
    outbound: Outbound,
    respond: oneshot::Sender<SdkResult<Value>>,
    /// Wall-clock deadline after which the command must never be put on the wire.
    deadline: tokio::time::Instant,
}

/// One entry in the bounded pending-command map.
struct PendingCommand {
    respond: oneshot::Sender<SdkResult<Value>>,
    deadline: tokio::time::Instant,
    kind: PendingKind,
}

/// How a pending command's `result` is read.
enum PendingKind {
    /// A device write: the result payload is the device's acknowledgement.
    SetValue,
    /// A network-management command already committed to the session.
    Controller(PendingController),
}

/// A sent controller command and how to undo it if the server refuses.
struct PendingController {
    /// Kept only for route-rebuild commands, which an older server may need to hear again
    /// under their older name. Every other command (a PIN above all) is dropped, and its
    /// memory overwritten, as soon as it is on the wire.
    legacy_form: Option<ControllerCommand>,
    /// What the commit changed, to put back if the server refuses.
    undo: Undo,
    /// `true` when it went out under the pre-schema-32 route-rebuild name.
    legacy: bool,
    /// `true` when the command carried a PIN: the server's free-text reason for refusing
    /// it is then never logged or returned, in case it quotes what it was sent.
    carried_pin: bool,
}

/// A route-rebuild command to send again under its older name.
struct Resend {
    respond: oneshot::Sender<SdkResult<Value>>,
    deadline: tokio::time::Instant,
    controller: PendingController,
}

/// Cloneable handle used by Request handlers to reach the live connection.
#[derive(Clone)]
struct ZwaveClient {
    tx: mpsc::Sender<CommandRequest>,
    connected: Arc<AtomicBool>,
}

impl ZwaveClient {
    async fn set_value(
        &self,
        node_id: u16,
        value_id: ZwaveValueId,
        value: Value,
        timeout: Duration,
    ) -> SdkResult<Value> {
        self.submit(
            Outbound::SetValue {
                node_id,
                value_id,
                value,
            },
            timeout,
        )
        .await
    }

    /// Sends a network-management action; answers with the `zwave.controller_status@1`
    /// payload once the server accepted it.
    async fn controller(&self, action: ControllerAction, timeout: Duration) -> SdkResult<Value> {
        self.submit(Outbound::Controller(action), timeout).await
    }

    async fn submit(&self, outbound: Outbound, timeout: Duration) -> SdkResult<Value> {
        if !self.connected.load(Ordering::SeqCst) {
            return Err(SdkError::Disconnected(
                "z-wave js server is not connected".to_string(),
            ));
        }

        let (respond, response_rx) = oneshot::channel();
        let command = CommandRequest {
            outbound,
            respond,
            deadline: tokio::time::Instant::now() + timeout,
        };

        match tokio::time::timeout(timeout, self.tx.send(command)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(SdkError::Disconnected(
                    "z-wave command queue is closed".to_string(),
                ));
            }
            Err(_) => {
                return Err(SdkError::Timeout(
                    "z-wave command queue is full".to_string(),
                ));
            }
        }

        match tokio::time::timeout(timeout, response_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(SdkError::Disconnected(
                "z-wave connection dropped before the command completed".to_string(),
            )),
            Err(_) => Err(SdkError::Timeout(
                "timed out waiting for the z-wave js server result".to_string(),
            )),
        }
    }
}

/// Returns the mounted Thing at `path`, refusing schemas it does not accept.
///
/// This is the second half of the physical-safety invariant: `totem-core` Grants decide
/// *who* may actuate, and this check decides *which* Schemas a Thing answers at all.
fn lookup_mounted(
    topology: &RwLock<Topology>,
    path: &str,
    schema: &SchemaName,
) -> SdkResult<MountedThing> {
    let guard = topology.read();
    let key = guard.path_index.get(path).copied().ok_or_else(|| {
        SdkError::handler("unknown_thing", format!("no Z-Wave Thing at '{path}'"))
    })?;
    let mounted = guard.get(&key).ok_or_else(|| {
        SdkError::handler(
            "unknown_thing",
            format!("Z-Wave Thing '{path}' is not mounted"),
        )
    })?;
    if !mounted.accepts(schema) {
        let hint = if mounted.is_critical {
            "; Door Lock and motor/barrier Things reject Standard actuation schemas"
        } else {
            ""
        };
        return Err(SdkError::handler(
            "schema_not_accepted",
            format!("Thing '{path}' does not accept '{schema}'{hint}"),
        ));
    }
    Ok(mounted.clone())
}

/// Returns the live client, or a `Disconnected` error when the socket is down.
fn active_client(slot: &ClientSlot) -> SdkResult<ZwaveClient> {
    let client = slot.lock().clone().ok_or_else(|| {
        SdkError::Disconnected("z-wave connection loop has not started".to_string())
    })?;
    if !client.connected.load(Ordering::SeqCst) {
        return Err(SdkError::Disconnected(
            "z-wave js server is currently disconnected".to_string(),
        ));
    }
    Ok(client)
}

/// Result of one WebSocket session.
struct SessionOutcome {
    synced: bool,
    shutdown: bool,
    reason: String,
}

async fn run_connection_loop<T>(
    transport: T,
    rt: AdapterRuntime,
    topology: Arc<RwLock<Topology>>,
    slot: ClientSlot,
    cfg: Arc<ZwaveConfig>,
    controller: Option<ThingHandle>,
) where
    T: WsTransport + Clone,
{
    let (command_tx, mut command_rx) =
        mpsc::channel::<CommandRequest>(cfg.max_pending_requests.max(1));
    let connected = Arc::new(AtomicBool::new(false));
    *slot.lock() = Some(ZwaveClient {
        tx: command_tx,
        connected: Arc::clone(&connected),
    });

    let deps = Deps {
        rt: &rt,
        topology: &topology,
        cfg: &cfg,
        controller: controller.as_ref(),
    };
    let mut shutdown = rt.shutdown();
    let mut backoff = cfg.initial_backoff;
    tracing::info!(url = %redact_url(&cfg.server_url), "Connecting to the Z-Wave server");

    loop {
        if *shutdown.borrow() {
            break;
        }

        let attempt = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            result = transport.connect() => result,
        };

        let connection = match attempt {
            Ok(connection) => {
                rt.connected();
                connection
            }
            Err(err) => {
                tracing::warn!(error = %err, "z-wave js connection attempt failed");
                rt.not_connected(&err);
                if wait_or_shutdown(backoff, &mut shutdown).await {
                    break;
                }
                backoff = next_backoff(backoff, cfg.max_backoff);
                continue;
            }
        };

        // `connected` is deliberately still `false` here: until the handshake has projected a
        // fresh snapshot, a Request must fail fast rather than queue a write for a device we
        // have not identified yet.
        let outcome = run_session(
            connection,
            &deps,
            &mut command_rx,
            &mut shutdown,
            &connected,
        )
        .await;
        connected.store(false, Ordering::SeqCst);

        if outcome.shutdown {
            break;
        }

        tracing::warn!(
            reason = %outcome.reason,
            synced = outcome.synced,
            "z-wave session ended; reconnecting"
        );
        rt.not_connected(&outcome.reason);
        backoff = if outcome.synced {
            cfg.initial_backoff
        } else {
            next_backoff(backoff, cfg.max_backoff)
        };
        if wait_or_shutdown(backoff, &mut shutdown).await {
            break;
        }
    }

    connected.store(false, Ordering::SeqCst);
    drain_commands(&mut command_rx, "z-wave adapter stopped");
    tracing::info!("Stopped connecting to the Z-Wave server");
}

/// What a session needs besides its socket and its queues.
struct Deps<'a> {
    rt: &'a AdapterRuntime,
    topology: &'a RwLock<Topology>,
    cfg: &'a ZwaveConfig,
    /// The controller Thing, when it could be mounted.
    controller: Option<&'a ThingHandle>,
}

/// State owned by one live session: the controller session and the in-flight commands.
struct Live {
    session: InclusionSession,
    pending: HashMap<u64, PendingCommand>,
    /// `true` when route rebuilding must use the pre-schema-32 command names.
    legacy_routes: bool,
}

async fn run_session(
    mut conn: Box<dyn WsConnection>,
    deps: &Deps<'_>,
    command_rx: &mut mpsc::Receiver<CommandRequest>,
    shutdown: &mut watch::Receiver<bool>,
    connected: &AtomicBool,
) -> SessionOutcome {
    // Whatever was queued while the previous session was winding down is stale: answer it
    // now, before this session can put anything on the wire.
    drain_commands(
        command_rx,
        "z-wave session ended before the command was sent",
    );

    let (mut next_id, schema_version, controller_snapshot) =
        match perform_handshake(&mut *conn, deps.rt, deps.topology, deps.cfg).await {
            Ok(handshake) => handshake,
            Err(err) => {
                let reason = err.to_string();
                connected.store(false, Ordering::SeqCst);
                drain_commands(command_rx, &reason);
                let _ = conn.close().await;
                return SessionOutcome {
                    synced: false,
                    shutdown: false,
                    reason,
                };
            }
        };

    // A new connection resumes what the server says is in progress (inclusion mode,
    // exclusion mode, a route rebuild), not what the previous connection last saw.
    let session = InclusionSession::resume(schema_version, controller_snapshot);
    let mut live = Live {
        legacy_routes: session.uses_legacy_route_names(),
        session,
        pending: HashMap::new(),
    };
    publish_status(deps.controller, &live.session);

    // Only now may Requests see a live client: the device identities in `topology` are the
    // ones the server has just confirmed.
    connected.store(true, Ordering::SeqCst);

    let reason = loop {
        let next_deadline = live.pending.values().map(|entry| entry.deadline).min();

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    connected.store(false, Ordering::SeqCst);
                    fail_pending(&mut live.pending, "z-wave adapter shutting down");
                    drain_commands(command_rx, "z-wave adapter shutting down");
                    let _ = conn.close().await;
                    return SessionOutcome {
                        synced: true,
                        shutdown: true,
                        reason: "adapter shutting down".to_string(),
                    };
                }
            }
            () = sleep_until_deadline(next_deadline) => {
                sweep_expired(&mut live.pending);
            }
            maybe_command = command_rx.recv() => {
                let Some(command) = maybe_command else {
                    connected.store(false, Ordering::SeqCst);
                    fail_pending(&mut live.pending, "z-wave command queue closed");
                    let _ = conn.close().await;
                    return SessionOutcome {
                        synced: true,
                        shutdown: true,
                        reason: "command queue closed".to_string(),
                    };
                };

                // A caller that timed out (or went away) must never cause a late write, and
                // neither may a command whose deadline passed while it sat in the queue.
                if command.respond.is_closed()
                    || tokio::time::Instant::now() >= command.deadline
                {
                    let _ = command.respond.send(Err(SdkError::Timeout(
                        "z-wave command expired before it could be sent".to_string(),
                    )));
                    continue;
                }

                if live.pending.len() >= deps.cfg.max_pending_requests {
                    let _ = command.respond.send(Err(SdkError::handler(
                        "too_many_pending_requests",
                        "z-wave pending command map is full",
                    )));
                    continue;
                }

                let message_id = alloc_id(&mut next_id);
                let (frame, transition) = match command.outbound {
                    Outbound::SetValue { node_id, value_id, value } => (
                        ClientCommand::set_value(message_id, node_id, value_id, value),
                        None,
                    ),
                    // An action that does not fit the current phase never reaches the wire.
                    Outbound::Controller(action) => match live.session.plan(action) {
                        Ok(transition) => (
                            transition
                                .command()
                                .to_client_command(message_id, live.legacy_routes),
                            Some(transition),
                        ),
                        Err(err) => {
                            tracing::info!(
                                code = err.code(),
                                phase = live.session.state().phase(),
                                "Refused a Z-Wave network request"
                            );
                            let _ = command
                                .respond
                                .send(Err(SdkError::handler(err.code(), err.to_string())));
                            continue;
                        }
                    },
                };
                let text = match serde_json::to_string(&frame) {
                    Ok(text) => text,
                    Err(err) => {
                        let _ = command.respond.send(Err(SdkError::Json(err)));
                        continue;
                    }
                };
                drop(frame);
                if let Err(err) = conn.send_text(text).await {
                    let _ = command
                        .respond
                        .send(Err(SdkError::Disconnected(format!("send failed: {err}"))));
                    break format!("send failed: {err}");
                }
                let kind = match transition {
                    None => PendingKind::SetValue,
                    Some(transition) => {
                        let (undo, sent) = live.session.commit(transition);
                        publish_status(deps.controller, &live.session);
                        PendingKind::Controller(PendingController {
                            carried_pin: matches!(
                                sent,
                                ControllerCommand::ValidateDskAndEnterPin(_)
                            ),
                            legacy_form: sent.has_legacy_form().then_some(sent),
                            undo,
                            legacy: live.legacy_routes,
                        })
                    }
                };
                live.pending.insert(
                    message_id,
                    PendingCommand {
                        respond: command.respond,
                        deadline: command.deadline,
                        kind,
                    },
                );
            }
            incoming = conn.recv_text() => {
                match incoming {
                    Ok(Some(text)) => {
                        let Some(resend) = handle_frame(deps, &mut live, &text) else {
                            continue;
                        };
                        // An older server did not know the route-rebuild name: say it again
                        // the old way, and keep using the old names on this connection.
                        live.legacy_routes = true;
                        let message_id = alloc_id(&mut next_id);
                        let Some(command) = resend.controller.legacy_form.as_ref() else {
                            continue;
                        };
                        let frame = command.to_client_command(message_id, true);
                        let text = match serde_json::to_string(&frame) {
                            Ok(text) => text,
                            Err(err) => {
                                let _ = resend.respond.send(Err(SdkError::Json(err)));
                                continue;
                            }
                        };
                        if let Err(err) = conn.send_text(text).await {
                            let _ = resend
                                .respond
                                .send(Err(SdkError::Disconnected(format!("send failed: {err}"))));
                            break format!("send failed: {err}");
                        }
                        live.pending.insert(
                            message_id,
                            PendingCommand {
                                respond: resend.respond,
                                deadline: resend.deadline,
                                kind: PendingKind::Controller(PendingController {
                                    legacy: true,
                                    ..resend.controller
                                }),
                            },
                        );
                    }
                    Ok(None) => break "remote closed the websocket".to_string(),
                    Err(err) => break err.to_string(),
                }
            }
        }
    };

    // Clear the flag *before* draining and closing, so no Request can enqueue against a
    // half-dead connection.
    connected.store(false, Ordering::SeqCst);
    fail_pending(&mut live.pending, &reason);
    drain_commands(command_rx, &reason);
    let _ = conn.close().await;
    // Whatever was in progress belonged to the connection that just ended.
    live.session.reset();
    publish_status(deps.controller, &live.session);
    SessionOutcome {
        synced: true,
        shutdown: false,
        reason,
    }
}
/// Runs `version -> initialize -> start_listening` and projects the snapshot.
///
/// Returns the next free command identifier, the negotiated schema version and what the
/// snapshot says the controller is doing. A
/// structurally unusable snapshot is an error: the session must not be reported as synced
/// when nothing could be projected.
async fn perform_handshake(
    conn: &mut dyn WsConnection,
    rt: &AdapterRuntime,
    topology: &RwLock<Topology>,
    cfg: &ZwaveConfig,
) -> SdkResult<(u64, u32, ControllerSnapshot)> {
    let version = read_version(conn, cfg.connect_timeout.max(Duration::from_secs(1))).await?;
    let schema_version =
        negotiate_schema_version(version.min_schema_version, version.max_schema_version)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
    tracing::info!(
        schema_version,
        summary = %version.summary(),
        "z-wave js server version negotiated"
    );

    let mut next_id = 1u64;

    let initialize_id = alloc_id(&mut next_id);
    send_command(
        conn,
        &ClientCommand::initialize(initialize_id, schema_version),
    )
    .await?;
    await_result(conn, initialize_id, cfg.request_timeout).await?;

    let listen_id = alloc_id(&mut next_id);
    send_command(conn, &ClientCommand::start_listening(listen_id)).await?;
    let result = await_result(
        conn,
        listen_id,
        cfg.request_timeout.max(Duration::from_secs(15)),
    )
    .await?;

    let state_value = result.get("state").cloned().unwrap_or(result);
    let controller = ControllerSnapshot::parse(state_value.get("controller"));
    let state = ZwaveState::from_json(state_value).map_err(|err| {
        SdkError::Protocol(format!("z-wave state snapshot could not be parsed: {err}"))
    })?;
    apply_state(rt, topology, &state, cfg);

    Ok((next_id, schema_version, controller))
}

async fn read_version(conn: &mut dyn WsConnection, timeout: Duration) -> SdkResult<VersionMessage> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SdkError::Timeout(
                "timed out waiting for the z-wave js version frame".to_string(),
            ));
        }
        let received = tokio::time::timeout(remaining, conn.recv_text())
            .await
            .map_err(|_| {
                SdkError::Timeout("timed out waiting for the z-wave js version frame".to_string())
            })?;
        let text = received?.ok_or_else(|| {
            SdkError::Disconnected("connection closed before the version frame".to_string())
        })?;
        match parse_server_message(&text) {
            Some(ServerMessage::Version(version)) => return Ok(version),
            Some(ServerMessage::Unsupported) => {
                return Err(SdkError::Protocol(
                    "server sent an unsupported frame before the version handshake".to_string(),
                ));
            }
            Some(_) => continue,
            None => tracing::debug!("ignoring malformed frame during the z-wave version handshake"),
        }
    }
}

async fn send_command(conn: &mut dyn WsConnection, command: &ClientCommand) -> SdkResult<()> {
    let text = serde_json::to_string(command)?;
    conn.send_text(text).await
}

/// Waits for the `result` frame correlated with `expected_id`.
async fn await_result(
    conn: &mut dyn WsConnection,
    expected_id: u64,
    timeout: Duration,
) -> SdkResult<Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SdkError::Timeout(format!(
                "timed out waiting for the result of command {expected_id}"
            )));
        }
        let received = tokio::time::timeout(remaining, conn.recv_text())
            .await
            .map_err(|_| {
                SdkError::Timeout(format!(
                    "timed out waiting for the result of command {expected_id}"
                ))
            })?;
        let text = received?.ok_or_else(|| {
            SdkError::Disconnected("connection closed while awaiting a result".to_string())
        })?;

        match parse_server_message(&text) {
            Some(ServerMessage::Result(result)) if result.message_id == expected_id => {
                if !result.success {
                    return Err(SdkError::Protocol(format!(
                        "z-wave js server rejected the command (error code '{}'): {}",
                        result.error_code.as_deref().unwrap_or("unknown"),
                        result.message.as_deref().unwrap_or("no detail provided")
                    )));
                }
                return Ok(result.result.unwrap_or(Value::Null));
            }
            Some(ServerMessage::Result(_)) => continue,
            Some(ServerMessage::Version(_)) => continue,
            Some(ServerMessage::Event(event)) => {
                // Pre-sync pushes are superseded by the `start_listening` snapshot.
                tracing::debug!(event = %event.event.event, "dropping pre-sync z-wave event");
            }
            Some(ServerMessage::Unsupported) => continue,
            None => tracing::debug!("ignoring malformed frame while awaiting a result"),
        }
    }
}

/// Rejects a `node.set_value` result payload that explicitly reports failure.
///
/// A `success: true` frame only means the server *understood* the command; the device answer
/// is in `result`. Treating `{ "status": 254 }` (Fail) or `false` as success would publish a
/// state the hardware never reached.
fn validate_set_value_result(outcome: Value) -> SdkResult<Value> {
    let failure = match &outcome {
        Value::Bool(false) => Some("the server reported the write as unsuccessful".to_string()),
        Value::Object(map) => {
            let status = map.get("status");
            let failed = match status {
                Some(Value::Bool(false)) => true,
                Some(Value::Number(number)) => number
                    .as_u64()
                    .is_some_and(|status| status == 0 || status == u64::from(DOOR_LOCK_JAMMED)),
                Some(Value::String(text)) => matches!(
                    text.trim().to_ascii_lowercase().as_str(),
                    "fail" | "failed" | "failure" | "no_device_support"
                ),
                _ => false,
            };
            if failed {
                Some(match status {
                    Some(Value::String(text)) => format!("the device reported status '{text}'"),
                    Some(other) => format!("the device reported status {other}"),
                    None => "the server reported the write as unsuccessful".to_string(),
                })
            } else if map.get("success") == Some(&Value::Bool(false)) {
                Some("the server reported the write as unsuccessful".to_string())
            } else {
                None
            }
        }
        _ => None,
    };

    match failure {
        Some(detail) => Err(SdkError::handler(
            "set_value_failed",
            format!("z-wave node.set_value failed: {detail}"),
        )),
        None => Ok(outcome),
    }
}

/// Dispatches one inbound frame: correlates results, follows controller events, projects
/// node events. Returns a route-rebuild command to send again under its older name.
fn handle_frame(deps: &Deps<'_>, live: &mut Live, text: &str) -> Option<Resend> {
    let Some(message) = parse_server_message(text) else {
        tracing::debug!("ignoring malformed z-wave frame");
        return None;
    };

    match message {
        ServerMessage::Result(result) => {
            let Some(command) = live.pending.remove(&result.message_id) else {
                tracing::debug!(
                    message_id = result.message_id,
                    "unmatched z-wave result frame"
                );
                return None;
            };
            match command.kind {
                PendingKind::SetValue => {
                    // The result payload of a `node.set_value` is the device-level
                    // acknowledgement and must be validated.
                    let outcome = if result.success {
                        validate_set_value_result(result.result.unwrap_or(Value::Null))
                    } else {
                        Err(SdkError::Protocol(format!(
                            "z-wave js server rejected the command (error code '{}'): {}",
                            result.error_code.as_deref().unwrap_or("unknown"),
                            result.message.as_deref().unwrap_or("no detail provided")
                        )))
                    };
                    let _ = command.respond.send(outcome);
                    None
                }
                PendingKind::Controller(pending) => finish_controller_command(
                    deps,
                    live,
                    result,
                    command.respond,
                    command.deadline,
                    pending,
                ),
            }
        }
        ServerMessage::Event(event) => {
            handle_event(deps, live, &event.event);
            None
        }
        ServerMessage::Version(_) | ServerMessage::Unsupported => None,
    }
}

/// Answers a controller Request from the server's `result`.
///
/// Accepted: the Request gets the current status. Refused: the session goes back to where
/// it was (unless an event moved it since) and the Request gets the server's reason. A
/// route-rebuild command an older server does not know is handed back to be sent again
/// under its older name.
fn finish_controller_command(
    deps: &Deps<'_>,
    live: &mut Live,
    result: ResultMessage,
    respond: oneshot::Sender<SdkResult<Value>>,
    deadline: tokio::time::Instant,
    pending: PendingController,
) -> Option<Resend> {
    if !result.success
        && !pending.legacy
        && pending.legacy_form.is_some()
        && result.error_code.as_deref() == Some(UNKNOWN_COMMAND_ERROR_CODE)
    {
        tracing::info!("The Z-Wave server is older; rebuilding routes with its older command");
        return Some(Resend {
            respond,
            deadline,
            controller: pending,
        });
    }

    if result.success && !controller_result_refused(result.result.as_ref()) {
        let status = serde_json::to_value(live.session.status()).map_err(SdkError::Json);
        let _ = respond.send(status);
        return None;
    }

    let detail = if result.success {
        "the controller refused".to_string()
    } else if pending.carried_pin {
        format!(
            "error code '{}'",
            result.error_code.as_deref().unwrap_or("unknown")
        )
    } else {
        format!(
            "error code '{}': {}",
            result.error_code.as_deref().unwrap_or("unknown"),
            result.message.as_deref().unwrap_or("no detail provided")
        )
    };
    if live.session.rollback(pending.undo) {
        publish_status(deps.controller, &live.session);
    }
    tracing::warn!(
        phase = live.session.state().phase(),
        detail = %detail,
        "The Z-Wave server refused a network request"
    );
    let _ = respond.send(Err(SdkError::handler(
        "controller_command_failed",
        format!("the Z-Wave server refused the request ({detail})"),
    )));
    None
}

/// Routes one server event: controller events drive the session and mount or retire
/// devices; everything else is projected as node values.
fn handle_event(deps: &Deps<'_>, live: &mut Live, event: &ZwaveEvent) {
    let parsed = match ControllerEvent::parse(event) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            handle_server_event(deps.rt, deps.topology, event);
            return;
        }
        Err(err) => {
            // The session stays where it was; a person can still stop the operation.
            tracing::debug!(
                event = %event.event,
                error = %err,
                "ignoring a malformed z-wave controller event"
            );
            return;
        }
    };

    if live.session.on_event(&parsed) {
        publish_status(deps.controller, &live.session);
    }
    match parsed {
        ControllerEvent::NodeAdded { node, low_security } => {
            if low_security {
                tracing::warn!(
                    node_id = node.node_id,
                    "A Z-Wave device joined with less security than it supports"
                );
            }
            tracing::info!(node_id = node.node_id, "A Z-Wave device was added");
            mount_live_node(deps, &node);
        }
        ControllerEvent::NodeReady { node } => mount_live_node(deps, &node),
        ControllerEvent::NodeRemoved { node_id } => {
            handle_node_removed(deps.rt, deps.topology, node_id);
        }
        _ => {}
    }
}

/// Mounts (or refreshes) a node the server reported while connected, through the same
/// projection, Critical rules and caps as a snapshot.
fn mount_live_node(deps: &Deps<'_>, node: &ZwaveNode) {
    if node.is_controller() {
        return;
    }
    let known: BTreeSet<u16> = deps
        .topology
        .read()
        .things
        .keys()
        .map(|(node_id, _)| *node_id)
        .collect();
    if !known.contains(&node.node_id) && known.len() >= deps.cfg.max_nodes {
        tracing::warn!(
            node_id = node.node_id,
            limit = deps.cfg.max_nodes,
            "The Z-Wave network has more devices than the hub takes; not adding this one"
        );
        return;
    }
    apply_node(deps.rt, deps.topology, node, deps.cfg);
}

/// Publishes the controller session as `zwave.controller_status@1`. The status never holds
/// a PIN or a key.
fn publish_status(controller: Option<&ThingHandle>, session: &InclusionSession) {
    let Some(handle) = controller else {
        return;
    };
    match serde_json::to_value(session.status()) {
        Ok(payload) => {
            if let Err(err) = handle.emit(zwave_controller_status(), payload) {
                tracing::debug!(error = %err, "z-wave controller status was not emitted");
            }
        }
        Err(err) => tracing::debug!(error = %err, "z-wave controller status did not serialize"),
    }
}
/// Drops every Thing of `node_id` and retires each identity.
///
/// `replace_hardware` mints a brand-new `ThingId` at the same path, so grants pinned to the
/// removed node's identity can never silently apply to a future node that reuses the id.
fn handle_node_removed(rt: &AdapterRuntime, topology: &RwLock<Topology>, node_id: u16) {
    let removed: Vec<MountedThing> = {
        let mut guard = topology.write();
        let keys: Vec<ThingKey> = guard
            .things
            .keys()
            .filter(|(id, _)| *id == node_id)
            .copied()
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(mounted) = guard.things.remove(&key) {
                let path = mounted.handle.path().as_str().to_string();
                if guard.path_index.get(&path) == Some(&key) {
                    guard.path_index.remove(&path);
                }
                removed.push(mounted);
            }
        }
        removed
    };

    for mounted in removed {
        let path = mounted.handle.path().as_str().to_string();
        match mounted.handle.replace_hardware() {
            Ok(retired) => {
                tracing::info!(
                    node_id,
                    endpoint = mounted.endpoint,
                    path = %path,
                    retired_thing_id = %mounted.handle.id(),
                    replacement_thing_id = %retired.id(),
                    "A Z-Wave device was removed; the hub forgets it"
                );
                // Keep the runtime's cached handle pointing at the current identity so a
                // node that is added back can never bind to the retired one.
                if let Err(err) = rt.mount_thing(path.as_str(), Vec::new(), Vec::new()) {
                    tracing::debug!(path = %path, error = %err, "could not refresh the retired handle");
                }
            }
            Err(err) => tracing::warn!(
                node_id,
                endpoint = mounted.endpoint,
                path = %path,
                error = %err,
                "Could not forget a removed Z-Wave device"
            ),
        }
    }
}

/// Projects one live node event into Totem Facts.
fn handle_server_event(rt: &AdapterRuntime, topology: &RwLock<Topology>, event: &ZwaveEvent) {
    let kind = event.kind();

    if kind == ZwaveEventKind::NodeRemoved {
        if let Some(node_id) = event.node_id_or_args() {
            handle_node_removed(rt, topology, node_id);
        }
        return;
    }

    if !event.is_node_source() {
        return;
    }
    let Some(node_id) = event.node_id else {
        return;
    };

    if matches!(kind, ZwaveEventKind::Alive | ZwaveEventKind::Dead) {
        tracing::debug!(node_id, ?kind, "z-wave node reachability changed");
        return;
    }
    if !matches!(
        kind,
        ZwaveEventKind::ValueUpdated | ZwaveEventKind::ValueAdded | ZwaveEventKind::Notification
    ) {
        return;
    }

    let Some(args) = event.parse_args() else {
        tracing::debug!(node_id, "ignoring z-wave event with malformed args");
        return;
    };
    let key = (node_id, args.endpoint_or_root());

    if kind == ZwaveEventKind::Notification {
        let (handle, facts) = {
            let mut guard = topology.write();
            let Some(mounted) = guard.things.get_mut(&key) else {
                return;
            };
            let mut facts = Vec::new();
            append_notification_facts(mounted, &args, &mut facts);
            (mounted.handle.clone(), facts)
        };
        emit_facts(topology, &handle, facts);
        return;
    }

    let Some(command_class) = args.command_class else {
        return;
    };
    let value = ZwaveValue {
        command_class: Some(command_class),
        endpoint: Some(key.1),
        property: args.property.clone(),
        property_key: args.property_key.clone(),
        value: args.new_value.clone(),
        metadata: args.metadata.clone(),
    };

    let (handle, facts) = {
        let mut guard = topology.write();
        let Some(mounted) = guard.things.get_mut(&key) else {
            return;
        };
        let mut facts = Vec::new();
        if value.value.is_some() {
            append_value_facts(mounted, &value, &mut facts);
        }
        (mounted.handle.clone(), facts)
    };
    emit_facts(topology, &handle, facts);
}

/// Mounts or refreshes every Thing described by a `start_listening` snapshot.
fn apply_state(
    rt: &AdapterRuntime,
    topology: &RwLock<Topology>,
    state: &ZwaveState,
    cfg: &ZwaveConfig,
) {
    let mut projected_nodes = 0usize;
    for node in &state.nodes {
        if node.is_controller() {
            continue;
        }
        if projected_nodes >= cfg.max_nodes {
            tracing::warn!(
                limit = cfg.max_nodes,
                "z-wave snapshot exceeds max_nodes; ignoring the rest"
            );
            break;
        }
        projected_nodes += 1;
        apply_node(rt, topology, node, cfg);
    }
}

/// Mounts or refreshes the Things of one node.
fn apply_node(
    rt: &AdapterRuntime,
    topology: &RwLock<Topology>,
    node: &ZwaveNode,
    cfg: &ZwaveConfig,
) {
    let context = NodeContext::from_node(node);
    let fingerprint = node.hardware_fingerprint();

    let mut endpoints: BTreeMap<u16, Vec<&ZwaveValue>> = BTreeMap::new();
    for value in node.values.iter().take(cfg.max_values_per_node) {
        endpoints
            .entry(value.endpoint_or_root())
            .or_default()
            .push(value);
    }

    for (projected_endpoints, (endpoint, values)) in endpoints.into_iter().enumerate() {
        if projected_endpoints >= cfg.max_endpoints_per_node {
            tracing::warn!(
                node_id = node.node_id,
                limit = cfg.max_endpoints_per_node,
                "z-wave node exceeds max_endpoints_per_node; ignoring the rest"
            );
            break;
        }

        let command_classes: BTreeSet<u16> = values
            .iter()
            .filter_map(|value| value.command_class)
            .collect();
        let Some(projection) = project_endpoint(&command_classes, &context) else {
            continue;
        };
        let key: ThingKey = (node.node_id, endpoint);
        let path = cfg.node_path(node.node_id, endpoint);

        let existing = topology.read().get(&key).cloned();
        let handle = match existing {
            Some(previous) => {
                let fingerprint_changed = previous.fingerprint.conflicts_with(&fingerprint);
                // A Critical Thing on *unchanged* hardware is never downgraded and never
                // widened: if a partial snapshot lost its critical Command Class or would add
                // a Standard actuation schema, the previous projection stays in force.
                // (Different hardware is a genuine replacement and rotates the identity.)
                let keeps_critical = previous.is_critical
                    && projection.is_critical
                    && previous
                        .accepted_schemas
                        .iter()
                        .all(|schema| projection.accepted.contains(schema));
                if previous.is_critical && !fingerprint_changed && !keeps_critical {
                    tracing::warn!(
                        path = %path,
                        node_id = node.node_id,
                        endpoint,
                        "Refused to lower or widen a protected Z-Wave device's protection from the Z-Wave server's list"
                    );
                    continue;
                }

                if fingerprint_changed || previous.would_gain(&projection.accepted) {
                    // New hardware (or new capabilities on unknown hardware): retire the old
                    // identity so grants pinned to it can never reach this device.
                    match previous.handle.replace_hardware() {
                        Ok(replacement) => {
                            tracing::info!(
                                path = %path,
                                retired_thing_id = %previous.handle.id(),
                                replacement_thing_id = %replacement.id(),
                                "z-wave hardware identity replaced"
                            );
                            replacement
                        }
                        Err(err) => {
                            tracing::warn!(
                                path = %path,
                                error = %err,
                                "Could not set up a Z-Wave device again; keeping the old one"
                            );
                            continue;
                        }
                    }
                } else {
                    previous.handle.clone()
                }
            }
            None => {
                if topology.read().things.len() >= cfg.max_things {
                    tracing::warn!(
                        limit = cfg.max_things,
                        "The Z-Wave network has more devices than the hub takes; not adding '{path}'"
                    );
                    continue;
                }
                // `mount_thing` is idempotent: for an already-mounted path it resolves the
                // current identity, so a re-added node can never bind a retired ThingId.
                match rt.mount_thing(
                    &path,
                    projection.emitted.clone(),
                    projection.accepted.iter().cloned().collect::<Vec<_>>(),
                ) {
                    Ok(handle) => handle,
                    Err(err) => {
                        tracing::warn!(path = %path, error = %err, "Could not add a Z-Wave device to the hub");
                        continue;
                    }
                }
            }
        };

        let mut mounted = MountedThing {
            node_id: node.node_id,
            endpoint,
            handle: handle.clone(),
            fingerprint: fingerprint.clone(),
            schemas_emitted: projection.emitted,
            accepted_schemas: projection.accepted,
            is_critical: projection.is_critical,
            switch_command_class: projection.switch_command_class,
            climate: ThermostatState::default(),
            setpoint_property_key: None,
            setpoint_unit_fahrenheit: false,
        };
        for value in &values {
            mounted.absorb_metadata(value);
        }

        let mut facts: Vec<(SchemaName, Value)> = Vec::new();
        for value in &values {
            append_value_facts(&mut mounted, value, &mut facts);
        }

        {
            let mut guard = topology.write();
            guard.path_index.insert(path, key);
            guard.things.insert(key, mounted);
        }
        emit_facts(topology, &handle, dedupe_facts(facts));
    }
}

/// Keeps the last payload per Schema so a snapshot publishes one coherent Fact per Schema
/// (for example a single merged `thermostat@1` carrying both mode and setpoint).
fn dedupe_facts(facts: Vec<(SchemaName, Value)>) -> Vec<(SchemaName, Value)> {
    let mut deduped: Vec<(SchemaName, Value)> = Vec::new();
    for (schema, payload) in facts {
        match deduped.iter_mut().find(|(existing, _)| existing == &schema) {
            Some((_, slot)) => *slot = payload,
            None => deduped.push((schema, payload)),
        }
    }
    deduped
}

/// Emits Facts, tolerating Grant denials (for example a `SafetyClass::Critical` lock whose
/// `Emit` grant must be pinned to the Thing before any state is published).
/// Publishes what the node reported, through the ordered path.
fn emit_facts(topology: &RwLock<Topology>, handle: &ThingHandle, facts: Vec<(SchemaName, Value)>) {
    let words = Arc::clone(&topology.read().words);
    let path = handle.path().as_str().to_string();
    for (schema, payload) in facts {
        let (result, heard) = words.device_said(&path, schema.as_str(), &payload, || {
            handle.emit(schema.clone(), payload.clone())
        });
        if let Err(err) = result {
            tracing::debug!(
                schema = %schema,
                error = %err,
                "z-wave Fact was not emitted (a Grant may require explicit approval)"
            );
        }
        if let Heard::Corrected { requested } = heard {
            tracing::warn!(
                path = %path,
                schema = %schema,
                requested = %requested,
                reported = %payload,
                "the node did not do what was asked; publishing what it reports"
            );
        }
    }
}

/// What a write expects a node to report for one schema.
struct Expected {
    schema: SchemaName,
    /// Published when the node says nothing.
    publish: Value,
    /// What the node's report must agree with.
    wanted: Value,
}

impl Expected {
    /// A state the node should report exactly as it is published.
    fn exactly<T: serde::Serialize>(schema: SchemaName, value: &T) -> SdkResult<Self> {
        let value = serde_json::to_value(value)?;
        Ok(Self {
            schema,
            publish: value.clone(),
            wanted: value,
        })
    }
}

/// Writes one or more values to a node and answers with what the node did, publishing through
/// the ordered path; see the module documentation.
///
/// `writes` performs the `node.set_value` frames. `expected` is what the node should then
/// report, primary first; `publish_optimistic` runs once the requested values were published
/// because the node said nothing.
async fn command_node<F>(
    req: &RequestContext,
    topology: &RwLock<Topology>,
    handle: &ThingHandle,
    window: Duration,
    writes: F,
    expected: Vec<Expected>,
    publish_optimistic: impl FnOnce(),
) -> SdkResult<()>
where
    F: std::future::Future<Output = SdkResult<()>>,
{
    let words = Arc::clone(&topology.read().words);
    let path = handle.path().as_str().to_string();
    // Already in the asked-for state: the node reports nothing for a write that changes
    // nothing, so there is no word to wait for.
    let unchanged = expected.iter().all(|expected| {
        words
            .last_said(&path, expected.schema.as_str())
            .is_some_and(|said| agrees(&said, &expected.wanted))
    });
    let command = words.command_started(&path);
    writes.await?;

    if !unchanged {
        if let Some(Expected { schema, wanted, .. }) = expected.first() {
            match words
                .device_word_after(&path, schema.as_str(), command, window, |said| {
                    agrees(said, wanted)
                })
                .await
            {
                Answer::Said(said) if agrees(&said, wanted) => return Ok(()),
                Answer::Said(said) => {
                    return Err(SdkError::handler(
                        "device_refused",
                        format!(
                            "The device did not do that. It reports {}.",
                            describe(&said)
                        ),
                    ))
                }
                // A newer command to this Thing went out and the node has answered it.
                Answer::Superseded => return Ok(()),
                Answer::Silent => {}
            }
        }
    }

    let mut published = false;
    for Expected {
        schema, publish, ..
    } in expected
    {
        let sent = words.confirm_optimistic(&path, schema.as_str(), command, &publish, || {
            let _ = req.emit_fact_caused_by(schema.clone(), publish.clone());
        });
        published |= sent.is_some();
    }
    if published {
        publish_optimistic();
    }
    Ok(())
}

fn push_fact_typed<T: serde::Serialize>(
    mounted: &MountedThing,
    facts: &mut Vec<(SchemaName, Value)>,
    schema: SchemaName,
    payload: &T,
) {
    if !mounted.emits(&schema) {
        return;
    }
    match serde_json::to_value(payload) {
        Ok(value) => facts.push((schema, value)),
        Err(err) => {
            tracing::debug!(%schema, error = %err, "z-wave Fact payload could not be serialized")
        }
    }
}

fn push_fact(
    mounted: &MountedThing,
    facts: &mut Vec<(SchemaName, Value)>,
    schema: SchemaName,
    payload: Value,
) {
    if mounted.emits(&schema) {
        facts.push((schema, payload));
    }
}

fn push_thermostat(mounted: &MountedThing, facts: &mut Vec<(SchemaName, Value)>) {
    push_fact_typed(mounted, facts, schemas::thermostat(), &mounted.climate);
}

/// Projects one value into zero or more normalized Totem payloads.
fn append_value_facts(
    mounted: &mut MountedThing,
    value: &ZwaveValue,
    facts: &mut Vec<(SchemaName, Value)>,
) {
    let Some(command_class) = value.command_class else {
        return;
    };
    let property = value.property_text().unwrap_or_default();

    match command_class {
        CC_BINARY_SWITCH => {
            // Only the measured `currentValue` is a state Fact: `targetValue` is the last
            // *requested* level and must never masquerade as observed state.
            if is_current_value(&property) {
                if let Some(on) = value.as_bool() {
                    push_fact(mounted, facts, schemas::switch(), json!({ "on": on }));
                }
            }
        }
        CC_MULTILEVEL_SWITCH => {
            if is_current_value(&property) {
                if let Some(level) = value.as_f64().and_then(normalized_switch_level) {
                    push_fact(
                        mounted,
                        facts,
                        schemas::brightness(),
                        json!({ "level": level }),
                    );
                    push_fact(
                        mounted,
                        facts,
                        schemas::switch(),
                        json!({ "on": level > 0.0 }),
                    );
                }
            }
        }
        CC_BARRIER_OPERATOR | CC_WINDOW_COVERING => {
            if is_current_value(&property) || property == "position" {
                if let Some(position) = value.as_f64().and_then(normalized_cover_position) {
                    push_fact(
                        mounted,
                        facts,
                        schemas::cover(),
                        json!({ "position": position }),
                    );
                }
            }
        }
        CC_DOOR_LOCK => {
            if property == "currentMode" || property == "currentValue" {
                let Some(current_mode) = value.as_i64() else {
                    return;
                };
                let state = if current_mode == i64::from(DOOR_LOCK_SECURED) {
                    LockState::confirmed(true)
                } else if current_mode == i64::from(DOOR_LOCK_UNSECURED) {
                    LockState::confirmed(false)
                } else if current_mode == i64::from(DOOR_LOCK_JAMMED) {
                    // A jammed bolt is not locked. Reporting `false` clears any stale
                    // retained `locked: true` Fact instead of leaving it standing.
                    LockState {
                        locked: false,
                        state: Some("jammed".to_string()),
                    }
                } else if (1..i64::from(DOOR_LOCK_JAMMED)).contains(&current_mode) {
                    LockState {
                        locked: false,
                        state: Some("unknown".to_string()),
                    }
                } else {
                    return;
                };
                push_fact_typed(mounted, facts, lock(), &state);
            }
        }
        CC_THERMOSTAT_MODE => {
            if property == "mode" || property == "targetMode" {
                if let Some(mode) = value.as_str().and_then(thermostat_mode_canonical) {
                    mounted.climate.mode = Some(mode.to_string());
                    push_thermostat(mounted, facts);
                }
            }
        }
        CC_THERMOSTAT_SETPOINT => {
            if property == "setpoint" || property == "targetValue" {
                if let Some(celsius) = value
                    .as_f64()
                    .and_then(|raw| normalize_temperature(raw, value.unit()))
                {
                    mounted.climate.target_celsius = Some(celsius);
                    push_thermostat(mounted, facts);
                }
            }
        }
        CC_MULTILEVEL_SENSOR => append_sensor_facts(mounted, value, &property, facts),
        CC_NOTIFICATION => append_motion_facts(mounted, value, &property, facts),
        _ => {}
    }
}

/// Projects the Z-Wave `Notification` value `Motion sensor status` onto `occupancy@1`.
///
/// The Binary Sensor status payload uses `0` for idle and `8` for motion detected; any
/// other code (tamper, fault) is left to the notification Event path.
fn append_motion_facts(
    mounted: &MountedThing,
    value: &ZwaveValue,
    property: &str,
    facts: &mut Vec<(SchemaName, Value)>,
) {
    if !property.eq_ignore_ascii_case("motion sensor status") {
        return;
    }
    match value.as_i64() {
        Some(8) => push_fact(
            mounted,
            facts,
            schemas::occupancy(),
            json!({ "occupied": true }),
        ),
        Some(0) => push_fact(
            mounted,
            facts,
            schemas::occupancy(),
            json!({ "occupied": false }),
        ),
        _ => {}
    }
}

fn append_sensor_facts(
    mounted: &MountedThing,
    value: &ZwaveValue,
    property: &str,
    facts: &mut Vec<(SchemaName, Value)>,
) {
    let Some(raw) = value.as_f64() else {
        return;
    };
    let unit = value.unit().map(str::to_string);
    let normalized = property.to_ascii_lowercase();

    if normalized.contains("temperature") {
        if let Some(celsius) = normalize_temperature(raw, value.unit()) {
            let reading = TemperatureReading {
                celsius,
                raw_value: Some(raw),
                unit,
            };
            push_fact_typed(mounted, facts, schemas::temperature(), &reading);
        }
        return;
    }
    if normalized.contains("humidity") {
        if let Some(percent) = normalize_humidity(raw) {
            let reading = HumidityReading { percent };
            push_fact_typed(mounted, facts, schemas::humidity(), &reading);
        }
        return;
    }
    let reading = ZwaveSensorReading {
        value: raw,
        unit,
        property: property.to_string(),
        command_class: value.command_class.unwrap_or(CC_MULTILEVEL_SENSOR),
    };
    push_fact_typed(mounted, facts, zwave_sensor(), &reading);
}

/// Projects a Notification Command Class push.
fn append_notification_facts(
    mounted: &MountedThing,
    args: &NodeValueArgs,
    facts: &mut Vec<(SchemaName, Value)>,
) {
    let notification_type = args.notification_type_code();
    let event = args.event_code();
    let payload = ZwaveNotificationEvent {
        node_id: mounted.node_id,
        notification_type,
        event,
        label: args.label.clone(),
        event_label: args.event_label.clone(),
        parameters: args.parameters.clone(),
    };
    push_fact_typed(mounted, facts, zwave_notification(), &payload);

    if notification_is_motion(notification_type, event) {
        push_fact(
            mounted,
            facts,
            schemas::occupancy(),
            json!({ "occupied": true }),
        );
    }
}

/// `Notification Type 0x07 (Home Security)` events `0x06`/`0x07` mean motion detection.
fn notification_is_motion(notification_type: Option<u32>, event: Option<u32>) -> bool {
    matches!(notification_type, Some(0x07)) && matches!(event, Some(0x06) | Some(0x07))
}

fn is_current_value(property: &str) -> bool {
    property == "currentValue"
}

/// Maps a Z-Wave `Multilevel Switch` level (`0..=99`, `255` = last non-zero level) to the
/// normalized Totem `brightness@1` range `0.0..=1.0`.
fn normalized_switch_level(raw: f64) -> Option<f64> {
    if !raw.is_finite() || !(0.0..=255.0).contains(&raw) {
        return None;
    }
    if raw >= 254.0 {
        return Some(1.0);
    }
    Some((raw / 99.0).clamp(0.0, 1.0))
}

/// Maps a Z-Wave cover position (`0..=99`, `100` = fully open) to `0.0..=1.0`.
fn normalized_cover_position(raw: f64) -> Option<f64> {
    if !raw.is_finite() || !(0.0..=100.0).contains(&raw) {
        return None;
    }
    if raw >= 99.0 {
        return Some(1.0);
    }
    Some((raw / 99.0).clamp(0.0, 1.0))
}

/// Maps a canonical Z-Wave thermostat mode number (`0..=3`) to its wire name.
///
/// Z-Wave `Thermostat Mode` values: `0` off, `1` heat, `2` cool, `3` auto.
pub fn thermostat_mode_name(mode: u8) -> Option<&'static str> {
    match mode {
        0 => Some("off"),
        1 => Some("heat"),
        2 => Some("cool"),
        3 => Some("auto"),
        _ => None,
    }
}

/// Maps a thermostat mode name back to its canonical Z-Wave mode number.
pub fn thermostat_mode_number(mode: &str) -> Option<u8> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "off" => Some(0),
        "heat" => Some(1),
        "cool" => Some(2),
        "auto" => Some(3),
        _ => None,
    }
}

/// Returns the canonical wire spelling of `mode`, or `None` when it is not supported.
pub fn thermostat_mode_canonical(mode: &str) -> Option<&'static str> {
    thermostat_mode_number(mode).and_then(thermostat_mode_name)
}

/// Converts a temperature reading to Celsius, rejecting non-finite and non-physical values.
fn normalize_temperature(raw: f64, unit: Option<&str>) -> Option<f64> {
    if !raw.is_finite() {
        return None;
    }
    let celsius = match unit {
        Some(unit) if unit.contains('F') || unit.contains('f') => (raw - 32.0) * 5.0 / 9.0,
        _ => raw,
    };
    if !celsius.is_finite() || !(-273.15..=1000.0).contains(&celsius) {
        return None;
    }
    Some(celsius)
}

/// Clamps humidity into `0.0..=100.0`, rejecting non-finite values.
fn normalize_humidity(raw: f64) -> Option<f64> {
    if !raw.is_finite() {
        return None;
    }
    Some(raw.clamp(0.0, 100.0))
}

fn alloc_id(next_id: &mut u64) -> u64 {
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    id
}

fn next_backoff(current: Duration, max: Duration) -> Duration {
    current
        .saturating_mul(2)
        .min(max.max(Duration::from_millis(1)))
}

async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        () = tokio::time::sleep(delay) => false,
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}

async fn sleep_until_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

fn sweep_expired(pending: &mut HashMap<u64, PendingCommand>) {
    let now = tokio::time::Instant::now();
    let expired: Vec<u64> = pending
        .iter()
        .filter(|(_, command)| command.deadline <= now)
        .map(|(message_id, _)| *message_id)
        .collect();
    for message_id in expired {
        if let Some(command) = pending.remove(&message_id) {
            let _ = command.respond.send(Err(SdkError::Timeout(
                "z-wave command timed out waiting for a result".to_string(),
            )));
        }
    }
}

fn fail_pending(pending: &mut HashMap<u64, PendingCommand>, reason: &str) {
    for (_, command) in pending.drain() {
        let _ = command
            .respond
            .send(Err(SdkError::Disconnected(reason.to_string())));
    }
}

fn drain_commands(command_rx: &mut mpsc::Receiver<CommandRequest>, reason: &str) {
    while let Ok(command) = command_rx.try_recv() {
        let _ = command
            .respond
            .send(Err(SdkError::Disconnected(reason.to_string())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node_context(
        device_class: Option<&ZwaveDeviceClass>,
        node_has_door_lock: bool,
    ) -> NodeContext<'_> {
        NodeContext {
            device_class,
            node_has_door_lock,
        }
    }

    #[test]
    fn node_paths_are_deterministic_and_sanitized() {
        let cfg = ZwaveConfig::default();
        assert_eq!(cfg.node_path(4, 0), "/zwave/node/4");
        assert_eq!(cfg.node_path(4, 2), "/zwave/node/4/ep/2");
        assert_eq!(cfg.node_glob(), "/zwave/node/**");

        let rootless = ZwaveConfig::default().with_prefix("/");
        assert_eq!(rootless.node_path(9, 0), "/node/9");
        assert_eq!(rootless.node_glob(), "/node/**");
    }

    #[test]
    fn door_lock_endpoints_accept_only_lock() {
        let projection = project_endpoint(
            &BTreeSet::from([CC_DOOR_LOCK, CC_BINARY_SWITCH, CC_NOTIFICATION]),
            &node_context(None, true),
        )
        .expect("lock endpoint projects");
        assert_eq!(projection.accepted, BTreeSet::from([lock()]));
        assert!(projection.emitted.contains(&lock()));
        assert!(!projection.accepted.contains(&schemas::switch()));
        assert!(projection.is_critical);
        assert_eq!(
            projection.switch_command_class, None,
            "a Door Lock endpoint is never switchable"
        );
    }

    #[test]
    fn dimmer_endpoints_accept_both_switch_and_brightness() {
        let projection = project_endpoint(
            &BTreeSet::from([CC_MULTILEVEL_SWITCH]),
            &node_context(None, false),
        )
        .unwrap();
        assert!(projection.accepted.contains(&schemas::switch()));
        assert!(projection.accepted.contains(&schemas::brightness()));
        assert_eq!(
            projection.switch_command_class,
            Some(CC_MULTILEVEL_SWITCH),
            "dimmers must be switched through Command Class 38, not 37"
        );
    }

    #[test]
    fn motor_and_barrier_endpoints_are_cover_only() {
        let motor_class = ZwaveDeviceClass::from_value(&json!({
            "generic": { "key": 17, "label": "Switch Multilevel" },
            "specific": { "key": 6, "label": "Motor Control Class B" }
        }));

        for (command_classes, device_class) in [
            (BTreeSet::from([CC_MULTILEVEL_SWITCH]), Some(&motor_class)),
            (BTreeSet::from([CC_BARRIER_OPERATOR]), None),
            (BTreeSet::from([CC_WINDOW_COVERING]), None),
            (BTreeSet::from([CC_LEGACY_LOCK]), None),
        ] {
            let projection = project_endpoint(&command_classes, &node_context(device_class, false))
                .expect("barrier endpoints still project");
            assert!(projection.is_critical);
            assert_eq!(projection.emitted, vec![schemas::cover()]);
            assert!(
                projection.accepted.is_empty(),
                "a barrier endpoint accepts no actuation schema at all"
            );
            assert!(!projection.emitted.contains(&schemas::switch()));
            assert!(!projection.emitted.contains(&schemas::brightness()));
            assert_eq!(projection.switch_command_class, None);
        }
    }

    #[test]
    fn lock_nodes_never_expose_standard_actuatable_siblings() {
        // Endpoint 1 only carries Binary Switch, but the node also has a Door Lock elsewhere.
        let projection = project_endpoint(
            &BTreeSet::from([CC_BINARY_SWITCH]),
            &node_context(None, true),
        );
        assert!(
            projection.is_none(),
            "a switch sibling of a lock endpoint is not a Standard-actuatable Thing"
        );

        // A sibling that also reports a sensor keeps its read-only schemas.
        let sensor_sibling = project_endpoint(
            &BTreeSet::from([CC_BINARY_SWITCH, CC_MULTILEVEL_SENSOR]),
            &node_context(None, true),
        )
        .expect("read-only sibling schemas survive");
        assert!(!sensor_sibling.accepted.contains(&schemas::switch()));
        assert!(!sensor_sibling.emitted.contains(&schemas::switch()));
        assert!(sensor_sibling.emitted.contains(&schemas::temperature()));
        assert_eq!(sensor_sibling.switch_command_class, None);
    }

    #[test]
    fn unknown_endpoints_are_not_projected() {
        assert!(project_endpoint(&BTreeSet::from([1u16, 2u16]), &NodeContext::default()).is_none());
        assert!(project_endpoint(&BTreeSet::new(), &NodeContext::default()).is_none());
    }

    #[test]
    fn thermostat_modes_round_trip() {
        assert_eq!(thermostat_mode_name(0), Some("off"));
        assert_eq!(thermostat_mode_name(3), Some("auto"));
        assert_eq!(thermostat_mode_name(9), None);
        assert_eq!(thermostat_mode_number("HEAT"), Some(1));
        assert_eq!(thermostat_mode_number("dry"), None);
        assert_eq!(thermostat_mode_canonical(" Cool "), Some("cool"));
    }

    #[test]
    fn levels_and_temperatures_are_bounded() {
        assert_eq!(normalized_switch_level(0.0), Some(0.0));
        assert_eq!(normalized_switch_level(99.0), Some(1.0));
        assert_eq!(normalized_switch_level(255.0), Some(1.0));
        assert_eq!(normalized_switch_level(f64::NAN), None);
        assert_eq!(normalized_switch_level(1000.0), None);

        assert_eq!(normalized_cover_position(0.0), Some(0.0));
        assert_eq!(normalized_cover_position(99.0), Some(1.0));
        assert_eq!(normalized_cover_position(100.0), Some(1.0));
        assert_eq!(normalized_cover_position(101.0), None);

        let fahrenheit = normalize_temperature(71.6, Some("°F")).unwrap();
        assert!((fahrenheit - 22.0).abs() < 0.05);
        assert_eq!(normalize_temperature(f64::INFINITY, Some("°C")), None);
        assert_eq!(normalize_temperature(1.0e9, Some("°C")), None);
        assert_eq!(normalize_humidity(f64::NAN), None);
        assert_eq!(normalize_humidity(140.0), Some(100.0));
    }

    #[test]
    fn set_value_results_report_explicit_failures() {
        // A `success: true` frame with a failed device result is still a failure.
        for payload in [
            json!({ "status": 254 }),
            json!({ "status": 0 }),
            json!({ "status": "fail" }),
            json!({ "status": "NO_DEVICE_SUPPORT" }),
            json!({ "status": false }),
            json!({ "success": false }),
            json!(false),
        ] {
            let outcome = validate_set_value_result(payload.clone());
            assert!(
                matches!(outcome, Err(ref err) if err.error_code() == "set_value_failed"),
                "payload {payload} must be reported as a failed write, got {outcome:?}"
            );
        }

        for payload in [
            Value::Null,
            json!({ "status": 255 }),
            json!({ "status": "ok" }),
            json!(true),
        ] {
            assert!(
                validate_set_value_result(payload.clone()).is_ok(),
                "payload {payload} must be accepted"
            );
        }
    }

    #[test]
    fn backoff_grows_and_saturates() {
        let max = Duration::from_millis(500);
        assert_eq!(
            next_backoff(Duration::from_millis(100), max),
            Duration::from_millis(200)
        );
        assert_eq!(next_backoff(Duration::from_millis(400), max), max);
        assert_eq!(next_backoff(Duration::MAX, max), max);
    }

    #[test]
    fn config_debug_redacts_embedded_credentials() {
        let config =
            ZwaveConfig::default().with_server_url("ws://token:secret@127.0.0.1:3000/ws?token=abc");
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("secret"), "{rendered}");
        assert!(!rendered.contains("abc"), "{rendered}");
        assert!(rendered.contains("ws://127.0.0.1:3000/ws"), "{rendered}");
    }

    #[test]
    fn config_caps_have_documented_defaults_and_are_clamped() {
        let defaults = ZwaveConfig::default();
        assert_eq!(defaults.max_nodes, DEFAULT_MAX_NODES);
        assert_eq!(
            defaults.max_endpoints_per_node,
            DEFAULT_MAX_ENDPOINTS_PER_NODE
        );
        assert_eq!(defaults.max_values_per_node, DEFAULT_MAX_VALUES_PER_NODE);
        assert_eq!(defaults.max_things, DEFAULT_MAX_THINGS);
        assert_eq!(defaults.max_nodes, 512);
        assert_eq!(defaults.max_endpoints_per_node, 64);
        assert_eq!(defaults.max_values_per_node, 1024);
        assert_eq!(defaults.max_things, 4096);

        let clamped = ZwaveConfig::default()
            .with_max_nodes(0)
            .with_max_endpoints_per_node(0)
            .with_max_values_per_node(0)
            .with_max_things(0);
        assert_eq!(clamped.max_nodes, 1);
        assert_eq!(clamped.max_endpoints_per_node, 1);
        assert_eq!(clamped.max_values_per_node, 1);
        assert_eq!(clamped.max_things, 1);
    }
}
