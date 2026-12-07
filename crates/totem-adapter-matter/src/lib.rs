//! `totem-adapter-matter`: clean-room Matter Controller Sidecar WebSocket Adapter for Totem.
//!
//! Connects to a Matter Controller Sidecar (the JSON WebSocket API used
//! by `matterjs-server` and the Python Matter Server, default port `5580`) and projects
//! Matter nodes and clusters into native Totem Things, Paths, Schemas, Events, Routes and
//! Grants — strictly over `totem-adapter-sdk`'s public Adapter API.
//!
//! # Projection
//! - OnOff (`0x0006`) -> `switch@1`
//! - LevelControl (`0x0008`) -> `brightness@1`
//! - ColorControl (`0x0300`) -> `color_temp@1`
//! - DoorLock (`0x0101`) -> `lock@1` (**`SafetyClass::Critical` only**)
//! - Thermostat (`0x0201`) -> `thermostat@1`
//! - TemperatureMeasurement (`0x0402`) -> `temperature@1`
//! - OccupancySensing (`0x0406`) -> `occupancy@1`
//!
//! Endpoint Things live at `{prefix}/node/{node_id}/ep/{endpoint_id}`. The background
//! runner owns the WebSocket and the bounded pending-request map; Request handlers enqueue
//! commands and await correlated replies with per-request deadlines. On disconnect every
//! waiter fails with `SdkError::Disconnected`, then the Adapter reconnects with exponential
//! backoff and re-runs `server_info` -> `start_listening`.
//!
//! # Security
//! - [`TungsteniteTransport`] enforces [`totem_adapter_sdk::http::EgressPolicy`] on the
//!   host and every resolved IP before dialing the validated address directly.
//! - Cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`,
//!   `metadata.google.internal`) are always blocked unless the policy explicitly opts in.
//! - Frame size is capped by both `WebSocketConfig` and an explicit per-frame check.
//! - DoorLock endpoints accept only `lock@1`; Standard schemas are refused before any
//!   command is written, and lock actuation always carries a Matter timed interaction.
//! - A newly mounted DoorLock Thing is `SafetyClass::Critical`, so `totem-core` refuses
//!   its state Facts until an operator pins the owning Adapter's Emit/Receive grants.
//! - Node/endpoint/Thing/attribute counts are capped by [`MatterConfig`], and the
//!   attribute cache is a fixed allowlist of ten scalar projections.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod mock;
pub mod native;
pub mod protocol;
pub mod schemas;
pub mod transport;

pub use adapter::{
    build_matter_adapter, build_matter_adapter_with_transport, sanitize_path_segment,
    validate_matter_ws_url, MatterConfig, MatterDiagnostics, MatterLinkState,
    DOOR_LOCK_TIMED_REQUEST_TIMEOUT_MS, MAX_PENDING_REQUESTS, PENDING_SWEEP_INTERVAL,
    PROJECTED_ATTRIBUTES,
};
pub use mock::{CapturedCommand, CapturedWrite, MatterMockServer};
pub use protocol::{
    device_command_frame, extract_node_id, extract_nodes, extract_nodes_with_limit,
    is_allowed_device_command, is_supported_cluster, parse_attribute_update, parse_incoming,
    start_listening_frame, write_attribute_frame, AttributePath, DeviceCommandArgs, IncomingFrame,
    MatterNode, ServerInfoMessage, WriteAttributeArgs, ATTR_COLOR_TEMPERATURE_MIREDS,
    ATTR_CURRENT_LEVEL, ATTR_LOCAL_TEMPERATURE, ATTR_LOCK_STATE, ATTR_MEASURED_VALUE,
    ATTR_OCCUPANCY, ATTR_OCCUPIED_COOLING_SETPOINT, ATTR_OCCUPIED_HEATING_SETPOINT, ATTR_ON_OFF,
    ATTR_SYSTEM_MODE, CLUSTER_COLOR_CONTROL, CLUSTER_DOOR_LOCK, CLUSTER_LEVEL_CONTROL,
    CLUSTER_OCCUPANCY_SENSING, CLUSTER_ON_OFF, CLUSTER_TEMPERATURE_MEASUREMENT, CLUSTER_THERMOSTAT,
    DEFAULT_MAX_ATTRIBUTES_PER_NODE,
};
pub use schemas::{lock, lock_schema, matter_schemas, LockState};
pub use native::{
    FixedUnixClock, LocalPeerAddr, MatterClock, NativeMatterAdapter, NativeMatterConfig,
    NativeMatterError, NativeMatterHandle, OpenedWindow, SystemMatterClock, VaultFabricError,
    VaultFabricStore,
};
pub use transport::{
    parse_ws_endpoint, TungsteniteTransport, WsConnection, WsEndpoint, WsTransport,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MATTER_PORT, DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_SEND_TIMEOUT,
};
