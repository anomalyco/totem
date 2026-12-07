//! `totem-adapter-zwave`: a clean-room **Z-Wave JS Server** (WebSocket, default port 3000)
//! Adapter built strictly on [`totem_adapter_sdk`].
//!
//! The Adapter owns one connection to a Z-Wave JS Server, negotiates the protocol schema
//! version, projects the node/value snapshot into Totem Things, and keeps live pushes and
//! outbound `node.set_value` commands flowing across reconnects. It also manages the
//! network through the server: adding devices (with S2 security-class approval and the
//! device PIN), removing devices, and rebuilding routes, through one controller Thing at
//! `{prefix}/controller`.
//!
//! # Modules
//! - [`protocol`]: clean-room wire types for the Z-Wave JS Server JSON protocol, Command
//!   Class constants, device classes, hardware fingerprints, schema negotiation, and `Path`
//!   segment sanitization.
//! - [`controller`]: pure network-management codec and state machine: [`controller::DskPin`],
//!   [`controller::SecurityClass`], [`controller::InclusionStrategy`],
//!   [`controller::InclusionSessionState`] and the controller commands and events.
//! - [`schemas`]: `lock@1` ([`totem_adapter_sdk::totem_core::SafetyClass::Critical`]),
//!   `zwave.sensor@1`, `zwave.notification@1`, `zwave.controller@1` (Critical, ephemeral) and
//!   `zwave.controller_status@1`, on top of the standard SDK schemas.
//! - [`transport`]: pluggable [`transport::WsTransport`] with a real `tokio-tungstenite`
//!   implementation that enforces [`totem_adapter_sdk::http::EgressPolicy`] against every
//!   resolved address, caps inbound frames, and pins TLS to the `ring` crypto provider.
//! - [`adapter`]: [`adapter::ZwaveConfig`] and [`adapter::build_zwave_adapter`].
//! - [`mock`]: a deterministic in-process Z-Wave JS Server for end-to-end tests.
//!
//! # Physical safety
//!
//! Door Lock Things are mounted with **only** `lock@1`, which is declared
//! [`totem_adapter_sdk::totem_core::SafetyClass::Critical`]. Physical barrier, shutter,
//! garage/gate and legacy-lock endpoints are exposed as `cover@1` (also
//! `SafetyClass::Critical`) and accept no actuation schema at all; they are never ordinary
//! `switch@1` / `brightness@1` Things even when they also advertise a Multilevel Switch
//! Command Class. A node that carries a Door Lock never mounts a Standard-actuatable sibling
//! endpoint.
//!
//! `totem-core` downgrades newly mounted Critical Things on unpinned path-glob grants to
//! `Ask`, blocks tainted LLM callers via `deny_tainted_llm`, and the Adapter itself refuses
//! any schema a Thing does not list as accepted, so there is no `switch@1` bypass for a
//! physical bolt, gate or garage door.
//!
//! Hardware identity is tracked per Thing: a swapped device, a projected schema *gain*, or a
//! `node removed` event all retire the old `ThingId` with
//! [`totem_adapter_sdk::ThingHandle::replace_hardware`], so grants pinned to a previous
//! device can never silently transfer to whatever is mounted at that path next.
//!
//! # Network management
//!
//! `zwave.controller@1` is [`totem_adapter_sdk::totem_core::SafetyClass::Critical`] and
//! ephemeral. A device that asks for S2 Access Control (a door lock) is never granted less
//! unless the request says `allow_downgrade`, weak or insecure inclusion needs
//! `allow_weak_security`, and the DSK PIN is redacted from every `Debug` rendering and
//! never logged. The adapter never asks the server for network keys.

#![forbid(unsafe_code)]

pub mod adapter;
pub mod controller;
pub mod mock;
pub mod protocol;
pub mod schemas;
pub mod transport;

pub use adapter::{
    build_zwave_adapter, build_zwave_adapter_with_transport, thermostat_mode_canonical,
    thermostat_mode_name, thermostat_mode_number, ZwaveConfig, DEFAULT_INITIAL_BACKOFF,
    DEFAULT_MAX_BACKOFF, DEFAULT_MAX_ENDPOINTS_PER_NODE, DEFAULT_MAX_NODES, DEFAULT_MAX_THINGS,
    DEFAULT_MAX_VALUES_PER_NODE, DEFAULT_REQUEST_TIMEOUT, MAX_PENDING_REQUESTS,
};
pub use controller::{
    ControllerAction, ControllerCommand, ControllerError, ControllerEvent, ControllerOutcome,
    ControllerSnapshot, ControllerStatus, DskPin, DskPinError, InclusionSession,
    InclusionSessionState, InclusionStrategy, PartialDsk, RouteRebuildStatus, SecurityClass,
    SecurityGrant, ServerInclusionState, Undo, CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION,
    REBUILD_ROUTES_MIN_SCHEMA_VERSION, S2_INCLUSION_MIN_SCHEMA_VERSION,
};
pub use protocol::{
    negotiate_schema_version, sanitize_path_segment, ClientCommand, HardwareFingerprint,
    NodeValueArgs, ProtocolError, ServerMessage, VersionMessage, ZwaveClassEntry, ZwaveDeviceClass,
    ZwaveEvent, ZwaveEventKind, ZwaveNode, ZwaveProperty, ZwaveState, ZwaveValue, ZwaveValueId,
    ZwaveValueMetadata, CC_BARRIER_OPERATOR, CC_BINARY_SWITCH, CC_CONFIGURATION, CC_DOOR_LOCK,
    CC_LEGACY_LOCK, CC_MULTILEVEL_SENSOR, CC_MULTILEVEL_SWITCH, CC_NOTIFICATION,
    CC_THERMOSTAT_MODE, CC_THERMOSTAT_SETPOINT, CC_WINDOW_COVERING, DOOR_LOCK_JAMMED,
    DOOR_LOCK_SECURED, DOOR_LOCK_UNSECURED, GENERIC_TYPE_ENTRY_CONTROL,
    GENERIC_TYPE_SWITCH_MULTILEVEL, MAX_SUPPORTED_SCHEMA_VERSION, MIN_SUPPORTED_SCHEMA_VERSION,
    MOTOR_CONTROL_SPECIFIC_TYPES,
};
pub use schemas::{
    lock, lock_schema, zwave_controller, zwave_controller_schema, zwave_controller_status,
    zwave_controller_status_schema, zwave_notification, zwave_notification_schema,
    zwave_schema_names, zwave_sensor, zwave_sensor_schema, LockState, ZwaveNotificationEvent,
    ZwaveSensorReading,
};
pub use transport::{
    redact_url, TungsteniteTransport, WsConnection, WsTransport, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_IO_TIMEOUT, DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_ZWAVE_PORT,
};
