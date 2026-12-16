//! `wrath-adapter-federation`: Clean-room bidirectional federation adapter for Wrath.
//!
//! Enables a virtualization-first split-plane topology where a central Wrath Hub
//! (running in a VM, container, or cloud host) bridges cleanly to one or more
//! LAN edge nodes over outbound WebSocket (`wss://` via rustls for all non-loopback
//! links) with zero inbound port forwarding, while strictly enforcing:
//! - **Authoritative Local `ThingId` Resolution:** wire `thing_id` values are never trusted;
//!   every inbound event resolves or proxy-registers its remapped path strictly under the
//!   peer's granted prefix.
//! - **Path Prefix Remapping:** e.g. edge `/local/**` mounted on Hub as `/edge/node-1/**`.
//! - **Hard Loop Prevention (Invariant #2):** strict inbound hop clamping, local stamping
//!   of peer `bus_id` + authenticated peer identity into `visited_buses`, and immediate drops.
//! - **Correlated Request/Response Protection:** clamped inbound deadlines and per-link
//!   forwarded `correlation_id` tracking so unsolicited or spoofed responses are dropped.
//! - **Fail-Closed Trust Boundary:** `default_peer_rule` defaults to `None`, monotonic
//!   provenance tagging, and strict local `GrantTable` + `GrantEpoch` enforcement.
//! - **Reconnect & Retained Resync:** automatic exponential-backoff reconnect replaying
//!   retained Thing states after LAN/WAN blips.

pub mod bridge;
pub mod edge;
pub mod error;
pub mod hub;
mod rate;
pub mod remap;
pub mod transport;
pub mod trust;
pub mod wire;

pub use bridge::{
    run_bridge_session, BridgeConfig, BridgeMetrics, BridgeMetricsSnapshot, BusEndpoint,
    DEFAULT_MAX_INBOUND_DEADLINE_MS, DEFAULT_MAX_INBOUND_HOPS, DEFAULT_MAX_PROXY_THINGS_PER_PEER,
};
pub use edge::{
    is_loopback_host, validate_federation_ws_url, EdgeConnectionState, FederationEdgeAdapter,
    FederationEdgeConfig, ReconnectPolicy, TungsteniteWsConnector,
};
pub use error::FederationError;
pub use hub::{
    axum_ws_to_transport, build_hub_router, FederationHubAdapter, FederationHubConfig,
    PeerMountRule, DEFAULT_FEDERATION_WS_PATH,
};
pub use rate::PeerRateLimits;
pub use remap::{replace_prefix, PathPrefixMap};
pub use transport::{InMemoryTransport, PeerConnector, PeerReceiver, PeerSender, PeerTransport};
pub use trust::{PeerTrustLevel, PeerTrustPolicy};
pub use wire::{FederationFrame, FEDERATION_PROTOCOL_VERSION};
