//! Native Matter 1.4 controller shell backed by pure sans-IO `totem-matter`, tokio dual-stack
//! UDP, and `totem-adapter-vault`.

pub mod adapter;
mod discovery;
pub mod manage;
pub mod project;
pub mod vault_fabric;

pub use manage::{
    format_manual_code, matter_commission, matter_commission_schema, matter_management_schemas,
    matter_nodes, matter_nodes_schema, matter_open_window, matter_open_window_schema,
    matter_remove_node, matter_remove_node_schema, window_qr_payload, MatterCommissionRequest,
    MatterCommissionResponse, MatterEndpointSummary, MatterFabricSummary, MatterNodeSummary,
    MatterNodesRequest,
    MatterNodesResponse, MatterOpenWindowRequest, MatterOpenWindowResponse,
    MatterRemoveNodeRequest, MatterRemoveNodeResponse, DEFAULT_MATTER_UDP_PORT,
    DEFAULT_WINDOW_TIMEOUT_SECS,
};

pub use adapter::{
    FixedUnixClock, LocalPeerAddr, MatterClock, NativeMatterAdapter, NativeMatterConfig,
    NativeMatterError, NativeMatterHandle, OpenedWindow, SystemMatterClock, DEFAULT_ADMIN_CAT,
    DEFAULT_FABRIC_ID, DEFAULT_HUB_NODE_ID, MAX_INFLIGHT_REQUESTS, MAX_MATTER_DATAGRAM_BYTES,
};
pub use project::{
    assert_critical_safety_preserved, brightness_request_to_command, color_request_to_command,
    color_temp_request_to_command, cover_request_to_commands, identify_request_to_command,
    is_critical_schema, lock_request_to_command, native_matter_schemas, parse_system_mode,
    switch_request_to_command,
    system_mode_name, thermostat_request_to_commands, AvailabilityState, ColorState,
    EndpointProjection, NodeProjectionState, ProjectionDelta, DEVICE_TYPE_AGGREGATOR,
    DEVICE_TYPE_BRIDGED_NODE,
};
pub use vault_fabric::{
    matter_radio_kind, VaultFabricError, VaultFabricStore, FABRIC_HUB_NOC_CERT_SECRET,
    FABRIC_HUB_NOC_KEY_SECRET, FABRIC_IPK_EPOCH_KEY_SECRET, FABRIC_ROOT_CERT_SECRET,
    FABRIC_ROOT_KEY_SECRET, MATTER_RADIO_PROTOCOL, NODE_RECORD_SECRET_PREFIX,
};
