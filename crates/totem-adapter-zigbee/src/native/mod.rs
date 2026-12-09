//! Native Zigbee coordinator shell built on `totem-zigbee` (ASHv2 + EZSP v8-v14 + ZDO + ZCL).
//!
//! This module coexists with the Zigbee2MQTT bridge adapter in the parent crate without changing
//! any Z2M types or behavior. It provides:
//!
//! - [`vault_network`]: Vault-backed persistence of `NetworkKey`, `LinkKey`, `PanId`,
//!   `ExtendedPanId`, `RadioChannel`, and `TxPower` as `SecretKind::RadioKey { protocol: "zigbee" }`.
//! - [`project`]: Pure sans-IO mapping between `totem-zigbee` ZCL clusters/reports/commands and
//!   standard Totem schemas, with zero optimistic emits for Critical barrier capabilities.
//! - [`adapter`]: Thin tokio async-stream loop driving `AshLink` and `CoordinatorEngine` over any
//!   `AsyncRead + AsyncWrite + Unpin + Send` stream as a standard `totem_core::Adapter`.

pub mod adapter;
pub mod project;
pub mod vault_network;

pub use adapter::{
    CoordinatorStatus, DeclaredNativeDevice, DeclaredNativeThing, NativeByteStream,
    NativeZigbeeAdapter, NativeZigbeeConfig, NativeZigbeeShared, NetworkReadyInfo,
    DEFAULT_NATIVE_COMMAND_TIMEOUT, DEFAULT_NATIVE_INTERVIEW_TIMEOUT, DEFAULT_NATIVE_MAX_DEVICES,
    DEFAULT_NATIVE_NETWORK_UP_TIMEOUT,
};
pub use project::{
    capabilities_from_endpoints, device_slug, encode_command, encode_identify_command,
    ias_zone_capability, NativeProjector, NativeZclAction, ProjectedOutput, ProjectedThing,
    ProjectionError, ResolvedCommand,
};
pub use vault_network::{
    NetworkSlotName, StoredNetwork, VaultNetworkError, VaultNetworkStore,
    DEFAULT_NETWORK_SECRET_NAME, ZIGBEE_RADIO_PROTOCOL,
};
