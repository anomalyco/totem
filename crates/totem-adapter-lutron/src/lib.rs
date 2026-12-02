//! `totem-adapter-lutron`: Clean-room Lutron Caseta LEAP Adapter for Totem.
//!
//! Built directly on `totem-adapter-sdk` (`AdapterApp`, `ThingHandle`, `TcpJsonClient`,
//! `TlsConnector`, and canonical `switch@1`, `brightness@1`, `occupancy@1` schemas).

pub mod adapter;
pub mod leap;
pub mod pairing;

pub use adapter::{
    build_lutron_adapter, build_lutron_tls_adapter, build_lutron_tls_connector, leap_tls_config,
    LutronConfig,
};
pub use leap::{
    CommuniqueType, Href, LeapArea, LeapDevice, LeapHeader, LeapMessage, LeapOccupancyGroup,
    LeapZone, OccupancyGroupStatus, OccupancyStatus, ZoneKind, ZoneStatus, DEFAULT_LEAP_PORT,
};
pub use pairing::{
    lap_tls_config, pair_lutron_bridge, pair_lutron_bridge_with_connector,
    pair_lutron_bridge_with_connector_with_shutdown, LapPairingConfig, LutronPairingBundle,
    DEFAULT_LAP_PAIRING_TIMEOUT, DEFAULT_LAP_PORT, LAP_PAIR_URL, LAP_PAIR_CLIENT_TAG,
    LAP_PHYSICAL_ACCESS_PERMISSION, MAX_LAP_LINE_BYTES, MAX_LAP_MAX_LINE_BYTES, MAX_LAP_PEM_BYTES,
};
