//! `totem-adapter-lutron`: Clean-room Lutron Caseta LEAP Adapter for Totem.
//!
//! Built directly on `totem-adapter-sdk` (`AdapterApp`, `ThingHandle`, `TcpJsonClient`,
//! `TlsConnector`, and canonical `switch@1`, `brightness@1`, `occupancy@1` schemas).

pub mod adapter;
pub mod leap;

pub use adapter::{build_lutron_adapter, build_lutron_tls_adapter, leap_tls_config, LutronConfig};
pub use leap::{
    CommuniqueType, Href, LeapArea, LeapDevice, LeapHeader, LeapMessage, LeapOccupancyGroup,
    LeapZone, OccupancyGroupStatus, OccupancyStatus, ZoneKind, ZoneStatus, DEFAULT_LEAP_PORT,
};
