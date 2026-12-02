//! `totem-adapter-lutron`: Clean-room Lutron Caseta LEAP Adapter for Totem.
//!
//! Built directly on `totem-adapter-sdk` (`AdapterApp`, `ThingHandle`, `TcpJsonClient`,
//! `TlsConnector`, and canonical `switch@1`, `brightness@1`, `occupancy@1` schemas).
//!
//! # Pure functional core + imperative shell
//!
//! [`pure_codec`] is the pure core: LEAP topology resolution, path and slug policy, status
//! projection and outbound `GoToLevel` encoding are a total, deterministic function
//! `(LutronState, LutronInput) -> (LutronState, Vec<LutronEffect>)` with no I/O, no task
//! runtime, no clock, no locks and no randomness. [`adapter`] is the imperative shell: it locks
//! the reducer, collects the effects, drops the lock and then performs them (mounts, fact
//! emissions, LEAP frames and Request responses). The shell keeps no second copy of the topology
//! model — only runtime Thing handles.

pub mod adapter;
pub mod leap;
pub mod pairing;
#[cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]
pub mod pure_codec;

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
    DEFAULT_LAP_PAIRING_TIMEOUT, DEFAULT_LAP_PORT, LAP_PAIR_CLIENT_TAG, LAP_PAIR_URL,
    LAP_PHYSICAL_ACCESS_PERMISSION, MAX_LAP_LINE_BYTES, MAX_LAP_MAX_LINE_BYTES, MAX_LAP_PEM_BYTES,
};
