//! `totem-adapter-room-presence`: clean-room room-level BLE trilateration and room presence.
//!
//! This Adapter turns the advertisements a BLE source already publishes into a room for each
//! tracked device. It listens to `ble.advertisement@1` Facts from `totem-adapter-ble`, an
//! ESPHome Bluetooth Proxy bridge or any other local scanner, estimates a distance from each
//! configured scanner, and picks the room that scanner belongs to.
//!
//! # The pipeline
//!
//! ```text
//! ble.advertisement@1
//!   -> scanner + device identity + RSSI
//!   -> RSSI smoothing (EWMA or scalar Kalman)
//!   -> log-distance path loss with per-scanner calibration
//!   -> fresh distances grouped by room
//!   -> margin + dwell hysteresis
//!   -> presence.room@1 and per-room occupancy
//! ```
//!
//! # Pure core, thin shell
//!
//! [`math`], [`config`], [`core`], [`schemas`] and [`source`] are total functions from values to
//! values. They hold no socket, no clock, no lock, no random source and no way to abort the
//! process. Every decision — ranging, expiry, room assignment, hysteresis, deduplication of
//! payloads and occupancy aggregation — lives there, and `tests/boundary_rules.rs` audits that
//! it stays there.
//!
//! [`adapter`] is the only place effects happen: it subscribes to the bus, stamps observations
//! with a monotonic second, runs a periodic expiry tick, mounts Things and publishes payloads. It
//! never computes a distance, a confidence or a room itself.
//!
//! # Totem surface
//!
//! | Schema | Direction | Meaning |
//! | --- | --- | --- |
//! | `presence.room@1` | emits | one tracked device's current room, distance and confidence |
//! | `presence.room.occupancy@1` | emits | one room's occupancy with a sorted occupant list |
//! | `occupancy@1` | emits | the canonical SDK occupancy payload, byte-compatible |
//! | `ble.advertisement@1` | receives | the source contract published by a BLE scanner or proxy |
//!
//! A device mounts at `<prefix>/devices/<device>` and a room at `<prefix>/rooms/<room>`. A room
//! publishes the canonical `occupancy@1` payload exactly as every other Adapter does, and its
//! richer companion beside it; a consumer that only understands `occupancy@1` is unaffected.
//!
//! # Safety
//!
//! Every schema is [`SafetyClass::Standard`](totem_adapter_sdk::totem_core::SafetyClass::Standard). Room presence is
//! a passive observation: it opens no lock, moves no cover, changes no setpoint and sounds no
//! alarm. Nothing here is [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass::Critical), and the
//! Adapter declares no secret capability and no network egress.
//!
//! # Discovery
//!
//! This Adapter ships **no mDNS or SSDP fingerprint**. It is not a discoverable device: it
//! consumes a bus contract that another Adapter or bridge already publishes. An ESPHome node
//! announcing `_esphomelib._tcp` is the responsibility of the ESPHome and BLE Adapters, not this
//! one. A wiring step should therefore not add a discovery rule for this crate.
//!
//! # Privacy
//!
//! Addresses and IRK tags stay in the local bus payloads this Adapter reads. The emitted
//! `presence.room@1` payload carries a configured device slug, a room slug, a distance, a
//! confidence and a scanner identifier; it never carries an address, a tag or a key. The
//! optional position [`core::DeviceState::position_m`] is on the deployment's local plane, not a
//! geographic coordinate.
//!
//! # What is deliberately not implemented
//!
//! - **IRK resolution.** A rotating private address needs the device's identity-resolving key.
//!   This crate has no crypto dependency and declares no secret; an upstream source may attach
//!   an opaque `irk_tag` and this Adapter matches it by equality only.
//! - **Radio scanning.** Scanning is a source's job. This Adapter reads what a source publishes.
//! - **Compensating for walls.** The path-loss exponent and per-scanner offset are the whole
//!   calibration model. A deployment with heavy obstruction chooses a larger exponent; this
//!   crate does not attempt floor-plan ray tracing.
//!
//! # Example
//!
//! ```
//! use totem_adapter_room_presence::config::{RoomPresenceConfig, ScannerConfig, TrackedDevice};
//! use totem_adapter_room_presence::core::{RoomInput, RoomObservation, RoomPresenceReducer};
//! use totem_adapter_room_presence::math::RssiSmoothing;
//!
//! let config = RoomPresenceConfig {
//!     scanners: vec![ScannerConfig::new("scanner-kitchen", "kitchen")],
//!     devices: vec![TrackedDevice::new("phone").with_address("AA:BB:CC:DD:EE:01")],
//!     smoothing: RssiSmoothing::Ewma { alpha: 0.5 },
//!     stale_after_secs: 30,
//!     dwell_secs: 5,
//!     distance_margin_m: 0.8,
//!     max_distance_m: 100.0,
//! };
//! let mut reducer = RoomPresenceReducer::new("/room-presence", config).expect("valid config");
//! let effects = reducer.reduce(RoomInput::Advertisement(RoomObservation {
//!     address: Some("aabbccddee01".to_string()),
//!     irk_tag: None,
//!     scanner: "scanner-kitchen".to_string(),
//!     rssi_dbm: -55,
//!     at_secs: 10,
//! }));
//! assert!(!effects.is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod adapter;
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
pub mod config;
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
pub mod core;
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
pub mod math;
pub mod schemas;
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
pub mod source;

pub use adapter::{
    RoomPresenceAdapter, RoomPresenceAdapterConfig, RoomPresenceClock, BUS_FEED_CAPACITY,
    DEFAULT_ADAPTER_NAME, DEFAULT_BUS_SOURCE_GLOB, DEFAULT_OWNED_PREFIX, DEFAULT_TICK_EVERY_SECS,
};
pub use config::{
    is_valid_slug, is_valid_source_id, normalize_address, RoomPresenceConfig,
    RoomPresenceConfigError, ScannerConfig, TrackedDevice, MAX_DEVICES, MAX_ROOMS, MAX_SCANNERS,
    MAX_SLUG_CHARS, MAX_SOURCE_ID_CHARS,
};
pub use core::{
    max_tracked_devices, DeviceState, RoomEffect, RoomInput, RoomObservation, RoomPresenceReducer,
    RoomPresenceState, RoomSchema, RoomState, PRESENCE_CONFIDENCE_EPSILON,
    PRESENCE_DISTANCE_EPSILON_M,
};
pub use math::{
    beats_by_margin, differs_by_more_than, multilaterate, path_loss_distance_m, room_confidence,
    round_to, Point, RssiFilter, RssiSmoothing,
};
pub use schemas::{
    ble_advertisement, canonical_occupancy, occupancy, occupancy_schema, presence_room,
    presence_room_schema, room_occupancy, room_occupancy_schema,
    room_presence_emitted_schema_names, room_presence_schemas, CanonicalOccupancyState,
    PresenceRoomPayload, RoomOccupancyPayload,
};
pub use source::observation_from_bus_payload;
