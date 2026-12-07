//! `totem-zigbee`: a clean-room, sans-IO core for a Zigbee coordinator on a Silicon Labs NCP.
//!
//! Every type here is written from public documents: Silicon Labs UG101 (ASHv2 UART framing),
//! UG100 (EZSP reference), and the CSA Zigbee and Zigbee Cluster Library specifications.
//! Nothing in this crate opens a serial port, reads a clock, spawns a task or touches a file:
//! bytes come in, narrow typed values come out, and time is an explicit [`clock::Instant`].
//!
//! The crate follows two rules:
//!
//! * **Parse, don't validate.** Raw wire values are parsed once, at the boundary, into
//!   newtypes whose constructors are the only way to build them ([`ids::Eui64`],
//!   [`ids::PanId`], [`ids::RadioChannel`], [`ids::PermitJoinSecs`], [`ash::AshPayload`],
//!   [`ezsp::EzspVersion`], [`zcl::clusters::Level`], ...). Code holding one never re-checks it.
//! * **Constraints liberate.** No `unsafe`, no panics, no unchecked indexing or arithmetic in
//!   library code, and no I/O dependency. `tests/boundary_rules.rs` keeps it that way.
//!
//! Layers, bottom up:
//!
//! * [`ash`]: UG101 ASHv2 framing (CRC-16/CCITT, LFSR data randomization, byte stuffing) and
//!   the [`ash::AshLink`] reliable-delivery state machine over a fake clock.
//! * [`ezsp`]: UG100 EZSP frames (legacy and extended formats), version negotiation, and the
//!   typed commands, responses and callbacks a coordinator needs, for protocol versions 8..=14.
//! * [`zdo`]: Zigbee Device Object requests and responses used by the device interview.
//! * [`zcl`]: Zigbee Cluster Library frames, data types, global commands and
//!   [`zcl::clusters`] codecs for the core home clusters.
//! * [`coordinator`]: [`coordinator::CoordinatorEngine`], the startup, network, join, interview
//!   and messaging state machine that speaks EZSP frames.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod ash;
pub mod clock;
pub mod coordinator;
pub mod ezsp;
pub mod ids;
mod wire;
pub mod zcl;
pub mod zdo;
