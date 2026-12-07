//! `totem-matter`: a clean-room, sans-IO core for the Matter 1.4 wire protocol.
//!
//! Every type here is written from the public CSA Matter Core Specification. Nothing in this
//! crate opens a socket, reads a clock, spawns a task or touches a file: bytes and strings come
//! in, narrow typed values come out, and time is an explicit [`clock::Instant`] argument.
//!
//! The crate follows two rules:
//!
//! * **Parse, don't validate.** Raw wire bytes and strings are parsed once, at the boundary,
//!   into newtypes whose constructors are the only way to build them ([`onboarding::Passcode`],
//!   [`onboarding::Discriminator`], [`ids::NodeId`], [`tlv::TlvStructure`], ...). Code that
//!   holds one of these never checks it again.
//! * **Constraints liberate.** No `unsafe`, no panics, no unchecked indexing or arithmetic in
//!   library code, and no I/O dependency. `tests/boundary_rules.rs` keeps it that way.
//!
//! Modules:
//!
//! * [`tlv`]: Appendix A TLV codec with depth and element bounds.
//! * [`message`]: section 4.4 message header and protocol header framing, unsecured messages.
//! * [`secure_channel`]: Secure Channel opcodes, session parameters and the PASE
//!   `PBKDFParamRequest` / `PBKDFParamResponse` payloads.
//! * [`mrp`]: section 4.12 Message Reliability Protocol as a step function over a fake clock.
//! * [`onboarding`]: QR (`MT:` base38) and manual pairing codes with the Verhoeff check digit.
//! * [`discovery`]: `_matterc._udp` TXT records and `_matter._tcp` instance names.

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

pub mod clock;
pub mod discovery;
pub mod ids;
pub mod message;
pub mod mrp;
pub mod onboarding;
pub mod secure_channel;
pub mod tlv;
mod wire;
