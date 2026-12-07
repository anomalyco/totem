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
//! * [`crypto`]: typed wrappers over the vetted RustCrypto primitives (points, signatures,
//!   private keys) and the [`crypto::Signer`] seam.
//! * [`secret`]: zeroizing key newtypes and the session, fabric and IPK key derivations.
//! * [`secured`]: section 4.7 AES-128-CCM secured messages, send counters, replay window.
//! * [`status`]: Appendix D status reports.
//! * [`spake2p`]: SPAKE2+ (P256-SHA256-HKDF-HMAC) composed from `p256`, `sha2`, `hmac`, `hkdf`.
//! * [`pase`]: section 4.14.1 PASE prover typestate machine, and a verifier for tests.
//! * [`x509`]: the ECDSA P-256 X.509 DER subset Matter certificates map onto.
//! * [`cert`]: Matter TLV operational certificates, X.509 conversion, chain validation, and
//!   the fabric CA (RCAC generation, NOC issuance from a verified CSR).
//! * [`attest`]: device attestation, DAC to PAI to PAA.
//! * [`case`]: section 4.14.2 CASE initiator (Sigma1/2/3 and resumption), and a responder
//!   for tests.
//! * [`im`]: chapter 8 and 10 Interaction Model messages, chunked report assembly and the
//!   data-version guard.
//! * [`clusters`]: typed ids and payload codecs for the infrastructure and lighting clusters,
//!   and (in [`clusters::home`]) door locks, window coverings, thermostats, sensors, power
//!   sources and bridged devices.
//! * [`link`]: MRP over one session, unsecured (handshakes) or secured (AES-CCM).
//! * [`controller`]: the controller as one sans-IO reducer: commissioning, CASE with
//!   resumption, subscriptions, invoke, write, timed interactions, multi-admin windows and
//!   fabric removal.
//! * [`sim`]: a simulated node, so the controller is always exercised against a real peer.
//!
//! Cryptography comes only from RustCrypto crates. Nothing here implements curve, field or
//! cipher arithmetic; the protocol code only composes primitives.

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

pub mod attest;
pub mod case;
pub mod cert;
pub mod clock;
pub mod clusters;
pub mod controller;
pub mod crypto;
pub mod discovery;
pub mod ids;
pub mod im;
pub mod link;
pub mod message;
pub mod mrp;
pub mod onboarding;
pub mod pase;
pub mod secret;
pub mod secure_channel;
pub mod secured;
pub mod sim;
pub mod spake2p;
pub mod status;
pub mod tlv;
mod wire;
pub mod x509;
