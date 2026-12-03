//! The pure functional `A -> B` adapter algebra.
//!
//! An adapter in Totem is a *function*, not a task. It is handed the world's input — an HTTP
//! response, a decoded frame, an event — and it returns the next state together with the
//! deltas that state implies. Nothing here opens a socket, reads a clock, spawns a task or
//! touches a file. That property is what makes the algebra useful:
//!
//! - **Replay.** A recorded response can be fed back through the same function, so a bug can
//!   be reproduced from a fixture rather than from a live service.
//! - **Composition.** Adapters stack. A poll adapter that produces deltas and a stream adapter
//!   that produces deltas are indistinguishable downstream, so push and pull never leak into
//!   flows.
//! - **Safety by construction.** Values are validated where they are created. A
//!   [`ThingKey`] cannot escape an adapter's owned prefix, a [`SchemaTag`] is always a
//!   versioned name, and an [`HttpSpec`] is checked by [`HttpSpec::validate`] before the host
//!   ever builds a request from it.
//! - **No ambient authority.** Every side effect an adapter could want is expressed as data
//!   for the host to perform: an [`HttpSpec`] to send, a [`ThingDelta`] to apply. The host
//!   holds the grants, the credentials and the connections.
//!
//! # The algebra
//!
//! ```text
//!   PollAdapter:    (State, status, bytes)  -> (State, [ThingDelta])
//!   StreamAdapter:  (State, Frame)          -> (State, [ThingDelta])
//!   PureReducer:    (State, Input)          -> (State, [Output])
//!
//!   encode_command: (State, ThingKey, Cmd)  -> HttpSpec | Frame
//! ```
//!
//! `State` is always `Default + Clone`, so the host can start an adapter from nothing and can
//! keep the previous state around for comparison. Inputs are consumed by value and outputs are
//! returned by value: there is no hidden mutation to reason about.
//!
//! # What is deliberately absent
//!
//! No async runtime, no HTTP client, no URL parser, no core crate, no filesystem or network
//! access. This module depends only on serialization and the error derive, and
//! `tests/pure_boundary_rules.rs` enforces that so the boundary cannot erode by accident.
//!
//! No domain vocabulary either. Keys and schema names are opaque text an adapter chooses:
//! nothing here knows what a thing *is*, only where it lives and what shape its payload has,
//! so nothing here has to change when a new kind of thing appears.
//!
//! # Example
//!
//! ```
//! use totem_adapter_sdk::{HttpSpec, SchemaTag, ThingKey};
//!
//! // Identifiers validate on the way in.
//! let key = ThingKey::new("zones/unit-1")?;
//! let schema = SchemaTag::new("reading@1")?;
//! assert_eq!(key.segments(), vec!["zones", "unit-1"]);
//! assert_eq!(schema.major(), 1);
//!
//! // Requests are described, checked, then handed to the host.
//! let spec = HttpSpec::get("/v1/items").with_query("limit", "100");
//! spec.validate()?;
//! # Ok::<(), totem_adapter_sdk::AlgebraError>(())
//! ```

pub mod error;
pub mod http;
pub mod traits;
pub mod types;

// Re-exports are spelled with `self::` so every import names its root explicitly: the boundary
// test (`tests/pure_boundary_rules.rs`) only lets `super`, `self`, the three declared crates and
// a small slice of `std`/`core` through, and a bare sibling name would fail that check.
pub use self::error::AlgebraError;
pub use self::http::{HttpMethod, HttpSpec};
// Kept on one physical line: `tests/pure_boundary_rules.rs` reads imports line by line and
// rejects a multi-line `use`, so the list is spelled out rather than wrapped.
pub use self::traits::{CommandVerification, PollAdapter, PureReducer, StreamAdapter, VerificationAttempt, VerificationStep};
pub use self::types::{SchemaTag, ThingDelta, ThingKey};
