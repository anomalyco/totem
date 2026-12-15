//! The capability-injecting effect interpreter.
//!
//! Wrath adapters are written as pure functions. A [`PollAdapter`](crate::pure::PollAdapter)
//! turns an HTTP response into deltas, a [`StreamAdapter`](crate::pure::StreamAdapter) turns
//! a frame into deltas, and a [`PureReducer`](crate::pure::PureReducer) turns an event into
//! outputs. None of them may open a socket, read a clock, hold a credential, spawn a task or
//! talk to the bus.
//!
//! This module is the other half. It takes one pure adapter plus host-owned
//! [`HostBindings`](crate::interpreter::HostBindings) and produces a standard
//! [`wrath_core::Adapter`]:
//!
//! ```text
//!   pure adapter            interpreter                       wrath-core bus
//!   ------------            -----------                       --------------
//!   poll_spec()      ->  origin-locked EgressRequest   ->  EgressBroker
//!   decode_poll()    ->  ThingDelta -> Fact events      ->  ctx.emit
//!   encode_command() ->  EgressRequest / Frame          ->  host transport
//!   decode_command() ->  new state + deltas + response  ->  Event::response_to
//! ```
//!
//! # What the host injects
//!
//! - **Identity and authority.** The manifest names the principal, owned prefix, schemas the
//!   adapter may emit, schemas it may receive commands on, and the sandbox capabilities it
//!   holds. Every grant comes from here, never from the adapter.
//! - **Credentials.** [`AuthInjection`](crate::interpreter::AuthInjection) adds a
//!   `secret://<name>` header the egress broker expands out-of-band. A raw token is rejected
//!   at construction.
//! - **Transport.** [`PollInterpreter`](crate::interpreter::PollInterpreter) uses the egress
//!   broker; [`StreamInterpreter`](crate::interpreter::StreamInterpreter) uses a host-owned
//!   [`FrameTransport`](crate::interpreter::FrameTransport);
//!   [`ReducerInterpreter`](crate::interpreter::ReducerInterpreter) uses only the bus.
//! - **State ownership.** Adapter state lives in a local variable inside one event loop. The
//!   pure adapter struct itself never holds a lock or spawns a task, so replay and reasoning
//!   stay simple.
//!
//! # What the host guarantees
//!
//! Every request an adapter describes is validated by
//! [`HttpSpec::validate`](crate::pure::HttpSpec::validate) and then origin-locked: scheme,
//! host and port must match the base URL exactly, and the path must stay under the base path
//! prefix. Inbound commands are answered with a correlated [`Event::response_to`], including
//! a structured `adapter.error@1` response on failure. Facts keep a stable
//! [`ThingId`](wrath_core::ThingId) across removal and re-appearance, unchanged state is
//! suppressed, and an optional heartbeat re-emits it for liveness.
//!
//! # Example
//!
//! ```
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use wrath_adapter_sdk::{AlgebraError, HttpSpec, PollAdapter, ThingDelta};
//! use wrath_adapter_sdk::{HostBindings, PollInterpreter, PollSchedule};
//! use wrath_adapter_vault::{EgressBroker, VaultStore};
//! use wrath_core::EgressRule;
//!
//! struct Ping;
//!
//! impl PollAdapter for Ping {
//!     type State = ();
//!     type Command = serde_json::Value;
//!
//!     fn poll_spec(&self) -> HttpSpec {
//!         HttpSpec::get("/ping")
//!     }
//!
//!     fn decode_poll(
//!         &self,
//!         state: &Self::State,
//!         _status: u16,
//!         _body: &[u8],
//!     ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
//!         Ok((state.clone(), Vec::new()))
//!     }
//!
//!     fn encode_command(
//!         &self,
//!         _state: &Self::State,
//!         _key: &wrath_adapter_sdk::ThingKey,
//!         cmd: Self::Command,
//!     ) -> Result<HttpSpec, AlgebraError> {
//!         HttpSpec::post_json("/command", &cmd).map_err(|err| AlgebraError::Encode {
//!             message: err.to_string(),
//!         })
//!     }
//! }
//!
//! let bindings = HostBindings::new(
//!     "ping",
//!     "/ping",
//!     "https://api.example.com",
//!     EgressRule::HostPattern { hosts: vec!["api.example.com".to_string()] },
//! )?
//! .with_schedule(PollSchedule::ManualOnly)
//! .with_poll_on_start(false);
//!
//! let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
//! let interpreter = PollInterpreter::new(Ping, bindings, broker)?;
//! assert_eq!(interpreter.manifest().principal.as_str(), "/adapters/ping");
//! let request = interpreter.build_egress_request(&HttpSpec::get("/ping"))?;
//! assert_eq!(request.url, "https://api.example.com/ping");
//! assert_eq!(request.timeout_ms, Some(Duration::from_secs(10).as_millis() as u64));
//! # Ok::<(), wrath_adapter_sdk::RuntimeError>(())
//! ```

pub mod bindings;
pub mod diff;
pub mod egress;
pub mod error;
pub mod manifest;
pub mod poll;
pub mod reducer;
pub mod stream;

pub use bindings::{
    AuthInjection, HostBindings, PollSchedule, ReducerBindings, ReducerDelta, ReducerInputMapper,
    ReducerOutputMapper, StreamBindings,
};
pub use error::RuntimeError;
pub use manifest::{
    adapter_ack_name, adapter_ack_schema, adapter_error_name, adapter_error_schema,
    ADAPTER_ACK_SCHEMA, ADAPTER_ERROR_SCHEMA,
};
pub use poll::PollInterpreter;
/// Structured diagnostics for host modules that run through the interpreter.
pub use tracing::{info, warn};
pub use reducer::ReducerInterpreter;
pub use stream::{ChannelFrameTransport, FrameTransport, StreamInterpreter};
