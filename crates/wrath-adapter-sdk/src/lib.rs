//! `wrath-adapter-sdk`: Ergonomic SDK, pure adapter algebra, capability-injecting interpreter
//! and reusable protocol helpers for building Wrath Adapters.
//!
//! Strictly consumes only the public API of `wrath-core` (`Adapter`, `AdapterContext`,
//! `AdapterManifest`, `Event`, `Path`, `Schema`, `Route`, `Grant`). Never bypasses
//! `wrath-core` Grants, causality, or monotonic provenance.
//!
//! # Modules
//! - [`pure`]: The pure `A -> B` adapter algebra ([`PollAdapter`], [`StreamAdapter`],
//!   [`PureReducer`], [`HttpSpec`], [`ThingKey`], [`SchemaTag`], [`ThingDelta`],
//!   [`AlgebraError`]) with zero I/O, enforced by `tests/pure_boundary_rules.rs`.
//! - [`interpreter`] (default `interpreter` feature): the capability-injecting effect
//!   interpreter ([`PollInterpreter`], [`StreamInterpreter`], [`ReducerInterpreter`],
//!   [`HostBindings`], [`StreamBindings`], [`ReducerBindings`]) that runs a pure adapter as a
//!   standard `wrath_core` `Adapter` through host-owned grants, egress and vault handles.
//! - [`schemas`]: Standard reusable versioned schemas (`switch@1`, `brightness@1`, `color_temp@1`,
//!   `temperature@1`, `humidity@1`, `occupancy@1`, `cover@1` [`wrath_core::SafetyClass::Critical`],
//!   `thermostat@1`, `sun@1`, `clock.tick@1`) and typed payload structs.
//! - [`fence`]: [`StateFence`], per-key bookkeeping that keeps an answer to an older read or an
//!   older command from being published over a newer confirmed state, for integrations whose
//!   reads and commands overlap.
//! - [`last_word`]: [`LastWord`], one ordered path per device through which both the device's
//!   own pushes and command confirmations are published, so the last word is the device's
//!   newest, for integrations whose reader and request handlers publish from separate tasks.
//! - [`health`]: connection health an adapter reports about itself (`adapter.health@1`),
//!   with a pure [`HealthTracker`] that reports changes only.
//! - [`app`] & [`thing`]: Fluent [`AdapterApp`] builder with typed shared state
//!   ([`AdapterAppBuilder::with_state`]), async `on_init` startup/discovery hooks that complete
//!   before readiness, [`AdapterRuntime`], [`ThingHandle`], and typed Request dispatch with
//!   automatic correlated Response/error handling.
//! - [`http`]: Hardened `reqwest` JSON REST client, SSRF/cloud-metadata egress guard,
//!   strictly validated local bridge CA pinning, line-buffered UTF-8 SSE reader with exponential
//!   backoff, and `clock.tick@1` poller helper.
//! - [`tcp_json`]: Pluggable TCP / `rustls` TLS (including mTLS) / in-memory duplex
//!   newline-delimited JSON framing with size caps, tag correlation, keepalive, reconnect, and
//!   per-connection generation hooks.
//! - [`serial`]: Pluggable [`serial::ByteTransport`] & [`serial::FrameCodec`] async framed
//!   send/recv loop with timeout, retry, [`serial::ReplyAction`] reply classification, and
//!   non-destructive resync over a deterministic in-memory [`serial::ByteChannel`].
//! - [`testing`]: [`TestHarness`] booting a real hardened `wrath-core` `EventBus` + `Supervisor`
//!   for fast, deterministic Adapter integration tests, including Critical-Thing pinning helpers.

#![forbid(unsafe_code)]

pub mod app;
#[deny(missing_docs)]
pub mod definitions;
pub mod error;
#[deny(missing_docs)]
pub mod fence;
pub mod health;
pub mod http;
#[deny(missing_docs)]
pub mod last_word;
#[deny(missing_docs)]
pub mod names;
pub mod panic;
#[cfg(feature = "interpreter")]
#[deny(missing_docs)]
pub mod interpreter;
#[deny(missing_docs)]
pub mod pure;
pub mod schemas;
pub mod serial;
pub mod tcp_json;
pub mod testing;
pub mod thing;
pub mod tls_pin;

pub use app::{
    AdapterApp, AdapterAppBuilder, AdapterRuntime, HandlerResponse, ReadyState, RequestContext,
};
pub use definitions::{register_definition, register_definitions};
pub use error::{SdkError, SdkResult};
pub use health::{
    connection_report_for, health_path, publish_health, publish_health_quietly, HealthReport, HealthStatus, HealthTracker,
    ConnectionReport, PartsHealth, QuietPolls, MAX_HEALTH_PARTS, QUIET_POLLS_LIMIT,
};
pub use http::{
    run_clock_poller, validate_ca_pem_bundle, EgressPolicy, HttpClient, HttpClientConfig,
    SseConfig, SseDecoder, SseEvent,
};
#[cfg(feature = "interpreter")]
pub use interpreter::{
    adapter_ack_name, adapter_ack_schema, adapter_error_name, adapter_error_schema, AuthInjection,
    ChannelFrameTransport, FrameTransport, HostBindings, PollInterpreter, PollSchedule,
    ReducerBindings, ReducerDelta, ReducerInputMapper, ReducerInterpreter, ReducerOutputMapper,
    RuntimeError, StreamBindings, StreamInterpreter, ADAPTER_ACK_SCHEMA, ADAPTER_ERROR_SCHEMA,
};
pub use pure::{
    AlgebraError, CommandVerification, HttpMethod, HttpSpec, PollAdapter, PureReducer, SchemaTag,
    StreamAdapter, ThingDelta, ThingKey, VerificationAttempt, VerificationStep,
};
pub use fence::{FenceStamp, StateFence};
pub use last_word::{Answer, Heard, LastWord, WordStamp};
pub use panic::{catch_panic, panic_detail, panic_failure, panic_message, PANIC_REASON};
pub use schemas::{
    layout, name_payload, traits, MAX_NAME_LEN, NAME_SCHEMA,
    parse_color_payload, parse_color_str, rgb_to_hs, AdapterErrorPayload, BrightnessState,
    ClockTick, ColorRequest, ColorTempState, CoverState, HumidityReading, IdentifyDuration,
    IdentifyDurationError, IdentifyRequest, OccupancyState, ParsedColor, SceneState, SunPosition,
    SwitchState, TemperatureReading, ThermostatState, TypedSchema,
};
pub use serial::{
    AsyncIoByteTransport, ByteChannel, ByteTransport, FrameCodec, ReplyAction, SerialFrameClient,
    SerialFrameConfig, MAX_PENDING_EXCHANGES,
};
pub use tcp_json::{
    AsyncStream, DuplexConnector, StreamConnector, TcpConnector, TcpJsonClient, TcpJsonConfig,
    TlsConnector, TlsConnectorConfig,
};
pub use testing::{PendingAskHandle, TestHarness};
pub use thing::ThingHandle;
pub use wrath_core;
