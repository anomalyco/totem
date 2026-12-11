//! `totem-client`: the one shared typed HTTP + SSE client for the Totem public
//! `totem-protocol` API.
//!
//! Every Totem client surface (CLI, MCP, future SDKs) talks to `totem-server` through
//! [`TotemClient`], so transport hardening — redirect refusal, bounded response bodies,
//! strict SSE parsing, token redaction — lives in exactly one audited place.
//!
//! ```no_run
//! use totem_client::TotemClient;
//!
//! # async fn example() -> Result<(), totem_client::ClientError> {
//! let client = TotemClient::new("http://127.0.0.1:8787", Some("totem_cap_…".to_string()))?;
//! let health = client.health().await?;
//! println!("{}", health.status);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod home;
pub mod sse;

/// The public Totem API contract, re-exported for convenience.
pub use totem_protocol;
pub use totem_protocol::{
    ErrorLogEntry, ErrorLogSettingsRequest, ErrorLogSettingsResponse, ErrorLogsClearResponse,
    ErrorLogsQuery, ErrorLogsResponse,
};

pub use client::{
    clamp_deadline_ms, AdminCallError, EventFrameStream, MatterDiscoverResponse,
    MatterDiscoveredNode, SseStream, TotemClient, TotemClientBuilder, TotemClientConfig,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_HTTP_RESPONSE_BYTES, DEFAULT_REQUEST_DEADLINE_GRACE,
    DEFAULT_REQUEST_TIMEOUT, MAX_DEADLINE_MS, MAX_HTTP_RESPONSE_BYTES,
};
pub use error::ClientError;
pub use sse::{
    SseMessage, SseParser, DEFAULT_MAX_SSE_FRAME_BYTES, DEFAULT_MAX_SSE_LINE_BYTES,
    MAX_SSE_FRAME_BYTES, MAX_SSE_LINE_BYTES,
};
