//! `totem-media-proxy`: out-of-band camera and media stream proxy enforcing Invariant #10.
//!
//! Live media never flows through the event bus. Instead a client presents a short-lived
//! [`StreamCapabilityToken`](totem_core::StreamCapabilityToken) as an `Authorization: Bearer`
//! credential, the proxy re-checks the *live* Grant table for `BusAction::Receive`, and then
//! pumps bytes straight from the registered upstream camera to that client.
//!
//! # Enforcement chain (fail closed at every step)
//!
//! 1. Missing, malformed or undecodable `Authorization: Bearer totem_cap_...` → `401`.
//!    Query-string credentials are never accepted. Authentication happens *before* the source
//!    table is consulted, so an unauthenticated caller can never enumerate camera names.
//! 2. HMAC signature and expiry are verified first (`401`), then the bound `GrantEpoch`
//!    (`403`, and only reachable once the signature already proved genuine).
//! 3. The token's `(target, schema)` scope must cover the requested Thing (`403`). An unknown
//!    or out-of-scope `source_id` is also `403`, so an authenticated caller cannot probe for
//!    sources it does not hold a Grant for.
//! 4. A live [`GrantCheck`](totem_core::GrantCheck) for `BusAction::Receive` must evaluate to
//!    `Allow` (`403`); a `Deny`, `Ask` or "no matching grant" all fail closed.
//! 5. The principal's `GrantEpoch` is watched *before* the upstream connection opens, and a
//!    re-authorization sweep runs every [`MediaProxyConfig::recheck_interval`] and before
//!    every forwarded chunk. Revocation, token expiry, Grant TTL expiry, a non-revoking
//!    `Deny`, Path renaming or hardware replacement, source unregistration, and a stopping
//!    server all tear an in-flight stream down immediately, mid-chunk.
//!
//! # Upstream safety
//!
//! Registered upstream URLs are validated against an
//! [`EgressPolicy`](totem_adapter_sdk::EgressPolicy) when they are registered and again
//! immediately before connecting. The concurrency permit is taken only after both the
//! authentication and the egress check succeed. The streaming client never follows
//! redirects, re-validates every resolved address at connect time (defeating DNS rebinding),
//! bounds the response-header and body-idle waits, and strips URLs from transport errors so
//! upstream credentials never reach a client or a log line.
//!
//! A `multipart/x-mixed-replace` response keeps its validated RFC 2046 `boundary` parameter;
//! one without a usable boundary is answered `502` rather than silently mangled.
//!
//! # Vocabulary
//!
//! Everything here is expressed with Totem's primitives: an Adapter owns the proxy, a Thing
//! is mounted at a Path, media availability is a Schema (`media.stream@1`), and access is a
//! Grant over an Event. A "source" is only a local alias for one registered upstream camera.

#![forbid(unsafe_code)]

mod adapter;
mod error;
mod metrics;
mod server;
mod source;
mod upstream;

pub use adapter::MediaProxyAdapter;
pub use error::{MediaProxyError, MediaProxyResult};
pub use metrics::{MediaProxyMetrics, MediaProxyMetricsSnapshot};
pub use server::{
    BoundMediaProxy, MediaProxyConfig, MediaProxyServer, MediaProxyState,
    DEFAULT_CLIENT_WRITE_TIMEOUT, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_CONCURRENT_STREAMS,
    DEFAULT_MAX_HLS_SEGMENT_BYTES, DEFAULT_RECHECK_INTERVAL, DEFAULT_STREAM_CHANNEL_CAPACITY,
    DEFAULT_UPSTREAM_HEADER_TIMEOUT, DEFAULT_UPSTREAM_IDLE_TIMEOUT, MAX_MULTIPART_BOUNDARY_LEN,
    MAX_STREAM_CHANNEL_CAPACITY, MIN_STREAM_CHANNEL_CAPACITY,
};
pub use source::{
    is_valid_source_id, media_stream_schema, media_stream_schema_name, validate_hls_segment,
    MediaSource, MediaSourceRegistry, MediaStreamKind, ALLOWED_HLS_EXTENSIONS, MAX_HLS_SEGMENT_LEN,
    MAX_SOURCE_ID_LEN, MEDIA_STREAM_SCHEMA,
};
