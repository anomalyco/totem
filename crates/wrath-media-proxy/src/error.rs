//! Errors raised while registering media sources or building the proxy.
//!
//! Every message is deliberately generic: no upstream URL, query string, embedded credential
//! or private camera header may appear in an error, a response body or a log line.

use thiserror::Error;

/// Result alias for media-proxy construction and registration.
pub type MediaProxyResult<T> = Result<T, MediaProxyError>;

/// Fail-closed error type for the media proxy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MediaProxyError {
    /// A source id must be 1 to 64 ASCII characters of `[A-Za-z0-9_-]`.
    #[error("source id must be 1 to 64 ASCII characters of [A-Za-z0-9_-]")]
    InvalidSourceId,
    /// The upstream URL must be absolute and use `http` or `https`.
    #[error("upstream URL must be an absolute http or https URL")]
    InvalidUpstreamUrl,
    /// Credentials must travel in upstream auth headers, never inside a URL.
    #[error("upstream URL must not embed credentials")]
    EmbeddedCredentials,
    /// The URL was rejected by the egress policy (private CIDR list or metadata block).
    #[error("upstream URL was rejected by the egress policy")]
    EgressDenied,
    /// A configured upstream auth header name or value was not a valid HTTP header.
    #[error("upstream auth header is not a valid HTTP header")]
    InvalidUpstreamHeader,
    /// Another source already uses this id.
    #[error("a media source with this id is already registered")]
    SourceAlreadyRegistered,
    /// No source is registered under this id.
    #[error("unknown media source")]
    SourceNotFound,
    /// An HLS segment name failed validation (length, charset, traversal or extension).
    #[error("HLS segment name is not permitted")]
    InvalidSegment,
    /// The HLS segment route was used for a source that is not an `Hls` source.
    #[error("media source is not an HLS source")]
    NotHlsSource,
    /// The hardened streaming client could not be built.
    #[error("failed to build the upstream streaming client")]
    UpstreamClient,
    /// The supplied manifest failed validation before the proxy would run under it.
    #[error("adapter manifest is not valid")]
    InvalidManifest,
    /// The manifest's `SandboxCapability::Egress` rule does not match the configured policy.
    #[error("manifest egress sandbox does not match the configured egress policy")]
    ManifestEgressMismatch,
}
