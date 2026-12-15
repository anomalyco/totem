//! Unified error types for `wrath-adapter-sdk`.

use thiserror::Error;
use wrath_core::{CoreError, ManifestError};

/// Result alias used throughout `wrath-adapter-sdk`.
pub type SdkResult<T> = Result<T, SdkError>;

/// Errors produced by SDK runtime helpers, protocol clients, and request handlers.
#[derive(Debug, Error)]
pub enum SdkError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),

    #[error("json serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("outbound egress denied: {0}")]
    EgressDenied(String),

    #[error("http status {status}: {detail}")]
    HttpStatus { status: u16, detail: String },

    #[error("http transport error: {0}")]
    HttpTransport(String),

    #[error("payload exceeded maximum size of {limit} bytes")]
    PayloadTooLarge { limit: usize, actual: Option<usize> },

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("tls configuration or handshake error: {0}")]
    Tls(String),

    #[error("transport disconnected: {0}")]
    Disconnected(String),

    #[error("handler error ({code}): {message}")]
    Handler { code: String, message: String },

    #[error("{message}")]
    Plain { code: String, message: String },
}

impl SdkError {
    /// Creates a structured request-handler error that maps cleanly to an `adapter.error@1` response.
    pub fn handler(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Handler {
            code: code.into(),
            message: message.into(),
        }
    }

    /// A request refusal already worded for a person. The reply carries the code
    /// separately, so the message needs no diagnostic prefix.
    pub fn plain(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Plain {
            code: code.into(),
            message: message.into(),
        }
    }

    /// An error already worded for the person who owns the device: the hub shows `message` as
    /// written when the integration cannot start or reach its device.
    ///
    /// Use it for a reason the person can act on (a sign-in that is missing, a key in a form
    /// the device cannot use); say what is wrong and what to do, in the hub's own words, and
    /// never include a secret.
    pub fn for_people(message: impl Into<String>) -> Self {
        Self::Core(CoreError::Adapter(message.into()))
    }

    /// Returns a concise machine-readable error code for correlated error responses.
    pub fn error_code(&self) -> &str {
        match self {
            Self::Handler { code, .. } | Self::Plain { code, .. } => code.as_str(),
            Self::Core(CoreError::Denied(_)) => "denied",
            Self::Core(CoreError::RateLimited { .. }) => "rate_limited",
            Self::Core(CoreError::PathNotFound(_)) => "path_not_found",
            Self::Core(CoreError::SchemaNotFound(_)) => "schema_not_found",
            Self::Core(_) => "core_error",
            Self::Manifest(_) => "manifest_error",
            Self::Json(_) => "invalid_payload",
            Self::Io(_) => "io_error",
            Self::InvalidUrl(_) => "invalid_url",
            Self::EgressDenied(_) => "egress_denied",
            Self::HttpStatus { .. } => "http_status",
            Self::HttpTransport(_) => "http_transport",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::Protocol(_) => "protocol_error",
            Self::Timeout(_) => "timeout",
            Self::Tls(_) => "tls_error",
            Self::Disconnected(_) => "disconnected",
        }
    }
}

impl From<SdkError> for CoreError {
    fn from(err: SdkError) -> Self {
        match err {
            SdkError::Core(core) => core,
            SdkError::Manifest(manifest) => CoreError::Manifest(manifest),
            other => CoreError::Adapter(other.to_string()),
        }
    }
}
