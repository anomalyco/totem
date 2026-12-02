//! Error type for the diagnostics adapter.
//!
//! Every fallible operation in this crate returns [`DiagnosticsResult`]. Errors convert into
//! `totem_adapter_sdk::SdkError` as a structured handler error, so a failed
//! `diagnostics.export.request@1` is answered with a correlated `adapter.error@1` response
//! carrying the stable [`DiagnosticsError::code`].

use totem_adapter_sdk::SdkError;

/// Result alias for every fallible diagnostics operation.
pub type DiagnosticsResult<T> = Result<T, DiagnosticsError>;

/// Every failure the diagnostics adapter can report.
///
/// The variants are deliberately coarse: they name the stage that refused the operation, and
/// the payload is a human-readable detail that is safe to put on the bus (it never contains a
/// secret, an event payload or a local path).
#[derive(Debug, thiserror::Error)]
pub enum DiagnosticsError {
    /// The configuration was rejected before the adapter started
    /// (for example an unusable [`crate::liveness::LivenessPolicy`]).
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// An inbound `diagnostics.export.request@1` payload could not be honoured.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// The serialized support bundle exceeded the configured hard byte cap.
    #[error("diagnostics bundle exceeds limit: {0}")]
    BundleTooLarge(String),

    /// The exporter's own secret detector still matched the produced JSON.
    ///
    /// This is the fail-closed path: the bundle is refused rather than emitted.
    #[error("redaction self-check failed: {0}")]
    RedactionFailed(String),

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serde(String),

    /// The operation was refused by policy.
    #[error("operation rejected: {0}")]
    Rejected(String),
}

impl DiagnosticsError {
    /// Returns the stable machine-readable code used for `adapter.error@1` responses.
    ///
    /// Codes are lowercase `snake_case` and never change for a given variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "invalid_config",
            Self::InvalidRequest(_) => "invalid_request",
            Self::BundleTooLarge(_) => "bundle_too_large",
            Self::RedactionFailed(_) => "redaction_failed",
            Self::Serde(_) => "serialization_error",
            Self::Rejected(_) => "rejected",
        }
    }
}

impl From<DiagnosticsError> for SdkError {
    fn from(err: DiagnosticsError) -> Self {
        SdkError::handler(err.code(), err.to_string())
    }
}

impl From<serde_json::Error> for DiagnosticsError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serde(err.to_string())
    }
}
