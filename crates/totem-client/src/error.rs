//! Errors produced by [`crate::TotemClient`].
//!
//! The error surface is deliberately free of secrets: the Bearer capability token is
//! validated at construction time and never embedded in any variant. `reqwest::Error`
//! only carries the request URL (never the `Authorization` header), so
//! [`ClientError::Transport`] cannot leak a token through `Debug` or `Display`.

use thiserror::Error;

/// Errors returned by [`crate::TotemClient`].
#[derive(Debug, Error)]
pub enum ClientError {
    /// The configured base URL is not a valid `http`/`https` origin.
    #[error("invalid base URL: {0}")]
    InvalidBaseUrl(String),

    /// A configuration value (capability token) cannot be used as an HTTP header value.
    #[error("invalid header value: {0}")]
    InvalidHeader(String),

    /// The operation requires a capability token and none was configured.
    ///
    /// Deliberately surface-neutral: this error reaches both CLI stderr and MCP tool
    /// results, so it must not name a CLI flag or environment variable.
    #[error("missing capability token")]
    MissingToken,

    /// The HTTP transport failed (connection, TLS, timeout, body read).
    ///
    /// `reqwest::Error` renders only the request URL, never request headers, so the
    /// Bearer token cannot appear in its `Debug` or `Display` output.
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// An operation exceeded its configured deadline (for example the SSE handshake).
    #[error("timed out: {0}")]
    Timeout(String),

    /// The server answered with a non-success status and an API error envelope.
    #[error("server returned HTTP {status} ({code}): {message}")]
    Api {
        /// HTTP status code returned by the server.
        status: u16,
        /// Stable machine-readable error code from the API envelope.
        code: String,
        /// Human-readable error message from the API envelope.
        message: String,
    },

    /// A response body could not be read within limits or deserialized.
    #[error("failed to decode server response: {0}")]
    Decode(String),

    /// The SSE stream could not be parsed within the configured limits.
    #[error("SSE stream parse error: {0}")]
    Sse(String),

    /// The server revoked the event stream (for example after a grant epoch change).
    #[error("event stream revoked by server: {reason}")]
    StreamRevoked {
        /// Server-supplied revocation reason.
        reason: String,
    },
}

impl ClientError {
    /// Returns the HTTP status carried by [`ClientError::Api`], if any.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns the stable API error code carried by [`ClientError::Api`], if any.
    pub fn api_code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => Some(code.as_str()),
            _ => None,
        }
    }
}
