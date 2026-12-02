//! Errors surfaced by the capability-injecting interpreters.
//!
//! Every failure an interpreter can report is one of these variants. The variants name the
//! layer that failed (`Core`, `Manifest`, `Vault`, `Algebra`) or the host-side safety check
//! that rejected an adapter's request (`InvalidBinding`, `HttpSpecViolation`, `Transport`),
//! so a caller can tell "the bus said no" from "the adapter asked for something unsafe".

use thiserror::Error;
use totem_adapter_vault::VaultError;
use totem_algebra::AlgebraError;
use totem_core::{CoreError, ManifestError};

/// Failure returned while binding, validating or running a pure adapter.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// The core bus, path tree or grant table rejected the operation.
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    /// The assembled [`totem_core::AdapterManifest`] failed validation.
    #[error("manifest error: {0}")]
    Manifest(#[from] ManifestError),

    /// The egress broker or vault rejected an outbound request.
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),

    /// The pure adapter algebra rejected a value or a response.
    #[error("algebra error: {0}")]
    Algebra(#[from] AlgebraError),

    /// A host binding was missing, malformed or internally inconsistent.
    #[error("invalid binding: {message}")]
    InvalidBinding {
        /// Human-readable reason, safe to log.
        message: String,
    },

    /// A request the adapter described would leave the origin the host granted it.
    #[error("http spec violation: {message}")]
    HttpSpecViolation {
        /// Human-readable reason, safe to log.
        message: String,
    },

    /// A stream transport failed while receiving or sending a frame.
    #[error("transport error: {message}")]
    Transport {
        /// Human-readable reason, safe to log.
        message: String,
    },
}

impl RuntimeError {
    /// Builds an [`RuntimeError::InvalidBinding`].
    pub(crate) fn invalid_binding(message: impl Into<String>) -> Self {
        Self::InvalidBinding {
            message: message.into(),
        }
    }

    /// Builds an [`RuntimeError::HttpSpecViolation`].
    pub(crate) fn spec_violation(message: impl Into<String>) -> Self {
        Self::HttpSpecViolation {
            message: message.into(),
        }
    }

    /// Builds an [`RuntimeError::Transport`].
    pub(crate) fn transport(message: impl Into<String>) -> Self {
        Self::Transport {
            message: message.into(),
        }
    }

    /// Converts into the [`CoreError`] that `Adapter::run` must return, preserving the core
    /// error unchanged so bus failures are not hidden behind a wrapper string.
    pub(crate) fn into_core(self) -> CoreError {
        match self {
            Self::Core(err) => err,
            other => CoreError::Adapter(other.to_string()),
        }
    }
}
