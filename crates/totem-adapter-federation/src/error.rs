//! Error types for the Totem federation adapter.

use thiserror::Error;
use totem_adapter_sdk::totem_core::CoreError;

/// Errors produced by federation wire framing, transport, handshake, or bridge enforcement.
#[derive(Debug, Error)]
pub enum FederationError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("wire framing error: {0}")]
    Wire(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("handshake failed: {0}")]
    Handshake(String),

    #[error("federation loop detected: {0}")]
    LoopDetected(String),

    #[error("peer disconnected")]
    Disconnected,
}
