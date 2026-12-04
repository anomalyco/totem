//! Error types for the clean-room Home Assistant WebSocket bridge adapter.

use thiserror::Error;
use totem_adapter_sdk::totem_core::CoreError;

/// Errors produced by the Home Assistant bridge transport, protocol, or projection engine.
///
/// Secret token material is never included in any error variant or display message.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("websocket transport error: {0}")]
    Transport(String),

    #[error("home assistant authentication rejected: {0}")]
    AuthRejected(String),

    #[error("home assistant protocol error: {0}")]
    Protocol(String),

    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("websocket disconnected: {0}")]
    Disconnected(String),

    #[error("home assistant service call rejected ({code}): {message}")]
    ServiceRejected { code: String, message: String },

    #[error("unsupported projection or request payload: {0}")]
    UnsupportedProjection(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("totem core error: {0}")]
    Core(#[from] CoreError),
}
