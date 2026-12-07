//! Core error and rejection types for Totem.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

/// Machine-readable reason the bus synthetically rejected a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum RejectionReason {
    /// No active route with receive permission matched the request target and schema.
    NoRoute,
    /// Access was denied by the grant table or an explicit approval denial.
    Denied { detail: String },
    /// No response arrived before the request deadline elapsed.
    Timeout,
    /// Causality hop budget reached zero or the bus was already visited.
    LoopDetected { detail: String },
    /// Grant rate limit or cooldown was exceeded.
    RateLimited { retry_after_ms: u64 },
}

/// Manifest validation errors enforced before any adapter may start.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ManifestError {
    #[error("adapter manifest must have a non-empty name")]
    EmptyName,
    #[error("adapter manifest must have a non-empty version")]
    EmptyVersion,
    #[error(
        "exfiltration triangle violation: direct secret '{secret_handle}' cannot be combined with internet egress '{egress}'"
    )]
    ExfiltrationTriangleViolation {
        secret_handle: String,
        egress: String,
    },
    #[error(
        "an adapter that sends datagrams on the local network cannot also reach the internet ('{egress}'): local datagrams never stack with internet egress"
    )]
    LocalNetworkAndInternetEgress { egress: String },
    #[error("invalid manifest configuration: {0}")]
    Invalid(String),
    /// A profile of traits is not one the hub can mount; the message is one plain sentence.
    #[error("{0}")]
    InvalidDeviceProfile(String),
}

/// Errors returned by `totem-core` operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("invalid path glob '{glob}': {reason}")]
    InvalidPathGlob { glob: String, reason: String },

    #[error("invalid schema name '{name}': {reason}")]
    InvalidSchemaName { name: String, reason: String },

    #[error("path already mounted: {0}")]
    PathAlreadyMounted(String),

    #[error("path not found: {0}")]
    PathNotFound(String),

    #[error("thing not found: {0}")]
    ThingNotFound(String),

    #[error("schema conflict for '{0}': already registered with a different definition")]
    SchemaConflict(String),

    #[error("schema not registered: '{0}'")]
    SchemaNotFound(String),

    #[error("permission denied: {0}")]
    Denied(String),

    #[error("rate limited; retry after {retry_after_ms}ms")]
    RateLimited { retry_after_ms: u64 },

    #[error("reliable route queue full: {0}")]
    QueueFull(String),

    #[error("resource limit exceeded: {0}")]
    ResourceExhausted(String),

    #[error("loop detected: {0}")]
    LoopDetected(String),

    #[error("request requires EventKind::Request")]
    NotARequest,

    #[error("invalid capability token: {0}")]
    InvalidToken(String),

    #[error("invalid approval for '{approval_id}': {reason}")]
    InvalidApproval { approval_id: Uuid, reason: String },

    #[error("pending approval not found: {0}")]
    ApprovalNotFound(Uuid),

    #[error("manifest validation failed: {0}")]
    Manifest(#[from] ManifestError),

    #[error("policy self-elevation forbidden: {0}")]
    PolicySelfElevation(String),

    #[error("adapter error: {0}")]
    Adapter(String),
}
