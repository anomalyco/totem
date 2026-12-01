//! Error types for the Wasmtime adapter sandbox host.

use thiserror::Error;
use totem_core::{CoreError, ManifestError};

/// Errors produced while validating, compiling, instantiating, or running a WASM adapter.
#[derive(Debug, Error)]
pub enum WasmHostError {
    #[error("manifest validation failed: {0}")]
    Manifest(#[from] ManifestError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("WASM compilation failed: {0}")]
    Compilation(String),

    #[error("WASM instantiation failed (denied import or resource limit): {0}")]
    Instantiation(String),

    #[error("WASM adapter exceeded CPU fuel limit ({fuel_limit} fuel units)")]
    FuelExhausted { fuel_limit: u64 },

    #[error("WASM adapter exceeded linear memory or resource limit: {0}")]
    ResourceLimit(String),

    #[error("WASM guest trapped: {0}")]
    Trap(String),

    #[error("WASM guest returned adapter error [{code}]: {message}")]
    GuestError { code: String, message: String },

    #[error("WASM guest missing required export '{0}'")]
    MissingExport(String),

    #[error("host runtime error: {0}")]
    Runtime(String),
}
