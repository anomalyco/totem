//! `totem-wasm-host`: Wasmtime Component Model (WIT) and core module sandbox host for Totem.
//!
//! Enforces:
//! - Exfiltration Triangle validation via `totem_core::AdapterManifest::validate`
//! - Fuel-metered CPU caps (deterministically kills infinite loops without hanging the host)
//! - Linear memory, table, and instance caps via `wasmtime::StoreLimits`
//! - Deny-by-default host imports (zero ambient WASI filesystem, socket, or environment access)
//! - Event emission bridged strictly through `totem_core::AdapterContext`
//! - Outbound HTTP and HMAC-SHA256 signing routed strictly through `totem_adapter_vault::EgressBroker`

pub mod adapter;
pub mod error;
pub mod limits;
pub mod runtime;
pub mod state;
pub mod wit_bindings;

pub use adapter::WasmAdapter;
pub use error::WasmHostError;
pub use limits::SandboxLimits;
pub use runtime::{
    CompiledAdapter, CoreHmacRequest, CoreHttpHeader, CoreHttpRequest, CoreHttpResponse,
    WasmInstance, WasmRuntime,
};
pub use state::{AdapterLogEntry, HostCallError, HostState};
