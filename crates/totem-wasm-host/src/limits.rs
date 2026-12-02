//! Deterministic CPU fuel, host-call fuel, heap caps, and memory/table resource limits
//! for sandboxed WASM adapters.

use std::time::Duration;

use wasmtime::{StoreLimits, StoreLimitsBuilder};

/// Resource caps enforced on every sandboxed WASM adapter `Store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Maximum Wasmtime fuel budget granted per guest invocation (`init` or `on_event`).
    /// Deterministically terminates infinite loops and host-call floods without hanging the host.
    pub fuel_per_call: u64,
    /// Base fuel burned on every host call crossing the sandbox boundary.
    pub base_host_call_fuel: u64,
    /// Additional fuel burned per byte transferred on any host call (`log`, `bus_emit`, `http_fetch`, `hmac_sha256`).
    pub fuel_per_host_byte: u64,
    /// Maximum linear memory size in bytes allowed for the guest store.
    pub max_memory_bytes: usize,
    /// Maximum number of WebAssembly tables allowed.
    pub max_tables: usize,
    /// Maximum elements per WebAssembly table.
    pub max_table_elements: usize,
    /// Maximum WebAssembly instances per store.
    pub max_instances: usize,
    /// Maximum linear memories per store.
    pub max_memories: usize,
    /// Maximum bytes captured per guest log call.
    pub max_log_bytes: usize,
    /// Maximum number of log entries retained in the host ring buffer (`VecDeque`).
    pub max_log_entries: usize,
    /// Maximum distinct Things cached/registered by a single sandboxed adapter instance.
    pub max_cached_things: usize,
    /// Maximum bytes a guest may request for a single host HTTP/emit call payload.
    pub max_host_call_bytes: usize,
    /// Number of failures on a single event before acking & dropping it as a poison pill
    /// (re-instantiating the WASM sandbox rather than killing the adapter).
    pub max_event_failures_before_drop: u32,
    /// Maximum number of WASI Component Model resource handles (`ResourceTable`) per sandbox store.
    pub max_wasi_resources: usize,
    /// Wall-clock timeout per guest invocation (`init` or `on_event`) preventing WASI poll/sleep hangs.
    pub call_timeout: Duration,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            fuel_per_call: 2_000_000,
            base_host_call_fuel: 500,
            fuel_per_host_byte: 2,
            max_memory_bytes: 16 * 1024 * 1024, // 16 MiB
            max_tables: 10,
            max_table_elements: 10_000,
            max_instances: 16,
            max_memories: 2,
            max_log_bytes: 4096,
            max_log_entries: 256,
            max_cached_things: 1024,
            max_host_call_bytes: 2 * 1024 * 1024, // 2 MiB
            max_event_failures_before_drop: 1,
            max_wasi_resources: 256,
            call_timeout: Duration::from_secs(30),
        }
    }
}

impl SandboxLimits {
    /// Computes the fuel cost charged for a host call touching `byte_count` bytes.
    pub fn host_call_fuel_cost(&self, byte_count: usize) -> u64 {
        self.base_host_call_fuel
            .saturating_add((byte_count as u64).saturating_mul(self.fuel_per_host_byte))
    }

    /// Builds a Wasmtime [`StoreLimits`] limiter from this configuration.
    pub fn build_store_limits(&self) -> StoreLimits {
        StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .tables(self.max_tables)
            .table_elements(self.max_table_elements)
            .instances(self.max_instances)
            .memories(self.max_memories)
            .trap_on_grow_failure(false)
            .build()
    }
}
