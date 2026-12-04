//! Wasmtime sandbox runtime supporting both WebAssembly Component Model (WIT)
//! adapters and core WebAssembly modules with fuel metering (including byte-proportional
//! host-call fuel), memory caps, provenance preservation, and deny-by-default imports.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use totem_adapter_vault::{EgressBroker, EgressRequest};
use totem_core::{AdapterContext, AdapterManifest, Event, Path, ThingId};
use wasmtime::component::{Component, HasData, HasSelf, Linker as ComponentLinker, ResourceTable};
use wasmtime::{Caller, Config, Engine, Instance, Linker, Memory, Module, Store, Trap};
use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
use wasmtime_wasi::clocks::{WasiClocks, WasiClocksView as _};
use wasmtime_wasi::WasiView;

use crate::error::WasmHostError;
use crate::limits::SandboxLimits;
use crate::state::{AdapterLogEntry, HostCallError, HostState};
use crate::wit_bindings;

/// WebAssembly binary magic + component layer header (`\0asm\x0d\x00\x01\x00`).
const COMPONENT_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

/// Number of fuel units between cooperative async yields back to the Tokio runtime.
/// Ensures tight guest CPU or WASI call loops can always be preempted by `call_timeout`
/// and `Supervisor::stop_adapter` shutdown signals without starving Tokio worker threads.
const FUEL_ASYNC_YIELD_INTERVAL: u64 = 10_000;

/// Compiled WebAssembly adapter artifact ready for sandboxed instantiation.
#[derive(Clone)]
pub enum CompiledAdapter {
    /// WebAssembly Component Model artifact conforming to `wit/totem-adapter.wit`.
    Component(Component),
    /// Core WebAssembly module speaking the `totem_host` ABI.
    CoreModule(Module),
}

/// Header item passed across the core-module `totem_host::http_fetch` import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreHttpHeader {
    pub name: String,
    pub value: String,
}

/// JSON request payload passed across the core-module `totem_host::http_fetch` import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<CoreHttpHeader>,
    #[serde(default)]
    pub body_b64: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// JSON response payload returned across the core-module `totem_host::http_fetch` import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreHttpResponse {
    pub status: u16,
    pub headers: Vec<CoreHttpHeader>,
    pub body_utf8: String,
    pub body_b64: String,
}

/// JSON request payload passed across the core-module `totem_host::hmac_sha256` import.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreHmacRequest {
    pub secret_handle: String,
    pub target_host: String,
    pub payload_b64: String,
}

/// Shared Wasmtime engine configured with fuel metering and Component Model support.
#[derive(Clone)]
pub struct WasmRuntime {
    engine: Engine,
}

impl WasmRuntime {
    /// Creates a hardened Wasmtime runtime engine with fuel metering enabled.
    pub fn new() -> Result<Self, WasmHostError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.wasm_component_model(true);

        let engine = Engine::new(&config)
            .map_err(|e| WasmHostError::Runtime(format!("failed creating Wasmtime engine: {e}")))?;
        Ok(Self { engine })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Compiles binary `.wasm` or text `.wat` bytes, auto-detecting Component vs Core Module.
    pub fn compile(&self, bytes_or_wat: &[u8]) -> Result<CompiledAdapter, WasmHostError> {
        if is_component_input(bytes_or_wat) {
            let component = Component::new(&self.engine, bytes_or_wat)
                .map_err(|e| WasmHostError::Compilation(format!("{e:#}")))?;
            Ok(CompiledAdapter::Component(component))
        } else {
            let module = Module::new(&self.engine, bytes_or_wat)
                .map_err(|e| WasmHostError::Compilation(format!("{e:#}")))?;
            Ok(CompiledAdapter::CoreModule(module))
        }
    }

    /// Compiles a WebAssembly Component explicitly against `totem:adapter@0.1.0`.
    pub fn compile_component(&self, bytes_or_wat: &[u8]) -> Result<CompiledAdapter, WasmHostError> {
        let component = Component::new(&self.engine, bytes_or_wat)
            .map_err(|e| WasmHostError::Compilation(format!("{e:#}")))?;
        Ok(CompiledAdapter::Component(component))
    }

    /// Compiles a core WebAssembly module (binary `.wasm` or `.wat`).
    pub fn compile_core_module(&self, bytes_or_wat: &[u8]) -> Result<CompiledAdapter, WasmHostError> {
        let module = Module::new(&self.engine, bytes_or_wat)
            .map_err(|e| WasmHostError::Compilation(format!("{e:#}")))?;
        Ok(CompiledAdapter::CoreModule(module))
    }

    /// Resolves every import of `compiled` against the host's linker without running it.
    ///
    /// `Ok` means the artifact's imports are all linked, so instantiation cannot fail for a
    /// missing import; it says nothing about the artifact's exports or behaviour.
    pub fn check_links(&self, compiled: &CompiledAdapter) -> Result<(), WasmHostError> {
        match compiled {
            CompiledAdapter::Component(component) => component_linker(&self.engine)?
                .instantiate_pre(component)
                .map(|_| ())
                .map_err(|e| WasmHostError::Instantiation(format!("{e:#}"))),
            CompiledAdapter::CoreModule(module) => core_linker(&self.engine)?
                .instantiate_pre(module)
                .map(|_| ())
                .map_err(|e| WasmHostError::Instantiation(format!("{e:#}"))),
        }
    }

    /// Validates `manifest` against `totem-core`'s Exfiltration Triangle rule and
    /// instantiates a sandboxed WASM adapter with fuel metering, memory limits, and
    /// deny-by-default host imports.
    pub async fn instantiate(
        &self,
        compiled: &CompiledAdapter,
        manifest: AdapterManifest,
        ctx: AdapterContext,
        broker: Arc<EgressBroker>,
        limits: SandboxLimits,
        initial_things: HashMap<Path, ThingId>,
    ) -> Result<WasmInstance, WasmHostError> {
        // Enforce Exfiltration Triangle and manifest invariants BEFORE instantiation.
        manifest.validate()?;

        let host_state = HostState::new(manifest, ctx, broker, limits, initial_things);
        let mut store = Store::new(&self.engine, host_state);
        store.limiter(|state| &mut state.store_limits);
        store
            .set_fuel(limits.fuel_per_call)
            .map_err(|e| WasmHostError::Runtime(format!("failed setting initial fuel: {e}")))?;
        store
            .fuel_async_yield_interval(Some(FUEL_ASYNC_YIELD_INTERVAL))
            .map_err(|e| {
                WasmHostError::Runtime(format!("failed setting fuel async yield interval: {e}"))
            })?;

        match compiled {
            CompiledAdapter::Component(component) => {
                // Deny-by-default: link `totem:adapter/host@0.1.0` plus ONLY the minimal
                // zero-ambient-authority WASI p2 runtime interfaces required by Rust
                // `wasm32-wasip2` components (empty env/args, closed stdin, sink stdio,
                // non-TTY terminal, monotonic-clock, io). `wasi:filesystem/*`,
                // `wasi:sockets/*`, `wasi:http/*`, `wasi:random/*`, and `wasi:clocks/wall-clock`
                // are NEVER linked.
                let linker = component_linker(&self.engine)?;

                let instance = match tokio::time::timeout(
                    limits.call_timeout,
                    wit_bindings::Adapter::instantiate_async(&mut store, component, &linker),
                )
                .await
                {
                    Ok(inner) => inner
                        .map_err(|e| classify_instantiation_error(e, limits.fuel_per_call))?,
                    Err(_) => {
                        return Err(WasmHostError::Trap(format!(
                            "guest component instantiation exceeded wall-clock timeout ({:?})",
                            limits.call_timeout
                        )));
                    }
                };

                Ok(WasmInstance {
                    store,
                    limits,
                    kind: InstanceKind::Component(instance),
                    poisoned: false,
                })
            }
            CompiledAdapter::CoreModule(module) => {
                // Deny-by-default: link ONLY the explicit `totem_host` capability bridge.
                let linker = core_linker(&self.engine)?;

                let instance = match tokio::time::timeout(
                    limits.call_timeout,
                    linker.instantiate_async(&mut store, module),
                )
                .await
                {
                    Ok(inner) => inner
                        .map_err(|e| classify_instantiation_error(e, limits.fuel_per_call))?,
                    Err(_) => {
                        return Err(WasmHostError::Trap(format!(
                            "guest core module instantiation exceeded wall-clock timeout ({:?})",
                            limits.call_timeout
                        )));
                    }
                };

                Ok(WasmInstance {
                    store,
                    limits,
                    kind: InstanceKind::CoreModule(instance),
                    poisoned: false,
                })
            }
        }
    }
}

enum InstanceKind {
    Component(wit_bindings::Adapter),
    CoreModule(Instance),
}

/// Live sandboxed WebAssembly adapter instance with per-call fuel metering.
pub struct WasmInstance {
    store: Store<HostState>,
    limits: SandboxLimits,
    kind: InstanceKind,
    /// Set once a trap, fuel exhaustion, resource limit, or wall-clock timeout occurs,
    /// preventing reuse of a potentially half-mutated guest instance until re-instantiation.
    poisoned: bool,
}

impl WasmInstance {
    /// Returns `true` if this instance trapped, exhausted fuel, hit a resource limit,
    /// or timed out and must be re-instantiated before handling further calls.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn ensure_not_poisoned(&self) -> Result<(), WasmHostError> {
        if self.poisoned {
            return Err(WasmHostError::Trap(
                "WASM instance poisoned after previous trap, fuel exhaustion, resource limit, or timeout; re-instantiation required".to_string(),
            ));
        }
        Ok(())
    }

    fn record_call_outcome(&mut self, outcome: &Result<(), WasmHostError>) {
        if matches!(
            outcome,
            Err(WasmHostError::Trap(_)
                | WasmHostError::FuelExhausted { .. }
                | WasmHostError::ResourceLimit(_))
        ) {
            self.poisoned = true;
        }
    }

    /// Invokes the guest's `init` export under a fresh CPU fuel budget and wall-clock timeout.
    pub async fn call_init(&mut self) -> Result<(), WasmHostError> {
        self.ensure_not_poisoned()?;
        self.reset_fuel()?;
        self.store.data_mut().begin_call(None);
        let outcome = self.call_init_inner().await;
        self.store.data_mut().end_call();
        self.record_call_outcome(&outcome);
        outcome
    }

    async fn call_init_inner(&mut self) -> Result<(), WasmHostError> {
        let fuel_limit = self.limits.fuel_per_call;
        let call_timeout = self.limits.call_timeout;

        match &self.kind {
            InstanceKind::Component(adapter) => {
                let res = match tokio::time::timeout(call_timeout, adapter.call_init(&mut self.store))
                    .await
                {
                    Ok(inner) => inner.map_err(|e| classify_call_error(e, fuel_limit)),
                    Err(_) => Err(WasmHostError::Trap(format!(
                        "guest init exceeded wall-clock call timeout ({call_timeout:?})"
                    ))),
                };
                self.reconcile_component_host_fuel(fuel_limit)?;
                match res? {
                    Ok(()) => Ok(()),
                    Err(err) => Err(WasmHostError::GuestError {
                        code: err.code,
                        message: err.message,
                    }),
                }
            }
            InstanceKind::CoreModule(instance) => {
                let init_fn = instance
                    .get_typed_func::<(), i32>(&mut self.store, "init")
                    .map_err(|_| WasmHostError::MissingExport("init".to_string()))?;
                let code = match tokio::time::timeout(
                    call_timeout,
                    init_fn.call_async(&mut self.store, ()),
                )
                .await
                {
                    Ok(inner) => inner.map_err(|e| classify_call_error(e, fuel_limit))?,
                    Err(_) => {
                        return Err(WasmHostError::Trap(format!(
                            "guest init exceeded wall-clock call timeout ({call_timeout:?})"
                        )));
                    }
                };
                if code == 0 {
                    Ok(())
                } else {
                    Err(WasmHostError::GuestError {
                        code: format!("exit_{code}"),
                        message: format!("guest init returned non-zero status {code}"),
                    })
                }
            }
        }
    }

    /// Dispatches a routed `totem_core::Event` to the guest's `on-event` / `on_event` export
    /// under a fresh CPU fuel budget and wall-clock timeout, preserving monotonic causality
    /// & provenance for all guest `bus_emit` calls made during the handler.
    pub async fn call_on_event(&mut self, event: &Event) -> Result<(), WasmHostError> {
        self.ensure_not_poisoned()?;
        self.reset_fuel()?;
        self.store.data_mut().begin_call(Some(event.clone()));
        let outcome = self.call_on_event_inner(event).await;
        self.store.data_mut().end_call();
        self.record_call_outcome(&outcome);
        outcome
    }

    async fn call_on_event_inner(&mut self, event: &Event) -> Result<(), WasmHostError> {
        let fuel_limit = self.limits.fuel_per_call;
        let call_timeout = self.limits.call_timeout;

        match &self.kind {
            InstanceKind::Component(adapter) => {
                let envelope = wit_bindings::totem::adapter::types::EventEnvelope {
                    id: event.id.to_string(),
                    thing_id: event.thing_id.to_string(),
                    path: event.path.to_string(),
                    schema: event.schema.to_string(),
                    timestamp: event.timestamp.to_rfc3339(),
                    payload_json: event.payload.to_string(),
                    trace_id: event.causality.trace_id.to_string(),
                    caused_by: event.causality.caused_by.map(|id| id.to_string()),
                    emitter: event.emitter.to_string(),
                };

                let res = match tokio::time::timeout(
                    call_timeout,
                    adapter.call_on_event(&mut self.store, &envelope),
                )
                .await
                {
                    Ok(inner) => inner.map_err(|e| classify_call_error(e, fuel_limit)),
                    Err(_) => Err(WasmHostError::Trap(format!(
                        "guest on_event exceeded wall-clock call timeout ({call_timeout:?})"
                    ))),
                };
                self.reconcile_component_host_fuel(fuel_limit)?;
                match res? {
                    Ok(()) => Ok(()),
                    Err(err) => Err(WasmHostError::GuestError {
                        code: err.code,
                        message: err.message,
                    }),
                }
            }
            InstanceKind::CoreModule(instance) => {
                let Ok(on_event_fn) =
                    instance.get_typed_func::<(i32, i32), i32>(&mut self.store, "on_event")
                else {
                    return Ok(());
                };
                let alloc_fn = instance
                    .get_typed_func::<i32, i32>(&mut self.store, "alloc")
                    .map_err(|_| WasmHostError::MissingExport("alloc".to_string()))?;
                let memory = instance
                    .get_memory(&mut self.store, "memory")
                    .ok_or_else(|| WasmHostError::MissingExport("memory".to_string()))?;

                let serialized = serde_json::to_vec(event)
                    .map_err(|e| WasmHostError::Runtime(format!("event serialize failed: {e}")))?;
                let len = i32::try_from(serialized.len())
                    .map_err(|_| WasmHostError::Runtime("event payload too large".to_string()))?;

                let ptr = match tokio::time::timeout(
                    call_timeout,
                    alloc_fn.call_async(&mut self.store, len),
                )
                .await
                {
                    Ok(inner) => inner.map_err(|e| classify_call_error(e, fuel_limit))?,
                    Err(_) => {
                        return Err(WasmHostError::Trap(format!(
                            "guest alloc exceeded wall-clock call timeout ({call_timeout:?})"
                        )));
                    }
                };
                let start = usize::try_from(ptr).map_err(|_| {
                    WasmHostError::Trap("guest alloc returned negative pointer".to_string())
                })?;
                memory
                    .write(&mut self.store, start, &serialized)
                    .map_err(|e| WasmHostError::Trap(format!("memory write failed: {e}")))?;

                let code = match tokio::time::timeout(
                    call_timeout,
                    on_event_fn.call_async(&mut self.store, (ptr, len)),
                )
                .await
                {
                    Ok(inner) => inner.map_err(|e| classify_call_error(e, fuel_limit))?,
                    Err(_) => {
                        return Err(WasmHostError::Trap(format!(
                            "guest on_event exceeded wall-clock call timeout ({call_timeout:?})"
                        )));
                    }
                };
                if code == 0 {
                    Ok(())
                } else {
                    Err(WasmHostError::GuestError {
                        code: format!("exit_{code}"),
                        message: format!("guest on_event returned non-zero status {code}"),
                    })
                }
            }
        }
    }

    fn reconcile_component_host_fuel(&mut self, fuel_limit: u64) -> Result<(), WasmHostError> {
        let charged = self.store.data().component_host_fuel_charged;
        let exhausted = self.store.data().component_host_fuel_exhausted;
        let remaining = self.store.get_fuel().unwrap_or(0);
        if exhausted || charged > remaining {
            let _ = self.store.set_fuel(0);
            return Err(WasmHostError::FuelExhausted { fuel_limit });
        }
        let _ = self.store.set_fuel(remaining - charged);
        Ok(())
    }

    /// Returns the remaining fuel in the store after the last invocation.
    pub fn remaining_fuel(&self) -> Result<u64, WasmHostError> {
        self.store
            .get_fuel()
            .map_err(|e| WasmHostError::Runtime(format!("failed reading fuel: {e}")))
    }

    /// Returns bounded structured logs captured from the guest adapter.
    pub fn logs(&self) -> &VecDeque<AdapterLogEntry> {
        &self.store.data().logs
    }

    /// Returns the last structured HTTP error reported to the guest, if any.
    pub fn last_http_error(&self) -> Option<&HostCallError> {
        self.store.data().last_http_error.as_ref()
    }

    /// Returns a cloned snapshot of the adapter's cached `(Path, ThingId)` registrations
    /// so sandbox re-instantiation preserves already-registered Things.
    pub fn thing_cache(&self) -> HashMap<Path, ThingId> {
        self.store.data().thing_cache.clone()
    }

    /// Reads a slice from the core module's exported `memory` (useful for tests/diagnostics).
    pub fn read_core_memory(&mut self, offset: usize, len: usize) -> Result<Vec<u8>, WasmHostError> {
        match &self.kind {
            InstanceKind::CoreModule(instance) => {
                let memory = instance
                    .get_memory(&mut self.store, "memory")
                    .ok_or_else(|| WasmHostError::MissingExport("memory".to_string()))?;
                let mut buf = vec![0u8; len];
                memory
                    .read(&self.store, offset, &mut buf)
                    .map_err(|e| WasmHostError::Trap(format!("memory read failed: {e}")))?;
                Ok(buf)
            }
            InstanceKind::Component(_) => Err(WasmHostError::Runtime(
                "direct linear memory inspection applies to core modules only".to_string(),
            )),
        }
    }

    fn reset_fuel(&mut self) -> Result<(), WasmHostError> {
        self.store
            .set_fuel(self.limits.fuel_per_call)
            .map_err(|e| WasmHostError::Runtime(format!("failed setting fuel: {e}")))
    }
}

struct HasIo;

impl HasData for HasIo {
    type Data<'a> = &'a mut ResourceTable;
}

/// The component linker: `totem:adapter/host@0.1.0` plus the zero-authority WASI subset.
fn component_linker(engine: &Engine) -> Result<ComponentLinker<HostState>, WasmHostError> {
    let mut linker = ComponentLinker::<HostState>::new(engine);
    wit_bindings::Adapter::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |state| {
        state
    })
    .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    add_zero_authority_wasi_p2_to_linker(&mut linker)?;
    Ok(linker)
}

/// The core-module linker: the `totem_host` capability bridge and nothing else.
fn core_linker(engine: &Engine) -> Result<Linker<HostState>, WasmHostError> {
    let mut linker = Linker::<HostState>::new(engine);
    register_core_host_imports(&mut linker)?;
    Ok(linker)
}

/// Links ONLY the minimal zero-ambient-authority WASI Preview 2 runtime interfaces needed
/// by Rust `wasm32-wasip2` components (`wasi:io/{error,poll,streams}`,
/// `wasi:clocks/monotonic-clock`, and `wasi:cli/*` backed by empty env/args, closed stdin,
/// sink stdio, and non-TTY handles).
///
/// Explicitly EXCLUDES `wasi:filesystem/*`, `wasi:sockets/*`, `wasi:http/*`,
/// `wasi:random/*`, and `wasi:clocks/wall-clock` so any component importing them fails
/// closed at instantiation time.
fn add_zero_authority_wasi_p2_to_linker(
    linker: &mut ComponentLinker<HostState>,
) -> Result<(), WasmHostError> {
    use wasmtime_wasi::p2::bindings::{cli, clocks};

    wasmtime_wasi_io::bindings::wasi::io::error::add_to_linker::<HostState, HasIo>(linker, |s| {
        s.ctx().table
    })
    .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    wasmtime_wasi_io::bindings::wasi::io::poll::add_to_linker::<HostState, HasIo>(linker, |s| {
        s.ctx().table
    })
    .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    wasmtime_wasi_io::bindings::wasi::io::streams::add_to_linker::<HostState, HasIo>(
        linker,
        |s| s.ctx().table,
    )
    .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;

    clocks::monotonic_clock::add_to_linker::<HostState, WasiClocks>(linker, HostState::clocks)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;

    cli::exit::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::environment::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::stdin::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::stdout::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::stderr::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::terminal_input::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::terminal_output::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::terminal_stdin::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::terminal_stdout::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    cli::terminal_stderr::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;
    Ok(())
}

fn is_component_input(input: &[u8]) -> bool {
    if input.len() >= 8 && input[..8] == COMPONENT_MAGIC {
        return true;
    }
    if let Ok(text) = std::str::from_utf8(input) {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(";;") {
                continue;
            }
            return trimmed.starts_with("(component");
        }
    }
    false
}

fn classify_instantiation_error(err: wasmtime::Error, fuel_limit: u64) -> WasmHostError {
    if let Some(trap) = err.downcast_ref::<Trap>() {
        if *trap == Trap::OutOfFuel {
            return WasmHostError::FuelExhausted { fuel_limit };
        }
    }
    let msg = format!("{err:#}");
    if msg.contains("memory minimum size") || msg.contains("exceeds memory limits") {
        return WasmHostError::ResourceLimit(msg);
    }
    WasmHostError::Instantiation(msg)
}

fn classify_call_error(err: wasmtime::Error, fuel_limit: u64) -> WasmHostError {
    if let Some(trap) = err.downcast_ref::<Trap>() {
        if *trap == Trap::OutOfFuel {
            return WasmHostError::FuelExhausted { fuel_limit };
        }
        return WasmHostError::Trap(trap.to_string());
    }
    let msg = format!("{err:#}");
    if msg.to_ascii_lowercase().contains("fuel") {
        return WasmHostError::FuelExhausted { fuel_limit };
    }
    WasmHostError::Trap(msg)
}

fn consume_caller_fuel(
    caller: &mut Caller<'_, HostState>,
    byte_count: usize,
) -> Result<(), wasmtime::Error> {
    let cost = caller.data().limits.host_call_fuel_cost(byte_count);
    let remaining = caller.get_fuel().unwrap_or(0);
    if remaining < cost {
        let _ = caller.set_fuel(0);
        return Err(Trap::OutOfFuel.into());
    }
    caller.set_fuel(remaining - cost)?;
    Ok(())
}

fn register_core_host_imports(linker: &mut Linker<HostState>) -> Result<(), WasmHostError> {
    // 1. totem_host::bus_emit(path_ptr, path_len, schema_ptr, schema_len, payload_ptr, payload_len) -> i32
    linker
        .func_wrap(
            "totem_host",
            "bus_emit",
            |mut caller: Caller<'_, HostState>,
             path_ptr: i32,
             path_len: i32,
             schema_ptr: i32,
             schema_len: i32,
             payload_ptr: i32,
             payload_len: i32|
             -> Result<i32, wasmtime::Error> {
                let total_bytes = usize::try_from(path_len)
                    .unwrap_or(0)
                    .saturating_add(usize::try_from(schema_len).unwrap_or(0))
                    .saturating_add(usize::try_from(payload_len).unwrap_or(0));
                consume_caller_fuel(&mut caller, total_bytes)?;

                let max_bytes = caller.data().limits.max_host_call_bytes;
                let Ok(path) = read_guest_string(&mut caller, path_ptr, path_len, max_bytes) else {
                    return Ok(-1);
                };
                let Ok(schema) = read_guest_string(&mut caller, schema_ptr, schema_len, max_bytes)
                else {
                    return Ok(-1);
                };
                let Ok(payload_json) =
                    read_guest_string(&mut caller, payload_ptr, payload_len, max_bytes)
                else {
                    return Ok(-1);
                };

                match caller
                    .data_mut()
                    .host_bus_emit(&path, &schema, &payload_json, None)
                {
                    Ok(_) => Ok(0),
                    Err(err) => {
                        caller.data_mut().host_log(
                            "warn",
                            &format!("bus_emit failed: {}: {}", err.code, err.message),
                        );
                        Ok(-2)
                    }
                }
            },
        )
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;

    // 2. totem_host::http_fetch(req_ptr, req_len, resp_ptr, resp_cap) -> i32
    linker
        .func_wrap_async(
            "totem_host",
            "http_fetch",
            |mut caller: Caller<'_, HostState>,
             (req_ptr, req_len, resp_ptr, resp_cap): (i32, i32, i32, i32)| {
                Box::new(async move {
                    let req_bytes = usize::try_from(req_len).unwrap_or(0);
                    consume_caller_fuel(&mut caller, req_bytes)?;

                    let max_bytes = caller.data().limits.max_host_call_bytes;
                    let Ok(req_json) = read_guest_string(&mut caller, req_ptr, req_len, max_bytes)
                    else {
                        return Ok(-1i32);
                    };
                    let Ok(parsed) = serde_json::from_str::<CoreHttpRequest>(&req_json) else {
                        return Ok(-1i32);
                    };
                    let body = match parsed.body_b64 {
                        Some(b64) => match BASE64.decode(b64) {
                            Ok(bytes) => Some(bytes),
                            Err(_) => return Ok(-1i32),
                        },
                        None => None,
                    };
                    let egress_req = EgressRequest {
                        method: parsed.method,
                        url: parsed.url,
                        headers: parsed
                            .headers
                            .into_iter()
                            .map(|h| (h.name, h.value))
                            .collect(),
                        body,
                        timeout_ms: parsed.timeout_ms,
                    };

                    match caller.data_mut().host_http_fetch(egress_req).await {
                        Ok(resp) => {
                            let wire = CoreHttpResponse {
                                status: resp.status,
                                headers: resp
                                    .headers
                                    .into_iter()
                                    .map(|(name, value)| CoreHttpHeader { name, value })
                                    .collect(),
                                body_utf8: String::from_utf8_lossy(&resp.body).into_owned(),
                                body_b64: BASE64.encode(&resp.body),
                            };
                            let Ok(bytes) = serde_json::to_vec(&wire) else {
                                return Ok(-6i32);
                            };
                            consume_caller_fuel(&mut caller, bytes.len())?;
                            Ok(write_guest_bytes(&mut caller, resp_ptr, resp_cap, &bytes))
                        }
                        Err(err) => Ok(match err.code.as_str() {
                            "ssrf_blocked" => -3i32,
                            "manifest_host_denied" => -4i32,
                            "secret_host_denied"
                            | "manifest_secret_denied"
                            | "secret_not_found"
                            | "secret_expired"
                            | "secret_kind_mismatch" => -5i32,
                            _ => -6i32,
                        }),
                    }
                })
            },
        )
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;

    // 3. totem_host::hmac_sha256(req_ptr, req_len, out_ptr, out_cap) -> i32
    linker
        .func_wrap_async(
            "totem_host",
            "hmac_sha256",
            |mut caller: Caller<'_, HostState>,
             (req_ptr, req_len, out_ptr, out_cap): (i32, i32, i32, i32)| {
                Box::new(async move {
                    let req_bytes = usize::try_from(req_len).unwrap_or(0);
                    consume_caller_fuel(&mut caller, req_bytes.saturating_add(32))?;

                    let max_bytes = caller.data().limits.max_host_call_bytes;
                    let Ok(req_json) = read_guest_string(&mut caller, req_ptr, req_len, max_bytes)
                    else {
                        return Ok(-1i32);
                    };
                    let Ok(parsed) = serde_json::from_str::<CoreHmacRequest>(&req_json) else {
                        return Ok(-1i32);
                    };
                    let Ok(payload) = BASE64.decode(&parsed.payload_b64) else {
                        return Ok(-1i32);
                    };

                    match caller
                        .data_mut()
                        .host_hmac_sha256(&parsed.secret_handle, &parsed.target_host, &payload)
                        .await
                    {
                        Ok(mac) => Ok(write_guest_bytes(&mut caller, out_ptr, out_cap, &mac)),
                        Err(err) => Ok(match err.code.as_str() {
                            "manifest_host_denied" => -4i32,
                            "secret_host_denied"
                            | "manifest_secret_denied"
                            | "secret_not_found"
                            | "secret_expired"
                            | "secret_kind_mismatch" => -5i32,
                            _ => -6i32,
                        }),
                    }
                })
            },
        )
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;

    // 4. totem_host::log(level, msg_ptr, msg_len)
    linker
        .func_wrap(
            "totem_host",
            "log",
            |mut caller: Caller<'_, HostState>,
             level: i32,
             msg_ptr: i32,
             msg_len: i32|
             -> Result<(), wasmtime::Error> {
                let len_bytes = usize::try_from(msg_len).unwrap_or(0);
                consume_caller_fuel(&mut caller, len_bytes)?;

                let max_bytes = caller.data().limits.max_log_bytes;
                let clamped_len = i32::try_from(len_bytes.min(max_bytes)).unwrap_or(0);
                if let Ok(msg) = read_guest_string(&mut caller, msg_ptr, clamped_len, max_bytes) {
                    let level_str = match level {
                        0 => "trace",
                        1 => "debug",
                        2 => "info",
                        3 => "warn",
                        _ => "error",
                    };
                    caller.data_mut().host_log(level_str, &msg);
                }
                Ok(())
            },
        )
        .map_err(|e| WasmHostError::Instantiation(e.to_string()))?;

    Ok(())
}

fn guest_memory(caller: &mut Caller<'_, HostState>) -> Option<Memory> {
    caller.get_export("memory").and_then(|ext| ext.into_memory())
}

fn read_guest_string(
    caller: &mut Caller<'_, HostState>,
    ptr: i32,
    len: i32,
    max_bytes: usize,
) -> Result<String, ()> {
    let start = usize::try_from(ptr).map_err(|_| ())?;
    let size = usize::try_from(len).map_err(|_| ())?;
    if size > max_bytes {
        return Err(());
    }
    let mem = guest_memory(caller).ok_or(())?;
    let mut buf = vec![0u8; size];
    mem.read(&caller, start, &mut buf).map_err(|_| ())?;
    String::from_utf8(buf).map_err(|_| ())
}

fn write_guest_bytes(
    caller: &mut Caller<'_, HostState>,
    ptr: i32,
    cap: i32,
    data: &[u8],
) -> i32 {
    let Ok(start) = usize::try_from(ptr) else {
        return -1;
    };
    let Ok(capacity) = usize::try_from(cap) else {
        return -1;
    };
    if data.len() > capacity {
        return -2;
    }
    let Some(mem) = guest_memory(caller) else {
        return -1;
    };
    if mem.write(caller, start, data).is_err() {
        return -1;
    }
    i32::try_from(data.len()).unwrap_or(-2)
}
