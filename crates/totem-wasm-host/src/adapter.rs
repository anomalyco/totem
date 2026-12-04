//! `WasmAdapter`: wraps a compiled sandboxed WASM adapter as a standard `totem_core::Adapter`.
//!
//! Strictly consumes only the public `totem-core` API, like any adapter, and enforces:
//! - Exfiltration Triangle validation before instantiation
//! - Shutdown racing on `call_init` and `call_on_event`
//! - Poison-pill resilience (bounded retry + ack/drop + clean sandbox re-instantiation
//!   instead of crashing the adapter on one bad event)
//! - Clean abort of multi-subscription fan-in tasks on exit.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use totem_adapter_vault::EgressBroker;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, Delivery, DeliveryClass, EventId, Path,
    RouteFilter, ThingId,
};

use crate::error::WasmHostError;
use crate::limits::SandboxLimits;
use crate::runtime::{CompiledAdapter, WasmInstance, WasmRuntime};

const MAX_TRACKED_POISON_IDS: usize = 1024;

/// RAII guard aborting all spawned subscription fan-in tasks when `WasmAdapter::run` exits.
struct AbortTasksOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortTasksOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// Bounded per-event failure tracker preventing poison-pill retry loops.
#[derive(Default)]
struct FailureTracker {
    order: VecDeque<EventId>,
    counts: HashMap<EventId, u32>,
}

impl FailureTracker {
    fn record_failure(&mut self, id: EventId) -> u32 {
        if !self.counts.contains_key(&id) {
            while self.order.len() >= MAX_TRACKED_POISON_IDS {
                if let Some(oldest) = self.order.pop_front() {
                    self.counts.remove(&oldest);
                }
            }
            self.order.push_back(id);
        }
        let count = self.counts.entry(id).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    fn clear(&mut self, id: EventId) {
        self.counts.remove(&id);
    }
}

/// A sandboxed WebAssembly adapter implementing `totem_core::Adapter`.
pub struct WasmAdapter {
    manifest: AdapterManifest,
    runtime: WasmRuntime,
    compiled: CompiledAdapter,
    broker: Arc<EgressBroker>,
    limits: SandboxLimits,
    subscriptions: Vec<(RouteFilter, DeliveryClass)>,
    initial_things: HashMap<Path, ThingId>,
}

impl WasmAdapter {
    /// Validates `manifest`, compiles `wasm_or_wat`, and builds a supervised `WasmAdapter`.
    pub fn new(
        manifest: AdapterManifest,
        runtime: WasmRuntime,
        wasm_or_wat: &[u8],
        broker: Arc<EgressBroker>,
        limits: SandboxLimits,
    ) -> Result<Self, WasmHostError> {
        manifest.validate()?;
        let compiled = runtime.compile(wasm_or_wat)?;
        Ok(Self {
            manifest,
            runtime,
            compiled,
            broker,
            limits,
            subscriptions: Vec::new(),
            initial_things: HashMap::new(),
        })
    }

    /// Attaches a `RouteFilter` subscription whose matching events will be dispatched
    /// to the guest's `on-event` / `on_event` export.
    pub fn with_subscription(mut self, filter: RouteFilter, delivery: DeliveryClass) -> Self {
        self.subscriptions.push((filter, delivery));
        self
    }

    /// Pre-seeds known `(Path, ThingId)` registrations for this adapter.
    pub fn with_initial_thing(mut self, path: Path, thing_id: ThingId) -> Self {
        self.initial_things.insert(path, thing_id);
        self
    }

    async fn instantiate_and_init(
        &self,
        ctx: &AdapterContext,
        thing_cache: HashMap<Path, ThingId>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<Option<WasmInstance>, CoreError> {
        let instantiate_and_run = async {
            let mut instance = self
                .runtime
                .instantiate(
                    &self.compiled,
                    ctx.manifest().clone(),
                    ctx.clone(),
                    Arc::clone(&self.broker),
                    self.limits,
                    thing_cache,
                )
                .await
                .map_err(|e| CoreError::Adapter(e.to_string()))?;

            instance
                .call_init()
                .await
                .map_err(|e| CoreError::Adapter(e.to_string()))?;
            Ok::<WasmInstance, CoreError>(instance)
        };

        tokio::select! {
            _ = wait_for_shutdown(shutdown) => Ok(None),
            res = instantiate_and_run => Ok(Some(res?)),
        }
    }

    /// Handles a single delivery, racing `call_on_event` against `shutdown` and recovering
    /// from poison-pill events by re-instantiating and acking/dropping after the failure cap.
    async fn handle_delivery(
        &self,
        ctx: &AdapterContext,
        instance: &mut WasmInstance,
        delivery: Delivery,
        failures: &mut FailureTracker,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<bool, CoreError> {
        let event_id = delivery.event.id;
        let call_outcome = tokio::select! {
            _ = wait_for_shutdown(shutdown) => return Ok(false),
            res = instance.call_on_event(&delivery.event) => res,
        };

        match call_outcome {
            Ok(()) => {
                failures.clear(event_id);
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                Ok(true)
            }
            Err(err) => {
                let attempts = failures.record_failure(event_id);
                let threshold = self.limits.max_event_failures_before_drop.max(1);
                let needs_reinstantiate = matches!(
                    err,
                    WasmHostError::FuelExhausted { .. }
                        | WasmHostError::Trap(_)
                        | WasmHostError::ResourceLimit(_)
                );

                tracing::warn!(
                    adapter = %ctx.principal(),
                    event_id = %event_id,
                    attempts,
                    threshold,
                    error = %err,
                    "WASM adapter event handler failed"
                );

                if attempts >= threshold {
                    // Ack & drop poison pill so subsequent healthy events continue processing.
                    failures.clear(event_id);
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                } else if let Some(ack) = delivery.ack {
                    ack.nack();
                }

                if needs_reinstantiate {
                    let preserved_things = instance.thing_cache();
                    match self
                        .instantiate_and_init(ctx, preserved_things, shutdown)
                        .await?
                    {
                        Some(fresh) => *instance = fresh,
                        None => return Ok(false),
                    }
                }

                Ok(true)
            }
        }
    }
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

#[async_trait]
impl Adapter for WasmAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        ctx.manifest().validate()?;

        let Some(mut instance) = self
            .instantiate_and_init(&ctx, self.initial_things.clone(), &mut shutdown)
            .await?
        else {
            return Ok(());
        };

        if self.subscriptions.is_empty() {
            wait_for_shutdown(&mut shutdown).await;
            return Ok(());
        }

        let mut subs = Vec::with_capacity(self.subscriptions.len());
        for (filter, delivery) in &self.subscriptions {
            subs.push(ctx.subscribe(filter.clone(), *delivery));
        }

        let mut failures = FailureTracker::default();

        if subs.len() == 1 {
            let sub = subs.remove(0);
            loop {
                let maybe_delivery = tokio::select! {
                    _ = wait_for_shutdown(&mut shutdown) => break,
                    d = sub.recv() => d,
                };
                let Some(delivery) = maybe_delivery else {
                    break;
                };
                if !self
                    .handle_delivery(&ctx, &mut instance, delivery, &mut failures, &mut shutdown)
                    .await?
                {
                    break;
                }
            }
            return Ok(());
        }

        // Fan-in channel for multiple subscriptions with automatic task abort on exit.
        let (tx, mut rx) = tokio::sync::mpsc::channel(128);
        let mut handles = Vec::with_capacity(subs.len());
        for sub in subs {
            let tx_clone = tx.clone();
            handles.push(tokio::spawn(async move {
                while let Some(delivery) = sub.recv().await {
                    if tx_clone.send(delivery).await.is_err() {
                        break;
                    }
                }
            }));
        }
        drop(tx);
        let _abort_guard = AbortTasksOnDrop(handles);

        loop {
            let maybe_delivery = tokio::select! {
                _ = wait_for_shutdown(&mut shutdown) => break,
                d = rx.recv() => d,
            };
            let Some(delivery) = maybe_delivery else {
                break;
            };
            if !self
                .handle_delivery(&ctx, &mut instance, delivery, &mut failures, &mut shutdown)
                .await?
            {
                break;
            }
        }

        Ok(())
    }
}
