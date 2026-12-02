//! `SimulatedHouseAdapter`: the simulated house as a real `totem_core::Adapter`.
//!
//! The adapter owns nothing but its simulation state: it publishes retained state
//! Facts on a timer, answers every writable request schema with a correlated
//! Response, and never touches another adapter's state. It compiles strictly against
//! `totem-core`'s public `AdapterContext` API.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, SchemaName, SchemaPattern, SubscriberClass,
};

use crate::devices::{OWNED_GLOB, OWNED_PREFIX};
use crate::schemas;
use crate::simulation::{RequestError, SimulatedHouse};

/// Upper bound for joining the aborted request-handler tasks at shutdown.
const HANDLER_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Principal path of the simulated house adapter.
pub const PRINCIPAL: &str = "/adapters/simulated-home";

/// Wraps any [`Adapter`] and reports, through a `watch` channel, the exact moment its
/// `run()` future returns.
///
/// `totem_core::Supervisor` signals shutdown on a `watch` channel and spawns the adapter's
/// `run()` on its own task, but it never hands the `JoinHandle` back, so nothing outside the
/// supervisor can tell whether an adapter has *actually* stopped. This wrapper closes that
/// gap using only the public `Adapter` trait: [`RunningSimulatedHome::shutdown`] waits on
/// these receivers instead of guessing with a fixed sleep.
///
/// [`RunningSimulatedHome::shutdown`]: crate::RunningSimulatedHome::shutdown
pub struct StopReportingAdapter {
    inner: Arc<dyn Adapter>,
    label: String,
    stopped: watch::Sender<bool>,
}

impl StopReportingAdapter {
    /// Wraps `inner`, returning the wrapper plus a receiver that flips to `true` once
    /// `inner.run()` has returned (or was cancelled).
    pub fn new(inner: Arc<dyn Adapter>, label: impl Into<String>) -> (Self, watch::Receiver<bool>) {
        let (stopped, rx) = watch::channel(false);
        (
            Self {
                inner,
                label: label.into(),
                stopped,
            },
            rx,
        )
    }

    /// Returns the diagnostic label used in shutdown warnings.
    pub fn label(&self) -> &str {
        &self.label
    }
}

#[async_trait]
impl Adapter for StopReportingAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.inner.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let result = self.inner.run(ctx, shutdown).await;
        // `send_replace` never fails, so the "stopped" signal is recorded even when every
        // receiver has already been dropped (for example after an explicit `shutdown`).
        self.stopped.send_replace(true);
        result
    }
}

/// Returns the simulated house adapter principal.
pub fn principal() -> PrincipalId {
    PrincipalId::new(PRINCIPAL).expect("static simulated home principal is valid")
}

/// Builds the adapter manifest: least-privilege grants over its own subtree only.
pub fn manifest() -> AdapterManifest {
    let principal = principal();
    let owned_glob = PathGlob::new(OWNED_GLOB).expect("static owned glob is valid");
    let owned_prefix = Path::new(OWNED_PREFIX).expect("static owned prefix is valid");
    AdapterManifest {
        name: "simulated-home".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        principal: principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix,
        is_policy_adapter: false,
        schemas_emitted: schemas::state_schemas()
            .iter()
            .map(|s| s.name.clone())
            .collect(),
        schemas_accepted: schemas::command_schema_names(),
        bus_grants: vec![
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(owned_glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                principal,
                BusAction::Receive,
                GrantTarget::PathGlob(owned_glob),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ],
        // Purely in-process simulation: no network, no hardware, no secrets.
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    }
}

/// The simulated house published as a Totem `Adapter`.
pub struct SimulatedHouseAdapter {
    manifest: AdapterManifest,
    house: Arc<Mutex<SimulatedHouse>>,
    tick: Duration,
    request_schemas: Vec<SchemaName>,
    owned_glob: PathGlob,
}

impl SimulatedHouseAdapter {
    /// Creates the adapter around an already-mounted [`SimulatedHouse`].
    pub fn new(house: Arc<Mutex<SimulatedHouse>>, tick: Duration) -> Self {
        Self {
            manifest: manifest(),
            house,
            tick: tick.max(Duration::from_millis(50)),
            request_schemas: schemas::command_schema_names(),
            owned_glob: PathGlob::new(OWNED_GLOB).expect("static owned glob is valid"),
        }
    }

    /// Returns the shared simulation state (used by tests and by the CLI banner).
    pub fn house(&self) -> &Arc<Mutex<SimulatedHouse>> {
        &self.house
    }

    /// Publishes the current simulation state without advancing it.
    fn publish_snapshot(&self, ctx: &AdapterContext) {
        let emissions = self.house.lock().initial_snapshot();
        for emission in emissions {
            let event = Event::fact(
                emission.thing_id,
                emission.path,
                emission.schema,
                emission.payload,
                ctx.principal().clone(),
                Origin::Adapter,
            );
            if let Err(err) = ctx.emit(event) {
                tracing::debug!(error = %err, "simulated house state emit rejected");
            }
        }
    }

    fn publish_health(&self, ctx: &AdapterContext, status: &str) {
        let health = self.house.lock().health_thing();
        if let Some((path, thing_id)) = health {
            let event = Event::fact(
                thing_id,
                path,
                SchemaName::adapter_health(),
                json!({ "adapter": self.manifest.name, "status": status }),
                ctx.principal().clone(),
                Origin::Adapter,
            );
            let _ = ctx.emit(event);
        }
    }
}

#[async_trait]
impl Adapter for SimulatedHouseAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // One active request-handler route per writable request schema. These routes
        // make this adapter the authorized responder for the Things it owns.
        let mut handler_tasks: Vec<JoinHandle<()>> = Vec::with_capacity(self.request_schemas.len());
        for schema in &self.request_schemas {
            let filter = RouteFilter::new(
                GrantTarget::PathGlob(self.owned_glob.clone()),
                SchemaPattern::Exact(schema.clone()),
            )
            .with_retained(false);
            let sub = ctx.subscribe(filter, DeliveryClass::Latest { capacity: 256 });
            let handler_ctx = ctx.clone();
            let handler_house = Arc::clone(&self.house);
            let handler_shutdown = shutdown.clone();
            handler_tasks.push(tokio::spawn(async move {
                handle_requests(handler_ctx, handler_house, sub, handler_shutdown).await;
            }));
        }

        // Publish the initial retained state so every subscriber sees a full house
        // before the first tick, then report adapter health.
        self.publish_snapshot(&ctx);
        self.publish_health(&ctx, "running");

        let mut interval = tokio::time::interval(self.tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let emissions = self.house.lock().tick_changed();
                    for emission in emissions {
                        let event = Event::fact(
                            emission.thing_id,
                            emission.path,
                            emission.schema,
                            emission.payload,
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        if let Err(err) = ctx.emit(event) {
                            tracing::debug!(error = %err, "simulated house state emit rejected");
                        }
                    }
                }
            }
        }

        // Every request-handler task this `run()` spawned is aborted and then joined, so no
        // task outlives the adapter. `abort()` alone would return before the cancellation
        // point actually ran, which is exactly how a task can silently survive shutdown.
        let stop_handlers = async {
            for task in handler_tasks {
                task.abort();
                let _ = task.await;
            }
        };
        if tokio::time::timeout(HANDLER_STOP_TIMEOUT, stop_handlers)
            .await
            .is_err()
        {
            tracing::warn!(
                timeout_ms = HANDLER_STOP_TIMEOUT.as_millis() as u64,
                "simulated house request handlers did not stop within the timeout"
            );
        }
        self.publish_health(&ctx, "stopped");
        Ok(())
    }
}

async fn handle_requests(
    ctx: AdapterContext,
    house: Arc<Mutex<SimulatedHouse>>,
    sub: totem_core::Subscription,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            maybe_delivery = sub.recv() => {
                let Some(delivery) = maybe_delivery else {
                    break;
                };
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                let request = delivery.event;
                if !matches!(request.kind, EventKind::Request { .. }) {
                    continue;
                }
                let outcome = house
                    .lock()
                    .apply_request(&request.path, &request.schema, &request.payload);
                match outcome {
                    Ok(applied) => {
                        let response = Event::response_to(
                            &request,
                            applied.schema.clone(),
                            applied.payload.clone(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        if let Err(err) = ctx.emit(response) {
                            tracing::debug!(error = %err, "simulated house response rejected");
                        }
                        let fact = Event::fact(
                            request.thing_id,
                            request.path.clone(),
                            applied.schema,
                            applied.payload,
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        if let Err(err) = ctx.emit(fact) {
                            tracing::debug!(error = %err, "simulated house state emit rejected");
                        }
                    }
                    Err(err) => {
                        emit_error_response(&ctx, &request, &err);
                    }
                }
            }
        }
    }
}

fn emit_error_response(ctx: &AdapterContext, request: &Event, err: &RequestError) {
    let response = Event::response_to(
        request,
        schemas::adapter_error(),
        json!({
            "ok": false,
            "code": err.code(),
            "message": err.message(),
        }),
        ctx.principal().clone(),
        Origin::Adapter,
    );
    if let Err(emit_err) = ctx.emit(response) {
        tracing::debug!(error = %emit_err, "simulated house error response rejected");
    }
}
