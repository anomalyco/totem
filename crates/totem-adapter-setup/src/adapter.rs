//! `SetupAdapter`: the guided setup flows Adapter.
//!
//! Built strictly on the public `totem-core` Adapter API and the capability-gated
//! `totem-adapter-*` crates. It listens for passive `discovery.found@1` / `discovery.lost@1`
//! facts, classifies what is ready to pair, and serves `setup.flow.*` requests over the bus.
//!
//! `setup.flow.step@1` is registered ephemeral, so credentials moving through a step are never
//! stored and never delivered to `SubscriberClass::Storage` or `SubscriberClass::Agent`
//! subscribers (Invariant 11). Hardware pairing runs off the request loop on a bounded
//! [`tokio::task::JoinSet`], so a pending link-button press can never stall unrelated setup
//! requests, and a host shutdown cancels it.
//!
//! Every deserialization failure answers with a fixed, constant message: a serde error echoes
//! attacker-controlled payload fragments back onto the bus, so it is never formatted into a
//! response.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio::task::JoinSet;
use totem_adapter_discovery::schemas::{discovery_found, discovery_lost};
use totem_adapter_discovery::{DiscoveryFoundPayload, DiscoveryLostPayload};
use totem_adapter_vault::VaultStore;
use totem_adapter_sdk::totem_core::{
    is_strictly_local_cidr, Adapter, AdapterContext, AdapterManifest, BusAction, CoreError,
    Delivery, DeliveryClass, EgressRule, Event, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, PrincipalKind, RouteFilter, SandboxCapability, SchemaName,
    SchemaPattern, SecretMode, SubscriberClass, ThingId,
};
use tracing::{debug, warn};

use crate::flows::{
    default_local_cidrs, execute_pairing, FlowRegistry, FlowsConfig, HuePairer, LutronPairer,
    RealHuePairer, RealLutronPairer, StepResponse, MAX_CONCURRENT_PAIRINGS,
};
use crate::schemas::{
    all_setup_schemas, schema_flow_candidate, schema_flow_completed, schema_flow_list,
    schema_flow_list_response, schema_flow_start, schema_flow_state, schema_flow_step,
    SetupFlowListRequest, SetupFlowStartRequest, SetupFlowStepRequest,
};

/// Default Totem namespace owned by the setup adapter.
pub const DEFAULT_SETUP_PREFIX: &str = "/adapters/setup";

/// Bus principal of the setup adapter.
pub const DEFAULT_SETUP_PRINCIPAL: &str = "/adapters/setup";

/// Totem namespace the discovery adapter publishes under.
pub const DEFAULT_DISCOVERY_PREFIX: &str = "/adapters/discovery";

/// Default maximum number of concurrently active setup flows.
pub const DEFAULT_MAX_ACTIVE_FLOWS: usize = 32;

/// Default maximum number of retained discovered candidates.
pub const DEFAULT_MAX_DISCOVERED_CANDIDATES: usize = 128;

/// Default flow TTL (15 minutes).
pub const DEFAULT_FLOW_TTL: Duration = Duration::from_secs(15 * 60);

/// Fixed answer to a malformed `setup.flow.step@1` payload.
pub const INVALID_STEP_REQUEST: &str =
    "invalid_step_request: payload does not match setup.flow.step@1";

/// Fixed answer to a malformed `setup.flow.start@1` payload.
pub const INVALID_START_REQUEST: &str =
    "invalid_start_request: payload does not match setup.flow.start@1";

/// Fixed answer to a malformed `setup.flow.list@1` payload.
pub const INVALID_LIST_REQUEST: &str =
    "invalid_list_request: payload does not match setup.flow.list@1";

/// The single off-bus secret handle this adapter declares.
///
/// Every credential it handles is local (LAN pairing keys and static tokens for local
/// adapters), so it declares `DirectLocalOnly` honestly instead of pretending an opaque
/// broker-issued handle. The Exfiltration Triangle then forbids internet egress.
pub const SETUP_SECRET_HANDLE: &str = "secret://setup/pairing";

/// How long a shutdown waits for in-flight pairing ceremonies before aborting them.
const PAIRING_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Configuration for [`SetupAdapter`].
pub struct SetupAdapterConfig {
    /// Adapter name reported in the manifest.
    pub name: String,
    /// Bus principal of this adapter.
    pub principal: PrincipalId,
    /// Totem namespace this adapter owns.
    pub owned_prefix: Path,
    /// Totem namespace `discovery.found@1` / `discovery.lost@1` are accepted from.
    pub discovery_prefix: Path,
    /// Principals whose discovery facts are trusted (defaults to the discovery adapter).
    pub trusted_discovery_principals: Vec<PrincipalId>,
    /// Strictly local CIDRs pairing and websocket endpoints may reach.
    pub allowed_cidrs: Vec<String>,
    /// Maximum number of simultaneously active flows.
    pub max_active_flows: usize,
    /// Maximum number of discovered candidates retained.
    pub max_discovered_candidates: usize,
    /// How long a flow may stay active before it is evicted (measured from creation).
    pub flow_ttl: Duration,
    /// Encrypted vault store used to seal credentials; `None` makes secret steps fail closed.
    pub vault: Option<Arc<VaultStore>>,
    /// Hue link-button pairing implementation.
    pub hue_pairer: Arc<dyn HuePairer>,
    /// Lutron LAP pairing implementation.
    pub lutron_pairer: Arc<dyn LutronPairer>,
}

impl Default for SetupAdapterConfig {
    fn default() -> Self {
        Self {
            name: "totem-adapter-setup".to_string(),
            principal: PrincipalId::new(DEFAULT_SETUP_PRINCIPAL)
                .expect("static setup principal valid"),
            owned_prefix: Path::new(DEFAULT_SETUP_PREFIX).expect("static setup prefix valid"),
            discovery_prefix: Path::new(DEFAULT_DISCOVERY_PREFIX)
                .expect("static discovery prefix valid"),
            trusted_discovery_principals: vec![PrincipalId::new(DEFAULT_DISCOVERY_PREFIX)
                .expect("static discovery principal valid")],
            allowed_cidrs: default_local_cidrs(),
            max_active_flows: DEFAULT_MAX_ACTIVE_FLOWS,
            max_discovered_candidates: DEFAULT_MAX_DISCOVERED_CANDIDATES,
            flow_ttl: DEFAULT_FLOW_TTL,
            vault: None,
            hue_pairer: Arc::new(RealHuePairer),
            lutron_pairer: Arc::new(RealLutronPairer),
        }
    }
}

impl SetupAdapterConfig {
    /// Sets the encrypted vault store credentials are sealed into.
    pub fn with_vault(mut self, vault: Arc<VaultStore>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Replaces the Hue pairing implementation (tests use a fake pairer).
    pub fn with_hue_pairer(mut self, pairer: Arc<dyn HuePairer>) -> Self {
        self.hue_pairer = pairer;
        self
    }

    /// Replaces the Lutron pairing implementation.
    pub fn with_lutron_pairer(mut self, pairer: Arc<dyn LutronPairer>) -> Self {
        self.lutron_pairer = pairer;
        self
    }

    /// Overrides the flow capacity bounds.
    pub fn with_limits(
        mut self,
        max_active_flows: usize,
        max_discovered_candidates: usize,
    ) -> Self {
        self.max_active_flows = max_active_flows;
        self.max_discovered_candidates = max_discovered_candidates;
        self
    }

    /// Restricts which principals may feed this adapter's discovery cache.
    pub fn with_trusted_discovery_principals(mut self, principals: Vec<PrincipalId>) -> Self {
        self.trusted_discovery_principals = principals;
        self
    }

    /// Replaces the strictly local CIDR allowlist.
    pub fn with_allowed_cidrs(mut self, cidrs: Vec<String>) -> Self {
        self.allowed_cidrs = cidrs;
        self
    }

    /// Rejects an unusable configuration before any grant or manifest is built.
    fn validate(&self) -> Result<(), CoreError> {
        if self.allowed_cidrs.is_empty() {
            return Err(CoreError::Adapter(
                "setup_adapter_config: allowed_cidrs must not be empty".to_string(),
            ));
        }
        for cidr in &self.allowed_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return Err(CoreError::Adapter(format!(
                    "setup_adapter_config: '{cidr}' is not a strictly private/local CIDR"
                )));
            }
        }
        if self.trusted_discovery_principals.is_empty() {
            return Err(CoreError::Adapter(
                "setup_adapter_config: trusted_discovery_principals must not be empty".to_string(),
            ));
        }
        if self.max_active_flows == 0 || self.max_discovered_candidates == 0 {
            return Err(CoreError::Adapter(
                "setup_adapter_config: flow and candidate capacities must be greater than zero"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// The guided setup flows Adapter.
pub struct SetupAdapter {
    config: SetupAdapterConfig,
    manifest: AdapterManifest,
    registry: Arc<Mutex<FlowRegistry>>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl SetupAdapter {
    /// Builds the adapter, validating the configuration first.
    ///
    /// Invalid configurations are rejected here — an empty CIDR list or a non-local CIDR would
    /// otherwise silently widen the pairing egress surface.
    pub fn try_new(config: SetupAdapterConfig) -> Result<Self, CoreError> {
        config.validate()?;
        let manifest = build_manifest(&config);
        let flows_config = FlowsConfig {
            allowed_cidrs: config.allowed_cidrs.clone(),
            max_active_flows: config.max_active_flows,
            max_discovered_candidates: config.max_discovered_candidates,
            flow_ttl: config.flow_ttl,
        };
        let registry = Arc::new(Mutex::new(FlowRegistry::new(
            flows_config,
            config.vault.clone(),
            Arc::clone(&config.hue_pairer),
            Arc::clone(&config.lutron_pairer),
        )));
        let (ready_tx, ready_rx) = watch::channel(false);
        Ok(Self {
            config,
            manifest,
            registry,
            ready_tx,
            ready_rx,
        })
    }

    /// Builds the adapter or panics, for call sites with a static, known-good configuration.
    ///
    /// [`SetupAdapterConfig::default`] is always valid; anything else should use
    /// [`Self::try_new`] so a bad CIDR surfaces as an error instead of a panic.
    pub fn new(config: SetupAdapterConfig) -> Self {
        Self::try_new(config)
            .unwrap_or_else(|err| panic!("invalid setup adapter configuration: {err}"))
    }

    /// Builds an adapter with production defaults (no vault, real pairers).
    pub fn with_defaults() -> Self {
        Self::new(SetupAdapterConfig::default())
    }

    /// Returns the registry handle (useful for tests and local introspection).
    pub fn registry(&self) -> &Arc<Mutex<FlowRegistry>> {
        &self.registry
    }

    /// Resolves once schemas are registered, `{owned_prefix}` is mounted and subscriptions are
    /// active. Await this before sending setup requests in a test or a supervisor boot.
    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(CoreError::Adapter(
                    "setup adapter stopped before becoming ready".to_string(),
                ));
            }
        }
    }

    /// Handles one setup request without ever awaiting hardware.
    ///
    /// A pairing step is moved onto the bounded `pairings` set; everything else answers
    /// synchronously so `list`, `start` and a redundant `step` stay responsive while a
    /// link-button ceremony is pending.
    fn handle_request(
        &self,
        ctx: &AdapterContext,
        thing_id: ThingId,
        delivery: Delivery,
        pairings: &mut JoinSet<()>,
        shutdown: &watch::Receiver<bool>,
    ) {
        let Delivery { event, ack } = delivery;
        let caller = event.emitter.clone();

        if !matches!(event.kind, EventKind::Request { .. }) {
            ack_event(ack);
            return;
        }

        if event.schema == schema_flow_list() {
            let payload =
                match serde_json::from_value::<SetupFlowListRequest>(event.payload.clone()) {
                    Ok(request) => {
                        let response = self.registry.lock().list(&caller, &request);
                        serde_json::to_value(response).unwrap_or_else(|_| empty_list_payload())
                    }
                    // The serde error text can contain attacker-controlled payload fragments.
                    Err(_) => invalid_list_payload(),
                };
            self.emit_response(ctx, &event, schema_flow_list_response(), payload);
            ack_event(ack);
            return;
        }

        if event.schema == schema_flow_start() {
            let payload =
                match serde_json::from_value::<SetupFlowStartRequest>(event.payload.clone()) {
                    Ok(request) => self.registry.lock().start(&caller, &request).to_payload(),
                    Err(_) => {
                        StepResponse::from_error(None, None, INVALID_START_REQUEST).to_payload()
                    }
                };
            self.emit_response(ctx, &event, schema_flow_state(), payload);
            ack_event(ack);
            return;
        }

        if event.schema == schema_flow_step() {
            let request: SetupFlowStepRequest = match serde_json::from_value(event.payload.clone())
            {
                Ok(request) => request,
                Err(_) => {
                    let payload =
                        StepResponse::from_error(None, None, INVALID_STEP_REQUEST).to_payload();
                    self.emit_response(ctx, &event, schema_flow_state(), payload);
                    ack_event(ack);
                    return;
                }
            };

            let mut response = self.registry.lock().begin_step(&caller, &request);
            if let Some(invocation) = response.pairing.take() {
                // The bound must reflect live ceremonies: reap finished tasks first so a
                // completed task that has not been polled yet cannot fake a saturated pool.
                while let Some(joined) = pairings.try_join_next() {
                    if let Err(err) = joined {
                        warn!(error = %err, "setup pairing task failed");
                    }
                }
                if pairings.len() >= MAX_CONCURRENT_PAIRINGS {
                    // Leave the flow retryable instead of stuck in `Pairing`.
                    let _ = self.registry.lock().abort_pairing(&invocation.flow_id);
                    let payload = StepResponse::from_error(
                        Some(invocation.flow_id.clone()),
                        Some(invocation.flow_kind),
                        crate::flows::TOO_MANY_PAIRINGS,
                    )
                    .to_payload();
                    self.emit_response(ctx, &event, schema_flow_state(), payload);
                    ack_event(ack);
                    return;
                }

                debug!(
                    flow_id = %invocation.flow_id,
                    flow_kind = %invocation.flow_kind,
                    "running setup pairing ceremony off the request loop"
                );

                let ctx = ctx.clone();
                let registry = Arc::clone(&self.registry);
                let prefix = self.config.owned_prefix.clone();
                let request_event = event.clone();
                let task_shutdown = shutdown.clone();
                pairings.spawn(async move {
                    run_pairing_task(
                        ctx,
                        registry,
                        prefix,
                        thing_id,
                        request_event,
                        invocation,
                        task_shutdown,
                        ack,
                    )
                    .await;
                });
                return;
            }

            let completed = response.completed_fact();
            self.emit_response(ctx, &event, schema_flow_state(), response.to_payload());
            if let Some(completed) = completed {
                self.emit_completed(ctx, thing_id, &event, completed);
            }
            ack_event(ack);
            return;
        }

        // Defensive: a request on an unexpected setup schema still gets a typed answer.
        let payload =
            StepResponse::from_error(None, None, "unsupported_schema: setup").to_payload();
        self.emit_response(ctx, &event, schema_flow_state(), payload);
        ack_event(ack);
    }

    fn emit_response(
        &self,
        ctx: &AdapterContext,
        request: &Event,
        schema: SchemaName,
        payload: Value,
    ) {
        let response = Event::response_to(
            request,
            schema,
            payload,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(response) {
            warn!(error = %err, "Could not answer a setup request");
        }
    }

    fn emit_completed(
        &self,
        ctx: &AdapterContext,
        thing_id: ThingId,
        request: &Event,
        completed: crate::schemas::SetupFlowCompleted,
    ) {
        let payload = serde_json::to_value(completed).unwrap_or_default();
        let fact = Event::derived_from(
            request,
            thing_id,
            self.config.owned_prefix.clone(),
            schema_flow_completed(),
            payload,
            EventKind::Fact,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(fact) {
            warn!(error = %err, "Could not announce that a setup finished");
        }
    }

    /// Returns `true` when the event came from a principal this adapter trusts for discovery.
    fn trusted_discovery(&self, event: &Event) -> bool {
        self.config
            .trusted_discovery_principals
            .contains(&event.emitter)
    }

    fn handle_discovered(&self, ctx: &AdapterContext, thing_id: ThingId, event: &Event) {
        if !self.trusted_discovery(event) {
            debug!(
                emitter = %event.emitter,
                "ignoring discovery.found@1 from an untrusted principal"
            );
            return;
        }
        let payload: DiscoveryFoundPayload = match serde_json::from_value(event.payload.clone()) {
            Ok(payload) => payload,
            Err(err) => {
                warn!(error = %err, "Ignored a found device the hub could not read");
                return;
            }
        };
        let Some(candidate) = self.registry.lock().record_candidate(&payload) else {
            return;
        };

        let candidate_payload = serde_json::to_value(&candidate).unwrap_or_default();
        let fact = Event::derived_from(
            event,
            thing_id,
            self.config.owned_prefix.clone(),
            schema_flow_candidate(),
            candidate_payload,
            EventKind::Fact,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(fact) {
            warn!(error = %err, "Could not offer a found device for setup");
        }
    }

    fn handle_lost(&self, event: &Event) {
        if !self.trusted_discovery(event) {
            debug!(
                emitter = %event.emitter,
                "ignoring discovery.lost@1 from an untrusted principal"
            );
            return;
        }
        let payload: DiscoveryLostPayload = match serde_json::from_value(event.payload.clone()) {
            Ok(payload) => payload,
            Err(err) => {
                warn!(error = %err, "Ignored a lost device the hub could not read");
                return;
            }
        };
        self.registry.lock().forget_candidate(&payload.fingerprint);
    }
}

/// Completes one pairing ceremony, then answers the original request and acks its delivery.
#[allow(clippy::too_many_arguments)]
async fn run_pairing_task(
    ctx: AdapterContext,
    registry: Arc<Mutex<FlowRegistry>>,
    prefix: Path,
    thing_id: ThingId,
    request: Event,
    invocation: crate::flows::PairingInvocation,
    shutdown: watch::Receiver<bool>,
    ack: Option<totem_adapter_sdk::totem_core::AckHandle>,
) {
    let flow_id = invocation.flow_id;
    // The ceremony must stop on either the adapter-wide shutdown or this flow's own cancel,
    // so both watches are merged into one stop signal the pairer observes. The forwarder lives
    // in a `JoinSet` so it can never outlive this task, even if the task itself is aborted.
    let (combined_stop_tx, combined_stop_rx) = watch::channel(false);
    let mut forwarder = JoinSet::new();
    forwarder.spawn(forward_stop(
        shutdown,
        invocation.cancel_rx,
        combined_stop_tx,
    ));
    let outcome = execute_pairing(invocation.call, combined_stop_rx).await;
    forwarder.shutdown().await;

    let response = registry.lock().complete_pairing(&flow_id, outcome);
    let completed = response.completed_fact();

    let response_event = Event::response_to(
        &request,
        schema_flow_state(),
        response.to_payload(),
        ctx.principal().clone(),
        Origin::Adapter,
    );
    if let Err(err) = ctx.emit(response_event) {
        warn!(error = %err, "Could not answer a pairing request");
    }

    if let Some(completed) = completed {
        let payload = serde_json::to_value(completed).unwrap_or_default();
        let fact = Event::derived_from(
            &request,
            thing_id,
            prefix,
            schema_flow_completed(),
            payload,
            EventKind::Fact,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(fact) {
            warn!(error = %err, "Could not announce that a setup finished");
        }
    }

    ack_event(ack);
}

fn ack_event(ack: Option<totem_adapter_sdk::totem_core::AckHandle>) {
    if let Some(ack) = ack {
        ack.ack();
    }
}

/// Forwards the first stop signal from the adapter-wide `shutdown` watch or a single flow's
/// `cancel` watch into one combined stop watch the pairer observes.
///
/// The task is shut down (and therefore aborted) as soon as the ceremony returns, so a
/// completed pairing never leaves a watch forwarder behind.
async fn forward_stop(
    mut shutdown: watch::Receiver<bool>,
    mut cancel: watch::Receiver<bool>,
    combined: watch::Sender<bool>,
) {
    if *shutdown.borrow() || *cancel.borrow() {
        let _ = combined.send(true);
        return;
    }
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = combined.send(true);
                    return;
                }
            }
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    let _ = combined.send(true);
                    return;
                }
            }
        }
    }
}

/// Empties the pairing set on shutdown: pairers honour the same watch channel, so a clean
/// drain is normally instantaneous; a stuck pairer is aborted after [`PAIRING_DRAIN_TIMEOUT`].
async fn drain_pairings(pairings: &mut JoinSet<()>) {
    let deadline = tokio::time::Instant::now() + PAIRING_DRAIN_TIMEOUT;
    while !pairings.is_empty() {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                pairings.abort_all();
                break;
            }
            joined = pairings.join_next() => {
                match joined {
                    Some(Err(err)) => warn!(error = %err, "setup pairing task failed"),
                    Some(Ok(())) => {}
                    None => break,
                }
            }
        }
    }
    while pairings.join_next().await.is_some() {}
}

#[async_trait]
impl Adapter for SetupAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // 0. A configuration that is invalid at boot (e.g. a widened CIDR list) must never
        //    run: re-validate so a hand-built adapter cannot bypass `try_new`.
        self.config.validate()?;

        // 1. Register every guided setup schema (`setup.flow.step@1` is ephemeral).
        for schema in all_setup_schemas() {
            ctx.register_schema(schema)?;
        }

        // 2. Mount `{owned_prefix}` as this adapter's Thing so responses resolve authoritatively.
        let thing_id = ctx.register_thing(
            self.config.owned_prefix.clone(),
            self.manifest.schemas_emitted.clone(),
            self.manifest.schemas_accepted.clone(),
        )?;

        // 3. Passive discovery observers, scoped to the discovery namespace only (exact path and
        //    everything below it) and retained so a late boot still sees candidates.
        let discovery_exact = GrantTarget::ExactPath(self.config.discovery_prefix.clone());
        let discovery_glob = GrantTarget::PathGlob(
            PathGlob::new(format!(
                "{}/**",
                self.config.discovery_prefix.as_str().trim_end_matches('/')
            ))
            .expect("discovery prefix yields a valid path glob"),
        );
        let found_exact = ctx.subscribe_observer(
            RouteFilter::new(
                discovery_exact.clone(),
                SchemaPattern::Exact(discovery_found()),
            )
            .with_retained(true),
            DeliveryClass::Latest { capacity: 256 },
        );
        let found_glob = ctx.subscribe_observer(
            RouteFilter::new(
                discovery_glob.clone(),
                SchemaPattern::Exact(discovery_found()),
            )
            .with_retained(true),
            DeliveryClass::Latest { capacity: 256 },
        );
        let lost_exact = ctx.subscribe_observer(
            RouteFilter::new(discovery_exact, SchemaPattern::Exact(discovery_lost()))
                .with_retained(true),
            DeliveryClass::Latest { capacity: 256 },
        );
        let lost_glob = ctx.subscribe_observer(
            RouteFilter::new(discovery_glob, SchemaPattern::Exact(discovery_lost()))
                .with_retained(true),
            DeliveryClass::Latest { capacity: 256 },
        );

        // 4. Active request handlers on the exact setup prefix.
        let list_sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.config.owned_prefix.clone()),
                SchemaPattern::Exact(schema_flow_list()),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 64 },
        );
        let start_sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.config.owned_prefix.clone()),
                SchemaPattern::Exact(schema_flow_start()),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 64 },
        );
        let step_sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.config.owned_prefix.clone()),
                SchemaPattern::Exact(schema_flow_step()),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 64 },
        );

        // 5. Ready: schemas registered, prefix mounted, subscriptions active.
        let _ = self.ready_tx.send(true);

        // 6. Event loop. Pairing ceremonies run on `pairings`, never inline.
        let mut pairings: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                joined = pairings.join_next(), if !pairings.is_empty() => {
                    match joined {
                        Some(Err(err)) => warn!(error = %err, "setup pairing task failed"),
                        Some(Ok(())) => {}
                        None => {}
                    }
                }
                maybe = list_sub.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_request(&ctx, thing_id, delivery, &mut pairings, &shutdown);
                }
                maybe = start_sub.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_request(&ctx, thing_id, delivery, &mut pairings, &shutdown);
                }
                maybe = step_sub.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_request(&ctx, thing_id, delivery, &mut pairings, &shutdown);
                }
                maybe = found_exact.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_discovered(&ctx, thing_id, &delivery.event);
                    if let Some(ack) = delivery.ack { ack.ack(); }
                }
                maybe = found_glob.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_discovered(&ctx, thing_id, &delivery.event);
                    if let Some(ack) = delivery.ack { ack.ack(); }
                }
                maybe = lost_exact.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_lost(&delivery.event);
                    if let Some(ack) = delivery.ack { ack.ack(); }
                }
                maybe = lost_glob.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_lost(&delivery.event);
                    if let Some(ack) = delivery.ack { ack.ack(); }
                }
            }
        }

        let _ = self.ready_tx.send(false);
        drain_pairings(&mut pairings).await;
        Ok(())
    }
}

fn empty_list_payload() -> Value {
    json!({
        "available_flows": [],
        "discovered_candidates": [],
        "active_flows": [],
    })
}

fn invalid_list_payload() -> Value {
    json!({
        "available_flows": [],
        "discovered_candidates": [],
        "active_flows": [],
        "error": INVALID_LIST_REQUEST,
    })
}

fn build_manifest(config: &SetupAdapterConfig) -> AdapterManifest {
    let principal = config.principal.clone();
    let root = PrincipalId::root();
    let prefix = config.owned_prefix.clone();
    let glob = PathGlob::new(format!("{}/**", prefix.as_str()))
        .expect("owned prefix yields a valid path glob");
    let bus_path = Path::new("/system/bus").expect("static bus path valid");
    let discovery_glob = PathGlob::new(format!(
        "{}/**",
        config.discovery_prefix.as_str().trim_end_matches('/')
    ))
    .expect("discovery prefix yields a valid path glob");

    let mut bus_grants = Vec::new();

    // Schema registration on the reserved bus path.
    for schema in all_setup_schemas() {
        bus_grants.push(Grant::new(
            principal.clone(),
            BusAction::RegisterSchema,
            GrantTarget::ExactPath(bus_path.clone()),
            SchemaPattern::Exact(schema.name),
            GrantEffect::Allow,
            root.clone(),
        ));
    }

    // Emit/mount our own namespace (exact prefix and everything below it).
    bus_grants.push(
        Grant::new(
            principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(prefix.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        )
        .with_follow_new(true),
    );
    bus_grants.push(Grant::new(
        principal.clone(),
        BusAction::Emit,
        GrantTarget::PathGlob(glob),
        SchemaPattern::Any,
        GrantEffect::Allow,
        root.clone(),
    ));
    bus_grants.push(
        Grant::new(
            principal.clone(),
            BusAction::Mount,
            GrantTarget::ExactPath(prefix.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        )
        .with_follow_new(true),
    );
    bus_grants.push(Grant::new(
        principal.clone(),
        BusAction::Mount,
        GrantTarget::PathGlob(
            PathGlob::new(format!("{}/**", prefix.as_str()))
                .expect("owned prefix yields a valid path glob"),
        ),
        SchemaPattern::Any,
        GrantEffect::Allow,
        root.clone(),
    ));

    // Receive setup requests on the exact prefix.
    for schema in [schema_flow_list(), schema_flow_start(), schema_flow_step()] {
        bus_grants.push(
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                GrantTarget::ExactPath(prefix.clone()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                root.clone(),
            )
            .with_follow_new(true),
        );
        bus_grants.push(Grant::new(
            principal.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(
                PathGlob::new(format!("{}/**", prefix.as_str()))
                    .expect("owned prefix yields a valid path glob"),
            ),
            SchemaPattern::Exact(schema),
            GrantEffect::Allow,
            root.clone(),
        ));
    }

    // Receive passive discovery facts only from the discovery namespace. `follow_new` is set
    // because the discovery Thing is mounted after this adapter boots; without it the grant
    // would downgrade to Ask (or Deny when no policy adapter is active) and receive nothing.
    for schema in [discovery_found(), discovery_lost()] {
        bus_grants.push(
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                GrantTarget::ExactPath(config.discovery_prefix.clone()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                root.clone(),
            )
            .with_follow_new(true),
        );
        bus_grants.push(
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(discovery_glob.clone()),
                SchemaPattern::Exact(schema),
                GrantEffect::Allow,
                root.clone(),
            )
            .with_follow_new(true),
        );
    }

    AdapterManifest {
        name: config.name.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        principal: config.principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: config.owned_prefix.clone(),
        is_policy_adapter: false,
        schemas_emitted: vec![
            schema_flow_list_response(),
            schema_flow_state(),
            schema_flow_candidate(),
            schema_flow_completed(),
        ],
        schemas_accepted: vec![schema_flow_list(), schema_flow_start(), schema_flow_step()],
        bus_grants,
        sandbox: vec![
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: config.allowed_cidrs.clone(),
            }),
            SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                handle: SETUP_SECRET_HANDLE.to_string(),
            }),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_declares_all_setup_schemas_and_strictly_local_egress() {
        let adapter = SetupAdapter::with_defaults();
        let manifest = adapter.manifest();
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_SETUP_PREFIX);
        manifest
            .validate()
            .expect("default setup manifest must validate");

        for schema in [
            schema_flow_list_response(),
            schema_flow_state(),
            schema_flow_candidate(),
            schema_flow_completed(),
        ] {
            assert!(manifest.schemas_emitted.contains(&schema));
        }
        for schema in [schema_flow_list(), schema_flow_start(), schema_flow_step()] {
            assert!(manifest.schemas_accepted.contains(&schema));
        }

        let has_register = manifest.bus_grants.iter().any(|grant| {
            grant.action == BusAction::RegisterSchema
                && matches!(&grant.schema, SchemaPattern::Exact(name) if *name == schema_flow_step())
        });
        assert!(
            has_register,
            "manifest must grant RegisterSchema on '/system/bus' for setup.flow.step@1"
        );

        let egress = manifest
            .sandbox
            .iter()
            .find_map(|cap| match cap {
                SandboxCapability::Egress(rule) => Some(rule),
                _ => None,
            })
            .expect("egress rule");
        assert!(matches!(egress, EgressRule::LocalOnly { .. }));
        assert!(!egress.allows_internet());

        // The Exfiltration Triangle pairs DirectLocalOnly secrets with local-only egress.
        let secret = manifest
            .sandbox
            .iter()
            .find_map(|cap| match cap {
                SandboxCapability::Secret(mode) => Some(mode),
                _ => None,
            })
            .expect("secret capability");
        assert_eq!(
            secret,
            &SecretMode::DirectLocalOnly {
                handle: SETUP_SECRET_HANDLE.to_string()
            }
        );
        assert!(manifest.owned_prefix.as_str() == DEFAULT_SETUP_PREFIX);
        let discovery_grant = manifest.bus_grants.iter().any(|grant| {
            grant.action == BusAction::Receive
                && matches!(&grant.target, GrantTarget::ExactPath(path) if path.as_str() == DEFAULT_DISCOVERY_PREFIX)
        });
        assert!(
            discovery_grant,
            "discovery receives must be scoped to the discovery prefix"
        );
    }

    #[test]
    fn invalid_configurations_are_rejected_before_a_manifest_exists() {
        let empty = SetupAdapterConfig {
            allowed_cidrs: Vec::new(),
            ..SetupAdapterConfig::default()
        };
        assert!(SetupAdapter::try_new(empty).is_err());

        let public = SetupAdapterConfig {
            allowed_cidrs: vec!["0.0.0.0/0".to_string()],
            ..SetupAdapterConfig::default()
        };
        assert!(SetupAdapter::try_new(public).is_err());

        // Even a manifest built by hand around a widened CIDR list fails core validation.
        let widened = SetupAdapterConfig {
            allowed_cidrs: vec!["0.0.0.0/0".to_string()],
            ..SetupAdapterConfig::default()
        };
        assert!(build_manifest(&widened).validate().is_err());

        let no_discovery = SetupAdapterConfig {
            trusted_discovery_principals: Vec::new(),
            ..SetupAdapterConfig::default()
        };
        assert!(SetupAdapter::try_new(no_discovery).is_err());
    }

    #[test]
    fn malformed_request_messages_are_fixed_constants() {
        for message in [
            INVALID_STEP_REQUEST,
            INVALID_START_REQUEST,
            INVALID_LIST_REQUEST,
        ] {
            assert!(!message.contains('{'));
            assert!(message.starts_with("invalid_"));
        }
    }
}
