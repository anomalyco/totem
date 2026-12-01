//! `totem-adapter-flow`: Removable, data-driven Flow Engine Adapter for Totem.
//!
//! Strictly implements `totem_core::Adapter` against the public `AdapterContext`
//! API only (zero private core hooks). Evaluates serializable [`FlowSpec`]
//! definitions (`trigger_route`, `filter_predicates`, `transform`, `emit_actions`),
//! preserves `causality` (`trace_id`, `caused_by`, decremented `hop_count`) and
//! monotonic `provenance` (including installer provenance and coalesced bucket
//! taint) on every emitted fact or request, and enforces fail-closed manager
//! authorization on dynamic flow management (`flow.upsert.request@1`,
//! `flow.remove.request@1`, `flow.list.request@1`).

pub mod clock;
pub mod eval;
pub mod spec;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, Provenance, RejectionReason, RouteFilter, SandboxCapability, SchemaName,
    SchemaPattern, SubscriberClass, Subscription, ThingId,
};

pub use clock::{FlowClock, SystemFlowClock, VirtualFlowClock};
pub use eval::{
    apply_transform, apply_transform_at_elapsed, apply_transform_at_instant, build_derived_events,
    evaluate_predicate, evaluate_predicate_on_payload, evaluate_predicates, render_string_template,
    render_template, resolve_field, BoundedLru, BuiltOutputs, FlowRuntimeState, TransformOutcome,
    MAX_COALESCE_ENTRY_BYTES, MAX_COALESCE_FIELDS, MAX_STATE_KEYS,
};
pub use spec::{
    flow_list_request_schema_name, flow_list_response_schema_name, flow_management_schemas,
    flow_remove_request_schema_name, flow_remove_response_schema_name,
    flow_upsert_request_schema_name, flow_upsert_response_schema_name, DebounceMode, EmitAction,
    EventKindMatch, FieldMapping, FilterPredicate, FlowListRequest, FlowListResponse,
    FlowManagerPolicy, FlowRemoveRequest, FlowRemoveResponse, FlowSpec, FlowUpsertRequest,
    FlowUpsertResponse, MapOp, TimeZoneSpec, TransformSpec, TriggerRoute, FLOW_LIST_REQUEST_SCHEMA,
    FLOW_LIST_RESPONSE_SCHEMA, FLOW_REMOVE_REQUEST_SCHEMA, FLOW_REMOVE_RESPONSE_SCHEMA,
    FLOW_UPSERT_REQUEST_SCHEMA, FLOW_UPSERT_RESPONSE_SCHEMA, MAX_DEBOUNCE_WINDOW_MS,
    MAX_EMIT_ACTIONS, MAX_FILTER_PREDICATES, MAX_FLOW_REQUEST_DEADLINE_MS, MAX_HOLD_DURATION_MS,
    MAX_PIPELINE_STEPS, MAX_TZ_OFFSET_MINUTES, MIN_DEBOUNCE_WINDOW_MS,
    MIN_FLOW_REQUEST_DEADLINE_MS, MIN_HOLD_DURATION_MS,
};

/// Default cap on concurrent in-flight `EmitRequest` tasks spawned by the Flow Engine.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 64;

/// Atomic observability counters exposed by [`FlowEngineAdapter`].
#[derive(Debug, Default)]
pub struct FlowEngineStats {
    events_received: AtomicU64,
    events_filtered_out: AtomicU64,
    facts_emitted: AtomicU64,
    requests_sent: AtomicU64,
    requests_confirmed: AtomicU64,
    requests_rejected: AtomicU64,
    requests_dropped_backpressure: AtomicU64,
    unresolved_targets: AtomicU64,
    loop_terminations: AtomicU64,
    emit_errors: AtomicU64,
}

/// Snapshot of [`FlowEngineStats`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowEngineStatsSnapshot {
    pub events_received: u64,
    pub events_filtered_out: u64,
    pub facts_emitted: u64,
    pub requests_sent: u64,
    pub requests_confirmed: u64,
    pub requests_rejected: u64,
    pub requests_dropped_backpressure: u64,
    pub unresolved_targets: u64,
    pub loop_terminations: u64,
    pub emit_errors: u64,
}

impl FlowEngineStats {
    pub fn snapshot(&self) -> FlowEngineStatsSnapshot {
        FlowEngineStatsSnapshot {
            events_received: self.events_received.load(Ordering::Relaxed),
            events_filtered_out: self.events_filtered_out.load(Ordering::Relaxed),
            facts_emitted: self.facts_emitted.load(Ordering::Relaxed),
            requests_sent: self.requests_sent.load(Ordering::Relaxed),
            requests_confirmed: self.requests_confirmed.load(Ordering::Relaxed),
            requests_rejected: self.requests_rejected.load(Ordering::Relaxed),
            requests_dropped_backpressure: self
                .requests_dropped_backpressure
                .load(Ordering::Relaxed),
            unresolved_targets: self.unresolved_targets.load(Ordering::Relaxed),
            loop_terminations: self.loop_terminations.load(Ordering::Relaxed),
            emit_errors: self.emit_errors.load(Ordering::Relaxed),
        }
    }
}

/// Configuration for [`FlowEngineAdapter`].
#[derive(Debug, Clone)]
pub struct FlowEngineConfig {
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub initial_flows: Vec<FlowSpec>,
    /// Additional bus grants declared in the manifest for trigger subscriptions and emit actions.
    pub extra_grants: Vec<Grant>,
    /// Principals (in addition to non-tainted `PrincipalId::root()`) authorized to manage flows.
    pub manager_policies: Vec<FlowManagerPolicy>,
    /// Maximum concurrent in-flight `EmitRequest` tasks.
    pub max_concurrent_requests: usize,
    /// Injectable monotonic clock driving `Hold` and `Debounce` timers (defaults to [`SystemFlowClock`]).
    pub clock: Arc<dyn FlowClock>,
}

impl Default for FlowEngineConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowEngineConfig {
    /// Creates a least-privilege, fail-closed default configuration rooted at `/adapters/flow`.
    pub fn new() -> Self {
        Self {
            principal: PrincipalId::new("/adapters/flow").expect("static flow principal valid"),
            owned_prefix: Path::new("/adapters/flow").expect("static flow prefix valid"),
            initial_flows: Vec::new(),
            extra_grants: Vec::new(),
            manager_policies: Vec::new(),
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            clock: Arc::new(SystemFlowClock::new()),
        }
    }

    /// Injects a custom [`FlowClock`] (e.g. [`VirtualFlowClock`] for millisecond hold timer tests).
    pub fn with_clock(mut self, clock: Arc<dyn FlowClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_prefix(mut self, principal: PrincipalId, owned_prefix: Path) -> Self {
        self.principal = principal;
        self.owned_prefix = owned_prefix;
        self
    }

    pub fn with_initial_flows(mut self, flows: Vec<FlowSpec>) -> Self {
        self.initial_flows = flows;
        self
    }

    pub fn with_grant(mut self, grant: Grant) -> Self {
        self.extra_grants.push(grant);
        self
    }

    /// Authorizes a non-tainted, non-LLM principal to manage flows.
    pub fn with_manager(mut self, principal: PrincipalId) -> Self {
        self.manager_policies
            .push(FlowManagerPolicy::allow_principal(principal));
        self
    }

    /// Adds an explicit scoped [`FlowManagerPolicy`].
    pub fn with_manager_policy(mut self, policy: FlowManagerPolicy) -> Self {
        self.manager_policies.push(policy);
        self
    }

    /// Sets the semaphore cap on concurrent in-flight `EmitRequest` tasks.
    pub fn with_max_concurrent_requests(mut self, cap: usize) -> Self {
        self.max_concurrent_requests = cap.max(1);
        self
    }

    /// Adds explicit `Receive`, `Emit`, and `Request` grants over `target` and `schema`.
    pub fn with_flow_access(mut self, target: GrantTarget, schema: SchemaPattern) -> Self {
        for action in [BusAction::Receive, BusAction::Emit, BusAction::Request] {
            self.extra_grants.push(Grant::new(
                self.principal.clone(),
                action,
                target.clone(),
                schema.clone(),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        self
    }
}

struct RunningFlow {
    spec: FlowSpec,
    installed_by: PrincipalId,
    install_provenance: Provenance,
    cancel_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

struct HoldCompletion {
    step_idx: usize,
    group_key: String,
    retrigger: bool,
}

struct DeferredEntry {
    deadline: Duration,
    trigger: Event,
    payload: Value,
    provenance: Provenance,
    remaining_steps: Vec<TransformSpec>,
    hold: Option<HoldCompletion>,
}

/// Removable data-driven Flow Engine Adapter implementing `totem_core::Adapter`.
pub struct FlowEngineAdapter {
    manifest: AdapterManifest,
    config: FlowEngineConfig,
    stats: Arc<FlowEngineStats>,
    request_semaphore: Arc<Semaphore>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl FlowEngineAdapter {
    /// Creates a new [`FlowEngineAdapter`] after validating all initial [`FlowSpec`]s.
    pub fn new(config: FlowEngineConfig) -> Result<Self, CoreError> {
        for flow in &config.initial_flows {
            flow.validate().map_err(CoreError::Adapter)?;
        }
        let manifest = Self::build_manifest(&config)?;
        let request_semaphore = Arc::new(Semaphore::new(config.max_concurrent_requests.max(1)));
        let (ready_tx, ready_rx) = watch::channel(false);
        Ok(Self {
            manifest,
            config,
            stats: Arc::new(FlowEngineStats::default()),
            request_semaphore,
            ready_tx,
            ready_rx,
        })
    }

    /// Returns a snapshot of runtime observability counters.
    pub fn stats(&self) -> FlowEngineStatsSnapshot {
        self.stats.snapshot()
    }

    /// Waits until the adapter has registered its management Thing, schemas, and initial flows.
    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(CoreError::Adapter(
                    "flow engine shut down before becoming ready".to_string(),
                ));
            }
        }
    }

    /// Builds the declarative [`AdapterManifest`] for `config`.
    pub fn build_manifest(config: &FlowEngineConfig) -> Result<AdapterManifest, CoreError> {
        let own_glob = if config.owned_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))?
        };
        let bus_path = Path::new("/system/bus").expect("static bus path valid");

        let mut bus_grants = Vec::new();
        for schema in flow_management_schemas() {
            bus_grants.push(Grant::new(
                config.principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(bus_path.clone()),
                SchemaPattern::Exact(schema.name),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }

        bus_grants.extend([
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(flow_upsert_request_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(flow_remove_request_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(flow_list_request_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(flow_upsert_response_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(flow_remove_response_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(flow_list_response_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(own_glob),
                SchemaPattern::Exact(SchemaName::adapter_health()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ]);

        for mut g in config.extra_grants.clone() {
            g.principal = config.principal.clone();
            bus_grants.push(g);
        }

        Ok(AdapterManifest {
            name: "totem-adapter-flow".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted: vec![
                flow_upsert_response_schema_name(),
                flow_remove_response_schema_name(),
                flow_list_response_schema_name(),
                SchemaName::adapter_health(),
            ],
            schemas_accepted: vec![
                flow_upsert_request_schema_name(),
                flow_remove_request_schema_name(),
                flow_list_request_schema_name(),
            ],
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        })
    }

    fn authorize_upsert(
        &self,
        req: &Event,
        spec: &FlowSpec,
        existing: Option<&RunningFlow>,
    ) -> Result<(), String> {
        let is_tainted = req.provenance.llm_derived || req.provenance.tainted_by_external;

        if req.emitter.is_root() {
            if is_tainted {
                return Err(
                    "unauthorized: tainted or llm-derived request cannot upsert flows".to_string(),
                );
            }
            return Ok(());
        }

        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return Err(format!(
                "unauthorized: principal '{}' is not permitted to upsert flows",
                req.emitter
            ));
        };

        if is_tainted && !policy.allow_tainted_or_llm {
            return Err(format!(
                "unauthorized: tainted or llm-derived principal '{}' cannot upsert flows",
                req.emitter
            ));
        }

        if let Some(prev) = existing {
            if prev.installed_by != req.emitter && !policy_covers_flow(policy, &prev.spec) {
                return Err(format!(
                    "unauthorized: principal '{}' cannot overwrite flow '{}' owned by '{}'",
                    req.emitter, prev.spec.id, prev.installed_by
                ));
            }
        }

        if !policy_covers_flow(policy, spec) {
            return Err(format!(
                "unauthorized: principal '{}' is not permitted for flow '{}' trigger or emit targets",
                req.emitter, spec.id
            ));
        }

        Ok(())
    }

    fn authorize_remove(
        &self,
        req: &Event,
        existing: Option<&RunningFlow>,
    ) -> Result<(), String> {
        let is_tainted = req.provenance.llm_derived || req.provenance.tainted_by_external;

        if req.emitter.is_root() {
            if is_tainted {
                return Err(
                    "unauthorized: tainted or llm-derived request cannot remove flows".to_string(),
                );
            }
            return Ok(());
        }

        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return Err(format!(
                "unauthorized: principal '{}' is not permitted to remove flows",
                req.emitter
            ));
        };

        if is_tainted && !policy.allow_tainted_or_llm {
            return Err(format!(
                "unauthorized: tainted or llm-derived principal '{}' cannot remove flows",
                req.emitter
            ));
        }

        if let Some(prev) = existing {
            if prev.installed_by != req.emitter && !policy_covers_flow(policy, &prev.spec) {
                return Err(format!(
                    "unauthorized: principal '{}' cannot remove flow '{}' owned by '{}'",
                    req.emitter, prev.spec.id, prev.installed_by
                ));
            }
        }

        Ok(())
    }

    fn authorize_list(&self, req: &Event) -> Result<(), String> {
        let is_tainted = req.provenance.llm_derived || req.provenance.tainted_by_external;
        if req.emitter.is_root() {
            if is_tainted {
                return Err(
                    "unauthorized: tainted or llm-derived request cannot list flows".to_string(),
                );
            }
            return Ok(());
        }

        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return Err(format!(
                "unauthorized: principal '{}' is not permitted to list flows",
                req.emitter
            ));
        };

        if is_tainted && !policy.allow_tainted_or_llm {
            return Err(format!(
                "unauthorized: tainted or llm-derived principal '{}' cannot list flows",
                req.emitter
            ));
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_flow_task(
        ctx: AdapterContext,
        stats: Arc<FlowEngineStats>,
        request_semaphore: Arc<Semaphore>,
        clock: Arc<dyn FlowClock>,
        spec: FlowSpec,
        installed_by: PrincipalId,
        install_provenance: Provenance,
    ) -> RunningFlow {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        // Attach trigger subscription synchronously as a passive Observer (M4) BEFORE spawning
        // so newly upserted flows are immediately live when the upsert response is emitted
        // and never mask NoRoute on other adapters' request paths.
        let sub = if spec.enabled {
            Some(
                ctx.subscribe_observer(
                    spec.trigger_route.filter.clone(),
                    spec.trigger_route.delivery,
                ),
            )
        } else {
            None
        };
        let task_spec = spec.clone();
        let task = tokio::spawn(async move {
            if let Some(subscription) = sub {
                run_flow_loop(
                    ctx,
                    stats,
                    request_semaphore,
                    clock,
                    task_spec,
                    install_provenance,
                    subscription,
                    cancel_rx,
                )
                .await;
            }
        });
        RunningFlow {
            spec,
            installed_by,
            install_provenance,
            cancel_tx,
            task,
        }
    }

    async fn stop_running_flow(running: RunningFlow) {
        let _ = running.cancel_tx.send(true);
        let _ = running.task.await;
    }
}

fn policy_covers_flow(policy: &FlowManagerPolicy, spec: &FlowSpec) -> bool {
    let trigger_ok = target_covered_by(
        &spec.trigger_route.filter.target,
        &policy.allowed_trigger_targets,
    );
    if !trigger_ok {
        return false;
    }
    spec.emit_actions.iter().all(|action| {
        let candidate = GrantTarget::ExactPath(action.target_path().clone());
        target_covered_by(&candidate, &policy.allowed_emit_targets)
    })
}

fn target_covered_by(candidate: &GrantTarget, allowed: &[GrantTarget]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    allowed.iter().any(|parent| match (candidate, parent) {
        (GrantTarget::ExactPath(c), GrantTarget::ExactPath(p)) => c == p,
        (GrantTarget::ExactPath(c), GrantTarget::PathGlob(g)) => g.matches(c),
        (GrantTarget::PathGlob(c), GrantTarget::PathGlob(p)) => c.is_subset_of(p),
        (GrantTarget::PathGlob(c), GrantTarget::ExactPath(p)) => c.as_str() == p.as_str(),
        (GrantTarget::Thing(c), GrantTarget::Thing(p)) => c == p,
        _ => false,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_loop(
    ctx: AdapterContext,
    stats: Arc<FlowEngineStats>,
    request_semaphore: Arc<Semaphore>,
    clock: Arc<dyn FlowClock>,
    spec: FlowSpec,
    install_provenance: Provenance,
    sub: Subscription,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let mut state = FlowRuntimeState::new();
    let mut deferred: HashMap<String, DeferredEntry> = HashMap::new();

    loop {
        if *cancel_rx.borrow() {
            break;
        }

        let next_deadline = deferred.values().map(|d| d.deadline).min();

        tokio::select! {
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            _ = async {
                match next_deadline {
                    Some(deadline) => clock.sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let now = clock.now();
                let due_keys: Vec<String> = deferred
                    .iter()
                    .filter(|(_, entry)| entry.deadline <= now)
                    .map(|(k, _)| k.clone())
                    .collect();
                for key in due_keys {
                    if let Some(entry) = deferred.remove(&key) {
                        if let Some(hold) = entry.hold {
                            if hold.retrigger {
                                state.reset_hold_idle(hold.step_idx, &hold.group_key);
                            } else {
                                state.mark_hold_fired(hold.step_idx, &hold.group_key);
                            }
                        }
                        let resolved = if entry.remaining_steps.is_empty() {
                            Some((entry.payload, entry.provenance))
                        } else {
                            let tail = TransformSpec::Pipeline {
                                steps: entry.remaining_steps,
                            };
                            match apply_transform_at_elapsed(
                                &tail,
                                &mut state,
                                &entry.trigger,
                                entry.payload,
                                entry.provenance,
                                now,
                            ) {
                                TransformOutcome::Emit { payload, provenance } => {
                                    Some((payload, provenance))
                                }
                                TransformOutcome::Suppressed => None,
                                TransformOutcome::Deferred {
                                    key: nested_key,
                                    delay_ms,
                                    payload,
                                    provenance,
                                    remaining_steps,
                                } => {
                                    insert_deferred_bounded(
                                        &mut deferred,
                                        nested_key,
                                        DeferredEntry {
                                            deadline: now.saturating_add(Duration::from_millis(delay_ms)),
                                            trigger: entry.trigger.clone(),
                                            payload,
                                            provenance,
                                            remaining_steps,
                                            hold: None,
                                        },
                                    );
                                    None
                                }
                                TransformOutcome::HoldArmed {
                                    key: nested_key,
                                    step_idx,
                                    group_key,
                                    retrigger,
                                    delay_ms,
                                    payload,
                                    provenance,
                                    remaining_steps,
                                } => {
                                    insert_deferred_bounded(
                                        &mut deferred,
                                        nested_key,
                                        DeferredEntry {
                                            deadline: now.saturating_add(Duration::from_millis(delay_ms)),
                                            trigger: entry.trigger.clone(),
                                            payload,
                                            provenance,
                                            remaining_steps,
                                            hold: Some(HoldCompletion {
                                                step_idx,
                                                group_key,
                                                retrigger,
                                            }),
                                        },
                                    );
                                    None
                                }
                                TransformOutcome::HoldRefreshed {
                                    key: nested_key,
                                    payload,
                                    provenance,
                                } => {
                                    if let Some(existing) = deferred.get_mut(&nested_key) {
                                        existing.provenance =
                                            provenance.merge_parent(&existing.provenance);
                                        existing.payload = payload;
                                        existing.trigger = entry.trigger.clone();
                                    }
                                    None
                                }
                                TransformOutcome::HoldCancelled { key: nested_key } => {
                                    deferred.remove(&nested_key);
                                    None
                                }
                            }
                        };
                        if let Some((payload, transform_prov)) = resolved {
                            dispatch_outputs(
                                &ctx,
                                &stats,
                                &request_semaphore,
                                &spec,
                                &entry.trigger,
                                &payload,
                                install_provenance,
                                transform_prov,
                            );
                        }
                    }
                }
            }
            maybe_delivery = sub.recv() => {
                let Some(delivery) = maybe_delivery else {
                    break;
                };
                stats.events_received.fetch_add(1, Ordering::Relaxed);
                let incoming = delivery.event;

                if !evaluate_predicates(&spec.filter_predicates, &incoming) {
                    stats.events_filtered_out.fetch_add(1, Ordering::Relaxed);
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                    continue;
                }

                let now = clock.now();
                let outcome = apply_transform_at_elapsed(
                    &spec.transform,
                    &mut state,
                    &incoming,
                    incoming.payload.clone(),
                    incoming.provenance,
                    now,
                );
                match outcome {
                    TransformOutcome::Emit {
                        payload,
                        provenance: transform_prov,
                    } => {
                        dispatch_outputs(
                            &ctx,
                            &stats,
                            &request_semaphore,
                            &spec,
                            &incoming,
                            &payload,
                            install_provenance,
                            transform_prov,
                        );
                    }
                    TransformOutcome::Suppressed => {}
                    TransformOutcome::Deferred {
                        key,
                        delay_ms,
                        payload,
                        provenance,
                        remaining_steps,
                    } => {
                        // Preserve any accumulated taint across superseded buffered entries
                        // for the same debounce key.
                        let merged_prov = deferred
                            .get(&key)
                            .map(|prev| provenance.merge_parent(&prev.provenance))
                            .unwrap_or(provenance);
                        insert_deferred_bounded(
                            &mut deferred,
                            key,
                            DeferredEntry {
                                deadline: now.saturating_add(Duration::from_millis(delay_ms)),
                                trigger: incoming,
                                payload,
                                provenance: merged_prov,
                                remaining_steps,
                                hold: None,
                            },
                        );
                    }
                    TransformOutcome::HoldArmed {
                        key,
                        step_idx,
                        group_key,
                        retrigger,
                        delay_ms,
                        payload,
                        provenance,
                        remaining_steps,
                    } => {
                        let merged_prov = deferred
                            .get(&key)
                            .map(|prev| provenance.merge_parent(&prev.provenance))
                            .unwrap_or(provenance);
                        insert_deferred_bounded(
                            &mut deferred,
                            key,
                            DeferredEntry {
                                deadline: now.saturating_add(Duration::from_millis(delay_ms)),
                                trigger: incoming,
                                payload,
                                provenance: merged_prov,
                                remaining_steps,
                                hold: Some(HoldCompletion {
                                    step_idx,
                                    group_key,
                                    retrigger,
                                }),
                            },
                        );
                    }
                    TransformOutcome::HoldRefreshed {
                        key,
                        payload,
                        provenance,
                    } => {
                        // Preserve the original hold deadline while accumulating monotonic taint.
                        if let Some(existing) = deferred.get_mut(&key) {
                            existing.provenance = provenance.merge_parent(&existing.provenance);
                            existing.payload = payload;
                            existing.trigger = incoming;
                        }
                    }
                    TransformOutcome::HoldCancelled { key } => {
                        deferred.remove(&key);
                    }
                }

                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }
    }
}

fn insert_deferred_bounded(
    deferred: &mut HashMap<String, DeferredEntry>,
    key: String,
    entry: DeferredEntry,
) {
    if !deferred.contains_key(&key) && deferred.len() >= MAX_STATE_KEYS {
        if let Some(oldest_key) = deferred
            .iter()
            .min_by_key(|(_, e)| e.deadline)
            .map(|(k, _)| k.clone())
        {
            deferred.remove(&oldest_key);
        }
    }
    deferred.insert(key, entry);
}

#[allow(clippy::too_many_arguments)]
fn dispatch_outputs(
    ctx: &AdapterContext,
    stats: &Arc<FlowEngineStats>,
    request_semaphore: &Arc<Semaphore>,
    spec: &FlowSpec,
    trigger: &Event,
    transformed_payload: &Value,
    install_provenance: Provenance,
    transform_provenance: Provenance,
) {
    let session = ctx
        .mint_stream_token(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            60,
        )
        .ok()
        .and_then(|tok| ctx.open_session(&tok).ok());

    let resolve = |path: &Path| -> Option<ThingId> {
        session.as_ref().and_then(|s| s.resolve_path(path))
    };

    let built = build_derived_events(
        spec,
        trigger,
        transformed_payload,
        ctx.principal(),
        &resolve,
        &[install_provenance, transform_provenance],
    );

    if built.unresolved_count > 0 {
        stats
            .unresolved_targets
            .fetch_add(built.unresolved_count as u64, Ordering::Relaxed);
        tracing::warn!(
            flow_id = %spec.id,
            unresolved = built.unresolved_count,
            "skipped flow emit action(s) because target path is not mounted"
        );
    }

    for out in built.events {
        match out.kind {
            EventKind::Request { .. } => {
                let Ok(permit) = Arc::clone(request_semaphore).try_acquire_owned() else {
                    stats
                        .requests_dropped_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        flow_id = %spec.id,
                        "dropped flow request due to max concurrent in-flight request cap"
                    );
                    continue;
                };
                stats.requests_sent.fetch_add(1, Ordering::Relaxed);
                let req_ctx = ctx.clone();
                let req_stats = Arc::clone(stats);
                let flow_id = spec.id.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match req_ctx.request(out).await {
                        Ok(resp) => match resp.kind {
                            EventKind::Response { .. } => {
                                req_stats.requests_confirmed.fetch_add(1, Ordering::Relaxed);
                            }
                            EventKind::Rejection {
                                reason: RejectionReason::LoopDetected { detail },
                                ..
                            } => {
                                req_stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(
                                    flow_id = %flow_id,
                                    detail = %detail,
                                    "flow request cleanly terminated by core loop guard"
                                );
                            }
                            EventKind::Rejection { reason, .. } => {
                                req_stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(
                                    flow_id = %flow_id,
                                    reason = ?reason,
                                    "flow request rejected"
                                );
                            }
                            EventKind::Fact | EventKind::Request { .. } => {}
                        },
                        Err(CoreError::LoopDetected(detail)) => {
                            req_stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(
                                flow_id = %flow_id,
                                detail = %detail,
                                "flow request stopped by core loop guard"
                            );
                        }
                        Err(err) => {
                            req_stats.emit_errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                flow_id = %flow_id,
                                error = %err,
                                "flow request submission failed"
                            );
                        }
                    }
                });
            }
            _ => match ctx.emit(out) {
                Ok(_) => {
                    stats.facts_emitted.fetch_add(1, Ordering::Relaxed);
                }
                Err(CoreError::LoopDetected(detail)) => {
                    stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        flow_id = %spec.id,
                        detail = %detail,
                        "flow emission cleanly terminated by core hop_count"
                    );
                }
                Err(err) => {
                    stats.emit_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        flow_id = %spec.id,
                        error = %err,
                        "flow fact emission failed"
                    );
                }
            },
        }
    }
}

#[async_trait]
impl Adapter for FlowEngineAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        for schema in flow_management_schemas() {
            ctx.register_schema(schema)?;
        }

        let _control_thing_id = ctx.register_thing(
            self.config.owned_prefix.clone(),
            vec![
                flow_upsert_response_schema_name(),
                flow_remove_response_schema_name(),
                flow_list_response_schema_name(),
            ],
            vec![
                flow_upsert_request_schema_name(),
                flow_remove_request_schema_name(),
                flow_list_request_schema_name(),
            ],
        )?;

        // Management route is an active Request Handler (RouteRole::Handler).
        let mgmt_sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.config.owned_prefix.clone()),
                SchemaPattern::Any,
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 128 },
        );

        let mut active: BTreeMap<String, RunningFlow> = BTreeMap::new();
        for spec in &self.config.initial_flows {
            let running = Self::spawn_flow_task(
                ctx.clone(),
                Arc::clone(&self.stats),
                Arc::clone(&self.request_semaphore),
                Arc::clone(&self.config.clock),
                spec.clone(),
                PrincipalId::root(),
                Provenance::from_origin(Origin::Human),
            );
            active.insert(spec.id.clone(), running);
        }

        let _ = self.ready_tx.send(true);

        let upsert_schema = flow_upsert_request_schema_name();
        let remove_schema = flow_remove_request_schema_name();
        let list_schema = flow_list_request_schema_name();

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = mgmt_sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let req = delivery.event;

                    if req.schema == upsert_schema {
                        let response_payload = match serde_json::from_value::<FlowUpsertRequest>(req.payload.clone()) {
                            Ok(parsed) => match parsed.spec.validate() {
                                Ok(()) => {
                                    let existing = active.get(&parsed.spec.id);
                                    match self.authorize_upsert(&req, &parsed.spec, existing) {
                                        Ok(()) => {
                                            let id = parsed.spec.id.clone();
                                            let replaced = if let Some(prev) = active.remove(&id) {
                                                Self::stop_running_flow(prev).await;
                                                true
                                            } else {
                                                false
                                            };
                                            let running = Self::spawn_flow_task(
                                                ctx.clone(),
                                                Arc::clone(&self.stats),
                                                Arc::clone(&self.request_semaphore),
                                                Arc::clone(&self.config.clock),
                                                parsed.spec,
                                                req.emitter.clone(),
                                                req.provenance,
                                            );
                                            tracing::debug!(
                                                flow_id = %running.spec.id,
                                                installed_by = %running.installed_by,
                                                install_provenance = ?running.install_provenance,
                                                replaced,
                                                "installed declarative flow"
                                            );
                                            active.insert(id.clone(), running);
                                            FlowUpsertResponse {
                                                ok: true,
                                                id,
                                                replaced,
                                                active_flows: active.len(),
                                                error: None,
                                            }
                                        }
                                        Err(msg) => FlowUpsertResponse {
                                            ok: false,
                                            id: parsed.spec.id,
                                            replaced: false,
                                            active_flows: active.len(),
                                            error: Some(msg),
                                        },
                                    }
                                }
                                Err(msg) => FlowUpsertResponse {
                                    ok: false,
                                    id: parsed.spec.id,
                                    replaced: false,
                                    active_flows: active.len(),
                                    error: Some(msg),
                                },
                            },
                            Err(err) => FlowUpsertResponse {
                                ok: false,
                                id: String::new(),
                                replaced: false,
                                active_flows: active.len(),
                                error: Some(format!("invalid flow.upsert.request@1 payload: {err}")),
                            },
                        };
                        let resp_ev = Event::response_to(
                            &req,
                            flow_upsert_response_schema_name(),
                            serde_json::to_value(&response_payload).unwrap_or_default(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp_ev);
                    } else if req.schema == remove_schema {
                        let response_payload = match serde_json::from_value::<FlowRemoveRequest>(req.payload.clone()) {
                            Ok(parsed) => {
                                let existing = active.get(&parsed.id);
                                match self.authorize_remove(&req, existing) {
                                    Ok(()) => {
                                        let removed = if let Some(prev) = active.remove(&parsed.id) {
                                            Self::stop_running_flow(prev).await;
                                            true
                                        } else {
                                            false
                                        };
                                        FlowRemoveResponse {
                                            ok: true,
                                            id: parsed.id,
                                            removed,
                                            active_flows: active.len(),
                                            error: None,
                                        }
                                    }
                                    Err(msg) => FlowRemoveResponse {
                                        ok: false,
                                        id: parsed.id,
                                        removed: false,
                                        active_flows: active.len(),
                                        error: Some(msg),
                                    },
                                }
                            }
                            Err(err) => FlowRemoveResponse {
                                ok: false,
                                id: String::new(),
                                removed: false,
                                active_flows: active.len(),
                                error: Some(format!("invalid flow.remove.request@1 payload: {err}")),
                            },
                        };
                        let resp_ev = Event::response_to(
                            &req,
                            flow_remove_response_schema_name(),
                            serde_json::to_value(&response_payload).unwrap_or_default(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp_ev);
                    } else if req.schema == list_schema {
                        let response_payload = match self.authorize_list(&req) {
                            Ok(()) => {
                                let flows: Vec<FlowSpec> =
                                    active.values().map(|r| r.spec.clone()).collect();
                                FlowListResponse {
                                    ok: true,
                                    flows,
                                    error: None,
                                }
                            }
                            Err(msg) => FlowListResponse {
                                ok: false,
                                flows: Vec::new(),
                                error: Some(msg),
                            },
                        };
                        let resp_ev = Event::response_to(
                            &req,
                            flow_list_response_schema_name(),
                            serde_json::to_value(&response_payload).unwrap_or_default(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp_ev);
                    }

                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }

        for (_, running) in active {
            Self::stop_running_flow(running).await;
        }
        let _ = self.ready_tx.send(false);

        Ok(())
    }
}
