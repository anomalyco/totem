//! `totem-adapter-flow`: Removable, data-driven Flow Engine Adapter for Totem.
//!
//! Strictly implements `totem_adapter_sdk::totem_core::Adapter` against the public `AdapterContext`
//! API only (zero private core hooks). Evaluates serializable [`FlowSpec`]
//! definitions (`trigger_route`, `filter_predicates`, `transform`, `emit_actions`),
//! preserves `causality` (`trace_id`, `caused_by`, decremented `hop_count`) and
//! monotonic `provenance` (including installer provenance and coalesced bucket
//! taint) on every emitted fact or request, and enforces fail-closed manager
//! authorization on dynamic flow management (`flow.upsert.request@1`,
//! `flow.remove.request@1`, `flow.list.request@1`).

pub mod clock;
pub mod conditions;
pub mod eval;
pub mod protected;
pub mod scene;
pub mod script;
pub mod script_exec;
pub mod simulate;
pub mod spec;
pub mod timing;
pub mod toggle;
pub mod zone;

use totem_adapter_sdk::totem_core::answer::Refusal;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventId, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, PrincipalSession, Provenance, RejectionReason, RouteFilter, SandboxCapability,
    SchemaName, SchemaPattern, SubscriberClass, Subscription, ThingId,
};

pub use clock::{FlowClock, SystemFlowClock, VirtualFlowClock};
pub use conditions::{
    evaluate_condition, first_unmet_condition, ObservedStates, StateCondition, StateLookup,
    SUN_STATE_SCHEMA,
};
pub use zone::{floor_minute, offset_changes, ExactTime, HomeZone};
pub use timing::{
    routine_run_schema, routine_run_schema_name, RoutineRun, RunOutcome, ScheduleMarks,
    LATE_RUN_WINDOW_MINUTES, ROUTINE_RUN_SCHEMA,
};
pub use eval::{
    apply_transform, apply_transform_at_elapsed, apply_transform_at_instant, build_derived_events,
    evaluate_predicate, evaluate_predicate_on_payload, evaluate_predicates, render_string_template,
    render_template, resolve_field, BoundedLru, BuiltOutputs, FlowRuntimeState, TransformOutcome,
    MAX_COALESCE_ENTRY_BYTES, MAX_COALESCE_FIELDS, MAX_STATE_KEYS,
};
pub use toggle::{
    device_toggle_request_schema_name, device_toggle_response_schema_name, DeviceToggleRequest,
    DeviceToggleResponse, DEVICE_TOGGLE_REQUEST, DEVICE_TOGGLE_RESPONSE, SWITCH_TOGGLE_REQUEST,
};
pub use scene::{
    build_scene_activation_events, scene_activate_request_schema_name,
    scene_activate_response_schema_name, scene_capture_request_schema_name,
    scene_capture_response_schema_name, scene_list_request_schema_name,
    scene_list_response_schema_name, scene_management_schemas,
    scene_remove_request_schema_name, scene_remove_response_schema_name,
    scene_rename_request_schema_name, scene_rename_response_schema_name, SceneActivateRequest,
    SceneActivateResponse, SceneActivationPlan, SceneCaptureRequest, SceneCaptureResponse,
    SceneEntry, SceneListRequest, SceneListResponse, SceneRefused, SceneRemoveRequest, SceneRemoveResponse,
    SceneRenameRequest, SceneRenameResponse, SceneSpec, SceneStateCache, SceneStore,
    SCENE_RENAME_REQUEST_SCHEMA, SCENE_RENAME_RESPONSE_SCHEMA,
    DEFAULT_SCENE_ACTIVATE_CONCURRENCY, MAX_SCENE_ACTIVATE_CONCURRENCY, MAX_SCENE_ENTRIES,
    MAX_SCENE_ENTRY_PAYLOAD_BYTES, MAX_SCENE_ID_LEN, MAX_SCENE_NAME_LEN, MAX_SCENE_STATE_KEYS,
    MAX_SCENES, SCENE_ACTIVATE_REQUEST_SCHEMA, SCENE_ACTIVATE_RESPONSE_SCHEMA,
    SCENE_CAPTURE_REQUEST_SCHEMA, SCENE_CAPTURE_RESPONSE_SCHEMA, SCENE_LIST_REQUEST_SCHEMA,
    SCENE_LIST_RESPONSE_SCHEMA, SCENE_REMOVE_REQUEST_SCHEMA, SCENE_REMOVE_RESPONSE_SCHEMA,
};
pub use script::{
    collect_scene_ids, collect_target_paths, steps_act, validate_script, ExecutionMode, ScriptStep, DEFAULT_PARALLEL_CONCURRENT,
    DEFAULT_QUEUED_DEPTH, MAX_PARALLEL_CONCURRENT, MAX_QUEUED_DEPTH, MAX_SCRIPT_BACKOFF_MS,
    MAX_SCRIPT_BRANCHES, MAX_SCRIPT_DELAY_MS, MAX_SCRIPT_DEPTH, MAX_SCRIPT_RETRY_ATTEMPTS,
    MAX_SCRIPT_RUN_MS, MAX_SCRIPT_STEPS, MAX_SCRIPT_TOTAL_STEPS, MAX_SCRIPT_WAIT_TIMEOUT_MS,
    MIN_SCRIPT_DELAY_MS, MIN_SCRIPT_WAIT_TIMEOUT_MS,
};
pub use script_exec::{
    execute_script, ScriptHost, ScriptRunOutcome, ScriptTrace, MAX_SCRIPT_ERRORS,
    MAX_SCRIPT_TRACES,
};
pub use simulate::{
    flow_simulate_request_schema_name, flow_simulate_response_schema_name, simulate,
    simulate_in_world, simulate_request, SimulatedState, SimulationWorld, simulation_schemas, ConditionTrace, PredictedAction, SimulationOptions,
    SimulationReport, SimulationRequest, SuppressedTrigger, FLOW_SIMULATE_REQUEST_SCHEMA,
    FLOW_SIMULATE_RESPONSE_SCHEMA, MAX_SIMULATED_ACTIONS, MAX_SIMULATION_EVENTS,
    MAX_SIMULATION_SUPPRESSED, MAX_SIMULATION_TRACES,
};
pub use spec::{
    collect_script_paths, collect_script_wait_targets, flow_has_script, flow_run_request_schema_name,
    flow_run_response_schema_name, flow_script_run_schema_name, flow_script_steps,
    flow_list_request_schema_name, DayOfWeek, FlowNotRun, FlowRunRequest, FlowRunResponse,
    FLOW_RUN_REQUEST_SCHEMA, FLOW_RUN_RESPONSE_SCHEMA, MAX_FLOW_CONDITIONS, MAX_TIMESTAMP_AHEAD_MS,
    flow_list_response_schema_name, flow_management_schemas, flow_remove_request_schema_name,
    flow_remove_response_schema_name, flow_upsert_request_schema_name,
    flow_upsert_response_schema_name, validate_predicate_public, DebounceMode, EmitAction,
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

/// Default deadline used for Scene activation requests.
pub const DEFAULT_SCENE_DEADLINE_MS: u64 = 5_000;

/// Maximum number of distinct schema patterns a Scene capture subscription may watch.
pub const MAX_SCENE_CAPTURE_PATTERNS: usize = 8;

/// Overall wall-clock budget for one Scene activation (all entries together).
pub const MAX_SCENE_ACTIVATE_TOTAL_MS: u64 = 30_000;

/// Runs by hand that may wait for one flow's task at a time.
pub const MAX_PENDING_MANUAL_RUNS: usize = 4;

/// How long a `flow.run.request@1` waits for the flow's task to start the run.
pub const MANUAL_RUN_ANSWER_MS: u64 = 10_000;

/// Maximum number of Script runs a single Flow may have in flight or queued.
pub const MAX_FLOW_SCRIPT_RUNS: usize = MAX_PARALLEL_CONCURRENT + MAX_QUEUED_DEPTH;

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
    script_runs_started: AtomicU64,
    script_runs_completed: AtomicU64,
    script_runs_cancelled: AtomicU64,
    script_runs_suppressed: AtomicU64,
    script_steps_executed: AtomicU64,
    scene_captures: AtomicU64,
    scene_activations: AtomicU64,
    scene_entries_unresolved: AtomicU64,
    simulations_run: AtomicU64,
    condition_skips: AtomicU64,
    manual_runs: AtomicU64,
    clock_ticks: AtomicU64,
    flows_listening: AtomicU64,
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
    pub script_runs_started: u64,
    pub script_runs_completed: u64,
    pub script_runs_cancelled: u64,
    pub script_runs_suppressed: u64,
    pub script_steps_executed: u64,
    pub scene_captures: u64,
    pub scene_activations: u64,
    pub scene_entries_unresolved: u64,
    pub simulations_run: u64,
    /// Times a flow's trigger fired but one of its conditions did not hold.
    pub condition_skips: u64,
    /// Flows run by hand through `flow.run.request@1`.
    pub manual_runs: u64,
    /// Clock ticks the engine has seen to (missed times, kept marks) since the hub started.
    pub clock_ticks: u64,
    /// Routines listening for what starts them right now (none until the hub has started).
    pub flows_listening: u64,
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
            script_runs_started: self.script_runs_started.load(Ordering::Relaxed),
            script_runs_completed: self.script_runs_completed.load(Ordering::Relaxed),
            script_runs_cancelled: self.script_runs_cancelled.load(Ordering::Relaxed),
            script_runs_suppressed: self.script_runs_suppressed.load(Ordering::Relaxed),
            script_steps_executed: self.script_steps_executed.load(Ordering::Relaxed),
            scene_captures: self.scene_captures.load(Ordering::Relaxed),
            scene_activations: self.scene_activations.load(Ordering::Relaxed),
            scene_entries_unresolved: self.scene_entries_unresolved.load(Ordering::Relaxed),
            simulations_run: self.simulations_run.load(Ordering::Relaxed),
            condition_skips: self.condition_skips.load(Ordering::Relaxed),
            manual_runs: self.manual_runs.load(Ordering::Relaxed),
            clock_ticks: self.clock_ticks.load(Ordering::Relaxed),
            flows_listening: self.flows_listening.load(Ordering::Relaxed),
        }
    }
}

/// A question the host answers about a principal at the moment of a request, such as "does
/// the hub trust this person like its owner".
#[derive(Clone)]
pub struct PrincipalCheck(Arc<dyn Fn(&PrincipalId) -> bool + Send + Sync>);

impl PrincipalCheck {
    /// Answers with `check`.
    pub fn new(check: impl Fn(&PrincipalId) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(check))
    }

    /// Answers no for everyone.
    pub fn nobody() -> Self {
        Self::new(|_| false)
    }

    /// Whether `principal` passes.
    pub fn holds(&self, principal: &PrincipalId) -> bool {
        (self.0)(principal)
    }
}

impl std::fmt::Debug for PrincipalCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrincipalCheck")
    }
}

/// Configuration for [`FlowEngineAdapter`].
#[derive(Debug, Clone)]
pub struct FlowEngineConfig {
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub initial_flows: Vec<FlowSpec>,
    /// Scenes a storage adapter kept from an earlier run, loaded before the first request.
    pub initial_scenes: Vec<SceneSpec>,
    /// Additional bus grants declared in the manifest for trigger subscriptions and emit actions.
    pub extra_grants: Vec<Grant>,
    /// Principals (in addition to non-tainted `PrincipalId::root()`) authorized to manage flows.
    pub manager_policies: Vec<FlowManagerPolicy>,
    /// People the host trusts like its owner (`PrincipalId::root()`): they manage every routine
    /// and scene exactly as the owner does. Asked at each request, so a person given that trust
    /// while the hub runs has it at once.
    pub owners: PrincipalCheck,
    /// People who may see the routines and scenes and activate a scene, without managing
    /// them. A scene's changes are sent for the one who activates it, with their access
    /// (decision 0008), so a lock or alarm in it is decided as their own change would be.
    pub scene_users: PrincipalCheck,
    /// Maximum concurrent in-flight `EmitRequest` tasks.
    pub max_concurrent_requests: usize,
    /// Injectable monotonic clock driving `Hold` and `Debounce` timers (defaults to [`SystemFlowClock`]).
    pub clock: Arc<dyn FlowClock>,
    /// Target selector observed to keep the bounded latest-state cache used by Scene capture.
    pub scene_capture_target: GrantTarget,
    /// Schema patterns observed for Scene capture (empty means any schema).
    pub scene_capture_schemas: Vec<SchemaPattern>,
    /// Maximum concurrent in-flight Scene activation requests.
    pub scene_activate_concurrency: usize,
    /// Where saved routines and scenes are written before the engine answers that they are
    /// saved. `None` keeps them in memory only (tests and previews).
    pub store: Option<Arc<dyn RoutineStore>>,
    /// The longest one scene activation takes, in milliseconds.
    pub scene_activate_total_ms: u64,
    /// The home's time zone: "7 AM", weekdays and "only between" are read in it.
    pub zone: HomeZone,
    /// Opens (`true`) once the hub has finished starting: its integrations have come up, or
    /// a bounded wait passed. Until then no routine listens or acts. `None` starts at once.
    pub start_gate: Option<watch::Receiver<bool>>,
}

/// Durable storage for routines and scenes. The engine writes a change here, and only then
/// installs it and answers that it is saved; a write that fails is answered as a failure and
/// nothing changes.
pub trait RoutineStore: Send + Sync + std::fmt::Debug + 'static {
    /// Writes (or replaces) a routine.
    fn save_flow(&self, spec: &FlowSpec) -> Result<(), String>;
    /// Forgets a routine.
    fn remove_flow(&self, id: &str) -> Result<(), String>;
    /// Writes (or replaces) a scene.
    fn save_scene(&self, scene: &SceneSpec) -> Result<(), String>;
    /// Forgets a scene.
    fn remove_scene(&self, id: &str) -> Result<(), String>;
    /// What was kept of which times the time routines were handled ([`ScheduleMarks`]), so
    /// a time missed while the hub was down is found and none runs twice. `None` when
    /// nothing was kept: then no time counts as missed.
    fn load_schedule_marks(&self) -> Option<ScheduleMarks> {
        None
    }
    /// Keeps `marks`.
    fn save_schedule_marks(&self, _marks: &ScheduleMarks) -> Result<(), String> {
        Ok(())
    }
}

/// One write to the [`RoutineStore`].
enum StoreWrite {
    SaveFlow(Box<FlowSpec>),
    RemoveFlow(String),
    SaveScene(Box<SceneSpec>),
    RemoveScene(String),
}

/// What a person is told when the hub could not write a change to its storage.
const NOT_WRITTEN: &str = "The hub couldn't write this to its storage, so nothing was saved.";

/// Writes `write` to `store` off the async runtime. `Ok` without a store.
async fn write_through(store: Option<&Arc<dyn RoutineStore>>, write: StoreWrite) -> Result<(), String> {
    let Some(store) = store.cloned() else {
        return Ok(());
    };
    let outcome = tokio::task::spawn_blocking(move || match write {
        StoreWrite::SaveFlow(spec) => store.save_flow(&spec),
        StoreWrite::RemoveFlow(id) => store.remove_flow(&id),
        StoreWrite::SaveScene(scene) => store.save_scene(&scene),
        StoreWrite::RemoveScene(id) => store.remove_scene(&id),
    })
    .await;
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "a routine or scene change was not written to storage");
            Err(NOT_WRITTEN.to_owned())
        }
        Err(err) => {
            tracing::warn!(error = %err, "the storage write task failed");
            Err(NOT_WRITTEN.to_owned())
        }
    }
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
            initial_scenes: Vec::new(),
            extra_grants: Vec::new(),
            manager_policies: Vec::new(),
            owners: PrincipalCheck::nobody(),
            scene_users: PrincipalCheck::nobody(),
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            clock: Arc::new(SystemFlowClock::new()),
            scene_capture_target: GrantTarget::PathGlob(PathGlob::any()),
            scene_capture_schemas: Vec::new(),
            scene_activate_concurrency: DEFAULT_SCENE_ACTIVATE_CONCURRENCY,
            store: None,
            scene_activate_total_ms: MAX_SCENE_ACTIVATE_TOTAL_MS,
            zone: HomeZone::System,
            start_gate: None,
        }
    }

    /// Reads "7 AM", weekdays and "only between" in `zone`.
    pub fn with_time_zone(mut self, zone: HomeZone) -> Self {
        self.zone = zone;
        self
    }

    /// Holds every routine until `gate` reads `true` (see [`FlowEngineConfig::start_gate`]).
    pub fn with_start_gate(mut self, gate: watch::Receiver<bool>) -> Self {
        self.start_gate = Some(gate);
        self
    }

    /// Bounds one scene activation to `ms` (at most [`MAX_SCENE_ACTIVATE_TOTAL_MS`]).
    pub fn with_scene_activate_total_ms(mut self, ms: u64) -> Self {
        self.scene_activate_total_ms = ms.clamp(1, MAX_SCENE_ACTIVATE_TOTAL_MS);
        self
    }

    /// Writes every saved routine and scene to `store` before answering that it is saved.
    pub fn with_store(mut self, store: Arc<dyn RoutineStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Injects a custom [`FlowClock`] (e.g. [`VirtualFlowClock`] for millisecond hold timer tests).
    pub fn with_clock(mut self, clock: Arc<dyn FlowClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Restricts which targets and schemas feed the Scene capture state cache.
    pub fn with_scene_capture(
        mut self,
        target: GrantTarget,
        schemas: Vec<SchemaPattern>,
    ) -> Self {
        self.scene_capture_target = target;
        self.scene_capture_schemas = schemas.into_iter().take(MAX_SCENE_CAPTURE_PATTERNS).collect();
        self
    }

    /// Sets the cap on concurrent in-flight Scene activation requests.
    pub fn with_scene_activate_concurrency(mut self, cap: usize) -> Self {
        self.scene_activate_concurrency = cap.clamp(1, MAX_SCENE_ACTIVATE_CONCURRENCY);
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

    /// Loads Scenes kept from an earlier run (in the order they were first stored), so a
    /// routine's scene step keeps working after a restart without saving the scene again.
    pub fn with_initial_scenes(mut self, scenes: Vec<SceneSpec>) -> Self {
        self.initial_scenes = scenes;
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

    /// Trusts whoever `owners` answers for like the owner (see [`FlowEngineConfig::owners`]).
    pub fn with_owners(mut self, owners: PrincipalCheck) -> Self {
        self.owners = owners;
        self
    }

    /// Lets whoever `users` answers for see routines and scenes and activate scenes (see
    /// [`FlowEngineConfig::scene_users`]).
    pub fn with_scene_users(mut self, users: PrincipalCheck) -> Self {
        self.scene_users = users;
        self
    }

    /// Who manages and uses routines and scenes in a household, read from the hub's live
    /// access (`grants`), the same on every hub: the owner manages them; admins (whom the hub
    /// trusts like the owner, tokens minted while it runs included) do too; every other person
    /// the hub gave a household rule sees them and may activate a scene. Parts of the hub
    /// (`/adapters/...`) are never scene users. What anyone may reach is still decided by their
    /// own access first.
    pub fn with_household(self, grants: Arc<totem_adapter_sdk::totem_core::GrantTable>) -> Self {
        let owners = Arc::clone(&grants);
        self.with_manager(PrincipalId::root())
            .with_owners(PrincipalCheck::new(move |who| owners.acts_as_owner(who)))
            .with_scene_users(PrincipalCheck::new(move |who| {
                grants.critical_rule(who).is_some() && !who.as_str().starts_with("/adapters/")
            }))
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
    /// Why the routine's task is told to stop, read by its runs in progress.
    stop_why: StopWhy,
    cancel_tx: watch::Sender<bool>,
    run_tx: mpsc::Sender<ManualRun>,
    /// Answers how it stopped: whether that stopped a run in progress, and the runs it hands on.
    task: JoinHandle<Stopped>,
}

/// Why a routine's task stops, for the runs it has in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    /// The hub stops: a run in progress is told as cut short when the hub starts again.
    Shutdown,
    /// The routine was changed: a run in progress stops, and its last run says so.
    Changed,
    /// Only the routine's name changed: a run in progress is the same routine's and finishes.
    Renamed,
    /// The routine was removed.
    Removed,
}

/// Where a routine's task finds why it was told to stop.
type StopWhy = Arc<parking_lot::Mutex<Option<StopReason>>>;

/// A routine's runs in progress (and the ones waiting their turn), handed from its task to the
/// one that replaces it when only its name changed: they finish as they would have, and a later
/// change, removal or stop of the hub still stops them and says so.
struct CarriedRuns {
    active_runs: Vec<(u64, watch::Sender<bool>)>,
    queued_runs: VecDeque<ScriptRunRequest>,
    run_tasks: JoinSet<()>,
    run_done_tx: mpsc::UnboundedSender<u64>,
    run_done_rx: mpsc::UnboundedReceiver<u64>,
    next_run_id: u64,
    outstanding_runs: usize,
    /// Where those runs read why they are told to stop: the replacing task's from then on.
    stop_why: StopWhy,
}

/// How a routine's task ended.
#[derive(Default)]
struct Stopped {
    /// It stopped a run in progress.
    cut_short: bool,
    /// The runs in progress it hands to the task that replaces it (a rename only).
    carried: Option<CarriedRuns>,
}

/// Whether `next` is `prev` with only another name.
fn only_renamed(prev: &FlowSpec, next: &FlowSpec) -> bool {
    let mut renamed = prev.clone();
    renamed.name = next.name.clone();
    renamed == *next
}

/// A run's last words when the routine was changed while it ran.
const CHANGED_WHILE_RUNNING: &str =
    "Didn't finish: the routine was changed while it ran, so its steps after that were not done.";

/// A run's last words when the hub stopped while it ran.
const STOPPED_WHILE_RUNNING: &str =
    "Didn't finish: the hub stopped while it ran, so its steps after that were not done.";

/// Why a routine's change to `name` was not made when routines set each other off.
fn chain_words(name: &str) -> String {
    format!("routines set each other off, so the hub stopped the chain here and did not change {name}")
}

/// A `flow.run.request@1` handed to the flow's own task, so a run by hand goes through
/// the same execution mode, conditions and dispatch as a triggered run.
struct ManualRun {
    request: Event,
    check_conditions: bool,
    reply: tokio::sync::oneshot::Sender<Result<(), FlowNotRun>>,
    /// Set when this is not a run by hand but a time routine run for the time it was due
    /// while the hub was not running (or starting): it acts as a triggered run does.
    due: Option<DueRun>,
}

/// A time routine's run for a time that came while the hub was not running or starting.
#[derive(Debug, Clone, Copy)]
struct DueRun {
    /// When it was due.
    at: chrono::DateTime<chrono::Utc>,
    /// When the hub got to it.
    now: chrono::DateTime<chrono::Utc>,
}

/// Shared state every flow task reads: the latest observed states (for conditions) and
/// the stored Scenes (for `ActivateScene`).
#[derive(Clone)]
struct FlowShared {
    /// The engine's own context, to tell which reported states still belong to a Thing.
    ctx: AdapterContext,
    states: Arc<parking_lot::Mutex<SceneStateCache>>,
    scenes: Arc<parking_lot::Mutex<SceneStore>>,
    /// The home's time zone.
    zone: HomeZone,
    /// `true` once the hub has finished starting.
    gate: watch::Receiver<bool>,
    /// Each routine's last run, by id.
    runs: Arc<parking_lot::Mutex<BTreeMap<String, RoutineRun>>>,
    /// What set each routine's last run off, and a step's refusal heard before its run was kept.
    /// Locked only while `runs` is held.
    steps: Arc<parking_lot::Mutex<StepBook>>,
    /// Which times the time routines were handled, kept through `store`.
    marks: Arc<parking_lot::Mutex<ScheduleMarks>>,
    /// One write of the marks at a time, in order.
    marks_write: Arc<tokio::sync::Mutex<()>>,
    store: Option<Arc<dyn RoutineStore>>,
}

impl FlowShared {
    /// The index of the first of `spec`'s conditions that does not hold right now.
    fn unmet_condition(&self, spec: &FlowSpec, trigger: &Event) -> Option<usize> {
        if spec.conditions.is_empty() {
            return None;
        }
        self.forget_gone_states();
        let states = self.states.lock();
        conditions::first_unmet_condition(&spec.conditions, trigger, timing::time_of(trigger), &*states, &self.zone)
    }

    /// Forgets what Things no longer in the hub last reported: a condition on a device (or the
    /// sun) whose integration was removed has no reading, rather than its last one.
    fn forget_gone_states(&self) {
        let Some(session) = self
            .ctx
            .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 60)
            .ok()
            .and_then(|token| self.ctx.open_session(&token).ok())
        else {
            return;
        };
        self.states
            .lock()
            .forget_unless(|path, thing| session.resolve_path(path) == Some(thing));
    }

    /// Whether the hub has finished starting.
    fn started(&self) -> bool {
        *self.gate.borrow()
    }

    /// Keeps `run` as `spec`'s last run, and tells the home's activity when it is notable.
    fn record(&self, ctx: &AdapterContext, spec: &FlowSpec, run: RoutineRun) {
        self.record_run(ctx, spec, None, run);
    }

    /// Keeps `run`, set off by the event `trigger`, as `spec`'s last run: a step of it refused
    /// before it was kept makes it a run that did not finish.
    fn record_run(&self, ctx: &AdapterContext, spec: &FlowSpec, trigger: Option<EventId>, run: RoutineRun) {
        let run = {
            let mut runs = self.runs.lock();
            let mut steps = self.steps.lock();
            let refused = trigger.and_then(|id| steps.refused.remove(&(spec.id.clone(), id)));
            let run = match refused {
                Some(words) => refused_run(run, &words),
                None => run,
            };
            match trigger {
                Some(id) => steps.trigger.insert(spec.id.clone(), id),
                None => steps.trigger.remove(&spec.id),
            };
            runs.insert(spec.id.clone(), run.clone());
            run
        };
        self.tell(ctx, spec, &run);
    }

    /// A step of `spec`'s run set off by `trigger` was refused: that run did not finish, and
    /// says why, whether it was kept already or is kept next.
    fn step_refused(&self, ctx: &AdapterContext, spec: &FlowSpec, trigger: EventId, words: &str) {
        let amended = {
            let mut runs = self.runs.lock();
            let mut steps = self.steps.lock();
            if steps.trigger.get(&spec.id) == Some(&trigger) {
                match runs.get(&spec.id) {
                    Some(run) if matches!(run.outcome, RunOutcome::Ran | RunOutcome::RanLate) => {
                        let run = refused_run(run.clone(), words);
                        runs.insert(spec.id.clone(), run.clone());
                        Some(run)
                    }
                    _ => None,
                }
            } else {
                // Heard before its run is kept: kept for it, the first reason first.
                if steps.refused.len() >= MAX_EARLY_REFUSALS {
                    steps.refused.pop_first();
                }
                steps.refused.entry((spec.id.clone(), trigger)).or_insert_with(|| words.to_owned());
                None
            }
        };
        if let Some(run) = amended {
            self.tell(ctx, spec, &run);
        }
    }

    /// Tells the home's activity about `run` when it is notable.
    fn tell(&self, ctx: &AdapterContext, spec: &FlowSpec, run: &RoutineRun) {
        if run.outcome.is_notable() {
            let name = timing::routine_display_name(spec);
            tracing::info!(flow_id = %spec.id, outcome = ?run.outcome, "{}", run.summary);
            let session = ctx
                .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 60)
                .ok()
                .and_then(|token| ctx.open_session(&token).ok());
            let own = ctx.manifest().owned_prefix.clone();
            if let Some(thing) = session.as_ref().and_then(|s| s.resolve_path(&own)) {
                let fact = Event::fact(
                    thing,
                    own,
                    timing::routine_run_schema_name(),
                    timing::routine_run_payload(&spec.id, &name, run),
                    ctx.principal().clone(),
                    Origin::Adapter,
                );
                if let Err(err) = ctx.emit(fact) {
                    tracing::debug!(flow_id = %spec.id, error = %err, "a routine's run could not be told");
                }
            }
        }
    }

    /// Claims `due` for time routine `id` and keeps the claim before answering: `true` when
    /// it was not handled yet, so the routine may act on it.
    async fn claim(&self, id: &str, due: chrono::DateTime<chrono::Utc>) -> bool {
        let claimed = self.marks.lock().claim(id, due);
        if claimed {
            self.keep_marks().await;
        }
        claimed
    }

    /// Writes the marks as they are now.
    async fn keep_marks(&self) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let _one_at_a_time = self.marks_write.lock().await;
        let marks = self.marks.lock().clone();
        let written = tokio::task::spawn_blocking(move || store.save_schedule_marks(&marks)).await;
        match written {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!(error = %err, "the times routines last ran could not be kept"),
            Err(err) => tracing::warn!(error = %err, "the times routines last ran could not be kept"),
        }
    }

    /// The first condition that does not hold, when it is because the hub has no reading to
    /// tell whether it does.
    fn missing_reading(&self, spec: &FlowSpec, trigger: &Event) -> Option<conditions::StateCondition> {
        let condition = self.unmet_condition(spec, trigger)?;
        let unmet = spec.conditions.get(condition)?;
        conditions::reading_missing_at(unmet, &*self.states.lock(), timing::time_of(trigger)).then(|| unmet.clone())
    }

    /// Why a run by hand does not go ahead: the first condition that does not hold, said as
    /// a missing reading when the hub has none to tell.
    fn not_run_for(&self, spec: &FlowSpec, trigger: &Event) -> Option<FlowNotRun> {
        let condition = self.unmet_condition(spec, trigger)?;
        let states = self.states.lock();
        Some(match spec.conditions.get(condition) {
            Some(unmet) if conditions::reading_missing_at(unmet, &*states, timing::time_of(trigger)) => {
                FlowNotRun::ReadingMissing { condition }
            }
            _ => FlowNotRun::ConditionNotMet { condition },
        })
    }
}

/// What the engine remembers of the clock between ticks.
struct TickWatch {
    /// The times that came while the hub was down or starting have been seen to (or there
    /// was nothing kept to tell which they were).
    caught_up: bool,
    /// The previous tick's time.
    last: Option<chrono::DateTime<chrono::Utc>>,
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

/// Removable data-driven Flow Engine Adapter implementing `totem_adapter_sdk::totem_core::Adapter`.
pub struct FlowEngineAdapter {
    manifest: AdapterManifest,
    config: FlowEngineConfig,
    stats: Arc<FlowEngineStats>,
    request_semaphore: Arc<Semaphore>,
    scene_semaphore: Arc<Semaphore>,
    scene_cache: Arc<parking_lot::Mutex<SceneStateCache>>,
    scene_store: Arc<parking_lot::Mutex<SceneStore>>,
    /// Scene ids with an activation currently in flight (at most one per Scene).
    scene_activating: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
    /// Single permit: one dry-run replay at a time, off the async runtime.
    simulate_semaphore: Arc<Semaphore>,
    /// One lock per device, so toggles of the same device are decided one at a time.
    toggle_locks: Arc<toggle::ToggleLocks>,
    /// Bounds the toggles handled at once.
    toggle_permits: Arc<Semaphore>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

/// A [`SceneStore`] holding the Scenes kept from an earlier run. A kept Scene that no longer
/// validates is left out (and logged) rather than failing the whole engine, and never more
/// than [`MAX_SCENES`] are loaded.
fn restored_scene_store(scenes: &[SceneSpec]) -> SceneStore {
    let mut store = SceneStore::new(MAX_SCENES);
    for scene in scenes.iter().take(MAX_SCENES) {
        if let Err(err) = store.upsert(scene.clone()) {
            tracing::warn!(scene = %scene.id, error = %err, "a saved scene could not be loaded");
        }
    }
    store
}

impl FlowEngineAdapter {
    /// Creates a new [`FlowEngineAdapter`] after validating all initial [`FlowSpec`]s.
    pub fn new(config: FlowEngineConfig) -> Result<Self, CoreError> {
        for flow in &config.initial_flows {
            flow.validate().map_err(CoreError::Adapter)?;
        }
        let manifest = Self::build_manifest(&config)?;
        let request_semaphore = Arc::new(Semaphore::new(config.max_concurrent_requests.max(1)));
        let scene_semaphore = Arc::new(Semaphore::new(
            config
                .scene_activate_concurrency
                .clamp(1, MAX_SCENE_ACTIVATE_CONCURRENCY),
        ));
        let (ready_tx, ready_rx) = watch::channel(false);
        let scene_store = restored_scene_store(&config.initial_scenes);
        Ok(Self {
            manifest,
            config,
            stats: Arc::new(FlowEngineStats::default()),
            request_semaphore,
            scene_semaphore,
            scene_cache: Arc::new(parking_lot::Mutex::new(SceneStateCache::new(
                MAX_SCENE_STATE_KEYS,
            ))),
            scene_store: Arc::new(parking_lot::Mutex::new(scene_store)),
            scene_activating: Arc::new(parking_lot::Mutex::new(std::collections::HashSet::new())),
            simulate_semaphore: Arc::new(Semaphore::new(1)),
            toggle_locks: Arc::new(toggle::ToggleLocks::default()),
            toggle_permits: Arc::new(Semaphore::new(toggle::MAX_TOGGLES_IN_FLIGHT)),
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
                SchemaPattern::Exact(schema.name.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
            // Every management schema is either a request this adapter receives or a
            // response it emits; both are covered explicitly (no wildcard shortcuts).
            let action = if schema.name.as_str().ends_with(".request@1") {
                BusAction::Receive
            } else {
                BusAction::Emit
            };
            bus_grants.push(Grant::new(
                config.principal.clone(),
                action,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(schema.name),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }

        bus_grants.push(Grant::new(
            config.principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(own_glob),
            SchemaPattern::Exact(SchemaName::adapter_health()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));

        for mut g in config.extra_grants.clone() {
            g.principal = config.principal.clone();
            bus_grants.push(g);
        }

        // Declare every management schema in the manifest (an adapter ships a
        // manifest with its schemas, grants and sandbox capabilities): requests are
        // accepted, responses are emitted.
        let mut schemas_accepted = Vec::new();
        let mut schemas_emitted = vec![SchemaName::adapter_health()];
        for schema in flow_management_schemas() {
            if schema.name.as_str().ends_with(".request@1") {
                schemas_accepted.push(schema.name);
            } else {
                schemas_emitted.push(schema.name);
            }
        }

        Ok(AdapterManifest {
            name: "totem-adapter-flow".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted,
            schemas_accepted,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        })
    }

    /// Returns `true` for a non-tainted root request (the only principal allowed to
    /// overwrite another principal's Scene).
    fn is_untainted_root(&self, req: &Event) -> bool {
        self.is_owner(&req.emitter)
            && !req.provenance.llm_derived
            && !req.provenance.tainted_by_external
    }

    /// Enforces a scoped manager's READ scope over a Scene capture target: it must be
    /// covered by both the trigger and emit target policies, so a manager can never use
    /// Scene capture as an oracle for state outside its policy.
    /// The owner, or someone the host trusts like the owner.
    fn is_owner(&self, principal: &PrincipalId) -> bool {
        principal.is_root() || self.config.owners.holds(principal)
    }

    /// May see routines and scenes and activate a scene, though not manage them.
    fn is_scene_user(&self, req: &Event) -> bool {
        !req.provenance.tainted_by_external && self.config.scene_users.holds(&req.emitter)
    }

    fn authorize_scene_read(&self, req: &Event, target: &GrantTarget) -> Result<(), String> {
        if self.is_owner(&req.emitter) {
            return Ok(());
        }
        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return Err("unauthorized: this access is not permitted to save scenes".to_string());
        };
        if !target_covered_by(target, &policy.allowed_trigger_targets)
            || !target_covered_by(target, &policy.allowed_emit_targets)
        {
            // Never echo the requested path: that would let a scoped manager enumerate
            // mounted paths by narrowing the target glob.
            return Err(format!(
                "unauthorized: principal '{}' is not permitted to capture that scene target",
                req.emitter
            ));
        }
        Ok(())
    }

    /// Returns whether a single captured path is inside the caller's emit policy.
    fn path_allowed_for_scene(&self, req: &Event, path: &Path) -> bool {
        if self.is_owner(&req.emitter) || self.is_scene_user(req) {
            return true;
        }
        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return false;
        };
        target_covered_by(
            &GrantTarget::ExactPath(path.clone()),
            &policy.allowed_emit_targets,
        )
    }

    /// Returns whether every entry of `scene` is inside the caller's emit policy, so
    /// `scene.list` never leaks state payloads outside a scoped manager's policy.
    fn scene_visible_to(&self, req: &Event, scene: &SceneSpec) -> bool {
        if self.is_owner(&req.emitter) || self.is_scene_user(req) {
            return true;
        }
        scene
            .entries
            .iter()
            .all(|entry| self.path_allowed_for_scene(req, &entry.target_path))
    }

    /// Handles `scene.capture.request@1` end to end.
    ///
    /// Ordering is deliberate: identity validation and authorization happen BEFORE any
    /// state is read, and no lock is ever re-entered inside a `match` scrutinee.
    fn handle_scene_capture(
        &self,
        ctx: &AdapterContext,
        req: &Event,
        parsed: SceneCaptureRequest,
    ) -> SceneCaptureResponse {
        // The scene count is read once, in its own statement, so no guard is ever alive
        // while a rejection response is built. Re-locking a non-reentrant mutex inside a
        // rejection path would wedge the whole management loop.
        let scene_count = self.scene_store.lock().len();
        let fail = |id: String, message: String| SceneCaptureResponse {
            ok: false,
            id,
            entries: 0,
            scenes: scene_count,
            truncated: false,
            error: Some(message),
            scene: None,
            ..SceneCaptureResponse::default()
        };

        if let Err(msg) = SceneSpec::validate_identity(&parsed.id, &parsed.name) {
            return fail(parsed.id, msg);
        }

        let target = parsed
            .target
            .clone()
            .unwrap_or_else(|| self.config.scene_capture_target.clone());
        let schemas: Vec<SchemaPattern> = parsed
            .schemas
            .clone()
            .unwrap_or_else(|| self.config.scene_capture_schemas.clone())
            .into_iter()
            .take(MAX_SCENE_CAPTURE_PATTERNS)
            .collect();

        if let Err(msg) = self.authorize_scene_read(req, &target) {
            return fail(parsed.id, msg);
        }

        // Ownership: never overwrite another principal's Scene, and never evict one by
        // filling the bounded store. The decision is computed inside the locked scope and
        // acted on only after the guard has been dropped.
        let ownership: Result<(), String> = {
            let store = self.scene_store.lock();
            match store.get(&parsed.id) {
                Some(existing) => {
                    let owned_by_other = existing
                        .captured_by
                        .as_ref()
                        .is_some_and(|owner| owner != &req.emitter);
                    if owned_by_other && !self.is_untainted_root(req) {
                        Err(format!(
                            "unauthorized: principal '{}' cannot overwrite a scene captured by another principal",
                            req.emitter
                        ))
                    } else {
                        Ok(())
                    }
                }
                None => {
                    if store.len() >= MAX_SCENES {
                        Err(format!("scene store is full ({MAX_SCENES} scenes)"))
                    } else {
                        Ok(())
                    }
                }
            }
        };
        if let Err(msg) = ownership {
            return fail(parsed.id, msg);
        }

        // Ephemerality is decided against the LIVE schema registry, not a startup
        // snapshot: adapters that register ephemeral schemas later must still be
        // excluded, and a failed lookup fails closed.
        let session = ctx
            .mint_stream_token(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                60,
            )
            .ok()
            .and_then(|token| ctx.open_session(&token).ok());
        let known_schemas = session.as_ref().and_then(|session| session.list_schemas().ok());
        let (Some(session), Some(known_schemas)) = (session, known_schemas) else {
            return fail(
                parsed.id,
                "scene capture refused: the schema registry could not be read".to_string(),
            );
        };
        let ephemeral: Vec<String> = known_schemas
            .iter()
            .filter(|schema| schema.ephemeral)
            .map(|schema| schema.name.as_str().to_string())
            .collect();
        if !ephemeral.is_empty() {
            self.scene_cache.lock().set_blocked_schemas(ephemeral);
        }
        let allowed: std::collections::HashSet<&str> = known_schemas
            .iter()
            .map(|schema| schema.name.as_str())
            .collect();

        let (mut entries, truncated) = self.scene_cache.lock().capture_with_truncation(
            &target,
            &schemas,
            MAX_SCENE_ENTRIES,
        );
        // Fail closed: an entry whose schema is unknown or ephemeral never becomes part
        // of a Scene, so a Scene can never republish live-only data.
        entries.retain(|entry| allowed.contains(entry.schema.as_str()));
        // A scene is saved from the devices in the hub now: a device removed since it last
        // reported is not one of them, however recent its last report.
        entries.retain(|entry| session.resolve_path(&entry.target_path).is_some());
        // Drop anything outside the caller's policy instead of failing on the first
        // uncovered path (which would echo that path back to the caller).
        let before_policy = entries.len();
        entries.retain(|entry| self.path_allowed_for_scene(req, &entry.target_path));
        let not_allowed = before_policy - entries.len();
        // Each device once, and no group put back over its own devices: see `settle_capture`.
        let (entries, mut left_out) = {
            let cache = self.scene_cache.lock();
            scene::settle_capture(&cache, entries)
        };
        // Only what a device takes back is kept: a reading it reports (a room's temperature,
        // a blind's current tilt) would be refused on every activation.
        let mut entries: Vec<SceneEntry> = entries
            .into_iter()
            .filter_map(|mut entry| match scene::settable_part(&entry.schema, &entry.payload) {
                Some(payload) => {
                    entry.payload = payload;
                    Some(entry)
                }
                None => {
                    let path = entry.target_path.as_str().to_owned();
                    if !left_out.iter().any(|out| out.path == path) {
                        left_out.push(scene::SceneLeftOut {
                            path,
                            reason: scene::LEFT_OUT_ONLY_READINGS.to_owned(),
                        });
                    }
                    None
                }
            })
            .collect();
        for entry in entries.iter_mut() {
            // The capturing request's provenance travels with every captured entry.
            entry.provenance = entry.provenance.merge_parent(&req.provenance);
        }

        let scene = SceneSpec {
            id: parsed.id.clone(),
            name: parsed.name.clone(),
            entries,
            captured_at: Some(chrono::Utc::now()),
            captured_by: Some(req.emitter.clone()),
            capture_provenance: req.provenance,
        };
        let entry_count = scene.entries.len();
        let device_count = scene.device_count();
        let stored = scene.clone();

        let validated = scene.validate();
        let upserted = match validated {
            Ok(()) => self.scene_store.lock().upsert(scene),
            Err(msg) => Err(msg),
        };
        match upserted {
            Ok((_replaced, scenes)) => {
                self.stats.scene_captures.fetch_add(1, Ordering::Relaxed);
                SceneCaptureResponse {
                    ok: true,
                    id: parsed.id,
                    entries: entry_count,
                    scenes,
                    truncated,
                    error: None,
                    scene: Some(stored),
                    devices: device_count,
                    left_out,
                    not_allowed,
                }
            }
            Err(msg) => fail(parsed.id, msg),
        }
    }

    /// Writes a captured scene before the capture is answered; a failed write puts the scene
    /// back as it was (or forgets it) and answers with the failure.
    async fn write_scene_change(
        &self,
        response: SceneCaptureResponse,
        before: Option<SceneSpec>,
    ) -> SceneCaptureResponse {
        let Some(scene) = response.scene.clone().filter(|_| response.ok) else {
            return response;
        };
        match write_through(self.config.store.as_ref(), StoreWrite::SaveScene(Box::new(scene))).await {
            Ok(()) => response,
            Err(msg) => {
                self.restore_scene(&response.id, before);
                SceneCaptureResponse {
                    ok: false,
                    entries: 0,
                    scenes: self.scene_store.lock().len(),
                    truncated: false,
                    error: Some(msg),
                    scene: None,
                    ..response
                }
            }
        }
    }

    /// Writes a renamed scene before the rename is answered, putting the old name back when
    /// the write fails.
    async fn write_scene_rename(
        &self,
        response: SceneRenameResponse,
        before: Option<SceneSpec>,
    ) -> SceneRenameResponse {
        let Some(scene) = response.scene.clone().filter(|_| response.ok && response.renamed) else {
            return response;
        };
        match write_through(self.config.store.as_ref(), StoreWrite::SaveScene(Box::new(scene))).await {
            Ok(()) => response,
            Err(msg) => {
                self.restore_scene(&response.id, before);
                SceneRenameResponse {
                    ok: false,
                    renamed: false,
                    name: None,
                    error: Some(msg),
                    scene: None,
                    ..response
                }
            }
        }
    }

    /// Puts a scene back as it was before a change that could not be written.
    fn restore_scene(&self, id: &str, before: Option<SceneSpec>) {
        let mut store = self.scene_store.lock();
        match before {
            Some(scene) => {
                if let Err(err) = store.upsert(scene) {
                    tracing::warn!(scene = %id, error = %err, "a scene could not be put back");
                }
            }
            None => {
                store.remove(id);
            }
        }
    }

    /// Authorizes and resolves a `scene.activate.request@1`, returning the Scene to
    /// activate plus the bounded per-entry deadline.
    fn prepare_scene_activation(
        &self,
        req: &Event,
        parsed: &SceneActivateRequest,
    ) -> Result<(SceneSpec, u64), Box<SceneActivateResponse>> {
        let fail = |message: String| Box::new(SceneActivateResponse {
            ok: false,
            id: parsed.id.clone(),
            requested: 0,
            confirmed: 0,
            rejected: 0,
            unresolved: 0,
            no_answer: 0,
            not_sent: 0,
            error: Some(message),
            ..SceneActivateResponse::default()
        });
        let scene = match self.scene_store.lock().get(&parsed.id).cloned() {
            Some(scene) => scene,
            None => return Err(fail(format!("unknown scene '{}'", parsed.id))),
        };
        let entry_paths: Vec<Path> = scene
            .entries
            .iter()
            .map(|entry| entry.target_path.clone())
            .collect();
        if let Err(msg) = self.authorize_scene_paths(req, &entry_paths) {
            return Err(fail(msg));
        }
        let deadline_ms = parsed
            .deadline_ms
            .unwrap_or(DEFAULT_SCENE_DEADLINE_MS)
            .clamp(MIN_FLOW_REQUEST_DEADLINE_MS, MAX_FLOW_REQUEST_DEADLINE_MS)
            .min(MAX_SCENE_ACTIVATE_TOTAL_MS);
        Ok((scene, deadline_ms))
    }

    /// Authorizes and routes a `flow.run.request@1` to the flow's task. Running a flow by
    /// hand needs the same rights as dry-running it: a manager whose policy covers the
    /// flow's targets, and an untainted request from root.
    fn prepare_manual_run(
        &self,
        req: &Event,
        active: &BTreeMap<String, RunningFlow>,
    ) -> Result<(mpsc::Sender<ManualRun>, FlowRunRequest), FlowRunResponse> {
        let fail = |id: String, message: String| FlowRunResponse {
            ok: false,
            id,
            ran: false,
            not_run: None,
            error: Some(message),
        };
        let parsed = serde_json::from_value::<FlowRunRequest>(req.payload.clone()).map_err(|err| {
            fail(
                String::new(),
                format!("invalid flow.run.request@1 payload: {err}"),
            )
        })?;
        self.authorize_management(req, "run flows")
            .map_err(|msg| fail(parsed.id.clone(), msg))?;
        let Some(running) = active.get(&parsed.id) else {
            return Err(fail(parsed.id.clone(), format!("unknown flow '{}'", parsed.id)));
        };
        self.authorize_spec_targets(req, &running.spec)
            .map_err(|msg| fail(parsed.id.clone(), msg))?;
        Ok((running.run_tx.clone(), parsed))
    }

    /// Handles `scene.rename.request@1`: only the name changes. The same principals that
    /// may delete a Scene may rename it.
    fn handle_scene_rename(&self, req: &Event) -> SceneRenameResponse {
        let parsed = match serde_json::from_value::<SceneRenameRequest>(req.payload.clone()) {
            Ok(parsed) => parsed,
            Err(err) => {
                return SceneRenameResponse {
                    ok: false,
                    error: Some(format!("invalid scene.rename.request@1 payload: {err}")),
                    ..SceneRenameResponse::default()
                }
            }
        };
        let fail = |message: String| SceneRenameResponse {
            ok: false,
            id: parsed.id.clone(),
            renamed: false,
            name: None,
            error: Some(message),
            scene: None,
        };
        if let Err(msg) = self.authorize_management(req, "rename scenes") {
            return fail(msg);
        }
        let owner = self
            .scene_store
            .lock()
            .get(&parsed.id)
            .map(|scene| scene.captured_by.clone());
        let Some(owner) = owner else {
            return fail(format!("unknown scene '{}'", parsed.id));
        };
        let permitted = match &owner {
            None => self.is_untainted_root(req),
            Some(owner) => owner == &req.emitter || self.is_untainted_root(req),
        };
        if !permitted {
            return fail(format!(
                "unauthorized: principal '{}' cannot rename a scene captured by another principal",
                req.emitter
            ));
        }
        let renamed = self.scene_store.lock().rename(&parsed.id, &parsed.name);
        match renamed {
            Ok(renamed) => SceneRenameResponse {
                ok: true,
                id: parsed.id.clone(),
                renamed,
                name: Some(parsed.name.trim().to_string()),
                error: None,
                scene: self.scene_store.lock().get(&parsed.id).cloned(),
            },
            Err(msg) => fail(msg),
        }
    }

    /// Fills a dry run's missing home state and Scenes from what the engine knows now:
    /// the latest states its conditions read, and the stored Scenes it activates.
    fn fill_simulation_world(&self, mut parsed: SimulationRequest) -> SimulationRequest {
        if parsed.initial_states.is_empty() && !parsed.spec.conditions.is_empty() {
            let states = self.scene_cache.lock();
            for condition in &parsed.spec.conditions {
                match condition {
                    StateCondition::State { path, schema, .. } => {
                        if let Some(payload) = states.latest(path, schema) {
                            parsed.initial_states.push(SimulatedState {
                                path: path.clone(),
                                schema: schema.clone(),
                                payload: payload.clone(),
                            });
                        }
                    }
                    StateCondition::Sun { .. } => {
                        let Ok(schema) = SchemaName::parse(SUN_STATE_SCHEMA) else {
                            continue;
                        };
                        let path = states
                            .capture(&GrantTarget::PathGlob(PathGlob::any()), &[SchemaPattern::Exact(schema.clone())], 1)
                            .into_iter()
                            .next();
                        if let Some(entry) = path {
                            parsed.initial_states.push(SimulatedState {
                                path: entry.target_path,
                                schema,
                                payload: entry.payload,
                            });
                        }
                    }
                    StateCondition::Time { .. } => {}
                }
            }
        }
        if parsed.scenes.is_empty() {
            if let Some(steps) = flow_script_steps(&parsed.spec) {
                let mut ids = Vec::new();
                collect_scene_ids(steps, &mut ids);
                let store = self.scene_store.lock();
                parsed.scenes = ids
                    .iter()
                    .filter_map(|id| store.get(id).cloned())
                    .collect();
            }
        }
        parsed
    }

    fn authorize_upsert(
        &self,
        req: &Event,
        spec: &FlowSpec,
        existing: Option<&RunningFlow>,
    ) -> Result<(), String> {
        let is_tainted = req.provenance.llm_derived || req.provenance.tainted_by_external;

        if self.is_owner(&req.emitter) {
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
            return Err("unauthorized: this access is not permitted to change routines".to_string());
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

        if self.is_owner(&req.emitter) {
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
            return Err("unauthorized: this access is not permitted to remove routines".to_string());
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

    /// Fail-closed authorization for read-only and side-effect-free management requests
    /// (`flow.list`, `scene.list`, `flow.simulate`).
    fn authorize_management(&self, req: &Event, action: &str) -> Result<(), String> {
        let is_tainted = req.provenance.llm_derived || req.provenance.tainted_by_external;
        if self.is_owner(&req.emitter) {
            if is_tainted {
                return Err(format!(
                    "unauthorized: tainted or llm-derived request cannot {action}"
                ));
            }
            return Ok(());
        }
        if matches!(action, "list flows" | "list scenes" | "activate scenes") && self.is_scene_user(req)
        {
            return Ok(());
        }

        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return Err(format!(
                "unauthorized: this access is not permitted to {}",
                action.replace("flows", "routines")
            ));
        };

        if is_tainted && !policy.allow_tainted_or_llm {
            return Err(format!(
                "unauthorized: tainted or llm-derived principal '{}' cannot {action}",
                req.emitter
            ));
        }

        Ok(())
    }

    fn authorize_list(&self, req: &Event) -> Result<(), String> {
        self.authorize_management(req, "list flows")
    }

    /// Enforces that a scoped manager may only capture or activate Scene entries whose
    /// target paths fall inside its allowed emit targets.
    fn authorize_scene_paths(&self, req: &Event, paths: &[Path]) -> Result<(), String> {
        if self.is_owner(&req.emitter) || self.is_scene_user(req) {
            return Ok(());
        }
        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return Err("unauthorized: this access is not permitted to change scenes".to_string());
        };
        for path in paths {
            let candidate = GrantTarget::ExactPath(path.clone());
            if !target_covered_by(&candidate, &policy.allowed_emit_targets) {
                return Err(format!(
                    "unauthorized: principal '{}' is not permitted for scene target '{}'",
                    req.emitter, path
                ));
            }
        }
        Ok(())
    }

    /// Answers a `device.toggle.request@1`: checks who asks, then toggles off the management
    /// loop, so a slow device never holds up routines, scenes or other devices.
    fn start_toggle(&self, ctx: &AdapterContext, req: Event) {
        let answer = |payload: DeviceToggleResponse| {
            let resp = Event::response_to(
                &req,
                device_toggle_response_schema_name(),
                serde_json::to_value(payload).unwrap_or_default(),
                ctx.principal().clone(),
                Origin::Adapter,
            );
            let _ = ctx.emit(resp);
        };
        let parsed = match serde_json::from_value::<DeviceToggleRequest>(req.payload.clone()) {
            Ok(parsed) => parsed,
            Err(err) => {
                return answer(DeviceToggleResponse {
                    ok: false,
                    path: String::new(),
                    code: Some("invalid_request".to_string()),
                    message: Some(format!("invalid {DEVICE_TOGGLE_REQUEST} payload: {err}")),
                    ..DeviceToggleResponse::default()
                });
            }
        };
        let refused = |code: &str, message: String| DeviceToggleResponse {
            ok: false,
            path: parsed.path.as_str().to_owned(),
            code: Some(code.to_string()),
            message: Some(message),
            ..DeviceToggleResponse::default()
        };
        if let Err(message) = self.authorize_scene_paths(&req, std::slice::from_ref(&parsed.path)) {
            return answer(refused("not_allowed", message));
        }
        let Ok(permit) = Arc::clone(&self.toggle_permits).try_acquire_owned() else {
            // A toggle in flight holds its place no longer than the longest a device is given.
            let secs = toggle::MAX_DEVICE_DEADLINE_SECS;
            return answer(DeviceToggleResponse {
                retry_after_secs: Some(secs),
                ..refused(
                    "busy",
                    format!("The hub is handling too many toggles. Try again in {secs} seconds."),
                )
            });
        };
        let ctx = ctx.clone();
        let locks = Arc::clone(&self.toggle_locks);
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = toggle::toggle(&ctx, &locks, &req, &parsed).await;
            let resp = Event::response_to(
                &req,
                device_toggle_response_schema_name(),
                serde_json::to_value(outcome).unwrap_or_default(),
                ctx.principal().clone(),
                Origin::Adapter,
            );
            let _ = ctx.emit(resp);
        });
    }

    /// Enforces a scoped manager's emit-target policy over a whole `FlowSpec`, including
    /// every Script step target.
    fn authorize_spec_targets(&self, req: &Event, spec: &FlowSpec) -> Result<(), String> {
        if self.is_owner(&req.emitter) {
            return Ok(());
        }
        let Some(policy) = self
            .config
            .manager_policies
            .iter()
            .find(|p| p.principal == req.emitter)
        else {
            return Err("unauthorized: this access is not permitted to change routines".to_string());
        };
        if !policy_covers_flow(policy, spec) {
            return Err(format!(
                "unauthorized: principal '{}' is not permitted for flow '{}' trigger or emit targets",
                req.emitter, spec.id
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
        shared: FlowShared,
        spec: FlowSpec,
        installed_by: PrincipalId,
        install_provenance: Provenance,
        carried: Option<CarriedRuns>,
    ) -> RunningFlow {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        // Runs handed on by a rename keep reading the cell they were started with.
        let stop_why: StopWhy = carried.as_ref().map(|runs| Arc::clone(&runs.stop_why)).unwrap_or_default();
        let task_stop_why = Arc::clone(&stop_why);
        let (run_tx, run_rx) = mpsc::channel::<ManualRun>(MAX_PENDING_MANUAL_RUNS);
        // Attach trigger subscription synchronously as a passive Observer (M4) BEFORE spawning
        // so newly upserted flows are immediately live when the upsert response is emitted
        // and never mask NoRoute on other adapters' request paths.
        // Until the hub has finished starting no routine listens: its loop subscribes once it
        // has (see `run_flow_loop`).
        let sub = if spec.enabled && shared.started() {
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
        // A switched-off flow still has a task, so it can be run by hand; it just has no
        // trigger subscription.
        let task = tokio::spawn(async move {
            run_flow_loop(
                ctx,
                stats,
                request_semaphore,
                clock,
                shared,
                task_spec,
                install_provenance,
                sub,
                run_rx,
                cancel_rx,
                task_stop_why,
                carried,
            )
            .await
        });
        RunningFlow {
            spec,
            installed_by,
            install_provenance,
            stop_why,
            cancel_tx,
            run_tx,
            task,
        }
    }

    /// One clock tick once the hub has finished starting: the first runs (or records as
    /// missed) each time routine's time that came while the hub was down or starting; every
    /// one keeps how far the hub has seen, and says which sun routines do not happen today.
    async fn on_clock_tick(
        ctx: &AdapterContext,
        shared: &FlowShared,
        active: &BTreeMap<String, RunningFlow>,
        ticks: &mut TickWatch,
        tick: &Event,
    ) {
        let now = timing::tick_time(tick);
        if !ticks.caught_up {
            ticks.caught_up = true;
            for running in active.values().filter(|r| r.spec.enabled && timing::is_time_routine(&r.spec)) {
                let after = shared.marks.lock().missed_after(&running.spec.id);
                let Some(after) = after else { continue };
                let Some(due) = timing::latest_due(&running.spec, tick, &shared.zone, after, now) else {
                    continue;
                };
                if !shared.claim(&running.spec.id, due).await {
                    continue;
                }
                if now - due <= chrono::Duration::minutes(LATE_RUN_WINDOW_MINUTES) {
                    let (reply, _) = tokio::sync::oneshot::channel();
                    let run = ManualRun {
                        request: timing::tick_at(tick, due),
                        check_conditions: true,
                        reply,
                        due: Some(DueRun { at: due, now }),
                    };
                    if running.run_tx.try_send(run).is_ok() {
                        continue;
                    }
                }
                let summary = format!(
                    "Didn't run at {}: the hub was not running then. It runs at its next time.",
                    timing::when_words(&shared.zone, due, now)
                );
                shared.record(
                    ctx,
                    &running.spec,
                    RoutineRun { outcome: RunOutcome::Missed, summary, at: now, due_at: Some(due) },
                );
            }
        }
        // Everything up to the tick before this one was seen by a running hub. This one is not
        // counted yet: a routine due now claims it itself, before it acts.
        {
            let mut marks = shared.marks.lock();
            if let Some(last) = ticks.last {
                marks.hub_through = Some(marks.hub_through.map_or(last, |kept| kept.max(last)));
            }
            let ids: Vec<&str> = active.keys().map(String::as_str).collect();
            marks.keep_only(&ids);
        }
        ticks.last = Some(now);
        shared.keep_marks().await;
        Self::note_sun_not_today(ctx, shared, active, now);
    }

    /// Records, once a day, that a sunrise or sunset routine does not happen today because
    /// the sun does not rise or set here today.
    fn note_sun_not_today(
        ctx: &AdapterContext,
        shared: &FlowShared,
        active: &BTreeMap<String, RunningFlow>,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        let Ok(sun_schema) = SchemaName::parse(SUN_STATE_SCHEMA) else {
            return;
        };
        let sun = {
            let states = shared.states.lock();
            conditions::StateLookup::latest_of_schema(&*states, &sun_schema)
        };
        let Some(sun) = sun else { return };
        for running in active.values().filter(|r| r.spec.enabled) {
            let Some(event) = timing::sun_event_of(&running.spec) else { continue };
            let Some(reason) = timing::sun_not_today(event, &sun) else { continue };
            // Once it ran, or was told, on the home's day, the day is not told again.
            let tell = timing::tell_not_today(&shared.zone, shared.runs.lock().get(&running.spec.id), now);
            if !tell {
                continue;
            }
            shared.record(
                ctx,
                &running.spec,
                RoutineRun {
                    outcome: RunOutcome::NotToday,
                    summary: format!("Won't run today: {reason}."),
                    at: now,
                    due_at: None,
                },
            );
        }
    }

    /// Stops `running`, and says whether that stopped a run of it in progress and which runs
    /// it hands to the task that replaces it.
    async fn stop_running_flow(running: RunningFlow, why: StopReason) -> Stopped {
        *running.stop_why.lock() = Some(why);
        let _ = running.cancel_tx.send(true);
        let stopped = running.task.await.unwrap_or_default();
        if let Some(runs) = &stopped.carried {
            // The runs handed on are not told to stop: nothing has stopped them.
            *runs.stop_why.lock() = None;
        }
        stopped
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
    let mut paths: Vec<Path> = spec
        .emit_actions
        .iter()
        .map(|action| action.target_path().clone())
        .collect();
    collect_script_paths(spec, &mut paths);
    if !paths.iter().all(|path| {
        let candidate = GrantTarget::ExactPath(path.clone());
        target_covered_by(&candidate, &policy.allowed_emit_targets)
    }) {
        return false;
    }
    // A Script's WaitForEvent routes are reads: they must stay inside the trigger policy,
    // otherwise a scoped manager could observe events it may not subscribe to.
    let mut wait_targets = Vec::new();
    collect_script_wait_targets(spec, &mut wait_targets);
    if !wait_targets
        .iter()
        .all(|target| target_covered_by(target, &policy.allowed_trigger_targets))
    {
        return false;
    }
    // A Scene is read when the step runs, so its targets cannot be checked here: a
    // manager whose emit targets are restricted may not install a flow that activates one.
    if !policy.allowed_emit_targets.is_empty() {
        if let Some(steps) = flow_script_steps(spec) {
            let mut scene_ids = Vec::new();
            collect_scene_ids(steps, &mut scene_ids);
            if !scene_ids.is_empty() {
                return false;
            }
        }
    }
    // A condition reads another thing's state: it must stay inside the trigger policy.
    spec.conditions.iter().all(|condition| match condition {
        StateCondition::State { path, .. } => target_covered_by(
            &GrantTarget::ExactPath(path.clone()),
            &policy.allowed_trigger_targets,
        ),
        StateCondition::Sun { .. } | StateCondition::Time { .. } => true,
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

/// Live [`ScriptHost`] backed by the public `AdapterContext` API only (zero private core hooks).
struct FlowScriptHost {
    ctx: AdapterContext,
    /// Run by hand: its changes are sent for the one who asked (see [`send_request`]).
    for_caller: bool,
    stats: Arc<FlowEngineStats>,
    clock: Arc<dyn FlowClock>,
    request_semaphore: Arc<Semaphore>,
    session: Option<PrincipalSession>,
    flow_id: String,
    scenes: Arc<parking_lot::Mutex<SceneStore>>,
    /// Why each of the run's refused steps was not done, in words, first first.
    refusals: parking_lot::Mutex<Vec<String>>,
}

impl FlowScriptHost {
    /// Keeps why a step's change to the device at `target` was not done.
    fn refused(&self, words: String) {
        let mut refusals = self.refusals.lock();
        if refusals.len() < MAX_SCRIPT_ERRORS {
            refusals.push(words);
        }
    }
    fn new(
        ctx: AdapterContext,
        stats: Arc<FlowEngineStats>,
        clock: Arc<dyn FlowClock>,
        request_semaphore: Arc<Semaphore>,
        flow_id: String,
        scenes: Arc<parking_lot::Mutex<SceneStore>>,
    ) -> Self {
        let session = ctx
            .mint_stream_token(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                60,
            )
            .ok()
            .and_then(|token| ctx.open_session(&token).ok());
        Self {
            ctx,
            for_caller: false,
            stats,
            clock,
            request_semaphore,
            session,
            flow_id,
            scenes,
            refusals: parking_lot::Mutex::default(),
        }
    }
}

#[async_trait]
impl ScriptHost for FlowScriptHost {
    fn clock(&self) -> Arc<dyn FlowClock> {
        Arc::clone(&self.clock)
    }

    fn resolve_path(&self, path: &Path) -> Option<ThingId> {
        self.session.as_ref().and_then(|s| s.resolve_path(path))
    }

    fn scene(&self, id: &str) -> Option<SceneSpec> {
        self.scenes.lock().get(id).cloned()
    }

    fn emit_fact(&self, event: Event) -> Result<(), String> {
        match self.ctx.emit(event) {
            Ok(_) => {
                self.stats.facts_emitted.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(CoreError::LoopDetected(detail)) => {
                self.stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    flow_id = %self.flow_id,
                    detail = %detail,
                    "script fact emission cleanly terminated by core hop_count"
                );
                Err(format!("loop detected: {detail}"))
            }
            Err(err) => {
                self.stats.emit_errors.fetch_add(1, Ordering::Relaxed);
                Err(err.to_string())
            }
        }
    }

    async fn submit_request(&self, event: Event) -> Result<Event, String> {
        let Ok(permit) = Arc::clone(&self.request_semaphore).try_acquire_owned() else {
            self.stats
                .requests_dropped_backpressure
                .fetch_add(1, Ordering::Relaxed);
            return Err("max concurrent in-flight request cap reached".to_string());
        };
        let _permit = permit;
        self.stats.requests_sent.fetch_add(1, Ordering::Relaxed);
        let target = event.path.clone();
        match send_request(&self.ctx, event, self.for_caller).await {
            Ok(resp) => {
                match &resp.kind {
                    EventKind::Response { .. } => {
                        if let Some(refusal) = Refusal::of(&resp.payload) {
                            self.stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                            self.refused(answer_words(&device_name(&self.ctx, &target), refusal));
                        } else {
                            self.stats
                                .requests_confirmed
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    EventKind::Rejection {
                        reason: RejectionReason::LoopDetected { .. },
                        ..
                    } => {
                        self.stats
                            .loop_terminations
                            .fetch_add(1, Ordering::Relaxed);
                        self.refused(chain_words(&device_name(&self.ctx, &target)));
                    }
                    EventKind::Rejection { reason, .. } => {
                        self.stats
                            .requests_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        self.refused(refusal_words(&device_name(&self.ctx, &target), reason));
                    }
                    EventKind::Fact | EventKind::Request { .. } => {}
                }
                Ok(resp)
            }
            Err(CoreError::LoopDetected(detail)) => {
                self.stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                self.refused(chain_words(&device_name(&self.ctx, &target)));
                Err(format!("loop detected: {detail}"))
            }
            Err(err) => {
                self.stats.emit_errors.fetch_add(1, Ordering::Relaxed);
                Err(err.to_string())
            }
        }
    }

    async fn wait_for_event(
        &self,
        route: &RouteFilter,
        timeout_ms: u64,
        cancel: &mut watch::Receiver<bool>,
    ) -> Option<Event> {
        if *cancel.borrow() {
            return None;
        }
        // Retained replay is disabled: a Script step waits for a NEW event, never for
        // a stale retained snapshot that would satisfy the wait instantly.
        let sub = self.ctx.subscribe_observer(
            route.clone().with_retained(false),
            DeliveryClass::Latest { capacity: 8 },
        );
        let deadline = self
            .clock
            .now()
            .saturating_add(Duration::from_millis(timeout_ms));
        tokio::select! {
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return None;
                }
                None
            }
            _ = self.clock.sleep_until(deadline) => None,
            maybe_delivery = sub.recv() => maybe_delivery.map(|delivery| {
                let event = delivery.event;
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                event
            }),
        }
    }
}

/// Sends the run id on drop, so a panicking or aborted run still frees its slot.
struct RunDoneGuard {
    tx: mpsc::UnboundedSender<u64>,
    run_id: u64,
}

impl Drop for RunDoneGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(self.run_id);
    }
}

/// Emits the `flow.script.run@1` observability fact for a finished Script run
/// (if a feature does something, it emits an event saying so).
fn emit_script_run_fact(
    ctx: &AdapterContext,
    spec: &FlowSpec,
    trigger: &Event,
    outcome: &ScriptRunOutcome,
) {
    let owned_prefix = ctx.manifest().owned_prefix.clone();
    let session = ctx
        .mint_stream_token(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            60,
        )
        .ok()
        .and_then(|token| ctx.open_session(&token).ok());
    let Some(thing_id) = session.as_ref().and_then(|s| s.resolve_path(&owned_prefix)) else {
        tracing::debug!(flow_id = %spec.id, "skipped script run fact: adapter path is not mounted");
        return;
    };
    let status = if outcome.cancelled {
        "cancelled"
    } else if outcome.timed_out {
        "timed_out"
    } else if outcome.budget_exhausted {
        "budget_exhausted"
    } else {
        "completed"
    };
    let mut event = Event::derived_from(
        trigger,
        thing_id,
        owned_prefix,
        flow_script_run_schema_name(),
        serde_json::json!({
            "flow_id": spec.id,
            "status": status,
            "steps_executed": outcome.steps_executed,
            "timed_out": outcome.timed_out,
            "cancelled": outcome.cancelled,
            "budget_exhausted": outcome.budget_exhausted,
            "traces": outcome.traces.iter().take(32).collect::<Vec<_>>(),
            "errors": outcome.errors.iter().take(16).collect::<Vec<_>>(),
        }),
        EventKind::Fact,
        ctx.principal().clone(),
        Origin::Adapter,
    );
    event.provenance = event.provenance.merge_parent(&outcome.provenance);
    let _ = ctx.emit(event);
}

/// One admitted multi-step Script run awaiting execution.
struct ScriptRunRequest {
    steps: Vec<ScriptStep>,
    trigger: Event,
    /// Run by hand: its changes are sent for the one who asked (see [`send_request`]).
    for_caller: bool,
    /// Kept as the routine's last run once it is done: a run its trigger (or a time it was
    /// due) started, never one by hand.
    record: bool,
    /// The time it was due, for a time routine run late.
    due: Option<DueRun>,
    payload: Value,
    provenance: Provenance,
    remaining_steps: Vec<TransformSpec>,
}

/// Outcome of applying a Flow's [`ExecutionMode`] to a new trigger.
enum RunAdmission {
    Start,
    Queue,
    Drop(&'static str),
}

fn admit_script_run(mode: ExecutionMode, active: usize, queued: usize) -> RunAdmission {
    match mode {
        ExecutionMode::Single => {
            if active == 0 {
                RunAdmission::Start
            } else {
                RunAdmission::Drop("mode_single_busy")
            }
        }
        ExecutionMode::Restart => RunAdmission::Start,
        ExecutionMode::Queued { max_depth } => {
            let cap = max_depth.clamp(1, MAX_QUEUED_DEPTH);
            if active == 0 {
                RunAdmission::Start
            } else if queued < cap {
                RunAdmission::Queue
            } else {
                RunAdmission::Drop("mode_queue_full")
            }
        }
        ExecutionMode::Parallel { max_concurrent } => {
            let cap = max_concurrent.clamp(1, MAX_PARALLEL_CONCURRENT);
            if active < cap {
                RunAdmission::Start
            } else {
                RunAdmission::Drop("mode_parallel_cap")
            }
        }
    }
}

/// Spawns one Script run and returns its cancellation sender.
#[allow(clippy::too_many_arguments)]
fn spawn_script_run(
    ctx: AdapterContext,
    stats: Arc<FlowEngineStats>,
    request_semaphore: Arc<Semaphore>,
    clock: Arc<dyn FlowClock>,
    shared: FlowShared,
    stop_why: StopWhy,
    spec: FlowSpec,
    install_provenance: Provenance,
    request: ScriptRunRequest,
    run_id: u64,
    done_tx: mpsc::UnboundedSender<u64>,
    tasks: &mut JoinSet<()>,
) -> watch::Sender<bool> {
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    stats.script_runs_started.fetch_add(1, Ordering::Relaxed);
    let task_stats = Arc::clone(&stats);
    tasks.spawn(async move {
        let _done_guard = RunDoneGuard {
            tx: done_tx,
            run_id,
        };
        let mut host = FlowScriptHost::new(
            ctx.clone(),
            Arc::clone(&task_stats),
            Arc::clone(&clock),
            Arc::clone(&request_semaphore),
            spec.id.clone(),
            Arc::clone(&shared.scenes),
        );
        host.for_caller = request.for_caller;
        let began = clock.now();
        let emitter = ctx.principal().clone();
        let outcome = execute_script(
            &host,
            &request.steps,
            &request.trigger,
            request.payload.clone(),
            request.provenance,
            &emitter,
            &[install_provenance],
            &mut cancel_rx,
            &shared.zone,
        )
        .await;

        task_stats
            .script_steps_executed
            .fetch_add(outcome.steps_executed as u64, Ordering::Relaxed);
        for err in &outcome.errors {
            tracing::debug!(flow_id = %spec.id, error = %err, "script step reported an error");
        }

        if outcome.cancelled || *cancel_rx.borrow() {
            task_stats
                .script_runs_cancelled
                .fetch_add(1, Ordering::Relaxed);
            // A run another run of the same routine replaced says nothing; one the routine's
            // change, its removal or the hub stopping cut short says what was not done.
            let why = *stop_why.lock();
            match why {
                Some(StopReason::Changed) if request.record => {
                    tracing::warn!(flow_id = %spec.id, "{}", CHANGED_WHILE_RUNNING);
                    shared.record(
                        &ctx,
                        &spec,
                        RoutineRun {
                            outcome: RunOutcome::Failed,
                            summary: CHANGED_WHILE_RUNNING.to_owned(),
                            at: chrono::Utc::now(),
                            due_at: request.due.map(|due| due.at),
                        },
                    );
                }
                Some(StopReason::Shutdown) if request.record => {
                    tracing::warn!(flow_id = %spec.id, "{}", STOPPED_WHILE_RUNNING);
                    shared.marks.lock().cut_short.insert(spec.id.clone(), chrono::Utc::now());
                    shared.keep_marks().await;
                }
                Some(StopReason::Removed) => {
                    tracing::warn!(
                        flow_id = %spec.id,
                        "The routine {} was removed while it ran, so its steps after that were not done.",
                        timing::routine_display_name(&spec)
                    );
                }
                _ => {}
            }
        } else {
            task_stats
                .script_runs_completed
                .fetch_add(1, Ordering::Relaxed);
            let resolved = if request.remaining_steps.is_empty() {
                Some((outcome.payload.clone(), outcome.provenance))
            } else {
                let mut state = FlowRuntimeState::new();
                let tail = TransformSpec::Pipeline {
                    steps: request.remaining_steps.clone(),
                };
                match apply_transform_at_elapsed(
                    &tail,
                    &mut state,
                    &request.trigger,
                    outcome.payload.clone(),
                    outcome.provenance,
                    clock.now(),
                    &shared.zone,
                ) {
                    TransformOutcome::Emit {
                        payload,
                        provenance,
                    } => Some((payload, provenance)),
                    TransformOutcome::Suppressed => None,
                    other => {
                        tracing::warn!(
                            flow_id = %spec.id,
                            outcome = ?other,
                            "A routine step that changes a reading produced nothing to send"
                        );
                        None
                    }
                }
            };
            let mut unresolved = Vec::new();
            if let Some((payload, transform_prov)) = resolved {
                unresolved = dispatch_outputs(
                    &ctx,
                    &task_stats,
                    &request_semaphore,
                    &spec,
                    &request.trigger,
                    request.for_caller,
                    &payload,
                    install_provenance,
                    transform_prov,
                    None,
                );
            }
            // Kept once it is done, never before: a run that waits is not "Ran." until its
            // last step, and a step refused on the way makes it a run that did not finish.
            if request.record {
                let mut run = run_record(&shared.zone, &spec, &request.trigger, &unresolved, None, request.due);
                // Told as of when its last step was done: a run that waited (`1 minute after
                // sunset`, `wait 5 minutes`) did not happen when it was set off. A run set off by
                // the clock is told from the tick's time, so the time it took on the engine's
                // own clock is added; any other is told from now, when it is done.
                if request.trigger.schema == totem_adapter_sdk::schemas::clock_tick() {
                    let took = clock.now().saturating_sub(began);
                    run.at += chrono::Duration::from_std(took).unwrap_or_default();
                }
                let refused = host.refusals.lock().first().cloned();
                let run = match refused {
                    Some(words) if run.outcome != RunOutcome::Failed => refused_run(run, &words),
                    None if !outcome.errors.is_empty() && run.outcome != RunOutcome::Failed => RoutineRun {
                        outcome: RunOutcome::Failed,
                        summary: "Didn't finish: one of its steps could not be done. The hub's log says which."
                            .to_owned(),
                        ..run
                    },
                    _ => run,
                };
                shared.record(&ctx, &spec, run);
            }
        }
        emit_script_run_fact(&ctx, &spec, &request.trigger, &outcome);
    });
    cancel_tx
}

/// Sends a routine's request. A routine run by hand acts for the one who ran it, with their
/// access, their mark and their approvals (decision 0008): its changes are theirs, never the
/// routines engine's. A routine that runs on its own trigger acts as the routines engine.
async fn send_request(ctx: &AdapterContext, event: Event, for_caller: bool) -> Result<Event, CoreError> {
    if for_caller {
        ctx.request_for_caller(event).await
    } else {
        ctx.request(event).await
    }
}

/// Applies the Flow's [`ExecutionMode`] to a new Script run: start it, queue it, or drop it.
#[allow(clippy::too_many_arguments)]
fn admit_or_queue_script_run(
    ctx: &AdapterContext,
    stats: &Arc<FlowEngineStats>,
    request_semaphore: &Arc<Semaphore>,
    clock: &Arc<dyn FlowClock>,
    shared: &FlowShared,
    stop_why: &StopWhy,
    spec: &FlowSpec,
    install_provenance: Provenance,
    mode: ExecutionMode,
    active_runs: &mut Vec<(u64, watch::Sender<bool>)>,
    queued_runs: &mut VecDeque<ScriptRunRequest>,
    next_run_id: &mut u64,
    outstanding_runs: &mut usize,
    done_tx: &mpsc::UnboundedSender<u64>,
    tasks: &mut JoinSet<()>,
    request: ScriptRunRequest,
) -> bool {
    // Hard cap on runs this flow may have spawned and not yet joined, including
    // Restart-superseded runs that are still winding down.
    if *outstanding_runs >= MAX_FLOW_SCRIPT_RUNS {
        stats
            .script_runs_suppressed
            .fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            flow_id = %spec.id,
            reason = "mode_run_cap",
            "dropped script trigger because the flow run cap is reached"
        );
        return false;
    }
    match admit_script_run(mode, active_runs.len(), queued_runs.len()) {
        RunAdmission::Start => {
            if matches!(mode, ExecutionMode::Restart) {
                for (_, cancel) in active_runs.drain(..) {
                    let _ = cancel.send(true);
                }
                queued_runs.clear();
            }
            let run_id = *next_run_id;
            *next_run_id = next_run_id.saturating_add(1);
            let cancel = spawn_script_run(
                ctx.clone(),
                Arc::clone(stats),
                Arc::clone(request_semaphore),
                Arc::clone(clock),
                shared.clone(),
                Arc::clone(stop_why),
                spec.clone(),
                install_provenance,
                request,
                run_id,
                done_tx.clone(),
                tasks,
            );
            active_runs.push((run_id, cancel));
            *outstanding_runs = outstanding_runs.saturating_add(1);
            true
        }
        RunAdmission::Queue => {
            if queued_runs.len() < MAX_QUEUED_DEPTH {
                queued_runs.push_back(request);
                true
            } else {
                stats
                    .script_runs_suppressed
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    flow_id = %spec.id,
                    reason = "mode_queue_full",
                    "dropped script trigger because the run queue is full"
                );
                false
            }
        }
        RunAdmission::Drop(reason) => {
            stats
                .script_runs_suppressed
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                flow_id = %spec.id,
                reason = reason,
                "dropped script trigger because of the flow execution mode"
            );
            false
        }
    }
}

/// Returns `true` (and counts the skip) when one of `spec`'s conditions does not hold, so
/// the actions this trigger would start are skipped.
fn skipped_for_conditions(
    ctx: &AdapterContext,
    shared: &FlowShared,
    stats: &FlowEngineStats,
    spec: &FlowSpec,
    trigger: &Event,
) -> bool {
    match shared.unmet_condition(spec, trigger) {
        Some(index) => {
            stats.condition_skips.fetch_add(1, Ordering::Relaxed);
            shared.record(ctx, spec, run_record(&shared.zone, spec, trigger, &[], Some(shared.missing_reading(spec, trigger).as_ref()), None));
            tracing::debug!(
                flow_id = %spec.id,
                condition = index,
                "skipped flow actions because a condition does not hold"
            );
            true
        }
        None => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_loop(
    ctx: AdapterContext,
    stats: Arc<FlowEngineStats>,
    request_semaphore: Arc<Semaphore>,
    clock: Arc<dyn FlowClock>,
    shared: FlowShared,
    spec: FlowSpec,
    install_provenance: Provenance,
    mut sub: Option<Subscription>,
    mut run_rx: mpsc::Receiver<ManualRun>,
    mut cancel_rx: watch::Receiver<bool>,
    stop_why: StopWhy,
    carried: Option<CarriedRuns>,
) -> Stopped {
    // Stopped before it ever listened: it still ends below, where runs handed to it are stopped.
    let mut stopped_early = false;
    if spec.enabled && sub.is_none() {
        // Wait for the hub to finish starting, then listen.
        let mut gate = shared.gate.clone();
        tokio::select! {
            started = gate.wait_for(|open| *open) => stopped_early = started.is_err(),
            _ = cancel_rx.wait_for(|cancelled| *cancelled) => stopped_early = true,
        }
        if !stopped_early {
            sub = Some(ctx.subscribe_observer(spec.trigger_route.filter.clone(), spec.trigger_route.delivery));
        }
    }
    if sub.is_some() {
        stats.flows_listening.fetch_add(1, Ordering::Relaxed);
        // A routine started by one device that is not in the hub (removed from the
        // configuration, its integration gone) never runs: it says so rather than sitting on.
        if let GrantTarget::ExactPath(path) = &spec.trigger_route.filter.target {
            let known = ctx
                .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 60)
                .ok()
                .and_then(|token| ctx.open_session(&token).ok())
                .and_then(|session| session.resolve_path(path))
                .is_some();
            if !known {
                shared.record(
                    &ctx,
                    &spec,
                    RoutineRun {
                        outcome: RunOutcome::Failed,
                        summary: format!(
                            "Won't run: the device that starts it is not in the hub ({path}). Give it another device, or remove it."
                        ),
                        at: chrono::Utc::now(),
                        due_at: None,
                    },
                );
            }
        }
    }
    let time_routine = timing::is_time_routine(&spec);
    let mut state = FlowRuntimeState::new();
    let mut deferred: HashMap<String, DeferredEntry> = HashMap::new();
    let mode = spec.trigger_route.execution_mode;
    // The runs in progress of the routine this one replaces by another name, or none.
    let carried = carried.unwrap_or_else(|| {
        let (run_done_tx, run_done_rx) = mpsc::unbounded_channel::<u64>();
        CarriedRuns {
            active_runs: Vec::new(),
            queued_runs: VecDeque::new(),
            run_tasks: JoinSet::new(),
            run_done_tx,
            run_done_rx,
            next_run_id: 1,
            outstanding_runs: 0,
            stop_why: Arc::clone(&stop_why),
        }
    });
    let CarriedRuns {
        mut active_runs,
        mut queued_runs,
        mut run_tasks,
        run_done_tx,
        mut run_done_rx,
        mut next_run_id,
        mut outstanding_runs,
        stop_why: _,
    } = carried;
    // Keep one sender alive for the lifetime of the loop so `recv()` never resolves
    // to `None` (which would spin the select loop).
    let _run_done_keepalive = run_done_tx.clone();

    loop {
        if stopped_early || *cancel_rx.borrow() {
            break;
        }

        let next_deadline = deferred.values().map(|d| d.deadline).min();

        tokio::select! {
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            maybe_done = run_done_rx.recv() => {
                // Remove exactly the run that reported completion: a Restart-cancelled run
                // reports done AFTER its replacement was registered, so positional removal
                // would drop the replacement's cancellation sender and kill it.
                if let Some(finished_id) = maybe_done {
                    active_runs.retain(|(run_id, _)| *run_id != finished_id);
                    outstanding_runs = outstanding_runs.saturating_sub(1);
                }
                // Reap finished run tasks so their allocations are released while the
                // flow is still running, not only at teardown.
                while let Some(joined) = run_tasks.try_join_next() {
                    if let Err(err) = joined {
                        tracing::debug!(
                            flow_id = %spec.id,
                            error = %err,
                            "script run task ended abnormally"
                        );
                    }
                }
                while active_runs.is_empty() {
                    let Some(next) = queued_runs.pop_front() else {
                        break;
                    };
                    if outstanding_runs >= MAX_FLOW_SCRIPT_RUNS {
                        break;
                    }
                    let run_id = next_run_id;
                    next_run_id = next_run_id.saturating_add(1);
                    let cancel = spawn_script_run(
                        ctx.clone(),
                        Arc::clone(&stats),
                        Arc::clone(&request_semaphore),
                        Arc::clone(&clock),
                        shared.clone(),
                        Arc::clone(&stop_why),
                        spec.clone(),
                        install_provenance,
                        next,
                        run_id,
                        run_done_tx.clone(),
                        &mut run_tasks,
                    );
                    active_runs.push((run_id, cancel));
                    outstanding_runs = outstanding_runs.saturating_add(1);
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
                                &shared.zone,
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
                                TransformOutcome::Script {
                                    steps,
                                    payload,
                                    provenance,
                                    remaining_steps,
                                } => {
                                    if skipped_for_conditions(&ctx, &shared, &stats, &spec, &entry.trigger) {
                                        continue;
                                    }
                                    let _ = admit_or_queue_script_run(
                                        &ctx,
                                        &stats,
                                        &request_semaphore,
                                        &clock,
                                        &shared,
                                        &stop_why,
                                        &spec,
                                        install_provenance,
                                        mode,
                                        &mut active_runs,
                                        &mut queued_runs,
                                        &mut next_run_id,
                                        &mut outstanding_runs,
                                        &run_done_tx,
                                        &mut run_tasks,
                                        ScriptRunRequest {
                                            steps,
                                            trigger: entry.trigger.clone(),
                                            for_caller: false,
                                            record: true,
                                            due: None,
                                            payload,
                                            provenance,
                                            remaining_steps,
                                        },
                                    );
                                    None
                                }
                            }
                        };
                        if let Some((payload, transform_prov)) = resolved {
                            if skipped_for_conditions(&ctx, &shared, &stats, &spec, &entry.trigger) {
                                continue;
                            }
                            let unresolved = dispatch_outputs(
                                &ctx,
                                &stats,
                                &request_semaphore,
                                &spec,
                                &entry.trigger,
                                false,
                                &payload,
                                install_provenance,
                                transform_prov,
                                Some(RefusalSink { shared: shared.clone(), spec: spec.clone(), trigger: entry.trigger.id }),
                            );
                            shared.record_run(&ctx, &spec, Some(entry.trigger.id), run_record(&shared.zone, &spec, &entry.trigger, &unresolved, None, None));
                        }
                    }
                }
            }
            Some(run) = run_rx.recv() => {
                // A run by hand acts for whoever asked; a time routine's run for a time it was
                // due acts as its trigger would have.
                let by_hand = run.due.is_none();
                if by_hand {
                    stats.manual_runs.fetch_add(1, Ordering::Relaxed);
                }
                let unmet = if run.check_conditions {
                    shared.not_run_for(&spec, &run.request)
                } else {
                    None
                };
                if unmet.is_some() && !by_hand {
                    shared.record(&ctx, &spec, run_record(&shared.zone, &spec, &run.request, &[], Some(shared.missing_reading(&spec, &run.request).as_ref()), run.due));
                }
                let answer = match unmet {
                    Some(not_run) => Err(not_run),
                    None => match flow_script_steps(&spec) {
                        Some(steps) => {
                            let started = admit_or_queue_script_run(
                                &ctx,
                                &stats,
                                &request_semaphore,
                                &clock,
                                &shared,
                                &stop_why,
                                &spec,
                                install_provenance,
                                mode,
                                &mut active_runs,
                                &mut queued_runs,
                                &mut next_run_id,
                                &mut outstanding_runs,
                                &run_done_tx,
                                &mut run_tasks,
                                ScriptRunRequest {
                                    steps: steps.to_vec(),
                                    trigger: run.request.clone(),
                                    for_caller: by_hand,
                                    record: !by_hand,
                                    due: run.due,
                                    payload: Value::Object(serde_json::Map::new()),
                                    provenance: run.request.provenance,
                                    remaining_steps: Vec::new(),
                                },
                            );
                            if started {
                                Ok(())
                            } else {
                                Err(FlowNotRun::AlreadyRunning)
                            }
                        }
                        None => {
                            let unresolved = dispatch_outputs(
                                &ctx,
                                &stats,
                                &request_semaphore,
                                &spec,
                                &run.request,
                                by_hand,
                                &Value::Object(serde_json::Map::new()),
                                install_provenance,
                                run.request.provenance,
                                (!by_hand).then(|| RefusalSink { shared: shared.clone(), spec: spec.clone(), trigger: run.request.id }),
                            );
                            if !by_hand {
                                shared.record_run(&ctx, &spec, Some(run.request.id), run_record(&shared.zone, &spec, &run.request, &unresolved, None, run.due));
                            }
                            Ok(())
                        }
                    },
                };
                let _ = run.reply.send(answer);
            }
            maybe_delivery = async {
                match &sub {
                    Some(subscription) => subscription.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(delivery) = maybe_delivery else {
                    break;
                };
                stats.events_received.fetch_add(1, Ordering::Relaxed);
                let incoming = delivery.event;

                // A routine starts on a change of state: a request to a device and its answer
                // are not changes of their own, so one change sets it off once.
                if !matches!(incoming.kind, EventKind::Fact) {
                    stats.events_filtered_out.fetch_add(1, Ordering::Relaxed);
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                    continue;
                }

                if !evaluate_predicates(&spec.filter_predicates, &incoming, &shared.zone) {
                    stats.events_filtered_out.fetch_add(1, Ordering::Relaxed);
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                    continue;
                }
                // A time routine acts once for each time it is due: a time already handled (run
                // late when the hub started, or before a restart in the same minute) is not run
                // again.
                if time_routine && !shared.claim(&spec.id, timing::tick_time(&incoming)).await {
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
                    &shared.zone,
                );
                match outcome {
                    TransformOutcome::Emit {
                        payload,
                        provenance: transform_prov,
                    } => {
                        if skipped_for_conditions(&ctx, &shared, &stats, &spec, &incoming) {
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                            continue;
                        }
                        let unresolved = dispatch_outputs(
                            &ctx,
                            &stats,
                            &request_semaphore,
                            &spec,
                            &incoming,
                            false,
                            &payload,
                            install_provenance,
                            transform_prov,
                            Some(RefusalSink { shared: shared.clone(), spec: spec.clone(), trigger: incoming.id }),
                        );
                        shared.record_run(&ctx, &spec, Some(incoming.id), run_record(&shared.zone, &spec, &incoming, &unresolved, None, None));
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
                    TransformOutcome::Script {
                        steps,
                        payload,
                        provenance,
                        remaining_steps,
                    } => {
                        if skipped_for_conditions(&ctx, &shared, &stats, &spec, &incoming) {
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                            continue;
                        }
                        let _ = admit_or_queue_script_run(
                            &ctx,
                            &stats,
                            &request_semaphore,
                            &clock,
                            &shared,
                            &stop_why,
                            &spec,
                            install_provenance,
                            mode,
                            &mut active_runs,
                            &mut queued_runs,
                            &mut next_run_id,
                            &mut outstanding_runs,
                            &run_done_tx,
                            &mut run_tasks,
                            ScriptRunRequest {
                                steps,
                                trigger: incoming,
                                for_caller: false,
                                record: true,
                                due: None,
                                payload,
                                provenance,
                                remaining_steps,
                            },
                        );
                    }
                }

                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }
    }

    if sub.is_some() {
        stats.flows_listening.fetch_sub(1, Ordering::Relaxed);
    }
    // Only the routine's name changed: the runs in progress are the same routine's and finish
    // as they would have. They go to the task that replaces this one, so whatever stops that
    // one later (a change, a removal, the hub stopping) stops them too and says so.
    if *stop_why.lock() == Some(StopReason::Renamed) && !(active_runs.is_empty() && queued_runs.is_empty()) {
        return Stopped {
            cut_short: false,
            carried: Some(CarriedRuns {
                active_runs,
                queued_runs,
                run_tasks,
                run_done_tx,
                run_done_rx,
                next_run_id,
                outstanding_runs,
                stop_why,
            }),
        };
    }
    // Flow removal or shutdown cancels every in-flight Script run, drops queued ones, and
    // waits briefly for the tasks so no run outlives the flow that started it.
    let cut_short = !active_runs.is_empty();
    for (_, cancel) in active_runs.drain(..) {
        let _ = cancel.send(true);
    }
    queued_runs.clear();
    let drained = async {
        while run_tasks.join_next().await.is_some() {}
    };
    if tokio::time::timeout(Duration::from_secs(5), drained)
        .await
        .is_err()
    {
        tracing::warn!(flow_id = %spec.id, "script runs did not stop in time; aborting them");
        run_tasks.abort_all();
    }
    Stopped { cut_short, carried: None }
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
    for_caller: bool,
    transformed_payload: &Value,
    install_provenance: Provenance,
    transform_provenance: Provenance,
    refusals: Option<RefusalSink>,
) -> Vec<Path> {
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

    let mut unresolved: Vec<Path> = Vec::new();
    if built.unresolved_count > 0 {
        stats
            .unresolved_targets
            .fetch_add(built.unresolved_count as u64, Ordering::Relaxed);
        tracing::warn!(
            flow_id = %spec.id,
            unresolved = built.unresolved_count,
            "A routine skipped a step because its device is not in the hub"
        );
        for action in &spec.emit_actions {
            let path = action.target_path();
            if resolve(path).is_none() && !unresolved.contains(path) {
                unresolved.push(path.clone());
            }
        }
    }

    // A run by hand asks as the one who ran it; a run on its own trigger as the engine.
    let requester = if for_caller { trigger.emitter.clone() } else { ctx.principal().clone() };
    for mut out in built.events {
        match out.kind {
            EventKind::Request { .. } => {
                // A change to a protected device that waits for a person: never asked when it
                // would change nothing, and given time for a person to answer, with the
                // routine's name so they know why it is asked.
                let asks = protected::would_ask(ctx, &out, &requester);
                if asks {
                    if protected::already_done(ctx, &out) {
                        stats.requests_confirmed.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    protected::wait_for_a_person(&mut out);
                    protected::announce(
                        ctx,
                        trigger,
                        &out,
                        &protected::AskedBy::Routine(timing::routine_display_name(spec)),
                    );
                }
                let Ok(permit) = Arc::clone(request_semaphore).try_acquire_owned() else {
                    stats
                        .requests_dropped_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        flow_id = %spec.id,
                        "A routine skipped a step because too many of its steps are already waiting"
                    );
                    continue;
                };
                stats.requests_sent.fetch_add(1, Ordering::Relaxed);
                let req_ctx = ctx.clone();
                let req_stats = Arc::clone(stats);
                let flow_id = spec.id.clone();
                let target = out.path.clone();
                let refusals = refusals.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match send_request(&req_ctx, out, for_caller).await {
                        Ok(resp) => match resp.kind {
                            // An answer that says the device did not do it is no confirmation:
                            // the run did not finish, and says which device and why.
                            EventKind::Response { .. } => match Refusal::of(&resp.payload) {
                                None => {
                                    req_stats.requests_confirmed.fetch_add(1, Ordering::Relaxed);
                                }
                                Some(refusal) => {
                                    req_stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                                    if let Some(sink) = &refusals {
                                        let words = answer_words(&device_name(&req_ctx, &target), refusal);
                                        sink.shared.step_refused(&req_ctx, &sink.spec, sink.trigger, &words);
                                    }
                                }
                            },
                            EventKind::Rejection {
                                reason: RejectionReason::LoopDetected { detail },
                                ..
                            } => {
                                req_stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                                let words = chain_words(&device_name(&req_ctx, &target));
                                tracing::info!(flow_id = %flow_id, detail = %detail, "A routine's step was not done: {words}.");
                                if let Some(sink) = &refusals {
                                    sink.shared.step_refused(&req_ctx, &sink.spec, sink.trigger, &words);
                                }
                            }
                            EventKind::Rejection { reason, .. } => {
                                req_stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(
                                    flow_id = %flow_id,
                                    reason = ?reason,
                                    "flow request rejected"
                                );
                                if let Some(sink) = &refusals {
                                    let name = device_name(&req_ctx, &target);
                                    let words = match reason {
                                        // It was never sent: no one allowed it in time.
                                        RejectionReason::Timeout if asks => {
                                            format!("no one allowed the change to {name} in time")
                                        }
                                        RejectionReason::Denied { detail }
                                            if asks
                                                && detail
                                                    == totem_adapter_sdk::totem_core::kernel::ALREADY_WAITING_FOR_APPROVAL =>
                                        {
                                            format!("the change to {name} was already waiting for approval")
                                        }
                                        _ => refusal_words(&name, &reason),
                                    };
                                    sink.shared.step_refused(&req_ctx, &sink.spec, sink.trigger, &words);
                                }
                            }
                            EventKind::Fact | EventKind::Request { .. } => {}
                        },
                        Err(CoreError::LoopDetected(detail)) => {
                            req_stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                            let words = chain_words(&device_name(&req_ctx, &target));
                            tracing::info!(flow_id = %flow_id, detail = %detail, "A routine's step was not done: {words}.");
                            if let Some(sink) = &refusals {
                                sink.shared.step_refused(&req_ctx, &sink.spec, sink.trigger, &words);
                            }
                        }
                        Err(err) => {
                            req_stats.emit_errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                flow_id = %flow_id,
                                error = %err,
                                "A routine could not ask a device to act"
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
                        "A routine could not publish a change"
                    );
                }
            },
        }
    }
    unresolved
}

/// What set each routine's last run off, and a refusal of one of its steps that was heard before
/// the run it belongs to was kept.
#[derive(Debug, Default)]
struct StepBook {
    trigger: BTreeMap<String, EventId>,
    /// By routine and the event that set the run off: one run's refusal never stands in for
    /// another's, when two runs of a routine overlap.
    refused: BTreeMap<(String, EventId), String>,
}

/// Most refusals kept for runs not kept yet, across every routine.
const MAX_EARLY_REFUSALS: usize = 256;

/// `run`, which sent its steps, as a run that did not finish because one was refused.
fn refused_run(run: RoutineRun, words: &str) -> RoutineRun {
    RoutineRun { outcome: RunOutcome::Failed, summary: format!("Didn't finish: {words}."), ..run }
}

/// The name a person knows the device at `path` by: the name it was given (`name@1`), else its
/// path.
fn device_name(ctx: &AdapterContext, path: &Path) -> String {
    let named = ctx
        .subscribe_observer(
            RouteFilter::new(
                GrantTarget::ExactPath(path.clone()),
                SchemaPattern::Exact(totem_adapter_sdk::names::name()),
            )
            .with_retained(true),
            DeliveryClass::Latest { capacity: 1 },
        )
        .try_recv()
        .and_then(|delivery| {
            delivery.event.payload.get("name").and_then(Value::as_str).map(str::to_owned)
        });
    named.unwrap_or_else(|| name_from_path(path))
}

/// The name the device list gives a device that was given none: its path's own word, in
/// words (`/lifx/porch-bulb` is `Porch Bulb`; a numbered channel takes its device's word).
fn name_from_path(path: &Path) -> String {
    let segments: Vec<&str> = path.as_str().split('/').filter(|segment| !segment.is_empty()).collect();
    let numbered = |segment: &str| segment.chars().all(|c| c.is_ascii_digit());
    let mut word = segments.last().copied();
    if let [.., device, _kind, last] = segments.as_slice() {
        if numbered(last) {
            word = Some(device);
        }
    }
    let Some(word) = word.filter(|word| !numbered(word)) else {
        return path.to_string();
    };
    word.split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or_else(String::new, |first| first.to_uppercase().chain(chars).collect())
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Why the device called `name` did not do a routine's change, from what it answered.
fn answer_words(name: &str, refusal: Refusal) -> String {
    match refusal {
        Refusal::Unreachable => format!("{name} did not answer"),
        Refusal::NotAccepted => format!("{name} did not take the change"),
        Refusal::Failed => format!("{name} could not make the change"),
    }
}

/// Why a routine's change to the device called `path` (its name, when it has one) was refused,
/// in words.
fn refusal_words(path: &str, reason: &RejectionReason) -> String {
    match reason {
        RejectionReason::Denied { detail } if detail.contains("assistant") => format!(
            "the change to {path} was refused, because it follows from something an assistant did \
             and only a person may allow it"
        ),
        RejectionReason::Denied { .. } => format!("the change to {path} was not allowed"),
        RejectionReason::RateLimited { .. } => {
            format!("the change to {path} was refused, because too many changes were made at once")
        }
        RejectionReason::Timeout => format!("{path} did not answer in time"),
        RejectionReason::NoRoute => format!("nothing answers for {path}"),
        _ => format!("the change to {path} was refused"),
    }
}

/// Where a routine's refused steps are told: the run set off by `trigger`.
#[derive(Clone)]
struct RefusalSink {
    shared: FlowShared,
    spec: FlowSpec,
    trigger: EventId,
}

/// What a run that its trigger (or a time it was due) started did, as the routine's last run:
/// `unresolved` are the devices it could not reach, `skipped` is set when a condition did not
/// hold, with the condition the hub had no reading for when that is why.
fn run_record(
    zone: &HomeZone,
    spec: &FlowSpec,
    trigger: &Event,
    unresolved: &[Path],
    skipped: Option<Option<&conditions::StateCondition>>,
    due: Option<DueRun>,
) -> RoutineRun {
    let time_routine = timing::is_time_routine(spec);
    // A routine at a time of day is told by one clock reading, the one its due minute is
    // read from, so its words never compare two readings across midnight.
    let now = due.map_or_else(
        || if time_routine { timing::tick_time(trigger) } else { timing::time_of(trigger) },
        |due| due.now,
    );
    let due_at = match due {
        Some(due) => Some(due.at),
        None if time_routine => Some(zone::floor_minute(timing::tick_time(trigger))),
        None => None,
    };
    let at_words = due_at
        .map(|at| format!(" at {}", timing::when_words(zone, at, now)))
        .unwrap_or_default();
    // Its time did not happen because the clocks went forward: it ran at the end of the jump.
    let moved = match (due, timing::exact_time_of(spec)) {
        (None, Some((hour, minute, TimeZoneSpec::Local))) if time_routine => zone
            .due_exact(timing::tick_time(trigger), hour, minute)
            .filter(|exact| exact.moved_by_clock_change)
            .map(|_| zone::clock_words(u32::from(hour), u32::from(minute))),
        _ => None,
    };
    let late = due.filter(|due| zone::floor_minute(due.now) > zone::floor_minute(due.at));
    if !unresolved.is_empty() {
        let devices = unresolved.iter().map(Path::as_str).collect::<Vec<_>>().join(", ");
        let summary = if unresolved.len() == 1 {
            format!("Didn't finish{at_words}: a device it changes is not in the hub ({devices}), so that step was not done.")
        } else {
            format!("Didn't finish{at_words}: devices it changes are not in the hub ({devices}), so those steps were not done.")
        };
        return RoutineRun { outcome: RunOutcome::Failed, summary, at: now, due_at };
    }
    if let Some(missing) = skipped {
        return RoutineRun {
            outcome: RunOutcome::Skipped,
            summary: timing::skipped_summary(&at_words, missing),
            at: now,
            due_at,
        };
    }
    if let Some(due) = late {
        return RoutineRun {
            outcome: RunOutcome::RanLate,
            summary: format!(
                "Ran at {} instead of {}: the hub was not running at {}.",
                zone.clock_words(due.now),
                timing::when_words(zone, due.at, due.now),
                zone.clock_words(due.at)
            ),
            at: now,
            due_at,
        };
    }
    if let Some(wanted) = moved {
        return RoutineRun {
            outcome: RunOutcome::RanLate,
            summary: format!(
                "Ran at {}: {wanted} did not happen today because the clocks went forward.",
                zone.clock_words(timing::tick_time(trigger))
            ),
            at: now,
            due_at,
        };
    }
    RoutineRun { outcome: RunOutcome::Ran, summary: format!("Ran{at_words}."), at: now, due_at }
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
                scene_capture_response_schema_name(),
                scene_activate_response_schema_name(),
                scene_list_response_schema_name(),
                scene_remove_response_schema_name(),
                scene_rename_response_schema_name(),
                flow_simulate_response_schema_name(),
                flow_script_run_schema_name(),
                flow_run_response_schema_name(),
                device_toggle_response_schema_name(),
                timing::routine_run_schema_name(),
                protected::routine_asks_schema_name(),
                scene::scene_run_schema_name(),
            ],
            vec![
                flow_upsert_request_schema_name(),
                flow_remove_request_schema_name(),
                flow_list_request_schema_name(),
                scene_capture_request_schema_name(),
                scene_activate_request_schema_name(),
                scene_list_request_schema_name(),
                scene_remove_request_schema_name(),
                scene_rename_request_schema_name(),
                flow_simulate_request_schema_name(),
                flow_run_request_schema_name(),
                device_toggle_request_schema_name(),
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

        // `ephemeral` schemas are live-only: never cache them, or a
        // later Scene capture would republish them inside a non-ephemeral response.
        let ephemeral_schemas: Vec<String> = ctx
            .mint_stream_token(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                60,
            )
            .ok()
            .and_then(|token| ctx.open_session(&token).ok())
            .and_then(|session| session.list_schemas().ok())
            .map(|schemas| {
                schemas
                    .into_iter()
                    .filter(|schema| schema.ephemeral)
                    .map(|schema| schema.name.as_str().to_string())
                    .collect()
            })
            .unwrap_or_default();
        if !ephemeral_schemas.is_empty() {
            self.scene_cache.lock().set_blocked_schemas(ephemeral_schemas);
        }

        // Scene capture observes the latest Thing states as a passive Observer (M4):
        // it must never count as a request owner for anyone else's request paths.
        let scene_patterns: Vec<SchemaPattern> = if self.config.scene_capture_schemas.is_empty() {
            vec![SchemaPattern::Any]
        } else {
            self.config
                .scene_capture_schemas
                .iter()
                .take(MAX_SCENE_CAPTURE_PATTERNS)
                .cloned()
                .collect()
        };
        for pattern in scene_patterns {
            let sub = ctx.subscribe_observer(
                RouteFilter::new(self.config.scene_capture_target.clone(), pattern)
                    .with_retained(true),
                DeliveryClass::Latest { capacity: 256 },
            );
            let cache = Arc::clone(&self.scene_cache);
            let mut observer_shutdown = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = observer_shutdown.changed() => {
                            if changed.is_err() || *observer_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_delivery = sub.recv() => {
                            let Some(delivery) = maybe_delivery else {
                                break;
                            };
                            cache.lock().observe(&delivery.event);
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                        }
                    }
                }
            });
        }

        let store = self.config.store.clone();
        let kept_marks = match store.clone() {
            Some(store) => tokio::task::spawn_blocking(move || store.load_schedule_marks())
                .await
                .ok()
                .flatten(),
            None => None,
        };
        let shared = FlowShared {
            ctx: ctx.clone(),
            states: Arc::clone(&self.scene_cache),
            scenes: Arc::clone(&self.scene_store),
            zone: self.config.zone,
            gate: self
                .config
                .start_gate
                .clone()
                .unwrap_or_else(|| watch::channel(true).1),
            runs: Arc::default(),
            steps: Arc::default(),
            marks: Arc::new(parking_lot::Mutex::new(kept_marks.clone().unwrap_or_default())),
            marks_write: Arc::default(),
            store,
        };
        // Clock ticks, for the routines' times: the first one after the hub has finished
        // starting runs (or records as missed) what came due while it was down or starting.
        let tick_sub = ctx.subscribe_observer(
            RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(totem_adapter_sdk::schemas::clock_tick()),
            )
            .with_retained(false),
            DeliveryClass::Latest { capacity: 16 },
        );
        let mut ticks = TickWatch { caught_up: kept_marks.is_none(), last: None };
        let mut active: BTreeMap<String, RunningFlow> = BTreeMap::new();
        for spec in &self.config.initial_flows {
            let running = Self::spawn_flow_task(
                ctx.clone(),
                Arc::clone(&self.stats),
                Arc::clone(&self.request_semaphore),
                Arc::clone(&self.config.clock),
                shared.clone(),
                spec.clone(),
                PrincipalId::root(),
                Provenance::from_origin(Origin::Human),
                None,
            );
            active.insert(spec.id.clone(), running);
        }
        // Runs the hub stopped while they ran, told once as each routine's last run.
        let cut_short = std::mem::take(&mut shared.marks.lock().cut_short);
        if !cut_short.is_empty() {
            for (id, at) in cut_short {
                if let Some(running) = active.get(&id) {
                    shared.record(
                        &ctx,
                        &running.spec,
                        RoutineRun {
                            outcome: RunOutcome::Failed,
                            summary: STOPPED_WHILE_RUNNING.to_owned(),
                            at,
                            due_at: None,
                        },
                    );
                }
            }
            shared.keep_marks().await;
        }

        let _ = self.ready_tx.send(true);

        let upsert_schema = flow_upsert_request_schema_name();
        let remove_schema = flow_remove_request_schema_name();
        let list_schema = flow_list_request_schema_name();
        let scene_capture_schema = scene_capture_request_schema_name();
        let scene_activate_schema = scene_activate_request_schema_name();
        let scene_list_schema = scene_list_request_schema_name();
        let scene_remove_schema = scene_remove_request_schema_name();
        let simulate_schema = flow_simulate_request_schema_name();
        let run_schema = flow_run_request_schema_name();
        let scene_rename_schema = scene_rename_request_schema_name();
        let toggle_schema = device_toggle_request_schema_name();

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
                Some(delivery) = tick_sub.recv() => {
                    if shared.started() {
                        Self::on_clock_tick(&ctx, &shared, &active, &mut ticks, &delivery.event).await;
                        self.stats.clock_ticks.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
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
                                    let authorized = self.authorize_upsert(&req, &parsed.spec, existing);
                                    // Written before it is installed and answered: "saved"
                                    // means a restart keeps it.
                                    let written = match authorized {
                                        Ok(()) => write_through(
                                            self.config.store.as_ref(),
                                            StoreWrite::SaveFlow(Box::new(parsed.spec.clone())),
                                        )
                                        .await,
                                        Err(msg) => Err(msg),
                                    };
                                    match written {
                                        Ok(()) => {
                                            let id = parsed.spec.id.clone();
                                            let (replaced, carried) = if let Some(prev) = active.remove(&id) {
                                                let why = if only_renamed(&prev.spec, &parsed.spec) {
                                                    StopReason::Renamed
                                                } else {
                                                    StopReason::Changed
                                                };
                                                (true, Self::stop_running_flow(prev, why).await.carried)
                                            } else {
                                                (false, None)
                                            };
                                            let running = Self::spawn_flow_task(
                                                ctx.clone(),
                                                Arc::clone(&self.stats),
                                                Arc::clone(&self.request_semaphore),
                                                Arc::clone(&self.config.clock),
                                                shared.clone(),
                                                parsed.spec,
                                                req.emitter.clone(),
                                                req.provenance,
                                                carried,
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
                                let authorized = self.authorize_remove(&req, existing);
                                let written = match authorized {
                                    Ok(()) => write_through(
                                        self.config.store.as_ref(),
                                        StoreWrite::RemoveFlow(parsed.id.clone()),
                                    )
                                    .await,
                                    Err(msg) => Err(msg),
                                };
                                match written {
                                    Ok(()) => {
                                        let (removed, cut_short) = match active.remove(&parsed.id) {
                                            Some(prev) => (true, Self::stop_running_flow(prev, StopReason::Removed).await.cut_short),
                                            None => (false, false),
                                        };
                                        FlowRemoveResponse {
                                            ok: true,
                                            id: parsed.id,
                                            removed,
                                            active_flows: active.len(),
                                            cut_short,
                                            error: None,
                                        }
                                    }
                                    Err(msg) => FlowRemoveResponse {
                                        ok: false,
                                        id: parsed.id,
                                        removed: false,
                                        active_flows: active.len(),
                                        cut_short: false,
                                        error: Some(msg),
                                    },
                                }
                            }
                            Err(err) => FlowRemoveResponse {
                                ok: false,
                                id: String::new(),
                                removed: false,
                                active_flows: active.len(),
                                cut_short: false,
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
                                let runs = shared
                                    .runs
                                    .lock()
                                    .iter()
                                    .filter(|(id, _)| active.contains_key(*id))
                                    .map(|(id, run)| (id.clone(), run.clone()))
                                    .collect();
                                FlowListResponse {
                                    ok: true,
                                    flows,
                                    runs,
                                    error: None,
                                }
                            }
                            Err(msg) => FlowListResponse {
                                ok: false,
                                flows: Vec::new(),
                                runs: BTreeMap::new(),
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
                    } else if req.schema == scene_list_schema {
                        let response_payload = match self.authorize_management(&req, "list scenes") {
                            Ok(()) => {
                                let scenes: Vec<SceneSpec> = self
                                    .scene_store
                                    .lock()
                                    .list()
                                    .into_iter()
                                    .filter(|scene| self.scene_visible_to(&req, scene))
                                    .collect();
                                let gone = scenes_gone(&ctx, &scenes);
                                SceneListResponse {
                                    ok: true,
                                    scenes,
                                    gone,
                                    error: None,
                                }
                            }
                            Err(msg) => SceneListResponse {
                                ok: false,
                                scenes: Vec::new(),
                                gone: BTreeMap::new(),
                                error: Some(msg),
                            },
                        };
                        let resp_ev = Event::response_to(
                            &req,
                            scene_list_response_schema_name(),
                            serde_json::to_value(&response_payload).unwrap_or_default(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp_ev);
                    } else if req.schema == scene_capture_schema {
                        let response_payload = match self.authorize_management(&req, "capture scenes")
                        {
                            Ok(()) => match serde_json::from_value::<SceneCaptureRequest>(
                                req.payload.clone(),
                            ) {
                                Ok(parsed) => {
                                    let before = self.scene_store.lock().get(&parsed.id).cloned();
                                    let response = self.handle_scene_capture(&ctx, &req, parsed);
                                    self.write_scene_change(response, before).await
                                }
                                Err(err) => SceneCaptureResponse {
                                    ok: false,
                                    id: String::new(),
                                    entries: 0,
                                    scenes: self.scene_store.lock().len(),
                                    truncated: false,
                                    error: Some(format!(
                                        "invalid scene.capture.request@1 payload: {err}"
                                    )),
                                    scene: None,
                                    ..SceneCaptureResponse::default()
                                },
                            },
                            Err(msg) => SceneCaptureResponse {
                                ok: false,
                                id: String::new(),
                                entries: 0,
                                scenes: self.scene_store.lock().len(),
                                truncated: false,
                                error: Some(msg),
                                scene: None,
                                ..SceneCaptureResponse::default()
                            },
                        };
                        let resp_ev = Event::response_to(
                            &req,
                            scene_capture_response_schema_name(),
                            serde_json::to_value(&response_payload).unwrap_or_default(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp_ev);
                    } else if req.schema == scene_activate_schema {
                        let prepared = match serde_json::from_value::<SceneActivateRequest>(
                            req.payload.clone(),
                        ) {
                            Ok(parsed) => match self.authorize_management(&req, "activate scenes") {
                                Ok(()) => self.prepare_scene_activation(&req, &parsed),
                                Err(msg) => Err(Box::new(SceneActivateResponse {
                                    ok: false,
                                    id: parsed.id.clone(),
                                    requested: 0,
                                    confirmed: 0,
                                    rejected: 0,
                                    unresolved: 0,
                                    no_answer: 0,
                                    not_sent: 0,
                                    error: Some(msg),
                                    ..SceneActivateResponse::default()
                                })),
                            },
                            Err(err) => Err(Box::new(SceneActivateResponse {
                                ok: false,
                                id: String::new(),
                                requested: 0,
                                confirmed: 0,
                                rejected: 0,
                                unresolved: 0,
                                no_answer: 0,
                                not_sent: 0,
                                error: Some(format!(
                                    "invalid scene.activate.request@1 payload: {err}"
                                )),
                                ..SceneActivateResponse::default()
                            })),
                        };
                        match prepared {
                            Ok((scene, deadline_ms)) => {
                                // At most one activation per Scene at a time, and the
                                // activation itself runs in its own task so the management
                                // loop stays responsive and shutdown is still observed.
                                let reserved = self
                                    .scene_activating
                                    .lock()
                                    .insert(scene.id.clone());
                                if !reserved {
                                    let resp_ev = Event::response_to(
                                        &req,
                                        scene_activate_response_schema_name(),
                                        serde_json::to_value(SceneActivateResponse {
                                            ok: false,
                                            id: scene.id.clone(),
                                            requested: 0,
                                            confirmed: 0,
                                            rejected: 0,
                                            unresolved: 0,
                                            no_answer: 0,
                                            not_sent: 0,
                                            error: Some(
                                                "scene activation already in progress".to_string(),
                                            ),
                                            ..SceneActivateResponse::default()
                                        })
                                        .unwrap_or_default(),
                                        ctx.principal().clone(),
                                        Origin::Adapter,
                                    );
                                    let _ = ctx.emit(resp_ev);
                                } else {
                                    spawn_scene_activation(
                                        ctx.clone(),
                                        Arc::clone(&self.scene_semaphore),
                                        Arc::clone(&self.stats),
                                        Arc::clone(&self.scene_activating),
                                        req.clone(),
                                        scene,
                                        (deadline_ms, self.config.scene_activate_total_ms),
                                        shutdown.clone(),
                                    );
                                }
                            }
                            Err(response_payload) => {
                                let resp_ev = Event::response_to(
                                    &req,
                                    scene_activate_response_schema_name(),
                                    serde_json::to_value(&response_payload).unwrap_or_default(),
                                    ctx.principal().clone(),
                                    Origin::Adapter,
                                );
                                let _ = ctx.emit(resp_ev);
                            }
                        }
                    } else if req.schema == toggle_schema {
                        self.start_toggle(&ctx, req);
                    } else if req.schema == scene_remove_schema {
                        let response_payload = match serde_json::from_value::<SceneRemoveRequest>(
                            req.payload.clone(),
                        ) {
                            Ok(parsed) => match self.authorize_management(&req, "remove scenes") {
                                Ok(()) => {
                                    // Only the capturing principal, or an untainted root,
                                    // may delete a Scene.
                                    let owned = self
                                        .scene_store
                                        .lock()
                                        .get(&parsed.id)
                                        .and_then(|scene| scene.captured_by.clone());
                                    let permitted = match &owned {
                                        None => self.is_untainted_root(&req),
                                        Some(owner) => {
                                            owner == &req.emitter || self.is_untainted_root(&req)
                                        }
                                    };
                                    if !permitted {
                                        SceneRemoveResponse {
                                            ok: false,
                                            id: parsed.id.clone(),
                                            removed: false,
                                            scenes: self.scene_store.lock().len(),
                                            error: Some(format!(
                                                "unauthorized: principal '{}' cannot remove a scene captured by another principal",
                                                req.emitter
                                            )),
                                        }
                                    } else {
                                        let written = write_through(
                                            self.config.store.as_ref(),
                                            StoreWrite::RemoveScene(parsed.id.clone()),
                                        )
                                        .await;
                                        match written {
                                            Ok(()) => {
                                                let removed = self.scene_store.lock().remove(&parsed.id);
                                                SceneRemoveResponse {
                                                    ok: true,
                                                    id: parsed.id,
                                                    removed,
                                                    scenes: self.scene_store.lock().len(),
                                                    error: None,
                                                }
                                            }
                                            Err(msg) => SceneRemoveResponse {
                                                ok: false,
                                                id: parsed.id,
                                                removed: false,
                                                scenes: self.scene_store.lock().len(),
                                                error: Some(msg),
                                            },
                                        }
                                    }
                                }
                                Err(msg) => SceneRemoveResponse {
                                    ok: false,
                                    id: parsed.id,
                                    removed: false,
                                    scenes: self.scene_store.lock().len(),
                                    error: Some(msg),
                                },
                            },
                            Err(err) => SceneRemoveResponse {
                                ok: false,
                                id: String::new(),
                                removed: false,
                                scenes: self.scene_store.lock().len(),
                                error: Some(format!(
                                    "invalid scene.remove.request@1 payload: {err}"
                                )),
                            },
                        };
                        let resp_ev = Event::response_to(
                            &req,
                            scene_remove_response_schema_name(),
                            serde_json::to_value(&response_payload).unwrap_or_default(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp_ev);
                    } else if req.schema == run_schema {
                        match self.prepare_manual_run(&req, &active) {
                            Ok((run_tx, parsed)) => {
                                spawn_manual_run(ctx.clone(), req.clone(), parsed, run_tx);
                            }
                            Err(response_payload) => {
                                let resp_ev = Event::response_to(
                                    &req,
                                    flow_run_response_schema_name(),
                                    serde_json::to_value(&response_payload).unwrap_or_default(),
                                    ctx.principal().clone(),
                                    Origin::Adapter,
                                );
                                let _ = ctx.emit(resp_ev);
                            }
                        }
                    } else if req.schema == scene_rename_schema {
                        let before = req
                            .payload
                            .get("id")
                            .and_then(Value::as_str)
                            .and_then(|id| self.scene_store.lock().get(id).cloned());
                        let renamed = self.handle_scene_rename(&req);
                        let response_payload = self.write_scene_rename(renamed, before).await;
                        let resp_ev = Event::response_to(
                            &req,
                            scene_rename_response_schema_name(),
                            serde_json::to_value(&response_payload).unwrap_or_default(),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp_ev);
                    } else if req.schema == simulate_schema {
                        // Dry-run replay is PURE: it never emits, requests or subscribes.
                        // The only event produced is this request's own response, and the
                        // replay runs on the blocking pool behind a single permit so it can
                        // never stall the management loop or starve the async runtime.
                        let events_len = req
                            .payload
                            .get("events")
                            .and_then(Value::as_array)
                            .map(|events| events.len())
                            .unwrap_or(0);
                        let response_payload = if events_len > MAX_SIMULATION_EVENTS {
                            SimulationReport {
                                ok: false,
                                flow_id: String::new(),
                                actions: Vec::new(),
                                traces: Vec::new(),
                                suppressed: Vec::new(),
                                events_considered: 0,
                                triggers_matched: 0,
                                truncated: true,
                                error: Some(format!(
                                    "simulation input ({events_len} events) exceeds cap ({MAX_SIMULATION_EVENTS})"
                                )),
                            }
                        } else {
                            match self.authorize_management(&req, "simulate flows") {
                                Ok(()) => match serde_json::from_value::<SimulationRequest>(
                                    req.payload.clone(),
                                ) {
                                    Ok(parsed) => {
                                        match self.authorize_spec_targets(&req, &parsed.spec) {
                                            Ok(()) => match Arc::clone(&self.simulate_semaphore)
                                                .try_acquire_owned()
                                            {
                                                Ok(permit) => {
                                                    self.stats
                                                        .simulations_run
                                                        .fetch_add(1, Ordering::Relaxed);
                                                    spawn_simulation(
                                                        ctx.clone(),
                                                        req.clone(),
                                                        self.fill_simulation_world(parsed),
                                                        permit,
                                                        self.config.zone,
                                                    );
                                                    // The response is emitted by the task,
                                                    // but this delivery must still be acked
                                                    // or it is retained in the Reliable queue
                                                    // for the lifetime of the adapter.
                                                    if let Some(ack) = delivery.ack {
                                                        ack.ack();
                                                    }
                                                    continue;
                                                }
                                                Err(_) => SimulationReport {
                                                    ok: false,
                                                    flow_id: parsed.spec.id.clone(),
                                                    actions: Vec::new(),
                                                    traces: Vec::new(),
                                                    suppressed: Vec::new(),
                                                    events_considered: 0,
                                                    triggers_matched: 0,
                                                    truncated: false,
                                                    error: Some(
                                                        "a dry-run replay is already running"
                                                            .to_string(),
                                                    ),
                                                },
                                            },
                                            Err(msg) => SimulationReport {
                                                ok: false,
                                                flow_id: parsed.spec.id.clone(),
                                                actions: Vec::new(),
                                                traces: Vec::new(),
                                                suppressed: Vec::new(),
                                                events_considered: 0,
                                                triggers_matched: 0,
                                                truncated: false,
                                                error: Some(msg),
                                            },
                                        }
                                    }
                                    Err(err) => SimulationReport {
                                        ok: false,
                                        flow_id: String::new(),
                                        actions: Vec::new(),
                                        traces: Vec::new(),
                                        suppressed: Vec::new(),
                                        events_considered: 0,
                                        triggers_matched: 0,
                                        truncated: false,
                                        error: Some(format!(
                                            "invalid flow.simulate.request@1 payload: {err}"
                                        )),
                                    },
                                },
                                Err(msg) => SimulationReport {
                                    ok: false,
                                    flow_id: String::new(),
                                    actions: Vec::new(),
                                    traces: Vec::new(),
                                    suppressed: Vec::new(),
                                    events_considered: 0,
                                    triggers_matched: 0,
                                    truncated: false,
                                    error: Some(msg),
                                },
                            }
                        };
                        let resp_ev = Event::response_to(
                            &req,
                            flow_simulate_response_schema_name(),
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
            let _ = Self::stop_running_flow(running, StopReason::Shutdown).await;
        }
        let _ = self.ready_tx.send(false);

        Ok(())
    }
}

/// Runs one Scene activation off the management loop and emits its response.
#[allow(clippy::too_many_arguments)]
fn spawn_scene_activation(
    ctx: AdapterContext,
    semaphore: Arc<Semaphore>,
    stats: Arc<FlowEngineStats>,
    activating: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
    req: Event,
    scene: SceneSpec,
    (deadline_ms, total_ms): (u64, u64),
    mut shutdown: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        // RAII: the reservation is released even if this task panics or is aborted.
        struct ActivationGuard {
            set: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
            id: String,
        }
        impl Drop for ActivationGuard {
            fn drop(&mut self) {
                self.set.lock().remove(&self.id);
            }
        }
        let scene_id = scene.id.clone();
        let _reservation = ActivationGuard {
            set: Arc::clone(&activating),
            id: scene_id.clone(),
        };
        let session = ctx
            .mint_stream_token(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                60,
            )
            .ok()
            .and_then(|token| ctx.open_session(&token).ok());
        let resolve = |path: &Path| -> Option<ThingId> {
            session.as_ref().and_then(|s| s.resolve_path(path))
        };
        let plan = build_scene_activation_events(
            &scene,
            &req,
            ctx.principal(),
            &resolve,
            &[req.provenance],
            deadline_ms,
        );
        stats.scene_activations.fetch_add(1, Ordering::Relaxed);
        stats
            .scene_entries_unresolved
            .fetch_add(plan.unresolved as u64, Ordering::Relaxed);
        let requested = plan.events.len();
        let outcome = dispatch_scene_activation(
            &ctx,
            semaphore,
            Arc::clone(&stats),
            &req,
            plan.events,
            (&req.emitter, scene_display_name(&scene)),
            Duration::from_millis(total_ms),
            &mut shutdown,
        )
        .await;
        if !outcome.refused_reasons.is_empty() {
            // The home's activity says which device refused what, and why.
            let own = ctx.manifest().owned_prefix.clone();
            if let Some(thing) = session.as_ref().and_then(|s| s.resolve_path(&own)) {
                let fact = Event::fact(
                    thing,
                    own,
                    scene::scene_run_schema_name(),
                    scene::scene_run_payload(&scene_id, &scene_display_name(&scene), &outcome.refused_reasons),
                    ctx.principal().clone(),
                    Origin::Adapter,
                );
                if let Err(err) = ctx.emit(fact) {
                    tracing::debug!(scene = %scene_id, error = %err, "a scene's refusals could not be told");
                }
            }
        }
        let resp_ev = Event::response_to(
            &req,
            scene_activate_response_schema_name(),
            serde_json::to_value(SceneActivateResponse {
                ok: true,
                id: scene_id,
                requested,
                confirmed: outcome.confirmed,
                rejected: outcome.refused,
                unresolved: plan.unresolved,
                no_answer: outcome.no_answer,
                not_sent: outcome.not_sent,
                refused_paths: outcome.refused_paths,
                no_answer_paths: outcome.no_answer_paths,
                not_sent_paths: outcome.not_sent_paths,
                unresolved_paths: plan.unresolved_paths,
                waiting_approval: outcome.waiting_approval,
                waiting_approval_paths: outcome.waiting_approval_paths,
                refused: outcome.refused_reasons,
                error: None,
            })
            .unwrap_or_default(),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = ctx.emit(resp_ev);
    });
}

/// Hands a run by hand to the flow's task and emits the response once the task has
/// started the run (or said why it did not), off the management loop.
fn spawn_manual_run(
    ctx: AdapterContext,
    req: Event,
    parsed: FlowRunRequest,
    run_tx: mpsc::Sender<ManualRun>,
) {
    tokio::spawn(async move {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let run = ManualRun {
            request: req.clone(),
            check_conditions: parsed.check_conditions,
            reply: reply_tx,
            due: None,
        };
        let answer = match run_tx.try_send(run) {
            Ok(()) => {
                match tokio::time::timeout(Duration::from_millis(MANUAL_RUN_ANSWER_MS), reply_rx)
                    .await
                {
                    Ok(Ok(answer)) => Ok(answer),
                    Ok(Err(_)) => Err("the flow stopped before it could run".to_string()),
                    Err(_) => Err("the flow did not start in time".to_string()),
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                Ok(Err(FlowNotRun::AlreadyRunning))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err("the flow stopped before it could run".to_string())
            }
        };
        let response = match answer {
            Ok(Ok(())) => FlowRunResponse {
                ok: true,
                id: parsed.id,
                ran: true,
                not_run: None,
                error: None,
            },
            Ok(Err(not_run)) => FlowRunResponse {
                ok: true,
                id: parsed.id,
                ran: false,
                not_run: Some(not_run),
                error: None,
            },
            Err(message) => FlowRunResponse {
                ok: false,
                id: parsed.id,
                ran: false,
                not_run: None,
                error: Some(message),
            },
        };
        let resp_ev = Event::response_to(
            &req,
            flow_run_response_schema_name(),
            serde_json::to_value(&response).unwrap_or_default(),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = ctx.emit(resp_ev);
    });
}

/// Runs one dry-run replay on the blocking pool and emits its response.
fn spawn_simulation(
    ctx: AdapterContext,
    req: Event,
    parsed: SimulationRequest,
    permit: tokio::sync::OwnedSemaphorePermit,
    zone: HomeZone,
) {
    tokio::spawn(async move {
        let _permit = permit;
        let report = match tokio::task::spawn_blocking(move || simulate_request(&parsed, &zone)).await {
            Ok(report) => report,
            Err(err) => SimulationReport {
                ok: false,
                flow_id: String::new(),
                actions: Vec::new(),
                traces: Vec::new(),
                suppressed: Vec::new(),
                events_considered: 0,
                triggers_matched: 0,
                truncated: false,
                error: Some(format!("dry-run replay task failed: {err}")),
            },
        };
        let resp_ev = Event::response_to(
            &req,
            flow_simulate_response_schema_name(),
            serde_json::to_value(&report).unwrap_or_default(),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = ctx.emit(resp_ev);
    });
}

/// What happened to one setting of a scene.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettingState {
    /// Waiting for its turn; never sent.
    Waiting,
    /// Sent; no answer seen yet.
    Sent,
    Confirmed,
    Refused,
    /// Sent, but the answer did not come before the setting's deadline.
    NoAnswer,
}

/// How a scene's settings went, one count per outcome, and the devices (by path) behind
/// each outcome that did not go through.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SceneOutcome {
    confirmed: usize,
    refused: usize,
    no_answer: usize,
    not_sent: usize,
    refused_paths: Vec<String>,
    no_answer_paths: Vec<String>,
    not_sent_paths: Vec<String>,
    waiting_approval: usize,
    waiting_approval_paths: Vec<String>,
    /// Each refused setting, by device path, with why in words.
    refused_reasons: Vec<SceneRefused>,
}

/// Why a device refused a setting, in words, from its answer: the integration's own message
/// when it gave one, else what the hub knows. `None` when it was not refused.
fn refusal_reason(answer: &Result<Event, CoreError>) -> Option<String> {
    let words = |text: &str| {
        let text = text.trim().trim_end_matches('.');
        (!text.is_empty()).then(|| text.to_owned())
    };
    match answer {
        Ok(resp) => match &resp.kind {
            EventKind::Response { .. } => {
                Refusal::of(&resp.payload)?;
                resp.payload
                    .get("message")
                    .and_then(Value::as_str)
                    .and_then(words)
                    .or_else(|| Some("the device said it could not do it".to_owned()))
            }
            EventKind::Rejection { reason, .. } => Some(match reason {
                RejectionReason::NoRoute => "nothing in the hub answers for this device".to_owned(),
                // The hub's own reasoning stays in the hub: the one who activated the scene
                // may not make this change directly either.
                RejectionReason::Denied { .. } => {
                    "not allowed for the one who activated the scene".to_owned()
                }
                RejectionReason::Timeout => "the device did not answer in time".to_owned(),
                RejectionReason::LoopDetected { .. } => {
                    "it would set off the same change again and again".to_owned()
                }
                RejectionReason::RateLimited { retry_after_ms } => format!(
                    "too many changes at once; try again in {} s",
                    retry_after_ms.div_ceil(1000)
                ),
            }),
            EventKind::Fact | EventKind::Request { .. } => {
                Some("the device answered with something that is not an answer".to_owned())
            }
        },
        Err(err) => Some(format!("the hub could not send it: {err}")),
    }
}

/// For each of `scenes` that sets a device no longer in the hub, those devices' paths, once
/// each, in order.
fn scenes_gone(ctx: &AdapterContext, scenes: &[SceneSpec]) -> BTreeMap<String, Vec<String>> {
    let Some(session) = ctx
        .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 60)
        .ok()
        .and_then(|token| ctx.open_session(&token).ok())
    else {
        return BTreeMap::new();
    };
    let mut gone = BTreeMap::new();
    for scene in scenes {
        let mut paths: Vec<String> = Vec::new();
        for entry in &scene.entries {
            if session.resolve_path(&entry.target_path).is_none() {
                note_path(&mut paths, entry.target_path.as_str());
            }
        }
        if !paths.is_empty() {
            gone.insert(scene.id.clone(), paths);
        }
    }
    gone
}

/// A scene's name as people know it: the name it was saved with, else its id.
fn scene_display_name(scene: &SceneSpec) -> String {
    match scene.name.trim() {
        "" => scene.id.clone(),
        name => name.to_owned(),
    }
}

/// Adds `path` to `paths` once, keeping them sorted.
fn note_path(paths: &mut Vec<String>, path: &str) {
    if let Err(at) = paths.binary_search_by(|known| known.as_str().cmp(path)) {
        paths.insert(at, path.to_owned());
    }
}

/// Submits every Scene activation Request with bounded concurrency and says, setting by
/// setting, what happened. Each setting records its own outcome as it happens, so one that
/// was answered just before the scene's overall deadline is counted as answered, and one
/// that was sent but not answered is never counted as refused.
#[allow(clippy::too_many_arguments)]
async fn dispatch_scene_activation(
    ctx: &AdapterContext,
    semaphore: Arc<Semaphore>,
    stats: Arc<FlowEngineStats>,
    cause: &Event,
    events: Vec<Event>,
    (requester, scene_name): (&PrincipalId, String),
    total_deadline: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> SceneOutcome {
    let mut outcome = SceneOutcome::default();
    // A setting for a protected device that waits for a person is sent on its own: it is
    // never asked when it would change nothing, it gives the person time to answer, and the
    // scene answers now that it waits, instead of "no answer in time" for something that
    // could still happen once allowed.
    let mut events_now = Vec::with_capacity(events.len());
    for mut event in events {
        if !protected::would_ask(ctx, &event, requester) {
            events_now.push(event);
            continue;
        }
        if protected::already_done(ctx, &event) {
            outcome.confirmed += 1;
            continue;
        }
        if event.correlation_id().is_none() {
            continue;
        }
        protected::wait_for_a_person(&mut event);
        protected::announce(ctx, cause, &event, &protected::AskedBy::Scene(scene_name.clone()));
        outcome.waiting_approval += 1;
        note_path(&mut outcome.waiting_approval_paths, event.path.as_str());
        stats.requests_sent.fetch_add(1, Ordering::Relaxed);
        let ctx = ctx.clone();
        let stats = Arc::clone(&stats);
        tokio::spawn(async move {
            match ctx.request_for_caller(event).await {
                Ok(resp) if matches!(resp.kind, EventKind::Response { .. }) => {
                    stats.requests_confirmed.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }
    let events = events_now;
    let states = Arc::new(parking_lot::Mutex::new(vec![SettingState::Waiting; events.len()]));
    // Why each refused setting was refused, in words, beside its state.
    let reasons: Arc<parking_lot::Mutex<Vec<Option<String>>>> =
        Arc::new(parking_lot::Mutex::new(vec![None; events.len()]));
    let paths: Vec<String> = events.iter().map(|event| event.path.as_str().to_owned()).collect();
    let mut set = JoinSet::new();
    for (index, event) in events.into_iter().enumerate() {
        let ctx = ctx.clone();
        let semaphore = Arc::clone(&semaphore);
        let stats = Arc::clone(&stats);
        let states = Arc::clone(&states);
        let reasons = Arc::clone(&reasons);
        set.spawn(async move {
            let Ok(permit) = semaphore.acquire_owned().await else {
                states.lock()[index] = SettingState::Refused;
                reasons.lock()[index] = Some("the hub is stopping".to_owned());
                return;
            };
            let _permit = permit;
            states.lock()[index] = SettingState::Sent;
            stats.requests_sent.fetch_add(1, Ordering::Relaxed);
            // A scene is activated for the one who asked: each change is theirs.
            let answer = ctx.request_for_caller(event).await;
            if let Some(reason) = refusal_reason(&answer) {
                reasons.lock()[index] = Some(reason);
            }
            let outcome = match answer {
                Ok(resp) => match resp.kind {
                    // An answer that says the device did not do it is no confirmation: its
                    // integration could not reach it, or it would not take the setting.
                    EventKind::Response { .. } => match Refusal::of(&resp.payload) {
                        None => {
                            stats.requests_confirmed.fetch_add(1, Ordering::Relaxed);
                            SettingState::Confirmed
                        }
                        Some(Refusal::Unreachable) => {
                            stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                            SettingState::NoAnswer
                        }
                        Some(_) => {
                            stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                            SettingState::Refused
                        }
                    },
                    EventKind::Rejection {
                        reason: RejectionReason::LoopDetected { .. },
                        ..
                    } => {
                        stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                        SettingState::Refused
                    }
                    // The device may have applied it: only its answer is missing.
                    EventKind::Rejection {
                        reason: RejectionReason::Timeout,
                        ..
                    } => {
                        stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                        SettingState::NoAnswer
                    }
                    EventKind::Rejection { .. } => {
                        stats.requests_rejected.fetch_add(1, Ordering::Relaxed);
                        SettingState::Refused
                    }
                    EventKind::Fact | EventKind::Request { .. } => SettingState::Refused,
                },
                Err(CoreError::LoopDetected(_)) => {
                    stats.loop_terminations.fetch_add(1, Ordering::Relaxed);
                    SettingState::Refused
                }
                Err(err) => {
                    stats.emit_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %err, "scene activation request failed");
                    SettingState::Refused
                }
            };
            states.lock()[index] = outcome;
        });
    }

    // The whole activation is bounded by one overall deadline and by adapter shutdown,
    // so a Scene whose targets never answer can never stall the adapter.
    let drain = async {
        while let Some(joined) = set.join_next().await {
            if let Err(err) = joined {
                tracing::warn!(error = %err, "scene activation task failed");
            }
        }
    };
    tokio::select! {
        _ = drain => {}
        _ = tokio::time::sleep(total_deadline) => {
            tracing::warn!("scene activation exceeded its overall deadline; settings still unanswered are reported as such");
            set.abort_all();
        }
        changed = shutdown.changed() => {
            if changed.is_err() || *shutdown.borrow() {
                tracing::warn!("A scene stopped part way because the hub is shutting down");
                set.abort_all();
            }
        }
    }
    let reasons = reasons.lock().clone();
    for ((state, path), reason) in states.lock().iter().zip(&paths).zip(reasons) {
        match state {
            SettingState::Confirmed => outcome.confirmed += 1,
            SettingState::Refused => {
                outcome.refused += 1;
                note_path(&mut outcome.refused_paths, path);
                let reason = reason.unwrap_or_else(|| "the device did not say why".to_owned());
                outcome.refused_reasons.push(SceneRefused { path: path.clone(), reason });
            }
            SettingState::NoAnswer | SettingState::Sent => {
                outcome.no_answer += 1;
                note_path(&mut outcome.no_answer_paths, path);
            }
            SettingState::Waiting => {
                outcome.not_sent += 1;
                note_path(&mut outcome.not_sent_paths, path);
            }
        }
    }
    outcome
}
