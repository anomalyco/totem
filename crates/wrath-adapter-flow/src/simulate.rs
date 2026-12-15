//! Dry-run / time-travel replay simulator for declarative Flows.
//!
//! [`simulate`] replays any [`FlowSpec`] purely against a supplied sequence of historical
//! [`Event`]s and returns the exact actions the Flow *would* have triggered, together with
//! condition traces, suppression reasons and simulated timestamps.
//!
//! Purity guarantees (the whole point of this module):
//!
//! - No `EventBus`, no `AdapterContext`, no Tokio runtime, no `async`, no wall clock, no I/O
//!   and no randomness that reaches the report. [`simulate`] is a plain synchronous function
//!   and is deterministic: identical input yields an identical [`SimulationReport`].
//! - It never emits, requests, subscribes or registers anything; it only reads the spec and
//!   the supplied events.
//!
//! The virtual timeline is anchored on the first (earliest) input event's timestamp. Every
//! reported `at_ms` is the simulated elapsed milliseconds since that anchor; `at_timestamp`
//! is the anchor plus `at_ms` rendered as RFC 3339, so a report can be read against the
//! historical log it replayed.
//!
//! Predictions use the same templates, scene entries and causality as live execution.
//! No event is minted, so replay never reads a clock or consumes a random identifier.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::wrath_core::{
    Event, Origin, Path, Provenance, SafetyClass, Schema, SchemaName,
};

use crate::eval::{
    apply_transform_at_elapsed, evaluate_predicate, evaluate_predicate_on_payload, render_template,
    FlowRuntimeState, TransformOutcome, MAX_STATE_KEYS,
};
use crate::script::{
    ExecutionMode, ScriptStep, MAX_SCRIPT_DEPTH, MAX_SCRIPT_RETRY_ATTEMPTS, MAX_SCRIPT_RUN_MS,
    MAX_SCRIPT_TOTAL_STEPS,
};
use crate::conditions::{evaluate_condition, ObservedStates, StateCondition};
use crate::zone::HomeZone;
use crate::scene::SceneSpec;
use crate::spec::{flow_has_script, FilterPredicate, FlowSpec, TransformSpec};

/// Schema name of the dry-run replay request.
pub const FLOW_SIMULATE_REQUEST_SCHEMA: &str = "flow.simulate.request@1";

/// Schema name of the dry-run replay response.
pub const FLOW_SIMULATE_RESPONSE_SCHEMA: &str = "flow.simulate.response@1";

/// Maximum number of input events replayed by a single simulation.
pub const MAX_SIMULATION_EVENTS: usize = 2_048;

/// Maximum number of predicted actions retained in a report.
pub const MAX_SIMULATED_ACTIONS: usize = 1_024;

/// Maximum number of condition traces retained in a report.
pub const MAX_SIMULATION_TRACES: usize = 2_048;

/// Maximum number of suppressed-trigger records retained in a report.
pub const MAX_SIMULATION_SUPPRESSED: usize = 1_024;

/// Maximum number of `unresolved_paths` entries honoured by a simulation.
const MAX_SIMULATION_UNRESOLVED_PATHS: usize = 256;

/// Maximum number of pending-flush passes per boundary (bounds re-deferral loops).
const MAX_FLUSH_PASSES: usize = 64;

/// Maximum number of nested "apply remaining pipeline steps" resolutions per trigger.
const MAX_RESOLVE_DEPTH: usize = 32;

/// Maximum number of execution-mode scheduling iterations per boundary.
const MAX_MODE_ITERATIONS: usize = 4_096;

/// Maximum number of characters kept in a predicate description.
const MAX_PREDICATE_DETAIL_CHARS: usize = 160;

/// Maximum number of nested predicates rendered inside an `any`/`all` description.
const MAX_DESCRIBED_NESTED: usize = 8;

/// Maximum nesting depth walked while describing a predicate.
const MAX_DESCRIBE_DEPTH: usize = 16;

/// Parsed schema name of [`FLOW_SIMULATE_REQUEST_SCHEMA`].
pub fn flow_simulate_request_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_SIMULATE_REQUEST_SCHEMA).expect("static schema valid")
}

/// Parsed schema name of [`FLOW_SIMULATE_RESPONSE_SCHEMA`].
pub fn flow_simulate_response_schema_name() -> SchemaName {
    SchemaName::parse(FLOW_SIMULATE_RESPONSE_SCHEMA).expect("static schema valid")
}

/// Schema descriptors for the dry-run replay request and response.
pub fn simulation_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            flow_simulate_request_schema_name(),
            json!({
                "type": "object",
                "oneOf": [{"required":["spec"]},{"required":["routine"]}],
                "properties": {
                    "spec": { "type": "object" },
                    "routine": {"type":"string"},
                    "window": {"enum":["24h","7d"]},
                    "synthetic_events": {"type":"array"},
                    "events": { "type": "array" },
                    "options": { "type": "object" }
                }
            }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description(
            "Request to dry-run a declarative FlowSpec against a supplied sequence of historical events, \
             predicting the actions it would have triggered without touching the bus",
        ),
        Schema::new(
            flow_simulate_response_schema_name(),
            json!({
                "type": "object",
                "required": [
                    "ok",
                    "flow_id",
                    "actions",
                    "traces",
                    "suppressed",
                    "events_considered",
                    "triggers_matched",
                    "truncated"
                ]
            }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description(
            "Dry-run replay report listing predicted actions, condition traces, suppressed triggers and \
             simulated timestamps for a FlowSpec replayed over historical events",
        ),
    ]
}

fn default_true() -> bool {
    true
}

/// Request payload for `flow.simulate.request@1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulationRequest {
    /// Flow definition to replay.
    pub spec: FlowSpec,
    /// Historical events to replay it against.
    #[serde(default)]
    pub events: Vec<Event>,
    /// Replay options.
    #[serde(default)]
    pub options: SimulationOptions,
    /// The home's state before the first event, for the flow's conditions. The events
    /// replayed update it as they go. When empty, the live engine fills in what it has
    /// observed for the things the conditions read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub initial_states: Vec<SimulatedState>,
    /// Scenes the flow activates, as they are now. When empty, the live engine fills in
    /// the stored Scenes the flow refers to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scenes: Vec<SceneSpec>,
}

/// One known state for a dry run: the latest payload `path` reported under `schema`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimulatedState {
    pub path: Path,
    pub schema: SchemaName,
    pub payload: Value,
}

/// What the replayed flow can read besides its events.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SimulationWorld {
    pub states: Vec<SimulatedState>,
    pub scenes: Vec<SceneSpec>,
}

/// Options controlling what a dry-run replay records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationOptions {
    /// Record one trace per evaluated filter predicate, script step decision and mode decision.
    #[serde(default = "default_true")]
    pub include_condition_traces: bool,
    /// Record every trigger that was dropped, with a machine-readable reason.
    #[serde(default = "default_true")]
    pub include_suppressed: bool,
    /// Flush pending deferred / held entries at the end of the input instead of leaving them open.
    #[serde(default = "default_true")]
    pub flush_pending_at_end: bool,
    /// Paths the simulator should treat as NOT mounted, so their predicted actions are flagged unresolved.
    #[serde(default)]
    pub unresolved_paths: Vec<String>,
}

impl Default for SimulationOptions {
    fn default() -> Self {
        Self {
            include_condition_traces: true,
            include_suppressed: true,
            flush_pending_at_end: true,
            unresolved_paths: Vec::new(),
        }
    }
}

/// One action a Flow would have triggered during a replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredictedAction {
    /// Where in the Flow this action came from, e.g. `emit_actions[0]` or `script[2]:emit_request`.
    pub step: String,
    /// `"fact"` or `"request"`.
    pub kind: String,
    /// Target path the action would be dispatched to.
    pub target_path: String,
    /// Schema of the predicted event.
    pub schema: String,
    /// Predicted payload.
    pub payload: Value,
    /// Request deadline in milliseconds, for `"request"` actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    /// Identifier of the input event that triggered this action.
    pub trigger_event_id: String,
    /// Immediate causal parent of the predicted event.
    pub caused_by: Option<String>,
    /// Trace identifier inherited from the trigger.
    pub trace_id: String,
    /// Remaining hop budget on the predicted event (the bus decrements once more on dispatch).
    pub hop_count: u8,
    /// Monotonically accumulated provenance of the predicted event.
    pub provenance: Provenance,
    /// Simulated elapsed milliseconds since the first input event.
    pub at_ms: u64,
    /// The first input event's time plus `at_ms`, as RFC 3339, when computable.
    pub at_timestamp: Option<String>,
    /// `true` when the target path was declared unmounted in [`SimulationOptions::unresolved_paths`].
    pub unresolved: bool,
}

/// One recorded decision taken during a replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionTrace {
    /// Simulated elapsed milliseconds when the decision was taken.
    pub at_ms: u64,
    /// Trigger the decision belongs to (empty for mode decisions without a single trigger).
    pub trigger_event_id: String,
    /// Stage that produced the decision, e.g. `filter`, `script:condition`, `mode`.
    pub stage: String,
    /// Short human-readable description.
    pub detail: String,
    /// Outcome of the decision.
    pub outcome: bool,
}

/// One trigger the Flow dropped, with the reason it was dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressedTrigger {
    /// Simulated elapsed milliseconds when the trigger arrived.
    pub at_ms: u64,
    /// Identifier of the dropped input event.
    pub event_id: String,
    /// Machine-readable reason.
    pub reason: String,
}

/// Result of a dry-run replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimulationReport {
    /// `false` only when the request itself could not be validated.
    pub ok: bool,
    /// Identifier of the replayed Flow.
    pub flow_id: String,
    /// Predicted actions in simulated order.
    pub actions: Vec<PredictedAction>,
    /// Recorded decisions.
    pub traces: Vec<ConditionTrace>,
    /// Dropped triggers.
    pub suppressed: Vec<SuppressedTrigger>,
    /// Number of input events actually replayed.
    pub events_considered: usize,
    /// Number of events that matched the trigger route and every filter predicate.
    pub triggers_matched: usize,
    /// `true` when any cap dropped something.
    pub truncated: bool,
    /// Validation failure message, when `ok` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Pure replay. Never touches the bus.
///
/// Input is capped at [`MAX_SIMULATION_EVENTS`], sorted by timestamp (stable), and replayed
/// against a single [`FlowRuntimeState`] shared by the whole replay so debounce, hold and
/// coalesce windows behave exactly as they would live.
pub fn simulate(spec: &FlowSpec, events: &[Event], options: &SimulationOptions, zone: &HomeZone) -> SimulationReport {
    simulate_in_world(spec, events, options, &SimulationWorld::default(), zone)
}

/// [`simulate`] with the home's state and Scenes, so conditions and Scene steps are
/// replayed too.
pub fn simulate_in_world(
    spec: &FlowSpec,
    events: &[Event],
    options: &SimulationOptions,
    world: &SimulationWorld,
    zone: &HomeZone,
) -> SimulationReport {
    let mut truncated = false;
    let capped: &[Event] = if events.len() > MAX_SIMULATION_EVENTS {
        truncated = true;
        &events[..MAX_SIMULATION_EVENTS]
    } else {
        events
    };

    let mut sorted: Vec<Event> = capped.to_vec();
    sorted.sort_by_key(|event| event.timestamp);

    let Some(first) = sorted.first() else {
        return SimulationReport {
            ok: true,
            flow_id: spec.id.clone(),
            actions: Vec::new(),
            traces: Vec::new(),
            suppressed: Vec::new(),
            events_considered: 0,
            triggers_matched: 0,
            truncated,
            error: None,
        };
    };

    let anchor = first.timestamp;
    let elapsed: Vec<u64> = sorted
        .iter()
        .map(|event| elapsed_ms(event.timestamp, anchor))
        .collect();

    let mut sim = Sim::new(spec, &sorted, &elapsed, options, truncated, zone);
    sim.anchor = anchor;
    for state in &world.states {
        sim.world.set(&state.path, &state.schema, state.payload.clone());
    }
    sim.scenes = world.scenes.clone();
    sim.replay();
    sim.into_report()
}

/// Validates the spec, caps the input, then delegates to [`simulate`].
///
/// On an invalid spec returns `ok = false` with the validation message in `error` and no actions.
pub fn simulate_request(req: &SimulationRequest, zone: &HomeZone) -> SimulationReport {
    if let Err(message) = req.spec.validate() {
        return SimulationReport {
            ok: false,
            flow_id: req.spec.id.clone(),
            actions: Vec::new(),
            traces: Vec::new(),
            suppressed: Vec::new(),
            events_considered: 0,
            triggers_matched: 0,
            truncated: false,
            error: Some(message),
        };
    }
    let world = SimulationWorld {
        states: req.initial_states.clone(),
        scenes: req.scenes.clone(),
    };
    simulate_in_world(&req.spec, &req.events, &req.options, &world, zone)
}

fn elapsed_ms(later: DateTime<Utc>, earlier: DateTime<Utc>) -> u64 {
    let millis = later.signed_duration_since(earlier).num_milliseconds();
    if millis <= 0 {
        0
    } else {
        u64::try_from(millis).unwrap_or(u64::MAX)
    }
}

fn timestamp_at(base: DateTime<Utc>, at_ms: u64) -> Option<String> {
    let millis = i64::try_from(at_ms).ok()?;
    let delta = TimeDelta::try_milliseconds(millis)?;
    base.checked_add_signed(delta).map(|dt| dt.to_rfc3339())
}

fn path_is_unresolved(unresolved: &[String], path: &Path) -> bool {
    unresolved.iter().any(|candidate| candidate == path.as_str())
}

fn truncate_detail(raw: String) -> String {
    if raw.chars().count() <= MAX_PREDICATE_DETAIL_CHARS {
        return raw;
    }
    let mut out: String = raw.chars().take(MAX_PREDICATE_DETAIL_CHARS).collect();
    out.push('…');
    out
}

fn describe_predicate(pred: &FilterPredicate, depth: usize) -> String {
    if depth > MAX_DESCRIBE_DEPTH {
        return "…".to_string();
    }
    let raw = match pred {
        FilterPredicate::FieldEquals { pointer, value } => {
            format!("field_equals {pointer} == {value}")
        }
        FilterPredicate::FieldNotEquals { pointer, value } => {
            format!("field_not_equals {pointer} != {value}")
        }
        FilterPredicate::FieldExists { pointer } => format!("field_exists {pointer}"),
        FilterPredicate::GreaterThan { pointer, threshold } => {
            format!("greater_than {pointer} > {threshold}")
        }
        FilterPredicate::GreaterOrEqual { pointer, threshold } => {
            format!("greater_or_equal {pointer} >= {threshold}")
        }
        FilterPredicate::LessThan { pointer, threshold } => {
            format!("less_than {pointer} < {threshold}")
        }
        FilterPredicate::LessOrEqual { pointer, threshold } => {
            format!("less_or_equal {pointer} <= {threshold}")
        }
        FilterPredicate::Contains { pointer, substring } => {
            format!("contains {pointer} ~ {substring:?}")
        }
        FilterPredicate::OriginIs { origin } => format!("origin_is {origin:?}"),
        FilterPredicate::EventKindIs { kind } => format!("event_kind_is {kind:?}"),
        FilterPredicate::TimeOfDay {
            hour,
            minute,
            end_hour,
            end_minute,
            ..
        } => format!("time_of_day {hour:02}:{minute:02} until {end_hour:?}:{end_minute:?}"),
        FilterPredicate::DayOfWeek { days, .. } => {
            let names: Vec<String> = days
                .iter()
                .map(|day| format!("{day:?}").to_lowercase())
                .collect();
            format!("day_of_week {}", names.join(","))
        }
        FilterPredicate::TimestampAhead {
            pointer,
            from_ms,
            to_ms,
            ..
        } => format!("timestamp_ahead {pointer} in {from_ms}..{to_ms}ms"),
        FilterPredicate::Not { predicate } => {
            format!("not({})", describe_predicate(predicate, depth + 1))
        }
        FilterPredicate::Any { predicates } => {
            format!(
                "any({})",
                describe_nested(predicates, depth.saturating_add(1))
            )
        }
        FilterPredicate::All { predicates } => {
            format!(
                "all({})",
                describe_nested(predicates, depth.saturating_add(1))
            )
        }
    };
    truncate_detail(raw)
}

fn describe_nested(predicates: &[FilterPredicate], depth: usize) -> String {
    let shown = predicates
        .iter()
        .take(MAX_DESCRIBED_NESTED)
        .map(|pred| describe_predicate(pred, depth))
        .collect::<Vec<_>>();
    let mut joined = shown.join(", ");
    if predicates.len() > MAX_DESCRIBED_NESTED {
        joined.push_str(&format!(
            ", …(+{} more)",
            predicates.len().saturating_sub(MAX_DESCRIBED_NESTED)
        ));
    }
    joined
}

/// Completion bookkeeping for a flushed `Hold` timer.
#[derive(Debug, Clone)]
struct HoldCompletion {
    step_idx: usize,
    group_key: String,
    retrigger: bool,
}

/// Buffered entry awaiting its virtual deadline.
#[derive(Debug, Clone)]
struct PendingEntry {
    deadline_ms: u64,
    trigger: Event,
    trigger_idx: usize,
    payload: Value,
    provenance: Provenance,
    remaining_steps: Vec<TransformSpec>,
    hold: Option<HoldCompletion>,
}

/// A simulated Script run occupying the virtual timeline.
#[derive(Debug, Clone, Copy)]
struct RunSpan {
    id: u64,
    end_ms: u64,
}

/// A trigger parked by `ExecutionMode::Queued`.
#[derive(Debug, Clone, Copy)]
struct QueuedTrigger {
    index: usize,
}

/// Interpreter state for one Script run.
#[derive(Debug, Clone)]
struct ScriptEnv {
    start_ms: u64,
    now_ms: u64,
    payload: Value,
    provenance: Provenance,
}

/// Outcome of the execution-mode admission check for a trigger.
enum Admission {
    Start,
    Queue,
    Drop(&'static str),
}

struct Sim<'a> {
    spec: &'a FlowSpec,
    events: &'a [Event],
    elapsed: &'a [u64],
    options: &'a SimulationOptions,
    zone: &'a HomeZone,
    unresolved: Vec<String>,
    state: FlowRuntimeState,
    pending: BTreeMap<String, PendingEntry>,
    actions: Vec<PredictedAction>,
    action_runs: Vec<Option<u64>>,
    traces: Vec<ConditionTrace>,
    suppressed: Vec<SuppressedTrigger>,
    truncated: bool,
    halted: bool,
    events_considered: usize,
    triggers_matched: usize,
    runs: Vec<RunSpan>,
    queue: VecDeque<QueuedTrigger>,
    next_run_id: u64,
    has_script: bool,
    mode: ExecutionMode,
    step_budget_used: usize,
    /// Wall-clock time of the first replayed event (`at_ms` is measured from here).
    anchor: DateTime<Utc>,
    /// Latest states seen so far, for the flow's conditions.
    world: ObservedStates,
    /// Scenes the flow may activate.
    scenes: Vec<SceneSpec>,
}

impl<'a> Sim<'a> {
    fn new(
        spec: &'a FlowSpec,
        events: &'a [Event],
        elapsed: &'a [u64],
        options: &'a SimulationOptions,
        truncated: bool,
        zone: &'a HomeZone,
    ) -> Self {
        let (unresolved, truncated) = if options.unresolved_paths.len()
            > MAX_SIMULATION_UNRESOLVED_PATHS
        {
            (
                options.unresolved_paths[..MAX_SIMULATION_UNRESOLVED_PATHS].to_vec(),
                true,
            )
        } else {
            (options.unresolved_paths.clone(), truncated)
        };
        Self {
            spec,
            events,
            elapsed,
            options,
            zone,
            unresolved,
            state: FlowRuntimeState::new(),
            pending: BTreeMap::new(),
            actions: Vec::new(),
            action_runs: Vec::new(),
            traces: Vec::new(),
            suppressed: Vec::new(),
            truncated,
            halted: false,
            events_considered: 0,
            triggers_matched: 0,
            runs: Vec::new(),
            queue: VecDeque::new(),
            next_run_id: 0,
            has_script: flow_has_script(spec),
            mode: spec.trigger_route.execution_mode,
            step_budget_used: 0,
            anchor: DateTime::<Utc>::UNIX_EPOCH,
            world: ObservedStates::new(),
            scenes: Vec::new(),
        }
    }

    fn into_report(self) -> SimulationReport {
        if self.truncated {
            tracing::debug!(
                flow_id = %self.spec.id,
                actions = self.actions.len(),
                traces = self.traces.len(),
                suppressed = self.suppressed.len(),
                "dry-run replay truncated by a simulator cap"
            );
        }
        SimulationReport {
            ok: true,
            flow_id: self.spec.id.clone(),
            actions: self.actions,
            traces: self.traces,
            suppressed: self.suppressed,
            events_considered: self.events_considered,
            triggers_matched: self.triggers_matched,
            truncated: self.truncated,
            error: None,
        }
    }

    fn is_unresolved(&self, path: &Path) -> bool {
        path_is_unresolved(&self.unresolved, path)
    }

    fn push_action(&mut self, action: PredictedAction, run_id: Option<u64>) {
        if self.actions.len() >= MAX_SIMULATED_ACTIONS {
            self.truncated = true;
            return;
        }
        self.actions.push(action);
        self.action_runs.push(run_id);
    }

    fn push_trace(&mut self, trace: ConditionTrace) {
        if !self.options.include_condition_traces {
            return;
        }
        if self.traces.len() >= MAX_SIMULATION_TRACES {
            self.truncated = true;
            return;
        }
        self.traces.push(trace);
    }

    fn push_suppressed(&mut self, record: SuppressedTrigger) {
        if !self.options.include_suppressed {
            return;
        }
        if self.suppressed.len() >= MAX_SIMULATION_SUPPRESSED {
            self.truncated = true;
            return;
        }
        self.suppressed.push(record);
    }

    fn trace(
        &mut self,
        trigger: &Event,
        at_ms: u64,
        stage: &str,
        detail: String,
        outcome: bool,
    ) {
        self.push_trace(ConditionTrace {
            at_ms,
            trigger_event_id: trigger.id.to_string(),
            stage: stage.to_string(),
            detail: truncate_detail(detail),
            outcome,
        });
    }

    fn suppress(&mut self, event: &Event, at_ms: u64, reason: &str) {
        self.push_suppressed(SuppressedTrigger {
            at_ms,
            event_id: event.id.to_string(),
            reason: reason.to_string(),
        });
    }

    /// Checks the flow's conditions at `now_ms`, recording each one. Returns `true` (and
    /// records the suppression) when the group fails, exactly as the live engine skips.
    fn conditions_block(&mut self, trigger: &Event, now_ms: u64) -> bool {
        if self.spec.conditions.is_empty() {
            return false;
        }
        let now = i64::try_from(now_ms)
            .ok()
            .and_then(TimeDelta::try_milliseconds)
            .and_then(|delta| self.anchor.checked_add_signed(delta))
            .unwrap_or(self.anchor);
        let spec = self.spec;
        let checks = spec.conditions.iter().map(|condition| {
            let holds = evaluate_condition(condition, trigger, now, &self.world, self.zone);
            let detail = match condition {
                StateCondition::Time { predicate } => {
                    format!("time {}", describe_predicate(predicate, 0))
                }
                StateCondition::State{path,schema,predicate} if !holds => {
                    let observed=crate::StateLookup::latest(&self.world,path,schema);
                    let actual=match predicate {
                        FilterPredicate::FieldEquals{pointer,..} | FilterPredicate::FieldNotEquals{pointer,..}
                        | FilterPredicate::GreaterThan{pointer,..}|FilterPredicate::GreaterOrEqual{pointer,..}
                        | FilterPredicate::LessThan{pointer,..}|FilterPredicate::LessOrEqual{pointer,..} =>
                            observed.as_ref().and_then(|v|crate::resolve_field(v,pointer))
                                .map(|v|format!(", observed {v}")).unwrap_or_else(||", reading missing".into()),
                        _=>String::new(),
                    };
                    format!("{}: {}{actual}",condition.describe(),describe_predicate(predicate,0))
                }
                other => other.describe(),
            };
            self.trace(trigger, now_ms, "condition", detail, holds);
            holds
        });
        let blocked = spec.condition_mode.first_unmet(checks).is_some();
        if blocked {
            self.suppress(trigger, now_ms, "condition");
        }
        blocked
    }

    fn alloc_run_id(&mut self) -> u64 {
        let id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1);
        id
    }

    fn replay(&mut self) {
        for index in 0..self.events.len() {
            if self.halted {
                break;
            }
            let now_ms = self.elapsed[index];
            self.flush_due(now_ms, false);
            if self.halted {
                break;
            }
            self.advance_mode(now_ms);
            if self.halted {
                break;
            }
            self.events_considered = self.events_considered.saturating_add(1);
            let event = self.events[index].clone();
            self.world.observe(&event);
            self.process_trigger(index, &event, now_ms);
        }

        if self.halted {
            return;
        }

        let last_ms = self.elapsed.last().copied().unwrap_or(0);
        if self.options.flush_pending_at_end {
            self.flush_due(last_ms, true);
        }
        if !self.halted {
            self.drain_queue_at_end(last_ms);
        }
    }

    fn process_trigger(&mut self, index: usize, event: &Event, now_ms: u64) {
        if !self.spec.trigger_route.filter.matches(event) {
            self.suppress(event, now_ms, "route_mismatch");
            return;
        }

        if !self.spec.enabled {
            self.suppress(event, now_ms, "routine_paused");
            return;
        }
        let mut matches = true;
        for predicate in &self.spec.filter_predicates {
            let outcome = evaluate_predicate(predicate, event, self.zone);
            matches &= outcome;
            self.trace(
                event,
                now_ms,
                "filter",
                describe_predicate(predicate, 0),
                outcome,
            );
        }

        if !matches {
            self.suppress(event, now_ms, "filter");
            return;
        }

        self.triggers_matched = self.triggers_matched.saturating_add(1);

        let run_id = if self.has_script {
            let id = self.alloc_run_id();
            match self.admit(event, now_ms) {
                Admission::Start => Some(id),
                Admission::Queue => {
                    self.queue.push_back(QueuedTrigger { index });
                    return;
                }
                Admission::Drop(reason) => {
                    self.suppress(event, now_ms, reason);
                    return;
                }
            }
        } else {
            None
        };

        self.start_run(index, event, now_ms, run_id);
    }

    fn start_run(&mut self, index: usize, event: &Event, start_ms: u64, run_id: Option<u64>) {
        let first_action = self.actions.len();
        let outcome = apply_transform_at_elapsed(
            &self.spec.transform,
            &mut self.state,
            event,
            event.payload.clone(),
            event.provenance,
            Duration::from_millis(start_ms),
            self.zone,
        );
        self.handle_outcome(outcome, event, index, start_ms, run_id, 0);

        let end_ms = self.actions[first_action..]
            .iter()
            .map(|action| action.at_ms)
            .max()
            .unwrap_or(start_ms);
        if let Some(id) = run_id {
            self.runs.push(RunSpan { id, end_ms });
        }
    }

    fn start_queued(&mut self, queued: QueuedTrigger, start_ms: u64) {
        let index = queued.index;
        if index >= self.events.len() {
            return;
        }
        let event = self.events[index].clone();
        let run_id = self.alloc_run_id();
        self.start_run(index, &event, start_ms, Some(run_id));
    }

    fn handle_outcome(
        &mut self,
        outcome: TransformOutcome,
        trigger: &Event,
        trigger_idx: usize,
        now_ms: u64,
        run_id: Option<u64>,
        depth: usize,
    ) {
        let acts = matches!(
            outcome,
            TransformOutcome::Emit { .. } | TransformOutcome::Script { .. }
        );
        if acts && depth == 0 && self.conditions_block(trigger, now_ms) {
            return;
        }
        match outcome {
            TransformOutcome::Emit {
                payload,
                provenance,
            } => {
                self.predict_emit_actions(trigger, &payload, provenance, now_ms, run_id);
            }
            TransformOutcome::Suppressed => {
                self.suppress(trigger, now_ms, "transform_suppressed");
            }
            TransformOutcome::Deferred {
                key,
                delay_ms,
                payload,
                provenance,
                remaining_steps,
            } => {
                self.schedule_pending(
                    key,
                    now_ms.saturating_add(delay_ms),
                    trigger,
                    trigger_idx,
                    payload,
                    provenance,
                    remaining_steps,
                    None,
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
                self.schedule_pending(
                    key,
                    now_ms.saturating_add(delay_ms),
                    trigger,
                    trigger_idx,
                    payload,
                    provenance,
                    remaining_steps,
                    Some(HoldCompletion {
                        step_idx,
                        group_key,
                        retrigger,
                    }),
                );
            }
            TransformOutcome::HoldRefreshed {
                key,
                payload,
                provenance,
            } => {
                if let Some(existing) = self.pending.get_mut(&key) {
                    existing.provenance = provenance.merge_parent(&existing.provenance);
                    existing.payload = payload;
                    existing.trigger = trigger.clone();
                    existing.trigger_idx = trigger_idx;
                }
            }
            TransformOutcome::HoldCancelled { key } => {
                self.pending.remove(&key);
            }
            TransformOutcome::Script {
                steps,
                payload,
                provenance,
                remaining_steps,
            } => {
                if depth > MAX_RESOLVE_DEPTH {
                    self.truncated = true;
                    self.halted = true;
                    return;
                }
                self.step_budget_used = 0;
                let mut env = ScriptEnv {
                    start_ms: now_ms,
                    now_ms,
                    payload,
                    provenance,
                };
                self.run_steps(&steps, trigger, trigger_idx, &mut env, "script", 0, run_id);
                self.apply_remaining(
                    trigger,
                    trigger_idx,
                    env.payload,
                    env.provenance,
                    remaining_steps,
                    env.now_ms,
                    run_id,
                    depth.saturating_add(1),
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_remaining(
        &mut self,
        trigger: &Event,
        trigger_idx: usize,
        payload: Value,
        provenance: Provenance,
        remaining_steps: Vec<TransformSpec>,
        now_ms: u64,
        run_id: Option<u64>,
        depth: usize,
    ) {
        if remaining_steps.is_empty() {
            if depth == 0 && self.conditions_block(trigger, now_ms) {
                return;
            }
            self.predict_emit_actions(trigger, &payload, provenance, now_ms, run_id);
            return;
        }
        if depth > MAX_RESOLVE_DEPTH {
            self.truncated = true;
            self.halted = true;
            return;
        }
        let tail = TransformSpec::Pipeline {
            steps: remaining_steps,
        };
        let outcome = apply_transform_at_elapsed(
            &tail,
            &mut self.state,
            trigger,
            payload,
            provenance,
            Duration::from_millis(now_ms),
            self.zone,
        );
        self.handle_outcome(outcome, trigger, trigger_idx, now_ms, run_id, depth);
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_pending(
        &mut self,
        key: String,
        deadline_ms: u64,
        trigger: &Event,
        trigger_idx: usize,
        payload: Value,
        provenance: Provenance,
        remaining_steps: Vec<TransformSpec>,
        hold: Option<HoldCompletion>,
    ) {
        let merged = match self.pending.get(&key) {
            Some(previous) => provenance.merge_parent(&previous.provenance),
            None => provenance,
        };
        let entry = PendingEntry {
            deadline_ms,
            trigger: trigger.clone(),
            trigger_idx,
            payload,
            provenance: merged,
            remaining_steps,
            hold,
        };
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_STATE_KEYS {
            if let Some(oldest) = self
                .pending
                .iter()
                .min_by(|left, right| {
                    left.1
                        .deadline_ms
                        .cmp(&right.1.deadline_ms)
                        .then_with(|| left.0.cmp(right.0))
                })
                .map(|(oldest_key, _)| oldest_key.clone())
            {
                self.pending.remove(&oldest);
            }
        }
        self.pending.insert(key, entry);
    }

    fn flush_due(&mut self, now_ms: u64, at_end: bool) {
        let mut passes = 0usize;
        loop {
            if passes >= MAX_FLUSH_PASSES {
                self.truncated = true;
                break;
            }
            passes = passes.saturating_add(1);
            let mut due: Vec<(u64, String)> = self
                .pending
                .iter()
                .filter(|(_, entry)| at_end || entry.deadline_ms <= now_ms)
                .map(|(key, entry)| (entry.deadline_ms, key.clone()))
                .collect();
            if due.is_empty() {
                break;
            }
            due.sort();
            let mut progressed = false;
            for (_, key) in due {
                if self.halted {
                    return;
                }
                if let Some(entry) = self.pending.remove(&key) {
                    progressed = true;
                    // A hold expires at its deadline, even between reports or after
                    // the final event. Evaluate time conditions at that instant.
                    let at = if entry.hold.is_some() { entry.deadline_ms } else { now_ms };
                    self.resolve_pending(&key, entry, at, at_end);
                }
            }
            if !progressed {
                break;
            }
        }
    }

    fn resolve_pending(
        &mut self,
        key: &str,
        entry: PendingEntry,
        now_ms: u64,
        at_end: bool,
    ) {
        if let Some(hold) = &entry.hold {
            if hold.retrigger {
                self.state.reset_hold_idle(hold.step_idx, &hold.group_key);
            } else {
                self.state.mark_hold_fired(hold.step_idx, &hold.group_key);
            }
        }

        let detail = if at_end {
            format!("{key} flushed at end of input")
        } else {
            format!("{key} flushed at {now_ms}ms")
        };
        self.trace(&entry.trigger, now_ms, "pending_flush", detail, true);

        let PendingEntry {
            trigger,
            trigger_idx,
            payload,
            provenance,
            remaining_steps,
            ..
        } = entry;
        self.apply_remaining(
            &trigger,
            trigger_idx,
            payload,
            provenance,
            remaining_steps,
            now_ms,
            None,
            0,
        );
    }

    fn predict_emit_actions(
        &mut self,
        trigger: &Event,
        payload: &Value,
        provenance: Provenance,
        at_ms: u64,
        run_id: Option<u64>,
    ) {
        for (index, action) in self.spec.emit_actions.iter().enumerate() {
            let (target, schema, deadline, template, _) = action.fields();
            let rendered =
                template.map_or_else(|| payload.clone(), |t| render_template(t, trigger, payload));
            self.predict(
                trigger,
                target,
                schema,
                deadline,
                rendered,
                provenance,
                format!("emit_actions[{index}]"),
                at_ms,
                run_id,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn predict(
        &mut self,
        trigger: &Event,
        path: &Path,
        schema: &SchemaName,
        deadline_ms: Option<u64>,
        payload: Value,
        provenance: Provenance,
        step: String,
        at_ms: u64,
        run_id: Option<u64>,
    ) {
        let cause = wrath_adapter_sdk::wrath_core::Causality::caused_by_event(trigger);
        self.push_action(
            PredictedAction {
                step,
                kind: if deadline_ms.is_some() {
                    "request"
                } else {
                    "fact"
                }
                .into(),
                target_path: path.to_string(),
                schema: schema.to_string(),
                payload,
                deadline_ms,
                trigger_event_id: trigger.id.to_string(),
                caused_by: cause.caused_by.map(|id| id.to_string()),
                trace_id: cause.trace_id.to_string(),
                hop_count: cause.hop_count,
                provenance: Provenance::derive(&trigger.provenance, Origin::Adapter)
                    .merge_parent(&provenance),
                at_ms,
                at_timestamp: timestamp_at(self.anchor, at_ms),
                unresolved: self.is_unresolved(path),
            },
            run_id,
        );
    }

    // ---------------------------------------------------------------------
    // Script interpreter (synchronous, over the same virtual timeline)
    // ---------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn run_steps(
        &mut self,
        steps: &[ScriptStep],
        trigger: &Event,
        trigger_idx: usize,
        env: &mut ScriptEnv,
        prefix: &str,
        depth: usize,
        run_id: Option<u64>,
    ) {
        if self.halted {
            return;
        }
        if depth > MAX_SCRIPT_DEPTH {
            self.truncated = true;
            self.halted = true;
            return;
        }
        for (index, step) in steps.iter().enumerate() {
            if self.halted {
                return;
            }
            let path = format!("{prefix}[{index}]");
            self.run_step(step, trigger, trigger_idx, env, &path, depth, run_id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_step(
        &mut self,
        step: &ScriptStep,
        trigger: &Event,
        trigger_idx: usize,
        env: &mut ScriptEnv,
        path: &str,
        depth: usize,
        run_id: Option<u64>,
    ) {
        if self.halted {
            return;
        }
        if !self.consume_step_budget() {
            return;
        }
        if env.now_ms.saturating_sub(env.start_ms) > MAX_SCRIPT_RUN_MS {
            self.truncated = true;
            self.halted = true;
            return;
        }

        match step {
            ScriptStep::ActivateScene {
                scene_id,
                deadline_ms,
            } => {
                let Some(scene) = self.scenes.iter().find(|scene| &scene.id == scene_id).cloned()
                else {
                    self.trace(
                        trigger,
                        env.now_ms,
                        "script:activate_scene",
                        format!("unknown scene {scene_id}"),
                        false,
                    );
                    return;
                };
                self.trace(
                    trigger,
                    env.now_ms,
                    "script:activate_scene",
                    format!("scene {scene_id}"),
                    true,
                );
                // Every entry is shown, mounted or not; unmounted ones are flagged.
                for (index, entry) in scene.activation_entries().enumerate() {
                    let provenance = env
                        .provenance
                        .merge_parent(&entry.provenance)
                        .merge_parent(&scene.capture_provenance);
                    self.predict(
                        trigger,
                        &entry.target_path,
                        &entry.schema,
                        Some(crate::scene::activation_deadline(*deadline_ms)),
                        entry.payload.clone(),
                        provenance,
                        format!("{path}:activate_scene[{index}]"),
                        env.now_ms,
                        run_id,
                    );
                }
            }
            ScriptStep::EmitRequest {
                target_path,
                schema,
                deadline_ms,
                payload_override,
                ..
            } => {
                self.emit_script_action(
                    target_path,
                    schema,
                    Some(*deadline_ms),
                    payload_override.as_ref(),
                    trigger,
                    env,
                    format!("{path}:emit_request"),
                    run_id,
                );
            }
            ScriptStep::EmitFact {
                target_path,
                schema,
                payload_override,
                ..
            } => {
                self.emit_script_action(
                    target_path,
                    schema,
                    None,
                    payload_override.as_ref(),
                    trigger,
                    env,
                    format!("{path}:emit_fact"),
                    run_id,
                );
            }
            ScriptStep::Delay { ms } => {
                env.now_ms = env.now_ms.saturating_add(*ms);
                self.trace(
                    trigger,
                    env.now_ms,
                    "script:delay",
                    format!("advanced virtual clock by {ms}ms"),
                    true,
                );
            }
            ScriptStep::WaitForEvent { route, timeout_ms } => {
                let window_end = env.now_ms.saturating_add(*timeout_ms);
                let events: &'a [Event] = self.events;
                let elapsed: &'a [u64] = self.elapsed;
                let mut matched: Option<usize> = None;
                for (index, candidate) in events.iter().enumerate() {
                    if index <= trigger_idx {
                        continue;
                    }
                    let at_ms = elapsed[index];
                    if at_ms < env.now_ms {
                        continue;
                    }
                    if at_ms > window_end {
                        break;
                    }
                    if route.matches(candidate) {
                        matched = Some(index);
                        break;
                    }
                }
                match matched {
                    Some(index) => {
                        let at_ms = elapsed[index];
                        env.provenance = env.provenance.merge_parent(&events[index].provenance);
                        env.now_ms = env.now_ms.max(at_ms);
                        self.trace(
                            trigger,
                            env.now_ms,
                            "script:wait_for_event",
                            format!(
                                "matched event {} at {at_ms}ms; its provenance merged monotonically",
                                events[index].id
                            ),
                            true,
                        );
                    }
                    None => {
                        env.now_ms = window_end;
                        self.trace(
                            trigger,
                            env.now_ms,
                            "script:wait_for_event",
                            format!("no matching event within {timeout_ms}ms"),
                            false,
                        );
                    }
                }
            }
            ScriptStep::Condition {
                predicate,
                then_steps,
                else_steps,
            } => {
                let outcome = evaluate_predicate_on_payload(predicate, trigger, &env.payload, self.zone);
                self.trace(
                    trigger,
                    env.now_ms,
                    "script:condition",
                    describe_predicate(predicate, 0),
                    outcome,
                );
                let (branch, tag) = if outcome {
                    (then_steps, "then")
                } else {
                    (else_steps, "else")
                };
                let branch_path = format!("{path}.{tag}");
                self.run_steps(
                    branch,
                    trigger,
                    trigger_idx,
                    env,
                    &branch_path,
                    depth.saturating_add(1),
                    run_id,
                );
            }
            ScriptStep::Parallel { branches } => {
                let start_now = env.now_ms;
                let start_payload = env.payload.clone();
                let start_provenance = env.provenance;
                let mut merged = env.provenance;
                let mut end_now = start_now;
                for (index, branch) in branches.iter().enumerate() {
                    let mut branch_env = ScriptEnv {
                        start_ms: env.start_ms,
                        now_ms: start_now,
                        payload: start_payload.clone(),
                        provenance: start_provenance,
                    };
                    let branch_path = format!("{path}.branch[{index}]");
                    self.run_steps(
                        branch,
                        trigger,
                        trigger_idx,
                        &mut branch_env,
                        &branch_path,
                        depth.saturating_add(1),
                        run_id,
                    );
                    merged = merged.merge_parent(&branch_env.provenance);
                    end_now = end_now.max(branch_env.now_ms);
                    if self.halted {
                        break;
                    }
                }
                env.provenance = merged;
                env.now_ms = end_now;
                env.payload = start_payload;
            }
            ScriptStep::Retry {
                max_attempts,
                backoff_ms,
                step: inner,
            } => {
                let attempts = (*max_attempts).clamp(1, MAX_SCRIPT_RETRY_ATTEMPTS);
                let fails = self.step_targets_unresolved(inner, 0);
                for attempt in 1..=attempts {
                    if self.halted {
                        return;
                    }
                    self.trace(
                        trigger,
                        env.now_ms,
                        "script:retry",
                        format!("attempt {attempt} of {attempts}"),
                        !fails,
                    );
                    let attempt_path = format!("{path}.attempt[{attempt}]");
                    self.run_step(
                        inner,
                        trigger,
                        trigger_idx,
                        env,
                        &attempt_path,
                        depth.saturating_add(1),
                        run_id,
                    );
                    if !fails {
                        break;
                    }
                    if attempt < attempts {
                        env.now_ms = env.now_ms.saturating_add(*backoff_ms);
                    }
                }
            }
        }
    }

    fn consume_step_budget(&mut self) -> bool {
        if self.step_budget_used >= MAX_SCRIPT_TOTAL_STEPS {
            self.truncated = true;
            self.halted = true;
            return false;
        }
        self.step_budget_used = self.step_budget_used.saturating_add(1);
        true
    }

    fn step_targets_unresolved(&self, step: &ScriptStep, depth: usize) -> bool {
        if depth > MAX_SCRIPT_DEPTH {
            return false;
        }
        match step {
            ScriptStep::EmitRequest { target_path, .. }
            | ScriptStep::EmitFact { target_path, .. } => self.is_unresolved(target_path),
            ScriptStep::Condition {
                then_steps,
                else_steps,
                ..
            } => then_steps
                .iter()
                .chain(else_steps.iter())
                .any(|inner| self.step_targets_unresolved(inner, depth.saturating_add(1))),
            ScriptStep::Parallel { branches } => branches
                .iter()
                .flatten()
                .any(|inner| self.step_targets_unresolved(inner, depth.saturating_add(1))),
            ScriptStep::Retry { step: inner, .. } => {
                self.step_targets_unresolved(inner, depth.saturating_add(1))
            }
            ScriptStep::ActivateScene { scene_id, .. } => self
                .scenes
                .iter()
                .find(|scene| &scene.id == scene_id)
                .is_some_and(|scene| {
                    scene
                        .entries
                        .iter()
                        .any(|entry| self.is_unresolved(&entry.target_path))
                }),
            ScriptStep::Delay { .. } | ScriptStep::WaitForEvent { .. } => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_script_action(
        &mut self,
        target_path: &Path,
        schema: &SchemaName,
        deadline_ms: Option<u64>,
        payload_override: Option<&Value>,
        trigger: &Event,
        env: &ScriptEnv,
        step: String,
        run_id: Option<u64>,
    ) {
        let payload = match payload_override {
            Some(template) => render_template(template, trigger, &env.payload),
            None => env.payload.clone(),
        };
        self.predict(
            trigger,
            target_path,
            schema,
            deadline_ms,
            payload,
            env.provenance,
            step,
            env.now_ms,
            run_id,
        );
    }

    // ---------------------------------------------------------------------
    // Execution-mode scheduling over the virtual timeline
    // ---------------------------------------------------------------------

    fn admit(&mut self, trigger: &Event, now_ms: u64) -> Admission {
        let active: Vec<RunSpan> = self
            .runs
            .iter()
            .copied()
            .filter(|run| run.end_ms > now_ms)
            .collect();

        match self.mode {
            ExecutionMode::Single => {
                if active.is_empty() {
                    Admission::Start
                } else {
                    Admission::Drop("mode_single_busy")
                }
            }
            ExecutionMode::Restart => {
                if !active.is_empty() {
                    let cancelled: Vec<u64> = active.iter().map(|run| run.id).collect();
                    self.runs.retain(|run| !cancelled.contains(&run.id));
                    for _ in &cancelled {
                        self.trace(
                            trigger,
                            now_ms,
                            "mode",
                            "restart cancelled in-flight run".to_string(),
                            false,
                        );
                    }
                    let mut kept_actions = Vec::with_capacity(self.actions.len());
                    let mut kept_runs = Vec::with_capacity(self.action_runs.len());
                    for (action, run_id) in self
                        .actions
                        .iter()
                        .cloned()
                        .zip(self.action_runs.iter().copied())
                    {
                        let dropped = run_id.is_some_and(|id| cancelled.contains(&id))
                            && action.at_ms > now_ms;
                        if dropped {
                            continue;
                        }
                        kept_actions.push(action);
                        kept_runs.push(run_id);
                    }
                    self.actions = kept_actions;
                    self.action_runs = kept_runs;
                }
                Admission::Start
            }
            ExecutionMode::Queued { .. } => {
                if active.is_empty() {
                    Admission::Start
                } else if self.queue.len() >= self.mode.queued_depth() {
                    Admission::Drop("mode_queue_full")
                } else {
                    Admission::Queue
                }
            }
            ExecutionMode::Parallel { .. } => {
                if active.len() < self.mode.parallel_limit() {
                    Admission::Start
                } else {
                    Admission::Drop("mode_parallel_cap")
                }
            }
        }
    }

    fn advance_mode(&mut self, now_ms: u64) {
        if !self.has_script {
            return;
        }
        let mut iterations = 0usize;
        while iterations < MAX_MODE_ITERATIONS {
            iterations = iterations.saturating_add(1);
            let next = self
                .runs
                .iter()
                .copied()
                .filter(|run| run.end_ms <= now_ms)
                .min_by_key(|run| (run.end_ms, run.id));
            let Some(ended) = next else {
                break;
            };
            self.runs.retain(|run| run.id != ended.id);
            let Some(queued) = self.queue.pop_front() else {
                continue;
            };
            self.start_queued(queued, ended.end_ms);
            if self.halted {
                return;
            }
        }
        if iterations >= MAX_MODE_ITERATIONS {
            self.truncated = true;
        }
    }

    /// Completes the predicted timeline once the input ends: queued triggers still start
    /// when their predecessor run ends, even if that happens after the last input event.
    fn drain_queue_at_end(&mut self, fallback_ms: u64) {
        if !self.has_script || self.queue.is_empty() {
            return;
        }
        let mut iterations = 0usize;
        while !self.queue.is_empty() {
            iterations = iterations.saturating_add(1);
            if iterations > MAX_MODE_ITERATIONS {
                self.truncated = true;
                break;
            }
            let start_ms = self
                .runs
                .iter()
                .map(|run| run.end_ms)
                .min()
                .unwrap_or(fallback_ms);
            self.runs.retain(|run| run.end_ms > start_ms);
            let Some(queued) = self.queue.pop_front() else {
                break;
            };
            self.start_queued(queued, start_ms);
            if self.halted {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::ExecutionMode;
    use crate::spec::{DebounceMode, EmitAction, TriggerRoute};
    use wrath_adapter_sdk::wrath_core::{
        EventKind, GrantTarget, PathGlob, PrincipalId, RouteFilter, SchemaPattern, ThingId,
    };

    fn base_time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("static rfc3339")
            .with_timezone(&Utc)
    }

    fn path(raw: &str) -> Path {
        Path::new(raw).expect("test path")
    }

    fn schema(raw: &str) -> SchemaName {
        SchemaName::parse(raw).expect("test schema")
    }

    fn sensor_route() -> RouteFilter {
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/sensors/**").expect("test glob")),
            SchemaPattern::Exact(schema("reading@1")),
        )
    }

    fn ack_route() -> RouteFilter {
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/sensors/**").expect("test glob")),
            SchemaPattern::Exact(schema("ack@1")),
        )
    }

    fn event_at(
        thing: ThingId,
        offset_ms: i64,
        path_raw: &str,
        schema_raw: &str,
        payload: Value,
    ) -> Event {
        let id = uuid::Uuid::from_u128(thing.id.as_u128().wrapping_add_signed(i128::from(offset_ms)));
        Event {
            id: wrath_core::EventId(id),
            thing_id: thing,
            path: path(path_raw),
            schema: schema(schema_raw),
            timestamp: base_time() + TimeDelta::milliseconds(offset_ms),
            payload,
            kind: EventKind::Fact,
            causality: wrath_core::Causality {
                trace_id: id, caused_by: None,
                hop_count: wrath_core::DEFAULT_HOP_COUNT, visited_buses: vec![],
            },
            provenance: Provenance::from_origin(Origin::Adapter),
            emitter: PrincipalId::root(),
            idempotency_key: None,
        }
    }

    fn fact_action(target: &str, schema_raw: &str) -> EmitAction {
        EmitAction::EmitFact {
            target_path: path(target),
            schema: schema(schema_raw),
            payload_override: None,
            idempotency_key_template: None,
        }
    }

    fn script_fact(target: &str, schema_raw: &str) -> ScriptStep {
        ScriptStep::EmitFact {
            target_path: path(target),
            schema: schema(schema_raw),
            payload_override: None,
            idempotency_key_template: None,
        }
    }

    fn flow(transform: TransformSpec, predicates: Vec<FilterPredicate>) -> FlowSpec {
        FlowSpec {
            id: "sim-flow".to_string(),
            name: None,
            enabled: true,
            trigger_route: TriggerRoute::new(sensor_route()),
            filter_predicates: predicates,
            transform,
            condition_mode: Default::default(),
            conditions: Vec::new(),
            emit_actions: vec![fact_action("/actuators/valve-1", "valve.state@1")],
        }
    }

    fn script_flow(steps: Vec<ScriptStep>, mode: ExecutionMode) -> FlowSpec {
        let mut spec = flow(TransformSpec::Script { steps }, Vec::new());
        spec.trigger_route = spec.trigger_route.with_execution_mode(mode);
        spec
    }

    #[test]
    fn the_same_replay_reads_local_times_in_the_zone_it_is_given() {
        let spec = flow(
            TransformSpec::Identity,
            vec![FilterPredicate::time_window(22, 0, 23, 0, crate::spec::TimeZoneSpec::Local)],
        );
        let sensor = ThingId { id: uuid::Uuid::from_u128(1), generation: 1 };
        let mut trigger = event_at(sensor, 0, "/sensors/zone-a", "reading@1", json!({}));
        trigger.timestamp = DateTime::parse_from_rfc3339("2026-06-21T20:00:00Z")
            .expect("static rfc3339")
            .with_timezone(&Utc);

        let amsterdam = crate::zone::HomeZone::named("Europe/Amsterdam").unwrap();
        let new_york = crate::zone::HomeZone::named("America/New_York").unwrap();
        // 20:00 UTC is 22:00 in Amsterdam and 16:00 in New York, read in the other order too.
        for zone in [&new_york, &amsterdam, &new_york] {
            let report = simulate(&spec, std::slice::from_ref(&trigger), &SimulationOptions::default(), zone);
            let acted = zone == &amsterdam;
            assert_eq!(report.triggers_matched, usize::from(acted), "{zone:?}");
            assert_eq!(report.actions.len(), usize::from(acted), "{zone:?}");
        }
    }

    #[test]
    fn route_mismatch_and_filter_rejection_are_recorded_without_actions() {
        let spec = flow(
            TransformSpec::Identity,
            vec![FilterPredicate::FieldEquals {
                pointer: "level".to_string(),
                value: json!(3),
            }],
        );
        let thing = ThingId::mint();
        let wrong_schema = event_at(thing, 0, "/sensors/zone-a", "other@1", json!({ "level": 3 }));
        let filtered = event_at(thing, 100, "/sensors/zone-a", "reading@1", json!({ "level": 1 }));

        let report = simulate(
            &spec,
            &[wrong_schema.clone(), filtered.clone()],
            &SimulationOptions::default(), &HomeZone::System
        );

        assert!(report.ok);
        assert!(report.actions.is_empty());
        assert_eq!(report.events_considered, 2);
        assert_eq!(report.triggers_matched, 0);
        let reasons: Vec<&str> = report
            .suppressed
            .iter()
            .map(|record| record.reason.as_str())
            .collect();
        assert_eq!(reasons, vec!["route_mismatch", "filter"]);
        assert_eq!(report.traces.len(), 1);
        assert_eq!(report.traces[0].stage, "filter");
        assert!(!report.traces[0].outcome);
        assert!(report.traces[0].detail.starts_with("field_equals"));

        let quiet = SimulationOptions {
            include_condition_traces: false,
            include_suppressed: false,
            ..SimulationOptions::default()
        };
        let quiet_report = simulate(&spec, &[wrong_schema, filtered], &quiet, &HomeZone::System);
        assert!(quiet_report.traces.is_empty());
        assert!(quiet_report.suppressed.is_empty());
    }

    #[test]
    fn matching_trigger_predicts_emit_actions_with_causality_and_timestamp() {
        let spec = flow(TransformSpec::Identity, Vec::new());
        let trigger = event_at(
            ThingId::mint(),
            0,
            "/sensors/zone-a",
            "reading@1",
            json!({ "level": 3 }),
        );

        let report = simulate(&spec, std::slice::from_ref(&trigger), &SimulationOptions::default(), &HomeZone::System);

        assert!(report.ok);
        assert_eq!(report.actions.len(), 1);
        let action = &report.actions[0];
        assert_eq!(action.step, "emit_actions[0]");
        assert_eq!(action.kind, "fact");
        assert_eq!(action.target_path, "/actuators/valve-1");
        assert_eq!(action.schema, "valve.state@1");
        assert_eq!(action.payload, json!({ "level": 3 }));
        assert_eq!(action.trigger_event_id, trigger.id.to_string());
        assert_eq!(action.caused_by.as_deref(), Some(trigger.id.to_string().as_str()));
        assert_eq!(action.trace_id, trigger.causality.trace_id.to_string());
        assert_eq!(action.hop_count, trigger.causality.hop_count);
        assert_eq!(action.at_ms, 0);
        assert_eq!(action.at_timestamp, Some(trigger.timestamp.to_rfc3339()));
        assert!(!action.unresolved);
        assert!(report.suppressed.is_empty());
        assert_eq!(report.triggers_matched, 1);
    }

    #[test]
    fn trailing_debounce_collapses_a_burst_into_one_action_from_the_last_event() {
        let spec = flow(
            TransformSpec::Debounce {
                window_ms: 500,
                key_pointer: None,
                mode: DebounceMode::Trailing,
            },
            Vec::new(),
        );
        let thing = ThingId::mint();
        let events = vec![
            event_at(thing, 0, "/sensors/zone-a", "reading@1", json!({ "n": 1 })),
            event_at(thing, 100, "/sensors/zone-a", "reading@1", json!({ "n": 2 })),
            event_at(thing, 200, "/sensors/zone-a", "reading@1", json!({ "n": 3 })),
        ];

        let report = simulate(&spec, &events, &SimulationOptions::default(), &HomeZone::System);

        assert_eq!(report.triggers_matched, 3);
        assert_eq!(report.actions.len(), 1);
        let action = &report.actions[0];
        let last = &events[2];
        assert_eq!(action.payload, json!({ "n": 3 }));
        assert_eq!(action.trigger_event_id, last.id.to_string());
        assert_eq!(action.caused_by.as_deref(), Some(last.id.to_string().as_str()));
        assert_eq!(action.trace_id, last.causality.trace_id.to_string());
        assert_eq!(action.at_ms, 200);
        assert!(report
            .traces
            .iter()
            .any(|trace| trace.detail.contains("flushed at end of input")));
    }

    #[test]
    fn script_delay_wait_and_condition_predict_the_right_branch_with_merged_taint() {
        let steps = vec![
            ScriptStep::Delay { ms: 100 },
            ScriptStep::WaitForEvent {
                route: ack_route(),
                timeout_ms: 1_000,
            },
            ScriptStep::Condition {
                predicate: FilterPredicate::FieldEquals {
                    pointer: "level".to_string(),
                    value: json!(3),
                },
                then_steps: vec![script_fact("/actuators/valve-1", "valve.state@1")],
                else_steps: vec![ScriptStep::EmitRequest {
                    target_path: path("/actuators/valve-2"),
                    schema: schema("valve.set.request@1"),
                    deadline_ms: 2_000,
                    payload_override: None,
                    idempotency_key_template: None,
                }],
            },
        ];
        let spec = script_flow(steps, ExecutionMode::Single);

        let trigger = event_at(
            ThingId::mint(),
            0,
            "/sensors/zone-a",
            "reading@1",
            json!({ "level": 3 }),
        );
        let mut awaited = event_at(
            ThingId::mint(),
            300,
            "/sensors/zone-b",
            "ack@1",
            json!({ "ok": true }),
        );
        awaited.provenance = Provenance::from_origin(Origin::ExternalUntrusted);

        let report = simulate(
            &spec,
            &[trigger.clone(), awaited],
            &SimulationOptions::default(), &HomeZone::System
        );

        assert_eq!(report.actions.len(), 2);
        let script_action = &report.actions[0];
        assert_eq!(script_action.step, "script[2].then[0]:emit_fact");
        assert_eq!(script_action.at_ms, 300);
        assert!(script_action.provenance.tainted_by_external);
        assert!(report
            .actions
            .iter()
            .all(|action| action.target_path != "/actuators/valve-2"));

        let terminal = &report.actions[1];
        assert_eq!(terminal.step, "emit_actions[0]");
        assert_eq!(terminal.at_ms, 300);
        assert!(terminal.provenance.tainted_by_external);

        assert!(report
            .traces
            .iter()
            .any(|trace| trace.stage == "script:wait_for_event" && trace.outcome));
        assert!(report
            .traces
            .iter()
            .any(|trace| trace.stage == "script:condition" && trace.outcome));
    }

    #[test]
    fn parallel_branches_all_report_actions_and_merge_provenances() {
        let steps = vec![ScriptStep::Parallel {
            branches: vec![
                vec![
                    ScriptStep::WaitForEvent {
                        route: ack_route(),
                        timeout_ms: 1_000,
                    },
                    script_fact("/actuators/valve-1", "valve.state@1"),
                ],
                vec![script_fact("/actuators/valve-2", "valve.state@1")],
            ],
        }];
        let spec = script_flow(steps, ExecutionMode::Single);

        let trigger = event_at(
            ThingId::mint(),
            0,
            "/sensors/zone-a",
            "reading@1",
            json!({ "level": 1 }),
        );
        let mut awaited = event_at(
            ThingId::mint(),
            300,
            "/sensors/zone-b",
            "ack@1",
            json!({ "ok": true }),
        );
        awaited.provenance = Provenance::from_origin(Origin::ExternalUntrusted);

        let report = simulate(&spec, &[trigger, awaited], &SimulationOptions::default(), &HomeZone::System);

        assert_eq!(report.actions.len(), 3);
        let tainted_branch = &report.actions[0];
        assert_eq!(tainted_branch.step, "script[0].branch[0][1]:emit_fact");
        assert_eq!(tainted_branch.at_ms, 300);
        assert!(tainted_branch.provenance.tainted_by_external);

        let clean_branch = &report.actions[1];
        assert_eq!(clean_branch.step, "script[0].branch[1][0]:emit_fact");
        assert_eq!(clean_branch.at_ms, 0);
        assert!(!clean_branch.provenance.tainted_by_external);

        let terminal = &report.actions[2];
        assert_eq!(terminal.step, "emit_actions[0]");
        assert_eq!(terminal.at_ms, 300);
        assert!(terminal.provenance.tainted_by_external);
    }

    #[test]
    fn unresolved_paths_flag_the_action_instead_of_dropping_it() {
        let spec = flow(TransformSpec::Identity, Vec::new());
        let trigger = event_at(
            ThingId::mint(),
            0,
            "/sensors/zone-a",
            "reading@1",
            json!({ "level": 2 }),
        );
        let options = SimulationOptions {
            unresolved_paths: vec!["/actuators/valve-1".to_string()],
            ..SimulationOptions::default()
        };

        let report = simulate(&spec, &[trigger], &options, &HomeZone::System);

        assert_eq!(report.actions.len(), 1);
        assert!(report.actions[0].unresolved);
        assert_eq!(report.actions[0].target_path, "/actuators/valve-1");
        assert!(!report.truncated);
    }

    fn mode_events() -> Vec<Event> {
        let thing = ThingId::mint();
        vec![
            event_at(thing, 0, "/sensors/zone-a", "reading@1", json!({ "n": 0 })),
            event_at(thing, 100, "/sensors/zone-a", "reading@1", json!({ "n": 1 })),
            event_at(thing, 200, "/sensors/zone-a", "reading@1", json!({ "n": 2 })),
            event_at(thing, 1_000, "/sensors/zone-a", "reading@1", json!({ "n": 3 })),
        ]
    }

    fn mode_spec(mode: ExecutionMode) -> FlowSpec {
        script_flow(
            vec![
                ScriptStep::Delay { ms: 500 },
                script_fact("/actuators/valve-1", "valve.state@1"),
            ],
            mode,
        )
    }

    fn reasons(report: &SimulationReport) -> Vec<&str> {
        report
            .suppressed
            .iter()
            .map(|record| record.reason.as_str())
            .collect()
    }

    #[test]
    fn execution_mode_single_drops_the_second_trigger() {
        let report = simulate(
            &mode_spec(ExecutionMode::Single),
            &mode_events(),
            &SimulationOptions::default(), &HomeZone::System
        );
        assert_eq!(reasons(&report), vec!["mode_single_busy", "mode_single_busy"]);
        assert_eq!(report.actions.len(), 4);
        assert!(report.actions.iter().all(|action| action.at_ms == 500
            || action.at_ms == 1_500));
    }

    #[test]
    fn execution_mode_restart_cancels_in_flight_runs() {
        let events = mode_events();
        let report = simulate(
            &mode_spec(ExecutionMode::Restart),
            &events,
            &SimulationOptions::default(), &HomeZone::System
        );
        assert!(report.suppressed.is_empty());
        assert!(report.traces.iter().any(|trace| trace.stage == "mode"
            && !trace.outcome
            && trace.detail == "restart cancelled in-flight run"));
        // Runs started at 0ms and 100ms were cancelled before their delayed actions fired;
        // the run started at 200ms completed at 700ms and the final trigger started at 1000ms.
        assert_eq!(report.actions.len(), 4);
        let times: Vec<u64> = report.actions.iter().map(|action| action.at_ms).collect();
        assert_eq!(times, vec![700, 700, 1_500, 1_500]);
        let cancelled_first = events[0].id.to_string();
        let cancelled_second = events[1].id.to_string();
        assert!(report
            .actions
            .iter()
            .all(|action| action.trigger_event_id != cancelled_first
                && action.trigger_event_id != cancelled_second));
    }

    #[test]
    fn execution_mode_queued_respects_max_depth() {
        let report = simulate(
            &mode_spec(ExecutionMode::Queued { max_depth: 1 }),
            &mode_events(),
            &SimulationOptions::default(), &HomeZone::System
        );
        assert_eq!(reasons(&report), vec!["mode_queue_full"]);
        // run at 0ms, queued run started at 500ms, final trigger at 1000ms.
        assert_eq!(report.actions.len(), 6);
        let times: Vec<u64> = report.actions.iter().map(|action| action.at_ms).collect();
        assert_eq!(times, vec![500, 500, 1_000, 1_000, 1_500, 1_500]);
    }

    #[test]
    fn execution_mode_parallel_respects_max_concurrent() {
        let capped = simulate(
            &mode_spec(ExecutionMode::Parallel { max_concurrent: 1 }),
            &mode_events(),
            &SimulationOptions::default(), &HomeZone::System
        );
        assert_eq!(
            reasons(&capped),
            vec!["mode_parallel_cap", "mode_parallel_cap"]
        );
        assert_eq!(capped.actions.len(), 4);

        let roomy = simulate(
            &mode_spec(ExecutionMode::Parallel { max_concurrent: 2 }),
            &mode_events(),
            &SimulationOptions::default(), &HomeZone::System
        );
        assert_eq!(reasons(&roomy), vec!["mode_parallel_cap"]);
        assert_eq!(roomy.actions.len(), 6);
    }

    #[test]
    fn caps_truncate_input_and_never_exceed_the_action_cap() {
        let spec = flow(TransformSpec::Identity, Vec::new());
        let thing = ThingId::mint();
        let events: Vec<Event> = (0..(MAX_SIMULATION_EVENTS + 10))
            .map(|index| {
                event_at(
                    thing,
                    index as i64,
                    "/sensors/zone-a",
                    "reading@1",
                    json!({ "n": index }),
                )
            })
            .collect();

        let report = simulate(&spec, &events, &SimulationOptions::default(), &HomeZone::System);

        assert!(report.truncated);
        assert_eq!(report.events_considered, MAX_SIMULATION_EVENTS);
        assert_eq!(report.actions.len(), MAX_SIMULATED_ACTIONS);
    }

    #[test]
    fn simulation_is_deterministic() {
        let spec = flow(
            TransformSpec::Debounce {
                window_ms: 250,
                key_pointer: None,
                mode: DebounceMode::Trailing,
            },
            Vec::new(),
        );
        let thing = ThingId::mint();
        let events = vec![
            event_at(thing, 0, "/sensors/zone-a", "reading@1", json!({ "n": 1 })),
            event_at(thing, 50, "/sensors/zone-a", "reading@1", json!({ "n": 2 })),
        ];
        let options = SimulationOptions::default();

        let first = simulate(&spec, &events, &options, &HomeZone::System);
        let second = simulate(&spec, &events, &options, &HomeZone::System);

        assert_eq!(first, second);
    }

    #[test]
    fn simulate_request_rejects_an_invalid_spec() {
        let mut spec = flow(TransformSpec::Identity, Vec::new());
        spec.emit_actions.clear();
        let req = SimulationRequest {
            spec,
            events: Vec::new(),
            options: SimulationOptions::default(),
            initial_states: Vec::new(),
            scenes: Vec::new(),
        };

        let report = simulate_request(&req, &HomeZone::System);

        assert!(!report.ok);
        assert!(report.actions.is_empty());
        assert!(report.error.is_some());
        assert_eq!(report.flow_id, "sim-flow");
    }

    #[test]
    fn simulation_schemas_are_standard_and_request_round_trips() {
        let schemas = simulation_schemas();
        assert_eq!(schemas.len(), 2);
        assert_eq!(schemas[0].name, flow_simulate_request_schema_name());
        assert_eq!(schemas[1].name, flow_simulate_response_schema_name());

        let req = SimulationRequest {
            spec: flow(TransformSpec::Identity, Vec::new()),
            events: Vec::new(),
            options: SimulationOptions::default(),
            initial_states: Vec::new(),
            scenes: Vec::new(),
        };
        let encoded = serde_json::to_value(&req).expect("serialisable");
        let decoded: SimulationRequest = serde_json::from_value(encoded).expect("deserialisable");
        assert_eq!(decoded, req);
    }

    fn routine(
        route: RouteFilter,
        predicates: Vec<FilterPredicate>,
        transform: TransformSpec,
        conditions: Vec<StateCondition>,
    ) -> FlowSpec {
        FlowSpec {
            id: "routine".to_string(),
            name: None,
            enabled: true,
            trigger_route: TriggerRoute::new(route),
            filter_predicates: predicates,
            transform,
            condition_mode: Default::default(),
            conditions,
            emit_actions: vec![EmitAction::EmitRequest {
                target_path: path("/den/lamp"),
                schema: schema("switch@1"),
                deadline_ms: 5_000,
                payload_override: Some(json!({ "on": true })),
                idempotency_key_template: None,
            }],
        }
    }

    fn exact(path_raw: &str, schema_raw: &str) -> RouteFilter {
        RouteFilter::new(
            GrantTarget::ExactPath(path(path_raw)),
            SchemaPattern::Exact(schema(schema_raw)),
        )
    }

    const MINUTE: i64 = 60_000;
    const DAY: i64 = 86_400_000;

    #[test]
    fn a_weekday_time_trigger_fires_only_on_the_chosen_days() {
        use crate::spec::{DayOfWeek, TimeZoneSpec};
        let spec = routine(
            exact("/clock/minute", "clock.tick@1"),
            vec![
                FilterPredicate::at_time_utc(7, 0),
                FilterPredicate::DayOfWeek {
                    days: vec![
                        DayOfWeek::Mon,
                        DayOfWeek::Tue,
                        DayOfWeek::Wed,
                        DayOfWeek::Thu,
                        DayOfWeek::Fri,
                    ],
                    timezone: TimeZoneSpec::Utc,
                    timestamp_pointer: None,
                },
            ],
            TransformSpec::Identity,
            Vec::new(),
        );
        assert!(spec.validate().is_ok());
        let clock = ThingId::mint();
        // 2026-01-01 is a Thursday; then Saturday 3rd and Monday 5th, each at 07:00.
        let events: Vec<Event> = [0, 2, 4]
            .into_iter()
            .map(|day| event_at(clock, day * DAY + 7 * 60 * MINUTE, "/clock/minute", "clock.tick@1", json!({})))
            .collect();
        let report = simulate(&spec, &events, &SimulationOptions::default(), &HomeZone::System);
        let days: Vec<String> = report
            .actions
            .iter()
            .map(|action| action.at_timestamp.clone().unwrap_or_default()[..10].to_string())
            .collect();
        assert_eq!(days, vec!["2026-01-01", "2026-01-05"]);
        assert!(report
            .traces
            .iter()
            .any(|trace| trace.detail.starts_with("day_of_week mon,tue,wed,thu,fri") && !trace.outcome));
    }

    #[test]
    fn minutes_before_sunset_fires_once_from_the_suns_own_reports() {
        let before = 30 * MINUTE;
        let spec = routine(
            exact("/astronomy/sun", "sun@1"),
            vec![FilterPredicate::TimestampAhead {
                pointer: "next_setting".into(),
                from_ms: before - 2 * MINUTE + 1,
                to_ms: before + 1,
                timestamp_pointer: None,
            }],
            TransformSpec::Debounce {
                window_ms: 10 * MINUTE as u64,
                key_pointer: None,
                mode: DebounceMode::Leading,
            },
            Vec::new(),
        );
        assert!(spec.validate().is_ok());
        let sun = ThingId::mint();
        // One report a minute from 16:00 to 16:40; the sun sets at 16:45.
        let events: Vec<Event> = (0..=40)
            .map(|minute| {
                event_at(
                    sun,
                    16 * 60 * MINUTE + minute * MINUTE,
                    "/astronomy/sun",
                    "sun@1",
                    json!({ "above_horizon": true, "next_setting": "2026-01-01T16:45:00Z" }),
                )
            })
            .collect();
        let report = simulate(&spec, &events, &SimulationOptions::default(), &HomeZone::System);
        assert_eq!(report.actions.len(), 1, "{:?}", report.actions);
        assert_eq!(
            report.actions[0].at_timestamp.as_deref(),
            Some("2026-01-01T16:15:00+00:00")
        );
        assert!(report.suppressed.iter().any(|s| s.reason == "transform_suppressed"));
    }

    #[test]
    fn any_condition_needs_one_match_even_when_readings_are_missing() {
        let mut raw = serde_json::to_value(routine(
            exact("/hall/motion", "motion@1"),
            Vec::new(),
            TransformSpec::Identity,
            vec![
                StateCondition::State {
                    path: path("/hall/lamp"),
                    schema: schema("switch@1"),
                    predicate: FilterPredicate::FieldEquals { pointer: "on".into(), value: json!(true) },
                },
                StateCondition::Sun { daytime: false },
            ],
        )).unwrap();
        assert!(raw.get("condition_mode").is_none());
        raw["condition_mode"] = json!("any");
        let motion = ThingId::mint();
        let events = [
            event_at(motion, 0, "/hall/motion", "motion@1", json!({"detected":true})),
            event_at(ThingId::mint(), MINUTE, "/astronomy/sun", "sun@1", json!({"above_horizon":false})),
            event_at(motion, 2 * MINUTE, "/hall/motion", "motion@1", json!({"detected":true})),
        ];
        let replay = |raw: &Value| {
            let spec = serde_json::from_value(raw.clone()).unwrap();
            simulate(&spec, &events, &SimulationOptions::default(), &HomeZone::System)
        };
        let report = replay(&raw);
        assert_eq!(report.actions.len(), 1);
        assert_eq!(report.actions[0].at_ms, 2 * MINUTE as u64);
        raw["conditions"] = json!([]);
        assert_eq!(replay(&raw).actions.len(), 2);
    }

    #[test]
    fn any_checks_the_home_at_the_end_of_an_uninterrupted_hold() {
        let spec = routine(
            exact("/hall/door", "contact@1"),
            Vec::new(),
            TransformSpec::Hold {
                predicate: Box::new(FilterPredicate::FieldEquals {
                    pointer: "open".into(),
                    value: json!(true),
                }),
                duration_ms: 15 * MINUTE as u64,
                key_pointer: None,
                retrigger: false,
            },
            vec![StateCondition::Sun { daytime: true }, StateCondition::Sun { daytime: false }],
        );
        let mut raw = serde_json::to_value(&spec).unwrap();
        assert!(raw.get("condition_mode").is_none());
        raw["condition_mode"] = json!("any");
        let any: FlowSpec = serde_json::from_value(raw.clone()).unwrap();
        let door = ThingId::mint();
        let report = |minute, open| event_at(door, minute * MINUTE, "/hall/door", "contact@1", json!({ "open": open }));
        let events = [
            report(0, true), report(14, false), report(16, true),
            event_at(ThingId::mint(), 20 * MINUTE, "/sun", "sun@1", json!({ "above_horizon": false })),
        ];
        let run = |spec, events| simulate(spec, events, &SimulationOptions::default(), &HomeZone::System);
        assert!(run(&spec, &events).actions.is_empty());
        assert!(run(&any, &events[..3]).actions.is_empty());
        let result = run(&any, &events);
        assert_eq!(result.actions.len(), 1);
        assert_eq!(result.actions[0].at_ms, 31 * MINUTE as u64);
        assert!(!result.suppressed.iter().any(|s| s.reason == "condition"));
        assert_eq!(serde_json::to_value(&any).unwrap(), raw);
        raw["conditions"] = json!([]);
        let empty: FlowSpec = serde_json::from_value(raw).unwrap();
        assert_eq!(run(&empty, &events[..3]).actions.len(), 1);
    }

    #[test]
    fn conditions_read_the_home_as_the_replay_goes() {
        let spec = routine(
            exact("/hall/motion", "motion@1"),
            Vec::new(),
            TransformSpec::Identity,
            vec![StateCondition::Sun { daytime: false }],
        );
        let motion = ThingId::mint();
        let sun = ThingId::mint();
        let events = vec![
            event_at(motion, 0, "/hall/motion", "motion@1", json!({ "detected": true })),
            event_at(sun, MINUTE, "/astronomy/sun", "sun@1", json!({ "above_horizon": false })),
            event_at(motion, 2 * MINUTE, "/hall/motion", "motion@1", json!({ "detected": true })),
        ];
        let world = SimulationWorld {
            states: vec![SimulatedState {
                path: path("/astronomy/sun"),
                schema: schema("sun@1"),
                payload: json!({ "above_horizon": true }),
            }],
            scenes: Vec::new(),
        };
        let report = simulate_in_world(&spec, &events, &SimulationOptions::default(), &world, &HomeZone::System);
        assert_eq!(report.actions.len(), 1);
        assert_eq!(report.actions[0].at_ms, 2 * MINUTE as u64);
        assert_eq!(
            report
                .suppressed
                .iter()
                .filter(|s| s.reason == "condition")
                .count(),
            1
        );
        let checks: Vec<(String, bool)> = report
            .traces
            .iter()
            .filter(|trace| trace.stage == "condition")
            .map(|trace| (trace.detail.clone(), trace.outcome))
            .collect();
        assert_eq!(
            checks,
            vec![("sun is down".to_string(), false), ("sun is down".to_string(), true)]
        );

        // Without any known sun state, the condition never holds.
        let blind = simulate(&spec, &events[..1], &SimulationOptions::default(), &HomeZone::System);
        assert!(blind.actions.is_empty());
    }

    #[test]
    fn a_scene_step_predicts_one_request_per_entry_of_the_scene_as_it_is() {
        let spec = FlowSpec {
            emit_actions: Vec::new(),
            ..routine(
                exact("/hall/motion", "motion@1"),
                Vec::new(),
                TransformSpec::Script {
                    steps: vec![ScriptStep::ActivateScene {
                        scene_id: "scene-movie".into(),
                        deadline_ms: 5_000,
                    }],
                },
                Vec::new(),
            )
        };
        assert!(spec.validate().is_ok());
        let scene = SceneSpec {
            id: "scene-movie".into(),
            name: "Movie night".into(),
            entries: vec![
                crate::scene::SceneEntry {
                    target_path: path("/den/lamp"),
                    schema: schema("brightness@1"),
                    payload: json!({ "brightness": 0.2 }),
                    provenance: Provenance::default(),
                },
                crate::scene::SceneEntry {
                    target_path: path("/den/blind"),
                    schema: schema("cover@1"),
                    payload: json!({ "position": 0.0 }),
                    provenance: Provenance::default(),
                },
            ],
            captured_at: None,
            captured_by: None,
            capture_provenance: Provenance::default(),
        };
        let events = vec![event_at(ThingId::mint(), 0, "/hall/motion", "motion@1", json!({}))];
        let world = SimulationWorld {
            states: Vec::new(),
            scenes: vec![scene],
        };
        let report = simulate_in_world(&spec, &events, &SimulationOptions::default(), &world, &HomeZone::System);
        let targets: Vec<(&str, &str)> = report
            .actions
            .iter()
            .map(|a| (a.target_path.as_str(), a.kind.as_str()))
            .collect();
        assert_eq!(targets, vec![("/den/lamp", "request"), ("/den/blind", "request")]);
        assert!(report.actions[0].step.contains("activate_scene"));

        // A scene the replay does not know is reported, not invented.
        let unknown = simulate(&spec, &events, &SimulationOptions::default(), &HomeZone::System);
        assert!(unknown.actions.is_empty());
        assert!(unknown
            .traces
            .iter()
            .any(|t| t.stage == "script:activate_scene" && !t.outcome));
    }

    #[test]
    fn replay_compares_enabled_flows_and_finds_a_return_path_without_firing_it() {
        use crate::replay::{Replay, Window};
        let thing = ThingId::mint();
        let mut spec = flow(
            TransformSpec::Identity,
            vec![FilterPredicate::FieldEquals {
                pointer: "on".into(),
                value: json!(true),
            }],
        );
        spec.emit_actions = vec![EmitAction::EmitRequest {
            target_path: path("/lights/a"),
            schema: schema("switch@1"),
            payload_override: Some(json!({"on":true})),
            deadline_ms: 5000,
            idempotency_key_template: None,
        }];
        let mut rival = spec.clone();
        rival.id = "rival".into();
        if let EmitAction::EmitRequest {
            payload_override, ..
        } = &mut rival.emit_actions[0]
        {
            *payload_override = Some(json!({"on":false}));
        }
        let mut feedback = spec.clone();
        feedback.id = "return".into();
        feedback.trigger_route.filter = RouteFilter::new(
            GrantTarget::ExactPath(path("/lights/a")),
            SchemaPattern::Exact(schema("switch@1")),
        );
        feedback.emit_actions = vec![fact_action("/sensors/a", "reading@1")];
        let events = (0..2000)
            .map(|i| {
                event_at(
                    thing,
                    i * 302_400,
                    "/sensors/a",
                    "reading@1",
                    json!({"on":i % 2 == 0}),
                )
            })
            .collect();
        let mut replay = Replay::new(Window::Week, base_time() + TimeDelta::days(7), events);
        replay.active = vec![feedback, rival];
        let zone = HomeZone::named("UTC").unwrap();
        let report = replay.run(&spec, &zone);
        assert_eq!(report.fire_count, 1000);
        assert_eq!(report.simulation.suppressed.len(), 1000);
        assert_eq!(report.blast_radius.devices_touched, ["/lights/a"]);
        let encoded = serde_json::to_string(&report).unwrap();
        assert!(encoded.contains("opposite_actuation"));
        assert!(encoded.contains("feedback_oscillation"));
        replay.active.reverse();
        assert_eq!(
            serde_json::to_string(&replay.run(&spec, &zone)).unwrap(),
            encoded
        );
        for other in &mut replay.active {
            other.enabled = false;
        }
        assert!(replay.run(&spec, &zone).conflicts.is_empty());
    }

    #[test]
    fn a_shared_trace_is_not_a_parent_and_a_missing_link_is_not_a_root() {
        let tid = ThingId::mint();
        let parent = event_at(tid, 0, "/sensors/a", "reading@1", json!({}));
        let mut nearby = event_at(
            tid,
            1,
            "/sensors/b",
            "reading@1",
            json!({"secret":"hidden"}),
        );
        nearby.causality.trace_id = parent.causality.trace_id;
        let mut effect = event_at(tid, 2, "/lights/a", "switch@1", json!({"on":true}));
        effect.causality = wrath_core::Causality::caused_by_event(&parent);
        let trace =
            crate::causality::trace(&effect, &[parent.clone(), nearby.clone(), effect.clone()]);
        assert_eq!(trace["root_cause"]["event_id"], json!(parent.id));
        assert_eq!(
            trace["coincided_unrelated"][0]["event_id"],
            json!(nearby.id)
        );
        assert!(!trace.to_string().contains("hidden"));
        let gap = crate::causality::trace(&effect, &[effect.clone(), nearby]);
        assert!(gap["root_cause"].is_null());
        assert_eq!(gap["history_gap"], true);
        assert_eq!(gap["coincided_unrelated"], json!([]));
    }

    #[test]
    fn replay_yields_to_a_physical_control_across_the_window_boundary() {
        use crate::replay::{Replay,Window};
        let spec = routine(sensor_route(),vec![],TransformSpec::Identity,vec![]);
        let lamp = ThingId::mint();
        let sensor = ThingId::mint();
        let mut press = event_at(lamp,-10_000,"/den/lamp","switch@1",json!({"on":false}));
        press.provenance=Provenance::from_origin(Origin::PhysicalControl);
        let mut replay = Replay::new(Window::Day, base_time()+TimeDelta::days(1),vec![
            press,event_at(sensor,0,"/sensors/a","reading@1", json!({})),
            event_at(sensor,290_000,"/sensors/a","reading@1",json!({})),
        ]);
        replay.targets.insert("/den/lamp".into(),(lamp,wrath_core::safety::HazardClass::Normal));
        let report=replay.run(&spec,&HomeZone::named("UTC").unwrap());
        assert_eq!(report.fire_count,1);
        assert_eq!(report.simulation.actions[0].at_ms,290_000);
        assert_eq!(report.simulation.suppressed[0].reason,"blocked_by_human_override");
    }
}
