//! Replay runs on a bounded blocking worker. Only the engine's select loop owns
//! drafts. A draft is never a RunningFlow, and no action dispatcher sees one.
use super::*;
use crate::replay::{outputs, Replay, Window, MAX_COMPARISONS};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wrath_adapter_sdk::wrath_core::{safety::HazardClass, Schema};

pub const PROPOSE: &str = "flow.propose.request@1";
pub const PROMOTE: &str = "flow.promote.request@1";
pub const QUERY: &str = "causality.query@1";
const UNAVAILABLE: &str = "This routine or device is not available to this caller.";
const MAX_DRAFTS: usize = 32;
const MAX_DETAIL: usize = 32;
pub(super) fn name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static routine schema")
}

pub(super) fn is_request(schema: &SchemaName) -> bool {
    schema.as_str().ends_with(".request@1") || schema.as_str() == QUERY
}

pub fn schemas() -> Vec<Schema> {
    [
        PROPOSE,
        PROMOTE,
        QUERY,
        "flow.propose.response@1",
        "flow.promote.response@1",
        "causality.response@1",
    ]
    .into_iter()
    .map(|raw| Schema::new(name(raw), json!({"type":"object"})))
    .collect()
}

pub struct Page {
    pub events: Vec<Event>,
    pub truncated: bool,
}

/// Host-owned, read-only recorder. The filter must run before the result limit.
pub trait History: Send + Sync + std::fmt::Debug {
    fn read(
        &self,
        from: Option<DateTime<Utc>>,
        to: DateTime<Utc>,
        limit: usize,
        accepts: &dyn Fn(&Event) -> bool,
    ) -> Result<Page, String>;
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Shadow,
    #[default]
    PendingApproval,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    spec: FlowSpec,
    #[serde(default)]
    mode: Mode,
    reason: String,
    replaces: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Query {
    device: Option<Path>,
    routine: Option<String>,
    event_id: Option<EventId>,
    #[serde(default)]
    window: Window,
    at: Option<DateTime<Utc>>,
}

impl Query {
    /// Preserve the original at/window fields, but never combine two time selectors.
    fn parse(mut body: Value) -> Result<Self, String> {
        let selector = body.as_object_mut().and_then(|f| f.remove("at_or_window"));
        if selector.is_some() && (body.get("window").is_some() || body.get("at").is_some()) {
            return Err("Give only one time selector.".into());
        }
        let mut query: Self = serde_json::from_value(body).map_err(|e| e.to_string())?;
        if query.device.is_some() == query.routine.is_some()
            || (query.routine.is_some() && query.event_id.is_some())
        {
            return Err("Choose one device or routine. Event ids apply to devices.".into());
        }
        if let Some(selector) = selector {
            let text = selector.as_str().ok_or("Give a date or window as text.")?;
            let timestamp = |s: &str| {
                s.parse::<DateTime<Utc>>()
                    .map_err(|_| "Use an RFC 3339 timestamp.")
            };
            if let Ok(window) = serde_json::from_value::<Window>(selector.clone()) {
                query.window = window;
            } else if let Some((from, to)) = text.split_once('/') {
                let start = timestamp(from)?;
                let end = timestamp(to)?;
                if start >= end || start < Window::Week.start(end) {
                    return Err("Choose an increasing interval of at most seven days.".into());
                }
                query.window = Window::Interval { start };
                query.at = Some(end);
            } else {
                query.at = Some(timestamp(text)?);
            }
        }
        Ok(query)
    }
}

pub(super) struct Draft {
    spec: FlowSpec,
    base: Option<FlowSpec>,
    mode: Mode,
    access: PrincipalSession,
    details: Value,
    shadow: Shadow,
    targets: BTreeMap<String, ThingId>,
    scenes: Vec<SceneSpec>,
    runs: usize,
    recent: timing::RecentRuns,
}

impl Draft {
    fn visible_to(&self, req: &Event, owner: bool) -> bool {
        self.access.verify_active().is_ok() && (owner || self.access.principal() == &req.emitter)
    }
}

#[derive(Default)]
pub(super) struct Drafts(BTreeMap<String, Draft>);

impl Drafts {
    pub(super) fn list(&self, req: &Event, owner: bool) -> Vec<Value> {
        self.0
            .values()
            .filter(|draft| draft.visible_to(req, owner))
            .map(|draft| {
                let mut result = draft.details.clone();
                result["shadow_fires"] = json!(draft.runs);
                result["recent_runs"] = json!(draft.recent.summaries().collect::<Vec<_>>());
                result
            })
            .collect()
    }

    pub(super) fn promote(
        &self,
        req: &Event,
        active: &BTreeMap<String, RunningFlow>,
        scenes: &SceneStore,
    ) -> Result<FlowUpsertRequest, String> {
        let draft = self
            .0
            .get(req.payload["proposal_id"].as_str().ok_or(UNAVAILABLE)?)
            .ok_or(UNAVAILABLE)?;
        if draft.access.verify_active().is_err()
            || draft.targets.iter().any(|(path, id)| {
                let Ok(path) = Path::new(path) else {
                    return true;
                };
                draft.access.resolve_path(&path) != Some(*id)
                    || draft
                        .access
                        .thing_safety(*id)
                        .is_none_or(|(h, _)| h != HazardClass::Normal)
            })
            || draft.scenes.iter().any(|s| scenes.get(&s.id) != Some(s))
            || active.get(&draft.spec.id).map(|f| &f.spec) != draft.base.as_ref()
        {
            return Err("Access or the routine changed. Submit a new proposal.".into());
        }
        Ok(FlowUpsertRequest {
            spec: draft.spec.clone(),
        })
    }

    pub(super) fn remove(&mut self, req: &Event) {
        if let Some(id) = req.payload["proposal_id"].as_str() {
            self.0.remove(id);
        }
    }

    pub(super) fn observe(
        &mut self,
        ctx: &AdapterContext,
        thing: ThingId,
        event: &Event,
        zone: &HomeZone,
        now: Duration,
    ) {
        if !matches!(event.kind, EventKind::Fact) || event.path == ctx.manifest().owned_prefix {
            return;
        }
        for draft in self.0.values_mut().filter(|d| d.mode == Mode::Shadow) {
            let spec = &draft.spec;
            if !spec.enabled || draft.access.verify_active().is_err() {
                continue;
            }
            let Some((run, payload, provenance)) = draft.shadow.observe(
                spec, event, zone, now, || draft.access.may_replay(event),
            ) else {
                continue;
            };
            let mut fact = Event::derived_from(
                event,
                thing,
                ctx.manifest().owned_prefix.clone(),
                routine_run_schema_name(),
                payload,
                EventKind::Fact,
                ctx.principal().clone(),
                Origin::Adapter,
            );
            fact.inherit_taint(&provenance);
            fact.inherit_taint(&Provenance::from_origin(Origin::LlmDerived));
            if ctx.emit(fact).is_ok() {
                draft.runs += 1;
                draft.recent.record(Some(event.id), run);
            }
        }
    }
}

/// The shadow interpreter has no command sink. Its only possible output
/// is a run record with the inherited provenance of the match.
#[derive(Default)]
pub struct Shadow {
    state: FlowRuntimeState,
    observed: ObservedStates,
}

impl Shadow {
    pub fn observe(
        &mut self,
        spec: &FlowSpec,
        event: &Event,
        zone: &HomeZone,
        now: Duration,
        may_replay: impl FnOnce() -> bool,
    ) -> Option<(RoutineRun, Value, Provenance)> {
        if !spec.enabled || !matches!(event.kind, EventKind::Fact) {
            return None;
        }
        let relevant = spec.conditions.iter().any(|c| reads(c, event));
        let triggered = spec.trigger_route.filter.matches(event);
        if !(triggered || relevant) || !may_replay() {
            return None;
        }
        if relevant {
            self.observed.observe(event);
        }
        if !triggered || !evaluate_predicates(&spec.filter_predicates, event, zone) {
            return None;
        }
        // A script would begin here. Never run its steps or dispatch its outputs.
        let (TransformOutcome::Emit { provenance, .. }
        | TransformOutcome::Script { provenance, .. }) = apply_transform_at_elapsed(
            &spec.transform,
            &mut self.state,
            event,
            event.payload.clone(),
            event.provenance(),
            now,
            zone,
        )
        else {
            return None;
        };
        if first_unmet_condition(
            &spec.conditions,
            spec.condition_mode,
            event,
            event.timestamp,
            &self.observed,
            zone,
        )
        .is_some()
        {
            return None;
        }
        let run = RoutineRun {
            outcome: RunOutcome::Ran,
            at: event.timestamp,
            due_at: None,
            summary: "Shadow match. No changes were sent.".into(),
        };
        let mut payload =
            timing::routine_run_payload(&spec.id, &timing::routine_display_name(spec), &run);
        payload["mode"] = json!("shadow");

        Some((run, payload, provenance))
    }
}

fn reads(c: &StateCondition, e: &Event) -> bool {
    match c {
        StateCondition::State { path, schema, .. } => path == &e.path && schema == &e.schema,
        StateCondition::Sun { .. } => e.schema.as_str() == SUN_STATE_SCHEMA,
        StateCondition::Time { .. } => false,
    }
}

pub(super) fn is_replay(schema: &SchemaName) -> bool {
    matches!(
        schema.as_str(),
        QUERY
            | PROPOSE
            | PROMOTE
            | FLOW_SIMULATE_REQUEST_SCHEMA
            | FLOW_SIMULATE_RESPONSE_SCHEMA
            | "flow.propose.response@1"
            | "flow.promote.response@1"
            | "causality.response@1"
    )
}

fn immediate(transform: &TransformSpec) -> bool {
    match transform {
        TransformSpec::Pipeline { steps } => steps.iter().all(immediate),
        TransformSpec::Hold { .. }
        | TransformSpec::Debounce {
            mode: DebounceMode::Trailing,
            ..
        } => false,
        _ => true,
    }
}

pub(super) struct Completed {
    req: Event,
    response: Result<(Value, Option<Draft>), String>,
    access: Option<PrincipalSession>,
}

impl Completed {
    pub(super) fn finish(self, ctx: &AdapterContext, drafts: &mut Drafts) {
        let result = self.response.and_then(|(payload, draft)| {
            if self.access.is_some_and(|a| a.verify_active().is_err()) {
                return Err(UNAVAILABLE.into());
            }
            if let Some(draft) = draft {
                drafts.0.retain(|_, d| d.access.verify_active().is_ok());
                if drafts.0.len() >= MAX_DRAFTS {
                    return Err("The draft queue is full.".into());
                }
                drafts.0.insert(self.req.id.to_string(), draft);
            }
            Ok(payload)
        });
        reply(ctx, &self.req, result);
    }
}

pub(super) fn reply(ctx: &AdapterContext, req: &Event, result: Result<Value, String>) {
    let schema = match req.schema.as_str() {
        PROPOSE => name("flow.propose.response@1"),
        QUERY => name("causality.response@1"),
        _ => flow_simulate_response_schema_name(),
    };
    let payload = result.unwrap_or_else(|error| {
        json!({"ok":false,"error":error,
        "flow_id":"","actions":[],"traces":[],"suppressed":[],"events_considered":0,
        "triggers_matched":0,"truncated":false})
    });
    let _ = ctx.emit(Event::response_to(
        req,
        schema,
        payload,
        ctx.principal().clone(),
        Origin::Adapter,
    ));
}

impl FlowEngineAdapter {
    pub(super) fn replay_access(
        &self,
        ctx: &AdapterContext,
        req: &Event,
    ) -> Option<PrincipalSession> {
        let grants = self.config.household.as_ref()?;
        let token = grants
            .mint_stream_token(
                &req.emitter,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                604800,
            )
            .ok()?;
        let session = ctx.open_session(&token).ok()?;
        (self.is_untainted_root(req)
            || (session.is_household_agent() && !req.provenance().tainted_by_external))
            .then_some(session)
    }

    pub(super) fn start_replay(
        &self,
        engine: &Engine,
        active: &BTreeMap<String, RunningFlow>,
        jobs: &mut JoinSet<Completed>,
        req: Event,
    ) {
        let Ok(permit) = self.simulate_semaphore.clone().try_acquire_owned() else {
            reply(
                &engine.ctx,
                &req,
                Err("A replay is already running.".into()),
            );
            return;
        };
        let access = self.replay_access(&engine.ctx, &req);
        let legacy = access.is_none() && req.schema.as_str() == FLOW_SIMULATE_REQUEST_SCHEMA;
        if legacy {
            let parsed = self
                .authorize_management(&req, "simulate flows")
                .and_then(|()| {
                    let parsed: SimulationRequest =
                        serde_json::from_value(req.payload.clone()).map_err(|e| e.to_string())?;
                    self.authorize_spec_targets(&req, &parsed.spec)?;
                    if parsed.events.len() > MAX_SIMULATION_EVENTS {
                        return Err("Too many simulation events.".into());
                    }
                    Ok(Self::fill_simulation_world(
                        &engine.snapshot.borrow(),
                        parsed,
                    ))
                });
            let parsed = match parsed {
                Ok(input) => input,
                Err(error) => {
                    reply(&engine.ctx, &req, Err(error));
                    return;
                }
            };
            let zone = self.config.zone;
            self.stats.simulations_run.fetch_add(1, Ordering::Relaxed);
            jobs.spawn_blocking(move || {
                let _permit = permit;
                let response = Ok((json!(simulate_request(&parsed, &zone)), None));
                Completed {
                    req,
                    response,
                    access,
                }
            });
            return;
        }
        let Some(access) = access else {
            reply(&engine.ctx, &req, Err(UNAVAILABLE.into()));
            return;
        };
        // Resolve the requested id independently of the bounded set of rivals.
        // A proposal id never silently selects an installed namesake.
        let selected = req.payload["routine"].as_str().and_then(|id| {
            let draft = engine
                .drafts
                .0
                .get(id)
                .filter(|d| d.visible_to(&req, self.is_untainted_root(&req)));
            match (active.get(id), draft) {
                (Some(flow), None) => Some((flow.spec.clone(), None)),
                (None, Some(draft)) => Some((draft.spec.clone(), Some(draft.mode))),
                _ => None,
            }
        });
        let job = Job {
            selected,
            zone: self.config.zone,
            history: self.config.history.clone(),
            active: active
                .values()
                .take(MAX_COMPARISONS + 1)
                .map(|f| f.spec.clone())
                .collect(),
            scenes: engine.snapshot.borrow().scenes.clone(),
            access,
        };
        self.stats.simulations_run.fetch_add(1, Ordering::Relaxed);
        jobs.spawn_blocking(move || {
            let _permit = permit;
            let response = job.run(&req);
            Completed {
                req,
                response,
                access: Some(job.access),
            }
        });
    }
}

struct Job {
    selected: Option<(FlowSpec, Option<Mode>)>,
    zone: HomeZone,
    history: Option<Arc<dyn History>>,
    active: Vec<FlowSpec>,
    scenes: Arc<SceneStore>,
    access: PrincipalSession,
}

impl Job {
    fn run(&self, req: &Event) -> Result<(Value, Option<Draft>), String> {
        let mut body = req.payload.clone();
        let mut query = Query::default();
        let mut proposal = None;
        let mut synthetic = None;
        let mut world = SimulationWorld::default();
        let mut options = SimulationOptions::default();
        let spec = match req.schema.as_str() {
            QUERY => {
                query = Query::parse(body)?;
                if let Some(path) = &query.device {
                    return self
                        .explain_device(&query, path, req.timestamp)
                        .map(|v| (v, None));
                }
                self.routine()?
            }
            PROPOSE => {
                let input: Proposal = serde_json::from_value(body).map_err(|e| e.to_string())?;
                if input.reason.trim().is_empty()
                    || input.reason.len() > 512
                    || input.reason.chars().any(char::is_control)
                {
                    return Err("Give a short reason for the proposal.".into());
                }
                if input.mode == Mode::Shadow && !immediate(&input.spec.transform) {
                    return Err("Use pending approval for deferred triggers.".into());
                }
                let spec = input.spec.clone();
                proposal = Some(input);
                spec
            }
            _ => {
                let fields = body
                    .as_object_mut()
                    .ok_or("Expected a simulation request.")?;
                if let Some(w) = fields.remove("window") {
                    query.window = serde_json::from_value(w).map_err(|e| e.to_string())?;
                }
                if fields.remove("routine").is_some() {
                    if fields.contains_key("spec") {
                        return Err("Choose one routine or spec.".into());
                    }
                    fields.insert("spec".into(), json!(self.routine()?));
                }
                if let Some(events) = fields.remove("synthetic_events") {
                    if fields.insert("events".into(), events).is_some() {
                        return Err("Supply one event sequence.".into());
                    }
                }
                let supplied = fields.contains_key("events");
                let input: SimulationRequest =
                    serde_json::from_value(body).map_err(|e| e.to_string())?;
                if input.events.len() > MAX_SIMULATION_EVENTS
                    || input.initial_states.len() > MAX_SIMULATION_EVENTS
                {
                    return Err("Too many simulation inputs.".into());
                }
                if !supplied && (!input.initial_states.is_empty() || !input.scenes.is_empty()) {
                    return Err("Initial states and scenes require synthetic events.".into());
                }
                if supplied {
                    synthetic = Some(input.events);
                }
                world.states = input.initial_states;
                world.scenes = input.scenes;
                options = input.options;
                input.spec
            }
        };
        spec.validate()?;
        if spec.id.len() > 128 || spec.id.chars().any(char::is_control) {
            return Err("Invalid routine id.".into());
        }
        let end = synthetic
            .as_ref()
            .map(|v| {
                v.iter()
                    .map(|e| e.timestamp)
                    .max()
                    .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
            })
            .unwrap_or(query.at.unwrap_or(req.timestamp));
        let historical = synthetic.is_none();
        let mut replay = Replay::new(query.window, end, synthetic.unwrap_or_default());
        if self.active.len() > MAX_COMPARISONS {
            replay.gaps.insert("active_flow_limit".into());
        }
        replay.world = world;
        replay.options = options;
        if replay.world.scenes.is_empty() {
            replay.world.scenes = visible_scenes(&self.access, &self.scenes);
        }
        if !visible(&self.access, &spec, &replay.world) {
            return Err(UNAVAILABLE.into());
        }
        replay.active = self
            .active
            .iter()
            .filter(|s| s.enabled && visible(&self.access, s, &replay.world))
            .cloned()
            .collect();
        for flow in std::iter::once(&spec).chain(&replay.active) {
            for (path, _) in outputs(flow, &replay.world) {
                let id = self.access.resolve_path(&path).ok_or(UNAVAILABLE)?;
                let (hazard, _) = self.access.thing_safety(id).ok_or(UNAVAILABLE)?;
                replay.targets.insert(path.to_string(), (id, hazard));
            }
        }
        if historical {
            self.load(&mut replay, &spec)?;
        }
        let mut report = replay.run(&spec, &self.zone);
        if req.schema.as_str() == QUERY {
            let reason = if let Some((_, Some(mode))) = &self.selected {
                match mode {
                    Mode::Shadow => "shadow_mode_only",
                    Mode::PendingApproval => "pending_approval",
                }
            } else if !spec.enabled {
                "routine_paused"
            } else if report.fire_count > 0 {
                "would_run"
            } else if report
                .simulation
                .suppressed
                .iter()
                .any(|s| s.reason != "route_mismatch")
            {
                "triggers_suppressed"
            } else {
                "no_visible_trigger"
            };
            return Ok((
                json!({"ok":true,"explanation_kind":"why_not","routine_id":spec.id,
                "basis":"replay_of_current_spec","diagnosis":{"reason":reason},
                "routine_name":timing::routine_display_name(&spec),"predicted_fires":report.fire_count,
                "history_gap":report.history_gap,"gaps":report.gaps,
                "window_start":report.window_start,"window_end":report.window_end,
                "near_misses":report.simulation.suppressed.iter().filter(|s|s.reason!="route_mismatch").take(8).collect::<Vec<_>>(),
                "traces":report.simulation.traces.iter().filter(|t|!t.outcome).take(8).collect::<Vec<_>>()}),
                None,
            ));
        }
        if proposal.is_some()
            && (report.verdict["status"] == "unsafe"
                || report.simulation.truncated
                || report.simulation.events_considered == 0
                || report.blast_radius.max_hazard != Some(HazardClass::Normal))
        {
            return Err(
                "A proposal needs recorded events, a bounded replay and safe targets.".into(),
            );
        }
        let simulation = &mut report.simulation;
        let clipped = simulation
            .actions
            .len()
            .max(simulation.traces.len())
            .max(simulation.suppressed.len())
            > MAX_DETAIL;
        simulation.actions.truncate(MAX_DETAIL);
        simulation.traces.truncate(MAX_DETAIL);
        simulation.suppressed.truncate(MAX_DETAIL);
        let mut summary = json!(report);
        summary["details_truncated"] = json!(clipped);
        let Some(input) = proposal else {
            return Ok((summary, None));
        };
        let base = self.active.iter().find(|s| s.id == spec.id).cloned();
        if input.replaces.as_deref() != base.as_ref().map(|s| s.id.as_str()) {
            return Err("A replacement must name the existing routine and keep its id.".into());
        }
        let details = json!({"ok":true,"proposal_id":req.id,"routine_id":spec.id,"mode":input.mode,
            "spec":spec,"reason":input.reason,"replaces":input.replaces,"simulation":summary});
        let mut observed = ObservedStates::new();
        for state in &replay.world.states {
            observed.set(&state.path, &state.schema, state.payload.clone());
        }
        for event in replay
            .events
            .iter()
            .filter(|e| e.timestamp >= report.window_start)
        {
            if spec.conditions.iter().any(|c| reads(c, event)) {
                observed.observe(event);
            }
        }
        let mut scene_ids = vec![];
        if let Some(steps) = flow_script_steps(&spec) {
            collect_scene_ids(steps, &mut scene_ids);
        }
        let scenes = replay
            .world
            .scenes
            .into_iter()
            .filter(|s| scene_ids.contains(&s.id))
            .collect();
        let targets = report
            .blast_radius
            .devices_touched
            .into_iter()
            .map(|path| {
                let id = replay.targets[&path].0;
                (path, id)
            })
            .collect();
        if details.to_string().len() > 65_536 {
            return Err("This draft is too large to keep.".into());
        }
        let draft = Draft {
            shadow: Shadow { observed, ..Shadow::default() },
            targets,
            scenes,
            spec,
            mode: input.mode,
            base,
            access: self.access.clone(),
            details: details.clone(),
            runs: 0,
            recent: timing::RecentRuns::default(),
        };
        Ok((details, Some(draft)))
    }

    fn routine(&self) -> Result<FlowSpec, String> {
        self.selected
            .as_ref()
            .map(|(spec, _)| spec.clone())
            .ok_or(UNAVAILABLE.into())
    }

    fn load(&self, replay: &mut Replay, spec: &FlowSpec) -> Result<(), String> {
        let history = self
            .history
            .as_ref()
            .ok_or("The recorder is unavailable. Supply synthetic events for a dry run.")?;
        let start = replay.window.start(replay.end);
        let flows: Vec<_> = std::iter::once(spec).chain(&replay.active).collect();
        let state = |e: &Event| {
            flows
                .iter()
                .any(|s| s.conditions.iter().any(|c| reads(c, e)))
        };
        let fact = |e: &Event| {
            matches!(e.kind, EventKind::Fact) && self.access.may_replay(e) && !shadow_fact(e)
        };
        let mut waits = vec![];
        for flow in &flows {
            collect_script_wait_targets(flow, &mut waits);
        }
        let since = start
            .checked_sub_signed(chrono::TimeDelta::milliseconds(
                wrath_adapter_sdk::wrath_core::safety::OVERRIDE_MS as i64,
            ))
            .unwrap_or(start);
        let page = history.read(Some(since), replay.end, MAX_SIMULATION_EVENTS, &|e| {
            ((e.provenance().origin == Origin::PhysicalControl
                && replay.targets.values().any(|t| t.0 == e.thing_id))
                || (e.timestamp >= start
                    && (state(e)
                        || flows.iter().any(|s| s.trigger_route.filter.matches(e))
                        || waits.iter().any(|t| t.matches(e.thing_id, &e.path)))))
                && fact(e)
        })?;
        replay.source = "recorder";
        replay.events = page.events;
        if page.truncated {
            replay.gaps.insert("recorder_limit".into());
        }
        // A recorder does not attest uninterrupted uptime or historical leases.
        replay.gaps.insert("continuous_coverage_unverified".into());
        replay.gaps.insert("leases_use_recorded_time".into());
        if flows.iter().any(|f| !f.conditions.is_empty()) {
            let before = history.read(None, start, MAX_SIMULATION_EVENTS, &|e| {
                e.timestamp < start && state(e) && fact(e)
            })?;
            if before.truncated {
                replay.gaps.insert("initial_state_limit".into());
            }
            for event in before.events {
                replay.world.states.push(SimulatedState {
                    path: event.path,
                    schema: event.schema,
                    payload: event.payload,
                });
            }
        }
        Ok(())
    }

    fn explain_device(
        &self,
        query: &Query,
        path: &Path,
        requested: DateTime<Utc>,
    ) -> Result<Value, String> {
        let end = query.at.unwrap_or(requested);
        let start = query.window.start(end);
        let history = self
            .history
            .as_ref()
            .ok_or("The recorder is unavailable.")?;
        let page = history.read(Some(start), end, MAX_SIMULATION_EVENTS, &|e| {
            e.path.as_str() != "/adapters/flow" && self.access.may_replay(e)
        })?;
        let effect = page.events.iter().rev().find(|e| {
            &e.path == path
                && matches!(e.kind, EventKind::Fact)
                && query.event_id.is_none_or(|id| id == e.id)
        });
        let mut result = effect.map_or_else(
            || json!({"ok":true,"history_gap":true,"diagnosis":"no_visible_event"}),
            |e| causality::trace(e, &page.events),
        );
        result["truncated"] = json!(page.truncated);
        if page.truncated {
            result["history_gap"] = json!(true);
        }
        result["window_start"] = json!(start);
        result["window_end"] = json!(end);
        Ok(result)
    }
}

pub(super) fn shadow_fact(e: &Event) -> bool {
    e.schema.as_str() == ROUTINE_RUN_SCHEMA && e.payload["mode"] == "shadow"
}

pub(super) fn visible_scenes(access: &PrincipalSession, store: &SceneStore) -> Vec<SceneSpec> {
    store
        .list()
        .into_iter()
        .filter(|scene| {
            scene
                .entries
                .iter()
                .all(|entry| access.may_receive_at(&entry.target_path, &entry.schema))
        })
        .collect()
}

pub(super) fn visible(access: &PrincipalSession, spec: &FlowSpec, world: &SimulationWorld) -> bool {
    let filter = &spec.trigger_route.filter;
    if let (GrantTarget::ExactPath(path), SchemaPattern::Exact(schema)) =
        (&filter.target, &filter.schema)
    {
        if !access.may_receive_at(path, schema) {
            return false;
        }
    } else if !access.principal().is_root() {
        return false;
    }
    if let Some(steps) = flow_script_steps(spec) {
        let mut ids = vec![];
        collect_scene_ids(steps, &mut ids);
        if !ids
            .iter()
            .all(|id| world.scenes.iter().any(|s| s.id == *id))
        {
            return false;
        }
    }
    spec.conditions.iter().all(|c| match c {
        StateCondition::State { path, schema, .. } => access.may_receive_at(path, schema),
        _ => true,
    }) && outputs(spec, world)
        .iter()
        .all(|(path, schema)| access.may_receive_at(path, schema))
}
