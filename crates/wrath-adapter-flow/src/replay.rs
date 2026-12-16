//! Bounded comparison of a candidate and the home's enabled routines on one timeline.
//! Route cycles are potential feedback, not evidence that a device echoed a command.
use crate::{
    collect_scene_ids, flow_script_steps, simulate_in_world, FlowSpec, HomeZone, PredictedAction,
    ScriptStep, SimulationOptions, SimulationReport, SimulationWorld,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use wrath_adapter_sdk::wrath_core::{
    safety::{HazardClass, SafetyState, OVERRIDE_MS},
    Event, EventKind, GrantTarget, Origin, Path, SchemaName, ThingId, DEFAULT_HOP_COUNT,
};

const MAX_CONFLICTS: usize = 64;
pub const MAX_COMPARISONS: usize = 64;

#[derive(Debug, Copy, Clone, Default, Deserialize, Serialize)]
pub enum Window {
    #[serde(rename = "24h")]
    Day,
    #[default]
    #[serde(rename = "7d")]
    Week,
    #[serde(skip_deserializing)]
    Interval { start: DateTime<Utc> },
}

impl Window {
    pub fn start(self, end: DateTime<Utc>) -> DateTime<Utc> {
        let days = match self {
            Self::Day => 1,
            Self::Week => 7,
            Self::Interval { start } => return start,
        };
        end.checked_sub_signed(TimeDelta::days(days))
            .unwrap_or(DateTime::<Utc>::MIN_UTC)
    }
}

#[derive(Debug, Serialize)]
pub struct BlastRadius {
    pub devices_touched: Vec<String>,
    pub max_hazard: Option<HazardClass>,
    pub touches_critical: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_fires_per_day: Option<f64>,
}

impl BlastRadius {
    /// Inspection and replay expand the same script branches and stored scenes.
    /// Only a replay has a measured frequency.
    pub(crate) fn project(
        outputs: &[(Path, SchemaName)],
        hazard: impl Fn(&Path) -> Option<HazardClass>,
        avg_fires_per_day: Option<f64>,
    ) -> Self {
        let paths: BTreeSet<_> = outputs.iter().map(|(path, _)| path).collect();
        let max_hazard = paths.iter().filter_map(|path| hazard(path)).max();
        Self {
            devices_touched: paths.into_iter().map(ToString::to_string).collect(),
            max_hazard,
            touches_critical: max_hazard == Some(HazardClass::Critical),
            avg_fires_per_day,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Conflict {
    pub other_routine_id: String,
    pub target_path: String,
    pub conflict_kind: &'static str,
    pub at_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub simulation: SimulationReport,
    pub source: &'static str,
    pub window: Window,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub history_gap: bool,
    pub gaps: Vec<String>,
    pub fire_count: usize,
    pub active_compared: usize,
    pub conflicts: Vec<Conflict>,
    pub blast_radius: BlastRadius,
    pub verdict: serde_json::Value,
}

/// Exact inputs prepared at the shell boundary. Never consult the current state when
/// reconstructing an earlier window. A missing historical reading stays unknown.
pub struct Replay {
    pub window: Window,
    pub end: DateTime<Utc>,
    pub events: Vec<Event>,
    pub world: SimulationWorld,
    pub options: SimulationOptions,
    pub active: Vec<FlowSpec>,
    pub targets: BTreeMap<String, (ThingId, HazardClass)>,
    pub source: &'static str,
    pub gaps: BTreeSet<String>,
}

impl Replay {
    pub fn new(window: Window, end: DateTime<Utc>, events: Vec<Event>) -> Self {
        Self {
            window,
            end,
            events,
            world: SimulationWorld::default(),
            options: Default::default(),
            active: vec![],
            targets: BTreeMap::new(),
            source: "synthetic",
            gaps: BTreeSet::new(),
        }
    }

    /// Run the same interpreter and device lease ledger for the candidate and rivals.
    /// Recorded timestamps approximate elapsed hub time; never use today's live leases.
    fn evaluate(&self, spec: &FlowSpec, events: &[Event], zone: &HomeZone) -> SimulationReport {
        let mut report = simulate_in_world(spec, events, &self.options, &self.world, zone);
        let Some(anchor) = events.iter().map(|e| e.timestamp).min() else {
            return report;
        };
        let first = self
            .window
            .start(self.end)
            .checked_sub_signed(TimeDelta::milliseconds(OVERRIDE_MS as i64))
            .unwrap_or(DateTime::<Utc>::MIN_UTC);
        let elapsed = |ts: DateTime<Utc>| (ts - first).num_milliseconds().max(0) as u64;
        let mut presses: Vec<_> = self
            .events
            .iter()
            .filter(|e| {
                e.timestamp >= first
                    && matches!(e.kind, EventKind::Fact)
                    && e.provenance().origin == Origin::PhysicalControl
            })
            .collect();
        presses.sort_by_key(|e| e.timestamp);
        let mut presses = presses.into_iter().peekable();
        let mut safety = SafetyState::default();
        report.actions.sort_by_key(|a| a.at_ms);
        report.actions.retain(|action| {
            let now = elapsed(anchor).saturating_add(action.at_ms);
            if now > elapsed(self.end) {
                return false;
            }
            while let Some(e) = presses.next_if(|e| elapsed(e.timestamp) <= now) {
                if safety
                    .reported(e, HazardClass::Normal, elapsed(e.timestamp))
                    .is_err()
                {
                    report.truncated = true;
                    return false;
                }
            }
            let blocked = action.kind == "request"
                && self
                    .targets
                    .get(&action.target_path)
                    .is_some_and(|(id, _)| safety.active_override(*id, now).is_some());
            if blocked && self.options.include_suppressed {
                if report.suppressed.len() < crate::MAX_SIMULATION_SUPPRESSED {
                    report.suppressed.push(crate::SuppressedTrigger {
                        at_ms: action.at_ms,
                        event_id: action.trigger_event_id.clone(),
                        reason: "blocked_by_human_override".into(),
                    });
                } else {
                    report.truncated = true;
                }
            }
            !blocked
        });
        report.suppressed.sort_by_key(|s| s.at_ms);
        report
    }

    pub fn run(&self, spec: &FlowSpec, zone: &HomeZone) -> Report {
        let start = self.window.start(self.end);
        let events: Vec<_> = self
            .events
            .iter()
            .filter(|e| {
                (start..=self.end).contains(&e.timestamp) && matches!(e.kind, EventKind::Fact)
            })
            .cloned()
            .collect();
        let mut simulation = self.evaluate(spec, &events, zone);
        let mut gaps = self.gaps.clone();
        let mut others: Vec<_> = self
            .active
            .iter()
            .filter(|f| f.enabled && f.id != spec.id)
            .collect();
        others.sort_by_key(|f| &f.id);
        if others.len() > MAX_COMPARISONS {
            gaps.insert("active_flow_limit".into());
            others.truncate(MAX_COMPARISONS);
        }
        let mut flows = vec![spec];
        flows.extend(&others);
        let outputs: Vec<_> = flows.iter().map(|f| outputs(f, &self.world)).collect();
        let fire_count = simulation
            .actions
            .iter()
            .map(|a| &a.trigger_event_id)
            .collect::<BTreeSet<_>>()
            .len();
        let days = (self.end - start).num_milliseconds().max(1) as f64 / 86_400_000.;
        let blast_radius = BlastRadius::project(
            &outputs[0],
            |path| self.targets.get(path.as_str()).map(|t| t.1),
            Some(fire_count as f64 / days),
        );
        if blast_radius
            .devices_touched
            .iter()
            .any(|p| !self.targets.contains_key(p))
        {
            gaps.insert("target_policy_unknown".into());
        }
        let mut conflicts = Vec::new();
        if spec.enabled {
            if let Some(cycle) = self.cycle(&flows, &outputs) {
                conflicts.push(cycle);
            }
        }
        let mut compared = 0;
        let mut commands = BTreeMap::<_, Vec<_>>::new();
        for action in simulation.actions.iter().filter(|a| a.kind == "request") {
            commands
                .entry((&action.target_path, &action.schema))
                .or_default()
                .push(action);
        }
        for other in others {
            let rival = self.evaluate(other, &events, zone);
            compared += 1;
            if rival.truncated {
                gaps.insert("active_replay_limit".into());
            }
            for action in &rival.actions {
                if action.kind != "request" {
                    continue;
                }
                let Some(candidates) = commands.get(&(&action.target_path, &action.schema)) else {
                    continue;
                };
                if let Some(candidate) = candidates.iter().find(|a| opposite(a, action)) {
                    if conflicts.len() == MAX_CONFLICTS {
                        gaps.insert("conflict_limit".into());
                        break;
                    }
                    conflicts.push(Conflict {
                        other_routine_id: other.id.clone(),
                        target_path: action.target_path.clone(),
                        conflict_kind: "opposite_actuation",
                        at_ms: Some(candidate.at_ms),
                    });
                }
            }
        }
        if simulation.truncated {
            gaps.insert("simulation_limit".into());
        }
        if gaps.iter().any(|s| s.ends_with("_limit")) {
            simulation.truncated = true;
        }
        let unsafe_result = blast_radius.touches_critical
            || conflicts
                .iter()
                .any(|c| c.conflict_kind == "feedback_oscillation");
        let status = if unsafe_result {
            "unsafe"
        } else if !gaps.is_empty()
            || !conflicts.is_empty()
            || blast_radius.max_hazard == Some(HazardClass::ProtectedLoad)
        {
            "warnings"
        } else {
            "clean"
        };
        Report {
            simulation,
            source: self.source,
            window: self.window,
            window_start: start,
            window_end: self.end,
            history_gap: !gaps.is_empty(),
            gaps: gaps.into_iter().collect(),
            fire_count,
            active_compared: compared,
            conflicts,
            blast_radius,
            verdict: serde_json::json!({"status":status}),
        }
    }

    fn cycle(&self, flows: &[&FlowSpec], outputs: &[Vec<(Path, SchemaName)>]) -> Option<Conflict> {
        let mut queue = VecDeque::from([(0usize, 0u8)]);
        let mut visited = BTreeSet::from([0usize]);
        while let Some((index, depth)) = queue.pop_front() {
            if depth >= DEFAULT_HOP_COUNT {
                continue;
            }
            for (path, schema) in &outputs[index] {
                for (next, flow) in flows.iter().enumerate() {
                    let route = &flow.trigger_route.filter;
                    let reaches = match &route.target {
                        GrantTarget::Thing(id) => {
                            self.targets.get(path.as_str()).is_some_and(|t| &t.0 == id)
                        }
                        GrantTarget::ExactPath(target) => path == target,
                        GrantTarget::PathGlob(glob) => glob.matches(path),
                    };
                    if !reaches || !route.schema.matches(schema) {
                        continue;
                    }
                    if next == 0 {
                        return Some(Conflict {
                            other_routine_id: flows[index].id.clone(),
                            target_path: path.to_string(),
                            conflict_kind: "feedback_oscillation",
                            at_ms: None,
                        });
                    }
                    if visited.insert(next) {
                        queue.push_back((next, depth + 1));
                    }
                }
            }
        }
        None
    }
}

// A changed common setting is a conflict. Complementary settings (brightness and
// colour, for instance), repeated commands and facts are not opposites.
fn opposite(a: &PredictedAction, b: &PredictedAction) -> bool {
    if a.at_ms.abs_diff(b.at_ms) > 60_000 {
        return false;
    }
    match (a.payload.as_object(), b.payload.as_object()) {
        (Some(left), Some(right)) => left
            .iter()
            .any(|(key, value)| right.get(key).is_some_and(|r| r != value)),
        _ => a.payload != b.payload,
    }
}

pub(crate) fn outputs(spec: &FlowSpec, world: &SimulationWorld) -> Vec<(Path, SchemaName)> {
    let mut out = Vec::new();
    for action in &spec.emit_actions {
        let (target_path, schema, ..) = action.fields();
        out.push((target_path.clone(), schema.clone()));
    }
    if let Some(steps) = flow_script_steps(spec) {
        let mut ids = vec![];
        collect_scene_ids(steps, &mut ids);
        for scene in world.scenes.iter().filter(|s| ids.contains(&s.id)) {
            out.extend(
                scene
                    .entries
                    .iter()
                    .map(|e| (e.target_path.clone(), e.schema.clone())),
            );
        }
        let mut stack: Vec<_> = steps.iter().collect();
        while let Some(step) = stack.pop() {
            match step {
                ScriptStep::EmitRequest {
                    target_path,
                    schema,
                    ..
                }
                | ScriptStep::EmitFact {
                    target_path,
                    schema,
                    ..
                } => out.push((target_path.clone(), schema.clone())),
                ScriptStep::Retry { step, .. } => stack.push(step),
                ScriptStep::Condition {
                    then_steps,
                    else_steps,
                    ..
                } => stack.extend(then_steps.iter().chain(else_steps)),
                ScriptStep::Parallel { branches } => stack.extend(branches.iter().flatten()),
                _ => {}
            }
        }
    }
    out
}
