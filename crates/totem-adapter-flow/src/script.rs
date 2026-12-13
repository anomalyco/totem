//! Multi-step Script actions and automation execution modes for declarative Flows.
//!
//! A [`ScriptStep`] is a data-driven, serializable step inside a Flow's transform
//! pipeline (`TransformSpec::Script`). Steps sequence derived emissions, delays,
//! event waits, conditional branches, parallel branches and bounded retries while
//! preserving causality and monotonic provenance across every step.
//!
//! An [`ExecutionMode`] declares how a Flow handles a new trigger while an earlier
//! multi-step Script run is still in flight, with strict caps on queue depth and
//! concurrency so a runaway automation can never exhaust adapter resources.
//!
//! Everything in this module is pure data plus validation: no I/O, no bus access,
//! no clocks. Execution lives in `crate::script_exec` (live) and `crate::simulate`
//! (dry-run replay).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use totem_adapter_sdk::totem_core::{GrantTarget, Path, RouteFilter, SchemaName};

use crate::spec::FilterPredicate;

/// Maximum number of steps in a single top-level Script.
pub const MAX_SCRIPT_STEPS: usize = 64;

/// Maximum nesting depth of Script steps (`Condition`/`Parallel`/`Retry` bodies).
pub const MAX_SCRIPT_DEPTH: usize = 8;

/// Maximum worst-case number of steps a Script may expand to once `Retry`
/// attempts, `Condition` branches and `Parallel` branches are counted.
pub const MAX_SCRIPT_TOTAL_STEPS: usize = 256;

/// Minimum `Delay` duration in milliseconds.
pub const MIN_SCRIPT_DELAY_MS: u64 = 1;

/// Maximum `Delay` duration in milliseconds (1 hour).
pub const MAX_SCRIPT_DELAY_MS: u64 = 3_600_000;

/// Minimum `WaitForEvent` timeout in milliseconds.
pub const MIN_SCRIPT_WAIT_TIMEOUT_MS: u64 = 1;

/// Maximum `WaitForEvent` timeout in milliseconds (1 hour).
pub const MAX_SCRIPT_WAIT_TIMEOUT_MS: u64 = 3_600_000;

/// Maximum `Retry` attempts for a single step.
pub const MAX_SCRIPT_RETRY_ATTEMPTS: u32 = 16;

/// Maximum `Retry` backoff between attempts in milliseconds (1 minute).
pub const MAX_SCRIPT_BACKOFF_MS: u64 = 60_000;

/// Maximum number of branches in a single `Parallel` step.
pub const MAX_SCRIPT_BRANCHES: usize = 8;

/// Maximum queued triggers retained by `ExecutionMode::Queued`.
pub const MAX_QUEUED_DEPTH: usize = 32;

/// Maximum concurrent runs allowed by `ExecutionMode::Parallel`.
pub const MAX_PARALLEL_CONCURRENT: usize = 16;

/// Default queue depth used when a caller does not choose one explicitly.
pub const DEFAULT_QUEUED_DEPTH: usize = 8;

/// Default concurrency used when a caller does not choose one explicitly.
pub const DEFAULT_PARALLEL_CONCURRENT: usize = 4;

/// Maximum wall-clock budget for one Script run in milliseconds (1 hour).
pub const MAX_SCRIPT_RUN_MS: u64 = 3_600_000;

fn default_script_deadline_ms() -> u64 {
    5_000
}

/// How a Flow handles a new trigger while an earlier Script run is still in flight.
///
/// Modes apply to Script runs only: a Flow whose transform contains no
/// `TransformSpec::Script` step processes every trigger independently, exactly as
/// before this type existed (its `Debounce`/`Hold`/`Coalesce` transforms already
/// implement per-key coalescing).
#[derive(utoipa::ToSchema, Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ExecutionMode {
    /// While a run is in flight, further triggers are dropped.
    #[default]
    Single,
    /// A new trigger cancels every in-flight run and starts a fresh one.
    Restart,
    /// Triggers queue behind the in-flight run, up to `max_depth`.
    Queued {
        #[serde(default = "default_queued_depth")]
        max_depth: usize,
    },
    /// Runs execute concurrently, up to `max_concurrent`.
    Parallel {
        #[serde(default = "default_parallel_concurrent")]
        max_concurrent: usize,
    },
}

fn default_queued_depth() -> usize {
    DEFAULT_QUEUED_DEPTH
}

fn default_parallel_concurrent() -> usize {
    DEFAULT_PARALLEL_CONCURRENT
}

impl ExecutionMode {
    /// Validates strict caps on queue depth and concurrency.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Single | Self::Restart => Ok(()),
            Self::Queued { max_depth } => {
                if *max_depth == 0 {
                    return Err("execution mode queued max_depth must be at least 1".to_string());
                }
                if *max_depth > MAX_QUEUED_DEPTH {
                    return Err(format!(
                        "execution mode queued max_depth ({max_depth}) exceeds cap ({MAX_QUEUED_DEPTH})"
                    ));
                }
                Ok(())
            }
            Self::Parallel { max_concurrent } => {
                if *max_concurrent == 0 {
                    return Err(
                        "execution mode parallel max_concurrent must be at least 1".to_string(),
                    );
                }
                if *max_concurrent > MAX_PARALLEL_CONCURRENT {
                    return Err(format!(
                        "execution mode parallel max_concurrent ({max_concurrent}) exceeds cap ({MAX_PARALLEL_CONCURRENT})"
                    ));
                }
                Ok(())
            }
        }
    }

    /// Stable lowercase label used in traces, dry-run reports and UI copy.
    pub fn label(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Restart => "restart",
            Self::Queued { .. } => "queued",
            Self::Parallel { .. } => "parallel",
        }
    }

    /// Bounded queue depth for `Queued`, otherwise `0`.
    pub fn queued_depth(self) -> usize {
        match self {
            Self::Queued { max_depth } => max_depth.min(MAX_QUEUED_DEPTH),
            _ => 0,
        }
    }

    /// Bounded concurrency for `Parallel`, otherwise `1`.
    pub fn parallel_limit(self) -> usize {
        match self {
            Self::Parallel { max_concurrent } => max_concurrent.clamp(1, MAX_PARALLEL_CONCURRENT),
            _ => 1,
        }
    }
}

/// One data-driven step of a multi-step Script.
///
/// Every step that emits preserves the triggering Event's causality (`trace_id`,
/// `caused_by`, remaining `hop_count`) and monotonically merges provenance,
/// including installer provenance and the provenance of any awaited Event.
#[derive(utoipa::ToSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScriptStep {
    /// Submits a derived correlated `Request`; nothing writes another adapter's state.
    EmitRequest {
        target_path: Path,
        schema: SchemaName,
        #[serde(default = "default_script_deadline_ms")]
        deadline_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_override: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key_template: Option<String>,
    },
    /// Emits a derived `Fact`.
    EmitFact {
        target_path: Path,
        schema: SchemaName,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_override: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key_template: Option<String>,
    },
    /// Waits `ms` milliseconds on the engine's injectable monotonic clock.
    Delay { ms: u64 },
    /// Waits for the next Event matching `route`, giving up after `timeout_ms`.
    ///
    /// The awaited Event's provenance is merged monotonically into every later
    /// emission, so waiting on untrusted input can never launder taint.
    WaitForEvent { route: RouteFilter, timeout_ms: u64 },
    /// Runs `then_steps` when `predicate` holds over the current payload, else `else_steps`.
    Condition {
        predicate: FilterPredicate,
        #[serde(default)]
        #[schema(no_recursion)]
        then_steps: Vec<ScriptStep>,
        #[serde(default)]
        #[schema(no_recursion)]
        else_steps: Vec<ScriptStep>,
    },
    /// Runs every branch concurrently and merges their provenances monotonically.
    Parallel { #[schema(no_recursion)] branches: Vec<Vec<ScriptStep>> },
    /// Retries `step` up to `max_attempts` times, sleeping `backoff_ms` between attempts.
    Retry {
        max_attempts: u32,
        #[serde(default)]
        backoff_ms: u64,
        #[schema(no_recursion)]
        step: Box<ScriptStep>,
    },
    /// Activates the stored Scene `scene_id` as it is when this step runs (a reference,
    /// not a copy): one derived Request per entry, sent by the engine's own principal with
    /// the run's provenance plus the Scene's capture provenance merged in, exactly as
    /// `scene.activate.request@1` would send them.
    ActivateScene {
        scene_id: String,
        #[serde(default = "default_script_deadline_ms")]
        deadline_ms: u64,
    },
}

impl ScriptStep {
    /// Returns the emission target path, if this step emits.
    pub fn target_path(&self) -> Option<&Path> {
        match self {
            Self::EmitRequest { target_path, .. } | Self::EmitFact { target_path, .. } => {
                Some(target_path)
            }
            _ => None,
        }
    }

    /// Stable lowercase step label used in traces and dry-run reports.
    pub fn label(&self) -> &'static str {
        match self {
            Self::EmitRequest { .. } => "emit_request",
            Self::EmitFact { .. } => "emit_fact",
            Self::Delay { .. } => "delay",
            Self::WaitForEvent { .. } => "wait_for_event",
            Self::Condition { .. } => "condition",
            Self::Parallel { .. } => "parallel",
            Self::Retry { .. } => "retry",
            Self::ActivateScene { .. } => "activate_scene",
        }
    }

    /// Worst-case number of steps this step can expand to, saturating at
    /// [`MAX_SCRIPT_TOTAL_STEPS`] + 1 so callers can reject over-budget scripts.
    pub fn max_expanded_steps(&self, depth: usize) -> usize {
        if depth > MAX_SCRIPT_DEPTH {
            return MAX_SCRIPT_TOTAL_STEPS.saturating_add(1);
        }
        let nested = match self {
            Self::Condition {
                then_steps,
                else_steps,
                ..
            } => {
                let a = steps_expansion(then_steps, depth + 1);
                let b = steps_expansion(else_steps, depth + 1);
                a.max(b)
            }
            Self::Parallel { branches } => branches
                .iter()
                .map(|branch| steps_expansion(branch, depth + 1))
                .sum::<usize>()
                .saturating_add(1),
            Self::Retry {
                max_attempts, step, ..
            } => {
                let inner = step.max_expanded_steps(depth + 1);
                inner.saturating_mul((*max_attempts).max(1) as usize)
            }
            _ => 1,
        };
        nested.min(MAX_SCRIPT_TOTAL_STEPS.saturating_add(1))
    }

    /// Validates bounds, nesting depth and worst-case expansion for this step.
    pub fn validate(&self, depth: usize) -> Result<(), String> {
        if depth > MAX_SCRIPT_DEPTH {
            return Err(format!(
                "script nesting exceeds maximum depth ({MAX_SCRIPT_DEPTH})"
            ));
        }
        match self {
            Self::EmitRequest {
                target_path,
                deadline_ms,
                ..
            } => {
                if target_path.as_str().trim().is_empty() {
                    return Err("script emit_request target_path must be non-empty".to_string());
                }
                if *deadline_ms < crate::spec::MIN_FLOW_REQUEST_DEADLINE_MS
                    || *deadline_ms > crate::spec::MAX_FLOW_REQUEST_DEADLINE_MS
                {
                    return Err(format!(
                        "script emit_request deadline_ms ({deadline_ms}) must be within [{}, {}]",
                        crate::spec::MIN_FLOW_REQUEST_DEADLINE_MS,
                        crate::spec::MAX_FLOW_REQUEST_DEADLINE_MS
                    ));
                }
                Ok(())
            }
            Self::EmitFact { target_path, .. } => {
                if target_path.as_str().trim().is_empty() {
                    return Err("script emit_fact target_path must be non-empty".to_string());
                }
                Ok(())
            }
            Self::Delay { ms } => {
                if *ms < MIN_SCRIPT_DELAY_MS || *ms > MAX_SCRIPT_DELAY_MS {
                    return Err(format!(
                        "script delay ms ({ms}) must be within [{MIN_SCRIPT_DELAY_MS}, {MAX_SCRIPT_DELAY_MS}]"
                    ));
                }
                Ok(())
            }
            Self::WaitForEvent { timeout_ms, .. } => {
                if *timeout_ms < MIN_SCRIPT_WAIT_TIMEOUT_MS || *timeout_ms > MAX_SCRIPT_WAIT_TIMEOUT_MS
                {
                    return Err(format!(
                        "script wait_for_event timeout_ms ({timeout_ms}) must be within [{MIN_SCRIPT_WAIT_TIMEOUT_MS}, {MAX_SCRIPT_WAIT_TIMEOUT_MS}]"
                    ));
                }
                Ok(())
            }
            Self::Condition {
                predicate,
                then_steps,
                else_steps,
            } => {
                crate::spec::validate_predicate_public(predicate)?;
                for step in then_steps.iter().chain(else_steps.iter()) {
                    step.validate(depth + 1)?;
                }
                Ok(())
            }
            Self::Parallel { branches } => {
                if branches.is_empty() {
                    return Err("script parallel must declare at least one branch".to_string());
                }
                if branches.len() > MAX_SCRIPT_BRANCHES {
                    return Err(format!(
                        "script parallel branches ({}) exceeds cap ({MAX_SCRIPT_BRANCHES})",
                        branches.len()
                    ));
                }
                for branch in branches {
                    if branch.is_empty() {
                        return Err("script parallel branch must declare at least one step".to_string());
                    }
                    for step in branch {
                        step.validate(depth + 1)?;
                    }
                }
                Ok(())
            }
            Self::ActivateScene {
                scene_id,
                deadline_ms,
            } => {
                crate::scene::SceneSpec::validate_identity(scene_id, "scene")?;
                if *deadline_ms < crate::spec::MIN_FLOW_REQUEST_DEADLINE_MS
                    || *deadline_ms > crate::spec::MAX_FLOW_REQUEST_DEADLINE_MS
                {
                    return Err(format!(
                        "script activate_scene deadline_ms ({deadline_ms}) must be within [{}, {}]",
                        crate::spec::MIN_FLOW_REQUEST_DEADLINE_MS,
                        crate::spec::MAX_FLOW_REQUEST_DEADLINE_MS
                    ));
                }
                Ok(())
            }
            Self::Retry {
                max_attempts,
                backoff_ms,
                step,
            } => {
                if *max_attempts == 0 {
                    return Err("script retry max_attempts must be at least 1".to_string());
                }
                if *max_attempts > MAX_SCRIPT_RETRY_ATTEMPTS {
                    return Err(format!(
                        "script retry max_attempts ({max_attempts}) exceeds cap ({MAX_SCRIPT_RETRY_ATTEMPTS})"
                    ));
                }
                if *backoff_ms > MAX_SCRIPT_BACKOFF_MS {
                    return Err(format!(
                        "script retry backoff_ms ({backoff_ms}) exceeds cap ({MAX_SCRIPT_BACKOFF_MS})"
                    ));
                }
                step.validate(depth + 1)
            }
        }
    }
}

fn steps_expansion(steps: &[ScriptStep], depth: usize) -> usize {
    steps
        .iter()
        .map(|step| step.max_expanded_steps(depth))
        .fold(0usize, usize::saturating_add)
}

/// Validates a whole Script: step count, per-step bounds, nesting depth and the
/// worst-case expansion budget.
pub fn validate_script(steps: &[ScriptStep]) -> Result<(), String> {
    if steps.is_empty() {
        return Err("script must declare at least one step".to_string());
    }
    if steps.len() > MAX_SCRIPT_STEPS {
        return Err(format!(
            "script steps ({}) exceeds cap ({MAX_SCRIPT_STEPS})",
            steps.len()
        ));
    }
    for step in steps {
        step.validate(0)?;
    }
    let expanded = steps_expansion(steps, 0);
    if expanded > MAX_SCRIPT_TOTAL_STEPS {
        return Err(format!(
            "script worst-case expansion ({expanded}) exceeds cap ({MAX_SCRIPT_TOTAL_STEPS})"
        ));
    }
    Ok(())
}

/// Collects the target selector of every `WaitForEvent` step declared anywhere in
/// `steps`, so a manager policy can restrict what a Script is allowed to observe.
pub fn collect_wait_targets(steps: &[ScriptStep], out: &mut Vec<GrantTarget>) {
    for step in steps {
        match step {
            ScriptStep::WaitForEvent { route, .. } => out.push(route.target.clone()),
            ScriptStep::Condition {
                then_steps,
                else_steps,
                ..
            } => {
                collect_wait_targets(then_steps, out);
                collect_wait_targets(else_steps, out);
            }
            ScriptStep::Parallel { branches } => {
                for branch in branches {
                    collect_wait_targets(branch, out);
                }
            }
            ScriptStep::Retry { step, .. } => collect_wait_targets(std::slice::from_ref(step), out),
            _ => {}
        }
    }
}

/// `true` when any step in `steps` (at any depth) sends a request, emits a fact or
/// activates a scene.
pub fn steps_act(steps: &[ScriptStep]) -> bool {
    steps.iter().any(|step| match step {
        ScriptStep::EmitRequest { .. }
        | ScriptStep::EmitFact { .. }
        | ScriptStep::ActivateScene { .. } => true,
        ScriptStep::Condition {
            then_steps,
            else_steps,
            ..
        } => steps_act(then_steps) || steps_act(else_steps),
        ScriptStep::Parallel { branches } => branches.iter().any(|branch| steps_act(branch)),
        ScriptStep::Retry { step, .. } => steps_act(std::slice::from_ref(step)),
        ScriptStep::Delay { .. } | ScriptStep::WaitForEvent { .. } => false,
    })
}

/// Collects the id of every Scene a step in `steps` activates.
pub fn collect_scene_ids(steps: &[ScriptStep], out: &mut Vec<String>) {
    for step in steps {
        match step {
            ScriptStep::ActivateScene { scene_id, .. } => out.push(scene_id.clone()),
            ScriptStep::Condition {
                then_steps,
                else_steps,
                ..
            } => {
                collect_scene_ids(then_steps, out);
                collect_scene_ids(else_steps, out);
            }
            ScriptStep::Parallel { branches } => {
                for branch in branches {
                    collect_scene_ids(branch, out);
                }
            }
            ScriptStep::Retry { step, .. } => collect_scene_ids(std::slice::from_ref(step), out),
            _ => {}
        }
    }
}

/// Collects every emission target path declared anywhere in `steps`.
pub fn collect_target_paths(steps: &[ScriptStep], out: &mut Vec<Path>) {
    for step in steps {
        if let Some(path) = step.target_path() {
            out.push(path.clone());
        }
        match step {
            ScriptStep::Condition {
                then_steps,
                else_steps,
                ..
            } => {
                collect_target_paths(then_steps, out);
                collect_target_paths(else_steps, out);
            }
            ScriptStep::Parallel { branches } => {
                for branch in branches {
                    collect_target_paths(branch, out);
                }
            }
            ScriptStep::Retry { step, .. } => collect_target_paths(std::slice::from_ref(step), out),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use totem_adapter_sdk::totem_core::{GrantTarget, SchemaPattern};

    fn path(raw: &str) -> Path {
        Path::new(raw).unwrap()
    }

    fn schema(raw: &str) -> SchemaName {
        SchemaName::parse(raw).unwrap()
    }

    fn route() -> RouteFilter {
        RouteFilter::new(
            GrantTarget::PathGlob(totem_adapter_sdk::totem_core::PathGlob::new("/sensors/**").unwrap()),
            SchemaPattern::Exact(schema("reading@1")),
        )
    }

    #[test]
    fn execution_mode_defaults_and_caps_are_enforced() {
        assert_eq!(ExecutionMode::default(), ExecutionMode::Single);
        assert!(ExecutionMode::Single.validate().is_ok());
        assert!(ExecutionMode::Restart.validate().is_ok());
        assert!(ExecutionMode::Queued { max_depth: 4 }.validate().is_ok());
        assert!(ExecutionMode::Queued { max_depth: 0 }.validate().is_err());
        assert!(ExecutionMode::Queued {
            max_depth: MAX_QUEUED_DEPTH + 1
        }
        .validate()
        .is_err());
        assert!(ExecutionMode::Parallel { max_concurrent: 2 }.validate().is_ok());
        assert!(ExecutionMode::Parallel { max_concurrent: 0 }.validate().is_err());
        assert!(ExecutionMode::Parallel {
            max_concurrent: MAX_PARALLEL_CONCURRENT + 1
        }
        .validate()
        .is_err());
        assert_eq!(ExecutionMode::Queued { max_depth: 3 }.queued_depth(), 3);
        assert_eq!(ExecutionMode::Parallel { max_concurrent: 5 }.parallel_limit(), 5);
        assert_eq!(ExecutionMode::Single.parallel_limit(), 1);
        assert_eq!(ExecutionMode::Restart.label(), "restart");
    }

    #[test]
    fn script_step_serde_round_trips_and_validates_bounds() {
        let steps = vec![
            ScriptStep::Delay { ms: 250 },
            ScriptStep::WaitForEvent {
                route: route(),
                timeout_ms: 1_500,
            },
            ScriptStep::Condition {
                predicate: FilterPredicate::FieldEquals {
                    pointer: "level".to_string(),
                    value: json!(3),
                },
                then_steps: vec![ScriptStep::EmitFact {
                    target_path: path("/alerts/high"),
                    schema: schema("alert@1"),
                    payload_override: None,
                    idempotency_key_template: None,
                }],
                else_steps: vec![ScriptStep::EmitRequest {
                    target_path: path("/actuators/valve"),
                    schema: schema("valve.set.request@1"),
                    deadline_ms: 2_000,
                    payload_override: Some(json!({ "open": false })),
                    idempotency_key_template: Some("valve-{{event.id}}".to_string()),
                }],
            },
            ScriptStep::Parallel {
                branches: vec![
                    vec![ScriptStep::Delay { ms: 10 }],
                    vec![ScriptStep::Delay { ms: 20 }],
                ],
            },
            ScriptStep::Retry {
                max_attempts: 3,
                backoff_ms: 100,
                step: Box::new(ScriptStep::EmitFact {
                    target_path: path("/alerts/retry"),
                    schema: schema("alert@1"),
                    payload_override: None,
                    idempotency_key_template: None,
                }),
            },
        ];

        assert!(validate_script(&steps).is_ok());

        let encoded = serde_json::to_value(&steps).unwrap();
        let decoded: Vec<ScriptStep> = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, steps);

        let mut paths = Vec::new();
        collect_target_paths(&steps, &mut paths);
        assert_eq!(paths.len(), 3);

        // Bounds.
        assert!(validate_script(&[]).is_err());
        assert!(validate_script(&[ScriptStep::Delay { ms: 0 }]).is_err());
        assert!(validate_script(&[ScriptStep::Delay {
            ms: MAX_SCRIPT_DELAY_MS + 1
        }])
        .is_err());
        assert!(validate_script(&[ScriptStep::WaitForEvent {
            route: route(),
            timeout_ms: MAX_SCRIPT_WAIT_TIMEOUT_MS + 1
        }])
        .is_err());
        assert!(validate_script(&[ScriptStep::Retry {
            max_attempts: MAX_SCRIPT_RETRY_ATTEMPTS + 1,
            backoff_ms: 0,
            step: Box::new(ScriptStep::Delay { ms: 5 })
        }])
        .is_err());
        assert!(validate_script(&[ScriptStep::Retry {
            max_attempts: 2,
            backoff_ms: MAX_SCRIPT_BACKOFF_MS + 1,
            step: Box::new(ScriptStep::Delay { ms: 5 })
        }])
        .is_err());
        assert!(validate_script(&[ScriptStep::Parallel { branches: vec![] }]).is_err());
        assert!(validate_script(&[ScriptStep::EmitRequest {
            target_path: path("/actuators/a"),
            schema: schema("cmd@1"),
            deadline_ms: 0,
            payload_override: None,
            idempotency_key_template: None
        }])
        .is_err());
    }

    #[test]
    fn nesting_depth_and_expansion_budget_are_bounded() {
        // Deeply nested conditions must be rejected.
        let mut step = ScriptStep::Delay { ms: 1 };
        for _ in 0..(MAX_SCRIPT_DEPTH + 2) {
            step = ScriptStep::Condition {
                predicate: FilterPredicate::FieldExists {
                    pointer: "x".to_string(),
                },
                then_steps: vec![step],
                else_steps: vec![],
            };
        }
        assert!(validate_script(&[step]).is_err());

        // A retry bomb must be rejected by the worst-case expansion budget.
        let bomb = ScriptStep::Retry {
            max_attempts: MAX_SCRIPT_RETRY_ATTEMPTS,
            backoff_ms: 1,
            step: Box::new(ScriptStep::Parallel {
                branches: (0..MAX_SCRIPT_BRANCHES)
                    .map(|_| vec![ScriptStep::Delay { ms: 1 }; 4])
                    .collect(),
            }),
        };
        assert!(bomb.max_expanded_steps(0) > MAX_SCRIPT_TOTAL_STEPS);
        assert!(validate_script(&[bomb]).is_err());
    }

    #[test]
    fn a_scene_step_is_a_reference_that_validates_and_acts() {
        let step: ScriptStep = serde_json::from_value(json!({
            "kind": "activate_scene",
            "scene_id": "scene-movie"
        }))
        .unwrap();
        assert_eq!(
            step,
            ScriptStep::ActivateScene {
                scene_id: "scene-movie".into(),
                deadline_ms: 5_000
            }
        );
        assert_eq!(step.label(), "activate_scene");
        assert!(step.target_path().is_none());
        assert!(validate_script(std::slice::from_ref(&step)).is_ok());
        assert!(steps_act(std::slice::from_ref(&step)));
        assert!(!steps_act(&[ScriptStep::Delay { ms: 10 }]));

        let mut ids = Vec::new();
        collect_scene_ids(
            &[ScriptStep::Delay { ms: 10 }, step],
            &mut ids,
        );
        assert_eq!(ids, vec!["scene-movie".to_string()]);

        let bad = ScriptStep::ActivateScene {
            scene_id: "no spaces".into(),
            deadline_ms: 5_000,
        };
        assert!(validate_script(&[bad]).is_err());
    }
}
