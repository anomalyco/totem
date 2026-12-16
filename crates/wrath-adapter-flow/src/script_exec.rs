//! Live asynchronous executor for multi-step Script actions.
//!
//! [`execute_script`] runs a validated [`ScriptStep`] tree against an abstract
//! [`ScriptHost`], so the whole executor is unit-testable with zero bus access:
//! the production host is implemented on top of `wrath_adapter_sdk::wrath_core::AdapterContext`,
//! while tests inject a fake host plus a [`crate::clock::VirtualFlowClock`].
//!
//! Security invariants enforced here:
//!
//! * **Causality** — every emitted Event is built with `Event::derived_from`, so
//!   `trace_id`, `caused_by` and the remaining `hop_count` of the trigger survive.
//! * **Monotonic provenance** — the accumulated provenance only ever grows via
//!   `merge_parent`. Installer provenance, and the provenance of any Event a
//!   `WaitForEvent` step awaited, taint every later emission. A run can never
//!   launder taint.
//! * **Authoritative identity** — a target `Path` that does not resolve is
//!   skipped and counted as an error; no `ThingId` is ever substituted.
//! * **Bounded everything** — a wall-clock deadline, a total step budget, caps on
//!   retained traces and errors, defensive caps on branches, retry attempts and
//!   nesting depth, and truncated detail/error strings.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
#[cfg(test)]
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use wrath_adapter_sdk::wrath_core::{
    CorrelationId, Event, EventKind, Origin, Path, PrincipalId, Provenance, RejectionReason,
    RouteFilter, SchemaName, ThingId,
};

use crate::clock::FlowClock;
use crate::scene::{build_scene_activation_events, SceneSpec};
use crate::eval::{evaluate_predicate_on_payload, render_string_template, render_template};
use crate::zone::HomeZone;
use crate::script::{
    ScriptStep, MAX_SCRIPT_BACKOFF_MS, MAX_SCRIPT_BRANCHES, MAX_SCRIPT_DELAY_MS,
    MAX_SCRIPT_DEPTH, MAX_SCRIPT_RETRY_ATTEMPTS, MAX_SCRIPT_RUN_MS, MAX_SCRIPT_TOTAL_STEPS,
};
use crate::spec::{MAX_FLOW_REQUEST_DEADLINE_MS, MIN_FLOW_REQUEST_DEADLINE_MS};

/// Maximum retained per-run trace entries.
pub const MAX_SCRIPT_TRACES: usize = 128;

/// Maximum retained per-run error strings.
pub const MAX_SCRIPT_ERRORS: usize = 32;

/// Maximum characters retained in a single trace detail string.
const MAX_TRACE_DETAIL_CHARS: usize = 256;

/// Maximum characters retained in a single error string.
const MAX_ERROR_CHARS: usize = 512;

/// Everything the executor needs from the outside world.
#[async_trait]
pub trait ScriptHost: Send + Sync + 'static {
    /// Injectable monotonic clock driving Delay and Retry backoff.
    fn clock(&self) -> Arc<dyn FlowClock>;

    /// Authoritative Path -> ThingId resolution; None means "not mounted".
    fn resolve_path(&self, path: &Path) -> Option<ThingId>;

    /// Emits a derived Fact.
    fn emit_fact(&self, event: Event) -> Result<(), String>;

    /// Submits a derived correlated Request and awaits the owning adapter's outcome.
    async fn submit_request(&self, event: Event) -> Result<Event, String>;

    /// Awaits the next Event matching `route`, or None on timeout / cancellation.
    async fn wait_for_event(
        &self,
        route: &RouteFilter,
        timeout_ms: u64,
        cancel: &mut watch::Receiver<bool>,
    ) -> Option<Event>;

    /// The stored Scene `id` as it is right now, for `ActivateScene`. Hosts without a
    /// Scene store answer `None`, so the step fails without sending anything.
    fn scene(&self, _id: &str) -> Option<SceneSpec> {
        None
    }
}

/// One bounded observability record for a step that ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptTrace {
    /// Index of the step inside the step list that contains it.
    pub step_index: usize,
    /// Stable lowercase step label.
    pub kind: String,
    /// Bounded human-readable detail.
    pub detail: String,
    /// Monotonic milliseconds since the run started.
    pub at_ms: u64,
    /// Whether the step succeeded.
    pub ok: bool,
}

/// First cause that stopped a script, shared across all its branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStop {
    /// Run cancellation or loss of the cancellation sender.
    Cancelled,
    /// The wall-clock deadline elapsed.
    TimedOut,
    /// The run used its entire step budget.
    BudgetExhausted,
}

/// Result of one Script run.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ScriptRunOutcome {
    /// Payload after the last emitting-free mutation (unchanged by today's steps).
    pub payload: Value,
    /// Provenance accumulated monotonically across the whole run.
    pub provenance: Provenance,
    /// Number of steps the executor started.
    pub steps_executed: usize,
    /// First cause of termination, or none for normal completion.
    pub stop: Option<RunStop>,
    /// Bounded observability records.
    pub traces: Vec<ScriptTrace>,
    /// Bounded error strings.
    pub errors: Vec<String>,
}

/// Truncates `raw` to `max_chars` characters, appending an ellipsis when cut.
fn bound_text(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    let mut out: String = raw.chars().take(max_chars).collect();
    out.push('\u{2026}');
    out
}

/// Branches borrow this context. The executor owns the two bounded output
/// queues and drains them only once all the branch futures have been dropped.
struct RunShared {
    steps_executed: AtomicUsize,
    traces: mpsc::Sender<ScriptTrace>,
    errors: mpsc::Sender<String>,
    stop: OnceLock<RunStop>,
}

impl RunShared {
    fn halt(&self, reason: RunStop) {
        let _ = self.stop.set(reason);
    }

    fn halted(&self) -> bool {
        self.stop.get().is_some()
    }

    fn start_step(&self) -> bool {
        if self.halted() {
            return false;
        }
        if self
            .steps_executed
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |steps| {
                (steps < MAX_SCRIPT_TOTAL_STEPS).then_some(steps + 1)
            })
            .is_err()
        {
            self.halt(RunStop::BudgetExhausted);
            self.push_error(format!("script step budget exhausted ({MAX_SCRIPT_TOTAL_STEPS} steps)"));
            return false;
        }
        true
    }

    fn push_error(&self, message: String) {
        let _ = self.errors.try_send(bound_text(&message, MAX_ERROR_CHARS));
    }
}

pub(crate) fn refusal(response: &Event) -> Option<crate::Refusal> {
    crate::Refusal::of(&response.payload).or_else(|| {
        (response.schema == wrath_adapter_sdk::schemas::adapter_error()).then_some(crate::Refusal::Failed)
    })
}

/// How a single step finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepStatus {
    /// The step succeeded.
    Ok,
    /// The step failed; a `Retry` may try again and a sequence keeps going.
    Failed,
    /// A negative answer blocks dependent steps unless an explicit retry succeeds.
    Refused,
    /// The run must stop (cancelled, timed out or out of budget).
    Stop,
}

/// Outcome of one step: its status plus the provenance it accumulated.
#[derive(Debug, Clone, Copy)]
struct StepResult {
    status: StepStatus,
    provenance: Provenance,
    /// `false` when the step's outcome is UNKNOWN (a submission error or a deadline
    /// timeout): the command may already have been applied, so a `Retry` must not
    /// resend it and risk a double apply.
    retryable: bool,
}

impl StepResult {
    fn new(status: StepStatus, provenance: Provenance) -> Self {
        Self {
            status,
            provenance,
            retryable: true,
        }
    }

    fn unknown(status: StepStatus, provenance: Provenance) -> Self {
        Self {
            status,
            provenance,
            retryable: false,
        }
    }
}

type StepFuture<'a> = Pin<Box<dyn Future<Output = StepResult> + Send + 'a>>;

/// Immutable per-run context shared by every step and branch.
struct RunCtx<'c> {
    host: &'c dyn ScriptHost,
    trigger: &'c Event,
    emitter: &'c PrincipalId,
    extra: &'c [Provenance],
    zone: &'c HomeZone,
    clock: Arc<dyn FlowClock>,
    started_at: Duration,
    deadline: Duration,
    shared: RunShared,
}

impl<'c> RunCtx<'c> {
    fn elapsed_ms(&self) -> u64 {
        let elapsed = self.clock.now().saturating_sub(self.started_at);
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    }

    fn trace(&self, step_index: usize, kind: &str, detail: impl Into<String>, ok: bool) {
        let trace = ScriptTrace {
            step_index,
            kind: kind.to_string(),
            detail: bound_text(&detail.into(), MAX_TRACE_DETAIL_CHARS),
            at_ms: self.elapsed_ms(),
            ok,
        };
        let _ = self.shared.traces.try_send(trace);
    }

    fn error(&self, message: impl Into<String>) {
        self.shared.push_error(message.into());
    }

    fn remaining_ms(&self) -> u64 {
        let remaining = self.deadline.saturating_sub(self.clock.now());
        u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX)
    }
}

/// Builds a derived Event preserving the trigger's causality envelope.
fn build_derived_event(
    ctx: &RunCtx<'_>,
    thing_id: ThingId,
    target_path: &Path,
    schema: &SchemaName,
    body: Value,
    kind: EventKind,
) -> Event {
    Event::derived_from(
        ctx.trigger,
        thing_id,
        target_path.clone(),
        schema.clone(),
        body,
        kind,
        ctx.emitter.clone(),
        Origin::Adapter,
    )
}

/// Monotonically merges the accumulated and installer provenances into `event`.
///
/// Provenance is never rebuilt from scratch: taint can only ever be added.
fn stamp_provenance(ctx: &RunCtx<'_>, event: &mut Event, accumulated: &Provenance) {
    event.inherit_taint(accumulated);
    for extra in ctx.extra {
        event.inherit_taint(extra);
    }
}

/// Sleeps on the host clock until `deadline`, returning `false` when cancelled.
async fn sleep_or_cancel(
    ctx: &RunCtx<'_>,
    deadline: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> bool {
    loop {
        let sleep = ctx.clock.sleep_until(deadline);
        tokio::select! {
            _ = sleep => return true,
            changed = cancel.changed() => {
                // A dropped sender can never signal a future cancellation, so
                // treat it as cancelled instead of spinning on the select.
                if changed.is_err() || *cancel.borrow() {
                    ctx.shared.halt(RunStop::Cancelled);
                    return false;
                }
            }
        }
    }
}

/// Runs a sequence of steps, threading accumulated provenance through them.
///
/// Ordinary failures are recorded. A refused command stops dependent steps,
/// as do cancellation, deadline and budget exhaustion.
fn run_steps<'a, 'c: 'a>(
    ctx: &'a RunCtx<'c>,
    steps: &'a [ScriptStep],
    payload: &'a Value,
    prov: Provenance,
    depth: usize,
    cancel: watch::Receiver<bool>,
) -> StepFuture<'a> {
    Box::pin(async move {
        let mut prov = prov;
        let mut status = StepStatus::Ok;
        for (index, step) in steps.iter().enumerate() {
            let res = run_step(ctx, step, index, payload, prov, depth, cancel.clone()).await;
            prov = prov.merge_parent(&res.provenance);
            match res.status {
                StepStatus::Stop => {
                    return StepResult::new(StepStatus::Stop, prov)
                }
                StepStatus::Refused => return StepResult {
                    status: StepStatus::Refused,
                    provenance: prov,
                    retryable: res.retryable && index == 0,
                },
                StepStatus::Failed => status = StepStatus::Failed,
                StepStatus::Ok => {}
            }
        }
        StepResult::new(status, prov)
    })
}

/// Runs exactly one step, recursing into `Condition` / `Parallel` / `Retry` bodies.
fn run_step<'a, 'c: 'a>(
    ctx: &'a RunCtx<'c>,
    step: &'a ScriptStep,
    index: usize,
    payload: &'a Value,
    prov: Provenance,
    depth: usize,
    cancel: watch::Receiver<bool>,
) -> StepFuture<'a> {
    Box::pin(async move {
        // Pre-step guards, in order: cancellation, budget, wall deadline.
        // A dropped cancellation sender can never signal a future cancellation,
        // so it is treated as cancelled rather than letting the run continue.
        if *cancel.borrow() || cancel.has_changed().is_err() {
            ctx.shared.halt(RunStop::Cancelled);
            return StepResult::new(StepStatus::Stop, prov);
        }
        if !ctx.shared.start_step() {
            return StepResult::new(StepStatus::Stop, prov);
        }
        if ctx.clock.now() >= ctx.deadline {
            ctx.shared.halt(RunStop::TimedOut);
            return StepResult::new(StepStatus::Stop, prov);
        }

        if depth > MAX_SCRIPT_DEPTH {
            let detail = format!(
                "script nesting depth exceeded at {} step {index}",
                step.label()
            );
            ctx.trace(index, step.label(), detail.clone(), false);
            ctx.error(detail);
            return StepResult::new(StepStatus::Failed, prov);
        }

        match step {
            ScriptStep::EmitFact {
                target_path,
                schema,
                payload_override,
                idempotency_key_template,
            } => {
                let Some(thing_id) = ctx.host.resolve_path(target_path) else {
                    let detail = format!("unresolved target path {}", target_path.as_str());
                    ctx.trace(index, step.label(), detail.clone(), false);
                    ctx.error(format!("script emit_fact skipped: {detail}"));
                    return StepResult::new(StepStatus::Failed, prov);
                };
                let body = match payload_override {
                    Some(template) => render_template(template, ctx.trigger, payload),
                    None => payload.clone(),
                };
                let mut event =
                    build_derived_event(ctx, thing_id, target_path, schema, body, EventKind::Fact);
                stamp_provenance(ctx, &mut event, &prov);
                if let Some(template) = idempotency_key_template {
                    event = event.with_idempotency_key(render_string_template(
                        template,
                        ctx.trigger,
                        payload,
                    ));
                }
                match ctx.host.emit_fact(event) {
                    Ok(()) => {
                        ctx.trace(
                            index,
                            step.label(),
                            format!("emitted fact to {}", target_path.as_str()),
                            true,
                        );
                        StepResult::new(StepStatus::Ok, prov)
                    }
                    Err(err) => {
                        let detail = format!("emit_fact failed for {}: {err}", target_path.as_str());
                        ctx.trace(index, step.label(), detail.clone(), false);
                        ctx.error(detail);
                        StepResult::new(StepStatus::Failed, prov)
                    }
                }
            }

            ScriptStep::EmitRequest {
                target_path,
                schema,
                deadline_ms,
                payload_override,
                idempotency_key_template,
            } => {
                let Some(thing_id) = ctx.host.resolve_path(target_path) else {
                    let detail = format!("unresolved target path {}", target_path.as_str());
                    ctx.trace(index, step.label(), detail.clone(), false);
                    ctx.error(format!("script emit_request skipped: {detail}"));
                    return StepResult::new(StepStatus::Failed, prov);
                };
                let body = match payload_override {
                    Some(template) => render_template(template, ctx.trigger, payload),
                    None => payload.clone(),
                };
                // Clamp to the flow request deadline bounds and to the remaining run
                // budget so a single step can never outlive the run.
                let bounded_deadline_ms = (*deadline_ms)
                    .clamp(MIN_FLOW_REQUEST_DEADLINE_MS, MAX_FLOW_REQUEST_DEADLINE_MS)
                    .min(ctx.remaining_ms().max(MIN_FLOW_REQUEST_DEADLINE_MS));
                let kind = EventKind::Request {
                    correlation_id: CorrelationId::mint(),
                    deadline_ms: bounded_deadline_ms,
                };
                let mut event = build_derived_event(ctx, thing_id, target_path, schema, body, kind);
                stamp_provenance(ctx, &mut event, &prov);
                if let Some(template) = idempotency_key_template {
                    event = event.with_idempotency_key(render_string_template(
                        template,
                        ctx.trigger,
                        payload,
                    ));
                }
                // A cancellation signal (or a dropped sender) aborts an in-flight
                // submission instead of letting it outlive the flow.
                let mut cancel = cancel;
                let submitted = tokio::select! {
                    changed = cancel.changed() => {
                        let _ = changed;
                        ctx.shared.halt(RunStop::Cancelled);
                        ctx.trace(
                            index,
                            step.label(),
                            "cancelled before the request completed",
                            false,
                        );
                        return StepResult::new(StepStatus::Stop, prov);
                    }
                    response = ctx.host.submit_request(event) => response,
                };
                match submitted {
                    Ok(response) => match response.kind {
                        EventKind::Response { .. } if refusal(&response).is_some() => {
                            let detail = format!("request refused by {}", target_path.as_str());
                            ctx.trace(index, step.label(), detail.clone(), false);
                            ctx.error(detail);
                            StepResult::new(StepStatus::Refused, prov)
                        }
                        EventKind::Response { .. } => {
                            ctx.trace(
                                index,
                                step.label(),
                                format!("request confirmed for {}", target_path.as_str()),
                                true,
                            );
                            StepResult::new(StepStatus::Ok, prov)
                        }
                        EventKind::Rejection { reason, .. } => {
                            let detail = format!(
                                "request rejected for {}: {reason:?}",
                                target_path.as_str()
                            );
                            ctx.trace(index, step.label(), detail.clone(), false);
                            ctx.error(detail);
                            // A deadline timeout leaves the outcome unknown; a definite
                            // refusal (denied, no route, rate limited) is safe to retry.
                            if matches!(reason, RejectionReason::Timeout) {
                                StepResult::unknown(StepStatus::Failed, prov)
                            } else {
                                StepResult::new(StepStatus::Failed, prov)
                            }
                        }
                        EventKind::Fact | EventKind::Request { .. } => {
                            ctx.trace(
                                index,
                                step.label(),
                                format!("request accepted by {}", target_path.as_str()),
                                true,
                            );
                            StepResult::new(StepStatus::Ok, prov)
                        }
                    },
                    Err(err) => {
                        let detail =
                            format!("submit_request failed for {}: {err}", target_path.as_str());
                        ctx.trace(index, step.label(), detail.clone(), false);
                        ctx.error(detail);
                        // The outcome is unknown: the command may already have been applied.
                        StepResult::unknown(StepStatus::Failed, prov)
                    }
                }
            }

            ScriptStep::Delay { ms } => {
                let mut cancel = cancel;
                // Runtime clamp: a step can never sleep past the documented cap or
                // past the remaining wall-clock budget of the run.
                let bounded_ms = (*ms).min(MAX_SCRIPT_DELAY_MS).min(ctx.remaining_ms());
                if bounded_ms == 0 {
                    ctx.shared.halt(RunStop::TimedOut);
                    ctx.trace(
                        index,
                        step.label(),
                        "delay skipped: run budget exhausted",
                        false,
                    );
                    return StepResult::new(StepStatus::Stop, prov);
                }
                let deadline = ctx
                    .clock
                    .now()
                    .saturating_add(Duration::from_millis(bounded_ms));
                if !sleep_or_cancel(ctx, deadline, &mut cancel).await {
                    return StepResult::new(StepStatus::Stop, prov);
                }
                ctx.trace(index, step.label(), format!("delayed {bounded_ms} ms"), true);
                StepResult::new(StepStatus::Ok, prov)
            }

            ScriptStep::WaitForEvent { route, timeout_ms } => {
                let mut cancel = cancel;
                let effective = (*timeout_ms).min(ctx.remaining_ms());
                match ctx
                    .host
                    .wait_for_event(route, effective, &mut cancel)
                    .await
                {
                    Some(event) => {
                        // An awaited Event taints every later emission.
                        let merged = prov.merge_parent(&event.provenance());
                        ctx.trace(
                            index,
                            step.label(),
                            format!("awaited event {}", event.id),
                            true,
                        );
                        StepResult::new(StepStatus::Ok, merged)
                    }
                    None => {
                        if *cancel.borrow() || cancel.has_changed().is_err() {
                            ctx.shared.halt(RunStop::Cancelled);
                            ctx.trace(index, step.label(), "cancelled while waiting", false);
                            return StepResult::new(StepStatus::Stop, prov);
                        }
                        ctx.trace(index, step.label(), "timed out waiting for an event", false);
                        StepResult::new(StepStatus::Ok, prov)
                    }
                }
            }

            ScriptStep::Condition {
                predicate,
                then_steps,
                else_steps,
            } => {
                let outcome = evaluate_predicate_on_payload(predicate, ctx.trigger, payload, ctx.zone);
                ctx.trace(
                    index,
                    step.label(),
                    format!("predicate evaluated to {outcome}"),
                    true,
                );
                let branch = if outcome { then_steps } else { else_steps };
                let res = run_steps(ctx, branch, payload, prov, depth.saturating_add(1), cancel).await;
                StepResult {
                    status: res.status,
                    provenance: res.provenance,
                    retryable: res.retryable,
                }
            }

            ScriptStep::Parallel { branches } => {
                let selected: &[Vec<ScriptStep>] = if branches.len() > MAX_SCRIPT_BRANCHES {
                    let dropped = branches.len().saturating_sub(MAX_SCRIPT_BRANCHES);
                    ctx.error(format!(
                        "script parallel branches ({}) exceeds cap ({MAX_SCRIPT_BRANCHES}); dropped {dropped}",
                        branches.len()
                    ));
                    &branches[..MAX_SCRIPT_BRANCHES]
                } else {
                    branches.as_slice()
                };
                if selected.is_empty() {
                    ctx.trace(index, step.label(), "parallel declared no branches", false);
                    ctx.error("script parallel declared no branches");
                    return StepResult::new(StepStatus::Failed, prov);
                }
                let mut cancel = cancel;

                // Every branch starts from a clone of the current payload and the
                // current accumulated provenance.
                let branch_payloads: Vec<Value> =
                    selected.iter().map(|_| payload.clone()).collect();
                // The element lifetime is deliberately inferred: branch futures
                // borrow the cloned payloads held by this block.
                let mut slots = Vec::with_capacity(selected.len());
                for (branch, branch_payload) in selected.iter().zip(branch_payloads.iter()) {
                    slots.push(Some(run_steps(
                        ctx,
                        branch,
                        branch_payload,
                        prov,
                        depth.saturating_add(1),
                        cancel.clone(),
                    )));
                }

                let mut results: Vec<StepResult> = Vec::with_capacity(slots.len());
                let mut aborted = false;
                loop {
                    let join = std::future::poll_fn(|cx| {
                        if ctx.shared.halted() {
                            // Abort every outstanding branch by dropping its future.
                            for slot in slots.iter_mut() {
                                *slot = None;
                            }
                            return Poll::Ready(());
                        }
                        let mut pending = false;
                        for slot in slots.iter_mut() {
                            if let Some(fut) = slot {
                                match fut.as_mut().poll(cx) {
                                    Poll::Ready(res) => {
                                        results.push(res);
                                        *slot = None;
                                    }
                                    Poll::Pending => pending = true,
                                }
                            }
                        }
                        // A later branch can halt the run in this poll. An earlier
                        // sleeping branch need not wake before we drop its future.
                        if pending && !ctx.shared.halted() {
                            Poll::Pending
                        } else {
                            Poll::Ready(())
                        }
                    });
                    tokio::select! {
                        _ = join => break,
                        changed = cancel.changed() => {
                            if changed.is_err() || *cancel.borrow() {
                                ctx.shared.halt(RunStop::Cancelled);
                                aborted = true;
                                break;
                            }
                        }
                    }
                }
                if aborted {
                    for slot in slots.iter_mut() {
                        *slot = None;
                    }
                }

                let mut merged = prov;
                let mut any_failed = false;
                let mut refused = false;
                let mut stopped = false;
                for res in &results {
                    merged = merged.merge_parent(&res.provenance);
                    match res.status {
                        StepStatus::Stop => stopped = true,
                        StepStatus::Refused => refused = true,
                        StepStatus::Failed => any_failed = true,
                        StepStatus::Ok => {}
                    }
                }
                if stopped || ctx.shared.halted() {
                    return StepResult::new(StepStatus::Stop, merged);
                }
                ctx.trace(
                    index,
                    step.label(),
                    format!("ran {} branches concurrently", selected.len()),
                    !any_failed && !refused,
                );
                if refused {
                    // Other branches may already have run.
                    return StepResult::unknown(StepStatus::Refused, merged);
                }
                StepResult {
                    status: if any_failed {
                        StepStatus::Failed
                    } else {
                        StepStatus::Ok
                    },
                    provenance: merged,
                    retryable: true,
                }
            }

            ScriptStep::ActivateScene {
                scene_id,
                deadline_ms,
            } => {
                let Some(scene) = ctx.host.scene(scene_id) else {
                    let detail = format!("unknown scene {scene_id}");
                    ctx.trace(index, step.label(), detail.clone(), false);
                    ctx.error(format!("script activate_scene skipped: {detail}"));
                    return StepResult::new(StepStatus::Failed, prov);
                };
                let bounded_deadline_ms = (*deadline_ms)
                    .clamp(MIN_FLOW_REQUEST_DEADLINE_MS, MAX_FLOW_REQUEST_DEADLINE_MS)
                    .min(ctx.remaining_ms().max(MIN_FLOW_REQUEST_DEADLINE_MS));
                // The run's accumulated provenance and the installer's travel into every
                // entry's request, on top of the Scene's own capture provenance.
                let mut extras: Vec<Provenance> = Vec::with_capacity(ctx.extra.len() + 1);
                extras.push(prov);
                extras.extend_from_slice(ctx.extra);
                let resolve = |path: &Path| ctx.host.resolve_path(path);
                let plan = build_scene_activation_events(
                    &scene,
                    ctx.trigger,
                    ctx.emitter,
                    &resolve,
                    &extras,
                    bounded_deadline_ms,
                );
                let total = plan.events.len().saturating_add(plan.unresolved);
                let mut confirmed = 0usize;
                let mut refused = 0usize;
                let mut cancel = cancel;
                for event in plan.events {
                    let submitted = tokio::select! {
                        changed = cancel.changed() => {
                            let _ = changed;
                            ctx.shared.halt(RunStop::Cancelled);
                            ctx.trace(
                                index,
                                step.label(),
                                format!("cancelled while activating scene {scene_id}"),
                                false,
                            );
                            return StepResult::unknown(StepStatus::Stop, prov);
                        }
                        response = ctx.host.submit_request(event) => response,
                    };
                    match submitted {
                        Ok(response) if matches!(response.kind, EventKind::Response { .. }) && refusal(&response).is_some() => {
                            refused += 1;
                            ctx.error(format!("scene {scene_id} request refused by {}", response.path.as_str()));
                        }
                        Ok(response) if matches!(response.kind, EventKind::Response { .. }) => {
                            confirmed = confirmed.saturating_add(1);
                        }
                        Ok(response) => {
                            if let EventKind::Rejection { reason, .. } = &response.kind {
                                ctx.error(format!(
                                    "scene {scene_id} request rejected for {}: {reason:?}",
                                    response.path.as_str()
                                ));
                            }
                        }
                        Err(err) => ctx.error(format!("scene {scene_id} request failed: {err}")),
                    }
                }
                let ok = confirmed == total && total > 0;
                ctx.trace(
                    index,
                    step.label(),
                    format!("activated scene {scene_id}: {confirmed} of {total} confirmed"),
                    ok,
                );
                // A partly applied scene must not be resent by a Retry.
                if ok {
                    StepResult::new(StepStatus::Ok, prov)
                } else if refused > 0 {
                    StepResult {
                        status: StepStatus::Refused,
                        provenance: prov,
                        retryable: refused == total,
                    }
                } else {
                    StepResult::unknown(StepStatus::Failed, prov)
                }
            }

            ScriptStep::Retry {
                max_attempts,
                backoff_ms,
                step: inner_step,
            } => {
                let attempts = (*max_attempts).clamp(1, MAX_SCRIPT_RETRY_ATTEMPTS);
                if attempts != *max_attempts {
                    ctx.error(format!(
                        "script retry max_attempts ({max_attempts}) capped at {MAX_SCRIPT_RETRY_ATTEMPTS}"
                    ));
                }
                let mut cancel = cancel;
                let mut prov = prov;
                let mut status = StepStatus::Failed;
                let bounded_backoff_ms = (*backoff_ms).min(MAX_SCRIPT_BACKOFF_MS);
                for attempt in 1..=attempts {
                    let res = run_step(
                        ctx,
                        inner_step.as_ref(),
                        0,
                        payload,
                        prov,
                        depth.saturating_add(1),
                        cancel.clone(),
                    )
                    .await;
                    prov = prov.merge_parent(&res.provenance);
                    let ok = matches!(res.status, StepStatus::Ok);
                    ctx.trace(
                        index,
                        step.label(),
                        format!(
                            "attempt {attempt}/{attempts} {}",
                            if ok { "succeeded" } else { "failed" }
                        ),
                        ok,
                    );
                    match res.status {
                        StepStatus::Stop => {
                            return StepResult::new(StepStatus::Stop, prov)
                        }
                        StepStatus::Ok => {
                            status = StepStatus::Ok;
                            break;
                        }
                        StepStatus::Failed | StepStatus::Refused => {
                            status = res.status;
                            if !res.retryable {
                                ctx.trace(
                                    index,
                                    step.label(),
                                    "stopped retrying: the previous outcome is unknown",
                                    false,
                                );
                                return StepResult::unknown(status, prov);
                            }
                            if attempt < attempts {
                                let backoff = bounded_backoff_ms.min(ctx.remaining_ms());
                                if backoff == 0 {
                                    ctx.shared.halt(RunStop::TimedOut);
                                    return StepResult::new(StepStatus::Stop, prov);
                                }
                                let deadline = ctx
                                    .clock
                                    .now()
                                    .saturating_add(Duration::from_millis(backoff));
                                if !sleep_or_cancel(ctx, deadline, &mut cancel).await {
                                    return StepResult::new(StepStatus::Stop, prov);
                                }
                            }
                        }
                    }
                }
                StepResult::new(status, prov)
            }
        }
    })
}

/// Runs `steps` sequentially (recursing into branches) and returns the final payload + accumulated provenance.
#[allow(clippy::too_many_arguments)]
pub async fn execute_script(
    host: &dyn ScriptHost,
    steps: &[ScriptStep],
    trigger: &Event,
    payload: Value,
    provenance: Provenance,
    emitter: &PrincipalId,
    extra_provenances: &[Provenance],
    cancel: &mut watch::Receiver<bool>,
    zone: &HomeZone,
) -> ScriptRunOutcome {
    let clock = host.clock();
    let started_at = clock.now();
    let deadline = started_at.saturating_add(Duration::from_millis(MAX_SCRIPT_RUN_MS));

    let mut accumulated = provenance;
    for extra in extra_provenances {
        accumulated = accumulated.merge_parent(extra);
    }

    let (traces, mut trace_rx) = mpsc::channel(MAX_SCRIPT_TRACES);
    let (errors, mut error_rx) = mpsc::channel(MAX_SCRIPT_ERRORS);
    let ctx = RunCtx {
        host,
        trigger,
        emitter,
        extra: extra_provenances,
        zone,
        clock,
        started_at,
        deadline,
        shared: RunShared {
            steps_executed: AtomicUsize::new(0),
            traces,
            errors,
            stop: OnceLock::new(),
        },
    };

    let result = run_steps(&ctx, steps, &payload, accumulated, 0, cancel.clone()).await;
    let final_provenance = accumulated.merge_parent(&result.provenance);

    // Catch cancellation during the last step without overwriting a prior stop.
    if *cancel.borrow() || cancel.has_changed().is_err() {
        ctx.shared.halt(RunStop::Cancelled);
    }

    ScriptRunOutcome {
        payload,
        provenance: final_provenance,
        steps_executed: ctx.shared.steps_executed.into_inner(),
        stop: ctx.shared.stop.into_inner(),
        traces: std::iter::from_fn(|| trace_rx.try_recv().ok()).collect(),
        errors: std::iter::from_fn(|| error_rx.try_recv().ok()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    use serde_json::json;
    use wrath_adapter_sdk::wrath_core::{GrantTarget, PathGlob, RejectionReason, SchemaPattern};

    use crate::clock::VirtualFlowClock;
    use crate::script::MAX_SCRIPT_DELAY_MS;
    use crate::spec::FilterPredicate;

    /// Upper bound on virtual-clock driver rounds before a real-time fallback.
    const MAX_DRIVER_ROUNDS: u32 = 20_000;

    /// Queued outcome for the next `submit_request` call.
    enum RequestOutcome {
        Confirm,
        Refuse(bool),
        Reject(RejectionReason),
        Fail(String),
    }

    struct FakeHost {
        clock: Arc<VirtualFlowClock>,
        mounted: Mutex<Vec<(Path, ThingId)>>,
        facts: Mutex<Vec<Event>>,
        fact_attempts: Mutex<Vec<Event>>,
        requests: Mutex<Vec<Event>>,
        fact_failures: AtomicUsize,
        request_outcomes: Mutex<VecDeque<RequestOutcome>>,
        awaited: Mutex<VecDeque<Event>>,
        scenes: Mutex<Vec<SceneSpec>>,
    }

    impl FakeHost {
        fn new(clock: Arc<VirtualFlowClock>) -> Self {
            Self {
                clock,
                mounted: Mutex::new(Vec::new()),
                facts: Mutex::new(Vec::new()),
                fact_attempts: Mutex::new(Vec::new()),
                requests: Mutex::new(Vec::new()),
                fact_failures: AtomicUsize::new(0),
                request_outcomes: Mutex::new(VecDeque::new()),
                awaited: Mutex::new(VecDeque::new()),
                scenes: Mutex::new(Vec::new()),
            }
        }

        fn mount(&self, raw: &str) {
            self.mounted
                .lock()
                .push((Path::new(raw).unwrap(), ThingId::mint()));
        }

        fn fail_next_facts(&self, count: usize) {
            self.fact_failures.store(count, Ordering::SeqCst);
        }

        fn push_awaited(&self, event: Event) {
            self.awaited.lock().push_back(event);
        }

        fn push_request_outcome(&self, outcome: RequestOutcome) {
            self.request_outcomes.lock().push_back(outcome);
        }

        fn facts(&self) -> Vec<Event> {
            self.facts.lock().clone()
        }

        fn fact_attempts(&self) -> usize {
            self.fact_attempts.lock().len()
        }

        fn requests(&self) -> Vec<Event> {
            self.requests.lock().clone()
        }
    }

    #[async_trait]
    impl ScriptHost for FakeHost {
        fn clock(&self) -> Arc<dyn FlowClock> {
            self.clock.clone()
        }

        fn resolve_path(&self, path: &Path) -> Option<ThingId> {
            self.mounted
                .lock()
                .iter()
                .find(|(mounted, _)| mounted == path)
                .map(|(_, id)| *id)
        }

        fn emit_fact(&self, event: Event) -> Result<(), String> {
            self.fact_attempts.lock().push(event.clone());
            let remaining = self.fact_failures.load(Ordering::SeqCst);
            if remaining > 0 {
                self.fact_failures.store(remaining - 1, Ordering::SeqCst);
                return Err("simulated emit failure".to_string());
            }
            self.facts.lock().push(event);
            Ok(())
        }

        async fn submit_request(&self, event: Event) -> Result<Event, String> {
            self.requests.lock().push(event.clone());
            let outcome = self.request_outcomes.lock().pop_front();
            match outcome {
                Some(RequestOutcome::Fail(err)) => Err(err),
                Some(RequestOutcome::Refuse(adapter_error)) => Ok(Event::response_to(
                    &event,
                    if adapter_error { wrath_adapter_sdk::schemas::adapter_error() } else { event.schema.clone() },
                    if adapter_error { json!({}) } else { json!({"ok":false}) },
                    event.emitter.clone(),
                    Origin::Adapter,
                )),
                Some(RequestOutcome::Reject(reason)) => {
                    let mut rejection = Event::response_to(
                        &event,
                        event.schema.clone(),
                        json!({ "rejected": true }),
                        event.emitter.clone(),
                        Origin::Adapter,
                    );
                    rejection.kind = EventKind::Rejection {
                        correlation_id: event
                            .correlation_id()
                            .unwrap_or_else(CorrelationId::mint),
                        reason,
                    };
                    Ok(rejection)
                }
                Some(RequestOutcome::Confirm) | None => Ok(Event::response_to(
                    &event,
                    event.schema.clone(),
                    json!({ "ok": true }),
                    event.emitter.clone(),
                    Origin::Adapter,
                )),
            }
        }

        fn scene(&self, id: &str) -> Option<SceneSpec> {
            self.scenes.lock().iter().find(|scene| scene.id == id).cloned()
        }

        async fn wait_for_event(
            &self,
            _route: &RouteFilter,
            timeout_ms: u64,
            cancel: &mut watch::Receiver<bool>,
        ) -> Option<Event> {
            let next = self.awaited.lock().pop_front();
            if next.is_some() {
                return next;
            }
            let deadline = self
                .clock
                .now()
                .saturating_add(Duration::from_millis(timeout_ms));
            tokio::select! {
                _ = self.clock.sleep_until(deadline) => None,
                _ = cancel.changed() => None,
            }
        }
    }

    fn path(raw: &str) -> Path {
        Path::new(raw).unwrap()
    }

    fn schema(raw: &str) -> SchemaName {
        SchemaName::parse(raw).unwrap()
    }

    fn emitter() -> PrincipalId {
        PrincipalId::new("/adapters/flow").unwrap()
    }

    fn trigger_event() -> Event {
        Event::fact(
            ThingId::mint(),
            path("/sensors/zone-a"),
            schema("reading@1"),
            json!({ "level": 7 }),
            emitter(),
            Origin::Adapter,
        )
    }

    fn tainted_event() -> Event {
        Event::fact(
            ThingId::mint(),
            path("/sensors/zone-b"),
            schema("reading@1"),
            json!({ "level": 1 }),
            emitter(),
            Origin::ExternalUntrusted,
        )
    }

    fn route() -> RouteFilter {
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/sensors/**").unwrap()),
            SchemaPattern::Exact(schema("reading@1")),
        )
    }

    fn emit_fact(target: &str) -> ScriptStep {
        ScriptStep::EmitFact {
            target_path: path(target),
            schema: schema("valve.state@1"),
            payload_override: None,
            idempotency_key_template: None,
        }
    }

    fn emit_request(target: &str) -> ScriptStep {
        ScriptStep::EmitRequest {
            target_path: path(target),
            schema: schema("valve.set.request@1"),
            deadline_ms: 2_000,
            payload_override: None,
            idempotency_key_template: None,
        }
    }

    async fn tick(clock: &Arc<VirtualFlowClock>) {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        clock.advance(Duration::from_millis(250));
    }

    /// Polls `fut` while advancing the virtual clock so timers make progress.
    async fn drive<F>(clock: &Arc<VirtualFlowClock>, fut: F) -> F::Output
    where
        F: Future,
    {
        let mut fut = Box::pin(fut);
        let mut rounds: u32 = 0;
        loop {
            if rounds >= MAX_DRIVER_ROUNDS {
                return tokio::time::timeout(Duration::from_secs(20), fut)
                    .await
                    .expect("script run did not finish under the virtual clock");
            }
            rounds = rounds.saturating_add(1);
            tokio::select! {
                out = &mut fut => return out,
                _ = tick(clock) => {}
            }
        }
    }

    async fn run(
        host: &FakeHost,
        steps: &[ScriptStep],
        trigger: &Event,
        payload: Value,
        extra: &[Provenance],
    ) -> ScriptRunOutcome {
        let (_tx, mut rx) = watch::channel(false);
        drive(
            &host.clock,
            execute_script(
                host,
                steps,
                trigger,
                payload,
                trigger.provenance(),
                &emitter(),
                extra,
                &mut rx, &crate::zone::HomeZone::System
            ),
        )
        .await
    }

    #[test]
    fn competing_branches_keep_only_the_first_stop() {
        for first in [RunStop::TimedOut, RunStop::BudgetExhausted, RunStop::Cancelled] {
            let shared = RunShared {
                steps_executed: AtomicUsize::new(0),
                traces: mpsc::channel(1).0,
                errors: mpsc::channel(1).0,
                stop: OnceLock::new(),
            };
            shared.halt(first);
            shared.halt(RunStop::Cancelled);
            shared.halt(RunStop::TimedOut);
            shared.halt(RunStop::BudgetExhausted);
            assert!(!shared.start_step());
            assert_eq!(shared.stop.into_inner(), Some(first));
        }
    }

    #[tokio::test]
    async fn delay_advances_the_virtual_clock_and_preserves_causality() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock.clone());
        host.mount("/actuators/valve-1");
        let trigger = trigger_event();
        let steps = vec![ScriptStep::Delay { ms: 5_000 }, emit_fact("/actuators/valve-1")];

        let outcome = run(&host, &steps, &trigger, json!({ "open": true }), &[]).await;

        assert_eq!(outcome.stop, None);
        assert_eq!(outcome.steps_executed, 2);
        assert!(clock.now() >= Duration::from_millis(5_000));
        assert!(outcome.traces.iter().any(|t| t.kind == "delay" && t.ok));

        let facts = host.facts();
        assert_eq!(facts.len(), 1);
        let emitted = &facts[0];
        assert_eq!(emitted.causality.trace_id, trigger.causality.trace_id);
        assert_eq!(emitted.causality.caused_by, Some(trigger.id));
        assert_eq!(emitted.causality.hop_count, trigger.causality.hop_count);
        assert_eq!(emitted.path.as_str(), "/actuators/valve-1");
    }

    #[tokio::test]
    async fn awaited_event_taints_every_later_emission() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        host.mount("/actuators/valve-1");
        let trigger = trigger_event();
        assert!(!trigger.provenance().tainted_by_external);
        host.push_awaited(tainted_event());

        let steps = vec![
            ScriptStep::WaitForEvent {
                route: route(),
                timeout_ms: 5_000,
            },
            emit_fact("/actuators/valve-1"),
        ];
        let outcome = run(&host, &steps, &trigger, json!({}), &[]).await;

        let facts = host.facts();
        assert_eq!(facts.len(), 1);
        assert!(facts[0].provenance().tainted_by_external);
        assert!(outcome.provenance.tainted_by_external);
        assert!(outcome
            .traces
            .iter()
            .any(|t| t.kind == "wait_for_event" && t.ok));
    }

    #[tokio::test]
    async fn condition_runs_then_or_else_branch() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        host.mount("/actuators/valve-1");
        host.mount("/actuators/valve-2");
        let trigger = trigger_event();
        let steps = vec![ScriptStep::Condition {
            predicate: FilterPredicate::FieldEquals {
                pointer: "mode".to_string(),
                value: json!("movie"),
            },
            then_steps: vec![emit_fact("/actuators/valve-1")],
            else_steps: vec![emit_fact("/actuators/valve-2")],
        }];

        let then_outcome = run(&host, &steps, &trigger, json!({ "mode": "movie" }), &[]).await;
        assert!(then_outcome.traces.iter().any(|t| t.kind == "condition"));
        assert_eq!(host.facts().len(), 1);
        assert_eq!(host.facts()[0].path.as_str(), "/actuators/valve-1");

        let else_outcome = run(&host, &steps, &trigger, json!({ "mode": "away" }), &[]).await;
        assert_eq!(else_outcome.stop, None);
        assert_eq!(host.facts().len(), 2);
        assert_eq!(host.facts()[1].path.as_str(), "/actuators/valve-2");
    }

    #[tokio::test]
    async fn a_timeout_finishes_the_join_even_if_an_earlier_branch_is_asleep() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock.clone());
        let trigger = trigger_event();
        let steps = [ScriptStep::Parallel {
            branches: vec![
                vec![ScriptStep::Delay { ms: 5_000 }],
                vec![ScriptStep::Delay { ms: 0 }],
            ],
        }];
        let outcome = run(&host, &steps, &trigger, json!({}), &[]).await;
        assert_eq!(outcome.stop, Some(RunStop::TimedOut));
        assert!(clock.now() < Duration::from_millis(5_000));
    }

    #[tokio::test]
    async fn parallel_runs_every_branch_and_merges_provenance() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        host.mount("/actuators/valve-1");
        host.mount("/actuators/valve-2");
        let trigger = trigger_event();
        host.push_awaited(tainted_event());

        let steps = vec![
            ScriptStep::Parallel {
                branches: vec![
                    vec![ScriptStep::WaitForEvent {
                        route: route(),
                        timeout_ms: 5_000,
                    }],
                    vec![emit_fact("/actuators/valve-1")],
                ],
            },
            emit_fact("/actuators/valve-2"),
        ];
        let outcome = run(&host, &steps, &trigger, json!({}), &[]).await;

        assert_eq!(outcome.stop, None);
        let facts = host.facts();
        assert_eq!(facts.len(), 2);
        let paths: Vec<&str> = facts.iter().map(|ev| ev.path.as_str()).collect();
        assert!(paths.contains(&"/actuators/valve-1"));
        assert!(paths.contains(&"/actuators/valve-2"));

        // The branch that awaited a tainted Event taints the whole run.
        assert!(outcome.provenance.tainted_by_external);
        let later = facts
            .iter()
            .find(|ev| ev.path.as_str() == "/actuators/valve-2")
            .unwrap();
        assert!(later.provenance().tainted_by_external);
        assert!(outcome.traces.iter().any(|t| t.kind == "parallel"));
    }

    #[tokio::test]
    async fn retry_retries_a_failing_step_and_stops_on_success() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock.clone());
        host.mount("/actuators/valve-1");
        host.fail_next_facts(1);
        let trigger = trigger_event();
        let steps = vec![ScriptStep::Retry {
            max_attempts: 3,
            backoff_ms: 10,
            step: Box::new(emit_fact("/actuators/valve-1")),
        }];

        let outcome = run(&host, &steps, &trigger, json!({}), &[]).await;

        assert_eq!(host.fact_attempts(), 2);
        assert_eq!(host.facts().len(), 1);
        let retry_traces: Vec<&ScriptTrace> = outcome
            .traces
            .iter()
            .filter(|t| t.kind == "retry")
            .collect();
        assert_eq!(retry_traces.len(), 2);
        assert!(retry_traces[0].detail.contains("attempt 1"));
        assert!(!retry_traces[0].ok);
        assert!(retry_traces[1].detail.contains("attempt 2"));
        assert!(retry_traces[1].ok);
        assert_eq!(outcome.errors.len(), 1);

        // An always-failing step stops exactly at max_attempts.
        let always_failing = FakeHost::new(clock);
        always_failing.mount("/actuators/valve-1");
        always_failing.fail_next_facts(8);
        let bounded = vec![ScriptStep::Retry {
            max_attempts: 2,
            backoff_ms: 10,
            step: Box::new(emit_fact("/actuators/valve-1")),
        }];
        let bounded_outcome = run(&always_failing, &bounded, &trigger, json!({}), &[]).await;

        assert_eq!(always_failing.fact_attempts(), 2);
        assert!(always_failing.facts().is_empty());
        assert_eq!(bounded_outcome.errors.len(), 2);
        assert_eq!(
            bounded_outcome
                .traces
                .iter()
                .filter(|t| t.kind == "retry")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn unresolved_target_path_is_skipped_and_never_emitted() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        let trigger = trigger_event();
        let steps = vec![emit_fact("/actuators/not-mounted")];

        let outcome = run(&host, &steps, &trigger, json!({}), &[]).await;

        assert!(host.facts().is_empty());
        assert!(host.requests().is_empty());
        assert_eq!(host.fact_attempts(), 0);
        assert_eq!(outcome.errors.len(), 1);
        assert!(outcome.errors[0].contains("unresolved target path"));
        assert!(outcome
            .traces
            .iter()
            .any(|t| !t.ok && t.detail.contains("unresolved target path")));
    }

    #[tokio::test]
    async fn cancellation_stops_a_run_blocked_in_a_long_delay() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        let trigger = trigger_event();
        let steps = vec![ScriptStep::Delay {
            ms: MAX_SCRIPT_DELAY_MS,
        }];
        let (tx, mut rx) = watch::channel(false);
        let run_emitter = emitter();

        let mut fut = Box::pin(execute_script(
            &host,
            &steps,
            &trigger,
            json!({}),
            trigger.provenance(),
            &run_emitter,
            &[],
            &mut rx, &crate::zone::HomeZone::System
        ));
        let mut outcome = None;
        for _ in 0..64 {
            tokio::select! {
                out = &mut fut => {
                    outcome = Some(out);
                    break;
                }
                _ = async {
                    for _ in 0..4 {
                        tokio::task::yield_now().await;
                    }
                    let _ = tx.send(true);
                } => {}
            }
        }
        let outcome = match outcome {
            Some(out) => out,
            None => fut.await,
        };

        assert_eq!(outcome.stop, Some(RunStop::Cancelled));
        assert!(!outcome.traces.iter().any(|t| t.kind == "delay"));
    }

    #[tokio::test]
    async fn worst_case_script_stops_when_the_step_budget_is_exhausted() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        let trigger = trigger_event();
        let branch: Vec<ScriptStep> = (0..40).map(|_| ScriptStep::Delay { ms: 1 }).collect();
        let steps = vec![ScriptStep::Parallel {
            branches: (0..MAX_SCRIPT_BRANCHES).map(|_| branch.clone()).collect(),
        }];

        let outcome = run(&host, &steps, &trigger, json!({}), &[]).await;

        assert_eq!(outcome.stop, Some(RunStop::BudgetExhausted));
        assert_eq!(outcome.steps_executed, MAX_SCRIPT_TOTAL_STEPS);
        assert!(outcome
            .errors
            .iter()
            .any(|e| e.contains("budget exhausted")));
        assert!(outcome.traces.len() <= MAX_SCRIPT_TRACES);
    }

    #[tokio::test]
    async fn extra_provenance_can_never_be_laundered() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        host.mount("/actuators/valve-1");
        let trigger = trigger_event();
        assert!(!trigger.provenance().llm_derived);
        let extra = [Provenance {
            origin: Origin::LlmDerived,
            tainted_by_external: false,
            llm_derived: true,
        }];
        let steps = vec![emit_fact("/actuators/valve-1")];

        let outcome = run(&host, &steps, &trigger, json!({}), &extra).await;

        let facts = host.facts();
        assert_eq!(facts.len(), 1);
        assert!(facts[0].provenance().llm_derived);
        assert!(outcome.provenance.llm_derived);
    }

    #[tokio::test]
    async fn confirmed_and_rejected_requests_are_traced() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock);
        host.mount("/actuators/valve-1");
        let trigger = trigger_event();
        let steps = vec![emit_request("/actuators/valve-1")];

        host.push_request_outcome(RequestOutcome::Confirm);
        let confirmed = run(&host, &steps, &trigger, json!({ "open": true }), &[]).await;
        assert_eq!(host.requests().len(), 1);
        assert!(confirmed.errors.is_empty());
        assert!(confirmed.traces.iter().any(|t| t.ok));

        host.push_request_outcome(RequestOutcome::Fail("bus closed".to_string()));
        let failed = run(&host, &steps, &trigger, json!({ "open": true }), &[]).await;
        assert_eq!(host.requests().len(), 2);
        assert!(failed
            .errors
            .iter()
            .any(|e| e.contains("submit_request failed")));

        host.push_request_outcome(RequestOutcome::Reject(RejectionReason::Denied {
            detail: "policy".to_string(),
        }));
        let rejected = run(&host, &steps, &trigger, json!({ "open": true }), &[]).await;
        assert_eq!(host.requests().len(), 3);
        assert!(rejected
            .errors
            .iter()
            .any(|e| e.contains("request rejected")));
        assert!(rejected
            .traces
            .iter()
            .any(|t| !t.ok && t.detail.contains("Denied")));
    }

    #[tokio::test]
    async fn unsuccessful_responses_fail_both_script_actions() {
        let host = FakeHost::new(Arc::new(VirtualFlowClock::new()));
        host.mount("/den/lamp");
        host.mount("/den/blind");
        host.scenes.lock().push(movie_scene(Origin::Human));
        for step in [emit_request("/den/lamp"), ScriptStep::ActivateScene { scene_id: "scene-movie".into(), deadline_ms: 2000 }] {
            for adapter_error in [true, false] {
                host.push_request_outcome(RequestOutcome::Refuse(adapter_error));
                let steps = [step.clone(), emit_fact("/den/lamp")];
                let result = run(&host, &steps, &trigger_event(), json!({}), &[]).await;
                assert!(host.facts().is_empty());
                assert!(!result.errors.is_empty());
                assert!(result.traces.iter().any(|trace| !trace.ok));
            }
        }
    }

    #[tokio::test]
    async fn an_explicit_retry_can_recover_a_definite_refusal() {
        let host = FakeHost::new(Arc::new(VirtualFlowClock::new()));
        host.mount("/den/lamp");
        host.push_request_outcome(RequestOutcome::Refuse(false));
        let steps = [
            ScriptStep::Retry {
                max_attempts: 2,
                backoff_ms: 10,
                step: Box::new(emit_request("/den/lamp")),
            },
            emit_fact("/den/lamp"),
        ];
        run(&host, &steps, &trigger_event(), json!({}), &[]).await;
        assert_eq!(host.requests().len(), 2);
        assert_eq!(host.facts().len(), 1);
    }

    fn movie_scene(capture_origin: Origin) -> SceneSpec {
        SceneSpec {
            id: "scene-movie".to_string(),
            name: "Movie night".to_string(),
            entries: vec![
                crate::scene::SceneEntry {
                    target_path: path("/den/lamp"),
                    schema: schema("brightness@1"),
                    payload: json!({ "brightness": 0.2 }),
                    provenance: Provenance::from_origin(Origin::Adapter),
                },
                crate::scene::SceneEntry {
                    target_path: path("/den/blind"),
                    schema: schema("cover@1"),
                    payload: json!({ "position": 0.0 }),
                    provenance: Provenance::from_origin(Origin::Adapter),
                },
            ],
            captured_at: None,
            captured_by: Some(PrincipalId::root()),
            capture_provenance: Provenance::from_origin(capture_origin),
        }
    }

    #[tokio::test]
    async fn a_scene_step_sends_the_scenes_current_entries_with_merged_provenance() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock.clone());
        host.mount("/den/lamp");
        host.mount("/den/blind");
        host.scenes.lock().push(movie_scene(Origin::ExternalUntrusted));
        let step = ScriptStep::ActivateScene {
            scene_id: "scene-movie".into(),
            deadline_ms: 2_000,
        };
        let trigger = trigger_event();
        let installer = Provenance::from_origin(Origin::Human);
        let outcome = run(&host, &[step], &trigger, json!({}), &[installer]).await;

        let requests = host.requests();
        assert_eq!(requests.len(), 2, "one request per scene entry");
        assert_eq!(requests[0].path, path("/den/lamp"));
        assert_eq!(requests[0].payload, json!({ "brightness": 0.2 }));
        assert_eq!(requests[1].path, path("/den/blind"));
        for request in &requests {
            assert_eq!(request.emitter, emitter(), "sent by the engine itself");
            assert_eq!(request.causality.trace_id, trigger.causality.trace_id);
            assert!(
                request.provenance().tainted_by_external,
                "the scene's capture taint travels with the routine's requests"
            );
        }
        assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
        assert!(outcome.traces.iter().any(|t| t.kind == "activate_scene" && t.ok));
    }

    #[tokio::test]
    async fn a_scene_step_reads_the_scene_when_it_runs_and_fails_closed_when_it_is_gone() {
        let clock = Arc::new(VirtualFlowClock::new());
        let host = FakeHost::new(clock.clone());
        host.mount("/den/lamp");
        host.mount("/den/blind");
        let step = ScriptStep::ActivateScene {
            scene_id: "scene-movie".into(),
            deadline_ms: 2_000,
        };
        let outcome = run(&host, std::slice::from_ref(&step), &trigger_event(), json!({}), &[]).await;
        assert!(host.requests().is_empty(), "an unknown scene sends nothing");
        assert!(outcome.errors.iter().any(|e| e.contains("unknown scene")));

        // A scene changed after the routine was saved is used as it is now.
        let mut scene = movie_scene(Origin::Human);
        scene.entries.truncate(1);
        scene.entries[0].payload = json!({ "brightness": 0.9 });
        host.scenes.lock().push(scene);
        let _ = run(&host, &[step], &trigger_event(), json!({}), &[]).await;
        let requests = host.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].payload, json!({ "brightness": 0.9 }));
    }
}
