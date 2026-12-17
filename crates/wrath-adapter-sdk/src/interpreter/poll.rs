//! Capability-injecting interpreter for a polled adapter.
//!
//! [`PollAdapter`](crate::pure::PollAdapter) describes the world as a pure function of
//! `(state, HTTP response)` and `(state, command)`. This type supplies everything the pure
//! function is not allowed to have: a schedule, an egress broker, a manifest, a principal,
//! bus subscriptions, a Thing registry and the single event loop that owns adapter state.
//!
//! The loop is deliberately not concurrent. A poll and a command never touch state at the
//! same time, and state lives in a local variable rather than a lock. `tokio::select!` only
//! chooses *which* input to process next; each input is folded to completion before the next.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::watch;

use crate::pure::{
    AlgebraError, CommandVerification, HttpSpec, PollAdapter, ThingDelta, ThingKey,
    VerificationAttempt, VerificationStep,
};
use wrath_adapter_vault::{EgressBroker, EgressRequest, EgressResponse, VaultError};
use wrath_core::{
    monotonic_utc_now, Adapter, AdapterContext, AdapterManifest, CoreError, Event, EventKind,
    GrantTarget, PathGlob, PrincipalId, RouteFilter, SchemaName, Subscription,
};

use super::bindings::{HostBindings, PollSchedule};
use crate::health::{publish_health_quietly, HealthReport, HealthTracker};
use super::diff::{key_from_path, DiffEngine};
use super::egress::{build_egress_request as build_request, BaseUrl};
use super::error::RuntimeError;
use super::manifest::{
    adapter_ack_name, adapter_ack_schema, adapter_error_name, adapter_error_schema, build_manifest,
    owned_glob, ManifestSpec,
};

const COMMAND_QUEUE: usize = 64;
const CLOCK_QUEUE: usize = 16;
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ERROR_MESSAGE_CHARS: usize = 512;

/// How a host-side verification of a command's end state ended.
enum Confirmation {
    /// The adapter observed the requested end state.
    Confirmed(Option<serde_json::Value>),
    /// The adapter observed a condition that must stop the operation.
    Failed { code: String, message: String },
    /// The end state was never observed within the declared timeout.
    TimedOut,
    /// The adapter is shutting down, so no answer can be given.
    Aborted,
}

/// A published state change or the result of verifying a command. Only the host
/// observes these events. Payloads can contain private data and must never be logged whole.
pub enum PollObservation<'a> {
    /// A new fact replaced a different value on the same path and schema.
    StateChanged {
        /// Last published value.
        previous: &'a serde_json::Value,
        /// Value just published.
        current: &'a serde_json::Value,
    },
    /// Success or a failure code, without the response body or diagnostic message.
    Confirmation(Result<(), &'a str>),
}

/// Synchronous host callback for one observed device.
pub type PollObserver = fn(&wrath_core::Path, PollObservation<'_>);

/// Runs a [`PollAdapter`] as a standard [`wrath_core::Adapter`].
pub struct PollInterpreter<A: PollAdapter> {
    adapter: A,
    bindings: HostBindings,
    manifest: AdapterManifest,
    egress: Arc<EgressBroker>,
    base: BaseUrl,
    principal: PrincipalId,
    error_schema: SchemaName,
    ready_tx: watch::Sender<bool>,
    observer: Option<PollObserver>,
}

impl<A: PollAdapter> PollInterpreter<A> {
    /// Validates the bindings, assembles the manifest and prepares the base URL.
    ///
    /// No task is spawned and no request is made here; [`Adapter::run`] owns all effects.
    pub fn new(
        adapter: A,
        bindings: HostBindings,
        egress: Arc<EgressBroker>,
    ) -> Result<Self, RuntimeError> {
        let base = BaseUrl::parse(&bindings.base_url)?;
        super::egress::validate_bindings_auth(&bindings)?;

        let clock_glob = match &bindings.schedule {
            PollSchedule::ClockBus { clock_glob } => Some(clock_glob.as_str()),
            PollSchedule::Interval { .. } | PollSchedule::ManualOnly => None,
        };
        // Stale detection publishes `availability@1` on the adapter's own Things, so the
        // manifest may emit (and register) it whenever detection is on.
        let mut manifest_schemas = bindings.schemas.clone();
        if bindings.stale_after_polls.is_some()
            && !manifest_schemas
                .iter()
                .any(|schema| schema.name == crate::schemas::availability())
        {
            manifest_schemas.push(crate::schemas::availability_schema());
        }
        let manifest = build_manifest(ManifestSpec {
            name: &bindings.name,
            version: &bindings.version,
            owned_prefix: &bindings.owned_prefix,
            schemas: &manifest_schemas,
            command_schema: bindings.command_schema.as_ref(),
            auth: Some(&bindings.auth),
            additional_auth: &bindings.additional_auth,
            clock_glob,
            input_route: None,
            egress: bindings.egress_rule.clone(),
        })?;

        let principal = manifest.principal.clone();
        let error_schema = adapter_error_name();
        let (ready_tx, _) = watch::channel(false);

        Ok(Self {
            adapter,
            bindings,
            manifest,
            egress,
            base,
            principal,
            error_schema,
            ready_tx,
            observer: None,
        })
    }

    /// Observe changes synchronously on the interpreter task without a second state cache.
    #[must_use]
    pub fn with_observer(mut self, observer: PollObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Returns the manifest the host will install in the supervisor.
    pub fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    /// Waits until schemas are registered, initial things are mounted and routes are live.
    ///
    /// Returns only after the command subscription exists, so a caller that awaits this can
    /// immediately submit a request without racing the event loop.
    pub async fn wait_ready(&self) -> Result<(), RuntimeError> {
        let mut rx = self.ready_tx.subscribe();
        if *rx.borrow() {
            return Ok(());
        }
        let waited = tokio::time::timeout(READY_TIMEOUT, rx.wait_for(|ready| *ready))
            .await
            .map_err(|_| {
                RuntimeError::transport(format!(
                    "adapter '{}' did not become ready within {READY_TIMEOUT:?}",
                    self.bindings.name
                ))
            })?;
        waited.map_err(|_| {
            RuntimeError::transport(format!(
                "adapter '{}' stopped before becoming ready",
                self.bindings.name
            ))
        })?;
        Ok(())
    }

    /// Turns an adapter's [`HttpSpec`] into the host-side [`EgressRequest`].
    ///
    /// This is public so a host can pre-flight a spec without starting the interpreter. It
    /// performs the full validation and origin lock described in [`super::egress`].
    pub fn build_egress_request(&self, spec: &HttpSpec) -> Result<EgressRequest, RuntimeError> {
        build_request(&self.base, &self.bindings, spec)
    }

    async fn drive(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), RuntimeError> {
        self.register_schemas(&ctx)?;

        let accepted = self.bindings.command_schema.iter().cloned().collect();
        let allowed_emitted = self.bindings.schemas.iter().map(|s| s.name.clone());
        let mut diff = DiffEngine::new(
            self.bindings.owned_prefix.clone(),
            allowed_emitted,
            accepted,
            self.bindings.heartbeat_interval,
        );
        diff.observer = self.observer;
        diff.mount_initial(&ctx, &self.bindings.initial_things)?;

        let owned_glob = owned_glob(&self.bindings.owned_prefix)?;

        let command_sub = self.bindings.command_schema.as_ref().map(|schema| {
            ctx.subscribe(
                RouteFilter::new(
                    GrantTarget::PathGlob(owned_glob),
                    wrath_core::SchemaPattern::Exact(schema.clone()),
                )
                .with_retained(false),
                wrath_core::DeliveryClass::Latest {
                    capacity: COMMAND_QUEUE,
                },
            )
        });

        let clock_sub = match &self.bindings.schedule {
            PollSchedule::ClockBus { clock_glob } => {
                let glob = PathGlob::new(clock_glob).map_err(RuntimeError::Core)?;
                Some(
                    ctx.subscribe_observer(
                        RouteFilter::new(
                            GrantTarget::PathGlob(glob),
                            wrath_core::SchemaPattern::Exact(
                                SchemaName::parse("clock.tick@1")
                                    .expect("static clock schema is valid"),
                            ),
                        )
                        .with_retained(false),
                        wrath_core::DeliveryClass::Latest {
                            capacity: CLOCK_QUEUE,
                        },
                    ),
                )
            }
            PollSchedule::Interval { .. } | PollSchedule::ManualOnly => None,
        };

        // Readiness is signalled only after routes exist and things are mounted.
        self.ready_tx.send_replace(true);

        if *shutdown.borrow() {
            return Ok(());
        }

        let mut state = A::State::default();
        // The task keeps running while the device does not answer, so the connection's
        // health is reported separately: once per change, never once per poll. The hub
        // tells people in plain words; each failed poll is only a debug line here.
        let mut health = HealthTracker::new(&self.bindings.name);
        // Which owned Things each successful poll observed, so one that silently drops out of
        // the answer stops looking live.
        let mut liveness = self.bindings.stale_after_polls.map(Liveness::new);

        let mut first_poll_failed = false;
        if self.bindings.poll_on_start {
            let polled = self
                .poll_once(&ctx, &mut state, &mut diff, &mut liveness, &mut shutdown, None)
                .await;
            first_poll_failed = polled.is_err();
            if let Err(err) = &polled {
                tracing::debug!(
                    adapter = %self.bindings.name,
                    error = %err,
                    "initial poll failed"
                );
            }
            note_poll(&ctx, &mut health, liveness.as_ref(), &polled);
        }

        let mut ticker = match &self.bindings.schedule {
            PollSchedule::Interval { period } => {
                let period = (*period).max(Duration::from_millis(1));
                let mut interval =
                    tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                Some(interval)
            }
            PollSchedule::ClockBus { .. } | PollSchedule::ManualOnly => None,
        };
        // A poll that failed is tried again with the usual backoff (5s, doubling) rather than a
        // whole interval later; never later than the interval, and back to it once one works.
        let mut retry = RetryBackoff::default();
        retry.after_poll(ticker.as_mut(), first_poll_failed);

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
                delivery = recv_optional(command_sub.as_ref()) => {
                    let Some(delivery) = delivery else {
                        break;
                    };
                    if matches!(delivery.event.kind, EventKind::Request { .. }) {
                        self.handle_command(
                            &ctx,
                            &delivery.event,
                            &mut state,
                            &mut diff,
                            &mut shutdown,
                        )
                        .await;
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
                delivery = recv_optional(clock_sub.as_ref()) => {
                    let Some(delivery) = delivery else {
                        break;
                    };
                    let polled = self
                        .poll_once(
                            &ctx,
                            &mut state,
                            &mut diff,
                            &mut liveness,
                            &mut shutdown,
                            Some(&delivery.event),
                        )
                        .await;
                    if let Err(err) = &polled {
                        tracing::debug!(
                            adapter = %self.bindings.name,
                            error = %err,
                            "clock-driven poll failed"
                        );
                    }
                    note_poll(&ctx, &mut health, liveness.as_ref(), &polled);
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
                _ = tick_optional(&mut ticker) => {
                    let polled = self
                        .poll_once(&ctx, &mut state, &mut diff, &mut liveness, &mut shutdown, None)
                        .await;
                    if let Err(err) = &polled {
                        tracing::debug!(
                            adapter = %self.bindings.name,
                            error = %err,
                            "interval poll failed"
                        );
                    }
                    note_poll(&ctx, &mut health, liveness.as_ref(), &polled);
                    retry.after_poll(ticker.as_mut(), polled.is_err());
                }
            }
        }

        Ok(())
    }

    fn register_schemas(&self, ctx: &AdapterContext) -> Result<(), RuntimeError> {
        // A definition that is refused, or defined differently already, stops it with a reason
        // naming it; one the hub refuses but already holds as it is (a host that registered a
        // Critical definition first) is fine.
        crate::definitions::register_definitions(ctx, self.bindings.schemas.iter().cloned())?;

        // Register the built-in non-retained response schemas, tolerating identical/existing
        // registrations by the host. Never auto-register an undeclared command_schema as
        // SafetyClass::Standard; the host must pass the full descriptor via `with_schema`.
        crate::definitions::register_definitions(ctx, [adapter_ack_schema(), adapter_error_schema()])?;

        // `availability@1` for stale detection, unless the adapter declared it itself. A hub
        // that will not take it only loses the per-Thing availability, never the adapter: the
        // degraded health still names what went missing.
        if self.bindings.stale_after_polls.is_some()
            && !self
                .bindings
                .schemas
                .iter()
                .any(|schema| schema.name == crate::schemas::availability())
        {
            if let Err(err) =
                crate::definitions::register_definition(ctx, crate::schemas::availability_schema())
            {
                tracing::debug!(
                    adapter = %self.bindings.name,
                    error = %err,
                    "could not register availability@1 for stale detection"
                );
            }
        }

        Ok(())
    }

    async fn poll_once(
        &self,
        ctx: &AdapterContext,
        state: &mut A::State,
        diff: &mut DiffEngine,
        liveness: &mut Option<Liveness>,
        shutdown: &mut watch::Receiver<bool>,
        trigger: Option<&Event>,
    ) -> Result<(), RuntimeError> {
        if let Some(parent) = trigger {
            if parent.causality.hop_count == 0 {
                tracing::warn!(
                    adapter = %self.bindings.name,
                    "skipping poll triggered by hop-exhausted event"
                );
                return Ok(());
            }
        }
        let spec = self.adapter.poll_spec();
        let request = self.build_egress_request(&spec)?;
        let response = tokio::select! {
            res = self.egress.execute(&self.manifest, request) => res?,
            _ = shutdown.changed() => return Ok(()),
        };
        // When the answer arrived: the moment every Thing in it was last seen.
        let answered_ms = monotonic_utc_now().timestamp_millis();
        let EgressResponse { status, body, .. } = response;

        let (next, deltas) = self.adapter.decode_poll(state, status, &body)?;
        let report = diff.apply(
            ctx,
            &deltas,
            &self.principal,
            self.bindings.origin,
            trigger,
            None,
        );
        for err in &report.errors {
            tracing::warn!(
                adapter = %self.bindings.name,
                error = %err,
                "poll delta apply failed; continuing"
            );
        }
        if report.errors.is_empty() {
            if !self.adapter.has_full_inventory(state) && self.adapter.has_full_inventory(&next) {
                ctx.inventory_complete();
            }
            *state = next;
        }

        // The poll succeeded: every Thing in its answer was observed, whether or not its fact
        // was new. Only a Thing that is mounted counts, so one whose delta failed to apply is
        // not judged.
        if let Some(liveness) = liveness.as_mut() {
            let changes = liveness.observe(&deltas, |key| diff.is_active(key), answered_ms);
            for change in changes {
                self.publish_availability(ctx, diff, &change, trigger);
            }
        }
        Ok(())
    }

    /// Publishes one Thing's `availability@1` change; a failure is logged, never fatal.
    fn publish_availability(
        &self,
        ctx: &AdapterContext,
        diff: &DiffEngine,
        change: &AvailabilityChange,
        trigger: Option<&Event>,
    ) {
        let (key, payload) = match change {
            AvailabilityChange::Up(key) => (key, json!({ "status": "up" })),
            AvailabilityChange::Stale { key, last_seen_ms } => (
                key,
                json!({ "status": "stale", "last_seen_ms": last_seen_ms }),
            ),
        };
        if let Err(err) = diff.emit_host_fact(
            ctx,
            key,
            crate::schemas::availability(),
            payload,
            &self.principal,
            self.bindings.origin,
            trigger,
        ) {
            tracing::debug!(
                adapter = %self.bindings.name,
                thing = %key,
                error = %err,
                "could not publish availability"
            );
        }
    }

    async fn handle_command(
        &self,
        ctx: &AdapterContext,
        request: &Event,
        state: &mut A::State,
        diff: &mut DiffEngine,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        // H1: Never execute side effects for hop-exhausted requests whose reply cannot route.
        if request.causality.hop_count == 0 {
            tracing::warn!(
                adapter = %self.bindings.name,
                path = %request.path,
                "dropping hop-exhausted request before side effects"
            );
            return;
        }

        // H5: Never execute commands whose bus deadline has already expired.
        let Some(remaining) = remaining_request_budget(request) else {
            tracing::warn!(
                adapter = %self.bindings.name,
                path = %request.path,
                "dropping expired request before side effects"
            );
            return;
        };

        let key = match key_from_path(&self.bindings.owned_prefix, &request.path) {
            Ok(key) => key,
            Err(_) => {
                self.respond_error(ctx, request, "invalid_key", "invalid target path");
                return;
            }
        };

        if !diff.is_active(&key) {
            self.respond_error(
                ctx,
                request,
                "unknown_thing",
                "target thing is not mounted or has been removed",
            );
            return;
        }

        let command: A::Command = match serde_json::from_value(request.payload.clone()) {
            Ok(command) => command,
            Err(err) => {
                self.respond_error(ctx, request, "invalid_command", &err.to_string());
                return;
            }
        };

        // The verification plan is a pure function of the command, so it is computed before the
        // command is consumed by `encode_command`. The decoder decides whether to proceed.
        let verification = self.adapter.command_verification(state, &key, &command);

        let spec = match self.adapter.encode_command(state, &key, command) {
            Ok(spec) => spec,
            Err(err) => {
                self.respond_error(ctx, request, algebra_code(&err), &err.to_string());
                return;
            }
        };

        let mut request_egress = match self.build_egress_request(&spec) {
            Ok(req) => req,
            Err(err) => {
                tracing::warn!(
                    adapter = %self.bindings.name,
                    error = %err,
                    "The hub refused to send a command to that address"
                );
                self.respond_error(
                    ctx,
                    request,
                    "http_spec_violation",
                    "adapter request rejected by host policy",
                );
                return;
            }
        };

        // Clamp egress timeout strictly to the remaining request deadline budget.
        let remaining_ms = u64::try_from(remaining.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let bounded_ms = request_egress
            .timeout_ms
            .map(|ms| ms.min(remaining_ms))
            .unwrap_or(remaining_ms);
        request_egress.timeout_ms = Some(bounded_ms.max(1));

        let response = tokio::select! {
            res = self.egress.execute(&self.manifest, request_egress) => match res {
                Ok(response) => response,
                Err(err) => {
                    tracing::warn!(
                        adapter = %self.bindings.name,
                        error = %err,
                        "Could not send a request to the device"
                    );
                    let (code, public_msg) = public_vault_error(&err);
                    self.respond_error(ctx, request, code, public_msg);
                    return;
                }
            },
            _ = shutdown.changed() => return,
        };

        let rejected = !(200..300).contains(&response.status);
        if rejected && verification.is_some() {
            tracing::warn!(
                status = response.status,
                "Device command returned an HTTP error"
            );
        }

        let (next_state, deltas, payload) =
            match self
                .adapter
                .decode_command_response(state, &key, response.status, &response.body)
            {
                Ok(decoded) => decoded,
                Err(err) => {
                    self.respond_error(ctx, request, algebra_code(&err), &err.to_string());
                    return;
                }
            };

        *state = next_state;

        let report = diff.apply(
            ctx,
            &deltas,
            &self.principal,
            self.bindings.origin,
            Some(request),
            None,
        );
        for err in &report.errors {
            tracing::warn!(
                adapter = %self.bindings.name,
                error = %err,
                "Could not publish the change after a command; answering anyway"
            );
        }

        // H4: Echo `request.schema` when returning a typed payload, or use the non-retained
        // `adapter.ack@1` when no payload was supplied so retained state is never poisoned.
        // C1: Always stamp `self.bindings.origin` so external taint is never laundered.
        //
        // A command that declares a verification plan is answered only by the verification:
        // an accepted command is not a performed one, so the reply to the request is whatever
        // the observed end state says — or an explicit failure when it was never observed.
        let payload = match verification {
            None => payload,
            Some(plan) => {
                let outcome = self
                    .confirm_end_state(
                        ctx, state, &key, &plan, request, diff, shutdown, remaining, rejected,
                    )
                    .await;
                if let Some(observe) = self.observer {
                    let result = match &outcome {
                        Confirmation::Confirmed(_) => Ok(()),
                        Confirmation::Failed { code, .. } => Err(code.as_str()),
                        Confirmation::TimedOut => Err("confirmation_timeout"),
                        Confirmation::Aborted => Err("shutdown"),
                    };
                    observe(&request.path, PollObservation::Confirmation(result));
                }
                match outcome {
                    Confirmation::Confirmed(payload) => payload,
                    Confirmation::Failed { code, message } => {
                        self.respond_error(ctx, request, &code, &message);
                        return;
                    }
                    Confirmation::TimedOut => {
                        self.respond_error(
                            ctx,
                            request,
                            "confirmation_timeout",
                            "command was accepted but the requested end state was never observed",
                        );
                        return;
                    }
                    Confirmation::Aborted => return,
                }
            }
        };

        let (schema, payload) = match payload {
            Some(val) => (request.schema.clone(), val),
            None => (adapter_ack_name(), json!({ "ok": true })),
        };
        let response_event = Event::response_to(
            request,
            schema,
            payload,
            self.principal.clone(),
            self.bindings.origin,
        );
        if let Err(err) = ctx.emit(response_event) {
            tracing::warn!(
                adapter = %self.bindings.name,
                error = %err,
                "failed emitting command response; continuing"
            );
        }
    }

    /// Observes the remote state after a command until the adapter confirms the end state,
    /// reports a condition that must stop the operation, or the wait expires.
    ///
    /// The host owns everything the adapter cannot: the delay between attempts, the overall
    /// deadline, the egress rules and the credential. The adapter owns the decision, which is
    /// why a timeout is reported as a failure and never as a success.
    #[allow(clippy::too_many_arguments)]
    async fn confirm_end_state(
        &self,
        ctx: &AdapterContext,
        state: &A::State,
        key: &crate::pure::ThingKey,
        plan: &CommandVerification,
        request: &Event,
        diff: &mut DiffEngine,
        shutdown: &mut watch::Receiver<bool>,
        budget: Duration,
        rejected: bool,
    ) -> Confirmation {
        let interval = Duration::from_millis(plan.interval_ms.max(1));
        let timeout = Duration::from_millis(plan.timeout_ms).min(budget);
        let started = Instant::now();
        let mut index: u32 = 0;

        loop {
            // If the decoder requests verification despite a rejection, check for an
            // already satisfied command immediately. Subsequent reads keep their cadence.
            if !rejected || index > 0 {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = shutdown.changed() => return Confirmation::Aborted,
                }
            }

            let elapsed = started.elapsed();
            if elapsed >= timeout {
                return Confirmation::TimedOut;
            }

            let mut attempt_egress = match self.build_egress_request(&plan.spec) {
                Ok(req) => req,
                Err(err) => {
                    tracing::warn!(
                        adapter = %self.bindings.name,
                        error = %err,
                        "The hub refused to check a command at that address"
                    );
                    return Confirmation::Failed {
                        code: "http_spec_violation".to_string(),
                        message: "verification request rejected by host policy".to_string(),
                    };
                }
            };
            let remaining_ms = u64::try_from(timeout.saturating_sub(elapsed).as_millis())
                .unwrap_or(u64::MAX)
                .max(1);
            attempt_egress.timeout_ms = Some(
                attempt_egress
                    .timeout_ms
                    .map(|ms| ms.min(remaining_ms))
                    .unwrap_or(remaining_ms)
                    .max(1),
            );

            let response = tokio::select! {
                res = self.egress.execute(&self.manifest, attempt_egress) => match res {
                    Ok(response) => response,
                    // The final read can exhaust the confirmation budget before the next
                    // loop check. A shorter transport timeout remains an egress failure.
                    Err(VaultError::Timeout { timeout_ms }) if timeout_ms == remaining_ms => {
                        return Confirmation::TimedOut;
                    }
                    Err(err) => {
                        let (code, message) = public_vault_error(&err);
                        return Confirmation::Failed {
                            code: code.to_string(),
                            message: message.to_string(),
                        };
                    }
                },
                _ = shutdown.changed() => return Confirmation::Aborted,
            };

            let attempt = VerificationAttempt {
                index,
                elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            };
            let step = match self.adapter.decode_verification(
                state,
                key,
                plan,
                attempt,
                response.status,
                &response.body,
            ) {
                Ok(step) => step,
                Err(err) => {
                    return Confirmation::Failed {
                        code: algebra_code(&err).to_string(),
                        message: err.to_string(),
                    };
                }
            };

            let (deltas, outcome) = match step {
                VerificationStep::Pending { deltas } => (deltas, None),
                VerificationStep::Confirmed { deltas, payload } => {
                    (deltas, Some(Confirmation::Confirmed(payload)))
                }
                VerificationStep::Failed {
                    deltas,
                    code,
                    message,
                } => (
                    deltas,
                    Some(Confirmation::Failed {
                        code: safe_message(&code),
                        message: safe_message(&message),
                    }),
                ),
            };

            let mut publish = |batch: &[ThingDelta]| {
                diff.apply(
                    ctx,
                    batch,
                    &self.principal,
                    self.bindings.origin,
                    Some(request),
                    None,
                )
            };
            let mut report = publish(&deltas);
            // A rejection overturned by a fresh read needs a fact even when the normal
            // change filter suppressed an identical snapshot. Never repeat a changed fact.
            if rejected
                && matches!(outcome, Some(Confirmation::Confirmed(_)))
                && report.emitted.is_empty()
                && report.errors.is_empty()
            {
                if let Some(ThingDelta::Upsert { schemas, state, .. }) =
                    deltas.into_iter().find(|delta| delta.key() == key)
                {
                    if let Some(schema) = schemas.into_iter().next() {
                        report = publish(&[ThingDelta::Emit {
                            key: key.clone(),
                            schema,
                            payload: state,
                        }]);
                    }
                }
            }
            for err in &report.errors {
                tracing::warn!(
                    adapter = %self.bindings.name,
                    error = %err,
                    "verification delta apply failed; continuing"
                );
            }

            if let Some(outcome) = outcome {
                return outcome;
            }
            index = index.saturating_add(1);
        }
    }

    fn respond_error(&self, ctx: &AdapterContext, request: &Event, code: &str, message: &str) {
        let payload = json!({
            "ok": false,
            "code": code,
            "message": safe_message(message),
        });
        // C1: Preserve adapter origin (e.g. ExternalUntrusted) on error responses too.
        let event = Event::response_to(
            request,
            self.error_schema.clone(),
            payload,
            self.principal.clone(),
            self.bindings.origin,
        );
        if let Err(err) = ctx.emit(event) {
            tracing::warn!(
                adapter = %self.bindings.name,
                error = %err,
                "failed emitting error response; continuing"
            );
        }
    }
}

#[async_trait]
impl<A: PollAdapter> Adapter for PollInterpreter<A> {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.drive(ctx, shutdown)
            .await
            .map_err(RuntimeError::into_core)
    }
}

/// Publishes the connection's health when a poll changed it: `degraded`, naming them, while a
/// successful poll leaves some Things stale.
fn note_poll(
    ctx: &AdapterContext,
    health: &mut HealthTracker,
    liveness: Option<&Liveness>,
    polled: &Result<(), RuntimeError>,
) {
    let report = match polled {
        Ok(()) => match liveness.and_then(Liveness::stale_reason) {
            Some(reason) => {
                let adapter = ctx.manifest().name.clone();
                health.record(HealthReport::degraded(adapter, reason))
            }
            None => health.succeeded(),
        },
        Err(err) => health.failed(err.to_string()),
    };
    if let Some(report) = report {
        publish_health_quietly(ctx, &report);
    }
}

/// Awaits the next delivery, or never resolves when the interpreter has no such route.
async fn recv_optional(sub: Option<&Subscription>) -> Option<wrath_core::Delivery> {
    match sub {
        Some(sub) => sub.recv().await,
        None => std::future::pending().await,
    }
}

/// Most stale Things named in one health reason; the rest are counted.
const MAX_NAMED_STALE: usize = 5;

/// What a poll changed about one Thing's availability.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AvailabilityChange {
    /// Observed again, or for the first time this run.
    Up(ThingKey),
    /// Missing from enough successful polls in a row; last observed at `last_seen_ms`.
    Stale { key: ThingKey, last_seen_ms: i64 },
}

/// The last successful poll that observed a Thing.
#[derive(Debug, Clone, Copy)]
struct Sighting {
    /// Number of the successful poll, counting from 1.
    poll: u64,
    /// Unix milliseconds of that poll.
    at_ms: i64,
}

/// Tracks, per owned Thing, which successful poll last observed it (pure: no clock, no bus).
///
/// A Thing is judged only once a successful poll has *observed* it: an `Upsert` at its key.
/// From then on an `Upsert` or an `Emit` at the key observes it again. Freshness is per
/// observation, never per emitted fact, so a device whose unchanged state is deduplicated is
/// still live. A `Remove` stops judging the Thing: it is gone, not stale.
#[derive(Debug)]
struct Liveness {
    /// Successful polls in a row a Thing may be missing from.
    after: u64,
    /// Successful polls so far.
    polls: u64,
    /// Things being judged, with their last sighting.
    seen: BTreeMap<ThingKey, Sighting>,
    /// What was last published for each Thing: `true` for up, `false` for stale.
    published: BTreeMap<ThingKey, bool>,
}

impl Liveness {
    fn new(after: u32) -> Self {
        Self {
            after: u64::from(after.max(1)),
            polls: 0,
            seen: BTreeMap::new(),
            published: BTreeMap::new(),
        }
    }

    /// Folds one successful poll's `deltas` in, observed at `now_ms`. `mounted` says whether
    /// a key is a live, mounted Thing after the deltas applied. Returns what changed, in order.
    fn observe(
        &mut self,
        deltas: &[ThingDelta],
        mounted: impl Fn(&ThingKey) -> bool,
        now_ms: i64,
    ) -> Vec<AvailabilityChange> {
        self.polls = self.polls.saturating_add(1);
        let sighting = Sighting {
            poll: self.polls,
            at_ms: now_ms,
        };
        let mut changes = Vec::new();
        for delta in deltas {
            let key = match delta {
                ThingDelta::Upsert { key, .. } => key,
                ThingDelta::Emit { key, .. } if self.seen.contains_key(key) => key,
                ThingDelta::Emit { .. } => continue,
                ThingDelta::Remove { key } => {
                    self.seen.remove(key);
                    continue;
                }
            };
            if !mounted(key) {
                continue;
            }
            self.seen.insert(key.clone(), sighting);
            if self.published.get(key) != Some(&true) {
                self.published.insert(key.clone(), true);
                changes.push(AvailabilityChange::Up(key.clone()));
            }
        }
        for (key, last) in &self.seen {
            let missed = self.polls.saturating_sub(last.poll);
            if missed >= self.after && self.published.get(key) != Some(&false) {
                self.published.insert(key.clone(), false);
                changes.push(AvailabilityChange::Stale {
                    key: key.clone(),
                    last_seen_ms: last.at_ms,
                });
            }
        }
        changes
    }

    /// Why the adapter is degraded, naming the stale Things, or `None` when none is.
    fn stale_reason(&self) -> Option<String> {
        let stale: Vec<&ThingKey> = self
            .seen
            .keys()
            .filter(|key| self.published.get(*key) == Some(&false))
            .collect();
        if stale.is_empty() {
            return None;
        }
        let mut names: Vec<&str> = stale
            .iter()
            .take(MAX_NAMED_STALE)
            .map(|key| key.as_str())
            .collect();
        let more = stale.len().saturating_sub(MAX_NAMED_STALE);
        let more = (more > 0).then(|| format!("and {more} more"));
        if let Some(more) = more.as_deref() {
            names.push(more);
        }
        let devices = if stale.len() == 1 { "device" } else { "devices" };
        let polls = if self.after == 1 {
            "the last poll".to_string()
        } else {
            format!("the last {} polls", self.after)
        };
        Some(format!(
            "{} {devices} not reported in {polls}: {}",
            stale.len(),
            names.join(", ")
        ))
    }
}

/// First wait after a failed interval poll; it doubles after each failure in a row.
const RETRY_INITIAL: Duration = Duration::from_secs(5);

/// When an interval poll is tried again after it failed.
#[derive(Debug, Default)]
struct RetryBackoff {
    /// The next wait after a failure, or `None` while polls work.
    next: Option<Duration>,
}

impl RetryBackoff {
    /// Brings the next tick forward after a failed poll, or lets the interval run as usual
    /// after one that worked.
    fn after_poll(&mut self, ticker: Option<&mut tokio::time::Interval>, failed: bool) {
        let Some(ticker) = ticker else {
            return;
        };
        if !failed {
            self.next = None;
            return;
        }
        let period = ticker.period();
        let wait = self.next.unwrap_or(RETRY_INITIAL).min(period);
        self.next = Some(wait.saturating_mul(2));
        if wait < period {
            ticker.reset_after(wait);
        }
    }
}

/// Ticks the interval, or never resolves when the interpreter is not interval-driven.
async fn tick_optional(ticker: &mut Option<tokio::time::Interval>) {
    match ticker {
        Some(ticker) => {
            ticker.tick().await;
        }
        None => std::future::pending().await,
    }
}

/// Computes remaining wall-clock budget for a `Request`, or `None` if already expired.
pub(crate) fn remaining_request_budget(request: &Event) -> Option<Duration> {
    let EventKind::Request { deadline_ms, .. } = request.kind else {
        return None;
    };
    let delta = chrono::Duration::milliseconds(i64::try_from(deadline_ms).unwrap_or(i64::MAX));
    let deadline = request.timestamp + delta;
    let remaining = deadline - monotonic_utc_now();
    remaining.to_std().ok().filter(|d| !d.is_zero())
}

/// Maps internal vault/egress errors to coarse, non-sensitive bus error codes and messages
/// so secret names, adapter principals, resolved IPs, and upstream URLs never leak on the bus.
fn public_vault_error(err: &VaultError) -> (&'static str, &'static str) {
    match err {
        VaultError::SsrfBlocked { .. } | VaultError::ManifestHostDenied { .. } => (
            "egress_denied",
            "outbound request blocked by host egress policy",
        ),
        VaultError::Timeout { .. } => ("egress_timeout", "outbound request timed out"),
        VaultError::ResponseTooLarge { .. } => (
            "response_too_large",
            "upstream response exceeded host size limit",
        ),
        VaultError::SecretNotFound { .. }
        | VaultError::ManifestSecretDenied { .. }
        | VaultError::SecretExpired { .. }
        | VaultError::SecretHostDenied { .. }
        | VaultError::SecretKindMismatch { .. }
        | VaultError::InvalidPlaceholder(_)
        | VaultError::OAuthRefreshFailed { .. } => (
            "auth_unavailable",
            "host credential unavailable for outbound request",
        ),
        _ => ("egress_failed", "outbound request failed"),
    }
}

fn algebra_code(err: &AlgebraError) -> &'static str {
    match err {
        AlgebraError::UnsupportedCommand { .. } => "unsupported_command",
        AlgebraError::UnknownThing { .. } => "unknown_thing",
        AlgebraError::UnexpectedStatus { .. } => "unexpected_status",
        AlgebraError::Decode { .. } => "decode_failed",
        AlgebraError::Encode { .. } => "encode_failed",
        AlgebraError::InvalidKey { .. }
        | AlgebraError::InvalidSchemaTag { .. }
        | AlgebraError::InvalidHttpSpec { .. } => "invalid_command",
    }
}

/// Truncates an error message so a hostile upstream cannot flood a response payload.
fn safe_message(message: &str) -> String {
    let mut out: String = message
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect();
    if message.chars().count() > MAX_ERROR_MESSAGE_CHARS {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use crate::pure::{AlgebraError, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey};
    use crate::testing::TestHarness;
    use axum::extract::State;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde::Deserialize;
    use serde_json::{json, Value};
    use wrath_adapter_vault::{EgressBroker, VaultStore};
    use wrath_core::{EgressRule, EventKind, Schema, SchemaName};

    use super::*;

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    struct PollState {
        polls: u64,
    }

    #[derive(Debug, Deserialize)]
    struct Door {
        id: String,
        open: bool,
    }

    #[derive(Debug, Deserialize)]
    struct Command {
        action: String,
    }

    struct TestPoller;

    impl PollAdapter for TestPoller {
        type State = PollState;
        type Command = Command;

        fn poll_spec(&self) -> HttpSpec {
            HttpSpec::get("/doors")
        }

        fn decode_poll(
            &self,
            state: &Self::State,
            status: u16,
            body: &[u8],
        ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
            if status != 200 {
                return Err(AlgebraError::UnexpectedStatus {
                    status,
                    message: "poll failed".to_string(),
                });
            }
            let envelope: Value =
                serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                    message: err.to_string(),
                })?;
            let doors: Vec<Door> =
                serde_json::from_value(envelope["doors"].clone()).map_err(|err| {
                    AlgebraError::Decode {
                        message: err.to_string(),
                    }
                })?;
            let next = PollState {
                polls: state.polls + 1,
            };
            let deltas = doors
                .into_iter()
                .map(|door| ThingDelta::Upsert {
                    key: ThingKey::new(format!("doors/{}", door.id)).expect("key"),
                    schemas: vec![SchemaTag::new("door.state@1").expect("tag")],
                    state: json!({ "open": door.open }),
                })
                .collect();
            Ok((next, deltas))
        }

        fn encode_command(
            &self,
            _state: &Self::State,
            key: &ThingKey,
            cmd: Self::Command,
        ) -> Result<HttpSpec, AlgebraError> {
            let id = key
                .as_str()
                .strip_prefix("doors/")
                .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
            HttpSpec::post_json(
                format!("/doors/{id}/command"),
                &json!({ "action": cmd.action }),
            )
        }
    }

    #[derive(Default)]
    struct ServerState {
        polls: AtomicUsize,
        commands: AtomicUsize,
    }

    async fn start_server() -> (String, Arc<ServerState>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(ServerState::default());
        let app = Router::new()
            .route(
                "/doors",
                get(|State(state): State<Arc<ServerState>>| async move {
                    state.polls.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "doors": [{ "id": "bay-1", "open": true }] }))
                }),
            )
            .route(
                "/doors/{id}/command",
                post(
                    |State(state): State<Arc<ServerState>>, Json(body): Json<Value>| async move {
                        state.commands.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "ok": true, "action": body["action"] }))
                    },
                ),
            )
            .with_state(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, state, task)
    }

    fn state_schema() -> Schema {
        Schema::new(
            SchemaName::parse("door.state@1").expect("schema"),
            json!({ "type": "object", "required": ["open"] }),
        )
    }

    fn bindings(base: String, command_schema: SchemaName) -> HostBindings {
        HostBindings::new(
            "poll-test",
            "/test",
            base,
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.0/8".to_string()],
            },
        )
        .expect("bindings")
        .with_schema(state_schema())
        .with_schema(Schema::new(
            command_schema.clone(),
            json!({ "type": "object" }),
        ))
        .with_command_schema(command_schema)
        .with_initial_thing(
            ThingKey::new("doors/bay-1").expect("key"),
            vec![SchemaTag::new("door.state@1").expect("tag")],
        )
        .with_schedule(PollSchedule::ManualOnly)
    }

    #[tokio::test]
    async fn a_failed_poll_is_tried_again_with_the_usual_backoff_not_a_whole_interval_later() {
        // The device does not answer the first poll, then does.
        let state = Arc::new(ServerState::default());
        let app = Router::new()
            .route(
                "/doors",
                get(|State(state): State<Arc<ServerState>>| async move {
                    if state.polls.fetch_add(1, Ordering::SeqCst) == 0 {
                        return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Ok(Json(json!({ "doors": [{ "id": "bay-1", "open": true }] })))
                }),
            )
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let _server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let harness = TestHarness::new();
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let bindings = bindings(base, SchemaName::parse("door.command@1").expect("schema"))
            .with_schedule(PollSchedule::Interval { period: Duration::from_secs(600) });
        let interpreter = Arc::new(PollInterpreter::new(TestPoller, bindings, broker).expect("interpreter"));
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");

        // The first poll failed; the next comes after the usual first backoff (5s), long before
        // the ten-minute interval.
        let fact = harness
            .next_fact_matching(
                "/test/doors/bay-1",
                SchemaName::parse("door.state@1").expect("schema"),
                Duration::from_secs(15),
            )
            .await
            .expect("polled again after the backoff");
        assert_eq!(fact.payload, json!({ "open": true }));
        assert_eq!(state.polls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_built_in_definition_defined_differently_stops_it_with_its_name() {
        let harness = TestHarness::new();
        let ack = adapter_ack_schema();
        harness
            .register_schema(Schema::new(ack.name.clone(), json!({"type": "object", "description": "another version"})))
            .expect("the other version registers");
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let interpreter = Arc::new(
            PollInterpreter::new(
                TestPoller,
                bindings("http://127.0.0.1:9".to_string(), SchemaName::parse("door.command@1").expect("schema")),
                broker,
            )
            .expect("interpreter"),
        );
        let handle = harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        // It stops instead of running half working.
        let reason = loop {
            match harness.supervisor().status(&handle.principal) {
                Some(wrath_core::AdapterStatus::Failed { message }) => break message,
                Some(wrath_core::AdapterStatus::Running | wrath_core::AdapterStatus::Starting) => {
                    tokio::task::yield_now().await;
                }
                other => panic!("expected a failure, got {other:?}"),
            }
        };
        assert!(reason.contains(&format!("{} messages differently", ack.name)), "{reason}");
    }

    #[tokio::test]
    async fn poll_mounts_things_answers_commands_and_correlates_errors() {
        let (base, server, _task) = start_server().await;
        let harness = TestHarness::new();
        let command_schema = SchemaName::parse("door.command@1").expect("schema");
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let interpreter = Arc::new(
            PollInterpreter::new(TestPoller, bindings(base, command_schema.clone()), broker)
                .expect("interpreter"),
        );

        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");

        let fact = harness
            .next_fact_matching(
                "/test/doors/bay-1",
                SchemaName::parse("door.state@1").expect("schema"),
                Duration::from_secs(5),
            )
            .await
            .expect("initial poll fact");
        assert_eq!(fact.payload["open"], true);

        let response = harness
            .request(
                "/test/doors/bay-1",
                command_schema.clone(),
                json!({ "action": "open" }),
            )
            .await
            .expect("command response");
        assert!(matches!(response.kind, EventKind::Response { .. }));
        assert_eq!(response.schema, command_schema);
        assert!(
            response.provenance().tainted_by_external,
            "external command responses must preserve external taint"
        );
        assert_eq!(response.payload["ok"], true);
        assert_eq!(response.payload["action"], "open");
        assert!(server.commands.load(Ordering::SeqCst) >= 1);

        harness
            .register_thing(
                "/test/ghost",
                vec![SchemaName::parse("door.state@1").expect("schema")],
                Vec::new(),
            )
            .expect("register ghost path");

        let error = harness
            .request(
                "/test/ghost",
                SchemaName::parse("door.command@1").expect("schema"),
                json!({ "action": "open" }),
            )
            .await
            .expect("does-not-exist path is still routed by glob");
        assert_eq!(error.schema, adapter_error_name());
        assert_eq!(error.payload["ok"], false);
        assert_eq!(error.payload["code"], "unknown_thing");
        assert!(!error.payload["message"]
            .as_str()
            .unwrap_or_default()
            .contains("secret://"));
    }

    #[tokio::test]
    async fn a_device_that_does_not_answer_is_reported_disconnected_then_running() {
        // Nothing listens on this port.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base = format!("http://{}", closed.local_addr().expect("addr"));
        drop(closed);
        let harness = TestHarness::new();
        let command_schema = SchemaName::parse("door.command@1").expect("schema");
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let interpreter = Arc::new(
            PollInterpreter::new(TestPoller, bindings(base, command_schema.clone()), broker)
                .expect("interpreter"),
        );
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");
        let health = harness
            .next_fact_matching("/test/connection", SchemaName::adapter_health(), Duration::from_secs(5))
            .await
            .expect("health is published");
        assert_eq!(health.payload["adapter"], "poll-test");
        assert_eq!(health.payload["status"], "disconnected");
        assert!(health.payload["reason"].as_str().is_some_and(|reason| !reason.is_empty()));

        let (base, _server, _task) = start_server().await;
        let harness = TestHarness::new();
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let interpreter = Arc::new(
            PollInterpreter::new(TestPoller, bindings(base, command_schema), broker).expect("interpreter"),
        );
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        let health = harness
            .next_fact_matching("/test/connection", SchemaName::adapter_health(), Duration::from_secs(5))
            .await
            .expect("health is published");
        assert_eq!(health.payload["status"], "running");
    }

    #[tokio::test]
    async fn invalid_command_payload_is_answered_with_correlated_error() {
        let (base, _server, _task) = start_server().await;
        let harness = TestHarness::new();
        let command_schema = SchemaName::parse("door.command@1").expect("schema");
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let interpreter = Arc::new(
            PollInterpreter::new(TestPoller, bindings(base, command_schema.clone()), broker)
                .expect("interpreter"),
        );
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");

        let error = harness
            .request(
                "/test/doors/bay-1",
                command_schema,
                json!({ "not_an_action": 1 }),
            )
            .await
            .expect("error response");
        assert_eq!(error.schema, adapter_error_name());
        assert_eq!(error.payload["code"], "invalid_command");
    }

    #[test]
    fn interpreter_rejects_raw_secret_material_and_bad_base_urls() {
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let command_schema = SchemaName::parse("door.command@1").expect("schema");

        let raw = bindings(
            "https://api.example.com".to_string(),
            command_schema.clone(),
        )
        .with_auth(crate::AuthInjection::BearerSecret {
            secret_handle: "not-a-handle".to_string(),
        });
        assert!(
            PollInterpreter::new(TestPoller, raw, Arc::clone(&broker)).is_err(),
            "raw token must be rejected"
        );

        let mut bad_base = bindings("https://api.example.com".to_string(), command_schema);
        bad_base.base_url = "ftp://api.example.com".to_string();
        assert!(
            PollInterpreter::new(TestPoller, bad_base, broker).is_err(),
            "non-http base URL must be rejected"
        );
    }

    #[test]
    fn algebra_errors_map_to_stable_codes() {
        let key = ThingKey::new("doors/bay-1").expect("key");
        assert_eq!(
            algebra_code(&AlgebraError::UnknownThing { key }),
            "unknown_thing"
        );
        assert_eq!(
            algebra_code(&AlgebraError::UnsupportedCommand {
                message: "no".to_string()
            }),
            "unsupported_command"
        );
    }
}

#[cfg(test)]
mod verification_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use axum::extract::State;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde::Deserialize;
    use serde_json::{json, Value};
    use tokio::net::TcpListener;
    use wrath_adapter_vault::{EgressBroker, VaultStore};
    use wrath_core::{EgressRule, EventKind, Schema, SchemaName};

    use crate::interpreter::{AuthInjection, HostBindings, PollInterpreter, PollSchedule};
    use crate::pure::{
        AlgebraError, CommandVerification, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey,
        VerificationAttempt, VerificationStep,
    };
    use crate::testing::TestHarness;

    /// A command payload for the toy barrier.
    #[derive(Debug, Deserialize)]
    struct Command {
        action: String,
    }

    /// A barrier whose command is only ever answered by the observation the host brings back.
    struct VerifyingPoller;

    impl PollAdapter for VerifyingPoller {
        type State = ();
        type Command = Command;

        fn poll_spec(&self) -> HttpSpec {
            HttpSpec::get("/doors")
        }

        fn decode_poll(
            &self,
            _state: &Self::State,
            _status: u16,
            _body: &[u8],
        ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
            Ok(((), Vec::new()))
        }

        fn encode_command(
            &self,
            _state: &Self::State,
            key: &ThingKey,
            cmd: Self::Command,
        ) -> Result<HttpSpec, AlgebraError> {
            let id = key
                .as_str()
                .strip_prefix("doors/")
                .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
            HttpSpec::post_json(format!("/doors/{id}/command"), &json!({ "action": cmd.action }))
        }

        fn command_verification(
            &self,
            _state: &Self::State,
            _key: &ThingKey,
            cmd: &Self::Command,
        ) -> Option<CommandVerification> {
            Some(CommandVerification {
                spec: HttpSpec::get("/doors"),
                interval_ms: 20,
                timeout_ms: 2_000,
                context: cmd.action.clone(),
            })
        }

        fn decode_verification(
            &self,
            _state: &Self::State,
            key: &ThingKey,
            plan: &CommandVerification,
            _attempt: VerificationAttempt,
            _status: u16,
            body: &[u8],
        ) -> Result<VerificationStep, AlgebraError> {
            let value: Value = serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                message: err.to_string(),
            })?;
            let door = value["doors"]
                .as_array()
                .and_then(|doors| doors.first())
                .cloned()
                .ok_or_else(|| AlgebraError::Decode {
                    message: "no door in response".to_string(),
                })?;
            let state = door["state"].as_str().unwrap_or_default().to_string();
            let delta = ThingDelta::Upsert {
                key: key.clone(),
                schemas: vec![SchemaTag::new("door.state@1").expect("tag")],
                state: json!({ "state": state }),
            };

            if door["fault"].as_bool() == Some(true) {
                return Ok(VerificationStep::Failed {
                    deltas: vec![delta],
                    code: "obstruction".to_string(),
                    message: "the toy barrier reported a fault".to_string(),
                });
            }
            if state == plan.context {
                return Ok(VerificationStep::Confirmed {
                    deltas: vec![delta],
                    payload: Some(json!({ "state": state, "confirmed": true })),
                });
            }
            Ok(VerificationStep::Pending { deltas: vec![delta] })
        }
    }

    #[derive(Default)]
    struct ServerState {
        commands: AtomicUsize,
        reads: AtomicUsize,
        /// Observations the status endpoint returns, in order; the last one repeats.
        script: std::sync::Mutex<Vec<Value>>,
    }

    async fn start_server(script: Vec<Value>) -> (String, Arc<ServerState>) {
        let state = Arc::new(ServerState {
            script: std::sync::Mutex::new(script),
            ..ServerState::default()
        });
        let app = Router::new()
            .route(
                "/doors",
                get(|State(state): State<Arc<ServerState>>| async move {
                    let index = state.reads.fetch_add(1, Ordering::SeqCst);
                    let script = state
                        .script
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let door = script
                        .get(index.min(script.len().saturating_sub(1)))
                        .cloned()
                        .unwrap_or_else(|| json!({ "id": "bay-1", "state": "open" }));
                    Json(json!({ "doors": [door] }))
                }),
            )
            .route(
                "/doors/{id}/command",
                post(|State(state): State<Arc<ServerState>>| async move {
                    state.commands.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "accepted": true }))
                }),
            )
            .with_state(Arc::clone(&state));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, state)
    }

    fn bindings(base: String) -> HostBindings {
        HostBindings::new(
            "verify-test",
            "/test",
            base,
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.0/8".to_string()],
            },
        )
        .expect("bindings")
        .with_schema(Schema::new(
            SchemaName::parse("door.state@1").expect("schema"),
            json!({ "type": "object" }),
        ))
        .with_schema(Schema::new(
            SchemaName::parse("door.command@1").expect("schema"),
            json!({ "type": "object" }),
        ))
        .with_command_schema(SchemaName::parse("door.command@1").expect("schema"))
        .with_initial_thing(
            ThingKey::new("doors/bay-1").expect("key"),
            vec![SchemaTag::new("door.state@1").expect("tag")],
        )
        .with_schedule(PollSchedule::ManualOnly)
        .with_poll_on_start(false)
    }

    async fn mount(base: String) -> (TestHarness, Arc<PollInterpreter<VerifyingPoller>>) {
        let harness = TestHarness::new();
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let interpreter = Arc::new(
            PollInterpreter::new(VerifyingPoller, bindings(base), broker).expect("interpreter"),
        );
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn wrath_core::Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");
        (harness, interpreter)
    }

    #[tokio::test]
    async fn a_command_is_answered_only_by_the_observed_end_state() {
        let (base, server) = start_server(vec![
            json!({ "id": "bay-1", "state": "closing" }),
            json!({ "id": "bay-1", "state": "closing" }),
            json!({ "id": "bay-1", "state": "closed" }),
        ])
        .await;
        let (harness, _interpreter) = mount(base).await;

        let response = harness
            .request_as(
                &wrath_core::PrincipalId::root(),
                "/test/doors/bay-1",
                SchemaName::parse("door.command@1").expect("schema"),
                json!({ "action": "closed" }),
                10_000,
            )
            .await
            .expect("response");

        assert!(matches!(response.kind, EventKind::Response { .. }));
        assert_eq!(response.payload["state"], "closed");
        assert_eq!(response.payload["confirmed"], true);
        assert_eq!(server.commands.load(Ordering::SeqCst), 1);
        assert!(
            server.reads.load(Ordering::SeqCst) >= 3,
            "every observation must have been read"
        );
    }

    #[tokio::test]
    async fn a_fault_stops_the_verification_and_answers_with_an_error() {
        let (base, server) = start_server(vec![
            json!({ "id": "bay-1", "state": "closing" }),
            json!({ "id": "bay-1", "state": "closing", "fault": true }),
        ])
        .await;
        let (harness, _interpreter) = mount(base).await;

        let response = harness
            .request_as(
                &wrath_core::PrincipalId::root(),
                "/test/doors/bay-1",
                SchemaName::parse("door.command@1").expect("schema"),
                json!({ "action": "closed" }),
                10_000,
            )
            .await
            .expect("response");

        assert_eq!(response.schema, crate::interpreter::adapter_error_name());
        assert_eq!(response.payload["ok"], false);
        assert_eq!(response.payload["code"], "obstruction");
        assert_eq!(server.commands.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_end_state_that_is_never_observed_times_out_instead_of_succeeding() {
        let (base, server) = start_server(vec![json!({ "id": "bay-1", "state": "closing" })]).await;
        let (harness, _interpreter) = mount(base).await;

        let response = harness
            .request_as(
                &wrath_core::PrincipalId::root(),
                "/test/doors/bay-1",
                SchemaName::parse("door.command@1").expect("schema"),
                json!({ "action": "closed" }),
                10_000,
            )
            .await
            .expect("response");

        assert_eq!(response.schema, crate::interpreter::adapter_error_name());
        assert_eq!(response.payload["code"], "confirmation_timeout");
        assert!(
            !response.payload.to_string().contains("\"confirmed\":true"),
            "a timeout must never claim a confirmation: {}",
            response.payload
        );
        assert!(server.reads.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn a_bus_deadline_shorter_than_the_plan_also_fails_closed() {
        let (base, _server) = start_server(vec![json!({ "id": "bay-1", "state": "closing" })]).await;
        let (harness, _interpreter) = mount(base).await;

        // The plan allows two seconds; a 100 ms bus deadline leaves no room to observe anything,
        // so the command must fail rather than be reported as performed.
        let started = std::time::Instant::now();
        let response = harness
            .request_as(
                &wrath_core::PrincipalId::root(),
                "/test/doors/bay-1",
                SchemaName::parse("door.command@1").expect("schema"),
                json!({ "action": "closed" }),
                100,
            )
            .await
            .expect("response");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the wait must be bounded by the request budget"
        );
        assert!(
            response.schema == crate::interpreter::adapter_error_name()
                || response.schema.as_str() == "request.rejected@1",
            "a command whose budget cannot cover the confirmation must fail, got {}",
            response.schema
        );
        assert!(
            !response.payload.to_string().contains("\"confirmed\":true"),
            "a truncated wait must never claim a confirmation: {}",
            response.payload
        );
    }

    #[test]
    fn two_credentials_cannot_write_the_same_header() {
        let base = "http://127.0.0.1:1".to_string();
        let duplicate = bindings(base.clone()).with_auth(AuthInjection::HeaderSecret {
            header_name: "x-api-key".to_string(),
            secret_handle: "secret://one".to_string(),
            prefix: None,
        });
        let mut duplicate = duplicate;
        duplicate = duplicate.with_additional_auth(AuthInjection::HeaderSecret {
            header_name: "X-Api-Key".to_string(),
            secret_handle: "secret://two".to_string(),
            prefix: None,
        });
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        assert!(
            PollInterpreter::new(VerifyingPoller, duplicate, broker).is_err(),
            "a second credential must never silently replace the first"
        );
    }
}

#[cfg(test)]
mod liveness_tests {
    use serde_json::json;

    use super::{AvailabilityChange, Liveness};
    use crate::pure::{SchemaTag, ThingDelta, ThingKey};

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("key")
    }

    fn upsert(raw: &str) -> ThingDelta {
        ThingDelta::Upsert {
            key: key(raw),
            schemas: vec![SchemaTag::new("door.state@1").expect("tag")],
            state: json!({ "open": false }),
        }
    }

    fn emit(raw: &str) -> ThingDelta {
        ThingDelta::Emit {
            key: key(raw),
            schema: SchemaTag::new("bell.ring@1").expect("tag"),
            payload: json!({}),
        }
    }

    fn all(_: &ThingKey) -> bool {
        true
    }

    #[test]
    fn a_thing_is_up_when_first_seen_and_stale_after_n_successful_misses() {
        let mut live = Liveness::new(3);
        assert_eq!(
            live.observe(&[upsert("doors/a"), upsert("doors/b")], all, 10),
            vec![
                AvailabilityChange::Up(key("doors/a")),
                AvailabilityChange::Up(key("doors/b")),
            ]
        );
        assert!(live.observe(&[upsert("doors/a")], all, 20).is_empty());
        assert!(live.observe(&[upsert("doors/a")], all, 30).is_empty());
        assert_eq!(live.stale_reason(), None);
        assert_eq!(
            live.observe(&[upsert("doors/a")], all, 40),
            vec![AvailabilityChange::Stale {
                key: key("doors/b"),
                last_seen_ms: 10
            }]
        );
        assert_eq!(
            live.stale_reason().as_deref(),
            Some("1 device not reported in the last 3 polls: doors/b")
        );
        // Stale is said once, not on every poll.
        assert!(live.observe(&[upsert("doors/a")], all, 50).is_empty());
        assert_eq!(
            live.observe(&[upsert("doors/a"), upsert("doors/b")], all, 60),
            vec![AvailabilityChange::Up(key("doors/b"))]
        );
        assert_eq!(live.stale_reason(), None);
    }

    #[test]
    fn an_emit_alone_never_starts_judging_a_key_but_refreshes_one_already_judged() {
        let mut live = Liveness::new(1);
        assert!(live.observe(&[emit("bell")], all, 1).is_empty());
        assert!(live.observe(&[], all, 2).is_empty(), "the bell is never stale");
        live.observe(&[upsert("doors/a")], all, 3);
        assert!(live.observe(&[emit("doors/a")], all, 4).is_empty());
        assert_eq!(live.stale_reason(), None);
    }

    #[test]
    fn a_removed_thing_is_gone_not_stale_and_an_unmounted_one_is_not_judged() {
        let mut live = Liveness::new(1);
        live.observe(&[upsert("doors/a")], all, 1);
        assert!(live
            .observe(&[ThingDelta::Remove { key: key("doors/a") }], all, 2)
            .is_empty());
        assert!(live.observe(&[], all, 3).is_empty());
        // A key whose delta did not mount is not judged at all.
        assert!(live.observe(&[upsert("doors/x")], |_| false, 4).is_empty());
        assert!(live.observe(&[], all, 5).is_empty());
        assert_eq!(live.stale_reason(), None);
    }

    #[test]
    fn a_thing_stale_before_it_was_removed_comes_back_up() {
        let mut live = Liveness::new(1);
        live.observe(&[upsert("doors/a")], all, 1);
        assert_eq!(live.observe(&[], all, 2).len(), 1);
        live.observe(&[ThingDelta::Remove { key: key("doors/a") }], all, 3);
        assert_eq!(
            live.observe(&[upsert("doors/a")], all, 4),
            vec![AvailabilityChange::Up(key("doors/a"))]
        );
    }

    #[test]
    fn many_stale_things_are_counted_and_the_first_few_named() {
        let mut live = Liveness::new(2);
        let doors: Vec<ThingDelta> = (0..7).map(|i| upsert(&format!("doors/d{i}"))).collect();
        live.observe(&doors, all, 1);
        live.observe(&[], all, 2);
        assert_eq!(live.observe(&[], all, 3).len(), 7);
        assert_eq!(
            live.stale_reason().as_deref(),
            Some(
                "7 devices not reported in the last 2 polls: doors/d0, doors/d1, doors/d2, \
                 doors/d3, doors/d4, and 2 more"
            )
        );
    }
}
