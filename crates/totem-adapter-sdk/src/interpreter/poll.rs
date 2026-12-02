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

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::watch;

use crate::pure::{AlgebraError, HttpSpec, PollAdapter};
use totem_adapter_vault::{EgressBroker, EgressRequest, EgressResponse, VaultError};
use totem_core::{
    monotonic_utc_now, Adapter, AdapterContext, AdapterManifest, CoreError, Event, EventKind,
    GrantTarget, PathGlob, PrincipalId, RouteFilter, SchemaName, Subscription,
};

use super::bindings::{HostBindings, PollSchedule};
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

/// Runs a [`PollAdapter`] as a standard [`totem_core::Adapter`].
pub struct PollInterpreter<A: PollAdapter> {
    adapter: A,
    bindings: HostBindings,
    manifest: AdapterManifest,
    egress: Arc<EgressBroker>,
    base: BaseUrl,
    principal: PrincipalId,
    error_schema: SchemaName,
    ready_tx: watch::Sender<bool>,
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
        super::egress::validate_auth_injection(&bindings.auth)?;

        let clock_glob = match &bindings.schedule {
            PollSchedule::ClockBus { clock_glob } => Some(clock_glob.as_str()),
            PollSchedule::Interval { .. } | PollSchedule::ManualOnly => None,
        };
        let manifest = build_manifest(ManifestSpec {
            name: &bindings.name,
            version: &bindings.version,
            owned_prefix: &bindings.owned_prefix,
            schemas: &bindings.schemas,
            command_schema: bindings.command_schema.as_ref(),
            auth: Some(&bindings.auth),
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
        })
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
        diff.mount_initial(&ctx, &self.bindings.initial_things)?;

        let owned_glob = owned_glob(&self.bindings.owned_prefix)?;

        let command_sub = self.bindings.command_schema.as_ref().map(|schema| {
            ctx.subscribe(
                RouteFilter::new(
                    GrantTarget::PathGlob(owned_glob),
                    totem_core::SchemaPattern::Exact(schema.clone()),
                )
                .with_retained(false),
                totem_core::DeliveryClass::Latest {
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
                            totem_core::SchemaPattern::Exact(
                                SchemaName::parse("clock.tick@1")
                                    .expect("static clock schema is valid"),
                            ),
                        )
                        .with_retained(false),
                        totem_core::DeliveryClass::Latest {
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

        if self.bindings.poll_on_start {
            if let Err(err) = self
                .poll_once(&ctx, &mut state, &mut diff, &mut shutdown, None)
                .await
            {
                tracing::warn!(
                    adapter = %self.bindings.name,
                    error = %err,
                    "initial poll failed"
                );
            }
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
                    if let Err(err) = self
                        .poll_once(&ctx, &mut state, &mut diff, &mut shutdown, Some(&delivery.event))
                        .await
                    {
                        tracing::warn!(
                            adapter = %self.bindings.name,
                            error = %err,
                            "clock-driven poll failed"
                        );
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
                _ = tick_optional(&mut ticker) => {
                    if let Err(err) = self
                        .poll_once(&ctx, &mut state, &mut diff, &mut shutdown, None)
                        .await
                    {
                        tracing::warn!(
                            adapter = %self.bindings.name,
                            error = %err,
                            "interval poll failed"
                        );
                    }
                }
            }
        }

        Ok(())
    }

    fn register_schemas(&self, ctx: &AdapterContext) -> Result<(), RuntimeError> {
        for schema in &self.bindings.schemas {
            match ctx.register_schema(schema.clone()) {
                Ok(()) => {}
                // A manifest can be built before the bus exists, which makes the system bus
                // path look "newly mounted" to the grant table and downgrades a Critical
                // schema registration to Ask. A schema that is already registered (the host
                // registered it first) is still usable; a missing one fails closed at emit time.
                Err(CoreError::Denied(message))
                    if schema.safety == totem_core::SafetyClass::Critical =>
                {
                    tracing::warn!(
                        adapter = %self.bindings.name,
                        schema = %schema.name,
                        reason = %message,
                        "critical schema registration deferred; host must have registered it"
                    );
                }
                Err(err) => return Err(err.into()),
            }
        }

        // Register the built-in non-retained response schemas, tolerating identical/existing
        // registrations by the host. Never auto-register an undeclared command_schema as
        // SafetyClass::Standard; the host must pass the full descriptor via `with_schema`.
        for builtin in [adapter_ack_schema(), adapter_error_schema()] {
            match ctx.register_schema(builtin) {
                Ok(()) | Err(CoreError::SchemaConflict(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }

        Ok(())
    }

    async fn poll_once(
        &self,
        ctx: &AdapterContext,
        state: &mut A::State,
        diff: &mut DiffEngine,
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
            *state = next;
        }
        Ok(())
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
                    "adapter command HttpSpec rejected by host"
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
                        "egress execution failed"
                    );
                    let (code, public_msg) = public_vault_error(&err);
                    self.respond_error(ctx, request, code, public_msg);
                    return;
                }
            },
            _ = shutdown.changed() => return,
        };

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
                "post-command delta emit failed; continuing to reply"
            );
        }

        // H4: Echo `request.schema` when returning a typed payload, or use the non-retained
        // `adapter.ack@1` when no payload was supplied so retained state is never poisoned.
        // C1: Always stamp `self.bindings.origin` so external taint is never laundered.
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

/// Awaits the next delivery, or never resolves when the interpreter has no such route.
async fn recv_optional(sub: Option<&Subscription>) -> Option<totem_core::Delivery> {
    match sub {
        Some(sub) => sub.recv().await,
        None => std::future::pending().await,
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
    use totem_adapter_vault::{EgressBroker, VaultStore};
    use totem_core::{EgressRule, EventKind, Schema, SchemaName};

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
            response.provenance.tainted_by_external,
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
