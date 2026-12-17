//! Ergonomic integration [`TestHarness`] for Wrath Adapters.
//!
//! Boots a real hardened `wrath-core` [`EventBus`] + [`Supervisor`], registers all
//! standard SDK schemas, and provides fluent helpers to mount adapters, emit events,
//! send requests, await matching events, and assert Grant denials and `Ask` suspensions.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::Value;
use tokio::task::JoinHandle;
use wrath_core::{
    monotonic_utc_now, Adapter, AdapterHandle, BusAction, CoreError, DeliveryClass, Event,
    EventBus, EventId, EventKind, Grant, GrantApprovalPayload, GrantAskPayload, GrantEffect,
    GrantTarget, Path, PathGlob, PrincipalId, PrincipalKind, RejectionReason, Route,
    RouteFilter, Schema, SchemaName, SchemaPattern, SubscriberClass, Subscription, Supervisor,
    ThingId,
};
use uuid::Uuid;

use crate::app::AdapterApp;
use crate::error::{SdkError, SdkResult};
use crate::schemas::{self, ClockTick};

const DEFAULT_REQUEST_DEADLINE_MS: u64 = 2_000;
// Approval and the operation share a deadline. A real backup restore runs Argon2 after approval.
const ASK_REQUEST_DEADLINE_MS: u64 = 20_000;
const MAX_BUFFERED_EVENTS: usize = 2048;

/// Handle to a suspended `Ask` Request captured by [`TestHarness::assert_ask_required`].
///
/// Dropping this handle aborts the suspended request task cleanly so `wrath-core`'s
/// RAII `PendingAskGuard` cleans up immediately.
pub struct PendingAskHandle {
    ask: GrantAskPayload,
    bus: Arc<EventBus>,
    task: Option<JoinHandle<Result<Event, CoreError>>>,
}

impl PendingAskHandle {
    /// Returns the captured [`GrantAskPayload`].
    pub fn ask(&self) -> &GrantAskPayload {
        &self.ask
    }

    /// Approves the suspended Request as `PrincipalId::root()` and awaits the adapter's Response.
    pub async fn approve(mut self) -> SdkResult<Event> {
        // Ensure root human approver has ThingId-pinned Approve authority (required for Critical schemas).
        let _ = self.bus.grants().add_grant(Grant::new(
            PrincipalId::root(),
            BusAction::Approve,
            GrantTarget::Thing(self.ask.thing_id),
            SchemaPattern::Exact(self.ask.schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        let approval = GrantApprovalPayload {
            approval_id: self.ask.approval_id,
            correlation_id: self.ask.correlation_id,
            payload_hash: self.ask.payload_hash.clone(),
            expires_at: self.ask.expires_at,
            approved: true,
            reason: Some("approved by TestHarness".to_string()),
        };
        self.bus.submit_approval(&PrincipalId::root(), approval)?;
        let handle = self
            .task
            .take()
            .ok_or_else(|| SdkError::Protocol("pending ask task already consumed".to_string()))?;
        let event = handle
            .await
            .map_err(|e| SdkError::Protocol(format!("request task join error: {e}")))??;
        Ok(event)
    }

    /// Denies the suspended Request as `PrincipalId::root()` and awaits the bus Rejection.
    pub async fn deny(mut self, reason: impl Into<String>) -> SdkResult<Event> {
        let _ = self.bus.grants().add_grant(Grant::new(
            PrincipalId::root(),
            BusAction::Approve,
            GrantTarget::Thing(self.ask.thing_id),
            SchemaPattern::Exact(self.ask.schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        let denial = GrantApprovalPayload {
            approval_id: self.ask.approval_id,
            correlation_id: self.ask.correlation_id,
            payload_hash: self.ask.payload_hash.clone(),
            expires_at: self.ask.expires_at,
            approved: false,
            reason: Some(reason.into()),
        };
        self.bus.submit_approval(&PrincipalId::root(), denial)?;
        let handle = self
            .task
            .take()
            .ok_or_else(|| SdkError::Protocol("pending ask task already consumed".to_string()))?;
        let event = handle
            .await
            .map_err(|e| SdkError::Protocol(format!("request task join error: {e}")))??;
        Ok(event)
    }
}

impl Drop for PendingAskHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Real hardened `wrath-core` test rig for fast deterministic Adapter integration tests.
pub struct TestHarness {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    observer: Subscription,
    buffered: Mutex<VecDeque<Event>>,
}

impl Default for TestHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl TestHarness {
    /// Boots a hardened `wrath-core` [`EventBus`] + [`Supervisor`], registers all common
    /// SDK schemas, activates policy mode for `Ask` flows, and attaches a passive root observer.
    pub fn new() -> Self {
        let bus = EventBus::new("test-bus");
        let supervisor = Supervisor::new(Arc::clone(&bus));

        // Grant root principal full bus actions so harness helpers operate strictly through grants.
        let root = PrincipalId::root();
        let all_actions = [
            BusAction::Emit,
            BusAction::Receive,
            BusAction::Request,
            BusAction::Spawn,
            BusAction::Mount,
            BusAction::Approve,
            BusAction::RegisterSchema,
        ];
        for action in all_actions {
            let _ = bus.grants().add_grant(Grant::new(
                root.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ));
        }

        // Register all reusable SDK schemas up front.
        for schema in schemas::common_schemas() {
            bus.schemas()
                .register(schema)
                .expect("common SDK schema registration must succeed");
        }

        // Enable policy mode by default so Ask flows suspend cleanly; call disable_policy_mode()
        // when specifically testing fail-closed policy-absent behavior.
        bus.grants().set_policy_active(true);

        // As on a hub, the owner (root) reads every Thing the moment it is mounted, protected
        // ones included; acting on a new protected Thing still asks.
        bus.grants().allow_reading_new_critical(root.clone());

        // Passive observer capturing every event on the bus without interfering with routing.
        let observer_route = Route::observer(
            root,
            SubscriberClass::Standard,
            RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Latest { capacity: 1024 },
        );
        let observer = bus.subscribe(observer_route);

        Self {
            bus,
            supervisor,
            observer,
            buffered: Mutex::new(VecDeque::new()),
        }
    }

    /// Returns the underlying hardened [`EventBus`].
    pub fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    /// Returns the underlying [`Supervisor`].
    pub fn supervisor(&self) -> &Arc<Supervisor> {
        &self.supervisor
    }

    /// Enables active policy mode (allows `Ask` grants to suspend and emit `grant.ask@1`).
    pub fn enable_policy_mode(&self) {
        self.bus.grants().set_policy_active(true);
    }

    /// Disables policy mode so `Ask` grants fail closed with `PolicyUnavailable`.
    pub fn disable_policy_mode(&self) {
        self.bus.grants().set_policy_active(false);
    }

    /// Registers an additional custom [`Schema`] in the bus registry.
    pub fn register_schema(&self, schema: Schema) -> SdkResult<()> {
        self.bus.schemas().register(schema)?;
        Ok(())
    }

    /// Registers a Thing directly on the bus (useful for mock clock schedules or external Things).
    pub fn register_thing(
        &self,
        path: impl AsRef<str>,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> SdkResult<ThingId> {
        let parsed = Path::new(path)?;
        Ok(self
            .bus
            .paths()
            .register(parsed, schemas_emitted, schemas_accepted)?)
    }

    /// Registers a non-root test principal with authoritative [`PrincipalKind`] and [`SubscriberClass`].
    pub fn register_principal(
        &self,
        principal: impl AsRef<str>,
        kind: PrincipalKind,
        subscriber_class: SubscriberClass,
    ) -> SdkResult<PrincipalId> {
        let id = PrincipalId::new(principal)?;
        self.bus
            .grants()
            .register_principal(id.clone(), kind, subscriber_class);
        Ok(id)
    }

    /// Adds a raw [`Grant`] to the bus [`wrath_core::GrantTable`].
    pub fn grant(&self, grant: Grant) -> SdkResult<Uuid> {
        Ok(self.bus.grants().add_grant(grant)?)
    }

    /// Grants `Allow` on `(path_glob, schema)` for `principal`.
    pub fn allow(
        &self,
        principal: &PrincipalId,
        action: BusAction,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Uuid> {
        let glob = PathGlob::new(path_glob)?;
        self.grant(Grant::new(
            principal.clone(),
            action,
            GrantTarget::PathGlob(glob),
            schema,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
    }

    /// Grants `Ask` on `(path_glob, schema)` for `principal`.
    pub fn ask(
        &self,
        principal: &PrincipalId,
        action: BusAction,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Uuid> {
        let glob = PathGlob::new(path_glob)?;
        self.grant(Grant::new(
            principal.clone(),
            action,
            GrantTarget::PathGlob(glob),
            schema,
            GrantEffect::Ask,
            PrincipalId::root(),
        ))
    }

    /// Grants `Deny` on `(path_glob, schema)` for `principal`.
    pub fn deny(
        &self,
        principal: &PrincipalId,
        action: BusAction,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Uuid> {
        let glob = PathGlob::new(path_glob)?;
        self.grant(Grant::new(
            principal.clone(),
            action,
            GrantTarget::PathGlob(glob),
            schema,
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
    }

    /// Pins an `Allow` Grant directly to an immutable [`ThingId`] (required for `SafetyClass::Critical`).
    pub fn pin_thing(
        &self,
        principal: &PrincipalId,
        action: BusAction,
        thing_id: ThingId,
        schema: SchemaPattern,
    ) -> SdkResult<Uuid> {
        self.grant(Grant::new(
            principal.clone(),
            action,
            GrantTarget::Thing(thing_id),
            schema,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
    }

    /// Resolves `path` to its current [`ThingId`] and pins an `Allow` Grant to that [`ThingId`].
    pub fn pin_path(
        &self,
        principal: &PrincipalId,
        action: BusAction,
        path: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Uuid> {
        let thing_id = self.resolve_thing(path)?;
        self.pin_thing(principal, action, thing_id, schema)
    }

    /// Pins the root principal's passive `Receive` (observer) interest to the [`ThingId`] at
    /// `path`, so Critical-Thing Facts are observable without PathGlob grant churn.
    pub fn pin_observer(
        &self,
        path: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Uuid> {
        let thing_id = self.resolve_thing(path)?;
        self.pin_observer_thing(thing_id, schema)
    }

    /// Pins the root principal's passive `Receive` (observer) interest to an exact [`ThingId`].
    pub fn pin_observer_thing(
        &self,
        thing_id: ThingId,
        schema: SchemaPattern,
    ) -> SdkResult<Uuid> {
        self.pin_thing(&PrincipalId::root(), BusAction::Receive, thing_id, schema)
    }

    /// Registers a Thing on the bus and pins the root principal's `Receive`, `Emit` and
    /// `Approve` Grants to its [`ThingId`] for every declared schema.
    ///
    /// Non-root principals are intentionally left unpinned, so `SafetyClass::Critical` `Ask`
    /// enforcement still triggers for them on this Thing.
    pub fn mount_critical_thing(
        &self,
        path: impl AsRef<str>,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> SdkResult<ThingId> {
        let thing_id = self.register_thing(
            path,
            schemas_emitted.clone(),
            schemas_accepted.clone(),
        )?;
        self.pin_critical_root_grants(thing_id, schemas_emitted, schemas_accepted)
    }

    /// Like [`Self::mount_critical_thing`], owned by `owner` so that adapter can claim it.
    pub fn mount_owned_critical_thing(
        &self,
        owner: &PrincipalId,
        path: impl AsRef<str>,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> SdkResult<ThingId> {
        let thing_id = self.bus().paths().register_owned(
            wrath_core::Path::new(path)?,
            schemas_emitted.clone(),
            schemas_accepted.clone(),
            owner.clone(),
        )?;
        self.pin_critical_root_grants(thing_id, schemas_emitted, schemas_accepted)
    }

    fn pin_critical_root_grants(
        &self,
        thing_id: ThingId,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> SdkResult<ThingId> {
        let mut declared: Vec<SchemaName> = schemas_emitted;
        for schema in schemas_accepted {
            if !declared.contains(&schema) {
                declared.push(schema);
            }
        }
        for schema in declared {
            let pattern = SchemaPattern::Exact(schema);
            self.pin_observer_thing(thing_id, pattern.clone())?;
            self.pin_thing(&PrincipalId::root(), BusAction::Emit, thing_id, pattern.clone())?;
            self.pin_thing(
                &PrincipalId::root(),
                BusAction::Approve,
                thing_id,
                pattern,
            )?;
        }
        Ok(thing_id)
    }

    /// Pins an adapter's `Emit` and `Receive` Grants plus the root observer's `Receive` Grant to
    /// the [`ThingId`] already mounted at `path` for `schema`, returning that [`ThingId`].
    pub fn pin_adapter_critical_thing(
        &self,
        adapter_principal: &PrincipalId,
        path: impl AsRef<str>,
        schema: SchemaName,
    ) -> SdkResult<ThingId> {
        let thing_id = self.resolve_thing(path)?;
        let pattern = SchemaPattern::Exact(schema);
        self.pin_thing(adapter_principal, BusAction::Emit, thing_id, pattern.clone())?;
        self.pin_thing(
            adapter_principal,
            BusAction::Receive,
            thing_id,
            pattern.clone(),
        )?;
        self.pin_observer_thing(thing_id, pattern)?;
        Ok(thing_id)
    }

    fn resolve_thing(&self, path: impl AsRef<str>) -> SdkResult<ThingId> {
        let parsed = Path::new(path)?;
        Ok(self
            .bus
            .paths()
            .resolve(&parsed)
            .ok_or_else(|| CoreError::PathNotFound(parsed.to_string()))?)
    }

    /// Mounts any [`Adapter`] under the test [`Supervisor`].
    pub async fn mount_adapter(&self, adapter: Arc<dyn Adapter>) -> SdkResult<AdapterHandle> {
        let handle = self.supervisor.start_root_adapter(adapter)?;
        tokio::task::yield_now().await;
        Ok(handle)
    }

    /// Mounts an [`AdapterApp`] under the test [`Supervisor`] and waits deterministically
    /// until it has registered its schemas, mounted its declared Things, subscribed its routes,
    /// finished every `on_init` hook, and polled every `on_run` runner once (so a runner's
    /// subscriptions made before its first await already exist).
    pub async fn mount_app<S: Send + Sync + 'static>(
        &self,
        app: Arc<AdapterApp<S>>,
    ) -> SdkResult<AdapterHandle> {
        // Capture the generation BEFORE spawning so a restarted adapter never satisfies this
        // wait with a stale `Ready`/`Failed` published by a previous run.
        let prev_gen = app.run_generation();
        let handle = self.supervisor.start_root_adapter(Arc::clone(&app) as Arc<dyn Adapter>)?;
        tokio::time::timeout(Duration::from_secs(5), app.wait_ready_after(prev_gen))
            .await
            .map_err(|_| {
                SdkError::Timeout(format!(
                    "adapter '{}' did not become ready within 5s",
                    app.manifest().name
                ))
            })??;
        Ok(handle)
    }

    /// Emits a `Fact` Event onto `path` as `PrincipalId::root()`.
    pub fn emit(
        &self,
        path: impl AsRef<str>,
        schema: SchemaName,
        payload: Value,
    ) -> SdkResult<EventId> {
        self.emit_as(&PrincipalId::root(), path, schema, payload)
    }

    /// Emits a `Fact` Event onto `path` as `principal`.
    pub fn emit_as(
        &self,
        principal: &PrincipalId,
        path: impl AsRef<str>,
        schema: SchemaName,
        payload: Value,
    ) -> SdkResult<EventId> {
        let parsed = Path::new(path)?;
        let thing_id = self
            .bus
            .paths()
            .resolve(&parsed)
            .ok_or_else(|| CoreError::PathNotFound(parsed.to_string()))?;
        let origin = self.bus.grants().principal_kind(principal).origin();
        let event = Event::fact(thing_id, parsed, schema, payload, principal.clone(), origin);
        Ok(self.bus.emit(event)?)
    }

    /// Emits a `clock.tick@1` Event at `path`, auto-registering the clock schedule Thing if needed.
    pub fn emit_clock_tick(
        &self,
        path: impl AsRef<str>,
        schedule: impl Into<String>,
        sequence: u64,
    ) -> SdkResult<EventId> {
        let parsed = Path::new(path)?;
        if self.bus.paths().resolve(&parsed).is_none() {
            self.bus
                .paths()
                .register(parsed.clone(), vec![schemas::clock_tick()], Vec::new())?;
        }
        let tick = ClockTick {
            schedule: schedule.into(),
            interval_ms: 0,
            sequence,
            emitted_at: monotonic_utc_now(),
        };
        self.emit(
            parsed.as_str(),
            schemas::clock_tick(),
            serde_json::to_value(&tick)?,
        )
    }

    /// Submits a correlated `Request` Event as `PrincipalId::root()` with a 2-second deadline.
    pub async fn request(
        &self,
        path: impl AsRef<str>,
        schema: SchemaName,
        payload: Value,
    ) -> SdkResult<Event> {
        self.request_as(
            &PrincipalId::root(),
            path,
            schema,
            payload,
            DEFAULT_REQUEST_DEADLINE_MS,
        )
        .await
    }

    /// Submits a correlated `Request` Event as `principal` with an explicit `deadline_ms`.
    pub async fn request_as(
        &self,
        principal: &PrincipalId,
        path: impl AsRef<str>,
        schema: SchemaName,
        payload: Value,
        deadline_ms: u64,
    ) -> SdkResult<Event> {
        let parsed = Path::new(path)?;
        let thing_id = self
            .bus
            .paths()
            .resolve(&parsed)
            .ok_or_else(|| CoreError::PathNotFound(parsed.to_string()))?;
        let origin = self.bus.grants().principal_kind(principal).origin();
        let event = Event::request(
            thing_id,
            parsed,
            schema,
            payload,
            deadline_ms,
            principal.clone(),
            origin,
        );
        Ok(self.bus.request(event).await?)
    }

    /// Clears any queued/buffered events observed so far.
    pub fn drain_events(&self) {
        self.buffered.lock().clear();
        while self.observer.try_recv().is_some() {}
    }

    /// Awaits the next `EventKind::Fact` Event matching `path_or_glob` and `schema` within `timeout`.
    pub async fn next_fact_matching(
        &self,
        path_or_glob: impl AsRef<str>,
        schema: SchemaName,
        timeout: Duration,
    ) -> SdkResult<Event> {
        let glob = PathGlob::new(path_or_glob)?;

        {
            let mut buf = self.buffered.lock();
            if let Some(pos) = buf.iter().position(|ev| {
                ev.kind == EventKind::Fact && glob.matches(&ev.path) && ev.schema == schema
            }) {
                return Ok(buf.remove(pos).expect("position exists"));
            }
        }

        let fut = async {
            loop {
                let delivery = self
                    .observer
                    .recv()
                    .await
                    .ok_or_else(|| SdkError::Disconnected("test observer closed".to_string()))?;
                let ev = delivery.event;
                if ev.kind == EventKind::Fact && glob.matches(&ev.path) && ev.schema == schema {
                    return Ok(ev);
                }
                let mut buf = self.buffered.lock();
                if buf.len() >= MAX_BUFFERED_EVENTS {
                    buf.pop_front();
                }
                buf.push_back(ev);
            }
        };

        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            SdkError::Timeout(format!(
                "no Fact event matching path '{}' and schema '{}' arrived within {:?}",
                glob, schema, timeout
            ))
        })?
    }

    /// Awaits the next Event on the bus matching `path_or_glob` and `schema` within `timeout`.
    ///
    /// Non-matching events observed while waiting are buffered so subsequent calls
    /// to `next_event_matching` never lose interleaved events.
    pub async fn next_event_matching(
        &self,
        path_or_glob: impl AsRef<str>,
        schema: SchemaName,
        timeout: Duration,
    ) -> SdkResult<Event> {
        let glob = PathGlob::new(path_or_glob)?;

        // Check previously buffered events first.
        {
            let mut buf = self.buffered.lock();
            if let Some(pos) = buf
                .iter()
                .position(|ev| glob.matches(&ev.path) && ev.schema == schema)
            {
                return Ok(buf.remove(pos).expect("position exists"));
            }
        }

        let fut = async {
            loop {
                let delivery = self
                    .observer
                    .recv()
                    .await
                    .ok_or_else(|| SdkError::Disconnected("test observer closed".to_string()))?;
                let ev = delivery.event;
                if glob.matches(&ev.path) && ev.schema == schema {
                    return Ok(ev);
                }
                let mut buf = self.buffered.lock();
                if buf.len() >= MAX_BUFFERED_EVENTS {
                    buf.pop_front();
                }
                buf.push_back(ev);
            }
        };

        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            SdkError::Timeout(format!(
                "no event matching path '{}' and schema '{}' arrived within {:?}",
                glob, schema, timeout
            ))
        })?
    }

    /// Asserts that submitting a `Request` as `principal` is denied by `wrath-core`'s GrantTable.
    pub async fn assert_request_denied(
        &self,
        principal: &PrincipalId,
        path: impl AsRef<str>,
        schema: SchemaName,
        payload: Value,
    ) {
        let path_str = path.as_ref();
        match self
            .request_as(principal, path_str, schema.clone(), payload, 1_000)
            .await
        {
            Ok(ev) => match ev.kind {
                EventKind::Rejection {
                    reason: RejectionReason::Denied { .. },
                    ..
                } => {}
                other => {
                    panic!(
                        "expected request by '{principal}' on '{path_str}' ({schema}) to be Denied, got {other:?}"
                    );
                }
            },
            Err(SdkError::Core(CoreError::Denied(_))) => {}
            Err(other) => {
                panic!(
                    "expected request by '{principal}' on '{path_str}' ({schema}) to be Denied, got error: {other}"
                );
            }
        }
    }

    /// Asserts that submitting a `Request` as `principal` suspends for explicit `Ask` approval
    /// and emits a matching `grant.ask@1` event, returning a [`PendingAskHandle`] that can
    /// approve, deny, or cancel the suspended request.
    pub async fn assert_ask_required(
        &self,
        principal: &PrincipalId,
        path: impl AsRef<str>,
        schema: SchemaName,
        payload: Value,
    ) -> PendingAskHandle {
        assert!(
            self.bus.grants().is_policy_active(),
            "assert_ask_required requires active policy mode; call harness.enable_policy_mode()"
        );

        let parsed_path = Path::new(path.as_ref()).expect("valid path");
        let thing_id = self
            .bus
            .paths()
            .resolve(&parsed_path)
            .unwrap_or_else(|| panic!("path '{parsed_path}' is not mounted"));

        // Attach dedicated observer BEFORE submitting request to prevent any race.
        let ask_sub = self.bus.subscribe(Route::observer(
            PrincipalId::root(),
            SubscriberClass::Standard,
            RouteFilter::new(
                GrantTarget::ExactPath(Path::new("/system/bus").expect("valid")),
                SchemaPattern::Exact(SchemaName::grant_ask()),
            )
            .with_retained(false),
            DeliveryClass::Latest { capacity: 64 },
        ));

        let origin = self.bus.grants().principal_kind(principal).origin();
        let req_event = Event::request(
            thing_id,
            parsed_path.clone(),
            schema.clone(),
            payload,
            ASK_REQUEST_DEADLINE_MS,
            principal.clone(),
            origin,
        );
        let bus = Arc::clone(&self.bus);
        let task = tokio::spawn(async move { bus.request(req_event).await });

        let ask = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let delivery = ask_sub
                    .recv()
                    .await
                    .expect("ask observer closed unexpectedly");
                if let Ok(parsed_ask) =
                    serde_json::from_value::<GrantAskPayload>(delivery.event.payload)
                {
                    if parsed_ask.principal == *principal
                        && parsed_ask.path == parsed_path
                        && parsed_ask.schema == schema
                    {
                        return parsed_ask;
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            task.abort();
            panic!(
                "expected grant.ask@1 for principal '{principal}' on '{parsed_path}' ({schema}), but none arrived"
            );
        });

        assert!(
            self.bus.pending_ask(ask.approval_id).is_some(),
            "captured grant.ask@1 was not active in EventBus pending_asks"
        );

        PendingAskHandle {
            ask,
            bus: Arc::clone(&self.bus),
            task: Some(task),
        }
    }

    /// Stops all supervised adapters cleanly.
    pub fn shutdown(&self) {
        self.supervisor.shutdown_all();
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}
