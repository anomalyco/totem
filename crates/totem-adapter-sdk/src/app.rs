//! Ergonomic [`AdapterApp`] runtime, manifest builder, and typed Request dispatcher.
//!
//! Enables writing complete, grant-hardened Totem Adapters in under 60–150 lines
//! strictly over `totem-core`'s public [`Adapter`] and [`AdapterContext`] API.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinSet;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, CorrelationId, Delivery,
    DeliveryClass, EgressRule, Event, EventId, EventKind, Grant, GrantEffect, GrantTarget, Path,
    PathGlob, PrincipalId, PrincipalKind, RouteFilter, SandboxCapability, Schema, SchemaName,
    SchemaPattern, SecretMode, SubscriberClass, Subscription, ThingId,
};
use uuid::Uuid;

use crate::error::{SdkError, SdkResult};
use crate::schemas::{self, AdapterErrorPayload, TypedSchema};
use crate::thing::ThingHandle;

/// Maximum number of Request handlers that may run concurrently.
const MAX_CONCURRENT_REQUESTS: usize = 64;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type RequestHandlerFn<S> =
    Arc<dyn Fn(RequestContext<S>) -> BoxFuture<'static, SdkResult<HandlerResponse>> + Send + Sync>;
type RunHookFn<S> =
    Arc<dyn Fn(AdapterRuntime<S>) -> BoxFuture<'static, SdkResult<()>> + Send + Sync>;

/// Declarative Thing mounted automatically when [`AdapterApp`] starts.
#[derive(Debug, Clone)]
struct ThingDecl {
    path: Path,
    schemas_emitted: Vec<SchemaName>,
    schemas_accepted: Vec<SchemaName>,
}

struct RegisteredHandler<S> {
    path_glob: PathGlob,
    schema: SchemaPattern,
    /// Glob segments, trailing-`**` flag and specificity key precomputed once at registration.
    ///
    /// `PathGlob::matches` and `PathGlob::specificity` both build a fresh segment `Vec` on
    /// every call, so calling them per incoming Request allocated twice per registered handler.
    /// Glob and path are immutable after registration, so these are pure functions of
    /// `path_glob` and can be hoisted here.
    glob_segments: Vec<String>,
    glob_recursive: bool,
    specificity: (u8, usize, usize, usize),
    func: RequestHandlerFn<S>,
}

impl<S> RegisteredHandler<S> {
    fn new(path_glob: PathGlob, schema: SchemaPattern, func: RequestHandlerFn<S>) -> Self {
        let glob_segments: Vec<String> = path_glob
            .segments()
            .into_iter()
            .map(|segment| segment.to_string())
            .collect();
        let glob_recursive = glob_segments.last().map(|seg| seg.as_str()) == Some("**");
        let specificity = path_glob.specificity();
        Self {
            path_glob,
            schema,
            glob_segments,
            glob_recursive,
            specificity,
            func,
        }
    }

    /// Allocation-free equivalent of `self.path_glob.matches(path)`.
    ///
    /// Mirrors `PathGlob::matches` exactly: the `/**` short-circuit, the "every pattern segment
    /// before a trailing `**` must match" rule (path may be deeper), and the "segment counts
    /// must be equal" rule for a glob without a trailing `**`. Root `/` has zero segments in
    /// both `PathGlob::segments` and `Path::segments`.
    fn matches_path(&self, path: &Path) -> bool {
        let raw = path.as_str();
        let body = if raw == "/" { None } else { Some(&raw[1..]) };
        let mut path_segments = body.into_iter().flat_map(|b| b.split('/'));
        let pattern: &[String] = if self.glob_recursive {
            &self.glob_segments[..self.glob_segments.len() - 1]
        } else {
            &self.glob_segments
        };
        for pat in pattern {
            match path_segments.next() {
                Some(seg) => {
                    if pat.as_str() != "*" && pat.as_str() != seg {
                        return false;
                    }
                }
                None => return false,
            }
        }
        // Without a trailing `**` the glob must consume the whole path.
        self.glob_recursive || path_segments.next().is_none()
    }

    /// Deterministic selection key: `(path_glob specificity, schema specificity)`.
    fn specificity_key(&self) -> ((u8, usize, usize, usize), u8) {
        (self.specificity, self.schema.specificity())
    }
}

/// Startup state published by [`AdapterApp`] so [`AdapterApp::wait_ready`] never hangs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadyState {
    /// Still starting: schemas, Things, Request routes or `on_init` hooks are not finished.
    Pending,
    /// Schemas registered, Things mounted, Request routes subscribed, `on_init` completed.
    Ready,
    /// Startup failed; carries the failure message reported by [`AdapterApp::wait_ready`].
    Failed(String),
    /// The adapter run finished cleanly (shutdown signalled or cancelled before readiness).
    Stopped,
}

/// Response returned by an [`AdapterApp`] Request handler.
#[derive(Debug, Clone)]
pub enum HandlerResponse {
    /// Emit a correlated `Response` using the incoming Request's schema.
    Json(Value),
    /// Emit a correlated `Response` using an explicit schema and payload.
    WithSchema { schema: SchemaName, payload: Value },
    /// Handler already emitted its own correlated `Response` event.
    AlreadyResponded,
}

impl HandlerResponse {
    /// Responds with `payload` under the incoming Request's own schema.
    pub fn json(payload: Value) -> Self {
        Self::Json(payload)
    }

    /// Responds with `payload` under an explicit `schema`.
    pub fn with_schema(schema: SchemaName, payload: Value) -> Self {
        Self::WithSchema { schema, payload }
    }

    /// Responds with a strongly typed [`TypedSchema`] payload.
    pub fn typed<T: TypedSchema>(payload: &T) -> SdkResult<Self> {
        let value = serde_json::to_value(payload)?;
        Ok(Self::WithSchema {
            schema: T::schema_name(),
            payload: value,
        })
    }

    /// Indicates the handler already emitted its own correlated Response.
    pub fn already_responded() -> Self {
        Self::AlreadyResponded
    }
}

impl From<Value> for HandlerResponse {
    fn from(value: Value) -> Self {
        Self::Json(value)
    }
}

/// Runtime handle provided to [`AdapterApp`] background tasks, startup hooks and Request handlers.
///
/// `S` is the adapter's typed shared state (`()` when none was configured via
/// [`AdapterAppBuilder::with_state`]); see [`AdapterRuntime::state`].
pub struct AdapterRuntime<S = ()> {
    /// Shared behind an `Arc`: an owned `AdapterContext` clone deep-copies the whole
    /// `AdapterManifest` (name, version, principal, owned prefix, schema lists, every
    /// `Grant` and the sandbox), which is dozens of heap allocations. Every Request
    /// dispatch cloned this runtime, so the context is shared instead of copied.
    ctx: Arc<AdapterContext>,
    shutdown: watch::Receiver<bool>,
    things: Arc<RwLock<BTreeMap<Path, ThingHandle>>>,
    /// Connection health shared by every clone, so a runner and its handlers report into one
    /// tracker and only changes are published (see [`AdapterRuntime::connected`]).
    health: Arc<parking_lot::Mutex<RuntimeHealth>>,
    state: Arc<S>,
}

/// The connection health one adapter reports: its tracker, plus the devices it talks to
/// separately when it talks to several.
#[derive(Debug)]
struct RuntimeHealth {
    adapter: String,
    tracker: crate::health::HealthTracker,
    parts: crate::health::PartsHealth,
}

impl<S> Clone for AdapterRuntime<S> {
    fn clone(&self) -> Self {
        Self {
            ctx: Arc::clone(&self.ctx),
            shutdown: self.shutdown.clone(),
            things: Arc::clone(&self.things),
            health: Arc::clone(&self.health),
            state: Arc::clone(&self.state),
        }
    }
}

/// Shared zero-sized state handle, so [`AdapterRuntime::without_state`] never allocates.
///
/// `Arc::new(())` still allocates its refcount header, and `without_state()` runs once per
/// Request for every handler registered before `with_state`.
fn unit_state() -> Arc<()> {
    static UNIT: OnceLock<Arc<()>> = OnceLock::new();
    Arc::clone(UNIT.get_or_init(|| Arc::new(())))
}

impl<S> AdapterRuntime<S> {
    pub(crate) fn new(ctx: AdapterContext, shutdown: watch::Receiver<bool>, state: Arc<S>) -> Self {
        let adapter = ctx.manifest().name.clone();
        let health = RuntimeHealth {
            tracker: crate::health::HealthTracker::new(adapter.clone()),
            parts: crate::health::PartsHealth::default(),
            adapter,
        };
        Self {
            ctx: Arc::new(ctx),
            shutdown,
            things: Arc::new(RwLock::new(BTreeMap::new())),
            health: Arc::new(parking_lot::Mutex::new(health)),
            state,
        }
    }

    /// Returns the underlying public [`AdapterContext`].
    pub fn ctx(&self) -> &AdapterContext {
        self.ctx.as_ref()
    }

    /// Returns the typed shared state configured through [`AdapterAppBuilder::with_state`].
    pub fn state(&self) -> &S {
        &self.state
    }

    /// Returns a cloned [`Arc`] handle to the typed shared state.
    pub fn state_arc(&self) -> Arc<S> {
        Arc::clone(&self.state)
    }

    /// Returns a stateless view of this runtime (same [`AdapterContext`], Things and shutdown
    /// channel) for running handlers or hooks registered before `with_state`.
    pub fn without_state(&self) -> AdapterRuntime<()> {
        AdapterRuntime {
            ctx: Arc::clone(&self.ctx),
            shutdown: self.shutdown.clone(),
            things: Arc::clone(&self.things),
            health: Arc::clone(&self.health),
            state: unit_state(),
        }
    }

    /// Returns this adapter's authoritative [`PrincipalId`].
    pub fn principal(&self) -> &PrincipalId {
        self.ctx.principal()
    }

    /// Returns a cloned shutdown [`watch::Receiver<bool>`].
    pub fn shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown.clone()
    }

    /// Returns `true` if shutdown has already been signaled.
    pub fn is_shutdown(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Mounts a Thing under this adapter's `owned_prefix` (idempotent across restarts)
    /// and returns its [`ThingHandle`].
    pub fn mount_thing(
        &self,
        path: impl AsRef<str>,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> SdkResult<ThingHandle> {
        let parsed_path = Path::new(path)?;
        let thing_id = match self.ctx.register_thing(
            parsed_path.clone(),
            schemas_emitted,
            schemas_accepted,
        ) {
            Ok(id) => id,
            Err(CoreError::PathAlreadyMounted(_)) => {
                // Clean restart recovery via public AdapterContext API only.
                let token = self.ctx.mint_stream_token(
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    30,
                )?;
                let session = self.ctx.open_session(&token)?;
                session
                    .resolve_path(&parsed_path)
                    .ok_or_else(|| CoreError::PathNotFound(parsed_path.to_string()))?
            }
            Err(err) => return Err(err.into()),
        };

        let handle = ThingHandle::new(
            thing_id,
            parsed_path.clone(),
            AdapterContext::clone(self.ctx.as_ref()),
        );
        self.things.write().insert(parsed_path, handle.clone());
        Ok(handle)
    }

    /// Looks up a previously mounted [`ThingHandle`] by exact path.
    pub fn thing(&self, path: impl AsRef<str>) -> Option<ThingHandle> {
        let parsed = Path::new(path).ok()?;
        self.thing_at(&parsed)
    }

    /// Exact-path lookup for an already validated [`Path`].
    ///
    /// `Path::new(p.as_str()) == Ok(p)` for every `p: Path`, because `Path::new` only
    /// validates and copies its input, so this is the same lookup as [`Self::thing`] without
    /// the re-parse and re-allocation.
    fn thing_at(&self, path: &Path) -> Option<ThingHandle> {
        self.things.read().get(path).cloned()
    }

    /// Returns all currently mounted [`ThingHandle`]s managed by this runtime.
    pub fn things(&self) -> Vec<ThingHandle> {
        self.things.read().values().cloned().collect()
    }

    /// Subscribes to matching events as a passive observer (never counts as a Request handler).
    pub fn subscribe_observer(
        &self,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
        delivery: DeliveryClass,
    ) -> SdkResult<Subscription> {
        let glob = PathGlob::new(path_glob)?;
        let filter = RouteFilter::new(GrantTarget::PathGlob(glob), schema);
        Ok(self.ctx.subscribe_observer(filter, delivery))
    }

    /// Publishes this adapter's connection health (`adapter.health@1`, see
    /// [`crate::health`]). Use it from a runner that keeps going while its device does not
    /// answer, together with a [`crate::HealthTracker`] so only changes are published.
    pub fn report_health(&self, report: &crate::health::HealthReport) -> SdkResult<()> {
        crate::health::publish_health(&self.ctx, report)?;
        Ok(())
    }

    /// Says the device or service this adapter talks to answered: its connection works.
    ///
    /// Call it wherever a runner (or a handler) hears from its device, and
    /// [`AdapterRuntime::not_connected`] wherever it cannot reach it. Both go through one
    /// [`crate::HealthTracker`] shared by every clone of this runtime, so a device that keeps
    /// answering, or keeps failing the same way, publishes `adapter.health@1` once, and the hub
    /// shows the integration as working or not working with the reason in plain words.
    /// Publishing never fails the caller.
    pub fn connected(&self) {
        let report = self.health.lock().tracker.succeeded();
        if let Some(report) = report {
            crate::health::publish_health_quietly(&self.ctx, &report);
        }
    }

    /// Says this adapter cannot reach its device or service, and why (the error as it is: the
    /// hub rewords it before people see it). It keeps trying on its own. See
    /// [`AdapterRuntime::connected`].
    pub fn not_connected(&self, reason: impl std::fmt::Display) {
        let report = self.health.lock().tracker.failed(reason.to_string());
        if let Some(report) = report {
            crate::health::publish_health_quietly(&self.ctx, &report);
        }
    }

    /// Says the device answered, but is not what the person entered it as (a bulb entered as a
    /// plug): `reason` is one sentence starting with "It" that says what it answered as and
    /// what to change, which the hub shows with the device's name in place of "It". Call it
    /// instead of [`AdapterRuntime::connected`] for as long as that stays true.
    pub fn answered_otherwise(&self, reason: impl std::fmt::Display) {
        let report = self.health.lock().tracker.answered_otherwise(reason.to_string());
        if let Some(report) = report {
            crate::health::publish_health_quietly(&self.ctx, &report);
        }
    }

    /// A [`crate::ConnectionReport`] for a shared transport helper (for example
    /// [`crate::SseConfig::with_connection_report`]) that feeds this adapter's health exactly
    /// like [`AdapterRuntime::connected`] and [`AdapterRuntime::not_connected`].
    pub fn connection_report(&self) -> crate::health::ConnectionReport {
        let runtime = self.without_state();
        Arc::new(move |outcome: Result<(), String>| match outcome {
            Ok(()) => runtime.connected(),
            Err(reason) => runtime.not_connected(reason),
        })
    }

    /// For an adapter that talks to several devices separately: says `device` answered.
    /// The devices fold into one report (see [`crate::PartsHealth`]): all answering is
    /// working, some is working with a note, none is not working.
    pub fn device_connected(&self, device: &str) {
        let report = {
            let mut health = self.health.lock();
            health.parts.connected(device);
            let folded = health.parts.report(&health.adapter);
            folded.and_then(|report| health.tracker.record(report))
        };
        if let Some(report) = report {
            crate::health::publish_health_quietly(&self.ctx, &report);
        }
    }

    /// For an adapter that talks to several devices separately: says `device` did not answer,
    /// and why. See [`AdapterRuntime::device_connected`].
    pub fn device_not_connected(&self, device: &str, reason: impl std::fmt::Display) {
        let report = {
            let mut health = self.health.lock();
            health.parts.not_connected(device, reason.to_string());
            let folded = health.parts.report(&health.adapter);
            folded.and_then(|report| health.tracker.record(report))
        };
        if let Some(report) = report {
            crate::health::publish_health_quietly(&self.ctx, &report);
        }
    }

    /// Records the outcome of one attempt to reach the device: `Ok` is
    /// [`AdapterRuntime::connected`], `Err` is [`AdapterRuntime::not_connected`]. Returns the
    /// outcome unchanged, so it can wrap a call in place.
    pub fn track<T, E: std::fmt::Display>(&self, outcome: Result<T, E>) -> Result<T, E> {
        match &outcome {
            Ok(_) => self.connected(),
            Err(err) => self.not_connected(err),
        }
        outcome
    }

    /// Convenience observer subscription for `clock.tick@1` events, so a poll looks like a push.
    pub fn subscribe_clock_ticks(&self, path_glob: impl AsRef<str>) -> SdkResult<Subscription> {
        self.subscribe_observer(
            path_glob,
            SchemaPattern::Exact(schemas::clock_tick()),
            DeliveryClass::Latest { capacity: 32 },
        )
    }
}

/// Incoming Request context delivered to [`AdapterApp`] Request handlers.
pub struct RequestContext<S = ()> {
    pub event: Event,
    pub runtime: AdapterRuntime<S>,
    pub thing: Option<ThingHandle>,
}

impl<S> Clone for RequestContext<S> {
    fn clone(&self) -> Self {
        Self {
            event: self.event.clone(),
            runtime: self.runtime.clone(),
            thing: self.thing.clone(),
        }
    }
}

impl<S> RequestContext<S> {
    /// Returns the adapter's typed shared state.
    pub fn state(&self) -> &S {
        self.runtime.state()
    }

    /// Returns a cloned [`Arc`] handle to the adapter's typed shared state.
    pub fn state_arc(&self) -> Arc<S> {
        self.runtime.state_arc()
    }

    /// Target [`Path`] of the incoming Request.
    pub fn path(&self) -> &Path {
        &self.event.path
    }

    /// Target [`ThingId`] of the incoming Request.
    pub fn thing_id(&self) -> ThingId {
        self.event.thing_id
    }

    /// [`SchemaName`] of the incoming Request.
    pub fn schema(&self) -> &SchemaName {
        &self.event.schema
    }

    /// Raw JSON payload of the incoming Request.
    pub fn payload(&self) -> &Value {
        &self.event.payload
    }

    /// [`CorrelationId`] of the incoming Request.
    pub fn correlation_id(&self) -> Option<CorrelationId> {
        self.event.correlation_id()
    }

    /// Trace identifier from the incoming Request's causality envelope.
    pub fn trace_id(&self) -> Uuid {
        self.event.causality.trace_id
    }

    /// Principal that submitted the incoming Request.
    pub fn emitter(&self) -> &PrincipalId {
        &self.event.emitter
    }

    /// Emits a `Fact` Event on the target Thing causally linked to this Request.
    pub fn emit_fact_caused_by(&self, schema: SchemaName, payload: Value) -> SdkResult<EventId> {
        let origin = self.runtime.ctx().manifest().principal_kind.origin();
        let fact = Event::derived_from(
            &self.event,
            self.event.thing_id,
            self.event.path.clone(),
            schema,
            payload,
            EventKind::Fact,
            self.runtime.principal().clone(),
            origin,
        );
        Ok(self.runtime.ctx().emit(fact)?)
    }

    /// Emits a typed `Fact` Event on the target Thing causally linked to this Request.
    pub fn emit_typed_fact_caused_by<T: TypedSchema>(&self, payload: &T) -> SdkResult<EventId> {
        let value = serde_json::to_value(payload)?;
        self.emit_fact_caused_by(T::schema_name(), value)
    }
}

/// Fluent builder for constructing a validated [`AdapterApp`].
pub struct AdapterAppBuilder<S = ()> {
    name: String,
    version: String,
    principal: PrincipalId,
    principal_kind: PrincipalKind,
    subscriber_class: SubscriberClass,
    owned_prefix: Path,
    schemas_to_register: BTreeMap<SchemaName, Schema>,
    schemas_emitted: BTreeSet<SchemaName>,
    schemas_accepted: BTreeSet<SchemaName>,
    extra_grants: Vec<Grant>,
    sandbox: Vec<SandboxCapability>,
    things: Vec<ThingDecl>,
    handlers: Vec<RegisteredHandler<S>>,
    runners: Vec<RunHookFn<S>>,
    inits: Vec<RunHookFn<S>>,
    request_delivery: DeliveryClass,
    state: Arc<S>,
}

impl AdapterAppBuilder<()> {
    /// Starts building an [`AdapterApp`] with `name` and `owned_prefix`.
    ///
    /// Defaults `principal` to `/adapters/{name}`, `version` to `"0.1.0"`,
    /// `principal_kind` to [`PrincipalKind::Adapter`], and sandbox egress to
    /// [`EgressRule::None`] unless explicitly configured.
    pub fn new(name: impl Into<String>, owned_prefix: impl AsRef<str>) -> SdkResult<Self> {
        let name = name.into();
        let owned_prefix = Path::new(owned_prefix)?;
        let principal = PrincipalId::new(format!("/adapters/{name}"))?;

        let mut schemas_to_register = BTreeMap::new();
        let err_schema = schemas::adapter_error_schema();
        schemas_to_register.insert(err_schema.name.clone(), err_schema);

        let mut schemas_emitted = BTreeSet::new();
        schemas_emitted.insert(SchemaName::adapter_health());
        schemas_emitted.insert(schemas::adapter_error());

        Ok(Self {
            name,
            version: "0.1.0".to_string(),
            principal,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            schemas_to_register,
            schemas_emitted,
            schemas_accepted: BTreeSet::new(),
            extra_grants: Vec::new(),
            sandbox: Vec::new(),
            things: Vec::new(),
            handlers: Vec::new(),
            runners: Vec::new(),
            inits: Vec::new(),
            request_delivery: DeliveryClass::Reliable { capacity: 128 },
            state: Arc::new(()),
        })
    }

    /// Attaches typed shared state `S` readable from `on_init`, `on_run` and Request handlers
    /// through `rt.state()` / `req.state()`.
    ///
    /// Handlers, runners and init hooks registered *before* this call keep working: they are
    /// adapted to a stateless `AdapterRuntime<()>` view that shares the same context and Things.
    pub fn with_state<S: Send + Sync + 'static>(self, state: S) -> AdapterAppBuilder<S> {
        AdapterAppBuilder {
            name: self.name,
            version: self.version,
            principal: self.principal,
            principal_kind: self.principal_kind,
            subscriber_class: self.subscriber_class,
            owned_prefix: self.owned_prefix,
            schemas_to_register: self.schemas_to_register,
            schemas_emitted: self.schemas_emitted,
            schemas_accepted: self.schemas_accepted,
            extra_grants: self.extra_grants,
            sandbox: self.sandbox,
            things: self.things,
            handlers: self
                .handlers
                .into_iter()
                .map(handler_without_state::<S>)
                .collect(),
            runners: self
                .runners
                .into_iter()
                .map(hook_without_state::<S>)
                .collect(),
            inits: self
                .inits
                .into_iter()
                .map(hook_without_state::<S>)
                .collect(),
            request_delivery: self.request_delivery,
            state: Arc::new(state),
        }
    }
}

impl<S: Send + Sync + 'static> AdapterAppBuilder<S> {
    /// Sets the manifest version string.
    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// Overrides the adapter's [`PrincipalId`].
    pub fn principal(mut self, principal: PrincipalId) -> Self {
        self.principal = principal;
        self
    }

    /// Sets the adapter's [`PrincipalKind`] (note: `totem-core` forbids `Human` for adapters).
    pub fn principal_kind(mut self, kind: PrincipalKind) -> Self {
        self.principal_kind = kind;
        self
    }

    /// Sets the adapter's [`SubscriberClass`].
    pub fn subscriber_class(mut self, class: SubscriberClass) -> Self {
        self.subscriber_class = class;
        self
    }

    /// Declares a [`Schema`] to register on startup (and adds its `RegisterSchema` Grant).
    pub fn register_schema(mut self, schema: Schema) -> Self {
        self.schemas_to_register.insert(schema.name.clone(), schema);
        self
    }

    /// Declares multiple [`Schema`]s to register on startup.
    pub fn register_schemas(mut self, schemas: impl IntoIterator<Item = Schema>) -> Self {
        for schema in schemas {
            self.schemas_to_register.insert(schema.name.clone(), schema);
        }
        self
    }

    /// Declares a schema this adapter emits (adds `BusAction::Emit` Grant on `owned_prefix/**`).
    pub fn emit_schema(mut self, schema: SchemaName) -> Self {
        self.schemas_emitted.insert(schema);
        self
    }

    /// Declares multiple schemas this adapter emits.
    pub fn emit_schemas(mut self, schemas: impl IntoIterator<Item = SchemaName>) -> Self {
        for schema in schemas {
            self.schemas_emitted.insert(schema);
        }
        self
    }

    /// Declares a schema this adapter accepts for Requests (adds `BusAction::Receive` Grant on `owned_prefix/**`).
    pub fn accept_schema(mut self, schema: SchemaName) -> Self {
        self.schemas_accepted.insert(schema);
        self
    }

    /// Declares multiple schemas this adapter accepts for Requests.
    pub fn accept_schemas(mut self, schemas: impl IntoIterator<Item = SchemaName>) -> Self {
        for schema in schemas {
            self.schemas_accepted.insert(schema);
        }
        self
    }

    /// Declares a [`TypedSchema`] as both registered and emitted.
    pub fn emit_typed_schema<T: TypedSchema>(self) -> Self {
        self.register_schema(T::schema_descriptor())
            .emit_schema(T::schema_name())
    }

    /// Declares a [`TypedSchema`] as registered, emitted, and accepted.
    pub fn bidirectional_typed_schema<T: TypedSchema>(self) -> Self {
        self.register_schema(T::schema_descriptor())
            .emit_schema(T::schema_name())
            .accept_schema(T::schema_name())
    }

    /// Adds a sandbox [`EgressRule`].
    pub fn egress(mut self, rule: EgressRule) -> Self {
        self.sandbox.push(SandboxCapability::Egress(rule));
        self
    }

    /// Declares no network egress (`EgressRule::None`).
    pub fn egress_none(self) -> Self {
        self.egress(EgressRule::None)
    }

    /// Declares strictly private/local CIDR egress (`EgressRule::LocalOnly`).
    pub fn egress_local_only<I, T>(self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.egress(EgressRule::LocalOnly {
            cidrs: cidrs.into_iter().map(Into::into).collect(),
        })
    }

    /// Declares host-allowlist internet egress (`EgressRule::HostPattern`).
    pub fn egress_hosts<I, T>(self, hosts: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.egress(EgressRule::HostPattern {
            hosts: hosts.into_iter().map(Into::into).collect(),
        })
    }

    /// Declares an opaque vault secret handle (`SecretMode::OpaqueHandle`).
    pub fn secret_opaque(mut self, handle: impl Into<String>) -> Self {
        self.sandbox
            .push(SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: handle.into(),
            }));
        self
    }

    /// Declares a direct local-only secret handle (`SecretMode::DirectLocalOnly`).
    ///
    /// Note: `totem-core` enforces the Exfiltration Triangle and rejects combining
    /// `DirectLocalOnly` with internet egress.
    pub fn secret_direct_local(mut self, handle: impl Into<String>) -> Self {
        self.sandbox
            .push(SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                handle: handle.into(),
            }));
        self
    }

    /// Declares a hardware capability (e.g. `"serial:/dev/ttyUSB0"` or `"usb:0403:6001"`).
    pub fn hardware(mut self, spec: impl Into<String>) -> Self {
        self.sandbox.push(SandboxCapability::Hardware(spec.into()));
        self
    }

    /// Adds an explicit [`SandboxCapability`].
    pub fn sandbox(mut self, capability: SandboxCapability) -> Self {
        self.sandbox.push(capability);
        self
    }

    /// Appends a custom [`Grant`] to the manifest's `bus_grants`.
    pub fn grant(mut self, grant: Grant) -> Self {
        self.extra_grants.push(grant);
        self
    }

    /// Adds a `BusAction::Receive` Allow Grant on `path_glob` for `schema`.
    pub fn allow_receive(
        mut self,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Self> {
        let glob = PathGlob::new(path_glob)?;
        self.extra_grants.push(Grant::new(
            self.principal.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(glob),
            schema,
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        Ok(self)
    }

    /// Adds a `BusAction::Request` Allow Grant on `path_glob` for `schema`.
    pub fn allow_request(
        mut self,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Self> {
        let glob = PathGlob::new(path_glob)?;
        self.extra_grants.push(Grant::new(
            self.principal.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(glob),
            schema,
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        Ok(self)
    }

    /// Adds a `BusAction::Emit` Allow Grant on `path_glob` for `schema`.
    pub fn allow_emit(
        mut self,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
    ) -> SdkResult<Self> {
        let glob = PathGlob::new(path_glob)?;
        self.extra_grants.push(Grant::new(
            self.principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(glob),
            schema,
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        Ok(self)
    }

    /// Adds a `BusAction::Mount` Allow Grant on `path_glob`.
    pub fn allow_mount(mut self, path_glob: impl AsRef<str>) -> SdkResult<Self> {
        let glob = PathGlob::new(path_glob)?;
        self.extra_grants.push(Grant::new(
            self.principal.clone(),
            BusAction::Mount,
            GrantTarget::PathGlob(glob),
            SchemaPattern::Exact(SchemaName::path_mount()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        Ok(self)
    }

    /// Adds a `BusAction::Spawn` Allow Grant on `path_glob`.
    pub fn allow_spawn(mut self, path_glob: impl AsRef<str>) -> SdkResult<Self> {
        let glob = PathGlob::new(path_glob)?;
        self.extra_grants.push(Grant::new(
            self.principal.clone(),
            BusAction::Spawn,
            GrantTarget::PathGlob(glob),
            SchemaPattern::Exact(SchemaName::adapter_health()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        Ok(self)
    }

    /// Grants `Receive` permission on `/**` for `clock.tick@1` so this adapter can poll on ticks.
    pub fn allow_clock_ticks(self) -> Self {
        self.allow_receive("/**", SchemaPattern::Exact(schemas::clock_tick()))
            .expect("static /** glob is valid")
    }

    /// Declares a Thing to be mounted automatically before the adapter signals readiness.
    pub fn mount_thing(
        mut self,
        path: impl AsRef<str>,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> SdkResult<Self> {
        let parsed = Path::new(path)?;
        for s in &schemas_emitted {
            self.schemas_emitted.insert(s.clone());
        }
        for s in &schemas_accepted {
            self.schemas_accepted.insert(s.clone());
        }
        self.things.push(ThingDecl {
            path: parsed,
            schemas_emitted,
            schemas_accepted,
        });
        Ok(self)
    }

    /// Overrides the [`DeliveryClass`] used for Request handler subscriptions.
    pub fn request_delivery(mut self, delivery: DeliveryClass) -> Self {
        self.request_delivery = delivery;
        self
    }

    /// Registers a typed Request handler for `(path_glob, schema)`.
    ///
    /// Automatically deserializes the Request payload into `T`, preserves causality
    /// and monotonic provenance on the correlated Response, and converts handler or
    /// deserialization errors into a correlated `adapter.error@1` Response.
    pub fn on_request<T, F, Fut>(
        mut self,
        path_glob: impl AsRef<str>,
        schema: SchemaName,
        handler: F,
    ) -> SdkResult<Self>
    where
        T: DeserializeOwned + Send + 'static,
        F: Fn(RequestContext<S>, T) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<HandlerResponse>> + Send + 'static,
    {
        let glob = PathGlob::new(path_glob)?;
        self.schemas_accepted.insert(schema.clone());
        self.schemas_emitted.insert(schema.clone());
        let handler = Arc::new(handler);
        let func: RequestHandlerFn<S> = Arc::new(move |req: RequestContext<S>| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                // Deserialize straight from the borrowed payload: `serde_json` implements
                // `Deserializer` for `&Value`, which avoids one deep clone of the whole
                // Request payload per Request. The two deserializers differ only in whether
                // strings reach the visitor borrowed or owned, so a hand-written visitor
                // that accepts only `visit_string` would fail here; on any error we retry
                // through the owned path, which makes the outcome identical to the previous
                // `from_value(payload.clone())` behaviour for every `DeserializeOwned` target.
                let typed_payload: T = match T::deserialize(&req.event.payload) {
                    Ok(value) => value,
                    Err(_) => serde_json::from_value(req.event.payload.clone())?,
                };
                handler(req, typed_payload).await
            })
        });
        self.handlers.push(RegisteredHandler::new(
            glob,
            SchemaPattern::Exact(schema),
            func,
        ));
        Ok(self)
    }

    /// Registers a typed Request handler inferring the [`SchemaName`] and descriptor from `T: TypedSchema`.
    pub fn on_request_typed<T, F, Fut>(
        self,
        path_glob: impl AsRef<str>,
        handler: F,
    ) -> SdkResult<Self>
    where
        T: TypedSchema,
        F: Fn(RequestContext<S>, T) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<HandlerResponse>> + Send + 'static,
    {
        self.register_schema(T::schema_descriptor())
            .on_request::<T, F, Fut>(path_glob, T::schema_name(), handler)
    }

    /// Registers a raw JSON Request handler for `(path_glob, schema_pattern)`.
    pub fn on_request_json<F, Fut>(
        mut self,
        path_glob: impl AsRef<str>,
        schema: SchemaPattern,
        handler: F,
    ) -> SdkResult<Self>
    where
        F: Fn(RequestContext<S>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<HandlerResponse>> + Send + 'static,
    {
        let glob = PathGlob::new(path_glob)?;
        if let SchemaPattern::Exact(ref name) = schema {
            self.schemas_accepted.insert(name.clone());
            self.schemas_emitted.insert(name.clone());
        }
        let handler = Arc::new(handler);
        let func: RequestHandlerFn<S> = Arc::new(move |req: RequestContext<S>| {
            let handler = Arc::clone(&handler);
            Box::pin(async move { handler(req).await })
        });
        self.handlers
            .push(RegisteredHandler::new(glob, schema, func));
        Ok(self)
    }

    /// Registers an async background task executed while the adapter is running.
    ///
    /// May be called multiple times; every hook runs concurrently and is notified
    /// via `rt.shutdown()` when the supervisor stops the adapter.
    ///
    /// Readiness is published only after every runner has been polled once, so anything a runner
    /// does before its first `.await` (subscribing to the events it reacts to, above all) is in
    /// place when [`AdapterApp::wait_ready`] returns. Set-up that happens after an await is not
    /// covered; do it in [`AdapterAppBuilder::on_init`] instead if callers must be able to rely on
    /// it.
    pub fn on_run<F, Fut>(mut self, runner: F) -> Self
    where
        F: Fn(AdapterRuntime<S>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<()>> + Send + 'static,
    {
        let runner = Arc::new(runner);
        self.runners.push(Arc::new(move |rt: AdapterRuntime<S>| {
            let runner = Arc::clone(&runner);
            Box::pin(async move { runner(rt).await })
        }));
        self
    }

    /// Registers an async startup/discovery hook that runs **before** the adapter signals
    /// readiness, in registration order, after schemas are registered, declarative Things are
    /// mounted and Request routes are subscribed.
    ///
    /// Ideal for initial discovery or an authenticated handshake that must finish before
    /// callers observe the adapter as ready. Every hook is raced against shutdown, so a
    /// supervisor stop cancels startup cleanly. If a hook returns an error, readiness is
    /// published as failed and [`AdapterApp::wait_ready`] reports it instead of hanging.
    pub fn on_init<F, Fut>(mut self, init: F) -> Self
    where
        F: Fn(AdapterRuntime<S>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<()>> + Send + 'static,
    {
        let init = Arc::new(init);
        self.inits.push(Arc::new(move |rt: AdapterRuntime<S>| {
            let init = Arc::clone(&init);
            Box::pin(async move { init(rt).await })
        }));
        self
    }

    /// Validates the manifest and constructs the runnable [`AdapterApp`].
    pub fn build(self) -> SdkResult<AdapterApp<S>> {
        let owned_glob = if self.owned_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", self.owned_prefix.as_str()))?
        };
        let bus_path = Path::new("/system/bus").expect("static /system/bus path is valid");

        let mut bus_grants = Vec::new();
        for schema_name in self.schemas_to_register.keys() {
            bus_grants.push(
                Grant::new(
                    self.principal.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(bus_path.clone()),
                    SchemaPattern::Exact(schema_name.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                )
                .with_follow_new(true),
            );
        }
        for schema_name in &self.schemas_emitted {
            bus_grants.push(Grant::new(
                self.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(owned_glob.clone()),
                SchemaPattern::Exact(schema_name.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        for schema_name in &self.schemas_accepted {
            bus_grants.push(Grant::new(
                self.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(owned_glob.clone()),
                SchemaPattern::Exact(schema_name.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        for mut grant in self.extra_grants {
            grant.principal = self.principal.clone();
            bus_grants.push(grant);
        }

        let sandbox = if self.sandbox.is_empty() {
            vec![SandboxCapability::Egress(EgressRule::None)]
        } else {
            self.sandbox
        };

        let manifest = AdapterManifest {
            name: self.name,
            version: self.version,
            principal: self.principal,
            principal_kind: self.principal_kind,
            subscriber_class: self.subscriber_class,
            owned_prefix: self.owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: self.schemas_emitted.into_iter().collect(),
            schemas_accepted: self.schemas_accepted.into_iter().collect(),
            bus_grants,
            sandbox,
        };
        manifest.validate()?;

        let (ready_tx, ready_rx) = watch::channel((0u64, ReadyState::Pending));

        Ok(AdapterApp {
            manifest,
            schemas_to_register: self.schemas_to_register.into_values().collect(),
            things: self.things,
            handlers: Arc::new(self.handlers),
            runners: self.runners,
            inits: self.inits,
            request_delivery: self.request_delivery,
            state: self.state,
            ready_tx,
            ready_rx,
            run_generation: AtomicU64::new(0),
        })
    }
}

/// Complete, ergonomic Totem [`Adapter`] implementation built via [`AdapterApp::builder`].
pub struct AdapterApp<S = ()> {
    manifest: AdapterManifest,
    schemas_to_register: Vec<Schema>,
    things: Vec<ThingDecl>,
    handlers: Arc<Vec<RegisteredHandler<S>>>,
    runners: Vec<RunHookFn<S>>,
    inits: Vec<RunHookFn<S>>,
    request_delivery: DeliveryClass,
    state: Arc<S>,
    ready_tx: watch::Sender<(u64, ReadyState)>,
    ready_rx: watch::Receiver<(u64, ReadyState)>,
    /// Monotonic run counter: incremented at the start of every `Adapter::run`.
    run_generation: AtomicU64,
}

impl AdapterApp<()> {
    /// Starts a fluent [`AdapterAppBuilder`] for a new Adapter.
    pub fn builder(
        name: impl Into<String>,
        owned_prefix: impl AsRef<str>,
    ) -> SdkResult<AdapterAppBuilder> {
        AdapterAppBuilder::new(name, owned_prefix)
    }
}

impl<S> AdapterApp<S> {
    /// Waits until the adapter has registered its schemas, mounted its declared Things,
    /// subscribed all Request handler routes and finished every `on_init` hook.
    ///
    /// Returns [`SdkError::Protocol`] when startup failed, and [`SdkError::Disconnected`]
    /// when the adapter stopped (and dropped its readiness channel) before becoming ready.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        let mut rx = self.ready_rx.clone();
        loop {
            let state = rx.borrow_and_update().1.clone();
            match state {
                ReadyState::Ready => return Ok(()),
                ReadyState::Failed(message) => return Err(SdkError::Protocol(message)),
                ReadyState::Stopped => return Err(self.stopped_error()),
                ReadyState::Pending => {}
            }
            if rx.changed().await.is_err() {
                return Err(self.stopped_error());
            }
        }
    }

    /// Waits for readiness of a run strictly newer than `min_exclusive_gen`.
    ///
    /// States published by an earlier (possibly restarted) run are ignored, so a caller never
    /// observes a stale `Ready` or `Failed` left behind by a previous generation.
    pub async fn wait_ready_after(&self, min_exclusive_gen: u64) -> SdkResult<()> {
        let mut rx = self.ready_rx.clone();
        loop {
            let (generation, state) = {
                let current = rx.borrow_and_update();
                (current.0, current.1.clone())
            };
            if generation > min_exclusive_gen {
                match state {
                    ReadyState::Ready => return Ok(()),
                    ReadyState::Failed(message) => return Err(SdkError::Protocol(message)),
                    ReadyState::Stopped => return Err(self.stopped_error()),
                    ReadyState::Pending => {}
                }
            }
            if rx.changed().await.is_err() {
                return Err(self.stopped_error());
            }
        }
    }

    /// Number of times this app's `run` has started (`0` before the first run).
    pub fn run_generation(&self) -> u64 {
        self.run_generation.load(Ordering::SeqCst)
    }

    fn stopped_error(&self) -> SdkError {
        SdkError::Disconnected(format!(
            "adapter '{}' is not running (stopped before becoming ready)",
            self.manifest.name
        ))
    }

    /// Publishes `state` for run `generation`, unless a newer run already took over.
    fn publish_state(&self, generation: u64, state: ReadyState) {
        if self.run_generation.load(Ordering::SeqCst) == generation {
            let _ = self.ready_tx.send((generation, state));
        }
    }

    /// Returns the typed shared state configured through [`AdapterAppBuilder::with_state`].
    pub fn state(&self) -> &S {
        &self.state
    }

    /// Returns a cloned [`Arc`] handle to the typed shared state.
    pub fn state_arc(&self) -> Arc<S> {
        Arc::clone(&self.state)
    }

    fn find_handler<'a>(
        handlers: &'a [RegisteredHandler<S>],
        event: &Event,
    ) -> Option<&'a RegisteredHandler<S>> {
        // Equivalent to `handlers.filter(matches).max_by_key(specificity_key)`: both keep the
        // LAST element among equally specific matches, hence `>=` rather than `>`.
        let mut best: Option<&'a RegisteredHandler<S>> = None;
        let mut best_key: Option<((u8, usize, usize, usize), u8)> = None;
        for handler in handlers {
            if !handler.matches_path(&event.path) || !handler.schema.matches(&event.schema) {
                continue;
            }
            let key = handler.specificity_key();
            let better = match best_key {
                None => true,
                Some(current) => key >= current,
            };
            if better {
                best = Some(handler);
                best_key = Some(key);
            }
        }
        best
    }
}

#[async_trait]
impl<S: Send + Sync + 'static> Adapter for AdapterApp<S> {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.run_guarded(ctx, shutdown).await
    }
}

/// Drives `runner` to completion, sending on `polled` as soon as its first poll returns.
///
/// Readiness waits on that signal, so whatever a runner does before its first await (typically
/// subscribing to the events it reacts to) has happened by the time callers see the adapter ready.
async fn signal_first_poll<F: Future>(runner: F, polled: oneshot::Sender<()>) -> F::Output {
    let mut runner = std::pin::pin!(runner);
    let mut polled = Some(polled);
    std::future::poll_fn(move |cx| {
        let poll = runner.as_mut().poll(cx);
        if let Some(polled) = polled.take() {
            let _ = polled.send(());
        }
        poll
    })
    .await
}

/// RAII cleanup for one `Adapter::run` generation.
///
/// Aborts every spawned task on drop — including when an `on_init` hook panics — and publishes a
/// terminal readiness state so `wait_ready()` can never hang on a dead or panicked run.
struct RunCleanupGuard<'a> {
    sub_tasks: Vec<tokio::task::JoinHandle<()>>,
    runner_tasks: Vec<tokio::task::JoinHandle<()>>,
    handler_tasks: JoinSet<()>,
    ready_tx: &'a watch::Sender<(u64, ReadyState)>,
    run_generation: &'a AtomicU64,
    my_gen: u64,
    terminal_published: bool,
}

impl Drop for RunCleanupGuard<'_> {
    fn drop(&mut self) {
        for task in self.sub_tasks.drain(..) {
            task.abort();
        }
        for task in self.runner_tasks.drain(..) {
            task.abort();
        }
        self.handler_tasks.abort_all();
        if !self.terminal_published && self.run_generation.load(Ordering::SeqCst) == self.my_gen {
            let _ = self.ready_tx.send((
                self.my_gen,
                ReadyState::Failed("adapter task exited unexpectedly or panicked".to_string()),
            ));
        }
    }
}

impl<S: Send + Sync + 'static> AdapterApp<S> {
    async fn run_guarded(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let my_gen = self.run_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.publish_state(my_gen, ReadyState::Pending);

        let mut cleanup = RunCleanupGuard {
            sub_tasks: Vec::new(),
            runner_tasks: Vec::new(),
            handler_tasks: JoinSet::new(),
            ready_tx: &self.ready_tx,
            run_generation: &self.run_generation,
            my_gen,
            terminal_published: false,
        };

        // A panic anywhere in the run (an init hook, mounting, dispatch) stops it as failed
        // rather than ending the task with the adapter still marked running.
        let outcome = crate::panic::catch_panic(self.run_app(ctx, shutdown, my_gen, &mut cleanup))
            .await
            .unwrap_or_else(|message| Err(crate::panic::panic_failure(&message)));
        cleanup.terminal_published = true;
        match &outcome {
            Ok(_) => self.publish_state(my_gen, ReadyState::Stopped),
            Err(err) => self.publish_state(my_gen, ReadyState::Failed(err.to_string())),
        }
        outcome
    }

    async fn run_app(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
        my_gen: u64,
        cleanup: &mut RunCleanupGuard<'_>,
    ) -> Result<(), CoreError> {
        // 1. Register declared schemas via public AdapterContext API.
        //    One refused stops the adapter with a reason that names it.
        crate::definitions::register_definitions(&ctx, self.schemas_to_register.iter().cloned())?;

        // 2. Mount declaratively specified Things before signaling ready.
        let runtime = AdapterRuntime::new(ctx.clone(), shutdown.clone(), Arc::clone(&self.state));
        for decl in &self.things {
            runtime
                .mount_thing(
                    decl.path.as_str(),
                    decl.schemas_emitted.clone(),
                    decl.schemas_accepted.clone(),
                )
                .map_err(CoreError::from)?;
        }

        // 3. Subscribe distinct Request handler routes BEFORE signaling ready so callers
        //    never observe spurious NoRoute races after wait_ready().
        let mut distinct_filters: Vec<(PathGlob, SchemaPattern)> = Vec::new();
        for handler in self.handlers.iter() {
            // Compare by reference so the dedup pass does not clone a glob and a schema
            // pattern per registered handler; `PathGlob` and `SchemaPattern` are `PartialEq`.
            let already_present = distinct_filters
                .iter()
                .any(|(glob, schema)| glob == &handler.path_glob && schema == &handler.schema);
            if !already_present {
                distinct_filters.push((handler.path_glob.clone(), handler.schema.clone()));
            }
        }

        let (req_tx, mut req_rx) = mpsc::channel::<Delivery>(256);
        for (glob, schema) in distinct_filters {
            let filter = RouteFilter::new(GrantTarget::PathGlob(glob), schema).with_retained(false);
            let sub = ctx.subscribe(filter, self.request_delivery);
            let tx = req_tx.clone();
            let mut task_shutdown = shutdown.clone();
            cleanup.sub_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = task_shutdown.changed() => {
                            if changed.is_err() || *task_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_delivery = sub.recv() => {
                            let Some(delivery) = maybe_delivery else {
                                break;
                            };
                            if matches!(delivery.event.kind, EventKind::Request { .. }) {
                                if tx.send(delivery).await.is_err() {
                                    break;
                                }
                            } else if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                        }
                    }
                }
            }));
        }
        drop(req_tx);

        // 4. Run startup/discovery hooks sequentially, awaiting each one and racing it against
        //    shutdown. Readiness is NOT signaled until every hook has completed successfully.
        for init in &self.inits {
            let rt = runtime.clone();
            let hook = Arc::clone(init);
            match await_init_hook(&mut shutdown, hook(rt)).await {
                InitOutcome::Completed(Ok(())) => {}
                InitOutcome::Completed(Err(err)) => return Err(CoreError::from(err)),
                InitOutcome::Cancelled => return Ok(()),
            }
        }

        // 5. Spawn background runner hooks concurrently. A runner is the adapter's connection
        //    to its device or service: when one ends with an error, the adapter stops with that
        //    error, so its supervisor sees it is not working and starts it again, instead of the
        //    adapter looking healthy with nothing behind it.
        //    A runner that panics is a failure too: its task would otherwise end silently.
        let (runner_failed_tx, mut runner_failed_rx) = mpsc::unbounded_channel::<CoreError>();
        let mut first_polls = Vec::with_capacity(self.runners.len());
        for runner in &self.runners {
            let rt = runtime.clone();
            let hook = Arc::clone(runner);
            let failed = runner_failed_tx.clone();
            let (polled_tx, polled_rx) = oneshot::channel();
            first_polls.push(polled_rx);
            cleanup.runner_tasks.push(tokio::spawn(async move {
                match crate::panic::catch_panic(signal_first_poll(hook(rt), polled_tx)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        let _ = failed.send(CoreError::Adapter(err.to_string()));
                    }
                    Err(message) => {
                        let _ = failed.send(crate::panic::panic_failure(&message));
                    }
                }
            }));
        }
        drop(runner_failed_tx);

        // 6. Wait until every runner has been polled once. A runner subscribes before its first
        //    await, so readiness published any earlier would let an event emitted right after
        //    `wait_ready()` reach no subscriber and be lost. A runner that panicked drops its
        //    sender, which ends the wait for it just the same.
        for mut polled in first_polls {
            loop {
                tokio::select! {
                    _ = &mut polled => break,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                }
            }
        }

        // 7. Mark ready now that schemas, Things, Request subscriptions, init hooks and every
        //    runner's set-up up to its first await are done.
        self.publish_state(my_gen, ReadyState::Ready);

        // 8. Dispatch incoming Request events until shutdown.
        let mut seen_order: VecDeque<EventId> = VecDeque::new();
        let mut seen_ids: HashSet<EventId> = HashSet::new();
        const MAX_SEEN_REQUESTS: usize = 2048;
        // H3: bound concurrent handlers so a Request flood cannot exhaust tasks or file handles.
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
        let mut requests_open = true;

        loop {
            if *shutdown.borrow() {
                break;
            }
            // Reap finished handlers so the JoinSet never grows without bound; one that panicked
            // stops the adapter.
            while let Some(joined) = cleanup.handler_tasks.try_join_next() {
                if let Err(joined) = joined {
                    if joined.is_panic() {
                        let message = crate::panic::panic_message(joined.into_panic().as_ref());
                        return Err(crate::panic::panic_failure(&message));
                    }
                }
            }

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                Some(failure) = runner_failed_rx.recv() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    tracing::debug!(adapter = %self.manifest.name, error = %failure, "a background task ended with an error");
                    return Err(failure);
                }
                // A request handler that panicked is a fault in the adapter's own code: stop, so
                // the adapter is seen not working and started again.
                Some(Err(joined)) = cleanup.handler_tasks.join_next() => {
                    if joined.is_panic() && !*shutdown.borrow() {
                        let message = crate::panic::panic_message(joined.into_panic().as_ref());
                        return Err(crate::panic::panic_failure(&message));
                    }
                }
                maybe_delivery = req_rx.recv(), if requests_open => {
                    let Some(delivery) = maybe_delivery else {
                        // No handler routes were registered; wait for shutdown (or a runner).
                        requests_open = false;
                        continue;
                    };

                    // Deduplicate if multiple overlapping handler subscriptions received the same Request.
                    if !seen_ids.insert(delivery.event.id) {
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                        continue;
                    }
                    seen_order.push_back(delivery.event.id);
                    if seen_order.len() > MAX_SEEN_REQUESTS {
                        if let Some(oldest) = seen_order.pop_front() {
                            seen_ids.remove(&oldest);
                        }
                    }

                    // Wait for a free handler slot, but never block shutdown on a busy pool.
                    let permit = tokio::select! {
                        biased;
                        changed = shutdown.changed() => {
                            let _ = changed;
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                            break;
                        }
                        permit = Arc::clone(&permits).acquire_owned() => permit,
                    };
                    let Ok(permit) = permit else {
                        break;
                    };

                    let handlers = Arc::clone(&self.handlers);
                    let rt = runtime.clone();
                    let mut handler_shutdown = shutdown.clone();
                    cleanup.handler_tasks.spawn(async move {
                        let _permit = permit;
                        run_request_handler(&handlers, rt, delivery, &mut handler_shutdown).await;
                    });
                }
            }
        }

        Ok(())
    }
}

/// Runs one Request handler, abandoning it on adapter shutdown or when its deadline expires.
async fn run_request_handler<S>(
    handlers: &[RegisteredHandler<S>],
    runtime: AdapterRuntime<S>,
    delivery: Delivery,
    shutdown: &mut watch::Receiver<bool>,
) where
    S: Send + Sync + 'static,
{
    let deadline_ms = match &delivery.event.kind {
        EventKind::Request { deadline_ms, .. } => *deadline_ms,
        _ => 0,
    };

    let dispatch = dispatch_single_request(handlers, runtime, delivery);
    tokio::pin!(dispatch);
    let deadline = async move {
        if deadline_ms == 0 {
            std::future::pending::<()>().await;
        } else {
            tokio::time::sleep(Duration::from_millis(deadline_ms)).await;
        }
    };
    tokio::pin!(deadline);

    tokio::select! {
        biased;
        _ = dispatch.as_mut() => {}
        _ = deadline.as_mut() => {
            tracing::warn!(
                deadline_ms,
                "request handler exceeded its deadline; abandoning it"
            );
        }
        changed = shutdown.changed() => {
            if changed.is_err() || *shutdown.borrow() {
                tracing::debug!("request handler abandoned: adapter is stopping");
            }
        }
    }
}

/// Outcome of awaiting one `on_init` hook while racing it against adapter shutdown.
enum InitOutcome {
    Completed(SdkResult<()>),
    Cancelled,
}

async fn await_init_hook<F>(shutdown: &mut watch::Receiver<bool>, hook: F) -> InitOutcome
where
    F: Future<Output = SdkResult<()>>,
{
    // L3: honour a stop signal raised before the hook is first polled.
    if *shutdown.borrow() {
        return InitOutcome::Cancelled;
    }
    let mut hook = std::pin::pin!(hook);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return InitOutcome::Cancelled;
                }
            }
            result = hook.as_mut() => return InitOutcome::Completed(result),
        }
    }
}

/// Adapts a handler registered on a stateless builder to a stateful runtime.
fn handler_without_state<S: Send + Sync + 'static>(
    handler: RegisteredHandler<()>,
) -> RegisteredHandler<S> {
    let func: RequestHandlerFn<S> = {
        let func = handler.func;
        Arc::new(move |req: RequestContext<S>| {
            let func = Arc::clone(&func);
            Box::pin(async move {
                let stateless = RequestContext {
                    event: req.event,
                    runtime: req.runtime.without_state(),
                    thing: req.thing,
                };
                func(stateless).await
            })
        })
    };
    RegisteredHandler::new(handler.path_glob, handler.schema, func)
}

/// Adapts a runner or init hook registered on a stateless builder to a stateful runtime.
fn hook_without_state<S: Send + Sync + 'static>(hook: RunHookFn<()>) -> RunHookFn<S> {
    Arc::new(move |rt: AdapterRuntime<S>| {
        let hook = Arc::clone(&hook);
        Box::pin(async move { hook(rt.without_state()).await })
    })
}

async fn dispatch_single_request<S>(
    handlers: &[RegisteredHandler<S>],
    runtime: AdapterRuntime<S>,
    delivery: Delivery,
) where
    S: Send + Sync + 'static,
{
    let event = delivery.event;
    let origin = runtime.ctx().manifest().principal_kind.origin();
    let thing = runtime.thing_at(&event.path);

    let result = match AdapterApp::<S>::find_handler(handlers, &event) {
        Some(handler) => {
            let req_ctx = RequestContext {
                event: event.clone(),
                runtime: runtime.clone(),
                thing,
            };
            (handler.func)(req_ctx).await
        }
        None => Err(SdkError::handler(
            "unhandled_request",
            format!(
                "no handler registered for path '{}' and schema '{}'",
                event.path, event.schema
            ),
        )),
    };

    match result {
        Ok(HandlerResponse::AlreadyResponded) => {}
        Ok(HandlerResponse::Json(payload)) => {
            let response = Event::response_to(
                &event,
                event.schema.clone(),
                payload,
                runtime.principal().clone(),
                origin,
            );
            if let Err(err) = runtime.ctx().emit(response) {
                tracing::warn!(
                    path = %event.path,
                    schema = %event.schema,
                    error = %err,
                    "Could not answer a request"
                );
            }
        }
        Ok(HandlerResponse::WithSchema { schema, payload }) => {
            let response = Event::response_to(
                &event,
                schema,
                payload,
                runtime.principal().clone(),
                origin,
            );
            if let Err(err) = runtime.ctx().emit(response) {
                tracing::warn!(
                    path = %event.path,
                    error = %err,
                    "Could not answer a request"
                );
            }
        }
        Err(handler_err) => {
            let err_payload =
                AdapterErrorPayload::new(handler_err.error_code(), handler_err.to_string());
            let payload_val = serde_json::to_value(&err_payload).unwrap_or_else(|_| {
                serde_json::json!({
                    "ok": false,
                    "code": "serialization_error",
                    "message": "failed to serialize adapter error payload"
                })
            });
            let response = Event::response_to(
                &event,
                schemas::adapter_error(),
                payload_val,
                runtime.principal().clone(),
                origin,
            );
            if let Err(emit_err) = runtime.ctx().emit(response) {
                tracing::warn!(
                    path = %event.path,
                    error = %emit_err,
                    "Could not report a failed request"
                );
            }
        }
    }

    if let Some(ack) = delivery.ack {
        ack.ack();
    }
}
