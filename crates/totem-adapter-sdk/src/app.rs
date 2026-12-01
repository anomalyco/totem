//! Ergonomic [`AdapterApp`] runtime, manifest builder, and typed Request dispatcher.
//!
//! Enables writing complete, grant-hardened Totem Adapters in under 60–150 lines
//! strictly over `totem-core`'s public [`Adapter`] and [`AdapterContext`] API.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{mpsc, watch};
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

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type RequestHandlerFn =
    Arc<dyn Fn(RequestContext) -> BoxFuture<'static, SdkResult<HandlerResponse>> + Send + Sync>;
type RunHookFn = Arc<dyn Fn(AdapterRuntime) -> BoxFuture<'static, SdkResult<()>> + Send + Sync>;

/// Declarative Thing mounted automatically when [`AdapterApp`] starts.
#[derive(Debug, Clone)]
struct ThingDecl {
    path: Path,
    schemas_emitted: Vec<SchemaName>,
    schemas_accepted: Vec<SchemaName>,
}

struct RegisteredHandler {
    path_glob: PathGlob,
    schema: SchemaPattern,
    func: RequestHandlerFn,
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

/// Runtime handle provided to [`AdapterApp`] background tasks and Request handlers.
#[derive(Clone)]
pub struct AdapterRuntime {
    ctx: AdapterContext,
    shutdown: watch::Receiver<bool>,
    things: Arc<RwLock<BTreeMap<Path, ThingHandle>>>,
}

impl AdapterRuntime {
    pub(crate) fn new(ctx: AdapterContext, shutdown: watch::Receiver<bool>) -> Self {
        Self {
            ctx,
            shutdown,
            things: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Returns the underlying public [`AdapterContext`].
    pub fn ctx(&self) -> &AdapterContext {
        &self.ctx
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

        let handle = ThingHandle::new(thing_id, parsed_path.clone(), self.ctx.clone());
        self.things.write().insert(parsed_path, handle.clone());
        Ok(handle)
    }

    /// Looks up a previously mounted [`ThingHandle`] by exact path.
    pub fn thing(&self, path: impl AsRef<str>) -> Option<ThingHandle> {
        let parsed = Path::new(path).ok()?;
        self.things.read().get(&parsed).cloned()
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

    /// Convenience observer subscription for `clock.tick@1` events (Principle 5 polling).
    pub fn subscribe_clock_ticks(&self, path_glob: impl AsRef<str>) -> SdkResult<Subscription> {
        self.subscribe_observer(
            path_glob,
            SchemaPattern::Exact(schemas::clock_tick()),
            DeliveryClass::Latest { capacity: 32 },
        )
    }
}

/// Incoming Request context delivered to [`AdapterApp`] Request handlers.
#[derive(Clone)]
pub struct RequestContext {
    pub event: Event,
    pub runtime: AdapterRuntime,
    pub thing: Option<ThingHandle>,
}

impl RequestContext {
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
pub struct AdapterAppBuilder {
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
    handlers: Vec<RegisteredHandler>,
    runners: Vec<RunHookFn>,
    request_delivery: DeliveryClass,
}

impl AdapterAppBuilder {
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
            request_delivery: DeliveryClass::Reliable { capacity: 128 },
        })
    }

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
    pub fn egress_local_only<I, S>(self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress(EgressRule::LocalOnly {
            cidrs: cidrs.into_iter().map(Into::into).collect(),
        })
    }

    /// Declares host-allowlist internet egress (`EgressRule::HostPattern`).
    pub fn egress_hosts<I, S>(self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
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
        F: Fn(RequestContext, T) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<HandlerResponse>> + Send + 'static,
    {
        let glob = PathGlob::new(path_glob)?;
        self.schemas_accepted.insert(schema.clone());
        self.schemas_emitted.insert(schema.clone());
        let handler = Arc::new(handler);
        let func: RequestHandlerFn = Arc::new(move |req: RequestContext| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                let typed_payload: T = serde_json::from_value(req.event.payload.clone())?;
                handler(req, typed_payload).await
            })
        });
        self.handlers.push(RegisteredHandler {
            path_glob: glob,
            schema: SchemaPattern::Exact(schema),
            func,
        });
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
        F: Fn(RequestContext, T) -> Fut + Send + Sync + 'static,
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
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<HandlerResponse>> + Send + 'static,
    {
        let glob = PathGlob::new(path_glob)?;
        if let SchemaPattern::Exact(ref name) = schema {
            self.schemas_accepted.insert(name.clone());
            self.schemas_emitted.insert(name.clone());
        }
        let handler = Arc::new(handler);
        let func: RequestHandlerFn = Arc::new(move |req: RequestContext| {
            let handler = Arc::clone(&handler);
            Box::pin(async move { handler(req).await })
        });
        self.handlers.push(RegisteredHandler {
            path_glob: glob,
            schema,
            func,
        });
        Ok(self)
    }

    /// Registers an async background task executed while the adapter is running.
    ///
    /// May be called multiple times; every hook runs concurrently and is notified
    /// via `rt.shutdown()` when the supervisor stops the adapter.
    pub fn on_run<F, Fut>(mut self, runner: F) -> Self
    where
        F: Fn(AdapterRuntime) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = SdkResult<()>> + Send + 'static,
    {
        let runner = Arc::new(runner);
        self.runners.push(Arc::new(move |rt: AdapterRuntime| {
            let runner = Arc::clone(&runner);
            Box::pin(async move { runner(rt).await })
        }));
        self
    }

    /// Validates the manifest and constructs the runnable [`AdapterApp`].
    pub fn build(self) -> SdkResult<AdapterApp> {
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

        let (ready_tx, ready_rx) = watch::channel(false);

        Ok(AdapterApp {
            manifest,
            schemas_to_register: self.schemas_to_register.into_values().collect(),
            things: self.things,
            handlers: Arc::new(self.handlers),
            runners: self.runners,
            request_delivery: self.request_delivery,
            ready_tx,
            ready_rx,
        })
    }
}

/// Complete, ergonomic Totem [`Adapter`] implementation built via [`AdapterApp::builder`].
pub struct AdapterApp {
    manifest: AdapterManifest,
    schemas_to_register: Vec<Schema>,
    things: Vec<ThingDecl>,
    handlers: Arc<Vec<RegisteredHandler>>,
    runners: Vec<RunHookFn>,
    request_delivery: DeliveryClass,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl AdapterApp {
    /// Starts a fluent [`AdapterAppBuilder`] for a new Adapter.
    pub fn builder(
        name: impl Into<String>,
        owned_prefix: impl AsRef<str>,
    ) -> SdkResult<AdapterAppBuilder> {
        AdapterAppBuilder::new(name, owned_prefix)
    }

    /// Waits until the adapter has registered its schemas, mounted its declared Things,
    /// and subscribed all Request handler routes.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(format!(
                    "adapter '{}' stopped before becoming ready",
                    self.manifest.name
                )));
            }
        }
    }

    fn find_handler<'a>(
        handlers: &'a [RegisteredHandler],
        event: &Event,
    ) -> Option<&'a RegisteredHandler> {
        handlers
            .iter()
            .filter(|h| h.path_glob.matches(&event.path) && h.schema.matches(&event.schema))
            .max_by_key(|h| (h.path_glob.specificity(), h.schema.specificity()))
    }
}

#[async_trait]
impl Adapter for AdapterApp {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // 1. Register declared schemas via public AdapterContext API.
        for schema in &self.schemas_to_register {
            ctx.register_schema(schema.clone())?;
        }

        // 2. Mount declaratively specified Things before signaling ready.
        let runtime = AdapterRuntime::new(ctx.clone(), shutdown.clone());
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
            let key = (handler.path_glob.clone(), handler.schema.clone());
            if !distinct_filters.contains(&key) {
                distinct_filters.push(key);
            }
        }

        let (req_tx, mut req_rx) = mpsc::channel::<Delivery>(256);
        let mut sub_tasks = Vec::new();
        for (glob, schema) in distinct_filters {
            let filter = RouteFilter::new(GrantTarget::PathGlob(glob), schema).with_retained(false);
            let sub = ctx.subscribe(filter, self.request_delivery);
            let tx = req_tx.clone();
            let mut task_shutdown = shutdown.clone();
            sub_tasks.push(tokio::spawn(async move {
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

        // 4. Spawn background runner hooks concurrently.
        let mut runner_tasks = Vec::with_capacity(self.runners.len());
        let adapter_name = self.manifest.name.clone();
        for runner in &self.runners {
            let rt = runtime.clone();
            let hook = Arc::clone(runner);
            let name = adapter_name.clone();
            runner_tasks.push(tokio::spawn(async move {
                if let Err(err) = hook(rt).await {
                    tracing::warn!(adapter = %name, error = %err, "adapter background task exited with error");
                }
            }));
        }

        // 5. Mark ready now that schemas, Things, and Request subscriptions are active.
        let _ = self.ready_tx.send(true);

        // 6. Dispatch incoming Request events until shutdown.
        let mut seen_order: VecDeque<EventId> = VecDeque::new();
        let mut seen_ids: HashSet<EventId> = HashSet::new();
        const MAX_SEEN_REQUESTS: usize = 2048;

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
                maybe_delivery = req_rx.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        // No handler routes were registered; wait for shutdown.
                        if shutdown.changed().await.is_err() || *shutdown.borrow() {
                            break;
                        }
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

                    let handlers = Arc::clone(&self.handlers);
                    let rt = runtime.clone();
                    tokio::spawn(async move {
                        dispatch_single_request(&handlers, rt, delivery).await;
                    });
                }
            }
        }

        let _ = self.ready_tx.send(false);
        for task in sub_tasks {
            task.abort();
        }
        for task in runner_tasks {
            task.abort();
        }

        Ok(())
    }
}

async fn dispatch_single_request(
    handlers: &[RegisteredHandler],
    runtime: AdapterRuntime,
    delivery: Delivery,
) {
    let event = delivery.event;
    let origin = runtime.ctx().manifest().principal_kind.origin();
    let thing = runtime.thing(event.path.as_str());

    let result = match AdapterApp::find_handler(handlers, &event) {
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
                    "failed to emit correlated response"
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
                    "failed to emit correlated response"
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
                    "failed to emit correlated adapter.error@1 response"
                );
            }
        }
    }

    if let Some(ack) = delivery.ack {
        ack.ack();
    }
}
