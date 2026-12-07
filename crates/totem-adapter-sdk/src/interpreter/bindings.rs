//! Host-owned configuration for the three interpreters.
//!
//! A pure adapter knows nothing about grants, credentials, schedules or transports. Every
//! capability it runs with is declared here by the host and turned into a validated
//! [`totem_core::AdapterManifest`] by [`super::manifest`]:
//!
//! - [`HostBindings`] for a polled adapter: base URL, egress rule, auth injection, schedule.
//! - [`StreamBindings`] for a pushed adapter: owned prefix, schemas and command shape.
//! - [`ReducerBindings`] for a pure reducer: input route, output destination and mapping.
//!
//! All identifiers are validated here (prefixes through [`totem_core::Path`], keys through
//! [`crate::pure::ThingKey`], schema tags through [`totem_core::SchemaName`]) so an
//! interpreter never has to re-check them on the hot path.

use std::sync::Arc;
use std::time::Duration;

use crate::pure::ThingKey;
use serde_json::Value;
use totem_core::{
    DeliveryClass, EgressRule, Event, GrantTarget, Origin, Path, PathGlob, Schema, SchemaName,
    SchemaPattern,
};

use super::error::RuntimeError;

/// How the host attaches a credential to an outbound request.
///
/// The adapter never sees the secret: it only names an opaque handle, and the egress broker
/// expands that handle after checking the manifest, the destination host and the secret's own
/// allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AuthInjection {
    /// Send no credential.
    #[default]
    None,
    /// Inject `Authorization: Bearer secret://<name>`.
    BearerSecret {
        /// Opaque `secret://<name>` handle.
        secret_handle: String,
    },
    /// Inject `<prefix><handle>` into a host-chosen header (for example `X-Api-Key`).
    HeaderSecret {
        /// Header the host owns and writes.
        header_name: String,
        /// Opaque `secret://<name>` handle.
        secret_handle: String,
        /// Optional literal prepended to the handle (for example `"Key "`).
        prefix: Option<String>,
    },
}

/// When a polled adapter should be asked to poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollSchedule {
    /// Poll on every `clock.tick@1` event matching `clock_glob`.
    ClockBus {
        /// Glob the host subscribes to as a passive observer.
        clock_glob: String,
    },
    /// Poll on a fixed interval owned by the interpreter.
    Interval {
        /// Time between polls; values below one millisecond are clamped at runtime.
        period: Duration,
    },
    /// Poll once on start (if enabled) and never again.
    ManualOnly,
}

impl Default for PollSchedule {
    fn default() -> Self {
        Self::ClockBus {
            clock_glob: "/adapters/clock/**".to_string(),
        }
    }
}

/// Everything the host grants a [`PollAdapter`](crate::pure::PollAdapter).
#[derive(Debug, Clone, PartialEq)]
pub struct HostBindings {
    /// Adapter name, also the last segment of the derived principal.
    pub name: String,
    /// Adapter version reported in the manifest.
    pub version: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: Path,
    /// Origin every relative request is resolved against.
    pub base_url: String,
    /// Network egress the adapter is allowed to use.
    pub egress_rule: EgressRule,
    /// Credential the host injects on the adapter's behalf.
    pub auth: AuthInjection,
    /// Extra host-owned credential headers, attached after [`Self::auth`].
    ///
    /// Some APIs authenticate a request with two independent credentials — a static partner key
    /// in one header and a short-lived bearer token in another. Each entry here is injected the
    /// same way [`Self::auth`] is: the adapter names nothing, the host expands the opaque handle
    /// out of band, and two entries may never write the same header.
    pub additional_auth: Vec<AuthInjection>,
    /// When to poll.
    pub schedule: PollSchedule,
    /// Schemas the adapter emits.
    pub schemas: Vec<Schema>,
    /// Schema of inbound command requests, if the adapter accepts any.
    pub command_schema: Option<SchemaName>,
    /// Things mounted before the interpreter signals readiness.
    pub initial_things: Vec<(ThingKey, Vec<crate::pure::SchemaTag>)>,
    /// Per-request timeout passed to the egress broker.
    pub request_timeout: Duration,
    /// If set, an unchanged primary state is re-emitted after this interval.
    pub heartbeat_interval: Option<Duration>,
    /// Whether to poll immediately after signalling readiness.
    pub poll_on_start: bool,
    /// Provenance origin attached to facts produced by this adapter.
    pub origin: Origin,
    /// Successful polls in a row a Thing may be missing from before it is reported stale, or
    /// `None` to never judge it.
    ///
    /// A Thing is judged only once a successful poll has observed it (an `Upsert` at its key).
    /// When it then misses this many successful polls in a row, the interpreter publishes
    /// `availability@1` `{"status": "stale", "last_seen_ms": ...}` on it and reports the adapter
    /// `degraded`, naming it; when a later poll observes it again, `{"status": "up"}` and
    /// `running`. A failed poll never counts as a miss (the adapter is `disconnected` then),
    /// and a Thing the adapter removes is gone rather than stale.
    pub stale_after_polls: Option<u32>,
}

impl HostBindings {
    /// Successful polls a mounted Thing may be missing from, by default, before it is stale.
    pub const DEFAULT_STALE_AFTER_POLLS: u32 = 3;

    /// Creates bindings with conservative defaults.
    ///
    /// Defaults: version = this crate's version, no auth, `ClockBus` on `/adapters/clock/**`,
    /// no schemas, no commands, no initial things, a 10 second timeout, no heartbeat, poll on
    /// start, `Origin::ExternalUntrusted` (polled data is untrusted until classified), and a
    /// Thing missing from [`Self::DEFAULT_STALE_AFTER_POLLS`] successful polls reported stale.
    pub fn new(
        name: impl Into<String>,
        owned_prefix: impl AsRef<str>,
        base_url: impl Into<String>,
        egress_rule: EgressRule,
    ) -> Result<Self, RuntimeError> {
        let name = name.into();
        validate_adapter_name(&name)?;
        let owned_prefix = validate_owned_prefix(owned_prefix.as_ref())?;
        let base_url = base_url.into();
        super::egress::BaseUrl::parse(&base_url)?;

        Ok(Self {
            name,
            version: env!("CARGO_PKG_VERSION").to_string(),
            owned_prefix,
            base_url,
            egress_rule,
            auth: AuthInjection::None,
            additional_auth: Vec::new(),
            schedule: PollSchedule::default(),
            schemas: Vec::new(),
            command_schema: None,
            initial_things: Vec::new(),
            request_timeout: Duration::from_secs(10),
            heartbeat_interval: None,
            poll_on_start: true,
            origin: Origin::ExternalUntrusted,
            stale_after_polls: Some(Self::DEFAULT_STALE_AFTER_POLLS),
        })
    }

    /// Sets the manifest version.
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// Sets the host-owned auth injection.
    pub fn with_auth(mut self, auth: AuthInjection) -> Self {
        self.auth = auth;
        self
    }

    /// Adds one more host-owned credential header, injected after [`Self::auth`].
    ///
    /// An API that needs two independent credentials (for example a static partner key plus a
    /// short-lived bearer token) declares both here. The adapter never sees either value: each
    /// entry names an opaque handle the egress broker expands.
    pub fn with_additional_auth(mut self, auth: AuthInjection) -> Self {
        self.additional_auth.push(auth);
        self
    }

    /// Sets the poll schedule.
    pub fn with_schedule(mut self, schedule: PollSchedule) -> Self {
        self.schedule = schedule;
        self
    }

    /// Registers one emitted schema descriptor.
    pub fn with_schema(mut self, schema: Schema) -> Self {
        self.push_schema(schema);
        self
    }

    /// Declares the schema of inbound command requests.
    pub fn with_command_schema(mut self, schema: SchemaName) -> Self {
        self.command_schema = Some(schema);
        self
    }

    /// Mounts one thing before readiness, with its emitted schema tags.
    pub fn with_initial_thing(
        mut self,
        key: ThingKey,
        schemas: Vec<crate::pure::SchemaTag>,
    ) -> Self {
        self.initial_things.push((key, schemas));
        self
    }

    /// Sets the per-request timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Re-emits unchanged primary state after `interval`.
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = Some(interval);
        self
    }

    /// Enables or disables the initial poll.
    pub fn with_poll_on_start(mut self, enabled: bool) -> Self {
        self.poll_on_start = enabled;
        self
    }

    /// Sets the provenance origin for produced facts.
    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }

    /// Reports a Thing stale once it has been missing from `polls` successful polls in a row;
    /// `0` turns stale detection off. See [`Self::stale_after_polls`].
    pub fn with_stale_after_polls(mut self, polls: u32) -> Self {
        self.stale_after_polls = (polls > 0).then_some(polls);
        self
    }

    /// Never reports a Thing stale, whatever the polls say.
    pub fn without_stale_detection(mut self) -> Self {
        self.stale_after_polls = None;
        self
    }

    /// Adds a schema unless one with the same name is already present.
    pub fn push_schema(&mut self, schema: Schema) {
        if !self
            .schemas
            .iter()
            .any(|existing| existing.name == schema.name)
        {
            self.schemas.push(schema);
        }
    }
}

/// Everything the host grants a [`StreamAdapter`](crate::pure::StreamAdapter).
#[derive(Debug, Clone, PartialEq)]
pub struct StreamBindings {
    /// Adapter name, also the last segment of the derived principal.
    pub name: String,
    /// Adapter version reported in the manifest.
    pub version: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: Path,
    /// Schemas the adapter emits.
    pub schemas: Vec<Schema>,
    /// Schema of inbound command requests.
    pub command_schema: Option<SchemaName>,
    /// Things mounted before the interpreter signals readiness.
    pub initial_things: Vec<(ThingKey, Vec<crate::pure::SchemaTag>)>,
    /// Provenance origin attached to facts produced by this adapter.
    pub origin: Origin,
}

impl StreamBindings {
    /// Creates stream bindings with no schemas, commands or initial things.
    pub fn new(
        name: impl Into<String>,
        owned_prefix: impl AsRef<str>,
    ) -> Result<Self, RuntimeError> {
        let name = name.into();
        validate_adapter_name(&name)?;
        let owned_prefix = validate_owned_prefix(owned_prefix.as_ref())?;

        Ok(Self {
            name,
            version: env!("CARGO_PKG_VERSION").to_string(),
            owned_prefix,
            schemas: Vec::new(),
            command_schema: None,
            initial_things: Vec::new(),
            origin: Origin::ExternalUntrusted,
        })
    }

    /// Sets the manifest version.
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// Registers one emitted schema descriptor.
    pub fn with_schema(mut self, schema: Schema) -> Self {
        if !self
            .schemas
            .iter()
            .any(|existing| existing.name == schema.name)
        {
            self.schemas.push(schema);
        }
        self
    }

    /// Declares the schema of inbound command requests.
    pub fn with_command_schema(mut self, schema: SchemaName) -> Self {
        self.command_schema = Some(schema);
        self
    }

    /// Mounts one thing before readiness.
    pub fn with_initial_thing(
        mut self,
        key: ThingKey,
        schemas: Vec<crate::pure::SchemaTag>,
    ) -> Self {
        self.initial_things.push((key, schemas));
        self
    }

    /// Sets the provenance origin for produced facts.
    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }
}

/// One value a [`PureReducer`](crate::pure::PureReducer) output is mounted as.
#[derive(Debug, Clone, PartialEq)]
pub struct ReducerDelta {
    /// Key relative to the reducer's owned prefix.
    pub key: ThingKey,
    /// Schema the payload is emitted under.
    pub schema: SchemaName,
    /// Payload to emit.
    pub payload: Value,
}

/// Optional function turning an inbound bus event into a reducer input.
pub type ReducerInputMapper<I> = Arc<dyn Fn(&Event) -> Option<I> + Send + Sync>;

/// Optional function turning one reducer output into mounted deltas.
pub type ReducerOutputMapper<O> =
    Arc<dyn Fn(&O) -> Result<Vec<ReducerDelta>, RuntimeError> + Send + Sync>;

/// Everything the host grants a [`PureReducer`](crate::pure::PureReducer).
pub struct ReducerBindings<I, O>
where
    I: Send + Sync + 'static,
    O: Send + Sync + 'static,
{
    /// Adapter name, also the last segment of the derived principal.
    pub name: String,
    /// Adapter version reported in the manifest.
    pub version: String,
    /// Prefix the reducer owns on the bus.
    pub owned_prefix: Path,
    /// Provenance origin attached to facts produced by this reducer.
    pub origin: Origin,
    /// Bus target the reducer observes.
    pub input_target: GrantTarget,
    /// Schema pattern the reducer observes.
    pub input_schema: SchemaPattern,
    /// Delivery class for the reducer's passive subscription.
    pub delivery: DeliveryClass,
    /// Default key used when no output mapper is installed.
    pub output_key: ThingKey,
    /// Default schema used when no output mapper is installed.
    pub output_schema: SchemaName,
    /// Schemas the reducer may emit.
    pub schemas: Vec<Schema>,
    /// Optional mapper from bus event to reducer input (defaults to `Event` downcast).
    pub input_mapper: Option<ReducerInputMapper<I>>,
    /// Optional mapper from reducer output to mounted deltas (defaults to JSON at the key).
    pub output_mapper: Option<ReducerOutputMapper<O>>,
}

impl<I, O> ReducerBindings<I, O>
where
    I: Send + Sync + 'static,
    O: Send + Sync + 'static,
{
    /// Creates reducer bindings that observe `clock.tick@1` under `/adapters/clock/**`.
    ///
    /// The default output is a single delta at `state` under the owned prefix, emitted under
    /// `reducer.state@1`; both can be replaced with [`Self::with_output`].
    pub fn new(
        name: impl Into<String>,
        owned_prefix: impl AsRef<str>,
    ) -> Result<Self, RuntimeError> {
        let name = name.into();
        validate_adapter_name(&name)?;
        let owned_prefix = validate_owned_prefix(owned_prefix.as_ref())?;
        let output_key = ThingKey::new("state").map_err(RuntimeError::Algebra)?;
        let output_schema = SchemaName::parse("reducer.state@1").map_err(RuntimeError::Core)?;

        let mut bindings = Self {
            name,
            version: env!("CARGO_PKG_VERSION").to_string(),
            owned_prefix,
            origin: Origin::Adapter,
            input_target: GrantTarget::PathGlob(
                PathGlob::new("/adapters/clock/**").map_err(RuntimeError::Core)?,
            ),
            input_schema: SchemaPattern::Exact(
                SchemaName::parse("clock.tick@1").map_err(RuntimeError::Core)?,
            ),
            delivery: DeliveryClass::Latest { capacity: 64 },
            output_key,
            output_schema,
            schemas: Vec::new(),
            input_mapper: None,
            output_mapper: None,
        };
        bindings.ensure_output_schema(None);
        Ok(bindings)
    }

    /// Sets the manifest version.
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// Sets the provenance origin for produced facts.
    pub fn with_origin(mut self, origin: Origin) -> Self {
        self.origin = origin;
        self
    }

    /// Sets the bus target and schema pattern the reducer observes.
    pub fn with_input(mut self, target: GrantTarget, schema: SchemaPattern) -> Self {
        self.input_target = target;
        self.input_schema = schema;
        self
    }

    /// Sets the subscription delivery class.
    pub fn with_delivery(mut self, delivery: DeliveryClass) -> Self {
        self.delivery = delivery;
        self
    }

    /// Sets the default output key.
    pub fn with_output_key(mut self, key: ThingKey) -> Self {
        self.output_key = key;
        self
    }

    /// Sets the default output schema and registers its descriptor.
    pub fn with_output_schema(mut self, schema: Schema) -> Self {
        self.output_schema = schema.name.clone();
        self.ensure_output_schema(Some(schema));
        self
    }

    /// Registers one emitted schema descriptor.
    pub fn with_schema(mut self, schema: Schema) -> Self {
        if !self
            .schemas
            .iter()
            .any(|existing| existing.name == schema.name)
        {
            self.schemas.push(schema);
        }
        self
    }

    /// Installs a custom event-to-input mapper.
    pub fn with_input_mapper<F>(mut self, mapper: F) -> Self
    where
        F: Fn(&Event) -> Option<I> + Send + Sync + 'static,
    {
        self.input_mapper = Some(Arc::new(mapper));
        self
    }

    /// Installs a custom output-to-deltas mapper.
    pub fn with_output_mapper<F>(mut self, mapper: F) -> Self
    where
        F: Fn(&O) -> Result<Vec<ReducerDelta>, RuntimeError> + Send + Sync + 'static,
    {
        self.output_mapper = Some(Arc::new(mapper));
        self
    }

    /// Returns the default output schema descriptor, if the default is still in use.
    pub fn default_output_schema(&self) -> Schema {
        Schema::new(
            self.output_schema.clone(),
            serde_json::json!({ "type": "object" }),
        )
        .with_description("Pure reducer output state")
    }

    fn ensure_output_schema(&mut self, descriptor: Option<Schema>) {
        if self
            .schemas
            .iter()
            .any(|existing| existing.name == self.output_schema)
        {
            return;
        }
        let schema = descriptor.unwrap_or_else(|| self.default_output_schema());
        self.schemas.push(schema);
    }
}

/// Reserved root prefixes an adapter must never claim as its owned subtree.
const RESERVED_PREFIXES: &[&str] = &["/system", "/adapters", "/principals", "/agents"];

/// Parses and validates an adapter's owned prefix, rejecting `/` and reserved roots.
pub(crate) fn validate_owned_prefix(raw: &str) -> Result<Path, RuntimeError> {
    let path = Path::new(raw).map_err(RuntimeError::Core)?;
    if path.as_str() == "/" {
        return Err(RuntimeError::invalid_binding(
            "owned_prefix must not be the root '/'".to_string(),
        ));
    }
    for reserved in RESERVED_PREFIXES {
        let reserved_path = Path::new(reserved).expect("static reserved path is valid");
        if path.is_under(&reserved_path) {
            return Err(RuntimeError::invalid_binding(format!(
                "owned_prefix '{path}' must not be under reserved prefix '{reserved}'"
            )));
        }
    }
    Ok(path)
}

/// Adapter names are a single path segment, matching `AdapterManifest::validate`.
fn validate_adapter_name(name: &str) -> Result<(), RuntimeError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::invalid_binding(
            "adapter name must not be empty".to_string(),
        ));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(RuntimeError::invalid_binding(format!(
            "adapter name '{trimmed}' is not a valid path segment"
        )));
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(RuntimeError::invalid_binding(format!(
            "adapter name '{trimmed}' may only contain ASCII alphanumerics, '.', '_' and '-'"
        )));
    }
    Ok(())
}
