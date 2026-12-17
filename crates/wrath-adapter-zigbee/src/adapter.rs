//! The thin imperative shell around the pure codec.
//!
//! Everything here is host policy and I/O; none of it decides what a device means:
//!
//! - [`ZigbeeConfig`] expresses a deployment as one value: the adapter's name, the prefix it
//!   owns, the MQTT topic prefix it reads, the egress rule its transport may use, the bounds
//!   the codec enforces and the devices that must exist before readiness.
//! - The message pump publishes the codec state and mounted things together. Commands
//!   read one [`ZigbeeShared`] snapshot and publish independently of the pump.
//! - [`ZigbeeAdapter`] is the [`wrath_core::Adapter`] a host mounts. Its whole job is to move
//!   messages from a [`ZigbeeTransport`] into [`ZigbeeCodec::decode_frame`], apply the
//!   resulting deltas, and turn an inbound request into
//!   [`ZigbeeCodec::encode_command`] plus a publish.
//!
//! # Critical things must be declared and pinned
//!
//! `lock@1` and `cover@1` are `SafetyClass::Critical`, which is what makes the core
//! downgrade an unpinned path-glob `Allow` on a newly mounted thing to `Ask`. A Critical emit
//! on a thing the host has not pinned cannot suspend for `Ask`, so a lock or cover that
//! must be able to emit has to be declared with [`ZigbeeConfig::with_declared_devices`] and
//! pinned by the host before the bridge reports it.
//!
//! A conflicting or refused schema stops startup so the host sees the missing definition.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;

use wrath_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, DeliveryClass, EgressRule, Event, EventKind,
    Path, SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{
    adapter_ack_name, adapter_ack_schema, AdapterApp, AdapterRuntime, HandlerResponse,
    RequestContext, SdkError, SdkResult,
};

use crate::codec::{
    availability_key, capability_key, is_safe_topic_segment, parse_capability_key, slugify,
    ZigbeeCapability, ZigbeeCodec, ZigbeeCommand, ZigbeeFrame, ZigbeeState, MAX_DEVICES,
    MAX_EXPOSES_PER_DEVICE, MAX_FRIENDLY_NAME_BYTES, MAX_PAYLOAD_BYTES, MAX_TOPIC_PREFIX_BYTES,
};
use crate::schemas::{
    capability_schema, command_schema_names, emitted_schema_names, zigbee_schemas,
};
use crate::transport::{ZigbeeMessage, ZigbeeTransport, ZigbeeTransportError};

/// The topic prefix a Zigbee2MQTT bridge uses by default.
pub const DEFAULT_TOPIC_PREFIX: &str = "zigbee2mqtt";

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_ADAPTER_NAME: &str = "zigbee";

/// Default prefix this adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/zigbee";

/// Default per-publish timeout.
pub const DEFAULT_PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);

/// Local-network CIDRs a Zigbee2MQTT broker typically lives on.
///
/// `127.0.0.0/8` is loopback and `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` are the
/// three RFC 1918 private blocks — never a real host address. A deployment should narrow this
/// to the subnet its broker actually sits on.
pub const DEFAULT_BROKER_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Prefix roots an adapter must never claim as its owned subtree.
const RESERVED_PREFIXES: &[&str] = &["/system", "/adapters", "/principals", "/agents"];

/// One device a host declares before readiness.
///
/// Declaring a device mounts its capability things up front, which is what a
/// `SafetyClass::Critical` thing needs before it can ever emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredDevice {
    /// The bridge's friendly name for the device.
    pub friendly_name: String,
    /// The capabilities to mount.
    pub capabilities: Vec<ZigbeeCapability>,
}

impl DeclaredDevice {
    /// Declares one device with its capabilities.
    #[must_use]
    pub fn new(
        friendly_name: impl Into<String>,
        capabilities: impl IntoIterator<Item = ZigbeeCapability>,
    ) -> Self {
        Self {
            friendly_name: friendly_name.into(),
            capabilities: capabilities.into_iter().collect(),
        }
    }
}

/// One thing a declared device mounts: its path, the schemas it emits and the schemas it
/// accepts a command on.
pub type DeclaredThing = (String, Vec<SchemaName>, Vec<SchemaName>);

/// The usual Zigbee2MQTT deployment, expressed as host policy.
///
/// Every field is public because other host code reads it, and every field may therefore be
/// mutated after construction. [`ZigbeeConfig::validate`] re-runs on
/// [`ZigbeeConfig::codec`], [`ZigbeeConfig::declared_things`] and inside
/// [`ZigbeeAdapter::new`], so mutating a field cannot smuggle a broken configuration past the
/// reserved-prefix or topic rules.
#[derive(Debug, Clone)]
pub struct ZigbeeConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// MQTT topic prefix the bridge publishes under.
    pub topic_prefix: String,
    /// Network egress the host transport is allowed to use.
    pub egress_rule: EgressRule,
    /// Largest number of devices the codec tracks.
    pub max_devices: usize,
    /// Largest number of exposes read from one device document.
    pub max_exposes_per_device: usize,
    /// Largest accepted MQTT payload, in bytes.
    pub max_payload_bytes: usize,
    /// Devices mounted before the adapter signals readiness.
    pub declared_devices: Vec<DeclaredDevice>,
    /// Per-publish timeout.
    pub publish_timeout: Duration,
}

impl Default for ZigbeeConfig {
    fn default() -> Self {
        Self {
            name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            topic_prefix: DEFAULT_TOPIC_PREFIX.to_string(),
            egress_rule: EgressRule::LocalOnly {
                cidrs: DEFAULT_BROKER_CIDRS
                    .iter()
                    .map(|cidr| (*cidr).to_string())
                    .collect(),
            },
            max_devices: MAX_DEVICES,
            max_exposes_per_device: MAX_EXPOSES_PER_DEVICE,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            declared_devices: Vec::new(),
            publish_timeout: DEFAULT_PUBLISH_TIMEOUT,
        }
    }
}

impl ZigbeeConfig {
    /// Creates a configuration with the defaults above.
    ///
    /// # Errors
    ///
    /// Whatever [`ZigbeeConfig::validate`] reports.
    pub fn new() -> SdkResult<Self> {
        let config = Self::default();
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the MQTT topic prefix the bridge publishes under.
    #[must_use]
    pub fn with_topic_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.topic_prefix = prefix.into();
        self
    }

    /// Sets the egress rule the host transport may use.
    #[must_use]
    pub fn with_egress_rule(mut self, rule: EgressRule) -> Self {
        self.egress_rule = rule;
        self
    }

    /// Narrows the codec's bounds.
    #[must_use]
    pub fn with_limits(
        mut self,
        max_devices: usize,
        max_exposes_per_device: usize,
        max_payload_bytes: usize,
    ) -> Self {
        self.max_devices = max_devices;
        self.max_exposes_per_device = max_exposes_per_device;
        self.max_payload_bytes = max_payload_bytes;
        self
    }

    /// Declares devices to exist before the adapter signals readiness.
    ///
    /// Duplicates are collapsed, keeping the first declaration of each friendly name.
    #[must_use]
    pub fn with_declared_devices<I: IntoIterator<Item = DeclaredDevice>>(
        mut self,
        devices: I,
    ) -> Self {
        let mut seen: Vec<String> = Vec::new();
        for device in devices {
            if seen.contains(&device.friendly_name) {
                continue;
            }
            seen.push(device.friendly_name.clone());
            self.declared_devices.push(device);
        }
        self
    }

    /// Sets the per-publish timeout.
    #[must_use]
    pub fn with_publish_timeout(mut self, timeout: Duration) -> Self {
        self.publish_timeout = timeout;
        self
    }

    /// Re-checks every rule this configuration must satisfy.
    ///
    /// # Errors
    ///
    /// [`SdkError::Core`] when the owned prefix is not a valid path, is the root, or sits
    /// under a reserved root, and [`SdkError::Protocol`] for an unusable adapter name, an
    /// unusable topic prefix, a bound of zero, or two declared devices that would claim the
    /// same slug.
    pub fn validate(&self) -> SdkResult<()> {
        let name = self.name.trim();
        if name.is_empty()
            || name == "."
            || name == ".."
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        {
            return Err(SdkError::Protocol(format!(
                "adapter name '{name}' must be a single path segment"
            )));
        }

        let prefix = Path::new(self.owned_prefix.as_str())?;
        if prefix.as_str() == "/" {
            return Err(SdkError::Protocol(
                "owned_prefix must not be the root '/'".to_string(),
            ));
        }
        for reserved in RESERVED_PREFIXES {
            let reserved_path = Path::new(reserved).expect("static reserved path is valid");
            if prefix.is_under(&reserved_path) {
                return Err(SdkError::Protocol(format!(
                    "owned_prefix '{prefix}' must not be under reserved prefix '{reserved}'"
                )));
            }
        }

        let topic_prefix = self.topic_prefix.trim().trim_matches('/');
        if !is_safe_topic_segment(topic_prefix) || topic_prefix.len() > MAX_TOPIC_PREFIX_BYTES {
            return Err(SdkError::Protocol(
                "topic_prefix must be one MQTT topic segment without wildcards".to_string(),
            ));
        }

        if self.max_devices == 0 || self.max_exposes_per_device == 0 || self.max_payload_bytes == 0
        {
            return Err(SdkError::Protocol(
                "every bound must be at least one".to_string(),
            ));
        }
        if self.publish_timeout.is_zero() {
            return Err(SdkError::Protocol(
                "publish_timeout must be greater than zero".to_string(),
            ));
        }

        let mut slugs: Vec<String> = Vec::new();
        for device in &self.declared_devices {
            if !is_safe_topic_segment(&device.friendly_name)
                || device.friendly_name.len() > MAX_FRIENDLY_NAME_BYTES
            {
                return Err(SdkError::Protocol(
                    "a declared device's friendly_name must be one safe MQTT topic segment"
                        .to_string(),
                ));
            }
            if device.capabilities.is_empty() {
                return Err(SdkError::Protocol(format!(
                    "declared device '{}' must declare at least one capability",
                    device.friendly_name
                )));
            }
            let slug = slugify(&device.friendly_name);
            if slugs.contains(&slug) {
                return Err(SdkError::Protocol(format!(
                    "two declared devices claim the slug '{slug}'"
                )));
            }
            slugs.push(slug);
        }

        Ok(())
    }

    /// The pure codec this configuration implies.
    ///
    /// # Errors
    ///
    /// Whatever [`ZigbeeConfig::validate`] reports.
    pub fn codec(&self) -> SdkResult<ZigbeeCodec> {
        self.validate()?;
        Ok(ZigbeeCodec::new(self.topic_prefix.as_str()).with_limits(
            self.max_devices,
            self.max_exposes_per_device,
            self.max_payload_bytes,
        ))
    }

    /// The `(path, emitted, accepted)` triples every declared device mounts.
    ///
    /// # Errors
    ///
    /// Whatever [`ZigbeeConfig::validate`] reports, plus [`SdkError::Core`] when a declared
    /// capability's key or schema name cannot be built.
    pub fn declared_things(&self) -> SdkResult<Vec<DeclaredThing>> {
        self.validate()?;
        let prefix = self.owned_prefix.trim_end_matches('/').to_string();
        let mut out: Vec<DeclaredThing> = Vec::new();
        for device in &self.declared_devices {
            let slug = slugify(&device.friendly_name);
            let availability = availability_key(&slug)
                .map_err(|err| SdkError::Protocol(format!("declared key: {err}")))?;
            out.push((
                format!("{prefix}/{availability}"),
                vec![SchemaName::parse(crate::codec::AVAILABILITY_SCHEMA_TAG)
                    .map_err(SdkError::Core)?],
                Vec::new(),
            ));
            for capability in &device.capabilities {
                let key = capability_key(&slug, *capability)
                    .map_err(|err| SdkError::Protocol(format!("declared key: {err}")))?;
                let schema = capability_schema(*capability).name;
                let accepted = if capability.is_commandable() {
                    vec![schema.clone()]
                } else {
                    Vec::new()
                };
                out.push((format!("{prefix}/{key}"), vec![schema], accepted));
            }
        }
        Ok(out)
    }
}

/// Mounts are shared unchanged across ordinary device reports.
#[derive(Clone, Default)]
struct Snapshot {
    pure: ZigbeeState,
    // Only descriptors cross generations. Handles belong to the SDK runtime.
    mounted: Arc<BTreeMap<ThingKey, Vec<SchemaName>>>,
}

/// State shared by the run loop and every request handler.
pub struct ZigbeeShared {
    codec: ZigbeeCodec,
    transport: Arc<dyn ZigbeeTransport>,
    publish_timeout: Duration,
    snapshot: watch::Receiver<Arc<Snapshot>>,
}

impl ZigbeeShared {
    /// The pure codec this adapter runs.
    #[must_use]
    pub fn codec(&self) -> &ZigbeeCodec {
        &self.codec
    }

    /// The host transport this adapter reads and publishes through.
    #[must_use]
    pub fn transport(&self) -> &Arc<dyn ZigbeeTransport> {
        &self.transport
    }

    /// A snapshot of the pure state, for tests and hosts that inspect it.
    pub async fn state(&self) -> ZigbeeState {
        let snapshot = self.snapshot.borrow().clone();
        snapshot.pure.clone()
    }

    /// The keys currently mounted, in sorted order.
    pub async fn mounted_keys(&self) -> Vec<String> {
        let snapshot = self.snapshot.borrow().clone();
        snapshot.mounted.keys().map(ToString::to_string).collect()
    }
}

/// A mounted Zigbee adapter.
///
/// The wrapper exists so a host has one named type to mount; the work is done by the
/// [`AdapterApp`] it holds.
pub struct ZigbeeAdapter {
    app: Arc<AdapterApp<ZigbeeShared>>,
}

impl ZigbeeAdapter {
    /// Builds an adapter over a host-owned transport.
    ///
    /// # Errors
    ///
    /// [`SdkError`] from configuration validation, manifest assembly or a declared thing that
    /// cannot be mounted.
    pub fn new(config: ZigbeeConfig, transport: Arc<dyn ZigbeeTransport>) -> SdkResult<Self> {
        let codec = config.codec()?;
        let (updates, snapshot) = watch::channel(Arc::new(Snapshot::default()));
        let generation = Arc::new(tokio::sync::Semaphore::new(1));
        let shared = ZigbeeShared {
            codec,
            transport,
            publish_timeout: config.publish_timeout,
            snapshot,
        };

        let mut builder = AdapterApp::builder(config.name.trim(), config.owned_prefix.as_str())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress(config.egress_rule.clone())
            .register_schemas(zigbee_schemas())
            .register_schema(adapter_ack_schema())
            .emit_schemas(emitted_schema_names())
            .emit_schema(adapter_ack_name())
            .accept_schemas(command_schema_names())
            .request_delivery(DeliveryClass::Reliable { capacity: 64 })
            .with_state(shared);

        for (path, emitted, accepted) in config.declared_things()? {
            builder = builder.mount_thing(path, emitted, accepted)?;
        }

        let app = builder
            .on_run(move |rt| {
                let generation = generation.clone();
                let updates = updates.clone();
                async move {
                    let _owner = generation.acquire().await.expect("pump permit stays open");
                    pump(rt, updates).await
                }
            })
            .on_request_json(
                format!("{}/**", config.owned_prefix.trim_end_matches('/')),
                SchemaPattern::Any,
                handle_command,
            )?
            .build()?;

        Ok(Self { app: Arc::new(app) })
    }

    /// The underlying [`AdapterApp`], for a host that wants its readiness helpers.
    #[must_use]
    pub fn app(&self) -> Arc<AdapterApp<ZigbeeShared>> {
        Arc::clone(&self.app)
    }

    /// The shared state, for a host or test that inspects the pure state.
    #[must_use]
    pub fn shared(&self) -> Arc<ZigbeeShared> {
        self.app.state_arc()
    }

    /// Waits until schemas are registered, declared things are mounted and routes are
    /// subscribed.
    ///
    /// # Errors
    ///
    /// [`SdkError`] when startup failed or the adapter stopped before becoming ready.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }

    /// The adapter as the trait object a supervisor mounts.
    #[must_use]
    pub fn into_shared_adapter(self) -> Arc<dyn Adapter> {
        Arc::new(self) as Arc<dyn Adapter>
    }
}

#[async_trait]
impl Adapter for ZigbeeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.app.run(ctx, shutdown).await
    }
}

/// Builds an adapter over a host-owned transport.
///
/// # Errors
///
/// Whatever [`ZigbeeAdapter::new`] reports.
pub fn build_zigbee_adapter(
    config: ZigbeeConfig,
    transport: Arc<dyn ZigbeeTransport>,
) -> SdkResult<ZigbeeAdapter> {
    ZigbeeAdapter::new(config, transport)
}

/// Why the hub cannot reach the MQTT broker Zigbee2MQTT uses, in words a person can act on.
///
/// The broker is a server, not a device, and the words avoid the ones the hub rephrases as
/// "the device did not answer in time".
fn broker_reason(err: &ZigbeeTransportError) -> &'static str {
    let lower = err.to_string().to_ascii_lowercase();
    match err {
        ZigbeeTransportError::Rejected(_)
            if ["not authorized", "not authorised", "bad user", "auth"].iter().any(|word| lower.contains(word)) =>
        {
            "The MQTT broker did not accept the user name and password. Check them in the integration's settings"
        }
        ZigbeeTransportError::Rejected(_) => {
            "The MQTT broker turned the hub's request down. Check the broker's settings for Zigbee2MQTT"
        }
        ZigbeeTransportError::Io(_) if lower.contains("timed out") || lower.contains("timeout") => {
            "The MQTT broker did not answer. Check that it is running and that the hub can reach its address"
        }
        ZigbeeTransportError::Io(_) if lower.contains("refused") => {
            "Nothing is answering at the MQTT broker's address. Check that the broker is running"
        }
        ZigbeeTransportError::Io(_) | ZigbeeTransportError::Closed => {
            "The connection to the MQTT broker was lost. The hub keeps trying"
        }
    }
}

/// Reads messages off the transport and applies the deltas they imply.
async fn pump(
    rt: AdapterRuntime<ZigbeeShared>,
    updates: watch::Sender<Arc<Snapshot>>,
) -> SdkResult<()> {
    let shared = rt.state();
    if rt.is_shutdown() {
        return Ok(());
    }
    let mut snapshot = shared.snapshot.borrow().clone();
    let prefix = rt.ctx().manifest().owned_prefix.as_str().trim_end_matches('/');
    let mut last = BTreeMap::new();
    if !snapshot.mounted.is_empty() {
        // Retirement preserves ids, not retained values. Seed suppression only
        // from facts that actually survived on this bus.
        let capacity = snapshot.mounted.len();
        let retained = rt.subscribe_observer(
            format!("{prefix}/**"), SchemaPattern::Any, DeliveryClass::Latest { capacity },
        )?;
        for delivery in std::iter::from_fn(|| retained.try_recv()).take(capacity) {
            let ev = delivery.event;
            if ev.kind != EventKind::Fact || &ev.emitter != rt.principal() {
                continue;
            }
            if let Some(key) = key_from_path(prefix, ev.path.as_str()) {
                if snapshot.mounted.get(&key).and_then(|s| s.first()) == Some(&ev.schema) {
                    last.insert(key, ev.payload);
                }
            }
        }
        let mounted = Arc::make_mut(&mut Arc::make_mut(&mut snapshot).mounted);
        mounted.retain(|key, emitted| mount(&rt, key, emitted));
        last.retain(|key, _| mounted.contains_key(key));
        updates.send_replace(snapshot.clone());
    }
    for filter in shared.codec.subscription_filters() {
        if let Err(err) = shared.transport.subscribe(&filter).await {
            tracing::warn!(filter = %filter, error = %err, "The Zigbee server refused to send its updates");
            rt.not_connected(broker_reason(&err));
        }
    }

    let mut shutdown = rt.shutdown();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            message = shared.transport.next_message() => {
                let message = match message {
                    None => {
                        tracing::warn!("The connection to the Zigbee server closed; Zigbee stops until the hub reconnects");
                        break;
                    }
                    Some(Ok(message)) => message,
                    Some(Err(err)) => {
                        tracing::warn!(error = %err, "The connection to the Zigbee server failed");
                        rt.not_connected(broker_reason(&err));
                        continue;
                    }
                };
                rt.connected();
                let frame = ZigbeeFrame {
                    topic: message.topic,
                    payload: message.payload,
                    retained: message.retained,
                };
                match shared.codec.decode_frame(&snapshot.pure, frame) {
                    Ok((pure, deltas)) => {
                        let mut next = Snapshot {
                            pure,
                            mounted: snapshot.mounted.clone(),
                        };
                        for delta in &deltas {
                            update_mount(&rt, &mut next, &mut last, delta);
                        }
                        // A handler reacting to the first fact must see the whole batch.
                        snapshot = Arc::new(next);
                        updates.send_replace(snapshot.clone());
                        for delta in deltas {
                            emit_delta(&rt, &snapshot, &mut last, delta);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "zigbee frame rejected");
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn retire(
    ctx: &wrath_adapter_sdk::wrath_core::AdapterContext,
    handle: &wrath_adapter_sdk::ThingHandle,
) {
    let path = handle.path();
    if let Err(err) = handle.replace_hardware() {
        tracing::warn!(%path, %err, "Could not rotate a removed Zigbee device identity");
    }
    if let Err(err) = ctx.unmount_owned(path) {
        tracing::warn!(%path, %err, "Could not unmount a removed Zigbee device");
    }
}

fn update_mount(
    rt: &AdapterRuntime<ZigbeeShared>,
    next: &mut Snapshot,
    last: &mut BTreeMap<ThingKey, Value>,
    delta: &ThingDelta,
) {
    let key = delta.key();
    let schemas = match delta {
        ThingDelta::Remove { .. } => {
            last.remove(key);
            if Arc::make_mut(&mut next.mounted).remove(key).is_some() {
                let prefix = rt
                    .ctx()
                    .manifest()
                    .owned_prefix
                    .as_str()
                    .trim_end_matches('/');
                if let Some(handle) = rt.thing(format!("{prefix}/{key}")) {
                    if crate::codec::parse_availability_key(key).is_some() {
                        let _ = handle.emit(
                            crate::schemas::availability(),
                            serde_json::json!({"status":"down"}),
                        );
                    }
                    retire(rt.ctx(), &handle);
                }
            }
            return;
        }
        ThingDelta::Upsert { schemas, .. } => schemas.as_slice(),
        ThingDelta::Emit { schema, .. } => std::slice::from_ref(schema),
    };
    if next.mounted.contains_key(key) {
        return;
    }
    let Ok(emitted) = schemas
        .iter()
        .map(|tag| SchemaName::parse(tag.as_str()))
        .collect::<Result<Vec<_>, _>>()
    else {
        return;
    };
    if !emitted.is_empty() && mount(rt, key, &emitted) {
        Arc::make_mut(&mut next.mounted).insert(key.clone(), emitted);
    }
}

fn mount(rt: &AdapterRuntime<ZigbeeShared>, key: &ThingKey, emitted: &[SchemaName]) -> bool {
    let prefix = rt.ctx().manifest().owned_prefix.as_str().trim_end_matches('/');
    rt.mount_thing(format!("{prefix}/{key}"), emitted.to_vec(), accepted_schemas(key, emitted))
        .inspect_err(|err| tracing::warn!(%key, %err, "Could not add a Zigbee device to the hub"))
        .is_ok()
}

fn emit_delta(
    rt: &AdapterRuntime<ZigbeeShared>,
    snapshot: &Snapshot,
    last: &mut BTreeMap<ThingKey, Value>,
    delta: ThingDelta,
) {
    let key = delta.key();
    if !snapshot.mounted.contains_key(key) {
        return;
    }
    let (tag, payload) = match &delta {
        ThingDelta::Upsert { schemas, state, .. } if last.get(key) != Some(state) => {
            (schemas.first(), state)
        }
        ThingDelta::Emit {
            schema, payload, ..
        } => (Some(schema), payload),
        _ => return,
    };
    let Some(schema) = tag.and_then(|tag| SchemaName::parse(tag.as_str()).ok()) else {
        return;
    };
    let prefix = rt.ctx().manifest().owned_prefix.as_str().trim_end_matches('/');
    let Some(handle) = rt.thing(format!("{prefix}/{key}")) else { return };
    let result = if matches!(&delta, ThingDelta::Emit { .. })
        && schema == crate::schemas::button()
        && payload
            .get("action")
            .and_then(Value::as_str)
            .is_some_and(|word| wrath_adapter_sdk::schemas::BUTTON_ACTIONS.contains(&word))
    {
        let event = Event::fact(
            handle.id(),
            handle.path().clone(),
            schema,
            payload.clone(),
            rt.principal().clone(),
            rt.ctx().manifest().principal_kind.origin(),
        );
        rt.ctx()
            .report_physical_control(event)
            .map_err(SdkError::from)
    } else {
        handle.emit(schema, payload.clone())
    };
    match (result, delta) {
        (Ok(_), ThingDelta::Upsert { key, state, .. }) => {
            last.insert(key, state);
        }
        (Err(err), ThingDelta::Upsert { key, .. }) => tracing::warn!(
            key = %key, error = %err,
            "The hub refused a Zigbee update: a protected device must be approved on the hub first"
        ),
        (Err(err), ThingDelta::Emit { key, .. }) => {
            tracing::warn!(key = %key, error = %err, "The hub refused a Zigbee event");
        }
        _ => {}
    }
}

/// The schemas a thing accepts a command on.
fn accepted_schemas(key: &ThingKey, emitted: &[SchemaName]) -> Vec<SchemaName> {
    parse_capability_key(key)
        .filter(|(_, capability)| capability.is_commandable())
        .and_then(|(_, capability)| SchemaName::parse(capability.schema_tag()).ok())
        .filter(|schema| emitted.contains(schema))
        .into_iter()
        .collect()
}

/// Recovers the relative key of an inbound request path.
fn key_from_path(prefix: &str, path: &str) -> Option<ThingKey> {
    let prefix = prefix.trim_end_matches('/');
    let rest = path.strip_prefix(prefix)?.trim_start_matches('/');
    if rest.is_empty() {
        return None;
    }
    ThingKey::new(rest).ok()
}

/// Turns one inbound request into a publish, or into a correlated error.
async fn handle_command(req: RequestContext<ZigbeeShared>) -> SdkResult<HandlerResponse> {
    let shared = req.state();
    let prefix = req.runtime.ctx().manifest().owned_prefix.as_str();
    let key = key_from_path(prefix, req.path().as_str())
        .ok_or_else(|| SdkError::handler("invalid_key", "request path names no thing"))?;
    let command = ZigbeeCommand {
        schema: SchemaTag::new(req.schema().as_str())
            .map_err(|err| SdkError::handler("invalid_schema", err.to_string()))?,
        payload: req.payload().clone(),
    };

    let frame = {
        let snapshot = shared.snapshot.borrow().clone();
        if !snapshot.mounted.contains_key(&key) {
            return Err(SdkError::handler(
                "unknown_thing",
                format!("thing '{key}' is not mounted"),
            ));
        }
        shared
            .codec
            .encode_command(&snapshot.pure, &key, command)
            .map_err(|err| SdkError::handler(algebra_code(&err), err.to_string()))?
    };

    tokio::time::timeout(
        shared.publish_timeout,
        shared
            .transport
            .publish(&frame.topic, &frame.payload, frame.retained),
    )
    .await
    .map_err(|_| SdkError::Timeout("zigbee publish timed out".to_string()))?
    .map_err(|err| SdkError::Protocol(err.to_string()))?;

    Ok(HandlerResponse::with_schema(
        adapter_ack_name(),
        json!({ "ok": true }),
    ))
}

/// The machine-readable code an algebra failure answers with.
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

/// Builds a message the transport seam understands from a frame the codec produced.
#[must_use]
pub fn frame_to_message(frame: ZigbeeFrame) -> ZigbeeMessage {
    ZigbeeMessage {
        topic: frame.topic,
        payload: frame.payload,
        retained: frame.retained,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ChannelTransport;

    #[test]
    fn default_configuration_validates() {
        let config = ZigbeeConfig::new().expect("defaults are valid");
        assert_eq!(config.name, DEFAULT_ADAPTER_NAME);
        assert_eq!(config.owned_prefix, DEFAULT_OWNED_PREFIX);
        assert_eq!(config.topic_prefix, DEFAULT_TOPIC_PREFIX);
        assert_eq!(
            config.codec().expect("codec").prefix(),
            DEFAULT_TOPIC_PREFIX
        );
    }

    #[test]
    fn reserved_and_root_prefixes_are_rejected() {
        for prefix in [
            "/",
            "/system",
            "/system/bus",
            "/adapters/x",
            "/principals/a",
            "/agents/b",
        ] {
            let err = ZigbeeConfig::default()
                .with_owned_prefix(prefix)
                .validate()
                .expect_err("reserved prefix must be rejected");
            assert!(matches!(err, SdkError::Protocol(_) | SdkError::Core(_)));
        }
        assert!(ZigbeeConfig::default()
            .with_owned_prefix("zigbee")
            .validate()
            .is_err());
    }

    #[test]
    fn unusable_names_prefixes_and_bounds_are_rejected() {
        assert!(ZigbeeConfig::default().with_name("").validate().is_err());
        assert!(ZigbeeConfig::default().with_name("a/b").validate().is_err());
        assert!(ZigbeeConfig::default()
            .with_topic_prefix("zigbee2mqtt/bridge")
            .validate()
            .is_err());
        assert!(ZigbeeConfig::default()
            .with_topic_prefix("zig+#")
            .validate()
            .is_err());
        assert!(ZigbeeConfig::default()
            .with_limits(0, 8, 8)
            .validate()
            .is_err());
        assert!(ZigbeeConfig::default()
            .with_publish_timeout(Duration::from_millis(0))
            .validate()
            .is_err());
    }

    #[test]
    fn declared_devices_mount_one_thing_per_capability() {
        let config = ZigbeeConfig::default().with_declared_devices([DeclaredDevice::new(
            "Front Door",
            [ZigbeeCapability::Lock, ZigbeeCapability::Battery],
        )]);
        let things = config.declared_things().expect("declared things");
        let paths: Vec<&str> = things.iter().map(|(path, _, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/zigbee/front-door/availability",
                "/zigbee/front-door/lock",
                "/zigbee/front-door/battery",
            ]
        );
        // A lock accepts commands; a battery reading does not.
        assert_eq!(things[1].2.len(), 1);
        assert!(things[2].2.is_empty());
        assert!(things[0].2.is_empty());
    }

    #[test]
    fn colliding_declared_devices_are_rejected() {
        let config = ZigbeeConfig::default().with_declared_devices([
            DeclaredDevice::new("Lamp", [ZigbeeCapability::Switch]),
            DeclaredDevice::new("lamp", [ZigbeeCapability::Switch]),
        ]);
        assert!(config.validate().is_err());
    }

    #[test]
    fn duplicate_declarations_collapse() {
        let config = ZigbeeConfig::default().with_declared_devices([
            DeclaredDevice::new("lamp", [ZigbeeCapability::Switch]),
            DeclaredDevice::new("lamp", [ZigbeeCapability::Brightness]),
        ]);
        assert_eq!(config.declared_devices.len(), 1);
        assert_eq!(config.declared_devices[0].capabilities.len(), 1);
    }

    #[test]
    fn an_empty_declaration_is_rejected() {
        let config = ZigbeeConfig::default()
            .with_declared_devices([DeclaredDevice::new("lamp", Vec::new())]);
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn an_adapter_builds_over_a_channel_transport() {
        let (transport, _inbound, _outbound) = ChannelTransport::pair();
        let adapter = ZigbeeAdapter::new(ZigbeeConfig::new().expect("config"), Arc::new(transport))
            .expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, DEFAULT_ADAPTER_NAME);
        assert_eq!(manifest.principal.as_str(), "/adapters/zigbee");
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|schema| schema.as_str() == "lock@1"));
        assert!(manifest
            .schemas_accepted
            .iter()
            .any(|schema| schema.as_str() == "switch@1"));
        assert!(!manifest
            .schemas_accepted
            .iter()
            .any(|schema| schema.as_str() == "battery@1"));
    }

    #[test]
    fn keys_are_recovered_from_request_paths() {
        assert_eq!(
            key_from_path("/zigbee", "/zigbee/lamp/switch").map(|key| key.to_string()),
            Some("lamp/switch".to_string())
        );
        assert_eq!(key_from_path("/zigbee", "/zigbee"), None);
        assert_eq!(key_from_path("/zigbee", "/other/lamp"), None);
        assert_eq!(key_from_path("/zigbee", "/zigbee/../escape"), None);
    }
}
