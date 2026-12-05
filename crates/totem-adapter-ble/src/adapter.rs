//! Imperative shell for the passive Bluetooth Low Energy sensor Adapter.
//!
//! Everything here is effect: waiting on an advertisement source, subscribing to the bus,
//! mounting Things, publishing facts and registering descriptors. Every decision — which paths
//! exist, which schema a Thing publishes, what an advertisement means and whether a fact is
//! worth publishing again — comes from [`crate::pure_codec`]. This module holds no second copy
//! of the sensor model and never decodes an advertisement itself.
//!
//! # No credentials, no egress
//!
//! A passive decoder needs no account, no key and no network: it reads what is already on the
//! air or already on the bus. This Adapter therefore declares no secret capability and
//! [`EgressRule::None`](totem_adapter_sdk::totem_core::EgressRule::None) egress. A host that wires a local radio
//! scanner declares the radio itself, through
//! [`BleAdapterConfig::with_hardware_capabilities`].
//!
//! # Descriptor registration tolerates a host that already owns a name
//!
//! Several Adapters in this workspace speak the same sensor schemas. `totem-core` refuses a
//! second registration of one schema name whose descriptor differs from the first, so this
//! Adapter registers its descriptors itself, in its start-up hook, and keeps the host's copy
//! when a conflict is reported instead of failing to start. What it publishes is unchanged: a
//! fact is emitted under the name the bus already knows.
//!
//! # One reducer, two feeds
//!
//! The reducer is shared behind one lock and every feed goes through it, so advertisements from
//! a local scanner and advertisements from the bus are ordered by the same state. No lock is
//! held across any effect: a step produces its effects, the lock is released, and only then is
//! anything mounted or published.

use std::sync::Arc;

use parking_lot::RwLock;
use tokio::sync::watch;

use totem_adapter_sdk::{AdapterApp, AdapterRuntime, SdkError, SdkResult, ThingHandle};
use totem_adapter_sdk::totem_core::{
    BusAction, CoreError, DeliveryClass, Grant, GrantEffect, GrantTarget, Path, PrincipalId,
    SchemaName, SchemaPattern, Subscription,
};

use crate::adv::RawAdvertisement;
use crate::pure_codec::{BleEffect, BleFact, BleInput, BleReducer, BleSchema};
use crate::schemas::{self, ble_advertisement, ble_emitted_schema_names, ble_schemas};
use crate::source::{advertisement_from_json, BleAdvertisementSource};

/// Default Adapter name; also the leaf of its principal (`/adapters/<name>`).
pub const DEFAULT_ADAPTER_NAME: &str = "ble";
/// Default path prefix this Adapter owns.
pub const DEFAULT_OWNED_PREFIX: &str = "/ble";
/// Default glob a bus advertisement source is expected to publish under.
pub const DEFAULT_BUS_SOURCE_GLOB: &str = "/ble/raw/**";
/// Number of bus advertisements the bus feed buffers before the bus drops the oldest.
pub const BUS_FEED_CAPACITY: usize = 512;

/// Configuration for [`BleAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleAdapterConfig {
    /// Adapter name; also the leaf of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Path prefix this Adapter owns.
    pub owned_prefix: String,
    /// Glob a bus advertisement source publishes under, or `None` to read no bus feed.
    pub bus_source_glob: Option<String>,
    /// Whether a frame whose retransmission token repeats the previous one is dropped whole.
    pub dedup_retransmissions: bool,
    /// Hardware capability specs to declare, for a host that wires a local radio scanner.
    pub hardware_capabilities: Vec<String>,
}

impl Default for BleAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            bus_source_glob: Some(DEFAULT_BUS_SOURCE_GLOB.to_string()),
            dedup_retransmissions: true,
            hardware_capabilities: Vec::new(),
        }
    }
}

impl BleAdapterConfig {
    /// Returns the default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the Adapter name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned path prefix.
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into().trim_end_matches('/').to_string();
        self
    }

    /// Reads advertisements from the bus under `glob`.
    pub fn with_bus_source(mut self, glob: impl Into<String>) -> Self {
        self.bus_source_glob = Some(glob.into());
        self
    }

    /// Reads no advertisements from the bus.
    pub fn without_bus_source(mut self) -> Self {
        self.bus_source_glob = None;
        self
    }

    /// Turns retransmission deduplication on or off.
    pub fn with_dedup_retransmissions(mut self, dedup: bool) -> Self {
        self.dedup_retransmissions = dedup;
        self
    }

    /// Declares hardware capabilities, for a host that wires a local radio scanner.
    pub fn with_hardware_capabilities<I, S>(mut self, specs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.hardware_capabilities = specs.into_iter().map(Into::into).collect();
        self
    }

    fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "ble adapter_name must not be empty".to_string(),
            ));
        }
        if !self.owned_prefix.starts_with('/') {
            return Err(SdkError::Protocol(format!(
                "ble owned_prefix '{}' must be an absolute path",
                self.owned_prefix
            )));
        }
        if let Some(glob) = self.bus_source_glob.as_deref() {
            if !glob.starts_with('/') {
                return Err(SdkError::Protocol(format!(
                    "ble bus_source_glob '{glob}' must be an absolute path glob"
                )));
            }
        }
        for spec in &self.hardware_capabilities {
            if spec.trim().is_empty() {
                return Err(SdkError::Protocol(
                    "ble hardware capability specs must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Shared effect state: the pure reducer plus the sources it is fed from.
struct BleShell {
    config: BleAdapterConfig,
    reducer: RwLock<BleReducer>,
    source: Arc<dyn BleAdvertisementSource>,
    discovered_tx: watch::Sender<bool>,
}

impl BleShell {
    fn reduce(&self, input: BleInput) -> Vec<BleEffect> {
        self.reducer.write().reduce(input)
    }

    fn mark_discovered(&self) {
        let _ = self.discovered_tx.send(true);
    }
}

/// A `RegisterSchema` grant on the bus path for one descriptor.
fn register_schema_grant(bus_path: &Path, name: &SchemaName) -> Grant {
    Grant::new(
        PrincipalId::root(),
        BusAction::RegisterSchema,
        GrantTarget::ExactPath(bus_path.clone()),
        SchemaPattern::Exact(name.clone()),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_follow_new(true)
}

/// Registers every descriptor this Adapter speaks, tolerating a host that already owns one.
fn register_descriptors(rt: &AdapterRuntime) {
    for schema in ble_schemas() {
        match rt.ctx().register_schema(schema.clone()) {
            Ok(()) => {}
            Err(CoreError::SchemaConflict(_)) => {
                tracing::debug!(
                    schema = %schema.name,
                    "descriptor already registered by the host; keeping the host's copy"
                );
            }
            Err(err) => {
                tracing::warn!(
                    schema = %schema.name,
                    error = %err,
                    "descriptor registration refused; the host must register it"
                );
            }
        }
    }
}

fn schema_name(schema: BleSchema) -> SchemaName {
    match schema {
        BleSchema::Temperature => schemas::temperature(),
        BleSchema::Humidity => schemas::humidity(),
        BleSchema::Pressure => schemas::pressure(),
        BleSchema::Illuminance => schemas::illuminance(),
        BleSchema::Contact => schemas::contact(),
        BleSchema::Motion => schemas::motion(),
        BleSchema::Co2 => schemas::co2(),
        BleSchema::Battery => schemas::battery(),
        BleSchema::Button => schemas::button(),
    }
}

fn emit_fact(handle: &ThingHandle, path: &str, fact: &BleFact) {
    let outcome = match fact {
        BleFact::Temperature(state) => handle.emit_typed(state),
        BleFact::Humidity(state) => handle.emit_typed(state),
        BleFact::Pressure(state) => handle.emit_typed(state),
        BleFact::Illuminance(state) => handle.emit_typed(state),
        BleFact::Contact(state) => handle.emit_typed(state),
        BleFact::Motion(state) => handle.emit_typed(state),
        BleFact::Co2(state) => handle.emit_typed(state),
        BleFact::Battery(state) => handle.emit_typed(state),
        BleFact::Button(state) => handle.emit_typed(state),
    };
    if let Err(err) = outcome {
        tracing::warn!(path = %path, error = %err, "failed to emit BLE fact");
    }
}

/// Performs one reducer step's effects, in order.
///
/// No reducer lock is held across any of this. One failed mount is isolated: it is logged, the
/// reducer is told to forget that path so it stops believing the Thing is mounted, and the rest
/// of the batch still runs.
async fn apply_effects(
    shell: &BleShell,
    rt: &AdapterRuntime,
    effects: Vec<BleEffect>,
) -> SdkResult<()> {
    for effect in effects {
        match effect {
            BleEffect::MountThing { path, schema } => {
                let name = schema_name(schema);
                match rt.mount_thing(&path, vec![name], Vec::new()) {
                    Ok(_) => shell.mark_discovered(),
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "failed to mount BLE capability Thing; forgetting the path and continuing"
                        );
                        let _ = shell.reduce(BleInput::Forget { path });
                    }
                }
            }
            BleEffect::EmitFact { path, fact } => match rt.thing(&path) {
                Some(handle) => emit_fact(&handle, &path, &fact),
                None => tracing::warn!(
                    path = %path,
                    "no mounted BLE Thing handle for this fact; skipping"
                ),
            },
        }
    }
    Ok(())
}

async fn handle_advertisement(
    shell: &BleShell,
    rt: &AdapterRuntime,
    advertisement: RawAdvertisement,
) {
    let effects = shell.reduce(BleInput::Advertisement(advertisement));
    if let Err(err) = apply_effects(shell, rt, effects).await {
        tracing::warn!(error = %err, "failed to apply BLE effects");
    }
}

/// The feed fed by the host-owned [`BleAdvertisementSource`].
async fn run_source_feed(rt: &AdapterRuntime, shell: &BleShell) {
    let mut shutdown = rt.shutdown();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            next = shell.source.next() => {
                let Some(advertisement) = next else {
                    tracing::warn!("BLE advertisement source ended; stopping its feed");
                    rt.not_connected("the Bluetooth radio stopped reporting");
                    break;
                };
                rt.connected();
                handle_advertisement(shell, rt, advertisement).await;
            }
        }
    }
}

/// The feed fed by `ble.advertisement@1` facts on the bus, through `subscription`.
async fn run_bus_feed(rt: &AdapterRuntime, shell: &BleShell, subscription: Subscription) {
    let mut shutdown = rt.shutdown();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            delivery = subscription.recv() => {
                let Some(delivery) = delivery else {
                    tracing::warn!("BLE bus feed subscription closed; stopping that feed");
                    break;
                };
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                let Some(advertisement) = advertisement_from_json(&delivery.event.payload) else {
                    tracing::debug!(
                        path = %delivery.event.path.as_str(),
                        "ignoring an unusable ble.advertisement@1 payload"
                    );
                    continue;
                };
                handle_advertisement(shell, rt, advertisement).await;
            }
        }
    }
}

/// Starts every configured feed and stops them all on shutdown.
///
/// The bus feed subscribes here, before the first await: the adapter is ready once this runner
/// has been polled once, and an advertisement published right after that must reach the feed.
/// A feed that cannot subscribe stops the integration rather than leaving it half working.
async fn run_feeds(rt: AdapterRuntime, shell: Arc<BleShell>) -> SdkResult<()> {
    let subscription = match shell.config.bus_source_glob.as_deref() {
        Some(glob) => Some(
            rt.subscribe_observer(
                glob,
                SchemaPattern::Exact(ble_advertisement()),
                DeliveryClass::Latest {
                    capacity: BUS_FEED_CAPACITY,
                },
            )
            .map_err(|err| {
                tracing::warn!(glob = %glob, error = %err, "BLE bus feed could not subscribe");
                SdkError::for_people(
                    "It could not listen for Bluetooth proxies on this hub. Check the address pattern in the [ble] section of totem.toml",
                )
            })?,
        ),
        None => None,
    };

    let source_rt = rt.clone();
    let source_shell = Arc::clone(&shell);
    let source_task = tokio::spawn(async move { run_source_feed(&source_rt, &source_shell).await });

    let bus_task = subscription.map(|subscription| {
        let bus_rt = rt.clone();
        let bus_shell = Arc::clone(&shell);
        tokio::spawn(async move { run_bus_feed(&bus_rt, &bus_shell, subscription).await })
    });

    let mut shutdown = rt.shutdown();
    let _ = shutdown.changed().await;
    source_task.abort();
    if let Some(task) = bus_task {
        task.abort();
    }
    Ok(())
}

/// Configured passive Bluetooth Low Energy sensor Adapter wrapping a runnable [`AdapterApp`].
pub struct BleAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
}

impl BleAdapter {
    /// Builds a validated [`BleAdapter`] and its underlying [`AdapterApp`].
    ///
    /// # Errors
    ///
    /// Whatever [`BleAdapterConfig::validate`] reports, plus any manifest or path error the
    /// [`AdapterApp`] builder returns.
    pub fn build(
        config: BleAdapterConfig,
        source: Arc<dyn BleAdvertisementSource>,
    ) -> SdkResult<Self> {
        config.validate()?;

        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let mount_glob = format!("{prefix}/**");
        let bus_path = Path::new("/system/bus")
            .map_err(|err| SdkError::Protocol(format!("invalid bus path: {err}")))?;

        let (discovered_tx, discovered_rx) = watch::channel(false);
        let shell = Arc::new(BleShell {
            config: config.clone(),
            reducer: RwLock::new(BleReducer::new(
                prefix.clone(),
                config.dedup_retransmissions,
            )),
            source,
            discovered_tx,
        });

        let mut builder = AdapterApp::builder(config.adapter_name.clone(), &prefix)?
            .egress_none()
            .emit_schemas(ble_emitted_schema_names())
            .allow_mount(&mount_glob)?;

        for schema in ble_schemas() {
            builder = builder.grant(register_schema_grant(&bus_path, &schema.name));
        }
        for spec in &config.hardware_capabilities {
            builder = builder.hardware(spec.clone());
        }
        if let Some(glob) = config.bus_source_glob.as_deref() {
            builder = builder.allow_receive(glob, SchemaPattern::Exact(ble_advertisement()))?;
        }

        let run_shell = Arc::clone(&shell);
        let app = builder
            .on_init(|rt| async move {
                register_descriptors(&rt);
                Ok(())
            })
            .on_run(move |rt| {
                let shell = Arc::clone(&run_shell);
                async move { run_feeds(rt, shell).await }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            discovered_rx,
        })
    }

    /// Returns the underlying runnable [`AdapterApp`] for mounting on a supervisor or
    /// [`TestHarness`](totem_adapter_sdk::TestHarness).
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one capability Thing has been mounted.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut rx = self.discovered_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "ble adapter stopped before mounting a Thing".to_string(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::{Adapter, EgressRule, SandboxCapability};

    fn source() -> Arc<dyn BleAdvertisementSource> {
        Arc::new(NullSource)
    }

    /// A source that never yields, so the manifest tests need no channel and no radio.
    struct NullSource;

    #[async_trait::async_trait]
    impl BleAdvertisementSource for NullSource {
        async fn next(&self) -> Option<RawAdvertisement> {
            None
        }
    }

    #[test]
    fn manifest_declares_no_egress_and_no_secret() {
        let adapter = BleAdapter::build(BleAdapterConfig::new(), source()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "ble");
        assert_eq!(manifest.owned_prefix.as_str(), "/ble");
        assert!(
            manifest
                .sandbox
                .iter()
                .any(|cap| matches!(cap, SandboxCapability::Egress(EgressRule::None))),
            "a passive decoder needs no network"
        );
        assert!(
            !manifest
                .sandbox
                .iter()
                .any(|cap| matches!(cap, SandboxCapability::Secret(_))),
            "a passive decoder has no credential to declare"
        );
    }

    #[test]
    fn manifest_declares_the_nine_schemas_it_emits() {
        let adapter = BleAdapter::build(BleAdapterConfig::new(), source()).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        let emitted: Vec<&str> = manifest
            .schemas_emitted
            .iter()
            .map(|name| name.as_str())
            .collect();
        for expected in [
            "temperature@1",
            "humidity@1",
            "pressure@1",
            "illuminance@1",
            "contact@1",
            "motion@1",
            "co2@1",
            "battery@1",
            "button@1",
        ] {
            assert!(emitted.contains(&expected), "missing {expected}");
        }
        assert!(
            !emitted.contains(&"ble.advertisement@1"),
            "the source contract is consumed, never emitted"
        );
        assert!(
            manifest.schemas_accepted.is_empty(),
            "a passive sensor accepts no Request"
        );
    }

    #[test]
    fn rejects_invalid_configuration() {
        assert!(BleAdapter::build(BleAdapterConfig::new().with_name("  "), source()).is_err());
        assert!(
            BleAdapter::build(BleAdapterConfig::new().with_owned_prefix("ble"), source()).is_err()
        );
        assert!(BleAdapter::build(
            BleAdapterConfig::new().with_bus_source("ble/raw/**"),
            source()
        )
        .is_err());
        assert!(BleAdapter::build(
            BleAdapterConfig::new().with_hardware_capabilities(["  "]),
            source()
        )
        .is_err());
    }

    #[test]
    fn hardware_capabilities_are_declared_when_asked() {
        let adapter = BleAdapter::build(
            BleAdapterConfig::new().with_hardware_capabilities(["ble:hci0"]),
            source(),
        )
        .expect("builds");
        let app = adapter.app();
        assert!(app
            .manifest()
            .sandbox
            .iter()
            .any(|cap| matches!(cap, SandboxCapability::Hardware(spec) if spec == "ble:hci0")));
    }

    #[test]
    fn bus_source_can_be_switched_off() {
        let adapter = BleAdapter::build(BleAdapterConfig::new().without_bus_source(), source())
            .expect("builds");
        assert_eq!(adapter.app().manifest().name, "ble");
    }
}
