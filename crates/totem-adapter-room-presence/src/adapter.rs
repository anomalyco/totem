//! Thin imperative shell for the room-presence Adapter.
//!
//! Everything here is effect: wait for `ble.advertisement@1` Facts, advance the monotonic
//! second, mount device Things, publish payloads and register descriptors. Every decision —
//! which scanner's reading counts, which room wins, when a room change is allowed and what a
//! payload says — comes from [`crate::core`]. This module keeps no second copy of the model and
//! never computes a distance, a confidence or a room assignment itself.
//!
//! # No credentials and no egress
//!
//! Room presence is passive: the Adapter reads advertisements another local source already
//! published and declares [`EgressRule::None`](totem_adapter_sdk::totem_core::EgressRule::None). It has no account,
//! no key and no secret capability, and it never opens a radio or a socket.
//!
//! # Time is monotonic
//!
//! The core works in whole seconds from an injectable monotonic source. The default starts at
//! Adapter construction; a caller may inject a counter for a deterministic replay. A bus payload
//! cannot move this second: `ble.advertisement@1` carries no trusted timestamp, so the shell
//! stamps the observation when it arrives.
//!
//! # Descriptor registration tolerates a host that already owns a name
//!
//! `occupancy@1` is canonical and may already be registered by another Adapter. This shell
//! registers its descriptors in its start-up hook and keeps the host's copy when a conflict is
//! reported, exactly as `totem-adapter-ble` does. A fact is published under the name the bus
//! already knows.

use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::watch;

use totem_adapter_sdk::{AdapterApp, AdapterRuntime, SdkError, SdkResult};
use totem_adapter_sdk::totem_core::{
    BusAction, CoreError, Delivery, DeliveryClass, Grant, GrantEffect, GrantTarget, Path,
    PrincipalId, SchemaName, SchemaPattern, Subscription,
};

use crate::config::RoomPresenceConfig;
use crate::core::{RoomEffect, RoomInput, RoomPresenceReducer, RoomSchema};
use crate::schemas::{
    self, ble_advertisement, room_presence_emitted_schema_names, room_presence_schemas,
};
use crate::source::observation_from_bus_payload;

/// Default Adapter name; also the leaf of its principal (`/adapters/room-presence`).
pub const DEFAULT_ADAPTER_NAME: &str = "room-presence";
/// Default path prefix this Adapter owns.
pub const DEFAULT_OWNED_PREFIX: &str = "/room-presence";
/// Default glob under which a BLE source publishes advertisements.
pub const DEFAULT_BUS_SOURCE_GLOB: &str = "/ble/**";
/// Default interval between expiry and dwell evaluations.
pub const DEFAULT_TICK_EVERY_SECS: u64 = 1;
/// Number of bus advertisements the feed buffers before the bus drops the oldest.
pub const BUS_FEED_CAPACITY: usize = 512;

/// Monotonic whole-second source, injectable for deterministic replay.
pub type RoomPresenceClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Configuration for [`RoomPresenceAdapter`].
///
/// The core configuration is a plain value ([`RoomPresenceConfig`]) so a deployment can build
/// and test it without a running Adapter. The remaining fields describe how this deployment is
/// wired to the bus and how often expiry is evaluated.
#[derive(Clone)]
pub struct RoomPresenceAdapterConfig {
    /// Adapter name; also the leaf of its principal.
    pub adapter_name: String,
    /// Path prefix this Adapter owns.
    pub owned_prefix: String,
    /// Glob a BLE source publishes `ble.advertisement@1` under, or `None` to read no bus feed.
    pub bus_source_glob: Option<String>,
    /// Scanners, devices, smoothing and hysteresis parameters.
    pub core: RoomPresenceConfig,
    /// Interval between expiry and dwell evaluations, in whole seconds.
    pub tick_every_secs: u64,
    /// Injectable monotonic second source; defaults to construction-relative elapsed time.
    pub clock: Option<RoomPresenceClock>,
}

impl std::fmt::Debug for RoomPresenceAdapterConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RoomPresenceAdapterConfig")
            .field("adapter_name", &self.adapter_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("bus_source_glob", &self.bus_source_glob)
            .field("core", &self.core)
            .field("tick_every_secs", &self.tick_every_secs)
            .field(
                "clock",
                &if self.clock.is_some() {
                    "<injected>"
                } else {
                    "<monotonic>"
                },
            )
            .finish()
    }
}

impl Default for RoomPresenceAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            bus_source_glob: Some(DEFAULT_BUS_SOURCE_GLOB.to_string()),
            core: RoomPresenceConfig::default(),
            tick_every_secs: DEFAULT_TICK_EVERY_SECS,
            clock: None,
        }
    }
}

impl RoomPresenceAdapterConfig {
    /// Returns the default configuration; it still needs scanners and devices.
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
        self.owned_prefix = prefix.into();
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

    /// Sets the pure core configuration.
    pub fn with_core(mut self, core: RoomPresenceConfig) -> Self {
        self.core = core;
        self
    }

    /// Sets the expiry and dwell evaluation interval.
    pub fn with_tick_every_secs(mut self, tick_every_secs: u64) -> Self {
        self.tick_every_secs = tick_every_secs;
        self
    }

    /// Injects a deterministic monotonic second source.
    pub fn with_clock(mut self, clock: RoomPresenceClock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Returns the trusted monotonic second source, defaulting to construction-relative time.
    pub fn resolved_clock(&self) -> RoomPresenceClock {
        match &self.clock {
            Some(clock) => Arc::clone(clock),
            None => {
                let start = Instant::now();
                Arc::new(move || start.elapsed().as_secs())
            }
        }
    }

    /// Validates names, the prefix, the bus glob, the tick interval and the pure core.
    pub fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty()
            || self.adapter_name == "."
            || self.adapter_name == ".."
        {
            return Err(SdkError::handler(
                "invalid_config",
                "adapter_name must be a non-empty path segment",
            ));
        }
        Path::new(&self.owned_prefix)
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        if let Some(glob) = self.bus_source_glob.as_deref() {
            totem_adapter_sdk::totem_core::PathGlob::new(glob)
                .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        }
        if !(1..=3_600).contains(&self.tick_every_secs) {
            return Err(SdkError::handler(
                "invalid_config",
                "tick_every_secs must be within [1, 3600]",
            ));
        }
        self.core
            .validate()
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))
    }
}

/// The reducer, its monotonic source and the discovery signal.
struct RoomShell {
    reducer: Mutex<RoomPresenceReducer>,
    clock: RoomPresenceClock,
    discovered_tx: watch::Sender<bool>,
}

impl RoomShell {
    fn reduce(&self, input: RoomInput) -> Vec<RoomEffect> {
        self.reducer.lock().reduce(input)
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn mark_discovered(&self) {
        let _ = self.discovered_tx.send(true);
    }

    fn invalidate_room(&self, room: &str) {
        self.reducer.lock().invalidate_room(room);
    }

    fn invalidate_device(&self, device: &str) {
        self.reducer.lock().invalidate_device(device);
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
    for schema in room_presence_schemas() {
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

/// Maps one pure schema marker to the name the bus knows.
fn schema_name(schema: RoomSchema) -> SchemaName {
    match schema {
        RoomSchema::PresenceRoom => schemas::presence_room(),
        RoomSchema::RoomOccupancy => schemas::room_occupancy(),
        RoomSchema::Occupancy => schemas::occupancy(),
    }
}

/// Performs every effect one reducer step returned, in order.
///
/// No reducer guard is held across an effect. A failed mount is isolated: the device is told to
/// forget the mount so its next fix may try again, and later effects still run. A failed
/// publication invalidates only the payload that failed, so the next tick plans it again.
fn apply_effects(shell: &RoomShell, rt: &AdapterRuntime, effects: Vec<RoomEffect>) {
    for effect in effects {
        match effect {
            RoomEffect::MountThing {
                path,
                schemas,
                device,
            } => {
                let names: Vec<SchemaName> = schemas.into_iter().map(schema_name).collect();
                match rt.mount_thing(&path, names, Vec::new()) {
                    Ok(_) => shell.mark_discovered(),
                    Err(err) => {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "failed to mount a room-presence Thing; forgetting the mount"
                        );
                        if let Some(device) = device {
                            let _ = shell.reduce(RoomInput::Forget { device });
                        }
                    }
                }
            }
            RoomEffect::EmitPresence { path, payload } => match rt.thing(&path) {
                Some(handle) => {
                    if let Err(err) = handle.emit_typed(&payload) {
                        tracing::warn!(
                            path = %path,
                            error = %err,
                            "failed to publish presence.room@1; retrying on the next tick"
                        );
                        shell.invalidate_device(&payload.device);
                    }
                }
                None => tracing::warn!(
                    path = %path,
                    "no mounted Thing for a presence.room@1 fact; skipping"
                ),
            },
            RoomEffect::EmitRoomOccupancy {
                path,
                occupancy,
                summary,
            } => {
                let room = summary.room.clone();
                match rt.thing(&path) {
                    Some(handle) => {
                        let mut failed = false;
                        if let Err(err) = handle.emit_typed(&occupancy) {
                            tracing::warn!(
                                path = %path,
                                error = %err,
                                "failed to publish occupancy@1 for a room"
                            );
                            failed = true;
                        }
                        if let Err(err) = handle.emit_typed(&summary) {
                            tracing::warn!(
                                path = %path,
                                error = %err,
                                "failed to publish presence.room.occupancy@1 for a room"
                            );
                            failed = true;
                        }
                        if failed {
                            shell.invalidate_room(&room);
                        }
                    }
                    None => tracing::warn!(
                        path = %path,
                        "no mounted Room Thing for occupancy; skipping"
                    ),
                }
            }
        }
    }
}

/// Resolves to the next delivery, or never when this deployment reads no bus feed.
async fn next_delivery(subscription: &Option<Subscription>) -> Option<Delivery> {
    match subscription {
        Some(subscription) => subscription.recv().await,
        None => std::future::pending().await,
    }
}

/// Starts the bus feed and the expiry ticker, and stops both on shutdown.
async fn run_feeds(
    rt: AdapterRuntime,
    shell: Arc<RoomShell>,
    bus_source_glob: Option<String>,
    tick_every_secs: u64,
) -> SdkResult<()> {
    let subscription = match bus_source_glob.as_deref() {
        Some(glob) => match rt.subscribe_observer(
            glob,
            SchemaPattern::Exact(ble_advertisement()),
            DeliveryClass::Latest {
                capacity: BUS_FEED_CAPACITY,
            },
        ) {
            Ok(subscription) => Some(subscription),
            Err(err) => {
                tracing::warn!(glob = %glob, error = %err, "room-presence bus feed could not subscribe");
                None
            }
        },
        None => None,
    };

    let mut ticker = tokio::time::interval(Duration::from_secs(tick_every_secs.max(1)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = rt.shutdown();

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            delivery = next_delivery(&subscription) => {
                let Some(delivery) = delivery else {
                    tracing::warn!("room-presence bus feed closed; stopping that feed");
                    break;
                };
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                if let Some(observation) =
                    observation_from_bus_payload(&delivery.event.payload, shell.now())
                {
                    let effects = shell.reduce(RoomInput::Advertisement(observation));
                    apply_effects(&shell, &rt, effects);
                }
            }
            _ = ticker.tick() => {
                let effects = shell.reduce(RoomInput::Tick { at_secs: shell.now() });
                apply_effects(&shell, &rt, effects);
            }
        }
    }
    Ok(())
}

/// A configured room-level BLE trilateration Adapter wrapping a runnable [`AdapterApp`].
pub struct RoomPresenceAdapter {
    app: Arc<AdapterApp>,
    discovered_rx: watch::Receiver<bool>,
}

impl RoomPresenceAdapter {
    /// Builds a validated Adapter and its underlying [`AdapterApp`].
    ///
    /// # Errors
    ///
    /// Whatever [`RoomPresenceAdapterConfig::validate`] reports, plus any path, glob or manifest
    /// error the [`AdapterApp`] builder returns.
    pub fn build(config: RoomPresenceAdapterConfig) -> SdkResult<Self> {
        config.validate()?;

        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let mount_glob = format!("{prefix}/**");
        let bus_path = Path::new("/system/bus")
            .map_err(|err| SdkError::Protocol(format!("invalid bus path: {err}")))?;

        let reducer = RoomPresenceReducer::new(prefix.as_str(), config.core.clone())
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        let (discovered_tx, discovered_rx) = watch::channel(false);
        let shell = Arc::new(RoomShell {
            reducer: Mutex::new(reducer),
            clock: config.resolved_clock(),
            discovered_tx,
        });

        let mut builder = AdapterApp::builder(&config.adapter_name, &prefix)?
            .version(env!("CARGO_PKG_VERSION"))
            .egress_none()
            .emit_schemas(room_presence_emitted_schema_names())
            .allow_mount(&mount_glob)?;

        for schema in room_presence_schemas() {
            builder = builder.grant(register_schema_grant(&bus_path, &schema.name));
        }
        if let Some(glob) = config.bus_source_glob.as_deref() {
            builder = builder.allow_receive(glob, SchemaPattern::Exact(ble_advertisement()))?;
        }
        for room in config.core.rooms() {
            builder = builder.mount_thing(
                format!("{prefix}/rooms/{room}"),
                vec![schemas::occupancy(), schemas::room_occupancy()],
                Vec::new(),
            )?;
        }

        let run_shell = Arc::clone(&shell);
        let bus_source_glob = config.bus_source_glob.clone();
        let tick_every_secs = config.tick_every_secs;
        let app = builder
            .on_init(move |rt| async move {
                register_descriptors(&rt);
                Ok(())
            })
            .on_run(move |rt| {
                let shell = Arc::clone(&run_shell);
                let glob = bus_source_glob.clone();
                async move { run_feeds(rt, shell, glob, tick_every_secs).await }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            discovered_rx,
        })
    }

    /// Returns the underlying runnable [`AdapterApp`] for a supervisor or test harness.
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until at least one device Thing has been mounted.
    pub async fn wait_discovered(&self) -> SdkResult<()> {
        let mut receiver = self.discovered_rx.clone();
        loop {
            if *receiver.borrow() {
                return Ok(());
            }
            if receiver.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "room-presence adapter stopped before mounting a device Thing".to_string(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ScannerConfig, TrackedDevice};
    use crate::math::RssiSmoothing;
    use totem_adapter_sdk::totem_core::Adapter;

    fn core_config() -> RoomPresenceConfig {
        RoomPresenceConfig {
            scanners: vec![ScannerConfig::new("scanner-kitchen", "kitchen")],
            devices: vec![TrackedDevice::new("phone").with_address("AA:BB:CC:DD:EE:01")],
            smoothing: RssiSmoothing::Ewma { alpha: 1.0 },
            stale_after_secs: 30,
            dwell_secs: 0,
            distance_margin_m: 0.5,
            max_distance_m: 100.0,
        }
    }

    #[test]
    fn manifest_declares_no_egress_and_no_secret() {
        let config = RoomPresenceAdapterConfig::new().with_core(core_config());
        let adapter = RoomPresenceAdapter::build(config).expect("builds");
        let app = adapter.app();
        let manifest = app.manifest();
        assert_eq!(manifest.name, "room-presence");
        assert_eq!(manifest.owned_prefix.as_str(), "/room-presence");
        assert!(manifest.sandbox.iter().any(|capability| matches!(
            capability,
            totem_adapter_sdk::totem_core::SandboxCapability::Egress(totem_adapter_sdk::totem_core::EgressRule::None)
        )));
        assert!(!manifest
            .sandbox
            .iter()
            .any(|capability| matches!(capability, totem_adapter_sdk::totem_core::SandboxCapability::Secret(_))));
    }

    #[test]
    fn manifest_emits_the_three_room_schemas() {
        let config = RoomPresenceAdapterConfig::new().with_core(core_config());
        let adapter = RoomPresenceAdapter::build(config).expect("builds");
        let app = adapter.app();
        let emitted: Vec<String> = app
            .manifest()
            .schemas_emitted
            .iter()
            .map(|name| name.to_string())
            .collect();
        for expected in [
            "presence.room@1",
            "presence.room.occupancy@1",
            "occupancy@1",
        ] {
            assert!(
                emitted.iter().any(|name| name == expected),
                "{expected} missing"
            );
        }
        assert!(
            !emitted.iter().any(|name| name == "ble.advertisement@1"),
            "this Adapter consumes advertisements and never publishes them"
        );
    }

    #[test]
    fn invalid_configuration_is_refused_before_a_manifest_exists() {
        let config = RoomPresenceAdapterConfig::new().with_core(RoomPresenceConfig::default());
        assert!(RoomPresenceAdapter::build(config).is_err());
    }
}
