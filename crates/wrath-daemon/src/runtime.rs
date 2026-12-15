//! Daemon runtime: builds the bus, durable state, and every enabled built-in Adapter.
//!
//! [`DaemonRuntime::start`] returns a [`RunningDaemon`] only after the HTTP surface is
//! actually listening. Every other Adapter is started through the public
//! [`wrath_core::Supervisor`] API, exactly like a third-party Adapter would be.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path as FsPath;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Request, State as AxumState};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use wrath_adapter_adaptive_lighting::build_adapter as build_adaptive_lighting_adapter;
use wrath_adapter_aladdin::{build_aladdin_adapter_with_broker, AladdinApiMode, AladdinConfig};
use wrath_adapter_alarm::{build_alarm_adapter, AlarmUserConfig, PinHash, PinInput};
use wrath_adapter_appletv::{build_appletv_adapter, AppleTvConfig, AppleTvEndpoint, PairingHandle};
use wrath_adapter_backup::{
    build_backup_app, BackupConfig, BackupError as AdapterBackupError,
    BackupResult as AdapterBackupResult, PassphraseSource,
};
use wrath_adapter_bambu::{
    build_bambu_adapter_with_vault, printer_slug, BambuConfig, BambuMessage, BambuTransport,
    BambuTransportError,
};
use wrath_adapter_ble::{BleAdapter, BleAdapterConfig, BleAdvertisementSource, RawAdvertisement};
use wrath_adapter_calendar::{build_calendar_adapter, CalendarConfig};
use wrath_adapter_camera::{
    CameraAdapter, CameraAdapterConfig, CameraBackend, OnvifBackend, OnvifConfig,
    UnavailableCameraBackend,
};
use wrath_adapter_cast::{build_cast_adapter, CastConfig, CastDeviceEndpoint};
use wrath_adapter_clock::{build_clock_adapter, ClockConfig, ClockDriver, TickSchedule};
use wrath_adapter_config::{ConfigAdapter, ConfigAdapterConfig, ConfigStore};
use wrath_adapter_diagnostics::{build_diagnostics_app, DiagnosticsConfig, LivenessPolicy};
use wrath_adapter_discovery::{
    DiscoveryAdapter, DiscoveryAdapterConfig, DiscoveryFoundPayload, DiscoveryListener,
    DiscoveryLostPayload, DiscoveryTransport, UdpMdnsListener, UdpSsdpListener,
};
use wrath_adapter_energy::{EnergyAdapter, EnergyConfig, EnergyRole, TariffSchedule, TariffTier};
use wrath_adapter_esphome::mdns::{is_esphome_service, ESPHOME_MDNS_SERVICE};
use wrath_adapter_esphome::{
    build_esphome_adapter, DiscoveredEsphomeNode, EsphomeConfig, EsphomeMdnsAdvert, NoisePsk,
    TcpEsphomeConnector, TxtRecords,
};
use wrath_adapter_ev::{build_ev_adapter_with_vault, EvConfig};
use wrath_adapter_federation::{
    validate_federation_ws_url, FederationEdgeAdapter, FederationEdgeConfig, FederationHubAdapter,
    FederationHubConfig, PathPrefixMap, PeerMountRule,
};
use wrath_adapter_frigate::{
    CredentialKind, DeviceCredential, FrigateAdapter, FrigateAdapterConfig, VaultSecretResolver,
};
use wrath_adapter_flow::{FlowEngineAdapter, FlowEngineConfig, FlowSpec};
use wrath_adapter_govee::{GoveeAdapter, GoveeAdapterConfig};
use wrath_adapter_ha_bridge::{BridgeStatus, HaBridgeAdapter, HaBridgeConfig, SecretToken};
use wrath_adapter_health::build_health_app;
use wrath_adapter_helpers::aggregate_sensor::{AggregateSensorConfig, AggregateSource};
use wrath_adapter_helpers::counter::CounterConfig;
use wrath_adapter_helpers::groups::{GroupConfig, GroupKind, GroupMember};
use wrath_adapter_helpers::input_boolean::InputBooleanConfig;
use wrath_adapter_helpers::input_number::InputNumberConfig;
use wrath_adapter_helpers::input_select::InputSelectConfig;
use wrath_adapter_helpers::schemas::MeterCycle;
use wrath_adapter_helpers::timer::TimerConfig;
use wrath_adapter_helpers::utility_meter::{MeterSource, UtilityMeterConfig};
use wrath_adapter_helpers::{build_adapter as build_helpers_adapter, HelpersConfig};
use wrath_adapter_homekit::{
    bind_hap_listener, Advertiser, FilePairingStore, HomeKitBridgeAdapter, HomeKitBridgeConfig,
    InMemoryAdvertiser, MdnsSdAdvertiser, MigrationOutcome, PairingStore, SlotName, UdpMdnsAdvertiser,
    VaultPairingStore, VaultSlot, BRIDGE_PAIRINGS_SECRET_NAME,
};
use wrath_adapter_homekit_controller::{
    mdns_observation_channel, ControllerPairingStore, FileControllerStore,
    HomeKitControllerAdapter, HomeKitControllerConfig, MdnsObservation, VaultControllerStore,
    MDNS_OBSERVATION_CHANNEL_CAPACITY,
};
use wrath_adapter_http::{
    HttpAdapter, PayloadMapping, PollTargetConfig, UnifiedHttpConfig, WebhookEndpointConfig,
};
use wrath_adapter_hue::{HueAdapter, HueAdapterConfig};
use wrath_adapter_hvac::{
    build_hvac_adapter_with_vault, HvacConfig, HvacKind, MideaVersion, VenstarUnit,
};
use wrath_adapter_insteon::{InsteonAdapter, InsteonConfig, SerialPortTransport};
use wrath_adapter_irrigation::{build_irrigation_adapter_with_vault, IrrigationConfig};
use wrath_adapter_lifx::{LifxAdapter, LifxAdapterConfig};
use wrath_adapter_lutron::{build_lutron_tls_adapter, leap_tls_config, LutronConfig};
use wrath_adapter_matter::{
    build_matter_adapter, MatterConfig, NativeMatterAdapter, NativeMatterConfig,
};
use wrath_adapter_media::{
    build_media_http_adapter, HttpJsonMediaTransport, HttpMediaAuth, MediaConfig, MediaEgress,
};
use wrath_adapter_meross::{build_meross_adapter_with_vault, MerossConfig, MerossFamily};
use wrath_adapter_mqtt::{
    MqttAdapter, MqttAdapterConfig, MqttMessage, MqttTransport, MqttTransportEvent, QoS,
    RumqttcConfig, RumqttcTransport,
};
use wrath_adapter_nest::{build_nest_adapter_with_broker, NestConfig};
use wrath_adapter_notify::{
    build_notify_adapter, MockSink, NotifyAdapterConfig, NotifySink, NtfySink, PushoverSink,
    SignedWebhookSink, DEFAULT_PUSHOVER_API_URL,
};
use wrath_adapter_powercalc::build_adapter as build_powercalc_adapter;
use wrath_adapter_presence::{FusionConfig, PresenceAdapter, PresenceAdapterConfig, ZoneConfig};
use wrath_adapter_recorder::{
    start_recorder, OwnerCheck, RecorderConfig, RecorderHandle, RecorderStorage, RetentionPolicy,
};
use wrath_adapter_room_presence::RoomPresenceAdapter;
use wrath_adapter_scheduler::build_scheduler_adapter;
use wrath_adapter_sdk::tls_pin::PinnedBridgeCertVerifier;
use wrath_adapter_sdk::{AdapterApp, EgressPolicy, HttpClient, HttpClientConfig, SdkError, SdkResult};
use wrath_adapter_setup::{SetupAdapter, SetupAdapterConfig};
use wrath_adapter_shelly::{build_shelly_adapter_with_broker, ShellyConfig, ShellyFamily};
use wrath_adapter_solar::{
    build_solar_adapter_with_vault, dsmr, MeterRole, SolarConfig, SolarDialect, SolarInput, SolarState,
};
use wrath_adapter_sonoff::{build_sonoff_adapter_with_vault, SonoffConfig};
use wrath_adapter_sonos::{build_sonos_adapter, SonosConfig, SpeakerEndpoint};
use wrath_adapter_state::{
    restore_state_into_bus, PrincipalRecord, PrincipalRole, RoleGrants, StartupRestoreReport, StateAdapter,
    StateConfig, StateStorage, StateStore,
};
use wrath_adapter_sun::{build_sun_adapter, SolarCoordinates, SunConfig};
use wrath_adapter_tplink::{
    build_tplink_adapter_with_vault, PowerUnit, TplinkConfig, TplinkFamily, TplinkTransport,
};
use wrath_adapter_tv::{build_tv_adapter, TvConfig, TvDialect, TvEndpoint};
use wrath_adapter_tuya::{build_tuya_adapter_with_vault, DpMap, TuyaConfig, TuyaVersion};
use wrath_adapter_unifi::{
    UnifiAdapter, UnifiAdapterConfig, UnifiAuthKind, UnifiCredential, UnifiError,
    UnifiSecretResolver,
};
use wrath_adapter_ups::{build_ups_adapter, UpsAdapterConfig};
use wrath_adapter_vacuum::{build_vacuum_adapter, VacuumConfig};
use wrath_adapter_vault::network::ip_in_cidrs;
use wrath_adapter_vault::{DnsResolver, EgressBroker, VaultAdapter, VaultStore};
use wrath_adapter_voice::{
    CriticalVoicePolicy, IntentAdapter, IntentConfig, IntentTarget, PiperHttpBackend,
    ScriptedWakeSource, SttAdapter, SttBackend, SttConfig, TargetKind, TtsAdapter, TtsBackend,
    TtsConfig, VoiceSatellite, VoiceSatelliteConfig, WakeSource, WhisperHttpBackend,
};
use wrath_adapter_weather::{build_weather_adapter, WeatherConfig, WeatherProvider};
use wrath_adapter_wled::{build_wled_adapter, WledConfig};
use wrath_adapter_zigbee::{
    build_zigbee_adapter, DeclaredDevice, NativeZigbeeAdapter, NativeZigbeeConfig, StoredNetwork,
    ZigbeeCapability, ZigbeeConfig, ZigbeeMessage, ZigbeeTransport, ZigbeeTransportError,
};
use wrath_adapter_zwave::{build_zwave_adapter, ZwaveConfig};
use wrath_core::{
    Adapter, AdapterManifest, AdapterStatus, BusAction, CoreError, DeliveryClass,
    EgressRule, EventBus, Grant, GrantEffect, GrantTable, GrantTarget, Path as WrathPath, PathGlob,
    PrincipalId, PrincipalKind, Route, SafetyClass, SandboxCapability, SchemaName,
    SchemaPattern, SubscriberClass, Supervisor, ThingId,
};
use wrath_protocol::ApiErrorResponse;
use wrath_server::{hub_view_grants, UiAssets};
use tower::limit::ConcurrencyLimitLayer;
use url::Url;
use zeroize::Zeroizing;

use crate::config::{DaemonConfig, NotifyChannelKind, SafetyProfile};
use crate::ha_readonly::ReadOnlyHaBridgeAdapter;
use crate::integrations::{IntegrationState, IntegrationStatus};
use crate::supervise::{
    supervise_integration, IntegrationStatusAdapter, StartAttempt, StartFn, StatusBoard,
};

/// Errors raised while assembling or shutting down a Wrath node.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// The on-disk configuration is invalid.
    #[error("configuration error: {0}")]
    Config(#[from] crate::config::ConfigError),
    /// A core invariant or capability check rejected the operation.
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    /// Local filesystem or socket I/O failed.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// A single Adapter refused to build or start.
    #[error("adapter '{adapter}' failed: {message}")]
    Adapter {
        /// Adapter name used in the error message (never a secret).
        adapter: &'static str,
        /// Redacted, human-readable failure description.
        message: String,
    },
    /// The daemon could not reach a usable started state.
    #[error("startup failed: {0}")]
    Startup(String),
    /// One of the hub's own parts could not start.
    #[error(
        "Wrath could not start its {part}: {problem}\n  Setting: {}\n  Fix: {fix}",
        crate::config::field_label(key)
    )]
    Hub {
        /// The part, in plain words (e.g. `HTTP listener`).
        part: &'static str,
        /// The configuration key that controls it, e.g. `daemon.bind_addr`.
        key: &'static str,
        /// What went wrong, in plain words.
        problem: String,
        /// What to do about it.
        fix: String,
    },
}

fn adapter_failed(adapter: &'static str, error: impl std::fmt::Display) -> DaemonError {
    DaemonError::Adapter {
        adapter,
        message: error.to_string(),
    }
}

/// Returns `true` when `adapter` can change something on the bus.
///
/// Two independent signals count: a non-empty `schemas_accepted` (it answers
/// Requests) and any `BusAction::Request` grant in its manifest (it submits
/// Requests to other Adapters). An Adapter that only submits — a voice intent
/// matcher, a helpers group fan-out — accepts no schema, so checking
/// `schemas_accepted` alone would let it actuate under a read-only profile.
fn adapter_writes(adapter: &Arc<dyn Adapter>) -> bool {
    let manifest = adapter.manifest();
    !manifest.schemas_accepted.is_empty()
        || manifest
            .bus_grants
            .iter()
            .any(|grant| grant.action == BusAction::Request)
}

/// A started Wrath node owning the running bus, supervisor, and Adapters.
pub struct RunningDaemon {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    state_store: Arc<StateStore>,
    http_addr: SocketAddr,
    http_bound: watch::Receiver<Option<SocketAddr>>,
    root_token: Zeroizing<String>,
    token_source: crate::access::TokenSource,
    restore_report: StartupRestoreReport,
    clock_driver: Option<ClockDriver>,
    recorder_handle: Option<RecorderHandle>,
    vault_store: Option<Arc<VaultStore>>,
    critical_adapters: Vec<PrincipalId>,
    enabled_adapters: Vec<&'static str>,
    safety_profile: SafetyProfile,
    integrations: watch::Receiver<StatusBoard>,
    integration_runtime: Arc<IntegrationRuntime>,
    admin_done: tokio::sync::oneshot::Receiver<()>,
    rooms_done: Option<tokio::task::JoinHandle<()>>,
    routine_writer: tokio::sync::oneshot::Sender<()>,
    #[cfg(test)]
    pub(crate) admin: std::sync::Weak<crate::admin::HubIntegrationAdmin>,
    revocation_stop_tx: watch::Sender<bool>,
    revocation_task: Option<tokio::task::JoinHandle<()>>,
    hub_lock: std::fs::File,
    /// Signals `watch_soft_parts` to stop before intentional supervisor teardown.
    hub_parts_stop_tx: watch::Sender<bool>,
    /// Watches activity history, routines and the clock; stopped cleanly in `shutdown`.
    hub_parts_task: Option<AbortOnDrop>,
    /// Watches the hub's vault key file, when the vault uses one; ends with the hub.
    _vault_key_task: Option<AbortOnDrop>,
    /// Whether routines have started: see [`RunningDaemon::routines_started`].
    routines_started: watch::Receiver<bool>,
    /// Starts the routines once every integration had its first attempt, for a hub that
    /// answers at once; ends with the hub.
    _routines_opener: Option<AbortOnDrop>,
    /// Validated local ESPHome nodes, keyed by discovery fingerprint.
    esphome_discovered_nodes: watch::Receiver<Arc<EsphomeNodes>>,
    /// Dispatches mDNS sightings to HomeKit controllers and ESPHome until the hub stops.
    _mdns_bridge: AbortOnDrop,
    /// Strictly local-only redacted error log store shared with the HTTP admin API.
    error_log_store: Arc<crate::error_log::LocalErrorLogStore>,
}

impl RunningDaemon {
    /// Whether the hub's routines have started: they do once every integration had its first
    /// attempt, or the wait for them ran out, also when the hub answers at once.
    pub fn routines_started(&self) -> watch::Receiver<bool> {
        self.routines_started.clone()
    }

    /// Snapshot of validated local ESPHome nodes discovered over mDNS (`_esphomelib._tcp`).
    pub fn discovered_esphome_nodes(&self) -> Vec<DiscoveredEsphomeNode> {
        let nodes = self.esphome_discovered_nodes.borrow().clone();
        nodes.values().cloned().collect()
    }

    /// Returns the shared event bus.
    pub fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    /// Returns the adapter supervisor.
    pub fn supervisor(&self) -> &Arc<Supervisor> {
        &self.supervisor
    }

    /// Returns the durable state store.
    pub fn state_store(&self) -> &Arc<StateStore> {
        &self.state_store
    }

    /// Returns the strictly local-only error log store.
    pub fn error_log_store(&self) -> &Arc<crate::error_log::LocalErrorLogStore> {
        &self.error_log_store
    }

    /// Returns the actual address the HTTP/SSE surface bound to.
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Returns the root bearer token minted or supplied at startup.
    ///
    /// Never log this value. It is exposed only for the explicit
    /// `wrathd run --print-root-token` path and embedded tests.
    pub fn root_token(&self) -> &str {
        self.root_token.as_str()
    }

    /// Returns where the access token came from (configuration or a token file).
    pub fn token_source(&self) -> &crate::access::TokenSource {
        &self.token_source
    }

    /// Returns the current status of every configured integration, keyed by id.
    pub fn integrations(&self) -> StatusBoard {
        self.integrations.borrow().clone()
    }

    /// Returns a watcher that changes whenever any integration's status changes.
    pub fn integration_watcher(&self) -> watch::Receiver<StatusBoard> {
        self.integrations.clone()
    }

    /// Returns the report produced when durable state was replayed into the bus.
    pub fn restore_report(&self) -> &StartupRestoreReport {
        &self.restore_report
    }

    /// Returns the Clock driver when the Clock Adapter is enabled.
    pub fn clock_driver(&self) -> Option<&ClockDriver> {
        self.clock_driver.as_ref()
    }

    /// Returns the Recorder handle when the Recorder Adapter is enabled.
    pub fn recorder_handle(&self) -> Option<&RecorderHandle> {
        self.recorder_handle.as_ref()
    }

    /// Returns the shared Vault store when the Vault Adapter is enabled.
    ///
    /// The same store backs the `SetupAdapter`, so callers can inspect sealed
    /// `secret://` entries without opening the Vault a second time.
    pub fn vault_store(&self) -> Option<&Arc<VaultStore>> {
        self.vault_store.as_ref()
    }

    /// Returns the names of every Adapter that booted, in startup order.
    pub fn enabled_adapters(&self) -> &[&'static str] {
        &self.enabled_adapters
    }

    /// Returns the house-safety profile the node started with.
    pub fn safety_profile(&self) -> SafetyProfile {
        self.safety_profile
    }

    fn ha_bridge(&self) -> Option<Arc<HaBridgeStartup>> {
        self.integration_runtime.context.ha_bridge.borrow().clone()
    }

    /// Returns whether the Home Assistant bridge booted as a read-only mirror.
    ///
    /// `None` means the bridge Adapter is not enabled.
    pub fn ha_bridge_read_only(&self) -> Option<bool> {
        self.ha_bridge().map(|startup| startup.read_only)
    }

    /// Returns how many outbound Home Assistant commands the read-only wire
    /// firewall has blocked so far (`0` when the bridge is not read-only).
    pub fn ha_bridge_blocked_writes(&self) -> u64 {
        self.ha_bridge()
            .and_then(|startup| startup.blocked_writes.as_ref().map(|n| n.load(Ordering::Relaxed)))
            .unwrap_or(0)
    }

    /// Returns the last observed Home Assistant bridge status, if it booted.
    pub fn ha_bridge_status(&self) -> Option<BridgeStatus> {
        let startup = self.ha_bridge()?;
        let status = startup.status.as_ref()?.borrow().clone();
        Some(status)
    }

    /// Starts a root Adapter dynamically and returns its principal.
    ///
    /// Under `safety_profile = side_by_side_readonly` a writable Adapter is refused
    /// before the supervisor ever sees it. "Writable" means either that it accepts
    /// at least one Schema, or that its manifest declares any `BusAction::Request`
    /// grant: an Adapter that only *submits* Requests (a voice intent matcher, a
    /// helpers group fan-out) accepts no schema yet still actuates the house.
    /// The new principal is immediately covered by the monotone
    /// `setup.flow.step@1` Receive Deny (S1-21), exactly like a startup Adapter.
    pub fn start_adapter(&self, adapter: Arc<dyn Adapter>) -> Result<PrincipalId, DaemonError> {
        if self.safety_profile == SafetyProfile::SideBySideReadonly && adapter_writes(&adapter) {
            return Err(DaemonError::Startup(
                "cannot start writable adapter under safety_profile = side_by_side_readonly"
                    .to_string(),
            ));
        }
        start_guarded_root_adapter(&self.supervisor, self.bus.grants().as_ref(), adapter)
    }

    /// Stops an Adapter cleanly, revoking its Grants. Returns `false` when it was unknown.
    pub fn stop_adapter(&self, principal: &PrincipalId) -> bool {
        self.supervisor.stop_adapter(principal)
    }

    /// Returns the lifecycle status of an Adapter.
    pub fn adapter_status(&self, principal: &PrincipalId) -> Option<AdapterStatus> {
        self.supervisor.status(principal)
    }

    /// Returns any critical Adapter that entered `Failed` or `Stopped` unexpectedly.
    pub fn failed_critical_adapters(&self) -> Vec<(PrincipalId, String)> {
        let mut failed = Vec::new();
        for principal in &self.critical_adapters {
            match self.supervisor.status(principal) {
                Some(AdapterStatus::Failed { message }) => {
                    failed.push((principal.clone(), message));
                }
                Some(AdapterStatus::Stopped) | None => {
                    failed.push((
                        principal.clone(),
                        "adapter stopped unexpectedly".to_string(),
                    ));
                }
                Some(AdapterStatus::Starting | AdapterStatus::Running) => {}
            }
        }
        failed
    }

    /// Persists the current non-adapter Path tree into durable state and checkpoints the WAL.
    pub fn sync_state(&self) -> Result<(), DaemonError> {
        self.state_store.sync_paths_from_tree(self.bus.paths())?;
        self.state_store.checkpoint_wal()?;
        Ok(())
    }

    /// Stops every Adapter cleanly, persists final state, and checkpoints the WAL.
    ///
    /// Always tears down the supervisor and checkpoints even if an earlier step errors.
    pub async fn shutdown(mut self) -> Result<(), DaemonError> {
        // Stop the soft-part watcher before stopping adapters so intentional teardown
        // never triggers false "stopped unexpectedly" warnings.
        let _ = self.hub_parts_stop_tx.send(true);
        if let Some(task) = self.hub_parts_task.take() {
            task.finish(Duration::from_secs(2)).await;
        }

        // Finish the current admin change before tearing down the tasks it can start.
        if (&mut self.admin_done).await.is_err() {
            tracing::error!("integration admin stopped unexpectedly");
        }
        // Stop the integration retry loops first so nothing restarts while Adapters stop.
        self.integration_runtime.shutdown_all().await;
        let _ = self.revocation_stop_tx.send(true);
        if let Some(handle) = self.revocation_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }

        let first_err = self.sync_state().err();
        self.supervisor.shutdown_all();

        // Supervisor entries disappear at signal time. The HTTP adapter alone
        // owns the bound-address sender until its connections and approvals exit.
        while self.http_bound.changed().await.is_ok() {}
        // The flow engine joins interrupted runs and writes their marks after
        // the stop signal. Keep the hub lock until the last writer has exited.
        self.routine_writer.closed().await;
        let rooms_err = match self.rooms_done.take() {
            Some(writer) => writer.await.err().map(|e| adapter_failed("rooms", e)),
            None => None,
        };

        let checkpoint_err = self
            .state_store
            .checkpoint_wal()
            .err()
            .map(DaemonError::from);
        let flushed = self.error_log_store.flush().await;
        // A concurrent fork can keep the open file description alive until exec.
        // Release ownership explicitly once all shutdown writes have finished.
        let unlock_err = self.hub_lock.unlock().err().map(DaemonError::from);
        if let Some(err) = first_err.or(rooms_err).or(checkpoint_err).or(unlock_err) {
            return Err(err);
        }
        flushed.map_err(|err| DaemonError::Io(std::io::Error::other(err)))
    }
}

struct StartupRollbackGuard {
    supervisor: Arc<Supervisor>,
    armed: bool,
}

impl StartupRollbackGuard {
    fn new(supervisor: Arc<Supervisor>) -> Self {
        Self {
            supervisor,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StartupRollbackGuard {
    fn drop(&mut self) {
        if self.armed {
            self.supervisor.shutdown_all();
        }
    }
}

/// Builder entry point for a Wrath node.
pub struct DaemonRuntime;

/// File in the data directory a running hub holds an exclusive lock on.
pub const HUB_LOCK_FILE: &str = "hub.lock";

tokio::task_local! {
    /// Collects every principal started while one integration attempt runs, so the
    /// supervisor can watch (and on failure stop) exactly that integration's Adapters.
    static STARTED_PRINCIPALS: Arc<StdMutex<Vec<PrincipalId>>>;
    /// The names the devices of the integration being started were given, as typed: each of
    /// its Adapters publishes them for the Things it mounts ([`crate::typed_names`]).
    static TYPED_NAMES: Arc<wrath_adapter_sdk::names::TypedNames>;
}

/// Everything an integration start needs, shared by its retry task.
///
/// The configuration is swappable: integrations added or changed from the app replace it,
/// and every start attempt reads the latest one.
struct IntegrationContext {
    shelly_resolver: Option<Arc<dyn DnsResolver>>,
    supervisor: Arc<Supervisor>,
    /// The bus whose path tree remembers each device's identity.
    bus: Arc<EventBus>,
    grants: Arc<GrantTable>,
    config: watch::Sender<Arc<DaemonConfig>>,
    vault_store: Option<Arc<VaultStore>>,
    ha_bridge: watch::Sender<Option<Arc<HaBridgeStartup>>>,
    /// The one store for the home's configuration tree, shared with the rooms routes.
    config_store: Option<Arc<ConfigStore>>,
    /// The hub's clock, when it runs: integrations that only report on a tick are given one as
    /// soon as they start, so they never show "No data" until the clock's next tick.
    clock_driver: Option<ClockDriver>,
    /// Every principal each integration has started (the same map as
    /// [`IntegrationRuntime::principals`]).
    started: Arc<StdMutex<BTreeMap<&'static str, std::collections::BTreeSet<PrincipalId>>>>,
    /// The plugins installed in the data folder.
    plugins: Arc<crate::plugins::Plugins>,
    homekit_mdns: broadcast::Sender<MdnsObservation>,
}

impl IntegrationContext {
    /// Unmounts the devices of `id`'s stopped Adapters that the current settings no longer
    /// start (a device removed from the integration, or one that now runs under another
    /// name), so a removed device is gone and a renamed one can mount its path again.
    /// Adapters in `keep`, and any still running, are left alone.
    fn retire_dropped_devices(&self, id: &'static str, keep: &[PrincipalId]) {
        let Ok(mut started) = self.started.lock() else {
            return;
        };
        let Some(known) = started.get_mut(id) else {
            return;
        };
        let dropped: Vec<PrincipalId> = known
            .iter()
            .filter(|principal| !keep.contains(principal))
            .filter(|principal| {
                !matches!(
                    self.supervisor.status(principal),
                    Some(wrath_core::AdapterStatus::Running | wrath_core::AdapterStatus::Starting)
                )
            })
            .cloned()
            .collect();
        for principal in dropped {
            match self.supervisor.retire_owned_things(&principal) {
                Ok(retired) => {
                    tracing::debug!(principal = %principal, count = retired.len(), "unmounted a removed device");
                    known.remove(&principal);
                }
                Err(err) => {
                    tracing::warn!(principal = %principal, error = %err, "a removed device could not be unmounted");
                }
            }
        }
    }
}

/// `true` when `owner` is one of the Adapters the app-managed integration `id` runs: its own
/// (`/adapters/<id>`), a child of it, or, for an integration that runs one Adapter per device,
/// a device's (`/adapters/<id>-<device>`).
fn integration_owns(id: &str, owner: &PrincipalId) -> bool {
    let base = format!("/adapters/{}", id.replace('_', "-"));
    let raw = owner.as_str();
    raw == base
        || raw.strip_prefix(base.as_str()).is_some_and(|rest| {
            rest.starts_with('/')
                || (rest.starts_with('-') && crate::catalog::runs_one_adapter_per_device(id))
        })
}

/// Adds the principals one start attempt started to the integration's known principals when
/// the attempt ends, however it ends.
struct RecordStarted {
    id: &'static str,
    collected: Arc<StdMutex<Vec<PrincipalId>>>,
    known: Arc<StdMutex<BTreeMap<&'static str, std::collections::BTreeSet<PrincipalId>>>>,
}

impl Drop for RecordStarted {
    fn drop(&mut self) {
        let principals = self.collected.lock().map(|list| list.clone()).unwrap_or_default();
        if let Ok(mut known) = self.known.lock() {
            known.entry(self.id).or_default().extend(principals);
        }
    }
}

/// Grace period for an integration's task to stop its Adapters and end.
const INTEGRATION_STOP_WAIT: Duration = Duration::from_secs(5);

/// One supervised integration: its stop signal and its task.
type IntegrationTask = (watch::Sender<bool>, tokio::task::JoinHandle<()>);

/// The live integrations: one supervised task per id, the status board and the current
/// configuration. Shared by the hub and the app's integration routes.
pub(crate) struct IntegrationRuntime {
    context: Arc<IntegrationContext>,
    start_fn: StartFn,
    board: watch::Sender<StatusBoard>,
    /// Latest connection health each Adapter reported.
    health: crate::supervise::HealthInbox,
    tasks: StdMutex<BTreeMap<&'static str, IntegrationTask>>,
    mounted: watch::Receiver<std::collections::BTreeSet<String>>,
    /// Every principal each integration has started, to find the Things it mounted.
    principals: Arc<StdMutex<BTreeMap<&'static str, std::collections::BTreeSet<PrincipalId>>>>,
}

impl IntegrationRuntime {
    /// The configuration integrations start from.
    pub(crate) fn config(&self) -> Arc<DaemonConfig> {
        self.context.config.borrow().clone()
    }

    /// Replaces the configuration; the next start attempt of every integration reads it.
    pub(crate) async fn swap_config(&self, config: DaemonConfig) {
        let old = self.context.config.send_replace(Arc::new(config));
        let new = self.config();
        // UniFi reads the tracked phones at startup. Refresh it only when that list changes.
        fn phones(config: &DaemonConfig) -> Option<&BTreeMap<String, String>> {
            config.presence.as_ref().filter(|s| s.enabled && !s.wifi_macs.is_empty()).map(|s| &s.wifi_macs)
        }
        if new.unifi.as_ref().is_some_and(|s| s.enabled) && phones(&old) != phones(&new) {
            self.stop("unifi").await;
            self.retire_things("unifi");
            self.spawn("unifi");
        }
    }

    /// The vault, when it is turned on.
    pub(crate) fn vault(&self) -> Option<&Arc<VaultStore>> {
        self.context.vault_store.as_ref()
    }

    /// The plugins installed in the data folder.
    pub(crate) fn plugins(&self) -> &Arc<crate::plugins::Plugins> {
        &self.context.plugins
    }

    /// Sets one integration's status without a task (turned off, or unusable settings).
    pub(crate) fn set_status(
        &self,
        id: &'static str,
        state: IntegrationState,
        message: Option<String>,
    ) {
        let now = crate::supervise::now_ms();
        self.board.send_modify(|board| {
            board
                .entry(id.to_string())
                .or_insert_with(|| IntegrationStatus::starting(id, now))
                .transition(state, message, None, now);
        });
    }

    /// Starts supervising `id`. Does nothing when it is already supervised.
    pub(crate) fn spawn(&self, id: &'static str) {
        let Ok(mut tasks) = self.tasks.lock() else {
            return;
        };
        if tasks.contains_key(id) {
            return;
        }
        self.set_status(id, IntegrationState::Starting, None);
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = tokio::spawn(supervise_integration(
            id,
            Arc::clone(&self.start_fn),
            Arc::clone(&self.context.supervisor),
            self.board.clone(),
            self.health.clone(),
            stop_rx,
        ));
        tasks.insert(id, (stop_tx, handle));
    }

    /// Stops supervising `id`: its Adapters are stopped and its status becomes `stopped`.
    pub(crate) async fn stop(&self, id: &str) {
        let task = self.tasks.lock().ok().and_then(|mut tasks| tasks.remove(id));
        if let Some((stop_tx, handle)) = task {
            let _ = stop_tx.send(true);
            let _ = tokio::time::timeout(INTEGRATION_STOP_WAIT, handle).await;
        }
    }

    /// Drops `id` from the board and waits until its status Thing is unmounted.
    pub(crate) async fn forget(&self, id: &str) {
        self.board.send_modify(|board| {
            board.remove(id);
        });
        let mut mounted = self.mounted.clone();
        let _ = tokio::time::timeout(
            INTEGRATION_STOP_WAIT,
            mounted.wait_for(|mounted| !mounted.contains(id)),
        )
        .await;
    }

    /// Unmounts every Thing the stopped integration `id` mounted, so none of its devices is
    /// listed while it is off and a device its new settings leave out is gone. Each device
    /// keeps its id: when the integration starts again and mounts it, it is the same device.
    ///
    /// Call it after [`Self::stop`]: the core refuses to retire the Things of an Adapter
    /// that is still running. Returns the principals whose Things are gone.
    pub(crate) fn retire_things(&self, id: &str) -> Vec<PrincipalId> {
        let Ok(mut principals) = self.principals.lock() else {
            return Vec::new();
        };
        let Some(owners) = principals.get_mut(id) else {
            return Vec::new();
        };
        let mut retired_owners = Vec::new();
        for owner in owners.clone() {
            match self.context.supervisor.retire_owned_things(&owner) {
                Ok(retired) => {
                    tracing::debug!(principal = %owner, count = retired.len(), "unmounted a stopped integration's devices");
                    owners.remove(&owner);
                    retired_owners.push(owner);
                }
                Err(err) => {
                    tracing::warn!(principal = %owner, error = %err, "a stopped integration's devices could not be unmounted");
                }
            }
        }
        if owners.is_empty() {
            principals.remove(id);
        }
        retired_owners
    }

    /// Unmounts every Thing the removed integration `id` mounted and forgets their ids, so its
    /// devices are gone and adding it again later makes new devices.
    ///
    /// Stop first, then forget layout assignments through the HTTP writer.
    pub(crate) async fn unmount_things(&self, id: &str, rooms: Option<&wrath_server::RoomsActor>) {
        self.stop(id).await;
        let mut owners = self.retire_things(id);
        // Devices it mounted before this hub started, or before it was last turned off, are
        // remembered under its Adapters' names too.
        let paths = self.context.bus.paths();
        for (_, known) in paths.known_identities() {
            if let Some(owner) = known.owner.filter(|owner| integration_owns(id, owner)) {
                if !owners.contains(&owner) {
                    owners.push(owner);
                }
            }
        }
        let mut all = Vec::new();
        for owner in owners {
            let forgotten = paths.forget_owned_by(&owner);
            tracing::debug!(principal = %owner, count = forgotten.len(), "forgot a removed integration's devices");
            all.extend(forgotten);
        }
        if let Some(rooms) = rooms {
            if let Err(problem) = rooms.forget_devices(all).await {
                tracing::warn!("Could not forget the rooms and names of {}'s devices: {problem}", crate::integrations::display_name(id));
            }
        }
    }

    pub(crate) fn status(&self, id: &str) -> Option<IntegrationStatus> {
        self.board.borrow().get(id).cloned()
    }

    /// Waits until `id` leaves `starting`, for at most `limit`, and returns its status.
    pub(crate) async fn first_status(&self, id: &str, limit: Duration) -> Option<IntegrationStatus> {
        let mut board = self.board.subscribe();
        let _ = tokio::time::timeout(
            limit,
            board.wait_for(|board| {
                board
                    .get(id)
                    .is_some_and(|status| status.state != IntegrationState::Starting)
            }),
        )
        .await;
        let status = board.borrow().get(id).cloned();
        status
    }

    async fn shutdown_all(&self) {
        let tasks = self
            .tasks
            .lock()
            .map(|mut tasks| std::mem::take(&mut *tasks))
            .unwrap_or_default();
        for (stop_tx, _) in tasks.values() {
            let _ = stop_tx.send(true);
        }
        for (_, (_, handle)) in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

/// Test and embedding hooks for [`DaemonRuntime::start_with_options`].
#[derive(Default)]
pub struct DaemonOptions {
    /// Routes Shelly polls to a test rig through the broker's usual address checks.
    pub shelly_resolver: Option<Arc<dyn DnsResolver>>,
    /// Replaces the Philips Hue link-button pairing (tests use a simulated bridge).
    pub hue_pairer: Option<Arc<dyn wrath_adapter_setup::HuePairer>>,
    /// Replaces the Lutron Caseta pairing (tests use a simulated Smart Bridge).
    pub lutron_pairer: Option<Arc<dyn wrath_adapter_setup::LutronPairer>>,
    /// Replaces how the hub learns a printer's certificate on first use (tests use a fixed one).
    pub certificate_learner: Option<Arc<dyn crate::cert_pin::CertificateLearner>>,
    /// Starts without waiting for any integration's first attempt, which may wait on a device
    /// that does not answer: each one reports on the status board when it knows. `wrathd` sets
    /// it; left off, [`DaemonRuntime::start_with_options`] returns once every integration has
    /// tried once, so a caller reads settled states from [`RunningDaemon::enabled_adapters`].
    pub answer_at_once: bool,
    /// Lets plugins reach a test rig's fake devices on loopback ([`crate::plugins::PluginNetwork`]).
    pub plugin_network: Option<crate::plugins::PluginNetwork>,
    /// Shared local error log store already wired into the tracing subscriber.
    pub error_log_store: Option<Arc<crate::error_log::LocalErrorLogStore>>,
}

/// Builds a hub-part failure that names the part, the config key and the fix.
fn hub_failed(
    part: &'static str,
    key: &'static str,
    problem: impl std::fmt::Display,
    fix: impl Into<String>,
) -> DaemonError {
    DaemonError::Hub {
        part,
        key,
        problem: crate::integrations::plain_failure(&problem.to_string()),
        fix: fix.into(),
    }
}

/// Takes the exclusive hub lock in `data_dir`, refusing a second hub on the same data.
pub fn acquire_hub_lock(data_dir: &FsPath) -> Result<std::fs::File, DaemonError> {
    let path = data_dir.join(HUB_LOCK_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options
        .open(&path)
        .map_err(|err| {
            hub_failed(
                "data folder",
                "daemon.data_dir",
                format!("could not open {}: {}", path.display(), crate::access::plain_io(&err)),
                "check that the hub's user can write to the data folder",
            )
        })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(hub_failed(
            "data folder",
            "daemon.data_dir",
            format!(
                "another hub is already running with the data folder {}",
                data_dir.display()
            ),
            "stop the other hub first, or give this one its own data_dir",
        )),
        Err(std::fs::TryLockError::Error(err)) => Err(hub_failed(
            "data folder",
            "daemon.data_dir",
            format!("could not lock {}: {}", path.display(), crate::access::plain_io(&err)),
            "check that the hub's user can write to the data folder",
        )),
    }
}

/// Returns `true` when a hub currently holds the lock in `data_dir`.
pub fn hub_is_running(data_dir: &FsPath) -> bool {
    let path = data_dir.join(HUB_LOCK_FILE);
    let Ok(file) = std::fs::OpenOptions::new().write(true).open(&path) else {
        return false;
    };
    matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

/// Ids of every integration `config` enables, in startup order.
pub fn configured_integrations(config: &DaemonConfig) -> Vec<&'static str> {
    crate::integrations::INTEGRATION_IDS
        .iter()
        .copied()
        .filter(|id| integration_enabled(config, id))
        .collect()
}

fn integration_enabled(config: &DaemonConfig, id: &str) -> bool {
    macro_rules! on {
        ($field:ident) => {
            config.$field.as_ref().is_some_and(|section| section.enabled)
        };
    }
    match id {
        "sun" => on!(sun),
        "discovery" => on!(discovery),
        "setup" => on!(setup),
        "ha_bridge" => on!(ha_bridge),
        "hue" => on!(hue),
        "lutron" => on!(lutron),
        "insteon" => on!(insteon),
        "homekit" => on!(homekit),
        "homekit_controller" => config
            .all_homekit_controllers()
            .iter()
            .any(|section| section.enabled),
        "http" => on!(http),
        "mqtt" => on!(mqtt),
        "esphome" => on!(esphome),
        "zwave" => on!(zwave),
        "matter" => on!(matter),
        "aladdin" => on!(aladdin),
        "notify" => on!(notify),
        "presence" => on!(presence),
        "energy" => on!(energy),
        "weather" => on!(weather),
        "config" => on!(config),
        "backup" => on!(backup),
        "diagnostics" => on!(diagnostics),
        "helpers" => on!(helpers),
        "shelly" => on!(shelly),
        "media" => on!(media),
        "calendar" => on!(calendar),
        "camera" => on!(camera),
        "voice" => on!(voice),
        "zigbee" => on!(zigbee),
        "sonos" => on!(sonos),
        "tplink" => on!(tplink),
        "wled" => on!(wled),
        "lifx" => on!(lifx),
        "appletv" => on!(appletv),
        "cast" => on!(cast),
        "unifi" => on!(unifi),
        "ble" => on!(ble),
        "tv" => on!(tv),
        "tuya" => on!(tuya),
        "frigate" => on!(frigate),
        "solar" => on!(solar),
        "ev" => on!(ev),
        "irrigation" => on!(irrigation),
        "vacuum" => on!(vacuum),
        "ups" => on!(ups),
        "alarm" => on!(alarm),
        "adaptive_lighting" => on!(adaptive_lighting),
        "powercalc" => on!(powercalc),
        "health" => on!(health),
        "scheduler" => on!(scheduler),
        "room_presence" => on!(room_presence),
        "nest" => on!(nest),
        "sonoff" => on!(sonoff),
        "meross" => on!(meross),
        "govee" => on!(govee),
        "wiz" => on!(wiz),
        "bambu" => on!(bambu),
        "hvac" => on!(hvac),
        "federation" => config.federation.as_ref().is_some_and(|federation| {
            federation.hub.as_ref().is_some_and(|hub| hub.enabled)
                || federation.edge.as_ref().is_some_and(|edge| edge.enabled)
        }),
        _ => false,
    }
}

/// Why the saved secret for the setting `field` (`mqtt.password`) could not be read, in plain
/// words and naming the setting as the file does (`[mqtt] password`).
pub fn secret_problem(field: &str, err: &wrath_adapter_vault::VaultError) -> String {
    let setting = crate::config::field_label(field);
    match err {
        wrath_adapter_vault::VaultError::Crypto(_) => format!(
            "{setting}: the saved secret could not be opened. The vault key is not the one that \
             sealed it, or the saved secret was changed. Put back the vault key that sealed it, \
             or save the secret again with `wrathd vault seal-secret`"
        ),
        other => format!("{setting}: {other}"),
    }
}

/// Resolves a secret-bearing config value: a `secret://` handle is read from the vault,
/// anything else (already expanded from `${ENV}`) is used as is.
///
/// `secret://<name>` is looked up under `default_owner` (the integration's own vault
/// scope, where guided setup seals it); `secret://adapters/<adapter>/<name>` names the
/// owner explicitly.
pub fn resolve_config_secret(
    vault: Option<&Arc<VaultStore>>,
    field: &'static str,
    default_owner: &str,
    value: &str,
) -> Result<String, DaemonError> {
    let trimmed = value.trim();
    let Some(rest) = trimmed.strip_prefix("secret://") else {
        return Ok(value.to_string());
    };
    let vault = vault.ok_or_else(|| {
        DaemonError::Startup(format!(
            "{field} uses a saved secret but the vault is turned off; turn on [vault]"
        ))
    })?;
    let (owner, name) = match rest.strip_prefix("adapters/") {
        Some(after) => match after.split_once('/') {
            Some((adapter, name)) if !adapter.is_empty() && !name.is_empty() => {
                (format!("/adapters/{adapter}"), name)
            }
            _ => {
                return Err(DaemonError::Startup(format!(
                    "{field} is not a valid secret:// handle"
                )))
            }
        },
        None => (default_owner.to_string(), rest),
    };
    let owner = PrincipalId::new(&owner)
        .map_err(|_| DaemonError::Startup(format!("{field} is not a valid secret:// handle")))?;
    let entry = vault
        .get(&owner, name)
        .map_err(|err| DaemonError::Startup(secret_problem(field, &err)))?
        .ok_or_else(|| {
            DaemonError::Startup(format!(
                "{field} names a secret that is not found in vault; save it with `wrathd vault seal-secret`"
            ))
        })?;
    String::from_utf8(entry.value.as_bytes().to_vec())
        .map_err(|_| DaemonError::Startup(format!("{field}: the saved secret is not text")))
}

/// Starts one integration by id. Every Adapter it starts is recorded through
/// [`STARTED_PRINCIPALS`] by [`start_guarded_root_adapter`].
async fn start_integration(
    id: &'static str,
    ctx: &IntegrationContext,
    config: &DaemonConfig,
) -> Result<(), DaemonError> {
    let supervisor = &ctx.supervisor;
    let grants = ctx.grants.as_ref();
    let vault = ctx.vault_store.as_ref();
    let not_enabled = || DaemonError::Startup(format!("integration '{id}' is not enabled"));
    macro_rules! section {
        ($field:ident) => {
            config
                .$field
                .as_ref()
                .filter(|section| section.enabled)
                .ok_or_else(not_enabled)?
        };
    }

    // A plugin may carry the id of a built-in device integration only while that one is not set
    // up, so it is looked up first.
    if let Some(installed) = ctx.plugins.get(id) {
        crate::plugins::schemas::register(&ctx.bus).map_err(|err| {
            DaemonError::Startup(format!("the hub's definitions of the standard traits could not be registered: {err}"))
        })?;
        let adapter = crate::plugins::build(&installed, &ctx.plugins, &ctx.grants, vault)
            .await
            .map_err(DaemonError::Startup)?;
        start_guarded_root_adapter(supervisor, grants, adapter)?;
        return Ok(());
    }

    match id {
        "sun" => {
            let schedules = config.clock.as_ref().filter(|clock| clock.enabled).map_or(&[][..], |clock| &clock.schedules[..]);
            // "Today" for the sun is the home's day, in the home's time zone.
            let zone = match config.daemon.home_zone() {
                Ok(wrath_adapter_flow::HomeZone::Named(zone)) => Some(zone),
                _ => None,
            };
            start_sun_adapter(supervisor, grants, section!(sun), zone, ctx.clock_driver.as_ref(), schedules).await
        }
        "discovery" => start_discovery_adapter(supervisor, grants, section!(discovery)),
        "setup" => start_setup_adapter(supervisor, grants, section!(setup), vault).await,
        "ha_bridge" => {
            let mut bridge = section!(ha_bridge).clone();
            bridge.token =
                resolve_config_secret(vault, "ha_bridge.token", "/adapters/ha-bridge", &bridge.token)?;
            let startup =
                start_ha_bridge_adapter(supervisor, grants, &bridge, config.daemon.safety_profile)?;
            ctx.ha_bridge.send_replace(Some(Arc::new(startup)));
            Ok(())
        }
        "hue" => {
            let mut hue = section!(hue).clone();
            hue.application_key = resolve_config_secret(
                vault,
                "hue.application_key",
                "/adapters/hue",
                &hue.application_key,
            )?;
            start_hue_adapter(supervisor, grants, &hue, &config.daemon.data_dir, vault).await
        }
        "lutron" => start_lutron_adapter(supervisor, grants, section!(lutron), vault).await,
        "insteon" => start_insteon_adapter(supervisor, grants, section!(insteon)).await,
        "homekit" => {
            let mut homekit = section!(homekit).clone();
            homekit.pairing_store_path = config.homekit_pairing_store();
            homekit.setup_code = resolve_config_secret(
                vault,
                "homekit.setup_code",
                "/adapters/homekit",
                &homekit.setup_code,
            )?;
            start_homekit_adapter(supervisor, grants, &homekit, vault)
        }
        "homekit_controller" => {
            for controller in config.all_homekit_controllers() {
                if !controller.enabled {
                    continue;
                }
                let mut controller = controller.clone();
                if let Some(code) = controller.setup_code.as_deref() {
                    controller.setup_code = Some(resolve_config_secret(
                        vault,
                        "homekit_controller.setup_code",
                        "/adapters/homekit-controller",
                        code,
                    )?);
                }
                start_homekit_controller_adapter(
                    supervisor,
                    grants,
                    &controller,
                    config.daemon.camera_event_history(),
                    vault,
                    ctx.homekit_mdns.subscribe(),
                )?;
            }
            Ok(())
        }
        "http" => start_http_adapter(supervisor, grants, section!(http)).await,
        "mqtt" => {
            let zigbee_enabled = config
                .zigbee
                .as_ref()
                .is_some_and(|zigbee| zigbee.enabled && zigbee.mode == crate::config::ZigbeeMode::Z2m);
            start_mqtt_adapter(supervisor, grants, section!(mqtt), vault, zigbee_enabled).await
        }
        "esphome" => {
            let mut esphome = section!(esphome).clone();
            if let Some(key) = esphome.encryption_key.as_deref() {
                esphome.encryption_key = Some(resolve_config_secret(
                    vault,
                    "esphome.encryption_key",
                    "/adapters/esphome",
                    key,
                )?);
            }
            start_esphome_adapter(supervisor, grants, &esphome)
        }
        "zwave" => start_zwave_adapter(supervisor, grants, section!(zwave)),
        "matter" => start_matter_adapter(supervisor, grants, section!(matter), vault).await,
        "aladdin" => {
            start_aladdin_adapter(
                supervisor,
                grants,
                section!(aladdin),
                vault,
                config.homekit.as_ref().is_some_and(|hk| hk.enabled),
            )
            .await
        }
        "notify" => start_notify_adapter(supervisor, grants, section!(notify), vault),
        "presence" => start_presence_adapter(supervisor, grants, section!(presence), vault),
        "energy" => {
            let home = config.daemon.home_zone().unwrap_or_default();
            start_energy_adapter(supervisor, grants, section!(energy), &home, &config.daemon.data_dir)
        }
        "weather" => start_weather_adapter(supervisor, grants, section!(weather), vault),
        "config" => {
            start_config_adapter(
                supervisor,
                grants,
                section!(config),
                &config.daemon.data_dir,
                ctx.config_store.clone(),
            )
            .await
        }
        "backup" => {
            start_backup_adapter(supervisor, grants, section!(backup), &config.daemon.data_dir)
                .await
        }
        "diagnostics" => start_diagnostics_adapter(supervisor, grants, section!(diagnostics)).await,
        "helpers" => {
            start_helpers_adapter(supervisor, grants, section!(helpers), &config.daemon.data_dir)
                .await
        }
        "shelly" => {
            start_shelly_adapters(supervisor, grants, section!(shelly), vault, ctx.shelly_resolver.clone()).await
        }
        "media" => start_media_adapter(supervisor, grants, section!(media), vault).await,
        "calendar" => start_calendar_adapter(supervisor, grants, section!(calendar), vault).await,
        "camera" => {
            let section = section!(camera);
            let keep: Vec<PrincipalId> = section
                .cameras
                .iter()
                .filter_map(|camera| PrincipalId::new(format!("/adapters/{}", camera.adapter_name())).ok())
                .collect();
            ctx.retire_dropped_devices("camera", &keep);
            start_camera_adapters(supervisor, grants, section, vault, config.daemon.camera_event_history())
        }
        "voice" => start_voice_adapters(supervisor, grants, section!(voice)).await,
        "zigbee" => {
            let mut zigbee = section!(zigbee).clone();
            if zigbee.mode == crate::config::ZigbeeMode::Z2m {
                if let Some(password) = zigbee.password.as_deref() {
                    zigbee.password = Some(resolve_config_secret(
                        vault,
                        "zigbee.password",
                        "/adapters/zigbee",
                        password,
                    )?);
                }
            }
            start_zigbee_adapter(supervisor, grants, &zigbee, vault).await
        }
        "sonos" => start_sonos_adapter(supervisor, grants, section!(sonos)).await,
        "tplink" => start_tplink_adapters(supervisor, grants, section!(tplink), vault).await,
        "wled" => start_wled_adapters(supervisor, grants, section!(wled)).await,
        "lifx" => start_lifx_adapter(supervisor, grants, section!(lifx)).await,
        "appletv" => start_appletv_adapter(supervisor, grants, section!(appletv)).await,
        "cast" => start_cast_adapter(supervisor, grants, section!(cast)).await,
        "unifi" => {
            let history = config.daemon.camera_event_history();
            start_unifi_adapter(supervisor, grants, section!(unifi), config.presence.as_ref(), vault, history).await
        }
        "ble" => start_ble_adapter(supervisor, grants, section!(ble)).await,
        "tv" => start_tv_adapter(supervisor, grants, section!(tv), vault).await,
        "tuya" => start_tuya_adapters(supervisor, grants, section!(tuya), vault).await,
        "frigate" => {
            let history = config.daemon.camera_event_history();
            start_frigate_adapters(supervisor, grants, section!(frigate), vault, history).await
        }
        "solar" => start_solar_adapters(supervisor, grants, section!(solar), config.mqtt.as_ref(), vault).await,
        "ev" => start_ev_adapters(supervisor, grants, section!(ev), vault).await,
        "irrigation" => {
            start_irrigation_adapters(supervisor, grants, section!(irrigation), vault).await
        }
        "vacuum" => start_vacuum_adapters(supervisor, grants, section!(vacuum)).await,
        "ups" => start_ups_adapter(supervisor, grants, section!(ups)).await,
        "alarm" => start_alarm_adapter(supervisor, grants, section!(alarm), vault).await,
        "adaptive_lighting" => {
            start_adaptive_lighting_adapter(supervisor, grants, section!(adaptive_lighting)).await
        }
        "powercalc" => start_powercalc_adapter(supervisor, grants, section!(powercalc)).await,
        "health" => start_health_adapter(supervisor, grants, section!(health)).await,
        "scheduler" => start_scheduler_adapter(supervisor, grants, section!(scheduler)).await,
        "room_presence" => {
            start_room_presence_adapter(supervisor, grants, section!(room_presence)).await
        }
        "nest" => {
            let history = config.daemon.camera_event_history();
            start_nest_adapter(supervisor, grants, section!(nest), vault, history).await
        }
        "sonoff" => start_sonoff_adapters(supervisor, grants, section!(sonoff), vault).await,
        "meross" => start_meross_adapters(supervisor, &ctx.grants, section!(meross), vault).await,
        "govee" => start_govee_adapter(supervisor, grants, section!(govee)).await,
        "wiz" => start_wiz_adapter(supervisor, grants, section!(wiz)).await,
        "bambu" => start_bambu_adapters(supervisor, &ctx.grants, section!(bambu), vault).await,
        "hvac" => start_hvac_adapters(supervisor, grants, section!(hvac), vault).await,
        "federation" => {
            let federation = config.federation.as_ref().ok_or_else(not_enabled)?;
            start_federation_adapters(supervisor, grants, federation).map(|_| ())
        }
        _ => Err(not_enabled()),
    }
}

/// Starts the sun and, once it listens, gives it one clock tick so it reports where the sun is
/// right away instead of on the clock's next tick (up to a minute later).
///
/// The tick goes to the first clock schedule the sun listens to; every other listener of that
/// schedule (timers, meter cycles) treats it like any other tick. Without a running clock, or
/// when the tick cannot be sent, the sun reports on its first scheduled tick as before.
async fn start_sun_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    sun: &crate::config::SunSection,
    zone: Option<chrono_tz::Tz>,
    clock: Option<&ClockDriver>,
    schedules: &[crate::config::ClockScheduleConfig],
) -> Result<(), DaemonError> {
    let coordinates = SolarCoordinates::new(sun.latitude, sun.longitude)
        .map_err(|err| adapter_failed("sun", err))?;
    let sun_config = SunConfig::new(coordinates)
        .with_clock_glob(sun.clock_glob.clone())
        .with_emit_on_start(sun.emit_on_start)
        .with_zone(zone);
    let app = Arc::new(build_sun_adapter(sun_config).map_err(|err| adapter_failed("sun", err))?);
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async {
            app.wait_ready()
                .await
                .map_err(|err| CoreError::Adapter(err.to_string()))
        },
        "sun",
    )
    .await?;
    let Some(clock) = clock else {
        return Ok(());
    };
    let Some(schedule) = first_schedule_matching(&sun.clock_glob, schedules) else {
        return Ok(());
    };
    if let Err(err) = clock.tick(schedule.as_str()).await {
        tracing::warn!(error = %err, "the sun reports on the clock's next tick instead");
    }
    Ok(())
}

/// The first clock schedule whose ticks (`/adapters/clock/<name>`) `glob` listens to.
fn first_schedule_matching(
    glob: &str,
    schedules: &[crate::config::ClockScheduleConfig],
) -> Option<String> {
    let glob = PathGlob::new(glob.trim()).ok()?;
    schedules
        .iter()
        .map(|schedule| schedule.name.trim())
        .find(|name| {
            WrathPath::new(format!("/adapters/clock/{name}")).is_ok_and(|path| glob.matches(&path))
        })
        .map(str::to_owned)
}

/// How long startup waits for every integration's first attempt before going on.
const FIRST_ATTEMPT_WAIT: Duration = Duration::from_secs(35);

impl DaemonRuntime {
    /// Validates `config`, starts the hub's own parts, then every configured integration.
    ///
    /// Only the hub's own core parts (data folder, state store, vault when enabled, status
    /// publisher and HTTP listener) can make this fail. Activity history, routines and the
    /// clock that cannot start are reported on the status board instead. Integrations are
    /// started afterwards, each under its own retry task: one that fails is reported on
    /// `/system/integrations/<id>` and retried, never returned as an error here.
    pub async fn start(config: DaemonConfig) -> Result<RunningDaemon, DaemonError> {
        Self::start_with_options(config, DaemonOptions::default()).await
    }

    /// [`Self::start`] with test and embedding hooks.
    ///
    /// `config` is wrath.toml as loaded. Integrations added from the app are merged in from
    /// `<data_dir>/integrations/` here (see [`crate::managed`]); a saved file that cannot be
    /// used marks only its own integration failed.
    pub async fn start_with_options(
        config: DaemonConfig,
        options: DaemonOptions,
    ) -> Result<RunningDaemon, DaemonError> {
        config.validate()?;
        config.check_folders_are_folders()?;
        let (base_config, merge) = tokio::task::spawn_blocking(move || {
            let merge = crate::managed::merge_managed(&config);
            (config, merge)
        }).await.map_err(std::io::Error::other)?;
        let config = merge.config.clone();

        ensure_private_dir(&config.daemon.data_dir).map_err(|err| {
            hub_failed(
                "data folder",
                "daemon.data_dir",
                err,
                format!(
                    "check that the hub's user can create {}",
                    config.daemon.data_dir.display()
                ),
            )
        })?;
        let hub_lock = acquire_hub_lock(&config.daemon.data_dir)?;
        if let Some(parent) = config
            .daemon
            .state_db
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            ensure_private_dir(parent)?;
        }

        let access = crate::access::load_or_create_access_token(&config).map_err(|problem| {
            hub_failed(
                "access token",
                "daemon.root_token_file",
                problem,
                "fix or delete the token file and start the hub again",
            )
        })?;
        if access.token.starts_with("wrath_cap_") {
            return Err(hub_failed(
                "access token",
                "daemon.root_token",
                "it must not begin with 'wrath_cap_'",
                "use a different token",
            ));
        }
        let root_token = access.token;

        let state_store = Arc::new(
            StateStore::open(&StateStorage::SqliteFile(config.daemon.state_db.clone())).map_err(
                |err| {
                    hub_failed(
                        "state store",
                        "daemon.state_db",
                        err,
                        format!(
                            "check that {} is a writable database file, or restore it from a backup",
                            config.daemon.state_db.display()
                        ),
                    )
                },
            )?,
        );

        let bus = EventBus::new(config.daemon.bus_id.clone());
        let supervisor = Supervisor::new(Arc::clone(&bus));
        let mut rollback = StartupRollbackGuard::new(Arc::clone(&supervisor));

        // Restore persisted mounts, principals, Grants, and Flows BEFORE bootstrapping
        // root grants so root's grants cover all restored mounts cleanly (H2).
        let restore_report = restore_state_into_bus(state_store.as_ref(), bus.as_ref())?;
        // From here on every id a device is given, or loses, is kept as it happens, so a
        // device has the same id after a restart, a crash or a restore from a backup.
        bus.paths().set_identity_journal(
            Arc::clone(&state_store) as Arc<dyn wrath_core::IdentityJournal>
        );
        bootstrap_root_grants(&bus)?;
        // The owner sees every device the moment it appears, locks and alarms included: asking
        // the owner to approve their own look would only ever hide it. Acting on a new lock
        // still asks; members and agents keep needing an approval even to read one.
        bus.grants().allow_reading_new_critical(PrincipalId::root());

        // S1-01: every principal restored from durable state must be unable to passively
        // observe ephemeral setup steps, exactly like root and freshly authenticated callers.
        // Each person also gets what their role promises for locks, garage doors, covers,
        // valves and the alarm, tokens handed out before this hub version included.
        let grants = Arc::clone(bus.grants());
        for record in state_store.list_principals()? {
            deny_setup_step_receive(grants.as_ref(), &record.principal)?;
            if !record.revoked {
                apply_household_role(grants.as_ref(), &record)?;
            }
        }

        let mut critical_adapters: Vec<PrincipalId> = Vec::new();
        let mut enabled_adapters: Vec<&'static str> = Vec::new();

        let state_adapter = Arc::new(StateAdapter::from_store(
            StateConfig::new(),
            Arc::clone(&state_store),
        )?);
        let state_principal = start_guarded_root_adapter(
            &supervisor,
            grants.as_ref(),
            Arc::clone(&state_adapter) as Arc<dyn Adapter>,
        )?;
        wait_adapter_ready(
            &supervisor,
            &state_principal,
            state_adapter.wait_ready(),
            "state",
        )
        .await?;
        critical_adapters.push(state_principal);
        enabled_adapters.push("state");

        let mut clock_driver = None;
        let mut recorder_handle = None;
        let mut vault_store: Option<Arc<VaultStore>> = None;
        let mut vault_key_in_use: Option<(std::path::PathBuf, zeroize::Zeroizing<String>)> = None;

        if let Some(vault) = config.vault.as_ref().filter(|section| section.enabled) {
            let passphrase = crate::access::vault_passphrase(&config).map_err(|problem| {
                hub_failed(
                    "vault",
                    "vault.passphrase",
                    problem,
                    "set [vault] passphrase, or remove it to use the hub's own key file",
                )
            })?;
            let (p, store) = start_vault_adapter(&supervisor, grants.as_ref(), vault, &passphrase)
                .map_err(|err| {
                    hub_failed(
                        "vault",
                        "vault.passphrase",
                        err,
                        "check that the passphrase or vault.key file is the one that sealed this vault",
                    )
                })?;
            critical_adapters.push(p);
            vault_store = Some(store);
            enabled_adapters.push("vault");
            // The hub's own key file can be changed while it runs; say so while it can still be
            // put back, not at the next start.
            if vault.passphrase.as_deref().is_none_or(|passphrase| passphrase.trim().is_empty()) {
                vault_key_in_use = Some((crate::access::vault_key_file(&config), passphrase));
            }
        }

        // Activity history, routines and the clock are the hub's own parts, but none of them
        // is needed to reach the app: when one cannot start, the hub stays up and says so on
        // its status board (and the banner) instead of refusing to start.
        let mut soft_parts: Vec<SoftPart> = Vec::new();

        if let Some(recorder) = config.recorder.as_ref().filter(|section| section.enabled) {
            let started = async {
                let handle = start_recorder_adapter(&supervisor, recorder, &config.daemon.data_dir)?;
                let rec_principal = handle.recorder_principal().clone();
                // `start_recorder` starts both `/adapters/recorder` and `/adapters/recorder-query`
                // through the recorder crate rather than the guarded wrapper, so install the
                // `setup.flow.step@1` Receive Deny on both principals here (S1-21).
                deny_setup_step_receive(grants.as_ref(), &rec_principal)?;
                deny_setup_step_receive(grants.as_ref(), handle.query_principal())?;
                if let Err(err) =
                    wait_adapter_ready(&supervisor, &rec_principal, handle.wait_ready(), "recorder")
                        .await
                {
                    supervisor.stop_adapter(&rec_principal);
                    supervisor.stop_adapter(handle.query_principal());
                    return Err(err);
                }
                Ok::<_, DaemonError>(handle)
            }
            .await;
            match started {
                Ok(handle) => {
                    soft_parts.push(SoftPart::running(
                        "recorder",
                        vec![handle.recorder_principal().clone(), handle.query_principal().clone()],
                    ));
                    recorder_handle = Some(handle);
                    enabled_adapters.push("recorder");
                }
                Err(err) => soft_parts.push(SoftPart::failed("recorder", &err)),
            }
        }

        if let Some(clock) = config.clock.as_ref().filter(|section| section.enabled) {
            let schedules = clock
                .schedules
                .iter()
                .map(|schedule| TickSchedule {
                    name: schedule.name.clone(),
                    interval_ms: schedule.interval_ms,
                    emit_on_start: schedule.emit_on_start,
                })
                .collect::<Vec<_>>();
            let started = async {
                let (adapter, driver) = build_clock_adapter(ClockConfig::new(schedules))
                    .map_err(|err| adapter_failed("clock", err))?;
                let clock_principal = start_guarded_root_adapter(
                    &supervisor,
                    grants.as_ref(),
                    adapter as Arc<dyn Adapter>,
                )?;
                if let Err(err) =
                    wait_adapter_ready(&supervisor, &clock_principal, driver.wait_ready(), "clock").await
                {
                    supervisor.stop_adapter(&clock_principal);
                    return Err(err);
                }
                Ok::<_, DaemonError>((clock_principal, driver))
            }
            .await;
            match started {
                Ok((clock_principal, driver)) => {
                    soft_parts.push(SoftPart::running("clock", vec![clock_principal]));
                    clock_driver = Some(driver);
                    enabled_adapters.push("clock");
                }
                Err(err) => soft_parts.push(SoftPart::failed("clock", &err)),
            }
        }

        // The home's one time zone: routines, weekdays, day headers and meter cycles read it.
        let home_zone = config.daemon.home_zone()?;
        if let Err(err) = start_guarded_root_adapter(
            &supervisor,
            grants.as_ref(),
            Arc::new(crate::home_time::HomeTimeZoneAdapter::new(home_zone)?) as Arc<dyn Adapter>,
        ) {
            tracing::warn!(error = %err, "the home's time zone could not be published");
        }
        // Routines wait until the hub has started: every integration had its first attempt,
        // or the wait for them ran out. Then a routine that came due while the hub was down
        // or starting runs (or is recorded as missed), and none asks for a device that is not
        // there yet.
        let (hub_started, routines_wait) = watch::channel(false);
        let routines_started = routines_wait.clone();
        let (routine_writer, writing) = tokio::sync::oneshot::channel();
        if config.flows.enabled {
            let timing = RoutineTiming {
                zone: home_zone,
                started: routines_wait,
                store: StoredRoutines {
                    state: Arc::clone(&state_store),
                    times_file: crate::home_time::routine_times_file(&config.daemon.data_dir),
                    _writing: writing,
                },
            };
            match start_flow_adapter(&supervisor, &grants, &config.flows, &restore_report, timing, recorder_handle.as_ref()).await {
                Ok(flow_principal) => {
                    soft_parts.push(SoftPart::running("flows", vec![flow_principal]));
                    enabled_adapters.push("flows");
                }
                Err(err) => soft_parts.push(SoftPart::failed("flows", &err)),
            }
        }

        // Integration status board, published as retained Facts by a hub-owned Adapter.
        let integration_ids = configured_integrations(&config);
        let (board_tx, board_rx) = watch::channel(StatusBoard::new());
        let now = crate::supervise::now_ms();
        board_tx.send_modify(|board| {
            for id in &integration_ids {
                board.insert((*id).to_string(), IntegrationStatus::starting(id, now));
            }
            // Added from the app but turned off, or saved settings that cannot be used.
            for (id, entry) in &merge.managed {
                let Some(id) = crate::integrations::static_id(id) else {
                    continue;
                };
                if entry.enabled && entry.problem.is_none() {
                    continue;
                }
                let mut status = IntegrationStatus::starting(id, now);
                match &entry.problem {
                    Some(problem) => {
                        tracing::warn!("{}: {problem}", crate::integrations::display_name(id));
                        status.transition(IntegrationState::Failed, Some(problem.clone()), None, now);
                    }
                    None => status.transition(IntegrationState::Stopped, None, None, now),
                }
                board.insert(id.to_string(), status);
            }
            for part in &soft_parts {
                if let Some(status) = part.startup_status(now) {
                    board.insert(part.id.to_string(), status);
                }
            }
        });
        let (hub_parts_stop_tx, hub_parts_stop_rx) = watch::channel(false);
        let hub_parts_task = AbortOnDrop::new(tokio::spawn(watch_soft_parts(
            Arc::clone(&supervisor),
            board_tx.clone(),
            soft_parts,
            hub_parts_stop_rx,
        )));
        let vault_key_task = vault_key_in_use
            .map(|(path, key)| AbortOnDrop::new(tokio::spawn(watch_vault_key(board_tx.clone(), path, key))));
        let status_adapter = IntegrationStatusAdapter::new(board_rx.clone())?;
        let mounted_rx = status_adapter.mounted_watcher();
        let status_principal = start_guarded_root_adapter(
            &supervisor,
            grants.as_ref(),
            Arc::new(status_adapter) as Arc<dyn Adapter>,
        )?;
        critical_adapters.push(status_principal);

        // What integrations report about their own connections (see `supervise`).
        let health_inbox = crate::supervise::HealthInbox::new(Arc::default());
        start_guarded_root_adapter(
            &supervisor,
            grants.as_ref(),
            Arc::new(crate::supervise::HealthWatcher::new(health_inbox.clone())?)
                as Arc<dyn Adapter>,
        )?;

        // The HTTP listener comes up before any integration, so a slow or broken device
        // never keeps the app from connecting.
        let bind_addr = config.daemon.bind_addr;
        let web_app = crate::web_app::locate(config.daemon.ui_dir.as_deref());
        if let Some(dir) = web_app.dir.as_ref().filter(|_| !web_app.has_index) {
            tracing::warn!(
                "The web app folder set in [daemon] ui_dir has no index.html, so the page will not load: {}",
                dir.display()
            );
        }
        // Rooms live in the home's configuration tree. The hub opens its one store here and
        // shares it with the configuration integration; a tree that cannot be opened leaves
        // the hub running with rooms read-only from what devices suggest.
        let config_root = configuration_root(&config);
        let config_store = match ConfigStore::open(&config_root) {
            Ok(store) => Some(Arc::new(store)),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Couldn't open the home's rooms in {}. Rooms can't be changed until the hub can open them.",
                    config_root.display()
                );
                None
            }
        };
        let admin_view = crate::admin::AdminSnapshot::channel(base_config, merge);
        // A rooms.toml the hub cannot use leaves the rooms part running with no rooms loaded
        // and says why (see `HubRooms::open`); it never makes the rooms vanish silently.
        let (hub_rooms, rooms_done) = match config_store.as_ref() {
            Some(store) => {
                let (rooms, layout) = crate::rooms::HubRooms::open(
                    Arc::clone(store),
                    Arc::clone(&state_store),
                    Arc::clone(&bus),
                    admin_view.subscribe(),
                );
                start_guarded_root_adapter(
                    &supervisor,
                    grants.as_ref(),
                    Arc::new(crate::rooms::HomeLayoutAdapter::new(layout)?) as Arc<dyn Adapter>,
                )?;
                Some(wrath_server::RoomsActor::start(Arc::new(rooms)))
            }
            None => None,
        }.unzip();
        let started_principals: Arc<
            StdMutex<BTreeMap<&'static str, std::collections::BTreeSet<PrincipalId>>>,
        > = Arc::default();
        let plugins = Arc::new(crate::plugins::Plugins::new(
            &config.daemon.data_dir,
            options.plugin_network.clone(),
        ));
        let books = admin_view.borrow().books.clone();
        let plugins = tokio::task::spawn_blocking(move || {
            books.scan(&plugins);
            plugins
        }).await.map_err(std::io::Error::other)?;
        // The hub's own definition of every trait a plugin may name, before any plugin mounts.
        if !plugins.all().is_empty() {
            crate::plugins::schemas::register(&bus)?;
        }
        let homekit_mdns = broadcast::Sender::new(MDNS_OBSERVATION_CHANNEL_CAPACITY);
        let (nodes, esphome_discovered_nodes) = watch::channel(Arc::default());
        let mdns_bridge = AbortOnDrop::new(spawn_mdns_bridge(&bus, homekit_mdns.clone(), nodes));
        let context = Arc::new(IntegrationContext {
            shelly_resolver: options.shelly_resolver.clone(),
            plugins,
            supervisor: Arc::clone(&supervisor),
            bus: Arc::clone(&bus),
            grants: Arc::clone(&grants),
            config: watch::Sender::new(Arc::new(config.clone())),
            vault_store: vault_store.clone(),
            ha_bridge: watch::Sender::new(None),
            config_store: config_store.clone(),
            clock_driver: clock_driver.clone(),
            started: Arc::clone(&started_principals),
            homekit_mdns,
        });
        let start_fn: StartFn = {
            let context = Arc::clone(&context);
            let started_principals = Arc::clone(&started_principals);
            Arc::new(move |id, collected| {
                let context = Arc::clone(&context);
                let started_principals = Arc::clone(&started_principals);
                Box::pin(async move {
                    // Recorded even when the attempt is dropped half-way (the integration was
                    // changed or turned off while it was still starting), so whatever it had
                    // started and mounted by then can be found and retired.
                    let _record = RecordStarted {
                        id,
                        collected: Arc::clone(&collected),
                        known: Arc::clone(&started_principals),
                    };
                    let config = context.config.borrow().clone();
                    let names = Arc::new(wrath_adapter_sdk::names::TypedNames::new(
                        config.typed_names.get(id).cloned().unwrap_or_default(),
                    ));
                    let result = STARTED_PRINCIPALS
                        .scope(
                            Arc::clone(&collected),
                            TYPED_NAMES.scope(Arc::clone(&names), start_integration(id, &context, &config)),
                        )
                        .await;
                    let principals = collected
                        .lock()
                        .map(|list| list.clone())
                        .unwrap_or_default();
                    StartAttempt {
                        principals,
                        result: result.map_err(|err| err.to_string()),
                        names,
                    }
                })
            })
        };
        let integration_runtime = Arc::new(IntegrationRuntime {
            context,
            start_fn,
            board: board_tx,
            health: health_inbox,
            tasks: StdMutex::new(BTreeMap::new()),
            mounted: mounted_rx,
            principals: Arc::clone(&started_principals),
        });

        // The app's integration routes, and the found-on-network table they read.
        let (admin, admin_done) = crate::admin::HubIntegrationAdmin::new(
            Arc::clone(&integration_runtime),
            admin_view,
            &options,
            hub_rooms.clone(),
            hub_parts_stop_tx.subscribe(),
        ).await?;
        let found_watcher = Arc::new(crate::admin::FoundWatcher::new(&admin)?);
        start_guarded_root_adapter(
            &supervisor,
            grants.as_ref(),
            found_watcher as Arc<dyn Adapter>,
        )?;

        let error_log_store = options
            .error_log_store
            .clone()
            .unwrap_or_else(|| Arc::new(crate::error_log::LocalErrorLogStore::from_config(&config)));

        let admin = Arc::new(admin);
        let http_adapter = Arc::new(
            DaemonHttpAdapter::new(
                bind_addr,
                Arc::clone(&bus),
                Arc::clone(&state_store),
                root_token.as_str(),
            )
            .map_err(|err| http_failed(bind_addr, err.into()))?
            .with_ui(web_app.assets())
            .with_host_policy(config.daemon.host_policy()?)
            .with_integration_admin(admin.clone())
            .with_rooms(hub_rooms)
            .with_snapshots(CameraStills {
                config: integration_runtime.context.config.subscribe(),
                vault: vault_store.clone(),
            })
            .with_statistics(recorder_handle.as_ref().map(RecorderHandle::grant_statistics))
            .with_error_log_store(Arc::clone(&error_log_store)),
        );
        let mut bound_addr = http_adapter.bound_addr_watcher();
        let http_principal = start_guarded_root_adapter(
            &supervisor,
            grants.as_ref(),
            Arc::clone(&http_adapter) as Arc<dyn Adapter>,
        )?;
        let http_addr = wait_for_bound_addr(&supervisor, &http_principal, &mut bound_addr, "http")
            .await
            .map_err(|err| http_failed(bind_addr, err))?;
        // The app and `wrath approvals` answer approvals through this server, so while it runs
        // a request that needs a person is held for one instead of refused. It gains no power
        // over grants: its manifest is not a policy adapter's. It is one of the hub's critical
        // parts, so the hub stops when it does and nothing is left waiting without it.
        wrath_core::household::answer_approvals_through(&grants, &http_principal);
        critical_adapters.push(http_principal);

        for id in &integration_ids {
            integration_runtime.spawn(id);
        }
        crate::plugins::manage::start_saved(
            &integration_runtime,
            config.daemon.safety_profile == SafetyProfile::SideBySideReadonly,
        );

        // Unless the hub is to be up at once, give every integration one attempt before
        // returning, so a caller reads what actually happened instead of "starting".
        if !options.answer_at_once {
            let mut first_attempts = board_rx.clone();
            let _ = tokio::time::timeout(
                FIRST_ATTEMPT_WAIT,
                first_attempts.wait_for(|board| {
                    board
                        .values()
                        .all(|status| status.state != IntegrationState::Starting)
                }),
            )
            .await;
        }
        for (id, status) in board_rx.borrow().iter() {
            // Started: its parts run, whether or not what it reaches has answered yet.
            let parts_run = || {
                started_principals.lock().is_ok_and(|started| {
                    started.get(id.as_str()).is_some_and(|principals| {
                        principals
                            .iter()
                            .any(|principal| matches!(supervisor.status(principal), Some(AdapterStatus::Running)))
                    })
                })
            };
            let started = match status.state {
                IntegrationState::Running | IntegrationState::Starting => true,
                IntegrationState::Retrying => parts_run(),
                _ => false,
            };
            if started {
                if let Some(known) = integration_ids.iter().find(|known| **known == id.as_str()) {
                    enabled_adapters.push(known);
                }
            }
        }
        if !enabled_adapters.contains(&"http") {
            enabled_adapters.push("http");
        }

        // The hub has started once every integration had its first attempt, or the wait for
        // them ran out: routines listen from then on, and one clock tick lets them catch up on
        // what came due while the hub was down or starting. A hub that answers at once does not
        // wait for that itself, but its routines still do, so none asks for a device that is
        // not registered yet.
        let open_routines = {
            let mut first_attempts = board_rx.clone();
            let clock = clock_driver.clone();
            async move {
                let _ = tokio::time::timeout(
                    FIRST_ATTEMPT_WAIT,
                    first_attempts.wait_for(|board| {
                        board.values().all(|status| status.state != IntegrationState::Starting)
                    }),
                )
                .await;
                hub_started.send_replace(true);
                if let Some(clock) = clock {
                    if let Err(err) = clock.tick_all().await {
                        tracing::warn!(error = %err, "routines catch up on the clock's next tick instead");
                    }
                }
            }
        };
        let routines_opener = if options.answer_at_once {
            Some(AbortOnDrop::new(tokio::spawn(open_routines)))
        } else {
            open_routines.await;
            None
        };

        // Background watcher propagating CLI/DB principal revocations onto the live
        // GrantTable so GrantEpoch bumps immediately terminate active SSE streams (H1).
        let (revocation_stop_tx, revocation_stop_rx) = watch::channel(false);
        let revocation_task = spawn_revocation_watcher(
            Arc::clone(&state_store),
            Arc::clone(bus.grants()),
            revocation_stop_rx,
        );

        rollback.disarm();

        Ok(RunningDaemon {
            bus,
            supervisor,
            state_store,
            http_addr,
            http_bound: bound_addr,
            root_token,
            token_source: access.source,
            restore_report,
            clock_driver,
            recorder_handle,
            vault_store,
            critical_adapters,
            enabled_adapters,
            safety_profile: config.daemon.safety_profile,
            integrations: board_rx,
            integration_runtime,
            admin_done,
            rooms_done,
            routine_writer,
            #[cfg(test)]
            admin: Arc::downgrade(&admin),
            revocation_stop_tx,
            revocation_task: Some(revocation_task),
            hub_parts_stop_tx,
            hub_parts_task: Some(hub_parts_task),
            _vault_key_task: vault_key_task,
            routines_started,
            _routines_opener: routines_opener,
            _mdns_bridge: mdns_bridge,
            esphome_discovered_nodes,
            error_log_store,
            hub_lock,
        })
    }
}

/// Aborts a background task when dropped, so it never outlives the hub (or a failed start).
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    async fn finish(mut self, timeout: Duration) {
        if let Some(mut handle) = self.0.take() {
            if tokio::time::timeout(timeout, &mut handle).await.is_err() {
                handle.abort();
            }
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// One of the hub's own parts that may fail without stopping the hub: activity history
/// (`recorder`), routines (`flows`) and the clock.
struct SoftPart {
    id: &'static str,
    /// Its Adapters, when it started.
    principals: Vec<PrincipalId>,
    /// Why it could not start, in plain words.
    failure: Option<String>,
}

impl SoftPart {
    fn running(id: &'static str, principals: Vec<PrincipalId>) -> Self {
        Self {
            id,
            principals,
            failure: None,
        }
    }

    fn failed(id: &'static str, err: &DaemonError) -> Self {
        let message = crate::integrations::hub_part_problem(id, &err.to_string());
        tracing::warn!("{}", message);
        Self {
            id,
            principals: Vec::new(),
            failure: Some(message),
        }
    }

    /// Its board entry at startup: only a part that could not start is listed.
    fn startup_status(&self, now: i64) -> Option<IntegrationStatus> {
        let message = self.failure.clone()?;
        let mut status = IntegrationStatus::starting(self.id, now);
        status.transition(IntegrationState::Failed, Some(message), None, now);
        Some(status)
    }
}

/// Marks a part that started but later stopped as failed on the status board. The hub
/// keeps running without it; a restart of the hub starts it again.
async fn watch_soft_parts(
    supervisor: Arc<Supervisor>,
    board: watch::Sender<StatusBoard>,
    mut parts: Vec<SoftPart>,
    mut stop: watch::Receiver<bool>,
) {
    parts.retain(|part| part.failure.is_none() && !part.principals.is_empty());
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !parts.is_empty() {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            _ = tick.tick() => {
                if *stop.borrow() {
                    return;
                }
            }
        }
        parts.retain(|part| {
            let failure = part.principals.iter().find_map(|principal| match supervisor.status(principal) {
                Some(AdapterStatus::Failed { message }) => Some(message),
                Some(AdapterStatus::Stopped) | None => Some("it stopped unexpectedly".to_string()),
                Some(AdapterStatus::Starting | AdapterStatus::Running) => None,
            });
            let Some(raw) = failure else {
                return true;
            };
            let message = crate::integrations::hub_part_problem(part.id, &raw);
            tracing::warn!("{message}");
            let now = crate::supervise::now_ms();
            board.send_modify(|board| {
                board
                    .entry(part.id.to_string())
                    .or_insert_with(|| IntegrationStatus::starting(part.id, now))
                    .transition(IntegrationState::Failed, Some(message), None, now);
            });
            false
        });
    }
}

/// How often the hub looks at its vault key file.
const VAULT_KEY_CHECK_EVERY: Duration = Duration::from_secs(2);

/// What is wrong with the vault key file at `path`, when it no longer holds `key`, the key the
/// running hub opened its vault with; `None` while it does.
pub fn vault_key_problem(path: &std::path::Path, key: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(now) if now.trim() == key.trim() => None,
        Ok(_) => Some(format!(
            "The vault key in {} was changed while the hub runs, and it is not the key that \
             sealed the vault. The hub keeps working for now, but will not start again with it. \
             Put back the key that sealed it (restore it from a backup)",
            path.display()
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(format!(
            "The vault key {} is missing. The hub keeps working for now, but will not start \
             again without it. Put it back (restore it from a backup)",
            path.display()
        )),
        // There, but not a key the hub can read: never told as missing, so no one restores an
        // old key over it.
        Err(err) => Some(format!(
            "The vault key {} is there but can't be read ({}). The hub keeps working for now, \
             but will not start again until it can read it. Make it a readable file holding the \
             key that sealed the vault",
            path.display(),
            match err.kind() {
                std::io::ErrorKind::PermissionDenied => "the hub is not allowed to read it",
                std::io::ErrorKind::IsADirectory => "it is a folder",
                std::io::ErrorKind::InvalidData => "it is not text",
                _ => "reading it failed",
            }
        )),
    }
}

/// Lists the vault on the status board while its key file no longer holds the key the hub
/// opened it with, and takes it off once the key is back.
async fn watch_vault_key(
    board: watch::Sender<StatusBoard>,
    path: std::path::PathBuf,
    key: zeroize::Zeroizing<String>,
) {
    let mut tick = tokio::time::interval(VAULT_KEY_CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut said: Option<String> = None;
    loop {
        tick.tick().await;
        let problem = vault_key_problem(&path, &key);
        if problem == said {
            continue;
        }
        let now = crate::supervise::now_ms();
        match &problem {
            Some(message) => {
                tracing::warn!("{message}");
                board.send_modify(|board| {
                    board
                        .entry("vault".to_string())
                        .or_insert_with(|| IntegrationStatus::starting("vault", now))
                        .transition(IntegrationState::Failed, Some(message.clone()), None, now);
                });
            }
            None => {
                tracing::info!("The vault key is the one that sealed the vault again");
                board.send_modify(|board| {
                    board.remove("vault");
                });
            }
        }
        said = problem;
    }
}

fn http_failed(bind_addr: SocketAddr, err: DaemonError) -> DaemonError {
    let text = err.to_string();
    if text.to_ascii_lowercase().contains("address already in use") {
        hub_failed(
            "HTTP listener",
            "daemon.bind_addr",
            format!("port {} is already in use by another program", bind_addr.port()),
            format!(
                "stop the other program (or another hub) using port {}, or set a different \
                 port in [daemon] bind_addr",
                bind_addr.port()
            ),
        )
    } else {
        hub_failed(
            "HTTP listener",
            "daemon.bind_addr",
            text,
            format!("check that this machine can listen on {bind_addr}"),
        )
    }
}

fn ensure_private_dir(path: &FsPath) -> Result<(), DaemonError> {
    let existed = path.exists();
    std::fs::create_dir_all(path)?;
    // Only restrict permissions on directories we just created so we never
    // chmod an existing shared directory like `/var/lib` or `.` (M9).
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = existed;
    Ok(())
}

fn bootstrap_root_grants(bus: &Arc<EventBus>) -> Result<(), DaemonError> {
    let grants = bus.grants();
    // The owner's access, the same on every hub built on the core (the demo hub included).
    wrath_core::household::grant_owner_access(grants)?;
    // S1-01: root may still Request `setup.flow.step@1` and Receive the resulting
    // `setup.flow.state@1`, but it must never passively observe the ephemeral step itself.
    deny_setup_step_receive(grants.as_ref(), &PrincipalId::root())?;
    Ok(())
}

/// Gives a person what their role promises (see `docs/security.md`), whatever grants their
/// token was minted with: the rule for protected devices, every grant the role has now, and
/// none of the grants an older hub version gave the role that it no longer has. Only the live
/// access changes; the stored token is untouched, so this runs again at every start.
fn apply_household_role(grants: &GrantTable, record: &PrincipalRecord) -> Result<(), CoreError> {
    if record.kind != record.role.principal_kind() || record.subscriber_class != record.role.subscriber_class() {
        return Err(CoreError::Denied("inconsistent household role".into()));
    }
    grants.register_household(record.principal.clone(), record.role);
    let live = grants.list_for_principal(&record.principal);
    for grant in live.iter().filter(|grant| record.role.retired_grant(grant)) {
        grants.revoke_grant(grant.id, &PrincipalId::root())?;
    }
    for wanted in record.role.default_grants(&record.principal) {
        let same_rule = |grant: &&Grant| {
            grant.action == wanted.action
                && grant.target == wanted.target
                && grant.schema == wanted.schema
                && grant.effect == wanted.effect
                && !record.role.retired_grant(grant)
        };
        // A rule the role still has, but with other limits (an older hub counted reading
        // routines as an action): the role's limits now replace it, and the copies the hub
        // pinned from it to each device go with it.
        let mut held = false;
        for grant in live.iter().filter(same_rule) {
            if grant.constraints == wanted.constraints {
                held = true;
                continue;
            }
            for pinned in live.iter().filter(|pin| pin.parent_grant_id == Some(grant.id)) {
                let _ = grants.revoke_grant(pinned.id, &PrincipalId::root());
            }
            let _ = grants.revoke_grant(grant.id, &PrincipalId::root());
        }
        if !held {
            grants.add_grant(wanted)?;
        }
    }
    Ok(())
}

/// Installs a monotone `Deny` preventing `principal` from receiving `setup.flow.step@1`.
///
/// Only the setup Adapter itself may ever Receive an ephemeral setup step; every other
/// principal (root included) is blocked from SSE/observer streams that would leak a
/// credential travelling through a guided setup step (S1-01).
fn deny_setup_step_receive(grants: &GrantTable, principal: &PrincipalId) -> Result<(), CoreError> {
    // The setup Adapter owns the flow and must receive its own step requests.
    if principal.as_str() == "/adapters/setup" {
        return Ok(());
    }

    let already_denied = grants.list_for_principal(principal).iter().any(|grant| {
        grant.action == BusAction::Receive
            && grant.effect == GrantEffect::Deny
            && grant.schema == SchemaPattern::Exact(wrath_adapter_setup::schema_flow_step())
    });
    if already_denied {
        return Ok(());
    }

    grants.add_grant(Grant::new(
        principal.clone(),
        BusAction::Receive,
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Exact(wrath_adapter_setup::schema_flow_step()),
        GrantEffect::Deny,
        PrincipalId::root(),
    ))?;
    Ok(())
}

/// Starts a root Adapter and installs the mandatory `setup.flow.step@1` Receive Deny.
///
/// Every principal on the bus — root, principals restored from durable state,
/// HTTP-authenticated callers, built-in Adapters and dynamically started Adapters —
/// must be unable to passively observe an ephemeral guided-setup step, while the
/// setup Adapter itself still receives its own step requests (S1-21).
///
/// Routing every start site through this wrapper is what keeps that invariant
/// complete: a denial installed only for the Adapters that happen to remember it
/// leaves the rest of the bus observable. If the Deny cannot be installed the
/// Adapter is stopped again and the failure is returned, so startup fails closed
/// rather than running an unguarded principal.
fn start_guarded_root_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    adapter: Arc<dyn Adapter>,
) -> Result<PrincipalId, DaemonError> {
    let principal = adapter.manifest().principal.clone();
    // Install the monotone `setup.flow.step@1` Receive Deny BEFORE spawning the
    // adapter task so there is not even a microsecond window where a dynamically
    // started non-setup adapter could subscribe without the Deny in place.
    deny_setup_step_receive(grants, &principal)?;
    // A device listed with a name publishes the name as typed.
    let adapter = match TYPED_NAMES.try_with(Arc::clone) {
        Ok(names) if !names.is_empty() => crate::typed_names::publishing(adapter, names),
        _ => adapter,
    };
    // A panic in its task stops it as failed, so it is never left marked running.
    supervisor.start_root_adapter(crate::supervise::catch_panics(Arc::clone(&adapter)))?;
    // Inside an integration start attempt, remember the principal so its supervisor
    // can watch it. Outside one (the hub's own parts) there is nothing to record.
    let _ = STARTED_PRINCIPALS.try_with(|started| {
        if let Ok(mut started) = started.lock() {
            started.push(principal.clone());
        }
    });
    Ok(principal)
}

fn start_vault_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    vault: &crate::config::VaultSection,
    passphrase: &str,
) -> Result<(PrincipalId, Arc<VaultStore>), DaemonError> {
    let vault_store = VaultStore::encrypted_file(vault.path.clone(), passphrase.as_bytes())
        .map_err(|err| adapter_failed("vault", err))?;
    let vault_store = Arc::new(vault_store);
    // The vault adapter, its own egress broker and every other adapter share the live HTTP
    // refresher, so an OAuth credential sealed with `wrathd vault seal-oauth` rotates on the
    // first request after startup rather than failing closed on a disabled transport.
    let egress = Arc::new(EgressBroker::with_http_oauth(Arc::clone(&vault_store)));
    let oauth = Arc::clone(egress.oauth());
    let adapter = Arc::new(VaultAdapter::new(Arc::clone(&vault_store), oauth, egress));
    let principal = start_guarded_root_adapter(supervisor, grants, adapter as Arc<dyn Adapter>)?;
    Ok((principal, vault_store))
}

mod history;

fn start_recorder_adapter(
    supervisor: &Arc<Supervisor>,
    recorder: &crate::config::RecorderSection,
    data_dir: &FsPath,
) -> Result<RecorderHandle, DaemonError> {
    let grants = Arc::clone(supervisor.bus().grants());
    let db_path = recorder
        .db_path
        .clone()
        .unwrap_or_else(|| data_dir.join("recorder.db"));
    if let Some(parent) = db_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    let retention = RetentionPolicy {
        max_age_ms: recorder
            .max_age_days
            .map(|days| days.saturating_mul(86_400_000)),
        max_events: recorder.max_events,
        purge_interval_ms: recorder.purge_interval_secs.saturating_mul(1_000).max(1),
        ..RetentionPolicy::default()
    };
    let config = RecorderConfig::new()
        .with_storage(RecorderStorage::SqliteFile(db_path))
        .with_retention(retention)
        .with_query_principal_allowed(PrincipalId::root())
        // Admins read activity history like the owner.
        .with_owners(OwnerCheck::new(move |who| grants.acts_as_owner(who)));
    start_recorder(supervisor, config).map_err(|err| adapter_failed("recorder", err))
}

/// The state database as the routines engine's storage, and the file its handled times are
/// kept in.
struct StoredRoutines {
    state: Arc<StateStore>,
    times_file: std::path::PathBuf,
    // The engine and its blocking writes share the store until persistence is done.
    _writing: tokio::sync::oneshot::Receiver<()>,
}

impl std::fmt::Debug for StoredRoutines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredRoutines")
    }
}

impl wrath_adapter_flow::RoutineStore for StoredRoutines {
    fn save_flow(&self, spec: &FlowSpec) -> Result<(), String> {
        self.state.upsert_flow(spec).map_err(|err| err.to_string())
    }

    fn remove_flow(&self, id: &str) -> Result<(), String> {
        self.state.remove_flow(id).map(|_| ()).map_err(|err| err.to_string())
    }

    fn save_scene(&self, scene: &wrath_adapter_flow::SceneSpec) -> Result<(), String> {
        self.state.upsert_scene(scene).map_err(|err| err.to_string())
    }

    fn remove_scene(&self, id: &str) -> Result<(), String> {
        self.state.remove_scene(id).map(|_| ()).map_err(|err| err.to_string())
    }

    fn load_schedule_marks(&self) -> Option<wrath_adapter_flow::ScheduleMarks> {
        crate::home_time::load_routine_times(&self.times_file)
    }

    fn save_schedule_marks(&self, marks: &wrath_adapter_flow::ScheduleMarks) -> Result<(), String> {
        crate::home_time::save_routine_times(&self.times_file, marks)
    }
}

/// When the routines engine's routines run: the home's zone, whether the hub has finished
/// starting, and where the times they last ran are kept.
struct RoutineTiming {
    zone: wrath_adapter_flow::HomeZone,
    started: watch::Receiver<bool>,
    store: StoredRoutines,
}

async fn start_flow_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &Arc<GrantTable>,
    flows: &crate::config::FlowsSection,
    restore_report: &StartupRestoreReport,
    timing: RoutineTiming,
    recorder: Option<&RecorderHandle>,
) -> Result<PrincipalId, DaemonError> {
    let mut merged: BTreeMap<String, FlowSpec> = BTreeMap::new();
    for flow in &restore_report.flows {
        merged.insert(flow.id.clone(), flow.clone());
    }
    for flow in &flows.definitions {
        merged.insert(flow.id.clone(), flow.clone());
    }

    let mut config = FlowEngineConfig::new()
        .with_initial_flows(merged.into_values().collect())
        .with_initial_scenes(restore_report.scenes.clone())
        .with_max_concurrent_requests(flows.max_concurrent_requests)
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
        // A routine or scene is written to the state database before it is answered as saved.
        .with_store(Arc::new(timing.store))
        // "7 AM" is the home's 7 AM, and no routine acts before the hub has started.
        .with_time_zone(timing.zone)
        .with_start_gate(timing.started)
        // Who manages routines and scenes and who may activate a scene, the same on every hub.
        .with_household(Arc::clone(grants));
    if let Some(handle) = recorder {
        config.history = Some(Arc::new(history::Recorded(Arc::clone(handle.recorder().store()))));
    }
    let adapter =
        Arc::new(FlowEngineAdapter::new(config).map_err(|err| adapter_failed("flow", err))?);
    // It reads every protected device, its own changes to one wait for a person, and what it
    // does because someone asked it does as them: the same on every hub (decision 0008).
    wrath_core::household::grant_routines_engine_access(grants, &adapter.manifest().principal);
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(supervisor, &principal, adapter.wait_ready(), "flow").await?;
    Ok(principal)
}

async fn start_setup_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    setup: &crate::config::SetupSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let mut config = SetupAdapterConfig {
        owned_prefix: WrathPath::new(&setup.owned_prefix)?,
        allowed_cidrs: setup.allowed_cidrs.clone(),
        ..SetupAdapterConfig::default()
    }
    .with_limits(setup.max_active_flows, setup.max_discovered_candidates);
    if let Some(store) = vault_store {
        config = config.with_vault(Arc::clone(store));
    }
    let adapter =
        Arc::new(SetupAdapter::try_new(config).map_err(|err| adapter_failed("setup", err))?);
    // The setup Adapter is the single principal allowed to Receive its own steps;
    // the guarded starter installs the Deny for everyone else and skips it here.
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(supervisor, &principal, adapter.wait_ready(), "setup").await?;
    Ok(())
}

/// What the daemon keeps from a Home Assistant bridge start.
struct HaBridgeStartup {
    read_only: bool,
    blocked_writes: Option<Arc<AtomicU64>>,
    status: Option<watch::Receiver<BridgeStatus>>,
}

fn ha_bridge_config(
    bridge: &crate::config::HaBridgeSection,
) -> Result<HaBridgeConfig, DaemonError> {
    let token = SecretToken::from_token("secret://ha-bridge-token", bridge.token.clone());
    let mut config = HaBridgeConfig::new(bridge.ws_url.clone(), token)
        .with_owned_prefix(WrathPath::new(&bridge.owned_prefix)?);
    if !bridge.allowed_cidrs.is_empty() {
        config = config.with_egress(EgressRule::LocalOnly {
            cidrs: bridge.allowed_cidrs.clone(),
        });
    }
    Ok(config)
}

fn start_ha_bridge_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    bridge: &crate::config::HaBridgeSection,
    safety_profile: SafetyProfile,
) -> Result<HaBridgeStartup, DaemonError> {
    let read_only = bridge.read_only || safety_profile == SafetyProfile::SideBySideReadonly;
    let config = ha_bridge_config(bridge)?;

    if read_only {
        let adapter = Arc::new(
            ReadOnlyHaBridgeAdapter::try_new(config)
                .map_err(|err| adapter_failed("ha-bridge", err))?,
        );
        let blocked_writes = Some(adapter.blocked_outbound_counter());
        let status = Some(adapter.status_watcher());
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
        Ok(HaBridgeStartup {
            read_only,
            blocked_writes,
            status,
        })
    } else {
        let adapter =
            HaBridgeAdapter::try_new(config).map_err(|err| adapter_failed("ha-bridge", err))?;
        start_guarded_root_adapter(supervisor, grants, Arc::new(adapter) as Arc<dyn Adapter>)?;
        Ok(HaBridgeStartup {
            read_only,
            blocked_writes: None,
            status: None,
        })
    }
}

async fn start_hue_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    hue: &crate::config::HueSection,
    data_dir: &FsPath,
    vault: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let mut config = HueAdapterConfig::new(hue.base_url.clone(), hue.application_key.clone())
        .with_owned_prefix(hue.owned_prefix.clone())
        .with_state_dir(data_dir)
        .with_allow_insecure_http(hue.allow_insecure_http);
    if !hue.allowed_cidrs.is_empty() {
        config = config.with_allowed_cidrs(hue.allowed_cidrs.clone());
    }
    // Paired from the app, the bridge certificate lives in the vault; set by hand, in a file.
    if let Some(handle) = hue.pinned_ca_secret.as_deref() {
        let pem = resolve_config_secret(vault, "hue.pinned_ca_secret", "/adapters/hue", handle)?;
        config = config.with_pinned_ca_pem(pem.into_bytes());
    } else if let Some(path) = hue.pinned_ca_pem_path.as_ref() {
        let pem = read_configured_file("hue.pinned_ca_pem_path", path).await?;
        config = config.with_pinned_ca_pem(pem);
    }
    let adapter = HueAdapter::build(config).map_err(|err| adapter_failed("hue", err))?;
    start_guarded_root_adapter(supervisor, grants, adapter.app() as Arc<dyn Adapter>)?;
    Ok(())
}

/// Reads a file named by a configuration field, saying which field and file on failure.
async fn read_configured_file(field: &'static str, path: &FsPath) -> Result<Vec<u8>, DaemonError> {
    tokio::fs::read(path).await.map_err(|err| {
        let why = if err.kind() == std::io::ErrorKind::NotFound {
            "it does not exist".to_string()
        } else {
            crate::access::plain_io(&err)
        };
        DaemonError::Startup(format!(
            "cannot read {} (set in {}): {why}",
            path.display(),
            crate::config::field_label(field)
        ))
    })
}

async fn start_lutron_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    lutron: &crate::config::LutronSection,
    vault: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    // Paired from the app, the certificates live in the vault; set by hand, in files.
    let pem = |field: &'static str, handle: &Option<String>, path_field: &'static str, path: &FsPath| {
        let handle = handle.clone();
        let path = path.to_path_buf();
        async move {
            match handle.as_deref() {
                Some(handle) => resolve_config_secret(vault, field, "/adapters/lutron", handle)
                    .map(String::into_bytes),
                None => read_configured_file(path_field, &path).await,
            }
        }
    };
    let ca = pem("lutron.ca_cert_secret", &lutron.ca_cert_secret, "lutron.ca_cert_path", &lutron.ca_cert_path).await?;
    let cert = pem(
        "lutron.client_cert_secret",
        &lutron.client_cert_secret,
        "lutron.client_cert_path",
        &lutron.client_cert_path,
    )
    .await?;
    let key = pem(
        "lutron.client_key_secret",
        &lutron.client_key_secret,
        "lutron.client_key_path",
        &lutron.client_key_path,
    )
    .await?;
    let tls = leap_tls_config(
        lutron.host.as_str(),
        lutron.server_name.clone(),
        ca,
        cert,
        key,
    );
    let mut config = LutronConfig::default()
        .with_prefix(lutron.owned_prefix.clone())
        .with_friendly_paths(lutron.friendly_paths);
    if !lutron.allowed_cidrs.is_empty() {
        config = config.with_egress_cidrs(lutron.allowed_cidrs.clone());
    }
    let app = build_lutron_tls_adapter(config, tls).map_err(|err| adapter_failed("lutron", err))?;
    start_guarded_root_adapter(supervisor, grants, app as Arc<dyn Adapter>)?;
    Ok(())
}

async fn start_insteon_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    insteon: &crate::config::InsteonSection,
) -> Result<(), DaemonError> {
    let transport = SerialPortTransport::open_plm(&insteon.serial_port).map_err(|err| {
        DaemonError::Startup(format!(
            "cannot open the serial port {} (set in [insteon] serial_port): {}",
            insteon.serial_port,
            crate::integrations::plain_failure(&err.to_string()).to_lowercase()
        ))
    })?;
    let config = InsteonConfig {
        owned_prefix: insteon.owned_prefix.clone(),
        hardware_spec: format!("serial:{}", insteon.serial_port),
        device_paths: insteon.devices.clone(),
        ignore_addresses: insteon.ignore_addresses.clone(),
        hide_unresponsive: insteon.hide_unresponsive,
        poll_initial_status: insteon.poll_initial_status,
        ..InsteonConfig::default()
    };
    let adapter =
        InsteonAdapter::build(transport, config).map_err(|err| adapter_failed("insteon", err))?;
    start_guarded_root_adapter(supervisor, grants, adapter.app() as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_homekit_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    homekit: &crate::config::HomeKitSection,
    vault: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    // Take the port before anything else, so a port another program holds is reported by this
    // start attempt (the integration shows it at once) instead of a moment after it was shown
    // as running, and nothing is created for a bridge that cannot listen.
    let (listener, scope) = bind_hap_listener(homekit.bind_addr)
        .map_err(|err| adapter_failed("homekit", format!("{}: {err}", homekit.bind_addr)))?;

    // The pairing store keeps the setup code. With none configured, a strong random code
    // is generated the first time the store is created (`wrathd homekit` prints it).
    let setup_code = if homekit.setup_code.trim().is_empty() {
        crate::homekit_setup::generate_setup_code()
            .map_err(|err| adapter_failed("homekit", err))?
    } else {
        homekit.setup_code.clone()
    };
    let pairing_store: Arc<dyn PairingStore> = if let Some(vault_store) = vault {
        let owner = PrincipalId::new("/adapters/homekit")?;
        let slot_name = SlotName::parse(BRIDGE_PAIRINGS_SECRET_NAME)
            .map_err(|err| adapter_failed("homekit", err))?;
        let slot = VaultSlot::new(Arc::clone(vault_store), owner, slot_name);
        let (store, outcome) = VaultPairingStore::migrate_from_file_if_present(
            slot,
            &homekit.pairing_store_path,
            None,
            setup_code,
        )
        .map_err(|err| adapter_failed("homekit", err))?;
        match outcome {
            MigrationOutcome::Migrated {
                pairings,
                file_removed,
            } => {
                tracing::info!(
                    pairings,
                    file_removed,
                    "Moved Apple Home pairings into the vault"
                );
            }
            MigrationOutcome::StaleFileRemoved { file_removed } => {
                tracing::info!(
                    file_removed,
                    "Removed old Apple Home pairing file after vault migration"
                );
            }
            MigrationOutcome::Created | MigrationOutcome::AlreadyInVault => {}
        }
        Arc::new(store)
    } else {
        let store =
            FilePairingStore::load_or_create(&homekit.pairing_store_path, None, setup_code)
                .map_err(|err| adapter_failed("homekit", err))?;
        Arc::new(store)
    };

    let advertiser: Arc<dyn Advertiser> = if homekit.advertise_mdns {
        match MdnsSdAdvertiser::for_scope(scope) {
            Ok(mdns) => Arc::new(mdns),
            Err(err) => {
                tracing::warn!(error = %err, "mdns-sd init failed; falling back to UDP mDNS advertiser");
                Arc::new(UdpMdnsAdvertiser::multicast_v4())
            }
        }
    } else {
        Arc::new(InMemoryAdvertiser::new())
    };

    let config = HomeKitBridgeConfig {
        bridge_name: homekit.bridge_name.clone(),
        host_name: homekit.host_name.clone(),
        scope: PathGlob::new(&homekit.scope)?,
        exclude: homekit.exclude.iter()
            .map(|path| PathGlob::new(path.trim()))
            .collect::<Result<_, _>>()?,
        include_groups: homekit.include_groups,
        ..HomeKitBridgeConfig::default()
    };
    let adapter = HomeKitBridgeAdapter::with_listener(listener, config, pairing_store, advertiser)
        .map_err(|err| adapter_failed("homekit", err))?;
    start_guarded_root_adapter(supervisor, grants, Arc::new(adapter) as Arc<dyn Adapter>)?;
    Ok(())
}

type EsphomeNodes = BTreeMap<String, DiscoveredEsphomeNode>;

fn esphome_sighting(found: &DiscoveryFoundPayload) -> bool {
    let service = found.service_type.trim().trim_end_matches('.');
    found.transport == DiscoveryTransport::Mdns
        && (service.eq_ignore_ascii_case("_esphomelib._tcp") || is_esphome_service(service))
}

/// Maximum number of discovered ESPHome mDNS nodes tracked simultaneously.
const MAX_DISCOVERED_ESPHOME_NODES: usize = 256;

/// Parses one `discovery.found@1` mDNS event into a validated local [`DiscoveredEsphomeNode`].
///
/// Rejects non-mDNS sightings, non-`_esphomelib._tcp` services, malformed TXT/instance names,
/// and any advertisement whose addresses are not strictly local.
pub fn parse_esphome_mdns_discovery(found: &DiscoveryFoundPayload) -> Option<DiscoveredEsphomeNode> {
    if !esphome_sighting(found) {
        return None;
    }
    let addresses: Vec<std::net::IpAddr> = found
        .addresses
        .iter()
        .filter_map(|raw| raw.trim().parse::<std::net::IpAddr>().ok())
        .collect();
    let txt_strings: Vec<String> = found
        .properties
        .iter()
        .map(|(key, value)| {
            if value.is_empty() {
                key.clone()
            } else {
                format!("{key}={value}")
            }
        })
        .collect();
    let advert = EsphomeMdnsAdvert {
        service_type: ESPHOME_MDNS_SERVICE.to_string(),
        instance: found.instance_name.clone(),
        port: found.port.unwrap_or(0),
        addresses,
        txt: TxtRecords::from_strings(txt_strings),
    };
    DiscoveredEsphomeNode::from_advert(&advert).ok()
}

fn spawn_mdns_bridge(
    bus: &Arc<EventBus>,
    homekit: broadcast::Sender<MdnsObservation>,
    nodes: watch::Sender<Arc<EsphomeNodes>>,
) -> tokio::task::JoinHandle<()> {
    use wrath_adapter_discovery::schemas::{discovery_found, discovery_lost};
    let events = bus.subscribe(Route::observer(
        PrincipalId::root(), SubscriberClass::Standard, crate::admin::discovery_filter(),
        DeliveryClass::Latest { capacity: 128 },
    ));
    tokio::spawn(async move {
        while let Some(delivery) = events.recv().await {
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            let event = delivery.event;
            let (key, node) = if event.schema == discovery_found() {
                let Ok(found) = serde_json::from_value::<DiscoveryFoundPayload>(event.payload) else {
                    continue;
                };
                if found.transport == DiscoveryTransport::Mdns
                    && found.service_type.to_ascii_lowercase().starts_with("_hap._tcp")
                {
                    let txt = found.properties.into_iter().collect();
                    let _ = homekit.send(MdnsObservation::new(txt, found.addresses, found.port));
                    continue;
                }
                let node = parse_esphome_mdns_discovery(&found);
                if node.is_none() && !esphome_sighting(&found) {
                    continue;
                }
                // An invalid update withdraws a previously valid node.
                (found.fingerprint, node)
            } else if event.schema == discovery_lost() {
                let Ok(lost) = serde_json::from_value::<DiscoveryLostPayload>(event.payload) else {
                    continue;
                };
                (lost.fingerprint, None)
            } else {
                continue;
            };
            nodes.send_if_modified(|snapshot| {
                if snapshot.get(&key) == node.as_ref() {
                    return false;
                }
                let nodes = Arc::make_mut(snapshot);
                if let Some(node) = node {
                    if nodes.len() >= MAX_DISCOVERED_ESPHOME_NODES && !nodes.contains_key(&key) {
                        nodes.pop_first();
                    }
                    nodes.insert(key, node);
                } else {
                    nodes.remove(&key);
                }
                true
            });
        }
    })
}

/// Each controller owns a bounded SDK feed. A slow one skips stale announcements
/// without delaying discovery or other controllers. Unsubscribe even when idle.
async fn forward_homekit_mdns(
    mut observations: broadcast::Receiver<MdnsObservation>,
    feed: mpsc::Sender<MdnsObservation>,
) {
    loop {
        tokio::select! {
            _ = feed.closed() => break,
            result = observations.recv() => match result {
                Ok(observation) => { let _ = feed.try_send(observation); }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }
}

fn start_homekit_controller_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    controller: &crate::config::HomeKitControllerSection,
    event_history: wrath_adapter_sdk::schemas::CameraEventHistory,
    vault: Option<&Arc<VaultStore>>,
    observations: broadcast::Receiver<MdnsObservation>,
) -> Result<(), DaemonError> {
    let target = controller.target.ok_or_else(|| {
        adapter_failed(
            "homekit-controller",
            "homekit_controller.target is required when the Adapter is enabled",
        )
    })?;

    let store: Arc<dyn ControllerPairingStore> = if let Some(vault_store) = vault {
        let owner = PrincipalId::new("/adapters/homekit-controller")?;
        let slot_name = crate::homekit_setup::controller_pairing_slot_name(&controller.owned_prefix);
        let slot = VaultSlot::new(Arc::clone(vault_store), owner, slot_name);
        let (store, outcome) = VaultControllerStore::migrate_from_file_if_present(
            slot,
            &controller.pairing_store_path,
            controller.controller_id.as_bytes(),
        )
        .map_err(|err| adapter_failed("homekit-controller", err))?;
        match outcome {
            MigrationOutcome::Migrated {
                pairings,
                file_removed,
            } => {
                tracing::info!(
                    pairings,
                    file_removed,
                    "Moved HomeKit accessory pairings into the vault"
                );
            }
            MigrationOutcome::StaleFileRemoved { file_removed } => {
                tracing::info!(
                    file_removed,
                    "Removed old HomeKit accessory pairing file after vault migration"
                );
            }
            MigrationOutcome::Created | MigrationOutcome::AlreadyInVault => {}
        }
        Arc::new(store)
    } else {
        if let Some(parent) = controller
            .pairing_store_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            ensure_private_dir(parent)?;
        }
        let store = FileControllerStore::load_or_create(
            &controller.pairing_store_path,
            controller.controller_id.as_bytes(),
        )
        .map_err(|err| adapter_failed("homekit-controller", err))?;
        Arc::new(store)
    };

    let mut config = HomeKitControllerConfig::new(target)
        .with_event_history(event_history)
        .with_accessory_label(controller.accessory_label.clone())
        .with_owned_prefix(controller.owned_prefix.clone());
    if let Some(setup_code) = controller
        .setup_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
    {
        config = config.with_setup_code(setup_code.to_string());
    }

    let (mdns_tx, mdns_rx) = mdns_observation_channel();
    let adapter = HomeKitControllerAdapter::build_with_mdns(config, store, mdns_rx)
        .map_err(|err| adapter_failed("homekit-controller", err))?;
    start_guarded_root_adapter(supervisor, grants, adapter.app() as Arc<dyn Adapter>)?;
    tokio::spawn(forward_homekit_mdns(observations, mdns_tx));
    Ok(())
}

/// Builds the unified HTTP Adapter (inbound HMAC webhooks + clock-driven polling).
///
/// The Adapter is `PrincipalKind::ExternalUntrusted` by construction, so every Event
/// it produces carries tainted provenance and `wrath-core`'s guard applies to any
/// downstream physical action. Nothing here resolves a `secret://` handle: the
/// webhook HMAC secrets arrive already expanded from the environment by
/// [`crate::config::DaemonConfig::from_toml_str_with_env`], and the poll targets only
/// *declare* their handles so the manifest advertises the capability.
fn build_http_adapter(http: &crate::config::HttpSection) -> Result<Arc<dyn Adapter>, DaemonError> {
    let owned_prefix = WrathPath::new(http.owned_prefix.as_str())?;
    let principal = PrincipalId::new(format!("/adapters/{}", http.name.trim()))
        .map_err(|err| adapter_failed("http", err))?;

    let webhooks = http
        .webhooks
        .iter()
        .map(|webhook| {
            let mapping = build_payload_mapping(&webhook.mapping)?;
            let mut endpoint = WebhookEndpointConfig::new(
                webhook.route_id.clone(),
                WrathPath::new(webhook.thing_path.as_str())?,
                mapping,
            )
            .with_signature_header(webhook.signature_header.clone())
            .with_timestamp_header(webhook.timestamp_header.clone())
            .with_replay_window_secs(webhook.replay_window_secs);
            if let Some(secret) = webhook
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|secret| !secret.is_empty())
            {
                endpoint = endpoint.with_hmac_secret(secret.as_bytes().to_vec());
            }
            if let Some(handle) = webhook.secret_handle.as_deref() {
                endpoint = endpoint.with_secret_handle(handle.to_string());
            }
            Ok(endpoint)
        })
        .collect::<Result<Vec<_>, DaemonError>>()?;

    let poll_targets = http
        .poll_targets
        .iter()
        .map(|target| {
            let mapping = build_payload_mapping(&target.mapping)?;
            let mut poll = PollTargetConfig::new(
                target.name.clone(),
                target.url.clone(),
                WrathPath::new(target.thing_path.as_str())?,
                mapping,
            )
            .with_every_n_ticks(target.every_n_ticks)
            .with_max_response_bytes(target.max_response_bytes)
            .with_change_only(target.change_only);
            for (key, value) in &target.headers {
                poll = poll.with_header(key.clone(), value.clone());
            }
            if let Some(handle) = target.secret_handle.as_deref() {
                poll = poll.with_secret_handle(handle.to_string());
            }
            Ok(poll)
        })
        .collect::<Result<Vec<_>, DaemonError>>()?;

    let mut config = UnifiedHttpConfig::new(http.bind_addr, webhooks, poll_targets);
    config.name = http.name.clone();
    config.principal = principal;
    config.owned_prefix = owned_prefix;
    config.clock_path_glob = PathGlob::new(&http.clock_glob)?;
    config.max_webhook_body_bytes = http.max_webhook_body_bytes;
    if !http.allowed_cidrs.is_empty() {
        config.egress = EgressRule::LocalOnly {
            cidrs: http.allowed_cidrs.clone(),
        };
    }

    Ok(Arc::new(HttpAdapter::new(config)))
}

/// Converts a declarative [`crate::config::HttpMappingSection`] into the Adapter's
/// [`PayloadMapping`].
fn build_payload_mapping(
    mapping: &crate::config::HttpMappingSection,
) -> Result<PayloadMapping, DaemonError> {
    let schema =
        SchemaName::parse(mapping.schema.as_str()).map_err(|err| adapter_failed("http", err))?;
    let mut out = PayloadMapping::new(schema);
    for (output, selector) in &mapping.fields {
        if mapping.optional_fields.contains(output) {
            out = out.with_optional_field(output.clone(), selector.clone());
        } else {
            out = out.with_field(output.clone(), selector.clone());
        }
    }
    for (key, value) in &mapping.static_fields {
        out = out.with_static_field(key.clone(), value.clone());
    }
    if let Some(selector) = &mapping.idempotency_field {
        out = out.with_idempotency_field(selector.clone());
    }
    Ok(out)
}

async fn start_http_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    http: &crate::config::HttpSection,
) -> Result<(), DaemonError> {
    let adapter = build_http_adapter(http)?;
    start_guarded_root_adapter(supervisor, grants, adapter)?;
    Ok(())
}

fn start_esphome_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    esphome: &crate::config::EsphomeSection,
) -> Result<(), DaemonError> {
    let cidrs = if esphome.allowed_cidrs.is_empty() {
        EsphomeConfig::default().egress_cidrs
    } else {
        esphome.allowed_cidrs.clone()
    };
    let egress = EgressPolicy::local_only(cidrs);
    let mut connector =
        TcpEsphomeConnector::new(esphome.host.clone(), egress).with_port(esphome.port);
    if let Some(key) = esphome.encryption_key.as_ref() {
        let psk = NoisePsk::parse_base64(key).map_err(|err| adapter_failed("esphome", err))?;
        connector = connector.with_noise_psk(psk);
    }
    if let Some(node_name) = esphome.expected_node_name.as_ref() {
        connector = connector.with_expected_node_name(node_name.clone());
    }

    let mut config = EsphomeConfig::default()
        .with_prefix(esphome.owned_prefix.clone())
        .with_max_entities(esphome.max_entities);
    if !esphome.allowed_cidrs.is_empty() {
        config = config.with_egress_cidrs(esphome.allowed_cidrs.clone());
    }

    let app =
        build_esphome_adapter(config, connector).map_err(|err| adapter_failed("esphome", err))?;
    start_guarded_root_adapter(supervisor, grants, app as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_zwave_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    zwave: &crate::config::ZwaveSection,
) -> Result<(), DaemonError> {
    let mut config = ZwaveConfig::default()
        .with_server_url(zwave.server_url.clone())
        .with_prefix(zwave.owned_prefix.clone());
    if !zwave.allowed_cidrs.is_empty() {
        config = config.with_egress_cidrs(zwave.allowed_cidrs.clone());
    }
    let app = build_zwave_adapter(config).map_err(|err| adapter_failed("zwave", err))?;
    start_guarded_root_adapter(supervisor, grants, app as Arc<dyn Adapter>)?;
    Ok(())
}

async fn start_matter_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    matter: &crate::config::MatterSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    match matter.mode {
        crate::config::MatterMode::Sidecar => {
            let mut config =
                MatterConfig::new(matter.ws_url.clone(), matter.owned_prefix.clone());
            if !matter.allowed_cidrs.is_empty() {
                config = config.with_egress_cidrs(matter.allowed_cidrs.clone());
            }
            let app = build_matter_adapter(config).map_err(|err| adapter_failed("matter", err))?;
            start_guarded_root_adapter(supervisor, grants, app as Arc<dyn Adapter>)?;
            Ok(())
        }
        crate::config::MatterMode::Native => {
            let vault = vault_store.ok_or_else(|| {
                adapter_failed(
                    "matter",
                    "native Matter needs the vault to be turned on; set enabled = true under [vault]",
                )
            })?;
            let paa_trust = match matter.paa_trust_dir.as_deref() {
                Some(dir) => crate::start_check::load_matter_paa_trust_dir(dir)
                    .map_err(|err| adapter_failed("matter", err))?,
                None => wrath_matter::attest::PaaTrustStore::default(),
            };
            let cd_trust = match matter.cd_trust_dir.as_deref() {
                Some(dir) => Some(
                    crate::start_check::load_matter_cd_trust_dir(dir)
                        .map_err(|err| adapter_failed("matter", err))?,
                ),
                None => None,
            };
            let mut config = NativeMatterConfig::new(matter.owned_prefix.clone(), paa_trust);
            config.controller.cd_trust = cd_trust;
            if let Some(bind_addr) = matter.bind_addr {
                config = config.with_bind_addr(bind_addr);
            }
            let adapter = NativeMatterAdapter::new(config, Arc::clone(vault))
                .map_err(|err| adapter_failed("matter", err))?;
            let app = adapter.app();
            let principal = start_guarded_root_adapter(
                supervisor,
                grants,
                Arc::clone(&app) as Arc<dyn Adapter>,
            )?;
            wait_adapter_ready(
                supervisor,
                &principal,
                async { adapter.wait_ready().await.map_err(CoreError::from) },
                "matter",
            )
            .await?;
            Ok(())
        }
    }
}

fn start_notify_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    notify: &crate::config::NotifySection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let egress_rule = if !notify.allowed_cidrs.is_empty() {
        EgressRule::LocalOnly {
            cidrs: notify.allowed_cidrs.clone(),
        }
    } else if !notify.allowed_hosts.is_empty() {
        EgressRule::HostPattern {
            hosts: notify.allowed_hosts.clone(),
        }
    } else {
        EgressRule::None
    };

    // S1-09: an internet-facing sink must never receive the literal
    // `x-wrath-secret-handle` header. Without an egress broker proxy to inject the
    // real credential, refuse the whole Adapter instead of leaking or signing badly.
    if matches!(&egress_rule, EgressRule::HostPattern { .. })
        && notify.channels.iter().any(|channel| {
            notify_secret_handle(&channel.secret_handle).is_some()
                || notify_secret_handle(&channel.user_secret_handle).is_some()
        })
    {
        return Err(adapter_failed(
            "notify",
            "internet-facing notify secret handles require an egress broker proxy; use LocalOnly egress with Vault or a mock sink",
        ));
    }

    let client = if matches!(&egress_rule, EgressRule::None) {
        None
    } else {
        let config = HttpClientConfig::new(EgressPolicy::from_rule(egress_rule.clone()));
        Some(HttpClient::new(config).map_err(|err| adapter_failed("notify", err))?)
    };
    let require_client = || {
        client
            .clone()
            .ok_or_else(|| adapter_failed("notify", "network channel requires an egress rule"))
    };

    let mut config = NotifyAdapterConfig::new(egress_rule.clone())
        .with_owned_prefix(notify.owned_prefix.clone())
        .with_default_channel(notify.default_channel.clone());

    for channel in &notify.channels {
        let sink: Arc<dyn NotifySink> = match channel.kind {
            NotifyChannelKind::Mock => Arc::new(MockSink::new(256)),
            NotifyChannelKind::Ntfy => {
                let client = require_client()?;
                let url = channel.url.as_deref().unwrap_or_default();
                let topic = channel.topic.as_deref().unwrap_or_default();
                let sink = match notify_secret_handle(&channel.secret_handle) {
                    Some(handle) => {
                        let secret = resolve_notify_vault_secret(vault_store, handle)?;
                        NtfySink::with_direct_token(url, topic, secret.as_str(), client)
                    }
                    None => NtfySink::new(url, topic, None, client),
                }
                .map_err(|err| adapter_failed("notify", err))?;
                Arc::new(sink)
            }
            NotifyChannelKind::Pushover => {
                let client = require_client()?;
                let app_handle = notify_secret_handle(&channel.secret_handle).ok_or_else(|| {
                    adapter_failed("notify", "pushover channel requires a secret_handle")
                })?;
                let user_handle =
                    notify_secret_handle(&channel.user_secret_handle).ok_or_else(|| {
                        adapter_failed("notify", "pushover channel requires a user_secret_handle")
                    })?;
                let app_token = resolve_notify_vault_secret(vault_store, app_handle)?;
                let user_key = resolve_notify_vault_secret(vault_store, user_handle)?;
                let sink = PushoverSink::with_api_url(
                    DEFAULT_PUSHOVER_API_URL,
                    app_token.as_str(),
                    user_key.as_str(),
                    channel.device.clone(),
                    client,
                )
                .map_err(|err| adapter_failed("notify", err))?;
                Arc::new(sink)
            }
            NotifyChannelKind::Webhook => {
                let client = require_client()?;
                let url = channel.url.as_deref().unwrap_or_default();
                let handle = notify_secret_handle(&channel.secret_handle).ok_or_else(|| {
                    adapter_failed("notify", "webhook channel requires a secret_handle")
                })?;
                let secret = resolve_notify_vault_secret(vault_store, handle)?;
                let sink = SignedWebhookSink::new(url, secret.as_str(), client)
                    .map_err(|err| adapter_failed("notify", err))?;
                Arc::new(sink)
            }
        };
        config = config
            .with_channel(channel.name.clone(), sink)
            .map_err(|err| adapter_failed("notify", err))?;
    }

    let app = build_notify_adapter(config).map_err(|err| adapter_failed("notify", err))?;
    start_guarded_root_adapter(supervisor, grants, app as Arc<dyn Adapter>)?;
    Ok(())
}

fn notify_secret_handle(handle: &Option<String>) -> Option<&str> {
    handle
        .as_deref()
        .map(str::trim)
        .filter(|handle| !handle.is_empty())
}

/// Parses `secret://<scope>/<name>` into a Vault owner principal and secret name.
///
/// Supported forms:
/// - `secret://adapters/<adapter>/<name>` → owner `/adapters/<adapter>`.
/// - `secret://notify/<name>` (or any other single scope) → owner `/adapters/<scope>`.
/// - `secret://<name>` → owner `/adapters/notify`.
fn parse_notify_secret_handle(rest: &str) -> Option<(String, &str)> {
    if let Some(after) = rest.strip_prefix("adapters/") {
        let (adapter, name) = after.split_once('/')?;
        if adapter.is_empty() || name.is_empty() {
            return None;
        }
        return Some((format!("/adapters/{}", adapter.trim_matches('/')), name));
    }
    if let Some((scope, name)) = rest.split_once('/') {
        if scope.is_empty() || name.is_empty() {
            return None;
        }
        let owner = if scope == "notify" {
            "/adapters/notify".to_string()
        } else {
            format!("/adapters/{}", scope.trim_matches('/'))
        };
        return Some((owner, name));
    }
    if rest.is_empty() {
        None
    } else {
        Some(("/adapters/notify".to_string(), rest))
    }
}

/// Resolves a Notify `secret://` handle from the Vault and fails closed otherwise (S1-09).
///
/// The returned bytes are wrapped in [`Zeroizing`] so the in-process credential is wiped
/// when the sink has copied it into its own zeroizing auth material.
fn resolve_notify_vault_secret(
    vault: Option<&Arc<VaultStore>>,
    handle: &str,
) -> Result<Zeroizing<String>, DaemonError> {
    let vault = vault.ok_or_else(|| {
        adapter_failed(
            "notify",
            "notify secret_handle requires [vault] enabled = true",
        )
    })?;

    let handle = handle.trim();
    let rest = handle.strip_prefix("secret://").ok_or_else(|| {
        adapter_failed(
            "notify",
            format!("notify secret handle '{handle}' is not a secret:// reference"),
        )
    })?;
    let (owner, name) = parse_notify_secret_handle(rest).ok_or_else(|| {
        adapter_failed(
            "notify",
            format!("notify secret handle '{handle}' has an invalid Vault scope"),
        )
    })?;
    let owner = PrincipalId::new(&owner).map_err(|_| {
        adapter_failed(
            "notify",
            format!("notify secret handle '{handle}' has an invalid Vault scope"),
        )
    })?;

    let entry = vault
        .get(&owner, name)
        .map_err(|err| adapter_failed("notify", err))?
        .ok_or_else(|| {
            adapter_failed(
                "notify",
                format!("notify secret handle '{handle}' not found in Vault"),
            )
        })?;
    let secret = String::from_utf8(entry.value.as_bytes().to_vec()).map_err(|_| {
        adapter_failed(
            "notify",
            format!("notify secret handle '{handle}' is not valid UTF-8"),
        )
    })?;
    Ok(Zeroizing::new(secret))
}

fn start_presence_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    presence: &crate::config::PresenceSection,
    vault: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let zones = presence
        .zones
        .iter()
        .map(|zone| ZoneConfig::new(zone.name.clone(), zone.lat, zone.lon, zone.radius_m))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| adapter_failed("presence", err))?;

    let mut config = PresenceAdapterConfig {
        owned_prefix: presence.owned_prefix.clone(),
        people: presence.people.clone(),
        clock_glob: presence.clock_glob.clone(),
        fusion: FusionConfig {
            zones,
            ..FusionConfig::default()
        },
        webhook_bind: presence.webhook_bind,
        ..PresenceAdapterConfig::default()
    };
    for (person, secret) in &presence.webhook_secrets {
        let key = resolve_config_secret(vault, "presence.webhook_secrets", "/adapters/presence", secret)?;
        config = config.with_webhook_person_secret(person.clone(), key.into_bytes());
    }

    let app = PresenceAdapter::build(config).map_err(|err| adapter_failed("presence", err))?;
    start_guarded_root_adapter(supervisor, grants, app as Arc<dyn Adapter>)?;
    Ok(())
}

fn parse_energy_role(role: &str) -> Result<EnergyRole, DaemonError> {
    match role {
        "grid_import" => Ok(EnergyRole::GridImport),
        "grid_export" => Ok(EnergyRole::GridExport),
        "grid_net" => Ok(EnergyRole::GridNet),
        "solar" => Ok(EnergyRole::Solar),
        "battery_charge" => Ok(EnergyRole::BatteryCharge),
        "battery_discharge" => Ok(EnergyRole::BatteryDischarge),
        "battery_net" => Ok(EnergyRole::BatteryNet),
        "ev_charger" => Ok(EnergyRole::EvCharger),
        other => Err(adapter_failed(
            "energy",
            format!("unknown energy binding role '{other}'"),
        )),
    }
}

pub(crate) const ENERGY_STATE_FILE: &str = "energy.json";

fn start_energy_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    energy: &crate::config::EnergySection,
    home: &wrath_adapter_flow::HomeZone,
    data_dir: &FsPath,
) -> Result<(), DaemonError> {
    let tier = TariffTier::new(
        "default",
        energy.default_import_rate,
        energy.default_export_rate,
    )
    .map_err(|err| adapter_failed("energy", err))?;
    let tariff = TariffSchedule::new(
        energy.currency.clone(),
        energy.day_offset_minutes(home, chrono::Utc::now()),
        tier,
        Vec::new(),
    )
    .map_err(|err| adapter_failed("energy", err))?;

    let mut config = EnergyConfig::new(tariff);
    config.zone = energy.utc_offset_minutes.is_none().then_some(*home);
    config.snapshot = Some(data_dir.join(ENERGY_STATE_FILE));
    config.price_source = energy
        .price_source
        .as_deref()
        .map(|path| wrath_core::Path::new(path.trim()))
        .transpose()
        .map_err(|err| adapter_failed("energy", err))?;
    config = config
        .with_owned_prefix(&energy.owned_prefix)
        .map_err(|err| adapter_failed("energy", err))?;
    config = config
        .with_subscribe_glob(&energy.subscribe_glob)
        .map_err(|err| adapter_failed("energy", err))?;
    config = config
        .with_emit_on_update(energy.emit_on_update)
        .with_allow_self_declared_roles(energy.allow_self_declared_roles);
    for binding in &energy.bindings {
        let role = parse_energy_role(&binding.role)?;
        config = config
            .with_binding(&binding.glob, role)
            .map_err(|err| adapter_failed("energy", err))?;
    }

    let adapter = EnergyAdapter::new(config).map_err(|err| adapter_failed("energy", err))?;
    start_guarded_root_adapter(supervisor, grants, adapter.app() as Arc<dyn Adapter>)?;
    Ok(())
}

fn mqtt_egress(mqtt: &crate::config::MqttSection) -> EgressRule {
    if mqtt.allowed_cidrs.is_empty() {
        MqttAdapterConfig::default().egress
    } else {
        EgressRule::LocalOnly {
            cidrs: mqtt.allowed_cidrs.clone(),
        }
    }
}

async fn mqtt_client_config(
    mqtt: &crate::config::MqttSection,
    vault: Option<&Arc<VaultStore>>,
    meter: Option<&SolarConfig>,
) -> Result<RumqttcConfig, DaemonError> {
    let mut transport_config =
        RumqttcConfig::new(mqtt.client_id.clone(), mqtt.host.clone(), mqtt.port);
    if let Some(meter) = meter {
        let addr = tokio::time::timeout(
            meter.request_timeout,
            resolve_local_addr("solar", &mqtt.host, mqtt.port, &meter.egress_cidrs),
        )
        .await
        .map_err(|_| adapter_failed("solar", "MQTT broker lookup timed out"))??;
        let EgressRule::LocalOnly { cidrs } = mqtt_egress(mqtt) else {
            return Err(adapter_failed("solar", "MQTT requires a local broker"));
        };
        if !ip_in_cidrs(addr.ip(), &cidrs) {
            return Err(adapter_failed("solar", "Broker address outside mqtt.allowed_cidrs"));
        }
        transport_config.host = addr.ip().to_string();
        transport_config.client_id = format!("{}-solar-{}", mqtt.client_id, meter.name);
    }
    if let (Some(username), Some(password)) = (&mqtt.username, &mqtt.password) {
        let password = resolve_config_secret(vault, "mqtt.password", "/adapters/mqtt", password)?;
        transport_config = transport_config.with_credentials(username, password);
    }
    if mqtt.tls {
        let ca_pem = if let Some(path) = mqtt.ca_pem_path.as_ref() {
            let bytes = read_configured_file("mqtt.ca_pem_path", path).await?;
            let pem = String::from_utf8(bytes).map_err(|err| {
                adapter_failed(
                    "mqtt",
                    format!("mqtt.ca_pem_path is not valid UTF-8 PEM: {err}"),
                )
            })?;
            wrath_adapter_mqtt::tls_client_config(Some(&pem))
                .map_err(|err| adapter_failed("mqtt", err))?;
            Some(pem)
        } else {
            None
        };
        transport_config = transport_config.with_tls(ca_pem);
    }
    Ok(transport_config)
}

async fn start_mqtt_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    mqtt: &crate::config::MqttSection,
    vault: Option<&Arc<VaultStore>>,
    zigbee_enabled: bool,
) -> Result<(), DaemonError> {
    let transport_config = mqtt_client_config(mqtt, vault, None).await?;
    let transport: Arc<dyn MqttTransport> = Arc::new(RumqttcTransport::connect(transport_config));

    let skip_z2m_bridge_devices = mqtt.skip_z2m_bridge_devices.unwrap_or(zigbee_enabled);
    let config = MqttAdapterConfig {
        owned_prefix: WrathPath::new(&mqtt.owned_prefix)?,
        discovery_prefix: mqtt.discovery_prefix.clone(),
        egress: mqtt_egress(mqtt),
        skip_z2m_bridge_devices,
        ..MqttAdapterConfig::default()
    };
    let adapter = MqttAdapter::new(config, transport);
    start_guarded_root_adapter(supervisor, grants, Arc::new(adapter) as Arc<dyn Adapter>)?;
    Ok(())
}

/// Starts the Aladdin garage-door Adapter against the daemon's real egress broker.
///
/// The broker is the one every network Adapter dials through: with `[vault]` enabled it resolves
/// the opaque `secret://` handles this section names out of the encrypted store, and without it
/// it falls back to an empty in-memory store so a request fails closed with `auth_unavailable`
/// instead of dialling unauthenticated.
async fn start_aladdin_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    aladdin: &crate::config::AladdinSection,
    vault_store: Option<&Arc<VaultStore>>,
    homekit_enabled: bool,
) -> Result<(), DaemonError> {
    let egress = if aladdin.allowed_hosts.is_empty() {
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        }
    } else {
        EgressRule::HostPattern {
            hosts: aladdin.allowed_hosts.clone(),
        }
    };
    let mode = match aladdin.api_mode.trim().to_ascii_lowercase().as_str() {
        "" | "legacy_rest" => AladdinApiMode::LegacyRest,
        "genie_oauth2" => AladdinApiMode::GenieOAuth2,
        "genie_mobile" => AladdinApiMode::GenieMobile,
        other => {
            return Err(adapter_failed(
                "aladdin",
                format!(
                    "unsupported aladdin.api_mode '{other}' (expected legacy_rest, genie_oauth2 or genie_mobile)"
                ),
            ));
        }
    };

    let mut config = AladdinConfig::new(
        aladdin.api_base_url.clone(),
        aladdin.secret_handle.clone(),
        egress,
    )
    .map_err(|err| adapter_failed("aladdin", err))?
    .with_api_mode(mode)
    .with_clock_glob(aladdin.clock_glob.clone())
    .with_owned_prefix(aladdin.owned_prefix.clone())
    .with_confirm_timeout(Duration::from_secs(aladdin.confirm_timeout_secs.max(1)))
    .with_confirm_poll_interval(Duration::from_millis(
        aladdin.confirm_poll_interval_ms.max(1),
    ))
    .with_startup_grace(Duration::from_secs(aladdin.startup_grace_secs));

    if let Some(handle) = aladdin.api_key_secret_handle.as_ref() {
        config = config
            .with_api_key_secret_handle(handle.clone())
            .map_err(|err| adapter_failed("aladdin", err))?;
    }

    if !aladdin.friendly_paths.is_empty() {
        config = config
            .with_friendly_paths(
                aladdin
                    .friendly_paths
                    .iter()
                    .map(|(door_id, path)| (door_id.clone(), path.clone())),
            )
            .map_err(|err| adapter_failed("aladdin", err))?;
    }

    // Ensure every operator-configured door (both initial_doors and friendly_paths keys)
    // is pre-mounted at startup so it can be ThingId-pinned for SafetyClass::Critical cover@1.
    let mut configured_door_ids: Vec<String> = aladdin.initial_doors.clone();
    for door_id in aladdin.friendly_paths.keys() {
        if !configured_door_ids.contains(door_id) {
            configured_door_ids.push(door_id.clone());
        }
    }

    let config = config
        .with_initial_doors(configured_door_ids.clone())
        .map_err(|err| adapter_failed("aladdin", err))?;

    let broker = egress_broker(vault_store);
    let app = Arc::new(
        build_aladdin_adapter_with_broker(config, broker)
            .map_err(|err| adapter_failed("aladdin", err))?,
    );
    let adapter_principal = app.manifest().principal.clone();
    start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    app.wait_ready()
        .await
        .map_err(|err| adapter_failed("aladdin", err))?;

    // Every door the integration mounts gets the same pins: the configured ones now, before
    // start returns, and each door the account reports later as soon as the hub mounts it, so
    // a door nobody named is protected exactly like one they did.
    let doors = AladdinDoorPins::new(
        Arc::clone(supervisor),
        adapter_principal,
        aladdin.owned_prefix.as_str(),
        configured_door_ids
            .iter()
            .filter_map(|door_id| aladdin.friendly_paths.get(door_id))
            .filter(|friendly| friendly.starts_with('/'))
            .cloned()
            .collect(),
        homekit_enabled,
    )?;
    doors.pin_mounted(grants);
    doors.keep_pinning(Arc::downgrade(&app));
    Ok(())
}

/// How often the hub looks for an Aladdin door it has not pinned yet. A door appears only after
/// a poll of the account, at most once a clock tick, so this only bounds how long a new door
/// waits for its pins.
const ALADDIN_DOOR_PIN_INTERVAL: Duration = Duration::from_millis(250);

/// The grants every Genie Aladdin Connect garage door holds, whether it was named in
/// `initial_doors` / `friendly_paths` or found in the account later.
///
/// `cover@1` is `SafetyClass::Critical`, and the core turns a path-glob `Allow` into an `Ask` for
/// a Critical Thing mounted after the grant, so each door is pinned by `ThingId`:
///
/// - the integration may report the door (`Emit`) and take its commands (`Receive`);
/// - the owner reads it and asks it to move (`Receive`, `Request`);
/// - family members keep their role's rule: every request waits for the owner's approval;
/// - Apple Home (`/adapters/homekit`, when it is on) may read the door so the Home app shows it,
///   and its requests hold the same `Ask` its own `protected_request_grants` declare for every
///   protected kind, pinned to the door so no broader grant can outrank it. Apple Home never
///   holds a pinned `Request` `Allow`: the bridge has no household role, and a pinned `Allow`
///   would let anyone with the Home app open the garage with nobody asked.
struct AladdinDoorPins {
    supervisor: Arc<Supervisor>,
    adapter: PrincipalId,
    owned: PathGlob,
    /// Configured doors the operator placed outside the owned prefix.
    elsewhere: Vec<String>,
    homekit_enabled: bool,
    pinned: StdMutex<std::collections::HashSet<ThingId>>,
}

impl AladdinDoorPins {
    fn new(
        supervisor: Arc<Supervisor>,
        adapter: PrincipalId,
        owned_prefix: &str,
        elsewhere: Vec<String>,
        homekit_enabled: bool,
    ) -> Result<Arc<Self>, DaemonError> {
        let owned = PathGlob::new(format!("{}/**", owned_prefix.trim_end_matches('/')))
            .map_err(|err| adapter_failed("aladdin", err))?;
        Ok(Arc::new(Self {
            supervisor,
            adapter,
            owned,
            elsewhere,
            homekit_enabled,
            pinned: StdMutex::new(std::collections::HashSet::new()),
        }))
    }

    /// Every `cover@1` Thing the integration owns right now.
    fn doors(&self) -> Vec<ThingId> {
        let paths = self.supervisor.bus().paths();
        let cover = SchemaName::parse("cover@1").expect("static schema is valid");
        let mut found: Vec<ThingId> = paths
            .match_glob(&self.owned)
            .into_iter()
            .map(|(_, tid)| tid)
            .chain(self.elsewhere.iter().filter_map(|raw| {
                wrath_core::Path::new(raw)
                    .ok()
                    .and_then(|path| paths.resolve(&path))
            }))
            .filter(|tid| {
                paths.get(*tid).is_some_and(|record| {
                    record.owner.as_ref() == Some(&self.adapter)
                        && (record.schemas_emitted.contains(&cover)
                            || record.schemas_accepted.contains(&cover))
                })
            })
            .collect();
        found.sort_unstable_by_key(|tid| tid.to_string());
        found.dedup();
        found
    }

    /// Pins every door mounted now that is not pinned yet.
    fn pin_mounted(&self, grants: &GrantTable) {
        for tid in self.doors() {
            let fresh = self
                .pinned
                .lock()
                .map(|mut pinned| pinned.insert(tid))
                .unwrap_or(false);
            if fresh {
                self.pin(grants, tid);
            }
        }
    }

    fn pin(&self, grants: &GrantTable, tid: ThingId) {
        let root = PrincipalId::root();
        let homekit = PrincipalId::new("/adapters/homekit").expect("static principal is valid");
        let cover = SchemaName::parse("cover@1").expect("static schema is valid");
        let exact = SchemaPattern::Exact(cover.clone());

        // Nothing earlier may have left Apple Home a pinned request Allow on this door.
        for grant in grants.list_for_principal(&homekit) {
            if grant.action == BusAction::Request
                && grant.effect == GrantEffect::Allow
                && grant.target == GrantTarget::Thing(tid)
            {
                let _ = grants.revoke_grant(grant.id, &root);
            }
        }

        let mut pins: Vec<(&PrincipalId, BusAction, SchemaPattern, GrantEffect)> = vec![
            (
                &self.adapter,
                BusAction::Emit,
                exact.clone(),
                GrantEffect::Allow,
            ),
            (
                &self.adapter,
                BusAction::Receive,
                exact.clone(),
                GrantEffect::Allow,
            ),
            (&root, BusAction::Request, exact.clone(), GrantEffect::Allow),
            (&root, BusAction::Receive, exact.clone(), GrantEffect::Allow),
        ];
        if self.homekit_enabled {
            pins.push((&homekit, BusAction::Receive, exact, GrantEffect::Allow));
            pins.push((
                &homekit,
                BusAction::Request,
                SchemaPattern::Family(cover.family().to_string()),
                GrantEffect::Ask,
            ));
        }
        let held = |principal: &PrincipalId| grants.list_for_principal(principal);
        for (principal, action, schema, effect) in pins {
            let present = held(principal).iter().any(|grant| {
                grant.action == action
                    && grant.target == GrantTarget::Thing(tid)
                    && grant.schema == schema
                    && grant.effect == effect
            });
            if !present {
                let _ = grants.add_grant(Grant::new(
                    principal.clone(),
                    action,
                    GrantTarget::Thing(tid),
                    schema,
                    effect,
                    root.clone(),
                ));
            }
        }
    }

    /// Keeps pinning doors the account reports later, for as long as this integration runs.
    fn keep_pinning<A: Send + Sync + 'static>(self: Arc<Self>, adapter: std::sync::Weak<A>) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(ALADDIN_DOOR_PIN_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                if adapter.strong_count() == 0 {
                    return;
                }
                let grants = Arc::clone(self.supervisor.bus().grants());
                self.pin_mounted(&grants);
            }
        });
    }
}

fn start_weather_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    weather: &crate::config::WeatherSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let provider = match weather.provider.trim().to_ascii_lowercase().as_str() {
        "" | "metno" => WeatherProvider::MetNo {
            latitude: weather.latitude,
            longitude: weather.longitude,
        },
        "nws" => WeatherProvider::Nws {
            forecast_path: weather.forecast_path.clone().ok_or_else(|| {
                adapter_failed(
                    "weather",
                    "weather.forecast_path is required for provider = \"nws\"",
                )
            })?,
        },
        other => {
            return Err(adapter_failed(
                "weather",
                format!("unsupported weather.provider '{other}' (expected metno or nws)"),
            ));
        }
    };
    let mut cfg = WeatherConfig::new(provider)
        .map_err(|err| adapter_failed("weather", err))?
        .with_poll_interval(Duration::from_secs(weather.poll_interval_secs.max(60)));
    cfg.owned_prefix = weather.owned_prefix.clone();
    let store = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let broker = Arc::new(EgressBroker::new(store));
    let app = build_weather_adapter(cfg, broker).map_err(|err| adapter_failed("weather", err))?;
    start_guarded_root_adapter(supervisor, grants, Arc::new(app) as Arc<dyn Adapter>)?;
    Ok(())
}

/// Builds the host-owned egress broker every network Adapter dials through.
///
/// Without a Vault the broker falls back to an in-memory store, so any
/// `secret://` handle an Adapter declares resolves to nothing and the request
/// fails closed with `auth_unavailable` instead of dialling unauthenticated.
fn egress_broker(vault_store: Option<&Arc<VaultStore>>) -> Arc<EgressBroker> {
    match vault_store {
        Some(store) => Arc::new(EgressBroker::with_http_oauth(Arc::clone(store))),
        None => Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory()))),
    }
}

/// Turns a validated `allowed_hosts` / `allowed_cidrs` pair into an [`EgressRule`].
///
/// [`crate::config::DaemonConfig::validate`] has already refused a document that
/// sets both or neither, and has checked every CIDR is strictly local.
fn egress_rule_from(allowed_hosts: &[String], allowed_cidrs: &[String]) -> EgressRule {
    if !allowed_cidrs.is_empty() {
        EgressRule::LocalOnly {
            cidrs: allowed_cidrs.to_vec(),
        }
    } else if !allowed_hosts.is_empty() {
        EgressRule::HostPattern {
            hosts: allowed_hosts
                .iter()
                .map(|host| host.trim().to_string())
                .collect(),
        }
    } else {
        EgressRule::None
    }
}

/// The home's configuration tree: `[config] root`, or `<data_dir>/config`.
pub fn configuration_root(config: &DaemonConfig) -> std::path::PathBuf {
    config
        .config
        .as_ref()
        .and_then(|section| section.root.clone())
        .unwrap_or_else(|| config.daemon.data_dir.join("config"))
}

async fn start_config_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::ConfigAdapterSection,
    data_dir: &FsPath,
    shared: Option<Arc<ConfigStore>>,
) -> Result<(), DaemonError> {
    let root = section
        .root
        .clone()
        .unwrap_or_else(|| data_dir.join("config"));
    let config = ConfigAdapterConfig::new(root);
    let adapter = Arc::new(
        match shared {
            Some(store) => ConfigAdapter::with_store(config, store),
            None => ConfigAdapter::new(config),
        }
        .map_err(|err| adapter_failed("config", err))?,
    );
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(supervisor, &principal, adapter.wait_ready(), "config").await?;
    Ok(())
}

/// Resolves the configured archive passphrase for one opaque key id.
///
/// The passphrase arrives from an `${ENV_VAR}` placeholder, is held in a
/// zeroizing buffer and never leaves this process: the backup Adapter only ever
/// sees the key id on the bus.
struct ConfiguredPassphrase {
    key_id: String,
    passphrase: Zeroizing<Vec<u8>>,
}

impl PassphraseSource for ConfiguredPassphrase {
    fn passphrase(&self, key_id: &str) -> AdapterBackupResult<Zeroizing<Vec<u8>>> {
        if key_id != self.key_id {
            return Err(AdapterBackupError::UnknownKeyId(key_id.to_string()));
        }
        Ok(Zeroizing::new(self.passphrase.to_vec()))
    }
}

async fn start_backup_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::BackupSection,
    data_dir: &FsPath,
) -> Result<(), DaemonError> {
    let passphrase = section
        .passphrase
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            adapter_failed(
                "backup",
                "backup.passphrase is required when the backup Adapter is enabled",
            )
        })?;
    let store_root = section
        .archive_dir
        .clone()
        .unwrap_or_else(|| data_dir.join("backups"));
    let source = Arc::new(ConfiguredPassphrase {
        key_id: section.key_id.trim().to_string(),
        passphrase: Zeroizing::new(passphrase.as_bytes().to_vec()),
    });
    let config = BackupConfig::new(
        data_dir.to_path_buf(),
        store_root,
        source,
        vec![section.key_id.trim().to_string()],
    )
    .with_retention(section.retention_keep)
    .with_include_recorder(section.include_recorder)
    .with_restore_roots(section.restore_roots.clone())
    .with_owned_prefix(
        WrathPath::new(section.owned_prefix.trim()).map_err(|err| adapter_failed("backup", err))?,
    );
    let app = build_backup_app(config).map_err(|err| adapter_failed("backup", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "backup",
    )
    .await?;
    Ok(())
}

async fn start_diagnostics_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::DiagnosticsSection,
) -> Result<(), DaemonError> {
    let policy = LivenessPolicy {
        stale_after_ms: section.stale_after_ms,
        offline_after_ms: section.offline_after_ms,
        expected_interval_ms: section.expected_interval_ms,
        max_tracked: section.max_tracked,
    };
    let config = DiagnosticsConfig::new(policy)
        .with_evaluate_interval_ms(section.evaluate_interval_ms)
        .with_system_health_every_ticks(section.system_health_every_ticks)
        .with_max_bundle_bytes(section.max_bundle_bytes)
        .with_offline_expiry_multiple(section.offline_expiry_multiple)
        .with_owned_prefix(
            WrathPath::new(section.owned_prefix.trim())
                .map_err(|err| adapter_failed("diagnostics", err))?,
        );
    let app = build_diagnostics_app(config).map_err(|err| adapter_failed("diagnostics", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "diagnostics",
    )
    .await?;
    Ok(())
}

fn helpers_schema(raw: &str, field: &str) -> Result<SchemaName, DaemonError> {
    SchemaName::parse(raw.trim())
        .map_err(|err| adapter_failed("helpers", format!("{field}: {err}")))
}

/// File in the data folder where switches, numbers, choices, counters and timers that live in
/// the hub keep their values across a restart.
pub const HELPERS_STATE_FILE: &str = "helpers.json";

async fn start_helpers_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::HelpersSection,
    data_dir: &FsPath,
) -> Result<(), DaemonError> {
    let mut config = HelpersConfig::new(section.owned_prefix.trim())
        .with_adapter_name(section.adapter_name.trim())
        .with_max_clock_skew_secs(section.max_clock_skew_secs)
        .with_state_file(data_dir.join(HELPERS_STATE_FILE));

    for helper in &section.input_booleans {
        config = config.with_input_boolean(InputBooleanConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.initial,
        ));
    }
    for helper in &section.input_numbers {
        let mut entry = InputNumberConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.min,
            helper.max,
            helper.step,
            helper.initial,
        );
        if let Some(unit) = helper.unit.as_deref() {
            entry = entry.with_unit(unit);
        }
        config = config.with_input_number(entry);
    }
    for helper in &section.input_selects {
        let mut entry = InputSelectConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.options.clone(),
        );
        if let Some(initial) = helper.initial.as_deref() {
            entry = entry.with_initial(initial);
        }
        config = config.with_input_select(entry);
    }
    for helper in &section.counters {
        config = config.with_counter(
            CounterConfig::new(helper.path.trim(), helper.name.trim())
                .with_initial(helper.initial)
                .with_step(helper.step)
                .with_bounds(helper.min, helper.max),
        );
    }
    for helper in &section.timers {
        config = config.with_timer(TimerConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.duration_secs,
        ));
    }
    for helper in &section.groups {
        let kind = match helper.kind.trim() {
            "light" => GroupKind::Light,
            "switch" => GroupKind::Switch,
            "binary_sensor" => GroupKind::BinarySensor,
            other => {
                return Err(adapter_failed(
                    "helpers",
                    format!("unsupported helpers group kind '{other}'"),
                ));
            }
        };
        let mut members = Vec::with_capacity(helper.members.len());
        for member in &helper.members {
            let state_schema = helpers_schema(&member.state_schema, "group member state_schema")?;
            let mut entry = if member.commandable {
                GroupMember::new(member.path.trim(), state_schema)
            } else {
                GroupMember::read_only(member.path.trim(), state_schema)
            };
            if let Some(level_schema) = member.level_schema.as_deref() {
                entry = entry
                    .with_level_schema(helpers_schema(level_schema, "group member level_schema")?);
            }
            members.push(entry);
        }
        config = config.with_group(GroupConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            kind,
            members,
        ));
    }
    for helper in &section.utility_meters {
        let source = match helper.source.trim() {
            "energy_kwh" => MeterSource::EnergyKwh,
            "power_watts" => MeterSource::PowerWatts,
            "energy" => MeterSource::Energy,
            "power" => MeterSource::Power,
            other => {
                return Err(adapter_failed(
                    "helpers",
                    format!("unsupported utility meter source '{other}'"),
                ));
            }
        };
        let cycle = match helper.cycle.trim() {
            "daily" => MeterCycle::Daily,
            "weekly" => MeterCycle::Weekly,
            "monthly" => MeterCycle::Monthly,
            other => {
                return Err(adapter_failed(
                    "helpers",
                    format!("unsupported utility meter cycle '{other}'"),
                ));
            }
        };
        config = config.with_utility_meter(UtilityMeterConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.source_path.trim(),
            source,
            cycle,
        ));
    }
    for helper in &section.aggregates {
        let mut sources = Vec::with_capacity(helper.sources.len());
        for source in &helper.sources {
            sources.push(AggregateSource::new(
                source.path.trim(),
                helpers_schema(&source.schema, "aggregate source schema")?,
                source.field.trim(),
            ));
        }
        let mut entry = AggregateSensorConfig::new(helper.path.trim(), helper.name.trim(), sources);
        if let Some(unit) = helper.unit.as_deref() {
            entry = entry.with_unit(unit);
        }
        config = config.with_aggregate_sensor(entry);
    }
    for proxy in &section.proxies {
        config = config.with_proxy(proxy.to_proxy_config());
    }

    let app = build_helpers_adapter(config).map_err(|err| adapter_failed("helpers", err))?;
    // A group passes a change on to its members as the one who made it (decision 0008).
    grants.allow_acting_for_callers(app.manifest().principal.clone());
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "helpers",
    )
    .await?;
    Ok(())
}

async fn start_shelly_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::ShellySection,
    vault_store: Option<&Arc<VaultStore>>,
    resolver: Option<Arc<dyn DnsResolver>>,
) -> Result<(), DaemonError> {
    let mut broker = egress_broker(vault_store);
    if let Some(resolver) = resolver {
        broker = Arc::new(EgressBroker::with_components(
            Arc::clone(broker.store()),
            Arc::clone(broker.oauth()),
            resolver,
            broker.config().clone(),
        ));
    }
    for device in &section.devices {
        let family = match device.family.trim() {
            "switch" => ShellyFamily::Switch,
            "light" => ShellyFamily::Light,
            "cover" => ShellyFamily::Cover,
            other => {
                return Err(adapter_failed(
                    "shelly",
                    format!("unsupported shelly family '{other}'"),
                ));
            }
        };
        let mut config = ShellyConfig::new(
            family,
            device.device_base_url.trim(),
            EgressRule::LocalOnly {
                cidrs: device.allowed_cidrs.clone(),
            },
        )
        .map_err(|err| adapter_failed("shelly", err))?
        .with_name(device.name.trim())
        .with_owned_prefix(device.owned_prefix.trim())
        .with_clock_glob(device.clock_glob.trim())
        .with_request_timeout(Duration::from_secs(device.request_timeout_secs.max(1)));
        if !device.initial_channels.is_empty() {
            config = config
                .with_initial_channels(device.initial_channels.iter().copied())
                .map_err(|err| adapter_failed("shelly", err))?;
        }
        if let Some(handle) = device
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_authorization_secret(handle)
                .map_err(|err| adapter_failed("shelly", err))?;
        }
        let interpreter = build_shelly_adapter_with_broker(config, Arc::clone(&broker))
            .map_err(|err| adapter_failed("shelly", err))?;
        let adapter = Arc::new(interpreter);
        let principal = start_guarded_root_adapter(
            supervisor,
            grants,
            Arc::clone(&adapter) as Arc<dyn Adapter>,
        )?;
        wait_adapter_ready(
            supervisor,
            &principal,
            async {
                adapter
                    .wait_ready()
                    .await
                    .map_err(|err| CoreError::Adapter(err.to_string()))
            },
            "shelly",
        )
        .await?;
    }
    Ok(())
}

async fn start_media_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::MediaSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let broker = egress_broker(vault_store);
    let mut transport = HttpJsonMediaTransport::new(section.base_url.trim(), broker)
        .map_err(|err| adapter_failed("media", err))?;
    if let Some(handle) = section
        .secret_handle
        .as_deref()
        .map(str::trim)
        .filter(|handle| !handle.is_empty())
    {
        transport = transport
            .with_auth(HttpMediaAuth::Bearer {
                secret_handle: handle.to_string(),
            })
            .map_err(|err| adapter_failed("media", err))?;
    }
    let period = Duration::from_secs(section.snapshot_period_secs.max(1));
    let mut media_config = MediaConfig::new()
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_snapshot_period(period);
    if !section.initial_players.is_empty() {
        media_config = media_config
            .with_initial_players(section.initial_players.iter().map(|player| player.trim()))
            .map_err(|err| adapter_failed("media", err))?;
    }
    let bindings = media_config
        .into_stream_bindings()
        .map_err(|err| adapter_failed("media", err))?;
    let mut egress = MediaEgress::new(egress_rule_from(
        &section.allowed_hosts,
        &section.allowed_cidrs,
    ));
    if let Some(handle) = section
        .secret_handle
        .as_deref()
        .map(str::trim)
        .filter(|handle| !handle.is_empty())
    {
        egress = egress.with_secret_handle(handle);
    }
    let adapter = Arc::new(
        build_media_http_adapter(transport, bindings, egress, period)
            .map_err(|err| adapter_failed("media", err))?,
    );
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async {
            adapter
                .wait_ready()
                .await
                .map_err(|err| CoreError::Adapter(err.to_string()))
        },
        "media",
    )
    .await?;
    Ok(())
}

/// A [`ZigbeeTransport`] over the MQTT client the daemon already owns.
///
/// The Zigbee adapter is a pure codec that expects a host-owned broker
/// connection; this is that connection. It performs no filtering of its own:
/// every topic filter comes from the codec, and every published topic and
/// payload comes from a command the codec already encoded.
struct MqttZigbeeTransport {
    inner: Arc<dyn MqttTransport>,
}

#[async_trait]
impl ZigbeeTransport for MqttZigbeeTransport {
    async fn subscribe(&self, topic_filter: &str) -> Result<(), ZigbeeTransportError> {
        self.inner
            .subscribe(topic_filter, QoS::AtLeastOnce)
            .await
            .map_err(|err| ZigbeeTransportError::Rejected(err.to_string()))
    }

    async fn next_message(&self) -> Option<Result<ZigbeeMessage, ZigbeeTransportError>> {
        loop {
            match self.inner.next_event().await {
                // The broker is gone for good: the codec's run loop stops.
                None => return None,
                Some(MqttTransportEvent::Message(message)) => {
                    return Some(Ok(ZigbeeMessage {
                        topic: message.topic,
                        payload: message.payload,
                        retained: message.retain,
                    }));
                }
                // A (re)connection is not a message; keep waiting for one.
                Some(MqttTransportEvent::Connected) => continue,
                Some(MqttTransportEvent::Disconnected { reason }) => {
                    return Some(Err(ZigbeeTransportError::Io(reason)));
                }
            }
        }
    }

    async fn publish(
        &self,
        topic: &str,
        payload: &[u8],
        retain: bool,
    ) -> Result<(), ZigbeeTransportError> {
        self.inner
            .publish(MqttMessage {
                topic: topic.to_string(),
                payload: payload.to_vec(),
                qos: QoS::AtLeastOnce,
                retain,
            })
            .await
            .map_err(|err| ZigbeeTransportError::Rejected(err.to_string()))
    }
}

/// Generates fresh random initial Zigbee network parameters and keys for first-time coordinator
/// formation, sealed in a zeroized stack buffer and parsed through [`StoredNetwork::decode_sealed`].
///
/// If the vault already holds a persisted Zigbee network, [`NativeZigbeeAdapter::new`] ignores this
/// value and uses the vault's persisted network instead.
fn generate_initial_zigbee_network() -> Result<StoredNetwork, DaemonError> {
    let mut raw = zeroize::Zeroizing::new([0u8; 48]);
    raw[0..4].copy_from_slice(b"TZN1");

    // 16-bit PAN ID (never 0x0000 or 0xFFFF).
    let mut pan_bytes = [0u8; 2];
    loop {
        getrandom::fill(&mut pan_bytes)
            .map_err(|err| adapter_failed("zigbee", format!("random generator failed: {err}")))?;
        let pan = u16::from_le_bytes(pan_bytes);
        if pan != 0x0000 && pan != 0xFFFF {
            raw[4..6].copy_from_slice(&pan_bytes);
            break;
        }
    }

    // 64-bit Extended PAN ID (never all zeros or all ones).
    let mut epan = [0u8; 8];
    loop {
        getrandom::fill(&mut epan)
            .map_err(|err| adapter_failed("zigbee", format!("random generator failed: {err}")))?;
        if epan != [0u8; 8] && epan != [0xFFu8; 8] {
            raw[6..14].copy_from_slice(&epan);
            break;
        }
    }

    // Standard 2.4 GHz IEEE 802.15.4 channel 15 and 8 dBm TX power.
    raw[14] = 15;
    raw[15] = 8i8.to_le_bytes()[0];

    // 128-bit random Zigbee network key (never all zeros or all ones).
    let mut net_key = zeroize::Zeroizing::new([0u8; 16]);
    loop {
        getrandom::fill(&mut *net_key)
            .map_err(|err| adapter_failed("zigbee", format!("random generator failed: {err}")))?;
        if *net_key != [0u8; 16] && *net_key != [0xFFu8; 16] {
            raw[16..32].copy_from_slice(&*net_key);
            break;
        }
    }

    // Standard Zigbee 3.0 / HA 1.2 trust-center link key ("ZigBeeAlliance09").
    raw[32..48].copy_from_slice(b"ZigBeeAlliance09");

    StoredNetwork::decode_sealed(&*raw).map_err(|err| adapter_failed("zigbee", err))
}

async fn start_zigbee_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::ZigbeeSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    match section.mode {
        crate::config::ZigbeeMode::Z2m => {
            let mut transport_config = RumqttcConfig::new(
                section.client_id.trim().to_string(),
                section.host.trim().to_string(),
                section.port,
            );
            if let (Some(username), Some(password)) =
                (section.username.clone(), section.password.clone())
            {
                transport_config = transport_config.with_credentials(username, password);
            }
            let mqtt: Arc<dyn MqttTransport> = Arc::new(RumqttcTransport::connect(transport_config));
            let transport: Arc<dyn ZigbeeTransport> = Arc::new(MqttZigbeeTransport { inner: mqtt });

            let mut config = ZigbeeConfig::new()
                .map_err(|err| adapter_failed("zigbee", err))?
                .with_name(section.name.trim())
                .with_owned_prefix(section.owned_prefix.trim())
                .with_topic_prefix(section.topic_prefix.trim())
                .with_egress_rule(EgressRule::LocalOnly {
                    cidrs: section.allowed_cidrs.clone(),
                })
                .with_publish_timeout(Duration::from_secs(section.publish_timeout_secs.max(1)));
            if !section.declared_devices.is_empty() {
                let declared = section.declared_devices.iter().map(|device| {
                    DeclaredDevice::new(
                        device.friendly_name.trim(),
                        device.capabilities.iter().filter_map(|capability| {
                            ZigbeeCapability::from_key_segment(capability.trim())
                        }),
                    )
                });
                config = config.with_declared_devices(declared);
            }

            let adapter = Arc::new(
                build_zigbee_adapter(config, transport)
                    .map_err(|err| adapter_failed("zigbee", err))?,
            );
            let principal = start_guarded_root_adapter(
                supervisor,
                grants,
                Arc::clone(&adapter) as Arc<dyn Adapter>,
            )?;
            wait_adapter_ready(
                supervisor,
                &principal,
                async { adapter.wait_ready().await.map_err(CoreError::from) },
                "zigbee",
            )
            .await?;
            Ok(())
        }
        crate::config::ZigbeeMode::Native => {
            let vault = vault_store.ok_or_else(|| {
                adapter_failed(
                    "zigbee",
                    "native Zigbee needs the vault to be turned on; set enabled = true under [vault]",
                )
            })?;
            let stream_addr = section.stream_addr.ok_or_else(|| {
                adapter_failed(
                    "zigbee",
                    "zigbee.stream_addr must be set when zigbee.mode is native",
                )
            })?;
            if stream_addr.port() == 0 || !crate::config::is_strictly_local_ip(stream_addr.ip()) {
                return Err(adapter_failed(
                    "zigbee",
                    format!("zigbee.stream_addr '{stream_addr}' is not a home network address"),
                ));
            }
            let stream = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect(stream_addr),
            )
            .await
            .map_err(|_| {
                adapter_failed(
                    "zigbee",
                    format!("timed out connecting to Zigbee EZSP bridge at {stream_addr}"),
                )
            })?
            .map_err(|err| {
                adapter_failed(
                    "zigbee",
                    format!("could not connect to Zigbee EZSP bridge at {stream_addr}: {err}"),
                )
            })?;
            let _ = stream.set_nodelay(true);

            let initial_network = generate_initial_zigbee_network()?;
            let config = NativeZigbeeConfig::new()
                .with_name(section.name.trim())
                .with_owned_prefix(section.owned_prefix.trim())
                .with_initial_network(initial_network);
            let adapter = NativeZigbeeAdapter::new(config, Arc::clone(vault), stream)
                .map_err(|err| adapter_failed("zigbee", err))?;
            let app = adapter.app();
            let principal = start_guarded_root_adapter(
                supervisor,
                grants,
                Arc::clone(&app) as Arc<dyn Adapter>,
            )?;
            wait_adapter_ready(
                supervisor,
                &principal,
                async { adapter.wait_ready().await.map_err(CoreError::from) },
                "zigbee",
            )
            .await?;
            Ok(())
        }
    }
}

async fn start_sonos_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::SonosSection,
) -> Result<(), DaemonError> {
    let callback_bind: SocketAddr = section.callback_bind.trim().parse().map_err(|err| {
        adapter_failed("sonos", format!("sonos.callback_bind is unusable: {err}"))
    })?;
    let speakers = section.speakers.iter().map(|speaker| {
        SpeakerEndpoint::new(speaker.id.trim(), speaker.host.trim()).with_port(speaker.port)
    });
    let mut config = SonosConfig::new(speakers)
        .map_err(|err| adapter_failed("sonos", err))?
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_callback(callback_bind, section.callback_host.trim())
        .with_events(section.subscribe_events)
        .with_poll_interval(Duration::from_secs(section.poll_interval_secs.max(1)))
        .with_request_timeout(Duration::from_secs(section.request_timeout_secs.max(1)))
        .with_egress_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        );
    for host in &section.allowed_uri_hosts {
        config = config.with_allowed_uri_host(host.trim());
    }

    let adapter =
        Arc::new(build_sonos_adapter(config).map_err(|err| adapter_failed("sonos", err))?);
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { adapter.wait_ready().await.map_err(CoreError::from) },
        "sonos",
    )
    .await?;
    Ok(())
}

async fn start_tplink_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::TplinkSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    // A KLAP credential is resolved from the Vault, so the shared store is handed
    // to every device. Without a configured Vault this is an empty in-memory
    // store and a KLAP device fails closed with `credentials_unavailable`.
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for device in &section.devices {
        let transport = match device.transport.trim() {
            "kasa" => TplinkTransport::Kasa,
            "klap" => TplinkTransport::Klap,
            other => {
                return Err(adapter_failed(
                    "tplink",
                    format!("unsupported tplink transport '{other}'"),
                ));
            }
        };
        let mut config = TplinkConfig::new(transport, device.host.trim())
            .map_err(|err| adapter_failed("tplink", err))?
            .with_name(device.name.trim())
            .with_owned_prefix(device.owned_prefix.trim())
            .with_egress_cidrs(
                device
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string()),
            )
            .with_poll_interval(Duration::from_secs(device.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(device.request_timeout_secs.max(1)));
        // Port `0` in configuration means "the transport's default port", which
        // `TplinkConfig::new` has already applied.
        if device.port != 0 {
            config = config.with_port(device.port);
        }
        if device.kasa_udp {
            config = config.with_kasa_udp();
        }
        if device.transition_ms > 0 {
            config = config.with_transition_ms(device.transition_ms);
        }
        if let Some(family) = device.family.as_deref() {
            config = config.with_family(match family.trim() {
                "plug" => TplinkFamily::Plug,
                "outlet" => TplinkFamily::Outlet,
                "dimmer" => TplinkFamily::Dimmer,
                "bulb" => TplinkFamily::Bulb,
                other => {
                    return Err(adapter_failed(
                        "tplink",
                        format!("unsupported tplink family '{other}'"),
                    ));
                }
            });
        }
        if let Some(kind) = device.kind.as_deref() {
            config = config.with_entered(match kind.trim() {
                "plug" => TplinkFamily::Plug,
                "dimmer" => TplinkFamily::Dimmer,
                "bulb" => TplinkFamily::Bulb,
                "strip" => TplinkFamily::Outlet,
                other => {
                    return Err(adapter_failed(
                        "tplink",
                        format!("unsupported tplink kind '{other}'"),
                    ));
                }
            });
        }
        if let Some(unit) = device.power_unit.as_deref() {
            config = config.with_power_unit(match unit.trim() {
                "milliwatts" => PowerUnit::Milliwatts,
                "watts" => PowerUnit::Watts,
                other => {
                    return Err(adapter_failed(
                        "tplink",
                        format!("unsupported tplink power_unit '{other}'"),
                    ));
                }
            });
        }
        if let Some(handle) = device
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_secret_handle(handle)
                .map_err(|err| adapter_failed("tplink", err))?;
        }

        let app = build_tplink_adapter_with_vault(config, Arc::clone(&vault))
            .map_err(|err| adapter_failed("tplink", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "tplink",
        )
        .await?;
    }
    Ok(())
}

async fn start_wled_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::WledSection,
) -> Result<(), DaemonError> {
    let mut started = Vec::new();
    for device in &section.devices {
        let mut config = WledConfig::new(device.device_base_url.trim())
            .map_err(|err| adapter_failed("wled", err))?
            .with_name(device.name.trim())
            .with_owned_prefix(device.owned_prefix.trim())
            .with_egress_cidrs(
                device
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string()),
            )
            .with_websocket(device.websocket)
            .with_poll_interval(Duration::from_secs(device.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(device.request_timeout_secs.max(1)))
            .with_connect_timeout(Duration::from_secs(device.connect_timeout_secs.max(1)));
        if !device.initial_segments.is_empty() {
            config = config
                .with_initial_segments(device.initial_segments.iter().copied())
                .map_err(|err| adapter_failed("wled", err))?;
        }

        let app = Arc::new(build_wled_adapter(config).map_err(|err| adapter_failed("wled", err))?);
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "wled",
        )
        .await?;
    }
    Ok(())
}

async fn start_lifx_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::LifxSection,
) -> Result<(), DaemonError> {
    let config = LifxAdapterConfig::new()
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_bind_addr(section.bind_addr.trim())
        .with_broadcast_addr(section.broadcast_addr.trim())
        .with_static_targets(
            section
                .static_targets
                .iter()
                .map(|target| target.trim().to_string()),
        )
        .with_entered_lights(
            section
                .lights
                .iter()
                .map(|light| (light.id.trim().to_string(), light.target.trim().to_string())),
        )
        .with_transition_ms(section.transition_ms)
        .with_intervals(
            Duration::from_secs(section.discovery_interval_secs.max(1)),
            Duration::from_secs(section.poll_interval_secs.max(1)),
        )
        .with_request_budget(
            Duration::from_millis(section.request_timeout_ms.max(1)),
            section.max_retries,
        )
        .with_discovery_wait(Duration::from_secs(section.discovery_wait_secs.max(1)))
        .with_allowed_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        );

    let adapter = LifxAdapter::build(config).map_err(|err| adapter_failed("lifx", err))?;
    let app = adapter.app();
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "lifx",
    )
    .await?;
    Ok(())
}

async fn start_appletv_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::AppleTvSection,
) -> Result<(), DaemonError> {
    let mut devices: Vec<AppleTvEndpoint> = Vec::with_capacity(section.devices.len());
    for device in &section.devices {
        let mut endpoint = AppleTvEndpoint::new(device.id.trim(), device.host.trim())
            .with_airplay_port(device.airplay_port)
            .with_companion_port(device.companion_port);
        // The handle is a name, never the credential: the manifest declares it as an opaque
        // secret and the host injects the bytes. A device that names none is never actuated.
        if let Some(handle) = device
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            let parsed = PairingHandle::parse(handle)
                .map_err(|err| adapter_failed("appletv", format!("{err}")))?;
            endpoint = endpoint.with_credential(parsed);
        }
        devices.push(endpoint);
    }

    let config = AppleTvConfig::new(devices)
        .map_err(|err| adapter_failed("appletv", err))?
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_poll_interval(Duration::from_secs(section.poll_interval_secs.max(1)))
        .with_request_timeout(Duration::from_secs(section.request_timeout_secs.max(1)))
        .with_companion_read_window(Duration::from_millis(
            section.companion_read_window_ms.max(1),
        ))
        .with_session_id(section.session_id.trim())
        .with_egress_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        );

    let adapter =
        Arc::new(build_appletv_adapter(config).map_err(|err| adapter_failed("appletv", err))?);
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { adapter.wait_ready().await.map_err(CoreError::from) },
        "appletv",
    )
    .await?;
    Ok(())
}

async fn start_cast_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::CastSection,
) -> Result<(), DaemonError> {
    let mut receivers: Vec<CastDeviceEndpoint> = Vec::with_capacity(section.receivers.len());
    for receiver in &section.receivers {
        // A plaintext connection is only ever accepted for a loopback host, which the pure
        // endpoint validator enforces again at build time.
        let mut endpoint = if receiver.plaintext {
            CastDeviceEndpoint::plain(receiver.id.trim(), receiver.host.trim())
        } else {
            CastDeviceEndpoint::tls(receiver.id.trim(), receiver.host.trim())
        };
        endpoint = endpoint.with_port(receiver.port);
        if let Some(server_name) = receiver
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            endpoint = endpoint.with_server_name(server_name);
        }
        if let Some(pem) = receiver
            .pinned_cert_pem
            .as_deref()
            .filter(|pem| !pem.trim().is_empty())
        {
            endpoint = endpoint.with_pinned_cert_pem(pem.as_bytes().to_vec());
        }
        receivers.push(endpoint);
    }

    let mut config = CastConfig::new(receivers)
        .map_err(|err| adapter_failed("cast", err))?
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_sender_id(section.sender_id.trim())
        .with_heartbeat_interval(Duration::from_millis(section.heartbeat_interval_ms.max(1)))
        .with_connect_timeout(Duration::from_secs(section.connect_timeout_secs.max(1)))
        .with_backoff(
            Duration::from_millis(section.initial_backoff_ms.max(1)),
            Duration::from_secs(section.max_backoff_secs.max(1)),
        )
        .with_egress_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        );
    for host in &section.allowed_uri_hosts {
        config = config.with_allowed_uri_host(host.trim());
    }

    let adapter = Arc::new(build_cast_adapter(config).map_err(|err| adapter_failed("cast", err))?);
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { adapter.wait_ready().await.map_err(CoreError::from) },
        "cast",
    )
    .await?;
    Ok(())
}

/// A [`UnifiSecretResolver`] over the Vault the daemon already owns.
///
/// The handle is the only thing this ever sees; the sealed value is read per request and never
/// logged, emitted or handed to the pure core.
struct VaultUnifiSecretResolver {
    vault: Arc<VaultStore>,
    principal: PrincipalId,
}

impl UnifiSecretResolver for VaultUnifiSecretResolver {
    fn resolve(&self, handle: &str) -> Result<String, UnifiError> {
        let name = handle
            .trim()
            .strip_prefix("secret://")
            .unwrap_or_else(|| handle.trim());
        let entry = self
            .vault
            .get(&self.principal, name)
            .map_err(|_| UnifiError::Credential)?
            .ok_or(UnifiError::Credential)?;
        entry
            .value
            .as_str()
            .map(str::to_string)
            .map_err(|_| UnifiError::Credential)
    }
}

async fn start_unifi_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::UnifiSection,
    presence: Option<&crate::config::PresenceSection>,
    vault_store: Option<&Arc<VaultStore>>,
    event_history: wrath_adapter_sdk::schemas::CameraEventHistory,
) -> Result<(), DaemonError> {
    let vault = vault_store.ok_or_else(|| {
        adapter_failed(
            "unifi",
            "unifi.secret_handle requires [vault] enabled = true",
        )
    })?;
    let handle = section
        .secret_handle
        .as_deref()
        .map(str::trim)
        .filter(|handle| !handle.is_empty())
        .ok_or_else(|| {
            adapter_failed(
                "unifi",
                "unifi.secret_handle is required when the Adapter is enabled",
            )
        })?;
    let kind = match section.auth_kind.trim() {
        "api_key" => UnifiAuthKind::ApiKey,
        "session_cookie" => UnifiAuthKind::SessionCookie,
        "bearer" => UnifiAuthKind::Bearer,
        other => {
            return Err(adapter_failed(
                "unifi",
                format!("unsupported unifi auth_kind '{other}'"),
            ));
        }
    };
    let principal = PrincipalId::new(format!("/adapters/{}", section.name.trim()))
        .map_err(|err| adapter_failed("unifi", err))?;
    let credential = UnifiCredential::opaque_handle(
        handle,
        kind,
        Arc::new(VaultUnifiSecretResolver {
            vault: Arc::clone(vault),
            principal,
        }),
    );

    let mut config = UnifiAdapterConfig::new()
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_console(section.console_host.trim(), section.console_port)
        .with_site(section.site.trim())
        .with_legacy_network_api(section.legacy_network_api)
        .with_network(section.network)
        .with_protect(section.protect)
        .with_hysteresis(
            Duration::from_millis(section.join_confirm_ms),
            Duration::from_millis(section.leave_after_ms),
        )
        .with_intervals(
            Duration::from_secs(section.poll_interval_secs.max(1)),
            Duration::from_secs(section.startup_wait_secs.max(1)),
        )
        .with_budgets(
            Duration::from_secs(section.connect_timeout_secs.max(1)),
            Duration::from_secs(section.request_timeout_secs.max(1)),
            section.max_response_bytes.max(1),
        )
        .with_allowed_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        )
        .with_cleartext_loopback(section.allow_cleartext_loopback)
        .with_event_history(event_history)
        .with_subscribe_items(
            section
                .subscribe_items
                .iter()
                .map(|item| item.trim().to_string()),
        );
    config.integration_api = section.integration_api;
    for client in &section.tracked_clients {
        config = config.with_tracked_client(client.mac.trim(), client.person.trim());
    }
    if let Some(presence) = presence.filter(|s| s.enabled) {
        for (person, mac) in &presence.wifi_macs {
            config = config.with_tracked_client(mac.trim(), person);
        }
    }
    if let Some(pem) = section
        .pinned_ca_pem
        .as_deref()
        .filter(|pem| !pem.trim().is_empty())
    {
        config = config.with_pinned_ca_pem(pem.as_bytes().to_vec());
    }
    if let Some(name) = section
        .tls_server_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        config = config.with_tls_server_name(name);
    }

    let adapter =
        UnifiAdapter::build(config, credential).map_err(|err| adapter_failed("unifi", err))?;
    let app = adapter.app();
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "unifi",
    )
    .await?;
    Ok(())
}

/// A [`BleAdvertisementSource`] that never yields.
///
/// The daemon owns no radio: a host that runs a local HCI scanner or an ESPHome Bluetooth Proxy
/// bridge publishes `ble.advertisement@1` on the bus, and the Adapter reads it from there. This
/// source exists so the Adapter's own source feed is well-formed rather than immediately closed.
struct NoRadioBleSource;

#[async_trait]
impl BleAdvertisementSource for NoRadioBleSource {
    async fn next(&self) -> Option<RawAdvertisement> {
        std::future::pending().await
    }
}

async fn start_ble_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::BleSection,
) -> Result<(), DaemonError> {
    let mut config = BleAdapterConfig::new()
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_dedup_retransmissions(section.dedup_retransmissions)
        .with_hardware_capabilities(
            section
                .hardware_capabilities
                .iter()
                .map(|spec| spec.trim().to_string()),
        );
    config = match section
        .bus_source_glob
        .as_deref()
        .map(str::trim)
        .filter(|glob| !glob.is_empty())
    {
        Some(glob) => config.with_bus_source(glob),
        None => config.without_bus_source(),
    };

    let adapter = BleAdapter::build(config, Arc::new(NoRadioBleSource))
        .map_err(|err| adapter_failed("ble", err))?;
    let app = adapter.app();
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "ble",
    )
    .await?;
    Ok(())
}

async fn start_tv_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::TvSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    // A television that names a pairing credential needs a Vault to resolve it; without one the
    // pure validator refuses the configuration rather than building an adapter that can never
    // authenticate.
    fn handle_of(value: Option<&str>) -> Option<&str> {
        value.map(str::trim).filter(|handle| !handle.is_empty())
    }
    let needs_vault = section
        .televisions
        .iter()
        .any(|television| {
            handle_of(television.secret_handle.as_deref()).is_some()
                || handle_of(television.tls_secret_handle.as_deref()).is_some()
        });
    if needs_vault && vault_store.is_none() {
        return Err(adapter_failed(
            "tv",
            "tv.televisions[].secret_handle requires [vault] enabled = true",
        ));
    }

    let mut televisions: Vec<TvEndpoint> = Vec::with_capacity(section.televisions.len());
    for television in &section.televisions {
        let dialect = TvDialect::from_word(television.dialect.trim()).ok_or_else(|| {
            adapter_failed(
                "tv",
                format!("unsupported tv dialect '{}'", television.dialect.trim()),
            )
        })?;
        let mut endpoint = TvEndpoint::new(television.id.trim(), dialect, television.host.trim())
            .map_err(|err| adapter_failed("tv", err))?;
        // Port `0` in configuration means "the dialect's default port", which `TvEndpoint::new`
        // has already applied.
        if television.port != 0 {
            endpoint = endpoint.with_port(television.port);
        }
        endpoint = endpoint.with_secure(television.secure);
        if let Some(mac) = television
            .mac
            .as_deref()
            .map(str::trim)
            .filter(|mac| !mac.is_empty())
        {
            endpoint = endpoint
                .with_mac(mac)
                .map_err(|err| adapter_failed("tv", err))?;
        }
        if let Some(name) = television
            .friendly_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            endpoint = endpoint.with_friendly_name(name);
        }
        if let Some(handle) = handle_of(television.secret_handle.as_deref()) {
            endpoint = endpoint.with_secret_handle(handle);
        }
        if let Some(handle) = handle_of(television.tls_secret_handle.as_deref()) {
            endpoint = endpoint.with_tls_secret_handle(handle);
        }
        televisions.push(endpoint);
    }

    // A television with a saved key is configured together with the vault that keeps it.
    let config = match vault_store {
        Some(vault) => TvConfig::with_vault_for(televisions, Arc::clone(vault)),
        None => TvConfig::new(televisions),
    };
    let config = config
        .map_err(|err| adapter_failed("tv", err))?
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_poll_interval(Duration::from_secs(section.poll_interval_secs.max(1)))
        .with_request_timeout(Duration::from_secs(section.request_timeout_secs.max(1)))
        .with_egress_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        )
        .with_broadcast(section.broadcast_host.trim(), section.broadcast_port)
        .map_err(|err| adapter_failed("tv", err))?;

    let adapter = Arc::new(build_tv_adapter(config).map_err(|err| adapter_failed("tv", err))?);
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { adapter.wait_ready().await.map_err(CoreError::from) },
        "tv",
    )
    .await?;
    Ok(())
}

async fn start_calendar_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::CalendarSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let broker = egress_broker(vault_store);
    let mut config = CalendarConfig::new(
        section.api_base_url.trim(),
        egress_rule_from(&section.allowed_hosts, &section.allowed_cidrs),
    )
    .map_err(|err| adapter_failed("calendar", err))?
    .with_feed_path(section.feed_path.trim())
    .map_err(|err| adapter_failed("calendar", err))?
    .with_name(section.name.trim())
    .with_owned_prefix(section.owned_prefix.trim())
    .with_clock_glob(section.clock_glob.trim())
    .with_request_timeout(Duration::from_secs(section.request_timeout_secs.max(1)));
    if let Some(handle) = section
        .secret_handle
        .as_deref()
        .map(str::trim)
        .filter(|handle| !handle.is_empty())
    {
        config = config
            .with_secret_handle(handle)
            .map_err(|err| adapter_failed("calendar", err))?;
    }
    let adapter = Arc::new(
        build_calendar_adapter(config, broker).map_err(|err| adapter_failed("calendar", err))?,
    );
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async {
            adapter
                .wait_ready()
                .await
                .map_err(|err| CoreError::Adapter(err.to_string()))
        },
        "calendar",
    )
    .await?;
    Ok(())
}

fn parse_url(raw: &str, adapter: &'static str, field: &str) -> Result<Url, DaemonError> {
    Url::parse(raw.trim())
        .map_err(|err| adapter_failed(adapter, format!("{field} is not a valid URL: {err}")))
}

/// Starts one camera Adapter per declared camera.
///
/// Each camera runs as its own Adapter (`/adapters/<name>`, or `wrath-adapter-camera` for
/// the one camera without a name), with its own grants and its own credential: a camera's
/// password is resolved from its own handle and handed only to its own backend, which dials
/// only its own address.
///
/// Readiness is deliberately not awaited, and a camera that does not answer never fails its
/// Adapter: it reads as down with the reason and keeps trying on its own, so one camera that
/// is off or refuses its password never stops the others. Cameras are not critical
/// Adapters, so a failure never takes the node down.
fn start_camera_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::CameraSection,
    vault: Option<&Arc<VaultStore>>,
    event_history: wrath_adapter_sdk::schemas::CameraEventHistory,
) -> Result<(), DaemonError> {
    for camera in &section.cameras {
        let proxy_base = parse_url(&camera.proxy_base, "camera", "camera.proxy_base")?;
        let mut config =
            CameraAdapterConfig::new(camera.path.trim(), camera.source_id.trim(), proxy_base)
                .map_err(|err| adapter_failed("camera", err))?
                .with_adapter_name(camera.adapter_name())
                .map_err(|err| adapter_failed("camera", err))?
                .with_poll_interval(Duration::from_millis(camera.poll_interval_ms))
                .map_err(|err| adapter_failed("camera", err))?
                .with_startup_timeout(Duration::from_secs(camera.startup_timeout_secs))
                .map_err(|err| adapter_failed("camera", err))?
                .with_offer_ttl(camera.offer_ttl_secs)
                .map_err(|err| adapter_failed("camera", err))?
                .with_max_offers(camera.max_offers)
                .map_err(|err| adapter_failed("camera", err))?
                .with_max_offers_per_principal(camera.max_offers_per_principal)
                .map_err(|err| adapter_failed("camera", err))?
                .with_egress_cidrs(camera.allowed_cidrs.clone())
                .map_err(|err| adapter_failed("camera", err))?
                .with_event_history(event_history);
        if let Some(handle) = camera
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_camera_secret_handle(handle)
                .map_err(|err| adapter_failed("camera", err))?;
        }

        let backend: Arc<dyn CameraBackend> = match camera_onvif_config(camera, vault)? {
            Ok(onvif) => Arc::new(
                OnvifBackend::from_adapter_config(&config, onvif)
                    .map_err(|err| adapter_failed("camera", err))?,
            ),
            // A sign-in that cannot be read fails this camera alone: it starts, reads as not
            // working with the reason, and dials nothing, while the other cameras carry on.
            Err(reason) => Arc::new(UnavailableCameraBackend::new("onvif", reason)),
        };
        let app = CameraAdapter::new(config, backend)
            .map_err(|err| adapter_failed("camera", err))?
            .build()
            .map_err(|err| adapter_failed("camera", err))?;
        start_guarded_root_adapter(supervisor, grants, Arc::new(app) as Arc<dyn Adapter>)?;
    }
    Ok(())
}

/// How the hub talks to one camera: its own address and, when it has one, its own sign-in.
///
/// Added from the app, the password is a vault handle naming the camera's own place in the
/// vault (`secret://adapters/camera-<name>/...`); written by hand it is `${VAR}`, or a flat
/// `secret://<name>` sealed under the camera's own Adapter.
///
/// The inner `Err` is a camera whose saved password cannot be read, with the reason in plain
/// words: that camera fails on its own instead of stopping every camera.
fn camera_onvif_config(
    camera: &crate::config::CameraDevice,
    vault: Option<&Arc<VaultStore>>,
) -> Result<Result<OnvifConfig, String>, DaemonError> {
    let device_url = parse_url(
        &camera.device_service_url,
        "camera",
        "camera.device_service_url",
    )?;
    let mut onvif = OnvifConfig::new(device_url).map_err(|err| adapter_failed("camera", err))?;
    if let (Some(username), Some(password)) = (
        camera.username.as_deref(),
        camera
            .password
            .as_deref()
            .filter(|value| !value.trim().is_empty()),
    ) {
        let owner = format!("/adapters/{}", camera.adapter_name());
        let password = match resolve_config_secret(vault, "camera.password", &owner, password) {
            Ok(password) => password,
            Err(err) => {
                tracing::warn!(
                    camera = %camera.adapter_name(),
                    error = %err,
                    "a camera's saved password could not be read; only that camera is affected"
                );
                return Ok(Err(
                    "the hub could not read this camera's saved password; enter it again in the \
                     camera's settings"
                        .to_string(),
                ));
            }
        };
        onvif = onvif
            .with_credentials(username, &password)
            .map_err(|err| adapter_failed("camera", err))?;
    }
    if let Some(token) = camera.profile_token.as_deref() {
        onvif = onvif
            .with_profile_token(token)
            .map_err(|err| adapter_failed("camera", err))?;
    }
    if let Some(bridge) = camera.stream_bridge_url.as_deref() {
        onvif = onvif
            .with_stream_bridge(parse_url(bridge, "camera", "camera.stream_bridge_url")?)
            .map_err(|err| adapter_failed("camera", err))?;
    }
    Ok(Ok(onvif.with_rtsp_probe(camera.rtsp_probe)))
}

async fn start_voice_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::VoiceSection,
) -> Result<(), DaemonError> {
    let satellite = section.satellites.first().ok_or_else(|| {
        adapter_failed(
            "voice",
            "voice.satellites must declare exactly one satellite",
        )
    })?;
    let stt_section = section
        .stt
        .as_ref()
        .ok_or_else(|| adapter_failed("voice", "voice.stt must be configured"))?;
    let intent_section = section
        .intent
        .as_ref()
        .ok_or_else(|| adapter_failed("voice", "voice.intent must be configured"))?;
    let tts_section = section
        .tts
        .as_ref()
        .ok_or_else(|| adapter_failed("voice", "voice.tts must be configured"))?;

    // Stage 1: the satellite. No microphone capture source ships in the daemon
    // yet, so the pipeline starts with the crate's scripted source, which never
    // produces a wake until a real `WakeSource` implementation is supplied.
    let source: Arc<dyn WakeSource> = Arc::new(ScriptedWakeSource::new());
    let satellite_config = VoiceSatelliteConfig::new(
        satellite.path.trim(),
        satellite.room.trim(),
        satellite.wake_word.trim(),
    )
    .map_err(|err| adapter_failed("voice", err))?
    .with_clip_ttl(Duration::from_secs(satellite.clip_ttl_secs))
    .map_err(|err| adapter_failed("voice", err))?
    .with_clip_limits(satellite.max_clips, satellite.max_clip_bytes)
    .map_err(|err| adapter_failed("voice", err))?
    // Invariant 1 (the owner-fact rule): the text-to-speech stage emits `voice.reply@1` on a Thing
    // it owns, never on the satellite's, so the satellite observes replies on that adapter's owned
    // prefix and only speaks the ones addressed to itself.
    .with_reply_glob(tts_section.owned_prefix.trim())
    .map_err(|err| adapter_failed("voice", err))?
    .with_min_wake_interval(Duration::from_millis(satellite.min_wake_interval_ms))
    .map_err(|err| adapter_failed("voice", err))?;
    let satellite_adapter = VoiceSatellite::new(satellite_config, source)
        .map_err(|err| adapter_failed("voice", err))?;
    let clips = satellite_adapter.clips();
    let satellite_app = satellite_adapter
        .build()
        .map_err(|err| adapter_failed("voice", err))?;
    let satellite_app = Arc::new(satellite_app);
    let principal = start_guarded_root_adapter(
        supervisor,
        grants,
        Arc::clone(&satellite_app) as Arc<dyn Adapter>,
    )?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { satellite_app.wait_ready().await.map_err(CoreError::from) },
        "voice",
    )
    .await?;

    // Stage 2: speech-to-text over the satellite's in-process clip store.
    let stt_rule = egress_rule_from(&stt_section.allowed_hosts, &stt_section.allowed_cidrs);
    let stt_config = SttConfig::new(
        stt_section.owned_prefix.trim(),
        stt_section.subscribe_glob.trim(),
    )
    .map_err(|err| adapter_failed("voice", err))?
    .with_retained_transcripts(stt_section.retain_transcripts)
    .with_timeout(Duration::from_secs(stt_section.timeout_secs))
    .map_err(|err| adapter_failed("voice", err))?
    .with_egress(stt_rule.clone());
    let mut stt_backend = WhisperHttpBackend::new(
        parse_url(&stt_section.endpoint, "voice", "voice.stt.endpoint")?,
        EgressPolicy::from_rule(stt_rule),
    )
    .map_err(|err| adapter_failed("voice", err))?;
    if let Some(model) = stt_section.model.as_deref() {
        stt_backend = stt_backend.with_model(model);
    }
    if let Some(language) = stt_section.language.as_deref() {
        stt_backend = stt_backend.with_language(language);
    }
    let stt_backend: Arc<dyn SttBackend> = Arc::new(stt_backend);
    let stt_app = Arc::new(
        SttAdapter::new(stt_config, stt_backend, Arc::clone(&clips))
            .map_err(|err| adapter_failed("voice", err))?
            .build()
            .map_err(|err| adapter_failed("voice", err))?,
    );
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&stt_app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { stt_app.wait_ready().await.map_err(CoreError::from) },
        "voice",
    )
    .await?;

    // Stage 3: the offline intent matcher. This is the write-capable stage: it
    // submits Requests to the configured targets.
    let mut targets = Vec::with_capacity(intent_section.targets.len());
    for target in &intent_section.targets {
        let kind = match target.kind.trim() {
            "switch" => TargetKind::Switch,
            "brightness" => TargetKind::Brightness,
            "cover" => TargetKind::Cover,
            "lock" => TargetKind::Lock,
            "state" => TargetKind::State,
            other => {
                return Err(adapter_failed(
                    "voice",
                    format!("unsupported voice intent target kind '{other}'"),
                ));
            }
        };
        let safety = match target.safety.trim() {
            "standard" => SafetyClass::Standard,
            "critical" => SafetyClass::Critical,
            other => {
                return Err(adapter_failed(
                    "voice",
                    format!("unsupported voice intent target safety '{other}'"),
                ));
            }
        };
        targets.push(
            IntentTarget::new(
                target.path.trim(),
                kind,
                target
                    .aliases
                    .iter()
                    .map(|alias| alias.trim().to_string())
                    .collect(),
                SchemaName::parse(target.request_schema.trim())
                    .map_err(|err| adapter_failed("voice", err))?,
                safety,
            )
            .map_err(|err| adapter_failed("voice", err))?,
        );
    }
    let critical_policy = match intent_section.critical_policy.trim() {
        "ask" => CriticalVoicePolicy::Ask,
        _ => CriticalVoicePolicy::Refuse,
    };
    let intent_config = IntentConfig::new(
        intent_section.owned_prefix.trim(),
        intent_section.subscribe_glob.trim(),
        intent_section.emit_glob.trim(),
        targets,
    )
    .map_err(|err| adapter_failed("voice", err))?
    .with_critical_policy(critical_policy)
    .with_request_deadline(intent_section.request_deadline_ms)
    .map_err(|err| adapter_failed("voice", err))?
    .with_unverified_queries(intent_section.allow_unverified_queries);
    let intent_app = Arc::new(
        IntentAdapter::new(intent_config)
            .map_err(|err| adapter_failed("voice", err))?
            .build()
            .map_err(|err| adapter_failed("voice", err))?,
    );
    let principal = start_guarded_root_adapter(
        supervisor,
        grants,
        Arc::clone(&intent_app) as Arc<dyn Adapter>,
    )?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { intent_app.wait_ready().await.map_err(CoreError::from) },
        "voice",
    )
    .await?;

    // Stage 4: text-to-speech, writing audio back into the same clip store.
    let tts_rule = egress_rule_from(&tts_section.allowed_hosts, &tts_section.allowed_cidrs);
    let mut tts_config = TtsConfig::new(
        tts_section.owned_prefix.trim(),
        tts_section.subscribe_glob.trim(),
        tts_section.emit_glob.trim(),
    )
    .map_err(|err| adapter_failed("voice", err))?
    .with_timeout(Duration::from_secs(tts_section.timeout_secs))
    .map_err(|err| adapter_failed("voice", err))?
    .with_clip_limits(tts_section.max_clips, tts_section.max_clip_bytes)
    .map_err(|err| adapter_failed("voice", err))?
    .with_egress(tts_rule.clone());
    if let Some(voice) = tts_section.voice.as_deref() {
        tts_config = tts_config
            .with_voice(voice)
            .map_err(|err| adapter_failed("voice", err))?;
    }
    let tts_backend: Arc<dyn TtsBackend> = Arc::new(
        PiperHttpBackend::new(
            parse_url(&tts_section.endpoint, "voice", "voice.tts.endpoint")?,
            EgressPolicy::from_rule(tts_rule),
        )
        .map_err(|err| adapter_failed("voice", err))?,
    );
    let tts_app = Arc::new(
        TtsAdapter::new(tts_config, tts_backend, Arc::clone(&clips))
            .map_err(|err| adapter_failed("voice", err))?
            .build()
            .map_err(|err| adapter_failed("voice", err))?,
    );
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&tts_app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { tts_app.wait_ready().await.map_err(CoreError::from) },
        "voice",
    )
    .await?;
    Ok(())
}

fn start_discovery_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    discovery: &crate::config::DiscoverySection,
) -> Result<(), DaemonError> {
    let mut listeners: Vec<Arc<dyn DiscoveryListener>> = Vec::new();
    if discovery.mdns {
        match UdpMdnsListener::bind_multicast_with_search(
            "mdns",
            Ipv4Addr::UNSPECIFIED,
            discovery.search,
        ) {
            Ok(listener) => listeners.push(Arc::new(listener)),
            Err(err) => {
                tracing::warn!(error = %err, "mDNS discovery listener unavailable; continuing without it");
            }
        }
    }
    if discovery.ssdp {
        match UdpSsdpListener::bind_multicast_with_search(
            "ssdp",
            Ipv4Addr::UNSPECIFIED,
            discovery.search,
        ) {
            Ok(listener) => listeners.push(Arc::new(listener)),
            Err(err) => {
                tracing::warn!(error = %err, "SSDP discovery listener unavailable; continuing without it");
            }
        }
    }
    let config = DiscoveryAdapterConfig {
        max_active_candidates: discovery.max_active_candidates,
        ..DiscoveryAdapterConfig::default()
    };
    let adapter = DiscoveryAdapter::new(config, listeners);
    start_guarded_root_adapter(supervisor, grants, Arc::new(adapter) as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_federation_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    federation: &crate::config::FederationSection,
) -> Result<Vec<PrincipalId>, DaemonError> {
    let mut principals = Vec::new();

    if let Some(hub) = federation.hub.as_ref().filter(|section| section.enabled) {
        let mut config = FederationHubConfig::default().with_ws_path(hub.ws_path.clone());
        for peer in &hub.peers {
            let principal = PrincipalId::new(&peer.principal)?;
            let mount = WrathPath::new(&peer.mount_prefix)?;
            let mut rule = if peer.trusted {
                PeerMountRule::paired_mount(mount.clone())
            } else {
                PeerMountRule::untrusted_mount(mount.clone())
            };
            if let Some(remote) = peer.remote_prefix.as_deref() {
                rule.path_map = PathPrefixMap::new(mount, WrathPath::new(remote)?);
            }
            config.peer_rules.insert(principal, rule);
        }
        let adapter = FederationHubAdapter::new(hub.bind_addr, config);
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::new(adapter) as Arc<dyn Adapter>)?;
        principals.push(principal);
    }

    if let Some(edge) = federation.edge.as_ref().filter(|section| section.enabled) {
        validate_federation_ws_url(&edge.hub_url, false)
            .map_err(|err| adapter_failed("federation-edge", err))?;
        let path_map = PathPrefixMap::parse(&edge.local_prefix, &edge.remote_prefix)?;
        let config = FederationEdgeConfig::new(path_map);
        let adapter =
            FederationEdgeAdapter::new(edge.hub_url.clone(), edge.bearer_token.clone(), config);
        // S1-21: the Edge principal is guarded on start, not post hoc in `start()`.
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::new(adapter) as Arc<dyn Adapter>)?;
        principals.push(principal);
    }

    Ok(principals)
}

async fn wait_adapter_ready<F>(
    supervisor: &Supervisor,
    principal: &PrincipalId,
    ready: F,
    adapter: &'static str,
) -> Result<(), DaemonError>
where
    F: std::future::Future<Output = Result<(), CoreError>>,
{
    tokio::pin!(ready);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut poll = tokio::time::interval(Duration::from_millis(25));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            res = &mut ready => {
                return res.map_err(|err| adapter_failed(adapter, err));
            }
            _ = poll.tick() => {
                if let Some(AdapterStatus::Failed { message }) = supervisor.status(principal) {
                    return Err(adapter_failed(adapter, message));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(DaemonError::Startup(format!(
                        "adapter '{adapter}' did not become ready within 10s"
                    )));
                }
            }
        }
    }
}

async fn wait_for_bound_addr(
    supervisor: &Supervisor,
    principal: &PrincipalId,
    bound: &mut watch::Receiver<Option<SocketAddr>>,
    adapter: &'static str,
) -> Result<SocketAddr, DaemonError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut poll = tokio::time::interval(Duration::from_millis(25));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if let Some(addr) = *bound.borrow() {
            return Ok(addr);
        }
        if let Some(AdapterStatus::Failed { message }) = supervisor.status(principal) {
            return Err(adapter_failed(adapter, message));
        }
        tokio::select! {
            changed = bound.changed() => {
                if changed.is_err() {
                    if let Some(AdapterStatus::Failed { message }) = supervisor.status(principal) {
                        return Err(adapter_failed(adapter, message));
                    }
                    return Err(DaemonError::Startup(format!(
                        "adapter '{adapter}' stopped before binding its socket"
                    )));
                }
            }
            _ = poll.tick() => {
                if let Some(AdapterStatus::Failed { message }) = supervisor.status(principal) {
                    return Err(adapter_failed(adapter, message));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(DaemonError::Startup(format!(
                        "adapter '{adapter}' did not bind its socket within 10s"
                    )));
                }
            }
        }
    }
}

fn spawn_revocation_watcher(
    store: Arc<StateStore>,
    grants: Arc<GrantTable>,
    mut stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let store_clone = Arc::clone(&store);
                    let revoked = match tokio::task::spawn_blocking(move || {
                        store_clone.list_revoked_principals()
                    }).await {
                        Ok(Ok(list)) => list,
                        _ => continue,
                    };
                    for principal in revoked {
                        if grants.has_any_grants(&principal) {
                            let _ = grants.revoke_all_for_principal(&principal, &PrincipalId::root());
                        }
                    }
                }
            }
        }
    })
}

/// Keep one bounded child identity per credential. An epoch change revokes
/// the old child tokens and rebuilds its grant intersection before reuse.
#[derive(Clone)]
struct DevAgents(mpsc::Sender<(PrincipalId, tokio::sync::oneshot::Sender<PrincipalId>)>);

impl DevAgents {
    fn start(bus: Arc<EventBus>) -> Self {
        let (tx, mut rx) = mpsc::channel::<(PrincipalId, tokio::sync::oneshot::Sender<PrincipalId>)>(32);
        tokio::spawn(async move {
            let grants = bus.grants();
            let mut agents = BTreeMap::<PrincipalId, (PrincipalId, wrath_core::GrantEpoch)>::new();
            while let Some((owner, reply)) = rx.recv().await {
                if agents.len() == 32 && !agents.contains_key(&owner) {
                    agents.retain(|parent, (child, _)| {
                        grants.has_any_grants(parent)
                            || grants.revoke_all_for_principal(child, &PrincipalId::root()).is_err()
                    });
                }
                if !grants.has_any_grants(&owner) {
                    continue;
                }
                let epoch = grants.current_epoch(&owner);
                let id = match agents.get(&owner) {
                    Some((id, bound)) if *bound == epoch => {
                        let _ = reply.send(id.clone());
                        continue;
                    }
                    Some((id, _)) => {
                        if grants.revoke_all_for_principal(id, &PrincipalId::root()).is_err() {
                            continue;
                        }
                        id.clone()
                    }
                    None if agents.len() < 32 => {
                        let Ok(id) = PrincipalId::new(format!("/local/stdio/{}", uuid::Uuid::now_v7())) else {
                            continue;
                        };
                        grants.register_household(id.clone(), PrincipalRole::Agent);
                        id
                    }
                    None => continue,
                };
                let ceiling = PrincipalRole::Agent.default_grants(&id);
                if bus.delegate_household_agent(&owner, &id, &ceiling).is_err()
                    || deny_setup_step_receive(grants, &id).is_err()
                {
                    let _ = grants.revoke_all_for_principal(&id, &PrincipalId::root());
                    continue;
                }
                agents.insert(owner, (id.clone(), epoch));
                let _ = reply.send(id);
            }
        });
        Self(tx)
    }

    async fn for_owner(&self, owner: PrincipalId) -> Option<PrincipalId> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.0.try_send((owner, tx)).ok()?;
        rx.await.ok()
    }
}

#[derive(Clone)]
struct HttpAuthState {
    dev_agent: Option<DevAgents>,
    grants: Arc<GrantTable>,
    store: Arc<StateStore>,
    root_token_sha256: [u8; 32],
    /// When each signed-in id's access record was made. An id whose access was removed and
    /// then given again gets a new record: what the hub still holds from the old one is dropped.
    access_records: Arc<std::sync::Mutex<BTreeMap<PrincipalId, chrono::DateTime<chrono::Utc>>>>,
}

impl HttpAuthState {
    fn root_matches(&self, bearer: &str) -> bool {
        let digest = Sha256::digest(bearer.as_bytes());
        bool::from(digest.as_slice().ct_eq(&self.root_token_sha256[..]))
    }
}

/// HTTP + SSE surface implemented as a normal Adapter over the public `AdapterContext`.
///
/// The router itself comes from `wrath_server::build_router`. This layer only translates
/// the two human-facing bearer forms (the root token and a durable principal token)
/// into the short-lived `StreamCapabilityToken` the router already understands.
pub struct DaemonHttpAdapter {
    manifest: AdapterManifest,
    bind_addr: SocketAddr,
    bus: Arc<EventBus>,
    store: Arc<StateStore>,
    root_token_sha256: [u8; 32],
    ui: UiAssets,
    integration_admin: Option<Arc<dyn wrath_server::IntegrationAdmin>>,
    rooms: Option<Arc<wrath_server::RoomsActor>>,
    snapshots: Option<Arc<dyn wrath_server::SnapshotFetcher>>,
    statistics: Option<wrath_adapter_recorder::StatisticsGrant>,
    error_log_store: Option<Arc<crate::error_log::LocalErrorLogStore>>,
    host_policy: wrath_server::HostPolicy,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
}

impl DaemonHttpAdapter {
    fn with_snapshots(mut self, source: CameraStills) -> Self {
        self.snapshots = Some(Arc::new(source));
        self
    }

    fn with_statistics(mut self, grant: Option<wrath_adapter_recorder::StatisticsGrant>) -> Self {
        self.statistics = grant;
        self
    }

    fn new(
        bind_addr: SocketAddr,
        bus: Arc<EventBus>,
        store: Arc<StateStore>,
        root_token: &str,
    ) -> Result<Self, CoreError> {
        let principal = PrincipalId::new("/adapters/http-daemon")?;
        let owned_prefix = WrathPath::new("/adapters/http-daemon")?;
        let manifest = AdapterManifest {
            name: "wrath-daemon-http".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::adapter_health()],
            schemas_accepted: Vec::new(),
            // Integration status for `/v1/health` and approval announcements for
            // `/v1/approvals`; the supervisor re-issues them to this adapter's principal.
            bus_grants: hub_view_grants(),
            sandbox: vec![SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            })],
        };

        let digest = Sha256::digest(root_token.as_bytes());
        let mut root_token_sha256 = [0u8; 32];
        root_token_sha256.copy_from_slice(&digest);

        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        Ok(Self {
            manifest,
            bind_addr,
            bus,
            store,
            root_token_sha256,
            ui: UiAssets::None,
            integration_admin: None,
            rooms: None,
            snapshots: None,
            statistics: None,
            error_log_store: None,
            host_policy: wrath_server::HostPolicy::loopback_only(),
            bound_addr_tx,
            bound_addr_rx,
        })
    }

    /// Serves the web app from `ui` on every non-`/v1` GET.
    pub fn with_ui(mut self, ui: UiAssets) -> Self {
        self.ui = ui;
        self
    }

    /// Lets the app add, change and remove integrations through `admin`.
    pub fn with_integration_admin(mut self, admin: Arc<dyn wrath_server::IntegrationAdmin>) -> Self {
        self.integration_admin = Some(admin);
        self
    }

    /// Keeps rooms in `rooms`, when the hub could open them.
    pub(crate) fn with_rooms(mut self, rooms: Option<Arc<wrath_server::RoomsActor>>) -> Self {
        self.rooms = rooms;
        self
    }

    /// Exposes the authenticated local error-log admin routes backed by `store`.
    pub(crate) fn with_error_log_store(
        mut self,
        store: Arc<crate::error_log::LocalErrorLogStore>,
    ) -> Self {
        self.error_log_store = Some(store);
        self
    }

    /// Answers the names in `[daemon] allowed_hosts` too.
    pub(crate) fn with_host_policy(mut self, policy: wrath_server::HostPolicy) -> Self {
        self.host_policy = policy;
        self
    }

    /// Watches the actual bound address, so `127.0.0.1:0` works in tests.
    pub fn bound_addr_watcher(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.bound_addr_rx.clone()
    }
}

#[async_trait]
impl Adapter for DaemonHttpAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: wrath_core::AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let listener = TcpListener::bind(self.bind_addr).await.map_err(|err| {
            CoreError::Adapter(format!("failed to bind {}: {err}", self.bind_addr))
        })?;
        if let Ok(addr) = listener.local_addr() {
            let _ = self.bound_addr_tx.send(Some(addr));
        }

        // No bearer is ever issued to the developer. The normal HTTP gateway
        // exchanges the original credential on every request, including SSE.
        let dev_agent = self.bind_addr.ip().is_loopback()
            .then(|| DevAgents::start(Arc::clone(&self.bus)));
        let auth_state = HttpAuthState {
            dev_agent,
            grants: Arc::clone(self.bus.grants()),
            store: Arc::clone(&self.store),
            root_token_sha256: self.root_token_sha256,
            access_records: Arc::default(),
        };
        let error_logs = self
            .error_log_store
            .clone()
            .map(|store| store as Arc<dyn wrath_server::ErrorLogAdmin>);
        let (router, approvals) = wrath_server::build_hub_router(
            ctx,
            self.ui.clone(),
            self.integration_admin.clone(),
            self.rooms.clone(),
            error_logs,
        );
        let router = match &self.snapshots {
            Some(fetcher) => router.layer(axum::Extension(fetcher.clone())),
            None => router,
        };
        let router = match &self.statistics {
            Some(grant) => router.layer(axum::Extension(grant.clone())),
            None => router,
        };
        let router = router
            .layer(axum::middleware::from_fn_with_state(auth_state, authorize_request))
            .layer(ConcurrencyLimitLayer::new(256));
        let stopped = async move { let _ = shutdown.wait_for(|stop| *stop).await; };
        // The front door (allowed names, cross-site changes, hardening headers, limits on
        // slow, stuck and oversized clients) wraps everything above.
        let result = wrath_server::serve(
            listener,
            router,
            self.host_policy.clone(),
            wrath_server::ServeLimits::default(),
            stopped,
        )
        .await;
        approvals.await.map_err(|e| CoreError::Adapter(e.to_string()))?;
        result.map_err(|err| CoreError::Adapter(format!("http server terminated: {err}")))
    }
}

fn bearer_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let value = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    Some(value.trim().to_string())
}

async fn verify_principal_token(state: &HttpAuthState, bearer: &str) -> Option<PrincipalId> {
    let store = Arc::clone(&state.store);
    let raw = bearer.to_string();
    let (record, persisted_grants) = match tokio::task::spawn_blocking(move || {
        let Some(record) = store.authenticate_token(&raw)? else {
            return Ok::<_, CoreError>(None);
        };
        let grants = store.list_grants_for_principal(&record.principal)?;
        Ok(Some((record, grants)))
    })
    .await
    {
        Ok(Ok(Some(pair))) => pair,
        _ => return None,
    };

    // An id whose access was removed and then given again has a new record, perhaps with
    // another role: what the hub still holds for it from the old record is dropped, so it acts
    // only as its new role.
    let replaced = {
        let mut seen = state
            .access_records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        seen.insert(record.principal.clone(), record.created_at)
            .is_some_and(|before| before != record.created_at)
    };
    if replaced {
        let _ = state
            .grants
            .revoke_all_for_principal(&record.principal, &PrincipalId::root());
    }
    // Role migration is a boot/first-use operation. Reinstalling defaults
    // on each bearer exchange would undo a live grant revocation, including
    // when deriving a more restricted child of this credential.
    if !replaced && state.grants.household_role(&record.principal) == Some(record.role) {
        if record.kind != record.role.principal_kind()
            || record.subscriber_class != record.role.subscriber_class()
            || state.grants.critical_rule(&record.principal) != Some(record.role.critical_rule())
        {
            return None;
        }
        return Some(record.principal);
    }
    let registered_as = state
        .grants
        .is_principal_registered(&record.principal)
        .then(|| {
            (
                state.grants.principal_kind(&record.principal),
                state.grants.registered_subscriber_class(&record.principal),
            )
        });
    if registered_as != Some((record.kind, Some(record.subscriber_class))) {
        state.grants.register_principal(
            record.principal.clone(),
            record.kind,
            record.subscriber_class,
        );
    }
    // Sync persisted grants onto the live GrantTable for principals minted while
    // the daemon was already running so `wrathd principal mint` takes effect immediately (H1).
    if !state.grants.has_any_grants(&record.principal) {
        let now = chrono::Utc::now();
        for grant in persisted_grants {
            if !grant.is_expired(now) {
                let _ = state.grants.add_grant(grant);
            }
        }
    }
    // S1-01: a dynamically authenticated principal must never passively observe the
    // ephemeral `setup.flow.step@1`, even if it holds a broad Receive grant.
    if let Err(err) = deny_setup_step_receive(state.grants.as_ref(), &record.principal) {
        tracing::warn!(principal = %record.principal, error = %err, "failed to install setup step receive deny");
    }
    // A token minted while the hub runs gets its role's rule before its first request. If the
    // rule cannot be installed, the token is refused rather than let act without it.
    if let Err(err) = apply_household_role(state.grants.as_ref(), &record) {
        tracing::warn!(principal = %record.principal, error = %err, "could not apply the access role");
        return None;
    }
    Some(record.principal)
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ApiErrorResponse {
            code: "invalid_token".to_string(),
            message: "That access token is not valid. Check it, or sign in again.".to_string(),
        }),
    )
        .into_response()
}

async fn authorize_request(
    AxumState(state): AxumState<HttpAuthState>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(bearer) = bearer_from_headers(request.headers()) else {
        return next.run(request).await;
    };

    // Already a short-lived capability token: let the router verify it itself.
    if bearer.starts_with("wrath_cap_") {
        return next.run(request).await;
    }

    let principal = if state.root_matches(&bearer) {
        Some(PrincipalId::root())
    } else if bearer.starts_with("wrath_p_") {
        match verify_principal_token(&state, &bearer).await {
            Some(principal) => Some(principal),
            None => return unauthorized_response(),
        }
    } else {
        // Unknown credential shape: pass through so the router returns its own 401.
        None
    };

    let Some(principal) = principal else {
        return next.run(request).await;
    };

    let dev = request.headers().get(wrath_protocol::AGENT_SESSION_HEADER)
        .is_some_and(|mode| mode == wrath_protocol::AGENT_DEV_SESSION);
    let principal = if dev && matches!(state.grants.household_role(&principal),
        Some(PrincipalRole::Admin | PrincipalRole::Family))
    {
        if wrath_server::remote_request_meta(request.headers()).is_some() {
            return unauthorized_response();
        }
        let Some(agents) = state.dev_agent.as_ref() else { return unauthorized_response() };
        let epoch = state.grants.watch_epoch(&principal);
        let Some(agent) = agents.for_owner(principal).await else {return unauthorized_response()};
        if !matches!(epoch.has_changed(), Ok(false)) {
            return unauthorized_response();
        }
        request.extensions_mut().insert(wrath_server::ParentEpoch(epoch));
        agent
    } else {
        principal
    };
    let ttl_secs = if request.method() == Method::GET && request.uri().path() == "/v1/events" {
        300
    } else {
        60
    };
    let token = match state.grants.mint_stream_token(
        &principal,
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        ttl_secs,
    ) {
        Ok(token) => token,
        Err(_) => return unauthorized_response(),
    };
    let encoded = match token.encode_bearer() {
        Ok(encoded) => encoded,
        Err(_) => return unauthorized_response(),
    };
    let Ok(value) = HeaderValue::from_str(&format!("Bearer {encoded}")) else {
        return unauthorized_response();
    };
    request.headers_mut().insert(header::AUTHORIZATION, value);
    next.run(request).await
}

/// Starts one Tuya Adapter per declared device.
///
/// A device's local key is resolved from the Vault at build time, so a device whose sealed key is
/// missing or malformed fails the boot rather than silently polling without a credential.
async fn start_tuya_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::TuyaSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for device in &section.devices {
        let version = TuyaVersion::parse(device.version.trim()).ok_or_else(|| {
            adapter_failed(
                "tuya",
                format!("unsupported tuya version '{}'", device.version.trim()),
            )
        })?;
        let handle = device
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
            .ok_or_else(|| {
                adapter_failed(
                    "tuya",
                    "tuya.devices[].secret_handle is required when the Adapter is enabled",
                )
            })?;
        let map =
            DpMap::from_json(device.dp_map.trim()).map_err(|err| adapter_failed("tuya", err))?;
        let mut config = TuyaConfig::new(version, device.host.trim(), handle, map)
            .map_err(|err| adapter_failed("tuya", err))?
            .with_name(device.name.trim())
            .with_owned_prefix(device.owned_prefix.trim())
            .with_egress_cidrs(device.allowed_cidrs.iter().map(|cidr| cidr.trim().to_string()))
            .with_poll_interval(Duration::from_secs(device.poll_interval_secs.max(1)))
            .with_heartbeat_interval(Duration::from_secs(device.heartbeat_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(device.request_timeout_secs.max(1)));
        // Port `0` in configuration means "the protocol's default port", which
        // `TuyaConfig::new` has already applied.
        if device.port != 0 {
            config = config.with_port(device.port);
        }
        if let Some(device_id) = device
            .device_id
            .as_deref()
            .map(str::trim)
            .filter(|device_id| !device_id.is_empty())
        {
            config = config
                .with_device_id(device_id)
                .map_err(|err| adapter_failed("tuya", err))?;
        }
        if let Some(uid) = device
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|uid| !uid.is_empty())
        {
            config = config
                .with_uid(uid)
                .map_err(|err| adapter_failed("tuya", err))?;
        }

        let app = build_tuya_adapter_with_vault(config, Arc::clone(&vault))
            .map_err(|err| adapter_failed("tuya", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "tuya",
        )
        .await?;
    }
    Ok(())
}

/// Both polling and stills use the same source, egress policy and vault owner.
fn camera_source(
    source: &crate::config::FrigateSource,
    vault_store: Option<&Arc<VaultStore>>,
    event_history: wrath_adapter_sdk::schemas::CameraEventHistory,
) -> Result<(FrigateAdapterConfig, DeviceCredential), DaemonError> {
    let reolink = source.backend.trim() == "reolink";
    let mut config = FrigateAdapterConfig::new()
        .with_name(source.name.trim())
        .with_owned_prefix(source.owned_prefix.trim());
    config = if reolink {
        config.with_reolink(source.host.trim(), source.channel)
    } else {
        config.with_frigate(source.host.trim(), wrath_adapter_frigate::FRIGATE_INTERNAL_PORT)
    };
    // Port `0` in configuration means "the backend's default port", which the constructors
    // above have already applied.
    if source.port != 0 {
        config = config.with_host(source.host.trim(), source.port);
    }
    config = config
        .with_camera_allowlist(
            source
                .camera_allowlist
                .iter()
                .map(|camera| camera.trim().to_string()),
        )
        .with_topic_prefix(source.topic_prefix.trim())
        .with_lookback(Duration::from_secs(source.event_lookback_secs.max(1)))
        .with_max_events_per_poll(source.max_events_per_poll.max(1))
        .with_intervals(
            Duration::from_secs(source.poll_interval_secs.max(1)),
            Duration::from_secs(source.startup_wait_secs.max(1)),
        )
        .with_budgets(
            Duration::from_secs(source.connect_timeout_secs.max(1)),
            Duration::from_secs(source.request_timeout_secs.max(1)),
            source.max_response_bytes.max(1),
        )
        .with_allowed_cidrs(
            source
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        )
        .with_event_history(event_history);

    let credential = match source
        .secret_handle
        .as_deref()
        .map(str::trim)
        .filter(|handle| !handle.is_empty())
    {
        Some(handle) => {
            let vault = vault_store.ok_or_else(|| {
                adapter_failed(
                    "frigate",
                    "frigate.sources[].secret_handle requires [vault] enabled = true",
                )
            })?;
            let principal = PrincipalId::new(format!("/adapters/{}", source.name.trim()))
                .map_err(|err| adapter_failed("frigate", err))?;
            let kind = if reolink {
                CredentialKind::UserPassword
            } else {
                CredentialKind::BearerToken
            };
            DeviceCredential::opaque(
                handle,
                kind,
                Arc::new(VaultSecretResolver::new(Arc::clone(vault), principal)),
            )
            .map_err(|err| adapter_failed("frigate", err))?
        }
        None => DeviceCredential::none(),
    };
    Ok((config, credential))
}

struct CameraStills {
    config: watch::Receiver<Arc<DaemonConfig>>,
    vault: Option<Arc<VaultStore>>,
}

/// Reconstruct the adapter's exact request. A fact cannot supply a host, arbitrary path,
/// extra query parameters or a credential.
fn still_request(
    config: &FrigateAdapterConfig,
    fact: &wrath_core::Event,
) -> Option<wrath_adapter_frigate::WireRequest> {
    use wrath_adapter_frigate as camera;
    let still: camera::CameraSnapshot = serde_json::from_value(fact.payload.clone()).ok()?;
    still.validate().ok()?;
    let policy = config.policy(still.requires_auth).ok()?;
    if still.kind != "jpeg"
        || fact.emitter.as_str() != format!("/adapters/{}", config.adapter_name)
        || fact.path.as_str() != format!("{}/{}/{}", policy.owned_prefix, camera::CAMERA_SEGMENT, still.camera)
    {
        return None;
    }
    match config.backend {
        camera::Backend::Frigate => {
            let id = still.path.strip_prefix("/api/")?.strip_suffix("/latest.jpg")?;
            let path = camera::latest_snapshot_path(id)?;
            (path == still.path && still.query.is_empty() && policy.camera_allowed(id, &still.camera))
                .then(|| camera::WireRequest::get(camera::RequestPurpose::FrigateStats, path))
        }
        camera::Backend::Reolink => {
            let channel = config.channel;
            (still.path == camera::CGI_PATH && still.query == camera::snapshot_query(channel)
                && policy.camera_allowed(&format!("channel{channel}"), &still.camera))
                .then(|| camera::snap_request(channel))
        }
    }
}

#[async_trait]
impl wrath_server::SnapshotFetcher for CameraStills {
    async fn fetch(&self, fact: &wrath_core::Event) -> Option<Vec<u8>> {
        use wrath_adapter_frigate as camera;
        let current = self.config.borrow().clone();
        let owner = fact.emitter.as_str().strip_prefix("/adapters/")?;
        let section = current.frigate.as_ref().filter(|section| section.enabled)?;
        let source = section.sources.iter().find(|s| s.name.trim() == owner)?;
        let (mut config, credential) = camera_source(
            source, self.vault.as_ref(), current.daemon.camera_event_history(),
        ).ok()?;
        config.validate().ok()?;
        let request = still_request(&config, fact)?;
        config.max_response_bytes = config.max_response_bytes.min(wrath_server::MAX_SNAPSHOT_BYTES);
        let link = config.link().ok()?;
        let secret = credential.resolve().ok()?;
        let frame = match config.backend {
            camera::Backend::Frigate => camera::frigate_exchange(&link, &secret, &request).await,
            camera::Backend::Reolink => camera::reolink_exchange(
                &link, &secret, &request, &mut camera::ReolinkSession::new(),
                chrono::Utc::now().timestamp_millis(),
            ).await,
        }.ok()?;
        Arc::ptr_eq(&current, &self.config.borrow()).then_some(frame)
    }
}

/// Starts one read-only Frigate / Reolink Adapter per declared source.
///
/// A source with no declared handle is unauthenticated (Frigate's internal port, or a Reolink unit
/// without a web password); a declared handle is resolved through the host-owned Vault.
async fn start_frigate_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::FrigateSection,
    vault_store: Option<&Arc<VaultStore>>,
    event_history: wrath_adapter_sdk::schemas::CameraEventHistory,
) -> Result<(), DaemonError> {
    let mut started = Vec::new();
    for source in &section.sources {
        let (config, credential) = camera_source(source, vault_store, event_history)?;
        let adapter =
            FrigateAdapter::build(config, credential).map_err(|err| adapter_failed("frigate", err))?;
        let app = adapter.app();
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "frigate",
        )
        .await?;
    }
    Ok(())
}

/// A subscription belongs to one run. Dropping the runner stops its MQTT event loop.
fn mqtt_meter(
    config: SolarConfig,
    topic: String,
    connect: impl Fn() -> Arc<dyn MqttTransport> + Send + Sync + 'static,
) -> SdkResult<Arc<AdapterApp>> {
    let app = config.app_builder()?.on_run(move |rt| {
        let (config, topic, client) = (config.clone(), topic.clone(), connect());
        async move {
            let codec = config.codec();
            let mut state = SolarState::default();
            let mut stream = dsmr::PackedDsmrStream::default();
            let mut shutdown = rt.shutdown();
            config.apply_effects(&rt, codec.entered_mounts());
            let stale = config.poll_interval.max(wrath_adapter_solar::MIN_POLL_INTERVAL)
                .saturating_mul(wrath_adapter_solar::MAX_STALE_POLLS);
            let expiry = tokio::time::sleep(stale);
            tokio::pin!(expiry);
            loop {
                let inputs = tokio::select! {
                    _ = shutdown.changed() => return Ok(()),
                    _ = &mut expiry => {
                        rt.not_connected("No meter telegram received");
                        vec![SolarInput::Reset]
                    }
                    event = client.next_event() => match event {
                        Some(MqttTransportEvent::Connected) => {
                            stream.reset();
                            tokio::select! {
                                _ = shutdown.changed() => return Ok(()),
                                result = client.subscribe(&topic, QoS::AtMostOnce) => {
                                    result.map_err(|err| SdkError::handler("mqtt_subscribe", err.to_string()))?;
                                }
                            }
                            continue;
                        }
                        Some(MqttTransportEvent::Disconnected { reason }) => {
                            rt.not_connected(reason);
                            continue;
                        }
                        Some(MqttTransportEvent::Message(msg)) => {
                            if msg.topic != topic {
                                continue;
                            }
                            stream.decode(msg.payload).into_iter()
                                .map(|bytes| SolarInput::DsmrTelegram { bytes })
                                .collect()
                        }
                        None => return Err(SdkError::handler("mqtt_closed", "MQTT connection closed")),
                    }
                };
                for input in inputs {
                    let (next, effects) = codec.reduce(&state, input);
                    state = next;
                    config.apply_effects(&rt, effects);
                    if let Some(reason) = codec.answered_otherwise(&state) {
                        rt.answered_otherwise(reason);
                        continue;
                    }
                    expiry.set(tokio::time::sleep(stale));
                    if state.polled {
                        rt.connected();
                    }
                }
            }
        }
    }).build()?;
    Ok(Arc::new(app))
}

/// Starts one read-only solar Adapter per declared device.
async fn start_solar_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::SolarSection,
    mqtt: Option<&crate::config::MqttSection>,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for device in &section.devices {
        let dialect = match device.dialect.trim() {
            "envoy" => SolarDialect::Envoy,
            "sunspec" => SolarDialect::SunSpec,
            "dsmr" => SolarDialect::Dsmr,
            other => {
                return Err(adapter_failed(
                    "solar",
                    format!("unsupported solar dialect '{other}'"),
                ));
            }
        };
        let meter_role = match device.meter_role.trim() {
            "grid" => MeterRole::Grid,
            "production" => MeterRole::Production,
            "consumption" => MeterRole::Consumption,
            other => {
                return Err(adapter_failed(
                    "solar",
                    format!("unsupported solar meter_role '{other}'"),
                ));
            }
        };
        let broker = if device.transport.trim() == "mqtt" {
            Some(mqtt.filter(|m| m.enabled).ok_or_else(|| adapter_failed("solar", "Enable [mqtt] first"))?)
        } else {
            None
        };
        let host = broker.map_or(device.host.trim(), |m| m.host.as_str());
        let mut config = SolarConfig::new(dialect, host)
            .map_err(|err| adapter_failed("solar", err))?
            .with_name(device.name.trim())
            .with_owned_prefix(device.owned_prefix.trim())
            .with_scheme(device.scheme.trim())
            .with_sunspec_base(device.sunspec_base)
            .with_unit_id(device.unit_id)
            .with_meter_role(meter_role)
            .with_egress_cidrs(device.allowed_cidrs.iter().map(|cidr| cidr.trim().to_string()))
            .with_poll_interval(Duration::from_secs(device.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(device.request_timeout_secs.max(1)));
        // Port `0` in configuration means "the dialect's default port", which
        // `SolarConfig::new` has already applied.
        if device.port != 0 {
            config = config.with_port(device.port);
        }
        if let Some(handle) = device
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_secret_handle(handle)
                .map_err(|err| adapter_failed("solar", err))?;
        }
        if let Some(pem) = device
            .pinned_ca_pem
            .as_deref()
            .filter(|pem| !pem.trim().is_empty())
        {
            config = config.with_local_ca_pem(pem.as_bytes().to_vec());
        }

        let app = if let Some(broker) = broker {
            let client = mqtt_client_config(broker, vault_store, Some(&config)).await?;
            let topic = device.topic.clone().ok_or_else(|| adapter_failed("solar", "Missing MQTT topic"))?;
            mqtt_meter(config.with_port(broker.port), topic, move || Arc::new(RumqttcTransport::connect(client.clone())))
        } else {
            build_solar_adapter_with_vault(config, Arc::clone(&vault))
        }.map_err(|err| adapter_failed("solar", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "solar",
        )
        .await?;
    }
    Ok(())
}

/// Starts one EV charger Adapter per declared charger.
///
/// The OCPP transport listens for a charge point that dials in, so it needs no Vault credential;
/// the OpenEVSE transport only needs one when the unit has a web password.
async fn start_ev_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::EvSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for charger in &section.chargers {
        let mut config = match charger.transport.trim() {
            "ocpp" => EvConfig::ocpp(charger.bind.trim()),
            "openevse" => EvConfig::openevse(charger.host.trim()),
            other => {
                return Err(adapter_failed(
                    "ev",
                    format!("unsupported ev transport '{other}'"),
                ));
            }
        }
        .map_err(|err| adapter_failed("ev", err))?
        .with_name(charger.name.trim())
        .with_owned_prefix(charger.owned_prefix.trim())
        .with_id_tag(charger.id_tag.trim())
        .with_amp_bounds(charger.min_amps, charger.max_amps)
        .with_phases(charger.phases)
        .with_nominal_voltage(charger.nominal_voltage)
        .with_heartbeat_interval(charger.heartbeat_interval_secs.max(1))
        .with_stack_level(charger.stack_level)
        .with_auto_release(charger.auto_release)
        .with_egress_cidrs(
            charger
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        )
        .with_poll_interval(Duration::from_secs(charger.poll_interval_secs.max(1)))
        .with_request_timeout(Duration::from_secs(charger.request_timeout_secs.max(1)));
        // Port `0` in configuration means "the transport's default port", which the constructors
        // above have already applied.
        if charger.port != 0 {
            config = config.with_port(charger.port);
        }
        if let Some(identity) = charger
            .charge_point_id
            .as_deref()
            .map(str::trim)
            .filter(|identity| !identity.is_empty())
        {
            config = config.with_charge_point_id(identity);
        }
        if let Some(handle) = charger
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_secret_handle(handle)
                .map_err(|err| adapter_failed("ev", err))?;
        }

        let app = build_ev_adapter_with_vault(config, Arc::clone(&vault))
            .map_err(|err| adapter_failed("ev", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "ev",
        )
        .await?;
    }
    Ok(())
}

/// Starts one irrigation Adapter per declared controller.
async fn start_irrigation_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::IrrigationSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for controller in &section.controllers {
        let mut config = IrrigationConfig::new(controller.host.trim())
            .map_err(|err| adapter_failed("irrigation", err))?
            .with_name(controller.name.trim())
            .with_owned_prefix(controller.owned_prefix.trim())
            .with_egress_cidrs(
                controller
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string()),
            )
            .with_poll_interval(Duration::from_secs(controller.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(controller.request_timeout_secs.max(1)))
            .with_max_run_secs(controller.max_run_secs)
            .with_default_run_secs(controller.default_run_secs)
            .with_max_rain_delay_hours(controller.max_rain_delay_hours);
        // Port `0` in configuration means the default HTTP port, which
        // `IrrigationConfig::new` has already applied.
        if controller.port != 0 {
            config = config.with_port(controller.port);
        }
        if let Some(handle) = controller
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_secret_handle(handle)
                .map_err(|err| adapter_failed("irrigation", err))?;
        }

        let app = build_irrigation_adapter_with_vault(config, Arc::clone(&vault))
            .map_err(|err| adapter_failed("irrigation", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every controller is started before any is waited for, so each one entered is listed at once.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "irrigation",
        )
        .await?;
    }
    Ok(())
}

/// Starts one Valetudo robot vacuum Adapter per declared robot.
///
/// Valetudo's local API is unauthenticated and the daemon wires no MQTT bridge behind the
/// Adapter's MQTT seam, so every command travels over REST.
async fn start_vacuum_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::VacuumSection,
) -> Result<(), DaemonError> {
    let mut started = Vec::new();
    for robot in &section.robots {
        let config = VacuumConfig::new(robot.device_base_url.trim())
            .map_err(|err| adapter_failed("vacuum", err))?
            .with_name(robot.name.trim())
            .with_owned_prefix(robot.owned_prefix.trim())
            .with_egress_cidrs(robot.allowed_cidrs.iter().map(|cidr| cidr.trim().to_string()))
            .with_poll_interval(Duration::from_secs(robot.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(robot.request_timeout_secs.max(1)))
            .with_connect_timeout(Duration::from_secs(robot.connect_timeout_secs.max(1)));

        let app = Arc::new(
            build_vacuum_adapter(config).map_err(|err| adapter_failed("vacuum", err))?,
        );
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "vacuum",
        )
        .await?;
    }
    Ok(())
}

/// Starts the read-only Network UPS Tools Adapter.
///
/// One Adapter owns every declared data server, so an operator may mirror several `upsd`
/// instances under a single prefix.
async fn start_ups_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::UpsSection,
) -> Result<(), DaemonError> {
    let config = UpsAdapterConfig::new()
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_static_targets(section.targets.iter().map(|target| target.trim().to_string()))
        .with_poll_interval(Duration::from_secs(section.poll_interval_secs.max(1)))
        .with_connect_timeout(Duration::from_secs(section.connect_timeout_secs.max(1)))
        .with_discovery_wait(Duration::from_secs(section.discovery_wait_secs.max(1)))
        .with_allowed_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        );

    let adapter = build_ups_adapter(config).map_err(|err| adapter_failed("ups", err))?;
    let app = adapter.app();
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "ups",
    )
    .await?;
    Ok(())
}

/// Starts the security and alarm panel Adapter.
///
/// User slots with a `secret://` PIN handle are resolved through the Vault and hashed here, so
/// the plaintext PIN never reaches configuration, logs or the Adapter's own state.
async fn start_alarm_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::AlarmSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let mut config = section
        .to_adapter_config()
        .map_err(|err| adapter_failed("alarm", err))?;
    config
        .users
        .extend(resolve_alarm_user_slots(section, vault_store)?);
    config.users.sort_by_key(|user| user.slot);
    let app = build_alarm_adapter(config).map_err(|err| adapter_failed("alarm", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "alarm",
    )
    .await?;
    Ok(())
}

/// Resolves every `secret://` alarm user PIN from the Vault and derives its verifier.
fn resolve_alarm_user_slots(
    section: &crate::config::AlarmSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<Vec<AlarmUserConfig>, DaemonError> {
    let mut users = Vec::new();
    for user_section in &section.users {
        let Some(handle) = user_section
            .pin_secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        else {
            continue;
        };
        let vault = vault_store.ok_or_else(|| {
            adapter_failed(
                "alarm",
                "an alarm user pin_secret_handle requires [vault] enabled = true",
            )
        })?;
        let name = handle
            .strip_prefix("secret://")
            .filter(|name| wrath_adapter_vault::is_valid_secret_name(name))
            .ok_or_else(|| {
                adapter_failed(
                    "alarm",
                    "an alarm user pin_secret_handle must be a flat secret:// Vault reference",
                )
            })?;
        let principal = PrincipalId::new(format!("/adapters/{}", section.name.trim()))
            .map_err(|err| adapter_failed("alarm", err.to_string()))?;
        let entry = vault
            .get(&principal, name)
            .map_err(|err| adapter_failed("alarm", err.to_string()))?
            .ok_or_else(|| {
                adapter_failed(
                    "alarm",
                    "the declared alarm user pin_secret_handle holds no sealed PIN",
                )
            })?;
        let raw = entry
            .value
            .as_str()
            .map_err(|err| adapter_failed("alarm", err.to_string()))?;
        let slot = user_section
            .slot_number()
            .map_err(|err| adapter_failed("alarm", err))?;
        let pin = PinInput::new(raw.to_owned()).map_err(|err| adapter_failed("alarm", err))?;
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|err| adapter_failed("alarm", format!("OS CSPRNG failure: {err}")))?;
        let hash = PinHash::derive(&pin, slot, salt).map_err(|err| adapter_failed("alarm", err))?;
        users.push(
            AlarmUserConfig::new(slot, user_section.display_name(slot), hash).with_permissions(
                user_section.can_arm,
                user_section.can_disarm,
                user_section.can_panic,
            ),
        );
    }
    Ok(users)
}

/// Starts the Circadian Adaptive Lighting Adapter.
async fn start_adaptive_lighting_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::AdaptiveLightingSection,
) -> Result<(), DaemonError> {
    let config = section.to_adapter_config();
    let app = build_adaptive_lighting_adapter(config)
        .map_err(|err| adapter_failed("adaptive_lighting", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "adaptive_lighting",
    )
    .await?;
    Ok(())
}

/// Starts the virtual power and energy estimator.
async fn start_powercalc_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::PowerCalcSection,
) -> Result<(), DaemonError> {
    let config = section.to_adapter_config();
    let app = build_powercalc_adapter(config).map_err(|err| adapter_failed("powercalc", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "powercalc",
    )
    .await?;
    Ok(())
}

/// Starts the passive home health and diagnostics Adapter.
async fn start_health_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::HealthSection,
) -> Result<(), DaemonError> {
    let config = section.to_adapter_config();
    let app = build_health_app(config).map_err(|err| adapter_failed("health", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "health",
    )
    .await?;
    Ok(())
}

/// Starts the weekly schedule and waste collection Adapter.
async fn start_scheduler_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::SchedulerSection,
) -> Result<(), DaemonError> {
    let config = section.to_adapter_config();
    let app = build_scheduler_adapter(config).map_err(|err| adapter_failed("scheduler", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "scheduler",
    )
    .await?;
    Ok(())
}

/// Starts the room-level BLE room-presence Adapter.
async fn start_room_presence_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::RoomPresenceSection,
) -> Result<(), DaemonError> {
    let config = section.to_adapter_config();
    let adapter =
        RoomPresenceAdapter::build(config).map_err(|err| adapter_failed("room_presence", err))?;
    let app = adapter.app();
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "room_presence",
    )
    .await?;
    Ok(())
}

/// Starts the Google Nest SDM Adapter against the shared Vault and egress broker.
async fn start_nest_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::NestSection,
    vault_store: Option<&Arc<VaultStore>>,
    event_history: wrath_adapter_sdk::schemas::CameraEventHistory,
) -> Result<(), DaemonError> {
    let mut config = NestConfig::new(section.project_id.trim())
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_secret_handle(section.secret_handle.trim())
        .with_api_base_url(section.api_base_url.trim())
        .with_pubsub_base_url(section.pubsub_base_url.trim())
        .with_poll_interval(Duration::from_secs(section.poll_interval_secs.max(1)))
        .with_pubsub_poll_interval(Duration::from_secs(
            section.pubsub_poll_interval_secs.max(1),
        ))
        .with_request_timeout(Duration::from_secs(section.request_timeout_secs.max(1)))
        .with_max_messages(section.max_messages)
        .with_event_history(event_history);
    if let Some(subscription) = section
        .pubsub_subscription
        .as_deref()
        .map(str::trim)
        .filter(|subscription| !subscription.is_empty())
    {
        config = config.with_pubsub_subscription(subscription);
    }
    if !section.egress_hosts.is_empty() {
        config = config.with_egress_hosts(
            section
                .egress_hosts
                .iter()
                .map(|host| host.trim().to_string()),
        );
    }

    let app = build_nest_adapter_with_broker(config, egress_broker(vault_store))
        .map_err(|err| adapter_failed("nest", err))?;
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "nest",
    )
    .await?;
    Ok(())
}

/// Starts one Sonoff LAN / eWeLink DIY Adapter per declared device.
async fn start_sonoff_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::SonoffSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for device in &section.devices {
        let mut config = SonoffConfig::new(device.host.trim())
            .map_err(|err| adapter_failed("sonoff", err))?
            .with_name(device.name.trim())
            .with_owned_prefix(device.owned_prefix.trim())
            .with_egress_cidrs(
                device
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string()),
            )
            .with_poll_interval(Duration::from_secs(device.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(device.request_timeout_secs.max(1)))
            .with_sealed(device.sealed)
            .with_dimmer(device.dimmer);
        // Port `0` in configuration means the protocol's default port, which
        // `SonoffConfig::new` has already applied.
        if device.port != 0 {
            config = config.with_port(device.port);
        }
        if !device.device_id.trim().is_empty() {
            config = config.with_device_id(device.device_id.trim());
        }
        if let Some(handle) = device
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_secret_handle(handle)
                .map_err(|err| adapter_failed("sonoff", err))?;
        }

        let app = build_sonoff_adapter_with_vault(config, Arc::clone(&vault))
            .map_err(|err| adapter_failed("sonoff", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "sonoff",
        )
        .await?;
    }
    Ok(())
}

/// Starts one Meross LAN Adapter per declared device.
///
/// A garage door is a `cover@1` barrier and therefore `SafetyClass::Critical`: every declared
/// garage channel is resolved to its mounted `ThingId` and pinned for the Adapter and the root
/// principal. The pin watcher also covers a device that was offline during start-up and mounts a
/// cover only once it answers a later poll.
async fn start_meross_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &Arc<GrantTable>,
    section: &crate::config::MerossSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for device in &section.devices {
        let mut config = MerossConfig::new(device.host.trim())
            .map_err(|err| adapter_failed("meross", err))?
            .with_name(device.name.trim())
            .with_owned_prefix(device.owned_prefix.trim())
            .with_egress_cidrs(
                device
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string()),
            )
            .with_poll_interval(Duration::from_secs(device.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(device.request_timeout_secs.max(1)))
            .with_verification_timing(
                Duration::from_millis(device.verification_interval_ms.max(1)),
                Duration::from_millis(device.verification_timeout_ms.max(1)),
            );
        if device.port != 0 {
            config = config.with_port(device.port);
        }
        match device.family.trim().to_ascii_lowercase().as_str() {
            "plug" => config = config.with_family(MerossFamily::Plug),
            "outlet" => config = config.with_family(MerossFamily::Outlet),
            "bulb" => config = config.with_family(MerossFamily::Bulb),
            "garage" => config = config.with_family(MerossFamily::Garage),
            _ => {}
        }
        config = config.with_garage_channels(device.garage_channels);
        let handle = device
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
            .ok_or_else(|| {
                adapter_failed(
                    "meross",
                    "meross.devices[].secret_handle is required when the Adapter is enabled",
                )
            })?;
        config = config
            .with_secret_handle(handle)
            .map_err(|err| adapter_failed("meross", err))?;

        let prefix = config.owned_prefix.trim_end_matches('/').to_string();
        let garage_channels = config.garage_channels;
        let app = build_meross_adapter_with_vault(config, Arc::clone(&vault))
            .map_err(|err| adapter_failed("meross", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app, prefix, garage_channels));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app, prefix, garage_channels) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "meross",
        )
        .await?;

        let cover = SchemaName::parse("cover@1").expect("static schema is valid");
        let targets: Vec<(String, SchemaName)> = (0..garage_channels)
            .map(|channel| (format!("{prefix}/cover/{channel}"), cover.clone()))
            .collect();
        spawn_critical_thing_pinner(
            supervisor,
            grants,
            principal,
            targets,
            Duration::from_secs(60),
        );
    }
    Ok(())
}

/// Starts the Govee LAN (UDP multicast) light Adapter.
async fn start_govee_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::GoveeSection,
) -> Result<(), DaemonError> {
    let config = GoveeAdapterConfig::new()
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_bind_addr(section.bind_addr.trim())
        .with_multicast_addr(section.multicast_addr.trim())
        .with_command_port(section.command_port)
        .with_static_targets(
            section
                .static_targets
                .iter()
                .map(|target| target.trim().to_string()),
        )
        .with_intervals(
            Duration::from_secs(section.discovery_interval_secs.max(1)),
            Duration::from_secs(section.poll_interval_secs.max(1)),
        )
        .with_request_budget(
            Duration::from_millis(section.request_timeout_ms.max(1)),
            section.max_retries,
        )
        .with_discovery_wait(Duration::from_secs(section.discovery_wait_secs.max(1)))
        .with_allowed_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        );
    let adapter = GoveeAdapter::build(config).map_err(|err| adapter_failed("govee", err))?;
    let app = adapter.app();
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "govee",
    )
    .await?;
    Ok(())
}

/// Starts the WiZ LAN (UDP) light and plug Adapter.
async fn start_wiz_adapter(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::WizSection,
) -> Result<(), DaemonError> {
    use wrath_adapter_wiz::{WizAdapter, WizAdapterConfig};
    let config = WizAdapterConfig::new()
        .with_name(section.name.trim())
        .with_owned_prefix(section.owned_prefix.trim())
        .with_bind_addr(section.bind_addr.trim())
        .with_broadcast_addr(section.broadcast_addr.trim())
        .with_static_targets(
            section
                .static_targets
                .iter()
                .map(|target| target.trim().to_string()),
        )
        .with_entered_lights(
            section
                .lights
                .iter()
                .map(|light| (light.id.trim().to_string(), light.target.trim().to_string())),
        )
        .with_intervals(
            Duration::from_secs(section.discovery_interval_secs.max(1)),
            Duration::from_secs(section.poll_interval_secs.max(1)),
        )
        .with_request_budget(
            Duration::from_millis(section.request_timeout_ms.max(1)),
            section.max_retries,
        )
        .with_discovery_wait(Duration::from_secs(section.discovery_wait_secs.max(1)))
        .with_allowed_cidrs(
            section
                .allowed_cidrs
                .iter()
                .map(|cidr| cidr.trim().to_string()),
        );
    let adapter = WizAdapter::build(config).map_err(|err| adapter_failed("wiz", err))?;
    let app = adapter.app();
    let principal =
        start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
    wait_adapter_ready(
        supervisor,
        &principal,
        async { app.wait_ready().await.map_err(CoreError::from) },
        "wiz",
    )
    .await?;
    Ok(())
}

/// Starts one Bambu Lab LAN-mode printer Adapter per declared printer.
///
/// The printer's broker speaks MQTT over TLS with the fixed user name `bblp` and the LAN access
/// code as its password. The daemon owns that connection; the Adapter only sees the message seam.
/// `printer3d@1` is `SafetyClass::Critical`, so the printer Thing is pinned as soon as it mounts.
async fn start_bambu_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &Arc<GrantTable>,
    section: &crate::config::BambuSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    for printer in &section.printers {
        let handle = printer
            .access_code_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
            .ok_or_else(|| {
                adapter_failed(
                    "bambu",
                    "bambu.printers[].access_code_handle is required when the Adapter is enabled",
                )
            })?;
        let access_code = resolve_bambu_access_code(&vault, printer.name.trim(), handle)?;
        let transport: Arc<dyn BambuTransport> = Arc::new(
            BambuMqttTransport::connect(BambuMqttOptions {
                host: printer.host.trim().to_string(),
                port: printer.port,
                serial: printer.serial.trim().to_string(),
                access_code,
                tls_insecure: printer.tls_insecure,
                pinned_cert_sha256: printer
                    .pinned_cert_sha256
                    .as_deref()
                    .map(str::trim)
                    .filter(|pin| !pin.is_empty())
                    .map(str::to_string),
                pinned_ca_pem_path: printer
                    .pinned_ca_pem_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|path| !path.is_empty())
                    .map(std::path::PathBuf::from),
                allowed_cidrs: printer
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string())
                    .collect(),
            })
            .await?,
        );

        let config = BambuConfig::new(printer.serial.trim())
            .map_err(|err| adapter_failed("bambu", err))?
            .with_name(printer.name.trim())
            .with_owned_prefix(printer.owned_prefix.trim())
            .with_access_code_handle(handle)
            .map_err(|err| adapter_failed("bambu", err))?
            .with_egress_rule(EgressRule::LocalOnly {
                cidrs: printer
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string())
                    .collect(),
            })
            .with_publish_timeout(Duration::from_secs(printer.publish_timeout_secs.max(1)));

        let adapter = Arc::new(
            build_bambu_adapter_with_vault(config, transport, Arc::clone(&vault))
                .map_err(|err| adapter_failed("bambu", err))?,
        );
        let principal = start_guarded_root_adapter(
            supervisor,
            grants,
            Arc::clone(&adapter) as Arc<dyn Adapter>,
        )?;
        wait_adapter_ready(
            supervisor,
            &principal,
            async { adapter.wait_ready().await.map_err(CoreError::from) },
            "bambu",
        )
        .await?;

        let prefix = printer.owned_prefix.trim_end_matches('/');
        let slug = printer_slug(printer.serial.trim());
        let printer_schema = SchemaName::parse("printer3d@1").expect("static schema is valid");
        spawn_critical_thing_pinner(
            supervisor,
            grants,
            principal,
            vec![(format!("{prefix}/{slug}/printer"), printer_schema)],
            Duration::from_secs(600),
        );
    }
    Ok(())
}

/// Starts one local HVAC Adapter per declared controller.
async fn start_hvac_adapters(
    supervisor: &Arc<Supervisor>,
    grants: &GrantTable,
    section: &crate::config::HvacSection,
    vault_store: Option<&Arc<VaultStore>>,
) -> Result<(), DaemonError> {
    let vault = vault_store
        .cloned()
        .unwrap_or_else(|| Arc::new(VaultStore::in_memory()));
    let mut started = Vec::new();
    for controller in &section.controllers {
        let kind = match controller.kind.trim().to_ascii_lowercase().as_str() {
            "midea" => HvacKind::MideaAc,
            "venstar" => HvacKind::Venstar,
            other => {
                return Err(adapter_failed(
                    "hvac",
                    format!("unsupported hvac kind '{other}'"),
                ))
            }
        };
        let mut config = HvacConfig::new(kind, controller.host.trim())
            .map_err(|err| adapter_failed("hvac", err))?
            .with_name(controller.name.trim())
            .with_owned_prefix(controller.owned_prefix.trim())
            .with_egress_cidrs(
                controller
                    .allowed_cidrs
                    .iter()
                    .map(|cidr| cidr.trim().to_string()),
            )
            .with_poll_interval(Duration::from_secs(controller.poll_interval_secs.max(1)))
            .with_request_timeout(Duration::from_secs(controller.request_timeout_secs.max(1)));
        if controller.port != 0 {
            config = config.with_port(controller.port);
        }
        if controller.midea_version.trim() == "2" {
            config = config.with_midea_version(MideaVersion::V2);
        }
        if kind == HvacKind::Venstar {
            let unit = if controller
                .venstar_unit
                .trim()
                .eq_ignore_ascii_case("celsius")
            {
                VenstarUnit::Celsius
            } else {
                VenstarUnit::Fahrenheit
            };
            config = config.with_venstar_unit(unit);
        }
        if let Some(handle) = controller
            .secret_handle
            .as_deref()
            .map(str::trim)
            .filter(|handle| !handle.is_empty())
        {
            config = config
                .with_secret_handle(handle)
                .map_err(|err| adapter_failed("hvac", err))?;
        }

        let app = build_hvac_adapter_with_vault(config, Arc::clone(&vault))
            .map_err(|err| adapter_failed("hvac", err))?;
        let principal =
            start_guarded_root_adapter(supervisor, grants, Arc::clone(&app) as Arc<dyn Adapter>)?;
        started.push((principal, app));
    }
    // Every device is started before any is waited for, so each one the person entered is
    // listed at once, not only after the ones before it have answered or given up.
    for (principal, app) in started {
        wait_adapter_ready(
            supervisor,
            &principal,
            async { app.wait_ready().await.map_err(CoreError::from) },
            "hvac",
        )
        .await?;
    }
    Ok(())
}

/// Pins a Critical schema to the `ThingId` at each path as soon as that Thing is mounted.
///
/// A `PathGlob` grant cannot authorize a `SafetyClass::Critical` schema: the kernel downgrades it
/// to `Ask` for a newly mounted Thing. Resolving the live `ThingId` and granting against it is the
/// only form the kernel accepts. Some Adapters mount a Thing only after their first successful
/// poll or report, so the pin is retried for `budget` rather than raced once.
fn spawn_critical_thing_pinner(
    supervisor: &Arc<Supervisor>,
    grants: &Arc<GrantTable>,
    adapter_principal: PrincipalId,
    mut targets: Vec<(String, SchemaName)>,
    budget: Duration,
) {
    if targets.is_empty() {
        return;
    }
    let supervisor = Arc::clone(supervisor);
    let grants = Arc::clone(grants);
    tokio::spawn(async move {
        let root = PrincipalId::root();
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let deadline = tokio::time::Instant::now() + budget;
        while tokio::time::Instant::now() < deadline {
            ticker.tick().await;
            targets.retain(|(path, schema)| {
                let Ok(path) = WrathPath::new(path.as_str()) else {
                    return false;
                };
                let Some(thing_id) = supervisor.bus().paths().resolve(&path) else {
                    return true;
                };
                let pairs = [
                    (&adapter_principal, BusAction::Emit),
                    (&adapter_principal, BusAction::Receive),
                    (&root, BusAction::Request),
                    (&root, BusAction::Receive),
                ];
                for (principal, action) in pairs {
                    let _ = grants.add_grant(Grant::new(
                        principal.clone(),
                        action,
                        GrantTarget::Thing(thing_id),
                        SchemaPattern::Exact(schema.clone()),
                        GrantEffect::Allow,
                        root.clone(),
                    ));
                }
                false
            });
            if targets.is_empty() {
                return;
            }
        }
        for (path, _) in targets {
            tracing::debug!(
                path = %path,
                "a Critical thing did not mount; its ThingId was not pinned"
            );
        }
    });
}

/// Reads the sealed Bambu LAN access code from the Vault under the Adapter's principal.
fn resolve_bambu_access_code(
    vault: &VaultStore,
    adapter_name: &str,
    handle: &str,
) -> Result<String, DaemonError> {
    let name = handle
        .strip_prefix("secret://")
        .filter(|name| wrath_adapter_vault::is_valid_secret_name(name))
        .ok_or_else(|| {
            adapter_failed(
                "bambu",
                "access_code_handle must be a flat secret:// Vault reference",
            )
        })?;
    let principal = PrincipalId::new(format!("/adapters/{adapter_name}"))
        .map_err(|err| adapter_failed("bambu", err.to_string()))?;
    let entry = vault
        .get(&principal, name)
        .map_err(|err| adapter_failed("bambu", err.to_string()))?
        .ok_or_else(|| {
            adapter_failed(
                "bambu",
                "the declared access_code_handle holds no sealed access code",
            )
        })?;
    let raw = entry
        .value
        .as_str()
        .map_err(|err| adapter_failed("bambu", err.to_string()))?;
    Ok(raw.to_string())
}

/// Connection options for the daemon-owned Bambu MQTT client.
struct BambuMqttOptions {
    host: String,
    port: u16,
    serial: String,
    access_code: String,
    tls_insecure: bool,
    pinned_cert_sha256: Option<String>,
    pinned_ca_pem_path: Option<std::path::PathBuf>,
    allowed_cidrs: Vec<String>,
}

/// What a printer whose certificate no longer matches the saved one reads as, and how to fix it.
pub const BAMBU_CERTIFICATE_CHANGED: &str = "The printer showed a different certificate from the one saved when it was added, so the hub will not connect to it. If you reset or replaced the printer, remove it from Bambu Lab printers in the app and add it again.";

/// A [`BambuTransport`] over a real MQTT-over-TLS connection to the printer.
struct BambuMqttTransport {
    client: rumqttc::AsyncClient,
    events:
        tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<BambuMessage, BambuTransportError>>>,
    task: tokio::task::JoinHandle<()>,
}

impl BambuMqttTransport {
    /// Dials the printer's broker and starts its network event loop.
    ///
    /// The printer's host is resolved and every answer is checked against the configured local
    /// CIDRs before the socket is opened. The verified IP is dialled directly, so a DNS rebind
    /// cannot move the connection to a non-LAN address between resolution and connect.
    async fn connect(options: BambuMqttOptions) -> Result<Self, DaemonError> {
        let address =
            resolve_local_addr("bambu", &options.host, options.port, &options.allowed_cidrs).await?;
        let (tls, certificate_changed) = bambu_tls_config(
            options.tls_insecure,
            options.pinned_ca_pem_path.as_deref(),
            options.pinned_cert_sha256.as_deref(),
        )
        .map_err(|err| adapter_failed("bambu", format!("TLS setup failed: {err}")))?;
        let mut mqtt = rumqttc::MqttOptions::new(
            format!("wrath-{}", options.serial),
            address.ip().to_string(),
            options.port,
        );
        mqtt.set_keep_alive(Duration::from_secs(30));
        mqtt.set_clean_session(true);
        mqtt.set_credentials(wrath_adapter_bambu::MQTT_USERNAME, options.access_code);
        mqtt.set_transport(rumqttc::Transport::Tls(rumqttc::TlsConfiguration::Rustls(
            tls,
        )));

        let (client, mut eventloop) = rumqttc::AsyncClient::new(mqtt, 64);
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let task = tokio::spawn(async move {
            loop {
                match eventloop.poll().await {
                    Ok(rumqttc::Event::Incoming(rumqttc::Packet::Publish(publish))) => {
                        let message = BambuMessage {
                            topic: publish.topic,
                            payload: publish.payload.to_vec(),
                            retained: publish.retain,
                        };
                        if tx.send(Ok(message)).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let changed = certificate_changed
                            .as_ref()
                            .is_some_and(|seen| seen.load(std::sync::atomic::Ordering::SeqCst));
                        let message = if changed {
                            BAMBU_CERTIFICATE_CHANGED.to_string()
                        } else {
                            err.to_string()
                        };
                        if tx
                            .send(Err(BambuTransportError::Io(message)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        });

        Ok(Self {
            client,
            events: tokio::sync::Mutex::new(rx),
            task,
        })
    }
}

impl Drop for BambuMqttTransport {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[async_trait]
impl BambuTransport for BambuMqttTransport {
    async fn subscribe(&self, topic_filter: &str) -> Result<(), BambuTransportError> {
        self.client
            .subscribe(topic_filter, rumqttc::QoS::AtLeastOnce)
            .await
            .map_err(|err| BambuTransportError::Rejected(err.to_string()))
    }

    async fn next_message(&self) -> Option<Result<BambuMessage, BambuTransportError>> {
        self.events.lock().await.recv().await
    }

    async fn publish(
        &self,
        topic: &str,
        payload: &[u8],
        retain: bool,
    ) -> Result<(), BambuTransportError> {
        self.client
            .publish(topic, rumqttc::QoS::AtLeastOnce, retain, payload.to_vec())
            .await
            .map_err(|err| BambuTransportError::Rejected(err.to_string()))
    }
}

/// Resolves the broker host and requires every answer to fall inside the local CIDRs.
///
/// Failing closed on *any* out-of-policy answer is what stops a DNS rebind: the broker is dialled
/// by the verified IP, never by the name.
async fn resolve_local_addr(
    adapter: &'static str,
    host: &str,
    port: u16,
    cidrs: &[String],
) -> Result<SocketAddr, DaemonError> {
    let addresses: Vec<SocketAddr> = match host.parse() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| adapter_failed(adapter, format!("name resolution failed: {err}")))?
            .collect(),
    };
    let Some(first) = addresses.first().copied() else {
        return Err(adapter_failed(
            adapter,
            "name resolution returned no addresses",
        ));
    };
    for address in &addresses {
        if !ip_in_cidrs(address.ip(), cidrs) {
            return Err(adapter_failed(
                adapter,
                format!(
                    "resolved address {} is outside the declared local CIDRs",
                    address.ip()
                ),
            ));
        }
    }
    Ok(first)
}

/// Builds the broker TLS configuration from a pinned CA PEM or the explicit insecure opt-out.
///
/// A pinned certificate uses [`PinnedBridgeCertVerifier`], which runs standard WebPKI against
/// the pinned root and falls back only to an exact DER match for the printer's self-signed
/// certificate. Accepting any certificate is reachable only through `tls_insecure = true`.
/// The printer's TLS settings, and for a certificate pinned on first use, the flag its
/// verifier raises when the printer shows any other certificate.
type BambuTls = (
    Arc<rustls::ClientConfig>,
    Option<Arc<std::sync::atomic::AtomicBool>>,
);

fn bambu_tls_config(
    insecure: bool,
    pinned_ca_pem_path: Option<&FsPath>,
    pinned_cert_sha256: Option<&str>,
) -> Result<BambuTls, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?;
    if let Some(pin) = pinned_cert_sha256 {
        let verifier =
            wrath_adapter_sdk::tls_pin::FingerprintPinVerifier::new(pin, Arc::clone(&provider))
                .map_err(|err| err.to_string())?;
        let changed = verifier.mismatch_seen();
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        return Ok((Arc::new(config), Some(changed)));
    }
    let config = if let Some(path) = pinned_ca_pem_path {
        let pem = std::fs::read(path)
            .map_err(|err| format!("could not read pinned CA PEM '{}': {err}", path.display()))?;
        let mut cursor = std::io::Cursor::new(pem.as_slice());
        let pinned_ders: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| format!("could not parse pinned CA PEM: {err}"))?;
        if pinned_ders.is_empty() {
            return Err("pinned CA PEM contained zero certificates".to_string());
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in &pinned_ders {
            roots
                .add(cert.clone())
                .map_err(|err| format!("could not add pinned CA certificate: {err}"))?;
        }
        let verifier = PinnedBridgeCertVerifier::new(roots, pinned_ders, provider)
            .map_err(|err| err.to_string())?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    } else if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertificate { provider }))
            .with_no_client_auth()
    } else {
        return Err(
            "TLS requires pinned_ca_pem_path or the explicit opt-out tls_insecure = true"
                .to_string(),
        );
    };
    Ok((Arc::new(config), None))
}

/// A certificate verifier that accepts the printer's self-signed certificate.
#[derive(Debug)]
struct AcceptAnyServerCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stills_only_use_the_configured_camera_and_canonical_target() {
        let config = FrigateAdapterConfig::new().with_name("video").with_owned_prefix("/video")
            .with_frigate("192.0.2.1", 5000).with_camera_allowlist(["porch"]);
        let mut fact = wrath_core::Event::fact(
            wrath_core::ThingId::mint(), WrathPath::new("/video/cameras/porch").unwrap(),
            wrath_adapter_frigate::camera_snapshot(),
            serde_json::json!({"camera":"porch","path":"/api/porch/latest.jpg","kind":"jpeg",
                "requires_auth":false,"observed_at":"2026-01-01T00:00:00Z"}),
            PrincipalId::new("/adapters/video").unwrap(), wrath_core::Origin::Adapter,
        );
        assert_eq!(still_request(&config, &fact).unwrap().target(), "/api/porch/latest.jpg");
        for path in ["https://example.invalid/frame", "/api/../latest.jpg", "/api/config"] {
            fact.payload["path"] = serde_json::json!(path);
            assert!(still_request(&config, &fact).is_none());
        }
        let config = config.with_reolink("192.0.2.1", 1);
        fact.payload["path"] = serde_json::json!(wrath_adapter_frigate::CGI_PATH);
        fact.payload["query"] = serde_json::json!(wrath_adapter_frigate::snapshot_query(0));
        assert!(still_request(&config, &fact).is_none());
        fact.payload["query"] = serde_json::json!(wrath_adapter_frigate::snapshot_query(1));
        assert!(still_request(&config, &fact).is_some());
        fact.emitter = PrincipalId::new("/adapters/other").unwrap();
        assert!(still_request(&config, &fact).is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_releases_hub_lock_even_with_an_inherited_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let config = DaemonConfig::from_toml_str_with_env(
            &format!(
                "[daemon]\nbus_id = \"lock-test\"\nbind_addr = \"127.0.0.1:0\"\ndata_dir = '{}'\n",
                dir.path().display()
            ),
            |_| None,
        )
        .unwrap();
        let daemon = DaemonRuntime::start(config).await.unwrap();
        // Model another thread spawning a child between fork and close-on-exec.
        let inherited = daemon.hub_lock.try_clone().unwrap();
        assert!(hub_is_running(dir.path()));
        daemon.shutdown().await.unwrap();
        let _next = acquire_hub_lock(dir.path()).expect("immediate restart");
        drop(inherited);
        assert!(hub_is_running(dir.path()));
    }

    #[tokio::test]
    async fn mqtt_meter_inherits_broker_auth_and_tls_but_has_its_own_client_id() {
        let mut broker = crate::config::MqttSection {
            host: "127.0.0.1".into(), port: 8883, tls: true,
            username: Some("reader".into()), password: Some("fixture".into()),
            ..Default::default()
        };
        let meter = SolarConfig::dsmr(&broker.host).unwrap();
        let client = mqtt_client_config(&broker, None, Some(&meter)).await.unwrap();
        assert!(client.tls && client.port == 8883);
        assert_eq!(client.username, broker.username);
        assert_eq!(client.password, broker.password);
        assert_ne!(client.client_id, broker.client_id);
        let second = meter.with_name("other");
        assert_ne!(client.client_id, mqtt_client_config(&broker, None, Some(&second)).await.unwrap().client_id);
        broker.allowed_cidrs = vec!["10.0.0.0/8".into()];
        assert!(mqtt_client_config(&broker, None, Some(&second)).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn mqtt_meter_accepts_only_whole_telegrams_and_resubscribes() {
        use wrath_adapter_mqtt::MockMqttBroker;
        use wrath_adapter_sdk::TestHarness;

        let broker = MockMqttBroker::new();
        let client = broker.connect_client();
        let id = client.client_id();
        let topic = "han/Raw";
        let config = SolarConfig::dsmr("127.0.0.1").unwrap();
        let app = mqtt_meter(config, topic.into(), move || client.clone()).unwrap();
        let harness = TestHarness::new();
        let _handle = harness.mount_app(app).await.unwrap();
        assert_eq!(broker.subscriptions_for(id), [topic.to_string()].into());
        let frame = |kwh| {
            let text = format!("/HAN\r\n1-0:1.8.0({kwh}*kWh)\r\n!");
            format!("{text}{:04X}\r\n", dsmr::crc16_arc(text.as_bytes()))
        };
        let other = frame(9);
        broker.publish_str("han/raw", &other, false);
        for junk in [r#"{"status":"ok"}"#, "ok", "/HAN", &other[..other.len()-3],
            &other[4..], &other.replace("9*kWh", "3*kWh"), &format!("{other}trailing")]
        {
            broker.publish_str(topic, junk, false);
        }
        broker.publish_str(topic, frame(11), false);
        let read = || harness.next_fact_matching(
            "/solar-dsmr/grid-import", SchemaName::parse("energy@1").unwrap(), Duration::from_secs(1)
        );
        assert_eq!(read().await.unwrap().payload["kwh"], 11.0);
        broker.simulate_reconnect(id);
        broker.publish_str(topic, frame(12), true);
        assert_eq!(read().await.unwrap().payload["kwh"], 12.0);

        // Synthetic frames 13 through 16 from the same /HAN fixture, compressed
        // together with zlib wbits=11 and Z_SYNC_FLUSH after each telegram.
        let packed = |encoded| {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let bytes = STANDARD.decode(encoded).unwrap();
            broker.publish_from_device(wrath_adapter_mqtt::MqttMessage::new(topic, bytes));
        };
        packed(concat!(
            "CAESOQkNAAAAAAAAABICUDEaKDhP0vdw9OPlMtQ1sDLUs9Az0DA01soOz9Dk5VJ0dHU04uUCAAAA",
            "//8gIBIjCQ4AAAAAAAAAEgJQMRoS0keXN4HJW7pamPByAQAAAP//ICAYAQ=="
        ));
        assert_eq!(read().await.unwrap().payload["kwh"], 13.0);
        assert_eq!(read().await.unwrap().payload["kwh"], 14.0);
        packed("CAISIgkPAAAAAAAAABICUDEaEcKQN4XJG7haWPJyAQAAAP//ICAYAQ==");
        assert_eq!(read().await.unwrap().payload["kwh"], 15.0);
        broker.simulate_reconnect(id);
        broker.publish_str(topic, frame(17), true);
        assert_eq!(read().await.unwrap().payload["kwh"], 17.0);
        packed("CAMSIgkQAAAAAAAAABICUDEaEcKQN4PJu7lauvByAQAAAP//ICAYAQ==");
        broker.publish_str(topic, frame(18), false);
        assert_eq!(read().await.unwrap().payload["kwh"], 18.0);
        harness.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn homekit_mdns_survives_lag_and_unsubscribes_on_either_close() {
        let (tx, lagged) = broadcast::channel(1);
        let sighting = |port| MdnsObservation::new(vec![], vec![], Some(port));
        tx.send(sighting(1)).unwrap();
        tx.send(sighting(2)).unwrap();
        let (feed, mut first) = mdns_observation_channel();
        let (other, mut second) = mdns_observation_channel();
        let a = tokio::spawn(forward_homekit_mdns(lagged, feed.clone()));
        let b = tokio::spawn(forward_homekit_mdns(tx.subscribe(), other));

        tokio::time::timeout(Duration::from_secs(1), async {
            assert_eq!(first.recv().await, Some(sighting(2)));
            tx.send(sighting(3)).unwrap();
            assert_eq!(first.recv().await, Some(sighting(3)));
            assert_eq!(second.recv().await, Some(sighting(3)));
            // A saturated SDK feed cannot hold up the other controller.
            for _ in 0..feed.max_capacity() {
                feed.try_send(sighting(4)).unwrap();
            }
            tx.send(sighting(5)).unwrap();
            assert_eq!(second.recv().await, Some(sighting(5)));
            assert_eq!(first.capacity(), 0);
            drop(first);
            a.await.unwrap();
            assert_eq!(tx.receiver_count(), 1);
            drop(tx);
            b.await.unwrap();
            assert_eq!(second.recv().await, None);
        })
        .await
        .unwrap();
    }

    #[test]
    fn a_vault_key_is_called_missing_only_when_it_is_gone() {
        let dir = std::env::temp_dir().join(format!("wrath-vault-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("folder");
        let path = dir.join("vault.key");
        std::fs::write(&path, "the-key-that-sealed-it\n").expect("write");
        assert_eq!(vault_key_problem(&path, "the-key-that-sealed-it"), None);

        // Present, readable and well formed, but another key: not "missing".
        std::fs::write(&path, "another-key\n").expect("write");
        let wrong = vault_key_problem(&path, "the-key-that-sealed-it").expect("a problem");
        assert!(!wrong.contains("missing"), "{wrong}");
        assert!(wrong.contains("not the key that sealed the vault"), "{wrong}");

        // A folder where the key file should be: it can't be read, it is not missing.
        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("folder in its place");
        let unreadable = vault_key_problem(&path, "the-key-that-sealed-it").expect("a problem");
        assert!(!unreadable.contains("missing"), "{unreadable}");
        assert!(unreadable.contains("can't be read"), "{unreadable}");

        std::fs::remove_dir(&path).expect("remove");
        let gone = vault_key_problem(&path, "the-key-that-sealed-it").expect("a problem");
        assert!(gone.contains("is missing"), "{gone}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn the_sun_is_ticked_on_the_first_schedule_it_listens_to() {
        let schedule = |name: &str| crate::config::ClockScheduleConfig {
            name: name.to_string(),
            interval_ms: Some(60_000),
            emit_on_start: false,
        };
        let schedules = [schedule("minute"), schedule("sun-poll")];
        assert_eq!(
            first_schedule_matching("/adapters/clock/**", &schedules).as_deref(),
            Some("minute")
        );
        assert_eq!(
            first_schedule_matching("/adapters/clock/sun-poll", &schedules).as_deref(),
            Some("sun-poll")
        );
        assert_eq!(first_schedule_matching("/adapters/clock/hourly", &schedules), None);
        assert_eq!(first_schedule_matching("/adapters/clock/**", &[]), None);
    }

    #[tokio::test]
    async fn dev_delegation_survives_a_failed_owner_and_reclaims_revoked_slots() {
        let bus = EventBus::new("local-delegation");
        let agents = DevAgents::start(bus.clone());
        let grants = bus.grants();
        let invalid = PrincipalId::new("/principals/unknown").unwrap();
        grants.register_household(invalid.clone(), PrincipalRole::Guest);
        for grant in PrincipalRole::Guest.default_grants(&invalid) {
            grants.add_grant(grant).unwrap();
        }
        assert!(agents.for_owner(invalid).await.is_none());
        let mut owners = Vec::new();
        for n in 0..33 {
            let owner = PrincipalId::new(format!("/principals/member{n}")).unwrap();
            grants.register_household(owner.clone(), PrincipalRole::Family);
            for grant in PrincipalRole::Family.default_grants(&owner) {
                grants.add_grant(grant).unwrap();
            }
            owners.push(owner);
        }
        for owner in &owners[..32] {
            assert!(agents.for_owner(owner.clone()).await.is_some(), "{owner}");
        }
        assert!(agents.for_owner(owners[32].clone()).await.is_none());
        grants.revoke_all_for_principal(&owners[0], &PrincipalId::root()).unwrap();
        assert!(agents.for_owner(owners[32].clone()).await.is_some());
        assert!(agents.for_owner(owners[0].clone()).await.is_none());
    }

    fn setup_step_denies(grants: &GrantTable, principal: &PrincipalId) -> usize {
        grants
            .list_for_principal(principal)
            .iter()
            .filter(|grant| {
                grant.action == BusAction::Receive
                    && grant.effect == GrantEffect::Deny
                    && grant.schema == SchemaPattern::Exact(wrath_adapter_setup::schema_flow_step())
            })
            .count()
    }

    /// S1-21: every Adapter principal leaves the guarded start with a monotone
    /// `Deny Receive` on `setup.flow.step@1`, and repeating the install is a no-op.
    #[tokio::test]
    async fn guarded_start_denies_setup_step_receive_for_adapter_principal() {
        let bus = EventBus::new("guarded-start-bus");
        let supervisor = Supervisor::new(Arc::clone(&bus));
        let (clock, _driver) = build_clock_adapter(ClockConfig::new(Vec::new())).expect("clock");
        let expected = clock.manifest().principal.clone();

        let principal = start_guarded_root_adapter(
            &supervisor,
            bus.grants().as_ref(),
            clock as Arc<dyn Adapter>,
        )
        .expect("guarded start");

        assert_eq!(principal, expected);
        assert_eq!(setup_step_denies(bus.grants().as_ref(), &principal), 1);

        deny_setup_step_receive(bus.grants().as_ref(), &principal).expect("idempotent re-install");
        assert_eq!(setup_step_denies(bus.grants().as_ref(), &principal), 1);

        supervisor.shutdown_all();
    }

    /// The setup Adapter itself must keep receiving its own ephemeral steps.
    #[tokio::test]
    async fn setup_principal_is_never_denied_its_own_steps() {
        let bus = EventBus::new("setup-principal-bus");
        let grants = bus.grants().as_ref();
        let setup_principal = PrincipalId::new("/adapters/setup").expect("valid principal");

        deny_setup_step_receive(grants, &setup_principal).expect("skipped for setup");

        assert_eq!(setup_step_denies(grants, &setup_principal), 0);
        assert!(grants.list_for_principal(&setup_principal).is_empty());
    }

    /// Builds a daemon `[http]` section with one webhook and one poll target.
    fn http_section() -> crate::config::HttpSection {
        let mut section = crate::config::HttpSection {
            enabled: true,
            name: "http-unit".to_string(),
            owned_prefix: "/adapters/http-unit".to_string(),
            max_webhook_body_bytes: 4096,
            ..crate::config::HttpSection::default()
        };
        section.webhooks.push(crate::config::HttpWebhookSection {
            route_id: "doorbell".to_string(),
            thing_path: "/adapters/http-unit/doorbell".to_string(),
            secret: Some("unit-http-webhook-secret".to_string()),
            secret_handle: Some("secret://http/doorbell".to_string()),
            replay_window_secs: Some(300),
            mapping: crate::config::HttpMappingSection {
                schema: "doorbell.ring@1".to_string(),
                fields: [("event".to_string(), "event".to_string())]
                    .into_iter()
                    .collect(),
                ..crate::config::HttpMappingSection::default()
            },
            ..crate::config::HttpWebhookSection::default()
        });
        section
            .poll_targets
            .push(crate::config::HttpPollTargetSection {
                name: "weather".to_string(),
                url: "https://192.0.2.60/weather.json".to_string(),
                thing_path: "/adapters/http-unit/weather".to_string(),
                every_n_ticks: 5,
                mapping: crate::config::HttpMappingSection {
                    schema: "weather.reading@1".to_string(),
                    fields: [("temperature".to_string(), "current.temp_c".to_string())]
                        .into_iter()
                        .collect(),
                    optional_fields: vec!["temperature".to_string()],
                    ..crate::config::HttpMappingSection::default()
                },
                ..crate::config::HttpPollTargetSection::default()
            });
        section
    }

    /// The unified HTTP Adapter is built from the daemon `[http]` section and started
    /// under the same guarded root path as every other built-in Adapter.
    #[tokio::test]
    async fn http_adapter_is_built_and_started_from_the_daemon_section() {
        let bus = EventBus::new("http-adapter-bus");
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let adapter = build_http_adapter(&http_section()).expect("build http adapter");
        let manifest = adapter.manifest().clone();
        assert_eq!(manifest.name, "http-unit");
        assert_eq!(
            manifest.principal,
            PrincipalId::new("/adapters/http-unit").expect("valid principal")
        );
        assert_eq!(manifest.owned_prefix.as_str(), "/adapters/http-unit");
        // Every Event this Adapter produces is tainted, so the guard applies downstream.
        assert_eq!(manifest.principal_kind, PrincipalKind::ExternalUntrusted);
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|schema| schema.as_str() == "doorbell.ring@1"));
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|schema| schema.as_str() == "weather.reading@1"));
        // Poll targets make the Adapter accept `clock.tick@1`.
        assert!(manifest
            .schemas_accepted
            .iter()
            .any(|schema| schema.as_str() == "clock.tick@1"));

        let principal = start_guarded_root_adapter(
            &supervisor,
            bus.grants().as_ref(),
            Arc::clone(&adapter) as Arc<dyn Adapter>,
        )
        .expect("guarded start");
        assert_eq!(principal, manifest.principal);
        assert_eq!(setup_step_denies(bus.grants().as_ref(), &principal), 1);

        supervisor.shutdown_all();
    }

    #[tokio::test]
    async fn presence_requires_the_webhook_key_under_its_own_vault_owner() {
        use wrath_adapter_sdk::TestHarness;
        use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};

        let section = crate::config::PresenceSection {
            enabled: true,
            people: vec!["resident".into()],
            webhook_secrets: [("resident".into(), "secret://resident-key".into())].into(),
            ..Default::default()
        };
        let harness = TestHarness::new();
        let vault = Arc::new(VaultStore::in_memory());
        let start = || start_presence_adapter(
            harness.supervisor(), harness.bus().grants().as_ref(), &section, Some(&vault),
        );
        assert!(start().is_err());
        vault.put(SecretEntry::new(
            PrincipalId::new("/adapters/presence").unwrap(), "resident-key", Vec::new(),
            SecretKind::StaticToken, SecretValue::from_utf8("example-signing-key-at-least-32-bytes"), None,
        )).unwrap();
        start().expect("resolves the key before validating its length");
        harness.supervisor().shutdown_all();
    }

    /// An alarm section with a Vault-backed PIN slot and a PIN required to disarm must resolve
    /// the slot and start cleanly, rather than booting a panel no one can disarm.
    #[tokio::test]
    async fn alarm_adapter_starts_with_a_vault_backed_pin_slot() {
        use wrath_adapter_alarm::{
            alarm_control, alarm_event, security_system, security_system_request,
        };
        use wrath_adapter_sdk::TestHarness;
        use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};

        let section = crate::config::AlarmSection {
            enabled: true,
            name: "unit-alarm".to_string(),
            owned_prefix: "/security".to_string(),
            require_pin_to_disarm: true,
            users: vec![crate::config::AlarmUserSection {
                slot_id: "1".to_string(),
                name: Some("Resident".to_string()),
                pin_secret_handle: Some("secret://alarm-user-1".to_string()),
                ..crate::config::AlarmUserSection::default()
            }],
            ..crate::config::AlarmSection::default()
        };

        let vault = Arc::new(VaultStore::in_memory());
        vault
            .put(SecretEntry::new(
                PrincipalId::new("/adapters/unit-alarm").expect("valid principal"),
                "alarm-user-1",
                Vec::new(),
                SecretKind::StaticToken,
                SecretValue::from_utf8("1234"),
                None,
            ))
            .expect("seal the test PIN");

        let harness = TestHarness::new();
        let principal = PrincipalId::new("/adapters/unit-alarm").expect("valid principal");
        harness
            .mount_critical_thing(
                "/security/panel",
                vec![security_system(), alarm_event()],
                vec![security_system_request(), alarm_control()],
            )
            .expect("pre-mount the critical alarm panel");
        for schema in [security_system(), alarm_event()] {
            harness
                .pin_adapter_critical_thing(&principal, "/security/panel", schema)
                .expect("pin the alarm panel before start");
        }

        start_alarm_adapter(
            harness.supervisor(),
            harness.bus().grants().as_ref(),
            &section,
            Some(&vault),
        )
        .await
        .expect("the alarm adapter starts with a resolved PIN slot");
        harness.supervisor().shutdown_all();
    }

    /// Two cameras added together from the app, each with its own password: each camera's
    /// connection carries its own sign-in to its own address, and never the other's.
    #[test]
    fn each_camera_signs_in_only_to_its_own_address_with_its_own_password() {
        use std::collections::{BTreeMap, BTreeSet};
        use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};

        let cidrs = vec!["192.168.0.0/16".to_string()];
        let spec = crate::catalog::spec("camera").expect("camera form");
        let values: serde_json::Map<String, serde_json::Value> = serde_json::from_value(serde_json::json!({"devices": [
            {"name": "Porch", "host": "192.168.1.80", "username": "porch-user", "password": "porch-password"},
            {"name": "Garden", "host": "192.168.1.81", "port": 2020, "username": "garden-user", "password": "garden-password"}]}))
        .expect("values");
        let checked = crate::catalog::validate_values(
            &spec,
            &values,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &crate::catalog::FormContext { local_cidrs: &cidrs, serial_ports: &[] },
        )
        .expect("the form is accepted");

        // Seal each password where the app seals it.
        let vault = Arc::new(VaultStore::in_memory());
        let mut handles = BTreeMap::new();
        for key in checked.secrets.keys() {
            let target = crate::catalog::secret_target("camera", key).expect("a vault place");
            let value = crate::catalog::secret_value(&spec, key, &checked).expect("a value");
            vault
                .put(SecretEntry::new(
                    PrincipalId::new(&target.owner).expect("owner"),
                    target.name.clone(),
                    Vec::new(),
                    SecretKind::StaticToken,
                    SecretValue::from_utf8(value.as_str()),
                    None,
                ))
                .expect("sealed");
            handles.insert(key.clone(), target.handle);
        }
        let ctx = crate::catalog::SectionContext {
            data_dir: std::path::Path::new("/var/lib/wrath"),
            local_cidrs: &cidrs,
            current_homekit_ip: None,
            watch_only: false,
        };
        let section = crate::catalog::build_section("camera", &checked, &handles, true, &ctx).expect("section");
        let file = crate::catalog::render_managed_file("camera", section, &std::collections::BTreeMap::new());
        let config = DaemonConfig::from_toml_str(&format!(
            "[daemon]\ndata_dir = \"/tmp/camera-test\"\nstate_db = \"/tmp/camera-test/state.db\"\n[vault]\nenabled = true\npath = \"/tmp/camera-test/vault.bin\"\n{file}"
        ))
        .unwrap_or_else(|err| panic!("{err}\n{file}"));
        let cameras = &config.camera.as_ref().expect("cameras").cameras;
        assert_eq!(cameras.len(), 2);

        let signed: Vec<(String, Option<String>, Option<String>)> = cameras
            .iter()
            .map(|camera| {
                let onvif = camera_onvif_config(camera, Some(&vault))
                    .expect("valid")
                    .expect("each camera resolves its own sign-in");
                (
                    onvif.device_service_url.authority().to_string(),
                    onvif.username.clone(),
                    onvif.password.clone(),
                )
            })
            .collect();
        assert_eq!(
            signed,
            [
                ("192.168.1.80".to_string(), Some("porch-user".to_string()), Some("porch-password".to_string())),
                ("192.168.1.81:2020".to_string(), Some("garden-user".to_string()), Some("garden-password".to_string())),
            ]
        );
    }

    /// A camera set up by hand with a flat `secret://` password keeps finding it where it
    /// always did, under the one camera's old name.
    #[test]
    fn a_camera_without_a_name_finds_its_password_where_it_always_did() {
        use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};
        let vault = Arc::new(VaultStore::in_memory());
        vault
            .put(SecretEntry::new(
                PrincipalId::new("/adapters/wrath-adapter-camera").expect("owner"),
                "door-camera",
                Vec::new(),
                SecretKind::StaticToken,
                SecretValue::from_utf8("door-password"),
                None,
            ))
            .expect("sealed");
        let camera = crate::config::CameraDevice {
            path: "/cameras/door".to_string(),
            source_id: "door".to_string(),
            proxy_base: "http://127.0.0.1:8081".to_string(),
            device_service_url: "https://192.168.1.82/onvif/device_service".to_string(),
            username: Some("door-user".to_string()),
            password: Some("secret://door-camera".to_string()),
            secret_handle: Some("secret://camera-credential".to_string()),
            ..crate::config::CameraDevice::default()
        };
        let onvif = camera_onvif_config(&camera, Some(&vault)).expect("valid").expect("resolves");
        assert_eq!(onvif.password.as_deref(), Some("door-password"));
    }

    /// An unparsable schema name or path in the `[http]` section fails the build
    /// instead of silently starting an Adapter that can never register its Things.
    #[test]
    fn http_adapter_build_fails_closed_on_invalid_sections() {
        let mut bad_schema = http_section();
        bad_schema.webhooks[0].mapping.schema = "unversioned".to_string();
        assert!(build_http_adapter(&bad_schema).is_err());

        let mut bad_path = http_section();
        bad_path.poll_targets[0].thing_path = "relative".to_string();
        assert!(build_http_adapter(&bad_path).is_err());

        let mut bad_glob = http_section();
        bad_glob.clock_glob = "not-a-glob/**".to_string();
        assert!(build_http_adapter(&bad_glob).is_err());
    }

    /// Clean daemon shutdown must cancel `watch_soft_parts` before stopping adapters so
    /// slow-stopping adapters never cause false "stopped unexpectedly" warnings on soft parts.
    #[tokio::test]
    async fn clean_shutdown_emits_no_stopped_unexpectedly_warnings() {
        struct SlowStoppingAdapter {
            manifest: AdapterManifest,
        }

        #[async_trait]
        impl Adapter for SlowStoppingAdapter {
            fn manifest(&self) -> &AdapterManifest {
                &self.manifest
            }

            async fn run(
                &self,
                _ctx: wrath_core::AdapterContext,
                mut shutdown: watch::Receiver<bool>,
            ) -> Result<(), CoreError> {
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
                // Outlast the 500ms watch_soft_parts tick while recorder/clock/flows have already stopped.
                tokio::time::sleep(Duration::from_millis(750)).await;
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("wrath-clean-shutdown-race-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let toml = format!(
            concat!(
                "[daemon]\n",
                "bus_id = \"shutdown-race\"\n",
                "bind_addr = \"127.0.0.1:0\"\n",
                "data_dir = \"{0}\"\n",
                "state_db = \"{0}/state.db\"\n",
                "root_token = \"${{WRATH_SHUTDOWN_RACE_TOKEN}}\"\n\n",
                "[recorder]\n",
                "enabled = true\n\n",
                "[clock]\n",
                "enabled = true\n",
            ),
            dir.display()
        );
        let config = crate::config::DaemonConfig::from_toml_str_with_env(&toml, |name| {
            (name == "WRATH_SHUTDOWN_RACE_TOKEN")
                .then(|| "wrath_shutdown_race_token_0123456789".to_string())
        })
        .expect("valid config");
        let daemon = DaemonRuntime::start(config).await.expect("daemon starts");
        let watcher = daemon.integration_watcher();

        let slow = Arc::new(SlowStoppingAdapter {
            manifest: AdapterManifest {
                name: "slow-stopper".to_string(),
                version: "0.1.0".to_string(),
                principal: PrincipalId::new("/adapters/slow-stopper").expect("principal"),
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: WrathPath::new("/adapters/slow-stopper").expect("prefix"),
                is_policy_adapter: false,
                schemas_emitted: Vec::new(),
                schemas_accepted: Vec::new(),
                bus_grants: Vec::new(),
                sandbox: Vec::new(),
            },
        });
        daemon
            .supervisor()
            .start_root_adapter(slow as Arc<dyn Adapter>)
            .expect("start slow stopper");
        // Wait until just before the next 500ms watch_soft_parts tick so the tick lands
        // inside shutdown()'s supervisor teardown window.
        tokio::time::sleep(Duration::from_millis(470)).await;

        daemon.shutdown().await.expect("clean shutdown");

        let board = watcher.borrow();
        for part in ["recorder", "clock", "flows"] {
            if let Some(status) = board.get(part) {
                assert_ne!(
                    status.state,
                    IntegrationState::Failed,
                    "clean shutdown falsely marked soft part '{part}' failed: {:?}",
                    status.message
                );
                if let Some(message) = &status.message {
                    assert!(
                        !message.contains("stopped unexpectedly"),
                        "clean shutdown emitted false 'stopped unexpectedly' for '{part}': {message}"
                    );
                }
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
