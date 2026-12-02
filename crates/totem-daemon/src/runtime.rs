//! Daemon runtime: builds the bus, durable state, and every enabled built-in Adapter.
//!
//! [`DaemonRuntime::start`] returns a [`RunningDaemon`] only after the HTTP surface is
//! actually listening. Every other Adapter is started through the public
//! [`totem_core::Supervisor`] API, exactly like a third-party Adapter would be.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Request, State as AxumState};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;
use totem_adapter_aladdin::{build_aladdin_adapter, AladdinConfig};
use totem_adapter_clock::{build_clock_adapter, ClockConfig, ClockDriver, TickSchedule};
use totem_adapter_discovery::{
    DiscoveryAdapter, DiscoveryAdapterConfig, DiscoveryListener, UdpMdnsListener, UdpSsdpListener,
};
use totem_adapter_federation::{
    validate_federation_ws_url, FederationEdgeAdapter, FederationEdgeConfig, FederationHubAdapter,
    FederationHubConfig, PathPrefixMap, PeerMountRule,
};
use totem_adapter_flow::{FlowEngineAdapter, FlowEngineConfig, FlowSpec};
use totem_adapter_ha_bridge::{HaBridgeAdapter, HaBridgeConfig, SecretToken};
use totem_adapter_homekit::{
    Advertiser, FilePairingStore, HomeKitBridgeAdapter, HomeKitBridgeConfig, InMemoryAdvertiser,
    MdnsSdAdvertiser, PairingStore, UdpMdnsAdvertiser,
};
use totem_adapter_hue::{HueAdapter, HueAdapterConfig};
use totem_adapter_insteon::{InsteonAdapter, InsteonConfig, SerialPortTransport};
use totem_adapter_lutron::{build_lutron_tls_adapter, leap_tls_config, LutronConfig};
use totem_adapter_mqtt::{
    MqttAdapter, MqttAdapterConfig, MqttTransport, RumqttcConfig, RumqttcTransport,
};
use totem_adapter_recorder::{
    start_recorder, RecorderConfig, RecorderHandle, RecorderStorage, RetentionPolicy,
};
use totem_adapter_state::{
    restore_state_into_bus, StartupRestoreReport, StateAdapter, StateConfig, StateStorage,
    StateStore,
};
use totem_adapter_sun::{build_sun_adapter, SolarCoordinates, SunConfig};
use totem_adapter_vault::{
    DisabledOAuthRefresher, EgressBroker, EgressBrokerConfig, OAuthBroker, SystemDnsResolver,
    VaultAdapter, VaultStore,
};
use totem_core::{
    Adapter, AdapterManifest, AdapterStatus, BusAction, CoreError, EgressRule, EventBus, Grant,
    GrantEffect, GrantTable, GrantTarget, Path as TotemPath, PathGlob, PrincipalId, PrincipalKind,
    SandboxCapability, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use totem_protocol::ApiErrorResponse;
use totem_server::{build_router, generate_csprng_root_token, provision_root_token};
use tower::limit::ConcurrencyLimitLayer;
use zeroize::Zeroizing;

use crate::config::DaemonConfig;

/// Errors raised while assembling or shutting down a Totem node.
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
}

fn adapter_failed(adapter: &'static str, error: impl std::fmt::Display) -> DaemonError {
    DaemonError::Adapter {
        adapter,
        message: error.to_string(),
    }
}

/// A started Totem node owning the running bus, supervisor, and Adapters.
pub struct RunningDaemon {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    state_store: Arc<StateStore>,
    http_addr: SocketAddr,
    root_token: Zeroizing<String>,
    restore_report: StartupRestoreReport,
    clock_driver: Option<ClockDriver>,
    recorder_handle: Option<RecorderHandle>,
    critical_adapters: Vec<PrincipalId>,
    revocation_stop_tx: watch::Sender<bool>,
    revocation_task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningDaemon {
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

    /// Returns the actual address the HTTP/SSE surface bound to.
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Returns the root bearer token minted or supplied at startup.
    ///
    /// Never log this value. It is exposed only for the explicit
    /// `totemd run --print-root-token` path and embedded tests.
    pub fn root_token(&self) -> &str {
        self.root_token.as_str()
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

    /// Returns any critical Adapter that entered `Failed` or `Stopped` unexpectedly.
    pub fn failed_critical_adapters(&self) -> Vec<(PrincipalId, String)> {
        let mut failed = Vec::new();
        for principal in &self.critical_adapters {
            match self.supervisor.status(principal) {
                Some(AdapterStatus::Failed { message }) => {
                    failed.push((principal.clone(), message));
                }
                Some(AdapterStatus::Stopped) | None => {
                    failed.push((principal.clone(), "adapter stopped unexpectedly".to_string()));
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
        let _ = self.revocation_stop_tx.send(true);
        if let Some(handle) = self.revocation_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }

        let first_err = self.sync_state().err();
        self.supervisor.shutdown_all();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while self.supervisor.running_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Yield briefly so final blocking SQLite writes observe the shutdown signal.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let checkpoint_err = self.state_store.checkpoint_wal().err().map(DaemonError::from);
        if let Some(err) = first_err.or(checkpoint_err) {
            return Err(err);
        }
        Ok(())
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

/// Builder entry point for a Totem node.
pub struct DaemonRuntime;

impl DaemonRuntime {
    /// Validates `config` and starts every enabled Adapter.
    pub async fn start(config: DaemonConfig) -> Result<RunningDaemon, DaemonError> {
        config.validate()?;

        ensure_private_dir(&config.daemon.data_dir)?;
        if let Some(parent) = config
            .daemon
            .state_db
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            ensure_private_dir(parent)?;
        }

        let root_token = provision_root_bearer(&config)?;

        let state_store = Arc::new(StateStore::open(&StateStorage::SqliteFile(
            config.daemon.state_db.clone(),
        ))?);

        let bus = EventBus::new(config.daemon.bus_id.clone());
        let supervisor = Supervisor::new(Arc::clone(&bus));
        let mut rollback = StartupRollbackGuard::new(Arc::clone(&supervisor));

        // Restore persisted mounts, principals, Grants, and Flows BEFORE bootstrapping
        // root grants so root's grants cover all restored mounts cleanly (H2).
        let restore_report = restore_state_into_bus(state_store.as_ref(), bus.as_ref())?;
        bootstrap_root_grants(&bus)?;

        let mut critical_adapters: Vec<PrincipalId> = Vec::new();

        let state_adapter = Arc::new(StateAdapter::from_store(
            StateConfig::new(),
            Arc::clone(&state_store),
        )?);
        let state_principal = state_adapter.manifest().principal.clone();
        supervisor.start_root_adapter(Arc::clone(&state_adapter) as Arc<dyn Adapter>)?;
        wait_adapter_ready(
            &supervisor,
            &state_principal,
            state_adapter.wait_ready(),
            "state",
        )
        .await?;
        critical_adapters.push(state_principal);

        let mut clock_driver = None;
        let mut recorder_handle = None;

        if let Some(vault) = config.vault.as_ref().filter(|section| section.enabled) {
            let p = start_vault_adapter(&supervisor, vault)?;
            critical_adapters.push(p);
        }

        if let Some(recorder) = config.recorder.as_ref().filter(|section| section.enabled) {
            let handle = start_recorder_adapter(&supervisor, recorder, &config.daemon.data_dir)?;
            let rec_principal = handle.recorder_principal().clone();
            wait_adapter_ready(&supervisor, &rec_principal, handle.wait_ready(), "recorder")
                .await?;
            critical_adapters.push(rec_principal);
            recorder_handle = Some(handle);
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
            let (adapter, driver) = build_clock_adapter(ClockConfig::new(schedules))
                .map_err(|err| adapter_failed("clock", err))?;
            let clock_principal = adapter.manifest().principal.clone();
            supervisor.start_root_adapter(adapter as Arc<dyn Adapter>)?;
            wait_adapter_ready(&supervisor, &clock_principal, driver.wait_ready(), "clock").await?;
            clock_driver = Some(driver);
        }

        if let Some(sun) = config.sun.as_ref().filter(|section| section.enabled) {
            let coordinates = SolarCoordinates::new(sun.latitude, sun.longitude)
                .map_err(|err| adapter_failed("sun", err))?;
            let sun_config = SunConfig::new(coordinates)
                .with_clock_glob(sun.clock_glob.clone())
                .with_emit_on_start(sun.emit_on_start);
            let app = build_sun_adapter(sun_config).map_err(|err| adapter_failed("sun", err))?;
            supervisor.start_root_adapter(Arc::new(app) as Arc<dyn Adapter>)?;
        }

        if config.flows.enabled {
            let flow_principal =
                start_flow_adapter(&supervisor, &config.flows, &restore_report).await?;
            critical_adapters.push(flow_principal);
        }

        if let Some(bridge) = config.ha_bridge.as_ref().filter(|section| section.enabled) {
            start_ha_bridge_adapter(&supervisor, bridge)?;
        }

        if let Some(hue) = config.hue.as_ref().filter(|section| section.enabled) {
            start_hue_adapter(&supervisor, hue).await?;
        }

        if let Some(lutron) = config.lutron.as_ref().filter(|section| section.enabled) {
            start_lutron_adapter(&supervisor, lutron).await?;
        }

        if let Some(insteon) = config.insteon.as_ref().filter(|section| section.enabled) {
            start_insteon_adapter(&supervisor, insteon).await?;
        }

        if let Some(homekit) = config.homekit.as_ref().filter(|section| section.enabled) {
            start_homekit_adapter(&supervisor, homekit)?;
        }

        if let Some(mqtt) = config.mqtt.as_ref().filter(|section| section.enabled) {
            start_mqtt_adapter(&supervisor, mqtt)?;
        }

        if let Some(aladdin) = config.aladdin.as_ref().filter(|section| section.enabled) {
            start_aladdin_adapter(&supervisor, aladdin)?;
        }

        if let Some(discovery) = config.discovery.as_ref().filter(|section| section.enabled) {
            start_discovery_adapter(&supervisor, discovery)?;
        }

        if let Some(federation) = config.federation.as_ref() {
            start_federation_adapters(&supervisor, federation)?;
        }

        let http_adapter = Arc::new(DaemonHttpAdapter::new(
            config.daemon.bind_addr,
            Arc::clone(&bus),
            Arc::clone(&state_store),
            root_token.as_str(),
        )?);
        let http_principal = http_adapter.manifest().principal.clone();
        let mut bound_addr = http_adapter.bound_addr_watcher();
        supervisor.start_root_adapter(Arc::clone(&http_adapter) as Arc<dyn Adapter>)?;
        let http_addr =
            wait_for_bound_addr(&supervisor, &http_principal, &mut bound_addr, "http").await?;
        critical_adapters.push(http_principal);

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
            root_token,
            restore_report,
            clock_driver,
            recorder_handle,
            critical_adapters,
            revocation_stop_tx,
            revocation_task: Some(revocation_task),
        })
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

fn provision_root_bearer(config: &DaemonConfig) -> Result<Zeroizing<String>, DaemonError> {
    let token = if let Some(token) = config.daemon.root_token.as_deref() {
        let provisioned =
            provision_root_token(Some(token), None, false).map_err(DaemonError::Startup)?;
        provisioned.token
    } else if let Some(path) = config.daemon.root_token_file.as_deref() {
        let provisioned =
            provision_root_token(None, Some(path), false).map_err(DaemonError::Startup)?;
        provisioned.token
    } else {
        generate_csprng_root_token().map_err(DaemonError::Startup)?
    };
    if token.starts_with("totem_cap_") {
        return Err(DaemonError::Startup(
            "root token must not begin with 'totem_cap_'".to_string(),
        ));
    }
    Ok(Zeroizing::new(token))
}

fn bootstrap_root_grants(bus: &Arc<EventBus>) -> Result<(), DaemonError> {
    let grants = bus.grants();
    grants.register_principal(
        PrincipalId::root(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );

    let actions = [
        BusAction::Emit,
        BusAction::Receive,
        BusAction::Request,
        BusAction::Spawn,
        BusAction::Mount,
        BusAction::Approve,
        BusAction::RegisterSchema,
    ];
    for action in actions {
        let grant = Grant::new(
            PrincipalId::root(),
            action,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        );
        grants.add_grant(grant)?;
    }
    Ok(())
}

fn start_vault_adapter(
    supervisor: &Arc<Supervisor>,
    vault: &crate::config::VaultSection,
) -> Result<PrincipalId, DaemonError> {
    let passphrase = vault
        .passphrase
        .as_deref()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
            adapter_failed(
                "vault",
                "vault.passphrase is required when Vault is enabled (refusing in-memory fallback)",
            )
        })?;
    let vault_store = VaultStore::encrypted_file(vault.path.clone(), passphrase.as_bytes())
        .map_err(|err| adapter_failed("vault", err))?;
    let vault_store = Arc::new(vault_store);
    let oauth = Arc::new(OAuthBroker::new(
        Arc::clone(&vault_store),
        Arc::new(DisabledOAuthRefresher),
    ));
    let egress = Arc::new(EgressBroker::with_components(
        Arc::clone(&vault_store),
        Arc::clone(&oauth),
        Arc::new(SystemDnsResolver),
        EgressBrokerConfig::default(),
    ));
    let adapter = Arc::new(VaultAdapter::new(vault_store, oauth, egress));
    let principal = adapter.manifest().principal.clone();
    supervisor.start_root_adapter(adapter as Arc<dyn Adapter>)?;
    Ok(principal)
}

fn start_recorder_adapter(
    supervisor: &Arc<Supervisor>,
    recorder: &crate::config::RecorderSection,
    data_dir: &FsPath,
) -> Result<RecorderHandle, DaemonError> {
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
        .with_query_principal_allowed(PrincipalId::root());
    start_recorder(supervisor, config).map_err(|err| adapter_failed("recorder", err))
}

async fn start_flow_adapter(
    supervisor: &Arc<Supervisor>,
    flows: &crate::config::FlowsSection,
    restore_report: &StartupRestoreReport,
) -> Result<PrincipalId, DaemonError> {
    let mut merged: BTreeMap<String, FlowSpec> = BTreeMap::new();
    for flow in &restore_report.flows {
        merged.insert(flow.id.clone(), flow.clone());
    }
    for flow in &flows.definitions {
        merged.insert(flow.id.clone(), flow.clone());
    }

    let config = FlowEngineConfig::new()
        .with_initial_flows(merged.into_values().collect())
        .with_max_concurrent_requests(flows.max_concurrent_requests)
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
        .with_manager(PrincipalId::root());
    let adapter =
        Arc::new(FlowEngineAdapter::new(config).map_err(|err| adapter_failed("flow", err))?);
    let principal = adapter.manifest().principal.clone();
    supervisor.start_root_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)?;
    wait_adapter_ready(supervisor, &principal, adapter.wait_ready(), "flow").await?;
    Ok(principal)
}

fn start_ha_bridge_adapter(
    supervisor: &Arc<Supervisor>,
    bridge: &crate::config::HaBridgeSection,
) -> Result<(), DaemonError> {
    let token = SecretToken::from_token("secret://ha-bridge-token", bridge.token.clone());
    let mut config = HaBridgeConfig::new(bridge.ws_url.clone(), token)
        .with_owned_prefix(TotemPath::new(&bridge.owned_prefix)?);
    if !bridge.allowed_cidrs.is_empty() {
        config = config.with_egress(EgressRule::LocalOnly {
            cidrs: bridge.allowed_cidrs.clone(),
        });
    }
    let adapter =
        HaBridgeAdapter::try_new(config).map_err(|err| adapter_failed("ha-bridge", err))?;
    supervisor.start_root_adapter(Arc::new(adapter) as Arc<dyn Adapter>)?;
    Ok(())
}

async fn start_hue_adapter(
    supervisor: &Arc<Supervisor>,
    hue: &crate::config::HueSection,
) -> Result<(), DaemonError> {
    let mut config = HueAdapterConfig::new(hue.base_url.clone(), hue.application_key.clone())
        .with_owned_prefix(hue.owned_prefix.clone());
    if !hue.allowed_cidrs.is_empty() {
        config = config.with_allowed_cidrs(hue.allowed_cidrs.clone());
    }
    if let Some(path) = hue.pinned_ca_pem_path.as_ref() {
        let pem = tokio::fs::read(path).await?;
        config = config.with_pinned_ca_pem(pem);
    }
    let adapter = HueAdapter::build(config).map_err(|err| adapter_failed("hue", err))?;
    supervisor.start_root_adapter(adapter.app() as Arc<dyn Adapter>)?;
    Ok(())
}

async fn start_lutron_adapter(
    supervisor: &Arc<Supervisor>,
    lutron: &crate::config::LutronSection,
) -> Result<(), DaemonError> {
    let ca = tokio::fs::read(&lutron.ca_cert_path).await?;
    let cert = tokio::fs::read(&lutron.client_cert_path).await?;
    let key = tokio::fs::read(&lutron.client_key_path).await?;
    let tls = leap_tls_config(
        lutron.host.as_str(),
        lutron.server_name.clone(),
        ca,
        cert,
        key,
    );
    let mut config = LutronConfig::default().with_prefix(lutron.owned_prefix.clone());
    if !lutron.allowed_cidrs.is_empty() {
        config = config.with_egress_cidrs(lutron.allowed_cidrs.clone());
    }
    let app = build_lutron_tls_adapter(config, tls).map_err(|err| adapter_failed("lutron", err))?;
    supervisor.start_root_adapter(app as Arc<dyn Adapter>)?;
    Ok(())
}

async fn start_insteon_adapter(
    supervisor: &Arc<Supervisor>,
    insteon: &crate::config::InsteonSection,
) -> Result<(), DaemonError> {
    let transport = SerialPortTransport::open_plm(&insteon.serial_port)
        .map_err(|err| adapter_failed("insteon", err))?;
    let config = InsteonConfig {
        owned_prefix: insteon.owned_prefix.clone(),
        hardware_spec: format!("serial:{}", insteon.serial_port),
        device_paths: insteon.devices.clone(),
        poll_initial_status: insteon.poll_initial_status,
        ..InsteonConfig::default()
    };
    let adapter =
        InsteonAdapter::build(transport, config).map_err(|err| adapter_failed("insteon", err))?;
    supervisor.start_root_adapter(adapter.app() as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_homekit_adapter(
    supervisor: &Arc<Supervisor>,
    homekit: &crate::config::HomeKitSection,
) -> Result<(), DaemonError> {
    let pairing_store = FilePairingStore::load_or_create(
        &homekit.pairing_store_path,
        None,
        homekit.setup_code.clone(),
    )
    .map_err(|err| adapter_failed("homekit", err))?;
    let pairing_store: Arc<dyn PairingStore> = Arc::new(pairing_store);

    let advertiser: Arc<dyn Advertiser> = if homekit.advertise_mdns {
        match MdnsSdAdvertiser::new() {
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
        ..HomeKitBridgeConfig::default()
    };
    let adapter = HomeKitBridgeAdapter::new(homekit.bind_addr, config, pairing_store, advertiser);
    supervisor.start_root_adapter(Arc::new(adapter) as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_mqtt_adapter(
    supervisor: &Arc<Supervisor>,
    mqtt: &crate::config::MqttSection,
) -> Result<(), DaemonError> {
    let mut transport_config =
        RumqttcConfig::new(mqtt.client_id.clone(), mqtt.host.clone(), mqtt.port);
    if let (Some(username), Some(password)) = (mqtt.username.clone(), mqtt.password.clone()) {
        transport_config = transport_config.with_credentials(username, password);
    }
    let transport: Arc<dyn MqttTransport> = Arc::new(RumqttcTransport::connect(transport_config));

    let egress = if mqtt.allowed_cidrs.is_empty() {
        MqttAdapterConfig::default().egress
    } else {
        EgressRule::LocalOnly {
            cidrs: mqtt.allowed_cidrs.clone(),
        }
    };
    let config = MqttAdapterConfig {
        owned_prefix: TotemPath::new(&mqtt.owned_prefix)?,
        discovery_prefix: mqtt.discovery_prefix.clone(),
        egress,
        ..MqttAdapterConfig::default()
    };
    let adapter = MqttAdapter::new(config, transport);
    supervisor.start_root_adapter(Arc::new(adapter) as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_aladdin_adapter(
    supervisor: &Arc<Supervisor>,
    aladdin: &crate::config::AladdinSection,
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
    let config = AladdinConfig::new(
        aladdin.api_base_url.clone(),
        aladdin.secret_handle.clone(),
        egress,
    )
    .map_err(|err| adapter_failed("aladdin", err))?
    .with_clock_glob(aladdin.clock_glob.clone());
    let config = config
        .with_initial_doors(aladdin.initial_doors.clone())
        .map_err(|err| adapter_failed("aladdin", err))?;
    let app = build_aladdin_adapter(config).map_err(|err| adapter_failed("aladdin", err))?;
    supervisor.start_root_adapter(Arc::new(app) as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_discovery_adapter(
    supervisor: &Arc<Supervisor>,
    discovery: &crate::config::DiscoverySection,
) -> Result<(), DaemonError> {
    let mut listeners: Vec<Arc<dyn DiscoveryListener>> = Vec::new();
    if discovery.mdns {
        match UdpMdnsListener::bind_multicast("mdns", Ipv4Addr::UNSPECIFIED) {
            Ok(listener) => listeners.push(Arc::new(listener)),
            Err(err) => {
                tracing::warn!(error = %err, "mDNS discovery listener unavailable; continuing without it");
            }
        }
    }
    if discovery.ssdp {
        match UdpSsdpListener::bind_multicast("ssdp", Ipv4Addr::UNSPECIFIED) {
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
    supervisor.start_root_adapter(Arc::new(adapter) as Arc<dyn Adapter>)?;
    Ok(())
}

fn start_federation_adapters(
    supervisor: &Arc<Supervisor>,
    federation: &crate::config::FederationSection,
) -> Result<(), DaemonError> {
    if let Some(hub) = federation.hub.as_ref().filter(|section| section.enabled) {
        let mut config = FederationHubConfig::default().with_ws_path(hub.ws_path.clone());
        for peer in &hub.peers {
            let principal = PrincipalId::new(&peer.principal)?;
            let mount = TotemPath::new(&peer.mount_prefix)?;
            let mut rule = if peer.trusted {
                PeerMountRule::paired_mount(mount.clone())
            } else {
                PeerMountRule::untrusted_mount(mount.clone())
            };
            if let Some(remote) = peer.remote_prefix.as_deref() {
                rule.path_map = PathPrefixMap::new(mount, TotemPath::new(remote)?);
            }
            config.peer_rules.insert(principal, rule);
        }
        let adapter = FederationHubAdapter::new(hub.bind_addr, config);
        supervisor.start_root_adapter(Arc::new(adapter) as Arc<dyn Adapter>)?;
    }

    if let Some(edge) = federation.edge.as_ref().filter(|section| section.enabled) {
        validate_federation_ws_url(&edge.hub_url, false)
            .map_err(|err| adapter_failed("federation-edge", err))?;
        let path_map = PathPrefixMap::parse(&edge.local_prefix, &edge.remote_prefix)?;
        let config = FederationEdgeConfig::new(path_map);
        let adapter =
            FederationEdgeAdapter::new(edge.hub_url.clone(), edge.bearer_token.clone(), config);
        supervisor.start_root_adapter(Arc::new(adapter) as Arc<dyn Adapter>)?;
    }

    Ok(())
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

#[derive(Clone)]
struct HttpAuthState {
    grants: Arc<GrantTable>,
    store: Arc<StateStore>,
    root_token_sha256: [u8; 32],
}

impl HttpAuthState {
    fn root_matches(&self, bearer: &str) -> bool {
        let digest = Sha256::digest(bearer.as_bytes());
        bool::from(digest.as_slice().ct_eq(&self.root_token_sha256[..]))
    }
}

/// HTTP + SSE surface implemented as a normal Adapter over the public `AdapterContext`.
///
/// The router itself comes from `totem_server::build_router`. This layer only translates
/// the two human-facing bearer forms (the root token and a durable principal token)
/// into the short-lived `StreamCapabilityToken` the router already understands.
pub struct DaemonHttpAdapter {
    manifest: AdapterManifest,
    bind_addr: SocketAddr,
    grants: Arc<GrantTable>,
    store: Arc<StateStore>,
    root_token_sha256: [u8; 32],
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
}

impl DaemonHttpAdapter {
    fn new(
        bind_addr: SocketAddr,
        bus: Arc<EventBus>,
        store: Arc<StateStore>,
        root_token: &str,
    ) -> Result<Self, CoreError> {
        let principal = PrincipalId::new("/adapters/http-daemon")?;
        let owned_prefix = TotemPath::new("/adapters/http-daemon")?;
        let manifest = AdapterManifest {
            name: "totem-daemon-http".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::adapter_health()],
            schemas_accepted: Vec::new(),
            bus_grants: Vec::new(),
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
            grants: Arc::clone(bus.grants()),
            store,
            root_token_sha256,
            bound_addr_tx,
            bound_addr_rx,
        })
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
        ctx: totem_core::AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let listener = TcpListener::bind(self.bind_addr).await.map_err(|err| {
            CoreError::Adapter(format!("failed to bind {}: {err}", self.bind_addr))
        })?;
        if let Ok(addr) = listener.local_addr() {
            let _ = self.bound_addr_tx.send(Some(addr));
        }

        let auth_state = HttpAuthState {
            grants: Arc::clone(&self.grants),
            store: Arc::clone(&self.store),
            root_token_sha256: self.root_token_sha256,
        };
        let router = build_router(ctx)
            .layer(from_fn_with_state(auth_state, authorize_request))
            .layer(ConcurrencyLimitLayer::new(256));

        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                loop {
                    if *shutdown.borrow() {
                        break;
                    }
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .map_err(|err| CoreError::Adapter(format!("http server terminated: {err}")))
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

    if !state.grants.is_principal_registered(&record.principal) {
        state.grants.register_principal(
            record.principal.clone(),
            record.kind,
            record.subscriber_class,
        );
    }
    // Sync persisted grants onto the live GrantTable for principals minted while
    // the daemon was already running so `totemd principal mint` takes effect immediately (H1).
    if !state.grants.has_any_grants(&record.principal) {
        let now = chrono::Utc::now();
        for grant in persisted_grants {
            if !grant.is_expired(now) {
                let _ = state.grants.add_grant(grant);
            }
        }
    }
    Some(record.principal)
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ApiErrorResponse {
            code: "unauthorized".to_string(),
            message: "invalid or revoked bearer token".to_string(),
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
    if bearer.starts_with("totem_cap_") {
        return next.run(request).await;
    }

    let principal = if state.root_matches(&bearer) {
        Some(PrincipalId::root())
    } else if bearer.starts_with("totem_p_") {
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
