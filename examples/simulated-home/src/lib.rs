//! `simulated-home`: a fully local, deterministic simulated Wrath house.
//!
//! One process boots a real `wrath-core` [`EventBus`](wrath_core::EventBus) and
//! [`Supervisor`](wrath_core::Supervisor) with three adapters:
//!
//! 1. [`SimulatedHouseAdapter`] — ~18 simulated devices across five generic rooms plus two
//!    extra Things (weather, energy), emitting retained Facts on a timer and answering every
//!    writable request schema in the agreed Wrath <-> HAP contract.
//! 2. `wrath-adapter-homekit`'s `HomeKitBridgeAdapter` — a live HAP-IP bridge using the
//!    adapter's own contract projection registry, an in-memory pairing store and a
//!    selectable mDNS advertiser.
//! 3. `wrath-server`'s `ServerAdapter` — the HTTP + SSE API on loopback with a bearer token.
//!
//! Nothing here reaches the public internet, nothing is written to disk, and no personal
//! data appears anywhere: the only room names are Living Room, Kitchen, Bedroom, Garage and
//! Patio, and the only addresses are loopback.

pub mod adapter;
pub mod cli;
pub mod devices;
pub mod schemas;
pub mod setup;
pub mod simulation;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::watch;
use wrath_adapter_flow::{
    EmitAction, FilterPredicate, FlowEngineAdapter, FlowEngineConfig, FlowSpec, TransformSpec,
    TriggerRoute,
};
use wrath_adapter_homekit::setup_uri::SetupPayload;
use wrath_adapter_homekit::{
    Advertiser, HomeKitBridgeAdapter, HomeKitBridgeConfig, InMemoryAdvertiser,
    InMemoryPairingStore, MdnsSdAdvertiser, PairingStore, PairingStoreError,
};
use wrath_core::{
    Adapter, BusAction, CoreError, DeliveryClass, EventBus, Grant, GrantEffect, GrantTarget,
    Path, PathGlob, PrincipalId, Route, RouteFilter, SchemaName, SchemaPattern, SubscriberClass,
    Supervisor,
};
use wrath_server::{generate_csprng_root_token, provision_root_token, ServerAdapter};

pub use adapter::{SimulatedHouseAdapter, StopReportingAdapter};
pub use devices::{DeviceBlueprint, DeviceKind, DeviceState, Room};
pub use simulation::{Emission, RequestError, SimDevice, SimulatedHouse};

/// Diagnostic label of the HomeKit bridge adapter, used to decide whether the bridge reached
/// its own mDNS goodbye path during shutdown.
const BRIDGE_LABEL: &str = "wrath-adapter-homekit";

/// Total budget for every supervised adapter to return from `run()` after shutdown is signalled.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Budget for the fallback mDNS goodbye sent when the bridge adapter never stopped.
const FALLBACK_UNPUBLISH_TIMEOUT: Duration = Duration::from_secs(2);

/// Budget for stopping the `mdns-sd` responder daemon (its `shutdown()` blocks on a channel).
const MDNS_DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Default HTTP/SSE bind address (loopback only).
pub const DEFAULT_BIND: &str = "127.0.0.1:7777";

/// Default HAP-IP bridge port.
pub const DEFAULT_HOMEKIT_PORT: u16 = 51826;

/// Default simulation tick interval in milliseconds.
pub const DEFAULT_TICK_MS: u64 = 1_000;

/// Default bridge name shown in Apple Home and mDNS.
pub const DEFAULT_BRIDGE_NAME: &str = "Wrath Simulated Home";

/// Default PRNG seed, so a run is reproducible.
pub const DEFAULT_SEED: u64 = 0x5EED_1234;

/// Configuration for [`start_simulated_home`].
#[derive(Debug, Clone)]
pub struct SimulatedHomeConfig {
    /// HTTP/SSE bind address.
    pub bind: SocketAddr,
    /// HAP-IP bridge bind address (loopback by default; a LAN address is needed for a real iPhone).
    pub homekit_bind: IpAddr,
    /// HAP-IP bridge port (`0` picks an ephemeral port).
    pub homekit_port: u16,
    /// Publish a real `_hap._tcp` mDNS advertisement instead of the in-memory advertiser.
    pub mdns: bool,
    /// Fixed HAP setup code (`XXX-XX-XXX` or eight digits) for reproducible runs.
    pub setup_code: Option<String>,
    /// Fixed 4-character HAP setup ID for reproducible runs.
    pub setup_id: Option<String>,
    /// Fixed HTTP bearer token (at least 32 printable characters) for reproducible runs.
    pub token: Option<String>,
    /// Simulation tick interval in milliseconds.
    pub tick_ms: u64,
    /// Bridge name advertised over mDNS and in Accessory Information.
    pub bridge_name: String,
    /// Seed for the deterministic simulation PRNG.
    pub seed: u64,
}

impl Default for SimulatedHomeConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND
                .parse()
                .expect("static default bind address is valid"),
            homekit_bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            homekit_port: DEFAULT_HOMEKIT_PORT,
            mdns: false,
            setup_code: None,
            setup_id: None,
            token: None,
            tick_ms: DEFAULT_TICK_MS,
            bridge_name: DEFAULT_BRIDGE_NAME.to_string(),
            seed: DEFAULT_SEED,
        }
    }
}

/// Errors raised while booting the simulated home.
#[derive(Debug)]
pub enum SimulatedHomeError {
    /// A `wrath-core` operation failed.
    Core(CoreError),
    /// Setup material could not be generated or was invalid.
    Setup(setup::SetupError),
    /// The pairing store rejected the setup code.
    Pairing(PairingStoreError),
    /// A socket or mDNS operation failed.
    Io(std::io::Error),
    /// Startup failed for another reason (bind timeout, bad flag value, ...).
    Startup(String),
}

impl std::fmt::Display for SimulatedHomeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SimulatedHomeError::Core(e) => write!(f, "core error: {e}"),
            SimulatedHomeError::Setup(e) => write!(f, "setup error: {e}"),
            SimulatedHomeError::Pairing(e) => write!(f, "pairing store error: {e}"),
            SimulatedHomeError::Io(e) => write!(f, "I/O error: {e}"),
            SimulatedHomeError::Startup(msg) => write!(f, "startup error: {msg}"),
        }
    }
}

impl std::error::Error for SimulatedHomeError {}

impl From<CoreError> for SimulatedHomeError {
    fn from(err: CoreError) -> Self {
        SimulatedHomeError::Core(err)
    }
}

impl From<setup::SetupError> for SimulatedHomeError {
    fn from(err: setup::SetupError) -> Self {
        SimulatedHomeError::Setup(err)
    }
}

impl From<PairingStoreError> for SimulatedHomeError {
    fn from(err: PairingStoreError) -> Self {
        SimulatedHomeError::Pairing(err)
    }
}

impl From<std::io::Error> for SimulatedHomeError {
    fn from(err: std::io::Error) -> Self {
        SimulatedHomeError::Io(err)
    }
}

/// One adapter started by [`start_simulated_home`], plus the receiver that flips to `true`
/// the moment its `run()` future returns.
struct SupervisedAdapter {
    label: String,
    stopped: watch::Receiver<bool>,
}

/// A booted simulated home: three adapters running under one supervisor.
pub struct RunningSimulatedHome {
    /// The live event bus.
    pub bus: Arc<EventBus>,
    /// The supervisor running the three adapters.
    pub supervisor: Arc<Supervisor>,
    /// Shared simulation state (also reachable through the adapter).
    pub house: Arc<Mutex<SimulatedHouse>>,
    /// The mDNS advertiser used by the HomeKit bridge.
    pub advertiser: Arc<dyn Advertiser>,
    /// Bound HTTP/SSE address.
    pub http_addr: SocketAddr,
    /// Bound HAP-IP bridge address.
    pub homekit_addr: SocketAddr,
    /// Bearer token for the HTTP/SSE API.
    pub bearer_token: String,
    /// Bridge name shown in Apple Home.
    pub bridge_name: String,
    /// HAP device id (`XX:XX:XX:XX:XX:XX`).
    pub device_id: String,
    /// HAP setup code in `XXX-XX-XXX` form.
    pub setup_code: String,
    /// HAP setup id (4 alphanumeric characters).
    pub setup_id: String,
    /// Exact `X-HM://` setup payload URI.
    pub setup_uri: String,
    /// The setup payload the URI and QR code are rendered from.
    pub setup_payload: SetupPayload,
    /// Whether a real mDNS advertisement is published.
    pub mdns: bool,
    /// Simulation tick interval in milliseconds.
    pub tick_ms: u64,
    /// Concrete `mdns-sd` responder handle, when `mdns` is enabled, so shutdown can stop the
    /// responder's own background thread instead of waiting for the last `Arc` to drop.
    mdns_daemon: Option<Arc<MdnsSdAdvertiser>>,
    /// Every adapter this boot started, with its "stopped" receiver.
    adapters: Mutex<Vec<SupervisedAdapter>>,
    /// Set by the first [`RunningSimulatedHome::shutdown`] call so repeats are no-ops.
    shut_down: AtomicBool,
}

impl RunningSimulatedHome {
    /// Returns the startup banner: HTTP/SSE URL and token, bridge name, device id, setup
    /// code, setup id, the `X-HM://` payload URI, the ASCII QR code and next steps.
    pub fn startup_banner(&self) -> String {
        let mut out = String::new();
        out.push_str("Wrath simulated home\n");
        out.push_str("=====================\n");
        out.push_str(&format!("HTTP/SSE API   : http://{}\n", self.http_addr));
        out.push_str(&format!("Bearer token    : {}\n", self.bearer_token));
        out.push_str(&format!("HomeKit bridge  : {}\n", self.bridge_name));
        out.push_str(&format!("Device id       : {}\n", self.device_id));
        out.push_str(&format!("Setup code      : {}\n", self.setup_code));
        out.push_str(&format!("Setup id        : {}\n", self.setup_id));
        out.push_str(&format!("Setup payload   : {}\n", self.setup_uri));
        out.push_str(&format!(
            "mDNS            : {}\n",
            if self.mdns {
                "published (_hap._tcp)"
            } else {
                "in-memory only (pass --mdns to advertise on the LAN)"
            }
        ));
        // Bind the guard once: several `lock()` temporaries in one expression would all
        // stay alive until the end of the statement and deadlock a non-reentrant mutex.
        let (room_things, room_count, extra_things) = {
            let house = self.house.lock();
            (
                house.room_thing_count(),
                house.rooms_present().len(),
                house.extra_thing_count(),
            )
        };
        out.push_str(&format!(
            "Simulated house : {room_things} Things in {room_count} rooms + {extra_things} extra, tick {} ms\n",
            self.tick_ms
        ));
        out.push_str("ASCII QR code   :\n");
        match self.setup_payload.render_ascii_qr() {
            Ok(qr) => {
                out.push_str(&qr);
                out.push('\n');
            }
            Err(err) => {
                out.push_str(&format!("  (QR rendering unavailable: {err})\n"));
            }
        }
        out.push_str("\nWhat to do next\n");
        out.push_str(&format!(
            "- wrath-ui: point it at http://{} and use the bearer token above.\n",
            self.http_addr
        ));
        out.push_str(&format!(
            "- iPhone: restart with `--mdns --homekit-bind 0.0.0.0`, then in the Home app choose\n  \"Add Accessory\" > \"More options\" > \"{}\" and enter setup code {}.\n",
            self.bridge_name, self.setup_code
        ));
        out
    }

    /// Stops every adapter cleanly and returns once they have actually stopped.
    ///
    /// This is the only shutdown path, and it is deliberately *observational* rather than
    /// fire-and-forget:
    ///
    /// 1. `Supervisor::shutdown_all()` signals every adapter's `watch` channel (and revokes
    ///    its grants). It does **not** join the tasks it spawned, so on its own it proves
    ///    nothing.
    /// 2. Every adapter started by [`start_simulated_home`] is wrapped in a
    ///    [`StopReportingAdapter`], so this waits — bounded by `SHUTDOWN_DEADLINE` — until
    ///    each `run()` future has really returned.
    /// 3. The HomeKit bridge unpublishes mDNS from inside its own `run()` through
    ///    `BridgeState::unpublish_advertisement`, which also clears its publish-suppression
    ///    record. Only if the bridge never stopped does this fall back to calling
    ///    `Advertiser::unpublish` directly, so the LAN is never left with a stale record.
    /// 4. When `mdns` is enabled, the `mdns-sd` responder daemon is stopped explicitly on a
    ///    blocking thread instead of being left to its own `Drop`.
    ///
    /// Calling it a second time is a no-op, so it is safe to call from both an explicit path
    /// and a `Drop`-adjacent cleanup path.
    pub async fn shutdown(&self) {
        if self.shut_down.swap(true, Ordering::SeqCst) {
            tracing::debug!("simulated home shutdown already ran; ignoring repeat call");
            return;
        }

        // Clone the receivers out so the parking_lot guard is never held across an await.
        let pending: Vec<SupervisedAdapter> = {
            let guard = self.adapters.lock();
            guard
                .iter()
                .map(|adapter| SupervisedAdapter {
                    label: adapter.label.clone(),
                    stopped: adapter.stopped.clone(),
                })
                .collect()
        };

        stop_supervised(
            &self.supervisor,
            pending,
            &self.advertiser,
            self.mdns_daemon.as_ref(),
        )
        .await;
    }

    /// Returns `true` once [`RunningSimulatedHome::shutdown`] has been called.
    pub fn is_shut_down(&self) -> bool {
        self.shut_down.load(Ordering::SeqCst)
    }

    /// Returns `true` when every adapter this boot started has returned from `run()`.
    pub fn all_adapters_stopped(&self) -> bool {
        let guard = self.adapters.lock();
        !guard.is_empty() && guard.iter().all(|adapter| *adapter.stopped.borrow())
    }
}

impl Drop for RunningSimulatedHome {
    /// Signals shutdown without ever blocking: a `Drop` impl must not await, so the awaited
    /// teardown lives in [`RunningSimulatedHome::shutdown`]. This only makes sure that a
    /// caller who forgets (or panics before) calling `shutdown` cannot leave three adapters
    /// and their bus subscriptions running for the life of the process.
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

/// Signals shutdown, then waits (bounded) for every adapter to return from `run()`.
///
/// Returns the labels of the adapters that were still running when the deadline expired.
async fn stop_supervised(
    supervisor: &Arc<Supervisor>,
    adapters: Vec<SupervisedAdapter>,
    advertiser: &Arc<dyn Advertiser>,
    mdns_daemon: Option<&Arc<MdnsSdAdvertiser>>,
) -> Vec<String> {
    // 1. Signal every supervised adapter. `shutdown_all` also revokes their grants.
    supervisor.shutdown_all();

    // 2. Wait for each adapter's `run()` to actually return, sharing one deadline so a single
    //    wedged adapter cannot multiply the wait by the number of adapters.
    let deadline = tokio::time::Instant::now() + SHUTDOWN_DEADLINE;
    let mut unstopped = Vec::new();
    for mut adapter in adapters {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if !wait_stopped(&mut adapter.stopped, remaining).await {
            unstopped.push(adapter.label);
        }
    }

    if !unstopped.is_empty() {
        tracing::warn!(
            adapters = ?unstopped,
            deadline_ms = SHUTDOWN_DEADLINE.as_millis() as u64,
            "adapters did not return from run() within the shutdown deadline"
        );
    }

    // 3. Fallback mDNS goodbye, only when the bridge never reached its own unpublish path.
    if unstopped.iter().any(|label| label == BRIDGE_LABEL) {
        let unpublished =
            tokio::time::timeout(FALLBACK_UNPUBLISH_TIMEOUT, advertiser.unpublish()).await;
        if !matches!(unpublished, Ok(Ok(()))) {
            tracing::warn!("fallback mDNS unpublish did not complete cleanly");
        }
    }

    // 4. Stop the `mdns-sd` responder daemon. `MdnsSdAdvertiser::shutdown` blocks on a
    //    channel, so it must not run on a runtime worker thread.
    if let Some(daemon) = mdns_daemon {
        let daemon = Arc::clone(daemon);
        let stopped = tokio::time::timeout(
            MDNS_DAEMON_STOP_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                let _ = daemon.shutdown();
            }),
        )
        .await;
        if stopped.is_err() {
            tracing::warn!("mDNS responder daemon did not stop within the shutdown timeout");
        }
    }

    unstopped
}

/// Waits until `stopped` reads `true`, or the sender is gone, or `budget` runs out.
async fn wait_stopped(stopped: &mut watch::Receiver<bool>, budget: Duration) -> bool {
    if *stopped.borrow() {
        return true;
    }
    let wait = async {
        loop {
            if stopped.changed().await.is_err() {
                // The wrapper task was dropped without ever finishing `run()`.
                return false;
            }
            if *stopped.borrow() {
                return true;
            }
        }
    };
    tokio::time::timeout(budget, wait).await.unwrap_or(false)
}

/// Boots the bus, the supervisor and all three adapters.
pub async fn start_simulated_home(
    config: SimulatedHomeConfig,
) -> Result<RunningSimulatedHome, SimulatedHomeError> {
    let bus = EventBus::new("simulated-home");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // 1. The owner's access, the same function the hub calls, then every schema the house
    //    emits or accepts.
    wrath_core::household::grant_owner_access(bus.grants())?;
    wrath_adapter_sdk::schemas::install_home_safety(&bus);
    for schema in schemas::all_schemas() {
        bus.register_schema_as(&PrincipalId::root(), schema)?;
    }

    // 2. Mount the simulated Things (owned by the house adapter) before any adapter starts,
    //    so their immutable ThingIds are known and can be pinned for Critical schemas.
    let house_principal = adapter::principal();
    let mut house = SimulatedHouse::new(config.seed);
    house.mount(&bus, &house_principal)?;
    let house = Arc::new(Mutex::new(house));

    let scope = PathGlob::new(devices::ROOMS_GLOB)?;
    let bridge_principal = HomeKitBridgeAdapter::default_manifest(&scope).principal;
    pin_critical_grants(&bus, &house.lock(), &house_principal, &bridge_principal)?;

    // 3. Setup material: CSPRNG by default, or fixed values for reproducible runs.
    let setup_code = match config.setup_code.as_deref() {
        Some(raw) => normalize_setup_code(raw)?,
        None => setup::generate_setup_code()?,
    };
    let setup_id = match config.setup_id.as_deref() {
        Some(raw) => {
            wrath_adapter_homekit::setup_uri::validate_setup_id(raw).map_err(|e| {
                SimulatedHomeError::Setup(setup::SetupError::SetupId(e.to_string()))
            })?;
            raw.to_string()
        }
        None => setup::generate_setup_id()?,
    };
    let setup_payload = setup::bridge_payload(&setup_code, &setup_id)?;
    let setup_uri = setup_payload
        .encode_uri()
        .map_err(|e| SimulatedHomeError::Setup(setup::SetupError::Payload(e.to_string())))?;

    // 4. HomeKit bridge: in-memory pairing store (no keys on disk), selectable advertiser.
    let store: Arc<dyn PairingStore> =
        Arc::new(InMemoryPairingStore::with_random_id(setup_code.clone())?);
    let device_id = store.bridge_identity().pairing_id;

    // Build the concrete `mdns-sd` responder first so shutdown can stop its background
    // thread; the trait object is then a plain unsized coercion of the same `Arc`.
    let mdns_daemon: Option<Arc<MdnsSdAdvertiser>> = if config.mdns {
        Some(Arc::new(MdnsSdAdvertiser::new().map_err(|e| {
            SimulatedHomeError::Startup(format!("mDNS advertiser unavailable: {e}"))
        })?))
    } else {
        None
    };
    let advertiser: Arc<dyn Advertiser> = match mdns_daemon.as_ref() {
        Some(daemon) => Arc::clone(daemon) as Arc<dyn Advertiser>,
        None => Arc::new(InMemoryAdvertiser::new()),
    };

    let bridge_config = HomeKitBridgeConfig {
        bridge_name: config.bridge_name.clone(),
        host_name: "wrath-simulated-home.local.".to_string(),
        model: "Wrath-Simulated-Home".to_string(),
        setup_id: Some(setup_id.clone()),
        scope: scope.clone(),
        ..HomeKitBridgeConfig::default()
    };
    let bridge = HomeKitBridgeAdapter::new(
        SocketAddr::new(config.homekit_bind, config.homekit_port),
        bridge_config,
        Arc::clone(&store),
        Arc::clone(&advertiser),
    );
    let mut bridge_bound = bridge.bound_addr_watcher();

    // 5. HTTP/SSE API with a root bearer token backed by a real capability token.
    let bearer_token = match config.token.as_deref() {
        Some(raw) => {
            provision_root_token(Some(raw), None, false)
                .map_err(SimulatedHomeError::Startup)?
                .token
        }
        None => generate_csprng_root_token().map_err(SimulatedHomeError::Startup)?,
    };
    let cap_token = bus.grants().mint_stream_token(
        &PrincipalId::root(),
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        30 * 24 * 60 * 60,
    )?;
    let server = ServerAdapter::new(config.bind).with_root_bearer(&bearer_token, cap_token);
    let mut http_bound = server.bound_addr_watcher();

    // The routines engine and the approvals get exactly the hub's access (the same functions):
    // a routine's unlock, garage door or alarm change waits for a person here too.
    let flow_config = FlowEngineConfig::new()
        .with_initial_flows(default_simulated_flows()?)
        .with_flow_access(GrantTarget::PathGlob(scope.clone()), SchemaPattern::Any)
        .with_scene_capture(GrantTarget::PathGlob(scope.clone()), vec![SchemaPattern::Any])
        .with_household(Arc::clone(bus.grants()));
    let flow_adapter = Arc::new(FlowEngineAdapter::new(flow_config)?);
    wrath_core::household::grant_routines_engine_access(
        bus.grants(),
        &flow_adapter.manifest().principal,
    );
    wrath_core::household::answer_approvals_through(bus.grants(), &server.manifest().principal);

    // 6. Start all four adapters under the supervisor. Each one is wrapped in a
    //    `StopReportingAdapter` so shutdown can observe the moment its `run()` really returns
    //    (`Supervisor` signals but never hands back a `JoinHandle`).
    let house_adapter =
        SimulatedHouseAdapter::new(Arc::clone(&house), Duration::from_millis(config.tick_ms));
    let mut started: Vec<SupervisedAdapter> = Vec::with_capacity(4);
    let entries: [(&str, Arc<dyn Adapter>); 4] = [
        (
            "simulated-home",
            Arc::new(house_adapter) as Arc<dyn Adapter>,
        ),
        ("flow", Arc::clone(&flow_adapter) as Arc<dyn Adapter>),
        (BRIDGE_LABEL, Arc::new(bridge) as Arc<dyn Adapter>),
        ("wrath-server", Arc::new(server) as Arc<dyn Adapter>),
    ];
    for (label, adapter) in entries {
        let (wrapper, stopped) = StopReportingAdapter::new(adapter, label);
        if let Err(err) = supervisor.start_root_adapter(Arc::new(wrapper)) {
            stop_supervised(&supervisor, started, &advertiser, mdns_daemon.as_ref()).await;
            return Err(SimulatedHomeError::Core(err));
        }
        started.push(SupervisedAdapter {
            label: label.to_string(),
            stopped,
        });
    }

    // A boot that fails after the adapters started must not leave them running for the life
    // of the process: tear them down before surfacing the error.
    let bound = async {
        // The house reports running after all command routes and initial facts are in place.
        // A bound socket alone can race registration of the state-named command handlers.
        let health = bus.subscribe(Route::observer(
            PrincipalId::root(),
            SubscriberClass::Standard,
            RouteFilter::new(
                GrantTarget::ExactPath(Path::new(devices::HEALTH_PATH)?),
                SchemaPattern::Exact(SchemaName::adapter_health()),
            )
            .with_retained(true),
            DeliveryClass::Latest { capacity: 1 },
        ));
        let report = tokio::time::timeout(Duration::from_secs(5), health.recv())
            .await
            .map_err(|_| SimulatedHomeError::Startup("house adapter readiness timed out".into()))?;
        if !report.is_some_and(|d| d.event.payload["status"] == "running") {
            return Err(SimulatedHomeError::Startup("house adapter failed to start".into()));
        }
        let http_addr = wait_for_bound(&mut http_bound, "http").await?;
        let homekit_addr = wait_for_bound(&mut bridge_bound, "homekit").await?;
        tokio::time::timeout(Duration::from_secs(5), flow_adapter.wait_ready())
            .await
            .map_err(|_| SimulatedHomeError::Startup("flow adapter readiness timed out".into()))?
            .map_err(|e| SimulatedHomeError::Startup(format!("flow adapter failed to start: {e}")))?;
        Ok::<_, SimulatedHomeError>((http_addr, homekit_addr))
    };
    let (http_addr, homekit_addr) = match bound.await {
        Ok(addrs) => addrs,
        Err(err) => {
            stop_supervised(&supervisor, started, &advertiser, mdns_daemon.as_ref()).await;
            return Err(err);
        }
    };

    Ok(RunningSimulatedHome {
        bus,
        supervisor,
        house,
        advertiser,
        http_addr,
        homekit_addr,
        bearer_token,
        bridge_name: config.bridge_name,
        device_id,
        setup_code,
        setup_id,
        setup_uri,
        setup_payload,
        mdns: config.mdns,
        tick_ms: config.tick_ms,
        mdns_daemon,
        adapters: Mutex::new(started),
        shut_down: AtomicBool::new(false),
    })
}

fn normalize_setup_code(raw: &str) -> Result<String, SimulatedHomeError> {
    let numeric = wrath_adapter_homekit::setup_uri::parse_setup_code(raw)
        .map_err(|e| SimulatedHomeError::Setup(setup::SetupError::SetupCode(e.to_string())))?;
    let dashed = wrath_adapter_homekit::setup_uri::format_setup_code(numeric)
        .map_err(|e| SimulatedHomeError::Setup(setup::SetupError::SetupCode(e.to_string())))?;
    wrath_adapter_homekit::validate_setup_code(&dashed)
        .map_err(|e| SimulatedHomeError::Setup(setup::SetupError::SetupCode(e.to_string())))?;
    Ok(dashed)
}

/// Pins `Allow` grants directly to the immutable `ThingId` of every Thing that speaks a
/// `SafetyClass::Critical` schema.
///
/// `wrath-core` never silently auto-allows a newly mounted Thing on a Critical schema under a
/// path-glob grant; it downgrades to `Ask`. Pinning is the sanctioned way to say "this exact
/// Thing, for these exact schemas, for these exact principals", and it never widens the
/// path-glob grants the adapters already hold.
fn pin_critical_grants(
    bus: &EventBus,
    house: &SimulatedHouse,
    house_principal: &PrincipalId,
    bridge_principal: &PrincipalId,
) -> Result<(), CoreError> {
    let critical = schemas::critical_schema_names();
    let root = PrincipalId::root();

    for device in house.devices() {
        let Some(thing_id) = device.thing_id else {
            continue;
        };
        let relevant: Vec<SchemaName> = device
            .emitted
            .iter()
            .chain(device.accepted.iter())
            .filter(|schema| critical.contains(schema))
            .cloned()
            .collect();
        if relevant.is_empty() {
            continue;
        }
        for schema in relevant {
            let pattern = SchemaPattern::Exact(schema);
            let pinned = |principal: &PrincipalId, action: BusAction| {
                Grant::new(
                    principal.clone(),
                    action,
                    GrantTarget::Thing(thing_id),
                    pattern.clone(),
                    GrantEffect::Allow,
                    root.clone(),
                )
            };
            for action in [BusAction::Emit, BusAction::Receive] {
                bus.grants()
                    .add_grant_as(&root, pinned(house_principal, action))?;
            }
            for action in [BusAction::Request, BusAction::Receive] {
                bus.grants()
                    .add_grant_as(&root, pinned(bridge_principal, action))?;
            }
            for action in [
                BusAction::Receive,
                BusAction::Request,
                BusAction::Emit,
                BusAction::Approve,
            ] {
                bus.grants().add_grant_as(&root, pinned(&root, action))?;
            }
        }
    }
    Ok(())
}

/// Starter server-side Flows installed into `FlowEngineAdapter` so Routines, Scenes, and
/// Dry-Run work live out of the box without any client-side preview fallback.
fn default_simulated_flows() -> Result<Vec<FlowSpec>, CoreError> {
    let switch_schema = SchemaName::parse("switch@1")?;
    let motion_schema = SchemaName::parse("motion@1")?;
    let contact_schema = SchemaName::parse("contact@1")?;

    Ok(vec![
        FlowSpec {
            id: "living-room-motion-light".to_string(),
            name: None,
            enabled: true,
            trigger_route: TriggerRoute::new(RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/simulated/rooms/living-room/motion-sensor")?),
                SchemaPattern::Exact(motion_schema),
            )),
            filter_predicates: vec![FilterPredicate::FieldEquals {
                pointer: "/detected".to_string(),
                value: json!(true),
            }],
            transform: TransformSpec::Identity,
            conditions: Vec::new(),
            condition_mode: Default::default(),
            emit_actions: vec![EmitAction::EmitRequest {
                target_path: Path::new("/simulated/rooms/living-room/ceiling-lamp")?,
                schema: switch_schema.clone(),
                deadline_ms: 5_000,
                payload_override: Some(json!({ "on": true })),
                idempotency_key_template: None,
            }],
        },
        FlowSpec {
            id: "patio-door-light".to_string(),
            name: None,
            enabled: true,
            trigger_route: TriggerRoute::new(RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/simulated/rooms/patio/patio-door-contact")?),
                SchemaPattern::Exact(contact_schema),
            )),
            filter_predicates: vec![FilterPredicate::FieldEquals {
                pointer: "/open".to_string(),
                value: json!(true),
            }],
            transform: TransformSpec::Identity,
            conditions: Vec::new(),
            condition_mode: Default::default(),
            emit_actions: vec![EmitAction::EmitRequest {
                target_path: Path::new("/simulated/rooms/patio/patio-light")?,
                schema: switch_schema,
                deadline_ms: 5_000,
                payload_override: Some(json!({ "on": true })),
                idempotency_key_template: None,
            }],
        },
    ])
}

async fn wait_for_bound(
    rx: &mut watch::Receiver<Option<SocketAddr>>,
    what: &str,
) -> Result<SocketAddr, SimulatedHomeError> {
    let wait = async {
        loop {
            let current = *rx.borrow();
            if let Some(addr) = current {
                return Ok(addr);
            }
            if rx.changed().await.is_err() {
                return Err(SimulatedHomeError::Startup(format!(
                    "{what} adapter stopped before it bound a socket"
                )));
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .map_err(|_| {
            SimulatedHomeError::Startup(format!("{what} adapter did not bind within 5 seconds"))
        })?
}
