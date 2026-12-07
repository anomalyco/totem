//! `totem-adapter-homekit-controller`: clean-room Apple HomeKit HAP-IP **Controller**
//! (client) Adapter.
//!
//! Pairs with a real HAP-IP accessory — a native HomeKit accessory or another
//! Totem HomeKit Bridge — and projects its services/characteristics into normalized
//! Totem [`Thing`](totem_adapter_sdk::totem_core::Path)s, strictly through `totem-core`'s public API:
//! - Adapter-owned pairing store with zero secrets in `totem-core` ([`store`])
//! - Hardened async HAP-IP client: SRP-6a Pair-Setup, verified Pair-Verify,
//!   encrypted framing, bounded `EVENT/1.0` streaming, egress-guarded dial and
//!   `POST /pairings` pairing management ([`hap_client`])
//! - Accessory database -> Totem Things projection with bidirectional tables ([`projection`])
//! - Pure `_hap._tcp` TXT parsing and configuration-number bump detection ([`mdns_watcher`])
//!
//! Security posture: the Controller only ever dials strictly local addresses
//! (`EgressRule::LocalOnly`), always requires a pinned `AccessoryLTPK` before
//! Pair-Verify, and never logs setup codes or key material.
//!
//! # Critical capabilities
//!
//! `lock@1`, `cover@1`, `door@1`, `valve@1` and `security_system@1` are
//! [`totem_adapter_sdk::totem_core::SafetyClass::Critical`], exactly like every other Totem adapter
//! exposing physical barriers, water/gas release or a security system. A path-glob
//! Grant on a newly mounted Critical Thing downgrades to `Ask`, and `Emit`/`Receive`
//! can never suspend — so a deployment that wants unattended control must pin the
//! Adapter's `Emit`/`Receive` Grants to the Thing (`totem-core`'s standard
//! `pin_thing` / `GrantTarget::Thing` pattern). Everything else works with the
//! Adapter's ordinary manifest Grants.
//!
//! Critical writes never publish an optimistic retained Fact: a `lock@1` /
//! `cover@1` / `door@1` / `valve@1` / `security_system@1` Request returns a
//! correlated Response as soon as the accessory accepts the HAP write, and the
//! authoritative state only becomes a Fact when the accessory pushes the matching
//! current-state characteristic over `EVENT/1.0`.
//!
//! Pair-Setup is attempted with the configured one-shot setup code. A terminal HAP
//! error (`Authentication`, `MaxTries`, `Unavailable`) wipes the code and stops the
//! pairing retry loop instead of burning through the accessory's lockout; `Busy` /
//! `Backoff` responses retry only after [`PAIRING_BACKOFF_FLOOR`].
//!
//! # Projected HAP services
//!
//! `Lightbulb` (43, including `Hue`/`Saturation`/`ColorTemperature`), `Switch` (49),
//! `Outlet` (47), `Fan` (B7, including `RotationDirection`/`SwingMode`/fan state) and
//! the legacy `Fan` (40), `TemperatureSensor` (8A), `HumiditySensor` (82),
//! `MotionSensor` (85), `OccupancySensor` (86), `ContactSensor` (80),
//! `LockMechanism` (45), `GarageDoorOpener` (41), `WindowCovering` (8C, including
//! horizontal/vertical tilt and obstruction), `Thermostat` (4A, including
//! `TemperatureDisplayUnits`, cooling/heating thresholds and humidity),
//! `BatteryService` (96), `SecuritySystem` (7E), `SmokeSensor` (87),
//! `CarbonMonoxideSensor` (7F), `LeakSensor` (83), `LightSensor` (84),
//! `CarbonDioxideSensor` (97), `AirQualitySensor` (8D), `Door` (81), `Window` (8B),
//! `Valve` (D0), `AirPurifier` (BB), `HumidifierDehumidifier` (BD), `HeaterCooler`
//! (BC), `StatelessProgrammableSwitch` (89), `Doorbell` (121) and `Television` (D8).
//!
//! UUIDs shared with the Bridge come from the single audited
//! [`totem_adapter_homekit::mapper::hap_uuid`] table; the services and
//! characteristics only the Controller direction needs live in
//! [`projection::hap_uuid_ext`]. Read-only services (`OccupancySensor`,
//! `BatteryService`, every sensor, `StatelessProgrammableSwitch` and `Doorbell`) are
//! emitted but never accepted as a Request.
//!
//! # Pairing management and mDNS-driven refresh
//!
//! [`HomeKitControllerAdapter::list_pairings`] and
//! [`HomeKitControllerAdapter::remove_pairing`] speak HAP `POST /pairings`
//! (HAP R2 Section 6.9) over the encrypted session. [`mdns_watcher`] is a pure,
//! bounded `_hap._tcp` TXT parser and configuration-number (`c#`) tracker;
//! [`HomeKitControllerAdapter::observe_mdns_txt`] folds one advertisement into it and
//! forces a [`HomeKitControllerAdapter::reverify`] whenever `c#` changes, so an
//! accessory that adds or removes a service is re-projected without a restart.
//!
//! # Forced session re-verify
//!
//! [`HomeKitControllerAdapter::reverify`] (and its fire-and-forget sibling
//! [`HomeKitControllerAdapter::request_reverify`]) asks the runner to drop the current
//! encrypted session and re-establish it *now*: Pair-Verify against the pinned
//! `AccessoryLTPK`, a fresh `GET /accessories`, re-mounted Things and re-sent `ev: true`
//! subscriptions. It never runs Pair-Setup, so the one-shot setup code is never
//! consumed, and it is safe to call while the `EVENT/1.0` stream loop is running
//! because the loop itself performs the work.

pub mod hap_client;
pub mod mdns_refresh;
pub mod mdns_watcher;
pub mod projection;
pub mod store;

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::sync::{oneshot, watch};
use zeroize::{Zeroize, Zeroizing};

use totem_adapter_homekit::tlv8::TlvErrorCode;
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, LastWord, RequestContext, SdkError, SdkResult,
};
use totem_adapter_sdk::totem_core::{Path, PrincipalKind, SchemaName, SchemaPattern};

pub use hap_client::{
    check_target, decode_pairing_list, encode_list_pairings, encode_remove_pairing,
    local_only_policy, ControllerError, HapClient, PairingRecord, CONNECT_TIMEOUT,
    EVENT_CHANNEL_CAPACITY, LOCAL_ONLY_CIDRS, MAX_IDS_PER_REQUEST, MAX_PAIRING_IDENTIFIER_LEN,
    MAX_PAIRING_RECORDS, MAX_READ_BUF_BYTES, MAX_SUBSCRIPTIONS_PER_REQUEST, PAIRING_PUBLIC_KEY_LEN,
    PLAINTEXT_EXCHANGE_TIMEOUT, REQUEST_TIMEOUT,
};
pub use mdns_refresh::{
    mdns_observation_channel, HapAdvertisement, LocalEndpoint, MdnsObservation, MdnsRefresh,
    MdnsRefreshError, MAX_ADVERTISED_ADDRESSES, MDNS_OBSERVATION_CHANNEL_CAPACITY,
};
pub use mdns_watcher::{
    encode_txt_rdata, parse_txt_pairs, parse_txt_rdata, split_txt_rdata, ConfigChange,
    ConfigNumberWatcher, HapTxtRecord, MdnsError, HAP_MDNS_SERVICE_TYPE, MAX_CONFIG_NUMBER,
    MAX_DEVICE_ID_LEN, MAX_MODEL_LEN, MAX_PROTOCOL_VERSION_LEN, MAX_TRACKED_ACCESSORIES,
    MAX_TXT_ENTRY_BYTES, MAX_TXT_KEYS, MAX_TXT_RDATA_BYTES,
};
pub use projection::{
    air_purifier, air_purifier_schema, air_quality, air_quality_schema, battery, battery_schema,
    blind, blind_schema, button, button_schema, co, co2, co2_schema, co_schema, color,
    color_schema, contact, contact_schema, door, door_schema, doorbell_ring, doorbell_ring_schema,
    emitted_schemas, fan, fan_schema, hap_uuid_ext, heater_cooler, heater_cooler_schema,
    humidifier, humidifier_schema, illuminance, illuminance_schema, leak, leak_schema, lock,
    lock_schema, media_player, media_player_schema, motion, motion_schema, normalize_hap_uuid,
    outlet, outlet_schema, security_system, security_system_schema, slugify, smoke, smoke_schema,
    tv, tv_schema, valve, valve_schema, window, window_schema, writable_schemas, FactUpdate,
    FieldRole, ProjectedThing, Projection, ProjectionError, WriteEncoder, WriteOp, WritePlan,
    MAX_ACCESSORIES, MAX_BINDINGS, MAX_CHARACTERISTICS_PER_SERVICE, MAX_COLOR_TEMPERATURE_MIREDS,
    MAX_SERVICES_PER_ACCESSORY, MAX_UPDATES_PER_EVENT, MIN_COLOR_TEMPERATURE_MIREDS,
};
pub use store::{
    ControllerIdentity, ControllerPairingStore, ControllerStoreError, FileControllerStore,
    InMemoryControllerStore, PairedAccessory, VaultControllerStore, VaultPairingStore,
    MAX_ACCESSORY_ID_LEN, MAX_LABEL_LEN, MAX_PAIRED_ACCESSORIES,
};

/// Adapter name and bus principal segment.
pub const ADAPTER_NAME: &str = "totem-adapter-homekit-controller";

/// Default Totem namespace owning every projected Thing.
pub const DEFAULT_OWNED_PREFIX: &str = "/homekit";

/// Opaque local-only secret handle declared in the Adapter manifest.
pub const SECRET_HANDLE: &str = "secret://homekit_controller_keys";

/// Default reconnect backoff floor.
pub const DEFAULT_RECONNECT_INITIAL_DELAY: Duration = Duration::from_millis(200);

/// Default reconnect backoff ceiling.
pub const DEFAULT_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);

/// Minimum backoff after a throttling Pair-Setup error (`Busy` / `Backoff`).
///
/// HAP accessories lock out Pair-Setup after repeated failures, so a throttled
/// attempt must not be retried on the fast reconnect schedule.
pub const PAIRING_BACKOFF_FLOOR: Duration = Duration::from_secs(10);

/// Hard bound on one whole synchronization attempt (connect + Pair-Setup or
/// Pair-Verify + `GET /accessories` + mount + subscribe).
///
/// Every individual exchange is already bounded ([`CONNECT_TIMEOUT`],
/// [`PLAINTEXT_EXCHANGE_TIMEOUT`], [`REQUEST_TIMEOUT`]), but a session that keeps
/// answering just inside each of those windows — or an accessory database needing
/// many subscription batches — could otherwise keep the runner busy indefinitely and
/// leave a forced [`HomeKitControllerAdapter::reverify`] waiting forever. A timeout
/// surfaces as an ordinary [`ControllerError::Timeout`]; the reconnect/backoff loop
/// then does its normal job.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(60);

/// Default cap on the number of distinct Thing paths one Controller instance may
/// ever mount.
///
/// `totem-adapter-sdk` has no unmount in its public API, so a Thing that disappears
/// from the accessory's database (an ordinary rename included) stays on the bus
/// forever. Projected paths derive from the accessory's mutable `Name`
/// characteristic, so a buggy or hostile paired accessory that reconnects under new
/// names would grow the Totem Thing registry — and any HomeKit bridge projecting it
/// would burn through its 148 AIDs — without bound. This cap makes that growth
/// finite and fails closed when it is reached; raise it with
/// [`HomeKitControllerConfig::with_max_total_mounted_things`] only for an accessory
/// database that legitimately projects more Things than this.
pub const MAX_TOTAL_MOUNTED_THINGS: usize = 1024;

/// Configuration for one HomeKit Controller Adapter instance.
#[derive(Clone)]
pub struct HomeKitControllerConfig {
    /// `SocketAddr` of the target HAP-IP accessory (validated before dialing).
    pub target: SocketAddr,
    /// Optional one-shot HAP setup code (`XXX-XX-XXX`), consumed on first pairing.
    pub setup_code: Option<String>,
    /// Label stored with a newly learned accessory pairing.
    pub accessory_label: String,
    /// Optional explicit accessory pairing identifier to use for Pair-Verify.
    pub accessory_id: Option<Vec<u8>>,
    /// Totem namespace this Adapter owns (defaults to [`DEFAULT_OWNED_PREFIX`]).
    pub owned_prefix: String,
    /// Reconnect backoff floor.
    pub reconnect_initial_delay: Duration,
    /// Reconnect backoff ceiling.
    pub reconnect_max_delay: Duration,
    /// Maximum number of distinct Thing paths this instance may ever mount.
    ///
    /// Defaults to [`MAX_TOTAL_MOUNTED_THINGS`]. See that constant for why the cap
    /// exists and what raising it costs.
    pub max_total_mounted_things: usize,
    /// Whether doorbell rings (`doorbell.ring@1`) are kept in history: the hub's one rule,
    /// the same for every integration that reports them. Live only by default.
    pub event_history: schemas::CameraEventHistory,
}

impl HomeKitControllerConfig {
    /// Creates a configuration targeting `target`.
    pub fn new(target: SocketAddr) -> Self {
        Self {
            target,
            setup_code: None,
            accessory_label: "homekit-accessory".to_string(),
            accessory_id: None,
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            reconnect_initial_delay: DEFAULT_RECONNECT_INITIAL_DELAY,
            reconnect_max_delay: DEFAULT_RECONNECT_MAX_DELAY,
            max_total_mounted_things: MAX_TOTAL_MOUNTED_THINGS,
            event_history: schemas::CameraEventHistory::default(),
        }
    }

    /// Follows the hub's rule for whether doorbell rings are kept in history.
    pub fn with_event_history(mut self, history: schemas::CameraEventHistory) -> Self {
        self.event_history = history;
        self
    }

    /// Supplies the HAP setup code used for the first Pair-Setup.
    pub fn with_setup_code(mut self, setup_code: impl Into<String>) -> Self {
        self.setup_code = Some(setup_code.into());
        self
    }

    /// Overrides the label persisted with a newly learned accessory pairing.
    pub fn with_accessory_label(mut self, label: impl Into<String>) -> Self {
        self.accessory_label = label.into();
        self
    }

    /// Pins which stored accessory pairing to use for Pair-Verify.
    pub fn with_accessory_id(mut self, accessory_id: impl Into<Vec<u8>>) -> Self {
        self.accessory_id = Some(accessory_id.into());
        self
    }

    /// Overrides the Totem namespace this Adapter owns.
    pub fn with_owned_prefix(mut self, owned_prefix: impl Into<String>) -> Self {
        self.owned_prefix = owned_prefix.into();
        self
    }

    /// Overrides the reconnect backoff bounds.
    pub fn with_reconnect_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.reconnect_initial_delay = initial;
        self.reconnect_max_delay = max;
        self
    }

    /// Overrides the total number of distinct Thing paths this instance may ever mount.
    ///
    /// The default ([`MAX_TOTAL_MOUNTED_THINGS`]) bounds how much a renaming or
    /// hostile accessory can grow the Totem Thing registry, because the adapter SDK
    /// cannot unmount. Raising it re-opens that growth; lower it to tighten it.
    pub fn with_max_total_mounted_things(mut self, limit: usize) -> Self {
        self.max_total_mounted_things = limit;
        self
    }
}

impl fmt::Debug for HomeKitControllerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeKitControllerConfig")
            .field("target", &self.target)
            .field(
                "setup_code",
                &self.setup_code.as_ref().map(|_| "<redacted>"),
            )
            .field("accessory_label", &self.accessory_label)
            .field(
                "accessory_id_len",
                &self.accessory_id.as_ref().map(Vec::len),
            )
            .field("owned_prefix", &self.owned_prefix)
            .field("reconnect_initial_delay", &self.reconnect_initial_delay)
            .field("reconnect_max_delay", &self.reconnect_max_delay)
            .field("max_total_mounted_things", &self.max_total_mounted_things)
            .finish()
    }
}

/// One live, fully synchronized encrypted session and its projection.
///
/// The client and its projection are swapped together under a single `RwLock`
/// (`ControllerShared::active`) so a Request can never observe a projection
/// from one accessory generation with a session from another.
struct ActiveSession {
    client: HapClient,
    projection: Arc<Projection>,
    /// The ordered path every publish about this session's Things goes through. An accessory
    /// never sends the writing controller an event for its own write, so a write's response and
    /// the events around it are ordered by where the session's reader read them: whatever the
    /// accessory said last is published last.
    words: LastWord,
}

struct ControllerShared {
    config: Arc<HomeKitControllerConfig>,
    owned_prefix: Path,
    store: Arc<dyn ControllerPairingStore>,
    active: RwLock<Option<Arc<ActiveSession>>>,
    synced: watch::Sender<bool>,
    setup_code: Mutex<Option<String>>,
    reverify: ReverifyChannel,
    mounted: Mutex<MountRegistry>,
    /// Bounded, pure `c#` tracker fed by `_hap._tcp` advertisements.
    mdns: Mutex<ConfigNumberWatcher>,
    /// Dial target followed from mDNS, and the host's mDNS feed ([`mdns_refresh`]).
    refresh: mdns_refresh::RefreshState,
}

/// Every Thing path this Controller instance has ever mounted, plus the hard cap.
///
/// `totem-adapter-sdk` exposes no unmount through its public API
/// (`AdapterRuntime::mount_thing` and `AdapterContext::register_thing` only add), so
/// a Thing that disappears from the accessory's database cannot be removed from the
/// bus. This registry therefore does the two things that *are* possible:
///
/// - it diffs each new projection against the previous one and reports the paths that
///   disappeared, so a rename or a removed accessory is visible in the log instead of
///   leaving a silent dead Thing; and
/// - it caps the number of distinct paths ever mounted and refuses to mount beyond
///   the cap, so a buggy or hostile paired accessory that reconnects under new names
///   cannot grow the registry without bound (fail closed).
struct MountRegistry {
    /// Every path this instance has ever mounted — the set the cap bounds.
    ever: BTreeSet<String>,
    /// Paths in the most recent projection, so a disappearance is reported once.
    live: BTreeSet<String>,
    limit: usize,
}

impl MountRegistry {
    fn new(limit: usize) -> Self {
        Self {
            ever: BTreeSet::new(),
            live: BTreeSet::new(),
            limit,
        }
    }

    /// Validates one projection against everything mounted so far.
    ///
    /// Returns the paths that were live in the previous projection and are gone from
    /// `incoming` (they stay on the bus: there is no unmount to call), or
    /// [`ControllerError::MountLimitExceeded`] when mounting `incoming` would push the
    /// total number of paths ever mounted past the cap. Nothing is recorded until
    /// [`MountRegistry::commit`].
    fn plan(&self, incoming: &[Path]) -> Result<Vec<String>, ControllerError> {
        let incoming_paths: BTreeSet<&str> = incoming.iter().map(Path::as_str).collect();
        let stale: Vec<String> = self
            .live
            .iter()
            .filter(|path| !incoming_paths.contains(path.as_str()))
            .cloned()
            .collect();
        let newly_mounted = incoming_paths
            .iter()
            .filter(|path| !self.ever.contains(**path))
            .count();
        let attempted = self.ever.len() + newly_mounted;
        if attempted > self.limit {
            return Err(ControllerError::MountLimitExceeded {
                limit: self.limit,
                attempted,
            });
        }
        Ok(stale)
    }

    /// Records `incoming` as the current projection.
    ///
    /// Called before the mounts are attempted: a failing `mount_thing` may still have
    /// mounted some of the paths on the bus, so they must count against the cap.
    fn commit(&mut self, incoming: &[Path]) {
        self.live = incoming
            .iter()
            .map(|path| path.as_str().to_string())
            .collect();
        self.ever.extend(self.live.iter().cloned());
    }

    /// Number of distinct Thing paths this instance has ever mounted.
    fn len(&self) -> usize {
        self.ever.len()
    }
}

/// Outcome of one forced session re-verify, as delivered to every waiting caller.
#[derive(Debug, Clone)]
enum ReverifyOutcome {
    /// Pair-Verify succeeded, `/accessories` was re-read, Things re-mounted and
    /// `ev: true` subscriptions re-sent.
    Verified,
    /// The re-verify failed; the runner keeps its ordinary reconnect/backoff loop.
    Failed {
        /// Stable machine-readable error code.
        code: &'static str,
        /// Human-readable detail (never contains key material or a setup code).
        message: String,
    },
}

/// Cooperative signal used to force a session re-verify.
///
/// A request is a monotonically increasing generation counter observed by the
/// runner loop through a `watch` channel, so:
/// - a request never races the running `EVENT/1.0` stream loop (the loop itself
///   performs the re-verify, so two encrypted sessions can never exist at once), and
/// - a request raised while one is already being served collapses into the next
///   iteration instead of queueing an unbounded number of reconnects.
///
/// Every caller that asked for a generation is answered through its own `oneshot`,
/// so no caller can observe another caller's outcome or hang on a lost signal.
#[derive(Debug)]
struct ReverifyChannel {
    /// Generation requested so far; bumped by every [`HomeKitControllerAdapter::request_reverify`].
    requested: watch::Sender<u64>,
    /// Callers waiting for the outcome of a requested re-verify.
    waiters: Mutex<Vec<oneshot::Sender<ReverifyOutcome>>>,
}

impl ReverifyChannel {
    fn new() -> Self {
        let (requested, _receiver) = watch::channel(0u64);
        Self {
            requested,
            waiters: Mutex::new(Vec::new()),
        }
    }

    /// Registers a waiter and bumps the requested generation, returning it.
    fn request(&self) -> (u64, oneshot::Receiver<ReverifyOutcome>) {
        let (sender, receiver) = oneshot::channel();
        self.waiters.lock().push(sender);
        self.requested.send_modify(|generation| *generation += 1);
        (*self.requested.borrow(), receiver)
    }

    /// Bumps the requested generation without registering a waiter.
    fn request_fire_and_forget(&self) -> u64 {
        self.requested.send_modify(|generation| *generation += 1);
        *self.requested.borrow()
    }

    /// Takes every waiter registered before the current generation was requested.
    fn take_waiters(&self) -> Vec<oneshot::Sender<ReverifyOutcome>> {
        std::mem::take(&mut *self.waiters.lock())
    }

    /// Answers every pending waiter with `outcome`.
    fn settle(waiters: Vec<oneshot::Sender<ReverifyOutcome>>, outcome: ReverifyOutcome) {
        for waiter in waiters {
            let _ = waiter.send(outcome.clone());
        }
    }
}

impl ControllerShared {
    fn take_setup_code(&self) -> Option<String> {
        self.setup_code.lock().clone()
    }

    fn clear_setup_code(&self) {
        if let Some(mut code) = self.setup_code.lock().take() {
            code.zeroize();
        }
    }

    fn resolve_accessory(&self) -> Result<Option<PairedAccessory>, ControllerError> {
        if let Some(accessory_id) = &self.config.accessory_id {
            return match self.store.get_accessory(accessory_id) {
                Some(accessory) => Ok(Some(accessory)),
                None => Err(ControllerError::NotPaired(
                    "configured accessory pairing is not present in the controller store"
                        .to_string(),
                )),
            };
        }
        Ok(self.store.primary_accessory())
    }

    /// Resolves the pairing a forced re-verify must use, refusing to pair.
    ///
    /// A forced re-verify must never run Pair-Setup: the one-shot setup code stays
    /// untouched and an unpaired Controller fails closed instead of silently
    /// consuming (and possibly burning) the accessory's Pair-Setup attempt budget.
    fn verify_only_accessory(&self) -> Result<PairedAccessory, ControllerError> {
        self.resolve_accessory()?.ok_or_else(|| {
            ControllerError::NotPaired(
                "a forced re-verify requires a stored accessory pairing; Pair-Setup is never \
                 retried from a re-verify"
                    .to_string(),
            )
        })
    }
}

/// Apple HomeKit HAP-IP Controller Adapter bound to one accessory address.
pub struct HomeKitControllerAdapter {
    app: Arc<AdapterApp>,
    shared: Arc<ControllerShared>,
    synced: watch::Receiver<bool>,
}

impl HomeKitControllerAdapter {
    /// Builds the Adapter (manifest, schemas, Request handlers, background runner).
    pub fn build(
        config: HomeKitControllerConfig,
        store: Arc<dyn ControllerPairingStore>,
    ) -> SdkResult<Self> {
        Self::build_inner(config, store, None)
    }

    fn build_inner(
        config: HomeKitControllerConfig,
        store: Arc<dyn ControllerPairingStore>,
        mdns_feed: Option<tokio::sync::mpsc::Receiver<MdnsObservation>>,
    ) -> SdkResult<Self> {
        let owned_prefix = Path::new(config.owned_prefix.as_str())?;
        let handler_glob = if owned_prefix.as_str() == "/" {
            "/**".to_string()
        } else {
            format!("{}/**", owned_prefix.as_str())
        };

        let (synced_tx, synced_rx) = watch::channel(false);

        let mut config = config;
        let setup_code = config.setup_code.take();
        let max_total_mounted_things = config.max_total_mounted_things;
        let refresh = mdns_refresh::RefreshState::new(config.target, mdns_feed);
        let shared = Arc::new(ControllerShared {
            config: Arc::new(config),
            owned_prefix,
            store,
            active: RwLock::new(None),
            synced: synced_tx,
            setup_code: Mutex::new(setup_code),
            reverify: ReverifyChannel::new(),
            mounted: Mutex::new(MountRegistry::new(max_total_mounted_things)),
            mdns: Mutex::new(ConfigNumberWatcher::new()),
            refresh,
        });

        let mut builder = AdapterApp::builder(ADAPTER_NAME, shared.config.owned_prefix.as_str())?
            .principal_kind(PrincipalKind::Adapter)
            .register_schemas(vec![
                schemas::switch_schema(),
                schemas::brightness_schema(),
                color_schema(),
                schemas::color_temp_schema(),
                schemas::temperature_schema(),
                schemas::humidity_schema(),
                motion_schema(),
                schemas::occupancy_schema(),
                contact_schema(),
                lock_schema(),
                schemas::cover_schema(),
                schemas::thermostat_schema(),
                fan_schema(),
                outlet_schema(),
                battery_schema(),
                blind_schema(),
                security_system_schema(),
                smoke_schema(),
                co_schema(),
                leak_schema(),
                illuminance_schema(),
                co2_schema(),
                air_quality_schema(),
                door_schema(),
                window_schema(),
                valve_schema(),
                air_purifier_schema(),
                humidifier_schema(),
                heater_cooler_schema(),
                button_schema(),
                schemas::doorbell_ring_schema(shared.config.event_history),
                tv_schema(),
                media_player_schema(),
            ])
            .emit_schemas(emitted_schemas())
            .egress_local_only(LOCAL_ONLY_CIDRS.iter().copied())
            .secret_direct_local(SECRET_HANDLE);

        for schema in writable_schemas() {
            let handler_shared = Arc::clone(&shared);
            builder = builder.on_request_json(
                handler_glob.clone(),
                SchemaPattern::Exact(schema),
                move |request| {
                    let shared = Arc::clone(&handler_shared);
                    async move { handle_request(&shared, request).await }
                },
            )?;
        }

        let runner_shared = Arc::clone(&shared);
        builder = builder.on_run(move |runtime| {
            let shared = Arc::clone(&runner_shared);
            async move { mdns_refresh::run_with_feed(runtime, shared).await }
        });

        Ok(Self {
            app: Arc::new(builder.build()?),
            shared,
            synced: synced_rx,
        })
    }

    /// Returns the underlying [`AdapterApp`] for mounting on a Totem bus.
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until pairing, the initial `GET /accessories` mount and the `ev: true`
    /// subscription have all completed (no sleeps involved).
    pub async fn wait_synced(&self) -> SdkResult<()> {
        let mut receiver = self.synced.clone();
        loop {
            if *receiver.borrow_and_update() {
                return Ok(());
            }
            receiver.changed().await.map_err(|_| {
                SdkError::Disconnected(
                    "HomeKit controller runner stopped before synchronizing".to_string(),
                )
            })?;
        }
    }

    /// Asks the runner to re-establish its encrypted session **now**, without
    /// waiting for the reconnect backoff, and returns the requested generation.
    ///
    /// The runner itself performs the work, so this is safe to call concurrently
    /// with the running `EVENT/1.0` stream loop: the loop drops its current session,
    /// opens a fresh connection, runs Pair-Verify against the **pinned** accessory
    /// LTPK, re-reads `GET /accessories`, re-mounts the projected Things and re-sends
    /// every `ev: true` subscription. Pair-Setup is never attempted from this path, so
    /// the one-shot setup code is never consumed or burned, and the egress policy
    /// ([`EgressRule::LocalOnly`](totem_adapter_sdk::http::EgressRule::LocalOnly)) is
    /// validated before any socket is opened.
    ///
    /// This is fire-and-forget; use [`HomeKitControllerAdapter::reverify`] to wait for
    /// the outcome.
    pub fn request_reverify(&self) -> u64 {
        self.shared.reverify.request_fire_and_forget()
    }

    /// Forces a session re-verify and waits for its outcome.
    ///
    /// See [`HomeKitControllerAdapter::request_reverify`] for exactly what the runner
    /// does. Resolves with `Ok(())` once a fresh Pair-Verify session is synchronized,
    /// or with an error describing why the re-verify failed — in which case the
    /// ordinary reconnect/backoff loop keeps running and may retry on its own.
    ///
    /// A re-verify never pairs: an unpaired Controller returns a `not_paired` error
    /// instead of falling back to Pair-Setup.
    pub async fn reverify(&self) -> SdkResult<()> {
        let (_generation, outcome) = self.shared.reverify.request();
        let outcome = outcome.await.map_err(|_| {
            SdkError::Disconnected(
                "HomeKit controller runner stopped before the requested re-verify \
                 completed"
                    .to_string(),
            )
        })?;
        match outcome {
            ReverifyOutcome::Verified => Ok(()),
            ReverifyOutcome::Failed { code, message } => Err(SdkError::handler(code, message)),
        }
    }

    /// Returns `true` while an encrypted, fully synchronized session is active.
    pub fn is_synced(&self) -> bool {
        self.shared.active.read().is_some()
    }

    /// Folds one `_hap._tcp` mDNS TXT record into this Adapter's configuration-number
    /// watcher and forces a session re-verify when the accessory says its database
    /// changed.
    ///
    /// HAP R2 Section 6.4.1 requires an accessory to bump `c#` whenever its accessory
    /// database changes. This method is the whole Controller-side reaction:
    ///
    /// - the record is parsed and folded into a bounded, pure
    ///   [`ConfigNumberWatcher`], which reports a [`ConfigChange`];
    /// - a [`ConfigChange::Unchanged`] advertisement is a no-op, so a chatty
    ///   accessory re-announcing itself costs nothing;
    /// - anything else (`FirstSeen`, `Bumped`, `Decreased`) bumps the re-verify
    ///   generation through [`HomeKitControllerAdapter::request_reverify`], which
    ///   makes the running loop drop its session, re-run Pair-Verify against the
    ///   pinned `AccessoryLTPK`, re-read `GET /accessories`, re-mount the projected
    ///   Things and re-send every `ev: true` subscription.
    ///
    /// The advertisement is **never** trusted: a `c#` bump only ever asks the runner to
    /// re-verify, and the re-verify re-validates the target against the strictly local
    /// egress policy and re-verifies the accessory signature. Pair-Setup is never
    /// attempted, so a spoofed packet can neither consume the one-shot setup code nor
    /// leak a credential. An unparsable record is refused with an [`MdnsError`] and
    /// changes nothing.
    ///
    /// Returns the [`ConfigChange`] so a caller can log or surface it.
    pub fn observe_mdns_txt(&self, rdata: &[u8]) -> Result<ConfigChange, MdnsError> {
        let change = self.shared.mdns.lock().observe_rdata(rdata)?;
        if change.requires_refresh() {
            tracing::info!(
                device_id = %self.shared.mdns.lock().len(),
                change = ?change,
                "HomeKit accessory advertised a configuration-number change; forcing a re-verify"
            );
            self.request_reverify();
        }
        Ok(change)
    }

    /// Same as [`HomeKitControllerAdapter::observe_mdns_txt`] for already-decoded
    /// `key=value` TXT pairs.
    pub fn observe_mdns_txt_pairs(
        &self,
        pairs: &[(String, String)],
    ) -> Result<ConfigChange, MdnsError> {
        let record = parse_txt_pairs(pairs)?;
        let change = self.shared.mdns.lock().observe(&record);
        if change.requires_refresh() {
            tracing::info!(
                device_id = %record.device_id,
                change = ?change,
                "HomeKit accessory advertised a configuration-number change; forcing a re-verify"
            );
            self.request_reverify();
        }
        Ok(change)
    }

    /// Last HAP configuration number (`c#`) observed for `device_id`, if any.
    pub fn last_config_number(&self, device_id: &str) -> Option<u32> {
        self.shared.mdns.lock().last_config_number(device_id)
    }

    /// Pairing-management convenience: lists every controller pairing the accessory
    /// currently knows (HAP R2 Section 6.9.4).
    ///
    /// Requires an encrypted session; an unsynchronized Controller returns a
    /// `not_synced` handler error rather than dialing.
    pub async fn list_pairings(&self) -> SdkResult<Vec<PairingRecord>> {
        let active = self.active_session()?;
        active.client.list_pairings().await.map_err(|error| {
            SdkError::handler(format!("homekit_{}", error.code()), error.to_string())
        })
    }

    /// Pairing-management convenience: revokes `controller_id` on the accessory
    /// (HAP R2 Section 6.9.3).
    ///
    /// The accessory only honours this from an **Admin** pairing and answers with a
    /// HAP `Authentication` error otherwise, which surfaces as a `pairing_error`.
    pub async fn remove_pairing(&self, controller_id: &[u8]) -> SdkResult<()> {
        let active = self.active_session()?;
        active
            .client
            .remove_pairing(controller_id)
            .await
            .map_err(|error| {
                SdkError::handler(format!("homekit_{}", error.code()), error.to_string())
            })
    }

    fn active_session(&self) -> SdkResult<Arc<ActiveSession>> {
        self.shared.active.read().clone().ok_or_else(|| {
            SdkError::handler(
                "not_synced",
                "HomeKit controller has not synchronized with the accessory yet",
            )
        })
    }
}

async fn handle_request(
    shared: &Arc<ControllerShared>,
    request: RequestContext,
) -> SdkResult<HandlerResponse> {
    let schema: SchemaName = request.schema().clone();
    let path = request.path().clone();
    let payload = request.payload().clone();

    let active = shared.active.read().clone().ok_or_else(|| {
        SdkError::handler(
            "not_synced",
            "HomeKit controller has not synchronized with the accessory yet",
        )
    })?;
    let plan = active
        .projection
        .write_plan(&path, &schema, &payload)
        .ok_or_else(|| {
            SdkError::handler(
                "not_supported",
                format!(
                    "{} can't set any of that: it only reports it, or takes other settings",
                    active.projection.thing_name(&path)
                ),
            )
        })?;

    let command = active.words.command_started(path.as_str());
    let position = active
        .client
        .put_characteristics_positioned(&plan.body)
        .await
        .map_err(|error| match error {
            // The accessory refused one setting: say which, and why, in words.
            ControllerError::CharacteristicStatus { aid, iid, status } => {
                let (code, words) = active.projection.refusal_words(&path, aid, iid, status);
                SdkError::handler(code, words)
            }
            error => SdkError::handler(format!("homekit_{}", error.code()), error.to_string()),
        })?;

    // Only non-Critical, fully-specified schemas may echo the requested state as a
    // causally linked Fact:
    //
    // - `lock@1` and `cover@1` are physically Critical. The accessory is the only
    //   authority for `LockCurrentState` / `CurrentDoorState`, so optimistically
    //   claiming `locked: true` or `position: 0` before the mechanism reports back
    //   would publish a lie about a lock or barrier. The authoritative retained Fact
    //   arrives as an `EVENT/1.0` push from the accessory.
    // - `thermostat@1`, `fan@1` and `color@1` writes may be partial (`mode` only,
    //   `target_celsius` only, `on` without `speed`, `hue` without `saturation`), so
    //   echoing them would overwrite the retained Fact with partial state.
    //
    // A Fact that the bus refuses (for example an unpinned `SafetyClass::Critical`
    // Grant) must never turn a physically successful actuation into a reported
    // failure: reporting it would invite the caller to retry and double-actuate.
    // An accessory never pushes the effects of a write back to the controller that made it
    // (HAP R2 Section 6.8), so a thermostat that stops heating once set to its room's
    // temperature would never be seen to. What the device reports is read again, after the
    // write, and taken like a push. A protected kind is left to its own report.
    let read_back = !matches!(
        schema.family(),
        "lock" | "cover" | "door" | "valve" | "security_system"
    );
    let response = write_answer(&active, &request, &schema, &path, &plan, command, position);
    if read_back {
        let ids = active.projection.readable_ids(&path);
        if !ids.is_empty() {
            match active.client.get_characteristics_positioned(&ids).await {
                Ok((read_at, value)) => emit_read_back(
                    &request,
                    &active.words,
                    read_at,
                    &path,
                    active.projection.event_updates(&value),
                ),
                Err(error) => tracing::debug!(
                    path = %path,
                    error = %error,
                    "A HomeKit accessory took a change, but reading it again failed"
                ),
            }
        }
    }
    Ok(response)
}

/// Records what a write did as the device's state, and answers with what was applied.
fn write_answer(
    active: &ActiveSession,
    request: &RequestContext,
    schema: &SchemaName,
    path: &Path,
    plan: &WritePlan,
    command: totem_adapter_sdk::WordStamp,
    position: u64,
) -> HandlerResponse {
    if !emits_write_fact(schema, plan.complete) {
        // The accessory took a partial write (a fan's `on` without its speed). It never
        // pushes that back to this controller, so the state is what it had plus what it took,
        // composed like a push. Nothing is composed for a protected kind.
        let updates = active.projection.confirmed_write_updates(schema, plan);
        if !updates.is_empty() {
            let _ = active.words.confirm_in_order(path.as_str(), command, position, || {
                for update in updates.into_iter().filter(|update| &update.path == path) {
                    if let Err(error) = request.emit_fact_caused_by(update.schema, update.payload) {
                        tracing::warn!(
                            path = %path,
                            error = %error,
                            "A HomeKit accessory did what was asked, but the hub refused to record it"
                        );
                    }
                }
            });
        }
        return HandlerResponse::json(plan.normalized.clone());
    }
    // Published only when nothing the reader read after this write's response was published
    // already for the Thing.
    let emitted = active
        .words
        .confirm_in_order(path.as_str(), command, position, || {
            request.emit_fact_caused_by(schema.clone(), plan.normalized.clone())
        });
    if let Some(Err(error)) = emitted {
        tracing::warn!(
            path = %path,
            error = %error,
            "A HomeKit accessory did what was asked, but the hub refused to record it"
        );
    }
    HandlerResponse::json(plan.normalized.clone())
}

/// Emits what was read again after a write, for the written Thing only, in the reader's
/// order: a push read after it wins over it.
fn emit_read_back(
    request: &RequestContext,
    words: &LastWord,
    read_at: u64,
    path: &Path,
    updates: Vec<FactUpdate>,
) {
    for update in updates.into_iter().filter(|update| &update.path == path) {
        let emitted = words.device_said_in_order(
            update.path.as_str(),
            update.schema.as_str(),
            &update.payload,
            read_at,
            || request.emit_fact_caused_by(update.schema.clone(), update.payload.clone()),
        );
        if let Some((Err(error), _)) = emitted {
            tracing::debug!(path = %path, error = %error, "A HomeKit reading was not recorded");
        }
    }
}

/// Returns `true` when a successful write may safely echo its payload as a Fact.
///
/// `lock@1`, `cover@1`, `door@1`, `valve@1` and `security_system@1` are Critical (only
/// the accessory owns the confirmed state), `thermostat@1` writes may be partial, and
/// any schema whose planned HAP write was incomplete (`complete == false`) must not
/// publish a partial retained Fact.
fn emits_write_fact(schema: &SchemaName, complete: bool) -> bool {
    complete
        && !matches!(
            schema.family(),
            "lock" | "cover" | "door" | "valve" | "security_system" | "thermostat"
        )
}

/// Why [`stream_events`] returned, so the runner knows whether to reconnect at once.
enum StreamExit {
    /// The supervisor asked the adapter to stop.
    Shutdown,
    /// The encrypted session ended (peer close, error or poison).
    Closed,
    /// An operator or test forced a session re-verify.
    Reverify,
}

async fn run_controller(runtime: AdapterRuntime, shared: Arc<ControllerShared>) -> SdkResult<()> {
    let mut shutdown = runtime.shutdown();
    let mut backoff = shared.config.reconnect_initial_delay;
    let mut reverify_requests = shared.reverify.requested.subscribe();
    let mut served_generation: u64 = 0;

    let outcome = loop {
        if *shutdown.borrow() {
            break Ok(());
        }

        // A pending re-verify request is served with the verify-only path: Pair-Setup
        // is never retried, so the one-shot setup code stays untouched.
        let requested = *reverify_requests.borrow_and_update();
        let forced = requested > served_generation;
        let waiters = if forced {
            served_generation = requested;
            shared.reverify.take_waiters()
        } else {
            Vec::new()
        };

        let attempt = if forced {
            bounded_attempt("forced re-verify", reverify_session(&runtime, &shared)).await
        } else {
            bounded_attempt("synchronization", synchronize(&runtime, &shared)).await
        };

        match attempt {
            Ok(active) => {
                runtime.connected();
                *shared.active.write() = Some(Arc::clone(&active));
                let _ = shared.synced.send(true);
                backoff = shared.config.reconnect_initial_delay;
                tracing::debug!(
                    things = active.projection.things().len(),
                    forced_reverify = forced,
                    "HomeKit controller synchronized with accessory"
                );
                if forced {
                    ReverifyChannel::settle(waiters, ReverifyOutcome::Verified);
                }

                let exit = stream_events(
                    &runtime,
                    &active,
                    &mut shutdown,
                    &mut reverify_requests,
                    served_generation,
                )
                .await;
                *shared.active.write() = None;
                if matches!(exit, StreamExit::Shutdown) {
                    break Ok(());
                }
                if matches!(exit, StreamExit::Reverify) {
                    // Skip the remaining backoff: the re-verify was asked for now.
                    continue;
                }
                runtime.not_connected("the accessory closed the connection");
            }
            Err(error) => {
                runtime.not_connected(&error);
                *shared.active.write() = None;
                if forced {
                    ReverifyChannel::settle(
                        waiters,
                        ReverifyOutcome::Failed {
                            code: error.code(),
                            message: error.to_string(),
                        },
                    );
                } else if let ControllerError::Pairing(code) = &error {
                    if is_terminal_pairing_error(*code) {
                        // Wipe the one-shot setup code and stop retrying: HAP locks
                        // an accessory out after a bounded number of failed
                        // Pair-Setup attempts, so looping every few seconds would
                        // burn through that lockout for nothing.
                        shared.clear_setup_code();
                        tracing::error!(
                            code = ?code,
                            "HomeKit Pair-Setup failed with a terminal error; the setup code \
                             was wiped and Pair-Setup retries are disabled"
                        );
                        break Err(SdkError::handler(
                            "pairing_rejected",
                            format!(
                                "HAP Pair-Setup failed with terminal error {code:?}; \
                                 setup code wiped and pairing retries disabled"
                            ),
                        ));
                    }
                    if is_throttled_pairing_error(*code) {
                        backoff = backoff.max(PAIRING_BACKOFF_FLOOR);
                        tracing::warn!(
                            code = ?code,
                            backoff_ms = backoff.as_millis(),
                            "HomeKit accessory asked the controller to back off pairing"
                        );
                    }
                }
                tracing::warn!(
                    code = error.code(),
                    error = %error,
                    forced_reverify = forced,
                    "HomeKit controller could not synchronize with accessory"
                );
            }
        }

        if *shutdown.borrow() {
            break Ok(());
        }

        let delay = backoff;
        backoff = backoff
            .saturating_mul(2)
            .min(shared.config.reconnect_max_delay);
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break Ok(());
                }
            }
            // A re-verify request during the backoff window must not wait it out.
            changed = reverify_requests.changed() => {
                if changed.is_err() {
                    break Ok(());
                }
            }
            () = tokio::time::sleep(delay) => {}
        }
    };

    // Never leave a caller waiting forever: every outstanding re-verify request is
    // answered when the runner stops for any reason.
    let pending = shared.reverify.take_waiters();
    if !pending.is_empty() {
        ReverifyChannel::settle(
            pending,
            ReverifyOutcome::Failed {
                code: "runner_stopped",
                message: "HomeKit controller runner stopped before the requested re-verify \
                          completed"
                    .to_string(),
            },
        );
    }
    outcome
}

/// Returns `true` when a Pair-Setup error can never succeed by simply retrying.
fn is_terminal_pairing_error(code: TlvErrorCode) -> bool {
    matches!(
        code,
        TlvErrorCode::Authentication | TlvErrorCode::MaxTries | TlvErrorCode::Unavailable
    )
}

/// Returns `true` when an accessory explicitly asked for a pairing backoff.
fn is_throttled_pairing_error(code: TlvErrorCode) -> bool {
    matches!(code, TlvErrorCode::Busy | TlvErrorCode::Backoff)
}

/// Runs one whole synchronization attempt under [`SYNC_TIMEOUT`].
///
/// Every single exchange inside the attempt is already bounded, but a hostile device
/// that answers just inside each per-exchange window — or an accessory database that
/// needs many subscription batches — could otherwise keep the runner (and a forced
/// [`HomeKitControllerAdapter::reverify`] waiting on it) busy forever. Exceeding the
/// deadline is an ordinary [`ControllerError::Timeout`], so the reconnect/backoff
/// loop handles it like any other failure and every re-verify waiter is answered.
async fn bounded_attempt<F>(what: &str, attempt: F) -> Result<Arc<ActiveSession>, ControllerError>
where
    F: std::future::Future<Output = Result<Arc<ActiveSession>, ControllerError>>,
{
    bounded_attempt_with_timeout(what, attempt, SYNC_TIMEOUT).await
}

/// [`bounded_attempt`] with an explicit deadline (the production deadline is
/// [`SYNC_TIMEOUT`]).
async fn bounded_attempt_with_timeout<F>(
    what: &str,
    attempt: F,
    deadline: Duration,
) -> Result<Arc<ActiveSession>, ControllerError>
where
    F: std::future::Future<Output = Result<Arc<ActiveSession>, ControllerError>>,
{
    match tokio::time::timeout(deadline, attempt).await {
        Ok(result) => result,
        Err(_) => {
            tracing::error!(
                what,
                timeout_secs = deadline.as_secs(),
                "HomeKit controller attempt exceeded its overall deadline; giving up on it"
            );
            Err(ControllerError::Timeout(format!(
                "HomeKit {what} exceeded the overall {deadline:?} deadline"
            )))
        }
    }
}

async fn synchronize(
    runtime: &AdapterRuntime,
    shared: &Arc<ControllerShared>,
) -> Result<Arc<ActiveSession>, ControllerError> {
    let client = HapClient::connect(
        shared.refresh.current_target(),
        local_only_policy(),
        shared.store.identity(),
    )
    .await?;

    match shared.resolve_accessory()? {
        Some(accessory) => {
            client
                .pair_verify(&accessory.accessory_id, &accessory.ltpk)
                .await?;
        }
        None => {
            let setup_code = shared.take_setup_code().ok_or_else(|| {
                ControllerError::NotPaired(
                    "no stored accessory pairing and no setup code configured".to_string(),
                )
            })?;
            let zeroized = Zeroizing::new(setup_code);
            let paired = client
                .pair_setup(
                    zeroized.as_str(),
                    &shared.config.accessory_label,
                    shared.store.as_ref(),
                )
                .await?;
            drop(zeroized);
            // The setup code is single-use: wipe the stored copy once pairing succeeded.
            shared.clear_setup_code();
            client
                .pair_verify(&paired.accessory_id, &paired.ltpk)
                .await?;
        }
    }

    mount_and_subscribe(runtime, shared, client).await
}

/// Re-establishes the encrypted session and re-verifies it, **without ever pairing**.
///
/// Differences from [`synchronize`], all deliberate:
/// - the stored pairing is resolved *before* any socket is opened, so an unpaired
///   Controller fails closed (`ControllerError::NotPaired`) instead of consuming the
///   one-shot setup code or burning an accessory's Pair-Setup attempt budget;
/// - the target is validated against the strictly local [`EgressPolicy`] before
///   dialing, and Pair-Verify always runs against the pinned `AccessoryLTPK`
///   ([`HapClient::pair_verify`] never skips signature verification), so the MITM
///   protection of the original session is preserved;
/// - `/accessories` is re-read, the projected Things are re-mounted and every
///   `ev: true` subscription is re-sent on the new session.
async fn reverify_session(
    runtime: &AdapterRuntime,
    shared: &Arc<ControllerShared>,
) -> Result<Arc<ActiveSession>, ControllerError> {
    let accessory = shared.verify_only_accessory()?;
    // A newly advertised address is tried first and only becomes the target once a
    // session verified against the pinned LTPK is mounted there (see `mdns_refresh`).
    let dial = mdns_refresh::DialAttempt::start(&shared.refresh);
    check_target(&local_only_policy(), dial.addr())?;

    let client = HapClient::connect(dial.addr(), local_only_policy(), shared.store.identity())
        .await?;
    client
        .pair_verify(&accessory.accessory_id, &accessory.ltpk)
        .await?;

    let active = mount_and_subscribe(runtime, shared, client).await?;
    dial.verified();
    Ok(active)
}

/// Reads `GET /accessories`, projects it, mounts the Things and subscribes to pushes.
async fn mount_and_subscribe(
    runtime: &AdapterRuntime,
    shared: &Arc<ControllerShared>,
    client: HapClient,
) -> Result<Arc<ActiveSession>, ControllerError> {
    let accessories = client.get_accessories().await?;
    let projection = Arc::new(
        Projection::parse(&accessories, &shared.owned_prefix).map_err(|error| {
            ControllerError::Protocol(format!("failed to project accessory database: {error}"))
        })?,
    );

    // Diff against everything mounted so far and enforce the hard cap *before* any
    // mount: projected paths derive from the accessory's mutable `Name`, and the SDK
    // cannot unmount, so mounting must fail closed instead of growing without bound.
    let incoming: Vec<Path> = projection
        .things()
        .iter()
        .map(|thing| thing.path.clone())
        .collect();
    {
        let mut registry = shared.mounted.lock();
        let stale = registry.plan(&incoming)?;
        tracing::debug!(
            projected_things = incoming.len(),
            mounted_total = registry.len(),
            "HomeKit controller mount plan"
        );
        if !stale.is_empty() {
            tracing::warn!(
                stale_things = stale.len(),
                paths = ?stale,
                "The HomeKit accessory no longer has these parts; they stay in the hub, not \
                 answering, until the HomeKit accessories integration is restarted"
            );
        }
        registry.commit(&incoming);
    }

    for thing in projection.things() {
        runtime
            .mount_thing(
                thing.path.as_str(),
                thing.schemas_emitted.clone(),
                thing.schemas_accepted.clone(),
            )
            .map_err(|error| {
                ControllerError::Protocol(format!(
                    "failed to mount Thing '{}': {error}",
                    thing.path
                ))
            })?;
    }
    // The snapshot was read before any push, so it comes first in the session's order.
    let words = LastWord::new();
    emit_updates(runtime, &words, 0, projection.initial_updates());

    client
        .subscribe_characteristics(projection.subscription_ids())
        .await?;

    Ok(Arc::new(ActiveSession {
        client,
        projection,
        words,
    }))
}

async fn stream_events(
    runtime: &AdapterRuntime,
    active: &Arc<ActiveSession>,
    shutdown: &mut watch::Receiver<bool>,
    reverify: &mut watch::Receiver<u64>,
    served_generation: u64,
) -> StreamExit {
    let Some(mut events) = active.client.take_event_rx().await else {
        return StreamExit::Closed;
    };

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return StreamExit::Shutdown;
                }
            }
            changed = reverify.changed() => {
                // Only a *newer* generation interrupts the stream: a stale
                // notification can never tear down a healthy session. A closed
                // channel means the shared state is gone, so stop instead of
                // spinning on an immediately-ready branch.
                match changed {
                    Ok(()) if *reverify.borrow_and_update() > served_generation => {
                        return StreamExit::Reverify;
                    }
                    Ok(()) => {}
                    Err(_) => return StreamExit::Closed,
                }
            }
            () = active.client.wait_closed() => return StreamExit::Closed,
            message = events.recv() => match message {
                Some((position, value)) => emit_updates(
                    runtime,
                    &active.words,
                    position,
                    active.projection.event_updates(&value),
                ),
                None => return StreamExit::Closed,
            },
        }
    }
}

fn emit_updates(
    runtime: &AdapterRuntime,
    words: &LastWord,
    position: u64,
    updates: Vec<FactUpdate>,
) {
    for update in updates {
        let Some(thing) = runtime.thing(update.path.as_str()) else {
            tracing::debug!(
                path = %update.path,
                schema = %update.schema,
                "skipping HomeKit Fact for unmounted Thing"
            );
            continue;
        };
        let emitted = words.device_said_in_order(
            update.path.as_str(),
            update.schema.as_str(),
            &update.payload,
            position,
            || thing.emit(update.schema.clone(), update.payload.clone()),
        );
        if let Some((Err(error), _)) = emitted {
            tracing::debug!(
                path = %update.path,
                error = %error,
                "failed to emit HomeKit Fact"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use totem_adapter_sdk::TestHarness;

    fn store() -> Arc<dyn ControllerPairingStore> {
        Arc::new(InMemoryControllerStore::new("totem-controller-unit").expect("store"))
    }

    fn shared(
        config: HomeKitControllerConfig,
        store: Arc<dyn ControllerPairingStore>,
    ) -> Arc<ControllerShared> {
        let owned_prefix = Path::new(config.owned_prefix.as_str()).expect("static prefix");
        let mut config = config;
        let setup_code = config.setup_code.take();
        let max_total_mounted_things = config.max_total_mounted_things;
        let target = config.target;
        let (synced, _receiver) = watch::channel(false);
        Arc::new(ControllerShared {
            config: Arc::new(config),
            owned_prefix,
            store,
            active: RwLock::new(None),
            synced,
            setup_code: Mutex::new(setup_code),
            reverify: ReverifyChannel::new(),
            mounted: Mutex::new(MountRegistry::new(max_total_mounted_things)),
            mdns: Mutex::new(ConfigNumberWatcher::new()),
            refresh: mdns_refresh::RefreshState::new(target, None),
        })
    }

    fn paths(raw: &[&str]) -> Vec<Path> {
        raw.iter()
            .map(|path| Path::new(path).expect("static path"))
            .collect()
    }

    /// A loopback listener that accepts and immediately drops every connection, so a
    /// re-verify attempt can never pair, verify or reach a real accessory.
    async fn dead_end_loopback() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("bound address");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        addr
    }

    #[test]
    fn a_forced_reverify_never_falls_back_to_pair_setup() {
        // No stored pairing: a forced re-verify must fail closed instead of consuming
        // the one-shot setup code.
        let shared = shared(
            HomeKitControllerConfig::new("127.0.0.1:1".parse().expect("static address"))
                .with_setup_code("111-22-333"),
            store(),
        );
        let error = shared
            .verify_only_accessory()
            .expect_err("an unpaired controller must not re-verify");
        assert!(matches!(error, ControllerError::NotPaired(_)));
        assert_eq!(error.code(), "not_paired");
        assert!(
            shared.setup_code.lock().is_some(),
            "a failed re-verify must never burn the one-shot setup code"
        );

        // With a stored pairing the re-verify uses exactly that pinned LTPK.
        let paired =
            PairedAccessory::new(b"accessory-a".to_vec(), [7u8; 32], "test").expect("accessory");
        shared.store.put_accessory(paired.clone()).expect("put");
        let resolved = shared.verify_only_accessory().expect("stored pairing");
        assert_eq!(resolved.accessory_id, paired.accessory_id);
        assert_eq!(resolved.ltpk, paired.ltpk);
    }

    #[test]
    fn reverify_requests_are_generation_ordered_and_answered_individually() {
        let channel = ReverifyChannel::new();
        let (first_generation, first) = channel.request();
        let (second_generation, mut second) = channel.request();
        assert!(second_generation > first_generation);

        let waiters = channel.take_waiters();
        assert_eq!(waiters.len(), 2, "every caller must get its own waiter");
        ReverifyChannel::settle(
            waiters,
            ReverifyOutcome::Failed {
                code: "not_paired",
                message: "no stored pairing".to_string(),
            },
        );

        // Both callers are answered, each through its own channel.
        let outcome = second.try_recv().expect("waiter must be answered");
        assert!(matches!(
            outcome,
            ReverifyOutcome::Failed {
                code: "not_paired",
                ..
            }
        ));
        let mut first = first;
        assert!(matches!(
            first.try_recv().expect("waiter must be answered"),
            ReverifyOutcome::Failed { .. }
        ));
        // A fire-and-forget request bumps the generation without registering a waiter.
        let third = channel.request_fire_and_forget();
        assert!(third > second_generation);
        assert!(channel.take_waiters().is_empty());
    }

    #[test]
    fn reverify_refuses_a_non_local_target_before_dialing() {
        // The re-verify path validates the target against the strictly local egress
        // policy, so a public or cloud-metadata address never opens a socket.
        for target in ["203.0.113.10:80", "169.254.169.254:80"] {
            let addr: SocketAddr = target.parse().expect("static address");
            let error = check_target(&local_only_policy(), addr)
                .expect_err("non-local re-verify targets must be denied");
            assert!(matches!(error, ControllerError::EgressDenied(_)));
        }
    }

    #[tokio::test]
    async fn reverify_fails_closed_and_keeps_the_setup_code_when_unpaired() {
        let addr = dead_end_loopback().await;
        let harness = TestHarness::new();
        let adapter = HomeKitControllerAdapter::build(
            HomeKitControllerConfig::new(addr)
                .with_setup_code("111-22-333")
                .with_reconnect_backoff(Duration::from_millis(50), Duration::from_millis(100)),
            store(),
        )
        .expect("controller adapter");
        harness
            .mount_app(adapter.app())
            .await
            .expect("mount controller adapter");

        // The runner may be busy attempting its initial Pair-Setup against the dead
        // end; a forced re-verify must still be answered rather than hang.
        let error = tokio::time::timeout(Duration::from_secs(20), adapter.reverify())
            .await
            .expect("a forced re-verify must be answered")
            .expect_err("an unpaired controller must not re-verify");
        assert!(
            matches!(error, SdkError::Handler { .. }),
            "expected a handler error, got {error}"
        );
        assert!(
            adapter.shared.setup_code.lock().is_some(),
            "a failed re-verify must never consume the one-shot setup code"
        );
        assert!(!adapter.is_synced());
    }

    #[tokio::test]
    async fn request_reverify_is_observable_and_never_panics_while_running() {
        let addr = dead_end_loopback().await;
        let harness = TestHarness::new();
        let adapter = HomeKitControllerAdapter::build(
            HomeKitControllerConfig::new(addr)
                .with_reconnect_backoff(Duration::from_millis(50), Duration::from_millis(100)),
            store(),
        )
        .expect("controller adapter");
        harness
            .mount_app(adapter.app())
            .await
            .expect("mount controller adapter");

        let first = adapter.request_reverify();
        let second = adapter.request_reverify();
        assert!(second > first, "each request bumps the generation");
        harness.shutdown();
    }

    #[test]
    fn only_complete_non_critical_writes_echo_a_fact() {
        let lock_schema = lock();
        let cover_schema = schemas::cover();
        let thermostat_schema = schemas::thermostat();
        let switch_schema = schemas::switch();
        assert!(!emits_write_fact(&lock_schema, true));
        assert!(!emits_write_fact(&cover_schema, true));
        assert!(!emits_write_fact(&thermostat_schema, true));
        assert!(!emits_write_fact(&switch_schema, false));
        assert!(emits_write_fact(&switch_schema, true));
        assert!(emits_write_fact(&fan(), true));
        assert!(!emits_write_fact(&fan(), false));
        // The newly projected Critical schemas must never publish an optimistic Fact
        // either: only the accessory owns the confirmed door, valve or alarm state.
        for critical in [door(), valve(), security_system()] {
            assert!(!emits_write_fact(&critical, true));
        }
    }

    #[test]
    fn new_schemas_are_registered_and_read_only_ones_stay_unwritable() {
        for emitted in emitted_schemas() {
            assert!(
                !matches!(emitted.family(), "unimplemented" | "todo"),
                "unimplemented schema {emitted} must not be advertised"
            );
        }
        for read_only in [
            battery(),
            schemas::occupancy(),
            motion(),
            contact(),
            smoke(),
            co(),
            leak(),
            illuminance(),
            co2(),
            air_quality(),
            button(),
            doorbell_ring(),
        ] {
            assert!(emitted_schemas().contains(&read_only));
            assert!(
                !writable_schemas().contains(&read_only),
                "{read_only} is read-only and must never be accepted as a Request"
            );
        }
        // Every writable schema is also emitted, so a Thing never advertises a Request
        // schema it can never report state under.
        for writable in writable_schemas() {
            assert!(
                emitted_schemas().contains(&writable),
                "{writable} must also be emitted"
            );
        }
        // `cover@1` stays Critical; `blind@1` is deliberately not.
        assert_eq!(
            schemas::cover_schema().safety,
            totem_adapter_sdk::totem_core::SafetyClass::Critical
        );
        assert_eq!(blind_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        assert_eq!(battery_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        assert_eq!(outlet_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        assert_eq!(fan_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        assert_eq!(color_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        assert_eq!(motion_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        // The newly projected physical barriers and security system are Critical.
        for critical in [security_system_schema(), door_schema(), valve_schema()] {
            assert_eq!(
                critical.safety,
                totem_adapter_sdk::totem_core::SafetyClass::Critical,
                "{} must be SafetyClass::Critical",
                critical.name
            );
        }
        // A motorized window and a window covering are deliberately *not* barriers.
        assert_eq!(window_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        assert_eq!(blind_schema().safety, totem_adapter_sdk::totem_core::SafetyClass::Standard);
        // A stateless switch and a doorbell ring are edges, never retained levels.
        assert!(!button_schema().retained);
        assert!(!doorbell_ring_schema().retained);
        // A registration round-trip proves the descriptors are well-formed.
        let _ = json!({
            "battery": battery_schema().name,
            "blind": blind_schema().name,
            "door": door_schema().name,
            "valve": valve_schema().name,
            "security_system": security_system_schema().name,
            "tv": tv_schema().name,
            "media_player": media_player_schema().name,
            "doorbell": doorbell_ring_schema().name,
        });
    }

    #[tokio::test]
    async fn a_configuration_number_bump_forces_a_reverify() {
        let addr = dead_end_loopback().await;
        let harness = TestHarness::new();
        let adapter = HomeKitControllerAdapter::build(
            HomeKitControllerConfig::new(addr)
                .with_reconnect_backoff(Duration::from_millis(50), Duration::from_millis(100)),
            store(),
        )
        .expect("controller adapter");
        harness
            .mount_app(adapter.app())
            .await
            .expect("mount controller adapter");

        let announce = |config_number: u32| {
            encode_txt_rdata(&[
                ("id".to_string(), "02:AA:BB:CC:DD:EE".to_string()),
                ("c#".to_string(), config_number.to_string()),
                ("s#".to_string(), "1".to_string()),
            ])
            .expect("encode TXT rdata")
        };

        let first = adapter.observe_mdns_txt(&announce(1)).expect("first");
        assert!(matches!(first, ConfigChange::FirstSeen { .. }));
        assert!(first.requires_refresh());

        // An unchanged `c#` must not bump the re-verify generation.
        let before = *adapter.shared.reverify.requested.borrow();
        let unchanged = adapter.observe_mdns_txt(&announce(1)).expect("unchanged");
        assert!(matches!(unchanged, ConfigChange::Unchanged { .. }));
        assert_eq!(*adapter.shared.reverify.requested.borrow(), before);

        // A bump must force a re-verify (and therefore a fresh accessory database read).
        let bumped = adapter.observe_mdns_txt(&announce(2)).expect("bumped");
        assert!(matches!(
            bumped,
            ConfigChange::Bumped {
                previous: 1,
                current: 2
            }
        ));
        assert!(*adapter.shared.reverify.requested.borrow() > before);
        assert_eq!(adapter.last_config_number("02:AA:BB:CC:DD:EE"), Some(2));

        // A malformed advertisement changes nothing.
        let before = *adapter.shared.reverify.requested.borrow();
        assert!(adapter.observe_mdns_txt(b"\xff\xff").is_err());
        assert_eq!(*adapter.shared.reverify.requested.borrow(), before);

        harness.shutdown();
    }

    #[tokio::test]
    async fn pairing_management_requires_a_synchronized_session() {
        let addr = dead_end_loopback().await;
        let harness = TestHarness::new();
        let adapter = HomeKitControllerAdapter::build(
            HomeKitControllerConfig::new(addr)
                .with_reconnect_backoff(Duration::from_millis(50), Duration::from_millis(100)),
            store(),
        )
        .expect("controller adapter");
        harness
            .mount_app(adapter.app())
            .await
            .expect("mount controller adapter");

        let error = adapter
            .list_pairings()
            .await
            .expect_err("an unsynchronized controller must not manage pairings");
        assert!(matches!(error, SdkError::Handler { .. }), "got {error}");
        let error = adapter
            .remove_pairing(b"controller-a")
            .await
            .expect_err("an unsynchronized controller must not manage pairings");
        assert!(matches!(error, SdkError::Handler { .. }), "got {error}");

        harness.shutdown();
    }

    #[test]
    fn mount_registry_reports_paths_that_disappeared_and_never_reports_live_ones() {
        let mut registry = MountRegistry::new(MAX_TOTAL_MOUNTED_THINGS);
        let first = paths(&["/homekit/lamp", "/homekit/fan"]);
        assert!(registry.plan(&first).expect("first projection").is_empty());
        registry.commit(&first);
        assert_eq!(registry.len(), 2);

        // Re-synchronizing the same projection is idempotent and reports nothing.
        assert!(registry.plan(&first).expect("same projection").is_empty());
        assert_eq!(registry.len(), 2);

        // An accessory rename leaves a dead Thing behind: it must be reported once,
        // not on every subsequent synchronization.
        let renamed = paths(&["/homekit/reading-lamp", "/homekit/fan"]);
        let stale = registry.plan(&renamed).expect("renamed projection");
        assert_eq!(stale, vec!["/homekit/lamp".to_string()]);
        registry.commit(&renamed);
        assert_eq!(registry.len(), 3);
        assert!(registry.plan(&renamed).expect("stable rename").is_empty());
    }

    #[test]
    fn mount_registry_refuses_to_grow_past_the_cap() {
        let mut registry = MountRegistry::new(3);
        let two = paths(&["/homekit/a", "/homekit/b"]);
        registry.plan(&two).expect("under the cap");
        registry.commit(&two);

        // A third path still fits exactly at the cap.
        let three = paths(&["/homekit/a", "/homekit/b", "/homekit/c"]);
        registry.plan(&three).expect("exactly at the cap");
        registry.commit(&three);
        assert_eq!(registry.len(), 3);

        // A hostile accessory reconnecting under a new name must be refused, and the
        // refusal must not record anything.
        let four = paths(&["/homekit/a", "/homekit/b", "/homekit/c", "/homekit/d"]);
        let error = registry
            .plan(&four)
            .expect_err("mounting past the cap must fail closed");
        assert!(
            matches!(
                error,
                ControllerError::MountLimitExceeded {
                    limit: 3,
                    attempted: 4
                }
            ),
            "got {error}"
        );
        assert_eq!(error.code(), "mount_limit_exceeded");
        assert_eq!(registry.len(), 3);
    }

    #[test]
    fn a_rename_loop_is_bounded_instead_of_unbounded() {
        // The reconnect floor is 200 ms, so an accessory that renames itself on every
        // reconnect used to grow the Thing registry forever.
        let mut registry = MountRegistry::new(8);
        let mut refused = false;
        for generation in 0..1000 {
            let renamed = format!("/homekit/renamed-{generation}");
            let incoming = paths(&[renamed.as_str()]);
            match registry.plan(&incoming) {
                Ok(_) => registry.commit(&incoming),
                Err(error) => {
                    assert!(matches!(
                        error,
                        ControllerError::MountLimitExceeded { limit: 8, .. }
                    ));
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused, "an endless rename loop must hit the cap");
        assert_eq!(registry.len(), 8, "the cap bounds the registry");
    }

    #[test]
    fn the_mount_cap_is_configurable_and_defaults_to_the_documented_value() {
        let target: SocketAddr = "127.0.0.1:1".parse().expect("static address");
        assert_eq!(
            HomeKitControllerConfig::new(target).max_total_mounted_things,
            MAX_TOTAL_MOUNTED_THINGS
        );
        let shared = shared(
            HomeKitControllerConfig::new(target).with_max_total_mounted_things(1),
            store(),
        );
        let mut registry = shared.mounted.lock();
        let one = paths(&["/homekit/only"]);
        registry.plan(&one).expect("one path fits");
        registry.commit(&one);
        assert!(registry
            .plan(&paths(&["/homekit/only", "/homekit/second"]))
            .is_err());
    }

    #[tokio::test]
    async fn a_synchronization_attempt_that_never_finishes_becomes_a_timeout_error() {
        // A device that never answers must surface as an ordinary ControllerError
        // instead of pinning the runner (and a forced re-verify) forever.
        let never = std::future::pending::<Result<Arc<ActiveSession>, ControllerError>>();
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            bounded_attempt_with_timeout("synchronization", never, Duration::from_millis(100)),
        )
        .await
        .expect("a bounded attempt must return");
        let error = match outcome {
            Ok(_) => panic!("an attempt that never finishes cannot succeed"),
            Err(error) => error,
        };
        assert!(matches!(error, ControllerError::Timeout(_)), "got {error}");
        assert_eq!(error.code(), "timeout");
    }
}
