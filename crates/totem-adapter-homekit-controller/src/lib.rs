//! `totem-adapter-homekit-controller`: clean-room Apple HomeKit HAP-IP **Controller**
//! (client) Adapter.
//!
//! Pairs with a real HAP-IP accessory — a native HomeKit accessory or another
//! Totem HomeKit Bridge — and projects its services/characteristics into normalized
//! Totem [`Thing`](totem_core::Path)s, strictly through `totem-core`'s public API:
//! - Adapter-owned pairing store with zero secrets in `totem-core` ([`store`])
//! - Hardened async HAP-IP client: SRP-6a Pair-Setup, verified Pair-Verify,
//!   encrypted framing, bounded `EVENT/1.0` streaming, egress-guarded dial ([`hap_client`])
//! - Accessory database -> Totem Things projection with bidirectional tables ([`projection`])
//!
//! Security posture: the Controller only ever dials strictly local addresses
//! (`EgressRule::LocalOnly`), always requires a pinned `AccessoryLTPK` before
//! Pair-Verify, and never logs setup codes or key material.
//!
//! # Critical capabilities
//!
//! `lock@1` and `cover@1` are [`totem_core::SafetyClass::Critical`], exactly like
//! every other Totem adapter exposing physical barriers. A path-glob Grant on a
//! newly mounted Critical Thing downgrades to `Ask`, and `Emit`/`Receive` can never
//! suspend — so a deployment that wants unattended lock/cover control must pin the
//! Adapter's `Emit`/`Receive` Grants to the Thing (`totem-core`'s standard
//! `pin_thing` / `GrantTarget::Thing` pattern). Everything else works with the
//! Adapter's ordinary manifest Grants.
//!
//! Critical writes never publish an optimistic retained Fact: a `lock@1` /
//! `cover@1` Request returns a correlated Response as soon as the accessory accepts
//! the HAP write, and the authoritative state only becomes a Fact when the
//! accessory pushes `LockCurrentState` / `CurrentDoorState` over `EVENT/1.0`.
//!
//! Pair-Setup is attempted with the configured one-shot setup code. A terminal HAP
//! error (`Authentication`, `MaxTries`, `Unavailable`) wipes the code and stops the
//! pairing retry loop instead of burning through the accessory's lockout; `Busy` /
//! `Backoff` responses retry only after [`PAIRING_BACKOFF_FLOOR`].

pub mod hap_client;
pub mod projection;
pub mod store;

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use zeroize::{Zeroize, Zeroizing};

use totem_adapter_homekit::tlv8::TlvErrorCode;
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
};
use totem_core::{Path, PrincipalKind, SchemaName, SchemaPattern};

pub use hap_client::{
    check_target, local_only_policy, ControllerError, HapClient, CONNECT_TIMEOUT,
    EVENT_CHANNEL_CAPACITY, LOCAL_ONLY_CIDRS, MAX_IDS_PER_REQUEST, MAX_READ_BUF_BYTES,
    MAX_SUBSCRIPTIONS_PER_REQUEST, REQUEST_TIMEOUT,
};
pub use projection::{
    contact, contact_schema, emitted_schemas, lock, lock_schema, normalize_hap_uuid, slugify,
    writable_schemas, FactUpdate, FieldRole, ProjectedThing, Projection, ProjectionError,
    WriteEncoder, WriteOp, MAX_ACCESSORIES, MAX_BINDINGS, MAX_CHARACTERISTICS_PER_SERVICE,
    MAX_SERVICES_PER_ACCESSORY, MAX_UPDATES_PER_EVENT,
};
pub use store::{
    ControllerIdentity, ControllerPairingStore, ControllerStoreError, FileControllerStore,
    InMemoryControllerStore, PairedAccessory, MAX_ACCESSORY_ID_LEN, MAX_LABEL_LEN,
    MAX_PAIRED_ACCESSORIES,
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
        }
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
}

struct ControllerShared {
    config: Arc<HomeKitControllerConfig>,
    owned_prefix: Path,
    store: Arc<dyn ControllerPairingStore>,
    active: RwLock<Option<Arc<ActiveSession>>>,
    synced: watch::Sender<bool>,
    setup_code: Mutex<Option<String>>,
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
}

/// Apple HomeKit HAP-IP Controller Adapter bound to one accessory address.
pub struct HomeKitControllerAdapter {
    app: Arc<AdapterApp>,
    synced: watch::Receiver<bool>,
}

impl HomeKitControllerAdapter {
    /// Builds the Adapter (manifest, schemas, Request handlers, background runner).
    pub fn build(
        config: HomeKitControllerConfig,
        store: Arc<dyn ControllerPairingStore>,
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
        let shared = Arc::new(ControllerShared {
            config: Arc::new(config),
            owned_prefix,
            store,
            active: RwLock::new(None),
            synced: synced_tx,
            setup_code: Mutex::new(setup_code),
        });

        let mut builder = AdapterApp::builder(ADAPTER_NAME, shared.config.owned_prefix.as_str())?
            .principal_kind(PrincipalKind::Adapter)
            .register_schemas(vec![
                schemas::switch_schema(),
                schemas::brightness_schema(),
                schemas::temperature_schema(),
                schemas::humidity_schema(),
                schemas::occupancy_schema(),
                contact_schema(),
                lock_schema(),
                schemas::cover_schema(),
                schemas::thermostat_schema(),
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
            async move { run_controller(runtime, shared).await }
        });

        Ok(Self {
            app: Arc::new(builder.build()?),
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
    let (body, normalized) = active
        .projection
        .write_body(&path, &schema, &payload)
        .ok_or_else(|| {
            SdkError::handler(
                "unsupported_write",
                format!("schema '{schema}' is not writable at '{path}'"),
            )
        })?;

    active
        .client
        .put_characteristics(&body)
        .await
        .map_err(|error| {
            SdkError::handler(format!("homekit_{}", error.code()), error.to_string())
        })?;

    // Only non-Critical, fully-specified schemas may echo the requested state as a
    // causally linked Fact:
    //
    // - `lock@1` and `cover@1` are physically Critical. The accessory is the only
    //   authority for `LockCurrentState` / `CurrentDoorState`, so optimistically
    //   claiming `locked: true` or `position: 0` before the mechanism reports back
    //   would publish a lie about a lock or barrier. The authoritative retained Fact
    //   arrives as an `EVENT/1.0` push from the accessory.
    // - `thermostat@1` writes may be partial (`mode` only or `target_celsius` only),
    //   so echoing them would overwrite the retained Fact with partial state.
    //
    // A Fact that the bus refuses (for example an unpinned `SafetyClass::Critical`
    // Grant) must never turn a physically successful actuation into a reported
    // failure: reporting it would invite the caller to retry and double-actuate.
    if !emits_write_fact(&schema) {
        return Ok(HandlerResponse::json(normalized));
    }
    if let Err(error) = request.emit_fact_caused_by(schema, normalized.clone()) {
        tracing::warn!(
            path = %path,
            error = %error,
            "HomeKit write succeeded but the causally linked Fact was rejected"
        );
    }
    Ok(HandlerResponse::json(normalized))
}

/// Returns `true` when a successful write may safely echo its payload as a Fact.
///
/// `lock@1` / `cover@1` are Critical (only the accessory owns the confirmed state)
/// and `thermostat@1` writes may be partial, so none of them may be echoed.
fn emits_write_fact(schema: &SchemaName) -> bool {
    !matches!(schema.family(), "lock" | "cover" | "thermostat")
}

async fn run_controller(runtime: AdapterRuntime, shared: Arc<ControllerShared>) -> SdkResult<()> {
    let mut shutdown = runtime.shutdown();
    let mut backoff = shared.config.reconnect_initial_delay;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        match synchronize(&runtime, &shared).await {
            Ok(active) => {
                *shared.active.write() = Some(Arc::clone(&active));
                let _ = shared.synced.send(true);
                backoff = shared.config.reconnect_initial_delay;
                tracing::debug!(
                    things = active.projection.things().len(),
                    "HomeKit controller synchronized with accessory"
                );

                stream_events(&runtime, &active, &mut shutdown).await;
                *shared.active.write() = None;
            }
            Err(error) => {
                *shared.active.write() = None;
                if let ControllerError::Pairing(code) = &error {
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
                        return Err(SdkError::handler(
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
                    "HomeKit controller could not synchronize with accessory"
                );
            }
        }

        if *shutdown.borrow() {
            return Ok(());
        }

        let delay = backoff;
        backoff = backoff
            .saturating_mul(2)
            .min(shared.config.reconnect_max_delay);
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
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

async fn synchronize(
    runtime: &AdapterRuntime,
    shared: &Arc<ControllerShared>,
) -> Result<Arc<ActiveSession>, ControllerError> {
    let client = HapClient::connect(
        shared.config.target,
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

    let accessories = client.get_accessories().await?;
    let projection = Arc::new(
        Projection::parse(&accessories, &shared.owned_prefix).map_err(|error| {
            ControllerError::Protocol(format!("failed to project accessory database: {error}"))
        })?,
    );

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
    emit_updates(runtime, projection.initial_updates());

    client
        .subscribe_characteristics(projection.subscription_ids())
        .await?;

    Ok(Arc::new(ActiveSession { client, projection }))
}

async fn stream_events(
    runtime: &AdapterRuntime,
    active: &Arc<ActiveSession>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let Some(mut events) = active.client.take_event_rx().await else {
        return;
    };

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            () = active.client.wait_closed() => return,
            message = events.recv() => match message {
                Some(value) => emit_updates(runtime, active.projection.event_updates(&value)),
                None => return,
            },
        }
    }
}

fn emit_updates(runtime: &AdapterRuntime, updates: Vec<FactUpdate>) {
    for update in updates {
        let Some(thing) = runtime.thing(update.path.as_str()) else {
            tracing::debug!(
                path = %update.path,
                schema = %update.schema,
                "skipping HomeKit Fact for unmounted Thing"
            );
            continue;
        };
        if let Err(error) = thing.emit(update.schema, update.payload) {
            tracing::debug!(
                path = %update.path,
                error = %error,
                "failed to emit HomeKit Fact"
            );
        }
    }
}
