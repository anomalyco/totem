//! Thin tokio async-stream shell driving `wrath_zigbee::{AshLink, CoordinatorEngine}` as a
//! standard [`wrath_core::Adapter`].
//!
//! Accepts any `tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static` byte
//! stream (serial-over-TCP bridges, PTYs, or `tokio::io::duplex` pipes in tests), persists the
//! coordinator's Zigbee network parameters and keys in [`wrath_adapter_vault::VaultStore`] via
//! [`VaultNetworkStore`], enforces `PermitJoinSecs` (`0..=254`, never `255`), and projects ZCL
//! reports/commands through the pure [`NativeProjector`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use wrath_adapter_sdk::pure::{SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Grant, GrantEffect, GrantTarget, Path, PrincipalId, SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{
    adapter_ack_name, adapter_ack_schema, adapter_error_schema, AdapterApp, AdapterRuntime,
    HandlerResponse, RequestContext, SdkError, SdkResult, ThingHandle,
};
use wrath_adapter_vault::VaultStore;
use wrath_zigbee::ash::{AshConfig, AshError, AshLink, AshPayload, AshRole, LinkEvent, LinkState};
use wrath_zigbee::clock::Instant as ZigbeeInstant;
use wrath_zigbee::coordinator::{
    CoordinatorConfig, CoordinatorEngine, CoordinatorEvent, DeviceInfo, Phase,
};
use wrath_zigbee::ezsp::{EzspVersion, FrameId};
use wrath_zigbee::ids::{Eui64, PermitJoinSecs};
use wrath_zigbee::zcl::{GlobalCommand, ZclDirection, ZclFrame};

use crate::adapter::{DEFAULT_ADAPTER_NAME, DEFAULT_OWNED_PREFIX};
use crate::codec::{availability_key, capability_key, parse_capability_key, ZigbeeCapability};
use crate::native::project::{device_slug, NativeProjector, NativeZclAction, ProjectedOutput};
use crate::native::vault_network::{NetworkSlotName, StoredNetwork, VaultNetworkStore};
use crate::schemas::{
    capability_schema, command_schema_names, emitted_schema_names, identify_request,
    native_zigbee_schemas,
};

/// Prefix roots an adapter must never claim as its owned subtree.
const RESERVED_PREFIXES: &[&str] = &["/system", "/adapters", "/principals", "/agents"];

/// The bus path a schema registration grant targets.
const BUS_PATH: &str = "/system/bus";

/// Default command timeout for EZSP commands and bus request round-trips.
pub const DEFAULT_NATIVE_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout waiting for the Zigbee network to come up.
pub const DEFAULT_NATIVE_NETWORK_UP_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-attempt ZDO interview timeout.
pub const DEFAULT_NATIVE_INTERVIEW_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum devices tracked by the native coordinator.
pub const DEFAULT_NATIVE_MAX_DEVICES: usize = 256;

/// Any bidirectional async byte stream that can carry ASHv2 UART frames.
pub trait NativeByteStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> NativeByteStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// One native Zigbee device declared up front by `Eui64` before the adapter signals readiness.
///
/// Pre-declaring a `SafetyClass::Critical` device (`lock@1` or `cover@1`) mounts its capability
/// things during startup so the host can pin them before the device joins or reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredNativeDevice {
    /// Device IEEE address.
    pub eui64: Eui64,
    /// Capabilities to mount up front.
    pub capabilities: Vec<ZigbeeCapability>,
}

impl DeclaredNativeDevice {
    /// Declares one native Zigbee device with its expected capabilities.
    #[must_use]
    pub fn new(eui64: Eui64, capabilities: impl IntoIterator<Item = ZigbeeCapability>) -> Self {
        Self {
            eui64,
            capabilities: capabilities.into_iter().collect(),
        }
    }
}

/// One thing a declared native device mounts: `(path, emitted_schemas, accepted_schemas)`.
pub type DeclaredNativeThing = (String, Vec<SchemaName>, Vec<SchemaName>);

/// Configuration for [`NativeZigbeeAdapter`].
///
/// `Debug` is safe to print: [`StoredNetwork`] redacts both keys.
#[derive(Debug)]
pub struct NativeZigbeeConfig {
    /// Adapter name, also the last segment of its derived principal (`/adapters/<name>`).
    pub name: String,
    /// Prefix this adapter owns on the Wrath bus (e.g. `/zigbee`).
    pub owned_prefix: String,
    /// Vault secret slot storing the Zigbee network parameters and keys.
    pub network_slot: NetworkSlotName,
    /// Initial network parameters and keys used when the vault does not yet hold a Zigbee network.
    ///
    /// When the vault already holds a persisted Zigbee network, the vault takes precedence and
    /// this field is ignored.
    pub initial_network: Option<StoredNetwork>,
    /// Form a network when the NCP reports `NotJoined`. When `false`, startup fails instead.
    pub form_if_missing: bool,
    /// ASHv2 link parameters (must use [`AshRole::Host`]).
    pub ash_config: AshConfig,
    /// Timeout for EZSP commands and bus request handling.
    pub command_timeout: Duration,
    /// Timeout waiting for `stackStatusHandler(NETWORK_UP)`.
    pub network_up_timeout: Duration,
    /// Timeout for each ZDO interview request.
    pub interview_timeout: Duration,
    /// Attempts per ZDO interview step.
    pub interview_attempts: u8,
    /// Maximum number of devices tracked simultaneously.
    pub max_devices: usize,
    /// Devices mounted before the adapter signals readiness (needed for pinning Critical devices).
    pub declared_devices: Vec<DeclaredNativeDevice>,
}

impl Default for NativeZigbeeConfig {
    fn default() -> Self {
        Self {
            name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            network_slot: NetworkSlotName::default_slot(),
            initial_network: None,
            form_if_missing: true,
            ash_config: AshConfig::default(),
            command_timeout: DEFAULT_NATIVE_COMMAND_TIMEOUT,
            network_up_timeout: DEFAULT_NATIVE_NETWORK_UP_TIMEOUT,
            interview_timeout: DEFAULT_NATIVE_INTERVIEW_TIMEOUT,
            interview_attempts: 3,
            max_devices: DEFAULT_NATIVE_MAX_DEVICES,
            declared_devices: Vec::new(),
        }
    }
}

impl NativeZigbeeConfig {
    /// Creates a default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the bus prefix owned by this adapter.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the vault slot name for persisting the Zigbee network.
    #[must_use]
    pub fn with_network_slot(mut self, slot: NetworkSlotName) -> Self {
        self.network_slot = slot;
        self
    }

    /// Sets the initial network parameters and keys used when the vault has no stored network yet.
    #[must_use]
    pub fn with_initial_network(mut self, network: StoredNetwork) -> Self {
        self.initial_network = Some(network);
        self
    }

    /// Sets whether the coordinator may form a network when the NCP reports `NotJoined`.
    #[must_use]
    pub fn with_form_if_missing(mut self, form_if_missing: bool) -> Self {
        self.form_if_missing = form_if_missing;
        self
    }

    /// Sets custom ASHv2 link parameters.
    #[must_use]
    pub fn with_ash_config(mut self, ash_config: AshConfig) -> Self {
        self.ash_config = ash_config;
        self
    }

    /// Sets the command timeout.
    #[must_use]
    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// Declares devices to mount before readiness.
    #[must_use]
    pub fn with_declared_devices<I: IntoIterator<Item = DeclaredNativeDevice>>(
        mut self,
        devices: I,
    ) -> Self {
        for dev in devices {
            if !self.declared_devices.iter().any(|d| d.eui64 == dev.eui64) {
                self.declared_devices.push(dev);
            }
        }
        self
    }

    /// Validates every invariant required by the host shell.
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
            let reserved_path = Path::new(reserved)?;
            if prefix.is_under(&reserved_path) {
                return Err(SdkError::Protocol(format!(
                    "owned_prefix '{prefix}' must not be under reserved prefix '{reserved}'"
                )));
            }
        }

        if self.ash_config.role != AshRole::Host {
            return Err(SdkError::Protocol(
                "native Zigbee coordinator requires AshRole::Host".to_string(),
            ));
        }
        if self.command_timeout.is_zero()
            || self.network_up_timeout.is_zero()
            || self.interview_timeout.is_zero()
        {
            return Err(SdkError::Protocol(
                "timeouts must be greater than zero".to_string(),
            ));
        }
        if self.max_devices == 0 || self.interview_attempts == 0 {
            return Err(SdkError::Protocol(
                "max_devices and interview_attempts must be at least one".to_string(),
            ));
        }

        for device in &self.declared_devices {
            if device.capabilities.is_empty() {
                return Err(SdkError::Protocol(format!(
                    "declared native device {} must declare at least one capability",
                    device.eui64
                )));
            }
        }
        Ok(())
    }

    /// Returns the `(path, emitted, accepted)` triples for all declared native devices.
    pub fn declared_things(&self) -> SdkResult<Vec<DeclaredNativeThing>> {
        self.validate()?;
        let prefix = self.owned_prefix.trim_end_matches('/');
        let mut out = Vec::new();
        for device in &self.declared_devices {
            let slug = device_slug(device.eui64);
            let avail = availability_key(&slug)
                .map_err(|err| SdkError::Protocol(format!("declared key: {err}")))?;
            out.push((
                format!("{prefix}/{avail}"),
                vec![SchemaName::parse(crate::codec::AVAILABILITY_SCHEMA_TAG)
                    .map_err(SdkError::Core)?],
                Vec::new(),
            ));
            for &cap in &device.capabilities {
                let key = capability_key(&slug, cap)
                    .map_err(|err| SdkError::Protocol(format!("declared key: {err}")))?;
                let schema = capability_schema(cap).name;
                let accepted = if cap.is_commandable() {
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

/// Information reported once the native coordinator reaches [`Phase::Ready`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkReadyInfo {
    /// Negotiated EZSP protocol version (`8..=14`).
    pub version: EzspVersion,
    /// Stack type reported by the NCP.
    pub stack_type: u8,
    /// EmberZNet stack version reported by the NCP.
    pub stack_version: u16,
    /// `true` when this boot formed a new network; `false` when it resumed an existing one.
    pub formed: bool,
}

/// Current lifecycle status of the native coordinator driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorStatus {
    /// Connecting over ASHv2 and negotiating EZSP / network state.
    Starting,
    /// Network is up and ready for joining, reports, and commands.
    Ready(NetworkReadyInfo),
    /// Coordinator or ASH link failed.
    Failed(String),
}

enum LoopCommand {
    PermitJoin {
        secs: PermitJoinSecs,
        reply: oneshot::Sender<SdkResult<()>>,
    },
    BusCommand {
        key: ThingKey,
        schema: SchemaTag,
        payload: serde_json::Value,
        reply: oneshot::Sender<SdkResult<()>>,
    },
}

struct DriverSetup {
    stream: Box<dyn NativeByteStream>,
    cmd_rx: mpsc::Receiver<LoopCommand>,
    ash_config: AshConfig,
    coord_config: CoordinatorConfig,
    persist_on_up: Option<StoredNetwork>,
}

/// Shared control state for [`NativeZigbeeAdapter`].
pub struct NativeZigbeeShared {
    network_store: VaultNetworkStore,
    command_timeout: Duration,
    cmd_tx: mpsc::Sender<LoopCommand>,
    status_tx: watch::Sender<CoordinatorStatus>,
    status_rx: watch::Receiver<CoordinatorStatus>,
    devices_tx: watch::Sender<Vec<DeviceInfo>>,
    devices_rx: watch::Receiver<Vec<DeviceInfo>>,
    setup: Mutex<Option<DriverSetup>>,
}

impl NativeZigbeeShared {
    /// Returns the vault persistence handle for this coordinator's network keys.
    #[must_use]
    pub fn network_store(&self) -> &VaultNetworkStore {
        &self.network_store
    }

    /// Returns a snapshot of the current coordinator status.
    #[must_use]
    pub fn status(&self) -> CoordinatorStatus {
        self.status_rx.borrow().clone()
    }

    /// Returns a snapshot of all devices currently tracked by the coordinator.
    #[must_use]
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.devices_rx.borrow().clone()
    }

    /// Waits until the coordinator reaches [`CoordinatorStatus::Ready`] or fails.
    pub async fn wait_network_up(&self) -> SdkResult<NetworkReadyInfo> {
        let mut rx = self.status_rx.clone();
        loop {
            match rx.borrow().clone() {
                CoordinatorStatus::Ready(info) => return Ok(info),
                CoordinatorStatus::Failed(reason) => return Err(SdkError::Protocol(reason)),
                CoordinatorStatus::Starting => {}
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Protocol(
                    "native Zigbee coordinator stopped before network came up".to_string(),
                ));
            }
        }
    }

    /// Opens (or, with [`PermitJoinSecs::CLOSED`], closes) Zigbee network joining.
    ///
    /// Strictly accepts [`PermitJoinSecs`] (`0..=254`, never `255`).
    pub async fn permit_join(&self, secs: PermitJoinSecs) -> SdkResult<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(LoopCommand::PermitJoin {
                secs,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                SdkError::Protocol("native Zigbee coordinator loop is not running".to_string())
            })?;
        tokio::time::timeout(self.command_timeout, reply_rx)
            .await
            .map_err(|_| SdkError::Timeout("Zigbee permit-join timed out".to_string()))?
            .map_err(|_| {
                SdkError::Protocol(
                    "native Zigbee coordinator stopped during permit-join".to_string(),
                )
            })?
    }
}

/// Native Zigbee coordinator [`Adapter`] backed by `wrath-zigbee` over any async byte stream.
pub struct NativeZigbeeAdapter {
    app: Arc<AdapterApp<NativeZigbeeShared>>,
}

impl NativeZigbeeAdapter {
    /// Builds a native Zigbee coordinator adapter over any `AsyncRead + AsyncWrite` byte stream
    /// and a shared [`VaultStore`].
    ///
    /// If the vault already holds a persisted Zigbee network under `(principal, network_slot)`,
    /// those keys and parameters are used. Otherwise `config.initial_network` is used and sealed
    /// into the vault as `SecretKind::RadioKey { protocol: "zigbee" }` once the network comes up.
    pub fn new<S>(config: NativeZigbeeConfig, vault: Arc<VaultStore>, stream: S) -> SdkResult<Self>
    where
        S: NativeByteStream + 'static,
    {
        config.validate()?;

        let principal = PrincipalId::new(format!("/adapters/{}", config.name.trim()))?;
        let bus_path = Path::new(BUS_PATH)?;
        let network_store =
            VaultNetworkStore::new(vault, principal.clone(), config.network_slot.clone());

        let (active_network, persist_on_up) = match network_store
            .load()
            .map_err(|err| SdkError::Protocol(err.to_string()))?
        {
            Some(persisted) => (persisted, None),
            None => {
                let initial = config.initial_network.as_ref().ok_or_else(|| {
                    SdkError::Protocol(
                        "no Zigbee network persisted in vault and no initial_network configured"
                            .to_string(),
                    )
                })?;
                let copy = initial
                    .try_clone()
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                let to_persist = initial
                    .try_clone()
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                (copy, Some(to_persist))
            }
        };

        let mut coord_config = CoordinatorConfig::new(active_network.into_network_settings());
        coord_config.form_if_missing = config.form_if_missing;
        coord_config.command_timeout_ms = duration_to_ms(config.command_timeout);
        coord_config.network_up_timeout_ms = duration_to_ms(config.network_up_timeout);
        coord_config.interview_timeout_ms = duration_to_ms(config.interview_timeout);
        coord_config.interview_attempts = config.interview_attempts;
        coord_config.max_devices = config.max_devices;

        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (status_tx, status_rx) = watch::channel(CoordinatorStatus::Starting);
        let (devices_tx, devices_rx) = watch::channel(Vec::new());

        let setup = DriverSetup {
            stream: Box::new(stream),
            cmd_rx,
            ash_config: config.ash_config,
            coord_config,
            persist_on_up,
        };

        let shared = NativeZigbeeShared {
            network_store,
            command_timeout: config.command_timeout,
            cmd_tx,
            status_tx,
            status_rx,
            devices_tx,
            devices_rx,
            setup: Mutex::new(Some(setup)),
        };

        let mut builder = AdapterApp::builder(config.name.trim(), config.owned_prefix.as_str())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress(EgressRule::None)
            .emit_schemas(emitted_schema_names())
            .emit_schema(adapter_ack_name())
            .accept_schemas(command_schema_names())
            .accept_schema(identify_request())
            .request_delivery(DeliveryClass::Reliable { capacity: 64 })
            .with_state(shared);

        for schema in native_zigbee_schemas() {
            builder = builder.grant(register_schema_grant(
                &principal,
                &bus_path,
                schema.name.clone(),
            ));
        }
        for schema in [adapter_ack_schema(), adapter_error_schema()] {
            builder = builder.grant(register_schema_grant(
                &principal,
                &bus_path,
                schema.name.clone(),
            ));
        }

        for (path, emitted, accepted) in config.declared_things()? {
            builder = builder.mount_thing(path, emitted, accepted)?;
        }

        let app =
            builder
                .on_init(|rt: AdapterRuntime<NativeZigbeeShared>| async move {
                    register_descriptors(&rt)?;
                    Ok(())
                })
                .on_run(|rt: AdapterRuntime<NativeZigbeeShared>| async move {
                    run_native_loop(rt).await
                })
                .on_request_json(
                    format!("{}/**", config.owned_prefix.trim_end_matches('/')),
                    SchemaPattern::Any,
                    |req: RequestContext<NativeZigbeeShared>| async move {
                        handle_bus_command(req).await
                    },
                )?
                .build()?;

        Ok(Self { app: Arc::new(app) })
    }

    /// Underlying [`AdapterApp`].
    #[must_use]
    pub fn app(&self) -> Arc<AdapterApp<NativeZigbeeShared>> {
        Arc::clone(&self.app)
    }

    /// Shared handle for status, devices, vault inspection, and permit-join.
    #[must_use]
    pub fn shared(&self) -> Arc<NativeZigbeeShared> {
        self.app.state_arc()
    }

    /// Waits until schemas are registered, declared things are mounted, and routes are live.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }

    /// Waits until the coordinator has negotiated EZSP, brought the Zigbee network up, and
    /// persisted the network keys in the vault.
    pub async fn wait_network_up(&self) -> SdkResult<NetworkReadyInfo> {
        self.app.state().wait_network_up().await
    }

    /// Opens or closes Zigbee network joining, accepting strictly [`PermitJoinSecs`] (`0..=254`).
    pub async fn permit_join(&self, secs: PermitJoinSecs) -> SdkResult<()> {
        self.app.state().permit_join(secs).await
    }

    /// Snapshot of currently tracked Zigbee devices.
    #[must_use]
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.app.state().devices()
    }

    /// Vault network store handle.
    #[must_use]
    pub fn network_store(&self) -> &VaultNetworkStore {
        self.app.state().network_store()
    }

    /// Returns this adapter as an `Arc<dyn Adapter>` for supervisor mounting.
    #[must_use]
    pub fn into_shared_adapter(self) -> Arc<dyn Adapter> {
        Arc::new(self) as Arc<dyn Adapter>
    }
}

#[async_trait]
impl Adapter for NativeZigbeeAdapter {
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

fn duration_to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
}

fn register_schema_grant(principal: &PrincipalId, bus_path: &Path, schema: SchemaName) -> Grant {
    Grant::new(
        principal.clone(),
        BusAction::RegisterSchema,
        GrantTarget::ExactPath(bus_path.clone()),
        SchemaPattern::Exact(schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_follow_new(true)
}

fn register_descriptors(rt: &AdapterRuntime<NativeZigbeeShared>) -> Result<(), CoreError> {
    wrath_adapter_sdk::register_definitions(
        rt.ctx(),
        native_zigbee_schemas()
            .into_iter()
            .chain([adapter_ack_schema(), adapter_error_schema()]),
    )
}

struct MountedThing {
    handle: ThingHandle,
    last: Option<serde_json::Value>,
}

// Keep only unsent bytes. Partial writes never leave an offset into a new buffer.
enum SendState {
    Idle,
    Partial(VecDeque<u8>),
}
impl SendState {
    fn queue(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match self {
            Self::Idle => *self = Self::Partial(bytes.iter().copied().collect()),
            Self::Partial(pending) => pending.extend(bytes),
        }
    }

    fn chunk(&self) -> &[u8] {
        match self {
            Self::Idle => &[],
            Self::Partial(pending) => pending.as_slices().0,
        }
    }

    fn advance(&mut self, written: usize) {
        if let Self::Partial(pending) = self {
            if written >= pending.len() {
                *self = Self::Idle;
            } else {
                pending.drain(..written);
            }
        }
    }
}

enum DriverState {
    Starting {
        persist_on_up: Option<StoredNetwork>,
        ncp_version: Option<(EzspVersion, u8, u16)>,
    },
    Ready(NetworkReadyInfo),
    Failed(String),
}

impl DriverState {
    fn status(&self) -> CoordinatorStatus {
        match self {
            Self::Starting { .. } => CoordinatorStatus::Starting,
            Self::Ready(info) => CoordinatorStatus::Ready(*info),
            Self::Failed(reason) => CoordinatorStatus::Failed(reason.clone()),
        }
    }
}

// EZSP failures identify only the command type. Reserve one slot until a
// terminal event, even if the original caller times out and drops its receiver.
enum PermitJoinWaiter {
    Idle,
    Awaiting {
        secs: PermitJoinSecs,
        reply: oneshot::Sender<SdkResult<()>>,
    },
}
impl PermitJoinWaiter {
    fn complete(&mut self, result: SdkResult<()>) {
        if let Self::Awaiting { reply, .. } = std::mem::replace(self, Self::Idle) {
            let _ = reply.send(result);
        }
    }

    fn changed(&mut self, secs: PermitJoinSecs) {
        if matches!(self, Self::Awaiting { secs: expected, .. } if *expected == secs) {
            self.complete(Ok(()));
        }
    }
}

struct LoopState {
    ash: AshLink,
    engine: CoordinatorEngine,
    projector: NativeProjector,
    mounted: BTreeMap<String, MountedThing>,
    ezsp_pending: VecDeque<AshPayload>,
    send: SendState,
    permit: PermitJoinWaiter,
    driver: DriverState,
}

impl LoopState {
    fn transition(&mut self, rt: &AdapterRuntime<NativeZigbeeShared>, next: DriverState) {
        self.driver = next;
        rt.state().status_tx.send_replace(self.driver.status());
        match &self.driver {
            DriverState::Starting { .. } => rt.not_connected("The Zigbee network went down"),
            DriverState::Ready(_) => rt.connected(),
            DriverState::Failed(reason) => {
                rt.not_connected(reason);
                self.permit
                    .complete(Err(SdkError::Protocol(reason.clone())));
            }
        }
    }
}

fn earliest_deadline(a: Option<ZigbeeInstant>, b: Option<ZigbeeInstant>) -> Option<ZigbeeInstant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

async fn run_native_loop(rt: AdapterRuntime<NativeZigbeeShared>) -> SdkResult<()> {
    let shared = rt.state_arc();
    let Some(setup) = shared.setup.lock().await.take() else {
        return Err(SdkError::Protocol(
            "native Zigbee byte stream was already consumed".to_string(),
        ));
    };

    let start = tokio::time::Instant::now();
    let now = |origin: tokio::time::Instant| -> ZigbeeInstant {
        let millis = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        ZigbeeInstant::from_millis(millis)
    };

    let t0 = now(start);
    let mut state = LoopState {
        ash: AshLink::new(setup.ash_config, t0),
        engine: CoordinatorEngine::new(setup.coord_config),
        projector: NativeProjector::new(),
        mounted: BTreeMap::new(),
        ezsp_pending: VecDeque::new(),
        send: SendState::Idle,
        permit: PermitJoinWaiter::Idle,
        driver: DriverState::Starting {
            persist_on_up: setup.persist_on_up,
            ncp_version: None,
        },
    };

    let (mut reader, mut writer) = tokio::io::split(setup.stream);
    let mut cmd_rx = setup.cmd_rx;
    let mut cmd_open = true;
    let mut shutdown = rt.shutdown();
    let mut read_buf = [0u8; 512];

    // Queue initial CANCEL + RST bytes before entering select.
    drain_stack(&rt, &shared, &mut state, t0);

    loop {
        if matches!(state.driver, DriverState::Failed(_)) {
            break;
        }
        let chunk = state.send.chunk();
        let deadline = earliest_deadline(state.ash.poll_timeout(), state.engine.poll_timeout());
        let timer = async {
            match deadline {
                Some(at) => {
                    let target = start + Duration::from_millis(at.as_millis());
                    tokio::time::sleep_until(target).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            write_res = writer.write(chunk), if !chunk.is_empty() => {
                match write_res {
                    Ok(0) => {
                        let reason = "Zigbee serial stream closed while writing".to_string();
                        state.transition(&rt, DriverState::Failed(reason));
                        break;
                    }
                    Ok(n) => state.send.advance(n),
                    Err(err) => {
                        let reason = format!("Zigbee serial stream write error: {err}");
                        tracing::warn!(error = %err, "Zigbee serial write failed");
                        state.transition(&rt, DriverState::Failed(reason));
                        break;
                    }
                }
            }
            read_res = reader.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        let reason = "Zigbee serial stream closed (EOF)".to_string();
                        state.transition(&rt, DriverState::Failed(reason));
                        break;
                    }
                    Ok(n) => {
                        let t = now(start);
                        state.ash.handle_bytes(&read_buf[..n], t);
                        drain_stack(&rt, &shared, &mut state, t);
                    }
                    Err(err) => {
                        let reason = format!("Zigbee serial stream read error: {err}");
                        tracing::warn!(error = %err, "Zigbee serial read failed");
                        state.transition(&rt, DriverState::Failed(reason));
                        break;
                    }
                }
            }
            () = timer => {
                let t = now(start);
                state.ash.handle_timeout(t);
                state.engine.handle_timeout(t);
                drain_stack(&rt, &shared, &mut state, t);
            }
            maybe_cmd = cmd_rx.recv(), if cmd_open => {
                match maybe_cmd {
                    Some(cmd) => {
                        let t = now(start);
                        handle_loop_command(cmd, &mut state, t);
                        drain_stack(&rt, &shared, &mut state, t);
                    }
                    None => {
                        cmd_open = false;
                    }
                }
            }
        }
    }

    state.permit.complete(Err(SdkError::Protocol(
        "native Zigbee coordinator stopped".to_string(),
    )));
    Ok(())
}

fn handle_loop_command(cmd: LoopCommand, state: &mut LoopState, now: ZigbeeInstant) {
    match cmd {
        LoopCommand::PermitJoin { secs, reply } => {
            if !matches!(state.permit, PermitJoinWaiter::Idle) {
                let _ = reply.send(Err(SdkError::handler(
                    "busy",
                    "a permit-join command is already pending",
                )));
                return;
            }
            match state.engine.permit_join(secs, now) {
                Ok(()) => state.permit = PermitJoinWaiter::Awaiting { secs, reply },
                Err(err) => {
                    let _ = reply.send(Err(SdkError::Protocol(err.to_string())));
                }
            }
        }
        LoopCommand::BusCommand {
            key,
            schema,
            payload,
            reply,
        } => {
            let resolved = match state.projector.resolve_command(&key, &schema, &payload) {
                Ok(resolved) => resolved,
                Err(err) => {
                    let _ = reply.send(Err(SdkError::handler(err.code(), err.to_string())));
                    return;
                }
            };
            // Commands never emit optimistic state (especially Critical lock@1 and cover@1):
            // we only transmit the ZCL action(s) and wait for the device's own attribute report.
            for action in resolved.actions {
                let send_res = match action {
                    NativeZclAction::ClusterCommand(cluster_cmd) => state.engine.send_command(
                        resolved.node,
                        resolved.endpoint,
                        &cluster_cmd,
                        now,
                    ),
                    NativeZclAction::WriteAttributes { cluster, records } => {
                        let tsn = state.engine.next_zcl_tsn();
                        match ZclFrame::global(
                            tsn,
                            ZclDirection::ClientToServer,
                            &GlobalCommand::WriteAttributes(records),
                        ) {
                            Ok(frame) => state.engine.send_zcl(
                                resolved.node,
                                resolved.endpoint,
                                cluster,
                                &frame,
                                now,
                            ),
                            Err(err) => Err(err.into()),
                        }
                    }
                };
                if let Err(err) = send_res {
                    let _ = reply.send(Err(SdkError::Protocol(err.to_string())));
                    return;
                }
            }
            let _ = reply.send(Ok(()));
        }
    }
}

fn drain_stack(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    shared: &NativeZigbeeShared,
    state: &mut LoopState,
    now: ZigbeeInstant,
) {
    for _ in 0..64 {
        let mut progressed = false;

        while let Some(link_event) = state.ash.poll_event() {
            progressed = true;
            match link_event {
                LinkEvent::Connected(_) => {
                    if state.engine.phase() == Phase::Idle {
                        state.engine.start(now);
                    }
                }
                LinkEvent::Failed(failure) => {
                    let reason = format!("Zigbee ASH link failed: {failure:?}");
                    tracing::warn!(failure = ?failure, "Zigbee ASH link failed");
                    state.transition(rt, DriverState::Failed(reason));
                    return;
                }
            }
        }

        while let Some(payload) = state.ash.poll_received() {
            progressed = true;
            if let Err(err) = state.engine.handle_frame(payload.as_bytes(), now) {
                tracing::warn!(error = %err, "native Zigbee EZSP frame rejected");
            }
        }

        while let Some(event) = state.engine.poll_event() {
            progressed = true;
            handle_coordinator_event(rt, shared, state, event, now);
            if matches!(state.driver, DriverState::Failed(_)) {
                return;
            }
        }

        while let Some(ezsp_bytes) = state.engine.poll_transmit() {
            progressed = true;
            match AshPayload::new(ezsp_bytes) {
                Ok(payload) => state.ezsp_pending.push_back(payload),
                Err(err) => {
                    tracing::warn!(error = %err, "outgoing EZSP frame exceeded ASH size limits");
                }
            }
        }

        if state.ash.state() == LinkState::Connected {
            while let Some(payload) = state.ezsp_pending.pop_front() {
                match state.ash.send(payload.clone(), now) {
                    Ok(()) => {
                        progressed = true;
                    }
                    Err(AshError::Backpressure) => {
                        state.ezsp_pending.push_front(payload);
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "ASH send failed");
                        break;
                    }
                }
            }
        }

        while let Some(wire_bytes) = state.ash.poll_transmit() {
            progressed = true;
            state.send.queue(&wire_bytes);
        }

        if !progressed {
            break;
        }
    }
}

fn handle_coordinator_event(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    shared: &NativeZigbeeShared,
    state: &mut LoopState,
    event: CoordinatorEvent,
    now: ZigbeeInstant,
) {
    match &event {
        CoordinatorEvent::NcpVersion {
            version,
            stack_type,
            stack_version,
        } => {
            if let DriverState::Starting { ncp_version, .. } = &mut state.driver {
                *ncp_version = Some((*version, *stack_type, *stack_version));
            }
        }
        CoordinatorEvent::NetworkUp { formed } => {
            let DriverState::Starting {
                persist_on_up,
                ncp_version,
            } = &mut state.driver
            else {
                return;
            };
            let Some((version, stack_type, stack_version)) = *ncp_version else {
                state.transition(
                    rt,
                    DriverState::Failed("network up before EZSP negotiation".to_string()),
                );
                return;
            };
            if let Some(network_to_save) = persist_on_up.take() {
                if let Err(err) = shared.network_store.save(&network_to_save) {
                    let reason = format!("failed to persist Zigbee network in vault: {err}");
                    tracing::error!(error = %err, "failed to persist Zigbee network in vault");
                    state.transition(rt, DriverState::Failed(reason));
                    return;
                }
            }
            state.transition(
                rt,
                DriverState::Ready(NetworkReadyInfo {
                    version,
                    stack_type,
                    stack_version,
                    formed: *formed,
                }),
            );
        }
        CoordinatorEvent::NetworkDown => {
            if let DriverState::Ready(info) = state.driver {
                state.transition(
                    rt,
                    DriverState::Starting {
                        persist_on_up: None,
                        ncp_version: Some((info.version, info.stack_type, info.stack_version)),
                    },
                );
            }
        }
        CoordinatorEvent::PermitJoinChanged(secs) => state.permit.changed(*secs),
        CoordinatorEvent::CommandFailed { frame_id, error } => {
            if *frame_id == FrameId::PERMIT_JOINING {
                state
                    .permit
                    .complete(Err(SdkError::Protocol(error.to_string())));
            }
        }
        CoordinatorEvent::DeviceJoined { .. }
        | CoordinatorEvent::DeviceAnnounced { .. }
        | CoordinatorEvent::DeviceInterviewed { .. }
        | CoordinatorEvent::InterviewFailed { .. }
        | CoordinatorEvent::DeviceLeft { .. } => {
            let _ = shared.devices_tx.send(state.engine.devices());
        }
        CoordinatorEvent::Failed(err) => {
            let reason = format!("Zigbee coordinator failed: {err}");
            tracing::warn!(error = %err, "Zigbee coordinator failed");
            state.transition(rt, DriverState::Failed(reason));
            return;
        }
        _ => {}
    }

    let projected = state.projector.apply_event(&event);
    apply_projected_output(rt, state, projected, now);
}

fn apply_projected_output(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    state: &mut LoopState,
    projected: ProjectedOutput,
    now: ZigbeeInstant,
) {
    for mount in projected.mounts {
        let _ = ensure_mounted(
            rt,
            &mut state.mounted,
            &mount.key,
            &[mount.schema],
            mount.identifiable,
        );
    }

    for delta in projected.deltas {
        match delta {
            ThingDelta::Upsert {
                key,
                schemas,
                state: payload,
            } => {
                let Some(primary) = schemas.first() else {
                    continue;
                };
                let Ok(schema_name) = SchemaName::parse(primary.as_str()) else {
                    continue;
                };
                let identifiable = state.projector.is_key_identifiable(&key);
                let Some(mounted) =
                    ensure_mounted(rt, &mut state.mounted, &key, &schemas, identifiable)
                else {
                    continue;
                };
                if mounted.last.as_ref() == Some(&payload) {
                    continue;
                }
                match mounted.handle.emit(schema_name, payload.clone()) {
                    Ok(_) => mounted.last = Some(payload),
                    Err(err) => {
                        tracing::warn!(
                            key = %key,
                            error = %err,
                            "hub refused Zigbee update; protected device may need pinning"
                        );
                    }
                }
            }
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => {
                let Ok(schema_name) = SchemaName::parse(schema.as_str()) else {
                    continue;
                };
                let identifiable = state.projector.is_key_identifiable(&key);
                let Some(mounted) = ensure_mounted(
                    rt,
                    &mut state.mounted,
                    &key,
                    std::slice::from_ref(&schema),
                    identifiable,
                ) else {
                    continue;
                };
                if let Err(err) = mounted.handle.emit(schema_name, payload) {
                    tracing::warn!(key = %key, error = %err, "hub refused Zigbee event");
                }
            }
            ThingDelta::Remove { key } => {
                if let Some(mounted) = state.mounted.remove(key.as_str()) {
                    crate::adapter::retire(rt.ctx(), &mounted.handle);
                }
            }
        }
    }

    for (node, ep, cluster, attrs) in projected.follow_up_reads {
        if let Err(err) = state.engine.read_attributes(node, ep, cluster, attrs, now) {
            tracing::warn!(error = %err, "failed to enqueue follow-up ZCL read");
        }
    }

    for (node, ep, cmd) in projected.follow_up_commands {
        if let Err(err) = state.engine.send_command(node, ep, &cmd, now) {
            tracing::warn!(error = %err, "failed to enqueue follow-up ZCL command");
        }
    }
}

fn ensure_mounted<'a>(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    mounted: &'a mut BTreeMap<String, MountedThing>,
    key: &ThingKey,
    schemas: &[SchemaTag],
    identifiable: bool,
) -> Option<&'a mut MountedThing> {
    if !mounted.contains_key(key.as_str()) {
        let path = thing_path(rt, key)?;
        // Resolve the live identity even if the SDK cached an earlier mount.
        let emitted: Vec<SchemaName> = schemas
            .iter()
            .filter_map(|tag| SchemaName::parse(tag.as_str()).ok())
            .collect();
        if emitted.is_empty() {
            return None;
        }
        let accepted = accepted_schemas(key, &emitted, identifiable);
        match rt.mount_thing(path, emitted, accepted) {
            Ok(handle) => {
                mounted.insert(
                    key.as_str().to_string(),
                    MountedThing { handle, last: None },
                );
            }
            Err(err) => {
                tracing::warn!(key = %key, error = %err, "could not add native Zigbee device");
                return None;
            }
        }
    }
    mounted.get_mut(key.as_str())
}

fn accepted_schemas(key: &ThingKey, emitted: &[SchemaName], identifiable: bool) -> Vec<SchemaName> {
    let mut accepted = Vec::new();
    if let Some((_, capability)) = parse_capability_key(key) {
        if capability.is_commandable() {
            if let Ok(schema) = SchemaName::parse(capability.schema_tag()) {
                if emitted.contains(&schema) {
                    accepted.push(schema);
                }
            }
        }
    }
    if identifiable {
        accepted.push(identify_request());
    }
    accepted
}

fn thing_path(rt: &AdapterRuntime<NativeZigbeeShared>, key: &ThingKey) -> Option<String> {
    let prefix = rt
        .ctx()
        .manifest()
        .owned_prefix
        .as_str()
        .trim_end_matches('/');
    let path = format!("{prefix}/{key}");
    Path::new(path.as_str()).ok()?;
    Some(path)
}

fn key_from_path(prefix: &str, path: &str) -> Option<ThingKey> {
    let prefix = prefix.trim_end_matches('/');
    let rest = path.strip_prefix(prefix)?.trim_start_matches('/');
    if rest.is_empty() {
        return None;
    }
    ThingKey::new(rest).ok()
}

async fn handle_bus_command(req: RequestContext<NativeZigbeeShared>) -> SdkResult<HandlerResponse> {
    let shared = req.state_arc();
    let prefix = req
        .runtime
        .ctx()
        .manifest()
        .owned_prefix
        .as_str()
        .to_string();
    let key = key_from_path(&prefix, req.path().as_str())
        .ok_or_else(|| SdkError::handler("invalid_key", "request path names no thing"))?;
    let schema = SchemaTag::new(req.schema().as_str())
        .map_err(|err| SdkError::handler("invalid_schema", err.to_string()))?;
    let payload = req.payload().clone();

    let (reply_tx, reply_rx) = oneshot::channel();
    shared
        .cmd_tx
        .send(LoopCommand::BusCommand {
            key,
            schema,
            payload,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            SdkError::Protocol("native Zigbee coordinator loop is not running".to_string())
        })?;

    tokio::time::timeout(shared.command_timeout, reply_rx)
        .await
        .map_err(|_| SdkError::Timeout("native Zigbee command timed out".to_string()))?
        .map_err(|_| {
            SdkError::Protocol("native Zigbee coordinator stopped during command".to_string())
        })??;

    Ok(HandlerResponse::with_schema(
        adapter_ack_name(),
        json!({ "ok": true }),
    ))
}

#[cfg(test)]
mod tests {
    use wrath_zigbee::ids::{ExtendedPanId, LinkKey, NetworkKey, PanId, RadioChannel, TxPower};

    use super::*;

    fn sample_network() -> StoredNetwork {
        StoredNetwork::new(
            PanId::new(0x1A62).expect("pan"),
            ExtendedPanId::new([0xAA; 8]).expect("epan"),
            RadioChannel::new(15).expect("channel"),
            TxPower::new(5).expect("tx power"),
            NetworkKey::new([0x33; 16]).expect("net key"),
            LinkKey::zigbee_alliance_09(),
        )
    }

    #[test]
    fn partial_writes_preserve_only_unsent_bytes() {
        let mut send = SendState::Idle;
        send.queue(&[]);
        assert!(send.chunk().is_empty());
        send.queue(&[1, 2, 3]);
        send.advance(2);
        send.queue(&[4, 5]);
        for expected in [3, 4, 5] {
            assert_eq!(send.chunk().first(), Some(&expected));
            send.advance(1);
        }
        assert!(matches!(send, SendState::Idle));
        send.queue(&[6]);
        send.advance(usize::MAX);
        assert!(send.chunk().is_empty());
    }

    #[test]
    fn unrelated_permit_events_do_not_release_the_pending_request() {
        let (reply, mut rx) = oneshot::channel();
        let mut waiter = PermitJoinWaiter::Awaiting {
            secs: PermitJoinSecs::CLOSED,
            reply,
        };
        waiter.changed(PermitJoinSecs::MAX);
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        waiter.changed(PermitJoinSecs::CLOSED);
        assert!(rx.try_recv().unwrap().is_ok());
        assert!(matches!(waiter, PermitJoinWaiter::Idle));
    }

    #[test]
    fn config_rejects_reserved_prefixes_and_ncp_role() {
        assert!(NativeZigbeeConfig::new()
            .with_owned_prefix("/system/zigbee")
            .validate()
            .is_err());
        assert!(NativeZigbeeConfig::new()
            .with_ash_config(AshConfig::new(AshRole::Ncp))
            .validate()
            .is_err());
        assert!(NativeZigbeeConfig::new()
            .with_command_timeout(Duration::ZERO)
            .validate()
            .is_err());
        assert!(NativeZigbeeConfig::new().validate().is_ok());
    }

    #[test]
    fn declared_native_device_builds_deterministic_eui64_paths() {
        let lock_eui: Eui64 = "00:17:88:01:0b:cc:dd:ee".parse().expect("eui");
        let cfg = NativeZigbeeConfig::new()
            .with_initial_network(sample_network())
            .with_declared_devices([DeclaredNativeDevice::new(
                lock_eui,
                [ZigbeeCapability::Lock],
            )]);
        let things = cfg.declared_things().expect("declared things");
        let paths: Vec<&str> = things.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/zigbee/001788010bccddee/availability",
                "/zigbee/001788010bccddee/lock",
            ]
        );
    }

    #[test]
    fn requires_persisted_vault_network_or_initial_network() {
        let vault = Arc::new(VaultStore::in_memory());
        let (a, _b) = tokio::io::duplex(256);
        let err = NativeZigbeeAdapter::new(NativeZigbeeConfig::new(), vault, a)
            .err()
            .expect("missing network must fail");
        assert!(matches!(err, SdkError::Protocol(_)));
    }
}
