//! Wrath [`AdapterApp`] wrapper for the Insteon 2413S Serial PLM protocol.
//!
//! # The last word is the device's newest
//!
//! The modem router hands a command's Direct ACK to the waiting handler and every other
//! message (a paddle press, a thermostat report) to the event loop: two tasks publishing about
//! one device. Both publish through one [`LastWord`] and carry the place the router read their
//! message at, so what is published last is always what the modem passed on last: a handler
//! that wakes after a newer paddle press was published does not publish its older ACK, and of
//! two commands the older one's ACK is never published last. Nothing changes on the wire.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use wrath_adapter_sdk::schemas::{
    self, BrightnessState, HumidityReading, SwitchState, TemperatureReading, ThermostatState,
    TypedSchema,
};
use wrath_adapter_sdk::traits::UnitFloat;
use wrath_adapter_sdk::wrath_core::{Path, SchemaPattern};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, ByteTransport, HandlerResponse, LastWord, RequestContext, SdkError,
    SdkResult, WordStamp,
};

use crate::catalog::{self, Identities};
use crate::device::{
    hvac_action_from_wire, mode_control_byte, mode_from_wire, mode_name, DeviceCategory,
    DiscoverySummary, ManagedDevice, ModemInfo, ThermostatMode, ThermostatWrite,
};
use crate::plm::{
    InsteonPlmSession, PlmSessionConfig, Positioned, ThermostatStatusReply,
    UnsolicitedInsteonMessage, WalkOutcome,
};
use crate::protocol::{
    celsius_to_insteon_half_f, encode_level, insteon_half_f_to_celsius, insteon_to_brightness,
    AllLinkRecord, ExtendedMessage, InsteonAddress, MessageType, StandardMessage,
    CMD_LIGHT_FAST_OFF, CMD_LIGHT_FAST_ON, CMD_LIGHT_OFF, CMD_LIGHT_ON, CMD_STATUS_REQUEST,
    CMD_THERMOSTAT_CONTROL, CMD_THERMOSTAT_COOL_SETPOINT, CMD_THERMOSTAT_HEAT_SETPOINT,
    CMD_THERMOSTAT_HUMIDITY_CHANGE, CMD_THERMOSTAT_MODE_CHANGE, CMD_THERMOSTAT_STATUS,
    CMD_THERMOSTAT_TEMP_CHANGE,
};
use crate::serial_port::{SerialPortConfig, SerialPortTransport};

/// Hardware specification reported by an Adapter built without a concrete device path.
const DEFAULT_HARDWARE_SPEC: &str = "serial:insteon-2413s";

/// Configuration for building an [`InsteonAdapter`].
#[derive(Debug, Clone)]
pub struct InsteonConfig {
    pub name: String,
    pub owned_prefix: String,
    pub hardware_spec: String,
    pub session: PlmSessionConfig,
    /// Optional mapping from Insteon 3-byte address (e.g. `"aa.bb.cc"`) to an explicit
    /// Wrath Path under `owned_prefix` (e.g. `"/home/living_room/ceiling_lamp"`).
    /// Insteon PLM hardware EEPROM stores only hex addresses, never room/friendly names.
    pub device_paths: BTreeMap<String, String>,
    /// Linked addresses to skip without contacting them.
    pub ignore_addresses: Vec<String>,
    /// Only mount devices that answer a status query during discovery.
    pub hide_unresponsive: bool,
    /// Whether to poll each discovered device (`0x19` / `0x6A`) in the background after
    /// startup ALDB walk so initial brightness/switch/thermostat state is populated.
    pub poll_initial_status: bool,
    /// Optional file for the modem's last complete device inventory.
    pub catalog_path: Option<PathBuf>,
}

impl Default for InsteonConfig {
    fn default() -> Self {
        Self {
            name: "insteon-plm".to_string(),
            owned_prefix: "/insteon".to_string(),
            hardware_spec: DEFAULT_HARDWARE_SPEC.to_string(),
            session: PlmSessionConfig::default(),
            device_paths: BTreeMap::new(),
            ignore_addresses: Vec::new(),
            hide_unresponsive: false,
            poll_initial_status: true,
            catalog_path: None,
        }
    }
}

#[derive(Default)]
struct DeviceRegistry {
    modem: Option<InsteonAddress>,
    by_address: HashMap<InsteonAddress, ManagedDevice>,
    by_path: HashMap<Path, InsteonAddress>,
}

impl DeviceRegistry {
    fn bind(&mut self, modem: InsteonAddress, ignored: &BTreeSet<InsteonAddress>) {
        let changed = self.modem.replace(modem).is_some_and(|old| old != modem);
        self.by_address.retain(|addr, device| {
            device.last_broadcast = None;
            !changed && !ignored.contains(addr)
        });
        self.by_path
            .retain(|_, addr| self.by_address.contains_key(addr));
    }

    fn mount(&mut self, device: ManagedDevice) {
        let address = device.address;
        if let Some(previous) = self.by_address.remove(&address) {
            self.by_path.remove(&previous.path);
        }
        if let Some(displaced) = self.by_path.insert(device.path.clone(), address) {
            self.by_address.remove(&displaced);
        }
        self.by_address.insert(address, device);
    }

    fn at(&self, path: &Path) -> Option<&ManagedDevice> {
        self.by_address.get(self.by_path.get(path)?)
    }

    /// An in-flight command may have targeted a previous mount.
    fn current_mut(&mut self, address: InsteonAddress, path: &Path) -> Option<&mut ManagedDevice> {
        self.by_address.get_mut(&address).filter(|entry| &entry.path == path)
    }
}

#[derive(Default)]
struct AdapterState {
    session: Mutex<Option<InsteonPlmSession>>,
    // LOCK-JUSTIFICATION: synchronous LastWord callbacks update the same cache as request handlers.
    devices: RwLock<DeviceRegistry>,
    /// The ordered path every publish about a device goes through: what the event loop hears
    /// and what a command's Direct ACK confirms are published in the order the modem passed
    /// them on, never in the order two tasks happen to get there.
    words: LastWord,
    positions: Arc<AtomicU64>,
}

impl AdapterState {
    /// Publishes what a device said, read at `position` by the modem router, unless something
    /// the router read later was already published for the device.
    fn say<T: TypedSchema>(
        &self,
        device: &ManagedDevice,
        position: u64,
        local: bool,
        payload: &T,
        update: impl FnOnce(),
    ) {
        let Ok(value) = serde_json::to_value(payload) else {
            return;
        };
        let _ = self.words.device_said_in_order(
            device.thing.path().as_str(),
            T::schema_name().as_str(),
            &value,
            position,
            || {
                update();
                if local {
                    device.thing.physical_control(payload)
                } else {
                    device.thing.emit_typed(payload)
                }
            },
        );
    }
}

impl AdapterState {
    fn session(&self) -> SdkResult<InsteonPlmSession> {
        self.session
            .lock()
            .clone()
            .ok_or_else(|| SdkError::Disconnected("Insteon PLM session is not ready".to_string()))
    }

    fn device_by_path(&self, path: &Path) -> SdkResult<ManagedDevice> {
        self.devices.read().at(path).cloned().ok_or_else(|| {
            SdkError::handler(
                "unknown_device",
                format!("no Insteon device mounted at '{path}'"),
            )
        })
    }

    fn device_by_address(&self, addr: InsteonAddress) -> Option<ManagedDevice> {
        self.devices.read().by_address.get(&addr).cloned()
    }
}

/// Complete Insteon 2413S Serial PLM Adapter built directly on [`AdapterApp`].
pub struct InsteonAdapter {
    app: Arc<AdapterApp>,
    state: Arc<AdapterState>,
    discovery_rx: watch::Receiver<Option<Result<DiscoverySummary, String>>>,
}

/// [`ByteTransport`] wrapper that lets [`InsteonAdapter`] hold either an in-memory test channel
/// or a real serial port behind one `dyn` slot, so both constructors share a single runtime path.
struct BoxedTransport(Box<dyn ByteTransport>);

impl BoxedTransport {
    fn new<T: ByteTransport>(transport: T) -> Self {
        Self(Box::new(transport))
    }
}

#[async_trait::async_trait]
impl ByteTransport for BoxedTransport {
    async fn read(&self, buf: &mut [u8]) -> SdkResult<usize> {
        self.0.read(buf).await
    }

    async fn write_all(&self, data: &[u8]) -> SdkResult<()> {
        self.0.write_all(data).await
    }

    async fn flush(&self) -> SdkResult<()> {
        self.0.flush().await
    }
}

/// Opens a fresh transport every time the Supervisor starts the adapter.
type TransportOpener = Arc<dyn Fn() -> SdkResult<BoxedTransport> + Send + Sync>;

impl InsteonAdapter {
    /// Builds a validated [`InsteonAdapter`] over any [`ByteTransport`].
    pub fn build<T: ByteTransport>(transport: T, config: InsteonConfig) -> SdkResult<Self> {
        Self::build_app(config, Some(BoxedTransport::new(transport)), None)
    }

    /// Opens a real OS serial port carrying a SmartLabs Insteon 2413S Serial PLM (19200 8N1)
    /// and builds an [`InsteonAdapter`] over it.
    ///
    /// The device node is **not** opened here. The path is validated, the manifest's hardware
    /// capability is bound to it, and the manifest is validated; the OS device itself is opened
    /// lazily by the startup hook once the Supervisor starts the adapter (and again on every
    /// restart), so a bad manifest or a busy host fails at mount time with a clear error rather
    /// than during configuration.
    ///
    /// When `config.hardware_spec` is still the placeholder default it is replaced with
    /// `serial:<path>`; an explicit spec that names a different path is rejected so the
    /// manifest can never advertise hardware other than the port actually opened.
    pub fn open_serial(path: impl AsRef<str>, mut config: InsteonConfig) -> SdkResult<Self> {
        // 1. Validate the device path and bind it to the manifest's hardware capability.
        let port_cfg = SerialPortConfig::new(path.as_ref());
        port_cfg.validate()?;

        let expected_spec = format!("serial:{}", port_cfg.path);
        if config.hardware_spec == DEFAULT_HARDWARE_SPEC {
            config.hardware_spec = expected_spec;
        } else if config.hardware_spec != expected_spec {
            return Err(SdkError::Protocol(format!(
                "InsteonConfig.hardware_spec '{}' does not match serial path '{}'",
                config.hardware_spec, port_cfg.path
            )));
        }

        // 2. The OS device is opened by the `on_init` hook, i.e. only after `manifest.validate()`
        //    has succeeded and the Supervisor actually starts the adapter.
        let opener: TransportOpener = Arc::new(move || {
            Ok(BoxedTransport::new(SerialPortTransport::open_config(
                &port_cfg,
            )?))
        });
        Self::build_app(config, None, Some(opener))
    }

    /// Shared builder: `initial_transport` is used verbatim (mock/test channels) while `opener`
    /// supplies a fresh transport from an `on_init` hook (real serial ports).
    fn build_app(
        config: InsteonConfig,
        initial_transport: Option<BoxedTransport>,
        opener: Option<TransportOpener>,
    ) -> SdkResult<Self> {
        let InsteonConfig {
            name,
            owned_prefix,
            hardware_spec,
            session,
            device_paths,
            ignore_addresses,
            hide_unresponsive,
            poll_initial_status,
            catalog_path,
        } = config;
        let state = Arc::new(AdapterState::default());
        let (discovery_tx, discovery_rx) =
            watch::channel::<Option<Result<DiscoverySummary, String>>>(None);
        let transport_slot = Arc::new(Mutex::new(initial_transport));

        let prefix = owned_prefix.trim_end_matches('/').to_string();
        let all_glob = format!("{prefix}/**");
        let discovery = Discovery {
            paths: device_paths.into_iter()
                .map(|(addr, path)| Ok((addr.parse()?, path)))
                .collect::<SdkResult<_>>()?,
            ignored: ignore_addresses.iter().map(|addr| addr.parse()).collect::<SdkResult<_>>()?,
            hide_unresponsive,
            poll_initial_status,
            catalog_path,
        };

        let dimmer_glob = if discovery.paths.is_empty() {
            format!("{prefix}/dimmer/**")
        } else {
            all_glob.clone()
        };
        let thermostat_glob = if discovery.paths.is_empty() {
            format!("{prefix}/thermostat/**")
        } else {
            all_glob.clone()
        };

        let switch_state = Arc::clone(&state);
        let dimmer_state = Arc::clone(&state);
        let thermo_state = Arc::clone(&state);
        let run_state = Arc::clone(&state);
        let run_prefix = prefix.clone();
        let run_session_cfg = session;
        let init_slot = Arc::clone(&transport_slot);

        let app = AdapterApp::builder(name, owned_prefix)?
            .hardware(hardware_spec)
            .register_schema(schemas::availability_schema())
            .emit_schema(schemas::availability())
            .emit_typed_schema::<TemperatureReading>()
            .emit_typed_schema::<HumidityReading>()
            .on_request_typed::<SwitchState, _, _>(all_glob, move |req, desired| {
                let state = Arc::clone(&switch_state);
                async move { handle_switch_request(state, req, desired).await }
            })?
            .on_request_typed::<BrightnessState, _, _>(dimmer_glob, move |req, desired| {
                let state = Arc::clone(&dimmer_state);
                async move { handle_brightness_request(state, req, desired).await }
            })?
            .emit_typed_schema::<ThermostatState>()
            .on_request_json(
                thermostat_glob,
                SchemaPattern::Exact(ThermostatState::schema_name()),
                move |req| {
                    let state = Arc::clone(&thermo_state);
                    async move { handle_thermostat_request(state, req).await }
                },
            )?
            .on_init(move |_rt| {
                let transport_slot = Arc::clone(&init_slot);
                let opener = opener.clone();
                async move {
                    if let Some(opener) = opener {
                        let transport = opener()?;
                        *transport_slot.lock() = Some(transport);
                    }
                    Ok::<(), SdkError>(())
                }
            })
            .on_run(move |rt| {
                let transport_slot = Arc::clone(&transport_slot);
                let state = Arc::clone(&run_state);
                let prefix = run_prefix.clone();
                let session_cfg = run_session_cfg.clone();
                let discovery_tx = discovery_tx.clone();
                let discovery = discovery.clone();
                async move {
                    let Some(transport) = transport_slot.lock().take() else {
                        return Err(SdkError::Disconnected(
                            "Insteon serial transport already consumed".to_string(),
                        ));
                    };
                    run_plm_loop(
                        rt,
                        transport,
                        session_cfg,
                        prefix,
                        discovery,
                        state,
                        discovery_tx,
                    )
                    .await
                }
            })
            .build()?;

        Ok(Self {
            app: Arc::new(app),
            state,
            discovery_rx,
        })
    }

    /// Returns the runnable [`AdapterApp`] for mounting under a `Supervisor` or `TestHarness`.
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Waits until the modem answers and cached or newly discovered Things are mounted.
    pub async fn wait_discovered(&self) -> SdkResult<DiscoverySummary> {
        let mut rx = self.discovery_rx.clone();
        loop {
            if let Some(result) = rx.borrow().clone() {
                return result.map_err(SdkError::Protocol);
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Disconnected(
                    "Insteon adapter stopped before discovery completed".to_string(),
                ));
            }
        }
    }

    /// Explicitly polls an Insteon device (`0x19` for dimmers/switches, `0x6A` for thermostats)
    /// and emits normalized Wrath `Fact` Events for its reported state.
    pub async fn refresh_device_status(&self, address: InsteonAddress) -> SdkResult<()> {
        let session = self.state.session()?;
        let device = self.state.device_by_address(address).ok_or_else(|| {
            SdkError::handler(
                "unknown_device",
                format!("Insteon device '{address}' is not registered"),
            )
        })?;

        let status = Status::query(&session, address, device.category).await?;
        status.publish(&self.state, &device);
        Ok(())
    }
}

#[derive(Clone)]
struct Discovery {
    paths: BTreeMap<InsteonAddress, String>,
    ignored: BTreeSet<InsteonAddress>,
    hide_unresponsive: bool,
    poll_initial_status: bool,
    catalog_path: Option<PathBuf>,
}

enum Status {
    Level(Positioned<StandardMessage>),
    Thermostat(Positioned<ThermostatReport>),
}

impl Status {
    async fn query(session: &InsteonPlmSession, addr: InsteonAddress, category: DeviceCategory) -> SdkResult<Self> {
        match category {
            DeviceCategory::Dimmer | DeviceCategory::Switch => session
                .send_direct_standard_positioned(addr, CMD_STATUS_REQUEST, 0)
                .await
                .map(Self::Level),
            DeviceCategory::Thermostat => ThermostatReport::query(session, addr).await.map(Self::Thermostat),
        }
    }

    fn publish(self, state: &AdapterState, device: &ManagedDevice) {
        match self {
            Self::Level(reply) => {
                let level = reply.message.cmd2;
                apply_level(state, device, reply.position, level != 0, Some(level), None);
            }
            Self::Thermostat(reply) => {
                apply_thermostat_reply(state, device, reply, None);
            }
        }
    }
}

/// A cleanup may confirm power without reporting a dimmer level. Only a
/// broadcast carries the local button number in the destination address.
fn apply_level(
    state: &AdapterState,
    device: &ManagedDevice,
    position: u64,
    on: bool,
    level: Option<u8>,
    broadcast: Option<(u8, u8)>,
) {
    let local = broadcast.is_some();
    state.say(device, position, local, &SwitchState { on }, || {
        if let Some(entry) = state.devices.write().current_mut(device.address, &device.path) {
            entry.last_level = if on && device.category == DeviceCategory::Switch {
                Some(0xff)
            } else {
                level
            };
            entry.last_broadcast = broadcast.map(|(group, cmd)| (position, group, cmd));
        }
    });
    if let (DeviceCategory::Dimmer, Some(raw)) = (device.category, level) {
        let brightness = BrightnessState {
            level: insteon_to_brightness(raw),
        };
        state.say(device, position, local, &brightness, || {});
    }
}

async fn run_plm_loop<T: ByteTransport>(
    rt: AdapterRuntime,
    transport: T,
    session_cfg: PlmSessionConfig,
    owned_prefix: String,
    discovery: Discovery,
    state: Arc<AdapterState>,
    discovery_tx: watch::Sender<Option<Result<DiscoverySummary, String>>>,
) -> SdkResult<()> {
    let mut shutdown = rt.shutdown();
    let (session, mut unsolicited_rx) = InsteonPlmSession::spawn_router(
        transport,
        session_cfg,
        shutdown.clone(),
        Arc::clone(&state.positions),
    );
    let _ = discovery_tx.send_replace(None);
    *state.session.lock() = None;
    let run = DiscoveryRun {
        rt: &rt,
        session: &session,
        config: &discovery,
        state: &state,
        prefix: &owned_prefix,
    };
    let (summary, cached) = match run.start().await {
        Ok(ready) => ready,
        Err(err) => {
            rt.not_connected(&err);
            let _ = discovery_tx.send(Some(Err(err.to_string())));
            return Err(err);
        }
    };
    rt.connected();
    tracing::info!(
        modem = %summary.modem.address,
        devices = summary.devices.len(),
        cached = cached.is_some(),
        "Insteon 2413S PLM ready"
    );
    let _ = discovery_tx.send(Some(Ok(summary.clone())));

    // Keep one pinned future across unsolicited messages. Dropping this loop
    // cancels discovery, the idle wait and status polling together.
    let background = run.finish(summary, cached);
    tokio::pin!(background);
    let mut finished = false;
    loop {
        tokio::select! {
            result = &mut background, if !finished => {
                finished = true;
                if let Err(error) = result {
                    tracing::warn!(%error, "Insteon discovery failed, keeping known devices");
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_msg = unsolicited_rx.recv() => {
                let Some(msg) = maybe_msg else {
                    break;
                };
                let position = msg.position;
                match msg.message {
                    UnsolicitedInsteonMessage::Standard(std_msg) => {
                        handle_unsolicited_standard(&state, std_msg, position);
                    }
                    UnsolicitedInsteonMessage::Extended(ext_msg) => {
                        handle_unsolicited_extended(&state, ext_msg, position);
                    }
                }
            }
        }
    }

    Ok(())
}

struct DiscoveryRun<'a> {
    rt: &'a AdapterRuntime,
    session: &'a InsteonPlmSession,
    config: &'a Discovery,
    state: &'a AdapterState,
    prefix: &'a str,
}

impl DiscoveryRun<'_> {
    /// A cache returned alongside the summary still needs a complete ALDB walk.
    async fn start(&self) -> SdkResult<(DiscoverySummary, Option<Identities>)> {
        let modem = self.session.get_im_info().await?;
        self.state
            .devices
            .write()
            .bind(modem.address, &self.config.ignored);
        *self.state.session.lock() = Some(self.session.clone());
        let cache = match &self.config.catalog_path {
            Some(path) => catalog::load(path, modem.address).await,
            None => None,
        };
        if let Some(identities) = cache.as_ref().filter(|_| !self.config.hide_unresponsive) {
            let mut devices = Vec::new();
            for (&addr, id) in identities {
                if self.config.ignored.contains(&addr) {
                    continue;
                }
                if let Some(category) = DeviceCategory::from_devcat(id.devcat) {
                    devices.push(self.mount(addr, category, id.metadata())?.info());
                }
            }
            if !devices.is_empty() {
                return Ok((DiscoverySummary { modem, devices }, cache));
            }
        }
        let records = self.session.walk_aldb().await?;
        let summary = self
            .discover_and_mount(modem, records, cache.as_ref())
            .await?;
        Ok((summary, None))
    }

    async fn finish(
        &self,
        mut summary: DiscoverySummary,
        cached: Option<Identities>,
    ) -> SdkResult<()> {
        if let Some(cache) = cached {
            let records = loop {
                match self.session.walk_aldb_cancellable().await? {
                    WalkOutcome::Complete(records) => break records,
                    WalkOutcome::Preempted => self.session.wait_for_idle().await,
                }
            };
            summary = self
                .discover_and_mount(summary.modem, records, Some(&cache))
                .await?;
        }
        if self.config.poll_initial_status && !self.config.hide_unresponsive {
            for info in summary.devices {
                let Some(device) = self.state.device_by_address(info.address) else {
                    continue;
                };
                if let Ok(status) = Status::query(self.session, info.address, device.category).await
                {
                    status.publish(self.state, &device);
                }
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            }
        }
        Ok(())
    }

    async fn discover_and_mount(
        &self,
        modem: ModemInfo,
        records: Vec<AllLinkRecord>,
        cache: Option<&Identities>,
    ) -> SdkResult<DiscoverySummary> {
        let links = collapse_aldb_records(&records);
        let mut devices = Vec::new();
        for (&addr, &candidate) in &links {
            if self.config.ignored.contains(&addr) {
                continue;
            }
            let metadata = if DeviceCategory::from_devcat(candidate.0).is_some() {
                candidate
            } else if let Some(device) = self.state.device_by_address(addr) {
                (device.devcat, device.subcat, device.firmware)
            } else if let Some(id) = cache.and_then(|ids| ids.get(&addr)) {
                id.metadata()
            } else {
                match self.session.request_device_id(addr).await {
                    Ok(id) => id,
                    Err(err) => {
                        tracing::debug!(address = %addr, error = %err, "skipping unidentified ALDB device");
                        continue;
                    }
                }
            };
            let Some(category) = DeviceCategory::from_devcat(metadata.0) else {
                tracing::debug!(address = %addr, devcat = metadata.0, "skipping unsupported Insteon device category");
                continue;
            };
            let initial = if self.config.hide_unresponsive {
                match Status::query(self.session, addr, category).await {
                    Ok(status) => Some(status),
                    Err(err) => {
                        tracing::debug!(address = %addr, error = %err, "skipping unresponsive ALDB device");
                        continue;
                    }
                }
            } else {
                None
            };
            let managed = self.mount(addr, category, metadata)?;
            devices.push(managed.info());
            if let Err(error) = managed.thing.emit(
                schemas::availability(),
                serde_json::json!({"status": "up"}),
            ) {
                tracing::warn!(%error, "could not report an available Insteon link");
            }
            if let Some(status) = initial {
                status.publish(self.state, &managed);
            }
        }

        // Only an exhaustive walk proves a link is gone. Keep its command path
        // mounted for this run, but exclude it from the next boot's catalog.
        let absent: Vec<_> = self
            .state
            .devices
            .read()
            .by_address
            .iter()
            .filter(|(addr, _)| !links.contains_key(*addr))
            .map(|(_, device)| device.thing.clone())
            .collect();
        for thing in absent {
            if let Err(error) = thing.emit(
                schemas::availability(),
                serde_json::json!({"status": "down"}),
            ) {
                tracing::warn!(%error, "could not report missing Insteon link");
            }
        }
        if let Some(path) = &self.config.catalog_path {
            catalog::save_if_changed(path, modem.address, cache, &devices).await;
        }
        Ok(DiscoverySummary { modem, devices })
    }

    fn mount(
        &self,
        addr: InsteonAddress,
        category: DeviceCategory,
        (devcat, subcat, firmware): (u8, u8, u8),
    ) -> SdkResult<ManagedDevice> {
        let path = self
            .config
            .paths
            .get(&addr)
            .cloned()
            .unwrap_or_else(|| category.thing_path(self.prefix, addr));
        let thing = match self.rt.thing(&path) {
            Some(thing) => thing,
            None => {
                let mut emitted = category.schemas_emitted();
                emitted.push(schemas::availability());
                self.rt
                    .mount_thing(&path, emitted, category.schemas_accepted())?
            }
        };
        let mut registry = self.state.devices.write();
        if let Some(entry) = registry
            .current_mut(addr, thing.path())
            .filter(|d| d.category == category)
        {
            entry.thing = thing;
            entry.subcat = subcat;
            entry.firmware = firmware;
            return Ok(entry.clone());
        }
        let managed = ManagedDevice {
            address: addr,
            devcat,
            subcat,
            firmware,
            category,
            path: thing.path().clone(),
            thing,
            last_level: None,
            last_broadcast: None,
            thermostat_mode: None,
            target_celsius: None,
            heat_setpoint_celsius: None,
            cool_setpoint_celsius: None,
            current_celsius: None,
            hvac_action: None,
        };
        registry.mount(managed.clone());
        Ok(managed)
    }
}

fn collapse_aldb_records(records: &[AllLinkRecord]) -> BTreeMap<InsteonAddress, (u8, u8, u8)> {
    // Store `(is_responder, (devcat, subcat, firmware))` so responder metadata wins over controller links.
    let mut map: BTreeMap<InsteonAddress, (bool, (u8, u8, u8))> = BTreeMap::new();
    for rec in records {
        if !rec.is_in_use() {
            continue;
        }
        let meta = (rec.link_data[0], rec.link_data[1], rec.link_data[2]);
        let known = DeviceCategory::from_devcat(meta.0).is_some();
        match map.get(&rec.address) {
            None => {
                map.insert(rec.address, (rec.is_responder(), meta));
            }
            Some(&(existing_resp, existing_meta)) => {
                let existing_known = DeviceCategory::from_devcat(existing_meta.0).is_some();
                let should_replace = (known && !existing_known)
                    || (known && rec.is_responder() && !existing_resp);
                if should_replace {
                    map.insert(rec.address, (rec.is_responder(), meta));
                }
            }
        }
    }
    map.into_iter().map(|(addr, (_, meta))| (addr, meta)).collect()
}

async fn handle_switch_request(
    state: Arc<AdapterState>,
    req: RequestContext,
    desired: SwitchState,
) -> SdkResult<HandlerResponse> {
    let session = state.session()?;
    let device = state.device_by_path(req.path())?;
    if !matches!(
        device.category,
        DeviceCategory::Dimmer | DeviceCategory::Switch
    ) {
        return Err(SdkError::handler(
            "unsupported_schema",
            format!("device at '{}' does not support switch@1", req.path()),
        ));
    }

    let (cmd1, cmd2) = if desired.on {
        (CMD_LIGHT_ON, 0xFF)
    } else {
        (CMD_LIGHT_OFF, 0x00)
    };
    let command = state.words.command_started(device.thing.path().as_str());
    let positioned = session
        .send_direct_standard_positioned(device.address, cmd1, cmd2)
        .await?;
    let ack = positioned.message;

    let confirmed_on = ack.cmd1 != CMD_LIGHT_OFF && (ack.cmd2 != 0 || desired.on);
    let confirmed_raw = if confirmed_on {
        if ack.cmd2 > 0 { ack.cmd2 } else { 0xFF }
    } else {
        0x00
    };
    let confirmed = SwitchState { on: confirmed_on };
    // Published only when nothing the router read after this ACK was published already.
    state.words.confirm_in_order(
        device.thing.path().as_str(),
        command,
        positioned.position,
        || {
            if let Some(entry) = state.devices.write().current_mut(device.address, &device.path) {
                entry.last_level = Some(confirmed_raw);
            }
            let _ = req.emit_typed_fact_caused_by(&confirmed);
            if device.category == DeviceCategory::Dimmer {
                let _ = req.emit_typed_fact_caused_by(&BrightnessState {
                    level: insteon_to_brightness(confirmed_raw),
                });
            }
        },
    );
    HandlerResponse::typed(&confirmed)
}

async fn handle_brightness_request(
    state: Arc<AdapterState>,
    req: RequestContext,
    desired: BrightnessState,
) -> SdkResult<HandlerResponse> {
    let session = state.session()?;
    let device = state.device_by_path(req.path())?;
    if device.category != DeviceCategory::Dimmer {
        return Err(SdkError::handler(
            "unsupported_schema",
            format!("device at '{}' is not a dimmer", req.path()),
        ));
    }

    let level = UnitFloat::try_new(desired.level).ok_or_else(|| {
        SdkError::handler("invalid_brightness", "brightness must be within [0, 1]")
    })?;
    let raw_level = encode_level(level);
    let (cmd1, cmd2) = if raw_level == 0 {
        (CMD_LIGHT_OFF, 0x00)
    } else {
        (CMD_LIGHT_ON, raw_level)
    };
    let command = state.words.command_started(device.thing.path().as_str());
    let positioned = session
        .send_direct_standard_positioned(device.address, cmd1, cmd2)
        .await?;
    let ack = positioned.message;

    let confirmed_raw = if ack.cmd1 == CMD_LIGHT_OFF {
        0x00
    } else {
        ack.cmd2
    };
    let confirmed = BrightnessState {
        level: insteon_to_brightness(confirmed_raw),
    };
    // Published only when nothing the router read after this ACK was published already.
    state.words.confirm_in_order(
        device.thing.path().as_str(),
        command,
        positioned.position,
        || {
            if let Some(entry) = state.devices.write().current_mut(device.address, &device.path) {
                entry.last_level = Some(confirmed_raw);
            }
            let _ = req.emit_typed_fact_caused_by(&confirmed);
            let _ = req.emit_typed_fact_caused_by(&SwitchState {
                on: confirmed_raw > 0,
            });
        },
    );
    HandlerResponse::typed(&confirmed)
}

async fn handle_thermostat_request(
    state: Arc<AdapterState>,
    req: RequestContext,
) -> SdkResult<HandlerResponse> {
    let session = state.session()?;
    let device = state.device_by_path(req.path())?;
    if device.category != DeviceCategory::Thermostat {
        return Err(SdkError::handler(
            "unsupported_schema",
            format!("device at '{}' is not a thermostat", req.path()),
        ));
    }

    let desired = ThermostatWrite::parse(req.payload())?;
    let effective_mode = desired.mode.or(device.thermostat_mode);
    let mut did_write = false;
    let command = state.words.command_started(device.thing.path().as_str());
    let mut last_position = 0;

    if let Some(mode) = desired.mode {
        last_position = session
            .send_direct_standard_positioned(
                device.address,
                CMD_THERMOSTAT_CONTROL,
                mode_control_byte(mode),
            )
            .await?
            .position;
        state
            .words
            .confirm_in_order(device.path.as_str(), command, last_position, || {
                if let Some(entry) = state.devices.write().current_mut(device.address, &device.path) {
                    entry.thermostat_mode = Some(mode);
                }
            });
        did_write = true;
    }

    let cooling = matches!(effective_mode, Some(ThermostatMode::Cool));
    let heat = desired.heat.or(desired.target.filter(|_| !cooling));
    let cool = desired.cool.or(desired.target.filter(|_| cooling));
    for (cmd1, target) in [
        (CMD_THERMOSTAT_HEAT_SETPOINT, heat),
        (CMD_THERMOSTAT_COOL_SETPOINT, cool),
    ] {
        let Some(target_c) = target else { continue };
        let raw_half_f = celsius_to_insteon_half_f(target_c.as_f64());
        let positioned = session
            .send_direct_standard_positioned(device.address, cmd1, raw_half_f)
            .await?;
        last_position = positioned.position;
        let ack = positioned.message;
        let confirmed_c =
            insteon_half_f_to_celsius(if ack.cmd2 > 0 { ack.cmd2 } else { raw_half_f });
        state
            .words
            .confirm_in_order(device.path.as_str(), command, last_position, || {
                if let Some(entry) = state.devices.write().current_mut(device.address, &device.path) {
                    let is_cool = cmd1 == CMD_THERMOSTAT_COOL_SETPOINT;
                    if is_cool {
                        entry.cool_setpoint_celsius = Some(confirmed_c);
                    } else {
                        entry.heat_setpoint_celsius = Some(confirmed_c);
                    }
                    if cooling == is_cool {
                        entry.target_celsius = Some(confirmed_c);
                    }
                }
            });
        did_write = true;
    }

    if !did_write {
        let reply = ThermostatReport::query(&session, device.address).await?;
        let confirmed = apply_thermostat_reply(&state, &device, reply, Some((&req, command)));
        return HandlerResponse::typed(&confirmed);
    }

    let confirmed = current_thermostat_state(&state, device.address);
    // Published only when nothing the router read after the last ACK was published already.
    state.words.confirm_in_order(
        device.thing.path().as_str(),
        command,
        last_position,
        || req.emit_typed_fact_caused_by(&confirmed),
    );
    HandlerResponse::typed(&confirmed)
}

fn handle_unsolicited_standard(state: &AdapterState, msg: StandardMessage, position: u64) {
    let Some(device) = state.device_by_address(msg.from) else {
        tracing::debug!(from = %msg.from, cmd1 = format!("0x{:02X}", msg.cmd1), "ignored message from unknown Insteon address");
        return;
    };

    match device.category {
        DeviceCategory::Dimmer | DeviceCategory::Switch => {
            let msg_type = msg.flags.message_type();
            if !matches!(
                msg_type,
                MessageType::GroupBroadcast
                    | MessageType::GroupCleanup
                    | MessageType::Direct
                    | MessageType::DirectAck
            ) {
                return;
            }
            let on = match msg.cmd1 {
                CMD_LIGHT_ON | CMD_LIGHT_FAST_ON => true,
                CMD_LIGHT_OFF | CMD_LIGHT_FAST_OFF => false,
                _ => return,
            };
            let cleanup = msg_type == MessageType::GroupCleanup;
            if cleanup
                && position.checked_sub(1).is_some_and(|previous| {
                    device.last_broadcast == Some((previous, msg.cmd2, msg.cmd1))
                })
            {
                return;
            }
            let level = if !on {
                Some(0)
            } else if cleanup {
                // Cleanup cmd2 is the group number. Zero from a previous OFF
                // cannot tell us the level restored by this ON.
                device.last_level.filter(|level| *level > 0)
            } else {
                Some(if msg.cmd2 == 0 { 0xff } else { msg.cmd2 })
            };
            let broadcast =
                (msg_type == MessageType::GroupBroadcast).then_some((msg.to.0[2], msg.cmd1));
            apply_level(state, &device, position, on, level, broadcast);
        }
        DeviceCategory::Thermostat => match msg.cmd1 {
            CMD_THERMOSTAT_STATUS | CMD_THERMOSTAT_TEMP_CHANGE if msg.cmd2 > 0 => {
                apply_thermostat_reply(
                    state,
                    &device,
                    Positioned {
                        position,
                        message: ThermostatReport {
                            ambient: msg.cmd2,
                            ..Default::default()
                        },
                    },
                    None,
                );
            }
            CMD_THERMOSTAT_HUMIDITY_CHANGE => {
                let percent = f64::from(msg.cmd2.min(100));
                state.say(
                    &device,
                    position,
                    false,
                    &HumidityReading { percent },
                    || {},
                );
            }
            CMD_THERMOSTAT_MODE_CHANGE | CMD_THERMOSTAT_CONTROL => {
                if let Some(mode) = mode_from_wire(msg.cmd2) {
                    let message = ThermostatReport {
                        mode: Some(mode),
                        ..Default::default()
                    };
                    apply_thermostat_reply(state, &device, Positioned { position, message }, None);
                }
            }
            _ => {}
        },
    }
}

fn handle_unsolicited_extended(state: &AdapterState, msg: ExtendedMessage, position: u64) {
    let Some(device) = state.device_by_address(msg.from) else {
        return;
    };
    if device.category == DeviceCategory::Thermostat && msg.cmd1 == CMD_THERMOSTAT_STATUS {
        apply_thermostat_reply(
            state,
            &device,
            Positioned {
                position,
                message: ThermostatReport::extended(msg),
            },
            None,
        );
    }
}

/// Fields actually reported, whether in one extended message or separate zone replies.
#[derive(Default)]
struct ThermostatReport {
    ambient: u8,
    humidity: Option<u8>,
    mode: Option<ThermostatMode>,
    setpoint: Option<u8>,
    heat: Option<u8>,
    cool: Option<u8>,
    action: Option<&'static str>,
}

impl ThermostatReport {
    fn extended(msg: ExtendedMessage) -> Self {
        let d = msg.user_data;
        let mode = mode_from_wire(d[2]);
        let setpoints = match mode {
            Some(ThermostatMode::Cool) => [d[3], d[4]],
            _ => [d[4], d[3]],
        };
        Self {
            ambient: d[0],
            humidity: Some(d[1].min(100)),
            mode,
            heat: (d[4] > 0).then_some(d[4]),
            cool: (d[3] > 0).then_some(d[3]),
            setpoint: setpoints.into_iter().find(|value| *value > 0),
            action: Some(hvac_action_from_wire(d[5])),
        }
    }

    async fn query(
        session: &InsteonPlmSession,
        addr: InsteonAddress,
    ) -> SdkResult<Positioned<Self>> {
        // The whole snapshot is only as fresh as its first reading. A mode
        // change during the optional reads must supersede the snapshot.
        let Positioned { position, message } =
            session.query_thermostat_status_positioned(addr).await?;
        let ambient = match message {
            ThermostatStatusReply::Extended(msg) => {
                return Ok(Positioned {
                    position,
                    message: Self::extended(msg),
                })
            }
            ThermostatStatusReply::Standard(msg) => msg.cmd2,
        };

        // Zone zero's standard ACK only has one byte. Optional fields may be
        // unsupported; keep the readings that answered even if another did not.
        // https://madreporite.com/insteon/commands.htm (Thermostat Get Zone Info)
        // https://docest.com/doc/265518/insteon-command-tables (Thermostat Control)
        let read = |command, selector| async move {
            session
                .send_direct_standard(addr, command, selector)
                .await
                .ok()
                .filter(|ack| ack.cmd1 == command)
                .map(|ack| ack.cmd2)
        };
        let mode = read(CMD_THERMOSTAT_CONTROL, 0x02)
            .await
            .filter(|value| *value <= 3)
            .and_then(mode_from_wire);
        let setpoint = read(CMD_THERMOSTAT_STATUS, 0x20)
            .await
            .filter(|value| *value > 0);
        let humidity = read(CMD_THERMOSTAT_STATUS, 0x60)
            .await
            .filter(|value| *value <= 100);
        Ok(Positioned {
            position,
            message: Self {
                ambient,
                humidity,
                mode,
                setpoint,
                ..Self::default()
            },
        })
    }
}

fn apply_thermostat_reply(
    state: &AdapterState,
    device: &ManagedDevice,
    report: Positioned<ThermostatReport>,
    request: Option<(&RequestContext, WordStamp)>,
) -> ThermostatState {
    let command = request.map_or_else(|| state.words.stamp(), |(_, command)| command);
    let req = request.map(|(req, _)| req);
    let reply = report.message;
    // Commit the cache and all facts together so a late poll cannot leak
    // stale fields into the next partial thermostat report.
    state
        .words
        .confirm_in_order(device.path.as_str(), command, report.position, || {
            let current = (reply.ambient > 0).then(|| insteon_half_f_to_celsius(reply.ambient));
            if let Some(entry) = state.devices.write().current_mut(device.address, &device.path) {
                entry.current_celsius = current.or(entry.current_celsius);
                entry.thermostat_mode = reply.mode.or(entry.thermostat_mode);
                entry.heat_setpoint_celsius = reply
                    .heat
                    .map(insteon_half_f_to_celsius)
                    .or(entry.heat_setpoint_celsius);
                entry.cool_setpoint_celsius = reply
                    .cool
                    .map(insteon_half_f_to_celsius)
                    .or(entry.cool_setpoint_celsius);
                entry.target_celsius = reply
                    .setpoint
                    .map(insteon_half_f_to_celsius)
                    .or(entry.target_celsius);
                if let Some(action) = reply.action {
                    entry.hvac_action = Some(action.to_string());
                }
            }
            if let Some(celsius) = current {
                emit_fact(
                    device,
                    req,
                    &TemperatureReading {
                        celsius,
                        raw_value: Some(f64::from(reply.ambient) / 2.0),
                        unit: Some("F".to_string()),
                    },
                );
            }
            if let Some(percent) = reply.humidity {
                emit_fact(
                    device,
                    req,
                    &HumidityReading {
                        percent: f64::from(percent),
                    },
                );
            }
            let snapshot = current_thermostat_state(state, device.address);
            emit_fact(device, req, &snapshot);
            snapshot
        })
        .unwrap_or_else(|| current_thermostat_state(state, device.address))
}

fn emit_fact<T: TypedSchema>(device: &ManagedDevice, req: Option<&RequestContext>, payload: &T) {
    if let Some(req) = req {
        let _ = req.emit_typed_fact_caused_by(payload);
    } else {
        let _ = device.thing.emit_typed(payload);
    }
}

fn current_thermostat_state(state: &AdapterState, address: InsteonAddress) -> ThermostatState {
    let guard = state.devices.read();
    match guard.by_address.get(&address) {
        Some(dev) => ThermostatState {
            mode: dev.thermostat_mode.map(|m| mode_name(m).to_string()),
            target_celsius: dev.target_celsius,
            heat_setpoint_celsius: dev.heat_setpoint_celsius,
            cool_setpoint_celsius: dev.cool_setpoint_celsius,
            current_celsius: dev.current_celsius,
            hvac_action: dev.hvac_action.clone(),
        },
        None => ThermostatState::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::MessageFlags;

    async fn fixture(
        category: DeviceCategory,
    ) -> (wrath_adapter_sdk::TestHarness, AdapterState, ManagedDevice) {
        let harness = wrath_adapter_sdk::TestHarness::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let app = AdapterApp::builder("test", "/test")
            .unwrap()
            .emit_typed_schema::<SwitchState>()
            .emit_typed_schema::<BrightnessState>()
            .emit_typed_schema::<ThermostatState>()
            .emit_typed_schema::<TemperatureReading>()
            .emit_typed_schema::<HumidityReading>()
            .on_init(move |rt| {
                tx.try_send(rt).unwrap();
                async { Ok(()) }
            })
            .build()
            .unwrap();
        harness.mount_app(Arc::new(app)).await.unwrap();
        let rt = rx.recv().await.unwrap();
        let thing = rt
            .mount_thing(
                "/test/device",
                category.schemas_emitted(),
                category.schemas_accepted(),
            )
            .unwrap();
        let device = ManagedDevice {
            address: InsteonAddress::new(1, 2, 3),
            devcat: 1,
            subcat: 0,
            firmware: 0,
            category,
            path: thing.path().clone(),
            thing,
            last_level: None,
            last_broadcast: None,
            thermostat_mode: None,
            target_celsius: None,
            heat_setpoint_celsius: None,
            cool_setpoint_celsius: None,
            current_celsius: None,
            hvac_action: None,
        };
        let state = AdapterState::default();
        state.devices.write().mount(device.clone());
        (harness, state, device)
    }

    fn catalog_file(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wrath-insteon-{label}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir.join("insteon-catalog.json")
    }

    #[tokio::test]
    async fn catalog_round_trips_atomically_and_only_replaces_changed_identities() {
        let (_harness, _, device) = fixture(DeviceCategory::Dimmer).await;
        let file = catalog_file("roundtrip");
        let modem = InsteonAddress::new(4, 5, 6);
        let mut devices = [device.info()];
        assert!(catalog::load(&file, modem).await.is_none());
        catalog::save_if_changed(&file, modem, None, &devices).await;
        let loaded = catalog::load(&file, modem).await.unwrap();
        assert_eq!(loaded[&device.address].metadata(), (1, 0, 0));
        assert!(catalog::load(&file, device.address).await.is_none());

        // Whitespace survives only if a no-op reconciliation leaves the file alone.
        let mut original = std::fs::read(&file).unwrap();
        original.push(b'\n');
        std::fs::write(&file, &original).unwrap();
        catalog::save_if_changed(&file, modem, Some(&loaded), &devices).await;
        assert_eq!(std::fs::read(&file).unwrap(), original);
        devices[0].firmware = 9;
        catalog::save_if_changed(&file, modem, Some(&loaded), &devices).await;
        assert_eq!(
            catalog::load(&file, modem).await.unwrap()[&device.address].firmware,
            9
        );
        assert_eq!(
            std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
            1
        );

        for invalid in [
            "{",
            r#"{"version":2,"modem":"04.05.06","devices":{}}"#,
            r#"{"version":1,"modem":"04.05.06","devices":{"bad":{"devcat":1,"subcat":0,"firmware":0}}}"#,
        ] {
            std::fs::write(&file, invalid).unwrap();
            assert!(catalog::load(&file, modem).await.is_none());
        }
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn reconnect_keeps_paths_during_discovery_and_rejects_another_modems_catalog() {
        let (_previous, _, device) = fixture(DeviceCategory::Dimmer).await;
        let file = catalog_file("reconnect");
        std::fs::write(
            &file,
            br#"{"version":1,"modem":"07.08.09","devices":{
            "0a.0b.0c":{"devcat":2,"subcat":0,"firmware":0}
        }}"#,
        )
        .unwrap();
        let modem = InsteonAddress::new(4, 5, 6);
        let (port, peer) = wrath_adapter_sdk::ByteChannel::pair(256);
        let config = InsteonConfig {
            catalog_path: Some(file.clone()),
            poll_initial_status: false,
            ..InsteonConfig::default()
        };
        let adapter = InsteonAdapter::build(port, config).unwrap();
        let state = &adapter.state;
        state.devices.write().bind(modem, &BTreeSet::new());
        state.devices.write().mount(device.clone());
        let harness = wrath_adapter_sdk::TestHarness::new();
        harness.mount_app(adapter.app()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x60]);
            peer.write_bytes(&[2, 0x60, 4, 5, 6, 3, 0, 1, 6])
                .await
                .unwrap();
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x69]);
            assert!(adapter.discovery_rx.borrow().is_none());
            assert!(state
                .device_by_address(InsteonAddress::new(10, 11, 12))
                .is_none());
            assert_eq!(
                state.device_by_path(&device.path).unwrap().address,
                device.address
            );
            peer.write_bytes(&[2, 0x69, 6, 2, 0x57, 0xa2, 1, 1, 2, 3, 0, 0, 0])
                .await
                .unwrap();
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x6a]);
            peer.write_bytes(&[2, 0x6a, 0x15]).await.unwrap();
            let summary = adapter.wait_discovered().await.unwrap();
            assert_eq!(summary.devices[0].address, device.address);
            let found = state.device_by_address(device.address).unwrap();
            let up = harness.bus().retained_event(found.thing.id(), &schemas::availability()).unwrap();
            assert_eq!(up.payload["status"], "up");
            assert_eq!(catalog::load(&file, modem).await.unwrap().len(), 1);
        })
        .await
        .unwrap();
        harness.shutdown();
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();

        let mut registry = state.devices.write();
        registry.bind(modem, &BTreeSet::from([device.address]));
        assert!(registry.by_address.is_empty() && registry.by_path.is_empty());
        registry.mount(device);
        registry.bind(InsteonAddress::new(7, 8, 9), &BTreeSet::new());
        assert!(registry.by_address.is_empty() && registry.by_path.is_empty());
    }

    #[tokio::test]
    async fn cached_switch_answers_before_discovery_and_only_a_complete_walk_changes_the_catalog() {
        use std::time::Duration;
        use tokio::time::timeout;
        use wrath_adapter_sdk::{ByteChannel, TestHarness};

        let file = catalog_file("startup");
        let original = br#"{"version":1,"modem":"04.05.06","devices":{
            "01.02.03":{"devcat":2,"subcat":1,"firmware":9},
            "02.03.04":{"devcat":2,"subcat":2,"firmware":9},
            "03.04.05":{"devcat":2,"subcat":3,"firmware":9}
        }}"#;
        std::fs::write(&file, original).unwrap();
        let path = "/insteon/hall";
        let config = InsteonConfig {
            catalog_path: Some(file.clone()),
            device_paths: BTreeMap::from([("010203".into(), path.into())]),
            ignore_addresses: vec!["030405".into()],
            ..InsteonConfig::default()
        };
        let harness = TestHarness::new();
        let (port, peer) = ByteChannel::pair(256);
        let adapter = InsteonAdapter::build(port, config).unwrap();
        harness.mount_app(adapter.app()).await.unwrap();
        timeout(Duration::from_secs(4), async {
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x60]);
            peer.write_bytes(&[2, 0x60, 4, 5, 6, 3, 0, 1, 6])
                .await
                .unwrap();
            let summary = adapter.wait_discovered().await.unwrap();
            assert_eq!(summary.devices.len(), 2);
            assert_eq!(summary.devices[0].path, path);
            assert!(adapter
                .state
                .device_by_address(InsteonAddress::new(3, 4, 5))
                .is_none());
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x69]);
            peer.write_bytes(&[2, 0x69, 6]).await.unwrap();
            let command = harness.request(path, schemas::switch(), serde_json::json!({"on":true}));
            let device = async {
                let mut echo = peer.read_chunk(8).await.unwrap();
                assert_eq!(echo, [2, 0x62, 1, 2, 3, 0x0f, 0x11, 0xff]);
                echo.extend([6, 2, 0x50, 1, 2, 3, 4, 5, 6, 0x2f, 0x11, 0xff]);
                peer.write_bytes(&echo).await.unwrap();
            };
            let (response, ()) = tokio::join!(command, device);
            assert_eq!(response.unwrap().payload["on"], true);
            assert_eq!(std::fs::read(&file).unwrap(), original.as_slice());

            // Restart from First. No identity request for the zeroed, known link.
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x69]);
            peer.write_bytes(&[2, 0x69, 6, 2, 0x57, 0xa2, 1, 1, 2, 3, 0, 0, 0])
                .await
                .unwrap();
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x6a]);
            peer.write_bytes(&[2, 0x6a, 6, 2, 0x57, 0xa2, 1, 7, 8, 9, 1, 4, 5])
                .await
                .unwrap();
            assert_eq!(peer.read_chunk(2).await.unwrap(), [2, 0x6a]);
            peer.write_bytes(&[2, 0x6a, 0x15]).await.unwrap();

            // The initial poll starts only after the new catalog is durable.
            assert_eq!(
                peer.read_chunk(8).await.unwrap(),
                [2, 0x62, 1, 2, 3, 0x0f, 0x19, 0]
            );
            let current = catalog::load(&file, summary.modem.address).await.unwrap();
            assert_eq!(current.len(), 2);
            assert_eq!(current[&InsteonAddress::new(1, 2, 3)].metadata(), (2, 1, 9));
            assert_eq!(current[&InsteonAddress::new(7, 8, 9)].metadata(), (1, 4, 5));
            assert!(adapter
                .state
                .device_by_address(InsteonAddress::new(7, 8, 9))
                .is_some());
            let missing = adapter
                .state
                .device_by_address(InsteonAddress::new(2, 3, 4))
                .unwrap();
            let down = harness
                .bus()
                .retained_event(missing.thing.id(), &schemas::availability())
                .unwrap();
            assert_eq!(down.payload["status"], "down");
        })
        .await
        .unwrap();
        harness.shutdown();
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn remount_retires_both_the_previous_path_and_the_displaced_address() {
        let (_harness, state, mut device) = fixture(DeviceCategory::Dimmer).await;
        let original = device.path.clone();
        let address = device.address;
        device.path = Path::new("/test/replacement").unwrap();
        state.devices.write().mount(device.clone());
        assert!(state.device_by_path(&original).is_err());
        assert_eq!(state.device_by_path(&device.path).unwrap().address, address);
        assert!(state.devices.write().current_mut(address, &original).is_none());

        device.address = InsteonAddress::new(4, 5, 6);
        state.devices.write().mount(device.clone());
        assert!(state.device_by_address(address).is_none());
        assert_eq!(state.device_by_path(&device.path).unwrap().address, device.address);
    }

    #[tokio::test]
    async fn only_the_matching_followup_cleanup_is_suppressed() {
        let (harness, state, device) = fixture(DeviceCategory::Dimmer).await;
        let broadcast = StandardMessage {
            from: device.address,
            to: InsteonAddress::new(0, 0, 1),
            flags: MessageFlags(0xc7),
            cmd1: CMD_LIGHT_ON,
            cmd2: 128,
        };
        let cleanup = StandardMessage {
            to: InsteonAddress::new(4, 5, 6),
            flags: MessageFlags(0x45),
            cmd2: 1,
            ..broadcast
        };
        let last = || {
            harness
                .bus()
                .retained_event(device.thing.id(), &SwitchState::schema_name())
                .unwrap()
                .id
        };
        handle_unsolicited_standard(&state, broadcast, 1);
        let press = last();
        handle_unsolicited_standard(&state, cleanup, 2);
        assert_eq!(last(), press);
        handle_unsolicited_standard(&state, broadcast, 3);
        let press = last();
        handle_unsolicited_standard(&state, StandardMessage { cmd2: 2, ..cleanup }, 4);
        assert_ne!(last(), press);
        harness.shutdown();
    }

    #[tokio::test]
    async fn cleanup_without_a_known_level_only_reports_power() {
        let (harness, state, device) = fixture(DeviceCategory::Dimmer).await;
        handle_unsolicited_standard(
            &state,
            StandardMessage {
                from: device.address,
                to: InsteonAddress::new(4, 5, 6),
                flags: MessageFlags(0x45),
                cmd1: CMD_LIGHT_ON,
                cmd2: 1,
            },
            0,
        );
        let bus = harness.bus();
        let id = device.thing.id();
        assert_eq!(
            bus.retained_event(id, &SwitchState::schema_name())
                .unwrap()
                .payload,
            serde_json::json!({"on": true})
        );
        assert!(bus
            .retained_event(id, &BrightnessState::schema_name())
            .is_none());
        assert_eq!(
            state.device_by_address(device.address).unwrap().last_level,
            None
        );
        harness.shutdown();
    }

    #[tokio::test]
    async fn delayed_poll_cannot_replace_a_newer_paddle_or_mode_change() {
        for category in [DeviceCategory::Dimmer, DeviceCategory::Thermostat] {
            let (harness, state, device) = fixture(category).await;
            let (port, peer) = wrath_adapter_sdk::ByteChannel::pair(256);
            let (_stop, shutdown) = watch::channel(false);
            let (session, _events) =
                InsteonPlmSession::spawn(port, PlmSessionConfig::default(), shutdown);
            let thermostat = category == DeviceCategory::Thermostat;
            let answer = async {
                let mut echo = peer.read_chunk(8).await.unwrap();
                echo.push(0x06);
                if thermostat {
                    echo.extend([2, 0x51, 1, 2, 3, 4, 5, 6, 0x3f, CMD_THERMOSTAT_STATUS, 0]);
                    echo.extend([140, 50, 1, 150, 135, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
                } else {
                    echo.extend([2, 0x50, 1, 2, 3, 4, 5, 6, 0x2f, 1, 0x80]);
                }
                peer.write_bytes(&echo).await.unwrap();
            };
            let (status, ()) =
                tokio::join!(Status::query(&session, device.address, category), answer);
            handle_unsolicited_standard(
                &state,
                StandardMessage {
                    from: device.address,
                    to: InsteonAddress::new(0, 0, 1),
                    flags: MessageFlags(0xc7),
                    cmd1: if thermostat {
                        CMD_THERMOSTAT_MODE_CHANGE
                    } else {
                        CMD_LIGHT_OFF
                    },
                    cmd2: 2,
                },
                2,
            );
            status.unwrap().publish(&state, &device);
            let cached = state.device_by_address(device.address).unwrap();
            let retained = |schema| {
                harness
                    .bus()
                    .retained_event(device.thing.id(), &schema)
                    .unwrap()
                    .payload
            };
            if thermostat {
                assert_eq!(cached.thermostat_mode, Some(ThermostatMode::Cool));
                assert_eq!(retained(ThermostatState::schema_name())["mode"], "cool");
                assert!(cached.current_celsius.is_none());
            } else {
                assert_eq!(cached.last_level, Some(0));
                assert_eq!(retained(SwitchState::schema_name())["on"], false);
            }
            harness.shutdown();
        }
    }
}
