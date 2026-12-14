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

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use wrath_adapter_sdk::schemas::{
    BrightnessState, HumidityReading, SwitchState, TemperatureReading, ThermostatState,
    TypedSchema,
};
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, ByteTransport, HandlerResponse, LastWord, RequestContext,
    SdkError, SdkResult,
};
use wrath_adapter_sdk::wrath_core::Path;

use crate::device::{
    hvac_action_from_wire, DeviceCategory, DiscoverySummary, ManagedDevice, ThermostatMode,
};
use crate::plm::{
    InsteonPlmSession, PlmSessionConfig, ThermostatStatusReply, UnsolicitedInsteonMessage,
};
use crate::protocol::{
    brightness_to_insteon, celsius_to_insteon_half_f, insteon_half_f_to_celsius,
    insteon_to_brightness, AllLinkRecord, ExtendedMessage, InsteonAddress, MessageType,
    StandardMessage, CMD_LIGHT_FAST_OFF, CMD_LIGHT_FAST_ON, CMD_LIGHT_OFF, CMD_LIGHT_ON,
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
    /// Whether to poll each discovered device (`0x19` / `0x6A`) in the background after
    /// startup ALDB walk so initial brightness/switch/thermostat state is populated.
    pub poll_initial_status: bool,
}

impl Default for InsteonConfig {
    fn default() -> Self {
        Self {
            name: "insteon-plm".to_string(),
            owned_prefix: "/insteon".to_string(),
            hardware_spec: DEFAULT_HARDWARE_SPEC.to_string(),
            session: PlmSessionConfig::default(),
            device_paths: BTreeMap::new(),
            poll_initial_status: false,
        }
    }
}

#[derive(Default)]
struct AdapterState {
    session: Mutex<Option<InsteonPlmSession>>,
    by_address: RwLock<HashMap<InsteonAddress, ManagedDevice>>,
    by_path: RwLock<HashMap<Path, InsteonAddress>>,
    /// The ordered path every publish about a device goes through: what the event loop hears
    /// and what a command's Direct ACK confirms are published in the order the modem passed
    /// them on, never in the order two tasks happen to get there.
    words: LastWord,
}

impl AdapterState {
    /// Publishes what a device said, read at `position` by the modem router, unless something
    /// the router read later was already published for the device.
    fn say<T: TypedSchema>(&self, device: &ManagedDevice, position: u64, local: bool, payload: &T) {
        let Ok(value) = serde_json::to_value(payload) else {
            return;
        };
        let _ = self.words.device_said_in_order(
            device.thing.path().as_str(),
            T::schema_name().as_str(),
            &value,
            position,
            || if local { device.thing.physical_control(payload) } else { device.thing.emit_typed(payload) },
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
        let addr = *self.by_path.read().get(path).ok_or_else(|| {
            SdkError::handler(
                "unknown_device",
                format!("no Insteon device mounted at '{path}'"),
            )
        })?;
        self.by_address.read().get(&addr).cloned().ok_or_else(|| {
            SdkError::handler(
                "unknown_device",
                format!("Insteon device '{addr}' missing from registry"),
            )
        })
    }

    fn device_by_address(&self, addr: InsteonAddress) -> Option<ManagedDevice> {
        self.by_address.read().get(&addr).cloned()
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
            poll_initial_status,
        } = config;
        let state = Arc::new(AdapterState::default());
        let (discovery_tx, discovery_rx) =
            watch::channel::<Option<Result<DiscoverySummary, String>>>(None);
        let transport_slot = Arc::new(Mutex::new(initial_transport));

        let prefix = owned_prefix.trim_end_matches('/').to_string();
        let all_glob = format!("{prefix}/**");
        let normalized_paths: BTreeMap<String, String> = device_paths
            .into_iter()
            .map(|(addr, path)| (addr.trim().to_ascii_lowercase(), path))
            .collect();

        let dimmer_glob = if normalized_paths.is_empty() {
            format!("{prefix}/dimmer/**")
        } else {
            all_glob.clone()
        };
        let thermostat_glob = if normalized_paths.is_empty() {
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
            .on_request_typed::<ThermostatState, _, _>(thermostat_glob, move |req, desired| {
                let state = Arc::clone(&thermo_state);
                async move { handle_thermostat_request(state, req, desired).await }
            })?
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
                let device_paths = normalized_paths.clone();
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
                        device_paths,
                        poll_initial_status,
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

    /// Waits until startup `0x60` Get IM Info + ALDB walk finishes mounting discovered Things.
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

        match device.category {
            DeviceCategory::Dimmer => {
                let ack = session.query_status(address).await?;
                let raw_level = ack.cmd2;
                if let Some(entry) = self.state.by_address.write().get_mut(&address) {
                    entry.last_level = Some(raw_level);
                }
                let _ = device.thing.emit_typed(&SwitchState { on: raw_level > 0 });
                let _ = device.thing.emit_typed(&BrightnessState {
                    level: insteon_to_brightness(raw_level),
                });
            }
            DeviceCategory::Switch => {
                let ack = session.query_status(address).await?;
                let on = ack.cmd2 != 0;
                if let Some(entry) = self.state.by_address.write().get_mut(&address) {
                    entry.last_level = Some(if on { 0xFF } else { 0x00 });
                }
                let _ = device.thing.emit_typed(&SwitchState { on });
            }
            DeviceCategory::Thermostat => {
                let reply = session.query_thermostat_status(address).await?;
                apply_thermostat_reply(&self.state, &device, reply, Reported::Polled);
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_plm_loop<T: ByteTransport>(
    rt: AdapterRuntime,
    transport: T,
    session_cfg: PlmSessionConfig,
    owned_prefix: String,
    device_paths: BTreeMap<String, String>,
    poll_initial_status: bool,
    state: Arc<AdapterState>,
    discovery_tx: watch::Sender<Option<Result<DiscoverySummary, String>>>,
) -> SdkResult<()> {
    let mut shutdown = rt.shutdown();
    let (session, mut unsolicited_rx) =
        InsteonPlmSession::spawn(transport, session_cfg, shutdown.clone());
    *state.session.lock() = Some(session.clone());

    let summary = match discover_and_mount(&rt, &session, &owned_prefix, &device_paths, &state).await
    {
        Ok(summary) => {
            rt.connected();
            let _ = discovery_tx.send(Some(Ok(summary.clone())));
            summary
        }
        Err(err) => {
            rt.not_connected(&err);
            let _ = discovery_tx.send(Some(Err(err.to_string())));
            return Err(err);
        }
    };
    tracing::info!(
        modem = %summary.modem.address,
        devices = summary.devices.len(),
        "Insteon 2413S PLM discovery complete"
    );

    if poll_initial_status {
        let poll_session = session.clone();
        let poll_state = Arc::clone(&state);
        let poll_devices: Vec<InsteonAddress> =
            summary.devices.iter().map(|d| d.address).collect();
        let mut poll_shutdown = shutdown.clone();
        tokio::spawn(async move {
            for addr in poll_devices {
                if *poll_shutdown.borrow() {
                    break;
                }
                let Some(device) = poll_state.device_by_address(addr) else {
                    continue;
                };
                match device.category {
                    DeviceCategory::Dimmer => {
                        if let Ok(ack) = poll_session.query_status(addr).await {
                            let raw_level = ack.cmd2;
                            if let Some(entry) = poll_state.by_address.write().get_mut(&addr) {
                                entry.last_level = Some(raw_level);
                            }
                            let _ = device.thing.emit_typed(&SwitchState { on: raw_level > 0 });
                            let _ = device.thing.emit_typed(&BrightnessState {
                                level: insteon_to_brightness(raw_level),
                            });
                        }
                    }
                    DeviceCategory::Switch => {
                        if let Ok(ack) = poll_session.query_status(addr).await {
                            let on = ack.cmd2 != 0;
                            if let Some(entry) = poll_state.by_address.write().get_mut(&addr) {
                                entry.last_level = Some(if on { 0xFF } else { 0x00 });
                            }
                            let _ = device.thing.emit_typed(&SwitchState { on });
                        }
                    }
                    DeviceCategory::Thermostat => {
                        if let Ok(reply) = poll_session.query_thermostat_status(addr).await {
                            apply_thermostat_reply(&poll_state, &device, reply, Reported::Polled);
                        }
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_millis(120)) => {}
                    _ = poll_shutdown.changed() => break,
                }
            }
        });
    }

    loop {
        tokio::select! {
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

async fn discover_and_mount(
    rt: &AdapterRuntime,
    session: &InsteonPlmSession,
    owned_prefix: &str,
    device_paths: &BTreeMap<String, String>,
    state: &AdapterState,
) -> SdkResult<DiscoverySummary> {
    let modem = session.get_im_info().await?;
    let records = session.walk_aldb().await?;

    // Collapse duplicate controller/responder ALDB entries per 3-byte address.
    let collapsed = collapse_aldb_records(&records);
    let mut mounted_infos = Vec::new();

    for (addr, candidate) in collapsed {
        let (devcat, subcat, firmware) = if DeviceCategory::from_devcat(candidate.0).is_some() {
            candidate
        } else {
            match session.request_device_id(addr).await {
                Ok(id) => id,
                Err(err) => {
                    tracing::debug!(address = %addr, error = %err, "skipping unidentified ALDB device");
                    continue;
                }
            }
        };

        let Some(category) = DeviceCategory::from_devcat(devcat) else {
            tracing::debug!(
                address = %addr,
                devcat = format!("0x{devcat:02X}"),
                "skipping unsupported Insteon device category"
            );
            continue;
        };

        let addr_key = addr.to_string().to_ascii_lowercase();
        let path_str = device_paths
            .get(&addr_key)
            .cloned()
            .unwrap_or_else(|| category.thing_path(owned_prefix, addr));
        let thing = rt.mount_thing(
            &path_str,
            category.schemas_emitted(),
            category.schemas_accepted(),
        )?;
        let path = thing.path().clone();
        let managed = ManagedDevice {
            address: addr,
            devcat,
            subcat,
            firmware,
            category,
            path: path.clone(),
            thing,
            last_level: None,
            thermostat_mode: None,
            target_celsius: None,
            current_celsius: None,
            hvac_action: None,
        };
        mounted_infos.push(managed.info());
        state.by_address.write().insert(addr, managed);
        state.by_path.write().insert(path, addr);
    }

    Ok(DiscoverySummary {
        modem,
        devices: mounted_infos,
    })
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
            if let Some(entry) = state.by_address.write().get_mut(&device.address) {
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

    let raw_level = brightness_to_insteon(desired.level);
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
            if let Some(entry) = state.by_address.write().get_mut(&device.address) {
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
    desired: ThermostatState,
) -> SdkResult<HandlerResponse> {
    let session = state.session()?;
    let device = state.device_by_path(req.path())?;
    if device.category != DeviceCategory::Thermostat {
        return Err(SdkError::handler(
            "unsupported_schema",
            format!("device at '{}' is not a thermostat", req.path()),
        ));
    }

    let mut effective_mode = device.thermostat_mode;
    let mut did_write = false;
    let command = state.words.command_started(device.thing.path().as_str());
    let mut last_position = 0;

    if let Some(mode_str) = desired.mode.as_deref() {
        let mode = ThermostatMode::parse(mode_str)?;
        last_position = session
            .send_direct_standard_positioned(
                device.address,
                CMD_THERMOSTAT_CONTROL,
                mode.to_control_cmd2(),
            )
            .await?
            .position;
        effective_mode = Some(mode);
        if let Some(entry) = state.by_address.write().get_mut(&device.address) {
            entry.thermostat_mode = Some(mode);
        }
        did_write = true;
    }

    if let Some(target_c) = desired.target_celsius {
        let raw_half_f = celsius_to_insteon_half_f(target_c);
        let cmd1 = match effective_mode {
            Some(ThermostatMode::Cool) => CMD_THERMOSTAT_COOL_SETPOINT,
            _ => CMD_THERMOSTAT_HEAT_SETPOINT,
        };
        let positioned = session
            .send_direct_standard_positioned(device.address, cmd1, raw_half_f)
            .await?;
        last_position = positioned.position;
        let ack = positioned.message;
        let confirmed_c = insteon_half_f_to_celsius(if ack.cmd2 > 0 { ack.cmd2 } else { raw_half_f });
        if let Some(entry) = state.by_address.write().get_mut(&device.address) {
            entry.target_celsius = Some(confirmed_c);
        }
        did_write = true;
    }

    if !did_write {
        let reply = session.query_thermostat_status(device.address).await?;
        let confirmed =
            apply_thermostat_reply(&state, &device, reply, Reported::ForRequest(&req));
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
            match msg.cmd1 {
                CMD_LIGHT_ON | CMD_LIGHT_FAST_ON => {
                    let level_raw = if msg_type == MessageType::GroupCleanup {
                        // In GroupCleanup, cmd2 carries the ALL-Link group number, not brightness.
                        device.last_level.filter(|&lvl| lvl > 0).unwrap_or(0xFF)
                    } else if msg.cmd2 == 0 {
                        // GroupBroadcast ON with cmd2=0 signals local ON (full level when unknown).
                        0xFF
                    } else {
                        msg.cmd2
                    };
                    if let Some(entry) = state.by_address.write().get_mut(&device.address) {
                        entry.last_level = Some(level_raw);
                    }
                    state.say(&device, position, msg_type == MessageType::GroupBroadcast, &SwitchState { on: true });
                    if device.category == DeviceCategory::Dimmer {
                        state.say(
                            &device,
                            position, msg_type == MessageType::GroupBroadcast,
                            &BrightnessState {
                                level: insteon_to_brightness(level_raw),
                            },
                        );
                    }
                }
                CMD_LIGHT_OFF | CMD_LIGHT_FAST_OFF => {
                    if let Some(entry) = state.by_address.write().get_mut(&device.address) {
                        entry.last_level = Some(0x00);
                    }
                    state.say(&device, position, msg_type == MessageType::GroupBroadcast, &SwitchState { on: false });
                    if device.category == DeviceCategory::Dimmer {
                        state.say(&device, position, msg_type == MessageType::GroupBroadcast, &BrightnessState { level: 0.0 });
                    }
                }
                _ => {}
            }
        }
        DeviceCategory::Thermostat => match msg.cmd1 {
            CMD_THERMOSTAT_STATUS | CMD_THERMOSTAT_TEMP_CHANGE => {
                if msg.cmd2 > 0 {
                    let celsius = insteon_half_f_to_celsius(msg.cmd2);
                    if let Some(entry) = state.by_address.write().get_mut(&device.address) {
                        entry.current_celsius = Some(celsius);
                    }
                    state.say(
                        &device,
                        position, false,
                        &TemperatureReading {
                            celsius,
                            raw_value: Some(f64::from(msg.cmd2) / 2.0),
                            unit: Some("F".to_string()),
                        },
                    );
                }
            }
            CMD_THERMOSTAT_HUMIDITY_CHANGE => {
                let percent = f64::from(msg.cmd2.min(100));
                state.say(&device, position, false, &HumidityReading { percent });
            }
            CMD_THERMOSTAT_MODE_CHANGE | CMD_THERMOSTAT_CONTROL => {
                if let Some(mode) = ThermostatMode::from_wire_byte(msg.cmd2) {
                    if let Some(entry) = state.by_address.write().get_mut(&device.address) {
                        entry.thermostat_mode = Some(mode);
                    }
                    let snapshot = current_thermostat_state(state, device.address);
                    state.say(&device, position, false, &snapshot);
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
            ThermostatStatusReply::Extended(msg),
            Reported::At(position),
        );
    }
}

/// Who a thermostat report is published for.
#[derive(Clone, Copy)]
enum Reported<'a> {
    /// A report the event loop heard, read at this place by the modem router.
    At(u64),
    /// The answer to a status query a request asked for.
    ForRequest(&'a RequestContext),
    /// The answer to a status query nobody asked for (start-up or an explicit refresh).
    Polled,
}

fn apply_thermostat_reply(
    state: &AdapterState,
    device: &ManagedDevice,
    reply: ThermostatStatusReply,
    req: Reported<'_>,
) -> ThermostatState {
    match reply {
        ThermostatStatusReply::Standard(msg) => {
            if msg.cmd2 > 0 {
                let celsius = insteon_half_f_to_celsius(msg.cmd2);
                if let Some(entry) = state.by_address.write().get_mut(&device.address) {
                    entry.current_celsius = Some(celsius);
                }
                let reading = TemperatureReading {
                    celsius,
                    raw_value: Some(f64::from(msg.cmd2) / 2.0),
                    unit: Some("F".to_string()),
                };
                emit_fact(state, device, req, &reading);
            }
            let snapshot = current_thermostat_state(state, device.address);
            emit_fact(state, device, req, &snapshot);
            snapshot
        }
        ThermostatStatusReply::Extended(msg) => {
            // Extended 0x6A status payload:
            // d[0]=ambient_temp(0.5F), d[1]=humidity(%), d[2]=mode,
            // d[3]=cool_setpoint(0.5F), d[4]=heat_setpoint(0.5F), d[5]=hvac_action.
            let d = msg.user_data;
            let current_c = (d[0] > 0).then(|| insteon_half_f_to_celsius(d[0]));
            let humidity_pct = f64::from(d[1].min(100));
            let mode = ThermostatMode::from_wire_byte(d[2]);
            let cool_c = (d[3] > 0).then(|| insteon_half_f_to_celsius(d[3]));
            let heat_c = (d[4] > 0).then(|| insteon_half_f_to_celsius(d[4]));
            let target_c = match mode {
                Some(ThermostatMode::Cool) => cool_c.or(heat_c),
                _ => heat_c.or(cool_c),
            };
            let hvac_action = hvac_action_from_wire(d[5]).to_string();

            if let Some(entry) = state.by_address.write().get_mut(&device.address) {
                if let Some(c) = current_c {
                    entry.current_celsius = Some(c);
                }
                if let Some(m) = mode {
                    entry.thermostat_mode = Some(m);
                }
                if let Some(t) = target_c {
                    entry.target_celsius = Some(t);
                }
                entry.hvac_action = Some(hvac_action);
            }

            if let Some(c) = current_c {
                emit_fact(
                    state,
                    device,
                    req,
                    &TemperatureReading {
                        celsius: c,
                        raw_value: Some(f64::from(d[0]) / 2.0),
                        unit: Some("F".to_string()),
                    },
                );
            }
            emit_fact(
                state,
                device,
                req,
                &HumidityReading {
                    percent: humidity_pct,
                },
            );
            let snapshot = current_thermostat_state(state, device.address);
            emit_fact(state, device, req, &snapshot);
            snapshot
        }
    }
}

fn emit_fact<T: wrath_adapter_sdk::TypedSchema>(
    state: &AdapterState,
    device: &ManagedDevice,
    req: Reported<'_>,
    payload: &T,
) {
    match req {
        Reported::At(position) => state.say(device, position, false, payload),
        Reported::ForRequest(req) => {
            let _ = req.emit_typed_fact_caused_by(payload);
        }
        Reported::Polled => {
            let _ = device.thing.emit_typed(payload);
        }
    }
}

fn current_thermostat_state(state: &AdapterState, address: InsteonAddress) -> ThermostatState {
    let guard = state.by_address.read();
    match guard.get(&address) {
        Some(dev) => ThermostatState {
            mode: dev.thermostat_mode.map(|m| m.as_str().to_string()),
            target_celsius: dev.target_celsius,
            current_celsius: dev.current_celsius,
            hvac_action: dev.hvac_action.clone(),
        },
        None => ThermostatState::default(),
    }
}
