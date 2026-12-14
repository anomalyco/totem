//! Deterministic in-memory ESPHome node used by the Adapter's integration tests.
//!
//! The mock speaks the same framing as the real protocol over [`tokio::io::duplex`],
//! in both plaintext and `Noise_NNpsk0_25519_ChaChaPoly_SHA256` modes, so tests
//! exercise the real handshake, discovery, state push, command and reconnect paths
//! rather than a stub.
//!
//! Security note: this mock holds no secrets of its own. The pre-shared key passed
//! to [`MockNodeConfig::with_noise_psk`] is redacted from `Debug`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, oneshot, Notify};

use crate::framing::{FrameTransport, NoisePsk, NoiseTransport, PlaintextTransport};
use crate::proto::{
    self, msg, BinarySensorInfo, BinarySensorStateUpdate, ButtonCommand, ButtonInfo,
    ClimateCommand, ClimateInfo, ClimateStateUpdate, CoverCommand, CoverInfo, CoverStateUpdate,
    DeviceInfo, EntityBase, FanCommand, FanInfo, FanStateUpdate, LightCommand, LightInfo,
    LightStateUpdate, LockCommand, LockInfo, LockStateUpdate, NumberCommand, NumberInfo,
    NumberStateUpdate, SelectCommand, SelectInfo, SelectStateUpdate, SensorInfo, SensorStateUpdate,
    SirenCommand, SirenInfo, SirenStateUpdate, SwitchCommand, SwitchInfo, SwitchStateUpdate,
    TextSensorInfo, TextSensorStateUpdate, ValveCommand, ValveInfo, ValveStateUpdate,
};

/// Entity kind exposed by the mock node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockEntityKind {
    /// Light.
    Light,
    /// Switch.
    Switch,
    /// Numeric sensor.
    Sensor,
    /// Binary sensor.
    BinarySensor,
    /// Climate/thermostat.
    Climate,
    /// Cover.
    Cover,
    /// Stateless button.
    Button,
    /// Fan.
    Fan,
    /// Lock.
    Lock,
    /// Valve.
    Valve,
    /// Number.
    Number,
    /// Select.
    Select,
    /// Text sensor.
    TextSensor,
    /// Siren.
    Siren,
}

/// Description of one entity the mock node advertises.
#[derive(Debug, Clone)]
pub struct MockEntitySpec {
    /// Entity kind.
    pub kind: MockEntityKind,
    /// Stable numeric entity key.
    pub key: u32,
    /// Legacy object id.
    pub object_id: String,
    /// Display name.
    pub name: String,
    /// Device class hint, when relevant.
    pub device_class: Option<String>,
    /// Unit of measurement, for sensors.
    pub unit: Option<String>,
    /// Whether a light supports brightness.
    pub supports_brightness: bool,
    /// Whether a light supports color temperature.
    pub supports_color_temperature: bool,
    /// Whether a light supports RGB.
    pub supports_rgb: bool,
    /// Select options.
    pub options: Vec<String>,
    /// Number bounds and step as `[min, max, step]`.
    pub number_range: [f32; 3],
    /// Fan speed level count (`0` for no speed control).
    pub speed_count: i32,
}

impl MockEntitySpec {
    fn blank() -> Self {
        Self {
            kind: MockEntityKind::Switch,
            key: 0,
            object_id: String::new(),
            name: String::new(),
            device_class: None,
            unit: None,
            supports_brightness: false,
            supports_color_temperature: false,
            supports_rgb: false,
            options: Vec::new(),
            number_range: [0.0, 0.0, 0.0],
            speed_count: 0,
        }
    }

    fn named(kind: MockEntityKind, key: u32, object_id: &str, name: &str) -> Self {
        Self {
            kind,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            ..Self::blank()
        }
    }

    /// Builds a dimmable light with RGB channels and a color temperature.
    pub fn rgb_light(key: u32, object_id: &str, name: &str) -> Self {
        Self {
            supports_rgb: true,
            ..Self::light(key, object_id, name)
        }
    }

    /// Builds a fan with `speed_count` speed levels, oscillation and direction.
    pub fn fan(key: u32, object_id: &str, name: &str, speed_count: i32) -> Self {
        Self {
            speed_count,
            ..Self::named(MockEntityKind::Fan, key, object_id, name)
        }
    }

    /// Builds a lock.
    pub fn lock(key: u32, object_id: &str, name: &str) -> Self {
        Self::named(MockEntityKind::Lock, key, object_id, name)
    }

    /// Builds a positionable water valve.
    pub fn valve(key: u32, object_id: &str, name: &str) -> Self {
        Self {
            device_class: Some("water".to_string()),
            ..Self::named(MockEntityKind::Valve, key, object_id, name)
        }
    }

    /// Builds a number with `min`, `max` and `step`.
    pub fn number(key: u32, object_id: &str, name: &str, range: [f32; 3], unit: &str) -> Self {
        Self {
            number_range: range,
            unit: Some(unit.to_string()),
            ..Self::named(MockEntityKind::Number, key, object_id, name)
        }
    }

    /// Builds a select offering `options`.
    pub fn select(key: u32, object_id: &str, name: &str, options: &[&str]) -> Self {
        Self {
            options: options.iter().map(|option| option.to_string()).collect(),
            ..Self::named(MockEntityKind::Select, key, object_id, name)
        }
    }

    /// Builds a text sensor.
    pub fn text_sensor(key: u32, object_id: &str, name: &str) -> Self {
        Self::named(MockEntityKind::TextSensor, key, object_id, name)
    }

    /// Builds a siren.
    pub fn siren(key: u32, object_id: &str, name: &str) -> Self {
        Self::named(MockEntityKind::Siren, key, object_id, name)
    }

    fn base(&self) -> EntityBase {
        EntityBase {
            key: self.key,
            object_id: self.object_id.clone(),
            name: self.name.clone(),
        }
    }

    /// Builds a dimmable, color-temperature-capable light.
    pub fn light(key: u32, object_id: &str, name: &str) -> Self {
        Self {
            kind: MockEntityKind::Light,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            device_class: None,
            unit: None,
            supports_brightness: true,
            supports_color_temperature: true,
            ..Self::blank()
        }
    }

    /// Builds a switch.
    pub fn switch(key: u32, object_id: &str, name: &str) -> Self {
        Self {
            kind: MockEntityKind::Switch,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            device_class: None,
            unit: None,
            supports_brightness: false,
            supports_color_temperature: false,
            ..Self::blank()
        }
    }

    /// Builds a numeric sensor.
    pub fn sensor(key: u32, object_id: &str, name: &str, unit: &str, device_class: &str) -> Self {
        Self {
            kind: MockEntityKind::Sensor,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            device_class: Some(device_class.to_string()),
            unit: Some(unit.to_string()),
            supports_brightness: false,
            supports_color_temperature: false,
            ..Self::blank()
        }
    }

    /// Builds a binary sensor.
    pub fn binary_sensor(key: u32, object_id: &str, name: &str, device_class: &str) -> Self {
        Self {
            kind: MockEntityKind::BinarySensor,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            device_class: Some(device_class.to_string()),
            unit: None,
            supports_brightness: false,
            supports_color_temperature: false,
            ..Self::blank()
        }
    }

    /// Builds a climate entity.
    pub fn climate(key: u32, object_id: &str, name: &str) -> Self {
        Self {
            kind: MockEntityKind::Climate,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            device_class: None,
            unit: Some("°C".to_string()),
            supports_brightness: false,
            supports_color_temperature: false,
            ..Self::blank()
        }
    }

    /// Builds a positionable cover.
    pub fn cover(key: u32, object_id: &str, name: &str, device_class: &str) -> Self {
        Self {
            kind: MockEntityKind::Cover,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            device_class: Some(device_class.to_string()),
            unit: None,
            supports_brightness: false,
            supports_color_temperature: false,
            ..Self::blank()
        }
    }

    /// Builds a button.
    pub fn button(key: u32, object_id: &str, name: &str) -> Self {
        Self {
            kind: MockEntityKind::Button,
            key,
            object_id: object_id.to_string(),
            name: name.to_string(),
            device_class: None,
            unit: None,
            supports_brightness: false,
            supports_color_temperature: false,
            ..Self::blank()
        }
    }
}

/// A command frame observed by the mock node, decoded for assertions.
#[derive(Debug, Clone, PartialEq)]
pub enum RecordedCommand {
    /// `SwitchCommandRequest`.
    Switch(SwitchCommand),
    /// `LightCommandRequest`.
    Light(LightCommand),
    /// `CoverCommandRequest`.
    Cover(CoverCommand),
    /// `ClimateCommandRequest`.
    Climate(ClimateCommand),
    /// `ButtonCommandRequest`.
    Button(ButtonCommand),
    /// `FanCommandRequest`.
    Fan(FanCommand),
    /// `LockCommandRequest`.
    Lock(LockCommand),
    /// `ValveCommandRequest`.
    Valve(ValveCommand),
    /// `NumberCommandRequest`.
    Number(NumberCommand),
    /// `SelectCommandRequest`.
    Select(SelectCommand),
    /// `SirenCommandRequest`.
    Siren(SirenCommand),
}

/// A pause point inside the mock's entity discovery, used to test what the
/// Adapter does while a node is still mid-discovery.
///
/// The node sends every advertised entity, signals [`Self::wait_until_stalled`],
/// and then blocks until [`Self::release`] is called before sending
/// `ListEntitiesDoneResponse`.
#[derive(Debug, Default)]
pub struct MockDiscoveryGate {
    stalled: AtomicBool,
    stall_notify: Notify,
    released: AtomicBool,
    release_notify: Notify,
}

impl MockDiscoveryGate {
    /// Creates an unreleased gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Waits until the node has sent its entities and is blocked before the
    /// discovery-done frame.
    pub async fn wait_until_stalled(&self) {
        while !self.stalled.load(Ordering::SeqCst) {
            let notified = self.stall_notify.notified();
            if self.stalled.load(Ordering::SeqCst) {
                break;
            }
            notified.await;
        }
    }

    /// Lets discovery finish.
    pub fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release_notify.notify_waiters();
    }

    async fn stall(&self) {
        self.stalled.store(true, Ordering::SeqCst);
        self.stall_notify.notify_waiters();
        while !self.released.load(Ordering::SeqCst) {
            let notified = self.release_notify.notified();
            if self.released.load(Ordering::SeqCst) {
                break;
            }
            notified.await;
        }
    }
}

/// Mock node configuration.
#[derive(Debug, Clone)]
pub struct MockNodeConfig {
    /// Node hostname reported in `HelloResponse.name` and `DeviceInfoResponse.name`.
    pub node_name: String,
    /// Friendly name reported in `DeviceInfoResponse`.
    pub friendly_name: String,
    /// Firmware version string.
    pub esphome_version: String,
    /// Board model string.
    pub model: String,
    /// API protocol major version reported in `HelloResponse`.
    pub api_version_major: u32,
    /// API protocol minor version reported in `HelloResponse`.
    pub api_version_minor: u32,
    /// When `false`, the node behaves like ESPHome 2026.1+ and ignores
    /// `ConnectRequest` (it never sends `ConnectResponse`).
    pub legacy_connect: bool,
    /// Optional Noise pre-shared key; `None` speaks plaintext.
    pub psk: Option<NoisePsk>,
    /// Entities advertised in response to `ListEntitiesRequest`.
    pub entities: Vec<MockEntitySpec>,
    /// Whether the node pushes a confirming state after each command.
    pub auto_ack_commands: bool,
    /// Whether the node refuses switch and light commands: it answers each with a state push
    /// that is the opposite of what was asked, the way a device with an interlock or a
    /// restore rule does. A refused lock command answers `JAMMED`.
    pub refuse_commands: bool,
    /// Optional pause point between the entity list and `ListEntitiesDoneResponse`.
    pub discovery_gate: Option<Arc<MockDiscoveryGate>>,
}

impl MockNodeConfig {
    /// Creates a plaintext mock node with no entities.
    pub fn new(node_name: impl Into<String>) -> Self {
        Self {
            node_name: node_name.into(),
            friendly_name: "Mock ESPHome Node".to_string(),
            esphome_version: "2026.11.0-mock".to_string(),
            model: "mock-esp32".to_string(),
            api_version_major: 1,
            api_version_minor: 10,
            legacy_connect: true,
            psk: None,
            entities: Vec::new(),
            auto_ack_commands: true,
            refuse_commands: false,
            discovery_gate: None,
        }
    }

    /// Enables the Noise transport with `psk`.
    pub fn with_noise_psk(mut self, psk: NoisePsk) -> Self {
        self.psk = Some(psk);
        self
    }

    /// Adds one entity.
    pub fn with_entity(mut self, entity: MockEntitySpec) -> Self {
        self.entities.push(entity);
        self
    }

    /// Enables or disables automatic confirming state pushes after commands.
    pub fn with_auto_ack_commands(mut self, auto_ack: bool) -> Self {
        self.auto_ack_commands = auto_ack;
        self
    }

    /// Makes the node refuse switch and light commands; see
    /// [`MockNodeConfig::refuse_commands`].
    pub fn with_refused_commands(mut self, refuse: bool) -> Self {
        self.refuse_commands = refuse;
        self
    }

    /// Overrides the API version reported in `HelloResponse`.
    pub fn with_api_version(mut self, major: u32, minor: u32) -> Self {
        self.api_version_major = major;
        self.api_version_minor = minor;
        self
    }

    /// Simulates an ESPHome 2026.1+ node that does not answer `ConnectRequest`.
    pub fn with_legacy_connect(mut self, legacy_connect: bool) -> Self {
        self.legacy_connect = legacy_connect;
        self
    }

    /// Pauses discovery before `ListEntitiesDoneResponse` until the gate releases.
    pub fn with_discovery_gate(mut self, gate: Arc<MockDiscoveryGate>) -> Self {
        self.discovery_gate = Some(gate);
        self
    }
}

type PushFrame = (u32, Vec<u8>);
type PushSender = mpsc::UnboundedSender<PushFrame>;

#[derive(Default)]
struct MockState {
    commands: Mutex<Vec<RecordedCommand>>,
    frames: Mutex<HashMap<u32, usize>>,
    push_tx: Mutex<Option<PushSender>>,
    drop_tx: Mutex<Option<oneshot::Sender<()>>>,
    connections: AtomicUsize,
    subscribes: AtomicUsize,
    hellos: AtomicUsize,
    connects: AtomicUsize,
    connected: AtomicBool,
}

/// Handle to a running mock ESPHome node.
#[derive(Clone)]
pub struct MockEsphomeNode {
    state: Arc<MockState>,
    cfg: Arc<MockNodeConfig>,
}

impl MockEsphomeNode {
    /// Starts serving connections from `server_rx` with `cfg`.
    pub fn start(server_rx: mpsc::UnboundedReceiver<DuplexStream>, cfg: MockNodeConfig) -> Self {
        let state = Arc::new(MockState::default());
        let cfg = Arc::new(cfg);

        let task_state = Arc::clone(&state);
        let task_cfg = Arc::clone(&cfg);
        tokio::spawn(async move {
            let mut server_rx = server_rx;
            while let Some(stream) = server_rx.recv().await {
                let state = Arc::clone(&task_state);
                let cfg = Arc::clone(&task_cfg);
                tokio::spawn(async move {
                    run_connection(stream, cfg, state).await;
                });
            }
        });

        Self { state, cfg }
    }

    /// Returns the node configuration.
    pub fn config(&self) -> &MockNodeConfig {
        &self.cfg
    }

    /// Returns every command the node has received since it started.
    pub fn commands(&self) -> Vec<RecordedCommand> {
        self.state.commands.lock().clone()
    }

    /// Returns the number of commands received.
    pub fn command_count(&self) -> usize {
        self.state.commands.lock().len()
    }

    /// Returns the number of accepted transport connections.
    pub fn connection_count(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// Returns the number of `SubscribeStatesRequest` frames received.
    pub fn subscribe_count(&self) -> usize {
        self.state.subscribes.load(Ordering::SeqCst)
    }

    /// Returns the number of `HelloRequest` frames received.
    pub fn hello_count(&self) -> usize {
        self.state.hellos.load(Ordering::SeqCst)
    }

    /// Returns the number of `ConnectRequest` frames received.
    pub fn connect_request_count(&self) -> usize {
        self.state.connects.load(Ordering::SeqCst)
    }

    /// Returns how many frames of `msg_type` the node has received, including
    /// frame types it does not act on. This is what proves a timed-out command
    /// never reached the wire.
    pub fn frame_count(&self, msg_type: u32) -> usize {
        self.state
            .frames
            .lock()
            .get(&msg_type)
            .copied()
            .unwrap_or(0)
    }

    /// Returns `true` while a client is connected.
    pub fn is_connected(&self) -> bool {
        self.state.connected.load(Ordering::SeqCst)
    }

    /// Waits until at least `count` connections have been accepted.
    pub async fn wait_for_connections(&self, count: usize, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if self.connection_count() >= count {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.connection_count() >= count
    }

    /// Sends one raw frame to the connected client, returning `false` when disconnected.
    pub fn push_frame(&self, msg_type: u32, payload: Vec<u8>) -> bool {
        let sender = self.state.push_tx.lock().clone();
        match sender {
            Some(sender) => sender.send((msg_type, payload)).is_ok(),
            None => false,
        }
    }

    /// Pushes a `SensorStateResponse`.
    pub fn push_sensor(&self, key: u32, value: f32) -> bool {
        let update = SensorStateUpdate {
            key,
            state: value,
            missing_state: false,
        };
        self.push_frame(msg::SENSOR_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `BinarySensorStateResponse`.
    pub fn push_binary_sensor(&self, key: u32, active: bool) -> bool {
        let update = BinarySensorStateUpdate {
            key,
            state: active,
            missing_state: false,
        };
        self.push_frame(msg::BINARY_SENSOR_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `SwitchStateResponse`.
    pub fn push_switch(&self, key: u32, on: bool) -> bool {
        let update = SwitchStateUpdate {
            key,
            state: on,
            missing_state: false,
        };
        self.push_frame(msg::SWITCH_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `LightStateResponse`.
    pub fn push_light(&self, key: u32, on: bool, brightness: f32, mireds: Option<f32>) -> bool {
        let update = LightStateUpdate {
            key,
            state: on,
            brightness,
            color_temperature: mireds.unwrap_or(0.0),
            color_mode: if mireds.is_some() {
                proto::color_mode::COLOR_TEMPERATURE
            } else {
                proto::color_mode::BRIGHTNESS
            },
            missing_state: false,
            ..LightStateUpdate::default()
        };
        self.push_frame(msg::LIGHT_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `CoverStateResponse`.
    pub fn push_cover(&self, key: u32, position: f32, operation: u32) -> bool {
        let update = CoverStateUpdate {
            key,
            legacy_state: Some(if position >= 0.5 {
                proto::legacy_cover_state::OPEN
            } else {
                proto::legacy_cover_state::CLOSED
            }),
            position: Some(position),
            tilt: None,
            current_operation: Some(operation),
        };
        self.push_frame(msg::COVER_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `ClimateStateResponse`.
    pub fn push_climate(&self, key: u32, mode: u32, current: f32, target: f32) -> bool {
        let update = ClimateStateUpdate {
            key,
            mode: Some(mode),
            current_temperature: Some(current),
            target_temperature: Some(target),
            action: Some(proto::climate_action::IDLE),
            missing_state: false,
        };
        self.push_frame(msg::CLIMATE_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `LightStateResponse` in RGB mode.
    pub fn push_rgb_light(&self, key: u32, on: bool, brightness: f32, rgb: [f32; 3]) -> bool {
        let update = LightStateUpdate {
            key,
            state: on,
            brightness,
            color_mode: proto::color_mode::RGB,
            color_brightness: 1.0,
            red: rgb[0],
            green: rgb[1],
            blue: rgb[2],
            // ESPHome keeps reporting the last color temperature while in RGB mode.
            color_temperature: 300.0,
            missing_state: false,
        };
        self.push_frame(msg::LIGHT_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `FanStateResponse`.
    pub fn push_fan(&self, update: FanStateUpdate) -> bool {
        self.push_frame(msg::FAN_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `LockStateResponse`.
    pub fn push_lock(&self, key: u32, state: u32) -> bool {
        self.push_frame(
            msg::LOCK_STATE_RESPONSE,
            LockStateUpdate { key, state }.encode(),
        )
    }

    /// Pushes a `ValveStateResponse`.
    pub fn push_valve(&self, key: u32, position: f32, operation: u32) -> bool {
        let update = ValveStateUpdate {
            key,
            position,
            current_operation: operation,
        };
        self.push_frame(msg::VALVE_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `NumberStateResponse`.
    pub fn push_number(&self, key: u32, value: f32) -> bool {
        let update = NumberStateUpdate {
            key,
            state: value,
            missing_state: false,
        };
        self.push_frame(msg::NUMBER_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `SelectStateResponse`.
    pub fn push_select(&self, key: u32, option: &str) -> bool {
        let update = SelectStateUpdate {
            key,
            state: option.to_string(),
            missing_state: false,
        };
        self.push_frame(msg::SELECT_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `TextSensorStateResponse`.
    pub fn push_text_sensor(&self, key: u32, text: &str) -> bool {
        let update = TextSensorStateUpdate {
            key,
            state: text.to_string(),
            missing_state: false,
        };
        self.push_frame(msg::TEXT_SENSOR_STATE_RESPONSE, update.encode())
    }

    /// Pushes a `SirenStateResponse`.
    pub fn push_siren(&self, key: u32, on: bool) -> bool {
        self.push_frame(
            msg::SIREN_STATE_RESPONSE,
            SirenStateUpdate { key, state: on }.encode(),
        )
    }

    /// Drops the active connection, forcing the Adapter to reconnect and resync.
    pub fn drop_connection(&self) {
        let sender = self.state.drop_tx.lock().take();
        if let Some(sender) = sender {
            let _ = sender.send(());
        }
    }
}

async fn open_transport(
    stream: DuplexStream,
    cfg: &MockNodeConfig,
) -> Option<Box<dyn FrameTransport>> {
    match &cfg.psk {
        Some(psk) => match NoiseTransport::accept(stream, psk, &cfg.node_name).await {
            Ok(transport) => Some(Box::new(transport)),
            Err(err) => {
                tracing::debug!(error = %err, "mock noise handshake rejected");
                None
            }
        },
        None => Some(Box::new(PlaintextTransport::new(stream))),
    }
}

async fn run_connection(stream: DuplexStream, cfg: Arc<MockNodeConfig>, state: Arc<MockState>) {
    let Some(mut transport) = open_transport(stream, &cfg).await else {
        return;
    };

    state.connections.fetch_add(1, Ordering::SeqCst);
    state.connected.store(true, Ordering::SeqCst);

    let (push_tx, mut push_rx) = mpsc::unbounded_channel::<PushFrame>();
    let (drop_tx, mut drop_rx) = oneshot::channel::<()>();
    *state.push_tx.lock() = Some(push_tx);
    *state.drop_tx.lock() = Some(drop_tx);

    let mut subscribed = false;

    loop {
        tokio::select! {
            _ = &mut drop_rx => {
                break;
            }
            pushed = push_rx.recv(), if subscribed => {
                let Some((msg_type, payload)) = pushed else {
                    break;
                };
                if transport.send_frame(msg_type, &payload).await.is_err() {
                    break;
                }
            }
            frame = transport.recv_frame() => {
                match frame {
                    Ok(Some((msg_type, payload))) => {
                        *state.frames.lock().entry(msg_type).or_insert(0) += 1;
                        if !handle_frame(&mut transport, &cfg, &state, msg_type, &payload, &mut subscribed).await {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    state.connected.store(false, Ordering::SeqCst);
    *state.push_tx.lock() = None;
    *state.drop_tx.lock() = None;
}

/// Returns `false` when the connection should close.
async fn handle_frame(
    transport: &mut Box<dyn FrameTransport>,
    cfg: &MockNodeConfig,
    state: &MockState,
    msg_type: u32,
    payload: &[u8],
    subscribed: &mut bool,
) -> bool {
    match msg_type {
        msg::HELLO_REQUEST => {
            state.hellos.fetch_add(1, Ordering::SeqCst);
            let response = proto::HelloResponse {
                api_version_major: cfg.api_version_major,
                api_version_minor: cfg.api_version_minor,
                server_info: cfg.esphome_version.clone(),
                name: cfg.node_name.clone(),
            };
            let mut body = Vec::new();
            proto::encode_uint32_field(1, response.api_version_major, &mut body);
            proto::encode_uint32_field(2, response.api_version_minor, &mut body);
            proto::encode_string_field(3, &response.server_info, &mut body);
            proto::encode_string_field(4, &response.name, &mut body);
            send(transport, msg::HELLO_RESPONSE, body).await
        }
        msg::CONNECT_REQUEST => {
            state.connects.fetch_add(1, Ordering::SeqCst);
            if cfg.legacy_connect {
                send(transport, msg::CONNECT_RESPONSE, Vec::new()).await
            } else {
                // ESPHome 2026.1+ removes this exchange entirely: the frame is
                // ignored and no `ConnectResponse` is ever sent.
                true
            }
        }
        msg::DEVICE_INFO_REQUEST => {
            let info = DeviceInfo {
                name: cfg.node_name.clone(),
                friendly_name: cfg.friendly_name.clone(),
                esphome_version: cfg.esphome_version.clone(),
                model: cfg.model.clone(),
                manufacturer: "Mock Devices".to_string(),
                suggested_area: "Lab".to_string(),
                uses_password: false,
                api_encryption_supported: cfg.psk.is_some(),
            };
            send(transport, msg::DEVICE_INFO_RESPONSE, info.encode()).await
        }
        msg::LIST_ENTITIES_REQUEST => {
            for entity in &cfg.entities {
                let (kind_msg, body) = encode_entity(entity);
                if !send(transport, kind_msg, body).await {
                    return false;
                }
            }
            if let Some(gate) = &cfg.discovery_gate {
                gate.stall().await;
            }
            send(transport, msg::LIST_ENTITIES_DONE_RESPONSE, Vec::new()).await
        }
        msg::SUBSCRIBE_STATES_REQUEST => {
            *subscribed = true;
            state.subscribes.fetch_add(1, Ordering::SeqCst);
            true
        }
        msg::PING_REQUEST => send(transport, msg::PING_RESPONSE, Vec::new()).await,
        msg::DISCONNECT_REQUEST => {
            let _ = send(transport, msg::DISCONNECT_RESPONSE, Vec::new()).await;
            false
        }
        msg::SWITCH_COMMAND_REQUEST => match SwitchCommand::decode(payload) {
            Ok(command) => {
                state.commands.lock().push(RecordedCommand::Switch(command));
                if cfg.auto_ack_commands {
                    let update = SwitchStateUpdate {
                        key: command.key,
                        state: command.state != cfg.refuse_commands,
                        missing_state: false,
                    };
                    let _ = transport
                        .send_frame(msg::SWITCH_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        msg::LIGHT_COMMAND_REQUEST => match LightCommand::decode(payload) {
            Ok(command) => {
                state.commands.lock().push(RecordedCommand::Light(command));
                if cfg.auto_ack_commands {
                    let on = command.state.unwrap_or(true) != cfg.refuse_commands;
                    let [red, green, blue] = command.rgb.unwrap_or([0.0; 3]);
                    let update = LightStateUpdate {
                        key: command.key,
                        state: on,
                        brightness: command.brightness.unwrap_or(if on { 1.0 } else { 0.0 }),
                        color_temperature: command.color_temperature_mireds.unwrap_or(0.0),
                        color_mode: if command.rgb.is_some() {
                            proto::color_mode::RGB
                        } else if command.color_temperature_mireds.is_some() {
                            proto::color_mode::COLOR_TEMPERATURE
                        } else {
                            proto::color_mode::BRIGHTNESS
                        },
                        color_brightness: if command.rgb.is_some() { 1.0 } else { 0.0 },
                        red,
                        green,
                        blue,
                        missing_state: false,
                    };
                    let _ = transport
                        .send_frame(msg::LIGHT_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        msg::COVER_COMMAND_REQUEST => match CoverCommand::decode(payload) {
            Ok(command) => {
                state.commands.lock().push(RecordedCommand::Cover(command));
                if cfg.auto_ack_commands {
                    let position = command.position.unwrap_or(0.0);
                    let update = CoverStateUpdate {
                        key: command.key,
                        legacy_state: Some(if position >= 0.5 {
                            proto::legacy_cover_state::OPEN
                        } else {
                            proto::legacy_cover_state::CLOSED
                        }),
                        position: Some(position),
                        tilt: command.tilt,
                        current_operation: Some(proto::cover_operation::IDLE),
                    };
                    let _ = transport
                        .send_frame(msg::COVER_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        msg::CLIMATE_COMMAND_REQUEST => match ClimateCommand::decode(payload) {
            Ok(command) => {
                state
                    .commands
                    .lock()
                    .push(RecordedCommand::Climate(command));
                if cfg.auto_ack_commands {
                    let update = ClimateStateUpdate {
                        key: command.key,
                        mode: command.mode,
                        current_temperature: Some(20.0),
                        target_temperature: command.target_temperature,
                        action: Some(proto::climate_action::IDLE),
                        missing_state: false,
                    };
                    let _ = transport
                        .send_frame(msg::CLIMATE_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        msg::BUTTON_COMMAND_REQUEST => match ButtonCommand::decode(payload) {
            Ok(command) => {
                state.commands.lock().push(RecordedCommand::Button(command));
                true
            }
            Err(_) => false,
        },
        msg::FAN_COMMAND_REQUEST => match FanCommand::decode(payload) {
            Ok(command) => {
                state.commands.lock().push(RecordedCommand::Fan(command));
                if cfg.auto_ack_commands {
                    let update = FanStateUpdate {
                        key: command.key,
                        state: command.state.unwrap_or(true) != cfg.refuse_commands,
                        oscillating: command.oscillating.unwrap_or(false),
                        direction: command.direction.unwrap_or(proto::fan_direction::FORWARD),
                        speed_level: command.speed_level.unwrap_or(1),
                    };
                    let _ = transport
                        .send_frame(msg::FAN_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        msg::LOCK_COMMAND_REQUEST => match LockCommand::decode(payload) {
            Ok(command) => {
                let key = command.key;
                let locking = command.command == proto::lock_command::LOCK;
                state.commands.lock().push(RecordedCommand::Lock(command));
                if cfg.auto_ack_commands {
                    // A real lock reports that it is moving before it reports where it ended.
                    let (moving, settled) = if locking {
                        (proto::lock_state::LOCKING, proto::lock_state::LOCKED)
                    } else {
                        (proto::lock_state::UNLOCKING, proto::lock_state::UNLOCKED)
                    };
                    let settled = if cfg.refuse_commands {
                        proto::lock_state::JAMMED
                    } else {
                        settled
                    };
                    for lock_state in [moving, settled] {
                        let update = LockStateUpdate {
                            key,
                            state: lock_state,
                        };
                        if transport
                            .send_frame(msg::LOCK_STATE_RESPONSE, &update.encode())
                            .await
                            .is_err()
                        {
                            return false;
                        }
                    }
                }
                true
            }
            Err(_) => false,
        },
        msg::VALVE_COMMAND_REQUEST => match ValveCommand::decode(payload) {
            Ok(command) => {
                state.commands.lock().push(RecordedCommand::Valve(command));
                if cfg.auto_ack_commands {
                    let frames = match command.position {
                        Some(target) => {
                            let operation = if target > 0.0 {
                                proto::valve_operation::OPENING
                            } else {
                                proto::valve_operation::CLOSING
                            };
                            vec![(0.5, operation), (target, proto::valve_operation::IDLE)]
                        }
                        None => vec![(0.5, proto::valve_operation::IDLE)],
                    };
                    for (position, operation) in frames {
                        let update = ValveStateUpdate {
                            key: command.key,
                            position,
                            current_operation: operation,
                        };
                        if transport
                            .send_frame(msg::VALVE_STATE_RESPONSE, &update.encode())
                            .await
                            .is_err()
                        {
                            return false;
                        }
                    }
                }
                true
            }
            Err(_) => false,
        },
        msg::NUMBER_COMMAND_REQUEST => match NumberCommand::decode(payload) {
            Ok(command) => {
                state.commands.lock().push(RecordedCommand::Number(command));
                if cfg.auto_ack_commands {
                    let update = NumberStateUpdate {
                        key: command.key,
                        state: command.state,
                        missing_state: false,
                    };
                    let _ = transport
                        .send_frame(msg::NUMBER_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        msg::SELECT_COMMAND_REQUEST => match SelectCommand::decode(payload) {
            Ok(command) => {
                let update = SelectStateUpdate {
                    key: command.key,
                    state: command.state.clone(),
                    missing_state: false,
                };
                state.commands.lock().push(RecordedCommand::Select(command));
                if cfg.auto_ack_commands {
                    let _ = transport
                        .send_frame(msg::SELECT_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        msg::SIREN_COMMAND_REQUEST => match SirenCommand::decode(payload) {
            Ok(command) => {
                let update = SirenStateUpdate {
                    key: command.key,
                    state: command.state.unwrap_or(true) != cfg.refuse_commands,
                };
                state.commands.lock().push(RecordedCommand::Siren(command));
                if cfg.auto_ack_commands {
                    let _ = transport
                        .send_frame(msg::SIREN_STATE_RESPONSE, &update.encode())
                        .await;
                }
                true
            }
            Err(_) => false,
        },
        _ => true,
    }
}

async fn send(transport: &mut Box<dyn FrameTransport>, msg_type: u32, payload: Vec<u8>) -> bool {
    transport.send_frame(msg_type, &payload).await.is_ok()
}

fn encode_entity(entity: &MockEntitySpec) -> (u32, Vec<u8>) {
    match entity.kind {
        MockEntityKind::Light => {
            let info = LightInfo {
                base: entity.base(),
                supported_color_modes: if entity.supports_rgb {
                    vec![proto::color_mode::RGB, proto::color_mode::COLOR_TEMPERATURE]
                } else if entity.supports_color_temperature {
                    vec![
                        proto::color_mode::BRIGHTNESS,
                        proto::color_mode::COLOR_TEMPERATURE,
                    ]
                } else {
                    vec![proto::color_mode::BRIGHTNESS]
                },
                min_mireds: 153.0,
                max_mireds: 500.0,
                legacy_supports_brightness: entity.supports_brightness,
                legacy_supports_color_temperature: entity.supports_color_temperature,
                legacy_supports_rgb: false,
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_LIGHT_RESPONSE, info.encode())
        }
        MockEntityKind::Switch => {
            let info = SwitchInfo {
                base: entity.base(),
                assumed_state: false,
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_SWITCH_RESPONSE, info.encode())
        }
        MockEntityKind::Sensor => {
            let info = SensorInfo {
                base: entity.base(),
                unit_of_measurement: entity.unit.clone().unwrap_or_default(),
                accuracy_decimals: 1,
                device_class: entity.device_class.clone().unwrap_or_default(),
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_SENSOR_RESPONSE, info.encode())
        }
        MockEntityKind::BinarySensor => {
            let info = BinarySensorInfo {
                base: entity.base(),
                device_class: entity.device_class.clone().unwrap_or_default(),
                is_status_binary_sensor: false,
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_BINARY_SENSOR_RESPONSE, info.encode())
        }
        MockEntityKind::Climate => {
            let info = ClimateInfo {
                base: entity.base(),
                supported_modes: vec![
                    proto::climate_mode::OFF,
                    proto::climate_mode::HEAT,
                    proto::climate_mode::COOL,
                    proto::climate_mode::AUTO,
                ],
                supports_current_temperature: true,
                supports_action: true,
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_CLIMATE_RESPONSE, info.encode())
        }
        MockEntityKind::Cover => {
            let info = CoverInfo {
                base: entity.base(),
                assumed_state: false,
                supports_position: true,
                supports_tilt: false,
                device_class: entity.device_class.clone().unwrap_or_default(),
                supports_stop: true,
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_COVER_RESPONSE, info.encode())
        }
        MockEntityKind::Button => {
            let info = ButtonInfo {
                base: entity.base(),
                device_class: entity.device_class.clone().unwrap_or_default(),
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_BUTTON_RESPONSE, info.encode())
        }
        MockEntityKind::Fan => {
            let info = FanInfo {
                base: entity.base(),
                supports_oscillation: true,
                supports_speed: entity.speed_count > 0,
                supports_direction: true,
                supported_speed_count: entity.speed_count,
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_FAN_RESPONSE, info.encode())
        }
        MockEntityKind::Lock => {
            let info = LockInfo {
                base: entity.base(),
                ..LockInfo::default()
            };
            (msg::LIST_ENTITIES_LOCK_RESPONSE, info.encode())
        }
        MockEntityKind::Valve => {
            let info = ValveInfo {
                base: entity.base(),
                device_class: entity.device_class.clone().unwrap_or_default(),
                supports_position: true,
                supports_stop: true,
                ..ValveInfo::default()
            };
            (msg::LIST_ENTITIES_VALVE_RESPONSE, info.encode())
        }
        MockEntityKind::Number => {
            let [min_value, max_value, step] = entity.number_range;
            let info = NumberInfo {
                base: entity.base(),
                min_value,
                max_value,
                step,
                unit_of_measurement: entity.unit.clone().unwrap_or_default(),
                ..NumberInfo::default()
            };
            (msg::LIST_ENTITIES_NUMBER_RESPONSE, info.encode())
        }
        MockEntityKind::Select => {
            let info = SelectInfo {
                base: entity.base(),
                options: entity.options.clone(),
                disabled_by_default: false,
            };
            (msg::LIST_ENTITIES_SELECT_RESPONSE, info.encode())
        }
        MockEntityKind::TextSensor => {
            let info = TextSensorInfo {
                base: entity.base(),
                ..TextSensorInfo::default()
            };
            (msg::LIST_ENTITIES_TEXT_SENSOR_RESPONSE, info.encode())
        }
        MockEntityKind::Siren => {
            let info = SirenInfo {
                base: entity.base(),
                tones: vec!["alarm".to_string()],
                ..SirenInfo::default()
            };
            (msg::LIST_ENTITIES_SIREN_RESPONSE, info.encode())
        }
    }
}
