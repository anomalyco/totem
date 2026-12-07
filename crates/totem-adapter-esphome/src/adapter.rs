//! ESPHome Native API Adapter: handshake, discovery, state ingestion and actuation.
//!
//! Every connection performs the full session sequence:
//!
//! `HelloRequest` -> `HelloResponse` -> [`ConnectRequest` -> `ConnectResponse`] ->
//! `DeviceInfoRequest` -> `DeviceInfoResponse` -> `ListEntitiesRequest` ->
//! `ListEntities*Response` (until `ListEntitiesDoneResponse`) -> `SubscribeStatesRequest`.
//!
//! ESPHome 2026.1 (API 1.10) removed `ConnectRequest`/`ConnectResponse`; nodes at or
//! above that version skip the bracketed step and are expected to answer
//! `DeviceInfoRequest` directly. Older nodes still get the password-free connect
//! exchange and are rejected when they demand a legacy password.
//!
//! Each ESPHome protocol entity is mounted as a Totem Thing under the Adapter's owned prefix,
//! for example `/esphome/light/living-room-lamp`, `/esphome/sensor/attic-temperature`,
//! `/esphome/cover/garage-door`. Mounting is idempotent across reconnects and restarts.
//!
//! # Safety
//!
//! - `cover@1` is [`totem_adapter_sdk::totem_core::SafetyClass::Critical`]; cover Things
//!   accept **only** `cover@1` and never a Standard schema.
//! - `lock@1` and `valve@1` are Critical too: lock Things accept only `lock@1`, valve
//!   Things only `valve@1`, and a command to either is answered only with the device's own
//!   report. The requested state is never published on the device's behalf: when the node
//!   stays silent the request fails and nothing is published.
//! - All numeric inputs are checked with `is_finite()` and explicit range bounds; Kelvin
//!   conversion guards against division by zero.
//! - The legacy plaintext password handshake is not supported: a node that requires a
//!   password is reported as disconnected rather than having a secret written in clear.
//! - Command acknowledgement is correlated per request with a timeout, and the pending
//!   command channel is bounded.
//!
//! # The last word is the device's
//!
//! The session reader publishes what the node pushes, and request handlers answer commands, in
//! separate tasks. Both publish through one [`LastWord`] per adapter, so every publish about an
//! entity happens in one order. A handler never publishes what it asked for over what the node
//! said: after sending a switch, light or climate command it waits briefly for the node's own
//! state push and answers the request with it, failing the request when the node reports
//! something other than what was asked (it refused or clamped the command). Only when the node
//! says nothing in that window is the requested value published, and only if no newer command
//! went out and the node has not spoken since; a later push that contradicts it replaces it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use totem_adapter_sdk::last_word::{agrees, describe};
use totem_adapter_sdk::schemas as standard;
use totem_adapter_sdk::schemas::TypedSchema;
use totem_adapter_sdk::totem_core::SchemaName;
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, Answer, HandlerResponse, Heard, LastWord, RequestContext, SdkError,
    SdkResult, ThingHandle,
};

use crate::convert;
use crate::framing::{EsphomeConnector, FrameTransport};
use crate::proto::{
    self, msg, BinarySensorInfo, ButtonCommand, ButtonInfo, ClimateCommand, ClimateInfo,
    ClimateStateUpdate, ConnectRequest, ConnectResponse, CoverCommand, CoverInfo, CoverStateUpdate,
    DeviceInfo, FanCommand, FanInfo, FanStateUpdate, HelloRequest, HelloResponse, LightCommand,
    LightInfo, LightStateUpdate, LockCommand, LockInfo, LockStateUpdate, NumberCommand, NumberInfo,
    NumberStateUpdate, SelectCommand, SelectInfo, SelectStateUpdate, SensorInfo, SensorStateUpdate,
    SirenCommand, SirenInfo, SirenStateUpdate, SwitchCommand, SwitchInfo, SwitchStateUpdate,
    TextSensorInfo, TextSensorStateUpdate, ValveCommand, ValveInfo, ValveStateUpdate,
};
use crate::schemas::{
    self as esphome_schemas, sanitize_path_segment, BinarySensorReading, ButtonPress, ColorState,
    FanState, LockState, NodeInfo, NumberValue, SelectOption, SensorReading, TextSensorReading,
    ValveState,
};

/// ESPHome API protocol major version spoken by this Adapter.
pub const ESPHOME_API_MAJOR: u32 = 1;
/// ESPHome API protocol minor version spoken by this Adapter.
pub const ESPHOME_API_MINOR: u32 = 10;

/// Number of commands that may be queued while the live session is busy.
const COMMAND_CHANNEL_CAPACITY: usize = 64;

/// How long a handler waits for the node's own state push after a command before it publishes
/// the requested value instead.
const CONFIRM_WINDOW: Duration = Duration::from_secs(1);

/// Default ceiling on entities discovered/mounted from one ESPHome node.
pub const DEFAULT_MAX_ENTITIES: usize = 512;

/// Configuration for [`build_esphome_adapter`].
#[derive(Debug, Clone)]
pub struct EsphomeConfig {
    /// Adapter name used for the principal and manifest.
    pub adapter_name: String,
    /// Prefix that owns every mounted Thing path.
    pub owned_prefix: String,
    /// CIDRs allowed for `EgressRule::LocalOnly` sandbox egress.
    pub egress_cidrs: Vec<String>,
    /// Ceiling on entities a single node may advertise, and on the total number
    /// of Things this Adapter will ever mount. A node that exceeds it is
    /// disconnected instead of being allowed to exhaust process memory.
    pub max_entities: usize,
    /// Timeout for each handshake/discovery request.
    pub request_timeout: Duration,
    /// Timeout for the whole entity discovery pass.
    pub discovery_timeout: Duration,
    /// Idle interval after which a keepalive ping is sent.
    pub keepalive_interval: Duration,
    /// First reconnect backoff delay.
    pub initial_backoff: Duration,
    /// Reconnect backoff ceiling.
    pub max_backoff: Duration,
}

impl Default for EsphomeConfig {
    fn default() -> Self {
        Self {
            adapter_name: "esphome".to_string(),
            owned_prefix: "/esphome".to_string(),
            egress_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            max_entities: DEFAULT_MAX_ENTITIES,
            request_timeout: Duration::from_secs(5),
            discovery_timeout: Duration::from_secs(15),
            keepalive_interval: Duration::from_secs(30),
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(10),
        }
    }
}

impl EsphomeConfig {
    /// Overrides the adapter name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the owned path prefix.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Overrides the allowed egress CIDRs.
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the handshake/discovery request timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Overrides the whole-discovery timeout.
    pub fn with_discovery_timeout(mut self, timeout: Duration) -> Self {
        self.discovery_timeout = timeout;
        self
    }

    /// Overrides the entity/Thing ceiling (clamped to at least one entity).
    pub fn with_max_entities(mut self, max_entities: usize) -> Self {
        self.max_entities = max_entities.max(1);
        self
    }

    /// Overrides the keepalive interval.
    pub fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = interval;
        self
    }

    /// Overrides the reconnect backoff range.
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    /// Canonical Totem Path for one discovered entity.
    pub fn entity_path(&self, kind: &str, segment: &str) -> String {
        format!(
            "{}/{kind}/{segment}",
            self.owned_prefix.trim_end_matches('/')
        )
    }

    /// Canonical Totem Path of the retained node metadata Thing.
    pub fn node_path(&self) -> String {
        format!("{}/node", self.owned_prefix.trim_end_matches('/'))
    }
}

/// Entity kinds this Adapter understands.
///
/// `EntityKind` is part of the topology key: ESPHome keys are only guaranteed to
/// be unique per entity, so looking a state frame up by key alone would let a
/// switch and a cover that happen to share a number collide and emit Facts of
/// the wrong kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EntityKind {
    Light,
    Switch,
    Sensor,
    BinarySensor,
    Climate,
    Cover,
    Button,
    Fan,
    Lock,
    Valve,
    Number,
    Select,
    TextSensor,
    Siren,
}

impl EntityKind {
    fn directory(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Switch => "switch",
            Self::Sensor => "sensor",
            Self::BinarySensor => "binary_sensor",
            Self::Climate => "climate",
            Self::Cover => "cover",
            Self::Button => "button",
            Self::Fan => "fan",
            Self::Lock => "lock",
            Self::Valve => "valve",
            Self::Number => "number",
            Self::Select => "select",
            Self::TextSensor => "text_sensor",
            Self::Siren => "siren",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Switch => "switch",
            Self::Sensor => "sensor",
            Self::BinarySensor => "binary sensor",
            Self::Climate => "climate",
            Self::Cover => "cover",
            Self::Button => "button",
            Self::Fan => "fan",
            Self::Lock => "lock",
            Self::Valve => "valve",
            Self::Number => "number",
            Self::Select => "select",
            Self::TextSensor => "text sensor",
            Self::Siren => "siren",
        }
    }
}

/// What discovery learned about an entity beyond its kind, needed to validate requests and
/// shape state.
#[derive(Debug, Clone, Default)]
enum EntityMeta {
    #[default]
    Plain,
    Light {
        supports_rgb: bool,
        min_mireds: f32,
        max_mireds: f32,
    },
    Fan {
        supports_speed: bool,
        speed_count: i32,
        supports_oscillation: bool,
        supports_direction: bool,
    },
    Lock {
        requires_code: bool,
    },
    Valve {
        supports_position: bool,
        supports_stop: bool,
    },
    Number {
        min: f32,
        max: f32,
        step: f32,
    },
    Select {
        options: Arc<[String]>,
    },
}

impl EntityMeta {
    fn light_supports_rgb(&self) -> bool {
        matches!(
            self,
            Self::Light {
                supports_rgb: true,
                ..
            }
        )
    }
}

/// Topology key: an entity is identified by its kind *and* its numeric key.
type EntityId = (EntityKind, u32);

#[derive(Clone)]
struct MountedEntity {
    key: u32,
    kind: EntityKind,
    path: String,
    handle: ThingHandle,
    unit: Option<String>,
    device_class: Option<String>,
    meta: EntityMeta,
    /// The ordered path every publish about this entity goes through.
    words: Arc<LastWord>,
}

impl MountedEntity {
    /// Publishes what the node said, through the ordered path.
    fn say<T: TypedSchema>(&self, value: &T) {
        let Ok(payload) = serde_json::to_value(value) else {
            return;
        };
        let schema = T::schema_name();
        let ((), heard) = self
            .words
            .device_said(&self.path, schema.as_str(), &payload, || {
                let _ = self.handle.emit_typed(value);
            });
        if let Heard::Corrected { requested } = heard {
            tracing::warn!(
                path = %self.path,
                schema = %schema,
                requested = %requested,
                reported = %payload,
                "the node did not do what was asked; publishing what it reports"
            );
        }
    }
}

#[derive(Default)]
struct Topology {
    by_key: HashMap<EntityId, MountedEntity>,
    key_by_path: HashMap<String, EntityId>,
    /// Lifetime count of Things mounted by this Adapter, across reconnects.
    mounted_total: usize,
    /// The ordered path every publish about every entity goes through.
    words: Arc<LastWord>,
}

impl Topology {
    fn id_of(kind: EntityKind, key: u32) -> EntityId {
        (kind, key)
    }

    fn entity(&self, kind: EntityKind, key: u32) -> Option<MountedEntity> {
        self.by_key.get(&Self::id_of(kind, key)).cloned()
    }
}

struct OutboundCommand {
    msg_type: u32,
    payload: Vec<u8>,
    reply: oneshot::Sender<SdkResult<()>>,
    /// Wall-clock instant after which the command must never be written: a
    /// request that already timed out must not actuate a device later.
    deadline: tokio::time::Instant,
}

type CommandSender = mpsc::Sender<OutboundCommand>;

/// Builds the ESPHome Adapter over any [`EsphomeConnector`].
///
/// The connector owns network policy (TCP + `EgressPolicy`, or an in-memory duplex
/// pair). The Adapter itself only speaks framed ESPHome messages.
pub fn build_esphome_adapter<C>(config: EsphomeConfig, connector: C) -> SdkResult<Arc<AdapterApp>>
where
    C: EsphomeConnector + Clone,
{
    let prefix = config.owned_prefix.trim_end_matches('/').to_string();
    let topology = Arc::new(RwLock::new(Topology::default()));
    let command_slot: Arc<Mutex<Option<CommandSender>>> = Arc::new(Mutex::new(None));

    let light_glob = format!("{prefix}/light/*");
    let switch_glob = format!("{prefix}/switch/*");
    let cover_glob = format!("{prefix}/cover/*");
    let climate_glob = format!("{prefix}/climate/*");
    let button_glob = format!("{prefix}/button/*");
    let fan_glob = format!("{prefix}/fan/*");
    let lock_glob = format!("{prefix}/lock/*");
    let valve_glob = format!("{prefix}/valve/*");
    let number_glob = format!("{prefix}/number/*");
    let select_glob = format!("{prefix}/select/*");
    let siren_glob = format!("{prefix}/siren/*");

    let run_cfg = config.clone();
    let run_topology = Arc::clone(&topology);
    let run_slot = Arc::clone(&command_slot);

    let app = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_local_only(config.egress_cidrs.clone())
        .register_schemas(standard::common_schemas())
        .register_schemas(esphome_schemas::esphome_schemas())
        .register_schemas(esphome_schemas::shared_schemas())
        .emit_typed_schema::<TextSensorReading>()
        .bidirectional_typed_schema::<NumberValue>()
        .bidirectional_typed_schema::<SelectOption>()
        .bidirectional_typed_schema::<FanState>()
        .bidirectional_typed_schema::<LockState>()
        .bidirectional_typed_schema::<ValveState>()
        .bidirectional_typed_schema::<ColorState>()
        .emit_typed_schema::<SensorReading>()
        .emit_typed_schema::<BinarySensorReading>()
        .emit_typed_schema::<ButtonPress>()
        .emit_typed_schema::<NodeInfo>()
        .bidirectional_typed_schema::<standard::SwitchState>()
        .bidirectional_typed_schema::<standard::BrightnessState>()
        .bidirectional_typed_schema::<standard::ColorTempState>()
        .emit_typed_schema::<standard::TemperatureReading>()
        .emit_typed_schema::<standard::HumidityReading>()
        .emit_typed_schema::<standard::OccupancyState>()
        .bidirectional_typed_schema::<standard::CoverState>()
        .bidirectional_typed_schema::<standard::ThermostatState>()
        // Light Things accept switch@1, brightness@1 and color_temp@1.
        .on_request_typed::<standard::SwitchState, _, _>(&light_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Light)?;
                    let command = LightCommand {
                        key: entity.key,
                        state: Some(desired.on),
                        brightness: Some(if desired.on { 1.0 } else { 0.0 }),
                        color_temperature_mireds: None,
                        transition_length_ms: None,
                        ..LightCommand::default()
                    };
                    let switch_state = standard::SwitchState { on: desired.on };
                    let brightness = standard::BrightnessState {
                        level: if desired.on { 1.0 } else { 0.0 },
                    };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::LIGHT_COMMAND_REQUEST, command.encode(), timeout),
                        vec![expect(&switch_state)?, expect(&brightness)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&switch_state)
                }
            }
        })?
        .on_request_typed::<standard::BrightnessState, _, _>(&light_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let level = validate_unit_interval(desired.level, "brightness level")?;
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Light)?;
                    let on = level > 0.0;
                    let command = LightCommand {
                        key: entity.key,
                        state: Some(on),
                        brightness: Some(level as f32),
                        color_temperature_mireds: None,
                        transition_length_ms: None,
                        ..LightCommand::default()
                    };
                    let brightness = standard::BrightnessState { level };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::LIGHT_COMMAND_REQUEST, command.encode(), timeout),
                        vec![expect(&brightness)?, expect(&standard::SwitchState { on })?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&brightness)
                }
            }
        })?
        .on_request_typed::<standard::ColorTempState, _, _>(&light_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let (kelvin, mireds) = validate_color_temperature(&desired)?;
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Light)?;
                    let (kelvin, mireds) = clamp_to_light_range(&entity.meta, kelvin, mireds);
                    let command = LightCommand {
                        key: entity.key,
                        state: None,
                        brightness: None,
                        color_temperature_mireds: Some(mireds as f32),
                        transition_length_ms: None,
                        ..LightCommand::default()
                    };
                    let confirmed = standard::ColorTempState {
                        kelvin,
                        mireds: Some(mireds),
                    };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::LIGHT_COMMAND_REQUEST, command.encode(), timeout),
                        vec![expect(&confirmed)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Switch Things accept switch@1 only.
        .on_request_typed::<standard::SwitchState, _, _>(&switch_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity =
                        require_entity(&topology, req.path().as_str(), EntityKind::Switch)?;
                    let command = SwitchCommand {
                        key: entity.key,
                        state: desired.on,
                    };
                    let confirmed = standard::SwitchState { on: desired.on };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(
                            &slot,
                            msg::SWITCH_COMMAND_REQUEST,
                            command.encode(),
                            timeout,
                        ),
                        vec![expect(&confirmed)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Cover Things accept only `cover@1` (SafetyClass::Critical).
        .on_request_typed::<standard::CoverState, _, _>(&cover_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Cover)?;
                    if !req.schema().as_str().eq("cover@1") {
                        return Err(SdkError::handler(
                            "unsupported_schema",
                            "cover Things accept only cover@1",
                        ));
                    }
                    let command = build_cover_command(entity.key, &desired)?;
                    let encoded = command.encode();

                    let position = command.position.map(f64::from);
                    let confirmed = standard::CoverState {
                        position,
                        tilt: command.tilt.map(f64::from),
                        // Derived from the position we actually commanded, never
                        // from a requester-supplied claim about the device.
                        state: position.map(|value| cover_state_label(value).to_string()),
                        action: command.stop.then(|| "stop".to_string()),
                    };
                    // A cover moves for a while and reports its way there, so its first push
                    // is not an answer to the command.
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::COVER_COMMAND_REQUEST, encoded, timeout),
                        vec![expect(&confirmed)?],
                        Confirmation::UnlessDeviceSpoke,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Climate Things accept only `thermostat@1`.
        .on_request_typed::<standard::ThermostatState, _, _>(&climate_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity =
                        require_entity(&topology, req.path().as_str(), EntityKind::Climate)?;
                    let command = build_climate_command(entity.key, &desired)?;
                    let encoded = command.encode();

                    let confirmed = standard::ThermostatState {
                        mode: command
                            .mode
                            .map(proto::climate_mode::as_str)
                            .map(str::to_string),
                        target_celsius: command.target_temperature.map(f64::from),
                        // Never echo requester-supplied measurements back as if the
                        // device had reported them: only the validated setpoint and
                        // mode are acknowledged here. Any real reading arrives later
                        // as a device-originated Fact.
                        current_celsius: None,
                        hvac_action: None,
                    };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::CLIMATE_COMMAND_REQUEST, encoded, timeout),
                        vec![expect(&confirmed)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Button Things accept `button.press@1` press requests.
        .on_request_typed::<ButtonPress, _, _>(&button_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    if !desired.pressed {
                        return Err(SdkError::handler(
                            "invalid_button_request",
                            "button.press@1 requests must set pressed = true",
                        ));
                    }
                    let entity =
                        require_entity(&topology, req.path().as_str(), EntityKind::Button)?;
                    let command = ButtonCommand { key: entity.key };
                    let confirmed = ButtonPress { pressed: true };
                    // A button has no state for the node to push back.
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(
                            &slot,
                            msg::BUTTON_COMMAND_REQUEST,
                            command.encode(),
                            timeout,
                        ),
                        vec![expect(&confirmed)?],
                        Confirmation::UnlessDeviceSpoke,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Light Things with RGB channels accept color@1.
        .on_request_typed::<ColorState, _, _>(&light_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Light)?;
                    if !entity.meta.light_supports_rgb() {
                        return Err(SdkError::handler(
                            "unsupported_color",
                            "this light has no colour channels",
                        ));
                    }
                    let previous = entity
                        .words
                        .last_said(&entity.path, standard::color().as_str());
                    let (hue, saturation) = color_request(&desired, previous.as_ref())?;
                    let rgb = convert::hs_to_rgb(hue, saturation).ok_or_else(|| {
                        SdkError::handler("invalid_color", "colour could not be converted to RGB")
                    })?;
                    let wire = rgb.map(|channel| channel as f32);
                    let command = LightCommand {
                        key: entity.key,
                        rgb: Some(wire),
                        ..LightCommand::default()
                    };
                    let confirmed = color_state_from_rgb(wire.map(f64::from)).ok_or_else(|| {
                        SdkError::handler("invalid_color", "colour has no hue or saturation")
                    })?;
                    let wanted = ColorState {
                        hue: confirmed.hue,
                        saturation: confirmed.saturation,
                        ..ColorState::default()
                    };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::LIGHT_COMMAND_REQUEST, command.encode(), timeout),
                        vec![expect(&wanted)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Fan Things accept switch@1 and fan@1.
        .on_request_typed::<standard::SwitchState, _, _>(&fan_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Fan)?;
                    let command = FanCommand {
                        key: entity.key,
                        state: Some(desired.on),
                        ..FanCommand::default()
                    };
                    let confirmed = standard::SwitchState { on: desired.on };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::FAN_COMMAND_REQUEST, command.encode(), timeout),
                        vec![expect(&confirmed)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        .on_request_typed::<FanState, _, _>(&fan_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Fan)?;
                    let (command, confirmed) = build_fan_command(&entity, &desired)?;
                    let mut expected = vec![expect(&confirmed)?];
                    if let Some(on) = confirmed.on {
                        expected.push(expect(&standard::SwitchState { on })?);
                    }
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::FAN_COMMAND_REQUEST, command.encode(), timeout),
                        expected,
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Lock Things accept only `lock@1` (SafetyClass::Critical), answered by the device.
        .on_request_typed::<LockState, _, _>(&lock_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Lock)?;
                    if req.schema().as_str() != standard::lock().as_str() {
                        return Err(SdkError::handler(
                            "unsupported_schema",
                            "lock Things accept only lock@1",
                        ));
                    }
                    if matches!(
                        entity.meta,
                        EntityMeta::Lock {
                            requires_code: true
                        }
                    ) {
                        return Err(SdkError::handler(
                            "lock_requires_code",
                            "this lock needs a code for every command, which Totem does not send",
                        ));
                    }
                    let command = LockCommand {
                        key: entity.key,
                        command: if desired.locked {
                            proto::lock_command::LOCK
                        } else {
                            proto::lock_command::UNLOCK
                        },
                        code: None,
                    };
                    let target = if desired.locked {
                        proto::lock_state::as_str(proto::lock_state::LOCKED)
                    } else {
                        proto::lock_state::as_str(proto::lock_state::UNLOCKED)
                    };
                    let said = command_critical(
                        &entity,
                        Outbound::new(&slot, msg::LOCK_COMMAND_REQUEST, command.encode(), timeout),
                        standard::lock(),
                        |said| said.get("state").and_then(Value::as_str) == Some(target),
                        |said| {
                            said.get("state").and_then(Value::as_str)
                                == Some(proto::lock_state::as_str(proto::lock_state::JAMMED))
                        },
                    )
                    .await?;
                    Ok(HandlerResponse::with_schema(standard::lock(), said))
                }
            }
        })?
        // Valve Things accept only `valve@1` (SafetyClass::Critical), answered by the device.
        .on_request_typed::<ValveState, _, _>(&valve_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Valve)?;
                    if req.schema().as_str() != standard::valve().as_str() {
                        return Err(SdkError::handler(
                            "unsupported_schema",
                            "valve Things accept only valve@1",
                        ));
                    }
                    let command = build_valve_command(&entity, &desired)?;
                    let target = command.position.map(f64::from);
                    let said = command_critical(
                        &entity,
                        Outbound::new(&slot, msg::VALVE_COMMAND_REQUEST, command.encode(), timeout),
                        standard::valve(),
                        move |said| valve_settled(said, target),
                        |_| false,
                    )
                    .await?;
                    Ok(HandlerResponse::with_schema(standard::valve(), said))
                }
            }
        })?
        // Number Things accept `number@1`, clamped and snapped to the device's range.
        .on_request_typed::<NumberValue, _, _>(&number_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity =
                        require_entity(&topology, req.path().as_str(), EntityKind::Number)?;
                    let (min, max, step) = number_bounds(&entity.meta);
                    let value =
                        convert::snap_number(desired.value, min, max, step).ok_or_else(|| {
                            SdkError::handler("invalid_value", "number value must be finite")
                        })?;
                    let command = NumberCommand {
                        key: entity.key,
                        state: value as f32,
                    };
                    let confirmed = number_value(&entity, value);
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(
                            &slot,
                            msg::NUMBER_COMMAND_REQUEST,
                            command.encode(),
                            timeout,
                        ),
                        vec![expect(&confirmed)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Select Things accept `select@1` naming one of the advertised options.
        .on_request_typed::<SelectOption, _, _>(&select_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity =
                        require_entity(&topology, req.path().as_str(), EntityKind::Select)?;
                    let options = select_options(&entity.meta);
                    let option = convert::select_option(&options, &desired.option)
                        .ok_or_else(|| {
                            SdkError::handler(
                                "invalid_option",
                                format!(
                                    "'{}' is not one of this select's options",
                                    truncate_chars(&desired.option, 64)
                                ),
                            )
                        })?
                        .to_string();
                    let command = SelectCommand {
                        key: entity.key,
                        state: option.clone(),
                    };
                    let confirmed = SelectOption {
                        option,
                        options: options.to_vec(),
                    };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(
                            &slot,
                            msg::SELECT_COMMAND_REQUEST,
                            command.encode(),
                            timeout,
                        ),
                        vec![expect(&confirmed)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        // Siren Things accept switch@1.
        .on_request_typed::<standard::SwitchState, _, _>(&siren_glob, {
            let topology = Arc::clone(&topology);
            let slot = Arc::clone(&command_slot);
            let timeout = config.request_timeout;
            move |req, desired| {
                let topology = Arc::clone(&topology);
                let slot = Arc::clone(&slot);
                async move {
                    let entity = require_entity(&topology, req.path().as_str(), EntityKind::Siren)?;
                    let command = SirenCommand {
                        key: entity.key,
                        state: Some(desired.on),
                        ..SirenCommand::default()
                    };
                    let confirmed = standard::SwitchState { on: desired.on };
                    command_entity(
                        &req,
                        &entity,
                        Outbound::new(&slot, msg::SIREN_COMMAND_REQUEST, command.encode(), timeout),
                        vec![expect(&confirmed)?],
                        Confirmation::FromDevice,
                    )
                    .await?;
                    HandlerResponse::typed(&confirmed)
                }
            }
        })?
        .on_run(move |rt| {
            let connector = connector.clone();
            let topology = Arc::clone(&run_topology);
            let slot = Arc::clone(&run_slot);
            let cfg = run_cfg.clone();
            async move {
                let mut shutdown = rt.shutdown();
                let mut backoff = cfg.initial_backoff;

                loop {
                    if *shutdown.borrow() {
                        break;
                    }

                    match connector.connect().await {
                        Ok(mut transport) => {
                            rt.connected();
                            let (tx, rx) =
                                mpsc::channel::<OutboundCommand>(COMMAND_CHANNEL_CAPACITY);

                            match run_session(&mut transport, &rt, &topology, &cfg, &slot, tx, rx)
                                .await
                            {
                                Ok(()) => {
                                    tracing::debug!("ESPHome session ended cleanly");
                                    backoff = cfg.initial_backoff;
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "ESPHome session failed");
                                    rt.not_connected(&err);
                                }
                            }
                            // Belt and braces: a failed session must never leave a
                            // stale sender behind for the next connection attempt.
                            *slot.lock() = None;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "ESPHome connection attempt failed");
                            rt.not_connected(&err);
                        }
                    }

                    if *shutdown.borrow() {
                        break;
                    }

                    let delay = backoff;
                    backoff = (backoff * 2).min(cfg.max_backoff);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }

                *slot.lock() = None;
                Ok(())
            }
        })
        .build()?;

    Ok(Arc::new(app))
}

fn require_entity(
    topology: &RwLock<Topology>,
    path: &str,
    expected: EntityKind,
) -> SdkResult<MountedEntity> {
    let guard = topology.read();
    let id = *guard.key_by_path.get(path).ok_or_else(|| {
        SdkError::handler(
            "unknown_entity",
            format!("no ESPHome entity is mounted at '{path}'"),
        )
    })?;
    let entity = guard.by_key.get(&id).cloned().ok_or_else(|| {
        SdkError::handler(
            "unknown_entity",
            format!("ESPHome entity {} is no longer mounted", id.1),
        )
    })?;
    if entity.kind != expected {
        return Err(SdkError::handler(
            "wrong_entity_kind",
            format!(
                "'{path}' is a {} Thing, not a {} Thing",
                entity.kind.label(),
                expected.label()
            ),
        ));
    }
    Ok(entity)
}

fn validate_unit_interval(value: f64, field: &str) -> SdkResult<f64> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(SdkError::handler(
            "invalid_value",
            format!("{field} must be a finite number in 0.0..=1.0"),
        ));
    }
    Ok(value)
}

fn validate_color_temperature(desired: &standard::ColorTempState) -> SdkResult<(u32, u32)> {
    if !(1000..=20000).contains(&desired.kelvin) {
        return Err(SdkError::handler(
            "invalid_kelvin",
            "color temperature must be in 1000..=20000 Kelvin",
        ));
    }
    let mireds = match desired.mireds {
        Some(mireds) if (50..=1000).contains(&mireds) => mireds,
        Some(_) => {
            return Err(SdkError::handler(
                "invalid_mireds",
                "color temperature mireds must be in 50..=1000",
            ))
        }
        None => {
            let kelvin = f64::from(desired.kelvin);
            if !kelvin.is_finite() || kelvin <= 0.0 {
                return Err(SdkError::handler(
                    "invalid_kelvin",
                    "color temperature must be a positive finite Kelvin value",
                ));
            }
            (1_000_000.0 / kelvin).round().clamp(1.0, 1000.0) as u32
        }
    };
    Ok((desired.kelvin, mireds))
}

fn build_cover_command(key: u32, desired: &standard::CoverState) -> SdkResult<CoverCommand> {
    let mut position: Option<f32> = None;
    let mut tilt: Option<f32> = None;
    let mut stop = false;

    if let Some(value) = desired.position {
        position = Some(validate_unit_interval(value, "cover position")? as f32);
    }
    if let Some(value) = desired.tilt {
        tilt = Some(validate_unit_interval(value, "cover tilt")? as f32);
    }
    if let Some(action) = desired.action.as_deref() {
        match action.trim().to_ascii_lowercase().as_str() {
            "open" => position = Some(1.0),
            "close" => position = Some(0.0),
            "stop" => stop = true,
            "idle" | "unknown" => {}
            other => {
                return Err(SdkError::handler(
                    "unsupported_cover_action",
                    format!("unsupported cover action '{other}'"),
                ))
            }
        }
    }

    if position.is_none() && tilt.is_none() && !stop {
        match desired.state.as_deref() {
            Some("open") => position = Some(1.0),
            Some("closed") => position = Some(0.0),
            _ => {
                return Err(SdkError::handler(
                    "invalid_cover_request",
                    "cover@1 requires position, tilt, state or action",
                ))
            }
        }
    }

    Ok(CoverCommand {
        key,
        position,
        tilt,
        stop,
    })
}

fn build_climate_command(
    key: u32,
    desired: &standard::ThermostatState,
) -> SdkResult<ClimateCommand> {
    let mode = match desired.mode.as_deref() {
        Some(raw) => Some(proto::climate_mode::parse(raw).ok_or_else(|| {
            SdkError::handler(
                "invalid_climate_mode",
                format!("unsupported thermostat mode '{raw}'"),
            )
        })?),
        None => None,
    };

    let target = match desired.target_celsius {
        Some(value) => {
            if !value.is_finite() || !(-100.0..=200.0).contains(&value) {
                return Err(SdkError::handler(
                    "invalid_target_temperature",
                    "thermostat target must be a finite Celsius value in -100..=200",
                ));
            }
            Some(value as f32)
        }
        None => None,
    };

    if mode.is_none() && target.is_none() {
        return Err(SdkError::handler(
            "invalid_thermostat_request",
            "thermostat@1 requires mode and/or target_celsius",
        ));
    }

    Ok(ClimateCommand {
        key,
        mode,
        target_temperature: target,
    })
}

/// Clamps a requested colour temperature into the range the light advertised, reporting the
/// Kelvin value that matches the mireds actually sent.
fn clamp_to_light_range(meta: &EntityMeta, kelvin: u32, mireds: u32) -> (u32, u32) {
    let EntityMeta::Light {
        min_mireds,
        max_mireds,
        ..
    } = meta
    else {
        return (kelvin, mireds);
    };
    let clamped = convert::clamp_mireds(mireds, *min_mireds, *max_mireds);
    if clamped == mireds {
        return (kelvin, mireds);
    }
    let kelvin = convert::mireds_to_kelvin(f64::from(clamped)).unwrap_or(kelvin);
    (kelvin, clamped)
}

/// Resolves a `color@1` request to a hue and saturation. A request with all of `r`, `g` and
/// `b` uses them; otherwise a missing `hue` or `saturation` keeps the light's last reported
/// one (or red at full saturation when it never reported a colour).
fn color_request(desired: &ColorState, previous: Option<&Value>) -> SdkResult<(f64, f64)> {
    if let (Some(r), Some(g), Some(b)) = (desired.r, desired.g, desired.b) {
        if r > 255 || g > 255 || b > 255 {
            return Err(SdkError::handler(
                "invalid_color",
                "r, g and b must each be in 0..=255",
            ));
        }
        let rgb = [r, g, b].map(|channel| f64::from(channel) / 255.0);
        return convert::rgb_to_hs(rgb).ok_or_else(|| {
            SdkError::handler(
                "invalid_color",
                "an all-dark colour has no hue; turn the light off instead",
            )
        });
    }
    if desired.hue.is_none() && desired.saturation.is_none() {
        return Err(SdkError::handler(
            "invalid_color",
            "color@1 requires hue and/or saturation, or all of r, g and b",
        ));
    }
    let previous_field = |field: &str| previous.and_then(|said| said.get(field)?.as_f64());
    let hue = desired.hue.or_else(|| previous_field("hue")).unwrap_or(0.0);
    let saturation = desired
        .saturation
        .or_else(|| previous_field("saturation"))
        .unwrap_or(1.0);
    if !hue.is_finite() || !(0.0..=360.0).contains(&hue) {
        return Err(SdkError::handler(
            "invalid_color",
            "hue must be a finite number of degrees in 0.0..=360.0",
        ));
    }
    validate_unit_interval(saturation, "saturation")?;
    Ok((hue, saturation))
}

/// The `color@1` payload for normalized RGB channels: hue to a tenth of a degree, saturation
/// to a thousandth, and the bytes.
fn color_state_from_rgb(rgb: [f64; 3]) -> Option<ColorState> {
    let (hue, saturation) = convert::rgb_to_hs(rgb)?;
    let [r, g, b] = rgb.map(|channel| u32::from(convert::channel_to_byte(channel)));
    Some(ColorState {
        hue: Some(convert::round_to(hue, 1) % 360.0),
        saturation: Some(convert::round_to(saturation, 3)),
        r: Some(r),
        g: Some(g),
        b: Some(b),
    })
}

fn fan_capabilities(meta: &EntityMeta) -> (bool, i32, bool, bool) {
    match meta {
        EntityMeta::Fan {
            supports_speed,
            speed_count,
            supports_oscillation,
            supports_direction,
        } => (
            *supports_speed,
            *speed_count,
            *supports_oscillation,
            *supports_direction,
        ),
        _ => (false, 0, false, false),
    }
}

/// Builds the command for a `fan@1` request and the state it asks for.
fn build_fan_command(
    entity: &MountedEntity,
    desired: &FanState,
) -> SdkResult<(FanCommand, FanState)> {
    let (supports_speed, speed_count, supports_oscillation, supports_direction) =
        fan_capabilities(&entity.meta);
    let mut command = FanCommand {
        key: entity.key,
        ..FanCommand::default()
    };
    let mut confirmed = FanState::default();

    if let Some(speed) = desired.speed {
        if !speed.is_finite() || !(0.0..=100.0).contains(&speed) {
            return Err(SdkError::handler(
                "invalid_value",
                "fan speed must be a finite percentage in 0.0..=100.0",
            ));
        }
        if !supports_speed || speed_count <= 0 {
            return Err(SdkError::handler(
                "unsupported_fan_speed",
                "this fan has no speed levels",
            ));
        }
    }
    match (desired.on, desired.speed) {
        (Some(false), _) => {
            command.state = Some(false);
            confirmed.on = Some(false);
        }
        (_, Some(speed)) => {
            let level = convert::fan_percent_to_level(speed, speed_count).unwrap_or(0);
            if level == 0 {
                command.state = Some(false);
                confirmed.on = Some(false);
            } else {
                command.state = Some(true);
                command.speed_level = Some(level);
                confirmed.on = Some(true);
                confirmed.speed = convert::fan_level_to_percent(level, speed_count);
            }
        }
        (Some(true), None) => {
            command.state = Some(true);
            confirmed.on = Some(true);
        }
        (None, None) => {}
    }
    if let Some(oscillating) = desired.oscillating {
        if !supports_oscillation {
            return Err(SdkError::handler(
                "unsupported_fan_oscillation",
                "this fan cannot oscillate",
            ));
        }
        command.oscillating = Some(oscillating);
        confirmed.oscillating = Some(oscillating);
    }
    if let Some(direction) = desired.direction.as_deref() {
        if !supports_direction {
            return Err(SdkError::handler(
                "unsupported_fan_direction",
                "this fan cannot change direction",
            ));
        }
        let wire = proto::fan_direction::parse(direction).ok_or_else(|| {
            SdkError::handler(
                "invalid_fan_direction",
                "fan direction must be 'forward' or 'reverse'",
            )
        })?;
        command.direction = Some(wire);
        confirmed.direction = Some(proto::fan_direction::as_str(wire).to_string());
    }
    if command.state.is_none() && command.oscillating.is_none() && command.direction.is_none() {
        return Err(SdkError::handler(
            "invalid_fan_request",
            "fan@1 requires on, speed, oscillating or direction",
        ));
    }
    Ok((command, confirmed))
}

/// Builds the command for a `valve@1` request.
fn build_valve_command(entity: &MountedEntity, desired: &ValveState) -> SdkResult<ValveCommand> {
    let (supports_position, supports_stop) = match entity.meta {
        EntityMeta::Valve {
            supports_position,
            supports_stop,
        } => (supports_position, supports_stop),
        _ => (false, false),
    };
    let mut command = ValveCommand {
        key: entity.key,
        ..ValveCommand::default()
    };
    if let Some(action) = desired.action.as_deref() {
        match action.trim().to_ascii_lowercase().as_str() {
            "open" => command.position = Some(1.0),
            "close" => command.position = Some(0.0),
            "stop" => {
                if !supports_stop {
                    return Err(SdkError::handler(
                        "unsupported_valve_action",
                        "this valve cannot stop mid-travel",
                    ));
                }
                command.stop = true;
            }
            other => {
                return Err(SdkError::handler(
                    "unsupported_valve_action",
                    format!("unsupported valve action '{}'", truncate_chars(other, 32)),
                ))
            }
        }
    } else if let Some(position) = desired.position {
        let position = validate_unit_interval(position, "valve position")?;
        if !supports_position && position != 0.0 && position != 1.0 {
            return Err(SdkError::handler(
                "unsupported_valve_position",
                "this valve only opens fully or closes fully",
            ));
        }
        command.position = Some(position as f32);
    } else if let Some(open) = desired.active.or(desired.on) {
        command.position = Some(if open { 1.0 } else { 0.0 });
    } else {
        return Err(SdkError::handler(
            "invalid_valve_request",
            "valve@1 requires active, on, position or action",
        ));
    }
    Ok(command)
}

/// Whether the device's `valve@1` word shows it settled where it was asked: idle, and at the
/// target position when there was one (any idle position answers a stop).
fn valve_settled(said: &Value, target: Option<f64>) -> bool {
    let idle = matches!(
        said.get("state").and_then(Value::as_str),
        Some("open") | Some("closed")
    );
    let at_target = match target {
        Some(target) => said
            .get("position")
            .and_then(Value::as_f64)
            .is_some_and(|position| (position - target).abs() <= 0.01),
        None => true,
    };
    idle && at_target
}

fn number_bounds(meta: &EntityMeta) -> (f32, f32, f32) {
    match meta {
        EntityMeta::Number { min, max, step } => (*min, *max, *step),
        _ => (f32::NAN, f32::NAN, f32::NAN),
    }
}

/// The `number@1` payload for `value` with the entity's advertised range.
fn number_value(entity: &MountedEntity, value: f64) -> NumberValue {
    let (min, max, step) = number_bounds(&entity.meta);
    let finite = |bound: f32| {
        let bound = f64::from(bound);
        bound.is_finite().then(|| convert::round_to(bound, 6))
    };
    NumberValue {
        value,
        min: finite(min),
        max: finite(max),
        step: finite(step).filter(|step| *step > 0.0),
        unit: entity.unit.clone(),
        device_class: entity.device_class.clone(),
    }
}

fn select_options(meta: &EntityMeta) -> Arc<[String]> {
    match meta {
        EntityMeta::Select { options } => Arc::clone(options),
        _ => Arc::from(Vec::new()),
    }
}

/// One command frame to send, with where to send it and how long to wait.
struct Outbound<'a> {
    slot: &'a Mutex<Option<CommandSender>>,
    msg_type: u32,
    payload: Vec<u8>,
    timeout: Duration,
}

impl<'a> Outbound<'a> {
    fn new(
        slot: &'a Mutex<Option<CommandSender>>,
        msg_type: u32,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Self {
        Self {
            slot,
            msg_type,
            payload,
            timeout,
        }
    }
}

/// How a command's answer is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Confirmation {
    /// The node pushes its state right after the command: answer with that push, and fail the
    /// request when it is not what was asked.
    FromDevice,
    /// The node does not answer with its final state (a cover still moving, a button): publish
    /// what was asked unless the node spoke since the command went out.
    UnlessDeviceSpoke,
}

/// One state a command expects the node to report, primary first.
fn expect<T: TypedSchema>(value: &T) -> SdkResult<(SchemaName, Value)> {
    Ok((T::schema_name(), serde_json::to_value(value)?))
}

/// Sends one command to an entity and answers it with what the node did, publishing through the
/// entity's ordered path; see the module documentation.
async fn command_entity(
    req: &RequestContext,
    entity: &MountedEntity,
    outbound: Outbound<'_>,
    expected: Vec<(SchemaName, Value)>,
    confirmation: Confirmation,
) -> SdkResult<()> {
    let words = &entity.words;
    let path = entity.path.as_str();
    // Already in the asked-for state: the node pushes nothing for a command that changes
    // nothing, so there is no word to wait for.
    let unchanged = expected.iter().all(|(schema, wanted)| {
        words
            .last_said(path, schema.as_str())
            .is_some_and(|said| agrees(&said, wanted))
    });
    let command = words.command_started(path);
    dispatch_command(
        outbound.slot,
        outbound.msg_type,
        outbound.payload,
        outbound.timeout,
    )
    .await?;

    if confirmation == Confirmation::FromDevice && !unchanged {
        if let Some((schema, wanted)) = expected.first() {
            let window = CONFIRM_WINDOW.min(outbound.timeout);
            match words
                .device_word_after(path, schema.as_str(), command, window, |said| {
                    agrees(said, wanted)
                })
                .await
            {
                Answer::Said(said) if agrees(&said, wanted) => return Ok(()),
                Answer::Said(said) => {
                    return Err(SdkError::handler(
                        "device_refused",
                        format!(
                            "The device did not do that. It reports {}.",
                            describe(&said)
                        ),
                    ))
                }
                // A newer command to this entity went out and the node has answered it.
                Answer::Superseded => return Ok(()),
                Answer::Silent => {}
            }
        }
    }

    for (schema, value) in expected {
        let publish = || {
            let _ = req.emit_fact_caused_by(schema.clone(), value.clone());
        };
        match confirmation {
            Confirmation::FromDevice => {
                words.confirm_optimistic(path, schema.as_str(), command, &value, publish);
            }
            Confirmation::UnlessDeviceSpoke => {
                words.confirm(path, command, command, publish);
            }
        }
    }
    Ok(())
}

/// Sends one command to a Critical entity (a lock or a valve) and answers it only with the
/// device's own word.
///
/// Waits, up to the command timeout, for the node to report a state that `settled` accepts,
/// looking past transitional words (`locking`, `opening`). A word `refused` accepts
/// (`jammed`) ends the wait at once and fails the request. Nothing is ever published on the
/// device's behalf: when the node stays silent the request fails, and its own next report is
/// the next word anyone sees.
async fn command_critical(
    entity: &MountedEntity,
    outbound: Outbound<'_>,
    schema: SchemaName,
    settled: impl Fn(&Value) -> bool,
    refused: impl Fn(&Value) -> bool,
) -> SdkResult<Value> {
    let words = &entity.words;
    let path = entity.path.as_str();
    let already = words
        .last_said(path, schema.as_str())
        .filter(|said| settled(said));
    let command = words.command_started(path);
    let window = outbound.timeout;
    dispatch_command(
        outbound.slot,
        outbound.msg_type,
        outbound.payload,
        outbound.timeout,
    )
    .await?;
    // Already there: a node pushes nothing for a command that changes nothing.
    if let Some(said) = already {
        return Ok(said);
    }

    match words
        .device_word_after(path, schema.as_str(), command, window, |said| {
            settled(said) || refused(said)
        })
        .await
    {
        Answer::Said(said) if settled(&said) => Ok(said),
        Answer::Said(said) => Err(SdkError::handler(
            "device_refused",
            format!(
                "The device did not do that. It reports {}.",
                describe(&said)
            ),
        )),
        Answer::Superseded => Err(SdkError::handler(
            "superseded",
            "A newer command to this device went out before it answered this one.",
        )),
        Answer::Silent => Err(SdkError::handler(
            "device_unconfirmed",
            "The device did not confirm the change in time. Nothing was reported on its behalf.",
        )),
    }
}

async fn dispatch_command(
    slot: &Mutex<Option<CommandSender>>,
    msg_type: u32,
    payload: Vec<u8>,
    timeout: Duration,
) -> SdkResult<()> {
    let sender = slot
        .lock()
        .clone()
        .ok_or_else(|| SdkError::Disconnected("ESPHome session is not connected".to_string()))?;
    let (reply, wait) = oneshot::channel();
    let deadline = tokio::time::Instant::now() + timeout;

    // Enqueue and wait under ONE overall deadline: a queue that is slow must not
    // extend the caller's patience, and the same deadline travels with the
    // command so a frame that is dequeued late is dropped instead of being sent.
    let exchange = async {
        sender
            .send(OutboundCommand {
                msg_type,
                payload,
                reply,
                deadline,
            })
            .await
            .map_err(|_| {
                SdkError::Disconnected(
                    "ESPHome session closed before the command was sent".to_string(),
                )
            })?;
        wait.await.map_err(|_| {
            SdkError::Disconnected("ESPHome command acknowledgement channel closed".to_string())
        })?
    };

    match tokio::time::timeout(timeout, exchange).await {
        Ok(result) => result,
        Err(_) => Err(SdkError::Timeout(
            "ESPHome command acknowledgement timed out".to_string(),
        )),
    }
}

fn entity_schemas(
    kind: EntityKind,
    unit: Option<&str>,
    device_class: Option<&str>,
    meta: &EntityMeta,
) -> (
    Vec<totem_adapter_sdk::totem_core::SchemaName>,
    Vec<totem_adapter_sdk::totem_core::SchemaName>,
) {
    use totem_adapter_sdk::totem_core::SchemaName;
    let sensor_extra: Vec<SchemaName> = {
        let mut schemas = Vec::new();
        let unit = unit.unwrap_or("");
        let class = device_class.unwrap_or("");
        if unit == "°C" || unit == "°F" || class == "temperature" {
            schemas.push(standard::temperature());
        }
        if class == "humidity" || (unit == "%" && class.is_empty()) {
            schemas.push(standard::humidity());
        }
        schemas
    };

    match kind {
        EntityKind::Light => {
            let mut schemas = vec![
                standard::switch(),
                standard::brightness(),
                standard::color_temp(),
            ];
            if meta.light_supports_rgb() {
                schemas.push(standard::color());
            }
            (schemas.clone(), schemas)
        }
        EntityKind::Switch => (vec![standard::switch()], vec![standard::switch()]),
        EntityKind::Sensor => {
            let mut emitted = vec![esphome_schemas::sensor()];
            emitted.extend(sensor_extra);
            (emitted, Vec::new())
        }
        EntityKind::BinarySensor => {
            let mut emitted = vec![esphome_schemas::binary_sensor()];
            if is_occupancy_class(device_class) {
                emitted.push(standard::occupancy());
            }
            (emitted, Vec::new())
        }
        EntityKind::Climate => (vec![standard::thermostat()], vec![standard::thermostat()]),
        EntityKind::Cover => (vec![standard::cover()], vec![standard::cover()]),
        EntityKind::Button => (
            vec![esphome_schemas::button_press()],
            vec![esphome_schemas::button_press()],
        ),
        EntityKind::Fan => (
            vec![standard::switch(), standard::fan()],
            vec![standard::switch(), standard::fan()],
        ),
        // Critical: a lock or valve Thing accepts its own Critical schema and nothing else.
        EntityKind::Lock => (vec![standard::lock()], vec![standard::lock()]),
        EntityKind::Valve => (vec![standard::valve()], vec![standard::valve()]),
        EntityKind::Number => (
            vec![esphome_schemas::number()],
            vec![esphome_schemas::number()],
        ),
        EntityKind::Select => (
            vec![esphome_schemas::select()],
            vec![esphome_schemas::select()],
        ),
        EntityKind::TextSensor => (vec![esphome_schemas::text_sensor()], Vec::new()),
        EntityKind::Siren => (vec![standard::switch()], vec![standard::switch()]),
    }
}

fn is_occupancy_class(device_class: Option<&str>) -> bool {
    matches!(
        device_class.map(|value| value.trim().to_ascii_lowercase()),
        Some(ref class)
            if matches!(
                class.as_str(),
                "motion" | "occupancy" | "presence" | "moving"
            )
    )
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(truncate_chars(trimmed, 160))
    }
}

/// Truncates on a character boundary so multi-byte names are never split.
fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

struct DiscoveredEntity<'a> {
    key: u32,
    kind: EntityKind,
    object_id: &'a str,
    name: &'a str,
    unit: Option<String>,
    device_class: Option<String>,
    meta: EntityMeta,
}

impl<'a> DiscoveredEntity<'a> {
    fn new(kind: EntityKind, base: &'a proto::EntityBase) -> Self {
        Self {
            key: base.key,
            kind,
            object_id: &base.object_id,
            name: &base.name,
            unit: None,
            device_class: None,
            meta: EntityMeta::Plain,
        }
    }
}

fn mount_entity(
    rt: &AdapterRuntime,
    topology: &RwLock<Topology>,
    prefix: &str,
    max_things: usize,
    entity: DiscoveredEntity<'_>,
) -> SdkResult<()> {
    let DiscoveredEntity {
        key,
        kind,
        object_id,
        name,
        unit,
        device_class,
        meta,
    } = entity;

    let base = if object_id.trim().is_empty() {
        name
    } else {
        object_id
    };
    let mut segment = sanitize_path_segment(base);
    if segment == "unnamed" {
        segment = format!("{}-{key:08x}", kind.directory());
    }
    let id = Topology::id_of(kind, key);

    let mut path = format!("{prefix}/{}/{}", kind.directory(), segment);
    {
        let guard = topology.read();
        if let Some(existing) = guard.by_key.get(&id) {
            path = existing.path.clone();
        }
        if guard
            .key_by_path
            .get(&path)
            .is_some_and(|existing| *existing != id)
        {
            path = format!("{path}-{key:08x}");
        }
    }

    let (emitted, accepted) = entity_schemas(kind, unit.as_deref(), device_class.as_deref(), &meta);
    let handle = match rt.thing(&path) {
        Some(handle) => handle,
        None => {
            // Lifetime cap: even across reconnects a peer may not keep growing the
            // process's Thing set forever, so a rogue or malicious node cannot OOM
            // the Adapter by advertising an unbounded entity list.
            {
                let mut guard = topology.write();
                if guard.mounted_total >= max_things {
                    return Err(SdkError::Protocol(format!(
                        "ESPHome node exceeded the {max_things}-Thing mount cap"
                    )));
                }
                guard.mounted_total += 1;
            }
            rt.mount_thing(&path, emitted, accepted)?
        }
    };

    let mut guard = topology.write();
    let words = Arc::clone(&guard.words);
    guard.key_by_path.insert(path.clone(), id);
    guard.by_key.insert(
        id,
        MountedEntity {
            key,
            kind,
            path,
            handle,
            unit,
            device_class,
            meta,
            words,
        },
    );
    Ok(())
}

/// ESPHome API minor version that removed `ConnectRequest`/`ConnectResponse`
/// (ESPHome 2026.1.0). Nodes at or above it answer `HelloResponse` and then go
/// straight to `DeviceInfoRequest`.
const ESPHOME_API_MINOR_NO_CONNECT: u32 = 10;

/// Returns `true` when a node still expects the legacy connect exchange.
fn requires_connect_response(major: u32, minor: u32) -> bool {
    major < ESPHOME_API_MAJOR
        || (major == ESPHOME_API_MAJOR && minor < ESPHOME_API_MINOR_NO_CONNECT)
}

/// Writes one frame under a timeout so a peer that stops reading cannot wedge
/// the session on a half-open socket.
async fn send_frame_with_timeout(
    transport: &mut Box<dyn FrameTransport>,
    msg_type: u32,
    payload: &[u8],
    timeout: Duration,
) -> SdkResult<()> {
    tokio::time::timeout(timeout, transport.send_frame(msg_type, payload))
        .await
        .map_err(|_| SdkError::Timeout("ESPHome frame write timed out".to_string()))?
}

async fn request_reply(
    transport: &mut Box<dyn FrameTransport>,
    request_type: u32,
    request_payload: Vec<u8>,
    expected: &[u32],
    timeout: Duration,
) -> SdkResult<Vec<u8>> {
    send_frame_with_timeout(transport, request_type, &request_payload, timeout).await?;
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SdkError::Timeout(
                "ESPHome handshake request timed out".to_string(),
            ));
        }
        let frame = tokio::time::timeout(remaining, transport.recv_frame())
            .await
            .map_err(|_| SdkError::Timeout("ESPHome handshake request timed out".to_string()))??;
        let (msg_type, payload) = frame.ok_or_else(|| {
            SdkError::Disconnected("ESPHome node closed the connection".to_string())
        })?;

        if msg_type == msg::PING_REQUEST {
            send_frame_with_timeout(transport, msg::PING_RESPONSE, &[], timeout).await?;
            continue;
        }
        if msg_type == msg::DISCONNECT_REQUEST {
            let _ =
                send_frame_with_timeout(transport, msg::DISCONNECT_RESPONSE, &[], timeout).await;
            return Err(SdkError::Disconnected(
                "ESPHome node requested a disconnect".to_string(),
            ));
        }
        if expected.contains(&msg_type) {
            return Ok(payload);
        }
    }
}

async fn run_session(
    transport: &mut Box<dyn FrameTransport>,
    rt: &AdapterRuntime,
    topology: &Arc<RwLock<Topology>>,
    cfg: &EsphomeConfig,
    commands_tx: &Mutex<Option<CommandSender>>,
    sender: CommandSender,
    commands: mpsc::Receiver<OutboundCommand>,
) -> SdkResult<()> {
    // 1. Hello handshake.
    let hello = HelloRequest {
        client_info: "totem".to_string(),
        api_version_major: ESPHOME_API_MAJOR,
        api_version_minor: ESPHOME_API_MINOR,
    };
    let payload = request_reply(
        transport,
        msg::HELLO_REQUEST,
        hello.encode(),
        &[msg::HELLO_RESPONSE],
        cfg.request_timeout,
    )
    .await?;
    let hello_response = HelloResponse::decode(&payload)?;
    if hello_response.api_version_major != 0
        && hello_response.api_version_major != ESPHOME_API_MAJOR
    {
        return Err(SdkError::Disconnected(format!(
            "ESPHome node speaks unsupported API major version {}",
            hello_response.api_version_major
        )));
    }

    // 2. Connect. ESPHome 2026.1 (API 1.10) removed ConnectRequest/ConnectResponse:
    //    the node no longer answers type 4, so waiting for it would hang until the
    //    request timeout. Legacy nodes still get the (password-free) exchange.
    if requires_connect_response(
        hello_response.api_version_major,
        hello_response.api_version_minor,
    ) {
        let payload = request_reply(
            transport,
            msg::CONNECT_REQUEST,
            ConnectRequest.encode(),
            &[msg::CONNECT_RESPONSE],
            cfg.request_timeout,
        )
        .await?;
        if ConnectResponse::decode(&payload)?.invalid_password {
            return Err(SdkError::Disconnected(
                "ESPHome node requires legacy password authentication; configure a Noise PSK instead"
                    .to_string(),
            ));
        }
    } else {
        tracing::debug!(
            major = hello_response.api_version_major,
            minor = hello_response.api_version_minor,
            "node does not use ConnectResponse; proceeding to DeviceInfoRequest"
        );
    }

    // 3. Device info -> retained node metadata Thing.
    let payload = request_reply(
        transport,
        msg::DEVICE_INFO_REQUEST,
        Vec::new(),
        &[msg::DEVICE_INFO_RESPONSE],
        cfg.request_timeout,
    )
    .await?;
    let device = DeviceInfo::decode(&payload)?;
    let node_path = cfg.node_path();
    let node_handle = match rt.thing(&node_path) {
        Some(handle) => handle,
        None => rt.mount_thing(&node_path, vec![esphome_schemas::node_info()], Vec::new())?,
    };
    let node_name = if device.name.trim().is_empty() {
        if hello_response.name.trim().is_empty() {
            "esphome-node".to_string()
        } else {
            hello_response.name.clone()
        }
    } else {
        device.name.clone()
    };
    let node_info = NodeInfo {
        name: truncate_chars(node_name.trim(), 160),
        friendly_name: non_empty(&device.friendly_name),
        esphome_version: non_empty(&device.esphome_version),
        model: non_empty(&device.model),
    };
    node_handle.emit_typed(&node_info)?;

    // 4. Entity discovery (also re-run on every reconnect to resync).
    {
        let mut guard = topology.write();
        guard.by_key.clear();
        guard.key_by_path.clear();
    }
    discover_entities(transport, rt, topology, cfg).await?;

    // 5. Subscribe to live state pushes.
    send_frame_with_timeout(
        transport,
        msg::SUBSCRIBE_STATES_REQUEST,
        &[],
        cfg.request_timeout,
    )
    .await?;

    // 6. Only now, once the session is fully live, publish the command sender.
    //    Handlers that fire during handshake/discovery get "not connected" rather
    //    than queueing a frame that would land on the wire minutes later.
    *commands_tx.lock() = Some(sender);

    let result = live_loop(transport, rt, topology, cfg, commands).await;

    // 7. Clear the sender immediately so late Requests fail fast instead of
    //    queueing against a dead session.
    *commands_tx.lock() = None;
    result
}

fn ensure_discovery_budget(discovered: usize, max_entities: usize) -> SdkResult<()> {
    if discovered >= max_entities {
        return Err(SdkError::Protocol(format!(
            "ESPHome node advertised more than {max_entities} entities; discovery aborted"
        )));
    }
    Ok(())
}

async fn discover_entities(
    transport: &mut Box<dyn FrameTransport>,
    rt: &AdapterRuntime,
    topology: &Arc<RwLock<Topology>>,
    cfg: &EsphomeConfig,
) -> SdkResult<()> {
    send_frame_with_timeout(
        transport,
        msg::LIST_ENTITIES_REQUEST,
        &[],
        cfg.request_timeout,
    )
    .await?;
    let deadline = tokio::time::Instant::now() + cfg.discovery_timeout;
    let prefix = cfg.owned_prefix.trim_end_matches('/').to_string();
    let mut discovered = 0usize;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SdkError::Timeout(
                "ESPHome entity discovery timed out".to_string(),
            ));
        }
        let frame = tokio::time::timeout(remaining, transport.recv_frame())
            .await
            .map_err(|_| SdkError::Timeout("ESPHome entity discovery timed out".to_string()))??;
        let (msg_type, payload) = frame.ok_or_else(|| {
            SdkError::Disconnected(
                "ESPHome node closed the connection during discovery".to_string(),
            )
        })?;

        match msg_type {
            msg::LIST_ENTITIES_DONE_RESPONSE => break,
            msg::PING_REQUEST => {
                send_frame_with_timeout(transport, msg::PING_RESPONSE, &[], cfg.request_timeout)
                    .await?;
            }
            msg::DISCONNECT_REQUEST => {
                let _ = send_frame_with_timeout(
                    transport,
                    msg::DISCONNECT_RESPONSE,
                    &[],
                    cfg.request_timeout,
                )
                .await;
                return Err(SdkError::Disconnected(
                    "ESPHome node requested a disconnect during discovery".to_string(),
                ));
            }
            msg::LIST_ENTITIES_LIGHT_RESPONSE => {
                let info = LightInfo::decode(&payload)?;
                ensure_discovery_budget(discovered, cfg.max_entities)?;
                mount_entity(
                    rt,
                    topology,
                    &prefix,
                    cfg.max_entities.saturating_add(1),
                    DiscoveredEntity {
                        key: info.base.key,
                        kind: EntityKind::Light,
                        object_id: &info.base.object_id,
                        name: &info.base.name,
                        unit: None,
                        device_class: None,
                        meta: EntityMeta::Light {
                            supports_rgb: info.supports_rgb(),
                            min_mireds: info.min_mireds,
                            max_mireds: info.max_mireds,
                        },
                    },
                )?;
                discovered += 1;
            }
            msg::LIST_ENTITIES_SWITCH_RESPONSE => {
                let info = SwitchInfo::decode(&payload)?;
                ensure_discovery_budget(discovered, cfg.max_entities)?;
                mount_entity(
                    rt,
                    topology,
                    &prefix,
                    cfg.max_entities.saturating_add(1),
                    DiscoveredEntity {
                        key: info.base.key,
                        kind: EntityKind::Switch,
                        object_id: &info.base.object_id,
                        name: &info.base.name,
                        unit: None,
                        device_class: None,
                        meta: EntityMeta::Plain,
                    },
                )?;
                discovered += 1;
            }
            msg::LIST_ENTITIES_SENSOR_RESPONSE => {
                let info = SensorInfo::decode(&payload)?;
                ensure_discovery_budget(discovered, cfg.max_entities)?;
                mount_entity(
                    rt,
                    topology,
                    &prefix,
                    cfg.max_entities.saturating_add(1),
                    DiscoveredEntity {
                        key: info.base.key,
                        kind: EntityKind::Sensor,
                        object_id: &info.base.object_id,
                        name: &info.base.name,
                        unit: non_empty(&info.unit_of_measurement),
                        device_class: non_empty(&info.device_class),
                        meta: EntityMeta::Plain,
                    },
                )?;
                discovered += 1;
            }
            msg::LIST_ENTITIES_BINARY_SENSOR_RESPONSE => {
                let info = BinarySensorInfo::decode(&payload)?;
                ensure_discovery_budget(discovered, cfg.max_entities)?;
                mount_entity(
                    rt,
                    topology,
                    &prefix,
                    cfg.max_entities.saturating_add(1),
                    DiscoveredEntity {
                        key: info.base.key,
                        kind: EntityKind::BinarySensor,
                        object_id: &info.base.object_id,
                        name: &info.base.name,
                        unit: None,
                        device_class: non_empty(&info.device_class),
                        meta: EntityMeta::Plain,
                    },
                )?;
                discovered += 1;
            }
            msg::LIST_ENTITIES_CLIMATE_RESPONSE => {
                let info = ClimateInfo::decode(&payload)?;
                ensure_discovery_budget(discovered, cfg.max_entities)?;
                mount_entity(
                    rt,
                    topology,
                    &prefix,
                    cfg.max_entities.saturating_add(1),
                    DiscoveredEntity {
                        key: info.base.key,
                        kind: EntityKind::Climate,
                        object_id: &info.base.object_id,
                        name: &info.base.name,
                        unit: None,
                        device_class: None,
                        meta: EntityMeta::Plain,
                    },
                )?;
                discovered += 1;
            }
            msg::LIST_ENTITIES_COVER_RESPONSE => {
                let info = CoverInfo::decode(&payload)?;
                ensure_discovery_budget(discovered, cfg.max_entities)?;
                mount_entity(
                    rt,
                    topology,
                    &prefix,
                    cfg.max_entities.saturating_add(1),
                    DiscoveredEntity {
                        key: info.base.key,
                        kind: EntityKind::Cover,
                        object_id: &info.base.object_id,
                        name: &info.base.name,
                        unit: None,
                        device_class: non_empty(&info.device_class),
                        meta: EntityMeta::Plain,
                    },
                )?;
                discovered += 1;
            }
            msg::LIST_ENTITIES_BUTTON_RESPONSE => {
                let info = ButtonInfo::decode(&payload)?;
                ensure_discovery_budget(discovered, cfg.max_entities)?;
                mount_entity(
                    rt,
                    topology,
                    &prefix,
                    cfg.max_entities.saturating_add(1),
                    DiscoveredEntity {
                        key: info.base.key,
                        kind: EntityKind::Button,
                        object_id: &info.base.object_id,
                        name: &info.base.name,
                        unit: None,
                        device_class: non_empty(&info.device_class),
                        meta: EntityMeta::Plain,
                    },
                )?;
                discovered += 1;
            }
            msg::LIST_ENTITIES_FAN_RESPONSE => {
                let info = FanInfo::decode(&payload)?;
                let entity = DiscoveredEntity {
                    meta: EntityMeta::Fan {
                        supports_speed: info.supports_speed,
                        speed_count: info.supported_speed_count,
                        supports_oscillation: info.supports_oscillation,
                        supports_direction: info.supports_direction,
                    },
                    ..DiscoveredEntity::new(EntityKind::Fan, &info.base)
                };
                admit(rt, topology, cfg, &prefix, &mut discovered, entity)?;
            }
            msg::LIST_ENTITIES_LOCK_RESPONSE => {
                let info = LockInfo::decode(&payload)?;
                let entity = DiscoveredEntity {
                    meta: EntityMeta::Lock {
                        requires_code: info.requires_code,
                    },
                    ..DiscoveredEntity::new(EntityKind::Lock, &info.base)
                };
                admit(rt, topology, cfg, &prefix, &mut discovered, entity)?;
            }
            msg::LIST_ENTITIES_VALVE_RESPONSE => {
                let info = ValveInfo::decode(&payload)?;
                let entity = DiscoveredEntity {
                    device_class: non_empty(&info.device_class),
                    meta: EntityMeta::Valve {
                        supports_position: info.supports_position,
                        supports_stop: info.supports_stop,
                    },
                    ..DiscoveredEntity::new(EntityKind::Valve, &info.base)
                };
                admit(rt, topology, cfg, &prefix, &mut discovered, entity)?;
            }
            msg::LIST_ENTITIES_NUMBER_RESPONSE => {
                let info = NumberInfo::decode(&payload)?;
                let entity = DiscoveredEntity {
                    unit: non_empty(&info.unit_of_measurement),
                    device_class: non_empty(&info.device_class),
                    meta: EntityMeta::Number {
                        min: info.min_value,
                        max: info.max_value,
                        step: info.step,
                    },
                    ..DiscoveredEntity::new(EntityKind::Number, &info.base)
                };
                admit(rt, topology, cfg, &prefix, &mut discovered, entity)?;
            }
            msg::LIST_ENTITIES_SELECT_RESPONSE => {
                let info = SelectInfo::decode(&payload)?;
                let entity = DiscoveredEntity {
                    meta: EntityMeta::Select {
                        options: Arc::from(info.options.clone()),
                    },
                    ..DiscoveredEntity::new(EntityKind::Select, &info.base)
                };
                admit(rt, topology, cfg, &prefix, &mut discovered, entity)?;
            }
            msg::LIST_ENTITIES_TEXT_SENSOR_RESPONSE => {
                let info = TextSensorInfo::decode(&payload)?;
                let entity = DiscoveredEntity {
                    device_class: non_empty(&info.device_class),
                    ..DiscoveredEntity::new(EntityKind::TextSensor, &info.base)
                };
                admit(rt, topology, cfg, &prefix, &mut discovered, entity)?;
            }
            msg::LIST_ENTITIES_SIREN_RESPONSE => {
                let info = SirenInfo::decode(&payload)?;
                let entity = DiscoveredEntity::new(EntityKind::Siren, &info.base);
                admit(rt, topology, cfg, &prefix, &mut discovered, entity)?;
            }
            _ => {}
        }
    }

    tracing::debug!(entities = discovered, "ESPHome discovery completed");
    Ok(())
}

/// Counts one discovered entity against the budget and mounts it.
fn admit(
    rt: &AdapterRuntime,
    topology: &RwLock<Topology>,
    cfg: &EsphomeConfig,
    prefix: &str,
    discovered: &mut usize,
    entity: DiscoveredEntity<'_>,
) -> SdkResult<()> {
    ensure_discovery_budget(*discovered, cfg.max_entities)?;
    mount_entity(
        rt,
        topology,
        prefix,
        cfg.max_entities.saturating_add(1),
        entity,
    )?;
    *discovered += 1;
    Ok(())
}

enum SessionEvent {
    Shutdown,
    Idle,
    Command(Option<OutboundCommand>),
    Frame(SdkResult<Option<(u32, Vec<u8>)>>),
}

/// A queued command is stale when nobody is waiting for it any more or its
/// deadline has passed. Stale commands are dropped instead of written.
fn command_is_stale(
    reply: &oneshot::Sender<SdkResult<()>>,
    deadline: tokio::time::Instant,
) -> bool {
    reply.is_closed() || tokio::time::Instant::now() >= deadline
}

async fn live_loop(
    transport: &mut Box<dyn FrameTransport>,
    rt: &AdapterRuntime,
    topology: &RwLock<Topology>,
    cfg: &EsphomeConfig,
    mut commands: mpsc::Receiver<OutboundCommand>,
) -> SdkResult<()> {
    let mut shutdown = rt.shutdown();

    loop {
        // The receive future buffers partial frames inside the transport, so it is
        // safe to cancel it whenever a command needs the write half.
        let event = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    SessionEvent::Shutdown
                } else {
                    continue;
                }
            }
            command = commands.recv() => SessionEvent::Command(command),
            frame = tokio::time::timeout(cfg.keepalive_interval, transport.recv_frame()) => {
                match frame {
                    Ok(result) => SessionEvent::Frame(result),
                    Err(_) => SessionEvent::Idle,
                }
            }
        };

        match event {
            SessionEvent::Shutdown => return Ok(()),
            SessionEvent::Idle => {
                send_frame_with_timeout(transport, msg::PING_REQUEST, &[], cfg.request_timeout)
                    .await?;
            }
            SessionEvent::Command(None) => return Ok(()),
            SessionEvent::Command(Some(command)) => {
                // A command whose requester already gave up must never actuate.
                if command_is_stale(&command.reply, command.deadline) {
                    let _ = command.reply.send(Err(SdkError::Timeout(
                        "ESPHome command expired before it could be sent".to_string(),
                    )));
                    continue;
                }

                let remaining = command
                    .deadline
                    .saturating_duration_since(tokio::time::Instant::now());
                let result = send_frame_with_timeout(
                    transport,
                    command.msg_type,
                    &command.payload,
                    remaining.min(cfg.request_timeout),
                )
                .await;
                let ok = result.is_ok();
                let _ = command.reply.send(result);
                if !ok {
                    return Err(SdkError::Disconnected(
                        "ESPHome connection failed while sending a command".to_string(),
                    ));
                }
            }
            SessionEvent::Frame(Ok(None)) => return Ok(()),
            SessionEvent::Frame(Err(err)) => return Err(err),
            SessionEvent::Frame(Ok(Some((msg_type, payload)))) => {
                if !handle_live_frame(transport, topology, msg_type, &payload, cfg).await? {
                    return Ok(());
                }
            }
        }
    }
}

async fn handle_live_frame(
    transport: &mut Box<dyn FrameTransport>,
    topology: &RwLock<Topology>,
    msg_type: u32,
    payload: &[u8],
    cfg: &EsphomeConfig,
) -> SdkResult<bool> {
    match msg_type {
        msg::PING_REQUEST => {
            send_frame_with_timeout(transport, msg::PING_RESPONSE, &[], cfg.request_timeout)
                .await?;
            Ok(true)
        }
        msg::DISCONNECT_REQUEST => {
            let _ = send_frame_with_timeout(
                transport,
                msg::DISCONNECT_RESPONSE,
                &[],
                cfg.request_timeout,
            )
            .await;
            Ok(false)
        }
        msg::SENSOR_STATE_RESPONSE
        | msg::BINARY_SENSOR_STATE_RESPONSE
        | msg::SWITCH_STATE_RESPONSE
        | msg::LIGHT_STATE_RESPONSE
        | msg::COVER_STATE_RESPONSE
        | msg::CLIMATE_STATE_RESPONSE
        | msg::FAN_STATE_RESPONSE
        | msg::LOCK_STATE_RESPONSE
        | msg::VALVE_STATE_RESPONSE
        | msg::NUMBER_STATE_RESPONSE
        | msg::SELECT_STATE_RESPONSE
        | msg::TEXT_SENSOR_STATE_RESPONSE
        | msg::SIREN_STATE_RESPONSE => {
            if let Err(err) = emit_state(topology, msg_type, payload) {
                tracing::debug!(error = %err, msg_type, "ignoring malformed ESPHome state frame");
            }
            Ok(true)
        }
        _ => Ok(true),
    }
}

fn emit_state(topology: &RwLock<Topology>, msg_type: u32, payload: &[u8]) -> SdkResult<()> {
    match msg_type {
        msg::SENSOR_STATE_RESPONSE => {
            let update = SensorStateUpdate::decode(payload)?;
            if update.missing_state {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::Sensor, update.key);
            if let Some(entity) = entity {
                emit_sensor(&entity, update.state);
            }
        }
        msg::BINARY_SENSOR_STATE_RESPONSE => {
            let update = proto::BinarySensorStateUpdate::decode(payload)?;
            if update.missing_state {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::BinarySensor, update.key);
            if let Some(entity) = entity {
                emit_binary_sensor(&entity, update.state);
            }
        }
        msg::SWITCH_STATE_RESPONSE => {
            let update = SwitchStateUpdate::decode(payload)?;
            if update.missing_state {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::Switch, update.key);
            if let Some(entity) = entity {
                entity.say(&standard::SwitchState { on: update.state });
            }
        }
        msg::LIGHT_STATE_RESPONSE => {
            let update = LightStateUpdate::decode(payload)?;
            if update.missing_state {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::Light, update.key);
            if let Some(entity) = entity {
                emit_light(&entity, &update);
            }
        }
        msg::COVER_STATE_RESPONSE => {
            let update = CoverStateUpdate::decode(payload)?;
            let entity = topology.read().entity(EntityKind::Cover, update.key);
            if let Some(entity) = entity {
                emit_cover(&entity, &update);
            }
        }
        msg::CLIMATE_STATE_RESPONSE => {
            let update = ClimateStateUpdate::decode(payload)?;
            if update.missing_state {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::Climate, update.key);
            if let Some(entity) = entity {
                emit_climate(&entity, &update);
            }
        }
        msg::FAN_STATE_RESPONSE => {
            let update = FanStateUpdate::decode(payload)?;
            let entity = topology.read().entity(EntityKind::Fan, update.key);
            if let Some(entity) = entity {
                entity.say(&standard::SwitchState { on: update.state });
                entity.say(&fan_state_from_update(&entity.meta, &update));
            }
        }
        msg::LOCK_STATE_RESPONSE => {
            let update = LockStateUpdate::decode(payload)?;
            let entity = topology.read().entity(EntityKind::Lock, update.key);
            if let (Some(entity), Some(state)) = (entity, lock_state_from_update(&update)) {
                entity.say(&state);
            }
        }
        msg::VALVE_STATE_RESPONSE => {
            let update = ValveStateUpdate::decode(payload)?;
            let entity = topology.read().entity(EntityKind::Valve, update.key);
            if let (Some(entity), Some(state)) = (entity, valve_state_from_update(&update)) {
                entity.say(&state);
            }
        }
        msg::NUMBER_STATE_RESPONSE => {
            let update = NumberStateUpdate::decode(payload)?;
            if update.missing_state || !update.state.is_finite() {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::Number, update.key);
            if let Some(entity) = entity {
                let value = convert::round_to(f64::from(update.state), 6);
                entity.say(&number_value(&entity, value));
            }
        }
        msg::SELECT_STATE_RESPONSE => {
            let update = SelectStateUpdate::decode(payload)?;
            if update.missing_state {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::Select, update.key);
            if let Some(entity) = entity {
                entity.say(&SelectOption {
                    option: update.state,
                    options: select_options(&entity.meta).to_vec(),
                });
            }
        }
        msg::TEXT_SENSOR_STATE_RESPONSE => {
            let update = TextSensorStateUpdate::decode(payload)?;
            if update.missing_state {
                return Ok(());
            }
            let entity = topology.read().entity(EntityKind::TextSensor, update.key);
            if let Some(entity) = entity {
                entity.say(&TextSensorReading {
                    text: update.state,
                    device_class: entity.device_class.clone(),
                });
            }
        }
        msg::SIREN_STATE_RESPONSE => {
            let update = SirenStateUpdate::decode(payload)?;
            let entity = topology.read().entity(EntityKind::Siren, update.key);
            if let Some(entity) = entity {
                entity.say(&standard::SwitchState { on: update.state });
            }
        }
        _ => {}
    }
    Ok(())
}

/// The `fan@1` payload for one device state frame: `oscillating`, `direction` and `speed`
/// only when the fan advertised them.
fn fan_state_from_update(meta: &EntityMeta, update: &FanStateUpdate) -> FanState {
    let (supports_speed, speed_count, supports_oscillation, supports_direction) =
        fan_capabilities(meta);
    FanState {
        on: Some(update.state),
        speed: if supports_speed {
            convert::fan_level_to_percent(update.speed_level, speed_count)
        } else {
            None
        },
        oscillating: supports_oscillation.then_some(update.oscillating),
        direction: supports_direction
            .then(|| proto::fan_direction::as_str(update.direction).to_string()),
    }
}

/// The `lock@1` payload for one device state frame, or `None` when the lock reports no
/// state (`LOCK_STATE_NONE`, or a value this Adapter does not know). Only `LOCKED` is
/// reported as locked.
fn lock_state_from_update(update: &LockStateUpdate) -> Option<LockState> {
    let word = proto::lock_state::as_str(update.state);
    if word == "unknown" {
        return None;
    }
    Some(LockState {
        locked: proto::lock_state::is_locked(update.state),
        state: Some(Value::String(word.to_string())),
    })
}

/// The `valve@1` payload for one device state frame, or `None` for a position outside
/// `0.0..=1.0`. A key-only frame is a closed, idle valve (the proto3 defaults).
fn valve_state_from_update(update: &ValveStateUpdate) -> Option<ValveState> {
    let position = f64::from(update.position);
    if !position.is_finite() || !(0.0..=1.0).contains(&position) {
        return None;
    }
    let state = match update.current_operation {
        proto::valve_operation::OPENING => "opening",
        proto::valve_operation::CLOSING => "closing",
        _ if position <= 0.0 => "closed",
        _ => "open",
    };
    let active = position > 0.0 || update.current_operation == proto::valve_operation::OPENING;
    Some(ValveState {
        active: Some(active),
        on: Some(active),
        position: Some(convert::round_to(position, 4)),
        state: Some(state.to_string()),
        action: None,
    })
}

fn emit_sensor(entity: &MountedEntity, value: f32) {
    if !value.is_finite() {
        return;
    }
    let value = f64::from(value);
    let unit = entity.unit.clone();
    let device_class = entity.device_class.clone();

    let mut celsius: Option<f64> = None;
    if let Some(unit) = unit.as_deref() {
        let normalized = unit.trim();
        if normalized == "°C" || normalized.eq_ignore_ascii_case("c") {
            celsius = Some(value);
        } else if normalized == "°F" || normalized.eq_ignore_ascii_case("f") {
            let converted = (value - 32.0) * 5.0 / 9.0;
            if converted.is_finite() {
                celsius = Some(converted);
            }
        }
    }
    if celsius.is_none() && device_class.as_deref() == Some("temperature") {
        celsius = Some(value);
    }
    if let Some(celsius) = celsius {
        if celsius.is_finite() && (-200.0..=500.0).contains(&celsius) {
            entity.say(&standard::TemperatureReading {
                celsius,
                raw_value: Some(value),
                unit: unit.clone(),
            });
        }
    }

    let looks_like_humidity = device_class.as_deref() == Some("humidity")
        || (unit.as_deref() == Some("%") && device_class.is_none());
    if looks_like_humidity && (0.0..=100.0).contains(&value) {
        entity.say(&standard::HumidityReading { percent: value });
    }

    entity.say(&SensorReading {
        value,
        unit,
        device_class,
    });
}

fn emit_binary_sensor(entity: &MountedEntity, active: bool) {
    entity.say(&BinarySensorReading {
        active,
        device_class: entity.device_class.clone(),
    });
    if is_occupancy_class(entity.device_class.as_deref()) {
        entity.say(&standard::OccupancyState { occupied: active });
    }
}

fn emit_light(entity: &MountedEntity, update: &LightStateUpdate) {
    let level = if update.brightness.is_finite() {
        f64::from(update.brightness).clamp(0.0, 1.0)
    } else if update.state {
        1.0
    } else {
        0.0
    };

    entity.say(&standard::SwitchState { on: update.state });
    entity.say(&standard::BrightnessState { level });

    // A light reports its last colour temperature even while it shows RGB, so the
    // temperature is only its state when the active mode carries one.
    let mode = update.color_mode;
    if mode == proto::color_mode::UNKNOWN || proto::color_mode::has_color_temperature(mode) {
        let mireds = f64::from(update.color_temperature);
        if let Some(kelvin) = convert::mireds_to_kelvin(mireds) {
            entity.say(&standard::ColorTempState {
                kelvin,
                mireds: Some(mireds.round() as u32),
            });
        }
    }

    let rgb = [update.red, update.green, update.blue].map(f64::from);
    let shows_rgb = proto::color_mode::has_rgb(mode)
        || (mode == proto::color_mode::UNKNOWN && rgb.iter().any(|channel| *channel > 0.0));
    if shows_rgb && entity.meta.light_supports_rgb() {
        if let Some(color) = color_state_from_rgb(rgb) {
            entity.say(&color);
        }
    }
}

/// Position-only state label. `0.0` is closed, anything above it is not closed.
fn cover_state_label(position: f64) -> &'static str {
    if position <= 0.0 {
        "closed"
    } else {
        "open"
    }
}

/// Builds the normalized `cover@1` payload for one device state frame.
///
/// proto3 omits zero scalars, so a closed, idle cover arrives with only its key.
/// `position` and `current_operation` have already been defaulted by the decoder;
/// the state is always emitted and derived from the position (with the legacy
/// enum and the operation as tie-breakers for mid positions) so an omitted field
/// is never mistaken for "no state".
fn cover_state_from_update(update: &CoverStateUpdate) -> standard::CoverState {
    let position = update
        .position
        .filter(|value| value.is_finite() && (0.0..=1.0).contains(value))
        .map(f64::from);
    let tilt = update
        .tilt
        .filter(|value| value.is_finite() && (0.0..=1.0).contains(value))
        .map(f64::from);
    let operation = update.current_operation;

    let state = match position {
        Some(value) if value <= 0.0 => "closed",
        Some(value) if value >= 1.0 => "open",
        Some(_) => match operation {
            Some(proto::cover_operation::CLOSING) => "closed",
            Some(proto::cover_operation::OPENING) => "open",
            _ => match update.legacy_state {
                Some(proto::legacy_cover_state::CLOSED) => "closed",
                _ => "open",
            },
        },
        None => match update.legacy_state {
            Some(proto::legacy_cover_state::CLOSED) => "closed",
            _ => "open",
        },
    };
    let action = operation
        .map(proto::cover_operation::as_str)
        .unwrap_or("idle")
        .to_string();

    standard::CoverState {
        position,
        tilt,
        state: Some(state.to_string()),
        action: Some(action),
    }
}

fn emit_cover(entity: &MountedEntity, update: &CoverStateUpdate) {
    entity.say(&cover_state_from_update(update));
}

/// Builds the normalized `thermostat@1` payload for one device state frame.
///
/// `mode = OFF` and `action = OFF` are proto3 defaults and have already been
/// filled in by the decoder, so a switched-off node still produces a state.
/// Measured temperatures are only included when the device actually reported
/// them; they are never fabricated.
fn climate_state_from_update(update: &ClimateStateUpdate) -> standard::ThermostatState {
    let mode = update
        .mode
        .map(proto::climate_mode::as_str)
        .filter(|mode| *mode != "unknown")
        .unwrap_or("off");
    let current = update
        .current_temperature
        .filter(|value| value.is_finite())
        .map(f64::from);
    let target = update
        .target_temperature
        .filter(|value| value.is_finite())
        .map(f64::from);
    let action = update
        .action
        .map(proto::climate_action::as_str)
        .filter(|action| *action != "unknown")
        .unwrap_or("off");

    standard::ThermostatState {
        mode: Some(mode.to_string()),
        target_celsius: target,
        current_celsius: current,
        hvac_action: Some(action.to_string()),
    }
}

fn emit_climate(entity: &MountedEntity, update: &ClimateStateUpdate) {
    entity.say(&climate_state_from_update(update));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// proto3 omits zero scalars: `CoverStateResponse` for a closed, idle cover
    /// carries only its key.
    #[test]
    fn cover_state_frame_with_only_a_key_uses_proto3_defaults() {
        let update = CoverStateUpdate::decode(&[0x0d, 0x07, 0x00, 0x00, 0x00]).expect("decodes");
        assert_eq!(update.key, 7);
        assert_eq!(update.position, Some(0.0));
        assert_eq!(update.current_operation, Some(proto::cover_operation::IDLE));

        let state = cover_state_from_update(&update);
        assert_eq!(state.position, Some(0.0));
        assert_eq!(state.state.as_deref(), Some("closed"));
        assert_eq!(state.action.as_deref(), Some("idle"));
    }

    #[test]
    fn cover_state_frame_with_full_position_is_open() {
        // key 7 then field 3 (fixed32) = 1.0f32
        let update =
            CoverStateUpdate::decode(&[0x0d, 0x07, 0x00, 0x00, 0x00, 0x1d, 0x00, 0x00, 0x80, 0x3f])
                .expect("decodes");
        let state = cover_state_from_update(&update);
        assert_eq!(state.position, Some(1.0));
        assert_eq!(state.state.as_deref(), Some("open"));
        assert_eq!(state.action.as_deref(), Some("idle"));
    }

    /// A switched-off thermostat sends only its key: `mode = OFF` and
    /// `action = OFF` are the proto3 defaults and must still be reported.
    #[test]
    fn climate_state_frame_with_only_a_key_uses_proto3_defaults() {
        let update = ClimateStateUpdate::decode(&[0x0d, 0x06, 0x00, 0x00, 0x00]).expect("decodes");
        assert_eq!(update.key, 6);
        assert_eq!(update.mode, Some(proto::climate_mode::OFF));
        assert_eq!(update.action, Some(proto::climate_action::OFF));

        let state = climate_state_from_update(&update);
        assert_eq!(state.mode.as_deref(), Some("off"));
        assert_eq!(state.hvac_action.as_deref(), Some("off"));
        assert!(state.current_celsius.is_none());
        assert!(state.target_celsius.is_none());
    }

    #[test]
    fn climate_state_reports_a_measured_temperature_only_when_present() {
        // key 6 then field 3 (fixed32) = 21.5f32
        let update = ClimateStateUpdate::decode(&[
            0x0d, 0x06, 0x00, 0x00, 0x00, 0x1d, 0x00, 0x00, 0xac, 0x41,
        ])
        .expect("decodes");
        let state = climate_state_from_update(&update);
        assert_eq!(state.current_celsius, Some(21.5));
        assert_eq!(state.mode.as_deref(), Some("off"));
    }

    #[test]
    fn connect_response_is_only_expected_below_api_1_10() {
        assert!(requires_connect_response(1, 0));
        assert!(requires_connect_response(1, 9));
        assert!(!requires_connect_response(1, 10));
        assert!(!requires_connect_response(1, 11));
        assert!(!requires_connect_response(2, 0));
        // Unknown/old nodes are treated as legacy so nothing hangs silently.
        assert!(requires_connect_response(0, 0));
    }

    #[test]
    fn discovery_budget_rejects_the_entity_over_the_cap() {
        assert!(ensure_discovery_budget(0, 1).is_ok());
        assert!(ensure_discovery_budget(1, 1).is_err());
        assert!(ensure_discovery_budget(511, 512).is_ok());
        assert!(ensure_discovery_budget(512, 512).is_err());
    }

    #[test]
    fn topology_keys_are_scoped_by_entity_kind() {
        assert_ne!(
            Topology::id_of(EntityKind::Switch, 7),
            Topology::id_of(EntityKind::Cover, 7)
        );
        assert_eq!(
            Topology::id_of(EntityKind::Cover, 7),
            Topology::id_of(EntityKind::Cover, 7)
        );
    }

    #[test]
    fn stale_commands_are_dropped_before_they_can_actuate() {
        let (tx, rx) = oneshot::channel::<SdkResult<()>>();
        let future = tokio::time::Instant::now() + Duration::from_secs(5);
        assert!(!command_is_stale(&tx, future), "a live waiter is not stale");
        drop(rx);
        assert!(
            command_is_stale(&tx, tokio::time::Instant::now() + Duration::from_secs(5)),
            "an abandoned waiter must be treated as stale"
        );

        let (tx, _rx) = oneshot::channel::<SdkResult<()>>();
        assert!(
            command_is_stale(&tx, tokio::time::Instant::now()),
            "an expired deadline must be treated as stale"
        );
        assert!(
            !command_is_stale(&tx, tokio::time::Instant::now() + Duration::from_millis(50)),
            "a future deadline must not be stale"
        );
    }

    #[test]
    fn truncate_chars_never_splits_a_codepoint() {
        let long = "é".repeat(200);
        let truncated = truncate_chars(&long, 160);
        assert_eq!(truncated.chars().count(), 160);
        assert_eq!(truncated.len(), 320);
        assert!(truncated.chars().all(|ch| ch == 'é'));
        assert_eq!(truncate_chars("short", 160), "short");
    }
}
