//! Pure functional core of the Google Nest SDM adapter.
//!
//! Everything in this module is a total, deterministic function of its arguments:
//!
//! ```text
//!   devices:   (state, body)                  -> (state, [NestEffect])
//!   pubsub:    (state, pull-body)             -> (state, [NestEffect])
//!   command:   (state, key, schema, payload)  -> (state, [NestEffect])
//!   reply:     (state, plan, body)            -> (state, [NestEffect])
//! ```
//!
//! There is no socket, no clock, no credential, no task, no lock and no randomness here. The
//! shell in `crate::adapter` owns every effect: it performs the HTTPS exchange through the vault
//! egress broker, mounts Things, emits Facts, acknowledges Pub/Sub messages and answers Requests.
//! A recorded cloud exchange therefore replays to exactly the same effects.
//!
//! # Keys, not cloud ids
//!
//! A Thing key is `<family>/<slot>`, where the family is `thermostat` or `camera` and the slot is
//! a small integer this codec assigns once, in the order the cloud first lists a device, and never
//! reuses. The cloud's device id lives only in adapter state and in the request path the codec
//! builds from it, after validating it as a single `[A-Za-z0-9_-]` segment. A renamed or hostile
//! device can therefore neither escape the adapter's owned prefix nor redirect a command.
//!
//! # Safety classification
//!
//! A thermostat setpoint and a camera event are ordinary, reversible surfaces, so every schema
//! this adapter publishes is `SafetyClass::Standard`. [`CRITICAL_SCHEMA_TAGS`] still lists the
//! barrier schemas and [`is_critical_schema_tag`] answers for them, so a future barrier surface
//! cannot be mounted as standard by accident: the host refuses to register one below
//! `SafetyClass::Critical`.
//!
//! # Change-only facts
//!
//! Retained state (`thermostat@1`, `temperature@1`, `humidity@1`) is emitted only when it
//! changes. Camera events are facts about a moment, not state, and are emitted once per event id;
//! the state carries a bounded recent-id ring so a redelivered Pub/Sub message does not ring a
//! doorbell twice.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde_json::{json, Map, Value};
use wrath_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};
use wrath_adapter_sdk::traits::{
    thermostat_fields as thermostat, Celsius, DisplayUnits, FieldSpec, HumidityPercent,
    SetpointError, ThermostatSetpointC,
};
use wrath_adapter_sdk::{name_payload, MAX_NAME_LEN, NAME_SCHEMA};

use crate::pubsub;
use crate::sdm::{
    self, DeviceKind, EcoMode, FanTimerMode, HvacStatus, SdmError, ThermostatMode, ThermostatTraits,
};

pub use crate::sdm::DeviceKind as NestDeviceKind;

/// Schema tag of a thermostat state thing.
pub const THERMOSTAT_SCHEMA_TAG: &str = "thermostat@1";

/// Schema tag of a normalized ambient-temperature reading.
pub const TEMPERATURE_SCHEMA_TAG: &str = "temperature@1";

/// Schema tag of a normalized humidity reading.
pub const HUMIDITY_SCHEMA_TAG: &str = "humidity@1";

/// Schema tag of a motion reading.
pub const MOTION_SCHEMA_TAG: &str = "motion@1";

/// Schema tag of a camera analytics detection.
pub const DETECTION_SCHEMA_TAG: &str = "detection@1";

/// Schema tag of a doorbell press.
pub const DOORBELL_RING_SCHEMA_TAG: &str = "doorbell.ring@1";

/// Schema tag of a sound-detection event.
///
/// This crate owns `sound@1` because the canonical `detection@1` descriptor enumerates
/// `person`, `package`, `vehicle` and `pet` and has no sound class. Publishing a sound event with
/// `kind: "person"` would be a false claim, and redefining `detection@1` locally would conflict
/// with the camera adapter that owns that descriptor.
pub const SOUND_SCHEMA_TAG: &str = "sound@1";

/// Schema tags this adapter classifies as safety-critical.
///
/// The adapter projects none of them today; the guard exists so a future barrier surface cannot
/// be mounted as standard by accident.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Largest number of devices this adapter will project.
pub const MAX_DEVICES: u32 = 64;

/// Largest number of Pub/Sub messages requested in one pull.
pub const MAX_MESSAGES: usize = 100;

/// Default number of Pub/Sub messages requested in one pull.
pub const DEFAULT_MAX_MESSAGES: usize = 25;

/// Longest fan timer this adapter will ask for, in seconds (twelve hours).
pub const MAX_FAN_TIMER_SECONDS: u64 = 43_200;

/// Lowest setpoint this adapter will send, in degrees Celsius.
pub const MIN_SETPOINT_CELSIUS: f64 = sdm::MIN_SETPOINT_CELSIUS;

/// Highest setpoint this adapter will send, in degrees Celsius.
pub const MAX_SETPOINT_CELSIUS: f64 = sdm::MAX_SETPOINT_CELSIUS;

/// Number of recent camera event ids remembered for deduplication.
pub const MAX_SEEN_EVENTS: usize = 512;

/// Longest diagnostic message carried in an effect, in bytes.
pub const MAX_DIAGNOSTIC_LEN: usize = 200;

const EVENT_DOORBELL_CHIME: &str = "sdm.devices.events.DoorbellChime.Chime";
const EVENT_CAMERA_MOTION: &str = "sdm.devices.events.CameraMotion.Motion";
const EVENT_CAMERA_PERSON: &str = "sdm.devices.events.CameraPerson.Person";
const EVENT_CAMERA_SOUND: &str = "sdm.devices.events.CameraSound.Sound";

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// Why the shell is making a request, used for diagnostics only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequestPurpose {
    /// List the enterprise's devices.
    Devices,
    /// Pull a Pub/Sub batch.
    PubSubPull,
    /// Acknowledge a Pub/Sub batch.
    PubSubAck,
    /// Execute one device command.
    Command,
}

impl RequestPurpose {
    /// Stable lowercase label for diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Devices => "devices",
            Self::PubSubPull => "pubsub_pull",
            Self::PubSubAck => "pubsub_ack",
            Self::Command => "command",
        }
    }
}

impl fmt::Display for RequestPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which base URL a relative request belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequestTarget {
    /// The SDM REST origin (`smartdevicemanagement.googleapis.com/v1`).
    Sdm,
    /// The Pub/Sub REST origin (`pubsub.googleapis.com/v1`).
    PubSub,
}

/// HTTP method of a planned request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WireMethod {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
}

impl WireMethod {
    /// The method name as it appears on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// A request described as a value: a target, a method, a relative path and an optional JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// Which configured origin the shell must send this to.
    pub target: RequestTarget,
    /// HTTP method.
    pub method: WireMethod,
    /// Relative path beginning with `/`, built only from validated segments.
    pub path: String,
    /// Optional request body.
    pub body: Option<Vec<u8>>,
}

impl WireRequest {
    /// The body as bytes, when one is present.
    #[must_use]
    pub fn body_bytes(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }
}

/// One SDM command this adapter can plan.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SdmCommand {
    /// `sdm.devices.commands.ThermostatMode.SetMode`.
    SetMode(ThermostatMode),
    /// `sdm.devices.commands.ThermostatTemperatureSetpoint.SetHeat`.
    SetHeat(f64),
    /// `sdm.devices.commands.ThermostatTemperatureSetpoint.SetCool`.
    SetCool(f64),
    /// `sdm.devices.commands.ThermostatTemperatureSetpoint.SetRange`.
    SetRange {
        /// Heating setpoint.
        heat: f64,
        /// Cooling setpoint.
        cool: f64,
    },
    /// `sdm.devices.commands.ThermostatEco.SetMode`.
    SetEco(EcoMode),
    /// `sdm.devices.commands.Fan.SetTimer`.
    SetFanTimer {
        /// Timer duration in seconds.
        seconds: u64,
    },
}

impl SdmCommand {
    /// The fully qualified SDM command name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SetMode(_) => "sdm.devices.commands.ThermostatMode.SetMode",
            Self::SetHeat(_) => "sdm.devices.commands.ThermostatTemperatureSetpoint.SetHeat",
            Self::SetCool(_) => "sdm.devices.commands.ThermostatTemperatureSetpoint.SetCool",
            Self::SetRange { .. } => "sdm.devices.commands.ThermostatTemperatureSetpoint.SetRange",
            Self::SetEco(_) => "sdm.devices.commands.ThermostatEco.SetMode",
            Self::SetFanTimer { .. } => "sdm.devices.commands.Fan.SetTimer",
        }
    }

    /// The `params` object of the command.
    #[must_use]
    pub fn params(self) -> Value {
        match self {
            Self::SetMode(mode) => json!({ "mode": mode.as_sdm() }),
            Self::SetHeat(heat) => json!({ "heatCelsius": round_celsius(heat) }),
            Self::SetCool(cool) => json!({ "coolCelsius": round_celsius(cool) }),
            Self::SetRange { heat, cool } => json!({
                "heatCelsius": round_celsius(heat),
                "coolCelsius": round_celsius(cool),
            }),
            Self::SetEco(mode) => json!({ "mode": mode.as_sdm() }),
            Self::SetFanTimer { seconds: 0 } => json!({ "timerMode": "OFF" }),
            Self::SetFanTimer { seconds } => {
                json!({ "timerMode": "ON", "duration": format!("{seconds}s") })
            }
        }
    }

    /// The complete `executeCommand` document.
    #[must_use]
    pub fn document(self) -> Value {
        json!({ "command": self.name(), "params": self.params() })
    }

    /// Applies the command's intended state, used when the cloud reply carries no traits.
    pub fn apply_optimistic(self, traits: &mut ThermostatTraits) {
        match self {
            Self::SetMode(mode) => {
                traits.mode = Some(mode);
                if mode == ThermostatMode::Off {
                    traits.hvac_status = Some(HvacStatus::Off);
                }
            }
            Self::SetHeat(heat) => {
                traits.heat_celsius = Some(round_celsius(heat));
            }
            Self::SetCool(cool) => {
                traits.cool_celsius = Some(round_celsius(cool));
            }
            Self::SetRange { heat, cool } => {
                traits.heat_celsius = Some(round_celsius(heat));
                traits.cool_celsius = Some(round_celsius(cool));
            }
            Self::SetEco(mode) => {
                traits.eco = Some(mode);
            }
            Self::SetFanTimer { seconds } => {
                traits.fan_timer_mode = Some(if seconds == 0 {
                    FanTimerMode::Off
                } else {
                    FanTimerMode::On
                });
            }
        }
    }
}

/// One fully planned command, correlated with the Thing and schema that asked for it.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandPlan {
    /// Thing the command belongs to.
    pub key: ThingKey,
    /// Schema the command arrived on.
    pub schema: SchemaTag,
    /// Command semantics.
    pub command: SdmCommand,
    /// Wire request that performs it.
    pub request: WireRequest,
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum NestEffect {
    /// Mount a Thing under the adapter's owned prefix.
    MountThing {
        /// Relative key.
        key: ThingKey,
        /// Schemas the Thing emits.
        emitted: Vec<SchemaTag>,
        /// Schemas the Thing accepts.
        accepted: Vec<SchemaTag>,
    },
    /// Report a device that vanished from a successful device list.
    RemoveThing {
        /// Relative key.
        key: ThingKey,
    },
    /// Emit one Fact.
    EmitFact {
        /// Relative key.
        key: ThingKey,
        /// Schema tag.
        schema: SchemaTag,
        /// Payload.
        payload: Value,
    },
    /// Perform one command.
    SendCommand {
        /// Planned command.
        plan: CommandPlan,
    },
    /// Acknowledge Pub/Sub messages.
    Acknowledge {
        /// Opaque acknowledgement ids.
        ack_ids: Vec<String>,
    },
    /// A non-fatal problem worth logging.
    Diagnostic {
        /// Machine-readable code.
        code: String,
        /// Human-readable detail.
        message: String,
    },
    /// A command or document was refused.
    Rejected {
        /// Machine-readable code.
        code: String,
        /// Human-readable detail.
        message: String,
    },
}

/// One input to the reducer.
#[derive(Debug, Clone, PartialEq)]
pub enum NestInput {
    /// A `GET /devices` response. Live polls also check the per-device fence.
    Devices {
        /// Response body.
        body: Vec<u8>,
    },
    /// A Pub/Sub pull response.
    PubSubPull {
        /// Response body.
        body: Vec<u8>,
    },
    /// A Wrath Request.
    Command {
        /// Relative key.
        key: ThingKey,
        /// Request schema.
        schema: SchemaTag,
        /// Request payload.
        payload: Value,
    },
    /// A successful `executeCommand` reply.
    CommandReply {
        /// The plan that produced it.
        plan: CommandPlan,
        /// Reply body.
        body: Vec<u8>,
    },
    /// A command confirmed by SDM with a Google server timestamp. Omit this
    /// input when the response lacks a valid Date header.
    CommandSettled {
        /// Relative key of the commanded thermostat.
        key: ThingKey,
        /// SDM response time in Unix milliseconds, never a local clock reading.
        sent_at_ms: i64,
    },
    /// A transport failure.
    TransportFailed {
        /// What was being fetched.
        purpose: RequestPurpose,
        /// Failure detail, already redacted by the broker.
        message: String,
    },
}

/// One projected device.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceSlot {
    /// Stable slot number assigned on first sight.
    pub slot: u32,
    /// Validated resource name.
    pub resource: String,
    /// Validated device id used only in command paths.
    pub device_id: String,
    /// Family.
    pub kind: DeviceKind,
    /// The device label published as a retained name fact.
    pub display_name: Option<String>,
    /// Last connectivity value.
    pub online: Option<bool>,
    /// Last thermostat traits.
    pub thermostat: ThermostatTraits,
    /// Last emitted state fact per schema tag, for change-only emission.
    pub last_facts: BTreeMap<String, Value>,
    /// Per-trait Google timestamps used to order delayed Pub/Sub events.
    pub trait_times: sdm::TraitTimes,
}

/// The codec's whole state: projected devices and the recent-event ring.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NestState {
    /// Projected devices, in first-sight order.
    pub slots: Vec<DeviceSlot>,
    /// Next slot number to assign.
    pub next_slot: u32,
    /// Numbers allocated for mounts that failed, never exposed on the bus.
    pub failed_mounts: BTreeSet<u32>,
    /// Whether at least one device list has been accepted.
    pub polled: bool,
    /// The host has successfully mounted a complete listing this run.
    pub inventory_claimed: bool,
    /// Recent camera event deduplication keys.
    pub seen_events: VecDeque<String>,
}

impl NestState {
    /// Roll back an unsuccessful MountThing effect before publishing the snapshot.
    /// Only failed allocations may be reused: never reuse a previously live path.
    pub fn mount_failed(&mut self, key: &ThingKey) {
        if let Some(index) = self
            .slots
            .iter()
            .position(|slot| slot_key(slot.kind, slot.slot).as_ref() == Some(key))
        {
            self.failed_mounts.insert(self.slots.remove(index).slot);
        }
    }
}

/// Everything that can go wrong planning a command or building a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NestError {
    /// The configured project id is not a safe URL segment.
    InvalidProjectId,
    /// A subscription name is not `projects/{project}/subscriptions/{id}`.
    InvalidSubscription,
    /// A requested pull size is outside `1..=MAX_MESSAGES`.
    InvalidMaxMessages,
    /// A Thing key is not under this adapter.
    InvalidKey,
    /// The Thing key names no projected device.
    UnknownThing,
    /// The request arrived on a schema this adapter does not accept.
    WrongSchema,
    /// A command field had the wrong type, value or combination.
    InvalidCommand(&'static str),
    /// The request carried no actionable field.
    NoCommand,
    /// The key could not be turned into a valid path.
    Algebra(AlgebraError),
}

impl NestError {
    /// Concise machine-readable code for an `adapter.error@1` response.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidProjectId => "invalid_project_id",
            Self::InvalidSubscription => "invalid_subscription",
            Self::InvalidMaxMessages => "invalid_max_messages",
            Self::InvalidKey => "invalid_key",
            Self::UnknownThing => "unknown_thing",
            Self::WrongSchema => "wrong_schema",
            Self::InvalidCommand(reason) => reason,
            Self::NoCommand => "no_command",
            Self::Algebra(_) => "invalid_key",
        }
    }
}

impl fmt::Display for NestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProjectId => write!(f, "project id is not a safe URL segment"),
            Self::InvalidSubscription => write!(f, "subscription is not a safe Pub/Sub name"),
            Self::InvalidMaxMessages => {
                write!(f, "max_messages must be between 1 and {MAX_MESSAGES}")
            }
            Self::InvalidKey => write!(f, "key is not a relative Thing key"),
            Self::UnknownThing => write!(f, "no thermostat is projected at this key"),
            Self::WrongSchema => write!(f, "this adapter accepts only thermostat@1 commands"),
            Self::InvalidCommand(reason) => write!(f, "invalid command: {reason}"),
            Self::NoCommand => write!(f, "command carries no actionable thermostat field"),
            Self::Algebra(err) => write!(f, "invalid key: {err}"),
        }
    }
}

impl std::error::Error for NestError {}

impl From<AlgebraError> for NestError {
    fn from(err: AlgebraError) -> Self {
        Self::Algebra(err)
    }
}

/// The pure SDM codec, parameterised only by the project it was configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestCodec {
    project_id: String,
}

impl NestCodec {
    /// Creates a codec for one Google Cloud project.
    ///
    /// # Errors
    ///
    /// [`NestError::InvalidProjectId`] when the id is empty, over-long or uses a byte that is
    /// not lowercase alphanumeric or `-`.
    pub fn new(project_id: impl Into<String>) -> Result<Self, NestError> {
        let project_id = project_id.into();
        if !sdm::validate_project_id(&project_id) {
            return Err(NestError::InvalidProjectId);
        }
        Ok(Self { project_id })
    }

    /// The configured project id.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// The relative path of `GET /v1/enterprises/{project}/devices`.
    #[must_use]
    pub fn devices_request(&self) -> WireRequest {
        WireRequest {
            target: RequestTarget::Sdm,
            method: WireMethod::Get,
            path: format!("/enterprises/{}/devices", self.project_id),
            body: None,
        }
    }

    /// The relative path of `POST /v1/{subscription}:pull`.
    ///
    /// # Errors
    ///
    /// [`NestError::InvalidSubscription`] or [`NestError::InvalidMaxMessages`].
    pub fn pubsub_pull_request(
        &self,
        subscription: &str,
        max_messages: usize,
    ) -> Result<WireRequest, NestError> {
        validate_subscription(subscription)?;
        if !(1..=MAX_MESSAGES).contains(&max_messages) {
            return Err(NestError::InvalidMaxMessages);
        }
        Ok(WireRequest {
            target: RequestTarget::PubSub,
            method: WireMethod::Post,
            path: format!("/{subscription}:pull"),
            body: Some(json_body(&json!({
                "maxMessages": max_messages,
                "returnImmediately": true,
            }))),
        })
    }

    /// The relative path of `POST /v1/{subscription}:acknowledge`.
    ///
    /// # Errors
    ///
    /// [`NestError::InvalidSubscription`].
    pub fn pubsub_ack_request(
        &self,
        subscription: &str,
        ack_ids: &[String],
    ) -> Result<WireRequest, NestError> {
        validate_subscription(subscription)?;
        Ok(WireRequest {
            target: RequestTarget::PubSub,
            method: WireMethod::Post,
            path: format!("/{subscription}:acknowledge"),
            body: Some(json_body(&json!({ "ackIds": ack_ids }))),
        })
    }

    /// Folds one input into the next state and the effects the state implies.
    #[must_use]
    pub fn reduce(&self, state: &NestState, input: NestInput) -> (NestState, Vec<NestEffect>) {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match input {
            NestInput::Devices { body } => {
                self.apply_devices(&mut next, &mut effects, &body, |_| true);
            }
            NestInput::PubSubPull { body } => self.apply_pull(&mut next, &mut effects, &body),
            NestInput::Command {
                key,
                schema,
                payload,
            } => self.apply_command(&next, &mut effects, &key, &schema, &payload),
            NestInput::CommandReply { plan, body } => {
                self.apply_command_reply(&mut next, &mut effects, &plan, &body);
            }
            NestInput::CommandSettled { key, sent_at_ms } => {
                if let Some(slot) = next.slots.iter_mut().find(|slot| {
                    slot.kind == DeviceKind::Thermostat
                        && slot_key(slot.kind, slot.slot).as_ref() == Some(&key)
                }) {
                    slot.trait_times.hold_from(sent_at_ms);
                }
            }
            NestInput::TransportFailed { purpose, message } => {
                effects.push(diagnostic(
                    "transport_failed",
                    &format!("{purpose} request failed: {}", safe_message(&message)),
                ));
            }
        }
        (next, effects)
    }

    /// Plans one thermostat command without touching state. A valid display unit
    /// preference alone needs no SDM command and returns an empty plan.
    ///
    /// # Errors
    ///
    /// [`NestError::WrongSchema`], [`NestError::InvalidKey`], [`NestError::UnknownThing`] or one
    /// of the [`NestError::InvalidCommand`] reasons.
    pub fn plan_command(
        &self,
        state: &NestState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
    ) -> Result<Vec<CommandPlan>, NestError> {
        if schema.as_str() != THERMOSTAT_SCHEMA_TAG {
            return Err(NestError::WrongSchema);
        }
        let slot = state
            .slots
            .iter()
            .find(|slot| {
                slot.kind == DeviceKind::Thermostat
                    && slot_key(slot.kind, slot.slot).as_ref() == Some(key)
            })
            .ok_or(NestError::UnknownThing)?;
        let object = payload
            .as_object()
            .ok_or(NestError::InvalidCommand("payload_must_be_an_object"))?;

        if let Some(units) = object.get(thermostat::DISPLAY_UNITS) {
            if units.as_str().and_then(DisplayUnits::parse).is_none() {
                return Err(NestError::InvalidCommand("invalid_display_units"));
            }
            if object.len() == 1 {
                return Ok(Vec::new());
            }
        }

        let mode = optional_mode(object)?;
        let effective = mode.or(slot.thermostat.mode);
        let target = setpoint(payload, thermostat::TARGET)?;
        let heat = setpoint(payload, thermostat::HEAT)?;
        let cool = setpoint(payload, thermostat::COOL)?;
        let eco = optional_bool(object, thermostat::ECO)?;
        let fan_seconds = optional_fan_seconds(object)?;

        if target.is_some() && (heat.is_some() || cool.is_some()) {
            return Err(NestError::InvalidCommand("ambiguous_setpoint"));
        }

        let mut commands: Vec<SdmCommand> = Vec::new();
        if let Some(mode) = mode {
            commands.push(SdmCommand::SetMode(mode));
        }
        if let Some(target) = target {
            match effective {
                Some(ThermostatMode::Heat) => commands.push(SdmCommand::SetHeat(target)),
                Some(ThermostatMode::Cool) => commands.push(SdmCommand::SetCool(target)),
                Some(ThermostatMode::HeatCool) => {
                    return Err(NestError::InvalidCommand("range_requires_heat_and_cool"))
                }
                Some(ThermostatMode::Off) => {
                    return Err(NestError::InvalidCommand("target_while_off"))
                }
                None => return Err(NestError::InvalidCommand("mode_unknown_for_target")),
            }
        }
        let auto = effective == Some(ThermostatMode::HeatCool);
        match (heat, cool) {
            (None, None) => {}
            (Some(heat), None) if !auto => commands.push(SdmCommand::SetHeat(heat)),
            (None, Some(cool)) if !auto => commands.push(SdmCommand::SetCool(cool)),
            _ => {
                // SDM requires both endpoints in HEATCOOL, even when HomeKit
                // changes just one threshold. Check the pair at wire precision.
                let missing = NestError::InvalidCommand("range_requires_heat_and_cool");
                let heat = heat.or(slot.thermostat.heat_celsius.map(round_celsius));
                let cool = cool.or(slot.thermostat.cool_celsius.map(round_celsius));
                let (heat, cool) = heat.zip(cool).ok_or(missing)?;
                if heat >= cool {
                    return Err(NestError::InvalidCommand("heat_must_be_below_cool"));
                }
                commands.push(SdmCommand::SetRange { heat, cool });
            }
        }
        if let Some(eco) = eco {
            commands.push(SdmCommand::SetEco(if eco {
                EcoMode::ManualEco
            } else {
                EcoMode::Off
            }));
        }
        if let Some(seconds) = fan_seconds {
            commands.push(SdmCommand::SetFanTimer { seconds });
        }
        if commands.is_empty() {
            return Err(NestError::NoCommand);
        }

        let path = format!(
            "/enterprises/{}/devices/{}:executeCommand",
            self.project_id, slot.device_id
        );
        commands
            .into_iter()
            .map(|command| {
                Ok(CommandPlan {
                    key: key.clone(),
                    schema: schema.clone(),
                    command,
                    request: WireRequest {
                        target: RequestTarget::Sdm,
                        method: WireMethod::Post,
                        path: path.clone(),
                        body: Some(json_body(&command.document())),
                    },
                })
            })
            .collect()
    }

    /// Builds the full `thermostat@1` payload for a projected thermostat, or `None`.
    #[must_use]
    pub fn command_response(&self, state: &NestState, key: &ThingKey) -> Option<Value> {
        let slot = state.slots.iter().find(|slot| {
            slot.kind == DeviceKind::Thermostat
                && slot_key(slot.kind, slot.slot).as_ref() == Some(key)
        })?;
        thermostat_payload(&slot.thermostat, slot.online)
    }

    /// Check freshness before mutating a slot or its change cache, including
    /// the removal path. A poll reports traits as of dispatch, not receipt.
    pub(crate) fn apply_devices(
        &self,
        state: &mut NestState,
        effects: &mut Vec<NestEffect>,
        body: &[u8],
        is_current: impl Fn(&str) -> bool,
    ) -> bool {
        let list = match sdm::parse_device_list(body, &self.project_id) {
            Ok(list) => list,
            Err(err) => {
                effects.push(diagnostic("devices_invalid", &err.to_string()));
                return false;
            }
        };
        if list.skipped > 0 {
            effects.push(diagnostic(
                "devices_skipped",
                &format!("{} device entries were ignored", list.skipped),
            ));
        }

        state.polled = true;
        // An empty response can be temporary. Wait for a nonempty inventory
        // before retiring missing devices.
        if list.devices.is_empty() {
            return false;
        }
        let expected = list.devices.len();
        let mut complete = list.skipped == 0 && !list.has_more;

        let current = |slot: &DeviceSlot| {
            let key = slot_key(slot.kind, slot.slot).expect("a bounded slot is a valid key");
            is_current(key.as_str())
        };
        let mut present = BTreeSet::new();
        for device in list.devices {
            present.insert(device.resource.resource.clone());
            let slot = if let Some(slot) = state
                .slots
                .iter_mut()
                .find(|slot| slot.resource == device.resource.resource)
            {
                if !current(slot) {
                    complete = false;
                    continue;
                }
                slot
            } else {
                let number = if let Some(number) = state.failed_mounts.pop_first() {
                    number
                } else if state.next_slot < MAX_DEVICES {
                    state.next_slot += 1;
                    state.next_slot - 1
                } else {
                    complete = false;
                    effects.push(diagnostic(
                        "device_limit",
                        "device limit reached; a new device was ignored",
                    ));
                    continue;
                };
                effects.push(NestEffect::MountThing {
                    key: slot_key(device.kind, number).expect("a bounded slot is a valid key"),
                    emitted: emitted_tags(device.kind),
                    accepted: accepted_tags(device.kind),
                });
                state.slots.push(DeviceSlot {
                    slot: number,
                    resource: device.resource.resource,
                    device_id: device.resource.device_id,
                    kind: device.kind,
                    display_name: None,
                    online: None,
                    thermostat: ThermostatTraits::default(),
                    last_facts: BTreeMap::new(),
                    trait_times: sdm::TraitTimes::default(),
                });
                state.slots.last_mut().expect("just inserted the slot")
            };
            slot.display_name = device
                .display_name
                .filter(|name| name.len() <= MAX_NAME_LEN);
            slot.online = device.online;
            slot.thermostat = sdm::merge_traits(&slot.thermostat, &device.traits);
            emit_changed_facts(slot, effects);
        }

        if !complete || present.len() != expected {
            return false;
        }
        state.slots.retain(|slot| {
            if present.contains(&slot.resource) || !current(slot) {
                return true;
            }
            effects.push(NestEffect::RemoveThing {
                key: slot_key(slot.kind, slot.slot).expect("a bounded slot is a valid key"),
            });
            false
        });
        state.slots.len() == expected
    }

    fn apply_pull(&self, state: &mut NestState, effects: &mut Vec<NestEffect>, body: &[u8]) {
        let batch = match pubsub::parse_pull_response(body) {
            Ok(batch) => batch,
            Err(err) => {
                effects.push(diagnostic("pubsub_pull_invalid", &err.to_string()));
                return;
            }
        };
        let ack_ids: Vec<String> = batch
            .messages
            .iter()
            .filter_map(|message| message.ack_id.clone())
            .collect();
        if !ack_ids.is_empty() {
            effects.push(NestEffect::Acknowledge { ack_ids });
        }

        for message in batch.messages {
            let event = match sdm::parse_event_envelope(&message.data, &self.project_id) {
                Ok(event) => event,
                Err(err) => {
                    effects.push(diagnostic("pubsub_event_invalid", &err.to_string()));
                    continue;
                }
            };
            let Some(index) = state
                .slots
                .iter()
                .position(|slot| slot.resource == event.resource.resource)
            else {
                effects.push(diagnostic(
                    "unknown_device",
                    "a Pub/Sub event named a device that is not projected yet",
                ));
                continue;
            };

            let slot = &mut state.slots[index];
            // Events are not delivered in order: one with a time is applied field by field, and
            // only where it is at least as new as what is known. One without a time cannot be
            // ordered and is applied as it comes.
            let at_ms = event
                .timestamp
                .as_deref()
                .or(message.publish_time.as_deref())
                .and_then(sdm::timestamp_millis);
            let merged = match at_ms {
                Some(at_ms) => sdm::merge_traits_at(
                    &slot.thermostat,
                    &event.traits,
                    &mut slot.trait_times,
                    at_ms,
                ),
                None => sdm::merge_traits(&slot.thermostat, &event.traits),
            };
            if merged != slot.thermostat {
                slot.thermostat = merged;
                emit_changed_facts(slot, effects);
            }
            if slot.kind == DeviceKind::Camera {
                apply_camera_events(
                    state,
                    index,
                    &event.event_id,
                    event
                        .timestamp
                        .as_deref()
                        .or(message.publish_time.as_deref()),
                    &event.events,
                    effects,
                );
            }
        }
    }

    fn apply_command(
        &self,
        state: &NestState,
        effects: &mut Vec<NestEffect>,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
    ) {
        match self.plan_command(state, key, schema, payload) {
            Ok(plans) => effects.extend(
                plans
                    .into_iter()
                    .map(|plan| NestEffect::SendCommand { plan }),
            ),
            Err(err) => effects.push(NestEffect::Rejected {
                code: err.code().to_string(),
                message: err.to_string(),
            }),
        }
    }

    fn apply_command_reply(
        &self,
        state: &mut NestState,
        effects: &mut Vec<NestEffect>,
        plan: &CommandPlan,
        body: &[u8],
    ) {
        let Some(slot) = state.slots.iter_mut().find(|slot| {
            slot.kind == DeviceKind::Thermostat
                && slot_key(slot.kind, slot.slot).as_ref() == Some(&plan.key)
        }) else {
            effects.push(diagnostic(
                "unknown_thing",
                "command reply named an unknown Thing",
            ));
            return;
        };
        plan.command.apply_optimistic(&mut slot.thermostat);
        if let Some(reply) = sdm::parse_traits_reply(body) {
            slot.thermostat = sdm::merge_traits(&slot.thermostat, &reply);
        }
        emit_changed_facts(slot, effects);
    }
}

/// The stable Thing key of one slot.
#[must_use]
pub fn slot_key(kind: DeviceKind, slot: u32) -> Option<ThingKey> {
    ThingKey::new(format!("{}/{}", kind.segment(), slot)).ok()
}

/// The thermostat payload, or `None` when the cloud reported no field this crate projects.
#[must_use]
pub fn thermostat_payload(traits: &ThermostatTraits, online: Option<bool>) -> Option<Value> {
    let mut object = Map::new();
    if let Some(mode) = traits.mode {
        object.insert(thermostat::MODE.to_string(), json!(mode.as_str()));
    }
    if let Some(hvac) = traits.hvac_status {
        object.insert(thermostat::HVAC_ACTION.to_string(), json!(hvac.as_str()));
    }
    if let Some(ambient) = traits.ambient_celsius.and_then(Celsius::try_new) {
        object.insert(thermostat::CURRENT_C.into(), json!(ambient));
    }
    if let Some(humidity) = traits.humidity_percent.and_then(HumidityPercent::try_new) {
        object.insert("humidity".into(), json!(humidity));
    }
    // Reports can be outside command limits. Keep the legacy keys for subscribers.
    let (heat_key, cool_key) = thermostat::RangeKeys::HeatCool.keys();
    let heat = traits.heat_celsius.and_then(Celsius::try_new);
    let cool = traits.cool_celsius.and_then(Celsius::try_new);
    let target = match traits.mode {
        Some(ThermostatMode::Heat) => heat,
        Some(ThermostatMode::Cool) => cool,
        Some(ThermostatMode::HeatCool | ThermostatMode::Off) | None => None,
    };
    for (key, point) in [
        (thermostat::HEAT.canonical, heat),
        (thermostat::COOL.canonical, cool),
        (thermostat::TARGET.canonical, target),
        (heat_key, heat),
        (cool_key, cool),
    ] {
        if let Some(celsius) = point {
            object.insert(key.into(), json!(celsius));
        }
    }
    if let Some(eco) = traits.eco {
        object.insert(thermostat::ECO.to_string(), json!(eco.is_on()));
    }
    if let Some(fan) = traits.fan_timer_mode {
        object.insert("fan_timer_mode".to_string(), json!(fan.as_str()));
    }
    if let Some(online) = online {
        object.insert("online".to_string(), json!(online));
    }
    if object.is_empty() {
        None
    } else {
        Some(Value::Object(object))
    }
}

/// The facts a slot's current state implies.
#[must_use]
pub fn facts_for(slot: &DeviceSlot) -> Vec<(&'static str, Value)> {
    let mut facts = Vec::new();
    // A retained name needs a replacement even when Nest clears both the
    // custom name and the room. The stable slot distinguishes unnamed devices.
    let name = match &slot.display_name {
        Some(name) => name_payload(name),
        None => {
            let kind = match slot.kind {
                DeviceKind::Thermostat => "Thermostat",
                DeviceKind::Camera => "Camera",
            };
            name_payload(&format!("Nest {kind} {}", slot.slot + 1))
        }
    };
    facts.push((NAME_SCHEMA, name));
    if slot.kind != DeviceKind::Thermostat {
        return facts;
    }
    if let Some(payload) = thermostat_payload(&slot.thermostat, slot.online) {
        facts.push((THERMOSTAT_SCHEMA_TAG, payload));
    }
    if let Some(ambient) = slot.thermostat.ambient_celsius {
        facts.push((
            TEMPERATURE_SCHEMA_TAG,
            json!({ "celsius": ambient, "unit": "celsius" }),
        ));
    }
    if let Some(humidity) = slot.thermostat.humidity_percent {
        facts.push((HUMIDITY_SCHEMA_TAG, json!({ "percent": humidity })));
    }
    facts
}

fn emit_changed_facts(slot: &mut DeviceSlot, effects: &mut Vec<NestEffect>) {
    let facts = facts_for(slot);
    let produced: BTreeSet<&str> = facts.iter().map(|(tag, _)| *tag).collect();
    slot.last_facts
        .retain(|tag, _| produced.contains(tag.as_str()));
    let Some(key) = slot_key(slot.kind, slot.slot) else {
        return;
    };
    for (tag, payload) in facts {
        if slot.last_facts.get(tag) == Some(&payload) {
            continue;
        }
        slot.last_facts.insert(tag.to_string(), payload.clone());
        effects.push(NestEffect::EmitFact {
            key: key.clone(),
            schema: schema_tag(tag),
            payload,
        });
    }
}

fn apply_camera_events(
    state: &mut NestState,
    index: usize,
    envelope_event_id: &Option<String>,
    timestamp: Option<&str>,
    events: &[(String, Value)],
    effects: &mut Vec<NestEffect>,
) {
    if events.is_empty() {
        return;
    }
    let Some(key) = slot_key(state.slots[index].kind, state.slots[index].slot) else {
        return;
    };
    for (name, value) in events {
        match name.as_str() {
            EVENT_DOORBELL_CHIME => {
                let Some(event_id) = nested_id(value).or_else(|| envelope_event_id.clone()) else {
                    effects.push(diagnostic(
                        "event_without_id",
                        "a doorbell event carried no valid event id",
                    ));
                    continue;
                };
                if already_seen(state, name, &event_id) {
                    continue;
                }
                let Some(observed_at) = timestamp.and_then(sdm::valid_timestamp) else {
                    effects.push(diagnostic(
                        "event_without_time",
                        "a doorbell event carried no valid timestamp",
                    ));
                    continue;
                };
                remember(state, name, &event_id);
                effects.push(NestEffect::EmitFact {
                    key: key.clone(),
                    schema: schema_tag(DOORBELL_RING_SCHEMA_TAG),
                    payload: json!({
                        "ring_id": event_id,
                        "button": "doorbell",
                        "pressed_at": observed_at,
                    }),
                });
            }
            EVENT_CAMERA_MOTION => {
                let Some(event_id) = nested_id(value).or_else(|| envelope_event_id.clone()) else {
                    effects.push(diagnostic(
                        "event_without_id",
                        "a motion event carried no valid event id",
                    ));
                    continue;
                };
                if already_seen(state, name, &event_id) {
                    continue;
                }
                remember(state, name, &event_id);
                effects.push(NestEffect::EmitFact {
                    key: key.clone(),
                    schema: schema_tag(MOTION_SCHEMA_TAG),
                    payload: json!({ "detected": true }),
                });
            }
            EVENT_CAMERA_PERSON => {
                let Some(event_id) = nested_id(value).or_else(|| envelope_event_id.clone()) else {
                    effects.push(diagnostic(
                        "event_without_id",
                        "a person detection carried no valid event id",
                    ));
                    continue;
                };
                if already_seen(state, name, &event_id) {
                    continue;
                }
                let Some(observed_at) = timestamp.and_then(sdm::valid_timestamp) else {
                    effects.push(diagnostic(
                        "event_without_time",
                        "a person detection carried no valid timestamp",
                    ));
                    continue;
                };
                remember(state, name, &event_id);
                effects.push(NestEffect::EmitFact {
                    key: key.clone(),
                    schema: schema_tag(DETECTION_SCHEMA_TAG),
                    payload: json!({
                        "kind": "person",
                        "confidence": 1.0,
                        "bbox": Value::Null,
                        "zone": Value::Null,
                        "observed_at": observed_at,
                    }),
                });
            }
            EVENT_CAMERA_SOUND => {
                let Some(event_id) = nested_id(value).or_else(|| envelope_event_id.clone()) else {
                    effects.push(diagnostic(
                        "event_without_id",
                        "a sound event carried no valid event id",
                    ));
                    continue;
                };
                if already_seen(state, name, &event_id) {
                    continue;
                }
                let Some(observed_at) = timestamp.and_then(sdm::valid_timestamp) else {
                    effects.push(diagnostic(
                        "event_without_time",
                        "a sound event carried no valid timestamp",
                    ));
                    continue;
                };
                remember(state, name, &event_id);
                effects.push(NestEffect::EmitFact {
                    key: key.clone(),
                    schema: schema_tag(SOUND_SCHEMA_TAG),
                    payload: json!({ "detected": true, "observed_at": observed_at }),
                });
            }
            _ => {}
        }
    }
}

fn nested_id(value: &Value) -> Option<String> {
    value
        .get("eventId")
        .and_then(Value::as_str)
        .and_then(sdm::valid_uuid)
        .or_else(|| {
            value
                .get("eventSessionId")
                .and_then(Value::as_str)
                .and_then(sdm::valid_uuid)
        })
}

fn dedupe_key(name: &str, event_id: &str) -> String {
    format!("{name}|{event_id}")
}

fn already_seen(state: &NestState, name: &str, event_id: &str) -> bool {
    let key = dedupe_key(name, event_id);
    state.seen_events.iter().any(|seen| *seen == key)
}

fn remember(state: &mut NestState, name: &str, event_id: &str) {
    let key = dedupe_key(name, event_id);
    if state.seen_events.iter().any(|seen| *seen == key) {
        return;
    }
    if state.seen_events.len() >= MAX_SEEN_EVENTS {
        state.seen_events.pop_front();
    }
    state.seen_events.push_back(key);
}

fn emitted_tags(kind: DeviceKind) -> Vec<SchemaTag> {
    let tags: &[&str] = match kind {
        DeviceKind::Thermostat => &[
            NAME_SCHEMA,
            THERMOSTAT_SCHEMA_TAG,
            TEMPERATURE_SCHEMA_TAG,
            HUMIDITY_SCHEMA_TAG,
        ],
        DeviceKind::Camera => &[
            NAME_SCHEMA,
            MOTION_SCHEMA_TAG,
            DETECTION_SCHEMA_TAG,
            DOORBELL_RING_SCHEMA_TAG,
            SOUND_SCHEMA_TAG,
        ],
    };
    tags.iter().map(|tag| schema_tag(tag)).collect()
}

fn accepted_tags(kind: DeviceKind) -> Vec<SchemaTag> {
    match kind {
        DeviceKind::Thermostat => vec![schema_tag(THERMOSTAT_SCHEMA_TAG)],
        DeviceKind::Camera => Vec::new(),
    }
}

fn schema_tag(tag: &str) -> SchemaTag {
    SchemaTag::new(tag).expect("every tag this module uses is static and valid")
}

fn diagnostic(code: &str, message: &str) -> NestEffect {
    NestEffect::Diagnostic {
        code: code.to_string(),
        message: safe_message(message),
    }
}

/// Strips control characters and bounds an untrusted diagnostic string.
#[must_use]
pub fn safe_message(raw: &str) -> String {
    raw.chars()
        .filter(|character| !character.is_control())
        .take(MAX_DIAGNOSTIC_LEN)
        .collect()
}

/// Rounds a setpoint to hundredths of a degree, the precision Nest accepts.
#[must_use]
pub fn round_celsius(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Exponential backoff in milliseconds, capped at `max_ms`.
///
/// `failures` counts consecutive failures; the first retry waits `base_ms`, the second twice
/// that, and so on up to the cap. The shift is bounded so a long outage cannot overflow.
#[must_use]
pub fn backoff_delay_ms(base_ms: u64, failures: u32, max_ms: u64) -> u64 {
    let shift = failures.min(16);
    base_ms
        .saturating_mul(1u64 << shift)
        .min(max_ms.max(base_ms))
}

fn json_body(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn validate_subscription(subscription: &str) -> Result<(), NestError> {
    if subscription.len() > 256 {
        return Err(NestError::InvalidSubscription);
    }
    let mut parts = subscription.split('/');
    if parts.next() != Some("projects") {
        return Err(NestError::InvalidSubscription);
    }
    let project = parts.next().ok_or(NestError::InvalidSubscription)?;
    if parts.next() != Some("subscriptions") {
        return Err(NestError::InvalidSubscription);
    }
    let name = parts.next().ok_or(NestError::InvalidSubscription)?;
    if parts.next().is_some() {
        return Err(NestError::InvalidSubscription);
    }
    if !sdm::validate_project_id(project) || !sdm::validate_segment(name) {
        return Err(NestError::InvalidSubscription);
    }
    Ok(())
}

fn setpoint(payload: &Value, field: FieldSpec) -> Result<Option<f64>, NestError> {
    let point = ThermostatSetpointC::read(payload, field).map_err(|reason| {
        NestError::InvalidCommand(match reason {
            SetpointError::NotNumber => "setpoint_must_be_a_number",
            SetpointError::OutOfRange => "setpoint_out_of_range",
            SetpointError::Conflict => "conflicting_setpoint",
        })
    })?;
    let Some(point) = point else { return Ok(None) };
    let celsius = point.as_f64();
    if !(MIN_SETPOINT_CELSIUS..=MAX_SETPOINT_CELSIUS).contains(&celsius) {
        return Err(NestError::InvalidCommand("setpoint_out_of_range"));
    }
    Ok(Some(round_celsius(celsius)))
}

fn optional_mode(object: &Map<String, Value>) -> Result<Option<ThermostatMode>, NestError> {
    let Some(value) = object.get(thermostat::MODE) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let raw = value
        .as_str()
        .ok_or(NestError::InvalidCommand("mode_must_be_a_string"))?;
    ThermostatMode::from_canonical(raw)
        .map(Some)
        .ok_or(NestError::InvalidCommand("unknown_mode"))
}

fn optional_bool(object: &Map<String, Value>, name: &str) -> Result<Option<bool>, NestError> {
    let Some(value) = object.get(name) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    Some(
        value
            .as_bool()
            .ok_or(NestError::InvalidCommand("eco_must_be_a_boolean")),
    )
    .transpose()
}

fn optional_fan_seconds(object: &Map<String, Value>) -> Result<Option<u64>, NestError> {
    let Some(value) = object
        .get(thermostat::FAN_TIMER_SECONDS)
        .or_else(|| object.get(thermostat::FAN_TIMER_ALIAS))
    else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let number = value
        .as_f64()
        .filter(|number| number.is_finite() && number.fract() == 0.0 && *number >= 0.0)
        .ok_or(NestError::InvalidCommand("fan_timer_must_be_whole_seconds"))?;
    if number > MAX_FAN_TIMER_SECONDS as f64 {
        return Err(NestError::InvalidCommand("fan_timer_too_long"));
    }
    Ok(Some(number as u64))
}

/// Maps a raw `sdm` error into a diagnostic without leaking a cloud string.
impl From<SdmError> for NestError {
    fn from(_err: SdmError) -> Self {
        Self::InvalidCommand("sdm_document_invalid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codec() -> NestCodec {
        NestCodec::new("example-project").expect("valid project")
    }

    fn thermostat_document() -> Vec<u8> {
        br#"{"devices":[{
            "name":"enterprises/example-project/devices/thermo-1",
            "type":"sdm.devices.types.THERMOSTAT",
            "traits":{
                "sdm.devices.traits.Connectivity":{"status":"ONLINE"},
                "sdm.devices.traits.Temperature":{"ambientTemperatureCelsius":21.5},
                "sdm.devices.traits.Humidity":{"ambientHumidityPercent":44},
                "sdm.devices.traits.ThermostatMode":{"mode":"HEAT"},
                "sdm.devices.traits.ThermostatTemperatureSetpoint":{"heatCelsius":20.0},
                "sdm.devices.traits.ThermostatHvac":{"status":"HEATING"},
                "sdm.devices.traits.ThermostatEco":{"mode":"OFF"}
            }
        }]}"#
            .to_vec()
    }

    fn camera_document() -> Vec<u8> {
        br#"{"devices":[{
            "name":"enterprises/example-project/devices/cam-1",
            "type":"sdm.devices.types.DOORBELL",
            "traits":{"sdm.devices.traits.Connectivity":{"status":"ONLINE"}}
        }]}"#
            .to_vec()
    }

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("valid key")
    }

    fn tag(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("valid tag")
    }

    #[test]
    fn a_device_list_mounts_a_thermostat_and_emits_its_facts() {
        let (state, effects) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: thermostat_document(),
            },
        );
        assert!(state.polled);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            NestEffect::MountThing { key, .. } if key.as_str() == "thermostat/0"
        )));
        let facts: Vec<(&str, &Value)> = effects
            .iter()
            .filter_map(|effect| match effect {
                NestEffect::EmitFact {
                    key,
                    schema,
                    payload,
                } if key.as_str() == "thermostat/0" => Some((schema.as_str(), payload)),
                _ => None,
            })
            .collect();
        assert_eq!(facts.len(), 4);
        assert!(facts.iter().any(|(schema, payload)| {
            *schema == NAME_SCHEMA && payload["name"] == "Nest Thermostat 1"
        }));
        assert!(facts.iter().any(|(schema, payload)| {
            *schema == THERMOSTAT_SCHEMA_TAG && payload["mode"] == "heat"
        }));
        assert!(facts.iter().any(|(schema, payload)| {
            *schema == TEMPERATURE_SCHEMA_TAG && payload["celsius"] == 21.5
        }));
        assert!(facts.iter().any(|(schema, payload)| {
            *schema == HUMIDITY_SCHEMA_TAG && payload["percent"] == 44.0
        }));
    }

    #[test]
    fn both_setpoints_are_visible_under_the_shared_state_keys() {
        let traits = ThermostatTraits {
            heat_celsius: Some(19.5),
            cool_celsius: Some(24.0),
            ..Default::default()
        };
        let payload = thermostat_payload(&traits, None).unwrap();
        assert_eq!(payload["heat_setpoint_celsius"], 19.5);
        assert_eq!(payload["cool_setpoint_celsius"], 24.);
        assert_eq!(payload["heat_celsius"], payload["heat_setpoint_celsius"]);
        assert_eq!(payload["cool_celsius"], payload["cool_setpoint_celsius"]);
    }

    #[test]
    fn an_unchanged_list_emits_nothing() {
        let (state, _) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: thermostat_document(),
            },
        );
        let (_, again) = codec().reduce(
            &state,
            NestInput::Devices {
                body: thermostat_document(),
            },
        );
        assert!(again.is_empty(), "unexpected effects: {again:?}");
    }

    #[test]
    fn a_changed_list_emits_only_the_changed_fact() {
        let (state, _) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: thermostat_document(),
            },
        );
        let body = br#"{"devices":[{
            "name":"enterprises/example-project/devices/thermo-1",
            "type":"sdm.devices.types.THERMOSTAT",
            "traits":{
                "sdm.devices.traits.Connectivity":{"status":"ONLINE"},
                "sdm.devices.traits.Temperature":{"ambientTemperatureCelsius":22.0},
                "sdm.devices.traits.Humidity":{"ambientHumidityPercent":44},
                "sdm.devices.traits.ThermostatMode":{"mode":"HEAT"},
                "sdm.devices.traits.ThermostatTemperatureSetpoint":{"heatCelsius":20.0},
                "sdm.devices.traits.ThermostatHvac":{"status":"HEATING"},
                "sdm.devices.traits.ThermostatEco":{"mode":"OFF"}
            }
        }]}"#
            .to_vec();
        let (_, effects) = codec().reduce(&state, NestInput::Devices { body });
        let schemas: Vec<&str> = effects
            .iter()
            .filter_map(|effect| match effect {
                NestEffect::EmitFact { schema, .. } => Some(schema.as_str()),
                _ => None,
            })
            .collect();
        assert!(schemas.contains(&TEMPERATURE_SCHEMA_TAG));
        assert!(schemas.contains(&THERMOSTAT_SCHEMA_TAG));
        assert!(!schemas.contains(&HUMIDITY_SCHEMA_TAG));
    }

    #[test]
    fn a_nonempty_list_still_reports_a_vanished_device() {
        let (next, effects) = codec().reduce(
            &thermostat_state(),
            NestInput::Devices {
                body: camera_document(),
            },
        );
        assert_eq!(next.slots.len(), 1);
        assert_eq!(next.slots[0].slot, 1);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            NestEffect::RemoveThing { key } if key.as_str() == "thermostat/0"
        )));
    }

    #[test]
    fn repeated_mount_failures_never_exhaust_or_reassign_live_paths() {
        let mut state = thermostat_state();
        let mut list: Value = serde_json::from_slice(&thermostat_document()).unwrap();
        let other: Value = serde_json::from_slice(&camera_document()).unwrap();
        list["devices"]
            .as_array_mut()
            .unwrap()
            .push(other["devices"][0].clone());
        let input = NestInput::Devices {
            body: serde_json::to_vec(&list).unwrap(),
        };
        for _ in 0..=MAX_DEVICES {
            let (mut next, effects) = codec().reduce(&state, input.clone());
            let camera = key("camera/1");
            assert!(effects.iter().any(|effect| matches!(
                effect, NestEffect::MountThing { key, .. } if *key == camera
            )));
            next.mount_failed(&camera);
            assert_eq!(next.slots, state.slots);
            assert_eq!(next.next_slot, 2);
            state = next;
        }
        let (mounted, _) = codec().reduce(&state, input);
        assert_eq!(mounted.slots.len(), 2);
        assert!(mounted.failed_mounts.is_empty());
    }

    #[test]
    fn an_empty_poll_keeps_the_slot_and_its_retained_facts() {
        let state = thermostat_state();
        let (next, effects) = codec().reduce(
            &state,
            NestInput::Devices {
                body: br#"{"devices":[]}"#.to_vec(),
            },
        );
        assert_eq!(next, state);
        assert!(!effects
            .iter()
            .any(|e| matches!(e, NestEffect::RemoveThing { .. })));
        let (next, effects) = codec().reduce(
            &next,
            NestInput::Devices {
                body: thermostat_document(),
            },
        );
        assert_eq!(next, state);
        assert!(effects.is_empty());
    }

    #[test]
    fn a_poll_overlapping_a_confirmed_command_cannot_change_the_slot() {
        let mut fence = wrath_adapter_sdk::StateFence::new();
        let state = thermostat_state();
        let key = key("thermostat/0");
        let command = fence.command_started(key.as_str());
        let read = fence.read_started();
        let plan = codec()
            .plan_command(
                &state,
                &key,
                &tag(THERMOSTAT_SCHEMA_TAG),
                &json!({"mode":"cool"}),
            )
            .unwrap()
            .remove(0);
        let (mut state, _) = codec().reduce(
            &state,
            NestInput::CommandReply {
                plan,
                body: b"{}".to_vec(),
            },
        );
        assert!(fence.command_settled(key.as_str(), command));
        assert_eq!(state.slots[0].trait_times, sdm::TraitTimes::default());
        let confirmed = state.clone();
        let mut effects = Vec::new();
        codec().apply_devices(&mut state, &mut effects, &thermostat_document(), |key| {
            fence.is_current(key, read)
        });
        assert_eq!(state, confirmed);
        assert!(effects.is_empty());
        assert_eq!(
            commands(&state, json!({"target_celsius":22})).unwrap(),
            [SdmCommand::SetCool(22.)]
        );
    }

    fn mode_event() -> NestInput {
        let data = json!({
            "eventId": "aaaabbbb-cccc-dddd-eeee-ffff00001111",
            "timestamp": "2026-01-02T03:04:05Z",
            "resourceUpdate": {
                "name": "enterprises/example-project/devices/thermo-1",
                "traits": { "sdm.devices.traits.ThermostatMode": {"mode":"COOL"} }
            }
        })
        .to_string();
        NestInput::PubSubPull {
            body: json_body(&json!({
                "receivedMessages": [{
                    "ackId":"ack-1",
                    "message":{"data":pubsub::encode_base64(data.as_bytes())}
                }]
            })),
        }
    }

    #[test]
    fn polls_do_not_advance_or_erase_google_event_times() {
        let initial = thermostat_state();
        assert_eq!(initial.slots[0].trait_times, sdm::TraitTimes::default());
        let (state, _) = codec().reduce(&initial, mode_event());
        assert_eq!(state.slots[0].thermostat.mode, Some(ThermostatMode::Cool));
        let (next, _) = codec().reduce(
            &state,
            NestInput::Devices {
                body: thermostat_document(),
            },
        );
        assert_eq!(next.slots[0].thermostat.mode, Some(ThermostatMode::Heat));
        assert_eq!(next.slots[0].trait_times, state.slots[0].trait_times);
        assert_eq!(next.slots[0].trait_times.heat_celsius, None);
    }

    #[test]
    fn only_an_older_cloud_event_is_fenced_by_a_google_confirmation() {
        let at = sdm::timestamp_millis("2026-01-02T03:04:05Z").unwrap();
        for (google_time, expected) in [
            (at - 1, ThermostatMode::Cool),
            (at, ThermostatMode::Cool),
            (at + 1, ThermostatMode::Heat),
        ] {
            let (state, _) = codec().reduce(
                &thermostat_state(),
                NestInput::CommandSettled {
                    key: key("thermostat/0"),
                    sent_at_ms: google_time,
                },
            );
            let (next, _) = codec().reduce(&state, mode_event());
            assert_eq!(next.slots[0].thermostat.mode, Some(expected));
        }
    }

    #[test]
    fn a_room_supplies_a_name_unless_the_device_has_its_own() {
        for (custom, expected) in [("  ", "Hallway Thermostat"), ("Main", "Main")] {
            let mut doc: Value = serde_json::from_slice(&thermostat_document()).unwrap();
            let device = &mut doc["devices"][0];
            device["traits"]["sdm.devices.traits.Info"] = json!({"customName":custom});
            device["parentRelations"] =
                json!([{"displayName":" Hallway "}, {"displayName":"Other"}]);
            let input = NestInput::Devices {
                body: json_body(&doc),
            };
            let (state, effects) = codec().reduce(&NestState::default(), input.clone());
            assert!(effects
                .iter()
                .any(|e| matches!(e, NestEffect::MountThing { emitted, .. }
                if emitted.contains(&tag("name@1")))));
            assert_eq!(
                state.slots[0].last_facts["name@1"],
                json!({"name":expected})
            );
            assert!(codec().reduce(&state, input).1.is_empty());
        }
    }

    #[test]
    fn clearing_the_device_and_room_name_replaces_the_retained_fact_once() {
        let mut doc: Value = serde_json::from_slice(&thermostat_document()).unwrap();
        doc["devices"][0]["traits"]["sdm.devices.traits.Info"] = json!({"customName":"Main"});
        let (named, _) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: json_body(&doc),
            },
        );
        let cleared = NestInput::Devices {
            body: thermostat_document(),
        };
        let (state, effects) = codec().reduce(&named, cleared.clone());
        assert_eq!(state.slots[0].display_name, None);
        let fallback = json!({"name":"Nest Thermostat 1"});
        assert_eq!(state.slots[0].last_facts[NAME_SCHEMA], fallback);
        assert!(matches!(effects.as_slice(),
            [NestEffect::EmitFact { key, schema, payload }]
            if key.as_str() == "thermostat/0" && schema.as_str() == NAME_SCHEMA && *payload == fallback));
        assert!(codec().reduce(&state, cleared).1.is_empty());
    }

    #[test]
    fn fan_timer_has_an_explicit_mode_and_only_on_has_a_duration() {
        for (seconds, params) in [
            (900, json!({"timerMode":"ON", "duration":"900s"})),
            (0, json!({"timerMode":"OFF"})),
        ] {
            let planned =
                commands(&thermostat_state(), json!({"fan_timer_seconds":seconds})).unwrap();
            assert_eq!(planned, [SdmCommand::SetFanTimer { seconds }]);
            assert_eq!(planned[0].params(), params);
        }
    }

    #[test]
    fn a_command_plans_every_requested_field() {
        let state = thermostat_state();
        let plans = codec()
            .plan_command(
                &state,
                &key("thermostat/0"),
                &tag(THERMOSTAT_SCHEMA_TAG),
                &json!({
                    "mode":"heat_cool",
                    "heat_celsius":19.0,
                    "cool_celsius":24.0,
                    "eco":true,
                    "fan_timer_seconds":900
                }),
            )
            .expect("valid command");
        assert_eq!(plans.len(), 4);
        assert_eq!(
            plans[0].command,
            SdmCommand::SetMode(ThermostatMode::HeatCool)
        );
        assert_eq!(
            plans[1].command,
            SdmCommand::SetRange {
                heat: 19.0,
                cool: 24.0
            }
        );
        assert_eq!(plans[2].command, SdmCommand::SetEco(EcoMode::ManualEco));
        assert_eq!(plans[3].command, SdmCommand::SetFanTimer { seconds: 900 });
        for plan in &plans {
            assert_eq!(plan.request.target, RequestTarget::Sdm);
            assert_eq!(plan.request.method, WireMethod::Post);
            assert_eq!(
                plan.request.path,
                "/enterprises/example-project/devices/thermo-1:executeCommand"
            );
            let document: Value =
                serde_json::from_slice(plan.request.body.as_ref().expect("body")).expect("json");
            assert!(document["command"].as_str().is_some());
            assert!(document["params"].is_object());
        }
    }

    #[test]
    fn a_target_setpoint_follows_the_current_mode() {
        let state = thermostat_state();
        let plans = codec()
            .plan_command(
                &state,
                &key("thermostat/0"),
                &tag(THERMOSTAT_SCHEMA_TAG),
                &json!({"target_celsius": 21.5}),
            )
            .expect("valid command");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].command, SdmCommand::SetHeat(21.5));
        let document: Value =
            serde_json::from_slice(plans[0].request.body.as_ref().expect("body")).expect("json");
        assert_eq!(
            document["command"],
            "sdm.devices.commands.ThermostatTemperatureSetpoint.SetHeat"
        );
        assert_eq!(document["params"]["heatCelsius"], 21.5);
    }

    fn thermostat_state() -> NestState {
        codec()
            .reduce(
                &NestState::default(),
                NestInput::Devices {
                    body: thermostat_document(),
                },
            )
            .0
    }

    fn commands(state: &NestState, payload: Value) -> Result<Vec<SdmCommand>, NestError> {
        let plans = codec().plan_command(
            state,
            &key("thermostat/0"),
            &tag(THERMOSTAT_SCHEMA_TAG),
            &payload,
        )?;
        Ok(plans.into_iter().map(|plan| plan.command).collect())
    }

    #[test]
    fn shared_thermostat_commands_keep_sdm_modes_and_device_limits() {
        use wrath_adapter_sdk::traits::{ThermostatCommand as Command, ThermostatMode as Mode};

        let state = thermostat_state();
        for (mode, expected) in [
            (Mode::Off, ThermostatMode::Off),
            (Mode::Heat, ThermostatMode::Heat),
            (Mode::Cool, ThermostatMode::Cool),
            (Mode::Auto, ThermostatMode::HeatCool),
        ] {
            assert_eq!(
                commands(&state, Command::SetMode(mode).to_value()),
                Ok(vec![SdmCommand::SetMode(expected)])
            );
        }
        for celsius in [8.99, 32.01] {
            let point = ThermostatSetpointC::try_new(celsius).unwrap();
            assert_eq!(
                commands(&state, Command::SetTarget(point).to_value()),
                Err(NestError::InvalidCommand("setpoint_out_of_range"))
            );
        }
        let range = Command::SetRange {
            heat: ThermostatSetpointC::try_new(19.5).unwrap(),
            cool: ThermostatSetpointC::try_new(24.).unwrap(),
        };
        assert_eq!(
            commands(&state, range.to_value()),
            Ok(vec![SdmCommand::SetRange {
                heat: 19.5,
                cool: 24.
            }])
        );
    }

    #[test]
    fn canonical_setpoints_accept_matching_aliases_and_reject_conflicts_before_rounding() {
        let mut state = thermostat_state();
        for (mode, canonical, alias, command) in [
            (
                ThermostatMode::Heat,
                "heat_setpoint_celsius",
                "heat_celsius",
                SdmCommand::SetHeat(21.5),
            ),
            (
                ThermostatMode::Cool,
                "cool_setpoint_celsius",
                "cool_celsius",
                SdmCommand::SetCool(21.5),
            ),
        ] {
            state.slots[0].thermostat.mode = Some(mode);
            for payload in [
                json!({canonical: 21.5}),
                json!({alias: 21.5}),
                json!({canonical: 21.5, alias: 21.5}),
                json!({canonical: 21.5, "display_units": "celsius"}),
            ] {
                assert_eq!(commands(&state, payload), Ok(vec![command]));
            }
            assert_eq!(
                commands(&state, json!({canonical: 21.5, alias: 21.501})),
                Err(NestError::InvalidCommand("conflicting_setpoint"))
            );
            assert_eq!(
                commands(&state, json!({canonical: 45, alias: 21.5})),
                Err(NestError::InvalidCommand("setpoint_out_of_range"))
            );
        }
    }

    #[test]
    fn auto_pairs_a_single_threshold_with_the_other_current_setpoint() {
        let mut state = thermostat_state();
        state.slots[0].thermostat.mode = Some(ThermostatMode::HeatCool);
        assert_eq!(
            commands(&state, json!({"heat_setpoint_celsius": 19})),
            Err(NestError::InvalidCommand("range_requires_heat_and_cool"))
        );
        state.slots[0].thermostat.cool_celsius = Some(24.);
        for (payload, heat, cool) in [
            (json!({"heat_setpoint_celsius": 19}), 19., 24.),
            (json!({"cool_setpoint_celsius": 25}), 20., 25.),
            (
                json!({"heat_setpoint_celsius": 18, "cool_setpoint_celsius": 26}),
                18.,
                26.,
            ),
        ] {
            assert_eq!(
                commands(&state, payload),
                Ok(vec![SdmCommand::SetRange { heat, cool }])
            );
        }
        assert_eq!(
            commands(&state, json!({"cool_setpoint_celsius": 20})),
            Err(NestError::InvalidCommand("heat_must_be_below_cool"))
        );
        assert_eq!(
            commands(&state, json!({"mode": "heat", "heat_setpoint_celsius": 22})),
            Ok(vec![
                SdmCommand::SetMode(ThermostatMode::Heat),
                SdmCommand::SetHeat(22.)
            ])
        );
    }

    #[test]
    fn only_valid_display_preferences_are_accepted_without_a_command() {
        let state = thermostat_state();
        for units in ["celsius", "fahrenheit"] {
            assert_eq!(
                commands(&state, json!({"display_units": units})),
                Ok(vec![])
            );
        }
        assert_eq!(
            commands(&state, json!({"display_units": "kelvin"})),
            Err(NestError::InvalidCommand("invalid_display_units"))
        );
        assert_eq!(
            commands(&state, json!({"display_units": "celsius", "unknown": 1})),
            Err(NestError::NoCommand)
        );
    }

    #[test]
    fn a_range_requires_heat_below_cool() {
        let state = thermostat_state();
        let err = codec()
            .plan_command(
                &state,
                &key("thermostat/0"),
                &tag(THERMOSTAT_SCHEMA_TAG),
                &json!({"heat_celsius":25.0,"cool_celsius":24.0}),
            )
            .expect_err("heat must be below cool");
        assert_eq!(err.code(), "heat_must_be_below_cool");
    }

    #[test]
    fn out_of_range_setpoints_are_refused() {
        let state = thermostat_state();
        for payload in [
            json!({"target_celsius": 100.0}),
            json!({"target_celsius": "21"}),
            json!({"fan_timer_seconds": 999_999}),
            json!({"fan_timer_seconds": -1}),
            json!({"fan_timer_seconds": 0.5}),
            json!({"eco": "yes"}),
            json!({"mode":"turbo"}),
            json!({}),
        ] {
            assert!(
                codec()
                    .plan_command(
                        &state,
                        &key("thermostat/0"),
                        &tag(THERMOSTAT_SCHEMA_TAG),
                        &payload
                    )
                    .is_err(),
                "payload {payload} must be refused"
            );
        }
    }

    #[test]
    fn a_command_on_a_camera_or_unknown_key_is_refused() {
        let (state, _) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: camera_document(),
            },
        );
        assert_eq!(
            codec()
                .plan_command(
                    &state,
                    &key("camera/0"),
                    &tag(THERMOSTAT_SCHEMA_TAG),
                    &json!({"mode":"heat"})
                )
                .expect_err("camera is not actuable"),
            NestError::UnknownThing
        );
        assert_eq!(
            codec()
                .plan_command(
                    &state,
                    &key("thermostat/9"),
                    &tag(THERMOSTAT_SCHEMA_TAG),
                    &json!({"mode":"heat"})
                )
                .expect_err("unknown key"),
            NestError::UnknownThing
        );
    }

    fn doorbell_payload(event_id: &str) -> Vec<u8> {
        let data = json!({
            "eventId": "aaaabbbb-cccc-dddd-eeee-ffff00001111",
            "timestamp": "2026-01-02T03:04:05Z",
            "resourceUpdate": {
                "name": "enterprises/example-project/devices/cam-1",
                "events": {
                    "sdm.devices.events.DoorbellChime.Chime": {
                        "eventId": event_id,
                        "eventSessionId": "11112222-3333-4444-5555-666677778888"
                    }
                }
            }
        })
        .to_string();
        json!({
            "receivedMessages": [{
                "ackId": "ack-1",
                "message": {"data": pubsub::encode_base64(data.as_bytes())}
            }]
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_pubsub_doorbell_emits_one_ring_and_acknowledges_it() {
        let (state, _) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: camera_document(),
            },
        );
        let (next, effects) = codec().reduce(
            &state,
            NestInput::PubSubPull {
                body: doorbell_payload("99998888-7777-6666-5555-444433332222"),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            NestEffect::Acknowledge { ack_ids } if ack_ids == &vec!["ack-1".to_string()]
        )));
        let ring = effects
            .iter()
            .find_map(|effect| match effect {
                NestEffect::EmitFact {
                    schema, payload, ..
                } if schema.as_str() == DOORBELL_RING_SCHEMA_TAG => Some(payload),
                _ => None,
            })
            .expect("a ring fact");
        assert_eq!(ring["ring_id"], "99998888-7777-6666-5555-444433332222");
        assert_eq!(ring["pressed_at"], "2026-01-02T03:04:05Z");

        let (_, again) = codec().reduce(
            &next,
            NestInput::PubSubPull {
                body: doorbell_payload("99998888-7777-6666-5555-444433332222"),
            },
        );
        assert!(!again.iter().any(|effect| matches!(
            effect,
            NestEffect::EmitFact { schema, .. } if schema.as_str() == DOORBELL_RING_SCHEMA_TAG
        )));
        assert!(again
            .iter()
            .any(|effect| matches!(effect, NestEffect::Acknowledge { .. })));
    }

    #[test]
    fn person_and_sound_events_map_to_their_own_schemas() {
        let (state, _) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: camera_document(),
            },
        );
        let data = json!({
            "eventId": "aaaabbbb-cccc-dddd-eeee-ffff00001111",
            "timestamp": "2026-01-02T03:04:05Z",
            "resourceUpdate": {
                "name": "enterprises/example-project/devices/cam-1",
                "events": {
                    "sdm.devices.events.CameraPerson.Person": {
                        "eventId": "22223333-4444-5555-6666-777788889999"
                    },
                    "sdm.devices.events.CameraSound.Sound": {
                        "eventId": "33334444-5555-6666-7777-888899990000"
                    }
                }
            }
        })
        .to_string();
        let body = json!({
            "receivedMessages": [{
                "ackId": "ack-2",
                "message": {"data": pubsub::encode_base64(data.as_bytes())}
            }]
        })
        .to_string()
        .into_bytes();
        let (_, effects) = codec().reduce(&state, NestInput::PubSubPull { body });
        let detection = effects
            .iter()
            .find_map(|effect| match effect {
                NestEffect::EmitFact {
                    schema, payload, ..
                } if schema.as_str() == DETECTION_SCHEMA_TAG => Some(payload),
                _ => None,
            })
            .expect("a detection");
        assert_eq!(detection["kind"], "person");
        assert!(effects.iter().any(|effect| matches!(
            effect,
            NestEffect::EmitFact { schema, .. } if schema.as_str() == SOUND_SCHEMA_TAG
        )));
    }

    #[test]
    fn an_event_for_an_unprojected_device_is_a_diagnostic() {
        let (_, effects) = codec().reduce(
            &NestState::default(),
            NestInput::PubSubPull {
                body: doorbell_payload("99998888-7777-6666-5555-444433332222"),
            },
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            NestEffect::Diagnostic { code, .. } if code == "unknown_device"
        )));
    }

    #[test]
    fn a_command_reply_without_traits_keeps_the_optimistic_state() {
        let (state, _) = codec().reduce(
            &NestState::default(),
            NestInput::Devices {
                body: thermostat_document(),
            },
        );
        let plan = codec()
            .plan_command(
                &state,
                &key("thermostat/0"),
                &tag(THERMOSTAT_SCHEMA_TAG),
                &json!({"heat_celsius":23.0}),
            )
            .expect("valid")[0]
            .clone();
        assert_eq!(plan.command, SdmCommand::SetHeat(23.0));
        let (next, effects) = codec().reduce(
            &state,
            NestInput::CommandReply {
                plan,
                body: Vec::new(),
            },
        );
        assert_eq!(next.slots[0].thermostat.heat_celsius, Some(23.0));
        let payload = effects
            .iter()
            .find_map(|effect| match effect {
                NestEffect::EmitFact {
                    schema, payload, ..
                } if schema.as_str() == THERMOSTAT_SCHEMA_TAG => Some(payload),
                _ => None,
            })
            .expect("a thermostat fact");
        assert_eq!(payload["target_celsius"], 23.0);
    }

    #[test]
    fn request_paths_are_built_from_validated_segments() {
        let codec = codec();
        assert_eq!(
            codec.devices_request().path,
            "/enterprises/example-project/devices"
        );
        assert_eq!(
            codec
                .pubsub_pull_request("projects/example-project/subscriptions/nest-events", 10)
                .expect("valid")
                .path,
            "/projects/example-project/subscriptions/nest-events:pull"
        );
        assert!(codec
            .pubsub_pull_request("projects/example-project/subscriptions/../x", 10)
            .is_err());
        assert!(codec
            .pubsub_pull_request("projects/example-project/subscriptions/nest-events", 101)
            .is_err());
    }

    #[test]
    fn backoff_is_capped_and_monotonic() {
        assert_eq!(backoff_delay_ms(1_000, 0, 60_000), 1_000);
        assert_eq!(backoff_delay_ms(1_000, 1, 60_000), 2_000);
        assert_eq!(backoff_delay_ms(1_000, 3, 60_000), 8_000);
        assert_eq!(backoff_delay_ms(1_000, 99, 60_000), 60_000);
        assert_eq!(backoff_delay_ms(1_000, 4, 500), 1_000);
    }

    #[test]
    fn every_schema_this_adapter_projects_is_standard() {
        for tag in [
            THERMOSTAT_SCHEMA_TAG,
            TEMPERATURE_SCHEMA_TAG,
            HUMIDITY_SCHEMA_TAG,
            MOTION_SCHEMA_TAG,
            DETECTION_SCHEMA_TAG,
            DOORBELL_RING_SCHEMA_TAG,
            SOUND_SCHEMA_TAG,
        ] {
            assert!(!is_critical_schema_tag(tag));
        }
        for tag in CRITICAL_SCHEMA_TAGS {
            assert!(is_critical_schema_tag(tag));
        }
    }

    #[test]
    fn a_transport_failure_emits_a_bounded_diagnostic_without_changing_state() {
        let state = thermostat_state();
        for purpose in [
            RequestPurpose::Devices,
            RequestPurpose::PubSubPull,
            RequestPurpose::PubSubAck,
            RequestPurpose::Command,
        ] {
            let (next, effects) = codec().reduce(
                &state,
                NestInput::TransportFailed {
                    purpose,
                    message: format!("offline\n{}", "x".repeat(MAX_DIAGNOSTIC_LEN)),
                },
            );
            assert_eq!(next, state);
            assert!(matches!(effects.as_slice(),
                [NestEffect::Diagnostic { code, message }]
                if code == "transport_failed"
                    && message.starts_with(&format!("{purpose} request failed: offline"))
                    && !message.contains('\n')
                    && message.len() == MAX_DIAGNOSTIC_LEN));
        }
    }

    #[test]
    fn diagnostic_messages_are_stripped_and_bounded() {
        let message = format!("{}\u{0000}tail", "x".repeat(MAX_DIAGNOSTIC_LEN + 20));
        let safe = safe_message(&message);
        assert_eq!(safe.len(), MAX_DIAGNOSTIC_LEN);
        assert!(!safe.contains('\u{0000}'));
    }
}
