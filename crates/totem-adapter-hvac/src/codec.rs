//! Pure functional core of the local HVAC and thermal-comfort adapter.
//!
//! The codec is a total, deterministic function of its arguments:
//!
//! ```text
//!   poll:    (state, purpose, bytes)       -> (state, [HvacEffect])
//!   command: (state, key, schema, payload)  -> (state, [HvacEffect])
//!   reply:   (state, plan, bytes)           -> (state, [HvacEffect])
//! ```
//!
//! It holds no socket, opens no file, reads no clock, takes no lock and spawns no task. The shell
//! in [`crate::adapter`] owns every effect: it resolves and checks the LAN address, connects,
//! sends one [`WireRequest`], mounts Things, emits Facts and answers Requests.
//!
//! # Unified device model
//!
//! Midea LAN air conditioners and Venstar local thermostats are reduced to the same
//! [`HvacSnapshot`] before any Totem surface is produced. Nothing above the parser knows which
//! protocol supplied a reading.
//!
//! # Totem surfaces
//!
//! | Key | Emitted | Accepted |
//! | --- | --- | --- |
//! | `climate/0` | `thermostat@1`, `temperature@1`, `humidity@1` | `thermostat@1` |
//! | `comfort/0` | `thermal_comfort@1` | none |
//!
//! `comfort/0` is mounted only once both an indoor temperature and a humidity reading are known;
//! it is removed when either disappears. A fact is emitted only when the value it carries
//! changed, so an unchanged poll produces no bus traffic.
//!
//! # Safety
//!
//! `thermostat@1`, `temperature@1`, `humidity@1` and `thermal_comfort@1` are
//! [`SafetyClass`](totem_adapter_sdk::totem_core::SafetyClass) `Standard` surfaces. The critical
//! tags in [`CRITICAL_SCHEMA_TAGS`] are not projected by this adapter; the shell still refuses to
//! register any of them below `SafetyClass::Critical`, so a future barrier surface cannot be
//! mounted as standard by accident.
//!
//! # Input hardening
//!
//! A key is never built from device text: the only two keys are fixed literals. A target
//! temperature is checked against the protocol range before it can become a command. A device
//! string that reaches a diagnostic is stripped of control characters and truncated.

use std::fmt;

use serde_json::{json, Map, Value};
use totem_adapter_sdk::pure::{SchemaTag, ThingKey};

use crate::comfort::{self, ThermalComfort};
use crate::http::HttpVerb;
use crate::midea::{
    self, MideaCommand, MideaFan, MideaKeys, MideaMode, MideaReply, MideaStatus, MideaVersion,
};
use crate::venstar::{self, VenstarCommand, VenstarInfo, VenstarMode, VenstarUnit};

/// Schema tag of the climate surface.
pub const THERMOSTAT_SCHEMA_TAG: &str = "thermostat@1";

/// Schema tag of an ambient temperature reading.
pub const TEMPERATURE_SCHEMA_TAG: &str = "temperature@1";

/// Schema tag of a relative humidity reading.
pub const HUMIDITY_SCHEMA_TAG: &str = "humidity@1";

/// Schema tag of a derived comfort reading.
pub const THERMAL_COMFORT_SCHEMA_TAG: &str = comfort::THERMAL_COMFORT_SCHEMA_TAG;

/// The single climate key this adapter mounts.
pub const CLIMATE_KEY: &str = "climate/0";

/// The single comfort key this adapter mounts.
pub const COMFORT_KEY: &str = "comfort/0";

/// Schema tags that must be registered at `SafetyClass::Critical` by any host.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &["cover@1", "lock@1", "valve@1", "alarm@1"];

/// Lowest target temperature a command may carry, in Celsius.
pub const MIN_TARGET_CELSIUS: f64 = 16.0;

/// Highest target temperature a command may carry, in Celsius.
pub const MAX_TARGET_CELSIUS: f64 = 30.0;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// The local protocol behind one adapter instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HvacKind {
    /// Midea / MrCool / Carrier LAN air conditioner on TCP 6444.
    #[default]
    MideaAc,
    /// Venstar ColorTouch / Explorer local HTTP controller.
    Venstar,
}

impl HvacKind {
    /// Stable lowercase name, used in adapter names and diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MideaAc => "midea",
            Self::Venstar => "venstar",
        }
    }

    /// The port this protocol normally uses.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::MideaAc => crate::net_policy::DEFAULT_MIDEA_PORT,
            Self::Venstar => crate::net_policy::DEFAULT_VENSTAR_PORT,
        }
    }
}

/// Normalized climate mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HvacMode {
    /// Off.
    #[default]
    Off,
    /// Heating.
    Heat,
    /// Cooling.
    Cool,
    /// Automatic changeover.
    Auto,
    /// Dehumidification.
    Dry,
    /// Fan only.
    Fan,
}

impl HvacMode {
    /// The lowercase wire name used in `thermostat@1`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Heat => "heat",
            Self::Cool => "cool",
            Self::Auto => "auto",
            Self::Dry => "dry",
            Self::Fan => "fan",
        }
    }

    /// Parses a mode name case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "heat" => Some(Self::Heat),
            "cool" => Some(Self::Cool),
            "auto" | "heat_cool" | "heatcool" => Some(Self::Auto),
            "dry" => Some(Self::Dry),
            "fan" | "fan_only" => Some(Self::Fan),
            _ => None,
        }
    }
}

/// Normalized fan speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FanSpeed {
    /// Automatic.
    #[default]
    Auto,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

impl FanSpeed {
    /// The lowercase wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Parses a fan speed case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "low" | "quiet" => Some(Self::Low),
            "medium" | "mid" => Some(Self::Medium),
            "high" | "on" => Some(Self::High),
            _ => None,
        }
    }
}

/// The action the equipment is currently taking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HvacAction {
    /// Not running.
    #[default]
    Off,
    /// Adding heat.
    Heating,
    /// Removing heat.
    Cooling,
    /// Running but at target.
    Idle,
    /// Fan only.
    Fan,
}

impl HvacAction {
    /// The lowercase wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Heating => "heating",
            Self::Cooling => "cooling",
            Self::Idle => "idle",
            Self::Fan => "fan",
        }
    }
}

/// The unified state of one indoor unit.
#[derive(Debug, Clone, PartialEq)]
pub struct ClimateState {
    /// Whether the unit is running.
    pub power: bool,
    /// Current mode.
    pub mode: HvacMode,
    /// Target temperature in Celsius.
    pub target_celsius: f64,
    /// Ambient temperature in Celsius, when known.
    pub current_celsius: Option<f64>,
    /// Relative humidity in percent, when known.
    pub humidity_percent: Option<f64>,
    /// Fan speed.
    pub fan: FanSpeed,
    /// Eco mode.
    pub eco: bool,
    /// Swing.
    pub swing: bool,
    /// Outdoor temperature in Celsius, when known.
    pub outdoor_celsius: Option<f64>,
    /// Away mode (Venstar only, always `false` for Midea).
    pub away: bool,
    /// Schedule enabled (Venstar only).
    pub schedule: bool,
    /// Derived equipment action.
    pub hvac_action: HvacAction,
    /// Heating setpoint in Celsius, when a dual-setpoint controller reports one.
    pub heat_setpoint_celsius: Option<f64>,
    /// Cooling setpoint in Celsius, when a dual-setpoint controller reports one.
    pub cool_setpoint_celsius: Option<f64>,
    /// The controller's temperature unit.
    pub unit: VenstarUnit,
}

impl Default for ClimateState {
    fn default() -> Self {
        Self {
            power: false,
            mode: HvacMode::Off,
            target_celsius: 21.0,
            current_celsius: None,
            humidity_percent: None,
            fan: FanSpeed::Auto,
            eco: false,
            swing: false,
            outdoor_celsius: None,
            away: false,
            schedule: false,
            hvac_action: HvacAction::Off,
            heat_setpoint_celsius: None,
            cool_setpoint_celsius: None,
            unit: VenstarUnit::Fahrenheit,
        }
    }
}

/// A partial report from a device, before it is merged with the previous state.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HvacSnapshot {
    /// Reported mode.
    pub mode: Option<HvacMode>,
    /// Reported power.
    pub power: Option<bool>,
    /// Reported target in Celsius.
    pub target_celsius: Option<f64>,
    /// Reported ambient temperature.
    pub current_celsius: Option<f64>,
    /// Reported humidity.
    pub humidity_percent: Option<f64>,
    /// Reported fan speed.
    pub fan: Option<FanSpeed>,
    /// Reported eco flag.
    pub eco: Option<bool>,
    /// Reported swing flag.
    pub swing: Option<bool>,
    /// Reported outdoor temperature.
    pub outdoor_celsius: Option<f64>,
    /// Reported away flag.
    pub away: Option<bool>,
    /// Reported schedule flag.
    pub schedule: Option<bool>,
    /// Reported heating setpoint.
    pub heat_setpoint_celsius: Option<f64>,
    /// Reported cooling setpoint.
    pub cool_setpoint_celsius: Option<f64>,
    /// Reported temperature unit.
    pub unit: Option<VenstarUnit>,
    /// Reported model, sanitized for display only.
    pub model: Option<String>,
    /// Whether this is a complete report, so a missing sensor clears a previous reading rather
    /// than leaving it stale.
    pub complete: bool,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HvacState {
    /// Whether at least one poll has been folded in.
    pub polled: bool,
    /// Device model, sanitized for display only.
    pub model: Option<String>,
    /// The merged climate state.
    pub climate: Option<ClimateState>,
    /// The latest derived comfort reading.
    pub comfort: Option<ThermalComfort>,
    /// Whether the climate Thing was mounted.
    pub climate_mounted: bool,
    /// Whether the comfort Thing was mounted.
    pub comfort_mounted: bool,
}

/// Why a wire request is being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPurpose {
    /// Read the device state.
    Status,
    /// Perform a command.
    Command,
}

/// One request the shell must transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireRequest {
    /// A complete Midea TCP frame.
    Midea {
        /// Why it is being sent.
        purpose: RequestPurpose,
        /// The framed bytes.
        frame: Vec<u8>,
    },
    /// One HTTP request; the shell supplies the host header and the socket.
    Http {
        /// Why it is being sent.
        purpose: RequestPurpose,
        /// Method.
        verb: HttpVerb,
        /// Path.
        path: String,
        /// Body, when the method carries one.
        body: Option<String>,
    },
}

impl WireRequest {
    /// The purpose recorded on the request.
    #[must_use]
    pub fn purpose(&self) -> RequestPurpose {
        match self {
            Self::Midea { purpose, .. } | Self::Http { purpose, .. } => *purpose,
        }
    }
}

/// The state change a command requests.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ClimatePatch {
    /// Requested power.
    pub power: Option<bool>,
    /// Requested mode.
    pub mode: Option<HvacMode>,
    /// Requested target in Celsius.
    pub target_celsius: Option<f64>,
    /// Requested fan speed.
    pub fan: Option<FanSpeed>,
    /// Requested eco flag.
    pub eco: Option<bool>,
    /// Requested swing flag.
    pub swing: Option<bool>,
    /// Requested away flag.
    pub away: Option<bool>,
}

/// A command the codec has encoded and the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandPlan {
    /// The climate key the command targets.
    pub key: ThingKey,
    /// The schema the command arrived under.
    pub schema: SchemaTag,
    /// The request to send.
    pub request: WireRequest,
    /// The state change to apply once the device acknowledges it.
    pub patch: ClimatePatch,
    /// The normalized payload to answer the Request with.
    pub response: Value,
}

/// One input the shell hands to the codec.
#[derive(Debug, Clone, PartialEq)]
pub enum HvacInput {
    /// A poll reply arrived.
    Poll {
        /// Which poll produced the body.
        purpose: RequestPurpose,
        /// The raw frame or HTTP body.
        body: Vec<u8>,
    },
    /// A Totem Request arrived.
    Command {
        /// The target key.
        key: ThingKey,
        /// The request schema.
        schema: SchemaTag,
        /// The request payload.
        payload: Value,
    },
    /// The device answered a command.
    CommandReply {
        /// The plan that produced the request.
        plan: CommandPlan,
        /// The raw frame or HTTP body.
        body: Vec<u8>,
    },
    /// The transport could not complete a request.
    TransportFailed {
        /// Which request failed.
        purpose: RequestPurpose,
        /// A sanitized description.
        message: String,
    },
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum HvacEffect {
    /// Mount a thing at this key.
    MountThing {
        /// The key, relative to the adapter's owned prefix.
        key: ThingKey,
        /// Schemas the thing emits.
        emitted: Vec<SchemaTag>,
        /// Schemas the thing accepts.
        accepted: Vec<SchemaTag>,
    },
    /// Emit a Fact on an already mounted thing.
    EmitFact {
        /// The key.
        key: ThingKey,
        /// The schema of the payload.
        schema: SchemaTag,
        /// The payload.
        payload: Value,
    },
    /// The codec no longer owns this key.
    RemoveThing {
        /// The key.
        key: ThingKey,
    },
    /// Send one request.
    SendRequest {
        /// The plan describing the request.
        plan: CommandPlan,
    },
    /// Answer the Request that produced a command.
    Respond {
        /// The key.
        key: ThingKey,
        /// The schema to answer under.
        schema: SchemaTag,
        /// The payload.
        payload: Value,
    },
    /// Refuse a Request.
    Rejected {
        /// A stable machine-readable code.
        code: &'static str,
        /// A sanitized human-readable reason.
        message: String,
    },
    /// Report something the operator should know about.
    Diagnostic {
        /// A stable machine-readable code.
        code: &'static str,
        /// A sanitized human-readable message.
        message: String,
    },
}

/// The pure codec for one indoor unit.
#[derive(Debug, Clone)]
pub struct HvacCodec {
    kind: HvacKind,
    midea_version: MideaVersion,
    keys: Option<MideaKeys>,
    preferred_unit: VenstarUnit,
}

impl HvacCodec {
    /// A codec for a Midea LAN unit.
    #[must_use]
    pub fn midea(version: MideaVersion) -> Self {
        Self {
            kind: HvacKind::MideaAc,
            midea_version: version,
            keys: None,
            preferred_unit: VenstarUnit::Fahrenheit,
        }
    }

    /// A codec for a Venstar local controller.
    #[must_use]
    pub fn venstar() -> Self {
        Self {
            kind: HvacKind::Venstar,
            midea_version: MideaVersion::V3,
            keys: None,
            preferred_unit: VenstarUnit::Fahrenheit,
        }
    }

    /// Adds the token/key pair a v2 Midea unit needs.
    #[must_use]
    pub fn with_midea_keys(mut self, keys: MideaKeys) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Forces the unit used when a Venstar controller has not reported one yet.
    #[must_use]
    pub fn with_venstar_unit(mut self, unit: VenstarUnit) -> Self {
        self.preferred_unit = unit;
        self
    }

    /// The protocol this codec speaks.
    #[must_use]
    pub fn kind(&self) -> HvacKind {
        self.kind
    }

    /// The Midea protocol version.
    #[must_use]
    pub fn midea_version(&self) -> MideaVersion {
        self.midea_version
    }

    /// Whether a v2 Midea codec has the key pair it needs.
    #[must_use]
    pub fn credentials_ready(&self) -> bool {
        self.kind != HvacKind::MideaAc
            || self.midea_version != MideaVersion::V2
            || self.keys.is_some()
    }

    /// The requests one poll should send.
    #[must_use]
    pub fn poll_requests(&self, _state: &HvacState) -> Vec<WireRequest> {
        match self.kind {
            HvacKind::MideaAc => match midea::build_query(self.midea_version, self.keys.as_ref()) {
                Ok(frame) => vec![WireRequest::Midea {
                    purpose: RequestPurpose::Status,
                    frame,
                }],
                Err(_) => Vec::new(),
            },
            HvacKind::Venstar => vec![WireRequest::Http {
                purpose: RequestPurpose::Status,
                verb: HttpVerb::Get,
                path: venstar::INFO_PATH.to_string(),
                body: None,
            }],
        }
    }

    /// The unit the person entered, mounted before it answers so it is listed at once: a
    /// thermostat with its temperature and humidity. The comfort reading follows when it answers.
    #[must_use]
    pub fn entered_mounts(&self) -> Vec<HvacEffect> {
        vec![HvacEffect::MountThing {
            key: climate_key(),
            emitted: vec![
                tag(THERMOSTAT_SCHEMA_TAG),
                tag(TEMPERATURE_SCHEMA_TAG),
                tag(HUMIDITY_SCHEMA_TAG),
            ],
            accepted: vec![tag(THERMOSTAT_SCHEMA_TAG)],
        }]
    }

    /// What the unit answered as, in one sentence starting with "It", when it answered but not
    /// as the type it was entered as.
    #[must_use]
    pub fn answered_otherwise(&self, state: &HvacState) -> Option<String> {
        let entered = match self.kind {
            HvacKind::Venstar => "a Venstar thermostat",
            HvacKind::MideaAc => "a Midea air conditioner",
        };
        (state.polled && state.climate.is_none()).then(|| {
            format!("It answered, but not as {entered}: check its type in the integration's settings")
        })
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(&self, state: &HvacState, input: HvacInput) -> (HvacState, Vec<HvacEffect>) {
        match input {
            HvacInput::Poll { purpose, body } => self.fold_poll(state, purpose, &body),
            HvacInput::Command {
                key,
                schema,
                payload,
            } => self.fold_command(state, &key, &schema, &payload),
            HvacInput::CommandReply { plan, body } => self.fold_reply(state, &plan, &body),
            HvacInput::TransportFailed { purpose, message } => (
                state.clone(),
                vec![HvacEffect::Diagnostic {
                    code: transport_failure_code(purpose),
                    message: midea::sanitize_text(&message),
                }],
            ),
        }
    }

    fn fold_poll(
        &self,
        state: &HvacState,
        purpose: RequestPurpose,
        body: &[u8],
    ) -> (HvacState, Vec<HvacEffect>) {
        let mut next = state.clone();
        next.polled = true;
        if purpose != RequestPurpose::Status {
            return (
                next,
                vec![HvacEffect::Diagnostic {
                    code: "unexpected_poll_purpose",
                    message: "a command reply is not a poll".to_string(),
                }],
            );
        }
        match self.parse_status(body) {
            Ok(snapshot) => {
                let effects = self.apply_snapshot(state, &mut next, snapshot);
                (next, effects)
            }
            Err(message) => (
                next,
                vec![HvacEffect::Diagnostic {
                    code: "status_unusable",
                    message: midea::sanitize_text(&message),
                }],
            ),
        }
    }

    fn parse_status(&self, body: &[u8]) -> Result<HvacSnapshot, String> {
        match self.kind {
            HvacKind::MideaAc => {
                let reply = midea::parse_reply(self.midea_version, body, self.keys.as_ref())
                    .map_err(|err| err.to_string())?;
                match reply {
                    MideaReply::Status(status) => Ok(snapshot_from_midea(&status)),
                    MideaReply::Ack { .. } => {
                        Err("a command acknowledgement arrived during a status poll".to_string())
                    }
                }
            }
            HvacKind::Venstar => venstar::parse_info(body)
                .map(|info| snapshot_from_venstar(&info))
                .map_err(|err| err.to_string()),
        }
    }

    fn apply_snapshot(
        &self,
        previous: &HvacState,
        next: &mut HvacState,
        snapshot: HvacSnapshot,
    ) -> Vec<HvacEffect> {
        let mut effects = Vec::new();
        let prior = previous.climate.as_ref();
        let merged = merge_snapshot(prior, &snapshot);

        if !next.climate_mounted || prior.is_none() {
            next.climate_mounted = true;
            effects.push(HvacEffect::MountThing {
                key: climate_key(),
                emitted: vec![
                    tag(THERMOSTAT_SCHEMA_TAG),
                    tag(TEMPERATURE_SCHEMA_TAG),
                    tag(HUMIDITY_SCHEMA_TAG),
                ],
                accepted: vec![tag(THERMOSTAT_SCHEMA_TAG)],
            });
        }

        if prior != Some(&merged) {
            effects.push(HvacEffect::EmitFact {
                key: climate_key(),
                schema: tag(THERMOSTAT_SCHEMA_TAG),
                payload: thermostat_payload(&merged),
            });
        }

        let prior_temperature = prior.and_then(|state| state.current_celsius);
        if let Some(temperature) = merged.current_celsius {
            if prior_temperature != Some(temperature) {
                effects.push(HvacEffect::EmitFact {
                    key: climate_key(),
                    schema: tag(TEMPERATURE_SCHEMA_TAG),
                    payload: json!({ "celsius": round1(temperature) }),
                });
            }
        }

        let prior_humidity = prior.and_then(|state| state.humidity_percent);
        if let Some(humidity) = merged.humidity_percent {
            if prior_humidity != Some(humidity) {
                effects.push(HvacEffect::EmitFact {
                    key: climate_key(),
                    schema: tag(HUMIDITY_SCHEMA_TAG),
                    payload: json!({ "percent": round1(humidity) }),
                });
            }
        }

        let comfort = merged
            .current_celsius
            .zip(merged.humidity_percent)
            .and_then(|(temperature, humidity)| comfort::compute(temperature, humidity).ok());

        match &comfort {
            Some(reading) => {
                if !next.comfort_mounted {
                    next.comfort_mounted = true;
                    effects.push(HvacEffect::MountThing {
                        key: comfort_key(),
                        emitted: vec![tag(THERMAL_COMFORT_SCHEMA_TAG)],
                        accepted: Vec::new(),
                    });
                }
                if previous.comfort.as_ref() != Some(reading) {
                    effects.push(HvacEffect::EmitFact {
                        key: comfort_key(),
                        schema: tag(THERMAL_COMFORT_SCHEMA_TAG),
                        payload: reading.to_payload(),
                    });
                }
            }
            None => {
                if next.comfort_mounted {
                    next.comfort_mounted = false;
                    effects.push(HvacEffect::RemoveThing { key: comfort_key() });
                }
            }
        }

        next.climate = Some(merged);
        next.comfort = comfort;
        if snapshot.model.is_some() {
            next.model = snapshot.model;
        }
        effects
    }

    fn fold_command(
        &self,
        state: &HvacState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
    ) -> (HvacState, Vec<HvacEffect>) {
        if *key != climate_key() {
            return reject(
                state,
                "unknown_thing",
                format!("{key} is not the climate key"),
            );
        }
        if schema.as_str() != THERMOSTAT_SCHEMA_TAG {
            return reject(
                state,
                "unsupported_schema",
                format!("{key} does not accept {}", schema.as_str()),
            );
        }
        let Some(current) = state.climate.as_ref() else {
            return reject(
                state,
                "unknown_state",
                "the device has not reported a state yet".to_string(),
            );
        };
        let patch = match parse_command_payload(payload) {
            Ok(patch) => patch,
            Err(message) => return reject(state, "invalid_payload", message),
        };
        let updated = match apply_patch(current, &patch) {
            Ok(updated) => updated,
            Err(message) => return reject(state, "invalid_payload", message),
        };
        let request = match self.build_request(state, &updated, &patch) {
            Ok(request) => request,
            Err(message) => return reject(state, "encode_failed", message),
        };
        let plan = CommandPlan {
            key: key.clone(),
            schema: schema.clone(),
            request,
            patch,
            response: thermostat_payload(&updated),
        };
        (state.clone(), vec![HvacEffect::SendRequest { plan }])
    }

    fn build_request(
        &self,
        state: &HvacState,
        next: &ClimateState,
        patch: &ClimatePatch,
    ) -> Result<WireRequest, String> {
        match self.kind {
            HvacKind::MideaAc => {
                let command = MideaCommand {
                    power: next.power,
                    mode: midea_mode(next.mode),
                    fan: midea_fan(next.fan),
                    target_celsius: next.target_celsius,
                    eco: next.eco,
                    swing: next.swing,
                };
                let frame = midea::build_control(self.midea_version, &command, self.keys.as_ref())
                    .map_err(|err| err.to_string())?;
                Ok(WireRequest::Midea {
                    purpose: RequestPurpose::Command,
                    frame,
                })
            }
            HvacKind::Venstar => {
                let unit = state
                    .climate
                    .as_ref()
                    .map(|climate| climate.unit)
                    .unwrap_or(self.preferred_unit);
                let (heat, cool) = venstar_setpoints(next);
                let command = VenstarCommand {
                    mode: venstar_mode(next.mode),
                    heat_setpoint_celsius: heat,
                    cool_setpoint_celsius: cool,
                    fan_on: next.fan != FanSpeed::Auto,
                    away: patch.away.unwrap_or(next.away),
                    schedule: next.schedule,
                };
                let body = venstar::control_body(&command, unit).map_err(|err| err.to_string())?;
                Ok(WireRequest::Http {
                    purpose: RequestPurpose::Command,
                    verb: HttpVerb::Post,
                    path: venstar::CONTROL_PATH.to_string(),
                    body: Some(body),
                })
            }
        }
    }

    fn fold_reply(
        &self,
        state: &HvacState,
        plan: &CommandPlan,
        body: &[u8],
    ) -> (HvacState, Vec<HvacEffect>) {
        let mut next = state.clone();
        match self.kind {
            HvacKind::MideaAc => {
                match midea::parse_reply(self.midea_version, body, self.keys.as_ref()) {
                    Ok(MideaReply::Status(status)) => {
                        let mut effects =
                            self.apply_snapshot(state, &mut next, snapshot_from_midea(&status));
                        effects.push(respond(plan, next.climate.as_ref()));
                        (next, effects)
                    }
                    Ok(MideaReply::Ack { ok: true }) => {
                        match self.apply_acknowledged_patch(state, &mut next, plan) {
                            Ok(mut effects) => {
                                effects.push(respond(plan, next.climate.as_ref()));
                                (next, effects)
                            }
                            Err(message) => reject(state, "invalid_payload", message),
                        }
                    }
                    Ok(MideaReply::Ack { ok: false }) => reject(
                        state,
                        "device_rejected",
                        "the air conditioner refused the command".to_string(),
                    ),
                    Err(err) => reject(state, "device_reply_unusable", err.to_string()),
                }
            }
            HvacKind::Venstar => match venstar::parse_control_reply(body) {
                Ok(venstar::VenstarControlReply::Accepted) => {
                    match self.apply_acknowledged_patch(state, &mut next, plan) {
                        Ok(mut effects) => {
                            effects.push(respond(plan, next.climate.as_ref()));
                            (next, effects)
                        }
                        Err(message) => reject(state, "invalid_payload", message),
                    }
                }
                Ok(venstar::VenstarControlReply::Info(info)) => {
                    let mut effects =
                        self.apply_snapshot(state, &mut next, snapshot_from_venstar(&info));
                    effects.push(respond(plan, next.climate.as_ref()));
                    (next, effects)
                }
                Err(venstar::VenstarError::DeviceRejected) => reject(
                    state,
                    "device_rejected",
                    "the thermostat refused the command".to_string(),
                ),
                Err(err) => reject(state, "device_reply_unusable", err.to_string()),
            },
        }
    }

    fn apply_acknowledged_patch(
        &self,
        state: &HvacState,
        next: &mut HvacState,
        plan: &CommandPlan,
    ) -> Result<Vec<HvacEffect>, String> {
        let Some(current) = state.climate.as_ref() else {
            return Err("the device has not reported a state yet".to_string());
        };
        let updated = apply_patch(current, &plan.patch)?;
        let mut effects = vec![HvacEffect::EmitFact {
            key: climate_key(),
            schema: tag(THERMOSTAT_SCHEMA_TAG),
            payload: thermostat_payload(&updated),
        }];
        next.climate = Some(updated);
        if let Some(reading) = next.comfort.as_ref() {
            effects.push(HvacEffect::EmitFact {
                key: comfort_key(),
                schema: tag(THERMAL_COMFORT_SCHEMA_TAG),
                payload: reading.to_payload(),
            });
        }
        Ok(effects)
    }
}

fn respond(plan: &CommandPlan, climate: Option<&ClimateState>) -> HvacEffect {
    HvacEffect::Respond {
        key: plan.key.clone(),
        schema: plan.schema.clone(),
        payload: climate
            .map(thermostat_payload)
            .unwrap_or_else(|| plan.response.clone()),
    }
}

fn reject(state: &HvacState, code: &'static str, message: String) -> (HvacState, Vec<HvacEffect>) {
    (
        state.clone(),
        vec![HvacEffect::Rejected {
            code,
            message: midea::sanitize_text(&message),
        }],
    )
}

fn transport_failure_code(purpose: RequestPurpose) -> &'static str {
    match purpose {
        RequestPurpose::Status => "poll_failed",
        RequestPurpose::Command => "command_failed",
    }
}

fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("static schema tag is valid")
}

/// The climate thing key.
#[must_use]
pub fn climate_key() -> ThingKey {
    ThingKey::new(CLIMATE_KEY).expect("static climate key is valid")
}

/// The comfort thing key.
#[must_use]
pub fn comfort_key() -> ThingKey {
    ThingKey::new(COMFORT_KEY).expect("static comfort key is valid")
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn midea_mode(mode: HvacMode) -> MideaMode {
    match mode {
        HvacMode::Cool => MideaMode::Cool,
        HvacMode::Dry => MideaMode::Dry,
        HvacMode::Heat => MideaMode::Heat,
        HvacMode::Fan => MideaMode::Fan,
        HvacMode::Auto | HvacMode::Off => MideaMode::Auto,
    }
}

fn midea_fan(fan: FanSpeed) -> MideaFan {
    match fan {
        FanSpeed::Auto => MideaFan::Auto,
        FanSpeed::Low => MideaFan::Low,
        FanSpeed::Medium => MideaFan::Medium,
        FanSpeed::High => MideaFan::High,
    }
}

fn venstar_mode(mode: HvacMode) -> VenstarMode {
    match mode {
        HvacMode::Heat => VenstarMode::Heat,
        HvacMode::Cool => VenstarMode::Cool,
        HvacMode::Auto => VenstarMode::Auto,
        HvacMode::Off | HvacMode::Dry | HvacMode::Fan => VenstarMode::Off,
    }
}

fn snapshot_from_midea(status: &MideaStatus) -> HvacSnapshot {
    HvacSnapshot {
        mode: Some(if status.power {
            match status.mode {
                MideaMode::Auto => HvacMode::Auto,
                MideaMode::Cool => HvacMode::Cool,
                MideaMode::Dry => HvacMode::Dry,
                MideaMode::Heat => HvacMode::Heat,
                MideaMode::Fan => HvacMode::Fan,
            }
        } else {
            HvacMode::Off
        }),
        power: Some(status.power),
        target_celsius: Some(status.target_celsius),
        current_celsius: status.indoor_celsius,
        humidity_percent: status.humidity_percent,
        fan: Some(match status.fan {
            MideaFan::Auto => FanSpeed::Auto,
            MideaFan::Low => FanSpeed::Low,
            MideaFan::Medium => FanSpeed::Medium,
            MideaFan::High => FanSpeed::High,
        }),
        eco: Some(status.eco),
        swing: Some(status.swing),
        outdoor_celsius: status.outdoor_celsius,
        away: Some(false),
        schedule: Some(false),
        heat_setpoint_celsius: None,
        cool_setpoint_celsius: None,
        unit: None,
        model: None,
        complete: true,
    }
}

fn snapshot_from_venstar(info: &VenstarInfo) -> HvacSnapshot {
    HvacSnapshot {
        mode: Some(match info.mode {
            VenstarMode::Off => HvacMode::Off,
            VenstarMode::Heat => HvacMode::Heat,
            VenstarMode::Cool => HvacMode::Cool,
            VenstarMode::Auto => HvacMode::Auto,
        }),
        power: Some(info.mode != VenstarMode::Off),
        target_celsius: Some(info.target_celsius()),
        current_celsius: info.ambient_celsius,
        humidity_percent: info.humidity_percent,
        fan: Some(if info.fan_on {
            FanSpeed::High
        } else {
            FanSpeed::Auto
        }),
        eco: Some(false),
        swing: Some(false),
        outdoor_celsius: None,
        away: Some(info.away),
        schedule: Some(info.schedule),
        heat_setpoint_celsius: Some(info.heat_setpoint_celsius),
        cool_setpoint_celsius: Some(info.cool_setpoint_celsius),
        unit: Some(info.unit),
        model: None,
        complete: true,
    }
}

fn merge_snapshot(prior: Option<&ClimateState>, snapshot: &HvacSnapshot) -> ClimateState {
    let mut merged = prior.cloned().unwrap_or_default();

    let mut mode = snapshot.mode.unwrap_or(merged.mode);
    let mut power = snapshot.power.unwrap_or(merged.power);
    if let Some(reported) = snapshot.mode {
        match reported {
            HvacMode::Off => power = false,
            _ => power = true,
        }
    }
    if let Some(reported) = snapshot.power {
        if reported {
            if mode == HvacMode::Off {
                mode = HvacMode::Heat;
            }
        } else {
            mode = HvacMode::Off;
        }
    }
    if !power {
        mode = HvacMode::Off;
    }
    merged.power = power && mode != HvacMode::Off;
    merged.mode = if merged.power { mode } else { HvacMode::Off };

    if let Some(target) = snapshot.target_celsius {
        if target.is_finite() {
            merged.target_celsius = target;
        }
    }
    if !merged.target_celsius.is_finite() {
        merged.target_celsius = 21.0;
    }

    if snapshot.complete {
        merged.current_celsius = snapshot.current_celsius;
        merged.humidity_percent = snapshot.humidity_percent;
        merged.outdoor_celsius = snapshot.outdoor_celsius;
    } else {
        merged.current_celsius = snapshot.current_celsius.or(merged.current_celsius);
        merged.humidity_percent = snapshot.humidity_percent.or(merged.humidity_percent);
        merged.outdoor_celsius = snapshot.outdoor_celsius.or(merged.outdoor_celsius);
    }
    merged.fan = snapshot.fan.unwrap_or(merged.fan);
    merged.eco = snapshot.eco.unwrap_or(merged.eco);
    merged.swing = snapshot.swing.unwrap_or(merged.swing);
    merged.away = snapshot.away.unwrap_or(merged.away);
    merged.schedule = snapshot.schedule.unwrap_or(merged.schedule);
    merged.heat_setpoint_celsius = snapshot
        .heat_setpoint_celsius
        .or(merged.heat_setpoint_celsius);
    merged.cool_setpoint_celsius = snapshot
        .cool_setpoint_celsius
        .or(merged.cool_setpoint_celsius);
    merged.unit = snapshot.unit.unwrap_or(merged.unit);
    merged.hvac_action = derive_action(&merged);
    merged
}

fn derive_action(climate: &ClimateState) -> HvacAction {
    if !climate.power || climate.mode == HvacMode::Off {
        return HvacAction::Off;
    }
    let Some(current) = climate.current_celsius else {
        return HvacAction::Idle;
    };
    match climate.mode {
        HvacMode::Heat => {
            if current < climate.target_celsius - 0.25 {
                HvacAction::Heating
            } else {
                HvacAction::Idle
            }
        }
        HvacMode::Cool => {
            if current > climate.target_celsius + 0.25 {
                HvacAction::Cooling
            } else {
                HvacAction::Idle
            }
        }
        HvacMode::Auto => {
            if current < climate.target_celsius - 0.5 {
                HvacAction::Heating
            } else if current > climate.target_celsius + 0.5 {
                HvacAction::Cooling
            } else {
                HvacAction::Idle
            }
        }
        HvacMode::Fan => HvacAction::Fan,
        HvacMode::Dry | HvacMode::Off => HvacAction::Idle,
    }
}

fn thermostat_payload(climate: &ClimateState) -> Value {
    let mut map = Map::new();
    map.insert("mode".to_string(), json!(climate.mode.as_str()));
    map.insert(
        "target_celsius".to_string(),
        json!(round1(climate.target_celsius)),
    );
    if let Some(current) = climate.current_celsius {
        map.insert("current_celsius".to_string(), json!(round1(current)));
    }
    if let Some(outdoor) = climate.outdoor_celsius {
        map.insert("outdoor_celsius".to_string(), json!(round1(outdoor)));
    }
    map.insert(
        "hvac_action".to_string(),
        json!(climate.hvac_action.as_str()),
    );
    map.insert("fan_mode".to_string(), json!(climate.fan.as_str()));
    map.insert("eco".to_string(), json!(climate.eco));
    map.insert("swing".to_string(), json!(climate.swing));
    map.insert("away".to_string(), json!(climate.away));
    map.insert("schedule".to_string(), json!(climate.schedule));
    Value::Object(map)
}

/// Parses a `thermostat@1` command payload.
///
/// Unknown keys are ignored so a flow can carry extra metadata, but at least one controllable
/// field must be present. A target outside `16.0..=30.0 °C` is refused rather than clamped, and
/// a contradictory power/mode pair is refused rather than resolved silently.
///
/// # Errors
///
/// A human-readable reason suitable for a `Rejected` effect.
pub fn parse_command_payload(payload: &Value) -> Result<ClimatePatch, String> {
    let object = payload
        .as_object()
        .ok_or_else(|| "thermostat payload must be a JSON object".to_string())?;
    let mut patch = ClimatePatch::default();

    if let Some(value) = object.get("mode") {
        let text = value
            .as_str()
            .ok_or_else(|| "mode must be a string".to_string())?;
        patch.mode =
            Some(HvacMode::parse(text).ok_or_else(|| format!("unsupported mode {text:?}"))?);
    }
    if let Some(value) = object.get("power") {
        patch.power = Some(
            value
                .as_bool()
                .ok_or_else(|| "power must be a boolean".to_string())?,
        );
    }
    if let Some(value) = object
        .get("target_celsius")
        .or_else(|| object.get("target"))
    {
        let target = value
            .as_f64()
            .ok_or_else(|| "target_celsius must be a number".to_string())?;
        if !target.is_finite() || !(MIN_TARGET_CELSIUS..=MAX_TARGET_CELSIUS).contains(&target) {
            return Err(format!(
                "target_celsius must be between {MIN_TARGET_CELSIUS} and {MAX_TARGET_CELSIUS}"
            ));
        }
        patch.target_celsius = Some((target * 2.0).round() / 2.0);
    }
    if let Some(value) = object.get("fan_mode").or_else(|| object.get("fan_speed")) {
        let text = value
            .as_str()
            .ok_or_else(|| "fan_mode must be a string".to_string())?;
        patch.fan =
            Some(FanSpeed::parse(text).ok_or_else(|| format!("unsupported fan_mode {text:?}"))?);
    }
    for (key, slot) in [
        ("eco", &mut patch.eco),
        ("swing", &mut patch.swing),
        ("away", &mut patch.away),
    ] {
        if let Some(value) = object.get(key) {
            *slot = Some(
                value
                    .as_bool()
                    .ok_or_else(|| format!("{key} must be a boolean"))?,
            );
        }
    }

    if patch.mode == Some(HvacMode::Off) && patch.power == Some(true) {
        return Err("mode off contradicts power true".to_string());
    }
    if patch.mode.is_some_and(|mode| mode != HvacMode::Off) && patch.power == Some(false) {
        return Err("a running mode contradicts power false".to_string());
    }
    if patch == ClimatePatch::default() {
        return Err("command carries no recognized field".to_string());
    }
    Ok(patch)
}

fn apply_patch(current: &ClimateState, patch: &ClimatePatch) -> Result<ClimateState, String> {
    let mut next = current.clone();

    if let Some(mode) = patch.mode {
        match mode {
            HvacMode::Off => {
                next.power = false;
                next.mode = HvacMode::Off;
            }
            other => {
                next.power = true;
                next.mode = other;
            }
        }
    }
    if let Some(power) = patch.power {
        if power {
            if next.mode == HvacMode::Off {
                next.mode = HvacMode::Heat;
            }
            next.power = true;
        } else {
            next.power = false;
            next.mode = HvacMode::Off;
        }
    }
    if !next.power {
        next.mode = HvacMode::Off;
    }

    if let Some(target) = patch.target_celsius {
        if !target.is_finite() || !(MIN_TARGET_CELSIUS..=MAX_TARGET_CELSIUS).contains(&target) {
            return Err(format!(
                "target_celsius must be between {MIN_TARGET_CELSIUS} and {MAX_TARGET_CELSIUS}"
            ));
        }
        next.target_celsius = (target * 2.0).round() / 2.0;
    }
    if let Some(fan) = patch.fan {
        next.fan = fan;
    }
    if let Some(eco) = patch.eco {
        next.eco = eco;
    }
    if let Some(swing) = patch.swing {
        next.swing = swing;
    }
    if let Some(away) = patch.away {
        next.away = away;
    }

    match next.mode {
        HvacMode::Heat => {
            next.heat_setpoint_celsius = Some(next.target_celsius);
            let cool = next
                .cool_setpoint_celsius
                .unwrap_or(next.target_celsius + 1.0)
                .max(next.target_celsius + 1.0);
            next.cool_setpoint_celsius = Some(cool);
        }
        HvacMode::Cool => {
            next.cool_setpoint_celsius = Some(next.target_celsius);
            let heat = next
                .heat_setpoint_celsius
                .unwrap_or(next.target_celsius - 1.0)
                .min(next.target_celsius - 1.0);
            next.heat_setpoint_celsius = Some(heat);
        }
        HvacMode::Auto => {
            next.heat_setpoint_celsius = Some(next.target_celsius - 1.0);
            next.cool_setpoint_celsius = Some(next.target_celsius + 1.0);
        }
        HvacMode::Off | HvacMode::Dry | HvacMode::Fan => {}
    }

    next.hvac_action = derive_action(&next);
    Ok(next)
}

fn venstar_setpoints(climate: &ClimateState) -> (f64, f64) {
    let heat = climate
        .heat_setpoint_celsius
        .unwrap_or(climate.target_celsius - 1.0);
    let cool = climate
        .cool_setpoint_celsius
        .unwrap_or(climate.target_celsius + 1.0);
    (heat, cool)
}

impl fmt::Display for HvacKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midea::MideaKeys;

    fn keys(seed: u8) -> MideaKeys {
        MideaKeys::new([seed; 16], [seed.wrapping_add(1); 16])
    }

    fn status_frame(seed: Option<u8>) -> Vec<u8> {
        let status = MideaStatus {
            power: true,
            mode: MideaMode::Cool,
            fan: MideaFan::Medium,
            target_celsius: 22.0,
            eco: true,
            swing: true,
            indoor_celsius: Some(24.0),
            outdoor_celsius: Some(30.0),
            humidity_percent: Some(60.0),
        };
        let key = seed.map(keys);
        let version = if key.is_some() {
            MideaVersion::V2
        } else {
            MideaVersion::V3
        };
        midea::build_status_frame(version, &status, key.as_ref()).unwrap()
    }

    fn codec(seed: Option<u8>) -> HvacCodec {
        match seed {
            Some(seed) => HvacCodec::midea(MideaVersion::V2).with_midea_keys(keys(seed)),
            None => HvacCodec::midea(MideaVersion::V3),
        }
    }

    fn poll(
        codec: &HvacCodec,
        state: &HvacState,
        seed: Option<u8>,
    ) -> (HvacState, Vec<HvacEffect>) {
        codec.reduce(
            state,
            HvacInput::Poll {
                purpose: RequestPurpose::Status,
                body: status_frame(seed),
            },
        )
    }

    #[test]
    fn a_first_poll_mounts_both_things_and_emits_every_fact() {
        let codec = codec(None);
        let (state, effects) = poll(&codec, &HvacState::default(), None);
        assert!(state.polled);
        assert!(state.climate_mounted);
        assert!(state.comfort_mounted);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            HvacEffect::MountThing { key, .. } if key.as_str() == CLIMATE_KEY
        )));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            HvacEffect::MountThing { key, .. } if key.as_str() == COMFORT_KEY
        )));
        for schema in [
            THERMOSTAT_SCHEMA_TAG,
            TEMPERATURE_SCHEMA_TAG,
            HUMIDITY_SCHEMA_TAG,
            THERMAL_COMFORT_SCHEMA_TAG,
        ] {
            assert!(
                effects.iter().any(|effect| matches!(
                    effect,
                    HvacEffect::EmitFact { schema: emitted, .. } if emitted.as_str() == schema
                )),
                "{schema} must be emitted"
            );
        }
        let climate = state.climate.unwrap();
        assert_eq!(climate.mode, HvacMode::Cool);
        assert_eq!(climate.hvac_action, HvacAction::Cooling);
        assert_eq!(climate.target_celsius, 22.0);
    }

    #[test]
    fn a_repeated_identical_poll_emits_no_facts() {
        let codec = codec(None);
        let (state, _) = poll(&codec, &HvacState::default(), None);
        let (_, effects) = poll(&codec, &state, None);
        assert!(
            effects.is_empty(),
            "an unchanged poll must produce no effects: {effects:?}"
        );
    }

    #[test]
    fn v2_needs_and_uses_the_token_key_pair() {
        let codec = codec(Some(0x21));
        assert!(codec.credentials_ready());
        let (state, effects) = poll(&codec, &HvacState::default(), Some(0x21));
        assert!(state.climate.is_some());
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, HvacEffect::EmitFact { .. })));

        let wrong = HvacCodec::midea(MideaVersion::V2).with_midea_keys(keys(0x22));
        let (_, effects) = poll(&wrong, &HvacState::default(), Some(0x21));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            HvacEffect::Diagnostic { code, .. } if *code == "status_unusable"
        )));
        assert!(!HvacCodec::midea(MideaVersion::V2).credentials_ready());
    }

    #[test]
    fn a_command_plans_a_frame_and_mounts_no_new_thing() {
        let codec = codec(None);
        let (state, _) = poll(&codec, &HvacState::default(), None);
        let (_, effects) = codec.reduce(
            &state,
            HvacInput::Command {
                key: climate_key(),
                schema: tag(THERMOSTAT_SCHEMA_TAG),
                payload: json!({ "mode": "heat", "target_celsius": 21.5 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                HvacEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a request is planned");
        let WireRequest::Midea { frame, .. } = &plan.request else {
            panic!("expected a Midea frame");
        };
        let command = midea::parse_control_frame(MideaVersion::V3, frame, None).unwrap();
        assert!(command.power);
        assert_eq!(command.mode, MideaMode::Heat);
        assert_eq!(command.target_celsius, 21.5);
        assert_eq!(plan.response["mode"], "heat");
    }

    #[test]
    fn out_of_range_or_empty_commands_are_rejected() {
        let codec = codec(None);
        let (state, _) = poll(&codec, &HvacState::default(), None);
        for payload in [
            json!({}),
            json!({ "target_celsius": 31.0 }),
            json!({ "target_celsius": 15.9 }),
            json!({ "mode": "boost" }),
            json!({ "mode": "off", "power": true }),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                HvacInput::Command {
                    key: climate_key(),
                    schema: tag(THERMOSTAT_SCHEMA_TAG),
                    payload,
                },
            );
            assert!(effects
                .iter()
                .any(|effect| matches!(effect, HvacEffect::Rejected { .. })));
        }
    }

    #[test]
    fn a_command_for_another_key_or_schema_is_rejected() {
        let codec = codec(None);
        let (state, _) = poll(&codec, &HvacState::default(), None);
        for (key, schema) in [
            (ThingKey::new("climate/1").unwrap(), THERMOSTAT_SCHEMA_TAG),
            (climate_key(), TEMPERATURE_SCHEMA_TAG),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                HvacInput::Command {
                    key,
                    schema: tag(schema),
                    payload: json!({ "mode": "cool" }),
                },
            );
            assert!(effects
                .iter()
                .any(|effect| matches!(effect, HvacEffect::Rejected { .. })));
        }
    }

    #[test]
    fn a_venstar_reply_merges_into_the_same_surface() {
        let codec = HvacCodec::venstar();
        let body = br#"{
            "mode": 1, "fan": 0, "heat_setpoint": 70, "cool_setpoint": 78,
            "temp": 68, "humidity": 45, "away": 0, "schedule": 1, "tempunits": 0
        }"#;
        let (state, effects) = codec.reduce(
            &HvacState::default(),
            HvacInput::Poll {
                purpose: RequestPurpose::Status,
                body: body.to_vec(),
            },
        );
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, HvacEffect::MountThing { .. })));
        let climate = state.climate.unwrap();
        assert_eq!(climate.mode, HvacMode::Heat);
        assert_eq!(climate.hvac_action, HvacAction::Heating);
        assert!((climate.current_celsius.unwrap() - 20.0).abs() < 0.1);
        assert!((climate.target_celsius - 21.11).abs() < 0.05);
        assert!(climate.schedule);
    }

    #[test]
    fn a_venstar_command_is_a_post_with_setpoints() {
        let codec = HvacCodec::venstar();
        let body = br#"{
            "mode": 2, "fan": 0, "heat_setpoint": 68, "cool_setpoint": 74,
            "temp": 75, "humidity": 50, "away": 0, "schedule": 0, "tempunits": 0
        }"#;
        let (state, _) = codec.reduce(
            &HvacState::default(),
            HvacInput::Poll {
                purpose: RequestPurpose::Status,
                body: body.to_vec(),
            },
        );
        let (_, effects) = codec.reduce(
            &state,
            HvacInput::Command {
                key: climate_key(),
                schema: tag(THERMOSTAT_SCHEMA_TAG),
                payload: json!({ "target_celsius": 23.0 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                HvacEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a request is planned");
        let WireRequest::Http {
            verb, path, body, ..
        } = &plan.request
        else {
            panic!("expected an HTTP request");
        };
        assert_eq!(*verb, HttpVerb::Post);
        assert_eq!(path, venstar::CONTROL_PATH);
        let body = body.as_ref().unwrap();
        let value: Value = serde_json::from_str(body).unwrap();
        assert_eq!(value["mode"], 2);
        assert!((value["cool_setpoint"].as_f64().unwrap() - 73.5).abs() < 0.1);
    }

    #[test]
    fn an_acknowledged_command_updates_the_state_and_responds() {
        let codec = codec(None);
        let (state, _) = poll(&codec, &HvacState::default(), None);
        let (_, effects) = codec.reduce(
            &state,
            HvacInput::Command {
                key: climate_key(),
                schema: tag(THERMOSTAT_SCHEMA_TAG),
                payload: json!({ "mode": "heat", "target_celsius": 20.0 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                HvacEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .unwrap();
        let ack = midea::build_ack_frame(MideaVersion::V3, true, None).unwrap();
        let (next, effects) = codec.reduce(&state, HvacInput::CommandReply { plan, body: ack });
        let climate = next.climate.unwrap();
        assert_eq!(climate.mode, HvacMode::Heat);
        assert_eq!(climate.target_celsius, 20.0);
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, HvacEffect::Respond { .. })));
    }

    #[test]
    fn missing_temperature_or_humidity_removes_the_comfort_thing() {
        let codec = codec(None);
        let (state, _) = poll(&codec, &HvacState::default(), None);
        let status = MideaStatus {
            power: true,
            mode: MideaMode::Cool,
            fan: MideaFan::Auto,
            target_celsius: 22.0,
            eco: false,
            swing: false,
            indoor_celsius: Some(24.0),
            outdoor_celsius: None,
            humidity_percent: None,
        };
        let frame = midea::build_status_frame(MideaVersion::V3, &status, None).unwrap();
        let (next, effects) = codec.reduce(
            &state,
            HvacInput::Poll {
                purpose: RequestPurpose::Status,
                body: frame,
            },
        );
        assert!(!next.comfort_mounted);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            HvacEffect::RemoveThing { key } if key.as_str() == COMFORT_KEY
        )));
    }
}
