//! Pure functional core of the OpenSprinkler irrigation adapter.
//!
//! Everything in this module is a total, deterministic function of its arguments:
//!
//! ```text
//!   poll:    (state, purpose, bytes)        -> (state, [IrrigationEffect])
//!   command: (state, key, schema, payload)  -> (state, [IrrigationEffect])
//!   reply:   (state, plan, bytes)           -> (state, [IrrigationEffect])
//! ```
//!
//! There is no socket, no clock, no credential, no task, no lock and no randomness here. The
//! shell in `crate::adapter` owns every effect: it opens connections, resolves the vault handle,
//! mounts Things, emits Facts and answers Requests. A recorded exchange therefore replays to
//! exactly the same effects, which is what the tests below assert.
//!
//! # Keys and schemas
//!
//! | Thing | Key | Emitted | Accepted |
//! | --- | --- | --- | --- |
//! | one irrigation zone | `zones/<n>` | `valve@1` | `valve@1`, `valve.request@1` |
//! | the controller | `controller` | `irrigation.status@1` | `irrigation.control@1` |
//!
//! A zone's `valve@1` payload carries `active`, `in_use`, `set_duration_secs`,
//! `remaining_duration_secs` and `valve_type: "irrigation"`, plus the field names the HomeKit
//! Bridge projection reads for the same Valve (`D0`) and Irrigation System (`CF`) services. Both
//! services are projected from one Thing, so one zone Thing is one HomeKit accessory surface; see
//! [`valve_payload`] for the exact field list and why each mirror exists.
//!
//! # Safety classification
//!
//! Opening a valve releases water into a yard, so every actuatable schema this adapter registers
//! is [`CRITICAL_SCHEMA_TAGS`] and the host refuses to register any of them below
//! `SafetyClass::Critical` (see `crate::adapter::validate_schemas`). `irrigation.status@1` is
//! read-only telemetry and stays standard.
//!
//! # The run-duration bound
//!
//! A manual run is the one command that can flood a yard, so its duration is bounded twice: a
//! request above [`IrrigationCodec::max_run_secs`] is clamped to it (with a diagnostic, never
//! silently reinterpreted as a longer run), and the configured cap itself is clamped to
//! [`HARD_MAX_RUN_SECS`]. A request that carries no duration runs for
//! [`IrrigationCodec::default_run_secs`], which is itself clamped to the cap. Closing a zone and
//! stopping every zone are always available and are never bounded.
//!
//! # Security boundary
//!
//! No device-supplied string ever becomes a [`ThingKey`], a schema tag or a request target. Zone
//! keys are a fixed segment plus a zone index that was parsed as a canonical decimal number and
//! bounds-checked against [`MAX_STATION_INDEX`]; request targets are built from literals plus
//! numbers. Device text (zone names, the device name) is sanitized and bounded before it reaches a
//! payload, and a value outside its plausibility bound is dropped rather than published.
//!
//! # Sources
//!
//! - OpenSprinkler firmware 2.2.1(4) API reference (endpoints, fields, error codes):
//!   <https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_4_api/>
//! - HomeKit Bridge projection of `valve@1` onto `Valve` (`D0`) and `Irrigation System` (`CF`),
//!   and the field names it reads: `crates/totem-adapter-homekit/src/parity.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{json, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingKey};

use crate::opensprinkler::{
    self, ControllerDoc, OptionsDoc, OsError, ProgramStatus, RequestPurpose, StationNamesDoc,
    StationStatusDoc, WireRequest, MANUAL_PROGRAM_ID, MAX_DEVICE_RAIN_DELAY_HOURS,
    MAX_DEVICE_RUN_SECS, MAX_STATION_INDEX,
};

/// Schema tag of a normalized valve state and control surface.
pub const VALVE_SCHEMA_TAG: &str = "valve@1";

/// Schema tag of the write-only valve request surface the HomeKit Bridge projection sends.
pub const VALVE_REQUEST_SCHEMA_TAG: &str = "valve.request@1";

/// Schema tag of the controller's read-only irrigation status.
pub const IRRIGATION_STATUS_SCHEMA_TAG: &str = "irrigation.status@1";

/// Schema tag of the controller's stop-all and rain-delay control surface.
pub const IRRIGATION_CONTROL_SCHEMA_TAG: &str = "irrigation.control@1";

/// Schema tags this adapter classifies as safety-critical.
///
/// A host must register every one of these at `SafetyClass::Critical`; see
/// [`is_critical_schema_tag`]. The list also carries the barrier surfaces sibling adapters
/// project, so a schema set that mixes them cannot be mounted as standard by accident.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &[
    "alarm@1",
    "cover@1",
    "door@1",
    "irrigation.control@1",
    "lock@1",
    "security_system@1",
    "valve@1",
    "valve.request@1",
];

/// First path segment of every zone key.
pub const ZONE_SEGMENT: &str = "zones";

/// Key of the controller thing.
pub const CONTROLLER_KEY: &str = "controller";

/// The `valve_type` every zone reports.
pub const VALVE_TYPE_IRRIGATION: &str = "irrigation";

/// Default upper bound on one manual zone run, in seconds.
pub const DEFAULT_MAX_RUN_SECS: u32 = 3_600;

/// Hard ceiling on the configurable run bound, in seconds.
///
/// A misconfigured cap can never exceed this, so no configuration can authorise a multi-hour
/// unattended run.
pub const HARD_MAX_RUN_SECS: u32 = 7_200;

/// Shortest run this adapter will ask the controller for, in seconds.
pub const MIN_RUN_SECS: u32 = 1;

/// Default run applied when a request opens a zone without naming a duration, in seconds.
pub const DEFAULT_RUN_SECS: u32 = 600;

/// Default upper bound on a rain delay, in hours.
pub const DEFAULT_MAX_RAIN_DELAY_HOURS: u32 = 720;

/// Hard ceiling on the configurable rain-delay bound, in hours (the firmware's own maximum).
pub const HARD_MAX_RAIN_DELAY_HOURS: u32 = MAX_DEVICE_RAIN_DELAY_HOURS;

/// How many polls pass between refreshes of the two slow documents (`/jn` and `/jo`).
pub const SLOW_REFRESH_POLLS: u32 = 12;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// Builds the key of one irrigation zone thing.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the index exceeds [`MAX_STATION_INDEX`].
pub fn zone_key(index: u32) -> Result<ThingKey, AlgebraError> {
    let raw = format!("{ZONE_SEGMENT}/{index}");
    if index > MAX_STATION_INDEX {
        return Err(AlgebraError::InvalidKey {
            key: raw,
            reason: format!("zone index exceeds MAX_STATION_INDEX {MAX_STATION_INDEX}"),
        });
    }
    ThingKey::new(raw)
}

/// Parses a canonical decimal zone index: digits only, no leading zeros, within bounds.
fn parse_index(raw: &str) -> Option<u32> {
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return None;
    }
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>()
        .ok()
        .filter(|index| *index <= MAX_STATION_INDEX)
}

/// Parses a zone key back into its zone index.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] for anything that is not exactly `"zones/<canonical index>"`.
pub fn parse_zone_key(key: &ThingKey) -> Result<u32, AlgebraError> {
    let segments = key.segments();
    let invalid = |reason: &str| AlgebraError::InvalidKey {
        key: key.as_str().to_string(),
        reason: reason.to_string(),
    };
    if segments.len() != 2 {
        return Err(invalid("a zone key is exactly 'zones/<index>'"));
    }
    if segments[0] != ZONE_SEGMENT {
        return Err(invalid("first segment is not 'zones'"));
    }
    parse_index(segments[1]).ok_or_else(|| invalid("zone index is not canonical"))
}

/// The key of the controller thing.
#[must_use]
pub fn controller_key() -> ThingKey {
    ThingKey::new(CONTROLLER_KEY).expect("the static controller key is a valid thing key")
}

/// Returns `true` when `key` names the controller thing.
#[must_use]
pub fn is_controller_key(key: &ThingKey) -> bool {
    key.as_str() == CONTROLLER_KEY
}

/// Everything the codec remembers about one irrigation zone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZoneState {
    /// Whether the controller reports the zone open (`/js` `sn` bit).
    pub open: Option<bool>,
    /// Whether the zone is queued but not yet running (`/jc` `ps` with a program id and a closed
    /// bit); `None` until the controller variables have been read.
    pub queued: Option<bool>,
    /// Program id from `/jc` `ps`; `0` means idle and is stored as `None`.
    pub program_id: Option<u32>,
    /// Remaining run time in seconds from `/jc` `ps`.
    pub remaining_secs: Option<u32>,
    /// Start time the controller reported for the current run, when it reported one.
    pub start_epoch: Option<i64>,
    /// The run length this adapter last asked for, or one derived from the controller's own
    /// start time and remaining time.
    pub set_duration_secs: Option<u32>,
    /// Sanitized zone name from `/jn`.
    pub name: Option<String>,
    /// Whether the zone is disabled in the controller's `stn_dis` bitfield.
    pub disabled: bool,
    /// Whether the zone is a master zone (`/jo` `mas` / `mas2`).
    pub master: bool,
}

/// Everything the codec remembers about the controller.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControllerState {
    /// Operation enable bit.
    pub enabled: Option<bool>,
    /// Raw sensor 1 status.
    pub sensor1_active: Option<bool>,
    /// Whether sensor 1 is configured as a rain sensor (`/jo` `sn1t == 1`).
    pub sensor1_is_rain: Option<bool>,
    /// Whether a rain delay is in effect.
    pub rain_delay: Option<bool>,
    /// Seconds left on the rain delay, derived from `rdst` and `devt`.
    pub rain_delay_remaining_secs: Option<u32>,
    /// Whether the run queue is paused.
    pub paused: Option<bool>,
    /// Number of zones the controller reports as running or queued.
    pub queue_len: Option<u32>,
    /// Sanitized device name.
    pub device_name: Option<String>,
    /// Number of 8-zone groups the controller reports.
    pub board_count: Option<u32>,
    /// Watering level in percent (`/jo` `wl`).
    pub water_level_pct: Option<u32>,
    /// How many zones are open right now.
    pub zones_running: u32,
    /// How many zones are queued but not yet running.
    pub zones_queued: u32,
}

/// Everything the codec remembers between inputs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct IrrigationState {
    /// Known zones, ordered by index so effects are deterministic.
    pub zones: BTreeMap<u32, ZoneState>,
    /// The controller's own state, once a controller document has been folded in.
    pub controller: Option<ControllerState>,
    /// Whether at least one poll has been folded in.
    pub polled: bool,
    /// Whether the zone names and attributes have been read successfully.
    pub names_loaded: bool,
    /// Whether the controller options have been read successfully.
    pub options_loaded: bool,
    /// Polls left before the two slow documents are refreshed again.
    pub slow_refresh_in: u32,
    /// Keys the shell has been asked to mount.
    pub mounted: BTreeSet<String>,
    /// The last payload published per `(key, schema)`, so an unchanged value emits nothing.
    pub published: BTreeMap<(String, String), Value>,
}

/// The state change a command requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandPatch {
    /// A change to one zone.
    Zone {
        /// The zone index.
        index: u32,
        /// The requested open/closed state, when the command changed it.
        open: Option<bool>,
        /// The run length this adapter asked the controller for, when it asked for one.
        set_duration_secs: Option<u32>,
        /// The remaining time to project once the controller acknowledges.
        remaining_secs: Option<u32>,
    },
    /// A change to the controller.
    Controller {
        /// Whether every running and queued zone must stop.
        stop_all: bool,
        /// The rain delay to project, in hours; `0` clears it.
        rain_delay_hours: Option<u32>,
    },
}

/// A command the codec has encoded and the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandPlan {
    /// The key the command targets.
    pub key: ThingKey,
    /// The schema the command arrived under.
    pub schema: SchemaTag,
    /// The request to send.
    pub request: WireRequest,
    /// The state change to apply once the controller acknowledges.
    pub patch: CommandPatch,
    /// The normalized payload to answer the Request with, when the reply cannot supply a better
    /// one.
    pub response: Value,
}

/// One input the shell hands to the codec.
#[derive(Debug, Clone, PartialEq)]
pub enum IrrigationInput {
    /// A poll reply arrived.
    Poll {
        /// Which poll produced the body.
        purpose: RequestPurpose,
        /// The response body.
        body: Vec<u8>,
    },
    /// A Totem Request arrived for one of this adapter's things.
    Command {
        /// The target key.
        key: ThingKey,
        /// The request schema.
        schema: SchemaTag,
        /// The request payload.
        payload: Value,
    },
    /// The controller answered a command.
    CommandReply {
        /// The plan that produced the request.
        plan: CommandPlan,
        /// The response body.
        body: Vec<u8>,
    },
    /// The transport could not complete a request.
    TransportFailed {
        /// Which request failed.
        purpose: RequestPurpose,
        /// A sanitized description of the failure.
        message: String,
    },
    /// The host could not publish a Fact, so it must be published again on the next poll.
    ///
    /// A `SafetyClass::Critical` Thing cannot be emitted on until a grant is pinned to its
    /// [`totem_adapter_sdk::pure::ThingKey`]-derived `ThingId`, which is a host decision that can
    /// happen after this adapter's first poll. Reporting the failure as a value is what lets the
    /// codec re-emit instead of waiting for the zone to change.
    EmitFailed {
        /// The key whose Fact was not published.
        key: ThingKey,
        /// The schema that was not published.
        schema: SchemaTag,
    },
    /// The host could not mount a Thing, so the mount must be offered again on the next poll.
    MountFailed {
        /// The key that was not mounted.
        key: ThingKey,
    },
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum IrrigationEffect {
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

/// What a valve request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValveCommand {
    /// Open the zone for a bounded run.
    Open {
        /// The run length to ask the controller for, already bounded.
        secs: u32,
        /// Whether the requested duration had to be clamped to the configured cap.
        capped: bool,
    },
    /// Close the zone.
    Close,
    /// Remember a run length without actuating anything.
    SetDuration {
        /// The run length to remember, already bounded.
        secs: u32,
        /// Whether the requested duration had to be clamped to the configured cap.
        capped: bool,
    },
}

/// The pure codec: the run-duration policy and the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrrigationCodec {
    max_run_secs: u32,
    default_run_secs: u32,
    max_rain_delay_hours: u32,
}

impl Default for IrrigationCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl IrrigationCodec {
    /// Creates a codec with the default bounds.
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_run_secs: DEFAULT_MAX_RUN_SECS,
            default_run_secs: DEFAULT_RUN_SECS,
            max_rain_delay_hours: DEFAULT_MAX_RAIN_DELAY_HOURS,
        }
    }

    /// Sets the upper bound on one manual run.
    ///
    /// Values are clamped to `MIN_RUN_SECS..=HARD_MAX_RUN_SECS`, and the default run is clamped
    /// down to the new cap so a longer default can never outlive it.
    #[must_use]
    pub fn with_max_run_secs(mut self, secs: u32) -> Self {
        self.max_run_secs = secs.clamp(MIN_RUN_SECS, HARD_MAX_RUN_SECS);
        self.default_run_secs = self.default_run_secs.min(self.max_run_secs);
        self
    }

    /// Sets the run applied when a request opens a zone without naming a duration.
    ///
    /// Values are clamped to `MIN_RUN_SECS..=`[`IrrigationCodec::max_run_secs`].
    #[must_use]
    pub fn with_default_run_secs(mut self, secs: u32) -> Self {
        self.default_run_secs = secs.clamp(MIN_RUN_SECS, self.max_run_secs);
        self
    }

    /// Sets the upper bound on a rain delay, in hours.
    ///
    /// Values are clamped to `HARD_MAX_RAIN_DELAY_HOURS`, the firmware's own maximum.
    #[must_use]
    pub fn with_max_rain_delay_hours(mut self, hours: u32) -> Self {
        self.max_rain_delay_hours = hours.clamp(1, HARD_MAX_RAIN_DELAY_HOURS);
        self
    }

    /// The upper bound on one manual run, in seconds.
    #[must_use]
    pub fn max_run_secs(&self) -> u32 {
        self.max_run_secs
    }

    /// The run applied when a request names no duration, in seconds.
    #[must_use]
    pub fn default_run_secs(&self) -> u32 {
        self.default_run_secs
    }

    /// The upper bound on a rain delay, in hours.
    #[must_use]
    pub fn max_rain_delay_hours(&self) -> u32 {
        self.max_rain_delay_hours
    }

    /// The requests one poll should send.
    ///
    /// The two fast documents are read every poll. The zone names and the controller options are
    /// read until they have loaded and then refreshed every [`SLOW_REFRESH_POLLS`] polls, so a
    /// controller reconfiguration (a renamed zone, a new master zone, a different sensor type) is
    /// picked up without paying for four round trips on every poll.
    #[must_use]
    pub fn poll_requests(&self, state: &IrrigationState) -> Vec<WireRequest> {
        let mut requests = vec![
            opensprinkler::station_status_request(),
            opensprinkler::controller_request(),
        ];
        let slow = !state.names_loaded || !state.options_loaded || state.slow_refresh_in == 0;
        if slow {
            requests.push(opensprinkler::station_names_request());
            requests.push(opensprinkler::options_request());
        }
        requests
    }

    /// Folds one input into the next state and the effects it implies.
    #[must_use]
    pub fn reduce(
        &self,
        state: &IrrigationState,
        input: IrrigationInput,
    ) -> (IrrigationState, Vec<IrrigationEffect>) {
        match input {
            IrrigationInput::Poll { purpose, body } => self.fold_poll(state, purpose, &body),
            IrrigationInput::Command {
                key,
                schema,
                payload,
            } => self.fold_command(state, &key, &schema, &payload),
            IrrigationInput::CommandReply { plan, body } => self.fold_reply(state, &plan, &body),
            IrrigationInput::TransportFailed { purpose, message } => (
                state.clone(),
                vec![IrrigationEffect::Diagnostic {
                    code: transport_failure_code(purpose),
                    message: opensprinkler::sanitize_text(&message),
                }],
            ),
            IrrigationInput::EmitFailed { key, schema } => {
                let mut next = state.clone();
                next.published
                    .remove(&(key.as_str().to_string(), schema.as_str().to_string()));
                (
                    next,
                    vec![IrrigationEffect::Diagnostic {
                        code: "fact_not_published",
                        message: format!(
                            "the host could not publish {} on {key}; it will be published again on the next poll",
                            schema.as_str()
                        ),
                    }],
                )
            }
            IrrigationInput::MountFailed { key } => {
                let mut next = state.clone();
                next.mounted.remove(key.as_str());
                next.published
                    .retain(|(candidate, _), _| candidate != key.as_str());
                (
                    next,
                    vec![IrrigationEffect::Diagnostic {
                        code: "mount_failed",
                        message: format!(
                            "the host could not mount {key}; it will be offered again on the next poll"
                        ),
                    }],
                )
            }
        }
    }

    fn fold_poll(
        &self,
        state: &IrrigationState,
        purpose: RequestPurpose,
        body: &[u8],
    ) -> (IrrigationState, Vec<IrrigationEffect>) {
        let mut next = state.clone();
        next.polled = true;
        let mut effects = Vec::new();

        match purpose {
            RequestPurpose::StationStatus => {
                next.slow_refresh_in = next.slow_refresh_in.saturating_sub(1);
                match opensprinkler::parse_station_status(body) {
                    Ok(doc) => self.apply_station_status(state, &mut next, doc, &mut effects),
                    Err(err) => effects.push(unusable("station_status_unusable", &err)),
                }
            }
            RequestPurpose::ControllerVariables => match opensprinkler::parse_controller(body) {
                Ok(doc) => self.apply_controller(state, &mut next, doc, &mut effects),
                Err(err) => effects.push(unusable("controller_unusable", &err)),
            },
            RequestPurpose::StationNames => match opensprinkler::parse_station_names(body) {
                Ok(doc) => {
                    next.names_loaded = true;
                    next.slow_refresh_in = SLOW_REFRESH_POLLS;
                    self.apply_station_names(state, &mut next, doc, &mut effects);
                }
                Err(err) => effects.push(unusable("station_names_unusable", &err)),
            },
            RequestPurpose::Options => match opensprinkler::parse_options(body) {
                Ok(doc) => {
                    next.options_loaded = true;
                    next.slow_refresh_in = SLOW_REFRESH_POLLS;
                    self.apply_options(state, &mut next, doc, &mut effects);
                }
                Err(err) => effects.push(unusable("options_unusable", &err)),
            },
            RequestPurpose::ManualRun | RequestPurpose::ChangeVariables => {
                effects.push(IrrigationEffect::Diagnostic {
                    code: "unexpected_poll_purpose",
                    message: "a command reply is not a poll".to_string(),
                });
            }
        }

        (next, effects)
    }

    fn apply_station_status(
        &self,
        previous: &IrrigationState,
        next: &mut IrrigationState,
        doc: StationStatusDoc,
        effects: &mut Vec<IrrigationEffect>,
    ) {
        let mut zones = BTreeMap::new();
        for (position, open) in doc.open.iter().enumerate() {
            let index = position as u32;
            if index > MAX_STATION_INDEX {
                break;
            }
            let mut zone = previous.zones.get(&index).cloned().unwrap_or_default();
            zone.open = Some(*open);
            zone.queued = zone.program_id.map(|program| program > 0 && !*open);
            zones.insert(index, zone);
        }

        for index in previous.zones.keys() {
            if zones.contains_key(index) {
                continue;
            }
            if let Ok(key) = zone_key(*index) {
                forget(next, &key);
                effects.push(IrrigationEffect::RemoveThing { key });
            }
        }

        next.zones = zones;
        self.publish_zones(previous, next, effects);
    }

    fn apply_controller(
        &self,
        previous: &IrrigationState,
        next: &mut IrrigationState,
        doc: ControllerDoc,
        effects: &mut Vec<IrrigationEffect>,
    ) {
        for (position, status) in doc.program_status.iter().enumerate() {
            let index = position as u32;
            if index > MAX_STATION_INDEX {
                break;
            }
            let Some(zone) = next.zones.get_mut(&index) else {
                continue;
            };
            apply_program_status(zone, status, doc.device_epoch);
        }

        let controller = next.controller.get_or_insert_with(ControllerState::default);
        controller.enabled = doc.enabled;
        controller.sensor1_active = doc.sensor1_active;
        controller.rain_delay = doc.rain_delay;
        controller.rain_delay_remaining_secs =
            rain_delay_remaining_secs(doc.rain_delay_stop_epoch, doc.device_epoch, doc.rain_delay);
        controller.paused = doc.paused;
        controller.queue_len = doc.queue_len;
        controller.device_name = doc.device_name;
        controller.board_count = doc.board_count;

        self.publish_zones(previous, next, effects);
        self.publish_controller(previous, next, effects);
    }

    fn apply_station_names(
        &self,
        previous: &IrrigationState,
        next: &mut IrrigationState,
        doc: StationNamesDoc,
        effects: &mut Vec<IrrigationEffect>,
    ) {
        for (position, name) in doc.names.iter().enumerate() {
            let index = position as u32;
            if index > MAX_STATION_INDEX {
                break;
            }
            let Some(zone) = next.zones.get_mut(&index) else {
                continue;
            };
            zone.name = Some(name.clone()).filter(|name| !name.is_empty());
            zone.disabled = opensprinkler::bit_set(&doc.disabled_bits, position);
        }
        self.publish_zones(previous, next, effects);
    }

    fn apply_options(
        &self,
        previous: &IrrigationState,
        next: &mut IrrigationState,
        doc: OptionsDoc,
        effects: &mut Vec<IrrigationEffect>,
    ) {
        for zone in next.zones.values_mut() {
            zone.master = false;
        }
        for index in [doc.master1_index, doc.master2_index].into_iter().flatten() {
            if let Some(zone) = next.zones.get_mut(&index) {
                zone.master = true;
            }
        }

        let controller = next.controller.get_or_insert_with(ControllerState::default);
        controller.water_level_pct = doc.water_level_pct;
        controller.sensor1_is_rain = doc
            .sensor1_type
            .map(|kind| kind == opensprinkler::SENSOR_TYPE_RAIN);

        self.publish_zones(previous, next, effects);
        self.publish_controller(previous, next, effects);
    }

    fn publish_zones(
        &self,
        previous: &IrrigationState,
        next: &mut IrrigationState,
        effects: &mut Vec<IrrigationEffect>,
    ) {
        let indices: Vec<u32> = next.zones.keys().copied().collect();
        for index in indices {
            let Some(payload) = next.zones.get(&index).and_then(valve_payload) else {
                continue;
            };
            let Ok(key) = zone_key(index) else {
                continue;
            };
            ensure_mounted(
                previous,
                next,
                effects,
                &key,
                vec![VALVE_SCHEMA_TAG],
                vec![VALVE_SCHEMA_TAG, VALVE_REQUEST_SCHEMA_TAG],
            );
            publish(next, effects, &key, VALVE_SCHEMA_TAG, payload);
        }
        refresh_controller_counts(next);
    }

    fn publish_controller(
        &self,
        previous: &IrrigationState,
        next: &mut IrrigationState,
        effects: &mut Vec<IrrigationEffect>,
    ) {
        let Some(payload) = next.controller.as_ref().map(controller_payload) else {
            return;
        };
        let key = controller_key();
        ensure_mounted(
            previous,
            next,
            effects,
            &key,
            vec![IRRIGATION_STATUS_SCHEMA_TAG],
            vec![IRRIGATION_CONTROL_SCHEMA_TAG],
        );
        publish(next, effects, &key, IRRIGATION_STATUS_SCHEMA_TAG, payload);
    }

    fn fold_command(
        &self,
        state: &IrrigationState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
    ) -> (IrrigationState, Vec<IrrigationEffect>) {
        if is_controller_key(key) {
            return self.fold_controller_command(state, key, schema, payload);
        }

        let index = match parse_zone_key(key) {
            Ok(index) => index,
            Err(err) => return reject(state, "unknown_thing", err.to_string()),
        };
        let Some(zone) = state.zones.get(&index) else {
            return reject(
                state,
                "unknown_thing",
                format!("no irrigation zone is mounted at {key}"),
            );
        };
        if !matches!(schema.as_str(), VALVE_SCHEMA_TAG | VALVE_REQUEST_SCHEMA_TAG) {
            return reject(
                state,
                "unsupported_schema",
                format!("an irrigation zone does not accept {}", schema.as_str()),
            );
        }
        let command = match parse_valve_payload(payload, self.max_run_secs, self.default_run_secs) {
            Ok(command) => command,
            Err(err) => return reject(state, "invalid_payload", err.to_string()),
        };
        if zone.disabled {
            return reject(
                state,
                "zone_disabled",
                format!("{key} is disabled in the controller's station settings"),
            );
        }

        match command {
            ValveCommand::SetDuration { secs, capped } => {
                let mut next = state.clone();
                let mut effects = Vec::new();
                if capped {
                    effects.push(capped_diagnostic(secs, self.max_run_secs));
                }
                if let Some(zone) = next.zones.get_mut(&index) {
                    zone.set_duration_secs = Some(secs);
                }
                let response = next
                    .zones
                    .get(&index)
                    .and_then(valve_payload)
                    .unwrap_or_else(|| json!({ "set_duration_secs": secs }));
                if let Some(payload) = next.zones.get(&index).and_then(valve_payload) {
                    publish(&mut next, &mut effects, key, VALVE_SCHEMA_TAG, payload);
                }
                effects.push(IrrigationEffect::Respond {
                    key: key.clone(),
                    schema: schema_tag(VALVE_SCHEMA_TAG),
                    payload: response,
                });
                (next, effects)
            }
            ValveCommand::Open { secs, capped } => {
                if zone.master {
                    return reject(
                        state,
                        "master_zone_not_operable",
                        format!(
                            "{key} is a master zone; the controller refuses to open a master on its own"
                        ),
                    );
                }
                let request = opensprinkler::manual_run_request(index, true, Some(secs));
                let patch = CommandPatch::Zone {
                    index,
                    open: Some(true),
                    set_duration_secs: Some(secs),
                    remaining_secs: Some(secs),
                };
                let response = projected_zone_payload(&patch);
                let mut effects = Vec::new();
                if capped {
                    effects.push(capped_diagnostic(secs, self.max_run_secs));
                }
                effects.push(IrrigationEffect::SendRequest {
                    plan: CommandPlan {
                        key: key.clone(),
                        schema: schema.clone(),
                        request,
                        patch,
                        response,
                    },
                });
                (state.clone(), effects)
            }
            ValveCommand::Close => {
                let request = opensprinkler::manual_run_request(index, false, None);
                let patch = CommandPatch::Zone {
                    index,
                    open: Some(false),
                    set_duration_secs: None,
                    remaining_secs: Some(0),
                };
                let response = projected_zone_payload(&patch);
                (
                    state.clone(),
                    vec![IrrigationEffect::SendRequest {
                        plan: CommandPlan {
                            key: key.clone(),
                            schema: schema.clone(),
                            request,
                            patch,
                            response,
                        },
                    }],
                )
            }
        }
    }

    fn fold_controller_command(
        &self,
        state: &IrrigationState,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
    ) -> (IrrigationState, Vec<IrrigationEffect>) {
        if schema.as_str() != IRRIGATION_CONTROL_SCHEMA_TAG {
            return reject(
                state,
                "unsupported_schema",
                format!(
                    "the controller does not accept {}; use {}",
                    schema.as_str(),
                    IRRIGATION_CONTROL_SCHEMA_TAG
                ),
            );
        }

        let action = payload.get("action").and_then(Value::as_str);
        let unsupported = |message: String| AlgebraError::UnsupportedCommand { message };
        let (request, patch, response, capped) = match action {
            Some("stop_all") => (
                opensprinkler::stop_all_request(),
                CommandPatch::Controller {
                    stop_all: true,
                    rain_delay_hours: None,
                },
                json!({ "action": "stop_all", "accepted": true }),
                false,
            ),
            Some("rain_delay") => {
                let requested = payload.get("hours").and_then(Value::as_i64).ok_or_else(|| {
                    unsupported("a rain_delay action must carry an integer 'hours'".to_string())
                });
                let requested = match requested {
                    Ok(hours) => hours,
                    Err(err) => return reject(state, "invalid_payload", err.to_string()),
                };
                if requested < 0 {
                    return reject(
                        state,
                        "invalid_payload",
                        "rain delay hours must not be negative".to_string(),
                    );
                }
                let requested = u32::try_from(requested).unwrap_or(u32::MAX);
                let hours = requested.min(self.max_rain_delay_hours);
                (
                    opensprinkler::rain_delay_request(hours),
                    CommandPatch::Controller {
                        stop_all: false,
                        rain_delay_hours: Some(hours),
                    },
                    json!({ "action": "rain_delay", "accepted": true, "hours": hours }),
                    requested > hours,
                )
            }
            Some("clear_rain_delay") => (
                opensprinkler::rain_delay_request(0),
                CommandPatch::Controller {
                    stop_all: false,
                    rain_delay_hours: Some(0),
                },
                json!({ "action": "clear_rain_delay", "accepted": true, "hours": 0 }),
                false,
            ),
            Some(other) => {
                return reject(
                    state,
                    "invalid_payload",
                    format!("{other} is not an irrigation control action"),
                )
            }
            None => {
                return reject(
                    state,
                    "invalid_payload",
                    "payload must carry a string 'action'".to_string(),
                )
            }
        };

        let mut effects = Vec::new();
        if capped {
            effects.push(IrrigationEffect::Diagnostic {
                code: "rain_delay_capped",
                message: format!(
                    "rain delay clamped to the configured maximum of {} hours",
                    self.max_rain_delay_hours
                ),
            });
        }
        effects.push(IrrigationEffect::SendRequest {
            plan: CommandPlan {
                key: key.clone(),
                schema: schema.clone(),
                request,
                patch,
                response,
            },
        });
        (state.clone(), effects)
    }

    fn fold_reply(
        &self,
        state: &IrrigationState,
        plan: &CommandPlan,
        body: &[u8],
    ) -> (IrrigationState, Vec<IrrigationEffect>) {
        match opensprinkler::parse_result(body) {
            Ok(()) => {}
            Err(OsError::Unauthorized) => {
                return reject(
                    state,
                    "device_unauthorized",
                    "the controller rejected the device password".to_string(),
                )
            }
            Err(err) => return reject(state, "device_rejected", err.to_string()),
        }

        let mut next = state.clone();
        let mut effects = Vec::new();
        let mut response = plan.response.clone();

        match &plan.patch {
            CommandPatch::Zone {
                index,
                open,
                set_duration_secs,
                remaining_secs,
            } => {
                let Some(prior) = next.zones.get(index).cloned() else {
                    return reject(
                        state,
                        "unknown_thing",
                        format!("no irrigation zone is mounted at {}", plan.key),
                    );
                };
                let mut updated = prior.clone();
                if let Some(open) = open {
                    updated.open = Some(*open);
                    if *open {
                        updated.program_id = Some(MANUAL_PROGRAM_ID);
                        updated.start_epoch = None;
                    } else {
                        updated.program_id = None;
                        updated.start_epoch = None;
                    }
                }
                if let Some(secs) = set_duration_secs {
                    updated.set_duration_secs = Some(*secs);
                }
                if let Some(secs) = remaining_secs {
                    updated.remaining_secs = Some(*secs);
                }
                updated.queued = updated
                    .program_id
                    .map(|program| program > 0 && !updated.open.unwrap_or(false));
                if let Some(payload) = valve_payload(&updated) {
                    response = payload.clone();
                    publish(
                        &mut next,
                        &mut effects,
                        &plan.key,
                        VALVE_SCHEMA_TAG,
                        payload,
                    );
                }
                if let Some(slot) = next.zones.get_mut(index) {
                    *slot = updated;
                }
            }
            CommandPatch::Controller {
                stop_all,
                rain_delay_hours,
            } => {
                if *stop_all {
                    let indices: Vec<u32> = next
                        .zones
                        .iter()
                        .filter(|(_, zone)| {
                            zone.open == Some(true)
                                || zone.queued == Some(true)
                                || zone.remaining_secs.is_some_and(|secs| secs > 0)
                        })
                        .map(|(index, _)| *index)
                        .collect();
                    for index in &indices {
                        if let Some(zone) = next.zones.get_mut(index) {
                            zone.open = Some(false);
                            zone.queued = Some(false);
                            zone.program_id = None;
                            zone.start_epoch = None;
                            zone.remaining_secs = Some(0);
                        }
                    }
                    for index in indices {
                        if let (Ok(key), Some(payload)) = (
                            zone_key(index),
                            next.zones.get(&index).and_then(valve_payload),
                        ) {
                            publish(&mut next, &mut effects, &key, VALVE_SCHEMA_TAG, payload);
                        }
                    }
                }
                if let Some(hours) = rain_delay_hours {
                    let controller = next.controller.get_or_insert_with(ControllerState::default);
                    controller.rain_delay = Some(*hours > 0);
                    controller.rain_delay_remaining_secs = Some(hours.saturating_mul(3_600));
                }
                refresh_controller_counts(&mut next);
                if let Some(payload) = next.controller.as_ref().map(controller_payload) {
                    let key = controller_key();
                    publish(
                        &mut next,
                        &mut effects,
                        &key,
                        IRRIGATION_STATUS_SCHEMA_TAG,
                        payload,
                    );
                }
            }
        }

        effects.push(IrrigationEffect::Respond {
            key: plan.key.clone(),
            schema: schema_tag(match plan.patch {
                CommandPatch::Zone { .. } => VALVE_SCHEMA_TAG,
                CommandPatch::Controller { .. } => IRRIGATION_CONTROL_SCHEMA_TAG,
            }),
            payload: response,
        });
        (next, effects)
    }
}

/// The `valve@1` payload for one zone, or `None` while the controller has not reported whether
/// the zone is open.
///
/// Beyond the normalized fields (`active`, `in_use`, `set_duration_secs`,
/// `remaining_duration_secs`, `valve_type`) the payload carries the field names the HomeKit Bridge
/// projection reads for the same Valve (`D0`) and Irrigation System (`CF`) services — `on`,
/// `kind`, `set_duration`, `remaining_duration`, `program_mode`, `system_active`,
/// `system_in_use` and `system_remaining_duration` — because that projection maps one `valve@1`
/// Thing onto both linked services. The mirrors are derived from the same values, never from a
/// second source.
#[must_use]
pub fn valve_payload(zone: &ZoneState) -> Option<Value> {
    let open = zone.open?;
    let active = open || zone.queued.unwrap_or(false);
    let remaining = zone.remaining_secs.unwrap_or(0);
    let program_mode = if active { "active" } else { "none" };

    let mut payload = json!({
        "active": active,
        "in_use": open,
        "valve_type": VALVE_TYPE_IRRIGATION,
        "remaining_duration_secs": remaining,
        "on": active,
        "kind": VALVE_TYPE_IRRIGATION,
        "remaining_duration": remaining,
        "program_mode": program_mode,
        "system_active": active,
        "system_in_use": open,
        "system_remaining_duration": remaining,
    });
    if let Some(secs) = zone.set_duration_secs {
        payload["set_duration_secs"] = json!(secs);
        payload["set_duration"] = json!(secs);
    }
    if let Some(name) = zone.name.as_ref() {
        payload["zone_name"] = json!(name);
    }
    if let Some(program) = zone.program_id.filter(|program| *program > 0) {
        payload["program_id"] = json!(program);
    }
    if zone.disabled {
        payload["disabled"] = json!(true);
    }
    if zone.master {
        payload["master"] = json!(true);
    }
    Some(payload)
}

/// The `irrigation.status@1` payload for the controller.
///
/// Every field is omitted while the controller has not reported it, so a partially understood
/// controller never publishes a fabricated value.
#[must_use]
pub fn controller_payload(controller: &ControllerState) -> Value {
    let mut payload = json!({
        "zones_running": controller.zones_running,
        "zones_queued": controller.zones_queued,
    });
    if let Some(enabled) = controller.enabled {
        payload["enabled"] = json!(enabled);
    }
    if let Some(rain_delay) = controller.rain_delay {
        payload["rain_delay"] = json!(rain_delay);
    }
    if let Some(secs) = controller.rain_delay_remaining_secs {
        payload["rain_delay_remaining_secs"] = json!(secs);
    }
    if let Some(active) = controller.sensor1_active {
        payload["sensor_active"] = json!(active);
    }
    if let Some(is_rain) = controller.sensor1_is_rain {
        payload["rain_sensor"] = json!(is_rain && controller.sensor1_active.unwrap_or(false));
    }
    if let Some(level) = controller.water_level_pct {
        payload["water_level_pct"] = json!(level);
    }
    if let Some(paused) = controller.paused {
        payload["paused"] = json!(paused);
    }
    if let Some(queued) = controller.queue_len {
        payload["queue_len"] = json!(queued);
    }
    if let Some(boards) = controller.board_count {
        payload["board_count"] = json!(boards);
    }
    if let Some(name) = controller.device_name.as_ref() {
        payload["device_name"] = json!(name);
    }
    payload
}

/// Validates one valve request payload and turns it into a bounded command.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the payload names neither a state nor a duration, or
/// carries a duration that is not a positive integer. Nothing is silently reinterpreted: a
/// duration above `max_run_secs` is *clamped* and reported through
/// [`ValveCommand::Open::capped`], because refusing it would leave a caller that asked for "an
/// hour" with no water at all, while honouring it could flood a yard.
pub fn parse_valve_payload(
    payload: &Value,
    max_run_secs: u32,
    default_run_secs: u32,
) -> Result<ValveCommand, AlgebraError> {
    let unsupported = |message: String| AlgebraError::UnsupportedCommand { message };
    let desired =
        ["active", "on", "system_active"]
            .iter()
            .find_map(|key| match payload.get(*key) {
                Some(Value::Bool(raw)) => Some(*raw),
                Some(Value::Number(raw)) => raw.as_i64().map(|number| number != 0),
                _ => None,
            });
    let requested = ["set_duration_secs", "set_duration", "duration"]
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_i64));

    if let Some(requested) = requested {
        if requested < i64::from(MIN_RUN_SECS) {
            return Err(unsupported(format!(
                "a run duration must be at least {MIN_RUN_SECS} second"
            )));
        }
    }
    let bounded = |requested: i64| -> (u32, bool) {
        let requested = u32::try_from(requested).unwrap_or(u32::MAX);
        let secs = requested.min(max_run_secs).max(MIN_RUN_SECS);
        (secs, requested > max_run_secs)
    };

    match (desired, requested) {
        (Some(true), Some(requested)) => {
            let (secs, capped) = bounded(requested);
            Ok(ValveCommand::Open { secs, capped })
        }
        (Some(true), None) => Ok(ValveCommand::Open {
            secs: default_run_secs.clamp(MIN_RUN_SECS, max_run_secs),
            capped: false,
        }),
        (Some(false), _) => Ok(ValveCommand::Close),
        (None, Some(requested)) => {
            let (secs, capped) = bounded(requested);
            Ok(ValveCommand::SetDuration { secs, capped })
        }
        (None, None) => Err(unsupported(
            "payload must carry 'active' (or 'on') or a run duration".to_string(),
        )),
    }
}

fn apply_program_status(zone: &mut ZoneState, status: &ProgramStatus, device_epoch: Option<i64>) {
    zone.program_id = Some(status.program_id).filter(|program| *program > 0);
    zone.remaining_secs = Some(status.remaining_secs);
    zone.start_epoch = status.start_epoch;
    zone.queued = Some(status.program_id > 0 && !zone.open.unwrap_or(false));

    if zone.set_duration_secs.is_none() {
        if let (Some(start), Some(now)) = (status.start_epoch, device_epoch) {
            if now >= start {
                let elapsed = u64::try_from(now - start).unwrap_or(u64::MAX);
                let candidate = elapsed.saturating_add(u64::from(status.remaining_secs));
                if candidate <= u64::from(MAX_DEVICE_RUN_SECS) {
                    zone.set_duration_secs = u32::try_from(candidate).ok();
                }
            }
        }
    }
}

fn rain_delay_remaining_secs(
    stop_epoch: Option<i64>,
    device_epoch: Option<i64>,
    rain_delay: Option<bool>,
) -> Option<u32> {
    if rain_delay == Some(false) {
        return Some(0);
    }
    let (stop, now) = (stop_epoch?, device_epoch?);
    if stop <= now {
        return Some(0);
    }
    u32::try_from(stop - now).ok()
}

fn refresh_controller_counts(next: &mut IrrigationState) {
    let running = next
        .zones
        .values()
        .filter(|zone| zone.open == Some(true))
        .count();
    let queued = next
        .zones
        .values()
        .filter(|zone| zone.open == Some(false) && zone.queued == Some(true))
        .count();
    let controller = next.controller.get_or_insert_with(ControllerState::default);
    controller.zones_running = running as u32;
    controller.zones_queued = queued as u32;
}

fn projected_zone_payload(patch: &CommandPatch) -> Value {
    match patch {
        CommandPatch::Zone {
            open,
            set_duration_secs,
            remaining_secs,
            ..
        } => {
            let open = open.unwrap_or(false);
            let remaining = remaining_secs.unwrap_or(0);
            let mut payload = json!({
                "active": open,
                "in_use": open,
                "valve_type": VALVE_TYPE_IRRIGATION,
                "remaining_duration_secs": remaining,
                "on": open,
                "kind": VALVE_TYPE_IRRIGATION,
                "remaining_duration": remaining,
                "program_mode": if open { "active" } else { "none" },
                "system_active": open,
                "system_in_use": open,
                "system_remaining_duration": remaining,
            });
            if let Some(secs) = set_duration_secs {
                payload["set_duration_secs"] = json!(secs);
                payload["set_duration"] = json!(secs);
            }
            payload
        }
        CommandPatch::Controller { .. } => json!({ "accepted": true }),
    }
}

fn capped_diagnostic(applied: u32, cap: u32) -> IrrigationEffect {
    IrrigationEffect::Diagnostic {
        code: "duration_capped",
        message: format!(
            "run duration clamped to the configured maximum of {cap} seconds (applied {applied})"
        ),
    }
}

fn unusable(code: &'static str, err: &OsError) -> IrrigationEffect {
    IrrigationEffect::Diagnostic {
        code,
        message: opensprinkler::sanitize_text(&err.to_string()),
    }
}

fn transport_failure_code(purpose: RequestPurpose) -> &'static str {
    match purpose {
        RequestPurpose::StationStatus => "station_status_transport_failed",
        RequestPurpose::ControllerVariables => "controller_transport_failed",
        RequestPurpose::StationNames => "station_names_transport_failed",
        RequestPurpose::Options => "options_transport_failed",
        RequestPurpose::ManualRun => "manual_run_transport_failed",
        RequestPurpose::ChangeVariables => "change_variables_transport_failed",
    }
}

fn reject(
    state: &IrrigationState,
    code: &'static str,
    message: impl Into<String>,
) -> (IrrigationState, Vec<IrrigationEffect>) {
    (
        state.clone(),
        vec![IrrigationEffect::Rejected {
            code,
            message: opensprinkler::sanitize_text(&message.into()),
        }],
    )
}

/// Builds a schema tag from one of this module's compile-time constants.
///
/// Every caller passes a literal from the tag constants above, all of which satisfy
/// `SchemaTag`'s grammar; `schema_tags_are_all_valid` pins that, so the `expect` can never fire.
fn schema_tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("every tag this module uses is a static, valid schema tag")
}

fn tags(raw: Vec<&'static str>) -> Vec<SchemaTag> {
    raw.into_iter().map(schema_tag).collect()
}

fn ensure_mounted(
    previous: &IrrigationState,
    next: &mut IrrigationState,
    effects: &mut Vec<IrrigationEffect>,
    key: &ThingKey,
    emitted: Vec<&'static str>,
    accepted: Vec<&'static str>,
) {
    if previous.mounted.contains(key.as_str()) {
        return;
    }
    next.mounted.insert(key.as_str().to_string());
    effects.push(IrrigationEffect::MountThing {
        key: key.clone(),
        emitted: tags(emitted),
        accepted: tags(accepted),
    });
}

fn publish(
    next: &mut IrrigationState,
    effects: &mut Vec<IrrigationEffect>,
    key: &ThingKey,
    schema: &str,
    payload: Value,
) {
    let memo = (key.as_str().to_string(), schema.to_string());
    if next.published.get(&memo) == Some(&payload) {
        return;
    }
    next.published.insert(memo, payload.clone());
    effects.push(IrrigationEffect::EmitFact {
        key: key.clone(),
        schema: schema_tag(schema),
        payload,
    });
}

fn forget(next: &mut IrrigationState, key: &ThingKey) {
    next.mounted.remove(key.as_str());
    next.published
        .retain(|(candidate, _), _| candidate != key.as_str());
}

impl fmt::Display for ValveCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { secs, capped } => {
                write!(
                    f,
                    "open for {secs}s{}",
                    if *capped { " (capped)" } else { "" }
                )
            }
            Self::Close => f.write_str("close"),
            Self::SetDuration { secs, capped } => write!(
                f,
                "set duration {secs}s{}",
                if *capped { " (capped)" } else { "" }
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("valid test key")
    }

    fn schema(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("valid test tag")
    }

    const STATION_STATUS: &str = r#"{"sn":[1,0,0,0,0,0,0,0],"nstations":8}"#;
    const CONTROLLER: &str = r#"{"devt":1700000000,"nbrd":1,"en":1,"sn1":0,"rd":0,"rdst":0,"pq":0,
        "nq":1,"dname":"Garden","ps":[[99,120,1699999940,0],[0,0,0,0],[0,0,0,0],[0,0,0,0],
        [0,0,0,0],[0,0,0,0],[0,0,0,0],[0,0,0,0]]}"#;
    const STATION_NAMES: &str = r#"{"snames":["Front Lawn","Back Lawn","S03","S04","S05","S06","S07","S08"],
            "stn_dis":[0],"maxlen":32}"#;
    const OPTIONS: &str = r#"{"wl":85,"sn1t":1,"mas":0,"mas2":0,"ipas":0}"#;

    fn poll(
        codec: &IrrigationCodec,
        state: &IrrigationState,
        purpose: RequestPurpose,
        body: &str,
    ) -> (IrrigationState, Vec<IrrigationEffect>) {
        codec.reduce(
            state,
            IrrigationInput::Poll {
                purpose,
                body: body.as_bytes().to_vec(),
            },
        )
    }

    fn full_poll(codec: &IrrigationCodec) -> (IrrigationState, Vec<IrrigationEffect>) {
        let mut state = IrrigationState::default();
        let mut effects = Vec::new();
        for (purpose, body) in [
            (RequestPurpose::StationStatus, STATION_STATUS),
            (RequestPurpose::ControllerVariables, CONTROLLER),
            (RequestPurpose::StationNames, STATION_NAMES),
            (RequestPurpose::Options, OPTIONS),
        ] {
            let (next, produced) = poll(codec, &state, purpose, body);
            state = next;
            effects.extend(produced);
        }
        (state, effects)
    }

    fn fact_keys(effects: &[IrrigationEffect]) -> Vec<(String, String)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                IrrigationEffect::EmitFact { key, schema, .. } => {
                    Some((key.as_str().to_string(), schema.as_str().to_string()))
                }
                _ => None,
            })
            .collect()
    }

    fn fact_payload<'a>(effects: &'a [IrrigationEffect], wanted: &str) -> Option<&'a Value> {
        effects.iter().find_map(|effect| match effect {
            IrrigationEffect::EmitFact { key, payload, .. } if key.as_str() == wanted => {
                Some(payload)
            }
            _ => None,
        })
    }

    /// The most recent Fact for `wanted`.
    ///
    /// A full poll publishes a zone several times as `/js`, `/jc`, `/jn` and `/jo` each add what
    /// they know, so the settled value is the last one.
    fn last_fact_payload<'a>(effects: &'a [IrrigationEffect], wanted: &str) -> Option<&'a Value> {
        effects.iter().rev().find_map(|effect| match effect {
            IrrigationEffect::EmitFact { key, payload, .. } if key.as_str() == wanted => {
                Some(payload)
            }
            _ => None,
        })
    }

    #[test]
    fn schema_tags_are_all_valid_and_the_actuatable_ones_are_critical() {
        for tag in [
            VALVE_SCHEMA_TAG,
            VALVE_REQUEST_SCHEMA_TAG,
            IRRIGATION_STATUS_SCHEMA_TAG,
            IRRIGATION_CONTROL_SCHEMA_TAG,
        ] {
            assert!(
                SchemaTag::new(tag).is_ok(),
                "{tag} must be a valid schema tag"
            );
        }
        for tag in CRITICAL_SCHEMA_TAGS {
            assert!(
                SchemaTag::new(tag).is_ok(),
                "{tag} must be a valid schema tag"
            );
            assert!(is_critical_schema_tag(tag));
        }
        assert!(is_critical_schema_tag(VALVE_SCHEMA_TAG));
        assert!(is_critical_schema_tag(VALVE_REQUEST_SCHEMA_TAG));
        assert!(is_critical_schema_tag(IRRIGATION_CONTROL_SCHEMA_TAG));
        assert!(!is_critical_schema_tag(IRRIGATION_STATUS_SCHEMA_TAG));
        assert!(!is_critical_schema_tag("switch@1"));
    }

    #[test]
    fn zone_keys_round_trip_and_reject_escapes() {
        let built = zone_key(3).unwrap();
        assert_eq!(built.as_str(), "zones/3");
        assert_eq!(parse_zone_key(&built).unwrap(), 3);
        assert_eq!(controller_key().as_str(), "controller");
        assert!(is_controller_key(&controller_key()));
        assert!(!is_controller_key(&built));

        assert!(parse_zone_key(&key("zones/03")).is_err());
        assert!(parse_zone_key(&key("zones/48")).is_err());
        assert!(parse_zone_key(&key("zones")).is_err());
        assert!(parse_zone_key(&key("zones/3/extra")).is_err());
        assert!(parse_zone_key(&key("valve/3")).is_err());
        assert!(parse_zone_key(&key("zones/-1")).is_err());
        assert!(zone_key(MAX_STATION_INDEX + 1).is_err());
    }

    #[test]
    fn a_full_poll_mounts_every_zone_and_the_controller() {
        let codec = IrrigationCodec::new();
        let (state, effects) = full_poll(&codec);
        assert!(state.polled);
        assert_eq!(state.zones.len(), 8);
        assert!(state.names_loaded && state.options_loaded);

        let mounted: Vec<String> = effects
            .iter()
            .filter_map(|effect| match effect {
                IrrigationEffect::MountThing { key, .. } => Some(key.as_str().to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(mounted.len(), 9, "eight zones plus the controller");
        assert!(mounted.contains(&"controller".to_string()));

        let zone = last_fact_payload(&effects, "zones/0").expect("a zone fact");
        assert_eq!(zone["active"], json!(true));
        assert_eq!(zone["in_use"], json!(true));
        assert_eq!(zone["valve_type"], json!("irrigation"));
        assert_eq!(zone["remaining_duration_secs"], json!(120));
        assert_eq!(zone["set_duration_secs"], json!(180));
        assert_eq!(zone["zone_name"], json!("Front Lawn"));
        assert_eq!(zone["program_id"], json!(99));
        assert_eq!(zone["program_mode"], json!("active"));
        // HomeKit Bridge parity mirrors.
        assert_eq!(zone["on"], json!(true));
        assert_eq!(zone["kind"], json!("irrigation"));
        assert_eq!(zone["set_duration"], json!(180));
        assert_eq!(zone["remaining_duration"], json!(120));
        assert_eq!(zone["system_active"], json!(true));
        assert_eq!(zone["system_in_use"], json!(true));
        assert_eq!(zone["system_remaining_duration"], json!(120));

        let idle = last_fact_payload(&effects, "zones/1").expect("an idle zone fact");
        assert_eq!(idle["active"], json!(false));
        assert_eq!(idle["in_use"], json!(false));
        assert_eq!(idle["remaining_duration_secs"], json!(0));
        assert_eq!(idle["program_mode"], json!("none"));
        assert!(idle.get("set_duration_secs").is_none());

        let controller = last_fact_payload(&effects, "controller").expect("a controller fact");
        assert_eq!(controller["enabled"], json!(true));
        assert_eq!(controller["rain_delay"], json!(false));
        assert_eq!(controller["rain_delay_remaining_secs"], json!(0));
        assert_eq!(controller["rain_sensor"], json!(false));
        assert_eq!(controller["sensor_active"], json!(false));
        assert_eq!(controller["water_level_pct"], json!(85));
        assert_eq!(controller["zones_running"], json!(1));
        assert_eq!(controller["zones_queued"], json!(0));
        assert_eq!(controller["device_name"], json!("Garden"));
    }

    #[test]
    fn an_unchanged_poll_produces_no_effects() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let mut effects = Vec::new();
        let mut current = state.clone();
        for (purpose, body) in [
            (RequestPurpose::StationStatus, STATION_STATUS),
            (RequestPurpose::ControllerVariables, CONTROLLER),
        ] {
            let (next, produced) = poll(&codec, &current, purpose, body);
            current = next;
            effects.extend(produced);
        }
        assert!(effects.is_empty(), "unexpected effects: {effects:?}");
    }

    #[test]
    fn poll_requests_read_the_slow_documents_only_when_due() {
        let codec = IrrigationCodec::new();
        let fresh = codec.poll_requests(&IrrigationState::default());
        assert_eq!(fresh.len(), 4);
        assert_eq!(fresh[0].target(), "/js");
        assert_eq!(fresh[1].target(), "/jc");
        assert_eq!(fresh[2].target(), "/jn");
        assert_eq!(fresh[3].target(), "/jo");

        let (state, _) = full_poll(&codec);
        let settled = codec.poll_requests(&state);
        assert_eq!(settled.len(), 2);

        let due = IrrigationState {
            slow_refresh_in: 0,
            ..state
        };
        assert_eq!(codec.poll_requests(&due).len(), 4);
    }

    #[test]
    fn a_queued_zone_is_active_but_not_in_use() {
        let codec = IrrigationCodec::new();
        let (state, _) = poll(
            &codec,
            &IrrigationState::default(),
            RequestPurpose::StationStatus,
            STATION_STATUS,
        );
        let controller = r#"{"devt":1700000000,"en":1,"ps":[[0,0,0,0],[7,300,1699999900,0]]}"#;
        let (_, effects) = poll(
            &codec,
            &state,
            RequestPurpose::ControllerVariables,
            controller,
        );
        let queued = fact_payload(&effects, "zones/1").expect("a queued zone fact");
        assert_eq!(queued["active"], json!(true), "queued is active");
        assert_eq!(queued["in_use"], json!(false), "queued is not yet flowing");
        assert_eq!(queued["remaining_duration_secs"], json!(300));
    }

    #[test]
    fn a_zone_that_vanishes_is_removed() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let shrunk = r#"{"sn":[1],"nstations":1}"#;
        let (next, effects) = poll(&codec, &state, RequestPurpose::StationStatus, shrunk);
        assert_eq!(next.zones.len(), 1);
        let removed: Vec<String> = effects
            .iter()
            .filter_map(|effect| match effect {
                IrrigationEffect::RemoveThing { key } => Some(key.as_str().to_string()),
                _ => None,
            })
            .collect();
        assert!(removed.contains(&"zones/7".to_string()));
        assert!(!next.mounted.contains("zones/7"));
    }

    #[test]
    fn opening_a_zone_encodes_a_bounded_manual_run() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (next, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/1"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": true, "set_duration_secs": 300 }),
            },
        );
        assert_eq!(
            next, state,
            "a command does not change state before the reply"
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(plan.request.target(), "/cm?sid=1&en=1&t=300");
        assert_eq!(plan.request.purpose, RequestPurpose::ManualRun);
    }

    #[test]
    fn a_run_longer_than_the_cap_is_clamped_and_reported() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/1"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": true, "set_duration_secs": 86_400 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(
            plan.request.target(),
            format!("/cm?sid=1&en=1&t={DEFAULT_MAX_RUN_SECS}")
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Diagnostic {
                code: "duration_capped",
                ..
            }
        )));
    }

    #[test]
    fn the_configured_cap_itself_is_bounded() {
        let codec = IrrigationCodec::new().with_max_run_secs(u32::MAX);
        assert_eq!(codec.max_run_secs(), HARD_MAX_RUN_SECS);
        let codec = IrrigationCodec::new().with_max_run_secs(0);
        assert_eq!(codec.max_run_secs(), MIN_RUN_SECS);
        let codec = IrrigationCodec::new()
            .with_max_run_secs(120)
            .with_default_run_secs(600);
        assert_eq!(codec.default_run_secs(), 120);
        assert_eq!(
            IrrigationCodec::new()
                .with_max_rain_delay_hours(u32::MAX)
                .max_rain_delay_hours(),
            HARD_MAX_RAIN_DELAY_HOURS
        );
    }

    #[test]
    fn a_request_without_a_duration_uses_the_bounded_default() {
        let codec = IrrigationCodec::new().with_max_run_secs(900);
        let (state, _) = full_poll(&codec);
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/1"),
                schema: schema(VALVE_REQUEST_SCHEMA_TAG),
                payload: json!({ "active": true }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(plan.request.target(), "/cm?sid=1&en=1&t=600");
    }

    #[test]
    fn closing_a_zone_sends_no_duration() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/0"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": false }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(plan.request.target(), "/cm?sid=0&en=0");
    }

    #[test]
    fn a_duration_only_request_never_actuates() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (next, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/1"),
                schema: schema(VALVE_REQUEST_SCHEMA_TAG),
                payload: json!({ "set_duration": 900 }),
            },
        );
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, IrrigationEffect::SendRequest { .. })),
            "a duration write must not open a valve"
        );
        assert_eq!(
            next.zones.get(&1).and_then(|zone| zone.set_duration_secs),
            Some(900)
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Respond { schema, payload, .. }
                if schema.as_str() == VALVE_SCHEMA_TAG && payload["set_duration_secs"] == json!(900)
        )));
    }

    #[test]
    fn a_refused_command_never_reaches_the_controller() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);

        for (key_raw, schema_raw, payload, code) in [
            (
                "zones/99",
                VALVE_SCHEMA_TAG,
                json!({ "active": true }),
                "unknown_thing",
            ),
            (
                "zones/1",
                IRRIGATION_STATUS_SCHEMA_TAG,
                json!({ "active": true }),
                "unsupported_schema",
            ),
            (
                "zones/1",
                VALVE_SCHEMA_TAG,
                json!({ "set_duration_secs": 0 }),
                "invalid_payload",
            ),
            (
                "zones/1",
                VALVE_SCHEMA_TAG,
                json!({ "set_duration_secs": -30 }),
                "invalid_payload",
            ),
            ("zones/1", VALVE_SCHEMA_TAG, json!({}), "invalid_payload"),
            (
                "controller",
                VALVE_SCHEMA_TAG,
                json!({ "active": true }),
                "unsupported_schema",
            ),
            (
                "controller",
                IRRIGATION_CONTROL_SCHEMA_TAG,
                json!({ "action": "reboot" }),
                "invalid_payload",
            ),
            (
                "controller",
                IRRIGATION_CONTROL_SCHEMA_TAG,
                json!({ "action": "rain_delay" }),
                "invalid_payload",
            ),
        ] {
            let (_, effects) = codec.reduce(
                &state,
                IrrigationInput::Command {
                    key: key(key_raw),
                    schema: schema(schema_raw),
                    payload,
                },
            );
            assert!(
                effects.iter().any(|effect| matches!(
                    effect,
                    IrrigationEffect::Rejected { code: actual, .. } if *actual == code
                )),
                "{key_raw} under {schema_raw} must be refused with {code}: {effects:?}"
            );
            assert!(!effects
                .iter()
                .any(|effect| matches!(effect, IrrigationEffect::SendRequest { .. })));
        }
    }

    #[test]
    fn a_disabled_or_master_zone_refuses_to_open() {
        let codec = IrrigationCodec::new();
        let mut state = IrrigationState::default();
        for (purpose, body) in [
            (RequestPurpose::StationStatus, STATION_STATUS),
            (
                RequestPurpose::StationNames,
                r#"{"snames":["S01","S02"],"stn_dis":[2]}"#,
            ),
            (RequestPurpose::Options, r#"{"mas":1,"wl":100}"#),
        ] {
            let (next, _) = poll(&codec, &state, purpose, body);
            state = next;
        }
        assert!(state.zones.get(&1).is_some_and(|zone| zone.disabled));
        assert!(state.zones.get(&0).is_some_and(|zone| zone.master));

        let (_, disabled) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/1"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": true }),
            },
        );
        assert!(disabled.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Rejected {
                code: "zone_disabled",
                ..
            }
        )));

        let (_, master) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/0"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": true }),
            },
        );
        assert!(master.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Rejected {
                code: "master_zone_not_operable",
                ..
            }
        )));

        // Closing a master zone is still allowed: it is the safe direction.
        let (_, close) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/0"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": false }),
            },
        );
        assert!(close
            .iter()
            .any(|effect| matches!(effect, IrrigationEffect::SendRequest { .. })));
    }

    #[test]
    fn an_acknowledged_open_projects_state_and_answers() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/1"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": true, "set_duration_secs": 300 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a request plan");

        let (next, reply) = codec.reduce(
            &state,
            IrrigationInput::CommandReply {
                plan,
                body: br#"{"result":1}"#.to_vec(),
            },
        );
        let zone = next.zones.get(&1).expect("the zone");
        assert_eq!(zone.open, Some(true));
        assert_eq!(zone.remaining_secs, Some(300));
        assert_eq!(zone.set_duration_secs, Some(300));
        assert_eq!(zone.program_id, Some(MANUAL_PROGRAM_ID));
        assert_eq!(zone.queued, Some(false));

        assert!(reply.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Respond { schema, payload, .. }
                if schema.as_str() == VALVE_SCHEMA_TAG
                    && payload["in_use"] == json!(true)
                    && payload["set_duration_secs"] == json!(300)
        )));
        assert_eq!(
            fact_keys(&reply),
            vec![("zones/1".to_string(), VALVE_SCHEMA_TAG.to_string())]
        );
    }

    #[test]
    fn a_refused_command_reply_is_rejected_with_a_code() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: key("zones/1"),
                schema: schema(VALVE_SCHEMA_TAG),
                payload: json!({ "active": true }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a request plan");

        for (body, code) in [
            (br#"{"result":2}"#.to_vec(), "device_unauthorized"),
            (br#"{"result":17}"#.to_vec(), "device_rejected"),
            (br#"{"result":48}"#.to_vec(), "device_rejected"),
            (b"not json".to_vec(), "device_rejected"),
        ] {
            let (next, reply) = codec.reduce(
                &state,
                IrrigationInput::CommandReply {
                    plan: plan.clone(),
                    body,
                },
            );
            assert_eq!(next, state, "a refused command must not change state");
            assert!(reply.iter().any(|effect| matches!(
                effect,
                IrrigationEffect::Rejected { code: actual, .. } if *actual == code
            )));
            assert!(!reply
                .iter()
                .any(|effect| matches!(effect, IrrigationEffect::Respond { .. })));
        }
    }

    #[test]
    fn stop_all_closes_every_zone_and_projects_the_controller() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: controller_key(),
                schema: schema(IRRIGATION_CONTROL_SCHEMA_TAG),
                payload: json!({ "action": "stop_all" }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(plan.request.target(), "/cv?rsn=1");

        let (next, reply) = codec.reduce(
            &state,
            IrrigationInput::CommandReply {
                plan,
                body: br#"{"result":1}"#.to_vec(),
            },
        );
        assert!(next.zones.values().all(|zone| zone.open == Some(false)));
        assert!(next.zones.values().all(|zone| zone.queued == Some(false)));
        assert!(next
            .zones
            .values()
            .all(|zone| zone.remaining_secs == Some(0)));
        assert_eq!(
            next.controller
                .as_ref()
                .map(|controller| controller.zones_running),
            Some(0)
        );
        assert!(reply.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Respond { schema, payload, .. }
                if schema.as_str() == IRRIGATION_CONTROL_SCHEMA_TAG
                    && payload["action"] == json!("stop_all")
        )));
    }

    #[test]
    fn a_rain_delay_is_bounded_and_projected() {
        let codec = IrrigationCodec::new().with_max_rain_delay_hours(48);
        let (state, _) = full_poll(&codec);
        let (_, effects) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: controller_key(),
                schema: schema(IRRIGATION_CONTROL_SCHEMA_TAG),
                payload: json!({ "action": "rain_delay", "hours": 5_000 }),
            },
        );
        let plan = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(plan.request.target(), "/cv?rd=48");
        assert!(effects.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Diagnostic {
                code: "rain_delay_capped",
                ..
            }
        )));

        let (next, _) = codec.reduce(
            &state,
            IrrigationInput::CommandReply {
                plan,
                body: br#"{"result":1}"#.to_vec(),
            },
        );
        let controller = next.controller.expect("a controller");
        assert_eq!(controller.rain_delay, Some(true));
        assert_eq!(controller.rain_delay_remaining_secs, Some(48 * 3_600));

        let (_, clear) = codec.reduce(
            &state,
            IrrigationInput::Command {
                key: controller_key(),
                schema: schema(IRRIGATION_CONTROL_SCHEMA_TAG),
                payload: json!({ "action": "clear_rain_delay" }),
            },
        );
        let plan = clear
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::SendRequest { plan } => Some(plan.clone()),
                _ => None,
            })
            .expect("a request plan");
        assert_eq!(plan.request.target(), "/cv?rd=0");
    }

    #[test]
    fn a_failed_publish_is_republished_on_the_next_poll() {
        let codec = IrrigationCodec::new();
        let (state, effects) = full_poll(&codec);
        assert!(!fact_keys(&effects).is_empty());

        let (after_failure, diagnostic) = codec.reduce(
            &state,
            IrrigationInput::EmitFailed {
                key: key("zones/0"),
                schema: schema(VALVE_SCHEMA_TAG),
            },
        );
        assert!(diagnostic.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Diagnostic {
                code: "fact_not_published",
                ..
            }
        )));
        let (_, again) = poll(
            &codec,
            &after_failure,
            RequestPurpose::StationStatus,
            STATION_STATUS,
        );
        assert_eq!(
            fact_keys(&again),
            vec![("zones/0".to_string(), VALVE_SCHEMA_TAG.to_string())],
            "only the failed fact is republished"
        );
    }

    #[test]
    fn a_failed_mount_is_offered_again_on_the_next_poll() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (after_failure, diagnostic) = codec.reduce(
            &state,
            IrrigationInput::MountFailed {
                key: key("zones/2"),
            },
        );
        assert!(diagnostic.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Diagnostic {
                code: "mount_failed",
                ..
            }
        )));
        let (_, again) = poll(
            &codec,
            &after_failure,
            RequestPurpose::StationStatus,
            STATION_STATUS,
        );
        assert!(again.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::MountThing { key, .. } if key.as_str() == "zones/2"
        )));
    }

    #[test]
    fn an_unusable_document_produces_a_diagnostic_and_no_state_change() {
        let codec = IrrigationCodec::new();
        let (state, effects) = poll(
            &codec,
            &IrrigationState::default(),
            RequestPurpose::StationStatus,
            r#"{"result":2}"#,
        );
        assert!(state.zones.is_empty());
        assert!(effects.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Diagnostic {
                code: "station_status_unusable",
                ..
            }
        )));

        let (_, effects) = poll(
            &codec,
            &IrrigationState::default(),
            RequestPurpose::ManualRun,
            r#"{"result":1}"#,
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            IrrigationEffect::Diagnostic {
                code: "unexpected_poll_purpose",
                ..
            }
        )));
    }

    #[test]
    fn a_transport_failure_is_a_diagnostic_not_a_state_change() {
        let codec = IrrigationCodec::new();
        let (state, _) = full_poll(&codec);
        let (next, effects) = codec.reduce(
            &state,
            IrrigationInput::TransportFailed {
                purpose: RequestPurpose::StationStatus,
                message: "connect to 192.168.0.20:80 timed out\r\n".to_string(),
            },
        );
        assert_eq!(next, state);
        let diagnostic = effects
            .iter()
            .find_map(|effect| match effect {
                IrrigationEffect::Diagnostic { code, message } => Some((*code, message.clone())),
                _ => None,
            })
            .expect("a diagnostic");
        assert_eq!(diagnostic.0, "station_status_transport_failed");
        assert!(!diagnostic.1.contains('\n'));
    }

    #[test]
    fn valve_payload_needs_an_open_bit() {
        assert!(valve_payload(&ZoneState::default()).is_none());
        assert!(valve_payload(&ZoneState {
            open: Some(false),
            ..ZoneState::default()
        })
        .is_some());
    }

    #[test]
    fn parse_valve_payload_accepts_the_bridge_field_names() {
        let max = DEFAULT_MAX_RUN_SECS;
        assert_eq!(
            parse_valve_payload(
                &json!({ "active": true, "set_duration_secs": 60 }),
                max,
                600
            ),
            Ok(ValveCommand::Open {
                secs: 60,
                capped: false
            })
        );
        assert_eq!(
            parse_valve_payload(&json!({ "on": 1, "set_duration": 90 }), max, 600),
            Ok(ValveCommand::Open {
                secs: 90,
                capped: false
            })
        );
        assert_eq!(
            parse_valve_payload(&json!({ "system_active": true, "duration": 30 }), max, 600),
            Ok(ValveCommand::Open {
                secs: 30,
                capped: false
            })
        );
        assert_eq!(
            parse_valve_payload(&json!({ "active": 0 }), max, 600),
            Ok(ValveCommand::Close)
        );
        assert_eq!(
            parse_valve_payload(&json!({ "set_duration_secs": 120 }), max, 600),
            Ok(ValveCommand::SetDuration {
                secs: 120,
                capped: false
            })
        );
        assert_eq!(
            parse_valve_payload(
                &json!({ "active": true, "set_duration_secs": 100_000 }),
                max,
                600
            ),
            Ok(ValveCommand::Open {
                secs: max,
                capped: true
            })
        );
        assert!(parse_valve_payload(&json!({ "active": "yes" }), max, 600).is_err());
        assert!(parse_valve_payload(&json!({ "set_duration_secs": 1.5 }), max, 600).is_err());
    }

    #[test]
    fn valve_command_renders_without_a_credential_or_a_device_string() {
        assert_eq!(
            ValveCommand::Open {
                secs: 60,
                capped: false
            }
            .to_string(),
            "open for 60s"
        );
        assert_eq!(ValveCommand::Close.to_string(), "close");
        assert_eq!(
            ValveCommand::SetDuration {
                secs: 60,
                capped: true
            }
            .to_string(),
            "set duration 60s (capped)"
        );
    }
}
