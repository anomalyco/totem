//! Pure Bambu Lab LAN-mode codec: report JSON in, [`ThingDelta`]s out; commands in, publish
//! frames out.
//!
//! Nothing in this module opens a socket, reads a clock, takes a lock, spawns a task or touches
//! the host runtime. [`BambuCodec::decode_frame`] is a function from `(state, frame)` to
//! `(next state, deltas)` and [`BambuCodec::encode_command`] is a function from
//! `(state, key, command)` to the publish frame that performs it, so a recorded report replays
//! to exactly the same deltas as a live one.
//!
//! # Report shape
//!
//! A LAN-mode printer publishes one JSON document per report. Telemetry lives under `print`;
//! a few firmware versions publish a bare object instead, so both shapes are accepted. The
//! fields this codec reads are, in Bambu's own spelling:
//!
//! | Field | Meaning |
//! | --- | --- |
//! | `gcode_state` | `IDLE`, `PREPARE`, `RUNNING`, `PAUSE`, `FINISH`, `FAILED` |
//! | `mc_percent` | print progress, `0..=100` |
//! | `mc_remaining_time` | minutes remaining |
//! | `layer_num` / `total_layer_num` | current and total layer |
//! | `nozzle_temper` / `nozzle_target_temper` | nozzle reading and setpoint |
//! | `bed_temper` / `bed_target_temper` | bed reading and setpoint |
//! | `chamber_temper` | chamber reading, when the model has a sensor |
//! | `lights_report` | `[{"node":"chamber_light","mode":"on"}]` |
//! | `ams` | AMS units and their trays |
//! | `hms` | health-management errors |
//! | `spd_lvl` | speed level `1..=4` |
//!
//! Numeric fields may arrive as JSON numbers or as decimal strings; both are read. A value
//! outside its plausibility bound is dropped rather than clamped, and an unknown state word is
//! ignored rather than guessed, so the adapter never publishes a reading it did not receive.
//!
//! # Bounds
//!
//! Every input is bounded before it is parsed: topic and payload size, serial length, AMS units
//! and trays, HMS error count and filament-name length. Exceeding a bound is either an error (an
//! oversized payload is a transport fault) or a deterministic truncation, never an unbounded
//! allocation.
//!
//! # Security boundary
//!
//! Every [`ThingKey`] is built from [`slugify`] of the configured serial plus a fixed role
//! segment. No report-supplied string ever becomes a key, a schema tag or a publish topic. The
//! command path builds a document from literals plus parsed numbers and a fixed access-code-free
//! command vocabulary, so a hostile bus payload can neither escape the adapter's owned prefix nor
//! redirect a command to another printer.

use serde_json::{json, Map, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingDelta, ThingKey};

/// Schema tag of the printer state and control thing.
pub const PRINTER3D_SCHEMA_TAG: &str = "printer3d@1";
/// Schema tag of a temperature reading.
pub const TEMPERATURE_SCHEMA_TAG: &str = "temperature@1";
/// Schema tag of the chamber-light switch.
pub const SWITCH_SCHEMA_TAG: &str = "switch@1";

/// Schema tags this adapter classifies as safety-critical.
pub const CRITICAL_SCHEMA_TAGS: &[&str] = &[PRINTER3D_SCHEMA_TAG];

/// Largest accepted topic, in bytes.
pub const MAX_TOPIC_BYTES: usize = 512;
/// Largest accepted report payload, in bytes.
///
/// AMS inventories with four units and full tray metadata are large; a megabyte is generous and
/// still bounds one report.
pub const MAX_PAYLOAD_BYTES: usize = 1_048_576;
/// Largest accepted printer serial, in bytes.
pub const MAX_SERIAL_BYTES: usize = 64;
/// Longest slug a serial is reduced to.
pub const MAX_SLUG_BYTES: usize = 48;
/// Largest filament name kept, in bytes.
pub const MAX_FILAMENT_BYTES: usize = 24;
/// Largest number of AMS units followed.
pub const MAX_AMS_UNITS: usize = 4;
/// Largest number of trays followed per AMS unit.
pub const MAX_TRAYS_PER_UNIT: usize = 4;
/// Largest total number of AMS trays kept.
pub const MAX_AMS_TRAYS: usize = MAX_AMS_UNITS * MAX_TRAYS_PER_UNIT;
/// Largest number of HMS errors kept.
pub const MAX_HMS_ERRORS: usize = 32;
/// Highest progress percentage accepted.
pub const MAX_PROGRESS_PERCENT: u8 = 100;
/// Remaining-filament percentage at or below which a tray is reported as low.
pub const LOW_REMAINING_PERCENT: u8 = 10;
/// Lowest plausible temperature accepted, in Celsius.
pub const MIN_TEMPERATURE_CELSIUS: f64 = -50.0;
/// Highest plausible temperature accepted, in Celsius.
pub const MAX_TEMPERATURE_CELSIUS: f64 = 500.0;

/// Returns `true` for a schema tag that must be registered as `SafetyClass::Critical`.
#[must_use]
pub fn is_critical_schema_tag(tag: &str) -> bool {
    CRITICAL_SCHEMA_TAGS.contains(&tag)
}

/// One printer state word as Bambu reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GcodeState {
    /// Powered and not running a job.
    Idle,
    /// Warming up or loading a job.
    Preparing,
    /// Executing a job.
    Printing,
    /// Paused mid-job.
    Paused,
    /// A job completed.
    Finished,
    /// A job failed.
    Failed,
}

impl GcodeState {
    /// Every state, in lifecycle order.
    pub const ALL: [GcodeState; 6] = [
        GcodeState::Idle,
        GcodeState::Preparing,
        GcodeState::Printing,
        GcodeState::Paused,
        GcodeState::Finished,
        GcodeState::Failed,
    ];

    /// The normalized word this codec emits.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Preparing => "preparing",
            Self::Printing => "printing",
            Self::Paused => "paused",
            Self::Finished => "finished",
            Self::Failed => "failed",
        }
    }

    /// Parses a Bambu report word. Unknown words are `None`, never a guess.
    #[must_use]
    pub fn from_report(raw: &str) -> Option<Self> {
        match raw.trim() {
            "IDLE" => Some(Self::Idle),
            "PREPARE" => Some(Self::Preparing),
            "RUNNING" => Some(Self::Printing),
            "PAUSE" => Some(Self::Paused),
            "FINISH" => Some(Self::Finished),
            "FAILED" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// One print-speed preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SpeedLevel {
    /// Silent, the slowest and quietest preset.
    Silent,
    /// Standard.
    Standard,
    /// Sport.
    Sport,
    /// Ludicrous, the fastest preset.
    Ludicrous,
}

impl SpeedLevel {
    /// Every preset, slowest first.
    pub const ALL: [SpeedLevel; 4] = [
        SpeedLevel::Silent,
        SpeedLevel::Standard,
        SpeedLevel::Sport,
        SpeedLevel::Ludicrous,
    ];

    /// The normalized word this codec emits and accepts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Silent => "silent",
            Self::Standard => "standard",
            Self::Sport => "sport",
            Self::Ludicrous => "ludicrous",
        }
    }

    /// The numeric `print_speed` parameter Bambu expects.
    #[must_use]
    pub const fn as_param(self) -> &'static str {
        match self {
            Self::Silent => "1",
            Self::Standard => "2",
            Self::Sport => "3",
            Self::Ludicrous => "4",
        }
    }

    /// Parses a normalized speed word.
    #[must_use]
    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "silent" => Some(Self::Silent),
            "standard" => Some(Self::Standard),
            "sport" => Some(Self::Sport),
            "ludicrous" => Some(Self::Ludicrous),
            _ => None,
        }
    }

    /// Parses the numeric level `1..=4`.
    #[must_use]
    pub fn from_level(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::Silent),
            2 => Some(Self::Standard),
            3 => Some(Self::Sport),
            4 => Some(Self::Ludicrous),
            _ => None,
        }
    }
}

/// One thing this adapter owns for a printer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BambuThing {
    /// The printer state and control surface (`printer3d@1`, safety-critical).
    Printer,
    /// The nozzle temperature reading (`temperature@1`).
    NozzleTemperature,
    /// The bed temperature reading (`temperature@1`).
    BedTemperature,
    /// The chamber temperature reading (`temperature@1`).
    ChamberTemperature,
    /// The chamber light switch (`switch@1`).
    ChamberLight,
}

impl BambuThing {
    /// Every thing, in key order.
    pub const ALL: [BambuThing; 5] = [
        BambuThing::Printer,
        BambuThing::NozzleTemperature,
        BambuThing::BedTemperature,
        BambuThing::ChamberTemperature,
        BambuThing::ChamberLight,
    ];

    /// The last key segment of this thing.
    #[must_use]
    pub const fn key_segment(self) -> &'static str {
        match self {
            Self::Printer => "printer",
            Self::NozzleTemperature => "nozzle-temperature",
            Self::BedTemperature => "bed-temperature",
            Self::ChamberTemperature => "chamber-temperature",
            Self::ChamberLight => "chamber-light",
        }
    }

    /// The schema tag this thing advertises.
    #[must_use]
    pub const fn schema_tag(self) -> &'static str {
        match self {
            Self::Printer => PRINTER3D_SCHEMA_TAG,
            Self::NozzleTemperature | Self::BedTemperature | Self::ChamberTemperature => {
                TEMPERATURE_SCHEMA_TAG
            }
            Self::ChamberLight => SWITCH_SCHEMA_TAG,
        }
    }

    /// Whether this thing accepts a command.
    #[must_use]
    pub const fn is_commandable(self) -> bool {
        matches!(self, Self::Printer | Self::ChamberLight)
    }

    /// The thing whose key segment is `segment`, if any.
    #[must_use]
    pub fn from_key_segment(segment: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|thing| thing.key_segment() == segment)
    }
}

/// One AMS tray as this codec remembers it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AmsTray {
    /// AMS unit id, bounded to `0..=255`.
    pub unit: u8,
    /// Tray slot id within the unit, bounded to `0..=255`.
    pub slot: u8,
    /// Filament type, sanitized and truncated.
    pub filament: Option<String>,
    /// Filament colour as `#RRGGBB`, when the report carried a valid hex value.
    pub color: Option<String>,
    /// Remaining filament percentage, when the printer reports one.
    pub remaining_percent: Option<u8>,
}

impl AmsTray {
    /// The JSON object this tray contributes to `printer3d@1`.
    #[must_use]
    pub fn payload(&self) -> Value {
        let mut map = Map::new();
        map.insert("unit".to_string(), json!(self.unit));
        map.insert("slot".to_string(), json!(self.slot));
        if let Some(filament) = &self.filament {
            map.insert("filament".to_string(), json!(filament));
        }
        if let Some(color) = &self.color {
            map.insert("color".to_string(), json!(color));
        }
        if let Some(remaining) = self.remaining_percent {
            map.insert("remaining_percent".to_string(), json!(remaining));
            map.insert("low".to_string(), json!(remaining <= LOW_REMAINING_PERCENT));
        }
        Value::Object(map)
    }
}

/// One health-management error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, PartialOrd, Ord)]
pub struct HmsError {
    /// The error's attribute word.
    pub attr: u32,
    /// The error's code word.
    pub code: u32,
}

impl HmsError {
    /// The JSON object this error contributes to `printer3d@1`.
    #[must_use]
    pub fn payload(&self) -> Value {
        json!({ "attr": self.attr, "code": self.code })
    }
}

/// Everything the codec remembers between reports.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BambuState {
    /// The last state word the printer reported.
    pub gcode_state: Option<GcodeState>,
    /// Print progress percentage.
    pub progress_percent: Option<u8>,
    /// Whole minutes remaining.
    pub remaining_minutes: Option<u32>,
    /// Current layer.
    pub layer: Option<u32>,
    /// Total layers in the job.
    pub total_layers: Option<u32>,
    /// Nozzle reading, in Celsius.
    pub nozzle_temperature: Option<f64>,
    /// Nozzle setpoint, in Celsius.
    pub nozzle_target: Option<f64>,
    /// Bed reading, in Celsius.
    pub bed_temperature: Option<f64>,
    /// Bed setpoint, in Celsius.
    pub bed_target: Option<f64>,
    /// Chamber reading, in Celsius.
    pub chamber_temperature: Option<f64>,
    /// Chamber light state.
    pub chamber_light: Option<bool>,
    /// Print-speed preset, when reported.
    pub speed: Option<SpeedLevel>,
    /// AMS trays, in report order.
    pub ams: Vec<AmsTray>,
    /// HMS errors, in report order.
    pub hms: Vec<HmsError>,
    /// Last sequence id this codec used, so the next command is `sequence_id + 1`.
    pub sequence_id: u64,
    /// Number of reports folded in, for diagnostics.
    pub reports: u64,
}

impl BambuState {
    /// Returns `true` when the printer is executing a job.
    #[must_use]
    pub fn is_printing(&self) -> bool {
        self.gcode_state == Some(GcodeState::Printing)
    }
}

/// One command the bus can send this adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct BambuCommand {
    /// The schema the command arrived under.
    pub schema: SchemaTag,
    /// The command payload.
    pub payload: Value,
}

/// One publish frame the shell must send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BambuFrame {
    /// The full topic.
    pub topic: String,
    /// The JSON document, as bytes.
    pub payload: Vec<u8>,
    /// Whether the broker should retain it.
    pub retained: bool,
}

/// A validated printer action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrinterAction {
    /// Pause the running job.
    Pause,
    /// Resume a paused job.
    Resume,
    /// Stop the job.
    Stop,
    /// Select a speed preset.
    SetSpeed(SpeedLevel),
    /// Turn the chamber light on or off.
    SetChamberLight(bool),
    /// Ask the printer to publish its complete current state.
    PushAll,
}

/// Reduces a serial to a safe key segment.
///
/// ASCII alphanumerics are lower-cased, every other character becomes a single `-`, runs of
/// separators collapse, the result is trimmed and truncated to [`MAX_SLUG_BYTES`], and an empty
/// result becomes `printer`. The output can only contain characters a [`ThingKey`] segment
/// accepts.
#[must_use]
pub fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SLUG_BYTES));
    let mut pending_separator = false;
    for ch in raw.chars() {
        if out.len() >= MAX_SLUG_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            if pending_separator && out.len() < MAX_SLUG_BYTES {
                out.push('-');
            }
            pending_separator = false;
            if out.len() < MAX_SLUG_BYTES {
                out.push(ch.to_ascii_lowercase());
            }
        } else if !out.is_empty() {
            pending_separator = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "printer".to_string()
    } else {
        trimmed
    }
}

/// The slug one serial owns.
#[must_use]
pub fn printer_slug(serial: &str) -> String {
    slugify(serial)
}

/// Whether `serial` is safe to place in one MQTT topic segment and one thing key.
#[must_use]
pub fn is_safe_serial(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= MAX_SERIAL_BYTES
        && serial
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Builds the key of one of a printer's things.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the serial is not a safe topic segment or the derived key
/// would be invalid.
pub fn thing_key(serial: &str, thing: BambuThing) -> Result<ThingKey, AlgebraError> {
    let raw = format!("{}/{}", printer_slug(serial), thing.key_segment());
    if !is_safe_serial(serial) {
        return Err(AlgebraError::InvalidKey {
            key: raw,
            reason: format!(
                "serial is not a safe topic segment of at most {MAX_SERIAL_BYTES} bytes"
            ),
        });
    }
    ThingKey::new(raw)
}

/// Builds the key of a printer's `printer3d@1` thing.
///
/// # Errors
///
/// Whatever [`thing_key`] reports.
pub fn printer_key(serial: &str) -> Result<ThingKey, AlgebraError> {
    thing_key(serial, BambuThing::Printer)
}

/// Parses a thing key back into the thing it names for `serial`.
///
/// Returns `None` for a key owned by another printer or for an unknown role segment.
#[must_use]
pub fn parse_thing_key(key: &ThingKey, serial: &str) -> Option<BambuThing> {
    let segments = key.segments();
    if segments.len() != 2 || segments[0] != printer_slug(serial) {
        return None;
    }
    BambuThing::from_key_segment(segments[1])
}

/// Parses a `printer3d@1` command payload.
///
/// Accepted shapes:
///
/// ```json
/// {"action":"pause"}
/// {"action":"resume"}
/// {"action":"stop"}
/// {"action":"set_speed","speed":"sport"}
/// {"action":"set_speed","level":3}
/// {"action":"set_chamber_light","on":true}
/// {"action":"pushall"}
/// ```
///
/// `command` is accepted as an alias for `action`.
///
/// # Errors
///
/// A human-readable reason when the payload carries no recognised action or a malformed
/// argument.
pub fn parse_printer_action(payload: &Value) -> Result<PrinterAction, String> {
    let Some(object) = payload.as_object() else {
        return Err("a printer3d@1 command must be a JSON object".to_string());
    };
    let action = object
        .get("action")
        .or_else(|| object.get("command"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|action| !action.is_empty())
        .ok_or_else(|| "a printer3d@1 command must carry a string 'action'".to_string())?;

    match action.to_ascii_lowercase().as_str() {
        "pause" => Ok(PrinterAction::Pause),
        "resume" => Ok(PrinterAction::Resume),
        "stop" => Ok(PrinterAction::Stop),
        "pushall" => Ok(PrinterAction::PushAll),
        "set_speed" | "set-speed" => {
            let speed = object
                .get("speed")
                .and_then(Value::as_str)
                .and_then(SpeedLevel::from_name);
            let level = object
                .get("level")
                .and_then(integer_value)
                .and_then(SpeedLevel::from_level);
            speed.or(level).map(PrinterAction::SetSpeed).ok_or_else(|| {
                "set_speed needs a known 'speed' word or a 'level' in 1..=4".to_string()
            })
        }
        "set_chamber_light" | "set-chamber-light" => object
            .get("on")
            .and_then(Value::as_bool)
            .map(PrinterAction::SetChamberLight)
            .ok_or_else(|| "set_chamber_light needs a boolean 'on'".to_string()),
        other => Err(format!("unknown printer action '{other}'")),
    }
}

/// Parses a `switch@1` payload into the light state it requests.
///
/// # Errors
///
/// A human-readable reason when the payload carries no boolean `on`.
pub fn parse_switch_on(payload: &Value) -> Result<bool, String> {
    payload
        .get("on")
        .and_then(Value::as_bool)
        .ok_or_else(|| "a switch@1 command must carry a boolean 'on'".to_string())
}

/// The pure codec: one configured serial and the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BambuCodec {
    serial: String,
    report_topic: String,
    request_topic: String,
    max_payload_bytes: usize,
}

impl BambuCodec {
    /// Creates a codec for one printer serial.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] when the serial is empty, too long, or carries a byte that
    /// cannot appear in one MQTT topic segment.
    pub fn new(serial: impl Into<String>) -> Result<Self, AlgebraError> {
        let serial = serial.into();
        if !is_safe_serial(&serial) {
            return Err(AlgebraError::InvalidKey {
                key: serial,
                reason: format!(
                    "a printer serial must be 1..={MAX_SERIAL_BYTES} ASCII alphanumerics, '-' or '_'"
                ),
            });
        }
        Ok(Self {
            report_topic: format!("device/{serial}/report"),
            request_topic: format!("device/{serial}/request"),
            serial,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
        })
    }

    /// Narrows the largest accepted report payload.
    #[must_use]
    pub fn with_max_payload_bytes(mut self, bytes: usize) -> Self {
        self.max_payload_bytes = bytes.max(1);
        self
    }

    /// The configured serial.
    #[must_use]
    pub fn serial(&self) -> &str {
        &self.serial
    }

    /// The report topic a host transport must subscribe to.
    #[must_use]
    pub fn report_topic(&self) -> &str {
        &self.report_topic
    }

    /// The request topic every command publishes to.
    #[must_use]
    pub fn request_topic(&self) -> &str {
        &self.request_topic
    }

    /// The MQTT topic filters a host transport must subscribe to.
    #[must_use]
    pub fn subscription_filters(&self) -> Vec<String> {
        vec![self.report_topic.clone()]
    }

    /// Folds one inbound frame into the next state and the deltas it implies.
    ///
    /// A frame on any topic other than this printer's report topic produces no delta and leaves
    /// the state untouched.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Decode`] for an oversized topic or payload, a payload that is not a JSON
    /// object, or a report the shape rules cannot read.
    pub fn decode_frame(
        &self,
        state: &BambuState,
        frame: BambuFrame,
    ) -> Result<(BambuState, Vec<ThingDelta>), AlgebraError> {
        if frame.topic.len() > MAX_TOPIC_BYTES {
            return Err(decode_error(format!(
                "topic of {} bytes exceeds the {MAX_TOPIC_BYTES} byte limit",
                frame.topic.len()
            )));
        }
        if frame.payload.len() > self.max_payload_bytes {
            return Err(decode_error(format!(
                "payload of {} bytes exceeds the {} byte limit",
                frame.payload.len(),
                self.max_payload_bytes
            )));
        }
        if frame.topic != self.report_topic {
            return Ok((state.clone(), Vec::new()));
        }

        let value: Value = serde_json::from_slice(&frame.payload)
            .map_err(|err| decode_error(format!("report is not valid JSON: {err}")))?;
        let Some(object) = value.as_object() else {
            return Err(decode_error("report must be a JSON object".to_string()));
        };
        let print = match object.get("print") {
            Some(Value::Object(map)) => map,
            Some(_) => {
                return Err(decode_error(
                    "the 'print' field must be a JSON object".to_string(),
                ))
            }
            None => object,
        };

        let mut next = state.clone();
        next.reports = next.reports.saturating_add(1);
        apply_report(&mut next, print);

        let deltas = self.deltas(state, &next);
        Ok((next, deltas))
    }

    /// Encodes one bus command into the publish frame that performs it.
    ///
    /// The returned state carries the incremented `sequence_id`, so two commands built from the
    /// same state are impossible to confuse and replay is deterministic.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnknownThing`] when the key does not name one of this printer's things,
    /// [`AlgebraError::UnsupportedCommand`] when the schema or payload is not one the thing
    /// accepts or the printer state makes the transition impossible, and
    /// [`AlgebraError::Encode`] when the document cannot be serialized.
    pub fn encode_command(
        &self,
        state: &BambuState,
        key: &ThingKey,
        command: BambuCommand,
    ) -> Result<(BambuState, BambuFrame), AlgebraError> {
        let thing = parse_thing_key(key, &self.serial)
            .ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?;
        if command.schema.as_str() != thing.schema_tag() {
            return Err(unsupported(format!(
                "thing '{key}' speaks '{}', not '{}'",
                thing.schema_tag(),
                command.schema.as_str()
            )));
        }

        let action = match thing {
            BambuThing::Printer => parse_printer_action(&command.payload)
                .map_err(|reason| unsupported(format!("invalid printer3d@1 payload: {reason}")))?,
            BambuThing::ChamberLight => parse_switch_on(&command.payload)
                .map(PrinterAction::SetChamberLight)
                .map_err(|reason| unsupported(format!("invalid switch@1 payload: {reason}")))?,
            BambuThing::NozzleTemperature
            | BambuThing::BedTemperature
            | BambuThing::ChamberTemperature => {
                return Err(unsupported(format!(
                    "thing '{key}' is a temperature reading and cannot be commanded"
                )))
            }
        };

        check_transition(state, action)?;
        let sequence = state.sequence_id.saturating_add(1);
        let payload = encode_action(sequence, action);
        let body = serde_json::to_vec(&payload).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })?;
        let mut next = state.clone();
        next.sequence_id = sequence;
        Ok((
            next,
            BambuFrame {
                topic: self.request_topic.clone(),
                payload: body,
                retained: false,
            },
        ))
    }

    /// Encodes the `pushall` request a host sends after connecting, so the adapter starts from a
    /// complete report rather than an empty state.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] when the document cannot be serialized.
    pub fn pushall_frame(
        &self,
        state: &BambuState,
    ) -> Result<(BambuState, BambuFrame), AlgebraError> {
        let sequence = state.sequence_id.saturating_add(1);
        let payload = encode_action(sequence, PrinterAction::PushAll);
        let body = serde_json::to_vec(&payload).map_err(|err| AlgebraError::Encode {
            message: err.to_string(),
        })?;
        let mut next = state.clone();
        next.sequence_id = sequence;
        Ok((
            next,
            BambuFrame {
                topic: self.request_topic.clone(),
                payload: body,
                retained: false,
            },
        ))
    }

    /// The deltas that carry `previous` to `next`, omitting anything unchanged.
    fn deltas(&self, previous: &BambuState, next: &BambuState) -> Vec<ThingDelta> {
        let mut deltas = Vec::new();

        if let Some(payload) = printer_payload(next) {
            if printer_payload(previous).as_ref() != Some(&payload) {
                if let Ok(key) = printer_key(&self.serial) {
                    deltas.push(upsert(key, PRINTER3D_SCHEMA_TAG, payload));
                }
            }
        }

        let temperatures = [
            (
                BambuThing::NozzleTemperature,
                previous.nozzle_temperature,
                next.nozzle_temperature,
            ),
            (
                BambuThing::BedTemperature,
                previous.bed_temperature,
                next.bed_temperature,
            ),
            (
                BambuThing::ChamberTemperature,
                previous.chamber_temperature,
                next.chamber_temperature,
            ),
        ];
        for (thing, before, after) in temperatures {
            let Some(celsius) = after else {
                continue;
            };
            if before == after {
                continue;
            }
            if let Ok(key) = thing_key(&self.serial, thing) {
                deltas.push(upsert(
                    key,
                    TEMPERATURE_SCHEMA_TAG,
                    temperature_payload(celsius),
                ));
            }
        }

        if next.chamber_light.is_some() && next.chamber_light != previous.chamber_light {
            if let (Some(on), Ok(key)) = (
                next.chamber_light,
                thing_key(&self.serial, BambuThing::ChamberLight),
            ) {
                deltas.push(upsert(key, SWITCH_SCHEMA_TAG, json!({ "on": on })));
            }
        }

        deltas
    }
}

/// Applies one parsed report object to `state` without touching anything it does not report.
fn apply_report(state: &mut BambuState, print: &Map<String, Value>) {
    if let Some(word) = print.get("gcode_state").and_then(Value::as_str) {
        if let Some(parsed) = GcodeState::from_report(word) {
            state.gcode_state = Some(parsed);
        }
    }
    if let Some(percent) = integer_field(print, "mc_percent")
        .and_then(|value| u8::try_from(value).ok())
        .filter(|value| *value <= MAX_PROGRESS_PERCENT)
    {
        state.progress_percent = Some(percent);
    }
    if let Some(minutes) =
        integer_field(print, "mc_remaining_time").and_then(|value| u32::try_from(value).ok())
    {
        state.remaining_minutes = Some(minutes);
    }
    if let Some(layer) =
        integer_field(print, "layer_num").and_then(|value| u32::try_from(value).ok())
    {
        state.layer = Some(layer);
    }
    if let Some(total) =
        integer_field(print, "total_layer_num").and_then(|value| u32::try_from(value).ok())
    {
        state.total_layers = Some(total);
    }
    if let Some(temperature) = temperature_field(print, "nozzle_temper") {
        state.nozzle_temperature = Some(temperature);
    }
    if let Some(temperature) = temperature_field(print, "nozzle_target_temper") {
        state.nozzle_target = Some(temperature);
    }
    if let Some(temperature) = temperature_field(print, "bed_temper") {
        state.bed_temperature = Some(temperature);
    }
    if let Some(temperature) = temperature_field(print, "bed_target_temper") {
        state.bed_target = Some(temperature);
    }
    if let Some(temperature) = temperature_field(print, "chamber_temper") {
        state.chamber_temperature = Some(temperature);
    }
    if let Some(on) = parse_lights(print) {
        state.chamber_light = Some(on);
    }
    if let Some(speed) = parse_speed(print) {
        state.speed = Some(speed);
    }
    if print.contains_key("ams") {
        if let Some(trays) = parse_ams(print) {
            state.ams = trays;
        }
    }
    if print.contains_key("hms") {
        if let Some(errors) = parse_hms(print) {
            state.hms = errors;
        }
    }
}

/// Reads a numeric field that may arrive as a number or a decimal string.
fn numeric_field(map: &Map<String, Value>, key: &str) -> Option<f64> {
    let value = map.get(key)?;
    let parsed = match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse::<f64>().ok(),
        _ => None,
    }?;
    parsed.is_finite().then_some(parsed)
}

/// Reads a non-negative integral field.
fn integer_field(map: &Map<String, Value>, key: &str) -> Option<u64> {
    let value = numeric_field(map, key)?;
    if value < 0.0 || value.fract() != 0.0 || value > u64::MAX as f64 {
        return None;
    }
    Some(value as u64)
}

/// Reads a temperature inside its plausibility bound.
fn temperature_field(map: &Map<String, Value>, key: &str) -> Option<f64> {
    numeric_field(map, key)
        .filter(|celsius| (MIN_TEMPERATURE_CELSIUS..=MAX_TEMPERATURE_CELSIUS).contains(celsius))
}

/// Reads the chamber-light state out of `lights_report`.
fn parse_lights(map: &Map<String, Value>) -> Option<bool> {
    let lights = map.get("lights_report")?.as_array()?;
    for light in lights {
        let Some(node) = light.get("node").and_then(Value::as_str) else {
            continue;
        };
        if node != "chamber_light" {
            continue;
        }
        return light.get("mode").and_then(parse_on_off);
    }
    None
}

/// Reads `on` / `off` from a Bambu report value, tolerating booleans and 0/1.
fn parse_on_off(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(on) => Some(*on),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => Some(true),
            "off" | "false" | "0" => Some(false),
            _ => None,
        },
        Value::Number(number) => match number.as_i64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Reads the speed preset out of `spd_lvl` (or `print_speed` when it is the level vocabulary).
fn parse_speed(map: &Map<String, Value>) -> Option<SpeedLevel> {
    integer_field(map, "spd_lvl").and_then(SpeedLevel::from_level)
}

/// Reads AMS units and trays, bounded in count and string length.
fn parse_ams(map: &Map<String, Value>) -> Option<Vec<AmsTray>> {
    let units = map.get("ams")?.get("ams")?.as_array()?;
    let mut trays = Vec::new();
    for (unit_position, unit) in units.iter().take(MAX_AMS_UNITS).enumerate() {
        let Some(unit_object) = unit.as_object() else {
            continue;
        };
        let unit_id = integer_field(unit_object, "id")
            .and_then(|value| u8::try_from(value).ok())
            .unwrap_or(unit_position as u8);
        let Some(unit_trays) = unit_object.get("tray").and_then(Value::as_array) else {
            continue;
        };
        for (slot_position, tray) in unit_trays.iter().take(MAX_TRAYS_PER_UNIT).enumerate() {
            if trays.len() >= MAX_AMS_TRAYS {
                break;
            }
            let Some(tray_object) = tray.as_object() else {
                continue;
            };
            let slot = integer_field(tray_object, "id")
                .and_then(|value| u8::try_from(value).ok())
                .unwrap_or(slot_position as u8);
            let filament = tray_object
                .get("tray_type")
                .and_then(Value::as_str)
                .map(sanitize_filament)
                .filter(|text| !text.is_empty());
            let color = tray_object
                .get("tray_color")
                .and_then(Value::as_str)
                .and_then(parse_color);
            let remaining_percent = integer_field(tray_object, "remain")
                .and_then(|value| u8::try_from(value).ok())
                .filter(|value| *value <= MAX_PROGRESS_PERCENT);
            if filament.is_none() && color.is_none() && remaining_percent.is_none() {
                continue;
            }
            trays.push(AmsTray {
                unit: unit_id,
                slot,
                filament,
                color,
                remaining_percent,
            });
        }
    }
    Some(trays)
}

/// Reads HMS errors, bounded in count.
fn parse_hms(map: &Map<String, Value>) -> Option<Vec<HmsError>> {
    let errors = map.get("hms")?.as_array()?;
    Some(
        errors
            .iter()
            .take(MAX_HMS_ERRORS)
            .filter_map(|error| {
                let object = error.as_object()?;
                let attr =
                    integer_field(object, "attr").and_then(|value| u32::try_from(value).ok())?;
                let code =
                    integer_field(object, "code").and_then(|value| u32::try_from(value).ok())?;
                Some(HmsError { attr, code })
            })
            .collect(),
    )
}

/// Normalizes a Bambu RGBA/RGB hex colour to `#RRGGBB`.
fn parse_color(raw: &str) -> Option<String> {
    let hex = raw.trim().trim_start_matches('#');
    if !matches!(hex.len(), 6 | 8) || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("#{}", hex[..6].to_ascii_uppercase()))
}

/// Sanitizes a filament name to printable ASCII and truncates it.
fn sanitize_filament(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_FILAMENT_BYTES));
    for ch in raw.chars() {
        if out.len() >= MAX_FILAMENT_BYTES {
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Strips control and non-ASCII bytes from a diagnostic string and truncates it.
#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(160));
    for ch in raw.chars() {
        if out.len() >= 160 {
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else if !ch.is_control() && !ch.is_ascii() {
            out.push('?');
        }
    }
    out.trim().to_string()
}

/// The `printer3d@1` payload, or `None` until the printer has reported a state word.
fn printer_payload(state: &BambuState) -> Option<Value> {
    let gcode = state.gcode_state?;
    let mut map = Map::new();
    map.insert("state".to_string(), json!(gcode.as_str()));
    if let Some(progress) = state.progress_percent {
        map.insert("progress_percent".to_string(), json!(progress));
    }
    if let Some(minutes) = state.remaining_minutes {
        map.insert("remaining_minutes".to_string(), json!(minutes));
    }
    if let Some(layer) = state.layer {
        map.insert("layer".to_string(), json!(layer));
    }
    if let Some(total) = state.total_layers {
        map.insert("total_layers".to_string(), json!(total));
    }
    if let Some(target) = state.nozzle_target {
        map.insert("nozzle_target_celsius".to_string(), json!(target));
    }
    if let Some(target) = state.bed_target {
        map.insert("bed_target_celsius".to_string(), json!(target));
    }
    if let Some(speed) = state.speed {
        map.insert("speed".to_string(), json!(speed.as_str()));
    }
    if !state.hms.is_empty() {
        map.insert(
            "hms_errors".to_string(),
            Value::Array(state.hms.iter().map(HmsError::payload).collect()),
        );
    }
    if !state.ams.is_empty() {
        map.insert(
            "ams".to_string(),
            Value::Array(state.ams.iter().map(AmsTray::payload).collect()),
        );
    }
    Some(Value::Object(map))
}

/// The `temperature@1` payload for one Celsius reading.
fn temperature_payload(celsius: f64) -> Value {
    json!({ "celsius": celsius, "unit": "C" })
}

/// Builds one `Upsert` delta.
fn upsert(key: ThingKey, tag: &str, state: Value) -> ThingDelta {
    ThingDelta::Upsert {
        key,
        schemas: vec![schema_tag(tag)],
        state,
    }
}

/// Builds a static schema tag from one of this module's constants.
fn schema_tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("every schema tag this module uses is a static, valid tag")
}

/// Rejects a command the current printer state makes impossible.
fn check_transition(state: &BambuState, action: PrinterAction) -> Result<(), AlgebraError> {
    let required = match action {
        PrinterAction::Pause => Some((GcodeState::Printing, "pause")),
        PrinterAction::Resume => Some((GcodeState::Paused, "resume")),
        PrinterAction::Stop => {
            if state.gcode_state.is_some_and(|gcode| {
                matches!(
                    gcode,
                    GcodeState::Preparing | GcodeState::Printing | GcodeState::Paused
                )
            }) {
                None
            } else {
                return Err(unsupported(
                    "stop needs a printer that is preparing, printing or paused".to_string(),
                ));
            }
        }
        PrinterAction::SetSpeed(_) | PrinterAction::SetChamberLight(_) | PrinterAction::PushAll => {
            None
        }
    };
    if let Some((expected, word)) = required {
        if state.gcode_state != Some(expected) {
            return Err(unsupported(format!(
                "{word} needs the printer to be '{}', not '{}'",
                expected.as_str(),
                state.gcode_state.map_or("unknown", GcodeState::as_str)
            )));
        }
    }
    Ok(())
}

/// Builds the JSON document one action publishes.
fn encode_action(sequence: u64, action: PrinterAction) -> Value {
    let sequence = sequence.to_string();
    match action {
        PrinterAction::Pause => json!({
            "print": { "sequence_id": sequence, "command": "pause" }
        }),
        PrinterAction::Resume => json!({
            "print": { "sequence_id": sequence, "command": "resume" }
        }),
        PrinterAction::Stop => json!({
            "print": { "sequence_id": sequence, "command": "stop" }
        }),
        PrinterAction::SetSpeed(speed) => json!({
            "print": {
                "sequence_id": sequence,
                "command": "print_speed",
                "param": speed.as_param()
            }
        }),
        PrinterAction::SetChamberLight(on) => json!({
            "system": {
                "sequence_id": sequence,
                "command": "ledctrl",
                "led_node": "chamber_light",
                "led_mode": if on { "on" } else { "off" },
                "led_on_time": 500,
                "led_off_time": 500,
                "loop_times": 1,
                "interval_time": 1000
            }
        }),
        PrinterAction::PushAll => json!({
            "pushing": { "sequence_id": sequence, "command": "pushall" }
        }),
    }
}

/// Wraps a decode failure.
fn decode_error(message: String) -> AlgebraError {
    AlgebraError::Decode {
        message: sanitize_text(&message),
    }
}

/// Wraps an unsupported-command failure.
fn unsupported(message: String) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: sanitize_text(&message),
    }
}

fn integer_value(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn codec() -> BambuCodec {
        BambuCodec::new("01S00C123456789").expect("serial")
    }

    fn frame(payload: &[u8]) -> BambuFrame {
        BambuFrame {
            topic: "device/01S00C123456789/report".to_string(),
            payload: payload.to_vec(),
            retained: false,
        }
    }

    #[test]
    fn a_full_report_becomes_telemetry() {
        let (state, deltas) = codec()
            .decode_frame(
                &BambuState::default(),
                frame(
                    br#"{"print":{
                        "gcode_state":"RUNNING","mc_percent":"42","mc_remaining_time":23,
                        "layer_num":12,"total_layer_num":100,
                        "nozzle_temper":210.5,"nozzle_target_temper":215,
                        "bed_temper":60,"bed_target_temper":60,"chamber_temper":35.5,
                        "spd_lvl":3,
                        "lights_report":[{"node":"chamber_light","mode":"on"}],
                        "ams":{"ams":[{"id":"0","tray":[
                            {"id":"0","tray_type":"PLA","tray_color":"FF0000FF","remain":90}
                        ]}]},
                        "hms":[{"attr":1,"code":2}]
                    }}"#,
                ),
            )
            .expect("report");

        assert_eq!(state.gcode_state, Some(GcodeState::Printing));
        assert_eq!(state.progress_percent, Some(42));
        assert_eq!(state.speed, Some(SpeedLevel::Sport));
        assert_eq!(state.chamber_light, Some(true));
        assert_eq!(state.ams[0].color.as_deref(), Some("#FF0000"));
        assert!(deltas.iter().any(|delta| matches!(
            delta,
            ThingDelta::Upsert { key, state, .. }
                if key.as_str() == "01s00c123456789/printer"
                    && state.get("state").and_then(Value::as_str) == Some("printing")
        )));
        assert_eq!(deltas.len(), 5);
    }

    #[test]
    fn an_unchanged_report_produces_no_delta() {
        let codec = codec();
        let (state, _) = codec
            .decode_frame(
                &BambuState::default(),
                frame(br#"{"print":{"gcode_state":"IDLE","mc_percent":100}}"#),
            )
            .expect("first");
        let (_, again) = codec
            .decode_frame(
                &state,
                frame(br#"{"print":{"gcode_state":"IDLE","mc_percent":100}}"#),
            )
            .expect("second");
        assert!(again.is_empty());
    }

    #[test]
    fn out_of_range_values_are_dropped_not_clamped() {
        let (state, deltas) = codec()
            .decode_frame(
                &BambuState::default(),
                frame(
                    br#"{"print":{"gcode_state":"RUNNING","mc_percent":101,"nozzle_temper":9999}}"#,
                ),
            )
            .expect("report");
        assert_eq!(state.progress_percent, None);
        assert_eq!(state.nozzle_temperature, None);
        assert_eq!(deltas.len(), 1);
    }

    #[test]
    fn a_topic_for_another_serial_is_ignored() {
        let (state, deltas) = codec()
            .decode_frame(
                &BambuState::default(),
                BambuFrame {
                    topic: "device/OTHER/report".to_string(),
                    payload: br#"{"print":{"gcode_state":"RUNNING"}}"#.to_vec(),
                    retained: false,
                },
            )
            .expect("ignored");
        assert_eq!(state, BambuState::default());
        assert!(deltas.is_empty());
    }

    #[test]
    fn commands_advance_the_sequence_and_target_the_request_topic() {
        let codec = codec();
        let state = BambuState {
            gcode_state: Some(GcodeState::Printing),
            ..BambuState::default()
        };
        let key = printer_key("01S00C123456789").expect("key");
        let (next, frame) = codec
            .encode_command(
                &state,
                &key,
                BambuCommand {
                    schema: schema_tag(PRINTER3D_SCHEMA_TAG),
                    payload: json!({ "action": "pause" }),
                },
            )
            .expect("pause");
        assert_eq!(next.sequence_id, 1);
        assert_eq!(frame.topic, "device/01S00C123456789/request");
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.payload).expect("json"),
            json!({ "print": { "sequence_id": "1", "command": "pause" } })
        );
    }

    #[test]
    fn impossible_transitions_are_refused() {
        let codec = codec();
        let key = printer_key("01S00C123456789").expect("key");
        let error = codec
            .encode_command(
                &BambuState::default(),
                &key,
                BambuCommand {
                    schema: schema_tag(PRINTER3D_SCHEMA_TAG),
                    payload: json!({ "action": "pause" }),
                },
            )
            .expect_err("an idle printer cannot pause");
        assert!(matches!(error, AlgebraError::UnsupportedCommand { .. }));
    }

    #[test]
    fn the_light_command_is_the_documented_system_document() {
        let codec = codec();
        let key = thing_key("01S00C123456789", BambuThing::ChamberLight).expect("key");
        let (_, frame) = codec
            .encode_command(
                &BambuState::default(),
                &key,
                BambuCommand {
                    schema: schema_tag(SWITCH_SCHEMA_TAG),
                    payload: json!({ "on": false }),
                },
            )
            .expect("light");
        let body: Value = serde_json::from_slice(&frame.payload).expect("json");
        assert_eq!(body["system"]["command"], "ledctrl");
        assert_eq!(body["system"]["led_mode"], "off");
        assert_eq!(body["system"]["sequence_id"], "1");
    }

    #[test]
    fn every_speed_preset_maps_to_its_param() {
        for (speed, param) in [
            (SpeedLevel::Silent, "1"),
            (SpeedLevel::Standard, "2"),
            (SpeedLevel::Sport, "3"),
            (SpeedLevel::Ludicrous, "4"),
        ] {
            assert_eq!(speed.as_param(), param);
            assert_eq!(SpeedLevel::from_name(speed.as_str()), Some(speed));
        }
    }

    #[test]
    fn slugs_are_bounded_and_never_escape_a_segment() {
        assert_eq!(slugify("01S00C123456789"), "01s00c123456789");
        assert_eq!(slugify("  ../A B  "), "a-b");
        assert_eq!(slugify(""), "printer");
        assert!(!slugify(&"x".repeat(200)).contains('/'));
        assert!(slugify(&"x".repeat(200)).len() <= MAX_SLUG_BYTES);
    }

    #[test]
    fn malformed_serials_are_refused() {
        for serial in ["", "../x", "a/b", "a b", "a+b", "a#b"] {
            assert!(BambuCodec::new(serial).is_err(), "{serial:?}");
        }
    }

    #[test]
    fn pushall_is_the_startup_document() {
        let (state, frame) = codec()
            .pushall_frame(&BambuState::default())
            .expect("pushall");
        assert_eq!(state.sequence_id, 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.payload).expect("json"),
            json!({ "pushing": { "sequence_id": "1", "command": "pushall" } })
        );
    }
}
