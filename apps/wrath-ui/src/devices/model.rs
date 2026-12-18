//! Pure mapping from a device's schemas and retained payloads to what Home shows.
//!
//! Every key read here comes from the integrations' own schema descriptors and codecs
//! (`crates/wrath-adapter-*/src/schemas.rs`, `codec.rs`, `projection.rs`); the tests feed the
//! payloads those integrations' tests assert. Nothing here touches the UI toolkit or the hub.
//!
//! The one rule that runs through all of it: a value the device has not reported is shown as
//! "No data", and a device the hub says is down is "Unavailable". Neither is ever drawn as
//! Off, Locked or Closed.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::devices::format::{self, TempUnit};
use crate::protocol::{human_time_12h, title_case_word};

/// Everything the mapping knows about one device: its schemas, its latest payloads, and the
/// latest payloads of sibling Things that belong to the same physical device.
#[derive(Debug, Clone, Default)]
pub struct DeviceFacts<'a> {
    pub path: &'a str,
    pub emitted: &'a [String],
    pub accepted: &'a [String],
    /// Latest payload per schema on the device's own path.
    pub own: BTreeMap<&'a str, &'a Value>,
    /// Latest payloads of sibling Things (same parent path), keyed by leaf, then schema. Some
    /// integrations publish one Thing per capability, so a device's battery or availability
    /// lives next to it rather than on it.
    pub siblings: BTreeMap<&'a str, BTreeMap<&'a str, &'a Value>>,
    /// Timestamp of the newest fact the device reported.
    pub last_seen: Option<&'a str>,
    /// Set when the device's integration cannot reach it: since when, when the hub said.
    pub not_answering: Option<Option<&'a str>>,
    /// A brightness the person is dragging or the hub is still settling, in `[0, 1]`.
    pub level_override: Option<f64>,
    /// Display unit for every temperature.
    pub unit: TempUnit,
    /// The home's time zone, which every time of day on a row is read in.
    pub zone: Option<&'a crate::activity::HomeZone>,
    pub utc_offset_minutes: i32,
}

impl<'a> DeviceFacts<'a> {
    fn get(&self, schema: &str) -> Option<&'a Value> {
        self.own.get(schema).copied()
    }

    fn sibling(&self, leaf: &str, schema: &str) -> Option<&'a Value> {
        self.siblings.get(leaf).and_then(|m| m.get(schema)).copied()
    }

    fn emits(&self, schema: &str) -> bool {
        self.emitted.iter().any(|s| s == schema)
    }

    /// `true` when the device takes `family@1` or `family.request@1`.
    pub fn accepts(&self, family: &str) -> bool {
        let direct = format!("{family}@1");
        let request = format!("{family}.request@1");
        self.accepted.iter().any(|s| *s == direct || *s == request)
    }

    fn has(&self, schema: &str) -> bool {
        self.emits(schema) || self.get(schema).is_some()
    }
}

fn f64_at(v: Option<&Value>, key: &str) -> Option<f64> {
    v.and_then(|v| v.get(key)).and_then(Value::as_f64).filter(|n| n.is_finite())
}

fn bool_at(v: Option<&Value>, key: &str) -> Option<bool> {
    v.and_then(|v| v.get(key)).and_then(Value::as_bool)
}

fn str_at<'v>(v: Option<&'v Value>, key: &str) -> Option<&'v str> {
    v.and_then(|v| v.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Sentence-case a machine word (`"heat_cool"` -> `"Heat cool"`).
pub fn humanize_word(raw: &str) -> String {
    title_case_word(&raw.trim().replace(['_', '-'], " ").to_ascii_lowercase())
}

pub use wrath_traits::{DeviceKind, thermostat_fields::RangeKeys};
use wrath_traits::thermostat_fields as thermostat;

/// Classifies a device. The most specific surface wins: a panel that also emits `switch@1` for
/// its siren is still an alarm.
pub fn classify(f: &DeviceFacts<'_>, name: &str) -> DeviceKind {
    if f.has("security_system@1") || f.accepts("alarm.control") || f.accepts("security_system") {
        return DeviceKind::Alarm;
    }
    if f.has("printer3d@1") {
        return DeviceKind::Printer;
    }
    if f.has("vacuum@1") {
        return DeviceKind::Vacuum;
    }
    if f.has("valve@1") || f.accepts("valve") {
        return DeviceKind::Valve;
    }
    if f.has("irrigation.status@1") {
        return DeviceKind::Irrigation;
    }
    if f.has("media_player@1") || f.has("tv@1") {
        return DeviceKind::MediaPlayer;
    }
    if f.has("camera.status@1")
        || f.has("camera.snapshot@1")
        || f.has("camera.info@1")
        || f.has("doorbell.ring@1")
    {
        return DeviceKind::Camera;
    }
    if f.has("thermostat@1") {
        return DeviceKind::Thermostat;
    }
    if f.accepts("lock") || f.has("lock@1") {
        return DeviceKind::Lock;
    }
    if f.accepts("blind") {
        return DeviceKind::Blind;
    }
    if f.accepts("cover") || f.has("cover@1") {
        // A barrier people walk or drive through stays a two-step Open / Close; a shade or an
        // awning that reports a position gets the position control.
        let lower = name.to_ascii_lowercase();
        let is_door = ["garage", "gate", "door"].iter().any(|w| lower.contains(w));
        let has_position = f64_at(f.get("cover@1"), "position").is_some();
        return if !is_door && has_position {
            DeviceKind::Cover
        } else {
            DeviceKind::GarageDoor
        };
    }
    if f.accepts("fan") {
        return DeviceKind::Fan;
    }
    if f.accepts("brightness") || f.accepts("color") || f.accepts("color_temp") {
        return DeviceKind::Light;
    }
    let switch = f.accepts("switch");
    if f.accepts("outlet") || switch && (f.has("power@1") || f.has("energy@1")) {
        return DeviceKind::Outlet;
    }
    if switch && wrath_traits::is_lighting_switch(name, f.path) {
        return DeviceKind::Light;
    }
    if switch {
        return DeviceKind::Switch;
    }
    // Controllable number/select/helper entities stay operable even if they also report a
    // battery or other sensor sibling.
    if helper_view(f).is_some() {
        return DeviceKind::Other;
    }
    const SENSORS: &[&str] = &[
        "temperature@1",
        "humidity@1",
        "contact@1",
        "motion@1",
        "occupancy@1",
        "smoke@1",
        "leak@1",
        "co@1",
        "co2@1",
        "illuminance@1",
        "air_quality@1",
        "battery@1",
        "power@1",
        "energy@1",
        "energy.summary@1",
        "energy.kwh@1",
        "energy_price@1",
        "energy_daily@1",
        "energy_interval@1",
        "weather@1",
    ];
    if SENSORS.iter().any(|s| f.has(s)) {
        return DeviceKind::Sensor;
    }
    DeviceKind::Other
}

/// Which of Open and Close a garage door's control offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverOffer {
    Open,
    Close,
    /// Both: the door stopped part way, reported a problem, or is somewhere unknown. A door
    /// like that must always be closable from the app.
    Both,
}

/// States a door reports when it stopped before reaching an end.
const STOPPED_STATES: &[&str] = &["open_timeout", "closed_timeout", "stopped", "timeout_opening", "timeout_closing"];

/// What a garage door's control offers, from its reported state, position, obstruction and
/// fault, and whether its last command failed (`failed`, with nothing now in flight). A
/// resting or moving door offers the one way it can go; anything else offers both. A door
/// whose command failed may have stopped anywhere, even while its last report still says
/// "closing", so it offers both.
pub fn cover_offer(
    state: Option<&str>,
    position: Option<f64>,
    obstruction: bool,
    fault: bool,
    failed: bool,
) -> CoverOffer {
    if failed || obstruction || fault || state.is_some_and(|s| STOPPED_STATES.contains(&s)) {
        return CoverOffer::Both;
    }
    match state {
        Some("open" | "opening") => CoverOffer::Close,
        Some("closed" | "closing") => CoverOffer::Open,
        _ => match position {
            Some(p) if p >= 0.99 => CoverOffer::Close,
            Some(p) if p <= 0.01 => CoverOffer::Open,
            _ => CoverOffer::Both,
        },
    }
}

/// Whether the device is talking to the hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    Live,
    /// The device exists but has never reported its state.
    NoData,
    /// The integration says the device is down or stale.
    Unavailable { last_seen: Option<String> },
    /// The integration cannot reach the device, since `since` when the hub said when.
    NotAnswering { since: Option<String> },
}

/// How loud a fact is. Colour is spent only on `Danger` and `Warning`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Warning,
    Danger,
}

/// A fact that needs attention: a leak, smoke, a triggered alarm, a low battery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub tone: Tone,
    pub text: String,
}

/// Battery facts, from the device or its battery sibling.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatteryView {
    pub level: Option<f64>,
    pub low: bool,
    pub charging: bool,
}

/// Level at or below which a battery counts as low when the device does not say.
pub const LOW_BATTERY_PERCENT: f64 = 20.0;

/// Thermostat operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermoMode {
    Off,
    Heat,
    Cool,
    Auto,
}

impl ThermoMode {
    pub const ALL: [ThermoMode; 4] = [Self::Off, Self::Heat, Self::Cool, Self::Auto];

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Heat => "Heat",
            Self::Cool => "Cool",
            Self::Auto => "Auto",
        }
    }

    /// The canonical `thermostat@1` word every climate integration accepts.
    pub fn wire(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Heat => "heat",
            Self::Cool => "cool",
            Self::Auto => "auto",
        }
    }

    pub(crate) fn reported(payload: &Value) -> Option<Self> {
        let mode = payload.get("mode").or_else(|| payload.get("target_mode"))?;
        if let Some(word) = mode.as_str() {
            return Self::parse(word);
        }
        match mode.as_u64()? {
            0 => Some(Self::Off),
            1 => Some(Self::Heat),
            2 => Some(Self::Cool),
            3 => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "heat" => Some(Self::Heat),
            "cool" => Some(Self::Cool),
            "auto" | "heat_cool" | "heatcool" | "heat-cool" => Some(Self::Auto),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ThermostatView {
    pub eco: Option<bool>,
    pub fan_timer_mode: Option<bool>,
    pub mode: Option<ThermoMode>,
    /// A mode outside Off / Heat / Cool / Auto (dry, fan), already humanised.
    pub other_mode: Option<String>,
    /// What the equipment is doing right now (`Heating`, `Idle`).
    pub action: Option<String>,
    pub current_c: Option<f64>,
    pub humidity: Option<f64>,
    pub target_c: Option<f64>,
    /// `(heat to, cool to)` when the thermostat holds a range.
    pub range: Option<(f64, f64)>,
    pub range_keys: RangeKeys,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LightView {
    pub on: Option<bool>,
    /// Brightness in `[0, 1]`.
    pub level: Option<f64>,
    pub kelvin: Option<u32>,
    /// `(hue degrees, saturation 0..=1)`.
    pub color: Option<(f64, f64)>,
    pub dimmable: bool,
    pub supports_ct: bool,
    pub supports_color: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FanView {
    pub on: Option<bool>,
    /// Speed in percent.
    pub speed: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaState {
    Playing,
    Paused,
    Idle,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaSource {
    /// What is sent back to select it.
    pub id: String,
    pub label: String,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MediaView {
    pub state: Option<MediaState>,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub app: Option<String>,
    pub source: Option<String>,
    /// Volume in `[0, 1]`.
    pub volume: Option<f64>,
    pub muted: Option<bool>,
    pub sources: Vec<MediaSource>,
    /// Takes `media_player@1` transport commands.
    pub transport: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VacuumView {
    /// `docked`, `cleaning`, `paused`, `returning`, `error`.
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ValveView {
    pub open: Option<bool>,
    pub remaining_secs: Option<u64>,
    pub set_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IrrigationView {
    pub zones_running: Option<u64>,
    pub rain_delay: bool,
    pub paused: bool,
    pub enabled: Option<bool>,
}

/// Where a panel sits, in the words a homeowner uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmState {
    Disarmed,
    ArmedHome,
    ArmedAway,
    ArmedNight,
    ArmedVacation,
    Arming,
    Pending,
    Triggered,
}

impl AlarmState {
    pub fn is_armed_or_active(self) -> bool {
        !matches!(self, Self::Disarmed)
    }

    pub fn word(self) -> &'static str {
        match self {
            Self::Disarmed => "Disarmed",
            Self::ArmedHome => "Armed home",
            Self::ArmedAway => "Armed away",
            Self::ArmedNight => "Armed night",
            Self::ArmedVacation => "Armed vacation",
            Self::Arming => "Arming",
            Self::Pending => "Pending",
            Self::Triggered => "Triggered",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        Some(match raw.trim().to_ascii_lowercase().as_str() {
            "disarmed" => Self::Disarmed,
            "armed_home" | "stay_armed" => Self::ArmedHome,
            "armed_away" | "away_armed" => Self::ArmedAway,
            "armed_night" | "night_armed" => Self::ArmedNight,
            "armed_vacation" => Self::ArmedVacation,
            "arming" => Self::Arming,
            "pending" => Self::Pending,
            "triggered" | "panic" => Self::Triggered,
            _ => return None,
        })
    }
}

/// How a panel takes commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmDialect {
    /// `alarm.control@1` `{action, mode, pin}`.
    Control,
    /// `security_system.request@1` `{target_state: "armed_away", pin}`.
    Request,
    /// `security_system@1` `{target_state: "away_armed"}` (HomeKit accessory).
    HomeKit,
    /// Read-only.
    None,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AlarmView {
    pub state: Option<AlarmState>,
    /// The mode an arming panel is heading for.
    pub arming_to: Option<AlarmState>,
    pub cause: Option<String>,
    pub open_sensors: usize,
    pub dialect: AlarmDialect,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrinterView {
    /// `idle`, `preparing`, `printing`, `paused`, `finished`, `failed`.
    pub state: Option<String>,
    pub progress: Option<f64>,
    pub remaining_min: Option<u64>,
    pub layer: Option<u64>,
    pub total_layers: Option<u64>,
    pub nozzle_c: Option<f64>,
    pub nozzle_target_c: Option<f64>,
    pub bed_c: Option<f64>,
    pub bed_target_c: Option<f64>,
    pub errors: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CameraView {
    pub online: Option<bool>,
    pub motion_now: Option<bool>,
    pub last_motion: Option<String>,
    pub last_ring: Option<String>,
    pub last_snapshot: Option<String>,
    pub doorbell: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LockView {
    pub locked: Option<bool>,
    pub jammed: bool,
}

/// Kind-specific state the controls need.
#[derive(Debug, Clone, PartialEq)]
pub enum Detail {
    None,
    Sensor,
    Light(LightView),
    Fan(FanView),
    Thermostat(ThermostatView),
    Media(MediaView),
    Vacuum(VacuumView),
    Valve(ValveView),
    Irrigation(IrrigationView),
    Alarm(AlarmView),
    Printer(PrinterView),
    Camera(CameraView),
    Lock(LockView),
    Switch { on: Option<bool> },
    /// A number, a choice, a counter or a timer that lives in the hub.
    Helper(HelperView),
}

/// A value that lives in the hub, as its own state reports it.
#[derive(Debug, Clone, PartialEq)]
pub enum HelperView {
    Number {
        value: Option<f64>,
        min: f64,
        max: f64,
        step: f64,
        unit: Option<String>,
    },
    Choice {
        option: Option<String>,
        options: Vec<String>,
    },
    Counter {
        value: Option<i64>,
    },
    Timer {
        /// `idle`, `active` or `paused`.
        phase: Option<String>,
        remaining_secs: Option<f64>,
        duration_secs: Option<f64>,
    },
}

/// Schemas that carry a numeric setting (hub helpers, ESPHome/plugins, MQTT).
const NUMBER_SCHEMAS: &[&str] = &["helper.number@1", "number@1", "mqtt.number@1"];
/// Schemas that carry a choice from a list (hub helpers, ESPHome/plugins, MQTT).
const SELECT_SCHEMAS: &[&str] = &["helper.select@1", "select@1", "mqtt.select@1"];

/// The number, choice, counter or timer this device reports, whether from Helpers, ESPHome,
/// MQTT or a plugin.
fn helper_view(f: &DeviceFacts<'_>) -> Option<HelperView> {
    if let Some(schema) = NUMBER_SCHEMAS
        .iter()
        .copied()
        .find(|s| f.has(s) || f.accepted.iter().any(|a| a == s))
        .or_else(|| f.accepts("number").then_some("number@1"))
    {
        let v = f.get(schema);
        return Some(HelperView::Number {
            value: f64_at(v, "value"),
            min: f64_at(v, "min").unwrap_or(0.0),
            max: f64_at(v, "max").unwrap_or(100.0),
            step: f64_at(v, "step").filter(|s| *s > 0.0).unwrap_or(1.0),
            unit: str_at(v, "unit").map(str::to_owned),
        });
    }
    if let Some(schema) = SELECT_SCHEMAS
        .iter()
        .copied()
        .find(|s| f.has(s) || f.accepted.iter().any(|a| a == s))
        .or_else(|| f.accepts("select").then_some("select@1"))
    {
        let v = f.get(schema);
        return Some(HelperView::Choice {
            option: str_at(v, "option").map(str::to_owned),
            options: v
                .and_then(|v| v.get("options"))
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                .unwrap_or_default(),
        });
    }
    if f.has("helper.counter@1") {
        let v = f.get("helper.counter@1");
        return Some(HelperView::Counter {
            value: v.and_then(|v| v.get("value")).and_then(Value::as_i64),
        });
    }
    if f.has("helper.timer@1") {
        let v = f.get("helper.timer@1");
        return Some(HelperView::Timer {
            phase: str_at(v, "state").map(str::to_ascii_lowercase),
            remaining_secs: f64_at(v, "remaining_secs"),
            duration_secs: f64_at(v, "duration_secs"),
        });
    }
    None
}

/// A number with the unit it was given: `42%`, `22 C`, `2.5`.
pub fn helper_number_text(value: f64, unit: Option<&str>) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    let number = if rounded.fract() == 0.0 {
        format!("{}", rounded as i64)
    } else {
        format!("{rounded:.1}")
    };
    match unit.map(str::trim).filter(|u| !u.is_empty()) {
        Some("%") => format!("{number}%"),
        Some(unit) => format!("{number} {unit}"),
        None => number,
    }
}

/// Seconds left, in words: `8 min`, `45 s`.
fn time_left(secs: f64) -> String {
    let secs = secs.max(0.0);
    if secs >= 60.0 {
        format!("{} min", (secs / 60.0).ceil() as i64)
    } else {
        format!("{} s", secs.ceil() as i64)
    }
}

/// The line under a value that lives in the hub.
fn helper_line(h: &HelperView) -> Option<String> {
    match h {
        HelperView::Number { value, unit, .. } => value.map(|v| helper_number_text(v, unit.as_deref())),
        HelperView::Choice { option, .. } => option.as_deref().map(humanize_word),
        HelperView::Counter { value } => value.map(|v| v.to_string()),
        HelperView::Timer { phase, remaining_secs, duration_secs } => match phase.as_deref() {
            Some("active") => Some(match remaining_secs {
                Some(left) => format!("Running, {} left", time_left(*left)),
                None => "Running".to_owned(),
            }),
            Some("paused") => Some(match remaining_secs {
                Some(left) => format!("Paused, {} left", time_left(*left)),
                None => "Paused".to_owned(),
            }),
            Some(_) => Some(match duration_secs {
                Some(full) => format!("Idle, {}", time_left(*full)),
                None => "Idle".to_owned(),
            }),
            None => None,
        },
    }
}

/// Everything Home needs to draw one device row.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceView {
    pub kind: DeviceKind,
    pub presence: Presence,
    /// The live state line under the name.
    pub subtitle: Option<String>,
    /// A read-only reading for the control slot (sensors, cameras).
    pub readout: Option<String>,
    /// The loudest fact on the device, if any.
    pub alert: Option<Alert>,
    pub battery: Option<BatteryView>,
    pub can_identify: bool,
    pub detail: Detail,
}

impl DeviceView {
    /// `true` when controls may be offered.
    pub fn operable(&self) -> bool {
        !matches!(self.presence, Presence::Unavailable { .. } | Presence::NotAnswering { .. })
    }
}

/// Maps one device's facts to its view.
pub fn device_view(f: &DeviceFacts<'_>, name: &str) -> DeviceView {
    let kind = classify(f, name);
    let battery = battery_view(f);
    let detail = detail_for(kind, f);
    let button = wrath_routines::names::stateless_button(
        f.emitted.iter().chain(f.accepted).map(String::as_str),
    );
    let presence = presence(f, kind, &detail, button);
    let (mut subtitle, readout, mut alert) = describe(kind, f, &detail);
    if button {
        subtitle = Some(f.get("button@1").map_or_else(|| "Ready".to_owned(), button_press_words));
    }
    let group = group_parts(f);
    if !group.is_empty() {
        subtitle = join(&subtitle.into_iter().chain(group).collect::<Vec<_>>());
    }

    if let Some(b) = battery
        && b.low
    {
        let line = match b.level {
            Some(level) => format!("Battery low at {}", format::percent(level)),
            None => "Battery low".to_owned(),
        };
        subtitle = Some(match subtitle {
            Some(s) => join_words(&[s, line]),
            None => line,
        });
        if alert.is_none() {
            alert = Some(Alert {
                tone: Tone::Warning,
                text: "Battery low".to_owned(),
            });
        }
    }

    match &presence {
        Presence::Unavailable { last_seen } => {
            subtitle = Some(match last_seen {
                Some(at) => format!("Unavailable, last seen at {at}"),
                None => "Unavailable".to_owned(),
            });
        }
        Presence::NotAnswering { since } => {
            subtitle = Some(match since {
                Some(at) => format!("Not answering since {at}"),
                None => "Not answering".to_owned(),
            });
        }
        Presence::NoData => {
            subtitle = Some("No data".to_owned());
        }
        Presence::Live => {}
    }

    let can_identify = f.accepted.iter().any(|s| s == "identify.request@1");

    DeviceView {
        kind,
        presence,
        subtitle,
        readout,
        alert,
        battery,
        can_identify,
        detail,
    }
}

/// What one fact of a number, choice, counter, timer or group says, in the words its row on
/// Home uses ("43", "Away", "Running, 10 min left", "1 of 2 on"), for Activity.
pub fn helper_fact_words(schema: &str, payload: &Value) -> Option<String> {
    if !(schema.starts_with("helper.")
        || NUMBER_SCHEMAS.contains(&schema)
        || SELECT_SCHEMAS.contains(&schema)
        || GROUP_SCHEMAS.contains(&schema))
    {
        return None;
    }
    let emitted = [schema.to_owned()];
    let mut f = DeviceFacts { emitted: &emitted, ..DeviceFacts::default() };
    f.own.insert(schema, payload);
    if GROUP_SCHEMAS.contains(&schema) {
        return join(&group_parts(&f));
    }
    helper_view(&f).as_ref().and_then(helper_line)
}

/// Plain-language Activity headline for a `button@1` press event (never raw JSON).
pub fn button_press_words(payload: &Value) -> String {
    let button = payload.get("button").and_then(Value::as_u64).filter(|n| *n > 0);
    let raw_action = str_at(Some(payload), "action")
        .filter(|s| !s.starts_with('{') && !s.starts_with('['));
    let lower = raw_action.map(str::to_ascii_lowercase);
    let standard = match lower.as_deref() {
        Some("press" | "single" | "single_press") | None => Some(("Pressed", "pressed")),
        Some("double_press" | "double") => Some(("Pressed twice", "pressed twice")),
        Some("triple_press" | "triple") => Some(("Pressed three times", "pressed three times")),
        Some("long_press" | "long") => Some(("Long-pressed", "long-pressed")),
        Some("hold_press" | "hold") => Some(("Held", "held")),
        Some("hold_release" | "release") => Some(("Released", "released")),
        Some(_) => None,
    };
    match (button, standard, raw_action) {
        (Some(n), Some((_, lower_verb)), _) => format!("Button {n} {lower_verb}"),
        (None, Some((cap_verb, _)), _) => cap_verb.to_owned(),
        (Some(n), None, Some(custom)) => {
            format!("Button {n}: {}", humanize_word(custom).to_ascii_lowercase())
        }
        (None, None, Some(custom)) => humanize_word(custom),
        (Some(n), None, None) => format!("Button {n} pressed"),
        (None, None, None) => "Pressed".to_owned(),
    }
}

/// The schemas a group in the hub reports its members under, most specific first.
const GROUP_SCHEMAS: &[&str] = &["group.light@1", "group.switch@1", "group.binary_sensor@1"];

/// A group's combined state beside its own, in the hub's words: how many members are on when
/// they differ (always, for sensors), and how many have not reported.
fn group_parts(f: &DeviceFacts<'_>) -> Vec<String> {
    let Some((schema, v)) = GROUP_SCHEMAS.iter().find_map(|s| f.get(s).map(|v| (*s, v))) else {
        return Vec::new();
    };
    let count = |key: &str| v.get(key).and_then(Value::as_u64).unwrap_or(0);
    let (members, on, unknown) = (count("member_count"), count("on_count"), count("unknown_count"));
    let sensors = schema == "group.binary_sensor@1" && members > unknown;
    let mut parts = Vec::new();
    if sensors || (on > 0 && on < members) {
        parts.push(format!("{on} of {members} on"));
    }
    if unknown > 0 {
        parts.push(format!("{unknown} of {members} not reporting"));
    }
    parts
}

fn battery_view(f: &DeviceFacts<'_>) -> Option<BatteryView> {
    let v = f.get("battery@1").or_else(|| f.sibling("battery", "battery@1"))?;
    let level = f64_at(Some(v), "level").map(|l| l.clamp(0.0, 100.0));
    let low = bool_at(Some(v), "low")
        .unwrap_or_else(|| level.is_some_and(|l| l <= LOW_BATTERY_PERCENT));
    let charging = bool_at(Some(v), "charging").unwrap_or(false);
    Some(BatteryView {
        level,
        low: low && !charging,
        charging,
    })
}

/// The time of day of `ts` in the home's zone, or this computer's when the hub has not said.
fn at_home(f: &DeviceFacts<'_>, ts: &str) -> String {
    human_time_12h(ts, f.zone, f.utc_offset_minutes, false)
}

fn presence(f: &DeviceFacts<'_>, kind: DeviceKind, detail: &Detail, button: bool) -> Presence {
    if let Some(since) = f.not_answering {
        return Presence::NotAnswering { since: since.map(|ts| at_home(f, ts)) };
    }
    let availability = f
        .get("availability@1")
        .or_else(|| f.sibling("availability", "availability@1"));
    let down = str_at(availability, "status")
        .or_else(|| str_at(availability, "state"))
        .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "down" | "offline" | "stale"));
    let offline_flag = [
        "camera.status@1",
        "thermostat@1",
        "ups.status@1",
    ]
    .iter()
    .any(|schema| bool_at(f.get(schema), "online") == Some(false));
    let camera_offline = matches!(detail, Detail::Camera(c) if c.online == Some(false));
    if down || bool_at(availability, "available") == Some(false) || offline_flag || camera_offline {
        return Presence::Unavailable {
            last_seen: f.last_seen.map(|ts| at_home(f, ts)),
        };
    }
    // Its name is what the hub was told, not something the device said.
    let reported = f.own.iter().any(|(schema, _)| {
        !matches!(*schema, "availability@1" | "battery@1" | "adapter.error@1" | "name@1")
    });
    // A camera that only ever told us it exists has still reported; anything else needs state.
    if !reported && !button && kind != DeviceKind::Other {
        return Presence::NoData;
    }
    Presence::Live
}

fn detail_for(kind: DeviceKind, f: &DeviceFacts<'_>) -> Detail {
    match kind {
        DeviceKind::Light => Detail::Light(light_view(f)),
        DeviceKind::Fan => {
            let v = f.get("fan@1");
            Detail::Fan(FanView {
                on: bool_at(v, "on").or_else(|| bool_at(f.get("switch@1"), "on")),
                speed: f64_at(v, "speed").map(|s| s.clamp(0.0, 100.0)),
            })
        }
        DeviceKind::Thermostat => Detail::Thermostat(thermostat_view(f)),
        DeviceKind::MediaPlayer => Detail::Media(media_view(f)),
        DeviceKind::Vacuum => {
            let v = f.get("vacuum@1");
            Detail::Vacuum(VacuumView {
                state: str_at(v, "state").map(str::to_ascii_lowercase),
                error: str_at(v, "error_code")
                    .filter(|c| !matches!(c.to_ascii_lowercase().as_str(), "none" | "ok" | "0"))
                    .map(humanize_word),
            })
        }
        DeviceKind::Valve => {
            let v = f.get("valve@1");
            let state_open = str_at(v, "state").and_then(|s| match s.to_ascii_lowercase().as_str() {
                "open" | "opening" => Some(true),
                "closed" | "closing" => Some(false),
                _ => None,
            });
            let pos_open = f64_at(v, "position").map(|p| p > 0.0);
            Detail::Valve(ValveView {
                open: bool_at(v, "in_use")
                    .or_else(|| bool_at(v, "active"))
                    .or_else(|| bool_at(v, "on"))
                    .or(state_open)
                    .or(pos_open),
                remaining_secs: v
                    .and_then(|v| {
                        v.get("remaining_duration_secs")
                            .or_else(|| v.get("remaining_duration"))
                    })
                    .and_then(Value::as_u64),
                set_secs: v
                    .and_then(|v| v.get("set_duration_secs").or_else(|| v.get("set_duration")))
                    .and_then(Value::as_u64),
            })
        }
        DeviceKind::Irrigation => {
            let v = f.get("irrigation.status@1");
            Detail::Irrigation(IrrigationView {
                zones_running: v.and_then(|v| v.get("zones_running")).and_then(Value::as_u64),
                rain_delay: bool_at(v, "rain_delay").unwrap_or(false),
                paused: bool_at(v, "paused").unwrap_or(false),
                enabled: bool_at(v, "enabled"),
            })
        }
        DeviceKind::Alarm => Detail::Alarm(alarm_view(f)),
        DeviceKind::Printer => Detail::Printer(printer_view(f)),
        DeviceKind::Camera => Detail::Camera(camera_view(f)),
        DeviceKind::Lock => {
            let v = f.get("lock@1");
            let state_num = v.and_then(|v| v.get("state")).and_then(Value::as_u64);
            let state_word = str_at(v, "state").map(str::to_ascii_lowercase);
            // HomeKit: 0 unsecured, 1 secured, 2 jammed, 3 unknown. Z-Wave / Matter: words.
            let jammed = state_num == Some(2) || state_word.as_deref() == Some("jammed");
            let unknown = state_num == Some(3) || state_word.as_deref() == Some("unknown");
            Detail::Lock(LockView {
                locked: if jammed || unknown {
                    None
                } else {
                    bool_at(v, "locked")
                },
                jammed,
            })
        }
        DeviceKind::Switch | DeviceKind::Outlet => Detail::Switch {
            on: bool_at(f.get("switch@1"), "on").or_else(|| bool_at(f.get("outlet@1"), "on")),
        },
        DeviceKind::Sensor => Detail::Sensor,
        DeviceKind::Other => helper_view(f).map_or(Detail::None, Detail::Helper),
        _ => Detail::None,
    }
}

fn light_view(f: &DeviceFacts<'_>) -> LightView {
    let level = f
        .level_override
        .or_else(|| f64_at(f.get("brightness@1"), "level").map(crate::state::normalize_brightness_unit))
        // A light group in the hub: the mean level of the members that said one.
        .or_else(|| f64_at(f.get("group.light@1"), "brightness").map(crate::state::normalize_brightness_unit));
    let ct = f.get("color_temp@1");
    let kelvin = f64_at(ct, "kelvin")
        .or_else(|| f64_at(ct, "mireds").filter(|m| *m > 0.0).map(|m| 1_000_000.0 / m))
        .map(|k| k.round() as u32);
    let c = f.get("color@1");
    // `color@1` is one scale for every integration: saturation 0.0 to 1.0.
    let color = match (f64_at(c, "hue"), f64_at(c, "saturation")) {
        (Some(h), Some(s)) => Some((h.clamp(0.0, 360.0), s.clamp(0.0, 1.0))),
        _ => None,
    };
    LightView {
        on: bool_at(f.get("switch@1"), "on"),
        level,
        kelvin,
        color,
        dimmable: f.accepts("brightness"),
        supports_ct: f.accepts("color_temp"),
        supports_color: f.accepts("color"),
    }
}

/// Reads `0..=1` and `0..=100` scales alike.
pub fn normalize_fraction(raw: f64) -> f64 {
    if raw > 1.0 {
        (raw / 100.0).clamp(0.0, 1.0)
    } else {
        raw.clamp(0.0, 1.0)
    }
}

fn thermostat_view(f: &DeviceFacts<'_>) -> ThermostatView {
    let v = f.get("thermostat@1");
    let raw_mode = str_at(v, "mode");
    let mode = v.and_then(ThermoMode::reported);
    let other_mode = match (raw_mode, mode) {
        (Some(raw), None) => Some(humanize_word(raw)),
        _ => None,
    };
    let action = str_at(v, "hvac_action").map(|a| match a.to_ascii_lowercase().as_str() {
        "off" | "idle" => "Idle".to_owned(),
        "fan" => "Fan only".to_owned(),
        other => humanize_word(other),
    });
    let current_c = v.and_then(|payload| thermostat::CURRENT.read_f64(payload))
        .or_else(|| f64_at(f.get("temperature@1"), "celsius"));
    let humidity = f64_at(v, "humidity")
        .or_else(|| f64_at(v, "humidity_percent"))
        .or_else(|| f64_at(f.get("humidity@1"), "percent"));
    let range_keys = v.and_then(RangeKeys::reported).unwrap_or_default();
    let range = v.and_then(|payload| {
        let (heat, cool) = range_keys.keys();
        Some((payload.get(heat)?.as_f64()?, payload.get(cool)?.as_f64()?))
    });
    let target_c = v.and_then(|payload| thermostat::TARGET.read_f64(payload));
    ThermostatView {
        eco: bool_at(v, "eco"),
        fan_timer_mode: match str_at(v, "fan_timer_mode") {
            Some("on") => Some(true),
            Some("off") => Some(false),
            _ => None,
        },
        mode,
        other_mode,
        action,
        current_c,
        humidity,
        target_c,
        range: match mode {
            Some(ThermoMode::Auto) => range,
            Some(ThermoMode::Off) => None,
            _ if target_c.is_none() => range,
            _ => None,
        },
        range_keys,
    }
}

fn media_view(f: &DeviceFacts<'_>) -> MediaView {
    let m = f.get("media_player@1");
    let tv = f.get("tv@1");
    let state = str_at(m, "state")
        .and_then(|s| match s.to_ascii_lowercase().as_str() {
            "playing" => Some(MediaState::Playing),
            "paused" => Some(MediaState::Paused),
            "idle" | "stopped" | "standby" | "on" => Some(MediaState::Idle),
            "off" => Some(MediaState::Off),
            _ => None,
        })
        .or_else(|| match bool_at(tv, "on") {
            Some(true) => Some(MediaState::Idle),
            Some(false) => Some(MediaState::Off),
            None => None,
        });
    // `media_player@1` volume is 0.0 to 1.0 for every player.
    let volume = f64_at(m, "volume")
        .map(|v| v.clamp(0.0, 1.0))
        .or_else(|| f64_at(tv, "level").map(normalize_fraction));
    let active_id = tv.and_then(|v| v.get("active_identifier")).and_then(Value::as_u64);
    let sources: Vec<MediaSource> = tv
        .and_then(|v| v.get("inputs"))
        .and_then(Value::as_array)
        .map(|inputs| {
            inputs
                .iter()
                .filter(|i| i.get("is_configured").and_then(Value::as_bool) != Some(false))
                .filter_map(|i| {
                    let label = str_at(Some(i), "input_name")?.to_owned();
                    let id = str_at(Some(i), "input_id")
                        .map(str::to_owned)
                        .unwrap_or_else(|| label.clone());
                    let active = active_id.is_some()
                        && i.get("identifier").and_then(Value::as_u64) == active_id;
                    Some(MediaSource { id, label, active })
                })
                .collect()
        })
        .unwrap_or_default();
    MediaView {
        state,
        title: str_at(m, "title").map(str::to_owned),
        artist: str_at(m, "artist").map(str::to_owned),
        app: str_at(m, "app").map(str::to_owned),
        source: str_at(m, "source")
            .or_else(|| str_at(tv, "input_name"))
            .map(str::to_owned),
        volume,
        muted: bool_at(m, "muted"),
        sources,
        transport: f.accepts("media_player"),
    }
}

fn alarm_view(f: &DeviceFacts<'_>) -> AlarmView {
    let v = f.get("security_system@1");
    // `mode` carries the in-between states (arming, pending); `state` is the HomeKit-shaped
    // summary every panel reports.
    let state = str_at(v, "mode")
        .and_then(AlarmState::parse)
        .or_else(|| str_at(v, "state").and_then(AlarmState::parse));
    let arming_to = match state {
        Some(AlarmState::Arming) => str_at(v, "target_state").and_then(AlarmState::parse),
        _ => None,
    };
    let cause = str_at(v, "alarm_type")
        .filter(|t| !matches!(*t, "none" | "unknown"))
        .map(|t| match t {
            "intrusion" => "Intrusion".to_owned(),
            "panic" => "Panic".to_owned(),
            "smoke" => "Smoke".to_owned(),
            "leak" => "Leak".to_owned(),
            "co" => "Carbon monoxide".to_owned(),
            "arming_failed" => "Arming failed".to_owned(),
            other => humanize_word(other),
        });
    let open_sensors = v
        .and_then(|v| v.get("open_sensors"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let dialect = if f.accepts("alarm.control") {
        AlarmDialect::Control
    } else if f.accepted.iter().any(|s| s == "security_system.request@1") {
        AlarmDialect::Request
    } else if f.accepted.iter().any(|s| s == "security_system@1") {
        AlarmDialect::HomeKit
    } else {
        AlarmDialect::None
    };
    AlarmView {
        state,
        arming_to,
        cause,
        open_sensors,
        dialect,
    }
}

fn printer_view(f: &DeviceFacts<'_>) -> PrinterView {
    let v = f.get("printer3d@1");
    let sib_temp = |leaf: &str| f64_at(f.sibling(leaf, "temperature@1"), "celsius");
    PrinterView {
        state: str_at(v, "state").map(str::to_ascii_lowercase),
        progress: f64_at(v, "progress_percent").map(|p| p.clamp(0.0, 100.0)),
        remaining_min: v.and_then(|v| v.get("remaining_minutes")).and_then(Value::as_u64),
        layer: v.and_then(|v| v.get("layer")).and_then(Value::as_u64),
        total_layers: v.and_then(|v| v.get("total_layers")).and_then(Value::as_u64),
        nozzle_c: sib_temp("nozzle-temperature"),
        nozzle_target_c: f64_at(v, "nozzle_target_celsius"),
        bed_c: sib_temp("bed-temperature"),
        bed_target_c: f64_at(v, "bed_target_celsius"),
        errors: v
            .and_then(|v| v.get("hms_errors"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
    }
}

fn camera_view(f: &DeviceFacts<'_>) -> CameraView {
    let status = f.get("camera.status@1");
    let ring = f.get("doorbell.ring@1");
    let snapshot = f.get("camera.snapshot@1");
    let motion = bool_at(f.get("motion@1"), "detected")
        .or_else(|| bool_at(status, "motion_detected"))
        .or_else(|| bool_at(snapshot, "detecting"));
    CameraView {
        online: bool_at(status, "online"),
        motion_now: motion,
        last_motion: str_at(status, "last_motion_at").map(|ts| at_home(f, ts)),
        last_ring: str_at(status, "last_ring_at")
            .or_else(|| str_at(ring, "pressed_at"))
            .map(|ts| at_home(f, ts)),
        last_snapshot: str_at(snapshot, "observed_at").map(|ts| at_home(f, ts)),
        doorbell: f.has("doorbell.ring@1") || status.and_then(|s| s.get("last_ring_at")).is_some(),
    }
}

fn join(parts: &[String]) -> Option<String> {
    (!parts.is_empty()).then(|| join_words(parts))
}

/// Joins readings into one line with commas: `On, 60%, 2700 K`, `No smoke, no CO`.
///
/// Every part after the first loses its capital when it is an ordinary word, so the line reads
/// as one phrase; acronyms and units (`CO`, `HDMI 2`) keep theirs.
pub fn join_words<S: AsRef<str>>(parts: &[S]) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        let part = part.as_ref();
        if i == 0 {
            out.push_str(part);
            continue;
        }
        out.push_str(", ");
        let mut chars = part.chars();
        match (chars.next(), chars.clone().next()) {
            (Some(first), Some(second)) if first.is_uppercase() && second.is_lowercase() => {
                out.extend(first.to_lowercase());
                out.push_str(chars.as_str());
            }
            _ => out.push_str(part),
        }
    }
    out
}

/// `Intrusion` -> `intrusion`, for a cause that follows a colon. Acronyms keep their capitals.
fn lower_first(word: &str) -> String {
    join_words(&["", word]).trim_start_matches(", ").to_owned()
}

/// The subtitle, read-only readout and alert for one device.
fn describe(
    kind: DeviceKind,
    f: &DeviceFacts<'_>,
    detail: &Detail,
) -> (Option<String>, Option<String>, Option<Alert>) {
    let unit = f.unit;
    let (readings, hazard) = sensor_readings(f);
    let energy = energy_parts(f);
    match detail {
        Detail::Helper(h) => (helper_line(h), None, hazard),
        Detail::Light(l) => {
            let mut parts = Vec::new();
            match (l.on, l.level) {
                (Some(false), _) => parts.push("Off".to_owned()),
                (_, Some(level)) if l.dimmable && (level * 100.0).round() == 0.0 => {
                    parts.push("Off".to_owned())
                }
                (_, Some(level)) if l.dimmable => {
                    parts.push(format!("On, {}", format::percent(level * 100.0)))
                }
                (Some(true), _) => parts.push("On".to_owned()),
                (None, _) => {}
            }
            if l.on != Some(false) {
                if let Some(k) = l.kelvin
                    && l.color.is_none_or(|(_, s)| s < 0.05)
                {
                    parts.push(format::kelvin(k));
                } else if let Some((h, s)) = l.color
                    && s >= 0.05
                {
                    parts.push(color_name(h, s).to_owned());
                }
            }
            (join(&parts), None, hazard)
        }
        Detail::Switch { on } => {
            let mut parts = Vec::new();
            match on {
                Some(true) => parts.push("On".to_owned()),
                Some(false) => parts.push("Off".to_owned()),
                None => {}
            }
            parts.extend(energy);
            (join(&parts), None, hazard)
        }
        Detail::Fan(fan) => {
            let line = match (fan.on, fan.speed) {
                (Some(false), _) => Some("Off".to_owned()),
                (_, Some(s)) if s > 0.0 => Some(format!("On, {} speed", format::percent(s))),
                (Some(true), _) => Some("On".to_owned()),
                _ => None,
            };
            (line, None, hazard)
        }
        Detail::Lock(lock) => {
            if lock.jammed {
                return (
                    Some("Jammed".to_owned()),
                    None,
                    Some(Alert {
                        tone: Tone::Warning,
                        text: "Jammed".to_owned(),
                    }),
                );
            }
            let line = match lock.locked {
                Some(true) => Some("Locked".to_owned()),
                Some(false) => Some("Unlocked".to_owned()),
                None if f.get("lock@1").is_some() => Some("No data".to_owned()),
                None => None,
            };
            (line, None, hazard)
        }
        Detail::Thermostat(t) => {
            let mut parts = Vec::new();
            if let Some(c) = t.current_c {
                parts.push(format!("Now {}", format::temp(c, unit)));
            }
            if let Some(h) = t.humidity {
                parts.push(format!("{} humidity", format::percent(h)));
            }
            match (t.mode, &t.other_mode, &t.action) {
                (Some(ThermoMode::Off), _, _) => parts.push("Off".to_owned()),
                (_, _, Some(action)) => parts.push(action.clone()),
                (Some(m), _, None) => parts.push(m.label().to_owned()),
                (None, Some(other), None) => parts.push(other.clone()),
                (None, None, None) => {}
            }
            (join(&parts), None, hazard)
        }
        Detail::Media(m) => {
            let now = match (&m.title, &m.artist) {
                (Some(t), Some(a)) => Some(format!("{t} by {a}")),
                (Some(t), None) => Some(t.clone()),
                _ => m.app.clone().or_else(|| m.source.clone()),
            };
            let line = match (m.state, now) {
                (Some(MediaState::Playing), Some(n)) => Some(format!("Playing {n}")),
                (Some(MediaState::Paused), Some(n)) => Some(format!("Paused on {n}")),
                (Some(MediaState::Playing), None) => Some("Playing".to_owned()),
                (Some(MediaState::Paused), None) => Some("Paused".to_owned()),
                (Some(MediaState::Idle), Some(n)) => Some(format!("On, {n}")),
                (Some(MediaState::Idle), None) => Some("On".to_owned()),
                (Some(MediaState::Off), _) => Some("Off".to_owned()),
                (None, n) => n,
            };
            (line, None, hazard)
        }
        Detail::Vacuum(v) => {
            let word = v.state.as_deref().map(|s| match s {
                "docked" => "Docked".to_owned(),
                "cleaning" => "Cleaning".to_owned(),
                "paused" => "Paused".to_owned(),
                "returning" => "Returning to dock".to_owned(),
                "error" => "Needs attention".to_owned(),
                other => humanize_word(other),
            });
            let mut parts: Vec<String> = word.into_iter().collect();
            if let Some(e) = &v.error {
                parts.push(e.clone());
            }
            if let Some(b) = battery_view(f).and_then(|b| b.level)
                && !battery_view(f).is_some_and(|b| b.low)
            {
                parts.push(format!("Battery {}", format::percent(b)));
            }
            let alert = (v.state.as_deref() == Some("error")).then(|| Alert {
                tone: Tone::Warning,
                text: "Needs attention".to_owned(),
            });
            (join(&parts), None, alert.or(hazard))
        }
        Detail::Valve(v) => {
            let line = match (v.open, v.remaining_secs) {
                (Some(true), Some(r)) if r > 0 => {
                    Some(format!("Watering, {} left", format::duration_secs(r)))
                }
                (Some(true), _) => Some("Watering".to_owned()),
                (Some(false), _) => Some("Off".to_owned()),
                (None, _) => None,
            };
            (line, None, hazard)
        }
        Detail::Irrigation(i) => {
            let mut parts = Vec::new();
            match i.zones_running {
                Some(0) => parts.push("Idle".to_owned()),
                Some(1) => parts.push("1 zone running".to_owned()),
                Some(n) => parts.push(format!("{n} zones running")),
                None => {}
            }
            if i.rain_delay {
                parts.push("Rain delay".to_owned());
            }
            if i.paused {
                parts.push("Paused".to_owned());
            }
            if i.enabled == Some(false) {
                parts.push("Turned off".to_owned());
            }
            (join(&parts), None, hazard)
        }
        Detail::Alarm(a) => {
            let line = match a.state {
                Some(AlarmState::Arming) => Some(match a.arming_to {
                    Some(to) => format!("Arming {}", to.word().trim_start_matches("Armed ")),
                    None => "Arming".to_owned(),
                }),
                Some(AlarmState::Pending) => Some("About to sound: disarm to stop it".to_owned()),
                Some(AlarmState::Triggered) => Some(match &a.cause {
                    Some(c) => format!("Triggered: {}", lower_first(c)),
                    None => "Triggered".to_owned(),
                }),
                Some(s) => Some(if a.open_sensors > 0 && s == AlarmState::Disarmed {
                    format!(
                        "Disarmed, {} open",
                        if a.open_sensors == 1 {
                            "1 sensor".to_owned()
                        } else {
                            format!("{} sensors", a.open_sensors)
                        }
                    )
                } else {
                    s.word().to_owned()
                }),
                None => None,
            };
            let alert = match a.state {
                Some(AlarmState::Triggered) => Some(Alert {
                    tone: Tone::Danger,
                    text: match &a.cause {
                        Some(c) => format!("Alarm triggered: {}", lower_first(c)),
                        None => "Alarm triggered".to_owned(),
                    },
                }),
                Some(AlarmState::Pending) => Some(Alert {
                    tone: Tone::Warning,
                    text: "Alarm pending".to_owned(),
                }),
                _ => None,
            };
            (line, None, alert)
        }
        Detail::Printer(p) => {
            let word = p.state.as_deref().map(|s| match s {
                "printing" => "Printing".to_owned(),
                "preparing" => "Preparing".to_owned(),
                "paused" => "Paused".to_owned(),
                "finished" => "Finished".to_owned(),
                "failed" => "Failed".to_owned(),
                "idle" => "Idle".to_owned(),
                other => humanize_word(other),
            });
            let mut parts: Vec<String> = word.into_iter().collect();
            let active = matches!(p.state.as_deref(), Some("printing" | "paused" | "preparing"));
            if active {
                if let Some(pr) = p.progress {
                    parts.push(format::percent(pr));
                }
                if let Some(m) = p.remaining_min.filter(|m| *m > 0) {
                    parts.push(format!("{} left", format::duration_secs(m * 60)));
                }
            }
            let alert = (p.state.as_deref() == Some("failed") || p.errors > 0).then(|| Alert {
                tone: Tone::Warning,
                text: if p.errors > 0 {
                    "Printer reports a problem".to_owned()
                } else {
                    "Print failed".to_owned()
                },
            });
            (join(&parts), None, alert)
        }
        Detail::Camera(c) => {
            let mut parts = Vec::new();
            if c.motion_now == Some(true) {
                parts.push("Motion now".to_owned());
            } else if let Some(at) = &c.last_motion {
                parts.push(format!("Motion {at}"));
            }
            if let Some(at) = &c.last_ring {
                parts.push(format!("Rang {at}"));
            }
            if let Some(at) = &c.last_snapshot {
                parts.push(format!("Snapshot {at}"));
            }
            let readout = match c.online {
                Some(true) => Some(if c.motion_now == Some(true) {
                    "Motion".to_owned()
                } else {
                    "Watching".to_owned()
                }),
                _ => None,
            };
            (join(&parts), readout, hazard)
        }
        Detail::Sensor | Detail::None => {
            // Read-only sensors: the readings are the hero, in the control slot.
            let mut parts = readings;
            parts.extend(energy);
            if parts.is_empty()
                && let Some(b) = battery_view(f).and_then(|b| b.level)
            {
                parts.push(format!("Battery {}", format::percent(b)));
            }
            let subtitle = battery_view(f)
                .filter(|b| !b.low)
                .and_then(|b| b.level)
                .filter(|_| kind == DeviceKind::Sensor)
                .map(|l| format!("Battery {}", format::percent(l)));
            (subtitle, join(&parts), hazard)
        }
    }
}

/// A plain colour word for a hue, so a coloured bulb's state line says what it looks like.
pub fn color_name(hue: f64, saturation: f64) -> &'static str {
    if saturation < 0.15 {
        return "White";
    }
    match hue.rem_euclid(360.0) {
        h if !(15.0..345.0).contains(&h) => "Red",
        h if h < 45.0 => "Orange",
        h if h < 70.0 => "Yellow",
        h if h < 165.0 => "Green",
        h if h < 200.0 => "Cyan",
        h if h < 255.0 => "Blue",
        h if h < 290.0 => "Purple",
        _ => "Pink",
    }
}

/// Read-only readings in priority order, and the loudest hazard among them.
fn sensor_readings(f: &DeviceFacts<'_>) -> (Vec<String>, Option<Alert>) {
    let mut parts = Vec::new();
    let mut alert: Option<Alert> = None;
    let raise = |tone: Tone, text: &str, alert: &mut Option<Alert>| {
        let louder = match (alert.as_ref().map(|a| a.tone), tone) {
            (None, _) => true,
            (Some(Tone::Danger), _) => false,
            (Some(_), Tone::Danger) => true,
            _ => false,
        };
        if louder {
            *alert = Some(Alert {
                tone,
                text: text.to_owned(),
            });
        }
    };

    if let Some(d) = bool_at(f.get("smoke@1"), "detected") {
        if d {
            parts.push("Smoke detected".to_owned());
            raise(Tone::Danger, "Smoke detected", &mut alert);
        } else {
            parts.push("No smoke".to_owned());
        }
    }
    let co = f.get("co@1");
    if let Some(d) = bool_at(co, "detected") {
        let level = f64_at(co, "level").map(format::ppm);
        if d {
            parts.push(match &level {
                Some(l) => format!("CO detected, {l}"),
                None => "CO detected".to_owned(),
            });
            raise(Tone::Danger, "Carbon monoxide detected", &mut alert);
        } else {
            parts.push("No CO".to_owned());
        }
    }
    if let Some(d) = bool_at(f.get("leak@1"), "detected") {
        if d {
            parts.push("Leak detected".to_owned());
            raise(Tone::Danger, "Leak detected", &mut alert);
        } else {
            parts.push("Dry".to_owned());
        }
    }
    let contact = f.get("contact@1");
    let open = bool_at(contact, "open").or_else(|| bool_at(contact, "contact").map(|c| !c));
    if let Some(open) = open {
        parts.push(if open { "Open" } else { "Closed" }.to_owned());
    }
    if let Some(d) = bool_at(f.get("motion@1"), "detected") {
        parts.push(if d { "Motion" } else { "Clear" }.to_owned());
    }
    if let Some(o) = bool_at(f.get("occupancy@1"), "occupied") {
        parts.push(if o { "Occupied" } else { "Vacant" }.to_owned());
    }
    let weather = f.get("weather@1");
    if let Some(c) = f64_at(f.get("temperature@1"), "celsius").or_else(|| f64_at(weather, "temperature_c"))
    {
        parts.push(format::temp(c, f.unit));
    }
    if let Some(cond) = str_at(weather, "condition") {
        parts.push(humanize_word(cond));
    }
    if let Some(h) = f64_at(f.get("humidity@1"), "percent").or_else(|| f64_at(weather, "humidity_pct"))
    {
        parts.push(format!("{} humidity", format::percent(h)));
    }
    if let Some(l) = f64_at(f.get("illuminance@1"), "lux") {
        parts.push(format::lux(l));
    }
    let co2 = f.get("co2@1");
    if let Some(level) = f64_at(co2, "level") {
        parts.push(format!("CO₂ {}", format::ppm(level)));
    }
    if bool_at(co2, "detected") == Some(true) {
        raise(Tone::Warning, "High CO₂", &mut alert);
    }
    let aq = f.get("air_quality@1");
    if let Some(q) = str_at(aq, "quality").filter(|q| *q != "unknown") {
        parts.push(format!("Air {}", humanize_word(q).to_ascii_lowercase()));
        if aq.and_then(|v| v.get("level")).and_then(Value::as_u64).is_some_and(|l| l >= 4) {
            raise(Tone::Warning, "Poor air quality", &mut alert);
        }
    }
    (parts, alert)
}

/// Daily totals, prices and meter readings. A whole-home meter reports both units inside one
/// `energy@1` fact (`power_watts`, `energy_kwh`), so both spellings are read.
fn energy_parts(f: &DeviceFacts<'_>) -> Vec<String> {
    let mut parts = Vec::new();
    for schema in ["energy.summary@1", "energy_price@1"] {
        if let Some(payload) = f.get(schema).and_then(Value::as_object) {
            parts.extend(wrath_routines::payload::energy_reading(
                wrath_routines::names::schema_family(schema), payload,
            ));
        }
    }
    if let Some(daily) = f.get("energy_daily@1") {
        if let Some(s) = f64_at(Some(daily), "solar_kwh") {
            parts.push(format!("Solar {s:.1} kWh"));
        }
        if let Some(c) = f64_at(Some(daily), "consumption_kwh") {
            parts.push(format!("Used {c:.1} kWh"));
        }
        if let Some(i) = f64_at(Some(daily), "grid_import_kwh") {
            parts.push(format!("In {i:.1} kWh"));
        }
        if let Some(e) = f64_at(Some(daily), "grid_export_kwh") {
            parts.push(format!("Out {e:.1} kWh"));
        }
    }
    let energy = f.get("energy@1");
    if let Some(w) = f64_at(f.get("power@1"), "watts").or_else(|| f64_at(energy, "power_watts")) {
        parts.push(format::power(w));
    }
    if let Some(k) = f64_at(energy, "kwh").or_else(|| f64_at(energy, "energy_kwh")) {
        parts.push(format::energy(k));
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Builds facts for one device from `(schema, payload)` pairs.
    struct Fixture {
        emitted: Vec<String>,
        accepted: Vec<String>,
        values: Vec<(String, Value)>,
        siblings: Vec<(String, String, Value)>,
        last_seen: Option<String>,
        not_answering: Option<Option<String>>,
        unit: TempUnit,
        zone: Option<crate::activity::HomeZone>,
    }

    impl Fixture {
        fn new(emitted: &[&str], accepted: &[&str]) -> Self {
            Self {
                emitted: emitted.iter().map(|s| (*s).to_owned()).collect(),
                accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
                values: Vec::new(),
                siblings: Vec::new(),
                last_seen: None,
                not_answering: None,
                unit: TempUnit::Celsius,
                zone: None,
            }
        }

        fn with(mut self, schema: &str, payload: Value) -> Self {
            self.values.push((schema.to_owned(), payload));
            self
        }

        fn sibling(mut self, leaf: &str, schema: &str, payload: Value) -> Self {
            self.siblings.push((leaf.to_owned(), schema.to_owned(), payload));
            self
        }

        fn view(&self, name: &str) -> DeviceView {
            let mut facts = DeviceFacts {
                emitted: &self.emitted,
                accepted: &self.accepted,
                last_seen: self.last_seen.as_deref(),
                not_answering: self.not_answering.as_ref().map(Option::as_deref),
                unit: self.unit,
                zone: self.zone.as_ref(),
                ..DeviceFacts::default()
            };
            for (schema, payload) in &self.values {
                facts.own.insert(schema.as_str(), payload);
            }
            for (leaf, schema, payload) in &self.siblings {
                facts
                    .siblings
                    .entry(leaf.as_str())
                    .or_default()
                    .insert(schema.as_str(), payload);
            }
            device_view(&facts, name)
        }
    }

    #[test]
    fn numbers_choices_counters_and_timers_in_the_hub_show_their_value_and_controls() {
        let number = Fixture::new(&["helper.number@1", "name@1"], &["helper.number.request@1", "helper.number@1"])
            .with("helper.number@1", json!({"value": 42.0, "min": 0.0, "max": 100.0, "step": 1.0, "unit": "%"}))
            .view("Volume");
        assert_eq!(
            number.detail,
            Detail::Helper(HelperView::Number { value: Some(42.0), min: 0.0, max: 100.0, step: 1.0, unit: Some("%".to_owned()) })
        );
        assert_eq!(number.subtitle.as_deref(), Some("42%"));
        assert_eq!(number.presence, Presence::Live);

        let choice = Fixture::new(&["helper.select@1"], &["helper.select.request@1"])
            .with("helper.select@1", json!({"option": "away", "options": ["home", "away", "night"]}))
            .view("House mode");
        assert_eq!(
            choice.detail,
            Detail::Helper(HelperView::Choice { option: Some("away".to_owned()), options: vec!["home".into(), "away".into(), "night".into()] })
        );
        assert_eq!(choice.subtitle.as_deref(), Some("Away"));

        let counter = Fixture::new(&["helper.counter@1"], &["helper.counter.request@1"])
            .with("helper.counter@1", json!({"value": 3, "step": 1}))
            .view("Visits");
        assert_eq!(counter.detail, Detail::Helper(HelperView::Counter { value: Some(3) }));
        assert_eq!(counter.subtitle.as_deref(), Some("3"));

        let timer = Fixture::new(&["helper.timer@1", "timer.finished@1"], &["helper.timer.request@1"])
            .with("helper.timer@1", json!({"state": "active", "duration_secs": 600.0, "remaining_secs": 423.0, "elapsed_secs": 177.0}))
            .view("Laundry");
        assert_eq!(
            timer.detail,
            Detail::Helper(HelperView::Timer { phase: Some("active".to_owned()), remaining_secs: Some(423.0), duration_secs: Some(600.0) })
        );
        assert_eq!(timer.subtitle.as_deref(), Some("Running, 8 min left"));
    }

    #[test]
    fn standard_number_and_select_traits_render_with_the_same_controls() {
        // Standalone number@1 (ESPHome / plugin), even beside battery@1
        let number = Fixture::new(&["number@1", "battery@1"], &["number@1"])
            .with(
                "number@1",
                json!({"value": 21.5, "min": 5.0, "max": 30.0, "step": 0.5, "unit": "°C"}),
            )
            .with("battery@1", json!({"level": 80.0, "low": false}))
            .view("Floor Target");
        assert_eq!(
            number.detail,
            Detail::Helper(HelperView::Number {
                value: Some(21.5),
                min: 5.0,
                max: 30.0,
                step: 0.5,
                unit: Some("°C".to_owned()),
            })
        );
        assert_eq!(number.subtitle.as_deref(), Some("21.5 °C"));
        assert_eq!(
            helper_fact_words("number@1", &json!({"value": 21.5, "unit": "°C"})).as_deref(),
            Some("21.5 °C")
        );

        // Standalone select@1 (ESPHome / plugin)
        let select = Fixture::new(&["select@1"], &["select@1"])
            .with(
                "select@1",
                json!({"option": "warm_white", "options": ["warm_white", "daylight", "night"]}),
            )
            .view("Lamp Preset");
        assert_eq!(
            select.detail,
            Detail::Helper(HelperView::Choice {
                option: Some("warm_white".to_owned()),
                options: vec!["warm_white".into(), "daylight".into(), "night".into()],
            })
        );
        assert_eq!(select.subtitle.as_deref(), Some("Warm white"));
        assert_eq!(
            helper_fact_words("select@1", &json!({"option": "warm_white"})).as_deref(),
            Some("Warm white")
        );

        // MQTT mqtt.number@1 and mqtt.select@1
        let mqtt_num = Fixture::new(&["mqtt.number@1"], &["mqtt.number@1"])
            .with("mqtt.number@1", json!({"value": 60.0, "min": 0.0, "max": 100.0, "step": 5.0, "unit": "%"}))
            .view("Speaker Gain");
        assert_eq!(mqtt_num.subtitle.as_deref(), Some("60%"));
        assert!(matches!(mqtt_num.detail, Detail::Helper(HelperView::Number { .. })));

        let mqtt_sel = Fixture::new(&["mqtt.select@1"], &["mqtt.select@1"])
            .with("mqtt.select@1", json!({"option": "eco", "options": ["eco", "normal", "turbo"]}))
            .view("Boiler Mode");
        assert_eq!(mqtt_sel.subtitle.as_deref(), Some("Eco"));
        assert!(matches!(mqtt_sel.detail, Detail::Helper(HelperView::Choice { .. })));

        // ESPHome valve@1 reporting state/position without active/in_use
        let esphome_valve = Fixture::new(&["valve@1"], &["valve@1"])
            .with("valve@1", json!({"state": "open", "position": 1.0}))
            .view("Main Water");
        assert_eq!(esphome_valve.kind, DeviceKind::Valve);
        assert_eq!(esphome_valve.subtitle.as_deref(), Some("Watering"));
    }

    #[test]
    fn smoke_leak_and_co_detected_payloads_are_named_and_raise_a_danger_alert() {
        // `{"detected": bool}` is the shape the alarm and Zigbee integrations register.
        let smoke = Fixture::new(&["smoke@1", "co@1"], &[])
            .with("smoke@1", json!({ "detected": true }))
            .with("co@1", json!({ "detected": false, "level": 3.0 }))
            .view("Smoke Alarm");
        assert_eq!(smoke.kind, DeviceKind::Sensor);
        assert_eq!(smoke.readout.as_deref(), Some("Smoke detected, no CO"));
        assert_eq!(smoke.alert.as_ref().map(|a| a.tone), Some(Tone::Danger));

        let leak = Fixture::new(&["leak@1"], &[])
            .with("leak@1", json!({ "detected": false }))
            .view("Sink");
        assert_eq!(leak.readout.as_deref(), Some("Dry"));
        assert_eq!(leak.alert, None);

        let co = Fixture::new(&["co@1"], &[])
            .with("co@1", json!({ "detected": true, "level": 45.0, "peak_level": 60.0 }))
            .view("Hall");
        assert_eq!(co.readout.as_deref(), Some("CO detected, 45 ppm"));
        assert_eq!(co.alert.unwrap().text, "Carbon monoxide detected");
    }

    #[test]
    fn contact_motion_occupancy_and_climate_readings() {
        // The alarm integration's contact shape carries both `contact` (closed) and `open`.
        let door = Fixture::new(&["contact@1"], &[])
            .with("contact@1", json!({ "contact": false, "open": true }))
            .view("Back Door");
        assert_eq!(door.readout.as_deref(), Some("Open"));
        // A contact-only payload (`contact: true` = closed) still reads.
        let window = Fixture::new(&["contact@1"], &[])
            .with("contact@1", json!({ "contact": true }))
            .view("Window");
        assert_eq!(window.readout.as_deref(), Some("Closed"));

        let room = Fixture::new(
            &["motion@1", "occupancy@1", "temperature@1", "humidity@1", "illuminance@1"],
            &[],
        )
        .with("motion@1", json!({ "detected": true }))
        .with("occupancy@1", json!({ "occupied": false }))
        .with("temperature@1", json!({ "celsius": 21.4, "unit": "C" }))
        .with("humidity@1", json!({ "percent": 46.0 }))
        .with("illuminance@1", json!({ "lux": 320.0 }))
        .view("Porch");
        assert_eq!(
            room.readout.as_deref(),
            Some("Motion, vacant, 21.4°C, 46% humidity, 320 lx")
        );
    }

    #[test]
    fn air_quality_and_co2_read_as_words_and_parts_per_million() {
        let v = Fixture::new(&["air_quality@1", "co2@1"], &[])
            .with("air_quality@1", json!({ "quality": "poor", "level": 5 }))
            .with("co2@1", json!({ "detected": false, "level": 815.0 }))
            .view("Office Air");
        assert_eq!(v.readout.as_deref(), Some("CO₂ 815 ppm, air poor"));
        assert_eq!(v.alert.unwrap().tone, Tone::Warning);
    }

    #[test]
    fn a_low_sibling_battery_is_shown_on_the_device_it_powers() {
        // Zigbee publishes battery as its own Thing beside the sensor.
        let v = Fixture::new(&["leak@1"], &[])
            .with("leak@1", json!({ "detected": false }))
            .sibling("battery", "battery@1", json!({ "level": 12.0, "low": true }))
            .view("Washer Leak");
        assert_eq!(v.subtitle.as_deref(), Some("Battery low at 12%"));
        assert_eq!(v.alert.unwrap().tone, Tone::Warning);

        let healthy = Fixture::new(&["contact@1", "battery@1"], &[])
            .with("contact@1", json!({ "contact": true, "open": false }))
            .with("battery@1", json!({ "level": 82, "charging": false, "low": false }))
            .view("Window");
        assert_eq!(healthy.subtitle.as_deref(), Some("Battery 82%"));
        assert_eq!(healthy.alert, None);
    }

    #[test]
    fn energy_daily_shows_solar_and_flow_totals() {
        let solar = Fixture::new(&["energy_daily@1"], &[])
            .with("energy_daily@1", json!({
                "date": "2026-12-18",
                "solar_kwh": 27.2,
                "consumption_kwh": 24.4,
                "grid_import_kwh": 2.6,
                "grid_export_kwh": 5.4,
                "complete": false
            }))
            .view("Sunrun Solar");
        assert_eq!(solar.kind, DeviceKind::Sensor);
        assert_eq!(
            solar.readout.as_deref(),
            Some("Solar 27.2 kWh, used 24.4 kWh, in 2.6 kWh, out 5.4 kWh")
        );
    }

    #[test]
    fn energy_devices_show_daily_totals_and_live_prices() {
        let energy = Fixture::new(&["energy.summary@1"], &["energy.summary.request@1"])
            .with("energy.summary@1", json!({
                "grid_import_kwh": 46.32, "currency": "SEK", "net_cost": 128.83,
                "current_import_price_per_kwh": 2.96
            })).view("Energy");
        assert_eq!(energy.kind, DeviceKind::Sensor);
        assert_eq!(energy.readout.as_deref(), Some("Today 46.3 kWh, 128.83 SEK, now 2.96 SEK/kWh"));

        let price = Fixture::new(&["energy_price@1"], &[])
            .with("energy_price@1", json!({"currency": "SEK", "import_price_per_kwh": -0.05}))
            .view("Spot price");
        assert_eq!(price.kind, DeviceKind::Sensor);
        assert_eq!(price.readout.as_deref(), Some("-0.05 SEK/kWh"));
    }

    #[test]
    fn power_and_energy_ride_along_on_an_outlet() {
        let v = Fixture::new(&["switch@1", "power@1", "energy@1"], &["switch@1"])
            .with("switch@1", json!({ "on": true }))
            .with("power@1", json!({ "watts": 118.4, "volts": 230.1 }))
            .with("energy@1", json!({ "kwh": 3.44 }))
            .view("Washer");
        assert_eq!(v.kind, DeviceKind::Outlet);
        assert_eq!(v.subtitle.as_deref(), Some("On, 118 W, 3.4 kWh"));

        let meter = Fixture::new(&["energy@1"], &[])
            .with("energy@1", json!({ "energy_kwh": 12.52, "power_watts": 605.86, "voltage_v": 230.0 }))
            .view("Whole Home");
        let line = meter.readout.or(meter.subtitle).expect("a meter shows its reading");
        assert!(line.contains("606 W") && line.contains("12.5 kWh"), "{line}");
    }

    #[test]
    fn switch_only_lights_keep_their_on_off_control() {
        let accepted = ["switch.request@1".to_owned()];
        let facts = DeviceFacts {
            path: "/home/lutron/kitchen/sink_light",
            accepted: &accepted,
            ..DeviceFacts::default()
        };
        let light = device_view(&facts, "Sink");
        assert_eq!(light.kind, DeviceKind::Light);
        assert!(matches!(light.detail, Detail::Light(LightView { dimmable: false, on: None, .. })));
        assert_eq!(classify(&facts, "Disposal"), DeviceKind::Switch);
    }

    #[test]
    fn unknown_state_is_no_data_never_off_locked_or_closed() {
        let switch = Fixture::new(&["switch@1"], &["switch@1"]).view("Relay");
        assert_eq!(switch.presence, Presence::NoData);
        assert_eq!(switch.subtitle.as_deref(), Some("No data"));
        assert_eq!(switch.detail, Detail::Switch { on: None });

        let lock = Fixture::new(&["lock@1"], &["lock@1"]).view("Front Lock");
        assert_eq!(lock.subtitle.as_deref(), Some("No data"));
        assert_eq!(
            lock.detail,
            Detail::Lock(LockView {
                locked: None,
                jammed: false
            })
        );

        // HomeKit lock state 3 is unknown: never read `locked` as truth beside it.
        let unknown = Fixture::new(&["lock@1"], &["lock@1"])
            .with("lock@1", json!({ "locked": true, "state": 3 }))
            .view("Front Lock");
        assert_eq!(unknown.subtitle.as_deref(), Some("No data"));
        let jammed = Fixture::new(&["lock@1"], &["lock@1"])
            .with("lock@1", json!({ "locked": false, "state": "jammed" }))
            .view("Back Lock");
        assert_eq!(jammed.subtitle.as_deref(), Some("Jammed"));
    }

    #[test]
    fn a_device_its_integration_cannot_reach_is_not_answering_since_then_and_takes_no_input() {
        let mut f = Fixture::new(&["switch@1"], &["switch@1"]).with("switch@1", json!({ "on": true }));
        f.not_answering = Some(Some("2026-12-01T18:12:00Z".to_owned()));
        let v = f.view("Café Strip");
        assert_eq!(v.presence, Presence::NotAnswering { since: Some("6:12 PM".to_owned()) });
        assert_eq!(v.subtitle.as_deref(), Some("Not answering since 6:12 PM"));
        assert!(!v.operable(), "its controls are not offered");

        let mut never = Fixture::new(&["switch@1"], &["switch@1"]);
        never.not_answering = Some(None);
        assert_eq!(never.view("Porch").subtitle.as_deref(), Some("Not answering"));
    }

    #[test]
    fn a_stateless_button_is_ready_until_pressed_unless_offline() {
        let remote = Fixture::new(&["button@1", "battery@1", "name@1"], &["identify.request@1"])
            .with("battery@1", json!({"level":24}));
        let idle = remote.view("Remote");
        assert_eq!(idle.presence, Presence::Live);
        assert_eq!(idle.subtitle.as_deref(), Some("Ready"));
        assert_eq!(idle.readout.as_deref(), Some("Battery 24%"));
        let pressed = remote.with("button@1", json!({"action":"press","button":2})).view("Remote");
        assert_eq!(pressed.subtitle.as_deref(), Some("Button 2 pressed"));
        let button = Fixture::new(&["button@1"], &[]);
        assert_eq!(button.view("Button").subtitle.as_deref(), Some("Ready"));
        let offline = button.with("availability@1", json!({"status":"offline"})).view("Button");
        assert_eq!(offline.subtitle.as_deref(), Some("Unavailable"));
        let mixed = Fixture::new(&["button@1", "motion@1"], &[]).view("Sensor");
        assert_eq!(mixed.presence, Presence::NoData);
    }

    #[test]
    fn a_device_that_has_only_said_its_name_has_no_data_yet() {
        // A TP-Link plug entered in the form is listed at once, with its name, before it answers.
        let listed = Fixture::new(&["switch@1"], &["switch@1"])
            .with("name@1", json!({ "name": "Café Strip" }))
            .view("Café Strip");
        assert_eq!(listed.presence, Presence::NoData);
        assert_eq!(listed.subtitle.as_deref(), Some("No data"));
    }

    #[test]
    fn a_group_says_how_many_of_its_members_are_on_and_switches_as_one() {
        // A switch group in the hub: switch@1 for the group, group.switch@1 for its members.
        let group = |counts: Value, on: Option<bool>| {
            let mut f = Fixture::new(&["group.switch@1", "switch@1"], &["switch@1"])
                .with("group.switch@1", counts);
            if let Some(on) = on {
                f = f.with("switch@1", json!({ "on": on }));
            }
            f.view("All lights")
        };
        let mixed = group(json!({"any_on": true, "all_on": false, "on_count": 1, "member_count": 2, "unknown_count": 0}), Some(true));
        assert_eq!(mixed.kind, DeviceKind::Light);
        assert_eq!(mixed.subtitle.as_deref(), Some("On, 1 of 2 on"));
        assert!(mixed.operable());
        let all = group(json!({"any_on": true, "all_on": true, "on_count": 2, "member_count": 2, "unknown_count": 0}), Some(true));
        assert_eq!(all.subtitle.as_deref(), Some("On"));
        let off = group(json!({"any_on": false, "all_on": false, "on_count": 0, "member_count": 2, "unknown_count": 0}), Some(false));
        assert_eq!(off.subtitle.as_deref(), Some("Off"));
        // No member has reported: never "Off", and the hub's words for it.
        let silent = group(json!({"any_on": false, "all_on": false, "on_count": 0, "member_count": 2, "unknown_count": 2}), None);
        assert_eq!(silent.subtitle.as_deref(), Some("2 of 2 not reporting"));
        let some = group(json!({"any_on": true, "all_on": false, "on_count": 1, "member_count": 3, "unknown_count": 1}), Some(true));
        assert_eq!(some.subtitle.as_deref(), Some("On, 1 of 3 on, 1 of 3 not reporting"));
        // A light group says its level like a light.
        let lights = Fixture::new(&["group.light@1", "switch@1"], &["switch@1", "brightness@1"])
            .with("group.light@1", json!({"any_on": true, "all_on": false, "on_count": 1, "member_count": 3, "unknown_count": 0, "brightness": 0.5}))
            .with("switch@1", json!({ "on": true }))
            .view("Downstairs");
        assert_eq!(lights.subtitle.as_deref(), Some("On, 50%, 1 of 3 on"));
        // Doors: a sensor group always says how many are on.
        let doors = Fixture::new(&["group.binary_sensor@1"], &[])
            .with("group.binary_sensor@1", json!({"any_on": true, "all_on": false, "on_count": 1, "member_count": 3, "unknown_count": 0}))
            .view("Doors");
        assert_eq!(doors.subtitle.as_deref(), Some("1 of 3 on"));
        assert_eq!(doors.presence, Presence::Live);
    }

    #[test]
    fn since_when_a_device_is_not_answering_is_read_in_the_homes_time_zone() {
        // The hub's home is in Tokyo (UTC+9): 02:37 UTC is 11:37 AM there, whatever zone the
        // app's own computer is in.
        let tokyo = crate::activity::HomeZone { name: Some("Asia/Tokyo".to_owned()), offset_now: 540, offsets: Vec::new() };
        let mut f = Fixture::new(&["switch@1"], &["switch@1"]).with("switch@1", json!({ "on": false }));
        f.not_answering = Some(Some("2026-12-06T02:37:12Z".to_owned()));
        f.zone = Some(tokyo.clone());
        assert_eq!(f.view("Kitchen Lamp").subtitle.as_deref(), Some("Not answering since 11:37 AM"));
        let mut down = Fixture::new(&["switch@1"], &["switch@1"])
            .with("switch@1", json!({ "on": true }))
            .sibling("availability", "availability@1", json!({ "status": "down" }));
        down.last_seen = Some("2026-12-06T02:37:12Z".to_owned());
        down.zone = Some(tokyo);
        assert_eq!(down.view("Patio").subtitle.as_deref(), Some("Unavailable, last seen at 11:37 AM"));
        let mut cam = Fixture::new(&["camera.status@1"], &[])
            .with("camera.status@1", json!({ "online": true, "last_motion_at": "2026-12-06T02:37:12Z" }));
        cam.zone = Some(crate::activity::HomeZone { name: None, offset_now: 540, offsets: Vec::new() });
        let Detail::Camera(c) = cam.view("Driveway").detail else { panic!("a camera") };
        assert_eq!(c.last_motion.as_deref(), Some("11:37 AM"));
    }

    #[test]
    fn a_device_the_integration_reports_down_is_unavailable_with_last_seen() {
        let mut f = Fixture::new(&["switch@1"], &["switch@1"])
            .with("switch@1", json!({ "on": true }))
            .sibling("availability", "availability@1", json!({ "status": "down" }));
        f.last_seen = Some("2026-12-01T18:12:00Z".to_owned());
        let v = f.view("Patio Light");
        assert_eq!(
            v.presence,
            Presence::Unavailable {
                last_seen: Some("6:12 PM".to_owned())
            }
        );
        assert_eq!(v.subtitle.as_deref(), Some("Unavailable, last seen at 6:12 PM"));
        assert!(!v.operable());

        let cam = Fixture::new(&["camera.status@1"], &[])
            .with(
                "camera.status@1",
                json!({ "online": false, "updated_at": "2026-12-01T18:00:00Z" }),
            )
            .view("Driveway");
        assert!(matches!(cam.presence, Presence::Unavailable { .. }));
    }

    #[test]
    fn thermostat_single_setpoint_reads_now_humidity_and_action() {
        // The HVAC integration's payload shape.
        let v = Fixture::new(&["thermostat@1"], &["thermostat@1"])
            .with(
                "thermostat@1",
                json!({
                    "mode": "heat", "target_celsius": 21.5, "current_celsius": 20.8,
                    "hvac_action": "heating", "fan_mode": "auto", "eco": false
                }),
            )
            .view("Hallway");
        assert_eq!(v.subtitle.as_deref(), Some("Now 20.8°C, heating"));
        let Detail::Thermostat(t) = v.detail else {
            panic!("thermostat detail")
        };
        assert_eq!(t.mode, Some(ThermoMode::Heat));
        assert_eq!(t.target_c, Some(21.5));
        assert_eq!(t.range, None);
    }

    #[test]
    fn thermostat_range_uses_the_keys_the_device_reported() {
        // Cloud thermostat in heat-cool, with its own humidity.
        let nest = Fixture::new(&["thermostat@1"], &["thermostat@1"])
            .with(
                "thermostat@1",
                json!({
                    "mode": "heat_cool", "hvac_action": "off", "current_celsius": 22.0,
                    "humidity": 41.0, "heat_celsius": 19.0, "cool_celsius": 24.0
                }),
            )
            .view("Upstairs");
        assert_eq!(nest.subtitle.as_deref(), Some("Now 22.0°C, 41% humidity, idle"));
        let Detail::Thermostat(t) = nest.detail else {
            panic!()
        };
        assert_eq!(t.mode, Some(ThermoMode::Auto));
        assert_eq!(t.range, Some((19.0, 24.0)));
        assert_eq!(t.range_keys, RangeKeys::HeatCool);

        // HomeKit accessory thresholds, read in Fahrenheit.
        let mut hk = Fixture::new(&["thermostat@1"], &["thermostat@1"]).with(
            "thermostat@1",
            json!({
                "mode": "auto", "current_celsius": 21.0, "humidity_percent": 38.0,
                "heating_threshold_celsius": 20.0, "cooling_threshold_celsius": 25.0
            }),
        );
        hk.unit = TempUnit::Fahrenheit;
        let hk = hk.view("Den");
        assert_eq!(hk.subtitle.as_deref(), Some("Now 70°F, 38% humidity, auto"));
        let Detail::Thermostat(t) = hk.detail else {
            panic!()
        };
        assert_eq!(t.range_keys, RangeKeys::Thresholds);
    }

    #[test]
    fn colour_bulb_reports_white_temperature_or_colour_on_the_shared_scale() {
        let ct = Fixture::new(
            &["switch@1", "brightness@1", "color_temp@1", "color@1"],
            &["switch@1", "brightness@1", "color_temp@1", "color@1"],
        )
        .with("switch@1", json!({ "on": true }))
        .with("brightness@1", json!({ "level": 0.6 }))
        .with("color_temp@1", json!({ "kelvin": 2700, "mireds": 370 }))
        .view("Floor Lamp");
        assert_eq!(ct.subtitle.as_deref(), Some("On, 60%, 2700 K"));

        // Every integration sends saturation 0.0 to 1.0; WLED adds its RGB triple.
        for color in [
            json!({ "hue": 230.0, "saturation": 0.8 }),
            json!({ "hue": 230.0, "saturation": 0.8, "r": 51, "g": 82, "b": 255 }),
        ] {
            let v = Fixture::new(&["brightness@1", "color@1"], &["brightness@1", "color@1"])
                .with("brightness@1", json!({ "level": 1.0 }))
                .with("color@1", color)
                .view("Strip");
            let Detail::Light(l) = &v.detail else { panic!() };
            assert_eq!(l.color, Some((230.0, 0.8)));
            assert_eq!(v.subtitle.as_deref(), Some("On, 100%, blue"));
        }
    }

    #[test]
    fn fan_speed_is_read_as_a_percentage() {
        let v = Fixture::new(&["fan@1"], &["fan@1"])
            .with("fan@1", json!({ "on": true, "speed": 66.0 }))
            .view("Ceiling Fan");
        assert_eq!(v.kind, DeviceKind::Fan);
        assert_eq!(v.subtitle.as_deref(), Some("On, 66% speed"));
    }

    #[test]
    fn alarm_states_including_arming_pending_and_triggered() {
        let accepted = ["security_system.request@1", "alarm.control@1"];
        // Initial alarm integration payload.
        let disarmed = Fixture::new(&["security_system@1", "alarm.event@1"], &accepted)
            .with(
                "security_system@1",
                json!({ "state": "disarmed", "target_state": "disarmed", "mode": "disarmed", "sequence": 0 }),
            )
            .view("Alarm");
        assert_eq!(disarmed.kind, DeviceKind::Alarm);
        assert_eq!(disarmed.subtitle.as_deref(), Some("Disarmed"));
        let Detail::Alarm(a) = &disarmed.detail else { panic!() };
        assert_eq!(a.dialect, AlarmDialect::Control);

        let arming = Fixture::new(&["security_system@1"], &accepted)
            .with(
                "security_system@1",
                json!({ "state": "disarmed", "target_state": "armed_away", "mode": "arming",
                        "exit_deadline_secs": 1796300060, "sequence": 3 }),
            )
            .view("Alarm");
        assert_eq!(arming.subtitle.as_deref(), Some("Arming away"));

        let pending = Fixture::new(&["security_system@1"], &accepted)
            .with(
                "security_system@1",
                json!({ "state": "armed_away", "target_state": "armed_away", "mode": "pending", "sequence": 5 }),
            )
            .view("Alarm");
        assert_eq!(pending.subtitle.as_deref(), Some("About to sound: disarm to stop it"));

        let triggered = Fixture::new(&["security_system@1"], &accepted)
            .with(
                "security_system@1",
                json!({ "state": "triggered", "target_state": "armed_away", "mode": "triggered",
                        "alarm_type": "intrusion", "sequence": 6 }),
            )
            .view("Alarm");
        assert_eq!(triggered.subtitle.as_deref(), Some("Triggered: intrusion"));
        assert_eq!(triggered.alert.unwrap().tone, Tone::Danger);

        // HomeKit accessory words.
        let hk = Fixture::new(&["security_system@1"], &["security_system@1"])
            .with(
                "security_system@1",
                json!({ "state": "night_armed", "target_state": "night_armed", "alarm_type": "none" }),
            )
            .view("Panel");
        assert_eq!(hk.subtitle.as_deref(), Some("Armed night"));
        let Detail::Alarm(a) = &hk.detail else { panic!() };
        assert_eq!(a.dialect, AlarmDialect::HomeKit);
    }

    #[test]
    fn media_player_now_playing_volume_and_tv_inputs() {
        let v = Fixture::new(&["media_player@1"], &["media_player@1"])
            .with(
                "media_player@1",
                json!({ "state": "playing", "volume": 0.35, "muted": false,
                        "title": "Blue in Green", "artist": "Miles Davis", "app": "Music" }),
            )
            .view("Kitchen Speaker");
        assert_eq!(v.subtitle.as_deref(), Some("Playing Blue in Green by Miles Davis"));
        let Detail::Media(m) = &v.detail else { panic!() };
        assert_eq!(m.volume, Some(0.35));
        assert!(m.transport);

        let tv = Fixture::new(&["media_player@1", "tv@1"], &["media_player@1", "tv.request@1"])
            .with("media_player@1", json!({ "state": "idle", "muted": false, "volume": 0.2 }))
            .with(
                "tv@1",
                json!({
                    "on": true, "active_identifier": 2, "input_name": "HDMI 2",
                    "inputs": [
                        { "identifier": 1, "input_id": "hdmi1", "input_name": "HDMI 1", "is_configured": true },
                        { "identifier": 2, "input_id": "hdmi2", "input_name": "HDMI 2", "is_configured": true },
                        { "identifier": 3, "input_id": "av", "input_name": "AV", "is_configured": false }
                    ]
                }),
            )
            .view("Living TV");
        assert_eq!(tv.subtitle.as_deref(), Some("On, HDMI 2"));
        let Detail::Media(m) = &tv.detail else { panic!() };
        assert_eq!(m.sources.len(), 2);
        assert!(m.sources[1].active);
        assert_eq!(m.sources[0].id, "hdmi1");
    }

    #[test]
    fn vacuum_valve_and_irrigation_controller() {
        let vac = Fixture::new(&["vacuum@1", "battery@1"], &["vacuum@1"])
            .with(
                "vacuum@1",
                json!({ "state": "cleaning", "fan_speed": "max", "segments": ["1", "2"], "error_code": "none" }),
            )
            .with("battery@1", json!({ "level": 64.0, "low": false, "charging": false }))
            .view("Robot Vacuum");
        assert_eq!(vac.kind, DeviceKind::Vacuum);
        assert_eq!(vac.subtitle.as_deref(), Some("Cleaning, battery 64%"));

        // The irrigation integration's own running-zone assertion.
        let zone = Fixture::new(&["valve@1"], &["valve@1", "valve.request@1"])
            .with(
                "valve@1",
                json!({
                    "active": true, "in_use": true, "valve_type": "irrigation",
                    "remaining_duration_secs": 120, "set_duration_secs": 180,
                    "zone_name": "Front Lawn", "program_id": 99, "program_mode": "active",
                    "on": true, "kind": "irrigation", "set_duration": 180, "remaining_duration": 120
                }),
            )
            .view("Front Lawn");
        assert_eq!(zone.kind, DeviceKind::Valve);
        assert_eq!(zone.subtitle.as_deref(), Some("Watering, 2 min left"));
        let idle = Fixture::new(&["valve@1"], &["valve@1"])
            .with(
                "valve@1",
                json!({ "active": false, "in_use": false, "remaining_duration_secs": 0, "program_mode": "none" }),
            )
            .view("Back Beds");
        assert_eq!(idle.subtitle.as_deref(), Some("Off"));

        let controller = Fixture::new(&["irrigation.status@1"], &["irrigation.control@1"])
            .with(
                "irrigation.status@1",
                json!({ "zones_running": 1, "zones_queued": 0, "enabled": true, "rain_delay": true }),
            )
            .view("Sprinklers");
        assert_eq!(controller.subtitle.as_deref(), Some("1 zone running, rain delay"));
    }

    #[test]
    fn printer_progress_and_temperatures_from_its_sibling_sensors() {
        // The 3D printer integration's end-to-end assertion, plus its temperature siblings.
        let v = Fixture::new(&["printer3d@1"], &["printer3d@1"])
            .with(
                "printer3d@1",
                json!({ "state": "printing", "progress_percent": 42, "remaining_minutes": 23,
                        "layer": 12, "total_layers": 100, "nozzle_target_celsius": 215,
                        "bed_target_celsius": 60, "speed": "standard" }),
            )
            .sibling("nozzle-temperature", "temperature@1", json!({ "celsius": 210.5, "unit": "C" }))
            .sibling("bed-temperature", "temperature@1", json!({ "celsius": 60.0, "unit": "C" }))
            .view("Printer");
        assert_eq!(v.kind, DeviceKind::Printer);
        assert_eq!(v.subtitle.as_deref(), Some("Printing, 42%, 23 min left"));
        let Detail::Printer(p) = &v.detail else { panic!() };
        assert_eq!(p.nozzle_c, Some(210.5));
        assert_eq!(p.bed_target_c, Some(60.0));
        assert_eq!(v.alert, None);
    }

    #[test]
    fn camera_and_doorbell_report_last_motion_ring_and_snapshot() {
        let door = Fixture::new(&["camera.status@1", "doorbell.ring@1", "motion@1"], &[])
            .with(
                "camera.status@1",
                json!({ "online": true, "motion_detected": false, "smart_detected": null,
                        "last_motion_at": "2026-12-01T18:02:00Z",
                        "last_ring_at": "2026-12-01T17:40:00Z",
                        "updated_at": "2026-12-01T18:05:00Z" }),
            )
            .view("Doorbell");
        assert_eq!(door.kind, DeviceKind::Camera);
        assert_eq!(door.subtitle.as_deref(), Some("Motion 6:02 PM, rang 5:40 PM"));
        assert_eq!(door.readout.as_deref(), Some("Watching"));

        let cam = Fixture::new(&["camera.snapshot@1"], &[])
            .with(
                "camera.snapshot@1",
                json!({ "camera": "driveway", "path": "/api/driveway/latest.jpg", "kind": "jpeg",
                        "requires_auth": true, "detecting": true,
                        "observed_at": "2026-12-01T18:10:00Z" }),
            )
            .view("Driveway");
        assert_eq!(cam.subtitle.as_deref(), Some("Motion now, snapshot 6:10 PM"));
    }

    #[test]
    fn a_garage_door_stays_binary_and_a_shade_gets_its_position() {
        let garage = Fixture::new(&["cover@1"], &["cover@1"])
            .with("cover@1", json!({ "position": 0.0, "state": "closed" }))
            .view("Main Door");
        assert_eq!(garage.kind, DeviceKind::GarageDoor);
        let shade = Fixture::new(&["cover@1"], &["cover@1"])
            .with("cover@1", json!({ "position": 0.4, "state": "open" }))
            .view("Patio Awning");
        assert_eq!(shade.kind, DeviceKind::Cover);
    }

    #[test]
    fn a_stuck_or_part_open_garage_door_can_always_be_closed() {
        for state in ["open_timeout", "closed_timeout", "stopped", "timeout_opening", "timeout_closing"] {
            assert_eq!(cover_offer(Some(state), None, false, false, false), CoverOffer::Both, "{state}");
            assert_eq!(cover_offer(Some(state), Some(0.0), false, false, false), CoverOffer::Both, "{state}");
        }
        // An obstruction or a fault leaves the door wherever it stopped.
        assert_eq!(cover_offer(Some("closed"), Some(0.0), true, false, false), CoverOffer::Both);
        assert_eq!(cover_offer(Some("open"), Some(1.0), false, true, false), CoverOffer::Both);
        // Part open, or nowhere known.
        assert_eq!(cover_offer(None, Some(0.4), false, false, false), CoverOffer::Both);
        assert_eq!(cover_offer(None, None, false, false, false), CoverOffer::Both);
        assert_eq!(cover_offer(Some("unknown"), None, false, false, false), CoverOffer::Both);
    }

    #[test]
    fn a_resting_or_moving_garage_door_offers_the_one_way_it_can_go() {
        assert_eq!(cover_offer(Some("closed"), Some(0.0), false, false, false), CoverOffer::Open);
        assert_eq!(cover_offer(Some("closing"), Some(0.5), false, false, false), CoverOffer::Open);
        assert_eq!(cover_offer(Some("open"), Some(1.0), false, false, false), CoverOffer::Close);
        assert_eq!(cover_offer(Some("opening"), Some(0.5), false, false, false), CoverOffer::Close);
        assert_eq!(cover_offer(None, Some(1.0), false, false, false), CoverOffer::Close);
        assert_eq!(cover_offer(None, Some(0.0), false, false, false), CoverOffer::Open);
    }

    #[test]
    fn a_garage_door_whose_command_failed_offers_both_whatever_it_last_said() {
        // It timed out after reporting "closing": it may have stopped anywhere.
        for state in ["closing", "opening", "closed", "open"] {
            assert_eq!(cover_offer(Some(state), Some(0.5), false, false, true), CoverOffer::Both, "{state}");
        }
    }

    #[test]
    fn can_identify_reflects_identify_request_capability() {
        let identifiable = Fixture::new(
            &["switch@1", "brightness@1"],
            &["switch@1", "brightness@1", "identify.request@1"],
        )
        .with("switch@1", json!({ "on": true }))
        .with("brightness@1", json!({ "level": 0.5 }))
        .view("Desk Lamp");
        assert!(identifiable.can_identify);

        let sensor = Fixture::new(&["motion@1"], &["identify.request@1"])
            .with("motion@1", json!({ "detected": false }))
            .view("Hall Sensor");
        assert!(sensor.can_identify);

        let plain = Fixture::new(&["switch@1"], &["switch@1"])
            .with("switch@1", json!({ "on": false }))
            .view("Porch Switch");
        assert!(!plain.can_identify);
    }
}
