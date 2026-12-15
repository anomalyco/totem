//! What a routine can listen for and do, in the exact shapes the hub's routine engine runs.
//!
//! Every trigger, condition and action here is one the hub runs as written:
//!
//! - a device change is a hold on the device's own report, so it fires once per change instead
//!   of on every repeat of the same state;
//! - days of the week are checked against the trigger's own time;
//! - starting some minutes after sunrise or sunset is a script delay before the actions, and
//!   starting before it reads the sun's own forecast of its next crossing;
//! - conditions (a time window, daylight or dark, another device's state) are checked by the
//!   hub when the routine is about to act;
//! - a scene is activated by reference, so changing the scene later changes the routine too.
//!
//! Everything here is pure: no state, no clock, no network.

use serde_json::{Value, json};

use crate::format::{TempUnit, temp};

/// Longest offset after sunrise or sunset, in minutes. The engine waits at most one hour.
pub const MAX_SUN_OFFSET_MIN: i16 = 60;
/// Longest offset before sunrise or sunset, in minutes (as a negative offset).
pub const MIN_SUN_OFFSET_MIN: i16 = -120;
/// Schema of the sun's own report, which carries its next sunrise and sunset.
pub const SUN_STATE_SCHEMA: &str = "sun@1";
/// A sun report repeats about once a minute: a routine starting before the sun crosses the
/// horizon is matched in a two-minute window and kept from running twice by this guard.
pub const SUN_BEFORE_GUARD_MS: u64 = 600_000;

/// Days of the week as a bit set, Monday first (bit 0) to Sunday (bit 6).
pub const EVERY_DAY: u8 = 0x7F;
/// Monday to Friday.
pub const WEEKDAYS: u8 = 0x1F;
/// Saturday and Sunday.
pub const WEEKENDS: u8 = 0x60;
/// Day names as the hub spells them, Monday first.
pub const DAY_KEYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
/// Short day labels for chips, Monday first.
pub const DAY_SHORT: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// The days in plain words: `every day`, `on weekdays`, `on weekends`, `on Mon, Wed and Fri`.
pub fn days_phrase(days: u8) -> String {
    match days & EVERY_DAY {
        EVERY_DAY | 0 => "every day".to_owned(),
        WEEKDAYS => "on weekdays".to_owned(),
        WEEKENDS => "on weekends".to_owned(),
        set => {
            let names: Vec<&str> = (0..7)
                .filter(|day| set & (1 << day) != 0)
                .map(|day| DAY_SHORT[day])
                .collect();
            match names.as_slice() {
                [one] => format!("on {one}"),
                [rest @ .., last] => format!("on {} and {last}", rest.join(", ")),
                [] => "every day".to_owned(),
            }
        }
    }
}

/// The hub's day-of-week check for `days`, or `None` when it runs every day.
pub fn days_predicate(days: u8) -> Option<Value> {
    let set = days & EVERY_DAY;
    if set == EVERY_DAY || set == 0 {
        return None;
    }
    let names: Vec<&str> = (0..7).filter(|day| set & (1 << day) != 0).map(|day| DAY_KEYS[day]).collect();
    Some(json!({ "op": "day_of_week", "days": names, "timezone": { "kind": "local" } }))
}

/// Reads a day-of-week check back into a bit set; `None` for anything else.
pub fn days_from_predicate(predicate: &Value) -> Option<u8> {
    if predicate.get("op").and_then(Value::as_str) != Some("day_of_week")
        || predicate.get("timestamp_pointer").is_some()
        || predicate.get("timezone") != Some(&json!({ "kind": "local" }))
    {
        return None;
    }
    let mut set = 0_u8;
    for name in predicate.get("days")?.as_array()? {
        let day = DAY_KEYS.iter().position(|key| Some(*key) == name.as_str())?;
        set |= 1 << day;
    }
    (set != 0).then_some(set)
}

/// The check that starts a routine `minutes` before the sun's next sunrise or sunset, read
/// from the sun's own report (`next_rising` / `next_setting`).
pub fn sun_before_predicate(sunrise: bool, minutes: u16) -> Value {
    let ahead = i64::from(minutes) * 60_000;
    json!({
        "op": "timestamp_ahead",
        "pointer": if sunrise { "next_rising" } else { "next_setting" },
        "from_ms": ahead - 120_000 + 1,
        "to_ms": ahead + 1
    })
}

/// Reads a before-the-sun check back: `(sunrise, minutes)`.
pub fn sun_before_from_predicate(predicate: &Value) -> Option<(bool, u16)> {
    if predicate.get("op").and_then(Value::as_str) != Some("timestamp_ahead") {
        return None;
    }
    let sunrise = match predicate.get("pointer").and_then(Value::as_str)? {
        "next_rising" => true,
        "next_setting" => false,
        _ => return None,
    };
    let to = predicate.get("to_ms")?.as_i64()?;
    let minutes = u16::try_from((to - 1) / 60_000).ok()?;
    (sun_before_predicate(sunrise, minutes) == *predicate).then_some((sunrise, minutes))
}

/// The guard that keeps a before-the-sun routine from running twice in its window.
pub fn sun_before_guard() -> Value {
    json!({ "kind": "debounce", "window_ms": SUN_BEFORE_GUARD_MS, "mode": "leading" })
}

/// A named colour a light can be set to: hue in degrees.
pub const NAMED_COLOURS: [(&str, u16); 8] = [
    ("red", 0),
    ("orange", 30),
    ("yellow", 55),
    ("green", 120),
    ("cyan", 180),
    ("blue", 230),
    ("purple", 280),
    ("pink", 330),
];

/// Named whites a light can be set to: colour temperature in kelvin.
pub const NAMED_WHITES: [(&str, u32); 3] = [("warm white", 2_700), ("neutral white", 4_000), ("cool white", 6_500)];

/// The closest named colour to `hue` degrees.
pub fn colour_name(hue: f64) -> &'static str {
    let hue = hue.rem_euclid(360.0);
    NAMED_COLOURS
        .iter()
        .min_by(|a, b| {
            let d = |h: u16| {
                let diff = (f64::from(h) - hue).abs();
                diff.min(360.0 - diff)
            };
            d(a.1).total_cmp(&d(b.1))
        })
        .map_or("red", |(name, _)| *name)
}
/// Longest single wait between actions, in seconds. The engine waits at most one hour.
pub const MAX_WAIT_SECONDS: u32 = 3_600;
/// The hold that turns a repeated state report into one change, in milliseconds.
pub const CHANGE_HOLD_MS: u64 = 1;
/// The sun's Thing when the hub has not listed one yet.
pub const DEFAULT_SUN_PATH: &str = "/astronomy/sun";
/// Schema of the sun's horizon crossings: one event at sunrise, one at sunset.
pub const SUN_TRANSITION_SCHEMA: &str = "sun.transition@1";

/// One change of a device (or a person) that can start a routine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DeviceChange {
    Motion,
    Opens,
    Closes,
    Locks,
    Unlocks,
    TurnsOn,
    TurnsOff,
    Leak,
    Smoke,
    /// Rises above this many whole degrees Celsius.
    TempAbove(i16),
    /// Falls below this many whole degrees Celsius.
    TempBelow(i16),
    /// A person comes home.
    Arrives,
    /// A person leaves home.
    Leaves,
    /// The first person comes home to an empty house.
    SomeoneHome,
    /// The last person leaves.
    EveryoneAway,
    /// A counter (`counter`) or a number in the hub rises above this whole number.
    ValueAbove { counter: bool, threshold: i32 },
    /// A counter (`counter`) or a number in the hub falls below this whole number.
    ValueBelow { counter: bool, threshold: i32 },
    /// A counter in the hub reaches this count (or passes it).
    CountReaches(i32),
}

/// The schema a counter (`true`) or a number (`false`) in the hub reports.
fn value_schema(counter: bool) -> &'static str {
    if counter { "helper.counter@1" } else { "helper.number@1" }
}

impl DeviceChange {
    /// The schema whose reports this change is read from.
    pub fn schema(self) -> &'static str {
        match self {
            Self::Motion => "motion@1",
            Self::Opens | Self::Closes => "contact@1",
            Self::Locks | Self::Unlocks => "lock@1",
            Self::TurnsOn | Self::TurnsOff => "switch@1",
            Self::Leak => "leak@1",
            Self::Smoke => "smoke@1",
            Self::TempAbove(_) | Self::TempBelow(_) => "temperature@1",
            Self::Arrives | Self::Leaves => "presence@1",
            Self::SomeoneHome | Self::EveryoneAway => "presence.house@1",
            Self::ValueAbove { counter, .. } | Self::ValueBelow { counter, .. } => value_schema(counter),
            Self::CountReaches(_) => "helper.counter@1",
        }
    }

    /// The predicate that holds while the device is in the changed-to state.
    pub fn predicate(self) -> Value {
        let equals = |pointer: &str, value: Value| {
            json!({ "op": "field_equals", "pointer": pointer, "value": value })
        };
        match self {
            Self::Motion => equals("detected", json!(true)),
            // A contact sensor reports either `open` or `contact` (closed), depending on the
            // integration; both spellings are accepted.
            Self::Opens => json!({ "op": "any", "predicates": [
                equals("open", json!(true)),
                equals("contact", json!(false)),
            ]}),
            Self::Closes => json!({ "op": "any", "predicates": [
                equals("open", json!(false)),
                equals("contact", json!(true)),
            ]}),
            Self::Locks => equals("locked", json!(true)),
            Self::Unlocks => equals("locked", json!(false)),
            Self::TurnsOn => equals("on", json!(true)),
            Self::TurnsOff => equals("on", json!(false)),
            Self::Leak | Self::Smoke => equals("detected", json!(true)),
            Self::TempAbove(c) => {
                json!({ "op": "greater_than", "pointer": "celsius", "threshold": f64::from(c) })
            }
            Self::TempBelow(c) => {
                json!({ "op": "less_than", "pointer": "celsius", "threshold": f64::from(c) })
            }
            Self::Arrives => equals("state", json!("home")),
            Self::Leaves => json!({ "op": "not", "predicate": equals("state", json!("home")) }),
            Self::SomeoneHome => equals("occupied", json!(true)),
            Self::EveryoneAway => equals("occupied", json!(false)),
            Self::ValueAbove { threshold, .. } => {
                json!({ "op": "greater_than", "pointer": "value", "threshold": f64::from(threshold) })
            }
            Self::ValueBelow { threshold, .. } => {
                json!({ "op": "less_than", "pointer": "value", "threshold": f64::from(threshold) })
            }
            // A count goes up a whole step at a time, which may jump over the count itself.
            Self::CountReaches(count) => {
                json!({ "op": "greater_than", "pointer": "value", "threshold": f64::from(count) - 0.5 })
            }
        }
    }

    /// Reads a change back from its schema and predicate; `None` for anything else.
    pub fn from_wire(schema: &str, predicate: &Value) -> Option<Self> {
        let candidates: &[Self] = match schema {
            "motion@1" => &[Self::Motion],
            "contact@1" => &[Self::Opens, Self::Closes],
            "lock@1" => &[Self::Locks, Self::Unlocks],
            "switch@1" => &[Self::TurnsOn, Self::TurnsOff],
            "leak@1" => &[Self::Leak],
            "smoke@1" => &[Self::Smoke],
            "presence@1" => &[Self::Arrives, Self::Leaves],
            "presence.house@1" => &[Self::SomeoneHome, Self::EveryoneAway],
            "helper.counter@1" | "helper.number@1" => {
                let counter = schema == "helper.counter@1";
                let threshold = predicate.get("threshold").and_then(Value::as_f64)?;
                if predicate.get("pointer") != Some(&json!("value")) {
                    return None;
                }
                let whole = |value: f64| (value.fract() == 0.0 && value.abs() < 1e9).then_some(value as i32);
                let change = match predicate.get("op").and_then(Value::as_str) {
                    Some("greater_than") if counter && threshold.fract().abs() == 0.5 => {
                        Self::CountReaches(whole(threshold + 0.5)?)
                    }
                    Some("greater_than") => Self::ValueAbove { counter, threshold: whole(threshold)? },
                    Some("less_than") => Self::ValueBelow { counter, threshold: whole(threshold)? },
                    _ => return None,
                };
                return (&change.predicate() == predicate).then_some(change);
            }
            "temperature@1" => {
                let threshold = predicate.get("threshold").and_then(Value::as_f64)?;
                if threshold.fract() != 0.0 || predicate.get("pointer") != Some(&json!("celsius")) {
                    return None;
                }
                let whole = threshold as i16;
                return match predicate.get("op").and_then(Value::as_str) {
                    Some("greater_than") => Some(Self::TempAbove(whole)),
                    Some("less_than") => Some(Self::TempBelow(whole)),
                    _ => None,
                };
            }
            _ => return None,
        };
        candidates
            .iter()
            .copied()
            .find(|change| &change.predicate() == predicate)
    }

    /// `true` for the same kind of change, whatever its threshold.
    pub fn same_kind(self, other: Self) -> bool {
        std::mem::discriminant(&self) == std::mem::discriminant(&other)
    }

    /// Short chip label: `Opens`, `Above` (a temperature's threshold has its own stepper).
    pub fn chip_label(self) -> &'static str {
        match self {
            Self::Motion => "Motion",
            Self::Opens => "Opens",
            Self::Closes => "Closes",
            Self::Locks => "Locks",
            Self::Unlocks => "Unlocks",
            Self::TurnsOn => "Turns on",
            Self::TurnsOff => "Turns off",
            Self::Leak => "Leak",
            Self::Smoke => "Smoke",
            Self::TempAbove(_) => "Above",
            Self::TempBelow(_) => "Below",
            Self::Arrives => "Arrives",
            Self::Leaves => "Leaves",
            Self::SomeoneHome => "Someone arrives",
            Self::EveryoneAway => "Everyone leaves",
            Self::ValueAbove { .. } => "Above",
            Self::ValueBelow { .. } => "Below",
            Self::CountReaches(_) => "Reaches",
        }
    }

    /// The trigger clause for this change on `device`.
    pub fn sentence(self, device: &str, unit: TempUnit) -> String {
        match self {
            Self::Motion => format!("Motion at {device}"),
            Self::Opens => format!("{device} opens"),
            Self::Closes => format!("{device} closes"),
            Self::Locks => format!("{device} locks"),
            Self::Unlocks => format!("{device} unlocks"),
            Self::TurnsOn => format!("{device} turns on"),
            Self::TurnsOff => format!("{device} turns off"),
            Self::Leak => format!("{device} detects a leak"),
            Self::Smoke => format!("{device} detects smoke"),
            Self::TempAbove(c) => format!("{device} goes above {}", temp(f64::from(c), unit)),
            Self::TempBelow(c) => format!("{device} goes below {}", temp(f64::from(c), unit)),
            Self::Arrives => format!("{device} arrives home"),
            Self::Leaves => format!("{device} leaves home"),
            Self::SomeoneHome => "Someone arrives home".to_owned(),
            Self::EveryoneAway => "Everyone has left".to_owned(),
            Self::ValueAbove { threshold, .. } => format!("{device} goes above {threshold}"),
            Self::ValueBelow { threshold, .. } => format!("{device} goes below {threshold}"),
            Self::CountReaches(count) => format!("{device} reaches {count}"),
        }
    }

    /// The continuous state used by a timed device trigger.
    pub(crate) fn held_sentence(self, device: &str, unit: TempUnit, minutes: u16) -> String {
        let state = match self {
            Self::Opens => "stays open".to_owned(),
            Self::Closes => "stays closed".to_owned(),
            Self::Locks => "stays locked".to_owned(),
            Self::Unlocks => "stays unlocked".to_owned(),
            Self::TurnsOn => "stays on".to_owned(),
            Self::TurnsOff => "stays off".to_owned(),
            Self::Motion => "detects motion".to_owned(),
            Self::TempAbove(c) => format!("stays above {}", temp(f64::from(c), unit)),
            Self::TempBelow(c) => format!("stays below {}", temp(f64::from(c), unit)),
            Self::ValueAbove { threshold, .. } => format!("stays above {threshold}"),
            Self::ValueBelow { threshold, .. } => format!("stays below {threshold}"),
            Self::CountReaches(count) => format!("stays at or above {count}"),
            _ => return format!("{} for {minutes} min", self.sentence(device, unit)),
        };
        format!("{device} {state} for {minutes} min")
    }

    /// The threshold in whole degrees Celsius, for the temperature changes.
    pub fn threshold(self) -> Option<i16> {
        match self {
            Self::TempAbove(c) | Self::TempBelow(c) => Some(c),
            _ => None,
        }
    }

    /// The same change with its threshold moved by `delta` whole degrees, kept in `-30..=60`.
    pub fn with_threshold_step(self, delta: i16) -> Self {
        match self {
            Self::TempAbove(c) => Self::TempAbove((c + delta).clamp(-30, 60)),
            Self::TempBelow(c) => Self::TempBelow((c + delta).clamp(-30, 60)),
            other => other,
        }
    }

    /// `true` for the changes that follow people rather than devices.
    pub fn is_presence(self) -> bool {
        matches!(
            self,
            Self::Arrives | Self::Leaves | Self::SomeoneHome | Self::EveryoneAway
        )
    }
}

/// Every change a Thing reporting `emitted` schemas can start a routine with, in chip order.
pub fn changes_for(emitted: &[String]) -> Vec<DeviceChange> {
    let has = |schema: &str| emitted.iter().any(|s| s == schema);
    let mut out = Vec::new();
    if has("motion@1") {
        out.push(DeviceChange::Motion);
    }
    if has("contact@1") {
        out.extend([DeviceChange::Opens, DeviceChange::Closes]);
    }
    if has("lock@1") {
        out.extend([DeviceChange::Locks, DeviceChange::Unlocks]);
    }
    if has("leak@1") {
        out.push(DeviceChange::Leak);
    }
    if has("smoke@1") {
        out.push(DeviceChange::Smoke);
    }
    if has("temperature@1") {
        out.extend([DeviceChange::TempAbove(26), DeviceChange::TempBelow(18)]);
    }
    if has("switch@1") {
        out.extend([DeviceChange::TurnsOn, DeviceChange::TurnsOff]);
    }
    if has("presence@1") {
        out.extend([DeviceChange::Arrives, DeviceChange::Leaves]);
    }
    if has("presence.house@1") {
        out.extend([DeviceChange::SomeoneHome, DeviceChange::EveryoneAway]);
    }
    out
}

/// The device (or person) a change trigger listens to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TriggerSubject {
    /// Authoritative Thing path.
    pub path: String,
    /// What people call it: `Front Door`, `Alex`, `Everyone`.
    pub label: String,
    pub change: DeviceChange,
}

/// An exact request a routine sends to a device: the schema and payload Home would send.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ActionRequest {
    pub schema: String,
    pub payload: Value,
}

/// The action clause for an exact request on `target`: `Start Robot Vacuum`, `Set Hallway
/// Thermostat to Heat`.
pub fn request_summary(target: &str, request: &ActionRequest, unit: TempUnit) -> String {
    let payload = &request.payload;
    let word = |key: &str| payload.get(key).and_then(Value::as_str);
    if let Some(action) = word("action") {
        return match action {
            "play" => format!("Play {target}"),
            "pause" if request.schema.starts_with("printer") => format!("Pause the print on {target}"),
            "pause" => format!("Pause {target}"),
            "next" => format!("Skip forward on {target}"),
            "previous" => format!("Go back on {target}"),
            "start" => format!("Start {target}"),
            "set" if request.schema.starts_with("helper.") => match payload.get("value").and_then(Value::as_f64) {
                Some(value) => format!("Set {target} to {}", number_words(value)),
                None => format!("Change {target}"),
            },
            "select" => match word("option") {
                Some(option) => format!("Set {target} to {option}"),
                None => format!("Change {target}"),
            },
            "increment" => format!("Count {target} up"),
            "decrement" => format!("Count {target} down"),
            "reset" => format!("Reset {target}"),
            "cancel" => format!("Cancel {target}"),
            "finish" => format!("Finish {target}"),
            "resume" if request.schema.starts_with("helper.") => format!("Resume {target}"),
            "dock" => format!("Send {target} to its dock"),
            "resume" => format!("Resume the print on {target}"),
            "stop_all" => format!("Stop every zone on {target}"),
            "arm" => format!(
                "Arm {target}, {}",
                arm_word(word("mode").unwrap_or_default())
            ),
            "disarm" => format!("Disarm {target}"),
            "set_volume" => volume_summary(target, payload),
            _ => format!("Send {target} a {} command", action.replace('_', " ")),
        };
    }
    if let Some(state) = word("target_state") {
        return if state == "disarmed" {
            format!("Disarm {target}")
        } else {
            format!("Arm {target}, {}", arm_word(state))
        };
    }
    match request.schema.as_str() {
        "fan@1" | "fan.request@1" => {
            let on = payload.get("on").and_then(Value::as_bool).unwrap_or(true);
            match payload.get("speed").and_then(Value::as_f64) {
                Some(speed) if on => format!("Set {target} to speed {speed:.0}%"),
                _ if on => format!("Turn on {target}"),
                _ => format!("Turn off {target}"),
            }
        }
        "thermostat@1" | "thermostat.request@1" => {
            if let Some(mode) = word("mode") {
                return if mode == "off" {
                    format!("Turn off {target}")
                } else {
                    format!("Set {target} to {}", title_word(mode))
                };
            }
            if let Some(c) = payload.get("target_celsius").and_then(Value::as_f64) {
                return format!("Set {target} to {}", temp(c, unit));
            }
            format!("Change {target}")
        }
        "media_player@1" | "media_player.request@1" | "tv@1" | "tv.request@1" => {
            volume_summary(target, payload)
        }
        "valve@1" | "valve.request@1" => match payload.get("active").and_then(Value::as_bool) {
            Some(true) => match payload.get("set_duration_secs").and_then(Value::as_u64) {
                Some(secs) => format!("Water {target} for {} min", (secs / 60).max(1)),
                None => format!("Open {target}"),
            },
            _ => format!("Stop {target}"),
        },
        "switch@1" | "outlet@1" | "switch.request@1" | "outlet.request@1" => {
            match payload.get("on").and_then(Value::as_bool) {
                Some(false) => format!("Turn off {target}"),
                _ => format!("Turn on {target}"),
            }
        }
        "color@1" | "color.request@1" => {
            let hue = payload
                .get("hue")
                .or_else(|| payload.get("h"))
                .and_then(Value::as_f64);
            match hue {
                Some(hue) => format!("Set {target} to {}", colour_name(hue)),
                None => format!("Change the colour of {target}"),
            }
        }
        "color_temp@1" | "color_temp.request@1" => match payload.get("kelvin").and_then(Value::as_u64) {
            Some(k) if k <= 3_000 => format!("Set {target} to warm white"),
            Some(k) if k >= 5_000 => format!("Set {target} to cool white"),
            _ => format!("Set {target} to neutral white"),
        },
        schema => {
            let state = crate::payload::summarize_payload(schema, payload, unit);
            if state.trim().is_empty() {
                format!("Change {target}")
            } else {
                format!("Set {target} to {state}")
            }
        }
    }
}

/// A number as people write it: `21`, `21.5`.
fn number_words(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{value:.0}")
    } else {
        format!("{value}")
    }
}

fn volume_summary(target: &str, payload: &Value) -> String {
    match payload
        .get("volume")
        .or_else(|| payload.get("level"))
        .and_then(Value::as_f64)
    {
        Some(v) => {
            let pct = if v > 1.0 { v } else { v * 100.0 };
            format!("Set {target} volume to {pct:.0}%")
        }
        None => format!("Change {target}"),
    }
}

fn arm_word(mode: &str) -> &'static str {
    match mode {
        "armed_home" | "stay_armed" | "home" => "home mode",
        "armed_night" | "night_armed" | "night" => "night mode",
        _ => "away mode",
    }
}

fn title_word(raw: &str) -> String {
    let lower = raw.replace(['_', '-'], " ").to_ascii_lowercase();
    let mut chars = lower.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// A wait, as people say it: `30 s`, `5 min`, `1 h`.
pub fn wait_label(seconds: u32) -> String {
    if seconds >= 3_600 && seconds.is_multiple_of(3_600) {
        format!("{} h", seconds / 3_600)
    } else if seconds >= 60 && seconds.is_multiple_of(60) {
        format!("{} min", seconds / 60)
    } else if seconds >= 60 {
        format!("{} min {} s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds} s")
    }
}

/// The wait ladder a stepper walks: short steps for short waits, longer ones after.
const WAIT_STEPS: [u32; 12] = [10, 30, 60, 120, 300, 600, 900, 1_200, 1_800, 2_700, 3_000, 3_600];

/// The next wait up or down the ladder from `seconds`.
pub fn step_wait(seconds: u32, up: bool) -> u32 {
    if up {
        WAIT_STEPS
            .iter()
            .copied()
            .find(|step| *step > seconds)
            .unwrap_or(MAX_WAIT_SECONDS)
    } else {
        WAIT_STEPS
            .iter()
            .rev()
            .copied()
            .find(|step| *step < seconds)
            .unwrap_or(WAIT_STEPS[0])
    }
}

/// Combines a trigger's own predicate with the routine's conditions into one predicate.
pub fn all_of(mut predicates: Vec<Value>) -> Value {
    if predicates.len() == 1 {
        predicates.remove(0)
    } else {
        json!({ "op": "all", "predicates": predicates })
    }
}

/// Splits a combined predicate back into its parts (the inverse of [`all_of`]).
pub fn split_all(predicate: &Value) -> Vec<Value> {
    if predicate.get("op").and_then(Value::as_str) == Some("all")
        && let Some(parts) = predicate.get("predicates").and_then(Value::as_array)
    {
        return parts.clone();
    }
    vec![predicate.clone()]
}

/// A hold that fires once each time `predicate` becomes true.
pub fn change_hold(predicate: Value, duration_ms: u64) -> Value {
    json!({
        "kind": "hold",
        "predicate": predicate,
        "duration_ms": duration_ms,
        "retrigger": false
    })
}

/// One script step that sends a request.
pub fn script_request(target_path: &str, schema: &str, deadline_ms: u64, payload: &Value) -> Value {
    json!({
        "kind": "emit_request",
        "target_path": target_path,
        "schema": schema,
        "deadline_ms": deadline_ms,
        "payload_override": payload
    })
}

/// One script step that waits.
pub fn script_delay(ms: u64) -> Value {
    json!({ "kind": "delay", "ms": ms })
}

/// The transform for a trigger hold (or before-the-sun guard) and/or a script, in the order the
/// engine requires (a script always last).
pub fn compose_transform(hold: Option<Value>, script_steps: Vec<Value>) -> Value {
    let script = (!script_steps.is_empty()).then(|| json!({ "kind": "script", "steps": script_steps }));
    match (hold, script) {
        (None, None) => json!({ "kind": "identity" }),
        (Some(hold), None) => hold,
        (None, Some(script)) => script,
        (Some(hold), Some(script)) => json!({ "kind": "pipeline", "steps": [hold, script] }),
    }
}

/// Splits a transform back into its hold and its script steps; `None` for anything else.
#[allow(clippy::type_complexity)]
pub fn decompose_transform(transform: Option<&Value>) -> Option<(Option<Value>, Vec<Value>)> {
    let Some(transform) = transform else {
        return Some((None, Vec::new()));
    };
    let kind = transform.get("kind").and_then(Value::as_str)?;
    let steps_of = |script: &Value| -> Option<Vec<Value>> {
        script.get("steps").and_then(Value::as_array).cloned()
    };
    match kind {
        "identity" => Some((None, Vec::new())),
        "hold" | "debounce" => Some((Some(transform.clone()), Vec::new())),
        "script" => Some((None, steps_of(transform)?)),
        "pipeline" => {
            let steps = transform.get("steps").and_then(Value::as_array)?;
            match steps.as_slice() {
                [only] => decompose_transform(Some(only)),
                [hold, script]
                    if matches!(hold.get("kind").and_then(Value::as_str), Some("hold" | "debounce"))
                        && script.get("kind").and_then(Value::as_str) == Some("script") =>
                {
                    Some((Some(hold.clone()), steps_of(script)?))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// A check from a routine test, in plain words; `None` for bookkeeping people need not read.
///
/// The hub describes each check in its own shorthand (`field_equals detected == true`,
/// `time_of_day 22:00 until Some(6):Some(0)`); this reads the shapes a routine made here uses.
pub fn plain_check(unit: TempUnit, stage: &str, detail: &str) -> Option<String> {
    match stage {
        "filter" | "script:condition" => plain_predicate(detail.trim(), unit),
        "condition" => plain_condition(detail.trim(), unit),
        "script:activate_scene" => Some(if detail.starts_with("unknown scene") {
            "The scene wasn't found".to_owned()
        } else {
            "Set the scene".to_owned()
        }),
        "script:delay" => {
            let ms: u64 = detail
                .strip_prefix("advanced virtual clock by ")?
                .strip_suffix("ms")?
                .parse()
                .ok()?;
            Some(format!("Waited {}", wait_label(u32::try_from(ms / 1_000).ok()?)))
        }
        _ => None,
    }
}

/// A condition the hub checked, from its dry-run description.
fn plain_condition(detail: &str, unit: TempUnit) -> Option<String> {
    match detail {
        "sun is up" => return Some("It was daytime".to_owned()),
        "sun is down" => return Some("It was dark".to_owned()),
        _ => {}
    }
    if let Some(time) = detail.strip_prefix("time ") {
        return plain_predicate(time, unit);
    }
    detail
        .starts_with("state of ")
        .then(|| "Another device was in the chosen state".to_owned())
}

fn split_top_level(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_i32;
    let mut start = 0;
    for (index, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(inner[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(inner[start..].trim());
    parts
}

fn plain_predicate(detail: &str, unit: TempUnit) -> Option<String> {
    for (prefix, joiner) in [("all(", " and "), ("any(", " or ")] {
        if let Some(inner) = detail.strip_prefix(prefix).and_then(|d| d.strip_suffix(')')) {
            let parts: Option<Vec<String>> =
                split_top_level(inner).into_iter().map(|part| plain_predicate(part, unit)).collect();
            let mut parts: Vec<String> = parts?
                .into_iter()
                .map(|part| crate::names::lowercase_first(&part))
                .collect();
            // Two spellings of one state (a contact sensor's `open` and `contact`) read once.
            parts.dedup();
            let mut out = parts.join(joiner);
            if let Some(first) = out.get(..1) {
                out = format!("{}{}", first.to_uppercase(), &out[1..]);
            }
            return Some(out);
        }
    }
    if let Some(inner) = detail.strip_prefix("not(").and_then(|d| d.strip_suffix(')')) {
        return (inner == "field_equals state == \"home\"").then(|| "They had left home".to_owned());
    }
    if detail.starts_with("day_of_week ") {
        return Some("It was one of the chosen days".to_owned());
    }
    if detail.starts_with("timestamp_ahead next_setting") {
        return Some("Sunset was coming up".to_owned());
    }
    if detail.starts_with("timestamp_ahead next_rising") {
        return Some("Sunrise was coming up".to_owned());
    }
    if let Some(rest) = detail.strip_prefix("time_of_day ") {
        let (start, end) = rest.split_once(" until ")?;
        let clock = |hm: &str| -> Option<String> {
            let (h, m) = hm.split_once(':')?;
            Some(crate::names::format_time_12h(h.parse().ok()?, m.parse().ok()?))
        };
        let from = clock(start)?;
        if end == "None:None" {
            return Some(format!("It was {from}"));
        }
        let (h, m) = end.split_once(':')?;
        let unwrap = |raw: &str| raw.strip_prefix("Some(")?.strip_suffix(')').map(str::to_owned);
        let until = clock(&format!("{}:{}", unwrap(h)?, unwrap(m)?))?;
        return Some(format!("The time was between {from} and {until}"));
    }
    for (op, word) in [(" > ", "warmer"), (" < ", "cooler")] {
        if let Some((left, threshold)) = detail.split_once(op)
            && (left.ends_with(" celsius") || left.ends_with(" temperature_c"))
        {
            let t: f64 = threshold.trim().parse().ok()?;
            return Some(format!("It was {word} than {}", crate::format::temp(t, unit)));
        }
    }
    let rest = detail.strip_prefix("field_equals ")?;
    let (pointer, value) = rest.split_once(" == ")?;
    let words = match (pointer, value) {
        ("transition", "\"sunset\"") => "The sun set",
        ("transition", "\"sunrise\"") => "The sun rose",
        ("above_horizon", "false") => "The sun was down",
        ("above_horizon", "true") => "The sun was up",
        ("detected", "true") => "It detected something",
        ("detected", "false") => "It detected nothing",
        ("open", "true") | ("contact", "false") => "It was open",
        ("open", "false") | ("contact", "true") => "It was closed",
        ("locked", "true") => "It was locked",
        ("locked", "false") => "It was unlocked",
        ("on", "true") => "It was on",
        ("on", "false") => "It was off",
        ("occupied", "true") => "Someone was there",
        ("occupied", "false") => "Nobody was there",
        ("state", "\"home\"") => "They were home",
        _ => return None,
    };
    Some(words.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_change_reads_back_from_its_own_wire() {
        let all = [
            DeviceChange::Motion,
            DeviceChange::Opens,
            DeviceChange::Closes,
            DeviceChange::Locks,
            DeviceChange::Unlocks,
            DeviceChange::TurnsOn,
            DeviceChange::TurnsOff,
            DeviceChange::Leak,
            DeviceChange::Smoke,
            DeviceChange::TempAbove(27),
            DeviceChange::TempBelow(-3),
            DeviceChange::Arrives,
            DeviceChange::Leaves,
            DeviceChange::SomeoneHome,
            DeviceChange::EveryoneAway,
            DeviceChange::ValueAbove { counter: false, threshold: 50 },
            DeviceChange::ValueBelow { counter: true, threshold: -2 },
            DeviceChange::CountReaches(5),
        ];
        for change in all {
            assert_eq!(
                DeviceChange::from_wire(change.schema(), &change.predicate()),
                Some(change),
                "{change:?}"
            );
        }
    }

    #[test]
    fn a_door_opening_accepts_both_contact_dialects() {
        let predicate = DeviceChange::Opens.predicate();
        assert_eq!(predicate["op"], "any");
        let parts = predicate["predicates"].as_array().expect("two spellings");
        assert!(parts.contains(&json!({ "op": "field_equals", "pointer": "open", "value": true })));
        assert!(parts.contains(&json!({ "op": "field_equals", "pointer": "contact", "value": false })));
    }

    #[test]
    fn changes_follow_what_the_device_reports() {
        let door = changes_for(&["contact@1".to_owned(), "battery@1".to_owned()]);
        assert_eq!(door, vec![DeviceChange::Opens, DeviceChange::Closes]);
        let probe = changes_for(&["temperature@1".to_owned()]);
        assert!(matches!(probe[0], DeviceChange::TempAbove(_)));
        assert!(changes_for(&["humidity@1".to_owned()]).is_empty());
    }

    #[test]
    fn trigger_sentences_use_the_display_unit() {
        let warm = DeviceChange::TempAbove(26);
        assert_eq!(warm.sentence("Nursery", TempUnit::Celsius), "Nursery goes above 26.0°C");
        assert_eq!(warm.sentence("Nursery", TempUnit::Fahrenheit), "Nursery goes above 79°F");
        assert_eq!(DeviceChange::Opens.sentence("Front Door", TempUnit::Celsius), "Front Door opens");
    }

    #[test]
    fn request_summaries_say_what_happens_in_plain_words() {
        let unit = TempUnit::Celsius;
        let vacuum = ActionRequest { schema: "vacuum@1".into(), payload: json!({ "action": "dock" }) };
        assert_eq!(request_summary("Robot", &vacuum, unit), "Send Robot to its dock");
        let heat = ActionRequest { schema: "thermostat@1".into(), payload: json!({ "mode": "heat" }) };
        assert_eq!(request_summary("Hall", &heat, unit), "Set Hall to Heat");
        let setpoint =
            ActionRequest { schema: "thermostat@1".into(), payload: json!({ "target_celsius": 21.0 }) };
        assert_eq!(request_summary("Hall", &setpoint, unit), "Set Hall to 21.0°C");
        let arm = ActionRequest {
            schema: "alarm.control@1".into(),
            payload: json!({ "action": "arm", "mode": "armed_night" }),
        };
        assert_eq!(request_summary("Alarm", &arm, unit), "Arm Alarm, night mode");
        let valve = ActionRequest {
            schema: "valve@1".into(),
            payload: json!({ "active": true, "set_duration_secs": 600 }),
        };
        assert_eq!(request_summary("Beds", &valve, unit), "Water Beds for 10 min");
    }

    #[test]
    fn waits_step_along_a_ladder_and_stay_inside_an_hour() {
        assert_eq!(step_wait(300, true), 600);
        assert_eq!(step_wait(300, false), 120);
        assert_eq!(step_wait(3_600, true), MAX_WAIT_SECONDS);
        assert_eq!(step_wait(10, false), 10);
        assert_eq!(wait_label(30), "30 s");
        assert_eq!(wait_label(300), "5 min");
        assert_eq!(wait_label(3_600), "1 h");
    }

    #[test]
    fn transforms_round_trip_through_compose_and_decompose() {
        let hold = change_hold(DeviceChange::Opens.predicate(), CHANGE_HOLD_MS);
        let steps = vec![script_delay(60_000)];
        for (h, s) in [
            (None, Vec::new()),
            (Some(hold.clone()), Vec::new()),
            (None, steps.clone()),
            (Some(hold.clone()), steps.clone()),
        ] {
            let composed = compose_transform(h.clone(), s.clone());
            assert_eq!(decompose_transform(Some(&composed)), Some((h, s)));
        }
        assert_eq!(decompose_transform(Some(&json!({ "kind": "coalesce" }))), None);
    }

    #[test]
    fn test_checks_read_in_plain_words() {
        assert_eq!(
            plain_check(Default::default(), "filter", "field_equals transition == \"sunset\"").as_deref(),
            Some("The sun set")
        );
        assert_eq!(
            plain_check(Default::default(), "filter", "time_of_day 22:00 until Some(6):Some(0)").as_deref(),
            Some("The time was between 10:00 PM and 6:00 AM")
        );
        assert_eq!(
            plain_check(
                Default::default(), "filter",
                "all(any(field_equals open == true, field_equals contact == false), time_of_day 19:00 until Some(6):Some(0))"
            )
            .as_deref(),
            Some("It was open and the time was between 7:00 PM and 6:00 AM")
        );
        assert_eq!(
            plain_check(Default::default(), "script:delay", "advanced virtual clock by 300000ms").as_deref(),
            Some("Waited 5 min")
        );
        assert_eq!(plain_check(Default::default(), "filter", "origin_is Human"), None);
        assert_eq!(plain_check(Default::default(), "mode", "restart cancelled in-flight run"), None);
    }

    #[test]
    fn conditions_combine_and_split_back() {
        let a = json!({ "op": "field_equals", "pointer": "detected", "value": true });
        let b = json!({ "op": "time_of_day", "hour": 22, "minute": 0 });
        assert_eq!(all_of(vec![a.clone()]), a);
        assert_eq!(split_all(&all_of(vec![a.clone(), b.clone()])), vec![a, b]);
    }

    #[test]
    fn days_read_as_words_and_round_trip_through_the_hubs_check() {
        assert_eq!(days_phrase(EVERY_DAY), "every day");
        assert_eq!(days_phrase(WEEKDAYS), "on weekdays");
        assert_eq!(days_phrase(WEEKENDS), "on weekends");
        assert_eq!(days_phrase(0b0010101), "on Mon, Wed and Fri");
        assert_eq!(days_phrase(0b1000000), "on Sun");
        assert_eq!(days_predicate(EVERY_DAY), None);
        let weekdays = days_predicate(WEEKDAYS).expect("a check");
        assert_eq!(weekdays["days"], json!(["mon", "tue", "wed", "thu", "fri"]));
        assert_eq!(days_from_predicate(&weekdays), Some(WEEKDAYS));
        assert_eq!(days_from_predicate(&json!({ "op": "time_of_day" })), None);
    }

    #[test]
    fn starting_before_the_sun_reads_its_forecast_and_round_trips() {
        let check = sun_before_predicate(false, 30);
        assert_eq!(check["pointer"], "next_setting");
        assert_eq!(check["to_ms"], json!(1_800_001));
        assert_eq!(check["from_ms"], json!(1_680_001));
        assert_eq!(sun_before_from_predicate(&check), Some((false, 30)));
        assert_eq!(sun_before_from_predicate(&sun_before_predicate(true, 45)), Some((true, 45)));
        let guarded = compose_transform(Some(sun_before_guard()), vec![script_delay(1_000)]);
        assert_eq!(
            decompose_transform(Some(&guarded)),
            Some((Some(sun_before_guard()), vec![script_delay(1_000)]))
        );
    }

    #[test]
    fn colours_read_by_name() {
        assert_eq!(colour_name(228.0), "blue");
        assert_eq!(colour_name(355.0), "red");
        let unit = TempUnit::Celsius;
        let blue = ActionRequest { schema: "color@1".into(), payload: json!({ "hue": 230.0, "saturation": 1.0 }) };
        assert_eq!(request_summary("Lamp", &blue, unit), "Set Lamp to blue");
        let warm = ActionRequest { schema: "color_temp@1".into(), payload: json!({ "kelvin": 2700 }) };
        assert_eq!(request_summary("Lamp", &warm, unit), "Set Lamp to warm white");
    }

    #[test]
    fn condition_checks_read_in_plain_words() {
        assert_eq!(plain_check(Default::default(), "condition", "sun is down").as_deref(), Some("It was dark"));
        assert_eq!(plain_check(Default::default(), "condition", "sun is up").as_deref(), Some("It was daytime"));
        assert_eq!(
            plain_check(Default::default(), "filter", "day_of_week mon,tue").as_deref(),
            Some("It was one of the chosen days")
        );
        assert_eq!(
            plain_check(Default::default(), "filter", "timestamp_ahead next_setting in 1680001..1800001ms").as_deref(),
            Some("Sunset was coming up")
        );
    }
}
