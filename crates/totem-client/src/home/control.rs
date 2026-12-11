//! What to send a device for each everyday command.
//!
//! The request shape is picked from the schemas the device actually accepts (`<family>@1`
//! first, else `<family>.request@1`), using the same payload words the app sends, so a
//! command from the terminal lands exactly like a tap in the app. Pure: no I/O.
//!
//! A toggle is never decided here. Reading the state and sending "on" or "off" loses flips
//! when toggles arrive together, so a toggle is sent to the hub ([`TOGGLE_PATH`]), which
//! decides one toggle at a time per device and answers with the state it left.

use serde_json::{json, Value};
use totem_protocol::{Device, DeviceKind};

/// The three ways an alarm can be armed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmMode {
    Home,
    Away,
    Night,
}

impl ArmMode {
    fn wire(self) -> &'static str {
        match self {
            Self::Home => "armed_home",
            Self::Away => "armed_away",
            Self::Night => "armed_night",
        }
    }

    /// The word an accessory-style alarm (`security_system@1`) uses.
    fn accessory(self) -> &'static str {
        match self {
            Self::Home => "stay_armed",
            Self::Away => "away_armed",
            Self::Night => "night_armed",
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::Away => "away",
            Self::Night => "night",
        }
    }
}

/// A setting `totem set` can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// Percent, 0 to 100.
    Brightness,
    /// Degrees Celsius.
    Temperature,
    /// Percent open, 0 to 100.
    Position,
    /// Percent, 0 to 100.
    Volume,
    /// Percent, 0 to 100; 0 turns the fan off.
    Speed,
    /// Kelvin.
    ColorTemperature,
}

impl Setting {
    /// Parses the setting word a person typed.
    pub fn parse(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "brightness" | "level" | "dim" => Some(Self::Brightness),
            "temperature" | "temp" | "target" | "heat" => Some(Self::Temperature),
            "position" | "open" => Some(Self::Position),
            "volume" | "vol" => Some(Self::Volume),
            "speed" | "fan" => Some(Self::Speed),
            "colortemperature" | "colortemp" | "kelvin" | "white" => Some(Self::ColorTemperature),
            _ => None,
        }
    }

    pub const NAMES: &'static str = "brightness, temperature, position, volume, speed or color-temp";

    pub fn word(self) -> &'static str {
        match self {
            Self::Brightness => "brightness",
            Self::Temperature => "temperature",
            Self::Position => "position",
            Self::Volume => "volume",
            Self::Speed => "speed",
            Self::ColorTemperature => "color temperature",
        }
    }

    /// The allowed range and how a value is written back to the person.
    fn range(self) -> (f64, f64) {
        match self {
            Self::Temperature => (5.0, 35.0),
            Self::ColorTemperature => (1000.0, 10_000.0),
            _ => (0.0, 100.0),
        }
    }

    pub fn show(self, value: f64) -> String {
        match self {
            Self::Temperature => format!("{} °C", trim_number(value)),
            Self::ColorTemperature => format!("{} K", trim_number(value)),
            _ => format!("{}%", trim_number(value)),
        }
    }
}

/// Parses a setting value: `40`, `40%`, `21.5`, `21.5C`, `2700K`.
pub fn parse_value(raw: &str) -> Option<f64> {
    let cleaned = raw
        .trim()
        .trim_end_matches(['%', 'c', 'C', 'k', 'K', '°'])
        .trim();
    cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn trim_number(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded.fract() == 0.0 {
        format!("{}", rounded as i64)
    } else {
        format!("{rounded:.1}")
    }
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Where a toggle is sent: the hub's routines engine, which toggles one at a time per device.
pub const TOGGLE_PATH: &str = "/adapters/flow";
/// The request that asks the hub to toggle a device.
pub const TOGGLE_SCHEMA: &str = "device.toggle.request@1";

/// One step of a counter that lives in the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    Up,
    Down,
    Reset,
}

impl Count {
    /// Parses `up`, `down` or `reset` (and a few other ways to say them).
    pub fn parse(word: &str) -> Option<Self> {
        match word.trim().to_ascii_lowercase().as_str() {
            "up" | "+" | "+1" | "increment" | "add" | "more" => Some(Self::Up),
            "down" | "-" | "-1" | "decrement" | "less" => Some(Self::Down),
            "reset" | "zero" | "clear" => Some(Self::Reset),
            _ => None,
        }
    }
}

/// What to do with a timer that lives in the hub.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TimerCommand {
    /// Start it, for its own time or for this many seconds.
    Start(Option<f64>),
    Pause,
    Resume,
    Cancel,
    Finish,
}

impl TimerCommand {
    /// Parses `start`, `pause`, `resume`, `cancel`, `finish`, or a time such as `5m` to start
    /// it for.
    pub fn parse(word: &str) -> Option<Self> {
        match word.trim().to_ascii_lowercase().as_str() {
            "start" | "go" | "run" => Some(Self::Start(None)),
            "pause" | "hold" => Some(Self::Pause),
            "resume" | "continue" | "unpause" => Some(Self::Resume),
            "cancel" | "stop" => Some(Self::Cancel),
            "finish" | "end" | "done" => Some(Self::Finish),
            other => parse_duration(other).map(|secs| Self::Start(Some(secs))),
        }
    }
}

/// Parses a time to run a timer for: `90s`, `90`, `5m`, `5 min`, `1h`. Seconds when no unit.
pub fn parse_duration(raw: &str) -> Option<f64> {
    let text = raw.trim().to_ascii_lowercase();
    let split = text.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: f64 = number.parse().ok().filter(|v: &f64| v.is_finite() && *v > 0.0)?;
    let scale = match unit.trim() {
        "" | "s" | "sec" | "secs" | "second" | "seconds" => 1.0,
        "m" | "min" | "mins" | "minute" | "minutes" => 60.0,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600.0,
        _ => return None,
    };
    Some(number * scale)
}

/// One thing a person asked a device to do.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    On,
    Off,
    Toggle,
    Set(Setting, f64),
    Lock,
    Unlock,
    Open,
    Close,
    Arm(ArmMode),
    Disarm,
    /// Set a number that lives in the hub.
    SetValue(f64),
    /// Choose an option (or `next` / `previous`) of a choice that lives in the hub.
    Choose(String),
    /// Step a counter that lives in the hub.
    Count(Count),
    /// Start, pause, resume, cancel or finish a timer that lives in the hub.
    Timer(TimerCommand),
    /// Switch a thermostat to a mode.
    Mode(ThermostatMode),
    /// Set a color light's hue (0.0..=360.0) and saturation (0.0..=1.0).
    SetColor { hue: f64, saturation: f64 },
    /// Ask a physical device to blink, flash or beep so a person can locate it.
    Identify { seconds: Option<u16> },
}

/// A parsed color carrying canonical HSV hue/saturation and 8-bit sRGB channels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParsedColor {
    pub hue: f64,
    pub saturation: f64,
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl ParsedColor {
    #[must_use]
    pub fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        let rf = f64::from(r) / 255.0;
        let gf = f64::from(g) / 255.0;
        let bf = f64::from(b) / 255.0;
        let max = rf.max(gf).max(bf);
        let min = rf.min(gf).min(bf);
        let delta = max - min;
        let (hue, saturation) = if delta <= 0.0 {
            (0.0, 0.0)
        } else {
            let saturation = if max <= 0.0 { 0.0 } else { delta / max };
            let sector = if max == rf {
                ((gf - bf) / delta).rem_euclid(6.0)
            } else if max == gf {
                (bf - rf) / delta + 2.0
            } else {
                (rf - gf) / delta + 4.0
            };
            (
                (sector * 60.0).rem_euclid(360.0),
                saturation.clamp(0.0, 1.0),
            )
        };
        Self {
            hue,
            saturation,
            r,
            g,
            b,
        }
    }
}

fn parse_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_rgb(digits: &str) -> Option<(u8, u8, u8)> {
    match digits.as_bytes() {
        [r, g, b] => {
            let r = parse_hex_nibble(*r)?;
            let g = parse_hex_nibble(*g)?;
            let b = parse_hex_nibble(*b)?;
            Some(((r << 4) | r, (g << 4) | g, (b << 4) | b))
        }
        [r1, r2, g1, g2, b1, b2] => {
            let r = (parse_hex_nibble(*r1)? << 4) | parse_hex_nibble(*r2)?;
            let g = (parse_hex_nibble(*g1)? << 4) | parse_hex_nibble(*g2)?;
            let b = (parse_hex_nibble(*b1)? << 4) | parse_hex_nibble(*b2)?;
            Some((r, g, b))
        }
        _ => None,
    }
}

fn parse_rgb_triplet(raw: &str) -> Option<(u8, u8, u8)> {
    let mut parts = raw.split(',');
    let r = parts.next()?.trim().parse::<u8>().ok()?;
    let g = parts.next()?.trim().parse::<u8>().ok()?;
    let b = parts.next()?.trim().parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((r, g, b))
}

fn named_color_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let normalized: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "red" => Some((255, 0, 0)),
        "orange" => Some((255, 165, 0)),
        "darkorange" => Some((255, 140, 0)),
        "amber" => Some((255, 191, 0)),
        "yellow" => Some((255, 255, 0)),
        "gold" => Some((255, 215, 0)),
        "lime" => Some((0, 255, 0)),
        "green" => Some((0, 128, 0)),
        "teal" => Some((0, 128, 128)),
        "cyan" | "aqua" => Some((0, 255, 255)),
        "blue" => Some((0, 0, 255)),
        "indigo" => Some((75, 0, 130)),
        "purple" => Some((128, 0, 128)),
        "violet" => Some((238, 130, 238)),
        "magenta" | "fuchsia" => Some((255, 0, 255)),
        "pink" => Some((255, 192, 203)),
        "coral" => Some((255, 127, 80)),
        "salmon" => Some((250, 128, 114)),
        "white" => Some((255, 255, 255)),
        "warmwhite" => Some((255, 235, 205)),
        "coolwhite" => Some((230, 242, 255)),
        "black" => Some((0, 0, 0)),
        _ => None,
    }
}

/// Parses a color string such as `#FF6A00`, `f60`, `rgb(255, 106, 0)`, `255,106,0`, or a color
/// name like `orange` or `warm white`.
pub fn parse_color(raw: &str) -> Result<ParsedColor, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "color cannot be empty; use hex (#FF6A00), rgb(255, 106, 0), or a color name"
                .to_string(),
        );
    }
    if let Some(hex) = trimmed.strip_prefix('#') {
        let (r, g, b) = parse_hex_rgb(hex)
            .ok_or_else(|| format!("invalid hex color '{trimmed}'; expected #RGB or #RRGGBB"))?;
        return Ok(ParsedColor::from_rgb(r, g, b));
    }
    if trimmed
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("rgb"))
    {
        let rest = trimmed.get(3..).unwrap_or_default().trim();
        if let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            let (r, g, b) = parse_rgb_triplet(inner).ok_or_else(|| {
                format!("invalid rgb color '{trimmed}'; expected rgb(0..255, 0..255, 0..255)")
            })?;
            return Ok(ParsedColor::from_rgb(r, g, b));
        }
    }
    if trimmed.contains(',') {
        let (r, g, b) = parse_rgb_triplet(trimmed).ok_or_else(|| {
            format!("invalid rgb color '{trimmed}'; expected r,g,b with values from 0 to 255")
        })?;
        return Ok(ParsedColor::from_rgb(r, g, b));
    }
    if let Some((r, g, b)) = named_color_rgb(trimmed) {
        return Ok(ParsedColor::from_rgb(r, g, b));
    }
    if let Some((r, g, b)) = parse_hex_rgb(trimmed) {
        return Ok(ParsedColor::from_rgb(r, g, b));
    }
    Err(format!(
        "unrecognized color '{trimmed}'; use hex (#FF6A00), rgb(255, 106, 0), or a color name like orange"
    ))
}

/// A thermostat's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermostatMode {
    Heat,
    Cool,
    Auto,
    Off,
}

impl ThermostatMode {
    /// Parses the mode a person typed.
    pub fn parse(word: &str) -> Option<Self> {
        match word.trim().to_ascii_lowercase().as_str() {
            "heat" | "heating" => Some(Self::Heat),
            "cool" | "cooling" => Some(Self::Cool),
            "auto" | "automatic" => Some(Self::Auto),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// The mode as the thermostat's schema spells it.
    pub fn word(self) -> &'static str {
        match self {
            Self::Heat => "heat",
            Self::Cool => "cool",
            Self::Auto => "auto",
            Self::Off => "off",
        }
    }
}

/// The request to send, and how to describe it to the person.
#[derive(Debug, Clone, PartialEq)]
pub struct Planned {
    pub schema: String,
    pub payload: Value,
    /// What is happening, for example `Turning on Ceiling Lamp`.
    pub doing: String,
    /// What was done, for example `Ceiling Lamp is on`. For a toggle the hub's answer says
    /// which: see [`toggled`].
    pub done: String,
    /// Where to send it when that is not the device itself (a toggle goes to the hub).
    pub via: Option<String>,
}

impl Planned {
    /// Whether this asks the hub to toggle, so the answer says what was done.
    pub fn is_toggle(&self) -> bool {
        self.schema == TOGGLE_SCHEMA
    }
}

/// What a toggle did, from the hub's answer: `Ceiling Lamp is on`.
pub fn toggled(name: &str, answer: &Value) -> Option<String> {
    let on = answer.get("on").and_then(Value::as_bool)?;
    Some(format!("{name} is {}", if on { "on" } else { "off" }))
}

/// Why the hub did not toggle, in plain words, when it is the hub that said no rather than the
/// device. `None` for a device's own refusal, which reads like any other device's.
pub fn toggle_refusal(name: &str, answer: &Value) -> Option<(&'static str, String)> {
    if answer.get("ok").and_then(Value::as_bool) != Some(false) {
        return None;
    }
    let code = answer.get("code").and_then(Value::as_str).unwrap_or_default();
    Some(match code {
        "state_unknown" => (
            "state_unknown",
            format!("{name} isn't reporting whether it is on, so it can't be toggled. Turn it on or off instead."),
        ),
        "not_allowed" => (
            "not_allowed",
            format!("This access can't turn {name} on or off, so it can't toggle it either."),
        ),
        "busy" => (
            "busy",
            format!("Too many toggles of {name} are waiting. Try again in a moment."),
        ),
        "cannot_toggle" => ("not_supported", format!("{name} can't be toggled.")),
        "unknown_device" => (
            "unknown_device",
            format!("The hub no longer has {name}. Run `totem devices` to see what it has."),
        ),
        "too_many_changes" => ("too_many_changes", format!("Too many changes to {name} at once. Try again in a moment.")),
        "loop_stopped" => (
            "loop_stopped",
            format!("The hub stopped this change to {name} because it would repeat itself."),
        ),
        _ => return None,
    })
}

/// What `action` does, as it reads after "was": `turned on`, `set`, `toggled`.
pub fn done_words(action: &Action) -> &'static str {
    match action {
        Action::On => "turned on",
        Action::Off => "turned off",
        Action::Toggle => "toggled",
        Action::Lock => "locked",
        Action::Unlock => "unlocked",
        Action::Open => "opened",
        Action::Close => "closed",
        Action::Arm(_) => "armed",
        Action::Disarm => "disarmed",
        Action::Set(..) | Action::SetValue(_) => "set",
        Action::Choose(_) => "changed",
        Action::Count(_) => "counted",
        Action::Timer(_) => "changed",
        Action::Mode(_) | Action::SetColor { .. } => "set",
        Action::Identify { .. } => "identified",
    }
}

/// Why a device cannot take an action, as a sentence with a next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CannotDo(pub String);

struct Accepts<'a>(&'a [String]);

impl Accepts<'_> {
    fn has(&self, schema: &str) -> bool {
        self.0.iter().any(|s| s == schema)
    }

    /// `family@1` when accepted, else `family.request@1`.
    fn pick(&self, family: &str) -> Option<String> {
        let direct = format!("{family}@1");
        let request = format!("{family}.request@1");
        if self.has(&direct) {
            Some(direct)
        } else if self.has(&request) {
            Some(request)
        } else {
            None
        }
    }

    fn pick_any(&self, families: &[&str]) -> Option<String> {
        families.iter().find_map(|f| self.pick(f))
    }
}

const POWER_FAMILIES: &[&str] = &["switch", "outlet", "fan", "light", "power"];
/// How a number that lives in the hub is set.
pub const NUMBER_REQUEST: &str = "helper.number.request@1";
/// How a choice that lives in the hub is made.
pub const SELECT_REQUEST: &str = "helper.select.request@1";
/// How a counter that lives in the hub is stepped.
pub const COUNTER_REQUEST: &str = "helper.counter.request@1";
/// How a timer that lives in the hub is run.
pub const TIMER_REQUEST: &str = "helper.timer.request@1";
/// How a physical device is asked to identify itself (blink, flash or beep).
pub const IDENTIFY_REQUEST: &str = "identify.request@1";
/// Default identify duration, in seconds, when none is specified.
pub const DEFAULT_IDENTIFY_SECS: u16 = 10;
/// Shortest allowed identify duration, in seconds.
pub const MIN_IDENTIFY_SECS: u16 = 1;
/// Longest allowed identify duration, in seconds.
pub const MAX_IDENTIFY_SECS: u16 = 60;
const COVER_FAMILIES: &[&str] = &["cover", "garage_door"];

/// The everyday commands this device can take, in words, for "It can: ..." hints.
pub fn abilities(device: &Device, accepted: &[String]) -> Vec<&'static str> {
    let a = Accepts(accepted);
    let mut out = Vec::new();
    if a.pick_any(POWER_FAMILIES).is_some() || a.pick("valve").is_some() {
        out.extend(["on", "off", "toggle"]);
    }
    if a.pick("brightness").is_some() {
        out.push("set brightness");
    }
    if a.pick("color").is_some() {
        out.push("set color");
    }
    if a.pick("color_temp").is_some() {
        out.push("set color-temp");
    }
    if a.pick("thermostat").is_some() {
        out.extend(["set temperature", "set mode"]);
    }
    if a.pick("fan").is_some() {
        out.push("set speed");
    }
    if a.pick("lock").is_some() {
        out.extend(["lock", "unlock"]);
    }
    if a.pick_any(COVER_FAMILIES).is_some() || a.pick("blind").is_some() {
        out.extend(["open", "close", "set position"]);
    }
    if a.pick("valve").is_some() {
        out.extend(["open", "close"]);
    }
    if a.pick("media_player").is_some() || a.pick("tv").is_some() {
        out.push("set volume");
    }
    if alarm_schema(&a).is_some() {
        out.extend(["arm", "disarm"]);
    }
    if a.has(NUMBER_REQUEST) {
        out.push("set value");
    }
    if a.has(SELECT_REQUEST) {
        out.push("choose option");
    }
    if a.has(COUNTER_REQUEST) {
        out.extend(["count up", "count down", "reset"]);
    }
    if a.has(TIMER_REQUEST) {
        out.extend(["start", "pause", "resume", "cancel"]);
    }
    if a.has(IDENTIFY_REQUEST) {
        out.push("identify");
    }
    if out.is_empty() && device.kind == DeviceKind::Sensor {
        return out;
    }
    out.dedup();
    out
}

fn alarm_schema(a: &Accepts<'_>) -> Option<&'static str> {
    ["alarm.control@1", "security_system.request@1", "security_system@1"]
        .into_iter()
        .find(|s| a.has(s))
}

fn cannot(device: &Device, accepted: &[String], what: &str) -> CannotDo {
    let can = abilities(device, accepted);
    let name = &device.name;
    if can.is_empty() {
        CannotDo(format!(
            "{name} can't {what}. It only reports its state."
        ))
    } else {
        CannotDo(format!("{name} can't {what}. It can: {}.", can.join(", ")))
    }
}

/// Works out the request for `action` on `device`, which accepts `accepted` schemas.
pub fn plan(device: &Device, accepted: &[String], action: Action) -> Result<Planned, CannotDo> {
    let a = Accepts(accepted);
    let name = device.name.as_str();
    let planned = |schema: String, payload: Value, doing: String, done: String| Planned {
        schema,
        payload,
        doing,
        done,
        via: None,
    };
    match action {
        // Never decided from the state this list shows: the hub decides, one at a time.
        Action::Toggle if abilities(device, accepted).contains(&"toggle") => Ok(Planned {
            schema: TOGGLE_SCHEMA.to_owned(),
            payload: json!({ "path": device.path }),
            doing: format!("Toggling {name}"),
            done: format!("{name} is toggled"),
            via: Some(TOGGLE_PATH.to_owned()),
        }),
        Action::Toggle => Err(cannot(device, accepted, "be toggled")),
        Action::On | Action::Off => {
            let on = action == Action::On;
            let word = if on { "on" } else { "off" };
            if let Some(schema) = a.pick_any(POWER_FAMILIES) {
                return Ok(planned(
                    schema,
                    json!({ "on": on }),
                    format!("Turning {word} {name}"),
                    format!("{name} is {word}"),
                ));
            }
            if let Some(schema) = a.pick("valve") {
                return Ok(planned(
                    schema,
                    json!({ "active": on }),
                    format!("Turning {word} {name}"),
                    format!("{name} is {word}"),
                ));
            }
            Err(cannot(device, accepted, &format!("be turned {word}")))
        }
        Action::Lock | Action::Unlock => {
            let locked = action == Action::Lock;
            let (doing, done) = if locked {
                ("Locking", "locked")
            } else {
                ("Unlocking", "unlocked")
            };
            match a.pick("lock") {
                Some(schema) => Ok(planned(
                    schema,
                    json!({ "locked": locked }),
                    format!("{doing} {name}"),
                    format!("{name} is {done}"),
                )),
                None => Err(cannot(
                    device,
                    accepted,
                    if locked { "be locked" } else { "be unlocked" },
                )),
            }
        }
        Action::Open | Action::Close => {
            let open = action == Action::Open;
            if a.pick_any(COVER_FAMILIES).is_some() || a.pick("blind").is_some() {
                return plan(
                    device,
                    accepted,
                    Action::Set(Setting::Position, if open { 100.0 } else { 0.0 }),
                );
            }
            if let Some(schema) = a.pick("valve") {
                let (doing, done) = if open {
                    ("Opening", "open")
                } else {
                    ("Closing", "closed")
                };
                return Ok(planned(
                    schema,
                    json!({ "active": open }),
                    format!("{doing} {name}"),
                    format!("{name} is {done}"),
                ));
            }
            Err(cannot(device, accepted, if open { "open" } else { "close" }))
        }
        Action::Set(setting, value) => plan_setting(device, accepted, setting, value),
        Action::Arm(mode) => {
            let Some(schema) = alarm_schema(&a) else {
                return Err(cannot(device, accepted, "be armed"));
            };
            let payload = match schema {
                "alarm.control@1" => json!({ "action": "arm", "mode": mode.wire() }),
                "security_system.request@1" => json!({ "target_state": mode.wire() }),
                _ => json!({ "target_state": mode.accessory() }),
            };
            let word = mode.word();
            Ok(planned(
                schema.to_owned(),
                payload,
                format!("Arming {name} ({word})"),
                format!("{name} is armed ({word})"),
            ))
        }
        Action::Disarm => {
            let Some(schema) = alarm_schema(&a) else {
                return Err(cannot(device, accepted, "be disarmed"));
            };
            let payload = match schema {
                "alarm.control@1" => json!({ "action": "disarm" }),
                _ => json!({ "target_state": "disarmed" }),
            };
            Ok(planned(
                schema.to_owned(),
                payload,
                format!("Disarming {name}"),
                format!("{name} is disarmed"),
            ))
        }
        Action::SetValue(value) => plan_value(device, accepted, value),
        Action::Choose(option) => plan_choice(device, accepted, &option),
        Action::Count(step) => {
            if !a.has(COUNTER_REQUEST) {
                return Err(cannot(device, accepted, "count"));
            }
            let (action, doing) = match step {
                Count::Up => ("increment", format!("Counting {name} up")),
                Count::Down => ("decrement", format!("Counting {name} down")),
                Count::Reset => ("reset", format!("Resetting {name}")),
            };
            Ok(planned(
                COUNTER_REQUEST.to_owned(),
                json!({ "action": action }),
                doing,
                format!("{name} is counted"),
            ))
        }
        Action::Timer(command) => {
            if !a.has(TIMER_REQUEST) {
                return Err(cannot(device, accepted, "run as a timer"));
            }
            let (payload, doing) = match command {
                TimerCommand::Start(None) => (json!({ "action": "start" }), format!("Starting {name}")),
                TimerCommand::Start(Some(secs)) => (
                    json!({ "action": "start", "duration_secs": secs }),
                    format!("Starting {name} for {}", time_words(secs)),
                ),
                TimerCommand::Pause => (json!({ "action": "pause" }), format!("Pausing {name}")),
                TimerCommand::Resume => (json!({ "action": "resume" }), format!("Resuming {name}")),
                TimerCommand::Cancel => (json!({ "action": "cancel" }), format!("Cancelling {name}")),
                TimerCommand::Finish => (json!({ "action": "finish" }), format!("Finishing {name}")),
            };
            Ok(planned(TIMER_REQUEST.to_owned(), payload, doing, format!("{name} is changed")))
        }
        Action::Mode(mode) => match a.pick("thermostat") {
            Some(schema) => Ok(planned(
                schema,
                json!({ "mode": mode.word() }),
                format!("Setting {name} to {}", mode.word()),
                format!("{name} is set to {}", mode.word()),
            )),
            None => Err(cannot(device, accepted, "change mode")),
        },
        Action::SetColor { hue, saturation } => plan_color(device, accepted, hue, saturation),
        Action::Identify { seconds } => plan_identify(device, accepted, seconds),
    }
}

fn plan_color(
    device: &Device,
    accepted: &[String],
    hue: f64,
    saturation: f64,
) -> Result<Planned, CannotDo> {
    let a = Accepts(accepted);
    let name = device.name.as_str();
    let Some(schema) = a.pick("color") else {
        return Err(cannot(device, accepted, "change color"));
    };
    if !hue.is_finite() || !(0.0..=360.0).contains(&hue) {
        return Err(CannotDo("Hue must be between 0 and 360 degrees.".to_owned()));
    }
    if !saturation.is_finite() || !(0.0..=1.0).contains(&saturation) {
        return Err(CannotDo("Saturation must be between 0 and 1.".to_owned()));
    }
    let hue = round2(hue.rem_euclid(360.0));
    let saturation = (saturation * 1000.0).round() / 1000.0;
    Ok(Planned {
        schema,
        payload: json!({ "hue": hue, "saturation": saturation }),
        doing: format!(
            "Setting {name} color to hue {}°, saturation {}%",
            trim_number(hue),
            trim_number(saturation * 100.0)
        ),
        done: format!(
            "{name} color is hue {}°, saturation {}%",
            trim_number(hue),
            trim_number(saturation * 100.0)
        ),
        via: None,
    })
}

fn plan_identify(
    device: &Device,
    accepted: &[String],
    seconds: Option<u16>,
) -> Result<Planned, CannotDo> {
    let a = Accepts(accepted);
    let name = device.name.as_str();
    if !a.has(IDENTIFY_REQUEST) {
        return Err(cannot(device, accepted, "be identified"));
    }
    let duration_s = seconds.unwrap_or(DEFAULT_IDENTIFY_SECS);
    if !(MIN_IDENTIFY_SECS..=MAX_IDENTIFY_SECS).contains(&duration_s) {
        return Err(CannotDo(format!(
            "Identify duration must be between {MIN_IDENTIFY_SECS} and {MAX_IDENTIFY_SECS} seconds."
        )));
    }
    Ok(Planned {
        schema: IDENTIFY_REQUEST.to_owned(),
        payload: json!({ "duration_s": duration_s }),
        doing: format!("Identifying {name} for {duration_s} s"),
        done: format!("{name} is identifying for {duration_s} s"),
        via: None,
    })
}

/// A number with the unit a number in the hub was given: `40%`, `21.5 C`, `3`.
fn value_text(value: f64, unit: Option<&str>) -> String {
    match unit.map(str::trim).filter(|u| !u.is_empty()) {
        Some("%") => format!("{}%", trim_number(value)),
        Some(unit) => format!("{} {unit}", trim_number(value)),
        None => trim_number(value),
    }
}

/// Seconds in words: `45 s`, `3 min`, `1.5 h`.
fn time_words(secs: f64) -> String {
    let secs = secs.max(0.0);
    if secs >= 3600.0 && (secs % 3600.0) == 0.0 {
        format!("{} h", trim_number(secs / 3600.0))
    } else if secs >= 60.0 {
        format!("{} min", (secs / 60.0).ceil() as i64)
    } else {
        format!("{} s", secs.ceil() as i64)
    }
}

fn plan_value(device: &Device, accepted: &[String], value: f64) -> Result<Planned, CannotDo> {
    let a = Accepts(accepted);
    let name = device.name.as_str();
    if !a.has(NUMBER_REQUEST) {
        return Err(cannot(device, accepted, "be set to a number"));
    }
    let number = |key: &str| device.state.get(key).and_then(Value::as_f64);
    let unit = device.state.get("unit").and_then(Value::as_str);
    if let (Some(low), Some(high)) = (number("min"), number("max")) {
        if !(low..=high).contains(&value) {
            return Err(CannotDo(format!(
                "{name} must be between {} and {}.",
                value_text(low, unit),
                value_text(high, unit)
            )));
        }
    }
    let shown = value_text(value, unit);
    Ok(Planned {
        schema: NUMBER_REQUEST.to_owned(),
        payload: json!({ "action": "set", "value": value }),
        doing: format!("Setting {name} to {shown}"),
        done: format!("{name} is {shown}"),
        via: None,
    })
}

fn plan_choice(device: &Device, accepted: &[String], option: &str) -> Result<Planned, CannotDo> {
    let a = Accepts(accepted);
    let name = device.name.as_str();
    if !a.has(SELECT_REQUEST) {
        return Err(cannot(device, accepted, "choose an option"));
    }
    let wanted = option.trim();
    let step = match wanted.to_ascii_lowercase().as_str() {
        "next" => Some("next"),
        "previous" | "prev" | "back" => Some("previous"),
        _ => None,
    };
    if let Some(step) = step {
        return Ok(Planned {
            schema: SELECT_REQUEST.to_owned(),
            payload: json!({ "action": step }),
            doing: format!("Choosing the {step} option of {name}"),
            done: format!("{name} is on its {step} option"),
            via: None,
        });
    }
    let options: Vec<&str> = device
        .state
        .get("options")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    // The option as the hub has it, whatever its capitals; without the list, as typed.
    let chosen = if options.is_empty() {
        wanted.to_owned()
    } else {
        match options.iter().find(|o| o.eq_ignore_ascii_case(wanted)) {
            Some(found) => (*found).to_owned(),
            None => {
                return Err(CannotDo(format!(
                    "{name} has no option \"{wanted}\". Choose {}.",
                    or_list(&options)
                )));
            }
        }
    };
    Ok(Planned {
        schema: SELECT_REQUEST.to_owned(),
        payload: json!({ "action": "select", "option": chosen }),
        doing: format!("Choosing {chosen} for {name}"),
        done: format!("{name} is {chosen}"),
        via: None,
    })
}

/// `a`, `a or b`, `a, b or c`.
fn or_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

/// What a group did with each of its devices, read from the group's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOutcome {
    /// The devices, by path, that did it.
    pub changed: Vec<String>,
    /// The devices, by path, that did not, each with why in words.
    pub not_done: Vec<(String, String)>,
}

impl GroupOutcome {
    /// Every device did it.
    pub fn is_complete(&self) -> bool {
        self.not_done.is_empty()
    }

    /// What happened, in words: which devices did it and which did not and why. `name_of`
    /// names a device by its path, when the hub still has it.
    pub fn words(&self, group: &str, done: &str, name_of: impl Fn(&str) -> Option<String>) -> String {
        let name = |path: &str| name_of(path).unwrap_or_else(|| name_from_path(path));
        let not_done: Vec<String> = self
            .not_done
            .iter()
            .map(|(path, why)| format!("{} ({why})", name(path)))
            .collect();
        if self.changed.is_empty() {
            return format!(
                "{group} was not {done}: none of its devices did it. Not done: {}.",
                not_done.join(", ")
            );
        }
        let changed: Vec<String> = self.changed.iter().map(|path| name(path)).collect();
        format!(
            "{group} was only partly {done}: {} did it. Not done: {}.",
            and_list(&changed),
            not_done.join(", ")
        )
    }
}

/// A device's name from the last part of its path: `/helpers/removed-device` -> `Removed Device`.
fn name_from_path(path: &str) -> String {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .split(['-', '_', '.'])
        .filter(|w| !w.is_empty())
        .map(capitalize)
        .collect::<Vec<_>>()
        .join(" ")
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Why a group's device did not do it, in words, from the reason the group gave.
fn member_reason(entry: &Value) -> String {
    let error = entry.get("error").and_then(Value::as_str).unwrap_or_default();
    if entry.get("answered").and_then(Value::as_bool) == Some(false) || error.starts_with("sent, but") {
        return "sent, but it did not answer in time; it may have changed".to_owned();
    }
    match error {
        "member thing is not mounted" => "no longer in the hub",
        "not sent: the time ran out first" => "not sent: the time ran out first",
        "member is the group itself" => "it is the group itself",
        "member is read-only" | "member state schema is not commandable" => "it only reports its state",
        "member reports no brightness level" => "it has no brightness",
        other if other.contains("denied") || other.contains("not allowed") => "this access may not change it",
        _ => "it did not do it",
    }
    .to_owned()
}

/// What a group did, when `answer` is a group's answer (it lists its devices), else `None`.
pub fn group_outcome(answer: &Value) -> Option<GroupOutcome> {
    answer.get("member_count")?;
    let results = answer.get("results")?.as_array()?;
    let mut changed = Vec::new();
    let mut not_done = Vec::new();
    for entry in results {
        let Some(path) = entry.get("path").and_then(Value::as_str) else {
            continue;
        };
        if entry.get("ok").and_then(Value::as_bool) == Some(true) {
            changed.push(path.to_owned());
        } else {
            not_done.push((path.to_owned(), member_reason(entry)));
        }
    }
    Some(GroupOutcome { changed, not_done })
}

/// Why a number, choice, counter or timer that lives in the hub said no, in words, from its
/// answer. `None` when the answer is not such a refusal.
pub fn helper_refusal(name: &str, plan: &Planned, answer: &Value) -> Option<String> {
    if answer.get("ok").and_then(Value::as_bool) != Some(false) {
        return None;
    }
    let code = answer.get("code").and_then(Value::as_str).unwrap_or_default();
    let action = plan.payload.get("action").and_then(Value::as_str).unwrap_or_default();
    match (plan.schema.as_str(), code) {
        (TIMER_REQUEST, "invalid_transition") => Some(match action {
            "pause" => format!("{name} is not running, so it can't be paused."),
            "resume" => format!("{name} is not paused, so it can't be resumed."),
            "finish" => format!("{name} is not running, so there is nothing to finish."),
            _ => format!("{name} is not running, so there is nothing to cancel."),
        }),
        (SELECT_REQUEST, "unknown_option") => {
            let option = plan.payload.get("option").and_then(Value::as_str).unwrap_or_default();
            Some(format!(
                "{name} has no option \"{option}\". Run `totem devices` to see its options."
            ))
        }
        (NUMBER_REQUEST | COUNTER_REQUEST, "out_of_range") => Some(
            match answer.get("message").and_then(Value::as_str).filter(|said| said.contains(" to ")) {
                // The helper says the range: `value 101 is outside the range it takes, 0 to 100`.
                Some(said) => format!("{name} can't be set to that: {}.", said.trim_end_matches('.')),
                None => format!(
                    "{name} can't be set to that: it is outside the range it takes. Run `totem devices` to see it."
                ),
            },
        ),
        (NUMBER_REQUEST | SELECT_REQUEST | COUNTER_REQUEST | TIMER_REQUEST, "missing_value" | "invalid_request") => {
            Some(format!("{name} didn't take that, so nothing changed."))
        }
        _ => None,
    }
}

/// What a confirmed change left, from the hub's answer: `Volume is 40%`, `Visits is 4`,
/// `House mode is away`, `Tea timer is running, 3 min left`, `Liar brightness is 10%`,
/// `Liar is off`. Falls back to the plan's sentence when the answer carries no state value.
pub fn settled(name: &str, plan: &Planned, answer: &Value) -> String {
    match plan.schema.as_str() {
        NUMBER_REQUEST => answer.get("value").and_then(Value::as_f64).map(|value| {
            format!("{name} is {}", value_text(value, answer.get("unit").and_then(Value::as_str)))
        }),
        COUNTER_REQUEST => answer.get("value").and_then(Value::as_i64).map(|value| format!("{name} is {value}")),
        SELECT_REQUEST => answer.get("option").and_then(Value::as_str).map(|option| format!("{name} is {option}")),
        TIMER_REQUEST => answer.get("state").and_then(Value::as_str).map(|state| {
            let left = answer.get("remaining_secs").and_then(Value::as_f64);
            match (state, left) {
                ("active", Some(left)) => format!("{name} is running, {} left", time_words(left)),
                ("active", None) => format!("{name} is running"),
                ("paused", Some(left)) => format!("{name} is paused, {} left", time_words(left)),
                ("paused", None) => format!("{name} is paused"),
                _ => format!("{name} is stopped"),
            }
        }),
        schema if is_cover_family(schema) => cover_settled(name, answer),
        schema => match schema_family(schema) {
            "switch" | "outlet" | "light" | "power" => answer
                .get("on")
                .and_then(Value::as_bool)
                .map(|on| format!("{name} is {}", if on { "on" } else { "off" })),
            "brightness" => brightness_settled(name, schema, answer),
            "color_temp" => answer
                .get("kelvin")
                .and_then(Value::as_f64)
                .filter(|kelvin| kelvin.is_finite() && *kelvin > 0.0)
                .map(|kelvin| format!("{name} color temperature is {}", Setting::ColorTemperature.show(kelvin))),
            "color" => color_settled(name, answer),
            _ => None,
        },
    }
    .unwrap_or_else(|| plan.done.clone())
}

/// When a confirmed `switch@1` (or power family) answer directly contradicts the requested
/// `on`/`off` state, explains what actually happened so the caller reports a failure instead
/// of claiming the device changed.
pub fn contradicted(name: &str, plan: &Planned, answer: &Value) -> Option<String> {
    if !matches!(schema_family(&plan.schema), "switch" | "outlet" | "light" | "power") {
        return None;
    }
    let wanted = plan.payload.get("on").and_then(Value::as_bool)?;
    let actual = answer.get("on").and_then(Value::as_bool)?;
    if actual == wanted {
        return None;
    }
    let actual_word = if actual { "on" } else { "off" };
    let wanted_word = if wanted { "on" } else { "off" };
    Some(format!("{name} is still {actual_word}, so it did not turn {wanted_word}."))
}

/// Where a device that takes time to get there (a lock, a garage door or other cover, the
/// alarm, a valve) was asked to go, and where it says it is now.
///
/// Such a device takes a change at once and gets there later, so "is open" said when it
/// accepted would be a guess. What is said is what is true: "is opening" until it reports the
/// end state, then "is open".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    /// The end state asked for: `open`, `closed`, `locked`, `unlocked`, `armed_away`,
    /// `armed_home`, `armed_night`, `disarmed`, `on` or `off`.
    pub asked: &'static str,
    /// What the device says now, in the same words, or a moving word (`opening`, `locking`,
    /// `arming`), or `None` when it has not said.
    pub now: Option<String>,
}

impl Progress {
    /// Whether the device says it is where it was asked to go.
    pub fn arrived(&self) -> bool {
        self.now.as_deref() == Some(self.asked)
    }

    /// The end state in words: `open`, `armed away`.
    pub fn asked_words(&self) -> String {
        self.asked.replace('_', " ")
    }

    /// What it does on its way there: `opening`, `locking`, `arming`, `turning on`.
    pub fn moving_words(&self) -> &'static str {
        match self.asked {
            "open" => "opening",
            "closed" => "closing",
            "locked" => "locking",
            "unlocked" => "unlocking",
            "disarmed" => "disarming",
            "on" => "turning on",
            "off" => "turning off",
            _ => "arming",
        }
    }

    /// What is true of `name` now: `Garage Door is open` once it says so, else `Garage Door
    /// is opening`.
    pub fn words(&self, name: &str) -> String {
        if self.arrived() {
            format!("{name} is {}", self.asked_words())
        } else {
            format!("{name} is {}", self.moving_words())
        }
    }

    /// What is said when it has not got there in the time waited: `Garage Door is still
    /// opening`.
    pub fn still_words(&self, name: &str) -> String {
        format!("{name} is still {}", self.moving_words())
    }
}

/// Whether `device` takes time to reach what it is asked: a lock, a garage door or other
/// cover, the alarm or a valve.
pub fn takes_time(device: &Device) -> bool {
    matches!(
        device.kind,
        DeviceKind::Lock | DeviceKind::Cover | DeviceKind::GarageDoor | DeviceKind::Alarm | DeviceKind::Valve
    )
}

/// Where `device` was asked to go by `action` and where it says it is, from the state the hub
/// lists for it; `None` for a device that gets there at once, or an action with no end state
/// (a position, a toggle).
pub fn progress(device: &Device, action: &Action) -> Option<Progress> {
    if !takes_time(device) {
        return None;
    }
    let word = |key: &str| device.state.get(key).and_then(Value::as_str).map(str::to_ascii_lowercase);
    let flag = |key: &str| device.state.get(key).and_then(Value::as_bool);
    let summary = device.summary.to_ascii_lowercase();
    let (asked, now) = match (device.kind, action) {
        (DeviceKind::Lock, Action::Lock | Action::Unlock) => {
            let asked = if *action == Action::Lock { "locked" } else { "unlocked" };
            let moving = ["locking", "unlocking", "jammed"].into_iter().find(|w| summary.starts_with(w));
            let now = moving
                .map(str::to_owned)
                .or_else(|| flag("locked").map(|locked| if locked { "locked" } else { "unlocked" }.to_owned()));
            (asked, now)
        }
        (DeviceKind::Cover | DeviceKind::GarageDoor, Action::Open | Action::Close) => {
            let asked = if *action == Action::Open { "open" } else { "closed" };
            (asked, word("state"))
        }
        (DeviceKind::Alarm, Action::Arm(mode)) => (mode.wire(), word("state")),
        (DeviceKind::Alarm, Action::Disarm) => ("disarmed", word("state")),
        (DeviceKind::Valve, Action::On | Action::Off | Action::Open | Action::Close) => {
            let (asked, words) = match action {
                Action::On => ("on", ("on", "off")),
                Action::Off => ("off", ("on", "off")),
                Action::Open => ("open", ("open", "closed")),
                _ => ("closed", ("open", "closed")),
            };
            let now = flag("active").map(|active| if active { words.0 } else { words.1 }.to_owned());
            (asked, now)
        }
        _ => return None,
    };
    Some(Progress { asked, now })
}

fn schema_family(schema: &str) -> &str {
    let family = schema.split_once('@').map_or(schema, |(family, _)| family);
    family.strip_suffix(".request").unwrap_or(family)
}

/// Whether `schema` moves a blind, shade, curtain or garage door.
fn is_cover_family(schema: &str) -> bool {
    let family = schema_family(schema);
    family == "blind" || COVER_FAMILIES.contains(&family)
}

fn brightness_settled(name: &str, schema: &str, answer: &Value) -> Option<String> {
    let level = answer.get("level").and_then(Value::as_f64).filter(|v| v.is_finite())?;
    let percent = if schema.contains(".request@") {
        if (0.0..=100.0).contains(&level) {
            if level > 0.0 && level < 1.0 { level * 100.0 } else { level }
        } else {
            return None;
        }
    } else if (0.0..=1.0).contains(&level) {
        level * 100.0
    } else {
        return None;
    };
    Some(format!("{name} brightness is {}", Setting::Brightness.show(percent)))
}

fn color_settled(name: &str, answer: &Value) -> Option<String> {
    let hue = answer.get("hue").and_then(Value::as_f64).filter(|v| (0.0..=360.0).contains(v));
    let sat = answer
        .get("saturation")
        .and_then(Value::as_f64)
        .filter(|v| (0.0..=1.0).contains(v));
    match (hue, sat) {
        (Some(h), Some(s)) => Some(format!(
            "{name} color is hue {}°, saturation {}%",
            trim_number(h),
            trim_number(s * 100.0)
        )),
        (Some(h), None) => Some(format!("{name} color is hue {}°", trim_number(h))),
        (None, _) => {
            let (r, g, b) = (
                answer.get("r").and_then(Value::as_u64)?,
                answer.get("g").and_then(Value::as_u64)?,
                answer.get("b").and_then(Value::as_u64)?,
            );
            Some(format!("{name} color is rgb({r}, {g}, {b})"))
        }
    }
}

/// What a blind or garage door said it is doing, from its answer: `Blinds is moving to 50%
/// (now 40%)`, `Blinds position is 50%`, `Garage Door is opening`. Positions are the shared
/// scale, 0.0 fully closed to 1.0 fully open. `None` when the answer says neither.
fn cover_settled(name: &str, answer: &Value) -> Option<String> {
    let percent = |key: &str| {
        answer
            .get(key)
            .and_then(Value::as_f64)
            .filter(|fraction| (0.0..=1.0).contains(fraction))
            .map(|fraction| (fraction * 100.0).round())
    };
    if let Some(target) = percent("target_position") {
        return Some(match percent("position") {
            Some(now) if now != target => format!("{name} is moving to {target}% (now {now}%)"),
            _ => format!("{name} position is {target}%"),
        });
    }
    match answer.get("state").and_then(Value::as_str)? {
        state @ ("open" | "closed" | "opening" | "closing" | "stopped") => Some(format!("{name} is {state}")),
        _ => None,
    }
}

fn plan_setting(
    device: &Device,
    accepted: &[String],
    setting: Setting,
    value: f64,
) -> Result<Planned, CannotDo> {
    let a = Accepts(accepted);
    let name = device.name.as_str();
    let (low, high) = setting.range();
    if !(low..=high).contains(&value) {
        return Err(CannotDo(format!(
            "{} must be between {} and {}.",
            capitalize(setting.word()),
            setting.show(low),
            setting.show(high)
        )));
    }
    let shown = setting.show(value);
    let doing = format!("Setting {name} {} to {shown}", setting.word());
    let done = format!("{name} {} is {shown}", setting.word());
    let planned = |schema: String, payload: Value| Planned {
        schema,
        payload,
        doing: doing.clone(),
        done: done.clone(),
        via: None,
    };
    let fraction = round2(value / 100.0);
    match setting {
        Setting::Brightness => {
            if a.has("brightness@1") {
                Ok(planned("brightness@1".into(), json!({ "level": fraction })))
            } else if a.has("brightness.request@1") {
                Ok(planned("brightness.request@1".into(), json!({ "level": value.round() })))
            } else {
                Err(cannot(device, accepted, "change brightness"))
            }
        }
        Setting::Temperature => match a.pick("thermostat") {
            Some(schema) => Ok(planned(
                schema,
                json!({ "target_celsius": (value * 10.0).round() / 10.0 }),
            )),
            None => Err(cannot(device, accepted, "change temperature")),
        },
        Setting::Position => {
            if let Some(schema) = a.pick("blind") {
                return Ok(planned(
                    schema,
                    json!({ "target_position": (value.round() / 100.0).clamp(0.0, 1.0) }),
                ));
            }
            let Some(schema) = a.pick_any(COVER_FAMILIES) else {
                return Err(cannot(device, accepted, "change position"));
            };
            let (doing, done) = if value <= 0.5 {
                (format!("Closing {name}"), format!("{name} is closed"))
            } else if value >= 99.5 {
                (format!("Opening {name}"), format!("{name} is open"))
            } else {
                (doing.clone(), done.clone())
            };
            // An action or a position, never both: Shelly and Zigbee refuse the pair.
            let payload = if value <= 0.5 {
                json!({ "action": "close" })
            } else if value >= 99.5 {
                json!({ "action": "open" })
            } else {
                json!({ "position": fraction })
            };
            Ok(Planned {
                schema,
                payload,
                doing,
                done,
                via: None,
            })
        }
        Setting::Volume => {
            if let Some(schema) = a.pick("media_player") {
                Ok(planned(
                    schema,
                    json!({ "action": "set_volume", "volume": fraction }),
                ))
            } else if let Some(schema) = a.pick("tv") {
                Ok(planned(schema, json!({ "level": fraction })))
            } else {
                Err(cannot(device, accepted, "change volume"))
            }
        }
        Setting::Speed => match a.pick("fan") {
            Some(schema) if value <= 0.0 => Ok(planned(schema, json!({ "on": false }))),
            Some(schema) => Ok(planned(schema, json!({ "on": true, "speed": value.round() }))),
            None => Err(cannot(device, accepted, "change speed")),
        },
        Setting::ColorTemperature => match a.pick("color_temp") {
            Some(schema) => Ok(planned(schema, json!({ "kelvin": value.round() as u32 }))),
            None => Err(cannot(device, accepted, "change color temperature")),
        },
    }
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::home::find::tests::device;

    fn accepts(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_slow_device_is_said_to_be_on_its_way_until_it_reports_the_end_state() {
        let mut door = device("Garage", "Garage Door", DeviceKind::GarageDoor);
        door.state.insert("state".into(), json!("closed"));
        let asked = progress(&door, &Action::Open).expect("a garage door takes time");
        assert!(!asked.arrived());
        assert_eq!(asked.words("Garage Door"), "Garage Door is opening");
        assert_eq!(asked.still_words("Garage Door"), "Garage Door is still opening");
        door.state.insert("state".into(), json!("open"));
        assert_eq!(progress(&door, &Action::Open).unwrap().words("Garage Door"), "Garage Door is open");

        let mut lock = device("Hall", "Front Door", DeviceKind::Lock);
        lock.state.insert("locked".into(), json!(false));
        lock.summary = "Locking".into();
        let locking = progress(&lock, &Action::Lock).unwrap();
        assert_eq!(locking.now.as_deref(), Some("locking"));
        assert_eq!(locking.words("Front Door"), "Front Door is locking");
        lock.summary = "Locked".into();
        lock.state.insert("locked".into(), json!(true));
        assert_eq!(progress(&lock, &Action::Lock).unwrap().words("Front Door"), "Front Door is locked");

        let mut alarm = device("Hall", "Alarm", DeviceKind::Alarm);
        alarm.state.insert("state".into(), json!("disarmed"));
        let arming = progress(&alarm, &Action::Arm(ArmMode::Away)).unwrap();
        assert_eq!(arming.words("Alarm"), "Alarm is arming");
        alarm.state.insert("state".into(), json!("armed_away"));
        assert_eq!(progress(&alarm, &Action::Arm(ArmMode::Away)).unwrap().words("Alarm"), "Alarm is armed away");

        let mut valve = device("Garden", "Sprinkler", DeviceKind::Valve);
        valve.state.insert("active".into(), json!(false));
        assert_eq!(progress(&valve, &Action::On).unwrap().words("Sprinkler"), "Sprinkler is turning on");

        // A light gets there at once; a position has no end state to wait for.
        assert_eq!(progress(&device("Hall", "Lamp", DeviceKind::Light), &Action::On), None);
        assert_eq!(progress(&door, &Action::Set(Setting::Position, 40.0)), None);
    }

    #[test]
    fn power_prefers_the_direct_schema_and_uses_the_apps_words() {
        let lamp = device("Living Room", "Ceiling Lamp", DeviceKind::Light);
        let both = accepts(&["switch.request@1", "switch@1", "brightness@1"]);
        let on = plan(&lamp, &both, Action::On).unwrap();
        assert_eq!(on.schema, "switch@1");
        assert_eq!(on.payload, json!({"on": true}));
        assert_eq!(on.done, "Ceiling Lamp is on");
        let only_request = accepts(&["outlet.request@1"]);
        assert_eq!(plan(&lamp, &only_request, Action::Off).unwrap().schema, "outlet.request@1");
    }

    #[test]
    fn a_toggle_is_sent_to_the_hub_whatever_state_the_list_shows() {
        // Deciding "off" because the list says on is what lost flips: the hub decides.
        let mut lamp = device("Living Room", "Ceiling Lamp", DeviceKind::Light);
        let list = accepts(&["switch@1"]);
        let unknown = plan(&lamp, &list, Action::Toggle).unwrap();
        lamp.state.insert("on".into(), json!(true));
        let known = plan(&lamp, &list, Action::Toggle).unwrap();
        assert_eq!(unknown, known);
        assert_eq!(known.via.as_deref(), Some(TOGGLE_PATH));
        assert_eq!(known.schema, TOGGLE_SCHEMA);
        assert_eq!(known.payload, json!({ "path": lamp.path }));
        assert!(known.is_toggle());
        let lock = device("Hall", "Front Door", DeviceKind::Lock);
        let err = plan(&lock, &accepts(&["lock@1"]), Action::Toggle).unwrap_err();
        assert_eq!(err.0, "Front Door can't be toggled. It can: lock, unlock.");
    }

    #[test]
    fn the_hubs_answer_says_what_a_toggle_did() {
        assert_eq!(toggled("Lamp", &json!({ "ok": true, "on": false })).as_deref(), Some("Lamp is off"));
        assert_eq!(toggled("Lamp", &json!({ "ok": false, "code": "busy" })), None);
        let (code, message) = toggle_refusal("Lamp", &json!({ "ok": false, "code": "state_unknown" })).unwrap();
        assert_eq!(code, "state_unknown");
        assert!(message.contains("isn't reporting"), "{message}");
        // A device's own refusal reads like any device's.
        assert_eq!(toggle_refusal("Lamp", &json!({ "ok": false, "code": "timeout" })), None);
        assert_eq!(toggle_refusal("Lamp", &json!({ "ok": true, "on": true })), None);
    }

    #[test]
    fn settings_scale_to_what_each_schema_expects() {
        let lamp = device("Living Room", "Ceiling Lamp", DeviceKind::Light);
        let direct = plan(&lamp, &accepts(&["brightness@1"]), Action::Set(Setting::Brightness, 40.0)).unwrap();
        assert_eq!(direct.payload, json!({"level": 0.4}));
        assert_eq!(direct.done, "Ceiling Lamp brightness is 40%");
        let request =
            plan(&lamp, &accepts(&["brightness.request@1"]), Action::Set(Setting::Brightness, 40.0)).unwrap();
        assert_eq!(request.payload, json!({"level": 40.0}));

        let thermostat = device("Hall", "Thermostat", DeviceKind::Thermostat);
        let warm = plan(&thermostat, &accepts(&["thermostat.request@1"]), Action::Set(Setting::Temperature, 21.0)).unwrap();
        assert_eq!(warm.payload, json!({"target_celsius": 21.0}));
        assert_eq!(warm.done, "Thermostat temperature is 21 °C");
        let err = plan(&thermostat, &accepts(&["thermostat@1"]), Action::Set(Setting::Temperature, 80.0)).unwrap_err();
        assert_eq!(err.0, "Temperature must be between 5 °C and 35 °C.");
        // Its mode, as the app sets it.
        let heat = plan(&thermostat, &accepts(&["thermostat@1"]), Action::Mode(ThermostatMode::Heat)).unwrap();
        assert_eq!(heat.payload, json!({"mode": "heat"}));
        assert_eq!(heat.done, "Thermostat is set to heat");
        assert!(abilities(&thermostat, &accepts(&["thermostat@1"])).contains(&"set mode"));
        let lamp_mode = plan(&lamp, &accepts(&["switch@1"]), Action::Mode(ThermostatMode::Cool)).unwrap_err();
        assert!(lamp_mode.0.contains("can't change mode"), "{}", lamp_mode.0);

        let blinds = device("Bedroom", "Blinds", DeviceKind::Cover);
        let half = plan(&blinds, &accepts(&["blind@1", "cover@1"]), Action::Set(Setting::Position, 50.0)).unwrap();
        assert_eq!(half.payload, json!({"target_position": 0.5}));
        let door = device("Garage", "Garage Door", DeviceKind::GarageDoor);
        let open = plan(&door, &accepts(&["cover.request@1"]), Action::Open).unwrap();
        assert_eq!(open.done, "Garage Door is open");

        let speaker = device("Den", "Speaker", DeviceKind::MediaPlayer);
        let vol = plan(&speaker, &accepts(&["media_player@1"]), Action::Set(Setting::Volume, 30.0)).unwrap();
        assert_eq!(vol.payload, json!({"action": "set_volume", "volume": 0.3}));
    }

    #[test]
    fn a_cover_or_blind_says_what_the_device_answered_not_what_was_asked() {
        let blinds = device("Bedroom", "Blinds", DeviceKind::Cover);
        let half = plan(&blinds, &accepts(&["blind@1"]), Action::Set(Setting::Position, 50.0)).unwrap();
        let moving = json!({ "position": 0.4, "target_position": 0.5, "state": "opening" });
        assert_eq!(settled("Blinds", &half, &moving), "Blinds is moving to 50% (now 40%)");
        let there = json!({ "position": 0.5, "target_position": 0.5, "state": "stopped" });
        assert_eq!(settled("Blinds", &half, &there), "Blinds position is 50%");
        // A device that took something else is reported as it answered.
        let other = json!({ "position": 1.0, "target_position": 0.01 });
        assert_eq!(settled("Blinds", &half, &other), "Blinds is moving to 1% (now 100%)");

        let door = device("Garage", "Garage Door", DeviceKind::GarageDoor);
        let open = plan(&door, &accepts(&["cover@1"]), Action::Open).unwrap();
        assert_eq!(settled("Garage Door", &open, &json!({ "state": "opening" })), "Garage Door is opening");
        assert_eq!(settled("Garage Door", &open, &json!({ "state": "open" })), "Garage Door is open");
        // An answer with nothing to read keeps the plan's words.
        assert_eq!(settled("Garage Door", &open, &json!({ "action": "open" })), "Garage Door is open");
    }

    #[test]
    fn open_and_close_name_an_action_alone_as_every_cover_integration_accepts() {
        // Shelly and Zigbee refuse a cover command carrying both an action and a position.
        let door = device("Garage", "Garage Door", DeviceKind::GarageDoor);
        for schema in ["cover@1", "cover.request@1", "garage_door@1"] {
            let list = accepts(&[schema]);
            assert_eq!(plan(&door, &list, Action::Open).unwrap().payload, json!({"action": "open"}), "{schema}");
            assert_eq!(plan(&door, &list, Action::Close).unwrap().payload, json!({"action": "close"}), "{schema}");
            let full = plan(&door, &list, Action::Set(Setting::Position, 100.0)).unwrap();
            assert_eq!(full.payload, json!({"action": "open"}), "{schema}");
            let half = plan(&door, &list, Action::Set(Setting::Position, 40.0)).unwrap();
            assert_eq!(half.payload, json!({"position": 0.4}), "{schema}");
        }
    }

    #[test]
    fn locks_and_alarms_use_their_own_words() {
        let lock = device("Hall", "Front Door", DeviceKind::Lock);
        let unlock = plan(&lock, &accepts(&["lock@1"]), Action::Unlock).unwrap();
        assert_eq!(unlock.payload, json!({"locked": false}));
        assert_eq!(unlock.doing, "Unlocking Front Door");

        let alarm = device("Hall", "Security System", DeviceKind::Alarm);
        let request = accepts(&["security_system@1", "security_system.request@1"]);
        let away = plan(&alarm, &request, Action::Arm(ArmMode::Away)).unwrap();
        assert_eq!(away.schema, "security_system.request@1");
        assert_eq!(away.payload, json!({"target_state": "armed_away"}));
        let accessory = plan(&alarm, &accepts(&["security_system@1"]), Action::Arm(ArmMode::Home)).unwrap();
        assert_eq!(accessory.payload, json!({"target_state": "stay_armed"}));
        let control = plan(&alarm, &accepts(&["alarm.control@1"]), Action::Disarm).unwrap();
        assert_eq!(control.payload, json!({"action": "disarm"}));
    }

    #[test]
    fn a_device_that_cannot_do_it_says_what_it_can() {
        let lock = device("Hall", "Front Door", DeviceKind::Lock);
        let err = plan(&lock, &accepts(&["lock@1"]), Action::On).unwrap_err();
        assert_eq!(err.0, "Front Door can't be turned on. It can: lock, unlock.");
        let sensor = device("Hall", "Motion", DeviceKind::Sensor);
        let err = plan(&sensor, &[], Action::Off).unwrap_err();
        assert!(err.0.contains("only reports"), "{}", err.0);
    }

    fn helper(name: &str, state: Value) -> Device {
        let mut device = device("", name, DeviceKind::Other);
        device.state = state.as_object().cloned().unwrap_or_default();
        device
    }

    #[test]
    fn numbers_that_live_in_the_hub_are_set_within_their_range() {
        let volume = helper("Volume", json!({"value": 42.0, "min": 0.0, "max": 100.0, "step": 1.0, "unit": "%"}));
        let accepted = accepts(&["helper.number.request@1"]);
        assert_eq!(abilities(&volume, &accepted), vec!["set value"]);
        let set = plan(&volume, &accepted, Action::SetValue(40.0)).unwrap();
        assert_eq!(set.schema, "helper.number.request@1");
        assert_eq!(set.payload, json!({"action": "set", "value": 40.0}));
        assert_eq!(set.doing, "Setting Volume to 40%");
        assert_eq!(settled(&volume.name, &set, &json!({"value": 40.0, "unit": "%"})), "Volume is 40%");
        let over = plan(&volume, &accepted, Action::SetValue(101.0)).unwrap_err();
        assert_eq!(over.0, "Volume must be between 0% and 100%.");
        let err = plan(&volume, &accepted, Action::Set(Setting::Volume, 50.0)).unwrap_err();
        assert_eq!(err.0, "Volume can't change volume. It can: set value.");
        assert!(!err.0.contains("only reports"));
    }

    #[test]
    fn a_choice_that_lives_in_the_hub_takes_one_of_its_options() {
        let mode = helper("House mode", json!({"option": "home", "options": ["home", "away", "night"]}));
        let accepted = accepts(&["helper.select.request@1"]);
        assert_eq!(abilities(&mode, &accepted), vec!["choose option"]);
        let away = plan(&mode, &accepted, Action::Choose("Away".into())).unwrap();
        assert_eq!(away.payload, json!({"action": "select", "option": "away"}));
        assert_eq!(settled(&mode.name, &away, &json!({"option": "away"})), "House mode is away");
        let next = plan(&mode, &accepted, Action::Choose("next".into())).unwrap();
        assert_eq!(next.payload, json!({"action": "next"}));
        let unknown = plan(&mode, &accepted, Action::Choose("holiday".into())).unwrap_err();
        assert_eq!(unknown.0, "House mode has no option \"holiday\". Choose home, away or night.");
    }

    #[test]
    fn a_counter_steps_up_and_down_and_resets() {
        let visits = helper("Visits", json!({"value": 3, "step": 1, "min": 0, "max": 10}));
        let accepted = accepts(&["helper.counter.request@1"]);
        assert_eq!(abilities(&visits, &accepted), vec!["count up", "count down", "reset"]);
        let up = plan(&visits, &accepted, Action::Count(Count::Up)).unwrap();
        assert_eq!(up.payload, json!({"action": "increment"}));
        assert_eq!(settled(&visits.name, &up, &json!({"value": 4})), "Visits is 4");
        assert_eq!(plan(&visits, &accepted, Action::Count(Count::Down)).unwrap().payload, json!({"action": "decrement"}));
        assert_eq!(plan(&visits, &accepted, Action::Count(Count::Reset)).unwrap().payload, json!({"action": "reset"}));
        let err = plan(&visits, &accepted, Action::On).unwrap_err();
        assert_eq!(err.0, "Visits can't be turned on. It can: count up, count down, reset.");
    }

    #[test]
    fn a_timer_starts_pauses_resumes_and_is_cancelled() {
        let tea = helper("Tea timer", json!({"timer": "idle", "duration_secs": 180.0}));
        let accepted = accepts(&["helper.timer.request@1"]);
        assert_eq!(abilities(&tea, &accepted), vec!["start", "pause", "resume", "cancel"]);
        let start = plan(&tea, &accepted, Action::Timer(TimerCommand::Start(None))).unwrap();
        assert_eq!(start.payload, json!({"action": "start"}));
        assert_eq!(
            settled(&tea.name, &start, &json!({"state": "active", "remaining_secs": 180.0, "duration_secs": 180.0, "elapsed_secs": 0.0})),
            "Tea timer is running, 3 min left"
        );
        let five = plan(&tea, &accepted, Action::Timer(TimerCommand::Start(Some(300.0)))).unwrap();
        assert_eq!(five.payload, json!({"action": "start", "duration_secs": 300.0}));
        for (command, word) in [(TimerCommand::Pause, "pause"), (TimerCommand::Resume, "resume"), (TimerCommand::Cancel, "cancel")] {
            assert_eq!(plan(&tea, &accepted, Action::Timer(command)).unwrap().payload, json!({"action": word}));
        }
        assert_eq!(settled(&tea.name, &start, &json!({"state": "idle"})), "Tea timer is stopped");
        assert_eq!(parse_duration("90s"), Some(90.0));
        assert_eq!(parse_duration("5m"), Some(300.0));
        assert_eq!(parse_duration("1h"), Some(3600.0));
        assert_eq!(parse_duration("2 min"), Some(120.0));
        assert_eq!(parse_duration("soon"), None);
    }

    #[test]
    fn a_group_with_a_missing_device_says_which_and_what_the_others_did() {
        let answer = json!({
            "delivered": 1, "failed": 1, "ok": false, "member_count": 2, "skipped": 0, "no_answer": 0,
            "group": "/helpers/missing-member", "schema": "switch@1",
            "results": [
                {"ok": true, "path": "/helpers/guest-mode"},
                {"ok": false, "path": "/helpers/removed-device", "error": "member thing is not mounted"}
            ]
        });
        let names = |path: &str| if path == "/helpers/guest-mode" { Some("Guest mode".to_owned()) } else { None };
        let outcome = group_outcome(&answer).expect("a group's answer");
        assert_eq!(outcome.changed, ["/helpers/guest-mode"]);
        let words = outcome.words("Missing Member", "turned on", names);
        assert_eq!(
            words,
            "Missing Member was only partly turned on: Guest mode did it. Not done: Removed Device (no longer in the hub)."
        );
        assert!(!words.contains("nothing changed"));
        let none = json!({"ok": false, "member_count": 1, "delivered": 0, "failed": 1,
            "results": [{"ok": false, "path": "/helpers/gone", "error": "member thing is not mounted"}]});
        assert_eq!(
            group_outcome(&none).unwrap().words("Hall", "turned off", |_| None),
            "Hall was not turned off: none of its devices did it. Not done: Gone (no longer in the hub)."
        );
        let slow = json!({"ok": false, "member_count": 1, "delivered": 0, "failed": 0, "no_answer": 1,
            "results": [{"ok": false, "answered": false, "path": "/home/a", "error": "sent, but its answer did not come in time; it may have acted"}]});
        assert!(group_outcome(&slow).unwrap().words("Hall", "turned off", |_| None).contains("A (sent, but it did not answer in time; it may have changed)"));
        assert_eq!(group_outcome(&json!({"on": true})), None);
        assert!(group_outcome(&json!({"ok": true, "member_count": 2, "delivered": 2, "results": []})).unwrap().is_complete());
    }

    #[test]
    fn a_helper_that_refuses_says_why_in_words() {
        let tea = helper("Tea timer", json!({"timer": "idle"}));
        let accepted = accepts(&["helper.timer.request@1"]);
        let pause = plan(&tea, &accepted, Action::Timer(TimerCommand::Pause)).unwrap();
        let refusal = json!({"ok": false, "code": "invalid_transition", "message": "handler error (invalid_transition): timer is not active"});
        assert_eq!(helper_refusal("Tea timer", &pause, &refusal).as_deref(), Some("Tea timer is not running, so it can't be paused."));
        let cancel = plan(&tea, &accepted, Action::Timer(TimerCommand::Cancel)).unwrap();
        assert_eq!(helper_refusal("Tea timer", &cancel, &refusal).as_deref(), Some("Tea timer is not running, so there is nothing to cancel."));
        let resume = plan(&tea, &accepted, Action::Timer(TimerCommand::Resume)).unwrap();
        assert_eq!(helper_refusal("Tea timer", &resume, &refusal).as_deref(), Some("Tea timer is not paused, so it can't be resumed."));
        let mode = helper("House mode", json!({}));
        let choose = plan(&mode, &accepts(&["helper.select.request@1"]), Action::Choose("holiday".into())).unwrap();
        let unknown = json!({"ok": false, "code": "unknown_option", "message": "option 'holiday' is not one of the allowed options"});
        assert_eq!(helper_refusal("House mode", &choose, &unknown).as_deref(), Some("House mode has no option \"holiday\". Run `totem devices` to see its options."));
        // Anything that is not a helper's own refusal reads like any other device's.
        let lamp = device("Hall", "Lamp", DeviceKind::Light);
        let on = plan(&lamp, &accepts(&["switch@1"]), Action::On).unwrap();
        assert_eq!(helper_refusal("Lamp", &on, &refusal), None);
    }

    #[test]
    fn values_and_setting_words_parse_loosely() {
        assert_eq!(parse_value("40%"), Some(40.0));
        assert_eq!(parse_value("21.5C"), Some(21.5));
        assert_eq!(parse_value("2700K"), Some(2700.0));
        assert_eq!(parse_value("warm"), None);
        assert_eq!(Setting::parse("Brightness"), Some(Setting::Brightness));
        assert_eq!(Setting::parse("color-temp"), Some(Setting::ColorTemperature));
        assert_eq!(Setting::parse("colour"), None);
    }

    #[test]
    fn settled_uses_confirmed_result_for_switch_brightness_color_and_color_temp() {
        let liar = device("Hall", "Liar", DeviceKind::Light);

        // WiZ clamps 1% brightness to 10%: settled must say 10%, not 1%.
        let dim = plan(&liar, &accepts(&["brightness@1"]), Action::Set(Setting::Brightness, 1.0)).unwrap();
        assert_eq!(settled("Liar", &dim, &json!({ "level": 0.1 })), "Liar brightness is 10%");
        let dim_req = plan(&liar, &accepts(&["brightness.request@1"]), Action::Set(Setting::Brightness, 1.0)).unwrap();
        assert_eq!(settled("Liar", &dim_req, &json!({ "level": 10 })), "Liar brightness is 10%");

        // Color temperature clamped by device.
        let ct = plan(&liar, &accepts(&["color_temp@1"]), Action::Set(Setting::ColorTemperature, 2000.0)).unwrap();
        assert_eq!(settled("Liar", &ct, &json!({ "kelvin": 2700 })), "Liar color temperature is 2700 K");

        // Color confirmed answer.
        let color_plan = Planned {
            schema: "color@1".to_owned(),
            payload: json!({ "hue": 120.0, "saturation": 1.0 }),
            doing: "Setting Liar color".to_owned(),
            done: "Liar color is set".to_owned(),
            via: None,
        };
        assert_eq!(
            settled("Liar", &color_plan, &json!({ "hue": 120.0, "saturation": 0.5 })),
            "Liar color is hue 120°, saturation 50%"
        );

        // Switch whose confirmed answer disagrees with the requested state.
        let on = plan(&liar, &accepts(&["switch@1"]), Action::On).unwrap();
        assert_eq!(settled("Liar", &on, &json!({ "on": false })), "Liar is off");
        assert_eq!(
            contradicted("Liar", &on, &json!({ "on": false })).as_deref(),
            Some("Liar is still off, so it did not turn on.")
        );
        assert_eq!(contradicted("Liar", &on, &json!({ "on": true })), None);
        assert_eq!(contradicted("Liar", &on, &json!({ "ok": true })), None);
        // Switch whose answer has no state falls back to plan.done.
        assert_eq!(settled("Liar", &on, &json!({ "ok": true })), "Liar is on");
        // Clamped brightness is not a contradiction.
        assert_eq!(contradicted("Liar", &dim, &json!({ "level": 0.1 })), None);
    }
    #[test]
    fn identify_ability_planning_bounds_and_errors() {
        let lamp = device("Living Room", "Ceiling Lamp", DeviceKind::Light);
        let with_id = accepts(&["switch@1", "identify.request@1"]);
        assert!(abilities(&lamp, &with_id).contains(&"identify"));

        // Even a sensor that accepts identify.request@1 advertises the identify ability.
        let sensor = device("Hall", "Temp Sensor", DeviceKind::Sensor);
        assert_eq!(abilities(&sensor, &accepts(&["identify.request@1"])), vec!["identify"]);

        // Default duration is 10 seconds when omitted.
        let default_plan = plan(&lamp, &with_id, Action::Identify { seconds: None }).unwrap();
        assert_eq!(default_plan.schema, IDENTIFY_REQUEST);
        assert_eq!(default_plan.payload, json!({ "duration_s": 10 }));
        assert_eq!(default_plan.via, None);
        assert_eq!(done_words(&Action::Identify { seconds: None }), "identified");
        assert_eq!(progress(&lamp, &Action::Identify { seconds: None }), None);

        // Explicit boundaries 1 and 60 succeed.
        let min_plan = plan(&lamp, &with_id, Action::Identify { seconds: Some(1) }).unwrap();
        assert_eq!(min_plan.payload, json!({ "duration_s": 1 }));
        let max_plan = plan(&lamp, &with_id, Action::Identify { seconds: Some(60) }).unwrap();
        assert_eq!(max_plan.payload, json!({ "duration_s": 60 }));

        // Out-of-range durations fail with a plain-English error.
        let zero_err = plan(&lamp, &with_id, Action::Identify { seconds: Some(0) }).unwrap_err();
        assert!(zero_err.0.contains("1") && zero_err.0.contains("60"), "{}", zero_err.0);
        let over_err = plan(&lamp, &with_id, Action::Identify { seconds: Some(61) }).unwrap_err();
        assert!(over_err.0.contains("1") && over_err.0.contains("60"), "{}", over_err.0);

        // Device that does not support identify.request@1 fails clearly.
        let unsupported = plan(&lamp, &accepts(&["switch@1"]), Action::Identify { seconds: None }).unwrap_err();
        assert!(unsupported.0.contains("Ceiling Lamp"), "{}", unsupported.0);
        assert!(unsupported.0.contains("identified"), "{}", unsupported.0);
    }

    #[test]
    fn set_color_parses_plans_and_rejects_non_color_bulbs() {
        let parsed = parse_color("#FF6A00").expect("#FF6A00");
        assert_eq!((parsed.r, parsed.g, parsed.b), (255, 106, 0));
        assert!((parsed.hue - 24.94).abs() < 0.01);
        assert!((parsed.saturation - 1.0).abs() < 1e-6);

        let named = parse_color("orange").expect("orange");
        assert_eq!((named.r, named.g, named.b), (255, 165, 0));
        let rgb = parse_color("rgb(255, 106, 0)").expect("rgb");
        assert_eq!((rgb.r, rgb.g, rgb.b), (255, 106, 0));
        assert!(parse_color("not-a-color").is_err());

        let office = device("Office", "Office 1", DeviceKind::Light);
        let color_accepted = accepts(&["switch@1", "brightness@1", "color@1", "color_temp@1"]);
        assert!(abilities(&office, &color_accepted).contains(&"set color"));

        let planned = plan(
            &office,
            &color_accepted,
            Action::SetColor {
                hue: parsed.hue,
                saturation: parsed.saturation,
            },
        )
        .expect("color light accepts set color");
        assert_eq!(planned.schema, "color@1");
        assert!((planned.payload["hue"].as_f64().unwrap() - 24.94).abs() < 0.01);
        assert!((planned.payload["saturation"].as_f64().unwrap() - 1.0).abs() < 1e-6);
        assert_eq!(planned.via, None);
        assert_eq!(
            done_words(&Action::SetColor {
                hue: parsed.hue,
                saturation: parsed.saturation,
            }),
            "set"
        );

        let request_only = accepts(&["switch@1", "color.request@1"]);
        assert!(abilities(&office, &request_only).contains(&"set color"));
        let req_plan = plan(
            &office,
            &request_only,
            Action::SetColor {
                hue: parsed.hue,
                saturation: parsed.saturation,
            },
        )
        .expect("color.request@1 accepted");
        assert_eq!(req_plan.schema, "color.request@1");

        // A white-only bulb does not advertise set color and rejects cleanly.
        let white_bulb = device("Hall", "Hall Bulb", DeviceKind::Light);
        let white_accepted = accepts(&["switch@1", "brightness@1", "color_temp@1"]);
        assert!(!abilities(&white_bulb, &white_accepted).contains(&"set color"));
        let refused = plan(
            &white_bulb,
            &white_accepted,
            Action::SetColor {
                hue: parsed.hue,
                saturation: parsed.saturation,
            },
        )
        .unwrap_err();
        assert!(refused.0.contains("Hall Bulb"), "{}", refused.0);
        assert!(refused.0.contains("color"), "{}", refused.0);
        assert!(refused.0.contains("set brightness"), "{}", refused.0);
    }
}
