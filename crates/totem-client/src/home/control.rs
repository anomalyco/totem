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

/// One thing a person asked a device to do.
#[derive(Debug, Clone, Copy, PartialEq)]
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
    if a.pick("color_temp").is_some() {
        out.push("set color-temp");
    }
    if a.pick("thermostat").is_some() {
        out.push("set temperature");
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
}
