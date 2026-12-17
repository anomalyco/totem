//! What Apple Home shows for each device: its name, maker, model and serial number.
//!
//! The name is the one the person sees in Wrath: the name they gave the device (the hub's
//! retained `home.layout@1` fact), else the device's own name (its retained `name@1` fact),
//! else words made from the last part of its path. The maker and model come from what the
//! device's integration reports (`camera.info@1`, `esphome.node_info@1`); without them the
//! maker is `Wrath` and the model is the kind of device in words. The serial number is a short
//! code derived one way from the device's identity, so it stays the same across restarts and
//! renames without showing an internal identifier.
//!
//! HomeKit has no room field for a bridged accessory (HAP R2 Section 9.1 Accessory Information
//! lists none), so the room a person picks in Wrath is not sent; rooms in the Home app are
//! chosen in the Home app.
//!
//! Everything here is pure: no I/O, no clock.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;
use sha2::{Digest, Sha256};
use wrath_adapter_sdk::wrath_core::ThingId;

/// Path of the retained fact that carries the names people gave devices.
pub const LAYOUT_PATH: &str = "/system/home/layout";
/// Schema of that fact.
pub const LAYOUT_SCHEMA: &str = "home.layout@1";
/// A device's own name, as its integration reports it.
pub const NAME_SCHEMA: &str = "name@1";
/// A camera's maker and model.
pub const CAMERA_INFO_SCHEMA: &str = "camera.info@1";
/// An ESPHome node's model.
pub const ESPHOME_INFO_SCHEMA: &str = "esphome.node_info@1";

/// Every schema this module reads.
pub const LABEL_SCHEMAS: &[&str] = &[
    LAYOUT_SCHEMA,
    NAME_SCHEMA,
    CAMERA_INFO_SCHEMA,
    ESPHOME_INFO_SCHEMA,
];

/// Longest name HomeKit takes for the `Name` characteristic (HAP R2 Table 9-48, `maxLen` 64).
pub const MAX_HAP_NAME_CHARS: usize = 64;

/// Longest manufacturer or model kept.
const MAX_INFO_CHARS: usize = 64;

/// Maker shown when the integration does not report one.
pub const DEFAULT_MANUFACTURER: &str = "Wrath";

/// What Apple Home shows for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessoryLabel {
    pub name: String,
    pub manufacturer: String,
    pub model: String,
    pub serial_number: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Maker {
    manufacturer: Option<String>,
    model: Option<String>,
}

/// The names, makers and models the bridge has heard, kept up to date from retained facts.
#[derive(Debug, Clone, Default)]
pub struct DeviceLabels {
    /// Names people gave devices, by device path.
    given_names: BTreeMap<String, String>,
    /// Devices' own names.
    own_names: HashMap<ThingId, String>,
    makers: HashMap<ThingId, Maker>,
}

impl DeviceLabels {
    /// Seed the last advertised fields until retained device facts arrive. A live
    /// layout override still wins, and partial maker reports preserve the other field.
    pub(crate) fn restore(&mut self, id: ThingId, label: &crate::store::PersistedLabel) {
        self.own_names.insert(id, label.name.clone());
        self.makers.insert(
            id,
            Maker {
                manufacturer: Some(label.manufacturer.clone()),
                model: Some(label.model.clone()),
            },
        );
    }

    /// Takes in one fact. Returns `true` when what Apple Home shows may have changed.
    pub fn apply(&mut self, thing_id: ThingId, schema: &str, payload: &Value) -> bool {
        match schema {
            LAYOUT_SCHEMA => {
                let names: BTreeMap<String, String> = payload
                    .get("device_names")
                    .and_then(Value::as_object)
                    .map(|names| {
                        names
                            .iter()
                            .filter_map(|(path, name)| {
                                Some((path.clone(), name.as_str()?.trim().to_string()))
                            })
                            .filter(|(_, name)| !name.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                replace(&mut self.given_names, names)
            }
            NAME_SCHEMA => {
                let name = text(payload, "name");
                match name {
                    Some(name) => self.own_names.insert(thing_id, name.clone()) != Some(name),
                    None => self.own_names.remove(&thing_id).is_some(),
                }
            }
            CAMERA_INFO_SCHEMA | ESPHOME_INFO_SCHEMA => {
                let manufacturer = text(payload, "manufacturer").or_else(|| text(payload, "vendor"));
                let model = text(payload, "model");
                let maker = Maker {
                    manufacturer: manufacturer.map(|m| clip(&m, MAX_INFO_CHARS)),
                    model: model.map(|m| clip(&m, MAX_INFO_CHARS)),
                };
                let entry = self.makers.entry(thing_id).or_default();
                let mut next = entry.clone();
                if maker.manufacturer.is_some() {
                    next.manufacturer = maker.manufacturer;
                }
                if maker.model.is_some() {
                    next.model = maker.model;
                }
                replace(entry, next)
            }
            _ => false,
        }
    }

    /// What Apple Home shows for the device `thing_id` at `path`, whose kind in words is
    /// `kind` (`Light`, `Garage door`).
    pub fn label(&self, thing_id: ThingId, path: &str, kind: &str) -> AccessoryLabel {
        let candidates = [
            self.given_names.get(path).cloned(),
            self.own_names.get(&thing_id).cloned(),
            Some(words_from_path(path)),
            Some(kind.to_string()),
        ];
        let name = candidates
            .into_iter()
            .flatten()
            .find_map(|raw| hap_name(&raw))
            .unwrap_or_else(|| "Device".to_string());
        let maker = self.makers.get(&thing_id).cloned().unwrap_or_default();
        AccessoryLabel {
            name,
            manufacturer: maker
                .manufacturer
                .unwrap_or_else(|| DEFAULT_MANUFACTURER.to_string()),
            model: maker.model.unwrap_or_else(|| kind.to_string()),
            serial_number: serial_number(thing_id),
        }
    }
}

fn replace<T: PartialEq>(slot: &mut T, next: T) -> bool {
    if *slot == next {
        return false;
    }
    *slot = next;
    true
}

fn text(payload: &Value, field: &str) -> Option<String> {
    payload
        .get(field)
        .and_then(Value::as_str)
        .map(|s| s.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect::<String>().trim().to_string()
}

/// A name HomeKit accepts, made from `raw`: letters, digits, spaces and apostrophes, starting
/// and ending with a letter or digit, at most [`MAX_HAP_NAME_CHARS`] characters. Other
/// characters become spaces. `None` when nothing is left.
pub fn hap_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{02BC}' | '\u{FF07}' => '\'',
            c if c.is_alphanumeric() => c,
            _ => ' ',
        })
        .collect();
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let clipped = clip(&joined, MAX_HAP_NAME_CHARS);
    let trimmed = clipped.trim_matches(|c: char| !c.is_alphanumeric());
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Turn the path into words. Numeric leaves are zero-based slots below the device kind.
pub fn words_from_path(path: &str) -> String {
    let mut parts = path.rsplit('/');
    let leaf = parts.next().unwrap_or_default();
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (stem, slot) = if numeric(leaf) {
        let stem = parts.find(|s| !s.is_empty() && !numeric(s)).unwrap_or_default();
        (stem, leaf.parse::<u64>().ok())
    } else {
        (leaf, None)
    };
    let words = stem.split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    match slot.and_then(|n| n.checked_add(1)) {
        Some(number) if number > 1 && !words.is_empty() => format!("{words} {number}"),
        _ => words,
    }
}

/// A short serial number derived one way from the device's identity: the same device always
/// gets the same one (across restarts and renames), and it does not reveal the identity.
pub fn serial_number(thing_id: ThingId) -> String {
    let digest = Sha256::digest(thing_id.id.as_bytes());
    let hex: String = digest[..5].iter().map(|b| format!("{b:02X}")).collect();
    format!("TTM-{}-{}", &hex[..5], &hex[5..])
}

/// The kind of device in words, from the name of the projection that shows it.
pub fn kind_words(rule_name: &str) -> String {
    let known = match rule_name {
        "lightbulb" | "lightbulb_brightness" | "lightbulb_color" | "lightbulb_color_temp" => {
            "Light"
        }
        "switch" => "Switch",
        "outlet" | "custom_outlet" => "Outlet",
        "temperature_sensor" => "Temperature sensor",
        "humidity_sensor" => "Humidity sensor",
        "motion_sensor" => "Motion sensor",
        "occupancy_sensor" => "Occupancy sensor",
        "contact_sensor" => "Contact sensor",
        "lock_mechanism" => "Lock",
        "thermostat" => "Thermostat",
        "garage_door_opener" => "Garage door",
        "window_covering" => "Blind",
        "fan" => "Fan",
        "smoke_sensor" => "Smoke alarm",
        "carbon_monoxide_sensor" => "Carbon monoxide alarm",
        "leak_sensor" => "Leak sensor",
        "security_system" => "Alarm",
        "battery" => "Battery",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_string();
    }
    let words = rule_name.replace(['_', '-', '.'], " ");
    let words = words.trim();
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => "Device".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tid() -> ThingId {
        ThingId::mint()
    }

    #[test]
    fn the_given_name_wins_then_the_own_name_then_the_path() {
        let thing = tid();
        let mut labels = DeviceLabels::default();
        assert_eq!(labels.label(thing, "/helpers/porch-light", "Switch").name, "Porch Light");

        assert!(labels.apply(thing, NAME_SCHEMA, &json!({ "name": "Porch light" })));
        assert!(!labels.apply(thing, NAME_SCHEMA, &json!({ "name": "Porch light" })));
        assert_eq!(labels.label(thing, "/helpers/porch-light", "Switch").name, "Porch light");

        let layout = json!({ "device_names": { "/helpers/porch-light": "Front porch" } });
        assert!(labels.apply(thing, LAYOUT_SCHEMA, &layout));
        assert!(!labels.apply(thing, LAYOUT_SCHEMA, &layout));
        assert_eq!(labels.label(thing, "/helpers/porch-light", "Switch").name, "Front porch");

        // Taking the given name away shows the device's own name again.
        assert!(labels.apply(thing, LAYOUT_SCHEMA, &json!({ "device_names": {} })));
        assert_eq!(labels.label(thing, "/helpers/porch-light", "Switch").name, "Porch light");
    }

    #[test]
    fn names_are_made_acceptable_to_homekit() {
        assert_eq!(hap_name("Café lumière").as_deref(), Some("Café lumière"));
        assert_eq!(hap_name("Kid's room: lamp #2").as_deref(), Some("Kid's room lamp 2"));
        assert_eq!(hap_name("  -- Desk --  ").as_deref(), Some("Desk"));
        assert_eq!(hap_name("!!!"), None);
        assert_eq!(hap_name(&"a".repeat(100)).map(|n| n.chars().count()), Some(64));
    }

    #[test]
    fn hap_name_normalizes_internal_apostrophes() {
        for name in [
            "Alex\u{2019}s Lamp",
            "Alex\u{2018}s Lamp",
            "Alex\u{02BC}s Lamp",
            "Alex\u{FF07}s Lamp",
            "Alex's Lamp",
        ] {
            assert_eq!(hap_name(name).as_deref(), Some("Alex's Lamp"), "{name}");
        }
    }

    #[test]
    fn hap_name_trims_surrounding_quotes() {
        assert_eq!(hap_name("\u{2018}Lamp\u{2019}").as_deref(), Some("Lamp"));
        assert_eq!(hap_name("\u{02BC}Lamp\u{02BC}").as_deref(), Some("Lamp"));
    }

    #[test]
    fn maker_and_model_come_from_the_integration_else_wrath_and_the_kind() {
        let thing = tid();
        let mut labels = DeviceLabels::default();
        let plain = labels.label(thing, "/cams/porch", "Camera");
        assert_eq!((plain.manufacturer.as_str(), plain.model.as_str()), ("Wrath", "Camera"));

        assert!(labels.apply(
            thing,
            CAMERA_INFO_SCHEMA,
            &json!({ "vendor": "Reolink", "model": "RLC-810A" })
        ));
        let known = labels.label(thing, "/cams/porch", "Camera");
        assert_eq!((known.manufacturer.as_str(), known.model.as_str()), ("Reolink", "RLC-810A"));
    }

    #[test]
    fn the_serial_number_is_stable_and_is_not_the_identity() {
        let thing = tid();
        let serial = serial_number(thing);
        assert_eq!(serial, serial_number(thing));
        assert!(!serial.contains(&thing.id.to_string()));
        assert!(!serial.contains('#'));
        assert_eq!(serial.len(), "TTM-ABCDE-FGHIJ".len());
        let next = ThingId {
            id: thing.id,
            generation: thing.generation + 1,
        };
        assert_eq!(serial_number(next), serial, "a new generation keeps the serial");
    }

    #[test]
    fn kinds_read_as_words() {
        assert_eq!(kind_words("garage_door_opener"), "Garage door");
        assert_eq!(kind_words("lightbulb_color"), "Light");
        assert_eq!(kind_words("standard_door_mirror"), "Standard door mirror");
    }
}
