//! The name a person gave a device, published so the hub shows it exactly as it was typed.
//!
//! A device's path is made from an id the hub keeps it by (`Café Strip` lives at
//! `/wled/cafe-strip`, a name in another script at a short word with a code), and a name made
//! back up from a path can only guess (`Cafe Strip`, `Device 49f66fce`). So a device publishes
//! the name it was given as a retained `name@1` Fact, `{ "name": "Café Strip" }`; the hub's
//! device list, the Apple Home bridge and everything else that names a device show that.
//!
//! This is the one definition of `name@1`: every part of the hub that publishes a name uses it,
//! so they can never define the message differently.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use totem_core::{Path, SafetyClass, Schema, SchemaName};

use crate::{SdkResult, ThingHandle};

/// Schema of the name Fact.
pub const NAME_SCHEMA: &str = "name@1";

/// The longest name, in bytes.
pub const MAX_NAME_LEN: usize = 128;

/// The `name@1` schema name.
pub fn name() -> SchemaName {
    SchemaName::parse(NAME_SCHEMA).expect("static name@1 schema is valid")
}

/// The `name@1` descriptor: one retained, standard Fact carrying the name as given.
pub fn name_schema() -> Schema {
    Schema::new(
        name(),
        json!({
            "type": "object",
            "required": ["name"],
            "additionalProperties": false,
            "properties": {
                "name": { "type": "string", "minLength": 1, "maxLength": MAX_NAME_LEN }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("The name a person gave a device, shown exactly as it was typed")
}

/// The `name@1` payload for `name`.
pub fn name_payload(name: &str) -> Value {
    json!({ "name": name })
}

/// Publishes `name` for `thing`.
///
/// # Errors
///
/// Returns the error the bus reported.
pub fn publish(thing: &ThingHandle, name: &str) -> SdkResult<()> {
    thing.emit(self::name(), name_payload(name)).map(|_id| ())
}

/// The names the devices of one integration's list were given, by the id each is kept by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TypedNames {
    by_id: BTreeMap<String, String>,
}

impl TypedNames {
    /// The names given, by device id (`cafe-strip` -> `Café Strip`). Empty names are dropped.
    pub fn new(by_id: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            by_id: by_id
                .into_iter()
                .map(|(id, name)| (id, name.trim().to_string()))
                .filter(|(id, name)| !id.is_empty() && !name.is_empty() && name.len() <= MAX_NAME_LEN)
                .collect(),
        }
    }

    /// The name given to the device kept as `id`.
    pub fn get(&self, id: &str) -> Option<&str> {
        self.by_id.get(id).map(String::as_str)
    }

    /// Every device id with the name it was given, by id.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.by_id.iter().map(|(id, name)| (id.as_str(), name.as_str()))
    }

    /// How many devices have a name.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// The one name given, when exactly one device has a name.
    pub fn only(&self) -> Option<&str> {
        let mut names = self.by_id.values();
        match (names.next(), names.next()) {
            (Some(name), None) => Some(name.as_str()),
            _ => None,
        }
    }

    /// Whether no device has a name to publish.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// The name a Thing at `path` is shown by, when it belongs to a named device.
    ///
    /// A Thing belongs to the device whose id is a segment of its path (the last one, when
    /// several are). The device's own Thing, the one Thing below it (`/wled/cafe-strip/strip`)
    /// and a numbered channel of it (`/shelly/cafe-strip/switch/0`, which the device list
    /// numbers when the device has several) are shown by the name itself; a part further
    /// down is the name and that part (`/vacuum/cafe-strip/robot/battery` is
    /// `Café Strip Battery`).
    pub fn name_for(&self, path: &Path) -> Option<String> {
        let segments: Vec<&str> = path.as_str().split('/').filter(|segment| !segment.is_empty()).collect();
        let (at, typed) = segments
            .iter()
            .enumerate()
            .rev()
            .find_map(|(at, segment)| self.by_id.get(*segment).map(|typed| (at, typed)))?;
        let rest = &segments[at + 1..];
        let numbered = |segment: &str| segment.chars().all(|c| c.is_ascii_digit());
        match rest {
            [] | [_] => Some(typed.clone()),
            [_, channel] if numbered(channel) => Some(typed.clone()),
            _ => {
                let part = rest.iter().rev().find(|segment| !numbered(segment))?;
                let words = part.replace(['-', '_'], " ");
                let mut chars = words.chars();
                let part = match chars.next() {
                    Some(first) => first.to_uppercase().chain(chars).collect::<String>(),
                    None => return Some(typed.clone()),
                };
                let named = format!("{typed} {part}");
                (named.len() <= MAX_NAME_LEN).then_some(named).or_else(|| Some(typed.clone()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> Path {
        Path::new(raw).unwrap()
    }

    #[test]
    fn the_name_is_carried_exactly_as_given() {
        assert_eq!(name_payload("Guest mode"), json!({ "name": "Guest mode" }));
        assert_eq!(name().as_str(), NAME_SCHEMA);
        let schema = name_schema();
        assert!(schema.retained, "a late subscriber must still see the name");
        assert_eq!(schema.safety, SafetyClass::Standard);
    }

    #[test]
    fn a_device_and_its_parts_are_shown_by_the_name_given() {
        let names = TypedNames::new([
            ("cafe-strip".to_string(), "Café Strip".to_string()),
            ("device-49f66fce".to_string(), "غرفة الجلوس".to_string()),
        ]);
        for (path, shown) in [
            ("/cameras/cafe-strip", Some("Café Strip")),
            ("/wled/cafe-strip/strip", Some("Café Strip")),
            ("/shelly/cafe-strip/switch/0", Some("Café Strip")),
            ("/appletv/devices/device-49f66fce", Some("غرفة الجلوس")),
            ("/vacuum/cafe-strip/robot/battery", Some("Café Strip Battery")),
            ("/vacuum/cafe-strip/robot/main_brush", Some("Café Strip Main brush")),
            ("/wled/status", None),
            ("/wled/cafe-strip-two", None),
        ] {
            assert_eq!(names.name_for(&p(path)).as_deref(), shown, "{path}");
        }
        assert!(TypedNames::new([("x".to_string(), "  ".to_string())]).is_empty());
    }
}
