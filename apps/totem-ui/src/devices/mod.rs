//! Device coverage for Home: what each kind of device shows and how its controls talk to it.
//!
//! - [`model`] maps schemas and retained payloads to a [`model::DeviceView`] (pure).
//! - [`command`] maps a control press to the request the integration accepts (pure).
//! - [`format`] formats readings with their units (pure).
//! - [`ui`] holds the in-flight, failure, confirm and keypad state, and the update logic.
//! - [`demo`] adds one of every device kind to the demo home.

pub mod command;
pub mod demo;
pub use totem_routines::format;
pub mod model;
pub mod scenes;
pub mod ui;

use crate::protocol::{EventKind, ThingRecord};
use crate::state::{State, parent_prefix};
use command::Target;
use model::{DeviceFacts, DeviceView};

/// Leaves of sibling Things that describe the same physical device rather than a device of
/// their own: a per-capability battery or availability Thing, or a printer's temperature probes.
pub const SIBLING_LEAVES: &[&str] = &[
    "battery",
    "availability",
    "nozzle-temperature",
    "bed-temperature",
    "chamber-temperature",
];

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Gathers everything the pure mapping needs about `thing` from the client state.
pub fn facts_for<'a>(s: &'a State, thing: &'a ThingRecord) -> DeviceFacts<'a> {
    let path = thing.primary_path.as_str();
    let mut facts = DeviceFacts {
        emitted: &thing.schemas_emitted,
        accepted: &thing.schemas_accepted,
        level_override: s.effective_dimmer_level(path).map(f64::from),
        unit: s.devices.unit,
        ..DeviceFacts::default()
    };
    for ((p, schema), value) in s.values.range((path.to_owned(), String::new())..) {
        if p != path {
            break;
        }
        facts.own.insert(schema.as_str(), value);
    }
    let parent = parent_prefix(path);
    for sib in SIBLING_LEAVES {
        let sib_path = format!("{parent}/{sib}");
        if sib_path == path {
            continue;
        }
        for ((p, schema), value) in s.values.range((sib_path.clone(), String::new())..) {
            if *p != sib_path {
                break;
            }
            facts.siblings.entry(sib).or_default().insert(schema.as_str(), value);
        }
    }
    facts.last_seen = s
        .events
        .iter()
        .rev()
        .find(|e| e.path == path && matches!(e.kind, EventKind::Fact))
        .map(|e| e.timestamp.as_str());
    facts
}

/// The view Home draws for `thing`.
pub fn view_for(s: &State, thing: &ThingRecord) -> DeviceView {
    let name = crate::state::human_thing_name(&thing.primary_path);
    model::device_view(&facts_for(s, thing), &name)
}

fn descriptor_max(s: &State, schema: &str, field: &str) -> Option<f64> {
    s.schemas
        .get(schema)?
        .json_schema
        .get("properties")?
        .get(field)?
        .get("maximum")?
        .as_f64()
}

/// What the command builder needs about `thing`.
pub fn target_for<'a>(s: &'a State, thing: &'a ThingRecord) -> Target<'a> {
    let facts = facts_for(s, thing);
    Target {
        accepted: &thing.schemas_accepted,
        own: facts.own,
        saturation_max: descriptor_max(s, "color@1", "saturation"),
        volume_max: descriptor_max(s, "media_player@1", "volume"),
    }
}

/// `true` for a Thing Home folds into the device it belongs to instead of listing on its own.
pub fn is_folded_into_sibling(s: &State, thing: &ThingRecord) -> bool {
    let path = thing.primary_path.as_str();
    let l = leaf(path);
    if !SIBLING_LEAVES.contains(&l) {
        return false;
    }
    let parent = parent_prefix(path);
    s.things.iter().any(|other| {
        other.primary_path != path
            && parent_prefix(&other.primary_path) == parent
            && !SIBLING_LEAVES.contains(&leaf(&other.primary_path))
    })
}
