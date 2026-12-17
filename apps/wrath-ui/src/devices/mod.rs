//! Device coverage for Home: what each kind of device shows and how its controls talk to it.
//!
//! - [`model`] maps schemas and retained payloads to a [`model::DeviceView`] (pure).
//! - [`command`] maps a control press to the request the integration accepts (pure).
//! - [`format`] formats readings with their units (pure).
//! - [`ui`] holds the in-flight, failure, confirm and keypad state, and the update logic.
//! - [`demo`] adds one of every device kind to the demo home.

pub mod command;
pub mod history;
pub mod demo;
pub use wrath_routines::format;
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
        path,
        emitted: &thing.schemas_emitted,
        accepted: &thing.schemas_accepted,
        level_override: s.effective_dimmer_level(path).map(f64::from),
        unit: s.devices.unit,
        zone: s.home_zone.as_ref(),
        utc_offset_minutes: s.utc_offset_minutes,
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
    facts.not_answering = not_answering(s, thing);
    facts
}

/// Where an integration says whether it reaches its device, beside the device's own paths.
const CONNECTION_LEAF: &str = "connection";

/// Set when the part of an integration that reaches `thing` says it cannot: since when, when
/// that report is still among the events kept.
fn not_answering<'a>(s: &'a State, thing: &ThingRecord) -> Option<Option<&'a str>> {
    let owner = thing.owner.as_deref()?;
    let connection = s.things.iter().find(|other| {
        other.owner.as_deref() == Some(owner) && leaf(&other.primary_path) == CONNECTION_LEAF
    })?;
    let path = connection.primary_path.as_str();
    let health = s.values.get(&(path.to_owned(), HEALTH_SCHEMA.to_owned()))?;
    if health.get("status").and_then(serde_json::Value::as_str) != Some("disconnected") {
        return None;
    }
    let since = s
        .events
        .iter()
        .rev()
        .find(|e| e.path == path && e.schema == HEALTH_SCHEMA && matches!(e.kind, EventKind::Fact))
        .map(|e| e.timestamp.as_str());
    Some(since)
}

/// How an integration reports whether it reaches its device.
const HEALTH_SCHEMA: &str = "adapter.health@1";

/// The view Home draws for `thing`.
pub fn view_for(s: &State, thing: &ThingRecord) -> DeviceView {
    let name = s.device_name(&thing.primary_path);
    model::device_view(&facts_for(s, thing), &name)
}

/// What the command builder needs about `thing`.
pub fn target_for<'a>(s: &'a State, thing: &'a ThingRecord) -> Target<'a> {
    let facts = facts_for(s, thing);
    Target {
        accepted: &thing.schemas_accepted,
        own: facts.own,
    }
}

/// Parent prefixes that have at least one non-sibling-leaf Thing, for O(log N) sibling-fold checks.
pub(crate) fn sibling_fold_parents(things: &[ThingRecord]) -> std::collections::BTreeSet<String> {
    things
        .iter()
        .filter(|other| !SIBLING_LEAVES.contains(&leaf(&other.primary_path)))
        .map(|other| parent_prefix(&other.primary_path))
        .collect()
}

/// Whether Home folds this Thing into the device it belongs to.
pub(crate) fn is_folded_with_parents(
    thing: &ThingRecord,
    parents: &std::collections::BTreeSet<String>,
) -> bool {
    let path = thing.primary_path.as_str();
    SIBLING_LEAVES.contains(&leaf(path)) && parents.contains(&parent_prefix(path))
}

#[derive(Default)]
pub struct Maintenance {
    pub low: usize,
    pub unavailable: usize,
    pub names: Vec<String>,
}

fn maintenance_flags(view: &DeviceView) -> (bool, bool) {
    let low = view.battery.is_some_and(|b| b.low || b.level.is_some_and(|n| n <= model::LOW_BATTERY_PERCENT));
    (low, !view.operable())
}

pub fn needs_maintenance(s: &State, thing: &ThingRecord) -> bool {
    let (low, unavailable) = maintenance_flags(&view_for(s, thing));
    low || unavailable
}

pub fn maintenance(s: &State) -> Maintenance {
    let mut summary = Maintenance::default();
    for thing in s.things.iter().filter(|t| s.is_home_row(t)) {
        let (low, unavailable) = maintenance_flags(&view_for(s, thing));
        summary.low += usize::from(low);
        summary.unavailable += usize::from(unavailable);
        if (low || unavailable) && summary.names.len() < 3 {
            summary.names.push(s.device_name(&thing.primary_path));
        }
    }
    summary
}
