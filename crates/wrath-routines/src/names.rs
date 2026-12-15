//! How the home names its devices and rooms, from their paths.

use serde_json::Value;

use crate::thing::ThingRecord;

pub fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

/// Turns a routine/scene id into a calm title (`flow-garage-motion` -> `"Garage Motion"`).
pub fn humanise_id(id: &str) -> String {
    let trimmed = id.trim();
    let body = ["flow-", "flow_", "scene-", "scene_", "routine-", "routine_"]
        .iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix))
        .unwrap_or(trimmed);
    let name = human_thing_name(body);
    if name.is_empty() {
        "Routine".to_owned()
    } else {
        name
    }
}

/// Resolves the household room a trigger target belongs to, skipping infrastructure roots.
///
/// Without the home, only the path is known: the room a per-room path shows, or the device's
/// name. [`crate::wire::read_in_home`] uses the room the device is really in.
pub fn room_clause(target: &str) -> Option<String> {
    const INFRA_ROOTS: &[&str] = &[
        "adapters",
        "adapter",
        "astronomy",
        "clock",
        "flow",
        "flows",
        "net",
        "principals",
        "recorder",
        "system",
        "vault",
    ];
    let cleaned = target
        .trim()
        .trim_end_matches("/**")
        .trim_end_matches("/*")
        .trim_end_matches('/');
    if cleaned.is_empty() || cleaned == "/" {
        return None;
    }
    let root = cleaned
        .split('/')
        .nth(1)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if INFRA_ROOTS.contains(&root.as_str()) {
        return None;
    }
    // The room the path itself shows (`/home/<room>/...`, `.../rooms/<room>`), never the name of
    // the integration a device sits under; otherwise the device's own name.
    let label = crate::rooms::suggested_room(None, cleaned)
        .unwrap_or_else(|| human_thing_name(cleaned.rsplit('/').next().unwrap_or(cleaned)));
    if label.is_empty() || label == "Home" {
        None
    } else {
        Some(label)
    }
}

/// Returns the family of a schema name: `lock.request@1` -> `lock.request`.
pub fn schema_family(schema: &str) -> &str {
    schema.split_once('@').map_or(schema, |(family, _)| family)
}

/// The device family a schema belongs to, with request/command suffixes removed:
/// `lock.request@1` -> `lock`, `switch@1` -> `switch`.
pub fn device_family(schema: &str) -> &str {
    let family = schema_family(schema);
    for suffix in [".request", ".command", ".response", ".set"] {
        if let Some(base) = family.strip_suffix(suffix) {
            return base;
        }
    }
    family
}

/// Path segments that name a kind of channel rather than a device (`switch` in
/// `/shelly/kitchen/switch/0`).
const CHANNEL_WORDS: &[&str] = &[
    "switch", "switches", "light", "lights", "cover", "covers", "relay", "relays", "channel",
    "channels", "outlet", "outlets", "plug", "plugs", "socket", "sockets", "input", "inputs",
    "output", "outputs", "port", "ports", "charger", "chargers", "connector", "connectors",
    "zone", "zones", "dimmer", "dimmers",
];

/// Longest channel number read from a path (a channel is never a long run of digits).
const MAX_CHANNEL_DIGITS: usize = 4;

/// A channel of a device: the path of the device it belongs to, that device's name segment
/// and the channel number. `None` unless the path ends in a bare channel number.
pub fn channel_of(path: &str) -> Option<(&str, &str, u32)> {
    let (mut base, leaf) = path.rsplit_once('/')?;
    if leaf.is_empty() || leaf.len() > MAX_CHANNEL_DIGITS || !leaf.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if crate::rooms::suggested_room_path(None, path).as_deref() == Some(path) {
        return None;
    }
    let index: u32 = leaf.parse().ok()?;
    loop {
        let (parent, segment) = base.rsplit_once('/')?;
        if segment.is_empty() {
            return None;
        }
        if !CHANNEL_WORDS.contains(&segment.to_ascii_lowercase().as_str()) {
            return Some((base, segment, index));
        }
        base = parent;
    }
}

/// A button reports presses, not a retained resting state. A battery and
/// identification support do not make it a stateful sensor.
pub fn stateless_button<'a>(schemas: impl Iterator<Item = &'a str>) -> bool {
    let mut button = false;
    for schema in schemas {
        match schema {
            "button@1" => button = true,
            "battery@1" | "name@1" | "availability@1" | "identify.request@1" | "adapter.error@1" => {}
            _ => return false,
        }
    }
    button
}

/// Which paths participate in naming on the hub and in the app, including folded sensors.
/// Scenes are recalled separately. A device that also offers a scene stays a device.
pub fn listed_device<'a>(path: &str, schemas: impl Iterator<Item = &'a str>) -> bool {
    let path = path.to_ascii_lowercase();
    let status_path = path.ends_with("/status");
    let mut scene = false;
    let mut metadata = false;
    let hardware = schemas.map(device_family).any(|family| {
        match family {
            "adapter.health" | "adapter.error" | "clock.tick" | "state" | "command" => {}
            "name" | "availability" | "identify" => metadata = true,
            "scene" => scene = true,
            // Status endpoints describe the integration, unless the same Thing also
            // advertises a device capability (for example a switch named Status).
            other if status_path && matches!(other.rsplit('.').next(), Some("status" | "health" | "availability")) => {}
            _ => return true,
        }
        false
    });
    !matches!(path.split('/').nth(1), Some("adapters" | "clock" | "system" | "principals" | "net"
        | "vault" | "recorder" | "flow" | "flows"))
        && !matches!(path.rsplit('/').nth(1), Some("adapters" | "adapter" | "clock" | "system"
            | "vault" | "recorder" | "flow" | "flows" | "principals" | "net" | "internal"
            | "diagnostics" | "backup" | "update" | "updates" | "automation" | "automations"))
        // A lone metadata report can still update a device in the live directory.
        && (hardware || (metadata && !scene && !status_path))
}

/// Display labels in listing order. Channel numbers, inherited parent labels and
/// collision suffixes are presentation only, never user names or integration names.
pub fn display_names<'a>(
    devices: impl Iterator<Item = (&'a str, Option<&'a str>, &'a str)>,
    layout: &'a crate::rooms::HomeLayout,
) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};

    let mut channels = BTreeMap::new();
    let mut zero_based = BTreeSet::new();
    let mut renamed = BTreeMap::new();
    let entries: Vec<_> = devices.map(|(path, room, own)| {
        let name = crate::rooms::device_name(path, own, layout);
        if name != own && crate::rooms::suggested_room_path(None, path).as_deref() != Some(path) {
            renamed.insert(path, (own, name));
        }
        let channel = channel_of(path);
        if let Some((base, _, index)) = channel {
            *channels.entry((base, name)).or_insert(0) += 1;
            if index == 0 {
                zero_based.insert(base);
            }
        }
        (room, path, own, name, channel)
    }).collect();

    let labels: Vec<_> = entries.iter().map(|&(_, path, own, name, channel)| {
        if let Some((base, _, index)) = channel
            && channels[&(base, name)] > 1
        {
            return format!("{name} {}", index + u32::from(zero_based.contains(base)));
        }
        if own == name
            && let Some(&(was, now)) = path.rmatch_indices('/').find_map(|(i, _)| renamed.get(&path[..i]))
            && let Some(rest) = own.strip_prefix(was)
            && (rest.is_empty() || rest.starts_with(' '))
        {
            return format!("{now}{rest}");
        }
        name.to_owned()
    }).collect();
    let scoped: Vec<_> = entries.iter().zip(&labels)
        .map(|((room, path, ..), name)| (*room, *path, name.as_str()))
        .collect();
    crate::same_name::disambiguate_in_scope(&scoped)
}

/// Returns `true` when `thing` represents a consumer household device/sensor for the Home view.
///
/// Filters out internal adapters, bus/system internals, Home Assistant diagnostic/utility
/// entities (`automation.*`, `update.*`, `tts.*`, `backup.*`, `hassio.*`, `sun.*`, `weather.*`,
/// phone/kiosk telemetry, etc.), and any non-controllable `Unassigned` noise so Home and the
/// ROOMS sidebar stay focused on real household rooms & devices (all paths remain visible under
/// System -> Paths & Schemas).
/// Normalizes brightness `level` values from either `0.0..=1.0` fractional scale
/// or `0..=100` integer percent scale into `[0.0, 1.0]`.
pub fn normalize_brightness_unit(raw: f64) -> f64 {
    if !raw.is_finite() {
        return 0.0;
    }
    if raw > 1.0 {
        (raw / 100.0).clamp(0.0, 1.0)
    } else {
        raw.clamp(0.0, 1.0)
    }
}

/// Read-only context belongs to the whole home, not to an assignable room. It remains
/// in the device directory for routines that check the sun or forecast.
pub fn home_context(thing: &ThingRecord) -> bool {
    thing.schemas_accepted.is_empty()
        && thing.schemas_emitted.iter().any(|s| matches!(s.as_str(), "sun@1" | "weather@1"))
}

pub fn is_home_thing(thing: &ThingRecord) -> bool {
    if home_context(thing) {
        return false;
    }
    // Home also supports generic state-only rows from older integrations.
    let schemas = thing.schemas_emitted.iter().chain(&thing.schemas_accepted);
    if !listed_device(&thing.primary_path, schemas.map(String::as_str))
        && !thing.schemas_emitted.iter().any(|s| s == "state@1")
    {
        return false;
    }
    let lower = thing.primary_path.to_ascii_lowercase();
    const INFRA_PREFIXES: &[&str] = &[
        "/adapters/",
        "/adapters",
        "/clock/",
        "/clock",
        "/system/",
        "/system",
        "/principals/",
        "/principals",
        "/net/",
        "/net",
        "/vault/",
        "/recorder/",
        "/flow/",
        "/flows/",
    ];
    if INFRA_PREFIXES
        .iter()
        .any(|p| lower == *p || (p.ends_with('/') && lower.starts_with(p)))
    {
        return false;
    }

    let parent = parent_prefix(&lower);
    let room_leaf = parent.rsplit('/').next().unwrap_or("");
    const INFRA_ROOMS: &[&str] = &[
        "adapters",
        "adapter",
        "clock",
        "system",
        "vault",
        "recorder",
        "flow",
        "flows",
        "principals",
        "net",
        "internal",
        "diagnostics",
        "hassio",
        "backup",
        "update",
        "updates",
        "tts",
        "automation",
        "automations",
    ];
    if INFRA_ROOMS.contains(&room_leaf) {
        return false;
    }

    let leaf = lower.rsplit('/').next().unwrap_or(lower.as_str());
    const UTILITY_PREFIXES: &[&str] = &[
        "automation.",
        "automation_",
        "update.",
        "update_",
        "tts.",
        "tts_",
        "stt.",
        "stt_",
        "backup.",
        "backup_",
        "hassio.",
        "hassio_",
        "script.",
        "scene.",
        "todo.",
        "zone.",
        "sun.",
        "sun_",
        "weather.",
        "weather_",
        "person.",
        "device_tracker.",
        "conversation.",
        "persistent_notification.",
        "diagnostics.",
        "button.reboot",
        "button.restart",
    ];
    if UTILITY_PREFIXES.iter().any(|p| leaf.starts_with(p)) {
        return false;
    }

    const UTILITY_SEGMENTS: &[&str] = &[
        "/automation/",
        "/automations/",
        "/update/",
        "/updates/",
        "/tts/",
        "/backup/",
        "/hassio/",
        "/vault/",
        "/recorder/",
        "/clock/",
        "/flow/",
    ];
    if UTILITY_SEGMENTS.iter().any(|seg| lower.contains(seg)) {
        return false;
    }

    let controllable = is_controllable_thing(thing);

    // Hide non-controllable Unassigned sensors/diagnostics completely from Home & ROOMS sidebar.
    if room_leaf == "unassigned" && !controllable {
        return false;
    }

    // Filter diagnostic/telemetry sensors (phone battery, SIM, kiosk, geocoded, sun-next, etc.)
    // when the Thing is not controllable.
    if !controllable {
        const DIAGNOSTIC_KEYWORDS: &[&str] = &[
            "battery",
            "kiosk",
            "geocoded",
            "sim_",
            "_sim",
            "sun_next",
            "next_dawn",
            "next_dusk",
            "next_midnight",
            "next_noon",
            "next_rising",
            "next_setting",
            "last_update_trigger",
            "ssid",
            "bssid",
            "storage",
            "uptime",
            "weather",
            "backup",
            "update",
            "tts",
        ];
        if DIAGNOSTIC_KEYWORDS.iter().any(|kw| leaf.contains(kw)) {
            return false;
        }
    }

    true
}

/// Converts `/home/entry/front-lock` -> `"Front Lock"` and strips leading HA domain prefixes
/// (e.g. `light.kitchen_pendants` -> `"Kitchen Pendants"`).
pub fn human_thing_name(path: &str) -> String {
    let raw_leaf = path.rsplit('/').next().unwrap_or(path);
    let leaf = strip_domain_prefix(raw_leaf);
    leaf.split(['-', '_', '.'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn strip_domain_prefix(leaf: &str) -> &str {
    const DOMAIN_PREFIXES: &[&str] = &[
        "light.",
        "switch.",
        "cover.",
        "climate.",
        "sensor.",
        "binary_sensor.",
        "lock.",
        "fan.",
        "media_player.",
        "vacuum.",
        "number.",
        "select.",
        "input_boolean.",
        "input_number.",
    ];
    let lower = leaf.to_ascii_lowercase();
    for prefix in DOMAIN_PREFIXES {
        if lower.starts_with(prefix) && leaf.len() > prefix.len() {
            return &leaf[prefix.len()..];
        }
    }
    leaf
}

/// Converts `/home/living` -> `"Living"`, `/net/webhook` -> `"External"`.
pub fn human_room_name(prefix: &str) -> String {
    if prefix.starts_with("/net") {
        return "External".to_owned();
    }
    let leaf = prefix.rsplit('/').next().unwrap_or(prefix);
    if leaf.is_empty() {
        return "Home".to_owned();
    }
    human_thing_name(leaf)
}

/// Returns the parent directory prefix of a path (`/home/living/ceiling` -> `/home/living`).
pub fn parent_prefix(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => path[..idx].to_owned(),
    }
}

/// Formats a 24-hour clock time as clean 12-hour human copy (`22, 0` -> `"10:00 PM"`).
pub fn format_time_12h(hour: u8, minute: u8) -> String {
    let suffix = if hour < 12 { "AM" } else { "PM" };
    let h12 = match hour % 12 {
        0 => 12,
        n => n,
    };
    format!("{h12}:{minute:02} {suffix}")
}

pub fn lowercase_first(input: &str) -> String {
    let mut chars = input.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_lowercase(), chars.as_str()),
        None => String::new(),
    }
}

/// `"{Room} {Name}"` label for a raw Thing path, or the name alone when the path shows no room.
///
/// Only the path is known here, so the room is the one a per-room path shows
/// ([`crate::rooms::suggested_room`]); the folder of the integration a device sits under is
/// never a room. With the home at hand, [`crate::build::thing_label_in`] gives the room the
/// device is really in.
pub fn thing_label_for_path(path: &str) -> String {
    let name = human_thing_name(path);
    match crate::rooms::suggested_room(None, path) {
        Some(room) => crate::rooms::room_and_name(&room, &name),
        None => name,
    }
}

/// Returns `true` when `thing` accepts at least one controllable consumer device schema.
pub fn is_controllable_thing(thing: &ThingRecord) -> bool {
    thing.schemas_accepted.iter().any(|sc| {
        matches!(
            sc.as_str(),
            "switch@1"
                | "brightness@1"
                | "thermostat@1"
                | "lock@1"
                | "cover@1"
                | "blind@1"
                | "outlet@1"
                | "fan@1"
                | "color@1"
                | "color_temp@1"
                | "media_player@1"
                | "tv.request@1"
                | "vacuum@1"
                | "valve@1"
                | "valve.request@1"
                | "irrigation.control@1"
                | "security_system@1"
                | "security_system.request@1"
                | "alarm.control@1"
                | "printer3d@1"
        )
    })
}

