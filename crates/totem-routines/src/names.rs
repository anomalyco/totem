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

pub fn is_home_thing(thing: &ThingRecord) -> bool {
    if !thing.schemas_emitted.is_empty()
        && thing
            .schemas_emitted
            .iter()
            .all(|s| s == "adapter.health@1")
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

