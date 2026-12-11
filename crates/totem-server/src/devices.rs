//! Pure device model behind `GET /v1/devices` and `GET /v1/rooms`.
//!
//! Turns what the hub already knows — registered Things (path, owner, schemas) and the
//! retained state facts the caller may read — into devices a person recognises: a name, a
//! room, a kind, a one-line summary and a small normalised state map.
//!
//! No I/O, no clock, no randomness: the HTTP handler gathers the inputs (and what the person set,
//! a [`HomeLayout`]) and calls
//! [`derive_devices`] / [`derive_rooms`].
//!
//! Rules this module keeps:
//!
//! - **Unknown is unknown.** A device with no retained state is `available: false` with the
//!   summary `No data`; a missing value is left out of `state`, never filled with a default.
//!   A lock with no `locked` value is never "Unlocked", a cover with no position is never
//!   "Closed", a switch with no `on` is never "Off".
//! - **Names and rooms match the web app.** The name is the title-cased last path segment
//!   (after a leading domain word such as `light.`), unless a retained `name@1` fact
//!   (`{"name": "..."}`) supplies one; a name the person gave the device wins over both. The
//!   room comes from the rule shared with the app ([`totem_routines::rooms`]): where the
//!   person put the device, else the room its integration suggests, else no room. An
//!   integration's name is never a room.
//! - **A channel is named for its device.** A path ending in a bare channel number
//!   (`/shelly/kitchen/switch/0`) takes the name of the device it belongs to (`Kitchen`), and
//!   adds the channel only when that device has several (`Kitchen 1`, `Kitchen 2`).
//! - **The integration is the integration's id** (`shelly`), not the name of one of its
//!   instances (`shelly-kitchen`): an owner is matched against the integrations the hub runs.
//! - **Payload keys come from the integrations' own schemas**, including the older numeric
//!   forms some of them still emit (`current_state`, `target_mode`, `level` in 0..100).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use totem_protocol::{Device, DeviceKind, Room, RoomSource, SchemaName, ThingId, ThingRecord};
use totem_routines::rooms::{self, HomeLayout, Placement};

/// Summary used whenever nothing is known about a device's state.
pub const NO_DATA: &str = "No data";

/// Summary of a device its integration cannot reach.
pub const NOT_ANSWERING: &str = "Not answering";

/// The parts of integrations that cannot reach their device, by the principal that owns the
/// device (`/adapters/wled-cafe-strip`), and since when, in Unix milliseconds.
pub type NotAnswering = BTreeMap<String, i64>;

/// Retained state the caller may read, keyed by Thing then schema family
/// (`switch`, `brightness`, ...; the `@major` suffix is dropped).
pub type RetainedState = BTreeMap<ThingId, BTreeMap<String, Value>>;

/// Path prefixes that hold hub internals rather than devices.
const INTERNAL_PREFIXES: &[&str] = &[
    "/adapters",
    "/clock",
    "/system",
    "/principals",
    "/net",
    "/vault",
    "/recorder",
    "/flow",
    "/flows",
];

/// Parent segments the web app treats as internal rooms.
const INTERNAL_ROOMS: &[&str] = &[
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
    "backup",
    "update",
    "updates",
    "automation",
    "automations",
];

/// Schema families that describe the hub's plumbing, not a device.
const PLUMBING_FAMILIES: &[&str] = &[
    "adapter.health",
    "adapter.error",
    "clock.tick",
    "state",
    "command",
];

/// Leading domain words stripped from a leaf before title-casing (`light.kitchen` -> `Kitchen`).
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

/// Returns the family of a schema name: `lock.request@1` -> `lock.request`.
pub fn schema_family(schema: &str) -> &str {
    schema.split_once('@').map_or(schema, |(family, _)| family)
}

/// The device family a schema belongs to, with request/command suffixes removed:
/// `lock.request@1` -> `lock`, `switch@1` -> `switch`.
fn device_family(schema: &str) -> &str {
    let family = schema_family(schema);
    for suffix in [".request", ".command", ".response", ".set"] {
        if let Some(base) = family.strip_suffix(suffix) {
            return base;
        }
    }
    family
}

/// Title-cases a path segment the way the web app does: `front-door_lock` -> `Front Door Lock`.
pub fn human_name_from_segment(segment: &str) -> String {
    let lower = segment.to_ascii_lowercase();
    let mut leaf = segment;
    for prefix in DOMAIN_PREFIXES {
        if lower.starts_with(prefix) && segment.len() > prefix.len() {
            leaf = &segment[prefix.len()..];
            break;
        }
    }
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

/// Last segment of a path (`/home/kitchen/pendants` -> `pendants`).
fn leaf_segment(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Parent of a path (`/home/kitchen/pendants` -> `/home/kitchen`, `/lamp` -> `/`).
fn parent_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &path[..idx],
    }
}

/// Integration id from a Thing's owner principal (`/adapters/hue/bridge-1` -> `hue`).
pub fn integration_for_owner(owner: Option<&str>) -> String {
    let Some(owner) = owner else {
        return String::new();
    };
    let mut segments = owner.split('/').filter(|s| !s.is_empty());
    match (segments.next(), segments.next()) {
        (Some("adapters"), Some(id)) => id.to_owned(),
        (Some(first), None) => first.to_owned(),
        _ => leaf_segment(owner).to_owned(),
    }
}

/// Integration id for a Thing's owner, matched against the ids of the integrations the hub
/// runs: one instance of an integration (`/adapters/shelly-kitchen`) belongs to its integration
/// (`shelly`), and the longest matching id wins (`homekit_controller` over `homekit`). An id's
/// `_` matches the `-` a principal uses. Without a match the owner's own segment is used.
pub fn integration_id_for_owner(owner: Option<&str>, known: &[String]) -> String {
    let segment = integration_for_owner(owner);
    known
        .iter()
        .filter(|id| {
            let id = id.replace('_', "-");
            !id.is_empty()
                && (segment == id
                    || segment
                        .strip_prefix(id.as_str())
                        .is_some_and(|rest| rest.starts_with('-')))
        })
        .max_by_key(|id| id.len())
        .cloned()
        .unwrap_or(segment)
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
fn channel_of(path: &str) -> Option<(&str, &str, u32)> {
    let leaf = leaf_segment(path);
    if leaf.is_empty() || leaf.len() > MAX_CHANNEL_DIGITS || !leaf.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let index: u32 = leaf.parse().ok()?;
    let mut base = parent_path(path);
    loop {
        let segment = leaf_segment(base);
        if segment.is_empty() {
            return None;
        }
        if !CHANNEL_WORDS.contains(&segment.to_ascii_lowercase().as_str()) {
            return Some((base, segment, index));
        }
        base = parent_path(base);
    }
}

/// The channel numbers each device has among `records`, keyed by the device's path.
fn channels_by_device(records: &[ThingRecord]) -> BTreeMap<String, Vec<u32>> {
    let mut channels: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for record in records.iter().filter(|record| is_device(record)) {
        if let Some((base, _, index)) = channel_of(record.primary_path.as_str()) {
            channels.entry(base.to_owned()).or_default().push(index);
        }
    }
    channels
}

/// Whether a registered Thing should be listed as a device at all.
pub fn is_device(record: &ThingRecord) -> bool {
    let path = record.primary_path.as_str().to_ascii_lowercase();
    if INTERNAL_PREFIXES
        .iter()
        .any(|prefix| path == *prefix || path.starts_with(&format!("{prefix}/")))
    {
        return false;
    }
    if INTERNAL_ROOMS.contains(&leaf_segment(parent_path(&path))) {
        return false;
    }
    all_schemas(record).any(|schema| !PLUMBING_FAMILIES.contains(&device_family(schema)))
}

fn all_schemas(record: &ThingRecord) -> impl Iterator<Item = &str> {
    record
        .schemas_emitted
        .iter()
        .chain(record.schemas_accepted.iter())
        .map(SchemaName::as_str)
}

/// The schema families (without `.request` and like suffixes) that make a device a lock, garage
/// door, cover, valve, the alarm or a 3D printer: what [`derive_kind`] reads them from.
pub const PROTECTED_KIND_FAMILIES: &[&str] = &[
    "security_system",
    "alarm.control",
    "printer3d",
    "lock",
    "lock.state",
    "lock.command",
    "valve",
    "irrigation.status",
    "irrigation.control",
    "cover",
    "door",
    "window",
    "blind",
    "cover.state",
    "cover.command",
];

/// Whether `kind` is one of the protected kinds `docs/security.md` names.
pub fn is_protected_kind(kind: DeviceKind) -> bool {
    matches!(
        kind,
        DeviceKind::Lock
            | DeviceKind::GarageDoor
            | DeviceKind::Cover
            | DeviceKind::Valve
            | DeviceKind::Alarm
            | DeviceKind::Printer
    )
}

/// The schemas of `record` that make it a protected kind of device.
pub fn protected_kind_schemas(record: &ThingRecord) -> impl Iterator<Item = &SchemaName> {
    record
        .schemas_emitted
        .iter()
        .chain(record.schemas_accepted.iter())
        .filter(|schema| PROTECTED_KIND_FAMILIES.contains(&device_family(schema.as_str())))
}

/// Whether `record` is a lock, garage door, cover, valve, the alarm or a printer that its
/// reader may not read what makes it one (`may_receive` says what the reader may read): such a
/// device is never shown to them, not by its battery nor by another everyday reading
/// (`docs/security.md`).
pub fn hidden_protected_kind(record: &ThingRecord, may_receive: impl Fn(&SchemaName) -> bool) -> bool {
    is_protected_kind(derive_kind(record)) && !protected_kind_schemas(record).all(may_receive)
}

/// Derives the kind of a device from its schemas (and, for covers, its name and integration).
pub fn derive_kind(record: &ThingRecord) -> DeviceKind {
    let families: Vec<&str> = all_schemas(record).map(device_family).collect();
    let has = |names: &[&str]| families.iter().any(|f| names.contains(f));
    let has_prefix = |prefix: &str| families.iter().any(|f| f.starts_with(prefix));

    if has(&["security_system", "alarm.control"]) {
        return DeviceKind::Alarm;
    }
    if has_prefix("camera.") || has(&["ptz", "doorbell.ring"]) {
        return DeviceKind::Camera;
    }
    if has(&["vacuum"]) {
        return DeviceKind::Vacuum;
    }
    if has(&["printer3d"]) {
        return DeviceKind::Printer;
    }
    // MQTT reports `lock.state@1` and takes `lock.command.request@1`: a lock all the same.
    if has(&["lock", "lock.state", "lock.command"]) {
        return DeviceKind::Lock;
    }
    if has(&["valve", "irrigation.status", "irrigation.control"]) {
        return DeviceKind::Valve;
    }
    if has(&["cover", "door", "window", "blind", "cover.state", "cover.command"]) {
        let path = record.primary_path.as_str().to_ascii_lowercase();
        let owner = integration_for_owner(record.owner.as_ref().map(|o| o.as_str()));
        if leaf_segment(&path).contains("garage") || owner == "aladdin" {
            return DeviceKind::GarageDoor;
        }
        return DeviceKind::Cover;
    }
    if has(&["thermostat", "heater_cooler", "climate.state", "climate"]) {
        return DeviceKind::Thermostat;
    }
    if has(&[
        "media_player",
        "tv",
        "sonos.status",
        "sonos.control",
        "cast.status",
        "cast.control",
        "appletv.status",
        "appletv.remote",
    ]) {
        return DeviceKind::MediaPlayer;
    }
    if has(&["fan", "air_purifier"]) {
        return DeviceKind::Fan;
    }
    if has(&[
        "brightness",
        "color",
        "color_temp",
        "light.state",
        "light.command",
        "wled.effect",
        "group.light",
    ]) {
        return DeviceKind::Light;
    }
    if has(&["outlet"]) {
        return DeviceKind::Outlet;
    }
    if has(&["switch", "group.switch"]) {
        return DeviceKind::Switch;
    }
    if has(&[
        "smoke",
        "leak",
        "co",
        "co2",
        "motion",
        "contact",
        "occupancy",
        "presence",
        "temperature",
        "humidity",
        "illuminance",
        "pressure",
        "battery",
        "power",
        "energy",
        "air_quality",
        "sensor",
        "binary_sensor",
        "binary_sensor.state",
        "weather",
        "detection",
        "utility.meter",
        "derived.aggregate",
    ]) {
        return DeviceKind::Sensor;
    }
    DeviceKind::Other
}

/// Read access to one device's retained payloads by schema family.
struct Facts<'a> {
    by_family: Option<&'a BTreeMap<String, Value>>,
}

impl<'a> Facts<'a> {
    fn get(&self, family: &str) -> Option<&'a Map<String, Value>> {
        self.by_family?.get(family)?.as_object()
    }

    fn bool(&self, family: &str, key: &str) -> Option<bool> {
        self.get(family)?.get(key)?.as_bool()
    }

    fn num(&self, family: &str, key: &str) -> Option<f64> {
        self.get(family)?.get(key)?.as_f64()
    }

    fn int(&self, family: &str, key: &str) -> Option<i64> {
        self.get(family)?.get(key)?.as_i64()
    }

    fn str(&self, family: &str, key: &str) -> Option<&'a str> {
        self.get(family)?.get(key)?.as_str()
    }

    fn is_empty(&self) -> bool {
        self.by_family.is_none_or(BTreeMap::is_empty)
    }
}

/// A `0..=1` fraction from a value some integrations send as `0..=1` and others as `0..=100`.
fn fraction(raw: f64) -> f64 {
    if raw > 1.0 {
        (raw / 100.0).clamp(0.0, 1.0)
    } else {
        raw.clamp(0.0, 1.0)
    }
}

/// Rounds to two decimals so normalised values serialise cleanly (`0.55`, not `0.5500000001`).
fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn percent_text(fraction: f64) -> String {
    format!("{}%", (fraction * 100.0).round() as i64)
}

/// `21` -> `21`, `21.46` -> `21.5`.
fn number_text(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded.fract() == 0.0 {
        format!("{}", rounded as i64)
    } else {
        format!("{rounded:.1}")
    }
}

/// `armed_home` -> `Armed home`.
fn sentence_word(raw: &str) -> String {
    let spaced = raw.replace(['_', '-'], " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn on_off(on: bool) -> &'static str {
    if on {
        "On"
    } else {
        "Off"
    }
}

/// Builds the normalised state map and the summary parts for one device.
struct Projection {
    state: Map<String, Value>,
    parts: Vec<String>,
}

impl Projection {
    fn new() -> Self {
        Self {
            state: Map::new(),
            parts: Vec::new(),
        }
    }

    fn set(&mut self, key: &str, value: impl Into<Value>) {
        self.state.insert(key.to_owned(), value.into());
    }

    fn part(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !text.is_empty() && !self.parts.contains(&text) {
            self.parts.push(text);
        }
    }
}

/// Switch-like `on` from whichever schema carries it.
fn power_on(facts: &Facts<'_>, families: &[&str]) -> Option<bool> {
    families.iter().find_map(|family| facts.bool(family, "on"))
}

fn project_light(facts: &Facts<'_>, p: &mut Projection) {
    let on = power_on(facts, &["switch", "light.state"]).or_else(|| group_on(facts, "group.light"));
    let level = facts
        .num("brightness", "level")
        .or_else(|| facts.num("light.state", "brightness"))
        .or_else(|| facts.num("group.light", "brightness"))
        .map(fraction);
    if let Some(on) = on {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(level) = level {
        p.set("brightness", round2(level));
        if on != Some(false) {
            p.part(percent_text(level));
        }
    }
    if let Some(kelvin) = facts.num("color_temp", "kelvin") {
        p.set("color_temp_kelvin", kelvin);
    }
    if let Some(hue) = facts.num("color", "hue") {
        p.set("hue", hue);
    }
    if let Some(saturation) = facts.num("color", "saturation") {
        p.set("saturation", saturation);
    }
}

fn project_switch(facts: &Facts<'_>, p: &mut Projection) {
    if let Some(on) = power_on(facts, &["switch", "outlet"]) {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(in_use) = facts.bool("outlet", "in_use") {
        p.set("in_use", in_use);
    }
}

/// Whether a group is on: any member on, once at least one member has reported.
fn group_on(facts: &Facts<'_>, family: &str) -> Option<bool> {
    let members = facts.int(family, "member_count")?;
    let unknown = facts.int(family, "unknown_count").unwrap_or(0);
    facts.bool(family, "any_on").filter(|_| members > unknown)
}

/// The group families a helpers group reports under, most specific first.
const GROUP_FAMILIES: &[&str] = &["group.light", "group.switch", "group.binary_sensor"];

/// A group's combined state: on when any member is on, how many are on when they differ, and
/// how many have not reported. A group whose members have all not reported is not "Off".
fn project_group(facts: &Facts<'_>, p: &mut Projection) {
    let Some(family) = GROUP_FAMILIES.iter().copied().find(|family| facts.get(family).is_some())
    else {
        return;
    };
    let members = facts.int(family, "member_count").unwrap_or(0);
    let on_count = facts.int(family, "on_count").unwrap_or(0);
    let unknown = facts.int(family, "unknown_count").unwrap_or(0);
    let any_on = facts.bool(family, "any_on");
    p.set("member_count", members);
    p.set("on_count", on_count);
    if unknown > 0 {
        p.set("unknown_count", unknown);
    }
    let reported = members - unknown;
    if family != "group.binary_sensor" && !p.state.contains_key("on") {
        if let Some(on) = any_on.filter(|_| reported > 0) {
            p.set("on", on);
            p.part(on_off(on));
        }
    }
    // A sensor group always says how many are on; a switchable one only when they differ.
    let sensors = family == "group.binary_sensor" && reported > 0;
    if sensors || (on_count > 0 && on_count < members) {
        p.part(format!("{on_count} of {members} on"));
    }
    if unknown > 0 {
        p.part(format!("{unknown} of {members} not reporting"));
    }
}

/// Minutes or seconds left, in words: `8 min`, `45 s`.
fn duration_text(secs: f64) -> String {
    let secs = secs.max(0.0);
    if secs >= 60.0 {
        format!("{} min", (secs / 60.0).ceil() as i64)
    } else {
        format!("{} s", secs.ceil() as i64)
    }
}

/// A value with its unit: `42%`, `22 C`, `2.5`.
fn with_unit(value: f64, unit: Option<&str>) -> String {
    match unit.map(str::trim).filter(|u| !u.is_empty()) {
        Some("%") => format!("{}%", number_text(value)),
        Some(unit) => format!("{} {unit}", number_text(value)),
        None => number_text(value),
    }
}

/// The values that live in the hub: numbers, choices, counters, timers, meters and readings
/// combined from other devices.
fn project_helpers(facts: &Facts<'_>, p: &mut Projection) {
    if let Some(value) = facts.num("helper.number", "value") {
        let unit = facts.str("helper.number", "unit");
        p.set("value", value);
        for key in ["min", "max", "step"] {
            if let Some(bound) = facts.num("helper.number", key) {
                p.set(key, bound);
            }
        }
        if let Some(unit) = unit {
            p.set("unit", unit);
        }
        p.part(with_unit(value, unit));
    }
    if let Some(option) = facts.str("helper.select", "option") {
        p.set("option", option);
        if let Some(options) = facts.get("helper.select").and_then(|f| f.get("options")) {
            p.set("options", options.clone());
        }
        p.part(sentence_word(option));
    }
    if let Some(value) = facts.int("helper.counter", "value") {
        p.set("value", value);
        for key in ["min", "max", "step"] {
            if let Some(bound) = facts.int("helper.counter", key) {
                p.set(key, bound);
            }
        }
        p.part(value.to_string());
    }
    if let Some(phase) = facts.str("helper.timer", "state") {
        let remaining = facts.num("helper.timer", "remaining_secs");
        let duration = facts.num("helper.timer", "duration_secs");
        p.set("timer", phase);
        if let Some(remaining) = remaining {
            p.set("remaining_secs", remaining);
        }
        if let Some(duration) = duration {
            p.set("duration_secs", duration);
        }
        match phase {
            "active" => {
                p.part("Running");
                if let Some(remaining) = remaining {
                    p.part(format!("{} left", duration_text(remaining)));
                }
            }
            "paused" => {
                p.part("Paused");
                if let Some(remaining) = remaining {
                    p.part(format!("{} left", duration_text(remaining)));
                }
            }
            other => {
                p.part(sentence_word(other));
                if let Some(duration) = duration {
                    p.part(duration_text(duration));
                }
            }
        }
    }
    if let Some(total) = facts.num("utility.meter", "total") {
        let unit = facts.str("utility.meter", "unit");
        p.set("total", total);
        if let Some(unit) = unit {
            p.set("unit", unit);
        }
        let cycle = facts.str("utility.meter", "cycle");
        if let Some(cycle) = cycle {
            p.set("cycle", cycle);
        }
        let when = match cycle {
            Some("daily") => " today",
            Some("weekly") => " this week",
            Some("monthly") => " this month",
            _ => "",
        };
        p.part(format!("{}{when}", with_unit(total, unit)));
    }
    if facts.get("derived.aggregate").is_some() {
        let unit = facts.str("derived.aggregate", "unit");
        if let Some(unit) = unit {
            p.set("unit", unit);
        }
        for key in ["mean", "min", "max", "sum"] {
            if let Some(value) = facts.num("derived.aggregate", key) {
                p.set(key, value);
            }
        }
        if let Some(count) = facts.int("derived.aggregate", "count") {
            p.set("count", count);
        }
        match facts.num("derived.aggregate", "mean") {
            Some(mean) if facts.int("derived.aggregate", "count").unwrap_or(0) > 0 => {
                p.part(format!("Average {}", with_unit(mean, unit)));
                if let (Some(min), Some(max)) = (
                    facts.num("derived.aggregate", "min"),
                    facts.num("derived.aggregate", "max"),
                ) {
                    if min != max {
                        p.part(format!("{} to {}", with_unit(min, unit), with_unit(max, unit)));
                    }
                }
            }
            _ => p.part("No readings yet"),
        }
    }
}

/// HomeKit lock states: 0 unsecured, 1 secured, 2 jammed, 3 unknown.
fn project_lock(facts: &Facts<'_>, p: &mut Projection) {
    let numeric = facts
        .int("lock", "current_state")
        .or_else(|| facts.int("lock", "state"));
    let word = facts.str("lock", "state").map(str::to_ascii_lowercase);
    let jammed = numeric == Some(2) || word.as_deref() == Some("jammed");
    let reported_unknown = numeric == Some(3) || word.as_deref() == Some("unknown");
    if jammed {
        p.set("jammed", true);
        p.part("Jammed");
        return;
    }
    if reported_unknown {
        return;
    }
    // On its way: still where it was (`locked` says so), and said as moving.
    if let Some(moving) = word.as_deref().filter(|word| matches!(*word, "locking" | "unlocking")) {
        if let Some(locked) = facts.bool("lock", "locked") {
            p.set("locked", locked);
        }
        p.part(sentence_word(moving));
        return;
    }
    let locked = facts.bool("lock", "locked").or(match numeric {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    });
    if let Some(locked) = locked {
        p.set("locked", locked);
        p.part(if locked { "Locked" } else { "Unlocked" });
    } else if let Some(word) = word.as_deref().filter(|w| !w.is_empty()) {
        p.part(sentence_word(word));
    }
}

fn project_cover(facts: &Facts<'_>, p: &mut Projection) {
    let family = ["cover", "blind", "door", "window"]
        .into_iter()
        .find(|family| facts.get(family).is_some());
    let Some(family) = family else {
        return;
    };
    let position = facts.num(family, "position").map(|raw| {
        // `cover@1` and `blind@1` are 0..=1; `door@1` and `window@1` are integer percent.
        if family == "cover" || family == "blind" {
            raw.clamp(0.0, 1.0)
        } else {
            (raw / 100.0).clamp(0.0, 1.0)
        }
    });
    let word = facts
        .str(family, "state")
        .map(str::to_ascii_lowercase)
        .filter(|w| !w.is_empty() && w != "unknown");
    if let Some(position) = position {
        p.set("position", round2(position));
    }
    if let Some(obstructed) = facts.bool(family, "obstructed") {
        p.set("obstructed", obstructed);
    }
    match (word.as_deref(), position) {
        (Some(word), _) if word != "stopped" => {
            p.set("state", word);
            p.part(sentence_word(word));
            if let Some(position) = position.filter(|pos| *pos > 0.0 && *pos < 1.0) {
                p.part(percent_text(position));
            }
        }
        (_, Some(position)) => {
            let derived = if position <= 0.0 { "closed" } else { "open" };
            p.set("state", derived);
            p.part(sentence_word(derived));
            if position > 0.0 && position < 1.0 {
                p.part(percent_text(position));
            }
        }
        (Some(word), None) => {
            p.set("state", word);
            p.part(sentence_word(word));
        }
        (None, None) => {}
    }
    if facts.bool(family, "obstructed") == Some(true) {
        p.part("Obstructed");
    }
}

/// HomeKit heating/cooling modes: 0 off, 1 heat, 2 cool, 3 auto.
fn hap_mode(value: i64) -> Option<&'static str> {
    match value {
        0 => Some("off"),
        1 => Some("heat"),
        2 => Some("cool"),
        3 => Some("auto"),
        _ => None,
    }
}

fn project_thermostat(facts: &Facts<'_>, p: &mut Projection) {
    let family = ["thermostat", "heater_cooler", "climate.state"]
        .into_iter()
        .find(|family| facts.get(family).is_some());
    let target = family.and_then(|f| {
        facts
            .num(f, "target_celsius")
            .or_else(|| facts.num(f, "target_temp"))
    });
    let current = family
        .and_then(|f| {
            facts
                .num(f, "current_celsius")
                .or_else(|| facts.num(f, "current_temp"))
        })
        .or_else(|| facts.num("temperature", "celsius"));
    let mode = family.and_then(|f| {
        facts
            .str(f, "mode")
            .map(str::to_ascii_lowercase)
            .or_else(|| {
                facts
                    .int(f, "target_mode")
                    .and_then(hap_mode)
                    .map(str::to_owned)
            })
    });
    if let Some(mode) = mode.as_deref() {
        p.set("mode", mode);
        p.part(sentence_word(mode));
    }
    if let Some(action) = family.and_then(|f| facts.str(f, "hvac_action")) {
        p.set("action", action);
    }
    if let Some(target) = target {
        p.set("target_celsius", target);
        if mode.as_deref() != Some("off") {
            p.part(format!("{} °C", number_text(target)));
        }
    }
    if let Some(current) = current {
        p.set("current_celsius", current);
        if target.is_none() {
            p.part(format!("{} °C", number_text(current)));
        }
    }
}

fn project_fan(facts: &Facts<'_>, p: &mut Projection) {
    let family = ["fan", "air_purifier"]
        .into_iter()
        .find(|family| facts.get(family).is_some());
    let on = family
        .and_then(|f| facts.bool(f, "on"))
        .or_else(|| facts.bool("switch", "on"));
    if let Some(on) = on {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(speed) = family.and_then(|f| facts.num(f, "speed")).map(fraction) {
        p.set("speed", round2(speed));
        if on != Some(false) {
            p.part(percent_text(speed));
        }
    }
}

fn project_media(facts: &Facts<'_>, p: &mut Projection) {
    if let Some(word) = facts
        .str("media_player", "state")
        .map(str::to_ascii_lowercase)
        .filter(|w| !w.is_empty() && w != "unknown")
    {
        p.set("state", word.as_str());
        p.part(sentence_word(&word));
    } else if let Some(on) = facts.bool("tv", "on") {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(volume) = facts.num("media_player", "volume").map(fraction) {
        p.set("volume", round2(volume));
    }
    if let Some(muted) = facts.bool("media_player", "muted") {
        p.set("muted", muted);
        if muted {
            p.part("Muted");
        }
    }
    if let Some(title) = facts.str("media_player", "title").filter(|t| !t.is_empty()) {
        p.set("title", title);
        p.part(title);
    }
    if let Some(artist) = facts
        .str("media_player", "artist")
        .filter(|a| !a.is_empty())
    {
        p.set("artist", artist);
    }
}

fn project_camera(facts: &Facts<'_>, p: &mut Projection) {
    if let Some(online) = facts.bool("camera.status", "online") {
        p.set("online", online);
        p.part(if online { "Online" } else { "Offline" });
    }
    let motion = facts
        .bool("camera.status", "motion_detected")
        .or_else(|| facts.bool("motion", "detected"));
    if let Some(motion) = motion {
        p.set("motion", motion);
        if motion {
            p.part("Motion");
        }
    }
}

fn project_vacuum(facts: &Facts<'_>, p: &mut Projection) {
    if let Some(word) = facts.str("vacuum", "state").filter(|w| !w.is_empty()) {
        p.set("state", word);
        p.part(sentence_word(word));
    }
    if let Some(error) = facts.str("vacuum", "error_code").filter(|e| !e.is_empty()) {
        p.set("error_code", error);
    }
}

fn project_valve(facts: &Facts<'_>, p: &mut Projection) {
    let active = facts
        .bool("valve", "active")
        .or_else(|| facts.bool("valve", "on"));
    if let Some(active) = active {
        p.set("active", active);
        p.part(if active { "Running" } else { "Off" });
    }
    if let Some(in_use) = facts.bool("valve", "in_use") {
        p.set("in_use", in_use);
    }
    if let Some(remaining) = facts.int("valve", "remaining_duration_secs") {
        p.set("remaining_secs", remaining);
        if active == Some(true) && remaining > 0 {
            p.part(format!("{} min left", (remaining + 59) / 60));
        }
    }
}

fn project_alarm(facts: &Facts<'_>, p: &mut Projection) {
    let Some(word) = facts
        .str("security_system", "state")
        .map(str::to_ascii_lowercase)
        .filter(|w| !w.is_empty() && w != "unknown")
    else {
        return;
    };
    let word = if word == "alarm" {
        "triggered".to_owned()
    } else {
        word
    };
    p.set("state", word.as_str());
    let text = match word.as_str() {
        "disarmed" => "Disarmed".to_owned(),
        "triggered" => "Triggered".to_owned(),
        armed if armed.starts_with("armed_") => {
            format!("Armed {}", armed["armed_".len()..].replace(['_', '-'], " "))
        }
        other => sentence_word(other),
    };
    p.part(text);
    if let Some(target) = facts.str("security_system", "target_state") {
        p.set("target_state", target);
    }
    if let Some(alarm_type) = facts.str("security_system", "alarm_type") {
        p.set("alarm_type", alarm_type);
    }
}

fn project_printer(facts: &Facts<'_>, p: &mut Projection) {
    if let Some(word) = facts.str("printer3d", "state").filter(|w| !w.is_empty()) {
        p.set("state", word);
        p.part(sentence_word(word));
    }
    if let Some(progress) = facts.num("printer3d", "progress_percent").map(fraction) {
        p.set("progress", round2(progress));
        if progress > 0.0 && progress < 1.0 {
            p.part(percent_text(progress));
        }
    }
    if let Some(minutes) = facts.int("printer3d", "remaining_minutes") {
        p.set("remaining_minutes", minutes);
    }
}

/// Readings any device may carry. Hazards come first so a firing alarm leads the summary.
fn project_readings(facts: &Facts<'_>, p: &mut Projection, lead: bool) {
    let hazards = [("smoke", "Smoke"), ("co", "CO"), ("leak", "Leak")];
    let mut any_hazard_known = false;
    let mut detected_any = false;
    for (family, label) in hazards {
        if let Some(detected) = facts.bool(family, "detected") {
            any_hazard_known = true;
            p.set(family, detected);
            if detected {
                detected_any = true;
                p.part(format!("{label} detected"));
            }
        }
    }
    if any_hazard_known {
        p.set("detected", detected_any);
        if !detected_any && lead {
            p.part("Clear");
        }
    }
    if let Some(level) = facts.num("co", "level") {
        p.set("co_ppm", level);
    }
    if let Some(motion) = facts.bool("motion", "detected") {
        p.set("motion", motion);
        if lead {
            p.part(if motion { "Motion" } else { "No motion" });
        }
    }
    let open = facts.bool("contact", "open").or_else(|| {
        facts
            .bool("contact", "contact")
            .map(|in_contact| !in_contact)
    });
    if let Some(open) = open {
        p.set("open", open);
        if lead {
            p.part(if open { "Open" } else { "Closed" });
        }
    }
    if let Some(occupied) = facts.bool("occupancy", "occupied") {
        p.set("occupied", occupied);
        if lead {
            p.part(if occupied { "Occupied" } else { "Clear" });
        }
    }
    if let Some(word) = facts.str("presence", "state").filter(|w| !w.is_empty()) {
        p.set("presence", word);
        if lead {
            p.part(sentence_word(word));
        }
    }
    let temperature = facts
        .num("temperature", "celsius")
        .or_else(|| facts.num("weather", "temperature_c"))
        .or_else(|| facts.num("weather", "temperature_celsius"));
    if let Some(celsius) = temperature {
        p.set("temperature_celsius", celsius);
        if lead {
            p.part(format!("{} °C", number_text(celsius)));
        }
    }
    let humidity = facts
        .num("humidity", "percent")
        .or_else(|| facts.num("weather", "humidity_pct"))
        .or_else(|| facts.num("weather", "humidity_percent"));
    if let Some(percent) = humidity {
        p.set("humidity_percent", percent);
        if lead {
            p.part(format!("{}%", number_text(percent)));
        }
    }
    if let Some(condition) = facts.str("weather", "condition").filter(|c| !c.is_empty()) {
        p.set("condition", condition);
        if lead {
            p.part(sentence_word(condition));
        }
    }
    if let Some(above) = facts.bool("sun", "above_horizon") {
        p.set("above_horizon", above);
        if lead {
            p.part(if above {
                "Above the horizon"
            } else {
                "Below the horizon"
            });
        }
        if let Some(elevation) = facts.num("sun", "elevation") {
            let degrees = elevation.round();
            p.set("elevation_degrees", degrees);
            if lead {
                p.part(format!("{}°", number_text(degrees)));
            }
        }
        // A polar day or night: the sun neither sets nor rises in the next day.
        let today = match facts.str("sun", "today") {
            Some("no_sunset") => Some("no sunset today"),
            Some("no_sunrise") => Some("no sunrise today"),
            _ => None,
        };
        if let Some(today) = today {
            p.set("today", sentence_word(today));
            if lead {
                p.part(today.to_owned());
            }
        }
    }
    if let Some(lux) = facts.num("illuminance", "lux") {
        p.set("illuminance_lux", lux);
        if lead {
            p.part(format!("{} lx", number_text(lux)));
        }
    }
    if let Some(level) = facts.num("co2", "level") {
        p.set("co2_ppm", level);
        if lead {
            p.part(format!("{} ppm CO₂", number_text(level)));
        }
    }
    if let Some(quality) = facts
        .str("air_quality", "quality")
        .filter(|q| !q.is_empty())
    {
        p.set("air_quality", quality);
        if lead {
            p.part(format!("Air {}", quality.to_ascii_lowercase()));
        }
    }
    let watts = facts
        .num("power", "watts")
        .or_else(|| facts.num("energy", "power_watts"));
    if let Some(watts) = watts {
        p.set("power_watts", watts);
        if lead || p.state.contains_key("on") {
            p.part(format!("{} W", number_text(watts)));
        }
    }
    let kwh = facts
        .num("energy", "kwh")
        .or_else(|| facts.num("energy", "energy_kwh"));
    if let Some(kwh) = kwh {
        p.set("energy_kwh", kwh);
        if lead {
            p.part(format!("{} kWh", number_text(kwh)));
        }
    }
    if let Some(level) = facts.num("battery", "level") {
        p.set("battery_percent", level.round());
        let low = facts.bool("battery", "low") == Some(true);
        if low {
            p.set("battery_low", true);
        }
        if lead || low {
            p.part(format!("Battery {}%", level.round() as i64));
        }
    }
}

/// Whether the device itself says it is unreachable.
fn reports_offline(facts: &Facts<'_>) -> bool {
    facts.bool("camera.status", "online") == Some(false)
        || facts
            .str("availability", "status")
            .is_some_and(|status| status.eq_ignore_ascii_case("down"))
}

/// The display name: a retained `name@1` fact wins, then the name of the device a channel
/// belongs to (with the channel when it has several, counted from 1), else the title-cased leaf.
fn display_name(
    record: &ThingRecord,
    facts: &Facts<'_>,
    channels: &BTreeMap<String, Vec<u32>>,
) -> String {
    if let Some(name) = facts
        .str("name", "name")
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        return name.to_owned();
    }
    if let Some((base, segment, index)) = channel_of(record.primary_path.as_str()) {
        let device = human_name_from_segment(segment);
        let siblings = channels.get(base).map(Vec::as_slice).unwrap_or(&[]);
        if siblings.len() <= 1 {
            return device;
        }
        let from_zero = siblings.contains(&0);
        let number = if from_zero { index.saturating_add(1) } else { index };
        return format!("{device} {number}");
    }
    let name = human_name_from_segment(leaf_segment(record.primary_path.as_str()));
    if name.is_empty() {
        record.primary_path.to_string()
    } else {
        name
    }
}

/// Channels of one device that are listed by the same name (a listed device publishes the name
/// it was given on each of its channels) add their number, counted from 1, as channels named
/// for their device do: `Café Strip 1`, `Café Strip 2`. A channel with a name of its own keeps it.
fn number_channels_sharing_a_name(devices: &mut [Device], channels: &BTreeMap<String, Vec<u32>>) {
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for device in devices.iter() {
        if let Some((base, _, _)) = channel_of(device.path.as_str()) {
            *seen.entry((base.to_owned(), device.name.clone())).or_default() += 1;
        }
    }
    for device in devices.iter_mut() {
        let Some((base, _, index)) = channel_of(device.path.as_str()) else {
            continue;
        };
        if seen.get(&(base.to_owned(), device.name.clone())).copied().unwrap_or_default() < 2 {
            continue;
        }
        let from_zero = channels.get(base).is_some_and(|siblings| siblings.contains(&0));
        let number = if from_zero { index.saturating_add(1) } else { index };
        device.name = format!("{} {number}", device.name);
    }
}

/// A part of a device named after it (a robot vacuum's `Robot vacuum Battery` under the robot)
/// follows the name the person gave the device: renamed `Downstairs robot`, the part reads
/// `Downstairs robot Battery`. A part the person named itself keeps its name.
fn follow_renamed_parents(devices: &mut [Device]) {
    let renamed: Vec<(String, String, String)> = devices
        .iter()
        .filter(|device| device.name != device.own_name)
        .map(|device| (format!("{}/", device.path.as_str()), device.own_name.clone(), device.name.clone()))
        .collect();
    for device in devices.iter_mut().filter(|device| device.name == device.own_name) {
        // The nearest renamed device this one is a part of.
        let parent = renamed
            .iter()
            .filter(|(prefix, _, _)| device.path.as_str().starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _, _)| prefix.len());
        if let Some((_, was, now)) = parent {
            if let Some(rest) = device.own_name.strip_prefix(was.as_str()) {
                if rest.is_empty() || rest.starts_with(' ') {
                    device.name = format!("{now}{rest}");
                }
            }
        }
    }
}

/// Separate devices or scenes in the same room (or both in no room) that end up with the same
/// display name are numbered deterministically by path (`"Spot 1"`, `"Spot 2"`), skipping any
/// candidate already taken in that room.
fn disambiguate_same_name_devices(devices: &mut [Device]) {
    let entries: Vec<(Option<&str>, &str, &str)> = devices
        .iter()
        .map(|device| {
            (
                device.room_id.as_deref(),
                device.path.as_str(),
                device.name.as_str(),
            )
        })
        .collect();
    let disambiguated = totem_routines::same_name::disambiguate_in_scope(&entries);
    for (device, next_name) in devices.iter_mut().zip(disambiguated) {
        if device.name != next_name {
            if device.name == device.own_name {
                device.own_name = next_name.clone();
            }
            device.name = next_name;
        }
    }
}

/// Derives one device. `retained` holds the latest retained payload per schema family.
pub fn derive_device(record: &ThingRecord, retained: Option<&BTreeMap<String, Value>>) -> Device {
    let room_names = rooms::extract_room_names(
        retained
            .and_then(|facts| facts.get("name"))
            .and_then(|payload| payload.get("name"))
            .and_then(Value::as_str)
            .map(|name| {
                (
                    record.primary_path.as_str(),
                    record.owner.as_ref().map(|owner| owner.as_str()),
                    name,
                )
            }),
    );
    derive_listed_device(
        record,
        retained,
        None,
        &BTreeMap::new(),
        &[],
        &HomeLayout::EMPTY,
        &room_names,
    )
}

/// Derives one device of a listing: `channels` holds every device's channel numbers,
/// `integrations` the ids of the integrations the hub runs, and `room_names` authoritative
/// UTF-8 room display names collected from room group Things.
fn derive_listed_device(
    record: &ThingRecord,
    retained: Option<&BTreeMap<String, Value>>,
    not_answering_since: Option<i64>,
    channels: &BTreeMap<String, Vec<u32>>,
    integrations: &[String],
    layout: &HomeLayout,
    room_names: &BTreeMap<String, String>,
) -> Device {
    let facts = Facts {
        by_family: retained,
    };
    let kind = derive_kind(record);
    let mut projection = Projection::new();
    match kind {
        DeviceKind::Light => project_light(&facts, &mut projection),
        DeviceKind::Switch | DeviceKind::Outlet => project_switch(&facts, &mut projection),
        DeviceKind::Lock => project_lock(&facts, &mut projection),
        DeviceKind::Cover | DeviceKind::GarageDoor => project_cover(&facts, &mut projection),
        DeviceKind::Thermostat => project_thermostat(&facts, &mut projection),
        DeviceKind::Fan => project_fan(&facts, &mut projection),
        DeviceKind::MediaPlayer => project_media(&facts, &mut projection),
        DeviceKind::Camera => project_camera(&facts, &mut projection),
        DeviceKind::Vacuum => project_vacuum(&facts, &mut projection),
        DeviceKind::Valve => project_valve(&facts, &mut projection),
        DeviceKind::Alarm => project_alarm(&facts, &mut projection),
        DeviceKind::Printer => project_printer(&facts, &mut projection),
        DeviceKind::Sensor | DeviceKind::Other => {}
    }
    project_group(&facts, &mut projection);
    project_helpers(&facts, &mut projection);
    // Sensors lead with their readings; other kinds only add hazards, power and low battery.
    let lead = matches!(kind, DeviceKind::Sensor | DeviceKind::Other);
    project_readings(&facts, &mut projection, lead);

    let offline = reports_offline(&facts);
    let available = !facts.is_empty() && !offline && not_answering_since.is_none();
    // What it said before it stopped answering is not its state now, and nothing it offers can
    // be done until it answers.
    if not_answering_since.is_some() {
        projection.state = Map::new();
    }
    let summary = if not_answering_since.is_some() {
        NOT_ANSWERING.to_owned()
    } else if offline {
        "Offline".to_owned()
    } else if projection.parts.is_empty() {
        NO_DATA.to_owned()
    } else {
        projection.parts.join(", ")
    };

    let mut capabilities: Vec<SchemaName> = record
        .schemas_emitted
        .iter()
        .chain(record.schemas_accepted.iter())
        .cloned()
        .collect();
    capabilities.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    capabilities.dedup();

    let path = record.primary_path.as_str();
    let owner = record.owner.as_ref().map(|o| o.as_str());
    let own_name = display_name(record, &facts, channels);
    let placement = rooms::place_with_room_names(path, owner, layout, room_names);
    Device {
        id: record.thing_id.id,
        path: record.primary_path.clone(),
        name: rooms::device_name(path, &own_name, layout).to_owned(),
        own_name,
        room: placement.room_name().map(str::to_owned),
        room_id: placement.room_id().map(str::to_owned),
        room_source: placement.source.map(wire_source),
        integration: integration_id_for_owner(
            record.owner.as_ref().map(|o| o.as_str()),
            integrations,
        ),
        kind,
        available,
        summary,
        not_answering_since_ms: not_answering_since,
        state: projection.state,
        capabilities,
    }
}

fn wire_source(source: rooms::RoomSource) -> RoomSource {
    match source {
        rooms::RoomSource::Assigned => RoomSource::Assigned,
        rooms::RoomSource::Suggested => RoomSource::Suggested,
    }
}

/// Derives every device among `records`, sorted by room (devices in no room last), then name,
/// then path. `integrations` holds the ids of the integrations the hub runs (see
/// [`integration_id_for_owner`]) and `layout` what the person set.
pub fn derive_devices(
    records: &[ThingRecord],
    retained: &RetainedState,
    not_answering: &NotAnswering,
    integrations: &[String],
    layout: &HomeLayout,
) -> Vec<Device> {
    let channels = channels_by_device(records);
    let room_names = rooms::extract_room_names(records.iter().filter_map(|record| {
        let name = retained
            .get(&record.thing_id)
            .and_then(|facts| facts.get("name"))
            .and_then(|payload| payload.get("name"))
            .and_then(Value::as_str)?;
        Some((
            record.primary_path.as_str(),
            record.owner.as_ref().map(|owner| owner.as_str()),
            name,
        ))
    }));
    let mut devices: Vec<Device> = records
        .iter()
        .filter(|record| is_device(record))
        .map(|record| {
            let owner = record.owner.as_ref().map(|owner| owner.as_str().to_owned());
            derive_listed_device(
                record,
                retained.get(&record.thing_id),
                owner.and_then(|owner| not_answering.get(&owner).copied()),
                &channels,
                integrations,
                layout,
                &room_names,
            )
        })
        .collect();
    number_channels_sharing_a_name(&mut devices, &channels);
    follow_renamed_parents(&mut devices);
    disambiguate_same_name_devices(&mut devices);
    // Rooms and names are compared the way a person reads them, whatever their capitals
    // ("guest WiFi" before "Sun"); the exact text and the path only break ties.
    let folded = |text: Option<&str>| text.map(str::to_lowercase);
    devices.sort_by(|a, b| {
        (
            a.room.is_none(),
            folded(a.room.as_deref()),
            a.name.to_lowercase(),
            a.room.as_deref(),
            a.name.as_str(),
            a.path.as_str(),
        )
            .cmp(&(
                b.room.is_none(),
                folded(b.room.as_deref()),
                b.name.to_lowercase(),
                b.room.as_deref(),
                b.name.as_str(),
                b.path.as_str(),
            ))
    });
    devices
}

/// Where a listed device is, read back from its `room_id`, `room` and `room_source`.
pub fn placement_of(device: &Device) -> Placement {
    Placement {
        room: device
            .room_id
            .as_ref()
            .zip(device.room.as_ref())
            .map(|(id, name)| rooms::LayoutRoom {
                id: id.clone(),
                name: name.clone(),
            }),
        source: device.room_source.map(|source| match source {
            RoomSource::Assigned => rooms::RoomSource::Assigned,
            RoomSource::Suggested => rooms::RoomSource::Suggested,
        }),
    }
}

/// Every room: the person's rooms in the order they were made, empty ones included, then the
/// rooms only `devices` suggest, by name. Counts are of `devices`.
pub fn derive_rooms(devices: &[Device], layout: &HomeLayout) -> Vec<Room> {
    let placements: Vec<Placement> = devices.iter().map(placement_of).collect();
    rooms::list_rooms(layout, &placements)
        .into_iter()
        .map(|room| Room {
            id: room.id,
            name: room.name,
            device_count: room.device_count,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_family_that_makes_a_protected_kind_is_listed() {
        for family in PROTECTED_KIND_FAMILIES {
            let schema = format!("{family}@1");
            let thing = record("/home/hall/thing", &[schema.as_str()], &[], None);
            assert!(is_protected_kind(derive_kind(&thing)), "{family}");
            assert_eq!(protected_kind_schemas(&thing).count(), 1, "{family}");
        }
        let lamp = record("/home/hall/lamp", &["switch@1", "battery@1"], &[], None);
        assert!(!is_protected_kind(derive_kind(&lamp)));
        assert_eq!(protected_kind_schemas(&lamp).count(), 0);
    }

    use super::*;
    use chrono::{TimeZone, Utc};
    use serde_json::json;
    use totem_protocol::{Path, PrincipalId};

    fn record(path: &str, emitted: &[&str], accepted: &[&str], owner: Option<&str>) -> ThingRecord {
        let at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        ThingRecord {
            thing_id: ThingId::mint(),
            primary_path: Path::new(path).unwrap(),
            aliases: Vec::new(),
            schemas_emitted: emitted
                .iter()
                .map(|s| SchemaName::parse(s).unwrap())
                .collect(),
            schemas_accepted: accepted
                .iter()
                .map(|s| SchemaName::parse(s).unwrap())
                .collect(),
            owner: owner.map(|o| PrincipalId::new(o).unwrap()),
            created_at: at,
            mount_timestamps: BTreeMap::new(),
        }
    }

    fn facts(entries: &[(&str, Value)]) -> BTreeMap<String, Value> {
        entries
            .iter()
            .map(|(family, value)| ((*family).to_owned(), value.clone()))
            .collect()
    }

    fn device(rec: &ThingRecord, entries: &[(&str, Value)]) -> Device {
        derive_device(rec, Some(&facts(entries)))
    }

    #[test]
    fn names_rooms_and_integrations_follow_the_path_and_owner() {
        let rec = record(
            "/home/living_room/light.ceiling-lamp",
            &["switch@1"],
            &["switch.request@1"],
            Some("/adapters/hue"),
        );
        let d = derive_device(&rec, None);
        assert_eq!(d.name, "Ceiling Lamp");
        assert_eq!(d.room.as_deref(), Some("Living Room"));
        assert_eq!(d.room_id.as_deref(), Some("living-room"));
        assert_eq!(d.room_source, Some(RoomSource::Suggested));
        assert_eq!(d.own_name, d.name);
        assert_eq!(d.integration, "hue");
        assert_eq!(
            integration_for_owner(Some("/adapters/zigbee/coordinator")),
            "zigbee"
        );
        assert_eq!(integration_for_owner(None), "");
        assert_eq!(derive_device(&record("/lamp", &["switch@1"], &[], None), None).room, None);
    }

    #[test]
    fn a_retained_name_fact_wins_over_the_path() {
        let rec = record("/home/kitchen/x1", &["switch@1", "name@1"], &[], None);
        let d = device(&rec, &[("name", json!({"name": "Island pendants"}))]);
        assert_eq!(d.name, "Island pendants");
    }

    #[test]
    fn no_retained_state_is_unknown_never_off_locked_or_closed() {
        for (path, emitted, kind) in [
            ("/home/hall/lamp", vec!["switch@1"], DeviceKind::Switch),
            ("/home/hall/front-door", vec!["lock@1"], DeviceKind::Lock),
            ("/home/hall/blind", vec!["cover@1"], DeviceKind::Cover),
            ("/home/hall/smoke", vec!["smoke@1"], DeviceKind::Sensor),
            (
                "/home/hall/panel",
                vec!["security_system@1"],
                DeviceKind::Alarm,
            ),
        ] {
            let rec = record(path, &emitted, &[], None);
            let d = derive_device(&rec, None);
            assert_eq!(d.kind, kind, "{path}");
            assert!(!d.available, "{path}");
            assert_eq!(d.summary, NO_DATA, "{path}");
            assert!(d.state.is_empty(), "{path}");
        }
    }

    #[test]
    fn a_lock_without_a_locked_value_is_not_unlocked() {
        let rec = record("/home/hall/front-door", &["lock@1", "battery@1"], &[], None);
        let d = device(&rec, &[("battery", json!({"level": 80}))]);
        assert!(d.available);
        assert!(!d.state.contains_key("locked"));
        assert!(!d.summary.contains("Unlocked"), "{}", d.summary);
        assert_eq!(d.summary, NO_DATA);
        assert_eq!(d.state["battery_percent"], json!(80.0));
    }

    #[test]
    fn locks_read_bool_numeric_and_jammed_states() {
        let rec = record(
            "/home/hall/front-door",
            &["lock@1"],
            &["lock.request@1"],
            None,
        );
        assert_eq!(
            device(&rec, &[("lock", json!({"locked": true, "state": 1}))]).summary,
            "Locked"
        );
        assert_eq!(
            device(
                &rec,
                &[("lock", json!({"locked": false, "current_state": 0}))]
            )
            .summary,
            "Unlocked"
        );
        let jammed = device(&rec, &[("lock", json!({"locked": false, "state": 2}))]);
        assert_eq!(jammed.summary, "Jammed");
        assert_eq!(jammed.state["jammed"], json!(true));
        let unknown = device(&rec, &[("lock", json!({"locked": false, "state": 3}))]);
        assert_eq!(unknown.summary, NO_DATA);
        assert!(!unknown.state.contains_key("locked"));
    }

    #[test]
    fn a_moving_lock_reads_locking_or_unlocking() {
        let rec = record("/homekit/front-door-lock", &["lock@1"], &["lock.request@1"], None);
        let locking = device(
            &rec,
            &[("lock", json!({"locked": false, "current_state": 0, "target_state": 1, "state": "locking"}))],
        );
        assert_eq!(locking.summary, "Locking");
        assert_eq!(locking.state["locked"], json!(false), "still unlocked while it moves");
        let unlocking = device(
            &rec,
            &[("lock", json!({"locked": true, "current_state": 1, "target_state": 0, "state": "unlocking"}))],
        );
        assert_eq!(unlocking.summary, "Unlocking");
    }

    #[test]
    fn lights_report_on_and_brightness_from_either_scale() {
        let rec = record(
            "/home/kitchen/pendants",
            &["switch@1", "brightness@1"],
            &[],
            Some("/adapters/hue"),
        );
        let d = device(
            &rec,
            &[
                ("switch", json!({"on": true})),
                ("brightness", json!({"level": 0.55})),
            ],
        );
        assert_eq!(d.kind, DeviceKind::Light);
        assert_eq!(d.summary, "On, 55%");
        assert_eq!(d.state["on"], json!(true));
        assert_eq!(d.state["brightness"], json!(0.55));
        let percent_scale = device(
            &rec,
            &[
                ("switch", json!({"on": false})),
                ("brightness", json!({"level": 40})),
            ],
        );
        assert_eq!(percent_scale.summary, "Off");
        assert_eq!(percent_scale.state["brightness"], json!(0.4));
    }

    #[test]
    fn hazard_sensors_carry_detected() {
        let smoke = record(
            "/home/hall/smoke-alarm",
            &["smoke@1", "battery@1"],
            &[],
            None,
        );
        let fired = device(&smoke, &[("smoke", json!({"detected": true}))]);
        assert_eq!(fired.kind, DeviceKind::Sensor);
        assert_eq!(fired.state["detected"], json!(true));
        assert_eq!(fired.summary, "Smoke detected");
        let clear = device(
            &smoke,
            &[
                ("smoke", json!({"detected": false})),
                ("battery", json!({"level": 90})),
            ],
        );
        assert_eq!(clear.state["detected"], json!(false));
        assert_eq!(clear.summary, "Clear, Battery 90%");

        let leak = record("/home/utility/leak", &["leak@1"], &[], None);
        assert_eq!(
            device(&leak, &[("leak", json!({"detected": true}))]).summary,
            "Leak detected"
        );
        let co = record("/home/hall/co", &["co@1"], &[], None);
        let co_dev = device(&co, &[("co", json!({"detected": true, "level": 40.0}))]);
        assert_eq!(co_dev.summary, "CO detected");
        assert_eq!(co_dev.state["co_ppm"], json!(40.0));
    }

    #[test]
    fn valves_carry_active_from_irrigation_or_homekit_payloads() {
        let rec = record(
            "/garden/zones/front-lawn",
            &["valve@1"],
            &["valve.request@1"],
            Some("/adapters/irrigation"),
        );
        let irrigation = device(
            &rec,
            &[(
                "valve",
                json!({"active": true, "in_use": true, "valve_type": "irrigation", "remaining_duration_secs": 290}),
            )],
        );
        assert_eq!(irrigation.kind, DeviceKind::Valve);
        assert_eq!(irrigation.state["active"], json!(true));
        assert_eq!(irrigation.summary, "Running, 5 min left");
        let homekit = device(&rec, &[("valve", json!({"on": false, "in_use": false}))]);
        assert_eq!(homekit.state["active"], json!(false));
        assert_eq!(homekit.summary, "Off");
    }

    #[test]
    fn covers_and_garage_doors_use_state_or_position() {
        let blind = record("/home/bedroom/blind", &["blind@1"], &[], None);
        let d = device(
            &blind,
            &[("blind", json!({"position": 0.4, "state": "stopped"}))],
        );
        assert_eq!(d.kind, DeviceKind::Cover);
        assert_eq!(d.summary, "Open, 40%");
        assert_eq!(d.state["position"], json!(0.4));

        let garage = record(
            "/home/garage/garage-door",
            &["cover@1"],
            &["cover.request@1"],
            None,
        );
        let g = device(
            &garage,
            &[("cover", json!({"position": 0.0, "state": "closed"}))],
        );
        assert_eq!(g.kind, DeviceKind::GarageDoor);
        assert_eq!(g.summary, "Closed");
        let by_owner = record(
            "/home/driveway/door-1",
            &["cover@1"],
            &[],
            Some("/adapters/aladdin"),
        );
        assert_eq!(derive_kind(&by_owner), DeviceKind::GarageDoor);
    }

    #[test]
    fn thermostats_read_words_or_homekit_numbers() {
        let rec = record("/home/hall/thermostat", &["thermostat@1"], &[], None);
        let words = device(
            &rec,
            &[(
                "thermostat",
                json!({"mode": "heat", "target_celsius": 21.0, "current_celsius": 19.46}),
            )],
        );
        assert_eq!(words.summary, "Heat, 21 °C");
        assert_eq!(words.state["current_celsius"], json!(19.46));
        let numbers = device(
            &rec,
            &[(
                "thermostat",
                json!({"target_mode": 2, "target_temp": 23.5, "current_temp": 25}),
            )],
        );
        assert_eq!(numbers.summary, "Cool, 23.5 °C");
        assert_eq!(numbers.state["mode"], json!("cool"));
    }

    #[test]
    fn the_sun_reports_where_it_is() {
        let sun = record("/astronomy/sun", &["sun@1", "sun.transition@1"], &[], None);
        let up = device(
            &sun,
            &[(
                "sun",
                json!({"elevation": 34.27, "azimuth": 181.5, "above_horizon": true}),
            )],
        );
        assert_eq!(up.summary, "Above the horizon, 34°");
        assert_eq!(up.state.get("above_horizon"), Some(&json!(true)));
        assert_eq!(up.state.get("elevation_degrees"), Some(&json!(34.0)));
        assert!(up.available);

        let down = device(
            &sun,
            &[(
                "sun",
                json!({"elevation": -12.6, "azimuth": 290.0, "above_horizon": false}),
            )],
        );
        assert_eq!(down.summary, "Below the horizon, -13°");

        // Far enough north or south, the sun can stay up or down all day: said in words.
        let midnight_sun = device(
            &sun,
            &[("sun", json!({"elevation": 22.47, "azimuth": 10.0, "above_horizon": true, "today": "no_sunset"}))],
        );
        assert_eq!(midnight_sun.summary, "Above the horizon, 22°, no sunset today");
        assert_eq!(midnight_sun.state.get("today"), Some(&json!("No sunset today")));
        let polar_night = device(
            &sun,
            &[("sun", json!({"elevation": -22.41, "azimuth": 10.0, "above_horizon": false, "today": "no_sunrise"}))],
        );
        assert_eq!(polar_night.summary, "Below the horizon, -22°, no sunrise today");

        assert_eq!(device(&sun, &[]).summary, NO_DATA);
    }

    #[test]
    fn weather_reports_the_fields_the_weather_integration_sends() {
        let weather = record("/weather/home", &["weather@1"], &[], None);
        assert_eq!(derive_kind(&weather), DeviceKind::Sensor);
        let w = device(
            &weather,
            &[(
                "weather",
                json!({
                    "condition": "cloudy",
                    "temperature_c": 7.3,
                    "humidity_pct": 81.0,
                    "wind_mps": 4.1,
                    "hourly_forecast": []
                }),
            )],
        );
        assert_eq!(w.summary, "7.3 °C, 81%, Cloudy");
        assert_eq!(w.state.get("temperature_celsius"), Some(&json!(7.3)));
        assert_eq!(w.state.get("humidity_percent"), Some(&json!(81.0)));
        assert_eq!(w.state.get("condition"), Some(&json!("cloudy")));
    }

    #[test]
    fn a_device_its_integration_cannot_reach_reads_as_not_answering_since_then() {
        let owner = Some("/adapters/wled-cafe-strip");
        let strip = record("/wled/cafe-strip/strip", &["switch@1", "name@1"], &["switch@1"], owner);
        let health = record("/wled/cafe-strip/connection", &["adapter.health@1"], &[], owner);
        let other = record("/wled/desk/strip", &["switch@1"], &["switch@1"], Some("/adapters/wled-desk"));
        let mut retained = RetainedState::new();
        retained.insert(
            strip.thing_id,
            facts(&[("switch", json!({"on": true})), ("name", json!({"name": "Café Strip"}))]),
        );
        retained.insert(other.thing_id, facts(&[("switch", json!({"on": true}))]));
        let since = 1_796_300_000_000;
        let mut not_answering = NotAnswering::new();
        not_answering.insert("/adapters/wled-cafe-strip".to_string(), since);

        let devices = derive_devices(
            &[strip, health, other],
            &retained,
            &not_answering,
            &[],
            &HomeLayout::EMPTY,
        );
        assert_eq!(devices.len(), 2, "how the hub reaches a device is not a device: {devices:?}");
        let cafe = devices.iter().find(|d| d.name == "Café Strip").expect("listed by its name");
        assert!(!cafe.available, "its controls are not offered");
        assert_eq!(cafe.summary, NOT_ANSWERING);
        assert_eq!(cafe.not_answering_since_ms, Some(since));
        assert!(cafe.state.is_empty(), "what it said before it stopped answering is not its state now");
        let desk = devices.iter().find(|d| d.path.as_str() == "/wled/desk/strip").expect("listed");
        assert!(desk.available);
        assert_eq!(desk.not_answering_since_ms, None);
    }

    #[test]
    fn every_other_kind_has_a_summary() {
        let fan = record("/home/bedroom/fan", &["fan@1"], &[], None);
        assert_eq!(
            device(&fan, &[("fan", json!({"on": true, "speed": 40}))]).summary,
            "On, 40%"
        );

        let outlet = record("/home/office/desk", &["outlet@1", "power@1"], &[], None);
        let o = device(
            &outlet,
            &[
                ("outlet", json!({"on": true, "in_use": true})),
                ("power", json!({"watts": 12.4})),
            ],
        );
        assert_eq!(o.kind, DeviceKind::Outlet);
        assert_eq!(o.summary, "On, 12.4 W");

        let media = record("/home/living/speaker", &["media_player@1"], &[], None);
        let m = device(
            &media,
            &[(
                "media_player",
                json!({"state": "playing", "volume": 35, "muted": false, "title": "Morning"}),
            )],
        );
        assert_eq!(m.kind, DeviceKind::MediaPlayer);
        assert_eq!(m.summary, "Playing, Morning");
        assert_eq!(m.state["volume"], json!(0.35));

        let camera = record("/home/porch/camera", &["camera.status@1"], &[], None);
        let offline = device(
            &camera,
            &[(
                "camera.status",
                json!({"online": false, "updated_at": "2026-01-01T00:00:00Z"}),
            )],
        );
        assert_eq!(offline.kind, DeviceKind::Camera);
        assert!(!offline.available);
        assert_eq!(offline.summary, "Offline");

        let vacuum = record("/home/hall/vacuum", &["vacuum@1", "battery@1"], &[], None);
        let v = device(
            &vacuum,
            &[
                ("vacuum", json!({"state": "cleaning"})),
                ("battery", json!({"level": 15, "low": true})),
            ],
        );
        assert_eq!(v.summary, "Cleaning, Battery 15%");

        let alarm = record("/home/hall/panel", &["security_system@1"], &[], None);
        assert_eq!(
            device(
                &alarm,
                &[(
                    "security_system",
                    json!({"state": "armed_away", "mode": "away"})
                )]
            )
            .summary,
            "Armed away"
        );
        assert_eq!(
            device(&alarm, &[("security_system", json!({"state": "alarm"}))]).summary,
            "Triggered"
        );

        let printer = record("/workshop/printer", &["printer3d@1"], &[], None);
        let p = device(
            &printer,
            &[(
                "printer3d",
                json!({"state": "printing", "progress_percent": 42}),
            )],
        );
        assert_eq!(p.kind, DeviceKind::Printer);
        assert_eq!(p.summary, "Printing, 42%");

        let climate = record(
            "/home/hall/climate",
            &["temperature@1", "humidity@1"],
            &[],
            None,
        );
        assert_eq!(
            device(
                &climate,
                &[
                    ("temperature", json!({"celsius": 21.46})),
                    ("humidity", json!({"percent": 45}))
                ]
            )
            .summary,
            "21.5 °C, 45%"
        );
        let contact = record("/home/hall/window-sensor", &["contact@1"], &[], None);
        assert_eq!(
            device(
                &contact,
                &[("contact", json!({"contact": true, "open": false}))]
            )
            .summary,
            "Closed"
        );
        let gadget = record("/home/hall/gadget", &["gadget.status@1"], &[], None);
        assert_eq!(derive_kind(&gadget), DeviceKind::Other);
    }

    #[test]
    fn every_helper_kind_reads_its_value_in_words_and_units() {
        let owner = Some("/adapters/helpers");
        let number = record("/helpers/volume", &["helper.number@1", "name@1"], &["helper.number.request@1"], owner);
        let n = device(&number, &[("helper.number", json!({"value": 42.0, "min": 0.0, "max": 100.0, "step": 1.0, "unit": "%"}))]);
        assert!(n.available);
        assert_eq!(n.summary, "42%");
        assert_eq!(n.state["value"], json!(42.0));
        assert_eq!((n.state["min"].clone(), n.state["max"].clone(), n.state["step"].clone()), (json!(0.0), json!(100.0), json!(1.0)));
        assert_eq!(n.state["unit"], json!("%"));
        let temp = device(&number, &[("helper.number", json!({"value": 22.0, "min": 10.0, "max": 30.0, "step": 0.5, "unit": "C"}))]);
        assert_eq!(temp.summary, "22 C");
        let bare = device(&number, &[("helper.number", json!({"value": 2.5, "min": 0.0, "max": 5.0, "step": 0.5}))]);
        assert_eq!(bare.summary, "2.5");

        let select = record("/helpers/house-mode", &["helper.select@1"], &["helper.select.request@1"], owner);
        let s = device(&select, &[("helper.select", json!({"option": "away", "options": ["home", "away", "night"]}))]);
        assert_eq!(s.summary, "Away");
        assert_eq!(s.state["option"], json!("away"));
        assert_eq!(s.state["options"], json!(["home", "away", "night"]));

        let counter = record("/helpers/visits", &["helper.counter@1"], &["helper.counter.request@1"], owner);
        let c = device(&counter, &[("helper.counter", json!({"value": 3, "step": 1, "min": 0, "max": 10}))]);
        assert_eq!(c.summary, "3");
        assert_eq!(c.state["value"], json!(3));
        assert_eq!(c.state["max"], json!(10));

        let timer = record("/helpers/tea", &["helper.timer@1", "timer.finished@1"], &["helper.timer.request@1"], owner);
        let idle = device(&timer, &[("helper.timer", json!({"state": "idle", "duration_secs": 180.0, "remaining_secs": 180.0, "elapsed_secs": 0.0}))]);
        assert_eq!(idle.summary, "Idle, 3 min");
        assert_eq!(idle.state["timer"], json!("idle"));
        let running = device(&timer, &[("helper.timer", json!({"state": "active", "duration_secs": 600.0, "remaining_secs": 423.0, "elapsed_secs": 177.0}))]);
        assert_eq!(running.summary, "Running, 8 min left");
        assert_eq!(running.state["remaining_secs"], json!(423.0));
        let paused = device(&timer, &[("helper.timer", json!({"state": "paused", "duration_secs": 60.0, "remaining_secs": 45.0, "elapsed_secs": 15.0}))]);
        assert_eq!(paused.summary, "Paused, 45 s left");

        let group = record("/helpers/all-switches", &["group.switch@1"], &["switch@1"], owner);
        let mixed = device(&group, &[("group.switch", json!({"any_on": true, "all_on": false, "on_count": 1, "member_count": 2, "unknown_count": 0}))]);
        assert_eq!(mixed.kind, DeviceKind::Switch);
        assert_eq!(mixed.summary, "On, 1 of 2 on");
        assert_eq!(mixed.state["on"], json!(true));
        assert_eq!(mixed.state["on_count"], json!(1));
        let all_off = device(&group, &[("group.switch", json!({"any_on": false, "all_on": false, "on_count": 0, "member_count": 2, "unknown_count": 0}))]);
        assert_eq!(all_off.summary, "Off");
        let unknown = device(&group, &[("group.switch", json!({"any_on": false, "all_on": false, "on_count": 0, "member_count": 2, "unknown_count": 2}))]);
        assert_eq!(unknown.summary, "2 of 2 not reporting");
        assert!(!unknown.state.contains_key("on"));

        let lights = record("/helpers/downstairs", &["group.light@1"], &["switch@1", "brightness@1"], owner);
        let l = device(&lights, &[("group.light", json!({"any_on": true, "all_on": true, "on_count": 3, "member_count": 3, "unknown_count": 0, "brightness": 0.5}))]);
        assert_eq!(l.summary, "On, 50%");

        let sensors = record("/helpers/doors", &["group.binary_sensor@1"], &[], owner);
        let b = device(&sensors, &[("group.binary_sensor", json!({"any_on": true, "all_on": false, "on_count": 1, "member_count": 3, "unknown_count": 0}))]);
        assert_eq!(b.summary, "1 of 3 on");

        let meter = record("/helpers/kitchen-energy", &["utility.meter@1"], &["utility.meter.request@1"], owner);
        let m = device(&meter, &[("utility.meter", json!({"total": 3.25, "unit": "kWh", "cycle": "daily", "cycle_start": "2026-01-01T00:00:00Z", "cycle_end": "2026-01-02T00:00:00Z", "resets": 0, "samples": 4}))]);
        assert_eq!(m.kind, DeviceKind::Sensor);
        assert_eq!(m.summary, "3.3 kWh today");
        assert_eq!(m.state["total"], json!(3.25));
        assert_eq!(m.state["cycle"], json!("daily"));

        let aggregate = record("/helpers/summary", &["derived.aggregate@1"], &[], owner);
        let a = device(&aggregate, &[("derived.aggregate", json!({"count": 2, "sum": 102.0, "min": 25.0, "max": 77.0, "mean": 51.0, "unit": "%", "sources": {}}))]);
        assert_eq!(a.kind, DeviceKind::Sensor);
        assert_eq!(a.summary, "Average 51%, 25% to 77%");
        assert_eq!(a.state["mean"], json!(51.0));
        let empty = device(&aggregate, &[("derived.aggregate", json!({"count": 0, "sum": 0.0, "sources": {}}))]);
        assert_eq!(empty.summary, "No readings yet");
    }

    #[test]
    fn hub_internals_are_not_devices() {
        assert!(!is_device(&record(
            "/system/integrations/hue",
            &["integration.status@1"],
            &[],
            None
        )));
        assert!(!is_device(&record(
            "/adapters/hue/bridge",
            &["switch@1"],
            &[],
            None
        )));
        assert!(!is_device(&record(
            "/simulated/house",
            &["adapter.health@1"],
            &[],
            None
        )));
        assert!(!is_device(&record(
            "/home/diagnostics/uptime",
            &["sensor@1"],
            &[],
            None
        )));
        assert!(is_device(&record(
            "/home/kitchen/pendants",
            &["switch@1"],
            &[],
            None
        )));
    }

    #[test]
    fn a_part_named_after_its_device_follows_the_name_the_person_gave_the_device() {
        let robot = record("/vacuum/downstairs/robot", &["vacuum@1"], &[], None);
        let battery = record("/vacuum/downstairs/robot/battery", &["battery@1"], &[], None);
        let mut retained = RetainedState::new();
        retained.insert(robot.thing_id, facts(&[("name", json!({"name": "Robot vacuum"}))]));
        retained.insert(battery.thing_id, facts(&[("name", json!({"name": "Robot vacuum Battery"}))]));
        let mut layout = HomeLayout::default();
        layout.device_names.insert("/vacuum/downstairs/robot".into(), "Downstairs robot".into());
        let devices = derive_devices(&[robot, battery], &retained, &NotAnswering::new(), &[], &layout);
        let mut names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["Downstairs robot", "Downstairs robot Battery"]);
    }

    #[test]
    fn devices_and_rooms_are_sorted_and_counted() {
        let a = record("/home/kitchen/pendants", &["switch@1"], &[], None);
        let b = record("/home/bedroom/lamp", &["switch@1"], &[], None);
        let c = record("/other/kitchen/kettle", &["switch@1"], &[], None);
        let internal = record("/system/bus", &["grant.ask@1"], &[], None);
        let mut retained = RetainedState::new();
        retained.insert(a.thing_id, facts(&[("switch", json!({"on": true}))]));
        let devices = derive_devices(&[a, b, c, internal], &retained, &NotAnswering::new(), &[], &HomeLayout::EMPTY);
        let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        // Devices in no room come last.
        assert_eq!(names, ["Lamp", "Pendants", "Kettle"]);
        let rooms = derive_rooms(&devices, &HomeLayout::EMPTY);
        assert_eq!(
            rooms
                .iter()
                .map(|r| (r.id.as_str(), r.device_count))
                .collect::<Vec<_>>(),
            [("bedroom", 1), ("kitchen", 1)]
        );
    }

    #[test]
    fn devices_are_sorted_by_name_whatever_their_capitals() {
        let sun = record("/astronomy/sun", &["sun@1"], &[], Some("/adapters/sun"));
        let guest = record("/helpers/guest-mode", &["switch@1", "name@1"], &[], Some("/adapters/helpers"));
        let porch = record("/helpers/porch-light", &["switch@1"], &[], Some("/adapters/helpers"));
        let mut retained = RetainedState::new();
        retained.insert(guest.thing_id, facts(&[("name", json!({"name": "guest WiFi"}))]));
        let devices = derive_devices(&[sun, guest, porch], &retained, &NotAnswering::new(), &[], &HomeLayout::EMPTY);
        let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["guest WiFi", "Porch Light", "Sun"]);
    }

    #[test]
    fn an_integrations_own_root_is_never_a_room() {
        for (path, owner) in [
            ("/helpers/guest-mode", "/adapters/helpers"),
            ("/astronomy/sun", "/adapters/sun"),
            ("/weather/home", "/adapters/weather"),
        ] {
            let rec = record(path, &["switch@1"], &[], Some(owner));
            let d = derive_device(&rec, None);
            assert_eq!((d.room, d.room_id, d.room_source), (None, None, None), "{path}");
        }
    }

    #[test]
    fn what_the_person_set_wins_and_empty_rooms_are_listed() {
        use totem_routines::rooms::LayoutRoom;
        let plug = record("/shelly/kitchen-plug", &["switch@1"], &[], Some("/adapters/shelly"));
        let helper = record("/helpers/guest-mode", &["switch@1"], &[], Some("/adapters/helpers"));
        let lamp = record("/ha/den/light.lamp", &["switch@1"], &[], Some("/adapters/ha-bridge"));
        let mut layout = HomeLayout {
            rooms: vec![
                LayoutRoom { id: "kitchen".into(), name: "Kitchen".into() },
                LayoutRoom { id: "attic".into(), name: "Attic".into() },
            ],
            ..HomeLayout::default()
        };
        layout.device_rooms.insert("/shelly/kitchen-plug".into(), Some("kitchen".into()));
        layout.device_rooms.insert("/ha/den/light.lamp".into(), None);
        layout.device_names.insert("/helpers/guest-mode".into(), "Guest mode".into());
        let devices = derive_devices(&[plug, helper, lamp], &RetainedState::new(), &NotAnswering::new(), &[], &layout);
        let by_path = |path: &str| devices.iter().find(|d| d.path.as_str() == path).unwrap();

        let plug = by_path("/shelly/kitchen-plug");
        assert_eq!(plug.room.as_deref(), Some("Kitchen"));
        assert_eq!(plug.room_source, Some(RoomSource::Assigned));
        let helper = by_path("/helpers/guest-mode");
        assert_eq!((helper.name.as_str(), helper.own_name.as_str()), ("Guest mode", "Guest Mode"));
        assert_eq!(helper.room, None);
        let lamp = by_path("/ha/den/light.lamp");
        assert_eq!((lamp.room.as_deref(), lamp.room_source), (None, Some(RoomSource::Assigned)));

        let rooms = derive_rooms(&devices, &layout);
        assert_eq!(
            rooms.iter().map(|r| (r.name.as_str(), r.device_count)).collect::<Vec<_>>(),
            [("Kitchen", 1), ("Attic", 0)]
        );
    }

    #[test]
    fn an_instance_of_an_integration_lists_the_integration_id() {
        let known: Vec<String> = ["shelly", "homekit", "homekit_controller", "ha_bridge", "hue"]
            .iter()
            .map(|id| id.to_string())
            .collect();
        for (owner, expected) in [
            ("/adapters/shelly-kitchen", "shelly"),
            ("/adapters/shelly", "shelly"),
            ("/adapters/homekit-controller-door", "homekit_controller"),
            ("/adapters/homekit", "homekit"),
            ("/adapters/ha-bridge", "ha_bridge"),
            ("/adapters/hue/bridge-1", "hue"),
            ("/adapters/shellyx", "shellyx"),
            ("/adapters/sonos-den", "sonos-den"),
        ] {
            assert_eq!(integration_id_for_owner(Some(owner), &known), expected, "{owner}");
        }
        assert_eq!(integration_id_for_owner(None, &known), "");
    }

    #[test]
    fn a_channel_takes_its_device_name_and_the_channel_only_when_there_are_several() {
        let one = record("/shelly/kitchen/switch/0", &["switch@1"], &["switch@1"], Some("/adapters/shelly-kitchen"));
        let two_a = record("/shelly/porch/switch/0", &["switch@1"], &["switch@1"], Some("/adapters/shelly-porch"));
        let two_b = record("/shelly/porch/switch/1", &["switch@1"], &["switch@1"], Some("/adapters/shelly-porch"));
        let ev = record("/ev/garage-charger/charger/1", &["ev.status@1"], &[], Some("/adapters/ev-garage-charger"));
        let ev2 = record("/ev/garage-charger/charger/2", &["ev.status@1"], &[], Some("/adapters/ev-garage-charger"));
        let named = record("/shelly/hall/light/0", &["switch@1"], &["switch@1"], Some("/adapters/shelly-hall"));
        let named_b = record("/shelly/hall/light/1", &["switch@1"], &["switch@1"], Some("/adapters/shelly-hall"));
        let mut retained: RetainedState = BTreeMap::new();
        retained
            .entry(named.thing_id)
            .or_default()
            .insert("name".to_owned(), json!({ "name": "Stair light" }));
        let known = vec!["shelly".to_string(), "ev".to_string()];
        let devices = derive_devices(
            &[one.clone(), two_a.clone(), two_b.clone(), ev.clone(), ev2.clone(), named.clone(), named_b.clone()],
            &retained,
            &NotAnswering::new(),
            &known,
            &HomeLayout::EMPTY,
        );
        let name_of = |rec: &ThingRecord| {
            devices
                .iter()
                .find(|device| device.path == rec.primary_path)
                .map(|device| (device.name.clone(), device.integration.clone()))
                .unwrap()
        };
        assert_eq!(name_of(&one), ("Kitchen".to_string(), "shelly".to_string()));
        assert_eq!(name_of(&two_a).0, "Porch 1");
        assert_eq!(name_of(&two_b).0, "Porch 2");
        // Channels already counted from 1 keep their numbers.
        assert_eq!(name_of(&ev), ("Garage Charger 1".to_string(), "ev".to_string()));
        assert_eq!(name_of(&ev2).0, "Garage Charger 2");
        // A name the device reports still wins.
        assert_eq!(name_of(&named).0, "Stair light");
        assert_eq!(name_of(&named_b).0, "Hall 2");
        // A listed device publishes the name it was given on each channel: the channels add
        // their numbers, so each reads differently.
        let typed_a = record("/shelly/cafe-strip/switch/0", &["switch@1"], &["switch@1"], Some("/adapters/shelly-cafe-strip"));
        let typed_b = record("/shelly/cafe-strip/switch/1", &["switch@1"], &["switch@1"], Some("/adapters/shelly-cafe-strip"));
        let mut retained: RetainedState = BTreeMap::new();
        for rec in [&typed_a, &typed_b] {
            retained.entry(rec.thing_id).or_default().insert("name".to_owned(), json!({ "name": "Café Strip" }));
        }
        let typed = derive_devices(&[typed_a.clone(), typed_b.clone()], &retained, &NotAnswering::new(), &known, &HomeLayout::EMPTY);
        let names: Vec<&str> = typed.iter().map(|device| device.name.as_str()).collect();
        assert_eq!(names, ["Café Strip 1", "Café Strip 2"]);
        let single = derive_devices(std::slice::from_ref(&typed_a), &retained, &NotAnswering::new(), &known, &HomeLayout::EMPTY);
        assert_eq!(single[0].name, "Café Strip");
        // Paths that do not end in a channel number keep their own name.
        let lamp = record("/home/den/lamp", &["switch@1"], &["switch@1"], None);
        assert_eq!(derive_device(&lamp, None).name, "Lamp");
        assert_eq!(channel_of("/home/den/12345"), None);
        assert_eq!(channel_of("/switch/0"), None);
    }

    #[test]
    fn hue_room_group_name_fact_displays_non_ascii_room_verbatim_in_devices_and_rooms() {
        let room_group = record(
            "/hue/rooms/g-strum",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        let light = record(
            "/hue/rooms/g-strum/taklampa",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        let mut retained = RetainedState::new();
        retained.insert(
            room_group.thing_id,
            facts(&[
                ("switch", json!({ "on": true })),
                ("name", json!({ "name": "Gästrum" })),
            ]),
        );
        retained.insert(
            light.thing_id,
            facts(&[
                ("switch", json!({ "on": true })),
                ("name", json!({ "name": "Taklampa" })),
            ]),
        );

        let devices = derive_devices(
            &[room_group, light],
            &retained,
            &NotAnswering::new(),
            &["hue".to_string()],
            &HomeLayout::EMPTY,
        );
        let lamp = devices
            .iter()
            .find(|d| d.path.as_str() == "/hue/rooms/g-strum/taklampa")
            .expect("light listed");
        assert_eq!(lamp.room.as_deref(), Some("Gästrum"));
        assert_eq!(lamp.room_id.as_deref(), Some("g-strum"));
        assert_eq!(lamp.name, "Taklampa");

        let group = devices
            .iter()
            .find(|d| d.path.as_str() == "/hue/rooms/g-strum")
            .expect("room group listed");
        assert_eq!(group.room.as_deref(), Some("Gästrum"));
        assert_eq!(group.room_id.as_deref(), Some("g-strum"));
        assert_eq!(group.name, "Gästrum");

        let rooms = derive_rooms(&devices, &HomeLayout::EMPTY);
        assert_eq!(
            rooms
                .iter()
                .map(|r| (r.id.as_str(), r.name.as_str(), r.device_count))
                .collect::<Vec<_>>(),
            vec![("g-strum", "Gästrum", 2)]
        );
    }

    #[test]
    fn hue_room_scenes_belong_to_utf8_room_and_duplicate_names_disambiguate_deterministically() {
        let room_gastrum = record(
            "/hue/rooms/g-strum",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        let room_kok = record(
            "/hue/rooms/k-k",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        let scene_gastrum = record(
            "/hue/rooms/g-strum/scenes/dimrad",
            &["switch@1", "name@1"],
            &["switch@1"],
            Some("/adapters/hue"),
        );
        let scene_kok = record(
            "/hue/rooms/k-k/scenes/dimrad",
            &["switch@1", "name@1"],
            &["switch@1"],
            Some("/adapters/hue"),
        );
        // Two separate lights in the same room with identical display names.
        let spot_a = record(
            "/hue/rooms/g-strum/spot",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        let spot_b = record(
            "/hue/rooms/g-strum/spot-a1b2c3",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        // Existing "Spot 2" in the same room forces secondary-collision avoidance.
        let spot_existing = record(
            "/hue/rooms/g-strum/spot-2",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        // Two separate ungrouped devices with identical display names.
        let no_room_a = record(
            "/hue/scenes/dimrad",
            &["switch@1", "name@1"],
            &["switch@1"],
            Some("/adapters/hue"),
        );
        let no_room_b = record(
            "/hue/scenes/dimrad-c71235",
            &["switch@1", "name@1"],
            &["switch@1"],
            Some("/adapters/hue"),
        );

        let mut retained = RetainedState::new();
        retained.insert(room_gastrum.thing_id, facts(&[("name", json!({ "name": "Gästrum" }))]));
        retained.insert(room_kok.thing_id, facts(&[("name", json!({ "name": "Kök" }))]));
        retained.insert(scene_gastrum.thing_id, facts(&[("name", json!({ "name": "Dimrad" }))]));
        retained.insert(scene_kok.thing_id, facts(&[("name", json!({ "name": "Dimrad" }))]));
        retained.insert(spot_a.thing_id, facts(&[("name", json!({ "name": "Spot" }))]));
        retained.insert(spot_b.thing_id, facts(&[("name", json!({ "name": "Spot" }))]));
        retained.insert(spot_existing.thing_id, facts(&[("name", json!({ "name": "Spot 2" }))]));
        retained.insert(no_room_a.thing_id, facts(&[("name", json!({ "name": "Dimrad" }))]));
        retained.insert(no_room_b.thing_id, facts(&[("name", json!({ "name": "Dimrad" }))]));

        let devices = derive_devices(
            &[
                room_gastrum,
                room_kok,
                scene_gastrum,
                scene_kok,
                spot_b,
                spot_a,
                spot_existing,
                no_room_b,
                no_room_a,
            ],
            &retained,
            &NotAnswering::new(),
            &["hue".to_string()],
            &HomeLayout::EMPTY,
        );
        let by_path = |path: &str| devices.iter().find(|d| d.path.as_str() == path).unwrap();

        // Room scenes belong to their real UTF-8 rooms and keep "Dimrad" (distinct rooms).
        let gs = by_path("/hue/rooms/g-strum/scenes/dimrad");
        assert_eq!(gs.room.as_deref(), Some("Gästrum"));
        assert_eq!(gs.name, "Dimrad");
        let ks = by_path("/hue/rooms/k-k/scenes/dimrad");
        assert_eq!(ks.room.as_deref(), Some("Kök"));
        assert_eq!(ks.name, "Dimrad");

        // Duplicate lights in the same room are disambiguated deterministically by path,
        // avoiding collision with the existing "Spot 2".
        let sa = by_path("/hue/rooms/g-strum/spot");
        let sb = by_path("/hue/rooms/g-strum/spot-a1b2c3");
        let s2 = by_path("/hue/rooms/g-strum/spot-2");
        assert_eq!((sa.name.as_str(), sa.own_name.as_str()), ("Spot 1", "Spot 1"));
        assert_eq!((sb.name.as_str(), sb.own_name.as_str()), ("Spot 3", "Spot 3"));
        assert_eq!((s2.name.as_str(), s2.own_name.as_str()), ("Spot 2", "Spot 2"));

        // Duplicate ungrouped devices are also disambiguated deterministically by path.
        let na = by_path("/hue/scenes/dimrad");
        let nb = by_path("/hue/scenes/dimrad-c71235");
        assert_eq!(na.room, None);
        assert_eq!(nb.room, None);
        assert_eq!((na.name.as_str(), na.own_name.as_str()), ("Dimrad 1", "Dimrad 1"));
        assert_eq!((nb.name.as_str(), nb.own_name.as_str()), ("Dimrad 2", "Dimrad 2"));
    }

    #[test]
    fn room_group_sharing_name_with_child_light_preserves_unnumbered_room_name_and_id() {
        let room_group = record(
            "/hue/rooms/g-strum",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        let lamp = record(
            "/hue/rooms/g-strum/lamp",
            &["switch@1", "brightness@1", "name@1"],
            &["switch@1", "brightness@1"],
            Some("/adapters/hue"),
        );
        let mut retained = RetainedState::new();
        retained.insert(room_group.thing_id, facts(&[("name", json!({ "name": "Gästrum" }))]));
        retained.insert(lamp.thing_id, facts(&[("name", json!({ "name": "Gästrum" }))]));

        let devices = derive_devices(
            &[room_group, lamp],
            &retained,
            &NotAnswering::new(),
            &["hue".to_string()],
            &HomeLayout::EMPTY,
        );
        let by_path = |p: &str| devices.iter().find(|d| d.path.as_str() == p).unwrap();

        let group = by_path("/hue/rooms/g-strum");
        let child = by_path("/hue/rooms/g-strum/lamp");
        assert_eq!(group.name, "Gästrum 1");
        assert_eq!(child.name, "Gästrum 2");
        assert_eq!(group.room.as_deref(), Some("Gästrum"));
        assert_eq!(group.room_id.as_deref(), Some("g-strum"));
        assert_eq!(child.room.as_deref(), Some("Gästrum"));
        assert_eq!(child.room_id.as_deref(), Some("g-strum"));

        let rooms = derive_rooms(&devices, &HomeLayout::EMPTY);
        assert_eq!(
            rooms
                .iter()
                .map(|r| (r.id.as_str(), r.name.as_str(), r.device_count))
                .collect::<Vec<_>>(),
            vec![("g-strum", "Gästrum", 2)]
        );
    }
}
