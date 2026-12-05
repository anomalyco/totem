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
    if has(&["lock"]) {
        return DeviceKind::Lock;
    }
    if has(&["valve", "irrigation.status", "irrigation.control"]) {
        return DeviceKind::Valve;
    }
    if has(&["cover", "door", "window", "blind"]) {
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
    let on = power_on(facts, &["switch", "light.state", "group.light"]);
    let level = facts
        .num("brightness", "level")
        .or_else(|| facts.num("light.state", "brightness"))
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
    if let Some(on) = power_on(facts, &["switch", "outlet", "group.switch"]) {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(in_use) = facts.bool("outlet", "in_use") {
        p.set("in_use", in_use);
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

/// Derives one device. `retained` holds the latest retained payload per schema family.
pub fn derive_device(record: &ThingRecord, retained: Option<&BTreeMap<String, Value>>) -> Device {
    derive_listed_device(record, retained, &BTreeMap::new(), &[], &HomeLayout::EMPTY)
}

/// Derives one device of a listing: `channels` holds every device's channel numbers and
/// `integrations` the ids of the integrations the hub runs.
fn derive_listed_device(
    record: &ThingRecord,
    retained: Option<&BTreeMap<String, Value>>,
    channels: &BTreeMap<String, Vec<u32>>,
    integrations: &[String],
    layout: &HomeLayout,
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
    // Sensors lead with their readings; other kinds only add hazards, power and low battery.
    let lead = matches!(kind, DeviceKind::Sensor | DeviceKind::Other);
    project_readings(&facts, &mut projection, lead);

    let offline = reports_offline(&facts);
    let available = !facts.is_empty() && !offline;
    let summary = if offline {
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
    let placement = rooms::place(path, owner, layout);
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
    integrations: &[String],
    layout: &HomeLayout,
) -> Vec<Device> {
    let channels = channels_by_device(records);
    let mut devices: Vec<Device> = records
        .iter()
        .filter(|record| is_device(record))
        .map(|record| {
            derive_listed_device(
                record,
                retained.get(&record.thing_id),
                &channels,
                integrations,
                layout,
            )
        })
        .collect();
    number_channels_sharing_a_name(&mut devices, &channels);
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
    fn devices_and_rooms_are_sorted_and_counted() {
        let a = record("/home/kitchen/pendants", &["switch@1"], &[], None);
        let b = record("/home/bedroom/lamp", &["switch@1"], &[], None);
        let c = record("/other/kitchen/kettle", &["switch@1"], &[], None);
        let internal = record("/system/bus", &["grant.ask@1"], &[], None);
        let mut retained = RetainedState::new();
        retained.insert(a.thing_id, facts(&[("switch", json!({"on": true}))]));
        let devices = derive_devices(&[a, b, c, internal], &retained, &[], &HomeLayout::EMPTY);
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
        let devices = derive_devices(&[sun, guest, porch], &retained, &[], &HomeLayout::EMPTY);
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
        let devices = derive_devices(&[plug, helper, lamp], &RetainedState::new(), &[], &layout);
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
        let typed = derive_devices(&[typed_a.clone(), typed_b.clone()], &retained, &known, &HomeLayout::EMPTY);
        let names: Vec<&str> = typed.iter().map(|device| device.name.as_str()).collect();
        assert_eq!(names, ["Café Strip 1", "Café Strip 2"]);
        let single = derive_devices(std::slice::from_ref(&typed_a), &retained, &known, &HomeLayout::EMPTY);
        assert_eq!(single[0].name, "Café Strip");
        // Paths that do not end in a channel number keep their own name.
        let lamp = record("/home/den/lamp", &["switch@1"], &["switch@1"], None);
        assert_eq!(derive_device(&lamp, None).name, "Lamp");
        assert_eq!(channel_of("/home/den/12345"), None);
        assert_eq!(channel_of("/switch/0"), None);
    }

}
