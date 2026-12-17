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
//!   room comes from the rule shared with the app ([`wrath_routines::rooms`]): where the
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

use serde_json::Value;
use wrath_protocol::{Device, DeviceKind, Room, RoomSource, SchemaName, ThingId, ThingRecord};
use wrath_routines::rooms::{self, HomeLayout, Placement};
use wrath_routines::names::{channel_of, device_family};
pub use wrath_routines::names::{human_thing_name as human_name_from_segment, schema_family};

pub use wrath_protocol::readings::{NOT_ANSWERING, NO_DATA};

/// The parts of integrations that cannot reach their device, by the principal that owns the
/// device (`/adapters/wled-cafe-strip`), and since when, in Unix milliseconds.
pub type NotAnswering = BTreeMap<String, i64>;

/// Retained state the caller may read, keyed by Thing then schema family
/// (`switch`, `brightness`, ...; the `@major` suffix is dropped).
pub type RetainedState = BTreeMap<ThingId, BTreeMap<String, Value>>;

/// Last segment of a path (`/home/kitchen/pendants` -> `pendants`).
fn leaf_segment(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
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
    wrath_routines::names::listed_device(record.primary_path.as_str(), all_schemas(record))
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

/// Derives a device kind from its schemas, path and integration before a display name is known.
pub fn derive_kind(record: &ThingRecord) -> DeviceKind {
    kind_for_name(record, "")
}

fn kind_for_name(record: &ThingRecord, name: &str) -> DeviceKind {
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
        return if wrath_protocol::traits::is_lighting_switch(name, record.primary_path.as_str()) {
            DeviceKind::Light
        } else {
            DeviceKind::Switch
        };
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
        "energy.summary",
        "energy_price",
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

fn retained_name(facts: &BTreeMap<String, Value>) -> Option<&str> {
    facts.get("name")?.get("name")?.as_str()
}

/// The display name: a retained `name@1` fact wins, then the name of the device a channel
/// belongs to (with the channel when it has several, counted from 1), else the title-cased leaf.
fn display_name(
    record: &ThingRecord,
    retained: Option<&BTreeMap<String, Value>>,
    channels: &BTreeMap<String, Vec<u32>>,
) -> String {
    if let Some(name) = retained.and_then(retained_name)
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

/// Derives one device. `retained` holds the latest retained payload per schema family.
pub fn derive_device(record: &ThingRecord, retained: Option<&BTreeMap<String, Value>>) -> Device {
    let mut layout = HomeLayout::default();
    if let Some(name) = retained.and_then(retained_name) {
        layout.group_names = Some(BTreeMap::from([(record.primary_path.to_string(), name.to_owned())]));
    }
    derive_listed_device(record, retained, None, &BTreeMap::new(), &[], &layout)
}

/// Derives one device of a listing: `channels` holds every device's channel numbers,
/// `integrations` the ids of the integrations the hub runs.
fn derive_listed_device(
    record: &ThingRecord,
    retained: Option<&BTreeMap<String, Value>>,
    not_answering_since: Option<i64>,
    channels: &BTreeMap<String, Vec<u32>>,
    integrations: &[String],
    layout: &HomeLayout,
) -> Device {
    let path = record.primary_path.as_str();
    let own_name = display_name(record, retained, channels);
    let name = rooms::device_name(path, &own_name, layout);
    let kind = kind_for_name(record, name);
    let reading = wrath_protocol::readings::project(
        kind,
        retained,
        not_answering_since,
        wrath_routines::names::stateless_button(all_schemas(record)),
    );

    let mut capabilities: Vec<SchemaName> = record
        .schemas_emitted
        .iter()
        .chain(record.schemas_accepted.iter())
        .cloned()
        .collect();
    capabilities.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    capabilities.dedup();

    let owner = record.owner.as_ref().map(|o| o.as_str());
    let placement = rooms::place(path, owner, layout);
    Device {
        id: record.thing_id.id,
        path: record.primary_path.clone(),
        name: name.to_owned(),
        user_name: layout.device_names.get(path).cloned(),
        own_name,
        room: placement.room_name().map(str::to_owned),
        room_id: placement.room_id().map(str::to_owned),
        room_source: placement.source.map(wire_source),
        integration: integration_id_for_owner(
            record.owner.as_ref().map(|o| o.as_str()),
            integrations,
        ),
        kind,
        available: reading.available,
        summary: reading.summary,
        not_answering_since_ms: not_answering_since,
        state: reading.state,
        capabilities,
    }
}

fn wire_source(source: rooms::RoomSource) -> RoomSource {
    match source {
        rooms::RoomSource::Assigned => RoomSource::Assigned,
        rooms::RoomSource::Suggested => RoomSource::Suggested,
    }
}

fn named_layout(records: &[ThingRecord], retained: &RetainedState, layout: &HomeLayout) -> HomeLayout {
    let mut layout = layout.clone();
    layout.group_names = Some(records.iter().filter_map(|record| {
        let path = record.primary_path.as_str();
        let name = retained_name(retained.get(&record.thing_id)?)?;
        (rooms::suggested_room_path(None, path).as_deref() == Some(path))
            .then(|| (path.to_owned(), name.to_owned()))
    }).collect());
    layout
}

/// Use the same scoped name facts and room assignments as the device directory.
pub(crate) fn integration_scenes(
    records: &[ThingRecord],
    retained: &RetainedState,
    layout: &HomeLayout,
) -> Vec<wrath_protocol::IntegrationScene> {
    let layout = named_layout(records, retained, layout);
    let scene = wrath_adapter_sdk::schemas::scene();
    records.iter()
        .filter(|r| r.schemas_accepted.contains(&scene))
        .map(|r| {
            let placement = rooms::place(r.primary_path.as_str(), r.owner.as_ref().map(|o| o.as_str()), &layout);
            wrath_protocol::IntegrationScene {
                id: r.thing_id.id,
                path: r.primary_path.clone(),
                name: display_name(r, retained.get(&r.thing_id), &BTreeMap::new()),
                room: placement.room_name().map(str::to_owned),
                room_id: placement.room_id().map(str::to_owned),
            }
        })
        .collect()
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
    let layout = named_layout(records, retained, layout);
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
                &layout,
            )
        })
        .collect();
    let names = wrath_routines::names::display_names(devices.iter().map(|d| {
        (d.path.as_str(), d.room_id.as_deref(), d.own_name.as_str())
    }), &layout);
    for (device, name) in devices.iter_mut().zip(names) {
        device.name = name;
    }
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
    use wrath_protocol::{Path, PrincipalId};

    fn record(path: &str, emitted: &[&str], accepted: &[&str], owner: Option<&str>) -> ThingRecord {
        let at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        ThingRecord {
            thing_id: ThingId {
                id: uuid::Uuid::from_u128(path.bytes().rev().take(16).fold(0, |id, b| id << 8 | u128::from(b))),
                generation: 1,
            },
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
    fn energy_devices_list_the_daily_totals_and_the_price_source() {
        let energy = record("/energy/summary", &["name@1", "energy.summary@1"],
            &["energy.summary.request@1"], Some("/adapters/energy"));
        let price = record("/prices/spot", &["energy_price@1"], &[], None);
        let retained = RetainedState::from([
            (energy.thing_id, facts(&[
                ("name", json!({"name": "Energy"})),
                ("energy.summary", json!({"grid_import_kwh": 46.32, "currency": "SEK",
                    "net_cost": 128.83, "current_import_price_per_kwh": 2.96})),
            ])),
            (price.thing_id, facts(&[("energy_price", json!({
                "currency": "SEK", "import_price_per_kwh": 2.96, "export_price_per_kwh": 1.02,
                "start": "2026-01-01T10:00:00Z", "end": "2026-01-01T11:00:00Z"
            }))])),
        ]);
        let devices = derive_devices(&[energy, price], &retained, &NotAnswering::new(),
            &[], &HomeLayout::default());
        assert_eq!(devices.len(), 2);
        assert!(devices.iter().all(|d| d.available && d.kind == DeviceKind::Sensor));
        let energy = devices.iter().find(|d| d.name == "Energy").unwrap();
        assert_eq!(energy.summary, "Today 46.3 kWh, 128.83 SEK, now 2.96 SEK/kWh");
        let price = devices.iter().find(|d| d.path.as_str() == "/prices/spot").unwrap();
        assert_eq!(price.summary, "2.96 SEK/kWh");
        assert_eq!(price.state["export_price_per_kwh"], 1.02);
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
    fn switch_only_lighting_uses_the_display_name_and_path() {
        for (name, path, expected) in [
            ("Kitchen Sink Light", "/home/lutron/kitchen/sink_light", DeviceKind::Light),
            ("Under Cabinet", "/home/lutron/kitchen/under_cabinet", DeviceKind::Light),
            ("Coffee Maker", "/home/kitchen/coffee", DeviceKind::Switch),
            ("Light Switch Only", "/home/x/y", DeviceKind::Switch),
            ("Porch Outlet", "/home/x/outlet", DeviceKind::Switch),
            ("Desk Lamp", "/home/x/relay", DeviceKind::Light),
            ("Disposal", "/home/kitchen/light", DeviceKind::Switch),
            ("Porch Light", "/home/garbage", DeviceKind::Switch),
        ] {
            let rec = record(path, &["switch@1", "name@1"], &["switch.request@1"], None);
            let d = device(&rec, &[("name", json!({"name": name}))]);
            assert_eq!(d.kind, expected, "{name} at {path}");
        }
    }

    #[test]
    fn no_retained_state_is_unknown_never_off_locked_or_closed() {
        for (path, emitted, kind) in [
            ("/home/hall/lamp", vec!["switch@1"], DeviceKind::Light),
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
    fn status_endpoints_are_not_devices_but_real_capabilities_win() {
        let status = |schemas: &[&str]| record("/appletv/status", schemas, &[], None);
        assert!(!is_device(&status(&["appletv.status@1", "name@1", "availability@1"])));
        assert!(!is_device(&status(&["health@1", "adapter.health@1", "availability@1"])));
        assert!(is_device(&status(&["appletv.status@1", "media_player@1"])));
        assert!(is_device(&record("/home/hall/status", &["availability@1"], &["switch@1"], None)));
        assert!(is_device(&record("/home/hall/panel", &["panel.status@1"], &[], None)));
    }

    #[test]
    fn adaptive_lighting_reports_zone_settings_and_activity() {
        let zone = record("/adaptive_lighting/zone", &["adaptive_lighting.zone@1"], &[], None);
        let family = "adaptive_lighting.zone";
        let mut status = json!({
            "enabled": true, "sleep_mode": false, "target_kelvin": 2200,
            "light_count": 2, "active_lights": 2, "overridden_lights": 1
        });
        let reading = device(&zone, &[(family, status.clone())]);
        assert_eq!(reading.summary, "2200 K, 2/2 active");
        assert_eq!(Value::Object(reading.state), status);

        status["sleep_mode"] = json!(true);
        status["target_kelvin"] = json!(2000);
        assert_eq!(device(&zone, &[(family, status.clone())]).summary, "Sleep 2000 K");
        status["enabled"] = json!(false);
        status["target_kelvin"] = Value::Null;
        let paused = device(&zone, &[(family, status)]);
        assert_eq!(paused.summary, "Paused");
        assert!(!paused.state.contains_key("target_kelvin"));
        assert_eq!(paused.state["overridden_lights"], 1);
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
    fn a_button_needs_no_retained_press_to_be_ready() {
        let button = record("/bridge/remote", &["button@1", "battery@1", "name@1"], &["identify.request@1"], None);
        let idle = device(&button, &[]);
        assert!(idle.available);
        assert_eq!(idle.summary, "Ready");
        let charged = device(&button, &[("battery", json!({"level":80}))]);
        assert_eq!(charged.summary, "Ready");
        assert_eq!(charged.state["battery_percent"], 80.0);
        assert_eq!(device(&button, &[("availability", json!({"status":"down"}))]).summary, "Offline");
    }

    #[test]
    fn integration_scenes_have_room_names_without_adding_hardware() {
        let scene = record("/bridge/rooms/caf/scenes/dim", &["scene@1", "name@1", "availability@1"], &["scene@1"], None);
        let light = record("/bridge/rooms/caf", &["switch@1", "name@1"], &["switch@1"], None);
        let retained = RetainedState::from([
            (scene.thing_id, facts(&[("name", json!({"name":"Evening"}))])),
            (light.thing_id, facts(&[("name", json!({"name":"Café"}))])),
        ]);
        let records = [scene, light];
        let devices = derive_devices(&records, &retained, &NotAnswering::new(), &[], &HomeLayout::EMPTY);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "Café");
        let scenes = integration_scenes(&records, &retained, &HomeLayout::EMPTY);
        assert_eq!(scenes.len(), 1);
        assert_eq!(scenes[0].room.as_deref(), Some("Café"));
        assert_eq!(scenes[0].name, "Evening");
        assert!(is_device(&record("/bridge/panel", &["scene@1", "switch@1"], &[], None)));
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
        use wrath_routines::rooms::LayoutRoom;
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
    fn hue_groups_scenes_and_duplicate_siblings_keep_their_integration_names() {
        let mut retained = RetainedState::new();
        let mut records = Vec::new();
        let cases = [
            // Mount out of order. "Spot 2" is already taken.
            ("rooms/g-strum/spot-a1b2c3", "Spot", "Spot 3"),
            ("rooms/g-strum/spot", "Spot", "Spot 1"),
            ("rooms/g-strum/spot-2", "Spot 2", "Spot 2"),
            ("rooms/g-strum/taklampa", "Taklampa", "Taklampa"),
            ("rooms/g-strum", "Gästrum", "Gästrum"),
            ("rooms/g-strum/lamp", "Gästrum", "Gästrum 1"),
            ("rooms/g-strum/scenes/dimrad", "Dimrad", "Dimrad"),
            ("rooms/k-k", "Kök", "Kök"),
            ("rooms/k-k/scenes/dimrad", "Dimrad", "Dimrad"),
            ("scenes/dimrad-c71235", "Dimrad", "Dimrad 2"),
            ("scenes/dimrad", "Dimrad", "Dimrad 1"),
        ];
        for (suffix, own, _) in cases {
            let thing = record(&format!("/hue/{suffix}"), &["switch@1", "name@1"], &["switch@1"], Some("/adapters/hue"));
            retained.insert(thing.thing_id, facts(&[("name", json!({"name": own})), ("switch", json!({"on": true}))]));
            records.push(thing);
        }
        let list = |records: &[ThingRecord], layout: &HomeLayout| {
            derive_devices(records, &retained, &NotAnswering::new(), &["hue".into()], layout)
        };
        let devices = list(&records, &HomeLayout::EMPTY);
        records.reverse();
        assert_eq!(devices, list(&records, &HomeLayout::EMPTY));
        for (suffix, own, label) in cases {
            let path = format!("/hue/{suffix}");
            let d = devices.iter().find(|d| d.path.as_str() == path).unwrap();
            assert_eq!((&*d.name, &*d.own_name, &d.user_name), (label, own, &None), "{path}");
            let room = match suffix.split('/').nth(1) {
                Some("g-strum") => (Some("g-strum"), Some("Gästrum")),
                Some("k-k") => (Some("k-k"), Some("Kök")),
                _ => (None, None),
            };
            assert_eq!((d.room_id.as_deref(), d.room.as_deref()), room);
        }
        let rooms = derive_rooms(&devices, &HomeLayout::EMPTY);
        assert_eq!(rooms.iter().map(|r| (&*r.id, &*r.name, r.device_count)).collect::<Vec<_>>(),
            [("g-strum", "Gästrum", 7), ("k-k", "Kök", 2)]);

        let mut layout = HomeLayout::default();
        layout.device_names.insert("/hue/rooms/g-strum".into(), "All lights".into());
        let renamed = list(&records, &layout);
        let group = renamed.iter().find(|d| d.path.as_str() == "/hue/rooms/g-strum").unwrap();
        assert_eq!(group.user_name.as_deref(), Some("All lights"));
        assert_eq!((&*group.name, &*group.own_name), ("All lights", "Gästrum"));
        assert_eq!(derive_rooms(&renamed, &layout), rooms);
    }
}
