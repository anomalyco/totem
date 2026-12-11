//! Which room each device is in and what it is called: one rule, shared by the hub, the app and
//! the `totem` command, so every place that names rooms gives the same answer.
//!
//! A device's room comes from, in order:
//!
//! 1. **assigned**: the person put it in a room, or took it out of every room;
//! 2. **suggested**: its integration already organises devices by room (a bridge that reports
//!    rooms, or devices kept under a per-room path), see [`INTEGRATION_ROOMS`];
//! 3. otherwise it is in no room.
//!
//! A device that sits directly under its integration's own root (`/helpers/guest-mode`,
//! `/astronomy/sun`, `/weather/home`) is in no room: an integration's name is never a room.
//!
//! What the person set is a [`HomeLayout`], the payload of the retained `home.layout@1` fact the
//! hub publishes at [`LAYOUT_PATH`]. Suggestions are not stored in it: every reader derives them
//! with [`place`], the same way. The changes a person can make are pure functions over a
//! [`HomeLayout`] ([`create_room`], [`rename_room`], [`delete_room`], [`assign_room`],
//! [`set_device_name`]); the hub stores the result.
//!
//! Everything here is pure: no network, no clock, no files.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Path of the retained fact that carries the [`HomeLayout`].
pub const LAYOUT_PATH: &str = "/system/home/layout";

/// Schema of the retained fact that carries the [`HomeLayout`].
pub const LAYOUT_SCHEMA: &str = "home.layout@1";

/// Longest room or device name a person can set, in characters.
pub const MAX_NAME_CHARS: usize = 40;

/// The label for devices that are in no room.
pub const NO_ROOM_LABEL: &str = "No room";

/// A room the person created or changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutRoom {
    /// Stable slug, made once from the room's first name (`dining-room`).
    pub id: String,
    /// The name the person sees and can change.
    pub name: String,
}

/// What the person set: their rooms, where they put devices and the names they gave them.
///
/// This is the `home.layout@1` payload. Keys of `device_rooms` and `device_names` are device
/// paths. `None` in `device_rooms` means the person took the device out of every room.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeLayout {
    /// The person's rooms, in the order they were created.
    #[serde(default)]
    pub rooms: Vec<LayoutRoom>,
    /// Where the person put a device: a room id, or `None` for no room.
    #[serde(default)]
    pub device_rooms: BTreeMap<String, Option<String>>,
    /// Names the person gave devices.
    #[serde(default)]
    pub device_names: BTreeMap<String, String>,
}

impl HomeLayout {
    /// A layout with nothing set.
    pub const EMPTY: HomeLayout = HomeLayout {
        rooms: Vec::new(),
        device_rooms: BTreeMap::new(),
        device_names: BTreeMap::new(),
    };

    /// The stored room with `id`.
    pub fn room(&self, id: &str) -> Option<&LayoutRoom> {
        self.rooms.iter().find(|room| room.id == id)
    }
}

/// Where a device's room came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomSource {
    /// The person put the device in this room, or took it out of every room.
    Assigned,
    /// The device's integration organises its devices by room.
    Suggested,
}

impl RoomSource {
    /// The word used on the wire: `assigned` or `suggested`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assigned => "assigned",
            Self::Suggested => "suggested",
        }
    }
}

/// Where one device is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The room, or `None` for no room.
    pub room: Option<LayoutRoom>,
    /// Where the answer came from; `None` when nothing placed the device.
    pub source: Option<RoomSource>,
}

impl Placement {
    /// The room's id, if the device is in one.
    pub fn room_id(&self) -> Option<&str> {
        self.room.as_ref().map(|room| room.id.as_str())
    }

    /// The room's name, if the device is in one.
    pub fn room_name(&self) -> Option<&str> {
        self.room.as_ref().map(|room| room.name.as_str())
    }
}

/// How an integration lays out its devices' paths, and so whether it suggests rooms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suggests {
    /// Devices sit under the integration's own root and say nothing about rooms.
    NoRoom,
    /// `/<root>/<room>/<device>`: the segment after the root names the room, unless it is one
    /// of `except` (folders the integration uses for devices without a room).
    RoomAfterRoot {
        /// Segments that are not rooms.
        except: &'static [&'static str],
    },
    /// `/<root>/rooms/<room>` and everything below it.
    RoomsFolder,
}

/// Every integration in the hub's catalog and whether it organises its devices by room.
///
/// Ids are the catalog's (`ha_bridge`, `homekit_controller`). Whatever an integration says,
/// two path conventions people use for their own devices are also read for every device:
/// `/home/<room>/<device>` and a `rooms/<room>` folder anywhere in a path (see
/// [`suggested_room`]).
pub const INTEGRATION_ROOMS: &[(&str, Suggests)] = &[
    ("adaptive_lighting", Suggests::NoRoom),
    ("aladdin", Suggests::NoRoom),
    ("alarm", Suggests::NoRoom),
    ("appletv", Suggests::NoRoom),
    ("bambu", Suggests::NoRoom),
    ("ble", Suggests::NoRoom),
    ("calendar", Suggests::NoRoom),
    ("camera", Suggests::NoRoom),
    ("cast", Suggests::NoRoom),
    ("energy", Suggests::NoRoom),
    ("esphome", Suggests::NoRoom),
    ("ev", Suggests::NoRoom),
    ("federation", Suggests::NoRoom),
    ("frigate", Suggests::NoRoom),
    ("govee", Suggests::NoRoom),
    // Home Assistant areas: `/ha/<area>/<entity>`, with `unassigned` for entities in no area.
    (
        "ha_bridge",
        Suggests::RoomAfterRoot {
            except: &["unassigned"],
        },
    ),
    ("helpers", Suggests::NoRoom),
    ("homekit", Suggests::NoRoom),
    ("homekit_controller", Suggests::NoRoom),
    ("http", Suggests::NoRoom),
    // Hue rooms: `/hue/rooms/<room>` is the room's lights together, lights in a room sit below
    // it, and lights in no room are under `/hue/lights`.
    ("hue", Suggests::RoomsFolder),
    ("hvac", Suggests::NoRoom),
    ("insteon", Suggests::NoRoom),
    ("irrigation", Suggests::NoRoom),
    ("lifx", Suggests::NoRoom),
    // Lutron areas: `/lutron/<area>/<name>`; `zone` and `occupancy` hold devices without one.
    (
        "lutron",
        Suggests::RoomAfterRoot {
            except: &["zone", "occupancy"],
        },
    ),
    ("matter", Suggests::NoRoom),
    ("media", Suggests::NoRoom),
    ("meross", Suggests::NoRoom),
    ("mqtt", Suggests::NoRoom),
    ("nest", Suggests::NoRoom),
    ("notify", Suggests::NoRoom),
    ("powercalc", Suggests::NoRoom),
    ("presence", Suggests::NoRoom),
    // One occupancy sensor per room: `/room-presence/rooms/<room>`.
    ("room_presence", Suggests::RoomsFolder),
    ("scheduler", Suggests::NoRoom),
    ("shelly", Suggests::NoRoom),
    ("solar", Suggests::NoRoom),
    ("sonoff", Suggests::NoRoom),
    ("sonos", Suggests::NoRoom),
    ("sun", Suggests::NoRoom),
    ("tplink", Suggests::NoRoom),
    ("tuya", Suggests::NoRoom),
    ("tv", Suggests::NoRoom),
    ("unifi", Suggests::NoRoom),
    ("ups", Suggests::NoRoom),
    ("vacuum", Suggests::NoRoom),
    ("voice", Suggests::NoRoom),
    ("weather", Suggests::NoRoom),
    ("wiz", Suggests::NoRoom),
    ("wled", Suggests::NoRoom),
    ("zigbee", Suggests::NoRoom),
    ("zwave", Suggests::NoRoom),
];

/// The catalog id of the integration that owns a device, from its owner
/// (`/adapters/ha-bridge` -> `ha_bridge`, `/adapters/shelly-kitchen` -> `shelly`).
///
/// One instance of an integration belongs to its integration, and the longest matching id wins
/// (`homekit_controller` over `homekit`). `None` when no catalog integration matches.
pub fn integration_of(owner: Option<&str>) -> Option<&'static str> {
    let owner = owner?;
    let mut segments = owner.split('/').filter(|segment| !segment.is_empty());
    let segment = match (segments.next(), segments.next()) {
        (Some("adapters"), Some(id)) => id,
        (Some(first), None) => first,
        _ => return None,
    };
    let key = segment.to_ascii_lowercase().replace('-', "_");
    let key = key.strip_prefix("totem_adapter_").unwrap_or(&key);
    INTEGRATION_ROOMS
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| {
            key == *id
                || key
                    .strip_prefix(id)
                    .is_some_and(|rest| rest.starts_with('_'))
        })
        .max_by_key(|id| id.len())
}

/// How the integration `id` lays out its devices; [`Suggests::NoRoom`] for an unknown id.
pub fn suggests(id: &str) -> Suggests {
    INTEGRATION_ROOMS
        .iter()
        .find(|(known, _)| *known == id)
        .map_or(Suggests::NoRoom, |(_, suggests)| *suggests)
}

/// The room name a device's integration suggests for it, from its path, or `None`.
///
/// The name is the room's path segment in words (`living_room` -> `Living Room`). An
/// integration's own name is never a room: under `/home/<integration>/<room>/<device>` the room
/// is the segment after it. A folder the integration keeps for devices without a room
/// (`unassigned`) is no room, whichever convention finds it.
pub fn suggested_room(integration: Option<&str>, path: &str) -> Option<String> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let idx = room_segment_index(integration, &segments)?;
    let name = words_from_segment(segments[idx]);
    (!name.is_empty()).then_some(name)
}

/// The canonical room path implied by `path` (for example `/hue/rooms/k-k` for both
/// `/hue/rooms/k-k` and `/hue/rooms/k-k/taklampa`, or `/home/k-k` for `/home/k-k/lamp`),
/// or `None` when `path` does not suggest a room.
///
/// Callers can look up a room Thing's retained `name@1` fact at this path so non-ASCII room
/// names such as `Café` or `Kök` are preserved instead of being rebuilt from an ASCII slug.
pub fn suggested_room_path(integration: Option<&str>, path: &str) -> Option<String> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let idx = room_segment_index(integration, &segments)?;
    Some(format!("/{}", segments[..=idx].join("/")))
}

/// Extracts authoritative UTF-8 room display names from `(path, owner, name)` entries, such as
/// room group Things mounted at `/hue/rooms/<slug>` that publish a retained `name@1` fact.
///
/// Only entries whose `path` is itself a canonical room path (where [`suggested_room_path`]
/// equals `path`) contribute a display name; child devices below a room path
/// (`/hue/rooms/g-strum/taklampa`) are ignored so a device's name never overwrites its room's.
pub fn extract_room_names<'a>(
    entries: impl IntoIterator<Item = (&'a str, Option<&'a str>, &'a str)>,
) -> BTreeMap<String, String> {
    let mut room_names = BTreeMap::new();
    for (path, owner, raw_name) in entries {
        let Some(room_path) = suggested_room_path(integration_of(owner), path) else {
            continue;
        };
        if room_path != path {
            continue;
        }
        if let Ok(name) = check_name(raw_name) {
            room_names.insert(room_path, name);
        }
    }
    room_names
}

/// Extracts authoritative UTF-8 room display names from `things` and `layout.device_names`
/// (for example when a room group Thing at `/hue/rooms/g-strum` carries its `name@1` display
/// name in `layout.device_names`).
pub fn extract_room_names_from_layout(
    things: &[crate::ThingRecord],
    layout: &HomeLayout,
) -> BTreeMap<String, String> {
    extract_room_names(things.iter().filter_map(|thing| {
        let name = layout.device_names.get(&thing.primary_path)?;
        Some((
            thing.primary_path.as_str(),
            thing.owner.as_deref(),
            name.as_str(),
        ))
    }))
}

/// Like [`suggested_room`], but preserves an explicit room display name (such as a room Thing's
/// retained `name@1` fact keyed by its room path or path segment) instead of overwriting it
/// with ASCII-slug reconstruction via [`words_from_segment`].
pub fn suggested_room_with_names(
    integration: Option<&str>,
    path: &str,
    room_names: &BTreeMap<String, String>,
) -> Option<String> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let idx = room_segment_index(integration, &segments)?;
    let room_path = format!("/{}", segments[..=idx].join("/"));
    let segment = segments[idx];
    if let Some(explicit) = room_names
        .get(&room_path)
        .or_else(|| room_names.get(segment))
        .and_then(|raw| check_name(raw).ok())
    {
        return Some(explicit);
    }
    let fallback = words_from_segment(segment);
    (!fallback.is_empty()).then_some(fallback)
}

/// The index of the room segment inside `segments`, applying integration layout rules and
/// universal path conventions.
fn room_segment_index(integration: Option<&str>, segments: &[&str]) -> Option<usize> {
    let layout = integration.map(suggests).unwrap_or(Suggests::NoRoom);
    let not_a_room: &[&str] = match layout {
        Suggests::RoomAfterRoot { except } => except,
        Suggests::RoomsFolder | Suggests::NoRoom => &[],
    };
    let idx = match layout {
        Suggests::RoomAfterRoot { .. } => (segments.len() >= 3
            && !integration.is_some_and(|id| is_integration_segment(segments[1], id)))
        .then_some(1),
        Suggests::RoomsFolder | Suggests::NoRoom => None,
    }
    .or_else(|| convention_room_index(segments, integration))?;
    let segment = segments.get(idx)?;
    if not_a_room.contains(&segment.to_ascii_lowercase().as_str()) {
        return None;
    }
    Some(idx)
}

/// Whether a path segment names the integration `id` (`homekit-controller` is
/// `homekit_controller`).
fn is_integration_segment(segment: &str, id: &str) -> bool {
    segment.to_ascii_lowercase().replace('-', "_") == id
}

/// The index of the room segment under the two conventions read for every device:
/// `/home/<room>/<device>` and `rooms/<room>`.
fn convention_room_index(segments: &[&str], integration: Option<&str>) -> Option<usize> {
    if let Some(index) = segments
        .iter()
        .position(|segment| segment.eq_ignore_ascii_case("rooms"))
    {
        return (index + 1 < segments.len()).then_some(index + 1);
    }
    if segments.len() >= 3 && segments[0].eq_ignore_ascii_case("home") {
        if integration.is_some_and(|id| is_integration_segment(segments[1], id)) {
            return (segments.len() >= 4).then_some(2);
        }
        return Some(1);
    }
    None
}

/// A path segment in words: `living_room` -> `Living Room`, `den` -> `Den`.
pub fn words_from_segment(segment: &str) -> String {
    segment
        .split(['-', '_', '.', ' '])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Words the hub's configuration files use for themselves, so never a room's whole id.
pub const RESERVED_ROOM_IDS: &[&str] = &["home", "rooms", "flows", "history", "meta"];

/// Longest room id, in characters.
pub const MAX_ROOM_ID_CHARS: usize = 60;

/// A room's id from its name: lower case ASCII letters and digits, words joined by `-`
/// (`Dining room` -> `dining-room`).
///
/// Other letters split words (`Büro` -> `b-ro`); a name with none of these letters or digits
/// gets the id `room`, and a reserved word gets `-room` added (`Home` -> `home-room`).
pub fn room_slug(name: &str) -> String {
    let mut slug = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-");
    if slug.len() > MAX_ROOM_ID_CHARS {
        slug.truncate(MAX_ROOM_ID_CHARS);
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    if slug.is_empty() {
        return "room".to_owned();
    }
    if RESERVED_ROOM_IDS.contains(&slug.as_str()) {
        slug.push_str("-room");
    }
    slug
}

/// Where the device at `path`, owned by `owner`, is.
pub fn place(path: &str, owner: Option<&str>, layout: &HomeLayout) -> Placement {
    place_with(
        path,
        suggested_room(integration_of(owner), path).as_deref(),
        layout,
    )
}

/// Where the device at `path`, owned by `owner`, is, preferring explicit room display names
/// (such as retained `name@1` facts on room Things) over ASCII-slug reconstruction.
pub fn place_with_room_names(
    path: &str,
    owner: Option<&str>,
    layout: &HomeLayout,
    room_names: &BTreeMap<String, String>,
) -> Placement {
    let integration = integration_of(owner);
    let suggestion = suggested_room_with_names(integration, path, room_names);
    let mut placed = place_with(path, suggestion.as_deref(), layout);
    if placed.source == Some(RoomSource::Suggested)
        && let Some(room) = placed.room.as_mut()
        && room.id == "room"
        && layout.room("room").is_none()
    {
        // If a non-Latin explicit name fell back to the generic "room" id and is not backed
        // by a stored layout room, keep the path segment's own slug so two such rooms never
        // collide onto one id.
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if let Some(idx) = room_segment_index(integration, &segments) {
            let seg_id = room_slug(segments[idx]);
            if seg_id != "room" {
                if let Some(stored) = layout.room(&seg_id) {
                    room.id = stored.id.clone();
                    room.name = stored.name.clone();
                } else {
                    room.id = seg_id;
                }
            }
        }
    }
    placed
}

/// Where the device at `path` is, given the room its integration suggests.
pub fn place_with(path: &str, suggestion: Option<&str>, layout: &HomeLayout) -> Placement {
    match layout.device_rooms.get(path) {
        Some(None) => {
            return Placement {
                room: None,
                source: Some(RoomSource::Assigned),
            };
        }
        Some(Some(id)) => {
            if let Some(room) = layout.room(id) {
                return Placement {
                    room: Some(room.clone()),
                    source: Some(RoomSource::Assigned),
                };
            }
        }
        None => {}
    }
    match suggestion.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => {
            let id = room_slug(name);
            let name = layout
                .room(&id)
                .map_or_else(|| name.to_owned(), |room| room.name.clone());
            Placement {
                room: Some(LayoutRoom { id, name }),
                source: Some(RoomSource::Suggested),
            }
        }
        None => Placement {
            room: None,
            source: None,
        },
    }
}

/// The name a device shows: the person's name for it, or its own.
pub fn device_name<'a>(path: &str, own_name: &'a str, layout: &'a HomeLayout) -> &'a str {
    layout
        .device_names
        .get(path)
        .map_or(own_name, String::as_str)
}

/// The room a listed Thing is in, by name, or `None` for no room.
pub fn room_of(thing: &crate::ThingRecord, layout: &HomeLayout) -> Option<String> {
    place(&thing.primary_path, thing.owner.as_deref(), layout)
        .room
        .map(|room| room.name)
}

/// The room a listed Thing is in, preferring explicit room display names (such as retained
/// `name@1` facts on room Things) over ASCII-slug reconstruction.
pub fn room_of_with_names(
    thing: &crate::ThingRecord,
    layout: &HomeLayout,
    room_names: &BTreeMap<String, String>,
) -> Option<String> {
    place_with_room_names(&thing.primary_path, thing.owner.as_deref(), layout, room_names)
        .room
        .map(|room| room.name)
}

/// Whether `shown`, the name the hub shows for the device at `path`, was given to it (by the
/// person, or by the device as it was added) rather than made up from its path the way
/// [`name_of`] makes one up. A given name is shown exactly as it was typed, so a reader that
/// only knows the path has to be told it: `Guest mode` at `/helpers/guest-mode` is given,
/// `Porch Light` at `/helpers/porch-light` is not.
pub fn is_given_name(path: &str, shown: &str) -> bool {
    !shown.trim().is_empty() && shown != crate::names::human_thing_name(path)
}

/// A device's room and name as one label: `Hall Lamp`, or the name alone when it already starts
/// with the room (`Porch light` in the room Porch, `café lamp` in the room Café), so a room is
/// never said twice.
pub fn room_and_name(room: &str, name: &str) -> String {
    if room.is_empty() || starts_with_room_words(name, room) {
        name.to_owned()
    } else {
        format!("{room} {name}")
    }
}

fn starts_with_room_words(name: &str, room: &str) -> bool {
    let room_key = crate::same_name::key(room);
    if room_key.is_empty() {
        return true;
    }
    let name_key = crate::same_name::key(name);
    name_key
        .strip_prefix(&room_key)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// The name a listed Thing shows: the person's name for it, or the one its path gives it.
pub fn name_of(thing: &crate::ThingRecord, layout: &HomeLayout) -> String {
    let own = crate::names::human_thing_name(&thing.primary_path);
    device_name(&thing.primary_path, &own, layout).to_owned()
}

/// One room as listed: the person's rooms and the rooms devices suggest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedRoom {
    /// The room's id.
    pub id: String,
    /// The room's name.
    pub name: String,
    /// How many of the given devices are in it.
    pub device_count: usize,
    /// Whether the person created or changed it (it exists even when empty).
    pub stored: bool,
}

/// Every room: the person's rooms in the order they were created, empty ones included, then the
/// rooms only devices suggest, by name. `placements` are the devices' current places.
pub fn list_rooms<'a>(
    layout: &HomeLayout,
    placements: impl IntoIterator<Item = &'a Placement>,
) -> Vec<ListedRoom> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut suggested: BTreeMap<String, String> = BTreeMap::new();
    for placement in placements {
        if let Some(room) = &placement.room {
            *counts.entry(room.id.clone()).or_default() += 1;
            if layout.room(&room.id).is_none() {
                suggested
                    .entry(room.id.clone())
                    .or_insert_with(|| room.name.clone());
            }
        }
    }
    let mut listed: Vec<ListedRoom> = layout
        .rooms
        .iter()
        .map(|room| ListedRoom {
            id: room.id.clone(),
            name: room.name.clone(),
            device_count: counts.get(&room.id).copied().unwrap_or(0),
            stored: true,
        })
        .collect();
    let mut rest: Vec<ListedRoom> = suggested
        .into_iter()
        .map(|(id, name)| ListedRoom {
            device_count: counts.get(&id).copied().unwrap_or(0),
            id,
            name,
            stored: false,
        })
        .collect();
    rest.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    listed.extend(rest);
    listed
}

/// Why a name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    /// Nothing but spaces.
    Empty,
    /// Longer than [`MAX_NAME_CHARS`].
    TooLong,
    /// Holds a control character (a tab, a line break).
    ControlCharacters,
    /// The label the hub shows for devices in no room ([`NO_ROOM_LABEL`]).
    Reserved,
}

impl NameProblem {
    /// One plain sentence about the problem, for a room or a device (`what`).
    pub fn message(self, what: &str) -> String {
        match self {
            Self::Empty => format!("Give the {what} a name."),
            Self::TooLong => format!("Use a {what} name of {MAX_NAME_CHARS} characters or fewer."),
            Self::ControlCharacters => {
                format!("Use a {what} name on one line, without tabs or line breaks.")
            }
            Self::Reserved => format!(
                "{NO_ROOM_LABEL} is how the hub shows devices that are in no room. Choose another \
                 name."
            ),
        }
    }
}

/// Checks a room or device name and returns it without surrounding spaces.
pub fn check_name(name: &str) -> Result<String, NameProblem> {
    if name.chars().any(char::is_control) {
        return Err(NameProblem::ControlCharacters);
    }
    let trimmed = name.trim();
    if trimmed.chars().all(|c| c.is_whitespace() || is_invisible(c)) {
        return Err(NameProblem::Empty);
    }
    // Counted the way a person sees it: an accent typed after its letter, or an emoji made
    // of several code points, is one character.
    if crate::same_name::visible_len(trimmed) > MAX_NAME_CHARS {
        return Err(NameProblem::TooLong);
    }
    Ok(trimmed.to_owned())
}

/// Checks a room's name: a name [`check_name`] accepts that is not [`NO_ROOM_LABEL`].
fn check_room_name(name: &str) -> Result<String, NameProblem> {
    let name = check_name(name)?;
    let words = |text: &str| text.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>();
    if words(&name) == words(NO_ROOM_LABEL) {
        return Err(NameProblem::Reserved);
    }
    Ok(name)
}

/// Whether `c` takes no space on screen (a zero-width space or joiner, a direction mark, a
/// soft hyphen, a byte order mark): a name made only of these looks empty.
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
    )
}

/// The plain letters an accented Latin letter is written with when only `a` to `z` will do
/// (`é` -> `e`, `ß` -> `ss`), or `None` for any other character.
fn plain_letters(c: char) -> Option<&'static str> {
    Some(match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'æ' => "ae",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'ď' | 'đ' | 'ð' => "d",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'ĥ' | 'ħ' => "h",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'ĵ' => "j",
        'ķ' => "k",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'œ' => "oe",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => "s",
        'ß' => "ss",
        'ţ' | 'ť' | 'ŧ' | 'ț' => "t",
        'þ' => "th",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'ŵ' => "w",
        'ý' | 'ÿ' | 'ŷ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        _ => return None,
    })
}

/// The id the hub names a device by, made from the name a person typed for it in an
/// integration's settings: lower case `a` to `z`, digits and `-` (`Bob's lamp` ->
/// `bob-s-lamp`, `Café strip` -> `cafe-strip`). It is never shown; the name is.
///
/// A name with letters the id cannot hold (`客厅`, `💡`, `Lamp 客厅`) gets a short code made
/// from the whole name added, so two such names never share an id, and the same name always
/// gets the same id. An id given back is the same id.
pub fn name_id(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    // One Unicode form first, so a name typed either way makes the same id.
    let lower = name.trim().nfc().collect::<String>().to_lowercase();
    let mut words = String::new();
    let mut lost = false;
    for c in lower.chars() {
        if c.is_ascii_alphanumeric() {
            words.push(c);
            continue;
        }
        if let Some(plain) = plain_letters(c) {
            words.push_str(plain);
            continue;
        }
        if c.is_alphanumeric() || !(c.is_ascii() || c.is_whitespace() || is_invisible(c)) {
            lost = true;
        }
        if !words.ends_with('-') && !words.is_empty() {
            words.push('-');
        }
    }
    let mut id = words.trim_end_matches('-').to_owned();
    // Room for `-` and the eight-letter code.
    let keep = MAX_ROOM_ID_CHARS - 9;
    if id.len() > keep {
        id.truncate(keep);
        id = id.trim_end_matches('-').to_owned();
        lost = true;
    }
    if !lost && !id.is_empty() {
        return id;
    }
    // FNV-1a: small, stable across versions and machines.
    let code = lower.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    if id.is_empty() {
        format!("device-{code:08x}")
    } else {
        format!("{id}-{code:08x}")
    }
}

/// Why a change to the layout was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// The name is not usable.
    InvalidName(NameProblem),
    /// Another room already has this name (letter case aside).
    RoomExists(String),
    /// No room has this id.
    UnknownRoom(String),
}

/// The room other than `except_id` that already has `name`: the same name typed in another
/// Unicode form or letter case is the same name (see [`crate::same_name`]).
fn name_taken(listed: &[ListedRoom], name: &str, except_id: Option<&str>) -> Option<String> {
    listed
        .iter()
        .filter(|room| Some(room.id.as_str()) != except_id)
        .find(|room| crate::same_name::same(&room.name, name))
        .map(|room| room.name.clone())
}

/// Creates a room named `name`. `listed` is [`list_rooms`] for the current devices.
pub fn create_room(
    layout: &mut HomeLayout,
    listed: &[ListedRoom],
    name: &str,
) -> Result<LayoutRoom, LayoutError> {
    let name = check_room_name(name).map_err(LayoutError::InvalidName)?;
    if let Some(existing) = name_taken(listed, &name, None) {
        return Err(LayoutError::RoomExists(existing));
    }
    let taken: BTreeSet<&str> = listed
        .iter()
        .map(|room| room.id.as_str())
        .chain(layout.rooms.iter().map(|room| room.id.as_str()))
        .chain(layout.device_rooms.values().filter_map(Option::as_deref))
        .collect();
    let base = room_slug(&name);
    let mut id = base.clone();
    let mut n = 2;
    while taken.contains(id.as_str()) {
        id = format!("{base}-{n}");
        n += 1;
    }
    let room = LayoutRoom { id, name };
    layout.rooms.push(room.clone());
    Ok(room)
}

/// Renames the room `id`. A suggested room is stored with its new name.
pub fn rename_room(
    layout: &mut HomeLayout,
    listed: &[ListedRoom],
    id: &str,
    name: &str,
) -> Result<LayoutRoom, LayoutError> {
    if !listed.iter().any(|room| room.id == id) && layout.room(id).is_none() {
        return Err(LayoutError::UnknownRoom(id.to_owned()));
    }
    let name = check_room_name(name).map_err(LayoutError::InvalidName)?;
    if let Some(existing) = name_taken(listed, &name, Some(id)) {
        return Err(LayoutError::RoomExists(existing));
    }
    match layout.rooms.iter_mut().find(|room| room.id == id) {
        Some(room) => room.name = name,
        None => layout.rooms.push(LayoutRoom {
            id: id.to_owned(),
            name,
        }),
    }
    Ok(layout.room(id).cloned().expect("the room was just stored"))
}

/// Deletes the room `id`. Every device in it (`in_room`, plus any the person put there) is put in
/// no room explicitly, so a suggestion does not bring the room back. Returns how many devices
/// were taken out.
pub fn delete_room(
    layout: &mut HomeLayout,
    listed: &[ListedRoom],
    id: &str,
    in_room: &[&str],
) -> Result<usize, LayoutError> {
    if !listed.iter().any(|room| room.id == id) && layout.room(id).is_none() {
        return Err(LayoutError::UnknownRoom(id.to_owned()));
    }
    layout.rooms.retain(|room| room.id != id);
    let mut moved: BTreeSet<String> = in_room.iter().map(|path| (*path).to_owned()).collect();
    for (path, room) in &layout.device_rooms {
        if room.as_deref() == Some(id) {
            moved.insert(path.clone());
        }
    }
    for path in &moved {
        layout.device_rooms.insert(path.clone(), None);
    }
    Ok(moved.len())
}

/// Puts the device at `path` in the room `room`, or in no room for `None`. Moving a device into a
/// suggested room stores that room.
pub fn assign_room(
    layout: &mut HomeLayout,
    listed: &[ListedRoom],
    path: &str,
    room: Option<&str>,
) -> Result<(), LayoutError> {
    let Some(id) = room else {
        layout.device_rooms.insert(path.to_owned(), None);
        return Ok(());
    };
    if layout.room(id).is_none() {
        let suggested = listed
            .iter()
            .find(|listed| listed.id == id)
            .ok_or_else(|| LayoutError::UnknownRoom(id.to_owned()))?;
        layout.rooms.push(LayoutRoom {
            id: suggested.id.clone(),
            name: suggested.name.clone(),
        });
    }
    layout
        .device_rooms
        .insert(path.to_owned(), Some(id.to_owned()));
    Ok(())
}

/// Gives the device at `path` a name, or restores its own name for `None`.
pub fn set_device_name(
    layout: &mut HomeLayout,
    path: &str,
    name: Option<&str>,
) -> Result<(), LayoutError> {
    match name {
        Some(name) => {
            let name = check_name(name).map_err(LayoutError::InvalidName)?;
            layout.device_names.insert(path.to_owned(), name);
        }
        None => {
            layout.device_names.remove(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout_with(rooms: &[(&str, &str)]) -> HomeLayout {
        HomeLayout {
            rooms: rooms
                .iter()
                .map(|(id, name)| LayoutRoom {
                    id: (*id).to_owned(),
                    name: (*name).to_owned(),
                })
                .collect(),
            ..HomeLayout::default()
        }
    }

    /// One device each integration in the catalog mounts, and the room it suggests.
    const EVERY_INTEGRATION: &[(&str, &str, Option<&str>)] = &[
        ("adaptive_lighting", "/adaptive_lighting/evening", None),
        ("aladdin", "/aladdin/garage/door-1", None),
        ("alarm", "/security/alarm", None),
        ("appletv", "/appletv/lounge-tv", None),
        ("bambu", "/bambu/01s00c123456789/printer", None),
        ("ble", "/ble/kitchen-sensor", None),
        ("calendar", "/calendar/family", None),
        ("camera", "/cameras/porch", None),
        ("cast", "/cast/devices/abc123", None),
        ("energy", "/adapters/energy/grid", None),
        ("esphome", "/esphome/sensor/garage-temp", None),
        ("ev", "/ev/garage/charger/1", None),
        ("federation", "/peers/cabin/porch-light", None),
        ("frigate", "/frigate/cameras/front-door", None),
        ("govee", "/govee/h6159-aa-bb-cc-dd-ee-ff", None),
        (
            "ha_bridge",
            "/ha/living_room/light.main_lamp",
            Some("Living Room"),
        ),
        ("helpers", "/helpers/guest-mode", None),
        ("homekit", "/homekit/bridge", None),
        ("homekit_controller", "/homekit/patio-blind", None),
        ("http", "/webhooks/doorbell", None),
        ("hue", "/hue/rooms/den/reading-lamp", Some("Den")),
        ("hvac", "/hvac/bench/climate/0", None),
        ("insteon", "/insteon/porch-light", None),
        ("irrigation", "/irrigation/bench/zones/0", None),
        ("lifx", "/lifx/kitchen-lamp", None),
        (
            "lutron",
            "/lutron/dining_room/chandelier",
            Some("Dining Room"),
        ),
        ("matter", "/matter/node-4", None),
        ("media", "/media/lounge", None),
        ("meross", "/meross/bench/cover/0", None),
        ("mqtt", "/mqtt/garage-door", None),
        ("nest", "/nest/thermostat", None),
        ("notify", "/notify/phone", None),
        ("powercalc", "/powercalc/kettle", None),
        ("presence", "/presence/alex", None),
        (
            "room_presence",
            "/room-presence/rooms/office",
            Some("Office"),
        ),
        ("scheduler", "/schedules/morning", None),
        ("shelly", "/shelly/kitchen-plug", None),
        ("solar", "/solar/roof/production", None),
        ("sonoff", "/sonoff/plug-1", None),
        ("sonos", "/sonos/speakers/RINCON_A", None),
        ("sun", "/astronomy/sun", None),
        ("tplink", "/tplink/bench/switch/0", None),
        ("tuya", "/tuya/bench/channel/0", None),
        ("tv", "/tv/lounge", None),
        ("unifi", "/unifi/cameras/front-door", None),
        ("ups", "/ups/su700", None),
        ("vacuum", "/vacuum/robot/battery", None),
        ("voice", "/voice/kitchen-satellite", None),
        ("weather", "/weather/home", None),
        ("wiz", "/wiz/porch", None),
        ("wled", "/wled/desk", None),
        ("zigbee", "/zigbee/front-door/lock", None),
        ("zwave", "/zwave/node/4", None),
    ];

    #[test]
    fn every_integration_in_the_catalog_has_a_decision() {
        let table: Vec<&str> = INTEGRATION_ROOMS.iter().map(|(id, _)| *id).collect();
        let cases: Vec<&str> = EVERY_INTEGRATION.iter().map(|(id, _, _)| *id).collect();
        assert_eq!(
            table, cases,
            "the test table and INTEGRATION_ROOMS list the same ids"
        );
        let mut sorted = table.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, table, "ids are sorted and listed once");
    }

    #[test]
    fn only_integrations_that_organise_devices_by_room_suggest_one() {
        for (id, path, expected) in EVERY_INTEGRATION {
            assert_eq!(
                suggested_room(Some(id), path).as_deref(),
                *expected,
                "{id}: {path}"
            );
            let room_aware = !matches!(suggests(id), Suggests::NoRoom);
            assert_eq!(room_aware, expected.is_some(), "{id}");
        }
    }

    #[test]
    fn room_aware_integrations_keep_devices_without_a_room_in_no_room() {
        assert_eq!(
            suggested_room(Some("ha_bridge"), "/ha/unassigned/sensor.outdoor_temp"),
            None
        );
        assert_eq!(suggested_room(Some("ha_bridge"), "/ha/kitchen"), None);
        assert_eq!(suggested_room(Some("hue"), "/hue/lights/lamp"), None);
        assert_eq!(
            suggested_room(Some("hue"), "/hue/rooms/den").as_deref(),
            Some("Den")
        );
        assert_eq!(suggested_room(Some("lutron"), "/lutron/zone/1"), None);
        assert_eq!(suggested_room(Some("lutron"), "/lutron/occupancy/2"), None);
        assert_eq!(suggested_room(Some("lutron"), "/lutron/porch_light"), None);
    }

    #[test]
    fn an_integrations_name_is_never_a_room() {
        for path in [
            "/helpers/guest-mode",
            "/astronomy/sun",
            "/weather/home",
            "/shelly/plug/switch/0",
        ] {
            let owner = format!("/adapters/{}", path.split('/').nth(1).unwrap());
            let placed = place(path, Some(&owner), &HomeLayout::EMPTY);
            assert_eq!(placed.room, None, "{path}");
            assert_eq!(placed.source, None, "{path}");
        }
    }

    #[test]
    fn per_room_paths_suggest_a_room_whoever_owns_them() {
        assert_eq!(
            suggested_room(None, "/home/kitchen/pendants").as_deref(),
            Some("Kitchen")
        );
        assert_eq!(
            suggested_room(Some("mqtt"), "/home/living_room/lamp").as_deref(),
            Some("Living Room")
        );
        assert_eq!(
            suggested_room(None, "/simulated/rooms/living-room/ceiling-lamp").as_deref(),
            Some("Living Room")
        );
        assert_eq!(suggested_room(None, "/home/lamp"), None);
        assert_eq!(suggested_room(None, "/lamp"), None);
    }

    #[test]
    fn an_integrations_own_folder_under_home_is_never_a_room() {
        // Two integrations that keep devices under `/home/<integration>/<room>/` suggest the
        // same room, never one named after either integration.
        for (integration, path) in [
            ("insteon", "/home/insteon/kitchen/pendants"),
            ("lutron", "/home/lutron/kitchen/pendants"),
            ("homekit_controller", "/home/homekit-controller/kitchen/blind"),
        ] {
            assert_eq!(
                suggested_room(Some(integration), path).as_deref(),
                Some("Kitchen"),
                "{path}"
            );
        }
        assert_eq!(suggested_room(Some("helpers"), "/home/helpers/guest-mode"), None);
        // Without knowing the owner, the folder after `/home` is the room.
        assert_eq!(
            suggested_room(None, "/home/insteon/kitchen/pendants").as_deref(),
            Some("Insteon")
        );
    }

    #[test]
    fn a_folder_for_devices_without_a_room_is_no_room_by_any_convention() {
        assert_eq!(
            suggested_room(Some("ha_bridge"), "/home/unassigned/porch_plug"),
            None
        );
        assert_eq!(suggested_room(Some("ha_bridge"), "/ha/unassigned/x"), None);
        assert_eq!(
            suggested_room(Some("ha_bridge"), "/ha/kitchen/light.lamp").as_deref(),
            Some("Kitchen")
        );
    }

    #[test]
    fn owners_map_to_catalog_integrations() {
        assert_eq!(
            integration_of(Some("/adapters/ha-bridge")),
            Some("ha_bridge")
        );
        assert_eq!(
            integration_of(Some("/adapters/shelly-kitchen")),
            Some("shelly")
        );
        assert_eq!(
            integration_of(Some("/adapters/homekit-controller")),
            Some("homekit_controller")
        );
        assert_eq!(integration_of(Some("/adapters/homekit")), Some("homekit"));
        assert_eq!(
            integration_of(Some("/adapters/totem-adapter-camera")),
            Some("camera")
        );
        assert_eq!(integration_of(Some("/adapters/simulated-home")), None);
        assert_eq!(integration_of(None), None);
    }

    #[test]
    fn slugs_are_lower_case_words_joined_by_dashes() {
        assert_eq!(room_slug("Dining room"), "dining-room");
        assert_eq!(room_slug("  Kid's   Room "), "kid-s-room");
        assert_eq!(room_slug("Büro"), "b-ro");
        assert_eq!(room_slug("Home"), "home-room");
        assert_eq!(room_slug("Home office"), "home-office");
        assert_eq!(room_slug(&"a ".repeat(40)).len(), MAX_ROOM_ID_CHARS - 1);
        assert_eq!(room_slug("!!!"), "room");
        assert_eq!(words_from_segment("living_room"), "Living Room");
    }

    #[test]
    fn assigned_wins_over_suggested_and_explicit_no_room_wins_over_both() {
        let mut layout = layout_with(&[("garage", "Garage")]);
        let path = "/ha/kitchen/light.lamp";
        let owner = Some("/adapters/ha-bridge");
        let suggested = place(path, owner, &layout);
        assert_eq!(suggested.room_id(), Some("kitchen"));
        assert_eq!(suggested.room_name(), Some("Kitchen"));
        assert_eq!(suggested.source, Some(RoomSource::Suggested));

        layout
            .device_rooms
            .insert(path.into(), Some("garage".into()));
        let assigned = place(path, owner, &layout);
        assert_eq!(assigned.room_name(), Some("Garage"));
        assert_eq!(assigned.source, Some(RoomSource::Assigned));

        layout.device_rooms.insert(path.into(), None);
        let out = place(path, owner, &layout);
        assert_eq!(out.room, None);
        assert_eq!(out.source, Some(RoomSource::Assigned));
    }

    #[test]
    fn a_suggestion_maps_to_a_stored_room_by_slug_and_takes_its_name() {
        let layout = layout_with(&[("living-room", "Lounge")]);
        let placed = place("/ha/living_room/lamp", Some("/adapters/ha-bridge"), &layout);
        assert_eq!(placed.room_id(), Some("living-room"));
        assert_eq!(placed.room_name(), Some("Lounge"));
        assert_eq!(placed.source, Some(RoomSource::Suggested));
    }

    #[test]
    fn an_assignment_to_a_room_that_is_gone_falls_back_to_the_suggestion() {
        let mut layout = HomeLayout::default();
        layout
            .device_rooms
            .insert("/home/den/lamp".into(), Some("attic".into()));
        let placed = place("/home/den/lamp", None, &layout);
        assert_eq!(placed.room_name(), Some("Den"));
        assert_eq!(placed.source, Some(RoomSource::Suggested));
    }

    #[test]
    fn rooms_list_the_persons_in_creation_order_then_suggested_by_name() {
        let layout = layout_with(&[("zebra", "Zebra"), ("attic", "Attic")]);
        let placements = [
            place("/home/kitchen/a", None, &layout),
            place("/home/bath/b", None, &layout),
            place("/home/kitchen/c", None, &layout),
            place("/helpers/x", None, &layout),
        ];
        let listed = list_rooms(&layout, &placements);
        let names: Vec<(&str, usize, bool)> = listed
            .iter()
            .map(|room| (room.name.as_str(), room.device_count, room.stored))
            .collect();
        assert_eq!(
            names,
            vec![
                ("Zebra", 0, true),
                ("Attic", 0, true),
                ("Bath", 1, false),
                ("Kitchen", 2, false)
            ]
        );
    }

    #[test]
    fn names_are_checked() {
        assert_eq!(check_name("  Porch light "), Ok("Porch light".into()));
        assert_eq!(check_name("   "), Err(NameProblem::Empty));
        assert_eq!(check_name(&"a".repeat(41)), Err(NameProblem::TooLong));
        assert_eq!(
            check_name(&"é".repeat(40)).map(|n| n.chars().count()),
            Ok(40)
        );
        assert_eq!(check_name("Hall\nway"), Err(NameProblem::ControlCharacters));
        // Forty characters a person sees, however many code points they take.
        let accented = "e\u{301}".repeat(40);
        assert_eq!(check_name(&accented), Ok(accented.clone()));
        assert_eq!(check_name(&format!("{accented}e\u{301}")), Err(NameProblem::TooLong));
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}".repeat(40);
        assert_eq!(check_name(&family), Ok(family.clone()));
        for problem in [
            NameProblem::Empty,
            NameProblem::TooLong,
            NameProblem::ControlCharacters,
            NameProblem::Reserved,
        ] {
            let message = problem.message("room");
            assert!(!message.contains('\u{2014}') && !message.contains('\u{00b7}'));
        }
    }

    #[test]
    fn a_name_in_any_language_is_kept_and_an_invisible_one_is_refused() {
        for name in ["Bob's lamp", "Café", "غرفة النوم", "客厅", "💡 Desk", "Ñandú"] {
            assert_eq!(check_name(name), Ok(name.to_owned()), "{name}");
        }
        for name in ["\u{200b}", " \u{200b}\u{feff} ", "\u{2060}\u{200d}"] {
            assert_eq!(check_name(name), Err(NameProblem::Empty), "{name:?}");
        }
        assert_eq!(check_name("\u{200b}Den\u{200b}"), Ok("\u{200b}Den\u{200b}".to_owned()));
    }

    #[test]
    fn no_room_is_the_label_for_no_room_and_never_a_rooms_name() {
        let mut layout = HomeLayout::default();
        for name in ["No room", "no ROOM", " No  room "] {
            assert_eq!(
                create_room(&mut layout, &[], name),
                Err(LayoutError::InvalidName(NameProblem::Reserved)),
                "{name}"
            );
        }
        let den = create_room(&mut layout, &[], "Den").unwrap();
        let listed = list_rooms(&layout, &[]);
        assert_eq!(
            rename_room(&mut layout, &listed, &den.id, "No room"),
            Err(LayoutError::InvalidName(NameProblem::Reserved))
        );
        let message = NameProblem::Reserved.message("room");
        assert_eq!(message, "No room is how the hub shows devices that are in no room. Choose another name.");
    }

    #[test]
    fn a_names_id_is_a_unique_plain_word_that_never_changes_on_its_own() {
        assert_eq!(name_id("Bob's lamp"), "bob-s-lamp");
        assert_eq!(name_id("Kitchen relay #2"), "kitchen-relay-2");
        assert_eq!(name_id("Café Strip"), "cafe-strip");
        assert_eq!(name_id("Straße"), "strasse");
        // A name with no letters the id can hold gets one made from the whole name.
        let living = name_id("غرفة النوم");
        assert!(living.starts_with("device-") && living.len() == 15, "{living}");
        assert_eq!(living, name_id("غرفة النوم"));
        assert_ne!(name_id("客厅"), name_id("厨房"));
        assert_ne!(name_id("💡"), name_id("🍳"));
        // Letters it can hold, beside others it cannot, keep the whole name apart too.
        assert_ne!(name_id("Lamp 客厅"), name_id("Lamp 厨房"));
        assert!(name_id("Lamp 客厅").starts_with("lamp-"));
        for name in ["Bob's lamp", "Café", "客厅", "Lamp 客厅", "💡 Desk", &"x".repeat(40)] {
            let id = name_id(name);
            assert_eq!(name_id(&id), id, "{name}: an id read back is the same id");
            assert!(id.len() <= MAX_ROOM_ID_CHARS, "{id}");
            assert!(id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'), "{id}");
        }
    }

    #[test]
    fn creating_a_room_refuses_a_taken_name_and_never_reuses_an_id() {
        let mut layout = HomeLayout::default();
        let placements = [place("/home/kitchen/a", None, &layout)];
        let listed = list_rooms(&layout, &placements);
        assert_eq!(
            create_room(&mut layout, &listed, "KITCHEN"),
            Err(LayoutError::RoomExists("Kitchen".into()))
        );
        assert_eq!(
            create_room(&mut layout, &listed, ""),
            Err(LayoutError::InvalidName(NameProblem::Empty))
        );
        let room = create_room(&mut layout, &listed, "Dining room").unwrap();
        assert_eq!(room.id, "dining-room");
        let listed = list_rooms(&layout, &placements);
        let other = create_room(&mut layout, &listed, "DINING ROOM").unwrap_err();
        assert_eq!(other, LayoutError::RoomExists("Dining room".into()));
        let listed = list_rooms(&layout, &placements);
        let twin = create_room(&mut layout, &listed, "Dining: room").unwrap();
        assert_eq!(twin.id, "dining-room-2");
    }

    #[test]
    fn a_room_name_in_two_unicode_forms_is_one_name_but_an_accent_makes_another() {
        let mut layout = HomeLayout::default();
        let listed = list_rooms(&layout, &[]);
        let cafe = create_room(&mut layout, &listed, "Caf\u{e9}").unwrap();
        let listed = list_rooms(&layout, &[]);
        assert_eq!(
            create_room(&mut layout, &listed, "Cafe\u{301}"),
            Err(LayoutError::RoomExists("Caf\u{e9}".into()))
        );
        assert_eq!(
            create_room(&mut layout, &listed, " CAF\u{c9} "),
            Err(LayoutError::RoomExists("Caf\u{e9}".into()))
        );
        let plain = create_room(&mut layout, &listed, "Cafe").unwrap();
        assert_ne!(plain.id, cafe.id);
        let listed = list_rooms(&layout, &[]);
        assert_eq!(
            rename_room(&mut layout, &listed, &plain.id, "cafe\u{301}"),
            Err(LayoutError::RoomExists("Caf\u{e9}".into()))
        );
        // The same name typed either way makes the same id.
        assert_eq!(name_id("Caf\u{e9} lamp"), name_id("Cafe\u{301} lamp"));
    }

    #[test]
    fn renaming_keeps_the_id_and_stores_a_suggested_room() {
        let mut layout = HomeLayout::default();
        let placements = [place("/home/kitchen/a", None, &layout)];
        let listed = list_rooms(&layout, &placements);
        let renamed = rename_room(&mut layout, &listed, "kitchen", "Cook room").unwrap();
        assert_eq!(
            renamed,
            LayoutRoom {
                id: "kitchen".into(),
                name: "Cook room".into()
            }
        );
        let placed = place("/home/kitchen/a", None, &layout);
        assert_eq!(placed.room_name(), Some("Cook room"));
        assert_eq!(placed.source, Some(RoomSource::Suggested));
        assert_eq!(
            rename_room(&mut layout, &listed, "attic", "Loft"),
            Err(LayoutError::UnknownRoom("attic".into()))
        );
        let listed = list_rooms(&layout, &[placed]);
        assert!(rename_room(&mut layout, &listed, "kitchen", "COOK ROOM").is_ok());
    }

    #[test]
    fn deleting_a_room_puts_its_devices_in_no_room_for_good() {
        let mut layout = HomeLayout::default();
        let placements = [
            place("/home/kitchen/a", None, &layout),
            place("/home/kitchen/b", None, &layout),
        ];
        let listed = list_rooms(&layout, &placements);
        let count = delete_room(
            &mut layout,
            &listed,
            "kitchen",
            &["/home/kitchen/a", "/home/kitchen/b"],
        )
        .unwrap();
        assert_eq!(count, 2);
        let after = place("/home/kitchen/a", None, &layout);
        assert_eq!(after.room, None);
        assert_eq!(after.source, Some(RoomSource::Assigned));
        assert!(list_rooms(&layout, &[after]).is_empty());
        assert_eq!(
            delete_room(&mut layout, &[], "kitchen", &[]),
            Err(LayoutError::UnknownRoom("kitchen".into()))
        );
    }

    #[test]
    fn deleting_also_frees_devices_put_there_that_the_caller_cannot_see() {
        let mut layout = layout_with(&[("office", "Office")]);
        layout
            .device_rooms
            .insert("/shelly/desk".into(), Some("office".into()));
        let listed = list_rooms(&layout, &[]);
        assert_eq!(delete_room(&mut layout, &listed, "office", &[]), Ok(1));
        assert_eq!(layout.device_rooms.get("/shelly/desk"), Some(&None));
        assert!(layout.rooms.is_empty());
    }

    #[test]
    fn moving_a_device_into_a_suggested_room_stores_that_room() {
        let mut layout = HomeLayout::default();
        let placements = [place("/home/kitchen/a", None, &layout)];
        let listed = list_rooms(&layout, &placements);
        assign_room(&mut layout, &listed, "/shelly/kettle", Some("kitchen")).unwrap();
        assert_eq!(
            layout.rooms,
            vec![LayoutRoom {
                id: "kitchen".into(),
                name: "Kitchen".into()
            }]
        );
        let placed = place("/shelly/kettle", Some("/adapters/shelly"), &layout);
        assert_eq!(placed.room_name(), Some("Kitchen"));
        assert_eq!(placed.source, Some(RoomSource::Assigned));
        assert_eq!(
            assign_room(&mut layout, &listed, "/shelly/kettle", Some("attic")),
            Err(LayoutError::UnknownRoom("attic".into()))
        );
        assign_room(&mut layout, &listed, "/shelly/kettle", None).unwrap();
        assert_eq!(layout.device_rooms.get("/shelly/kettle"), Some(&None));
    }

    #[test]
    fn only_names_made_up_from_the_path_are_left_to_the_path() {
        assert!(is_given_name("/helpers/guest-mode", "Guest mode"));
        assert!(is_given_name("/helpers/guest-mode", "Visitors"));
        assert!(!is_given_name("/helpers/porch-light", "Porch Light"));
        assert!(!is_given_name("/ha/den/light.lamp", "Lamp"));
        assert!(!is_given_name("/helpers/porch-light", "  "));
    }

    #[test]
    fn a_device_name_is_set_and_restored() {
        let mut layout = HomeLayout::default();
        assert_eq!(
            device_name("/helpers/guest-mode", "Guest-mode", &layout),
            "Guest-mode"
        );
        set_device_name(&mut layout, "/helpers/guest-mode", Some(" Guest mode ")).unwrap();
        assert_eq!(
            device_name("/helpers/guest-mode", "Guest-mode", &layout),
            "Guest mode"
        );
        assert_eq!(
            set_device_name(&mut layout, "/helpers/guest-mode", Some(&"x".repeat(41))),
            Err(LayoutError::InvalidName(NameProblem::TooLong))
        );
        set_device_name(&mut layout, "/helpers/guest-mode", None).unwrap();
        assert_eq!(
            device_name("/helpers/guest-mode", "Guest-mode", &layout),
            "Guest-mode"
        );
    }

    #[test]
    fn the_layout_reads_and_writes_the_wire_shape() {
        let wire = serde_json::json!({
            "rooms": [{"id": "kitchen", "name": "Kitchen"}],
            "device_rooms": {"/shelly/kitchen-plug": "kitchen", "/helpers/guest-mode": null},
            "device_names": {"/helpers/guest-mode": "Guest mode"}
        });
        let layout: HomeLayout = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(layout.device_rooms.get("/helpers/guest-mode"), Some(&None));
        assert_eq!(serde_json::to_value(&layout).unwrap(), wire);
        let empty: HomeLayout = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(empty, HomeLayout::EMPTY);
    }

    #[test]
    fn non_ascii_room_and_name_avoids_duplicating_accented_room_prefixes() {
        assert_eq!(room_and_name("Café", "Café Lamp"), "Café Lamp");
        assert_eq!(room_and_name("Café", "café lamp"), "café lamp");
        assert_eq!(room_and_name("Cafe\u{301}", "Caf\u{e9} Lamp"), "Caf\u{e9} Lamp");
        assert_eq!(room_and_name("Kök", "KÖK Taklampa"), "KÖK Taklampa");
        assert_eq!(room_and_name("Kök", "Taklampa"), "Kök Taklampa");
        assert_eq!(room_and_name("Café", "Cafeteria"), "Café Cafeteria");
    }

    #[test]
    fn explicit_room_display_names_preserve_non_ascii_names_over_ascii_slugs() {
        let mut room_names = BTreeMap::new();
        room_names.insert("/hue/rooms/caf".to_owned(), "Café".to_owned());
        room_names.insert("/hue/rooms/k-k".to_owned(), "Kök".to_owned());
        room_names.insert("/hue/rooms/room-101".to_owned(), "客厅".to_owned());
        room_names.insert("/hue/rooms/room-102".to_owned(), "厨房".to_owned());

        assert_eq!(
            suggested_room_path(Some("hue"), "/hue/rooms/caf/caf-lamp").as_deref(),
            Some("/hue/rooms/caf")
        );
        assert_eq!(
            suggested_room_path(Some("hue"), "/hue/rooms/k-k").as_deref(),
            Some("/hue/rooms/k-k")
        );
        assert_eq!(suggested_room_path(Some("hue"), "/hue/lights/lamp"), None);

        // Explicit name@1 wins over ASCII-slug reconstruction ("Caf", "K K").
        assert_eq!(
            suggested_room_with_names(Some("hue"), "/hue/rooms/caf/caf-lamp", &room_names)
                .as_deref(),
            Some("Café")
        );
        assert_eq!(
            suggested_room_with_names(Some("hue"), "/hue/rooms/k-k/taklampa", &room_names)
                .as_deref(),
            Some("Kök")
        );
        assert_eq!(
            suggested_room_with_names(Some("hue"), "/hue/rooms/den/lamp", &room_names).as_deref(),
            Some("Den")
        );

        // Placement preserves UTF-8 display names while still allowing user renames in HomeLayout.
        let placed_cafe = place_with_room_names(
            "/hue/rooms/caf/caf-lamp",
            Some("/adapters/hue"),
            &HomeLayout::EMPTY,
            &room_names,
        );
        assert_eq!(placed_cafe.room_name(), Some("Café"));
        assert_eq!(placed_cafe.room_id(), Some("caf"));
        assert_eq!(placed_cafe.source, Some(RoomSource::Suggested));

        let placed_kok = place_with_room_names(
            "/hue/rooms/k-k/taklampa",
            Some("/adapters/hue"),
            &HomeLayout::EMPTY,
            &room_names,
        );
        assert_eq!(placed_kok.room_name(), Some("Kök"));
        assert_eq!(placed_kok.room_id(), Some("k-k"));

        // Non-Latin room names keep distinct room IDs from their path segments.
        let placed_living = place_with_room_names(
            "/hue/rooms/room-101/lamp",
            Some("/adapters/hue"),
            &HomeLayout::EMPTY,
            &room_names,
        );
        let placed_kitchen = place_with_room_names(
            "/hue/rooms/room-102/lamp",
            Some("/adapters/hue"),
            &HomeLayout::EMPTY,
            &room_names,
        );
        assert_eq!(placed_living.room_name(), Some("客厅"));
        assert_eq!(placed_kitchen.room_name(), Some("厨房"));
        assert_ne!(placed_living.room_id(), placed_kitchen.room_id());

        // Stored user rename still wins over suggested name@1.
        let renamed_layout = layout_with(&[("k-k", "Stora Köket")]);
        let placed_renamed = place_with_room_names(
            "/hue/rooms/k-k/taklampa",
            Some("/adapters/hue"),
            &renamed_layout,
            &room_names,
        );
        assert_eq!(placed_renamed.room_name(), Some("Stora Köket"));

        // Unicode segments themselves also title-case cleanly.
        assert_eq!(words_from_segment("café"), "Café");
        assert_eq!(words_from_segment("kök"), "Kök");
        assert_eq!(words_from_segment("åsa_rum"), "Åsa Rum");

        // extract_room_names collects room group Things and ignores child devices.
        let extracted = extract_room_names([
            ("/hue/rooms/g-strum", Some("/adapters/hue"), "Gästrum"),
            ("/hue/rooms/g-strum/taklampa", Some("/adapters/hue"), "Taklampa"),
            ("/hue/lights/hall", Some("/adapters/hue"), "Hall Lamp"),
        ]);
        assert_eq!(
            extracted.get("/hue/rooms/g-strum").map(String::as_str),
            Some("Gästrum")
        );
        assert_eq!(extracted.len(), 1);
        let placed_gastrum = place_with_room_names(
            "/hue/rooms/g-strum/taklampa",
            Some("/adapters/hue"),
            &HomeLayout::EMPTY,
            &extracted,
        );
        assert_eq!(placed_gastrum.room_name(), Some("Gästrum"));
        assert_eq!(placed_gastrum.room_id(), Some("g-strum"));
    }
}
