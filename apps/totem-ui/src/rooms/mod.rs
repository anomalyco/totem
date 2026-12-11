//! Rooms: which room each device is in, moving devices between rooms, naming devices, and
//! Settings > Rooms.
//!
//! - The rule that decides a device's room and name is the hub's own, shared in
//!   [`totem_routines::rooms`]: the app keeps what the person set as the same
//!   [`HomeLayout`](totem_routines::rooms::HomeLayout) the hub publishes, and places every
//!   device with [`rooms::place`].
//! - [`wire`] reads the hub's room answers and the `home.layout@1` fact (pure).
//! - [`demo_hub`] answers room calls in memory for the demo home, exactly as the hub would.
//! - [`scenes`] holds the snapshot scenes for every room state.
//!
//! Like Settings > Integrations, this is a pure state machine: [`update`] takes one
//! [`RoomsMsg`] and returns the hub calls to make, and every answer comes back as
//! [`RoomsMsg::Answer`], so tests and scenes play the hub by feeding the documented JSON in.

pub mod demo_hub;
pub mod scenes;
pub mod wire;

use std::collections::{BTreeMap, BTreeSet};

use rune::TextEdit;
use serde_json::{Value, json};

use crate::manage::wire::AdminFailure;
use crate::manage::{AdminCall, AdminMethod, AdminOp};
use crate::protocol::ThingRecord;
use crate::state::{Effect, Section, State, SystemTab};
use totem_routines::rooms::{self, HomeLayout, Placement, RoomSource};
use wire::{DeviceLayout, RoomRef};

/// The label for devices in no room.
pub const NO_ROOM: &str = rooms::NO_ROOM_LABEL;
/// What [`State::selected_room`] holds when "No room" is selected. Never a room id: ids are
/// slugs and have no `:`.
pub const NO_ROOM_KEY: &str = ":none";
/// The retained fact the hub keeps the person's room choices in.
pub const LAYOUT_PATH: &str = rooms::LAYOUT_PATH;
pub const LAYOUT_SCHEMA: &str = rooms::LAYOUT_SCHEMA;

/// A token the hub refuses room changes for.
pub const NOT_ALLOWED: &str = "This access token can't change rooms or device names. Ask the person who runs the hub.";
/// A hub without the room routes.
pub const NOT_AVAILABLE: &str = "This hub can't change rooms. Update the hub to change them here.";

/// Whether this app may change rooms on this hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Access {
    /// Not refused yet: the controls are offered.
    #[default]
    Unknown,
    /// The hub refused this token (`403 not_allowed`).
    NotAllowed,
    /// The hub has no room routes.
    NotAvailable,
}

impl Access {
    /// The sentence that replaces the controls, when they are not offered.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::NotAllowed => Some(NOT_ALLOWED),
            Self::NotAvailable => Some(NOT_AVAILABLE),
        }
    }
}

/// What the hub says about one device's ids and own name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HubDevice {
    /// The id the device routes take.
    pub id: String,
    /// The device's own name, restored when the person clears theirs.
    pub own_name: String,
}

/// The rooms of the home and where each device is, as the hub last said.
#[derive(Debug, Clone, Default)]
pub struct Layout {
    /// What the person set, exactly as the hub keeps and publishes it (`home.layout@1`): their
    /// rooms in their order, where they put devices (`None`: no room) and names they gave.
    pub home: HomeLayout,
    /// What `GET /v1/devices` said, by path.
    pub devices: BTreeMap<String, HubDevice>,
    /// What `GET /v1/rooms` listed, until the first layout fact says which rooms are stored.
    pub listed: Vec<RoomRef>,
    /// `true` once the hub shows it keeps rooms (devices carry `room_id`, or the layout fact
    /// arrived). A hub without room routes lists rooms made from its paths, integrations'
    /// names among them, so its list is never shown.
    pub hub_rooms: bool,
    /// [`Layout::home`] with each device's own name where its path can't give it ("Jo's lamp",
    /// "客厅灯"), for the routines code, which names and finds devices only through a layout
    /// ([`routine_layout`]). Made again whenever the rooms or names change.
    pub for_routines: Option<HomeLayout>,
}

/// What the routines code reads as the home's layout: what the person set, and every name a
/// device was given where it was set up that its path can't give back, as `totem` does for its
/// sentences. A name the person gave in the app stays theirs.
pub fn routine_layout(layout: &Layout) -> HomeLayout {
    let mut home = layout.home.clone();
    for (path, device) in &layout.devices {
        if rooms::is_given_name(path, &device.own_name) {
            home.device_names.entry(path.clone()).or_insert_with(|| device.own_name.clone());
        }
    }
    home
}

/// One room in the order the app shows rooms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomEntry {
    pub id: String,
    pub name: String,
    /// Home rows in it.
    pub count: usize,
}

/// Which step of the room picker on a device row is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picker {
    pub path: String,
    /// "New room..." was chosen: the name field shows.
    pub typing: bool,
    pub error: Option<String>,
    pub busy: bool,
}

/// Renaming a device from its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRename {
    pub path: String,
    pub error: Option<String>,
    pub busy: bool,
}

/// Settings > Rooms.
#[derive(Debug, Clone, Default)]
pub struct SettingsRooms {
    pub add: TextEdit,
    pub add_error: Option<String>,
    pub adding: bool,
    /// The room being renamed in place, its error, and whether the hub is answering.
    pub editing: Option<String>,
    pub edit: TextEdit,
    pub edit_error: Option<String>,
    pub saving: bool,
    /// The room whose Remove was pressed once.
    pub remove_armed: Option<String>,
    pub removing: bool,
    /// Rooms whose device list is open.
    pub open: BTreeSet<String>,
    /// One sentence about the last change that did not go through.
    pub notice: Option<String>,
}

/// Everything about rooms that lives beside the rest of [`State`].
#[derive(Debug, Clone, Default)]
pub struct Rooms {
    pub layout: Layout,
    pub access: Access,
    /// Moves sent and not answered yet: the device shows in its new room at once.
    pub pending: BTreeMap<String, Option<String>>,
    /// A room created on the way to moving a device into it, until the hub confirms it.
    pub provisional: Option<RoomRef>,
    pub picker: Option<Picker>,
    pub new_room: TextEdit,
    pub rename: Option<DeviceRename>,
    pub rename_text: TextEdit,
    pub settings: SettingsRooms,
    /// Paths that reported in before the app knew them as devices; each one asks the hub for
    /// its devices again once.
    pub unknown_paths: BTreeSet<String>,
    /// The hub all this came from (its bus id), so a reconnect to the same hub keeps it.
    pub bus_id: String,
}

impl Rooms {
    /// Forgets everything that came from one hub.
    pub fn clear_hub_state(&mut self) {
        *self = Self::default();
    }
}

/// One hub call about rooms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomOp {
    /// `GET /v1/paths`, after a device the app did not know reported in.
    Paths,
    /// `GET /v1/devices`, for each device's room and names.
    Devices,
    /// `GET /v1/rooms`.
    List,
    /// `POST /v1/rooms`, then move `then_move` into it.
    Create { name: String, then_move: Option<String> },
    /// `PATCH /v1/rooms/{id}`.
    Rename(String),
    /// `DELETE /v1/rooms/{id}`.
    Remove(String),
    /// `PUT /v1/devices/{id}/room` for the device at this path.
    Move(String),
    /// `PATCH /v1/devices/{id}` for the device at this path.
    Name(String),
}

/// Every press and every hub answer about rooms.
#[derive(Debug, Clone)]
pub enum RoomsMsg {
    /// Opens or closes the room picker on a device row.
    TogglePicker(String),
    /// Puts a device in a room (`None`: no room).
    Move { path: String, room: Option<String> },
    /// "New room...": the name field in the picker.
    StartNewRoom,
    CancelNewRoom,
    /// Creates the typed room and moves the picker's device into it.
    SubmitNewRoom,
    /// A name field changed: its old error no longer applies.
    Edited,
    StartRenameDevice(String),
    CancelRenameDevice,
    SubmitRenameDevice,
    /// Gives the device its own name back.
    RestoreName(String),
    /// Settings > Rooms.
    ShowSettings,
    SubmitAdd,
    StartRenameRoom(String),
    CancelRenameRoom,
    SubmitRenameRoom,
    ArmRemove(String),
    CancelRemove,
    ConfirmRemove,
    ToggleOpen(String),
    DismissNotice,
    /// The hub answered one call.
    Answer {
        op: RoomOp,
        result: Result<Value, AdminFailure>,
    },
}

/// Turns a room id into one path segment (ids are slugs, but a name can hold any letter).
fn segment(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for byte in id.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn call(op: RoomOp, method: AdminMethod, path: String, body: Option<Value>) -> Effect {
    Effect::Admin(AdminCall {
        op: AdminOp::Rooms(op),
        method,
        path,
        body,
        delay_ms: 0,
    })
}

/// The calls that load rooms after a hub answers its snapshot.
pub fn on_connected(state: &mut State) -> Vec<Effect> {
    let bus_id = match &state.connection {
        crate::state::ConnectionStatus::Connected { bus_id, .. } => bus_id.clone(),
        _ => String::new(),
    };
    if bus_id.is_empty() || state.rooms.bus_id != bus_id {
        state.rooms.clear_hub_state();
        state.rooms.bus_id = bus_id;
    } else {
        // The same hub again (it restarted, or the network dropped): its device ids stay the
        // same, so the rooms, moves still being answered, and an open room choice or rename
        // stay until the hub's answers below replace them.
        state.rooms.unknown_paths.clear();
    }
    vec![
        call(RoomOp::Devices, AdminMethod::Get, "/v1/devices".to_owned(), None),
        call(RoomOp::List, AdminMethod::Get, "/v1/rooms".to_owned(), None),
    ]
}

/// A fact arrived for `path`, which is not one of the devices the app knows: an integration
/// added (here or elsewhere) has brought new devices. Reads the hub's devices again, once per
/// path, so they show on Home and in their rooms without a reload.
pub fn on_unknown_path(state: &mut State, path: &str) -> Vec<Effect> {
    if state.preview_mode
        || !matches!(state.connection, crate::state::ConnectionStatus::Connected { .. })
        || !state.rooms.unknown_paths.insert(path.to_owned())
    {
        return Vec::new();
    }
    vec![
        call(RoomOp::Paths, AdminMethod::Get, "/v1/paths".to_owned(), None),
        call(RoomOp::Devices, AdminMethod::Get, "/v1/devices".to_owned(), None),
    ]
}

/// A device's `name@1` fact: the name it was given where it was set up (Helpers' switches),
/// exactly as typed. The hub only lists a device under that name once the fact is in, so a
/// device read on its first fact can arrive with a name made from its path; this replaces it.
pub fn apply_name_fact(state: &mut State, path: &str, payload: &Value) {
    let Some(name) = payload
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty())
    else {
        return;
    };
    let device = state.rooms.layout.devices.entry(path.to_owned()).or_default();
    if device.own_name != name {
        device.own_name = name.to_owned();
        crate::state::refresh_routine_rooms(state);
    }
}

/// Applies the hub's retained `home.layout@1` fact.
pub fn apply_layout(state: &mut State, payload: &Value) {
    if let Some(fact) = wire::layout_from(payload) {
        if fact == state.rooms.layout.home && state.rooms.layout.hub_rooms {
            return;
        }
        apply_fact(&mut state.rooms.layout, fact);
        if let Some(p) = &state.rooms.provisional
            && state.rooms.layout.home.room(&p.id).is_some()
        {
            state.rooms.provisional = None;
        }
        crate::state::refresh_routine_rooms(state);
    }
}

fn apply_fact(layout: &mut Layout, fact: HomeLayout) {
    layout.hub_rooms = true;
    layout.listed.clear();
    layout.home = fact;
}

fn apply_device(layout: &mut Layout, device: DeviceLayout) {
    let home = &mut layout.home;
    match device.assigned {
        Some(room) => {
            let id = room.as_ref().map(|r| r.id.clone());
            // A room a device was put in is one the hub keeps, even before its layout arrives.
            if let Some(room) = room
                && home.room(&room.id).is_none()
            {
                home.rooms.push(room);
            }
            home.device_rooms.insert(device.path.clone(), id);
        }
        None if device.has_rooms => {
            home.device_rooms.remove(&device.path);
        }
        None => {}
    }
    match device.person_name {
        Some(name) => {
            home.device_names.insert(device.path.clone(), name);
        }
        None if device.has_rooms => {
            home.device_names.remove(&device.path);
        }
        None => {}
    }
    let entry = layout.devices.entry(device.path).or_default();
    if !device.id.is_empty() {
        entry.id = device.id;
    }
    if !device.own_name.is_empty() {
        entry.own_name = device.own_name;
    }
}

fn add_stored(layout: &mut Layout, room: RoomRef) {
    match layout.home.rooms.iter_mut().find(|r| r.id == room.id) {
        Some(existing) => existing.name = room.name,
        None => layout.home.rooms.push(room),
    }
}

impl State {
    /// Authoritative UTF-8 room display names collected from room group Things (such as
    /// `/hue/rooms/g-strum` publishing `name@1` = `"Gästrum"`), falling back to room names
    /// reported by `GET /v1/rooms`.
    pub fn room_names(&self) -> BTreeMap<String, String> {
        let mut names = rooms::extract_room_names(
            self.rooms
                .layout
                .devices
                .iter()
                .filter(|(_, dev)| !dev.own_name.trim().is_empty())
                .map(|(path, dev)| {
                    let owner = self
                        .things
                        .iter()
                        .find(|t| t.primary_path == *path)
                        .and_then(|t| t.owner.as_deref());
                    (path.as_str(), owner, dev.own_name.as_str())
                }),
        );
        for room in self.listed_rooms() {
            names
                .entry(room.id.clone())
                .or_insert_with(|| room.name.clone());
        }
        names
    }

    /// Where `thing` is, by the hub's shared rule ([`rooms::place_with_room_names`]) over what
    /// the person set, with a move in flight winning.
    pub fn placement_of(&self, thing: &ThingRecord) -> Placement {
        let path = thing.primary_path.as_str();
        if let Some(target) = self.rooms.pending.get(path) {
            return Placement {
                room: target.as_ref().map(|id| RoomRef { id: id.clone(), name: self.room_name(id) }),
                source: Some(RoomSource::Assigned),
            };
        }
        let room_names = self.room_names();
        rooms::place_with_room_names(path, thing.owner.as_deref(), &self.rooms.layout.home, &room_names)
    }

    /// The id of the room `thing` is in, or `None` for no room.
    pub fn room_id_for(&self, thing: &ThingRecord) -> Option<String> {
        self.placement_of(thing).room.map(|room| room.id)
    }

    /// The id of the room the device at `path` is in, or `None` for no room. A path that is not
    /// a device (an event's) goes by the rule alone.
    pub fn room_id_of(&self, path: &str) -> Option<String> {
        match self.things.iter().find(|t| t.primary_path == path) {
            Some(thing) => self.room_id_for(thing),
            None => {
                let room_names = self.room_names();
                rooms::place_with_room_names(path, None, &self.rooms.layout.home, &room_names)
                    .room
                    .map(|room| room.id)
            }
        }
    }

    /// The name of the room with this id.
    pub fn room_name(&self, id: &str) -> String {
        if let Some(room) = self.rooms.layout.home.room(id) {
            return room.name.clone();
        }
        if let Some(room) = self.listed_rooms().find(|r| r.id == id) {
            return room.name.clone();
        }
        if let Some(room) = self.rooms.provisional.as_ref().filter(|r| r.id == id) {
            return room.name.clone();
        }
        let room_names = self.room_names();
        self.things
            .iter()
            .filter_map(|t| {
                rooms::place_with_room_names(
                    &t.primary_path,
                    t.owner.as_deref(),
                    &self.rooms.layout.home,
                    &room_names,
                )
                .room
            })
            .find(|r| r.id == id)
            .map(|r| r.name)
            .unwrap_or_else(|| rooms::words_from_segment(id))
    }

    /// The room `path` is in, in words: its name, or "No room".
    pub fn room_label_of(&self, path: &str) -> String {
        self.room_id_of(path)
            .map_or_else(|| NO_ROOM.to_owned(), |id| self.room_name(&id))
    }

    /// Every room in the order the app shows them: the hub's stored rooms in the person's
    /// order (empty ones included), then rooms only a device's layout suggests, by name. Each
    /// with the number of rows Home shows in it.
    pub fn room_list(&self) -> Vec<RoomEntry> {
        let placements: Vec<Placement> = self
            .things
            .iter()
            .filter(|t| self.is_home_row(t))
            .map(|t| self.placement_of(t))
            .collect();
        let listed = rooms::list_rooms(&self.rooms.layout.home, &placements);
        let count_of = |id: &str| listed.iter().find(|r| r.id == id).map_or(0, |r| r.device_count);
        let mut out: Vec<RoomEntry> = Vec::new();
        // The person's rooms in their order, and a room being made on the way to a move. Until
        // the layout fact says which rooms are kept (a guest never reads it), the hub's list
        // comes first: it is in the person's order, and rooms known only from the devices in
        // them are in the devices' order.
        let stored = listed.iter().filter(|r| r.stored).map(|r| (r.id.as_str(), r.name.as_str()));
        let hubs = self.listed_rooms().map(|r| (r.id.as_str(), r.name.as_str()));
        let provisional = self.rooms.provisional.iter().map(|r| (r.id.as_str(), r.name.as_str()));
        let kept: Vec<(&str, &str)> = hubs.chain(stored).chain(provisional).collect();
        for (id, name) in kept {
            if out.iter().any(|r| r.id == id) {
                continue;
            }
            out.push(RoomEntry { id: id.to_owned(), name: name.to_owned(), count: count_of(id) });
        }
        // Then the rooms only a device's integration suggests, by name.
        let mut rest: Vec<RoomEntry> = listed
            .iter()
            .filter(|r| !r.stored && !out.iter().any(|o| o.id == r.id))
            .map(|r| RoomEntry { id: r.id.clone(), name: r.name.clone(), count: r.device_count })
            .collect();
        rest.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.id.cmp(&b.id)));
        out.extend(rest);
        out
    }

    /// The rooms `GET /v1/rooms` listed, while they are the best word on which rooms exist.
    fn listed_rooms(&self) -> impl Iterator<Item = &RoomRef> {
        let layout = &self.rooms.layout;
        layout.listed.iter().filter(|_| layout.hub_rooms)
    }

    /// Home rows in no room.
    pub fn no_room_count(&self) -> usize {
        self.things
            .iter()
            .filter(|t| self.is_home_row(t))
            .filter(|t| self.placement_of(t).room.is_none())
            .count()
    }

    /// `true` when the home has devices and every one of them is in no room.
    pub fn every_device_in_no_room(&self) -> bool {
        let rows = self.home_things_count();
        rows > 0 && self.no_room_count() == rows
    }

    /// `true` when `path` is in the room `key` names: a room id, [`NO_ROOM_KEY`], or a room's
    /// name in any case.
    pub fn path_in_room(&self, path: &str, key: &str) -> bool {
        let room = self.room_id_of(path);
        if key == NO_ROOM_KEY {
            return room.is_none();
        }
        match room {
            Some(id) => id == key || self.room_name(&id).eq_ignore_ascii_case(key),
            None => false,
        }
    }

    /// The selected room's name, for titles.
    pub fn selected_room_label(&self) -> Option<String> {
        let key = self.selected_room.as_deref()?;
        if key == NO_ROOM_KEY {
            return Some(NO_ROOM.to_owned());
        }
        Some(
            self.room_list()
                .into_iter()
                .find(|r| r.id == key || r.name.eq_ignore_ascii_case(key))
                .map_or_else(|| self.room_name(key), |r| r.name),
        )
    }

    /// Resolves what a caller holds (a room id, a name, a path prefix, or "No room") to the
    /// key [`State::selected_room`] keeps, or `None` when no room matches.
    pub fn room_key_for(&self, value: &str) -> Option<String> {
        if value == NO_ROOM_KEY || value.eq_ignore_ascii_case(NO_ROOM) {
            return Some(NO_ROOM_KEY.to_owned());
        }
        let list = self.room_list();
        if let Some(room) = list.iter().find(|r| r.id == value) {
            return Some(room.id.clone());
        }
        let name = if value.starts_with('/') {
            rooms::words_from_segment(value.rsplit('/').next().unwrap_or(value))
        } else {
            value.to_owned()
        };
        list.iter()
            .find(|r| totem_routines::same_name::same(&r.name, &name) || r.id == rooms::room_slug(&name))
            .map(|r| r.id.clone())
    }

    /// The device's un-disambiguated display name: the person's, else its own
    /// ([`rooms::device_name`]).
    fn raw_device_name(&self, path: &str) -> String {
        let own = self.own_device_name(path);
        rooms::device_name(path, &own, &self.rooms.layout.home).to_owned()
    }

    /// The name a device shows: the person's, else its own ([`rooms::device_name`]),
    /// disambiguated deterministically by path when another home device in the same room
    /// (or also in no room) has the same display name.
    pub fn device_name(&self, path: &str) -> String {
        let raw = self.raw_device_name(path);
        let Some(me) = self.things.iter().find(|t| t.primary_path == path && self.is_home_row(t)) else {
            return raw;
        };
        let target_key = totem_routines::same_name::key(&raw);
        if target_key.is_empty() {
            return raw;
        }
        let my_room = self.room_id_for(me);
        let siblings: Vec<(&str, String)> = self
            .things
            .iter()
            .filter(|t| self.is_home_row(t) && self.room_id_for(t) == my_room)
            .map(|t| (t.primary_path.as_str(), self.raw_device_name(&t.primary_path)))
            .collect();
        let has_collision = siblings.iter().any(|(other_path, other_name)| {
            *other_path != path && totem_routines::same_name::key(other_name) == target_key
        });
        if !has_collision {
            return raw;
        }
        let entries: Vec<((), &str, &str)> = siblings
            .iter()
            .map(|(p, n)| ((), *p, n.as_str()))
            .collect();
        let disambiguated = totem_routines::same_name::disambiguate_in_scope(&entries);
        siblings
            .iter()
            .zip(disambiguated)
            .find(|((p, _), _)| *p == path)
            .map_or(raw, |(_, name)| name)
    }

    /// The device's name, or `"{Room} {Name}"` when another device on Home has the same name,
    /// so each can be told apart where it is named on its own (a control's accessible name).
    pub fn distinct_device_name(&self, path: &str) -> String {
        let name = self.device_name(path);
        let key = crate::state::search_key(&name);
        let shared = self.things.iter().any(|thing| {
            thing.primary_path != path
                && self.is_home_row(thing)
                && crate::state::search_key(&self.device_name(&thing.primary_path)) == key
        });
        if shared { self.device_label(path) } else { name }
    }

    /// `"{Room} {Name}"` for the device at `path`, with the room it is really in and the name
    /// the person gave it, or its name alone when it is in no room.
    pub fn device_label(&self, path: &str) -> String {
        let name = self.device_name(path);
        match self.room_id_of(path) {
            Some(id) => rooms::room_and_name(&self.room_name(&id), &name),
            None => name,
        }
    }

    /// The device's own name, as its integration gives it.
    pub fn own_device_name(&self, path: &str) -> String {
        self.rooms
            .layout
            .devices
            .get(path)
            .map(|d| d.own_name.clone())
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| crate::state::human_thing_name(path))
    }

    /// `true` when the person named this device.
    pub fn device_renamed(&self, path: &str) -> bool {
        self.rooms.layout.home.device_names.contains_key(path)
    }

    /// Home rows in the room `id` (or in no room), sorted by name.
    pub fn devices_in_room(&self, id: Option<&str>) -> Vec<&ThingRecord> {
        let mut rows: Vec<&ThingRecord> = self
            .things
            .iter()
            .filter(|t| self.is_home_row(t))
            .filter(|t| self.room_id_for(t).as_deref() == id)
            .collect();
        rows.sort_by_key(|t| self.device_name(&t.primary_path).to_lowercase());
        rows
    }

    /// `true` when the room controls are offered: a hub that has not refused them, and one in
    /// reach (or the demo home).
    pub fn rooms_editable(&self) -> bool {
        self.rooms.access == Access::Unknown && !self.showing_stale_state()
    }

    /// The id the hub's device routes take for the device at `path`.
    fn device_route_id(&self, path: &str) -> Option<String> {
        self.rooms
            .layout
            .devices
            .get(path)
            .map(|d| d.id.clone())
            .filter(|id| !id.is_empty())
            .or_else(|| {
                self.things
                    .iter()
                    .find(|t| t.primary_path == path)
                    .map(|t| t.thing_id.id.clone())
            })
            .filter(|id| crate::protocol::is_safe_path_segment(id))
    }
}

/// Sends `op` to the hub, or to the in-memory hub of the demo home.
fn send(state: &mut State, op: RoomOp, method: AdminMethod, path: String, body: Option<Value>) -> Vec<Effect> {
    if state.preview_mode {
        let result = demo_hub::answer(state, &op, body.as_ref());
        return update(state, RoomsMsg::Answer { op, result });
    }
    if state.showing_stale_state() {
        // Nothing is sent to a hub that can't be reached: the change is turned down at once,
        // in the words every other control uses, so no row waits on an answer that can't come.
        let sentence = crate::devices::command::failure_sentence(
            "hub_offline",
            "",
            &crate::devices::command::DeviceAction::TurnOn,
        );
        let result = Err(AdminFailure::unreachable(sentence));
        return update(state, RoomsMsg::Answer { op, result });
    }
    vec![call(op, method, path, body)]
}

/// The single transition function for [`RoomsMsg`].
pub fn update(state: &mut State, msg: RoomsMsg) -> Vec<Effect> {
    match msg {
        RoomsMsg::TogglePicker(path) => {
            let open = state.rooms.picker.as_ref().is_some_and(|p| p.path == path);
            state.rooms.picker = (!open).then(|| Picker {
                path: path.clone(),
                typing: false,
                error: None,
                busy: false,
            });
            state.rooms.new_room = TextEdit::new("");
            state.devices.failures.remove(&path);
            Vec::new()
        }
        RoomsMsg::Move { path, room } => move_device(state, &path, room, true),
        RoomsMsg::StartNewRoom => {
            if let Some(p) = state.rooms.picker.as_mut() {
                p.typing = true;
                p.error = None;
            }
            state.rooms.new_room = TextEdit::new("");
            Vec::new()
        }
        RoomsMsg::CancelNewRoom => {
            if let Some(p) = state.rooms.picker.as_mut() {
                p.typing = false;
                p.error = None;
            }
            Vec::new()
        }
        RoomsMsg::SubmitNewRoom => submit_new_room(state),
        RoomsMsg::Edited => {
            if let Some(p) = state.rooms.picker.as_mut() {
                p.error = None;
            }
            if let Some(r) = state.rooms.rename.as_mut() {
                r.error = None;
            }
            state.rooms.settings.add_error = None;
            state.rooms.settings.edit_error = None;
            Vec::new()
        }
        RoomsMsg::StartRenameDevice(path) => {
            state.rooms.rename_text = TextEdit::new(state.device_name(&path));
            state.rooms.rename = Some(DeviceRename { path, error: None, busy: false });
            Vec::new()
        }
        RoomsMsg::CancelRenameDevice => {
            state.rooms.rename = None;
            Vec::new()
        }
        RoomsMsg::SubmitRenameDevice => submit_device_name(state),
        RoomsMsg::RestoreName(path) => {
            state.rooms.rename = None;
            name_device(state, &path, None)
        }
        RoomsMsg::ShowSettings => {
            state.section = Section::System;
            state.system_tab = SystemTab::Rooms;
            Vec::new()
        }
        RoomsMsg::SubmitAdd => {
            let name = state.rooms.settings.add.text.trim().to_owned();
            if let Some(problem) = local_name_problem(state, &name, None) {
                state.rooms.settings.add_error = Some(problem);
                return Vec::new();
            }
            state.rooms.settings.adding = true;
            state.rooms.settings.notice = None;
            create(state, name, None)
        }
        RoomsMsg::StartRenameRoom(id) => {
            state.rooms.settings.edit = TextEdit::new(state.room_name(&id));
            state.rooms.settings.editing = Some(id);
            state.rooms.settings.edit_error = None;
            state.rooms.settings.remove_armed = None;
            Vec::new()
        }
        RoomsMsg::CancelRenameRoom => {
            state.rooms.settings.editing = None;
            state.rooms.settings.edit_error = None;
            Vec::new()
        }
        RoomsMsg::SubmitRenameRoom => {
            let Some(id) = state.rooms.settings.editing.clone() else {
                return Vec::new();
            };
            let name = state.rooms.settings.edit.text.trim().to_owned();
            if name == state.room_name(&id) {
                state.rooms.settings.editing = None;
                return Vec::new();
            }
            if let Some(problem) = local_name_problem(state, &name, Some(&id)) {
                state.rooms.settings.edit_error = Some(problem);
                return Vec::new();
            }
            state.rooms.settings.saving = true;
            state.rooms.settings.notice = None;
            send(
                state,
                RoomOp::Rename(id.clone()),
                AdminMethod::Patch,
                format!("/v1/rooms/{}", segment(&id)),
                Some(json!({ "name": name })),
            )
        }
        RoomsMsg::ArmRemove(id) => {
            state.rooms.settings.remove_armed = Some(id);
            state.rooms.settings.editing = None;
            Vec::new()
        }
        RoomsMsg::CancelRemove => {
            state.rooms.settings.remove_armed = None;
            Vec::new()
        }
        RoomsMsg::ConfirmRemove => {
            let Some(id) = state.rooms.settings.remove_armed.clone() else {
                return Vec::new();
            };
            state.rooms.settings.removing = true;
            state.rooms.settings.notice = None;
            send(
                state,
                RoomOp::Remove(id.clone()),
                AdminMethod::Delete,
                format!("/v1/rooms/{}", segment(&id)),
                None,
            )
        }
        RoomsMsg::ToggleOpen(id) => {
            if !state.rooms.settings.open.remove(&id) {
                state.rooms.settings.open.insert(id);
            }
            Vec::new()
        }
        RoomsMsg::DismissNotice => {
            state.rooms.settings.notice = None;
            Vec::new()
        }
        RoomsMsg::Answer { op, result } => {
            let effects = answer(state, op, result);
            crate::state::refresh_routine_rooms(state);
            effects
        }
    }
}

/// Why the hub would turn down `name` for a room or a device (`what`), in the hub's own words.
pub fn name_problem(name: &str, what: &str) -> Option<String> {
    rooms::check_name(name).err().map(|problem| problem.message(what))
}

/// A name the hub would turn down, said before asking it: empty, too long, or already a room.
fn local_name_problem(state: &State, name: &str, renaming: Option<&str>) -> Option<String> {
    if let Some(problem) = name_problem(name, "room") {
        return Some(problem);
    }
    state
        .room_list()
        .into_iter()
        .find(|r| Some(r.id.as_str()) != renaming && r.name.eq_ignore_ascii_case(name.trim()))
        .map(|r| format!("There is already a room called {}. Choose another name.", r.name))
}

fn create(state: &mut State, name: String, then_move: Option<String>) -> Vec<Effect> {
    let body = json!({ "name": name });
    send(
        state,
        RoomOp::Create { name, then_move },
        AdminMethod::Post,
        "/v1/rooms".to_owned(),
        Some(body),
    )
}

fn submit_new_room(state: &mut State) -> Vec<Effect> {
    let Some(path) = state.rooms.picker.as_ref().map(|p| p.path.clone()) else {
        return Vec::new();
    };
    let name = state.rooms.new_room.text.trim().to_owned();
    if let Some(problem) = local_name_problem(state, &name, None) {
        if let Some(p) = state.rooms.picker.as_mut() {
            p.error = Some(problem);
        }
        return Vec::new();
    }
    // The row moves at once into the room being made; it goes back if the hub refuses.
    let room = RoomRef { id: rooms::room_slug(&name), name: name.clone() };
    state.rooms.provisional = Some(room.clone());
    state.rooms.pending.insert(path.clone(), Some(room.id));
    if let Some(p) = state.rooms.picker.as_mut() {
        p.busy = true;
    }
    create(state, name, Some(path))
}

/// Moves a device: the row moves at once, and the hub is asked.
fn move_device(state: &mut State, path: &str, room: Option<String>, close_picker: bool) -> Vec<Effect> {
    if close_picker {
        state.rooms.picker = None;
    }
    state.devices.failures.remove(path);
    let current = state.room_id_of(path);
    if current == room && !state.rooms.pending.contains_key(path) {
        return Vec::new();
    }
    let Some(id) = state.device_route_id(path) else {
        state
            .devices
            .failures
            .insert(path.to_owned(), format!("{} can't be moved from here.", state.device_name(path)));
        return Vec::new();
    };
    state.rooms.pending.insert(path.to_owned(), room.clone());
    send(
        state,
        RoomOp::Move(path.to_owned()),
        AdminMethod::Put,
        format!("/v1/devices/{id}/room"),
        Some(json!({ "room": room })),
    )
}

fn submit_device_name(state: &mut State) -> Vec<Effect> {
    let Some(path) = state.rooms.rename.as_ref().map(|r| r.path.clone()) else {
        return Vec::new();
    };
    let name = state.rooms.rename_text.text.trim().to_owned();
    if let Some(problem) = name_problem(&name, "device") {
        if let Some(r) = state.rooms.rename.as_mut() {
            r.error = Some(problem);
        }
        return Vec::new();
    }
    if name == state.device_name(&path) {
        state.rooms.rename = None;
        return Vec::new();
    }
    // Typing the device's own name back is the same as restoring it.
    let name = (name != state.own_device_name(&path)).then_some(name);
    if let Some(r) = state.rooms.rename.as_mut() {
        r.busy = true;
    }
    name_device(state, &path, name)
}

fn name_device(state: &mut State, path: &str, name: Option<String>) -> Vec<Effect> {
    let Some(id) = state.device_route_id(path) else {
        return Vec::new();
    };
    state.devices.failures.remove(path);
    send(
        state,
        RoomOp::Name(path.to_owned()),
        AdminMethod::Patch,
        format!("/v1/devices/{id}"),
        Some(json!({ "name": name })),
    )
}

/// A refusal that says something about access rather than about this one change.
fn note_access(state: &mut State, failure: &AdminFailure) -> Option<&'static str> {
    let access = if failure.status == 403 || failure.code == "not_allowed" {
        Access::NotAllowed
    } else if failure.status == 405
        || failure.status == 501
        || failure.code == "not_available"
        || (failure.status == 404 && failure.code.is_empty())
    {
        Access::NotAvailable
    } else {
        return None;
    };
    state.rooms.access = access;
    state.rooms.picker = None;
    state.rooms.rename = None;
    state.rooms.settings.editing = None;
    state.rooms.settings.remove_armed = None;
    access.reason()
}

fn answer(state: &mut State, op: RoomOp, result: Result<Value, AdminFailure>) -> Vec<Effect> {
    match op {
        RoomOp::Paths => {
            if let Ok(body) = result
                && let Ok(paths) = serde_json::from_value::<crate::protocol::PathsResponse>(body)
            {
                state.things = paths.paths;
            }
            Vec::new()
        }
        RoomOp::Devices => {
            match result {
                Ok(body) => {
                    let (devices, has_rooms) = wire::devices_from(&body);
                    if !devices.is_empty() && !has_rooms {
                        state.rooms.access = Access::NotAvailable;
                    }
                    state.rooms.layout.hub_rooms |= has_rooms;
                    for device in devices {
                        apply_device(&mut state.rooms.layout, device);
                    }
                }
                // Without the list the rule places every device; nothing can be moved.
                Err(_) => state.rooms.access = Access::NotAvailable,
            }
            Vec::new()
        }
        RoomOp::List => {
            if let Ok(body) = result {
                state.rooms.layout.listed = wire::rooms_from(&body);
            }
            Vec::new()
        }
        RoomOp::Create { then_move, .. } => {
            state.rooms.settings.adding = false;
            match result {
                Ok(body) => {
                    let created = wire::room_from(&body);
                    let provisional = state.rooms.provisional.take();
                    if let Some(room) = created.clone() {
                        add_stored(&mut state.rooms.layout, room);
                    }
                    if then_move.is_none() {
                        state.rooms.settings.add = TextEdit::new("");
                        state.rooms.settings.add_error = None;
                        return Vec::new();
                    }
                    let Some(path) = then_move else { return Vec::new() };
                    state.rooms.pending.remove(&path);
                    state.rooms.picker = None;
                    let target = created.or(provisional).map(|r| r.id);
                    move_device(state, &path, target, true)
                }
                Err(failure) => {
                    state.rooms.provisional = None;
                    if let Some(path) = &then_move {
                        state.rooms.pending.remove(path);
                    }
                    let reason = note_access(state, &failure);
                    let field_error = reason.is_none()
                        && (failure.field.as_deref() == Some("name") || failure.code == "room_exists");
                    let message = reason.map_or(failure.message, str::to_owned);
                    match then_move {
                        Some(path) => {
                            if field_error && let Some(p) = state.rooms.picker.as_mut() {
                                p.error = Some(message);
                                p.busy = false;
                            } else {
                                state.rooms.picker = None;
                                let name = state.device_name(&path);
                                let sentence = match reason {
                                    Some(_) => format!("{name} wasn't moved."),
                                    None => format!("{name} wasn't moved. {message}"),
                                };
                                state.devices.failures.insert(path, sentence);
                            }
                        }
                        None if field_error => state.rooms.settings.add_error = Some(message),
                        None => state.rooms.settings.notice = Some(message),
                    }
                    Vec::new()
                }
            }
        }
        RoomOp::Rename(id) => {
            state.rooms.settings.saving = false;
            match result {
                Ok(body) => {
                    if let Some(room) = wire::room_from(&body) {
                        add_stored(&mut state.rooms.layout, room);
                    } else {
                        let name = state.rooms.settings.edit.text.trim().to_owned();
                        add_stored(&mut state.rooms.layout, RoomRef { id: id.clone(), name });
                    }
                    if state.rooms.settings.editing.as_deref() == Some(id.as_str()) {
                        state.rooms.settings.editing = None;
                    }
                }
                Err(failure) => {
                    let reason = note_access(state, &failure);
                    let field = reason.is_none()
                        && (failure.field.as_deref() == Some("name") || failure.code == "room_exists");
                    let message = reason.map_or(failure.message, str::to_owned);
                    if field {
                        state.rooms.settings.edit_error = Some(message);
                    } else {
                        state.rooms.settings.editing = None;
                        state.rooms.settings.notice = Some(message);
                    }
                }
            }
            Vec::new()
        }
        RoomOp::Remove(id) => {
            state.rooms.settings.removing = false;
            state.rooms.settings.remove_armed = None;
            match result {
                Ok(_) => {
                    // Its devices go to no room, explicitly, so a suggestion can't bring it back.
                    let paths: Vec<String> = state
                        .things
                        .iter()
                        .filter(|t| state.room_id_for(t).as_deref() == Some(id.as_str()))
                        .map(|t| t.primary_path.clone())
                        .collect();
                    let home = &mut state.rooms.layout.home;
                    for path in paths {
                        home.device_rooms.insert(path, None);
                    }
                    for room in home.device_rooms.values_mut() {
                        if room.as_deref() == Some(id.as_str()) {
                            *room = None;
                        }
                    }
                    home.rooms.retain(|r| r.id != id);
                    state.rooms.layout.listed.retain(|r| r.id != id);
                    state.rooms.settings.open.remove(&id);
                    if state.selected_room.as_deref() == Some(id.as_str()) {
                        state.selected_room = None;
                    }
                }
                Err(failure) if failure.code == "unknown_room" => {
                    state.rooms.layout.home.rooms.retain(|r| r.id != id);
                    state.rooms.layout.listed.retain(|r| r.id != id);
                }
                Err(failure) => {
                    let reason = note_access(state, &failure);
                    state.rooms.settings.notice = Some(reason.map_or(failure.message, str::to_owned));
                }
            }
            Vec::new()
        }
        RoomOp::Move(path) => {
            let target = state.rooms.pending.remove(&path);
            match result {
                Ok(body) => match wire::device_from(&body) {
                    Some(device) => apply_device(&mut state.rooms.layout, device),
                    None => {
                        if let Some(target) = target {
                            state.rooms.layout.home.device_rooms.insert(path, target);
                        }
                    }
                },
                Err(failure) => {
                    let reason = note_access(state, &failure);
                    let name = state.device_name(&path);
                    // An access refusal is said once, where the controls were; the row only
                    // says where the device stayed.
                    let message = match reason {
                        Some(_) => String::new(),
                        None if failure.code == "unknown_room" => {
                            " That room was removed. Pick another.".to_owned()
                        }
                        None => format!(" {}", failure.message),
                    };
                    let stayed = state.room_label_of(&path);
                    let sentence = if stayed == NO_ROOM {
                        format!("{name} wasn't moved.{message}")
                    } else {
                        format!("{name} stayed in {stayed}.{message}")
                    };
                    state.devices.failures.insert(path, sentence);
                }
            }
            Vec::new()
        }
        RoomOp::Name(path) => {
            match result {
                Ok(body) => {
                    state.rooms.rename = None;
                    match wire::device_from(&body) {
                        Some(device) => apply_device(&mut state.rooms.layout, device),
                        None => {
                            state.rooms.layout.home.device_names.remove(&path);
                        }
                    }
                }
                Err(failure) => {
                    let reason = note_access(state, &failure);
                    let message = reason.map_or(failure.message, str::to_owned);
                    match state.rooms.rename.as_mut().filter(|r| r.path == path) {
                        Some(r) if reason.is_none() && failure.field.as_deref() == Some("name") => {
                            r.error = Some(message);
                            r.busy = false;
                        }
                        _ => {
                            state.rooms.rename = None;
                            let name = state.device_name(&path);
                            let sentence = match reason {
                                Some(_) => format!("{name} kept its name."),
                                None => format!("{name} kept its name. {message}"),
                            };
                            state.devices.failures.insert(path, sentence);
                        }
                    }
                }
            }
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests;
