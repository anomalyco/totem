//! Rooms: which room each device is in, moving devices between rooms, naming devices, and
//! Settings > Rooms.
//!
//! - The rule that decides a device's room and name is the hub's own, shared in
//!   [`wrath_routines::rooms`]: the app keeps what the person set as the same
//!   [`HomeLayout`](wrath_routines::rooms::HomeLayout) the hub publishes, and places every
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
use std::sync::Arc;
use wrath_routines::Home;

use rune::TextEdit;
use serde_json::{Value, json};

use crate::manage::wire::AdminFailure;
use crate::manage::{AdminCall, AdminMethod, AdminOp};
use crate::protocol::ThingRecord;
use crate::state::{Effect, Section, State, SystemTab};
use wrath_routines::rooms::{self, HomeLayout, Placement, RoomSource};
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
    /// Room hint for guests and older hubs whose own names included suffixes.
    suggestion: Option<String>,
    named_at: Option<u64>,
}

/// One immutable projection per snapshot, shared by views, routines and cloned layouts.
#[derive(Debug, Default)]
pub struct RoomIndex {
    pub(crate) layout: HomeLayout,
    placements: BTreeMap<String, Placement>,
    pub(crate) home_rows: BTreeSet<String>,
    counts: BTreeMap<String, usize>,
    names: BTreeMap<String, String>,
    rooms: Vec<rooms::ListedRoom>,
    by_room: BTreeMap<Option<String>, Vec<usize>>,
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
    /// A retained layout outranks list requests made before it arrived.
    received_layout: Option<u64>,
    pub room_index: Option<Arc<RoomIndex>>,
}

/// Which step of the room picker on a device row is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picker {
    pub path: String,
    pub step: PickerStep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerStep {
    Choose,
    Naming { error: Option<String> },
    Creating,
}

impl Picker {
    pub fn error(&self) -> Option<&str> {
        match &self.step {
            PickerStep::Naming { error } => error.as_deref(),
            _ => None,
        }
    }
}

/// Renaming a device from its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRename {
    pub path: String,
    pub step: RenameStep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenameStep {
    Editing { error: Option<String> },
    Saving,
}

impl DeviceRename {
    pub fn saving(&self) -> bool {
        self.step == RenameStep::Saving
    }

    pub fn error(&self) -> Option<&str> {
        match &self.step {
            RenameStep::Editing { error } => error.as_deref(),
            RenameStep::Saving => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RoomEdit {
    #[default]
    Idle,
    Adding,
    Editing { id: String, error: Option<String> },
    Saving { id: String, name: String },
    RemoveArmed { id: String },
    Removing { id: String },
}

impl RoomEdit {
    pub fn busy(&self) -> bool {
        matches!(self, Self::Adding | Self::Saving { .. } | Self::Removing { .. })
    }

    pub fn editing(&self) -> Option<&str> {
        match self {
            Self::Editing { id, .. } | Self::Saving { id, .. } => Some(id),
            _ => None,
        }
    }

    pub fn remove_target(&self) -> Option<&str> {
        match self {
            Self::RemoveArmed { id } | Self::Removing { id } => Some(id),
            _ => None,
        }
    }

    pub fn edit_error(&self) -> Option<&str> {
        match self {
            Self::Editing { error, .. } => error.as_deref(),
            _ => None,
        }
    }
}

/// Settings > Rooms. Text inputs keep stable addresses across transitions.
#[derive(Debug, Clone, Default)]
pub struct SettingsRooms {
    pub add: TextEdit,
    pub add_error: Option<String>,
    pub edit: TextEdit,
    pub operation: RoomEdit,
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
    serial: u64,
    requests: BTreeMap<RoomOp, u64>,
}

impl Rooms {
    fn begin(&mut self, op: &RoomOp) -> u64 {
        self.serial += 1;
        self.requests.insert(op.clone(), self.serial);
        self.serial
    }

    /// Forgets everything that came from one hub.
    pub fn clear_hub_state(&mut self) {
        *self = Self { serial: self.serial, ..Self::default() };
    }
}

/// One hub call about rooms.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
        serial: u64,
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

fn call(rooms: &mut Rooms, op: RoomOp, method: AdminMethod, path: String, body: Option<Value>) -> Effect {
    let serial = rooms.begin(&op);
    Effect::Admin(AdminCall {
        op: AdminOp::Rooms(op, serial),
        method,
        path,
        body,
        delay_ms: 0,
    })
}

/// The calls that load rooms after a hub answers its snapshot.
pub fn on_connected(state: &mut State) -> Vec<Effect> {
    let bus_id = match &state.connection {
        crate::state::SessionState::Connected { bus_id, .. } => bus_id.clone(),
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
        state.rooms.layout.received_layout = None;
        state.rooms.requests.remove(&RoomOp::Paths);
        for device in state.rooms.layout.devices.values_mut() {
            device.named_at = None;
        }
    }
    state.refresh_room_index();
    vec![
        call(&mut state.rooms, RoomOp::Devices, AdminMethod::Get, "/v1/devices".to_owned(), None),
        call(&mut state.rooms, RoomOp::List, AdminMethod::Get, "/v1/rooms".to_owned(), None),
    ]
}

/// A fact arrived for `path`, which is not one of the devices the app knows: an integration
/// added (here or elsewhere) has brought new devices. Reads the hub's devices again, once per
/// path, so they show on Home and in their rooms without a reload.
pub fn on_unknown_path(state: &mut State, path: &str) -> Vec<Effect> {
    if !state.connection.is_connected()
        || !state.rooms.unknown_paths.insert(path.to_owned())
    {
        return Vec::new();
    }
    vec![
        call(&mut state.rooms, RoomOp::Paths, AdminMethod::Get, "/v1/paths".to_owned(), None),
        call(&mut state.rooms, RoomOp::Devices, AdminMethod::Get, "/v1/devices".to_owned(), None),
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
    if device.named_at.replace(state.rooms.serial).is_none() || device.own_name != name {
        if rooms::suggested_room_path(None, path).as_deref() == Some(path) {
            device.suggestion = None;
        }
        device.own_name = name.to_owned();
        crate::state::refresh_routine_rooms(state);
    }
}

/// Applies the hub's retained `home.layout@1` fact.
pub fn apply_layout(state: &mut State, payload: &Value) {
    if let Some(fact) = wire::layout_from(payload) {
        let layout = &mut state.rooms.layout;
        // Even an identical retained snapshot supersedes earlier HTTP replies.
        if layout.received_layout.replace(state.rooms.serial).is_some() && fact == layout.home {
            return;
        }
        layout.hub_rooms = true;
        layout.listed.clear();
        state.rooms.pending.retain(|path, _| {
            layout.home.device_rooms.get(path) == fact.device_rooms.get(path)
        });
        layout.home = fact;
        if let Some(p) = &state.rooms.provisional
            && state.rooms.layout.home.room(&p.id).is_some()
        {
            state.rooms.provisional = None;
        }
        crate::state::refresh_routine_rooms(state);
    }
}

fn apply_device(layout: &mut Layout, device: DeviceLayout) {
    let entry = layout.devices.entry(device.path.clone()).or_default();
    if !device.id.is_empty() {
        entry.id = device.id;
    }
    if entry.named_at.is_none() && !device.own_name.is_empty() {
        entry.suggestion = device.suggestion;
        entry.own_name = device.own_name;
    }
    if layout.received_layout.is_some() {
        return;
    }
    let home = &mut layout.home;
    if let Some(room) = device.assigned {
        assign(home, device.path.clone(), room);
    } else if device.has_rooms {
        home.device_rooms.remove(&device.path);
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
}

fn assign(home: &mut HomeLayout, path: String, room: Option<RoomRef>) {
    home.device_rooms.insert(path, room.as_ref().map(|r| r.id.clone()));
    if let Some(room) = room && home.room(&room.id).is_none() {
        home.rooms.push(room);
    }
}

fn add_stored(layout: &mut Layout, room: RoomRef) {
    match layout.home.rooms.iter_mut().find(|r| r.id == room.id) {
        Some(existing) => existing.name = room.name,
        None => layout.home.rooms.push(room),
    }
}

impl State {
    /// Rebuild once on a change to paths, names, layout or pending moves.
    pub(crate) fn refresh_room_index(&mut self) {
        let layout = &self.rooms.layout;
        let mut index = RoomIndex { layout: layout.home.clone(), ..RoomIndex::default() };
        let listed = layout.listed.iter().filter(|_| layout.hub_rooms);
        index.layout.rooms.clear();
        for room in listed.chain(&layout.home.rooms).chain(&self.rooms.provisional) {
            if index.names.insert(room.id.clone(), room.name.clone()).is_none() {
                index.layout.rooms.push(room.clone());
            }
        }
        // Keep the list order but prefer a rename confirmed since that list was sent.
        for room in &mut index.layout.rooms {
            room.name.clone_from(&index.names[&room.id]);
        }

        // A group fact can arrive before its path. A guest may see only the child.
        let mut groups = BTreeMap::new();
        for (path, device) in &layout.devices {
            if rooms::suggested_room_path(None, path).as_deref() == Some(path) {
                groups.insert(path.clone(), device.suggestion.as_ref().unwrap_or(&device.own_name).clone());
            }
        }
        for thing in &self.things {
            let path = &thing.primary_path;
            if let Some(name) = layout.devices.get(path).and_then(|d| d.suggestion.as_ref())
                && let Some(group) = rooms::suggested_room_path(rooms::integration_of(thing.owner.as_deref()), path)
            {
                groups.entry(group).or_insert_with(|| name.clone());
            }
        }
        index.layout.group_names = Some(groups);
        let parents = crate::devices::sibling_fold_parents(&self.things);
        let mut devices = Vec::new();
        for (row, thing) in self.things.iter().enumerate() {
            let path = &thing.primary_path;
            if index.placements.contains_key(path) {
                continue;
            }
            let placement = match self.rooms.pending.get(path) {
                Some(target) => Placement {
                    room: target.as_ref().map(|id| RoomRef {
                        id: id.clone(),
                        name: index.names.get(id).cloned().unwrap_or_else(|| rooms::words_from_segment(id)),
                    }),
                    source: Some(RoomSource::Assigned),
                },
                None => rooms::place(path, thing.owner.as_deref(), &index.layout),
            };
            if let Some(room) = &placement.room {
                index.names.entry(room.id.clone()).or_insert_with(|| room.name.clone());
            }
            if crate::state::is_home_thing(thing) && !crate::devices::is_folded_with_parents(thing, &parents) {
                index.home_rows.insert(path.clone());
                index.by_room.entry(placement.room_id().map(str::to_owned)).or_default().push(row);
            }
            let schemas = thing.schemas_emitted.iter().chain(&thing.schemas_accepted).map(String::as_str);
            if wrath_routines::names::listed_device(path, schemas) {
                devices.push((path, self.own_device_name(path)));
            }
            index.placements.insert(path.clone(), placement);
        }
        let placements = index.home_rows.iter().map(|path| &index.placements[path]);
        index.rooms = rooms::list_rooms(&index.layout, placements);
        index.rooms[index.layout.rooms.len()..].sort_by_cached_key(|r| r.name.to_lowercase());

        let labels = wrath_routines::names::display_names(devices.iter().map(|(path, own)| {
            (path.as_str(), index.placements[*path].room_id(), own.as_str())
        }), &layout.home);
        for ((path, _), name) in devices.into_iter().zip(labels) {
            if index.home_rows.contains(path) {
                *index.counts.entry(crate::state::search_key(&name)).or_default() += 1;
            }
            index.layout.device_names.insert(path.clone(), name);
        }
        self.rooms.layout.room_index = Some(Arc::new(index));
    }

    pub fn placement_of(&self, thing: &ThingRecord) -> Placement {
        let path = &thing.primary_path;
        self.rooms.layout.room_index.as_ref().and_then(|i| i.placements.get(path)).cloned()
            .unwrap_or_else(|| rooms::place(path, thing.owner.as_deref(), self.layout()))
    }

    pub fn room_id_for(&self, thing: &ThingRecord) -> Option<String> {
        self.placement_of(thing).room.map(|r| r.id)
    }

    pub fn room_id_of(&self, path: &str) -> Option<String> {
        match self.rooms.layout.room_index.as_ref().and_then(|i| i.placements.get(path)) {
            Some(placement) => placement.room_id().map(str::to_owned),
            None => rooms::place(path, None, self.layout()).room.map(|r| r.id),
        }
    }

    pub fn room_name(&self, id: &str) -> String {
        self.rooms.layout.room_index.as_ref().and_then(|i| i.names.get(id)).cloned()
            .unwrap_or_else(|| rooms::words_from_segment(id))
    }

    pub fn room_label_of(&self, path: &str) -> String {
        self.room_id_of(path).map_or_else(|| NO_ROOM.to_owned(), |id| self.room_name(&id))
    }

    pub fn room_list(&self) -> &[rooms::ListedRoom] {
        self.rooms.layout.room_index.as_ref().map_or(&[], |i| i.rooms.as_slice())
    }

    pub fn no_room_count(&self) -> usize {
        self.rooms.layout.room_index.as_ref().and_then(|i| i.by_room.get(&None)).map_or(0, Vec::len)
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
                .iter()
                .find(|r| r.id == key || r.name.eq_ignore_ascii_case(key))
                .map_or_else(|| self.room_name(key), |r| r.name.clone()),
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
            .find(|r| wrath_routines::same_name::same(&r.name, &name) || r.id == rooms::room_slug(&name))
            .map(|r| r.id.clone())
    }

    /// The name a device shows: the person's, else its own ([`rooms::device_name`]).
    pub fn device_name(&self, path: &str) -> String {
        self.layout().device_names.get(path).cloned().unwrap_or_else(|| self.own_device_name(path))
    }

    /// The device's name, or `"{Room} {Name}"` when another device on Home has the same name,
    /// so each can be told apart where it is named on its own (a control's accessible name).
    pub fn distinct_device_name(&self, path: &str) -> String {
        let name = self.device_name(path);
        let key = crate::state::search_key(&name);
        let shared = self.rooms.layout.room_index.as_ref().is_some_and(|index| {
            index.counts.get(&key).copied().unwrap_or(0) > usize::from(index.home_rows.contains(path))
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
        let mut rows: Vec<_> = self.rooms.layout.room_index.as_ref()
            .and_then(|i| i.by_room.get(&id.map(str::to_owned)))
            .into_iter().flatten().filter_map(|&row| self.things.get(row)).collect();
        rows.sort_by_cached_key(|t| self.device_name(&t.primary_path).to_lowercase());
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
    if state.connection.is_demo() {
        let result = demo_hub::answer(state, &op, body.as_ref());
        let serial = state.rooms.begin(&op);
        return update(state, RoomsMsg::Answer { op, serial, result });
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
        let serial = state.rooms.begin(&op);
        return update(state, RoomsMsg::Answer { op, serial, result });
    }
    vec![call(&mut state.rooms, op, method, path, body)]
}

/// The single transition function for [`RoomsMsg`].
pub fn update(state: &mut State, msg: RoomsMsg) -> Vec<Effect> {
    match msg {
        RoomsMsg::TogglePicker(path) => {
            let open = state.rooms.picker.as_ref().is_some_and(|p| p.path == path);
            state.rooms.picker = (!open).then(|| Picker {
                path: path.clone(),
                step: PickerStep::Choose,
            });
            state.rooms.new_room = TextEdit::new("");
            state.devices.failures.remove(&path);
            Vec::new()
        }
        RoomsMsg::Move { path, room } => move_device(state, &path, room, true),
        RoomsMsg::StartNewRoom => {
            if let Some(p) = state.rooms.picker.as_mut() && p.step == PickerStep::Choose {
                p.step = PickerStep::Naming { error: None };
                state.rooms.new_room = TextEdit::new("");
            }
            Vec::new()
        }
        RoomsMsg::CancelNewRoom => {
            if let Some(p) = state.rooms.picker.as_mut() && matches!(p.step, PickerStep::Naming { .. }) {
                p.step = PickerStep::Choose;
            }
            Vec::new()
        }
        RoomsMsg::SubmitNewRoom => submit_new_room(state),
        RoomsMsg::Edited => {
            if let Some(Picker { step: PickerStep::Naming { error }, .. }) = &mut state.rooms.picker {
                *error = None;
            }
            if let Some(DeviceRename { step: RenameStep::Editing { error }, .. }) = &mut state.rooms.rename {
                *error = None;
            }
            state.rooms.settings.add_error = None;
            if let RoomEdit::Editing { error, .. } = &mut state.rooms.settings.operation { *error = None; }
            Vec::new()
        }
        RoomsMsg::StartRenameDevice(path) => {
            state.rooms.rename_text = TextEdit::new(state.device_name(&path));
            state.rooms.rename = Some(DeviceRename { path, step: RenameStep::Editing { error: None } });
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
        RoomsMsg::SubmitAdd | RoomsMsg::StartRenameRoom(_) | RoomsMsg::ArmRemove(_)
            if state.rooms.settings.operation.busy() => Vec::new(),
        RoomsMsg::SubmitAdd => {
            let name = state.rooms.settings.add.text.trim().to_owned();
            if let Some(problem) = local_name_problem(state, &name, None) {
                state.rooms.settings.add_error = Some(problem);
                return Vec::new();
            }
            state.rooms.settings.operation = RoomEdit::Adding;
            state.rooms.settings.notice = None;
            create(state, name, None)
        }
        RoomsMsg::StartRenameRoom(id) => {
            state.rooms.settings.edit = TextEdit::new(state.room_name(&id));
            state.rooms.settings.operation = RoomEdit::Editing { id, error: None };
            Vec::new()
        }
        RoomsMsg::CancelRenameRoom => {
            if matches!(state.rooms.settings.operation, RoomEdit::Editing { .. }) {
                state.rooms.settings.operation = RoomEdit::Idle;
            }
            Vec::new()
        }
        RoomsMsg::SubmitRenameRoom => {
            let RoomEdit::Editing { id, .. } = &state.rooms.settings.operation else { return Vec::new() };
            let id = id.clone();
            let name = state.rooms.settings.edit.text.trim().to_owned();
            if name == state.room_name(&id) {
                state.rooms.settings.operation = RoomEdit::Idle;
                return Vec::new();
            }
            if let Some(problem) = local_name_problem(state, &name, Some(&id)) {
                state.rooms.settings.operation = RoomEdit::Editing { id, error: Some(problem) };
                return Vec::new();
            }
            state.rooms.settings.operation = RoomEdit::Saving { id: id.clone(), name: name.clone() };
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
            state.rooms.settings.operation = RoomEdit::RemoveArmed { id };
            Vec::new()
        }
        RoomsMsg::CancelRemove => {
            if matches!(state.rooms.settings.operation, RoomEdit::RemoveArmed { .. }) {
                state.rooms.settings.operation = RoomEdit::Idle;
            }
            Vec::new()
        }
        RoomsMsg::ConfirmRemove => {
            let RoomEdit::RemoveArmed { id } = &state.rooms.settings.operation else { return Vec::new() };
            let id = id.clone();
            state.rooms.settings.operation = RoomEdit::Removing { id: id.clone() };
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
        RoomsMsg::Answer { op, serial, result } => {
            if state.rooms.requests.get(&op).copied().unwrap_or_default() != serial {
                return Vec::new();
            }
            state.rooms.requests.remove(&op);
            let effects = answer(state, op, serial, result);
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
        .iter()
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
    if state.rooms.provisional.is_some() { return Vec::new() }
    let Some(Picker { path, step: PickerStep::Naming { .. } }) = &state.rooms.picker else {
        return Vec::new();
    };
    let path = path.clone();
    let name = state.rooms.new_room.text.trim().to_owned();
    if let Some(problem) = local_name_problem(state, &name, None) {
        if let Some(p) = state.rooms.picker.as_mut() {
            p.step = PickerStep::Naming { error: Some(problem) };
        }
        return Vec::new();
    }
    // The row moves at once into the room being made; it goes back if the hub refuses.
    let room = RoomRef { id: rooms::room_slug(&name), name: name.clone() };
    state.rooms.provisional = Some(room.clone());
    state.rooms.pending.insert(path.clone(), Some(room.id));
    state.refresh_room_index();
    if let Some(p) = state.rooms.picker.as_mut() {
        p.step = PickerStep::Creating;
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
    state.refresh_room_index();
    send(
        state,
        RoomOp::Move(path.to_owned()),
        AdminMethod::Put,
        format!("/v1/devices/{id}/room"),
        Some(json!({ "room": room })),
    )
}

fn submit_device_name(state: &mut State) -> Vec<Effect> {
    let Some(path) = state.rooms.rename.as_ref().filter(|r| !r.saving()).map(|r| r.path.clone()) else {
        return Vec::new();
    };
    let name = state.rooms.rename_text.text.trim().to_owned();
    if let Some(problem) = name_problem(&name, "device") {
        if let Some(r) = state.rooms.rename.as_mut() {
            r.step = RenameStep::Editing { error: Some(problem) };
        }
        return Vec::new();
    }
    if name == state.device_name(&path) {
        state.rooms.rename = None;
        return Vec::new();
    }
    // Typing the device's own name back is the same as restoring it.
    let name = (name != state.own_device_name(&path)).then_some(name);
    name_device(state, &path, name)
}

fn name_device(state: &mut State, path: &str, name: Option<String>) -> Vec<Effect> {
    let Some(id) = state.device_route_id(path) else {
        return Vec::new();
    };
    if let Some(r) = state.rooms.rename.as_mut().filter(|r| r.path == path) {
        r.step = RenameStep::Saving;
    }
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
    state.rooms.settings.operation = RoomEdit::Idle;
    access.reason()
}

fn answer(state: &mut State, op: RoomOp, serial: u64, result: Result<Value, AdminFailure>) -> Vec<Effect> {
    let fresh = state.rooms.layout.received_layout.is_none_or(|at| serial > at);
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
                    let layout = &mut state.rooms.layout;
                    layout.hub_rooms |= has_rooms;
                    // A complete listing replaces old entries, including groups that
                    // vanished. Preserve facts delivered after the request started.
                    if body["devices"].is_array() {
                        layout.devices.retain(|_, d| d.named_at.is_some_and(|at| at >= serial));
                    }
                    for device in devices {
                        apply_device(layout, device);
                    }
                }
                // Without the list the rule places every device; nothing can be moved.
                Err(_) => state.rooms.access = Access::NotAvailable,
            }
            Vec::new()
        }
        RoomOp::List => {
            if state.rooms.layout.received_layout.is_none() && let Ok(body) = result {
                state.rooms.layout.listed = wire::rooms_from(&body);
            }
            Vec::new()
        }
        RoomOp::Create { then_move, .. } => {
            if then_move.is_none() && state.rooms.settings.operation == RoomEdit::Adding {
                state.rooms.settings.operation = RoomEdit::Idle;
            }
            match result {
                Ok(body) => {
                    let created = wire::room_from(&body);
                    let provisional = then_move.as_ref().and_then(|_| state.rooms.provisional.take());
                    if fresh && let Some(room) = created.clone() {
                        add_stored(&mut state.rooms.layout, room);
                    }
                    if then_move.is_none() {
                        state.rooms.settings.add = TextEdit::new("");
                        state.rooms.settings.add_error = None;
                        return Vec::new();
                    }
                    let Some(path) = then_move else { return Vec::new() };
                    state.rooms.pending.remove(&path);
                    state.refresh_room_index();
                    if state.rooms.picker.as_ref().is_some_and(|p| p.path == path && p.step == PickerStep::Creating) {
                        state.rooms.picker = None;
                    }
                    let target = created.or(provisional).map(|r| r.id);
                    move_device(state, &path, target, false)
                }
                Err(failure) => {
                    if let Some(path) = &then_move {
                        state.rooms.provisional = None;
                        state.rooms.pending.remove(path);
                        state.refresh_room_index();
                    }
                    let reason = note_access(state, &failure);
                    let field_error = reason.is_none()
                        && (failure.field.as_deref() == Some("name") || failure.code == "room_exists");
                    let message = reason.map_or(failure.message, str::to_owned);
                    match then_move {
                        Some(path) => {
                            let current = state.rooms.picker.as_mut().filter(|p| p.path == path && p.step == PickerStep::Creating);
                            if field_error && let Some(p) = current {
                                p.step = PickerStep::Naming { error: Some(message) };
                            } else {
                                if current.is_some() { state.rooms.picker = None; }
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
            let RoomEdit::Saving { id: target, name } = &state.rooms.settings.operation else { return Vec::new() };
            if *target != id { return Vec::new() }
            let name = name.clone();
            state.rooms.settings.operation = RoomEdit::Idle;
            match result {
                Ok(body) => {
                    if fresh {
                        let room = wire::room_from(&body).unwrap_or(RoomRef { id, name });
                        add_stored(&mut state.rooms.layout, room);
                    }
                }
                Err(failure) => {
                    let reason = note_access(state, &failure);
                    let field = reason.is_none()
                        && (failure.field.as_deref() == Some("name") || failure.code == "room_exists");
                    let message = reason.map_or(failure.message, str::to_owned);
                    if field {
                        state.rooms.settings.operation = RoomEdit::Editing { id, error: Some(message) };
                    } else {
                        state.rooms.settings.notice = Some(message);
                    }
                }
            }
            Vec::new()
        }
        RoomOp::Remove(id) => {
            if !matches!(&state.rooms.settings.operation, RoomEdit::Removing { id: target } if *target == id) {
                return Vec::new();
            }
            state.rooms.settings.operation = RoomEdit::Idle;
            match result {
                Ok(_) if !fresh => {}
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
                Err(failure) if fresh && failure.code == "unknown_room" => {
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
                Ok(body) => {
                    if fresh {
                        let home = &mut state.rooms.layout.home;
                        if let Some(room) = wire::device_from(&body).and_then(|d| d.assigned) {
                            assign(home, path, room);
                        } else if let Some(target) = target {
                            home.device_rooms.insert(path, target);
                        }
                    }
                }
                Err(failure) => {
                    state.refresh_room_index();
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
            let current = state.rooms.rename.as_ref().is_some_and(|r| r.path == path && r.saving());
            match result {
                Ok(body) => {
                    if current { state.rooms.rename = None; }
                    if fresh {
                        let names = &mut state.rooms.layout.home.device_names;
                        if let Some(name) = wire::device_from(&body).and_then(|d| d.person_name) {
                            names.insert(path, name);
                        } else {
                            names.remove(&path);
                        }
                    }
                }
                Err(failure) => {
                    let reason = note_access(state, &failure);
                    let message = reason.map_or(failure.message, str::to_owned);
                    match state.rooms.rename.as_mut().filter(|_| current) {
                        Some(r) if reason.is_none() && failure.field.as_deref() == Some("name") => {
                            r.step = RenameStep::Editing { error: Some(message) };
                        }
                        _ => {
                            if current { state.rooms.rename = None; }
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
