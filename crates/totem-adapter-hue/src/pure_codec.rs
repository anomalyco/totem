//! Pure functional core of the Hue CLIP v2 adapter.
//!
//! Every piece of Hue topology projection and every outbound CLIP v2 command encoding lives
//! here, and nothing else does. This module is a total function from values to values: no
//! task runtime, no clock, no locks, no sockets, no filesystem, no randomness, no logging, no
//! interior mutability and no failure paths that can abort the process. The imperative shell
//! in `crate::adapter` owns every effect and simply performs whatever this module returns.
//!
//! The algebra is `(HueState, HueInput) -> (HueState, Vec<HueEffect>)`, published both as the
//! free function [`reduce`] and as the stateful wrapper [`HueReducer`]. Replaying the same
//! inputs from the same starting state always yields the same effects in the same order, which
//! is what the replay tests in `tests/hue_boundary_rules.rs` rely on.
//!
//! Determinism is structural: every map and set in this module is ordered (`BTreeMap` and
//! `BTreeSet`), so effect order is a function of input order alone and never of hashing.

use std::collections::{BTreeMap, BTreeSet};

use totem_adapter_sdk::{BrightnessState, ColorTempState, SdkError, SwitchState};

use crate::clip::{
    color_temp_to_mirek, extract_state_facts, hue_brightness_to_level, level_to_hue_brightness,
    short_id_suffix, slugify_segment, ClipColorTemperature, ClipDevice, ClipDimming,
    ClipEventContainer, ClipLight, ClipLightUpdate, ClipMirekSchema, ClipOn, ClipRoom,
};

/// Path segment used for an individual CLIP v2 `light` resource.
const LIGHT_RTYPE: &str = "light";
/// Path segment used for a CLIP v2 `grouped_light` resource.
const GROUPED_LIGHT_RTYPE: &str = "grouped_light";
/// Path segment used for a CLIP v2 `device` resource.
const DEVICE_RTYPE: &str = "device";
/// Path segment used for a CLIP v2 `room` resource.
const ROOM_RTYPE: &str = "room";
/// CLIP v2 event container type carrying a partial or full resource update.
const EVENT_UPDATE: &str = "update";
/// CLIP v2 event container type carrying a newly created resource.
const EVENT_ADD: &str = "add";
/// CLIP v2 event container type carrying a removed resource.
const EVENT_DELETE: &str = "delete";
/// Directory segment under the owned prefix that holds unassigned lights.
const LIGHTS_SEGMENT: &str = "lights";
/// Directory segment under the owned prefix that holds rooms.
const ROOMS_SEGMENT: &str = "rooms";
/// Error code returned when a request targets a path with no mounted Hue resource.
const CODE_NOT_FOUND: &str = "resource_not_found";
/// Error code returned when the mounted resource cannot do what the request asks for.
const CODE_UNSUPPORTED: &str = "unsupported_capability";

/// Upper bound on how many CLIP v2 resources of one collection (`device`, `room`, `light`)
/// this projection tracks. Resources beyond it are skipped, in bridge order.
pub const MAX_TRACKED_RESOURCES: usize = 4096;
/// Upper bound, in bytes, on a CLIP v2 resource id accepted from the bridge.
pub const MAX_ID_LEN: usize = 128;
/// Upper bound, in characters, on the human-readable name fed to the path slugger.
pub const MAX_NAME_LEN: usize = 128;
/// Ceiling on how many distinct resource ids may ever be handed a path.
///
/// The live collections are capped by [`MAX_TRACKED_RESOURCES`], but paths are never freed, so
/// a bridge that alternates `add` and `delete` with fresh ids would otherwise grow the path
/// bookkeeping without bound. Once this many ids have been given a path, a *new* id is skipped;
/// an id that already has a remembered path is still mounted.
pub const MAX_TOTAL_ALLOCATED_PATHS: usize = 16_384;

/// Namespaced key prefix under which the path allocated to a light is remembered.
const LIGHT_PATH_KEY: &str = "light";
/// Namespaced key prefix under which the path allocated to a room is remembered.
const ROOM_PATH_KEY: &str = "room";

/// Returns `true` when `id` is safe to record, to mount and to interpolate into a `PUT` path.
///
/// A bridge is untrusted input, so an id is accepted only when it is non-empty, at most
/// [`MAX_ID_LEN`] bytes long and built exclusively from ASCII alphanumerics, `-` and `_`.
/// That rules out `/`, `.`, `?`, `%`, whitespace and every non-ASCII character, so a hostile
/// bridge cannot smuggle path separators or query delimiters into a resource id.
fn is_valid_resource_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

/// Keeps the valid resources of one collection, in bridge order, up to the collection cap.
///
/// Deterministic by construction: the first [`MAX_TRACKED_RESOURCES`] valid resources of the
/// input win, and every later one is dropped.
fn capped_valid<T>(items: Vec<T>, id_of: impl Fn(&T) -> &str) -> Vec<T> {
    let mut kept = Vec::with_capacity(items.len().min(MAX_TRACKED_RESOURCES));
    for item in items {
        if !is_valid_resource_id(id_of(&item)) {
            continue;
        }
        if kept.len() >= MAX_TRACKED_RESOURCES {
            break;
        }
        kept.push(item);
    }
    kept
}

/// Which Totem schema a mounted Hue Thing publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HueSchema {
    /// `switch@1`.
    Switch,
    /// `brightness@1`.
    Brightness,
    /// `color_temp@1`.
    ColorTemp,
}

/// One normalized Totem fact the shell should publish on a mounted Thing.
#[derive(Debug, Clone, PartialEq)]
pub enum HueFact {
    /// `switch@1` payload.
    Switch(SwitchState),
    /// `brightness@1` payload.
    Brightness(BrightnessState),
    /// `color_temp@1` payload.
    ColorTemp(ColorTempState),
}

/// CLIP v2 resource collection an outbound `PUT` targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HueResourceType {
    /// `/clip/v2/resource/light/{id}`.
    Light,
    /// `/clip/v2/resource/grouped_light/{id}`.
    GroupedLight,
}

impl HueResourceType {
    /// Returns the CLIP v2 path segment for this resource collection.
    pub fn as_path_segment(self) -> &'static str {
        match self {
            Self::Light => LIGHT_RTYPE,
            Self::GroupedLight => GROUPED_LIGHT_RTYPE,
        }
    }
}

/// Everything the shell must do, in order, to realise one reducer step.
#[derive(Debug, Clone, PartialEq)]
pub enum HueEffect {
    /// Mount a Thing at `path` publishing and accepting `schemas`.
    MountThing {
        /// Totem path to mount.
        path: String,
        /// Schemas the Thing emits and accepts, in order.
        schemas: Vec<HueSchema>,
    },
    /// Publish one normalized fact on the Thing mounted at `path`.
    EmitFact {
        /// Totem path of the Thing that should publish the fact.
        path: String,
        /// Fact payload.
        fact: HueFact,
    },
    /// `PUT` one CLIP v2 resource update against the bridge.
    PutClip {
        /// Resource collection to address.
        resource_type: HueResourceType,
        /// CLIP v2 resource id.
        resource_id: String,
        /// Request body.
        update: ClipLightUpdate,
    },
    /// The request succeeded; the shell confirms with this fact.
    Confirmed {
        /// Confirmed fact payload.
        fact: HueFact,
    },
    /// The request failed; the shell answers with this error and performs nothing else.
    Rejected {
        /// Machine-readable error code.
        code: String,
        /// Human-readable error message.
        message: String,
    },
}

/// One input to the Hue reducer.
#[derive(Debug, Clone)]
pub enum HueInput {
    /// Full initial discovery snapshot from `GET /clip/v2/resource/{device,room,light}`.
    Discovered {
        /// Devices in bridge order.
        devices: Vec<ClipDevice>,
        /// Rooms in bridge order.
        rooms: Vec<ClipRoom>,
        /// Lights in bridge order.
        lights: Vec<ClipLight>,
    },
    /// One decoded SSE frame from `GET /eventstream/clip/v2`.
    SseFrame {
        /// Event containers in frame order.
        containers: Vec<ClipEventContainer>,
    },
    /// An outbound `switch@1` request.
    SwitchRequest {
        /// Totem path the request targets.
        path: String,
        /// Desired power state.
        on: bool,
    },
    /// An outbound `brightness@1` request.
    BrightnessRequest {
        /// Totem path the request targets.
        path: String,
        /// Desired normalized level.
        level: f64,
    },
    /// An outbound `color_temp@1` request.
    ColorTempRequest {
        /// Totem path the request targets.
        path: String,
        /// Desired colour temperature in Kelvin.
        kelvin: u32,
        /// Desired colour temperature in mireds, when the caller supplied one.
        mireds: Option<u32>,
    },
    /// Drops whatever target is mapped at `path`, exactly as a `delete` for that path would.
    ///
    /// The shell reports a failed mount this way, so the reducer stops believing the resource
    /// is mounted. It never produces effects.
    Forget {
        /// Totem path to unmount.
        path: String,
    },
}

/// What a handed-out Totem path controls.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HueTarget {
    /// A single CLIP v2 light, by resource id.
    Light(String),
    /// A CLIP v2 room, by resource id.
    Room(String),
}

/// One mounted CLIP v2 light.
#[derive(Debug, Clone)]
struct HueLight {
    id: String,
    path: String,
    room_id: Option<String>,
    dimmable: bool,
    color_temp_bounds: Option<ClipMirekSchema>,
    /// Schemas the Thing at `path` publishes, kept so a re-discovery can re-mount it.
    schemas: Vec<HueSchema>,
}

/// One mounted CLIP v2 room.
#[derive(Debug, Clone)]
struct HueRoom {
    path: String,
    grouped_light_id: Option<String>,
    /// Schemas the Thing at `path` publishes, kept so a re-discovery can re-mount it.
    schemas: Vec<HueSchema>,
}

/// Complete Hue projection state: topology, allocated paths and capability facts.
///
/// Allocated paths are never freed: `used_paths` only ever grows, so a path that was handed
/// out once can never be stolen by whatever takes the deleted resource's place. A resource
/// that comes back under the *same* id is instead given its remembered path back.
#[derive(Debug, Clone)]
pub struct HueState {
    owned_prefix: String,
    devices: BTreeMap<String, ClipDevice>,
    device_to_room: BTreeMap<String, String>,
    rooms: BTreeMap<String, HueRoom>,
    lights: BTreeMap<String, HueLight>,
    grouped_light_to_room: BTreeMap<String, String>,
    targets_by_path: BTreeMap<String, HueTarget>,
    used_paths: BTreeSet<String>,
    /// Next numeric tail to try per suffixed base path, so allocation stays amortised.
    next_path_counters: BTreeMap<String, u64>,
    /// Path handed out per resource id, kept across deletes so a re-mount is stable.
    remembered_paths: BTreeMap<String, String>,
}

impl HueState {
    /// Creates an empty state rooted at `owned_prefix`.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            owned_prefix: owned_prefix.into(),
            devices: BTreeMap::new(),
            device_to_room: BTreeMap::new(),
            rooms: BTreeMap::new(),
            lights: BTreeMap::new(),
            grouped_light_to_room: BTreeMap::new(),
            targets_by_path: BTreeMap::new(),
            used_paths: BTreeSet::new(),
            next_path_counters: BTreeMap::new(),
            remembered_paths: BTreeMap::new(),
        }
    }

    /// Returns the Totem path prefix this state mounts everything under.
    pub fn owned_prefix(&self) -> &str {
        &self.owned_prefix
    }

    /// Returns the path a mounted light was allocated, if it is still mounted.
    pub fn light_path(&self, light_id: &str) -> Option<&str> {
        self.lights.get(light_id).map(|light| light.path.as_str())
    }

    /// Returns the path a mounted room was allocated, if it is still mounted.
    pub fn room_path(&self, room_id: &str) -> Option<&str> {
        self.rooms.get(room_id).map(|room| room.path.as_str())
    }

    /// Returns every path currently mapped to a controllable Hue resource, in path order.
    pub fn mounted_paths(&self) -> Vec<&str> {
        self.targets_by_path.keys().map(String::as_str).collect()
    }

    /// Returns `true` while `light_id` is mounted.
    pub fn is_light_mounted(&self, light_id: &str) -> bool {
        self.lights.contains_key(light_id)
    }

    /// Returns `true` while `room_id` is mounted.
    pub fn is_room_mounted(&self, room_id: &str) -> bool {
        self.rooms.contains_key(room_id)
    }

    /// Number of resource ids that have ever been handed a path, including deleted ones.
    pub fn remembered_path_count(&self) -> usize {
        self.remembered_paths.len()
    }

    /// Number of paths ever handed out; paths are never freed.
    pub fn used_path_count(&self) -> usize {
        self.used_paths.len()
    }

    /// Allocates the next free path under `parent` for the resource called `name` with id `id`.
    ///
    /// The first two candidates are always the plain slug and the slug plus the short id
    /// suffix. Past those, a per-base counter remembers where the numeric tail got to, so a
    /// run of colliding resources costs one ordered-map lookup each instead of a linear probe
    /// chain from the start.
    fn allocate_path(&mut self, parent: &str, name: &str, id: &str) -> String {
        let truncated: String = name.chars().take(MAX_NAME_LEN).collect();
        let slug = slugify_segment(&truncated, id);
        let suffix = short_id_suffix(id);
        let base = format!("{parent}/{slug}");
        if !self.used_paths.contains(&base) {
            self.used_paths.insert(base.clone());
            return base;
        }
        let suffixed = format!("{base}-{suffix}");
        if !self.used_paths.contains(&suffixed) {
            self.used_paths.insert(suffixed.clone());
            return suffixed;
        }
        let mut counter: u64 = self.next_path_counters.get(&suffixed).copied().unwrap_or(2);
        loop {
            let candidate = format!("{suffixed}-{counter}");
            if !self.used_paths.contains(&candidate) {
                self.next_path_counters
                    .insert(suffixed.clone(), counter.saturating_add(1));
                self.used_paths.insert(candidate.clone());
                return candidate;
            }
            match counter.checked_add(1) {
                Some(next) => counter = next,
                None => {
                    self.used_paths.insert(candidate.clone());
                    return candidate;
                }
            }
        }
    }

    /// Records the path handed out for `id` under the `kind` namespace, across deletes.
    fn remember_path(&mut self, kind: &str, id: &str, path: &str) {
        self.remembered_paths
            .insert(format!("{kind}/{id}"), path.to_string());
    }

    /// Returns the path previously handed out for `id` under the `kind` namespace.
    fn recalled_path(&self, kind: &str, id: &str) -> Option<String> {
        self.remembered_paths.get(&format!("{kind}/{id}")).cloned()
    }

    fn record_device(&mut self, device: ClipDevice) {
        if !is_valid_resource_id(&device.id) {
            return;
        }
        if !self.devices.contains_key(&device.id) && self.devices.len() >= MAX_TRACKED_RESOURCES {
            return;
        }
        self.devices.insert(device.id.clone(), device);
    }

    fn resolve_light_room(&self, light: &ClipLight) -> Option<String> {
        if let Some(owner) = &light.owner {
            if owner.rtype == DEVICE_RTYPE {
                if let Some(room_id) = self.device_to_room.get(&owner.rid) {
                    return Some(room_id.clone());
                }
            }
        }
        for (device_id, device) in &self.devices {
            let claims_light = device
                .services
                .iter()
                .any(|service| service.rtype == LIGHT_RTYPE && service.rid == light.id);
            if claims_light {
                if let Some(room_id) = self.device_to_room.get(device_id) {
                    return Some(room_id.clone());
                }
            }
        }
        None
    }

    fn resolve_light_name(&self, light: &ClipLight) -> String {
        if !light.metadata.name.trim().is_empty() {
            return light.metadata.name.clone();
        }
        if let Some(owner) = &light.owner {
            if let Some(device) = self.devices.get(&owner.rid) {
                if !device.metadata.name.trim().is_empty() {
                    return device.metadata.name.clone();
                }
            }
        }
        light.id.clone()
    }

    fn mount_room(
        &mut self,
        room: ClipRoom,
        has_dimming: bool,
        has_color_temp: bool,
        effects: &mut Vec<HueEffect>,
    ) {
        if !is_valid_resource_id(&room.id) {
            return;
        }
        if self.rooms.contains_key(&room.id) {
            return;
        }
        if self.rooms.len() >= MAX_TRACKED_RESOURCES {
            return;
        }
        // A brand-new id may only be given a path while the cumulative path bookkeeping is
        // still under its ceiling; an id that already owns a path is always allowed back.
        if self.recalled_path(ROOM_PATH_KEY, &room.id).is_none()
            && self.remembered_paths.len() >= MAX_TOTAL_ALLOCATED_PATHS
        {
            return;
        }

        let grouped_light_id = room
            .services
            .iter()
            .find(|service| service.rtype == GROUPED_LIGHT_RTYPE)
            .map(|service| service.rid.clone())
            .filter(|rid| is_valid_resource_id(rid));

        let mut schemas = vec![HueSchema::Switch];
        if has_dimming || grouped_light_id.is_some() {
            schemas.push(HueSchema::Brightness);
        }
        if has_color_temp {
            schemas.push(HueSchema::ColorTemp);
        }

        let path = match self.recalled_path(ROOM_PATH_KEY, &room.id) {
            Some(remembered) => {
                self.used_paths.insert(remembered.clone());
                remembered
            }
            None => {
                let rooms_parent = format!("{}/{ROOMS_SEGMENT}", self.owned_prefix);
                let allocated = self.allocate_path(&rooms_parent, &room.metadata.name, &room.id);
                self.remember_path(ROOM_PATH_KEY, &room.id, &allocated);
                allocated
            }
        };
        effects.push(HueEffect::MountThing {
            path: path.clone(),
            schemas: schemas.clone(),
        });

        for child in room.children.iter().take(MAX_TRACKED_RESOURCES) {
            if child.rtype == DEVICE_RTYPE && is_valid_resource_id(&child.rid) {
                self.device_to_room
                    .insert(child.rid.clone(), room.id.clone());
            }
        }
        if let Some(grouped_id) = &grouped_light_id {
            self.grouped_light_to_room
                .insert(grouped_id.clone(), room.id.clone());
        }

        self.targets_by_path
            .insert(path.clone(), HueTarget::Room(room.id.clone()));
        self.rooms.insert(
            room.id,
            HueRoom {
                path,
                grouped_light_id,
                schemas,
            },
        );
    }

    /// Re-mount effect for a room this state already tracks, so a fresh runtime can be
    /// repopulated from a repeated discovery without losing the path or the schemas.
    fn remount_room(&self, room_id: &str) -> Option<HueEffect> {
        self.rooms.get(room_id).map(|room| HueEffect::MountThing {
            path: room.path.clone(),
            schemas: room.schemas.clone(),
        })
    }

    /// Re-mount effect for a light this state already tracks.
    fn remount_light(&self, light_id: &str) -> Option<HueEffect> {
        self.lights
            .get(light_id)
            .map(|light| HueEffect::MountThing {
                path: light.path.clone(),
                schemas: light.schemas.clone(),
            })
    }

    /// Mounts one light, returning the path it was given or `None` when it was skipped.
    fn mount_light(&mut self, light: &ClipLight, effects: &mut Vec<HueEffect>) -> Option<String> {
        if !is_valid_resource_id(&light.id) {
            return None;
        }
        if let Some(existing) = self.lights.get(&light.id) {
            return Some(existing.path.clone());
        }
        if self.lights.len() >= MAX_TRACKED_RESOURCES {
            return None;
        }
        // See `mount_room`: a brand-new id is skipped once the cumulative path ceiling is hit.
        if self.recalled_path(LIGHT_PATH_KEY, &light.id).is_none()
            && self.remembered_paths.len() >= MAX_TOTAL_ALLOCATED_PATHS
        {
            return None;
        }

        let room_id = self.resolve_light_room(light);
        let display_name = self.resolve_light_name(light);
        let path = match self.recalled_path(LIGHT_PATH_KEY, &light.id) {
            Some(remembered) => {
                self.used_paths.insert(remembered.clone());
                remembered
            }
            None => {
                let parent = match room_id.as_ref().and_then(|id| self.rooms.get(id)) {
                    Some(room) => room.path.clone(),
                    None => format!("{}/{LIGHTS_SEGMENT}", self.owned_prefix),
                };
                let allocated = self.allocate_path(&parent, &display_name, &light.id);
                self.remember_path(LIGHT_PATH_KEY, &light.id, &allocated);
                allocated
            }
        };

        let dimmable = light.dimming.is_some();
        let color_temp_bounds = light
            .color_temperature
            .map(|state| state.mirek_schema.unwrap_or_default());

        let mut schemas = vec![HueSchema::Switch];
        if dimmable {
            schemas.push(HueSchema::Brightness);
        }
        if color_temp_bounds.is_some() {
            schemas.push(HueSchema::ColorTemp);
        }

        effects.push(HueEffect::MountThing {
            path: path.clone(),
            schemas: schemas.clone(),
        });
        self.targets_by_path
            .insert(path.clone(), HueTarget::Light(light.id.clone()));
        self.lights.insert(
            light.id.clone(),
            HueLight {
                id: light.id.clone(),
                path: path.clone(),
                room_id,
                dimmable,
                color_temp_bounds,
                schemas,
            },
        );
        Some(path)
    }

    fn remove_light(&mut self, light_id: &str) {
        if let Some(removed) = self.lights.remove(light_id) {
            self.targets_by_path.remove(removed.path.as_str());
        }
    }

    fn remove_room(&mut self, room_id: &str) {
        if let Some(removed) = self.rooms.remove(room_id) {
            self.targets_by_path.remove(removed.path.as_str());
            if let Some(grouped_id) = removed.grouped_light_id {
                self.grouped_light_to_room.remove(grouped_id.as_str());
            }
            // Drop this room's device claims too, so a later light for one of those devices
            // mounts under the unassigned prefix instead of a room path that no longer exists
            // and the claim map cannot grow across delete churn.
            let stale: Vec<String> = self
                .device_to_room
                .iter()
                .filter(|(_, claimed)| claimed.as_str() == room_id)
                .map(|(device_id, _)| device_id.clone())
                .collect();
            for device_id in stale {
                self.device_to_room.remove(device_id.as_str());
            }
        }
    }

    fn room_member_lights(&self, room_id: &str) -> Vec<HueLight> {
        self.lights
            .values()
            .filter(|light| light.room_id.as_deref() == Some(room_id))
            .cloned()
            .collect()
    }

    /// Drops whatever target is mapped at `path`, exactly as a delete for that path would.
    fn forget_path(&mut self, path: &str) {
        match self.targets_by_path.get(path).cloned() {
            Some(HueTarget::Light(light_id)) => self.remove_light(&light_id),
            Some(HueTarget::Room(room_id)) => self.remove_room(&room_id),
            None => {}
        }
    }

    fn reduce_discovered(
        &mut self,
        devices: Vec<ClipDevice>,
        rooms: Vec<ClipRoom>,
        lights: Vec<ClipLight>,
    ) -> Vec<HueEffect> {
        let mut effects = Vec::new();

        // Untrusted input is bounded before anything is recorded: ids are validated and each
        // collection is capped, in bridge order.
        let devices = capped_valid(devices, |device| device.id.as_str());
        let rooms = capped_valid(rooms, |room| room.id.as_str());
        let lights = capped_valid(lights, |light| light.id.as_str());

        for device in devices {
            self.record_device(device);
        }

        let mut device_lights: BTreeMap<&str, Vec<&ClipLight>> = BTreeMap::new();
        for light in &lights {
            if let Some(owner) = &light.owner {
                if owner.rtype == DEVICE_RTYPE {
                    device_lights
                        .entry(owner.rid.as_str())
                        .or_default()
                        .push(light);
                }
            }
        }

        for room in rooms {
            let mut has_dimming = false;
            let mut has_color_temp = false;
            for child in room.children.iter().take(MAX_TRACKED_RESOURCES) {
                if child.rtype == DEVICE_RTYPE {
                    if let Some(members) = device_lights.get(child.rid.as_str()) {
                        has_dimming |= members.iter().any(|light| light.dimming.is_some());
                        has_color_temp |= members
                            .iter()
                            .any(|light| light.color_temperature.is_some());
                    }
                }
            }
            if self.rooms.contains_key(&room.id) {
                // Already tracked: re-emit the mount so a freshly started runtime gets its
                // Thing back at the same path with the same schemas. Mounting is idempotent,
                // so this preserves the immutable ThingId.
                if let Some(effect) = self.remount_room(&room.id) {
                    effects.push(effect);
                }
            } else {
                self.mount_room(room, has_dimming, has_color_temp, &mut effects);
            }
        }

        let mut pending: Vec<PendingFacts> = Vec::with_capacity(lights.len());
        for light in &lights {
            let already_mounted = self.lights.contains_key(&light.id);
            if let Some(path) = self.mount_light(light, &mut effects) {
                if already_mounted {
                    if let Some(effect) = self.remount_light(&light.id) {
                        effects.push(effect);
                    }
                }
                pending.push((path, light.on, light.dimming, light.color_temperature));
            }
        }

        for (path, on, dimming, color_temp) in pending {
            push_state_facts(&mut effects, &path, on, dimming, color_temp);
        }

        effects
    }

    fn reduce_sse(&mut self, containers: Vec<ClipEventContainer>) -> Vec<HueEffect> {
        let mut effects = Vec::new();

        for container in containers {
            match container.event_type.as_str() {
                EVENT_UPDATE => {
                    for item in container.data {
                        let path = match item.rtype.as_str() {
                            LIGHT_RTYPE => {
                                self.lights.get(&item.id).map(|light| light.path.clone())
                            }
                            GROUPED_LIGHT_RTYPE => self
                                .grouped_light_to_room
                                .get(&item.id)
                                .and_then(|room_id| self.rooms.get(room_id))
                                .map(|room| room.path.clone()),
                            _ => None,
                        };
                        if let Some(path) = path {
                            push_state_facts(
                                &mut effects,
                                &path,
                                item.on,
                                item.dimming,
                                item.color_temperature,
                            );
                        }
                    }
                }
                EVENT_ADD => {
                    for item in container.data {
                        let rtype = item.rtype.clone();
                        match rtype.as_str() {
                            DEVICE_RTYPE => {
                                let device = ClipDevice {
                                    id: item.id,
                                    metadata: item.metadata.unwrap_or_default(),
                                    services: item.services,
                                };
                                self.record_device(device);
                            }
                            ROOM_RTYPE => {
                                let room = item.into_clip_room();
                                self.mount_room(room, false, false, &mut effects);
                            }
                            LIGHT_RTYPE => {
                                let light = item.into_clip_light();
                                let on = light.on;
                                let dimming = light.dimming;
                                let color_temp = light.color_temperature;
                                if let Some(path) = self.mount_light(&light, &mut effects) {
                                    push_state_facts(&mut effects, &path, on, dimming, color_temp);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                EVENT_DELETE => {
                    for item in container.data {
                        let rtype = item.rtype.clone();
                        match rtype.as_str() {
                            LIGHT_RTYPE => self.remove_light(&item.id),
                            ROOM_RTYPE => self.remove_room(&item.id),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        effects
    }
}

/// One light whose initial state facts are still to be produced: allocated path plus the
/// CLIP v2 state blocks read from the bridge.
type PendingFacts = (
    String,
    Option<ClipOn>,
    Option<ClipDimming>,
    Option<ClipColorTemperature>,
);

/// Resolved control plan for one outbound request.
enum PlannedTarget {
    /// One mounted light.
    Light {
        id: String,
        dimmable: bool,
        color_temp_bounds: Option<ClipMirekSchema>,
    },
    /// A room advertising a `grouped_light` service.
    RoomGrouped { grouped_light_id: String },
    /// A room without a `grouped_light` service, fanned out over its mounted member lights.
    RoomLights(Vec<HueLight>),
}

fn reject(code: &str, message: String) -> HueEffect {
    HueEffect::Rejected {
        code: code.to_string(),
        message,
    }
}

fn reject_from(err: SdkError) -> HueEffect {
    match err {
        SdkError::Handler { code, message } => HueEffect::Rejected { code, message },
        other => HueEffect::Rejected {
            code: other.error_code().to_string(),
            message: other.to_string(),
        },
    }
}

fn push_state_facts(
    effects: &mut Vec<HueEffect>,
    path: &str,
    on: Option<ClipOn>,
    dimming: Option<ClipDimming>,
    color_temp: Option<ClipColorTemperature>,
) {
    let (switch, brightness, temperature) = extract_state_facts(on, dimming, color_temp);
    if let Some(state) = switch {
        effects.push(HueEffect::EmitFact {
            path: path.to_string(),
            fact: HueFact::Switch(state),
        });
    }
    if let Some(state) = brightness {
        effects.push(HueEffect::EmitFact {
            path: path.to_string(),
            fact: HueFact::Brightness(state),
        });
    }
    if let Some(state) = temperature {
        effects.push(HueEffect::EmitFact {
            path: path.to_string(),
            fact: HueFact::ColorTemp(state),
        });
    }
}

fn plan_target(state: &HueState, path: &str) -> Result<PlannedTarget, HueEffect> {
    let Some(target) = state.targets_by_path.get(path) else {
        return Err(reject(
            CODE_NOT_FOUND,
            format!("no active Hue resource mounted at '{path}'"),
        ));
    };
    match target {
        HueTarget::Light(light_id) => {
            let Some(light) = state.lights.get(light_id) else {
                return Err(reject(
                    CODE_NOT_FOUND,
                    format!("Hue light '{light_id}' is no longer mounted"),
                ));
            };
            Ok(PlannedTarget::Light {
                id: light.id.clone(),
                dimmable: light.dimmable,
                color_temp_bounds: light.color_temp_bounds,
            })
        }
        HueTarget::Room(room_id) => {
            let Some(room) = state.rooms.get(room_id) else {
                return Err(reject(
                    CODE_NOT_FOUND,
                    format!("Hue room '{room_id}' is no longer mounted"),
                ));
            };
            match &room.grouped_light_id {
                Some(grouped_light_id) => Ok(PlannedTarget::RoomGrouped {
                    grouped_light_id: grouped_light_id.clone(),
                }),
                None => Ok(PlannedTarget::RoomLights(state.room_member_lights(room_id))),
            }
        }
    }
}

fn plan_switch(state: &HueState, path: &str, on: bool) -> Vec<HueEffect> {
    let target = match plan_target(state, path) {
        Ok(target) => target,
        Err(rejected) => return vec![rejected],
    };
    let update = ClipLightUpdate::switch(on);
    let mut effects = Vec::new();
    match target {
        PlannedTarget::Light { id, .. } => effects.push(HueEffect::PutClip {
            resource_type: HueResourceType::Light,
            resource_id: id,
            update,
        }),
        PlannedTarget::RoomGrouped { grouped_light_id } => effects.push(HueEffect::PutClip {
            resource_type: HueResourceType::GroupedLight,
            resource_id: grouped_light_id,
            update,
        }),
        PlannedTarget::RoomLights(lights) => {
            for light in lights {
                effects.push(HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: light.id,
                    update: update.clone(),
                });
            }
        }
    }
    effects.push(HueEffect::Confirmed {
        fact: HueFact::Switch(SwitchState { on }),
    });
    effects
}

fn plan_brightness(state: &HueState, path: &str, level: f64) -> Vec<HueEffect> {
    let hue_pct = match level_to_hue_brightness(level) {
        Ok(value) => value,
        Err(err) => return vec![reject_from(err)],
    };
    let target = match plan_target(state, path) {
        Ok(target) => target,
        Err(rejected) => return vec![rejected],
    };
    let update = ClipLightUpdate::brightness(hue_pct);
    let mut effects = Vec::new();
    match target {
        PlannedTarget::Light { id, dimmable, .. } => {
            if !dimmable {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("light at '{path}' does not support dimming"),
                )];
            }
            effects.push(HueEffect::PutClip {
                resource_type: HueResourceType::Light,
                resource_id: id,
                update,
            });
        }
        PlannedTarget::RoomGrouped { grouped_light_id } => effects.push(HueEffect::PutClip {
            resource_type: HueResourceType::GroupedLight,
            resource_id: grouped_light_id,
            update,
        }),
        PlannedTarget::RoomLights(lights) => {
            let dimmable: Vec<HueLight> =
                lights.into_iter().filter(|light| light.dimmable).collect();
            if dimmable.is_empty() {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("room at '{path}' has no dimmable lights"),
                )];
            }
            for light in dimmable {
                effects.push(HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: light.id,
                    update: update.clone(),
                });
            }
        }
    }
    effects.push(HueEffect::Confirmed {
        fact: HueFact::Brightness(BrightnessState {
            level: hue_brightness_to_level(hue_pct),
        }),
    });
    effects
}

fn plan_color_temp(
    state: &HueState,
    path: &str,
    kelvin: u32,
    mireds: Option<u32>,
) -> Vec<HueEffect> {
    let target = match plan_target(state, path) {
        Ok(target) => target,
        Err(rejected) => return vec![rejected],
    };
    let desired = ColorTempState { kelvin, mireds };

    match target {
        PlannedTarget::Light {
            id,
            color_temp_bounds,
            ..
        } => {
            let Some(bounds) = color_temp_bounds else {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("light at '{path}' does not support color_temperature"),
                )];
            };
            let (mirek, confirmed) = match color_temp_to_mirek(&desired, bounds) {
                Ok(planned) => planned,
                Err(err) => return vec![reject_from(err)],
            };
            vec![
                HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: id,
                    update: ClipLightUpdate::color_temp(mirek),
                },
                HueEffect::Confirmed {
                    fact: HueFact::ColorTemp(confirmed),
                },
            ]
        }
        PlannedTarget::RoomGrouped { grouped_light_id } => {
            let (mirek, confirmed) = match color_temp_to_mirek(&desired, ClipMirekSchema::default())
            {
                Ok(planned) => planned,
                Err(err) => return vec![reject_from(err)],
            };
            vec![
                HueEffect::PutClip {
                    resource_type: HueResourceType::GroupedLight,
                    resource_id: grouped_light_id,
                    update: ClipLightUpdate::color_temp(mirek),
                },
                HueEffect::Confirmed {
                    fact: HueFact::ColorTemp(confirmed),
                },
            ]
        }
        PlannedTarget::RoomLights(lights) => {
            let capable: Vec<HueLight> = lights
                .into_iter()
                .filter(|light| light.color_temp_bounds.is_some())
                .collect();
            if capable.is_empty() {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("room at '{path}' has no color-temperature capable lights"),
                )];
            }
            // Every target is validated before a single effect is produced, so an out-of-range
            // request can never half-apply across a room fan-out.
            let mut planned: Vec<(String, u32, ColorTempState)> = Vec::with_capacity(capable.len());
            for light in &capable {
                let Some(bounds) = light.color_temp_bounds else {
                    continue;
                };
                match color_temp_to_mirek(&desired, bounds) {
                    Ok((mirek, confirmed)) => planned.push((light.id.clone(), mirek, confirmed)),
                    Err(err) => return vec![reject_from(err)],
                }
            }
            let mut effects = Vec::with_capacity(planned.len().saturating_add(1));
            let mut last: Option<ColorTempState> = None;
            for (id, mirek, confirmed) in planned {
                effects.push(HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: id,
                    update: ClipLightUpdate::color_temp(mirek),
                });
                last = Some(confirmed);
            }
            match last {
                Some(confirmed) => {
                    effects.push(HueEffect::Confirmed {
                        fact: HueFact::ColorTemp(confirmed),
                    });
                    effects
                }
                None => vec![reject(
                    CODE_UNSUPPORTED,
                    format!("room at '{path}' has no color-temperature capable lights"),
                )],
            }
        }
    }
}

fn apply(state: &mut HueState, input: HueInput) -> Vec<HueEffect> {
    match input {
        HueInput::Discovered {
            devices,
            rooms,
            lights,
        } => state.reduce_discovered(devices, rooms, lights),
        HueInput::SseFrame { containers } => state.reduce_sse(containers),
        HueInput::SwitchRequest { path, on } => plan_switch(state, &path, on),
        HueInput::BrightnessRequest { path, level } => plan_brightness(state, &path, level),
        HueInput::ColorTempRequest {
            path,
            kelvin,
            mireds,
        } => plan_color_temp(state, &path, kelvin, mireds),
        HueInput::Forget { path } => {
            state.forget_path(&path);
            Vec::new()
        }
    }
}

/// Stateful wrapper around [`HueState`] for callers that want to keep one projection alive.
#[derive(Debug, Clone)]
pub struct HueReducer {
    state: HueState,
}

impl HueReducer {
    /// Creates a reducer rooted at `owned_prefix`.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            state: HueState::new(owned_prefix),
        }
    }

    /// Returns the current projection state.
    pub fn state(&self) -> &HueState {
        &self.state
    }

    /// Applies one input, returning the effects the shell must perform in order.
    ///
    /// Outbound requests never mutate state; topology inputs and [`HueInput::Forget`] do.
    pub fn reduce(&mut self, input: HueInput) -> Vec<HueEffect> {
        apply(&mut self.state, input)
    }
}

/// The literal `(HueState, HueInput) -> (HueState, Vec<HueEffect>)` algebra, for replay tests.
pub fn reduce(state: HueState, input: HueInput) -> (HueState, Vec<HueEffect>) {
    let mut state = state;
    let effects = apply(&mut state, input);
    (state, effects)
}

/// Decodes one raw SSE `data:` payload into CLIP v2 event containers.
pub fn decode_sse_frame(raw: &str) -> Result<Vec<ClipEventContainer>, serde_json::Error> {
    serde_json::from_str::<Vec<ClipEventContainer>>(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ref_of(rid: &str, rtype: &str) -> crate::clip::ClipResourceRef {
        crate::clip::ClipResourceRef {
            rid: rid.to_string(),
            rtype: rtype.to_string(),
        }
    }

    fn light(id: &str, name: &str, owner: Option<&str>) -> ClipLight {
        ClipLight {
            id: id.to_string(),
            owner: owner.map(|device| ref_of(device, "device")),
            metadata: crate::clip::ClipMetadata {
                name: name.to_string(),
                archetype: None,
            },
            on: Some(ClipOn { on: true }),
            dimming: None,
            color_temperature: None,
        }
    }

    fn device(id: &str, name: &str, light_id: Option<&str>) -> ClipDevice {
        ClipDevice {
            id: id.to_string(),
            metadata: crate::clip::ClipMetadata {
                name: name.to_string(),
                archetype: None,
            },
            services: light_id
                .map(|rid| vec![ref_of(rid, "light")])
                .unwrap_or_default(),
        }
    }

    fn room(id: &str, name: &str, children: &[&str], grouped: Option<&str>) -> ClipRoom {
        ClipRoom {
            id: id.to_string(),
            metadata: crate::clip::ClipMetadata {
                name: name.to_string(),
                archetype: None,
            },
            children: children.iter().map(|rid| ref_of(rid, "device")).collect(),
            services: grouped
                .map(|rid| vec![ref_of(rid, "grouped_light")])
                .unwrap_or_default(),
        }
    }

    fn mounted_paths(effects: &[HueEffect]) -> Vec<String> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                HueEffect::MountThing { path, .. } => Some(path.clone()),
                _ => None,
            })
            .collect()
    }

    fn put_ids(effects: &[HueEffect]) -> Vec<String> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                HueEffect::PutClip { resource_id, .. } => Some(resource_id.clone()),
                _ => None,
            })
            .collect()
    }

    fn rejection(effects: &[HueEffect]) -> Option<(String, String)> {
        match effects.first() {
            Some(HueEffect::Rejected { code, message }) => Some((code.clone(), message.clone())),
            _ => None,
        }
    }

    #[test]
    fn colliding_names_get_a_deterministic_suffix_chain() {
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![
                light("desk-000001", "Desk Lamp", None),
                light("desk-000002", "Desk Lamp", None),
                light("desk-000003", "Desk Lamp", None),
            ],
        });
        assert_eq!(
            mounted_paths(&effects),
            vec![
                "/hue/lights/desk-lamp".to_string(),
                "/hue/lights/desk-lamp-000002".to_string(),
                "/hue/lights/desk-lamp-000003".to_string(),
            ]
        );
    }

    #[test]
    fn an_exhausted_suffix_chain_keeps_appending_numbers() {
        // Three ids whose short suffixes collide force the numeric tail.
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![
                light("alpha-tail01", "Lamp", None),
                light("beta-tail01", "Lamp", None),
                light("gamma-tail01", "Lamp", None),
            ],
        });
        assert_eq!(
            mounted_paths(&effects),
            vec![
                "/hue/lights/lamp".to_string(),
                "/hue/lights/lamp-tail01".to_string(),
                "/hue/lights/lamp-tail01-2".to_string(),
            ]
        );
    }

    #[test]
    fn a_deleted_light_never_reclaims_its_old_path() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("lamp-1", "Lamp", None)],
        });
        reducer.reduce(HueInput::SseFrame {
            containers: vec![ClipEventContainer {
                id: None,
                event_type: "delete".to_string(),
                data: vec![crate::clip::ClipEventItem {
                    id: "lamp-1".to_string(),
                    rtype: "light".to_string(),
                    owner: None,
                    metadata: None,
                    children: vec![],
                    services: vec![],
                    on: None,
                    dimming: None,
                    color_temperature: None,
                }],
            }],
        });
        assert!(!reducer.state().is_light_mounted("lamp-1"));
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("lamp-2", "Lamp", None)],
        });
        // The freed-looking path was already handed out, so the new light is disambiguated.
        assert_eq!(
            mounted_paths(&effects),
            vec!["/hue/lights/lamp-lamp2".to_string()]
        );
        assert_eq!(
            reducer.state().light_path("lamp-2"),
            Some("/hue/lights/lamp-lamp2")
        );
    }

    #[test]
    fn a_remounted_resource_gets_its_remembered_path_back() {
        let mut reducer = HueReducer::new("/hue");
        let first = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("lamp-1", "Lamp", None)],
        });
        assert_eq!(mounted_paths(&first), vec!["/hue/lights/lamp".to_string()]);

        reducer.reduce(HueInput::SseFrame {
            containers: vec![ClipEventContainer {
                id: None,
                event_type: "delete".to_string(),
                data: vec![crate::clip::ClipEventItem {
                    id: "lamp-1".to_string(),
                    rtype: "light".to_string(),
                    owner: None,
                    metadata: None,
                    children: vec![],
                    services: vec![],
                    on: None,
                    dimming: None,
                    color_temperature: None,
                }],
            }],
        });
        assert!(!reducer.state().is_light_mounted("lamp-1"));

        // The same id coming back is handed its old path, not a fresh disambiguated one.
        let again = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("lamp-1", "Lamp", None)],
        });
        assert_eq!(mounted_paths(&again), vec!["/hue/lights/lamp".to_string()]);
        assert_eq!(
            reducer.state().light_path("lamp-1"),
            Some("/hue/lights/lamp")
        );

        // A different id colliding on the same name still gets a distinct path.
        let other = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("lamp-2", "Lamp", None)],
        });
        let other_paths = mounted_paths(&other);
        assert_eq!(other_paths.len(), 1);
        assert!(other_paths[0] != "/hue/lights/lamp");
        assert_eq!(
            reducer.state().light_path("lamp-2"),
            Some(other_paths[0].as_str())
        );

        // The same holds for rooms.
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![room("room-1", "Den", &[], Some("gl-1"))],
            lights: vec![],
        });
        assert_eq!(reducer.state().room_path("room-1"), Some("/hue/rooms/den"));
        reducer.reduce(HueInput::SseFrame {
            containers: vec![ClipEventContainer {
                id: None,
                event_type: "delete".to_string(),
                data: vec![crate::clip::ClipEventItem {
                    id: "room-1".to_string(),
                    rtype: "room".to_string(),
                    owner: None,
                    metadata: None,
                    children: vec![],
                    services: vec![],
                    on: None,
                    dimming: None,
                    color_temperature: None,
                }],
            }],
        });
        assert!(!reducer.state().is_room_mounted("room-1"));
        let room_again = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![room("room-1", "Den", &[], Some("gl-1"))],
            lights: vec![],
        });
        assert_eq!(
            mounted_paths(&room_again),
            vec!["/hue/rooms/den".to_string()]
        );
    }

    #[test]
    fn forget_drops_the_target_at_a_path_and_emits_nothing() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("lamp-1", "Lamp", None)],
        });

        let effects = reducer.reduce(HueInput::Forget {
            path: "/hue/lights/lamp".to_string(),
        });
        assert!(effects.is_empty());
        assert!(!reducer.state().is_light_mounted("lamp-1"));
        assert!(reducer.state().mounted_paths().is_empty());

        // A request against the forgotten path is now a plain not-found.
        let rejected = reducer.reduce(HueInput::SwitchRequest {
            path: "/hue/lights/lamp".to_string(),
            on: true,
        });
        assert_eq!(
            rejection(&rejected).map(|(code, _)| code),
            Some("resource_not_found".to_string())
        );

        // Forgetting an unmapped path is a no-op.
        let nothing = reducer.reduce(HueInput::Forget {
            path: "/hue/lights/never-mounted".to_string(),
        });
        assert!(nothing.is_empty());
    }

    #[test]
    fn resources_with_unusable_ids_are_skipped_entirely() {
        let over_long = "a".repeat(MAX_ID_LEN + 1);
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-ok", "Dev", Some("lamp-ok"))],
            rooms: vec![
                room("room/bad", "Slash Room", &["dev-ok"], None),
                room("room..bad", "Dots Room", &[], None),
                room("room?bad", "Query Room", &[], None),
            ],
            lights: vec![
                light(&over_long, "Too Long", None),
                light("lamp/bad", "Slash", None),
                light("lamp..bad", "Dots", None),
                light("lamp?bad", "Query", None),
                light("", "Empty", None),
                light("lamp-ok", "Good", Some("dev-ok")),
            ],
        });

        // Only the one valid light is mounted, and only its own facts are produced.
        assert_eq!(
            mounted_paths(&effects),
            vec!["/hue/lights/good".to_string()]
        );
        assert_eq!(effects.len(), 2);
        assert!(!reducer.state().is_light_mounted(&over_long));
        assert!(!reducer.state().is_light_mounted("lamp/bad"));
        assert!(!reducer.state().is_light_mounted("lamp..bad"));
        assert!(!reducer.state().is_light_mounted("lamp?bad"));
        assert!(!reducer.state().is_light_mounted(""));
        assert!(!reducer.state().is_room_mounted("room/bad"));
        assert!(!reducer.state().is_room_mounted("room..bad"));
        assert!(!reducer.state().is_room_mounted("room?bad"));
    }

    #[test]
    fn the_collection_cap_is_enforced_in_bridge_order() {
        let total = MAX_TRACKED_RESOURCES + 8;
        let lights: Vec<ClipLight> = (0..total)
            .map(|index| light(&format!("lamp-{index:06}"), "Lamp", None))
            .collect();
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights,
        });

        let paths = mounted_paths(&effects);
        assert_eq!(paths.len(), MAX_TRACKED_RESOURCES);
        assert_eq!(paths.first().map(String::as_str), Some("/hue/lights/lamp"));
        assert_eq!(
            paths.last().map(String::as_str),
            Some("/hue/lights/lamp-004095")
        );
        // Everything past the cap left no trace at all.
        assert!(reducer.state().is_light_mounted("lamp-004095"));
        assert!(!reducer.state().is_light_mounted("lamp-004096"));
        assert!(!reducer.state().is_light_mounted("lamp-004103"));
    }

    #[test]
    fn a_hostile_name_cannot_become_a_huge_path_segment() {
        let name = "x".repeat(5000);
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("lamp-1", &name, None)],
        });
        let paths = mounted_paths(&effects);
        assert_eq!(paths.len(), 1);
        let path = paths[0].as_str();
        assert!(path.starts_with("/hue/lights/xxxx"));
        assert!(path.len() <= "/hue/lights/".len().saturating_add(MAX_NAME_LEN));
        assert!(path.len() < 256);
    }

    #[test]
    fn room_capabilities_come_from_member_lights_and_grouped_services() {
        let mut dimmable = light("l-dim", "Dimmable", Some("dev-a"));
        dimmable.dimming = Some(ClipDimming {
            brightness: 40.0,
            min_dim_level: None,
        });
        let mut tunable = light("l-ct", "Tunable", Some("dev-b"));
        tunable.color_temperature = Some(ClipColorTemperature {
            mirek: Some(300),
            mirek_valid: Some(true),
            mirek_schema: None,
        });

        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "A", None), device("dev-b", "B", None)],
            rooms: vec![
                room("room-grouped", "Grouped", &["dev-a"], Some("gl-1")),
                room("room-plain", "Plain", &["dev-b"], None),
                room("room-empty", "Empty", &[], None),
            ],
            lights: vec![dimmable, tunable],
        });

        let schemas_for = |path: &str| -> Vec<HueSchema> {
            effects
                .iter()
                .find_map(|effect| match effect {
                    HueEffect::MountThing { path: p, schemas } if p == path => {
                        Some(schemas.clone())
                    }
                    _ => None,
                })
                .unwrap_or_default()
        };

        assert_eq!(
            schemas_for("/hue/rooms/grouped"),
            vec![HueSchema::Switch, HueSchema::Brightness]
        );
        assert_eq!(
            schemas_for("/hue/rooms/plain"),
            vec![HueSchema::Switch, HueSchema::ColorTemp]
        );
        assert_eq!(schemas_for("/hue/rooms/empty"), vec![HueSchema::Switch]);
    }

    #[test]
    fn unassigned_lights_mount_under_the_lights_directory() {
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "Owner Device", Some("l-1"))],
            rooms: vec![],
            lights: vec![light("l-1", "", Some("dev-a"))],
        });
        // A blank light name falls back to the owning device's name, and with no room the
        // light lands under the flat lights directory.
        assert_eq!(
            mounted_paths(&effects),
            vec!["/hue/lights/owner-device".to_string()]
        );
    }

    #[test]
    fn switch_on_a_fan_out_room_puts_every_member_then_confirms() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "A", None), device("dev-b", "B", None)],
            rooms: vec![room("room-1", "Den", &["dev-a", "dev-b"], None)],
            lights: vec![
                light("l-b", "B", Some("dev-b")),
                light("l-a", "A", Some("dev-a")),
            ],
        });
        let effects = reducer.reduce(HueInput::SwitchRequest {
            path: "/hue/rooms/den".to_string(),
            on: false,
        });
        // Member order follows light id order, not input order.
        assert_eq!(
            put_ids(&effects),
            vec!["l-a".to_string(), "l-b".to_string()]
        );
        assert_eq!(
            effects.last(),
            Some(&HueEffect::Confirmed {
                fact: HueFact::Switch(SwitchState { on: false })
            })
        );
    }

    #[test]
    fn brightness_rejects_a_non_dimmable_light_and_a_dimmable_free_room() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "A", None)],
            rooms: vec![room("room-1", "Den", &["dev-a"], None)],
            lights: vec![light("l-a", "Plain", Some("dev-a"))],
        });

        let light_effects = reducer.reduce(HueInput::BrightnessRequest {
            path: "/hue/rooms/den/plain".to_string(),
            level: 0.5,
        });
        assert_eq!(
            rejection(&light_effects),
            Some((
                "unsupported_capability".to_string(),
                "light at '/hue/rooms/den/plain' does not support dimming".to_string()
            ))
        );
        assert_eq!(light_effects.len(), 1);

        let room_effects = reducer.reduce(HueInput::BrightnessRequest {
            path: "/hue/rooms/den".to_string(),
            level: 0.5,
        });
        assert_eq!(
            rejection(&room_effects),
            Some((
                "unsupported_capability".to_string(),
                "room at '/hue/rooms/den' has no dimmable lights".to_string()
            ))
        );
        assert_eq!(room_effects.len(), 1);
    }

    #[test]
    fn color_temp_prevalidation_emits_no_put_when_the_request_is_invalid() {
        let mut first = light("l-a", "A", Some("dev-a"));
        first.color_temperature = Some(ClipColorTemperature {
            mirek: Some(300),
            mirek_valid: Some(true),
            mirek_schema: None,
        });
        let mut second = light("l-b", "B", Some("dev-b"));
        second.color_temperature = Some(ClipColorTemperature {
            mirek: Some(300),
            mirek_valid: Some(true),
            mirek_schema: None,
        });

        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "A", None), device("dev-b", "B", None)],
            rooms: vec![room("room-1", "Den", &["dev-a", "dev-b"], None)],
            lights: vec![first, second],
        });

        let effects = reducer.reduce(HueInput::ColorTempRequest {
            path: "/hue/rooms/den".to_string(),
            kelvin: 500,
            mireds: None,
        });
        assert_eq!(
            effects.len(),
            1,
            "an invalid request must emit only a reject"
        );
        assert_eq!(
            rejection(&effects).map(|(code, _)| code),
            Some("invalid_color_temp".to_string())
        );
        assert!(put_ids(&effects).is_empty());
    }

    #[test]
    fn color_temp_uses_the_last_capable_members_confirmed_state() {
        let mut first = light("l-a", "A", Some("dev-a"));
        first.color_temperature = Some(ClipColorTemperature {
            mirek: Some(300),
            mirek_valid: Some(true),
            mirek_schema: Some(ClipMirekSchema {
                mirek_minimum: 153,
                mirek_maximum: 500,
            }),
        });
        let mut second = light("l-b", "B", Some("dev-b"));
        second.color_temperature = Some(ClipColorTemperature {
            mirek: Some(300),
            mirek_valid: Some(true),
            mirek_schema: Some(ClipMirekSchema {
                mirek_minimum: 200,
                mirek_maximum: 250,
            }),
        });

        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "A", None), device("dev-b", "B", None)],
            rooms: vec![room("room-1", "Den", &["dev-a", "dev-b"], None)],
            lights: vec![first, second],
        });

        let effects = reducer.reduce(HueInput::ColorTempRequest {
            path: "/hue/rooms/den".to_string(),
            kelvin: 4000,
            mireds: None,
        });
        assert_eq!(
            put_ids(&effects),
            vec!["l-a".to_string(), "l-b".to_string()]
        );
        assert_eq!(
            effects.last(),
            Some(&HueEffect::Confirmed {
                fact: HueFact::ColorTemp(ColorTempState {
                    kelvin: 4000,
                    mireds: Some(250)
                })
            })
        );
    }

    #[test]
    fn unknown_paths_and_gone_resources_reject_with_resource_not_found() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![light("l-a", "A", None)],
        });

        let unknown = reducer.reduce(HueInput::SwitchRequest {
            path: "/hue/lights/nope".to_string(),
            on: true,
        });
        assert_eq!(
            rejection(&unknown),
            Some((
                "resource_not_found".to_string(),
                "no active Hue resource mounted at '/hue/lights/nope'".to_string()
            ))
        );
        assert_eq!(unknown.len(), 1);

        let bad_level = reducer.reduce(HueInput::BrightnessRequest {
            path: "/hue/lights/a".to_string(),
            level: f64::NAN,
        });
        assert_eq!(
            rejection(&bad_level).map(|(code, _)| code),
            Some("invalid_brightness".to_string())
        );
        assert_eq!(bad_level.len(), 1);
    }

    #[test]
    fn grouped_light_rooms_address_the_grouped_resource() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "A", None)],
            rooms: vec![room("room-1", "Den", &["dev-a"], Some("gl-9"))],
            lights: vec![light("l-a", "A", Some("dev-a"))],
        });
        let effects = reducer.reduce(HueInput::SwitchRequest {
            path: "/hue/rooms/den".to_string(),
            on: true,
        });
        assert_eq!(
            effects.first(),
            Some(&HueEffect::PutClip {
                resource_type: HueResourceType::GroupedLight,
                resource_id: "gl-9".to_string(),
                update: ClipLightUpdate::switch(true),
            })
        );
    }

    #[test]
    fn the_free_algebra_matches_the_stateful_reducer() {
        let script = vec![
            HueInput::Discovered {
                devices: vec![device("dev-a", "A", Some("l-a"))],
                rooms: vec![room("room-1", "Den", &["dev-a"], Some("gl-1"))],
                lights: vec![light("l-a", "A", Some("dev-a"))],
            },
            HueInput::SwitchRequest {
                path: "/hue/rooms/den".to_string(),
                on: true,
            },
            HueInput::SseFrame { containers: vec![] },
        ];

        let mut stateful = HueReducer::new("/hue");
        let mut free = HueState::new("/hue");
        for input in script {
            let expected = stateful.reduce(input.clone());
            let (next, actual) = reduce(free, input);
            free = next;
            assert_eq!(expected, actual);
        }
    }

    #[test]
    fn decode_sse_frame_reports_bad_payloads() {
        assert!(matches!(decode_sse_frame("[]"), Ok(list) if list.is_empty()));

        let frame = r#"[{"id":"evt-1","type":"update","data":[{"id":"lamp-1","type":"light","on":{"on":true}}]}]"#;
        let decoded = decode_sse_frame(frame).expect("a well-formed frame must decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].event_type, "update");
        assert_eq!(decoded[0].data.len(), 1);
        assert_eq!(decoded[0].data[0].id, "lamp-1");
        assert_eq!(decoded[0].data[0].rtype, "light");
        assert_eq!(decoded[0].data[0].on, Some(ClipOn { on: true }));

        assert!(decode_sse_frame("not json").is_err());
    }

    #[test]
    fn a_repeated_discovery_re_mounts_everything_it_already_tracks() {
        // A restarted runtime starts with no Thing handles, so a second discovery against the
        // retained state must re-emit every mount or every fact would be dropped.
        let input = HueInput::Discovered {
            devices: vec![device("dev-a", "A", Some("l-a"))],
            rooms: vec![room("room-1", "Den", &["dev-a"], Some("gl-1"))],
            lights: vec![light("l-a", "A", Some("dev-a"))],
        };

        let mut reducer = HueReducer::new("/hue");
        let first = reducer.reduce(input.clone());
        let second = reducer.reduce(input);

        assert_eq!(mounted_paths(&first), mounted_paths(&second));
        assert_eq!(
            mounted_paths(&second),
            vec!["/hue/rooms/den".to_string(), "/hue/rooms/den/a".to_string()]
        );
        // The re-mount carries the same schemas, so a restarted runtime republishes the same
        // capability set rather than a narrower one.
        for (left, right) in first.iter().zip(second.iter()) {
            assert_eq!(left, right);
        }
    }

    #[test]
    fn add_delete_churn_cannot_grow_the_path_bookkeeping_without_bound() {
        let mut reducer = HueReducer::new("/hue");
        let cycles = MAX_TOTAL_ALLOCATED_PATHS.saturating_add(64);
        for index in 0..cycles {
            let id = format!("l-{index}");
            let added = reducer.reduce(HueInput::SseFrame {
                containers: vec![crate::clip::ClipEventContainer {
                    id: None,
                    event_type: EVENT_ADD.to_string(),
                    data: vec![crate::clip::ClipEventItem {
                        id: id.clone(),
                        rtype: LIGHT_RTYPE.to_string(),
                        owner: None,
                        metadata: Some(crate::clip::ClipMetadata {
                            name: "Lamp".to_string(),
                            archetype: None,
                        }),
                        children: Vec::new(),
                        services: Vec::new(),
                        on: Some(ClipOn { on: true }),
                        dimming: None,
                        color_temperature: None,
                    }],
                }],
            });
            // Past the ceiling a brand-new id is refused outright: no mount, no path, no state.
            if index >= MAX_TOTAL_ALLOCATED_PATHS {
                assert!(
                    mounted_paths(&added).is_empty(),
                    "cycle {index} must not allocate a new path"
                );
            }
            reducer.reduce(HueInput::SseFrame {
                containers: vec![crate::clip::ClipEventContainer {
                    id: None,
                    event_type: EVENT_DELETE.to_string(),
                    data: vec![crate::clip::ClipEventItem {
                        id,
                        rtype: LIGHT_RTYPE.to_string(),
                        owner: None,
                        metadata: None,
                        children: Vec::new(),
                        services: Vec::new(),
                        on: None,
                        dimming: None,
                        color_temperature: None,
                    }],
                }],
            });
        }

        let state = reducer.state();
        assert!(
            state.mounted_paths().is_empty(),
            "every light was deleted again"
        );
        assert!(
            state.remembered_path_count() <= MAX_TOTAL_ALLOCATED_PATHS,
            "remembered paths must stay bounded, got {}",
            state.remembered_path_count()
        );
        assert!(state.used_path_count() <= MAX_TOTAL_ALLOCATED_PATHS);
    }

    #[test]
    fn deleting_a_room_drops_its_device_claims() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-a", "A", None)],
            rooms: vec![room("room-1", "Den", &["dev-a"], None)],
            lights: Vec::new(),
        });
        reducer.reduce(HueInput::SseFrame {
            containers: vec![crate::clip::ClipEventContainer {
                id: None,
                event_type: EVENT_DELETE.to_string(),
                data: vec![crate::clip::ClipEventItem {
                    id: "room-1".to_string(),
                    rtype: ROOM_RTYPE.to_string(),
                    owner: None,
                    metadata: None,
                    children: Vec::new(),
                    services: Vec::new(),
                    on: None,
                    dimming: None,
                    color_temperature: None,
                }],
            }],
        });

        // A light for that device now mounts under the unassigned prefix, never under the
        // path of a room that no longer exists.
        let effects = reducer.reduce(HueInput::SseFrame {
            containers: vec![crate::clip::ClipEventContainer {
                id: None,
                event_type: EVENT_ADD.to_string(),
                data: vec![crate::clip::ClipEventItem {
                    id: "l-a".to_string(),
                    rtype: LIGHT_RTYPE.to_string(),
                    owner: Some(ref_of("dev-a", "device")),
                    metadata: Some(crate::clip::ClipMetadata {
                        name: "A".to_string(),
                        archetype: None,
                    }),
                    children: Vec::new(),
                    services: Vec::new(),
                    on: Some(ClipOn { on: true }),
                    dimming: None,
                    color_temperature: None,
                }],
            }],
        });
        assert_eq!(mounted_paths(&effects), vec!["/hue/lights/a".to_string()]);
    }
}
