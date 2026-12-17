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

use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::{
    BrightnessState, ColorTempState, IdentifyDuration, IdentifyRequest, SceneState, SdkError,
    SwitchState,
};

use crate::clip::{
    color_temp_to_mirek, extract_state_facts, hue_brightness_to_level, level_to_hue_brightness,
    mirek_to_color_temp_state, requested_mireds, short_id_suffix, slugify_segment, ClipColor,
    ClipColorTemperature, ClipDevice, ClipDeviceIdentifyUpdate, ClipDimming, ClipEventContainer,
    ClipEventItem, ClipLight, ClipLightUpdate, ClipMirekSchema, ClipOn, ClipResourceRef,
    ClipResponse, ClipRoom, ClipSceneUpdate, ClipStatus,
};
use crate::color::{hs_to_xy, srgb_to_hs, xy_to_hs, ColorGamut, HueSaturation};
use crate::readings::{
    battery_reading, button_press, color_reading, contact_reading, illuminance_reading,
    motion_reading, parse_gamut, parse_xy, scene_active, temperature_reading, Availability,
    BatteryReading, ButtonNumber, ButtonPress, ColorReading, ContactReading, IlluminanceReading,
    MotionReading, TemperatureCelsius,
};

/// Path segment used for an individual CLIP v2 `light` resource.
const LIGHT_RTYPE: &str = "light";
/// Path segment used for a CLIP v2 `grouped_light` resource.
const GROUPED_LIGHT_RTYPE: &str = "grouped_light";
/// Path segment used for a CLIP v2 `device` resource.
const DEVICE_RTYPE: &str = "device";
const CONNECTIVITY_RTYPE: &str = "zigbee_connectivity";
/// Path segment used for a CLIP v2 `room` resource.
const ROOM_RTYPE: &str = "room";
/// Path segment used for a CLIP v2 `zone` resource.
const ZONE_RTYPE: &str = "zone";
/// CLIP v2 `motion` service.
const MOTION_RTYPE: &str = "motion";
/// CLIP v2 `temperature` service.
const TEMPERATURE_RTYPE: &str = "temperature";
/// CLIP v2 `light_level` service.
const LIGHT_LEVEL_RTYPE: &str = "light_level";
/// CLIP v2 `device_power` service.
const DEVICE_POWER_RTYPE: &str = "device_power";
/// CLIP v2 `button` service.
const BUTTON_RTYPE: &str = "button";
/// CLIP v2 `contact` service.
const CONTACT_RTYPE: &str = "contact";
/// CLIP v2 `scene` resource.
const SCENE_RTYPE: &str = "scene";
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
/// Directory segment under the owned prefix that holds zones.
const ZONES_SEGMENT: &str = "zones";
/// Directory segment under the owned prefix that holds sensors, remotes and switches.
const SENSORS_SEGMENT: &str = "sensors";
/// Directory segment under the owned prefix that holds bridge scenes.
const SCENES_SEGMENT: &str = "scenes";
/// Error code returned when a request targets a path with no mounted Hue resource.
const CODE_NOT_FOUND: &str = "resource_not_found";
/// Error code returned when the mounted resource cannot do what the request asks for.
const CODE_UNSUPPORTED: &str = "unsupported_capability";
/// Error code returned when a `color@1` request is off the colour scale or incomplete.
const CODE_INVALID_COLOR: &str = "invalid_color";
/// Error code returned when an `identify.request@1` payload carries an invalid duration.
const CODE_INVALID_IDENTIFY: &str = "invalid_identify_duration";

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
/// The CLIP v2 collections read after lights, in the order the shell fetches them.
pub const SERVICE_COLLECTIONS: [&str; 10] = [
    MOTION_RTYPE,
    CONTACT_RTYPE,
    TEMPERATURE_RTYPE,
    LIGHT_LEVEL_RTYPE,
    DEVICE_POWER_RTYPE,
    BUTTON_RTYPE,
    ZONE_RTYPE,
    SCENE_RTYPE,
    GROUPED_LIGHT_RTYPE,
    CONNECTIVITY_RTYPE,
];

pub(crate) fn complete_collection(kind: &str, items: &[ClipEventItem]) -> bool {
    items.len() <= MAX_TRACKED_RESOURCES
        && items.iter().all(|item| item.rtype == kind && is_valid_resource_id(&item.id))
}

/// Upper bound on how many sensor and button services one device may carry.
///
/// A Hue dimmer has four buttons and a battery; a motion sensor has four services. Anything
/// past this is skipped in bridge order, so a hostile device cannot grow one Thing's
/// bookkeeping without bound.
pub const MAX_SERVICES_PER_DEVICE: usize = 16;

/// Namespaced key prefix under which the path allocated to a light is remembered.
const LIGHT_PATH_KEY: &str = "light";
/// Namespaced key prefix under which the path allocated to a room is remembered.
const ROOM_PATH_KEY: &str = "room";
/// Namespaced key prefix under which the path allocated to a zone is remembered.
const ZONE_PATH_KEY: &str = "zone";
/// Namespaced key prefix under which the path allocated to a sensor device is remembered.
const SENSOR_PATH_KEY: &str = "sensor";
/// Namespaced key prefix under which the path allocated to a scene is remembered.
const SCENE_PATH_KEY: &str = "scene";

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

/// Which Wrath schema a mounted Hue Thing publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HueSchema {
    /// `availability@1`.
    Availability,
    /// `scene@1`.
    Scene,
    /// `switch@1`.
    Switch,
    /// `brightness@1`.
    Brightness,
    /// `color_temp@1`.
    ColorTemp,
    /// `color@1`.
    Color,
    /// `motion@1`.
    Motion,
    /// `contact@1`.
    Contact,
    /// `temperature@1`.
    Temperature,
    /// `illuminance@1`.
    Illuminance,
    /// `battery@1`.
    Battery,
    /// `button@1`.
    Button,
    /// `name@1`.
    Name,
    /// `identify.request@1`.
    Identify,
}

impl HueSchema {
    /// Whether a Thing carrying this schema takes requests for it.
    ///
    /// Sensor readings and button presses are reported, never commanded.
    pub fn is_controllable(self) -> bool {
        matches!(
            self,
            Self::Scene | Self::Switch | Self::Brightness | Self::ColorTemp | Self::Color | Self::Identify
        )
    }

    /// Whether a Thing carrying this schema emits state or event facts for it.
    ///
    /// `Identify` is a request-only schema (`identify.request@1`) and is never emitted as state.
    pub fn is_emitted(self) -> bool {
        !matches!(self, Self::Identify)
    }
}

/// One normalized Wrath fact the shell should publish on a mounted Thing.
#[derive(Debug, Clone, PartialEq)]
pub enum HueFact {
    /// `availability@1` payload.
    Availability(Availability),
    /// `scene@1` payload.
    Scene(SceneState),
    /// `switch@1` payload.
    Switch(SwitchState),
    /// `brightness@1` payload.
    Brightness(BrightnessState),
    /// `color_temp@1` payload.
    ColorTemp(ColorTempState),
    /// `color@1` payload.
    Color(ColorReading),
    /// `motion@1` payload.
    Motion(MotionReading),
    /// `contact@1` payload.
    Contact(ContactReading),
    /// `temperature@1` payload.
    Temperature(TemperatureCelsius),
    /// `illuminance@1` payload.
    Illuminance(IlluminanceReading),
    /// `battery@1` payload.
    Battery(BatteryReading),
    /// `button@1` payload.
    Button(ButtonPress),
    /// `name@1` UTF-8 display name payload.
    Name(String),
    /// Confirmed `identify.request@1` payload.
    Identify(IdentifyRequest),
}

/// Cleans a UTF-8 Hue resource display name for `name@1`: removes control characters, trims
/// outer whitespace, and truncates safely at a UTF-8 character boundary within [`MAX_NAME_LEN`]
/// bytes. Returns `None` when nothing remains.
fn clean_display_name(raw: &str) -> Option<String> {
    let mut cleaned = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control() {
            continue;
        }
        let next_len = cleaned.len().saturating_add(ch.len_utf8());
        if next_len > MAX_NAME_LEN {
            break;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// CLIP v2 resource collection an outbound `PUT` targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HueResourceType {
    /// `/clip/v2/resource/device/{id}`.
    Device,
    /// `/clip/v2/resource/light/{id}`.
    Light,
    /// `/clip/v2/resource/grouped_light/{id}`.
    GroupedLight,
    /// `/clip/v2/resource/scene/{id}`.
    Scene,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpdateIntent {
    TurnOff,
    Other,
}

impl HueResourceType {
    /// Only an acknowledged switch-off can tolerate an unreachable light.
    /// Availability still comes from the bridge's connectivity reports.
    pub(crate) fn check_update(
        self,
        response: ClipResponse<ClipResourceRef>,
        intent: UpdateIntent,
    ) -> Result<(), SdkError> {
        let mut warnings_only = true;
        for error in &response.errors {
            let description = error.description.to_ascii_lowercase();
            if !description.contains("has communication issues") {
                warnings_only &= description.contains("soft off")
                    && description.contains("may not have effect");
                continue;
            }
            if intent == UpdateIntent::TurnOff && !response.data.is_empty() {
                continue;
            }
            let subject = match self {
                Self::GroupedLight | Self::Scene => "A light in this group",
                Self::Light | Self::Device => "This light",
            };
            return Err(SdkError::plain(
                "hue_unreachable",
                format!("{subject} is not answering the Hue bridge. Check that its wall switch is on."),
            ));
        }
        if !response.data.is_empty() && warnings_only {
            return Ok(());
        }
        response.into_data()?;
        Err(SdkError::handler("hue_bridge_error", "No resource acknowledged the Hue update"))
    }

    /// Returns the CLIP v2 path segment for this resource collection.
    pub fn as_path_segment(self) -> &'static str {
        match self {
            Self::Device => DEVICE_RTYPE,
            Self::Light => LIGHT_RTYPE,
            Self::GroupedLight => GROUPED_LIGHT_RTYPE,
            Self::Scene => SCENE_RTYPE,
        }
    }
}

/// Everything the shell must do, in order, to realise one reducer step.
#[derive(Debug, Clone, PartialEq)]
pub enum HueEffect {
    /// Mount a Thing at `path` publishing and accepting `schemas`.
    MountThing {
        /// Wrath path to mount.
        path: String,
        /// Schemas the Thing emits and accepts, in order.
        schemas: Vec<HueSchema>,
    },
    /// Publish one normalized fact on the Thing mounted at `path`.
    EmitFact {
        /// Wrath path of the Thing that should publish the fact.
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
    /// `PUT /clip/v2/resource/device/{id}` identify request against the bridge, with an optional
    /// light-level `alert.breathe` fallback when the bridge rejects device identify.
    PutDeviceIdentify {
        /// CLIP v2 device id.
        resource_id: String,
        /// Request body.
        update: ClipDeviceIdentifyUpdate,
        /// Optional `(light_id, alert_update)` fallback for lights whose owner device rejects identify.
        fallback_light: Option<Box<(String, ClipLightUpdate)>>,
    },
    /// `PUT /clip/v2/resource/scene/{id}` against the bridge.
    PutScene {
        /// CLIP v2 scene id.
        resource_id: String,
        /// Request body.
        update: ClipSceneUpdate,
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
    /// Recall a scene using `scene@1`.
    SceneRequest {
        /// Wrath path the request targets.
        path: String,
        /// Only an activation is meaningful, never a request to deactivate.
        payload: serde_json::Value,
    },
    /// An outbound `switch@1` request.
    SwitchRequest {
        /// Wrath path the request targets.
        path: String,
        /// Desired power state.
        on: bool,
    },
    /// An outbound `brightness@1` request.
    BrightnessRequest {
        /// Wrath path the request targets.
        path: String,
        /// Desired normalized level.
        level: f64,
    },
    /// An outbound `color_temp@1` request.
    ColorTempRequest {
        /// Wrath path the request targets.
        path: String,
        /// Desired colour temperature in Kelvin.
        kelvin: u32,
        /// Desired colour temperature in mireds, when the caller supplied one.
        mireds: Option<u32>,
    },
    /// An outbound `color@1` request; accepts `hue`/`saturation` (keeping the light's last
    /// known value for a missing half) and/or 8-bit sRGB channels `r`, `g`, `b`.
    ColorRequest {
        /// Wrath path the request targets.
        path: String,
        /// Desired hue in degrees.
        hue: Option<f64>,
        /// Desired saturation, `0.0..=1.0`.
        saturation: Option<f64>,
        /// Desired sRGB red channel, `0..=255`.
        r: Option<u8>,
        /// Desired sRGB green channel, `0..=255`.
        g: Option<u8>,
        /// Desired sRGB blue channel, `0..=255`.
        b: Option<u8>,
    },
    /// An outbound `identify.request@1` request.
    IdentifyRequest {
        /// Wrath path the request targets.
        path: String,
        /// Raw JSON payload validated with the SDK identify duration helper.
        payload: serde_json::Value,
    },
    /// Resources from [`SERVICE_COLLECTIONS`], applied after [`HueInput::Discovered`]
    /// so their devices and rooms are already known.
    DiscoveredServices {
        /// Resources in bridge order, of any of those types.
        resources: Vec<ClipEventItem>,
    },
    /// Drops whatever target is mapped at `path`, exactly as a `delete` for that path would.
    ///
    /// The shell reports a failed mount this way, so the reducer stops believing the resource
    /// is mounted. It never produces effects.
    Forget {
        /// Wrath path to unmount.
        path: String,
    },
}

impl HueInput {
    pub(crate) fn update_intent(&self) -> UpdateIntent {
        // Zero brightness encodes the same PUT as switch-off, but is a dimming request.
        match self {
            Self::SwitchRequest { on: false, .. } => UpdateIntent::TurnOff,
            _ => UpdateIntent::Other,
        }
    }
}

/// Whether a controllable group is a CLIP v2 room or zone. The distinction is kept only
/// where the wire or the persisted paths differ: the path segment, the room/ or zone/
/// allocation key, how member lights are found, and scene display naming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum GroupKind {
    Room,
    Zone,
}

impl GroupKind {
    fn path_key(self) -> &'static str {
        match self {
            Self::Room => ROOM_PATH_KEY,
            Self::Zone => ZONE_PATH_KEY,
        }
    }

    fn segment(self) -> &'static str {
        match self {
            Self::Room => ROOMS_SEGMENT,
            Self::Zone => ZONES_SEGMENT,
        }
    }

    fn from_rtype(rtype: &str) -> Option<Self> {
        match rtype {
            ROOM_RTYPE => Some(Self::Room),
            ZONE_RTYPE => Some(Self::Zone),
            _ => None,
        }
    }
}

/// What a handed-out Wrath path controls.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HueTarget {
    /// A single CLIP v2 light, by resource id.
    Light(String),
    /// A CLIP v2 room or zone group, by kind and resource id.
    Group(GroupKind, String),
    /// A device carrying sensor or button services, by device id.
    SensorDevice(String),
    /// A CLIP v2 scene, by resource id.
    Scene(String),
}

/// Which sensor or button service a CLIP v2 resource is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceKind {
    Motion,
    Contact,
    Temperature,
    LightLevel,
    DevicePower,
    Button,
}

impl ServiceKind {
    fn from_rtype(rtype: &str) -> Option<Self> {
        match rtype {
            MOTION_RTYPE => Some(Self::Motion),
            CONTACT_RTYPE => Some(Self::Contact),
            TEMPERATURE_RTYPE => Some(Self::Temperature),
            LIGHT_LEVEL_RTYPE => Some(Self::LightLevel),
            DEVICE_POWER_RTYPE => Some(Self::DevicePower),
            BUTTON_RTYPE => Some(Self::Button),
            _ => None,
        }
    }

    fn schema(self) -> HueSchema {
        match self {
            Self::Motion => HueSchema::Motion,
            Self::Contact => HueSchema::Contact,
            Self::Temperature => HueSchema::Temperature,
            Self::LightLevel => HueSchema::Illuminance,
            Self::DevicePower => HueSchema::Battery,
            Self::Button => HueSchema::Button,
        }
    }

    /// Canonical schema order on a sensor Thing, so a device's schema list is stable.
    fn rank(self) -> u8 {
        match self {
            Self::Motion => 0,
            Self::Contact => 1,
            Self::Temperature => 2,
            Self::LightLevel => 3,
            Self::DevicePower => 4,
            Self::Button => 5,
        }
    }
}

/// One mounted sensor or button service.
#[derive(Debug, Clone)]
struct HueService {
    device_id: String,
    kind: ServiceKind,
    button: Option<ButtonNumber>,
}

/// One device mounted as a sensor Thing.
#[derive(Debug, Clone)]
struct HueSensorDevice {
    path: String,
    schemas: Vec<HueSchema>,
}

/// The group a mounted bridge scene belongs to, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SceneGroup {
    kind: GroupKind,
    id: String,
}

/// One mounted bridge scene.
#[derive(Debug, Clone)]
struct HueScene {
    path: String,
    group: Option<SceneGroup>,
    raw_name: String,
}

/// What a colour-capable light can show and what it showed last.
#[derive(Debug, Clone, Copy)]
struct LightColor {
    gamut: Option<ColorGamut>,
    last: Option<HueSaturation>,
}

impl LightColor {
    fn from_clip(color: &ClipColor) -> Self {
        Self {
            gamut: parse_gamut(color),
            last: color.xy.and_then(parse_xy).map(xy_to_hs),
        }
    }
}

/// One mounted CLIP v2 light.
#[derive(Debug, Clone)]
struct HueLight {
    id: String,
    owner_device_id: Option<String>,
    path: String,
    room_id: Option<String>,
    dimmable: bool,
    color_temp_bounds: Option<ClipMirekSchema>,
    color: Option<LightColor>,
    /// Schemas the Thing at `path` publishes, kept so a re-discovery can re-mount it.
    schemas: Vec<HueSchema>,
}

/// The wire shape a group is mounted from: a discovered room or a raw CLIP event item.
enum GroupSource<'a> {
    Room(&'a ClipRoom),
    Item(&'a ClipEventItem),
}

/// One mounted CLIP v2 room or zone group Thing.
#[derive(Debug, Clone)]
struct HueGroup {
    path: String,
    name: Option<String>,
    grouped_light_id: Option<String>,
    /// Zone member lights captured at mount. Rooms derive their members from light
    /// room claims instead, so this stays empty for them.
    member_light_ids: Vec<String>,
    /// Schemas the Thing at `path` publishes, kept so a re-discovery can re-mount it.
    schemas: Vec<HueSchema>,
}

/// Schema version for [`PathAllocations`].
pub const PATH_ALLOCATIONS_VERSION: u32 = 1;

fn default_allocations_version() -> u32 {
    PATH_ALLOCATIONS_VERSION
}

/// Maximum accepted byte length of a persisted Wrath path.
const MAX_PERSISTED_PATH_LEN: usize = 512;

/// Persisted `rid -> path` allocation map for [`HueState`].
///
/// Keys have the form `<kind>/<rid>` (`light/<id>`, `room/<id>`, `sensor/<id>`, `scene/<id>`)
/// and values are the Wrath paths originally allocated to those Hue resources. Restoring this
/// snapshot on adapter restart keeps every existing device's Wrath path and `ThingId` stable
/// even after the resource is renamed in the Hue app, while reserving previously allocated
/// paths so newly added devices never collide with them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathAllocations {
    /// Serialization schema version.
    #[serde(default = "default_allocations_version")]
    pub version: u32,
    /// Wrath prefix under which these paths were allocated.
    #[serde(default)]
    pub owned_prefix: String,
    /// Remembered `<kind>/<rid>` -> Wrath path allocations.
    #[serde(default)]
    pub paths: BTreeMap<String, String>,
}

fn is_valid_allocation_key(key: &str) -> bool {
    let Some((kind, rid)) = key.split_once('/') else {
        return false;
    };
    matches!(
        kind,
        LIGHT_PATH_KEY | ROOM_PATH_KEY | ZONE_PATH_KEY | SENSOR_PATH_KEY | SCENE_PATH_KEY
    ) && is_valid_resource_id(rid)
}

fn is_valid_persisted_path(owned_prefix: &str, path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_PERSISTED_PATH_LEN {
        return false;
    }
    let Some(rest) = path.strip_prefix(owned_prefix).and_then(|r| r.strip_prefix('/')) else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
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
    groups: BTreeMap<(GroupKind, String), HueGroup>,
    room_count: usize,
    zone_count: usize,
    lights: BTreeMap<String, HueLight>,
    grouped_light_to_group: BTreeMap<String, (GroupKind, String)>,
    targets_by_path: BTreeMap<String, HueTarget>,
    used_paths: BTreeSet<String>,
    /// Next numeric tail to try per suffixed base path, so allocation stays amortised.
    next_path_counters: BTreeMap<String, u64>,
    /// Path handed out per resource id, kept across deletes so a re-mount is stable.
    remembered_paths: BTreeMap<String, String>,
    /// Monotonic counter bumped whenever `remembered_paths` gains or changes an entry.
    allocations_revision: u64,
    /// Devices mounted as sensor Things, by device id.
    sensor_devices: BTreeMap<String, HueSensorDevice>,
    /// Sensor and button services, by service id.
    services: BTreeMap<String, HueService>,
    /// Connectivity service id to device and last report. SSE patches can omit the owner.
    connectivity: BTreeMap<String, (String, Option<Availability>)>,
    /// Bridge scenes, by scene id.
    scenes: BTreeMap<String, HueScene>,
}

impl HueState {
    /// Creates an empty state rooted at `owned_prefix`.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            owned_prefix: owned_prefix.into(),
            devices: BTreeMap::new(),
            device_to_room: BTreeMap::new(),
            groups: BTreeMap::new(),
            room_count: 0,
            zone_count: 0,
            lights: BTreeMap::new(),
            grouped_light_to_group: BTreeMap::new(),
            targets_by_path: BTreeMap::new(),
            used_paths: BTreeSet::new(),
            next_path_counters: BTreeMap::new(),
            remembered_paths: BTreeMap::new(),
            allocations_revision: 0,
            sensor_devices: BTreeMap::new(),
            services: BTreeMap::new(),
            connectivity: BTreeMap::new(),
            scenes: BTreeMap::new(),
        }
    }

    /// Creates a state rooted at `owned_prefix` seeded with persisted `rid -> path` allocations.
    ///
    /// Invalid entries, entries outside `owned_prefix`, duplicate paths, and anything beyond
    /// [`MAX_TOTAL_ALLOCATED_PATHS`] are ignored deterministically.
    pub fn with_allocations(
        owned_prefix: impl Into<String>,
        allocations: PathAllocations,
    ) -> Self {
        let mut state = Self::new(owned_prefix);
        if !allocations.owned_prefix.is_empty() && allocations.owned_prefix != state.owned_prefix {
            return state;
        }
        for (key, path) in allocations.paths {
            if state.remembered_paths.len() >= MAX_TOTAL_ALLOCATED_PATHS {
                break;
            }
            if !is_valid_allocation_key(&key)
                || !is_valid_persisted_path(&state.owned_prefix, &path)
            {
                continue;
            }
            if state.used_paths.contains(&path) {
                continue;
            }
            state.used_paths.insert(path.clone());
            state.remembered_paths.insert(key, path);
        }
        state
    }

    /// Exports the current `rid -> path` allocation map for persistence.
    pub fn export_allocations(&self) -> PathAllocations {
        PathAllocations {
            version: PATH_ALLOCATIONS_VERSION,
            owned_prefix: self.owned_prefix.clone(),
            paths: self.remembered_paths.clone(),
        }
    }

    /// Monotonic revision bumped whenever `remembered_paths` changes after initialization.
    pub fn allocations_revision(&self) -> u64 {
        self.allocations_revision
    }

    /// Returns the path a device's sensor Thing was allocated, if it is still mounted.
    pub fn sensor_path(&self, device_id: &str) -> Option<&str> {
        self.sensor_devices
            .get(device_id)
            .map(|device| device.path.as_str())
    }

    /// Returns the path a scene was allocated, if it is still mounted.
    pub fn scene_path(&self, scene_id: &str) -> Option<&str> {
        self.scenes.get(scene_id).map(|scene| scene.path.as_str())
    }

    /// Skipped records and failed mounts (Forget) leave this count short.
    pub(crate) fn inventory_len(&self) -> usize {
        self.devices
            .len()
            .saturating_add(self.lights.len())
            .saturating_add(self.groups.len())
            .saturating_add(self.scenes.len())
            .saturating_add(self.services.len())
            .saturating_add(self.connectivity.len())
    }

    /// Number of sensor and button services currently tracked.
    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    /// Returns the Wrath path prefix this state mounts everything under.
    pub fn owned_prefix(&self) -> &str {
        &self.owned_prefix
    }

    /// Returns the path a mounted light was allocated, if it is still mounted.
    pub fn light_path(&self, light_id: &str) -> Option<&str> {
        self.lights.get(light_id).map(|light| light.path.as_str())
    }

    /// Returns the path a mounted room was allocated, if it is still mounted.
    pub fn room_path(&self, room_id: &str) -> Option<&str> {
        self.group(GroupKind::Room, room_id)
            .map(|group| group.path.as_str())
    }

    /// Returns the path a mounted zone was allocated, if it is still mounted.
    pub fn zone_path(&self, zone_id: &str) -> Option<&str> {
        self.group(GroupKind::Zone, zone_id)
            .map(|group| group.path.as_str())
    }

    fn group(&self, kind: GroupKind, id: &str) -> Option<&HueGroup> {
        self.groups.get(&(kind, id.to_string()))
    }

    fn group_for_grouped_light(&self, id: &str) -> Option<&HueGroup> {
        self.groups.get(self.grouped_light_to_group.get(id)?)
    }

    fn group_mut(&mut self, kind: GroupKind, id: &str) -> Option<&mut HueGroup> {
        self.groups.get_mut(&(kind, id.to_string()))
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
        self.group(GroupKind::Room, room_id).is_some()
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
        let key = format!("{kind}/{id}");
        if self.remembered_paths.get(&key).map(String::as_str) != Some(path) {
            self.remembered_paths.insert(key, path.to_string());
            self.allocations_revision = self.allocations_revision.saturating_add(1);
        }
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

    fn find_device_claiming_light(&self, light_id: &str) -> Option<String> {
        for (device_id, device) in &self.devices {
            let claims_light = device
                .services
                .iter()
                .any(|service| service.rtype == LIGHT_RTYPE && service.rid == light_id);
            if claims_light && is_valid_resource_id(device_id) {
                return Some(device_id.clone());
            }
        }
        None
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

    /// Mounts (or re-mounts) one CLIP v2 room or zone group, returning its path and UTF-8
    /// display name. Room capabilities come from the caller, computed over the not yet
    /// mounted discovery lights; zone capabilities are derived here from mounted members.
    fn mount_group(
        &mut self,
        kind: GroupKind,
        group_id: &str,
        source: GroupSource<'_>,
        capabilities: (bool, bool, bool),
        effects: &mut Vec<HueEffect>,
    ) -> Option<(String, Option<String>)> {
        if !is_valid_resource_id(group_id) {
            return None;
        }
        let (raw_name_buf, services, children) = match source {
            GroupSource::Room(room) => (
                room.metadata.name.clone(),
                room.services.as_slice(),
                room.children.as_slice(),
            ),
            GroupSource::Item(item) => (
                item.metadata
                    .as_ref()
                    .map(|meta| meta.name.clone())
                    .unwrap_or_default(),
                item.services.as_slice(),
                item.children.as_slice(),
            ),
        };
        let raw_name = raw_name_buf.as_str();
        let display_name = clean_display_name(raw_name);
        if let Some(existing) = self.group_mut(kind, group_id) {
            if display_name.is_some() {
                existing.name = display_name.clone();
            }
            let (path, schemas, name) =
                (existing.path.clone(), existing.schemas.clone(), existing.name.clone());
            effects.push(HueEffect::MountThing {
                path: path.clone(),
                schemas,
            });
            return Some((path, name));
        }
        let group_count = match kind {
            GroupKind::Room => self.room_count,
            GroupKind::Zone => self.zone_count,
        };
        if group_count >= MAX_TRACKED_RESOURCES {
            return None;
        }
        let grouped_light_id = services
            .iter()
            .find(|service| service.rtype == GROUPED_LIGHT_RTYPE)
            .map(|service| service.rid.clone())
            .filter(|rid| is_valid_resource_id(rid));
        let mut member_light_ids: Vec<String> = Vec::new();
        let (mut has_dimming, mut has_color_temp, mut has_color) = capabilities;
        let mut parent_path = self.owned_prefix.as_str();
        if kind == GroupKind::Zone {
            for child in children.iter().take(MAX_TRACKED_RESOURCES) {
                if !is_valid_resource_id(&child.rid) {
                    continue;
                }
                if child.rtype == LIGHT_RTYPE {
                    member_light_ids.push(child.rid.clone());
                } else if child.rtype == DEVICE_RTYPE {
                    for light in self.lights.values() {
                        if light.owner_device_id.as_deref() == Some(child.rid.as_str()) {
                            member_light_ids.push(light.id.clone());
                        }
                    }
                }
            }
            member_light_ids.sort();
            member_light_ids.dedup();
            let members: Vec<&HueLight> = member_light_ids
                .iter()
                .filter_map(|id| self.lights.get(id))
                .collect();
            // A zone belongs to a room only if every mounted member shares it.
            let shared_room = members
                .first()
                .and_then(|light| light.room_id.as_deref())
                .filter(|id| members.iter().all(|light| light.room_id.as_deref() == Some(*id)));
            parent_path = shared_room.and_then(|id| self.room_path(id)).unwrap_or(parent_path);
            has_dimming =
                grouped_light_id.is_some() || members.iter().any(|light| light.dimmable);
            has_color_temp = members
                .iter()
                .any(|light| light.color_temp_bounds.is_some());
            has_color = members.iter().any(|light| light.color.is_some());
        }
        let mut schemas = vec![HueSchema::Switch];
        if has_dimming || grouped_light_id.is_some() {
            schemas.push(HueSchema::Brightness);
        }
        if has_color_temp {
            schemas.push(HueSchema::ColorTemp);
        }
        if has_color {
            schemas.push(HueSchema::Color);
        }
        schemas.push(HueSchema::Name);
        let parent = format!("{parent_path}/{}", kind.segment());
        let path = self.path_for_new(kind.path_key(), group_id, &parent, raw_name)?;
        effects.push(HueEffect::MountThing {
            path: path.clone(),
            schemas: schemas.clone(),
        });
        if kind == GroupKind::Room {
            for child in children.iter().take(MAX_TRACKED_RESOURCES) {
                if child.rtype == DEVICE_RTYPE && is_valid_resource_id(&child.rid) {
                    self.device_to_room
                        .insert(child.rid.clone(), group_id.to_string());
                }
            }
        }
        if let Some(grouped_id) = &grouped_light_id {
            self.grouped_light_to_group
                .insert(grouped_id.clone(), (kind, group_id.to_string()));
        }
        self.targets_by_path
            .insert(path.clone(), HueTarget::Group(kind, group_id.to_string()));
        self.groups.insert(
            (kind, group_id.to_string()),
            HueGroup {
                path: path.clone(),
                name: display_name.clone(),
                grouped_light_id,
                member_light_ids,
                schemas,
            },
        );
        match kind {
            GroupKind::Room => self.room_count = self.room_count.saturating_add(1),
            GroupKind::Zone => self.zone_count = self.zone_count.saturating_add(1),
        }
        Some((path, display_name))
    }

    fn remove_group(&mut self, kind: GroupKind, group_id: &str) {
        let Some(removed) = self.groups.remove(&(kind, group_id.to_string())) else {
            return;
        };
        match kind {
            GroupKind::Room => self.room_count = self.room_count.saturating_sub(1),
            GroupKind::Zone => self.zone_count = self.zone_count.saturating_sub(1),
        }
        self.targets_by_path.remove(removed.path.as_str());
        if let Some(grouped_id) = &removed.grouped_light_id {
            let key = (kind, group_id.to_string());
            if self.grouped_light_to_group.get(grouped_id) == Some(&key) {
                self.grouped_light_to_group.remove(grouped_id.as_str());
            }
        }
        if kind == GroupKind::Room {
            // Drop this room's device claims too, so a later light for one of those devices
            // mounts under the unassigned prefix instead of a room path that no longer exists
            // and the claim map cannot grow across delete churn.
            self.device_to_room
                .retain(|_, claimed| claimed.as_str() != group_id);
        }
    }

    fn group_member_lights(
        &self,
        kind: GroupKind,
        group: &HueGroup,
        group_id: &str,
    ) -> Vec<HueLight> {
        match kind {
            GroupKind::Room => self
                .lights
                .values()
                .filter(|light| light.room_id.as_deref() == Some(group_id))
                .cloned()
                .collect(),
            GroupKind::Zone => group
                .member_light_ids
                .iter()
                .filter_map(|light_id| self.lights.get(light_id).cloned())
                .collect(),
        }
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
        let room_id = self.resolve_light_room(light);
        let display_name = self.resolve_light_name(light);
        let parent = match room_id
            .as_ref()
            .and_then(|id| self.group(GroupKind::Room, id).map(|g| g.path.clone()))
        {
            Some(room_path) => room_path,
            None => format!("{}/{LIGHTS_SEGMENT}", self.owned_prefix),
        };
        let path = self.path_for_new(LIGHT_PATH_KEY, &light.id, &parent, &display_name)?;
        let owner_device_id = light
            .owner
            .as_ref()
            .filter(|owner| owner.rtype == DEVICE_RTYPE && is_valid_resource_id(&owner.rid))
            .map(|owner| owner.rid.clone())
            .or_else(|| self.find_device_claiming_light(&light.id));
        let dimmable = light.dimming.is_some();
        let color_temp_bounds = light
            .color_temperature
            .map(|state| state.mirek_schema.unwrap_or_default());
        let color = light.color.as_ref().map(LightColor::from_clip);

        let mut schemas = vec![HueSchema::Switch];
        if dimmable {
            schemas.push(HueSchema::Brightness);
        }
        if color_temp_bounds.is_some() {
            schemas.push(HueSchema::ColorTemp);
        }
        if color.is_some() {
            schemas.push(HueSchema::Color);
        }
        schemas.push(HueSchema::Name);
        schemas.push(HueSchema::Availability);
        schemas.push(HueSchema::Identify);

        effects.push(HueEffect::MountThing {
            path: path.clone(),
            schemas: schemas.clone(),
        });
        self.targets_by_path
            .insert(path.clone(), HueTarget::Light(light.id.clone()));
        if let Some(device) = &owner_device_id {
            self.publish_known_connectivity(device, &path, effects);
        }
        self.lights.insert(
            light.id.clone(),
            HueLight {
                id: light.id.clone(),
                owner_device_id,
                path: path.clone(),
                room_id,
                dimmable,
                color_temp_bounds,
                color,
                schemas,
            },
        );
        Some(path)
    }

    /// Remembers the last colour a light reported, so a partial `color@1` request can keep
    /// the half it does not set.
    fn note_light_color(&mut self, light_id: &str, color: Option<&ClipColor>) {
        let Some(seen) = color.and_then(|c| c.xy).and_then(parse_xy).map(xy_to_hs) else {
            return;
        };
        if let Some(known) = self
            .lights
            .get_mut(light_id)
            .and_then(|light| light.color.as_mut())
        {
            known.last = Some(seen);
        }
    }

    /// Allocates (or recalls) the path for a brand-new id under `parent`, honouring the
    /// cumulative path ceiling. `None` when a new id would exceed it.
    fn path_for_new(&mut self, kind: &str, id: &str, parent: &str, name: &str) -> Option<String> {
        if let Some(remembered) = self.recalled_path(kind, id) {
            self.used_paths.insert(remembered.clone());
            return Some(remembered);
        }
        if self.remembered_paths.len() >= MAX_TOTAL_ALLOCATED_PATHS {
            return None;
        }
        let allocated = self.allocate_path(parent, name, id);
        self.remember_path(kind, id, &allocated);
        Some(allocated)
    }

    /// Mounts every sensor and button service in `items`, one Thing per owning device.
    ///
    /// Services are grouped by their owner device in first-seen order. A device that is
    /// already mounted is re-mounted with its original schemas, and a new service is only
    /// attached to it when that schema is already part of the Thing (a mounted Thing's schema
    /// list cannot grow). Returns the `(path, item)` pairs whose current state should be
    /// published.
    fn mount_services<'a>(
        &mut self,
        items: &[&'a ClipEventItem],
        effects: &mut Vec<HueEffect>,
    ) -> MountedServices<'a> {
        let mut order: Vec<String> = Vec::new();
        let mut grouped: BTreeMap<String, Vec<(&'a ClipEventItem, ServiceKind)>> = BTreeMap::new();
        for item in items.iter().copied() {
            if !is_valid_resource_id(&item.id) {
                continue;
            }
            let Some(kind) = ServiceKind::from_rtype(&item.rtype) else {
                continue;
            };
            let Some(owner) = item.owner.as_ref() else {
                continue;
            };
            if owner.rtype != DEVICE_RTYPE || !is_valid_resource_id(&owner.rid) {
                continue;
            }
            let members = grouped.entry(owner.rid.clone()).or_default();
            if members.is_empty() {
                order.push(owner.rid.clone());
            }
            if members.len() < MAX_SERVICES_PER_DEVICE {
                members.push((item, kind));
            }
        }

        let mut names_to_publish = Vec::new();
        let mut publish = Vec::new();
        for device_id in order {
            let Some(members) = grouped.remove(&device_id) else {
                continue;
            };
            let Some((path, display_name)) =
                self.mount_sensor_device(&device_id, &members, effects)
            else {
                continue;
            };
            if let Some(name) = display_name {
                names_to_publish.push((path.clone(), name));
            }
            let accepted = self
                .sensor_devices
                .get(&device_id)
                .map(|device| device.schemas.clone())
                .unwrap_or_default();
            for (item, kind) in members {
                if !accepted.contains(&kind.schema()) {
                    continue;
                }
                let already_owned = self
                    .services
                    .get(&item.id)
                    .is_some_and(|service| service.device_id == device_id);
                if !already_owned {
                    if self.services.len() >= MAX_TRACKED_RESOURCES {
                        continue;
                    }
                    let on_device = self
                        .services
                        .values()
                        .filter(|service| service.device_id == device_id)
                        .count();
                    if on_device >= MAX_SERVICES_PER_DEVICE {
                        continue;
                    }
                }
                let button = item
                    .metadata
                    .as_ref()
                    .and_then(|meta| meta.control_id)
                    .and_then(ButtonNumber::new)
                    .or_else(|| self.services.get(&item.id).and_then(|known| known.button));
                self.services.insert(
                    item.id.clone(),
                    HueService {
                        device_id: device_id.clone(),
                        kind,
                        button,
                    },
                );
                publish.push((path.clone(), item));
            }
        }
        MountedServices {
            names: names_to_publish,
            readings: publish,
        }
    }

    /// Resolves the UTF-8 display name of a sensor device.
    fn resolve_sensor_device_name(&self, device_id: &str) -> Option<String> {
        self.devices
            .get(device_id)
            .and_then(|device| clean_display_name(&device.metadata.name))
            .or_else(|| clean_display_name(device_id))
    }

    /// Mounts (or re-mounts) the sensor Thing for `device_id`, returning its path and display name.
    fn mount_sensor_device(
        &mut self,
        device_id: &str,
        members: &[(&ClipEventItem, ServiceKind)],
        effects: &mut Vec<HueEffect>,
    ) -> Option<(String, Option<String>)> {
        let display_name = self.resolve_sensor_device_name(device_id);
        if let Some(existing) = self.sensor_devices.get(device_id) {
            effects.push(HueEffect::MountThing {
                path: existing.path.clone(),
                schemas: existing.schemas.clone(),
            });
            return Some((existing.path.clone(), display_name));
        }
        if self.sensor_devices.len() >= MAX_TRACKED_RESOURCES {
            return None;
        }
        let mut kinds: Vec<ServiceKind> = members.iter().map(|(_, kind)| *kind).collect();
        kinds.sort_by_key(|kind| kind.rank());
        kinds.dedup();
        if kinds.is_empty() {
            return None;
        }
        let mut schemas: Vec<HueSchema> = kinds.into_iter().map(ServiceKind::schema).collect();
        schemas.push(HueSchema::Name);
        schemas.push(HueSchema::Availability);
        schemas.push(HueSchema::Identify);

        let slug_source = self
            .devices
            .get(device_id)
            .map(|device| device.metadata.name.clone())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| device_id.to_string());
        let base = self
            .device_to_room
            .get(device_id)
            .and_then(|id| self.room_path(id))
            .unwrap_or(&self.owned_prefix);
        let parent = format!("{base}/{SENSORS_SEGMENT}");
        let path = self.path_for_new(SENSOR_PATH_KEY, device_id, &parent, &slug_source)?;
        effects.push(HueEffect::MountThing {
            path: path.clone(),
            schemas: schemas.clone(),
        });
        self.targets_by_path
            .insert(path.clone(), HueTarget::SensorDevice(device_id.to_string()));
        self.publish_known_connectivity(device_id, &path, effects);
        self.sensor_devices.insert(
            device_id.to_string(),
            HueSensorDevice {
                path: path.clone(),
                schemas,
            },
        );
        Some((path, display_name))
    }

    /// Computes the UTF-8 display name of a scene:
    /// - Room scenes mounted under their room path (`/hue/rooms/<room>/...`) keep their clean
    ///   UTF-8 scene name because the room itself supplies context.
    /// - Legacy persisted room scenes mounted outside their room path (for example
    ///   `/hue/scenes/<legacy>`) prefix their room's UTF-8 display name (`"<Room>: <Scene>"`)
    ///   so they do not collapse into bare duplicate names in No room after upgrade.
    /// - Zone scenes prefix their zone's UTF-8 display name (`"<Zone Name>: <Scene Name>"`)
    ///   so identically named scenes across different zones stay distinct.
    fn resolve_scene_display_name(
        &self,
        path: &str,
        group: Option<&SceneGroup>,
        raw_scene_name: &str,
    ) -> Option<String> {
        let scene_name = clean_display_name(raw_scene_name)?;
        let Some(group) = group else {
            return Some(scene_name);
        };
        let Some(owner) = self.group(group.kind, &group.id) else {
            return Some(scene_name);
        };
        let under_group = path
            .strip_prefix(owner.path.as_str())
            .is_some_and(|rest| rest.starts_with('/'));
        if group.kind == GroupKind::Room && under_group {
            return Some(scene_name);
        }
        match owner.name.as_deref() {
            Some(name) => clean_display_name(&format!("{name}: {scene_name}")),
            None => Some(scene_name),
        }
    }

    /// Mounts (or re-mounts) one bridge scene, returning its path and UTF-8 display name.
    fn mount_scene(
        &mut self,
        item: &ClipEventItem,
        effects: &mut Vec<HueEffect>,
    ) -> Option<(String, Option<String>)> {
        if !is_valid_resource_id(&item.id) {
            return None;
        }
        let scene_name = item
            .metadata
            .as_ref()
            .map(|meta| meta.name.clone())
            .unwrap_or_default();
        let scene_group = item.group.as_ref().and_then(|group| {
            if !is_valid_resource_id(&group.rid) {
                return None;
            }
            GroupKind::from_rtype(&group.rtype).map(|kind| SceneGroup {
                kind,
                id: group.rid.clone(),
            })
        });
        if let Some(existing) = self.scenes.get_mut(&item.id) {
            if !scene_name.trim().is_empty() {
                existing.raw_name = scene_name.clone();
            }
            if scene_group.is_some() {
                existing.group = scene_group;
            }
            let path = existing.path.clone();
            let group = existing.group.clone();
            let raw_name = existing.raw_name.clone();
            let display_name = self.resolve_scene_display_name(&path, group.as_ref(), &raw_name);
            effects.push(HueEffect::MountThing {
                path: path.clone(),
                schemas: vec![HueSchema::Scene, HueSchema::Name],
            });
            return Some((path, display_name));
        }
        if self.scenes.len() >= MAX_TRACKED_RESOURCES {
            return None;
        }
        let parent = match &scene_group {
            Some(group) => self
                .group(group.kind, &group.id)
                .map(|owner| format!("{}/{SCENES_SEGMENT}", owner.path))
                .unwrap_or_else(|| format!("{}/{SCENES_SEGMENT}", self.owned_prefix)),
            None => format!("{}/{SCENES_SEGMENT}", self.owned_prefix),
        };
        let path = self.path_for_new(SCENE_PATH_KEY, &item.id, &parent, &scene_name)?;
        let display_name =
            self.resolve_scene_display_name(&path, scene_group.as_ref(), &scene_name);
        effects.push(HueEffect::MountThing {
            path: path.clone(),
            schemas: vec![HueSchema::Scene, HueSchema::Name],
        });
        self.targets_by_path
            .insert(path.clone(), HueTarget::Scene(item.id.clone()));
        self.scenes.insert(
            item.id.clone(),
            HueScene {
                path: path.clone(),
                group: scene_group,
                raw_name: scene_name,
            },
        );
        Some((path, display_name))
    }

    fn remove_service(&mut self, service_id: &str) {
        let Some(removed) = self.services.remove(service_id) else {
            return;
        };
        let still_used = self
            .services
            .values()
            .any(|service| service.device_id == removed.device_id);
        if !still_used {
            self.remove_sensor_device(&removed.device_id);
        }
    }

    fn remove_sensor_device(&mut self, device_id: &str) {
        if let Some(device) = self.sensor_devices.remove(device_id) {
            self.targets_by_path.remove(device.path.as_str());
        }
        self.services
            .retain(|_, service| service.device_id != device_id);
    }

    fn remove_scene(&mut self, scene_id: &str) {
        if let Some(scene) = self.scenes.remove(scene_id) {
            self.targets_by_path.remove(scene.path.as_str());
        }
    }

    fn reduce_discovered_services(&mut self, mut resources: Vec<ClipEventItem>) -> Vec<HueEffect> {
        let mut effects = Vec::new();
        // The shell combines the collections. Keep each one's first valid items in bridge order.
        let mut counts = SERVICE_COLLECTIONS.map(|kind| (kind, 0usize));
        resources.retain(|item| {
            let Some((_, count)) = counts.iter_mut().find(|(kind, _)| *kind == item.rtype) else {
                return false;
            };
            if *count >= MAX_TRACKED_RESOURCES || !is_valid_resource_id(&item.id) {
                return false;
            }
            *count = count.saturating_add(1);
            true
        });
        let services: Vec<&ClipEventItem> = resources
            .iter()
            .filter(|item| ServiceKind::from_rtype(&item.rtype).is_some())
            .collect();
        let mounted = self.mount_services(&services, &mut effects);
        for (path, name) in mounted.names {
            effects.push(HueEffect::EmitFact {
                path,
                fact: HueFact::Name(name),
            });
        }
        for (path, item) in mounted.readings {
            // A press is a moment: the last press a bridge remembers is not news at start-up.
            push_service_fact(&mut effects, &path, item, None, false);
        }
        for item in resources.iter().filter(|item| item.rtype == CONNECTIVITY_RTYPE) {
            self.update_connectivity(item, &mut effects);
        }
        for item in resources.iter().filter(|item| item.rtype == ZONE_RTYPE) {
            if let Some((path, Some(name))) = self.mount_group(
                GroupKind::Zone,
                &item.id,
                GroupSource::Item(item),
                (false, false, false),
                &mut effects,
            ) {
                effects.push(HueEffect::EmitFact {
                    path,
                    fact: HueFact::Name(name),
                });
            }
        }
        for item in resources.iter().filter(|item| item.rtype == SCENE_RTYPE) {
            if let Some((path, display_name)) = self.mount_scene(item, &mut effects) {
                if let Some(name) = display_name {
                    effects.push(HueEffect::EmitFact {
                        path: path.clone(),
                        fact: HueFact::Name(name),
                    });
                }
                push_scene_fact(&mut effects, &path, item, scene_group(self, &item.id));
            }
        }
        // A grouped light can precede its zone in the snapshot.
        for item in resources
            .iter()
            .filter(|item| item.rtype == GROUPED_LIGHT_RTYPE)
        {
            if let Some(group) = self.group_for_grouped_light(&item.id) {
                push_state_facts(
                    &mut effects,
                    &group.path,
                    item.on,
                    item.dimming,
                    item.color_temperature,
                    item.color.as_ref(),
                    None,
                );
            }
        }
        effects
    }

    // An SSE add can deliver connectivity before the device's light or sensor.
    fn publish_known_connectivity(&self, device: &str, path: &str, effects: &mut Vec<HueEffect>) {
        if let Some((_, Some(status))) = self.connectivity.values().find(|(id, _)| id == device) {
            effects.push(HueEffect::EmitFact {
                path: path.to_string(),
                fact: HueFact::Availability(*status),
            });
        }
    }

    fn update_connectivity(&mut self, item: &ClipEventItem, effects: &mut Vec<HueEffect>) {
        let known = self.connectivity.get(&item.id);
        if !is_valid_resource_id(&item.id)
            || (known.is_none() && self.connectivity.len() >= MAX_TRACKED_RESOURCES)
        {
            return;
        }
        let owner = match &item.owner {
            Some(owner) if owner.rtype == DEVICE_RTYPE && is_valid_resource_id(&owner.rid) => {
                owner.rid.clone()
            }
            None => match known {
                Some((device, _)) => device.clone(),
                None => return,
            },
            _ => return,
        };
        let status = match &item.status {
            Some(ClipStatus::Connectivity(word)) => match word.as_str() {
                "connected" => Some(Availability::Up),
                "connectivity_issue" | "disconnected" => Some(Availability::Down),
                _ => None,
            },
            _ => None,
        };
        if known.is_some_and(|(device, last)| device == &owner && (status.is_none() || *last == status)) {
            return;
        }
        self.connectivity.insert(item.id.clone(), (owner.clone(), status));
        let Some(status) = status else { return };
        let lights = self.lights.values()
            .filter(|light| light.owner_device_id.as_deref() == Some(&owner))
            .map(|light| light.path.as_str());
        for path in lights.chain(self.sensor_path(&owner)) {
            effects.push(HueEffect::EmitFact {
                path: path.to_string(),
                fact: HueFact::Availability(status),
            });
        }
    }

    /// Publishes one SSE `update` for a sensor, button or scene resource.
    fn update_service(&mut self, item: &ClipEventItem, effects: &mut Vec<HueEffect>) {
        if item.rtype == SCENE_RTYPE {
            let scene_update = if let Some(scene) = self.scenes.get_mut(&item.id) {
                if let Some(meta) = &item.metadata {
                    if !meta.name.trim().is_empty() {
                        scene.raw_name = meta.name.clone();
                    }
                }
                Some((
                    scene.path.clone(),
                    scene.group.clone(),
                    item.metadata.as_ref().map(|meta| meta.name.clone()),
                ))
            } else {
                None
            };
            if let Some((path, group, updated_name)) = scene_update {
                if let Some(raw_name) = updated_name {
                    if let Some(name) = self.resolve_scene_display_name(&path, group.as_ref(), &raw_name) {
                        effects.push(HueEffect::EmitFact {
                            path: path.clone(),
                            fact: HueFact::Name(name),
                        });
                    }
                }
                push_scene_fact(effects, &path, item, scene_group(self, &item.id));
            }
            return;
        }
        let Some(service) = self.services.get(&item.id) else {
            return;
        };
        if ServiceKind::from_rtype(&item.rtype) != Some(service.kind) {
            return;
        }
        let Some(device) = self.sensor_devices.get(&service.device_id) else {
            return;
        };
        push_service_fact(effects, &device.path, item, service.button, true);
    }

    fn remove_light(&mut self, light_id: &str) {
        if let Some(removed) = self.lights.remove(light_id) {
            self.targets_by_path.remove(removed.path.as_str());
        }
    }

    /// Drops whatever target is mapped at `path`, exactly as a delete for that path would.
    fn forget_path(&mut self, path: &str) {
        match self.targets_by_path.get(path).cloned() {
            Some(HueTarget::Light(light_id)) => self.remove_light(&light_id),
            Some(HueTarget::Group(kind, group_id)) => self.remove_group(kind, &group_id),
            Some(HueTarget::SensorDevice(device_id)) => self.remove_sensor_device(&device_id),
            Some(HueTarget::Scene(scene_id)) => self.remove_scene(&scene_id),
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

        let mut pending_room_names: Vec<(String, String)> = Vec::new();
        for room in rooms {
            let mut has_dimming = false;
            let mut has_color_temp = false;
            let mut has_color = false;
            for child in room.children.iter().take(MAX_TRACKED_RESOURCES) {
                if child.rtype == DEVICE_RTYPE {
                    if let Some(members) = device_lights.get(child.rid.as_str()) {
                        has_dimming |= members.iter().any(|light| light.dimming.is_some());
                        has_color_temp |= members
                            .iter()
                            .any(|light| light.color_temperature.is_some());
                        has_color |= members.iter().any(|light| light.color.is_some());
                    }
                }
            }
            // Already tracked groups re-mount in place with their original path and schemas,
            // so a repeated discovery preserves the immutable ThingId.
            if let Some((path, Some(name))) = self.mount_group(
                GroupKind::Room,
                &room.id,
                GroupSource::Room(&room),
                (has_dimming, has_color_temp, has_color),
                &mut effects,
            ) {
                pending_room_names.push((path, name));
            }
        }

        let mut pending: Vec<PendingFacts> = Vec::with_capacity(lights.len());
        for light in &lights {
            let already_mounted = self.lights.contains_key(&light.id);
            let display_name = clean_display_name(&self.resolve_light_name(light));
            if let Some(path) = self.mount_light(light, &mut effects) {
                if already_mounted {
                    if let Some(effect) = self.remount_light(&light.id) {
                        effects.push(effect);
                    }
                }
                pending.push((
                    path,
                    display_name,
                    light.on,
                    light.dimming,
                    light.color_temperature,
                    light.color.clone(),
                ));
            }
        }

        // All mounts precede all initial facts.
        for (path, name) in pending_room_names {
            effects.push(HueEffect::EmitFact {
                path,
                fact: HueFact::Name(name),
            });
        }

        for (path, display_name, on, dimming, color_temp, color) in pending {
            if let Some(name) = display_name {
                effects.push(HueEffect::EmitFact {
                    path: path.clone(),
                    fact: HueFact::Name(name),
                });
            }
            push_state_facts(&mut effects, &path, on, dimming, color_temp, color.as_ref(), None);
        }

        effects
    }

    fn reduce_sse(&mut self, containers: Vec<ClipEventContainer>) -> Vec<HueEffect> {
        let mut effects = Vec::new();

        for container in containers {
            match container.event_type.as_str() {
                EVENT_UPDATE => {
                    for item in container.data {
                        if item.rtype == LIGHT_RTYPE {
                            self.note_light_color(&item.id, item.color.as_ref());
                        }
                        let path = match item.rtype.as_str() {
                            LIGHT_RTYPE => {
                                let path = self.lights.get(&item.id).map(|light| light.path.clone());
                                if let (Some(path), Some(meta)) = (&path, &item.metadata) {
                                    if let Some(name) = clean_display_name(&meta.name) {
                                        effects.push(HueEffect::EmitFact {
                                            path: path.clone(),
                                            fact: HueFact::Name(name),
                                        });
                                    }
                                }
                                path
                            }
                            ROOM_RTYPE | ZONE_RTYPE => {
                                let kind = if item.rtype == ROOM_RTYPE {
                                    GroupKind::Room
                                } else {
                                    GroupKind::Zone
                                };
                                if let Some(meta) = &item.metadata {
                                    if let Some(name) = clean_display_name(&meta.name) {
                                        let group_path =
                                            if let Some(group) = self.group_mut(kind, &item.id) {
                                                group.name = Some(name.clone());
                                                Some(group.path.clone())
                                            } else {
                                                None
                                            };
                                        if let Some(group_path) = group_path {
                                            effects.push(HueEffect::EmitFact {
                                                path: group_path.clone(),
                                                fact: HueFact::Name(name),
                                            });
                                            // Refresh affected scenes so their contextual
                                            // name follows the rename: zone scenes always,
                                            // room scenes only when mounted outside the
                                            // room path (legacy persisted allocations).
                                            let scene_group = SceneGroup {
                                                kind,
                                                id: item.id.clone(),
                                            };
                                            let affected: Vec<(String, String)> = self
                                                .scenes
                                                .values()
                                                .filter(|scene| {
                                                    scene.group.as_ref() == Some(&scene_group)
                                                        && (kind == GroupKind::Zone
                                                            || !scene
                                                                .path
                                                                .strip_prefix(group_path.as_str())
                                                                .is_some_and(|rest| rest.starts_with('/')))
                                                })
                                                .map(|scene| (
                                                    scene.path.clone(),
                                                    scene.raw_name.clone(),
                                                ))
                                                .collect();
                                            for (scene_path, raw_name) in affected {
                                                if let Some(scene_display) = self
                                                    .resolve_scene_display_name(
                                                        &scene_path,
                                                        Some(&scene_group),
                                                        &raw_name,
                                                    )
                                                {
                                                    effects.push(HueEffect::EmitFact {
                                                        path: scene_path,
                                                        fact: HueFact::Name(scene_display),
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                                None
                            }
                            DEVICE_RTYPE => {
                                if let Some(meta) = &item.metadata {
                                    if let Some(name) = clean_display_name(&meta.name) {
                                        if let Some(device) = self.devices.get_mut(&item.id) {
                                            device.metadata.name = name.clone();
                                        }
                                        if let Some(sensor) = self.sensor_devices.get(&item.id) {
                                            effects.push(HueEffect::EmitFact {
                                                path: sensor.path.clone(),
                                                fact: HueFact::Name(name),
                                            });
                                        }
                                    }
                                }
                                None
                            }
                            CONNECTIVITY_RTYPE => {
                                self.update_connectivity(&item, &mut effects);
                                None
                            }
                            GROUPED_LIGHT_RTYPE => self
                                .group_for_grouped_light(&item.id)
                                .map(|group| group.path.clone()),
                            _ => {
                                self.update_service(&item, &mut effects);
                                None
                            }
                        };
                        if let Some(path) = path {
                            let bounds = if item.rtype == LIGHT_RTYPE {
                                self.lights.get(&item.id).and_then(|l| l.color_temp_bounds)
                            } else {
                                None
                            };
                            push_state_facts(
                                &mut effects,
                                &path,
                                item.on,
                                item.dimming,
                                item.color_temperature,
                                item.color.as_ref(),
                                bounds,
                            );
                        }
                    }
                }
                EVENT_ADD => {
                    for item in container.data {
                        let rtype = item.rtype.clone();
                        match rtype.as_str() {
                            CONNECTIVITY_RTYPE => self.update_connectivity(&item, &mut effects),
                            DEVICE_RTYPE => {
                                let device = ClipDevice {
                                    id: item.id,
                                    metadata: item.metadata.unwrap_or_default(),
                                    services: item.services,
                                };
                                self.record_device(device);
                            }
                            ROOM_RTYPE | ZONE_RTYPE => {
                                let kind = if rtype == ROOM_RTYPE {
                                    GroupKind::Room
                                } else {
                                    GroupKind::Zone
                                };
                                if let Some((path, Some(name))) = self.mount_group(
                                    kind,
                                    &item.id,
                                    GroupSource::Item(&item),
                                    (false, false, false),
                                    &mut effects,
                                ) {
                                    effects.push(HueEffect::EmitFact {
                                        path,
                                        fact: HueFact::Name(name),
                                    });
                                }
                            }
                            LIGHT_RTYPE => {
                                let light = item.into_clip_light();
                                let display_name =
                                    clean_display_name(&self.resolve_light_name(&light));
                                let on = light.on;
                                let dimming = light.dimming;
                                let color_temp = light.color_temperature;
                                let color = light.color.clone();
                                if let Some(path) = self.mount_light(&light, &mut effects) {
                                    if let Some(name) = display_name {
                                        effects.push(HueEffect::EmitFact {
                                            path: path.clone(),
                                            fact: HueFact::Name(name),
                                        });
                                    }
                                    push_state_facts(
                                        &mut effects,
                                        &path,
                                        on,
                                        dimming,
                                        color_temp,
                                        color.as_ref(),
                                        None,
                                    );
                                }
                            }
                            SCENE_RTYPE => {
                                if let Some((path, display_name)) =
                                    self.mount_scene(&item, &mut effects)
                                {
                                    if let Some(name) = display_name {
                                        effects.push(HueEffect::EmitFact {
                                            path: path.clone(),
                                            fact: HueFact::Name(name),
                                        });
                                    }
                                    push_scene_fact(
                                        &mut effects,
                                        &path,
                                        &item,
                                        scene_group(self, &item.id),
                                    );
                                }
                            }
                            other if ServiceKind::from_rtype(other).is_some() => {
                                let mounted = self.mount_services(&[&item], &mut effects);
                                for (path, name) in mounted.names {
                                    effects.push(HueEffect::EmitFact {
                                        path,
                                        fact: HueFact::Name(name),
                                    });
                                }
                                for (path, added) in mounted.readings {
                                    push_service_fact(&mut effects, &path, added, None, false);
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
                            ROOM_RTYPE => self.remove_group(GroupKind::Room, &item.id),
                            ZONE_RTYPE => self.remove_group(GroupKind::Zone, &item.id),
                            SCENE_RTYPE => self.remove_scene(&item.id),
                            DEVICE_RTYPE => {
                                self.remove_sensor_device(&item.id);
                                self.connectivity.retain(|_, (device, _)| device != &item.id);
                            }
                            CONNECTIVITY_RTYPE => {
                                self.connectivity.remove(&item.id);
                            }
                            other if ServiceKind::from_rtype(other).is_some() => {
                                self.remove_service(&item.id);
                            }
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

/// Display names and initial service items gathered while mounting sensor Things.
struct MountedServices<'a> {
    names: Vec<(String, String)>,
    readings: Vec<(String, &'a ClipEventItem)>,
}

/// One light whose initial state facts are still to be produced: allocated path plus the
/// CLIP v2 state blocks read from the bridge.
type PendingFacts = (
    String,
    Option<String>,
    Option<ClipOn>,
    Option<ClipDimming>,
    Option<ClipColorTemperature>,
    Option<ClipColor>,
);

/// Resolved control plan for one outbound request.
enum PlannedTarget {
    /// One mounted light.
    Light {
        id: String,
        owner_device_id: Option<String>,
        dimmable: bool,
        color_temp_bounds: Option<ClipMirekSchema>,
    },
    /// A room or zone advertising a `grouped_light` service.
    GroupGrouped { grouped_light_id: String },
    /// A room or zone without a `grouped_light` service, fanned out over member lights.
    GroupLights(Vec<HueLight>),
    /// A bridge scene, by id.
    Scene { id: String },
    /// A sensor or remote device, by its Hue `device` resource id.
    Sensor { device_id: String },
}

fn unsupported_target(path: &str, what: &str) -> HueEffect {
    reject(
        CODE_UNSUPPORTED,
        format!("the Hue resource at '{path}' cannot take {what} requests"),
    )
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
    color: Option<&ClipColor>,
    bounds: Option<ClipMirekSchema>,
) {
    let (switch, brightness, _) = extract_state_facts(on, dimming, None);
    // Validate against the light's advertised mirek_schema (default 153..=500), clamped to 50..=1000.
    let range = color_temp.and_then(|block| block.mirek_schema).or(bounds).unwrap_or_default();
    let temperature = color_temp
        .and_then(|block| block.active_mirek())
        .filter(|&raw| range.contains(raw))
        .map(mirek_to_color_temp_state);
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
    if let Some(reading) = color.and_then(color_reading) {
        effects.push(HueEffect::EmitFact {
            path: path.to_string(),
            fact: HueFact::Color(reading),
        });
    }
}

/// Publishes whatever reading one sensor or button resource carries.
///
/// `presses` is `false` for a snapshot (discovery or `add`): a button's remembered last
/// event is history, not a new press.
fn push_service_fact(
    effects: &mut Vec<HueEffect>,
    path: &str,
    item: &ClipEventItem,
    button: Option<ButtonNumber>,
    presses: bool,
) {
    let Some(kind) = ServiceKind::from_rtype(&item.rtype) else {
        return;
    };
    let fact = match kind {
        ServiceKind::Motion => item.motion.as_ref().and_then(motion_reading).map(HueFact::Motion),
        ServiceKind::Contact => item
            .contact_report
            .as_ref()
            .and_then(contact_reading)
            .map(HueFact::Contact),
        ServiceKind::Temperature => item
            .temperature
            .as_ref()
            .and_then(temperature_reading)
            .map(HueFact::Temperature),
        ServiceKind::LightLevel => item
            .light
            .as_ref()
            .and_then(illuminance_reading)
            .map(HueFact::Illuminance),
        ServiceKind::DevicePower => item
            .power_state
            .as_ref()
            .and_then(battery_reading)
            .map(HueFact::Battery),
        ServiceKind::Button if presses => {
            let number = item
                .metadata
                .as_ref()
                .and_then(|meta| meta.control_id)
                .and_then(ButtonNumber::new)
                .or(button);
            item.button
                .as_ref()
                .and_then(|block| button_press(block, number))
                .map(HueFact::Button)
        }
        ServiceKind::Button => None,
    };
    if let Some(fact) = fact {
        effects.push(HueEffect::EmitFact {
            path: path.to_string(),
            fact,
        });
    }
}

fn scene_group(state: &HueState, id: &str) -> Option<String> {
    state
        .scenes
        .get(id)?
        .group
        .as_ref()
        .map(|group| group.id.clone())
}

/// Publishes a scene's active state as `scene@1`.
fn push_scene_fact(
    effects: &mut Vec<HueEffect>,
    path: &str,
    item: &ClipEventItem,
    group: Option<String>,
) {
    let Some(ClipStatus::Scene(status)) = &item.status else {
        return;
    };
    if let Some(active) = scene_active(status) {
        effects.push(HueEffect::EmitFact {
            path: path.to_string(),
            fact: HueFact::Scene(SceneState { active, group }),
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
            let owner_device_id = light
                .owner_device_id
                .clone()
                .or_else(|| state.find_device_claiming_light(&light.id));
            Ok(PlannedTarget::Light {
                id: light.id.clone(),
                owner_device_id,
                dimmable: light.dimmable,
                color_temp_bounds: light.color_temp_bounds,
            })
        }
        HueTarget::Group(kind, group_id) => {
            let Some(group) = state.group(*kind, group_id) else {
                return Err(reject(
                    CODE_NOT_FOUND,
                    format!(
                        "Hue {} '{group_id}' is no longer mounted",
                        match kind {
                            GroupKind::Room => "room",
                            GroupKind::Zone => "zone",
                        }
                    ),
                ));
            };
            match &group.grouped_light_id {
                Some(grouped_light_id) => Ok(PlannedTarget::GroupGrouped {
                    grouped_light_id: grouped_light_id.clone(),
                }),
                None => Ok(PlannedTarget::GroupLights(
                    state.group_member_lights(*kind, group, group_id),
                )),
            }
        }
        HueTarget::Scene(scene_id) => {
            if state.scenes.contains_key(scene_id) {
                Ok(PlannedTarget::Scene {
                    id: scene_id.clone(),
                })
            } else {
                Err(reject(
                    CODE_NOT_FOUND,
                    format!("Hue scene '{scene_id}' is no longer mounted"),
                ))
            }
        }
        HueTarget::SensorDevice(device_id) => Ok(PlannedTarget::Sensor {
            device_id: device_id.clone(),
        }),
    }
}

fn plan_scene(state: &HueState, path: &str, payload: &serde_json::Value) -> Vec<HueEffect> {
    let id = match plan_target(state, path) {
        Ok(PlannedTarget::Scene { id }) => id,
        Ok(_) => return vec![unsupported_target(path, "scene@1")],
        Err(rejected) => return vec![rejected],
    };
    if !payload.as_object().is_some_and(|fields| {
        fields.is_empty()
            || (fields.len() == 1 && (payload["active"] == true || payload["action"] == "activate"))
    }) {
        return vec![reject(CODE_UNSUPPORTED, "A scene can only be activated".to_owned())];
    }
    let group = scene_group(state, &id);
    vec![
        HueEffect::PutScene {
            resource_id: id,
            update: ClipSceneUpdate::recall_active(),
        },
        HueEffect::Confirmed {
            fact: HueFact::Scene(SceneState {
                active: true,
                group,
            }),
        },
    ]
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
        PlannedTarget::GroupGrouped { grouped_light_id } => effects.push(HueEffect::PutClip {
            resource_type: HueResourceType::GroupedLight,
            resource_id: grouped_light_id,
            update,
        }),
        PlannedTarget::GroupLights(lights) => {
            for light in lights {
                effects.push(HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: light.id,
                    update: update.clone(),
                });
            }
        }
        PlannedTarget::Scene { .. } | PlannedTarget::Sensor { .. } => {
            return vec![unsupported_target(path, "switch@1")];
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
        PlannedTarget::GroupGrouped { grouped_light_id } => effects.push(HueEffect::PutClip {
            resource_type: HueResourceType::GroupedLight,
            resource_id: grouped_light_id,
            update,
        }),
        PlannedTarget::GroupLights(lights) => {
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
        PlannedTarget::Scene { .. } | PlannedTarget::Sensor { .. } => {
            return vec![unsupported_target(path, "brightness@1")];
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
        PlannedTarget::GroupGrouped { grouped_light_id } => {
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
        PlannedTarget::GroupLights(lights) => {
            let mut capable = lights
                .into_iter()
                .filter_map(|light| light.color_temp_bounds.map(|bounds| (light.id, bounds)))
                .peekable();
            if capable.peek().is_none() {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("room at '{path}' has no color-temperature capable lights"),
                )];
            }
            let requested = match requested_mireds(&desired) {
                Ok(value) => value,
                Err(err) => return vec![reject_from(err)],
            };
            let mut effects = Vec::new();
            let mut last = None;
            for (id, bounds) in capable {
                let (mirek, confirmed) = bounds.apply(requested);
                effects.push(HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: id,
                    update: ClipLightUpdate::color_temp(mirek),
                });
                last = Some(confirmed);
            }
            if let Some(confirmed) = last {
                effects.push(HueEffect::Confirmed {
                    fact: HueFact::ColorTemp(confirmed),
                });
            }
            effects
        }
        PlannedTarget::Scene { .. } | PlannedTarget::Sensor { .. } => {
            vec![unsupported_target(path, "color_temp@1")]
        }
    }
}

/// Resolves a `color@1` request from `hue`/`saturation` and/or 8-bit sRGB channels `r`, `g`, `b`.
///
/// When all three sRGB channels are given without `hue` or `saturation`, converts sRGB to
/// `(hue, saturation)`. When explicit `hue`/`saturation` are given, fills any missing half from
/// the RGB channels (if complete) or the light's last known colour.
fn requested_color(
    path: &str,
    hue: Option<f64>,
    saturation: Option<f64>,
    r: Option<u8>,
    g: Option<u8>,
    b: Option<u8>,
    last: Option<HueSaturation>,
) -> Result<HueSaturation, HueEffect> {
    let rgb_hs = match (r, g, b) {
        (Some(r), Some(g), Some(b)) => Some(srgb_to_hs(r, g, b)),
        (None, None, None) => None,
        _ => {
            if hue.is_none() && saturation.is_none() {
                return Err(reject(
                    CODE_INVALID_COLOR,
                    format!("a color@1 RGB request for '{path}' needs all three of r, g and b"),
                ));
            }
            None
        }
    };
    if hue.is_none() && saturation.is_none() {
        if let Some(color) = rgb_hs {
            return Ok(color);
        }
        return Err(reject(
            CODE_INVALID_COLOR,
            format!("a color@1 request for '{path}' needs hue and saturation, or r, g and b"),
        ));
    }
    let fallback = rgb_hs.or(last);
    if fallback.is_none() && (hue.is_none() || saturation.is_none()) {
        return Err(reject(
            CODE_INVALID_COLOR,
            format!("a color@1 request for '{path}' needs both hue and saturation"),
        ));
    }
    HueSaturation::resolve(hue, saturation, fallback).ok_or_else(|| {
        reject(
            CODE_INVALID_COLOR,
            "color@1 hue must be within [0, 360] and saturation within [0, 1]".to_string(),
        )
    })
}

/// The `xy` a light is sent for `color`, clamped into what its gamut can show, and the
/// colour it will actually show.
fn color_for_light(color: HueSaturation, gamut: Option<ColorGamut>) -> (f64, f64, HueSaturation) {
    let wanted = hs_to_xy(color);
    let shown = match gamut {
        Some(gamut) if !gamut.contains(wanted) => gamut.clamp(wanted),
        _ => wanted,
    }
    .rounded();
    let confirmed = match gamut {
        Some(gamut) if !gamut.contains(wanted) => xy_to_hs(shown),
        _ => color,
    };
    (shown.x(), shown.y(), confirmed)
}

fn plan_color(
    state: &HueState,
    path: &str,
    hue: Option<f64>,
    saturation: Option<f64>,
    r: Option<u8>,
    g: Option<u8>,
    b: Option<u8>,
) -> Vec<HueEffect> {
    let target = match plan_target(state, path) {
        Ok(target) => target,
        Err(rejected) => return vec![rejected],
    };
    match target {
        PlannedTarget::Light { id, .. } => {
            let Some(light_color) = state.lights.get(&id).and_then(|light| light.color) else {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("light at '{path}' does not support color"),
                )];
            };
            let color = match requested_color(path, hue, saturation, r, g, b, light_color.last) {
                Ok(color) => color,
                Err(rejected) => return vec![rejected],
            };
            let (x, y, confirmed) = color_for_light(color, light_color.gamut);
            vec![
                HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: id,
                    update: ClipLightUpdate::color_xy(x, y),
                },
                HueEffect::Confirmed {
                    fact: HueFact::Color(ColorReading::from(confirmed)),
                },
            ]
        }
        PlannedTarget::GroupGrouped { grouped_light_id } => {
            let group_has_color = state
                .group_for_grouped_light(&grouped_light_id)
                .is_some_and(|group| group.schemas.contains(&HueSchema::Color));
            if !group_has_color {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("room at '{path}' has no color capable lights"),
                )];
            }
            let color = match requested_color(path, hue, saturation, r, g, b, None) {
                Ok(color) => color,
                Err(rejected) => return vec![rejected],
            };
            // Each member light clamps to its own gamut on the bridge.
            let (x, y, confirmed) = color_for_light(color, None);
            vec![
                HueEffect::PutClip {
                    resource_type: HueResourceType::GroupedLight,
                    resource_id: grouped_light_id,
                    update: ClipLightUpdate::color_xy(x, y),
                },
                HueEffect::Confirmed {
                    fact: HueFact::Color(ColorReading::from(confirmed)),
                },
            ]
        }
        PlannedTarget::GroupLights(lights) => {
            let capable: Vec<(String, LightColor)> = lights
                .into_iter()
                .filter_map(|light| light.color.map(|color| (light.id, color)))
                .collect();
            if capable.is_empty() {
                return vec![reject(
                    CODE_UNSUPPORTED,
                    format!("room at '{path}' has no color capable lights"),
                )];
            }
            // Validated once before any effect, so a bad request never half-applies.
            let color = match requested_color(path, hue, saturation, r, g, b, None) {
                Ok(color) => color,
                Err(rejected) => return vec![rejected],
            };
            let mut effects = Vec::with_capacity(capable.len().saturating_add(1));
            for (id, light_color) in capable {
                let (x, y, _) = color_for_light(color, light_color.gamut);
                effects.push(HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: id,
                    update: ClipLightUpdate::color_xy(x, y),
                });
            }
            effects.push(HueEffect::Confirmed {
                fact: HueFact::Color(ColorReading::from(color)),
            });
            effects
        }
        PlannedTarget::Scene { .. } | PlannedTarget::Sensor { .. } => {
            vec![unsupported_target(path, "color@1")]
        }
    }
}

fn plan_identify(state: &HueState, path: &str, payload: &serde_json::Value) -> Vec<HueEffect> {
    let duration_s = match IdentifyDuration::from_payload(payload) {
        Ok(duration) => duration,
        Err(err) => return vec![reject(CODE_INVALID_IDENTIFY, err.to_string())],
    };
    let target = match plan_target(state, path) {
        Ok(target) => target,
        Err(rejected) => return vec![rejected],
    };
    match target {
        PlannedTarget::Light {
            id,
            owner_device_id,
            ..
        } => {
            let put = match owner_device_id {
                Some(device_id) => HueEffect::PutDeviceIdentify {
                    resource_id: device_id,
                    update: ClipDeviceIdentifyUpdate::identify(),
                    fallback_light: Some(Box::new((id, ClipLightUpdate::alert_breathe()))),
                },
                None => HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: id,
                    update: ClipLightUpdate::alert_breathe(),
                },
            };
            vec![
                put,
                HueEffect::Confirmed {
                    fact: HueFact::Identify(IdentifyRequest { duration_s }),
                },
            ]
        }
        PlannedTarget::Sensor { device_id } => vec![
            HueEffect::PutDeviceIdentify {
                resource_id: device_id,
                update: ClipDeviceIdentifyUpdate::identify(),
                fallback_light: None,
            },
            HueEffect::Confirmed {
                fact: HueFact::Identify(IdentifyRequest { duration_s }),
            },
        ],
        PlannedTarget::GroupGrouped { .. }
        | PlannedTarget::GroupLights(_)
        | PlannedTarget::Scene { .. } => vec![unsupported_target(path, "identify.request@1")],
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
        HueInput::SceneRequest { path, payload } => plan_scene(state, &path, &payload),
        HueInput::SwitchRequest { path, on } => plan_switch(state, &path, on),
        HueInput::BrightnessRequest { path, level } => plan_brightness(state, &path, level),
        HueInput::ColorTempRequest {
            path,
            kelvin,
            mireds,
        } => plan_color_temp(state, &path, kelvin, mireds),
        HueInput::ColorRequest {
            path,
            hue,
            saturation,
            r,
            g,
            b,
        } => plan_color(state, &path, hue, saturation, r, g, b),
        HueInput::IdentifyRequest { path, payload } => plan_identify(state, &path, &payload),
        HueInput::DiscoveredServices { resources } => state.reduce_discovered_services(resources),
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

    /// Creates a reducer rooted at `owned_prefix` seeded with persisted `rid -> path` allocations.
    pub fn with_allocations(
        owned_prefix: impl Into<String>,
        allocations: PathAllocations,
    ) -> Self {
        Self {
            state: HueState::with_allocations(owned_prefix, allocations),
        }
    }

    /// Exports the current `rid -> path` allocation map for persistence.
    pub fn export_allocations(&self) -> PathAllocations {
        self.state.export_allocations()
    }

    /// Monotonic revision bumped whenever `remembered_paths` changes after initialization.
    pub fn allocations_revision(&self) -> u64 {
        self.state.allocations_revision()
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

    const SOFT_OFF: &str =
        r#"device (light) lamp is "Soft Off", command (.color_temperature.mirek) MAY NOT HAVE EFFECT"#;
    const COMMUNICATION: &str =
        "device (light) lamp has communication issues, command (.on.on) may not have effect";

    fn update_response(descriptions: &[&str]) -> ClipResponse<ClipResourceRef> {
        ClipResponse {
            data: vec![ref_of("lamp", LIGHT_RTYPE)],
            errors: descriptions
                .iter()
                .map(|description| crate::clip::ClipError { description: (*description).into() })
                .collect(),
        }
    }

    #[test]
    fn acknowledged_soft_off_warnings_are_advisory() {
        let response = update_response(&[SOFT_OFF, "soft off, dimming may not have effect"]);
        assert!(HueResourceType::Light.check_update(response, UpdateIntent::Other).is_ok());
    }

    #[test]
    fn warnings_cannot_acknowledge_an_empty_update() {
        for descriptions in [vec![SOFT_OFF], vec![COMMUNICATION], vec![]] {
            let mut response = update_response(&descriptions);
            response.data.clear();
            assert!(HueResourceType::Light.check_update(response, UpdateIntent::TurnOff).is_err());
        }
    }

    #[test]
    fn communication_issues_still_fail_requests_that_need_a_reachable_light() {
        let path = "/hue/lights/lamp";
        for input in [
            HueInput::SwitchRequest { path: path.into(), on: true },
            HueInput::BrightnessRequest { path: path.into(), level: 0.0 },
            HueInput::BrightnessRequest { path: path.into(), level: 0.5 },
            HueInput::ColorTempRequest { path: path.into(), kelvin: 3000, mireds: None },
            HueInput::ColorRequest {
                path: path.into(), hue: Some(120.0), saturation: Some(0.5),
                r: None, g: None, b: None,
            },
            HueInput::IdentifyRequest { path: path.into(), payload: serde_json::json!({}) },
        ] {
            let result = HueResourceType::Light
                .check_update(update_response(&[COMMUNICATION]), input.update_intent());
            assert!(result.is_err_and(|err| err.error_code() == "hue_unreachable"), "{input:?}");
        }
    }

    #[test]
    fn acknowledged_switch_off_tolerates_communication_and_soft_off_warnings() {
        let input = HueInput::SwitchRequest { path: "/hue/lights/lamp".into(), on: false };
        for descriptions in [vec![COMMUNICATION], vec![SOFT_OFF, COMMUNICATION]] {
            assert!(HueResourceType::Light
                .check_update(update_response(&descriptions), input.update_intent())
                .is_ok());
        }
    }

    #[test]
    fn warnings_never_hide_a_bridge_error() {
        for descriptions in [
            vec![SOFT_OFF, "invalid value"],
            vec!["invalid value", COMMUNICATION],
            vec!["soft off is unsupported"],
        ] {
            let result = HueResourceType::Light
                .check_update(update_response(&descriptions), UpdateIntent::TurnOff);
            assert!(result.is_err_and(|err| err.error_code() == "hue_bridge_error"));
        }
    }

    fn light(id: &str, name: &str, owner: Option<&str>) -> ClipLight {
        ClipLight {
            id: id.to_string(),
            owner: owner.map(|device| ref_of(device, "device")),
            metadata: crate::clip::ClipMetadata {
                name: name.to_string(),
                archetype: None,
                ..Default::default()
            },
            on: Some(ClipOn { on: true }),
            dimming: None,
            color_temperature: None,
            ..Default::default()
        }
    }

    fn device(id: &str, name: &str, light_id: Option<&str>) -> ClipDevice {
        ClipDevice {
            id: id.to_string(),
            metadata: crate::clip::ClipMetadata {
                name: name.to_string(),
                archetype: None,
                ..Default::default()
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
                ..Default::default()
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
        let deleted = r#"[{"type":"delete","data":[{"id":"lamp-1","type":"light"}]}]"#;
        reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(deleted).expect("frame decodes"),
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

        let deleted = r#"[{"type":"delete","data":[{"id":"lamp-1","type":"light"}]}]"#;
        reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(deleted).expect("frame decodes"),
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
        let deleted = r#"[{"type":"delete","data":[{"id":"room-1","type":"room"}]}]"#;
        reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(deleted).expect("frame decodes"),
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

        // Only the one valid light is mounted, and only its own facts (name + switch) are produced.
        assert_eq!(
            mounted_paths(&effects),
            vec!["/hue/lights/good".to_string()]
        );
        assert_eq!(effects.len(), 3);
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

        assert_eq!(
            schemas_at(&effects, "/hue/rooms/grouped"),
            Some(vec![HueSchema::Switch, HueSchema::Brightness, HueSchema::Name])
        );
        assert_eq!(
            schemas_at(&effects, "/hue/rooms/plain"),
            Some(vec![HueSchema::Switch, HueSchema::ColorTemp, HueSchema::Name])
        );
        assert_eq!(
            schemas_at(&effects, "/hue/rooms/empty"),
            Some(vec![HueSchema::Switch, HueSchema::Name])
        );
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
                containers: event_frame(
                    EVENT_ADD,
                    vec![clip_item(serde_json::json!({
                        "id": id.as_str(),
                        "type": "light",
                        "metadata": { "name": "Lamp" },
                        "on": { "on": true }
                    }))],
                ),
            });
            // Past the ceiling a brand-new id is refused outright: no mount, no path, no state.
            if index >= MAX_TOTAL_ALLOCATED_PATHS {
                assert!(
                    mounted_paths(&added).is_empty(),
                    "cycle {index} must not allocate a new path"
                );
            }
            reducer.reduce(HueInput::SseFrame {
                containers: event_frame(
                    EVENT_DELETE,
                    vec![clip_item(serde_json::json!({ "id": id, "type": "light" }))],
                ),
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
        let deleted = r#"[{"type":"delete","data":[{"id":"room-1","type":"room"}]}]"#;
        reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(deleted).expect("frame decodes"),
        });
        // A light for that device now mounts under the unassigned prefix, never under the
        // path of a room that no longer exists.
        let added = r#"[{"type":"add","data":[{"id":"l-a","type":"light","owner":{"rid":"dev-a","rtype":"device"},"metadata":{"name":"A"}}]}]"#;
        let effects = reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(added).expect("frame decodes"),
        });
        assert_eq!(mounted_paths(&effects), vec!["/hue/lights/a".to_string()]);
    }

    // -----------------------------------------------------------------------------------
    // Colour, sensors, buttons and scenes
    // -----------------------------------------------------------------------------------

    fn event_frame(event_type: &str, items: Vec<ClipEventItem>) -> Vec<ClipEventContainer> {
        vec![ClipEventContainer {
            id: None,
            event_type: event_type.to_string(),
            data: items,
        }]
    }

    fn clip_item(value: serde_json::Value) -> ClipEventItem {
        serde_json::from_value(value).expect("test item must decode")
    }

    fn facts_at(effects: &[HueEffect], at: &str) -> Vec<HueFact> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                HueEffect::EmitFact { path, fact } if path == at => Some(fact.clone()),
                _ => None,
            })
            .collect()
    }

    fn schemas_at(effects: &[HueEffect], at: &str) -> Option<Vec<HueSchema>> {
        effects.iter().find_map(|effect| match effect {
            HueEffect::MountThing { path, schemas } if path == at => Some(schemas.clone()),
            _ => None,
        })
    }

    fn sensor_devices() -> Vec<ClipDevice> {
        vec![
            device("dev-motion", "Hall Sensor", None),
            device("dev-dimmer", "Bedside Dimmer", None),
        ]
    }

    fn sensor_resources() -> Vec<ClipEventItem> {
        let owner = |device: &str| serde_json::json!({ "rid": device, "rtype": "device" });
        let mut items = vec![
            clip_item(serde_json::json!({
                "id": "svc-motion", "type": "motion", "owner": owner("dev-motion"),
                "motion": { "motion": false, "motion_valid": true,
                            "motion_report": { "changed": "2026-01-01T00:00:00Z", "motion": true } }
            })),
            clip_item(serde_json::json!({
                "id": "svc-temp", "type": "temperature", "owner": owner("dev-motion"),
                "temperature": { "temperature": 21.5, "temperature_valid": true }
            })),
            clip_item(serde_json::json!({
                "id": "svc-lux", "type": "light_level", "owner": owner("dev-motion"),
                "light": { "light_level": 20001, "light_level_valid": true }
            })),
            clip_item(serde_json::json!({
                "id": "svc-power-motion", "type": "device_power", "owner": owner("dev-motion"),
                "power_state": { "battery_state": "normal", "battery_level": 80 }
            })),
            clip_item(serde_json::json!({
                "id": "svc-power-dimmer", "type": "device_power", "owner": owner("dev-dimmer"),
                "power_state": { "battery_state": "low", "battery_level": 9 }
            })),
        ];
        for control_id in 1..=4u32 {
            items.push(clip_item(serde_json::json!({
                "id": format!("svc-button-{control_id}"), "type": "button",
                "owner": owner("dev-dimmer"),
                "metadata": { "control_id": control_id },
                "button": { "last_event": "short_release",
                            "button_report": { "updated": "2026-01-01T00:00:00Z",
                                               "event": "short_release" } }
            })));
        }
        items
    }

    fn sensor_reducer() -> (HueReducer, Vec<HueEffect>) {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: sensor_devices(),
            rooms: vec![],
            lights: vec![],
        });
        let effects = reducer.reduce(HueInput::DiscoveredServices {
            resources: sensor_resources(),
        });
        (reducer, effects)
    }

    #[test]
    fn zigbee_reports_only_affect_the_owning_sensor() {
        let (mut reducer, _) = sensor_reducer();
        let link = clip_item(serde_json::json!({
            "id":"radio","type":"zigbee_connectivity","status":"connected",
            "owner":{"rid":"dev-motion","rtype":"device"}
        }));
        let effects = reducer.reduce(HueInput::DiscoveredServices { resources: vec![link.clone()] });
        assert_eq!(effects.len(), 1);
        assert_eq!(facts_at(&effects, "/hue/sensors/hall-sensor"),
            [HueFact::Availability(Availability::Up)]);
        let effects = reducer.reduce(HueInput::SseFrame {
            containers: event_frame("update", vec![link]),
        });
        assert!(effects.is_empty());
    }

    #[test]
    fn sensors_mount_one_thing_per_device_with_standard_schemas() {
        let (reducer, effects) = sensor_reducer();
        assert_eq!(
            schemas_at(&effects, "/hue/sensors/hall-sensor"),
            Some(vec![
                HueSchema::Motion,
                HueSchema::Temperature,
                HueSchema::Illuminance,
                HueSchema::Battery,
                HueSchema::Name,
                HueSchema::Availability,
                HueSchema::Identify
            ])
        );
        assert_eq!(
            schemas_at(&effects, "/hue/sensors/bedside-dimmer"),
            Some(vec![
                HueSchema::Battery,
                HueSchema::Button,
                HueSchema::Name,
                HueSchema::Availability,
                HueSchema::Identify
            ])
        );
        assert!(!HueSchema::Motion.is_controllable());
        assert!(!HueSchema::Button.is_controllable());
        assert!(!HueSchema::Name.is_controllable());
        assert!(HueSchema::Color.is_controllable());

        assert_eq!(
            facts_at(&effects, "/hue/sensors/hall-sensor"),
            vec![
                HueFact::Name("Hall Sensor".to_string()),
                HueFact::Motion(MotionReading { detected: true }),
                HueFact::Temperature(TemperatureCelsius { celsius: 21.5 }),
                HueFact::Illuminance(IlluminanceReading { lux: 100.0 }),
                HueFact::Battery(BatteryReading {
                    level: Some(80.0),
                    low: Some(false)
                }),
            ]
        );
        // A remote's last remembered press is history, not a press: only the name and battery show.
        assert_eq!(
            facts_at(&effects, "/hue/sensors/bedside-dimmer"),
            vec![
                HueFact::Name("Bedside Dimmer".to_string()),
                HueFact::Battery(BatteryReading {
                level: Some(9.0),
                low: Some(true)
            })]
        );
        assert_eq!(reducer.state().service_count(), 9);
        assert_eq!(
            reducer.state().sensor_path("dev-dimmer"),
            Some("/hue/sensors/bedside-dimmer")
        );
    }

    #[test]
    fn sse_updates_publish_sensor_readings_and_button_presses() {
        let (mut reducer, _) = sensor_reducer();
        let frame = r#"[{"id":"evt-1","type":"update","data":[
            {"id":"svc-motion","type":"motion","owner":{"rid":"dev-motion","rtype":"device"},
             "motion":{"motion":false,"motion_valid":true,"motion_report":{"changed":"x","motion":false}}},
            {"id":"svc-temp","type":"temperature","temperature":{"temperature":19.04,"temperature_valid":true}},
            {"id":"svc-lux","type":"light_level","light":{"light_level":0,"light_level_valid":true}},
            {"id":"svc-button-2","type":"button","button":{"last_event":"initial_press","button_report":{"updated":"x","event":"initial_press"}}},
            {"id":"svc-button-2","type":"button","button":{"last_event":"short_release","button_report":{"updated":"x","event":"short_release"}}},
            {"id":"svc-button-4","type":"button","button":{"button_report":{"updated":"x","event":"long_press"}}},
            {"id":"svc-power-dimmer","type":"device_power","power_state":{"battery_state":"critical","battery_level":2}}
        ]}]"#;
        let containers = decode_sse_frame(frame).expect("frame decodes");
        let effects = reducer.reduce(HueInput::SseFrame { containers });
        assert_eq!(
            facts_at(&effects, "/hue/sensors/hall-sensor"),
            vec![
                HueFact::Motion(MotionReading { detected: false }),
                HueFact::Temperature(TemperatureCelsius { celsius: 19.04 }),
                HueFact::Illuminance(IlluminanceReading { lux: 0.0 }),
            ]
        );
        assert_eq!(
            facts_at(&effects, "/hue/sensors/bedside-dimmer"),
            vec![
                HueFact::Button(ButtonPress {
                    action: "press".to_string(),
                    button: Some(2)
                }),
                HueFact::Button(ButtonPress {
                    action: "long_press".to_string(),
                    button: Some(4)
                }),
                HueFact::Battery(BatteryReading {
                    level: Some(2.0),
                    low: Some(true)
                }),
            ]
        );
    }

    #[test]
    fn sensor_and_button_bookkeeping_is_bounded() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-busy", "Busy Remote", None)],
            rooms: vec![],
            lights: vec![],
        });
        let mut resources = Vec::new();
        for index in 0..40u32 {
            resources.push(clip_item(serde_json::json!({
                "id": format!("busy-button-{index}"), "type": "button",
                "owner": { "rid": "dev-busy", "rtype": "device" },
                "metadata": { "control_id": index * 100 }
            })));
        }
        // An owner that is not a device, a missing owner and an unusable id are all skipped.
        resources.push(clip_item(serde_json::json!({
            "id": "orphan", "type": "motion", "owner": { "rid": "room-1", "rtype": "room" }
        })));
        resources.push(clip_item(serde_json::json!({ "id": "ownerless", "type": "motion" })));
        resources.push(clip_item(serde_json::json!({
            "id": "../escape", "type": "motion", "owner": { "rid": "dev-busy", "rtype": "device" }
        })));
        let effects = reducer.reduce(HueInput::DiscoveredServices { resources });
        assert_eq!(reducer.state().service_count(), MAX_SERVICES_PER_DEVICE);
        assert_eq!(
            mounted_paths(&effects),
            vec!["/hue/sensors/busy-remote".to_string()]
        );

        // Button 0 and buttons above 255 carry no button number; button 1 (control_id 100)
        // keeps its own.
        let press = |id: &str| {
            decode_sse_frame(&format!(
                r#"[{{"type":"update","data":[{{"id":"{id}","type":"button","button":{{"button_report":{{"event":"short_release"}}}}}}]}}]"#
            ))
            .expect("frame decodes")
        };
        let zero = reducer.reduce(HueInput::SseFrame {
            containers: press("busy-button-0"),
        });
        assert_eq!(
            facts_at(&zero, "/hue/sensors/busy-remote"),
            vec![HueFact::Button(ButtonPress {
                action: "press".to_string(),
                button: None
            })]
        );
        let first = reducer.reduce(HueInput::SseFrame {
            containers: press("busy-button-1"),
        });
        assert_eq!(
            facts_at(&first, "/hue/sensors/busy-remote"),
            vec![HueFact::Button(ButtonPress {
                action: "press".to_string(),
                button: Some(100)
            })]
        );
        let untracked = reducer.reduce(HueInput::SseFrame {
            containers: press("busy-button-39"),
        });
        assert!(untracked.is_empty());
    }

    #[test]
    fn sensors_take_no_commands_and_unmount_with_their_last_service() {
        let (mut reducer, _) = sensor_reducer();
        let path = "/hue/sensors/bedside-dimmer".to_string();
        for effects in [
            reducer.reduce(HueInput::SwitchRequest {
                path: path.clone(),
                on: true,
            }),
            reducer.reduce(HueInput::BrightnessRequest {
                path: path.clone(),
                level: 0.5,
            }),
            reducer.reduce(HueInput::ColorRequest {
                path: path.clone(),
                hue: Some(10.0),
                saturation: Some(0.5),
                r: None,
                g: None,
                b: None,
            }),
        ] {
            assert_eq!(
                rejection(&effects).map(|(code, _)| code),
                Some(CODE_UNSUPPORTED.to_string())
            );
        }

        let deleted = r#"[{"type":"delete","data":[{"id":"svc-power-dimmer","type":"device_power"},{"id":"svc-button-1","type":"button"},{"id":"svc-button-2","type":"button"},{"id":"svc-button-3","type":"button"},{"id":"svc-button-4","type":"button"}]}]"#;
        reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(deleted).expect("frame decodes"),
        });
        assert_eq!(reducer.state().sensor_path("dev-dimmer"), None);
        assert!(!reducer.state().mounted_paths().contains(&path.as_str()));

        // Deleting the device drops every service it carried.
        let deleted = r#"[{"type":"delete","data":[{"id":"dev-motion","type":"device"}]}]"#;
        reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(deleted).expect("frame decodes"),
        });
        assert_eq!(reducer.state().sensor_path("dev-motion"), None);
        assert_eq!(reducer.state().service_count(), 0);
    }

    #[test]
    fn sse_add_mounts_a_new_sensor_device() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-door", "Front Door", None)],
            rooms: vec![],
            lights: vec![],
        });
        let frame = r#"[{"type":"add","data":[{"id":"svc-contact","type":"contact",
            "owner":{"rid":"dev-door","rtype":"device"},
            "contact_report":{"changed":"x","state":"no_contact"}}]}]"#;
        let effects = reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(frame).expect("frame decodes"),
        });
        assert_eq!(
            schemas_at(&effects, "/hue/sensors/front-door"),
            Some(vec![HueSchema::Contact, HueSchema::Name, HueSchema::Availability, HueSchema::Identify])
        );
        assert_eq!(
            facts_at(&effects, "/hue/sensors/front-door"),
            vec![
                HueFact::Name("Front Door".to_string()),
                HueFact::Contact(ContactReading {
                    open: true,
                    contact: false
                })
            ]
        );
    }

    fn scene_reducer() -> (HueReducer, Vec<HueEffect>) {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-1", "Lamp", Some("lamp-1"))],
            rooms: vec![room("room-1", "Living Room", &["dev-1"], Some("gl-1"))],
            lights: vec![light("lamp-1", "Lamp", Some("dev-1"))],
        });
        let effects = reducer.reduce(HueInput::DiscoveredServices {
            resources: vec![
                clip_item(serde_json::json!({
                    "id": "scene-relax", "type": "scene",
                    "metadata": { "name": "Relax" },
                    "group": { "rid": "room-1", "rtype": "room" },
                    "status": { "active": "inactive" }
                })),
                clip_item(serde_json::json!({
                    "id": "scene-zone", "type": "scene",
                    "metadata": { "name": "Movie Night" },
                    "group": { "rid": "zone-9", "rtype": "zone" },
                    "status": { "active": "static" }
                })),
            ],
        });
        (reducer, effects)
    }

    #[test]
    fn scenes_mount_under_their_room_names_and_report_activity() {
        let (reducer, effects) = scene_reducer();
        assert_eq!(
            schemas_at(&effects, "/hue/rooms/living-room/scenes/relax"),
            Some(vec![HueSchema::Scene, HueSchema::Name])
        );
        assert_eq!(
            facts_at(&effects, "/hue/rooms/living-room/scenes/relax"),
            vec![
                HueFact::Name("Relax".to_string()),
                HueFact::Scene(SceneState {
                    active: false,
                    group: Some("room-1".into())
                })
            ]
        );
        assert_eq!(
            facts_at(&effects, "/hue/scenes/movie-night"),
            vec![
                HueFact::Name("Movie Night".to_string()),
                HueFact::Scene(SceneState {
                    active: true,
                    group: Some("zone-9".into())
                })
            ]
        );
        assert_eq!(
            reducer.state().scene_path("scene-relax"),
            Some("/hue/rooms/living-room/scenes/relax")
        );
    }

    #[test]
    fn scene_requests_recall_and_switch_requests_are_refused() {
        let (mut reducer, _) = scene_reducer();
        let on = reducer.reduce(HueInput::SceneRequest {
            path: "/hue/rooms/living-room/scenes/relax".to_string(),
            payload: serde_json::json!({}),
        });
        assert_eq!(
            on,
            vec![
                HueEffect::PutScene {
                    resource_id: "scene-relax".to_string(),
                    update: ClipSceneUpdate::recall_active(),
                },
                HueEffect::Confirmed {
                    fact: HueFact::Scene(SceneState {
                        active: true,
                        group: Some("room-1".into())
                    })
                },
            ]
        );
        assert_eq!(
            serde_json::to_value(ClipSceneUpdate::recall_active()).unwrap(),
            serde_json::json!({ "recall": { "action": "active" } })
        );
        assert_eq!(HueResourceType::Scene.as_path_segment(), "scene");

        let off = reducer.reduce(HueInput::SwitchRequest {
            path: "/hue/rooms/living-room/scenes/relax".to_string(),
            on: false,
        });
        assert_eq!(
            rejection(&off).map(|(code, _)| code),
            Some(CODE_UNSUPPORTED.to_string())
        );
        let dim = reducer.reduce(HueInput::BrightnessRequest {
            path: "/hue/rooms/living-room/scenes/relax".to_string(),
            level: 0.5,
        });
        assert_eq!(
            rejection(&dim).map(|(code, _)| code),
            Some(CODE_UNSUPPORTED.to_string())
        );

        // A status change arrives as a scene fact; a deleted scene can no longer be recalled.
        let frame = r#"[{"type":"update","data":[{"id":"scene-relax","type":"scene","status":{"active":"dynamic_palette"}}]},
                        {"type":"delete","data":[{"id":"scene-relax","type":"scene"}]}]"#;
        let effects = reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(frame).expect("frame decodes"),
        });
        assert_eq!(
            facts_at(&effects, "/hue/rooms/living-room/scenes/relax"),
            vec![HueFact::Scene(SceneState {
                active: true,
                group: Some("room-1".into())
            })]
        );
        let gone = reducer.reduce(HueInput::SceneRequest {
            path: "/hue/rooms/living-room/scenes/relax".to_string(),
            payload: serde_json::json!({}),
        });
        assert_eq!(
            rejection(&gone).map(|(code, _)| code),
            Some(CODE_NOT_FOUND.to_string())
        );
    }

    fn color_light(id: &str, name: &str, gamut: &str) -> ClipLight {
        let mut lamp = light(id, name, None);
        lamp.dimming = Some(ClipDimming {
            brightness: 50.0,
            min_dim_level: None,
        });
        lamp.color = Some(
            serde_json::from_value(serde_json::json!({
                "xy": { "x": 0.4573, "y": 0.41 },
                "gamut_type": gamut
            }))
            .expect("color decodes"),
        );
        lamp
    }

    fn put_xy(effects: &[HueEffect]) -> Vec<(f64, f64)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                HueEffect::PutClip { update, .. } => update.color.map(|c| (c.xy.x, c.xy.y)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn color_lights_mount_color_and_report_hue_and_saturation() {
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![color_light("lamp-rgb", "Strip", "C")],
        });
        assert_eq!(
            schemas_at(&effects, "/hue/lights/strip"),
            Some(vec![
                HueSchema::Switch,
                HueSchema::Brightness,
                HueSchema::Color,
                HueSchema::Name,
                HueSchema::Availability,
                HueSchema::Identify
            ])
        );
        let facts = facts_at(&effects, "/hue/lights/strip");
        let Some(HueFact::Color(reading)) = facts.last() else {
            panic!("a colour fact must follow the light's state: {facts:?}");
        };
        assert!(reading.hue > 20.0 && reading.hue < 50.0, "{reading:?}");
        assert!(reading.saturation > 0.3 && reading.saturation < 0.9, "{reading:?}");
    }

    #[test]
    fn color_requests_put_xy_clamped_to_the_light_gamut() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![
                color_light("lamp-b", "Old Bulb", "B"),
                light("lamp-plain", "Plain", None),
            ],
        });

        // Orange is inside gamut B: the request is confirmed as asked.
        let orange = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/lights/old-bulb".to_string(),
            hue: Some(30.0),
            saturation: Some(0.6),
            r: None,
            g: None,
            b: None,
        });
        assert_eq!(put_ids(&orange), vec!["lamp-b".to_string()]);
        let (x, y) = put_xy(&orange)[0];
        assert!(ColorGamut::gamut_b().contains(crate::color::CieXy::new(x, y).unwrap()));
        assert_eq!(
            orange.last(),
            Some(&HueEffect::Confirmed {
                fact: HueFact::Color(ColorReading {
                    hue: 30.0,
                    saturation: 0.6
                })
            })
        );

        // Pure green is outside gamut B: the bridge is sent the nearest colour it can show,
        // and that is what the caller is told.
        let green = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/lights/old-bulb".to_string(),
            hue: Some(120.0),
            saturation: Some(1.0),
            r: None,
            g: None,
            b: None,
        });
        let (x, y) = put_xy(&green)[0];
        let sent = crate::color::CieXy::new(x, y).unwrap();
        assert!(ColorGamut::gamut_b().contains(ColorGamut::gamut_b().clamp(sent)));
        let Some(HueEffect::Confirmed {
            fact: HueFact::Color(shown),
        }) = green.last()
        else {
            panic!("green must be confirmed: {green:?}");
        };
        let asked = ColorReading {
            hue: 120.0,
            saturation: 1.0,
        };
        assert!(shown != &asked, "an out-of-gamut colour must be confirmed as shown");

        // A partial request keeps the light's last known saturation.
        let hue_only = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/lights/old-bulb".to_string(),
            hue: Some(200.0),
            saturation: None,
            r: None,
            g: None,
            b: None,
        });
        assert_eq!(put_ids(&hue_only).len(), 1);

        // #FF6A00 as sRGB (255, 106, 0) and as (hue=25, sat=1.0) both drive the light cleanly.
        let rgb_orange = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/lights/old-bulb".to_string(),
            hue: None,
            saturation: None,
            r: Some(255),
            g: Some(106),
            b: Some(0),
        });
        assert_eq!(put_ids(&rgb_orange), vec!["lamp-b".to_string()]);
        let (rx, ry) = put_xy(&rgb_orange)[0];
        assert!(ColorGamut::gamut_b().contains(crate::color::CieXy::new(rx, ry).unwrap()));
        assert_eq!(
            rgb_orange.last(),
            Some(&HueEffect::Confirmed {
                fact: HueFact::Color(ColorReading {
                    hue: 24.94,
                    saturation: 1.0,
                })
            })
        );

        let hs_orange = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/lights/old-bulb".to_string(),
            hue: Some(25.0),
            saturation: Some(1.0),
            r: None,
            g: None,
            b: None,
        });
        assert_eq!(put_ids(&hs_orange), vec!["lamp-b".to_string()]);
        let (ox, oy) = put_xy(&hs_orange)[0];
        assert!(ColorGamut::gamut_b().contains(crate::color::CieXy::new(ox, oy).unwrap()));
        assert_eq!(
            hs_orange.last(),
            Some(&HueEffect::Confirmed {
                fact: HueFact::Color(ColorReading {
                    hue: 25.0,
                    saturation: 1.0,
                })
            })
        );

        // Partial RGB without hue/saturation is rejected before any PUT.
        let partial_rgb = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/lights/old-bulb".to_string(),
            hue: None,
            saturation: None,
            r: Some(255),
            g: Some(106),
            b: None,
        });
        assert!(put_ids(&partial_rgb).is_empty());
        assert_eq!(
            rejection(&partial_rgb).map(|(code, _)| code),
            Some(CODE_INVALID_COLOR.to_string())
        );

        // Off-scale values are rejected before any PUT.
        for (hue, saturation) in [(Some(10.0), Some(1.5)), (Some(-1.0), Some(0.5)), (Some(f64::NAN), Some(0.5))] {
            let bad = reducer.reduce(HueInput::ColorRequest {
                path: "/hue/lights/old-bulb".to_string(),
                hue,
                saturation,
                r: None,
                g: None,
                b: None,
            });
            assert!(put_ids(&bad).is_empty());
            assert_eq!(
                rejection(&bad).map(|(code, _)| code),
                Some(CODE_INVALID_COLOR.to_string())
            );
        }

        let plain = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/lights/plain".to_string(),
            hue: Some(10.0),
            saturation: Some(0.5),
            r: None,
            g: None,
            b: None,
        });
        assert_eq!(
            rejection(&plain).map(|(code, _)| code),
            Some(CODE_UNSUPPORTED.to_string())
        );
    }

    #[test]
    fn room_color_goes_to_the_grouped_light_or_fans_out() {
        let mut lamp = color_light("lamp-1", "Lamp", "C");
        lamp.owner = Some(ref_of("dev-1", "device"));
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-1", "Lamp", Some("lamp-1"))],
            rooms: vec![room("room-1", "Den", &["dev-1"], Some("gl-1"))],
            lights: vec![lamp.clone()],
        });
        assert!(schemas_at(&effects, "/hue/rooms/den")
            .is_some_and(|schemas| schemas.contains(&HueSchema::Color)));
        let grouped = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/rooms/den".to_string(),
            hue: Some(240.0),
            saturation: Some(1.0),
            r: None,
            g: None,
            b: None,
        });
        assert!(matches!(
            grouped.first(),
            Some(HueEffect::PutClip {
                resource_type: HueResourceType::GroupedLight,
                ..
            })
        ));
        // A room has no last colour of its own, so it needs both halves.
        let partial = reducer.reduce(HueInput::ColorRequest {
            path: "/hue/rooms/den".to_string(),
            hue: Some(240.0),
            saturation: None,
            r: None,
            g: None,
            b: None,
        });
        assert_eq!(
            rejection(&partial).map(|(code, _)| code),
            Some(CODE_INVALID_COLOR.to_string())
        );

        let mut fan = HueReducer::new("/hue");
        fan.reduce(HueInput::Discovered {
            devices: vec![device("dev-1", "Lamp", Some("lamp-1"))],
            rooms: vec![room("room-1", "Den", &["dev-1"], None)],
            lights: vec![lamp],
        });
        let fanned = fan.reduce(HueInput::ColorRequest {
            path: "/hue/rooms/den".to_string(),
            hue: Some(240.0),
            saturation: Some(1.0),
            r: None,
            g: None,
            b: None,
        });
        assert_eq!(put_ids(&fanned), vec!["lamp-1".to_string()]);
    }

    #[test]
    fn out_of_range_mirek_readings_are_dropped() {
        let mut reducer = HueReducer::new("/hue");
        let mut warm = light("lamp-warm", "Warm", None);
        warm.color_temperature = Some(ClipColorTemperature {
            mirek: Some(600),
            mirek_valid: Some(true),
            mirek_schema: None,
        });
        let mut fine = light("lamp-fine", "Fine", None);
        fine.color_temperature = Some(ClipColorTemperature {
            mirek: Some(250),
            mirek_valid: Some(true),
            mirek_schema: None,
        });
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![warm, fine],
        });
        assert!(!facts_at(&effects, "/hue/lights/warm")
            .iter()
            .any(|fact| matches!(fact, HueFact::ColorTemp(_))));
        assert!(facts_at(&effects, "/hue/lights/fine").contains(&HueFact::ColorTemp(
            ColorTempState {
                kelvin: 4000,
                mireds: Some(250)
            }
        )));
    }

    #[test]
    fn hostile_clip_json_costs_only_the_bad_blocks() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: sensor_devices(),
            rooms: vec![],
            lights: vec![color_light("lamp-rgb", "Strip", "C")],
        });
        reducer.reduce(HueInput::DiscoveredServices {
            resources: sensor_resources(),
        });
        let frame = r#"[{"type":"update","data":[
            {"id":"svc-temp","type":"temperature","temperature":"hot"},
            {"id":"svc-motion","type":"motion","motion":{"motion":"yes","motion_report":[1,2]}},
            {"id":"svc-lux","type":"light_level","light":{"light_level":-5}},
            {"id":"svc-power-motion","type":"device_power","power_state":[true]},
            {"id":"svc-button-1","type":"button","metadata":{"control_id":"one"},"button":{"button_report":{"event":7}}},
            {"id":"svc-temp","type":"motion","motion":{"motion":true}},
            {"id":"lamp-rgb","type":"light","color":{"xy":{"x":"a","y":0.3}}},
            {"id":"lamp-rgb","type":"light","color":{"xy":{"x":7.0,"y":0.3}}},
            {"id":"lamp-rgb","type":"light","on":{"on":false}}
        ]}]"#;
        let containers = decode_sse_frame(frame).expect("malformed blocks must not fail the frame");
        let effects = reducer.reduce(HueInput::SseFrame { containers });
        assert_eq!(
            effects,
            vec![HueEffect::EmitFact {
                path: "/hue/lights/strip".to_string(),
                fact: HueFact::Switch(SwitchState { on: false }),
            }]
        );
        // A frame that is not CLIP v2 at all is still refused as a whole.
        assert!(decode_sse_frame(r#"{"data":[]}"#).is_err());
        assert!(decode_sse_frame(r#"[{"type":"update","data":[{"type":"light"}]}]"#).is_err());
    }

    #[test]
    fn seeded_allocations_preserve_paths_across_renames_and_reject_invalid_entries() {
        let mut first = HueReducer::new("/hue");
        first.reduce(HueInput::Discovered {
            devices: vec![device("dev-1", "Kitchen Lamp Device", Some("light-1"))],
            rooms: vec![room("room-1", "Kitchen", &["dev-1"], Some("gl-1"))],
            lights: vec![light("light-1", "Kitchen Lamp", Some("dev-1"))],
        });
        assert!(first.allocations_revision() >= 2);
        let mut exported = first.export_allocations();
        // Inject hostile/out-of-prefix/duplicate entries that must be sanitized away.
        exported
            .paths
            .insert("light/bad/id".to_string(), "/hue/lights/bad".to_string());
        exported
            .paths
            .insert("light/other".to_string(), "/other/lights/escape".to_string());
        exported
            .paths
            .insert("light/trav".to_string(), "/hue/lights/../escape".to_string());
        exported.paths.insert(
            "light/z-dup".to_string(),
            "/hue/rooms/kitchen/kitchen-lamp".to_string(),
        );

        let mut second = HueReducer::with_allocations("/hue", exported);
        let effects = second.reduce(HueInput::Discovered {
            devices: vec![
                device("dev-1", "Café Lamp Device", Some("light-1")),
                device("dev-2", "New Kitchen Lamp Device", Some("light-2")),
            ],
            rooms: vec![room("room-1", "Kök", &["dev-1", "dev-2"], Some("gl-1"))],
            lights: vec![
                light("light-1", "Café Lamp", Some("dev-1")),
                light("light-2", "Kitchen Lamp", Some("dev-2")),
            ],
        });

        // Existing room and light keep their exact persisted paths while emitting new UTF-8 names.
        assert_eq!(second.state().room_path("room-1"), Some("/hue/rooms/kitchen"));
        assert_eq!(
            second.state().light_path("light-1"),
            Some("/hue/rooms/kitchen/kitchen-lamp")
        );
        assert!(facts_at(&effects, "/hue/rooms/kitchen").contains(&HueFact::Name("Kök".to_string())));
        assert!(facts_at(&effects, "/hue/rooms/kitchen/kitchen-lamp")
            .contains(&HueFact::Name("Café Lamp".to_string())));

        // Newly added light named "Kitchen Lamp" does not collide with the persisted path.
        let new_path = second
            .state()
            .light_path("light-2")
            .expect("new light mounted");
        assert!(new_path != "/hue/rooms/kitchen/kitchen-lamp");
        assert!(new_path.starts_with("/hue/rooms/kitchen/kitchen-lamp-"));

        // Live SSE metadata rename emits updated name@1 without moving the path.
        let sse = decode_sse_frame(
            r#"[{"type":"update","data":[
                {"id":"light-1","type":"light","metadata":{"name":"Åsa Lamp"}},
                {"id":"room-1","type":"room","metadata":{"name":"Café"}}
            ]}]"#,
        )
        .unwrap();
        let sse_effects = second.reduce(HueInput::SseFrame { containers: sse });
        assert!(facts_at(&sse_effects, "/hue/rooms/kitchen/kitchen-lamp")
            .contains(&HueFact::Name("Åsa Lamp".to_string())));
        assert!(facts_at(&sse_effects, "/hue/rooms/kitchen")
            .contains(&HueFact::Name("Café".to_string())));
    }

    #[test]
    fn identify_targets_owner_device_falls_back_to_light_alert_and_validates_duration() {
        let mut reducer = HueReducer::new("/hue");
        let effects = reducer.reduce(HueInput::Discovered {
            devices: vec![
                device("dev-owned", "Owned Device", Some("light-owned")),
                device("dev-claimed", "Claimed Device", Some("light-claimed")),
                device("dev-sensor", "Hall Sensor", None),
            ],
            rooms: vec![room("room-1", "Living", &["dev-owned"], Some("gl-1"))],
            lights: vec![
                light("light-owned", "Desk Lamp", Some("dev-owned")),
                light("light-claimed", "Claimed Lamp", None),
                light("light-orphan", "Orphan Lamp", None),
            ],
        });
        assert!(HueSchema::Identify.is_controllable());
        assert!(!HueSchema::Identify.is_emitted());
        assert!(schemas_at(&effects, "/hue/rooms/living/desk-lamp")
            .is_some_and(|s| s.contains(&HueSchema::Identify)));
        assert!(schemas_at(&effects, "/hue/lights/orphan-lamp")
            .is_some_and(|s| s.contains(&HueSchema::Identify)));
        assert!(schemas_at(&effects, "/hue/rooms/living")
            .is_some_and(|s| !s.contains(&HueSchema::Identify)));

        let sensor_effects = reducer.reduce(HueInput::DiscoveredServices {
            resources: vec![clip_item(serde_json::json!({
                "id": "svc-motion-1",
                "type": "motion",
                "owner": { "rid": "dev-sensor", "rtype": "device" },
                "motion": { "motion": false }
            }))],
        });
        assert!(schemas_at(&sensor_effects, "/hue/sensors/hall-sensor")
            .is_some_and(|s| s.contains(&HueSchema::Identify)));

        // 1. Light with explicit owner device RID -> PUT /clip/v2/resource/device/<owner_rid>
        // with light-level alert.breathe fallback attached for third-party bulbs.
        let owned = reducer.reduce(HueInput::IdentifyRequest {
            path: "/hue/rooms/living/desk-lamp".to_string(),
            payload: serde_json::json!({ "duration_s": 15 }),
        });
        assert_eq!(
            owned,
            vec![
                HueEffect::PutDeviceIdentify {
                    resource_id: "dev-owned".to_string(),
                    update: ClipDeviceIdentifyUpdate::identify(),
                    fallback_light: Some(Box::new((
                        "light-owned".to_string(),
                        ClipLightUpdate::alert_breathe(),
                    ))),
                },
                HueEffect::Confirmed {
                    fact: HueFact::Identify(IdentifyRequest {
                        duration_s: IdentifyDuration::new(15).unwrap(),
                    }),
                },
            ]
        );

        // 2. Light claimed via device.services (owner absent on light) -> PUT device/<owner_rid>
        let claimed = reducer.reduce(HueInput::IdentifyRequest {
            path: "/hue/lights/claimed-lamp".to_string(),
            payload: serde_json::json!({}),
        });
        assert_eq!(
            claimed,
            vec![
                HueEffect::PutDeviceIdentify {
                    resource_id: "dev-claimed".to_string(),
                    update: ClipDeviceIdentifyUpdate::identify(),
                    fallback_light: Some(Box::new((
                        "light-claimed".to_string(),
                        ClipLightUpdate::alert_breathe(),
                    ))),
                },
                HueEffect::Confirmed {
                    fact: HueFact::Identify(IdentifyRequest::default()),
                },
            ]
        );

        // 3. Light with no owner device RID -> fallback PUT /clip/v2/resource/light/<light_rid> alert.breathe
        let orphan = reducer.reduce(HueInput::IdentifyRequest {
            path: "/hue/lights/orphan-lamp".to_string(),
            payload: serde_json::json!({ "duration_s": 5 }),
        });
        assert_eq!(
            orphan,
            vec![
                HueEffect::PutClip {
                    resource_type: HueResourceType::Light,
                    resource_id: "light-orphan".to_string(),
                    update: ClipLightUpdate::alert_breathe(),
                },
                HueEffect::Confirmed {
                    fact: HueFact::Identify(IdentifyRequest {
                        duration_s: IdentifyDuration::new(5).unwrap(),
                    }),
                },
            ]
        );

        // 4. Sensor device Thing has an owner device RID -> PUT device/<device_rid>
        let sensor = reducer.reduce(HueInput::IdentifyRequest {
            path: "/hue/sensors/hall-sensor".to_string(),
            payload: serde_json::json!({ "duration_s": 10 }),
        });
        assert_eq!(
            sensor,
            vec![
                HueEffect::PutDeviceIdentify {
                    resource_id: "dev-sensor".to_string(),
                    update: ClipDeviceIdentifyUpdate::identify(),
                    fallback_light: None,
                },
                HueEffect::Confirmed {
                    fact: HueFact::Identify(IdentifyRequest {
                        duration_s: IdentifyDuration::new(10).unwrap(),
                    }),
                },
            ]
        );

        // 5. Invalid durations are rejected without emitting any PUT effect.
        for bad in [
            serde_json::json!(null),
            serde_json::json!({ "duration_s": 0 }),
            serde_json::json!({ "duration_s": 61 }),
            serde_json::json!({ "duration_s": -5 }),
            serde_json::json!({ "duration_s": 10.5 }),
            serde_json::json!({ "duration_s": "10" }),
            serde_json::json!({ "duration_s": true }),
        ] {
            let rejected = reducer.reduce(HueInput::IdentifyRequest {
                path: "/hue/rooms/living/desk-lamp".to_string(),
                payload: bad,
            });
            assert_eq!(
                rejection(&rejected).map(|(code, _)| code),
                Some(CODE_INVALID_IDENTIFY.to_string())
            );
            assert_eq!(rejected.len(), 1);
        }

        // 6. Room does not support identify.request@1.
        let room_rejected = reducer.reduce(HueInput::IdentifyRequest {
            path: "/hue/rooms/living".to_string(),
            payload: serde_json::json!({ "duration_s": 10 }),
        });
        assert_eq!(
            rejection(&room_rejected).map(|(code, _)| code),
            Some(CODE_UNSUPPORTED.to_string())
        );
    }

    #[test]
    fn a_full_motion_collection_does_not_hide_initial_group_state() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![room("room-1", "Hall", &[], Some("gl-room"))],
            lights: vec![],
        });
        let mut resources: Vec<_> = (0..MAX_TRACKED_RESOURCES)
            .map(|i| clip_item(serde_json::json!({"id": format!("motion-{i}"), "type": "motion"})))
            .collect();
        resources.push(clip_item(serde_json::json!({
            "id": "gl-room", "type": "grouped_light", "on": {"on": true}
        })));
        let effects = reducer.reduce(HueInput::DiscoveredServices { resources });
        assert_eq!(
            facts_at(&effects, "/hue/rooms/hall"),
            vec![HueFact::Switch(SwitchState { on: true })]
        );
    }

    #[test]
    fn discovery_publishes_only_reported_group_state_even_when_the_zone_arrives_last() {
        let mut reducer = HueReducer::new("/hue");
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![room("room-1", "Hall", &[], Some("gl-room"))],
            lights: vec![],
        });
        let effects = reducer.reduce(HueInput::DiscoveredServices {
            resources: vec![
                clip_item(serde_json::json!({
                    "id": "gl-zone", "type": "grouped_light",
                    "on": {"on": true}, "dimming": {"brightness": 35.0}
                })),
                clip_item(serde_json::json!({
                    "id": "gl-room", "type": "grouped_light", "on": {"on": false}
                })),
                clip_item(serde_json::json!({
                    "id": "zone-1", "type": "zone", "metadata": {"name": "Upstairs"},
                    "services": [{"rid": "gl-zone", "rtype": "grouped_light"}]
                })),
            ],
        });
        assert_eq!(
            facts_at(&effects, "/hue/rooms/hall"),
            vec![HueFact::Switch(SwitchState { on: false })]
        );
        assert_eq!(
            facts_at(&effects, "/hue/zones/upstairs"),
            vec![
                HueFact::Name("Upstairs".to_string()),
                HueFact::Switch(SwitchState { on: true }),
                HueFact::Brightness(BrightnessState { level: 0.35 }),
            ]
        );
    }

    #[test]
    fn only_new_zones_whose_members_share_a_room_nest_under_it() {
        let mut persisted = PathAllocations {
            owned_prefix: "/hue".to_owned(),
            ..PathAllocations::default()
        };
        persisted.paths.insert("zone/old".into(), "/hue/zones/original".into());
        persisted.paths.insert("sensor/remote".into(), "/hue/sensors/original".into());
        let mut reducer = HueReducer::with_allocations("/hue", persisted);
        reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![
                room("a", "Den", &["one", "two", "remote"], None),
                room("b", "Hall", &["three"], None),
            ],
            lights: vec![
                light("l1", "One", Some("one")),
                light("l2", "Two", Some("two")),
                light("l3", "Three", Some("three")),
                light("l4", "Four", None),
            ],
        });
        let zone = |id: &str, second: &str| clip_item(serde_json::json!({
            "id": id, "type": "zone", "metadata": {"name": id},
            "children": [{"rid":"l1","rtype":"light"}, {"rid":second,"rtype":"light"}]
        }));
        let effects = reducer.reduce(HueInput::DiscoveredServices {
            resources: vec![
                zone("local", "l2"), zone("mixed", "l3"), zone("partial", "l4"), zone("old", "l2"),
                clip_item(serde_json::json!({
                    "id":"key", "type":"button", "owner":{"rid":"remote","rtype":"device"}
                })),
            ],
        });
        assert_eq!(reducer.state().zone_path("local"), Some("/hue/rooms/den/zones/local"));
        assert_eq!(reducer.state().zone_path("mixed"), Some("/hue/zones/mixed"));
        assert_eq!(reducer.state().zone_path("partial"), Some("/hue/zones/partial"));
        assert_eq!(reducer.state().zone_path("old"), Some("/hue/zones/original"));
        assert!(schemas_at(&effects, "/hue/sensors/original").is_some());
    }

    #[test]
    fn room_and_zone_scenes_mount_with_room_and_zone_context() {
        let mut persisted = PathAllocations {
            owned_prefix: "/hue".to_string(),
            ..PathAllocations::default()
        };
        persisted.paths.insert(
            "scene/scene-legacy".to_string(),
            "/hue/scenes/g-strum-legacy".to_string(),
        );
        let mut reducer = HueReducer::with_allocations("/hue", persisted);
        let mut taklampa = color_light("light-1", "Taklampa", "C");
        taklampa.owner = Some(ref_of("dev-1", "device"));
        reducer.reduce(HueInput::Discovered {
            devices: vec![device("dev-1", "Taklampa", Some("light-1"))],
            rooms: vec![room("room-gastrum", "Gästrum", &["dev-1"], Some("gl-room-1"))],
            lights: vec![taklampa, light("light-plain", "Plain", None)],
        });

        let scene = |id: &str, name: &str, rid: &str, kind: &str, active: &str| {
            clip_item(serde_json::json!({
                "id": id, "type": "scene", "metadata": {"name": name},
                "group": {"rid": rid, "rtype": kind}, "status": {"active": active}
            }))
        };
        let zone = |id: &str, name: &str, archetype: &str, light: &str, group: &str| {
            clip_item(serde_json::json!({
                "id": id, "type": "zone", "metadata": {"name": name, "archetype": archetype},
                "children": [{"rid": light, "rtype": "light"}],
                "services": [{"rid": group, "rtype": "grouped_light"}]
            }))
        };
        let effects = reducer.reduce(HueInput::DiscoveredServices {
            resources: vec![
                // A scene can precede its zone on the wire.
                scene("scene-up-dimrad", "Dimrad", "zone-upstairs", "zone", "inactive"),
                zone("zone-upstairs", "Övervåning", "upstairs", "light-1", "gl-zone-up"),
                zone("zone-home", "Hela huset", "home", "light-plain", "gl-zone-home"),
                scene("scene-gastrum-dimrad", "Dimrad", "room-gastrum", "room", "inactive"),
                scene("scene-home-dimrad", "Dimrad", "zone-home", "zone", "static"),
                scene("scene-legacy", "Kväll", "room-gastrum", "room", "inactive"),
            ],
        });

        // Only room-nested scenes can omit their group from the display name.
        for (id, path, name, active) in [
            ("scene-gastrum-dimrad", "/hue/rooms/g-strum/scenes/dimrad", "Dimrad", false),
            ("scene-legacy", "/hue/scenes/g-strum-legacy", "Gästrum: Kväll", false),
            ("scene-up-dimrad", "/hue/rooms/g-strum/zones/verv-ning/scenes/dimrad", "Övervåning: Dimrad", false),
            ("scene-home-dimrad", "/hue/zones/hela-huset/scenes/dimrad", "Hela huset: Dimrad", true),
        ] {
            assert_eq!(reducer.state().scene_path(id), Some(path));
            assert_eq!(
                facts_at(&effects, path),
                vec![
                    HueFact::Name(name.to_string()),
                    HueFact::Scene(SceneState {
                        active,
                        group: Some(
                            match id {
                                "scene-up-dimrad" => "zone-upstairs",
                                "scene-home-dimrad" => "zone-home",
                                _ => "room-gastrum",
                            }
                            .into()
                        )
                    })
                ],
                "{id}"
            );
        }

        // Zone group Things mount with their UTF-8 name@1 and support grouped_light control.
        for (path, name) in [
            ("/hue/rooms/g-strum/zones/verv-ning", "Övervåning"),
            ("/hue/zones/hela-huset", "Hela huset"),
        ] {
            assert!(
                facts_at(&effects, path).contains(&HueFact::Name(name.to_string())),
                "{path} zone group Thing must publish UTF-8 name@1"
            );
        }
        let dim = reducer.reduce(HueInput::BrightnessRequest {
            path: "/hue/rooms/g-strum/zones/verv-ning".to_owned(),
            level: 0.5,
        });
        assert!(matches!(dim.first(), Some(HueEffect::PutClip {
            resource_type: HueResourceType::GroupedLight, resource_id, ..
        }) if resource_id == "gl-zone-up"));
        let zone_switch = reducer.reduce(HueInput::SwitchRequest {
            path: "/hue/rooms/g-strum/zones/verv-ning".to_string(),
            on: true,
        });
        assert!(matches!(
            zone_switch.first(),
            Some(HueEffect::PutClip {
                resource_type: HueResourceType::GroupedLight,
                resource_id,
                ..
            }) if resource_id == "gl-zone-up"
        ));

        // Zone group color follows member capability: the color member's zone takes
        // grouped_light color, the plain member's zone rejects it.
        let color = |path: &str| HueInput::ColorRequest {
            path: path.to_string(),
            hue: Some(120.0),
            saturation: Some(0.8),
            r: None,
            g: None,
            b: None,
        };
        let zone_color = reducer.reduce(color("/hue/rooms/g-strum/zones/verv-ning"));
        assert!(
            matches!(
                zone_color.first(),
                Some(HueEffect::PutClip {
                    resource_type: HueResourceType::GroupedLight,
                    resource_id,
                    ..
                }) if resource_id == "gl-zone-up"
            )
        );
        assert!(matches!(
            zone_color.get(1),
            Some(HueEffect::Confirmed {
                fact: HueFact::Color(_)
            })
        ));
        let plain_color = reducer.reduce(color("/hue/zones/hela-huset"));
        assert_eq!(
            rejection(&plain_color).map(|(code, _)| code),
            Some(CODE_UNSUPPORTED.to_string())
        );

        // Live SSE rename of a zone updates both the zone Thing and its zone scenes.
        let rename_frame = r#"[{"type":"update","data":[{"id":"zone-upstairs","type":"zone","metadata":{"name":"Vind"}}]}]"#;
        let rename_effects = reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(rename_frame).expect("frame decodes"),
        });
        assert_eq!(
            facts_at(&rename_effects, "/hue/rooms/g-strum/zones/verv-ning"),
            vec![HueFact::Name("Vind".to_string())]
        );
        assert_eq!(
            facts_at(&rename_effects, "/hue/rooms/g-strum/zones/verv-ning/scenes/dimrad"),
            vec![HueFact::Name("Vind: Dimrad".to_string())]
        );

        // Live SSE rename of a room refreshes both the room Thing and any legacy persisted
        // room scenes outside the room path, without touching room-mounted scenes.
        let room_rename_frame = r#"[{"type":"update","data":[{"id":"room-gastrum","type":"room","metadata":{"name":"Bäddrum"}}]}]"#;
        let room_rename_effects = reducer.reduce(HueInput::SseFrame {
            containers: decode_sse_frame(room_rename_frame).expect("frame decodes"),
        });
        assert_eq!(
            facts_at(&room_rename_effects, "/hue/rooms/g-strum"),
            vec![HueFact::Name("Bäddrum".to_string())]
        );
        assert_eq!(
            facts_at(&room_rename_effects, "/hue/scenes/g-strum-legacy"),
            vec![HueFact::Name("Bäddrum: Kväll".to_string())]
        );
        assert!(
            facts_at(&room_rename_effects, "/hue/rooms/g-strum/scenes/dimrad").is_empty(),
            "room-mounted scenes keep their bare scene name"
        );
    }

    #[test]
    fn wide_range_mirek_reports_follow_schema_bounds() {
        let mut reducer = HueReducer::new("/hue");
        let mut wide = light("lamp-wide", "Wide", None);
        wide.color_temperature = Some(ClipColorTemperature {
            mirek: Some(550),
            mirek_valid: Some(true),
            mirek_schema: Some(ClipMirekSchema {
                mirek_minimum: 50,
                mirek_maximum: 1000,
            }),
        });
        let discovered = reducer.reduce(HueInput::Discovered {
            devices: vec![],
            rooms: vec![],
            lights: vec![wide],
        });
        assert!(facts_at(&discovered, "/hue/lights/wide").contains(&HueFact::ColorTemp(
            ColorTempState {
                kelvin: 1_818,
                mireds: Some(550),
            }
        )));

        // Subsequent SSE deltas omit mirek_schema and must reuse the discovered bounds.
        for (raw, expected) in [(49, None), (100, Some(10_000)), (550, Some(1_818)), (1001, None)] {
            let frame = format!(
                r#"[{{"type":"update","data":[{{"id":"lamp-wide","type":"light","color_temperature":{{"mirek":{raw},"mirek_valid":true}}}}]}}]"#
            );
            let effects = reducer.reduce(HueInput::SseFrame {
                containers: decode_sse_frame(&frame).expect("frame decodes"),
            });
            let got = facts_at(&effects, "/hue/lights/wide");
            match expected {
                Some(kelvin) => assert_eq!(
                    got,
                    vec![HueFact::ColorTemp(ColorTempState {
                        kelvin,
                        mireds: Some(raw),
                    })],
                    "raw={raw}"
                ),
                None => assert!(got.is_empty(), "raw={raw} should be dropped"),
            }
        }
    }
}
